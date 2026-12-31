//! Technical section 6.1, key mark, and section 9.3: the miner creates its
//! keys only at the first body of section 10.13, answers every other tool
//! endpoint `503 not_ready` before it, and starts fresh with new keys at a
//! body with a greater `critical_at`.
use super::*;
use crate::{key_mark::KeyMark, seal::Found};
use tee_miner_provider_api::attested_tls::{client_config, spki_sha256};

mod first_keys;

struct Stand {
    _directory: SocketDirectory,
    tasks: Vec<JoinHandle<()>>,
    key_mark: Arc<KeyMark>,
    seller: reqwest::Client,
    beta: reqwest::Client,
    /// How many generations started.
    started: Arc<AtomicUsize>,
    /// The operator API on TCP, served as the runtime serves it (section 6, start step 4).
    operator: std::net::SocketAddr,
}
impl Drop for Stand {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Stand {
    async fn start() -> Self {
        let directory = socket_directory();
        let started = Arc::<AtomicUsize>::default();
        let count = started.clone();
        let (key_mark, _failed) = KeyMark::new(Found::default(), move |_| {
            let profiles = json!({"v":1,"profiles":{"bench":{"plugin":"bench",
                "origins":{"api":"https://provider.invalid"},"params":{},
                "data_policy":"unspecified",
                "models":{"canonical":{"provider_model":"provider/model","reported":["provider/model"]}}}}});
            count.fetch_add(1, Ordering::SeqCst);
            Miner::new_for_test(
                &serde_json::to_vec(&profiles).unwrap(),
                vec!["seller".into(), "beta".into()],
                vec![Box::new(super::bench::BenchPlugin::default())],
                Arc::new(MockAttestor::default()),
                reqwest::Client::new(),
            )
        });
        let mut tasks = Vec::new();
        let mut clients = Vec::new();
        for tool in ["seller", "beta"] {
            let path = directory.path().join(format!("{tool}.sock"));
            let listener = UnixListener::bind(&path).unwrap();
            let router = key_mark.clone().tool_router(tool);
            tasks.push(tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap();
            }));
            clients.push(
                reqwest::Client::builder()
                    .no_proxy()
                    .unix_socket(path)
                    .build()
                    .unwrap(),
            );
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let operator = listener.local_addr().unwrap();
        let (_stop, receiver) = tokio::sync::watch::channel(false);
        let serve = crate::tls::serve(
            listener,
            key_mark.clone().operator_router(),
            key_mark.clone(),
            receiver,
        );
        tasks.push(tokio::spawn(async move {
            let _stop = _stop;
            let _ = serve.await;
        }));
        let beta = clients.pop().unwrap();
        let seller = clients.pop().unwrap();
        Self {
            _directory: directory,
            tasks,
            key_mark,
            seller,
            beta,
            started,
            operator,
        }
    }

    async fn admitted(&self, client: &reqwest::Client, body: Value) -> (u16, Value) {
        let response = client
            .put("http://miner/v1/tool/admitted")
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn attest(&self, client: &reqwest::Client) -> (u16, Value) {
        let response = client
            .post("http://miner/v1/attest")
            .json(&json!({"nonce": "07".repeat(32)}))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    fn sign(&self) -> [u8; 32] {
        self.key_mark.current().unwrap().miner.keys.sign_public
    }

    /// The SHA-256 of the current TLS key.
    fn tls(&self) -> [u8; 32] {
        let generation = self.key_mark.current().unwrap();
        generation.miner.tls_identity().spki_sha256()
    }
}

fn body(critical_at: u64) -> Value {
    json!({"releases":[{"release_id":"11".repeat(32),"measurements_sha256":"22".repeat(32),"retire_at":null}],
        "critical_at":critical_at,"transfer_critical_at":critical_at,"chain_time":0,"valid_until":0,"policy_selection":hex::encode([0u8; 32])})
}

fn not_ready(answer: (u16, Value)) {
    assert_eq!(answer.0, 503, "{answer:?}");
    assert_eq!(answer.1["error"]["code"], "not_ready", "{answer:?}");
}

#[tokio::test]
async fn t6_1_no_keys_and_503_not_ready_until_the_first_body() {
    let stand = Stand::start().await;
    not_ready(stand.attest(&stand.seller).await);
    not_ready(stand.attest(&stand.beta).await);
    let status = stand
        .seller
        .get("http://miner/v1/status")
        .send()
        .await
        .unwrap();
    assert_eq!(status.status().as_u16(), 503);
    // Only the market seller program sends the body (section 10.13).
    assert_eq!(stand.admitted(&stand.beta, body(1)).await.0, 404);
    let mut malformed = body(1);
    malformed["releases"][0]["release_id"] = json!("11");
    assert_eq!(stand.admitted(&stand.seller, malformed).await.0, 400);
    assert!(stand.key_mark.current().is_none(), "no keys before a body");
    assert_eq!(stand.started.load(Ordering::SeqCst), 0);
    assert!(operator_session(stand.operator).await.is_err());
    assert!(stand.key_mark.current().is_none());

    assert_eq!(
        stand.admitted(&stand.seller, body(5)).await,
        (200, json!({}))
    );
    let (status, evidence) = stand.attest(&stand.seller).await;
    assert_eq!(status, 200, "{evidence}");
    assert_eq!(stand.attest(&stand.beta).await.0, 200);
}

#[tokio::test]
async fn t6_1_a_body_without_a_newer_critical_change_keeps_the_keys() {
    let stand = Stand::start().await;
    assert_eq!(stand.admitted(&stand.seller, body(5)).await.0, 200);
    let sign = stand.sign();
    let state = stand
        .seller
        .put("http://miner/v1/tool/state")
        .body("kept")
        .send()
        .await
        .unwrap();
    assert_eq!(state.status().as_u16(), 200);
    for critical_at in [5, 4, 0] {
        assert_eq!(
            stand.admitted(&stand.seller, body(critical_at)).await.0,
            200
        );
        assert_eq!(stand.sign(), sign, "critical_at {critical_at}");
    }
    let state = stand
        .seller
        .get("http://miner/v1/tool/state")
        .send()
        .await
        .unwrap();
    assert_eq!(state.bytes().await.unwrap().as_ref(), b"kept");
    assert_eq!(stand.started.load(Ordering::SeqCst), 1);
}

/// Technical sections 6.1 and 20.2: a noncritical policy change, a new authenticated K4
/// selection with a later chain time and a known upcoming cutoff but no greater
/// `critical_at`, never stops the miner: the same generation keeps its keys, its TLS key and
/// its tool state, and keeps attesting.
#[tokio::test]
async fn t6_1_a_noncritical_policy_change_keeps_the_running_generation() {
    let stand = Stand::start().await;
    assert_eq!(stand.admitted(&stand.seller, body(5)).await.0, 200);
    let old = stand.key_mark.current().unwrap();
    let state = stand
        .seller
        .put("http://miner/v1/tool/state")
        .body("kept")
        .send()
        .await
        .unwrap();
    assert_eq!(state.status().as_u16(), 200);
    let mut noncritical = body(5);
    noncritical["policy_selection"] = json!("33".repeat(32));
    noncritical["chain_time"] = json!(100);
    noncritical["valid_until"] = json!(900);
    assert_eq!(
        stand.admitted(&stand.seller, noncritical).await,
        (200, json!({}))
    );
    let current = stand.key_mark.current().unwrap();
    assert_eq!(current.miner.keys.sign_public, old.miner.keys.sign_public);
    assert_eq!(
        current.miner.tls_identity().spki_sha256(),
        old.miner.tls_identity().spki_sha256()
    );
    assert_eq!(stand.started.load(Ordering::SeqCst), 1);
    assert!(!*old.miner.stopping.borrow());
    let state = stand
        .seller
        .get("http://miner/v1/tool/state")
        .send()
        .await
        .unwrap();
    assert_eq!(state.bytes().await.unwrap().as_ref(), b"kept");
    let (status, evidence) = stand.attest(&stand.seller).await;
    assert_eq!(status, 200, "{evidence}");
}

#[tokio::test]
async fn t6_1_a_newer_critical_change_starts_fresh_with_new_keys() {
    let stand = Stand::start().await;
    assert_eq!(stand.admitted(&stand.seller, body(5)).await.0, 200);
    let old = stand.key_mark.current().unwrap();
    let state = stand
        .seller
        .put("http://miner/v1/tool/state")
        .body("old keys")
        .send()
        .await
        .unwrap();
    assert_eq!(state.status().as_u16(), 200);

    assert_eq!(
        stand.admitted(&stand.seller, body(6)).await,
        (200, json!({}))
    );
    let new = stand.key_mark.current().unwrap();
    assert_ne!(new.miner.keys.sign_public, old.miner.keys.sign_public);
    assert_ne!(
        new.miner.tls_identity().spki_sha256(),
        old.miner.tls_identity().spki_sha256()
    );
    // Nothing of the old keys' state remains.
    let state = stand
        .seller
        .get("http://miner/v1/tool/state")
        .send()
        .await
        .unwrap();
    assert_eq!(state.status().as_u16(), 404);
    assert!(*old.miner.stopping.borrow());
    assert_eq!(stand.attest(&stand.seller).await.0, 200);
    // The new mark is 6: a body with 6 keeps the new keys.
    assert_eq!(stand.admitted(&stand.seller, body(6)).await.0, 200);
    assert_eq!(stand.sign(), new.miner.keys.sign_public);
}

/// A TLS session with the operator API at `address`: the SHA-256 of the
/// presented key and the session, or the handshake error.
async fn operator_session(
    address: std::net::SocketAddr,
) -> Result<
    (
        [u8; 32],
        tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    ),
    String,
> {
    let config = Arc::new(client_config(None).unwrap());
    let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(config)
        .connect(
            rustls::pki_types::ServerName::IpAddress(std::net::IpAddr::from([127, 0, 0, 1]).into()),
            tcp,
        )
        .await
        .map_err(|error| error.to_string())?;
    let leaf = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
    Ok((spki_sha256(&leaf).unwrap(), tls))
}

/// `GET path` on `session`: the whole response.
async fn session_get(
    mut session: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    path: &str,
) -> String {
    session
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    let _ = session.read_to_end(&mut response).await;
    String::from_utf8_lossy(&response).into_owned()
}

/// One request to the operator API over TLS: the SHA-256 of the presented key
/// and the response status line, or the handshake error.
async fn operator_get(stand: &Stand, path: &str) -> Result<([u8; 32], String), String> {
    let (spki, session) = operator_session(stand.operator).await?;
    let response = session_get(session, path).await;
    Ok((spki, response.lines().next().unwrap_or_default().to_owned()))
}

/// Sections 6 and 9.3: the operator API answers nothing before the first body
/// and its TLS server presents the certificate of the current keys, also after
/// a fresh start.
#[tokio::test]
async fn t6_the_operator_api_serves_the_current_keys_only() {
    let stand = Stand::start().await;
    assert!(
        operator_get(&stand, "/v1/status").await.is_err(),
        "no certificate before a body"
    );

    assert_eq!(stand.admitted(&stand.seller, body(5)).await.0, 200);
    let first = stand.tls();
    let (spki, status) = operator_get(&stand, "/v1/status").await.unwrap();
    assert_eq!(spki, first);
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");

    assert_eq!(stand.admitted(&stand.seller, body(6)).await.0, 200);
    let second = stand.tls();
    assert_ne!(second, first);
    let (spki, status) = operator_get(&stand, "/v1/status").await.unwrap();
    assert_eq!(spki, second, "the current keys' certificate");
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
}

/// Section 8.1: a handshake that selects a certificate after a greater
/// `critical_at` retires the current keys fails as it does before the first
/// keys, also before the retired keys are replaced.
#[tokio::test]
async fn t8_1_a_handshake_that_selects_after_retirement_fails_as_without_a_certificate() {
    let stand = Stand::start().await;
    let without = operator_get(&stand, "/v1/status").await.unwrap_err();
    assert_eq!(stand.admitted(&stand.seller, body(5)).await.0, 200);
    let (spki, status) = operator_get(&stand, "/v1/status").await.unwrap();
    assert_eq!(spki, stand.tls());
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    // The state between the retirement and the replacement of the current
    // keys in KeyMark::admitted: the retired generation is still current.
    let generation = stand.key_mark.current().unwrap();
    *generation.miner.retired.write().unwrap() = true;
    assert_eq!(
        operator_get(&stand, "/v1/status").await.unwrap_err(),
        without
    );
}

/// The key mark's own resolver, after which the keys it selected retire, so
/// the handshake begins its signature after the retirement. It records
/// whether a certificate was selected.
#[derive(Debug)]
struct RetireAfterSelection(Arc<KeyMark>, AtomicBool);

impl rustls::server::ResolvesServerCert for RetireAfterSelection {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let selected = rustls::server::ResolvesServerCert::resolve(self.0.as_ref(), hello);
        self.1.store(selected.is_some(), Ordering::SeqCst);
        *self.0.current().unwrap().miner.retired.write().unwrap() = true;
        selected
    }
}

/// Section 8.1: a handshake that selected the current keys' certificate
/// before a greater `critical_at` retires them, and begins its signature
/// after it, fails.
#[tokio::test]
async fn t8_1_a_handshake_that_signs_after_retirement_fails() {
    let stand = Stand::start().await;
    assert_eq!(stand.admitted(&stand.seller, body(5)).await.0, 200);
    let resolver = Arc::new(RetireAfterSelection(
        stand.key_mark.clone(),
        AtomicBool::new(false),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (_stop, stop) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(crate::tls::serve(
        listener,
        stand.key_mark.clone().operator_router(),
        resolver.clone(),
        stop,
    ));
    let session = operator_session(address).await;
    // The certificate was selected before the retirement.
    assert!(resolver.1.load(Ordering::SeqCst));
    let generation = stand.key_mark.current().unwrap();
    assert!(*generation.miner.retired.read().unwrap());
    assert!(session.is_err(), "the retired TLS key signed a new session");
    server.abort();
}

/// Section 8.1: a session established before a greater `critical_at` retires
/// the current keys is not torn down, and its request is dispatched to the
/// keys current when it arrives.
#[tokio::test]
async fn t8_1_a_session_from_before_retirement_is_dispatched_to_the_current_keys() {
    let stand = Stand::start().await;
    assert_eq!(stand.admitted(&stand.seller, body(5)).await.0, 200);
    let first = stand.tls();
    let (spki, session) = operator_session(stand.operator).await.unwrap();
    assert_eq!(spki, first);
    assert_eq!(stand.admitted(&stand.seller, body(6)).await.0, 200);
    let current = stand.tls();
    assert_ne!(current, first);
    let response = session_get(session, "/v1/status").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let status: Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(
        status["key_manifest"]["tls_spki_sha256"],
        hex::encode(current)
    );
    let (fresh, next_session) = operator_session(stand.operator).await.unwrap();
    let reply = session_get(next_session, "/v1/status").await;
    assert_eq!(fresh, current);
    let next: Value = serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(next["key_manifest"], status["key_manifest"]);
    assert_eq!(next["key_manifest"]["sign"], hex::encode(stand.sign()));
}

/// Section 16: a panic while the first body is applied answers `500 internal`.
#[tokio::test]
async fn t16_a_panic_in_the_admitted_body_is_answered_internal() {
    let directory = socket_directory();
    let (key_mark, _failed) = KeyMark::new(Found::default(), |_| -> Result<Arc<Miner>, String> {
        panic!("generation start")
    });
    let path = directory.path().join("seller.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let router = key_mark.clone().tool_router("seller");
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let seller = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(path)
        .build()
        .unwrap();
    let response = seller
        .put("http://miner/v1/tool/admitted")
        .json(&body(5))
        .send()
        .await
        .expect("an answer, not a closed connection");
    assert_eq!(response.status().as_u16(), 500);
    let answer: Value = response.json().await.unwrap();
    assert_eq!(answer["error"]["code"], "internal");
    task.abort();
}

/// No certificate is usable until the complete TLS-bound manifest exists.
#[tokio::test]
async fn neither_public_method_gets_a_tls_session_ahead_of_the_manifest() {
    let stand = Stand::start().await;
    for path in ["/v1/status", "/v1/attest", "/v1/operator", "/v1/secrets"] {
        assert!(operator_get(&stand, path).await.is_err());
    }
    assert!(stand.key_mark.current().is_none());
    assert_eq!(stand.started.load(Ordering::SeqCst), 0);
    assert_eq!(stand.admitted(&stand.seller, body(1)).await.0, 200);
    let (pin, connection) = operator_session(stand.operator).await.unwrap();
    let text = session_get(connection, "/v1/status").await;
    assert!(text.starts_with("HTTP/1.1 200"));
    let status: Value = serde_json::from_str(text.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(status["key_manifest"]["tls_spki_sha256"], hex::encode(pin));
    let bytes = serde_json::to_vec(&status["key_manifest"]).unwrap();
    assert_eq!(
        status["key_manifest_hash"],
        hex::encode(Sha256::digest(bytes))
    );
}

#[tokio::test]
async fn both_loopback_families_serve_status_with_the_same_manifest_pin() {
    let stand = Stand::start().await;
    assert_eq!(stand.admitted(&stand.seller, body(1)).await.0, 200);
    let listener = TcpListener::bind(("::", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop, receiver) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(crate::tls::serve(
        listener,
        stand.key_mark.clone().operator_router(),
        stand.key_mark.clone(),
        receiver,
    ));
    for ip in ["127.0.0.1", "::1"] {
        let address = std::net::SocketAddr::new(ip.parse().unwrap(), port);
        let (pin, connection) = operator_session(address).await.unwrap();
        let response = session_get(connection, "/v1/status").await;
        assert!(response.starts_with("HTTP/1.1 200"));
        assert_eq!(pin, stand.tls());
    }
    stop.send_replace(true);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn launch_holds_the_handshake_for_five_seconds_and_never_serves_plaintext() {
    let stand = Stand::start().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (_failed, receiver) = tokio::sync::mpsc::unbounded_channel();
    let (stop, _) = tokio::sync::watch::channel(false);
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(std::future::pending());
    let runtime = tokio::spawn(crate::runtime::serve_until(
        std::future::pending::<()>(),
        stand.key_mark.clone(),
        receiver,
        listener,
        stop,
        tasks,
    ));
    let mut plain = tokio::net::TcpStream::connect(address).await.unwrap();
    plain
        .write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut session = Box::pin(operator_session(address));
    let waiting = tokio::time::timeout(std::time::Duration::from_secs(5), session.as_mut()).await;
    assert!(waiting.is_err());
    let mut bytes = [0u8; 32];
    assert!(plain.try_read(&mut bytes).is_err());
    assert_eq!(stand.admitted(&stand.seller, body(1)).await.0, 200);
    let (pin, live) = session.await.unwrap();
    assert_eq!(pin, stand.tls());
    assert!(session_get(live, "/v1/status")
        .await
        .starts_with("HTTP/1.1 200"));
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        plain.read_to_end(&mut answer),
    )
    .await
    .unwrap();
    assert!(!answer.starts_with(b"HTTP/"));
    assert!(!runtime.is_finished());
    runtime.abort();
}
