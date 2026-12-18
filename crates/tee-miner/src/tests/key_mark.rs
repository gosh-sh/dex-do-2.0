//! Technical section 6.1, key mark, and section 9.3: the miner creates its
//! keys only at the first body of section 10.13, answers every other tool
//! endpoint `503 not_ready` before it, and starts fresh with new keys at a
//! body with a greater `critical_at`.
use super::*;
use crate::{key_mark::KeyMark, seal::Found};

type Made = Arc<
    Mutex<
        Vec<(
            Arc<crate::tls::TlsIdentity>,
            Arc<crate::tls::CertificateState>,
        )>,
    >,
>;

struct Stand {
    _directory: SocketDirectory,
    tasks: Vec<JoinHandle<()>>,
    key_mark: Arc<KeyMark>,
    seller: reqwest::Client,
    beta: reqwest::Client,
    /// Each generation's stop signal, in the order the generations started.
    stopped: Arc<Mutex<Vec<Arc<AtomicBool>>>>,
    /// Each generation's TLS keys and certificate state, in the same order.
    #[cfg_attr(not(feature = "test-certificates"), allow(dead_code))]
    made: Made,
    /// The operator API on TCP, served as the runtime serves it (section 6, start step 4).
    #[cfg_attr(not(feature = "test-certificates"), allow(dead_code))]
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
        let stopped = Arc::new(Mutex::new(Vec::new()));
        let record = stopped.clone();
        let made = Arc::new(Mutex::new(Vec::new()));
        let record_made = made.clone();
        let (key_mark, _failed) = KeyMark::new(Found::default(), move |_, mut stop| {
            let profiles = json!({"v":1,"profiles":{"bench":{"plugin":"bench",
                "origins":{"api":"https://provider.invalid"},"params":{},
                "data_policy":"unspecified",
                "models":{"canonical":{"provider_model":"provider/model","reported":["provider/model"]}}}}});
            let miner = Miner::new_for_test(
                &serde_json::to_vec(&profiles).unwrap(),
                vec!["seller".into(), "beta".into()],
                vec![Box::new(super::bench::BenchPlugin::default())],
                Arc::new(MockAttestor::default()),
                reqwest::Client::new(),
            )?;
            let certificates = Arc::new(crate::tls::CertificateState::new(miner.tls_identity()));
            record_made
                .lock()
                .unwrap()
                .push((miner.tls_identity(), certificates.clone()));
            let flag = Arc::new(AtomicBool::new(false));
            record.lock().unwrap().push(flag.clone());
            let maintain: futures_util::future::BoxFuture<'static, Result<(), String>> =
                Box::pin(async move {
                    let _ = stop.wait_for(|stopped| *stopped).await;
                    flag.store(true, Ordering::SeqCst);
                    Ok(())
                });
            Ok((miner, certificates, maintain))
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
            stopped,
            made,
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
}

fn body(critical_at: u64) -> Value {
    json!({"releases":[{"release_id":"11".repeat(32),"measurements_sha256":"22".repeat(32)}],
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
    assert!(stand.stopped.lock().unwrap().is_empty());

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
    assert_eq!(stand.stopped.lock().unwrap().len(), 1);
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
    assert_eq!(stand.made.lock().unwrap().len(), 1);
    assert_eq!(stand.stopped.lock().unwrap().len(), 1);
    assert!(!stand.stopped.lock().unwrap()[0].load(Ordering::SeqCst));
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
    // Nothing of the old keys' state remains, and their certificate task stops.
    let state = stand
        .seller
        .get("http://miner/v1/tool/state")
        .send()
        .await
        .unwrap();
    assert_eq!(state.status().as_u16(), 404);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !stand.stopped.lock().unwrap()[0].load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the old generation stops");
    assert!(*old.miner.stopping.borrow());
    assert_eq!(stand.attest(&stand.seller).await.0, 200);
    // The new mark is 6: a body with 6 keeps the new keys.
    assert_eq!(stand.admitted(&stand.seller, body(6)).await.0, 200);
    assert_eq!(stand.sign(), new.miner.keys.sign_public);
}

/// The keys of generation `index` get their IP certificate for 127.0.0.1, later
/// than their creation, as with ACME in a release build.
#[cfg(feature = "test-certificates")]
fn issue(stand: &Stand, index: usize) {
    let ip: std::net::IpAddr = [127, 0, 0, 1].into();
    let (identity, certificates) = stand.made.lock().unwrap()[index].clone();
    certificates
        .install(
            crate::test_ca::issue(&identity, ip, std::time::SystemTime::now()).unwrap(),
            ip,
        )
        .unwrap();
}

/// A TLS session with the operator API at `address`, verified with the test
/// CA: the SHA-256 of the presented key and the session, or the handshake
/// error.
#[cfg(feature = "test-certificates")]
async fn operator_session(
    address: std::net::SocketAddr,
) -> Result<
    (
        [u8; 32],
        tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    ),
    String,
> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(crate::tls::miner_certificate_roots())
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            rustls::pki_types::ServerName::IpAddress(std::net::IpAddr::from([127, 0, 0, 1]).into()),
            tcp,
        )
        .await
        .map_err(|error| error.to_string())?;
    let leaf = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
    let (_, certificate) = x509_parser::parse_x509_certificate(&leaf).unwrap();
    Ok((Sha256::digest(certificate.public_key().raw).into(), tls))
}

/// `GET path` on `session`: the whole response.
#[cfg(feature = "test-certificates")]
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

/// One request to the operator API over TLS with the test CA: the SHA-256 of
/// the presented key and the response status line, or the handshake error.
#[cfg(feature = "test-certificates")]
async fn operator_get(stand: &Stand, path: &str) -> Result<([u8; 32], String), String> {
    let (spki, session) = operator_session(stand.operator).await?;
    let response = session_get(session, path).await;
    Ok((spki, response.lines().next().unwrap_or_default().to_owned()))
}

/// Section 6, start step 4: the operator API opens once the current keys have
/// their IP certificate, even when a body with a greater `critical_at`
/// replaced the first keys before theirs was issued.
#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn t6_wait_ready_follows_keys_replaced_before_their_certificate() {
    let stand = Stand::start().await;
    let waiting = tokio::spawn({
        let key_mark = stand.key_mark.clone();
        async move { key_mark.wait_ready().await }
    });
    assert_eq!(stand.admitted(&stand.seller, body(5)).await.0, 200);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiting.is_finished(), "no certificate yet");
    assert_eq!(stand.admitted(&stand.seller, body(6)).await.0, 200);
    assert_eq!(stand.made.lock().unwrap().len(), 2, "two sets of keys");
    issue(&stand, 1);
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("wait_ready ends with the current keys' certificate")
        .unwrap()
        .unwrap();
}

/// Sections 6 and 9.3: the operator API answers nothing before the first body
/// and its TLS server presents the IP certificate of the current keys, also
/// after a fresh start.
#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn t6_the_operator_api_serves_the_current_keys_only() {
    let stand = Stand::start().await;
    assert!(
        operator_get(&stand, "/v1/status").await.is_err(),
        "no certificate before a body"
    );

    assert_eq!(stand.admitted(&stand.seller, body(5)).await.0, 200);
    issue(&stand, 0);
    let first = stand.made.lock().unwrap()[0].0.spki_sha256();
    let (spki, status) = operator_get(&stand, "/v1/status").await.unwrap();
    assert_eq!(spki, first);
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");

    assert_eq!(stand.admitted(&stand.seller, body(6)).await.0, 200);
    issue(&stand, 1);
    let second = stand.made.lock().unwrap()[1].0.spki_sha256();
    assert_ne!(second, first);
    let (spki, status) = operator_get(&stand, "/v1/status").await.unwrap();
    assert_eq!(spki, second, "the current keys' certificate");
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
}

/// Section 8.1: a handshake that selects a certificate after a greater
/// `critical_at` retires the current keys fails as it does without a valid
/// certificate, also before the retired keys are replaced.
#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn t8_1_a_handshake_that_selects_after_retirement_fails_as_without_a_certificate() {
    let stand = Stand::start().await;
    assert_eq!(stand.admitted(&stand.seller, body(5)).await.0, 200);
    let without = operator_get(&stand, "/v1/status").await.unwrap_err();
    issue(&stand, 0);
    let (spki, status) = operator_get(&stand, "/v1/status").await.unwrap();
    assert_eq!(spki, stand.made.lock().unwrap()[0].0.spki_sha256());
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
#[cfg(feature = "test-certificates")]
#[derive(Debug)]
struct RetireAfterSelection(Arc<KeyMark>, AtomicBool);

#[cfg(feature = "test-certificates")]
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
#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn t8_1_a_handshake_that_signs_after_retirement_fails() {
    let stand = Stand::start().await;
    assert_eq!(stand.admitted(&stand.seller, body(5)).await.0, 200);
    issue(&stand, 0);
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
#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn t8_1_a_session_from_before_retirement_is_dispatched_to_the_current_keys() {
    let stand = Stand::start().await;
    assert_eq!(stand.admitted(&stand.seller, body(5)).await.0, 200);
    issue(&stand, 0);
    let first = stand.made.lock().unwrap()[0].0.spki_sha256();
    let (spki, session) = operator_session(stand.operator).await.unwrap();
    assert_eq!(spki, first);
    assert_eq!(stand.admitted(&stand.seller, body(6)).await.0, 200);
    let current = stand
        .key_mark
        .current()
        .unwrap()
        .miner
        .tls_identity()
        .spki_sha256();
    assert_ne!(current, first);
    let response = session_get(session, "/v1/status").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let status: Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(
        status["key_manifest"]["tls_spki_sha256"],
        hex::encode(current)
    );
}

/// Section 16: a panic while the first body is applied answers `500 internal`.
#[tokio::test]
async fn t16_a_panic_in_the_admitted_body_is_answered_internal() {
    let directory = socket_directory();
    let (key_mark, _failed) = KeyMark::new(
        Found::default(),
        |_, _| -> Result<crate::key_mark::Started, String> { panic!("generation start") },
    );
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
