//! Technical sections 4, 9.4, 10.9 and 11.3: the operator grants a canonical
//! endpoint with its own key; the core discovers its models and qualifies the
//! selected ones, served by the shared OpenAI-compatible adapter against a
//! loopback-only HTTPS dummy. There is no network list of providers or pairs.
use super::*;
use tee_miner_provider_openai::{OpenAiCompatible, ADAPTER};

const HOST: &str = "api.provider.test";
const OTHER_HOST: &str = "moved.provider.test";
/// T §4: the granted canonical endpoint.
const URL: &str = "https://api.provider.test/v1";
/// The exact model IDs that the endpoint's `GET /models` lists.
const MODEL: &str = "provider/model";
const UNSELECTED: &str = "provider/other";

/// What the dummy received: the request line and the `Authorization` value.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// `hold` makes `prepare` of the wrapped shared adapter wait for a permit.
struct Hold {
    hold: AtomicBool,
    preparing: Notify,
    release: Semaphore,
}

/// The shared adapter, wrapped by `Hold`.
struct Held(Arc<Hold>);

#[async_trait]
impl ProviderPlugin for Held {
    fn name(&self) -> &'static str {
        ADAPTER
    }
    fn stream_format(&self) -> StreamFormat {
        OpenAiCompatible.stream_format()
    }
    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        OpenAiCompatible.check_profile(profile)
    }
    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError> {
        OpenAiCompatible.activate(net, profile, credential).await
    }
    async fn prepare(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        body: Value,
        stream: bool,
        operation: tee_miner_provider_api::OperationHandle,
    ) -> Result<Prepared, PluginError> {
        let prepared = OpenAiCompatible
            .prepare(net, profile, session, model, body, stream, operation)
            .await;
        if self.0.hold.load(Ordering::SeqCst) {
            self.0.preparing.notify_one();
            self.0.release.acquire().await.unwrap().forget();
        }
        prepared
    }
    async fn spend(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        OpenAiCompatible.spend(net, profile, session).await
    }
    fn probe_body(&self) -> Value {
        OpenAiCompatible.probe_body()
    }
}

struct Stand {
    _directory: SocketDirectory,
    tasks: Vec<JoinHandle<()>>,
    miner: Arc<Miner>,
    plugin: Arc<Hold>,
    seen: Seen,
    /// The dummy keeps a chat stream open after its first content event.
    open: Arc<AtomicBool>,
    operator: reqwest::Client,
    operator_url: String,
    seller: reqwest::Client,
    owner: SigningKey,
    seq: Mutex<u64>,
}

impl Drop for Stand {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn serve_provider(
    mut tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    seen: Seen,
    open: Arc<AtomicBool>,
) {
    let mut request = Vec::new();
    let (end, length) = loop {
        let mut bytes = [0; 4096];
        let Ok(count) = tls.read(&mut bytes).await else {
            return;
        };
        if count == 0 {
            return;
        }
        request.extend_from_slice(&bytes[..count]);
        if let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&request[..end]).to_string();
            let length = head
                .lines()
                .find_map(|line| {
                    line.split_once(':')
                        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .map(|(_, v)| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            break (end + 4, length);
        }
    };
    while request.len() < end + length {
        let mut bytes = [0; 4096];
        let Ok(count) = tls.read(&mut bytes).await else {
            return;
        };
        if count == 0 {
            return;
        }
        request.extend_from_slice(&bytes[..count]);
    }
    let head = String::from_utf8_lossy(&request[..end]).to_string();
    let line = head.lines().next().unwrap_or_default().to_owned();
    let authorization = head
        .lines()
        .find_map(|l| {
            l.split_once(':')
                .filter(|(n, _)| n.eq_ignore_ascii_case("authorization"))
        })
        .map(|(_, v)| v.trim().to_owned())
        .unwrap_or_default();
    seen.lock().unwrap().push((line.clone(), authorization));
    if line.starts_with("POST ") && open.load(Ordering::SeqCst) {
        let event = "data: {\"id\":\"up-1\",\"model\":\"provider/model\",\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\n";
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{event}\r\n",
            event.len()
        );
        let _ = tls.write_all(answer.as_bytes()).await;
        let _ = tls.flush().await;
        // The stream stays open until the miner closes it.
        let mut bytes = [0; 4096];
        while matches!(tls.read(&mut bytes).await, Ok(count) if count > 0) {}
        return;
    }
    let (content_type, body) = if line.starts_with("GET ") {
        (
            "application/json",
            json!({"object":"list","data":[{"id":MODEL,"context_length":8192},{"id":UNSELECTED}]})
                .to_string(),
        )
    } else {
        ("text/event-stream", "data: {\"id\":\"up-1\",\"model\":\"provider/model\",\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\ndata: {\"id\":\"up-1\",\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n".to_owned())
    };
    let answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tls.write_all(answer.as_bytes()).await;
    let _ = tls.shutdown().await;
}

impl Stand {
    async fn start() -> Self {
        Self::start_with(br#"{"v":1,"profiles":{}}"#, |plugin| {
            vec![Box::new(Held(plugin))]
        })
        .await
    }

    /// A stand whose miner starts from `profiles` with the plugins of `plugins`.
    async fn start_with(
        profiles: &[u8],
        plugins: impl FnOnce(Arc<Hold>) -> Vec<Box<dyn ProviderPlugin>>,
    ) -> Self {
        raise_descriptor_limit();
        let directory = socket_directory();
        let seen: Seen = Arc::default();
        let open = Arc::new(AtomicBool::new(false));
        let cert = rcgen::generate_simple_self_signed(vec![HOST.to_owned(), OTHER_HOST.to_owned()])
            .unwrap();
        let certificate: CertificateDer<'static> = cert.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key.into())
        .unwrap();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let (state, opened) = (seen.clone(), open.clone());
        let mut tasks = vec![tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, state, opened) = (acceptor.clone(), state.clone(), opened.clone());
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(stream).await {
                        serve_provider(stream, state, opened).await;
                    }
                });
            }
        })];
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_info(true)
            .add_root_certificate(reqwest::Certificate::from_der(certificate.as_ref()).unwrap())
            .resolve(HOST, address)
            .resolve(OTHER_HOST, address)
            .build()
            .unwrap();
        let plugin = Arc::new(Hold {
            hold: AtomicBool::new(false),
            preparing: Notify::new(),
            release: Semaphore::new(0),
        });
        let miner = Miner::new_for_test(
            profiles,
            vec!["seller".into()],
            plugins(plugin.clone()),
            Arc::new(MockAttestor::default()),
            client,
        )
        .unwrap();
        let operator_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let operator_url = format!("http://{}", operator_listener.local_addr().unwrap());
        let router = miner.clone().operator_router();
        tasks.push(tokio::spawn(async move {
            axum::serve(operator_listener, router).await.unwrap();
        }));
        let path = directory.path().join("seller.sock");
        let tool_listener = UnixListener::bind(&path).unwrap();
        let router = miner.clone().tool_router("seller");
        tasks.push(tokio::spawn(async move {
            axum::serve(tool_listener, router).await.unwrap();
        }));
        let seller = reqwest::Client::builder()
            .no_proxy()
            .unix_socket(path)
            .build()
            .unwrap();
        let stand = Self {
            _directory: directory,
            tasks,
            miner,
            plugin,
            seen,
            open,
            operator: reqwest::Client::builder().no_proxy().build().unwrap(),
            operator_url,
            seller,
            owner: SigningKey::from_bytes(&[0x17; 32]),
            seq: Mutex::new(0),
        };
        let status = stand.status().await;
        let response = stand
            .operator
            .put(format!("{}/v1/operator", stand.operator_url))
            .json(&owner_binding::signed_operator_request(
                &stand.owner,
                &status,
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        stand
    }

    async fn status(&self) -> Value {
        self.operator
            .get(format!("{}/v1/status", self.operator_url))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    /// T §9.4: the operator's grant of `url`: `{"base_url","api_key"}`
    /// encrypted to `target`; a null key revokes it.
    async fn grant(&self, target: &str, base_url: &str, key: Option<&str>) -> u16 {
        let grant = json!({"base_url":base_url,"api_key":key});
        self.secret("provider_credential", target, grant.to_string().as_bytes())
            .await
    }

    /// Market P2: a seller `config` that sells the endpoint's model.
    async fn config(&self) -> u16 {
        let config = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
            "models":{MODEL:{URL:{"prices":[1,1,1],"deals":1}}}});
        self.secret("tool_data", "seller/config", config.to_string().as_bytes())
            .await
    }

    async fn secret(&self, kind: &str, target: &str, value: &[u8]) -> u16 {
        let status = self.status().await;
        let sign = decode32(status["key_manifest"]["sign"].as_str().unwrap());
        let kem = decode32(status["key_manifest"]["kem"].as_str().unwrap());
        let seq = {
            let mut seq = self.seq.lock().unwrap();
            *seq += 1;
            *seq
        };
        let secret = secret_request(&self.owner, sign, kem, kind, target, seq, value);
        self.operator
            .post(format!("{}/v1/secrets", self.operator_url))
            .json(&secret)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    async fn infer(&self) -> reqwest::Response {
        self.infer_in([7; 32]).await
    }

    async fn infer_in(&self, context: [u8; 32]) -> reqwest::Response {
        self.seller
            .post(format!(
                "http://miner/v1/infer?profile={}&model={}&context={}&stream=true",
                encoded(URL),
                encoded(MODEL),
                hex::encode(context)
            ))
            .json(&json!({"messages":[{"role":"user","content":"OK"}],"max_tokens":16}))
            .send()
            .await
            .unwrap()
    }

    /// The signed receipt of `id` and its decoded certificate.
    async fn receipt(&self, id: &str) -> (Value, Tmu3) {
        let sign = decode32(
            self.status().await["key_manifest"]["sign"]
                .as_str()
                .unwrap(),
        );
        let response = self
            .seller
            .get(format!("http://miner/v1/receipts/{id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let receipt = verify_envelope(
            response.json().await.unwrap(),
            sign,
            b"tee-miner/v1/receipt\0",
        )
        .1;
        let certificate = request_certificate(&receipt["certificate"], sign);
        (receipt, certificate)
    }

    fn chat_requests(&self) -> Vec<(String, String)> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|(line, _)| line.starts_with("POST "))
            .cloned()
            .collect()
    }

    /// The seller's config and the operator's grant; the selected model's
    /// qualification ends (T §10.9).
    async fn granted(&self) {
        assert_eq!(self.config().await, 200);
        self.apply_config().await;
        assert_eq!(self.grant(URL, URL, Some("synthetic-user-key")).await, 200);
        assert!(self.chat_requests().is_empty());
        assert_eq!(
            finish_probe_claim(&self.seller, URL, MODEL, 1, 1, 1).await["ok"],
            true
        );
        let status = self.status().await;
        let probe = &status["profiles"][URL]["probe"][MODEL];
        assert_eq!(probe["ok"], true);
        assert!(probe["request_id"].as_str().is_some());
        assert!(probe["at"].as_u64().is_some());
    }

    async fn apply_config(&self) {
        let config = self
            .seller
            .get("http://miner/v1/tool/data/config")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let seq = config.headers()["miner-seq"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let config: Value = config.json().await.unwrap();
        apply_probe_config(&self.seller, seq, &config["models"]).await;
    }

    fn credentials(&self) -> usize {
        self.miner.identity.read().unwrap().credentials.len()
    }
}

/// A query value with `:` and `/` percent-encoded.
fn encoded(value: &str) -> String {
    value.replace(':', "%3A").replace('/', "%2F")
}

/// T §4, §9.4, §10.9: a granted endpoint is discovered with the user's key,
/// only the model that the seller's config selects is qualified, and a
/// seller request is served with the same key.
#[tokio::test]
async fn a_granted_endpoint_is_discovered_qualified_and_served_with_the_user_key() {
    let stand = Stand::start().await;
    stand.granted().await;
    let status = stand.status().await;
    let profile = &status["profiles"][URL];
    assert_eq!(profile["plugin"], ADAPTER);
    assert_eq!(profile["models"], json!([MODEL, UNSELECTED]));
    assert_eq!(
        profile["context_lengths"],
        json!({MODEL:8192,UNSELECTED:null})
    );
    assert!(
        profile["probe"].get(UNSELECTED).is_none(),
        "an unselected model is not probed"
    );
    let response = stand.infer().await;
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
    let seen = stand.seen.lock().unwrap().clone();
    assert!(seen.iter().any(
        |(line, key)| line.starts_with("GET /v1/models ") && key == "Bearer synthetic-user-key"
    ));
    let chats = stand.chat_requests();
    assert_eq!(chats.len(), 2, "the probe and the request");
    assert!(chats
        .iter()
        .all(|(line, key)| line.starts_with("POST /v1/chat/completions ")
            && key == "Bearer synthetic-user-key"));
}

/// T §4, §6 (start step 1), §9.4: the production launch reads no profile
/// file, starts with no provider and holds only the shared adapter; an
/// endpoint appears only through the operator's grant.
#[cfg(not(feature = "test-certificates"))]
#[tokio::test]
async fn the_production_launch_has_no_provider_until_a_grant() {
    let profiles = crate::runtime::launch_profiles()
        .await
        .expect("the production launch reads no profile file");
    let stand = Stand::start_with(&profiles, |_| crate::runtime::plugins()).await;
    assert_eq!(
        stand.miner.plugins.keys().collect::<Vec<_>>(),
        [ADAPTER, "tinfoil-router"]
    );
    assert_eq!(stand.status().await["profiles"], json!({}));
    assert_ne!(stand.infer().await.status(), 200);
    assert!(stand.chat_requests().is_empty());
    stand.granted().await;
    assert_eq!(stand.status().await["profiles"][URL]["plugin"], ADAPTER);
    let response = stand.infer().await;
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
}

/// T §4, §9.4, §11.6: a grant names exactly its target; one for another base
/// URL is refused, and a target that is not a canonical endpoint is unknown;
/// neither reaches any endpoint or keeps a credential. A grant is per
/// endpoint: another endpoint never gets this key.
#[tokio::test]
async fn a_grant_is_exactly_its_canonical_target() {
    let stand = Stand::start().await;
    let moved = "https://moved.provider.test/v1";
    assert_eq!(
        stand.grant(URL, moved, Some("synthetic-user-key")).await,
        400
    );
    for target in [
        "https://API.provider.test/v1",
        "https://api.provider.test/v1/",
        "https://api.provider.test:443/v1",
        "http://api.provider.test/v1",
        "https://127.0.0.1/v1",
        "provider",
    ] {
        assert_eq!(
            stand
                .grant(target, target, Some("synthetic-user-key"))
                .await,
            404,
            "{target}"
        );
    }
    assert!(stand.seen.lock().unwrap().is_empty());
    assert_eq!(stand.credentials(), 0);
    assert_eq!(stand.status().await["profiles"], json!({}));
    stand.granted().await;
    assert!(stand.status().await["profiles"].get(moved).is_none());
    assert!(stand
        .seen
        .lock()
        .unwrap()
        .iter()
        .all(|(line, _)| !line.contains("moved")));
}

/// T §9.4: a null key revokes the grant: the endpoint's profile and sealed
/// credential go and it takes no new work; a new grant restores it.
#[tokio::test]
async fn a_revoked_grant_takes_no_new_work() {
    let stand = Stand::start().await;
    stand.granted().await;
    let original = stand.status().await["profiles"][URL]["probe"][MODEL]["request_id"].clone();
    assert!(original.is_string());
    assert_eq!(stand.credentials(), 1);
    assert_eq!(stand.grant(URL, URL, None).await, 200);
    assert_eq!(stand.infer().await.status(), 404);
    assert!(stand.status().await["profiles"].get(URL).is_none());
    assert_eq!(stand.credentials(), 0);
    let chats = stand.chat_requests().len();
    assert_eq!(stand.grant(URL, URL, Some("synthetic-user-key")).await, 200);
    assert_eq!(stand.chat_requests().len(), chats);
    // Polling the original revoked claim cannot revive it under the new grant.
    let revoked = send_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await;
    assert_eq!(revoked["done"], true);
    assert_eq!(revoked["ok"], false);
    assert_eq!(stand.chat_requests().len(), chats);
    assert_eq!(
        finish_probe_claim(&stand.seller, URL, MODEL, 2, 1, 1).await["ok"],
        true
    );
    assert_eq!(stand.chat_requests().len(), chats + 1);
    let status = stand.status().await;
    let probe = &status["profiles"][URL]["probe"][MODEL];
    assert_eq!(probe["ok"], true);
    assert!(probe["request_id"].is_string() && probe["at"].as_u64().is_some());
    assert_ne!(probe["request_id"], original);
}

/// T §9.4, §10.7: a revocation releases the endpoint's kept probe receipts
/// and, at its actual end, the receipt of a probe running at the revocation.
#[tokio::test]
async fn a_revocation_releases_its_probe_receipts() {
    let stand = Stand::start().await;
    stand.granted().await;
    let profile = stand.miner.profile(URL).unwrap();
    let kept = profile.probe.lock().unwrap().kept[MODEL].clone();
    assert_eq!(kept.len(), 1);
    let records = |id: &str| stand.miner.records.lock().unwrap().entries.contains_key(id);
    assert!(records(&kept[0]));
    // Regrant, then explicitly claim a member to revoke while it is preparing.
    stand.plugin.hold.store(true, Ordering::SeqCst);
    let preparing = stand.plugin.preparing.notified();
    assert_eq!(stand.grant(URL, URL, Some("synthetic-user-key")).await, 200);
    assert_eq!(stand.chat_requests().len(), 1);
    assert_eq!(
        send_probe_claim(&stand.seller, URL, MODEL, 2, 1, 1).await["done"],
        false
    );
    preparing.await;
    assert!(
        !records(&kept[0]),
        "a replaced grant releases its kept receipt"
    );
    let running: Vec<String> = stand
        .miner
        .records
        .lock()
        .unwrap()
        .entries
        .keys()
        .cloned()
        .collect();
    assert_eq!(running.len(), 1);
    assert_eq!(stand.grant(URL, URL, None).await, 200);
    assert_eq!(
        finish_probe_claim(&stand.seller, URL, MODEL, 2, 1, 1).await["ok"],
        false
    );
    stand.plugin.hold.store(false, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(30), async {
        while records(&running[0]) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the late receipt is released at its end");
}

/// T §9.4: a request that started on the granted endpoint and is still being
/// prepared when the grant is revoked sends nothing.
#[tokio::test]
async fn a_request_started_before_a_revocation_sends_nothing() {
    let stand = Arc::new(Stand::start().await);
    stand.granted().await;
    let chats = stand.chat_requests().len();
    stand.plugin.hold.store(true, Ordering::SeqCst);
    let request = tokio::spawn({
        let stand = stand.clone();
        async move { stand.infer().await.status().as_u16() }
    });
    stand.plugin.preparing.notified().await;
    assert_eq!(stand.grant(URL, URL, None).await, 200);
    stand.plugin.release.add_permits(1);
    assert_eq!(request.await.unwrap(), 502);
    assert_eq!(
        stand.chat_requests().len(),
        chats,
        "no write after the revocation"
    );
}

/// T §9.4: a revocation ends a request already streaming from the endpoint:
/// the provider request is aborted like a broken connection, the stream gets
/// its terminal error with its refusal certificate, status 5 without tokens,
/// and ends. A request completed before keeps its paid certificate.
#[tokio::test]
async fn a_revocation_ends_a_running_stream() {
    let stand = Stand::start().await;
    stand.granted().await;
    let done = stand.infer_in([8; 32]).await;
    assert_eq!(done.status(), 200);
    let done_id = done.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    done.bytes().await.unwrap();
    let (before, paid) = stand.receipt(&done_id).await;
    assert_eq!(before["certified"], true);
    assert_eq!((paid.status, paid.input, paid.output), (1, 5, 1));
    stand.open.store(true, Ordering::SeqCst);
    let mut response = stand.infer().await;
    assert_eq!(response.status(), 200);
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let first = response.chunk().await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&first).contains("OK"));
    assert_eq!(stand.grant(URL, URL, None).await, 200);
    let rest = String::from_utf8(response.bytes().await.unwrap().to_vec()).unwrap();
    assert!(rest.contains("\"code\":\"provider_error\""), "{rest}");
    assert!(rest.ends_with("data: [DONE]\n\n"), "{rest}");
    let certificate: Value = serde_json::from_str(
        rest.lines()
            .find_map(|line| {
                line.strip_prefix("data: ")
                    .filter(|d| d.contains("certificate"))
            })
            .unwrap(),
    )
    .unwrap();
    assert!(!certificate["error"]["metadata"]["certificate"].is_null());
    let (receipt, refusal) = stand.receipt(&id).await;
    assert_eq!(receipt["certified"], false);
    assert_eq!(
        (
            refusal.status,
            refusal.input,
            refusal.output,
            refusal.cached
        ),
        (5, 0, 0, 0)
    );
    assert_eq!(
        receipt["certificate"],
        certificate["error"]["metadata"]["certificate"]
    );
    let (after, kept) = stand.receipt(&done_id).await;
    assert_eq!(after, before);
    assert_eq!((kept.status, kept.output), (1, 1));
}

/// T §9.4: a grant's plaintext is exactly `{"base_url","api_key"}`; any
/// other body is refused before any request and keeps no credential.
#[tokio::test]
async fn grant_bodies_are_exact() {
    let stand = Stand::start().await;
    for body in [
        json!({"base_url":URL}),
        json!({"api_key":"synthetic-user-key"}),
        json!({"base_url":URL,"api_key":1}),
        json!({"base_url":URL,"api_key":""}),
        json!({"base_url":URL,"api_key":"synthetic-user-key","extra":1}),
        json!([URL, "synthetic-user-key"]),
    ] {
        let status = stand
            .secret("provider_credential", URL, body.to_string().as_bytes())
            .await;
        assert_eq!(status, 400, "{body}");
    }
    assert!(stand.seen.lock().unwrap().is_empty());
    assert_eq!(stand.credentials(), 0);
}

/// T §9.4 and §10.9: replacement preserves the held claim's identity and
/// stops its unsent member, so nothing is submitted with the old credential.
/// The new route needs its own claim. Revocation ends that claim even while
/// preparation is held.
#[tokio::test]
async fn p8_a_held_claim_survives_replacement_and_ends_on_revocation() {
    let stand = Stand::start().await;
    assert_eq!(stand.config().await, 200);
    assert_eq!(stand.grant(URL, URL, Some("synthetic-user-key")).await, 200);
    assert!(stand.chat_requests().is_empty());
    assert_eq!(
        send_probe_claim(&stand.seller, URL, MODEL, 0, 1, 1).await,
        json!({"id":0,"done":true,"ok":false})
    );
    stand.apply_config().await;
    assert!(stand.chat_requests().is_empty());

    stand.plugin.hold.store(true, Ordering::SeqCst);
    assert_eq!(
        send_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await["done"],
        false
    );
    stand.plugin.preparing.notified().await;
    // At most one active probe group per pair: a second claim of the pair
    // is deferred while claim 1 has no outcome.
    assert_eq!(
        send_probe_claim(&stand.seller, URL, MODEL, 2, 1, 1).await,
        json!({"id":2,"done":true,"ok":false})
    );
    assert_eq!(
        stand.grant(URL, URL, Some("synthetic-user-key-2")).await,
        200
    );
    assert_eq!(
        finish_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await,
        json!({"id":1,"done":true,"ok":false})
    );
    assert!(stand.chat_requests().is_empty());

    assert_eq!(
        send_probe_claim(&stand.seller, URL, MODEL, 3, 1, 1).await["done"],
        false
    );
    stand.plugin.preparing.notified().await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(30), stand.grant(URL, URL, None))
            .await
            .expect("revocation ends the held claim without completing its preparation"),
        200
    );
    let answer = finish_probe_claim(&stand.seller, URL, MODEL, 3, 1, 1).await;
    assert_eq!(answer, json!({"id":3,"done":true,"ok":false}));
    assert!(stand.chat_requests().is_empty());
    assert!(stand
        .miner
        .records
        .lock()
        .unwrap()
        .entries
        .values()
        .all(|entry| entry.tool.is_some()));
}

/// T §9.4, §10.7, §10.9: a claim held while its grant is revoked does not
/// start a new group under a later grant of the same endpoint: its poll
/// answers the revoked outcome and no chat is sent.
#[tokio::test]
async fn a_claim_revoked_while_preparing_stays_failed_after_a_regrant() {
    let stand = Stand::start().await;
    assert_eq!(stand.config().await, 200);
    stand.apply_config().await;
    assert_eq!(stand.grant(URL, URL, Some("synthetic-user-key")).await, 200);
    stand.plugin.hold.store(true, Ordering::SeqCst);
    assert_eq!(
        send_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await["done"],
        false
    );
    stand.plugin.preparing.notified().await;
    assert_eq!(stand.grant(URL, URL, None).await, 200);
    stand.plugin.hold.store(false, Ordering::SeqCst);
    assert_eq!(
        stand.grant(URL, URL, Some("synthetic-user-key-2")).await,
        200
    );
    let outcome = finish_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await;
    assert_eq!(outcome, json!({"id":1,"done":true,"ok":false}));
    assert!(stand.chat_requests().is_empty());
}

/// T §9.4, §10.13: a revocation after a replacement stops the probe member
/// of the replaced grant that is still preparing; it does not wait for that
/// preparation to end, and the member sends nothing.
#[tokio::test]
async fn a_revocation_after_a_replacement_stops_the_replaced_preparing_member() {
    let stand = Stand::start().await;
    assert_eq!(stand.config().await, 200);
    stand.apply_config().await;
    assert_eq!(stand.grant(URL, URL, Some("synthetic-user-key")).await, 200);
    stand.plugin.hold.store(true, Ordering::SeqCst);
    assert_eq!(
        send_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await["done"],
        false
    );
    stand.plugin.preparing.notified().await;
    assert_eq!(
        stand.grant(URL, URL, Some("synthetic-user-key-2")).await,
        200
    );
    let revoked = tokio::time::timeout(Duration::from_secs(30), stand.grant(URL, URL, None))
        .await
        .expect("the revocation does not wait for the held preparation");
    assert_eq!(revoked, 200);
    stand.plugin.release.add_permits(1);
    assert_eq!(
        finish_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await["ok"],
        false
    );
    assert!(stand.chat_requests().is_empty());
}

/// T §9.4, provider_credential: a grant replacement observed while a request is
/// prepared but not yet sent invalidates it; it writes nothing with the old or
/// the new key and fails before its head with 502 `provider_error` (10.13).
#[tokio::test]
async fn tm13_a_request_preparing_at_a_grant_replacement_sends_nothing() {
    let stand = Arc::new(Stand::start().await);
    stand.granted().await;
    let chats = stand.chat_requests().len();
    stand.plugin.hold.store(true, Ordering::SeqCst);
    let request = tokio::spawn({
        let stand = stand.clone();
        async move { stand.infer().await }
    });
    stand.plugin.preparing.notified().await;
    assert_eq!(
        stand.grant(URL, URL, Some("synthetic-user-key-2")).await,
        200
    );
    stand.plugin.release.add_permits(1);
    infer_failure(request.await.unwrap(), 502, "provider_error").await;
    assert_eq!(
        stand.chat_requests().len(),
        chats,
        "no write after the replacement"
    );
}

/// T §9.4: a replacement between route_current and the first actual future
/// poll must prevent even the start of the old ordinary HTTP send.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tm13_replacement_before_first_send_poll_sends_nothing() {
    let stand = Arc::new(Stand::start().await);
    stand.granted().await;
    let chats = stand.chat_requests().len();
    let before = Arc::new(Notify::new());
    let polled = Arc::new(AtomicBool::new(false));
    let (release, wait) = std::sync::mpsc::channel();
    stand.miner.set_send_poll_hooks(
        {
            let before = before.clone();
            move || {
                before.notify_one();
                wait.recv_timeout(Duration::from_secs(20)).unwrap();
            }
        },
        {
            let polled = polled.clone();
            move || polled.store(true, Ordering::SeqCst)
        },
    );
    let request = tokio::spawn({
        let stand = stand.clone();
        async move { stand.infer().await.status().as_u16() }
    });
    before.notified().await;
    assert_eq!(
        stand.grant(URL, URL, Some("synthetic-user-key-2")).await,
        200
    );
    release.send(()).unwrap();
    assert_eq!(request.await.unwrap(), 502);
    assert!(!polled.load(Ordering::SeqCst));
    assert_eq!(stand.chat_requests().len(), chats);
}
