//! Technical sections 4, 9.4, 10.9 and 11.3: the operator grants a canonical
//! endpoint with its own key; the core discovers its models and qualifies the
//! selected ones, served by the shared OpenAI-compatible adapter against a
//! loopback-only HTTPS dummy. There is no network list of providers or pairs.
use super::*;
use tee_miner_provider_openai::{OpenAiCompatible, ADAPTER};

mod granted_fields;
mod operations;
mod request_members;

const HOST: &str = "api.provider.test";
const OTHER_HOST: &str = "moved.provider.test";
/// T §4: the granted canonical endpoint.
pub(super) const URL: &str = "https://api.provider.test/v1";
/// The exact model IDs that the endpoint's `GET /models` lists.
pub(super) const MODEL: &str = "provider/model";
pub(super) const UNSELECTED: &str = "provider/other";

/// What the dummy received: the request line and the `Authorization` value.
pub(super) type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// How the dummy leaves a request without its answer.
#[derive(Clone, Copy, Debug)]
pub(super) enum Refusal {
    Status(u16),
    /// The connection breaks.
    Broken,
    /// The connection stays open and silent.
    Silent,
    Late,
    Cut,
    Pass,
}

/// The refusals of the next requests whose authorization holds the text.
pub(super) type Refusals = Arc<Mutex<std::collections::VecDeque<(&'static str, Refusal)>>>;

/// `hold` makes `prepare` of the wrapped shared adapter wait for a permit, `hold_discovery` the end
/// of `activate`, which has read the endpoint's models by then.
pub(super) struct Hold {
    probe_bodies: Mutex<Vec<Value>>,
    unlimited_probe: AtomicBool,
    hold: AtomicBool,
    hold_discovery: AtomicBool,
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
        let session = OpenAiCompatible.activate(net, profile, credential).await;
        if self.0.hold_discovery.swap(false, Ordering::SeqCst) {
            self.0.preparing.notify_one();
            self.0.release.acquire().await.unwrap().forget();
        }
        session
    }
    async fn prepare(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        body: Value,
        stream: bool,
        cache_long_s: u32,
        operation: tee_miner_provider_api::OperationHandle,
    ) -> Result<Prepared, PluginError> {
        let prepared = OpenAiCompatible
            .prepare(
                net,
                profile,
                session,
                model,
                body,
                stream,
                cache_long_s,
                operation,
            )
            .await;
        if let Ok(wire) = &prepared {
            if self.0.unlimited_probe.load(Ordering::SeqCst) || is_probe(&wire.request.body) {
                let request: Value = serde_json::from_slice(&wire.request.body).unwrap();
                self.0.probe_bodies.lock().unwrap().push(request);
            }
        }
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
    fn probe_body(&self, messages: Value, limit: u32) -> Value {
        if self.0.unlimited_probe.load(Ordering::SeqCst) {
            return json!({"messages":messages,"top_p":0.75});
        }
        OpenAiCompatible.probe_body(messages, limit)
    }
}

/// A status and a body for a request line and its JSON body.
type Scripted = Box<dyn FnMut(&str, &Value) -> (u16, String) + Send>;
type Script = Arc<Mutex<Option<Scripted>>>;
/// In place of a scripted status: the connection breaks without an answer, or
/// stays open and silent.
pub(super) const BROKEN: u16 = 0;
pub(super) const SILENT: u16 = 1;
/// A NUL in a scripted body: the rest waits for a permit of `Stand::go`.
const PAUSE: char = '\0';
pub(super) struct Stand {
    pub(super) script: Script,
    pub(super) go: Arc<Semaphore>,
    _directory: SocketDirectory,
    tasks: Vec<JoinHandle<()>>,
    pub(super) miner: Arc<Miner>,
    plugin: Arc<Hold>,
    seen: Seen,
    /// The provider's current certificate; its client trusts both of `certificates`.
    tls: Arc<Mutex<TlsAcceptor>>,
    certificates: Vec<TlsAcceptor>,
    refusals: Refusals,
    provider: reqwest::Client,
    /// The dummy keeps a chat stream open after its first content event.
    open: Arc<AtomicBool>,
    operator: reqwest::Client,
    operator_url: String,
    pub(super) seller: reqwest::Client,
    owner: SigningKey,
    seq: Mutex<u64>,
    accepted_secondary: Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for Stand {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

pub(super) async fn serve_provider(
    tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    seen: Seen,
    open: Arc<AtomicBool>,
    refusals: Refusals,
) {
    scripted_provider(
        tls,
        seen,
        open,
        refusals,
        Script::default(),
        Arc::new(Semaphore::new(0)),
    )
    .await;
}

async fn scripted_provider(
    mut tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    seen: Seen,
    open: Arc<AtomicBool>,
    refusals: Refusals,
    script: Script,
    go: Arc<Semaphore>,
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
    // Every header that can carry a credential of the request.
    let authorization = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(n, _)| {
            ["authorization", "x-api-key", "api-key"].contains(&n.to_ascii_lowercase().as_str())
        })
        .map(|(_, v)| v.trim())
        .collect::<Vec<_>>()
        .join(", ");
    if line.starts_with("GET /v1/models ") && authorization == "Bearer jump-token" {
        seen.lock().unwrap().push((line, authorization));
        let response=format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: https://{OTHER_HOST}/v1/models\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = tls.write_all(response.as_bytes()).await;
        return;
    }
    if line.starts_with("GET /v1/models ") && authorization == "Bearer synthetic-rejected" {
        let _ = tls
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }
    if line.starts_with("GET /v1/models ") && authorization == "Bearer silent-catalog" {
        tokio::time::sleep(Duration::from_secs(31)).await;
        return;
    }
    if line.starts_with("GET /v1/models ") && authorization == "Bearer unavailable-catalog" {
        let _ = tls
            .write_all(b"HTTP/1.1 500 Error\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await;
        return;
    }

    let fault = authorization
        .strip_prefix("Bearer probe-")
        .map(str::to_owned);
    let credential = authorization.clone();
    let catalog_case = authorization == "Bearer catalog-boundaries";
    let wire_case = authorization == "Bearer wire-test";
    let refusal = {
        let mut refusals = refusals.lock().unwrap();
        let at = refusals
            .iter()
            .position(|(key, _)| authorization.contains(key));
        at.and_then(|at| refusals.remove(at))
    };
    seen.lock()
        .unwrap()
        .push((line.clone(), authorization.clone()));
    if let Some(answer) = operations::answer(&authorization, &line, &request[end..]) {
        let _ = tls.write_all(&answer).await;
        let _ = tls.shutdown().await;
        return;
    }
    match refusal {
        Some((_, Refusal::Status(status))) => {
            let answer = format!(
                "HTTP/1.1 {status} Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = tls.write_all(answer.as_bytes()).await;
            let _ = tls.shutdown().await;
            return;
        }
        Some((_, Refusal::Broken)) => return,
        Some((_, Refusal::Silent)) => return std::future::pending().await,
        Some((_, Refusal::Late)) => tokio::time::sleep(Duration::from_secs(2)).await,
        Some((_, Refusal::Cut)) => {
            let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{").await;
            let _ = tls.shutdown().await;
            return;
        }
        Some((_, Refusal::Pass)) | None => {}
    }
    let scripted = script.lock().unwrap().as_mut().map(|script| {
        let body = serde_json::from_slice(&request[end..]).unwrap_or_default();
        script(&line, &body)
    });
    if let Some((status, body)) = scripted {
        match status {
            BROKEN => return,
            SILENT => return std::future::pending().await,
            _ => {}
        }
        let content_type = match body.starts_with("data:") {
            true => "text/event-stream",
            false => "application/json",
        };
        let answer = format!(
            "HTTP/1.1 {status} Scripted\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.replace(PAUSE, "").len()
        );
        for (at, part) in answer.split(PAUSE).enumerate() {
            if at > 0 {
                go.acquire().await.unwrap().forget();
            }
            let _ = tls.write_all(part.as_bytes()).await;
            let _ = tls.flush().await;
        }
        let _ = tls.shutdown().await;
        return;
    }
    if line.starts_with("POST ") && open.load(Ordering::SeqCst) {
        let event = "data: {\"id\":\"up-1\",\"model\":\"provider/model\",\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\n";
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{event}\r\n",
            event.len()
        );
        let _ = tls.write_all(answer.as_bytes()).await;
        let _ = tls.flush().await;
        if credential == "Bearer delayed-end" {
            while open.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let last="data: {\"id\":\"up-1\",\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n";
            let chunk = format!("{:x}\r\n{last}\r\n0\r\n\r\n", last.len());
            let _ = tls.write_all(chunk.as_bytes()).await;
            let _ = tls.flush().await;
            return;
        }
        // The stream stays open until the miner closes it.
        let mut bytes = [0; 4096];
        while matches!(tls.read(&mut bytes).await, Ok(count) if count > 0) {}
        return;
    }
    // A probe asks for 200 tokens; the pause gives its answer a measured time (section 10.9).
    if let Some(fault) = fault.filter(|_| line.starts_with("POST ")) {
        let (status, reported, with_usage, sleep) = match fault.as_str() {
            "refused" => ("400 Bad Request", MODEL, true, 0),
            "model" => ("200 OK", "another", true, 0),
            "absent" => ("200 OK", MODEL, false, 0),
            "late" => ("200 OK", MODEL, true, 21_000),
            "slow" => ("200 OK", MODEL, true, 1000),
            _ => panic!("unknown fault"),
        };
        let body = if status.starts_with("400") {
            r#"{"error":{"message":"tools refused"}}"#.to_owned()
        } else {
            let first =
                json!({"id":"test","model":reported,"choices":[{"delta":{"content":"OK"}}]});
            let mut last = json!({"id":"test","model":reported,"choices":[]});
            if with_usage {
                last["usage"] = json!({"prompt_tokens":5,"completion_tokens":9});
            }
            format!("data: {first}\n\ndata: {last}\n\ndata: [DONE]\n\n")
        };
        let head=format!("HTTP/1.1 {status}\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len());
        let _ = tls.write_all(head.as_bytes()).await;
        tokio::time::sleep(Duration::from_millis(sleep)).await;
        let _ = tls.write_all(body.as_bytes()).await;
        let _ = tls.flush().await;
        return;
    }
    let tokens = if is_probe(&request[end..]) {
        tokio::time::sleep(Duration::from_millis(20)).await;
        200
    } else {
        1
    };
    if line.starts_with("POST ") {
        let json: Value = serde_json::from_slice(&request[end..end + length]).unwrap();
        if json["max_tokens"] == 16 && json["messages"][0]["content"] == "OK" {
            assert_eq!(json["model"], MODEL);
            assert_eq!(json["messages"], json!([{"role":"user","content":"OK"}]));
            assert!(json.get("provider").is_none());
            assert!(json.get("request_overrides").is_none());
        }
    }
    let cache_scenario = credential == "Bearer cache-marker";
    let chat = line.starts_with("POST ") && tokens == 1;
    let input = if chat {
        serde_json::from_slice::<Value>(&request[end..end + length]).unwrap()
    } else {
        Value::Null
    };
    let (content_type, body) = if catalog_case && line.starts_with("POST ") {
        let request: Value = serde_json::from_slice(&request[end..end + length]).unwrap();
        let wanted = request["model"].as_str().unwrap();
        let reported = if is_probe(&serde_json::to_vec(&request).unwrap()) {
            wanted
        } else if wanted == "m" {
            "m-2026-01"
        } else if wanted == "y".repeat(129) {
            wanted
        } else {
            "another"
        };
        ("text/event-stream",format!("data: {{\"id\":\"alias\",\"model\":\"{reported}\",\"choices\":[{{\"delta\":{{\"content\":\"OK\"}}}}]}}\n\ndata: {{\"id\":\"alias\",\"choices\":[],\"usage\":{{\"prompt_tokens\":5,\"completion_tokens\":{tokens}}}}}\n\ndata: [DONE]\n\n"))
    } else if catalog_case && line.starts_with("GET ") {
        ("application/json",json!({"data":[{"id":"m"},{"id":"x".repeat(128)},{"id":"y".repeat(129)},{"id":"z".repeat(129)},{"id":"z".repeat(130)},{"id":"a b"},{"id":"a\u{1}b"},{"id":"\u{e9}"},{"id":""}]}).to_string())
    } else if wire_case && chat {
        let model = &input["model"];
        let usage = json!({"prompt_tokens":7,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":2}});
        let id = "wire-answer";
        let result = if input["stream"] == true {
            let first = json!({"id":id,"model":model,"choices":[{"delta":{"content":"OK"}}]});
            let last = json!({"id":id,"model":model,"choices":[],"usage":usage});
            (
                "text/event-stream",
                format!("data: {first}\n\ndata: {last}\n\ndata: [DONE]\n\n"),
            )
        } else {
            ("application/json",json!({"id":id,"model":model,"choices":[{"message":{"content":"OK"}}],"usage":usage}).to_string())
        };
        if input["n"] != 1
            || (input["stream"] == true && input["stream_options"]["include_usage"] != true)
            || input["model"] != MODEL
        {
            return;
        }
        result
    } else if line.starts_with("GET ") {
        (
            "application/json",
            json!({"object":"list","data":[{"id":MODEL,"context_length":8192},{"id":UNSELECTED},{"id":"provider/text","context_length":"unknown"}]})
                .to_string(),
        )
    } else {
        ("text/event-stream", format!("data: {{\"id\":\"up-1\",\"model\":\"provider/model\",\"choices\":[{{\"delta\":{{\"content\":\"OK\"}}}}]}}\n\ndata: {{\"id\":\"up-1\",\"choices\":[],\"usage\":{{\"prompt_tokens\":5,\"completion_tokens\":{tokens}}}}}\n\ndata: [DONE]\n\n"))
    };
    let body = if cache_scenario && chat {
        body.replace("up-1", "cached-id")
            .replace("provider/model", "gateway/cached")
    } else {
        body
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
    pub(super) async fn start_with(
        profiles: &[u8],
        plugins: impl FnOnce(Arc<Hold>) -> Vec<Box<dyn ProviderPlugin>>,
    ) -> Self {
        Self::with_tls(profiles, plugins, None, false, true).await
    }

    async fn with_tls(
        profiles: &[u8],
        plugins: impl FnOnce(Arc<Hold>) -> Vec<Box<dyn ProviderPlugin>>,
        version: Option<&'static rustls::SupportedProtocolVersion>,
        expired: bool,
        trusted: bool,
    ) -> Self {
        raise_descriptor_limit();
        let directory = socket_directory();
        let seen: Seen = Arc::default();
        let open = Arc::new(AtomicBool::new(false));
        let mut roots = Vec::new();
        let mut certificates = Vec::new();
        for _ in 0..2 {
            let names = vec![HOST.to_owned(), OTHER_HOST.to_owned()];
            let cert = if expired {
                let key_pair = rcgen::KeyPair::generate().unwrap();
                let mut params = rcgen::CertificateParams::new(names).unwrap();
                params.not_before = rcgen::date_time_ymd(2011, 1, 1);
                params.not_after = rcgen::date_time_ymd(2012, 1, 1);
                let cert = params.self_signed(&key_pair).unwrap();
                rcgen::CertifiedKey { cert, key_pair }
            } else {
                rcgen::generate_simple_self_signed(names).unwrap()
            };
            let certificate: CertificateDer<'static> = cert.cert.der().clone();
            let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
            let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(
                version
                    .as_ref()
                    .map(std::slice::from_ref)
                    .unwrap_or(rustls::DEFAULT_VERSIONS),
            )
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key.into())
            .unwrap();
            tls.alpn_protocols = vec![b"http/1.1".to_vec()];
            certificates.push(TlsAcceptor::from(Arc::new(tls)));
            roots.push(reqwest::Certificate::from_der(certificate.as_ref()).unwrap());
        }
        let tls = Arc::new(Mutex::new(certificates[0].clone()));
        let acceptor = tls.clone();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let script = Script::default();
        let go = Arc::new(Semaphore::new(0));
        let answers = script.clone();
        let permits = go.clone();
        let refusals = Refusals::default();
        let (state, opened, refused) = (seen.clone(), open.clone(), refusals.clone());
        let mut tasks = vec![tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.lock().unwrap().clone();
                let (state, opened) = (state.clone(), opened.clone());
                let (script, go) = (answers.clone(), permits.clone());
                let refused = refused.clone();
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(stream).await {
                        scripted_provider(stream, state, opened, refused, script, go).await;
                    }
                });
            }
        })];
        let other_socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let other_address = other_socket.local_addr().unwrap();
        let accepted_secondary = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = accepted_secondary.clone();
        let peer = tls.clone();
        let other_seen = seen.clone();
        let other_open = open.clone();
        let other_refused = refusals.clone();
        tasks.push(tokio::spawn(async move {
            while let Ok((conn, _)) = other_socket.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let current = peer.lock().unwrap().clone();
                let seen = other_seen.clone();
                let open = other_open.clone();
                let refused = other_refused.clone();
                tokio::spawn(async move {
                    if let Ok(stream) = current.accept(conn).await {
                        serve_provider(stream, seen, open, refused).await;
                    }
                });
            }
        }));
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_info(true);
        let client = if trusted {
            client
                .add_root_certificate(roots.remove(0))
                .add_root_certificate(roots.remove(0))
        } else {
            client.tls_built_in_root_certs(false)
        };
        let client = client
            .resolve(HOST, address)
            .resolve(OTHER_HOST, other_address)
            .resolve("wrong-name.provider.test", address)
            .build()
            .unwrap();
        let plugin = Arc::new(Hold {
            probe_bodies: Mutex::default(),
            unlimited_probe: AtomicBool::new(false),
            hold: AtomicBool::new(false),
            hold_discovery: AtomicBool::new(false),
            preparing: Notify::new(),
            release: Semaphore::new(0),
        });
        let miner = Miner::new_for_test(
            profiles,
            vec!["seller".into()],
            plugins(plugin.clone()),
            Arc::new(MockAttestor::default()),
            client.clone(),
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
            tls,
            certificates,
            script,
            go,
            refusals,
            provider: client,
            open,
            operator: reqwest::Client::builder().no_proxy().build().unwrap(),
            operator_url,
            seller,
            owner: SigningKey::from_bytes(&[0x17; 32]),
            seq: Mutex::new(0),
            accepted_secondary,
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

    pub(super) async fn status(&self) -> Value {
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
    pub(super) async fn grant(&self, target: &str, base_url: &str, key: Option<&str>) -> u16 {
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

    pub(super) async fn secret(&self, kind: &str, target: &str, value: &[u8]) -> u16 {
        let (code, error) = self.secret_reply(kind, target, value).await;
        if kind == "provider_credential" && code == 400 && target == URL {
            assert_eq!(error["error"]["code"], "bad_secret");
        }
        code
    }
    async fn secret_reply(&self, kind: &str, target: &str, value: &[u8]) -> (u16, Value) {
        let status = self.status().await;
        let sign = decode32(status["key_manifest"]["sign"].as_str().unwrap());
        let kem = decode32(status["key_manifest"]["kem"].as_str().unwrap());
        let seq = {
            let mut seq = self.seq.lock().unwrap();
            *seq += 1;
            *seq
        };
        let secret = secret_request(&self.owner, sign, kem, kind, target, seq, value);
        let response = self
            .operator
            .post(format!("{}/v1/secrets", self.operator_url))
            .json(&secret)
            .send()
            .await
            .unwrap();
        let code = response.status().as_u16();
        (code, response.json().await.unwrap())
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

    /// The status that a tool gets when it asks for the receipt `id`.
    async fn receipt_status(&self, id: &str) -> u16 {
        let request = self.seller.get(format!("http://miner/v1/receipts/{id}"));
        request.send().await.unwrap().status().as_u16()
    }

    /// The signed receipt of `id` and its decoded certificate.
    pub(super) async fn receipt(&self, id: &str) -> (Value, Tmu5) {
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

    pub(super) async fn apply_config(&self) {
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
pub(super) fn encoded(value: &str) -> String {
    value.replace(':', "%3A").replace('/', "%2F")
}

/// T §4, §9.4, §10.9: a granted endpoint is discovered with the user's key,
/// only the model that the seller's config selects is qualified, and a
/// seller request is served with the same key.
#[tokio::test]
async fn a_granted_endpoint_is_discovered_qualified_and_served_with_the_user_key() {
    let stand = Stand::start().await;
    stand.granted().await;
    {
        let requests = stand.plugin.probe_bodies.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0]["messages"],
            crate::probe_tasks::task(0).messages
        );
        assert_eq!(requests[0]["max_tokens"], 200);
    }
    let status = stand.status().await;
    let profile = &status["profiles"][URL];
    assert_eq!(profile["ready"], true);
    assert_eq!(profile["key_origin"], "operator");
    for name in ["key_id", "region", "data_policy"] {
        assert_eq!(profile.get(name), Some(&Value::Null), "{name}");
    }
    assert_eq!(profile["plugin"], ADAPTER);
    assert_eq!(
        profile["models"],
        json!([MODEL, UNSELECTED, "provider/text"])
    );
    assert_eq!(
        profile["context_lengths"],
        json!({MODEL:8192,UNSELECTED:null,"provider/text":null})
    );
    assert!(
        profile["probe"].get(UNSELECTED).is_none(),
        "an unselected model is not probed"
    );
    assert!(profile["probe"].get("provider/text").is_none());
    assert_eq!(profile.get("region"), Some(&Value::Null));
    assert_eq!(profile.get("data_policy"), Some(&Value::Null));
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

/// X6.1: only the endpoint of an admitted profile has its measured adapter.
#[test]
fn only_an_admitted_endpoint_has_a_measured_adapter() {
    let plugins = crate::runtime::plugins()
        .into_iter()
        .map(|plugin| (plugin.name().to_owned(), Arc::from(plugin)))
        .collect();
    let adapter = |url| crate::endpoint_plugin(&plugins, url).unwrap().name();
    assert_eq!(adapter("https://inference.tinfoil.sh/v1"), "tinfoil-router");
    assert_eq!(adapter("https://inference.tinfoil.sh/v2"), ADAPTER);
    assert_eq!(adapter("https://inference-gateway.tinfoil.sh/v1"), ADAPTER);
}

/// X6.1: a measured adapter that no admitted profile of the endpoint names never serves it.
#[test]
fn an_adapter_of_another_release_is_never_chosen() {
    let dummy: Box<dyn ProviderPlugin> = Box::new(DummyPlugin(Arc::default()));
    let plugins = crate::runtime::plugins()
        .into_iter()
        .chain([dummy])
        .map(|plugin| (plugin.name().to_owned(), Arc::from(plugin)))
        .collect();
    let url = "https://inference.tinfoil.sh/v1";
    let chosen = crate::endpoint_plugin(&plugins, url).unwrap();
    assert_eq!(chosen.name(), "tinfoil-router");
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

/// T §4, M P8: the granted endpoints of one host are one provider pool, whatever their keys: they
/// share its limit and its slots, also after a new grant of one of them and after a revocation of
/// the other. An endpoint of another host has its own pool, also with the same key. A revocation
/// waits for no probe group of another endpoint of the pool.
#[tokio::test]
async fn the_endpoints_of_one_host_share_one_pool() {
    const SIBLING: &str = "https://api.provider.test/v2";
    const OTHER: &str = "https://moved.provider.test/v1";
    let stand = Stand::start().await;
    stand.granted().await;
    for (url, key) in [(SIBLING, "a-second-key"), (OTHER, "synthetic-user-key")] {
        assert_eq!(stand.grant(url, url, Some(key)).await, 200);
    }
    let slots = |status: &Value, field: &str| {
        [URL, SIBLING, OTHER].map(|url| status["profiles"][url]["slots"][field].as_u64())
    };
    let local = slots(&stand.status().await, "max")[2];
    // What a passed probe group of one endpoint sets.
    let profile = stand.miner.profile(URL).unwrap();
    profile.limit.store(5, Ordering::SeqCst);
    assert_eq!(
        slots(&stand.status().await, "max"),
        [Some(5), Some(5), local]
    );
    let before = local.unwrap() as usize;
    profile.limit.store(before, Ordering::SeqCst);

    stand.plugin.hold.store(true, Ordering::SeqCst);
    let group = send_probe_claim(&stand.seller, URL, MODEL, 2, 1, 1).await;
    assert_eq!(group["done"], false);
    stand.plugin.preparing.notified().await;
    let busy = slots(&stand.status().await, "busy");
    assert_eq!(busy, [Some(1), Some(1), Some(0)]);
    let revoked = stand.grant(SIBLING, SIBLING, None);
    let revoked = tokio::time::timeout(Duration::from_secs(30), revoked).await;
    assert_eq!(revoked.expect("the group runs on another endpoint"), 200);
    let group = send_probe_claim(&stand.seller, URL, MODEL, 2, 1, 1).await;
    assert_eq!(group["done"], false, "the group still runs");
    for _ in 0..2 {
        let granted = stand.grant(SIBLING, SIBLING, Some("a-third-key")).await;
        assert_eq!(granted, 200);
        let busy = slots(&stand.status().await, "busy");
        assert_eq!(busy, [Some(1), Some(1), Some(0)]);
    }
    stand.plugin.hold.store(false, Ordering::SeqCst);
    stand.plugin.release.add_permits(1);
    let group = finish_probe_claim(&stand.seller, URL, MODEL, 2, 1, 1).await;
    assert_eq!(group["ok"], true);

    profile.limit.store(5, Ordering::SeqCst);
    assert_eq!(stand.grant(URL, URL, None).await, 200);
    let max = slots(&stand.status().await, "max");
    assert_eq!(max, [None, Some(5), local]);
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
    assert_eq!(stand.receipt_status(&running[0]).await, 404);
}

/// T §10.7: "after remaining demand/commitments resolve, release completed probe receipts and
/// their retention reservations for the removed pairs": a deselected pair keeps its probe
/// receipt while one of its four counts is above zero, and loses it when all are zero. From then on
/// a tool that asks for it finds none (Test Specification, T19).
#[tokio::test]
async fn a_deselection_releases_its_probe_receipts_after_the_last_commitment() {
    let stand = Stand::start().await;
    stand.granted().await;
    let kept = stand.miner.profile(URL).unwrap().probe.lock().unwrap().kept[MODEL].clone();
    assert_eq!(kept.len(), 1);
    let held = || {
        let records = stand.miner.records.lock().unwrap();
        (records.entries.contains_key(&kept[0]), records.bytes > 0)
    };
    assert_eq!(held(), (true, true));
    let config = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),"models":{}});
    let config = config.to_string();
    assert_eq!(
        stand
            .secret("tool_data", "seller/config", config.as_bytes())
            .await,
        200
    );
    // The removal alone, before the seller reports it as applied, releases nothing.
    assert_eq!(held(), (true, true));
    let zero = json!({"requested":0,"reserved":0,"offered":0,"active":0});
    for (name, left) in [
        ("requested", (true, true)),
        ("reserved", (true, true)),
        ("offered", (true, true)),
        ("active", (true, true)),
        ("none", (false, false)),
    ] {
        let mut counts = zero.clone();
        if name != "none" {
            counts[name] = json!(1);
        }
        let seq = *stand.seq.lock().unwrap();
        let observation = json!({"sale_capacity":{"config_seq":seq,"models":{MODEL:{URL:counts}}}});
        let shown = stand
            .seller
            .put("http://miner/v1/tool/admitted")
            .json(&observation);
        assert_eq!(shown.send().await.unwrap().status(), 200, "{name}");
        assert_eq!(held(), left, "{name}");
        let shown = stand.receipt_status(&kept[0]).await;
        assert_eq!(shown, if left.0 { 200 } else { 404 }, "{name}");
    }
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
    stand.granted().await;
    assert_eq!(stand.infer().await.status(), 200);
    assert_eq!(stand.grant(URL, URL, None).await, 200);
    assert_eq!(stand.credentials(), 0);
    assert_eq!(stand.infer().await.status(), 404);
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

/// T §9.4: a replacement or a revocation that comes while an auxiliary call of the grant, the
/// discovery of its models, still runs takes effect at once and ends that grant. The old key
/// writes nothing after its first read, and after a revocation the endpoint is asked nothing more.
#[tokio::test]
async fn tm13_a_change_during_the_discovery_of_a_grant_ends_it() {
    let stand = Arc::new(Stand::start().await);
    assert_eq!(stand.config().await, 200);
    stand.apply_config().await;
    let seen = || std::mem::take(&mut *stand.seen.lock().unwrap());
    let read = |key: &str| {
        (
            "GET /v1/models HTTP/1.1".to_owned(),
            format!("Bearer {key}"),
        )
    };
    for next in [Some("synthetic-user-key-2"), None] {
        stand.plugin.hold_discovery.store(true, Ordering::SeqCst);
        let grant = |key: Option<&'static str>| {
            let stand = stand.clone();
            tokio::spawn(async move { stand.grant(URL, URL, key).await })
        };
        let first = grant(Some("synthetic-user-key"));
        stand.plugin.preparing.notified().await;
        assert_eq!(grant(next).await.unwrap(), 200);
        assert_eq!(first.await.unwrap(), 409);
        let mut reads = vec![read("synthetic-user-key")];
        reads.extend(next.map(read));
        assert_eq!(seen(), reads);
        assert_eq!(stand.credentials(), usize::from(next.is_some()));
    }
    assert_eq!(stand.status().await["profiles"][URL], Value::Null);
    stand.apply_config().await;
    assert!(!stand.infer().await.status().is_success());
    assert_eq!(seen(), []);
}

/// T §4: a public rotation of the provider's certificate keeps the endpoint: the grant stays
/// ready, its qualification stands and the next request is served over the new certificate.
#[tokio::test]
async fn t4_a_rotated_provider_certificate_keeps_the_grant_and_its_qualification() {
    let stand = Stand::start().await;
    stand.granted().await;
    let before = stand.status().await["profiles"][URL].clone();
    for (rotated, context) in [(false, [7; 32]), (true, [8; 32])] {
        if rotated {
            *stand.tls.lock().unwrap() = stand.certificates[1].clone();
        }
        let response = stand.infer_in(context).await;
        assert_eq!(response.status(), 200, "rotated {rotated}");
        let id = response.headers()["miner-request-id"].to_str().unwrap();
        let id = id.to_owned();
        response.bytes().await.unwrap();
        assert_eq!(stand.receipt(&id).await.0["certified"], true);
        let after = stand.status().await["profiles"][URL].clone();
        assert_eq!(after, before, "rotated {rotated}");
    }
}

/// M G10, T §4: a renewed certificate of the provider changes neither the provider id, which the Book
/// derives from the signed URL alone, nor the offer: the miner signs the same bytes before and after it.
#[tokio::test]
async fn g10_a_renewed_provider_certificate_leaves_the_provider_id_and_the_offer_unchanged() {
    let stand = Stand::start().await;
    stand.granted().await;
    for (path, body) in [
        ("admitted", seller_endpoints::releases(1)),
        ("keys/wallet_id", json!({"value":hex::encode([0x22; 32])})),
    ] {
        let url = format!("http://miner/v1/tool/{path}");
        let put = stand.seller.put(url).json(&body).send().await.unwrap();
        assert_eq!(put.status(), 200);
    }
    let sign = decode32(
        stand.status().await["key_manifest"]["sign"]
            .as_str()
            .unwrap(),
    );
    let key = VerifyingKey::from_bytes(&sign).unwrap();
    // The hash of the text, then the five lines of a chat model that end at 4,096 tokens and have
    // the price 1 (M G12).
    let mut rates = vec![0x55; 32];
    rates.extend([0, 5]);
    for kind in 0..5 {
        rates.extend([kind, 0, 0]);
        rates.extend(4096u32.to_be_bytes());
        rates.extend(1u64.to_be_bytes());
    }
    // Everything that G10 signs before `signed_at`; the provider is only its URL.
    let mut signed = b"tee-market/v5/offer\0".to_vec();
    signed.extend([[0x11; 32]; 2].concat());
    signed.extend([0x22; 32]);
    signed.extend(&rates);
    signed.push(URL.len() as u8);
    signed.extend(URL.as_bytes());
    signed.extend(1u32.to_be_bytes());
    signed.extend(5u128.to_be_bytes());
    signed.extend([4_102_444_800u64, 0, 0].map(u64::to_be_bytes).concat());
    let offer = json!({"book":hex::encode([0x11; 64]),"wallet_pubkey":hex::encode([0x22; 32]),
        "rates":hex::encode(&rates),"provider":URL,"model":MODEL,"add_slots":1,"slot_backing":5,
        "expires_at":4_102_444_800u64,"boost_previous_signed_at":0,
        "boost_through":0});
    let status = stand.status().await;
    let manifest = status["key_manifest"].clone();
    assert_eq!(
        manifest["tls_spki_sha256"],
        hex::encode(stand.miner.tls_identity().spki_sha256())
    );
    let answer = stand
        .seller
        .post("http://miner/v1/offer")
        .json(&offer)
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 200);
    let answer: Value = answer.json().await.unwrap();
    assert_eq!(answer.as_object().unwrap().len(), 2);
    let at = answer["signed_at"].as_u64().unwrap();
    let bytes = [&signed[..], &at.to_be_bytes()].concat();
    let signature = hex::decode(answer["offer_sig"].as_str().unwrap()).unwrap();
    let signature = Signature::from_slice(&signature).unwrap();
    key.verify_strict(&Sha256::digest(&bytes), &signature)
        .unwrap();
    let chat_count = stand.chat_requests().len();
    for (context, certificate) in [([7; 32], 0), ([8; 32], 1)] {
        *stand.tls.lock().unwrap() = stand.certificates[certificate].clone();
        let response = stand.infer_in(context).await;
        assert_eq!(response.status(), 200);
        let id = response.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        response.bytes().await.unwrap();
        assert_eq!(stand.receipt(&id).await.1.status, 1);
        let current = stand.status().await;
        assert_eq!(current["profiles"][URL], status["profiles"][URL]);
        assert_eq!(current["key_manifest"], manifest);
        let evidence: Value = stand
            .operator
            .post(format!("{}/v1/attest", stand.operator_url))
            .json(&json!({"nonce":hex::encode(context)}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            BASE64
                .decode(evidence["key_manifest"].as_str().unwrap())
                .unwrap(),
            serde_json::to_vec(&manifest).unwrap()
        );
        let id = answer["offer_sig"].as_str().unwrap();
        assert_eq!(id, hex::encode(signature.to_bytes()));
        assert_eq!(stand.chat_requests().len(), chat_count + certificate + 1);
    }
}

/// T §9.4: a revocation stops the work of the endpoint, not the accepted `config`: its bytes and
/// its `seq` stay as they were.
#[tokio::test]
async fn t9_4_a_revocation_leaves_the_accepted_config_unchanged() {
    let stand = Stand::start().await;
    stand.granted().await;
    let config = || async {
        let read = stand.seller.get("http://miner/v1/tool/data/config").send();
        let read = read.await.unwrap();
        assert_eq!(read.status(), 200);
        let seq = read.headers()["miner-seq"].clone();
        (seq, read.bytes().await.unwrap())
    };
    let (accepted, seq) = (
        config().await,
        stand.status().await["tool_data"]["seller"].clone(),
    );
    assert_eq!(stand.grant(URL, URL, None).await, 200);
    let status = stand.status().await;
    assert!(status["profiles"].get(URL).is_none());
    assert_eq!(status["tool_data"]["seller"], seq);
    assert_eq!(config().await, accepted);
}

/// T §21: a request of the seller program supplies neither a provider credential nor an
/// endpoint. Its own credential headers never reach the provider, which sees only the owner's key;
/// a credential or an endpoint in the query is refused and nothing is sent.
#[tokio::test]
async fn t21_a_seller_request_supplies_no_credential_and_no_endpoint() {
    let stand = Stand::start().await;
    stand.granted().await;
    stand.seen.lock().unwrap().clear();
    let send = |extra: &str, context: u8| {
        stand
            .seller
            .post(format!(
                "http://miner/v1/infer?profile={}&model={}&context={}&stream=true{extra}",
                encoded(URL),
                encoded(MODEL),
                hex::encode([context; 32])
            ))
            .header("authorization", "Bearer seller-own-key")
            .header("x-api-key", "seller-own-key")
            .header("api-key", "seller-own-key")
            .json(&json!({"messages":[{"role":"user","content":"OK"}],"max_tokens":16}))
            .send()
    };
    for (index, extra) in [
        "&api_key=seller-own-key",
        "&base_url=https://moved.provider.test/v1",
    ]
    .into_iter()
    .enumerate()
    {
        infer_refusal(send(extra, index as u8).await.unwrap(), 400, "malformed").await;
        assert!(stand.seen.lock().unwrap().is_empty(), "{extra}");
    }
    let served = send("", 9).await.unwrap();
    assert_eq!(served.status(), 200);
    served.bytes().await.unwrap();
    assert_eq!(
        *stand.seen.lock().unwrap(),
        [(
            "POST /v1/chat/completions HTTP/1.1".to_owned(),
            "Bearer synthetic-user-key".to_owned()
        )]
    );
}

/// T §10.9: a new grant changes the actual route of the endpoint, so its model is unqualified
/// until a new probe passes over that route.
#[tokio::test]
async fn t10_9_a_new_grant_is_unqualified_until_its_own_probe() {
    let stand = Stand::start().await;
    stand.granted().await;
    let qualified = || {
        let profile = stand.miner.profile(URL).unwrap();
        let probe = profile.probe.lock().unwrap();
        probe.qualified.contains(MODEL)
    };
    assert!(qualified());
    stand.seen.lock().unwrap().clear();
    assert_eq!(stand.grant(URL, URL, Some("synthetic-next-key")).await, 200);
    assert!(!qualified());
    let probe = &stand.status().await["profiles"][URL]["probe"];
    assert!(probe.get(MODEL).is_none(), "{probe}");
    let claim = finish_probe_claim(&stand.seller, URL, MODEL, 2, 1, 1).await;
    assert_eq!(claim["ok"], true);
    assert!(qualified());
    // The models are discovered and the probe is sent with the new key.
    let with_next_key = |line: &str| (line.to_owned(), "Bearer synthetic-next-key".to_owned());
    assert_eq!(
        *stand.seen.lock().unwrap(),
        [
            with_next_key("GET /v1/models HTTP/1.1"),
            with_next_key("POST /v1/chat/completions HTTP/1.1"),
        ]
    );
}

/// T §§9.4, 10.9: a pair that comes back after its revocation starts unknown: neither its old probe
/// result nor its old claim qualifies it.
#[tokio::test]
async fn t10_9_a_pair_added_again_does_not_revive_its_old_probe() {
    let stand = Stand::start().await;
    stand.granted().await;
    assert_eq!(stand.grant(URL, URL, None).await, 200);
    assert_eq!(stand.grant(URL, URL, Some("synthetic-next-key")).await, 200);
    let probe = &stand.status().await["profiles"][URL]["probe"];
    assert!(probe.get(MODEL).is_none(), "{probe}");
    let old = send_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await;
    assert_eq!(old, json!({"id":1,"done":true,"ok":false}));
    let profile = stand.miner.profile(URL).unwrap();
    assert!(!profile.probe.lock().unwrap().qualified.contains(MODEL));
    assert!(stand.chat_requests().len() == 1, "only the first probe");
    let answer = finish_probe_claim(&stand.seller, URL, MODEL, 2, 1, 1).await;
    assert_eq!(answer["ok"], true);
}

#[tokio::test]
async fn a_failed_refresh_of_the_second_endpoint_cannot_change_the_first_one() {
    let stand = Stand::start().await;
    stand.granted().await;
    let other = format!("https://{OTHER_HOST}/v1");
    assert_eq!(
        stand.grant(&other, &other, Some("user-credential")).await,
        200
    );
    let status = stand.status().await;
    let first = status["profiles"][URL].clone();
    assert_eq!(first["ready"], true);
    assert_eq!(first["models"], json!([MODEL, UNSELECTED, "provider/text"]));
    assert_eq!(
        first["context_lengths"],
        json!({MODEL:8192,UNSELECTED:null,"provider/text":null})
    );
    assert_eq!(
        stand
            .grant(&other, &other, Some("unavailable-catalog"))
            .await,
        502
    );
    let next = stand.status().await;
    assert_eq!(next["profiles"][URL], first);
    assert_eq!(next["last_seq"], status["last_seq"]);
    assert_eq!(next["profiles"][&other], status["profiles"][&other]);
}

#[tokio::test]
async fn discovery_failure_leaves_the_other_endpoint_ready() {
    let stand = Stand::start().await;
    stand.granted().await;
    let other = format!("https://{OTHER_HOST}/v1");
    assert_eq!(
        stand
            .grant(&other, &other, Some("unavailable-catalog"))
            .await,
        502
    );
    let status = stand.status().await;
    let profiles = status["profiles"].as_object().unwrap();
    assert_eq!(profiles.len(), 1);
    let ready = &profiles[URL];
    assert_eq!(ready["ready"], true);
    assert_eq!(ready["key_origin"], "operator");
    for name in ["key_id", "region", "data_policy"] {
        assert_eq!(ready.get(name), Some(&Value::Null));
    }
    assert_eq!(ready["models"], json!([MODEL, UNSELECTED, "provider/text"]));
    assert_eq!(
        ready["context_lengths"],
        json!({MODEL:8192,UNSELECTED:null,"provider/text":null})
    );
    assert!(profiles.get(&other).is_none());
}

#[tokio::test]
async fn one_hour_without_configuration_makes_only_the_catalog_request() {
    let stand = Stand::start().await;
    assert_eq!(stand.grant(URL, URL, Some("user-hour")).await, 200);
    let discovery = stand.seen.lock().unwrap().clone();
    assert_eq!(discovery.len(), 1);
    assert_eq!(&discovery[0].0, "GET /v1/models HTTP/1.1");
    assert_eq!(&discovery[0].1, "Bearer user-hour");
    tokio::time::pause();
    for _ in 0..60 {
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
    let status = stand.status().await;
    assert_eq!(status["profiles"][URL]["ready"], true);
    assert!(status["sale_capacity"].is_null());
    assert_eq!(*stand.seen.lock().unwrap(), discovery);
}

#[tokio::test]
async fn refused_grant_members_preserve_the_valid_key_and_route() {
    let stand = Stand::start().await;
    stand.granted().await;
    let status = stand.status().await;
    let original = &status["profiles"][URL];
    let calls = stand.credentials();
    for field in ["region", "data_policy", "request_overrides"] {
        let mut grant = json!({"base_url":URL,"api_key":"replacement"});
        grant[field] = match field {
            "region" => json!("other"),
            "data_policy" => json!("deny"),
            _ => json!({"model":"other-model"}),
        };
        assert_eq!(
            stand
                .secret("provider_credential", URL, grant.to_string().as_bytes())
                .await,
            400
        );
        let fresh = stand.status().await;
        assert_eq!(fresh["profiles"][URL], *original);
        assert_eq!(fresh["last_seq"], status["last_seq"]);
        assert_eq!(stand.credentials(), calls);
    }
    let response = stand.infer().await;
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
    let chats = stand.chat_requests();
    assert_eq!(chats.len(), 2);
    assert_eq!(chats.last().unwrap().1, "Bearer synthetic-user-key");
}

#[tokio::test]
async fn refusal_timeout_and_extra_grant_member_cannot_consume_the_operator_sequence() {
    let stand = Stand::start().await;
    stand.granted().await;
    let status = stand.status().await;
    let original = &status["profiles"][URL];
    let mut unexpected = json!({"base_url":URL,"api_key":"disabled"});
    unexpected["unknown"] = json!(true);
    assert_eq!(
        stand
            .secret(
                "provider_credential",
                URL,
                unexpected.to_string().as_bytes()
            )
            .await,
        400
    );
    assert_eq!(stand.status().await["last_seq"], status["last_seq"]);
    let absent = Stand::start().await;
    let (response_status, error) = absent
        .secret_reply(
            "provider_credential",
            URL,
            json!({"base_url":URL,"api_key":"synthetic-rejected"})
                .to_string()
                .as_bytes(),
        )
        .await;
    assert_eq!(response_status, 502);
    assert_eq!(error["error"]["code"], "provider_error");
    assert!(absent.status().await["profiles"].get(URL).is_none());
    for (credential, code) in [("synthetic-rejected", 502), ("silent-catalog", 502)] {
        let answer = super::router::on_test_clock(stand.grant(URL, URL, Some(credential))).await;
        assert_eq!(answer, code);
        let fresh = stand.status().await;
        assert_eq!(fresh["profiles"][URL], *original);
        assert_eq!(fresh["last_seq"], status["last_seq"]);
    }
    let output = stand.infer().await;
    assert_eq!(output.status(), 200);
    output.bytes().await.unwrap();
    assert_eq!(
        stand.chat_requests().last().unwrap().1,
        "Bearer synthetic-user-key"
    );
}

#[tokio::test]
async fn discovery_checks_the_certificate_before_sending_the_credential() {
    let stand = Stand::start().await;
    let grant = async |target: &str, url: &str, key: Value| {
        let data = json!({"base_url":url,"api_key":key}).to_string();
        stand
            .secret_reply("provider_credential", target, data.as_bytes())
            .await
    };
    let other = format!("https://{OTHER_HOST}/v1");
    assert_eq!(stand.grant(&other, &other, Some("independent")).await, 200);
    let status = stand.status().await;
    let peer = &status["profiles"][&other];
    let (status, answer) = grant(URL, URL, json!("catalog-success")).await;
    assert_eq!(status, 200);
    assert_eq!(
        answer,
        json!({"seq":2,"key_origin":"operator","key_id":null})
    );
    let activated = stand.status().await;
    let profile = &activated["profiles"][URL];
    assert!(profile["models"]
        .as_array()
        .unwrap()
        .contains(&json!(MODEL)));
    assert_eq!(profile["ready"], true);
    assert_eq!(activated["profiles"][&other], *peer);
    let calls = stand.seen.lock().unwrap().clone();
    assert_eq!(calls.len(), 2);
    assert!(calls
        .iter()
        .all(|(line, _)| line == "GET /v1/models HTTP/1.1"));
    let (status, answer) = grant(URL, &other, json!("must-not-move")).await;
    assert_eq!(status, 400);
    assert_eq!(answer["error"]["code"], "bad_secret");
    let wrong = "https://wrong-name.provider.test/v1";
    let (status, answer) = grant(wrong, wrong, json!("must-never-leave")).await;
    assert_eq!(status, 502);
    assert_eq!(answer["error"]["code"], "provider_error");
    assert_eq!(*stand.seen.lock().unwrap(), calls);
    let (status, answer) = grant(URL, URL, Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(answer, json!({"seq":5}));
    let latest = stand.status().await;
    assert!(latest["profiles"].get(URL).is_none());
    assert_eq!(latest["profiles"][&other], *peer);
    assert_eq!(*stand.seen.lock().unwrap(), calls);
}

#[tokio::test]
async fn the_later_of_simultaneous_grants_is_the_active_one() {
    let s = Stand::start().await;
    s.granted().await;
    let base = s.status().await["last_seq"].as_u64().unwrap();
    s.plugin.hold_discovery.store(true, Ordering::SeqCst);
    let first = s.grant(URL, URL, Some("rotated-first"));
    let second = s.grant(URL, URL, Some("rotated-second"));
    tokio::pin!(first, second);
    tokio::select! {
        result=&mut first=>panic!("discovery did not wait: {result}"),
        ()=s.plugin.preparing.notified()=>{}
    }
    let count = s.seen.lock().unwrap().len();
    let (first, second) = tokio::join!(&mut first, &mut second);
    assert_eq!((first, second), (409, 200));
    assert_eq!(s.status().await["last_seq"], base + 2);
    let seen = s.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), count + 1);
    assert_eq!(seen[count].1, "Bearer rotated-second");
    let before = s.chat_requests().len();
    let claim = finish_probe_claim(&s.seller, URL, MODEL, 21, 1, 1).await;
    assert_eq!(claim["ok"], true);
    assert_eq!(s.chat_requests().len(), before + 1);
    assert_eq!(s.chat_requests().last().unwrap().1, "Bearer rotated-second");
}

#[tokio::test]
async fn a_discovery_redirect_makes_no_connection_to_the_second_origin() {
    let stand = Stand::start().await;
    assert_eq!(stand.grant(URL, URL, Some("jump-token")).await, 502);
    assert_eq!(stand.accepted_secondary.load(Ordering::SeqCst), 0);
    assert_eq!(stand.seen.lock().unwrap().len(), 1);
    let moved = format!("https://{HOST}/v2");
    let payload = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
      "models":{MODEL:{moved.clone():{"prices":[1,1,1],"deals":1}}}});
    assert_eq!(
        stand
            .secret("tool_data", "seller/config", payload.to_string().as_bytes())
            .await,
        200
    );
    let view = stand.status().await;
    assert!(view["profiles"].get(&moved).is_none());
    assert_eq!(stand.accepted_secondary.load(Ordering::SeqCst), 0);
    assert_eq!(stand.seen.lock().unwrap().len(), 1);
    let other = format!("https://{OTHER_HOST}/v1");
    assert_eq!(stand.grant(&other, &other, Some("own-user-key")).await, 200);
    assert_eq!(stand.accepted_secondary.load(Ordering::SeqCst), 1);
    assert_eq!(
        stand.seen.lock().unwrap().last().unwrap().1,
        "Bearer own-user-key"
    );
}

#[tokio::test]
async fn the_status_keeps_the_visible_catalog_ids_and_cuts_a_longer_one() {
    let stand = Stand::start().await;
    assert_eq!(stand.grant(URL, URL, Some("catalog-boundaries")).await, 200);
    let status = stand.status().await;
    assert_eq!(
        status["profiles"][URL]["models"],
        json!(["m", "x".repeat(128), "y".repeat(128)]),
        "the two that share a market name are not offered (K1)"
    );
    assert_eq!(stand.seen.lock().unwrap().len(), 1);
    let models = json!({"m":{URL:{"prices":[1,1,1],"deals":1}},"x".repeat(128):{URL:{"prices":[1,1,1],"deals":1}},"y".repeat(129):{URL:{"prices":[1,1,1],"deals":1}}});
    let config =
        json!({"address":"seller.example:8701","cache_key":"41".repeat(32),"models":models});
    assert_eq!(
        stand
            .secret("tool_data", "seller/config", config.to_string().as_bytes())
            .await,
        200
    );
    stand.apply_config().await;
    // K1: the provider gets the whole name of the third model.
    let whole = "y".repeat(129);
    for (i, (name, answer)) in [
        ("m".to_owned(), "m-2026-01"),
        ("x".repeat(128), "another"),
        ("y".repeat(128), &whole),
    ]
    .into_iter()
    .enumerate()
    {
        let probe = finish_probe_claim(&stand.seller, URL, &name, i as u64 + 1, 1, 1).await;
        assert_eq!(probe["ok"], true, "{probe}");
        let response = stand
            .seller
            .post(format!(
                "http://miner/v1/infer?profile={}&model={}&context={}&stream=true",
                encoded(URL),
                encoded(&name),
                hex::encode([i as u8; 32])
            ))
            .json(&json!({"messages":[]}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let id = response.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        response.bytes().await.unwrap();
        let (receipt, cert) = stand.receipt(&id).await;
        assert_eq!(receipt["model_reported"], answer);
        assert_eq!(receipt["certified"], answer == whole);
        assert_eq!(cert.status == 1, answer == whole);
    }
}

#[tokio::test]
async fn the_granted_adapter_pins_both_wire_forms_and_certifies_the_returned_counts() {
    let stand = Stand::start().await;
    assert_eq!(stand.config().await, 200);
    stand.apply_config().await;
    assert_eq!(stand.grant(URL, URL, Some("wire-test")).await, 200);
    let status = stand.status().await;
    assert_eq!(
        status["profiles"][URL]["models"],
        json!([MODEL, UNSELECTED, "provider/text"])
    );
    assert_eq!(
        finish_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await["ok"],
        true
    );
    for stream in [true, false] {
        let response = stand
            .seller
            .post(format!(
                "http://miner/v1/infer?profile={}&model={}&context={}&stream={stream}",
                encoded(URL),
                encoded(MODEL),
                hex::encode([u8::from(stream); 32])
            ))
            .json(&json!({"messages":[],"n":3,"stream_options":{"include_usage":false}}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let id = response.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        let text = response.text().await.unwrap();
        assert_eq!(text.starts_with("data:"), stream);
        let (receipt, cert) = stand.receipt(&id).await;
        assert_eq!(receipt["stream"], stream);
        assert_eq!(receipt["upstream_id"], "wire-answer");
        assert_eq!(receipt["model_reported"], MODEL);
        assert_eq!(
            (cert.status, cert.input, cert.cached, cert.output),
            (1, 7, 2, 3)
        );
    }
    let log = stand.seen.lock().unwrap();
    let paths: Vec<_> = log
        .iter()
        .map(|(line, auth)| {
            assert_eq!(auth, "Bearer wire-test");
            line.as_str()
        })
        .collect();
    assert_eq!(
        paths,
        [
            "GET /v1/models HTTP/1.1",
            "POST /v1/chat/completions HTTP/1.1",
            "POST /v1/chat/completions HTTP/1.1",
            "POST /v1/chat/completions HTTP/1.1"
        ]
    );
}

#[tokio::test]
async fn five_bad_probe_replies_leave_the_pair_unqualified() {
    for fault in ["refused", "model", "absent", "late", "slow"] {
        let stand = Stand::start().await;
        assert_eq!(stand.config().await, 200);
        stand.apply_config().await;
        assert_eq!(
            stand.grant(URL, URL, Some(&format!("probe-{fault}"))).await,
            200
        );
        assert!(stand.chat_requests().is_empty());
        let result = finish_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await;
        assert_eq!(result["ok"], false, "{fault} {result}");
        let status = stand.status().await;
        let pair = &status["profiles"][URL]["probe"][MODEL];
        assert_eq!(pair["ok"], false, "{fault} {pair}");
        let (receipt, cert) = stand.receipt(pair["request_id"].as_str().unwrap()).await;
        assert_eq!(cert.status, 2);
        assert_eq!(receipt["tool"], Value::Null);
        if fault == "slow" {
            assert_eq!(cert.output, 9);
            assert!((1000..1200).contains(&cert.generation_ms));
        }
        assert!(!stand
            .miner
            .profile(URL)
            .unwrap()
            .probe
            .lock()
            .unwrap()
            .qualified
            .contains(MODEL));
        let sent = stand.plugin.probe_bodies.lock().unwrap();
        assert_eq!(sent.len(), 1, "{fault}");
        assert_eq!(sent[0]["tools"], Value::Null);
        assert_eq!(sent[0]["tool_choice"], Value::Null);
        assert_eq!(sent[0]["messages"], crate::probe_tasks::task(0).messages);
        assert_eq!(sent[0]["max_tokens"], 200);
    }
}

#[tokio::test]
async fn changing_the_grant_stops_waiting_work_without_rebilling_a_delivered_call() {
    for next in [Some("synthetic-next-key"), None] {
        let stand = Arc::new(Stand::start().await);
        assert_eq!(stand.config().await, 200);
        stand.apply_config().await;
        assert_eq!(stand.grant(URL, URL, Some("delayed-end")).await, 200);
        assert_eq!(
            finish_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await["ok"],
            true
        );
        stand
            .miner
            .profile(URL)
            .unwrap()
            .limit
            .store(3, Ordering::SeqCst);
        let sent = stand.chat_requests().len();
        let done = stand.infer_in([7; 32]).await;
        let completed = done.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        done.bytes().await.unwrap();
        let paid = stand.receipt(&completed).await.0;
        assert_eq!(paid["certified"], true);
        stand.open.store(true, Ordering::SeqCst);
        let mut running = stand.infer_in([8; 32]).await;
        let current = running.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(String::from_utf8_lossy(&running.chunk().await.unwrap().unwrap()).contains("OK"));
        stand.plugin.hold.store(true, Ordering::SeqCst);
        let queued = tokio::spawn({
            let stand = stand.clone();
            async move { stand.infer_in([9; 32]).await }
        });
        stand.plugin.preparing.notified().await;
        assert_eq!(stand.grant(URL, URL, next).await, 200);
        stand.plugin.release.add_permits(1);
        if next.is_some() {
            stand.open.store(false, Ordering::SeqCst);
        }
        let response = queued.await.unwrap();
        infer_failure(response, 502, "provider_error").await;
        let rest = running.bytes().await.unwrap();
        let (receipt, cert) = stand.receipt(&current).await;
        if next.is_some() {
            assert_eq!(receipt["certified"], true);
            assert_eq!((cert.status, cert.input, cert.output), (1, 5, 1));
            assert!(!String::from_utf8_lossy(&rest).contains("provider_error"));
        } else {
            assert!(String::from_utf8_lossy(&rest).contains("provider_error"));
            assert_eq!(receipt["certified"], false);
            assert_eq!(cert.status, 5);
        }
        assert_eq!(stand.receipt(&completed).await.0, paid);
        assert_eq!(stand.chat_requests().len(), sent + 2);
        assert_eq!(stand.accepted_secondary.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn a_discovery_without_a_live_session_has_no_route_and_no_receipt() {
    let stand = Stand::start().await;
    stand.granted().await;
    let profile = stand.miner.profile(URL).unwrap();
    assert!(profile.session.write().unwrap().take().is_some());
    let before = stand.seen.lock().unwrap().clone();
    let kept = stand.miner.records.lock().unwrap().entries.len();
    let report = stand
        .operator
        .get(format!(
            "{}/v1/purchase-report?profile={}",
            stand.operator_url,
            encoded(URL)
        ))
        .send()
        .await
        .unwrap();
    assert!(!report.headers().contains_key("miner-request-id"));
    assert_error(report, 503, "not_ready").await;
    let infer = stand.infer().await;
    assert!(!infer.headers().contains_key("miner-request-id"));
    assert_error(infer, 503, "not_ready").await;
    assert_eq!(stand.miner.records.lock().unwrap().entries.len(), kept);
    assert_eq!(*stand.seen.lock().unwrap(), before);
}

#[tokio::test]
async fn the_catalog_sees_the_key_only_after_an_accepted_tls_version_and_chain() {
    for (version, expired, trust, code) in [
        (&rustls::version::TLS12, false, true, 200),
        (&rustls::version::TLS13, false, true, 200),
        (&rustls::version::TLS13, true, true, 502),
        (&rustls::version::TLS12, false, false, 502),
    ] {
        let stand = Stand::with_tls(
            br#"{"v":1,"profiles":{}}"#,
            |plugin| vec![Box::new(Held(plugin))],
            Some(version),
            expired,
            trust,
        )
        .await;
        let credential = json!({"base_url":URL,"api_key":"synthetic-catalog"});
        let (actual, reply) = stand
            .secret_reply(
                "provider_credential",
                URL,
                credential.to_string().as_bytes(),
            )
            .await;
        assert_eq!(actual, code);
        let seen = stand.seen.lock().unwrap();
        if code == 200 {
            assert_eq!(
                seen.as_slice(),
                [(
                    "GET /v1/models HTTP/1.1".to_string(),
                    "Bearer synthetic-catalog".to_string()
                )]
            );
        } else {
            assert_eq!(reply["error"]["code"], "provider_error");
            assert!(seen.is_empty());
        }
    }
}

#[tokio::test]
async fn a_cached_model_alias_is_not_certified_by_the_shared_adapter() {
    let stand = Stand::start().await;
    assert_eq!(stand.config().await, 200);
    stand.apply_config().await;
    assert_eq!(stand.grant(URL, URL, Some("cache-marker")).await, 200);
    assert_eq!(
        finish_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await["ok"],
        true
    );
    let response = stand.infer().await;
    assert_eq!(response.status(), 200);
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    response.bytes().await.unwrap();
    let (receipt, cert) = stand.receipt(&id).await;
    assert_eq!(receipt["model_reported"], "gateway/cached");
    assert_eq!(receipt["upstream_id"], "cached-id");
    assert_eq!(receipt["certified"], false);
    assert_ne!(cert.status, 1);
}

#[tokio::test]
async fn only_the_shared_probe_supplies_the_two_hundred_token_limit() {
    for unlimited in [false, true] {
        let stand = Stand::start().await;
        stand
            .plugin
            .unlimited_probe
            .store(unlimited, Ordering::SeqCst);
        stand.granted().await;
        let sent = stand.plugin.probe_bodies.lock().unwrap();
        assert_eq!(sent.len(), 1);
        let body = &sent[0];
        assert_eq!(body["messages"], crate::probe_tasks::task(0).messages);
        if unlimited {
            assert!(body.get("max_tokens").is_none());
            assert_eq!(body["top_p"], 0.75);
        } else {
            assert_eq!(body["max_tokens"], 200);
        }
    }
}

#[tokio::test]
async fn one_measured_adapter_qualifies_and_serves_two_independent_grants() {
    let stand = Stand::start().await;
    let other = format!("https://{OTHER_HOST}/v1");
    let config = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
 "models":{MODEL:{URL:{"prices":[1,1,1],"deals":1},other.clone():{"prices":[1,1,1],"deals":1}}}});
    assert_eq!(
        stand
            .secret("tool_data", "seller/config", config.to_string().as_bytes())
            .await,
        200
    );
    stand.apply_config().await;
    for (endpoint, key) in [
        (URL, "primary-fixture"),
        (other.as_str(), "secondary-fixture"),
    ] {
        assert_eq!(stand.grant(endpoint, endpoint, Some(key)).await, 200);
    }
    for (number, endpoint) in [URL, other.as_str()].into_iter().enumerate() {
        let claim = finish_probe_claim(&stand.seller, endpoint, MODEL, 1, 1, 1).await;
        assert_eq!(claim["ok"], true);
        let response = stand
            .seller
            .post(format!(
                "http://miner/v1/infer?profile={}&model={}&context={}&stream=true",
                encoded(endpoint),
                encoded(MODEL),
                hex::encode([number as u8; 32])
            ))
            .json(&json!({"messages":[{"role":"user","content":"OK"}],"max_tokens":16}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let id = response.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_string();
        assert!(!response.bytes().await.unwrap().is_empty());
        let (receipt, cert) = stand.receipt(&id).await;
        assert_eq!(receipt["profile"], endpoint);
        assert_eq!(cert.status, 1);
    }
    let calls = stand.chat_requests();
    assert_eq!(calls.len(), 4);
    for key in ["primary-fixture", "secondary-fixture"] {
        assert_eq!(
            calls
                .iter()
                .filter(|(_, token)| *token == format!("Bearer {key}"))
                .count(),
            2
        );
    }
}

impl Stand {
    /// The same miner after a restart: its sealed keys, owner and grants.
    fn restarted(&self) -> Arc<Miner> {
        let [sign, kem, tls] = crate::seal::miner_secrets(&self.miner);
        let state = crate::seal::State {
            sign,
            kem,
            tls,
            sign_mark: 0,
            identity: self.miner.identity.read().unwrap().clone(),
            keys_left: Default::default(),
        };
        let client = self.provider.clone();
        let miner = Miner::build(
            br#"{"v":1,"profiles":{}}"#,
            vec!["seller".into()],
            vec![Box::new(OpenAiCompatible)],
            Arc::new(MockAttestor::default()),
            move |profile, sign| Origins::with_client(profile, sign, client.clone()),
            crate::Seed {
                restored: Some(Box::new(state)),
                ..crate::Seed::default()
            },
        )
        .unwrap();
        // Section 6.1: nothing is activated before the first chain view of this start.
        miner.views.send_modify(|seq| *seq += 1);
        miner
    }
}

/// Waits until the restored grant of `url` serves its models again, without
/// any request of the seller: the seller sends none for a grant that is not ready.
async fn ready(miner: &Arc<Miner>, url: &str, case: &str) {
    tokio::time::timeout(Duration::from_secs(40), async {
        while miner.status()["profiles"][url]["ready"] != true {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the grant never came back after {case}"));
    assert!(miner
        .profile(url)
        .unwrap()
        .model_names()
        .contains(&MODEL.to_owned()));
}

/// Technical section 6.1, restore: a discovery without an answer is repeated
/// until the provider answers; the other endpoints do not wait for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_grant_repeats_its_discovery_until_the_provider_answers() {
    const SECOND: &str = "https://moved.provider.test/v1";
    let stand = Arc::new(Stand::start().await);
    assert_eq!(stand.grant(URL, URL, Some("first-key")).await, 200);
    assert_eq!(stand.grant(SECOND, SECOND, Some("second-key")).await, 200);
    for (refusal, count) in [
        (Refusal::Status(502), 1),
        (Refusal::Status(429), 1),
        (Refusal::Broken, 1),
        (Refusal::Status(503), 3),
    ] {
        for key in ["first-key", "second-key"] {
            let refusals = std::iter::repeat_n((key, refusal), count);
            stand.refusals.lock().unwrap().extend(refusals);
        }
        let miner = stand.restarted();
        let case = format!("{count} times {refusal:?}");
        tokio::join!(ready(&miner, URL, &case), ready(&miner, SECOND, &case));
        assert!(stand.refusals.lock().unwrap().is_empty());
        miner.shutdown();
    }
    // One silent provider does not hold the other grant back, in either order.
    for (silent, other) in [("first-key", SECOND), ("second-key", URL)] {
        stand
            .refusals
            .lock()
            .unwrap()
            .push_back((silent, Refusal::Silent));
        let miner = stand.restarted();
        let waited = ready(&miner, other, "a silent other provider");
        tokio::time::timeout(Duration::from_secs(5), waited)
            .await
            .expect("one silent provider held the other grant back");
        miner.shutdown();
    }
}

/// Technical section 9.4: a refused key is definite; it is not sent again and
/// again.
#[tokio::test]
async fn a_restored_grant_with_a_refused_key_is_not_repeated() {
    let stand = Stand::start().await;
    assert_eq!(stand.grant(URL, URL, Some("first-key")).await, 200);
    let asked = || stand.seen.lock().unwrap().len();
    let before = asked();
    for _ in 0..2 {
        let refusal = ("first-key", Refusal::Status(401));
        stand.refusals.lock().unwrap().push_back(refusal);
    }
    let miner = stand.restarted();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(asked(), before + 1);
    assert_eq!(miner.status()["profiles"][URL]["ready"], false);
}

/// Technical section 10.6: a provider request without an answer ends only that
/// request, with its certificate; the next one is served.
#[tokio::test]
async fn an_unanswered_provider_request_ends_only_itself() {
    let stand = Stand::start().await;
    stand.granted().await;
    for refusal in [Refusal::Status(502), Refusal::Status(429), Refusal::Broken] {
        let entry = ("synthetic-user-key", refusal);
        stand.refusals.lock().unwrap().push_back(entry);
        let response = stand.infer().await;
        assert_ne!(response.status(), 200, "{refusal:?}");
        let id = response.headers()["miner-request-id"].to_str().unwrap();
        let (receipt, _) = stand.receipt(id).await;
        assert_eq!(receipt["certified"], false, "{refusal:?}");
        let served = stand.infer().await;
        assert_eq!(served.status(), 200, "after {refusal:?}");
        let id = served.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        served.bytes().await.unwrap();
        assert_eq!(stand.receipt(&id).await.0["certified"], true);
    }
}

/// Technical sections 9.4 and 10.9: a grant and a probe whose provider request
/// got no answer change nothing for good; the same step again succeeds.
#[tokio::test]
async fn an_unanswered_grant_or_probe_succeeds_when_it_is_made_again() {
    for refusal in [Refusal::Status(502), Refusal::Status(429), Refusal::Broken] {
        let stand = Stand::start().await;
        let refuse = || {
            let entry = ("synthetic-user-key", refusal);
            stand.refusals.lock().unwrap().push_back(entry);
        };
        assert_eq!(stand.config().await, 200);
        stand.apply_config().await;
        refuse();
        let grant = || stand.grant(URL, URL, Some("synthetic-user-key"));
        assert_eq!(grant().await, 502, "{refusal:?}");
        assert_eq!(grant().await, 200, "{refusal:?}");
        refuse();
        let probe = |id| finish_probe_claim(&stand.seller, URL, MODEL, id, 1, 1);
        assert_eq!(probe(1).await["ok"], false, "{refusal:?}");
        assert_eq!(probe(2).await["ok"], true, "{refusal:?}");
        assert_eq!(stand.infer().await.status(), 200, "{refusal:?}");
    }
}
/// T section 9.4: while a provider does not answer a grant, every other secret of the operator is decided.
/// A later grant or revocation of the same endpoint ends the silent one with `409 stale_seq`; a
/// grant of another endpoint and `seller/config` do not.
#[tokio::test]
async fn a_silent_provider_holds_only_its_own_grant() {
    const SECOND: &str = "https://moved.provider.test/v1";
    for revoked in [false, true] {
        let stand = Stand::start().await;
        let silent = ("first-key", Refusal::Silent);
        stand.refusals.lock().unwrap().extend([silent; 8]);
        let first = stand.grant(URL, URL, Some("first-key"));
        let later = async {
            while stand.seen.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(stand.grant(SECOND, SECOND, Some("other-key")).await, 200);
            assert_eq!(stand.config().await, 200);
            assert_eq!(stand.status().await["last_seq"], 3);
            let key = (!revoked).then_some("second-key");
            assert_eq!(stand.grant(URL, URL, key).await, 200);
        };
        let all = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(first, later)
        });
        let (first, ()) = all.await.expect("a silent provider held another secret");
        assert_eq!(first, 409);
        let status = stand.status().await;
        assert_eq!(status["last_seq"], 4);
        assert_eq!(status["profiles"][SECOND]["ready"], true);
        if revoked {
            assert!(status["profiles"][URL].is_null());
        } else {
            assert_eq!(status["profiles"][URL]["ready"], true);
        }
        assert_eq!(stand.credentials(), if revoked { 1 } else { 2 });
    }
}

/// T section 9.4: a grant whose provider answers late is accepted under its own `seq`, which takes
/// nothing back from a later secret.
#[tokio::test]
async fn a_late_grant_keeps_the_later_sequence() {
    let stand = Stand::start().await;
    let late = ("first-key", Refusal::Late);
    stand.refusals.lock().unwrap().push_back(late);
    let first = stand.grant(URL, URL, Some("first-key"));
    let later = async {
        while stand.seen.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(stand.config().await, 200);
        assert_eq!(stand.status().await["last_seq"], 2);
        assert!(stand.status().await["profiles"][URL].is_null());
    };
    let (first, ()) = tokio::join!(first, later);
    assert_eq!(first, 200);
    let status = stand.status().await;
    assert_eq!(status["last_seq"], 2);
    assert_eq!(status["profiles"][URL]["ready"], true);
}

/// T sections 9.4 and 14: a restarted operator program goes on from the status' `last_seq`, so its next
/// secret has the `seq` of a grant that a silent provider still holds open. That secret is
/// decided at once, and its acceptance ends the open grant with `409 stale_seq`.
#[tokio::test]
async fn a_secret_with_the_sequence_of_an_open_grant_does_not_wait_for_it() {
    for next in ["seller/config", "a new key", "a revocation"] {
        let stand = Stand::start().await;
        let silent = ("first-key", Refusal::Silent);
        stand.refusals.lock().unwrap().extend([silent; 8]);
        let first = stand.grant(URL, URL, Some("first-key"));
        let later = async {
            while stand.seen.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let last = stand.status().await["last_seq"].as_u64().unwrap();
            *stand.seq.lock().unwrap() = last;
            let answer = match next {
                "seller/config" => stand.config().await,
                "a new key" => stand.grant(URL, URL, Some("second-key")).await,
                _ => stand.grant(URL, URL, None).await,
            };
            assert_eq!(answer, 200, "{next}");
        };
        let all = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(first, later)
        });
        let (first, ()) = all.await.expect("a silent provider held another secret");
        assert_eq!(first, 409, "{next}");
        let status = stand.status().await;
        assert_eq!(status["last_seq"], 1, "{next}");
        let ready = status["profiles"][URL]["ready"] == true;
        assert_eq!(ready, next == "a new key", "{next}");
        assert_eq!(stand.config().await, 200, "{next}");
    }
}

/// T section 9.4: a refused grant takes no `seq`, so it does not end an open grant with its `seq`.
#[tokio::test]
async fn a_refused_grant_leaves_an_open_one_with_its_sequence() {
    let stand = Stand::start().await;
    let refusals = [
        ("first-key", Refusal::Late),
        ("wrong-key", Refusal::Status(401)),
    ];
    stand.refusals.lock().unwrap().extend(refusals);
    let first = stand.grant(URL, URL, Some("first-key"));
    let later = async {
        while stand.seen.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        *stand.seq.lock().unwrap() = 0;
        assert_ne!(stand.grant(URL, URL, Some("wrong-key")).await, 200);
        assert_eq!(stand.status().await["last_seq"], 0);
    };
    let (first, ()) = tokio::join!(first, later);
    assert_eq!(first, 200);
    let status = stand.status().await;
    assert_eq!(status["last_seq"], 1);
    assert_eq!(status["profiles"][URL]["ready"], true);
}

/// T section 10.6 step 1: after a restart whose provider stays silent, a request of an open deal gets
/// `503 not_ready` at once; the key given again makes the profile ready.
#[tokio::test]
async fn a_request_at_a_silent_restored_profile_is_answered_at_once() {
    // The provider answers the fourth question, or a person gives another key before.
    for silent in [3, 8] {
        let mut stand = Stand::start().await;
        assert_eq!(stand.grant(URL, URL, Some("first-key")).await, 200);
        let refusals = std::iter::repeat_n(("first-key", Refusal::Silent), silent);
        stand.refusals.lock().unwrap().extend(refusals);
        let asked = stand.seen.lock().unwrap().len();
        let miner = stand.restarted();
        while stand.seen.lock().unwrap().len() == asked {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let path = stand._directory.path().join("restarted.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let router = miner.clone().tool_router("seller");
        let served = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        stand.seller = reqwest::Client::builder()
            .no_proxy()
            .unix_socket(path)
            .build()
            .unwrap();
        for _ in 0..2 {
            let answer = tokio::time::timeout(Duration::from_secs(10), stand.infer());
            let answer = answer.await.expect("the request waits for the provider");
            assert_eq!(answer.status(), 503);
            let body: Value = answer.json().await.unwrap();
            assert_eq!(body["error"]["code"], "not_ready");
        }
        if silent == 3 {
            ready(&miner, URL, "three silent model lists").await;
            assert_eq!(stand.seen.lock().unwrap().len(), asked + 4);
            served.abort();
            continue;
        }
        served.abort();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        stand.operator_url = format!("http://{}", listener.local_addr().unwrap());
        let router = miner.clone().operator_router();
        let served = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        assert_eq!(stand.grant(URL, URL, Some("other-key")).await, 200);
        assert_eq!(miner.status()["profiles"][URL]["ready"], true);
        // The replaced key is not asked for again.
        let asked = stand.seen.lock().unwrap().len();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(stand.seen.lock().unwrap().len(), asked);
        served.abort();
    }
}

/// Technical sections 6.1 and 10.9: a model list request without an answer is made again beside
/// the open one, for a new grant and for a restored one, until one gets a usable answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_model_list_without_an_answer_is_asked_for_again() {
    use Refusal::{Broken, Silent, Status};
    let cases = [
        vec![Silent],
        vec![Silent; 2],
        vec![Silent; 3],
        vec![Silent; 4],
        vec![Silent, Status(502), Status(429), Broken],
    ];
    futures_util::future::join_all(cases.map(|refusals| async move {
        let case = format!("{refusals:?}");
        let stand = Stand::start().await;
        let refuse = || {
            let refusals = refusals.iter().map(|refusal| ("first-key", *refusal));
            stand.refusals.lock().unwrap().extend(refusals);
        };
        let asked = refusals.len() + 1;
        refuse();
        let grant = stand.grant(URL, URL, Some("first-key"));
        let grant = tokio::time::timeout(Duration::from_secs(40), grant).await;
        assert_eq!(grant.expect(&case), 200, "{case}");
        assert_eq!(stand.seen.lock().unwrap().len(), asked, "{case}");
        refuse();
        let miner = stand.restarted();
        ready(&miner, URL, &case).await;
        assert_eq!(stand.seen.lock().unwrap().len(), 2 * asked, "{case}");
        miner.shutdown();
    }))
    .await;
}

const FAULTS: [Refusal; 4] = [
    Refusal::Status(429),
    Refusal::Status(502),
    Refusal::Broken,
    Refusal::Cut,
];

impl Stand {
    fn refuse_at(&self, k: usize, fault: Refusal, count: usize) {
        let mut queue = self.refusals.lock().unwrap();
        queue.extend(std::iter::repeat_n(
            ("synthetic-user-key", Refusal::Pass),
            k,
        ));
        queue.extend(std::iter::repeat_n(("synthetic-user-key", fault), count));
    }
}

// T sections 6 and 9.4. The restored provider is discovered without operator help.
// A fresh grant that returns a transient error is submitted again by the operator.
#[tokio::test]
async fn start_and_one_grant_survive_each_unanswered_request() {
    let baseline = Stand::start().await;
    assert_eq!(
        baseline.grant(URL, URL, Some("synthetic-user-key")).await,
        200
    );
    let grant_count = baseline.seen.lock().unwrap().len();
    let restored = baseline.restarted();
    ready(&restored, URL, "baseline").await;
    restored.shutdown();
    let start_count = baseline.seen.lock().unwrap().len() - grant_count;
    assert!(start_count > 0 && grant_count > 0);
    for k in 0..start_count + grant_count {
        for (fault, count) in FAULTS
            .map(|f| (f, 1))
            .into_iter()
            .chain([(Refusal::Status(503), 5)])
        {
            let stand = Stand::start().await;
            let grant = || stand.grant(URL, URL, Some("synthetic-user-key"));
            if k < start_count {
                assert_eq!(grant().await, 200);
                stand.refuse_at(k, fault, count);
                let miner = stand.restarted();
                ready(&miner, URL, &format!("{k} {fault:?} x{count}")).await;
                miner.shutdown();
            } else {
                stand.refuse_at(k - start_count, fault, count);
                for _ in 0..count {
                    assert_eq!(grant().await, 502, "{k} {fault:?}");
                    assert_eq!(stand.credentials(), 0);
                }
                assert_eq!(grant().await, 200);
                assert_eq!(stand.credentials(), 1);
                assert_eq!(stand.status().await["profiles"][URL]["ready"], true);
            }
            assert!(stand.refusals.lock().unwrap().is_empty());
            assert!(stand.chat_requests().is_empty());
        }
    }
}

// T section 10. A provider might charge even if its answer is lost.
// Each later attempt below is a different buyer request.
#[tokio::test]
async fn one_buyer_request_never_pays_the_provider_twice() {
    let baseline = Stand::start().await;
    baseline.granted().await;
    let before = baseline.seen.lock().unwrap().len();
    assert_eq!(baseline.infer().await.status(), 200);
    let requests = baseline.seen.lock().unwrap().len() - before;
    assert!(requests > 0);
    for k in 0..requests {
        for (fault, count) in FAULTS
            .map(|f| (f, 1))
            .into_iter()
            .chain([(Refusal::Status(503), 32)])
        {
            let stand = Stand::start().await;
            stand.granted().await;
            let mut ids = std::collections::HashSet::new();
            for n in 0..=count {
                if n < count {
                    stand.refuse_at(k, fault, 1);
                }
                let response = stand.infer_in([n + 1; 32]).await;
                let id = response.headers()["miner-request-id"]
                    .to_str()
                    .unwrap()
                    .to_owned();
                assert!(ids.insert(id.clone()));
                // Headers can already be on the wire when the body breaks.
                let complete = response.status() == 200 && response.bytes().await.is_ok();
                if n == count {
                    assert!(complete);
                }
                assert_eq!(stand.receipt(&id).await.0["certified"], n == count);
                assert_eq!(
                    stand.chat_requests().len(),
                    usize::from(n) + 2,
                    "one probe and one POST per buyer request"
                );
                assert!(stand.refusals.lock().unwrap().is_empty());
            }
        }
    }
}
