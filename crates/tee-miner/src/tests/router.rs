//! Acceptance tests for the router in the TEE (technical sections 10.6-10.9,
//! 11.2, 12.2, 12.3 and 17, OpenRouter plugin canon): one request certificate per request,
//! failure certificates, drain, stall, keep-alive, channel probes and
//! isolation. Every provider is a scripted HTTPS server on the loopback
//! interface; only `cargo test` builds it.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use tee_miner_provider_api::{OperationHandle, ProviderError};
use tokio::time::Instant;

mod retirement_fence;
mod retirement_handoff;
mod retirement_review;

const SSE: &str = "text/event-stream";
/// The stall threshold T (section 17).
const T: Duration = Duration::from_secs(20);
/// The upper bound for one awaited step of a test.
const BOUND: Duration = Duration::from_secs(90);
/// The fixed OpenRouter probe text (OpenRouter plugin canon section 4).
const PROBE_TEXT: &str = "Reply with the single word OK.";
/// A provider's own SSE comment; it is not a token (section 10.6, step 11).
const PROVIDER_COMMENT: &[u8] = b": provider keep-alive\n\n";

type ProviderStream = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

/// One step of a scripted provider response.
#[derive(Clone)]
pub(super) enum Step {
    /// The response head; the body that follows is chunked.
    Head(u16, &'static str),
    /// Body bytes written as one chunk.
    Bytes(Vec<u8>),
    /// A pause; a miner that closes the connection meanwhile aborts the script.
    Sleep(Duration),
    /// A pause until the test releases the named gate.
    Wait(&'static str),
    /// Marks that the script reached this point.
    Signal(&'static str),
    /// Samples a separate boundary at this exact point of the provider script.
    Observe(Arc<dyn Fn() + Send + Sync>),
    /// Drops the connection without the chunked terminator.
    Abort,
}

fn event(value: Value) -> Step {
    Step::Bytes(format!("data: {value}\n\n").into_bytes())
}

pub(super) fn content(text: &str) -> Step {
    event(json!({"choices":[{"index":0,"delta":{"content":text}}]}))
}

pub(super) fn usage(model: &str, input: u64, output: u64, cached: Option<u64>) -> Step {
    let mut usage = json!({"prompt_tokens":input, "completion_tokens":output, "cost":0.001});
    if let Some(cached) = cached {
        usage["prompt_tokens_details"] = json!({"cached_tokens":cached});
    }
    event(json!({"id":"gen-router", "model":model, "choices":[], "usage":usage}))
}

pub(super) fn done() -> Step {
    Step::Bytes(b"data: [DONE]\n\n".to_vec())
}

fn success(model: &str, input: u64, output: u64, cached: Option<u64>) -> Vec<Step> {
    vec![
        Step::Head(200, SSE),
        content("hello"),
        usage(model, input, output, cached),
        done(),
    ]
}

/// The default probe answer: two content events 20 ms apart, so that every
/// interval of the probe is above zero.
fn probe_success(model: &str) -> Vec<Step> {
    let pause = Duration::from_millis(20);
    vec![
        Step::Head(200, SSE),
        Step::Sleep(pause),
        content("O"),
        Step::Sleep(pause),
        content("K"),
        usage(model, 9, 1, None),
        done(),
    ]
}

/// The body bytes that a script sends.
pub(super) fn wire(script: &[Step]) -> Vec<u8> {
    script
        .iter()
        .filter_map(|step| match step {
            Step::Bytes(bytes) => Some(bytes.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// A request as the provider saw it.
#[derive(Clone)]
struct Seen {
    body: Value,
    authorization: String,
}

/// A scripted provider. A request whose body has a `script` field runs that
/// script; any other request is a channel probe and runs the probe script of
/// its provider model, by default a successful stream.
#[derive(Default)]
pub(super) struct Provider {
    seen: Mutex<Vec<Seen>>,
    scripts: Mutex<BTreeMap<String, Vec<Step>>>,
    probe_scripts: Mutex<BTreeMap<String, Vec<Step>>>,
    gates: Mutex<BTreeMap<&'static str, Arc<Semaphore>>>,
    reached: Mutex<BTreeSet<&'static str>>,
    ended: Mutex<BTreeMap<String, bool>>,
    completions: Mutex<Vec<(String, bool)>>,
    probes_now: AtomicUsize,
    probes_max: AtomicUsize,
    changed: Notify,
}

impl Provider {
    pub(super) fn script(&self, name: &str, steps: Vec<Step>) {
        self.scripts.lock().unwrap().insert(name.to_owned(), steps);
    }

    pub(super) fn probe_script(&self, provider_model: &str, steps: Vec<Step>) {
        self.probe_scripts
            .lock()
            .unwrap()
            .insert(provider_model.to_owned(), steps);
    }

    fn gate(&self, name: &'static str) -> Arc<Semaphore> {
        self.gates
            .lock()
            .unwrap()
            .entry(name)
            .or_insert_with(|| Arc::new(Semaphore::new(0)))
            .clone()
    }

    pub(super) fn release(&self, name: &'static str) {
        self.gate(name).add_permits(1);
    }

    /// Observes an actual provider write or terminal result.
    pub(super) async fn observe<T>(&self, read: impl Fn() -> Option<T>) -> Option<T> {
        tokio::time::timeout(BOUND, async {
            loop {
                let changed = self.changed.notified();
                if let Some(value) = read() {
                    return value;
                }
                changed.await;
            }
        })
        .await
        .ok()
    }

    pub(super) fn signalled(&self, name: &str) -> bool {
        self.reached.lock().unwrap().contains(name)
    }

    pub(super) fn outcome(&self, label: &str) -> Option<bool> {
        self.ended.lock().unwrap().get(label).copied()
    }

    /// Count ordinary calls separately from recovery groups.
    pub(super) fn buyer_calls(&self) -> usize {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.body["messages"] == json!([]))
            .count()
    }

    pub(super) fn completion_count(&self) -> usize {
        self.completions.lock().unwrap().len()
    }

    pub(super) fn completion(&self, at: usize, label: &str) -> Option<bool> {
        self.completions.lock().unwrap()[at..]
            .iter()
            .find_map(|(name, ended)| (name == label).then_some(*ended))
    }

    pub(super) fn probe_count(&self) -> usize {
        self.probes().len()
    }

    async fn reached(&self, name: &'static str) {
        bounded(async {
            while !self.reached.lock().unwrap().contains(name) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    /// Waits until the named script ends; true if it ran to its end, false
    /// if the miner closed the connection first.
    async fn finished(&self, name: &str) -> bool {
        bounded(async {
            loop {
                if let Some(finished) = self.ended.lock().unwrap().get(name) {
                    return *finished;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
    }

    fn probes(&self) -> Vec<Seen> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|seen| seen.body.get("script").is_none())
            .cloned()
            .collect()
    }

    fn tool_requests(&self) -> Vec<Seen> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|seen| seen.body.get("script").is_some())
            .cloned()
            .collect()
    }
}

async fn bounded<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(BOUND, future)
        .await
        .expect("the step must finish within the test bound")
}

/// Reads one request: the head as text and the body by `content-length`.
async fn read_request(stream: &mut ProviderStream) -> Option<(String, Vec<u8>)> {
    let mut bytes = vec![];
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&bytes[..end]).into_owned();
            let length = header_value(&head, "content-length")
                .parse::<usize>()
                .unwrap_or(0);
            while bytes.len() < end + 4 + length {
                let read = stream
                    .read(&mut chunk)
                    .await
                    .ok()
                    .filter(|read| *read > 0)?;
                bytes.extend_from_slice(&chunk[..read]);
            }
            return Some((head, bytes[end + 4..end + 4 + length].to_vec()));
        }
        let read = stream
            .read(&mut chunk)
            .await
            .ok()
            .filter(|read| *read > 0)?;
        bytes.extend_from_slice(&chunk[..read]);
    }
}

fn header_value(head: &str, name: &str) -> String {
    head.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
        .unwrap_or_default()
}

/// Serves one request per connection; every response closes the connection.
pub(super) async fn serve_script(mut stream: ProviderStream, provider: Arc<Provider>) {
    let Some((head, body)) = read_request(&mut stream).await else {
        return;
    };
    let line = head.lines().next().unwrap_or_default();
    // The key issue and a key report that echoes the issued key.
    let fixed: Option<(&str, &[u8])> = if line.contains(" /api/v1/keys ") {
        Some((
            "201 Created",
            br#"{"data":{"hash":"router-key-id"},"key":"sk-or-router-working-key"}"#,
        ))
    } else if line.starts_with("GET /openai/v1/models ") {
        // The model discovery of the shared adapter (section 10.9).
        Some(("200 OK", br#"{"data":[{"id":"vendor/alpha"}]}"#))
    } else if line.starts_with("GET /api/v1/key ") {
        Some((
            "200 OK",
            br#"{"data":{"label":"sk-or-router-working-key","usage":0.5}}"#,
        ))
    } else {
        None
    };
    if let Some((status, answer)) = fixed {
        let head = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
            answer.len()
        );
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(answer).await;
        let _ = stream.flush().await;
        return;
    }
    let request: Value = serde_json::from_slice(&body).unwrap();
    provider.seen.lock().unwrap().push(Seen {
        body: request.clone(),
        authorization: header_value(&head, "authorization"),
    });
    let model = request["model"].as_str().unwrap_or_default().to_owned();
    let (label, script, probe) = match request["script"].as_str() {
        Some(name) => {
            let script = provider.scripts.lock().unwrap().get(name).cloned();
            (
                name.to_owned(),
                script.expect("the test registers every script"),
                false,
            )
        }
        None => {
            let script = provider.probe_scripts.lock().unwrap().get(&model).cloned();
            let script = script.unwrap_or_else(|| probe_success(&model));
            (format!("probe:{model}"), script, true)
        }
    };
    if probe {
        let now = provider.probes_now.fetch_add(1, Ordering::SeqCst) + 1;
        provider.probes_max.fetch_max(now, Ordering::SeqCst);
    }
    let finished = run(&mut stream, &provider, &script).await.is_ok();
    if probe {
        provider.probes_now.fetch_sub(1, Ordering::SeqCst);
    }
    provider
        .ended
        .lock()
        .unwrap()
        .insert(label.clone(), finished);
    provider.completions.lock().unwrap().push((label, finished));
    provider.changed.notify_one();
}

/// Runs a script. An empty script closes the connection without a response.
async fn run(
    stream: &mut ProviderStream,
    provider: &Provider,
    script: &[Step],
) -> std::io::Result<()> {
    let mut headed = false;
    for step in script {
        match step {
            Step::Head(status, content_type) => {
                headed = true;
                let head = format!("HTTP/1.1 {status} script\r\ncontent-type: {content_type}\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n");
                stream.write_all(head.as_bytes()).await?;
                stream.flush().await?;
            }
            Step::Bytes(bytes) => write_chunk(stream, bytes).await?,
            Step::Sleep(duration) => closed_during(stream, tokio::time::sleep(*duration)).await?,
            Step::Wait(name) => {
                let gate = provider.gate(name);
                closed_during(stream, async move {
                    gate.acquire().await.unwrap().forget();
                })
                .await?
            }
            Step::Signal(name) => {
                provider.reached.lock().unwrap().insert(name);
                provider.changed.notify_one();
            }
            Step::Observe(observe) => observe(),
            Step::Abort => return Err(std::io::ErrorKind::ConnectionAborted.into()),
        }
    }
    if headed {
        stream.write_all(b"0\r\n\r\n").await?;
        stream.flush().await?;
    }
    Ok(())
}

/// Runs `wait` unless the miner closes the connection first.
async fn closed_during(
    stream: &mut ProviderStream,
    wait: impl std::future::Future<Output = ()>,
) -> std::io::Result<()> {
    let mut byte = [0u8; 1];
    tokio::select! {
        () = wait => Ok(()),
        _ = stream.read(&mut byte) => Err(std::io::ErrorKind::ConnectionAborted.into()),
    }
}

/// A test plugin for scripted providers. The body field `prepare` selects a
/// failure of `prepare`; `"poison": true` installs a decoder that fails on a
/// chunk containing `POISON`; `signature` names a script that the parser
/// requests through `Origins` when it reads `[DONE]`, as a parser that fetches
/// the response signature does (section 11.2), before it reads on.
struct RouterPlugin;

#[async_trait]
impl ProviderPlugin for RouterPlugin {
    fn name(&self) -> &'static str {
        "router"
    }
    fn stream_format(&self) -> StreamFormat {
        StreamFormat::OpenAiChatCompletions
    }
    fn probe_body(&self) -> Value {
        json!({"messages":[{"role":"user","content":"probe"}], "max_tokens":64})
    }
    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        if profile.origins.len() == 1 && profile.origins.contains_key("api") {
            Ok(())
        } else {
            Err("bad router profile".into())
        }
    }
    async fn activate(
        &self,
        _: &Origins,
        _: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError> {
        let credential: Value = serde_json::from_slice(&credential)
            .map_err(|_| PluginError::BadCredential("invalid router credential".into()))?;
        let token = credential["token"]
            .as_str()
            .ok_or_else(|| PluginError::BadCredential("invalid router credential".into()))?
            .to_owned();
        Ok(Session {
            key_origin: KeyOrigin::Operator,
            key_id: Some(token.clone()),
            state: Box::new(Zeroizing::new(token)),
        })
    }
    async fn prepare(
        &self,
        _: &Origins,
        _: &Profile,
        session: &Session,
        model: &ModelEntry,
        mut body: Value,
        stream: bool,
        _: OperationHandle,
    ) -> Result<Prepared, PluginError> {
        match body["prepare"].as_str() {
            Some("reject") => return Err(PluginError::BadRequest("router rejection".into())),
            Some("provider") => return Err(PluginError::Provider(503)),
            Some("timeout") => return Err(PluginError::Timeout),
            Some("credential") => {
                return Err(PluginError::BadCredential(
                    "router credential refused".into(),
                ))
            }
            _ => {}
        }
        let decoder: Option<Box<dyn Decoder>> = match body["poison"] == true {
            true => Some(Box::new(PoisonDecoder)),
            false => None,
        };
        body["model"] = json!(model.provider_model);
        body["stream"] = json!(stream);
        let token = session.state.downcast_ref::<Zeroizing<String>>().unwrap();
        let mut request = request("/v1/chat", serde_json::to_vec(&body).unwrap());
        request.headers.push((
            header::AUTHORIZATION,
            format!("Bearer {}", token.as_str()).parse().unwrap(),
        ));
        Ok(Prepared {
            request,
            stream,
            decoder,
            parser: Box::new(RouterParser {
                stream,
                // A parser that never reports the protocol end (section 11.2).
                silent: body["silent"] == true,
                signature: body["signature"].as_str().map(str::to_owned),
            }),
        })
    }
    async fn spend(
        &self,
        _: &Origins,
        _: &Profile,
        session: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        // Only the credential named `account-scope` reports the spend of its whole account.
        if session.key_id.as_deref() != Some(ACCOUNT_SCOPE) {
            return Ok(None);
        }
        Ok(Some(Spend {
            scope: SpendScope::Account,
            data: RawValue::from_string(r#"{"account_spent":11}"#.to_owned()).unwrap(),
        }))
    }
}

const ACCOUNT_SCOPE: &str = "account-scope";

/// Fails on the first chunk that contains `POISON`.
struct PoisonDecoder;

impl Decoder for PoisonDecoder {
    fn decode(&mut self, chunk: Bytes) -> Result<Bytes, PluginError> {
        if chunk.windows(6).any(|window| window == b"POISON") {
            Err(PluginError::Transport("router decoder error".into()))
        } else {
            Ok(chunk)
        }
    }
    fn finish(&mut self) -> Result<Bytes, PluginError> {
        Ok(Bytes::new())
    }
}

/// Parses the scripted SSE or JSON body and reports progress (section 11.2):
/// a non-empty `delta.content` is content, an `error` field a provider error.
struct RouterParser {
    stream: bool,
    silent: bool,
    signature: Option<String>,
}

#[async_trait]
impl Parser for RouterParser {
    async fn parse(
        &mut self,
        net: &Origins,
        _: &Session,
        _: &Head,
        mut body: Body,
        progress: &mut dyn Progress,
    ) -> Outcome {
        let mut outcome = Outcome::default();
        let mut pending = vec![];
        let mut lines: Vec<String> = vec![];
        if !self.stream {
            while let Some(chunk) = body.next().await {
                pending.extend_from_slice(&chunk);
            }
            match serde_json::from_slice::<Value>(&pending) {
                Ok(value) => {
                    progress.content();
                    record(&mut outcome, &value);
                    outcome.terminated = true;
                    if !self.silent {
                        progress.terminated();
                    }
                }
                Err(_) => outcome.error = true,
            }
            return outcome;
        }
        while let Some(chunk) = body.next().await {
            pending.extend_from_slice(&chunk);
            // SSE lines end with `\n`, `\r\n` or `\r`; a last `\r` waits for the
            // next byte. An empty line dispatches the event's `data:` lines.
            while let Some(end) = pending
                .iter()
                .position(|byte| matches!(byte, b'\n' | b'\r'))
            {
                if pending[end] == b'\r' && end + 1 == pending.len() {
                    break;
                }
                let width = match &pending[end..end + 2.min(pending.len() - end)] {
                    b"\r\n" => 2,
                    _ => 1,
                };
                let line: Vec<u8> = pending.drain(..end + width).take(end).collect();
                let line = String::from_utf8_lossy(&line).into_owned();
                if !line.is_empty() {
                    if let Some(value) = line.strip_prefix("data:") {
                        lines.push(value.strip_prefix(' ').unwrap_or(value).to_owned());
                    }
                    continue;
                }
                for data in std::mem::take(&mut lines) {
                    let data = data.as_str();
                    if data == "[DONE]" {
                        outcome.terminated = true;
                        if !self.silent {
                            progress.terminated();
                        }
                        if let Some(script) = self.signature.take() {
                            let signature = serde_json::to_vec(&json!({"script": script})).unwrap();
                            let _ = net.send(request("/v1/signature", signature)).await;
                        }
                        continue;
                    }
                    let Ok(value) = serde_json::from_str::<Value>(data) else {
                        outcome.error = true;
                        continue;
                    };
                    // A protocol whose stream ends with a final event of its own.
                    if value["type"] == "stream_end" {
                        outcome.terminated = true;
                        if !self.silent {
                            progress.terminated();
                        }
                        continue;
                    }
                    // A parser that reports the protocol end to the core but
                    // returns no `terminated` in its `Outcome` (section 10.6, step 13).
                    if value["type"] == "end_without_outcome" {
                        progress.terminated();
                        continue;
                    }
                    if let Some(error) = value.get("error") {
                        outcome.error = true;
                        progress.provider_error(ProviderError {
                            provider_code: error["code"].as_u64().map(|code| code as u32),
                            raw: error["message"].as_str().unwrap_or_default().to_owned(),
                        });
                    }
                    if value["choices"][0]["delta"]["content"]
                        .as_str()
                        .is_some_and(|text| !text.is_empty())
                    {
                        progress.content();
                    }
                    record(&mut outcome, &value);
                }
            }
        }
        outcome
    }
}

fn record(outcome: &mut Outcome, value: &Value) {
    if value["malformed"] == true {
        outcome.malformed = true;
    }
    if let Some(usage) = value.get("usage") {
        outcome.usage = Some(RawValue::from_string(usage.to_string()).unwrap());
        outcome.input_tokens = usage["prompt_tokens"].as_u64();
        outcome.output_tokens = usage["completion_tokens"].as_u64();
        outcome.cached_tokens = usage["prompt_tokens_details"]["cached_tokens"].as_u64();
        outcome.model_reported = value["model"].as_str().map(str::to_owned);
        outcome.upstream_id = value["id"].as_str().map(str::to_owned);
    }
}

/// A router profile over one scripted provider: model `m` is served as
/// `provider/m` and reported under that name.
const ROUTER: &str = "https://router.provider.test/v1";
const ROUTER_A: &str = "https://a.router.provider.test/v1";
const ROUTER_B: &str = "https://b.router.provider.test/v1";
const OPENROUTER: &str = "https://openrouter.ai/api/v1";
const GROQ: &str = "https://api.groq.com/openai/v1";

fn router_profile(port: u16, models: &[&str], max_concurrent: usize) -> Value {
    let models: serde_json::Map<String, Value> = models
        .iter()
        .map(|model| {
            let provider_model = format!("provider/{model}");
            (
                (*model).to_owned(),
                json!({"provider_model":provider_model, "reported":[provider_model]}),
            )
        })
        .collect();
    json!({"plugin":"router", "origins":{"api":format!("https://localhost:{port}")},
        "params":{}, "max_concurrent":max_concurrent, "data_policy":"unspecified", "models":models})
}

/// A miner with two tools, `alpha` and `beta`, and the given profiles over
/// scripted HTTPS providers. Profile origins name the providers as
/// `https://localhost:<port>`; the fixed OpenRouter and Groq origins reach the
/// first.
struct Stand {
    api: Harness,
    providers: Vec<Arc<Provider>>,
    sign: [u8; 32],
    kem: [u8; 32],
    operator: SigningKey,
}

async fn stand(count: usize, profiles: impl FnOnce(&[u16]) -> Value) -> Stand {
    raise_descriptor_limit();
    let cert = rcgen::generate_simple_self_signed(vec![
        "localhost".to_owned(),
        "openrouter.ai".to_owned(),
        "api.groq.com".to_owned(),
    ])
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
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let (mut tasks, mut providers, mut addresses) = (vec![], vec![], vec![]);
    for _ in 0..count {
        let mut listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        addresses.push(listener.local_addr().unwrap());
        let provider = Arc::new(Provider::default());
        providers.push(provider.clone());
        let acceptor = acceptor.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                // A transient accept error such as EMFILE waits and retries, as the
                // production listeners do, instead of ending the stand.
                let (stream, _) = axum::serve::Listener::accept(&mut listener).await;
                let (acceptor, provider) = (acceptor.clone(), provider.clone());
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(stream).await {
                        serve_script(stream, provider).await;
                    }
                });
            }
        }));
    }
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_info(true)
        .add_root_certificate(reqwest::Certificate::from_der(certificate.as_ref()).unwrap())
        .resolve("localhost", addresses[0])
        .resolve("openrouter.ai", addresses[0])
        .resolve("api.groq.com", addresses[0])
        .build()
        .unwrap();
    let ports: Vec<u16> = addresses.iter().map(|address| address.port()).collect();
    let document = json!({"v":1, "profiles":profiles(&ports)});
    let attestor = Arc::new(MockAttestor::default());
    let miner = Miner::new_for_test(
        &serde_json::to_vec(&document).unwrap(),
        vec!["alpha".to_owned(), "beta".to_owned(), "seller".to_owned()],
        vec![
            Box::new(RouterPlugin),
            Box::new(tee_miner_provider_openrouter::OpenRouter),
            Box::new(tee_miner_provider_openai::OpenAiCompatible),
            Box::new(tee_miner_provider_fixture::Fixture),
        ],
        attestor.clone(),
        client,
    )
    .unwrap();
    let temporary = tempfile::tempdir().unwrap();
    let socket_directory = std::fs::File::open(temporary.path()).unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = miner.clone().operator_router();
    tasks.push(tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    }));
    let mut clients = vec![];
    for tool in ["alpha", "beta", "seller"] {
        let path = format!("/proc/self/fd/{}/{tool}.sock", socket_directory.as_raw_fd());
        let listener = UnixListener::bind(&path).unwrap();
        let router = miner.clone().tool_router(tool);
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
    let api = Harness {
        _temporary: temporary,
        _socket_directory: socket_directory,
        tasks,
        operator: reqwest::Client::builder().no_proxy().build().unwrap(),
        seller: clients.pop().unwrap(),
        tools: clients.try_into().unwrap(),
        address,
        attestor,
        provider: Arc::new(ProviderState::default()),
        miner,
    };
    let status = api.status().await;
    let sign = decode32(status["key_manifest"]["sign"].as_str().unwrap());
    let kem = decode32(status["key_manifest"]["kem"].as_str().unwrap());
    let operator = SigningKey::from_bytes(&[0x17; 32]);
    let response = api
        .operator
        .put(api.operator_url("/v1/operator"))
        .json(&owner_binding::signed_operator_request(&operator, &status))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    Stand {
        api,
        providers,
        sign,
        kem,
        operator,
    }
}

impl Stand {
    async fn secret(&self, profile: &str, seq: u64, plaintext: &[u8]) -> reqwest::Response {
        let secret = secret_request(
            &self.operator,
            self.sign,
            self.kem,
            "provider_credential",
            profile,
            seq,
            plaintext,
        );
        self.api
            .operator
            .post(self.api.operator_url("/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap()
    }

    async fn discover(&self, profile: &str, seq: u64, plaintext: &[u8]) {
        assert_eq!(self.secret(profile, seq, plaintext).await.status(), 200);
        assert_eq!(self.api.status().await["profiles"][profile]["ready"], true);
    }

    /// Discover a profile and run its first claims under the applied fixture config.
    async fn activate(&self, profile: &str, seq: u64, plaintext: &[u8]) {
        self.discover(profile, seq, plaintext).await;
        if self.api.status().await["sale_capacity"].is_null() {
            self.api.configure_probes(&self.operator, 1).await;
        }
        self.api.qualify_profile(profile, seq).await;
    }

    async fn claim(&self, profile: &str, model: &str, id: u64) -> Value {
        send_probe_claim(&self.api.seller, profile, model, id, 1, 1).await
    }

    async fn finish_claim(&self, profile: &str, model: &str, id: u64) -> Value {
        finish_probe_claim(&self.api.seller, profile, model, id, 1, 1).await
    }

    async fn infer(
        &self,
        tool: usize,
        profile: &str,
        model: &str,
        context: [u8; 32],
        stream: bool,
        body: Value,
    ) -> reqwest::Response {
        self.api.tools[tool]
            .post(format!(
                "http://localhost/v1/infer?profile={profile}&model={model}&context={}&stream={stream}",
                hex::encode(context)
            ))
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    /// A stream request of tool `alpha` to model `m1` of profile `router`.
    async fn stream(&self, context: [u8; 32], script: &str) -> reqwest::Response {
        let body = json!({"messages":[], "script":script});
        self.infer(0, ROUTER, "m1", context, true, body).await
    }

    /// The verified receipt; the method waits for the end of a running request (section 10.7).
    async fn receipt(&self, tool: usize, id: &str) -> Value {
        bounded(async {
            let response = self.api.tools[tool]
                .get(format!("http://localhost/v1/receipts/{id}"))
                .send()
                .await
                .unwrap();
            match response.status().as_u16() {
                200 => {
                    let envelope = response.json().await.unwrap();
                    verify_envelope(envelope, self.sign, b"tee-miner/v1/receipt\0").1
                }
                status => panic!("receipt {id}: HTTP {status}"),
            }
        })
        .await
    }

    async fn receipt_status(&self, tool: usize, id: &str) -> u16 {
        self.api.tools[tool]
            .get(format!("http://localhost/v1/receipts/{id}"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    /// The profile slots of the status (section 9.1).
    async fn slots(&self, profile: &str) -> Value {
        let slots = self.api.status().await["profiles"][profile]["slots"].clone();
        assert!(slots.is_object(), "profile slots in the status: {slots}");
        slots
    }

    /// Waits until `busy` slots of the profile are taken.
    /// A status without profile slots predates them and needs no wait.
    async fn wait_busy(&self, profile: &str, busy: u64) {
        bounded(async {
            loop {
                let slots = self.api.status().await["profiles"][profile]["slots"].clone();
                if !slots.is_object() || slots["busy"] == busy {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }
}

fn request_id(response: &reqwest::Response) -> String {
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(hex::decode(&id).unwrap().len(), 16);
    id
}

fn model_hash(model: &str) -> [u8; 32] {
    Sha256::digest(model.as_bytes()).into()
}

/// Body chunks with their arrival time after `sent`.
async fn timed(response: reqwest::Response, sent: Instant) -> Vec<(Duration, Bytes)> {
    bounded(async {
        let mut body = response.bytes_stream();
        let mut chunks = vec![];
        while let Some(Ok(chunk)) = body.next().await {
            chunks.push((sent.elapsed(), chunk));
        }
        chunks
    })
    .await
}

fn joined(chunks: &[(Duration, Bytes)]) -> Vec<u8> {
    chunks
        .iter()
        .flat_map(|(_, chunk)| chunk.to_vec())
        .collect()
}

/// When the delivered bytes first contained `needle`.
fn first_at(chunks: &[(Duration, Bytes)], needle: &str) -> Option<Duration> {
    let mut bytes = vec![];
    chunks.iter().find_map(|(at, chunk)| {
        bytes.extend_from_slice(chunk);
        contains(&bytes, needle).then_some(*at)
    })
}

fn contains(bytes: &[u8], needle: &str) -> bool {
    bytes
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// SSE events of a delivered body, line ends normalized.
fn sse_events(bytes: &[u8]) -> Vec<String> {
    String::from_utf8(bytes.to_vec())
        .unwrap()
        .replace("\r\n", "\n")
        .split("\n\n")
        .filter(|event| !event.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A keep-alive comment of the core: an SSE comment that the provider did not send.
fn is_core_comment(event: &str) -> bool {
    event.starts_with(':') && format!("{event}\n\n").as_bytes() != PROVIDER_COMMENT
}

fn core_comments(bytes: &[u8]) -> usize {
    sse_events(bytes)
        .iter()
        .filter(|event| is_core_comment(event))
        .count()
}

/// The delivered body without the core keep-alive comments.
fn without_core_comments(bytes: &[u8]) -> Vec<u8> {
    sse_events(bytes)
        .iter()
        .filter(|event| !is_core_comment(event))
        .flat_map(|event| format!("{event}\n\n").into_bytes())
        .collect()
}

/// JSON values of the `data:` events, without `[DONE]`.
fn data_events(bytes: &[u8]) -> Vec<Value> {
    sse_events(bytes)
        .iter()
        .flat_map(|event| event.lines())
        .filter_map(|line| line.strip_prefix("data:"))
        .filter_map(|data| serde_json::from_str(data.trim()).ok())
        .collect()
}

/// The core's terminal error chunk (section 10.6, step 11): the last JSON
/// event of the stream. Returns its `error.metadata`.
fn terminal_error(bytes: &[u8], reason: &str) -> Value {
    let events = data_events(bytes);
    let last = events.last().expect("a terminal error chunk");
    // The one error object of the miner, as in an error body.
    error_object(&last["error"], reason);
    assert_eq!(
        last["choices"],
        json!([{"index":0, "delta":{"content":""}, "finish_reason":"error"}]),
        "{last}"
    );
    let metadata = &last["error"]["metadata"];
    assert!(
        metadata["provider_code"].is_null() || metadata["provider_code"].is_u64(),
        "{last}"
    );
    assert!(
        metadata["raw"]
            .as_str()
            .is_some_and(|raw| raw.len() <= 1024),
        "{last}"
    );
    assert!(metadata["certificate"].is_object(), "{last}");
    metadata.clone()
}

/// Checks the receipt of a refused request and returns its decoded certificate.
fn failure(receipt: &Value, sign: [u8; 32]) -> Tmu3 {
    assert_eq!(receipt["certified"], false, "{receipt}");
    let certificate = request_certificate(&receipt["certificate"], sign);
    assert!(matches!(certificate.status, 4 | 5), "{certificate:?}");
    assert_eq!(
        (certificate.input, certificate.output, certificate.cached),
        (0, 0, 0)
    );
    assert!(
        certificate.first_token_ms <= certificate.generation_ms,
        "{certificate:?}"
    );
    certificate
}

fn openrouter_profile(extra: Value) -> Value {
    let mut profile = json!({"plugin":"openrouter", "origins":{"api":"https://openrouter.ai"},
        "params":{}, "request_overrides":{"models":null}, "max_concurrent":4, "data_policy":"unspecified",
        "models":{"alpha-model":{"provider_model":"vendor/alpha", "reported":["vendor/alpha"]},
                  "beta-model":{"provider_model":"vendor/beta", "reported":["vendor/beta"]}}});
    json_patch::merge(&mut profile, &extra);
    profile
}

/// The API-to-HTTPS-dummy end-to-end path through the production OpenRouter
/// plugin: activation, one probe per model, the profile routing rules in
/// every provider request, and one certificate per stream and JSON request
/// (technical sections 9.1, 10.6-10.9, 12.2 and 12.3, OpenRouter plugin canon).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openrouter_profile_end_to_end_probes_routes_and_certifies_each_request() {
    let only = json!(["dummy/fast/us", "dummy/slow/us"]);
    let stand = stand(1, |_| {
        json!({OPENROUTER:openrouter_profile(json!({"region":"us", "data_policy":"no_retention",
            "request_overrides":{"provider":{"only":only}}}))})
    })
    .await;
    let provider = &stand.providers[0];
    let status = stand.api.status().await;
    assert!(
        status["slots"]["max"]
            .as_u64()
            .is_some_and(|max| max >= 256),
        "{status}"
    );
    assert_eq!(status["slots"]["busy"], 0, "{status}");
    assert_eq!(status["slots"]["free"], status["slots"]["max"], "{status}");
    let profile = &status["profiles"][OPENROUTER];
    assert_eq!(profile["region"], "us", "{profile}");
    assert_eq!(profile["data_policy"], "no_retention", "{profile}");
    assert_eq!(
        profile["slots"],
        json!({"max":4, "busy":0, "free":4}),
        "{profile}"
    );
    assert_eq!(profile.get("probe"), Some(&Value::Null), "{profile}");
    // Section 10.6, step 1: a refusal before step 2 carries no certificate.
    let body = json!({"messages":[]});
    let refused = stand
        .infer(0, OPENROUTER, "alpha-model", [0x40; 32], true, body)
        .await;
    infer_refusal(refused, 503, "not_ready").await;

    stand
        .activate(OPENROUTER, 1, br#"{"management_key":"router-management"}"#)
        .await;
    let routing = json!({"only":only, "data_collection":"deny", "zdr":true});
    let mut probes = provider.probes();
    probes.sort_by_key(|probe| probe.body["model"].to_string());
    assert_eq!(
        probes
            .iter()
            .map(|probe| probe.body.clone())
            .collect::<Vec<_>>(),
        ["vendor/alpha", "vendor/beta"].map(|model| json!({
            "messages":[{"role":"user", "content":PROBE_TEXT}], "max_tokens":64,
            "model":model, "stream":true, "provider":routing}))
    );
    assert!(probes
        .iter()
        .all(|probe| probe.authorization == "Bearer sk-or-router-working-key"));
    assert_eq!(provider.probes_max.load(Ordering::SeqCst), 1);
    let status = stand.api.status().await;
    let probe = &status["profiles"][OPENROUTER]["probe"];
    for model in ["alpha-model", "beta-model"] {
        let entry = &probe[model];
        assert_eq!(entry["ok"], true, "{probe}");
        assert!(
            entry["tokens_per_s"].is_number() && entry["at"].is_u64(),
            "{entry}"
        );
        let id = entry["request_id"].as_str().unwrap();
        for tool in [0, 1] {
            let receipt = stand.receipt(tool, id).await;
            assert_eq!(receipt["tool"], Value::Null, "{receipt}");
            assert_eq!(receipt["context"], hex::encode([0u8; 32]));
            assert_eq!(receipt["model"], model);
            let certificate = request_certificate(&receipt["certificate"], stand.sign);
            assert_eq!(certificate.context, [0; 32]);
            assert_eq!(certificate.model_hash, model_hash(model));
            assert_eq!((certificate.status, certificate.code), (2, 200));
            assert_eq!(
                (certificate.input, certificate.output, certificate.cached),
                (9, 1, 0)
            );
            assert_eq!(entry["first_token_ms"], certificate.first_token_ms);
        }
    }

    let script = vec![
        Step::Head(200, SSE),
        Step::Sleep(Duration::from_millis(250)),
        content("hel"),
        Step::Sleep(Duration::from_millis(300)),
        content("lo"),
        usage("vendor/alpha", 12, 8, Some(4)),
        done(),
    ];
    provider.script("e2e-stream", script.clone());
    let body = json!({"messages":[{"role":"user", "content":"hi"}], "script":"e2e-stream",
        "model":"evil/model", "models":["evil/a"],
        "provider":{"only":["evil/x"], "data_collection":"allow", "zdr":false}});
    let context = [0x44; 32];
    let sent = Instant::now();
    let response = stand
        .infer(0, OPENROUTER, "alpha-model", context, true, body.clone())
        .await;
    assert_eq!(response.status(), 200);
    let id = request_id(&response);
    let chunks = timed(response, sent).await;
    let elapsed = sent.elapsed();
    let delivered = joined(&chunks);
    assert_eq!(delivered, wire(&script));
    let mut routed = body.clone();
    routed.as_object_mut().unwrap().remove("models");
    routed["model"] = json!("vendor/alpha");
    routed["stream"] = json!(true);
    routed["provider"] = routing.clone();
    let requests = provider.tool_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].body, routed);
    assert_eq!(requests[0].authorization, "Bearer sk-or-router-working-key");
    let receipt = stand.receipt(0, &id).await;
    for (field, value) in [
        ("tool", json!("alpha")),
        ("context", json!(hex::encode(context))),
        ("profile", json!(OPENROUTER)),
        ("model", json!("alpha-model")),
        ("model_reported", json!("vendor/alpha")),
        ("upstream_id", json!("gen-router")),
        ("http_status", json!(200)),
        ("stream", json!(true)),
        ("complete", json!(true)),
        ("stalled", json!(false)),
        ("certified", json!(true)),
        ("input_tokens", json!(12)),
        ("cached_tokens", json!(4)),
        ("output_tokens", json!(8)),
        (
            "request_sha256",
            json!(hex::encode(Sha256::digest(
                serde_json::to_vec(&body).unwrap()
            ))),
        ),
        (
            "response_sha256",
            json!(hex::encode(Sha256::digest(&delivered))),
        ),
    ] {
        assert_eq!(receipt[field], value, "{field}: {receipt}");
    }
    let first_token_at = receipt["first_token_at"].as_u64().expect("first_token_at");
    assert!(receipt["started_at"].as_u64().unwrap() <= first_token_at);
    assert!(first_token_at <= receipt["finished_at"].as_u64().unwrap());
    let certificate = request_certificate(&receipt["certificate"], stand.sign);
    assert_eq!(certificate.context, context);
    assert_eq!(certificate.model_hash, model_hash("alpha-model"));
    assert_eq!((certificate.status, certificate.code), (1, 200));
    assert_eq!(
        (certificate.input, certificate.output, certificate.cached),
        (12, 8, 4)
    );
    assert!(certificate.first_token_ms >= 250, "{certificate:?}");
    assert!(certificate.generation_ms >= 550, "{certificate:?}");
    assert!(certificate.first_token_ms <= certificate.generation_ms);
    assert!(u128::from(certificate.generation_ms) <= elapsed.as_millis());
    assert_eq!(stand.receipt_status(1, &id).await, 404);

    let json_body = br#"{"id":"gen-json","model":"vendor/beta","choices":[{"index":0,"message":{"role":"assistant","content":"OK"}}],"usage":{"prompt_tokens":5,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":1}}}"#;
    let script = vec![
        Step::Head(200, "application/json"),
        Step::Bytes(json_body.to_vec()),
    ];
    provider.script("e2e-json", script);
    let response = stand
        .infer(
            1,
            OPENROUTER,
            "beta-model",
            [0x45; 32],
            false,
            json!({"messages":[], "script":"e2e-json"}),
        )
        .await;
    assert_eq!(response.status(), 200);
    let id = request_id(&response);
    assert_eq!(response.bytes().await.unwrap().as_ref(), json_body);
    let receipt = stand.receipt(1, &id).await;
    assert_eq!(receipt["certified"], true, "{receipt}");
    assert_eq!(receipt["stream"], false);
    let certificate = request_certificate(&receipt["certificate"], stand.sign);
    assert_eq!((certificate.context, certificate.status), ([0x45; 32], 1));
    assert_eq!(certificate.model_hash, model_hash("beta-model"));
    assert_eq!(
        (certificate.input, certificate.output, certificate.cached),
        (5, 2, 1)
    );
    assert_eq!(certificate.first_token_ms, certificate.generation_ms);
    assert_eq!(provider.tool_requests()[1].body["provider"], routing);
    assert_eq!(stand.receipt_status(0, &id).await, 404);
    stand.wait_busy(OPENROUTER, 0).await;
    assert_eq!(
        stand.slots(OPENROUTER).await,
        json!({"max":4, "busy":0, "free":4})
    );
}

/// Section 4 and OpenRouter plugin canon section 1: `data_policy` is `no_retention` or `unspecified`,
/// and an OpenRouter region needs its endpoint list in `provider.only`.
#[tokio::test]
async fn profile_region_and_data_policy_are_validated_at_startup() {
    let build = |extra: Value| {
        let document = json!({"v":1, "profiles":{OPENROUTER:openrouter_profile(extra)}});
        Miner::new_for_test(
            &serde_json::to_vec(&document).unwrap(),
            vec!["alpha".to_owned()],
            vec![Box::new(tee_miner_provider_openrouter::OpenRouter)],
            Arc::new(MockAttestor::default()),
            reqwest::Client::new(),
        )
        .map(drop)
    };
    for accepted in [
        json!({"data_policy":"unspecified"}),
        json!({"data_policy":"no_retention"}),
        json!({"region":"eu", "request_overrides":{"provider":{"only":["vendor/fast/eu"]}}}),
    ] {
        assert!(build(accepted.clone()).is_ok(), "{accepted}");
    }
    for rejected in [
        json!({"data_policy":"retain"}),
        // The merge patch removes `data_policy`, which section 4 requires.
        json!({"data_policy":null}),
        json!({"region":"us"}),
        json!({"region":"us", "request_overrides":{"models":null}}),
        json!({"region":"us", "request_overrides":{"provider":{"only":["vendor/fast/eu"]}}}),
        json!({"region":"us", "request_overrides":{"provider":{"only":[]}}}),
    ] {
        assert!(build(rejected.clone()).is_err(), "{rejected}");
    }
}

/// T §3.4: a tool id is never `miner`.
#[test]
fn the_tool_id_miner_is_refused() {
    for tools in [vec!["miner"], vec!["seller", "miner"]] {
        let error = Miner::new(
            br#"{"v":1,"profiles":{}}"#,
            tools.into_iter().map(str::to_owned).collect(),
            vec![],
            Arc::new(MockAttestor::default()),
        )
        .err()
        .expect("the tool id miner is refused");
        assert_eq!(error, "the tool id miner is reserved");
    }
}

/// Section 4: `deploy/profiles.json` is a test fixture; a test build starts
/// from it with the test plugin list, and the status shows each profile's
/// `data_policy` and `region`. Each fixture profile requires `no_retention`
/// and names no region. An error in the file refuses start-up.
#[cfg(feature = "test-certificates")]
#[test]
fn test_profiles_start_the_test_miner() {
    let miner = Miner::new(
        include_bytes!("../../../../deploy/profiles.json"),
        vec!["seller".to_owned()],
        crate::runtime::plugins(),
        Arc::new(MockAttestor::default()),
    )
    .expect("the shipped profiles must start the miner");
    let status = miner.status();
    let profiles = status["profiles"].as_object().unwrap();
    assert!(!profiles.is_empty(), "{status}");
    for (id, profile) in profiles {
        assert_eq!(profile["data_policy"], "no_retention", "{id}: {profile}");
        assert!(profile["region"].is_null(), "{id}: {profile}");
    }
}

/// Section 10.6, step 2: a request over the profile limit is answered `429`
/// at once, with a status 3 certificate for its context and a receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn busy_answer_is_immediate_and_carries_a_status_three_certificate() {
    let stand = stand(
        1,
        |ports| json!({ROUTER:router_profile(ports[0], &["m1"], 1)}),
    )
    .await;
    stand.activate(ROUTER, 1, br#"{"token":"token-a"}"#).await;
    stand.wait_busy(ROUTER, 0).await;
    let provider = &stand.providers[0];
    provider.script(
        "held",
        vec![
            Step::Head(200, SSE),
            content("hello"),
            Step::Signal("held"),
            Step::Wait("held"),
            usage("provider/m1", 3, 2, None),
            done(),
        ],
    );
    let held = stand.stream([0x31; 32], "held").await;
    assert_eq!(held.status(), 200);
    provider.reached("held").await;
    let started = Instant::now();
    let busy = stand.stream([0x32; 32], "never").await;
    assert!(started.elapsed() < Duration::from_secs(1));
    let busy_id = request_id(&busy);
    let certificate = infer_failure(busy, 429, "busy").await;
    let receipt = stand.receipt(0, &busy_id).await;
    assert_eq!(receipt["certificate"], certificate);
    let certificate = request_certificate(&certificate, stand.sign);
    assert_eq!(certificate.context, [0x32; 32]);
    assert_eq!(certificate.model_hash, model_hash("m1"));
    assert_eq!(certificate.status, 3);
    assert_eq!(certificate.code, 429);
    assert_eq!(
        (
            certificate.input,
            certificate.output,
            certificate.cached,
            certificate.first_token_ms
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(provider.tool_requests().len(), 1);
    provider.release("held");
    let id = request_id(&held);
    held.bytes().await.unwrap();
    assert_eq!(stand.receipt(0, &id).await["certified"], true);
}

async fn router_stand(max_concurrent: usize) -> Stand {
    let stand = stand(
        1,
        |ports| json!({ROUTER:router_profile(ports[0], &["m1"], max_concurrent)}),
    )
    .await;
    stand.activate(ROUTER, 1, br#"{"token":"token-a"}"#).await;
    stand.wait_busy(ROUTER, 0).await;
    stand
}

/// Section 10.6, step 9: after the seller disconnects, the provider response
/// is read to its end and the invoice is issued as usual.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seller_disconnect_drains_the_provider_and_still_issues_the_invoice() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    provider.script(
        "drain",
        vec![
            Step::Head(200, SSE),
            content("hello"),
            Step::Signal("first"),
            Step::Wait("rest"),
            content(" world"),
            usage("provider/m1", 21, 13, Some(5)),
            done(),
        ],
    );
    let response = stand.stream([0x41; 32], "drain").await;
    let id = request_id(&response);
    provider.reached("first").await;
    drop(response);
    tokio::time::sleep(Duration::from_millis(200)).await;
    provider.release("rest");
    assert!(provider.finished("drain").await);
    let receipt = stand.receipt(0, &id).await;
    assert_eq!(receipt["complete"], false, "{receipt}");
    assert_eq!(receipt["stalled"], false, "{receipt}");
    assert_eq!(receipt["certified"], true, "{receipt}");
    let certificate = request_certificate(&receipt["certificate"], stand.sign);
    assert_eq!((certificate.context, certificate.status), ([0x41; 32], 1));
    assert_eq!(
        (certificate.input, certificate.output, certificate.cached),
        (21, 13, 5)
    );
}

/// Section 10.6, steps 9, 11 and 13: the drain after a seller disconnect
/// keeps the deadlines and the conditions of the invoice; a provider error or
/// a stall during it gives no invoice but a status 5 certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failure_during_the_drain_gives_a_status_five_certificate() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let first = || {
        vec![
            Step::Head(200, SSE),
            Step::Sleep(Duration::from_millis(50)),
            content("hello"),
        ]
    };
    let mut error = first();
    error.extend([
        Step::Signal("drain_error"),
        Step::Wait("drain_error"),
        event(json!({"error":{"code":502, "message":"upstream failed"}})),
        usage("provider/m1", 3, 2, None),
        done(),
    ]);
    provider.script("drain_error", error);
    let mut stall = first();
    stall.extend([
        Step::Signal("drain_stall"),
        Step::Sleep(T * 2),
        content("late"),
        usage("provider/m1", 3, 2, None),
        done(),
    ]);
    provider.script("drain_stall", stall);
    let mut receipts = vec![];
    for (index, name) in ["drain_error", "drain_stall"].into_iter().enumerate() {
        let context = [0x46 + index as u8; 32];
        let response = stand.stream(context, name).await;
        let id = request_id(&response);
        provider.reached(name).await;
        drop(response);
        tokio::time::sleep(Duration::from_millis(200)).await;
        provider.release(name);
        let receipt = stand.receipt(0, &id).await;
        assert_eq!(receipt["complete"], false, "{name}: {receipt}");
        let certificate = failure(&receipt, stand.sign);
        assert_eq!(
            (certificate.context, certificate.status),
            (context, 5),
            "{name}"
        );
        assert!(certificate.first_token_ms >= 40, "{name}: {certificate:?}");
        receipts.push(receipt);
    }
    assert_eq!(receipts[1]["stalled"], true, "{}", receipts[1]);
    assert!(!provider.finished("drain_stall").await);
}

fn large_script(chunks: usize, output: u64) -> Vec<Step> {
    let text = "x".repeat(64 * 1024);
    let mut script = vec![Step::Head(200, SSE)];
    script.extend((0..chunks).map(|_| content(&text)));
    script.extend([usage("provider/m1", 30, output, None), done()]);
    script
}

/// Section 10.6, step 8: the provider stream is read without backpressure
/// from the seller; the parser reaches the last token while the seller
/// reads nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_seller_does_not_delay_provider_reading() {
    let stand = router_stand(4).await;
    let script = large_script(45, 45);
    stand.providers[0].script("slow", script.clone());
    let response = stand.stream([0x42; 32], "slow").await;
    let id = request_id(&response);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let delivered = bounded(response.bytes()).await.unwrap();
    assert_eq!(delivered.as_ref(), wire(&script).as_slice());
    let receipt = stand.receipt(0, &id).await;
    assert_eq!(receipt["complete"], true, "{receipt}");
    assert_eq!(receipt["certified"], true, "{receipt}");
    let certificate = request_certificate(&receipt["certificate"], stand.sign);
    assert_eq!((certificate.status, certificate.output), (1, 45));
    assert!(certificate.generation_ms < 4_000, "{certificate:?}");
}

/// Section 17: a delivery buffer over 4 MiB counts as a seller disconnect;
/// the provider is still read to its end and the invoice issued. The 6 MiB
/// stream exceeds the buffer and the about 0.46 MB that the tool socket takes
/// from a seller that reads nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivery_buffer_overflow_counts_as_seller_disconnect() {
    let stand = router_stand(4).await;
    stand.providers[0].script("overflow", large_script(96, 256));
    let response = stand.stream([0x43; 32], "overflow").await;
    let id = request_id(&response);
    let receipt = stand.receipt(0, &id).await;
    drop(response);
    assert_eq!(receipt["complete"], false, "{receipt}");
    assert_eq!(receipt["certified"], true, "{receipt}");
    let certificate = request_certificate(&receipt["certificate"], stand.sign);
    assert_eq!((certificate.context, certificate.status), ([0x43; 32], 1));
    assert_eq!((certificate.input, certificate.output), (30, 256));
}

/// Section 10.6, step 13 and section 12.3: tokens below 2^32 are certified;
/// a response that misses any condition gets a failure certificate with
/// zero tokens, status 4 before the first token and 5 after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uncertifiable_responses_carry_failure_certificates_with_zero_tokens() {
    let stand = router_stand(8).await;
    let provider = &stand.providers[0];
    let max = u64::from(u32::MAX);
    provider.script(
        "largest",
        vec![
            Step::Head(200, SSE),
            content("hello"),
            usage("provider/m1", max, max, None),
            done(),
        ],
    );
    let response = stand.stream([0x50; 32], "largest").await;
    let id = request_id(&response);
    response.bytes().await.unwrap();
    let receipt = stand.receipt(0, &id).await;
    assert_eq!(receipt["certified"], true, "{receipt}");
    assert_eq!(receipt["cached_tokens"], Value::Null, "{receipt}");
    let certificate = request_certificate(&receipt["certificate"], stand.sign);
    assert_eq!(
        (
            certificate.status,
            certificate.input,
            certificate.output,
            certificate.cached
        ),
        (1, u32::MAX, u32::MAX, 0)
    );
    assert_eq!(certificate.code, 200);

    let token = || {
        [
            Step::Head(200, SSE),
            Step::Sleep(Duration::from_millis(50)),
            content("hello"),
        ]
    };
    let after_token = |rest: Vec<Step>| token().into_iter().chain(rest).collect::<Vec<_>>();
    let cases = [
        (
            "no_done",
            after_token(vec![usage("provider/m1", 4, 2, None)]),
            5,
            502,
        ),
        (
            "input_2_32",
            after_token(vec![usage("provider/m1", max + 1, 2, None), done()]),
            5,
            200,
        ),
        (
            "output_2_32",
            after_token(vec![usage("provider/m1", 4, max + 1, None), done()]),
            5,
            200,
        ),
        (
            "wrong_model",
            after_token(vec![usage("provider/other", 4, 2, None), done()]),
            5,
            200,
        ),
        ("missing_usage", after_token(vec![done()]), 5, 200),
        // Section 10.6, step 13: both token counts are conditions; a usage
        // with only one of them is not invoiced.
        (
            "input_tokens_only",
            after_token(vec![
                event(json!({"model":"provider/m1", "choices":[], "usage":{"prompt_tokens":4}})),
                done(),
            ]),
            5,
            200,
        ),
        (
            "output_tokens_only",
            after_token(vec![
                event(
                    json!({"model":"provider/m1", "choices":[], "usage":{"completion_tokens":2}}),
                ),
                done(),
            ]),
            5,
            200,
        ),
        (
            "outcome_not_terminated",
            after_token(vec![
                usage("provider/m1", 4, 2, None),
                Step::Bytes(b"data: {\"type\":\"end_without_outcome\"}\n\n".to_vec()),
            ]),
            5,
            502,
        ),
        (
            "parser_error",
            after_token(vec![
                Step::Bytes(b"data: {broken\n\n".to_vec()),
                usage("provider/m1", 4, 2, None),
                done(),
            ]),
            5,
            200,
        ),
        (
            "non_200",
            vec![
                Step::Head(503, "application/json"),
                Step::Bytes(br#"{"error":{"code":503,"message":"overloaded"}}"#.to_vec()),
            ],
            4,
            503,
        ),
        // Section 10.6, step 13: a status other than 200 is never invoiced,
        // even with a body that would be invoiced under 200; the parser reads
        // only a 200 response, so no token is seen.
        (
            "status_201",
            vec![
                Step::Head(201, SSE),
                Step::Sleep(Duration::from_millis(50)),
                content("hello"),
                usage("provider/m1", 4, 2, None),
                done(),
            ],
            4,
            201,
        ),
        // The provider refuses the seller's credentials (section 10.6, step 5).
        (
            "unauthorized",
            vec![
                Step::Head(401, "application/json"),
                Step::Bytes(br#"{"error":{"code":401,"message":"no auth"}}"#.to_vec()),
            ],
            4,
            401,
        ),
    ];
    // Section 12.3: `code` is the provider's status when it answered; a
    // break before the protocol end gives 502.
    for (index, (name, script, status, code)) in cases.into_iter().enumerate() {
        provider.script(name, script);
        let context = [0x51 + index as u8; 32];
        let response = stand.stream(context, name).await;
        let id = request_id(&response);
        response.bytes().await.unwrap();
        let receipt = stand.receipt(0, &id).await;
        assert_eq!(receipt["stalled"], false, "{name}: {receipt}");
        let certificate = failure(&receipt, stand.sign);
        assert_eq!(certificate.context, context, "{name}");
        assert_eq!(certificate.model_hash, model_hash("m1"), "{name}");
        assert_eq!(certificate.status, status, "{name}: {certificate:?}");
        assert_eq!(certificate.code, code, "{name}: {certificate:?}");
        match status {
            5 => assert!(certificate.first_token_ms >= 40, "{name}: {certificate:?}"),
            _ => assert_eq!(certificate.first_token_ms, 0, "{name}"),
        }
    }
}

/// Section 10.6, steps 6 and 11: no provider headers within T gives `504
/// provider_timeout` with a status 4 certificate and interrupts the provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stall_before_provider_headers_returns_504_with_status_four() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    provider.script(
        "late_head",
        vec![
            Step::Sleep(T * 2),
            Step::Head(200, SSE),
            content("late"),
            usage("provider/m1", 1, 1, None),
            done(),
        ],
    );
    let sent = Instant::now();
    let response = stand.stream([0x61; 32], "late_head").await;
    let elapsed = sent.elapsed();
    let id = request_id(&response);
    let refusal = infer_failure(response, 504, "provider_timeout").await;
    assert!(elapsed >= T - Duration::from_secs(1), "{elapsed:?}");
    assert!(elapsed < T + Duration::from_secs(10), "{elapsed:?}");
    let certificate = request_certificate(&refusal, stand.sign);
    assert_eq!(
        (certificate.context, certificate.status, certificate.code),
        ([0x61; 32], 4, 504)
    );
    assert_eq!(certificate.first_token_ms, 0);
    assert!(certificate.generation_ms >= 19_000, "{certificate:?}");
    let receipt = stand.receipt(0, &id).await;
    assert_eq!(receipt["http_status"], Value::Null, "{receipt}");
    assert_eq!(receipt["stalled"], true, "{receipt}");
    assert_eq!(
        receipt.get("first_token_at"),
        Some(&Value::Null),
        "{receipt}"
    );
    assert_eq!(receipt["certificate"], refusal);
    failure(&receipt, stand.sign);
    assert!(!provider.finished("late_head").await);
}

/// A stream that the core ended with its terminal error chunk: returns the
/// delivered chunks, the failure certificate and the receipt, which carries
/// the same certificate.
async fn ended_stream(
    stand: &Stand,
    response: reqwest::Response,
    sent: Instant,
    reason: &str,
    status: u8,
) -> (Vec<(Duration, Bytes)>, Tmu3, Value) {
    assert_eq!(response.status(), 200);
    let id = request_id(&response);
    let chunks = timed(response, sent).await;
    let delivered = joined(&chunks);
    assert!(
        !contains(&delivered, "late"),
        "the stream ends at the terminal error"
    );
    let metadata = terminal_error(&delivered, reason);
    let certificate = request_certificate(&metadata["certificate"], stand.sign);
    assert_eq!(certificate.status, status, "{certificate:?}");
    // Section 12.3: a stall before the first token gives 504; every other
    // refusal after the head of a 200 stream gives 502.
    let code = if reason == "stalled" && status == 4 {
        504
    } else {
        502
    };
    assert_eq!(certificate.code, code, "{certificate:?}");
    let receipt = stand.receipt(0, &id).await;
    assert_eq!(receipt["certificate"], metadata["certificate"], "{receipt}");
    assert_eq!(
        receipt["response_sha256"],
        hex::encode(Sha256::digest(&delivered))
    );
    assert_eq!(failure(&receipt, stand.sign).status, status);
    (chunks, certificate, receipt)
}

/// Section 10.6, step 11: without a first token for T the core ends the
/// stream with a terminal `stalled` error and a status 4 certificate;
/// provider keep-alive comments are not tokens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stall_before_first_token_ends_the_stream_with_a_terminal_stalled_error() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let pause = Duration::from_secs(8);
    provider.script(
        "no_token",
        vec![
            Step::Head(200, SSE),
            event(json!({"choices":[{"index":0, "delta":{"role":"assistant"}}]})),
            Step::Bytes(PROVIDER_COMMENT.to_vec()),
            Step::Sleep(pause),
            Step::Bytes(PROVIDER_COMMENT.to_vec()),
            Step::Sleep(pause),
            Step::Bytes(PROVIDER_COMMENT.to_vec()),
            Step::Sleep(T),
            content("late"),
            usage("provider/m1", 1, 1, None),
            done(),
        ],
    );
    let sent = Instant::now();
    let response = stand.stream([0x71; 32], "no_token").await;
    let (chunks, certificate, receipt) = ended_stream(&stand, response, sent, "stalled", 4).await;
    let ended = chunks.last().unwrap().0;
    assert!(ended >= T - Duration::from_secs(1), "{ended:?}");
    assert!(ended < T + Duration::from_secs(10), "{ended:?}");
    assert!(core_comments(&joined(&chunks)) >= 1);
    assert_eq!(certificate.context, [0x71; 32]);
    assert_eq!(certificate.first_token_ms, 0);
    assert!(certificate.generation_ms >= 19_000, "{certificate:?}");
    assert_eq!(receipt["stalled"], true, "{receipt}");
    assert_eq!(receipt["http_status"], 200, "{receipt}");
    assert!(!provider.finished("no_token").await);
}

/// Section 10.6, step 11: a pause longer than T after the first token ends
/// the stream with a terminal `stalled` error and a status 5 certificate;
/// keep-alive comments of the core stop at the first token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pause_longer_than_t_after_first_token_is_a_status_five_stall() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    provider.script(
        "pause",
        vec![
            Step::Head(200, SSE),
            Step::Sleep(Duration::from_millis(50)),
            content("hello"),
            Step::Bytes(PROVIDER_COMMENT.to_vec()),
            // If this comment restarted T, the stall would come about 38 s
            // after the first token, 8 s after the bound below.
            Step::Sleep(T - Duration::from_secs(2)),
            Step::Bytes(PROVIDER_COMMENT.to_vec()),
            Step::Sleep(T),
            content("late"),
            usage("provider/m1", 1, 1, None),
            done(),
        ],
    );
    let sent = Instant::now();
    let response = stand.stream([0x72; 32], "pause").await;
    let (chunks, certificate, receipt) = ended_stream(&stand, response, sent, "stalled", 5).await;
    let first = first_at(&chunks, "hello").unwrap();
    let ended = first_at(&chunks, "finish_reason").unwrap();
    assert!(
        ended - first >= T - Duration::from_secs(1),
        "{first:?} {ended:?}"
    );
    assert!(
        ended - first < T + Duration::from_secs(10),
        "{first:?} {ended:?}"
    );
    assert_eq!(core_comments(&joined(&chunks)), 0);
    assert_eq!(certificate.context, [0x72; 32]);
    assert!(certificate.first_token_ms >= 40, "{certificate:?}");
    assert!(
        certificate.generation_ms >= certificate.first_token_ms + 19_000,
        "{certificate:?}"
    );
    assert_eq!(receipt["stalled"], true, "{receipt}");
    assert!(!provider.finished("pause").await);
}

/// Sections 10.6, step 11, and 11.2: every `content()` after the first
/// restarts the count of T, so a stream with a token every T/2 runs for
/// 2.5 T after its first token and is invoiced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_content_event_restarts_the_stall_count() {
    let stand = router_stand(4).await;
    let mut script = vec![
        Step::Head(200, SSE),
        Step::Sleep(Duration::from_millis(50)),
        content("hello"),
    ];
    for _ in 0..5 {
        script.extend([Step::Sleep(T / 2), content(" more")]);
    }
    script.extend([usage("provider/m1", 4, 6, None), done()]);
    stand.providers[0].script("steady", script.clone());
    let response = stand.stream([0x79; 32], "steady").await;
    assert_eq!(response.status(), 200);
    let id = request_id(&response);
    let delivered = bounded(response.bytes()).await.unwrap();
    assert_eq!(delivered.as_ref(), wire(&script).as_slice());
    assert!(stand.providers[0].finished("steady").await);
    let receipt = stand.receipt(0, &id).await;
    assert_eq!(receipt["complete"], true, "{receipt}");
    assert_eq!(receipt["stalled"], false, "{receipt}");
    assert_eq!(receipt["certified"], true, "{receipt}");
    let certificate = request_certificate(&receipt["certificate"], stand.sign);
    assert_eq!((certificate.context, certificate.status), ([0x79; 32], 1));
    assert_eq!((certificate.input, certificate.output), (4, 6));
    assert!(certificate.first_token_ms >= 40, "{certificate:?}");
    assert!(
        certificate.generation_ms >= certificate.first_token_ms + 49_500,
        "{certificate:?}"
    );
}

/// Section 10.6, step 11 and section 11.2: a provider error reported through
/// `Progress::provider_error` ends the stream with a terminal
/// `provider_error` carrying the provider code and at most 1 KiB of its text.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_error_events_end_the_stream_with_status_four_or_five() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let long = "e".repeat(2000);
    let cases = [
        (
            "error_first",
            vec![
                Step::Head(200, SSE),
                event(json!({"error":{"code":503, "message":long}})),
                done(),
            ],
            4,
            503,
            &long[..1024],
        ),
        (
            "error_later",
            vec![
                Step::Head(200, SSE),
                Step::Sleep(Duration::from_millis(50)),
                content("hello"),
                event(json!({"error":{"code":502, "message":"upstream failed"}})),
                done(),
            ],
            5,
            502,
            "upstream failed",
        ),
    ];
    for (index, (name, script, status, code, raw)) in cases.into_iter().enumerate() {
        provider.script(name, script);
        let context = [0x73 + index as u8; 32];
        let sent = Instant::now();
        let response = stand.stream(context, name).await;
        let (chunks, certificate, _) =
            ended_stream(&stand, response, sent, "provider_error", status).await;
        let metadata = terminal_error(&joined(&chunks), "provider_error");
        assert_eq!(metadata["provider_code"], code, "{name}");
        assert_eq!(metadata["raw"], raw, "{name}");
        assert_eq!(certificate.context, context);
        if status == 5 {
            assert!(certificate.first_token_ms >= 40, "{certificate:?}");
        } else {
            assert_eq!(certificate.first_token_ms, 0);
        }
    }
}

/// Sections 8.2 and 11.2, rule 2: a provider error text that echoes the
/// working key reaches `raw` with every occurrence of the key replaced before
/// the core cuts the text to 1 KiB, so no part of the key stays at the cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_error_text_never_carries_the_working_key() {
    const KEY: &str = "sk-or-router-working-key";
    let stand = stand(1, |_| json!({OPENROUTER:openrouter_profile(json!({}))})).await;
    stand
        .activate(OPENROUTER, 1, br#"{"management_key":"router-management"}"#)
        .await;
    // Cut first, the first 14 bytes of the key would stay in `raw`.
    let long = "e".repeat(1010);
    let cases = [
        (
            "echo_at_cut",
            format!("{long}{KEY} rejected"),
            format!("{long}[REDACTED] rej"),
        ),
        (
            "echo_twice",
            format!("key {KEY} is not {KEY}"),
            "key [REDACTED] is not [REDACTED]".to_owned(),
        ),
    ];
    for (index, (name, message, raw)) in cases.into_iter().enumerate() {
        stand.providers[0].script(
            name,
            vec![
                Step::Head(200, SSE),
                event(json!({"error":{"code":401, "message":message}})),
                done(),
            ],
        );
        let context = [0xe1 + index as u8; 32];
        let body = json!({"messages":[], "script":name});
        let sent = Instant::now();
        let response = stand
            .infer(0, OPENROUTER, "alpha-model", context, true, body)
            .await;
        let (chunks, _, _) = ended_stream(&stand, response, sent, "provider_error", 4).await;
        let metadata = terminal_error(&joined(&chunks), "provider_error");
        assert_eq!(metadata["provider_code"], 401, "{name}");
        assert_eq!(metadata["raw"], raw, "{name}");
    }
}

/// Sections 11.2, rule 2, and 12.2 (TM-15): a provider response that echoes the working key in
/// its usage object, its `id` or its `model` reaches the receipt with every occurrence replaced
/// in that field and no byte of the key, as text or hex, anywhere in the receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_echoed_in_usage_id_or_model_never_reaches_the_receipt() {
    const KEY: &str = "sk-or-router-working-key";
    let stand = stand(1, |_| json!({OPENROUTER:openrouter_profile(json!({}))})).await;
    stand
        .activate(OPENROUTER, 1, br#"{"management_key":"router-management"}"#)
        .await;
    let usage = json!({"prompt_tokens":12, "completion_tokens":8, "cost":0.001});
    let mut echoed = usage.clone();
    echoed["note"] = json!(format!("key {KEY}"));
    let cases = [
        (
            "usage",
            "gen-router".to_owned(),
            "vendor/alpha".to_owned(),
            echoed,
        ),
        (
            "upstream_id",
            format!("gen-{KEY}"),
            "vendor/alpha".to_owned(),
            usage.clone(),
        ),
        (
            "model_reported",
            "gen-router".to_owned(),
            KEY.to_owned(),
            usage,
        ),
    ];
    for (index, (field, id, model, usage)) in cases.into_iter().enumerate() {
        let script = format!("receipt_echo_{field}");
        stand.providers[0].script(
            &script,
            vec![
                Step::Head(200, SSE),
                content("hello"),
                event(json!({"id":id, "model":model, "choices":[], "usage":usage})),
                done(),
            ],
        );
        let body = json!({"messages":[], "script":script});
        let context = [0xf1 + index as u8; 32];
        let response = stand
            .infer(0, OPENROUTER, "alpha-model", context, true, body)
            .await;
        assert_eq!(response.status(), 200, "{field}");
        let request = request_id(&response);
        response.bytes().await.unwrap();
        let receipt = stand.receipt(0, &request).await;
        let text = receipt.to_string();
        assert!(!text.contains(KEY), "{field}: {text}");
        assert!(!text.contains(&hex::encode(KEY)), "{field}: {text}");
        assert!(
            receipt[field].to_string().contains("[REDACTED]"),
            "{field}: {text}"
        );
    }
}

/// Section 10.6, step 7, and section 11.2, rule 2: the provider's bytes and
/// `Content-Type` reach the seller program with every occurrence of the
/// working key replaced: in a stream, in a body with an error status and when
/// the key is split between two fragments.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forwarded_provider_bytes_never_carry_the_working_key() {
    const KEY: &str = "sk-or-router-working-key";
    const ECHO_TYPE: &str = "application/json; echo=sk-or-router-working-key";
    assert!(ECHO_TYPE.ends_with(KEY));
    let stand = stand(1, |_| json!({OPENROUTER:openrouter_profile(json!({}))})).await;
    stand
        .activate(OPENROUTER, 1, br#"{"management_key":"router-management"}"#)
        .await;
    let echo = json!({"error":{"code":401, "message":format!("invalid key {KEY}")}});
    let wire = format!("data: {echo}\n\n").into_bytes();
    let split = format!("data: {echo}").find(KEY).unwrap() + KEY.len() / 2;
    let cases = [
        (
            "echo_stream",
            vec![Step::Head(200, SSE), event(echo.clone()), done()],
            200,
            SSE,
        ),
        (
            "echo_split",
            vec![
                Step::Head(200, SSE),
                Step::Bytes(wire[..split].to_vec()),
                Step::Sleep(Duration::from_millis(50)),
                Step::Bytes(wire[split..].to_vec()),
                done(),
            ],
            200,
            SSE,
        ),
        (
            "echo_status",
            vec![
                Step::Head(401, ECHO_TYPE),
                Step::Bytes(echo.to_string().into_bytes()),
            ],
            401,
            "application/json; echo=[REDACTED]",
        ),
    ];
    for (index, (name, script, status, content_type)) in cases.into_iter().enumerate() {
        stand.providers[0].script(name, script);
        let context = [0xe8 + index as u8; 32];
        let body = json!({"messages":[], "script":name});
        let response = stand
            .infer(0, OPENROUTER, "alpha-model", context, true, body)
            .await;
        assert_eq!(response.status().as_u16(), status, "{name}");
        assert_eq!(response.headers()["content-type"], content_type, "{name}");
        let bytes = response.bytes().await.unwrap();
        assert!(!contains(&bytes, KEY), "{name}");
        assert!(contains(&bytes, "invalid key [REDACTED]"), "{name}");
    }
}

/// Section 18, item 4, and section 11.2, rule 2, through the Groq plugin: the
/// provider's bytes and `Content-Type` reach the seller program, and its error
/// text reaches `raw`, with every whole occurrence of the API key replaced: in a
/// stream, in a JSON body, in a body with an error status and when the key is
/// split between two fragments. `GROQ_SSE` and `GROQ_JSON` are the content
/// types that Groq answers with (`tee-miner-provider-openai/tests/fixtures`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn groq_forwarded_bytes_and_raw_never_carry_the_api_key() {
    const KEY: &str = "gsk_groq-working-key";
    const GROQ_SSE: &str = "text/event-stream";
    const GROQ_JSON: &str = "application/json";
    const ECHO_TYPE: &str = "application/json; echo=gsk_groq-working-key";
    assert!(ECHO_TYPE.ends_with(KEY));
    let stand = stand(1, |_| {
        json!({GROQ:{"plugin":"openai-chat-completions", "origins":{"api":"https://api.groq.com"},
            "params":{"base_path":"/openai/v1"},
            "max_concurrent":4, "data_policy":"unspecified",
            "models":{"alpha-model":{"provider_model":"vendor/alpha", "reported":["vendor/alpha"]}}}})
    })
    .await;
    let credential = json!({"base_url":"https://api.groq.com/openai/v1","api_key":KEY}).to_string();
    stand.activate(GROQ, 1, credential.as_bytes()).await;
    let echo = json!({"error":{"code":401, "message":format!("invalid key {KEY}")}});
    let wire = format!("data: {echo}\n\n").into_bytes();
    let split = format!("data: {echo}").find(KEY).unwrap() + KEY.len() / 2;
    let body = echo.to_string().into_bytes();
    let cases = [
        (
            "echo_stream",
            true,
            vec![Step::Head(200, GROQ_SSE), event(echo.clone()), done()],
            200,
            GROQ_SSE,
        ),
        (
            "echo_body",
            false,
            vec![Step::Head(200, GROQ_JSON), Step::Bytes(body.clone())],
            200,
            GROQ_JSON,
        ),
        (
            "echo_split",
            true,
            vec![
                Step::Head(200, GROQ_SSE),
                Step::Bytes(wire[..split].to_vec()),
                Step::Sleep(Duration::from_millis(50)),
                Step::Bytes(wire[split..].to_vec()),
                done(),
            ],
            200,
            GROQ_SSE,
        ),
        (
            "echo_status",
            false,
            vec![Step::Head(401, ECHO_TYPE), Step::Bytes(body)],
            401,
            "application/json; echo=[REDACTED]",
        ),
    ];
    for (index, (name, stream, script, status, content_type)) in cases.into_iter().enumerate() {
        stand.providers[0].script(name, script);
        let context = [0xf0 + index as u8; 32];
        let body = json!({"messages":[], "script":name});
        let response = stand
            .infer(0, GROQ, "alpha-model", context, stream, body)
            .await;
        assert_eq!(response.status().as_u16(), status, "{name}");
        assert_eq!(response.headers()["content-type"], content_type, "{name}");
        let bytes = response.bytes().await.unwrap();
        assert!(!contains(&bytes, KEY), "{name}");
        assert!(contains(&bytes, "invalid key [REDACTED]"), "{name}");
        if stream {
            let metadata = terminal_error(&bytes, "provider_error");
            assert_eq!(metadata["raw"], "invalid key [REDACTED]", "{name}");
        }
    }
}

/// Section 11.2, rule 2: the decoder holds back the end of the last unfinished
/// line, at most the key's length minus one byte, whatever its bytes, so the
/// delivered fragment ends do not tell whether text that the buyer chose
/// begins the working key, streamed or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivered_fragment_ends_do_not_tell_whether_text_begins_the_working_key() {
    const KEY: &str = "sk-or-router-working-key";
    let stand = stand(1, |_| json!({OPENROUTER:openrouter_profile(json!({}))})).await;
    stand
        .activate(OPENROUTER, 1, br#"{"management_key":"router-management"}"#)
        .await;
    for stream in [false, true] {
        let mut ends = vec![];
        // A beginning of the key, and the same text with its last byte changed.
        for (index, text) in [&KEY[..14], "sk-or-router-x"].into_iter().enumerate() {
            let (first, second, content_type) = match stream {
                false => (
                    format!(
                        r#"{{"id":"gen","model":"vendor/alpha","choices":[{{"index":0,"message":{{"role":"assistant","content":"say {text}"#
                    ),
                    r#" end"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#.to_owned(),
                    "application/json",
                ),
                true => (
                    format!(
                        r#"data: {{"id":"gen","model":"vendor/alpha","choices":[{{"index":0,"delta":{{"content":"say {text}"#
                    ),
                    " end\"}}],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n"
                        .to_owned(),
                    SSE,
                ),
            };
            let script = format!("text_{stream}_{index}");
            stand.providers[0].script(
                &script,
                vec![
                    Step::Head(200, content_type),
                    Step::Bytes(first.clone().into_bytes()),
                    Step::Sleep(Duration::from_millis(300)),
                    Step::Bytes(second.clone().into_bytes()),
                ],
            );
            let context = [0xd0 + 2 * u8::from(stream) + index as u8; 32];
            let body = json!({"messages":[], "script":script});
            let sent = Instant::now();
            let response = stand
                .infer(0, OPENROUTER, "alpha-model", context, stream, body)
                .await;
            assert_eq!(response.status(), 200);
            let chunks = timed(response, sent).await;
            assert_eq!(joined(&chunks), format!("{first}{second}").into_bytes());
            let sizes = chunks.iter().map(|(_, chunk)| chunk.len());
            ends.push(sizes.collect::<Vec<_>>());
        }
        assert_eq!(ends[0], ends[1], "stream = {stream}");
    }
}

/// Section 10.6, step 7: a response with a `Content-Encoding` other than
/// `identity`, which the client never asks for (section 11.4), or with a
/// transfer coding other than `chunked`, which the client does not remove, is
/// a provider error and its bytes are not forwarded, because a decoder cannot
/// find the working key in encoded bytes (section 11.2, rule 2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn encoded_provider_response_is_a_provider_error() {
    let stand = stand(1, |_| json!({OPENROUTER:openrouter_profile(json!({}))})).await;
    stand
        .activate(OPENROUTER, 1, br#"{"management_key":"router-management"}"#)
        .await;
    // Each content type ends its header line, so the encoding is a header of
    // its own; the stand's `transfer-encoding: chunked` follows a transfer coding.
    let gzip = "application/json\r\ncontent-encoding: gzip";
    let identity = "application/json\r\ncontent-encoding: identity";
    let transfer = "application/json\r\ntransfer-encoding: gzip";
    let cases = [
        ("gzip_200", 200, gzip, 502),
        ("identity", 200, identity, 200),
        ("gzip_transfer", 200, transfer, 502),
        ("gzip_401", 401, gzip, 401),
    ];
    for (index, (name, status, head, code)) in cases.into_iter().enumerate() {
        stand.providers[0].script(
            name,
            vec![
                Step::Head(status, head),
                Step::Bytes(br#"{"error":{"code":401,"message":"encoded"}}"#.to_vec()),
            ],
        );
        let context = [0xec + index as u8; 32];
        let body = json!({"messages":[], "script":name});
        let response = stand
            .infer(0, OPENROUTER, "alpha-model", context, false, body)
            .await;
        let id = request_id(&response);
        if code == 200 {
            assert_eq!(response.status(), 200, "{name}");
            let bytes = response.bytes().await.unwrap();
            assert!(contains(&bytes, "encoded"), "{name}");
            continue;
        }
        let refusal = infer_failure(response, 502, "provider_error").await;
        let certificate = request_certificate(&refusal, stand.sign);
        assert_eq!((certificate.status, certificate.code), (4, code), "{name}");
        let receipt = stand.receipt(0, &id).await;
        assert_eq!(receipt["http_status"], status, "{receipt}");
    }
}

/// Sections 11.6 and 12.4, and section 11.2, rule 2: a key report of the
/// provider that echoes the working key reaches the purchase report with the
/// key replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn purchase_report_never_carries_the_working_key() {
    const KEY: &str = "sk-or-router-working-key";
    let stand = stand(1, |_| json!({OPENROUTER:openrouter_profile(json!({}))})).await;
    stand
        .activate(OPENROUTER, 1, br#"{"management_key":"router-management"}"#)
        .await;
    let response = stand.api.tools[0]
        .get("http://localhost/v1/purchase-report?profile=https://openrouter.ai/api/v1")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let envelope = response.json().await.unwrap();
    let (payload, report) = verify_envelope(envelope, stand.sign, b"tee-miner/v1/purchase\0");
    assert!(!contains(&payload, KEY));
    assert_eq!(report["data"], json!({"label":"[REDACTED]","usage":0.5}));
}

/// Section 12.4: an account spend of an operator key is reported as exactly that,
/// `key_origin = operator` and `scope = account`, with the provider's data byte for byte, and
/// altering any field of the signed report, the scope and the key fields included, breaks its
/// signature.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn purchase_report_states_an_account_scope_and_signs_every_field() {
    let stand = stand(
        1,
        |ports| json!({ROUTER:router_profile(ports[0], &["m1"], 1)}),
    )
    .await;
    let credential = format!(r#"{{"token":"{ACCOUNT_SCOPE}"}}"#);
    stand.activate(ROUTER, 1, credential.as_bytes()).await;
    stand.wait_busy(ROUTER, 0).await;
    let response = stand.api.tools[0]
        .get(format!(
            "http://localhost/v1/purchase-report?profile={ROUTER}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let envelope: Value = response.json().await.unwrap();
    let (payload, report) =
        verify_envelope(envelope.clone(), stand.sign, b"tee-miner/v1/purchase\0");
    assert_eq!(report["v"], 1);
    assert_eq!(report["type"], "purchase");
    assert_eq!(report["profile"], ROUTER);
    assert_eq!(report["key_origin"], "operator");
    assert_eq!(report["key_id"], ACCOUNT_SCOPE);
    assert_eq!(report["scope"], "account");
    let raw: RawEnvelopeFields = serde_json::from_slice(&payload).unwrap();
    assert_eq!(raw.data.unwrap().get(), r#"{"account_spent":11}"#);
    let signature =
        Signature::from_slice(&hex::decode(envelope["sig"].as_str().unwrap()).unwrap()).unwrap();
    let signer = VerifyingKey::from_bytes(&stand.sign).unwrap();
    let alterations = [
        ("v", json!(2)),
        ("type", json!("receipt")),
        ("signer", json!("00".repeat(32))),
        ("profile", json!(ROUTER_A)),
        ("key_origin", json!("miner")),
        ("key_id", json!("another-key")),
        ("scope", json!("key")),
        (
            "observed_at",
            json!(report["observed_at"].as_u64().unwrap() + 1),
        ),
        ("data", json!({"account_spent":12})),
    ];
    assert_eq!(
        alterations.len(),
        report.as_object().unwrap().len(),
        "{report}"
    );
    let text = std::str::from_utf8(&payload).unwrap();
    for (field, value) in alterations {
        let fragment = |value: &Value| format!("\"{field}\":{value}");
        let original = fragment(&report[field]);
        assert_eq!(text.matches(&original).count(), 1, "{field}");
        let altered = text.replace(&original, &fragment(&value));
        let mut hasher = Sha256::new();
        hasher.update(b"tee-miner/v1/purchase\0");
        hasher.update(altered.as_bytes());
        assert!(
            signer
                .verify_strict(&hasher.finalize(), &signature)
                .is_err(),
            "{field}"
        );
    }
}

/// Section 10.6, step 11: a decoder error ends the stream with a terminal
/// `decode_error`, status 4 before the first token and 5 after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decoder_error_ends_the_stream_with_decode_error() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let poison = || Step::Bytes(b"data: POISON\n\n".to_vec());
    let cases = [
        (
            "poison_first",
            vec![Step::Head(200, SSE), poison(), content("late"), done()],
            4,
        ),
        (
            "poison_later",
            vec![
                Step::Head(200, SSE),
                Step::Sleep(Duration::from_millis(50)),
                content("hello"),
                Step::Sleep(Duration::from_millis(50)),
                poison(),
                content("late"),
                usage("provider/m1", 1, 1, None),
                done(),
            ],
            5,
        ),
    ];
    for (index, (name, script, status)) in cases.into_iter().enumerate() {
        provider.script(name, script);
        let context = [0x75 + index as u8; 32];
        let body = json!({"messages":[], "script":name, "poison":true});
        let sent = Instant::now();
        let response = stand.infer(0, ROUTER, "m1", context, true, body).await;
        let (_, certificate, _) =
            ended_stream(&stand, response, sent, "decode_error", status).await;
        assert_eq!(certificate.context, context);
    }
}

/// Section 10.6, step 8 and section 17: while there is no first token the
/// seller gets an SSE keep-alive comment every 10 s, and none after it; the
/// comments are part of the delivered bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keep_alive_reaches_the_seller_only_until_the_first_token() {
    let stand = router_stand(4).await;
    let pause = Duration::from_secs(12);
    let script = vec![
        Step::Head(200, SSE),
        Step::Sleep(pause),
        content("hello"),
        Step::Sleep(pause),
        content(" world"),
        usage("provider/m1", 2, 2, None),
        done(),
    ];
    stand.providers[0].script("keep_alive", script.clone());
    let sent = Instant::now();
    let response = stand.stream([0x77; 32], "keep_alive").await;
    let id = request_id(&response);
    let chunks = timed(response, sent).await;
    let delivered = joined(&chunks);
    let split = delivered
        .windows(5)
        .position(|window| window == b"hello")
        .unwrap();
    assert!(core_comments(&delivered[..split]) >= 1);
    assert_eq!(core_comments(&delivered[split..]), 0);
    let mut seen = vec![];
    let first_comment = chunks.iter().find_map(|(at, chunk)| {
        seen.extend_from_slice(chunk);
        (core_comments(&seen) > 0).then_some(*at)
    });
    let first_comment = first_comment.unwrap();
    assert!(first_comment >= Duration::from_secs(9), "{first_comment:?}");
    assert!(first_comment <= pause, "{first_comment:?}");
    assert_eq!(without_core_comments(&delivered), wire(&script));
    let receipt = stand.receipt(0, &id).await;
    assert_eq!(
        receipt["response_sha256"],
        hex::encode(Sha256::digest(&delivered))
    );
    assert_eq!(receipt["certified"], true, "{receipt}");
    let certificate = request_certificate(&receipt["certificate"], stand.sign);
    assert_eq!(certificate.status, 1);
    assert!(certificate.first_token_ms >= 11_500, "{certificate:?}");
    assert!(certificate.generation_ms >= 23_500, "{certificate:?}");
}

/// Sections 10.6 and 11.2: with `stream = false` there is no stall
/// threshold, the parser reports content once, and `first_token_ms` equals
/// `generation_ms`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nonstream_response_has_no_stall_threshold_and_one_content_event() {
    let stand = router_stand(4).await;
    let body = br#"{"id":"gen-router","model":"provider/m1","choices":[{"index":0,"message":{"role":"assistant","content":"hi"}}],"usage":{"prompt_tokens":6,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":2}}}"#;
    stand.providers[0].script(
        "json",
        vec![
            Step::Sleep(T + Duration::from_secs(2)),
            Step::Head(200, "application/json"),
            Step::Bytes(body.to_vec()),
        ],
    );
    let request = json!({"messages":[], "script":"json"});
    let response = stand
        .infer(0, ROUTER, "m1", [0x78; 32], false, request)
        .await;
    assert_eq!(response.status(), 200);
    let id = request_id(&response);
    assert_eq!(response.bytes().await.unwrap().as_ref(), body);
    let receipt = stand.receipt(0, &id).await;
    assert_eq!(receipt["stream"], false, "{receipt}");
    assert_eq!(receipt["stalled"], false, "{receipt}");
    assert_eq!(receipt["certified"], true, "{receipt}");
    let certificate = request_certificate(&receipt["certificate"], stand.sign);
    assert_eq!(
        (
            certificate.status,
            certificate.input,
            certificate.output,
            certificate.cached
        ),
        (1, 6, 3, 2)
    );
    assert_eq!(certificate.first_token_ms, certificate.generation_ms);
    assert!(certificate.generation_ms >= 21_000, "{certificate:?}");
}

/// Section 10.6, steps 5 and 6: a refusal of `prepare` and a failure before
/// the provider headers return the error with a status 4 certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prepare_and_send_failures_return_status_four_certificates() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    // Section 12.3: `code` is 422 for a plugin refusal of the body, the
    // provider's status, 504 for a timeout and 401 for the seller's
    // credentials, whose HTTP answer is unchanged.
    for (index, (prepare, status, code, certificate_code)) in [
        ("reject", 422, "rejected_by_plugin", 422),
        ("provider", 502, "provider_error", 503),
        ("timeout", 504, "provider_timeout", 504),
        ("credential", 400, "bad_secret", 401),
    ]
    .into_iter()
    .enumerate()
    {
        let context = [0x81 + index as u8; 32];
        let body = json!({"messages":[], "script":"never", "prepare":prepare});
        let response = stand.infer(0, ROUTER, "m1", context, true, body).await;
        let certificate = infer_failure(response, status, code).await;
        let certificate = request_certificate(&certificate, stand.sign);
        assert_eq!(
            (certificate.context, certificate.status, certificate.code),
            (context, 4, certificate_code),
            "{prepare}"
        );
        assert_eq!(certificate.model_hash, model_hash("m1"));
        assert_eq!(
            (
                certificate.input,
                certificate.output,
                certificate.cached,
                certificate.first_token_ms
            ),
            (0, 0, 0, 0)
        );
    }
    assert!(provider.tool_requests().is_empty());

    assert_eq!(stand.finish_claim(ROUTER, "m1", 2).await["ok"], true);
    provider.script("hang_up", vec![]);
    let response = stand.stream([0x85; 32], "hang_up").await;
    let id = request_id(&response);
    let refusal = infer_failure(response, 502, "provider_error").await;
    let certificate = request_certificate(&refusal, stand.sign);
    assert_eq!(
        (certificate.context, certificate.status, certificate.code),
        ([0x85; 32], 4, 502)
    );
    assert_eq!(certificate.first_token_ms, 0);
    let receipt = stand.receipt(0, &id).await;
    assert_eq!(receipt["http_status"], Value::Null, "{receipt}");
    assert_eq!(receipt["stalled"], false, "{receipt}");
    assert_eq!(receipt["certificate"], refusal, "{receipt}");
    failure(&receipt, stand.sign);
}

/// Section 11.2 and section 12.3: `Outcome.malformed` keeps the invoice and
/// signs status 6.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_function_call_is_paid_as_status_six() {
    let stand = router_stand(4).await;
    stand.providers[0].script(
        "malformed",
        vec![
            Step::Head(200, SSE),
            content("call"),
            event(json!({"choices":[], "malformed":true})),
            usage("provider/m1", 7, 3, Some(1)),
            done(),
        ],
    );
    let response = stand.stream([0x85; 32], "malformed").await;
    let id = request_id(&response);
    response.bytes().await.unwrap();
    let receipt = stand.receipt(0, &id).await;
    assert_eq!(receipt["certified"], true, "{receipt}");
    let certificate = request_certificate(&receipt["certificate"], stand.sign);
    assert_eq!(
        (
            certificate.status,
            certificate.input,
            certificate.output,
            certificate.cached
        ),
        (6, 7, 3, 1)
    );
    assert_eq!(certificate.code, 200);
}

/// Section 10.9: the seller claims each selected model, one group at a
/// time, through the normal slots; each probe signs status 2 with a
/// zero context, its receipt has no tool and is readable by every tool, and
/// a failed probe keeps the model.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_probe_runs_per_model_one_at_a_time_and_occupies_slots() {
    let stand = stand(
        1,
        |ports| json!({ROUTER:router_profile(ports[0], &["m1", "m2"], 1)}),
    )
    .await;
    let provider = stand.providers[0].clone();
    let probe = |model: &str| {
        let provider_model = format!("provider/{model}");
        vec![
            Step::Head(200, SSE),
            content("OK"),
            usage(&provider_model, 7, 1, None),
            done(),
        ]
    };
    let mut held = probe("m1");
    held.insert(1, Step::Signal("probe"));
    held.insert(2, Step::Wait("probe"));
    provider.probe_script("provider/m1", held);
    provider.probe_script("provider/m2", probe("m2"));
    let before = stand.api.status().await["profiles"][ROUTER].clone();
    assert_eq!(before.get("probe"), Some(&Value::Null), "{before}");
    assert_eq!(
        stand
            .secret(ROUTER, 1, br#"{"token":"token-probe"}"#)
            .await
            .status(),
        200
    );
    stand.api.configure_probes(&stand.operator, 1).await;
    assert!(provider.probes().is_empty());
    assert_eq!(stand.claim(ROUTER, "m1", 1).await["done"], false);
    provider.reached("probe").await;
    let busy = stand.stream([0x91; 32], "never").await;
    let certificate = infer_failure(busy, 429, "busy").await;
    let certificate = request_certificate(&certificate, stand.sign);
    assert_eq!((certificate.context, certificate.status), ([0x91; 32], 3));
    assert_eq!(
        stand.slots(ROUTER).await,
        json!({"max":1, "busy":1, "free":0})
    );
    provider.release("probe");
    assert_eq!(stand.finish_claim(ROUTER, "m1", 1).await["ok"], true);
    assert_eq!(stand.finish_claim(ROUTER, "m2", 2).await["ok"], true);
    stand.wait_busy(ROUTER, 0).await;

    let mut probes = provider.probes();
    probes.sort_by_key(|probe| probe.body["model"].to_string());
    assert_eq!(
        probes
            .iter()
            .map(|probe| probe.body.clone())
            .collect::<Vec<_>>(),
        ["provider/m1", "provider/m2"].map(|model| json!({
            "messages":[{"role":"user", "content":"probe"}], "max_tokens":64,
            "model":model, "stream":true}))
    );
    assert!(probes
        .iter()
        .all(|probe| probe.authorization == "Bearer token-probe"));
    assert_eq!(provider.probes_max.load(Ordering::SeqCst), 1);
    let status = stand.api.status().await;
    let results = &status["profiles"][ROUTER]["probe"];
    for model in ["m1", "m2"] {
        let entry = &results[model];
        assert_eq!(entry["ok"], true, "{results}");
        let id = entry["request_id"].as_str().unwrap();
        for tool in [0, 1] {
            let receipt = stand.receipt(tool, id).await;
            assert_eq!(receipt["tool"], Value::Null, "{receipt}");
            let certificate = request_certificate(&receipt["certificate"], stand.sign);
            assert_eq!(
                (
                    certificate.context,
                    certificate.model_hash,
                    certificate.status
                ),
                ([0; 32], model_hash(model), 2)
            );
            assert_eq!(
                (certificate.input, certificate.output, certificate.cached),
                (7, 1, 0)
            );
        }
    }

    provider.script("after_probe", success("provider/m1", 4, 4, None));
    let response = stand.stream([0x92; 32], "after_probe").await;
    let id = request_id(&response);
    response.bytes().await.unwrap();
    assert_eq!(stand.receipt(0, &id).await["certified"], true);

    // A rejected credential preserves the prior results and leaves its sequence free.
    let rejected = stand.secret(ROUTER, 3, br#"{"token":7}"#).await;
    assert_error(rejected, 400, "bad_secret").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(provider.probes().len(), 2);
    assert_eq!(
        stand.api.status().await["profiles"][ROUTER]["probe"],
        *results
    );

    provider.probe_script("provider/m1", probe("m1"));
    provider.probe_script(
        "provider/m2",
        vec![
            Step::Head(500, "application/json"),
            Step::Bytes(br#"{"error":"down"}"#.to_vec()),
        ],
    );
    assert_eq!(
        stand
            .secret(ROUTER, 3, br#"{"token":"token-probe-2"}"#)
            .await
            .status(),
        200
    );
    assert_eq!(provider.probes().len(), 2);
    assert_eq!(stand.finish_claim(ROUTER, "m1", 3).await["ok"], true);
    assert_eq!(stand.finish_claim(ROUTER, "m2", 4).await["ok"], false);
    let status = stand.api.status().await;
    let entry = &status["profiles"][ROUTER];
    assert_eq!(entry["models"], json!(["m1", "m2"]), "{entry}");
    assert_eq!(entry["probe"]["m1"]["ok"], true, "{entry}");
    assert_eq!(entry["probe"]["m2"]["ok"], false, "{entry}");
    assert_eq!(provider.probes().len(), 4);
    assert!(provider.probes()[2..]
        .iter()
        .all(|probe| probe.authorization == "Bearer token-probe-2"));
    stand.wait_busy(ROUTER, 0).await;
    provider.script("failed_probe_model", success("provider/m2", 4, 4, None));
    let body = json!({"messages":[], "script":"failed_probe_model"});
    let response = stand.infer(1, ROUTER, "m2", [0x93; 32], true, body).await;
    let id = request_id(&response);
    response.bytes().await.unwrap();
    let receipt = stand.receipt(1, &id).await;
    assert_eq!(receipt["certified"], true, "{receipt}");
    assert_eq!(
        request_certificate(&receipt["certificate"], stand.sign).model_hash,
        model_hash("m2")
    );
}

/// Section 12.3: a certificate has no sequence number and the miner does not
/// deduplicate contexts; every request with the same context is signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_context_is_certified_per_request_without_deduplication() {
    let stand = router_stand(4).await;
    let context = [0x95; 32];
    let mut certificates = vec![];
    for (name, input, output) in [("first", 3, 2), ("second", 5, 4)] {
        stand.providers[0].script(name, success("provider/m1", input, output, None));
        let response = stand.stream(context, name).await;
        let id = request_id(&response);
        response.bytes().await.unwrap();
        let receipt = stand.receipt(0, &id).await;
        assert_eq!(receipt["certified"], true, "{receipt}");
        let certificate = request_certificate(&receipt["certificate"], stand.sign);
        assert_eq!((certificate.context, certificate.status), (context, 1));
        assert_eq!(
            (u64::from(certificate.input), u64::from(certificate.output)),
            (input, output)
        );
        certificates.push(receipt["certificate"].clone());
    }
    assert_ne!(certificates[0], certificates[1]);
}

/// Section 10.6, parallelism: streams of two tools over two profiles and
/// providers run at once; each request gets its own certificate and a
/// receipt only for its tool, and each provider sees only its own requests
/// and key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_streams_across_tools_profiles_and_providers_stay_isolated() {
    let stand = stand(2, |ports| {
        json!({ROUTER_A:router_profile(ports[0], &["m1", "m2"], 48),
               ROUTER_B:router_profile(ports[1], &["m1"], 48)})
    })
    .await;
    stand.activate(ROUTER_A, 1, br#"{"token":"token-a"}"#).await;
    stand.activate(ROUTER_B, 3, br#"{"token":"token-b"}"#).await;
    stand.wait_busy(ROUTER_A, 0).await;
    stand.wait_busy(ROUTER_B, 0).await;
    let (a, b) = (&stand.providers[0], &stand.providers[1]);
    b.script(
        "long",
        vec![
            Step::Head(200, SSE),
            content("hello"),
            Step::Signal("long"),
            Step::Wait("long"),
            usage("provider/m1", 1, 1, None),
            done(),
        ],
    );
    let body = json!({"messages":[], "script":"long"});
    let long = stand.infer(1, ROUTER_B, "m1", [0xa0; 32], true, body).await;
    let long_id = request_id(&long);
    b.reached("long").await;
    let plan: Vec<(usize, &str, &str, [u8; 32], String)> = (0..64u8)
        .map(|i| {
            let (profile, model) = match i % 3 {
                0 => (ROUTER_B, "m1"),
                1 => (ROUTER_A, "m1"),
                _ => (ROUTER_A, "m2"),
            };
            (
                usize::from(i % 2),
                profile,
                model,
                [i + 1; 32],
                format!("s{i}"),
            )
        })
        .collect();
    for (i, (_, profile, model, _, name)) in plan.iter().enumerate() {
        let provider = if *profile == ROUTER_B { b } else { a };
        let i = i as u64;
        let script = success(&format!("provider/{model}"), 100 + i, 200 + i, Some(i % 5));
        provider.script(name, script);
    }
    let shared = &stand;
    let ids = futures_util::future::join_all(plan.iter().map(
        |(tool, profile, model, context, name)| async move {
            let body = json!({"messages":[], "script":name});
            let response = shared
                .infer(*tool, profile, model, *context, true, body)
                .await;
            assert_eq!(response.status(), 200, "{name}");
            let id = request_id(&response);
            response.bytes().await.unwrap();
            id
        },
    ))
    .await;
    // The long stream still holds its slot when the others end. It is checked and ended before the
    // receipts, whose checks may outlast the stall threshold T (section 17) that would end it.
    stand.wait_busy(ROUTER_B, 1).await;
    assert_eq!(
        stand.slots(ROUTER_B).await,
        json!({"max":48, "busy":1, "free":47})
    );
    b.release("long");
    long.bytes().await.unwrap();
    assert_eq!(stand.receipt(1, &long_id).await["certified"], true);
    for (i, ((tool, profile, model, context, name), id)) in plan.iter().zip(&ids).enumerate() {
        let receipt = stand.receipt(*tool, id).await;
        assert_eq!(receipt["tool"], ["alpha", "beta"][*tool], "{name}");
        assert_eq!(receipt["profile"], *profile, "{name}");
        assert_eq!(receipt["model"], *model, "{name}");
        assert_eq!(receipt["certified"], true, "{name}: {receipt}");
        let certificate = request_certificate(&receipt["certificate"], stand.sign);
        assert_eq!(certificate.context, *context, "{name}");
        assert_eq!(certificate.model_hash, model_hash(model), "{name}");
        assert_eq!(certificate.status, 1, "{name}");
        let i = i as u32;
        assert_eq!(
            (certificate.input, certificate.output, certificate.cached),
            (100 + i, 200 + i, i % 5),
            "{name}"
        );
        assert_eq!(stand.receipt_status(1 - tool, id).await, 404, "{name}");
    }
    let scripts = |provider: &Provider, token: &str| {
        let requests = provider.tool_requests();
        assert!(requests
            .iter()
            .all(|seen| seen.authorization == format!("Bearer {token}")));
        requests
            .iter()
            .map(|seen| seen.body["script"].as_str().unwrap().to_owned())
            .collect::<BTreeSet<_>>()
    };
    let expected = |wanted: &str| {
        plan.iter()
            .filter(|(_, profile, ..)| *profile == wanted)
            .map(|(.., name)| name.clone())
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(scripts(a, "token-a"), expected(ROUTER_A));
    let mut b_scripts = expected(ROUTER_B);
    b_scripts.insert("long".to_owned());
    assert_eq!(scripts(b, "token-b"), b_scripts);
    stand.wait_busy(ROUTER_A, 0).await;
    stand.wait_busy(ROUTER_B, 0).await;
    assert_eq!(
        stand.slots(ROUTER_B).await,
        json!({"max":48, "busy":0, "free":48})
    );
}

/// OpenRouter plugin canon section 6: the OpenRouter plugin assembles `tool_calls` by index; the
/// core signs status 6 when the arguments do not parse as a JSON object and
/// status 1 when they do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openrouter_tool_calls_with_broken_arguments_are_status_six() {
    let stand = stand(1, |_| json!({OPENROUTER:openrouter_profile(json!({}))})).await;
    stand
        .activate(OPENROUTER, 1, br#"{"management_key":"router-management"}"#)
        .await;
    let call = |arguments: &str| {
        event(
            json!({"choices":[{"index":0, "delta":{"tool_calls":[{"index":0, "id":"call-1",
            "type":"function", "function":{"name":"weather", "arguments":arguments}}]}}]}),
        )
    };
    let more = |arguments: &str| {
        event(
            json!({"choices":[{"index":0, "delta":{"tool_calls":[{"index":0,
            "function":{"arguments":arguments}}]}}]}),
        )
    };
    let cases = [
        ("sound", vec![call("{\"city\":"), more("\"Paris\"}")], 1),
        ("broken", vec![call("{\"city\":")], 6),
    ];
    for (index, (name, parts, status)) in cases.into_iter().enumerate() {
        let mut script = vec![Step::Head(200, SSE)];
        script.extend(parts);
        script.extend([usage("vendor/alpha", 8, 5, None), done()]);
        stand.providers[0].script(name, script);
        let context = [0x96 + index as u8; 32];
        let body = json!({"messages":[], "script":name});
        let response = stand
            .infer(0, OPENROUTER, "alpha-model", context, true, body)
            .await;
        let id = request_id(&response);
        response.bytes().await.unwrap();
        let receipt = stand.receipt(0, &id).await;
        assert_eq!(receipt["certified"], true, "{name}: {receipt}");
        let certificate = request_certificate(&receipt["certificate"], stand.sign);
        assert_eq!(
            (certificate.context, certificate.status),
            (context, status),
            "{name}"
        );
        assert_eq!((certificate.input, certificate.output), (8, 5), "{name}");
    }
}

/// The positions of the terminal error chunk and of the one end marker
/// `data: [DONE]` in a delivered stream; panics on more than one marker.
fn terminal_then_done(bytes: &[u8]) -> (Option<usize>, Option<usize>) {
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(text.matches("[DONE]").count() <= 1, "{text}");
    (
        text.find("\"finish_reason\":\"error\""),
        text.find("data: [DONE]"),
    )
}

/// Section 10.6, step 11: the buyer program receives the terminal error with
/// the certificate, so the core writes it before the end marker of the stream
/// format, whether the provider error and its `[DONE]` come in one fragment
/// or in two, and the stream has exactly one end marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminal_error_precedes_the_one_end_marker_of_the_stream() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let error = || json!({"error":{"code":502, "message":"upstream failed"}});
    for round in 0..20u8 {
        let mut both = format!("data: {}\n\n", error()).into_bytes();
        both.extend_from_slice(b"data: [DONE]\n\n");
        let cases = [
            ("one", vec![Step::Bytes(both)]),
            ("two", vec![event(error()), done()]),
        ];
        for (kind, tail) in cases {
            let name = format!("{kind}{round}");
            let mut script = vec![
                Step::Head(200, SSE),
                Step::Sleep(Duration::from_millis(20)),
                content("hello"),
            ];
            script.extend(tail);
            provider.script(&name, script);
            let sent = Instant::now();
            let response = stand.stream([0x81; 32], &name).await;
            let (chunks, certificate, _) =
                ended_stream(&stand, response, sent, "provider_error", 5).await;
            let delivered = joined(&chunks);
            let (terminal, done) = terminal_then_done(&delivered);
            assert!(
                terminal.unwrap() < done.expect("one end marker"),
                "{name}: {}",
                String::from_utf8_lossy(&delivered)
            );
            assert!(delivered.ends_with(b"data: [DONE]\n\n"), "{name}");
            assert_eq!(certificate.context, [0x81; 32]);
        }
    }
}

/// Sections 10.6, step 11, and 11.1: a break of the provider connection after
/// the `200` stream head is a `provider_error` with `provider_code` null and an
/// empty `raw`; the stream ends with the terminal error, the certificate
/// (status 4 before the first token, 5 after it) and one end marker. A break
/// after the provider's own end marker gives no terminal error and no invoice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_transport_break_ends_the_stream_with_a_terminal_error() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let started = || vec![Step::Head(200, SSE), Step::Sleep(Duration::from_millis(50))];
    let mut before = started();
    before.extend([
        event(json!({"choices":[{"index":0, "delta":{"role":"assistant"}}]})),
        Step::Abort,
    ]);
    let mut after = started();
    after.extend([content("hello"), Step::Abort]);
    for (index, (name, script, status)) in [("break_before", before, 4), ("break_after", after, 5)]
        .into_iter()
        .enumerate()
    {
        provider.script(name, script);
        let context = [0x82 + index as u8; 32];
        let sent = Instant::now();
        let response = stand.stream(context, name).await;
        let (chunks, certificate, receipt) =
            ended_stream(&stand, response, sent, "provider_error", status).await;
        let delivered = joined(&chunks);
        let metadata = terminal_error(&delivered, "provider_error");
        assert!(metadata["provider_code"].is_null(), "{name}: {metadata}");
        assert_eq!(metadata["raw"], "", "{name}");
        let (terminal, done) = terminal_then_done(&delivered);
        assert!(terminal.unwrap() < done.expect("one end marker"), "{name}");
        assert_eq!(certificate.context, context);
        assert_eq!(receipt["stalled"], false, "{receipt}");
        if status == 5 {
            assert!(certificate.first_token_ms >= 40, "{certificate:?}");
        } else {
            assert_eq!(certificate.first_token_ms, 0, "{certificate:?}");
        }
    }
    let mut ended = started();
    ended.extend([
        content("hello"),
        usage("provider/m1", 3, 2, None),
        done(),
        Step::Abort,
    ]);
    provider.script("break_after_done", ended.clone());
    let response = stand.stream([0x84; 32], "break_after_done").await;
    assert_eq!(response.status(), 200);
    let id = request_id(&response);
    let delivered = timed(response, Instant::now()).await;
    let delivered = joined(&delivered);
    assert_eq!(delivered, wire(&ended), "the provider bytes, nothing added");
    let receipt = stand.receipt(0, &id).await;
    assert_eq!(receipt["complete"], false, "{receipt}");
    let certificate = failure(&receipt, stand.sign);
    assert_eq!((certificate.status, certificate.code), (5, 502));
}

/// Section 10.9: independently claimed groups for two profiles run
/// concurrently within the free slots of C_local.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_probes_of_two_profiles_run_concurrently() {
    let stand = stand(1, |ports| {
        json!({ROUTER_A:router_profile(ports[0], &["m1"], 4), ROUTER_B:router_profile(ports[0], &["m1"], 4)})
    })
    .await;
    let provider = stand.providers[0].clone();
    provider.probe_script(
        "provider/m1",
        vec![
            Step::Head(200, SSE),
            Step::Sleep(Duration::from_millis(300)),
            content("OK"),
            usage("provider/m1", 7, 1, None),
            done(),
        ],
    );
    assert_eq!(
        stand
            .secret(ROUTER_A, 1, br#"{"token":"token-a"}"#)
            .await
            .status(),
        200
    );
    assert_eq!(
        stand
            .secret(ROUTER_B, 2, br#"{"token":"token-b"}"#)
            .await
            .status(),
        200
    );
    stand.api.configure_probes(&stand.operator, 1).await;
    assert!(provider.probes().is_empty());
    let (a, b) = tokio::join!(
        stand.finish_claim(ROUTER_A, "m1", 1),
        stand.finish_claim(ROUTER_B, "m1", 2),
    );
    assert_eq!(
        (a["ok"].as_bool(), b["ok"].as_bool()),
        (Some(true), Some(true))
    );
    for profile in [ROUTER_A, ROUTER_B] {
        let probe = &stand.api.status().await["profiles"][profile]["probe"]["m1"];
        assert_eq!(probe["ok"], true, "{profile}: {probe}");
    }
    assert_eq!(provider.probes_max.load(Ordering::SeqCst), 2);
}

/// Section 10.9: a failed request and provider 429 invalidate the affected model.
/// A 401 invalidates the credential's qualification. Recovery requires claims.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failure_or_provider_429_recovers_only_under_a_claim() {
    let stand = stand(
        1,
        |ports| json!({ROUTER:router_profile(ports[0], &["m1", "m2"], 2)}),
    )
    .await;
    let provider = stand.providers[0].clone();
    stand.activate(ROUTER, 1, br#"{"token":"token-a"}"#).await;
    stand.wait_busy(ROUTER, 0).await;
    let probe =
        async |model: &str| stand.api.status().await["profiles"][ROUTER]["probe"][model].clone();
    let error = |status: u16| {
        vec![
            Step::Head(status, "application/json"),
            Step::Bytes(br#"{"error":"script"}"#.to_vec()),
        ]
    };
    // The receipt's certificate of a request whose provider answered `script`.
    let refused = async |context: [u8; 32], script: &str, status: u16| {
        let response = stand.stream(context, script).await;
        assert_eq!(response.status(), status);
        let id = request_id(&response);
        response.bytes().await.unwrap();
        failure(&stand.receipt(0, &id).await, stand.sign)
    };
    let m2 = probe("m2").await;
    assert_eq!(m2["ok"], true, "{m2}");

    // A provider error makes the pair eligible for a separately claimed recovery.
    let mut held = probe_success("provider/m1");
    held.insert(0, Step::Signal("probe"));
    held.insert(1, Step::Wait("probe"));
    provider.probe_script("provider/m1", held);
    provider.script("down", error(500));
    let certificate = refused([0xa1; 32], "down", 500).await;
    assert_eq!((certificate.status, certificate.code), (4, 500));
    assert_eq!(provider.probes().len(), 2);
    assert_eq!(stand.claim(ROUTER, "m1", 3).await["done"], false);
    // Once its member is admitted, the group's own pending entry is public.
    provider.reached("probe").await;
    let started = probe("m1").await;
    assert_eq!(started["ok"], false, "{started}");
    assert!(started["request_id"].is_string(), "{started}");
    assert_eq!(started["at"], Value::Null, "{started}");
    provider.release("probe");
    assert_eq!(stand.finish_claim(ROUTER, "m1", 3).await["ok"], true);
    assert_eq!(probe("m1").await["ok"], true);
    assert_eq!(probe("m2").await, m2);
    assert_eq!(provider.probes().len(), 3);

    // A break after the first token.
    provider.probe_script("provider/m1", probe_success("provider/m1"));
    provider.script(
        "broken",
        vec![Step::Head(200, SSE), content("x"), Step::Abort],
    );
    let response = stand.stream([0xa9; 32], "broken").await;
    let id = request_id(&response);
    response.bytes().await.unwrap();
    let certificate = failure(&stand.receipt(0, &id).await, stand.sign);
    assert_eq!((certificate.status, certificate.code), (5, 502));
    assert_eq!(provider.probes().len(), 3);
    assert_eq!(stand.finish_claim(ROUTER, "m1", 4).await["ok"], true);
    assert_eq!(provider.probes().len(), 4);

    // The provider's own limit invalidates the pair until claimed recovery.
    provider.script("limited", error(429));
    let certificate = refused([0xa2; 32], "limited", 429).await;
    assert_eq!((certificate.status, certificate.code), (4, 429));
    assert_eq!(provider.probes().len(), 4);
    assert_eq!(stand.finish_claim(ROUTER, "m1", 5).await["ok"], true);
    assert_eq!(provider.probes().len(), 5);
    assert_eq!(probe("m2").await, m2);

    // A credential refusal invalidates both selected models. Claim each separately.
    let body = json!({"messages":[], "script":"never", "prepare":"credential"});
    let response = stand.infer(0, ROUTER, "m1", [0xa3; 32], true, body).await;
    let certificate = infer_failure(response, 400, "bad_secret").await;
    let certificate = request_certificate(&certificate, stand.sign);
    assert_eq!((certificate.status, certificate.code), (4, 401));
    assert_eq!(provider.probes().len(), 5);
    assert_eq!(stand.finish_claim(ROUTER, "m1", 6).await["ok"], true);
    assert_eq!(stand.finish_claim(ROUTER, "m2", 7).await["ok"], true);
    assert_eq!(provider.probes().len(), 7);
    let m2 = probe("m2").await;
    assert_eq!(m2["ok"], true, "{m2}");
    stand.wait_busy(ROUTER, 0).await;

    // No failure: the provider's `400`, the plugin's refusal of the body and the miner's own
    // `429 busy`, with both slots taken.
    let m1 = probe("m1").await;
    provider.script("bad", error(400));
    let certificate = refused([0xa4; 32], "bad", 400).await;
    assert_eq!((certificate.status, certificate.code), (4, 400));
    let body = json!({"messages":[], "script":"never", "prepare":"reject"});
    let response = stand.infer(0, ROUTER, "m1", [0xa5; 32], true, body).await;
    let certificate = infer_failure(response, 422, "rejected_by_plugin").await;
    assert_eq!(request_certificate(&certificate, stand.sign).code, 422);
    provider.script(
        "held",
        vec![
            Step::Head(200, SSE),
            Step::Wait("held"),
            content("held"),
            usage("provider/m1", 1, 1, None),
            done(),
        ],
    );
    let first = stand.stream([0xa6; 32], "held").await;
    let second = stand.stream([0xa7; 32], "held").await;
    let busy = stand.stream([0xa8; 32], "never").await;
    let certificate = infer_failure(busy, 429, "busy").await;
    assert_eq!(request_certificate(&certificate, stand.sign).status, 3);
    assert_eq!((probe("m1").await, probe("m2").await), (m1, m2));
    provider.release("held");
    provider.release("held");
    first.bytes().await.unwrap();
    second.bytes().await.unwrap();
    stand.wait_busy(ROUTER, 0).await;
    assert_eq!(provider.probes().len(), 7);
}

/// Sections 10.1 and 10.9: status reads observe failed probes. Each recovery
/// group needs its own claim, including when a status read finds a failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_seller_status_read_never_dispatches_a_recovery_probe() {
    let stand = stand(
        1,
        |ports| json!({ROUTER:router_profile(ports[0], &["m1", "m2"], 2)}),
    )
    .await;
    let provider = stand.providers[0].clone();
    let probe =
        async |model: &str| stand.api.status().await["profiles"][ROUTER]["probe"][model].clone();
    let read = async || {
        let response = stand
            .api
            .seller
            .get("http://localhost/v1/status")
            .send()
            .await
            .unwrap();
        response
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    };
    assert_eq!(read().await["profiles"][ROUTER]["probe"], Value::Null);
    let refused = vec![
        Step::Head(401, "application/json"),
        Step::Bytes(br#"{"error":"key"}"#.to_vec()),
    ];
    provider.probe_script("provider/m1", refused.clone());
    provider.probe_script("provider/m2", refused);
    assert_eq!(
        stand
            .secret(ROUTER, 1, br#"{"token":"token-a"}"#)
            .await
            .status(),
        200
    );
    stand.api.configure_probes(&stand.operator, 1).await;
    assert!(provider.probes().is_empty());
    assert_eq!(stand.finish_claim(ROUTER, "m1", 1).await["ok"], false);
    assert_eq!(stand.finish_claim(ROUTER, "m2", 2).await["ok"], false);
    let mut failed = vec![];
    for model in ["m1", "m2"] {
        let latest = probe(model).await;
        assert_eq!(latest["ok"], false, "{model}");
        failed.push(latest["request_id"].as_str().unwrap().to_owned());
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(provider.probes().len(), 2);

    // Bare reads leave the failed groups intact. Only a live claim starts recovery.
    let mut held = probe_success("provider/m1");
    held.insert(0, Step::Signal("probe"));
    held.insert(1, Step::Wait("probe"));
    provider.probe_script("provider/m1", held);
    provider.probe_script("provider/m2", probe_success("provider/m2"));
    let status = read().await;
    assert_eq!(
        status["profiles"][ROUTER]["probe"]["m1"]["request_id"],
        failed[0]
    );
    assert_eq!(provider.probes().len(), 2);
    assert_eq!(stand.claim(ROUTER, "m1", 3).await["done"], false);
    // Once its member is admitted, the group's own pending entry is public.
    provider.reached("probe").await;
    let status = read().await;
    let started = &status["profiles"][ROUTER]["probe"]["m1"];
    assert_eq!(started["ok"], false, "{started}");
    assert!(started["request_id"].is_string(), "{started}");
    assert_ne!(started["request_id"], failed[0], "{started}");
    assert_eq!(started["at"], Value::Null, "{started}");
    for _ in 0..3 {
        read().await;
    }
    assert_eq!(provider.probes().len(), 3);
    provider.release("probe");
    assert_eq!(stand.finish_claim(ROUTER, "m1", 3).await["ok"], true);
    assert_eq!(stand.finish_claim(ROUTER, "m2", 4).await["ok"], true);
    for (model, failed) in ["m1", "m2"].into_iter().zip(&failed) {
        let latest = probe(model).await;
        assert_eq!(latest["ok"], true, "{model}");
        // Section 10.7: a probe receipt is kept until the next probe of its model ends.
        assert_eq!(stand.receipt_status(0, failed).await, 404, "{model}");
        let id = latest["request_id"].as_str().unwrap();
        assert_eq!(stand.receipt(0, id).await["request_id"], id, "{model}");
    }
    assert_eq!(provider.probes().len(), 4);
    assert_eq!(provider.probes_max.load(Ordering::SeqCst), 1);

    // Once every probe passed, a read starts none.
    read().await;
    stand.wait_busy(ROUTER, 0).await;
    assert_eq!(provider.probes().len(), 4);
}

/// Section 10.9: replacing a credential retires the held group's result.
/// Work with the new credential requires a fresh claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_during_a_probe_needs_a_fresh_claim() {
    let stand = stand(
        1,
        |ports| json!({ROUTER:router_profile(ports[0], &["m1"], 2)}),
    )
    .await;
    let provider = stand.providers[0].clone();
    let mut held = probe_success("provider/m1");
    held.insert(0, Step::Signal("probe"));
    held.insert(1, Step::Wait("probe"));
    provider.probe_script("provider/m1", held);
    let first = stand.secret(ROUTER, 1, br#"{"token":"token-a"}"#).await;
    assert_eq!(first.status(), 200);
    stand.api.configure_probes(&stand.operator, 1).await;
    assert!(provider.probes().is_empty());
    assert_eq!(stand.claim(ROUTER, "m1", 1).await["done"], false);
    provider.reached("probe").await;
    provider.probe_script("provider/m1", probe_success("provider/m1"));
    let second = stand.secret(ROUTER, 3, br#"{"token":"token-b"}"#).await;
    assert_eq!(second.status(), 200);
    assert_eq!(stand.claim(ROUTER, "m1", 1).await["done"], false);
    assert_eq!(
        stand.claim(ROUTER, "m1", 2).await,
        json!({"id":2,"done":true,"ok":false})
    );
    provider.release("probe");
    assert_eq!(stand.finish_claim(ROUTER, "m1", 1).await["ok"], false);
    assert_eq!(provider.probes().len(), 1);
    assert_eq!(stand.finish_claim(ROUTER, "m1", 3).await["ok"], true);
    let probes = provider.probes();
    let tokens: Vec<_> = probes
        .iter()
        .map(|probe| probe.authorization.as_str())
        .collect();
    assert_eq!(tokens, ["Bearer token-a", "Bearer token-b"]);
    let status = stand.api.status().await;
    assert_eq!(status["profiles"][ROUTER]["probe"]["m1"]["ok"], true);
    // Section 10.7: the receipt of the first probe is not kept once the second one ended.
    let records = stand.api.miner.records.lock().unwrap();
    let kept: Vec<_> = records
        .entries
        .iter()
        .filter(|(_, record)| record.tool.is_none())
        .map(|(id, _)| id.as_str())
        .collect();
    assert_eq!(
        kept,
        [status["profiles"][ROUTER]["probe"]["m1"]["request_id"]
            .as_str()
            .unwrap()]
    );
}

/// Section 12.3: the cached tokens are a part of the input tokens; a provider
/// usage with `cached_tokens > input_tokens` gives no invoice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn usage_with_more_cached_than_input_tokens_is_refused() {
    let stand = router_stand(4).await;
    let mut script = vec![Step::Head(200, SSE), Step::Sleep(Duration::from_millis(50))];
    script.extend(success("provider/m1", 3, 2, Some(4)).into_iter().skip(1));
    stand.providers[0].script("cached_over", script.clone());
    let response = stand.stream([0x85; 32], "cached_over").await;
    assert_eq!(response.status(), 200);
    let id = request_id(&response);
    let delivered = bounded(response.bytes()).await.unwrap();
    assert_eq!(delivered.as_ref(), wire(&script).as_slice());
    let receipt = stand.receipt(0, &id).await;
    assert_eq!(receipt["complete"], true, "{receipt}");
    let certificate = failure(&receipt, stand.sign);
    assert_eq!((certificate.context, certificate.status), ([0x85; 32], 5));
}

/// SSE events of a delivered body; the core's terminal chunk becomes
/// `TERMINAL` and an unfinished last event `INCOMPLETE:<bytes>`.
fn event_forms(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes).into_owned();
    let mut parts: Vec<String> = text.split("\n\n").map(str::to_owned).collect();
    let rest = parts.pop().unwrap_or_default();
    let mut events: Vec<String> = parts
        .into_iter()
        .map(
            |event| match event.contains("\"finish_reason\":\"error\"") {
                true => "TERMINAL".to_owned(),
                false => event,
            },
        )
        .collect();
    if !rest.is_empty() {
        events.push(format!("INCOMPLETE:{rest}"));
    }
    events
}

fn error_event() -> Vec<u8> {
    format!(
        "data: {}\n\n",
        json!({"error":{"code":502, "message":"upstream failed"}})
    )
    .into_bytes()
}

fn content_event(text: &str) -> String {
    format!(
        "data: {}",
        json!({"choices":[{"index":0,"delta":{"content":text}}]})
    )
}

/// Section 10.6, step 11: wherever the provider splits its error event and
/// its end marker into two fragments, with or without a pause between them,
/// the seller gets the error, the terminal error and one complete marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn split_error_and_marker_end_the_stream_canonically_at_every_cut() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let mut both = error_event();
    let error = String::from_utf8(both[..both.len() - 2].to_vec()).unwrap();
    both.extend_from_slice(b"data: [DONE]\n\n");
    let canonical = vec![
        content_event("hello"),
        error,
        "TERMINAL".to_owned(),
        "data: [DONE]".to_owned(),
    ];
    for cut in 1..both.len() {
        for pause in [false, true] {
            let name = format!("cut{cut}{pause}");
            let mut script = vec![
                Step::Head(200, SSE),
                Step::Sleep(Duration::from_millis(5)),
                content("hello"),
                Step::Bytes(both[..cut].to_vec()),
            ];
            if pause {
                script.push(Step::Sleep(Duration::from_millis(30)));
            }
            script.push(Step::Bytes(both[cut..].to_vec()));
            provider.script(&name, script);
            let response = stand.stream([0x91; 32], &name).await;
            let delivered = joined(&timed(response, Instant::now()).await);
            assert_eq!(event_forms(&delivered), canonical, "{name}");
        }
    }
}

/// Section 10.6, step 11: the end marker counts only as a complete event, as
/// the plugin's SSE parser reads it. A break after `data: [DONE]` without its
/// empty line is a break before the marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn marker_without_its_empty_line_is_no_end_marker() {
    let stand = router_stand(4).await;
    stand.providers[0].script(
        "marker_cut",
        vec![
            Step::Head(200, SSE),
            Step::Sleep(Duration::from_millis(50)),
            content("hello"),
            Step::Bytes(b"data: [DONE]".to_vec()),
            Step::Abort,
        ],
    );
    let sent = Instant::now();
    let response = stand.stream([0x92; 32], "marker_cut").await;
    let (chunks, _, receipt) = ended_stream(&stand, response, sent, "provider_error", 5).await;
    assert_eq!(
        event_forms(&joined(&chunks)),
        [
            content_event("hello"),
            "TERMINAL".into(),
            "data: [DONE]".into()
        ]
    );
    assert_eq!(receipt["certified"], false, "{receipt}");
}

/// Section 10.6, step 11: the SSE parser strips one optional space after
/// `data:`, so `data:[DONE]` is the end marker too: it follows the terminal
/// error, the stream has one marker, and a normal stream keeps its bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn marker_without_a_space_is_the_end_marker() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let start = || {
        vec![
            Step::Head(200, SSE),
            Step::Sleep(Duration::from_millis(50)),
            content("hello"),
        ]
    };
    let mut error = start();
    error.extend([
        Step::Bytes(error_event()),
        Step::Bytes(b"data:[DONE]\n\n".to_vec()),
    ]);
    provider.script("tight_error", error);
    let sent = Instant::now();
    let response = stand.stream([0x93; 32], "tight_error").await;
    let (chunks, _, _) = ended_stream(&stand, response, sent, "provider_error", 5).await;
    let forms = event_forms(&joined(&chunks));
    assert_eq!(forms[2..], ["TERMINAL", "data: [DONE]"], "{forms:?}");
    assert_eq!(forms.iter().filter(|e| e.contains("[DONE]")).count(), 1);
    let mut normal = start();
    normal.extend([
        usage("provider/m1", 3, 2, None),
        Step::Bytes(b"data:[DONE]\n\n".to_vec()),
    ]);
    provider.script("tight_normal", normal.clone());
    let response = stand.stream([0x94; 32], "tight_normal").await;
    let id = request_id(&response);
    let delivered = bounded(response.bytes()).await.unwrap();
    assert_eq!(delivered.as_ref(), wire(&normal).as_slice());
    let receipt = stand.receipt(0, &id).await;
    assert_eq!(receipt["complete"], true, "{receipt}");
    assert_eq!(receipt["certified"], true, "{receipt}");
}

/// Reads the first chunk, waits, then reads the rest.
async fn read_slowly(response: reqwest::Response) -> Vec<u8> {
    bounded(async {
        let mut body = response.bytes_stream();
        let mut bytes = vec![];
        if let Some(Ok(chunk)) = body.next().await {
            bytes.extend_from_slice(&chunk);
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;
        while let Some(Ok(chunk)) = body.next().await {
            bytes.extend_from_slice(&chunk);
        }
        bytes
    })
    .await
}

/// Sections 10.6, steps 7 and 8, and 17: when the provider response fails, a
/// slow seller still gets every byte the core accepted before the failure,
/// and `response_sha256` covers exactly the delivered bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_response_delivers_every_accepted_byte_to_a_slow_seller() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let big = "x".repeat(32 * 1024).into_bytes();
    let body = |head: Step| {
        let mut script = vec![head];
        script.extend((0..64).map(|_| Step::Bytes(big.clone())));
        script.push(Step::Abort);
        script
    };
    let cases = [
        ("slow_json", body(Step::Head(200, "application/json")), 200),
        ("slow_503", body(Step::Head(503, "application/json")), 503),
    ];
    for (index, (name, script, status)) in cases.into_iter().enumerate() {
        provider.script(name, script.clone());
        let request = json!({"messages":[], "script":name});
        let response = stand
            .infer(0, ROUTER, "m1", [0x97 + index as u8; 32], false, request)
            .await;
        assert_eq!(response.status(), status, "{name}");
        let id = request_id(&response);
        let delivered = read_slowly(response).await;
        assert_eq!(delivered.len(), wire(&script).len(), "{name}");
        assert_eq!(delivered, wire(&script), "{name}");
        let receipt = stand.receipt(0, &id).await;
        assert_eq!(receipt["complete"], false, "{receipt}");
        assert_eq!(
            receipt["response_sha256"],
            hex::encode(Sha256::digest(&delivered)),
            "{name}"
        );
        assert_eq!(failure(&receipt, stand.sign).status, 4, "{name}");
    }
}

/// Sections 10.6, step 11, and 17: bytes after the provider's complete end
/// marker are held without copying them again and count toward the 4 MiB
/// delivery buffer; an overflow is an overrun by the seller, so even 128 MiB
/// after the marker end within the stall threshold T with the invoice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bytes_after_the_marker_count_toward_the_delivery_buffer() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let mut comment = b": ".to_vec();
    comment.extend(vec![b'x'; 32 * 1024 - 4]);
    comment.extend_from_slice(b"\n\n");
    for (index, mib) in [2usize, 8, 128].into_iter().enumerate() {
        let name = format!("after{mib}");
        let mut script = success("provider/m1", 3, 2, None);
        script.extend((0..mib * 32).map(|_| Step::Bytes(comment.clone())));
        provider.script(&name, script.clone());
        let sent = Instant::now();
        let response = stand.stream([0xc0 + index as u8; 32], &name).await;
        let id = request_id(&response);
        let delivered = joined(&timed(response, sent).await);
        let receipt = stand.receipt(0, &id).await;
        assert_eq!(receipt["stalled"], false, "{name}: {receipt}");
        assert_eq!(receipt["certified"], true, "{name}: {receipt}");
        if mib == 2 {
            assert_eq!(delivered, wire(&script), "{name}");
            assert_eq!(receipt["complete"], true, "{name}: {receipt}");
        } else {
            assert!(wire(&script).starts_with(&delivered), "{name}");
            assert!(!contains(&delivered, "[DONE]"), "{name}");
            assert_eq!(receipt["complete"], false, "{name}: {receipt}");
        }
    }
}

/// Section 10.6, step 11: a provider error that the parser reported ends the
/// stream with the terminal error even when the provider's complete marker
/// and then a break or the normal end follow it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_error_before_marker_and_break_keeps_the_terminal_error() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let mut both = error_event();
    both.extend_from_slice(b"data: [DONE]\n\n");
    let variants = [
        ("one_write", false, true),
        ("two_writes", true, true),
        ("clean_end", false, false),
    ];
    for (variant, split, abort) in variants {
        for run in 0..20 {
            let name = format!("race_{variant}_{run}");
            let mut script = vec![
                Step::Head(200, SSE),
                Step::Sleep(Duration::from_millis(5)),
                content("hello"),
            ];
            match split {
                true => script.extend([Step::Bytes(error_event()), done()]),
                false => script.push(Step::Bytes(both.clone())),
            }
            if abort {
                script.push(Step::Abort);
            }
            provider.script(&name, script);
            let sent = Instant::now();
            let response = stand.stream([0xb0; 32], &name).await;
            let (chunks, _, _) = ended_stream(&stand, response, sent, "provider_error", 5).await;
            let delivered = joined(&chunks);
            let (terminal, done) = terminal_then_done(&delivered);
            assert!(terminal.unwrap() < done.expect("one end marker"), "{name}");
        }
    }
}

/// Section 10.6, step 11: the end marker is the event `data: [DONE]` or
/// `data:[DONE]` followed by an empty line, with `\n`, `\r\n` or `\r` as every
/// line ending, as the plugin's SSE parser reads it. A last `\r` at the end of
/// the body ends no line yet, and two spaces make another event.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_marker_forms_follow_the_sse_line_endings() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    // The marker bytes, and whether they end the stream as the last bytes.
    let forms: [(&str, &[u8], bool); 8] = [
        ("plain", b"data: [DONE]\n\n", true),
        ("nospace", b"data:[DONE]\n\n", true),
        ("crlf", b"data: [DONE]\r\n\r\n", true),
        ("crlf_lf", b"data: [DONE]\r\n\n", true),
        ("lf_crlf", b"data: [DONE]\n\r\n", true),
        ("cr_lf", b"data:[DONE]\r\n", false),
        ("cr_cr", b"data: [DONE]\r\r", false),
        ("two_spaces", b"data:  [DONE]\n\n", false),
    ];
    let start = || {
        vec![
            Step::Head(200, SSE),
            Step::Sleep(Duration::from_millis(5)),
            content("hello"),
        ]
    };
    for (index, (name, marker, ends)) in forms.into_iter().enumerate() {
        let context = [0xa0 + index as u8; 32];
        // A provider error: the terminal error and then one complete marker,
        // the core's own; bytes that are no marker reach the seller before it.
        let mut script = start();
        script.extend([Step::Bytes(error_event()), Step::Bytes(marker.to_vec())]);
        provider.script(&format!("{name}_error"), script);
        let sent = Instant::now();
        let response = stand.stream(context, &format!("{name}_error")).await;
        let (chunks, _, _) = ended_stream(&stand, response, sent, "provider_error", 5).await;
        let text = String::from_utf8(joined(&chunks)).unwrap();
        assert!(text.ends_with("data: [DONE]\n\n"), "{name}: {text}");
        assert_eq!(text.matches("data: [DONE]").count(), 1, "{name}: {text}");
        // The provider error interrupts the provider request, so an event that
        // is no marker may or may not have been read; if it was, it precedes
        // the terminal error.
        if let Some(other) = text.find("data:  [DONE]") {
            assert!(
                other < text.find("\"finish_reason\":\"error\"").unwrap(),
                "{name}: {text}"
            );
        }
        // A normal end: after the protocol end the provider bytes reach the
        // seller unchanged; without it the stream ends as `provider_error`.
        let mut script = start();
        script.extend([
            usage("provider/m1", 3, 2, None),
            Step::Bytes(marker.to_vec()),
        ]);
        provider.script(&format!("{name}_normal"), script.clone());
        let sent = Instant::now();
        let response = stand.stream(context, &format!("{name}_normal")).await;
        if ends {
            let id = request_id(&response);
            let delivered = joined(&timed(response, sent).await);
            assert_eq!(delivered, wire(&script), "{name}");
            let receipt = stand.receipt(0, &id).await;
            assert_eq!(receipt["complete"], true, "{name}");
            assert_eq!(receipt["certified"], true, "{name}: {receipt}");
        } else {
            let (chunks, _, _) = ended_stream(&stand, response, sent, "provider_error", 5).await;
            let text = String::from_utf8(joined(&chunks)).unwrap();
            assert!(text.ends_with("data: [DONE]\n\n"), "{name}: {text}");
            assert_eq!(text.matches("data: [DONE]").count(), 1, "{name}: {text}");
        }
        // A break after the bytes: none after a complete marker, the terminal
        // error after anything else.
        let mut script = start();
        script.extend([
            usage("provider/m1", 3, 2, None),
            Step::Bytes(marker.to_vec()),
            Step::Abort,
        ]);
        provider.script(&format!("{name}_break"), script.clone());
        let sent = Instant::now();
        let response = stand.stream(context, &format!("{name}_break")).await;
        if ends {
            let id = request_id(&response);
            let delivered = joined(&timed(response, sent).await);
            assert_eq!(delivered, wire(&script), "{name}");
            assert_eq!(failure(&stand.receipt(0, &id).await, stand.sign).status, 5);
        } else {
            let (chunks, _, _) = ended_stream(&stand, response, sent, "provider_error", 5).await;
            let text = String::from_utf8(joined(&chunks)).unwrap();
            assert!(text.ends_with("data: [DONE]\n\n"), "{name}: {text}");
            assert_eq!(text.matches("data: [DONE]").count(), 1, "{name}: {text}");
        }
    }
}

/// Section 10.6, step 11: the end marker is the event after any empty line,
/// also when the line endings before it differ, as in `\n\r\n`, `\r\r\n`,
/// `\n\r` or `\r\n\r`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_marker_after_mixed_line_endings_is_recognized() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let endings: [&[u8]; 4] = [b"\n\r\n", b"\r\r\n", b"\n\r", b"\r\n\r"];
    for (index, ending) in endings.into_iter().enumerate() {
        let ended = |bytes: &[u8]| {
            let mut bytes = bytes.strip_suffix(b"\n\n").unwrap().to_vec();
            bytes.extend_from_slice(ending);
            Step::Bytes(bytes)
        };
        let start = vec![
            Step::Head(200, SSE),
            Step::Sleep(Duration::from_millis(5)),
            content("hello"),
        ];
        let context = [0x90 + index as u8; 32];
        // A provider error: the terminal error and then one end marker.
        let name = format!("mixed{index}_error");
        let mut script = start.clone();
        script.extend([ended(&error_event()[..]), done()]);
        provider.script(&name, script);
        let response = stand.stream(context, &name).await;
        let id = request_id(&response);
        let delivered = joined(&timed(response, Instant::now()).await);
        let (terminal, done_at) = terminal_then_done(&delivered);
        assert!(
            terminal.expect("a terminal error") < done_at.expect("one end marker"),
            "{name}"
        );
        assert_eq!(
            failure(&stand.receipt(0, &id).await, stand.sign).status,
            5,
            "{name}"
        );
        // A break after the complete marker adds no terminal error.
        let Step::Bytes(usage_event) = usage("provider/m1", 3, 2, None) else {
            unreachable!()
        };
        let name = format!("mixed{index}_break");
        let mut script = start;
        script.extend([ended(&usage_event), done(), Step::Abort]);
        provider.script(&name, script.clone());
        let response = stand.stream(context, &name).await;
        let id = request_id(&response);
        let delivered = joined(&timed(response, Instant::now()).await);
        assert_eq!(delivered, wire(&script), "{name}");
        assert_eq!(
            failure(&stand.receipt(0, &id).await, stand.sign).status,
            5,
            "{name}"
        );
    }
}

/// Sections 6 and 10.6, step 10: the stop on SIGTERM ends the wait for the
/// seller program, also when the stop has already ended the provider body;
/// the request is not certified.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_ends_the_wait_for_a_seller_that_does_not_read() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let mut comment = b": ".to_vec();
    comment.extend(vec![b'x'; 32 * 1024 - 4]);
    comment.extend_from_slice(b"\n\n");
    let mut script = vec![
        Step::Head(200, SSE),
        Step::Sleep(Duration::from_millis(5)),
        content("hello"),
    ];
    script.extend((0..96).map(|_| Step::Bytes(comment.clone())));
    script.push(Step::Sleep(Duration::from_secs(60)));
    provider.script("stop_wait", script);
    // The seller program reads nothing, so most of the 3 MiB stay queued.
    let response = stand.stream([0x8a; 32], "stop_wait").await;
    let id = request_id(&response);
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Section 10.7: the receipt request waits while the request runs; it is kept, not dropped,
    // since a receipt that was sent to its seller program is no longer kept.
    let receipt = stand.receipt(0, &id);
    tokio::pin!(receipt);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut receipt)
            .await
            .is_err(),
        "the request is still running"
    );
    stand.api.miner.shutdown();
    let receipt = tokio::time::timeout(Duration::from_secs(5), receipt)
        .await
        .expect("the stop ends the wait for the seller program");
    assert_eq!(receipt["certified"], false, "{receipt}");
    assert_eq!(receipt["complete"], false, "{receipt}");
    drop(response);
}

/// Sections 6 and 12.3: a stop on SIGTERM before the parser returns its outcome gives 502 and no
/// invoice, also when the provider finished the body and the parser then returns a complete
/// outcome: here the parser fetches the response signature when it reads `[DONE]`, and the stop
/// comes while the provider holds that answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_before_the_parser_returns_gives_502_without_an_invoice() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    provider.script("stop_before", success("provider/m1", 12, 8, None));
    provider.script(
        "stop_before_signature",
        vec![
            Step::Signal("signature_requested"),
            Step::Wait("signature_released"),
            Step::Head(200, "application/json"),
            Step::Bytes(b"{}".to_vec()),
        ],
    );
    let body = json!({"messages":[], "script":"stop_before", "signature":"stop_before_signature"});
    let response = stand.infer(0, ROUTER, "m1", [0x8c; 32], true, body).await;
    let id = request_id(&response);
    provider.reached("signature_requested").await;
    assert!(provider.finished("stop_before").await);
    // The core reads the end of the provider body and then waits for the parser.
    tokio::time::sleep(Duration::from_millis(500)).await;
    stand.api.miner.shutdown();
    provider.release("signature_released");
    let receipt = tokio::time::timeout(Duration::from_secs(5), stand.receipt(0, &id))
        .await
        .expect("the parser's outcome ends the request");
    let certificate = failure(&receipt, stand.sign);
    assert_eq!((certificate.status, certificate.code), (5, 502));
    drop(response);
}

/// Section 12.3: a body that the provider finished and the parser read to the end of the protocol
/// before the stop on SIGTERM keeps 200 and its invoice (section 10.6, step 13), also when the
/// stop then ends the wait for a seller program that does not read (step 10).
/// Without billing usage, the same completed body keeps 200 in its signed refusal instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_after_the_parser_returns_keeps_200_and_the_invoice() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let mut comment = b": ".to_vec();
    comment.extend(vec![b'x'; 32 * 1024 - 4]);
    comment.extend_from_slice(b"\n\n");
    let mut script = vec![Step::Head(200, SSE), content("hello")];
    script.extend((0..96).map(|_| Step::Bytes(comment.clone())));
    let mut refusal_script = script.clone();
    // The protocol finishes normally, but absent usage prevents an invoice.
    refusal_script.push(done());
    provider.script("stop_after_refusal", refusal_script);
    script.extend([usage("provider/m1", 12, 8, None), done()]);
    provider.script("stop_after", script);
    provider.script(
        "stop_after_signature",
        vec![
            Step::Signal("signature_requested"),
            Step::Head(200, "application/json"),
            Step::Bytes(b"{}".to_vec()),
        ],
    );
    provider.script(
        "stop_after_refusal_signature",
        vec![
            Step::Signal("refusal_signature_requested"),
            Step::Head(200, "application/json"),
            Step::Bytes(b"{}".to_vec()),
        ],
    );
    // The seller program reads nothing, so most of the 3 MiB stay queued after the parser's end.
    let body = json!({"messages":[], "script":"stop_after", "signature":"stop_after_signature"});
    let response = stand.infer(0, ROUTER, "m1", [0x8d; 32], true, body).await;
    let id = request_id(&response);
    let body = json!({"messages":[], "script":"stop_after_refusal",
        "signature":"stop_after_refusal_signature"});
    let refusal_response = stand.infer(0, ROUTER, "m1", [0x8e; 32], true, body).await;
    let refusal_id = request_id(&refusal_response);
    // The end of the provider's body does not show that the core forwarded it: the parser
    // requests the signature when it has read `[DONE]`, and then returns at the end of its input.
    provider.reached("signature_requested").await;
    provider.reached("refusal_signature_requested").await;
    assert!(provider.finished("stop_after").await);
    assert!(provider.finished("stop_after_refusal").await);
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Section 10.7: each receipt request waits while its request runs; it is kept, not dropped,
    // since a receipt that was sent to its seller program is no longer kept.
    let pending = Duration::from_millis(200);
    let receipt = stand.receipt(0, &id);
    tokio::pin!(receipt);
    let refusal_receipt = stand.receipt(0, &refusal_id);
    tokio::pin!(refusal_receipt);
    assert!(
        tokio::time::timeout(pending, &mut receipt).await.is_err(),
        "the request is still running"
    );
    assert!(
        tokio::time::timeout(pending, &mut refusal_receipt)
            .await
            .is_err(),
        "the request without usage is still running"
    );
    stand.api.miner.shutdown();
    let receipt = tokio::time::timeout(Duration::from_secs(5), receipt)
        .await
        .expect("the stop ends the wait for the seller program");
    assert_eq!(receipt["certified"], true, "{receipt}");
    assert_eq!(receipt["complete"], false, "{receipt}");
    let certificate = request_certificate(&receipt["certificate"], stand.sign);
    assert_eq!((certificate.status, certificate.code), (1, 200));
    assert_eq!(
        (certificate.input, certificate.output, certificate.cached),
        (12, 8, 0)
    );
    let refusal_receipt = tokio::time::timeout(Duration::from_secs(5), refusal_receipt)
        .await
        .expect("the stop ends the wait for the seller program without usage");
    assert_eq!(refusal_receipt["complete"], false, "{refusal_receipt}");
    assert!(
        refusal_receipt["input_tokens"].is_null(),
        "{refusal_receipt}"
    );
    assert!(
        refusal_receipt["output_tokens"].is_null(),
        "{refusal_receipt}"
    );
    let certificate = failure(&refusal_receipt, stand.sign);
    assert_eq!(
        (certificate.status, certificate.code),
        (5, 200),
        "{refusal_receipt}"
    );
    drop(response);
    drop(refusal_response);
}

/// Sections 6.1 and 12.3 and market P3/P17: a critical key change loses an old generation's
/// pending certificate, including a receipt call already waiting while seller delivery is unread.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_critical_key_change_does_not_release_an_old_pending_certificate() {
    let stand = router_stand(4).await;
    let first = Mutex::new(Some(stand.api.miner.clone()));
    let found = crate::seal::Found::default();
    let (key_mark, _failed) = crate::key_mark::KeyMark::new(found, move |_, mut stop| {
        let miner = match first.lock().unwrap().take() {
            Some(miner) => miner,
            None => Miner::new_for_test(
                &serde_json::to_vec(&json!({"v":1,"profiles":{
                    ROUTER:router_profile(1, &["m1"], 4)
                }}))
                .unwrap(),
                vec!["alpha".to_owned(), "beta".to_owned()],
                vec![Box::new(RouterPlugin)],
                Arc::new(MockAttestor::default()),
                reqwest::Client::new(),
            )?,
        };
        let certificates = Arc::new(crate::tls::CertificateState::new(miner.tls_identity()));
        let maintain: futures_util::future::BoxFuture<'static, Result<(), String>> =
            Box::pin(async move {
                let _ = stop.wait_for(|stopped| *stopped).await;
                Ok(())
            });
        Ok((miner, certificates, maintain))
    });
    let admitted = |critical_at| {
        axum::http::Request::builder()
            .method("PUT")
            .uri("/v1/tool/admitted")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json!({"releases":[],"critical_at":critical_at,
                    "transfer_critical_at":critical_at,"chain_time":0,"valid_until":0,"policy_selection":hex::encode([0u8; 32])})
                .to_string(),
            ))
            .unwrap()
    };
    let mut seller = key_mark.clone().tool_router("seller");
    let initial = tower_service::Service::call(&mut seller, admitted(0))
        .await
        .unwrap();
    assert_eq!(initial.status(), 200);

    // Reuse the stop-after-parser fixture: the seller leaves the 3 MiB response unread.
    let provider = &stand.providers[0];
    let mut comment = b": ".to_vec();
    comment.extend(vec![b'x'; 32 * 1024 - 4]);
    comment.extend_from_slice(b"\n\n");
    let mut script = vec![Step::Head(200, SSE), content("hello")];
    script.extend((0..96).map(|_| Step::Bytes(comment.clone())));
    script.extend([usage("provider/m1", 12, 8, None), done()]);
    provider.script("critical_after", script);
    provider.script(
        "critical_after_signature",
        vec![
            Step::Signal("critical_signature_requested"),
            Step::Head(200, "application/json"),
            Step::Bytes(b"{}".to_vec()),
        ],
    );
    let body = json!({"messages":[], "script":"critical_after",
        "signature":"critical_after_signature"});
    let response = stand.infer(0, ROUTER, "m1", [0x8f; 32], true, body).await;
    let id = request_id(&response);
    // Observe final publication independently of the GET handler's retirement guard.
    let mut old_result = stand.api.miner.records.lock().unwrap().entries[&id]
        .result
        .clone();
    provider.reached("critical_signature_requested").await;
    assert!(provider.finished("critical_after").await);
    // As in the SIGTERM fixture, let the signature fetch and parser return before the stop.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        old_result.borrow().is_none(),
        "the old receipt is still pending"
    );

    let receipt_request = || {
        axum::http::Request::builder()
            .uri(format!("/v1/receipts/{id}"))
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let mut alpha = key_mark.clone().tool_router("alpha");
    let old_receipt = tower_service::Service::call(&mut alpha, receipt_request());
    tokio::pin!(old_receipt);
    // Poll the actual old-generation handler into its wait before replacing the generation.
    assert!(futures_util::poll!(&mut old_receipt).is_pending());
    let changed = tower_service::Service::call(&mut seller, admitted(1))
        .await
        .unwrap();
    assert_eq!(changed.status(), 200);

    let status_request = axum::http::Request::builder()
        .uri("/v1/status")
        .body(axum::body::Body::empty())
        .unwrap();
    let status = tower_service::Service::call(&mut alpha, status_request)
        .await
        .unwrap();
    assert_eq!(status.status(), 200);
    let status: Value = serde_json::from_slice(
        &axum::body::to_bytes(status.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_ne!(status["key_manifest"]["sign"], hex::encode(stand.sign));
    let fresh = tower_service::Service::call(&mut alpha, receipt_request())
        .await
        .unwrap();
    assert_eq!(
        fresh.status(),
        404,
        "the new generation has no receipt of the old one"
    );
    let fresh: Value = serde_json::from_slice(
        &axum::body::to_bytes(fresh.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(fresh["error"]["code"], "not_found");

    let old_receipt = tokio::time::timeout(Duration::from_secs(5), old_receipt)
        .await
        .expect("the critical key change ends the old receipt wait")
        .unwrap();
    assert_eq!(
        old_receipt.status(),
        503,
        "the selected old generation is no longer ready"
    );
    let old_receipt: Value = serde_json::from_slice(
        &axum::body::to_bytes(old_receipt.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    error_body(&old_receipt, "not_ready");
    assert!(
        old_receipt["error"]["metadata"]
            .get("certificate")
            .is_none(),
        "a lost receipt cannot release an old-generation certificate: {old_receipt}"
    );
    let delivered = bounded(response.bytes()).await.unwrap();
    assert!(
        data_events(&delivered)
            .iter()
            .all(|event| event["error"]["metadata"].get("certificate").is_none()),
        "the old response body must not release a certificate"
    );
    assert!(bounded(old_result.changed()).await.is_err());
    assert!(
        old_result.borrow().is_none(),
        "the retired producer must close without publishing any signed receipt"
    );
}

/// Section 6, "Stop on SIGTERM": the runtime's stop path, with a channel in place of SIGTERM,
/// ends a streaming request uncertified and returns success, which `main` exits with as code 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_runtime_stop_ends_a_streaming_request_uncertified_and_succeeds() {
    let stand = router_stand(4).await;
    // Use the same miner for the key-mark generation and the API under test, so the runtime's
    // shutdown reaches the in-flight request through the production generation lifecycle.
    let miner = stand.api.miner.clone();
    let found = crate::seal::Found::default();
    let (key_mark, failed) = crate::key_mark::KeyMark::new(found, move |_, mut stop| {
        let certificates = Arc::new(crate::tls::CertificateState::new(miner.tls_identity()));
        let maintain: futures_util::future::BoxFuture<'static, Result<(), String>> =
            Box::pin(async move {
                let _ = stop.wait_for(|stopped| *stopped).await;
                Ok(())
            });
        Ok((miner.clone(), certificates, maintain))
    });
    let admitted = axum::http::Request::builder()
        .method("PUT")
        .uri("/v1/tool/admitted")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            r#"{"releases":[],"critical_at":0,"transfer_critical_at":0,"chain_time":0,"valid_until":0,"policy_selection":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        ))
        .unwrap();
    let admitted =
        tower_service::Service::call(&mut key_mark.clone().tool_router("seller"), admitted)
            .await
            .unwrap();
    assert_eq!(admitted.status(), axum::http::StatusCode::OK);
    stand.providers[0].script(
        "runtime_stop",
        vec![
            Step::Head(200, SSE),
            content("hello"),
            Step::Sleep(Duration::from_secs(60)),
        ],
    );
    let response = stand.stream([0x8b; 32], "runtime_stop").await;
    let id = request_id(&response);
    let (terminate, terminated) = tokio::sync::oneshot::channel::<()>();
    let mut servers = tokio::task::JoinSet::new();
    servers.spawn(std::future::pending());
    let stop = crate::runtime::serve_until(
        terminated,
        key_mark,
        failed,
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        tokio::sync::watch::channel(false).0,
        servers,
    );
    terminate.send(()).unwrap();
    assert_eq!(stop.await, Ok(()));
    let receipt = tokio::time::timeout(Duration::from_secs(5), stand.receipt(0, &id))
        .await
        .expect("the stop ends the request");
    assert_eq!(receipt["certified"], false, "{receipt}");
    drop(response);
}

/// Section 10.6, step 11 and section 11.2 (`Progress::terminated`): a `200`
/// stream that ends cleanly before the parser has read the end of the
/// provider's protocol ends with the terminal `provider_error`, status 4
/// before the first token and 5 after it, no invoice and one end marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_ending_before_the_protocol_end_ends_with_a_terminal_error() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let cases = [
        (
            "unended_before",
            vec![
                Step::Head(200, SSE),
                event(json!({"choices":[{"index":0, "delta":{"role":"assistant"}}]})),
            ],
            4,
        ),
        (
            "unended_after",
            vec![
                Step::Head(200, SSE),
                Step::Sleep(Duration::from_millis(50)),
                content("hello"),
                usage("provider/m1", 3, 2, None),
            ],
            5,
        ),
    ];
    for (index, (name, script, status)) in cases.into_iter().enumerate() {
        provider.script(name, script);
        let sent = Instant::now();
        let response = stand.stream([0x60 + index as u8; 32], name).await;
        let (chunks, _, receipt) =
            ended_stream(&stand, response, sent, "provider_error", status).await;
        let delivered = joined(&chunks);
        let metadata = terminal_error(&delivered, "provider_error");
        assert!(metadata["provider_code"].is_null(), "{name}: {metadata}");
        assert_eq!(metadata["raw"], "", "{name}");
        let (terminal, done) = terminal_then_done(&delivered);
        assert!(terminal.unwrap() < done.expect("one end marker"), "{name}");
        assert_eq!(receipt["stalled"], false, "{receipt}");
    }
}

/// Section 10.6, step 11: the end of the stream comes from the parser for a
/// protocol whose stream ends with a final event of its own. A break after
/// that event adds no terminal error; the same stream without it, broken or
/// ended cleanly, gets the terminal `provider_error`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn final_event_of_the_protocol_ends_the_stream() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let start = || {
        vec![
            Step::Head(200, SSE),
            Step::Sleep(Duration::from_millis(50)),
            content("hello"),
            usage("provider/m1", 3, 2, None),
        ]
    };
    let mut ended = start();
    ended.extend([event(json!({"type":"stream_end"})), Step::Abort]);
    provider.script("final_break", ended.clone());
    let response = stand.stream([0x62; 32], "final_break").await;
    let id = request_id(&response);
    let delivered = joined(&timed(response, Instant::now()).await);
    assert_eq!(delivered, wire(&ended), "the provider bytes, nothing added");
    assert_eq!(failure(&stand.receipt(0, &id).await, stand.sign).status, 5);
    let mut broken = start();
    broken.push(Step::Abort);
    for (index, (name, script)) in [("unfinal_break", broken), ("unfinal_end", start())]
        .into_iter()
        .enumerate()
    {
        provider.script(name, script);
        let sent = Instant::now();
        let response = stand.stream([0x63 + index as u8; 32], name).await;
        let (chunks, _, _) = ended_stream(&stand, response, sent, "provider_error", 5).await;
        let (terminal, done) = terminal_then_done(&joined(&chunks));
        assert!(terminal.unwrap() < done.expect("one end marker"), "{name}");
    }
}

/// Section 11.2: a plugin whose parser never calls `Progress::terminated`
/// gets every `200` stream ended as `provider_error`, even one that the
/// provider ends with `data: [DONE]`; the stream keeps one end marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parser_without_the_end_call_ends_every_stream_as_provider_error() {
    let stand = router_stand(4).await;
    let script = vec![
        Step::Head(200, SSE),
        Step::Sleep(Duration::from_millis(50)),
        content("hello"),
        usage("provider/m1", 3, 2, None),
        done(),
    ];
    stand.providers[0].script("silent", script);
    let body = json!({"messages":[], "script":"silent", "silent":true});
    let sent = Instant::now();
    let response = stand.infer(0, ROUTER, "m1", [0x65; 32], true, body).await;
    let (chunks, _, _) = ended_stream(&stand, response, sent, "provider_error", 5).await;
    let delivered = joined(&chunks);
    let (terminal, done) = terminal_then_done(&delivered);
    assert!(terminal.unwrap() < done.expect("one end marker"));
}

/// A profile of the external NDJSON test plugin over the scripted provider:
/// model `nd` is served as `provider/nd`.
fn ndjson_profile(port: u16) -> Value {
    json!({"plugin":"fixture", "origins":{"api":format!("https://localhost:{port}")},
        "params":{}, "max_concurrent":4, "data_policy":"unspecified",
        "models":{"nd":{"provider_model":"provider/nd", "reported":["provider/nd"]}}})
}

/// Section 10.6, step 11 and section 11.2: an NDJSON protocol ends with its
/// own final event, reported by its parser. A break after that event adds no
/// terminal error; without it the stream gets the terminal `provider_error`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ndjson_final_event_ends_the_stream() {
    let stand = stand(1, |ports| json!({"nd":ndjson_profile(ports[0])})).await;
    stand.discover("nd", 1, b"ndjson-key").await;
    stand.wait_busy("nd", 0).await;
    let provider = &stand.providers[0];
    let delta = Step::Bytes(b"{\"event\":\"delta\",\"text\":\"hello\"}\n".to_vec());
    let completed = Step::Bytes(
        b"{\"event\":\"completed\",\"id\":\"g\",\"model\":\"provider/nd\",\"usage\":{\"input\":5,\"output\":7}}\n"
            .to_vec(),
    );
    let head = || Step::Head(200, "application/x-ndjson");
    let cases = [
        (
            "ended_break",
            vec![head(), delta.clone(), completed, Step::Abort],
            false,
        ),
        (
            "unended_break",
            vec![head(), delta.clone(), Step::Abort],
            true,
        ),
        ("unended_end", vec![head(), delta], true),
    ];
    for (index, (name, script, terminal)) in cases.into_iter().enumerate() {
        provider.probe_script("provider/nd", script.clone());
        let body = json!({"prompt":name});
        let response = stand
            .infer(0, "nd", "nd", [0x66 + index as u8; 32], true, body)
            .await;
        assert_eq!(response.status(), 200, "{name}");
        let id = request_id(&response);
        let delivered = joined(&timed(response, Instant::now()).await);
        let receipt = stand.receipt(0, &id).await;
        assert_eq!(failure(&receipt, stand.sign).status, 5, "{name}");
        if terminal {
            let metadata = terminal_error(&delivered, "provider_error");
            assert!(metadata["provider_code"].is_null(), "{name}: {metadata}");
            assert!(delivered.ends_with(b"data: [DONE]\n\n"), "{name}");
        } else {
            assert_eq!(delivered, wire(&script), "{name}");
        }
    }
}

/// Section 10.6, step 11 and section 11.2: a last NDJSON line without its
/// line end is no event, as an incomplete SSE event is none; a body that ends
/// with `completed` but no newline ends as `provider_error`, every time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ndjson_last_line_without_its_newline_is_no_final_event() {
    let stand = stand(1, |ports| json!({"nd":ndjson_profile(ports[0])})).await;
    stand.discover("nd", 1, b"ndjson-key").await;
    stand.wait_busy("nd", 0).await;
    let provider = &stand.providers[0];
    let script = vec![
        Step::Head(200, "application/x-ndjson"),
        Step::Bytes(b"{\"event\":\"delta\",\"text\":\"hello\"}\n".to_vec()),
        Step::Bytes(
            b"{\"event\":\"completed\",\"id\":\"g\",\"model\":\"provider/nd\",\"usage\":{\"input\":5,\"output\":7}}"
                .to_vec(),
        ),
    ];
    provider.probe_script("provider/nd", script);
    for run in 0..30u8 {
        let body = json!({"prompt":format!("unterminated{run}")});
        let response = stand
            .infer(0, "nd", "nd", [0x70 + run; 32], true, body)
            .await;
        assert_eq!(response.status(), 200, "{run}");
        let id = request_id(&response);
        let delivered = joined(&timed(response, Instant::now()).await);
        let metadata = terminal_error(&delivered, "provider_error");
        assert!(metadata["provider_code"].is_null(), "{run}: {metadata}");
        assert!(delivered.ends_with(b"data: [DONE]\n\n"), "{run}");
        assert_eq!(
            failure(&stand.receipt(0, &id).await, stand.sign).status,
            5,
            "{run}"
        );
    }
}

/// Section 12.3: after the head of a `200` answer, streamed or not, a refusal
/// gives `code` 502 unless it is a stall before the first token (504): a
/// provider error in a non-streamed body, a break, a body the parser does not
/// read to the end of the protocol, a stream that runs past the total request
/// time after its first token and the stop on SIGTERM. A non-streamed body
/// without a response within the total time is a stall before the first token.
/// The parser that overruns the total time is checked in
/// `total_deadline_includes_post_body_parser_and_erases_unfinished_outcome`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusals_after_a_200_head_sign_502_unless_a_stall_before_the_first_token() {
    // The production plugin reports a provider error in a non-streamed body.
    let openrouter = stand(1, |_| json!({OPENROUTER:openrouter_profile(json!({}))})).await;
    openrouter
        .activate(OPENROUTER, 1, br#"{"management_key":"router-management"}"#)
        .await;
    let error = json!({"error":{"code":502,"message":"upstream provider failed"}});
    openrouter.providers[0].script(
        "json_error",
        vec![
            Step::Head(200, "application/json"),
            Step::Bytes(error.to_string().into_bytes()),
        ],
    );
    let body = json!({"messages":[], "script":"json_error"});
    let response = openrouter
        .infer(0, OPENROUTER, "alpha-model", [0xa1; 32], false, body)
        .await;
    let id = request_id(&response);
    let _ = response.bytes().await;
    let receipt = openrouter.receipt(0, &id).await;
    let certificate = failure(&receipt, openrouter.sign);
    assert_eq!((certificate.status, certificate.code), (4, 502));

    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    *stand.api.miner.request_timeout.write().unwrap() = Duration::from_secs(2);
    let cases = [
        (
            "json_break",
            vec![
                Step::Head(200, "application/json"),
                Step::Bytes(b"{\"id\":".to_vec()),
                Step::Abort,
            ],
            502,
        ),
        (
            "json_garbage",
            vec![
                Step::Head(200, "application/json"),
                Step::Bytes(b"not json".to_vec()),
            ],
            502,
        ),
        (
            "json_slow",
            vec![
                Step::Head(200, "application/json"),
                Step::Sleep(Duration::from_secs(30)),
            ],
            504,
        ),
    ];
    for (index, (name, script, code)) in cases.into_iter().enumerate() {
        provider.script(name, script);
        let body = json!({"messages":[], "script":name});
        let response = stand
            .infer(0, ROUTER, "m1", [0xb0 + index as u8; 32], false, body)
            .await;
        let id = request_id(&response);
        let _ = response.bytes().await;
        let receipt = stand.receipt(0, &id).await;
        let certificate = failure(&receipt, stand.sign);
        assert_eq!((certificate.status, certificate.code), (4, code), "{name}");
    }
    // A stream past the total request time after its first token, within T.
    provider.script(
        "stream_slow",
        vec![
            Step::Head(200, SSE),
            content("hello"),
            Step::Sleep(Duration::from_secs(30)),
        ],
    );
    let response = stand.stream([0xb8; 32], "stream_slow").await;
    let id = request_id(&response);
    let _ = response.bytes().await;
    let receipt = stand.receipt(0, &id).await;
    let certificate = failure(&receipt, stand.sign);
    assert_eq!((certificate.status, certificate.code), (5, 502));
    *stand.api.miner.request_timeout.write().unwrap() = Duration::from_secs(600);
    provider.script(
        "stop",
        vec![
            Step::Head(200, SSE),
            content("hello"),
            Step::Sleep(Duration::from_secs(60)),
        ],
    );
    let response = stand.stream([0xc0; 32], "stop").await;
    let id = request_id(&response);
    tokio::time::sleep(Duration::from_millis(500)).await;
    stand.api.miner.shutdown();
    let _ = response.bytes().await;
    let receipt = stand.receipt(0, &id).await;
    let certificate = failure(&receipt, stand.sign);
    assert_eq!((certificate.status, certificate.code), (5, 502));
}

/// Section 10.6, steps 11 and 12: a complete JSON body whose HTTP body stays
/// open past the total request time is a stall before the first token. The
/// core aborts the parser before it closes its input, so the parser cannot
/// read the body after the decision: (4, 504), `first_token_at` and the
/// `Outcome` fields are null. Before the fix a parser on another worker read
/// the body after the decision in some of the repeated requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_complete_json_body_held_open_past_the_total_time_is_a_stall_without_outcome() {
    let openrouter = stand(1, |_| json!({OPENROUTER:openrouter_profile(json!({}))})).await;
    openrouter
        .activate(OPENROUTER, 1, br#"{"management_key":"router-management"}"#)
        .await;
    let router = router_stand(4).await;
    let done = json!({"id":"x","model":"alpha-model",
        "choices":[{"message":{"content":"hi"}}],
        "usage":{"prompt_tokens":1,"completion_tokens":2}});
    for (stand, plugin, model) in [
        (&openrouter, OPENROUTER, "alpha-model"),
        (&router, ROUTER, "m1"),
    ] {
        *stand.api.miner.request_timeout.write().unwrap() = Duration::from_millis(300);
        stand.providers[0].script(
            "json_open",
            vec![
                Step::Head(200, "application/json"),
                Step::Bytes(done.to_string().into_bytes()),
                Step::Sleep(Duration::from_secs(30)),
            ],
        );
        for index in 0..8u8 {
            let body = json!({"messages":[], "script":"json_open"});
            let response = stand
                .infer(0, plugin, model, [0xd0 + index; 32], false, body)
                .await;
            let id = request_id(&response);
            let _ = response.bytes().await;
            let receipt = stand.receipt(0, &id).await;
            let certificate = failure(&receipt, stand.sign);
            let case = format!("{plugin} {index}");
            assert_eq!((certificate.status, certificate.code), (4, 504), "{case}");
            assert_eq!(certificate.first_token_ms, 0, "{case}");
            assert_eq!(receipt["stalled"], true, "{case}");
            for field in [
                "first_token_at",
                "model_reported",
                "upstream_id",
                "input_tokens",
                "output_tokens",
                "usage",
            ] {
                assert_eq!(receipt[field], Value::Null, "{case} {field}");
            }
        }
    }
}

/// T section 10.9: an ordinary 401 or provider 429 while a higher trial of
/// the pair runs invalidates that trial; its last member's success neither
/// raises the limit nor restores the cleared qualification.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ordinary_401_or_429_during_a_higher_trial_promotes_nothing() {
    for code in [401, 429] {
        let s = stand(
            1,
            |ports| json!({ROUTER: router_profile(ports[0], &["m1"], 1)}),
        )
        .await;
        s.discover(ROUTER, 1, br#"{"token":"token-a"}"#).await;
        s.api.configure_probes(&s.operator, 2).await;
        s.api.qualify_profile(ROUTER, 1).await;
        let p = s.providers[0].clone();
        let mut held = probe_success("provider/m1");
        held.insert(0, Step::Wait("probe"));
        p.probe_script("provider/m1", held);
        assert_eq!(
            send_probe_claim(&s.api.seller, ROUTER, "m1", 2, 2, 2).await["done"],
            false
        );
        bounded(async {
            while p.probes().len() < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        p.release("probe");
        bounded(async {
            while s.api.status().await["slots"]["busy"] != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        p.script(
            "refused",
            vec![
                Step::Head(code, "application/json"),
                Step::Bytes(br#"{"error":"script"}"#.to_vec()),
            ],
        );
        let response = s.stream([0xa3; 32], "refused").await;
        assert_eq!(response.status(), code);
        let id = request_id(&response);
        response.bytes().await.unwrap();
        let cert = failure(&s.receipt(0, &id).await, s.sign);
        assert_eq!((cert.status, cert.code), (4, code));
        let profile = s.api.miner.profile(ROUTER).unwrap();
        assert!(!profile.probe.lock().unwrap().qualified.contains("m1"));
        p.release("probe");
        let done = finish_probe_claim(&s.api.seller, ROUTER, "m1", 2, 2, 2).await;
        assert_eq!(done["ok"], false, "{code}");
        let status = s.api.status().await;
        assert_eq!(status["profiles"][ROUTER]["slots"]["max"], 1, "{code}");
        assert!(
            !profile.probe.lock().unwrap().qualified.contains("m1"),
            "{code}"
        );
    }
}

/// T section 10.9, M P8: two trial members whose upstream work never
/// overlaps demonstrate one, not two: the limit stays at one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serial_trial_members_do_not_raise_the_limit() {
    let s = stand(
        1,
        |ports| json!({ROUTER: router_profile(ports[0], &["m1"], 1)}),
    )
    .await;
    s.discover(ROUTER, 1, br#"{"token":"token-a"}"#).await;
    s.api.configure_probes(&s.operator, 2).await;
    s.api.qualify_profile(ROUTER, 1).await;
    let p = s.providers[0].clone();
    let (arrive, paused) = tokio::sync::oneshot::channel();
    let (release, gate) = std::sync::mpsc::channel();
    s.api.miner.set_send_poll_hooks(
        move || {
            tokio::task::block_in_place(move || {
                arrive.send(()).unwrap();
                let _ = gate.recv();
            });
        },
        || {},
    );
    assert_eq!(
        send_probe_claim(&s.api.seller, ROUTER, "m1", 2, 2, 2).await["done"],
        false
    );
    paused.await.unwrap();
    bounded(async {
        while p.probes().len() != 2 || s.api.status().await["slots"]["busy"] != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(
        send_probe_claim(&s.api.seller, ROUTER, "m1", 2, 2, 2).await["done"],
        false
    );
    release.send(()).unwrap();
    finish_probe_claim(&s.api.seller, ROUTER, "m1", 2, 2, 2).await;
    assert_eq!(p.probes_max.load(Ordering::SeqCst), 1);
    let status = s.api.status().await;
    assert_eq!(
        status["profiles"][ROUTER]["slots"]["max"], 1,
        "serial work does not demonstrate two"
    );
}

/// T section 10.9: a claim is refused while a group of its provider runs; once the last claim
/// reads as done no group runs, so the next claim starts its own group.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_that_follows_a_done_claim_starts_its_group() {
    let s = stand(
        1,
        |ports| json!({ROUTER: router_profile(ports[0], &["m1"], 1)}),
    )
    .await;
    s.discover(ROUTER, 1, br#"{"token":"token-a"}"#).await;
    s.api.configure_probes(&s.operator, 1).await;
    let mut quick = probe_success("provider/m1");
    quick.retain(|step| !matches!(step, Step::Sleep(_)));
    s.providers[0].probe_script("provider/m1", quick);
    let miner = s.api.miner.clone();
    tokio::task::spawn_blocking(move || {
        let claim = |id| crate::inference::probe_claim(&miner, ROUTER, "m1", id, 1, 1);
        for id in 1..=300 {
            assert_eq!(claim(id)["done"], false, "claim {id}");
            while claim(id)["done"] == false {
                std::hint::spin_loop();
            }
        }
    })
    .await
    .unwrap();
}

/// T section 10.9, M P8: a provider that queues the second trial member and
/// generates it only after the first ended has not served two at once,
/// although the miner sent both together: waiting before the response head
/// is not concurrent work, and the limit stays at one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_queued_trial_members_do_not_raise_the_limit() {
    let s = stand(
        1,
        |ports| json!({ROUTER: router_profile(ports[0], &["m1"], 1)}),
    )
    .await;
    s.discover(ROUTER, 1, br#"{"token":"token-a"}"#).await;
    s.api.configure_probes(&s.operator, 2).await;
    s.api.qualify_profile(ROUTER, 1).await;
    let p = s.providers[0].clone();
    let mut queued = probe_success("provider/m1");
    queued.insert(0, Step::Wait("probe"));
    p.probe_script("provider/m1", queued);
    assert_eq!(
        send_probe_claim(&s.api.seller, ROUTER, "m1", 2, 2, 2).await["done"],
        false
    );
    bounded(async {
        while p.probes().len() < 3 || p.probes_now.load(Ordering::SeqCst) != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    p.release("probe");
    // The provider generated the first member, and the miner has ended it,
    // before the provider starts the second one.
    bounded(async {
        while p.probes_now.load(Ordering::SeqCst) != 1 || s.api.status().await["slots"]["busy"] != 1
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
    p.release("probe");
    finish_probe_claim(&s.api.seller, ROUTER, "m1", 2, 2, 2).await;
    let status = s.api.status().await;
    assert_eq!(
        status["profiles"][ROUTER]["slots"]["max"], 1,
        "members generated one after the other do not demonstrate two"
    );
}

/// T section 10.9 "On failed/stale trial retain only still-demonstrated
/// capacity, reduce/defer and retry at the next existing trigger": a provider
/// qualified at two that serves a same-level group of two certified members
/// one after the other, with the first member ended before the second starts,
/// no longer demonstrates two, and the limit falls to one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serial_members_at_the_existing_level_lower_the_limit() {
    let s = stand(
        1,
        |ports| json!({ROUTER: router_profile(ports[0], &["m1"], 1)}),
    )
    .await;
    s.discover(ROUTER, 1, br#"{"token":"token-a"}"#).await;
    s.api.configure_probes(&s.operator, 2).await;
    s.api.qualify_profile(ROUTER, 1).await;
    let p = s.providers[0].clone();
    // Both members hold after their heads until the miner has received both
    // heads, so that their upstream intervals overlap.
    let mut held = probe_success("provider/m1");
    held.insert(1, Step::Wait("probe"));
    p.probe_script("provider/m1", held);
    let heads = s.api.miner.heads.load(Ordering::SeqCst);
    assert_eq!(
        send_probe_claim(&s.api.seller, ROUTER, "m1", 2, 2, 2).await["done"],
        false
    );
    bounded(async {
        while p.probes_now.load(Ordering::SeqCst) != 2
            || s.api.miner.heads.load(Ordering::SeqCst) < heads + 2
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
    p.release("probe");
    p.release("probe");
    finish_probe_claim(&s.api.seller, ROUTER, "m1", 2, 2, 2).await;
    assert_eq!(
        s.api.status().await["profiles"][ROUTER]["slots"]["max"],
        2,
        "overlapping members raise the limit to two"
    );
    let mut queued = probe_success("provider/m1");
    queued.insert(0, Step::Wait("probe"));
    p.probe_script("provider/m1", queued);
    let before = p.probes().len();
    assert_eq!(
        send_probe_claim(&s.api.seller, ROUTER, "m1", 3, 2, 2).await["done"],
        false
    );
    bounded(async {
        while p.probes().len() < before + 2 || p.probes_now.load(Ordering::SeqCst) != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    p.release("probe");
    // The miner has ended the first member before the provider starts the
    // second one.
    bounded(async {
        while p.probes_now.load(Ordering::SeqCst) != 1 || s.api.status().await["slots"]["busy"] != 1
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
    p.release("probe");
    let answer = finish_probe_claim(&s.api.seller, ROUTER, "m1", 3, 2, 2).await;
    assert_eq!(answer["ok"], false);
    assert_eq!(
        s.api.status().await["profiles"][ROUTER]["slots"]["max"],
        1,
        "a same-level group that demonstrated no concurrency lowers the limit"
    );
}

/// What an independent oracle derives from a scripted provider answer alone.
struct Expected {
    http: u16,
    content_type: &'static str,
    /// The provider bytes that reach the seller program unchanged, in order.
    prefix: Vec<u8>,
    /// The core ends the stream with its own terminal error and end marker.
    terminal_error: bool,
    complete: bool,
    /// Input, output and cached tokens of an invoice.
    tokens: Option<(u32, u32, u32)>,
    status: u8,
    code: u16,
    token: bool,
}

/// An oracle over the provider Head and the ordered raw fragments of a script,
/// independent of the miner: technical section 10.6, steps 7, 10, 11 and 13, and
/// section 12.3. Content is a non-empty `delta.content`, the end of the
/// protocol is `data: [DONE]`, and the selected model is served as `provider/m1`.
fn provider_oracle(script: &[Step]) -> Expected {
    let (http, content_type) = script
        .iter()
        .find_map(|step| match step {
            Step::Head(status, content_type) => Some((*status, *content_type)),
            _ => None,
        })
        .expect("a provider head");
    let prefix = wire(script);
    let finished = !matches!(script.last(), Some(Step::Abort));
    let (mut token, mut terminated, mut malformed, mut usage) = (false, false, false, None);
    if http == 200 {
        for event in std::str::from_utf8(&prefix).unwrap().split("\n\n") {
            let Some(data) = event.strip_prefix("data: ") else {
                continue;
            };
            if data == "[DONE]" {
                terminated = true;
                continue;
            }
            let value: Value = serde_json::from_str(data).unwrap();
            token |= value["choices"][0]["delta"]["content"]
                .as_str()
                .is_some_and(|text| !text.is_empty());
            malformed |= value["malformed"] == true;
            if let Some(reported) = value.get("usage") {
                usage = Some((
                    reported["prompt_tokens"].as_u64(),
                    reported["completion_tokens"].as_u64(),
                    reported["prompt_tokens_details"]["cached_tokens"]
                        .as_u64()
                        .unwrap_or(0),
                    value["model"].clone(),
                ));
            }
        }
    }
    let limit = 1u64 << 32;
    let tokens = match usage {
        Some((Some(input), Some(output), cached, model))
            if http == 200
                && finished
                && terminated
                && input < limit
                && output < limit
                && cached <= input
                && model == "provider/m1" =>
        {
            Some((input as u32, output as u32, cached as u32))
        }
        _ => None,
    };
    let status = match (tokens, malformed, token) {
        (Some(_), false, _) => 1,
        (Some(_), true, _) => 6,
        (None, _, true) => 5,
        (None, _, false) => 4,
    };
    let code = match (http, tokens) {
        (200, Some(_)) => 200,
        (200, None) => 502,
        (provider, _) => provider,
    };
    Expected {
        http,
        content_type,
        prefix,
        terminal_error: http == 200 && !finished && !terminated,
        complete: finished,
        tokens,
        status,
        code,
        token,
    }
}

/// Checks one answer of the miner against the oracle of its script: the
/// prepared upstream request, the answer head, the delivered prefix and the
/// core's terminal error, the body hashes, completion and the certificate.
async fn check_against_oracle(
    stand: &Stand,
    name: &str,
    script: &[Step],
    context: [u8; 32],
    original: &[u8],
    response: reqwest::Response,
) {
    let expected = provider_oracle(script);
    assert_eq!(response.status().as_u16(), expected.http, "{name}");
    assert_eq!(
        response.headers()["content-type"],
        expected.content_type,
        "{name}"
    );
    let id = request_id(&response);
    let delivered = bounded(response.bytes()).await.unwrap().to_vec();
    let receipt = stand.receipt(0, &id).await;
    // Section 10.6: the plugin substitutes the provider model and `stream`
    // from the query; the rest of the original body reaches the provider.
    let mut upstream: Value = serde_json::from_slice(original).unwrap();
    upstream["model"] = json!("provider/m1");
    upstream["stream"] = json!(true);
    let seen: Vec<Value> = stand.providers[0]
        .tool_requests()
        .into_iter()
        .filter(|seen| seen.body["script"] == name)
        .map(|seen| seen.body)
        .collect();
    assert_eq!(seen, vec![upstream], "{name}");
    assert!(delivered.starts_with(&expected.prefix), "{name}");
    let rest = std::str::from_utf8(&delivered[expected.prefix.len()..]).unwrap();
    if expected.terminal_error {
        let chunk = rest
            .strip_suffix("data: [DONE]\n\n")
            .and_then(|rest| rest.strip_suffix("\n\n"))
            .and_then(|rest| rest.strip_prefix("data:"))
            .unwrap_or_else(|| panic!("{name}: one terminal error, one end marker: {rest:?}"));
        let chunk: Value = serde_json::from_str(chunk.trim_start()).unwrap();
        assert_eq!(chunk["error"]["code"], "provider_error", "{name}: {chunk}");
        assert_eq!(
            chunk["error"]["metadata"],
            json!({"provider_code":null, "raw":"", "certificate":receipt["certificate"]}),
            "{name}"
        );
        assert_eq!(
            chunk["choices"],
            json!([{"index":0, "delta":{"content":""}, "finish_reason":"error"}]),
            "{name}"
        );
    } else {
        assert_eq!(rest, "", "{name}: nothing after the provider bytes");
    }
    for (field, value) in [
        ("http_status", json!(expected.http)),
        ("stream", json!(true)),
        ("complete", json!(expected.complete)),
        ("stalled", json!(false)),
        ("certified", json!(expected.tokens.is_some())),
        (
            "request_sha256",
            json!(hex::encode(Sha256::digest(original))),
        ),
        (
            "response_sha256",
            json!(hex::encode(Sha256::digest(&delivered))),
        ),
    ] {
        assert_eq!(receipt[field], value, "{name}: {field}: {receipt}");
    }
    if let Some((input, output, cached)) = expected.tokens {
        assert_eq!(
            (
                &receipt["input_tokens"],
                &receipt["output_tokens"],
                &receipt["cached_tokens"],
                &receipt["model_reported"]
            ),
            (
                &json!(input),
                &json!(output),
                &json!(cached),
                &json!("provider/m1")
            ),
            "{name}"
        );
    }
    let certificate = request_certificate(&receipt["certificate"], stand.sign);
    assert_eq!(
        (
            certificate.context,
            certificate.model_hash,
            certificate.status,
            certificate.code
        ),
        (context, model_hash("m1"), expected.status, expected.code),
        "{name}"
    );
    assert_eq!(
        (certificate.input, certificate.output, certificate.cached),
        expected.tokens.unwrap_or((0, 0, 0)),
        "{name}"
    );
    // Every script pauses 50 ms after its head, so a first token is later.
    if expected.token {
        assert!(certificate.first_token_ms >= 40, "{name}: {certificate:?}");
    } else {
        assert_eq!(certificate.first_token_ms, 0, "{name}");
    }
    assert!(
        certificate.first_token_ms <= certificate.generation_ms,
        "{name}: {certificate:?}"
    );
}

/// Test specification T16 and T18 for TM-16: each status of a request is
/// checked against an oracle that reads only the provider Head and ordered
/// raw fragments: 1 and 6 invoices, 3 busy, 4 a refused head and a break
/// before the first token, 5 a break after it and after the protocol end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_status_matches_an_independent_head_and_fragment_oracle() {
    let stand = router_stand(1).await;
    let provider = &stand.providers[0];
    let pause = || Step::Sleep(Duration::from_millis(50));
    let cases: Vec<(&str, Vec<Step>)> = vec![
        (
            "oracle_paid",
            vec![
                Step::Head(200, SSE),
                pause(),
                content("hello"),
                Step::Signal("oracle_paid"),
                Step::Wait("oracle_paid"),
                usage("provider/m1", 21, 13, Some(5)),
                done(),
            ],
        ),
        (
            "oracle_malformed",
            vec![
                Step::Head(200, SSE),
                pause(),
                content("call"),
                event(json!({"choices":[], "malformed":true})),
                usage("provider/m1", 7, 3, Some(1)),
                done(),
            ],
        ),
        (
            "oracle_refused_head",
            vec![
                Step::Head(503, "application/json"),
                pause(),
                Step::Bytes(br#"{"error":{"code":503,"message":"overloaded"}}"#.to_vec()),
            ],
        ),
        (
            "oracle_break_before",
            vec![
                Step::Head(200, SSE),
                pause(),
                event(json!({"choices":[{"index":0, "delta":{"role":"assistant"}}]})),
                Step::Abort,
            ],
        ),
        (
            "oracle_break_after",
            vec![Step::Head(200, SSE), pause(), content("hello"), Step::Abort],
        ),
        (
            "oracle_break_after_end",
            vec![
                Step::Head(200, SSE),
                pause(),
                content("hello"),
                usage("provider/m1", 3, 2, None),
                done(),
                Step::Abort,
            ],
        ),
    ];
    for (name, script) in &cases {
        provider.script(name, script.clone());
    }
    let original = |name: &str| {
        serde_json::to_vec(
            &json!({"model":"ignored", "stream":false, "temperature":0.25,
            "messages":[{"role":"user","content":"hi"}], "script":name}),
        )
        .unwrap()
    };
    let send = |context: [u8; 32], body: Vec<u8>| {
        stand.api.tools[0]
            .post(format!(
                "http://localhost/v1/infer?profile={ROUTER}&model=m1&context={}&stream=true",
                hex::encode(context)
            ))
            .header("content-type", "application/json")
            .body(body)
            .send()
    };
    // Status 3: the one slot is held, the answer is immediate and no provider
    // request is made (section 10.6, step 2; section 12.2 for the receipt).
    let held = send([0x90; 32], original("oracle_paid")).await.unwrap();
    provider.reached("oracle_paid").await;
    let busy = send([0x9f; 32], original("oracle_never")).await.unwrap();
    let busy_id = request_id(&busy);
    let certificate = infer_failure(busy, 429, "busy").await;
    let receipt = stand.receipt(0, &busy_id).await;
    assert_eq!(receipt["certificate"], certificate, "{receipt}");
    assert_eq!(receipt["http_status"], Value::Null, "{receipt}");
    assert_eq!(receipt["stream"], true, "{receipt}");
    assert_eq!(receipt["certified"], false, "{receipt}");
    assert_eq!(
        receipt["response_sha256"],
        hex::encode(Sha256::digest(b"")),
        "{receipt}"
    );
    let certificate = request_certificate(&certificate, stand.sign);
    assert_eq!(
        (
            certificate.context,
            certificate.model_hash,
            certificate.status,
            certificate.code
        ),
        ([0x9f; 32], model_hash("m1"), 3, 429)
    );
    assert_eq!(
        (
            certificate.input,
            certificate.output,
            certificate.cached,
            certificate.first_token_ms
        ),
        (0, 0, 0, 0)
    );
    assert!(provider
        .tool_requests()
        .iter()
        .all(|seen| seen.body["script"] != "oracle_never"));
    provider.release("oracle_paid");
    let (name, script) = &cases[0];
    check_against_oracle(&stand, name, script, [0x90; 32], &original(name), held).await;
    for (index, (name, script)) in cases.iter().enumerate().skip(1) {
        stand.wait_busy(ROUTER, 0).await;
        let context = [0x90 + index as u8; 32];
        let response = send(context, original(name)).await.unwrap();
        check_against_oracle(&stand, name, script, context, &original(name), response).await;
    }
}
