//! Test-only HTTP/TLS fixtures and independent acceptance checks.
//!
//! This module is included only with `#[cfg(test)]`; no mock attestation, dummy
//! provider, test root or test credential may be compiled into release builds.

use crate::{Attestor, Miner};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bytes::Bytes;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use futures_util::{future::maybe_done, StreamExt};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeS,
    Serializable,
};
use http::{header, HeaderMap, Method};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use sha2::{Digest, Sha256, Sha512};
use std::{
    os::fd::AsRawFd,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tee_miner_provider_api::{
    Body, Decoder, Head, KeyOrigin, ModelEntry, Origins, Outcome, Parser, PluginError, Prepared,
    Profile, Progress, ProviderPlugin, Request, Session, SessionRef, Spend, SpendScope,
    StreamFormat,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener},
    sync::{Notify, Semaphore},
    task::JoinHandle,
};
use tokio_rustls::{
    rustls::{
        self,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    },
    TlsAcceptor,
};
use zeroize::Zeroizing;

/// A temporary directory for a test's Unix sockets. `path` names it through
/// `/proc/self/fd`, so a socket path fits `SUN_LEN` whatever the directory's
/// real location.
struct SocketDirectory {
    path: std::path::PathBuf,
    _handle: std::fs::File,
    _directory: tempfile::TempDir,
}

impl SocketDirectory {
    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

/// The unit tests of this crate run in parallel and together hold about a
/// thousand descriptors at their peak, so the usual soft limit of 1024 lets one
/// test's sockets fail another test's connection or accept with `EMFILE`.
/// Every socket stand raises the soft limit to the hard limit first.
fn raise_descriptor_limit() {
    static RAISED: std::sync::Once = std::sync::Once::new();
    RAISED.call_once(|| {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        limit.rlim_cur = limit.rlim_max;
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
    });
}

fn socket_directory() -> SocketDirectory {
    let directory = tempfile::tempdir().unwrap();
    let handle = std::fs::File::open(directory.path()).unwrap();
    SocketDirectory {
        path: format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&handle)).into(),
        _handle: handle,
        _directory: directory,
    }
}

mod bench;
mod buyer;
mod capacity;
mod connections;
mod e2e;
mod endpoint_grant;
mod external_provider;
mod formal_oracles;
mod key_mark;
mod market_run;
mod model_ways;
mod negative;
mod owner_binding;
mod protected;
mod router;
mod sandbox_sign;
mod sealing;
mod sell_progress;
mod seller_e2e;
mod seller_endpoints;
mod seller_offer;
mod sev_guest;
mod synthetic_snp;
mod tls;
mod vectors;

/// How far the guest clock of a test's miner is ahead of the system's.
pub(super) static CLOCK_AHEAD_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

const DUMMY: &str = "https://dummy.provider.test/v1";
const DUMMY_SECOND: &str = "https://second-dummy.provider.test/v1";

const RAW_USAGE: &str = r#"{ "prompt_tokens":12, "completion_tokens":8, "cost":0.002 }"#;
const RAW_SPEND: &str = r#"{ "usage":0.002, "limit":10, "limit_remaining":9.998 }"#;
/// Scenario `provider_receipt`: the exact raw receipt of the provider, not UTF-8 text.
const PROVIDER_RECEIPT: &[u8] = b"synthetic\0receipt\xff\n";
/// Scenario `provenance`: the reference to TEE evidence that the plugin returns.
const PROVENANCE: &str = r#"{ "evidence":"synthetic", "sha256":"5a" }"#;
const SUCCESS_SSE: &[u8] = b": local dummy\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\ndata: {\"id\":\"dummy-generation\",\"model\":\"provider/model\",\"usage\":{ \"prompt_tokens\":12, \"completion_tokens\":8, \"cost\":0.002 }}\n\ndata: [DONE]\n\n";

#[derive(Default)]
struct MockAttestor(Mutex<Vec<u8>>);

impl MockAttestor {
    fn last_report_data(&self) -> Vec<u8> {
        self.0.lock().unwrap().clone()
    }
}

#[async_trait]
impl Attestor for MockAttestor {
    async fn attest(&self, report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        *self.0.lock().unwrap() = report_data.to_vec();
        // Deliberately obvious dummy bytes, never presented as platform evidence.
        Ok(b"LOCAL DUMMY ATTESTATION - NOT TEE EVIDENCE".to_vec())
    }
}

struct ProviderState {
    tcp_connections: AtomicUsize,
    inference_count: AtomicUsize,
    saw_peer_certificate: AtomicBool,
    requests: Mutex<Vec<Value>>,
    /// The exact bytes of each inference request body.
    request_bytes: Mutex<Vec<Vec<u8>>>,
    signed_wire: Mutex<Vec<(String, Vec<u8>)>>,
    parser_sizes: Mutex<Vec<Result<usize, String>>>,
    probes: Mutex<Vec<Value>>,
    /// The probes still answered with success; later ones fail with `500`.
    probe_passes: AtomicUsize,
    authorizations: Mutex<Vec<String>>,
    /// The credential of the session that each `parse` call received.
    parsed: Mutex<Vec<String>>,
    /// The response heads that the decoders received.
    decoder_heads: Mutex<Vec<HeaderMap>>,
    /// Further lines of a response head.
    head_lines: Mutex<&'static str>,
    /// How long each next held probe still generates once released.
    probe_delays: Mutex<Vec<Duration>>,
    management_requests: Mutex<Vec<Value>>,
    started: Notify,
    proof_started: Notify,
    cancelled: AtomicUsize,
    release: Semaphore,
    proof_release: Semaphore,
    /// The operation identity that each `prepare` call received.
    operations: Mutex<Vec<([u8; 32], SessionRef)>>,
    /// What each `activate` and `prepare` call can read, as text.
    inputs: Mutex<Vec<String>>,
    /// The raw receipt that the provider gives with each outcome, if any.
    provider_receipt: Mutex<Option<Vec<u8>>>,
    qualified_drops: AtomicUsize,
    close_qualified: Notify,
    /// Scenario `hold_prepare`: `prepare` waits for a permit.
    preparing: Notify,
    prepare_release: Semaphore,
    /// Credential `{"token":"hold"}`: `activate` waits for a permit.
    activating: Notify,
    activation_release: Semaphore,
    /// Probes are answered by this scenario: `large_usage`, a usage that the
    /// receipt bound cannot hold, or `error_event`, a provider error event.
    probe_scenario: Mutex<&'static str>,
    /// The output tokens of a probe's answer; `None`: 8 for an answer that
    /// takes 100 ms, 200 for one that a test holds, so that the test's own
    /// waiting is never a slow provider (section 10.9).
    probe_tokens: Mutex<Option<u64>>,
    /// Scenario `serial`: held by the probe whose response the provider is sending.
    serial: tokio::sync::Mutex<()>,
    /// What happens to the next requests for evidence: `silent`, `late` (it waits for a permit of
    /// `evidence_release`), `broken`, or `wrong`; without an entry the evidence comes.
    evidence_faults: Mutex<std::collections::VecDeque<&'static str>>,
    evidence_release: Semaphore,
    /// The evidence of each request for it, in their order.
    evidence_asked: Mutex<Vec<Vec<u8>>>,
}

/// `SUCCESS_SSE` with `pad` bytes more in its usage.
fn padded_usage_sse(pad: usize) -> Vec<u8> {
    String::from_utf8(SUCCESS_SSE.to_vec())
        .unwrap()
        .replace(
            "\"cost\":0.002",
            &format!("\"cost\":0.002,\"pad\":\"{}\"", "x".repeat(pad)),
        )
        .into_bytes()
}

impl Default for ProviderState {
    fn default() -> Self {
        Self {
            tcp_connections: AtomicUsize::new(0),
            inference_count: AtomicUsize::new(0),
            provider_receipt: Mutex::new(None),
            saw_peer_certificate: AtomicBool::new(false),
            requests: Mutex::new(vec![]),
            request_bytes: Mutex::new(vec![]),
            probes: Mutex::new(vec![]),
            signed_wire: Mutex::default(),
            parser_sizes: Mutex::default(),
            probe_passes: AtomicUsize::new(usize::MAX),
            authorizations: Mutex::new(vec![]),
            parsed: Mutex::new(vec![]),
            decoder_heads: Mutex::new(vec![]),
            head_lines: Mutex::new(""),
            probe_delays: Mutex::new(vec![]),
            management_requests: Mutex::new(vec![]),
            started: Notify::new(),
            proof_started: Notify::new(),
            cancelled: AtomicUsize::new(0),
            release: Semaphore::new(0),
            proof_release: Semaphore::new(0),
            operations: Mutex::new(vec![]),
            inputs: Mutex::new(vec![]),
            qualified_drops: AtomicUsize::new(0),
            close_qualified: Notify::new(),
            preparing: Notify::new(),
            prepare_release: Semaphore::new(0),
            activating: Notify::new(),
            activation_release: Semaphore::new(0),
            probe_scenario: Mutex::new("success"),
            probe_tokens: Mutex::new(None),
            serial: tokio::sync::Mutex::new(()),
            evidence_faults: Mutex::default(),
            evidence_release: Semaphore::new(0),
            evidence_asked: Mutex::default(),
        }
    }
}

struct Harness {
    _temporary: TempDir,
    _socket_directory: std::fs::File,
    tasks: Vec<JoinHandle<()>>,
    operator: reqwest::Client,
    tools: [reqwest::Client; 2],
    seller: reqwest::Client,
    address: std::net::SocketAddr,
    attestor: Arc<MockAttestor>,
    provider: Arc<ProviderState>,
    miner: Arc<Miner>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Harness {
    async fn start() -> Self {
        Self::with_limit(256).await
    }

    async fn with_limit(max_concurrent: usize) -> Self {
        Self::with_provider(max_concurrent, false).await
    }

    async fn openrouter() -> Self {
        Self::with_provider(256, true).await
    }

    async fn with_provider(max_concurrent: usize, openrouter: bool) -> Self {
        Self::with_capacity(max_concurrent, None, false, openrouter).await
    }

    /// A stand whose C_local is `capacity` (the guest's when `None`), with a
    /// second dummy profile `dummy2` when `second`.
    async fn with_capacity(
        max_concurrent: usize,
        capacity: Option<usize>,
        second: bool,
        openrouter: bool,
    ) -> Self {
        // The guest's budgets follow the limit that the test compares with.
        raise_descriptor_limit();
        let budgets = capacity.map(|capacity| crate::Budgets {
            capacity,
            ..crate::local_budgets()
        });
        Self::with_budgets(max_concurrent, budgets, second, openrouter).await
    }

    /// A stand with `budgets` in place of the guest's.
    async fn with_budgets(
        max_concurrent: usize,
        budgets: Option<crate::Budgets>,
        second: bool,
        openrouter: bool,
    ) -> Self {
        raise_descriptor_limit();
        let temporary = tempfile::tempdir().unwrap();
        let socket_directory = std::fs::File::open(temporary.path()).unwrap();
        let provider = Arc::new(ProviderState::default());
        let cert = rcgen::generate_simple_self_signed(vec![
            "localhost".to_owned(),
            "openrouter.ai".to_owned(),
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
        let mut listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let provider_address = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let state = provider.clone();
        let tls_task = tokio::spawn(async move {
            loop {
                // A transient accept error such as EMFILE waits and retries, as the
                // production listeners do, instead of ending the stand.
                let (stream, _) = axum::serve::Listener::accept(&mut listener).await;
                state.tcp_connections.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let state = state.clone();
                // Each response head and chunk goes out at once, so the
                // miner observes upstream timing as the dummy writes it.
                let _ = stream.set_nodelay(true);
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(stream).await {
                        serve_dummy(stream, state).await;
                    }
                });
            }
        });
        let root = reqwest::Certificate::from_der(certificate.as_ref()).unwrap();
        let client = move || {
            reqwest::Client::builder()
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .tls_info(true)
                .add_root_certificate(root.clone())
                .resolve("localhost", provider_address)
                .resolve("openrouter.ai", provider_address)
        };
        let (id, plugin_name) = if openrouter {
            ("openrouter", "openrouter")
        } else {
            (DUMMY, "dummy")
        };
        let profiles = json!({"v":1,"profiles":{id:{
            "plugin":plugin_name, "origins":{"api":if openrouter {"https://openrouter.ai".to_owned()}else{format!("https://localhost:{}", provider_address.port())}},
            "params":{}, "request_overrides":{"models":null}, "max_concurrent":max_concurrent,
            "data_policy":"unspecified",
            "models":{"canonical":{"provider_model":"provider/model", "reported":["provider/model"]}}
        }}});
        let mut profiles = profiles;
        if !openrouter {
            profiles["profiles"][DUMMY]["origins"]["res"] = json!("https://*.dummy.test");
        }
        if second {
            profiles["profiles"][DUMMY_SECOND] = profiles["profiles"][DUMMY].clone();
            // Another provider: its connections are not those of the first one.
            let other = format!("https://openrouter.ai:{}", provider_address.port());
            profiles["profiles"][DUMMY_SECOND]["origins"]["api"] = json!(other);
        }
        let attestor = Arc::new(MockAttestor::default());
        let plugin: Box<dyn ProviderPlugin> = if openrouter {
            Box::new(tee_miner_provider_openrouter::OpenRouter)
        } else {
            Box::new(DummyPlugin(provider.clone()))
        };
        let miner = Miner::new_for_test_with_budgets(
            &serde_json::to_vec(&profiles).unwrap(),
            vec!["alpha".to_owned(), "beta".to_owned(), "seller".to_owned()],
            vec![plugin],
            attestor.clone(),
            client,
            budgets,
        )
        .unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = miner.clone().operator_router();
        let operator_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let mut tasks = vec![tls_task, operator_task];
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
        Self {
            _temporary: temporary,
            _socket_directory: socket_directory,
            tasks,
            operator: reqwest::Client::builder().no_proxy().build().unwrap(),
            seller: clients.pop().unwrap(),
            tools: clients.try_into().unwrap(),
            address,
            attestor,
            provider,
            miner,
        }
    }

    fn operator_url(&self, path: &str) -> String {
        format!("http://{}{}", self.address, path)
    }

    async fn status(&self) -> Value {
        self.operator
            .get(self.operator_url("/v1/status"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    /// Waits until `busy` ordinary slots of the profile are taken.
    async fn wait_busy(&self, profile: &str, busy: u64) {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let slots = self.status().await["profiles"][profile]["slots"].clone();
                if !slots.is_object() || slots["busy"] == busy {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("profile must reach the expected busy slots");
    }

    async fn discover(&self) -> (SigningKey, [u8; 32], [u8; 32]) {
        let status = self.status().await;
        let sign = decode32(status["key_manifest"]["sign"].as_str().unwrap());
        let kem = decode32(status["key_manifest"]["kem"].as_str().unwrap());
        let operator = SigningKey::from_bytes(&[0x17; 32]);
        let response = self
            .operator
            .put(self.operator_url("/v1/operator"))
            .json(&owner_binding::signed_operator_request(&operator, &status))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let secret = secret_request(
            &operator,
            sign,
            kem,
            "provider_credential",
            DUMMY,
            1,
            br#"{"token":"dummy-key-one"}"#,
        );
        let response = self
            .operator
            .post(self.operator_url("/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(self.status().await["profiles"][DUMMY]["ready"], true);
        (operator, sign, kem)
    }

    async fn activate(&self) -> (SigningKey, [u8; 32], [u8; 32]) {
        let (operator, sign, kem) = self.discover().await;
        let demand = self.status().await["slots"]["max"].as_u64().unwrap().max(1);
        self.configure_probes(&operator, demand).await;
        self.qualify_profile(DUMMY, 1).await;
        (operator, sign, kem)
    }

    /// Accept and apply a P2 config selecting the fixture's advertised pairs.
    async fn configure_probes(&self, operator: &SigningKey, demand: u64) {
        let status = self.status().await;
        let mut models = json!({});
        for (provider, entry) in status["profiles"].as_object().unwrap() {
            for model in entry["models"].as_array().unwrap() {
                let model = model.as_str().unwrap();
                if models[model].is_null() {
                    models[model] = json!({});
                }
                models[model][provider] = json!({"prices":[1,1,1],"deals":demand});
            }
        }
        let config =
            json!({"address":"seller.example:8701","cache_key":"41".repeat(32),"models":models});
        let seq = status["last_seq"].as_u64().unwrap() + 1;
        let secret = secret_request(
            operator,
            decode32(status["key_manifest"]["sign"].as_str().unwrap()),
            decode32(status["key_manifest"]["kem"].as_str().unwrap()),
            "tool_data",
            "seller/config",
            seq,
            &serde_json::to_vec(&config).unwrap(),
        );
        let response = self
            .operator
            .post(self.operator_url("/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
        apply_probe_config(&self.seller, seq, &config["models"]).await;
    }

    /// Run one claimed first or recovery member for every model of this profile.
    async fn qualify_profile(&self, profile: &str, id: u64) {
        let status = self.status().await;
        let models = status["profiles"][profile]["models"].as_array().unwrap();
        for (index, model) in models.iter().enumerate() {
            let model = model.as_str().unwrap();
            let before =
                self.status().await["profiles"][profile]["probe"][model]["request_id"].clone();
            let outcome =
                finish_probe_claim(&self.seller, profile, model, id + index as u64, 1, 1).await;
            assert_eq!(outcome["ok"], true, "{profile} {model} {outcome}");
            let status = self.status().await;
            let probe = &status["profiles"][profile]["probe"][model];
            assert_eq!(probe["ok"], true);
            assert!(probe["at"].as_u64().is_some());
            assert!(probe["request_id"].as_str().is_some());
            assert_ne!(
                probe["request_id"], before,
                "a fresh admitted group needs its own representative"
            );
        }
    }

    async fn infer(&self, scenario: &str, context: [u8; 32]) -> reqwest::Response {
        self.infer_on(DUMMY, scenario, context).await
    }

    async fn infer_on(
        &self,
        profile: &str,
        scenario: &str,
        context: [u8; 32],
    ) -> reqwest::Response {
        self.tools[0]
            .post(format!(
                "http://localhost/v1/infer?profile={profile}&model=canonical&context={}&stream=true",
                hex::encode(context)
            ))
            .json(&json!({"messages":[], "scenario":scenario}))
            .send()
            .await
            .unwrap()
    }

    /// The seller program ends its request of `context` (section 10.6, step 11).
    async fn end(&self, context: [u8; 32]) {
        let url = format!("http://localhost/v1/infer?context={}", hex::encode(context));
        let response = self.tools[0].delete(url).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.json::<Value>().await.unwrap(), json!({}));
    }

    async fn receipt(&self, id: &str, sign: [u8; 32]) -> Value {
        let response = self.tools[0]
            .get(format!("http://localhost/v1/receipts/{id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        verify_envelope(
            response.json().await.unwrap(),
            sign,
            b"tee-miner/v1/receipt\0",
        )
        .1
    }
}

async fn seller_admitted(seller: &reqwest::Client, body: Value) -> Value {
    let response = seller
        .put("http://miner/v1/tool/admitted")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
    response.json().await.unwrap()
}

async fn apply_probe_config(seller: &reqwest::Client, seq: u64, selection: &Value) {
    let mut models = json!({});
    for (model, pairs) in selection.as_object().unwrap() {
        models[model] = json!({});
        for (provider, pair) in pairs.as_object().unwrap() {
            models[model][provider] =
                json!({"requested":pair["deals"],"reserved":0,"offered":0,"active":0});
        }
    }
    seller_admitted(
        seller,
        json!({"sale_capacity":{"config_seq":seq,"models":models}}),
    )
    .await;
}

async fn send_probe_claim(
    seller: &reqwest::Client,
    provider: &str,
    model: &str,
    id: u64,
    total: usize,
    slots: usize,
) -> Value {
    let answer = seller_admitted(
        seller,
        json!({
            "probe_claim":{"id":id,"provider":provider,"model":model,"total":total,"slots":slots}
        }),
    )
    .await["probe_claim"]
        .clone();
    assert_eq!(answer["id"], id);
    answer
}

async fn finish_probe_claim(
    seller: &reqwest::Client,
    provider: &str,
    model: &str,
    id: u64,
    total: usize,
    slots: usize,
) -> Value {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let answer = send_probe_claim(seller, provider, model, id, total, slots).await;
            if answer["done"] == true {
                return answer;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("channel probe claim must reach a terminal result")
}

fn decode32(hex_value: &str) -> [u8; 32] {
    hex::decode(hex_value).unwrap().try_into().unwrap()
}

fn secret_request(
    operator: &SigningKey,
    sign: [u8; 32],
    kem: [u8; 32],
    kind: &str,
    target: &str,
    seq: u64,
    plaintext: &[u8],
) -> Value {
    type KemType = X25519HkdfSha256;
    let recipient = <KemType as Kem>::PublicKey::from_bytes(&kem).unwrap();
    let (enc, mut sender) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, KemType, _>(
        &OpModeS::Base,
        &recipient,
        b"tee-miner/v1/secret",
        &mut rand_core::OsRng,
    )
    .unwrap();
    let ciphertext = sender.seal(plaintext, b"").unwrap();
    let mut request = json!({"kind":kind,"target":target,"seq":seq,
        "enc":hex::encode(enc.to_bytes()),"ct":BASE64.encode(ciphertext)});
    sign_secret(operator, sign, &mut request);
    request
}

/// The digest that the operator signs for a secret request with its fields as they stand.
fn secret_digest(sign: [u8; 32], request: &Value) -> [u8; 32] {
    let kind = request["kind"].as_str().unwrap();
    let target = request["target"].as_str().unwrap();
    // Independently construct the operator signature preimage from §9.4.
    let mut bytes = b"tee-miner/v1/secret\0".to_vec();
    bytes.extend_from_slice(&sign);
    bytes.push(kind.len().try_into().unwrap());
    bytes.extend_from_slice(kind.as_bytes());
    bytes.push(target.len().try_into().unwrap());
    bytes.extend_from_slice(target.as_bytes());
    bytes.extend_from_slice(&request["seq"].as_u64().unwrap().to_be_bytes());
    bytes.extend_from_slice(&hex::decode(request["enc"].as_str().unwrap()).unwrap());
    bytes.extend_from_slice(&BASE64.decode(request["ct"].as_str().unwrap()).unwrap());
    Sha256::digest(&bytes).into()
}

/// Sets `sig` of a secret request to the operator signature over its fields as they stand.
fn sign_secret(operator: &SigningKey, sign: [u8; 32], request: &mut Value) {
    let signature = operator.sign(&secret_digest(sign, request));
    request["sig"] = json!(hex::encode(signature.to_bytes()));
}

/// The same signature with `S` + L in place of `S`, where L is the order of the Ed25519 base
/// point: it satisfies the verification equation, but its scalar is not canonical (RFC 8032
/// §5.1.7), so `verify_strict` refuses it (T §16 item 5).
fn non_canonical(mut signature: [u8; 64]) -> [u8; 64] {
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut carry = 0;
    for (byte, order) in signature[32..].iter_mut().zip(ORDER) {
        let sum = u16::from(*byte) + u16::from(order) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L fits in 32 bytes because S < L");
    signature
}

/// A signature over `message` that plain Ed25519 verification accepts and `verify_strict`
/// refuses under an ordinary key: `R` is the identity point, which has small order, and `S` is
/// k * a for k = SHA-512(`R` || `A` || `message`) mod L and the key's scalar a, so [S]B - [k]A is
/// the identity. Only the holder of the key can make it.
fn identity_r(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    // The digest as a little-endian number modulo L, in the scalar type of `a`.
    fn reduce<S: From<u64> + std::ops::Add<Output = S> + std::ops::Mul<Output = S>>(
        digest: &[u8],
        _: &S,
    ) -> S {
        digest.iter().rev().fold(S::from(0), |k, byte| {
            k * S::from(256) + S::from(u64::from(*byte))
        })
    }
    let mut signature = [0; 64];
    signature[0] = 1;
    let digest = Sha512::new()
        .chain_update(&signature[..32])
        .chain_update(key.verifying_key().as_bytes())
        .chain_update(message)
        .finalize();
    let a = key.to_scalar();
    signature[32..].copy_from_slice(&(reduce(&digest, &a) * a).to_bytes());
    let (public, lax) = (key.verifying_key(), Signature::from_bytes(&signature));
    assert!(ed25519_dalek::Verifier::verify(&public, message, &lax).is_ok());
    assert!(public.verify_strict(message, &lax).is_err());
    signature
}

async fn assert_error(response: reqwest::Response, status: u16, code: &str) -> Value {
    assert_eq!(response.status().as_u16(), status);
    let body: Value = response.json().await.unwrap();
    error_body(&body, code);
    body
}

/// The one error body of the miner (owner's decision of 2026-11-08 on the
/// error rules, technical section 8.2): exactly `{"error":{…}}` with the one
/// error object.
fn error_body(body: &Value, code: &str) {
    assert_eq!(body.as_object().map(|body| body.len()), Some(1), "{body}");
    error_object(&body["error"], code);
}

/// The one error object of the miner, in an error body and in the final
/// error chunk of a stream (technical section 10.6, step 11):
/// `{"code","message","metadata"}`. `code` is the machine-readable reason;
/// `message` describes what failed for a person, so it is not the code
/// itself; `metadata` carries the additional data of the error and is
/// omitted when there is none.
fn error_object(error: &Value, code: &str) {
    let fields = error.as_object().unwrap_or_else(|| panic!("{error}"));
    assert!(
        fields
            .keys()
            .all(|key| matches!(key.as_str(), "code" | "message" | "metadata")),
        "{error}"
    );
    assert_eq!(fields.get("code"), Some(&json!(code)), "{error}");
    let message = fields.get("message").and_then(Value::as_str);
    assert!(
        message.is_some_and(|message| !message.is_empty() && message != code),
        "a readable message: {error}"
    );
    if let Some(metadata) = fields.get("metadata") {
        assert!(
            metadata
                .as_object()
                .is_some_and(|metadata| !metadata.is_empty()),
            "{error}"
        );
    }
}

/// A refused `POST /v1/infer` that carries a request certificate (technical
/// section 10.6, steps 2, 5 and 6): the one error body with the certificate
/// at `error.metadata.certificate`, so the form
/// `{"error":"busy","certificate":…}` is refused. Returns the certificate.
async fn infer_failure(response: reqwest::Response, status: u16, code: &str) -> Value {
    let body = assert_error(response, status, code).await;
    let certificate = body["error"]["metadata"]["certificate"].clone();
    assert!(certificate.is_object(), "{body}");
    certificate
}

/// A `POST /v1/infer` refused in step 1 of technical section 10.6: the one
/// error body without a certificate, which starts at step 2.
async fn infer_refusal(response: reqwest::Response, status: u16, code: &str) {
    let body = assert_error(response, status, code).await;
    assert!(
        body["error"]["metadata"].get("certificate").is_none(),
        "{body}"
    );
}

/// Fields of an independently decoded `TMU5` request certificate. The numbers of tokens are those
/// of the five lines of a chat model; `input` counts all its parts.
#[derive(Debug)]
struct Tmu5 {
    counts: Vec<(u16, u32)>,
    context: [u8; 32],
    model_hash: [u8; 32],
    input: u32,
    output: u32,
    cached: u32,
    write_short: u32,
    write_long: u32,
    first_token_ms: u32,
    generation_ms: u32,
    status: u8,
    code: u16,
}

/// Decodes `{"preimage","sig"}` by the technical section 12.3 layout and checks
/// `sig = Ed25519(sign, SHA-256(preimage))`. Any changed byte, including the
/// context, the status and the code, and any other key must fail.
fn request_certificate(certificate: &Value, sign: [u8; 32]) -> Tmu5 {
    assert_eq!(
        certificate.as_object().map(|object| object.len()),
        Some(2),
        "{certificate}"
    );
    let preimage = hex::decode(certificate["preimage"].as_str().unwrap()).unwrap();
    assert_eq!(certificate["sig"].as_str().unwrap().len(), 128);
    let lines = usize::from(u16::from_be_bytes([preimage[111], preimage[112]]));
    assert_eq!(preimage.len(), 113 + 6 * lines);
    assert_eq!(&preimage[..4], b"TMU5");
    assert_eq!(&preimage[4..36], sign.as_slice());
    let signature =
        Signature::from_slice(&hex::decode(certificate["sig"].as_str().unwrap()).unwrap()).unwrap();
    let key = VerifyingKey::from_bytes(&sign).unwrap();
    key.verify_strict(&Sha256::digest(&preimage), &signature)
        .unwrap();
    for index in [0, 4, 36, 67, 68, 100, 104]
        .into_iter()
        .chain(108..preimage.len())
    {
        let mut changed = preimage.clone();
        changed[index] ^= 1;
        assert!(key
            .verify_strict(&Sha256::digest(&changed), &signature)
            .is_err());
    }
    assert!(SigningKey::from_bytes(&[0x18; 32])
        .verifying_key()
        .verify_strict(&Sha256::digest(&preimage), &signature)
        .is_err());
    let word = |offset: usize| u32::from_be_bytes(preimage[offset..offset + 4].try_into().unwrap());
    let counts: Vec<_> = (0..lines)
        .map(|at| {
            let at = 113 + 6 * at;
            (
                u16::from_be_bytes([preimage[at], preimage[at + 1]]),
                word(at + 2),
            )
        })
        .collect();
    assert!(counts.is_sorted_by(|a, b| a.0 < b.0), "{counts:?}");
    assert!(counts.iter().all(|(_, count)| *count > 0), "{counts:?}");
    let of = |line: u16| {
        let found = counts.iter().find(|(of, _)| *of == line);
        found.map_or(0, |(_, count)| *count)
    };
    let fields = Tmu5 {
        context: preimage[36..68].try_into().unwrap(),
        model_hash: preimage[68..100].try_into().unwrap(),
        input: of(0) + of(1) + of(2) + of(3),
        output: of(4),
        cached: of(1),
        write_short: of(2),
        write_long: of(3),
        first_token_ms: word(100),
        generation_ms: word(104),
        status: preimage[108],
        code: u16::from_be_bytes([preimage[109], preimage[110]]),
        counts,
    };
    assert!((1..=6).contains(&fields.status), "{fields:?}");
    assert!((100..=599).contains(&fields.code), "{fields:?}");
    fields
}

#[derive(Deserialize)]
struct RawEnvelopeFields {
    usage: Option<Box<RawValue>>,
    data: Option<Box<RawValue>>,
}

fn verify_envelope(envelope: Value, sign: [u8; 32], prefix: &[u8]) -> (Vec<u8>, Value) {
    let payload = BASE64
        .decode(envelope["payload"].as_str().unwrap())
        .unwrap();
    let signature =
        Signature::from_slice(&hex::decode(envelope["sig"].as_str().unwrap()).unwrap()).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update(&payload);
    let public_key = VerifyingKey::from_bytes(&sign).unwrap();
    public_key
        .verify_strict(&hasher.finalize(), &signature)
        .unwrap();
    let parsed: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(parsed["signer"], hex::encode(sign));
    (payload, parsed)
}

struct DummyPlugin(Arc<ProviderState>);

impl ProviderState {
    fn given(&self, net: &Origins, profile: &Profile, further: String) {
        let key = net.miner_pubkey();
        let (id, origins, params) = (&profile.id, &profile.origins, &profile.params);
        let text = format!(
            "{key:?} {} {id} {origins:?} {params} {further}",
            hex::encode(key)
        );
        self.inputs.lock().unwrap().push(text);
    }
}

struct DummyQualification {
    nonce: Option<Zeroizing<[u8; 32]>>,
    key: [u8; 32],
    instance: [u8; 32],
    provider: Arc<ProviderState>,
}

impl Drop for DummyQualification {
    fn drop(&mut self) {
        self.provider.qualified_drops.fetch_add(1, Ordering::SeqCst);
    }
}

fn request(path: &str, body: Vec<u8>) -> Request {
    Request {
        origin: "api".into(),
        subdomain: None,
        method: Method::POST,
        path: path.into(),
        headers: vec![(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        )],
        body,
    }
}

#[async_trait]
impl ProviderPlugin for DummyPlugin {
    fn name(&self) -> &'static str {
        "dummy"
    }
    fn protected_release_id(&self) -> Option<[u8; 32]> {
        Some([3; 32])
    }
    fn stream_format(&self) -> StreamFormat {
        StreamFormat::OpenAiChatCompletions
    }
    fn probe_body(&self, messages: Value, limit: u32) -> Value {
        json!({"messages":messages, "scenario":"probe", "max_tokens":limit})
    }
    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        if (profile.origins.len() == 1
            || (profile.origins.len() == 2 && profile.origins.contains_key("res")))
            && profile.params == json!({})
        {
            Ok(())
        } else {
            Err("bad dummy profile".into())
        }
    }
    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError> {
        self.0.given(net, profile, format!("{credential:?}"));
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Credential {
            token: String,
        }
        let credential: Credential = serde_json::from_slice(&credential)
            .map_err(|_| PluginError::BadCredential("invalid dummy credential".into()))?;
        if credential.token == "reject" {
            return Err(PluginError::BadCredential(
                "rejected dummy credential".into(),
            ));
        }
        // The provider refuses the activation, or does not answer it in time.
        match credential.token.as_str() {
            "refused" => return Err(PluginError::Provider(503)),
            "unanswered" => return Err(PluginError::Timeout),
            _ => {}
        }
        if credential.token == "hold" {
            self.0.activating.notify_one();
            self.0.activation_release.acquire().await.unwrap().forget();
        }
        let path = match credential.token.as_str() {
            "discovery_max" => "/exact_body",
            "discovery_over" => "/one_more_byte",
            "discovery_after_29" => "/delay_29",
            "discovery_after_31" => "/delay_31",
            _ => "/activate",
        };
        let (head, content) = net.send(request(path, vec![])).await?;
        if path != "/activate" {
            let expected = if path == "/exact_body" {
                4 * 1024 * 1024
            } else {
                1
            };
            assert_eq!(content.len(), expected);
            assert!(content.iter().all(|b| *b == b'P'));
        }
        if head.status != 200 {
            return Err(PluginError::Provider(head.status));
        }
        Ok(Session {
            key_origin: KeyOrigin::Operator,
            key_id: Some(credential.token.clone()),
            state: Box::new(Zeroizing::new(credential.token)),
        })
    }
    async fn prepare(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        mut body: Value,
        stream: bool,
        _: u32,
        operation: tee_miner_provider_api::OperationHandle,
    ) -> Result<Prepared, PluginError> {
        let identity = operation.snapshot();
        let further = format!("{:?} {body} {identity:?}", session.key_id);
        self.0.given(net, profile, further);
        self.0
            .operations
            .lock()
            .unwrap()
            .push((identity.operation_id, identity.original_session));
        let object = body
            .as_object_mut()
            .ok_or_else(|| PluginError::BadRequest("object required".into()))?;
        if object.get("scenario").and_then(Value::as_str) == Some("reject") {
            return Err(PluginError::BadRequest("dummy rejection".into()));
        }
        object.insert("model".into(), json!(model.provider_model));
        object.insert("stream".into(), json!(stream));
        let scenario = object
            .get("scenario")
            .and_then(Value::as_str)
            .unwrap_or("success")
            .to_owned();
        if scenario == "panic" {
            panic!("test handler panic");
        }
        if scenario == "pool_probe" {
            // X6: an auxiliary request during preparation, which a protected
            // request must refuse before any connection.
            let _ = net.send(request("/spend", vec![])).await;
        }
        if scenario == "hold_prepare" {
            self.0.preparing.notify_one();
            self.0.prepare_release.acquire().await.unwrap().forget();
        }
        let mut request = request("/infer", serde_json::to_vec(&body).unwrap());
        let token = session.state.downcast_ref::<Zeroizing<String>>().unwrap();
        request.headers.push((
            header::AUTHORIZATION,
            format!("Bearer {}", token.as_str()).parse().unwrap(),
        ));
        if scenario == "signed_wire" || scenario.starts_with("own_") {
            request.headers.push((
                header::HeaderName::from_static("x-channel"),
                "blue  green".parse().unwrap(),
            ));
            let mut transcript = if scenario == "signed_wire" {
                request.body =
                    br#"{ "z" : 7, "scenario" : "signed_wire", "model" : "provider/model", "stream" : true, "a" : [ 1, 2 ] }"#.to_vec();
                request.headers.push((
                    header::HeaderName::from_static("x-mode"),
                    "MiXeD".parse().unwrap(),
                ));
                b"POST /infer\ncontent-type:application/json\nx-channel:blue  green\nx-mode:MiXeD\n\n".to_vec()
            } else {
                b"POST /infer\ncontent-type:application/json\nx-channel:blue  green\n\n".to_vec()
            };
            transcript.extend_from_slice(&request.body);
            request.headers.push((
                header::HeaderName::from_static("x-test-mac"),
                hex::encode(scripted_request_mac(&transcript))
                    .parse()
                    .unwrap(),
            ));
        }
        match scenario.as_str() {
            "res" | "a.b" | "A" | "-a" | "a-" | "empty_label" | "long_label" => {
                request.origin = "res".into();
                request.subdomain = match scenario.as_str() {
                    "res" => None,
                    "empty_label" => Some(String::new()),
                    "long_label" => Some("a".repeat(64)),
                    label => Some(label.to_owned()),
                };
            }
            "relative" => request.path = "infer".into(),
            "invalid_origin" => request.origin = "forbidden".into(),
            "invalid_subdomain" => request.subdomain = Some("a.b".into()),
            "own_host" => request
                .headers
                .push((header::HOST, "localhost".parse().unwrap())),
            "own_length" => request
                .headers
                .push((header::CONTENT_LENGTH, "0".parse().unwrap())),
            "own_agent" => request
                .headers
                .push((header::USER_AGENT, "forbidden".parse().unwrap())),
            "own_encoding" => request
                .headers
                .push((header::ACCEPT_ENCODING, "br".parse().unwrap())),
            "network_path" => request.path = "https://evil.invalid/exfiltrate".into(),
            "redirect" => request.path = "/redirect".into(),
            _ => {}
        }
        let decoder: Option<Box<dyn Decoder>> = match scenario.as_str() {
            "decoder_error" => Some(Box::new(FailingDecoder)),
            "decoder_head_error" => Some(Box::new(HeadFailingDecoder)),
            "decode" => Some(Box::new(XorDecoder)),
            "check_proof" | "plain_decoder" => Some(Box::new(PlainDecoder)),
            "decoder_finish_error" => Some(Box::new(FinishFailingDecoder)),
            _ => None,
        };
        let state = self.0.clone();
        let decoder = if scenario == "plain_decoder" {
            decoder
        } else {
            decoder.map(|inner| {
                Box::new(HeadRecorder {
                    state,
                    inner,
                    check: scenario == "check_proof",
                    seen: false,
                }) as Box<dyn Decoder>
            })
        };
        Ok(Prepared {
            request,
            stream,
            decoder,
            parser: Box::new(DummyParser {
                state: self.0.clone(),
                scenario,
            }),
        })
    }
    async fn qualify(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        challenge: &[u8; 32],
    ) -> Result<tee_miner_provider_api::Qualified, PluginError> {
        protected::qualify(net, profile, session, model, challenge).await
    }
    async fn qualify_with_state(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        challenge: &[u8; 32],
    ) -> Result<
        (
            tee_miner_provider_api::Qualified,
            Option<tee_miner_provider_api::QualifiedState>,
        ),
        PluginError,
    > {
        let qualified = self
            .qualify(net, profile, session, model, challenge)
            .await?;
        let exporter = qualified.connection.exporter();
        let state = DummyQualification {
            nonce: Some(Zeroizing::new(*exporter)),
            key: Sha256::digest(qualified.connection.peer_certificate()).into(),
            instance: Sha256::digest(exporter).into(),
            provider: self.0.clone(),
        };
        Ok((qualified, Some(Box::new(state))))
    }
    async fn prepare_qualified(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        qualification: tee_miner_provider_api::QualifiedPreparation<'_>,
        body: Value,
        stream: bool,
        cache_long_s: u32,
        operation: tee_miner_provider_api::OperationHandle,
    ) -> Result<Prepared, PluginError> {
        let bad = || PluginError::BadRequest("missing or spent dummy qualification state".into());
        let state = qualification
            .state
            .and_then(|state| state.downcast_mut::<DummyQualification>())
            .ok_or_else(bad)?;
        let session_digest: [u8; 32] = Sha256::digest(b"dummy").into();
        if qualification.session_sha256 != &session_digest
            || qualification.instance_sha256 != &state.instance
            || qualification.upstream_key != state.key
        {
            return Err(bad());
        }
        let nonce = match body["scenario"].as_str() {
            Some("qualified_state") => Some(state.nonce.take().ok_or_else(bad)?),
            _ => None,
        };
        let mut prepared = self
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
            .await?;
        if let Some(nonce) = nonce {
            prepared.request.headers.push((
                header::HeaderName::from_static("test-qualified-exporter"),
                hex::encode(*nonce).parse().unwrap(),
            ));
        }
        Ok(prepared)
    }
    async fn spend(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        self.0.given(net, profile, format!("{:?}", session.key_id));
        let (head, body) = net.send(request("/spend", vec![])).await?;
        if head.status != 200 {
            return Err(PluginError::Provider(head.status));
        }
        Ok(Some(Spend {
            scope: SpendScope::Key,
            data: RawValue::from_string(String::from_utf8(body.to_vec()).unwrap()).unwrap(),
        }))
    }
}

struct DummyParser {
    state: Arc<ProviderState>,
    scenario: String,
}

/// Records each response head that its decoder receives.
struct HeadRecorder {
    state: Arc<ProviderState>,
    inner: Box<dyn Decoder>,
    check: bool,
    seen: bool,
}
impl Decoder for HeadRecorder {
    fn head(&mut self, headers: &HeaderMap) -> Result<(), PluginError> {
        let mut heads = self.state.decoder_heads.lock().unwrap();
        heads.push(headers.clone());
        if self.check && !headers.contains_key("x-proof") {
            return Err(PluginError::Transport("missing proof".to_owned()));
        }
        self.seen = true;
        self.inner.head(headers)
    }
    fn decode(&mut self, bytes: Bytes) -> Result<Bytes, PluginError> {
        assert!(self.seen, "body before head");
        self.inner.decode(bytes)
    }
    fn finish(&mut self) -> Result<Bytes, PluginError> {
        self.inner.finish()
    }
    fn content_type(&self, value: header::HeaderValue) -> Option<header::HeaderValue> {
        self.inner.content_type(value)
    }
}

struct PlainDecoder;
impl Decoder for PlainDecoder {
    fn decode(&mut self, bytes: Bytes) -> Result<Bytes, PluginError> {
        Ok(bytes)
    }
    fn finish(&mut self) -> Result<Bytes, PluginError> {
        Ok(Bytes::new())
    }
}
struct FailingDecoder;
impl Decoder for FailingDecoder {
    fn decode(&mut self, _: Bytes) -> Result<Bytes, PluginError> {
        Err(PluginError::Transport("dummy decoder error".into()))
    }
    fn finish(&mut self) -> Result<Bytes, PluginError> {
        Ok(Bytes::new())
    }
}

struct HeadFailingDecoder;
impl Decoder for HeadFailingDecoder {
    fn head(&mut self, headers: &HeaderMap) -> Result<(), PluginError> {
        assert!(headers.contains_key(header::CONTENT_TYPE));
        Err(PluginError::Transport("dummy decoder head error".into()))
    }
    fn decode(&mut self, bytes: Bytes) -> Result<Bytes, PluginError> {
        Ok(bytes)
    }
    fn finish(&mut self) -> Result<Bytes, PluginError> {
        Ok(Bytes::new())
    }
}

struct FinishFailingDecoder;
impl Decoder for FinishFailingDecoder {
    fn decode(&mut self, bytes: Bytes) -> Result<Bytes, PluginError> {
        Ok(bytes)
    }
    fn finish(&mut self) -> Result<Bytes, PluginError> {
        Err(PluginError::Transport(
            "dummy decoder finalization error".into(),
        ))
    }
}

struct XorDecoder;
impl Decoder for XorDecoder {
    fn content_type(&self, _: header::HeaderValue) -> Option<header::HeaderValue> {
        Some(header::HeaderValue::from_static(
            "text/event-stream; charset=utf-8",
        ))
    }

    fn decode(&mut self, bytes: Bytes) -> Result<Bytes, PluginError> {
        Ok(bytes
            .iter()
            .map(|byte| byte ^ 0x55)
            .collect::<Vec<_>>()
            .into())
    }
    fn finish(&mut self) -> Result<Bytes, PluginError> {
        Ok(Bytes::new())
    }
}

#[async_trait]
impl Parser for DummyParser {
    async fn parse(
        &mut self,
        net: &Origins,
        session: &Session,
        head: &Head,
        mut body: Body,
        progress: &mut dyn Progress,
    ) -> Outcome {
        if let Some(token) = session.state.downcast_ref::<Zeroizing<String>>() {
            self.state.parsed.lock().unwrap().push(token.to_string());
        }
        self.state
            .saw_peer_certificate
            .store(!head.peer_certificate.is_empty(), Ordering::SeqCst);
        let mut bytes = vec![];
        let mut ended = false;
        while let Some(chunk) = body.next().await {
            bytes.extend_from_slice(&chunk);
            // The token of the probe scenario `hold_content`.
            let token = chunk.windows(4).any(|part| part == b"\"OK\"");
            // Section 10.9: a probe's speed needs the time of its content.
            let content =
                self.scenario == "probe" && chunk.windows(7).any(|part| part == b"\"delta\"");
            if token || content || self.scenario == "timed" {
                progress.content();
            }
            // Technical section 11.2: the end of the protocol as soon as it is read.
            if !ended && bytes.windows(14).any(|part| part == b"data: [DONE]\n\n") {
                ended = true;
                progress.terminated();
            }
        }
        let mut outcome = Outcome {
            terminated: false,
            error: false,
            upstream_id: None,
            model_reported: None,
            usage: None,
            input_tokens: None,
            output_tokens: None,
            provenance: None,
            provider_receipt: self.state.provider_receipt.lock().unwrap().clone(),
            ..Outcome::default()
        };
        for line in String::from_utf8_lossy(&bytes).lines() {
            let Some(data) = line.strip_prefix("data: ") else {
                continue;
            };
            if data == "[DONE]" {
                outcome.terminated = true;
                continue;
            }
            let Ok(value) = serde_json::from_str::<Value>(data) else {
                outcome.error = true;
                continue;
            };
            if value.get("error").is_some() {
                outcome.error = true;
            }
            if let Some(usage) = value.get("usage") {
                // RawValue gives the independent test plugin the exact provider usage bytes.
                let raw: RawEnvelopeFields = serde_json::from_str(data).unwrap();
                outcome.usage = raw.usage;
                outcome.input_tokens = usage["prompt_tokens"].as_u64();
                outcome.output_tokens = usage["completion_tokens"].as_u64();
                outcome.model_reported = value["model"].as_str().map(str::to_owned);
                outcome.upstream_id = value["id"].as_str().map(str::to_owned);
            }
        }
        if self.scenario == "provider_receipt" {
            outcome.provider_receipt = Some(PROVIDER_RECEIPT.to_vec());
        }
        if self.scenario == "large_provenance" {
            let provenance = format!("\"{}\"", "p".repeat(65_535));
            outcome.provenance = Some(RawValue::from_string(provenance).unwrap());
        }
        if self.scenario == "provenance" {
            outcome.provenance = Some(RawValue::from_string(PROVENANCE.to_owned()).unwrap());
        }
        if self.scenario == "proof_until_deadline" {
            // Complete calls share a single request deadline. A 30-second limit also
            // applies to each provider connection, so one call cannot occupy 600 s.
            for _ in 0..21 {
                let _ = net.send(request("/proof", vec![])).await;
            }
        }
        if self.scenario == "after_body" {
            let result = net.send(request("/proof", vec![])).await;
            outcome.error |= !matches!(result, Ok((ref proof_head, ref proof_body))
                if proof_head.status==200 && proof_head.peer_certificate==head.peer_certificate && proof_body.as_ref()==b"proof-ok");
        }
        if let Some(which) = self.scenario.strip_prefix("response_check_") {
            let path = match which {
                "limit" => "/exact_body",
                "overflow" => "/one_more_byte",
                "early" => "/delay_29",
                "late" => "/delay_31",
                _ => unreachable!(),
            };
            let answer = net
                .send(request(path, vec![]))
                .await
                .map(|(_, bytes)| bytes.len())
                .map_err(|e| format!("{e:?}"));
            outcome.error |= answer.is_err();
            self.state.parser_sizes.lock().unwrap().push(answer);
        }
        if self.scenario == "parser_timeout" {
            std::future::pending::<()>().await;
        }
        outcome
    }
}

/// HMAC-SHA256 for the synthetic provider's fixed 32-byte test credential.
fn scripted_request_mac(bytes: &[u8]) -> [u8; 32] {
    let mut pad = [0x36; 64];
    for item in &mut pad[..32] {
        *item ^= 0x34;
    }
    let mut inner = Sha256::new();
    inner.update(pad);
    inner.update(bytes);
    for value in &mut pad {
        *value ^= 0x36 ^ 0x5c;
    }
    let mut outer = Sha256::new();
    outer.update(pad);
    outer.update(inner.finalize());
    outer.finalize().into()
}

async fn serve_dummy(
    mut stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    state: Arc<ProviderState>,
) {
    let exporter = protected::exporter(&stream);
    let mut qualified = false;
    let mut pending = vec![];
    loop {
        let mut chunk = [0u8; 8192];
        let end = loop {
            if let Some(offset) = pending.windows(4).position(|window| window == b"\r\n\r\n") {
                break offset + 4;
            }
            let read = tokio::select! {
                _ = state.close_qualified.notified(), if qualified => return,
                read = stream.read(&mut chunk) => read,
            };
            match read {
                Ok(0) | Err(_) => return,
                Ok(n) => pending.extend_from_slice(&chunk[..n]),
            }
        };
        let head = String::from_utf8_lossy(&pending[..end]).into_owned();
        let path = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .to_owned();
        let length: usize = head
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .and_then(|value| value.trim().parse().ok())
            })
            .unwrap_or(0);
        while pending.len() < end + length {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => pending.extend_from_slice(&chunk[..n]),
            }
        }
        let request_body = pending[end..end + length].to_vec();
        if head
            .lines()
            .any(|line| line.to_ascii_lowercase().starts_with("x-test-mac:"))
        {
            state
                .signed_wire
                .lock()
                .unwrap()
                .push((head.clone(), request_body.clone()));
        }
        pending.drain(..end + length);
        let (status, content_type, body) = match path.as_str() {
            "/activate" => (200, "application/json", b"{}".to_vec()),
            evidence if evidence.starts_with("/evidence/") => {
                // Scenario `hold_evidence`: the evidence waits for a permit.
                if *state.probe_scenario.lock().unwrap() == "hold_evidence" {
                    state.preparing.notify_one();
                    state.prepare_release.acquire().await.unwrap().forget();
                }
                qualified = true;
                let mut body = protected::evidence_body(evidence, &exporter);
                state.evidence_asked.lock().unwrap().push(body.clone());
                let fault = state.evidence_faults.lock().unwrap().pop_front();
                match fault {
                    Some("silent") => return std::future::pending().await,
                    Some("late") => state.evidence_release.acquire().await.unwrap().forget(),
                    Some("broken") => return,
                    Some("wrong") => body = vec![b'0'; 64],
                    _ => {}
                }
                (200, "text/plain", body)
            }
            "/spend" => (200, "application/json", RAW_SPEND.as_bytes().to_vec()),
            "/redirect" => (307, "application/json", b"redirect-not-followed".to_vec()),
            "/api/v1/keys" => {
                assert!(head.lines().any(
                    |line| line.eq_ignore_ascii_case("authorization: Bearer dummy-management")
                ));
                let body: Value = serde_json::from_slice(&request_body).unwrap();
                state.management_requests.lock().unwrap().push(body);
                (
                    201,
                    "application/json",
                    br#"{"data":{"hash":"dummy-issued-key-id"},"key":"sk-or-dummy-working-key"}"#
                        .to_vec(),
                )
            }
            "/api/v1/key" => (
                200,
                "application/json",
                format!("{{\"data\":{RAW_SPEND}}}").into_bytes(),
            ),
            "/infer" | "/api/v1/chat/completions" if is_probe(&request_body) => {
                let request: Value = serde_json::from_slice(&request_body).unwrap();
                assert_eq!(request["model"], "provider/model");
                assert_eq!(request["stream"], true);
                let pass = state
                    .probe_passes
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok();
                let scenario = *state.probe_scenario.lock().unwrap();
                // Scenario `hold`: a probe waits for a permit of `release`.
                // A passing one has sent its response head first, so held
                // members generate at the same time (section 10.9).
                // Scenario `serial`: every probe request is taken in at once,
                // but the provider answers one at a time; each member's response
                // head waits for the previous response to end and for a permit
                // of `release` (section 10.9, forwarding without upstream overlap).
                let serial = scenario == "serial";
                let answer = |default: u64| {
                    let tokens = state.probe_tokens.lock().unwrap().unwrap_or(default);
                    String::from_utf8(SUCCESS_SSE.to_vec())
                        .unwrap()
                        .replace(
                            "\"completion_tokens\":8",
                            &format!("\"completion_tokens\":{tokens}"),
                        )
                        .into_bytes()
                };
                if serial && pass {
                    state.probes.lock().unwrap().push(request);
                    let _upstream = state.serial.lock().await;
                    state.release.acquire().await.unwrap().forget();
                    if stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n").await.is_err()
                        || write_chunk(&mut stream, &answer(200)).await.is_err()
                        || stream.write_all(b"0\r\n\r\n").await.is_err()
                    {
                        return;
                    }
                    continue;
                }
                let hold = matches!(scenario, "hold" | "hold_content" | "timed_group");
                if hold && pass {
                    if stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n").await.is_err()
                        || stream.flush().await.is_err()
                    {
                        return;
                    }
                    if scenario == "timed_group" {
                        // Move the first-token deadline out of the way, but
                        // keep the entire upstream interval in generation_ms.
                        let two_chunks = state.probe_delays.lock().unwrap().pop().is_some();
                        let first = b"data: {\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\n";
                        if write_chunk(&mut stream, first).await.is_err() {
                            return;
                        }
                        state.probes.lock().unwrap().push(request);
                        if two_chunks {
                            state.release.acquire().await.unwrap().forget();
                            if write_chunk(&mut stream, first).await.is_err() {
                                return;
                            }
                        }
                        state.release.acquire().await.unwrap().forget();
                        if write_chunk(&mut stream, &answer(200)).await.is_err()
                            || stream.write_all(b"0\r\n\r\n").await.is_err()
                        {
                            return;
                        }
                        continue;
                    }
                    state.probes.lock().unwrap().push(request);
                    state.release.acquire().await.unwrap().forget();
                    let delay = state.probe_delays.lock().unwrap().pop();
                    tokio::time::sleep(delay.unwrap_or_default()).await;
                    // Scenario `break` at the release: the answer ends after its head.
                    if *state.probe_scenario.lock().unwrap() == "break" {
                        return;
                    }
                    // Scenario `hold_content`: the released answer begins with a token.
                    let token = b"data: {\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\n";
                    if scenario == "hold_content" && write_chunk(&mut stream, token).await.is_err()
                    {
                        return;
                    }
                    if *state.probe_scenario.lock().unwrap() == "break_after_token" {
                        if scenario != "hold_content" {
                            let _ = write_chunk(&mut stream, token).await;
                        }
                        return;
                    }
                    if write_chunk(&mut stream, &answer(200)).await.is_err()
                        || stream.write_all(b"0\r\n\r\n").await.is_err()
                    {
                        return;
                    }
                    continue;
                }
                let ordinal = {
                    let mut probes = state.probes.lock().unwrap();
                    probes.push(request);
                    probes.len()
                };
                if hold {
                    state.release.acquire().await.unwrap().forget();
                } else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                if scenario == "mixed_absence" {
                    // One successful baseline, then a group of two provider errors.
                    (
                        if ordinal == 2 { 500 } else { 404 },
                        "application/json",
                        b"{}".to_vec(),
                    )
                } else if !pass {
                    (
                        if scenario == "quota_refusal" {
                            429
                        } else {
                            500
                        },
                        "application/json",
                        b"{}".to_vec(),
                    )
                } else {
                    let body = match *state.probe_scenario.lock().unwrap() {
                        "large_id" => {
                            let mut usage =
                                json!({"prompt_tokens":12,"completion_tokens":8,"extra":""});
                            let size = 1024 - usage.to_string().len();
                            usage["extra"] = json!("q".repeat(size));
                            let tail = json!({"id":"g".repeat(60_000),"model":"provider/model","choices":[],"usage":usage});
                            format!("data: {tail}\n\ndata: [DONE]\n\n").into_bytes()
                        }
                        "large_usage" => padded_usage_sse(50_000),
                        "error_event" => {
                            [b"data: {\"error\":\"dummy failure\"}\n\n", SUCCESS_SSE].concat()
                        }
                        _ => answer(8),
                    };
                    (200, "text/event-stream", body)
                }
            }
            "/exact_body" | "/one_more_byte" => {
                let n = (4 << 20) + usize::from(path == "/one_more_byte");
                (200, "application/octet-stream", vec![b'P'; n])
            }
            "/delay_29" | "/delay_31" => {
                let seconds = if path == "/delay_29" { 29 } else { 31 };
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                (200, "application/octet-stream", vec![b'P'])
            }
            "/proof" => {
                state.proof_started.notify_one();
                state.proof_release.acquire().await.unwrap().forget();
                (200, "application/octet-stream", b"proof-ok".to_vec())
            }
            "/infer" | "/api/v1/chat/completions" => {
                let request: Value = serde_json::from_slice(&request_body).unwrap();
                assert_eq!(request["model"], "provider/model");
                assert_eq!(request["stream"], true);
                assert!(request.get("models").is_none());
                if request["scenario"] == "operation_pair" {
                    assert_eq!(
                        state.operations.lock().unwrap().len(),
                        state.requests.lock().unwrap().len() + 1,
                        "prepare must precede every provider call"
                    );
                }
                state.requests.lock().unwrap().push(request.clone());
                state
                    .request_bytes
                    .lock()
                    .unwrap()
                    .push(request_body.to_vec());
                state.authorizations.lock().unwrap().push(
                    head.lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("authorization:")
                                .map(|_| line.split_once(':').unwrap().1.trim().to_owned())
                        })
                        .unwrap_or_default(),
                );
                state.inference_count.fetch_add(1, Ordering::SeqCst);
                state.started.notify_one();
                let scenario = request["scenario"].as_str().unwrap_or("success");
                if scenario == "no_head" {
                    std::future::pending::<()>().await;
                }
                if matches!(
                    scenario,
                    "hold" | "hold_error" | "cancel" | "hold_prepare" | "timed"
                ) {
                    let mut permit = std::pin::pin!(maybe_done(state.release.acquire()));
                    let _ = futures_util::poll!(permit.as_mut());
                    if stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n").await.is_err() { return; }
                    if scenario == "timed" {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    let first = b"data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\n";
                    if write_chunk(&mut stream, first).await.is_err() {
                        return;
                    }
                    let mut one = [0u8; 1];
                    tokio::select! {
                        result = stream.read(&mut one) => { let _=result; state.cancelled.fetch_add(1,Ordering::SeqCst); return; },
                        () = permit.as_mut() => { permit.take_output().unwrap().unwrap().forget(); }
                    }
                    let rest: &[u8] = match scenario {
                        "hold_error" => b"data: {\"error\":\"dummy failure\"}\n\n",
                        _ => SUCCESS_SSE,
                    };
                    if write_chunk(&mut stream, rest).await.is_err() {
                        return;
                    }
                    if stream.write_all(b"0\r\n\r\n").await.is_err() {
                        return;
                    }
                    continue;
                }
                let mut body = SUCCESS_SSE.to_vec();
                let mut status = 200;
                match scenario {
                    "qualified_state"
                        if !head.lines().any(|line| {
                            line.eq_ignore_ascii_case(&format!(
                                "test-qualified-exporter: {}",
                                hex::encode(exporter)
                            ))
                        }) =>
                    {
                        status = 422;
                        body = b"{}".to_vec();
                    }
                    "no_done" => body.truncate(body.len() - b"data: [DONE]\n\n".len()),
                    "error_event" => body
                        .splice(
                            0..0,
                            b"data: {\"error\":\"dummy failure\"}\n\n".iter().copied(),
                        )
                        .for_each(drop),
                    "wrong_model" => {
                        body = String::from_utf8(body)
                            .unwrap()
                            .replace("provider/model", "other/model")
                            .into_bytes()
                    }
                    "missing_usage" => {
                        body = b"data: {\"model\":\"provider/model\"}\n\ndata: [DONE]\n\n".to_vec()
                    }
                    "overflow" => {
                        body = String::from_utf8(body)
                            .unwrap()
                            .replace("\"prompt_tokens\":12", "\"prompt_tokens\":9007199254740991")
                            .into_bytes()
                    }
                    "bad_json" => body = b"data: {invalid}\n\ndata: [DONE]\n\n".to_vec(),
                    "wide_usage" => body = padded_usage_sse(20_000),
                    "large_usage" => body = padded_usage_sse(50_000),
                    "large_id" => {
                        body = String::from_utf8(body)
                            .unwrap()
                            .replace("dummy-generation", &"g".repeat(70_000))
                            .into_bytes()
                    }
                    "large_model" => {
                        body = String::from_utf8(body)
                            .unwrap()
                            .replace("provider/model", &"m".repeat(70_000))
                            .into_bytes()
                    }
                    "non200" => status = 503,
                    "decode" => body.iter_mut().for_each(|byte| *byte ^= 0x55),
                    _ => {}
                }
                (status, "text/event-stream", body)
            }
            _ => (404, "application/json", b"{}".to_vec()),
        };
        let location = if path == "/redirect" {
            "location: /infer\r\n"
        } else {
            ""
        };
        let lines = *state.head_lines.lock().unwrap();
        let head = format!("HTTP/1.1 {status} dummy\r\ncontent-type: {content_type}\r\n{location}{lines}content-length: {}\r\n\r\n",body.len());
        if stream.write_all(head.as_bytes()).await.is_err()
            || stream.write_all(&body).await.is_err()
            || stream.flush().await.is_err()
        {
            return;
        }
    }
}

/// Channel probes (technical section 10.9) are answered like any stream but kept
/// apart from the tool requests that the tests count.
fn is_probe(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body).is_ok_and(|request| {
        request["scenario"] == "probe" || crate::probe_tasks::is_task(&request["messages"])
    })
}

async fn write_chunk(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    bytes: &[u8],
) -> std::io::Result<()> {
    stream
        .write_all(format!("{:x}\r\n", bytes.len()).as_bytes())
        .await?;
    stream.write_all(bytes).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await
}
