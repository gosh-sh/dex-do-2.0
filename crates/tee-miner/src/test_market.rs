//! Explicit local binary qualification. This module never supplies TEE evidence.
mod matrix;

use crate::{Attestor, Miner, Seed};
use async_trait::async_trait;
use axum::{extract::State, http::StatusCode, routing::post, Router};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeS,
    Serializable,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::Write,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime},
};
use tee_miner_provider_api::{
    ModelEntry, OperationHandle, Origins, PluginError, Prepared, Profile, ProviderPlugin, Session,
    Spend, StreamFormat,
};
use tokio::net::{TcpListener, UnixListener};
use zeroize::Zeroizing;

/// The second real model of the live load stand; default profile only.
const SECOND_MODEL: &str = "openai/gpt-oss-120b";
/// The largest provider-request budget of a live load run, probes included.
const LIVE_LOAD_REQUESTS: usize = 16;
const PROFILE: &[u8] = include_bytes!("../../../bench/test-market-profile.json");
const DUMMY_KEY: &str = "LOCAL_TEST_GROQ_CREDENTIAL";

/// The stand's provider profile: the only profile of the profile file and its
/// first model. The default file is the Groq test profile.
struct Stand {
    document: Value,
    id: String,
    model: String,
    provider_model: String,
    /// The base URL the user's grant confirms (technical section 11.6).
    base_url: String,
}
impl Stand {
    fn new(bytes: &[u8]) -> Result<Self, String> {
        let invalid = || "invalid local profile".to_string();
        let document: Value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        let profiles = document["profiles"].as_object().ok_or_else(invalid)?;
        let (id, profile) = match profiles.iter().next() {
            Some(only) if profiles.len() == 1 => only,
            _ => return Err(invalid()),
        };
        let (model, entry) = profile["models"]
            .as_object()
            .and_then(|m| m.iter().next())
            .ok_or_else(invalid)?;
        let base_url = format!(
            "{}{}",
            profile["origins"]["api"].as_str().ok_or_else(invalid)?,
            profile["params"]["base_path"].as_str().unwrap_or("")
        );
        Ok(Self {
            id: id.clone(),
            model: model.clone(),
            provider_model: entry["provider_model"].as_str().ok_or_else(invalid)?.into(),
            base_url,
            document,
        })
    }
}

struct Options {
    directory: PathBuf,
    endpoints: Option<PathBuf>,
    provider: Option<SocketAddr>,
    ca: Option<PathBuf>,
    key: Option<PathBuf>,
    live: bool,
    /// A live run's profile file; the default profile otherwise.
    profile: Option<PathBuf>,
    /// The load stand: offline, this many models of one provider model and
    /// no request budget or log; live, the two real models and the budget
    /// `requests`.
    load: Option<usize>,
    /// The live load run's provider-request budget, probes included: its
    /// runner's cap, at most `LIVE_LOAD_REQUESTS`.
    requests: Option<usize>,
    /// The offline load stand starts its provider at the limit 1, so a
    /// probe group can raise it (technical sections 10.9 and 18.8).
    limit_one: bool,
    /// The offline load stand's requested deals of each pair in the seller
    /// config, so a probe group proposes that level (technical section 10.9).
    deals: Option<u64>,
    /// The offline load stand's provider profiles, each with its own mock at
    /// the next port after the previous one's (technical section 18.8).
    providers: usize,
}

/// The separate feature marker lets the manual runner reject release binaries
/// before it supplies even a credential path.
pub fn entry(args: impl IntoIterator<Item = String>) -> Option<Result<(), String>> {
    let args: Vec<_> = args.into_iter().collect();
    if args.first().map(String::as_str) == Some("--test-market-info") {
        if args.len() != 1 {
            return Some(Err("invalid local test arguments".into()));
        }
        println!("{{\"test_market\":true,\"local_not_tee\":true,\"role\":\"miner\"}}");
        return Some(Ok(()));
    }
    if args.first().map(String::as_str) != Some("--test-market") {
        return None;
    }
    Some(parse(&args[1..]).and_then(|options| crate::runtime::start(run(options))))
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut directory = None;
    let mut endpoints = None;
    let mut provider = None;
    let mut ca = None;
    let mut key = None;
    let mut live = false;
    let mut profile = None;
    // The load stand on a real CVM: the provider imitation runs on another host.
    let mut remote = false;
    let mut load = None;
    let mut requests = None;
    let mut limit_one = false;
    let mut deals = None;
    let mut providers = None;
    let mut arguments = args.iter();
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--live-groq" if !live => live = true,
            "--live-endpoints" if !live => live = true,
            "--endpoint-matrix" if endpoints.is_none() => {
                endpoints = Some(PathBuf::from(
                    arguments.next().ok_or("missing endpoint list")?,
                ));
            }
            "--remote-provider" if !remote => remote = true,
            "--provider-limit-one" if !limit_one => limit_one = true,
            "--requested-deals" if deals.is_none() => {
                deals = Some(
                    arguments
                        .next()
                        .and_then(|n| n.parse::<u64>().ok())
                        .filter(|n| *n >= 1)
                        .ok_or("invalid local requested deals")?,
                );
            }
            "--load-providers" if providers.is_none() => {
                providers = Some(
                    arguments
                        .next()
                        .and_then(|n| n.parse::<usize>().ok())
                        .filter(|n| (1..=8).contains(n))
                        .ok_or("invalid local provider count")?,
                );
            }
            "--state-dir" if directory.is_none() => directory = arguments.next().map(PathBuf::from),
            "--provider-address" if provider.is_none() => {
                provider = Some(
                    arguments
                        .next()
                        .ok_or("missing local address")?
                        .parse::<SocketAddr>()
                        .map_err(|_| "invalid local address")?,
                );
            }
            "--provider-ca" if ca.is_none() => ca = arguments.next().map(PathBuf::from),
            "--key-file" if key.is_none() => key = arguments.next().map(PathBuf::from),
            "--profile-file" if profile.is_none() => {
                profile = Some(PathBuf::from(
                    arguments.next().ok_or("missing local profile file")?,
                ))
            }
            "--load-models" if load.is_none() => {
                load = Some(
                    arguments
                        .next()
                        .and_then(|n| n.parse::<usize>().ok())
                        .filter(|n| (1..=8).contains(n))
                        .ok_or("invalid local model count")?,
                );
            }
            "--load-requests" if requests.is_none() => {
                requests = Some(
                    arguments
                        .next()
                        .and_then(|n| n.parse::<usize>().ok())
                        .filter(|n| (1..=LIVE_LOAD_REQUESTS).contains(n))
                        .ok_or("invalid local request budget")?,
                );
            }
            _ => return Err("invalid local test arguments".into()),
        }
    }
    // Validate all mode decisions before opening any file, especially a key.
    if endpoints.is_some() {
        if args.iter().any(|arg| arg == "--live-groq")
            || provider.is_some()
            || ca.is_some()
            || key.is_some()
            || profile.is_some()
            || load.is_some()
            || requests.is_some()
            || remote
            || limit_one
            || deals.is_some()
            || providers.is_some()
        {
            return Err("the endpoint matrix selects its own providers and budget".into());
        }
    } else {
        if args.iter().any(|arg| arg == "--live-endpoints") {
            return Err("live endpoints require an endpoint matrix".into());
        }
        if requests.is_some() != (live && load.is_some()) {
            return Err("the live load stand needs a request budget, and only it takes one".into());
        }
        if (limit_one || deals.is_some() || providers.is_some()) && (live || load.is_none()) {
            return Err(
            "only the offline load stand takes the provider limit 1, requested deals or providers"
                .into(),
        );
        }
        if profile.is_some() && (!live || load.is_some()) {
            return Err("only a single live run takes a profile file".into());
        }
        if live {
            if load.is_some_and(|count| count != 2) {
                return Err("the live load stand has two models".into());
            }
            if key.is_none() || provider.is_some() || ca.is_some() || remote {
                return Err("live mode requires only the approved key path".into());
            }
            // The approved key file is named after the profile's id.
            let id = match &profile {
                Some(path) => {
                    Stand::new(&std::fs::read(path).map_err(|_| "cannot read local profile file")?)?
                        .id
                }
                None => Stand::new(PROFILE)?.id,
            };
            let home = std::env::var_os("HOME").ok_or("missing local home")?;
            let approved = PathBuf::from(home).join(format!(".config/teeminer/{id}-api-key"));
            if key.as_ref() != Some(&approved) {
                return Err("unapproved local key path".into());
            }
        } else if key.is_some()
            || ca.is_none()
            || provider.is_none_or(|a| !remote && !a.ip().is_loopback())
        {
            return Err("offline mode requires a loopback provider and test CA".into());
        }
    }
    Ok(Options {
        directory: directory.ok_or("missing local state directory")?,
        endpoints,
        provider,
        ca,
        key,
        live,
        profile,
        load,
        requests,
        limit_one,
        deals,
        providers: providers.unwrap_or(1),
    })
}

/// Provider profile `k` of the offline load stand, from 1: the stand's own
/// profile, or a copy at the host `p<k>.<host>` with its own mock.
fn provider_host(host: &str, k: usize) -> String {
    match k {
        1 => host.into(),
        _ => format!("p{k}.{host}"),
    }
}

/// The load stand's provider limit: C_local without `max_concurrent`, or the
/// limit 1 that a probe group raises (technical section 10.9).
fn load_limit(profile: &mut Value, limit_one: bool) -> Result<(), String> {
    let profile = profile.as_object_mut().ok_or("invalid local profile")?;
    match limit_one {
        true => profile.insert("max_concurrent".into(), json!(1)),
        false => profile.remove("max_concurrent"),
    };
    Ok(())
}

struct LocalAttestor;
#[async_trait]
impl Attestor for LocalAttestor {
    async fn attest(&self, report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        let mut bytes = b"LOCAL TEST ONLY - NOT TEE EVIDENCE\0".to_vec();
        bytes.extend_from_slice(&report_data);
        Ok(bytes)
    }
}

struct Budget {
    limit: usize,
    used: AtomicUsize,
    log: Mutex<std::fs::File>,
}
struct BoundedAdapter {
    /// `None` only on the offline load stand.
    budget: Option<Arc<Budget>>,
    max_tokens: u32,
    provider_model: String,
    matrix_models: Option<std::collections::BTreeMap<String, String>>,
}
#[async_trait]
impl ProviderPlugin for BoundedAdapter {
    fn name(&self) -> &'static str {
        tee_miner_provider_openai::ADAPTER
    }
    fn stream_format(&self) -> StreamFormat {
        StreamFormat::OpenAiChatCompletions
    }
    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        tee_miner_provider_openai::OpenAiCompatible.check_profile(profile)
    }
    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError> {
        tee_miner_provider_openai::OpenAiCompatible
            .activate(net, profile, credential)
            .await
    }
    async fn prepare(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        mut body: Value,
        stream: bool,
        operation: OperationHandle,
    ) -> Result<Prepared, PluginError> {
        let reject = || PluginError::BadRequest("local request guard".into());
        let selected = match &self.matrix_models {
            Some(pairs) => pairs.get(&profile.id) == Some(&model.provider_model),
            None => {
                model.provider_model == self.provider_model || model.provider_model == SECOND_MODEL
            }
        };
        if !selected {
            return Err(reject());
        }
        let object = body.as_object_mut().ok_or_else(reject)?;
        let messages = object
            .get("messages")
            .and_then(Value::as_array)
            .ok_or_else(reject)?;
        let mut words = 0usize;
        for message in messages {
            let content = message
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(reject)?;
            words = words.saturating_add(content.split_whitespace().count());
            // Other prompt-bearing fields and multimodal content are not part
            // of this deliberately small manual request format.
            if message
                .as_object()
                .is_none_or(|m| m.keys().any(|k| k != "role" && k != "content"))
            {
                return Err(reject());
            }
        }
        if words >= 20
            || words == 0
            || object.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "messages"
                        | "model"
                        | "stream"
                        | "max_tokens"
                        | "max_completion_tokens"
                        | "reasoning_effort"
                        | "temperature"
                        | "n"
                )
            })
        {
            return Err(reject());
        }
        object.remove("max_completion_tokens");
        object.insert("max_tokens".into(), json!(self.max_tokens));
        if self.matrix_models.is_none() {
            object.insert("reasoning_effort".into(), json!("low"));
            object.insert("temperature".into(), json!(0));
            object.insert("n".into(), json!(1));
        }
        let prepared = tee_miner_provider_openai::OpenAiCompatible
            .prepare(net, profile, session, model, body, stream, operation)
            .await?;
        let Some(budget) = &self.budget else {
            return Ok(prepared);
        };
        let count = budget
            .used
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                (used < budget.limit).then_some(used + 1)
            })
            .map_err(|_| reject())?
            + 1;
        let mut entry = json!({"request":count,"profile":profile.id,"model":model.provider_model,
            "max_tokens":self.max_tokens,"prompt_words":words});
        if self.matrix_models.is_none() {
            entry["reasoning_effort"] = json!("low");
            entry["temperature"] = json!(0);
        }
        let mut log = budget.log.lock().map_err(|_| reject())?;
        writeln!(log, "{entry}")
            .and_then(|_| log.flush())
            .map_err(|_| reject())?;
        Ok(prepared)
    }
    async fn spend(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        tee_miner_provider_openai::OpenAiCompatible
            .spend(net, profile, session)
            .await
    }
    fn probe_body(&self) -> Value {
        let mut body =
            json!({"messages":[{"role":"user","content":"Say hi."}],"max_tokens":self.max_tokens});
        if self.matrix_models.is_none() {
            body["reasoning_effort"] = json!("low");
            body["temperature"] = json!(0);
        }
        body
    }
}

struct Controller {
    client: reqwest::Client,
    url: String,
    owner: SigningKey,
    sign: [u8; 32],
    kem: [u8; 32],
    sequence: tokio::sync::Mutex<u64>,
    profile: String,
    model: String,
    base_url: String,
}
impl Controller {
    async fn secret(&self, kind: &str, target: &str, plaintext: &[u8]) -> Result<(), String> {
        let mut sequence = self.sequence.lock().await;
        *sequence += 1;
        let secret = encrypted_secret(
            &self.owner,
            self.sign,
            self.kem,
            kind,
            target,
            *sequence,
            plaintext,
        )?;
        self.client
            .post(format!("{}/v1/secrets", self.url))
            .json(&secret)
            .send()
            .await
            .map_err(|_| "local secret transport failed")?
            .error_for_status()
            .map_err(|_| "local secret rejected")?;
        Ok(())
    }
    async fn status(&self) -> Result<Value, String> {
        self.client
            .get(format!("{}/v1/status", self.url))
            .send()
            .await
            .map_err(|_| "local status unavailable")?
            .json()
            .await
            .map_err(|_| "invalid local status".into())
    }

    async fn ready(
        &self,
        profile: &str,
        model: &str,
        previous: Option<&str>,
    ) -> Result<(), String> {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let status = self.status().await?;
                let probe = &status["profiles"][profile]["probe"][model];
                if probe["ok"] == true && probe["request_id"].as_str() != previous {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| "local probe did not pass")?
    }
}

async fn rotate(State(controller): State<Arc<Controller>>) -> StatusCode {
    let Ok(response) = controller
        .client
        .get(format!("{}/v1/status", controller.url))
        .send()
        .await
    else {
        return StatusCode::INTERNAL_SERVER_ERROR;
    };
    let Ok(status) = response.json::<Value>().await else {
        return StatusCode::INTERNAL_SERVER_ERROR;
    };
    let previous = status["profiles"][&controller.profile]["probe"][&controller.model]
        ["request_id"]
        .as_str()
        .map(str::to_owned);
    let credential = Zeroizing::new(
        format!(
            "{{\"base_url\":\"{}\",\"api_key\":\"{DUMMY_KEY}_ROTATED\"}}",
            controller.base_url
        )
        .into_bytes(),
    );
    if controller
        .secret("provider_credential", &controller.profile, &credential)
        .await
        .is_err()
        || controller
            .ready(&controller.profile, &controller.model, previous.as_deref())
            .await
            .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR;
    }
    StatusCode::OK
}

fn encrypted_secret(
    owner: &SigningKey,
    sign: [u8; 32],
    kem: [u8; 32],
    kind: &str,
    target: &str,
    sequence: u64,
    plaintext: &[u8],
) -> Result<Value, String> {
    type K = X25519HkdfSha256;
    let recipient = <K as Kem>::PublicKey::from_bytes(&kem).map_err(|_| "invalid local KEM key")?;
    let (enc, mut sender) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, K, _>(
        &OpModeS::Base,
        &recipient,
        b"tee-miner/v1/secret",
        &mut rand_core::OsRng,
    )
    .map_err(|_| "local HPKE setup failed")?;
    let ciphertext = sender
        .seal(plaintext, b"")
        .map_err(|_| "local HPKE failed")?;
    let enc = enc.to_bytes();
    let mut bytes = b"tee-miner/v1/secret\0".to_vec();
    bytes.extend_from_slice(&sign);
    bytes.push(kind.len() as u8);
    bytes.extend_from_slice(kind.as_bytes());
    bytes.push(target.len() as u8);
    bytes.extend_from_slice(target.as_bytes());
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(&enc);
    bytes.extend_from_slice(&ciphertext);
    Ok(
        json!({"kind":kind,"target":target,"seq":sequence,"enc":hex::encode(enc),
        "ct":STANDARD.encode(ciphertext),"sig":hex::encode(owner.sign(&Sha256::digest(bytes)).to_bytes())}),
    )
}

async fn run(options: Options) -> Result<(), String> {
    let matrix = options
        .endpoints
        .as_ref()
        .map(|path| matrix::Matrix::read(path, options.live))
        .transpose()?
        .map(Arc::new);
    std::fs::create_dir_all(&options.directory).map_err(|_| "cannot create local state")?;
    let ready_path = options.directory.join("miner-ready.json");
    let _ = std::fs::remove_file(&ready_path);
    let log = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(options.directory.join("provider-requests.jsonl"))
        .map_err(|_| "cannot create local counters")?;
    let limit = matrix
        .as_ref()
        .map_or_else(|| options.requests.unwrap_or(5), |m| m.budget());
    let budget = (matrix.is_some() || options.live || options.load.is_none()).then(|| {
        Arc::new(Budget {
            limit,
            used: AtomicUsize::new(0),
            log: Mutex::new(log),
        })
    });
    let mut client = reqwest::Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .tls_info(true);
    if let (Some(address), Some(ca)) = (options.provider, &options.ca) {
        let certificate = std::fs::read(ca).map_err(|_| "cannot read local provider CA")?;
        client = client.tls_built_in_root_certs(false).add_root_certificate(
            reqwest::Certificate::from_pem(&certificate).map_err(|_| "invalid local CA")?,
        );
        for k in 1..=options.providers {
            let port = u16::try_from(usize::from(address.port()) + k - 1)
                .map_err(|_| "invalid local provider port")?;
            client = client.resolve(
                &provider_host("api.groq.com", k),
                SocketAddr::new(address.ip(), port),
            );
        }
    }
    if let Some(matrix) = &matrix {
        client = matrix.with_mocks(client)?;
    }
    let provider = client
        .build()
        .map_err(|_| "cannot construct local provider client")?;
    let max_tokens = if options.live { 64 } else { 16 };
    let stand = match &options.profile {
        Some(path) => {
            Stand::new(&std::fs::read(path).map_err(|_| "cannot read local profile file")?)?
        }
        None => Stand::new(PROFILE)?,
    };
    let (id, model) = (stand.id.as_str(), stand.model.as_str());
    let mut document = stand.document.clone();
    if options.live {
        // Keep the runtime's advertised overrides and seller admission aligned
        // with the live guard; the shared offline profile remains unchanged.
        document["profiles"][id]["request_overrides"]["max_tokens"] = json!(max_tokens);
    }
    // The load stand: `count` models of the one provider model, each its own
    // book, with the miner's global request limit.
    let mut models: Vec<String> = (1..=options.load.unwrap_or(1))
        .map(|j| match j {
            1 => model.into(),
            _ if options.live => SECOND_MODEL.into(),
            _ => format!("{model}-{j}"),
        })
        .collect();
    if options.load.is_some() {
        let entry = document["profiles"][id]["models"][model].clone();
        let second = json!({"provider_model":SECOND_MODEL,"reported":[SECOND_MODEL]});
        document["profiles"][id]["models"] = Value::Object(
            models
                .iter()
                .map(|m| {
                    (
                        m.clone(),
                        if m == SECOND_MODEL {
                            second.clone()
                        } else {
                            entry.clone()
                        },
                    )
                })
                .collect(),
        );
        load_limit(&mut document["profiles"][id], options.limit_one)?;
    }
    // T section 18.8: further provider profiles of the same models, each at
    // its own host and mock.
    let mut ids = vec![id.to_owned()];
    let mut base_urls = vec![stand.base_url.clone()];
    for k in 2..=options.providers {
        let mut copy = document["profiles"][id].clone();
        let origin = copy["origins"]["api"]
            .as_str()
            .ok_or("invalid local profile")?
            .to_owned();
        let host = origin
            .strip_prefix("https://")
            .ok_or("invalid local profile")?;
        let other = format!("https://{}", provider_host(host, k));
        let other_id = id.replacen(&origin, &other, 1);
        if other_id == id {
            return Err("invalid local profile".into());
        }
        base_urls.push(stand.base_url.replacen(&origin, &other, 1));
        copy["origins"]["api"] = json!(other);
        document["profiles"][&other_id] = copy;
        ids.push(other_id);
    }
    let profile = if let Some(matrix) = &matrix {
        // The same dynamic grants as the measured miner. The document below is only a
        // description for the seller double, never a compiled provider inventory.
        (document, models, ids) = matrix.description();
        br#"{"v":1,"profiles":{}}"#.to_vec()
    } else {
        serde_json::to_vec(&document).map_err(|_| "invalid local profile")?
    };
    let (id, model) = (ids[0].as_str(), models[0].as_str());
    let measured_origins = matrix.is_some() && options.live;
    let miner = Miner::build(
        &profile,
        vec!["seller".into()],
        vec![Box::new(BoundedAdapter {
            budget,
            max_tokens,
            provider_model: stand.provider_model.clone(),
            matrix_models: matrix.as_ref().map(|matrix| matrix.models()),
        })],
        Arc::new(LocalAttestor),
        move |profile, sign| {
            if measured_origins {
                Origins::new(profile, sign)
            } else {
                Origins::with_client(profile, sign, provider.clone())
            }
        },
        Seed::default(),
    )?;
    let operator = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| "cannot bind local operator")?;
    let url = format!(
        "https://{}",
        operator.local_addr().map_err(|_| "invalid local address")?
    );
    let identity = miner.tls_identity();
    let certificates = Arc::new(crate::tls::CertificateState::new(identity.clone()));
    let ip = "127.0.0.1".parse().map_err(|_| "invalid local IP")?;
    certificates.install(crate::test_ca::issue(&identity, ip, SystemTime::now())?, ip)?;
    let (_stop_sender, stop) = tokio::sync::watch::channel(false);
    tokio::spawn(crate::tls::serve(
        operator,
        miner.clone().operator_router(),
        certificates,
        stop,
    ));
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(
            reqwest::Certificate::from_der(crate::test_ca::CERTIFICATE)
                .map_err(|_| "invalid local miner CA")?,
        )
        .build()
        .map_err(|_| "cannot construct local operator client")?;
    let status: Value = client
        .get(format!("{url}/v1/status"))
        .send()
        .await
        .map_err(|_| "cannot read local identity")?
        .json()
        .await
        .map_err(|_| "invalid local identity")?;
    let sign = crate::crypto::decode_hex(
        status["key_manifest"]["sign"]
            .as_str()
            .ok_or("missing local signer")?,
    )
    .map_err(|_| "invalid local signer")?;
    let kem = crate::crypto::decode_hex(
        status["key_manifest"]["kem"]
            .as_str()
            .ok_or("missing local KEM")?,
    )
    .map_err(|_| "invalid local KEM")?;
    let owner = SigningKey::from_bytes(&[0x69; 32]);
    let mut binding = json!({"v":1,"network":hex::encode([0x41;32]),
        "owner_contract":{"dapp_id":hex::encode([0x25;32]),"account_id":hex::encode([0x25;32])},
        "owner_pubkey":hex::encode(owner.verifying_key().to_bytes()),"miner_pubkey":hex::encode(sign),
        "nonce":status["bootstrap_nonce"]});
    let mut preimage = b"tee-miner/v1/owner-binding\0".to_vec();
    preimage.push(1);
    for item in [
        &binding["network"],
        &binding["owner_contract"]["dapp_id"],
        &binding["owner_contract"]["account_id"],
        &binding["owner_pubkey"],
        &binding["miner_pubkey"],
        &binding["nonce"],
    ] {
        preimage.extend_from_slice(
            &hex::decode(item.as_str().ok_or("invalid local binding")?)
                .map_err(|_| "invalid local binding")?,
        );
    }
    binding["owner_sig"] = json!(hex::encode(
        owner.sign(&Sha256::digest(preimage)).to_bytes()
    ));
    client
        .put(format!("{url}/v1/operator"))
        .json(&binding)
        .send()
        .await
        .map_err(|_| "local binding transport failed")?
        .error_for_status()
        .map_err(|_| "local binding rejected")?;
    let controller = Arc::new(Controller {
        client,
        url: url.clone(),
        owner,
        sign,
        kem,
        sequence: tokio::sync::Mutex::new(0),
        profile: id.into(),
        model: model.into(),
        base_url: stand.base_url.clone(),
    });
    if matrix.is_none() {
        let credential = if let Some(key) = &options.key {
            let mut key = Zeroizing::new(
                std::fs::read(key).map_err(|_| "cannot read approved credential file")?,
            );
            while matches!(key.last(), Some(b'\n' | b'\r')) {
                key.pop();
            }
            let key = std::str::from_utf8(&key).map_err(|_| "invalid credential file")?;
            // The temporary JSON value is avoided: its string would not zeroize.
            let mut credential = Zeroizing::new(Vec::new());
            credential.extend_from_slice(b"{\"base_url\":\"");
            credential.extend_from_slice(stand.base_url.as_bytes());
            credential.extend_from_slice(b"\",\"api_key\":");
            serde_json::to_writer(&mut *credential, key).map_err(|_| "invalid credential file")?;
            credential.push(b'}');
            credential
        } else {
            Zeroizing::new(
                format!(
                    "{{\"base_url\":\"{}\",\"api_key\":\"{DUMMY_KEY}\"}}",
                    stand.base_url
                )
                .into_bytes(),
            )
        };
        controller
            .secret("provider_credential", id, &credential)
            .await?;
        for (other, base_url) in ids.iter().zip(&base_urls).skip(1) {
            let credential = format!("{{\"base_url\":\"{base_url}\",\"api_key\":\"{DUMMY_KEY}\"}}");
            controller
                .secret("provider_credential", other, credential.as_bytes())
                .await?;
        }
    }
    controller
        .secret(
            "tool_data",
            "seller/wallet",
            b"LOCAL TEST-ONLY WALLET FORMAT",
        )
        .await?;
    // T section 10.9: outside the load stand the requested deals stay within
    // the profile's provider limit, so no probe group proposes a higher level
    // to the local provider.
    let deals = options.deals.unwrap_or_else(|| match options.load {
        Some(_) => 10_000,
        None => document["profiles"][id]["max_concurrent"]
            .as_u64()
            .unwrap_or(10_000),
    });
    // M P2: the mock lists no context metadata, so the pair supplies the
    // offered bound of the local test deals (4,096 tokens).
    let pair = json!({"prices":[1_000_000,250_000,2_000_000],"deals":deals,
        "context_length":4096});
    let prices: serde_json::Map<_, _> = ids.iter().map(|id| (id.clone(), pair.clone())).collect();
    let selected = match &matrix {
        Some(matrix) => matrix.seller_pairs(),
        None => models
            .iter()
            .map(|m| (m.clone(), Value::Object(prices.clone())))
            .collect::<serde_json::Map<_, _>>(),
    };
    let config = json!({"address":"127.0.0.1:8701","cache_key":hex::encode([0x41;32]),
        "models":selected});
    controller
        .secret(
            "tool_data",
            "seller/config",
            &serde_json::to_vec(&config).map_err(|_| "invalid local config")?,
        )
        .await?;
    if let Some(matrix) = &matrix {
        matrix.grant_all(&controller).await?;
    } else {
        controller.ready(id, model, None).await?;
    }
    let socket = options.directory.join("miner.sock");
    let _ = std::fs::remove_file(&socket);
    let unix = UnixListener::bind(&socket).map_err(|_| "cannot bind local miner socket")?;
    let mut router = miner.clone().tool_router("seller");
    if let Some(matrix) = &matrix {
        router = router.merge(matrix.router(controller.clone()));
    } else if !options.live {
        router = router.merge(
            Router::new()
                .route("/v1/test-market/rotate-credential", post(rotate))
                .with_state(controller),
        );
    }
    let mut ready = json!({"miner_socket":socket,"miner_pubkey":hex::encode(sign),
        "profile":id,"model":model,"operator_url":url,"local_not_tee":true,"budget_limit":5,
        "max_tokens":max_tokens,"profile_document":document});
    if let Some(matrix) = &matrix {
        ready["budget_limit"] = json!(limit);
        ready["models"] = json!(models);
        ready["providers"] = json!(ids);
        ready["endpoint_pairs"] = matrix.pairs();
    } else if options.load.is_some() {
        ready["budget_limit"] = json!(options.live.then_some(limit));
        ready["models"] = json!(models);
        ready["providers"] = json!(ids);
    }
    std::fs::write(
        &ready_path,
        serde_json::to_vec(&ready).map_err(|_| "invalid local ready state")?,
    )
    .map_err(|_| "cannot publish local ready state")?;
    axum::serve(unix, router)
        .await
        .map_err(|_| "local miner server stopped".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| (*a).to_owned()).collect()
    }
    const OFFLINE: &[&str] = &[
        "--state-dir",
        "state",
        "--provider-address",
        "127.0.0.1:1",
        "--provider-ca",
        "ca.pem",
    ];

    /// Technical sections 10.9 and 18.8: the offline load stand can start its
    /// provider at the limit 1, so the 1 -> 2 probe group runs; without the
    /// switch the limit is C_local, and nothing else takes the switch.
    #[test]
    fn the_load_stand_starts_its_provider_at_limit_one_only_on_request() {
        let load = [OFFLINE, &["--load-models", "2"]].concat();
        let one = [&load[..], &["--provider-limit-one"]].concat();
        assert!(!parse(&args(&load)).unwrap().limit_one);
        assert!(parse(&args(&one)).unwrap().limit_one);
        let single = [OFFLINE, &["--provider-limit-one"]].concat();
        assert!(parse(&args(&single)).is_err());

        let mut profile = json!({"plugin":"bench","max_concurrent":4});
        load_limit(&mut profile, false).unwrap();
        assert!(profile.get("max_concurrent").is_none());
        let mut profile = json!({"plugin":"bench"});
        load_limit(&mut profile, true).unwrap();
        assert_eq!(profile["max_concurrent"], 1);
        assert_eq!(crate::provider_limit(Some(1), 223), 1);
    }

    /// Technical sections 10.9 and 18.8: the offline load stand can request
    /// two deals per pair, so the probe group proposes 1 -> 2; only the load
    /// stand takes it, and the default stays 10,000.
    #[test]
    fn the_load_stand_requests_the_given_deals_only_on_request() {
        let load = [OFFLINE, &["--load-models", "1"]].concat();
        assert_eq!(parse(&args(&load)).unwrap().deals, None);
        let two = [&load[..], &["--requested-deals", "2"]].concat();
        assert_eq!(parse(&args(&two)).unwrap().deals, Some(2));
        let zero = [&load[..], &["--requested-deals", "0"]].concat();
        assert!(parse(&args(&zero)).is_err());
        let single = [OFFLINE, &["--requested-deals", "2"]].concat();
        assert!(parse(&args(&single)).is_err());
    }

    /// Technical section 18.8: the offline load stand can serve several
    /// provider profiles, each at its own host and mock; only it takes them.
    #[test]
    fn the_load_stand_takes_several_providers_only_on_request() {
        let load = [OFFLINE, &["--load-models", "1"]].concat();
        assert_eq!(parse(&args(&load)).unwrap().providers, 1);
        let three = [&load[..], &["--load-providers", "3"]].concat();
        assert_eq!(parse(&args(&three)).unwrap().providers, 3);
        let zero = [&load[..], &["--load-providers", "0"]].concat();
        assert!(parse(&args(&zero)).is_err());
        let single = [OFFLINE, &["--load-providers", "2"]].concat();
        assert!(parse(&args(&single)).is_err());
        assert_eq!(provider_host("api.groq.com", 1), "api.groq.com");
        assert_eq!(provider_host("api.groq.com", 2), "p2.api.groq.com");
    }
}
