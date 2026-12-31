//! Deployment orchestration over a fixed console and release catalog.

pub mod answer;
pub mod certificate;
pub mod client;
pub mod daughter;
pub mod daughter_chain;
#[cfg(any(test, feature = "test-certificates"))]
mod diagnostics;
mod events;
#[cfg(any(test, feature = "test-stand"))]
pub mod local_stand;
#[cfg(test)]
#[allow(dead_code, clippy::all)]
#[rustfmt::skip]
mod event_log_capnp;
pub mod network;
pub mod nitro;
pub mod orders;
/// K4: the one shared parser of the seller program.
#[path = "../../tee-seller/src/policy_opening.rs"]
pub mod policy_opening;
pub mod registration;
pub mod runtime;
mod snp_vcek;

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{header, HeaderMap, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use ed25519_dalek::SigningKey;
use futures_util::StreamExt;
use rand_core::{OsRng, RngCore};
use sandbox_records::Record;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tee_miner::{
    core::{Core, CredentialTarget, OwnerBindingRequest, SecretInput},
    Attestor,
};
use tee_miner_provider_api::attested_tls::{self, spki_sha256};
use tee_miner_provider_api::{
    daughter_locator, ConsolePlugin, Machine, Origins, PluginError, Profile, Session,
};
use tee_miner_provider_api::{DeployFailure, DeployStep};
use tee_miner_verifier::{
    verify_attestation, Collateral, EvidenceEnvelope, HardwareIdentity, VerificationContext,
    VerificationPolicy, VerifyError,
};
use tower_http::catch_panic::CatchPanicLayer;

#[cfg(test)]
mod tests;

pub struct Release {
    pub release_id: [u8; 32],
    pub image: Vec<u8>,
}

/// A deployable daughter release in the module image (technical section 22, "Deployment
/// order"): its packaged artifact and the separate daughter entry it is checked against.
pub struct DaughterRelease {
    pub release_id: [u8; 32],
    pub platform: tee_miner_verifier::Platform,
    /// The release's launch measurement object (GOSH Sandbox Interfaces §3).
    pub measurements: Vec<u8>,
    pub image: Vec<u8>,
    /// The manifest's admitted hosting profiles (GOSH Sandbox Extensions X3).
    pub hosting_profiles: Vec<sandbox_records::HostingProfile>,
}

/// A packaged daughter release of the measured bundle (GOSH Sandbox Extensions X14): its exact
/// canonical DaughterManifest opening, that opening's SHA-256 and the launch artifact.
pub struct PackagedManifest {
    pub manifest: sandbox_records::DaughterManifest,
    pub manifest_sha256: [u8; 32],
    pub artifact: Vec<u8>,
}

impl PackagedManifest {
    /// The deployable release the manifest's launch measurements describe.
    pub fn release(self) -> DaughterRelease {
        let (platform, measurements) = match self.manifest.launch {
            sandbox_records::Launch::Uki { measurements, .. } => {
                (tee_miner_verifier::Platform::Snp, measurements)
            }
            sandbox_records::Launch::Dstack { measurements, .. } => {
                (tee_miner_verifier::Platform::Tdx, measurements)
            }
        };
        DaughterRelease {
            release_id: self.manifest.release_id,
            platform,
            measurements,
            image: self.artifact,
            hosting_profiles: self.manifest.hosting_profiles,
        }
    }
}

/// Trusted image-owned inputs, never supplied by an HTTP request.
pub struct DeploymentInputs {
    pub profiles_json: Vec<u8>,
    /// The miner releases of the image; the last one is the current one.
    pub releases: Vec<Release>,
    pub daughters: Vec<DaughterRelease>,
    pub policy: VerificationPolicy,
    /// The packaged collateral (technical section 22.4): the ARK, ASK,
    /// CRL and one VCEK of every product with a VCEK row in `policy`. The first
    /// entry verifies the evidence other than a UKI SNP report of version 3 or
    /// later, and a report of version 2 only when it is the only entry.
    pub collateral: Vec<Collateral>,
    pub module_release_id: [u8; 32],
    /// K4, T §15: the exact public verifier executables of the approved
    /// release, current and required previous, available before owner
    /// binding; each must hold its one `tee.policy.v1` opening.
    pub verifier_executables: Vec<Vec<u8>>,
}

/// A future transport supplies its Origins construction at this trusted seam.
pub type OriginsFactory = fn(&Profile, [u8; 32]) -> Result<Origins, String>;

pub struct MinerAttestation {
    pub evidence: EvidenceEnvelope,
    /// The validated response connection's leaf DER, never an HTTP body field.
    pub peer_certificate: Vec<u8>,
}

/// Trusted construction-time capability. Implementations use HTTPS to the
/// exact supplied address and return that response connection's certificate.
/// Runtime requests cannot install an implementation or its trust policy.
#[async_trait]
pub trait MinerTransport: Send + Sync {
    async fn attest(
        &self,
        address: SocketAddr,
        nonce: [u8; 32],
    ) -> Result<MinerAttestation, String>;

    /// `POST /v1/sandbox/attest` `{stage:"boot",challenge}` at the daughter's address
    /// (GOSH Sandbox Interfaces §§2, 4.2): the response body and that response connection's
    /// leaf DER. The daughter gives a connection only to a known client (§4): `key` is the
    /// module's `sign` key.
    async fn daughter_boot(
        &self,
        address: SocketAddr,
        challenge: [u8; 32],
        key: &SigningKey,
    ) -> Result<(Vec<u8>, Vec<u8>), String>;
}

const INVALID_CONNECTED_RESPONSE: &str = "invalid connected miner response";
/// The largest `/v1/attest` body and the largest miner leaf certificate the
/// module accepts (technical section 22.1); it reads no more of a larger one.
const MAX_CONNECTED_RESPONSE_BYTES: usize = 64 * 1024;

type ClientTls = rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>;

pub struct HttpsMinerTransport {
    tls: ClientTls,
    socket: Option<PathBuf>,
    #[cfg(any(test, feature = "test-certificates"))]
    diagnostics: Option<diagnostics::Diagnostics>,
}

impl HttpsMinerTransport {
    #[cfg(any(test, feature = "test-certificates"))]
    fn transport_diagnostic(
        &self,
        stage: &'static str,
        nonce: [u8; 32],
        value: impl FnOnce() -> Value,
    ) {
        if let Some(sink) = &self.diagnostics {
            sink.record(stage, nonce, value);
        }
    }
    /// HTTPS to the server with the attested TLS key `pin`, or to any one, whose certificate the
    /// caller compares with the attested key (technical section 8.1). With `socket` every
    /// connection goes to the byte relay there, which carries it on (technical section 22).
    pub fn new(pin: Option<[u8; 32]>, socket: Option<&Path>) -> Result<Self, String> {
        Ok(Self {
            tls: attested_tls::client(pin)?,
            socket: socket.map(Path::to_owned),
            #[cfg(any(test, feature = "test-certificates"))]
            diagnostics: None,
        })
    }

    /// The client of one request, with this transport's fixed TLS and HTTP restrictions; it proves
    /// `key` if there is one.
    fn client(&self, key: Option<&SigningKey>) -> Result<reqwest::Client, String> {
        let tls = self.tls.clone();
        let mut tls = match key {
            Some(key) => tee_seller::client_key::proving(tls, key),
            None => tls.with_no_client_auth(),
        };
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        tls.resumption = rustls::client::Resumption::disabled();
        tls.enable_early_data = false;
        let mut builder = tee_miner_provider_api::watched_client()
            .use_preconfigured_tls(tls)
            .tls_info(true)
            .https_only(true)
            .http1_only()
            .pool_max_idle_per_host(0)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd();
        if let Some(socket) = &self.socket {
            builder = builder.unix_socket(socket.as_path());
        }
        builder
            .build()
            .map_err(|_| "cannot initialize miner HTTPS transport".to_owned())
    }
}

#[async_trait]
impl MinerTransport for HttpsMinerTransport {
    async fn attest(
        &self,
        address: SocketAddr,
        nonce: [u8; 32],
    ) -> Result<MinerAttestation, String> {
        let response = self
            .client(None)?
            .post(format!("https://{address}/v1/attest"))
            .json(&json!({"nonce":hex::encode(nonce)}))
            .header(header::CONNECTION, "close")
            .send()
            .await
            .map_err(|_| {
                #[cfg(any(test, feature = "test-certificates"))]
                self.transport_diagnostic("transport_unavailable", nonce, || json!({}));
                "miner HTTPS unavailable".to_owned()
            })?;
        if response.status() != StatusCode::OK {
            #[cfg(any(test, feature = "test-certificates"))]
            self.transport_diagnostic(
                "transport_status",
                nonce,
                || json!({"status":response.status().as_u16()}),
            );
            return Err("miner unavailable".to_owned());
        }
        let peer_certificate = response
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(reqwest::tls::TlsInfo::peer_certificate)
            .filter(|der| !der.is_empty())
            .ok_or_else(|| {
                #[cfg(any(test, feature = "test-certificates"))]
                self.transport_diagnostic(
                    "transport_missing_leaf",
                    nonce,
                    || json!({"status":200}),
                );
                INVALID_CONNECTED_RESPONSE.to_owned()
            })?
            .to_vec();
        let mut stream = response.bytes_stream();
        let mut body = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| {
                #[cfg(any(test, feature = "test-certificates"))]
                self.transport_diagnostic(
                    "transport_body_read",
                    nonce,
                    || json!({"status":200,"body_length":body.len()}),
                );
                // A cut answer is a transport failure, not an invalid one (section 22.1).
                "miner HTTPS broke off".to_owned()
            })?;
            if chunk.len() > MAX_CONNECTED_RESPONSE_BYTES - body.len() {
                #[cfg(any(test, feature = "test-certificates"))]
                self.transport_diagnostic(
                    "transport_body_limit",
                    nonce,
                    || json!({"status":200,"body_length":body.len()}),
                );
                return Err(INVALID_CONNECTED_RESPONSE.to_owned());
            }
            body.extend_from_slice(&chunk);
        }
        let evidence = serde_json::from_slice(&body).map_err(|_| {
            #[cfg(any(test, feature = "test-certificates"))]
            self.transport_diagnostic("transport_json", nonce, || {
                json!({"status":200,
                "body_length":body.len(),"body_sha256":hex::encode(Sha256::digest(&body))})
            });
            INVALID_CONNECTED_RESPONSE.to_owned()
        })?;
        Ok(MinerAttestation {
            evidence,
            peer_certificate,
        })
    }

    async fn daughter_boot(
        &self,
        address: SocketAddr,
        challenge: [u8; 32],
        key: &SigningKey,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        let response = self
            .client(Some(key))?
            .post(format!("https://{address}/v1/sandbox/attest"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONNECTION, "close")
            .body(format!(
                r#"{{"challenge":"{}","stage":"boot"}}"#,
                hex::encode(challenge)
            ))
            .send()
            .await
            .map_err(|_| "daughter HTTPS unavailable".to_owned())?;
        if response.status() != StatusCode::OK {
            return Err("daughter unavailable".to_owned());
        }
        let peer_certificate = response
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(reqwest::tls::TlsInfo::peer_certificate)
            .filter(|der| !der.is_empty())
            .ok_or_else(|| INVALID_CONNECTED_RESPONSE.to_owned())?
            .to_vec();
        let mut stream = response.bytes_stream();
        let mut body = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| "daughter HTTPS broke off".to_owned())?;
            if chunk.len() > MAX_CONNECTED_RESPONSE_BYTES - body.len() {
                return Err(INVALID_CONNECTED_RESPONSE.to_owned());
            }
            body.extend_from_slice(&chunk);
        }
        Ok((body, peer_certificate))
    }
}

/// The port of a machine without launch data (technical section 3.4).
const DEFAULT_PORT: u16 = 8700;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileDocument {
    v: u8,
    profiles: BTreeMap<String, ConsoleProfile>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsoleProfile {
    plugin: String,
    origins: BTreeMap<String, String>,
    params: Value,
}

struct Provider {
    profile: Profile,
    plugin: Arc<dyn ConsolePlugin>,
    net: Origins,
    session: RwLock<Option<Arc<Session>>>,
    /// The daughter tenant commitment with the exact session that returned it (canon
    /// change C5.3: "the digest stored with the active session").
    tenant: RwLock<Option<(Arc<Session>, [u8; 32])>>,
    /// Test builds: when the last attempt that `orders::MACHINE_INTERVAL` bounds began, or when it
    /// delivered a miner.
    #[cfg(feature = "test-certificates")]
    last_machine: std::sync::Mutex<Option<tokio::time::Instant>>,
}

impl Provider {
    /// The tenant digest stored with exactly `session`.
    fn tenant_of(&self, session: &Arc<Session>) -> Option<[u8; 32]> {
        self.tenant
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|(stored, _)| Arc::ptr_eq(stored, session))
            .map(|(_, tenant)| *tenant)
    }
}

/// The single current nonce for operator-signed recheck requests. It is
/// single-use and has no age (technical section 22.5).
struct RequestNonce {
    value: [u8; 32],
}

impl RequestNonce {
    fn fresh() -> Self {
        let mut value = [0; 32];
        OsRng.fill_bytes(&mut value);
        Self { value }
    }
}

pub struct Deployment {
    core: Core,
    providers: BTreeMap<String, Provider>,
    releases: BTreeMap<[u8; 32], Vec<u8>>,
    /// The last packaged miner release: an order whose release is not in `releases` gets it
    /// (technical section 22, "Deployment order").
    current_release: [u8; 32],
    /// Each daughter release's image and its reference policy (GOSH Sandbox Interfaces §3).
    daughters: BTreeMap<[u8; 32], (Vec<u8>, VerificationPolicy)>,
    /// X3: each packaged daughter release with a hosting profile of a console of this module, as
    /// (provider, release, SHA-256 of the profile).
    daughter_profiles: std::collections::BTreeSet<(String, [u8; 32], [u8; 32])>,
    policy: VerificationPolicy,
    collateral: Vec<Collateral>,
    snp_vcek: Option<snp_vcek::SnpVcekResolver>,
    module_release_id: [u8; 32],
    /// K4: the openings of `verifier_executables`, by BLAKE3 code hash.
    verifier_openings: BTreeMap<[u8; 32], policy_opening::PolicyOpening>,
    /// K4: the openings of the executables read from the network, by BLAKE3 code hash.
    network_openings: std::sync::Mutex<BTreeMap<[u8; 32], policy_opening::PolicyOpening>>,
    transport: Arc<dyn MinerTransport>,
    request_nonce: std::sync::Mutex<RequestNonce>,
    #[cfg(any(test, feature = "test-certificates"))]
    diagnostics: RwLock<Option<diagnostics::Diagnostics>>,
    /// Test builds: the module runs on a network, where `orders::MACHINE_INTERVAL` bounds every
    /// provider and the terms of its daughters.
    #[cfg(feature = "test-certificates")]
    on_network: std::sync::atomic::AtomicBool,
    submission: tokio::sync::Mutex<()>,
    orders: tokio::sync::Mutex<orders::OrderState>,
    orders_changed: tokio::sync::Notify,
    view_changed: tokio::sync::Notify,
    // Status must remain available while orders holds a lock across chain I/O.
    order_worker: std::sync::Mutex<orders::WorkerStatus>,
    event_view: std::sync::Mutex<orders::EventView>,
    /// The success answers of rechecks that the order worker has not sent yet,
    /// each with the wallet that gets it.
    rechecks: std::sync::Mutex<Vec<orders::Recheck>>,
    /// D2: with the packaged `network`, the signed deploy of the module's own wallet.
    wallet_deploy: std::sync::OnceLock<network::WalletDeploy>,
    registering: tokio::sync::Mutex<registration::Registering>,
    registration_due: tokio::sync::Notify,
    #[cfg(test)]
    controls: Option<TestControls>,
}

#[cfg(test)]
struct TestOptions {
    origins_client: reqwest::Client,
    nonces: Vec<[u8; 32]>,
    now_seconds: u64,
    poll_interval: Duration,
}
#[cfg(test)]
struct TestControls {
    nonces: std::sync::Mutex<std::collections::VecDeque<[u8; 32]>>,
    now_seconds: u64,
    poll_interval: Duration,
}

impl Deployment {
    pub fn new(
        inputs: DeploymentInputs,
        plugins: Vec<Box<dyn ConsolePlugin>>,
        attestor: Arc<dyn Attestor>,
        transport: Arc<dyn MinerTransport>,
        make_origins: OriginsFactory,
    ) -> Result<Arc<Self>, String> {
        Self::build(inputs, plugins, attestor, transport, make_origins)
    }

    /// The module of a local stand run: it reaches its consoles with `console` and signs with the
    /// key of `seed`, which the stand registered.
    #[cfg(feature = "test-stand")]
    pub fn on_stand(
        inputs: DeploymentInputs,
        plugins: Vec<Box<dyn ConsolePlugin>>,
        attestor: Arc<dyn Attestor>,
        transport: Arc<dyn MinerTransport>,
        console: reqwest::Client,
        seed: &[u8; 32],
    ) -> Result<Arc<Self>, String> {
        let mut module = Self::build(inputs, plugins, attestor, transport, |profile, sign| {
            Origins::with_client(profile, sign, console.clone())
        })?;
        Arc::get_mut(&mut module)
            .expect("new module has one owner")
            .core
            .set_test_signing_key(seed);
        Ok(module)
    }

    #[cfg(test)]
    fn new_for_test(
        inputs: DeploymentInputs,
        plugins: Vec<Box<dyn ConsolePlugin>>,
        attestor: Arc<dyn Attestor>,
        transport: Arc<dyn MinerTransport>,
        _make_origins: OriginsFactory,
        options: TestOptions,
    ) -> Result<Arc<Self>, String> {
        let client = options.origins_client;
        let mut module = Self::build(inputs, plugins, attestor, transport, |profile, sign| {
            Origins::with_client(profile, sign, client.clone())
        })?;
        Arc::get_mut(&mut module)
            .expect("new module has one owner")
            .controls = Some(TestControls {
            nonces: std::sync::Mutex::new(options.nonces.into()),
            now_seconds: options.now_seconds,
            poll_interval: options.poll_interval,
        });
        Ok(module)
    }

    fn build<F>(
        inputs: DeploymentInputs,
        plugins: Vec<Box<dyn ConsolePlugin>>,
        attestor: Arc<dyn Attestor>,
        transport: Arc<dyn MinerTransport>,
        make_origins: F,
    ) -> Result<Arc<Self>, String>
    where
        F: Fn(&Profile, [u8; 32]) -> Result<Origins, String>,
    {
        let document: ProfileDocument = serde_json::from_slice(&inputs.profiles_json)
            .map_err(|_| "invalid console profiles")?;
        if document.v != 1 || document.profiles.is_empty() {
            return Err("invalid console profiles".to_owned());
        }
        let mut by_name = BTreeMap::<String, Arc<dyn ConsolePlugin>>::new();
        for plugin in plugins {
            if by_name
                .insert(plugin.name().to_owned(), Arc::from(plugin))
                .is_some()
            {
                return Err("duplicate console plugin".to_owned());
            }
        }
        let current_release = inputs
            .releases
            .last()
            .ok_or("missing packaged miner releases")?
            .release_id;
        let mut releases = BTreeMap::new();
        for release in inputs.releases {
            if !valid_image(&release.image, &release.release_id) {
                return Err("invalid packaged release hash or size".to_owned());
            }
            if !inputs
                .policy
                .snp
                .uki
                .iter()
                .any(|row| row.release_id == release.release_id)
                && !inputs
                    .policy
                    .releases
                    .iter()
                    .any(|row| row.release_id == release.release_id)
            {
                return Err("packaged release not admitted by policy".to_owned());
            }
            if releases.insert(release.release_id, release.image).is_some() {
                return Err("duplicate packaged release".to_owned());
            }
        }
        let mut daughters = BTreeMap::new();
        let mut daughter_profiles = std::collections::BTreeSet::new();
        let mut adapters = Vec::new();
        for d in inputs.daughters {
            adapters.extend(
                d.hosting_profiles
                    .iter()
                    .filter(|p| p.route == sandbox_records::Route::Module)
                    .map(|p| (p.provider_id.clone(), p.adapter_release_id)),
            );
            // Extensions X3, Security Protocol S7: the consoles start a UKI on SEV-SNP, so only a
            // profile of that platform, whose launch is the UKI, is usable here.
            for p in d
                .hosting_profiles
                .iter()
                .filter(|p| p.route == sandbox_records::Route::Module && p.platform == "snp")
            {
                use sandbox_records::Record;
                daughter_profiles.insert((p.provider_id.clone(), d.release_id, p.sha256()));
            }
            let policy = tee_miner_verifier::daughter_policy(
                &inputs.policy,
                d.platform,
                d.release_id,
                &d.measurements,
            )
            .map_err(|_| "invalid packaged daughter entry".to_owned())?;
            if !valid_image(&d.image, &d.release_id)
                || releases.contains_key(&d.release_id)
                || daughters.insert(d.release_id, (d.image, policy)).is_some()
            {
                return Err("invalid packaged daughter release".to_owned());
            }
        }
        // K4, T §15: an executable without its valid opening fails closed.
        let mut verifier_openings = BTreeMap::new();
        for wasm in &inputs.verifier_executables {
            let code_hash = *blake3::hash(wasm).as_bytes();
            let opening = policy_opening::policy_opening(wasm, &code_hash)
                .ok_or("invalid packaged verifier executable")?;
            verifier_openings.insert(code_hash, opening);
        }
        let core = Core::with_tls(attestor)?;
        let mut providers = BTreeMap::new();
        for (id, config) in document.profiles {
            if !valid_provider_id(&id) || !config.params.is_object() {
                return Err("invalid console profile".to_owned());
            }
            let plugin = by_name
                .get(&config.plugin)
                .ok_or("unknown console plugin")?
                .clone();
            // Extensions X14: the loader checks its own adapter bytes under the approved bundle.
            let adapter: [u8; 32] = Sha256::digest(plugin.adapter()).into();
            if adapters.iter().any(|(p, a)| *p == id && *a != adapter) {
                return Err("packaged daughter names another console adapter".to_owned());
            }
            let profile = Profile {
                id: id.clone(),
                origins: config.origins,
                params: config.params,
                region: None,
                data_policy: None,
                request_overrides: None,
            };
            plugin
                .check_profile(&profile)
                .map_err(|_| "invalid console profile")?;
            let net = make_origins(&profile, core.signing_pubkey())
                .map_err(|_| "cannot initialize console transport")?;
            providers.insert(
                id,
                Provider {
                    profile,
                    plugin,
                    net,
                    session: RwLock::new(None),
                    tenant: RwLock::new(None),
                    #[cfg(feature = "test-certificates")]
                    last_machine: std::sync::Mutex::new(None),
                },
            );
        }
        let snp_vcek = if inputs.collateral.iter().any(|collateral| {
            matches!(collateral, Collateral::Snp(collateral)
                if snp_vcek::lookup_product(collateral, &inputs.policy).is_some())
        }) {
            let net = make_origins(&snp_vcek::kds_profile(), core.signing_pubkey())
                .map_err(|_| "cannot initialize SNP collateral transport")?;
            Some(snp_vcek::SnpVcekResolver::new(net))
        } else {
            None
        };
        Ok(Arc::new(Self {
            core,
            providers,
            releases,
            current_release,
            daughters,
            daughter_profiles,
            policy: inputs.policy,
            collateral: inputs.collateral,
            snp_vcek,
            module_release_id: inputs.module_release_id,
            verifier_openings,
            network_openings: std::sync::Mutex::default(),
            transport,
            request_nonce: std::sync::Mutex::new(RequestNonce::fresh()),
            #[cfg(any(test, feature = "test-certificates"))]
            diagnostics: RwLock::new(None),
            #[cfg(feature = "test-certificates")]
            on_network: false.into(),
            submission: tokio::sync::Mutex::new(()),
            orders: tokio::sync::Mutex::new(orders::OrderState::default()),
            orders_changed: tokio::sync::Notify::new(),
            view_changed: tokio::sync::Notify::new(),
            order_worker: std::sync::Mutex::new(orders::WorkerStatus::default()),
            event_view: std::sync::Mutex::new(orders::EventView::default()),
            rechecks: std::sync::Mutex::new(Vec::new()),
            wallet_deploy: std::sync::OnceLock::new(),
            registering: tokio::sync::Mutex::default(),
            registration_due: tokio::sync::Notify::new(),
            #[cfg(test)]
            controls: None,
        }))
    }

    /// Serves the operator API over TLS 1.3 with the module's attested TLS key
    /// (technical section 22.5); the module opens no plaintext listener. In the
    /// enclave the listener is vsock (technical section 22).
    pub async fn serve<L: axum::serve::Listener>(
        self: Arc<Self>,
        listener: L,
    ) -> Result<(), String> {
        let router = self.clone().operator_router();
        self.core.serve_tls(listener, router).await
    }

    fn operator_router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/v1/status", get(status))
            .route("/v1/operator", put(bind_owner))
            .route("/v1/attest", post(attest))
            .route("/v1/secrets", post(secret))
            .route("/v1/recheck", post(recheck))
            .fallback(not_found)
            .method_not_allowed_fallback(not_found)
            .layer(middleware::from_fn(body_limit))
            .layer(CatchPanicLayer::custom(|_| {
                Error::internal().into_response()
            }))
            .with_state(self)
    }

    fn status(&self) -> Value {
        let mut status = self.core.identity_status();
        let releases: Vec<_> = self
            .releases
            .keys()
            .chain(self.daughters.keys())
            .map(hex::encode)
            .collect();
        let providers: BTreeMap<_, _> = self
            .providers
            .iter()
            .map(|(id, provider)| {
                let session = provider
                    .session
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let mut entry = json!({"ready":session.is_some(),"release_ids":releases});
                if let Some(tenant) = session.and_then(|session| provider.tenant_of(&session)) {
                    let tenant = hex::encode(tenant);
                    entry["tenant_sha256"] = json!(tenant);
                    // X3: the exact daughters this session can host.
                    entry["daughters"] = self
                        .daughter_profiles
                        .iter()
                        .filter(|(provider, ..)| provider == id)
                        .map(|(_, release, profile)| {
                            json!({"release_id":hex::encode(release),
                                "hosting_profile_sha256":hex::encode(profile),
                                "tenant_sha256":tenant})
                        })
                        .collect();
                }
                (id, entry)
            })
            .collect();
        status["providers"] = json!(providers);
        status["request_nonce"] = json!(hex::encode(self.request_nonce().value));
        status["order_worker"] = json!(&*self
            .order_worker
            .lock()
            .unwrap_or_else(|error| error.into_inner()));
        if let Some(deploy) = self.wallet_deploy.get() {
            status["wallet_deploy"] = json!(deploy.message(&self.core).ok());
            status["wallet_generation"] = json!(self.authorized_generation());
        }
        status
    }

    /// The current request nonce.
    fn request_nonce(&self) -> std::sync::MutexGuard<'_, RequestNonce> {
        self.request_nonce.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Admits a console-side request only with the bound operator's signature
    /// over its exact body and the current nonce, which acceptance retires
    /// (technical section 22.5). A refusal leaves the nonce unchanged.
    fn authorize(&self, path: &str, headers: &HeaderMap, body: &[u8]) -> Result<(), Error> {
        let operator = self.core.require_operator()?;
        let nonce = header_hex::<32>(headers, "request-nonce")?;
        let signature = header_hex::<64>(headers, "request-sig")?;
        let mut current = self.request_nonce();
        if nonce != current.value {
            return Err(Error::new(StatusCode::CONFLICT, "stale_nonce"));
        }
        operator
            .verify_strict(
                &request_digest(path, body, &nonce),
                &ed25519_dalek::Signature::from_bytes(&signature),
            )
            .map_err(|_| Error::bad_signature())?;
        *current = RequestNonce::fresh();
        Ok(())
    }

    fn provider(&self, id: &str) -> Result<(&Provider, Arc<Session>), Error> {
        let provider = self.providers.get(id).ok_or_else(Error::not_found)?;
        self.core.require_operator()?;
        let session = provider
            .session
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(Error::not_ready)?;
        Ok((provider, session))
    }

    /// Canon change C6.1 "Daughter console scope": the provider's active session; for a
    /// daughter order only while the digest stored with exactly that session is the
    /// order's R2 tenant ("Use that verified session for creation, inspection, recheck,
    /// recovery and disposal").
    fn console(
        &self,
        id: &str,
        daughter: Option<&daughter::Facts>,
    ) -> Result<(&Provider, Arc<Session>), Error> {
        let (provider, session) = self.provider(id)?;
        match daughter {
            Some(facts) if !daughter::in_scope(facts, provider.tenant_of(&session)) => {
                Err(Error::not_ready())
            }
            _ => Ok((provider, session)),
        }
    }

    /// The module attests only while its event view is at most the Nitro
    /// verifier contract's current `challenge_s` behind (market D1).
    fn require_fresh_view(&self) -> Result<(), Error> {
        if self
            .event_view
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_fresh()
        {
            return Ok(());
        }
        Err(Error::not_ready())
    }

    fn now_seconds(&self) -> u64 {
        #[cfg(test)]
        if let Some(controls) = &self.controls {
            return controls.now_seconds + tests::clock_step();
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn challenge(&self) -> [u8; 32] {
        #[cfg(test)]
        if let Some(controls) = &self.controls {
            if let Some(nonce) = controls
                .nonces
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front()
            {
                return nonce;
            }
        }
        let mut nonce = [0; 32];
        OsRng.fill_bytes(&mut nonce);
        nonce
    }

    /// The increment between questions to a started guest (technical §22.7).
    fn pause(&self) -> Duration {
        #[cfg(test)]
        if let Some(controls) = &self.controls {
            return controls.poll_interval;
        }
        Duration::from_secs(1)
    }

    #[cfg(any(test, feature = "test-certificates"))]
    fn diagnostic(&self, stage: &'static str, nonce: [u8; 32], fields: impl FnOnce() -> Value) {
        if let Ok(sink) = self.diagnostics.read() {
            if let Some(sink) = &*sink {
                sink.record(stage, nonce, fields);
            }
        }
    }

    async fn certify(
        &self,
        provider: &str,
        session: &Session,
        machine: Machine,
        port: u16,
        expected_release: Option<[u8; 32]>,
    ) -> Result<Value, Error> {
        #[cfg(any(test, feature = "test-certificates"))]
        let diagnostic = self.diagnostics.read().ok().and_then(|value| value.clone());
        let machine_id = machine.machine_id.clone();
        let result = tokio::select! {
            biased;
            certified = self.certify_inner(provider, machine, port, expected_release) => certified,
            ended = tee_deploy_vpsbg::with_retry_after(self.guest_ended(provider, session, &machine_id)) => Err(match ended {
                Ok(()) => Error::provider(),
                Err(error) => error,
            }),
        };
        #[cfg(any(test, feature = "test-certificates"))]
        if let Some(diagnostic) = diagnostic {
            diagnostic.flush().await;
        }
        result
    }

    /// Ends once the console shows that the guest of a started machine ended: the machine is off
    /// and unlocked, because a locked one may only restart. A refused inspection is the error.
    /// No elapsed time ends the wait.
    async fn guest_ended(
        &self,
        provider: &str,
        session: &Session,
        machine_id: &str,
    ) -> Result<(), Error> {
        let console = self.providers.get(provider).ok_or_else(Error::not_found)?;
        let mut pause = orders::Pause::default();
        loop {
            tokio::time::sleep(pause.next(self.pause())).await;
            let current = console.plugin.inspect(&console.net, session, machine_id);
            match current.await {
                Ok(current) if !current.running => {}
                // The machine is gone, and its guest with it.
                Err(PluginError::Provider(404)) => return Ok(()),
                Err(error) if !error.is_unanswered() && !error.is_locked() => {
                    return Err(Error::plugin(error));
                }
                _ => continue,
            }
            let ready = console
                .plugin
                .check_reuse(&console.net, session, machine_id);
            if !matches!(ready.await, Err(error) if error.is_locked() || error.is_unanswered()) {
                return Ok(());
            }
        }
    }

    async fn certify_inner(
        &self,
        provider: &str,
        machine: Machine,
        port: u16,
        expected_release: Option<[u8; 32]>,
    ) -> Result<Value, Error> {
        let ip: IpAddr = machine.address.parse().map_err(|_| Error::provider())?;
        if machine.machine_id.is_empty() || machine.machine_id.len() > 255 {
            return Err(Error::provider());
        }
        // Technical section 22: the console reporting the machine not running
        // ends the wait with `provider_error`; nothing else does.
        if !machine.running {
            return Err(Error::provider());
        }
        let mut pause = orders::Pause::default();
        loop {
            // Each try has a fresh challenge (technical section 22.1).
            let nonce = self.challenge();
            let evidence = self
                .transport
                .attest(SocketAddr::new(ip, port), nonce)
                .await;
            if let Err(error) = &evidence {
                if error == INVALID_CONNECTED_RESPONSE {
                    return Err(Error::provider());
                }
            }
            if let Ok(connection) = evidence {
                let evidence = &connection.evidence;
                let supplied = snp_vcek::supplied_collateral(evidence, &self.collateral);
                let mut now_seconds = self.now_seconds();
                let mut verified = match supplied {
                    Some(collateral) => verify_attestation(
                        evidence,
                        collateral,
                        &self.policy,
                        &VerificationContext {
                            now_seconds,
                            expected_nonce: nonce,
                        },
                    ),
                    // Proposed technical section 22.4: a report without supplied
                    // collateral fails its first verification.
                    None => Err(VerifyError::InvalidSnpEvidence),
                };
                #[cfg(any(test, feature = "test-certificates"))]
                self.diagnostic("verify_initial", nonce, || json!({"now_seconds":now_seconds,
                    "result": verified.as_ref().err().map(ToString::to_string).unwrap_or_else(|| "ok".into()),
                    "evidence":evidence, "peer_certificate":hex::encode(&connection.peer_certificate),
                    "machine_id":machine.machine_id,"address":machine.address}));
                if matches!(&verified, Err(VerifyError::InvalidSnpEvidence)) {
                    let roots = supplied.map_or(&self.collateral[..], std::slice::from_ref);
                    if snp_vcek::unadmitted_host(evidence, &self.policy, roots) {
                        return Err(Error::wrong_host());
                    }
                    #[cfg(any(test, feature = "test-certificates"))]
                    if self.snp_vcek.is_none() {
                        self.diagnostic("resolver_unavailable", nonce, || json!({}));
                    }
                    let resolver = self.snp_vcek.as_ref().ok_or_else(Error::provider)?;
                    let Some(Collateral::Snp(supplied)) = supplied else {
                        return Err(Error::provider());
                    };
                    let found = resolver
                        .resolve(
                            evidence,
                            supplied,
                            &self.policy,
                            #[cfg(any(test, feature = "test-certificates"))]
                            self.diagnostics.read().ok().and_then(|value| value.clone()),
                            #[cfg(any(test, feature = "test-certificates"))]
                            nonce,
                        )
                        .await?;
                    // The lookup got no answer: the miner is asked again with a fresh challenge.
                    let Some((mut collateral, crl)) = found else {
                        tokio::time::sleep(pause.next(self.pause())).await;
                        continue;
                    };
                    now_seconds = self.now_seconds();
                    // Section 22.4: AMD's current list replaces the packaged one only when the
                    // packaged ARK signed it and it is valid now. A list that revokes the issuer
                    // is current too, and the verifier refuses the machine by it.
                    if let Some(crl) = crl.filter(|crl| {
                        snp_vcek::crl_is_current(&collateral.ark_der, crl, now_seconds)
                    }) {
                        collateral.crls_der = vec![crl];
                    }
                    verified = verify_attestation(
                        evidence,
                        &Collateral::Snp(collateral),
                        &self.policy,
                        &VerificationContext {
                            now_seconds,
                            expected_nonce: nonce,
                        },
                    );
                    #[cfg(any(test, feature = "test-certificates"))]
                    self.diagnostic("verify_final", nonce, || json!({"now_seconds":now_seconds,
                        "result":verified.as_ref().err().map(ToString::to_string).unwrap_or_else(|| "ok".into())}));
                }
                let verified = verified.map_err(|error| match error {
                    VerifyError::MeasurementRejected | VerifyError::ReleaseRejected => {
                        Error::mismatch()
                    }
                    VerifyError::PolicyRejected
                        if supplied.is_some_and(|collateral| {
                            snp_vcek::refused_host(evidence, &self.policy, collateral, now_seconds)
                        }) =>
                    {
                        Error::wrong_host()
                    }
                    _ => Error::provider(),
                })?;
                let binding = verify_tls_binding(evidence, &verified, &connection.peer_certificate);
                #[cfg(any(test, feature = "test-certificates"))]
                self.diagnostic(
                    "tls_binding",
                    nonce,
                    || json!({"result":if binding.is_ok() {"ok"} else {"rejected"}}),
                );
                binding?;
                if expected_release.is_some_and(|id| id != verified.release_id)
                    || !self.releases.contains_key(&verified.release_id)
                {
                    #[cfg(any(test, feature = "test-certificates"))]
                    self.diagnostic("release_rejected", nonce, || json!({}));
                    return Err(Error::mismatch());
                }
                return self.certified(provider, &machine, &verified.hw_identity);
            }
            tokio::time::sleep(pause.next(self.pause())).await;
        }
    }
}

impl Deployment {
    /// Inspects the machine that the miner order `order` delivered and certifies it again: the
    /// certificate, the address of the machine and its boot image. Only a machine whose console
    /// names its boot image is certified (technical section 22, `POST /v1/recheck`).
    async fn recertify(
        &self,
        name: &str,
        order: u64,
        machine_id: &str,
    ) -> Result<(Value, SocketAddr, String), Error> {
        let (provider, session) = self.provider(name)?;
        let machine = provider
            .plugin
            .inspect(&provider.net, &session, machine_id)
            .await
            .map_err(Error::plugin)?;
        let image_id = machine.image_id.clone().unwrap_or_default();
        if machine.machine_id != machine_id || image_id.is_empty() {
            return Err(Error::provider());
        }
        let operator = self.core.owner_account().ok_or_else(Error::internal)?;
        let address = delivered_address(&operator, order, &machine)?;
        let certified = self
            .certify(name, &session, machine, address.port(), None)
            .await?;
        Ok((certified, address, image_id))
    }
}

/// Providers, VPSBG: the address of the machine that `operator`'s `order` was delivered on. Its
/// port is the one with which its launch data have the digest that the console reports.
fn delivered_address(
    operator: &[u8; 32],
    order: u64,
    machine: &Machine,
) -> Result<SocketAddr, Error> {
    let port = match &machine.launch_sha256 {
        Some(launch_sha256) => {
            let number = machine.machine_id.parse().map_err(|_| Error::provider())?;
            daughter_locator::port(&orders::locator(operator, order), number, launch_sha256)
                .ok_or_else(Error::provider)?
        }
        None => DEFAULT_PORT,
    };
    let ip = machine.address.parse().map_err(|_| Error::provider())?;
    Ok(SocketAddr::new(ip, port))
}

impl Deployment {
    /// The signed DeployCert answer of a certified machine (technical section 22.1).
    fn certified(
        &self,
        provider: &str,
        machine: &Machine,
        hw_identity: &HardwareIdentity,
    ) -> Result<Value, Error> {
        let fields = certificate::DeployCertFields {
            module_pubkey: self.core.signing_pubkey(),
            module_release_id: self.module_release_id,
            provider: provider.to_owned(),
            machine_id: machine.machine_id.clone(),
            hw_identity: deploy_cert_identity(hw_identity)?,
            deployed_at: self.now_seconds(),
        };
        let preimage = certificate::preimage(&fields).map_err(|_| Error::internal())?;
        let digest = Sha256::digest(preimage).into();
        let certificate = certificate::DeployCert {
            preimage: hex::encode(preimage),
            sig: self.core.sign_digest(&digest),
        };
        Ok(
            json!({"machine_id":machine.machine_id,"address":machine.address,"deploy_cert":certificate}),
        )
    }

    /// Certifies an admitted daughter (technical sections 22.1 and 22, canon change C5.5):
    /// the GOSH Sandbox §3 Boot proof at `/v1/sandbox/attest` with a fresh Boot challenge,
    /// whose TLS key is the connection's, then DeployCert. Returns the certified answer and
    /// the checked Boot's SHA-256.
    async fn certify_daughter(
        &self,
        provider: &str,
        session: &Session,
        machine: Machine,
        expected: &daughter::Expected,
    ) -> Result<(Value, [u8; 32]), Error> {
        if machine.machine_id.is_empty()
            || machine.machine_id.len() > 255
            || machine.address.parse::<IpAddr>().ok() != Some(expected.address.ip())
            || !machine.running
        {
            return Err(Error::provider());
        }
        let (_, policy) = self
            .daughters
            .get(&expected.release_id)
            .ok_or_else(Error::mismatch)?;
        let certified = async {
            let mut pause = orders::Pause::default();
            loop {
                let challenge = self.challenge();
                let sign = self.core.sign_key();
                let response = self
                    .transport
                    .daughter_boot(expected.address, challenge, &sign);
                match response.await {
                    Err(error) if error == INVALID_CONNECTED_RESPONSE => return Err(evidence()),
                    Err(_) => tokio::time::sleep(pause.next(self.pause())).await,
                    Ok((body, leaf)) => {
                        let spki = leaf_spki_sha256(&leaf).map_err(|_| evidence())?;
                        let now_seconds = self.now_seconds();
                        let mut verified = None;
                        let mut mismatch = false;
                        let mut wrong_host = false;
                        let opening = daughter::check_boot(
                            &body,
                            &challenge,
                            |evidence, collateral, report_data| {
                                // Check the typed opening actually carried by this response against
                                // the pinned policy. It supplies certificates, never trust roots.
                                let report = EvidenceEnvelope {
                                    v: 1,
                                    nonce: [0; 32],
                                    key_manifest: Vec::new(),
                                    attestation: evidence.to_vec(),
                                };
                                match tee_miner_verifier::verify_daughter_attestation(
                                    evidence,
                                    collateral,
                                    policy,
                                    now_seconds,
                                    report_data,
                                ) {
                                    Ok(daughter) => {
                                        let release_id = daughter.release_id;
                                        verified = Some(daughter);
                                        return Ok(release_id);
                                    }
                                    Err(
                                        VerifyError::MeasurementRejected
                                        | VerifyError::ReleaseRejected,
                                    ) => mismatch = true,
                                    Err(VerifyError::PolicyRejected) => {
                                        wrong_host = snp_vcek::refused_host(
                                            &report,
                                            policy,
                                            collateral,
                                            now_seconds,
                                        );
                                    }
                                    Err(_) => {}
                                }
                                wrong_host |=
                                    snp_vcek::unadmitted_host(&report, policy, &self.collateral);
                                Err("daughter evidence rejected".to_owned())
                            },
                            &spki,
                            expected,
                        );
                        let release = verified.as_ref().map(|v| v.release_id);
                        let opening = opening.map_err(|_| {
                            if mismatch || release.is_some_and(|id| id != expected.release_id) {
                                Error::mismatch()
                            } else if wrong_host {
                                Error::wrong_host()
                            } else {
                                evidence()
                            }
                        })?;
                        let verified = verified.ok_or_else(Error::internal)?;
                        let answer = self.certified(provider, &machine, &verified.hw_identity)?;
                        return Ok((answer, opening.record.sha256()));
                    }
                }
            }
        };
        tokio::select! {
            biased;
            certified = certified => certified,
            ended = tee_deploy_vpsbg::with_retry_after(self.guest_ended(provider, session, &machine.machine_id)) => {
                ended?;
                Err(Error::provider().because(SWITCHED_OFF))
            }
        }
    }
}

/// Why a daughter's attempt failed, in its signed answer (market 3.2).
const SWITCHED_OFF: &str = "guest_switched_off";

fn evidence() -> Error {
    Error::provider().because("evidence_refused")
}

/// The `tls_spki_sha256` of the verified strict manifest v2 in `evidence`.
fn attested_tls_hash(
    evidence: &EvidenceEnvelope,
    verified: &tee_miner_verifier::VerifiedTee,
) -> Result<[u8; 32], Error> {
    if <[u8; 32]>::from(Sha256::digest(&evidence.key_manifest)) != verified.key_manifest_hash {
        return Err(Error::provider());
    }
    let manifest: Value =
        serde_json::from_slice(&evidence.key_manifest).map_err(|_| Error::provider())?;
    if manifest["v"] != 2 {
        return Err(Error::provider());
    }
    certificate::decode_hex::<32>(
        manifest["tls_spki_sha256"]
            .as_str()
            .ok_or_else(Error::provider)?,
    )
    .map_err(|_| Error::provider())
}

/// The connection's leaf has the attested TLS key (technical section 8.1).
fn verify_tls_binding(
    evidence: &EvidenceEnvelope,
    verified: &tee_miner_verifier::VerifiedTee,
    peer_certificate: &[u8],
) -> Result<(), Error> {
    let attested = attested_tls_hash(evidence, verified)?;
    if leaf_spki_sha256(peer_certificate)? != attested {
        return Err(Error::provider());
    }
    Ok(())
}

/// The SHA-256 of the TLS key of the connection's leaf, which has at most 64 KiB (technical
/// section 22.1).
fn leaf_spki_sha256(peer_certificate: &[u8]) -> Result<[u8; 32], Error> {
    if peer_certificate.len() > MAX_CONNECTED_RESPONSE_BYTES {
        return Err(Error::provider());
    }
    spki_sha256(peer_certificate).ok_or_else(Error::provider)
}

fn valid_provider_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 16
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}
fn valid_image(image: &[u8], id: &[u8; 32]) -> bool {
    !image.is_empty() && <[u8; 32]>::from(Sha256::digest(image)) == *id
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nonce {
    nonce: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecheckInput {
    provider: String,
    machine_id: String,
}

async fn status(
    State(module): State<Arc<Deployment>>,
    request: Request<Body>,
) -> Result<Json<Value>, Error> {
    no_query(&request)?;
    Ok(Json(module.status()))
}
async fn bind_owner(
    State(module): State<Arc<Deployment>>,
    request: Request<Body>,
) -> Result<Json<Value>, Error> {
    let input: OwnerBindingRequest = read_json(request).await?;
    if let Some(wallet) = module.wallet_deploy.get() {
        let owner = &input.owner_contract;
        if [owner.dapp_id, owner.account_id].concat() != wallet.owner.0 {
            return Err(Error::malformed());
        }
    }
    let bound = module.core.bind_owner(input)?;
    // The order worker takes its operator's orders from now on (market D1).
    module.orders_changed.notify_one();
    Ok(Json(bound))
}
async fn attest(
    State(module): State<Arc<Deployment>>,
    request: Request<Body>,
) -> Result<Json<Value>, Error> {
    let input: Nonce = read_json(request).await?;
    let nonce = certificate::decode_hex::<32>(&input.nonce).map_err(|_| Error::malformed())?;
    module.require_fresh_view()?;
    let evidence = module.core.attest(nonce).await;
    // The view can fall behind while the request waits for its document.
    module.require_fresh_view()?;
    evidence.map(Json).map_err(Into::into)
}
async fn secret(
    State(module): State<Arc<Deployment>>,
    request: Request<Body>,
) -> Result<Json<Value>, Error> {
    module.core.require_operator()?;
    let input: SecretInput = read_json(request).await?;
    let provider = module.providers.get(&input.target);
    let target = provider.map(|p| CredentialTarget {
        id: &p.profile.id,
        session: &p.session,
    });
    let result = module
        .core
        .accept_provider_credential(
            input,
            target,
            |credential| async move {
                let provider = provider.expect("core validated the provider target");
                provider
                    .plugin
                    .activate(&provider.net, &provider.profile, credential)
                    .await
            },
            |session, tenant| {
                if let Some(provider) = provider {
                    *provider.tenant.write().unwrap_or_else(|e| e.into_inner()) =
                        tenant.map(|digest| (session.clone(), digest));
                }
            },
        )
        .await
        .map_err(Error::from)?;
    module.orders_changed.notify_one();
    Ok(Json(result))
}
async fn recheck(
    State(module): State<Arc<Deployment>>,
    request: Request<Body>,
) -> Result<Json<Value>, Error> {
    let input: RecheckInput = read_json(authorized(&module, "/v1/recheck", request).await?).await?;
    module.provider(&input.provider)?;
    if input.machine_id.is_empty() || input.machine_id.len() > 255 {
        return Err(Error::malformed());
    }
    // An admitted daughter: the exact console machine and provider of the original
    // certified and recorded delivery for this operator (technical section 22, recheck).
    if let Some(facts) = module.delivered_daughter(&input.provider, &input.machine_id) {
        let (provider, session) = module.console(&input.provider, Some(&facts))?;
        let machine = provider
            .plugin
            .inspect(&provider.net, &session, &input.machine_id)
            .await
            .map_err(Error::plugin)?;
        let image_id = match machine.image_id.as_deref() {
            Some(id) if machine.machine_id == input.machine_id && !id.is_empty() => id.to_owned(),
            _ => return Err(Error::provider()),
        };
        let operator = module.core.owner_account().ok_or_else(Error::internal)?;
        let address = delivered_address(&operator, facts.order.order, &machine)?;
        let expected = daughter::Expected {
            network: facts.order.network,
            placement: sandbox_records::Placement::Module {
                hosting_profile_sha256: facts.order.hosting_profile_sha256,
                module_operator: operator,
                order: facts.order.order,
                ordering_wallet: facts.order.ordering_wallet,
                provider: facts.order.provider,
            },
            release_id: facts.order.release_id,
            address,
            machine_id_sha256: Sha256::digest(input.machine_id.as_bytes()).into(),
        };
        let (certified, boot) = module
            .certify_daughter(&input.provider, &session, machine, &expected)
            .await?;
        module.queue_daughter_recheck(&facts, &certified, address, image_id, boot)?;
        return Ok(Json(certified));
    }
    // The certificate goes to the wallet of the order that delivered the machine.
    let (order, wallet) = module
        .delivered_to(&input.provider, &input.machine_id)
        .ok_or_else(Error::not_found)?;
    let (certified, address, image_id) = module
        .recertify(&input.provider, order, &input.machine_id)
        .await?;
    module.queue_recheck(wallet, &certified, address, input.machine_id, image_id)?;
    Ok(Json(certified))
}

async fn not_found() -> Error {
    Error::not_found()
}
async fn body_limit(request: Request<Body>, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    match to_bytes(body, 64 * 1024).await {
        Ok(bytes) => {
            next.run(Request::from_parts(parts, Body::from(bytes)))
                .await
        }
        Err(_) => Error::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large").into_response(),
    }
}
fn no_query(request: &Request<Body>) -> Result<(), Error> {
    if request.uri().query().is_some_and(|q| !q.is_empty()) {
        Err(Error::malformed())
    } else {
        Ok(())
    }
}
/// SHA-256 over the request domain, method, path, body hash and nonce
/// (technical section 22.5).
fn request_digest(path: &str, body: &[u8], nonce: &[u8; 32]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"tee-deploy/v1/request\0");
    for field in ["POST", path] {
        digest.update([field.len() as u8]);
        digest.update(field.as_bytes());
    }
    digest.update(Sha256::digest(body));
    digest.update(nonce);
    digest.finalize().into()
}
fn header_hex<const N: usize>(headers: &HeaderMap, name: &str) -> Result<[u8; N], Error> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| certificate::decode_hex(value).ok())
        .ok_or_else(Error::bad_signature)
}
/// The request after `authorize` admits its exact body bytes, which the caller
/// parses only then.
async fn authorized(
    module: &Deployment,
    path: &str,
    request: Request<Body>,
) -> Result<Request<Body>, Error> {
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, 64 * 1024)
        .await
        .map_err(|_| Error::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large"))?;
    module.authorize(path, &parts.headers, &body)?;
    Ok(Request::from_parts(parts, Body::from(body)))
}
async fn read_json<T: DeserializeOwned>(request: Request<Body>) -> Result<T, Error> {
    no_query(&request)?;
    if !request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(Error::malformed());
    }
    let bytes = to_bytes(request.into_body(), 64 * 1024)
        .await
        .map_err(|_| Error::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large"))?;
    serde_json::from_slice(&bytes).map_err(|_| Error::malformed())
}

/// The DeployCert `hw_identity` of a verified miner. Nitro evidence names no
/// hardware, so it fails like evidence that does not verify.
fn deploy_cert_identity(identity: &HardwareIdentity) -> Result<[u8; 32], Error> {
    match identity {
        HardwareIdentity::Nitro => Err(Error::provider()),
        identity => Ok(certificate::hardware_identity_hash(identity)),
    }
}

#[cfg(test)]
#[test]
fn nitro_evidence_gets_no_deploy_cert() {
    let rejected = deploy_cert_identity(&HardwareIdentity::Nitro).unwrap_err();
    assert_eq!(
        (rejected.status, rejected.code),
        (StatusCode::BAD_GATEWAY, "provider_error")
    );
    let ppid = [0x31; 16];
    let identity = HardwareIdentity::Tdx {
        ppid,
        fmspc: [0x11; 6],
    };
    assert_eq!(
        deploy_cert_identity(&identity).ok(),
        Some(Sha256::digest(ppid).into())
    );
}

struct Error {
    status: StatusCode,
    code: &'static str,
    /// The failed step of an authorized deployment and the console IDs it
    /// obtained (technical section 22.6).
    step: Option<&'static str>,
    machine_id: Option<String>,
    image_id: Option<String>,
    /// What a daughter's failed answer says instead of `code` where more is known.
    reason: Option<std::borrow::Cow<'static, str>>,
    /// A refusal of the machine's host (technical section 22.2), which
    /// only the order processor reads.
    wrong_host: bool,
}
impl Error {
    fn new(status: StatusCode, code: &'static str) -> Self {
        Self {
            status,
            code,
            step: None,
            machine_id: None,
            image_id: None,
            reason: None,
            wrong_host: false,
        }
    }
    fn at(self, step: &'static str, machine_id: Option<String>, image_id: Option<String>) -> Self {
        Self {
            step: Some(step),
            machine_id,
            image_id,
            ..self
        }
    }
    fn because(self, reason: impl Into<std::borrow::Cow<'static, str>>) -> Self {
        Self {
            reason: Some(reason.into()),
            ..self
        }
    }
    /// A deployment refused before any console mutation.
    fn refused(self) -> Self {
        self.at("request", None, None)
    }
    fn deploy(failure: DeployFailure) -> Self {
        let step = match failure.step {
            DeployStep::Request => "request",
            DeployStep::Order => "order",
            DeployStep::Upload => "upload",
            DeployStep::Start => "start",
        };
        Self::plugin(failure.error).at(step, failure.machine_id, failure.image_id)
    }
    fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal")
    }
    fn malformed() -> Self {
        Self::new(StatusCode::BAD_REQUEST, "malformed")
    }
    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found")
    }
    fn not_ready() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "not_ready")
    }
    fn bad_signature() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "bad_signature")
    }
    fn provider() -> Self {
        Self::new(StatusCode::BAD_GATEWAY, "provider_error")
    }
    fn timeout() -> Self {
        Self::new(StatusCode::GATEWAY_TIMEOUT, "provider_timeout")
    }
    fn mismatch() -> Self {
        Self::new(StatusCode::CONFLICT, "measurement_mismatch")
    }
    /// `provider_error` on a host the policy does not admit (technical
    /// section 22.2): a deployment replaces that machine within its attempt.
    fn wrong_host() -> Self {
        Self {
            wrong_host: true,
            ..Self::provider()
        }
    }
    fn plugin(error: PluginError) -> Self {
        if error.is_internal() {
            return Self::internal();
        }
        match error {
            PluginError::BadCredential(_) => Self::new(StatusCode::BAD_REQUEST, "bad_secret"),
            // Market D4: repeating the request changes nothing about the first two answers.
            error if error.is_invalid() => Self::provider().because("provider_rejected_422"),
            PluginError::Provider(status @ 400..=404) => {
                Self::provider().because(format!("provider_rejected_{status}"))
            }
            PluginError::BadRequest(_) => {
                Self::new(StatusCode::UNPROCESSABLE_ENTITY, "rejected_by_plugin")
            }
            PluginError::Timeout => Self::timeout(),
            PluginError::Provider(status) => {
                Self::provider().because(format!("provider_refused_{status}"))
            }
            error if error.is_switched_off() => Self::provider().because(SWITCHED_OFF),
            error if error.is_unanswered() || error.is_locked() || error.is_local() => {
                Self::provider()
            }
            // An answer that does not fit. Its text stays here; the digits tell one fault from
            // another, so that only the same one counts as repeated (market D4).
            PluginError::Transport(fault) => {
                let digits = hex::encode(&Sha256::digest(fault)[..4]);
                Self::provider().because(format!("provider_answer_{digits}"))
            }
        }
    }
    /// What failed, in fixed English, by code and, for a deployment, by step;
    /// never text from a request, the console or a miner (technical section 8.2).
    fn message(&self) -> &'static str {
        match (self.code, self.step) {
            ("provider_error", Some("request")) => {
                "the provider console checks of the plan failed; nothing was changed"
            }
            ("provider_error", Some("order")) => {
                "the provider console refused or did not complete the machine order"
            }
            ("provider_error", Some("upload")) => {
                "the provider console refused the upload of the release image"
            }
            ("provider_error", Some("start")) => {
                "the provider console did not start the machine from the release image"
            }
            ("provider_error", Some("certify")) => {
                "the miner's attestation or its TLS certificate did not verify, or its machine stopped running"
            }
            ("provider_error", Some("stop")) => {
                "the miner does not run the requested release, and the shutdown of its machine failed or was not confirmed"
            }
            ("provider_error", _) => {
                "the provider console failed or the miner's attestation did not verify"
            }
            ("provider_timeout", Some("request")) => {
                "the provider console checks of the plan did not finish in time; nothing was changed"
            }
            ("provider_timeout", Some("order")) => "the ordered machine did not become ready in time",
            ("provider_timeout", Some("upload")) => {
                "the provider console did not accept the upload of the release image in time"
            }
            ("provider_timeout", Some("start")) => {
                "the machine did not start from the release image in time"
            }
            ("provider_timeout", _) => "the provider console or the miner did not answer in time",
            ("rejected_by_plugin", Some("request")) => {
                "the console plugin rejected the deployment plan"
            }
            ("rejected_by_plugin", Some("order")) => "the console plugin rejected the machine order",
            ("rejected_by_plugin", Some("upload")) => "the console plugin rejected the release image",
            ("rejected_by_plugin", Some("start")) => {
                "the console plugin rejected the start of the machine"
            }
            ("rejected_by_plugin", _) => "the console plugin rejected the request",
            ("measurement_mismatch", Some("certify")) => {
                "the miner does not run the requested release; its machine was stopped"
            }
            ("measurement_mismatch", _) => "the miner does not run an admitted release",
            ("policy_rejected", _) => {
                "the policy admits the host of none of the attempt's machines; each was stopped"
            }
            ("malformed", _) => "the request has invalid JSON, a bad parameter or an unknown field",
            ("bad_secret", _) => "the secret or the provider credential is not valid",
            ("bad_signature", _) => "the signature is missing or does not verify",
            ("not_found", _) => "the requested path, provider or release does not exist",
            ("no_operator", _) => "no operator is bound to the module",
            ("operator_set", _) => "an operator is already bound to the module",
            ("stale_seq", _) => "the secret's sequence number is not above the last accepted one",
            ("stale_nonce", _) => "the request nonce is not the current one",
            ("unsupported", _) => "the module does not seal, so it takes no handoff",
            ("not_ready", _) => {
                "the provider has no active console credential, or the module's event view is not current"
            }
            ("too_large", _) => "the request body exceeds 64 KiB",
            ("attestation_unavailable", _) => "the module could not obtain its attestation report",
            ("internal", _) => "the module failed internally",
            _ => "the request failed",
        }
    }
}
impl From<tee_miner::core::ApiError> for Error {
    fn from(error: tee_miner::core::ApiError) -> Self {
        Self::new(error.status(), error.code())
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let mut error = json!({"code":self.code,"message":self.message()});
        // The step and IDs go into `metadata`, which an answer without them
        // omits (technical section 22.6).
        if let Some(step) = self.step {
            error["metadata"]["step"] = json!(step);
        }
        if let Some(id) = self.machine_id {
            error["metadata"]["machine_id"] = json!(id);
        }
        if let Some(id) = self.image_id {
            error["metadata"]["image_id"] = json!(id);
        }
        (self.status, Json(json!({ "error": error }))).into_response()
    }
}

#[cfg(test)]
#[path = "../../../tests/market_codes.rs"]
mod market_codes;

/// T §§8.1, 22.6: the metadata of a failed deployment is exactly its step and console IDs; an
/// error without them has no metadata.
#[cfg(test)]
#[tokio::test]
async fn t8_1_the_metadata_of_a_deployment_is_its_step_and_ids() {
    let error = Error::internal;
    let failed = Error {
        step: Some("certify"),
        machine_id: Some("123".into()),
        image_id: Some("456".into()),
        ..error()
    };
    let ids = json!({"step":"certify","machine_id":"123","image_id":"456"});
    for (error, metadata) in [(failed, Some(ids)), (error(), None)] {
        let body = error.into_response().into_body();
        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(answer["error"].get("metadata"), metadata.as_ref());
    }
}

#[cfg(test)]
#[test]
fn every_code_the_module_answers_is_in_market_3_2_with_its_own_message() {
    // The module's own codes and those of the `tee_miner::core` answers it
    // relays; core also relays `malformed`, `bad_secret`, `unsupported` and
    // `attestation_unavailable` through the miner's constructors.
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut codes = market_codes::constructed(&[
        &manifest.join("src"),
        &manifest.join("../tee-miner/src/core.rs"),
    ]);
    codes.extend(
        [
            (400, "malformed"),
            (400, "bad_secret"),
            (409, "unsupported"),
            (503, "attestation_unavailable"),
        ]
        .map(|(status, name)| (status, name.to_owned())),
    );
    let canon = market_codes::canon("module");
    for code in &codes {
        assert!(canon.contains(code), "{code:?} is not in market 3.2");
    }
    let steps = [
        None,
        Some("request"),
        Some("order"),
        Some("upload"),
        Some("start"),
        Some("certify"),
        Some("stop"),
    ];
    let unknown = "unknown_code";
    let fallback = Error::new(StatusCode::BAD_REQUEST, unknown).message();
    // T §8.2: "`message` is a short English description of what failed, readable by a person":
    // words in ASCII, and no text of another code.
    let names: std::collections::BTreeSet<_> = codes.iter().map(|(_, code)| code).collect();
    let mut told = std::collections::BTreeSet::new();
    for code in names {
        let code: &'static str = Box::leak(code.clone().into_boxed_str());
        for step in steps {
            let message = Error {
                step,
                ..Error::new(StatusCode::BAD_REQUEST, code)
            }
            .message();
            assert_ne!(message, code);
            assert_ne!(message, fallback, "{code} at {step:?}");
            assert!(message.is_ascii() && message.contains(' '), "{code}");
            assert!(message.starts_with(|c: char| c.is_ascii_alphabetic()));
            if step.is_none() {
                assert!(told.insert(message), "{code} has the text of another code");
            }
        }
    }
}
