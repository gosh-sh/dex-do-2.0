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
#[allow(dead_code, clippy::all)]
#[rustfmt::skip]
mod event_log_capnp;
pub mod network;
pub mod nitro;
pub mod orders;
/// K4: the one shared parser of the seller program.
#[path = "../../tee-seller/src/policy_opening.rs"]
pub mod policy_opening;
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
use futures_util::StreamExt;
use rand_core::{OsRng, RngCore};
use sandbox_records::Record;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tee_miner::{
    core::{Core, CredentialTarget, OwnerBindingRequest, SecretInput},
    Attestor,
};
use tee_miner_provider_api::{ConsolePlugin, Machine, Origins, PluginError, Profile, Session};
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

/// Trusted construction-time capability. Implementations authenticate HTTPS
/// for the exact supplied IP and return that response connection's certificate.
/// Runtime requests cannot install an implementation or its trust policy.
#[async_trait]
pub trait MinerTransport: Send + Sync {
    async fn attest(&self, address: &str, nonce: [u8; 32]) -> Result<MinerAttestation, String>;

    /// `POST /v1/sandbox/attest` `{stage:"boot",challenge}` on the daughter's port 8700
    /// (GOSH Sandbox Interfaces §§2, 4.2): the response body and that response connection's
    /// leaf DER.
    async fn daughter_boot(
        &self,
        address: &str,
        challenge: [u8; 32],
    ) -> Result<(Vec<u8>, Vec<u8>), String>;
}

const INVALID_CONNECTED_RESPONSE: &str = "invalid connected miner response";
/// The largest `/v1/attest` body and the largest miner leaf certificate the
/// module accepts (technical section 22.1); it reads no more of a larger one.
const MAX_CONNECTED_RESPONSE_BYTES: usize = 64 * 1024;

pub struct HttpsMinerTransport {
    client: reqwest::Client,
    port: u16,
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
            sink.record(stage, nonce, value());
        }
    }
    #[cfg(test)]
    fn with_roots(roots: rustls::RootCertStore, port: u16) -> Result<Self, String> {
        Self::with_tls(
            tls13()?.with_root_certificates(roots).with_no_client_auth(),
            port,
            None,
        )
    }

    /// The same checks with every connection made to the byte relay at
    /// `socket`, which carries it to the miner (technical section 22).
    pub fn through(roots: rustls::RootCertStore, socket: &Path) -> Result<Self, String> {
        Self::with_tls(
            tls13()?.with_root_certificates(roots).with_no_client_auth(),
            8700,
            Some(socket),
        )
    }

    /// Applies this transport's fixed TLS and HTTP restrictions to `tls`.
    fn with_tls(
        mut tls: rustls::ClientConfig,
        port: u16,
        socket: Option<&Path>,
    ) -> Result<Self, String> {
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        tls.resumption = rustls::client::Resumption::disabled();
        tls.enable_early_data = false;
        let mut builder = reqwest::Client::builder()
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
        if let Some(socket) = socket {
            builder = builder.unix_socket(socket);
        }
        let client = builder
            .build()
            .map_err(|_| "cannot initialize miner HTTPS transport")?;
        Ok(Self {
            client,
            port,
            #[cfg(any(test, feature = "test-certificates"))]
            diagnostics: None,
        })
    }

    #[cfg(test)]
    fn new_for_test(roots: Vec<Vec<u8>>, port: u16) -> Result<Self, String> {
        let mut store = rustls::RootCertStore::empty();
        for der in roots {
            store
                .add(rustls::pki_types::CertificateDer::from(der))
                .map_err(|_| "invalid test TLS root")?;
        }
        Self::with_roots(store, port)
    }
}

/// A TLS 1.3-only client configuration over the ring provider.
fn tls13() -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, String> {
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "cannot configure miner TLS".to_owned())
}

#[async_trait]
impl MinerTransport for HttpsMinerTransport {
    async fn attest(&self, address: &str, nonce: [u8; 32]) -> Result<MinerAttestation, String> {
        let ip: IpAddr = address
            .parse()
            .map_err(|_| "invalid miner address".to_owned())?;
        let endpoint = format!("https://{}/v1/attest", SocketAddr::new(ip, self.port));
        let response = self
            .client
            .post(endpoint)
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
                INVALID_CONNECTED_RESPONSE.to_owned()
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
        address: &str,
        challenge: [u8; 32],
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        let ip: IpAddr = address
            .parse()
            .map_err(|_| "invalid daughter address".to_owned())?;
        let endpoint = format!(
            "https://{}/v1/sandbox/attest",
            SocketAddr::new(ip, DAUGHTER_PORT)
        );
        let response = self
            .client
            .post(endpoint)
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
            let chunk = chunk.map_err(|_| INVALID_CONNECTED_RESPONSE.to_owned())?;
            if chunk.len() > MAX_CONNECTED_RESPONSE_BYTES - body.len() {
                return Err(INVALID_CONNECTED_RESPONSE.to_owned());
            }
            body.extend_from_slice(&chunk);
        }
        Ok((body, peer_certificate))
    }
}

/// The daughter's HTTPS port (GOSH Sandbox Interfaces §2).
const DAUGHTER_PORT: u16 = 8700;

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
    transport: Arc<dyn MinerTransport>,
    request_nonce: std::sync::Mutex<RequestNonce>,
    /// Serializes a credential activation with storing its tenant digest.
    activation: tokio::sync::Mutex<()>,
    #[cfg(any(test, feature = "test-certificates"))]
    diagnostics: RwLock<Option<diagnostics::Diagnostics>>,
    /// Test builds: the module runs on a network, where `orders::MACHINE_INTERVAL` bounds every
    /// provider and the terms of its daughters.
    #[cfg(feature = "test-certificates")]
    on_network: std::sync::atomic::AtomicBool,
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
    #[cfg(test)]
    controls: Option<TestControls>,
}

#[cfg(test)]
struct TestOptions {
    origins_client: reqwest::Client,
    nonces: Vec<[u8; 32]>,
    now_seconds: u64,
    first_try: Duration,
    poll_interval: Duration,
}
#[cfg(test)]
struct TestControls {
    nonces: std::sync::Mutex<std::collections::VecDeque<[u8; 32]>>,
    now_seconds: u64,
    first_try: Duration,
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
            first_try: options.first_try,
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
        if releases.is_empty() {
            return Err("missing packaged miner releases".to_owned());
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
            daughters,
            daughter_profiles,
            policy: inputs.policy,
            collateral: inputs.collateral,
            snp_vcek,
            module_release_id: inputs.module_release_id,
            verifier_openings,
            transport,
            request_nonce: std::sync::Mutex::new(RequestNonce::fresh()),
            activation: tokio::sync::Mutex::new(()),
            #[cfg(any(test, feature = "test-certificates"))]
            diagnostics: RwLock::new(None),
            #[cfg(feature = "test-certificates")]
            on_network: false.into(),
            orders: tokio::sync::Mutex::new(orders::OrderState::default()),
            orders_changed: tokio::sync::Notify::new(),
            view_changed: tokio::sync::Notify::new(),
            order_worker: std::sync::Mutex::new(orders::WorkerStatus::default()),
            event_view: std::sync::Mutex::new(orders::EventView::default()),
            rechecks: std::sync::Mutex::new(Vec::new()),
            wallet_deploy: std::sync::OnceLock::new(),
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
            return controls.now_seconds;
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

    /// The first try of the miner on a started machine comes 90 s after its
    /// start (technical section 22).
    fn first_try(&self) -> Duration {
        #[cfg(test)]
        if let Some(controls) = &self.controls {
            return controls.first_try;
        }
        Duration::from_secs(90)
    }

    /// The readiness wait tries the miner and inspects the machine every five
    /// minutes (technical section 22).
    fn poll_interval(&self) -> Duration {
        #[cfg(test)]
        if let Some(controls) = &self.controls {
            return controls.poll_interval;
        }
        Duration::from_secs(300)
    }

    #[cfg(any(test, feature = "test-certificates"))]
    fn diagnostic(&self, stage: &'static str, nonce: [u8; 32], fields: impl FnOnce() -> Value) {
        if let Ok(sink) = self.diagnostics.read() {
            if let Some(sink) = &*sink {
                sink.record(stage, nonce, fields());
            }
        }
    }

    async fn certify(
        &self,
        provider: &str,
        session: &Session,
        machine: Machine,
        expected_release: Option<[u8; 32]>,
    ) -> Result<Value, Error> {
        #[cfg(any(test, feature = "test-certificates"))]
        let diagnostic = self.diagnostics.read().ok().and_then(|value| value.clone());
        let result = self
            .certify_inner(provider, session, machine, expected_release)
            .await;
        #[cfg(any(test, feature = "test-certificates"))]
        if let Some(diagnostic) = diagnostic {
            diagnostic.flush().await;
        }
        result
    }

    async fn certify_inner(
        &self,
        provider: &str,
        session: &Session,
        machine: Machine,
        expected_release: Option<[u8; 32]>,
    ) -> Result<Value, Error> {
        if machine.machine_id.is_empty()
            || machine.machine_id.len() > 255
            || machine.address.parse::<IpAddr>().is_err()
        {
            return Err(Error::provider());
        }
        // Technical section 22: the console reporting the machine not running
        // ends the wait with `provider_error`; nothing else does.
        if !machine.running {
            return Err(Error::provider());
        }
        let console = self.providers.get(provider).ok_or_else(Error::not_found)?;
        loop {
            // Each round tries the miner with a fresh challenge; the next
            // round, five minutes on, bounds it (technical section 22.1).
            let deadline = tokio::time::Instant::now() + self.poll_interval();
            let nonce = self.challenge();
            let evidence =
                tokio::time::timeout_at(deadline, self.transport.attest(&machine.address, nonce))
                    .await
                    .unwrap_or_else(|_| Err("miner did not answer".to_owned()));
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
                    let collateral = resolver
                        .resolve(
                            evidence,
                            supplied,
                            &self.policy,
                            deadline,
                            #[cfg(any(test, feature = "test-certificates"))]
                            self.diagnostics.read().ok().and_then(|value| value.clone()),
                            #[cfg(any(test, feature = "test-certificates"))]
                            nonce,
                        )
                        .await?;
                    now_seconds = self.now_seconds();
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
                let binding_now_seconds = self.now_seconds();
                let binding = verify_tls_binding(
                    evidence,
                    &verified,
                    &connection.peer_certificate,
                    machine.address.parse().map_err(|_| Error::provider())?,
                    binding_now_seconds,
                );
                #[cfg(any(test, feature = "test-certificates"))]
                self.diagnostic(
                    "tls_binding",
                    nonce,
                    || json!({"result":if binding.is_ok() {"ok"} else {"rejected"},"now_seconds":binding_now_seconds}),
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
            if let Ok(current) = console
                .plugin
                .inspect(&console.net, session, &machine.machine_id)
                .await
            {
                if !current.running {
                    return Err(Error::provider());
                }
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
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
    /// the live IP certificate check and the GOSH Sandbox §3 Boot proof at
    /// `/v1/sandbox/attest` on the same connection with a fresh Boot challenge, then
    /// DeployCert. Returns the certified answer and the checked Boot's SHA-256.
    async fn certify_daughter(
        &self,
        provider: &str,
        session: &Session,
        machine: Machine,
        expected: &daughter::Expected,
    ) -> Result<(Value, [u8; 32]), Error> {
        if machine.machine_id.is_empty()
            || machine.machine_id.len() > 255
            || machine.address.parse::<IpAddr>().ok() != Some(expected.ip)
            || !machine.running
        {
            return Err(Error::provider());
        }
        let console = self.providers.get(provider).ok_or_else(Error::not_found)?;
        let (_, policy) = self
            .daughters
            .get(&expected.release_id)
            .ok_or_else(Error::mismatch)?;
        loop {
            let deadline = tokio::time::Instant::now() + self.poll_interval();
            let challenge = self.challenge();
            let response = tokio::time::timeout_at(
                deadline,
                self.transport.daughter_boot(&machine.address, challenge),
            )
            .await
            .unwrap_or_else(|_| Err("daughter did not answer".to_owned()));
            match response {
                Err(error) if error == INVALID_CONNECTED_RESPONSE => return Err(Error::provider()),
                Err(_) => {}
                Ok((body, leaf)) => {
                    let spki = leaf_spki_sha256(&leaf, expected.ip, self.now_seconds())?;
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
                                    VerifyError::MeasurementRejected | VerifyError::ReleaseRejected,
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
                            Error::provider()
                        }
                    })?;
                    let verified = verified.ok_or_else(Error::internal)?;
                    let answer = self.certified(provider, &machine, &verified.hw_identity)?;
                    return Ok((answer, opening.record.sha256()));
                }
            }
            if let Ok(current) = console
                .plugin
                .inspect(&console.net, session, &machine.machine_id)
                .await
            {
                if !current.running {
                    return Err(Error::provider());
                }
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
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

fn verify_tls_binding(
    evidence: &EvidenceEnvelope,
    verified: &tee_miner_verifier::VerifiedTee,
    peer_certificate: &[u8],
    expected_ip: IpAddr,
    now_seconds: u64,
) -> Result<(), Error> {
    let hash = attested_tls_hash(evidence, verified)?;
    if leaf_spki_sha256(peer_certificate, expected_ip, now_seconds)? != hash {
        return Err(Error::provider());
    }
    Ok(())
}

/// The SPKI digest of the connection's leaf after the section 22.1 live IP certificate
/// check: one DER certificate, valid at `now_seconds`, for server authentication, naming
/// `expected_ip`.
fn leaf_spki_sha256(
    peer_certificate: &[u8],
    expected_ip: IpAddr,
    now_seconds: u64,
) -> Result<[u8; 32], Error> {
    if peer_certificate.len() > MAX_CONNECTED_RESPONSE_BYTES {
        return Err(Error::provider());
    }
    let (remaining, leaf) =
        x509_parser::parse_x509_certificate(peer_certificate).map_err(|_| Error::provider())?;
    if !remaining.is_empty() {
        return Err(Error::provider());
    }
    let before = leaf.validity().not_before.timestamp();
    let after = leaf.validity().not_after.timestamp();
    let now: i64 = now_seconds.try_into().map_err(|_| Error::provider())?;
    if now < before || now >= after || before >= after {
        return Err(Error::provider());
    }
    if !leaf
        .extended_key_usage()
        .map_err(|_| Error::provider())?
        .is_some_and(|usage| usage.value.server_auth)
    {
        return Err(Error::provider());
    }
    let expected = match expected_ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    let san = leaf
        .subject_alternative_name()
        .map_err(|_| Error::provider())?
        .ok_or_else(Error::provider)?;
    if !san.value.general_names.iter().any(|name| matches!(name, x509_parser::extensions::GeneralName::IPAddress(bytes) if *bytes == expected.as_slice())) {
        return Err(Error::provider());
    }
    Ok(Sha256::digest(leaf.public_key().raw).into())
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
    let _activation = module.activation.lock().await;
    let provider = module.providers.get(&input.target);
    let activated = std::sync::Mutex::new(None);
    let activated_tenant = &activated;
    let target = provider.map(|p| CredentialTarget {
        id: &p.profile.id,
        session: &p.session,
    });
    let result = module
        .core
        .accept_provider_credential(input, target, |credential| async move {
            let provider = provider.expect("core validated the provider target");
            let (session, tenant) = provider
                .plugin
                .activate(&provider.net, &provider.profile, credential)
                .await?;
            *activated_tenant.lock().unwrap_or_else(|e| e.into_inner()) = tenant;
            Ok(session)
        })
        .await
        .map_err(Error::from)?;
    // The core installed the activated session; its digest is stored with exactly that
    // session. A failed activation returned above and keeps the previous pair.
    if let Some(provider) = provider {
        let session = provider
            .session
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let tenant = activated.into_inner().unwrap_or_else(|e| e.into_inner());
        *provider.tenant.write().unwrap_or_else(|e| e.into_inner()) = session.zip(tenant);
    }
    module.orders_changed.notify_one();
    Ok(Json(result))
}
async fn recheck(
    State(module): State<Arc<Deployment>>,
    request: Request<Body>,
) -> Result<Json<Value>, Error> {
    let input: RecheckInput = read_json(authorized(&module, "/v1/recheck", request).await?).await?;
    let (provider, session) = module.provider(&input.provider)?;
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
            ip: machine.address.parse().map_err(|_| Error::provider())?,
            machine_id_sha256: Sha256::digest(input.machine_id.as_bytes()).into(),
        };
        let (certified, boot) = module
            .certify_daughter(&input.provider, &session, machine, &expected)
            .await?;
        module.queue_daughter_recheck(&facts, &certified, image_id, boot)?;
        return Ok(Json(certified));
    }
    // The certificate goes to the wallet of the order that delivered the machine.
    let wallet = module
        .delivered_to(&input.provider, &input.machine_id)
        .ok_or_else(Error::not_found)?;
    let machine = provider
        .plugin
        .inspect(&provider.net, &session, &input.machine_id)
        .await
        .map_err(Error::plugin)?;
    // A recheck certifies only a machine whose console names its boot image
    // (technical section 22, `POST /v1/recheck`).
    if machine.machine_id != input.machine_id
        || machine.image_id.as_deref().is_none_or(str::is_empty)
    {
        return Err(Error::provider());
    }
    let image_id = machine.image_id.clone().unwrap_or_default();
    let certified = module
        .certify(&input.provider, &session, machine, None)
        .await?;
    module.queue_recheck(wallet, &certified, input.machine_id, image_id)?;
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
            PluginError::BadRequest(_) => {
                Self::new(StatusCode::UNPROCESSABLE_ENTITY, "rejected_by_plugin")
            }
            PluginError::Timeout => Self::timeout(),
            PluginError::Provider(_) | PluginError::Transport(_) => Self::provider(),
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
    for (_, code) in &codes {
        let code: &'static str = Box::leak(code.clone().into_boxed_str());
        for step in steps {
            let message = Error {
                step,
                ..Error::new(StatusCode::BAD_REQUEST, code)
            }
            .message();
            assert_ne!(message, code);
            assert_ne!(message, fallback, "{code} at {step:?}");
        }
    }
}
