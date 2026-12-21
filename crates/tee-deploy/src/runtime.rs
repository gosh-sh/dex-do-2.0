//! Nitro Enclave startup with immutable, build-time packaged inputs
//! (technical section 22).

#[cfg(feature = "test-certificates")]
use crate::local_stand::LocalStandChain;
use crate::orders::{ChainInputs, DeploymentChain};
use crate::{certificate::decode_hex, nitro, Deployment, DeploymentInputs, Release};
use async_trait::async_trait;
use aws_nitro_enclaves_nsm_api::{
    api::{Request, Response},
    driver,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_bytes::ByteBuf;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tee_miner::Attestor;
use tee_miner_provider_api::ConsolePlugin;
use tee_miner_verifier::{Collateral, VerificationPolicy};
use tokio::sync::Mutex;
use tokio_vsock::{VsockAddr, VsockListener, VMADDR_CID_ANY};

pub fn default_attestor() -> NitroAttestor {
    NitroAttestor::default()
}

#[cfg(test)]
type NsmDevice = dyn Fn(Request) -> Response + Send + Sync;

/// The module's AWS Nitro Secure Module at `/dev/nsm`: one attestation
/// document per challenge, and the image's PCR0 for the module release ID.
#[derive(Default)]
pub struct NitroAttestor {
    lock: Arc<Mutex<()>>,
    #[cfg(test)]
    device: Option<Arc<NsmDevice>>,
}

#[cfg(test)]
impl NitroAttestor {
    pub(crate) fn new_for_test(
        device: impl Fn(Request) -> Response + Send + Sync + 'static,
    ) -> Self {
        Self {
            device: Some(Arc::new(device)),
            ..Self::default()
        }
    }
}

const NITRO_UNAVAILABLE: &str = "nitro attestation unavailable";

#[async_trait]
impl Attestor for NitroAttestor {
    /// A Nitro document has no 64-byte report-data field; see `attest_manifest`.
    async fn attest(&self, _report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        Err(NITRO_UNAVAILABLE.to_owned())
    }

    /// Requests a document with the raw manifest hash as `user_data`, the
    /// caller's nonce as `nonce` and the raw `kem` key as `public_key`, and
    /// returns its exact COSE_Sign1 bytes.
    async fn attest_manifest(
        &self,
        nonce: [u8; 32],
        manifest_hash: [u8; 32],
        kem: [u8; 32],
    ) -> Result<Vec<u8>, String> {
        document(
            self.request(Request::Attestation {
                user_data: Some(ByteBuf::from(manifest_hash.to_vec())),
                nonce: Some(ByteBuf::from(nonce.to_vec())),
                public_key: Some(ByteBuf::from(kem.to_vec())),
            })
            .await?,
        )
    }
}

impl NitroAttestor {
    /// The module's release ID: SHA-256 of the image's 48-byte PCR0, which the
    /// hypervisor measured and locked before the module started.
    async fn module_release_id(&self) -> Result<[u8; 32], String> {
        match self.request(Request::DescribePCR { index: 0 }).await {
            Ok(Response::DescribePCR { lock: true, data }) if data.len() == 48 => {
                Ok(Sha256::digest(&data).into())
            }
            _ => Err("cannot read the image PCR0".to_owned()),
        }
    }

    /// One NSM request; device calls never overlap.
    async fn request(&self, request: Request) -> Result<Response, String> {
        let guard = self.lock.clone().lock_owned().await;
        #[cfg(test)]
        let device = self.device.clone();
        tokio::task::spawn_blocking(move || {
            // A timed-out request cannot cancel an ioctl. Keep serialization
            // until the blocking call returns, even if its caller has left.
            let _guard = guard;
            #[cfg(test)]
            if let Some(device) = device {
                return Ok(device(request));
            }
            let descriptor = driver::nsm_init();
            if descriptor < 0 {
                return Err(NITRO_UNAVAILABLE.to_owned());
            }
            let response = driver::nsm_process_request(descriptor, request);
            driver::nsm_exit(descriptor);
            Ok(response)
        })
        .await
        .map_err(|_| NITRO_UNAVAILABLE.to_owned())?
    }
}

fn document(response: Response) -> Result<Vec<u8>, String> {
    match response {
        Response::Attestation { document } if !document.is_empty() => Ok(document),
        _ => Err(NITRO_UNAVAILABLE.to_owned()),
    }
}

pub fn plugins() -> Vec<Box<dyn ConsolePlugin>> {
    vec![Box::new(tee_deploy_vpsbg::Vpsbg)]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    profiles: Value,
    releases: Vec<PackagedRelease>,
    policy: VerificationPolicy,
    collateral: Vec<Collateral>,
    /// K4, T §15: the base64 of each exact public verifier executable.
    #[serde(default)]
    verifier_executables: Vec<String>,
    /// GOSH Sandbox Extensions X14: each packaged daughter release, sorted unique by release.
    #[serde(default)]
    daughters: Vec<PackagedDaughter>,
    #[cfg(any(test, feature = "test-certificates"))]
    local_stand: Option<PackagedStand>,
    #[cfg(not(any(test, feature = "test-certificates")))]
    #[serde(rename = "local_stand")]
    _local_stand: Option<serde::de::IgnoredAny>,
    /// Market introduction, D1: the network inputs of the module, the seller program's
    /// `network.json` record (technical section 3.5), which name the Block Manager by its HTTPS
    /// origin with its trust roots.
    #[serde(default)]
    network: Option<Value>,
    /// K1, D2: the committed code of the standard wallet, with which the module makes the signed
    /// deploy of its own wallet; needed with `network`.
    #[serde(default)]
    wallet_code: Option<PackagedCode>,
}

/// The BLAKE3 hashes of a contract's published WASM module and descriptor.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackagedCode {
    code_hash: String,
    descriptor_hash: String,
}

/// The image directory of the SDK files that the network inputs name (technical section 3.5),
/// and the memory-only directory of the key files of each call (section 16, item 1).
const IMAGE: &str = "/etc/tee-deploy";
const KEYS: &str = "/run/tee-deploy/keys";

/// D1: the module's chain from the packaged network inputs: the Block Manager reads go through
/// `relays` with TLS ending in the module and every followed event is proved (market 3.1).
pub(crate) fn network_chain(
    bytes: &[u8],
    module: Arc<Deployment>,
    relays: &nitro::Relays,
) -> Result<(crate::network::NetworkDeploymentChain, ChainInputs), String> {
    network_chain_proved_by(bytes, module, relays, None)
}

/// `network_chain`, with `proof` in place of the release's AVM SDK proof check when given.
pub(crate) fn network_chain_proved_by(
    bytes: &[u8],
    module: Arc<Deployment>,
    relays: &nitro::Relays,
    proof: Option<Arc<dyn tee_seller::network::EventProof>>,
) -> Result<(crate::network::NetworkDeploymentChain, ChainInputs), String> {
    use tee_seller::{k1, network::NetworkChain, network::Start};
    let bundle: Bundle = serde_json::from_slice(bytes).map_err(|_| "invalid packaged bundle")?;
    let network = bundle.network.ok_or("missing packaged network inputs")?;
    let json = serde_json::to_vec(&network).map_err(|_| "invalid packaged network inputs")?;
    let start = Start::read(
        &json,
        std::path::Path::new(IMAGE),
        std::path::Path::new(KEYS),
    )?;
    let settings = start.settings;
    let inputs = ChainInputs {
        nitro_verifier: k1::nitro_verifier(&settings.packages, &settings.gosh),
        code_store: k1::code_store(&settings.packages, &settings.gosh),
        package_ids: settings.packages,
    };
    let client = relays.block_manager_client(&settings.block_manager, &settings.roots)?;
    let proof: Arc<dyn tee_seller::network::EventProof> = match proof {
        Some(proof) => proof,
        None => start.proof,
    };
    let reader = NetworkChain::new(settings.clone(), &[], &[], proof)?.with_client(client);
    let daughters = packaged_daughters(&bundle.daughters)?;
    let code = bundle.wallet_code.ok_or("missing packaged wallet code")?;
    let hash = |text: &str| {
        crate::certificate::decode_hex::<32>(text).map_err(|_| "invalid packaged wallet code")
    };
    let wallet_deploy = crate::network::WalletDeploy::new(
        &module.core.signing_pubkey(),
        &inputs,
        &settings,
        reader.fuel_fee_shells(),
        &hash(&code.code_hash)?,
        &hash(&code.descriptor_hash)?,
    )?;
    let _ = module.wallet_deploy.set(wallet_deploy);
    let chain = crate::network::NetworkDeploymentChain::new(
        reader,
        inputs.clone(),
        module,
        &settings,
        relays,
    )?
    .with_daughters(daughters);
    Ok((chain, inputs))
}

#[cfg(any(test, feature = "test-certificates"))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackagedStand {
    endpoint: String,
    nitro_verifier: String,
    code_store: String,
    package_ids: String,
    #[serde(default)]
    purchase_new_server: bool,
}

#[cfg(any(test, feature = "test-certificates"))]
pub(crate) struct StandConfig {
    pub(crate) endpoint: String,
    pub(crate) inputs: ChainInputs,
    pub(crate) purchase_new_server: bool,
}

#[cfg(any(test, feature = "test-certificates"))]
impl StandConfig {
    pub(crate) fn destination(&self) -> &str {
        // Validated during bundle parsing; exactly one parent loopback origin.
        &self.endpoint[7..]
    }
}

/// Test builds: the packaged stand, or `None` for the release's network chain; the bundle has
/// exactly one of `local_stand` and `network`.
#[cfg(any(test, feature = "test-certificates"))]
pub(crate) fn test_stand(bytes: &[u8]) -> Result<Option<StandConfig>, String> {
    let bundle: Bundle = serde_json::from_slice(bytes).map_err(|_| "invalid packaged bundle")?;
    match (bundle.local_stand, bundle.network) {
        (Some(_), None) => stand_config(bytes).map(Some),
        (None, Some(_)) => Ok(None),
        _ => Err("a test bundle needs exactly one of local_stand and network".into()),
    }
}

#[cfg(any(test, feature = "test-certificates"))]
pub(crate) fn stand_config(bytes: &[u8]) -> Result<StandConfig, String> {
    let bundle: Bundle = serde_json::from_slice(bytes).map_err(|_| "invalid packaged bundle")?;
    let stand = bundle.local_stand.ok_or("missing packaged local stand")?;
    let port = stand
        .endpoint
        .strip_prefix("http://127.0.0.1:")
        .and_then(|port| port.parse::<u16>().ok())
        .filter(|port| *port > 0)
        .ok_or("invalid packaged stand endpoint")?;
    if stand.endpoint != format!("http://127.0.0.1:{port}") {
        return Err("invalid packaged stand endpoint".into());
    }
    let package_ids = crate::orders::PackageIds::from_hex(&stand.package_ids)
        .ok_or("invalid packaged package ids")?;
    Ok(StandConfig {
        endpoint: stand.endpoint,
        purchase_new_server: stand.purchase_new_server,
        inputs: ChainInputs {
            nitro_verifier: decode_hex(&stand.nitro_verifier)
                .map_err(|_| "invalid packaged verifier address")?,
            code_store: decode_hex(&stand.code_store)
                .map_err(|_| "invalid packaged code store address")?,
            package_ids,
        },
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackagedRelease {
    release_id: String,
    image: String,
}

/// GOSH Sandbox Extensions X14: `{manifest:base64,artifact:base64}`, the exact canonical
/// DaughterManifest bytes and the exact launch artifact bytes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PackagedDaughter {
    manifest: String,
    artifact: String,
}

/// One standard padded base64 string that decodes canonically.
fn canonical_base64(text: &str) -> Option<Vec<u8>> {
    let bytes = STANDARD.decode(text).ok()?;
    (STANDARD.encode(&bytes) == text).then_some(bytes)
}

/// GOSH Sandbox Extensions X14: the packaged daughter releases, each with its decoded manifest,
/// the manifest's SHA-256 and its launch artifact. The artifact is the UKI whose hash is
/// `image_sha256` (SNP) or the compose whose hash is `compose_sha256` (TDX); release ids are
/// unique and sorted.
pub(crate) fn packaged_daughters(
    daughters: &[PackagedDaughter],
) -> Result<Vec<crate::PackagedManifest>, String> {
    use sandbox_records::{DaughterManifest, Launch, Record};
    let bad = || "invalid packaged daughter".to_owned();
    let mut out: Vec<crate::PackagedManifest> = Vec::new();
    for d in daughters {
        let manifest_bytes = canonical_base64(&d.manifest).ok_or_else(bad)?;
        let artifact = canonical_base64(&d.artifact).ok_or_else(bad)?;
        let manifest = DaughterManifest::from_canonical(&manifest_bytes).map_err(|_| bad())?;
        let artifact_sha256: [u8; 32] = Sha256::digest(&artifact).into();
        let launched = match &manifest.launch {
            Launch::Uki { image_sha256, .. } => image_sha256,
            Launch::Dstack { compose_sha256, .. } => compose_sha256,
        };
        if artifact.is_empty()
            || *launched != artifact_sha256
            || out
                .last()
                .is_some_and(|p| p.manifest.release_id >= manifest.release_id)
        {
            return Err(bad());
        }
        out.push(crate::PackagedManifest {
            manifest_sha256: Sha256::digest(&manifest_bytes).into(),
            manifest,
            artifact,
        });
    }
    Ok(out)
}

// Not inlined: ThinLTO would otherwise copy the embedded bundle into every
// module that imports this function.
#[inline(never)]
pub(crate) fn packaged_bundle() -> Result<&'static [u8], String> {
    #[cfg(tee_deploy_bundle)]
    {
        Ok(include_bytes!(concat!(env!("OUT_DIR"), "/bundle.json")))
    }
    #[cfg(not(tee_deploy_bundle))]
    {
        Err("missing packaged bundle".to_owned())
    }
}

/// The packaged bundle with the module's release ID, which no packaged input
/// supplies: `attestor` reads it from the image's PCR0.
pub(crate) async fn inputs(
    bytes: &[u8],
    attestor: &NitroAttestor,
) -> Result<DeploymentInputs, String> {
    let bundle: Bundle = serde_json::from_slice(bytes).map_err(|_| "invalid packaged bundle")?;
    let mut releases = Vec::new();
    for release in bundle.releases {
        let release_id =
            decode_hex(&release.release_id).map_err(|_| "invalid packaged release ID")?;
        let image = STANDARD
            .decode(&release.image)
            .map_err(|_| "invalid packaged image encoding")?;
        if STANDARD.encode(&image) != release.image {
            return Err("invalid packaged image encoding".to_owned());
        }
        releases.push(Release { release_id, image });
    }
    let mut verifier_executables = Vec::new();
    for wasm in bundle.verifier_executables {
        let bytes = STANDARD
            .decode(&wasm)
            .map_err(|_| "invalid packaged verifier encoding")?;
        if STANDARD.encode(&bytes) != wasm {
            return Err("invalid packaged verifier encoding".to_owned());
        }
        verifier_executables.push(bytes);
    }
    Ok(DeploymentInputs {
        profiles_json: serde_json::to_vec(&bundle.profiles)
            .map_err(|_| "invalid packaged profiles")?,
        releases,
        daughters: packaged_daughters(&bundle.daughters)?
            .into_iter()
            .map(crate::PackagedManifest::release)
            .collect(),
        policy: bundle.policy,
        collateral: bundle.collateral,
        module_release_id: attestor.module_release_id().await?,
        verifier_executables,
    })
}

/// Technical section 16, item 2: a panic prints only its status, to stdout. The default hook prints
/// the panic payload, which may carry data.
pub fn hide_panic_payloads() {
    std::panic::set_hook(Box::new(|_| println!("tee-deploy: status=500")));
}

/// Serves the operator API through the parent relay and runs the order worker on the network
/// (market D1); a test build whose bundle has `local_stand` runs it on the local stand instead.
pub async fn run() -> Result<(), String> {
    #[cfg(feature = "test-certificates")]
    let stand = match test_stand(packaged_bundle()?)? {
        Some(config) => Some((nitro::stand_client(&config)?, config)),
        None => None,
    };
    #[cfg(feature = "test-certificates")]
    let console_plugins: Vec<Box<dyn ConsolePlugin>> = match &stand {
        Some((client, config)) if config.purchase_new_server => {
            vec![Box::new(tee_deploy_vpsbg::GuardedVpsbg::new(
                client.clone(),
                config.endpoint.clone(),
            ))]
        }
        _ => plugins(),
    };
    #[cfg(not(feature = "test-certificates"))]
    let console_plugins = plugins();
    #[cfg(feature = "test-certificates")]
    let diagnostic = stand.as_ref().and_then(|(client, config)| {
        crate::diagnostics::Diagnostics::manual(
            client.clone(),
            config.endpoint.clone(),
            config.purchase_new_server,
        )
    });
    #[cfg(feature = "test-certificates")]
    let stand = stand.map(|(client, config)| {
        let chain = LocalStandChain::remote(client, config.endpoint, config.inputs.clone());
        (Arc::new(chain) as Arc<dyn DeploymentChain>, config.inputs)
    });
    #[cfg(not(feature = "test-certificates"))]
    let stand = None;
    let attestor = default_attestor();
    let inputs = inputs(packaged_bundle()?, &attestor).await?;
    let transport = nitro::NitroMinerTransport::new();
    #[cfg(feature = "test-certificates")]
    let transport = transport.with_diagnostics(diagnostic.clone());
    let module = Deployment::new(
        inputs,
        console_plugins,
        Arc::new(attestor),
        Arc::new(transport),
        nitro::origins,
    )?;
    #[cfg(feature = "test-certificates")]
    {
        *module.diagnostics.write().map_err(|_| "diagnostic lock")? = diagnostic;
        module
            .on_network
            .store(stand.is_none(), std::sync::atomic::Ordering::Relaxed);
    }
    let listener = VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, nitro::API_PORT.into()))
        .map_err(|_| "cannot bind deployment API")?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| "cannot register SIGTERM")?;
    let (chain, chain_inputs) = match stand {
        Some(stand) => stand,
        None => {
            let (chain, inputs) = network_chain(
                packaged_bundle()?,
                module.clone(),
                &nitro::Relays::enclave(),
            )?;
            (Arc::new(chain) as Arc<dyn DeploymentChain>, inputs)
        }
    };
    serve_orders(module, listener, chain, chain_inputs, async {
        let _ = sigterm.recv().await;
    })
    .await
}

/// Serves the operator API on `listener` and runs the order worker on `chain` until `shutdown`.
pub async fn serve_orders<L: axum::serve::Listener>(
    module: Arc<Deployment>,
    listener: L,
    chain: Arc<dyn DeploymentChain>,
    inputs: ChainInputs,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), String> {
    tokio::select! {
        _ = shutdown => Ok(()),
        result = module.clone().serve(listener) => Err(result.err().unwrap_or_else(|| "deployment API server stopped".into())),
        result = module.run_orders(chain, inputs) => Err(result.err().unwrap_or_else(|| "deployment order worker stopped".into())),
    }
}
