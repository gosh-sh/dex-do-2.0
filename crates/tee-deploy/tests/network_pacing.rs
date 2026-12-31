//! `TEE_Market.md` introduction: the module reads its event view once per block production time
//! of the network. A TLS server with fixed answers stands in for the Block Manager.

use async_trait::async_trait;
use axum::{extract::State, routing::post, Json, Router};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tee_deploy::{
    network::NetworkDeploymentChain,
    nitro::Relays,
    orders::{ChainInputs, DeploymentChain, PackageIds},
    Deployment, DeploymentInputs, MinerAttestation, MinerTransport, Release,
};
use tee_miner::Attestor;
use tee_miner_provider_api::Origins;
use tee_seller::network::{BookArtifacts, NetworkChain, Settings};
use tokio::net::{TcpListener, TcpStream};

struct NotReached;

#[async_trait]
impl Attestor for NotReached {
    async fn attest(&self, _: [u8; 64]) -> Result<Vec<u8>, String> {
        unreachable!("the module asked for a document")
    }
}

#[async_trait]
impl MinerTransport for NotReached {
    async fn attest(&self, _: SocketAddr, _: [u8; 32]) -> Result<MinerAttestation, String> {
        unreachable!("the module called a miner")
    }
    async fn daughter_boot(
        &self,
        _: SocketAddr,
        _: [u8; 32],
        _: &SigningKey,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        unreachable!("the module called a daughter")
    }
}

/// When each request for the newest block came, and the delay of its answer.
#[derive(Default)]
struct BlockManager {
    starts: Mutex<Vec<Instant>>,
    slow: Mutex<Duration>,
}

async fn graphql(
    State(state): State<Arc<BlockManager>>,
    Json(request): Json<Value>,
) -> Json<Value> {
    let answer = if request["query"]
        .as_str()
        .unwrap()
        .contains("blocks(last: 1)")
    {
        state.starts.lock().unwrap().push(Instant::now());
        let slow = *state.slow.lock().unwrap();
        tokio::time::sleep(slow).await;
        json!({"blocks":{"edges":[{"node":{"height":7,"gen_utime":1_800_000_000}}]}})
    } else {
        json!({"avm_events":{"edges":[],"pageInfo":{"hasNextPage":false,"endCursor":null}}})
    };
    Json(json!({"data":{"blockchain":answer}}))
}

struct Tls(TcpListener, tokio_rustls::TlsAcceptor);
impl axum::serve::Listener for Tls {
    type Io = tokio_rustls::server::TlsStream<TcpStream>;
    type Addr = SocketAddr;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (tcp, address) = self.0.accept().await.unwrap();
        (self.1.accept(tcp).await.unwrap(), address)
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

/// The origin of a TLS server of `state` and the root that certifies it.
async fn block_manager(state: Arc<BlockManager>) -> (String, Vec<u8>) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca.self_signed(&ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&key, &ca, &ca_key)
        .unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], key.into())
        .unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", tcp.local_addr().unwrap());
    let router = Router::new()
        .route("/graphql", post(graphql))
        .with_state(state);
    let listener = Tls(tcp, Arc::new(config).into());
    tokio::spawn(async move { axum::serve(listener, router).await });
    (origin, ca.der().to_vec())
}

fn module() -> Arc<Deployment> {
    let image = b"synthetic miner release".to_vec();
    let release_id: [u8; 32] = Sha256::digest(&image).into();
    let mut policy: Value = serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31/policy-uki2-approved.json"
    ))
    .unwrap();
    policy["snp"]["uki"][0]["release_id"] = json!(hex::encode(release_id));
    let profiles = json!({"v":1,"profiles":{"vpsbg":{"plugin":"vpsbg",
        "origins":{"api":"https://api.vpsbg.eu"},
        "params":{"plan":{"name":"test-miner","plan":"vps-test","billing_cycle":"1","image_id":1}}}}});
    Deployment::new(
        DeploymentInputs {
            profiles_json: serde_json::to_vec(&profiles).unwrap(),
            releases: vec![Release { release_id, image }],
            daughters: vec![],
            policy: serde_json::from_value(policy).unwrap(),
            collateral: vec![],
            module_release_id: [0x71; 32],
            verifier_executables: vec![],
        },
        vec![Box::new(tee_deploy_vpsbg::Vpsbg)],
        Arc::new(NotReached),
        Arc::new(NotReached),
        Origins::new,
    )
    .unwrap()
}

/// "a read of its events once per block production time of the network" while a sent answer awaits
/// its effect: with 300 ms the second
/// read starts not before 300 ms after the first, and at once after a read that took 600 ms.
#[tokio::test]
async fn the_module_reads_its_view_once_per_block_production_time() {
    const PRODUCTION: Duration = Duration::from_millis(300);
    let state = Arc::new(BlockManager::default());
    let (origin, root) = block_manager(state.clone()).await;
    let packages = PackageIds::fresh([0x88; 352]);
    let settings = Settings {
        block_managers: vec![origin],
        roots: vec![root],
        block_production_ms: 300,
        nodes: vec!["https://node.invalid".into()],
        sdk: PathBuf::new(),
        wasmtime_profile: PathBuf::new(),
        network_id: None,
        wallet_acab: PathBuf::new(),
        key_dir: PathBuf::new(),
        gosh: [0x77; 32],
        packages,
        book: BookArtifacts {
            wasm: PathBuf::new(),
            acab: PathBuf::new(),
            descriptor: PathBuf::new(),
        },
        verifiers: Vec::new(),
    };
    let reader = NetworkChain::new(settings.clone(), &[], &[]).unwrap();
    let inputs = ChainInputs {
        nitro_verifier: [0x61; 64],
        code_store: [0x62; 64],
        package_ids: packages,
    };
    let relays = Relays::enclave();
    let chain = NetworkDeploymentChain::new(reader, inputs, module(), &settings, &relays).unwrap();

    // An answer on its way: an idle module reads every five seconds.
    chain.waiting_for_effect(true);
    let started = Instant::now();
    chain.snapshot().await.unwrap();
    chain.next_event().await.unwrap();
    *state.slow.lock().unwrap() = 2 * PRODUCTION;
    let snapshot = chain.snapshot().await.unwrap();
    assert_eq!(snapshot.block_height, 7);
    let ended = Instant::now();
    chain.next_event().await.unwrap();
    assert!(ended.elapsed() < PRODUCTION, "at once after a longer read");
    let second = state.starts.lock().unwrap()[1];
    let apart = second - started;
    assert!((PRODUCTION..2 * PRODUCTION).contains(&apart), "{apart:?}");
}
