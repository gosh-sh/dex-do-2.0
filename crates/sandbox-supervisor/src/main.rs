//! The trusted daughter supervisor of one lease (GOSH Sandbox §1, §3, §5; Interfaces
//! §3-§5): it verifies the release inputs and the actual artifact bytes, attests Boot
//! with a fresh TLS key, serves `/v1/sandbox/*` and the scoped envd gateway over TLS
//! 1.3 at its endpoint with a self-signed certificate (T §8.1), and stops the workload
//! at verified CLOSED.
#![forbid(unsafe_code)]

use rustls::sign::SingleCertAndKey;
#[cfg(feature = "test-stand")]
use sandbox_records::{DaughterManifest, Record};
use sandbox_records::{NetworkRelease, PLATFORM_SNP, PLATFORM_TDX};
#[cfg(not(feature = "test-stand"))]
use sandbox_supervisor::bootstrap::{initialize, snp_collateral, snp_input};
#[cfg(not(feature = "test-stand"))]
use sandbox_supervisor::test_buyer::BuyerInputs;
use sandbox_supervisor::{
    chain::ProvedChain,
    gateway::Gateway,
    image,
    launcher::{self, Egress, Launch, Runsc, RUNSC},
    lease::Lease,
    release::Loaded,
    serve::{listen, serve_lease, Transport},
    test_buyer,
};
#[cfg(feature = "test-stand")]
use sandbox_supervisor::{image::Host, release};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tee_miner::{
    runtime::{DstackAttestor, SnpAttestor},
    tls::TlsIdentity,
    Attestor,
};
#[cfg(not(feature = "test-stand"))]
use tee_seller::network::NetworkChain;
#[cfg(feature = "test-stand")]
use tee_seller::stand::StandEvents;
use tee_seller::{client_key::Known, network::Start};
#[cfg(not(feature = "test-stand"))]
use tee_seller_client::{ChipVendor, Failure};

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|_| format!("cannot read {path}"))
}

/// The wildcard address of the endpoint's family, as the miner binds (T §8.1).
fn bind(ip: IpAddr, port: u16) -> SocketAddr {
    let any = match ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    SocketAddr::new(any, port)
}

#[cfg(not(feature = "test-stand"))]
fn buyer_chain(settings: tee_seller::network::Settings) -> Result<NetworkChain, String> {
    NetworkChain::client(settings, &[], &[])
}

#[cfg(not(feature = "test-stand"))]
fn lease_chain(
    start: Start,
    release: NetworkRelease,
    release_id: [u8; 32],
    launch_dir: &Path,
    events: NetworkChain,
) -> Result<ProvedChain<NetworkChain>, String> {
    // GOSH Sandbox §5: the test buyer reads the network on its own view.
    let buyer = BuyerInputs {
        chain: Arc::new(buyer_chain(start.settings.clone())?),
        packages: start.settings.packages,
        gosh: start.settings.gosh,
        fees: start.fees,
        disk: launch_dir.join("buyer"),
    };
    Ok(ProvedChain::new(release, release_id, events).with_buyer(buyer))
}

#[cfg(feature = "test-stand")]
fn lease_chain(
    start: Start,
    release: NetworkRelease,
    release_id: [u8; 32],
    _launch_dir: &Path,
) -> Result<ProvedChain<StandEvents>, String> {
    // The test endpoint is measured with the other network settings.
    let events = StandEvents::new(start.settings.nodes[0].clone())?;
    Ok(ProvedChain::new(release, release_id, events))
}

async fn run() -> Result<(), String> {
    // T §8.1, "Test builds": the image builders refuse a release binary that contains this text.
    #[cfg(feature = "test-certificates")]
    println!("sandbox-supervisor: TEST BUILD - NOT A RELEASE");
    let invalid = |what: &str| format!("invalid {what}");
    let start = Start::open(Path::new(image::NETWORK), Path::new(image::KEYS))?;
    let block = Duration::from_millis(start.settings.block_production_ms);
    #[cfg(feature = "test-stand")]
    let host = Host::parse(&read(image::HOST)?)?;
    let rootfs = read(image::ROOTFS)?;
    let loaded = Loaded {
        rootfs: &rootfs,
        runsc: &read(RUNSC)?,
        enforcement: &read(image::ENFORCEMENT)?,
    };
    let vcpu = std::thread::available_parallelism().map_or(0, |n| n.get() as u64);
    let meminfo = std::fs::read_to_string("/proc/meminfo").map_err(|_| "cannot read meminfo")?;
    let observed = image::observed(&meminfo, vcpu)?;

    #[cfg(not(feature = "test-stand"))]
    let events = NetworkChain::new(start.settings.clone(), &[], &[])?;
    #[cfg(not(feature = "test-stand"))]
    let events = events.whole_history();
    #[cfg(not(feature = "test-stand"))]
    let (release, manifest, host, artifacts, known, module) = {
        let vector = &start.settings.packages;
        // One vendor, so that a repeated request does not ask AMD again for the chip's certificate.
        let vendor = ChipVendor::new()?;
        let attestor = SnpAttestor::default();
        let inputs = initialize(
            &events,
            (&start.settings.gosh, vector),
            Path::new(image::RUNTIME),
            Path::new(image::CONFIG),
            &observed,
            &loaded,
            || snp_collateral(&attestor, &vendor),
        )
        .await?;
        (
            inputs.release,
            inputs.manifest,
            inputs.host,
            inputs.artifacts,
            inputs.known,
            inputs.module,
        )
    };
    #[cfg(feature = "test-stand")]
    let (release, manifest, artifacts, known, module) = {
        let release = NetworkRelease::from_canonical(&read(image::NETWORK_RELEASE)?)
            .map_err(|_| invalid("network release"))?;
        let manifest = DaughterManifest::from_canonical(&read(image::MANIFEST)?)
            .map_err(|_| invalid("daughter manifest"))?;
        let artifacts = release::select(&manifest, &release, &host.profile, &loaded)?;
        let known: Vec<_> = host.parent_pubkey.into_iter().collect();
        (release, manifest, artifacts, known, None)
    };
    let launch_dir = Path::new(image::LAUNCH);
    let launch = Launch {
        root: launch_dir.join("runsc"),
        bundle: launch_dir.join("bundle"),
        id: "lease".to_owned(),
        envd_dir: launch_dir.join("envd"),
    };
    let rootfs_dir = launch.bundle.join("rootfs");
    for dir in [&launch.root, &rootfs_dir] {
        std::fs::create_dir_all(dir).map_err(|_| "cannot create the launch directories")?;
    }
    // Root only: no workload user reaches envd's socket.
    launcher::envd_dir(&launch.envd_dir, 0, 0)
        .map_err(|_| "cannot create the launch directories")?;
    for (name, id) in launcher::WORKLOAD_USERS {
        launcher::envd_dir(&launch.user_envd_dir(name), id, id)
            .map_err(|_| "cannot create the launch directories")?;
    }
    // Interfaces §5: the private directory of the test buyer's C0 inference socket.
    let inference = launch.inference_dir();
    launcher::inference_dir(&inference).map_err(|_| "cannot create the launch directories")?;
    image::unpack(Path::new(image::TAR), &rootfs, &rootfs_dir)?;
    drop(rootfs);
    let attestor: Arc<dyn Attestor> = match manifest.platform() {
        PLATFORM_SNP => Arc::new(SnpAttestor::default()),
        PLATFORM_TDX => Arc::new(DstackAttestor::default()),
        _ => return Err(invalid("platform")),
    };
    let tls = TlsIdentity::new()?;
    let boot = host.boot(release.network, manifest.release_id, tls.spki_sha256());
    // K4, GOSH Sandbox S3: the image's `verifier.wasm` opens the current selection of the
    // daughter's platform verifier.
    let verifier_wasm = start.verifier_wasm.clone();
    let nitro_verifiers = start.nitro_verifier_wasms.clone();
    let chain = Arc::new(
        lease_chain(
            start,
            release,
            manifest.release_id,
            launch_dir,
            #[cfg(not(feature = "test-stand"))]
            events,
        )?
        .with_placement(&boot.placement)
        .with_module(module)
        .with_verifier(manifest.platform(), verifier_wasm)
        .with_nitro_verifiers(nitro_verifiers),
    );
    let envd = launch.envd_dir.join("envd.sock");
    let files =
        launcher::WORKLOAD_USERS.map(|(name, _)| launch.user_envd_dir(name).join("envd.sock"));
    let workload = Arc::new(Runsc::new(RUNSC.into(), launch, Egress::measured()));
    // The launcher gives the workspace this dedicated tmpfs quota.
    let observed = observed.with_workspace(host.profile.disk_mib);
    let lease = Lease::new(
        boot,
        observed,
        artifacts,
        host.collateral,
        attestor,
        chain.clone(),
        workload,
    )?;
    #[cfg(not(feature = "test-stand"))]
    lease.set_collateral_source(Box::new(|| {
        Box::pin(async {
            let vendor = ChipVendor::new()?;
            let collateral = snp_collateral(&SnpAttestor::default(), &vendor).await;
            let (Failure::Final(error) | Failure::Transient(error)) = match collateral {
                Ok(collateral) => return snp_input(&collateral),
                Err(failure) => failure,
            };
            Err(error)
        })
    }));
    // Interfaces §5 "Native inference test path": C0 for the authorized workload user only.
    let socket = inference.join(launcher::INFERENCE_SOCKET);
    let c0 = tokio::net::UnixListener::bind(&socket).map_err(|_| "cannot bind the C0 socket")?;
    std::os::unix::fs::chown(&socket, Some(0), Some(launcher::WORKLOAD_USERS[0].1))
        .and_then(|()| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660))
        })
        .map_err(|_| "cannot scope the C0 socket")?;
    let c0 = axum::serve(c0, test_buyer::router(lease.clone()));
    let c0 = tokio::spawn(std::future::IntoFuture::into_future(c0));
    let gateway = Gateway::new(envd, files, lease.clone());
    let router = lease.clone().router().fallback_service(gateway.router());
    let ip = host.endpoint.0;
    let stopping = lease.clone();
    tokio::spawn(async move {
        stopping.stopping().await;
        c0.abort();
    });
    // Interfaces §4: the clients that get a connection.
    let clients = {
        let (chain, lease) = (chain.clone(), lease.clone());
        Known(move |key: &[u8; 32]| {
            known.contains(key) || lease.access_key() == Some(*key) || chain.knows_module(key)
        })
    };
    let certificate = SingleCertAndKey::from(tls.self_signed()?);
    let transport = Transport::new(Arc::new(certificate), Arc::new(clients))?;
    // Interfaces §4.4, Extensions X12: a retired key is replaced by a new one generated here
    // and served on new connections only.
    {
        let transport = Arc::downgrade(&transport);
        lease.set_key_source(Box::new(move || {
            let transport = transport.upgrade().ok_or("transport stopped")?;
            let tls = TlsIdentity::new()?;
            let certificate = Arc::new(SingleCertAndKey::from(tls.self_signed()?));
            let switch: Box<dyn FnOnce() -> Result<_, String> + Send> =
                Box::new(move || transport.switch(certificate));
            Ok((tls.spki_sha256(), switch))
        }));
    }
    {
        let (chain, lease) = (chain.clone(), lease.clone());
        let idle = tee_seller::network::IDLE_VIEW;
        tokio::spawn(async move { chain.follow(lease, idle, block).await });
    }
    let listener = listen(bind(ip, host.endpoint.1))
        .await
        .map_err(|_| "cannot bind the sandbox port")?;
    serve_lease(listener, transport, router, lease).await
}

#[tokio::main]
async fn main() {
    // The console names the reason of every end.
    let (error, status) = match run().await {
        Ok(()) => ("the rental ended and its workload is stopped".into(), 0),
        Err(error) => (error, 1),
    };
    eprintln!("sandbox-supervisor: {error}");
    std::process::exit(status);
}

#[cfg(all(test, feature = "test-stand"))]
mod tests {
    use super::*;
    use axum::{routing::post, Json, Router};
    use serde_json::{json, Value};
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn daughter_reads_the_lq1_stand_commands() {
        let commands = Arc::new(Mutex::new(Vec::new()));
        let observed = commands.clone();
        let app = Router::new().route(
            "/command",
            post(move |Json(body): Json<Value>| async move {
                let command = body["command"].as_str().unwrap();
                observed.lock().unwrap().push(command.to_owned());
                Json(match command {
                    "inspect" => json!({"status":"ok", "accounts":[{"storage_last_paid":1000}],
                                       "local_config":{}}),
                    "events" => json!({"status":"ok", "events":[]}),
                    other => panic!("unexpected stand command {other}"),
                })
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let directory = tempfile::tempdir().unwrap();
        let facts = json!({"block_managers":[endpoint],"nodes":[endpoint],"roots":[],"bk_set":[],
            "bk_set_height":0,"system_minters":[],"network_id":null,"time_to_produce_block_millis":330,
            "gosh":"01".repeat(32),
            "packages":"02".repeat(352),"platform":"snp",
            "fees":{"rent_per_day":"0","payout":"0","work":"0","deploy":"0"},
            "storage_attachment":"1","storage_interval_s":1});
        let start = Start::read(
            &facts.to_string().into_bytes(),
            directory.path(),
            directory.path(),
        )
        .unwrap();
        let release = NetworkRelease {
            network: [1; 32],
            market_package_vector: [2; sandbox_records::sbc3::VECTOR_LEN].into(),
            service_package: [3; 32],
            order_package: [4; 32],

            order_selected_code_id: [5; 32],
            order_code_hash: [6; 32],
            order_descriptor_hash: [7; 32],
        };
        let chain = lease_chain(start, release, [8; 32], directory.path()).unwrap();
        assert!(chain.lifecycle(&[9; 64]).await.is_none());
        assert_eq!(*commands.lock().unwrap(), ["inspect", "events"]);
        server.abort();
    }
}

#[cfg(all(test, not(feature = "test-stand")))]
#[path = "../../sandbox-client/tests/block_manager/mod.rs"]
#[allow(dead_code)]
mod block_manager;
#[cfg(all(test, not(feature = "test-stand")))]
#[path = "../../tee-buyer/tests/support/active.rs"]
mod fixture;

#[cfg(all(test, not(feature = "test-stand")))]
#[path = "../../tee-seller/tests/support/client_node.rs"]
mod client_node;

#[cfg(all(test, not(feature = "test-stand")))]
#[tokio::test]
async fn daughter_reposts_the_same_wallet_message_after_a_lost_answer() {
    use client_node::{node, refused, settings, Answer};
    use tee_seller::SendError;
    let (first, lost) = node(vec![Answer::Lost]);
    let (second, retried) = node(vec![refused("MESSAGE_REJECTED")]);
    let mut config = settings(vec![first, second]);
    let (wallet, state) = fixture::active(&config, [7; 32]);
    let account = Arc::new(std::sync::Mutex::new((
        std::time::Duration::ZERO,
        200,
        state,
    )));
    let (url, root) = block_manager::block_manager(
        vec![],
        serde_json::json!([]),
        Arc::new(true.into()),
        account,
    )
    .await;
    config.block_managers = vec![url];
    config.roots = vec![root];
    let buyer = buyer_chain(config).unwrap().with_wallet(wallet);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let key = hex::encode([7; 32]);
    let result = buyer.send(key.as_bytes(), nonce, &[1, 2, 3]).await;
    assert!(matches!(result, Err(SendError::Unknown { .. })));
    assert_eq!(lost.join().unwrap()[0].1, retried.join().unwrap()[0].1);
}
