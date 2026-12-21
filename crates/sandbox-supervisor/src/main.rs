//! The trusted daughter supervisor of one lease (GOSH Sandbox §1, §3, §5; Interfaces
//! §3-§5): it verifies the release inputs and the actual artifact bytes, attests Boot
//! with a fresh TLS key, serves `/v1/sandbox/*` and the scoped envd gateway over TLS
//! 1.3 on port 8700 of its endpoint, keeps the endpoint's IP certificate (T §8.1,
//! §22.1 live IP certificate check), and stops the workload at verified CLOSED.
#![forbid(unsafe_code)]

#[cfg(not(feature = "test-stand"))]
use sandbox_records::sbc3;
use sandbox_records::{Boot, NetworkRelease, PLATFORM_SNP, PLATFORM_TDX};
#[cfg(feature = "test-stand")]
use sandbox_records::{DaughterManifest, Record};
#[cfg(not(feature = "test-stand"))]
use sandbox_supervisor::bootstrap::initialize;
#[cfg(not(feature = "test-stand"))]
use sandbox_supervisor::test_buyer::BuyerInputs;
use sandbox_supervisor::{
    chain::ProvedChain,
    gateway::Gateway,
    image,
    launcher::{self, Egress, Launch, Runsc, RUNSC},
    lease::Lease,
    release::Loaded,
    serve::{serve_lease, Transport},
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
    tls::{CertificateState, TlsIdentity},
    Attestor,
};
#[cfg(not(feature = "test-stand"))]
use tee_miner_verifier::{Collateral, EvidenceEnvelope};
#[cfg(not(feature = "test-stand"))]
use tee_seller::network::NetworkChain;
use tee_seller::network::Start;
#[cfg(feature = "test-stand")]
use tee_seller::stand::StandProofs;
#[cfg(not(feature = "test-stand"))]
use tee_seller_client::{ChipVendor, Vendor};
use tokio::net::TcpListener;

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
fn lease_chain(
    start: Start,
    release: NetworkRelease,
    release_id: [u8; 32],
    launch_dir: &Path,
    events: NetworkChain,
) -> Result<ProvedChain<NetworkChain>, String> {
    // GOSH Sandbox §5: the test buyer reads the network on its own view.
    let buyer = BuyerInputs {
        chain: Arc::new(NetworkChain::new(
            start.settings.clone(),
            &[],
            &[],
            start.proof.clone(),
        )?),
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
) -> Result<ProvedChain<StandProofs>, String> {
    // The test endpoint is measured with the other network settings.
    let events = StandProofs::new(start.settings.node)?;
    Ok(ProvedChain::new(release, release_id, events))
}

#[cfg(not(feature = "test-stand"))]
async fn snp_collateral() -> Result<Collateral, String> {
    // Use this guest's report to select its public chip/TCB collateral at the
    // existing fixed AMD KDS origin. Boot still answers the appraiser's fresh
    // challenge over the exact Boot record and the TLS key generated below.
    let attestation = SnpAttestor::default().attest([0; 64]).await?;
    ChipVendor::new()?
        .collateral(&EvidenceEnvelope {
            v: 1,
            nonce: [0; 32],
            key_manifest: Vec::new(),
            attestation,
        })
        .await
        .map_err(|_| "the guest's public SNP collateral is unavailable".into())
}

async fn run() -> Result<(), String> {
    let invalid = |what: &str| format!("invalid {what}");
    let start = Start::read(
        &read(&format!("{}/network.json", image::NETWORK))?,
        Path::new(image::NETWORK),
        Path::new(image::KEYS),
    )?;
    let period = Duration::from_millis(start.settings.block_production_ms);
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
    let events = NetworkChain::new(start.settings.clone(), &[], &[], start.proof.clone())?;
    #[cfg(not(feature = "test-stand"))]
    let (release, manifest, host, artifacts) = {
        let vector: &sbc3::Vector = start
            .settings
            .packages
            .as_ref()
            .try_into()
            .map_err(|_| "the measured image lacks the Sandbox K1 vector")?;
        let inputs = initialize(
            &events,
            (&start.settings.gosh, vector),
            Path::new(image::RUNTIME),
            Path::new(image::CONFIG),
            &observed,
            &loaded,
            snp_collateral,
        )
        .await?;
        (
            inputs.release,
            inputs.manifest,
            inputs.host,
            inputs.artifacts,
        )
    };
    #[cfg(feature = "test-stand")]
    let (release, manifest, artifacts) = {
        let release = NetworkRelease::from_canonical(&read(image::NETWORK_RELEASE)?)
            .map_err(|_| invalid("network release"))?;
        let manifest = DaughterManifest::from_canonical(&read(image::MANIFEST)?)
            .map_err(|_| invalid("daughter manifest"))?;
        let artifacts = release::select(&manifest, &release, &host.profile, &loaded)?;
        (release, manifest, artifacts)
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
    let boot = Boot {
        network: release.network,
        placement: host.placement,
        daughter_release: manifest.release_id,
        profile: host.profile,
        tls_spki_sha256: tls.spki_sha256(),
        endpoint: host.endpoint,
        key: host.key,
    };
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
    let certificates = Arc::new(CertificateState::new(tls.clone()));
    let challenges = tee_miner::acme::ChallengeState::new();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let stopping = lease.clone();
    tokio::spawn(async move {
        stopping.stopping().await;
        stop.send_replace(true);
        c0.abort();
    });
    let http01 = TcpListener::bind(bind(ip, 80))
        .await
        .map_err(|_| "cannot bind HTTP-01 listener")?;
    tokio::spawn(tee_miner::tls::serve_http(
        http01,
        challenges.clone().router(),
        stopped.clone(),
    ));
    // A test build signs its certificate at once and uses no ACME (T §8.1, "Test
    // builds").
    #[cfg(feature = "test-certificates")]
    certificates.install(
        tee_miner::test_ca::issue(&tls, ip, std::time::SystemTime::now())?,
        ip,
    )?;
    #[cfg(not(feature = "test-certificates"))]
    tokio::spawn(tee_miner::acme::maintain(
        tee_miner::acme::AcmeClient::new(tee_miner::tls::generate_signing_key())?,
        ip,
        tls,
        certificates.clone(),
        challenges.clone(),
        stopped.clone(),
    ));
    let transport = Transport::new(certificates)?;
    // Interfaces §4.4, Extensions X12: a retired key is replaced by a new one generated here,
    // certified like the first and served on new connections only.
    {
        let transport = Arc::downgrade(&transport);
        lease.set_key_source(Box::new(move || {
            let transport = transport.upgrade().ok_or("transport stopped")?;
            let tls = TlsIdentity::new()?;
            let certificates = Arc::new(CertificateState::new(tls.clone()));
            #[cfg(feature = "test-certificates")]
            certificates.install(
                tee_miner::test_ca::issue(&tls, ip, std::time::SystemTime::now())?,
                ip,
            )?;
            #[cfg(not(feature = "test-certificates"))]
            tokio::spawn(tee_miner::acme::maintain(
                tee_miner::acme::AcmeClient::new(tee_miner::tls::generate_signing_key())?,
                ip,
                tls.clone(),
                certificates.clone(),
                challenges.clone(),
                stopped.clone(),
            ));
            let switch: Box<dyn FnOnce() -> Result<_, String> + Send> =
                Box::new(move || transport.switch(certificates));
            Ok((tls.spki_sha256(), switch))
        }));
    }
    {
        let (chain, lease) = (chain.clone(), lease.clone());
        tokio::spawn(async move { chain.follow(lease, period).await });
    }
    let listener = TcpListener::bind(bind(ip, 8700))
        .await
        .map_err(|_| "cannot bind the sandbox port")?;
    serve_lease(listener, transport, router, lease).await
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("sandbox-supervisor: {error}");
        std::process::exit(1);
    }
}

#[cfg(all(test, feature = "test-stand"))]
mod tests {
    use super::*;
    use axum::{routing::post, Json, Router};
    use serde_json::{json, Value};
    use std::sync::Mutex;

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
                                       "local_config":{"max_message_execution_fuel":10000,"fuel_per_shell":1}}),
                    "events" => json!({"status":"ok", "events":[]}),
                    other => panic!("unexpected stand command {other}"),
                })
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let directory = tempfile::tempdir().unwrap();
        let facts = json!({"block_manager":endpoint,"node":endpoint,"roots":[],"bk_set":[],
            "bk_set_height":0,"system_minters":[],"network_id":null,"time_to_produce_block_millis":330,
            "max_message_execution_fuel":10000,"fuel_per_shell":1,"gosh":"01".repeat(32),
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
            market_package_vector: [2; sandbox_records::sbc3::VECTOR_LEN],
            service_package: [3; 32],
            order_package: [4; 32],
            sponsor: [0; 64],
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
