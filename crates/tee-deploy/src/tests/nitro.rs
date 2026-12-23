//! The module inside an AWS Nitro Enclave (technical section 22): the NSM
//! attestation fields, the module release ID from PCR0, the operator API on a
//! listener other than TCP, the outbound relays through the parent instance,
//! the miner check's destination and the closing of relayed connections. A fake NSM
//! device and local stand-ins for vsock only; this is no enclave, NSM or
//! hardware evidence.

use super::super::tls::TlsPeer;
use super::*;
use crate::nitro::{
    public_miner, serve_egress, serve_ingress, Endpoint, NitroMinerTransport, Relays,
};
use crate::orders::PackageIds;
use crate::runtime::NitroAttestor;
use aws_nitro_enclaves_nsm_api::api::{ErrorCode, Request as NsmRequest, Response as NsmResponse};
use std::net::{Ipv4Addr, SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixListener, UnixStream},
};

/// The fake device's document. Release binaries must never contain it.
const FAKE_DOCUMENT: &[u8] = b"LOCAL FAKE NSM DOCUMENT \x84\x44\xa1\x01\x38\x22";

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn bytes<T: AsRef<[u8]>>(field: &Option<T>) -> Option<Vec<u8>> {
    field.as_ref().map(|value| value.as_ref().to_vec())
}

fn fake_document() -> NsmResponse {
    NsmResponse::Attestation {
        document: FAKE_DOCUMENT.to_vec(),
    }
}

/// The module router over plain local HTTP, as in the other attestation tests.
struct PlainModule {
    address: SocketAddr,
    serving: JoinHandle<()>,
    console: Peer,
    transport: Arc<HttpFixtureTransport>,
}

impl Drop for PlainModule {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

async fn plain_module(attestor: Arc<dyn Attestor>) -> PlainModule {
    let console = Peer::https(|_| Reply::json(200, json!({}))).await;
    let transport = Arc::new(HttpFixtureTransport {
        client: console.client.clone(),
        endpoint: "http://127.0.0.1:1/v1/attest".to_owned(),
        seen: Mutex::new(vec![]),
    });
    let deployment = Deployment::new_for_test(
        inputs(),
        vec![Box::new(crate::tests::console::TestConsole)],
        attestor,
        transport.clone(),
        Origins::new,
        options(console.client.clone()),
    )
    .unwrap();
    follow_view(&deployment).await;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        axum::serve(listener, deployment.operator_router())
            .await
            .unwrap();
    });
    PlainModule {
        address,
        serving,
        console,
        transport,
    }
}

fn tls_module() -> Arc<Deployment> {
    let transport = Arc::new(HttpFixtureTransport {
        client: reqwest::Client::new(),
        endpoint: "http://127.0.0.1:1/v1/attest".to_owned(),
        seen: Mutex::new(vec![]),
    });
    Deployment::new_for_test(
        inputs(),
        vec![Box::new(crate::tests::console::TestConsole)],
        Arc::new(FixtureAttestor::default()),
        transport,
        Origins::new,
        options(reqwest::Client::new()),
    )
    .unwrap()
}

/// Checks that a status answered over TLS 1.3 comes from the attested key.
async fn assert_attested_status(response: reqwest::Response) {
    assert_eq!(response.status(), 200);
    let leaf = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(reqwest::tls::TlsInfo::peer_certificate)
        .unwrap()
        .to_vec();
    let status: Value = response.json().await.unwrap();
    let (_, leaf) = x509_parser::parse_x509_certificate(&leaf).unwrap();
    assert_eq!(
        status["key_manifest"]["tls_spki_sha256"],
        hex::encode(Sha256::digest(leaf.public_key().raw))
    );
}

/// A plaintext HTTP request over `stream` never receives an HTTP answer.
async fn assert_no_plaintext_answer<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
) {
    stream
        .write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = [0; 512];
    if let Ok(Ok(length)) =
        tokio::time::timeout(Duration::from_secs(2), stream.read(&mut answer)).await
    {
        assert!(!answer[..length].starts_with(b"HTTP/"));
        assert!(!contains(&answer[..length], b"key_manifest"));
    }
}

#[tokio::test]
async fn nitro_document_binds_manifest_hash_nonce_and_kem_key_and_is_returned_verbatim() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let attestor = NitroAttestor::new_for_test(move |request| {
        seen.lock().unwrap().push(request);
        fake_document()
    });
    let module = plain_module(Arc::new(attestor)).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let status: Value = client
        .get(format!("http://{}/v1/status", module.address))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let nonce = [0x23; 32];
    let response = client
        .post(format!("http://{}/v1/attest", module.address))
        .json(&json!({"nonce":hex::encode(nonce)}))
        .send()
        .await
        .unwrap();
    let (code, envelope) = response_json(response).await;
    assert_eq!(code, 200, "{envelope}");
    let mut fields: Vec<_> = envelope.as_object().unwrap().keys().cloned().collect();
    fields.sort();
    assert_eq!(fields, ["attestation", "key_manifest", "nonce", "v"]);
    assert_eq!(envelope["v"], 1);
    assert_eq!(envelope["nonce"], hex::encode(nonce));
    assert_eq!(envelope["attestation"], hex::encode(FAKE_DOCUMENT));
    let manifest = STANDARD
        .decode(envelope["key_manifest"].as_str().unwrap())
        .unwrap();
    let manifest_hash: [u8; 32] = Sha256::digest(&manifest).into();
    assert_eq!(status["key_manifest_hash"], hex::encode(manifest_hash));
    let manifest: Value = serde_json::from_slice(&manifest).unwrap();
    let kem = decode::<32>(manifest["kem"].as_str().unwrap());
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let NsmRequest::Attestation {
        user_data,
        nonce: sent_nonce,
        public_key,
    } = &requests[0]
    else {
        panic!("expected one NSM attestation request");
    };
    assert_eq!(bytes(user_data), Some(manifest_hash.to_vec()));
    assert_eq!(bytes(sent_nonce), Some(nonce.to_vec()));
    assert_eq!(bytes(public_key), Some(kem.to_vec()));
    assert_eq!(module.console.count(), 0);
    assert!(module.transport.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn nitro_device_errors_and_unexpected_responses_are_attestation_unavailable() {
    let replies: [fn() -> NsmResponse; 5] = [
        || NsmResponse::Error(ErrorCode::InternalError),
        || NsmResponse::Error(ErrorCode::InputTooLarge),
        || NsmResponse::Attestation { document: vec![] },
        || NsmResponse::LockPCRs,
        || NsmResponse::GetRandom {
            random: FAKE_DOCUMENT.to_vec(),
        },
    ];
    for reply in replies {
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        let attestor = NitroAttestor::new_for_test(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
            reply()
        });
        let module = plain_module(Arc::new(attestor)).await;
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(format!("http://{}/v1/attest", module.address))
            .json(&json!({"nonce":"23".repeat(32)}))
            .send()
            .await
            .unwrap();
        assert_error(response, 503, "attestation_unavailable").await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(module.console.count(), 0);
        assert!(module.transport.seen.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn nitro_attestor_never_attests_the_64_byte_report_data_form() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let attestor = NitroAttestor::new_for_test(move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        fake_document()
    });
    assert!(attestor.attest([0x23; 64]).await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn nitro_attestor_without_an_nsm_device_is_unavailable() {
    if std::path::Path::new("/dev/nsm").exists() {
        return;
    }
    let attestor = NitroAttestor::default();
    assert_eq!(
        attestor
            .attest_manifest([0x23; 32], [0x24; 32], [0x25; 32])
            .await
            .unwrap_err(),
        "nitro attestation unavailable"
    );
    let module = plain_module(Arc::new(NitroAttestor::default())).await;
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("http://{}/v1/attest", module.address))
        .json(&json!({"nonce":"23".repeat(32)}))
        .send()
        .await
        .unwrap();
    assert_error(response, 503, "attestation_unavailable").await;
    assert_eq!(module.console.count(), 0);
    assert!(module.transport.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn nitro_device_calls_stay_serialized_after_a_caller_leaves() {
    let calls = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let (counted, running, highest) = (calls.clone(), active.clone(), most.clone());
    let attestor = NitroAttestor::new_for_test(move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
        highest.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(200));
        running.fetch_sub(1, Ordering::SeqCst);
        fake_document()
    });
    let left = tokio::time::timeout(
        Duration::from_millis(20),
        attestor.attest_manifest([0x31; 32], [0x32; 32], [0x33; 32]),
    )
    .await;
    assert!(left.is_err(), "the first caller leaves while its call runs");
    let document = attestor
        .attest_manifest([0x34; 32], [0x35; 32], [0x36; 32])
        .await
        .unwrap();
    assert_eq!(document, FAKE_DOCUMENT);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(most.load(Ordering::SeqCst), 1);
}

/// A packaged bundle in the image's form: profiles, releases, policy and
/// collateral. The module release ID is no packaged input.
fn packaged_bundle() -> Value {
    let fixture = target_fixture();
    let release_id: [u8; 32] = Sha256::digest(IMAGE).into();
    json!({
        "profiles": serde_json::from_slice::<Value>(&profiles("vpsbg")).unwrap(),
        "releases": [{"release_id": hex::encode(release_id), "image": STANDARD.encode(IMAGE)}],
        "policy": fixture.policy(release_id),
        "collateral": [fixture.collateral()],
    })
}

/// Test builds: the bundle names exactly one order source, the stand or the network.
#[test]
fn a_test_bundle_has_exactly_one_of_the_stand_and_the_network() {
    let stand = json!({
        "endpoint": "http://127.0.0.1:8787",
        "nitro_verifier": hex::encode([0x29; 64]),
        "code_store": hex::encode([0x49; 64]),
        "package_ids": hex::encode([0x69; 320]),
    });
    let network = network_inputs("https://localhost:1", b"root");
    let source = |stand: Option<&Value>, network: Option<&Value>| {
        let mut bundle = packaged_bundle();
        for (name, inputs) in [("local_stand", stand), ("network", network)] {
            if let Some(inputs) = inputs {
                bundle[name] = inputs.clone();
            }
        }
        crate::runtime::test_stand(&serde_json::to_vec(&bundle).unwrap())
    };
    let config = source(Some(&stand), None).unwrap().unwrap();
    assert_eq!(config.endpoint, "http://127.0.0.1:8787");
    assert!(source(None, Some(&network)).unwrap().is_none());
    for (stand, network) in [(Some(&stand), Some(&network)), (None, None)] {
        assert_eq!(
            source(stand, network).err().unwrap(),
            "a test bundle needs exactly one of local_stand and network"
        );
    }
}

#[test]
fn packaged_stand_pins_its_endpoint_and_authenticated_emitters() {
    let mut bundle = packaged_bundle();
    bundle["local_stand"] = json!({
        "endpoint": "http://127.0.0.1:8787",
        "nitro_verifier": hex::encode([0x29; 64]),
        "code_store": hex::encode([0x49; 64]),
        "package_ids": hex::encode([0x69; 320]),
    });
    let config = crate::runtime::stand_config(&serde_json::to_vec(&bundle).unwrap()).unwrap();
    assert_eq!(config.endpoint, "http://127.0.0.1:8787");
    assert_eq!(config.inputs.nitro_verifier, [0x29; 64]);
    assert_eq!(config.inputs.code_store, [0x49; 64]);
    assert_eq!(config.inputs.package_ids, PackageIds::Legacy([0x69; 320]));
    assert!(!config.purchase_new_server);
    {
        let mut ids = [0x69; 352];
        bundle["local_stand"]["package_ids"] = json!(hex::encode(ids));
        let extended = crate::runtime::stand_config(&serde_json::to_vec(&bundle).unwrap()).unwrap();
        assert_eq!(extended.inputs.package_ids, PackageIds::WithCatalog(ids));
        assert_ne!(
            extended.inputs.order_contract(&[0x4a; 32]),
            config.inputs.order_contract(&[0x4a; 32])
        );
        use tee_market_api::{k1, RewardConfig, RootStart};
        let configured = k1::root_shared(
            &[0x49; 32],
            &k1::ids_of(&ids).unwrap(),
            Some(&RootStart {
                reward: RewardConfig::genesis(5),
                locked_nackl: 0,
            }),
        );
        let init = k1::shared_init(&configured);
        bundle["local_stand"]["package_ids"] = json!(hex::encode(init));
        let stand = crate::runtime::stand_config(&serde_json::to_vec(&bundle).unwrap()).unwrap();
        assert_eq!(
            stand.inputs.order_contract(&[0x4a; 32]),
            k1::order_of(&configured, &[0x4a; 32]).0
        );
        assert_eq!(
            stand.inputs.wallet_of(&[0x4b; 32]),
            k1::wallet(&configured, &[0x4b; 32]).0
        );
        ids[320..].fill(0);
        bundle["local_stand"]["package_ids"] = json!(hex::encode(ids));
        assert!(crate::runtime::stand_config(&serde_json::to_vec(&bundle).unwrap()).is_err());
        bundle["local_stand"]["package_ids"] = json!(hex::encode([0x69; 320]));
    }
    bundle["local_stand"]["purchase_new_server"] = json!(true);
    assert!(
        crate::runtime::stand_config(&serde_json::to_vec(&bundle).unwrap())
            .unwrap()
            .purchase_new_server
    );
    bundle["local_stand"]["purchase_new_server"] = json!("true");
    assert!(crate::runtime::stand_config(&serde_json::to_vec(&bundle).unwrap()).is_err());
    bundle["local_stand"]["purchase_new_server"] = json!(false);
    assert_eq!(config.destination(), "127.0.0.1:8787");
    for invalid in [
        "http://127.0.0.1:8787/path",
        "http://user@127.0.0.1:8787",
        "http://127.0.0.1:8787?x=1",
        "http://remote.invalid:8787",
        "https://127.0.0.1:8787",
    ] {
        bundle["local_stand"]["endpoint"] = json!(invalid);
        assert!(crate::runtime::stand_config(&serde_json::to_vec(&bundle).unwrap()).is_err());
    }
    bundle["local_stand"]["endpoint"] = json!("http://127.0.0.1:8787");
    for (input, short_value) in [
        ("nitro_verifier", json!("19".repeat(63))),
        ("code_store", json!("19".repeat(63))),
        ("package_ids", json!("19".repeat(319))),
    ] {
        let mut short = bundle.clone();
        short["local_stand"][input] = short_value;
        assert!(crate::runtime::stand_config(&serde_json::to_vec(&short).unwrap()).is_err());
        let mut missing = bundle.clone();
        missing["local_stand"]
            .as_object_mut()
            .unwrap()
            .remove(input);
        assert!(crate::runtime::stand_config(&serde_json::to_vec(&missing).unwrap()).is_err());
    }
    assert!(
        crate::runtime::stand_config(&serde_json::to_vec(&packaged_bundle()).unwrap()).is_err()
    );
}

#[tokio::test]
async fn stand_bridge_uses_the_parent_relay_and_refuses_http_redirects() {
    use crate::{
        local_stand::LocalStandChain,
        orders::{ChainInputs, DeploymentChain},
    };
    use axum::{routing::post, Json, Router};
    let app = Router::new()
        .route(
            "/command",
            post(|| async {
                Json(json!({"status":"ok","height":0,"accounts":[],"events":[],"_stand_version":"11".repeat(32)}))
            }),
        )
        .route(
            "/redirect",
            post(|| async { axum::response::Redirect::temporary("http://unpackaged.invalid/") }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = crate::runtime::StandConfig {
        purchase_new_server: false,
        endpoint: format!("http://{}", listener.local_addr().unwrap()),
        inputs: ChainInputs {
            nitro_verifier: [2; 64],
            code_store: [3; 64],
            package_ids: PackageIds::Legacy([1; 320]),
        },
    };
    let bridge = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let parent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let parent_address = parent.local_addr().unwrap();
    let relay = tokio::spawn(serve_egress(parent));
    let directory = socket_directory();
    let client = Relays::for_test(directory.path().into(), parent_address)
        .stand_client(&config)
        .unwrap();
    let chain = LocalStandChain::remote(
        client.clone(),
        config.endpoint.clone(),
        config.inputs.clone(),
    );
    assert!(chain.snapshot().await.unwrap().orders.is_empty());
    let redirect = client
        .post(format!("{}/redirect", config.endpoint))
        .send()
        .await
        .unwrap();
    assert_eq!(redirect.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
    relay.abort();
    bridge.abort();
}

#[tokio::test]
async fn nitro_module_release_id_is_sha256_of_the_image_pcr0_read_from_nsm() {
    let pcr0: Vec<u8> = (0..48).collect();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (seen, measured) = (requests.clone(), pcr0.clone());
    let attestor = NitroAttestor::new_for_test(move |request| {
        seen.lock().unwrap().push(request);
        NsmResponse::DescribePCR {
            lock: true,
            data: measured.clone(),
        }
    });
    let bundle = serde_json::to_vec(&packaged_bundle()).unwrap();
    let inputs = crate::runtime::inputs(&bundle, &attestor).await.unwrap();
    assert_eq!(
        inputs.module_release_id,
        <[u8; 32]>::from(Sha256::digest(&pcr0))
    );
    assert!(matches!(
        requests.lock().unwrap().as_slice(),
        [NsmRequest::DescribePCR { index: 0 }]
    ));
    // The module builds from these inputs and signs DeployCert with this ID.
    let transport = Arc::new(HttpFixtureTransport {
        client: reqwest::Client::new(),
        endpoint: "http://127.0.0.1:1/v1/attest".to_owned(),
        seen: Mutex::new(vec![]),
    });
    assert!(Deployment::new_for_test(
        inputs,
        vec![Box::new(crate::tests::console::TestConsole)],
        Arc::new(attestor),
        transport,
        Origins::new,
        options(reqwest::Client::new()),
    )
    .is_ok());
}

#[tokio::test]
async fn packaged_bundle_cannot_supply_the_module_release_id() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let attestor = NitroAttestor::new_for_test(move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        NsmResponse::DescribePCR {
            lock: true,
            data: vec![0x31; 48],
        }
    });
    let mut bundle = packaged_bundle();
    bundle["module_release_id"] = json!(hex::encode([0x71; 32]));
    let bundle = serde_json::to_vec(&bundle).unwrap();
    assert_eq!(
        crate::runtime::inputs(&bundle, &attestor)
            .await
            .err()
            .as_deref(),
        Some("invalid packaged bundle")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn nitro_startup_needs_the_locked_48_byte_pcr0() {
    let replies: [fn() -> NsmResponse; 8] = [
        || NsmResponse::DescribePCR {
            lock: true,
            data: vec![0x31; 32],
        },
        || NsmResponse::DescribePCR {
            lock: true,
            data: vec![0x31; 64],
        },
        || NsmResponse::DescribePCR {
            lock: true,
            data: vec![],
        },
        || NsmResponse::DescribePCR {
            lock: false,
            data: vec![0x31; 48],
        },
        || NsmResponse::Error(ErrorCode::InvalidIndex),
        || NsmResponse::Error(ErrorCode::InternalError),
        || NsmResponse::Attestation {
            document: vec![0x31; 48],
        },
        || NsmResponse::ExtendPCR {
            data: vec![0x31; 48],
        },
    ];
    let bundle = serde_json::to_vec(&packaged_bundle()).unwrap();
    for reply in replies {
        let attestor = NitroAttestor::new_for_test(move |_| reply());
        assert_eq!(
            crate::runtime::inputs(&bundle, &attestor)
                .await
                .err()
                .as_deref(),
            Some("cannot read the image PCR0")
        );
    }
    if !std::path::Path::new("/dev/nsm").exists() {
        assert_eq!(
            crate::runtime::inputs(&bundle, &NitroAttestor::default())
                .await
                .err()
                .as_deref(),
            Some("cannot read the image PCR0")
        );
    }
}

#[tokio::test]
async fn module_api_serves_the_same_tls13_on_a_listener_other_than_tcp() {
    let directory = socket_directory();
    let path = directory.path().join("api.sock");
    let serving = tokio::spawn(tls_module().serve(UnixListener::bind(&path).unwrap()));
    assert_no_plaintext_answer(UnixStream::connect(&path).await.unwrap()).await;
    let plain = reqwest::Client::builder()
        .unix_socket(path.as_path())
        .build()
        .unwrap();
    assert!(plain
        .get("http://module.invalid/v1/status")
        .send()
        .await
        .is_err());
    let client = reqwest::Client::builder()
        .unix_socket(path.as_path())
        .danger_accept_invalid_certs(true)
        .tls_info(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    assert_attested_status(
        client
            .get("https://module.invalid/v1/status")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert!(!serving.is_finished());
    serving.abort();
}

/// A local stand-in for the parent's egress port. It records each destination
/// line and the bytes the module sends after it, then carries the connection to
/// `target`; without one it keeps only the first TLS record and closes.
struct FakeParent {
    address: SocketAddr,
    lines: Arc<Mutex<Vec<String>>>,
    sent: Arc<Mutex<Vec<u8>>>,
    task: JoinHandle<()>,
}

impl Drop for FakeParent {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn first_record(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
    let mut record = Vec::new();
    let mut chunk = [0; 4096];
    while record.len() < 5
        || record.len() < 5 + usize::from(u16::from_be_bytes([record[3], record[4]]))
    {
        match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut chunk)).await {
            Ok(Ok(length)) if length > 0 => record.extend_from_slice(&chunk[..length]),
            _ => break,
        }
    }
    record
}

async fn fake_parent(target: Option<SocketAddr>) -> FakeParent {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sent = Arc::new(Mutex::new(Vec::new()));
    let (seen_lines, seen_bytes) = (lines.clone(), sent.clone());
    let task = tokio::spawn(async move {
        while let Ok((mut module, _)) = listener.accept().await {
            let mut line = Vec::new();
            loop {
                match module.read_u8().await {
                    Ok(b'\n') => break,
                    Ok(byte) => line.push(byte),
                    Err(_) => return,
                }
            }
            seen_lines
                .lock()
                .unwrap()
                .push(String::from_utf8(line).unwrap());
            let Some(target) = target else {
                let record = first_record(&mut module).await;
                seen_bytes.lock().unwrap().extend_from_slice(&record);
                continue;
            };
            let remote = TcpStream::connect(target).await.unwrap();
            let seen = seen_bytes.clone();
            tokio::spawn(async move {
                let (mut from_module, mut to_module) = module.into_split();
                let (mut from_remote, mut to_remote) = remote.into_split();
                let upstream = async {
                    let mut chunk = [0; 4096];
                    while let Ok(length) = from_module.read(&mut chunk).await {
                        if length == 0 {
                            break;
                        }
                        seen.lock().unwrap().extend_from_slice(&chunk[..length]);
                        if to_remote.write_all(&chunk[..length]).await.is_err() {
                            break;
                        }
                    }
                    let _ = to_remote.shutdown().await;
                };
                let downstream = async {
                    let _ = tokio::io::copy(&mut from_remote, &mut to_module).await;
                    let _ = to_module.shutdown().await;
                };
                tokio::join!(upstream, downstream);
            });
        }
    });
    FakeParent {
        address,
        lines,
        sent,
        task,
    }
}

fn console_request(path: &str) -> Request {
    Request {
        origin: "api".to_owned(),
        subdomain: None,
        method: http::Method::GET,
        path: path.to_owned(),
        headers: vec![],
        body: vec![],
    }
}

fn console_profile(id: &str, origins: &[(&str, &str)]) -> Profile {
    Profile {
        id: id.to_owned(),
        origins: origins
            .iter()
            .map(|(name, origin)| ((*name).to_owned(), (*origin).to_owned()))
            .collect(),
        params: json!({}),
        region: None,
        data_policy: None,
        request_overrides: None,
    }
}

fn socket_count(directory: &std::path::Path) -> usize {
    std::fs::read_dir(directory).unwrap().count()
}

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

fn socket_directory() -> SocketDirectory {
    let directory = tempfile::tempdir().unwrap();
    let handle = std::fs::File::open(directory.path()).unwrap();
    SocketDirectory {
        path: format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&handle)).into(),
        _handle: handle,
        _directory: directory,
    }
}

#[tokio::test]
async fn miner_check_uses_a_fresh_relay_to_exactly_the_miner_ip_on_8700() {
    let fixture = Arc::new(SyntheticSnp::with_ips(&["8.8.8.8"]));
    let source = fixture.clone();
    let miner = TlsPeer::start(fixture.server_config(), move |request| {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let nonce = decode::<32>(body["nonce"].as_str().unwrap());
        Reply::json(
            200,
            serde_json::to_value(source.evidence(nonce, ManifestVersion::V2, ReportCase::Good))
                .unwrap(),
        )
    })
    .await;
    let parent = fake_parent(Some(miner.address)).await;
    let directory = socket_directory();
    let transport = NitroMinerTransport::for_test(
        Relays::for_test(directory.path().to_owned(), parent.address),
        vec![fixture.root_der.clone()],
    );
    for nonce in [[0x5a; 32], [0x5b; 32]] {
        let reply = transport
            .attest(MACHINE_ADDRESS, nonce)
            .await
            .expect("TLS to the exact IP through the relay");
        assert_eq!(reply.evidence.nonce, nonce);
        assert_eq!(reply.peer_certificate, fixture.leaf_der);
        assert_eq!(
            socket_count(directory.path()),
            0,
            "the relay closes with its call"
        );
    }
    assert_eq!(
        *parent.lines.lock().unwrap(),
        ["8.8.8.8:8700", "8.8.8.8:8700"]
    );
    assert_eq!(miner.requests.lock().unwrap().len(), 2);
    let sent = parent.sent.lock().unwrap().clone();
    assert_eq!(
        &sent[..2],
        &[0x16, 0x03],
        "the module sends TLS records only"
    );
    assert!(!contains(&sent, b"/v1/attest"));
    assert!(!contains(&sent, hex::encode([0x5a; 32]).as_bytes()));
    assert!(transport
        .attest("not-an-address", [0x5c; 32])
        .await
        .is_err());
    assert_eq!(parent.lines.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn daughter_check_uses_a_relay_to_exactly_the_daughter_ip_on_8700() {
    let fixture = SyntheticSnp::with_ips(&["8.8.8.8"]);
    let daughter = TlsPeer::start(fixture.server_config(), |request| {
        assert_eq!(request.target, "/v1/sandbox/attest");
        Reply::json(200, serde_json::from_slice(&request.body).unwrap())
    })
    .await;
    let parent = fake_parent(Some(daughter.address)).await;
    let directory = socket_directory();
    let transport = NitroMinerTransport::for_test(
        Relays::for_test(directory.path().to_owned(), parent.address),
        vec![fixture.root_der.clone()],
    );
    let (body, leaf) = transport
        .daughter_boot(MACHINE_ADDRESS, [0x5a; 32])
        .await
        .expect("TLS to the exact IP through the relay");
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"challenge":hex::encode([0x5a; 32]),"stage":"boot"})
    );
    assert_eq!(leaf, fixture.leaf_der);
    assert_eq!(*parent.lines.lock().unwrap(), ["8.8.8.8:8700"]);
    assert_eq!(socket_count(directory.path()), 0);
    assert!(transport
        .daughter_boot("10.1.2.3", [0x5a; 32])
        .await
        .is_err());
    assert_eq!(parent.lines.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn console_requests_leave_the_enclave_as_tls_to_the_profile_origin() {
    let parent = fake_parent(None).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let origins = relays
        .origins(
            &console_profile("vpsbg", &[("api", "https://api.vpsbg.eu")]),
            [7; 32],
        )
        .unwrap();
    assert!(origins
        .send(console_request("/v1/servers?token=synthetic-secret"))
        .await
        .is_err());
    assert_eq!(*parent.lines.lock().unwrap(), ["api.vpsbg.eu:443"]);
    let sent = parent.sent.lock().unwrap().clone();
    assert_eq!(&sent[..2], &[0x16, 0x03], "a TLS handshake record");
    assert!(
        contains(&sent, b"api.vpsbg.eu"),
        "the ClientHello names the origin"
    );
    assert!(!contains(&sent, b"/v1/servers"));
    assert!(!contains(&sent, b"synthetic-secret"));
}

#[tokio::test]
async fn enclave_refuses_profiles_without_one_exact_https_origin() {
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), "127.0.0.1:9".parse().unwrap());
    let cases: [&[(&str, &str)]; 4] = [
        &[],
        &[
            ("api", "https://api.vpsbg.eu"),
            ("upload", "https://upload.vpsbg.eu"),
        ],
        &[("api", "https://*.vpsbg.eu")],
        &[("api", "http://api.vpsbg.eu")],
    ];
    for origins in cases {
        let profile = console_profile("vpsbg", origins);
        assert!(relays.origins(&profile, [7; 32]).is_err(), "{origins:?}");
    }
    assert_eq!(socket_count(directory.path()), 0);
    let shared = console_profile(
        "vpsbg",
        &[
            ("api", "https://api.vpsbg.eu"),
            ("upload", "https://api.vpsbg.eu:443"),
        ],
    );
    assert!(relays.origins(&shared, [7; 32]).is_ok());
}

/// T §22: "for section 22.1 it connects only to a miner address" on port 8700.
#[test]
fn miner_check_destination_is_exactly_a_public_miner_on_8700() {
    for allowed in [
        "8.8.8.8:8700",
        "1.1.1.1:8700",
        "[2001:4860:4860::8888]:8700",
        "[2a00:1450:4001:82a::200e]:8700",
        // Global unicast beside the special-purpose ranges.
        "[2001:200::1]:8700",
        "[2001:db7:ffff::1]:8700",
        "[2001:db9::1]:8700",
        "[2003::1]:8700",
        "[2620:4f:7fff::1]:8700",
        "[2620:4f:8001::1]:8700",
        "[3fff:1000::1]:8700",
    ] {
        assert!(public_miner(allowed), "{allowed}");
    }
    for refused in [
        "",
        "api.vpsbg.eu:443",
        "kdsintf.amd.com:443",
        ":443",
        "api.vpsbg.eu",
        "api.vpsbg.eu:80",
        "api.vpsbg.eu:443 ",
        "API.VPSBG.EU:443",
        "upload.vpsbg.eu:443",
        "kdsintf.amd.com:80",
        "chain.example:443",
        "chain.example:8443",
        "8.8.8.8:443",
        "8.8.8.8:870",
        "8.8.8.8:08700",
        "08.8.8.8:8700",
        "8.8.8.8.:8700",
        "8.8.8:8700",
        "134744072:8700",
        "0x8.8.8.8:8700",
        "10.1.2.3:8700",
        "100.64.0.1:8700",
        "127.0.0.1:8700",
        "169.254.169.254:8700",
        "169.254.169.254:80",
        "172.16.0.1:8700",
        "192.168.1.1:8700",
        "203.0.113.7:8700",
        "0.0.0.0:8700",
        "224.0.0.1:8700",
        "255.255.255.255:8700",
        "localhost:8700",
        "miner.example:8700",
        // IPv6 only bracketed, canonical (RFC 5952) and on port 8700.
        "2001:4860:4860::8888:8700",
        "[2001:4860:4860::8888]",
        "[2001:4860:4860::8888]:443",
        "[2001:4860:4860::8888]:870",
        "[2001:4860:4860::8888]:08700",
        "[2001:4860:4860:0:0:0:0:8888]:8700",
        "[2001:4860:4860::08888]:8700",
        "[2A00:1450:4001:82A::200E]:8700",
        "[2001:4860:4860::8888%1]:8700",
        "[[2001:4860:4860::8888]]:8700",
        "[ 2001:4860:4860::8888]:8700",
        "2001:4860:4860::8888]:8700",
        "[2001:4860:4860::8888:8700",
        // IPv4 in IPv6 forms: mapped, compatible, NAT64, 6to4 and Teredo.
        "[::ffff:8.8.8.8]:8700",
        "[::ffff:808:808]:8700",
        "[::808:808]:8700",
        "[64:ff9b::808:808]:8700",
        "[64:ff9b:1::808:808]:8700",
        "[2002:808:808::1]:8700",
        "[2001:0:4136:e378:8000:63bf:3fff:fdd2]:8700",
        // Other IANA special-purpose entries, globally reachable or not.
        "[2001:1::1]:8700",
        "[2001:1::2]:8700",
        "[2001:1::3]:8700",
        "[2001:2::1]:8700",
        "[2001:3::1]:8700",
        "[2001:4:112::1]:8700",
        "[2001:10::1]:8700",
        "[2001:20::1]:8700",
        "[2001:30::1]:8700",
        "[2001:1ff:ffff::1]:8700",
        "[2001:db8::1]:8700",
        "[2620:4f:8000::1]:8700",
        "[3fff::1]:8700",
        "[3fff:fff:ffff::1]:8700",
        "[5f00::1]:8700",
        // Outside 2000::/3.
        "[1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:8700",
        "[4000::1]:8700",
        "[100::1]:8700",
        "[fc00::1]:8700",
        "[fd00:ec2::254]:8700",
        "[fe80::1]:8700",
        "[ff02::1]:8700",
        "[::1]:8700",
        "[::]:8700",
    ] {
        assert!(!public_miner(refused), "{refused}");
    }
}

/// Every block of the IANA IPv4 special-purpose registry (snapshot of
/// 2025-10-09, as for `SPECIAL_IPV6`).
const IANA_IPV4: [&str; 26] = [
    "0.0.0.0/8",
    "0.0.0.0/32",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.0.0/29",
    "192.0.0.8/32",
    "192.0.0.9/32",
    "192.0.0.10/32",
    "192.0.0.170/32",
    "192.0.0.171/32",
    "192.0.2.0/24",
    "192.31.196.0/24",
    "192.52.193.0/24",
    "192.88.99.0/24",
    "192.88.99.2/32",
    "192.168.0.0/16",
    "192.175.48.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "240.0.0.0/4",
    "255.255.255.255/32",
];

#[test]
fn miner_check_refuses_every_iana_special_purpose_ipv4_block() {
    let blocks: Vec<(u32, u32, &str)> = IANA_IPV4
        .iter()
        .map(|block| {
            let (base, length) = block.split_once('/').unwrap();
            let first = u32::from(base.parse::<Ipv4Addr>().unwrap());
            let last = first | u32::MAX.checked_shr(length.parse().unwrap()).unwrap_or(0);
            (first, last, *block)
        })
        .collect();
    // The narrowest block holding an address, globally reachable or not;
    // multicast lies outside the registry and is no miner address either.
    let special = |address: u32| {
        blocks
            .iter()
            .filter(|(first, last, _)| (*first..=*last).contains(&address))
            .min_by_key(|(first, last, _)| last - first)
            .map(|(_, _, block)| *block)
            .or((address >> 28 == 0xe).then_some("224.0.0.0/4"))
    };
    let mut wrong = std::collections::BTreeMap::<&str, Vec<Ipv4Addr>>::new();
    for (first, last, _) in &blocks {
        // First, middle and last address, and both neighbours.
        let probes = [
            Some(*first),
            Some(first + (last - first) / 2),
            Some(*last),
            first.checked_sub(1),
            last.checked_add(1),
        ];
        for address in probes.into_iter().flatten() {
            let block = special(address);
            if public_miner(&format!("{}:8700", Ipv4Addr::from(address))) != block.is_none() {
                let entry = wrong
                    .entry(block.unwrap_or("outside every block"))
                    .or_default();
                if !entry.contains(&Ipv4Addr::from(address)) {
                    entry.push(Ipv4Addr::from(address));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "wrong outcomes by narrowest block: {wrong:?}"
    );
}

/// A local TCP server that counts connections and echoes what it receives.
struct Echo {
    address: SocketAddr,
    connections: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn echo() -> Echo {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = connections.clone();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    Echo {
        address,
        connections,
        task,
    }
}

/// Sends `preface` to the parent's egress port and returns what comes back
/// before the parent closes the connection.
async fn through_egress(egress: SocketAddr, preface: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(egress).await.unwrap();
    stream.write_all(preface).await.unwrap();
    let mut answer = Vec::new();
    let mut chunk = [0; 64];
    while let Ok(Ok(length)) =
        tokio::time::timeout(Duration::from_secs(2), stream.read(&mut chunk)).await
    {
        if length == 0 {
            break;
        }
        answer.extend_from_slice(&chunk[..length]);
        if answer.ends_with(b"ping") {
            break;
        }
    }
    answer
}

/// T §22: the parent "connects to that destination, whatever it names, because it cannot know in
/// advance the network nodes that the AVM SDK selects"; only a line that is no destination is
/// closed unanswered.
#[tokio::test]
async fn parent_egress_carries_bytes_to_whatever_destination_the_module_names() {
    let first = echo().await;
    let second = echo().await;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let egress = listener.local_addr().unwrap();
    let parent = tokio::spawn(serve_egress(listener));
    for destination in [
        format!("localhost:{}", first.address.port()),
        format!("127.0.0.1:{}", second.address.port()),
    ] {
        assert_eq!(
            through_egress(egress, format!("{destination}\nping").as_bytes()).await,
            b"ping"
        );
    }
    assert_eq!(first.connections.load(Ordering::SeqCst), 1);
    assert_eq!(second.connections.load(Ordering::SeqCst), 1);
    let listed = format!("localhost:{}", first.address.port());
    for preface in [
        format!("{listed} \nping").into_bytes(),
        format!("\0{listed}\nping").into_bytes(),
        [b'a'; 300].to_vec(),
        format!("{}{listed}\nping", "a".repeat(300)).into_bytes(),
    ] {
        assert!(through_egress(egress, &preface).await.is_empty());
    }
    assert_eq!(first.connections.load(Ordering::SeqCst), 1);
    assert!(!parent.is_finished());
    parent.abort();
}

/// T §16 item 2: the parent's relay lines go to stdout. A child run of this test relays one
/// connection that reaches its destination and one that does not; its stderr stays empty.
#[tokio::test]
async fn parent_egress_lines_go_to_stdout() {
    const CHILD: &str = "TEE_DEPLOY_TEST_EGRESS_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let path = module_path!().split_once("::").unwrap().1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("{path}::parent_egress_lines_go_to_stdout"),
            ])
            .arg("--nocapture")
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}{stderr}");
        assert_eq!(stderr, "", "{stdout}");
        for (word, count) in [("attempt", 2), ("success", 1), ("failure", 1)] {
            let line = format!("outbound connect {word} destination=127.0.0.1:");
            assert_eq!(stdout.matches(&line).count(), count, "{stdout}");
        }
        return;
    }
    let reached = echo().await;
    // Bound without listening: the port refuses connections and nobody else can take it.
    let closed = tokio::net::TcpSocket::new_v4().unwrap();
    closed.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let unreached = closed.local_addr().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let egress = listener.local_addr().unwrap();
    let parent = tokio::spawn(serve_egress(listener));
    let preface = format!("127.0.0.1:{}\nping", reached.address.port());
    assert_eq!(through_egress(egress, preface.as_bytes()).await, b"ping");
    assert!(through_egress(egress, format!("{unreached}\n").as_bytes())
        .await
        .is_empty());
    parent.abort();
}

#[tokio::test]
async fn module_tls_crosses_the_parent_to_the_origin_resolved_there() {
    let origin = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = origin.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let record = received.clone();
    let origin = tokio::spawn(async move {
        while let Ok((mut stream, _)) = origin.accept().await {
            let first = first_record(&mut stream).await;
            record.lock().unwrap().push(first);
        }
    });
    let listed = format!("https://localhost:{port}");
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let egress = listener.local_addr().unwrap();
    let parent = tokio::spawn(serve_egress(listener));
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), egress);
    let origins = relays
        .origins(
            &console_profile("local", &[("api", listed.as_str())]),
            [7; 32],
        )
        .unwrap();
    assert!(origins.send(console_request("/v1/servers")).await.is_err());
    let received = received.lock().unwrap().clone();
    assert_eq!(received.len(), 1);
    assert_eq!(
        &received[0][..2],
        &[0x16, 0x03],
        "the parent removed its line"
    );
    assert!(contains(&received[0], b"localhost"));
    assert!(!contains(&received[0], b"/v1/servers"));
    parent.abort();
    origin.abort();
}

#[tokio::test]
async fn parent_forwards_operator_tls_unchanged_and_offers_no_plaintext_path() {
    let module = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let module_address = module.local_addr().unwrap();
    let serving = tokio::spawn(tls_module().serve(module));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let forwarded = listener.local_addr().unwrap();
    let parent = tokio::spawn(serve_ingress(listener, Endpoint::Tcp(module_address)));
    assert_no_plaintext_answer(TcpStream::connect(forwarded).await.unwrap()).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .tls_info(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    assert_attested_status(
        client
            .get(format!("https://{forwarded}/v1/status"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert!(!parent.is_finished());
    parent.abort();
    serving.abort();
}

#[tokio::test]
async fn ipv6_miner_check_leaves_as_the_bracketed_canonical_ip() {
    let parent = fake_parent(None).await;
    let directory = socket_directory();
    let transport = NitroMinerTransport::for_test(
        Relays::for_test(directory.path().to_owned(), parent.address),
        vec![],
    );
    for address in ["2a00:1450:4001:82a::200e", "2A00:1450:4001:082A:0:0:0:200E"] {
        assert!(transport.attest(address, [0x5a; 32]).await.is_err());
    }
    let lines = parent.lines.lock().unwrap().clone();
    assert_eq!(lines, ["[2a00:1450:4001:82a::200e]:8700"; 2]);
    assert!(public_miner(&lines[0]));
    assert_eq!(socket_count(directory.path()), 0);
}

/// T §22: the module "for section 22.1 connects only to a miner address"; the untrusted parent
/// carries whatever the module names, so the enclave refuses any other address before it opens a
/// relay.
#[tokio::test]
async fn enclave_miner_check_refuses_a_non_miner_address_before_any_relay() {
    let parent = fake_parent(None).await;
    let directory = socket_directory();
    let transport = NitroMinerTransport::for_test(
        Relays::for_test(directory.path().to_owned(), parent.address),
        vec![],
    );
    for address in [
        "10.1.2.3",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "64:ff9b::808:808",
    ] {
        assert_eq!(
            transport.attest(address, [0x5a; 32]).await.err().as_deref(),
            Some("invalid miner address"),
            "{address}"
        );
    }
    assert!(parent.lines.lock().unwrap().is_empty());
    assert_eq!(socket_count(directory.path()), 0);
}

/// Counts the TCP sockets, other than listeners, that a descriptor still holds
/// (a nonzero inode in /proc/net/tcp or tcp6) and whose local and remote ports
/// match `filter`. A socket its owner closed keeps at most kernel state.
fn held(filter: &impl Fn(u16, u16) -> bool) -> usize {
    let mut count = 0;
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let text = std::fs::read_to_string(table).unwrap_or_default();
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let port =
                |field: &str| u16::from_str_radix(field.rsplit(':').next().unwrap(), 16).unwrap();
            if fields[3] != "0A" && fields[9] != "0" && filter(port(fields[1]), port(fields[2])) {
                count += 1;
            }
        }
    }
    count
}

/// Whether within five seconds no descriptor holds a socket `filter` matches.
async fn released(filter: impl Fn(u16, u16) -> bool) -> bool {
    for _ in 0..100 {
        if held(&filter) == 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn parent_ingress_closes_both_sides_once_the_enclave_closes() {
    // The enclave closes each connection at once, as the module does at its
    // section 17 bounds; the clients stay silent and never close.
    let enclave = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let enclave_address = enclave.local_addr().unwrap();
    let closing = tokio::spawn(async move {
        while let Ok((stream, _)) = enclave.accept().await {
            drop(stream);
        }
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let forwarded = listener.local_addr().unwrap();
    let parent = tokio::spawn(serve_ingress(listener, Endpoint::Tcp(enclave_address)));
    let mut clients = Vec::new();
    for _ in 0..4 {
        let mut client = TcpStream::connect(forwarded).await.unwrap();
        let mut byte = [0; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut byte)).await;
        assert_eq!(read.unwrap().unwrap(), 0, "the parent passes the close on");
        clients.push(client);
    }
    assert!(
        released(|local, remote| local == forwarded.port() || remote == enclave_address.port())
            .await,
        "the parent still holds sockets of connections the enclave closed"
    );
    drop(clients);
    parent.abort();
    closing.abort();
}

#[tokio::test]
async fn parent_egress_closes_both_sides_once_the_module_closes() {
    // A destination that accepts, never reads and never closes.
    let destination = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = destination.local_addr().unwrap().port();
    let kept = Arc::new(Mutex::new(Vec::new()));
    let keep = kept.clone();
    let silent = tokio::spawn(async move {
        while let Ok((stream, _)) = destination.accept().await {
            keep.lock().unwrap().push(stream);
        }
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let egress = listener.local_addr().unwrap();
    let parent = tokio::spawn(serve_egress(listener));
    for count in 1..=4 {
        let mut module = TcpStream::connect(egress).await.unwrap();
        module
            .write_all(format!("localhost:{port}\n\x16\x03\x01").as_bytes())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while kept.lock().unwrap().len() < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the parent connects to the destination");
        // The module's client gives up, as at its connect timeout, and closes.
        drop(module);
    }
    assert!(
        released(|local, remote| local == egress.port() || remote == port).await,
        "the parent still holds sockets of connections the module closed"
    );
    parent.abort();
    silent.abort();
}

#[tokio::test]
async fn relay_closes_its_parent_connection_once_the_miner_check_ends() {
    // A parent that reads the destination line, answers bytes that are no TLS
    // record and then neither answers nor closes.
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let parent_address = listener.local_addr().unwrap();
    let kept = Arc::new(Mutex::new(Vec::new()));
    let keep = kept.clone();
    let parent = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            while !matches!(stream.read_u8().await, Ok(b'\n') | Err(_)) {}
            let _ = stream.write_all(b"not a TLS record\r\n").await;
            keep.lock().unwrap().push(stream);
        }
    });
    let directory = socket_directory();
    let transport = NitroMinerTransport::for_test(
        Relays::for_test(directory.path().to_owned(), parent_address),
        vec![],
    );
    let check = tokio::time::timeout(
        Duration::from_secs(5),
        transport.attest("8.8.8.8", [0x5a; 32]),
    );
    assert!(check.await.expect("the TLS client fails at once").is_err());
    assert_eq!(kept.lock().unwrap().len(), 1);
    assert_eq!(socket_count(directory.path()), 0);
    assert!(
        released(|_, remote| remote == parent_address.port()).await,
        "the relay still holds its connection to the parent"
    );
    parent.abort();
}

/// A TLS 1.3 server config for `localhost` and its self-signed root.
fn localhost_tls() -> (rustls::ServerConfig, Vec<u8>) {
    let self_signed = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let root = self_signed.cert.der().to_vec();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![self_signed.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(self_signed.key_pair.serialize_der()).into(),
    )
    .unwrap();
    (config, root)
}

#[tokio::test]
async fn block_manager_reads_leave_through_a_relay_with_tls_ending_in_the_module() {
    let (config, root) = localhost_tls();
    let block_manager = TlsPeer::start(config, |_| Reply::json(200, json!({"data": {}}))).await;
    let parent = fake_parent(Some(block_manager.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let origin = format!("https://localhost:{}", block_manager.address.port());
    for refused in [
        "http://localhost:1",
        "https://localhost:1/graphql",
        "https://Local:1",
    ] {
        assert!(relays
            .block_manager_client(refused, std::slice::from_ref(&root))
            .is_err());
    }
    let client = relays.block_manager_client(&origin, &[root]).unwrap();
    let reply = client
        .post(format!("{origin}/graphql"))
        .json(&json!({"query": "{ blockchain { avm_events { edges { cursor } } } }"}))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), reqwest::StatusCode::OK);
    assert_eq!(block_manager.requests.lock().unwrap().len(), 1);
    assert_eq!(
        *parent.lines.lock().unwrap(),
        [format!("localhost:{}", block_manager.address.port())]
    );
    let carried = parent.sent.lock().unwrap().clone();
    assert!(!contains(&carried, b"graphql"), "the parent sees only TLS");
    assert!(!contains(&carried, b"avm_events"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_connections_for_the_sdk_leave_through_a_relay_to_each_origin() {
    let (config, root) = localhost_tls();
    let node = TlsPeer::start(config, |_| Reply::json(200, json!({"result": {}}))).await;
    let parent = fake_parent(Some(node.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.into()).unwrap();
    let runtime = tokio::runtime::Handle::current();
    let port = node.address.port();
    let reply = tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        for refused in ["ftp://localhost:1", "https://localhost", "http://Local:1"] {
            assert!(relays
                .node_connection(&runtime, refused, &roots, deadline)
                .is_err());
        }
        let mut stream = relays
            .node_connection(
                &runtime,
                &format!("https://localhost:{port}"),
                &roots,
                deadline,
            )
            .unwrap();
        stream
            .write_all(
                b"GET /v2/avm/messages/00 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        let mut reply = Vec::new();
        let _ = stream.read_to_end(&mut reply);
        reply
    })
    .await
    .unwrap();
    assert!(
        reply.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&reply)
    );
    assert_eq!(node.requests.lock().unwrap().len(), 1);
    assert_eq!(*parent.lines.lock().unwrap(), [format!("localhost:{port}")]);
    let carried = parent.sent.lock().unwrap().clone();
    assert!(
        !contains(&carried, b"/v2/avm/messages"),
        "the parent sees only TLS"
    );
    assert_eq!(
        socket_count(directory.path()),
        0,
        "the relay closes with its connection"
    );
}

#[tokio::test]
async fn sdk_node_io_times_out_during_a_stalled_tls_handshake() {
    let node = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = node.local_addr().unwrap();
    let parent = fake_parent(Some(address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let (_, root) = localhost_tls();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.into()).unwrap();
    let runtime = tokio::runtime::Handle::current();
    let io = tokio::task::spawn_blocking(move || {
        use std::io::Write;
        relays
            .node_connection(
                &runtime,
                &format!("https://localhost:{}", address.port()),
                &roots,
                std::time::Instant::now() + Duration::from_secs(15),
            )
            .unwrap()
            .write_all(b"GET /v2/avm/messages/00 HTTP/1.1\r\nHost: localhost\r\n\r\n")
    });

    // Keep the connection open after receiving the ClientHello. The watchdog
    // drops the peer even if the connector leaves the blocking I/O unresolved.
    let error = tokio::time::timeout(Duration::from_secs(30), async {
        let (mut peer, _) = node.accept().await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 0x16);
        let result = io.await.unwrap();
        drop(peer);
        result
    })
    .await
    .expect("stalled TLS I/O exceeded the test watchdog")
    .expect_err("the local peer did not complete TLS");
    assert!(
        matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        "expected the socket I/O timeout, got {error}"
    );
}

#[tokio::test]
async fn the_node_relay_refuses_a_plaintext_producer_before_opening_a_socket() {
    let directory = socket_directory();
    let parent = fake_parent(None).await;
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let runtime = tokio::runtime::Handle::current();
    let rejected = tokio::task::spawn_blocking(move || {
        relays
            .node_connection(
                &runtime,
                "http://localhost:8600",
                &rustls::RootCertStore::empty(),
                std::time::Instant::now() + Duration::from_secs(15),
            )
            .is_err()
    })
    .await
    .unwrap();
    assert!(rejected);
    assert!(parent.lines.lock().unwrap().is_empty());
    assert_eq!(socket_count(directory.path()), 0);
}

#[test]
fn the_deployment_answer_encodes_the_w1_call_with_one_fixed_tariff() {
    let answer = crate::orders::DeployAnswer {
        nitro_verifier: [0x12; 64],
        answer: b"exact TDA2".to_vec(),
        answer_sig: [0x24; 64],
        relay: Some(("dispose", [0x34; 32])),
    };
    let arguments = answer.wallet_arguments(17);
    assert_eq!(&arguments[..64], &answer.nitro_verifier);
    assert_eq!(
        &arguments[64..72],
        &tee_seller::method_id("tee.deploy_answer").to_le_bytes()
    );
    assert_eq!(&arguments[72..76], &1u32.to_le_bytes());
    assert_eq!(&arguments[76..80], &2u32.to_le_bytes());
    assert_eq!(
        &arguments[80..96],
        &tee_seller::VERIFIER_CALL_FEE.to_le_bytes()
    );
    assert_eq!(&arguments[96..112], &17u128.to_le_bytes());
    assert_eq!(
        &arguments[112..116],
        &(answer.body().len() as u32).to_le_bytes()
    );
    assert_eq!(&arguments[116..], answer.body());
}

/// A stand-in for the AVM SDK proof check: a row proves its event only when it carries the
/// record that its block would hold.
struct RecordProof;

impl tee_seller::network::EventProof for RecordProof {
    fn linked_input(&self, _: &Value, _: &Value) -> Option<(u64, Vec<u8>)> {
        None
    }
    fn record(&self, row: &Value, block: &Value) -> Option<Vec<u8>> {
        (block["block_id"] == row["block_id"])
            .then(|| hex::decode(row["record"].as_str()?).ok())
            .flatten()
    }
    /// The row's `message`: the emitter, the event name, its fields and the inbound body.
    fn prove_message(
        &self,
        row: &Value,
        block: &Value,
    ) -> Option<(tee_event_proof::Event, tee_event_proof::Inbound)> {
        let message = row["message"].as_object()?;
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        let emitter = text(&message["emitter"]);
        let half = |at: usize| {
            hex::decode(&emitter[at..at + 64])
                .unwrap()
                .try_into()
                .unwrap()
        };
        let event = tee_event_proof::Event {
            block_id: text(&block["block_id"]),
            src_dapp_id: emitter[..64].to_owned(),
            src_account: emitter[64..].to_owned(),
            tx_hash: String::new(),
            lt: "1".into(),
            time: 0,
            seq: 0,
            kind: "EXTERNAL".into(),
            event_class: message.get("class").map_or_else(String::new, text),
            event_name: text(&message["name"]),
            topics: vec![emitter.clone()],
            fields: message["fields"]
                .as_array()?
                .iter()
                .map(|field| tee_event_proof::EventField {
                    name: text(&field[0]),
                    kind: text(&field[1]),
                    value: Some(text(&field[2])),
                })
                .collect(),
        };
        let inbound = tee_event_proof::Inbound {
            hash: [0; 32],
            source: None,
            destination: (half(0), half(64)),
            signer: None,
            method_id: 0,
            deploy: false,
            body: hex::decode(message["body"].as_str()?).unwrap(),
            event_index: 0,
        };
        Some((event, inbound))
    }
}

/// A Block Manager whose `deploy.order` rows are `orders`, each a record and whether its proof
/// holds; every other query has no rows.
fn block_manager(orders: Vec<(Vec<u8>, bool)>) -> impl Fn(&Observed) -> Reply + Send + Sync {
    events_manager("deploy.order", orders)
}

/// `block_manager` whose rows are the events `name`.
fn events_manager(
    name: &'static str,
    orders: Vec<(Vec<u8>, bool)>,
) -> impl Fn(&Observed) -> Reply + Send + Sync {
    move |request| {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let query = body["query"].as_str().unwrap();
        let data = if query.contains("blocks(last: 1)") {
            json!({"blocks": {"edges": [{"node": {"height": 7, "gen_utime": 1_000}}]}})
        } else if query.contains("block(hash") {
            json!({"block": {"block_id": body["variables"]["hash"]}})
        } else {
            let rows: Vec<Value> = if body["variables"]["name"] == name {
                orders
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| {
                        body["variables"]["after"]
                            .as_str()
                            .is_none_or(|after| format!("{index:04}").as_str() > after)
                    })
                    .map(|(index, (record, proved))| {
                        let record = proved.then(|| hex::encode(record));
                        json!({"node": {"chain_order": format!("{index:04}"), "block_id": "b1",
                            "record": record}})
                    })
                    .collect()
            } else {
                Vec::new()
            };
            let end = rows.last().map(|row| row["node"]["chain_order"].clone());
            json!({"avm_events": {"edges": rows, "pageInfo": {"endCursor": end, "hasNextPage": false}}})
        };
        Reply::json(200, json!({"data": {"blockchain": data}}))
    }
}

fn package_ids() -> [u8; 320] {
    let mut ids = [0; 320];
    for (id, bytes) in (1..).zip(ids.chunks_mut(32)) {
        bytes.fill(id);
    }
    ids[288..].copy_from_slice(&wallet_package());
    ids
}

/// The seller program's network inputs (technical section 3.5) for a Block Manager at `origin`
/// with the trust root `root`.
fn network_inputs(origin: &str, root: &[u8]) -> Value {
    let hex64 = |byte: u8| hex::encode([byte; 32]);
    json!({
        "block_manager": origin,
        "roots": [hex::encode(root)],
        "bk_set": [],
        "bk_set_height": 0,
        "node": "http://node.invalid:8600",
        "network_id": null,
        "system_minters": [],
        "time_to_produce_block_millis": 330,
        "max_message_execution_fuel": 1_000_000,
        "fuel_per_shell": 1,
        "gosh": hex64(9),
        "packages": hex::encode(package_ids()),
        "platform": "snp",
        "fees": {"rent_per_day": "0", "payout": "0", "work": "0", "deploy": "0"},
        "storage_attachment": "1",
        "storage_interval_s": 1,
    })
}

fn deploy_order(order: u64) -> Vec<u8> {
    deploy_order_of([8; 64], b"vpsbg", &[6; 32], order)
}

fn deploy_order_of(contract: [u8; 64], provider: &[u8], release: &[u8], order: u64) -> Vec<u8> {
    use crate::local_stand::tests::{event, Field};
    let fields = [
        ("name", Field::Data(provider)),
        ("order", Field::Number(order)),
        ("price", Field::Wide(900)),
        ("provider", Field::Number(1)),
        ("release_id", Field::Data(release)),
        ("wallet", Field::Data(&[7; 64])),
    ];
    event(
        contract,
        crate::event_log_capnp::EventKind::External,
        "deploy.order",
        &fields,
    )
}

/// A packaged bundle with only the network inputs that `network_chain` reads.
fn network_bundle(network: Option<Value>) -> Vec<u8> {
    let mut bundle = packaged_bundle();
    bundle["wallet_code"] = json!({
        "code_hash": hex::encode(WALLET_CODE[0]),
        "descriptor_hash": hex::encode(WALLET_CODE[1]),
    });
    match network {
        Some(network) => bundle["network"] = network,
        None => {
            bundle.as_object_mut().unwrap().remove("network");
        }
    }
    serde_json::to_vec(&bundle).unwrap()
}

/// The chain of a module key through `relays`, with the record proof stand-in.
fn proved_chain(
    origin: &str,
    root: &[u8],
    relays: &Relays,
) -> crate::network::NetworkDeploymentChain {
    let bytes = network_bundle(Some(network_inputs(origin, root)));
    let (chain, _) = crate::runtime::network_chain_proved_by(
        &bytes,
        tls_module(),
        relays,
        Some(Arc::new(RecordProof)),
    )
    .unwrap();
    chain
}

#[tokio::test]
async fn proved_orders_come_from_the_named_block_manager_through_the_relay() {
    use crate::orders::DeploymentChain;
    let (config, root) = localhost_tls();
    let block_manager = TlsPeer::start(
        config,
        block_manager(vec![(deploy_order(7), true), (deploy_order(8), true)]),
    )
    .await;
    let parent = fake_parent(Some(block_manager.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let origin = format!("https://localhost:{}", block_manager.address.port());
    let chain = proved_chain(&origin, &root, &relays);
    let snapshot = chain.snapshot().await.unwrap();
    let orders: Vec<_> = snapshot.orders.iter().map(|order| order.order).collect();
    assert_eq!(orders, [7, 8]);
    assert_eq!((snapshot.block_height, snapshot.block_time), (7, 1_000));
    assert!(!snapshot.registration_active);
    // A later read moves on from the cursors and keeps the view.
    assert_eq!(chain.snapshot().await.unwrap().orders.len(), 2);
    assert!(parent
        .lines
        .lock()
        .unwrap()
        .iter()
        .all(|line| *line == format!("localhost:{}", block_manager.address.port())));
    let carried = parent.sent.lock().unwrap().clone();
    assert!(
        !contains(&carried, b"deploy.order"),
        "the parent sees only TLS"
    );
}

#[tokio::test]
async fn an_unproved_order_fails_the_read_and_a_foreign_root_reads_nothing() {
    use crate::orders::DeploymentChain;
    let (config, root) = localhost_tls();
    let block_manager = TlsPeer::start(
        config,
        block_manager(vec![(deploy_order(7), true), (deploy_order(8), false)]),
    )
    .await;
    let parent = fake_parent(Some(block_manager.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let origin = format!("https://localhost:{}", block_manager.address.port());
    let chain = proved_chain(&origin, &root, &relays);
    assert!(
        chain.snapshot().await.is_err(),
        "an unproved event is not used"
    );
    let (_, other_root) = localhost_tls();
    let foreign = proved_chain(&origin, &other_root, &relays);
    assert!(foreign.snapshot().await.is_err());
}

/// 3.1, D1: a read whose later query fails moves no cursor, also not that of a query already read,
/// so the next read gives each order once.
#[tokio::test]
async fn a_failed_snapshot_moves_no_cursor_and_the_next_one_reads_every_order() {
    use crate::orders::DeploymentChain;
    let (config, root) = localhost_tls();
    let served = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let all = served.clone();
    let manager = block_manager(vec![(deploy_order(7), true), (deploy_order(8), true)]);
    // Once the orders are read, the next query of the same read fails.
    let orders_read = std::sync::atomic::AtomicBool::new(false);
    let block_manager = TlsPeer::start(config, move |request: &Observed| {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let events = body["query"].as_str().unwrap().contains("avm_events");
        if body["variables"]["name"] == "deploy.order" {
            orders_read.store(true, std::sync::atomic::Ordering::SeqCst);
        } else if events
            && orders_read.load(std::sync::atomic::Ordering::SeqCst)
            && !all.load(std::sync::atomic::Ordering::SeqCst)
        {
            return Reply::json(200, json!({"errors": [{"message": "Request timeout"}]}));
        }
        manager(request)
    })
    .await;
    let parent = fake_parent(Some(block_manager.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let origin = format!("https://localhost:{}", block_manager.address.port());
    let chain = proved_chain(&origin, &root, &relays);
    assert!(chain.snapshot().await.is_err());
    served.store(true, std::sync::atomic::Ordering::SeqCst);
    let snapshot = chain.snapshot().await.unwrap();
    let orders: Vec<_> = snapshot.orders.iter().map(|order| order.order).collect();
    assert_eq!((orders, snapshot.event_count), (vec![7, 8], 2));
}

/// A row of a Block Manager: its account, its event name and its node.
type AccountRow = ([u8; 64], &'static str, Value);
/// The account and the event name of the `avm_events` requests that fail.
type Failing = Arc<Mutex<Option<([u8; 64], Option<&'static str>)>>>;

/// A Block Manager with `rows`, in chain order, whose requests for `failing` fail.
fn rows_manager(
    rows: Arc<Mutex<Vec<AccountRow>>>,
    failing: Failing,
) -> impl Fn(&Observed) -> Reply + Send + Sync {
    let rest = block_manager(vec![]);
    move |request| {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        if !body["query"].as_str().unwrap().contains("avm_events") {
            return rest(request);
        }
        let wanted = &body["variables"];
        let of = |account: &[u8; 64]| {
            wanted["dapp"] == hex::encode(&account[..32])
                && wanted["account"] == hex::encode(&account[32..])
        };
        if failing
            .lock()
            .unwrap()
            .is_some_and(|(account, name)| of(&account) && wanted["name"] == json!(name))
        {
            return Reply::json(200, json!({"errors": [{"message": "Request timeout"}]}));
        }
        let edges: Vec<_> = (0..)
            .zip(rows.lock().unwrap().iter())
            .filter(|(index, (account, name, _))| {
                (wanted["account"].is_null() || of(account))
                    && (wanted["name"].is_null() || wanted["name"] == *name)
                    && wanted["after"]
                        .as_str()
                        .is_none_or(|after| format!("{index:04}").as_str() > after)
            })
            .map(|(index, (_, _, node))| {
                let mut node = node.clone();
                node["chain_order"] = json!(format!("{index:04}"));
                node["block_id"] = json!("b1");
                json!({"node": node})
            })
            .collect();
        let end = edges.last().map(|row| row["node"]["chain_order"].clone());
        let page = json!({"endCursor": end, "hasNextPage": false});
        let events = json!({"avm_events": {"edges": edges, "pageInfo": page}});
        Reply::json(200, json!({"data": {"blockchain": events}}))
    }
}

/// The `tee.module.active` row of the wallet of `key`, as a record and as a message.
fn active_row(inputs: &crate::orders::ChainInputs, key: [u8; 32]) -> AccountRow {
    use crate::local_stand::tests::{event, Field};
    let wallet = inputs.wallet_of(&key);
    let fields = [
        ("module_pubkey", Field::Data(&key)),
        ("nitro_epoch", Field::Number(1)),
        ("operator", Field::Data(&crate::tests::support::OPERATOR)),
        ("release_id", Field::Data(&[0x71; 32])),
    ];
    let kind = crate::event_log_capnp::EventKind::External;
    let record = event(wallet, kind, "tee.module.active", &fields);
    let mut row = message_row(wallet, "tee.module.active", json!([]), &[]);
    row.2["record"] = json!(hex::encode(record));
    row
}

/// A row that proves the event `name` of `account` with the inbound body `body`.
fn message_row(account: [u8; 64], name: &'static str, fields: Value, body: &[u8]) -> AccountRow {
    let class = tee_seller::method_id(name).to_string();
    let message = json!({"emitter": hex::encode(account), "name": name, "class": class,
        "fields": fields, "body": hex::encode(body)});
    (account, name, json!({"message": message}))
}

/// 3.1, D5: a read of the daughter facts in which one query fails moves no cursor, also not that
/// of a query already read: the next read gets every row, and the one after it only newer ones.
#[tokio::test]
async fn a_failed_read_of_the_daughter_facts_moves_no_cursor() {
    use crate::orders::DeploymentChain;
    use crate::tests::support::OPERATOR;
    let (admitted, ordered) = ("tee.daughter_release.admitted", "deploy.daughter.ordered");
    for stage in ["orders", "answers"] {
        let (rows, failing): (Arc<Mutex<Vec<AccountRow>>>, Failing) = Default::default();
        let (config, root) = localhost_tls();
        let peer = TlsPeer::start(config, rows_manager(rows.clone(), failing.clone())).await;
        let parent = fake_parent(Some(peer.address)).await;
        let directory = socket_directory();
        let relays = Relays::for_test(directory.path().to_owned(), parent.address);
        let origin = format!("https://localhost:{}", peer.address.port());
        let module = tls_module();
        let (chain, inputs) = answer_chain(&origin, &root, &relays, &module);
        let chain = chain.with_daughters(vec![crate::tests::daughter_chain::packaged()]);
        let contract = inputs.order_contract(&OPERATOR);
        let data = |length: usize| hex::encode(vec![7; length]);
        rows.lock().unwrap().extend([
            active_row(&inputs, module.core.signing_pubkey()),
            message_row(inputs.code_store, admitted, json!([]), &[]),
            message_row(
                contract,
                ordered,
                json!([
                    ["module_generation", "u64", "1"],
                    ["module_release_id", "data", data(32)],
                    ["order", "u64", "5"],
                    ["provider", "u64", "1"],
                    ["release_id", "data", data(32)],
                    ["service", "data", data(64)],
                    ["wallet", "data", data(64)],
                ]),
                &[],
            ),
            message_row(
                contract,
                "deploy.daughter.recorded",
                json!([
                    ["delivery_answer_sha256", "data", data(32)],
                    ["order", "u64", "5"],
                ]),
                &[],
            ),
        ]);
        *failing.lock().unwrap() = Some(match stage {
            "orders" => (contract, None),
            _ => (inputs.nitro_verifier, Some("deploy.result")),
        });
        // The cursors that the daughter reads of the last snapshot started from.
        let read = || {
            let mut requests = peer.requests.lock().unwrap();
            let cursors = |account: [u8; 64], name: Value| -> Vec<Value> {
                requests
                    .iter()
                    .map(|request| serde_json::from_slice::<Value>(&request.body).unwrap())
                    .filter(|body| {
                        body["query"].as_str().unwrap().contains("avm_events")
                            && body["variables"]["account"] == hex::encode(&account[32..])
                            && body["variables"]["name"] == name
                    })
                    .map(|body| body["variables"]["after"].clone())
                    .collect()
            };
            let read = [
                cursors(inputs.code_store, json!(admitted)),
                cursors(contract, Value::Null),
            ];
            requests.clear();
            read
        };
        assert!(chain.snapshot().await.is_err(), "{stage}");
        assert_eq!(read(), [[Value::Null], [Value::Null]], "{stage}");
        *failing.lock().unwrap() = None;
        chain.snapshot().await.unwrap();
        assert_eq!(read(), [[Value::Null], [Value::Null]], "{stage}");
        chain.snapshot().await.unwrap();
        assert_eq!(read(), [[json!("0001")], [json!("0003")]], "{stage}");
    }
}

/// T §22, Extensions X14: K3 admitted the packaged release with another manifest, so its orders stay
/// pending; the status names that under a fixed label, and the read and the other orders go on.
#[tokio::test]
async fn a_daughter_manifest_that_the_code_store_did_not_admit_is_reported() {
    use crate::tests::support::OPERATOR;
    let packaged = crate::tests::daughter_chain::packaged;
    for (manifest, label) in [
        ([0x22; 32], json!("daughter_manifest_mismatch")),
        (packaged().manifest_sha256, Value::Null),
    ] {
        let (rows, failing): (Arc<Mutex<Vec<AccountRow>>>, Failing) = Default::default();
        let (config, root) = localhost_tls();
        let peer = TlsPeer::start(config, rows_manager(rows.clone(), failing)).await;
        let parent = fake_parent(Some(peer.address)).await;
        let directory = socket_directory();
        let relays = Relays::for_test(directory.path().to_owned(), parent.address);
        let origin = format!("https://localhost:{}", peer.address.port());
        let module = tls_module();
        let (chain, inputs) = answer_chain(&origin, &root, &relays, &module);
        let chain = chain.with_daughters(vec![packaged()]);
        let contract = inputs.order_contract(&OPERATOR);
        let record = deploy_order_of(contract, b"dummy", &[6; 32], 5);
        let mut order = message_row(contract, "deploy.order", json!([]), &[]);
        order.2["record"] = json!(hex::encode(record));
        rows.lock().unwrap().extend([
            active_row(&inputs, module.core.signing_pubkey()),
            message_row(
                inputs.code_store,
                "tee.daughter_release.admitted",
                json!([
                    ["manifest_sha256", "data", hex::encode(manifest)],
                    ["platform", "data", hex::encode("snp")],
                    [
                        "release_id",
                        "data",
                        hex::encode(packaged().manifest.release_id)
                    ],
                ]),
                &[],
            ),
            order,
        ]);
        let view = module.read_view(&chain, &inputs).await.unwrap().unwrap();
        assert_eq!(view.orders.len(), 1);
        assert_eq!(module.status()["order_worker"]["snapshot_error"], label);
    }
}

/// `RecordProof` for the records; the message of a row is the proved pair that it numbers.
struct ProvedPairs(Vec<(tee_event_proof::Event, tee_event_proof::Inbound)>);

impl tee_seller::network::EventProof for ProvedPairs {
    fn linked_input(&self, _: &Value, _: &Value) -> Option<(u64, Vec<u8>)> {
        None
    }
    fn record(&self, row: &Value, block: &Value) -> Option<Vec<u8>> {
        RecordProof.record(row, block)
    }
    fn prove_message(
        &self,
        row: &Value,
        _: &Value,
    ) -> Option<(tee_event_proof::Event, tee_event_proof::Inbound)> {
        self.0.get(row["pair"].as_u64()? as usize).cloned()
    }
}

/// An account read of a contract with `shell`, whose `bytes` of storage are paid up to `last_paid`.
fn account_reply(address: [u8; 64], shell: u128, bytes: u32, last_paid: u32) -> Reply {
    use base64::Engine;
    let code = [&[1][..], &[7; 32]].concat();
    let mut boc = vec![2, 0, 0, 0];
    boc.extend(address);
    boc.extend(bytes.to_le_bytes());
    boc.extend(last_paid.to_le_bytes());
    boc.extend([0; 9]); // no debt, owner nonce.
    boc.extend(1u64.to_le_bytes());
    boc.extend(tee_market_api::SHELL_CURRENCY_ID.to_le_bytes());
    boc.extend(shell.to_le_bytes());
    boc.extend(&code);
    boc.extend(1u32.to_le_bytes());
    boc.extend(&code);
    boc.push(1);
    boc.extend(tee_market_api::blake3::hash(b""));
    boc.push(1);
    boc.extend(0u64.to_le_bytes());
    let boc = base64::engine::general_purpose::STANDARD.encode(boc);
    Reply::json(200, json!({ "boc": boc }))
}

/// GOSH Sandbox §2, step 3: the chain view of the module reads the balance and the storage rent
/// of a waiting buyer order; without the money for the rental at the end of the provider's hour,
/// or without an answer, its daughter order starts no provider create.
#[tokio::test]
async fn the_chain_view_withholds_an_order_that_does_not_hold_its_rent() {
    use crate::daughter::BuyerOrder;
    use crate::orders::DeploymentChain;
    use crate::tests::{daughter_chain, support::OPERATOR};
    let release = daughter_chain::release();
    let mut daughters = daughter_chain::chain(3);
    // The newest block is at 1000; the R2 order at 900 is delivered at most an hour later.
    for (event, _) in &mut daughters.orders {
        event.time = 900;
    }
    let (order, created) = daughters.leases.pop_first().unwrap();
    let rent = 60 * 5;
    let needed = rent + tee_market_api::PAYOUT_FEE + 100 * (900 + 3600 - 600);
    for (balance, funded) in [
        (Some(needed), true),
        (Some(needed - 1), false),
        (None, false),
    ] {
        let (rows, failing): (Arc<Mutex<Vec<AccountRow>>>, Failing) = Default::default();
        let (config, root) = localhost_tls();
        let graphql = rows_manager(rows.clone(), failing);
        let peer = TlsPeer::start(config, move |request| {
            if !request.target.starts_with("/v2/account?") {
                return graphql(request);
            }
            assert!(request.target.contains(&hex::encode(&order[32..])));
            balance.map_or_else(
                || Reply::json(404, json!({})),
                |shell| account_reply(order, shell, 100, 600),
            )
        })
        .await;
        let parent = fake_parent(Some(peer.address)).await;
        let directory = socket_directory();
        let relays = Relays::for_test(directory.path().to_owned(), parent.address);
        let origin = format!("https://localhost:{}", peer.address.port());
        let module = tls_module();
        let mut network = network_inputs(&origin, &root);
        network["gosh"] = json!(hex::encode(release.network));
        network["packages"] = json!(hex::encode(release.market_package_vector));
        let packages =
            PackageIds::from_hex(network["packages"].as_str().unwrap()).expect("K1 packages");
        let code_store = tee_seller::k1::code_store(&packages, &release.network);
        let mut pairs = daughters.k3.clone();
        for (event, inbound) in &mut pairs {
            event.src_dapp_id = hex::encode(&code_store[..32]);
            event.src_account = hex::encode(&code_store[32..]);
            event.topics = vec![hex::encode(code_store)];
            inbound.destination = (
                code_store[..32].try_into().unwrap(),
                code_store[32..].try_into().unwrap(),
            );
        }
        pairs.extend(daughters.orders.iter().chain(&created).cloned());
        {
            let mut rows = rows.lock().unwrap();
            for (index, (event, _)) in pairs.iter().enumerate() {
                let source = format!("{}{}", event.src_dapp_id, event.src_account);
                let source: [u8; 64] = hex::decode(source).unwrap().try_into().unwrap();
                let mut row = json!({ "pair": index });
                if event.event_name == "deploy.order" {
                    let record = deploy_order_of(source, b"dummy", &[0x71; 32], 1);
                    row["record"] = json!(hex::encode(record));
                }
                rows.push((source, event.event_name.clone().leak(), row));
            }
        }
        let (chain, inputs) = crate::runtime::network_chain_proved_by(
            &network_bundle(Some(network)),
            module.clone(),
            &relays,
            Some(Arc::new(ProvedPairs(pairs))),
        )
        .unwrap();
        assert_eq!(inputs.code_store, code_store);
        rows.lock()
            .unwrap()
            .push(active_row(&inputs, module.core.signing_pubkey()));
        let chain = chain.with_daughters(vec![daughter_chain::packaged()]);
        let snapshot = chain.snapshot().await.unwrap();
        assert_eq!(snapshot.operator, Some(OPERATOR));
        assert_eq!(snapshot.daughters.len(), 1);
        let buyer = &snapshot.daughters[0].buyer;
        if funded {
            assert!(matches!(buyer, BuyerOrder::Pending { .. }), "{buyer:?}");
        } else {
            assert_eq!(*buyer, BuyerOrder::Unknown, "{balance:?}");
        }
    }
}

/// 3.1, D3: while the events of one earlier module wallet cannot be read, the module has no list of
/// earlier sends; the next read gives the sends of every earlier wallet once.
#[tokio::test]
async fn a_failed_read_of_an_earlier_wallet_gives_no_sends_and_the_next_one_gives_all() {
    use crate::answer::{self, Answer, AnswerBody, Step};
    use crate::orders::{DeployAnswer, DeploymentChain};
    use crate::tests::support::OPERATOR;
    let (rows, failing): (Arc<Mutex<Vec<AccountRow>>>, Failing) = Default::default();
    let (config, root) = localhost_tls();
    let peer = TlsPeer::start(config, rows_manager(rows.clone(), failing.clone())).await;
    let parent = fake_parent(Some(peer.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let origin = format!("https://localhost:{}", peer.address.port());
    let module = tls_module();
    let (chain, inputs) = answer_chain(&origin, &root, &relays, &module);
    let contract = inputs.order_contract(&OPERATOR);
    let order = deploy_order_of(contract, b"dummy", &[6; 32], 5);
    rows.lock().unwrap().extend([
        active_row(&inputs, module.core.signing_pubkey()),
        active_row(&inputs, [0x44; 32]),
        active_row(&inputs, [0x45; 32]),
        (
            contract,
            "deploy.order",
            json!({"record": hex::encode(order)}),
        ),
    ]);
    for (key, order) in [([0x44; 32], 5), ([0x45; 32], 6)] {
        let answer = answer::encode(&Answer {
            module_pubkey: key,
            module_release_id: [0x71; 32],
            wallet: [7; 64],
            order,
            attempt: 1,
            delete_failures: vec![],
            body: AnswerBody::Failure {
                code: "provider_error".into(),
                step: Step::Upload,
                machine_id: "123".into(),
                image_id: String::new(),
            },
        })
        .unwrap();
        let arguments = DeployAnswer {
            nitro_verifier: inputs.nitro_verifier,
            answer,
            answer_sig: [1; 64],
            relay: None,
        }
        .wallet_arguments(7);
        let body = [&(arguments.len() as u32).to_le_bytes()[..], &arguments].concat();
        let fields = json!([["nonce", "u64", "77"]]);
        let sent = message_row(inputs.wallet_of(&key), "tee.wallet.sent", fields, &body);
        rows.lock().unwrap().push(sent);
    }
    *failing.lock().unwrap() = Some((inputs.wallet_of(&[0x45; 32]), None));
    assert!(chain.snapshot().await.is_err());
    *failing.lock().unwrap() = None;
    for _ in 0..2 {
        let sends = chain.snapshot().await.unwrap().prior_sends.unwrap();
        let orders: Vec<_> = sends.iter().map(|send| send.order).collect();
        assert_eq!(orders, [5, 6]);
    }
}

#[tokio::test]
async fn the_normal_build_chain_needs_the_release_network_inputs_and_k1_addresses() {
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), "127.0.0.1:9".parse().unwrap());
    let module = tls_module();
    assert!(crate::runtime::network_chain(&network_bundle(None), module.clone(), &relays).is_err());
    let (_, root) = localhost_tls();
    let mut plain = network_inputs("http://localhost:1", &root);
    assert!(crate::runtime::network_chain(
        &network_bundle(Some(plain.clone())),
        module.clone(),
        &relays
    )
    .is_err());
    plain["block_manager"] = json!("https://localhost:1");
    let (_, inputs) =
        crate::runtime::network_chain(&network_bundle(Some(plain)), module.clone(), &relays)
            .unwrap();
    let packages = tee_seller::k1::PackageIds::Legacy(package_ids());
    assert_eq!(
        inputs.nitro_verifier,
        tee_seller::k1::nitro_verifier(&packages, &[9; 32])
    );
    assert_eq!(
        inputs.code_store,
        tee_seller::k1::code_store(&packages, &[9; 32])
    );
    let pubkey = module.core.signing_pubkey();
    assert_eq!(
        inputs.wallet_of(&pubkey),
        tee_seller::k1::wallet(&packages, &[9; 32], &pubkey)
    );
}

fn answer_chain(
    origin: &str,
    root: &[u8],
    relays: &Relays,
    module: &Arc<Deployment>,
) -> (
    crate::network::NetworkDeploymentChain,
    crate::orders::ChainInputs,
) {
    let mut network = network_inputs(origin, root);
    network["node"] = json!(origin);
    network["network_id"] = json!(hex::encode([0x33; 32]));
    crate::runtime::network_chain_proved_by(
        &network_bundle(Some(network)),
        module.clone(),
        relays,
        Some(Arc::new(RecordProof)),
    )
    .unwrap()
}

fn posted_message(request: &Observed) -> Vec<u8> {
    use base64::Engine;
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    base64::engine::general_purpose::STANDARD
        .decode(body[0]["body"].as_str().unwrap())
        .unwrap()
}

fn native_message_id(message: &[u8]) -> String {
    let mut hash = blake3::Hasher::new();
    hash.update(b"AVM_EXTERNAL_MESSAGE_ID");
    hash.update(message);
    hash.finalize().to_hex().to_string()
}

#[tokio::test]
async fn signed_answer_follows_the_producer_with_one_native_identity() {
    use crate::orders::{DeployAnswer, DeploymentChain, INGRESS_LIFETIME_S};
    use ed25519_dalek::{Signature, VerifyingKey};

    let (config, root) = localhost_tls();
    let node = TlsPeer::start(config, |request| match request.method.as_str() {
        "POST" if request.headers["host"].ends_with(":8601") => {
            let producer = request.headers["host"].replace(":8601", ":8602");
            Reply::json(
                400,
                json!({
                    "error": {"code": "WRONG_PRODUCER", "data": {"producers": [producer]}}
                }),
            )
        }
        "POST" => Reply::json(
            200,
            json!({
                "result": {"message_hash": native_message_id(&posted_message(request))}
            }),
        ),
        "GET" => Reply::json(200, json!({"result": {"status": "consumed"}})),
        method => panic!("unexpected node request: {method}"),
    })
    .await;
    let parent = fake_parent(Some(node.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let module = tls_module();
    let (chain, inputs) = answer_chain("https://localhost:8601", &root, &relays, &module);
    let answer = DeployAnswer {
        nitro_verifier: inputs.nitro_verifier,
        answer: b"original signed TDA2".to_vec(),
        answer_sig: [0x24; 64],
        relay: Some(("dispose", [0x34; 32])),
    };
    let nonce = chain
        .send(inputs.nitro_verifier, answer.clone())
        .await
        .unwrap()
        .unwrap();
    let requests = node.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].target, "/v2/avm/messages");
    assert_eq!(requests[1].target, "/v2/avm/messages");
    assert_eq!(requests[0].body, requests[1].body);
    let message = posted_message(&requests[0]);
    let id = native_message_id(&message);
    assert_eq!(requests[2].method, "GET");
    assert_eq!(requests[2].target, format!("/v2/avm/messages/{id}"));
    let native = tee_event_proof::Network::new(Some([0x33; 32]), &[])
        .unwrap()
        .inbound(&message)
        .unwrap();
    assert_eq!(hex::encode(native.hash), id);
    assert_eq!(native.method_id, tee_seller::method_id("wallet.send"));
    let wallet = inputs.wallet_of(&module.core.signing_pubkey());
    assert_eq!(
        [native.destination.0, native.destination.1].concat(),
        wallet
    );
    let arguments = answer.wallet_arguments(1_000_000);
    assert_eq!(&native.body[..4], &(arguments.len() as u32).to_le_bytes());
    assert_eq!(&native.body[4..], &arguments);
    assert_eq!(&message[32..40], &nonce.to_le_bytes());
    let created_at = u32::from_le_bytes(message[40..44].try_into().unwrap());
    let expire_at = u32::from_le_bytes(message[44..48].try_into().unwrap());
    assert_eq!(u64::from(created_at), nonce / 1000);
    assert_eq!(u64::from(expire_at - created_at), INGRESS_LIFETIME_S);
    let mut payload = blake3::Hasher::new();
    payload.update(b"AVM_EXTERNAL_SIGNED_PAYLOAD");
    payload.update(&[0x33; 32]);
    let (unsigned, signature) = message.split_at(message.len() - 64);
    payload.update(unsigned);
    let key = module.core.signing_pubkey();
    assert_eq!(native.signer, Some(key));
    VerifyingKey::from_bytes(&key)
        .unwrap()
        .verify_strict(
            payload.finalize().as_bytes(),
            &Signature::from_slice(signature).unwrap(),
        )
        .unwrap();
    assert_eq!(
        *parent.lines.lock().unwrap(),
        ["localhost:8601", "localhost:8602", "localhost:8602"]
    );
    assert!(!contains(&parent.sent.lock().unwrap(), b"/v2/avm/messages"));
}

#[tokio::test]
async fn signed_answer_keeps_the_outcome_pending_after_an_http_error() {
    use crate::orders::{DeployAnswer, DeploymentChain, SendFailure};
    let (config, root) = localhost_tls();
    let node = TlsPeer::start(config, |_| {
        Reply::json(502, json!({"error": {"code": "MESSAGE_EXPIRED"}}))
    })
    .await;
    let parent = fake_parent(Some(node.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let (chain, inputs) = answer_chain("https://localhost:8601", &root, &relays, &tls_module());
    let result = chain
        .send(
            inputs.nitro_verifier,
            DeployAnswer {
                nitro_verifier: inputs.nitro_verifier,
                answer: vec![1],
                answer_sig: [0; 64],
                relay: None,
            },
        )
        .await;
    let Err(SendFailure::Unknown(_, Some(nonce))) = result else {
        panic!("expected an unknown native outcome, got {result:?}");
    };
    let requests = node.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "POST");
    assert_eq!(&posted_message(&requests[0])[32..40], &nonce.to_le_bytes());
}

/// Test builds: a bundle with `network` runs the release's network chain, and the pinned
/// existing machine still takes one deployment attempt per `MACHINE_INTERVAL`.
#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn a_test_build_deploys_network_orders_onto_its_pinned_machine_once_per_interval() {
    use crate::orders::MACHINE_INTERVAL;
    use crate::tests::orders::{pinned_module, state, Attempt};
    let console = state(vec![Attempt::Success, Attempt::Success]);
    let module = pinned_module(console.clone());
    let orders = Arc::new(Mutex::new(Vec::new()));
    let registrations = Arc::new(Mutex::new(Vec::new()));
    let (served, registered) = (orders.clone(), registrations.clone());
    let (config, root) = localhost_tls();
    let peer = TlsPeer::start(config, move |request| {
        match (request.method.as_str(), request.target.as_str()) {
            ("POST", "/v2/avm/messages") => Reply::json(
                200,
                json!({"result": {"message_hash": native_message_id(&posted_message(request))}}),
            ),
            ("GET", _) => Reply::json(200, json!({"result": {"status": "consumed"}})),
            _ if contains(&request.body, b"\"tee.module.active\"") => {
                let registrations = registered.lock().unwrap().clone();
                events_manager("tee.module.active", registrations)(request)
            }
            _ => block_manager(served.lock().unwrap().clone())(request),
        }
    })
    .await;
    let parent = fake_parent(Some(peer.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let origin = format!("https://localhost:{}", peer.address.port());
    let mut network = network_inputs(&origin, &root);
    network["node"] = json!(origin);
    let bundle = network_bundle(Some(network));
    assert!(crate::runtime::test_stand(&bundle).unwrap().is_none());
    let (chain, inputs) = crate::runtime::network_chain_proved_by(
        &bundle,
        module.clone(),
        &relays,
        Some(Arc::new(RecordProof)),
    )
    .unwrap();
    let active = crate::local_stand::tests::event(
        inputs.wallet_of(&module.core.signing_pubkey()),
        crate::event_log_capnp::EventKind::External,
        "tee.module.active",
        &[],
    );
    registrations.lock().unwrap().push((active, true));
    // The orders come after the module's first read of the chain.
    module.process_chain(&chain, &inputs).await.unwrap();
    let contract = inputs.order_contract(&module.core.owner_account().unwrap());
    let release: [u8; 32] = Sha256::digest(IMAGE).into();
    let order = |order| (deploy_order_of(contract, b"dummy", &release, order), true);
    let answers = || {
        let requests = peer.requests.lock().unwrap();
        let sent = |request: &&Observed| request.target == "/v2/avm/messages";
        requests.iter().filter(sent).count()
    };
    let plans = || console.lock().unwrap().plans.len();
    orders.lock().unwrap().push(order(1));
    module.process_chain(&chain, &inputs).await.unwrap();
    assert_eq!((plans(), answers()), (1, 1));
    let calls = console.lock().unwrap().calls.len();
    orders.lock().unwrap().push(order(2));
    module.process_chain(&chain, &inputs).await.unwrap();
    assert_eq!(console.lock().unwrap().calls.len(), calls);
    assert_eq!((plans(), answers()), (1, 1));
    tokio::time::pause();
    tokio::time::advance(MACHINE_INTERVAL).await;
    tokio::time::resume();
    module.process_chain(&chain, &inputs).await.unwrap();
    assert_eq!((plans(), answers()), (2, 2));
}

/// M D3 on a network: what the module does with an order that is open when it starts follows
/// from the executed sends of the operator's earlier module wallets. The recorded failure of
/// the earlier module leads to the next attempt; an order with no earlier send is taken; an
/// earlier send with neither a result nor a refusal holds the order until that fact comes.
#[tokio::test]
async fn a_network_order_open_at_the_start_follows_the_earlier_wallets_native_outcome() {
    use crate::answer::{self, Answer, AnswerBody, Step};
    use crate::local_stand::tests::{event, Field};
    use crate::orders::{DeployAnswer, DeployResult, DEPLOY_RETRY};
    use crate::tests::orders::{module, state, Attempt};
    use crate::tests::support::OPERATOR;

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Earlier {
        Failed,
        NoSend,
        Unresolved,
    }
    /// The account, the event name and the node of a Block Manager row.
    type Row = ([u8; 64], &'static str, Value);
    for case in [Earlier::Failed, Earlier::NoSend, Earlier::Unresolved] {
        let console = state(vec![Attempt::Success]);
        let module = module(console.clone());
        let rows: Arc<Mutex<Vec<Row>>> = Arc::default();
        let served = rows.clone();
        let (config, root) = localhost_tls();
        let peer = TlsPeer::start(config, move |request| {
            match (request.method.as_str(), request.target.as_str()) {
                ("POST", "/v2/avm/messages") => {
                    let id = native_message_id(&posted_message(request));
                    return Reply::json(200, json!({"result": {"message_hash": id}}));
                }
                ("GET", _) => return Reply::json(200, json!({"result": {"status": "consumed"}})),
                _ => {}
            }
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            if !body["query"].as_str().unwrap().contains("avm_events") {
                return block_manager(vec![])(request);
            }
            let wanted = &body["variables"];
            let edges: Vec<_> = (0..)
                .zip(served.lock().unwrap().iter())
                .filter(|(index, (account, name, _))| {
                    (wanted["account"].is_null()
                        || wanted["dapp"] == hex::encode(&account[..32])
                            && wanted["account"] == hex::encode(&account[32..]))
                        && (wanted["name"].is_null() || wanted["name"] == *name)
                        && wanted["after"]
                            .as_str()
                            .is_none_or(|after| format!("{index:04}").as_str() > after)
                })
                .map(|(index, (_, _, node))| {
                    let mut node = node.clone();
                    node["chain_order"] = json!(format!("{index:04}"));
                    node["block_id"] = json!("b1");
                    json!({"node": node})
                })
                .collect();
            let end = edges.last().map(|row| row["node"]["chain_order"].clone());
            let page = json!({"endCursor": end, "hasNextPage": false});
            let events = json!({"avm_events": {"edges": edges, "pageInfo": page}});
            Reply::json(200, json!({"data": {"blockchain": events}}))
        })
        .await;
        let parent = fake_parent(Some(peer.address)).await;
        let directory = socket_directory();
        let relays = Relays::for_test(directory.path().to_owned(), parent.address);
        let origin = format!("https://localhost:{}", peer.address.port());
        let (chain, inputs) = answer_chain(&origin, &root, &relays, &module);

        let record = |account, name, fields: &[(&str, Field<'_>)]| {
            let kind = crate::event_log_capnp::EventKind::External;
            let record = event(account, kind, name, fields);
            (account, name, json!({"record": hex::encode(record)}))
        };
        let active = |key: [u8; 32]| {
            let fields = [
                ("module_pubkey", Field::Data(&key)),
                ("nitro_epoch", Field::Number(1)),
                ("operator", Field::Data(&OPERATOR)),
                ("release_id", Field::Data(&[0x71; 32])),
            ];
            record(inputs.wallet_of(&key), "tee.module.active", &fields)
        };
        let result = |answer: &[u8]| {
            let envelope = DeployAnswer {
                nitro_verifier: inputs.nitro_verifier,
                answer: answer.to_vec(),
                answer_sig: [0; 64],
                relay: None,
            };
            let result = DeployResult::from_answer(&envelope, OPERATOR).unwrap();
            let mut code = [0; 32];
            code[..result.code.len()].copy_from_slice(result.code.as_bytes());
            let fields = [
                ("answer_sha256", Field::Data(&result.answer_sha256)),
                ("attempt", Field::Number(result.attempt.into())),
                ("code", Field::Data(&code)),
                ("failed_ids", Field::Data(&[])),
                ("image_id_sha256", Field::Data(&result.image_id_sha256)),
                ("kind", Field::Number(result.kind)),
                ("machine_id_sha256", Field::Data(&result.machine_id_sha256)),
                ("operator", Field::Data(&OPERATOR)),
                ("order", Field::Number(result.order)),
                ("step", Field::Number(result.step as u64)),
                ("wallet", Field::Data(&result.wallet)),
            ];
            record(inputs.nitro_verifier, "deploy.result", &fields)
        };
        let earlier = inputs.wallet_of(&[0x44; 32]);
        let message = |name, fields: Value, body: &[u8]| {
            let message = json!({"emitter": hex::encode(earlier), "name": name, "fields": fields,
                "body": hex::encode(body)});
            (earlier, name, json!({"message": message}))
        };
        let first = answer::encode(&Answer {
            module_pubkey: [0x44; 32],
            module_release_id: [0x71; 32],
            wallet: [7; 64],
            order: 5,
            attempt: 1,
            delete_failures: vec![],
            body: AnswerBody::Failure {
                code: "provider_error".into(),
                step: Step::Upload,
                machine_id: "123".into(),
                image_id: String::new(),
            },
        })
        .unwrap();

        let contract = inputs.order_contract(&OPERATOR);
        let release: [u8; 32] = Sha256::digest(IMAGE).into();
        let order = deploy_order_of(contract, b"dummy", &release, 5);
        let mut registered = active([0x44; 32]);
        registered.2["message"] = message(registered.1, json!([]), &[]).2["message"].take();
        rows.lock().unwrap().extend([
            registered,
            active(module.core.signing_pubkey()),
            (
                contract,
                "deploy.order",
                json!({"record": hex::encode(order)}),
            ),
        ]);
        if case != Earlier::NoSend {
            let envelope = DeployAnswer {
                nitro_verifier: inputs.nitro_verifier,
                answer: first.clone(),
                answer_sig: [1; 64],
                relay: None,
            };
            let arguments = envelope.wallet_arguments(7);
            let body = [&(arguments.len() as u32).to_le_bytes()[..], &arguments].concat();
            let fields = json!([["nonce", "u64", "77"]]);
            let sent = message("tee.wallet.sent", fields, &body);
            rows.lock().unwrap().push(sent);
        }
        if case == Earlier::Failed {
            rows.lock().unwrap().push(result(&first));
        }
        // The answers that the module has sent.
        let answers = || -> Vec<(Vec<u8>, Answer)> {
            let requests = peer.requests.lock().unwrap();
            let sent = |request: &&Observed| request.target == "/v2/avm/messages";
            requests
                .iter()
                .filter(sent)
                .map(|request| {
                    let message = posted_message(request);
                    let fields = (0..message.len())
                        .filter(|&at| message[at..].starts_with(b"{\"answer\""))
                        .find_map(|at| {
                            let text = serde_json::Deserializer::from_slice(&message[at..]);
                            text.into_iter::<Value>().next()?.ok()
                        })
                        .unwrap();
                    let bytes = hex::decode(fields["answer"].as_str().unwrap()).unwrap();
                    let decoded = answer::decode(&bytes).unwrap();
                    (bytes, decoded)
                })
                .collect()
        };

        module.process_chain(&chain, &inputs).await.unwrap();
        if case == Earlier::Unresolved {
            assert!(answers().is_empty(), "the earlier answer has no outcome");
            let to = hex::encode(inputs.nitro_verifier);
            let to = format!("{}:{}", &to[..64], &to[64..]);
            let refused = json!([
                ["nonce", "u64", "77"],
                ["status", "u64", "1003"],
                ["to", "address", to]
            ]);
            let refused = message("tee.call.failed", refused, &[]);
            rows.lock().unwrap().push(refused);
            module.process_chain(&chain, &inputs).await.unwrap();
        }
        // Section 22.6: the order open at the start is first answered with `restarted`.
        let sent = answers();
        assert_eq!(sent.len(), 1, "{case:?}");
        let (bytes, restarted) = &sent[0];
        let attempt = if case == Earlier::Failed { 2 } else { 1 };
        assert_eq!(
            (restarted.order, restarted.attempt),
            (5, attempt),
            "{case:?}"
        );
        assert!(matches!(&restarted.body, AnswerBody::Failure { code, .. } if code == "restarted"));
        rows.lock().unwrap().push(result(bytes));
        module.process_chain(&chain, &inputs).await.unwrap();
        tokio::time::pause();
        tokio::time::advance(DEPLOY_RETRY).await;
        tokio::time::resume();
        module.process_chain(&chain, &inputs).await.unwrap();
        let sent = answers();
        assert_eq!(sent.len(), 2, "{case:?}");
        assert_eq!(sent[1].1.attempt, attempt + 1, "{case:?}");
        assert!(
            matches!(sent[1].1.body, AnswerBody::Success { .. }),
            "{case:?}"
        );
    }
}

/// A producer that the node names as a bare host is reached at the HTTPS port.
#[tokio::test]
async fn signed_answer_follows_a_producer_named_without_a_port() {
    use crate::orders::{DeployAnswer, DeploymentChain};
    let (config, root) = localhost_tls();
    let node = TlsPeer::start(config, |request| match request.method.as_str() {
        "POST" if request.headers["host"].ends_with(":8601") => Reply::json(
            400,
            json!({"error": {"code": "WRONG_PRODUCER", "data": {"producers": ["localhost"]}}}),
        ),
        "POST" => Reply::json(
            200,
            json!({"result": {"message_hash": native_message_id(&posted_message(request))}}),
        ),
        _ => Reply::json(200, json!({"result": {"status": "consumed"}})),
    })
    .await;
    let parent = fake_parent(Some(node.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let (chain, inputs) = answer_chain("https://localhost:8601", &root, &relays, &tls_module());
    let answer = DeployAnswer {
        nitro_verifier: inputs.nitro_verifier,
        answer: vec![1],
        answer_sig: [0; 64],
        relay: None,
    };
    let sent = chain.send(inputs.nitro_verifier, answer).await;
    assert!(matches!(sent, Ok(Some(_))), "{sent:?}");
    assert_eq!(
        *parent.lines.lock().unwrap(),
        ["localhost:8601", "localhost:443", "localhost:443"]
    );
}

/// Market K1, D2: a module on the network serves the signed deploy of its own wallet, exactly as
/// the AVM SDK's `network-deploy --committed` makes it for the same key, time and nonce.
#[tokio::test]
async fn status_serves_the_native_deploy_of_the_modules_own_wallet() {
    use ed25519_dalek::{Signature, VerifyingKey};

    let (_, root) = localhost_tls();
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), "127.0.0.1:1".parse().unwrap());
    let mut module = tls_module();
    Arc::get_mut(&mut module)
        .unwrap()
        .core
        .set_test_signing_key(&[0x55; 32]);
    assert!(module.status().get("wallet_deploy").is_none());
    let (_, inputs) = answer_chain("https://localhost:8601", &root, &relays, &module);
    let key = module.core.signing_pubkey();
    let served = module.status()["wallet_deploy"].clone();
    let packages = tee_seller::k1::PackageIds::Legacy(package_ids());
    let address = tee_seller::k1::wallet(&packages, &[9; 32], &key);
    assert_eq!(address, inputs.wallet_of(&key));
    assert_eq!(served["address"], hex::encode(address));
    let message = hex::decode(served["message"].as_str().unwrap()).unwrap();
    assert_eq!(served["message_hash"], native_message_id(&message));
    let number = |at: usize| u32::from_le_bytes(message[at..at + 4].try_into().unwrap());
    let (created_at, expire_at) = (number(40), number(44));
    assert_eq!(served["expire_at"], expire_at);
    assert_eq!(
        u64::from(expire_at - created_at),
        crate::orders::INGRESS_LIFETIME_S
    );

    // AVM SDK `network-deploy --committed` vector for the 0x55 repeated test seed, nonce 1,
    // network ID [0x33; 32], DApp ID [1; 32], owner ID [9; 32], and 1,000,000 shells.
    // Code and descriptor hashes are WALLET_CODE, the salt is the signing public key, and
    // package_ids() is the init data. The fixed creation and expiry are 1700000000 and 1700000300.
    let sdk = hex::decode(include_str!("wallet_deploy_vector.hex").trim()).unwrap();
    let (unsigned, signature) = message.split_at(message.len() - 64);
    let mut expected = sdk[..sdk.len() - 64].to_vec();
    // Use the live timestamps for the byte comparison and verify the live signature below.
    expected[40..44].copy_from_slice(&created_at.to_le_bytes());
    expected[44..48].copy_from_slice(&expire_at.to_le_bytes());
    assert_eq!(unsigned, expected);

    let verify = |unsigned: &[u8]| {
        let mut payload = blake3::Hasher::new();
        payload.update(b"AVM_EXTERNAL_SIGNED_PAYLOAD");
        payload.update(&[0x33; 32]);
        payload.update(unsigned);
        VerifyingKey::from_bytes(&key).unwrap().verify_strict(
            payload.finalize().as_bytes(),
            &Signature::from_slice(signature).unwrap(),
        )
    };
    verify(unsigned).unwrap();
    for at in [16, 44, 48, 200, unsigned.len() - 1] {
        let mut changed = unsigned.to_vec();
        changed[at] ^= 1;
        verify(&changed).unwrap_err();
    }

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let later = module.status()["wallet_deploy"].clone();
    assert!(later["expire_at"].as_u64().unwrap() > u64::from(expire_at));
    assert_ne!(later["message_hash"], served["message_hash"]);
    assert_eq!(later["address"], served["address"]);
}

/// Market K1: the packaged wallet code is needed with `network` and is of the wallet package.
#[tokio::test]
async fn the_network_needs_the_code_of_the_packaged_wallet_package() {
    let (_, root) = localhost_tls();
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), "127.0.0.1:1".parse().unwrap());
    let bundle = network_bundle(Some(network_inputs("https://localhost:1", &root)));
    let refusal = |change: fn(&mut Value)| {
        let mut bundle: Value = serde_json::from_slice(&bundle).unwrap();
        change(&mut bundle);
        let bytes = serde_json::to_vec(&bundle).unwrap();
        crate::runtime::network_chain(&bytes, tls_module(), &relays).err()
    };
    assert_eq!(refusal(|_| ()), None);
    assert_eq!(
        refusal(|bundle| {
            bundle.as_object_mut().unwrap().remove("wallet_code");
        })
        .as_deref(),
        Some("missing packaged wallet code")
    );
    assert_eq!(
        refusal(|bundle| bundle["wallet_code"]["code_hash"] = json!("63".repeat(32))).as_deref(),
        Some("the wallet code is not of the packaged wallet package")
    );
}
