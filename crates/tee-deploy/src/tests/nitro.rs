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
use tee_seller::avm_events::Event;
use tee_seller::client_key::Known;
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
        "package_ids": hex::encode([0x69; 352]),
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
        "package_ids": hex::encode([0x69; 352]),
    });
    let config = crate::runtime::stand_config(&serde_json::to_vec(&bundle).unwrap()).unwrap();
    assert_eq!(config.endpoint, "http://127.0.0.1:8787");
    assert_eq!(config.inputs.nitro_verifier, [0x29; 64]);
    assert_eq!(config.inputs.code_store, [0x49; 64]);
    assert_eq!(config.inputs.package_ids, PackageIds::fresh([0x69; 352]));
    assert!(!config.purchase_new_server);
    {
        let mut ids = [0x69; 352];
        ids[320..].fill(0x70);
        bundle["local_stand"]["package_ids"] = json!(hex::encode(ids));
        let extended = crate::runtime::stand_config(&serde_json::to_vec(&bundle).unwrap()).unwrap();
        assert_eq!(extended.inputs.package_ids, PackageIds::fresh(ids));
        assert_ne!(
            extended.inputs.order_contract(&[0x4a; 32]),
            config.inputs.order_contract(&[0x4a; 32])
        );
        let mut configured = ids.to_vec();
        configured.extend_from_slice(b"ROOT");
        configured.extend_from_slice(&[31; 32]);
        bundle["local_stand"]["package_ids"] = json!(hex::encode(&configured));
        let retained = crate::runtime::stand_config(&serde_json::to_vec(&bundle).unwrap()).unwrap();
        assert_eq!(retained.inputs.package_ids.as_ref(), configured.as_slice());
        assert_ne!(
            retained.inputs.order_contract(&[0x4a; 32]),
            extended.inputs.order_contract(&[0x4a; 32])
        );
        configured[352..356].copy_from_slice(b"root");
        bundle["local_stand"]["package_ids"] = json!(hex::encode(configured));
        assert!(crate::runtime::stand_config(&serde_json::to_vec(&bundle).unwrap()).is_err());
        ids[320..].fill(0);
        bundle["local_stand"]["package_ids"] = json!(hex::encode(ids));
        assert!(crate::runtime::stand_config(&serde_json::to_vec(&bundle).unwrap()).is_err());
        bundle["local_stand"]["package_ids"] = json!(hex::encode([0x69; 352]));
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
            package_ids: PackageIds::fresh([1; 352]),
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
    fake_parent_to(move |_| target).await
}

/// `fake_parent` whose target follows from the destination line.
async fn fake_parent_to(
    target: impl Fn(&str) -> Option<SocketAddr> + Send + 'static,
) -> FakeParent {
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
            let line = String::from_utf8(line).unwrap();
            let target = target(&line);
            seen_lines.lock().unwrap().push(line);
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
async fn miner_check_uses_a_fresh_relay_to_exactly_the_miner_address() {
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
    let transport = NitroMinerTransport::for_test(Relays::for_test(
        directory.path().to_owned(),
        parent.address,
    ));
    for nonce in [[0x5a; 32], [0x5b; 32]] {
        let reply = transport
            .attest(machine_at(23456), nonce)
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
        ["8.8.8.8:23456", "8.8.8.8:23456"]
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
    assert!(transport.attest(machine_at(443), [0x5c; 32]).await.is_err());
    assert_eq!(parent.lines.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn daughter_check_uses_a_relay_to_exactly_the_daughter_address() {
    let fixture = SyntheticSnp::with_ips(&["8.8.8.8"]);
    // GOSH Sandbox Interfaces §4: the daughter gives a connection only to the module's key.
    let module = SigningKey::from_bytes(&[0x31; 32]);
    let known = module.verifying_key().to_bytes();
    let clients = Known(move |key: &[u8; 32]| *key == known);
    let daughter = TlsPeer::start(fixture.server_config_for(Arc::new(clients)), |request| {
        assert_eq!(request.target, "/v1/sandbox/attest");
        Reply::json(200, serde_json::from_slice(&request.body).unwrap())
    })
    .await;
    let parent = fake_parent(Some(daughter.address)).await;
    let directory = socket_directory();
    let transport = NitroMinerTransport::for_test(Relays::for_test(
        directory.path().to_owned(),
        parent.address,
    ));
    let (body, leaf) = transport
        .daughter_boot(machine_at(23456), [0x5a; 32], &module)
        .await
        .expect("TLS to the exact IP through the relay");
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"challenge":hex::encode([0x5a; 32]),"stage":"boot"})
    );
    assert_eq!(leaf, fixture.leaf_der);
    assert_eq!(*parent.lines.lock().unwrap(), ["8.8.8.8:23456"]);
    assert_eq!(socket_count(directory.path()), 0);
    assert!(transport
        .daughter_boot("10.1.2.3:23456".parse().unwrap(), [0x5a; 32], &module)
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

/// T §22: "for section 22.1 it connects only to a miner address" on a port from 1024.
#[test]
fn miner_check_destination_is_exactly_a_public_miner_on_a_port_from_1024() {
    for allowed in [
        "8.8.8.8:8700",
        "8.8.8.8:1024",
        "8.8.8.8:65535",
        "1.1.1.1:8700",
        "[2001:4860:4860::8888]:8700",
        "[2001:4860:4860::8888]:1024",
        "[2001:4860:4860::8888]:65535",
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
        "[2a00:1450:4001:082a::200e]:8700",
        "[2A00:1450:4001:82A::200E]:8700",
        "[2001::1]:8700",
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
        "8.8.8.8:1023",
        "8.8.8.8:65536",
        "8.8.8.8:0",
        "8.8.8.8:+8700",
        "8.8.8.8:",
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
        // IPv6 only bracketed, canonical (RFC 5952) and on a port from 1024.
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
    let parent = tokio::spawn(serve_ingress(listener, Endpoint::Tcp(module_address), 8));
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
    let transport = NitroMinerTransport::for_test(Relays::for_test(
        directory.path().to_owned(),
        parent.address,
    ));
    for address in ["2a00:1450:4001:82a::200e", "2A00:1450:4001:082A:0:0:0:200E"] {
        let address = SocketAddr::new(address.parse().unwrap(), 23456);
        assert!(transport.attest(address, [0x5a; 32]).await.is_err());
    }
    let lines = parent.lines.lock().unwrap().clone();
    assert_eq!(lines, ["[2a00:1450:4001:82a::200e]:23456"; 2]);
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
    let transport = NitroMinerTransport::for_test(Relays::for_test(
        directory.path().to_owned(),
        parent.address,
    ));
    for address in [
        "10.1.2.3",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "64:ff9b::808:808",
    ] {
        let address = SocketAddr::new(address.parse().unwrap(), 23456);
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
    let parent = tokio::spawn(serve_ingress(listener, Endpoint::Tcp(enclave_address), 1));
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

/// Technical section 17: a connection above the parent's table opens nothing towards the enclave,
/// and an ended one gives its place back.
#[tokio::test]
async fn parent_ingress_opens_no_enclave_leg_above_its_table() {
    let enclave = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let enclave_address = enclave.local_addr().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let forwarded = listener.local_addr().unwrap();
    let parent = tokio::spawn(serve_ingress(listener, Endpoint::Tcp(enclave_address), 2));
    let mut held = Vec::new();
    for _ in 0..2 {
        let client = TcpStream::connect(forwarded).await.unwrap();
        held.push((client, enclave.accept().await.unwrap().0));
    }
    let mut further = TcpStream::connect(forwarded).await.unwrap();
    let read = tokio::time::timeout(Duration::from_secs(5), further.read_u8()).await;
    assert!(read.expect("the further connection is closed").is_err());
    let opened = tokio::time::timeout(Duration::from_millis(200), enclave.accept()).await;
    assert!(opened.is_err(), "a leg above the table");
    // The held ones still carry.
    let (client, module) = &mut held[1];
    client.write_all(b"a").await.unwrap();
    assert_eq!(module.read_u8().await.unwrap(), b'a');
    drop(held.remove(0));
    let served = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let _client = TcpStream::connect(forwarded).await.unwrap();
            let leg = tokio::time::timeout(Duration::from_millis(100), enclave.accept()).await;
            if leg.is_ok() {
                break;
            }
        }
    });
    served.await.expect("the ended connection's place");
    parent.abort();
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
    let transport = NitroMinerTransport::for_test(Relays::for_test(
        directory.path().to_owned(),
        parent_address,
    ));
    let check = tokio::time::timeout(
        Duration::from_secs(5),
        transport.attest(machine_at(8700), [0x5a; 32]),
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
fn the_deployment_answer_encodes_the_w1_call_with_its_funding() {
    let answer = crate::orders::DeployAnswer {
        nitro_verifier: [0x12; 64],
        answer: b"exact TDA2".to_vec(),
        answer_sig: [0x24; 64],
        relay: Some(("dispose", [0x34; 32], [0; 64])),
    };
    let arguments = answer.wallet_arguments(answer.call().fuel());
    assert_eq!(&arguments[..64], &answer.nitro_verifier);
    assert_eq!(
        &arguments[64..72],
        &tee_seller::method_id("tee.deploy_answer_v2").to_le_bytes()
    );
    assert_eq!(&arguments[72..76], &1u32.to_le_bytes());
    assert_eq!(&arguments[76..80], &2u32.to_le_bytes());
    assert_eq!(
        &arguments[80..96],
        &(tee_seller::VERIFIER_CALL_FEE
            + tee_market_api::VERIFIER_NOTIFY_FUNDING
            + tee_market_api::MODULE_TERMINAL_ROUTE)
            .to_le_bytes()
    );
    let fuel = tee_market_api::message_fuel(
        tee_seller::method_id("tee.deploy_answer_v2"),
        &answer.body(),
    );
    assert_eq!(&arguments[96..112], &fuel.to_le_bytes());
    assert_eq!(
        &arguments[112..116],
        &(answer.body().len() as u32).to_le_bytes()
    );
    assert_eq!(&arguments[116..], answer.body());
}

/// A Block Manager whose `deploy.order` rows are `orders`, each an event and whether its row is
/// complete; every other query has no rows.
fn block_manager(orders: Vec<(Event, bool)>) -> impl Fn(&Observed) -> Reply + Send + Sync {
    events_manager("deploy.order", orders)
}

/// `block_manager` whose rows are the events `name`.
fn events_manager(
    name: &'static str,
    orders: Vec<(Event, bool)>,
) -> impl Fn(&Observed) -> Reply + Send + Sync {
    move |request| {
        if request.target.starts_with("/v2/account?") {
            return funded_module(request);
        }
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let query = body["query"].as_str().unwrap();
        let data = if query.contains("blocks(last: 1)") {
            json!({"blocks": {"edges": [{"node": {"chain_order": "9999", "height": 7, "gen_utime": 1_000}}]}})
        } else {
            let updates;
            let source = if body["variables"]["name"]
                == tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT
                && body["variables"]["account"] == hex::encode(&ordering_wallet()[32..])
            {
                updates = vec![(ordering_event(), true)];
                Some(&updates)
            } else if body["variables"]["name"]
                == tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT
            {
                updates = orders
                    .iter()
                    .filter_map(|(event, ready)| {
                        let key = hex::decode(event.field("module_pubkey", "data")?)
                            .ok()?
                            .try_into()
                            .ok()?;
                        let inputs = payer_inputs();
                        let mut proof = authority_event(&inputs, key, 1);
                        proof.src_dapp_id = event.src_dapp_id.clone();
                        proof.src_account = event.src_account.clone();
                        Some((proof, *ready))
                    })
                    .collect::<Vec<_>>();
                Some(&updates)
            } else if body["variables"]["name"] == name {
                Some(&orders)
            } else {
                None
            };
            let rows: Vec<Value> = if let Some(orders) = source {
                orders
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| {
                        body["variables"]["after"]
                            .as_str()
                            .is_none_or(|after| format!("{:04}", index + 1).as_str() > after)
                    })
                    .map(|(index, (event, complete))| {
                        let mut node = crate::local_stand::tests::row(event);
                        node["chain_order"] = json!(format!(
                            "{:04}",
                            index
                                + usize::from(
                                    event.event_name
                                        != tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT
                                )
                        ));
                        if !complete {
                            node["fields"].take();
                        }
                        json!({ "node": node })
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

fn package_ids() -> [u8; 352] {
    let mut ids = [0; 352];
    for (id, bytes) in (1..).zip(ids.chunks_mut(32)) {
        bytes.fill(id);
    }
    ids[288..320].copy_from_slice(&wallet_package());
    ids
}

/// The seller program's network inputs (technical section 3.5) for a Block Manager at `origin`
/// with the trust root `root`.
fn network_inputs(origin: &str, root: &[u8]) -> Value {
    let hex64 = |byte: u8| hex::encode([byte; 32]);
    json!({
        "block_managers": [origin],
        "roots": [hex::encode(root)],
        "bk_set": [],
        "bk_set_height": 0,
        "nodes": ["http://node.invalid:8600"],
        "network_id": null,
        "system_minters": [],
        "time_to_produce_block_millis": 1_000,
        "gosh": hex64(9),
        "packages": hex::encode(package_ids()),
        "platform": "snp",
        "fees": {"rent_per_day": "0", "payout": "0", "work": "0", "deploy": "0"},
        "storage_attachment": "1",
        "storage_interval_s": 1,
    })
}

fn payer_inputs() -> crate::orders::ChainInputs {
    crate::orders::ChainInputs {
        code_store: tee_seller::k1::code_store(
            &tee_seller::k1::PackageIds::fresh(package_ids()),
            &[9; 32],
        ),
        nitro_verifier: [0; 64],
        package_ids: tee_seller::k1::PackageIds::fresh(package_ids()),
    }
}

fn ordering_wallet() -> [u8; 64] {
    let inputs = payer_inputs();
    let owner = tee_market_api::k1::multisig(&inputs.shared());
    let id = tee_market_api::wallet_account::multisig_identity(owner, &[7; 32], false);
    inputs.wallet_of(&id)
}

fn ordering_event() -> Event {
    let inputs = payer_inputs();
    let mut event = authority_event(&inputs, [7; 32], 1);
    let account = ordering_wallet();
    event.src_dapp_id = hex::encode(&account[..32]);
    event.src_account = hex::encode(&account[32..]);
    let owner = tee_market_api::k1::multisig(&inputs.shared());
    let id = tee_market_api::wallet_account::multisig_identity(owner, &[7; 32], false);
    for f in &mut event.fields {
        match f.name.as_str() {
            "deployment_nonce" => f.value = Some(hex::encode([7; 32])),
            "wallet_id" => f.value = Some(hex::encode(id)),
            _ => {}
        }
    }
    event
}

fn deploy_order_of(contract: [u8; 64], provider: &[u8], release: &[u8], order: u64) -> Event {
    use crate::local_stand::tests::{event, Field, EXTERNAL};
    let fields = [
        ("name", Field::Data(provider)),
        ("order", Field::Number(order)),
        ("price", Field::Wide(900)),
        ("provider", Field::Number(1)),
        ("release_id", Field::Data(release)),
        ("wallet", Field::Data(&ordering_wallet())),
    ];
    event(contract, EXTERNAL, "deploy.order", &fields)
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

/// The chain of a module key through `relays`, as a packaged module opens it.
fn module_chain(
    origin: &str,
    root: &[u8],
    relays: &Relays,
) -> crate::network::NetworkDeploymentChain {
    ordered_chain(&[origin], root, relays, &[]).0
}

/// `module_chain` with the rows of its registration and of the orders `orders` of its operator,
/// each with whether its row is complete.
fn ordered_chain(
    origins: &[&str],
    root: &[u8],
    relays: &Relays,
    orders: &[(u64, bool)],
) -> (
    crate::network::NetworkDeploymentChain,
    crate::orders::ChainInputs,
    Vec<AccountRow>,
) {
    let mut network = network_inputs(origins[0], root);
    network["block_managers"] = json!(origins);
    let bytes = network_bundle(Some(network));
    let module = tls_module();
    let (chain, inputs) = crate::runtime::network_chain(&bytes, module.clone(), relays).unwrap();
    let mut rows = vec![
        authority_row(&inputs, module.core.signing_pubkey()),
        active_row(&inputs, module.core.signing_pubkey()),
    ];
    let contract = inputs.order_contract(&crate::tests::support::OPERATOR);
    rows.extend(
        orders
            .iter()
            .map(|(order, complete)| order_row(contract, *order, *complete)),
    );
    (chain, inputs, rows)
}

fn order_row(contract: [u8; 64], order: u64, complete: bool) -> AccountRow {
    let order = deploy_order_of(contract, b"vpsbg", &[6; 32], order);
    let mut row = crate::local_stand::tests::row(&order);
    if !complete {
        row["fields"].take();
    }
    (contract, "deploy.order", row)
}

#[tokio::test]
async fn orders_come_from_the_named_block_manager_through_the_relay() {
    use crate::orders::DeploymentChain;
    let (config, root) = localhost_tls();
    let rows: Arc<Mutex<Vec<AccountRow>>> = Arc::default();
    let block_manager =
        TlsPeer::start(config, rows_manager(rows.clone(), Failing::default())).await;
    let parent = fake_parent(Some(block_manager.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let origin = format!("https://localhost:{}", block_manager.address.port());
    let (chain, _, served) = ordered_chain(&[&origin], &root, &relays, &[(7, true), (8, true)]);
    // D1: an order of another contract is not read, however many there are.
    rows.lock().unwrap().push(order_row([8; 64], 9, true));
    rows.lock().unwrap().extend(served);
    let first = tokio::time::Instant::now();
    let snapshot = chain.snapshot().await.unwrap();
    let orders: Vec<_> = snapshot.orders.iter().map(|order| order.order).collect();
    assert_eq!(orders, [7, 8]);
    assert_eq!((snapshot.block_height, snapshot.block_time), (7, 1_000));
    assert!(snapshot.registration_active);
    // M 3.1: idle until the next five-second view, per block after a send.
    chain.next_event().await.unwrap();
    assert!(first.elapsed() >= Duration::from_secs(5));
    // A later read moves on from the cursors and keeps the view.
    let started = tokio::time::Instant::now();
    assert_eq!(chain.snapshot().await.unwrap().orders.len(), 2);
    chain.waiting_for_effect(true);
    chain.next_event().await.unwrap();
    assert!((Duration::from_secs(1)..Duration::from_secs(5)).contains(&started.elapsed()));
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
    // Market K1: under other roots the same node gives nothing and gets no request.
    let asked = block_manager.requests.lock().unwrap().len();
    let (_, other_root) = localhost_tls();
    let foreign = module_chain(&origin, &other_root, &relays);
    let read = tokio::time::timeout(Duration::from_secs(2), foreign.snapshot()).await;
    assert!(!matches!(read, Ok(Ok(_))));
    assert_eq!(block_manager.requests.lock().unwrap().len(), asked);
}

/// The introduction, 3.1: the first Block Manager is gone, so the module reads the orders at the
/// next one, each through its own relay.
#[tokio::test]
async fn orders_come_from_the_next_block_manager_when_the_first_is_gone() {
    use crate::orders::DeploymentChain;
    let (config, root) = localhost_tls();
    let rows: Arc<Mutex<Vec<AccountRow>>> = Arc::default();
    let next = TlsPeer::start(config, rows_manager(rows.clone(), Failing::default())).await;
    let gone = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let ports = [gone.local_addr().unwrap().port(), next.address.port()];
    drop(gone);
    let parent = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.local_addr().unwrap());
    let parent = tokio::spawn(serve_egress(parent));
    let origins = ports.map(|port| format!("https://localhost:{port}"));
    let origins = [&*origins[0], &*origins[1]];
    let (chain, _, served) = ordered_chain(&origins, &root, &relays, &[(7, true)]);
    rows.lock().unwrap().extend(served);
    let snapshot = chain.snapshot().await.unwrap();
    assert_eq!(snapshot.orders.len(), 1);
    parent.abort();
}

/// M 3.1: one Block Manager is unreachable and the other has a gap.
/// During an incomplete read every new order waits. Completed reads
/// recover the missing orders once, preserving already observed answers.
#[tokio::test]
async fn a_gap_while_a_block_manager_is_dead_holds_all_new_orders() {
    use crate::orders::DeploymentChain;
    let (config, root) = localhost_tls();
    let rows: Arc<Mutex<Vec<AccountRow>>> = Arc::default();
    // The `chain_order` of the ends of the blocks that each lacks.
    let lacks = [("00045", "00065"), ("00068", "00075")].map(|gap| Arc::new(Mutex::new(Some(gap))));
    let dead = [false, true].map(|dead| Arc::new(Mutex::new(dead)));
    let peer = |at: usize| {
        let (whole, gap) = (
            rows_manager(rows.clone(), Failing::default()),
            lacks[at].clone(),
        );
        let dead = dead[at].clone();
        TlsPeer::start(config.clone(), move |request: &Observed| {
            if *dead.lock().unwrap() {
                let mut reply = Reply::json(502, json!(null));
                reply.body.clear();
                return reply;
            }
            let mut reply = whole(request);
            let mut body: Value = serde_json::from_slice(&reply.body).unwrap();
            let events = &mut body["data"]["blockchain"]["avm_events"];
            let asked: Value = serde_json::from_slice(&request.body).unwrap_or_default();
            let named = asked["query"]
                .as_str()
                .is_some_and(|q| q.contains("gaps {"));
            let after = asked["variables"]["after"].as_str().unwrap_or_default();
            if let (Some((from, to)), Some(edges)) =
                (*gap.lock().unwrap(), events["edges"].as_array_mut())
            {
                edges.retain(|edge| {
                    let order = edge["node"]["chain_order"].as_str().unwrap();
                    order < from || order > to
                });
                if named && after < to {
                    events["gaps"] = json!([{"after_chain_order": from, "before_chain_order": to}]);
                }
                reply.body = body.to_string().into_bytes();
            }
            reply
        })
    };
    let peers = [peer(0).await, peer(1).await];
    let parent = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.local_addr().unwrap());
    let parent = tokio::spawn(serve_egress(parent));
    let origins = [0, 1].map(|at| format!("https://localhost:{}", peers[at].address.port()));
    let origins = [&*origins[0], &*origins[1]];
    let orders = [(7, true), (8, true), (9, true), (10, true)];
    let (chain, inputs, mut served) = ordered_chain(&origins, &root, &relays, &orders);
    let contract = inputs.order_contract(&crate::tests::support::OPERATOR);
    let data = |length: usize| hex::encode(vec![7; length]);
    let last = served.pop().unwrap();
    // The recorded delivery of a daughter order, whose answers are read since its time.
    let ordered = json!([
        ["module_generation", "u64", "1"],
        ["module_release_id", "data", data(32)],
        ["order", "u64", "5"],
        ["provider", "u64", "1"],
        ["release_id", "data", data(32)],
        ["service", "data", data(64)],
        ["wallet", "data", data(64)],
    ]);
    let recorded = json!([
        ["delivery_answer_sha256", "data", data(32)],
        ["order", "u64", "5"]
    ]);
    let ordered = event_row(contract, "deploy.daughter.ordered", ordered);
    let recorded = event_row(contract, "deploy.daughter.recorded", recorded);
    // Authority and activation precede the daughter pair, order 7, the earlier generation and two orders.
    served.splice(2..2, [ordered, recorded]);
    served.insert(5, active_row(&inputs, [0x44; 32]));
    rows.lock().unwrap().extend(served.clone());
    let read = async || {
        let snapshot = chain.snapshot().await.unwrap();
        let orders: Vec<_> = snapshot.orders.iter().map(|order| order.order).collect();
        let held: Vec<_> = snapshot.held.iter().copied().collect();
        assert_eq!(snapshot.prior_sends.is_some(), held.is_empty());
        (orders, held, snapshot.event_count)
    };
    for _ in 0..2 {
        assert_eq!(read().await, (vec![8, 9], vec![8, 9], 4));
    }
    // The other one is there again and the first one is not: it lacks order 9, which was read.
    *dead[1].lock().unwrap() = false;
    *dead[0].lock().unwrap() = true;
    rows.lock().unwrap().push(last);
    for _ in 0..2 {
        assert_eq!(read().await, (vec![7, 8, 9, 10], vec![7, 8, 9, 10], 7));
    }
    *dead[0].lock().unwrap() = false;
    for _ in 0..2 {
        assert_eq!(read().await, (vec![7, 8, 9, 10], vec![], 7));
    }
    // A restart with the same permanent loss on both servers.
    for gap in &lacks {
        *gap.lock().unwrap() = Some(("00055", "00065"));
    }
    let (fresh, _, fresh_rows) = ordered_chain(&origins, &root, &relays, &orders);
    let mut fresh_rows = fresh_rows;
    fresh_rows.splice(2..2, [served[2].clone(), served[3].clone()]);
    *rows.lock().unwrap() = fresh_rows;
    let first = fresh.snapshot().await.unwrap();
    assert!(first.held.contains(&10));
    let resumed = fresh.snapshot().await.unwrap();
    assert_eq!(resumed.held.into_iter().collect::<Vec<_>>(), [7]);
    assert_eq!(
        resumed.orders.iter().map(|o| o.order).collect::<Vec<_>>(),
        [7, 9, 10]
    );
    assert!(resumed.prior_sends.is_some());
    parent.abort();
}

#[tokio::test]
async fn an_incomplete_order_row_fails_the_read_and_a_foreign_root_reads_nothing() {
    use crate::orders::DeploymentChain;
    let (config, root) = localhost_tls();
    let rows: Arc<Mutex<Vec<AccountRow>>> = Arc::default();
    let block_manager =
        TlsPeer::start(config, rows_manager(rows.clone(), Failing::default())).await;
    let parent = fake_parent(Some(block_manager.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let origin = format!("https://localhost:{}", block_manager.address.port());
    let (chain, _, served) = ordered_chain(&[&origin], &root, &relays, &[(7, true), (8, false)]);
    rows.lock().unwrap().extend(served);
    assert!(
        chain.snapshot().await.is_err(),
        "a row that is no event is not used"
    );
    let (_, other_root) = localhost_tls();
    let foreign = module_chain(&origin, &other_root, &relays);
    let read = tokio::time::timeout(Duration::from_secs(2), foreign.snapshot());
    assert!(read.await.is_err(), "it is asked again and never answered");
}

/// 3.1, D1: a read whose later query fails moves no cursor, also not that of a query already read,
/// so the next read gives each order once.
#[tokio::test]
async fn a_failed_snapshot_moves_no_cursor_and_the_next_one_reads_every_order() {
    use crate::orders::DeploymentChain;
    let (config, root) = localhost_tls();
    let (rows, failing): (Arc<Mutex<Vec<AccountRow>>>, Failing) = Default::default();
    let block_manager = TlsPeer::start(config, rows_manager(rows.clone(), failing.clone())).await;
    let parent = fake_parent(Some(block_manager.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let origin = format!("https://localhost:{}", block_manager.address.port());
    let (chain, inputs, served) =
        ordered_chain(&[&origin], &root, &relays, &[(7, true), (8, true)]);
    rows.lock().unwrap().extend(served);
    // Once the orders are read, the next query of the same read fails.
    *failing.lock().unwrap() = Some((inputs.code_store, Some("tee.release.added")));
    assert!(chain.snapshot().await.is_err());
    *failing.lock().unwrap() = None;
    let snapshot = chain.snapshot().await.unwrap();
    let orders: Vec<_> = snapshot.orders.iter().map(|order| order.order).collect();
    assert_eq!((orders, snapshot.event_count), (vec![7, 8], 4));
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
        if request.target.starts_with("/v2/account?") {
            return funded_module(request);
        }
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
            return Reply::json(400, json!({"errors": [{"message": "Request timeout"}]}));
        }
        let mut edges: Vec<_> = (0..)
            .zip(rows.lock().unwrap().iter())
            .filter(|(index, (account, name, _))| {
                (wanted["account"].is_null() || of(account))
                    && (wanted["name"].is_null() || wanted["name"] == *name)
                    && wanted["after"]
                        .as_str()
                        .is_none_or(|after| format!("{:04}", index + 1).as_str() > after)
            })
            .map(|(index, (_, _, node))| {
                let mut node = node.clone();
                node["chain_order"] = json!(format!("{:04}", index + 1));
                node["block_id"] = json!("b1");
                json!({"node": node})
            })
            .collect();
        if wanted["account"] == hex::encode(&ordering_wallet()[32..])
            && wanted["name"] == tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT
        {
            let mut proof = crate::local_stand::tests::row(&ordering_event());
            proof["chain_order"] = json!("0000");
            proof["block_id"] = json!("b1");
            edges.push(json!({"node":proof}));
        }
        let end = edges.last().map(|row| row["node"]["chain_order"].clone());
        let page = json!({"endCursor": end, "hasNextPage": false});
        let events = json!({"avm_events": {"edges": edges, "pageInfo": page}});
        Reply::json(200, json!({"data": {"blockchain": events}}))
    }
}

/// The rows of `event` and of its parts.
fn rows_of(event: &Event) -> Vec<AccountRow> {
    use crate::local_stand::tests::row;
    let source = format!("{}{}", event.src_dapp_id, event.src_account);
    let source: [u8; 64] = hex::decode(source).unwrap().try_into().unwrap();
    std::iter::once(event)
        .chain(&event.parts)
        .map(|event| (source, &*event.event_name.clone().leak(), row(event)))
        .collect()
}

fn authority_event(inputs: &crate::orders::ChainInputs, key: [u8; 32], generation: u64) -> Event {
    use crate::local_stand::tests::{event, Field, EXTERNAL};
    let owner = tee_market_api::k1::multisig(&inputs.shared());
    let id = inputs.module_id();
    event(
        inputs.wallet_of(&id),
        EXTERNAL,
        tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT,
        &[
            ("deployment_nonce", Field::Data(&[0; 32])),
            ("generation", Field::Number(generation)),
            ("migrate_boosts", Field::Number(0)),
            ("operational_key", Field::Data(&key)),
            ("owner", Field::Address(owner.0)),
            ("version", Field::Number(1)),
            ("wallet_id", Field::Data(&id)),
        ],
    )
}

/// The `tee.module.active_v2` event for this Wallet generation.
fn active_event(inputs: &crate::orders::ChainInputs, key: [u8; 32]) -> Event {
    use crate::local_stand::tests::{event, Field, EXTERNAL};
    let id = inputs.module_id();
    let fields = [
        ("wallet_id", Field::Data(&id)),
        ("generation", Field::Number(1)),
        ("module_pubkey", Field::Data(&key)),
        ("nitro_epoch", Field::Number(1)),
        ("operator", Field::Data(&crate::tests::support::OPERATOR)),
        ("release_id", Field::Data(&[0x71; 32])),
    ];
    event(
        inputs.wallet_of(&inputs.module_id()),
        EXTERNAL,
        "tee.module.active_v2",
        &fields,
    )
}

fn authority_row(inputs: &crate::orders::ChainInputs, key: [u8; 32]) -> AccountRow {
    (
        inputs.wallet_of(&inputs.module_id()),
        tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT,
        crate::local_stand::tests::row(&authority_event(inputs, key, 1)),
    )
}

fn active_row(inputs: &crate::orders::ChainInputs, key: [u8; 32]) -> AccountRow {
    let row = crate::local_stand::tests::row(&active_event(inputs, key));
    (
        inputs.wallet_of(&inputs.module_id()),
        "tee.module.active_v2",
        row,
    )
}

/// The row of the event `name` of `account`.
fn event_row(account: [u8; 64], name: &'static str, fields: Value) -> AccountRow {
    use crate::local_stand::tests::{event, row, EXTERNAL};
    let mut row = row(&event(account, EXTERNAL, name, &[]));
    row["fields"] = fields.as_array().unwrap().iter().map(field_row).collect();
    (account, name, row)
}

/// The `tee.wallet.sent` row of the `answer` that `wallet` sent under `nonce` (W1).
fn sent_row(wallet: [u8; 64], nonce: u64, answer: &crate::orders::DeployAnswer) -> AccountRow {
    use crate::local_stand::tests::{event, row, Field, EXTERNAL};
    let name = "tee.wallet.sent";
    let fields = [
        ("body_sha256", Field::Data(&Sha256::digest(answer.body()))),
        (
            "method",
            Field::Number(tee_seller::method_id("tee.deploy_answer_v2")),
        ),
        ("nonce", Field::Number(nonce)),
        ("to", Field::Address(answer.nitro_verifier)),
        ("value", Field::Wide(0)),
    ];
    (wallet, name, row(&event(wallet, EXTERNAL, name, &fields)))
}

/// The row field of a `[name, type, value]`.
fn field_row(field: &Value) -> Value {
    json!({"name": field[0], "type": field[1], "value": field[2]})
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
        let address = format!("{0}:{0}", data(32));
        rows.lock().unwrap().extend([
            authority_row(&inputs, module.core.signing_pubkey()),
            active_row(&inputs, module.core.signing_pubkey()),
            event_row(inputs.code_store, admitted, json!([])),
            event_row(
                inputs.code_store,
                "tee.daughter_release.body",
                json!([
                    ["data", "data", ""],
                    ["part", "u64", "1"],
                    ["parts", "u64", "1"],
                ]),
            ),
            event_row(
                contract,
                ordered,
                json!([
                    ["lease", "address", address],
                    ["module_generation", "u64", "1"],
                    ["module_release_id", "data", data(32)],
                    ["order", "u64", "5"],
                    ["provider", "u64", "1"],
                    ["release_id", "data", data(32)],
                    ["service", "data", data(64)],
                    ["wallet", "data", data(64)],
                ]),
            ),
            event_row(
                contract,
                "deploy.daughter.terms_v2",
                json!([["order", "u64", "5"]]),
            ),
            event_row(
                contract,
                "deploy.daughter.authority_v2",
                json!([["order", "u64", "5"]]),
            ),
            event_row(
                contract,
                "deploy.daughter.recorded",
                json!([
                    ["delivery_answer_sha256", "data", data(32)],
                    ["order", "u64", "5"],
                ]),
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
        assert_eq!(read(), [[json!("0003")], [json!("0008")]], "{stage}");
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
        let order = deploy_order_of(contract, b"dummy", &[6; 32], 5);
        let order = (
            contract,
            "deploy.order",
            crate::local_stand::tests::row(&order),
        );
        rows.lock().unwrap().extend([
            authority_row(&inputs, module.core.signing_pubkey()),
            active_row(&inputs, module.core.signing_pubkey()),
            event_row(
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
            ),
            event_row(
                inputs.code_store,
                "tee.daughter_release.body",
                json!([
                    ["data", "data", ""],
                    ["part", "u64", "1"],
                    ["parts", "u64", "1"],
                ]),
            ),
            order,
        ]);
        let view = module.read_view(&chain, &inputs).await.unwrap().unwrap();
        assert_eq!(view.orders.len(), 1);
        assert_eq!(module.status()["order_worker"]["snapshot_error"], label);
    }
}

fn requested_address(request: &Observed) -> [u8; 64] {
    let field = |key: &str| {
        request
            .target
            .split(key)
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
    };
    hex::decode(format!("{}{}", field("dapp_id="), field("account_id=")))
        .unwrap()
        .try_into()
        .unwrap()
}

fn funded_module(request: &Observed) -> Reply {
    account_reply(
        requested_address(request),
        1_000 * tee_market_api::FEE_UNIT,
        100,
        600,
        &[],
    )
}

/// An account read of a contract with `shell` and `data`, whose `bytes` of storage are paid up to
/// `last_paid`.
fn account_reply(address: [u8; 64], shell: u128, bytes: u32, last_paid: u32, data: &[u8]) -> Reply {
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
    boc.extend(tee_market_api::blake3::hash(data));
    boc.push(1);
    boc.extend((data.len() as u64).to_le_bytes());
    boc.extend(data);
    let boc = base64::engine::general_purpose::STANDARD.encode(boc);
    Reply::json(
        200,
        json!({ "boc": boc, "state_timestamp": u64::from(last_paid) * 1000 }),
    )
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
    // The newest block is at 1000; the storage phase was at 600.
    for event in &mut daughters.orders {
        event.time = 900;
        event.parts.iter_mut().for_each(|part| part.time = 900);
    }
    let (order, created) = daughters.leases.pop_first().unwrap();
    let rent = 60 * 5;
    let needed = tee_seller::sandbox::held(rent).unwrap() + 100 * (1000 - 600);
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
            if !request.target.contains(&hex::encode(&order[32..])) {
                return funded_module(request);
            }
            assert!(request.target.contains(&hex::encode(&order[32..])));
            balance.map_or_else(
                || Reply::json(404, json!({"code": "account_not_found"})),
                |shell| account_reply(order, shell, 100, 600, &[]),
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
        let mut events = daughters.k3.clone();
        for event in &mut events {
            let mut parts = std::mem::take(&mut event.parts);
            for event in std::iter::once(&mut *event).chain(&mut parts) {
                event.src_dapp_id = hex::encode(&code_store[..32]);
                event.src_account = hex::encode(&code_store[32..]);
                event.topics = vec![hex::encode(code_store)];
            }
            event.parts = parts;
        }
        events.extend(daughters.orders.iter().chain(&created).cloned());
        rows.lock().unwrap().extend(events.iter().flat_map(rows_of));
        let (chain, inputs) =
            crate::runtime::network_chain(&network_bundle(Some(network)), module.clone(), &relays)
                .unwrap();
        assert_eq!(inputs.code_store, code_store);
        rows.lock().unwrap().extend([
            authority_row(&inputs, module.core.signing_pubkey()),
            active_row(&inputs, module.core.signing_pubkey()),
        ]);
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
        authority_row(&inputs, module.core.signing_pubkey()),
        active_row(&inputs, module.core.signing_pubkey()),
        active_row(&inputs, [0x44; 32]),
        active_row(&inputs, [0x45; 32]),
        (
            contract,
            "deploy.order",
            crate::local_stand::tests::row(&order),
        ),
    ]);
    let mut digests = Vec::new();
    for (nonce, (key, order)) in [([0x44; 32], 5), ([0x45; 32], 6)].into_iter().enumerate() {
        let answer = answer::encode(&Answer {
            module_pubkey: key,
            module_release_id: [0x71; 32],
            wallet: ordering_wallet(),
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
        digests.push(Some((Sha256::digest(&answer).into(), None)));
        let mut rows = rows.lock().unwrap();
        rows.extend(result_rows(inputs.nitro_verifier, &answer));
        let sent = DeployAnswer {
            nitro_verifier: inputs.nitro_verifier,
            answer,
            answer_sig: ANSWER_SIG,
            relay: None,
        };
        rows.push(sent_row(
            inputs.wallet_of(&inputs.module_id()),
            77 + nonce as u64,
            &sent,
        ));
    }
    *failing.lock().unwrap() = Some((inputs.wallet_of(&inputs.module_id()), None));
    assert!(chain.snapshot().await.is_err());
    *failing.lock().unwrap() = None;
    for _ in 0..2 {
        let sends = chain.snapshot().await.unwrap().prior_sends.unwrap();
        let answers: Vec<_> = sends
            .iter()
            .filter_map(|send| send.answer)
            .map(Some)
            .collect();
        assert_eq!(answers, digests);
    }
}

#[tokio::test]
async fn the_module_registers_at_the_wallet_of_the_configured_root() {
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), "127.0.0.1:9".parse().unwrap());
    let (_, root) = localhost_tls();
    let mut facts = network_inputs("https://localhost:8601", &root);
    let mut init = package_ids().to_vec();
    init.extend_from_slice(b"ROOT");
    init.extend_from_slice(&[42; 32]);
    facts["packages"] = json!(hex::encode(&init));
    let module = tls_module();
    let (_, inputs) =
        crate::runtime::network_chain(&network_bundle(Some(facts)), module.clone(), &relays)
            .unwrap();
    let shared = tee_market_api::k1::shared_from_init(&[9; 32], &init).unwrap();
    let wallet = tee_market_api::k1::wallet(&shared, &inputs.module_id());
    assert_eq!(inputs.wallet_of(&inputs.module_id()), wallet.0);
    let deploy = module.status()["wallet_deploy"].clone();
    assert_eq!(deploy["address"], hex::encode(wallet.0));
    let message = hex::decode(deploy["message"].as_str().unwrap()).unwrap();
    let owner = tee_market_api::k1::multisig(&shared);
    let selected = tee_market_api::wallet_account::multisig_deploy_body(
        &tee_market_api::k1::selected_code(
            &shared.ids.packages.wallet,
            &WALLET_CODE[0],
            &WALLET_CODE[1],
        ),
        &shared,
        owner,
        &[0; 32],
        false,
    )
    .unwrap();
    assert!(message[..message.len() - 64].ends_with(&selected));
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
    plain["block_managers"] = json!(["https://localhost:1"]);
    let (_, inputs) =
        crate::runtime::network_chain(&network_bundle(Some(plain)), module.clone(), &relays)
            .unwrap();
    let packages = tee_seller::k1::PackageIds::fresh(package_ids());
    assert_eq!(
        inputs.nitro_verifier,
        tee_seller::k1::nitro_verifier(&packages, &[9; 32])
    );
    assert_eq!(
        inputs.code_store,
        tee_seller::k1::code_store(&packages, &[9; 32])
    );
    assert_eq!(
        inputs.wallet_of(&inputs.module_id()),
        tee_seller::k1::wallet(&packages, &[9; 32], &inputs.module_id())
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
    answer_chain_on(&[origin], root, relays, module)
}

fn answer_chain_on(
    nodes: &[&str],
    root: &[u8],
    relays: &Relays,
    module: &Arc<Deployment>,
) -> (
    crate::network::NetworkDeploymentChain,
    crate::orders::ChainInputs,
) {
    let mut network = network_inputs(nodes[0], root);
    network["nodes"] = json!(nodes);
    network["network_id"] = json!(hex::encode([0x33; 32]));
    crate::runtime::network_chain(&network_bundle(Some(network)), module.clone(), relays).unwrap()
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
        "GET" if request.target.starts_with("/v2/account?") => funded_module(request),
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
    chain.registered_for_send_test();
    let answer = DeployAnswer {
        nitro_verifier: inputs.nitro_verifier,
        answer: b"original signed TDA2".to_vec(),
        answer_sig: [0x24; 64],
        relay: Some(("dispose", [0x34; 32], [0; 64])),
    };
    let nonce = chain
        .send(inputs.nitro_verifier, answer.clone())
        .await
        .unwrap()
        .unwrap();
    let captured = node.requests.lock().unwrap();
    assert!(captured[0].target.starts_with("/v2/account?"));
    let requests = &captured[1..];
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].target, "/v2/avm/messages");
    assert_eq!(requests[1].target, "/v2/avm/messages");
    assert_eq!(requests[0].body, requests[1].body);
    let message = posted_message(&requests[0]);
    let id = native_message_id(&message);
    assert_eq!(requests[2].method, "GET");
    assert_eq!(requests[2].target, format!("/v2/avm/messages/{id}"));
    let wallet = inputs.wallet_of(&inputs.module_id());
    assert!(contains(&message, &wallet));
    let method = tee_seller::method_id("wallet.send").to_le_bytes();
    assert!(contains(&message, &method));
    let arguments = answer.wallet_arguments(answer.call().fuel());
    let body = [&(arguments.len() as u32).to_le_bytes()[..], &arguments].concat();
    assert!(message[..message.len() - 64].ends_with(&body));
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
    VerifyingKey::from_bytes(&key)
        .unwrap()
        .verify_strict(
            payload.finalize().as_bytes(),
            &Signature::from_slice(signature).unwrap(),
        )
        .unwrap();
    assert_eq!(
        *parent.lines.lock().unwrap(),
        [
            "localhost:8601",
            "localhost:8601",
            "localhost:8602",
            "localhost:8602"
        ]
    );
    assert!(!contains(&parent.sent.lock().unwrap(), b"/v2/avm/messages"));
}

/// T §22, "Where it runs": "The module names only the console origins packaged in the image, the AMD
/// KDS origin of section 22.4, a deployed miner's public address on port 8700 for section 22.1, those
/// nodes and the Block Manager it reads": the complete set of the destinations of one module that
/// reads an order, asks its console, answers on chain, checks a miner and looks its VCEK up.
#[tokio::test]
async fn one_module_names_exactly_the_listed_destinations_to_its_parent() {
    use crate::tests::vcek_fixture::{Fault, Fixture, Product, Target, NOW as VCEK_NOW};
    let (config, root) = localhost_tls();
    let events = Arc::new(Mutex::new(("tee.module.active_v2", Vec::new())));
    let served = events.clone();
    let block_manager = TlsPeer::start(config.clone(), move |request| {
        if request.target.starts_with("/v2/account?") {
            return funded_module(request);
        }
        let (name, rows) = served.lock().unwrap().clone();
        if contains(&request.body, b"tee.wallet.operational_key") {
            return events_manager("tee.module.active_v2", rows)(request);
        }
        events_manager(name, rows)(request)
    })
    .await;
    let node = TlsPeer::start(config, |request| match request.method.as_str() {
        "POST" => Reply::json(
            200,
            json!({"result": {"message_hash": native_message_id(&posted_message(request))}}),
        ),
        _ => Reply::json(200, json!({"result": {"status": "consumed"}})),
    })
    .await;
    let snp = Fixture::new(Product::Genoa, Target::NewChip);
    let certificate = SyntheticSnp::with_ips(&[MACHINE_ADDRESS]);
    let spki = certificate.spki_hash;
    let miner = TlsPeer::start(certificate.server_config(), move |request| {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let nonce = decode::<32>(body["nonce"].as_str().unwrap());
        let evidence = snp.evidence(nonce, spki, Fault::None);
        Reply::json(200, serde_json::to_value(evidence).unwrap())
    })
    .await;
    let local = |peer: &TlsPeer| format!("localhost:{}", peer.address.port());
    let (read, sent) = (local(&block_manager), local(&node));
    let checked = format!("{MACHINE_ADDRESS}:8700");
    // The console and AMD end with the handshake here: no test holds a certificate of theirs.
    let routes = std::collections::BTreeMap::from([
        (read.clone(), block_manager.address),
        (sent.clone(), node.address),
        (checked.clone(), miner.address),
    ]);
    let parent = fake_parent_to(move |line| routes.get(line).copied()).await;
    let directory = socket_directory();
    let relays = || Relays::for_test(directory.path().to_owned(), parent.address);

    // Only the activation of the credential reaches this console, which reads its account.
    let account = Peer::https(|_| Reply::json(404, json!({}))).await;
    let release: [u8; 32] = Sha256::digest(IMAGE).into();
    let mut inputs = inputs();
    inputs.policy = snp.policy(release);
    inputs.collateral = vec![snp.collateral()];
    let mut module = Deployment::new_for_test(
        inputs,
        vec![Box::new(crate::tests::console::TestConsole)],
        Arc::new(FixtureAttestor::default()),
        Arc::new(NitroMinerTransport::for_test(relays())),
        Origins::new,
        TestOptions {
            now_seconds: VCEK_NOW,
            ..ready_options(account.client.clone())
        },
    )
    .unwrap();
    let session = {
        let module = Arc::get_mut(&mut module).unwrap();
        let key = module.core.signing_pubkey();
        let console = module.providers.get_mut("vpsbg").unwrap();
        let credential = zeroize::Zeroizing::new(TOKEN.as_bytes().to_vec());
        let activated = console
            .plugin
            .activate(&console.net, &console.profile, credential);
        let session = Arc::new(activated.await.unwrap().0);
        *console.session.write().unwrap() = Some(session.clone());
        console.net = relays().origins(&console.profile, key).unwrap();
        let kds = relays().origins(&crate::snp_vcek::kds_profile(), key);
        module.snp_vcek = Some(crate::snp_vcek::SnpVcekResolver::new(kds.unwrap()));
        session
    };
    let binding = binding_request(&owner(), &module.status());
    let binding = serde_json::from_value(binding).unwrap();
    module.core.bind_owner(binding).unwrap();

    let mut network = network_inputs(&format!("https://{read}"), &root);
    network["nodes"] = json!([format!("https://{sent}")]);
    network["network_id"] = json!(hex::encode([0x33; 32]));
    let (chain, inputs) =
        crate::runtime::network_chain(&network_bundle(Some(network)), module.clone(), &relays())
            .unwrap();
    let mut active = active_event(&inputs, module.core.signing_pubkey());
    let owner = module.core.owner_account().unwrap();
    active
        .fields
        .iter_mut()
        .find(|f| f.name == "operator")
        .unwrap()
        .value = Some(hex::encode(owner));
    events.lock().unwrap().1 = vec![(active, true)];
    module.process_chain(&chain, &inputs).await.unwrap();
    let contract = inputs.order_contract(&module.core.owner_account().unwrap());
    let order = deploy_order_of(contract, b"vpsbg", &release, 1);
    {
        let mut view = events.lock().unwrap();
        view.1.push((order, true));
        view.0 = "deploy.order";
    }
    module.process_chain(&chain, &inputs).await.unwrap();
    let posted = node
        .requests
        .lock()
        .unwrap()
        .iter()
        .any(|r| r.method == "POST");
    assert!(posted, "the failed order is answered on chain");
    let machine = Machine {
        machine_id: MACHINE_ID.into(),
        address: MACHINE_ADDRESS.into(),
        running: true,
        image_id: None,
        launch_sha256: None,
    };
    // T §22.4: AMD without an answer decides nothing; the miner is asked again until it answers.
    let amd = async {
        while !parent
            .lines
            .lock()
            .unwrap()
            .iter()
            .any(|l| l == "kdsintf.amd.com:443")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        _ = module.certify("vpsbg", &session, machine, 8700, None) => panic!("AMD answered"),
        () = amd => {}
    }
    assert!(!miner.requests.lock().unwrap().is_empty());

    let named: std::collections::BTreeSet<String> =
        parent.lines.lock().unwrap().iter().cloned().collect();
    let listed = [
        read,
        sent,
        checked,
        "api.vpsbg.eu:443".to_owned(),
        "kdsintf.amd.com:443".to_owned(),
    ];
    assert_eq!(named, std::collections::BTreeSet::from(listed));
}

#[tokio::test]
async fn signed_answer_keeps_the_outcome_pending_after_an_http_error() {
    use crate::orders::{DeployAnswer, DeploymentChain, SendFailure};
    for (poll, accepted) in [(false, true), (false, false), (true, false)] {
        let (config, root) = localhost_tls();
        let node = TlsPeer::start(config, move |request| {
            if request.target.starts_with("/v2/account?") {
                return funded_module(request);
            }
            if request.headers["host"].ends_with(":8601") {
                if !poll || request.method == "GET" {
                    return Reply::json(502, json!({"error":{"code":"MESSAGE_EXPIRED"}}));
                }
            } else if !accepted {
                return Reply::json(400, json!({"error":{"code":"MESSAGE_EXPIRED"}}));
            }
            if request.method == "POST" {
                Reply::json(
                    200,
                    json!({"result":{"message_hash":native_message_id(&posted_message(request))}}),
                )
            } else {
                Reply::json(200, json!({"result":{"status":"consumed"}}))
            }
        })
        .await;
        let parent = fake_parent(Some(node.address)).await;
        let directory = socket_directory();
        let relays = Relays::for_test(directory.path().to_owned(), parent.address);
        let (chain, inputs) = answer_chain_on(
            &["https://localhost:8601", "https://localhost:8602"],
            &root,
            &relays,
            &tls_module(),
        );
        chain.registered_for_send_test();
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
        let nonce = match result {
            Ok(Some(nonce)) if accepted => nonce,
            Err(SendFailure::Unknown(_, Some(nonce))) if !accepted => nonce,
            other => panic!("unexpected send outcome: {other:?}"),
        };
        let requests = node.requests.lock().unwrap();
        let posts: Vec<_> = requests
            .iter()
            .filter(|request| request.method == "POST")
            .collect();
        assert_eq!(posts.len(), 2);
        assert_eq!(posts[0].body, posts[1].body);
        assert_eq!(&posted_message(posts[0])[32..40], &nonce.to_le_bytes());
        assert!(posts[0].headers["host"].ends_with(":8601"));
        assert!(posts[1].headers["host"].ends_with(":8602"));
    }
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
    let funded = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Funding is available at admission but spent before the signed answer.
    let first_read = std::sync::atomic::AtomicBool::new(true);
    let enough = funded.clone();
    let (config, root) = localhost_tls();
    let peer = TlsPeer::start(config, move |request| {
        if request.target.starts_with("/v2/account?") {
            return if enough.load(Ordering::Relaxed) || first_read.swap(false, Ordering::Relaxed) {
                funded_module(request)
            } else {
                account_reply(requested_address(request), 0, 0, 0, &[])
            };
        }
        match (request.method.as_str(), request.target.as_str()) {
            ("POST", "/v2/avm/messages") => Reply::json(
                200,
                json!({"result": {"message_hash": native_message_id(&posted_message(request))}}),
            ),
            ("GET", _) => Reply::json(200, json!({"result": {"status": "consumed"}})),
            _ if contains(&request.body, b"\"tee.module.active_v2\"")
                || contains(&request.body, b"\"tee.wallet.operational_key\"") =>
            {
                let registrations = registered.lock().unwrap().clone();
                events_manager("tee.module.active_v2", registrations)(request)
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
    network["nodes"] = json!([origin]);
    let bundle = network_bundle(Some(network));
    assert!(crate::runtime::test_stand(&bundle).unwrap().is_none());
    let (chain, inputs) = crate::runtime::network_chain(&bundle, module.clone(), &relays).unwrap();
    let active = active_event(&inputs, module.core.signing_pubkey());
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
    assert_eq!((plans(), answers()), (1, 0));
    assert!(
        module.status()["order_worker"]["missing_shell_units"]
            .as_u64()
            .unwrap()
            > 0
    );
    funded.store(true, Ordering::Relaxed);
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

/// The module signature of the answers in these rows.
const ANSWER_SIG: [u8; 64] = [1; 64];

/// The rows of the `deploy.result` of the signed `answer` with its parts (V10).
fn result_rows(nitro_verifier: [u8; 64], answer: &[u8]) -> Vec<AccountRow> {
    use crate::local_stand::tests::{event, Field, EXTERNAL};
    use crate::tests::daughter_chain::fx;
    use crate::tests::support::OPERATOR;
    let envelope = crate::orders::DeployAnswer {
        nitro_verifier,
        answer: answer.to_vec(),
        answer_sig: ANSWER_SIG,
        relay: None,
    };
    let result = crate::orders::DeployResult::from_answer(&envelope, OPERATOR).unwrap();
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
    let mut accepted = event(nitro_verifier, EXTERNAL, "deploy.result", &fields);
    accepted.tx_hash = hex::encode(result.answer_sha256);
    let registration = [
        fx::data("module_wallet_id", &payer_inputs().module_id()),
        fx::num("generation", 1),
        fx::data("module_release_id", &[0x71; 32]),
        fx::num("nitro_epoch", 1),
        fx::data("operator", &OPERATOR),
    ];
    let signed = [answer, &ANSWER_SIG].concat();
    fx::numbered(&mut accepted, "deploy.answer_v2", &signed, &registration);
    rows_of(&accepted)
}

/// The answers that the module has sent to the node, each with its signed bytes.
fn sent_answers(peer: &TlsPeer) -> Vec<(Vec<u8>, crate::answer::Answer)> {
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
            let decoded = crate::answer::decode(&bytes).unwrap();
            (bytes, decoded)
        })
        .collect()
}

/// W6, D3 on a network: the module reads the wallet of a delivered order. While the wallet cannot
/// pay its storage rent nothing is sent, also not by the next start of the module; once it can, one
/// new answer to the same order goes out; once it no longer waits nothing is due.
#[tokio::test]
async fn a_wallet_that_never_ran_the_success_gets_it_again_once_it_pays_its_rent() {
    use crate::answer::AnswerBody;
    use crate::tests::orders::{module, state, Attempt};
    use crate::tests::support::OPERATOR;
    use tee_market_api::{Address, PendingDeployment, WalletState};

    /// The balance, the paid time and the data of the wallet of the order.
    type Wallet = Arc<Mutex<(u128, u32, Vec<u8>)>>;
    let wallet: Wallet = Arc::default();
    let rows: Arc<Mutex<Vec<AccountRow>>> = Arc::default();
    let (served, graphql) = (
        wallet.clone(),
        rows_manager(rows.clone(), Failing::default()),
    );
    let (config, root) = localhost_tls();
    let peer = TlsPeer::start(config, move |request| {
        match (request.method.as_str(), request.target.as_str()) {
            ("POST", "/v2/avm/messages") => {
                let id = native_message_id(&posted_message(request));
                Reply::json(200, json!({"result": {"message_hash": id}}))
            }
            ("GET", target) if target.starts_with("/v2/account?") => {
                if !target.contains(&hex::encode(&ordering_wallet()[..32])) {
                    return funded_module(request);
                }
                assert!(target.contains(&hex::encode(&ordering_wallet()[..32])));
                let (shell, last_paid, data) = &*served.lock().unwrap();
                account_reply(ordering_wallet(), *shell, 100, *last_paid, data)
            }
            ("GET", _) => Reply::json(200, json!({"result": {"status": "consumed"}})),
            _ => graphql(request),
        }
    })
    .await;
    let parent = fake_parent(Some(peer.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let origin = format!("https://localhost:{}", peer.address.port());
    let console = state(vec![Attempt::Success]);

    let first = module(console.clone());
    let (chain, inputs) = answer_chain(&origin, &root, &relays, &first);
    let contract = inputs.order_contract(&OPERATOR);
    let mut state = WalletState {
        shared: tee_market_api::k1::shared_from_init(&[1; 32], &package_ids()).unwrap(),
        key: [2; 32],
        nonce: 3,
        registration: None,
        machine: None,
        proven_hw: None,
        module: None,
        boosts_at: 0,
        boosts_portions: [0; 3],
        boosts_epoch: 0,
        boosts_offers: 0,
        boosts_deals: 0,
        boosts_counts_due: false,
        boosts_purchase_receipts: 0,
        pending_deployment: Some(PendingDeployment {
            nonce: 3,
            destination: Address(contract),
            order: Some(5),
            early: None,
            conflict: false,
        }),
        paid_deployment: None,
        migrate_boosts: false,
    };
    let data = crate::tests::support::wallet_state;
    // The newest block is at 1000; the wallet paid its last rent, at 100, with all that it had.
    *wallet.lock().unwrap() = (0, 100, data(&state));
    rows.lock().unwrap().extend([
        authority_row(&inputs, first.core.signing_pubkey()),
        active_row(&inputs, first.core.signing_pubkey()),
    ]);
    first.process_chain(&chain, &inputs).await.unwrap();
    let release: [u8; 32] = Sha256::digest(IMAGE).into();
    let order = deploy_order_of(contract, b"dummy", &release, 5);
    let order = crate::local_stand::tests::row(&order);
    rows.lock().unwrap().push((contract, "deploy.order", order));
    first.process_chain(&chain, &inputs).await.unwrap();
    let answers = sent_answers(&peer);
    assert_eq!(answers.len(), 1);
    let result = result_rows(inputs.nitro_verifier, &answers[0].0);
    rows.lock().unwrap().extend(result);
    first.process_chain(&chain, &inputs).await.unwrap();

    let second = module(console);
    let (chain, inputs) = answer_chain(&origin, &root, &relays, &second);
    let mut proof = authority_event(&inputs, second.core.signing_pubkey(), 2);
    proof.time = 1_000;
    let mut activation = active_event(&inputs, second.core.signing_pubkey());
    activation
        .fields
        .iter_mut()
        .find(|f| f.name == "generation")
        .unwrap()
        .value = Some("2".into());
    rows.lock().unwrap().extend([
        (
            inputs.wallet_of(&inputs.module_id()),
            tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT,
            crate::local_stand::tests::row(&proof),
        ),
        (
            inputs.wallet_of(&inputs.module_id()),
            "tee.module.active_v2",
            crate::local_stand::tests::row(&activation),
        ),
    ]);
    // The rent up to the end of an ingress lifetime is 100 bytes for 1000 + 300 - 900 seconds.
    for (shell, sent) in [(0, 1), (39_999, 1), (40_000, 2)] {
        (wallet.lock().unwrap().0, wallet.lock().unwrap().1) = (shell, 900);
        for _ in 0..2 {
            second.process_chain(&chain, &inputs).await.unwrap();
        }
        assert_eq!(sent_answers(&peer).len(), sent, "{shell}");
    }
    let answers = sent_answers(&peer);
    let (bytes, again) = &answers[1];
    assert_eq!((again.order, again.attempt), (5, 2));
    assert!(matches!(again.body, AnswerBody::Success { .. }));
    // V12, W6: the network accepts it and the wallet runs it.
    let result = result_rows(inputs.nitro_verifier, bytes);
    rows.lock().unwrap().extend(result);
    state.pending_deployment = None;
    wallet.lock().unwrap().2 = data(&state);
    second.process_chain(&chain, &inputs).await.unwrap();
    let account = |request: &&Observed| {
        request.target.starts_with("/v2/account?")
            && request
                .target
                .contains(&hex::encode(&ordering_wallet()[..32]))
    };
    let reads = || peer.requests.lock().unwrap().iter().filter(account).count();
    let read = reads();
    second.process_chain(&chain, &inputs).await.unwrap();
    assert_eq!(
        reads(),
        read,
        "a wallet that no longer waits is not read again"
    );
    assert_eq!(sent_answers(&peer).len(), 2);
}

/// M D3 on a network: what the module does with an order that is open when it starts follows
/// from the executed sends of the operator's earlier module wallets. The recorded failure of
/// the earlier module leads to the next attempt; an order with no earlier send is taken; an
/// earlier send with neither a result nor a refusal holds the order until that fact comes.
#[tokio::test]
async fn a_network_order_open_at_the_start_follows_the_earlier_wallets_native_outcome() {
    use crate::answer::{self, Answer, AnswerBody, Step};
    use crate::local_stand::tests::{event, row, Field, EXTERNAL};
    use crate::orders::{DeployAnswer, VIEW_INTERVAL};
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
            if request.target.starts_with("/v2/account?") {
                return funded_module(request);
            }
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
            let mut edges: Vec<_> = (0..)
                .zip(served.lock().unwrap().iter())
                .filter(|(index, (account, name, _))| {
                    (wanted["account"].is_null()
                        || wanted["dapp"] == hex::encode(&account[..32])
                            && wanted["account"] == hex::encode(&account[32..]))
                        && (wanted["name"].is_null() || wanted["name"] == *name)
                        && wanted["after"]
                            .as_str()
                            .is_none_or(|after| format!("{:04}", index + 1).as_str() > after)
                })
                .map(|(index, (_, _, node))| {
                    let mut node = node.clone();
                    node["chain_order"] = json!(format!("{:04}", index + 1));
                    node["block_id"] = json!("b1");
                    json!({"node": node})
                })
                .collect();
            if wanted["account"] == hex::encode(&ordering_wallet()[32..])
                && wanted["name"] == tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT
            {
                let mut proof = row(&ordering_event());
                proof["chain_order"] = json!("0000");
                proof["block_id"] = json!("b1");
                edges.push(json!({"node":proof}));
            }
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
            (account, name, row(&event(account, EXTERNAL, name, fields)))
        };
        let active = |key: [u8; 32]| {
            let id = inputs.module_id();
            let fields = [
                ("wallet_id", Field::Data(&id)),
                ("generation", Field::Number(1)),
                ("module_pubkey", Field::Data(&key)),
                ("nitro_epoch", Field::Number(1)),
                ("operator", Field::Data(&OPERATOR)),
                ("release_id", Field::Data(&[0x71; 32])),
            ];
            record(
                inputs.wallet_of(&inputs.module_id()),
                "tee.module.active_v2",
                &fields,
            )
        };
        let result = |answer: &[u8]| result_rows(inputs.nitro_verifier, answer);
        let earlier = inputs.wallet_of(&inputs.module_id());
        let first = answer::encode(&Answer {
            module_pubkey: [0x44; 32],
            module_release_id: [0x71; 32],
            wallet: ordering_wallet(),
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
        rows.lock().unwrap().extend([
            authority_row(&inputs, module.core.signing_pubkey()),
            active([0x44; 32]),
            active(module.core.signing_pubkey()),
            (contract, "deploy.order", row(&order)),
        ]);
        if case != Earlier::NoSend {
            let envelope = DeployAnswer {
                nitro_verifier: inputs.nitro_verifier,
                answer: first.clone(),
                answer_sig: ANSWER_SIG,
                relay: None,
            };
            rows.lock().unwrap().push(sent_row(earlier, 77, &envelope));
        }
        if case == Earlier::Failed {
            rows.lock().unwrap().extend(result(&first));
        }
        let answers = || sent_answers(&peer);

        module.process_chain(&chain, &inputs).await.unwrap();
        if case == Earlier::Failed {
            tokio::time::pause();
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            tokio::time::resume();
            module.process_chain(&chain, &inputs).await.unwrap();
        }
        if case == Earlier::Unresolved {
            assert!(answers().is_empty(), "the earlier answer has no outcome");
            let to = hex::encode(inputs.nitro_verifier);
            let to = format!("{}:{}", &to[..64], &to[64..]);
            let refused = json!([
                ["nonce", "u64", "77"],
                ["status", "u64", "1003"],
                ["to", "address", to]
            ]);
            let refused = event_row(earlier, "tee.call.failed", refused);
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
        rows.lock().unwrap().extend(result(bytes));
        module.process_chain(&chain, &inputs).await.unwrap();
        tokio::time::pause();
        tokio::time::advance(VIEW_INTERVAL).await;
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
        "GET" if request.target.starts_with("/v2/account?") => funded_module(request),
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
    chain.registered_for_send_test();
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
        [
            "localhost:8601",
            "localhost:8601",
            "localhost:443",
            "localhost:443"
        ]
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
    let packages = tee_seller::k1::PackageIds::fresh(package_ids());
    let address = tee_seller::k1::wallet(&packages, &[9; 32], &inputs.module_id());
    assert_eq!(address, inputs.wallet_of(&inputs.module_id()));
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

    let (unsigned, signature) = message.split_at(message.len() - 64);
    assert_eq!(
        u64::from_le_bytes(unsigned[8..16].try_into().unwrap()),
        tee_market_api::wallet_account::INIT_MULTISIG
    );
    assert_eq!(&unsigned[48..112], address);
    assert_eq!(served["wallet_id"], hex::encode(inputs.module_id()));
    assert_eq!(served["operational_key"], hex::encode(key));
    assert_ne!(inputs.module_id(), key);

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
    assert_eq!(later, served, "repeat status keeps the exact live Init");
    assert_eq!(later["address"], served["address"]);
}

/// Market K1, D2: an operator who relays the served message, and who signs nothing, gives the module a
/// wallet: the wallet's own code takes the deploy at the served address, the first of a new DApp whose id
/// is that address, and leaves the operational key slot empty until its owner installs the key.
#[tokio::test]
async fn the_relayed_deploy_of_status_creates_the_modules_wallet_in_its_own_dapp() {
    use avm_contract_sdk::Caller;
    use common::testing::{init, status, Call};
    use tee_market_api::{event, Address};

    let (_, root) = localhost_tls();
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), "127.0.0.1:1".parse().unwrap());
    let mut wallets = Vec::new();
    // Two starts share one operator Wallet.
    for _ in 0..2 {
        let module = tls_module();
        // The package tuple with the Boosts of the wallet's code, which its Init compares.
        let mut packages = package_ids();
        packages[32..64].copy_from_slice(&wallet::boosts_code().package_id);
        let mut network = network_inputs("https://localhost:8601", &root);
        network["packages"] = json!(hex::encode(packages));
        network["nodes"] = json!(["https://localhost:8601"]);
        network["network_id"] = json!(hex::encode([0x33; 32]));
        crate::runtime::network_chain(&network_bundle(Some(network)), module.clone(), &relays)
            .unwrap();
        let served = module.status()["wallet_deploy"].clone();
        let key = module.core.signing_pubkey();
        let to: [u8; 64] = hex::decode(served["address"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(to[..32], to[32..]);

        let message = hex::decode(served["message"].as_str().unwrap()).unwrap();
        assert!(message.windows(64).any(|part| part == to));
        let body = message.windows(4).position(|w| w == b"ACDP").unwrap();
        let body = &message[body..message.len() - 64];
        let created = |from| {
            let to = common::avm(Address(to));
            init::<wallet::Wallet>(Call::new(
                to,
                from,
                tee_market_api::wallet_account::INIT_MULTISIG,
                body.to_vec(),
                5_000,
            ))
        };
        let out = created(Caller::External(key));
        assert_eq!(status(&out), 0);
        assert_eq!(out.event_intents[0].event_name, event::WALLET_CREATED_V2);
        let fields = common::testing::fields(&out.event_intents[0]);
        assert_eq!(
            fields,
            [(
                "wallet_id".to_owned(),
                hex::decode(served["wallet_id"].as_str().unwrap()).unwrap()
            )]
        );
        assert_eq!(status(&created(Caller::External([9; 32]))), 0);
        wallets.push(to);
    }
    assert_eq!(wallets[0], wallets[1]);
}

/// T §22.5: "Module API (the module operator; port 8700, as for the miner)": the parent takes this
/// TCP port and the module listens on the same vsock port.
#[test]
fn the_module_api_is_on_port_8700() {
    assert_eq!(crate::nitro::API_PORT, 8700);
}

/// Market D2, "after each module start": a module started again from the same bundle has a new key, and
/// its status serves the deploy of that key's own wallet.
#[tokio::test]
async fn each_start_of_the_module_keeps_the_wallet_and_rotates_the_key() {
    let (_, root) = localhost_tls();
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), "127.0.0.1:1".parse().unwrap());
    let mut wallets = std::collections::BTreeSet::new();
    for _ in 0..2 {
        let module = tls_module();
        let (_, inputs) = answer_chain("https://localhost:8601", &root, &relays, &module);
        let key = module.core.signing_pubkey();
        let served = module.status()["wallet_deploy"].clone();
        assert_eq!(
            served["address"],
            hex::encode(inputs.wallet_of(&inputs.module_id()))
        );
        let message = hex::decode(served["message"].as_str().unwrap()).unwrap();
        assert_eq!(message[48..112], inputs.wallet_of(&inputs.module_id()));
        assert_eq!(message[112..144], key);
        wallets.insert((inputs.wallet_of(&inputs.module_id()), key));
    }
    assert_eq!(wallets.len(), 2);
    assert_eq!(wallets.first().unwrap().0, wallets.last().unwrap().0);
}

/// Market K1: the Wallet package stays fixed when its committed code changes.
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
        refusal(|bundle| bundle["wallet_code"]["code_hash"] = json!("63".repeat(32))),
        None
    );
    assert_eq!(
        refusal(|bundle| bundle["wallet_code"]["code_hash"] = json!("63")).as_deref(),
        Some("invalid packaged wallet code")
    );
}

#[path = "refused_notices.rs"]
mod refused_notices;

/// A console can refuse an upload at its head, leave the body unread and close: the refusal
/// crosses both relays and is that status, never a lost request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_before_the_whole_upload_was_read_reaches_the_module() {
    let (config, root) = localhost_tls();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let console = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = console.local_addr().unwrap().port();
    let console = tokio::spawn(async move {
        while let Ok((stream, _)) = console.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                // The refusal leaves at once; a close with unread bytes drops what still waits.
                stream.set_nodelay(true).unwrap();
                let mut stream = acceptor.accept(stream).await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.unwrap());
                }
                let refusal =
                    b"HTTP/1.1 422 Refused\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}";
                let _ = stream.write_all(refusal).await;
                let _ = stream.flush().await;
            });
        }
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let egress = listener.local_addr().unwrap();
    let parent = tokio::spawn(serve_egress(listener));
    let directory = socket_directory();
    let origin = format!("https://localhost:{port}");
    let client = Relays::for_test(directory.path().to_owned(), egress)
        .block_manager_client(&origin, &[root])
        .unwrap();
    for round in 0..30 {
        // More than the buffers of all sockets on the way hold.
        let upload = client.post(&origin).body(vec![0; 48 * 1024 * 1024]);
        let answer = tokio::time::timeout(Duration::from_secs(20), async {
            let answer = upload.send().await?;
            let status = answer.status();
            answer.bytes().await.map(|body| (status, body))
        });
        let (status, body) = answer
            .await
            .expect("the refusal is not held back")
            .unwrap_or_else(|error| panic!("round {round}: {error:?}"));
        assert_eq!((status.as_u16(), body.as_ref()), (422, &b"{}"[..]));
    }
    drop(client);
    assert!(
        released(|local, remote| local == egress.port() || remote == port).await,
        "a relay still holds sockets of a refused upload"
    );
    parent.abort();
    console.abort();
}

/// Market D3: an answer that reached no node was not submitted, so it goes out again.
#[tokio::test]
async fn an_answer_that_reached_no_node_is_not_kept_pending() {
    use crate::orders::{DeployAnswer, DeploymentChain, SendFailure};
    let (config, root) = localhost_tls();
    let manager = TlsPeer::start(config, funded_module).await;
    let account = manager.address;
    let parent = fake_parent_to(move |host| (host == "localhost:8602").then_some(account)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let mut network = network_inputs("https://localhost:8602", &root);
    network["nodes"] = json!(["https://localhost:8601"]);
    network["network_id"] = json!(hex::encode([0x33; 32]));
    let (chain, inputs) =
        crate::runtime::network_chain(&network_bundle(Some(network)), tls_module(), &relays)
            .unwrap();
    chain.registered_for_send_test();
    let answer = DeployAnswer {
        nitro_verifier: inputs.nitro_verifier,
        answer: vec![1],
        answer_sig: [0; 64],
        relay: None,
    };
    let result = chain.send(inputs.nitro_verifier, answer).await;
    assert!(
        matches!(result, Err(SendFailure::NotExecuted(_))),
        "{result:?}"
    );
    assert!(parent
        .lines
        .lock()
        .unwrap()
        .iter()
        .any(|line| line == "localhost:8601"));
}

/// One module on its network from its start to the delivered answer of one order, whose reads
/// `first..first + count` get `fault`. Returns the number of its reads.
async fn deliver_one_order(first: usize, count: usize, fault: Fault) -> usize {
    use crate::tests::orders::{module, state, Attempt};
    use crate::tests::support::OPERATOR;
    let module = module(state(vec![Attempt::Success]));
    let seen = Arc::new(AtomicUsize::new(0));
    let sent = Arc::new(tokio::sync::Notify::new());
    let (counted, delivered) = (seen.clone(), sent.clone());
    let orders: Arc<Mutex<Vec<(Event, bool)>>> = Arc::default();
    let served = orders.clone();
    let active = Arc::new(Mutex::new(Vec::new()));
    let registered = active.clone();
    // The passes over the chain so far, and whether the last one had a failed read and has read
    // events: the order comes after the first whole pass. A repeated read of the last block begins
    // no pass.
    let passes = Mutex::new((0, false, false));
    let (config, root) = localhost_tls();
    let respond = Arc::new(move |request: &Observed| {
        let read = request.target == "/graphql";
        let number = counted.fetch_add(usize::from(read), Ordering::Relaxed) + 1;
        if contains(&request.body, b"blocks(last: 1)") {
            let mut passes = passes.lock().unwrap();
            if std::mem::take(&mut passes.2) {
                passes.0 += usize::from(!std::mem::take(&mut passes.1));
            }
        } else if read {
            passes.lock().unwrap().2 = true;
        }
        if read && (first..first + count).contains(&number) {
            passes.lock().unwrap().1 = true;
            return match fault {
                Fault::Common => unreachable!(),
                Fault::Gateway => Reply {
                    status: 502,
                    headers: vec![],
                    body: b"<html>bad gateway</html>".to_vec(),
                },
                Fault::Limited => Reply {
                    status: 429,
                    headers: vec![("retry-after".to_owned(), "0".to_owned())],
                    body: vec![],
                },
                Fault::Broken => Reply {
                    status: 200,
                    headers: vec![("transfer-encoding".to_owned(), "chunked".to_owned())],
                    body: b"40\r\n{\"data\":".to_vec(),
                },
            };
        }
        match request.method.as_str() {
            "POST" if request.target == "/v2/avm/messages" => {
                let id = native_message_id(&posted_message(request));
                Reply::json(200, json!({"result": {"message_hash": id}}))
            }
            "GET" => {
                delivered.notify_one();
                Reply::json(200, json!({"result": {"status": "consumed"}}))
            }
            _ if contains(&request.body, b"\"tee.module.active_v2\"")
                || contains(&request.body, b"\"tee.wallet.operational_key\"") =>
            {
                let active = registered.lock().unwrap().clone();
                events_manager("tee.module.active_v2", active)(request)
            }
            _ => {
                let known = passes.lock().unwrap().0 > 0;
                let orders = served.lock().unwrap().clone();
                let mut reply = block_manager(if known { orders } else { vec![] })(request);
                if matches!(fault, Fault::Common) && contains(&request.body, b"deploy.order") {
                    let mut page: Value = serde_json::from_slice(&reply.body).unwrap();
                    let events = &mut page["data"]["blockchain"]["avm_events"];
                    if events.is_object() {
                        events["gaps"] =
                            json!([{"after_chain_order": "", "before_chain_order": "000"}]);
                        reply.body = page.to_string().into_bytes();
                    }
                }
                reply
            }
        }
    });
    let other = respond.clone();
    let peer = TlsPeer::start(config.clone(), move |r| respond(r)).await;
    let second = if matches!(fault, Fault::Common) {
        Some(TlsPeer::start(config, move |r| other(r)).await)
    } else {
        None
    };
    let parent = fake_parent(Some(peer.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let origin = format!("https://localhost:{}", peer.address.port());
    let mut network = network_inputs(&origin, &root);
    if let Some(second) = &second {
        let other = format!("https://localhost:{}", second.address.port());
        network["block_managers"] = json!([origin, other]);
    }
    network["nodes"] = json!([origin]);
    let bundle = network_bundle(Some(network));
    let (chain, inputs) = crate::runtime::network_chain(&bundle, module.clone(), &relays).unwrap();
    let registration = active_event(&inputs, module.core.signing_pubkey());
    active.lock().unwrap().push((registration, true));
    let release: [u8; 32] = Sha256::digest(IMAGE).into();
    let order = deploy_order_of(inputs.order_contract(&OPERATOR), b"dummy", &release, 1);
    orders.lock().unwrap().push((order, true));
    let worker = tokio::spawn(module.clone().run_orders(Arc::new(chain), inputs));
    // Retry-After: 0 still leaves the growing pause. Keep the same time for work.
    let mut budget = Duration::from_secs(30);
    if matches!(fault, Fault::Limited) {
        for refusal in 1..=count {
            budget += Duration::from_secs(refusal as u64);
        }
    }
    let answered = tokio::time::timeout(budget, sent.notified()).await;
    assert!(
        !worker.is_finished(),
        "{fault:?} at {first} ended the module"
    );
    worker.abort();
    let reads = seen.load(Ordering::Relaxed);
    assert!(
        answered.is_ok(),
        "{fault:?} at {first}: no answer after {reads} reads"
    );
    reads
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    Common,
    Gateway,
    Limited,
    Broken,
}

#[tokio::test]
async fn send88_the_module_delivers_an_order_after_a_common_hole() {
    deliver_one_order(0, 0, Fault::Common).await;
}

/// No read of the module is expected to succeed: each one from its start to the delivered answer
/// fails once, and all of them fail for a while.
#[tokio::test]
async fn each_network_read_of_the_module_may_fail() {
    let reads = deliver_one_order(0, 0, Fault::Gateway).await;
    assert!(reads > 5);
    // One kind after another: all of them together need more descriptors than a process has.
    for fault in [Fault::Gateway, Fault::Limited, Fault::Broken] {
        let mut runs = tokio::task::JoinSet::new();
        for read in 1..=reads {
            runs.spawn(deliver_one_order(read, 1, fault));
        }
        runs.spawn(deliver_one_order(1, 8, fault));
        runs.spawn(deliver_one_order(4, 8, fault));
        runs.join_all().await;
    }
}

/// Technical section 17, "A connection whose peer is gone": the parent holds the only TCP
/// connection of a module request, so it asks the operating system to watch the peer as the HTTP
/// library does. `/proc/self/net/tcp`, column `tr`: 02 = the keep-alive timer runs, 00 = none.
#[tokio::test]
async fn the_parent_watches_its_connections_for_a_peer_that_is_gone() {
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let parent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let egress = parent.local_addr().unwrap();
    let relay = tokio::spawn(serve_egress(parent));
    let timers = || -> Vec<String> {
        let table = std::fs::read_to_string("/proc/self/net/tcp").unwrap();
        let remote = format!(":{port:04X}");
        table
            .lines()
            .skip(1)
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .filter(|c| c[2].ends_with(&remote) && c[3] == "01")
            .map(|c| c[5].split(':').next().unwrap().to_owned())
            .collect()
    };
    use tokio::io::AsyncWriteExt as _;
    let mut module = tokio::net::TcpStream::connect(egress).await.unwrap();
    module
        .write_all(format!("127.0.0.1:{port}\nGET / HTTP/1.1\r\nhost: a\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let (mut held, _) = silent.accept().await.unwrap();
    let mut request = [0; 3];
    held.read_exact(&mut request).await.unwrap();
    // A real kernel ACK keeps the silent relay alive past two fresh dials.
    tokio::time::sleep(Duration::from_secs(7)).await;
    let through_the_parent = timers();
    held.write_all(b"a").await.unwrap();
    assert_eq!(module.read_u8().await.unwrap(), b'a');
    drop((module, held));
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let request = tokio::spawn(client.get(format!("http://127.0.0.1:{port}/")).send());
    let (_held, _) = silent.accept().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let of_the_library = timers();
    request.abort();
    relay.abort();
    assert_eq!(of_the_library, ["02"]);
    assert_eq!(
        through_the_parent,
        ["02"],
        "no keep-alive on the parent's connection"
    );
}

/// M D3: a later executed nonce of the module wallet, and not its own, shows that a call never ran.
#[tokio::test]
async fn the_module_wallets_events_show_that_a_lost_answer_never_ran() {
    use crate::local_stand::tests::Field;
    use crate::orders::DeploymentChain;
    for (executed, never) in [(vec![77], false), (vec![78], true), (vec![77, 78], false)] {
        let rows = Arc::new(Mutex::new(Vec::new()));
        let (config, root) = localhost_tls();
        let served = rows.clone();
        let state = tee_market_api::WalletState {
            shared: tee_market_api::k1::shared_from_init(&[1; 32], &package_ids()).unwrap(),
            key: [2; 32],
            nonce: *executed.iter().max().unwrap(),
            registration: None,
            machine: None,
            proven_hw: None,
            module: None,
            boosts_at: 0,
            boosts_portions: [0; 3],
            boosts_epoch: 0,
            boosts_offers: 0,
            boosts_deals: 0,
            boosts_counts_due: false,
            boosts_purchase_receipts: 0,
            pending_deployment: None,
            paid_deployment: None,
            migrate_boosts: false,
        };
        let data = crate::tests::support::wallet_state(&state);
        let peer = TlsPeer::start(config, move |request| {
            if request.target.starts_with("/v2/account?") {
                return account_reply(
                    requested_address(request),
                    1_000 * tee_market_api::FEE_UNIT,
                    100,
                    600,
                    &data,
                );
            }
            events_manager("tee.wallet.sent", served.lock().unwrap().clone())(request)
        })
        .await;
        let parent = fake_parent(Some(peer.address)).await;
        let directory = socket_directory();
        let relays = Relays::for_test(directory.path().to_owned(), parent.address);
        let origin = format!("https://localhost:{}", peer.address.port());
        let module = tls_module();
        let (chain, inputs) = answer_chain(&origin, &root, &relays, &module);
        for nonce in executed {
            let event = crate::local_stand::tests::event(
                inputs.wallet_of(&inputs.module_id()),
                crate::local_stand::tests::EXTERNAL,
                "tee.wallet.sent",
                &[
                    ("nonce", Field::Number(nonce)),
                    ("to", Field::Address(inputs.nitro_verifier)),
                    ("value", Field::Wide(0)),
                ],
            );
            rows.lock().unwrap().push((event, true));
        }
        assert_eq!(chain.never_ran(77).await, Ok(never));
    }
}

#[tokio::test]
async fn relay_releases_the_stream_even_when_the_module_only_reads() {
    let (mut module, local) = tokio::io::duplex(16);
    let (remote, peer) = tokio::io::duplex(16);
    drop(peer);
    let relay = tokio::spawn(crate::nitro::splice(local, remote, &[], true));
    assert_eq!(module.read(&mut [0]).await.unwrap(), 0);
    tokio::time::timeout(Duration::from_secs(1), relay)
        .await
        .unwrap()
        .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn silent_outbound_loss_reaches_the_read_only_module() {
    // Advance the observation clock without advancing kernel keep-alives.
    let far = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let parent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = parent.local_addr().unwrap();
    let task = tokio::spawn(serve_egress(parent));
    let mut module = TcpStream::connect(address).await.unwrap();
    module
        .write_all(format!("{}\n", far.local_addr().unwrap()).as_bytes())
        .await
        .unwrap();
    let (_silent, _) = far.accept().await.unwrap();
    drop(far);
    let mut other = TcpStream::connect(address).await.unwrap();
    other
        .write_all(format!("{}\n", control.local_addr().unwrap()).as_bytes())
        .await
        .unwrap();
    let (_used, _) = control.accept().await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(15), module.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    task.abort();
}

/// W1, R2: a later rotation never changes the recipient of an open order.
#[test]
fn the_order_position_fixes_the_address_key_across_rotation() {
    let inputs = crate::tests::support::chain_inputs();
    let wallet = inputs.wallet_of(&inputs.module_id());
    let updates = vec![
        ("09".into(), authority_event(&inputs, [9; 32], 3)),
        ("01".into(), authority_event(&inputs, [1; 32], 1)),
        ("05".into(), authority_event(&inputs, [0; 32], 2)),
    ];
    assert_eq!(inputs.order_key(&wallet, "04", &updates), Some([1; 32]));
    assert_eq!(inputs.order_key(&wallet, "08", &updates), None);
    assert_eq!(inputs.order_key(&wallet, "10", &updates), Some([9; 32]));
    assert_eq!(inputs.order_key(&[4; 64], "10", &updates), None);
}

#[tokio::test]
async fn the_module_waits_for_a_top_up_before_sending_the_same_answer() {
    use crate::orders::{DeployAnswer, DeploymentChain, SendFailure};
    let (config, root) = localhost_tls();
    let module = tls_module();
    let balance = Arc::new(Mutex::new(0u128));
    let held = balance.clone();
    let peer = TlsPeer::start(config, move |request| match request.method.as_str() {
        "GET" if request.target.starts_with("/v2/account?") => {
            account_reply(requested_address(request), *held.lock().unwrap(), 0, 0, &[])
        }
        "POST" if request.target == "/v2/avm/messages" => Reply::json(
            200,
            json!({"result":{"message_hash":native_message_id(&posted_message(request))}}),
        ),
        "GET" => Reply::json(200, json!({"result":{"status":"consumed"}})),
        _ => block_manager(vec![])(request),
    })
    .await;
    let parent = fake_parent(Some(peer.address)).await;
    let dir = socket_directory();
    let relays = Relays::for_test(dir.path().to_owned(), parent.address);
    let origin = format!("https://localhost:{}", peer.address.port());
    let (chain, inputs) = answer_chain(&origin, &root, &relays, &module);
    chain.registered_for_send_test();
    let answer = DeployAnswer {
        nitro_verifier: inputs.nitro_verifier,
        answer: vec![1],
        answer_sig: [0; 64],
        relay: None,
    };
    let result = chain.send(inputs.nitro_verifier, answer.clone()).await;
    assert!(
        matches!(result, Err(SendFailure::NotExecuted(_))),
        "{result:?}"
    );
    assert!(peer
        .requests
        .lock()
        .unwrap()
        .iter()
        .all(|r| r.target != "/v2/avm/messages"));
    let missing = module.status()["order_worker"]["missing_shell_units"]
        .as_u64()
        .unwrap();
    assert!(u128::from(missing) > answer.funding());
    *balance.lock().unwrap() = (missing - 1).into();
    assert!(matches!(
        chain.send(inputs.nitro_verifier, answer.clone()).await,
        Err(SendFailure::NotExecuted(_))
    ));
    assert_eq!(module.status()["order_worker"]["missing_shell_units"], 1);
    *balance.lock().unwrap() = missing.into();
    assert!(chain.send(inputs.nitro_verifier, answer).await.is_ok());
    assert!(module.status()["order_worker"]["missing_shell_units"].is_null());
    let requests = peer.requests.lock().unwrap();
    let sends: Vec<_> = requests
        .iter()
        .filter(|r| r.target == "/v2/avm/messages")
        .collect();
    assert_eq!(sends.len(), 1);
}

/// K4: the module opens the selection of the Nitro verifier with the code of the block that published
/// it, with no packaged file; until it has that code it refuses the view.
#[tokio::test]
async fn k4_the_module_opens_the_nitro_selection_with_the_code_of_the_network() {
    use crate::orders::DeploymentChain;
    use base64::Engine;
    let base64 = &base64::engine::general_purpose::STANDARD;
    let code = crate::tests::orders::verifier_executable(
        r#"{"critical":false,"current":{},"effective_at":"1","previous":{},"scope":"nitro:*:*"}"#,
    );
    let hash = *blake3::hash(&code).as_bytes();
    let size = code.len() as u32;
    let lengths = [(size + 4).to_le_bytes(), size.to_le_bytes()].concat();
    let block = [&hash[..], &lengths, &code].concat();
    // One raw frame of zstd.
    let size = block.len() as u32;
    let mut packed = [&[0x28, 0xb5, 0x2f, 0xfd, 0xa0][..], &size.to_le_bytes()].concat();
    packed.extend(&(size << 3 | 1).to_le_bytes()[..3]);
    packed.extend(block);
    let packed = base64.encode(packed);

    let (rows, failing): (Arc<Mutex<Vec<AccountRow>>>, Failing) = Default::default();
    let (config, root) = localhost_tls();
    let rest = rows_manager(rows.clone(), failing);
    let served = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let serves = served.clone();
    let packages = tee_seller::k1::PackageIds::fresh(package_ids());
    let nitro = tee_seller::k1::nitro_verifier(&packages, &[9; 32]);
    let peer = TlsPeer::start(config, move |request| {
        if request.target.starts_with("/v2/account?") {
            if !request.target.contains(&hex::encode(&nitro[32..])) {
                return rest(request);
            }
            let mut reply = account_reply(nitro, 1, 0, 0, &[]);
            let mut body: Value = serde_json::from_slice(&reply.body).unwrap();
            let boc = base64.decode(body["boc"].as_str().unwrap()).unwrap();
            let boc = hex::encode(boc).replace(&"07".repeat(32), &hex::encode(hash));
            body["boc"] = json!(base64.encode(hex::decode(boc).unwrap()));
            reply.body = serde_json::to_vec(&body).unwrap();
            return reply;
        }
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let query = body["query"].as_str().unwrap();
        let found = if query.contains("time_to: $until") {
            let id = hex::encode([3; 32]);
            let fields = json!([{"name": "selected_code", "value": id}]);
            json!({"avm_events": {"edges": [{"node": {"block_id": "b9", "fields": fields}}],
                "pageInfo": {"startCursor": "1", "hasPreviousPage": false}, "gaps": []}})
        } else if query.contains("block(hash: $hash)") {
            assert_eq!(body["variables"]["hash"], "b9");
            let served = serves.load(std::sync::atomic::Ordering::SeqCst);
            json!({"block": served.then(|| json!({"height": 7, "data": packed}))})
        } else {
            return rest(request);
        };
        Reply::json(200, json!({"data": {"blockchain": found}}))
    })
    .await;
    let parent = fake_parent(Some(peer.address)).await;
    let directory = socket_directory();
    let relays = Relays::for_test(directory.path().to_owned(), parent.address);
    let origin = format!("https://localhost:{}", peer.address.port());
    let module = tls_module();
    let (chain, inputs) = answer_chain(&origin, &root, &relays, &module);
    assert_eq!(inputs.nitro_verifier, nitro);
    rows.lock().unwrap().push(event_row(
        nitro,
        "tee.code.selected",
        json!([
            ["code_hash", "data", hex::encode(hash)],
            ["selected_code_id", "data", hex::encode([3; 32])],
        ]),
    ));
    for _ in 0..3 {
        chain.snapshot().await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let read = module.process_chain(&chain, &inputs).await;
    assert_eq!(read, Err("unopened verifier selection".into()));
    served.store(true, std::sync::atomic::Ordering::SeqCst);
    let opened = async {
        while module.process_chain(&chain, &inputs).await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let opened = tokio::time::timeout(Duration::from_secs(20), opened).await;
    opened.expect("the selection opens");
}

/// V8, D1: no event names the operator of a new module Wallet before its first registration, so the
/// calls of that registration go out without one, also when no Block Manager has the beginning of the
/// chain (3.1). Another operator, or an answer before the registration, sends nothing.
#[tokio::test]
async fn the_first_registration_of_a_bound_module_reaches_a_node() {
    use crate::orders::{DeployAnswer, DeploymentChain, ModuleCall, SendFailure};
    for (other_operator, registration) in [(false, true), (true, true), (false, false)] {
        let (config, root) = localhost_tls();
        let rows = Arc::new(Mutex::new(Vec::new()));
        let events = rows_manager(rows.clone(), Failing::default());
        let peer = TlsPeer::start(config, move |request| {
            match (request.method.as_str(), request.target.as_str()) {
                ("POST", "/v2/avm/messages") => Reply::json(
                    200,
                    json!({"result": {"message_hash": native_message_id(&posted_message(request))}}),
                ),
                ("GET", target) if target.starts_with("/v2/avm/messages/") => {
                    Reply::json(200, json!({"result": {"status": "consumed"}}))
                }
                _ => {
                    let mut reply = events(request);
                    let asked: Value = serde_json::from_slice(&request.body).unwrap_or_default();
                    let mut body: Value = serde_json::from_slice(&reply.body).unwrap();
                    let page = body.pointer_mut("/data/blockchain/avm_events");
                    let gaps = asked["variables"]["after"].is_null()
                        && asked["query"].as_str().is_some_and(|q| q.contains("gaps"));
                    if let Some(page) = page.filter(|page| gaps && page.is_object()) {
                        page["gaps"] =
                            json!([{"after_chain_order": null, "before_chain_order": "00005"}]);
                        reply = Reply::json(200, body);
                    }
                    reply
                }
            }
        })
        .await;
        let parent = fake_parent(Some(peer.address)).await;
        let directory = socket_directory();
        let relays = Relays::for_test(directory.path().to_owned(), parent.address);
        let module = tls_module();
        let origin = format!("https://localhost:{}", peer.address.port());
        let (chain, inputs) = answer_chain(&origin, &root, &relays, &module);
        let owner = tee_market_api::k1::multisig(&inputs.shared()).0;
        let init = event_row(owner, "avm.account.init", json!([]));
        rows.lock().unwrap().push(init);
        let parts = [&owner[..32], &owner[32..]].map(|part| part.try_into().unwrap());
        let binding = binding_request_to(
            &crate::tests::support::owner(),
            &module.status(),
            NETWORK,
            parts,
        );
        let binding = serde_json::from_value(binding).unwrap();
        module.core.bind_owner(binding).unwrap();
        let key = module.core.signing_pubkey();
        rows.lock().unwrap().push(authority_row(&inputs, key));
        if other_operator {
            rows.lock().unwrap().push(active_row(&inputs, key));
        }
        let view = module.read_view(&chain, &inputs).await.unwrap().unwrap();
        assert_eq!(view.module_authority.unwrap().operational_key, key);
        assert_eq!((view.operator, view.registration_active), (None, false));

        if other_operator {
            // D1: the status names the reason.
            let times = json!([
                ["challenge_s", "u64", "600"],
                ["registration_s", "u64", "86400"]
            ]);
            let times = event_row(inputs.nitro_verifier, "tee.verifier.times", times);
            rows.lock().unwrap().push(times);
            module.read_view(&chain, &inputs).await.unwrap().unwrap();
            module.register(&chain, &inputs).await;
            assert_eq!(
                module.status()["order_worker"]["registration_not_sent"],
                "module Wallet operational key or registration changed"
            );
        }
        let call = ModuleCall::new("tee.challenge", b"{}");
        let sent = if registration {
            chain.register(&call).await
        } else {
            let answer = DeployAnswer {
                nitro_verifier: inputs.nitro_verifier,
                answer: vec![1],
                answer_sig: [0; 64],
                relay: None,
            };
            chain.send(inputs.nitro_verifier, answer).await
        };
        let requests = peer.requests.lock().unwrap();
        let posts: Vec<_> = requests
            .iter()
            .filter(|request| request.target == "/v2/avm/messages")
            .collect();
        if registration && !other_operator {
            assert!(matches!(sent, Ok(Some(_))), "{sent:?}");
            assert_eq!(posts.len(), 1);
            let arguments = call.wallet_arguments(&inputs.nitro_verifier, call.fuel());
            assert!(contains(&posted_message(posts[0]), &arguments));
        } else {
            let refused = "module Wallet operational key or registration changed";
            assert!(
                matches!(&sent, Err(SendFailure::NotExecuted(reason)) if reason == refused),
                "{sent:?}"
            );
            assert!(posts.is_empty());
        }
    }
}
