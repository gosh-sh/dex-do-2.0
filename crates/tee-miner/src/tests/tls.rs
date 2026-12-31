//! Technical section 8.1: the operator API's TLS key, its self-signed certificate and its server.

use super::*;
use crate::tls;
use std::{
    net::SocketAddr,
    time::{SystemTime, UNIX_EPOCH},
};
use tee_miner_provider_api::attested_tls::client_config;
use tokio::{sync::watch, task::JoinHandle};

type Serving = (
    SocketAddr,
    watch::Sender<bool>,
    JoinHandle<Result<(), String>>,
);

/// `router` on `listener` over TLS with the certificate that `identity` signs for itself.
fn serve(listener: TcpListener, router: axum::Router, identity: &Arc<tls::TlsIdentity>) -> Serving {
    let address = listener.local_addr().unwrap();
    let certificate = (*identity.self_signed().unwrap()).clone();
    let certificates = Arc::new(rustls::sign::SingleCertAndKey::from(certificate));
    let (stop, receiver) = watch::channel(false);
    let serving = tokio::spawn(tls::serve(listener, router, certificates, receiver));
    (address, stop, serving)
}

async fn listen() -> TcpListener {
    TcpListener::bind(("127.0.0.1", 0)).await.unwrap()
}

/// A client that accepts only the key `spki_sha256`.
fn client(spki_sha256: [u8; 32]) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .use_preconfigured_tls(client_config(Some(spki_sha256)).unwrap())
}

/// T §8.1: every start has its own P-256 key; the certificate is signed with that key, names nothing
/// and stays valid for as long as a machine can run.
#[test]
fn t8_1_the_certificate_is_signed_by_its_own_key_for_the_whole_run() {
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    let first = tls::TlsIdentity::new().unwrap();
    let second = tls::TlsIdentity::new().unwrap();
    assert_ne!(first.spki_sha256(), second.spki_sha256());
    let certified = first.self_signed().unwrap();
    let [der] = &certified.cert[..] else {
        panic!("one certificate");
    };
    let (rest, certificate) = x509_parser::parse_x509_certificate(der).unwrap();
    assert!(rest.is_empty());
    let key = certificate.public_key();
    assert_eq!(first.spki_sha256()[..], Sha256::digest(key.raw)[..]);
    assert_eq!(key.algorithm.algorithm.to_id_string(), "1.2.840.10045.2.1");
    let signer = VerifyingKey::from_sec1_bytes(&key.subject_public_key.data).unwrap();
    let signature = Signature::from_der(&certificate.signature_value.data).unwrap();
    let signed = certificate.tbs_certificate.as_ref();
    signer.verify(signed, &signature).unwrap();
    assert_eq!(certificate.subject().iter().count(), 0);
    assert!(certificate.subject_alternative_name().unwrap().is_none());
    let start = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let start = i64::try_from(start.as_secs()).unwrap();
    assert!(certificate.validity().not_before.timestamp() < start);
    assert!(certificate.validity().not_after.timestamp() > start + 3650 * 86_400);
}

#[tokio::test]
async fn miner_attests_its_own_tls_key_separately_from_seller_keys_and_restarts() {
    let harness = Harness::start().await;
    let status = harness.status().await;
    assert_eq!(status["key_manifest"]["v"], 2);
    let hash = harness.miner.tls_identity().spki_sha256();
    let certified = harness.miner.tls_identity().self_signed().unwrap();
    let (tail, cert) = x509_parser::parse_x509_certificate(&certified.cert[0]).unwrap();
    assert!(tail.is_empty());
    assert_eq!(hash[..], Sha256::digest(cert.public_key().raw)[..]);
    assert_ne!(hash[..], Sha256::digest(&certified.cert[0])[..]);
    assert_ne!(
        hash[..],
        Sha256::digest(cert.public_key().subject_public_key.data.as_ref())[..]
    );
    assert_eq!(status["key_manifest"]["tls_spki_sha256"], hex::encode(hash));
    let response = harness.tools[0]
        .put("http://localhost/v1/tool/keys/tls_spki_sha256")
        .json(&json!({"value":"44".repeat(32)}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let status = harness.status().await;
    assert_eq!(status["key_manifest"]["tls_spki_sha256"], hex::encode(hash));
    assert_eq!(
        status["key_manifest"]["tools"]["alpha"]["tls_spki_sha256"],
        "44".repeat(32)
    );
    let evidence: Value = harness
        .operator
        .post(harness.operator_url("/v1/attest"))
        .json(&json!({"nonce":"5a".repeat(32)}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(evidence["v"], 1);
    let manifest = BASE64
        .decode(evidence["key_manifest"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        manifest,
        serde_json::to_vec(&status["key_manifest"]).unwrap()
    );
    let mut binding = Sha512::new();
    binding.update(b"tee-miner/v1/attest\0");
    binding.update([0x5a; 32]);
    binding.update(Sha256::digest(&manifest));
    assert_eq!(
        harness.attestor.last_report_data(),
        binding.finalize().to_vec()
    );
    let restarted = Harness::start().await;
    let next = restarted.status().await;
    for key in ["sign", "kem", "tls_spki_sha256"] {
        assert_ne!(status["key_manifest"][key], next["key_manifest"][key]);
    }
    assert_eq!(next["key_manifest"]["operator"], Value::Null);
    for (client, path) in [
        (&harness.operator, harness.operator_url("/v1/tls")),
        (&harness.tools[0], "http://localhost/v1/tls".to_owned()),
    ] {
        assert_eq!(client.put(path).json(&json!({"private_key":"synthetic-untrusted-input", "tls_spki_sha256":"55".repeat(32)})).send().await.unwrap().status(), 404);
    }
    assert_eq!(
        harness.status().await["key_manifest"]["tls_spki_sha256"],
        hex::encode(hash)
    );
}

#[tokio::test]
async fn bound_miner_status_operator_response_and_attestation_share_the_same_v2_hash() {
    let harness = Harness::start().await;
    let initial = harness.status().await;
    let own_tls = initial["key_manifest"]["tls_spki_sha256"].clone();
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let response = harness
        .operator
        .put(harness.operator_url("/v1/operator"))
        .json(&owner_binding::signed_operator_request(&owner, &initial))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let bound: Value = response.json().await.unwrap();
    let status = harness.status().await;
    let manifest = serde_json::to_vec(&status["key_manifest"]).unwrap();
    let hash = hex::encode(Sha256::digest(&manifest));
    assert_eq!(status["key_manifest"]["v"], 2);
    assert_eq!(status["key_manifest"]["tls_spki_sha256"], own_tls);
    assert_eq!(
        status["key_manifest"]["operator"],
        hex::encode(owner.verifying_key().to_bytes())
    );
    assert_eq!(status["key_manifest_hash"], hash);
    assert_eq!(bound["key_manifest_hash"], hash);
    let evidence: Value = harness
        .operator
        .post(harness.operator_url("/v1/attest"))
        .json(&json!({"nonce":"7b".repeat(32)}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        BASE64
            .decode(evidence["key_manifest"].as_str().unwrap())
            .unwrap(),
        manifest
    );
    let mut data = Sha512::new();
    data.update(b"tee-miner/v1/attest\0");
    data.update([0x7b; 32]);
    data.update(Sha256::digest(&manifest));
    assert_eq!(
        harness.attestor.last_report_data(),
        data.finalize().to_vec()
    );
}

#[tokio::test]
async fn standalone_core_keeps_exact_v2_before_and_after_owner_binding() {
    let attestor = Arc::new(MockAttestor::default());
    let core = crate::core::Core::with_tls(attestor.clone()).unwrap();
    let initial = core.identity_status();
    let tls = &initial["key_manifest"]["tls_spki_sha256"];
    assert_eq!(hex::decode(tls.as_str().unwrap()).unwrap().len(), 32);
    let exact = json!({"kem":initial["key_manifest"]["kem"],"operator":null,
        "sign":initial["key_manifest"]["sign"],"tls_spki_sha256":tls,"tools":{},"v":2});
    assert_eq!(initial["key_manifest"], exact);
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let input =
        serde_json::from_value(owner_binding::signed_operator_request(&owner, &initial)).unwrap();
    let bound = core.bind_owner(input).unwrap();
    let status = core.identity_status();
    let mut exact = exact;
    exact["operator"] = json!(hex::encode(owner.verifying_key().to_bytes()));
    assert_eq!(status["key_manifest"], exact);
    let manifest = serde_json::to_vec(&exact).unwrap();
    let hash = hex::encode(Sha256::digest(&manifest));
    assert_eq!(status["key_manifest_hash"], hash);
    assert_eq!(bound["key_manifest_hash"], hash);
    let evidence = core.attest([0x7c; 32]).await.unwrap();
    assert_eq!(evidence["v"], 1);
    assert_eq!(
        BASE64
            .decode(evidence["key_manifest"].as_str().unwrap())
            .unwrap(),
        manifest
    );
    let mut data = Sha512::new();
    data.update(b"tee-miner/v1/attest\0");
    data.update([0x7c; 32]);
    data.update(Sha256::digest(&manifest));
    assert_eq!(attestor.last_report_data(), data.finalize().to_vec());
}

/// T §8.1: the server speaks only TLS 1.3 and answers a plain HTTP request with nothing of HTTP. A
/// client that compares the key refuses another key's certificate.
#[tokio::test]
async fn operator_server_requires_tls13_and_a_client_refuses_another_key() {
    let identity = tls::TlsIdentity::new().unwrap();
    let router = axum::Router::new().route("/v1/status", axum::routing::get(|| async { "ready" }));
    let (address, stop, serving) = serve(listen().await, router, &identity);
    let url = format!("https://{address}/v1/status");
    let pinned = client(identity.spki_sha256()).build().unwrap();
    let response = pinned.get(&url).send().await.unwrap();
    assert_eq!(response.text().await.unwrap(), "ready");
    let other = tls::TlsIdentity::new().unwrap();
    let other = client(other.spki_sha256()).build().unwrap();
    assert!(other.get(&url).send().await.is_err());
    let old = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .max_tls_version(reqwest::tls::Version::TLS_1_2)
        .build()
        .unwrap();
    assert!(old.get(&url).send().await.is_err());
    let mut plain = tokio::net::TcpStream::connect(address).await.unwrap();
    plain
        .write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut bytes = Vec::new();
    let _ = plain.read_to_end(&mut bytes).await;
    assert!(!bytes.starts_with(b"HTTP/"));
    assert!(!bytes.windows(5).any(|window| window == b"ready"));
    stop.send(true).unwrap();
    serving.await.unwrap().unwrap();
}

#[test]
fn startup_parser_accepts_only_tools_and_one_port() {
    for (args, expected) in [
        (vec!["--tool", "alpha", "--tool", "beta"], 8700),
        (
            vec!["--port", "23456", "--tool", "alpha", "--tool", "beta"],
            23456,
        ),
    ] {
        let (tools, port) = crate::runtime::arguments(args.into_iter().map(str::to_owned)).unwrap();
        assert_eq!(tools, ["alpha", "beta"]);
        assert_eq!(port, expected);
    }
    for args in [
        vec![],
        vec!["--tool"],
        vec!["--tool", "alpha", "--tls-ip", "8.8.8.8"],
        vec!["--port", "23456"],
        vec!["--tool", "alpha", "--port"],
        vec!["--tool", "alpha", "--port", "65536"],
        vec!["--tool", "alpha", "--port", "23456", "--port", "23457"],
        vec!["--tool", "alpha", "--ca", "synthetic-root"],
        vec!["--tool", "alpha", "--private-key", "synthetic-key"],
    ] {
        assert!(crate::runtime::arguments(args.into_iter().map(str::to_owned)).is_err());
    }
}

/// T §8: the operator API is HTTP/1.1. A client that offers HTTP/2 first gets HTTP/1.1; one that
/// speaks HTTP/2 only gets no answer.
#[tokio::test]
async fn t8_the_operator_api_answers_an_http2_offer_in_http_1_1() {
    let identity = tls::TlsIdentity::new().unwrap();
    let router = axum::Router::new().route("/v1/status", axum::routing::get(|| async { "ready" }));
    let (address, _stop, serving) = serve(listen().await, router, &identity);
    let url = format!("https://{address}/v1/status");
    // The client's own TLS configuration, which offers HTTP/2 first.
    let client = || {
        let client = reqwest::Client::builder().no_proxy();
        client.danger_accept_invalid_certs(true)
    };
    let response = client().build().unwrap().get(&url).send().await.unwrap();
    assert_eq!(response.version(), http::Version::HTTP_11);
    assert_eq!(response.text().await.unwrap(), "ready");
    let http2 = client().http2_prior_knowledge().build().unwrap();
    assert!(http2.get(&url).send().await.is_err());
    serving.abort();
}

/// The errors that the next `accept4` calls on a listener of this test program give, by descriptor.
static ACCEPT_ERRORS: std::sync::Mutex<std::collections::BTreeMap<i32, Vec<i32>>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The system call, unless an error is set for this listener.
#[no_mangle]
unsafe extern "C" fn accept4(
    listener: i32,
    address: *mut libc::sockaddr,
    length: *mut libc::socklen_t,
    flags: i32,
) -> i32 {
    let mut errors = ACCEPT_ERRORS.lock().unwrap_or_else(|e| e.into_inner());
    let error = errors.get_mut(&listener).and_then(Vec::pop);
    drop(errors);
    if let Some(error) = error {
        *libc::__errno_location() = error;
        return -1;
    }
    libc::syscall(libc::SYS_accept4, listener, address, length, flags) as i32
}

/// T §8: the operator listener skips the error of one pending connection without a wait and waits a
/// second after any other error, such as descriptor exhaustion; both ways the next connection is
/// served.
#[tokio::test]
async fn t8_the_operator_listener_waits_only_after_an_error_of_its_own() {
    use std::os::fd::AsRawFd;
    let identity = tls::TlsIdentity::new().unwrap();
    for (errors, waits) in [
        (vec![libc::ECONNABORTED; 5], false),
        (vec![libc::EMFILE], true),
    ] {
        let listener = listen().await;
        let descriptor = listener.as_raw_fd();
        ACCEPT_ERRORS.lock().unwrap().insert(descriptor, errors);
        let router = axum::Router::new().route("/", axum::routing::get(|| async { "ready" }));
        let client = client(identity.spki_sha256()).build().unwrap();
        let started = std::time::Instant::now();
        let (address, stop, serving) = serve(listener, router, &identity);
        let response = client.get(format!("https://{address}/")).send().await;
        let elapsed = started.elapsed();
        assert_eq!(response.unwrap().text().await.unwrap(), "ready");
        let left = ACCEPT_ERRORS.lock().unwrap().remove(&descriptor).unwrap();
        assert!(left.is_empty());
        // A wait after each of the five errors would take five seconds.
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        assert!(!waits || elapsed >= Duration::from_secs(1), "{elapsed:?}");
        stop.send(true).unwrap();
        serving.await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_attestation_during_registration_binds_one_whole_manifest() {
    let h = Harness::start().await;
    let before = h.status().await;
    let register = async {
        tokio::task::yield_now().await;
        let response=h.tools[0].put("http://localhost/v1/tool/keys/wallet_ed25519")
            .json(&json!({"value":hex::encode(SigningKey::from_bytes(&[0x47;32]).verifying_key().to_bytes())}))
            .send().await.unwrap();
        assert_eq!(response.status(), 200);
    };
    let read = async {
        let mut manifests = Vec::new();
        for n in 0..100u8 {
            let nonce = [n; 32];
            let evidence: Value = h
                .operator
                .post(h.operator_url("/v1/attest"))
                .json(&json!({"nonce":hex::encode(nonce)}))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            let bytes = BASE64
                .decode(evidence["key_manifest"].as_str().unwrap())
                .unwrap();
            assert_eq!(
                evidence,
                json!({"v":1,"nonce":hex::encode(nonce),"key_manifest":BASE64.encode(&bytes),
                "attestation":hex::encode(b"LOCAL DUMMY ATTESTATION - NOT TEE EVIDENCE")})
            );
            let mut independent = Sha512::new();
            independent.update(b"tee-miner/v1/attest\0");
            independent.update(nonce);
            independent.update(Sha256::digest(&bytes));
            assert_eq!(
                h.attestor.last_report_data(),
                independent.finalize().to_vec()
            );
            manifests.push(bytes);
        }
        manifests
    };
    let ((), manifests) = tokio::join!(register, read);
    let after = h.status().await;
    let versions = [before, after].map(|status| {
        let bytes = serde_json::to_vec(&status["key_manifest"]).unwrap();
        assert_eq!(
            status["key_manifest_hash"],
            hex::encode(Sha256::digest(&bytes))
        );
        bytes
    });
    assert_ne!(versions[0], versions[1]);
    assert!(manifests.iter().all(|bytes| versions.contains(bytes)));
}

#[tokio::test]
async fn only_the_attested_key_matters_with_an_unrelated_name_and_a_later_clock() {
    #[derive(Debug)]
    struct Later;
    impl rustls::time_provider::TimeProvider for Later {
        fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
            Some(rustls::pki_types::UnixTime::since_unix_epoch(
                SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
                    + Duration::from_secs(3652 * 86400),
            ))
        }
    }
    let identity = tls::TlsIdentity::new().unwrap();
    let other = tls::TlsIdentity::new().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let requests = log.clone();
    let router =
        axum::Router::new().fallback(move |method: axum::http::Method, uri: axum::http::Uri| {
            let requests = requests.clone();
            async move {
                requests
                    .lock()
                    .unwrap()
                    .push((method, uri.path().to_owned()));
                "ready"
            }
        });
    let (address, stop, serving) = serve(listen().await, router, &identity);
    let build = |pin, later| {
        let mut tls = client_config(Some(pin)).unwrap();
        if later {
            tls.time_provider = Arc::new(Later);
        }
        reqwest::Client::builder()
            .no_proxy()
            .resolve("unrelated.example", address)
            .use_preconfigured_tls(tls)
            .build()
            .unwrap()
    };
    let base = format!("https://unrelated.example:{}", address.port());
    for later in [false, true] {
        let response = build(identity.spki_sha256(), later)
            .get(format!("{base}/v1/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), "ready");
        let wrong = build(other.spki_sha256(), later);
        assert!(wrong.get(format!("{base}/v1/status")).send().await.is_err());
    }
    stop.send(true).unwrap();
    serving.await.unwrap().unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        vec![(axum::http::Method::GET, "/v1/status".to_owned()); 2]
    );
}

/// Three independent boots without a state disk. Check the keys through the
/// envelope, grant and TLS interfaces on the very boot that advertised them.
#[tokio::test]
async fn each_stateless_start_uses_three_distinct_manifest_keys() {
    let mut keys = std::collections::BTreeSet::new();
    for boot in 1..=3 {
        let harness = Harness::start().await;
        let status = harness.status().await;
        let manifest = &status["key_manifest"];
        for field in ["sign", "kem", "tls_spki_sha256"] {
            let bytes = decode32(manifest[field].as_str().unwrap());
            assert!(keys.insert(bytes), "{field}, start {boot}");
        }
        let certificate = harness.miner.tls_identity().self_signed().unwrap();
        let [leaf] = &certificate.cert[..] else {
            panic!("expected exactly one leaf")
        };
        let (rest, cert) = x509_parser::parse_x509_certificate(leaf).unwrap();
        assert!(rest.is_empty());
        let key = cert.public_key();
        assert_eq!(key.algorithm.algorithm.to_id_string(), "1.2.840.10045.2.1");
        p256::PublicKey::from_sec1_bytes(&key.subject_public_key.data).unwrap();
        let pin = Sha256::digest(key.raw);
        assert_ne!(pin, Sha256::digest(leaf));
        assert_ne!(pin, Sha256::digest(key.subject_public_key.data.as_ref()));
        assert_eq!(manifest["tls_spki_sha256"], hex::encode(pin));
        let (operator, sign, kem) = harness.activate().await;
        assert_eq!(hex::encode(sign), manifest["sign"]);
        assert_eq!(hex::encode(kem), manifest["kem"]);
        let answer = harness.infer("success", [boot; 32]).await;
        assert_eq!(answer.status(), 200);
        let id = answer.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        answer.bytes().await.unwrap();
        assert_eq!(harness.receipt(&id, sign).await["certified"], true);

        let prior = harness.status().await;
        for target in ["seller/tls_spki_sha256", "seller/config"] {
            let bytes = json!({"tls_spki_sha256":"44".repeat(32)}).to_string();
            let req = secret_request(
                &operator,
                sign,
                kem,
                "tool_data",
                target,
                if target == "seller/config" { 4 } else { 3 },
                bytes.as_bytes(),
            );
            let response = harness
                .operator
                .post(harness.operator_url("/v1/secrets"))
                .json(&req)
                .send()
                .await
                .unwrap();
            if target == "seller/config" {
                assert_error(response, 400, "malformed").await;
            } else {
                assert_eq!(response.status(), 200);
            }
            assert_eq!(
                harness.status().await["key_manifest"],
                prior["key_manifest"]
            );
        }
    }
}
