//! The module's own TLS 1.3 API and the operator client pinned to its
//! attested key (technical section 22). Synthetic evidence only.

use super::*;
use crate::client;
use aws_nitro_enclaves_nsm_api::api::{AttestationDoc, Digest as NsmDigest};
use p384::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use sha2::Sha384;
use std::net::SocketAddr;
use tee_miner_verifier::{EvidenceEnvelope, NitroPolicy, VerificationContext, VerificationPolicy};
use tee_seller::module_hosting::AttestedModule;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct TlsModule {
    address: SocketAddr,
    serving: JoinHandle<Result<(), String>>,
    _console: Peer,
}

impl Drop for TlsModule {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

async fn serve_module(attestor: Arc<dyn Attestor>) -> TlsModule {
    let console =
        Peer::https(|_| Reply::json(500, json!({"error":"unexpected console request"}))).await;
    let transport = Arc::new(HttpFixtureTransport {
        client: console.client.clone(),
        endpoint: "http://127.0.0.1:1/v1/attest".to_owned(),
        seen: Mutex::new(vec![]),
    });
    let module = Deployment::new_for_test(
        inputs(),
        vec![Box::new(crate::tests::console::TestConsole)],
        attestor,
        transport,
        Origins::new,
        options(console.client.clone()),
    )
    .unwrap();
    follow_view(&module).await;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    TlsModule {
        address,
        serving: tokio::spawn(module.serve(listener)),
        _console: console,
    }
}

/// Accepts any server key; used only to observe what the module presents.
fn observing_client(version: reqwest::tls::Version) -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .tls_info(true)
        .min_tls_version(version)
        .max_tls_version(version)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

#[tokio::test]
async fn module_api_is_tls13_only_and_presents_the_key_its_manifest_attests() {
    let module = serve_module(Arc::new(FixtureAttestor::default())).await;
    let mut plain = tokio::net::TcpStream::connect(module.address)
        .await
        .unwrap();
    plain
        .write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut bytes = [0; 512];
    if let Ok(Ok(length)) =
        tokio::time::timeout(Duration::from_secs(2), plain.read(&mut bytes)).await
    {
        assert!(!bytes[..length].starts_with(b"HTTP/"));
        assert!(!bytes[..length]
            .windows(12)
            .any(|window| window == b"key_manifest"));
    }
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    assert!(http
        .get(format!("http://{}/v1/status", module.address))
        .send()
        .await
        .is_err());
    let url = format!("https://{}/v1/status", module.address);
    assert!(observing_client(reqwest::tls::Version::TLS_1_2)
        .get(&url)
        .send()
        .await
        .is_err());
    let response = observing_client(reqwest::tls::Version::TLS_1_3)
        .get(&url)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let leaf = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(reqwest::tls::TlsInfo::peer_certificate)
        .unwrap()
        .to_vec();
    let status: Value = response.json().await.unwrap();
    let (rest, leaf) = x509_parser::parse_x509_certificate(&leaf).unwrap();
    assert!(rest.is_empty());
    let manifest = &status["key_manifest"];
    assert_eq!(manifest["v"], 2);
    assert_eq!(
        manifest["tls_spki_sha256"],
        hex::encode(Sha256::digest(leaf.public_key().raw))
    );
    assert_eq!(
        status["key_manifest_hash"],
        hex::encode(Sha256::digest(serde_json::to_vec(manifest).unwrap()))
    );
    assert!(!module.serving.is_finished());
}

fn attest_replies(evidence: Value) -> impl Fn(&Observed) -> Reply + Send + Sync + 'static {
    move |request| {
        if request.method == "POST" && request.target == "/v1/attest" {
            Reply::json(200, evidence.clone())
        } else {
            Reply::json(200, json!({"reached":request.target}))
        }
    }
}

/// A synthetic Nitro root with the documents that it vouches for; never an enclave's.
struct SyntheticNitro {
    root: Vec<u8>,
    leaf: Vec<u8>,
    key: SigningKey,
}

impl SyntheticNitro {
    const PCR0: [u8; 48] = [0x51; 48];

    fn new() -> Self {
        let generate = || KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let (root_key, key) = (generate(), generate());
        let mut root = CertificateParams::new(Vec::new()).unwrap();
        root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root = root.self_signed(&root_key).unwrap();
        let mut leaf = CertificateParams::new(Vec::new()).unwrap();
        leaf.is_ca = IsCa::ExplicitNoCa;
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let leaf = leaf.signed_by(&key, &root, &root_key).unwrap();
        Self {
            root: root.der().to_vec(),
            leaf: leaf.der().to_vec(),
            // The private scalar in the PKCS #8 document of a P-384 key.
            key: SigningKey::from_slice(&key.serialize_der()[35..83]).unwrap(),
        }
    }

    /// The policy of the synthetic SNP fixture that also admits this root's enclave.
    fn policy(&self) -> VerificationPolicy {
        VerificationPolicy {
            nitro: Some(NitroPolicy {
                root_sha256: Sha256::digest(&self.root).into(),
                pcr0: vec![Self::PCR0],
            }),
            ..target_fixture().policy(Sha256::digest(IMAGE).into())
        }
    }

    fn evidence(&self, nonce: [u8; 32], key_manifest: Vec<u8>) -> EvidenceEnvelope {
        let manifest: Value = serde_json::from_slice(&key_manifest).unwrap();
        let payload = AttestationDoc::new(
            "synthetic".into(),
            NsmDigest::SHA384,
            TARGET_NOW * 1000,
            (0..3).map(|pcr| (pcr, Self::PCR0.to_vec())).collect(),
            self.leaf.clone(),
            vec![self.root.clone()],
            Some(Sha256::digest(&key_manifest).to_vec()),
            Some(nonce.to_vec()),
            Some(hex::decode(manifest["kem"].as_str().unwrap()).unwrap()),
        )
        .to_binary();
        // COSE_Sign1 with the protected header {1: -35} (RFC 9052 sections 4.2 and 4.4).
        let [high, low] = u16::try_from(payload.len()).unwrap().to_be_bytes();
        let payload = [&[0x59, high, low], &payload[..]].concat();
        let protected = [0x44, 0xa1, 0x01, 0x38, 0x22];
        let signed = [
            &[0x84, 0x6a],
            &b"Signature1"[..],
            &protected,
            &[0x40],
            &payload,
        ]
        .concat();
        let signature: Signature = self.key.sign_prehash(&Sha384::digest(signed)).unwrap();
        let attestation = [
            &[0x84],
            &protected[..],
            &[0xa0],
            &payload,
            &[0x58, 96],
            &signature.to_bytes(),
        ]
        .concat();
        EvidenceEnvelope {
            v: 1,
            nonce,
            key_manifest,
            attestation,
        }
    }
}

fn context(nonce: [u8; 32]) -> VerificationContext {
    VerificationContext {
        now_seconds: TARGET_NOW,
        expected_nonce: nonce,
    }
}

#[tokio::test]
async fn operator_client_pins_the_attested_key_and_rejects_a_relayed_report() {
    let fixture = target_fixture();
    let nitro = SyntheticNitro::new();
    let policy = nitro.policy();
    let nonce = [0x3c; 32];
    let manifest = |version| {
        fixture
            .evidence(nonce, version, ReportCase::Good)
            .key_manifest
    };
    let evidence = nitro.evidence(nonce, manifest(ManifestVersion::V2));
    let evidence = serde_json::to_value(evidence).unwrap();
    // The same genuine document relayed over a connection with another key.
    let relay = Peer::https(attest_replies(evidence.clone())).await;
    assert!(client::connect(relay.address, &policy, &context(nonce))
        .await
        .is_err());
    assert_eq!(relay.count(), 1);
    let attested = Peer::https_with_config(
        fixture.server_config(),
        &fixture.root_der,
        attest_replies(evidence),
    )
    .await;
    assert!(
        client::connect(attested.address, &policy, &context([0x3d; 32]))
            .await
            .is_err()
    );
    let (pinned, verified) = client::connect(attested.address, &policy, &context(nonce))
        .await
        .unwrap();
    let release_id: [u8; 32] = Sha256::digest(SyntheticNitro::PCR0).into();
    assert_eq!(verified.release_id, release_id);
    let reached = pinned
        .get(format!("https://{}/v1/status", attested.address))
        .send()
        .await
        .unwrap();
    assert_eq!(reached.status(), 200);
    assert!(pinned
        .get(format!("https://{}/v1/status", relay.address))
        .send()
        .await
        .is_err());
    assert_eq!(
        relay.count(),
        1,
        "a foreign key must fail before any request"
    );
    // A v1 manifest, and the valid evidence of a miner's platform: a module runs only in a Nitro Enclave.
    for evidence in [
        nitro.evidence(nonce, manifest(ManifestVersion::V1)),
        fixture.evidence(nonce, ManifestVersion::V2, ReportCase::Good),
    ] {
        let refused = Peer::https_with_config(
            fixture.server_config(),
            &fixture.root_der,
            attest_replies(serde_json::to_value(evidence).unwrap()),
        )
        .await;
        assert!(client::connect(refused.address, &policy, &context(nonce))
            .await
            .is_err());
    }
}

#[derive(Default)]
struct PreparedAttestor(Mutex<Vec<u8>>);

#[async_trait]
impl Attestor for PreparedAttestor {
    async fn attest(&self, _report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        Ok(self.0.lock().unwrap().clone())
    }
}

#[tokio::test]
async fn operator_client_reaches_the_module_only_through_its_attested_key() {
    let nitro = SyntheticNitro::new();
    let attestor = Arc::new(PreparedAttestor::default());
    let module = serve_module(attestor.clone()).await;
    let base = format!("https://{}", module.address);
    let observed: Value = observing_client(reqwest::tls::Version::TLS_1_3)
        .get(format!("{base}/v1/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let nonce = [0x3e; 32];
    let manifest = serde_json::to_vec(&observed["key_manifest"]).unwrap();
    *attestor.0.lock().unwrap() = nitro.evidence(nonce, manifest).attestation;
    let (pinned, verified) = client::connect(module.address, &nitro.policy(), &context(nonce))
        .await
        .unwrap();
    assert_eq!(
        hex::encode(verified.key_manifest_hash),
        observed["key_manifest_hash"]
    );
    // GOSH Sandbox §3: the parent's read of the module is its attestation and that key's status.
    let root = nitro.policy().nitro.unwrap().root_sha256;
    let parent = AttestedModule::under(module.address, root);
    let read = parent.read(&context(nonce)).await.unwrap();
    assert_eq!(read.release_id, verified.release_id);
    assert_eq!(read.module_pubkey, verified.miner_pubkey);
    assert_eq!(
        read.status["key_manifest_hash"],
        observed["key_manifest_hash"]
    );
    assert!(read.status["providers"].is_object());
    assert!(parent.read(&context([0x3d; 32])).await.is_err());
    // The release's module is under the AWS root only.
    let released = AttestedModule::new(module.address);
    assert!(released.read(&context(nonce)).await.is_err());
    let status: Value = pinned
        .get(format!("{base}/v1/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bound = pinned
        .put(format!("{base}/v1/operator"))
        .json(&binding_request(&owner(), &status))
        .send()
        .await
        .unwrap();
    assert_eq!(bound.status(), 200);
    let body = json!({"provider":"vpsbg","machine_id":MACHINE_ID});
    assert_error(
        pinned
            .post(format!("{base}/v1/recheck"))
            .json(&body)
            .send()
            .await
            .unwrap(),
        401,
        "bad_signature",
    )
    .await;
    assert_error(
        signed_post(&pinned, &base, "/v1/recheck", &body)
            .await
            .send()
            .await
            .unwrap(),
        503,
        "not_ready",
    )
    .await;
    let other = serve_module(Arc::new(FixtureAttestor::default())).await;
    assert!(pinned
        .get(format!("https://{}/v1/status", other.address))
        .send()
        .await
        .is_err());
}

/// Technical section 22.5, transport: "Session resumption and 0-RTT are disabled." A client
/// that keeps every session ticket the module sends still gets a full handshake on its second
/// connection. Early data travels only under a pre-shared key from an earlier session
/// (RFC 8446 section 2.3), so a client with no session to resume cannot send 0-RTT data either.
#[tokio::test]
async fn module_api_offers_no_session_to_resume() {
    let module = serve_module(Arc::new(FixtureAttestor::default())).await;
    let algorithms = rustls::crypto::ring::default_provider().signature_verification_algorithms;
    // The default client session store keeps the tickets for both connections.
    let config = crate::tls13()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(crate::client::ModuleKey {
            pin: None,
            algorithms,
        }))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    for connection in 0..2 {
        let tcp = tokio::net::TcpStream::connect(module.address)
            .await
            .unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        assert_eq!(
            tls.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Full),
            "connection {connection}"
        );
        tls.write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        // Reading the answer also takes in any session ticket sent after the handshake.
        let mut head = Vec::new();
        while !head.windows(2).any(|bytes| bytes == b"\r\n") {
            let mut chunk = [0; 256];
            let length = tls.read(&mut chunk).await.unwrap();
            assert_ne!(length, 0, "connection {connection}");
            head.extend_from_slice(&chunk[..length]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"), "connection {connection}");
    }
}
