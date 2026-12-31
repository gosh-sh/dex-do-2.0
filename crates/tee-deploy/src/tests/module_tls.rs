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
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[path = "control_tls.rs"]
mod control_tls;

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

/// T §22.5, client rule: the operator client verifies the evidence with its own validation time.
#[tokio::test]
async fn operator_client_refuses_evidence_outside_its_validity_at_the_clients_time() {
    let fixture = target_fixture();
    let nitro = SyntheticNitro::new();
    let nonce = [0x3f; 32];
    let manifest = fixture
        .evidence(nonce, ManifestVersion::V2, ReportCase::Good)
        .key_manifest;
    let evidence = serde_json::to_value(nitro.evidence(nonce, manifest)).unwrap();
    let peer = Peer::https_with_config(
        fixture.server_config(),
        &fixture.root_der,
        attest_replies(evidence),
    )
    .await;
    // The certificates of the synthetic root are valid from 1975 until 4096.
    for (now_seconds, valid) in [(TARGET_NOW, true), (1, false), (70_000_000_000, false)] {
        let context = VerificationContext {
            now_seconds,
            expected_nonce: nonce,
        };
        let result = client::connect(peer.address, &nitro.policy(), &context).await;
        assert_eq!(result.is_ok(), valid, "{now_seconds}: {:?}", result.err());
    }
}

/// T §22.5, client rule: "certificate chains, names and validity dates carry no authority", the
/// attested key does, over TLS 1.3 only and with a handshake signature of that key.
#[tokio::test]
async fn operator_client_trusts_the_attested_key_and_nothing_else_of_the_certificate() {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let nitro = SyntheticNitro::new();
    let policy = nitro.policy();
    let nonce = [0x3c; 32];
    let config =
        |leaf: &[u8], key: &[u8], versions: &[&'static rustls::SupportedProtocolVersion]| {
            let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.to_vec()));
            let shown = rustls::sign::CertifiedKey::new(
                vec![leaf.to_vec().into()],
                rustls::crypto::ring::sign::any_supported_type(&key).unwrap(),
            );
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(shown)))
        };
    let tls13 = &[&rustls::version::TLS13][..];
    let expired = SyntheticSnp::with_certificate(&["miner.example"], 2020, 2021, true);
    let other = SyntheticSnp::new();
    for (case, config, accepted) in [
        (
            "an expired certificate of another name",
            config(&expired.leaf_der, &expired.private_key_der, tls13),
            true,
        ),
        (
            "the attested certificate without its key",
            config(&expired.leaf_der, &other.private_key_der, tls13),
            false,
        ),
        (
            "TLS 1.2 with the attested key",
            config(
                &expired.leaf_der,
                &expired.private_key_der,
                &[&rustls::version::TLS12],
            ),
            false,
        ),
    ] {
        let manifest = expired
            .evidence(nonce, ManifestVersion::V2, ReportCase::Good)
            .key_manifest;
        let evidence = serde_json::to_value(nitro.evidence(nonce, manifest)).unwrap();
        let peer =
            Peer::https_with_config(config, &expired.root_der, attest_replies(evidence)).await;
        let connected = client::connect(peer.address, &policy, &context(nonce)).await;
        assert_eq!(connected.is_ok(), accepted, "{case}");
        let requests = if let Ok((pinned, _)) = connected {
            let url = format!("https://{}/v1/status", peer.address);
            assert_eq!(pinned.get(url).send().await.unwrap().status(), 200);
            2
        } else {
            0
        };
        assert_eq!(
            peer.count(),
            requests,
            "{case}: a refused peer gets no request"
        );
    }
}

/// T §22.5, transport: "Before the API opens, the module generates its TLS key inside the TEE and
/// keeps it only in process memory": a second start from the same inputs has other keys, and the
/// status names public values only.
#[tokio::test]
async fn each_start_of_the_module_has_new_keys_and_the_status_shows_no_private_one() {
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..2 {
        let module = serve_module(Arc::new(FixtureAttestor::default())).await;
        let status: Value = observing_client(reqwest::tls::Version::TLS_1_3)
            .get(format!("https://{}/v1/status", module.address))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let manifest = status["key_manifest"].as_object().unwrap();
        let fields: Vec<_> = manifest.keys().map(String::as_str).collect();
        let public = ["kem", "operator", "sign", "tls_spki_sha256", "tools", "v"];
        assert_eq!(fields, public);
        for field in ["kem", "sign", "tls_spki_sha256"] {
            assert!(seen.insert(manifest[field].as_str().unwrap().to_owned()));
        }
        let mut fields: Vec<_> = status.as_object().unwrap().keys().cloned().collect();
        fields.sort();
        assert_eq!(
            fields,
            [
                "bootstrap_nonce",
                "key_manifest",
                "key_manifest_hash",
                "last_seq",
                "order_worker",
                "owner_binding",
                "providers",
                "request_nonce",
                "started_at",
                "v",
                "version",
            ]
        );
    }
    assert_eq!(seen.len(), 6);
}

/// Whether `bytes` hold the private P-256 key of the public `point`: raw, in hex, in base64 or in
/// PEM. The key provider accepts a private key only with its own public key.
fn holds_key(bytes: &[u8], point: &[u8]) -> bool {
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    let any = GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true);
    let engine = GeneralPurpose::new(&base64::alphabet::STANDARD, any);
    let text = String::from_utf8_lossy(bytes).replace("\\n", "");
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let text = text.replace('-', "+").replace('_', "/");
    let mut forms = vec![bytes.to_vec()];
    for run in text.split(|c: char| !c.is_ascii_hexdigit()) {
        for start in 0..run.len().min(2) {
            let end = run.len() - (run.len() - start) % 2;
            forms.push(hex::decode(&run[start..end]).unwrap());
        }
    }
    for run in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/')) {
        for start in 0..run.len().min(4) {
            let end = run.len() - usize::from((run.len() - start) % 4 == 1);
            forms.push(engine.decode(&run[start..end]).unwrap());
        }
    }
    let head = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420";
    let head = hex::decode(head).unwrap();
    forms.iter().flat_map(|form| form.windows(32)).any(|key| {
        let der = [&head, key, &hex::decode("a144034200").unwrap(), point].concat();
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from(der);
        rustls::crypto::ring::sign::any_ecdsa_type(&der.into()).is_ok()
    })
}

/// T §22.5, transport: "Before the API opens, the module generates its TLS key inside the TEE and
/// keeps it only in process memory": a module in its own process, with empty working and temporary
/// directories, writes no file there, and neither its output nor its answers hold the private key.
#[tokio::test]
async fn the_private_tls_key_never_leaves_the_module_process() {
    use std::io::{BufRead, Read};
    const CHILD: &str = "TEE_DEPLOY_TEST_MODULE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let module = serve_module(Arc::new(FixtureAttestor::default())).await;
        println!("module at {}", module.address);
        let ended = tokio::task::spawn_blocking(|| std::io::stdin().read_to_end(&mut Vec::new()));
        ended.await.unwrap().unwrap();
        return;
    }
    let known = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let der = known.serialize_der();
    // PKCS#8 of a P-256 key: the private key stands behind the first 36 bytes.
    let key = &der[36..68];
    let pem = json!({ "key": known.serialize_pem() }).to_string();
    let encoded = base64::engine::general_purpose::STANDARD.encode(key);
    for form in [
        key,
        hex::encode(key).as_bytes(),
        encoded.as_bytes(),
        pem.as_bytes(),
    ] {
        assert!(holds_key(
            &[b"x ", form, b" x"].concat(),
            known.public_key_raw()
        ));
    }

    let directory = tempfile::tempdir().unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture"])
        .arg("tests::api::module_tls::the_private_tls_key_never_leaves_the_module_process")
        .env_clear()
        .env(CHILD, "1")
        .env("TMPDIR", directory.path())
        .current_dir(directory.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut seen = String::new();
    let address = loop {
        let start = seen.len();
        assert_ne!(stdout.read_line(&mut seen).unwrap(), 0, "{seen}");
        if let Some((_, address)) = seen[start..].trim_end().split_once("module at ") {
            break address.to_owned();
        }
    };
    let client = observing_client(reqwest::tls::Version::TLS_1_3);
    let mut seen = seen.into_bytes();
    let mut points = std::collections::BTreeSet::new();
    let attest = client.post(format!("https://{address}/v1/attest"));
    let attest = attest.json(&json!({ "nonce": "5c".repeat(32) }));
    for request in [attest, client.get(format!("https://{address}/v1/status"))] {
        let answer = request.send().await.unwrap();
        assert_eq!(answer.status(), 200);
        let info = answer.extensions().get::<reqwest::tls::TlsInfo>().unwrap();
        let leaf = info.peer_certificate().unwrap();
        let start = leaf.windows(4).position(|w| w == [3, 0x42, 0, 4]).unwrap() + 3;
        points.insert(leaf[start..start + 65].to_vec());
        seen.extend(answer.bytes().await.unwrap());
    }
    drop(child.stdin.take());
    stdout.read_to_end(&mut seen).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    seen.extend(output.stderr);
    assert_eq!(points.len(), 1);
    assert!(!holds_key(&seen, points.first().unwrap()));
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

/// T §22.1, `DeployCert v1`: "A target whose verified evidence is `nitro` has no hardware identity
/// and receives no DeployCert: the module answers as for invalid evidence." The same policy
/// certifies the target when it answers with SNP evidence.
#[tokio::test]
async fn a_target_with_verified_nitro_evidence_gets_no_deploy_cert() {
    let nitro = Arc::new(SyntheticNitro::new());
    let fixture = target_fixture();
    for is_nitro in [true, false] {
        let source = nitro.clone();
        let miner =
            Peer::https_with_config(fixture.server_config(), &fixture.root_der, move |request| {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                let nonce = decode(body["nonce"].as_str().unwrap());
                let snp = fixture.evidence(nonce, ManifestVersion::V2, ReportCase::Good);
                let evidence = if is_nitro {
                    source.evidence(nonce, snp.key_manifest)
                } else {
                    snp
                };
                Reply::json(200, serde_json::to_value(evidence).unwrap())
            })
            .await;
        let transport = Arc::new(HttpFixtureTransport {
            client: miner.client.clone(),
            endpoint: miner.https_url("/v1/attest"),
            seen: Mutex::new(vec![]),
        });
        let mut inputs = inputs();
        inputs.policy = nitro.policy();
        if is_nitro {
            let nitro = tee_miner_verifier::NitroCollateral {};
            let nitro = tee_miner_verifier::Collateral::Nitro(nitro);
            inputs.collateral.insert(0, nitro);
        }
        let mut module = Deployment::new_for_test(
            inputs,
            vec![Box::new(crate::tests::console::TestConsole)],
            Arc::new(FixtureAttestor::default()),
            transport,
            Origins::new,
            ready_options(reqwest::Client::new()),
        )
        .unwrap();
        // The release that the Nitro evidence proves is packaged, so only its platform refuses it.
        let release: [u8; 32] = Sha256::digest(SyntheticNitro::PCR0).into();
        let releases = &mut Arc::get_mut(&mut module).unwrap().releases;
        releases.insert(release, IMAGE.to_vec());
        let machine = Machine {
            machine_id: MACHINE_ID.into(),
            address: MACHINE_ADDRESS.into(),
            running: true,
            image_id: None,
            launch_sha256: None,
        };
        let session = crate::tests::support::unused_session();
        let result = module.certify("vpsbg", &session, machine, 8700, None).await;
        assert_eq!(miner.count(), 1);
        if is_nitro {
            let error = result.unwrap_err();
            assert_eq!((error.status.as_u16(), error.code), (502, "provider_error"));
        } else {
            assert!(result.ok().unwrap()["deploy_cert"].is_object());
        }
    }
}

/// T §22.1: only the module's own verification of the evidence certifies: over the real transport and
/// a trusted certificate, a claim of the miner beside its evidence, or its status in place of the
/// evidence, gives no DeployCert.
#[tokio::test]
async fn a_miners_own_claim_of_verification_never_certifies_it() {
    let fixture = target_fixture();
    let hash = json!(hex::encode(fixture.spki_hash));
    let status = json!({"key_manifest":{"v":2,"tls_spki_sha256":hash},"tls_spki_sha256":hash});
    for (case, claim, replaced, certified) in [
        (ReportCase::Good, None, None, true),
        (ReportCase::InvalidSignature, None, None, false),
        (
            ReportCase::InvalidSignature,
            Some(("verified", json!(true))),
            None,
            false,
        ),
        (
            ReportCase::InvalidSignature,
            Some(("tls_spki_sha256", hash.clone())),
            None,
            false,
        ),
        (
            ReportCase::Good,
            Some(("verified", json!(true))),
            None,
            false,
        ),
        (ReportCase::Good, None, Some(status), false),
    ] {
        let described = format!("{claim:?} {replaced:?}");
        let miner = crate::tests::tls::TlsPeer::start(fixture.server_config(), move |request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let nonce = decode(body["nonce"].as_str().unwrap());
            let evidence = fixture.evidence(nonce, ManifestVersion::V2, case);
            let mut reply = serde_json::to_value(evidence).unwrap();
            if let Some((name, value)) = &claim {
                reply[*name] = value.clone();
            }
            Reply::json(200, replaced.clone().unwrap_or(reply))
        })
        .await;
        let port = miner.address.port();
        let console = Peer::https(|_| Reply::json(500, json!({}))).await;
        let kds = KdsPeer::sink().await;
        let module = Deployment::new_for_test(
            inputs(),
            vec![Box::new(crate::tests::console::TestConsole)],
            Arc::new(FixtureAttestor::default()),
            Arc::new(crate::HttpsMinerTransport::new(None, None).unwrap()),
            Origins::new,
            ready_options(kds.client_for_console(&console)),
        )
        .unwrap();
        let machine = Machine {
            machine_id: MACHINE_ID.into(),
            address: "127.0.0.1".into(),
            running: true,
            image_id: None,
            launch_sha256: None,
        };
        let session = crate::tests::support::unused_session();
        let result = module.certify("vpsbg", &session, machine, port, None).await;
        assert_eq!(miner.requests.lock().unwrap().len(), 1, "{described}");
        match result {
            Ok(answer) => assert!(
                certified && answer["deploy_cert"].is_object(),
                "{described}"
            ),
            Err(error) => {
                assert!(!certified, "{described}");
                assert_eq!(error.code, "provider_error", "{described}");
            }
        }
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
    // The default client session store keeps the tickets for both connections.
    let config = crate::attested_tls::client_config(None).unwrap();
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

/// Accepts any server certificate; the test reads what the handshake presented.
#[derive(Debug)]
struct AnyCertificate(rustls::crypto::WebPkiSupportedAlgorithms);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, certificate, signature, &self.0)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// T §22.4: "The module presents a self-signed certificate for that key": one certificate, whose
/// issuer is its subject and whose signature its own key made.
#[tokio::test]
async fn the_module_presents_one_certificate_signed_by_its_own_key() {
    let module = serve_module(Arc::new(FixtureAttestor::default())).await;
    let algorithms = rustls::crypto::ring::default_provider().signature_verification_algorithms;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyCertificate(algorithms)))
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(module.address)
        .await
        .unwrap();
    let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect("127.0.0.1".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let presented = stream.get_ref().1.peer_certificates().unwrap();
    assert_eq!(presented.len(), 1);
    let (_, leaf) = x509_parser::parse_x509_certificate(&presented[0]).unwrap();
    assert_eq!(leaf.issuer().as_raw(), leaf.subject().as_raw());
    assert!(algorithms.all.iter().any(|algorithm| algorithm
        .verify_signature(
            &leaf.public_key().subject_public_key.data,
            leaf.tbs_certificate.as_ref(),
            &leaf.signature_value.data,
        )
        .is_ok()));
}
/// T §22: one changed byte of the manifest, and an answer that claims all but has no evidence.
#[tokio::test]
async fn operator_client_stops_at_a_changed_manifest_and_at_a_status_without_evidence() {
    let fixture = target_fixture();
    let nitro = SyntheticNitro::new();
    let nonce = [0x3c; 32];
    let good = nitro.evidence(
        nonce,
        fixture
            .evidence(nonce, ManifestVersion::V2, ReportCase::Good)
            .key_manifest,
    );
    let mut changed = good.clone();
    // One digit of `sign`, so that it is another valid key and the manifest stays well-formed.
    let manifest: Value = serde_json::from_slice(&good.key_manifest).unwrap();
    let sign = manifest["sign"].as_str().unwrap();
    let other = "0123456789abcdef"
        .chars()
        .map(|digit| format!("{digit}{}", &sign[1..]))
        .find(|key| {
            let bytes: [u8; 32] = hex::decode(key).unwrap().try_into().unwrap();
            key != sign && ed25519_dalek::VerifyingKey::from_bytes(&bytes).is_ok()
        })
        .unwrap();
    changed.key_manifest = String::from_utf8(good.key_manifest.clone())
        .unwrap()
        .replace(sign, &other)
        .into_bytes();
    for (answer, accepted) in [
        (serde_json::to_value(good).unwrap(), true),
        (serde_json::to_value(changed).unwrap(), false),
        (json!({"state":"ready","verified":true}), false),
    ] {
        let peer = Peer::https_with_config(
            fixture.server_config(),
            &fixture.root_der,
            attest_replies(answer),
        )
        .await;
        let result = client::connect(peer.address, &nitro.policy(), &context(nonce)).await;
        assert_eq!(result.is_ok(), accepted, "{:?}", result.err());
        assert_eq!(peer.count(), 1, "nothing follows the attestation");
    }
}
