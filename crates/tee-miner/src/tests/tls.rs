//! Local HTTPS and ACME acceptance. Test roots never confer hardware trust.

use super::*;
use crate::{acme, tls};
use der::{Decode, Encode};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use std::{net::IpAddr, sync::atomic::AtomicU64};
use tokio::sync::watch;
use x509_cert::request::CertReq;

const NOW: u64 = 1_800_000_000;
const LIFETIME: u64 = 160 * 60 * 60;

fn csr_ip(csr: &CertReq) -> IpAddr {
    let requests: Vec<_> = csr
        .info
        .attributes
        .iter()
        .filter(|attribute| attribute.oid.to_string() == "1.2.840.113549.1.9.14")
        .collect();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].values.len(), 1);
    let extensions = requests[0]
        .values
        .iter()
        .next()
        .unwrap()
        .decode_as::<x509_cert::request::ExtensionReq>()
        .unwrap();
    let sans: Vec<_> = extensions
        .0
        .iter()
        .filter(|extension| extension.extn_id.to_string() == "2.5.29.17")
        .collect();
    assert_eq!(sans.len(), 1);
    let names =
        x509_cert::ext::pkix::SubjectAltName::from_der(sans[0].extn_value.as_bytes()).unwrap();
    assert_eq!(names.0.len(), 1, "CSR must request exactly the ordered IP");
    let x509_cert::ext::pkix::name::GeneralName::IpAddress(bytes) = &names.0[0] else {
        panic!("CSR SAN must be an iPAddress");
    };
    match bytes.as_bytes().len() {
        4 => IpAddr::V4(std::net::Ipv4Addr::from(
            <[u8; 4]>::try_from(bytes.as_bytes()).unwrap(),
        )),
        16 => IpAddr::V6(std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(bytes.as_bytes()).unwrap(),
        )),
        _ => panic!("invalid IP SAN width"),
    }
}

struct PublicKey(Vec<u8>);

impl rcgen::RemoteKeyPair for PublicKey {
    fn public_key(&self) -> &[u8] {
        &self.0
    }
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        panic!("a certificate issuer must not request the subject private key")
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

pub(super) struct Ca {
    pub(super) certificate: rcgen::Certificate,
    key: KeyPair,
}

impl Ca {
    pub(super) fn new() -> Self {
        let mut parameters = CertificateParams::new(Vec::new()).unwrap();
        parameters.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        parameters.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate().unwrap();
        Self {
            certificate: parameters.self_signed(&key).unwrap(),
            key,
        }
    }

    pub(super) fn issue(
        &self,
        identity: &tls::TlsIdentity,
        names: Vec<String>,
        start: u64,
        end: u64,
        server_auth: bool,
    ) -> Vec<Vec<u8>> {
        self.issue_csr(
            &identity.csr_der("192.0.2.31".parse().unwrap()).unwrap(),
            names,
            start,
            end,
            server_auth,
        )
    }

    fn issue_csr(
        &self,
        csr: &[u8],
        names: Vec<String>,
        start: u64,
        end: u64,
        server_auth: bool,
    ) -> Vec<Vec<u8>> {
        let csr = CertReq::from_der(csr).unwrap();
        let subject = KeyPair::from_remote(Box::new(PublicKey(
            csr.info
                .public_key
                .subject_public_key
                .as_bytes()
                .unwrap()
                .to_vec(),
        )))
        .unwrap();
        let mut parameters = CertificateParams::new(names).unwrap();
        parameters.not_before =
            time::OffsetDateTime::from_unix_timestamp(start.try_into().unwrap()).unwrap();
        parameters.not_after =
            time::OffsetDateTime::from_unix_timestamp(end.try_into().unwrap()).unwrap();
        parameters.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        parameters.extended_key_usages = vec![if server_auth {
            rcgen::ExtendedKeyUsagePurpose::ServerAuth
        } else {
            rcgen::ExtendedKeyUsagePurpose::ClientAuth
        }];
        let certificate = parameters
            .signed_by(&subject, &self.certificate, &self.key)
            .unwrap();
        vec![certificate.der().to_vec(), self.certificate.der().to_vec()]
    }
}

fn certificate_state(
    identity: Arc<tls::TlsIdentity>,
    ca: &Ca,
    now: Arc<AtomicU64>,
) -> tls::CertificateState {
    tls::CertificateState::new_for_test(identity, vec![ca.certificate.der().to_vec()], now)
}

#[test]
fn generated_p256_tls_identity_is_distinct_and_its_csr_hashes_der_spki() {
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    let first = tls::TlsIdentity::new().unwrap();
    let second = tls::TlsIdentity::new().unwrap();
    assert_ne!(first.spki_sha256(), second.spki_sha256());
    for ip in ["192.0.2.31", "2001:db8::31"] {
        let raw = first.csr_der(ip.parse().unwrap()).unwrap();
        let csr = CertReq::from_der(&raw).unwrap();
        assert_eq!(csr.to_der().unwrap(), raw);
        let spki = &csr.info.public_key;
        assert_eq!(spki.algorithm.oid.to_string(), "1.2.840.10045.2.1");
        assert_eq!(
            spki.algorithm
                .parameters
                .as_ref()
                .unwrap()
                .decode_as::<der::asn1::ObjectIdentifier>()
                .unwrap()
                .to_string(),
            "1.2.840.10045.3.1.7"
        );
        assert_eq!(
            first.spki_sha256(),
            <[u8; 32]>::from(Sha256::digest(spki.to_der().unwrap()))
        );
        let public =
            VerifyingKey::from_sec1_bytes(spki.subject_public_key.as_bytes().unwrap()).unwrap();
        public
            .verify(
                &csr.info.to_der().unwrap(),
                &Signature::from_der(csr.signature.as_bytes().unwrap()).unwrap(),
            )
            .unwrap();
        assert_eq!(csr_ip(&csr), ip.parse::<IpAddr>().unwrap());
    }
}

#[tokio::test]
async fn miner_attests_its_own_tls_key_separately_from_seller_keys_and_restarts() {
    let harness = Harness::start().await;
    let status = harness.status().await;
    assert_eq!(status["key_manifest"]["v"], 2);
    let hash = harness.miner.tls_identity().spki_sha256();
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
async fn standalone_core_keeps_exact_v1_before_and_after_owner_binding() {
    let attestor = Arc::new(MockAttestor::default());
    let core = crate::core::Core::new(attestor.clone());
    let initial = core.identity_status();
    let exact = json!({"kem":initial["key_manifest"]["kem"],"operator":null,
        "sign":initial["key_manifest"]["sign"],"tools":{},"v":1});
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

#[test]
fn certificate_installation_checks_ip_chain_usage_interval_and_actual_key_atomically() {
    let ip: IpAddr = "192.0.2.31".parse().unwrap();
    let identity = tls::TlsIdentity::new().unwrap();
    let ca = Ca::new();
    let now = Arc::new(AtomicU64::new(NOW));
    let state = certificate_state(identity.clone(), &ca, now.clone());
    assert!(state.current().is_none());
    let first = ca.issue(
        &identity,
        vec![ip.to_string()],
        NOW - 10,
        NOW + LIFETIME,
        true,
    );
    let validity = state.install(first.clone(), ip).unwrap();
    assert_eq!(validity.not_before, NOW - 10);
    assert_eq!(validity.not_after, NOW + LIFETIME);
    assert_eq!(state.current().unwrap().cert[0].as_ref(), first[0]);
    let other = tls::TlsIdentity::new().unwrap();
    let other_ca = Ca::new();
    let mut malformed = first.clone();
    malformed[0].push(0);
    for chain in [
        ca.issue(
            &identity,
            vec!["192.0.2.32".to_owned()],
            NOW - 10,
            NOW + LIFETIME,
            true,
        ),
        ca.issue(
            &identity,
            vec!["miner.example".to_owned()],
            NOW - 10,
            NOW + LIFETIME,
            true,
        ),
        ca.issue(&other, vec![ip.to_string()], NOW - 10, NOW + LIFETIME, true),
        other_ca.issue(
            &identity,
            vec![ip.to_string()],
            NOW - 10,
            NOW + LIFETIME,
            true,
        ),
        ca.issue(
            &identity,
            vec![ip.to_string()],
            NOW - LIFETIME,
            NOW - 1,
            true,
        ),
        ca.issue(
            &identity,
            vec![ip.to_string()],
            NOW + 1,
            NOW + LIFETIME,
            true,
        ),
        ca.issue(
            &identity,
            vec![ip.to_string()],
            NOW - 10,
            NOW + LIFETIME,
            false,
        ),
        vec![ca.certificate.der().to_vec()],
        malformed,
        Vec::new(),
    ] {
        assert!(state.install(chain, ip).is_err());
        assert_eq!(
            state.current().unwrap().cert[0].as_ref(),
            first[0],
            "failed renewal must keep the current chain"
        );
    }
    let renewed = ca.issue(
        &identity,
        vec![ip.to_string()],
        NOW,
        NOW + LIFETIME + 100,
        true,
    );
    state.install(renewed.clone(), ip).unwrap();
    assert_eq!(state.current().unwrap().cert[0].as_ref(), renewed[0]);
    let stable_hash = identity.spki_sha256();
    now.store(NOW + LIFETIME + 101, Ordering::SeqCst);
    assert!(
        state.current().is_none(),
        "expired certificate must not start another TLS session"
    );
    assert_eq!(
        identity.spki_sha256(),
        stable_hash,
        "renewal must retain the process key"
    );
}

#[tokio::test]
async fn operator_server_requires_tls13_and_a_current_ca_signed_ip_certificate() {
    let ca = Ca::new();
    let identity = tls::TlsIdentity::new().unwrap();
    let current = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = Arc::new(AtomicU64::new(current));
    let state = Arc::new(certificate_state(identity.clone(), &ca, now.clone()));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, receiver) = watch::channel(false);
    let router = axum::Router::new().route("/v1/status", axum::routing::get(|| async { "ready" }));
    let serving = tokio::spawn(tls::serve(listener, router, state.clone(), receiver));
    let client = |version| {
        reqwest::Client::builder()
            .no_proxy()
            .https_only(true)
            .min_tls_version(version)
            .max_tls_version(version)
            .add_root_certificate(reqwest::Certificate::from_der(ca.certificate.der()).unwrap())
            .timeout(Duration::from_secs(1))
            .build()
            .unwrap()
    };
    let url = format!("https://{address}/v1/status");
    assert!(
        client(reqwest::tls::Version::TLS_1_3)
            .get(&url)
            .send()
            .await
            .is_err(),
        "issuance pending must not expose an operator API"
    );
    let chain = ca.issue(
        &identity,
        vec!["127.0.0.1".to_owned()],
        current - 10,
        current + LIFETIME,
        true,
    );
    state.install(chain, "127.0.0.1".parse().unwrap()).unwrap();
    let response = client(reqwest::tls::Version::TLS_1_3)
        .get(&url)
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "ready");
    assert!(client(reqwest::tls::Version::TLS_1_2)
        .get(&url)
        .send()
        .await
        .is_err());
    let mut plain = tokio::net::TcpStream::connect(address).await.unwrap();
    plain
        .write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut bytes = [0; 256];
    if let Ok(Ok(length)) =
        tokio::time::timeout(Duration::from_secs(1), plain.read(&mut bytes)).await
    {
        assert!(!bytes[..length].starts_with(b"HTTP/"));
        assert!(!bytes[..length].windows(5).any(|window| window == b"ready"));
    }
    now.store(current + LIFETIME + 1, Ordering::SeqCst);
    assert!(client(reqwest::tls::Version::TLS_1_3)
        .get(&url)
        .send()
        .await
        .is_err());
    stop.send(true).unwrap();
    serving.await.unwrap().unwrap();
}

#[test]
fn renewal_uses_half_actual_validity_and_retries_are_bounded_without_busy_loop() {
    for (start, end) in [(NOW, NOW + LIFETIME), (NOW + 1, NOW + 81)] {
        assert_eq!(
            acme::renewal_at(tls::CertificateValidity {
                not_before: start,
                not_after: end
            }),
            start + (end - start) / 2
        );
    }
    assert_eq!(acme::retry_delay(0, None), Duration::from_secs(1));
    assert_eq!(acme::retry_delay(1, None), Duration::from_secs(2));
    assert_eq!(acme::retry_delay(100, None), Duration::from_secs(3600));
    assert_eq!(
        acme::retry_delay(1, Some(Duration::from_secs(7200))),
        Duration::from_secs(7200)
    );
    assert_eq!(
        acme::retry_delay(10, Some(Duration::ZERO)),
        Duration::from_secs(1024)
    );
}

#[tokio::test]
async fn acme_polls_wait_by_the_backoff_of_their_growing_attempt() {
    // T §8.1: without Retry-After and without a fetch by the CA, each poll of
    // `issue()` waits by the bounded backoff of its attempt (awaiting the owner).
    let now = Arc::new(AtomicU64::new(NOW));
    let challenges = acme::ChallengeState::new();
    let peer = AcmePeer::start(now.clone(), challenges.clone()).await;
    peer.state.auth_pending.store(2, Ordering::SeqCst);
    peer.state.order_pending.store(2, Ordering::SeqCst);
    let identity = tls::TlsIdentity::new_for_test([0x26; 32]).unwrap();
    let mut client =
        acme::AcmeClient::new_for_test(&peer.state.origin, peer.client.clone(), [0x67; 32], now)
            .unwrap();
    let started = std::time::Instant::now();
    client
        .issue("192.0.2.31".parse().unwrap(), &identity, challenges)
        .await
        .expect("issuance after pending polls");
    // The authorization's first poll follows the CA's HTTP-01 fetch at once and
    // its second waits 2 s; the order's attempts 0 and 1 wait 1 s and 2 s: 5 s
    // in all, against 3 s if the attempt did not grow.
    assert!(
        started.elapsed() >= Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(peer.state.auth_pending.load(Ordering::SeqCst), 0);
    assert_eq!(peer.state.order_pending.load(Ordering::SeqCst), 0);
}

async fn issue_with(
    peer: &AcmePeer,
    now: Arc<AtomicU64>,
    challenges: Arc<acme::ChallengeState>,
    client: reqwest::Client,
) -> Result<Vec<Vec<u8>>, acme::AcmeError> {
    let identity = tls::TlsIdentity::new_for_test([0x27; 32]).unwrap();
    let mut client =
        acme::AcmeClient::new_for_test(&peer.state.origin, client, [0x68; 32], now).unwrap();
    client
        .issue("192.0.2.31".parse().unwrap(), &identity, challenges)
        .await
}

#[tokio::test]
async fn acme_polling_ends_at_the_expires_of_the_order() {
    // T §8.1: polling the order's pending authorization or the order ends at
    // the order's RFC 8555 `expires`, not after a count of polls of its own.
    for order in [false, true] {
        let now = Arc::new(AtomicU64::new(NOW));
        let challenges = acme::ChallengeState::new();
        let peer = AcmePeer::start(now.clone(), challenges.clone()).await;
        *peer.state.order_expires.lock().unwrap() = rfc3339(NOW);
        if order {
            peer.state.order_pending.store(usize::MAX, Ordering::SeqCst);
        } else {
            peer.state.auth_pending.store(usize::MAX, Ordering::SeqCst);
        }
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            issue_with(&peer, now, challenges, peer.client.clone()),
        )
        .await
        .expect("polling continued past the expiry");
        assert_eq!(result.unwrap_err().code, "ACME object expired");
    }
}

#[tokio::test]
async fn acme_authorization_polls_after_the_http01_fetch_despite_a_long_retry_after() {
    let now = Arc::new(AtomicU64::new(NOW));
    let challenges = acme::ChallengeState::new();
    let peer = AcmePeer::start(now.clone(), challenges.clone()).await;
    peer.state.auth_pending.store(1, Ordering::SeqCst);
    *peer.state.auth_retry_after.lock().unwrap() = Some("3600".to_owned());
    tokio::time::timeout(
        Duration::from_secs(10),
        issue_with(&peer, now, challenges, peer.client.clone()),
    )
    .await
    .expect("the poll waited for Retry-After instead of the CA's fetch")
    .expect("issuance");
    assert_eq!(peer.state.auth_pending.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn acme_order_polls_at_an_earlier_retry_after_than_the_backoff() {
    let now = Arc::new(AtomicU64::new(NOW));
    let challenges = acme::ChallengeState::new();
    let peer = AcmePeer::start(now.clone(), challenges.clone()).await;
    peer.state.order_pending.store(5, Ordering::SeqCst);
    *peer.state.order_retry_after.lock().unwrap() = Some("0".to_owned());
    let started = std::time::Instant::now();
    issue_with(&peer, now, challenges, peer.client.clone())
        .await
        .expect("issuance");
    // The backoff of five attempts would wait 31 s.
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(peer.state.order_pending.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn an_acme_request_has_no_time_of_its_own() {
    // T §8.1: a held CA response outlasting any former request bound still
    // completes the issuance.
    let now = Arc::new(AtomicU64::new(NOW));
    let challenges = acme::ChallengeState::new();
    let peer = AcmePeer::start(now.clone(), challenges.clone()).await;
    peer.state.hold_challenge.store(true, Ordering::SeqCst);
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .add_root_certificate(
            reqwest::Certificate::from_der(peer.state.ca.certificate.der()).unwrap(),
        )
        .build()
        .unwrap();
    let state = peer.state.clone();
    let task = tokio::spawn(async move {
        let result = issue_with(&peer, now, challenges, client).await;
        drop(peer);
        result
    });
    state.challenge_started.notified().await;
    tokio::time::advance(Duration::from_secs(3600)).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!task.is_finished(), "the held ACME request was given up");
    state.challenge_release.add_permits(1);
    task.await
        .unwrap()
        .expect("issuance after the held response");
}

#[test]
fn a_failed_renewal_retries_at_half_the_remaining_validity_unless_a_later_retry_after() {
    let now = Arc::new(AtomicU64::new(NOW));
    let ca = Ca::new();
    let identity = tls::TlsIdentity::new_for_test([0x28; 32]).unwrap();
    let ip: IpAddr = "192.0.2.31".parse().unwrap();
    let certificates = certificate_state(identity.clone(), &ca, now.clone());
    let failed = || Err(acme::AcmeError::for_test(None));
    // First issuance keeps the bounded backoff.
    let mut attempt = 0;
    assert_eq!(
        acme::lifecycle_delay(failed(), &certificates, ip, &mut attempt),
        Duration::from_secs(1)
    );
    let chain = ca.issue_csr(
        &identity.csr_der(ip).unwrap(),
        vec![ip.to_string()],
        NOW,
        NOW + LIFETIME,
        true,
    );
    certificates.install(chain, ip).unwrap();
    now.store(NOW + LIFETIME / 2, Ordering::SeqCst);
    let mut attempt = 5;
    assert_eq!(
        acme::lifecycle_delay(failed(), &certificates, ip, &mut attempt),
        Duration::from_secs(LIFETIME / 4)
    );
    now.store(NOW + LIFETIME / 2 + LIFETIME / 4, Ordering::SeqCst);
    assert_eq!(
        acme::lifecycle_delay(failed(), &certificates, ip, &mut attempt),
        Duration::from_secs(LIFETIME / 8)
    );
    let later = Duration::from_secs(LIFETIME);
    assert_eq!(
        acme::lifecycle_delay(
            Err(acme::AcmeError::for_test(Some(later))),
            &certificates,
            ip,
            &mut attempt
        ),
        later
    );
    // Once no installed certificate is valid, a failed attempt retries as a
    // failed first issuance.
    now.store(NOW + LIFETIME, Ordering::SeqCst);
    let mut attempt = 0;
    assert_eq!(
        acme::lifecycle_delay(failed(), &certificates, ip, &mut attempt),
        acme::retry_delay(0, None)
    );
}

#[tokio::test]
async fn an_acme_poll_wait_is_cut_at_the_orders_expires() {
    // T §8.1: a Retry-After beyond the order's `expires` waits only until it.
    let now = Arc::new(AtomicU64::new(NOW));
    let challenges = acme::ChallengeState::new();
    let peer = AcmePeer::start(now.clone(), challenges.clone()).await;
    *peer.state.order_expires.lock().unwrap() = rfc3339(NOW + 1);
    peer.state.order_pending.store(usize::MAX, Ordering::SeqCst);
    *peer.state.order_retry_after.lock().unwrap() = Some("3600".to_owned());
    // The clock reaches the order's `expires` only when the order poll after
    // the first wait arrives, so that wait starts with one second left.
    *peer.state.order_poll_now.lock().unwrap() = Some(NOW + 1);
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        issue_with(&peer, now, challenges, peer.client.clone()),
    )
    .await
    .expect("the wait was not cut at the order's expires");
    assert_eq!(result.unwrap_err().code, "ACME object expired");
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn an_unanswered_acme_poll_ends_at_the_orders_expires() {
    // T §8.1: a poll of the pending authorization or of the order ends at the
    // order's `expires` also while the CA holds its answer; the first issuance
    // then withdraws its HTTP-01 token and retries with the bounded backoff.
    for order in [false, true] {
        let now = Arc::new(AtomicU64::new(NOW));
        let challenges = acme::ChallengeState::new();
        let peer = AcmePeer::start(now.clone(), challenges.clone()).await;
        *peer.state.order_expires.lock().unwrap() = rfc3339(NOW + 2);
        let polled = if order { "/order/1" } else { "/auth/1" };
        *peer.state.hold_poll.lock().unwrap() = Some(polled);
        if order {
            peer.state.order_pending.store(1, Ordering::SeqCst);
        }
        // The production client configuration: no time of its own, trusting
        // the local CA.
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .tcp_keepalive(None)
            .tcp_keepalive_interval(None)
            .tcp_keepalive_retries(None)
            .add_root_certificate(
                reqwest::Certificate::from_der(peer.state.ca.certificate.der()).unwrap(),
            )
            .build()
            .unwrap();
        let client =
            acme::AcmeClient::new_for_test(&peer.state.origin, client, [0x6a; 32], now.clone())
                .unwrap();
        let identity = tls::TlsIdentity::new_for_test([0x2a; 32]).unwrap();
        let certificates = Arc::new(certificate_state(
            identity.clone(),
            &peer.state.ca,
            now.clone(),
        ));
        let (stop, receiver) = watch::channel(false);
        let delays = Arc::new(Mutex::new(Vec::new()));
        let sleep: acme::TestSleep = {
            let delays = delays.clone();
            Arc::new(move |delay| {
                delays.lock().unwrap().push(delay);
                stop.send(true).unwrap();
                Box::pin(async {})
            })
        };
        let started = std::time::Instant::now();
        tokio::time::timeout(
            Duration::from_secs(10),
            acme::maintain_for_test(
                client,
                "192.0.2.31".parse().unwrap(),
                identity,
                certificates.clone(),
                challenges,
                receiver,
                sleep,
            ),
        )
        .await
        .expect("the unanswered poll outlived the order's expires")
        .unwrap();
        assert!(
            started.elapsed() >= Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(
            peer.state.requests.lock().unwrap().last().unwrap(),
            &format!("POST {polled}")
        );
        assert_eq!(*delays.lock().unwrap(), vec![acme::retry_delay(0, None)]);
        assert!(certificates.current().is_none());
        let challenge = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(&peer.state.challenge_url)
            .send()
            .await
            .unwrap();
        assert_eq!(
            challenge.status(),
            404,
            "the expired poll leaked its challenge"
        );
    }
}

#[tokio::test]
async fn a_hung_renewal_attempt_ends_at_half_the_remaining_validity() {
    // T §8.1: with a held CA answer the renewal attempt ends at the time of its
    // next retry, half of the installed certificate's remaining validity.
    let now = Arc::new(AtomicU64::new(NOW));
    let challenges = acme::ChallengeState::new();
    let peer = AcmePeer::start(now.clone(), challenges.clone()).await;
    peer.state.hold_challenge.store(true, Ordering::SeqCst);
    let identity = tls::TlsIdentity::new_for_test([0x29; 32]).unwrap();
    let ip: IpAddr = "192.0.2.31".parse().unwrap();
    let certificates = Arc::new(certificate_state(
        identity.clone(),
        &peer.state.ca,
        now.clone(),
    ));
    let chain = peer.state.ca.issue_csr(
        &identity.csr_der(ip).unwrap(),
        vec![ip.to_string()],
        NOW - LIFETIME,
        NOW + 2,
        true,
    );
    certificates.install(chain, ip).unwrap();
    // A CA client without a time of its own, as the production client.
    let http = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .add_root_certificate(
            reqwest::Certificate::from_der(peer.state.ca.certificate.der()).unwrap(),
        )
        .build()
        .unwrap();
    let client =
        acme::AcmeClient::new_for_test(&peer.state.origin, http, [0x69; 32], now.clone()).unwrap();
    let (stop, receiver) = watch::channel(false);
    let delays = Arc::new(Mutex::new(Vec::new()));
    let sleep: acme::TestSleep = {
        let delays = delays.clone();
        Arc::new(move |delay| {
            delays.lock().unwrap().push(delay);
            Box::pin(async {})
        })
    };
    let started = std::time::Instant::now();
    let task = tokio::spawn(acme::maintain_for_test(
        client,
        ip,
        identity,
        certificates,
        challenges,
        receiver,
        sleep,
    ));
    tokio::time::timeout(Duration::from_secs(10), async {
        while peer.state.orders.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the held renewal attempt did not end");
    // The cut attempt ended at the time of its next retry: the next attempt
    // starts at once, with no retry wait of its own.
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    // Half of the 2 s left, not the whole remainder.
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert!(
        delays.lock().unwrap().is_empty(),
        "{:?}",
        delays.lock().unwrap()
    );
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    peer.state.challenge_release.add_permits(2);
}

#[tokio::test]
async fn http01_exposes_only_the_active_bounded_get_challenge() {
    let challenges = acme::ChallengeState::new();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = challenges.clone().router();
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let path =
        format!("http://{address}/.well-known/acme-challenge/synthetic-token_01_abcdefghijklmno");
    assert_eq!(client.get(&path).send().await.unwrap().status(), 404);
    let guard = challenges
        .activate("synthetic-token_01_abcdefghijklmno", &"A".repeat(43))
        .unwrap();
    assert_eq!(
        client
            .get(&path)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        format!("synthetic-token_01_abcdefghijklmno.{}", "A".repeat(43))
    );
    for method in [
        reqwest::Method::POST,
        reqwest::Method::HEAD,
        reqwest::Method::PUT,
        reqwest::Method::DELETE,
    ] {
        assert_eq!(
            client.request(method, &path).send().await.unwrap().status(),
            404
        );
    }
    for path in [
        "/v1/status",
        "/v1/secrets",
        "/",
        "/.well-known/acme-challenge/other",
        "/.well-known/acme-challenge/a%2fb",
    ] {
        assert_eq!(
            client
                .get(format!("http://{address}{path}"))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
    }
    drop(guard);
    assert_eq!(client.get(&path).send().await.unwrap().status(), 404);
    for token in [
        "",
        "..",
        "a/b",
        "a%2fb",
        "a?x",
        "a\r\nheader",
        &"a".repeat(257),
    ] {
        assert!(challenges.activate(token, &"A".repeat(43)).is_err());
    }
    task.abort();
}

#[tokio::test]
async fn http01_answers_an_unknown_token_with_the_uniform_not_found_error() {
    let challenges = acme::ChallengeState::new();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = challenges.clone().router();
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let _guard = challenges
        .activate("synthetic-token_01_abcdefghijklmno", &"A".repeat(43))
        .unwrap();
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!(
            "http://{address}/.well-known/acme-challenge/synthetic-unknown-token"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        json!({"error":{"code":"not_found",
            "message":"no such method, profile, receipt, data, tool state, provider or release"}})
    );
    task.abort();
}

struct AcmeRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

struct AcmePeerState {
    origin: String,
    ca: Ca,
    now: Arc<AtomicU64>,
    challenge_url: String,
    account: Mutex<Option<Value>>,
    nonces: Mutex<std::collections::BTreeSet<String>>,
    nonce_sequence: AtomicUsize,
    orders: AtomicUsize,
    completed: AtomicUsize,
    authorized: AtomicBool,
    fail_order: AtomicUsize,
    forbidden_resource: Mutex<Option<String>>,
    expected_ip: Mutex<String>,
    csr: Mutex<Option<Vec<u8>>>,
    requests: Mutex<Vec<String>>,
    accepted: AtomicUsize,
    fail_challenge: AtomicBool,
    hold_challenge: AtomicBool,
    challenge_started: Notify,
    challenge_release: Semaphore,
    /// Further `pending` answers of the authorization and `processing`
    /// answers of the order, to exercise the poll backoff (T §8.1).
    auth_pending: AtomicUsize,
    order_pending: AtomicUsize,
    /// The RFC 8555 `expires` of the order, and the Retry-After header of the
    /// polls of the authorization and of the order (T §8.1). A pending
    /// authorization carries no `expires` (RFC 8555 §7.1.4).
    order_expires: Mutex<String>,
    auth_retry_after: Mutex<Option<String>>,
    order_retry_after: Mutex<Option<String>>,
    /// The test clock time that a poll of the order sets before its answer.
    order_poll_now: Mutex<Option<u64>>,
    /// The path whose poll, of the authorization after the HTTP-01 answer or
    /// of the order, is accepted and never answered (T §8.1).
    hold_poll: Mutex<Option<&'static str>>,
}

/// An RFC 3339 UTC time of `seconds` since the Unix epoch.
fn rfc3339(seconds: u64) -> String {
    let time = time::OffsetDateTime::from_unix_timestamp(seconds as i64).unwrap();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        time.year(),
        u8::from(time.month()),
        time.day(),
        time.hour(),
        time.minute(),
        time.second()
    )
}

impl AcmePeerState {
    fn order_reply(&self) -> (u16, Value) {
        if self
            .order_pending
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return (
                200,
                json!({"status":"processing","expires":self.order_expires.lock().unwrap().clone()}),
            );
        }
        (
            200,
            json!({"status":"valid","certificate":format!("{}/certificate/1", self.origin),
                "expires":self.order_expires.lock().unwrap().clone()}),
        )
    }

    fn nonce(&self) -> String {
        let nonce = format!(
            "synthetic-nonce-{}",
            self.nonce_sequence.fetch_add(1, Ordering::SeqCst)
        );
        self.nonces.lock().unwrap().insert(nonce.clone());
        nonce
    }

    fn jws(&self, body: &[u8]) -> Value {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
        let body: Value = serde_json::from_slice(body).unwrap();
        let protected = body["protected"].as_str().unwrap();
        let payload = body["payload"].as_str().unwrap();
        let header: Value = serde_json::from_slice(&B64.decode(protected).unwrap()).unwrap();
        assert_eq!(header["alg"], "ES256");
        let nonce = header["nonce"].as_str().unwrap();
        assert!(
            self.nonces.lock().unwrap().remove(nonce),
            "each JWS must use an issued unused nonce"
        );
        let jwk = if let Some(jwk) = header.get("jwk") {
            assert_eq!(jwk["crv"], "P-256");
            assert_eq!(jwk["kty"], "EC");
            assert!(header.get("kid").is_none());
            *self.account.lock().unwrap() = Some(jwk.clone());
            jwk.clone()
        } else {
            assert_eq!(header["kid"], format!("{}/account/1", self.origin));
            self.account.lock().unwrap().clone().unwrap()
        };
        let mut point = vec![4];
        point.extend_from_slice(&B64.decode(jwk["x"].as_str().unwrap()).unwrap());
        point.extend_from_slice(&B64.decode(jwk["y"].as_str().unwrap()).unwrap());
        VerifyingKey::from_sec1_bytes(&point)
            .unwrap()
            .verify(
                format!("{protected}.{payload}").as_bytes(),
                &Signature::from_slice(&B64.decode(body["signature"].as_str().unwrap()).unwrap())
                    .unwrap(),
            )
            .unwrap();
        if payload.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&B64.decode(payload).unwrap()).unwrap()
        }
    }

    async fn reply(&self, request: AcmeRequest) -> (u16, Vec<(String, String)>, Vec<u8>) {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        self.requests
            .lock()
            .unwrap()
            .push(format!("{} {}", request.method, request.path));
        let mut headers = vec![
            ("replay-nonce".to_owned(), self.nonce()),
            ("content-type".to_owned(), "application/json".to_owned()),
        ];
        if request.method == "GET" && request.path == "/directory" {
            let new_order = self
                .forbidden_resource
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| format!("{}/new-order", self.origin));
            return (
                200,
                headers,
                serde_json::to_vec(&json!({
                    "newNonce":format!("{}/new-nonce", self.origin),
                    "newAccount":format!("{}/new-account", self.origin), "newOrder":new_order,
                    "meta":{"profiles":{"shortlived":"Synthetic short lived IP profile"}}
                }))
                .unwrap(),
            );
        }
        if request.method == "HEAD" && request.path == "/new-nonce" {
            return (200, headers, Vec::new());
        }
        assert_eq!(request.method, "POST", "ACME resources use JWS POSTs");
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let protected: Value =
            serde_json::from_slice(&B64.decode(body["protected"].as_str().unwrap()).unwrap())
                .unwrap();
        assert_eq!(protected["url"], format!("{}{}", self.origin, request.path));
        let payload = self.jws(&request.body);
        if *self.hold_poll.lock().unwrap() == Some(request.path.as_str())
            && (request.path == "/order/1" || self.authorized.load(Ordering::SeqCst))
        {
            return std::future::pending().await;
        }
        let retry_after = match request.path.as_str() {
            "/auth/1" => self.auth_retry_after.lock().unwrap().clone(),
            "/finalize/1" | "/order/1" => self.order_retry_after.lock().unwrap().clone(),
            _ => None,
        };
        if let Some(value) = retry_after {
            headers.push(("retry-after".to_owned(), value));
        }
        let reply = match request.path.as_str() {
            "/new-account" => {
                assert_eq!(payload["termsOfServiceAgreed"], true);
                headers.push(("location".to_owned(), format!("{}/account/1", self.origin)));
                (201, json!({"status":"valid"}))
            }
            "/new-order" => {
                let order = self.orders.fetch_add(1, Ordering::SeqCst) + 1;
                if order == self.fail_order.load(Ordering::SeqCst) {
                    headers.push(("retry-after".to_owned(), "7200".to_owned()));
                    return (
                        429,
                        headers,
                        serde_json::to_vec(
                            &json!({"type":"urn:ietf:params:acme:error:rateLimited"}),
                        )
                        .unwrap(),
                    );
                }
                assert_eq!(payload["profile"], "shortlived");
                assert_eq!(payload["identifiers"].as_array().unwrap().len(), 1);
                assert_eq!(payload["identifiers"][0]["type"], "ip");
                *self.expected_ip.lock().unwrap() = payload["identifiers"][0]["value"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                headers.push(("location".to_owned(), format!("{}/order/1", self.origin)));
                (
                    201,
                    json!({"status":"pending","authorizations":[format!("{}/auth/1", self.origin)],
                    "finalize":format!("{}/finalize/1", self.origin),
                    "expires":self.order_expires.lock().unwrap().clone()}),
                )
            }
            "/auth/1" => (
                200,
                json!({"status":if self.authorized.load(Ordering::SeqCst)
                    && self.auth_pending.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_err()
                    { "valid" } else { "pending" }, "identifier":{"type":"ip","value":self.expected_ip.lock().unwrap().clone()},
                "challenges":[{"type":"http-01","status":"pending","token":"synthetic-token_01_abcdefghijklmno",
                    "url":format!("{}/challenge/1", self.origin)}]}),
            ),
            "/challenge/1" => {
                assert!(payload.as_object().unwrap().is_empty());
                let jwk = self.account.lock().unwrap().clone().unwrap();
                let thumbprint = B64.encode(Sha256::digest(
                    serde_json::to_vec(&json!({
                        "crv":jwk["crv"],"kty":jwk["kty"],"x":jwk["x"],"y":jwk["y"]
                    }))
                    .unwrap(),
                ));
                let challenge = reqwest::Client::builder()
                    .no_proxy()
                    .build()
                    .unwrap()
                    .get(&self.challenge_url)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(challenge.status(), 200);
                assert_eq!(
                    challenge.text().await.unwrap(),
                    format!("synthetic-token_01_abcdefghijklmno.{thumbprint}")
                );
                self.challenge_started.notify_one();
                if self.hold_challenge.load(Ordering::SeqCst) {
                    self.challenge_release.acquire().await.unwrap().forget();
                }
                if self.fail_challenge.load(Ordering::SeqCst) {
                    return (
                        400,
                        headers,
                        serde_json::to_vec(
                            &json!({"type":"urn:ietf:params:acme:error:unauthorized"}),
                        )
                        .unwrap(),
                    );
                }
                self.authorized.store(true, Ordering::SeqCst);
                (200, json!({"status":"valid"}))
            }
            "/finalize/1" => {
                let challenge = reqwest::Client::builder()
                    .no_proxy()
                    .build()
                    .unwrap()
                    .get(&self.challenge_url)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(challenge.status(),404,"authorization is complete before finalization; its challenge must already be removed");
                let csr = B64.decode(payload["csr"].as_str().unwrap()).unwrap();
                let parsed = CertReq::from_der(&csr).unwrap();
                assert_eq!(
                    csr_ip(&parsed),
                    self.expected_ip.lock().unwrap().parse::<IpAddr>().unwrap()
                );
                use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
                VerifyingKey::from_sec1_bytes(
                    parsed
                        .info
                        .public_key
                        .subject_public_key
                        .as_bytes()
                        .unwrap(),
                )
                .unwrap()
                .verify(
                    &parsed.info.to_der().unwrap(),
                    &Signature::from_der(parsed.signature.as_bytes().unwrap()).unwrap(),
                )
                .unwrap();
                let account = self.account.lock().unwrap().clone().unwrap();
                let mut account_point = vec![4];
                account_point.extend(B64.decode(account["x"].as_str().unwrap()).unwrap());
                account_point.extend(B64.decode(account["y"].as_str().unwrap()).unwrap());
                assert_ne!(
                    parsed
                        .info
                        .public_key
                        .subject_public_key
                        .as_bytes()
                        .unwrap(),
                    account_point,
                    "ACME account and TLS private keys must be distinct"
                );
                *self.csr.lock().unwrap() = Some(csr);
                self.completed.fetch_add(1, Ordering::SeqCst);
                self.order_reply()
            }
            "/order/1" => {
                if let Some(time) = *self.order_poll_now.lock().unwrap() {
                    self.now.store(time, Ordering::SeqCst);
                }
                self.order_reply()
            }
            "/certificate/1" => {
                assert!(payload.is_null(), "certificate download uses POST-as-GET");
                let now = self.now.load(Ordering::SeqCst);
                let chain = self.ca.issue_csr(
                    self.csr.lock().unwrap().as_ref().unwrap(),
                    vec![self.expected_ip.lock().unwrap().clone()],
                    now,
                    now + LIFETIME,
                    true,
                );
                let mut pem = String::new();
                for der in chain {
                    let base64 = BASE64.encode(der);
                    pem.push_str("-----BEGIN CERTIFICATE-----\n");
                    for chunk in base64.as_bytes().chunks(64) {
                        pem.push_str(std::str::from_utf8(chunk).unwrap());
                        pem.push('\n');
                    }
                    pem.push_str("-----END CERTIFICATE-----\n");
                }
                return (200, headers, pem.into_bytes());
            }
            _ => panic!("unexpected local ACME request {}", request.path),
        };
        (reply.0, headers, serde_json::to_vec(&reply.1).unwrap())
    }
}

struct AcmePeer {
    state: Arc<AcmePeerState>,
    client: reqwest::Client,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for AcmePeer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl AcmePeer {
    async fn start(now: Arc<AtomicU64>, challenges: Arc<acme::ChallengeState>) -> Self {
        let challenge = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let challenge_url = format!(
            "http://{}/.well-known/acme-challenge/synthetic-token_01_abcdefghijklmno",
            challenge.local_addr().unwrap()
        );
        let router = challenges.router();
        let challenge_task = tokio::spawn(async move {
            axum::serve(challenge, router).await.unwrap();
        });
        let ca = Ca::new();
        let server_key = KeyPair::generate().unwrap();
        let server = CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .unwrap()
            .signed_by(&server_key, &ca.certificate, &ca.key)
            .unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![server.der().clone()],
            PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
        )
        .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .add_root_certificate(reqwest::Certificate::from_der(ca.certificate.der()).unwrap())
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let state = Arc::new(AcmePeerState {
            origin,
            ca,
            now,
            challenge_url,
            account: Mutex::new(None),
            nonces: Mutex::new(Default::default()),
            nonce_sequence: AtomicUsize::new(1),
            orders: AtomicUsize::new(0),
            completed: AtomicUsize::new(0),
            authorized: AtomicBool::new(false),
            fail_order: AtomicUsize::new(0),
            forbidden_resource: Mutex::new(None),
            expected_ip: Mutex::new(String::new()),
            csr: Mutex::new(None),
            requests: Mutex::new(Vec::new()),
            accepted: AtomicUsize::new(0),
            fail_challenge: AtomicBool::new(false),
            hold_challenge: AtomicBool::new(false),
            auth_pending: AtomicUsize::new(0),
            order_pending: AtomicUsize::new(0),
            order_expires: Mutex::new(rfc3339(NOW + LIFETIME)),
            auth_retry_after: Mutex::new(None),
            order_retry_after: Mutex::new(None),
            order_poll_now: Mutex::new(None),
            hold_poll: Mutex::new(None),
            challenge_started: Notify::new(),
            challenge_release: Semaphore::new(0),
        });
        let peer = state.clone();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let task = tokio::spawn(async move {
            loop {
                // A transient accept error such as EMFILE waits and retries, as the
                // production listeners do, instead of ending the stand.
                let (stream, _) = axum::serve::Listener::accept(&mut listener).await;
                peer.accepted.fetch_add(1, Ordering::SeqCst);
                let peer = peer.clone();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut raw = Vec::new();
                    let mut chunk = [0; 8192];
                    let end = loop {
                        if let Some(end) = raw.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                            break end + 4;
                        }
                        let Ok(length) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if length == 0 {
                            return;
                        }
                        raw.extend_from_slice(&chunk[..length]);
                    };
                    let head = String::from_utf8(raw[..end].to_vec()).unwrap();
                    let mut lines = head.lines();
                    let first: Vec<_> = lines.next().unwrap().split_whitespace().collect();
                    let length = lines
                        .filter_map(|line| line.split_once(':'))
                        .find_map(|(key, value)| {
                            key.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    while raw.len() < end + length {
                        let Ok(length) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if length == 0 {
                            return;
                        }
                        raw.extend_from_slice(&chunk[..length]);
                    }
                    let (status, headers, body) = peer
                        .reply(AcmeRequest {
                            method: first[0].to_owned(),
                            path: first[1].to_owned(),
                            body: raw[end..end + length].to_vec(),
                        })
                        .await;
                    let mut head = format!("HTTP/1.1 {status} Synthetic\r\nconnection: close\r\ncontent-length: {}\r\n", body.len());
                    for (key, value) in headers {
                        head.push_str(&format!("{key}: {value}\r\n"));
                    }
                    head.push_str("\r\n");
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            state,
            client,
            tasks: vec![task, challenge_task],
        }
    }
}

#[tokio::test]
async fn acme_ip_issuance_authenticates_account_csr_and_active_http01() {
    let now = Arc::new(AtomicU64::new(NOW));
    let challenges = acme::ChallengeState::new();
    let peer = AcmePeer::start(now.clone(), challenges.clone()).await;
    let identity = tls::TlsIdentity::new_for_test([0x25; 32]).unwrap();
    let mut client = acme::AcmeClient::new_for_test(
        &peer.state.origin,
        peer.client.clone(),
        [0x66; 32],
        now.clone(),
    )
    .unwrap();
    let ip: IpAddr = "192.0.2.31".parse().unwrap();
    let chain = client
        .issue(ip, &identity, challenges)
        .await
        .expect("controlled IP issuance");
    let state = certificate_state(identity.clone(), &peer.state.ca, now);
    let validity = state.install(chain, ip).unwrap();
    assert_eq!(validity.not_after - validity.not_before, LIFETIME);
    assert_eq!(acme::renewal_at(validity), NOW + 80 * 60 * 60);
    assert_eq!(peer.state.completed.load(Ordering::SeqCst), 1);
    assert_eq!(
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(&peer.state.challenge_url)
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let csr = peer.state.csr.lock().unwrap().clone().unwrap();
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(
            CertReq::from_der(&csr)
                .unwrap()
                .info
                .public_key
                .to_der()
                .unwrap()
        )),
        identity.spki_sha256()
    );
}

#[tokio::test]
async fn failed_or_cancelled_issuance_removes_the_pending_http01_challenge() {
    for cancel in [false, true] {
        let now = Arc::new(AtomicU64::new(NOW));
        let challenges = acme::ChallengeState::new();
        let peer = AcmePeer::start(now.clone(), challenges.clone()).await;
        peer.state.fail_challenge.store(!cancel, Ordering::SeqCst);
        peer.state.hold_challenge.store(cancel, Ordering::SeqCst);
        let mut client = acme::AcmeClient::new_for_test(
            &peer.state.origin,
            peer.client.clone(),
            [0x66; 32],
            now,
        )
        .unwrap();
        let identity = tls::TlsIdentity::new().unwrap();
        if cancel {
            let task = tokio::spawn(async move {
                client
                    .issue("192.0.2.31".parse().unwrap(), &identity, challenges)
                    .await
            });
            tokio::time::timeout(
                Duration::from_secs(2),
                peer.state.challenge_started.notified(),
            )
            .await
            .unwrap();
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            peer.state.challenge_release.add_permits(1);
        } else {
            assert!(client
                .issue("192.0.2.31".parse().unwrap(), &identity, challenges)
                .await
                .is_err());
        }
        let challenge = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(&peer.state.challenge_url)
            .send()
            .await
            .unwrap();
        assert_eq!(
            challenge.status(),
            404,
            "terminal failure or cancellation must not leak a challenge"
        );
        assert_eq!(peer.state.completed.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn acme_resource_urls_cannot_escape_the_fixed_https_origin() {
    for case in 0..4 {
        let now = Arc::new(AtomicU64::new(NOW));
        let challenges = acme::ChallengeState::new();
        let peer = AcmePeer::start(now.clone(), challenges.clone()).await;
        let foreign = AcmePeer::start(now.clone(), acme::ChallengeState::new()).await;
        let authority = peer.state.origin.strip_prefix("https://").unwrap();
        let bad = match case {
            0 => format!("http://{authority}/new-order"),
            1 => format!("{}/new-order", foreign.state.origin),
            2 => format!("https://user:synthetic-secret@{authority}/new-order"),
            3 => format!("{}/new-order#fragment", peer.state.origin),
            _ => unreachable!(),
        };
        *peer.state.forbidden_resource.lock().unwrap() = Some(bad);
        let mut client = acme::AcmeClient::new_for_test(
            &peer.state.origin,
            peer.client.clone(),
            [0x66; 32],
            now,
        )
        .unwrap();
        assert!(client
            .issue(
                "192.0.2.31".parse().unwrap(),
                &tls::TlsIdentity::new().unwrap(),
                challenges
            )
            .await
            .is_err());
        assert_eq!(peer.state.orders.load(Ordering::SeqCst), 0);
        assert_eq!(
            foreign.state.accepted.load(Ordering::SeqCst),
            0,
            "foreign ACME origin must not be contacted"
        );
        let requests = peer.state.requests.lock().unwrap();
        assert!(!requests.iter().any(|request| request == "POST /new-order"));
        assert_eq!(
            peer.state.accepted.load(Ordering::SeqCst),
            requests.len(),
            "HTTP/userinfo/fragment override must be rejected before opening its connection"
        );
    }
}

#[tokio::test]
async fn automatic_renewal_retains_key_keeps_valid_chain_and_honors_retry_after() {
    let now = Arc::new(AtomicU64::new(NOW));
    let challenges = acme::ChallengeState::new();
    let peer = AcmePeer::start(now.clone(), challenges.clone()).await;
    peer.state.fail_order.store(2, Ordering::SeqCst);
    let identity = tls::TlsIdentity::new_for_test([0x25; 32]).unwrap();
    let hash = identity.spki_sha256();
    let certificates = Arc::new(certificate_state(
        identity.clone(),
        &peer.state.ca,
        now.clone(),
    ));
    let client = acme::AcmeClient::new_for_test(
        &peer.state.origin,
        peer.client.clone(),
        [0x66; 32],
        now.clone(),
    )
    .unwrap();
    let (stop, receiver) = watch::channel(false);
    let delays = Arc::new(Mutex::new(Vec::new()));
    let original = Arc::new(Mutex::new(None::<Vec<u8>>));
    let sleep: acme::TestSleep = {
        let state = peer.state.clone();
        let certificates = certificates.clone();
        let delays = delays.clone();
        let original = original.clone();
        Arc::new(move |delay| {
            assert!(!delay.is_zero());
            delays.lock().unwrap().push(delay);
            let current = certificates
                .current()
                .expect("previous valid certificate remains available");
            let mut first = original.lock().unwrap();
            if let Some(first) = first.as_ref() {
                if state.completed.load(Ordering::SeqCst) == 1 {
                    assert_eq!(current.cert[0].as_ref(), first);
                } else {
                    assert_ne!(current.cert[0].as_ref(), first);
                    stop.send(true).unwrap();
                }
            } else {
                *first = Some(current.cert[0].to_vec());
            }
            now.fetch_add(delay.as_secs(), Ordering::SeqCst);
            Box::pin(async {})
        })
    };
    tokio::time::timeout(
        Duration::from_secs(5),
        acme::maintain_for_test(
            client,
            "192.0.2.31".parse().unwrap(),
            identity.clone(),
            certificates,
            challenges,
            receiver,
            sleep,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let delays = delays.lock().unwrap();
    assert_eq!(delays[0], Duration::from_secs(80 * 60 * 60));
    // T §8.1: the failed renewal (Retry-After 7200 s, earlier) retries at half
    // of the 80 hours left of the installed certificate.
    assert_eq!(delays[1], Duration::from_secs(40 * 60 * 60));
    assert_eq!(peer.state.completed.load(Ordering::SeqCst), 2);
    assert_eq!(identity.spki_sha256(), hash);
}

/// The maintenance of one generation's certificate at `peer`, until it ends or
/// waits for the second time, or for the first without `renew`. It observes no
/// stop, as when its select polls the issuance first after the retirement.
async fn maintained(
    peer: &AcmePeer,
    identity: &Arc<tls::TlsIdentity>,
    challenges: Arc<acme::ChallengeState>,
    now: Arc<AtomicU64>,
    renew: impl Fn() + Send + Sync + 'static,
) -> Option<Result<(), String>> {
    let certificates = certificate_state(identity.clone(), &peer.state.ca, now.clone());
    let client =
        acme::AcmeClient::new_for_test(&peer.state.origin, peer.client.clone(), [0x66; 32], now)
            .unwrap();
    let (_unobserved, stop) = watch::channel(false);
    let waits = Arc::new(AtomicU64::new(0));
    let waited = Arc::new(Notify::new());
    let sleep: acme::TestSleep = {
        let waited = waited.clone();
        Arc::new(move |_| {
            if waits.fetch_add(1, Ordering::SeqCst) == 0 {
                renew();
                return Box::pin(async {});
            }
            waited.notify_one();
            Box::pin(std::future::pending())
        })
    };
    tokio::select! {
        result = acme::maintain_for_test(
            client,
            "192.0.2.31".parse().unwrap(),
            identity.clone(),
            Arc::new(certificates),
            challenges,
            stop,
            sleep,
        ) => Some(result),
        () = waited.notified() => None,
    }
}

/// Section 6.1, key mark: retirement while the CA holds its answer to the
/// HTTP-01 challenge ends the issuance, which signs and sends nothing more and
/// withdraws its token; without retirement it completes, and is renewed.
#[tokio::test]
async fn a_retired_generation_sends_the_ca_no_further_request() {
    for retire in [true, false] {
        let now = Arc::new(AtomicU64::new(NOW));
        let challenges = acme::ChallengeState::new();
        let peer = AcmePeer::start(now.clone(), challenges.clone()).await;
        peer.state.hold_challenge.store(true, Ordering::SeqCst);
        let identity = tls::TlsIdentity::new_for_test([0x25; 32]).unwrap();
        let held = async {
            peer.state.challenge_started.notified().await;
            *identity.retired.write().unwrap() = retire;
            peer.state.challenge_release.add_permits(2);
        };
        let (result, ()) = tokio::join!(maintained(&peer, &identity, challenges, now, || {}), held);
        let token = reqwest::Client::builder().no_proxy().build().unwrap();
        let token = token.get(&peer.state.challenge_url).send().await.unwrap();
        assert_eq!(token.status(), 404);
        let requests = peer.state.requests.lock().unwrap();
        if retire {
            assert_eq!(result, Some(Ok(())));
            assert_eq!(requests.last().unwrap(), "POST /challenge/1");
        } else {
            assert_eq!(result, None);
            assert_eq!(peer.state.completed.load(Ordering::SeqCst), 2);
        }
    }
}

/// Section 6.1, key mark: a generation that retires while it waits for the
/// renewal time starts no new issuance.
#[tokio::test]
async fn a_retired_generation_starts_no_renewal() {
    let now = Arc::new(AtomicU64::new(NOW));
    let challenges = acme::ChallengeState::new();
    let peer = AcmePeer::start(now.clone(), challenges.clone()).await;
    let identity = tls::TlsIdentity::new_for_test([0x25; 32]).unwrap();
    let retired = identity.retired.clone();
    let retire = move || *retired.write().unwrap() = true;
    let result = maintained(&peer, &identity, challenges, now, retire).await;
    assert_eq!(result, Some(Ok(())));
    let requests = peer.state.requests.lock().unwrap();
    assert_eq!(requests.last().unwrap(), "POST /certificate/1");
}

#[test]
fn startup_parser_accepts_only_tools_and_one_literal_tls_ip() {
    for (args, ip) in [
        (
            vec!["--tool", "alpha", "--tls-ip", "8.8.8.8", "--tool", "beta"],
            "8.8.8.8",
        ),
        (
            vec![
                "--tls-ip",
                "2606:4700:4700::1111",
                "--tool",
                "alpha",
                "--tool",
                "beta",
            ],
            "2606:4700:4700::1111",
        ),
    ] {
        let (tools, address) =
            crate::runtime::arguments(args.into_iter().map(str::to_owned)).unwrap();
        assert_eq!(tools, ["alpha", "beta"]);
        assert_eq!(address, Some(ip.parse::<IpAddr>().unwrap()));
    }
    assert_eq!(
        crate::runtime::arguments(["--tool", "alpha"].map(str::to_owned)).unwrap(),
        (vec!["alpha".to_owned()], None)
    );
    for args in [
        vec![],
        vec!["--tool"],
        vec!["--tls-ip"],
        vec!["--tls-ip", "8.8.8.8"],
        vec!["--tool", "alpha", "--tls-ip", "miner.example"],
        vec!["--tool", "alpha", "--tls-ip", "https://8.8.8.8"],
        vec![
            "--tool", "alpha", "--tls-ip", "8.8.8.8", "--tls-ip", "1.1.1.1",
        ],
        vec!["--tool", "alpha", "--ca", "synthetic-root"],
        vec!["--tool", "alpha", "--private-key", "synthetic-key"],
    ] {
        assert!(crate::runtime::arguments(args.into_iter().map(str::to_owned)).is_err());
    }
}

#[test]
fn runtime_prepare_subprocess_probe() {
    let Ok(mode) = std::env::var("TEE_MINER_TEST_PREPARE_MODE") else {
        return;
    };
    if mode == "private" {
        // Technical sections 3.4 and 8.1: a `--tls-ip` that is not a public address fails
        // startup; no other address is substituted for it.
        for ip in [
            "10.0.0.5",
            "192.168.1.1",
            "100.64.0.1",
            "::1",
            "fc00::1",
            "2001:db8::1",
        ] {
            assert_eq!(
                crate::runtime::prepare_runtime(Some(ip.parse().unwrap()))
                    .err()
                    .as_deref(),
                Some("no usable public TLS IP"),
                "{ip}"
            );
        }
        return;
    }
    let ip = if mode == "ipv6" || mode == "reject-ipv6" {
        "2606:4700:4700::1111"
    } else {
        "8.8.8.8"
    };
    let result = crate::runtime::prepare_runtime(Some(ip.parse().unwrap()));
    if mode.starts_with("reject") {
        assert!(result.is_err());
        return;
    }
    let prepared = result.unwrap();
    assert_eq!(prepared.public_ip, ip.parse::<IpAddr>().unwrap());
    if mode == "absent" {
        assert!(prepared.inherited_http01.is_none());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let _ = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        });
        assert!(
            prepared.inherited_http01.is_none(),
            "Tokio's later descriptors cannot become launcher input"
        );
    } else {
        let listener = prepared.inherited_http01.as_ref().unwrap();
        assert_eq!(listener.local_addr().unwrap().port(), 80);
        assert_eq!(listener.local_addr().unwrap().is_ipv6(), mode == "ipv6");
    }
}

fn preflight_child(mode: &str, descriptor: Option<std::os::fd::OwnedFd>) {
    use std::os::{fd::AsRawFd, unix::process::CommandExt};
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "tests::tls::runtime_prepare_subprocess_probe",
            "--nocapture",
        ])
        .env("TEE_MINER_TEST_PREPARE_MODE", mode);
    unsafe {
        command.pre_exec(move || {
            if let Some(descriptor) = &descriptor {
                if libc::dup2(descriptor.as_raw_fd(), 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let flags = libc::fcntl(3, libc::F_GETFD);
                if flags < 0 || libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else {
                libc::close(3);
            }
            Ok(())
        });
    }
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn preflight_latches_original_absence_and_rejects_private_or_invalid_inherited_fds() {
    preflight_child("absent", None);
    preflight_child("private", None);
    preflight_child(
        "reject",
        Some(std::fs::File::open("/dev/null").unwrap().into()),
    );
    preflight_child(
        "reject",
        Some(std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap().into()),
    );
    preflight_child(
        "reject",
        Some(
            std::net::TcpListener::bind(("127.0.0.1", 0))
                .unwrap()
                .into(),
        ),
    );
    let temporary = super::socket_directory();
    preflight_child(
        "reject",
        Some(
            std::os::unix::net::UnixListener::bind(temporary.path().join("http01.sock"))
                .unwrap()
                .into(),
        ),
    );
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    preflight_child(
        "reject",
        Some(
            std::net::TcpStream::connect(listener.local_addr().unwrap())
                .unwrap()
                .into(),
        ),
    );
}

#[test]
#[ignore = "Requires exclusively available local TCP 80; run explicitly for listener qualification"]
fn original_tcp80_listener_is_adopted_in_each_configured_family() {
    for (address, mode) in [("127.0.0.1:80", "ipv4"), ("[::1]:80", "ipv6")] {
        let listener = std::net::TcpListener::bind(address)
            .expect("qualification gap: local TCP 80 is unavailable in this environment");
        preflight_child(
            if mode == "ipv4" {
                "reject-ipv6"
            } else {
                "reject"
            },
            Some(listener.try_clone().unwrap().into()),
        );
        preflight_child(mode, Some(listener.into()));
    }
}

// Test builds (technical section 8.1, "Test builds"): the miner signs its own
// certificate with the committed test CA, which is NOT TRUSTED anywhere else.

const TEST_CA: &[u8] = include_bytes!("../../test-ca/test-ca.der");
const TEST_CA_KEY: &[u8] = include_bytes!("../../test-ca/test-ca-key.der");

impl Ca {
    /// The committed test CA, whose private key is public.
    fn test_ca() -> Self {
        let key = KeyPair::try_from(TEST_CA_KEY).unwrap();
        let mut parameters = CertificateParams::new(Vec::new()).unwrap();
        parameters.distinguished_name = rcgen::DistinguishedName::new();
        parameters.distinguished_name.push(
            rcgen::DnType::CommonName,
            "TEE Miner LOCAL TEST CA - NOT TRUSTED",
        );
        Self {
            certificate: parameters.self_signed(&key).unwrap(),
            key,
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[cfg(feature = "test-certificates")]
fn startup() -> std::time::SystemTime {
    std::time::UNIX_EPOCH + Duration::from_secs(NOW)
}

#[cfg(feature = "test-certificates")]
#[test]
fn test_build_signs_the_certificate_for_its_ip_and_in_memory_tls_key_with_the_test_ca() {
    use x509_parser::{extensions::GeneralName, parse_x509_certificate};
    let test_ca = parse_x509_certificate(TEST_CA).unwrap().1;
    for ip in ["192.0.2.31", "2001:db8::31"] {
        let ip: IpAddr = ip.parse().unwrap();
        let identity = tls::TlsIdentity::new_for_test([0x25; 32]).unwrap();
        let chain = crate::test_ca::issue(&identity, ip, startup()).unwrap();
        assert_eq!(chain.len(), 1, "the leaf alone, issued by the test CA");
        let (rest, leaf) = parse_x509_certificate(&chain[0]).unwrap();
        assert!(rest.is_empty());
        assert_eq!(leaf.issuer().as_raw(), test_ca.subject().as_raw());
        let expected = match ip {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        let san = leaf.subject_alternative_name().unwrap().unwrap();
        assert!(matches!(
            san.value.general_names.as_slice(),
            [GeneralName::IPAddress(bytes)] if *bytes == expected.as_slice()
        ));
        assert!(
            leaf.extended_key_usage()
                .unwrap()
                .unwrap()
                .value
                .server_auth
        );
        assert_eq!(
            <[u8; 32]>::from(Sha256::digest(leaf.public_key().raw)),
            identity.spki_sha256()
        );
        // The installation checks of an ACME chain, against the committed test CA.
        let state = tls::CertificateState::new_for_test(
            identity,
            vec![TEST_CA.to_vec()],
            Arc::new(AtomicU64::new(NOW)),
        );
        assert_eq!(
            state
                .install(chain.clone(), "192.0.2.32".parse().unwrap())
                .unwrap_err(),
            "certificate IP mismatch"
        );
        state.install(chain, ip).unwrap();
    }
}

#[cfg(feature = "test-certificates")]
#[test]
fn test_build_certificate_is_valid_for_160_hours_from_an_hour_before_startup() {
    let identity = tls::TlsIdentity::new_for_test([0x26; 32]).unwrap();
    let chain = crate::test_ca::issue(&identity, "192.0.2.31".parse().unwrap(), startup()).unwrap();
    let leaf = x509_parser::parse_x509_certificate(&chain[0]).unwrap().1;
    let not_before = u64::try_from(leaf.validity().not_before.timestamp()).unwrap();
    let not_after = u64::try_from(leaf.validity().not_after.timestamp()).unwrap();
    assert_eq!(not_before, NOW - 3600);
    assert_eq!(not_after - not_before, LIFETIME);
}

#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn test_build_certificate_carries_the_attested_tls_spki_sha256() {
    let harness = Harness::start().await;
    let chain = crate::test_ca::issue(
        &harness.miner.tls_identity(),
        "192.0.2.31".parse().unwrap(),
        std::time::SystemTime::now(),
    )
    .unwrap();
    let leaf = x509_parser::parse_x509_certificate(&chain[0]).unwrap().1;
    assert_eq!(
        harness.status().await["key_manifest"]["tls_spki_sha256"],
        hex::encode(Sha256::digest(leaf.public_key().raw))
    );
}

#[cfg(feature = "test-certificates")]
#[test]
fn test_build_trusts_only_the_test_ca() {
    assert_eq!(crate::miner_certificate_roots().len(), 1);
    let ip: IpAddr = "192.0.2.31".parse().unwrap();
    let identity = tls::TlsIdentity::new_for_test([0x27; 32]).unwrap();
    let now = unix_now();
    let state = tls::CertificateState::new(identity.clone());
    let public = Ca::new().issue(&identity, vec![ip.to_string()], now - 60, now + 3600, true);
    assert_eq!(
        state.install(public, ip).unwrap_err(),
        "certificate chain verification failed"
    );
    let chain = Ca::test_ca().issue(&identity, vec![ip.to_string()], now - 60, now + 3600, true);
    state.install(chain[..1].to_vec(), ip).unwrap();
    let own = crate::test_ca::issue(&identity, ip, std::time::SystemTime::now()).unwrap();
    state.install(own, ip).unwrap();
}

#[cfg(not(feature = "test-certificates"))]
#[test]
fn release_miner_trusts_the_public_roots_and_not_the_test_ca() {
    assert_eq!(
        crate::miner_certificate_roots().len(),
        webpki_roots::TLS_SERVER_ROOTS.len()
    );
    let ip: IpAddr = "192.0.2.31".parse().unwrap();
    let identity = tls::TlsIdentity::new_for_test([0x27; 32]).unwrap();
    let now = unix_now();
    let chain = Ca::test_ca().issue(&identity, vec![ip.to_string()], now - 60, now + 3600, true);
    let chain = chain[..1].to_vec();
    assert_eq!(
        tls::CertificateState::new(identity.clone())
            .install(chain.clone(), ip)
            .unwrap_err(),
        "certificate chain verification failed"
    );
    tls::CertificateState::new_for_test(
        identity,
        vec![TEST_CA.to_vec()],
        Arc::new(AtomicU64::new(now)),
    )
    .install(chain, ip)
    .expect("the same chain is valid under the test CA itself");
}
