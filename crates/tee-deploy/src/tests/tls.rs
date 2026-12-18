//! Exact-IP HTTPS and authenticated-manifest acceptance, using local peers only.

use super::{support::*, tls_fixture::*};
use crate::{verify_tls_binding, HttpsMinerTransport, MinerAttestation, MinerTransport};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    net::IpAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tee_miner_verifier::{verify_attestation, VerificationContext, VerifiedTee};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::{rustls, TlsAcceptor};

fn verified(fixture: &SyntheticSnp, reply: &MinerAttestation) -> VerifiedTee {
    verify_attestation(
        &reply.evidence,
        &fixture.collateral(),
        &fixture.policy([0x71; 32]),
        &VerificationContext {
            now_seconds: super::tls_fixture::NOW,
            expected_nonce: reply.evidence.nonce,
        },
    )
    .expect("real shared core under explicitly synthetic test authority")
}

fn binding_code(reply: &MinerAttestation, verified: &VerifiedTee, ip: &str) -> u16 {
    match verify_tls_binding(
        &reply.evidence,
        verified,
        &reply.peer_certificate,
        ip.parse::<IpAddr>().unwrap(),
        super::tls_fixture::NOW,
    ) {
        Ok(()) => 200,
        Err(error) => error.status.as_u16(),
    }
}

#[test]
fn accepted_v2_report_binds_the_connection_leaf_spki_at_the_console_ip() {
    let fixture = SyntheticSnp::new();
    let reply = fixture.response([0x5a; 32], ManifestVersion::V2, ReportCase::Good);
    let verified = verified(&fixture, &reply);
    assert_eq!(binding_code(&reply, &verified, "8.8.8.8"), 200);
    assert_eq!(
        verified.key_manifest_hash,
        <[u8; 32]>::from(Sha256::digest(&reply.evidence.key_manifest))
    );
    let manifest: Value = serde_json::from_slice(&reply.evidence.key_manifest).unwrap();
    assert_eq!(manifest["tls_spki_sha256"], hex::encode(fixture.spki_hash));
    assert_eq!(
        manifest["tools"]["alpha"]["tls_spki_sha256"],
        "44".repeat(32)
    );
}

#[test]
fn consistent_certificate_and_report_for_another_ip_are_insufficient() {
    for fixture in [
        SyntheticSnp::with_ips(&["1.1.1.1", "127.0.0.1"]),
        SyntheticSnp::with_ips(&["miner.example"]),
    ] {
        let reply = fixture.response([0x5a; 32], ManifestVersion::V2, ReportCase::Good);
        let verified = verified(&fixture, &reply);
        assert_eq!(binding_code(&reply, &verified, "8.8.8.8"), 502);
    }
}

#[test]
fn missing_malformed_wrong_key_expired_and_wrong_usage_leaves_are_rejected() {
    let fixture = SyntheticSnp::new();
    let reply = fixture.response([0x5a; 32], ManifestVersion::V2, ReportCase::Good);
    let verified = verified(&fixture, &reply);
    let mut trailing = fixture.leaf_der.clone();
    trailing.push(0);
    for certificate in [
        Vec::new(),
        b"not a certificate".to_vec(),
        trailing,
        SyntheticSnp::new().leaf_der,
    ] {
        let changed = MinerAttestation {
            evidence: reply.evidence.clone(),
            peer_certificate: certificate,
        };
        assert_eq!(binding_code(&changed, &verified, "8.8.8.8"), 502);
    }
    for fixture in [
        SyntheticSnp::with_certificate(&["8.8.8.8"], 2020, 2021, true),
        SyntheticSnp::with_certificate(&["8.8.8.8"], 2035, 2040, true),
        SyntheticSnp::with_certificate(&["8.8.8.8"], 1975, 4096, false),
    ] {
        let reply = fixture.response([0x5a; 32], ManifestVersion::V2, ReportCase::Good);
        assert_eq!(
            binding_code(&reply, &self::verified(&fixture, &reply), "8.8.8.8"),
            502
        );
    }
}

#[test]
fn manifest_snapshot_cannot_be_swapped_after_successful_hardware_verification() {
    let fixture = SyntheticSnp::new();
    let mut reply = fixture.response([0x5a; 32], ManifestVersion::V2, ReportCase::Good);
    let verified = verified(&fixture, &reply);
    let mut manifest: Value = serde_json::from_slice(&reply.evidence.key_manifest).unwrap();
    manifest["tls_spki_sha256"] = json!("55".repeat(32));
    reply.evidence = fixture.evidence_with_manifest(
        [0x5a; 32],
        serde_json::to_vec(&manifest).unwrap(),
        ReportCase::Good,
    );
    assert_eq!(binding_code(&reply, &verified, "8.8.8.8"), 502);
    let fresh_verified = self::verified(&fixture, &reply);
    assert_eq!(
        binding_code(&reply, &fresh_verified, "8.8.8.8"),
        502,
        "a fresh authentic report still must match the connection key"
    );
}

#[test]
fn a_leaf_certificate_above_64_kib_is_refused_without_certification() {
    // Technical section 22.1: an otherwise valid, bound leaf above 64 KiB is refused.
    let names: Vec<String> = std::iter::once("8.8.8.8".to_owned())
        .chain((0..1200).map(|index| format!("n{index:04}.{}.example", "a".repeat(40))))
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let fixture = SyntheticSnp::with_ips(&names);
    assert!(fixture.leaf_der.len() > 64 * 1024);
    let reply = fixture.response([0x5a; 32], ManifestVersion::V2, ReportCase::Good);
    let verified = verified(&fixture, &reply);
    assert_eq!(binding_code(&reply, &verified, "8.8.8.8"), 502);
}

#[test]
fn genuine_v1_platform_evidence_remains_valid_but_cannot_certify_an_https_target() {
    let call: tee_miner_verifier::VerificationCall =
        serde_json::from_value(corpus()["base_call"].clone()).unwrap();
    let verified = verify_attestation(
        &call.submission.evidence,
        &call.submission.collateral,
        &call.policy,
        &VerificationContext {
            now_seconds: super::support::NOW,
            expected_nonce: call.expected_nonce,
        },
    )
    .expect("unchanged genuine historical v1 positive");
    let fixture = SyntheticSnp::new();
    let result = verify_tls_binding(
        &call.submission.evidence,
        &verified,
        &fixture.leaf_der,
        "8.8.8.8".parse().unwrap(),
        super::support::NOW,
    );
    assert_eq!(result.err().unwrap().status.as_u16(), 502);
}

pub(super) struct TlsPeer {
    pub(super) address: std::net::SocketAddr,
    pub(super) requests: Arc<Mutex<Vec<Observed>>>,
    handshakes: Arc<Mutex<Vec<rustls::HandshakeKind>>>,
    protocols: Arc<Mutex<Vec<rustls::ProtocolVersion>>>,
    task: JoinHandle<()>,
}

impl Drop for TlsPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TlsPeer {
    pub(super) async fn start(
        config: rustls::ServerConfig,
        handler: impl Fn(&Observed) -> Reply + Send + Sync + 'static,
    ) -> Self {
        Self::start_on("127.0.0.1".parse().unwrap(), config, handler).await
    }

    async fn start_on(
        ip: IpAddr,
        config: rustls::ServerConfig,
        handler: impl Fn(&Observed) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind((ip, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let handshakes = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let shakes = handshakes.clone();
        let protocols = Arc::new(Mutex::new(Vec::new()));
        let versions = protocols.clone();
        let handler = Arc::new(handler);
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let handler = handler.clone();
                let acceptor = acceptor.clone();
                let seen = seen.clone();
                let shakes = shakes.clone();
                let versions = versions.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    versions
                        .lock()
                        .unwrap()
                        .push(stream.get_ref().1.protocol_version().unwrap());
                    shakes
                        .lock()
                        .unwrap()
                        .push(stream.get_ref().1.handshake_kind().unwrap());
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
                    let headers: std::collections::BTreeMap<String, String> = lines
                        .filter_map(|line| line.split_once(':'))
                        .map(|(key, value)| (key.to_ascii_lowercase(), value.trim().to_owned()))
                        .collect();
                    let length = headers
                        .get("content-length")
                        .map(|value| value.parse::<usize>().unwrap())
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
                    let request = Observed {
                        method: first[0].to_owned(),
                        target: first[1].to_owned(),
                        headers,
                        body: raw[end..end + length].to_vec(),
                    };
                    seen.lock().unwrap().push(request.clone());
                    let reply = handler(&request);
                    let mut head = format!(
                        "HTTP/1.1 {} Synthetic\r\nconnection: close\r\ncontent-length: {}\r\n",
                        reply.status,
                        reply.body.len()
                    );
                    for (key, value) in reply.headers {
                        head.push_str(&format!("{key}: {value}\r\n"));
                    }
                    head.push_str("\r\n");
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&reply.body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            address,
            requests,
            handshakes,
            protocols,
            task,
        }
    }
}

#[derive(Debug)]
struct NextCertificate {
    keys: Vec<Arc<rustls::sign::CertifiedKey>>,
    next: AtomicUsize,
}

impl rustls::server::ResolvesServerCert for NextCertificate {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.keys
            .get(self.next.fetch_add(1, Ordering::SeqCst))
            .cloned()
    }
}

#[tokio::test]
async fn trusted_transport_extracts_this_response_certificate_and_uses_full_tls13_handshakes() {
    let fixtures = Arc::new(vec![SyntheticSnp::new(), SyntheticSnp::new()]);
    assert_ne!(fixtures[0].leaf_der, fixtures[1].leaf_der);
    let keys = fixtures
        .iter()
        .map(|fixture| {
            let key = rustls::pki_types::PrivateKeyDer::from(
                rustls::pki_types::PrivatePkcs8KeyDer::from(fixture.private_key_der.clone()),
            );
            Arc::new(rustls::sign::CertifiedKey::new(
                vec![fixture.leaf_der.clone().into()],
                rustls::crypto::ring::sign::any_supported_type(&key).unwrap(),
            ))
        })
        .collect();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(NextCertificate {
        keys,
        next: AtomicUsize::new(0),
    }));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let source = fixtures.clone();
    let peer = TlsPeer::start(config, move |request| {
        assert_eq!(request.method, "POST");
        assert_eq!(request.target, "/v1/attest");
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let nonce = decode::<32>(body["nonce"].as_str().unwrap());
        Reply::json(
            200,
            serde_json::to_value(source[usize::from(nonce == [0x5b; 32])].evidence(
                nonce,
                ManifestVersion::V2,
                ReportCase::Good,
            ))
            .unwrap(),
        )
    })
    .await;
    let transport = HttpsMinerTransport::new_for_test(
        fixtures
            .iter()
            .map(|fixture| fixture.root_der.clone())
            .collect(),
        peer.address.port(),
    )
    .unwrap();
    for (fixture, nonce) in fixtures.iter().zip([[0x5a; 32], [0x5b; 32]]) {
        let response = transport
            .attest("127.0.0.1", nonce)
            .await
            .expect("validated local TLS response");
        assert_eq!(response.peer_certificate, fixture.leaf_der);
        assert_eq!(response.evidence.nonce, nonce);
        assert_eq!(
            binding_code(&response, &verified(fixture, &response), "8.8.8.8"),
            200
        );
    }
    assert_eq!(peer.requests.lock().unwrap().len(), 2);
    assert_eq!(
        *peer.handshakes.lock().unwrap(),
        vec![rustls::HandshakeKind::Full, rustls::HandshakeKind::Full]
    );
    assert_eq!(
        *peer.protocols.lock().unwrap(),
        vec![
            rustls::ProtocolVersion::TLSv1_3,
            rustls::ProtocolVersion::TLSv1_3
        ]
    );
}

#[tokio::test]
async fn transport_authenticates_bracketed_ipv6_literal_without_provider_networking() {
    let fixture = Arc::new(SyntheticSnp::new());
    let source = fixture.clone();
    let peer = TlsPeer::start_on(
        "::1".parse().unwrap(),
        fixture.server_config(),
        move |request| {
            assert_eq!(request.method, "POST");
            assert_eq!(request.target, "/v1/attest");
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let nonce = decode::<32>(body["nonce"].as_str().unwrap());
            Reply::json(
                200,
                serde_json::to_value(source.evidence(nonce, ManifestVersion::V2, ReportCase::Good))
                    .unwrap(),
            )
        },
    )
    .await;
    let transport =
        HttpsMinerTransport::new_for_test(vec![fixture.root_der.clone()], peer.address.port())
            .unwrap();
    let reply = transport
        .attest("::1", [0x5c; 32])
        .await
        .expect("local bracketed IPv6 HTTPS");
    assert_eq!(reply.peer_certificate, fixture.leaf_der);
    assert_eq!(reply.evidence.nonce, [0x5c; 32]);
    assert_eq!(
        binding_code(&reply, &verified(&fixture, &reply), "::1"),
        200
    );
}

#[tokio::test]
async fn transport_rejects_wrong_ip_untrusted_self_signed_and_expired_certificates() {
    let trusted = SyntheticSnp::new();
    for (fixture, trust_issuer) in [
        (SyntheticSnp::with_ips(&["8.8.8.8"]), true),
        (SyntheticSnp::new(), false),
        (
            SyntheticSnp::with_certificate(&["127.0.0.1"], 2020, 2021, true),
            true,
        ),
    ] {
        let peer = TlsPeer::start(fixture.server_config(), |_| {
            Reply::json(200, json!({"verified":true}))
        })
        .await;
        let root = if trust_issuer {
            fixture.root_der
        } else {
            trusted.root_der.clone()
        };
        let transport = HttpsMinerTransport::new_for_test(vec![root], peer.address.port()).unwrap();
        assert!(transport.attest("127.0.0.1", [0x5a; 32]).await.is_err());
        assert!(peer.requests.lock().unwrap().is_empty());
    }
    let self_signed = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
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
    let peer = TlsPeer::start(config, |_| Reply::json(200, json!({"verified":true}))).await;
    let transport =
        HttpsMinerTransport::new_for_test(vec![trusted.root_der], peer.address.port()).unwrap();
    assert!(transport.attest("127.0.0.1", [0x5a; 32]).await.is_err());
    assert!(peer.requests.lock().unwrap().is_empty());
    let fixture = SyntheticSnp::new();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![fixture.leaf_der.clone().into()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(fixture.private_key_der).into(),
    )
    .unwrap();
    let peer = TlsPeer::start(config, |_| Reply::json(200, json!({"verified":true}))).await;
    let transport =
        HttpsMinerTransport::new_for_test(vec![fixture.root_der], peer.address.port()).unwrap();
    assert!(transport.attest("127.0.0.1", [0x5a; 32]).await.is_err());
    assert!(peer.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn transport_never_follows_redirects_or_falls_back_to_plain_http() {
    let destination = Peer::http(|_| Reply::json(200, json!({"verified":true}))).await;
    let location = destination.url("/v1/attest");
    let fixture = SyntheticSnp::new();
    let peer = TlsPeer::start(fixture.server_config(), move |_| Reply {
        status: 302,
        headers: vec![("location".to_owned(), location.clone())],
        body: Vec::new(),
    })
    .await;
    let transport =
        HttpsMinerTransport::new_for_test(vec![fixture.root_der.clone()], peer.address.port())
            .unwrap();
    assert!(transport.attest("127.0.0.1", [0x5a; 32]).await.is_err());
    assert_eq!(destination.count(), 0);
    let transport =
        HttpsMinerTransport::new_for_test(vec![fixture.root_der], destination.address.port())
            .unwrap();
    // A plain-HTTP peer never answers the TLS handshake, and the transport has
    // no time of its own: the caller's deadline (the readiness deadline in
    // certify) ends the attempt. This bound stands in for it.
    let attempt = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        transport.attest("127.0.0.1", [0x5a; 32]),
    )
    .await;
    assert!(!matches!(attempt, Ok(Ok(_))));
    assert_eq!(destination.count(), 0);
}

// Test builds (technical section 8.1, "Test builds"): the module trusts only the
// committed test CA, which is NOT TRUSTED anywhere else; release builds never do.

const TEST_CA: &[u8] = include_bytes!("../../../tee-miner/test-ca/test-ca.der");
const TEST_CA_KEY: &[u8] = include_bytes!("../../../tee-miner/test-ca/test-ca-key.der");

/// A miner certificate for `ips` issued by `issuer`; the evidence binds its key.
fn issued(
    ips: &[&str],
    years: (i32, i32),
    issuer: &rcgen::Certificate,
    issuer_key: &rcgen::KeyPair,
    root_der: Vec<u8>,
) -> SyntheticSnp {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut parameters =
        rcgen::CertificateParams::new(ips.iter().map(|ip| (*ip).to_owned()).collect::<Vec<_>>())
            .unwrap();
    parameters.not_before = rcgen::date_time_ymd(years.0, 1, 1);
    parameters.not_after = rcgen::date_time_ymd(years.1, 1, 1);
    parameters.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    parameters.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let leaf = parameters.signed_by(&key, issuer, issuer_key).unwrap();
    SyntheticSnp {
        root_der,
        leaf_der: leaf.der().to_vec(),
        private_key_der: key.serialize_der(),
        spki_hash: Sha256::digest(key.public_key_der()).into(),
    }
}

/// A certificate as a test-build miner presents it, signed with the public test CA key.
fn under_test_ca(ips: &[&str], years: (i32, i32)) -> Arc<SyntheticSnp> {
    let key = rcgen::KeyPair::try_from(TEST_CA_KEY).unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::new()).unwrap();
    ca.distinguished_name = rcgen::DistinguishedName::new();
    ca.distinguished_name.push(
        rcgen::DnType::CommonName,
        "TEE Miner LOCAL TEST CA - NOT TRUSTED",
    );
    let ca = ca.self_signed(&key).unwrap();
    Arc::new(issued(ips, years, &ca, &key, TEST_CA.to_vec()))
}

/// A peer presenting `config` that answers with the attestation of `attested`.
async fn attesting_peer(config: rustls::ServerConfig, attested: Arc<SyntheticSnp>) -> TlsPeer {
    TlsPeer::start(config, move |request| {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let nonce = decode::<32>(body["nonce"].as_str().unwrap());
        Reply::json(
            200,
            serde_json::to_value(attested.evidence(nonce, ManifestVersion::V2, ReportCase::Good))
                .unwrap(),
        )
    })
    .await
}

/// The module's transport with the roots of this build.
fn build_transport(port: u16) -> HttpsMinerTransport {
    HttpsMinerTransport::with_roots(tee_miner::miner_certificate_roots(), port).unwrap()
}

/// The runtime's transport (`runtime::run`) trusts exactly the miner certificate roots of this
/// build: only the test CA in a test build, the public roots without it in a release.
#[test]
fn the_nitro_transport_trusts_exactly_the_miner_certificate_roots() {
    let transport = crate::nitro::NitroMinerTransport::new();
    let roots = &transport.roots().roots;
    assert_eq!(*roots, tee_miner::miner_certificate_roots().roots);
    let mut test_ca = rustls::RootCertStore::empty();
    test_ca
        .add(rustls::pki_types::CertificateDer::from(TEST_CA))
        .unwrap();
    if cfg!(feature = "test-certificates") {
        assert_eq!(*roots, test_ca.roots);
    } else {
        assert!(!roots.is_empty());
        assert!(!roots.contains(&test_ca.roots[0]));
    }
}

#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn test_module_accepts_a_test_ca_certificate_with_the_attested_spki() {
    let fixture = under_test_ca(&["127.0.0.1"], (1975, 4096));
    let peer = attesting_peer(fixture.server_config(), fixture.clone()).await;
    let reply = build_transport(peer.address.port())
        .attest("127.0.0.1", [0x5a; 32])
        .await
        .expect("test-CA certificate in a test build");
    assert_eq!(reply.peer_certificate, fixture.leaf_der);
    assert_eq!(
        binding_code(&reply, &verified(&fixture, &reply), "127.0.0.1"),
        200
    );
}

#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn test_module_rejects_another_spki_a_wrong_ip_and_an_expired_test_ca_certificate() {
    let presented = under_test_ca(&["127.0.0.1"], (1975, 4096));
    let attested = under_test_ca(&["127.0.0.1"], (1975, 4096));
    let peer = attesting_peer(presented.server_config(), attested.clone()).await;
    let reply = build_transport(peer.address.port())
        .attest("127.0.0.1", [0x5a; 32])
        .await
        .unwrap();
    assert_eq!(reply.peer_certificate, presented.leaf_der);
    assert_eq!(
        binding_code(&reply, &verified(&attested, &reply), "127.0.0.1"),
        502,
        "the attested tls_spki_sha256 names another key"
    );
    for fixture in [
        under_test_ca(&["127.0.0.2"], (1975, 4096)),
        under_test_ca(&["127.0.0.1"], (2020, 2021)),
    ] {
        let peer = attesting_peer(fixture.server_config(), fixture.clone()).await;
        assert!(build_transport(peer.address.port())
            .attest("127.0.0.1", [0x5a; 32])
            .await
            .is_err());
        assert!(peer.requests.lock().unwrap().is_empty());
    }
}

#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn test_module_trusts_only_the_test_ca_and_rejects_a_lets_encrypt_style_chain() {
    assert_eq!(tee_miner::miner_certificate_roots().len(), 1);
    // Synthetic look-alikes of ISRG Root X1 and a Let's Encrypt intermediate.
    let name = |entries: &[(rcgen::DnType, &str)]| {
        let mut name = rcgen::DistinguishedName::new();
        for (kind, value) in entries {
            name.push(kind.clone(), *value);
        }
        name
    };
    let root_key = rcgen::KeyPair::generate().unwrap();
    let mut root = rcgen::CertificateParams::new(Vec::new()).unwrap();
    root.distinguished_name = name(&[
        (rcgen::DnType::CountryName, "US"),
        (
            rcgen::DnType::OrganizationName,
            "Internet Security Research Group",
        ),
        (rcgen::DnType::CommonName, "ISRG Root X1"),
    ]);
    root.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    root.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let root = root.self_signed(&root_key).unwrap();
    let intermediate_key = rcgen::KeyPair::generate().unwrap();
    let mut intermediate = rcgen::CertificateParams::new(Vec::new()).unwrap();
    intermediate.distinguished_name = name(&[
        (rcgen::DnType::CountryName, "US"),
        (rcgen::DnType::OrganizationName, "Let's Encrypt"),
        (rcgen::DnType::CommonName, "YE1"),
    ]);
    intermediate.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    intermediate.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let intermediate = intermediate
        .signed_by(&intermediate_key, &root, &root_key)
        .unwrap();
    let fixture = Arc::new(issued(
        &["127.0.0.1"],
        (1975, 4096),
        &intermediate,
        &intermediate_key,
        root.der().to_vec(),
    ));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![fixture.leaf_der.clone().into(), intermediate.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(fixture.private_key_der.clone()).into(),
    )
    .unwrap();
    let peer = attesting_peer(config, fixture.clone()).await;
    assert!(build_transport(peer.address.port())
        .attest("127.0.0.1", [0x5a; 32])
        .await
        .is_err());
    assert!(peer.requests.lock().unwrap().is_empty());
    let trusting =
        HttpsMinerTransport::new_for_test(vec![fixture.root_der.clone()], peer.address.port())
            .unwrap();
    let reply = trusting
        .attest("127.0.0.1", [0x5a; 32])
        .await
        .expect("the chain is valid under its own root");
    assert_eq!(
        binding_code(&reply, &verified(&fixture, &reply), "127.0.0.1"),
        200
    );
}

#[cfg(not(feature = "test-certificates"))]
#[tokio::test]
async fn release_module_rejects_the_test_ca_certificate() {
    let fixture = under_test_ca(&["127.0.0.1"], (1975, 4096));
    let peer = attesting_peer(fixture.server_config(), fixture.clone()).await;
    assert!(build_transport(peer.address.port())
        .attest("127.0.0.1", [0x5a; 32])
        .await
        .is_err());
    assert!(peer.requests.lock().unwrap().is_empty());
    let trusting =
        HttpsMinerTransport::new_for_test(vec![TEST_CA.to_vec()], peer.address.port()).unwrap();
    let reply = trusting
        .attest("127.0.0.1", [0x5a; 32])
        .await
        .expect("the same certificate is valid under the test CA itself");
    assert_eq!(
        binding_code(&reply, &verified(&fixture, &reply), "127.0.0.1"),
        200
    );
}
