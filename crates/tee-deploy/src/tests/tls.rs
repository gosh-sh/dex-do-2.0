//! HTTPS and authenticated-manifest acceptance, using local peers only.

#[path = "miner_answer_size.rs"]
mod miner_answer_size;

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

fn binding_code(reply: &MinerAttestation, verified: &VerifiedTee) -> u16 {
    match verify_tls_binding(&reply.evidence, verified, &reply.peer_certificate) {
        Ok(()) => 200,
        Err(error) => error.status.as_u16(),
    }
}

#[test]
fn accepted_v2_report_binds_the_connection_leaf_spki() {
    let fixture = SyntheticSnp::new();
    let reply = fixture.response([0x5a; 32], ManifestVersion::V2, ReportCase::Good);
    let verified = verified(&fixture, &reply);
    assert_eq!(binding_code(&reply, &verified), 200);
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

/// T §8.1: "The names and dates in the certificate carry no authority".
#[test]
fn names_dates_and_usages_of_the_certificate_carry_no_authority() {
    for fixture in [
        SyntheticSnp::with_ips(&[]),
        SyntheticSnp::with_ips(&["miner.example"]),
        SyntheticSnp::with_certificate(&["8.8.8.8"], 2020, 2021, true),
        SyntheticSnp::with_certificate(&["8.8.8.8"], 2035, 2040, true),
        SyntheticSnp::with_certificate(&["8.8.8.8"], 1975, 4096, false),
    ] {
        let reply = fixture.response([0x5a; 32], ManifestVersion::V2, ReportCase::Good);
        let verified = verified(&fixture, &reply);
        assert_eq!(binding_code(&reply, &verified), 200);
    }
}

#[test]
fn missing_malformed_and_wrong_key_leaves_are_rejected() {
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
        assert_eq!(binding_code(&changed, &verified), 502);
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
    assert_eq!(binding_code(&reply, &verified), 502);
    // Other manifest bytes with the connection's own TLS hash are not the verified ones either.
    let mut same_key = fixture.response([0x5a; 32], ManifestVersion::V2, ReportCase::Good);
    assert_eq!(binding_code(&same_key, &verified), 200);
    same_key.evidence.key_manifest.push(b' ');
    assert_eq!(binding_code(&same_key, &verified), 502);
    let fresh_verified = self::verified(&fixture, &reply);
    assert_eq!(
        binding_code(&reply, &fresh_verified),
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
    assert_eq!(binding_code(&reply, &verified), 502);
    for (size, code) in [(65_536, 200), (65_537, 502)] {
        let fixture = leaf_of(size);
        let reply = fixture.response([0x5a; 32], ManifestVersion::V2, ReportCase::Good);
        let verified = self::verified(&fixture, &reply);
        assert_eq!(binding_code(&reply, &verified), code, "{size}");
    }
}

/// A leaf certificate of exactly `size` bytes; its signature varies by a few bytes at each try.
fn leaf_of(size: usize) -> SyntheticSnp {
    let mut longer = 0;
    loop {
        let names: Vec<String> = std::iter::once("8.8.8.8".to_owned())
            .chain((0..1150).map(|index| {
                let width = 40 + usize::from(index < longer);
                format!("n{index:04}.{}.example", "a".repeat(width))
            }))
            .collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let fixture = SyntheticSnp::with_ips(&names);
        if fixture.leaf_der.len() == size {
            return fixture;
        }
        longer = (longer + size) - fixture.leaf_der.len();
    }
}

#[test]
fn genuine_platform_evidence_of_a_v1_manifest_is_refused() {
    let call: tee_miner_verifier::VerificationCall =
        serde_json::from_value(corpus()["base_call"].clone()).unwrap();
    let refused = verify_attestation(
        &call.submission.evidence,
        &call.submission.collateral,
        &call.policy,
        &VerificationContext {
            now_seconds: super::support::NOW,
            expected_nonce: call.expected_nonce,
        },
    );
    assert_eq!(
        refused.unwrap_err(),
        tee_miner_verifier::VerifyError::InvalidManifest
    );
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
                    // The health check that a program asks while it awaits a Block Manager's answer.
                    let reply = if request.target == "/v2/readiness" {
                        Reply {
                            status: 200,
                            headers: vec![],
                            body: b"ready = true".to_vec(),
                        }
                    } else {
                        seen.lock().unwrap().push(request.clone());
                        handler(&request)
                    };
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
async fn transport_extracts_this_response_certificate_and_uses_full_tls13_handshakes() {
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
    let transport = HttpsMinerTransport::new(None, None).unwrap();
    for (fixture, nonce) in fixtures.iter().zip([[0x5a; 32], [0x5b; 32]]) {
        let response = transport
            .attest(peer.address, nonce)
            .await
            .expect("local TLS response");
        assert_eq!(response.peer_certificate, fixture.leaf_der);
        assert_eq!(response.evidence.nonce, nonce);
        assert_eq!(binding_code(&response, &verified(fixture, &response)), 200);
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
    let transport = HttpsMinerTransport::new(None, None).unwrap();
    let reply = transport
        .attest(peer.address, [0x5c; 32])
        .await
        .expect("local bracketed IPv6 HTTPS");
    assert_eq!(reply.peer_certificate, fixture.leaf_der);
    assert_eq!(reply.evidence.nonce, [0x5c; 32]);
    assert_eq!(binding_code(&reply, &verified(&fixture, &reply)), 200);
}

#[tokio::test]
async fn transport_rejects_another_key_than_the_attested_one_and_tls_1_2() {
    let fixture = SyntheticSnp::new();
    let peer = TlsPeer::start(fixture.server_config(), |_| {
        Reply::json(200, json!({"verified":true}))
    })
    .await;
    let attested = SyntheticSnp::new().spki_hash;
    let transport = HttpsMinerTransport::new(Some(attested), None).unwrap();
    assert!(transport.attest(peer.address, [0x5a; 32]).await.is_err());
    assert!(peer.requests.lock().unwrap().is_empty());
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
    let transport = HttpsMinerTransport::new(None, None).unwrap();
    assert!(transport.attest(peer.address, [0x5a; 32]).await.is_err());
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
    let transport = HttpsMinerTransport::new(None, None).unwrap();
    assert!(transport.attest(peer.address, [0x5a; 32]).await.is_err());
    assert_eq!(destination.count(), 0);
    let transport = HttpsMinerTransport::new(None, None).unwrap();
    // A plain-HTTP peer never answers the TLS handshake, and the transport has
    // no time of its own: the caller's deadline (the readiness deadline in
    // certify) ends the attempt. This bound stands in for it.
    let attempt = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        transport.attest(destination.address, [0x5a; 32]),
    )
    .await;
    assert!(!matches!(attempt, Ok(Ok(_))));
    assert_eq!(destination.count(), 0);
}
