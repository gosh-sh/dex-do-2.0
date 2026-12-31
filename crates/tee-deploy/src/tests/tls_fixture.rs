//! Explicit synthetic signing authority for local HTTPS acceptance only.
//! These signatures are not AMD certificates or hardware attestations.

use crate::MinerAttestation;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tee_miner_verifier as verifier;
use tee_miner_verifier::{Collateral, EvidenceEnvelope, VerificationPolicy};
use tokio_rustls::rustls::{self, pki_types::PrivatePkcs8KeyDer};

#[path = "../../../../tests/tee-verifier/fixtures/synthetic-https-v2/snp.rs"]
mod snp;
pub(super) use snp::{messagepack, ReportCase, CHIP_ID, MEASUREMENT, NOW};

#[derive(Clone, Copy)]
pub(super) enum ManifestVersion {
    V1,
    V2,
}

pub(super) struct SyntheticSnp {
    pub root_der: Vec<u8>,
    pub leaf_der: Vec<u8>,
    pub private_key_der: Vec<u8>,
    pub spki_hash: [u8; 32],
}

impl SyntheticSnp {
    pub fn new() -> Self {
        Self::with_ips(&["8.8.8.8", "127.0.0.1", "::1"])
    }

    pub fn with_ips(ips: &[&str]) -> Self {
        Self::with_certificate(ips, 1975, 4096, true)
    }

    pub fn with_certificate(
        ips: &[&str],
        first_year: i32,
        last_year: i32,
        server_auth: bool,
    ) -> Self {
        let mut root = CertificateParams::new(Vec::new()).unwrap();
        root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let root_key = KeyPair::generate().unwrap();
        let root = root.self_signed(&root_key).unwrap();
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut parameters =
            CertificateParams::new(ips.iter().map(|ip| (*ip).to_owned()).collect::<Vec<_>>())
                .unwrap();
        parameters.not_before = rcgen::date_time_ymd(first_year, 1, 1);
        parameters.not_after = rcgen::date_time_ymd(last_year, 1, 1);
        parameters.extended_key_usages = vec![if server_auth {
            rcgen::ExtendedKeyUsagePurpose::ServerAuth
        } else {
            rcgen::ExtendedKeyUsagePurpose::ClientAuth
        }];
        parameters.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let leaf = parameters.signed_by(&leaf_key, &root, &root_key).unwrap();
        Self {
            root_der: root.der().to_vec(),
            leaf_der: leaf.der().to_vec(),
            private_key_der: leaf_key.serialize_der(),
            spki_hash: Sha256::digest(leaf_key.public_key_der()).into(),
        }
    }

    pub fn server_config(&self) -> rustls::ServerConfig {
        self.server_config_for(Arc::new(rustls::server::NoClientAuth))
    }

    /// The same server for the clients that `clients` knows.
    pub fn server_config_for(
        &self,
        clients: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    ) -> rustls::ServerConfig {
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(clients)
        .with_single_cert(
            vec![self.leaf_der.clone().into()],
            PrivatePkcs8KeyDer::from(self.private_key_der.clone()).into(),
        )
        .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config
    }

    pub fn collateral(&self) -> Collateral {
        snp::collateral()
    }

    pub fn policy(&self, release_id: [u8; 32]) -> VerificationPolicy {
        snp::policy(release_id)
    }

    pub fn response(
        &self,
        nonce: [u8; 32],
        version: ManifestVersion,
        case: ReportCase,
    ) -> MinerAttestation {
        MinerAttestation {
            evidence: self.evidence(nonce, version, case),
            peer_certificate: self.leaf_der.clone(),
        }
    }

    pub fn evidence(
        &self,
        nonce: [u8; 32],
        version: ManifestVersion,
        case: ReportCase,
    ) -> EvidenceEnvelope {
        let mut manifest = json!({"kem":"11".repeat(32),"operator":null,
            "sign":"d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
            "tools":{"alpha":{"tls_spki_sha256":"44".repeat(32)}},"v":1});
        if matches!(version, ManifestVersion::V2) {
            manifest["v"] = json!(2);
            manifest["tls_spki_sha256"] = json!(hex::encode(self.spki_hash));
        }
        manifest.sort_all_objects();
        let manifest = serde_json::to_vec(&manifest).unwrap();
        self.evidence_with_manifest(nonce, manifest, case)
    }

    pub fn evidence_with_manifest(
        &self,
        nonce: [u8; 32],
        key_manifest: Vec<u8>,
        case: ReportCase,
    ) -> EvidenceEnvelope {
        snp::evidence(nonce, key_manifest, case)
    }
}

#[test]
fn synthetic_hierarchy_authenticates_its_binding_without_claiming_hardware() {
    assert_eq!(MEASUREMENT, [0x42; 48]);
    let fixture = SyntheticSnp::new();
    let evidence = fixture.evidence([0x5a; 32], ManifestVersion::V2, ReportCase::Good);
    let result = tee_miner_verifier::verify_attestation(
        &evidence,
        &fixture.collateral(),
        &fixture.policy([0x71; 32]),
        &tee_miner_verifier::VerificationContext {
            now_seconds: NOW,
            expected_nonce: evidence.nonce,
        },
    )
    .expect("complete synthetic signatures and authorized synthetic policy");
    assert_eq!(result.release_id, [0x71; 32]);
    assert_eq!(
        result.key_manifest_hash,
        <[u8; 32]>::from(Sha256::digest(&evidence.key_manifest))
    );
}
