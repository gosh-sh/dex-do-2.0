//! Synthetic VLEK-signed GOSH Sandbox daughter reports for tests; never hardware evidence.
//!
//! The reports are measured-UKI SNP reports constructed by `synthetic-https-v2/snp.rs` with the
//! caller's daughter REPORT_DATA, marked VLEK-signed and signed with the public synthetic scalar
//! that the synthetic VLEK of `synthetic-vlek` certifies. That root exists only in test code and in
//! the test trust policy below; it can never enter a release build.

use super::verifier;
use p384::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use serde_json::json;
use sha2::{Digest, Sha256, Sha384};

#[allow(dead_code, reason = "shared synthetic SNP report builder")]
#[path = "../tee-verifier/fixtures/synthetic-https-v2/snp.rs"]
mod snp;

pub const NOW: u64 = snp::NOW;
/// The `CSP_ID` of the synthetic VLEK certificate.
pub const CSP_ID: &str = "tee-test-csp";

fn snp_collateral() -> verifier::SnpCollateral {
    verifier::SnpCollateral {
        ark_der: include_bytes!("../tee-verifier/fixtures/synthetic-vlek/synthetic-ark.der")
            .to_vec(),
        intermediate_der: include_bytes!(
            "../tee-verifier/fixtures/synthetic-vlek/synthetic-asvk.der"
        )
        .to_vec(),
        vek_der: include_bytes!("../tee-verifier/fixtures/synthetic-vlek/synthetic-vlek.der")
            .to_vec(),
        crls_der: vec![include_bytes!(
            "../tee-verifier/fixtures/synthetic-vlek/synthetic-ark-crl.der"
        )
        .to_vec()],
    }
}

/// The core's collateral object (`TEE_Market.md` V10) of the synthetic VLEK chain.
pub fn collateral() -> Vec<u8> {
    serde_json::to_vec(&verifier::Collateral::Snp(snp_collateral())).unwrap()
}

/// The test trust policy: one VLEK platform row under the synthetic ARK, no release.
pub fn trust() -> verifier::VerificationPolicy {
    let mut policy = snp::policy([0; 32]);
    let row = &mut policy.snp.platforms[0];
    row.key_type = verifier::SnpKeyType::Vlek;
    row.ark_sha256 = Sha256::digest(&snp_collateral().ark_der).into();
    policy.snp.uki.clear();
    policy
}

/// The V10 SNP measurement object of `release`: the synthetic measured UKI.
pub fn measurements(release: [u8; 32]) -> Vec<u8> {
    serde_json::to_vec(&json!({"os_images": [], "uki": [{
        "release_id": hex::encode(release),
        "measurement": hex::encode(snp::MEASUREMENT),
        "guest_policy": 131072, "firmware_sha256": "81".repeat(32),
        "vcpus": 1, "vcpu_type": "EPYC-Genoa", "guest_features": 0}]}))
    .unwrap()
}

/// The VLEK-signed measured-UKI `VersionedAttestation` that binds `report_data`.
pub fn attestation(report_data: &[u8; 64]) -> Vec<u8> {
    let mut report = snp::report(report_data, snp::ReportCase::Good);
    report[0x48] = 1 << 2;
    let signature: Signature = SigningKey::from_slice(&[0x73; 48])
        .unwrap()
        .sign_prehash(&Sha384::digest(&report[..0x2a0]))
        .unwrap();
    let signature = signature.to_bytes();
    report[0x2a0..0x2a0 + 72].fill(0);
    report[0x2e8..0x2e8 + 72].fill(0);
    for (offset, scalar) in [(0x2a0, &signature[..48]), (0x2e8, &signature[48..])] {
        for (index, byte) in scalar.iter().rev().enumerate() {
            report[offset + index] = *byte;
        }
    }
    snp::messagepack(&json!({"version": 1,
        "platform": {"kind": "sev-snp", "data": {"report": report, "cert_chain": [], "mr_config": "{}"}},
        "stack": {"kind": "uki", "data": {"report_data": report_data.to_vec()}}}))
}

/// The core's collateral object of the synthetic VCEK chain (the module route, GOSH Sandbox §3).
#[allow(dead_code, reason = "the module-route tests")]
pub fn vcek_collateral() -> Vec<u8> {
    serde_json::to_vec(&snp::collateral()).unwrap()
}

/// The test trust policy of the synthetic VCEK chain: one VCEK platform row, no release.
#[allow(dead_code, reason = "the module-route tests")]
pub fn vcek_trust() -> verifier::VerificationPolicy {
    let mut policy = snp::policy([0; 32]);
    policy.snp.uki.clear();
    policy
}

/// T §22 `hw_identity` of the synthetic chip: SHA-256 of its `CHIP_ID`.
#[allow(dead_code, reason = "the module-route tests")]
pub fn hw_identity() -> [u8; 32] {
    Sha256::digest(snp::CHIP_ID).into()
}

/// The VCEK-signed measured-UKI `VersionedAttestation` that binds `report_data`.
#[allow(dead_code, reason = "the module-route tests")]
pub fn vcek_attestation(report_data: &[u8; 64]) -> Vec<u8> {
    let report = snp::report(report_data, snp::ReportCase::Good);
    snp::messagepack(&json!({"version": 1,
        "platform": {"kind": "sev-snp", "data": {"report": report, "cert_chain": [], "mr_config": "{}"}},
        "stack": {"kind": "uki", "data": {"report_data": report_data.to_vec()}}}))
}

/// A VCEK-signed measured-UKI attestation of `report_data` whose report signature does not
/// verify.
#[allow(dead_code, reason = "the daughter attestation tests")]
pub fn vcek_attestation_with_invalid_signature(report_data: &[u8; 64]) -> Vec<u8> {
    let report = snp::report(report_data, snp::ReportCase::InvalidSignature);
    snp::messagepack(&json!({"version": 1,
        "platform": {"kind": "sev-snp", "data": {"report": report, "cert_chain": [], "mr_config": "{}"}},
        "stack": {"kind": "uki", "data": {"report_data": report_data.to_vec()}}}))
}

/// A VCEK-signed SNP dstack (not UKI) attestation of `report_data`, with the accepted dstack
/// launch and configuration of the miner fixture.
#[allow(dead_code, reason = "the daughter attestation tests")]
pub fn vcek_dstack_attestation(report_data: &[u8; 64]) -> Vec<u8> {
    let report = snp::report(report_data, snp::ReportCase::DstackReleaseRejected);
    let source = snp::launch_source();
    snp::messagepack(&json!({"version": 1,
        "platform": {"kind": "sev-snp", "data": {"report": report, "cert_chain": [],
            "mr_config": source.platform.data.mr_config}},
        "stack": {"kind": "dstack", "data": {"report_data": report_data.to_vec(),
            "runtime_events": [], "config": source.stack.data.config}}}))
}
