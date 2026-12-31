//! Technical specification sections 20.2 and 22.4, SNP: a report of version 3 or later belongs to
//! the product that its CPUID names, which is also the product of its certificate.
//! The reports are signed under the synthetic Genoa hierarchy, never by hardware.
#![cfg(feature = "snp")]

use p384::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use tee_miner_verifier as verifier;
use verifier::{
    prepare_collateral, verify_attestation, verify_attestation_cached, EvidenceEnvelope,
    SnpProduct, VerificationContext, VerificationPolicy, VerifyError,
};

#[allow(dead_code, reason = "shared synthetic SNP report builder")]
#[path = "../../../tests/tee-verifier/fixtures/synthetic-https-v2/snp.rs"]
mod synthetic;

const RELEASE: [u8; 32] = [0x71; 32];
const NONCE: [u8; 32] = [0x55; 32];
const MANIFEST: &str = r#"{"kem":"0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20","operator":null,"sign":"d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737","tls_spki_sha256":"4444444444444444444444444444444444444444444444444444444444444444","tools":{},"v":2}"#;
/// CPUID family and model of three products.
const GENOA: [u8; 2] = [0x19, 0x11];
const MILAN: [u8; 2] = [0x19, 0x01];
const TURIN: [u8; 2] = [0x1a, 0x02];

/// One row of each product under the same root, which differ in nothing else that a report of the
/// Genoa certificate shows.
fn policy() -> VerificationPolicy {
    let mut policy = synthetic::policy(RELEASE);
    policy.snp.platforms[0].allowed_report_versions = vec![5];
    let mut milan = policy.snp.platforms[0].clone();
    milan.product = SnpProduct::Milan;
    let mut turin = milan.clone();
    turin.product = SnpProduct::Turin;
    turin.min_reported_tcb.fmc = Some(0);
    turin.up_to_date_tcb.as_mut().unwrap().fmc = Some(0);
    policy.snp.platforms.extend([milan, turin]);
    policy
}

/// The passing synthetic report as a version 5 report of the processor `cpuid`, signed again with
/// the public scalar that the synthetic Genoa VCEK certifies.
fn evidence(cpuid: [u8; 2]) -> EvidenceEnvelope {
    let mut evidence = synthetic::evidence(NONCE, MANIFEST.into(), synthetic::ReportCase::Good);
    let mut document: Value = rmp_serde::from_slice(&evidence.attestation).unwrap();
    let stored = &mut document["platform"]["data"]["report"];
    let mut report: Vec<u8> = serde_json::from_value(stored.take()).unwrap();
    report[0] = 5;
    report[0x188..0x18a].copy_from_slice(&cpuid);
    let signature: Signature = SigningKey::from_slice(&[0x73; 48])
        .unwrap()
        .sign_prehash(&Sha384::digest(&report[..0x2a0]))
        .unwrap();
    let signature = signature.to_bytes();
    for (offset, scalar) in [(0x2a0, &signature[..48]), (0x2e8, &signature[48..])] {
        for (index, byte) in scalar.iter().rev().enumerate() {
            report[offset + index] = *byte;
        }
    }
    *stored = json!(report);
    evidence.attestation = synthetic::messagepack(&document);
    evidence
}

/// Every product has a row under the same root, yet none admits the report: its certificate is not
/// the one of its processor. `InvalidSnpEvidence` alone lets the right one be looked up.
#[test]
fn a_report_of_another_product_than_its_certificate_matches_no_row() {
    let (policy, collateral) = (policy(), synthetic::collateral());
    let context = VerificationContext {
        now_seconds: synthetic::NOW,
        expected_nonce: NONCE,
    };
    let prepared =
        prepare_collateral(&evidence(GENOA), &collateral, &policy, synthetic::NOW).unwrap();
    for (cpuid, expected) in [
        (GENOA, None),
        (MILAN, Some(VerifyError::InvalidSnpEvidence)),
        (TURIN, Some(VerifyError::InvalidSnpEvidence)),
    ] {
        let evidence = evidence(cpuid);
        let whole = verify_attestation(&evidence, &collateral, &policy, &context);
        assert_eq!(whole.err(), expected, "CPUID {cpuid:x?}");
        let cached = verify_attestation_cached(
            &evidence,
            &prepared.cache,
            &prepared.cache_hash,
            &policy,
            &context,
        );
        assert_eq!(cached.err(), expected, "cached, CPUID {cpuid:x?}");
    }
}
