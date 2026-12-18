//! Frozen tests for the core side of the VLEK path (`TEE_Market.md` V5 and V10,
//! technical section 20.3): "For a VLEK report the core returns the
//! authenticated `CSP_ID` beside `VerifiedTee`, and the verifier contract
//! decides `vlek` against `admitted[release_id].csp_ids`"; `VerifiedTee`
//! carries no `CSP_ID`.
//!
//! The implementer must provide exactly this API, keeping every existing
//! signature unchanged:
//!
//! ```text
//! pub fn verify_attestation_with_csp_id(
//!     &EvidenceEnvelope, &Collateral, &VerificationPolicy, &VerificationContext,
//! ) -> Result<(VerifiedTee, Option<String>), VerifyError>;
//! pub fn verify_attestation_cached_with_csp_id(
//!     &EvidenceEnvelope, &[u8], &[u8; 32], &VerificationPolicy, &VerificationContext,
//! ) -> Result<(VerifiedTee, Option<String>), VerifyError>;
//! ```
//!
//! Each returns the same `VerifiedTee` as `verify_attestation` /
//! `verify_attestation_cached`, with `Some(CSP_ID)` for a report signed with
//! an authenticated VLEK and `None` otherwise.
//!
//! There is no genuine VLEK report bound to a miner nonce and manifest (the
//! genuine Milan VLEK report of `fixtures/trustee` is masked and outside its
//! validity), so the VLEK report here is signed under the synthetic test root
//! of `fixtures/synthetic-vlek`. That root exists only in test code and in this
//! test's own policy; it can never enter a release build.
#![cfg(feature = "snp")]

use serde_json::Value;
use sha2::{Digest, Sha256, Sha384};
use tee_miner_verifier as verifier;
use tee_miner_verifier::{
    prepare_collateral, verify_attestation, verify_attestation_cached,
    verify_attestation_cached_with_csp_id, verify_attestation_with_csp_id, Collateral,
    EvidenceEnvelope, HardwareIdentity, SnpCollateral, SnpKeyType, VerificationContext,
    VerificationPolicy,
};

#[allow(dead_code, reason = "shared synthetic SNP report builder")]
#[path = "../../../tests/tee-verifier/fixtures/synthetic-https-v2/snp.rs"]
mod synthetic;

const RELEASE: [u8; 32] = [0x71; 32];
const CSP_ID: &str = "tee-test-csp";

fn vlek_collateral() -> Collateral {
    Collateral::Snp(SnpCollateral {
        ark_der: include_bytes!(
            "../../../tests/tee-verifier/fixtures/synthetic-vlek/synthetic-ark.der"
        )
        .to_vec(),
        intermediate_der: include_bytes!(
            "../../../tests/tee-verifier/fixtures/synthetic-vlek/synthetic-asvk.der"
        )
        .to_vec(),
        vek_der: include_bytes!(
            "../../../tests/tee-verifier/fixtures/synthetic-vlek/synthetic-vlek.der"
        )
        .to_vec(),
        crls_der: vec![include_bytes!(
            "../../../tests/tee-verifier/fixtures/synthetic-vlek/synthetic-ark-crl.der"
        )
        .to_vec()],
    })
}

fn vlek_policy() -> VerificationPolicy {
    let mut policy = synthetic::policy(RELEASE);
    let Collateral::Snp(collateral) = vlek_collateral() else {
        unreachable!()
    };
    policy.snp.platforms[0].key_type = SnpKeyType::Vlek;
    policy.snp.platforms[0].ark_sha256 = Sha256::digest(&collateral.ark_der).into();
    policy
}

fn nonce_and_manifest() -> ([u8; 32], Vec<u8>) {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/binding_vectors.json"
    ))
    .unwrap();
    let case = &vectors["cases"][0];
    let nonce = hex::decode(case["nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    (
        nonce,
        case["manifest"].as_str().unwrap().as_bytes().to_vec(),
    )
}

fn context(nonce: [u8; 32]) -> VerificationContext {
    VerificationContext {
        now_seconds: synthetic::NOW,
        expected_nonce: nonce,
    }
}

fn vcek_evidence() -> EvidenceEnvelope {
    let (nonce, manifest) = nonce_and_manifest();
    synthetic::evidence(nonce, manifest, synthetic::ReportCase::Good)
}

/// The synthetic report with `SIGNING_KEY = 1` (VLEK), signed again with the
/// public synthetic scalar that the synthetic VLEK certifies.
fn vlek_evidence() -> EvidenceEnvelope {
    use p384::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
    let mut evidence = vcek_evidence();
    let mut document: Value = rmp_serde::from_slice(&evidence.attestation).unwrap();
    let mut report: Vec<u8> = document["platform"]["data"]["report"]
        .as_array()
        .unwrap()
        .iter()
        .map(|byte| u8::try_from(byte.as_u64().unwrap()).unwrap())
        .collect();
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
    document["platform"]["data"]["report"] = Value::from(report);
    evidence.attestation = synthetic::messagepack(&document);
    evidence
}

/// Supporting positive (passes today): the core authenticates the synthetic
/// ARK -> ASVK -> VLEK path and reports the key type VLEK.
#[test]
fn synthetic_vlek_report_is_authenticated_under_ark_asvk_vlek() {
    let (nonce, _) = nonce_and_manifest();
    let tee = verify_attestation(
        &vlek_evidence(),
        &vlek_collateral(),
        &vlek_policy(),
        &context(nonce),
    )
    .expect("synthetic VLEK chain, CRL, report and binding");
    assert_eq!(tee.release_id, RELEASE);
    assert_eq!(
        tee.hw_identity,
        HardwareIdentity::Snp {
            chip_id: synthetic::CHIP_ID,
            key_type: SnpKeyType::Vlek,
        }
    );
}

/// V10 / T section 20.3: a VLEK report gives its authenticated `CSP_ID` beside an
/// unchanged `VerifiedTee`.
#[test]
fn v10_vlek_report_returns_its_csp_id_beside_the_unchanged_verified_tee() {
    let (nonce, _) = nonce_and_manifest();
    let (evidence, collateral, policy) = (vlek_evidence(), vlek_collateral(), vlek_policy());
    let plain = verify_attestation(&evidence, &collateral, &policy, &context(nonce)).unwrap();
    let (tee, csp_id) =
        verify_attestation_with_csp_id(&evidence, &collateral, &policy, &context(nonce)).unwrap();
    assert_eq!(tee, plain);
    assert_eq!(csp_id.as_deref(), Some(CSP_ID));
}

/// V10 with `cache_key` (V5 `collateral | cache_key`): the cached path returns
/// the same `CSP_ID` beside the same `VerifiedTee`.
#[test]
fn v10_cached_vlek_report_returns_its_csp_id_beside_the_unchanged_verified_tee() {
    let (nonce, _) = nonce_and_manifest();
    let (evidence, policy) = (vlek_evidence(), vlek_policy());
    let prepared =
        prepare_collateral(&evidence, &vlek_collateral(), &policy, synthetic::NOW).unwrap();
    let plain = verify_attestation_cached(
        &evidence,
        &prepared.cache,
        &prepared.cache_hash,
        &policy,
        &context(nonce),
    )
    .unwrap();
    let (tee, csp_id) = verify_attestation_cached_with_csp_id(
        &evidence,
        &prepared.cache,
        &prepared.cache_hash,
        &policy,
        &context(nonce),
    )
    .unwrap();
    assert_eq!(tee, plain);
    assert_eq!(csp_id.as_deref(), Some(CSP_ID));
}

/// T section 20.3: "VCEK-signed SNP reports keep the `DeployCert` path": a VCEK report
/// returns no `CSP_ID`.
#[test]
fn v10_vcek_report_returns_no_csp_id() {
    let (nonce, _) = nonce_and_manifest();
    let (evidence, collateral) = (vcek_evidence(), synthetic::collateral());
    let policy = synthetic::policy(RELEASE);
    let plain = verify_attestation(&evidence, &collateral, &policy, &context(nonce)).unwrap();
    let (tee, csp_id) =
        verify_attestation_with_csp_id(&evidence, &collateral, &policy, &context(nonce)).unwrap();
    assert_eq!(tee, plain);
    assert_eq!(csp_id, None);
    let _: &verifier::VerifiedTee = &tee;
}
