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
        "../../../tests/tee-verifier/fixtures/synthetic-https-v2/manifest_v2_vectors.json"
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
    signed_by_vlek(vcek_evidence())
}

fn signed_by_vlek(mut evidence: EvidenceEnvelope) -> EvidenceEnvelope {
    use p384::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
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

/// T section 20.3: every check of section 20.2 applies to a VLEK report too. The authenticated
/// chain and `CSP_ID` give no way around the binding, the measurement or the TCB floor.
#[test]
fn a_vlek_report_passes_every_check_of_an_ordinary_report() {
    let (nonce, manifest) = nonce_and_manifest();
    let report = |case| signed_by_vlek(synthetic::evidence(nonce, manifest.clone(), case));
    let verify = |evidence: &EvidenceEnvelope, policy: &VerificationPolicy| {
        let (collateral, context) = (vlek_collateral(), context(nonce));
        let raw = verify_attestation_with_csp_id(evidence, &collateral, policy, &context);
        let prepared =
            prepare_collateral(evidence, &collateral, policy, synthetic::NOW).expect("the chain");
        let cached = verify_attestation_cached_with_csp_id(
            evidence,
            &prepared.cache,
            &prepared.cache_hash,
            policy,
            &context,
        );
        let raw = raw.map(|(tee, _)| tee.release_id);
        assert_eq!(cached.map(|(tee, _)| tee.release_id), raw);
        raw
    };
    let policy = vlek_policy();
    assert_eq!(verify(&vlek_evidence(), &policy), Ok(RELEASE));
    assert_eq!(
        verify(&report(synthetic::ReportCase::WrongNonce), &policy),
        Err(verifier::VerifyError::InvalidBinding)
    );
    let mut other_manifest = vlek_evidence();
    other_manifest.key_manifest = {
        let mut value: Value = serde_json::from_slice(&manifest).unwrap();
        value["kem"] = "6d".repeat(32).into();
        serde_json::to_vec(&value).unwrap()
    };
    assert_eq!(
        verify(&other_manifest, &policy),
        Err(verifier::VerifyError::InvalidBinding)
    );
    assert_eq!(
        verify(&report(synthetic::ReportCase::OtherMeasurement), &policy),
        Err(verifier::VerifyError::MeasurementRejected)
    );
    let mut floor = vlek_policy();
    floor.snp.platforms[0].min_reported_tcb.microcode = 2;
    assert_eq!(
        verify(&vlek_evidence(), &floor),
        Err(verifier::VerifyError::PolicyRejected)
    );
}

/// GOSH Sandbox §4, T section 20.2: a collateral member that is no DER certificate or CRL is
/// refused, never a panic, and none is optional.
#[test]
fn a_collateral_member_that_is_no_der_is_refused() {
    let (nonce, _) = nonce_and_manifest();
    let Collateral::Snp(good) = vlek_collateral() else {
        unreachable!()
    };
    let verify = |collateral: SnpCollateral| {
        let mut policy = vlek_policy();
        // The root is pinned by its hash: pin what is offered, so that only its form is wrong.
        policy.snp.platforms[0].ark_sha256 = Sha256::digest(&collateral.ark_der).into();
        let collateral = Collateral::Snp(collateral);
        let evidence = vlek_evidence();
        assert_eq!(
            prepare_collateral(&evidence, &collateral, &policy, synthetic::NOW).is_ok(),
            verify_attestation(&evidence, &collateral, &policy, &context(nonce)).is_ok()
        );
        verify_attestation(&evidence, &collateral, &policy, &context(nonce)).map(|t| t.release_id)
    };
    assert_eq!(verify(good.clone()), Ok(RELEASE));
    for member in 0..4 {
        for form in 0..4 {
            let mut collateral = good.clone();
            let bytes = match member {
                0 => &mut collateral.ark_der,
                1 => &mut collateral.intermediate_der,
                2 => &mut collateral.vek_der,
                _ => &mut collateral.crls_der[0],
            };
            match form {
                0 => *bytes = b"no certificate".to_vec(),
                1 => bytes.truncate(bytes.len() - 1),
                2 => bytes.push(0),
                _ => bytes.clear(),
            }
            assert!(verify(collateral).is_err(), "member {member}, form {form}");
        }
    }
    let mut none = good;
    none.crls_der.clear();
    assert!(verify(none).is_err());
}

/// `TEE_Market.md` V5: the `CSP_ID` is that of the authenticated certificate. The
/// envelope has no member for one, so a caller cannot write its own beside it.
#[test]
fn v5_a_csp_id_written_into_the_envelope_is_refused() {
    for evidence in [vlek_evidence(), vcek_evidence()] {
        let good = serde_json::to_value(&evidence).unwrap();
        let read: EvidenceEnvelope = serde_json::from_value(good.clone()).unwrap();
        assert_eq!(read.nonce, evidence.nonce);
        for value in ["another-csp", CSP_ID] {
            let mut written = good.clone();
            written["csp_id"] = value.into();
            assert!(serde_json::from_value::<EvidenceEnvelope>(written).is_err());
        }
    }
}

/// Technical specification section 20.2, SNP: `DEBUG` and the migration agent are forbidden, every
/// other bit of `POLICY` is the recorded one, and the report comes from VMPL 0.
#[test]
fn t20_2_every_bit_of_the_guest_policy_and_the_vmpl_are_the_recorded_ones() {
    let (nonce, _) = nonce_and_manifest();
    let verify = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut evidence = vcek_evidence();
        let mut document: Value = rmp_serde::from_slice(&evidence.attestation).unwrap();
        let stored = &mut document["platform"]["data"]["report"];
        let mut report: Vec<u8> = serde_json::from_value(stored.take()).unwrap();
        change(&mut report);
        *stored = Value::from(report);
        evidence.attestation = synthetic::messagepack(&document);
        let evidence = signed_by_vlek(evidence);
        verify_attestation(
            &evidence,
            &vlek_collateral(),
            &vlek_policy(),
            &context(nonce),
        )
        .map(|tee| tee.release_id)
    };
    let rejected = Err(verifier::VerifyError::PolicyRejected);
    assert_eq!(verify(&|_| {}), Ok(RELEASE));
    // Bit 17 is reserved and always one: the parser of the SEV library reads it as one. The bits
    // from 26 on are reserved and zero: it does not read a report that has one of them.
    let unread = Err(verifier::VerifyError::InvalidSnpEvidence);
    for bit in (0..64).filter(|bit| *bit != 17) {
        let changed = verify(&|report| report[8 + bit / 8] ^= 1 << (bit % 8));
        let expected = if bit < 26 { &rejected } else { &unread };
        assert_eq!(&changed, expected, "POLICY bit {bit}");
    }
    for vmpl in 1..4 {
        assert_eq!(
            verify(&|report| report[0x30] = vmpl),
            rejected,
            "VMPL {vmpl}"
        );
    }
}

/// `TEE_Market.md` V1, V4: each certificate of the SNP chain is there and belongs to this chain.
#[test]
fn v4_a_certificate_taken_out_or_put_in_from_another_chain_is_refused() {
    let (nonce, _) = nonce_and_manifest();
    let genuine = include_bytes!("../../../tests/tee-verifier/fixtures/sev8/ark_milan.der");
    let Collateral::Snp(vlek) = vlek_collateral() else {
        unreachable!()
    };
    let Collateral::Snp(vcek) = synthetic::collateral() else {
        unreachable!()
    };
    assert_ne!(vlek.intermediate_der, vcek.intermediate_der);
    // As in the policy of a release, a row for each kind of the key.
    let mut policy = vlek_policy();
    policy
        .snp
        .platforms
        .extend(synthetic::policy(RELEASE).snp.platforms);
    for (evidence, own, other) in [
        (vlek_evidence(), &vlek, &vcek),
        (vcek_evidence(), &vcek, &vlek),
    ] {
        let verify = |ark: &[u8], intermediate: &[u8], vek: &[u8]| {
            let collateral = Collateral::Snp(SnpCollateral {
                ark_der: ark.to_vec(),
                intermediate_der: intermediate.to_vec(),
                vek_der: vek.to_vec(),
                crls_der: own.crls_der.clone(),
            });
            let whole = verify_attestation(&evidence, &collateral, &policy, &context(nonce));
            let stored = prepare_collateral(&evidence, &collateral, &policy, synthetic::NOW);
            assert_eq!(stored.err(), whole.as_ref().err().copied());
            whole.map(|tee| tee.release_id)
        };
        let (ark, middle, vek) = (&own.ark_der, &own.intermediate_der, &own.vek_der);
        assert_eq!(verify(ark, middle, vek), Ok(RELEASE));
        for (name, refused) in [
            ("no ARK", verify(&[], middle, vek)),
            ("no ASK or ASVK", verify(ark, &[], vek)),
            ("no VCEK or VLEK", verify(ark, middle, &[])),
            ("another ARK", verify(genuine, middle, vek)),
            (
                "another ASK or ASVK",
                verify(ark, &other.intermediate_der, vek),
            ),
            ("another VCEK or VLEK", verify(ark, middle, &other.vek_der)),
            (
                "the other chain",
                verify(ark, &other.intermediate_der, &other.vek_der),
            ),
        ] {
            assert_eq!(
                refused,
                Err(verifier::VerifyError::InvalidSnpEvidence),
                "{name}"
            );
        }
    }
}
