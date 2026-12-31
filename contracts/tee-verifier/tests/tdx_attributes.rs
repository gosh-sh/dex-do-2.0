//! Technical section 20.2 for TDX through the market verifier contract: the TD
//! attributes, the Intel-signed TDX module identity, a zero MR_SERVICE_TD in a
//! quote v5 TD 1.5 report, and the
//! `tcbEvaluationDataNumber` minimum of the TCB Info and of the QE Identity
//! each on its own. The synthetic quotes are signed by the test-only chain of
//! `tests/fixtures/tdx_fixture.py`.
#![cfg(feature = "tdx")]
mod support;
use serde_json::{json, Value};
use support::*;
use tee_miner_verifier::VerifyError;
use tee_miner_verifier_avm::contract_status;

/// Offsets in the signed quote: the 48-byte header, then the TD report.
const MR_SIGNER_SEAM: usize = 48 + 64;
const SEAM_ATTRIBUTES: usize = 48 + 112;
const TD_ATTRIBUTES: usize = 48 + 120;
/// In a quote v5 the 6-byte body descriptor precedes the TD 1.5 report, whose
/// TD10 part (584 bytes) is followed by TEE_TCB_SVN2 (16) and MR_SERVICE_TD.
const MR_SERVICE_TD: usize = 48 + 6 + 584 + 16;

/// Admits the fixture's release, verifies a quote made with `extra` and
/// checks the code the contract recorded for the caller's challenge.
fn verifies_with(case: &str, extra: Value, code: u64) {
    let mut f = Fixture::new();
    let nonce = f.challenge(WALLET, 0);
    let sample = tdx_fixture_with(nonce, extra);
    assert_eq!(
        f.call(store(), "tee.admit", &sample["admit"]).status_code,
        0
    );
    let output = f.call(WALLET, "tee.verify", &sample["verify"]);
    eprintln!("case: {case}, expected code {code}");
    result(&output, WALLET, code);
}

/// `[offset, hex]` that flips bit `bit` of the 64-bit TD attributes.
fn td_attribute(bit: usize) -> Value {
    json!([TD_ATTRIBUTES + bit / 8, hex::encode([1u8 << (bit % 8)])])
}

#[test]
fn t20_2_debug_profiling_reserved_migration_sept_ve_and_service_td_attributes_are_refused() {
    let invalid = u64::from(contract_status(VerifyError::InvalidTdxEvidence));
    assert_eq!(invalid, 1207);
    // DEBUG (bit 0), profiling (bits 4 to 6), reserved bits (1 to 3, 7 to 15,
    // 23 to 26, 32 to 61), SERVTD_EXT (17), migration (29), and SEPT_VE_DISABLE
    // (28), which the admitted quote sets, so the flip clears it.
    for (name, bit) in [
        ("debug", 0),
        ("profiling", 4),
        ("profiling", 6),
        ("reserved", 1),
        ("reserved", 7),
        ("reserved", 23),
        ("reserved", 32),
        ("reserved", 61),
        ("service td", 17),
        ("sept_ve_disable clear", 28),
        ("migration", 29),
    ] {
        verifies_with(
            &format!("{name} (bit {bit})"),
            json!({"report_xor": [td_attribute(bit)]}),
            invalid,
        );
    }
}

#[test]
fn t20_2_mr_signer_seam_and_seam_attributes_must_match_the_signed_module_identity() {
    let invalid = u64::from(contract_status(VerifyError::InvalidTdxEvidence));
    assert_eq!(invalid, 1207);
    for (name, offset) in [
        ("MR_SIGNER_SEAM", MR_SIGNER_SEAM),
        ("MR_SIGNER_SEAM last byte", MR_SIGNER_SEAM + 47),
        ("SEAMATTRIBUTES", SEAM_ATTRIBUTES),
        ("SEAMATTRIBUTES last byte", SEAM_ATTRIBUTES + 7),
    ] {
        verifies_with(name, json!({"report_xor": [[offset, "01"]]}), invalid);
    }
}

/// The signed identity's attribute mask decides which SEAMATTRIBUTES bits must match it. The quote
/// has none set; bit 0 of the identity is the only one that the second mask leaves out.
#[test]
fn t20_2_seam_attributes_match_the_signed_identity_under_its_attribute_mask() {
    let invalid = u64::from(contract_status(VerifyError::InvalidTdxEvidence));
    assert_eq!(invalid, 1207);
    for (attributes, mask, code) in [
        ("0100000000000000", "ffffffffffffffff", invalid),
        ("0100000000000000", "feffffffffffffff", 0),
        ("0200000000000000", "feffffffffffffff", invalid),
    ] {
        let mut f = Fixture::new();
        let nonce = hex::encode(f.challenge(WALLET, 0));
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/tdx_module_identity.py"
        );
        let output = std::process::Command::new("python3")
            .args(["-B", script, &nonce, attributes, mask])
            .output()
            .unwrap();
        assert!(output.status.success());
        let sample: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            f.call(store(), "tee.admit", &sample["admit"]).status_code,
            0
        );
        let output = f.call(WALLET, "tee.verify", &sample["verify"]);
        eprintln!("attributes {attributes}, mask {mask}, expected code {code}");
        result(&output, WALLET, code);
    }
}

#[test]
fn t20_2_tcb_info_and_qe_identity_each_meet_the_tcb_evaluation_minimum() {
    // The fixed test policy's minimum is 17.
    let rejected = u64::from(contract_status(VerifyError::PolicyRejected));
    assert_eq!(rejected, 1209);
    for (tcb_info, qe_identity, expected) in [
        (18, 18, 0),
        (17, 17, 0),
        (18, 16, rejected),
        (16, 18, rejected),
    ] {
        verifies_with(
            &format!("tcb_info {tcb_info}, qe_identity {qe_identity}"),
            json!({"tcb_evaluation": {"tcb_info": tcb_info, "qe_identity": qe_identity}}),
            expected,
        );
    }
}

#[test]
fn t20_2_a_td15_quote_v5_is_admitted_only_with_a_zero_mr_service_td() {
    let invalid = u64::from(contract_status(VerifyError::InvalidTdxEvidence));
    assert_eq!(invalid, 1207);
    verifies_with("TD 1.5, zero MR_SERVICE_TD", json!({"td15": true}), 0);
    for (name, offset) in [
        ("MR_SERVICE_TD", MR_SERVICE_TD),
        ("MR_SERVICE_TD last byte", MR_SERVICE_TD + 47),
    ] {
        verifies_with(
            name,
            json!({"td15": true, "report_xor": [[offset, "01"]]}),
            invalid,
        );
    }
}
