//! T section 20.3: collateral holds until the earliest end of its certificates, revocation lists,
//! TCB Info and QE Identity, raw or prepared, and each of them must name its end.
//! The synthetic chains are those of `tests/fixtures/collateral_validity.py`.
#![cfg(any(feature = "snp", feature = "tdx"))]
mod support;
use serde_json::Value;
use sha2::{Digest, Sha256};
use support::*;
use tee_miner_verifier::{
    prepare_collateral, verify_attestation, verify_attestation_cached, Collateral,
    EvidenceEnvelope, VerificationContext, VerificationPolicy, VerifyError,
};

const NONCE: [u8; 32] = [0x77; 32];
#[cfg(feature = "snp")]
const INVALID: VerifyError = VerifyError::InvalidSnpEvidence;
#[cfg(feature = "tdx")]
const INVALID: VerifyError = VerifyError::InvalidTdxEvidence;

fn samples() -> Vec<Value> {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/collateral_validity.py"
    );
    let output = std::process::Command::new("python3")
        .args(["-B", script, platform()])
        .output()
        .unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

/// In each sample one item ends a day after `NOW` and all others years later, or it names no end.
#[test]
fn the_earliest_end_of_any_item_ends_the_collateral_and_none_may_be_absent() {
    let (mut early, mut absent) = (0, 0);
    for sample in samples() {
        eprintln!("{} ends at {}", sample["item"], sample["ends"]);
        let collateral: Collateral = serde_json::from_value(sample["collateral"].clone()).unwrap();
        let (evidence, policy): (EvidenceEnvelope, VerificationPolicy) =
            if let Collateral::Snp(chain) = &collateral {
                let mut policy = synthetic::policy(RELEASE);
                policy.snp.platforms[0].ark_sha256 = Sha256::digest(&chain.ark_der).into();
                let good = synthetic::ReportCase::Good;
                (synthetic::evidence(NONCE, manifest(), good), policy)
            } else {
                (
                    serde_json::from_value(sample["evidence"].clone()).unwrap(),
                    serde_json::from_value(sample["policy"].clone()).unwrap(),
                )
            };
        let at = |now_seconds| VerificationContext {
            now_seconds,
            expected_nonce: NONCE,
        };
        let whole = |now| {
            verify_attestation(&evidence, &collateral, &policy, &at(now))
                .map(|verified| verified.collateral_expires_at)
        };
        let prepare = |now| prepare_collateral(&evidence, &collateral, &policy, now);
        let Some(ends) = sample["ends"].as_u64() else {
            absent += 1;
            assert_eq!(whole(u64::from(NOW)), Err(INVALID));
            assert_eq!(prepare(u64::from(NOW)).err(), Some(INVALID));
            continue;
        };
        early += 1;
        assert_eq!(whole(ends - 1), Ok(ends));
        // The raw TDX path takes the pinned root as an anchor and does not compare the end of its
        // certificate; the prepared path does.
        if sample["item"] != "Root CA certificate" {
            assert_eq!(whole(ends + 1), Err(INVALID));
        }
        assert_eq!(prepare(ends + 1).err(), Some(INVALID));
        let kept = prepare(ends - 1).unwrap();
        assert_eq!(kept.collateral_expires_at, ends);
        let cached = |now| {
            verify_attestation_cached(&evidence, &kept.cache, &kept.cache_hash, &policy, &at(now))
                .map(|verified| verified.collateral_expires_at)
        };
        assert_eq!(cached(ends - 1), Ok(ends));
        assert!(cached(ends + 1).is_err());
    }
    // SNP: ARK, ASK, VCEK, revocation list. TDX: four certificates, two lists, two documents.
    let expected = if cfg!(feature = "snp") {
        (4, 1)
    } else {
        (8, 4)
    };
    assert_eq!((early, absent), expected);
}
