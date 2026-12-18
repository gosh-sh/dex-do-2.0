//! Frozen tests for the collateral cache key of `TEE_Market.md` V4:
//! `prepare_collateral` stores the authenticated collateral under
//! `cache_key = SHA-256(policy_hash || collateral_hash)`, and the same collateral
//! again stores nothing new; `policy_hash` is the hash of the code-fixed policy
//! without the admitted releases. `PreparedCollateral::cache_hash` is the key a
//! verifier contract stores the entry under. The collateral is the genuine AMD
//! Milan specimen of `cache_preparation_call.json`.
#![cfg(feature = "snp")]

use serde_json::Value;
use sha2::{Digest, Sha256};
use tee_miner_verifier::{
    prepare_collateral, CollateralPreparationCall, PreparedCollateral, TcbRule,
};

const NOW: u64 = 1_793_318_400;
const LATER: u64 = NOW + 3_600;

fn specimen() -> CollateralPreparationCall {
    serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/cache_preparation_call.json"
    ))
    .unwrap()
}

fn prepare(call: &CollateralPreparationCall, now_seconds: u64) -> PreparedCollateral {
    prepare_collateral(
        &call.submission.evidence,
        &call.submission.collateral,
        &call.policy,
        now_seconds,
    )
    .expect("genuine manufacturer collateral")
}

/// V4: "the same collateral again stores nothing new": a later preparation of
/// the same collateral under the same policy yields the same key.
#[test]
fn v4_same_collateral_prepared_later_has_the_same_cache_key() {
    let call = specimen();
    let first = prepare(&call, NOW);
    let again = prepare(&call, LATER);
    assert_eq!(
        hex::encode(again.cache_hash),
        hex::encode(first.cache_hash),
        "V4: the key must not depend on the preparation time (verified_at)"
    );
    assert_eq!(again.collateral_expires_at, first.collateral_expires_at);
}

/// V4: the key depends on the policy: the same collateral under another policy
/// is another entry.
#[test]
fn v4_another_policy_gives_another_cache_key() {
    let call = specimen();
    let mut other = call.clone();
    other.policy.tcb.rules.push(TcbRule {
        status: tee_miner_verifier::GovernedTcbStatus::SWHardeningNeeded,
        allowed_advisory_ids: Vec::new(),
        valid_until_seconds: None,
    });
    assert_ne!(
        prepare(&call, NOW).cache_hash,
        prepare(&other, NOW).cache_hash
    );
}

/// V4: `policy_hash` excludes the admitted releases, so the same collateral
/// under the same code-fixed policy with another admitted release list (none,
/// or one more release) keeps the same key.
#[test]
fn v4_admitted_releases_do_not_change_the_cache_key() {
    let call = specimen();
    let key = prepare(&call, NOW).cache_hash;
    let mut none = call.clone();
    none.policy.releases.clear();
    let mut more = call.clone();
    let mut extra = call.policy.releases[0].clone();
    extra.release_id = [0x5a; 32];
    more.policy.releases.push(extra);
    for (label, other) in [("no releases", none), ("one more release", more)] {
        assert_eq!(
            hex::encode(prepare(&other, NOW).cache_hash),
            hex::encode(key),
            "V4: {label} must not change the cache key"
        );
    }
}

fn domain_hash(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(bytes);
    hash.finalize().into()
}

/// V4: `cache_key = SHA-256(policy_hash || collateral_hash)`, where
/// `policy_hash` is the core's domain-separated SHA-256 of the canonical JSON of
/// the code-fixed policy with `releases` and `snp.uki` empty, and
/// `collateral_hash` the core's domain-separated SHA-256 of the collateral.
/// Both parts are computed here and checked against the independent Python
/// vectors of `cache_vectors.py`.
#[test]
fn v4_cache_key_is_sha256_of_policy_hash_and_collateral_hash() {
    let call = specimen();
    let mut fixed = call.policy.clone();
    fixed.releases.clear();
    fixed.snp.uki.clear();
    let policy_hash = domain_hash(
        b"TEE_MINER_VERIFIER_POLICY_V1\0",
        &serde_json::to_vec(&fixed).unwrap(),
    );
    let collateral_hash = domain_hash(
        b"TEE_MINER_VERIFIER_COLLATERAL_INPUT_V1\0",
        &serde_json::to_vec(&call.submission.collateral).unwrap(),
    );
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/cache_hash_vectors.json"
    ))
    .unwrap();
    assert_eq!(
        hex::encode(policy_hash),
        vectors["policy_hash"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(collateral_hash),
        vectors["collateral_hash"].as_str().unwrap()
    );
    let mut key = Sha256::new();
    key.update(policy_hash);
    key.update(collateral_hash);
    let expected: [u8; 32] = key.finalize().into();
    assert_eq!(
        hex::encode(prepare(&call, NOW).cache_hash),
        hex::encode(expected),
        "V4: the cache key is SHA-256(policy_hash || collateral_hash)"
    );
}
