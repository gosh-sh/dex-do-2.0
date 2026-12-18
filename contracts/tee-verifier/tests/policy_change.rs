//! K4 and V4 through the verifier contract entry points at chain time.
#![cfg(all(feature = "snp", feature = "test-policy"))]

mod support;

use avm_contract_sdk::EventValue;
use serde_json::{json, Value};
use support::*;
use tee_miner_verifier::{prepare_collateral, PreparedCollateral, VerificationPolicy};

fn changed() -> VerificationPolicy {
    serde_json::from_slice(include_bytes!("fixtures/synthetic_policy_b.json")).unwrap()
}

fn prepare(policy: &VerificationPolicy, now: u64) -> PreparedCollateral {
    let body = preparation().unwrap();
    prepare_collateral(
        &serde_json::from_value(body["evidence"].clone()).unwrap(),
        &synthetic::collateral(),
        policy,
        now,
    )
    .unwrap()
}

fn stored_collateral(f: &mut Fixture, expected: &PreparedCollateral) {
    event(
        &f.call(OTHER, "tee.prepare_collateral", &preparation().unwrap()),
        "tee.collateral",
        vec![
            ("caller", EventValue::Data(address_bytes(OTHER))),
            ("cache_key", EventValue::Data(expected.cache_hash.to_vec())),
            (
                "expires_at",
                EventValue::U64(expected.collateral_expires_at),
            ),
        ],
    );
}

fn cached(nonce: [u8; 32], key: [u8; 32]) -> Value {
    let mut body = snp_verify(nonce, synthetic::ReportCase::Good);
    body.as_object_mut().unwrap().remove("collateral");
    body["cache_key"] = json!(hex::encode(key));
    body
}

#[test]
fn k4_the_previous_rule_applies_before_effective_at_and_the_changed_rule_from_it() {
    let mut f = Fixture::new();
    assert_eq!(f.admit(RELEASE, snp_measurements(), vec![]).status_code, 0);
    for (counter, now, code) in [(0, SNP_CRITICAL_AT - 1, 0), (1, SNP_CRITICAL_AT, 1209)] {
        f.now = now.try_into().unwrap();
        let nonce = f.challenge(WALLET, counter);
        let body = snp_verify(nonce, synthetic::ReportCase::Good);
        result(&f.call(WALLET, "tee.verify", &body), WALLET, code);
    }
}

#[test]
fn v4_policy_hash_changes_at_effective_at() {
    let before = prepare(&policy(), SNP_CRITICAL_AT - 1);
    let after = prepare(&changed(), SNP_CRITICAL_AT);
    assert_ne!(before.cache_hash, after.cache_hash);
    assert!(before.collateral_expires_at > SNP_CRITICAL_AT);

    let mut f = Fixture::new();
    assert_eq!(f.admit(RELEASE, snp_measurements(), vec![]).status_code, 0);
    f.now = (SNP_CRITICAL_AT - 1).try_into().unwrap();
    stored_collateral(&mut f, &before);
    let nonce = f.challenge(WALLET, 0);
    let old = cached(nonce, before.cache_hash);
    result(&f.call(WALLET, "tee.verify", &old), WALLET, 0);

    f.now = SNP_CRITICAL_AT.try_into().unwrap();
    stored_collateral(&mut f, &after);
    for (counter, key, code) in [(1, before.cache_hash, 1204), (2, after.cache_hash, 1209)] {
        let nonce = f.challenge(WALLET, counter);
        let body = cached(nonce, key);
        result(&f.call(WALLET, "tee.verify", &body), WALLET, code);
    }
}
