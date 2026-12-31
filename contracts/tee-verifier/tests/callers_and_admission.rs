//! V2, V3, V5: a challenge and a report come only from an account's own message, and a repeated
//! `admit` replaces what a release proves.
mod support;
use avm_contract_sdk::EventValue;

use serde_json::{json, Value};
use support::*;

/// A report of this platform for the challenge `nonce` of `WALLET`, with its `admit`.
fn sample(nonce: [u8; 32]) -> (Value, Value) {
    #[cfg(feature = "snp")]
    return (
        json!({"release_id":hex::encode(RELEASE),"measurements":snp_measurements(),"csp_ids":[],"module":false}),
        snp_verify(nonce, synthetic::ReportCase::Good),
    );
    #[cfg(feature = "tdx")]
    let sample = tdx_fixture(nonce);
    #[cfg(feature = "nitro")]
    let sample = nitro_fixture(nonce, WALLET);
    #[cfg(any(feature = "tdx", feature = "nitro"))]
    (sample["admit"].clone(), sample["verify"].clone())
}

/// The external input `frame` with the call fee attached to its `body`.
fn paid(mut frame: Vec<u8>, body: &[u8]) -> Vec<u8> {
    // The signature of 64 bytes and eight bytes of the input follow the body.
    let at = frame.len() - 8 - 64 - body.len() - 16;
    assert_eq!(frame[at..at + 16], [0; 16]);
    frame[at..at + 16].copy_from_slice(&10_000_000u128.to_le_bytes());
    frame
}

/// V3, V5: an external message and a callback give no caller address. Neither issues a challenge
/// nor uses one, and the same call of the account itself is accepted after them.
#[test]
fn v3_v5_an_external_message_and_a_callback_never_use_a_challenge() {
    let mut f = Fixture::new();
    let nonce = f.challenge(WALLET, 0);
    let (admit, verify) = sample(nonce);
    assert_eq!(f.call(store(), "tee.admit", &admit).status_code, 0);
    for (name, value) in [("tee.verify", &verify), ("tee.challenge", &json!({}))] {
        let body = abi(&json_bytes(value).unwrap());
        let external = external_frame(&f.state, WALLET, method(name), &body);
        // SNP/TDX determine whether the caller is an internal account before
        // applying the tariff; Nitro retains its existing call ordering.
        let unauthorized = if cfg!(feature = "nitro") { 1007 } else { 1001 };
        refused(&invoke(&external, false), unauthorized);
        refused(&invoke(&paid(external, &body), false), 1001);
        // A genuine internal caller still owes the approved fee; the
        // refusal may neither consume the challenge nor emit an effect.
        let before = f.state.clone();
        for fee in [0, tee_verifier_contract::CALL_FEE - 1] {
            refused(&f.raw_paying(WALLET, name, &body, fee), 1007);
        }
        assert_eq!(f.state, before);
        let callback = callback_frame(&f.state, WALLET, name, 0, &body);
        let output = invoke(&callback, false);
        if cfg!(feature = "nitro") {
            // V12 only accepts native callbacks for its own notification handlers.
            refused(&output, 1002);
        } else {
            refused(&output, 1001);
        }
        let before = f.state.clone();
        assert_eq!(f.call(WALLET, name, value).status_code, 0);
        assert_ne!(f.state, before);
    }
}

/// V4: collateral preparation already follows the same caller-before-fee
/// ordering in SNP and TDX, regardless of attached value.
#[cfg(any(feature = "snp", feature = "tdx"))]
#[test]
fn v4_preparation_classifies_the_caller_before_charging() {
    let mut f = Fixture::new();
    let name = "tee.prepare_collateral";
    let body = abi(&json_bytes(&preparation().unwrap()).unwrap());
    let before = f.state.clone();
    let external = external_frame(&before, WALLET, method(name), &body);
    refused(&invoke(&external, false), 1001);
    refused(&invoke(&paid(external, &body), false), 1001);
    for fee in [0, tee_verifier_contract::CALL_FEE - 1] {
        refused(&f.raw_paying(WALLET, name, &body, fee), 1007);
    }
    assert_eq!(f.state, before);
}

/// V2: after a second `admit` with another measurement the old measurement proves nothing.
#[cfg(feature = "snp")]
#[test]
fn v2_a_second_admit_replaces_the_measurement() {
    let mut f = Fixture::new();
    let mut other = snp_measurements();
    other["uki"][0]["measurement"] = json!("43".repeat(48));
    for (counter, (measurements, code)) in [
        (snp_measurements(), 0),
        (other, 1210),
        (snp_measurements(), 0),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(f.admit(RELEASE, measurements, vec![]).status_code, 0);
        let nonce = f.challenge(WALLET, counter as u64);
        let body = snp_verify(nonce, synthetic::ReportCase::Good);
        let output = f.call(WALLET, "tee.verify", &body);
        result(&output, WALLET, code);
        assert_eq!(output.outbound_intents.len(), usize::from(code == 0));
    }
}

/// V2, V10: after a second `admit` without the provider's `csp_id` a VLEK report has no evidence.
#[cfg(feature = "snp")]
#[test]
fn v2_a_second_admit_replaces_the_csp_ids() {
    let mut f = Fixture::new();
    for (counter, (csp_ids, evidence)) in [
        (vec!["tee-test-csp"], "vlek"),
        (vec![], "none"),
        (vec!["another-test-csp"], "none"),
        (vec!["tee-test-csp"], "vlek"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(f.admit(RELEASE, snp_measurements(), csp_ids).status_code, 0);
        let nonce = f.challenge(WALLET, counter as u64);
        let output = f.call(WALLET, "tee.verify", &vlek_verify(nonce));
        result(&output, WALLET, 0);
        assert_eq!(
            routed(&output, "tee.verified", WALLET)["evidence"],
            evidence
        );
    }
}

/// The two times in the header of the state: behind its length, the schema, the owner, the package
/// ids and the lock byte.
fn stored_times(state: &[u8]) -> [u32; 2] {
    let at = 40 + 64 + package_ids().len() + 1;
    [at, at + 4].map(|at| u32::from_le_bytes(state[at..at + 4].try_into().unwrap()))
}

#[test]
fn v11_the_state_starts_with_600_and_86400_and_only_the_multisig_changes_them() {
    let mut f = Fixture::new();
    assert_eq!(stored_times(&f.state), [600, 86_400]);
    let times = json!({"challenge_s":300,"registration_s":7200});
    for sender in [store(), OTHER] {
        refused(&f.call(sender, "tee.set_times", &times), 1001);
        assert_eq!(stored_times(&f.state), [600, 86_400]);
    }
    let output = f.call(OWNER, "tee.set_times", &times);
    assert_eq!(stored_times(&f.state), [300, 7200]);
    assert_eq!(output.event_intents.len(), 1);
    assert_eq!(output.event_intents[0].event_name, "tee.verifier.times");
    assert!(output.outbound_intents.is_empty());

    for (challenge_s, registration_s) in [
        (json!(0), json!(1)),
        (json!(1), json!(0)),
        (json!(4_294_967_296u64), json!(1)),
        (json!("300"), json!(7200)),
    ] {
        let times = json!({"challenge_s":challenge_s,"registration_s":registration_s});
        refused(&f.call(OWNER, "tee.set_times", &times), 1002);
        assert_eq!(stored_times(&f.state), [300, 7200], "{times}");
    }
    for time in [1, u32::MAX] {
        let times = json!({"challenge_s":time,"registration_s":time});
        assert_eq!(f.call(OWNER, "tee.set_times", &times).status_code, 0);
        assert_eq!(stored_times(&f.state), [time, time]);
    }
}

#[cfg(feature = "snp")]
#[test]
fn v5_a_vcek_report_is_no_vlek_evidence_and_a_vlek_with_a_wrong_signature_is_refused() {
    let mut f = Fixture::new();
    let admitted = f.admit(RELEASE, snp_measurements(), vec!["tee-test-csp"]);
    assert_eq!(admitted.status_code, 0);

    let nonce = f.challenge(WALLET, 0);
    let body = snp_verify(nonce, synthetic::ReportCase::Good);
    let output = f.call(WALLET, "tee.verify", &body);
    result(&output, WALLET, 0);
    assert_eq!(routed(&output, "tee.verified", WALLET)["evidence"], "none");

    let nonce = f.challenge(WALLET, 1);
    let mut body = vlek_verify(nonce);
    let attestation = hex::decode(body["evidence"]["attestation"].as_str().unwrap()).unwrap();
    let mut document: Value = rmp_serde::from_slice(&attestation).unwrap();
    let byte = &mut document["platform"]["data"]["report"][0x2a0];
    *byte = json!(byte.as_u64().unwrap() ^ 1);
    body["evidence"]["attestation"] = json!(hex::encode(messagepack(&document)));
    let output = f.call(WALLET, "tee.verify", &body);
    result(&output, WALLET, 1208);
    assert!(output.outbound_intents.is_empty());
}

#[cfg(feature = "snp")]
#[test]
fn v4_an_entry_of_an_hour_and_one_of_thirty_days_cost_the_same() {
    let body = preparation().unwrap();
    let raw = abi(&json_bytes(&body).unwrap());
    let evidence = serde_json::from_value(body["evidence"].clone()).unwrap();
    let name = "tee.prepare_collateral";
    let price = tee_market_api::VERIFIER_PREPARE_VALUE;
    assert_eq!(
        (price, tee_verifier_contract::CALL_FEE),
        (100_000_000_000, 10_000_000)
    );
    let ends = tee_miner_verifier::prepare_collateral(
        &evidence,
        &synthetic::collateral(),
        &policy(),
        u64::from(NOW),
    )
    .unwrap()
    .collateral_expires_at;
    for lifetime in [3_600, 30 * 86_400] {
        let mut f = Fixture::new();
        f.now = u32::try_from(ends - lifetime).unwrap();
        refused(&f.raw_paying(WALLET, name, &raw, price - 1), 1007);
        for paid in [price, 10_000_000] {
            let output = f.raw_paying(WALLET, name, &raw, paid);
            assert_eq!(output.status_code, 0);
            let fields = common::testing::fields(&output.event_intents[0]);
            let expires_at = fields.iter().find(|field| field.0 == "expires_at").unwrap();
            assert_eq!(expires_at.1, ends.to_le_bytes(), "{lifetime}");
            assert!(output.outbound_intents.is_empty(), "nothing goes back");
        }
        let stored = f.state.clone();
        refused(&f.raw_paying(WALLET, name, &raw, 9_999_999), 1007);
        assert_eq!(f.raw_paying(OTHER, name, &raw, 10_000_000).status_code, 0);
        assert_eq!(f.state, stored);
    }
}

#[test]
fn v5_a_submitter_cannot_name_the_hardware_himself() {
    let mut f = Fixture::new();
    let nonce = f.challenge(WALLET, 0);
    let (admit, verify) = sample(nonce);
    assert_eq!(f.call(store(), "tee.admit", &admit).status_code, 0);
    for pointer in ["", "/evidence", "/collateral", "/binding"] {
        let mut changed = verify.clone();
        changed.pointer_mut(pointer).unwrap()["hw_identity"] = json!({"kind":"nitro"});
        let output = f.call(WALLET, "tee.verify", &changed);
        assert_eq!(output.status_code, 1002, "{pointer}");
        refused(&output, 1002);
    }
    assert_eq!(f.call(WALLET, "tee.verify", &verify).status_code, 0);
}

/// Row "the released ids of all calls": the retired call #6, and the calls of the other platforms.
#[test]
fn v10_a_retired_id_and_a_call_of_another_platform_are_malformed_everywhere() {
    let mut f = Fixture::new();
    f.challenge(WALLET, 0);
    let other = if cfg!(feature = "nitro") {
        "tee.prepare_collateral"
    } else {
        "tee.deploy_answer_v2"
    };
    let saved = f.state.clone();
    for name in ["tee.check_deploy_cert", "tee.deploy_answer", other] {
        for sender in [WALLET, OWNER, store()] {
            let output = f.call(sender, name, &json!({}));
            assert_eq!(output.status_code, 1002, "{name}");
            refused(&output, 1002);
            assert_eq!(f.state, saved, "{name}");
        }
    }
}

#[test]
fn the_two_lifetimes_are_published_together_or_left_alone() {
    for patch in [false, true] {
        let mut f = Fixture::new();
        f.patch = patch;
        assert_eq!(stored_times(&f.state), [600, 86400]);
        for (c, r) in [(300, 7200), (1, 1), (u32::MAX, u32::MAX)] {
            let body = json!({"challenge_s":c,"registration_s":r});
            let before = f.state.clone();
            for caller in [store(), OTHER] {
                refused(&f.call(caller, "tee.set_times", &body), 1001);
                assert_eq!(before, f.state);
            }
            let out = f.call(OWNER, "tee.set_times", &body);
            assert_eq!(stored_times(&f.state), [c, r]);
            assert_eq!(out.event_intents.len(), 1);
            event(
                &out,
                "tee.verifier.times",
                vec![
                    ("challenge_s", EventValue::U64(c.into())),
                    ("registration_s", EventValue::U64(r.into())),
                ],
            );
            let current = f.state.clone();
            for bad in [json!(0), json!("1"), json!(4294967296u64)] {
                for field in ["challenge_s", "registration_s"] {
                    let mut wrong = body.clone();
                    wrong[field] = bad.clone();
                    refused(&f.call(OWNER, "tee.set_times", &wrong), 1002);
                    assert_eq!(current, f.state);
                }
            }
        }
    }
}

#[test]
fn admission_keeps_the_owner_and_only_stores_the_platforms_own_release() {
    let mut f = Fixture::new();
    assert_eq!(&f.state[40..104], address_bytes(OWNER));
    let (good, _) = sample([0; 32]);
    let fresh = f.state.clone();
    for fake in lookalikes(store()) {
        refused(&f.call(fake, "tee.admit", &good), 1001);
        assert_eq!(fresh, f.state);
    }
    let mut cases = Vec::new();
    let mut wrong = good.clone();
    wrong["module"] = json!(1);
    cases.push(wrong);
    let mut foreign = good.clone();
    if cfg!(feature = "snp") {
        foreign["measurements"]["pcr0"] = json!(["55".repeat(48)]);
    } else {
        foreign["measurements"]["uki"] = json!([]);
    }
    cases.push(foreign);
    if !cfg!(feature = "snp") {
        let mut wrong = good.clone();
        wrong["csp_ids"] = json!(["provider"]);
        cases.push(wrong);
    }
    for body in cases {
        refused(&f.call(store(), "tee.admit", &body), 1002);
        assert_eq!(fresh, f.state);
    }
    assert_eq!(f.call(store(), "tee.admit", &good).status_code, 0);
    let (begin, end) = admission_records(&f.state);
    let id = hex::decode(good["release_id"].as_str().unwrap()).unwrap();
    assert_eq!(&f.state[begin..begin + 32], id);
    assert!(end > begin + 32);
    let stored = f.state.clone();
    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("measurements");
    refused(&f.call(store(), "tee.admit", &missing), 1002);
    assert_eq!(stored, f.state);
}
