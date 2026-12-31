//! Black-box acceptance of market V1-V12 through the pinned SDK boundary.
mod support;
use avm_contract_sdk::{AccountAddress, EventValue};
use serde_json::json;
use support::*;

#[test]
fn v11_initial_times_and_exact_external_event() {
    let output = invoke(&deployment(&package_ids()), true);
    state(&output);
    event(
        &output,
        "tee.verifier.times",
        vec![
            ("challenge_s", EventValue::U64(600)),
            ("registration_s", EventValue::U64(86400)),
        ],
    );
    assert!(output.outbound_intents.is_empty());
}

#[test]
fn v3_challenges_use_the_exact_domain_counter_caller_and_contract() {
    let mut f = Fixture::new();
    let first = f.challenge(WALLET, 0);
    let second = f.challenge(OTHER, 1);
    let third = f.challenge(WALLET, 2);
    assert_ne!(first, second);
    assert_ne!(first, third);
}

#[test]
fn v2_only_the_k1_code_store_admits() {
    let mut f = Fixture::new();
    let body = json!({"release_id":hex::encode(RELEASE),"measurements":measurements(),"csp_ids":[],"module":false});
    refused(&f.call(WALLET, "tee.admit", &body), 1001);
    refused(&f.call(OWNER, "tee.admit", &body), 1001);
    assert_eq!(f.call(store(), "tee.admit", &body).status_code, 0);
}

#[test]
fn k1_catalog_id_participates_in_the_code_store_address() {
    let mut init = package_ids();
    init[320..352].fill(0x51);
    let salt = b"code_store";
    let account = blake3::hash(
        &[
            b"AVM_ACCOUNT_ID\0\0".as_slice(),
            &init[64..96],
            &DAPP,
            &(salt.len() as u16).to_le_bytes(),
            salt,
            blake3::hash(&init).as_bytes(),
        ]
        .concat(),
    );
    let extended_store = AccountAddress {
        dapp_id: DAPP,
        account_id: *account.as_bytes(),
    };
    let mut f = Fixture {
        state: state(&invoke(&deployment(&init), true)),
        now: NOW,
        patch: true,
    };
    assert_eq!(&f.state[36..40], b"TVS3");
    let body = json!({"release_id":hex::encode(RELEASE),"measurements":measurements(),"csp_ids":[],"module":false});
    refused(&f.call(store(), "tee.admit", &body), 1001);
    assert_eq!(f.call(extended_store, "tee.admit", &body).status_code, 0);
    assert_eq!(&f.state[36..40], b"TVS3");
    f.challenge(WALLET, 0);
    let mut missing_catalog = package_ids();
    missing_catalog[320..352].fill(0);
    refused(&invoke(&deployment(&missing_catalog), true), 1002);
}

/// M G9; V2, V11 and K4: a method that names its sender accepts only the complete address.
/// The authorized `account_id` in another DApp, another `account_id` in the authorized DApp,
/// and external messages under any key are refused with `1001` and no effects.
#[test]
fn g9_owner_methods_refuse_other_dapps_other_accounts_and_external_keys() {
    let mut f = Fixture::new();
    let admit = json!({"release_id":hex::encode(RELEASE),"measurements":measurements(),"csp_ids":[],"module":false});
    assert_eq!(f.call(store(), "tee.admit", &admit).status_code, 0);
    for (name, authorized, body) in [
        ("tee.admit", store(), admit),
        (
            "tee.retire",
            store(),
            json!({"release_id":hex::encode(RELEASE),"retire_at":0}),
        ),
        (
            "tee.set_times",
            OWNER,
            json!({"challenge_s":7,"registration_s":11}),
        ),
        ("lock_code", OWNER, json!({})),
    ] {
        let body = abi(&json_bytes(&body).unwrap());
        let accepted = invoke(&frame(&f.state, authorized, name, &body, NOW, false), false);
        assert_eq!(accepted.status_code, 0, "{name}");
        for sender in [
            AccountAddress {
                dapp_id: [0x99; 32],
                account_id: authorized.account_id,
            },
            AccountAddress {
                dapp_id: authorized.dapp_id,
                account_id: [0x99; 32],
            },
        ] {
            let output = invoke(&frame(&f.state, sender, name, &body, NOW, false), false);
            refused(&output, 1001);
        }
        for key in [authorized, WALLET] {
            let output = invoke(&external_frame(&f.state, key, method(name), &body), false);
            refused(&output, 1001);
        }
    }
}

#[test]
fn v2_v10_admit_requires_a_boolean_module() {
    let mut f = Fixture::new();
    let good = json!({"release_id":hex::encode(RELEASE),"measurements":measurements(),"csp_ids":[],"module":true});
    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("module");
    refused(&f.call(store(), "tee.admit", &missing), 1002);
    for value in [
        json!(0),
        json!(1),
        json!("true"),
        json!(null),
        json!([true]),
    ] {
        let mut bad = good.clone();
        bad["module"] = value;
        refused(&f.call(store(), "tee.admit", &bad), 1002);
    }
    assert_eq!(f.call(store(), "tee.admit", &good).status_code, 0);
    let mut miner = good.clone();
    miner["module"] = json!(false);
    assert_eq!(f.call(store(), "tee.admit", &miner).status_code, 0);
}

#[test]
fn k4_policy_announce_is_retired_for_every_caller() {
    let mut f = Fixture::new();
    let before = f.state.clone();
    for caller in [OWNER, WALLET, store()] {
        let output = f.call(caller, "tee.policy_announce", &json!({}));
        assert_ne!(output.status_code, 0);
        assert!(output.event_intents.is_empty());
        assert!(output.outbound_intents.is_empty());
    }
    assert_eq!(f.state, before);
}

#[test]
fn v11_only_deploy_owner_sets_nonzero_u32_times() {
    let mut f = Fixture::new();
    let body = json!({"challenge_s":7,"registration_s":11});
    refused(&f.call(WALLET, "tee.set_times", &body), 1001);
    let output = f.call(OWNER, "tee.set_times", &body);
    event(
        &output,
        "tee.verifier.times",
        vec![
            ("challenge_s", EventValue::U64(7)),
            ("registration_s", EventValue::U64(11)),
        ],
    );
    // Each of them is at least 1.
    let least = json!({"challenge_s":1,"registration_s":1});
    event(
        &f.call(OWNER, "tee.set_times", &least),
        "tee.verifier.times",
        vec![
            ("challenge_s", EventValue::U64(1)),
            ("registration_s", EventValue::U64(1)),
        ],
    );
    for bad in [
        json!(0),
        json!(-1),
        json!(4294967296u64),
        json!(1.5),
        json!("1"),
        json!(null),
    ] {
        for name in ["challenge_s", "registration_s"] {
            let mut body = body.clone();
            body[name] = bad.clone();
            refused(&f.call(OWNER, "tee.set_times", &body), 1002);
        }
    }
}

#[test]
fn v11_maximum_u32_lifetimes_keep_u64_expiry_without_wrapping() {
    let mut f = Fixture::new();
    let output = f.call(
        OWNER,
        "tee.set_times",
        &json!({"challenge_s":u32::MAX,"registration_s":u32::MAX}),
    );
    event(
        &output,
        "tee.verifier.times",
        vec![
            ("challenge_s", EventValue::U64(u32::MAX as u64)),
            ("registration_s", EventValue::U64(u32::MAX as u64)),
        ],
    );
    let output = f.call(WALLET, "tee.challenge", &json!({}));
    event(
        &output,
        "tee.challenge",
        vec![
            ("caller", EventValue::Data(address_bytes(WALLET))),
            (
                "nonce",
                EventValue::Data(challenge_nonce(WALLET, 0).to_vec()),
            ),
            ("expires_at", EventValue::U64(NOW as u64 + u32::MAX as u64)),
        ],
    );
}

#[test]
fn v10_exact_json_and_abi_reject_missing_duplicate_unknown_or_trailing_data() {
    for name in ["tee.challenge", "receive"] {
        let mut f = Fixture::new();
        for raw in [
            b"{".as_slice(),
            br#"{"extra":0}"#,
            br#"{"a":1,"a":1}"#,
            b"[]",
            b"null",
            b"{} {}",
        ] {
            refused(&f.raw(WALLET, name, &abi(raw)), 1002);
        }
        let mut body = abi(b"{}");
        body.push(0);
        refused(&f.raw(WALLET, name, &body), 1002);
        refused(&f.raw(WALLET, name, b"{}"), 1002);
    }
    let mut f = Fixture::new();
    for raw in [
        br#"{}"#.as_slice(),
        br#"{"challenge_s":1}"#,
        br#"{"challenge_s":1,"extra":0,"registration_s":2}"#,
        br#"{"challenge_s":1,"challenge_s":2,"registration_s":2}"#,
    ] {
        refused(&f.raw(OWNER, "tee.set_times", &abi(raw)), 1002);
    }
}

#[test]
fn v1_policy_cannot_be_supplied_by_init_or_a_setter() {
    // K1: the init data is the package ids alone.
    let mut init = package_ids().to_vec();
    for len in [319, 320, 351] {
        refused(&invoke(&deployment(&init[..len]), true), 1002);
    }
    let mut explicit_root = init.clone();
    explicit_root.extend_from_slice(b"ROOT");
    explicit_root.extend_from_slice(&[0; 32]);
    refused(&invoke(&deployment(&explicit_root), true), 1002);
    init.push(0);
    refused(&invoke(&deployment(&init), true), 1002);
    refused(&invoke(&deployment(&abi(&package_ids())), true), 1002);
    refused(&invoke(&deployment(&[]), true), 1002);
    let mut f = Fixture::new();
    let saved = f.state.clone();
    for name in ["tee.set_policy", "tee.policy", "tee.initialize_policy"] {
        let output = f.call(OWNER, name, &json!({"policy":{"provider":{"level":"a"}}}));
        assert_ne!(output.status_code, 0);
        assert_eq!(f.state, saved);
    }
}

#[test]
fn v5_no_challenge_and_v10_input_cannot_supply_authority() {
    let mut f = Fixture::new();
    let body = nitro_fixture([0; 32], WALLET)["verify"].clone();
    let output = f.call(WALLET, "tee.verify", &body);
    refused(&output, 1101);
    f.challenge(WALLET, 0);
    for field in [
        "policy",
        "now_seconds",
        "expected_nonce",
        "signature_valid",
        "verified",
    ] {
        let mut changed = body.clone();
        changed[field] = json!(true);
        refused(&f.call(WALLET, "tee.verify", &changed), 1002);
    }
    // T section 20.1: nor does the sender declare a TCB level, in the call or in its evidence.
    for pointer in ["", "/evidence", "/collateral"] {
        for (field, claim) in [
            ("tcb_status", json!("UpToDate")),
            ("tcb", json!({"tcb_status":"UpToDate","snp":255})),
        ] {
            let mut changed = body.clone();
            changed.pointer_mut(pointer).unwrap()[field] = claim;
            refused(&f.call(WALLET, "tee.verify", &changed), 1002);
        }
    }
    assert_eq!(f.call(WALLET, "tee.verify", &body).status_code, 0);
}

#[cfg(not(feature = "nitro"))]
#[test]
fn v5_valid_foreign_platform_evidence_cannot_activate_or_forward_and_consumes_challenge() {
    let mut f = Fixture::new();
    let nonce = f.challenge(WALLET, 0);
    let sample = nitro_fixture(nonce, WALLET);
    let output = f.call(WALLET, "tee.verify", &sample["verify"]);
    result(&output, WALLET, 1203);
    assert_eq!(output.event_intents.len(), 1);
    assert!(output.outbound_intents.is_empty());
    refused(&f.call(WALLET, "tee.verify", &sample["verify"]), 1101);
}

#[test]
fn v10_platform_method_surface() {
    let mut f = Fixture::new();
    for name in ["tee.check_deploy_cert", "tee.deploy_answer"] {
        refused(&f.call(WALLET, name, &json!({})), 1002);
    }
    if cfg!(feature = "nitro") {
        assert_ne!(
            f.call(WALLET, "tee.prepare_collateral", &json!({}))
                .status_code,
            0
        );
    }
    assert_eq!(f.call(WALLET, "receive", &json!({})).status_code, 0);
}

#[cfg(feature = "snp")]
#[test]
fn v5_v6_snp_signed_positive_consumption_and_registration_expiry() {
    let mut f = Fixture::new();
    assert_eq!(f.admit(RELEASE, snp_measurements(), vec![]).status_code, 0);
    refused(
        &f.call(
            WALLET,
            "tee.verify",
            &snp_verify([0; 32], synthetic::ReportCase::Good),
        ),
        1101,
    );
    let nonce = f.challenge(WALLET, 0);
    let body = snp_verify(nonce, synthetic::ReportCase::Good);
    let output = f.call(WALLET, "tee.verify", &body);
    result(&output, WALLET, 0);
    let sent = routed(&output, "tee.verified", WALLET);
    let mut expected_policy = policy();
    expected_policy.snp.uki = synthetic::policy(RELEASE).snp.uki;
    let expected = tee_miner_verifier::verify_attestation(
        &serde_json::from_value(body["evidence"].clone()).unwrap(),
        &synthetic::collateral(),
        &expected_policy,
        &tee_miner_verifier::VerificationContext {
            now_seconds: NOW as u64,
            expected_nonce: nonce,
        },
    )
    .unwrap();
    verified_event(&output, WALLET, &expected, NOW as u64 + 86400);
    assert_eq!(
        sent["tee"],
        serde_json::to_value(expected).unwrap(),
        "every forwarded claim comes from the checked core result"
    );
    assert_eq!(sent["evidence"], "none");
    assert_eq!(sent["submitter"], address(WALLET));
    assert_eq!(sent["binding"], body["binding"]);
    assert_eq!(sent["expires_at"], NOW as u64 + 86400);
    assert_eq!(sent["nitro_epoch"], 0);
    assert_eq!(sent["tee"]["release_id"], hex::encode(RELEASE));
    assert_eq!(sent["tee"]["miner_pubkey"], body["binding"]["miner_pubkey"]);
    refused(&f.call(WALLET, "tee.verify", &body), 1101);
}

#[cfg(feature = "snp")]
#[test]
fn v2_v10_release_measurements_csp_and_hex_are_strict() {
    let mut f = Fixture::new();
    let good = json!({"release_id":hex::encode(RELEASE),"measurements":snp_measurements(),"csp_ids":["tee-test-csp"],"module":false});
    assert_eq!(f.call(store(), "tee.admit", &good).status_code, 0);
    for release in [
        "AB".repeat(32),
        "ab".repeat(31),
        "gg".repeat(32),
        format!("0x{}", "ab".repeat(32)),
    ] {
        let mut bad = good.clone();
        bad["release_id"] = json!(release);
        refused(&f.call(store(), "tee.admit", &bad), 1002);
    }
    let mut bad = good.clone();
    bad["measurements"]["uki"][0]["release_id"] = json!("cd".repeat(32));
    refused(&f.call(store(), "tee.admit", &bad), 1002);
    // V10: each entry carries the release of the call, the second one too.
    let mut two = good.clone();
    let mut second = good["measurements"]["uki"][0].clone();
    second["measurement"] = json!("43".repeat(48));
    two["measurements"]["uki"] = json!([good["measurements"]["uki"][0], second]);
    let mut bad = two.clone();
    bad["measurements"]["uki"][1]["release_id"] = json!("cd".repeat(32));
    refused(&f.call(store(), "tee.admit", &bad), 1002);
    assert_eq!(f.call(store(), "tee.admit", &two).status_code, 0);
    for measurements in [
        json!({"pcr0":["55".repeat(48)]}),
        json!([]),
        json!({"os_images":[],"uki":[],"extra":0}),
    ] {
        let mut bad = good.clone();
        bad["measurements"] = measurements;
        refused(&f.call(store(), "tee.admit", &bad), 1002);
    }
}

#[cfg(feature = "nitro")]
#[test]
fn v10_an_admitted_pcr0_is_48_bytes_in_lowercase_hex() {
    let mut f = Fixture::new();
    let good = json!({"release_id":hex::encode(RELEASE),"measurements":measurements(),"csp_ids":[],"module":true});
    assert_eq!(f.call(store(), "tee.admit", &good).status_code, 0);
    for pcr0 in [
        "55".repeat(47),
        "55".repeat(49),
        "AB".repeat(48),
        "gg".repeat(48),
    ] {
        let mut bad = good.clone();
        bad["measurements"]["pcr0"] = json!([pcr0]);
        refused(&f.call(store(), "tee.admit", &bad), 1002);
    }
}

#[cfg(feature = "snp")]
#[test]
fn v5_unadmitted_release_is_consumed_and_registration_is_collateral_bounded() {
    let mut f = Fixture::new();
    let nonce = f.challenge(WALLET, 0);
    let output = f.call(
        WALLET,
        "tee.verify",
        &snp_verify(nonce, synthetic::ReportCase::Good),
    );
    result(&output, WALLET, 1210);
    assert!(output.outbound_intents.is_empty());
    assert_eq!(f.admit(RELEASE, snp_measurements(), vec![]).status_code, 0);
    assert_eq!(
        f.call(
            OWNER,
            "tee.set_times",
            &json!({"challenge_s":600,"registration_s":4294967295u64})
        )
        .status_code,
        0
    );
    let nonce = f.challenge(WALLET, 1);
    let body = snp_verify(nonce, synthetic::ReportCase::Good);
    let evidence = serde_json::from_value(body["evidence"].clone()).unwrap();
    let mut policy = policy();
    let authorized = synthetic::policy(RELEASE);
    policy.snp.uki = authorized.snp.uki;
    let verified = tee_miner_verifier::verify_attestation(
        &evidence,
        &synthetic::collateral(),
        &policy,
        &tee_miner_verifier::VerificationContext {
            now_seconds: NOW as u64,
            expected_nonce: nonce,
        },
    )
    .unwrap();
    let output = f.call(WALLET, "tee.verify", &body);
    result(&output, WALLET, 0);
    assert_eq!(
        routed(&output, "tee.verified", WALLET)["expires_at"],
        verified.collateral_expires_at
    );
}

#[cfg(feature = "snp")]
#[test]
fn v7_full_challenges_refuse_only_challenge_and_expired_entries_are_collected() {
    let mut f = Fixture::patched();
    let capacity = near_full_challenges(&mut f);
    fill_last_challenges(&mut f, capacity);
    let charged = 4 + capacity * CHALLENGE_BYTES;
    let quota = partition_bytes(&f.state);
    assert!(
        charged <= quota && charged + CHALLENGE_BYTES > quota,
        "the count and challenge records fill their independent quota"
    );
    assert_eq!(
        f.admit(RELEASE, snp_measurements(), vec![]).status_code,
        0,
        "a full challenge set does not refuse admission"
    );
    let body = snp_verify([0x55; 32], synthetic::ReportCase::Good);
    assert_eq!(
        f.call(
            OTHER,
            "tee.prepare_collateral",
            &json!({"evidence":body["evidence"],"collateral":body["collateral"]})
        )
        .status_code,
        0,
        "full challenge set does not refuse collateral preparation"
    );
    assert_eq!(
        f.call(
            OWNER,
            "tee.set_times",
            &json!({"challenge_s":600,"registration_s":86400})
        )
        .status_code,
        0
    );
    f.now += 601;
    let output = f.call(WALLET, "tee.challenge", &json!({}));
    assert_eq!(output.status_code, 0);
    assert!(
        f.state.len() < 16_384,
        "expired challenges removed on write"
    );
}

#[cfg(feature = "tdx")]
#[test]
fn v4_tdx_requires_machine_pck_chain_and_refuses_mutated_collateral() {
    let mut f = Fixture::new();
    let good = tdx_preparation(0);
    let mut body = good.clone();
    body["collateral"]["data"]
        .as_object_mut()
        .unwrap()
        .remove("pck_certificate_chain");
    let output = f.call(WALLET, "tee.prepare_collateral", &body);
    assert_eq!(output.status_code, 1207);
    assert!(output.state_update.is_none());
    assert!(output.outbound_intents.is_empty());
    assert_eq!(
        f.call(WALLET, "tee.prepare_collateral", &good).status_code,
        0
    );
    let once = f.state.clone();
    assert_eq!(
        f.call(OTHER, "tee.prepare_collateral", &good).status_code,
        0
    );
    assert_eq!(f.state, once);
    let mut bad = good.clone();
    let chain = bad["collateral"]["data"]["pck_certificate_chain"]
        .as_str()
        .unwrap();
    bad["collateral"]["data"]["pck_certificate_chain"] = json!(chain.replacen('M', "N", 1));
    let output = f.call(WALLET, "tee.prepare_collateral", &bad);
    assert_eq!(output.status_code, 1207);
    assert_eq!(f.state, once);
}

#[cfg(feature = "snp")]
#[test]
fn v5_failed_core_verification_consumes_exact_caller_challenge() {
    for (case, code) in [
        (synthetic::ReportCase::WrongNonce, 1206u64),
        (synthetic::ReportCase::InvalidSignature, 1208),
        (synthetic::ReportCase::OtherMeasurement, 1210),
    ] {
        let mut f = Fixture::new();
        assert_eq!(f.admit(RELEASE, snp_measurements(), vec![]).status_code, 0);
        let nonce = f.challenge(WALLET, 0);
        f.challenge(OTHER, 1);
        let body = snp_verify(nonce, case);
        let output = f.call(WALLET, "tee.verify", &body);
        result(&output, WALLET, code);
        assert!(output.outbound_intents.is_empty());
        refused(&f.call(WALLET, "tee.verify", &body), 1101);
        let output = f.call(
            OTHER,
            "tee.verify",
            &snp_verify(challenge_nonce(OTHER, 1), synthetic::ReportCase::Good),
        );
        result(&output, OTHER, 0);
    }
}

#[cfg(feature = "snp")]
#[test]
fn v3_replacement_and_v11_changed_times_keep_existing_challenge_expiry() {
    let mut f = Fixture::new();
    assert_eq!(f.admit(RELEASE, snp_measurements(), vec![]).status_code, 0);
    f.challenge(WALLET, 0);
    let replacement = f.challenge(WALLET, 1);
    let old = snp_verify(challenge_nonce(WALLET, 0), synthetic::ReportCase::Good);
    result(&f.call(WALLET, "tee.verify", &old), WALLET, 1206);
    refused(
        &f.call(
            WALLET,
            "tee.verify",
            &snp_verify(replacement, synthetic::ReportCase::Good),
        ),
        1101,
    );
    f.challenge(WALLET, 2);
    assert_eq!(
        f.call(
            OWNER,
            "tee.set_times",
            &json!({"challenge_s":1,"registration_s":7})
        )
        .status_code,
        0
    );
    f.now += 2;
    let output = f.call(
        WALLET,
        "tee.verify",
        &snp_verify(challenge_nonce(WALLET, 2), synthetic::ReportCase::Good),
    );
    result(&output, WALLET, 0);
    assert_eq!(
        routed(&output, "tee.verified", WALLET)["expires_at"],
        f.now as u64 + 7
    );
    let output = f.call(WALLET, "tee.challenge", &json!({}));
    event(
        &output,
        "tee.challenge",
        vec![
            ("caller", EventValue::Data(address_bytes(WALLET))),
            (
                "nonce",
                EventValue::Data(challenge_nonce(WALLET, 3).to_vec()),
            ),
            ("expires_at", EventValue::U64(f.now as u64 + 1)),
        ],
    );
    f.now += 2;
    refused(
        &f.call(
            WALLET,
            "tee.verify",
            &snp_verify(challenge_nonce(WALLET, 3), synthetic::ReportCase::Good),
        ),
        1101,
    );
}

#[cfg(feature = "snp")]
#[test]
fn v4_cache_authenticates_independent_of_admission_and_reuses_key() {
    use sha2::{Digest, Sha256};
    let mut f = Fixture::new();
    let body = snp_verify([0x55; 32], synthetic::ReportCase::InvalidSignature);
    let prepared = json!({"evidence":body["evidence"],"collateral":body["collateral"]});
    let p = tee_miner_verifier::prepare_collateral(
        &serde_json::from_value(body["evidence"].clone()).unwrap(),
        &synthetic::collateral(),
        &policy(),
        NOW as u64,
    )
    .unwrap();
    let cache: serde_json::Value = serde_json::from_slice(&p.cache).unwrap();
    let mut hash = Sha256::new();
    hash.update(hex::decode(cache["policy_hash"].as_str().unwrap()).unwrap());
    hash.update(hex::decode(cache["collateral_hash"].as_str().unwrap()).unwrap());
    assert_eq!(p.cache_hash.as_slice(), hash.finalize().as_slice());
    let bytes = (tee_market_api::VERIFIER_CACHE_HEADER_BYTES + p.cache.len()) as u128;
    let seconds = u128::from(p.collateral_expires_at - u64::from(NOW));
    assert!(
        bytes * seconds > tee_market_api::VERIFIER_PREPARE_VALUE,
        "fixture must exceed the published fee under the former byte-second charge"
    );
    prepare_and_check_collateral_events(&mut f, &prepared, p.cache_hash, p.collateral_expires_at);
    assert_eq!(f.admit(RELEASE, snp_measurements(), vec![]).status_code, 0);
    let nonce = f.challenge(WALLET, 0);
    let mut cached = snp_verify(nonce, synthetic::ReportCase::Good);
    cached.as_object_mut().unwrap().remove("collateral");
    cached["cache_key"] = json!(hex::encode(p.cache_hash));
    result(&f.call(WALLET, "tee.verify", &cached), WALLET, 0);
}

#[cfg(feature = "snp")]
#[test]
fn v4_new_cache_entry_refuses_one_unit_below_prepare_value() {
    let mut f = Fixture::new();
    let body = snp_verify([0x55; 32], synthetic::ReportCase::Good);
    let prepared = tee_miner_verifier::prepare_collateral(
        &serde_json::from_value(body["evidence"].clone()).unwrap(),
        &synthetic::collateral(),
        &policy(),
        u64::from(NOW),
    )
    .unwrap();
    // At the last valid second, the former byte-second charge was below 100 SHELL.
    f.now = u32::try_from(prepared.collateral_expires_at - 1).unwrap();
    let call = json!({"evidence":body["evidence"],"collateral":body["collateral"]});
    let raw = abi(&json_bytes(&call).unwrap());
    let previous = f.state.clone();
    refused(
        &f.raw_paying(
            WALLET,
            "tee.prepare_collateral",
            &raw,
            tee_market_api::VERIFIER_PREPARE_VALUE - 1,
        ),
        1007,
    );
    assert_eq!(f.state, previous);
}

#[cfg(any(feature = "snp", feature = "tdx"))]
fn prepare_and_check_collateral_events(
    f: &mut Fixture,
    body: &serde_json::Value,
    cache_key: [u8; 32],
    expires_at: u64,
) {
    let check = |output: &avm_contract_sdk::MessageOutput, caller: Vec<u8>| {
        event(
            output,
            "tee.collateral",
            vec![
                ("caller", EventValue::Data(caller)),
                ("cache_key", EventValue::Data(cache_key.to_vec())),
                ("expires_at", EventValue::U64(expires_at)),
            ],
        );
        assert!(output.outbound_intents.is_empty());
        assert_eq!(output.event_intents.len(), 1);
        let emitted = &output.event_intents[0];
        assert_eq!(emitted.event_class, method("tee.collateral"));
        assert!(aggregate_bytes(emitted) <= 500);
    };
    let name = "tee.prepare_collateral";
    let raw = abi(&json_bytes(body).unwrap());
    let previous = f.state.clone();
    // A new entry costs more than the call's fee alone.
    refused(
        &f.raw_paying(OTHER, name, &raw, tee_verifier_contract::CALL_FEE),
        1007,
    );
    check(
        &f.raw_paying(OTHER, name, &raw, tee_market_api::VERIFIER_PREPARE_VALUE),
        address_bytes(OTHER),
    );
    assert_ne!(f.state, previous, "first preparation stores collateral");
    let stored = f.state.clone();
    // The same collateral stores nothing new and costs the fee only.
    refused(
        &f.raw_paying(WALLET, name, &raw, tee_verifier_contract::CALL_FEE - 1),
        1007,
    );
    check(
        &f.raw_paying(WALLET, name, &raw, tee_verifier_contract::CALL_FEE),
        address_bytes(WALLET),
    );
    // G6: the verifier keeps the surplus of the fixed payment: `check` finds no message that returns it.
    check(
        &f.raw_paying(WALLET, name, &raw, tee_market_api::VERIFIER_PREPARE_VALUE),
        address_bytes(WALLET),
    );
    assert_eq!(f.state, stored, "same collateral stores nothing new");
    // An external message brings no SHELL, so it cannot prepare.
    let frame = external_frame(&stored, WALLET, method(name), &raw);
    refused(&invoke(&frame, false), 1001);
}

/// V5: "An unknown or expired `cache_key` gives `malformed` and leaves the challenge
/// unconsumed." A key the contract never stored, and the key of a stored entry whose collateral
/// has expired, are refused with `1002` and change nothing; the same challenge is still open.
#[cfg(feature = "snp")]
#[test]
fn v5_unknown_or_expired_cache_key_is_malformed_and_keeps_the_challenge() {
    let mut f = Fixture::new();
    assert_eq!(f.admit(RELEASE, snp_measurements(), vec![]).status_code, 0);
    let nonce = f.challenge(WALLET, 0);
    let mut unknown = snp_verify(nonce, synthetic::ReportCase::Good);
    unknown.as_object_mut().unwrap().remove("collateral");
    unknown["cache_key"] = json!("55".repeat(32));
    refused(&f.call(WALLET, "tee.verify", &unknown), 1002);
    let output = f.call(
        WALLET,
        "tee.verify",
        &snp_verify(nonce, synthetic::ReportCase::Good),
    );
    result(&output, WALLET, 0);
    // A challenge lifetime longer than the collateral's, so only the cache entry expires.
    let times = json!({"challenge_s":u32::MAX,"registration_s":86400});
    assert_eq!(f.call(OWNER, "tee.set_times", &times).status_code, 0);
    let body = snp_verify([0x55; 32], synthetic::ReportCase::Good);
    let prepared = json!({"evidence":body["evidence"],"collateral":body["collateral"]});
    assert_eq!(
        f.call(OTHER, "tee.prepare_collateral", &prepared)
            .status_code,
        0
    );
    let p = tee_miner_verifier::prepare_collateral(
        &serde_json::from_value(body["evidence"].clone()).unwrap(),
        &synthetic::collateral(),
        &policy(),
        NOW as u64,
    )
    .unwrap();
    assert_eq!(f.call(WALLET, "tee.challenge", &json!({})).status_code, 0);
    f.now = u32::try_from(p.collateral_expires_at).unwrap();
    let mut expired = snp_verify(challenge_nonce(WALLET, 1), synthetic::ReportCase::Good);
    expired.as_object_mut().unwrap().remove("collateral");
    expired["cache_key"] = json!(hex::encode(p.cache_hash));
    // Refused twice: the first refusal did not consume the challenge (else `1101`).
    for _ in 0..2 {
        refused(&f.call(WALLET, "tee.verify", &expired), 1002);
    }
}

#[cfg(feature = "snp")]
#[test]
fn v5_v10_verify_takes_no_deploy_cert() {
    let mut f = Fixture::new();
    assert_eq!(f.admit(RELEASE, snp_measurements(), vec![]).status_code, 0);
    let nonce = f.challenge(WALLET, 0);
    let mut body = snp_verify(nonce, synthetic::ReportCase::Good);
    body["deploy_cert"] = json!({"preimage":"54".repeat(156),"sig":"55".repeat(64)});
    refused(&f.call(WALLET, "tee.verify", &body), 1002);
    body.as_object_mut().unwrap().remove("deploy_cert");
    let output = f.call(WALLET, "tee.verify", &body);
    result(&output, WALLET, 0);
    assert_eq!(routed(&output, "tee.verified", WALLET)["evidence"], "none");
}

#[cfg(feature = "snp")]
#[test]
fn v5_v10_authenticated_vlek_csp_is_selected_only_from_its_admitted_release() {
    for (csp_ids, expected) in [
        (vec!["tee-test-csp"], "vlek"),
        (vec!["another-test-csp"], "none"),
        (vec![], "none"),
    ] {
        let mut f = Fixture::new();
        let mut secondary = snp_measurements();
        secondary["uki"][0]["release_id"] = json!("cd".repeat(32));
        secondary["uki"][0]["measurement"] = json!("43".repeat(48));
        assert_eq!(
            f.admit([0xcd; 32], secondary, vec!["tee-test-csp"])
                .status_code,
            0
        );
        assert_eq!(f.admit(RELEASE, snp_measurements(), csp_ids).status_code, 0);
        let nonce = f.challenge(WALLET, 0);
        let output = f.call(WALLET, "tee.verify", &vlek_verify(nonce));
        result(&output, WALLET, 0);
        assert_eq!(
            routed(&output, "tee.verified", WALLET)["evidence"],
            expected
        );
    }
    let mut f = Fixture::new();
    assert_eq!(
        f.admit(RELEASE, snp_measurements(), vec!["another-test-csp"])
            .status_code,
        0
    );
    let nonce = f.challenge(WALLET, 0);
    let mut body = vlek_verify(nonce);
    body["deploy_cert"] = json!({"preimage":"54".repeat(156),"sig":"55".repeat(64)});
    refused(&f.call(WALLET, "tee.verify", &body), 1002);
}

#[cfg(feature = "tdx")]
#[test]
fn v5_v6_tdx_signed_fresh_challenges_admitted_release_cold_and_cached_routes() {
    let mut f = Fixture::new();
    let nonce = f.challenge(WALLET, 0);
    let sample = tdx_fixture(nonce);
    assert_eq!(
        f.call(store(), "tee.admit", &sample["admit"]).status_code,
        0
    );
    let body = &sample["verify"];
    let output = f.call(WALLET, "tee.verify", body);
    result(&output, WALLET, 0);
    let sent = routed(&output, "tee.verified", WALLET);
    // G6: #7 carries the measured reserve of the wallet's handler, not the inbound reserve.
    assert_eq!(
        output.outbound_intents[0].fuel_fee_shells,
        tee_verifier_contract::VERIFIED_RESERVE
    );
    assert_ne!(tee_verifier_contract::VERIFIED_RESERVE, 0);
    assert_eq!(sent["tee"]["platform"], "tdx");
    let expected = tee_miner_verifier::verify_attestation(
        &serde_json::from_value(body["evidence"].clone()).unwrap(),
        &serde_json::from_value(body["collateral"].clone()).unwrap(),
        &serde_json::from_value(sample["policy"].clone()).unwrap(),
        &tee_miner_verifier::VerificationContext {
            now_seconds: NOW as u64,
            expected_nonce: nonce,
        },
    )
    .unwrap();
    let expires_at = (NOW as u64 + 86400).min(expected.collateral_expires_at);
    verified_event(&output, WALLET, &expected, expires_at);
    assert_eq!(sent["nitro_epoch"], 0);
    assert_eq!(sent["tee"], serde_json::to_value(expected).unwrap());
    assert_eq!(sent["tee"]["release_id"], sample["admit"]["release_id"]);
    assert_eq!(sent["binding"], body["binding"]);
    assert_eq!(sent["submitter"], address(WALLET));
    assert_eq!(sent["evidence"], "none");
    assert_eq!(
        sent["expires_at"],
        (NOW as u64 + 86400).min(sent["tee"]["collateral_expires_at"].as_u64().unwrap())
    );
    refused(&f.call(WALLET, "tee.verify", body), 1101);
    let prepared = json!({"evidence":body["evidence"],"collateral":body["collateral"]});
    let checked = tee_miner_verifier::prepare_collateral(
        &serde_json::from_value(body["evidence"].clone()).unwrap(),
        &serde_json::from_value(body["collateral"].clone()).unwrap(),
        &policy(),
        NOW as u64,
    )
    .unwrap();
    prepare_and_check_collateral_events(
        &mut f,
        &prepared,
        checked.cache_hash,
        checked.collateral_expires_at,
    );
    let nonce = f.challenge(WALLET, 1);
    let mut cached = tdx_fixture(nonce)["verify"].clone();
    cached.as_object_mut().unwrap().remove("collateral");
    cached["cache_key"] = json!(hex::encode(checked.cache_hash));
    let output = f.call(WALLET, "tee.verify", &cached);
    result(&output, WALLET, 0);
    assert_eq!(
        routed(&output, "tee.verified", WALLET)["tee"]["release_id"],
        sample["admit"]["release_id"]
    );
}

/// T §20.2, TDX: "a TD with debug or profiling enabled, a reserved attribute bit set, migration
/// enabled, `SEPT_VE_DISABLE` clear, or any service TD (`SERVTD_EXT` or a nonzero `MR_SERVICE_TD`)
/// is refused (`invalid_tdx_evidence`)"; "`MR_SIGNER_SEAM` and `SEAMATTRIBUTES` must match
/// Intel-signed module identity, including its attribute mask". M V5: a failure records
/// `1200 + VerifyError`. Each quote is the signed synthetic quote with one TD report change. A
/// nonzero `MR_SERVICE_TD` in a TD 1.5 quote is covered in `tdx_attributes.rs`.
#[cfg(feature = "tdx")]
#[test]
fn tdx_td_attributes_and_module_identity_are_checked() {
    let check = |td_report_xor: serde_json::Value| -> u64 {
        let mut f = Fixture::new();
        let nonce = f.challenge(WALLET, 0);
        let sample = tdx_fixture_with(nonce, td_report_xor);
        assert_eq!(
            f.call(store(), "tee.admit", &sample["admit"]).status_code,
            0
        );
        let body = &sample["verify"];
        let code = tee_miner_verifier::verify_attestation(
            &serde_json::from_value(body["evidence"].clone()).unwrap(),
            &serde_json::from_value(body["collateral"].clone()).unwrap(),
            &serde_json::from_value(sample["policy"].clone()).unwrap(),
            &tee_miner_verifier::VerificationContext {
                now_seconds: NOW as u64,
                expected_nonce: nonce,
            },
        )
        .err()
        .map_or(0, |error| error as u64);
        let status = if code == 0 { 0 } else { 1200 + code };
        result(&f.call(WALLET, "tee.verify", body), WALLET, status);
        code
    };
    // TDATTRIBUTES is at offset 120 of the TD report. Bit 30 (PKS) is not refused, so this control
    // shows that a changed quote is still validly signed.
    let attribute = |bit: u32| json!([[120, hex::encode((1u64 << bit).to_le_bytes())]]);
    assert_eq!(check(attribute(30)), 0, "control: PKS");
    for (bit, name) in [
        (0, "DEBUG"),
        (1, "a reserved bit"),
        (4, "profiling"),
        (17, "SERVTD_EXT"),
        (28, "SEPT_VE_DISABLE cleared"),
        (29, "MIGRATABLE"),
    ] {
        assert_eq!(check(attribute(bit)), 7, "{name}");
    }
    // MR_SIGNER_SEAM is at offset 64 and SEAMATTRIBUTES at offset 112 of the TD report.
    for (offset, name) in [(64, "MR_SIGNER_SEAM"), (112, "SEAMATTRIBUTES")] {
        assert_ne!(check(json!([[offset, "01"]])), 0, "{name} admitted");
    }
}

#[cfg(feature = "nitro")]
#[test]
fn v5_v8_a_module_registration_with_another_pcr0_or_an_expired_chain_is_refused() {
    use sha2::{Digest, Sha256};
    // T section 18 item 10: a module registration with another PCR0 or an expired chain is
    // rejected; no `tee.verified` is sent. The shared core's
    // vectors cover the debug-mode document and the foreign root (nitro_contract.rs).
    for (case, code) in [("pcr0", 1210u64), ("expired", 1214)] {
        let mut f = Fixture::new();
        if case == "expired" {
            f.now = 1_893_456_001; // one second after the synthetic chain's notAfter
        }
        let nonce = f.challenge(OWNER, 0);
        let mut sample = nitro_request(
            json!({"nonce":hex::encode(nonce),"owner_contract":address(OWNER),"block_time":f.now}),
        );
        if case == "pcr0" {
            let other = "ab".repeat(48);
            sample["admit"]["release_id"] =
                json!(hex::encode(Sha256::digest(hex::decode(&other).unwrap())));
            sample["admit"]["measurements"]["pcr0"] = json!([other]);
        }
        assert_eq!(
            f.call(store(), "tee.admit", &sample["admit"]).status_code,
            0,
            "{case}"
        );
        let output = f.call(OWNER, "tee.verify", &sample["verify"]);
        result(&output, OWNER, code);
        assert_eq!(output.event_intents.len(), 1, "{case}");
        assert!(output.outbound_intents.is_empty(), "{case}");
    }
}

/// V5, Canon Changes C10.2: the release id of a Nitro image is SHA-256 of its PCR0. An admission that puts
/// the PCR0 of the document under another release id admits nothing for it.
#[cfg(feature = "nitro")]
#[test]
fn an_admission_cannot_give_the_pcr0_of_a_document_another_release_id() {
    use sha2::{Digest, Sha256};
    for (foreign, code) in [(false, 0), (true, 1210)] {
        let mut f = Fixture::new();
        let nonce = f.challenge(module_address(), 0);
        let mut sample = module_request(nonce, f.now);
        let pcr0 = sample["admit"]["measurements"]["pcr0"][0].clone();
        let id = hex::encode(Sha256::digest(hex::decode(pcr0.as_str().unwrap()).unwrap()));
        assert_eq!(sample["admit"]["release_id"], json!(id));
        if foreign {
            sample["admit"]["release_id"] = json!(hex::encode(Sha256::digest([0xab; 48])));
        }
        assert_eq!(
            f.call(store(), "tee.admit", &sample["admit"]).status_code,
            0
        );
        let output = owner::verify(
            &mut f,
            &owner::Module::new(),
            0x11,
            nonce,
            &sample["verify"],
        );
        result(&output, module_address(), code);
        assert_eq!(output.outbound_intents.is_empty(), foreign);
    }
}

#[cfg(feature = "nitro")]
#[test]
fn v5_v8_nitro_registration_of_a_module_release_and_its_events() {
    let mut f = Fixture::new();
    let nonce = f.challenge(module_address(), 0);
    let sample = module_request(nonce, f.now);
    let output = f.call(store(), "tee.admit", &sample["admit"]);
    assert_eq!(output.status_code, 0);
    let output = owner::verify(
        &mut f,
        &owner::Module::new(),
        0x11,
        nonce,
        &sample["verify"],
    );
    result(&output, module_address(), 0);
    // V6: the registration goes to the submitting module Wallet with the authenticated identity and binding.
    let wallet = module_address();
    let sent = routed(&output, "tee.verified", wallet);
    assert_eq!(sent["evidence"], "module");
    assert_eq!(sent["submitter"], address(module_address()));
    assert_eq!(sent["binding"], sample["verify"]["binding"]);
    let mut expected_policy = policy();
    expected_policy.nitro.as_mut().unwrap().pcr0 =
        vec![
            hex::decode(sample["admit"]["measurements"]["pcr0"][0].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        ];
    let expected = tee_miner_verifier::verify_attestation(
        &serde_json::from_value(sample["verify"]["evidence"].clone()).unwrap(),
        &serde_json::from_value(sample["verify"]["collateral"].clone()).unwrap(),
        &expected_policy,
        &tee_miner_verifier::VerificationContext {
            now_seconds: NOW as u64,
            expected_nonce: nonce,
        },
    )
    .unwrap();
    verified_event_by(
        &output,
        wallet,
        &expected,
        NOW as u64 + 86400,
        Some(OPERATOR),
    );
    assert_eq!(sent["tee"], serde_json::to_value(expected).unwrap());
    assert_eq!(sent["tee"]["platform"], "nitro");
    assert_eq!(sent["tee"]["hw_identity"], json!({"kind":"nitro"}));
    assert_eq!(sent["expires_at"], NOW as u64 + 86400);
    assert_eq!(sent["nitro_epoch"], 0);
    assert_eq!(output.event_intents.len(), 2, "V8: no event of its own");
    refused(
        &f.call(module_address(), "tee.verify", &sample["verify"]),
        1101,
    );
}

/// The frame with this verifier's address replaced by `destination`.
fn at(frame: Vec<u8>, destination: avm_contract_sdk::AccountAddress) -> Vec<u8> {
    let (from, to) = (
        address_bytes(support::destination()),
        address_bytes(destination),
    );
    let mut out = Vec::with_capacity(frame.len());
    let mut i = 0;
    while i < frame.len() {
        if frame[i..].starts_with(&from) {
            out.extend_from_slice(&to);
            i += from.len();
        } else {
            out.push(frame[i]);
            i += 1;
        }
    }
    out
}

/// K1: the addresses that the tests compute from the package ids, as another implementation of BLAKE3 gives them.
#[test]
fn k1_the_code_store_and_a_wallet_have_the_fixed_addresses() {
    assert_eq!(
        hex::encode(support::store().account_id),
        "ad0ba1794f9be6c78364eea48250a140633e4f496cb2b44179d3f36e8ccf746a"
    );
    assert_eq!(
        hex::encode(support::wallet_address(&[0x22; 32]).account_id),
        "396d66b15252f8ac5a6462908c3ccd9fb2a00e8bf6bc0f8092e32280fc615d5c"
    );
}

/// K1: the GOSH multisig's address is `{dapp_id = owner_id, account_id = owner_id}`,
/// and a rule that accepts a call only from it compares the sender's whole address.
#[test]
fn k1_owner_is_the_multisig_whole_address_owner_id_owner_id() {
    assert_eq!(
        OWNER.dapp_id, OWNER.account_id,
        "the GOSH DApp id is the multisig's account id"
    );
    let times = json!({"challenge_s":1,"registration_s":2});
    assert_eq!(
        Fixture::new()
            .call(OWNER, "tee.set_times", &times)
            .status_code,
        0
    );
    // Deployed outside the GOSH DApp, the deploy's DApp joined with owner_id is not the multisig.
    let elsewhere = avm_contract_sdk::AccountAddress {
        dapp_id: [0x77; 32],
        account_id: support::destination().account_id,
    };
    let state = state(&invoke(&at(deployment(&package_ids()), elsewhere), true));
    let impostor = avm_contract_sdk::AccountAddress {
        dapp_id: elsewhere.dapp_id,
        account_id: OWNER.account_id,
    };
    let body = abi(&json_bytes(&times).unwrap());
    for sender in [impostor, OWNER] {
        let call = frame(&state, sender, "tee.set_times", &body, NOW, false);
        assert_ne!(invoke(&at(call, elsewhere), false).status_code, 0);
    }
}

/// K1, K2: `init` takes the GOSH multisig from the deploy's owner id, so an account that deploys the
/// contract and is not the multisig has no right in it.
#[test]
fn k1_a_deployer_that_is_not_the_multisig_gets_no_right() {
    let times = json!({"challenge_s":1,"registration_s":2});
    let admission = json!({"release_id":hex::encode(RELEASE),"measurements":measurements(),
        "csp_ids":[],"module":false});
    let ours = address_bytes(WALLET);
    for deployer in [WALLET, OTHER] {
        // The sender of the deploy stands in the context and in the message.
        let mut deploy = deployment(&package_ids());
        let places: Vec<_> = (0..deploy.len() - ours.len())
            .filter(|at| deploy[*at..].starts_with(&ours))
            .collect();
        assert_eq!(places.len(), 2);
        for at in places {
            deploy[at..at + ours.len()].copy_from_slice(&address_bytes(deployer));
        }
        let mut f = Fixture::new();
        f.state = state(&invoke(&deploy, true));
        refused(&f.call(deployer, "tee.set_times", &times), 1001);
        refused(&f.call(deployer, "tee.admit", &admission), 1001);
        assert_eq!(f.call(OWNER, "tee.set_times", &times).status_code, 0);
        assert_eq!(f.admit(RELEASE, measurements(), vec![]).status_code, 0);
    }
}

/// Owner 2026-12-09: a shared contract never freezes, so every user call
/// leaves the verifier `CALL_FEE`; a call that brings less is refused and
/// changes nothing.
#[test]
fn user_calls_pay_the_verifier_its_fee() {
    let fee = tee_verifier_contract::CALL_FEE;
    let mut f = Fixture::new();
    let empty = abi(b"{}");
    for value in [0, fee - 1] {
        refused(&f.raw_paying(WALLET, "tee.challenge", &empty, value), 1007);
    }
    assert_eq!(
        f.raw_paying(WALLET, "tee.challenge", &empty, fee)
            .status_code,
        0
    );
    refused(&f.raw_paying(WALLET, "tee.verify", &empty, fee - 1), 1007);
}
