mod support;

use avm_contract_sdk::{AccountAddress, EventValue, CODE_UPGRADE_METHOD_ID};
use serde_json::json;
use sha2::Digest;
use support::*;

const TARGET: [u8; 32] = [0x71; 32];
const CODE_HASH: [u8; 32] = [0x72; 32];

#[test]
fn successor_test_policy_keeps_roots_and_changes_only_the_synthetic_tcb_floor() {
    let bytes = include_bytes!("fixtures/synthetic_policy_b.json");
    assert_eq!(
        hex::encode(sha2::Sha256::digest(bytes)),
        include_str!("fixtures/synthetic_policy_b.sha256").trim()
    );
    let mut expected: serde_json::Value =
        serde_json::from_slice(include_bytes!("fixtures/synthetic_policy.json")).unwrap();
    assert_eq!(
        expected["snp"]["platforms"][0]["min_reported_tcb"]["microcode"],
        1
    );
    expected["snp"]["platforms"][0]["min_reported_tcb"]["microcode"] = json!(2);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(bytes).unwrap(),
        expected
    );
}

fn upgrade_body() -> Vec<u8> {
    [b"ACUG".as_slice(), &TARGET, &CODE_HASH, &0u32.to_le_bytes()].concat()
}

fn payload_upgrade_body() -> Vec<u8> {
    let mut body = upgrade_body();
    body[68..72].copy_from_slice(&32u32.to_le_bytes());
    body.extend_from_slice(&[0x73; 32]);
    body
}

fn upgrade(
    state: &[u8],
    sender: AccountAddress,
    external: bool,
    patch: bool,
    body: &[u8],
) -> avm_contract_sdk::MessageOutput {
    let mut bytes = if external {
        external_frame(state, sender, CODE_UPGRADE_METHOD_ID, body)
    } else {
        let mut bytes = frame(state, sender, "", body, NOW, false);
        let wire_offset = 290 + state.len();
        bytes[wire_offset + 8..wire_offset + 16]
            .copy_from_slice(&CODE_UPGRADE_METHOD_ID.to_le_bytes());
        bytes
    };
    bytes[252] = u8::from(patch);
    invoke(&bytes, false)
}

fn no_effects(output: &avm_contract_sdk::MessageOutput) {
    assert!(output.state_update.is_none());
    assert!(output.code_upgrade_intent.is_none());
    assert!(output.event_intents.is_empty());
    assert!(output.outbound_intents.is_empty());
    assert!(output.callback_intents.is_empty());
    assert!(output.callback_result_body.is_empty());
}

#[test]
fn deploy_owner_contract_upgrades_and_preserves_challenges_times_and_admissions() {
    for patch in [false, true] {
        let mut f = Fixture::new();
        f.challenge(WALLET, 0);
        assert_eq!(f.admit(RELEASE, measurements(), vec![]).status_code, 0);
        assert_eq!(
            f.call(
                OWNER,
                "tee.set_times",
                &json!({"challenge_s":600,"registration_s":86400})
            )
            .status_code,
            0
        );
        let before = f.state.clone();
        let output = upgrade(&before, OWNER, false, patch, &upgrade_body());
        assert_eq!(output.status_code, 0, "deploy owner contract may upgrade");
        let intent = output
            .code_upgrade_intent
            .as_ref()
            .expect("SDK upgrade intent");
        assert_eq!(intent.target_selected_code_id, TARGET);
        assert_eq!(intent.expected_code_hash, CODE_HASH);
        assert_eq!(
            apply_state(&before, &output),
            before,
            "exact verifier state survives"
        );
        event(
            &output,
            "tee.code.selected",
            vec![
                ("selected_code_id", EventValue::Data(TARGET.to_vec())),
                ("code_hash", EventValue::Data(CODE_HASH.to_vec())),
            ],
        );
        assert!(output.outbound_intents.is_empty());
        assert!(output.callback_intents.is_empty());
        assert!(output.callback_result_body.is_empty());
        f.state = apply_state(&before, &output);
        f.challenge(OTHER, 1);
    }
}

#[test]
fn upgrade_refuses_every_other_internal_address_and_all_external_keys() {
    let f = Fixture::new();
    for (sender, external) in [
        (WALLET, false),
        (
            AccountAddress {
                dapp_id: [0x99; 32],
                account_id: OWNER.account_id,
            },
            false,
        ),
        (
            AccountAddress {
                dapp_id: OWNER.dapp_id,
                account_id: [0x99; 32],
            },
            false,
        ),
        (OWNER, true),
        (WALLET, true),
    ] {
        for body in [upgrade_body(), payload_upgrade_body()] {
            let output = upgrade(&f.state, sender, external, false, &body);
            assert_eq!(
                output.status_code, 1001,
                "only the complete internal owner address authorizes upgrades"
            );
            no_effects(&output);
        }
    }
}

#[test]
fn k4_a_locked_code_takes_no_upgrade_and_the_lock_stays() {
    for patch in [false, true] {
        let mut f = Fixture::new();
        f.patch = patch;
        for sender in [store(), WALLET] {
            refused(&f.call(sender, "lock_code", &json!({})), 1001);
        }
        refused(&f.call(OWNER, "lock_code", &json!({"a":1})), 1002);
        let output = f.call(OWNER, "lock_code", &json!({}));
        let code = EventValue::Data(vec![0x41; 32]);
        event(&output, "tee.code.locked", vec![("selected_code_id", code)]);
        refused(
            &upgrade(&f.state, OWNER, false, patch, &upgrade_body()),
            1001,
        );
        // A repeated call changes nothing.
        let locked = f.state.clone();
        let output = f.call(OWNER, "lock_code", &json!({}));
        assert_eq!(output.status_code, 0);
        assert!(output.event_intents.is_empty());
        assert_eq!(f.state, locked);
        f.challenge(WALLET, 0);
        refused(
            &upgrade(&f.state, OWNER, false, patch, &upgrade_body()),
            1001,
        );
    }
}

#[test]
fn malformed_owner_upgrade_never_produces_application_or_upgrade_effects() {
    let f = Fixture::new();
    let good = upgrade_body();
    let mut bad_magic = good.clone();
    bad_magic[0] ^= 1;
    let mut trailing = good.clone();
    trailing.push(0);
    let mut short_payload = payload_upgrade_body();
    short_payload.pop();
    let mut long_payload = payload_upgrade_body();
    long_payload.push(0);
    long_payload[68..72].copy_from_slice(&33u32.to_le_bytes());
    // The state holds no policy, so any migration payload is refused.
    for body in [
        vec![],
        good[..71].to_vec(),
        bad_magic,
        trailing,
        payload_upgrade_body(),
        short_payload,
        long_payload,
    ] {
        let output = upgrade(&f.state, OWNER, false, false, &body);
        assert_eq!(output.status_code, 1002);
        no_effects(&output);
    }
}

#[test]
fn k4_the_code_contract_and_a_stranger_upgrade_nothing() {
    let f = Fixture::new();
    for sender in [store(), OTHER] {
        let output = upgrade(&f.state, sender, false, false, &upgrade_body());
        assert_eq!(output.status_code, 1001);
        no_effects(&output);
    }
}
