mod support;

use avm_contract_sdk::{AccountAddress, EventValue, CODE_UPGRADE_METHOD_ID};
use support::*;

const TARGET: [u8; 32] = [0x71; 32];
const CODE_HASH: [u8; 32] = [0x72; 32];

fn upgrade_body() -> Vec<u8> {
    [b"ACUG".as_slice(), &TARGET, &CODE_HASH, &0u32.to_le_bytes()].concat()
}

fn upgrade(
    state: &[u8],
    sender: AccountAddress,
    external: bool,
    body: &[u8],
) -> avm_contract_sdk::MessageOutput {
    let mut bytes = frame(state, sender, "", body, (0, 10_000, 0), false, external);
    let offset = 298 + state.len();
    bytes[offset..offset + 8].copy_from_slice(&CODE_UPGRADE_METHOD_ID.to_le_bytes());
    invoke(&bytes, false)
}

#[test]
fn deploy_owner_contract_upgrades_without_changing_populated_order_state() {
    let mut f = Fixture::ready();
    order_event(&f.order(100), 1, 7, b"dummy", 100);
    let before = f.state.clone();
    let output = upgrade(&before, OWNER, false, &upgrade_body());
    assert_eq!(output.status_code, 0, "deploy owner contract may upgrade");
    let intent = output
        .code_upgrade_intent
        .as_ref()
        .expect("SDK upgrade intent");
    assert_eq!(intent.target_selected_code_id, TARGET);
    assert_eq!(intent.expected_code_hash, CODE_HASH);
    assert_eq!(
        state(&output),
        before,
        "hosting, admissions and order count survive"
    );
    event(
        &output,
        "tee.code.selected",
        vec![
            field("code_hash", EventValue::Data(CODE_HASH.to_vec())),
            field("selected_code_id", EventValue::Data(TARGET.to_vec())),
        ],
    );
    assert!(output.outbound_intents.is_empty());
    assert!(output.callback_intents.is_empty());
    assert!(output.callback_result_body.is_empty());
    f.state = state(&output);
    order_event(&f.order(100), 2, 7, b"dummy", 100);
}

#[test]
fn upgrade_refuses_every_other_internal_address_and_all_external_keys() {
    let f = Fixture::ready();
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
        refused(&upgrade(&f.state, sender, external, &upgrade_body()), 1001);
    }
}

#[test]
fn k4_a_locked_code_takes_no_upgrade_and_the_lock_stays() {
    let mut f = Fixture::ready();
    let output = f.call(OWNER, "lock_code", "{}", 0);
    let code = EventValue::Data(vec![0x41; 32]);
    event(
        &output,
        "tee.code.locked",
        vec![field("selected_code_id", code)],
    );
    refused(&upgrade(&f.state, OWNER, false, &upgrade_body()), 1001);
    // A repeated call changes nothing.
    let locked = f.state.clone();
    let output = f.call(OWNER, "lock_code", "{}", 0);
    assert_eq!(output.status_code, 0);
    assert!(output.event_intents.is_empty());
    assert_eq!(f.state, locked);
    order_event(&f.order(100), 1, 7, b"dummy", 100);
    refused(&upgrade(&f.state, OWNER, false, &upgrade_body()), 1001);
}

#[test]
fn k4_only_the_gosh_multisig_locks_the_code() {
    let mut f = Fixture::ready();
    f.state = state(&invoke(&deployment_for(OPERATOR), true));
    let impostor = AccountAddress {
        dapp_id: [0x99; 32],
        account_id: OWNER.account_id,
    };
    for sender in [OPERATOR, STORE, impostor] {
        refused(&f.call(sender, "lock_code", "{}", 0), 1001);
    }
    refused(&f.call(OWNER, "lock_code", r#"{"a":1}"#, 0), 1002);
    assert_eq!(f.call(OWNER, "lock_code", "{}", 0).status_code, 0);
}

#[test]
fn malformed_owner_upgrade_never_produces_application_or_upgrade_effects() {
    let f = Fixture::ready();
    let good = upgrade_body();
    let mut bad_magic = good.clone();
    bad_magic[0] ^= 1;
    let mut trailing = good.clone();
    trailing.push(0);
    for body in [vec![], good[..71].to_vec(), bad_magic, trailing] {
        let output = upgrade(&f.state, OWNER, false, &body);
        assert_eq!(output.status_code, 1002);
        refused(&output, 1002);
    }
}

#[test]
fn r5_each_call_emits_its_one_event_and_the_other_calls_none() {
    let release = format!(r#"{{"release_id":"{RELEASE}"}}"#);
    let retire = format!(r#"{{"release_id":"{RELEASE}","retire_at":2000}}"#);
    let order = format!(r#"{{"provider":7,"release_id":"{RELEASE}"}}"#);
    let list = r#"{"hosting":[{"name":"dummy","number":7,"price":100}]}"#;
    let names = |output: &avm_contract_sdk::MessageOutput| -> Vec<String> {
        assert_eq!(output.status_code, 0);
        let events = output.event_intents.iter();
        events.map(|e| e.event_name.clone()).collect()
    };
    let deployed = invoke(&deployment(), true);
    assert_eq!(names(&deployed), ["miner.order.hosting"]);
    let mut f = Fixture::new();
    for (sender, name, body, emitted) in [
        (
            OWNER,
            "miner.order.set_hosting",
            list,
            "miner.order.hosting",
        ),
        (STORE, "miner.order.admit", release.as_str(), ""),
        (WALLET, "miner.order.order", order.as_str(), "deploy.order"),
        (OWNER, "miner.order.transfer", r#"{"amount":1}"#, ""),
        (STORE, "miner.order.retire", retire.as_str(), ""),
        (WALLET, "receive", "{}", ""),
        (OWNER, "upgrade", "", "tee.code.selected"),
        (OWNER, "lock_code", "{}", "tee.code.locked"),
    ] {
        let output = if name == "upgrade" {
            upgrade(&f.state, sender, false, &upgrade_body())
        } else {
            f.call(sender, name, body, 100)
        };
        let expected: Vec<&str> = [emitted].into_iter().filter(|e| !e.is_empty()).collect();
        assert_eq!(names(&output), expected, "{name}");
    }
}
