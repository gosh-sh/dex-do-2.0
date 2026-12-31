//! K1, R1, R3, R6, K4: each operator has its own order contract in the GOSH DApp, whose `owner_id` is
//! the operator's account; the operator's standard wallet is in its own DApp. Only the GOSH multisig
//! upgrades its code.
mod support;

use avm_contract_sdk::{AccountAddress, MessageOutput, CODE_UPGRADE_METHOD_ID};
use support::*;

/// A management call of R1, R3, R6 and K4.
fn manage(
    state: &[u8],
    sender: AccountAddress,
    method: &str,
    at_address: AccountAddress,
) -> MessageOutput {
    let release = format!(r#"{{"release_id":"{RELEASE}"}}"#);
    let body = match method {
        "upgrade" => [
            b"ACUG".as_slice(),
            &[0x71; 32],
            &[0x72; 32],
            &0u32.to_le_bytes(),
        ]
        .concat(),
        "miner.order.set_hosting" => {
            abi(br#"{"hosting":[{"name":"dummy","number":7,"price":100}]}"#)
        }
        "miner.order.transfer" => abi(br#"{"amount":1}"#),
        "miner.order.order" => {
            abi(format!(r#"{{"provider":7,"release_id":"{RELEASE}"}}"#).as_bytes())
        }
        "receive" => abi(b"{}"),
        "miner.order.retire" => {
            abi(format!(r#"{{"release_id":"{RELEASE}","retire_at":0}}"#).as_bytes())
        }
        _ => abi(release.as_bytes()),
    };
    let mut input = frame(
        state,
        sender,
        method,
        &body,
        (
            0,
            10_000 + tee_market_api::MINER_ORDER_REFUND_FUNDING - 2,
            0,
        ),
        false,
        false,
    );
    if method == "upgrade" {
        let offset = 298 + state.len();
        input[offset..offset + 8].copy_from_slice(&CODE_UPGRADE_METHOD_ID.to_le_bytes());
    }
    invoke(&at(input, at_address), false)
}

const CALLS: [&str; 5] = [
    "miner.order.set_hosting",
    "miner.order.admit",
    "upgrade",
    "miner.order.transfer",
    "miner.order.retire",
];

#[test]
fn k1_catalog_id_participates_in_the_code_store_address() {
    let mut init = package_ids();
    init[320..].fill(12);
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
    let store = AccountAddress {
        dapp_id: DAPP,
        account_id: *account.as_bytes(),
    };
    let saved = state(&invoke(&deployment_with(OPERATOR, &init), true));
    refused(&manage(&saved, STORE, "miner.order.admit", ORDER), 1001);
    state(&manage(&saved, store, "miner.order.admit", ORDER));
    let mut missing_catalog = package_ids();
    missing_catalog[320..].fill(0);
    refused(
        &invoke(&deployment_with(OPERATOR, &missing_catalog), true),
        1002,
    );
}

#[test]
fn k1_an_operator_alone_manages_its_own_order_contract() {
    let mut f = Fixture::new();
    f.state = state(&invoke(&deployment_for(OPERATOR), true));
    assert_eq!(
        avm_contract_sdk::owner_key(&f.state, 4),
        Some(OPERATOR.account_id)
    );
    for call in CALLS {
        let before = f.state.clone();
        let (manager, other) = if call == "upgrade" {
            (OWNER, OPERATOR)
        } else {
            (OPERATOR, OWNER)
        };
        for sender in [
            other,
            STORE,
            WALLET,
            AccountAddress {
                dapp_id: DAPP,
                account_id: OPERATOR.account_id,
            },
            AccountAddress {
                dapp_id: OPERATOR.dapp_id,
                account_id: [0x99; 32],
            },
        ] {
            // R6: the contract with the deployer and miner code admits and retires too.
            if sender != STORE || !["miner.order.admit", "miner.order.retire"].contains(&call) {
                refused(&manage(&before, sender, call, ORDER), 1001);
            }
        }
        if call == "miner.order.transfer" {
            // An order is taken in between, so that the money and the admitted id are the operator's.
            order_event(&f.order(100), 1, 7, b"dummy", 100);
        }
        let output = manage(&f.state, manager, call, ORDER);
        f.state = state(&output);
        assert_eq!(output.code_upgrade_intent.is_some(), call == "upgrade");
        if call == "miner.order.transfer" {
            let sent = &output.outbound_intents[0];
            assert_eq!(
                sent.destination, OPERATOR,
                "R3: the money goes to its operator"
            );
            assert_eq!(sent.extra[0].amount, 1);
            assert_eq!(sent.fuel_fee_shells, miner_order_contract::RECEIVE_RESERVE);
        } else {
            assert!(output.outbound_intents.is_empty());
        }
    }
    refused(&f.order(100), 1802);
}

#[test]
fn k1_a_copy_in_another_dapp_takes_no_call_of_the_gosh_dapps_contracts() {
    let elsewhere = AccountAddress {
        dapp_id: [0x77; 32],
        account_id: ORDER.account_id,
    };
    let copy = state(&invoke(&at(deployment_for(OPERATOR), elsewhere), true));
    for (sender, call) in [
        (STORE, "miner.order.admit"),
        (STORE, "miner.order.retire"),
        (OWNER, "upgrade"),
    ] {
        refused(&manage(&copy, sender, call, elsewhere), 1001);
    }
}

#[test]
fn r6_an_operators_list_and_releases_follow_only_its_own_and_the_code_contracts_calls() {
    let shared = tee_market_api::k1::shared_from_init(&DAPP, &package_ids()).unwrap();
    let nitro = tee_market_api::k1::verifier(&shared, tee_market_api::platform::NITRO).unwrap();
    let verifier = AccountAddress {
        dapp_id: nitro.dapp_id(),
        account_id: nitro.account_id(),
    };
    let mut f = Fixture::new();
    f.state = state(&invoke(&deployment_for(OPERATOR), true));

    let list = |entries: &str| format!(r#"{{"hosting":{entries}}}"#);
    let first = list(r#"[{"name":"dummy","number":7,"price":100}]"#);
    let both =
        r#"[{"name":"dummy","number":7,"price":200},{"name":"dummy","number":8,"price":100}]"#;
    let set = "miner.order.set_hosting";
    assert_eq!(f.call(OPERATOR, set, &first, 0).status_code, 0);

    let id = format!(r#"{{"release_id":"{RELEASE}"}}"#);
    let empty = f.state.clone();
    for from in [OWNER, verifier, WALLET] {
        refused(&f.call(from, "miner.order.admit", &id, 0), 1001);
    }
    assert_eq!(f.call(OPERATOR, "miner.order.admit", &id, 0).status_code, 0);
    let by_operator = f.state.clone();
    f.state = empty;
    assert_eq!(f.call(STORE, "miner.order.admit", &id, 0).status_code, 0);
    assert_eq!(f.state, by_operator);
    assert_eq!(f.call(OPERATOR, "miner.order.admit", &id, 0).status_code, 0);
    assert_eq!(f.state, by_operator, "once in the list");

    for from in [OWNER, WALLET] {
        refused(&f.call(from, set, &list(both), 0), 1001);
    }
    let output = f.call(OPERATOR, set, &list(both), 0);
    let stored =
        br#"[{"number":7,"name":"dummy","price":200},{"number":8,"name":"dummy","price":100}]"#;
    let whole = avm_contract_sdk::EventValue::Data(stored.to_vec());
    event(
        &output,
        "miner.order.hosting",
        vec![field("hosting", whole)],
    );
    refused(&f.order(100), 1801);
    order_event(&f.order(200), 1, 7, b"dummy", 200);
    let second = list(r#"[{"name":"dummy","number":8,"price":100}]"#);
    assert_eq!(f.call(OPERATOR, set, &second, 0).status_code, 0);
    refused(&f.order(200), 1803);
    assert_eq!(f.call(OPERATOR, set, &first, 0).status_code, 0);

    let at = f.now + 100;
    let retire = |id: &str| format!(r#"{{"release_id":"{id}","retire_at":{at}}}"#);
    let ready = f.state.clone();
    for from in [OWNER, verifier, WALLET] {
        refused(
            &f.call(from, "miner.order.retire", &retire(RELEASE), 0),
            1001,
        );
    }
    let unknown = retire(&"cd".repeat(32));
    refused(&f.call(OPERATOR, "miner.order.retire", &unknown, 0), 1802);
    for from in [STORE, OPERATOR] {
        f.state = ready.clone();
        f.now = at - 100;
        let output = f.call(from, "miner.order.retire", &retire(RELEASE), 0);
        assert_eq!(output.status_code, 0);
        f.now = at - 1;
        order_event(&f.order(100), 2, 7, b"dummy", 100);
        f.now = at;
        refused(&f.order(100), 1802);
    }
}
