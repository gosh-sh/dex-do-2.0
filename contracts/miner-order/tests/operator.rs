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
            abi(br#"{"hosting":[{"number":7,"name":"dummy","price":100}]}"#)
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
    let mut input = frame(state, sender, method, &body, (0, 10_000, 0), false, false);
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
    let init = [package_ids().as_slice(), &[11; 32]].concat();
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
    let missing_catalog = [package_ids().as_slice(), &[0; 32]].concat();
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
