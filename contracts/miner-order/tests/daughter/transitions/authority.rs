//! TEE_Market.md K1, R2, R3, R7: the order contract compares every sender and every address of a body whole.
//! The right address with one wrong half, and an external message, are refused without an effect.

use super::*;
use common::testing::{foreign_callers, halves};
use tee_market_api::Address;

/// An order whose machine the wallet may have deleted: delivered and released.
fn finished() -> Chain {
    let mut c = ordered();
    assert_eq!(deliver(&mut c, &delivered_body(1, 0xaa)).status_code, 0);
    assert_eq!(release(&mut c).status_code, 0);
    c
}

/// An order whose pair no longer serves; it is still unpaid to the operator.
fn superseded() -> Chain {
    let mut c = ordered();
    let out = c.admit(DAUGHTER, binding_sha256(), SUCCESSOR, 2);
    assert_eq!(out.status_code, 0);
    c
}

fn deleting() -> Chain {
    let mut c = finished();
    assert_eq!(delete(&mut c).status_code, 0);
    c
}

#[test]
fn every_method_of_an_order_contract_takes_only_the_whole_address_of_its_caller() {
    let retiring = format!(r#"{{"release_id":"{}","retire_at":2000}}"#, hex(&DAUGHTER));
    let admit = admit_body(DAUGHTER, PROFILE, "dummy", binding_sha256(), MODULE, 1);
    let deletion = deletion_body(1, [0xaa; 32], 0, MODULE, 1);
    type Case = (fn() -> Chain, Vec<AccountAddress>, &'static str, String);
    let cases: [Case; 11] = [
        (
            Chain::new,
            vec![store()],
            "miner.order.admit_daughter",
            admit,
        ),
        (
            miner_order,
            vec![store(), OWNER],
            "miner.order.retire",
            retiring.replace(&hex(&DAUGHTER), &hex(&[0xab; 32])),
        ),
        (
            Chain::admitted,
            vec![store()],
            "miner.order.retire_daughter",
            retiring,
        ),
        (
            Chain::admitted,
            vec![wallet(6)],
            "miner.order.order",
            Purchase::new(1).body(),
        ),
        (
            ordered,
            vec![store()],
            "miner.order.daughter_delivered",
            delivered_body(1, 0xaa),
        ),
        (
            ordered,
            vec![lease_at()],
            "miner.order.release_daughter",
            ORDER_1.into(),
        ),
        (
            finished,
            vec![wallet(6)],
            "miner.order.delete_machine",
            ORDER_1.into(),
        ),
        (
            deleting,
            vec![nitro()],
            "miner.order.confirm_daughter_deletion",
            deletion,
        ),
        (
            superseded,
            vec![wallet(6)],
            "miner.order.transfer",
            ORDER_1.into(),
        ),
        (
            superseded,
            vec![store()],
            "miner.order.transfer",
            TURNOVER.into(),
        ),
        (
            Chain::admitted,
            vec![OWNER],
            "miner.order.transfer",
            r#"{"amount":1}"#.into(),
        ),
    ];
    for (state, rights, name, body) in cases {
        for right in rights {
            let mut c = state();
            c.balance += tee_market_api::MINER_ORDER_COLLECT_FUNDING;
            let good = Call {
                value: vec![(2, tee_market_api::MINER_ORDER_COLLECT_FUNDING)],
                balance: vec![(2, c.balance)],
                ..Call::new(
                    ORDER,
                    Caller::Internal(right),
                    method(name),
                    abi(body.as_bytes()),
                    NOW,
                )
            };
            for from in foreign_callers(right) {
                let bad = Call {
                    from,
                    ..good.clone()
                };
                let out = c.execute(&bad);
                assert_eq!(out.status_code, 1001, "{name} {from:?}");
                refused(&out, 1001);
            }
            let out = c.execute(&good);
            assert_eq!(out.status_code, 0, "{name}: {out:?}");
        }
    }
}

#[test]
fn every_address_in_a_body_of_an_order_contract_is_compared_whole() {
    let order = |c: &mut Chain, body: &str| c.call(wallet(6), "miner.order.order", body, PRICE);
    let mut c = Chain::admitted();
    for wrong in halves(Address(service(5))) {
        let body = body_with(&|o, _| o.service = wrong.0);
        stays(&mut c, 1001, |c| order(c, &body));
    }
    for wrong in halves(Address(lease_in(&binding().order_package))) {
        let body = body_with(&|o, _| o.lease = wrong.0);
        stays(&mut c, 1001, |c| order(c, &body));
    }
    // The seller signed the order for the wallet that sends it.
    for wrong in halves(common::addr(wallet(6))) {
        let body = body_with(&|o, _| o.ordering_wallet = wrong.0);
        stays(&mut c, 1001, |c| {
            c.call(common::avm(wrong), "miner.order.order", &body, PRICE)
        });
    }
    assert_eq!(order(&mut c, &body_with(&|_, _| {})).status_code, 0);

    let ordering = common::addr(wallet(6));
    let with_wallet = |body: &str, a: Address| {
        let changed = body.replace(&hex(&ordering.0), &hex(&a.0));
        assert_ne!(changed, body);
        changed
    };
    let (mut c, body) = (ordered(), delivered_body(1, 0xaa));
    for wrong in halves(ordering) {
        stays(&mut c, 1001, |c| deliver(c, &with_wallet(&body, wrong)));
    }
    assert_eq!(deliver(&mut c, &body).status_code, 0);

    let (mut c, body) = (deleting(), deletion_body(1, [0xaa; 32], 0, MODULE, 1));
    for wrong in halves(ordering) {
        stays(&mut c, 1001, |c| confirm(c, &with_wallet(&body, wrong)));
    }
    assert_eq!(confirm(&mut c, &body).status_code, 0);
}

/// G11: a refusal of the turnover request counts only as the answer to a message of this contract.
#[test]
fn a_turnover_refusal_counts_only_for_the_whole_address_of_the_contract() {
    let mut c = superseded();
    let mut answer = |cause_address: AccountAddress| {
        let callback = CallbackHeader {
            cause_msg_hash: [7; 32],
            cause_address,
            status_code: 1006,
        };
        let id = method("miner.order.transfer");
        c.raw(store(), id, Vec::new(), 0, Some(callback))
    };
    for wrong in halves(common::addr(ORDER)) {
        refused(&answer(common::avm(wrong)), 1001);
    }
    assert_eq!(names(&answer(ORDER)), ["tee.call.failed"]);
}

/// R7: a repeated release has no effect; another sender is refused after the release as before it.
#[test]
fn a_repeated_release_changes_nothing_and_stays_the_lease_s_alone() {
    let mut c = ordered();
    assert_eq!(release(&mut c).event_intents.len(), 1);
    no_effect(&mut c, release);
    for from in halves(common::addr(lease_at())).map(common::avm) {
        let call = |c: &mut Chain| c.call(from, "miner.order.release_daughter", ORDER_1, 0);
        stays(&mut c, 1001, call);
    }
}
