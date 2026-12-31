//! W6: which wallet, order and epoch an answer of the Nitro verifier contract may change.
use super::*;

const EPOCH: u64 = 1_860_000_000;

/// The same answer signed for another wallet.
fn for_wallet(body: &[u8], wallet: Address) -> Vec<u8> {
    let json = core::str::from_utf8(&body[4..]).unwrap();
    let (ours, theirs) = (deployment_hex(&me().0), deployment_hex(&wallet.0));
    assert_eq!(json.matches(&ours).count(), 1);
    k1::abi_bytes(json.replace(&ours, &theirs).as_bytes())
}

/// Orders a machine and joins the order number of the native callback.
fn ordered(state: &[u8], nonce: u64, order: u64) -> Vec<u8> {
    let pending = testing::state(&buy_machine(state, nonce));
    let number = order.to_le_bytes().to_vec();
    testing::state(&order_callback(
        &pending,
        order_destination(),
        nonce,
        0,
        number,
    ))
}

fn changes_nothing(state: &[u8], out: &MessageOutput) {
    if status(out) == 0 {
        assert_eq!(testing::state(out), state);
        assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
    }
}

/// The operator, the order number and the machine are the same in every answer here; each of
/// the wallet and the epoch alone decides whether it counts.
#[test]
fn an_answer_counts_only_for_its_own_wallet_and_never_with_an_older_epoch() {
    let (dapp, account) = (me().dapp_id(), me().account_id());
    let others = [
        Address::new(dapp, [0x61; 32]),
        Address::new([0x61; 32], account),
        k1::wallet(&shared(), &miner().verifying_key().to_bytes()),
    ];

    // A paid order, answered before and after its number arrives, and a failed attempt.
    let pending = testing::state(&buy_machine(&fresh(), 1));
    let first = ordered(&fresh(), 1, 7);
    let success = deployment_body(7, HW, EPOCH, 10, true);
    let failure = deployment_body(7, HW, EPOCH, 10, false);
    for state in [&pending, &first] {
        for other in others {
            for (success, body) in [(true, &success), (false, &failure)] {
                let out = nitro_answer(state, success, for_wallet(body, other));
                changes_nothing(state, &out);
            }
        }
    }
    let machine = testing::state(&nitro_answer(&first, true, success));
    assert_eq!(wallet(&machine).machine, Some((HW, EPOCH)));

    // The next paid order of this wallet and a recheck of its machine.
    let next = ordered(&machine, 2, 8);
    let hw = [0x41; 32];
    for (state, order) in [(&next, 8), (&machine, 0)] {
        let answer = |epoch| deployment_body(order, hw, epoch, 11, true);
        changes_nothing(state, &nitro_answer(state, true, answer(EPOCH - 1)));
        for other in others {
            let foreign = for_wallet(&answer(EPOCH), other);
            changes_nothing(state, &nitro_answer(state, true, foreign));
        }
        for epoch in [EPOCH, EPOCH + 1] {
            let out = nitro_answer(state, true, answer(epoch));
            let state = wallet(&testing::state(&out));
            assert_eq!(state.machine, Some((hw, epoch)), "order {order}");
            assert!(state.pending_deployment.is_none());
        }
    }
}
