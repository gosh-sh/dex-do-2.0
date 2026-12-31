//! The package an Init must name, the operator and machine an answer must name, and the platform
//! byte that the Book and a Stream read.
use super::*;

/// K1: the Init names this Wallet's Boosts package; one changed byte is `malformed` in either mode
/// and leaves no Wallet and no Boosts.
#[test]
fn an_init_names_the_configured_boosts_package_and_rejects_zero() {
    let init = |ids: &tee_market_api::Ids, mode| {
        owner_init_for(&k1::shared(&DAPP, ids), mode == method::INIT_WITH_MIGRATION)
    };
    for mode in [0, method::INIT_WITH_MIGRATION] {
        let (_, _, good) = init(&ids(), mode);
        assert_eq!(status(&good), 0);
        assert_eq!(good.outbound_intents.len(), 1);
        for at in [0, 31] {
            let mut configured = ids();
            configured.packages.boosts[at] ^= 1;
            let shared = k1::shared(&DAPP, &configured);
            let (address, _, out) = init(&configured, mode);
            assert_eq!(status(&out), 0);
            let [child] = out.outbound_intents.as_slice() else {
                panic!("one child")
            };
            let code = boosts_code_for(&shared);
            assert_eq!(child.destination, avm(k1::boosts(&shared, &address)));
            assert_eq!(&child.body[40..72], &configured.packages.boosts);
            assert_eq!(&child.body[8..40], &code.selected_code_id);
            assert_eq!(wallet(&testing::state(&out)).shared, shared);
        }
        let mut zero = ids();
        zero.packages.boosts = [0; 32];
        assert_eq!(status(&init(&zero, mode).2), status::MALFORMED);
    }
}

/// `body` with the one hexadecimal text of `from` replaced by that of `to`.
fn with(body: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let json = core::str::from_utf8(&body[4..]).unwrap();
    let (from, to) = (deployment_hex(from), deployment_hex(to));
    assert_eq!(json.matches(&from).count(), 1);
    k1::abi_bytes(json.replace(&from, &to).as_bytes())
}

fn stays(state: &[u8], out: &MessageOutput) {
    assert_eq!(status(out), 0);
    assert_eq!(testing::state(out), state);
    assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
}

const OTHER_OPERATOR: Hash = [0x1b; 32];

/// W6, #33: an answer counts only for the operator whose order account sold the machine; the same
/// order number of another operator, before or after the number arrives, changes nothing, and an
/// answer signed for another wallet is `malformed`.
#[test]
fn an_answer_of_another_operator_or_wallet_delivers_nothing() {
    let answer = order_success(HW, 17);
    let foreign = with(&answer, &DEPLOY_OPERATOR, &OTHER_OPERATOR);
    let for_other = with(&answer, &me().0, &a(9).0);
    let number = |state: &[u8]| {
        let order = 7u64.to_le_bytes().to_vec();
        order_callback(state, order_destination(), 1, 0, order)
    };
    let pending = testing::state(&buy_machine(&fresh(), 1));
    let assigned = testing::state(&number(&pending));
    for state in [&pending, &assigned] {
        stays(state, &nitro_answer(state, true, foreign.clone()));
        let out = nitro_answer(state, true, for_other.clone());
        assert_eq!(status(&out), status::MALFORMED);
    }
    assert!(wallet(&assigned).pending_deployment.is_some());
    // After the foreign answer the number alone delivers nothing; the true answer still does.
    let out = number(&testing::state(&nitro_answer(&pending, true, foreign)));
    assert!(wallet(&testing::state(&out)).machine.is_none());
    assert!(out.event_intents.is_empty());
    let out = nitro_answer(&assigned, true, answer);
    assert_eq!(names(&out), [event::MACHINE]);
    assert_eq!(wallet(&testing::state(&out)).machine, Some((HW, 17)));
}

/// W6, #33: the order account and the wallet of an answer are compared whole: one half of the right
/// address with a foreign other half delivers nothing, before and after the number.
#[test]
fn an_answer_matches_the_whole_order_account_and_the_whole_wallet() {
    let answer = order_success(HW, 17);
    for destination in testing::halves(order_destination()) {
        let body = format!(r#"{{"provider":7,"release_id":"{}"}}"#, "13".repeat(32));
        let args = send_args(
            destination,
            method::MINER_ORDER,
            k1::abi_bytes(body.as_bytes()),
        );
        let bought = send(&fresh(), Caller::External(key()), 1, &args, NOW);
        assert_eq!(status(&bought), 0);
        let pending = testing::state(&bought);
        let number = order_callback(&pending, destination, 1, 0, 7u64.to_le_bytes().to_vec());
        let assigned = testing::state(&number);
        assert_eq!(wallet(&assigned).pending_deployment.unwrap().order, Some(7));
        for state in [&pending, &assigned] {
            stays(state, &nitro_answer(state, true, answer.clone()));
        }
    }
    let pending = testing::state(&buy_machine(&fresh(), 1));
    let number = 7u64.to_le_bytes().to_vec();
    let assigned = testing::state(&order_callback(&pending, order_destination(), 1, 0, number));
    for other in testing::halves(me()) {
        let foreign = with(&answer, &me().0, &other.0);
        for state in [&pending, &assigned] {
            let out = nitro_answer(state, true, foreign.clone());
            assert_eq!(status(&out), status::MALFORMED);
            assert!(out.state_update.is_none() && out.event_intents.is_empty());
        }
    }
    assert_eq!(
        names(&nitro_answer(&assigned, true, answer)),
        [event::MACHINE]
    );
}

/// W6: a later recheck of order 0 updates the hardware only for the paid operator, provider and
/// machine; one that differs in any of the three changes nothing.
#[test]
fn a_recheck_of_another_operator_provider_or_machine_changes_nothing() {
    let paid = with_machine(&fresh(), HW, 17);
    let hw = [0x42; 32];
    let recheck = |machine: &[u8]| answer_body(0, hw, 18, 11, true, None, machine);
    let good = recheck(b"machine");
    let provider = |name: &[u8]| {
        let mut wide = [0; 16];
        wide[..name.len()].copy_from_slice(name);
        wide
    };
    for body in [
        with(&good, &DEPLOY_OPERATOR, &OTHER_OPERATOR),
        with(&good, &provider(b"dummy"), &provider(b"other")),
        recheck(b"another"),
    ] {
        stays(&paid, &nitro_answer(&paid, true, body));
    }
    let out = nitro_answer(&paid, true, good);
    assert_eq!(names(&out), [event::MACHINE]);
    assert_eq!(wallet(&testing::state(&out)).machine, Some((hw, 18)));
}

/// W3, W6: a direct registration on VLEK evidence stands beside a paid machine order. Whether the
/// number or the signed answer of the order came first, the registration leaves the whole record of
/// the order as it was, and the order still brings its machine.
#[test]
fn a_direct_registration_leaves_the_record_of_a_paid_order() {
    let number = |state: &[u8]| {
        let order = 7u64.to_le_bytes().to_vec();
        order_callback(state, order_destination(), 1, 0, order)
    };
    let step = |answer: bool, state: &[u8]| match answer {
        true => nitro_answer(state, true, order_success(HW, 17)),
        false => number(state),
    };
    let report = verified_args(platform::SNP, evidence::VLEK);
    let direct = |state: &[u8]| testing::state(&verified(state, verifier(platform::SNP), &report));
    let bought = testing::state(&buy_machine(&fresh(), 1));
    for answer_first in [false, true] {
        let half = testing::state(&step(answer_first, &bought));
        for state in [&bought, &half] {
            let (before, after) = (wallet(state), wallet(&direct(state)));
            assert!(before.registration.is_none() && after.registration.is_some());
            assert!(before.pending_deployment.is_some());
            assert_eq!(
                (after.pending_deployment, after.paid_deployment),
                (before.pending_deployment, before.paid_deployment)
            );
            assert_eq!(after.machine, None);
        }
        let out = step(!answer_first, &direct(&half));
        assert_eq!(names(&out), [event::MACHINE]);
        assert_eq!(wallet(&testing::state(&out)).machine, Some((HW, 17)));
    }
}

/// G12: the platform byte of the 113 bytes that the Wallet writes is 1 for TDX and 2 for SNP.
#[test]
fn the_registration_names_tdx_as_one_and_snp_as_two() {
    for (platform, literal) in [(platform::TDX, 1u8), (platform::SNP, 2)] {
        let report = verified_args(platform, evidence::VLEK);
        let state = testing::state(&verified(&fresh(), verifier(platform), &report));
        let signed = send_args(
            a(9),
            method::STREAM_INVOICE,
            common::abi_bytes(&[0xC3; REGISTRATION_LEN + 48]),
        );
        let out = send(&state, Caller::External(key()), 1, &signed, NOW);
        assert_eq!(status(&out), 0);
        let sent = out.outbound_intents.last().unwrap();
        assert_eq!(REGISTRATION_LEN, 113);
        let written = &sent.body[4..4 + 113];
        assert_eq!(written[..32], miner().verifying_key().to_bytes());
        assert_eq!(written[64], literal);
    }
}
