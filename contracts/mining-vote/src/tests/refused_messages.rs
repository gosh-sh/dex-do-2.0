//! What a native refusal of its own messages leaves of a vote child, and what it publishes and keeps
//! (`TEE_Boosts_NACKL_Vote.md` §1, §3 and §4).
use super::*;

/// V §1: the opening event names the end of the vote.
#[test]
fn the_opening_event_names_the_end_of_the_vote() {
    let output = testing::init::<MiningVote>(deploy());
    let [opened] = &output.event_intents[..] else {
        panic!("one opened event")
    };
    assert_eq!(opened.event_name, "tee.mining_vote.opened");
    assert_eq!(testing::field(opened, "closes_at"), Some(CLOSES.into()));
}

/// MK-11.184.03: the child asks for no callback of the initial notice, of a taken ballot or of a
/// returned one, and a refusal that reaches it anyway changes nothing and sends nothing again.
#[test]
fn a_refused_notice_changes_nothing_and_is_not_sent_again() {
    let terms = MiningVoteInit {
        root_account: [0; 32],
        initial_ballot: Some(tee_market_api::InitialBallot {
            request_id: 5,
            wallet_key: [3; 32],
            choice: CHOICE_YES,
            amount: N,
        }),
        ..terms()
    };
    let started = k1::mining_vote(&root(), &PACKAGE, ID, &terms);
    let mut opening = deploy();
    opening.to = avm(started);
    opening.body = envelope(
        PACKAGE,
        root().account_id(),
        &ID.to_le_bytes(),
        &terms.to_bytes(),
    );
    opening.value = vec![(NACKL_CURRENCY_ID, N)];
    let opened = testing::init::<MiningVote>(opening);
    let (taken, vote) = ok(&fresh(), ballot(4, ID, CHOICE_YES, 0, 3 * N, OPENED));
    let (decided, _) = ok(&taken, finalize(CLOSES));
    let (returned, back) = ok(&decided, reclaim(4, ID, CHOICE_YES, 2 * N, CLOSES));

    for (me, raw, sent, notice) in [
        (
            started,
            testing::state(&opened),
            opened,
            method::BOOSTS_INITIAL_VOTE,
        ),
        (child(ID), taken, vote, method::BOOSTS_VOTE_RESULT),
        (child(ID), returned, back, method::BOOSTS_RECLAIM_RESULT),
    ] {
        let [message] = &sent.outbound_intents[..] else {
            panic!("one notice")
        };
        assert_eq!(message.method_id, notice);
        assert!(sent.callback_intents.is_empty());
        let carried: Vec<_> = message
            .extra
            .iter()
            .map(|c| (c.currency_id, c.amount))
            .collect();
        for handler in [0, data(&raw).callback_attempt, notice] {
            for value in [Vec::new(), carried.clone()] {
                let mut refusal = call(addr(message.destination), handler, vec![], CLOSES);
                refusal.to = avm(me);
                refusal.value = value;
                refusal.callback = Some(CallbackHeader {
                    cause_msg_hash: [11; 32],
                    cause_address: avm(me),
                    status_code: 58,
                });
                let output = testing::call::<MiningVote>(&raw, refusal);
                assert_ne!(output.status_code, 0);
                assert_refusal(&output, output.status_code);
            }
        }
    }
}

/// MK-12.184.04: the tariff that a refused result returns is ordinary balance. A second dispatch needs
/// the price of one dispatch and no more, and the last sweep leaves nothing of it behind.
#[test]
fn a_refused_result_keeps_no_tariff_apart() {
    let (raw, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, 4 * N, OPENED));
    let (waiting, dispatch) = ok(&raw, finalize(CLOSES));
    let mut refusal = result_callback(&dispatch, 58);
    refusal.value = vec![(SHELL_CURRENCY_ID, ROOT_FEE)];
    let (ready, output) = ok(&waiting, refusal);
    assert!(output.outbound_intents.is_empty() && output.event_intents.is_empty());
    let mut expected = data(&waiting);
    expected.awaiting_result = false;
    assert_eq!(data(&ready), expected);

    let retry = |shell| {
        let mut retry = finalize(CLOSES);
        retry.value.clear();
        retry.balance = vec![(NACKL_CURRENCY_ID, 4 * N), (SHELL_CURRENCY_ID, shell)];
        retry
    };
    refused(
        &ready,
        retry(ROOT_FEE + RESULT_ROUTE + tee_market_api::CALLBACK_FEE - 1),
        status::NOT_COVERED,
    );
    let second = testing::call::<MiningVote>(
        &ready,
        retry(ROOT_FEE + RESULT_ROUTE + tee_market_api::CALLBACK_FEE),
    );
    let (empty, _) = ok(
        &testing::state(&second),
        reclaim(3, ID, CHOICE_YES, 4 * N, CLOSES),
    );
    let mut applied = result_callback(&second, 0);
    applied.balance = vec![(SHELL_CURRENCY_ID, ROOT_FEE + MINING_ROUTE)];
    let (_, swept) = ok(&empty, applied);
    let [sweep] = &swept.outbound_intents[..] else {
        panic!("one sweep")
    };
    assert_eq!(sweep.method_id, method::ROOT_VOTE_FUNDS);
    assert_eq!(sweep.extra, common::shell(ROOT_FEE));
}

/// MK-11.184.03 and MK-12.184.04: after its last sweep the child stays with its tally, and a refusal
/// of that sweep authorizes no second one and no other result.
#[test]
fn the_child_outlives_its_sweep_with_its_tally_and_without_a_new_authorization() {
    let (raw, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, 2 * N, OPENED));
    let (raw, _) = ok(&raw, ballot(4, ID, CHOICE_NO, 0, N, OPENED));
    let (raw, decision) = ok(&raw, finalize(CLOSES));
    let (raw, _) = ok(&raw, reclaim(3, ID, CHOICE_YES, 2 * N, CLOSES));
    let (raw, _) = ok(&raw, reclaim(4, ID, CHOICE_NO, N, CLOSES));
    let mut applied = result_callback(&decision, 0);
    applied.balance = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_REPLY_FUNDING)];
    let (done, swept) = ok(&raw, applied);
    let [sweep] = &swept.outbound_intents[..] else {
        panic!("one sweep")
    };
    assert_eq!(sweep.method_id, method::ROOT_VOTE_FUNDS);
    assert!(swept.callback_intents.is_empty());
    let kept = data(&done);
    assert_eq!((kept.yes, kept.no, kept.held), (2 * N, N, 0));

    for handler in [
        0,
        kept.callback_attempt - 1,
        kept.callback_attempt,
        kept.callback_attempt + 1,
        method::ROOT_VOTE_FUNDS,
    ] {
        let mut refusal = result_callback(&decision, 58);
        refusal.method = handler;
        refusal.value = vec![(
            SHELL_CURRENCY_ID,
            tee_market_api::ROOT_REPLY_FUNDING - MINING_ROUTE,
        )];
        let output = testing::call::<MiningVote>(&done, refusal);
        assert_ne!(output.status_code, 0);
        assert_refusal(&output, output.status_code);
    }
    refused(&done, finalize(CLOSES + 1), status::CLOSED);
    let (same, answer) = ok(&done, reclaim(3, ID, CHOICE_YES, 2 * N, CLOSES + 1));
    assert_eq!(same, done);
    assert!(!reply(&answer, boost(3), method::BOOSTS_RECLAIM_RESULT, 0).accepted);
}
