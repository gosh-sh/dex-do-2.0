//! A ballot is what its message really carries, and a reclaim is judged by its sender and its
//! funding before the proposal answers it.
use super::*;

#[test]
fn a_ballot_without_its_whole_amount_attached_is_refused() {
    let raw = fresh();
    let with = |attached: u128, declared: u128| {
        let mut c = ballot(3, ID, CHOICE_YES, 0, attached, OPENED);
        c.value.retain(|(_, amount)| *amount > 0);
        let mut body = Vote::from_body(&c.body).unwrap();
        body.locked = declared;
        c.body = body.to_body();
        c
    };
    for (attached, declared) in [
        (0, 0),
        (0, 2 * N),
        (2 * N, 0),
        (2 * N, 2 * N - 1),
        (2 * N, 2 * N + 1),
        (2 * N - 1, 2 * N),
        (2 * N + 1, 2 * N),
    ] {
        refused(&raw, with(attached, declared), status::MALFORMED);
    }
    let state = data(&ok(&raw, with(2 * N, 2 * N)).0);
    assert_eq!((state.yes, state.no, state.held), (2 * N, 0, 2 * N));
}

#[test]
fn a_reclaim_is_refused_without_its_sender_or_funding_and_otherwise_answered() {
    let (raw, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, 4 * N, OPENED));
    // Before the result every otherwise valid reclaim is answered with the existing funded SHELL tariff but no NACKL.
    let valid = reclaim(3, ID, CHOICE_YES, 4 * N, CLOSES);
    for who in [boost(4), root(), a(9), k1::wallet(&shared(), &[3; 32])] {
        let mut foreign = valid.clone();
        foreign.from = Caller::Internal(avm(who));
        refused(&raw, foreign, status::UNAUTHORIZED);
    }
    for shell in [0, 1, 9_999_999] {
        let mut short = valid.clone();
        short.value = vec![(SHELL_CURRENCY_ID, shell)];
        refused(&raw, short, status::NOT_COVERED);
    }
    let mut funded = valid;
    funded.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_REPLY_FUNDING)];
    let (same, out) = ok(&raw, funded);
    assert_eq!(same, raw, "the ballot stays held");
    assert!(out.event_intents.is_empty() && out.callback_intents.is_empty());
    let [answer] = &out.outbound_intents[..] else {
        panic!("one answer")
    };
    assert_eq!(
        (answer.destination, answer.method_id),
        (avm(boost(3)), method::BOOSTS_RECLAIM_RESULT)
    );
    assert_eq!(answer.extra, common::shell(ROOT_REPLY));
    assert_eq!(
        VoteResult::from_body(&answer.body).unwrap(),
        VoteResult {
            id: ID,
            choice: CHOICE_YES,
            locked: 4 * N,
            amount: 4 * N,
            accepted: false,
        }
    );
}
