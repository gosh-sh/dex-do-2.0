//! Ballots and reclaims whose native outcome is not known yet: what settles exactly one of them, and
//! what leaves every one as it is.
use super::*;

/// The native callback of the Boosts' own request `lt`, as `child` returns it.
fn callback(child: Address, lt: u64, status_code: u32, value: Vec<(u32, u128)>) -> Call {
    let mut c = from(child, lt, vec![], value);
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [1; 32],
        cause_address: avm(me()),
        status_code,
    });
    c
}

fn nackl(amount: u128) -> Vec<(u32, u128)> {
    vec![(NACKL_CURRENCY_ID, amount)]
}

/// Refused or ignored, the message changes nothing and sends nothing.
fn inert(s: &[u8], c: Call) {
    let out = call(s, c);
    assert!(
        out.outbound_intents.is_empty() && out.event_intents.is_empty(),
        "{out:?}"
    );
    if out.status_code == 0 {
        assert_eq!(testing::state(&out), s);
    } else {
        assert!(out.state_update.is_none());
    }
}

#[test]
fn only_the_votes_own_refusal_with_the_whole_ballot_restores_its_custody() {
    let request = vote(3, 450 * N);
    let lt = request.created_lt;
    let s = ok(&locked(900 * N), request).0;
    let refusal = |child, lt, value: Vec<(u32, u128)>| callback(child, lt, status::CLOSED, value);
    let exact = refusal(proposal(3), lt, nackl(450 * N));
    let mut foreign_cause = exact.clone();
    foreign_cause.callback.as_mut().unwrap().cause_address = avm(wallet());
    for wrong in [
        foreign_cause,
        refusal(proposal(3), lt + 1, nackl(450 * N)),
        refusal(proposal(3), lt - 1, nackl(450 * N)),
        refusal(proposal(4), lt, nackl(450 * N)),
        refusal(root(), lt, nackl(450 * N)),
        refusal(proposal(3), lt, nackl(450 * N - 1)),
        refusal(proposal(3), lt, nackl(450 * N + 1)),
        refusal(proposal(3), lt, vec![]),
        refusal(proposal(3), lt, [nackl(450 * N), vec![(3, 1)]].concat()),
        // The proposal's acceptance is its own answer, not the callback of the request.
        callback(proposal(3), lt, 0, vec![]),
    ] {
        inert(&s, wrong);
    }
    let (s, out) = ok(&s, exact.clone());
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
    let after = state(&s);
    assert_eq!(after.locked, 900 * N);
    assert!(after.votes.is_empty() && after.pending_votes.is_empty());
    inert(&s, exact);
}

#[test]
fn equal_votes_are_two_ballots_and_each_outcome_settles_one() {
    let first = vote(3, 10 * N);
    let second = vote(3, 10 * N);
    let (first_lt, second_lt) = (first.created_lt, second.created_lt);
    let s = ok(&locked(900 * N), first.clone()).0;
    // The same native message is not a second ballot.
    inert(&s, first);
    let s = ok(&s, second).0;
    let places = |s: &[u8]| {
        let s = state(s);
        let open: Vec<_> = s.pending_votes.iter().map(|p| p.callback_id).collect();
        (s.locked, s.committed(), open)
    };
    assert_eq!(places(&s), (880 * N, 0, vec![first_lt, second_lt]));

    let accepted = voted(3, CHOICE_YES, 10 * N, 10 * N);
    let refusal = |lt| callback(proposal(3), lt, status::CLOSED, nackl(10 * N));
    // The proposal took the first one; the second one is unknown until its own outcome arrives.
    let one = ok(&s, accepted.clone()).0;
    assert_eq!(places(&one), (880 * N, 10 * N, vec![second_lt]));
    let both = ok(&one, accepted.clone()).0;
    assert_eq!(places(&both), (880 * N, 20 * N, vec![]));
    let mixed = ok(&one, refusal(second_lt)).0;
    assert_eq!(places(&mixed), (890 * N, 10 * N, vec![]));
    // The proposal refused the first one.
    let one = ok(&s, refusal(first_lt)).0;
    assert_eq!(places(&one), (890 * N, 0, vec![second_lt]));
    let mixed = ok(&one, accepted.clone()).0;
    assert_eq!(places(&mixed), (890 * N, 10 * N, vec![]));
    // No outcome settles a ballot twice.
    for s in [&both, &mixed] {
        inert(s, accepted.clone());
        inert(s, refusal(first_lt));
        inert(s, refusal(second_lt));
    }
}

#[test]
fn a_vote_without_available_nackl_sends_nothing() {
    // An empty lock, and a lock whose NACKL is all in another ballot.
    let committed = ok(&locked(450 * N), vote(3, 450 * N)).0;
    let recorded = ok(&committed, voted(3, CHOICE_YES, 450 * N, 450 * N)).0;
    for s in [fresh(), committed, recorded] {
        assert_eq!(state(&s).locked, 0);
        assert_eq!(refused(&s, vote(4, N)), status::MALFORMED);
        assert_eq!(refused(&s, vote(4, 0)), status::MALFORMED);
    }
}

#[test]
fn only_the_reclaims_own_refusal_restores_its_side_and_not_the_other_one() {
    let s = ok(&holding(), vote_with(3, CHOICE_NO, 100 * N, 0)).0;
    let s = ok(&s, voted(3, CHOICE_NO, 100 * N, 100 * N)).0;
    let before = state(&s);
    let (s, out) = ok(&s, reclaim(3));
    let handler = |choice| {
        out.callback_intents
            .iter()
            .find(|c| {
                let request = &out.outbound_intents[c.outbound_index as usize];
                Reclaim::from_body(&request.body).unwrap().choice == choice
            })
            .unwrap()
            .handler_method_id
    };
    let (yes, no) = (handler(CHOICE_YES), handler(CHOICE_NO));
    assert_ne!(yes, no);
    // The historical split diagnostic and a refusal by the proposal itself.
    for status_code in [58, status::NOT_COVERED] {
        let refusal = |child, handler, value| callback(child, handler, status_code, value);
        let mut foreign_cause = refusal(proposal(3), no, vec![]);
        foreign_cause.callback.as_mut().unwrap().cause_address = avm(wallet());
        for wrong in [
            foreign_cause,
            refusal(proposal(4), no, vec![]),
            refusal(root(), no, vec![]),
            refusal(proposal(3), yes.max(no) + 1, vec![]),
            refusal(proposal(3), yes.min(no) - 1, vec![]),
            refusal(proposal(3), no, nackl(1)),
            refusal(proposal(3), no, nackl(100 * N)),
            callback(proposal(3), no, 0, vec![]),
        ] {
            inert(&s, wrong);
        }
        let exact = refusal(proposal(3), no, vec![]);
        let (half, out) = ok(&s, exact.clone());
        assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
        let restored = state(&half);
        assert_eq!(restored.locked, before.locked, "nothing becomes available");
        assert_eq!(restored.votes, [before.votes[1]]);
        let [open] = restored.pending_votes[..] else {
            panic!("the other side stays asked")
        };
        assert_eq!((open.callback_id, open.record), (yes, before.votes[0]));
        inert(&half, exact);
        assert_eq!(refused(&half, reclaim(3)), status::NOT_READY);

        let whole = ok(&half, refusal(proposal(3), yes, vec![])).0;
        let mut restored = state(&whole);
        restored.votes.sort_by_key(|v| v.choice);
        assert_eq!(restored.votes, before.votes);
        assert!(restored.pending_votes.is_empty());
        assert_eq!(ok(&whole, reclaim(3)).1.outbound_intents.len(), 2);
    }
}

#[test]
fn a_foreign_an_unfunded_and_an_unanswered_reclaim_are_different_outcomes() {
    let s = holding();
    for who in [a(9), root(), proposal(3)] {
        let mut foreign = reclaim(3);
        foreign.from = Caller::Internal(avm(who));
        assert_eq!(refused(&s, foreign), status::UNAUTHORIZED);
    }
    // One request: the paid route, the reply that it carries and its callback.
    let cost = tee_market_api::BOOSTS_VOTE_FUNDING;
    let with_shell = |shell| {
        let mut c = reclaim(3);
        c.balance = vec![(SHELL_CURRENCY_ID, shell)];
        c
    };
    assert_eq!(refused(&s, with_shell(cost - 1)), status::NOT_COVERED);
    let (waiting, out) = ok(&s, with_shell(cost));
    let [request] = &out.outbound_intents[..] else {
        panic!("one request")
    };
    assert_eq!(
        request.extra,
        common::shell(tee_market_api::ROOT_REPLY_FUNDING)
    );
    // Without an answer the ballot is neither available nor reclaimable, and nothing else is.
    assert_eq!(state(&waiting).locked, state(&s).locked);
    assert!(state(&waiting).votes.is_empty());
    for id in [3, 4] {
        assert_eq!(refused(&waiting, reclaim(id)), status::NOT_READY);
    }
}

#[test]
fn a_prepaid_ballot_refusal_leaves_one_thousand_work_portions_intact() {
    let mut before = super::super::tests::large_level_callback_state(1000, 3, 5, false);
    before.locked = 9 * N;
    let original = super::super::tests::callback_state_raw(&before);
    assert_eq!(before.taps.len() + before.old_taps.len(), 1000);
    for pos in [0, 2, 4] {
        let mut expected = before.clone();
        let vote = expected.pending_votes.remove(pos);
        expected.locked += vote.record.locked;
        let reply = callback(
            vote.record.proposal,
            vote.callback_id,
            status::CLOSED,
            nackl(vote.record.locked),
        );
        let (raw, out) = ok(&original, reply);
        assert!(
            out.outbound_intents.is_empty()
                && out.event_intents.is_empty()
                && out.callback_intents.is_empty()
        );
        let after = state(&raw);
        assert_eq!(after.pending_votes, expected.pending_votes);
        assert_eq!(after.locked, expected.locked);
        assert_eq!(after.taps, before.taps);
        assert_eq!(after.old_taps, before.old_taps);
        assert_eq!(raw.len(), original.len());
        assert!(raw.iter().zip(&original).filter(|(a, b)| a != b).count() <= 17);
    }
}
