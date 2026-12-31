//! K1 (`TEE_Market.md` §5.1): a contract compares whole addresses, because the DApp is not in the
//! formula of an account. Every message here is taken as it stands, and has no effect with one half of
//! one address exchanged.
use super::pending_custody::{creation, opened};
use super::*;

const OTHER: [u8; 32] = [0x99; 32];

/// The right account in another DApp, and another account of the right DApp.
fn halves(right: Address) -> [Address; 2] {
    [
        Address::new(OTHER, right.account_id()),
        Address::new(right.dapp_id(), OTHER),
    ]
}

fn deliver(s: &[u8], c: Call, events: &[(Address, EventIntent)]) -> MessageOutput {
    if events.is_empty() || matches!(c.from, Caller::External(_)) {
        return testing::call::<Boosts>(s, c);
    }
    testing::call_with_events::<Boosts>(s, c, events)
}

fn refused_whole(out: &MessageOutput, code: u32) {
    assert_eq!(out.status_code, code, "{out:?}");
    assert!(out.state_update.is_none());
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
}

#[test]
fn every_call_is_taken_only_from_the_whole_address_of_its_sender() {
    let held = holding();
    let voting = ok(&held, vote(3, N)).0;
    let reclaiming = ok(&held, reclaim(3)).0;
    let created = ok(&locked(N), creation(N, 77)).0;
    let (first, rings) = opened(3, 77, CHOICE_YES, N);
    let idle = IdleCredit {
        earned_from: 6_000,
        earned_to: 7_000,
    };
    let idle = from(root(), method::BOOSTS_IDLE_CREDIT, idle.to_body(), vec![]);
    let returned = result(
        method::BOOSTS_RECLAIM_RESULT,
        3,
        CHOICE_YES,
        450 * N,
        450 * N,
        true,
        450 * N,
    );
    for (s, call, events) in [
        (&held, vote(3, N), &rings[..]),
        (&held, creation(N, 77), &[]),
        (&held, reclaim(3), &[]),
        (&held, idle, &[]),
        (&created, first, &rings),
        (&voting, voted(3, CHOICE_YES, N, N), &[]),
        (&reclaiming, returned, &[]),
    ] {
        let Caller::Internal(right) = call.from else {
            panic!("an internal sender")
        };
        let internal = halves(addr(right)).map(|other| Caller::Internal(avm(other)));
        let external = Caller::External(right.account_id);
        for stranger in internal.into_iter().chain([external]) {
            let mut wrong = call.clone();
            wrong.from = stranger;
            refused_whole(&deliver(s, wrong, events), status::UNAUTHORIZED);
        }
        assert_eq!(deliver(s, call, events).status_code, 0);
    }
}

/// Vote §4: the vote names its proposal, and the root and the proposal prove it with one event each.
#[test]
fn a_vote_compares_its_proposal_and_the_sources_of_both_events_whole() {
    let s = locked(N);
    let call = vote(3, N);
    let rings = opened(3, 77, CHOICE_YES, N).1;
    for other in halves(proposal(3)) {
        let mut wrong = call.clone();
        let mut body = BoostsVote::from_body(&call.body).unwrap();
        body.proposal = other;
        wrong.body = body.to_body();
        let mut events = rings.clone();
        events[1].0 = other;
        events[1].1.topics = vec![other.0.to_vec()];
        refused_whole(&deliver(&s, wrong, &events), status::UNAUTHORIZED);
    }
    for (ring, (source, _)) in rings.iter().enumerate() {
        for other in halves(*source) {
            let mut events = rings.clone();
            events[ring].0 = other;
            refused_whole(&deliver(&s, call.clone(), &events), status::NOT_READY);
            let mut events = rings.clone();
            events[ring].1.topics = vec![other.0.to_vec()];
            refused_whole(&deliver(&s, call.clone(), &events), status::UNAUTHORIZED);
        }
    }
    assert_eq!(deliver(&s, call, &rings).status_code, 0);
}

/// M §2.2: a callback counts for the contract that was called, about a message of this contract.
#[test]
fn a_callback_counts_only_from_the_whole_peer_about_the_whole_boosts() {
    let held = holding();
    let (request, asked) = (vote(3, N), reclaim(3));
    let refund = vec![(NACKL_CURRENCY_ID, N)];
    let voting = ok(&held, request.clone()).0;
    let reclaiming = ok(&held, asked.clone()).0;
    for (s, peer, handler, value, restored, events) in [
        (voting, proposal(3), request.created_lt, refund, true, 0),
        (reclaiming, proposal(3), asked.created_lt, vec![], true, 0),
        (held, root(), method::ROOT_TAP_REWARD, vec![], false, 1),
    ] {
        let answer = |peer: Address, cause: Address| {
            let mut c = from(peer, handler, vec![], value.clone());
            c.callback = Some(CallbackHeader {
                cause_msg_hash: [1; 32],
                cause_address: avm(cause),
                status_code: status::CLOSED,
            });
            testing::call::<Boosts>(&s, c)
        };
        let effect = |out: &MessageOutput| {
            let changed = out.state_update.is_some() && testing::applied(&s, out) != s;
            assert!(out.outbound_intents.is_empty());
            (changed, out.event_intents.len())
        };
        for other in halves(peer) {
            assert_eq!(effect(&answer(other, me())), (false, 0));
        }
        for other in halves(me()) {
            assert_eq!(effect(&answer(peer, other)), (false, 0));
        }
        assert_eq!(effect(&answer(peer, me())), (restored, events));
    }
}
