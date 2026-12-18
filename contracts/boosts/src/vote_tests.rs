use super::tests::{fresh, me, root, state, wallet, RICH};
use super::*;
use common::avm;
use common::testing::{self, a, Call};
use tee_market_api::{BoostsVote, BoostsVoteReclaim, ProposalAddress, CHOICE_NO, CHOICE_YES};

const N: u128 = tee_market_api::MIN_BALLOT;
const KEY: [u8; 32] = [7; 32];

fn from(who: Address, m: u64, body: Vec<u8>, value: Vec<(u32, u128)>) -> Call {
    let mut c = Call::new(avm(me()), Caller::Internal(avm(who)), m, body, 7_000);
    c.seq_no = 10;
    c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
    c.value = value;
    c
}
fn ok(s: &[u8], c: Call) -> (Vec<u8>, MessageOutput) {
    let o = call(s, c);
    assert_eq!(o.status_code, 0, "{o:?}");
    (testing::state(&o), o)
}
fn refused(s: &[u8], c: Call) -> u32 {
    let o = call(s, c);
    assert!(
        o.state_update.is_none() && o.outbound_intents.is_empty() && o.event_intents.is_empty()
    );
    o.status_code
}
fn raw(st: &BoostsState) -> Vec<u8> {
    let mut r = vec![ROLE_BOOSTS];
    st.encode(&mut r);
    r
}
/// A joined Boosts holding `nackl` in its lock.
fn locked(nackl: u128) -> Vec<u8> {
    let body = NacklReply {
        epoch: 0,
        portions: 0,
    }
    .to_body();
    let s = ok(
        &fresh(),
        from(
            root(),
            method::BOOSTS_NACKL,
            body,
            vec![(NACKL_CURRENCY_ID, nackl)],
        ),
    )
    .0;
    let mut st = state(&s);
    st.wallet_key = Some(KEY);
    raw(&st)
}
const FACTORY_PACKAGE: [u8; 32] = [0xc1; 32];
fn init_hash(id: u64) -> [u8; 32] {
    tee_market_api::blake3::hash(&id.to_le_bytes())
}
fn proposal(id: u64) -> Address {
    Address::new(
        root().dapp_id(),
        tee_market_api::k1::account_id_from_init_hash(
            &FACTORY_PACKAGE,
            &root().account_id(),
            &id.to_le_bytes(),
            &init_hash(id),
        ),
    )
}

fn call(state: &[u8], c: Call) -> MessageOutput {
    if c.method != method::BOOSTS_VOTE {
        return testing::call::<Boosts>(state, c);
    }
    let vote = BoostsVote::from_body(&c.body).unwrap();
    let authorization = ProposalAddress {
        id: vote.id,
        account: proposal(vote.id).account_id(),
        closes_at: 20_000,
    };
    with_reads(state, &c, Some(authorization), Some(vote.id))
}

fn with_reads(
    state: &[u8],
    c: &Call,
    authorized: Option<ProposalAddress>,
    opened: Option<u64>,
) -> MessageOutput {
    let vote = BoostsVote::from_body(&c.body).unwrap();
    let mut events = Vec::new();
    if let Some(entry) = authorized {
        let package = if entry.account == proposal(vote.id).account_id() {
            FACTORY_PACKAGE
        } else {
            [0xff; 32]
        };
        events.push((
            root(),
            EventIntent {
                input_index: 0,
                kind: EventKind::Internal,
                event_class: tee_market_api::ROOT_VOTE_FACTORY_CLASS,
                event_name: tee_market_api::event::ROOT_VOTE_FACTORY.into(),
                topics: vec![root().0.to_vec()],
                fields_binary: common::event_fields(&[(
                    "package",
                    EventValue::Data(package.to_vec()),
                )]),
            },
        ));
    }
    if let Some(id) = opened {
        events.push((
            vote.proposal,
            EventIntent {
                input_index: 0,
                kind: EventKind::Internal,
                event_class: MINING_VOTE_OPENED_EVENT_CLASS,
                event_name: tee_market_api::event::MINING_VOTE_OPENED.into(),
                topics: vec![vote.proposal.0.to_vec()],
                fields_binary: common::event_fields(&[
                    (
                        "closes_at",
                        EventValue::U64(authorized.map_or(20000, |e| e.closes_at.into())),
                    ),
                    ("id", EventValue::U64(id)),
                    ("init_hash", EventValue::Data(init_hash(id).to_vec())),
                ]),
            },
        ));
    }
    testing::call_with_events::<Boosts>(state, c.clone(), &events)
}

fn vote_with(id: u64, choice: u8, amount: u128, free: u128) -> Call {
    let body = BoostsVote {
        id,
        proposal: proposal(id),
        choice,
        amount,
        wallet_key: KEY,
    }
    .to_body();
    let value = if free > 0 {
        vec![(NACKL_CURRENCY_ID, free)]
    } else {
        Vec::new()
    };
    from(wallet(), method::BOOSTS_VOTE, body, value)
}
fn vote(id: u64, amount: u128) -> Call {
    vote_with(id, CHOICE_YES, amount, 0)
}
/// The proposal's answer to a vote or reclaim of `id`/`choice` with `locked`
/// of `amount` from the lock, carrying `nackl`.
fn result(
    m: u64,
    id: u64,
    choice: u8,
    locked: u128,
    amount: u128,
    accepted: bool,
    nackl: u128,
) -> Call {
    let value = if nackl > 0 {
        vec![(NACKL_CURRENCY_ID, nackl)]
    } else {
        Vec::new()
    };
    let body = VoteResult {
        id,
        choice,
        locked,
        amount,
        accepted,
    }
    .to_body();
    from(proposal(id), m, body, value)
}
fn voted(id: u64, choice: u8, locked: u128, amount: u128) -> Call {
    result(
        method::BOOSTS_VOTE_RESULT,
        id,
        choice,
        locked,
        amount,
        true,
        0,
    )
}
fn reclaim(id: u64) -> Call {
    from(
        wallet(),
        method::BOOSTS_VOTE_RECLAIM,
        BoostsVoteReclaim {
            id,
            wallet_key: KEY,
        }
        .to_body(),
        Vec::new(),
    )
}
fn round_trips(s: &[u8]) {
    assert_eq!(BoostsState::from_bytes(&s[1..]).unwrap().to_bytes(), s[1..]);
}
fn withdraw() -> Call {
    from(wallet(), method::BOOSTS_WITHDRAW, KEY.to_body(), Vec::new())
}
/// A Boosts with 450 N in proposal 3 and 450 N still available.
fn holding() -> Vec<u8> {
    let s = ok(&locked(900 * N), vote_with(3, CHOICE_YES, 450 * N, 0)).0;
    ok(&s, voted(3, CHOICE_YES, 450 * N, 450 * N)).0
}

#[test]
fn a_vote_sends_only_recognized_locked_nackl_and_records_the_answer() {
    let s = locked(900 * N);
    let before = state(&s);
    let (s, o) = ok(&s, vote_with(3, CHOICE_YES, 450 * N, 0));
    let after = state(&s);
    assert_eq!(after.locked, 450 * N);
    assert!(after.votes.is_empty());
    assert_eq!(after.pending_votes.len(), 1);
    assert_eq!(
        (after.level, after.generation, after.balance),
        (before.level, before.generation, before.balance)
    );
    let m = &o.outbound_intents[0];
    assert_eq!(
        (m.destination, m.method_id),
        (avm(proposal(3)), method::MINING_VOTE_VOTE)
    );
    assert_eq!(
        m.extra
            .iter()
            .filter(|c| c.currency_id == NACKL_CURRENCY_ID)
            .map(|c| c.amount)
            .sum::<u128>(),
        450 * N
    );
    // Boosts funds the proposal's response.
    assert_eq!(
        m.extra
            .iter()
            .filter(|c| c.currency_id == SHELL_CURRENCY_ID)
            .map(|c| c.amount)
            .sum::<u128>(),
        ROOT_REPLY
    );
    assert_eq!(
        Vote::from_body(&m.body).unwrap(),
        Vote {
            id: 3,
            choice: CHOICE_YES,
            wallet_key: KEY,
            locked: 450 * N,
        }
    );
    assert_eq!(o.callback_intents.len(), 1);
    round_trips(&s);

    // Votes on other proposals do not wait for the answer.
    let (s2, _) = ok(&s, vote(4, N));
    assert_eq!(state(&s2).pending_votes.len(), 2);

    let mut stranger = voted(3, CHOICE_YES, 450 * N, 450 * N);
    stranger.from = Caller::Internal(avm(a(9)));
    assert_eq!(refused(&s, stranger), status::UNAUTHORIZED);
    // An accepted vote carries no NACKL.
    assert_eq!(
        refused(
            &s,
            result(
                method::BOOSTS_VOTE_RESULT,
                3,
                CHOICE_YES,
                450 * N,
                450 * N,
                true,
                N
            )
        ),
        status::MALFORMED
    );
    let (s, o) = ok(&s, voted(3, CHOICE_YES, 450 * N, 450 * N));
    let after = state(&s);
    assert_eq!(after.pending_votes.len(), 0);
    assert_eq!(
        after.votes,
        vec![VoteRecord {
            id: 3,
            proposal: proposal(3),
            choice: CHOICE_YES,
            locked: 450 * N,
            free: 0
        }]
    );
    assert_eq!(o.event_intents[0].event_name, event::VOTE);
    round_trips(&s);

    assert_eq!(refused(&s, vote(3, 501 * N)), status::MALFORMED);
    assert_eq!(refused(&s, vote(3, 0)), status::MALFORMED);
    assert_eq!(refused(&s, vote(3, N - 1)), status::MALFORMED);
    let mut stranger = vote(3, N);
    stranger.from = Caller::Internal(avm(a(9)));
    assert_eq!(refused(&s, stranger), status::UNAUTHORIZED);

    // A second accepted vote on the same proposal and choice adds to its
    // record; the other choice keeps its own.
    let s = ok(
        &ok(&s, vote_with(3, CHOICE_YES, N, 0)).0,
        voted(3, CHOICE_YES, N, N),
    )
    .0;
    let s = ok(
        &ok(&s, vote_with(3, CHOICE_NO, N, 0)).0,
        voted(3, CHOICE_NO, N, N),
    )
    .0;
    assert_eq!(
        state(&s).votes,
        vec![
            VoteRecord {
                id: 3,
                proposal: proposal(3),
                choice: CHOICE_YES,
                locked: 451 * N,
                free: 0
            },
            VoteRecord {
                id: 3,
                proposal: proposal(3),
                choice: CHOICE_NO,
                locked: N,
                free: 0
            }
        ]
    );
    round_trips(&s);
}

#[test]
fn native_vote_refusal_restores_custody_without_triggering_any_business_action() {
    let request = vote(3, 450 * N);
    let callback_id = request.created_lt;
    let s = ok(&locked(900 * N), request).0;
    let mut callback = from(
        proposal(3),
        callback_id,
        vec![],
        vec![(NACKL_CURRENCY_ID, 450 * N)],
    );
    callback.callback = Some(CallbackHeader {
        cause_msg_hash: [1; 32],
        cause_address: avm(me()),
        status_code: status::CLOSED,
    });
    let mut wrong = callback.clone();
    wrong.value[0].1 -= 1;
    assert_eq!(refused(&s, wrong), status::UNAUTHORIZED);
    let (s, out) = ok(&s, callback.clone());
    assert_eq!(state(&s).locked, 900 * N);
    assert!(state(&s).pending_votes.is_empty());
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
    assert_eq!(refused(&s, callback), status::UNAUTHORIZED);
}

#[test]
fn a_vote_names_the_wallet_key_the_boosts_knows() {
    let mut st = state(&locked(900 * N));
    st.wallet_key = Some([8; 32]);
    assert_eq!(refused(&raw(&st), vote(3, N)), status::UNAUTHORIZED);
    // A Boosts that never bought takes the key the proposal will check.
    st.wallet_key = None;
    let (s, _) = ok(&raw(&st), vote(3, N));
    assert_eq!(state(&s).wallet_key, None);
}

#[test]
fn withdrawal_breaks_the_board_but_does_not_release_votes() {
    let s = ok(&locked(900 * N), vote(3, 450 * N)).0;
    let before = state(&s);
    let (s, o) = ok(&s, withdraw());
    let after = state(&s);
    assert_eq!(after.locked, 0);
    assert_eq!(after.level, 0);
    assert_eq!(after.generation, before.generation + 1);
    assert_eq!(after.pending_votes, before.pending_votes);
    let level = o
        .outbound_intents
        .iter()
        .find(|m| m.method_id == method::ROOT_LEVEL_TRANSITION)
        .unwrap();
    assert_eq!(
        LevelUpdate::from_body(&level.body).unwrap().unlocked,
        450 * N
    );
    assert!(o
        .outbound_intents
        .iter()
        .any(|m| m.destination == avm(wallet())
            && m.extra
                .iter()
                .any(|c| c.currency_id == NACKL_CURRENCY_ID && c.amount == 450 * N)));
    let s = ok(&s, voted(3, CHOICE_YES, 450 * N, 450 * N)).0;
    let s = ok(&s, reclaim(3)).0;
    let (s, returned) = ok(
        &s,
        result(
            method::BOOSTS_RECLAIM_RESULT,
            3,
            CHOICE_YES,
            450 * N,
            450 * N,
            true,
            450 * N,
        ),
    );
    assert!(returned.outbound_intents.is_empty());
    assert_eq!((state(&s).locked, state(&s).level), (450 * N, 0));
    let (_, second) = ok(&s, withdraw());
    let level = second
        .outbound_intents
        .iter()
        .find(|m| m.method_id == method::ROOT_LEVEL_TRANSITION)
        .unwrap();
    assert_eq!(
        LevelUpdate::from_body(&level.body).unwrap().unlocked,
        450 * N
    );
}

#[test]
fn a_reclaim_returns_all_voted_nackl_to_the_boosts_lock() {
    let s = holding();
    assert_eq!(refused(&s, reclaim(4)), status::MALFORMED);
    let mut stranger = reclaim(3);
    stranger.from = Caller::Internal(avm(a(9)));
    assert_eq!(refused(&s, stranger), status::UNAUTHORIZED);

    let (s, o) = ok(&s, reclaim(3));
    let m = &o.outbound_intents[0];
    assert_eq!(
        (m.destination, m.method_id),
        (avm(proposal(3)), method::MINING_VOTE_RECLAIM)
    );
    assert_eq!(
        Reclaim::from_body(&m.body).unwrap(),
        Reclaim {
            id: 3,
            wallet_key: KEY,
            choice: CHOICE_YES,
            locked: 450 * N,
            amount: 450 * N
        }
    );
    assert_eq!(m.extra, common::shell(ROOT_REPLY));
    assert_eq!(o.callback_intents.len(), 1);
    // The record moved to pending, where it blocks another request.
    assert!(state(&s).votes.is_empty());
    assert_eq!(state(&s).pending_votes.len(), 1);
    assert_eq!(refused(&s, reclaim(3)), status::NOT_READY);
    round_trips(&s);

    let accepted = |nackl| {
        result(
            method::BOOSTS_RECLAIM_RESULT,
            3,
            CHOICE_YES,
            450 * N,
            450 * N,
            true,
            nackl,
        )
    };
    let mut stranger = accepted(450 * N);
    stranger.from = Caller::Internal(avm(a(9)));
    assert_eq!(refused(&s, stranger), status::UNAUTHORIZED);
    assert_eq!(refused(&s, accepted(449 * N)), status::MALFORMED);

    let (s, o) = ok(&s, accepted(450 * N));
    let after = state(&s);
    assert_eq!(
        (after.locked, after.committed(), after.pending_votes.len()),
        (900 * N, 0, 0)
    );
    assert!(o.outbound_intents.is_empty());
    assert_eq!(o.event_intents[0].event_name, event::VOTE_RETURNED);
    round_trips(&s);
}

#[test]
fn a_refused_reclaim_puts_the_record_back() {
    let s = ok(&holding(), reclaim(3)).0;
    let refusal = |nackl| {
        result(
            method::BOOSTS_RECLAIM_RESULT,
            3,
            CHOICE_YES,
            450 * N,
            450 * N,
            false,
            nackl,
        )
    };
    assert_eq!(refused(&s, refusal(N)), status::MALFORMED);
    let (s, o) = ok(&s, refusal(0));
    assert!(o.outbound_intents.is_empty());
    let after = state(&s);
    assert_eq!(after.pending_votes.len(), 0);
    assert_eq!(
        after.votes,
        vec![VoteRecord {
            id: 3,
            proposal: proposal(3),
            choice: CHOICE_YES,
            locked: 450 * N,
            free: 0
        }]
    );
    ok(&s, reclaim(3));
}

#[test]
fn native_reclaim_request_refusal_restores_only_the_original_commitment() {
    let request = reclaim(3);
    let callback_id = request.created_lt;
    let (s, out) = ok(&holding(), request);
    assert_eq!(out.callback_intents.len(), 1);
    assert_eq!(refused(&s, reclaim(3)), status::NOT_READY);
    let mut callback = from(
        proposal(3),
        callback_id,
        vec![],
        vec![(SHELL_CURRENCY_ID, ROOT_REPLY)],
    );
    callback.callback = Some(CallbackHeader {
        cause_msg_hash: [2; 32],
        cause_address: avm(me()),
        status_code: 58,
    });
    let mut wrong = callback.clone();
    wrong.from = Caller::Internal(avm(a(9)));
    assert_eq!(refused(&s, wrong), status::UNAUTHORIZED);
    let mut wrong = callback.clone();
    wrong.value.insert(0, (NACKL_CURRENCY_ID, N));
    assert_eq!(refused(&s, wrong), status::UNAUTHORIZED);
    let (s, out) = ok(&s, callback.clone());
    let restored = state(&s);
    assert_eq!(restored.locked, 450 * N);
    assert_eq!(restored.committed(), 450 * N);
    assert!(restored.pending_votes.is_empty());
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
    assert_eq!(refused(&s, callback), status::UNAUTHORIZED);
    // Only the Wallet can request a new reclaim after definitive refusal.
    ok(&s, reclaim(3));
}

#[test]
fn another_reclaim_waits_for_nackl_even_after_the_request_succeeds() {
    let s = holding();
    let s = ok(
        &ok(&s, vote(4, 100 * N)).0,
        voted(4, CHOICE_YES, 100 * N, 100 * N),
    )
    .0;
    let request = reclaim(3);
    let callback_id = request.created_lt;
    let (s, out) = ok(&s, request);
    assert_eq!(out.callback_intents.len(), 1);
    assert_eq!(refused(&s, reclaim(3)), status::NOT_READY);
    assert_eq!(refused(&s, reclaim(4)), status::NOT_READY);

    let mut callback = from(proposal(3), callback_id, vec![], vec![]);
    callback.callback = Some(CallbackHeader {
        cause_msg_hash: [2; 32],
        cause_address: avm(me()),
        status_code: 0,
    });
    let (after_callback, out) = ok(&s, callback);
    assert_eq!(after_callback, s);
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
    assert_eq!(refused(&s, reclaim(3)), status::NOT_READY);
    assert_eq!(refused(&s, reclaim(4)), status::NOT_READY);

    let s = ok(
        &s,
        result(
            method::BOOSTS_RECLAIM_RESULT,
            3,
            CHOICE_YES,
            450 * N,
            450 * N,
            true,
            450 * N,
        ),
    )
    .0;
    let after = state(&s);
    assert_eq!((after.locked, after.committed()), (800 * N, 100 * N));
    assert!(after.pending_votes.is_empty());
    let s = ok(&s, reclaim(4)).0;
    let s = ok(
        &s,
        result(
            method::BOOSTS_RECLAIM_RESULT,
            4,
            CHOICE_YES,
            100 * N,
            100 * N,
            true,
            100 * N,
        ),
    )
    .0;
    let after = state(&s);
    assert_eq!(
        (after.locked, after.committed(), after.pending_votes.len()),
        (900 * N, 0, 0)
    );
    round_trips(&s);
}

#[test]
fn another_reclaim_waits_for_all_choices_in_the_current_request() {
    let s = holding();
    let s = ok(
        &ok(&s, vote_with(3, CHOICE_NO, 100 * N, 0)).0,
        voted(3, CHOICE_NO, 100 * N, 100 * N),
    )
    .0;
    let s = ok(
        &ok(&s, vote(4, 100 * N)).0,
        voted(4, CHOICE_YES, 100 * N, 100 * N),
    )
    .0;
    let (s, out) = ok(&s, reclaim(3));
    assert_eq!(out.outbound_intents.len(), 2);
    assert_eq!(out.callback_intents.len(), 2);
    assert_eq!(state(&s).pending_votes.len(), 2);
    assert_eq!(refused(&s, reclaim(4)), status::NOT_READY);

    let s = ok(
        &s,
        result(
            method::BOOSTS_RECLAIM_RESULT,
            3,
            CHOICE_NO,
            100 * N,
            100 * N,
            true,
            100 * N,
        ),
    )
    .0;
    assert_eq!(state(&s).pending_votes.len(), 1);
    assert_eq!(refused(&s, reclaim(4)), status::NOT_READY);
    let s = ok(
        &s,
        result(
            method::BOOSTS_RECLAIM_RESULT,
            3,
            CHOICE_YES,
            450 * N,
            450 * N,
            true,
            450 * N,
        ),
    )
    .0;
    assert!(state(&s).pending_votes.is_empty());
    ok(&s, reclaim(4));
}

#[test]
fn a_vote_takes_only_nackl_and_shell() {
    let mut c = vote(3, N);
    c.value.push((7, 1));
    assert_eq!(refused(&locked(900 * N), c), status::MALFORMED);
}

#[test]
fn no_nackl_moves_until_the_root_authorizes_the_exact_initialized_child() {
    let state = locked(900 * N);
    let call = vote(3, 10 * N);
    let entry = ProposalAddress {
        id: 3,
        account: proposal(3).account_id(),
        closes_at: 20_000,
    };
    for (authorized, opened, status) in [
        (None, Some(3), status::NOT_READY),
        (Some(entry), None, status::NOT_READY),
        (
            Some(ProposalAddress {
                account: proposal(4).account_id(),
                ..entry
            }),
            Some(3),
            status::UNAUTHORIZED,
        ),
        (
            Some(ProposalAddress {
                closes_at: call.time,
                ..entry
            }),
            Some(3),
            status::NOT_READY,
        ),
        (Some(entry), Some(4), status::UNAUTHORIZED),
    ] {
        let out = with_reads(&state, &call, authorized, opened);
        assert_eq!(out.status_code, status);
        assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
    }
}

#[test]
fn a_delayed_vote_reply_uses_the_actual_pending_child_and_amount_once() {
    let (state, _) = ok(&locked(900 * N), vote_with(3, CHOICE_YES, 450 * N, 0));
    let correct = voted(3, CHOICE_YES, 450 * N, 450 * N);
    let mut other_child = correct.clone();
    other_child.from = Caller::Internal(avm(proposal(4)));
    assert_eq!(refused(&state, other_child), status::UNAUTHORIZED);
    assert_eq!(
        refused(&state, voted(3, CHOICE_YES, 450 * N, 451 * N)),
        status::UNAUTHORIZED
    );

    // Ordinary replies carry no event reads even after the root applies the result.
    let (state, _) = ok(&state, correct.clone());
    assert_eq!(refused(&state, correct.clone()), status::UNAUTHORIZED);
    let (state, reclaim) = ok(&state, reclaim(3));
    assert_eq!(reclaim.outbound_intents[0].destination, avm(proposal(3)));
    assert_eq!(refused(&state, correct.clone()), status::UNAUTHORIZED);
    let (state, _) = ok(
        &state,
        result(
            method::BOOSTS_RECLAIM_RESULT,
            3,
            CHOICE_YES,
            450 * N,
            450 * N,
            true,
            450 * N,
        ),
    );
    assert_eq!(refused(&state, correct), status::UNAUTHORIZED);
    assert_eq!(super::tests::state(&state).committed(), 0);
}

#[test]
fn creation_ballot_travels_root_child_boosts_and_returns_only_after_result() {
    let mut ids = testing::ids();
    ids.packages.boosts = wallet::boosts_code().package_id;
    let shared = tee_market_api::k1::shared(&testing::DAPP, &ids);
    let root_address = tee_market_api::k1::mining_root(&shared);
    assert_eq!(root_address, root());
    let create_root = Call::new(
        avm(root()),
        Caller::Internal(avm(tee_market_api::k1::multisig(&shared))),
        0,
        testing::envelope(
            ids.packages.mining_root,
            shared.gosh,
            tee_market_api::k1::MINING_ROOT_SALT,
            &tee_market_api::k1::shared_init(&shared),
        ),
        7000,
    );
    let root_initialized = testing::init::<mining_root::MiningRoot>(create_root);
    let factory = root_initialized
        .event_intents
        .iter()
        .find(|e| e.event_name == tee_market_api::event::ROOT_VOTE_FACTORY)
        .unwrap()
        .clone();
    let mut initialized_state =
        mining_root::State::from_bytes(&testing::state(&root_initialized)).unwrap();
    initialized_state.total_locked = 2 * N;
    let root_raw = initialized_state.to_bytes();
    let mut request = from(
        wallet(),
        method::BOOSTS_PROPOSE,
        tee_market_api::FundedPropose {
            proposal: tee_market_api::Propose {
                endpoint: b"https://provider.example/v1".to_vec(),
                action: tee_market_api::ACTION_ADMIT,
                choice: CHOICE_NO,
                wallet_key: KEY,
                amount: 2 * N,
                request_id: 0,
            },
            business_funding: tee_market_api::PROPOSAL_CREATION_FEE + 100 * ROOT_REPLY,
        }
        .to_body(),
        vec![(
            SHELL_CURRENCY_ID,
            tee_market_api::PROPOSAL_CREATION_FEE + 100 * ROOT_REPLY,
        )],
    );
    request.balance = vec![
        (NACKL_CURRENCY_ID, 2 * N),
        (
            SHELL_CURRENCY_ID,
            10 * tee_market_api::PROPOSAL_CREATION_FEE,
        ),
    ];
    let initial = locked(2 * N);
    let (funded, topup) = ok(
        &initial,
        from(
            wallet(),
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            vec![(SHELL_CURRENCY_ID, ROOT_REPLY)],
        ),
    );
    assert_eq!(funded, initial);
    assert!(topup.outbound_intents.is_empty());
    let (boost_pending, boost_creation) = ok(&funded, request);
    assert_eq!(state(&boost_pending).locked, 0);
    assert!(boost_creation
        .outbound_intents
        .iter()
        .all(|message| message.method_id != method::ROOT_LEVEL_TRANSITION));
    let forwarded = boost_creation
        .outbound_intents
        .iter()
        .find(|m| m.method_id == method::ROOT_PROPOSE)
        .unwrap();
    let mut create = Call::new(
        avm(root()),
        Caller::Internal(avm(me())),
        method::ROOT_PROPOSE,
        forwarded.body.clone(),
        7000,
    );
    create.value = forwarded
        .extra
        .iter()
        .map(|v| (v.currency_id, v.amount))
        .collect();
    create.balance = vec![(SHELL_CURRENCY_ID, tee_market_api::PROPOSAL_CREATION_FEE)];
    let created = testing::call::<mining_root::MiningRoot>(&root_raw, create);
    assert_eq!(created.status_code, 0, "{created:?}");
    assert_eq!(
        mining_root::State::from_bytes(&testing::state(&created))
            .unwrap()
            .total_locked,
        2 * N
    );
    let deploy = &created.outbound_intents[0];
    assert!(created
        .outbound_intents
        .iter()
        .skip(1)
        .all(|m| m.extra.iter().all(|c| c.currency_id != NACKL_CURRENCY_ID)));
    let mut init = Call::new(
        deploy.destination,
        Caller::Internal(avm(root())),
        deploy.method_id,
        deploy.body.clone(),
        7000,
    );
    init.value = deploy
        .extra
        .iter()
        .map(|v| (v.currency_id, v.amount))
        .collect();
    let initialized = testing::init::<mining_vote::MiningVote>(init);
    assert_eq!(initialized.status_code, 0, "{initialized:?}");
    let notice = &initialized.outbound_intents[0];
    assert_eq!(
        (notice.destination, notice.method_id),
        (avm(me()), method::BOOSTS_INITIAL_VOTE)
    );
    let seeded = tee_market_api::InitialVote::from_body(&notice.body)
        .unwrap()
        .vote;
    assert_eq!((seeded.choice, seeded.amount), (CHOICE_NO, 2 * N));
    let c = from(
        addr(deploy.destination),
        notice.method_id,
        notice.body.clone(),
        vec![],
    );
    let opened = initialized
        .event_intents
        .iter()
        .find(|e| e.event_name == tee_market_api::event::MINING_VOTE_OPENED)
        .unwrap()
        .clone();
    let boost_output = testing::call_with_events::<Boosts>(
        &boost_pending,
        c,
        &[(root(), factory), (addr(deploy.destination), opened)],
    );
    assert_eq!(boost_output.status_code, 0, "{boost_output:?}");
    let boost_raw = testing::state(&boost_output);
    let record = state(&boost_raw);
    assert_eq!(record.votes[0].free, 0);
    assert_eq!(record.votes[0].locked, 2 * N);
    assert_eq!(record.votes[0].choice, CHOICE_NO);
    let child_raw = testing::state(&initialized);
    let mut early = Call::new(
        deploy.destination,
        Caller::Internal(avm(me())),
        method::MINING_VOTE_RECLAIM,
        Reclaim {
            id: seeded.id,
            wallet_key: KEY,
            choice: CHOICE_NO,
            locked: 2 * N,
            amount: 2 * N,
        }
        .to_body(),
        7001,
    );
    early.value = vec![(SHELL_CURRENCY_ID, ROOT_REPLY)];
    early.balance = vec![(NACKL_CURRENCY_ID, 2 * N), (SHELL_CURRENCY_ID, ROOT_REPLY)];
    let denied = testing::call::<mining_vote::MiningVote>(&child_raw, early.clone());
    assert_eq!(denied.status_code, 0);
    assert!(
        !VoteResult::from_body(&denied.outbound_intents[0].body)
            .unwrap()
            .accepted
    );
    let closing = 7000 + tee_market_api::VOTE_PERIOD_S;
    let mut finalize = Call::new(
        deploy.destination,
        Caller::Internal(avm(wallet())),
        method::MINING_VOTE_FINALIZE,
        common::abi_bytes(&[]),
        closing,
    );
    finalize.value = vec![(SHELL_CURRENCY_ID, tee_market_api::VOTE_FINALIZE_FUNDING)];
    finalize.balance = vec![
        (NACKL_CURRENCY_ID, 2 * N),
        (SHELL_CURRENCY_ID, 100 * ROOT_REPLY),
    ];
    let closing_request = testing::call::<mining_vote::MiningVote>(&child_raw, finalize.clone());
    assert_eq!(closing_request.status_code, 0, "{closing_request:?}");
    let query = &closing_request.outbound_intents[0];
    let mut q = Call::new(
        avm(root()),
        Caller::Internal(deploy.destination),
        query.method_id,
        query.body.clone(),
        closing,
    );
    q.value = query
        .extra
        .iter()
        .map(|c| (c.currency_id, c.amount))
        .collect();
    let handler = closing_request.callback_intents[0].handler_method_id;
    let response = testing::call_with_callback_request::<mining_root::MiningRoot>(
        &testing::state(&created),
        q,
        handler,
    );
    assert_eq!(response.status_code, 0, "{response:?}");
    assert!(response.outbound_intents.is_empty());
    assert_eq!(
        tee_market_api::VotePopulation::from_body(&response.callback_result_body)
            .unwrap()
            .locked,
        2 * N
    );
    let mut reply = Call::new(
        deploy.destination,
        Caller::Internal(avm(root())),
        handler,
        response.callback_result_body.clone(),
        closing,
    );
    reply.callback = Some(CallbackHeader {
        cause_msg_hash: [9; 32],
        cause_address: deploy.destination,
        status_code: 0,
    });
    reply.balance = vec![(SHELL_CURRENCY_ID, 100 * ROOT_REPLY)];
    let ended = testing::call::<mining_vote::MiningVote>(&testing::state(&closing_request), reply);
    assert_eq!(ended.status_code, 0, "{ended:?}");
    let repeated = testing::call::<mining_vote::MiningVote>(&testing::state(&ended), finalize);
    assert_eq!(repeated.status_code, status::CLOSED);
    let result = &ended.outbound_intents[0];
    let mut result_call = Call::new(
        avm(root()),
        Caller::Internal(deploy.destination),
        result.method_id,
        result.body.clone(),
        closing,
    );
    result_call.value = result
        .extra
        .iter()
        .map(|v| (v.currency_id, v.amount))
        .collect();
    let applied = testing::call::<mining_root::MiningRoot>(&testing::state(&created), result_call);
    assert_eq!(applied.status_code, 0, "{applied:?}");
    let root_after_vote = mining_root::State::from_bytes(&testing::state(&applied)).unwrap();
    assert_eq!(root_after_vote.votes.proposals().unwrap().open, 0);
    assert_eq!(root_after_vote.total_locked, 2 * N);
    let (pending, request) = ok(
        &boost_raw,
        from(
            wallet(),
            method::BOOSTS_VOTE_RECLAIM,
            BoostsVoteReclaim {
                id: seeded.id,
                wallet_key: KEY,
            }
            .to_body(),
            vec![(SHELL_CURRENCY_ID, 3 * (ROOT_REPLY + BOOSTS_ROUTE))],
        ),
    );
    assert_eq!(state(&pending).locked, 0);
    assert_eq!(state(&pending).pending_votes.len(), 1);

    // The first reclaim can also report the Boosts' opening level to Root.
    let mut transitions = request
        .outbound_intents
        .iter()
        .filter(|message| message.method_id == method::ROOT_LEVEL_TRANSITION);
    let level = transitions.next().expect("initial level sync");
    assert!(transitions.next().is_none());
    assert_eq!(level.destination, avm(root()));
    assert_eq!(
        LevelUpdate::from_body(&level.body).unwrap(),
        LevelUpdate {
            wallet_key: KEY,
            join: true,
            old_level: 0,
            new_level: 0,
            unlocked: 0,
            imported: 0,
        }
    );
    let mut sync = Call::new(
        level.destination,
        Caller::Internal(avm(me())),
        level.method_id,
        level.body.clone(),
        closing,
    );
    sync.value = level
        .extra
        .iter()
        .map(|currency| (currency.currency_id, currency.amount))
        .collect();
    let synced = testing::call::<mining_root::MiningRoot>(&root_after_vote.to_bytes(), sync);
    assert_eq!(synced.status_code, 0, "{synced:?}");
    let root_after_reclaim = mining_root::State::from_bytes(&testing::state(&synced)).unwrap();
    assert_eq!(root_after_reclaim.levels[0], root_after_vote.levels[0] + 1);
    assert_eq!(
        root_after_reclaim.total_locked,
        root_after_vote.total_locked
    );

    let request = request
        .outbound_intents
        .iter()
        .find(|i| i.method_id == method::MINING_VOTE_RECLAIM)
        .unwrap();
    early.time = closing;
    early.body = request.body.clone();
    let returned = testing::call::<mining_vote::MiningVote>(&testing::state(&ended), early);
    assert_eq!(returned.status_code, 0, "{returned:?}");
    let reply = &returned.outbound_intents[0];
    let (returned_boost, received) = ok(
        &pending,
        from(
            addr(deploy.destination),
            reply.method_id,
            reply.body.clone(),
            reply
                .extra
                .iter()
                .map(|v| (v.currency_id, v.amount))
                .collect(),
        ),
    );
    assert_eq!(
        received
            .outbound_intents
            .iter()
            .filter(|i| i.destination == avm(wallet()))
            .flat_map(|i| &i.extra)
            .filter(|c| c.currency_id == NACKL_CURRENCY_ID)
            .map(|c| c.amount)
            .sum::<u128>(),
        0
    );
    assert_eq!(state(&returned_boost).locked, 2 * N);
    assert!(received
        .outbound_intents
        .iter()
        .all(|message| message.method_id != method::ROOT_LEVEL_TRANSITION));
}

#[test]
fn accrued_rent_is_not_proposal_creation_funding_or_surplus() {
    let state = locked(2 * N);
    let required = tee_market_api::PROPOSAL_CREATION_FEE + BOOSTS_ROUTE + CALLBACK_FEE;
    let rent = 10_440;
    let command = |business_funding, attached| {
        let mut c = from(
            wallet(),
            method::BOOSTS_PROPOSE,
            tee_market_api::FundedPropose {
                proposal: tee_market_api::Propose {
                    endpoint: b"https://provider.example/v1".to_vec(),
                    action: tee_market_api::ACTION_ADMIT,
                    choice: CHOICE_YES,
                    wallet_key: KEY,
                    amount: N,
                    request_id: 0,
                },
                business_funding,
            }
            .to_body(),
            vec![(SHELL_CURRENCY_ID, attached)],
        );
        c.balance = vec![
            (NACKL_CURRENCY_ID, 2 * N),
            (SHELL_CURRENCY_ID, attached + RICH),
        ];
        c
    };
    assert_eq!(
        refused(&state, command(required - 1, required - 1 + rent)),
        status::NOT_COVERED
    );
    assert_eq!(
        refused(&state, command(required, required - 1)),
        status::NOT_COVERED
    );
    for attached in [required, required + rent] {
        let (_, output) = ok(&state, command(required, attached));
        let proposal = output
            .outbound_intents
            .iter()
            .find(|m| m.method_id == method::ROOT_PROPOSE)
            .unwrap();
        let shell = proposal
            .extra
            .iter()
            .find(|value| value.currency_id == SHELL_CURRENCY_ID)
            .unwrap();
        assert_eq!(shell.amount, tee_market_api::PROPOSAL_CREATION_FEE);
        assert_eq!(proposal.fuel_fee_shells, MINING_FUEL);
    }
}

#[test]
fn free_wallet_nackl_can_neither_vote_nor_create_a_proposal() {
    assert_eq!(
        refused(&locked(900 * N), vote_with(3, CHOICE_YES, N, N)),
        status::MALFORMED
    );
    let body = tee_market_api::FundedPropose {
        proposal: tee_market_api::Propose {
            endpoint: b"https://provider.example/v1".to_vec(),
            action: tee_market_api::ACTION_ADMIT,
            choice: CHOICE_YES,
            wallet_key: KEY,
            amount: N,
            request_id: 0,
        },
        business_funding: 0,
    }
    .to_body();
    let c = from(
        wallet(),
        method::BOOSTS_PROPOSE,
        body,
        vec![(NACKL_CURRENCY_ID, N)],
    );
    assert_eq!(refused(&locked(900 * N), c), status::MALFORMED);
}

#[test]
fn a_late_refund_after_withdrawal_only_patches_the_new_lock_in_both_output_modes() {
    let request = vote(3, 450 * N);
    let id = request.created_lt;
    let s = ok(&locked(900 * N), request).0;
    let s = ok(&s, withdraw()).0;
    let mut st = state(&s);
    // Large valid state: callback must not decode/copy all vote records in patch mode.
    for id in 10..5000 {
        st.votes.push(VoteRecord {
            id,
            proposal: proposal(id),
            choice: CHOICE_YES,
            locked: N,
            free: 0,
        });
    }
    let s = raw(&st);
    assert!(s.len() > 400_000);
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let mut c = from(proposal(3), id, vec![], vec![(NACKL_CURRENCY_ID, 450 * N)]);
        c.callback = Some(CallbackHeader {
            cause_msg_hash: [1; 32],
            cause_address: avm(me()),
            status_code: status::CLOSED,
        });
        c.mode = mode;
        let out = testing::call::<Boosts>(&s, c);
        assert_eq!(out.status_code, 0, "{out:?}");
        assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
        if let Some(StateUpdate::DataPatchList(patches)) = &out.state_update {
            assert_eq!(patches.len(), 2);
            assert_eq!(patches.iter().map(|p| p.new_bytes.len()).sum::<usize>(), 17);
        }
        let after = state(&testing::applied(&s, &out));
        assert_eq!(
            (after.locked, after.level, after.generation),
            (450 * N, 0, st.generation)
        );
        assert_eq!(after.votes, st.votes);
        assert!(after.pending_votes.is_empty());
    }
}
