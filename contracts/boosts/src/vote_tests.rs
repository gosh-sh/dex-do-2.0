use super::tests::{fresh, legacy_root_fixture, me, root, state, wallet, RICH};
use super::*;
use common::avm;
use common::testing::{self, a, Call};
use tee_market_api::{BoostsVote, BoostsVoteReclaim, ProposalAddress, CHOICE_NO, CHOICE_YES};

const N: u128 = tee_market_api::MIN_BALLOT;
const KEY: [u8; 32] = [7; 32];

fn from(who: Address, m: u64, mut body: Vec<u8>, value: Vec<(u32, u128)>) -> Call {
    if who == wallet() && tee_market_api::nonce_stamped_boosts_command(m) {
        body.extend_from_slice(&1u64.to_le_bytes());
    }
    let mut c = Call::new(avm(me()), Caller::Internal(avm(who)), m, body, 7_000);
    c.seq_no = 10;
    c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
    c.value = value;
    c
}
fn ok(s: &[u8], c: Call) -> (Vec<u8>, MessageOutput) {
    let seq = c.seq_no;
    let o = call(s, c);
    assert_eq!(o.status_code, 0, "{o:?}");
    let mut raw = testing::state(&o);
    if let Some(message) = o
        .outbound_intents
        .iter()
        .find(|m| m.method_id == method::ROOT_LEVEL_TRANSITION)
    {
        let v = EpochLevelUpdate::from_body(&message.body).unwrap().0;
        let reply = super::tests::confirm_level(
            &raw,
            epoch_of(seq.into()) + EPOCH_BLOCKS,
            v.new_level,
            seq,
            0,
        );
        raw = testing::applied(&raw, &reply);
    }
    (raw, o)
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
    st.root_level = Some(0);
    st.membership = Some(Membership {
        effective: Some(EffectiveLevel { epoch: 0, level: 0 }),
        ..Membership::default()
    });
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
        ROOT_REPLY_FUNDING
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

    // Another account of the proposal's DApp, and its own account in another DApp.
    let other_dapp = Address::new([0x99; 32], proposal(3).account_id());
    assert_eq!(a(9).dapp_id(), proposal(3).dapp_id());
    for from in [a(9), other_dapp] {
        let mut stranger = voted(3, CHOICE_YES, 450 * N, 450 * N);
        stranger.from = Caller::Internal(avm(from));
        assert_eq!(refused(&s, stranger), status::UNAUTHORIZED);
    }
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
    // Every current Boosts has the constructor key, even before a purchase.
    st.wallet_key = None;
    assert_eq!(refused(&raw(&st), vote(3, N)), status::MALFORMED);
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
        EpochLevelUpdate::from_body(&level.body).unwrap().0.unlocked,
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
        EpochLevelUpdate::from_body(&level.body).unwrap().0.unlocked,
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
    assert_eq!(m.extra, common::shell(ROOT_REPLY_FUNDING));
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
        vec![(SHELL_CURRENCY_ID, ROOT_REPLY_FUNDING)],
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
    let mut initialized_state = legacy_root_fixture(&testing::state(&root_initialized));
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
            business_funding: tee_market_api::PROPOSAL_CREATION_FEE + 100 * ROOT_REPLY_FUNDING,
        }
        .to_body(),
        vec![(
            SHELL_CURRENCY_ID,
            tee_market_api::PROPOSAL_CREATION_FEE + 100 * ROOT_REPLY_FUNDING,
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
            vec![(SHELL_CURRENCY_ID, ROOT_REPLY_FUNDING)],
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
    early.value = vec![(SHELL_CURRENCY_ID, ROOT_REPLY_FUNDING)];
    early.balance = vec![
        (NACKL_CURRENCY_ID, 2 * N),
        (SHELL_CURRENCY_ID, ROOT_REPLY_FUNDING),
    ];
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
    finalize.value = vec![(
        SHELL_CURRENCY_ID,
        tee_market_api::provider_funding::FINALIZE_FUNDING,
    )];
    finalize.balance = vec![
        (NACKL_CURRENCY_ID, 2 * N),
        (SHELL_CURRENCY_ID, 100 * ROOT_REPLY_FUNDING),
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
    reply.balance = vec![(SHELL_CURRENCY_ID, 100 * ROOT_REPLY_FUNDING)];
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
            vec![(SHELL_CURRENCY_ID, 3 * (ROOT_REPLY_FUNDING + BOOSTS_ROUTE))],
        ),
    );
    assert_eq!(state(&pending).locked, 0);
    assert_eq!(state(&pending).pending_votes.len(), 1);

    // Constructor registration is already confirmed; reclaim never joins again.
    assert!(request
        .outbound_intents
        .iter()
        .all(|message| message.method_id != method::ROOT_LEVEL_TRANSITION));
    assert_eq!(root_after_vote.total_locked, 2 * N);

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
    let required = if cfg!(feature = "provider-eligibility-prototype") {
        tee_market_api::provider_funding::PROPOSE_ATTACHMENT
    } else {
        tee_market_api::BOOSTS_PROPOSE_ATTACHMENT
    };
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
        assert_eq!(shell.amount, tee_market_api::PROPOSAL_CREATION_ATTACHMENT);
        assert_eq!(
            proposal.fuel_fee_shells,
            if cfg!(feature = "provider-eligibility-prototype") {
                tee_market_api::provider_funding::PROPOSE_RECEIVER_FUEL
            } else {
                MINING_FUEL
            }
        );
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

mod custody_outcomes;
mod pending_custody;
mod whole_addresses;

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

mod least_ballot;
mod rewarded_ballot;
mod unresolved_ballots;

/// Vote §3: NACKL in one ballot are no NACKL for another; a reward adds to the running one.
#[test]
fn nackl_in_a_ballot_give_no_vote_elsewhere_and_a_reward_adds_to_it() {
    let s = ok(&locked(10 * N), vote(3, 10 * N)).0;
    let s = ok(&s, voted(3, CHOICE_YES, 10 * N, 10 * N)).0;
    assert_eq!(refused(&s, vote(4, N)), status::MALFORMED);
    let reward = NacklReply {
        epoch: 1_000,
        portions: 1,
    }
    .to_body();
    let reward = from(
        root(),
        method::BOOSTS_NACKL,
        reward,
        vec![(NACKL_CURRENCY_ID, 2 * N)],
    );
    let s = ok(&s, reward).0;
    let (s, out) = ok(&s, vote(3, 2 * N));
    assert_eq!(out.outbound_intents[0].destination, avm(proposal(3)));
    assert_eq!(refused(&s, vote(4, N)), status::MALFORMED);
    let s = ok(&s, voted(3, CHOICE_YES, 2 * N, 2 * N)).0;
    assert_eq!((state(&s).locked, state(&s).committed()), (0, 12 * N));
    let rejected = testing::call::<Boosts>(&s, vote(4, N));
    assert_eq!(rejected.status_code, status::MALFORMED);
    assert!(rejected.state_update.is_none() && rejected.outbound_intents.is_empty());
}

/// Vote §2: a proposal with a form that its rule does not know, and one that a stranger asks for.
#[test]
fn a_proposal_with_an_unknown_form_or_from_a_stranger_is_refused() {
    let s = locked(2 * N);
    let funding = if cfg!(feature = "provider-eligibility-prototype") {
        tee_market_api::provider_funding::PROPOSE_ATTACHMENT
    } else {
        tee_market_api::BOOSTS_PROPOSE_ATTACHMENT
    };
    let ask = |who, endpoint: &[u8], choice| {
        let body = tee_market_api::FundedPropose {
            proposal: tee_market_api::Propose {
                endpoint: endpoint.to_vec(),
                action: tee_market_api::ACTION_ADMIT,
                choice,
                wallet_key: KEY,
                amount: N,
                request_id: 0,
            },
            business_funding: funding,
        }
        .to_body();
        let value = vec![(SHELL_CURRENCY_ID, funding)];
        let mut c = from(who, method::BOOSTS_PROPOSE, body, value);
        c.balance = vec![
            (NACKL_CURRENCY_ID, 2 * N),
            (SHELL_CURRENCY_ID, funding + RICH),
        ];
        c
    };
    let https: &[u8] = b"https://provider.example/v1";
    for (endpoint, choice) in [
        (&b"http://provider.example/v1"[..], 1),
        (https, 0),
        (https, 3),
    ] {
        let c = ask(wallet(), endpoint, choice);
        assert_eq!(refused(&s, c), status::MALFORMED, "{choice}");
    }
    for who in [a(0x66), root()] {
        assert_eq!(refused(&s, ask(who, https, 1)), status::UNAUTHORIZED);
    }
    assert_eq!(ok(&s, ask(wallet(), https, 1)).1.status_code, 0);
}

/// Vote §4: one reclaim takes both contributions, each with 10,000,000 for the answer.
#[test]
fn a_reclaim_of_a_yes_and_a_no_pays_two_answers_or_sends_none() {
    let mut s = locked(9 * N);
    for (choice, amount) in [(CHOICE_YES, 4 * N), (CHOICE_NO, 3 * N)] {
        s = ok(&s, vote_with(3, choice, amount, 0)).0;
        s = ok(&s, voted(3, choice, amount, amount)).0;
    }
    // Each with its answer, its route and its callback.
    let need = 2 * tee_market_api::BOOSTS_VOTE_FUNDING;
    let ask = |balance| {
        let mut c = reclaim(3);
        c.balance = vec![(SHELL_CURRENCY_ID, balance)];
        c
    };
    assert_eq!(refused(&s, ask(need - 1)), status::NOT_COVERED);
    let (s, out) = ok(&s, ask(need));
    assert_eq!(
        (out.outbound_intents.len(), out.callback_intents.len()),
        (2, 2)
    );
    for request in &out.outbound_intents {
        assert_eq!(request.method_id, method::MINING_VOTE_RECLAIM);
        assert_eq!(request.destination, avm(proposal(3)));
        assert_eq!(request.extra, common::shell(ROOT_REPLY_FUNDING));
    }
    assert_eq!(
        (state(&s).locked, state(&s).pending_votes.len()),
        (2 * N, 2)
    );
}

#[test]
fn the_upgrade_keeps_the_open_vote_and_the_reclaim_that_settles_after_it() {
    let voted_yes = holding();
    let (sent, _) = ok(&voted_yes, vote_with(4, CHOICE_YES, 100 * N, 0));
    let (both, _) = ok(&sent, voted(4, CHOICE_YES, 100 * N, 100 * N));
    let (waiting, _) = ok(&both, reclaim(3));
    let mut current = state(&waiting);
    assert_eq!((current.votes.len(), current.pending_votes.len()), (1, 1));
    current.epoch_start = 1000;
    current.epoch_start_old = 0;
    let item = |amount| Work {
        level: current.level,
        amount,
        provider: tests::PROVIDER,
    };
    current.taps = vec![item(13)];
    current.old_taps = vec![item(7)];
    let before = raw(&current);
    let upgrade = |owner| {
        let mut c = from(
            wallet(),
            method::CODE_UPGRADE,
            tests::acug(9, 7),
            Vec::new(),
        );
        c.from = Caller::Internal(owner);
        c
    };
    for other in [avm(a(9)), testing::multisig()] {
        assert_eq!(refused(&before, upgrade(other)), status::UNAUTHORIZED);
    }
    let (saved, intent) = ok(&before, upgrade(avm(wallet())));
    assert_eq!(saved, before);
    assert!(intent.outbound_intents.is_empty());
    assert_eq!(
        intent.code_upgrade_intent,
        Some(CodeUpgradeIntent {
            target_selected_code_id: [9; 32],
            expected_code_hash: [7; 32]
        })
    );
    let settle = |s: &[u8]| {
        ok(
            s,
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
    };
    let (expected, events) = settle(&before);
    let (actual, out) = settle(&saved);
    assert_eq!(actual, expected);
    assert_eq!(out.event_intents, events.event_intents);
    let member = state(&actual);
    assert_eq!((member.locked, member.committed()), (800 * N, 100 * N));
    assert_eq!((member.votes.len(), member.pending_votes.len()), (1, 0));
    assert_eq!(member.taps, current.taps);
    assert_eq!(member.old_taps, current.old_taps);
}

#[test]
fn accepted_vote_and_reclaim_keep_ordinary_held_work_bytes() {
    let mut raw = locked(9 * N);
    // Existing ordinary work fixture, with accepted work in two live epochs.
    for epoch in [1_000u32, 2_000] {
        for k in 0..50 {
            let seq = epoch + k;
            let (next, out) = super::tests::deliver(&raw, u64::from(seq), 100, seq);
            assert_eq!(out.status_code, 0);
            assert!(out
                .outbound_intents
                .iter()
                .any(|o| o.method_id == method::ROOT_GET_TAP));
            raw = next;
        }
    }
    let held = state(&raw);
    assert_eq!((held.taps.len(), held.old_taps.len()), (50, 50));
    let verify = |prior: &[u8], mut c: Call| {
        c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
        c.fuel = MINING_FUEL;
        let mut next = None;
        for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
            c.mode = mode;
            let frame = testing::raw_input(prior, &c);
            let input = decode_message_input(&frame).unwrap();
            let oracle = common::respond(&input, process_work(&input, false));
            let mut actual = Boosts::process_message(input);
            assert_eq!(oracle.status_code, 0);
            assert_eq!(actual.status_code, 0);
            let applied = testing::applied(prior, &actual);
            assert_eq!(applied, testing::applied(prior, &oracle));
            if mode == StateOutputMode::DataPatchList {
                // The native patch form can use independent exact spans. No
                // unchanged retained work is copied or mutated; all effects
                // and the canonical applied state match the original oracle.
                let layout = CreditWork::layout(&prior[1..]).unwrap();
                let work_start = layout.current.start + 1;
                let work_end = layout.old.end + 1;
                let Some(StateUpdate::DataPatchList(patches)) = &actual.state_update else {
                    panic!("native patch mode")
                };
                assert!(patches.iter().all(|p| {
                    p.offset as usize + p.old_len as usize <= work_start
                        || p.offset as usize >= work_end
                }));
                assert!(patches
                    .windows(2)
                    .all(|p| p[0].offset + p[0].old_len <= p[1].offset));
                assert!(patches.len() <= common::MAX_PATCH_RANGES);
                assert!(
                    patches.iter().map(|p| p.new_bytes.len()).sum::<usize>()
                        <= common::MAX_PATCH_BYTES
                );
                actual.state_update = oracle.state_update.clone();
            }
            assert_eq!(
                encode_message_output(&actual).unwrap(),
                encode_message_output(&oracle).unwrap()
            );
            if let Some(ref previous) = next {
                assert_eq!(previous, &applied);
            }
            next = Some(applied);
        }
        next.unwrap()
    };
    for (id, seq) in [(3, 2110), (5, 2120), (4, 2130)] {
        let mut v = vote_with(id, CHOICE_YES, N, 0);
        v.seq_no = seq;
        raw = ok(&raw, v).0;
        let mut response = voted(id, CHOICE_YES, N, N);
        response.seq_no = seq + 1;
        raw = verify(&raw, response);
    }
    let mut ask = reclaim(5);
    ask.seq_no = 2140;
    raw = ok(&raw, ask).0;
    let mut response = result(method::BOOSTS_RECLAIM_RESULT, 5, CHOICE_YES, N, N, true, N);
    response.seq_no = 2141;
    let raw = verify(&raw, response);
    let after = state(&raw);
    assert_eq!(
        after.votes.iter().map(|v| v.id).collect::<Vec<_>>(),
        vec![3, 4]
    );
    assert!(after.pending_votes.is_empty());
    assert_eq!((after.committed(), after.locked), (2 * N, 7 * N));
    assert_eq!(after.taps, held.taps);
    assert_eq!(after.old_taps, held.old_taps);
}
