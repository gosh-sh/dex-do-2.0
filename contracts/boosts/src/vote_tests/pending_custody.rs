//! What a Boosts commits to a vote or a creation, how it finds that entry again, and what a
//! withdrawal leaves of it (`TEE_Boosts_NACKL_Vote.md` §3, §4 and §6).
use super::*;
use tee_market_api::{FundedPropose, InitialVote, Propose, ACTION_ADMIT};

const BUSINESS_FUNDING: u128 = tee_market_api::PROPOSAL_CREATION_FEE + 100 * ROOT_REPLY_FUNDING;

/// The owner's creation with `amount` of the lock as its ballot, in the wallet message `lt`. The
/// native balance holds 9 N.
pub(super) fn creation(amount: u128, lt: u64) -> Call {
    let proposal = Propose {
        endpoint: b"https://provider.example/v1".to_vec(),
        action: ACTION_ADMIT,
        choice: CHOICE_YES,
        wallet_key: KEY,
        amount,
        request_id: 0,
    };
    let business_funding = BUSINESS_FUNDING;
    let body = FundedPropose {
        proposal,
        business_funding,
    };
    let attached = vec![(SHELL_CURRENCY_ID, business_funding)];
    let mut c = from(wallet(), method::BOOSTS_PROPOSE, body.to_body(), attached);
    c.balance = vec![
        (NACKL_CURRENCY_ID, 9 * N),
        (SHELL_CURRENCY_ID, 2 * business_funding),
    ];
    c.created_lt = lt;
    c
}

/// The notice of the opened child `id` about its first ballot, with the two published events that
/// authenticate the child.
pub(super) fn opened(
    id: u64,
    request_id: u64,
    choice: u8,
    amount: u128,
) -> (Call, [(Address, EventIntent); 2]) {
    let child = proposal(id);
    let published = |source: Address, class, name: &str, fields: &[(&str, EventValue)]| {
        let event = EventIntent {
            input_index: 0,
            kind: EventKind::Internal,
            event_class: class,
            event_name: name.into(),
            topics: vec![source.0.to_vec()],
            fields_binary: common::event_fields(fields),
        };
        (source, event)
    };
    let factory = published(
        root(),
        tee_market_api::ROOT_VOTE_FACTORY_CLASS,
        tee_market_api::event::ROOT_VOTE_FACTORY,
        &[("package", EventValue::Data(FACTORY_PACKAGE.to_vec()))],
    );
    let opening = published(
        child,
        MINING_VOTE_OPENED_EVENT_CLASS,
        tee_market_api::event::MINING_VOTE_OPENED,
        &[
            ("closes_at", EventValue::U64(20_000)),
            ("id", EventValue::U64(id)),
            ("init_hash", EventValue::Data(init_hash(id).to_vec())),
        ],
    );
    let vote = BoostsVote {
        id,
        proposal: child,
        choice,
        amount,
        wallet_key: KEY,
    };
    let body = InitialVote { request_id, vote }.to_body();
    let notice = from(child, method::BOOSTS_INITIAL_VOTE, body, vec![]);
    (notice, [factory, opening])
}

/// M §G6, Vote §3: a creation makes one request to the root, with one callback whose handler is the
/// LT of the wallet's message, the id of the request.
#[test]
fn a_creation_asks_the_root_once_with_a_callback_for_its_request() {
    let (_, out) = ok(&locked(2 * N), creation(N, 77));
    let to_root = |m: &OutboundIntent| m.method_id == method::ROOT_PROPOSE;
    let index = out.outbound_intents.iter().position(to_root).unwrap();
    let callbacks: Vec<_> = out
        .callback_intents
        .iter()
        .map(|c| (c.outbound_index, c.handler_method_id))
        .collect();
    assert_eq!(callbacks, [(index as u32, 77)]);
    let asked = Propose::from_body(&out.outbound_intents[index].body).unwrap();
    assert_eq!(asked.request_id, 77);
}

/// Vote §3: a creation commits a positive amount of the recognized lock. The NACKL that the account
/// holds beyond the lock does not count.
#[test]
fn a_creation_commits_a_positive_amount_within_the_lock() {
    let s = locked(2 * N);
    for amount in [0, 2 * N + 1] {
        assert_eq!(refused(&s, creation(amount, 77)), status::MALFORMED);
    }
    for amount in [1, 2 * N] {
        let after = state(&ok(&s, creation(amount, 77)).0);
        assert_eq!(after.locked, 2 * N - amount);
        assert_eq!(after.pending_votes[0].record.locked, amount);
    }
}

/// Vote §4: the least vote is 1 NACKL, 10^9 base units, and exactly the named amount is sent.
#[test]
fn the_least_vote_is_one_billion_base_units() {
    let s = locked(2 * N);
    let (_, out) = ok(&s, vote(3, 1_000_000_000));
    let sent: Vec<_> = out.outbound_intents[0]
        .extra
        .iter()
        .filter(|c| c.currency_id == NACKL_CURRENCY_ID)
        .map(|c| c.amount)
        .collect();
    assert_eq!(sent, [1_000_000_000]);
    assert_eq!(refused(&s, vote(3, 999_999_999)), status::MALFORMED);
}

/// Vote §3: the notice of the opened child settles the creation with its own request id, choice and
/// amount, once. A second creation with the same choice and amount stays pending.
#[test]
fn an_opening_notice_settles_only_its_own_creation() {
    let s = ok(&locked(5 * N), creation(N, 77)).0;
    let s = ok(&s, creation(N, 78)).0;
    let deliver = |s: &[u8], id, request_id, choice, amount| {
        let (notice, events) = opened(id, request_id, choice, amount);
        testing::call_with_events::<Boosts>(s, notice, &events)
    };
    let untouched = |s: &[u8], out: MessageOutput| {
        assert_eq!(out.status_code, status::UNAUTHORIZED);
        assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
        assert_eq!(state(s).pending_votes.len(), 2);
    };
    untouched(&s, deliver(&s, 1, 79, CHOICE_YES, N));
    untouched(&s, deliver(&s, 1, 78, CHOICE_NO, N));
    untouched(&s, deliver(&s, 1, 78, CHOICE_YES, N + 1));

    let settled = deliver(&s, 1, 78, CHOICE_YES, N);
    let after = state(&testing::state(&settled));
    let record = VoteRecord {
        id: 1,
        proposal: proposal(1),
        choice: CHOICE_YES,
        locked: N,
        free: 0,
    };
    assert_eq!(after.votes, [record]);
    let waiting: Vec<_> = after.pending_votes.iter().map(|p| p.callback_id).collect();
    assert_eq!((waiting, after.locked), (vec![77], 3 * N));
    let again = deliver(&testing::state(&settled), 1, 78, CHOICE_YES, N);
    assert_eq!(again.status_code, status::UNAUTHORIZED);
    assert!(again.state_update.is_none());
}

/// B §5, Vote §4: a withdrawal pays the whole available lock although a reclaim is on its way, and
/// leaves that reclaim as it is. What it returns is locked again at the reset level.
#[test]
fn a_withdrawal_leaves_a_pending_reclaim_whose_return_locks_again() {
    let mut board = state(&holding());
    board.level = 5;
    board.root_level = Some(5);
    let s = ok(&raw(&board), reclaim(3)).0;
    let before = state(&s);
    assert_eq!((before.locked, before.pending_votes.len()), (450 * N, 1));
    let (s, out) = ok(&s, withdraw());
    let after = state(&s);
    assert_eq!((after.locked, after.level), (0, 0));
    assert_eq!(after.pending_votes, before.pending_votes);
    let paid: Vec<_> = out
        .outbound_intents
        .iter()
        .filter(|m| m.destination == avm(wallet()))
        .flat_map(|m| m.extra.iter().map(|c| (c.currency_id, c.amount)))
        .collect();
    assert_eq!(paid, [(NACKL_CURRENCY_ID, 450 * N)]);
    let reported: Vec<_> = out
        .outbound_intents
        .iter()
        .filter(|m| m.method_id == method::ROOT_LEVEL_TRANSITION)
        .map(|m| {
            tee_market_api::EpochLevelUpdate::from_body(&m.body)
                .unwrap()
                .0
        })
        .map(|m| (m.old_level, m.new_level, m.unlocked))
        .collect();
    assert_eq!(reported, [(5, 0, 450 * N)]);

    let returned = result(
        method::BOOSTS_RECLAIM_RESULT,
        3,
        CHOICE_YES,
        450 * N,
        450 * N,
        true,
        450 * N,
    );
    let (s, out) = ok(&s, returned);
    assert_eq!((state(&s).locked, state(&s).level), (450 * N, 0));
    assert!(out.outbound_intents.is_empty());
}

/// Vote §6: neither a vote nor its return touches the work recorded for the epoch's reward.
#[test]
fn a_vote_and_its_return_keep_the_recorded_portions() {
    let mut worked = state(&locked(900 * N));
    let portion = |amount| Work {
        level: 0,
        amount,
        provider: [0x9d; 32],
    };
    worked.taps = vec![portion(5), portion(9)];
    worked.taps_code = [8; 32];
    let portions = |s: &[u8]| {
        let s = state(s);
        (s.epoch_start, s.taps, s.taps_code, s.old_taps)
    };
    let mut s = raw(&worked);
    let before = portions(&s);
    let returned = result(
        method::BOOSTS_RECLAIM_RESULT,
        3,
        CHOICE_YES,
        450 * N,
        450 * N,
        true,
        450 * N,
    );
    for step in [
        vote(3, 450 * N),
        voted(3, CHOICE_YES, 450 * N, 450 * N),
        reclaim(3),
        returned,
    ] {
        s = ok(&s, step).0;
        assert_eq!(portions(&s), before);
    }
    assert_eq!(state(&s).locked, 900 * N);
}

/// B §6: `tee.boosts.nackl` reports the delivered amount, its epoch and portions, and all that is
/// locked after it.
#[test]
fn the_nackl_event_reports_the_delivery_and_the_whole_lock() {
    let reply = NacklReply {
        epoch: 1_000,
        portions: 3,
    };
    let delivery = vec![(NACKL_CURRENCY_ID, 777)];
    let call = from(root(), method::BOOSTS_NACKL, reply.to_body(), delivery);
    let (_, out) = ok(&locked(100), call);
    let [event] = &out.event_intents[..] else {
        panic!("one event")
    };
    assert_eq!(event.event_name, "tee.boosts.nackl");
    let expected = [
        ("amount", EventValue::U128(777)),
        ("epoch", EventValue::U64(1_000)),
        ("locked", EventValue::U128(877)),
        ("portions", EventValue::U64(3)),
    ];
    assert_eq!(event.fields_binary, common::event_fields(&expected));
}

#[test]
fn the_child_and_request_must_match_before_four_of_the_nine_are_committed() {
    let (pending, asked) = ok(&locked(9 * N), creation(4 * N, 77));
    let msg = asked
        .outbound_intents
        .iter()
        .find(|m| m.method_id == method::ROOT_PROPOSE)
        .unwrap();
    let q = Propose::from_body(&msg.body).unwrap().request_id;
    assert_eq!(q, 77);
    let before = state(&pending);
    assert_eq!(
        (before.locked, before.pending_votes[0].record.locked),
        (5 * N, 4 * N)
    );
    for (request, sender, code) in [
        (q + 1, proposal(1), 1001),
        (q, proposal(2), 1001),
        (q, proposal(1), 0),
    ] {
        let (mut notice, evidence) = opened(1, request, CHOICE_YES, 4 * N);
        notice.from = Caller::Internal(avm(sender));
        let out = testing::call_with_events::<Boosts>(&pending, notice, &evidence);
        assert_eq!(out.status_code, code);
        if code == 0 {
            let after = state(&testing::state(&out));
            assert_eq!(after.locked, 5 * N);
            assert!(after.pending_votes.is_empty());
            assert_eq!(after.votes.len(), 1);
            assert_eq!(
                (after.votes[0].proposal, after.votes[0].locked),
                (proposal(1), 4 * N)
            );
        } else {
            assert!(
                out.state_update.is_none()
                    && out.outbound_intents.is_empty()
                    && out.event_intents.is_empty()
            );
        }
    }
}

#[test]
fn funding_of_the_business_alone_reaches_the_child_and_returns_its_exact_excess() {
    let rent = 10_440;
    let fee = if cfg!(feature = "provider-eligibility-prototype") {
        tee_market_api::provider_funding::PROPOSE_ATTACHMENT
    } else {
        tee_market_api::BOOSTS_PROPOSE_ATTACHMENT
    };
    for business in [fee - 1, fee, fee + 17, fee + 1_000_000_000] {
        let mut c = creation(N, 88);
        let mut args = FundedPropose::from_body(&c.body).unwrap();
        args.business_funding = business;
        c.body = args.to_body();
        c.value = vec![(SHELL_CURRENCY_ID, business + rent)];
        let s = locked(9 * N);
        if business < fee {
            assert_eq!(refused(&s, c), status::NOT_COVERED);
            continue;
        }
        let (_, out) = ok(&s, c);
        let [m] = out.outbound_intents.as_slice() else {
            panic!("one proposal")
        };
        let funded = m
            .extra
            .iter()
            .find(|x| x.currency_id == SHELL_CURRENCY_ID)
            .unwrap()
            .amount;
        assert_eq!(
            funded,
            tee_market_api::PROPOSAL_CREATION_ATTACHMENT + business - fee
        );
    }
}

#[test]
fn the_nine_unvoted_coins_leave_now_and_the_four_return_after_the_due_claim() {
    let s = ok(&locked(13 * N), vote(3, 4 * N)).0;
    let s = ok(&s, voted(3, CHOICE_YES, 4 * N, 4 * N)).0;
    let mut before = state(&s);
    assert_eq!(before.locked, 9 * N);
    before.taps = vec![Work {
        level: 0,
        amount: 9,
        provider: [0x9d; 32],
    }];
    before.taps_code = [8; 32];
    let shells = tee_market_api::root_claim_funding(1, 1)
        + tee_market_api::BOOSTS_MEMBERSHIP_FUNDING
        + 2 * tee_market_api::BOOSTS_ROUTE;
    let mut take = withdraw();
    take.balance = vec![(SHELL_CURRENCY_ID, shells), (NACKL_CURRENCY_ID, 9 * N)];
    take.balance.sort();
    let (after, out) = ok(&raw(&before), take);
    let payout = out
        .outbound_intents
        .iter()
        .filter(|m| m.destination == avm(wallet()))
        .flat_map(|m| m.extra.iter().map(|x| (x.currency_id, x.amount)))
        .collect::<Vec<_>>();
    assert_eq!(payout, [(NACKL_CURRENCY_ID, 9 * N)]);
    assert_eq!(state(&after).locked, 0);
    assert_eq!(state(&after).votes, before.votes);
    assert_eq!(state(&after).taps, before.taps);
    let mut earn = from(
        wallet(),
        method::BOOSTS_GET_REWARD,
        common::abi_bytes(&[]),
        Vec::new(),
    );
    earn.seq_no = 3000;
    earn.balance = vec![(SHELL_CURRENCY_ID, shells)];
    let (claimed, r) = ok(&after, earn);
    assert_eq!(
        r.outbound_intents
            .iter()
            .filter(|m| m.method_id == method::ROOT_TAP_REWARD)
            .count(),
        1
    );
    assert_eq!(state(&claimed).portions(), 0);
    let next = ok(&claimed, reclaim(3)).0;
    let (returned, out) = ok(
        &next,
        result(
            method::BOOSTS_RECLAIM_RESULT,
            3,
            CHOICE_YES,
            4 * N,
            4 * N,
            true,
            4 * N,
        ),
    );
    assert_eq!(state(&returned).locked, 4 * N);
    assert!(out.outbound_intents.is_empty());
}
