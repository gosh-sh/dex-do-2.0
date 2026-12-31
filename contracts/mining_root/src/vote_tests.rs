use super::vote::{supply_at, BoostsCode};
use super::*;
use common::{
    avm,
    testing::{self, a, shared, Call},
};
use mining_vote::MiningVote;
use tee_market_api::{
    proposal_acceptance as accepted, Idle, IdleCredit, MiningVoteDecision, MiningVoteInit, Propose,
    Reclaim, Vote, ACTION_ADMIT, ACTION_REMOVE, CHOICE_YES, VOTE_PERIOD_S,
};

mod decision_application;

std::thread_local! {
    static CREATIONS: std::cell::RefCell<std::collections::BTreeMap<u64,(Address,MiningVoteInit)>> = const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
}
fn dispatch(raw: &[u8], c: Call) -> MessageOutput {
    if c.method == method::ROOT_LEVEL_TRANSITION
        && c.callback.is_none()
        && matches!(c.from, Caller::Internal(_))
    {
        testing::call_with_callback_request::<MiningRoot>(raw, c, 1)
    } else {
        testing::call::<MiningRoot>(raw, c)
    }
}
const T0: u32 = 1_000_000;

fn me() -> Address {
    k1::mining_root(&shared())
}
fn at(from: Address, method: u64, body: Vec<u8>, seq: u32, time: u32) -> Call {
    let body = if method == method::ROOT_LEVEL_TRANSITION {
        match LevelUpdate::from_body(&body) {
            Ok(update) => EpochLevelUpdate(update).to_body(),
            Err(_) => body,
        }
    } else {
        body
    };
    let mut c = Call::new(avm(me()), Caller::Internal(avm(from)), method, body, time);
    c.seq_no = seq;
    c.balance = vec![
        (NACKL_CURRENCY_ID, u128::MAX / 4),
        (SHELL_CURRENCY_ID, 1_000_000),
    ];
    // Every call leaves the root its fee unless a test attaches more.
    c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_FEE)];
    c
}
fn fresh() -> Vec<u8> {
    let init = k1::shared_init(&shared());
    let c = at(
        k1::multisig(&shared()),
        0,
        testing::envelope(
            shared().ids.packages.mining_root,
            shared().gosh,
            k1::MINING_ROOT_SALT,
            &init,
        ),
        1,
        T0,
    );
    // Governance fixtures represent an existing population with recognized locks.
    let mut state =
        crate::tests::legacy_initialized_state(&testing::state(&testing::init::<MiningRoot>(c)));
    assert_eq!(state.total_locked, 0);
    state.total_locked = 1_000_000_000_000_000;
    state.to_bytes()
}
fn st(raw: &[u8]) -> State {
    State::from_bytes(raw).unwrap()
}
fn ok(s: &[u8], c: Call) -> (Vec<u8>, MessageOutput) {
    let o = dispatch(s, c);
    assert_eq!(o.status_code, 0, "{o:?}");
    for message in &o.outbound_intents {
        if message.body.starts_with(b"ACDP") {
            let id = u64::from_le_bytes(message.body[288..296].try_into().unwrap());
            let terms = MiningVoteInit::from_bytes(&message.body[296..]).unwrap();
            CREATIONS.with(|events| {
                events
                    .borrow_mut()
                    .insert(id, (addr(message.destination), terms))
            });
        }
    }
    (testing::applied(s, &o), o)
}
fn refused(s: &[u8], c: Call, status: u32) {
    let o = dispatch(s, c);
    assert_eq!(o.status_code, status, "{o:?}");
    assert!(
        o.state_update.is_none() && o.outbound_intents.is_empty() && o.event_intents.is_empty()
    );
}
fn endpoint(n: u8) -> Vec<u8> {
    alloc::format!("https://provider-{n}.example/v1").into_bytes()
}
fn hash(n: u8) -> [u8; 32] {
    common::crypto::sha256(&endpoint(n))
}
fn propose(n: u8, action: u8, time: u32) -> Call {
    let body = Propose {
        amount: 1,
        request_id: 1,
        choice: CHOICE_YES,
        wallet_key: [1; 32],
        endpoint: endpoint(n),
        action,
    }
    .to_body();
    let mut c = at(boosts(1), method::ROOT_PROPOSE, body, 10, time);
    c.value = vec![
        (NACKL_CURRENCY_ID, 1),
        (
            SHELL_CURRENCY_ID,
            tee_market_api::PROPOSAL_CREATION_ATTACHMENT,
        ),
    ];
    c
}
fn boosts(n: u8) -> Address {
    k1::boosts(&shared(), &k1::wallet(&shared(), &[n; 32]))
}

fn endpoint_proposal(action: u8, request_id: u64, seq: u32, time: u32) -> Call {
    let mut call = propose(1, action, time);
    let mut args = Propose::from_body(&call.body).unwrap();
    args.request_id = request_id;
    call.body = args.to_body();
    call.seq_no = seq;
    call
}

fn proposal(_raw: &[u8], id: u64) -> Address {
    CREATIONS.with(|events| events.borrow().get(&id).unwrap().0)
}

fn decision(raw: &[u8], id: u64, accepted: bool, seq: u32, time: u32) -> Call {
    at(
        proposal(raw, id),
        method::ROOT_VOTE_DECIDED,
        MiningVoteDecision {
            terms: CREATIONS.with(|events| events.borrow().get(&id).unwrap().1.clone()),
            id,
            accepted,
            yes: 7,
            no: 1,
            supply: 10,
        }
        .to_body(),
        seq,
        time,
    )
}

fn idle_call(seq: u32, time: u32, from: u32, to: u32, code: [u8; 32], shell: u128) -> Call {
    let mut call = at(
        boosts(7),
        method::ROOT_IDLE,
        Idle {
            wallet_key: [7; 32],
            endpoint: hash(1),
            earned_from: from.into(),
            earned_to: to.into(),
            code,
        }
        .to_body(),
        seq,
        time,
    );
    call.value = vec![(SHELL_CURRENCY_ID, shell)];
    call
}

fn touch(raw: &[u8], seq: u32, time: u32) -> Vec<u8> {
    ok(
        raw,
        idle_call(
            seq,
            time,
            0,
            0,
            [0; 32],
            tee_market_api::ROOT_IDLE_REPLY_FUNDING,
        ),
    )
    .0
}

const CLOSE: u32 = T0 + VOTE_PERIOD_S;

#[test]
fn the_curve_is_the_whole_emission_of_which_mining_is_the_miner_share() {
    assert_eq!(math::circulating(0), 0);
    assert_eq!(math::circulating(2_000_000_001), 10_400_000_000_000_000_000);
    let week = math::circulating(u128::from(VOTE_PERIOD_S));
    let approx = 10.4e18 * (1.0 + 1e-5) * (1.0 - (-(1e5f64 + 1.0).ln() / 2e9 * 604_800.0).exp());
    assert!(
        (week as f64 - approx).abs() / approx < 1e-6,
        "{week} vs {approx}"
    );
    assert_eq!(supply_at(T0, CLOSE), week);
    assert_eq!(supply_at(CLOSE, CLOSE), 0);
}

#[test]
fn soft_simple_majority_boundaries_use_the_effective_supply() {
    assert_eq!(accepted(100, 10, 0), Some((true, 100)));
    assert_eq!(accepted(100, 9, 0), Some((false, 100)));
    assert_eq!(accepted(100, 12, 2), Some((true, 100)));
    assert_eq!(accepted(100, 11, 2), Some((false, 100)));
    assert_eq!(accepted(100, 50, 50), Some((false, 100)));
    assert_eq!(accepted(100, 0, 0), Some((false, 100)));
    assert_eq!(accepted(0, 0, 0), Some((false, 0)));
    assert_eq!(accepted(10, 8, 5), Some((true, 13)));
    assert_eq!(accepted(10, 0, 0), Some((false, 10)));
    assert_eq!(accepted(0, u128::MAX / 10 + 1, 0), None);
    assert_eq!(accepted(u128::MAX, 1, 1), None);
}

#[test]
fn proposals_have_no_open_slot_limit_and_root_keeps_only_two_counters() {
    let mut s = fresh();
    for n in 0..130 {
        let (next, o) = ok(&s, propose(n, ACTION_ADMIT, T0));
        let offer = o
            .event_intents
            .iter()
            .find(|e| e.event_name == event::ROOT_PROPOSAL)
            .unwrap();
        assert!(o
            .event_intents
            .iter()
            .all(|e| e.kind != EventKind::Internal));
        let counters = st(&next).votes.proposals().unwrap();
        assert_eq!(
            (counters.next_id, counters.open),
            (u64::from(n) + 1, u64::from(n) + 1)
        );
        assert_eq!(counters.to_bytes().len(), 16);
        assert_eq!(testing::field(offer, "id"), Some(u128::from(n) + 1));
        assert_eq!(testing::field(offer, "closes_at"), Some(CLOSE.into()));
        s = next;
    }
    let (s, _) = ok(&s, propose(130, ACTION_ADMIT, T0));
    assert_eq!(st(&s).votes.proposals().unwrap().open, 131);
    let one = ok(&fresh(), propose(1, ACTION_ADMIT, T0)).0;
    let (two, _) = ok(&one, propose(1, ACTION_ADMIT, T0));
    assert_eq!(st(&two).votes.proposals().unwrap().open, 2);
    refused(&fresh(), propose(1, ACTION_REMOVE, T0), status::MALFORMED);
    refused(&fresh(), propose(1, 3, T0), status::MALFORMED);
    let mut empty = propose(1, ACTION_ADMIT, T0);
    empty.body = Propose {
        amount: 1,
        request_id: 1,
        choice: CHOICE_YES,
        wallet_key: [1; 32],
        endpoint: Vec::new(),
        action: ACTION_ADMIT,
    }
    .to_body();
    refused(&fresh(), empty, status::MALFORMED);
    // Only the exact canonical endpoint (T §4); other spellings of the same
    // provider are refused, not normalized into a second identity.
    for spelling in [
        "https://Provider-1.example/v1",
        "https://provider-1.example/v1/",
        "https://provider-1.example:443/v1",
        "http://provider-1.example/v1",
    ] {
        let mut c = propose(1, ACTION_ADMIT, T0);
        c.body = Propose {
            amount: 1,
            request_id: 1,
            choice: CHOICE_YES,
            wallet_key: [1; 32],
            endpoint: spelling.as_bytes().to_vec(),
            action: ACTION_ADMIT,
        }
        .to_body();
        refused(&fresh(), c, status::MALFORMED);
    }
    // Labels of at most 63 bytes: 255 bytes in total open, 256 do not.
    let sized = |extra: usize| {
        let host = [
            "a".repeat(60),
            "a".repeat(60),
            "a".repeat(60),
            "a".repeat(56 + extra),
        ];
        let endpoint = alloc::format!("https://{}.example", host.join(".")).into_bytes();
        assert_eq!(endpoint.len(), 255 + extra);
        let mut c = propose(1, ACTION_ADMIT, T0);
        c.body = Propose {
            amount: 1,
            request_id: 1,
            choice: CHOICE_YES,
            wallet_key: [1; 32],
            endpoint,
            action: ACTION_ADMIT,
        }
        .to_body();
        c
    };
    ok(&fresh(), sized(0));
    refused(&fresh(), sized(1), status::MALFORMED);
}

#[test]
fn the_initiator_funds_deploy_casts_the_first_vote_and_gets_only_shell_surplus_back() {
    let mut no_nackl = propose(1, ACTION_ADMIT, T0);
    no_nackl
        .value
        .retain(|(currency, _)| *currency != NACKL_CURRENCY_ID);
    refused(&fresh(), no_nackl, status::UNAUTHORIZED);

    let mut foreign = propose(1, ACTION_ADMIT, T0);
    foreign.value.push((7, 1));
    refused(&fresh(), foreign, status::MALFORMED);

    let mut poor = propose(1, ACTION_ADMIT, T0);
    poor.value[1].1 = tee_market_api::PROPOSAL_CREATION_ATTACHMENT - 1;
    refused(&fresh(), poor, status::NOT_COVERED);

    let mut wrong_choice = propose(1, ACTION_ADMIT, T0);
    let mut request = Propose::from_body(&wrong_choice.body).unwrap();
    request.choice = 0;
    wrong_choice.body = request.to_body();
    refused(&fresh(), wrong_choice, status::MALFORMED);

    let mut wrong_key = propose(1, ACTION_ADMIT, T0);
    request.choice = CHOICE_YES;
    request.wallet_key = [2; 32];
    wrong_key.body = request.to_body();
    refused(&fresh(), wrong_key, status::UNAUTHORIZED);

    let mut wrong_amount = propose(1, ACTION_ADMIT, T0);
    wrong_amount.value[0].1 = 2;
    refused(&fresh(), wrong_amount, status::UNAUTHORIZED);

    let mut call = propose(1, ACTION_ADMIT, T0);
    call.value[0].1 = 5;
    let mut args = Propose::from_body(&call.body).unwrap();
    args.amount = 5;
    call.body = args.to_body();
    call.value[1].1 += tee_market_api::WALLET_SIMPLE_RECEIVE_ROUTE + 9;
    let (state, output) = ok(&fresh(), call);
    let [deploy, returned] = &output.outbound_intents[..] else {
        panic!("deploy and proof return")
    };
    let terms = MiningVoteInit {
        root_account: shared().root_account,
        initial_ballot: Some(tee_market_api::InitialBallot {
            request_id: 1,
            wallet_key: [1; 32],
            choice: CHOICE_YES,
            amount: 5,
        }),
        ids: shared().ids,
        endpoint: endpoint(1),
        action: ACTION_ADMIT,
        closes_at: CLOSE,
    };
    let root = me();
    let package = mining_vote_code().package_id;
    let init = terms.to_bytes();
    assert_eq!(
        deploy.destination,
        avm(k1::mining_vote(&root, &package, 1, &terms))
    );
    assert_eq!(deploy.method_id, 0);
    assert_eq!(&deploy.body[40..72], &package);
    assert_eq!(&deploy.body[136..168], &root.account_id());
    assert_eq!(&deploy.body[168..200], &tee_market_api::blake3::hash(&init));
    assert_eq!(&deploy.body[266..268], &8u16.to_le_bytes());
    assert_eq!(&deploy.body[268..272], &(init.len() as u32).to_le_bytes());
    assert_eq!(&deploy.body[288..296], &1u64.to_le_bytes());
    assert_eq!(&deploy.body[296..], init.as_slice());
    assert_eq!(st(&state).total_locked, st(&fresh()).total_locked);
    assert_eq!(
        deploy.extra,
        vec![
            CurrencyAmount {
                currency_id: NACKL_CURRENCY_ID,
                amount: 5
            },
            CurrencyAmount {
                currency_id: SHELL_CURRENCY_ID,
                amount: 500_000_000_000 + tee_market_api::INIT_FEE + tee_market_api::MINING_ROUTE
            }
        ]
    );
    assert_eq!(
        (returned.destination, returned.method_id),
        (avm(k1::wallet(&shared(), &[1; 32])), method::RECEIVE)
    );
    assert_eq!(
        returned.fuel_fee_shells,
        tee_market_api::WALLET_SIMPLE_RECEIVE_FUEL
    );
    assert_eq!(
        returned.extra,
        [CurrencyAmount {
            currency_id: SHELL_CURRENCY_ID,
            amount: 9
        }]
    );
    let transferred_shell = output
        .outbound_intents
        .iter()
        .flat_map(|message| &message.extra)
        .filter(|currency| currency.currency_id == SHELL_CURRENCY_ID)
        .map(|currency| currency.amount)
        .sum::<u128>();
    assert_eq!(
        tee_market_api::PROPOSAL_CREATION_ATTACHMENT
            + tee_market_api::WALLET_SIMPLE_RECEIVE_ROUTE
            + 9
            - transferred_shell
            - tee_market_api::MINING_ROUTE
            - tee_market_api::WALLET_SIMPLE_RECEIVE_ROUTE,
        500_000_000_000
    );
    assert!(output.callback_intents.is_empty());

    let (state, output) = ok(&state, propose(2, ACTION_ADMIT, T0));
    assert_eq!(output.outbound_intents[0].extra[0].amount, 1);
    assert_ne!(proposal(&state, 2), proposal(&state, 1));
}

#[test]
fn only_the_exact_pending_child_can_apply_its_result_once() {
    let state = ok(&fresh(), propose(1, ACTION_ADMIT, T0)).0;
    let state = ok(&state, propose(2, ACTION_ADMIT, T0)).0;
    let result = decision(&state, 1, true, 6_001, CLOSE);
    let mut early = result.clone();
    early.time = CLOSE - 1;
    refused(&state, early, status::UNAUTHORIZED);

    for caller in [
        Caller::External(me().account_id()),
        Caller::Internal(avm(k1::multisig(&shared()))),
        Caller::Internal(avm(proposal(&state, 2))),
        Caller::Internal(avm(Address::new([2; 32], proposal(&state, 1).account_id()))),
    ] {
        let mut spoofed = result.clone();
        spoofed.from = caller;
        refused(&state, spoofed, status::UNAUTHORIZED);
    }

    let original_decision = MiningVoteDecision::from_body(&result.body).unwrap();
    let mut wrong_id = result.clone();
    let mut changed_id = original_decision.clone();
    changed_id.id = 2;
    wrong_id.body = changed_id.to_body();
    refused(&state, wrong_id, status::UNAUTHORIZED);

    let mut wrong_endpoint = result.clone();
    let mut changed_terms = original_decision;
    changed_terms.terms.endpoint = endpoint(3);
    wrong_endpoint.body = changed_terms.to_body();
    refused(&state, wrong_endpoint, status::UNAUTHORIZED);

    let mut underfunded = result.clone();
    underfunded.value[0].1 = tee_market_api::ROOT_FEE - 1;
    refused(&state, underfunded, status::NOT_COVERED);

    let (state, output) = ok(&state, result.clone());
    let votes = st(&state).votes;
    assert!(!votes.eligible(&hash(1), 6_000));
    assert!(votes.eligible(&hash(1), 7_000));
    assert_eq!(votes.proposals().unwrap().open, 1);
    assert!(output.outbound_intents.is_empty());
    assert_eq!(
        output
            .event_intents
            .iter()
            .map(|e| e.event_name.as_str())
            .collect::<Vec<_>>(),
        [event::ROOT_DECIDED, event::ROOT_ELIGIBILITY]
    );
    // The immutable child emits one result. A second fabricated internal
    // call is not a native replay; replay protection belongs to AVM.
    let _ = result;

    let result = decision(&state, 2, false, 6_002, CLOSE);
    let (state, _) = ok(&state, result);
    let after = st(&state).votes;
    assert_eq!(after.listed, votes.listed);
    assert_eq!(after.changes(), votes.changes());
    assert!(!after.eligible(&hash(2), 7_000));
    assert_eq!(after.proposals().unwrap().open, 0);
}

#[test]
fn a_removal_and_readmission_preserve_historical_eligibility() {
    let s = ok(&fresh(), propose(1, ACTION_ADMIT, T0)).0;
    let s = ok(&s, decision(&s, 1, true, 5_500, CLOSE)).0;
    refused(&s, propose(1, ACTION_ADMIT, CLOSE), status::MALFORMED);
    let s = ok(&s, propose(1, ACTION_REMOVE, CLOSE)).0;
    let end = CLOSE + VOTE_PERIOD_S;
    let s = ok(&s, decision(&s, 2, true, 9_100, end)).0;
    let s = ok(&s, propose(1, ACTION_ADMIT, end)).0;
    assert_eq!(st(&s).votes.proposals().unwrap().next_id, 3);
    let s = ok(&s, decision(&s, 3, true, 12_300, end + VOTE_PERIOD_S)).0;
    let votes = st(&s).votes;
    assert_eq!(votes.listed.len(), 2);
    for (epoch, eligible) in [
        (5_000, false),
        (6_000, true),
        (9_000, true),
        (10_000, false),
        (12_000, false),
        (13_000, true),
    ] {
        assert_eq!(votes.eligible(&hash(1), epoch), eligible, "{epoch}");
    }
}

#[test]
fn same_endpoint_proposals_deploy_distinct_children() {
    let (s, first) = ok(&fresh(), endpoint_proposal(ACTION_ADMIT, 21, 10, T0));
    let (s, second) = ok(&s, endpoint_proposal(ACTION_ADMIT, 22, 11, T0 + 1));
    let first = &first.outbound_intents[0];
    let second = &second.outbound_intents[0];
    assert_ne!(first.destination, second.destination);
    assert_eq!(st(&s).votes.proposals().unwrap().open, 2);
    for (outbound, id, request_id, closes_at) in [(first, 1, 21, CLOSE), (second, 2, 22, CLOSE + 1)]
    {
        assert_eq!(outbound.destination, avm(proposal(&s, id)));
        let terms = MiningVoteInit::from_bytes(&outbound.body[296..]).unwrap();
        assert_eq!(terms.endpoint, endpoint(1));
        assert_eq!(terms.action, ACTION_ADMIT);
        assert_eq!(terms.closes_at, closes_at);
        assert_eq!(terms.initial_ballot.unwrap().request_id, request_id);
    }
}

#[test]
fn redundant_accepted_results_do_not_change_windows() {
    let s = ok(&fresh(), endpoint_proposal(ACTION_ADMIT, 1, 10, T0)).0;
    let s = ok(&s, endpoint_proposal(ACTION_ADMIT, 2, 11, T0 + 1)).0;
    let check_no_op = |s: &[u8], id, seq, time| {
        let before = st(s).votes;
        let (s, out) = ok(s, decision(s, id, true, seq, time));
        let after = st(&s).votes;
        assert_eq!(after.listed, before.listed);
        assert_eq!(after.changes(), before.changes());
        assert_eq!(
            after.proposals().unwrap().open,
            before.proposals().unwrap().open - 1
        );
        let [event] = &out.event_intents[..] else {
            panic!("a no-op result emits only its decision")
        };
        assert_eq!(event.event_name, event::ROOT_DECIDED);
        assert_eq!(testing::field(event, "id"), Some(u128::from(id)));
        assert_eq!(testing::field(event, "accepted"), Some(1));
        assert!(out.outbound_intents.is_empty());
        s
    };
    let earlier_first = ok(&s, decision(&s, 1, true, 5_500, CLOSE + 1)).0;
    let votes = st(&earlier_first).votes;
    assert!(votes.eligible(&hash(1), 6_000));
    assert_eq!(votes.changes(), 1);
    let earlier_first = check_no_op(&earlier_first, 2, 5_501, CLOSE + 2);
    assert_eq!(st(&earlier_first).votes.proposals().unwrap().open, 0);

    let s = ok(&s, decision(&s, 2, true, 5_500, CLOSE + 1)).0;
    let s = check_no_op(&s, 1, 5_501, CLOSE + 2);
    let s = ok(&s, endpoint_proposal(ACTION_REMOVE, 3, 6_001, CLOSE + 3)).0;
    let s = ok(&s, endpoint_proposal(ACTION_REMOVE, 4, 6_002, CLOSE + 4)).0;
    let end = CLOSE + 4 + VOTE_PERIOD_S;
    let s = ok(&s, decision(&s, 4, true, 9_100, end)).0;
    let s = touch(&s, 10_000, end + 1);
    let s = check_no_op(&s, 3, 10_001, end + 2);
    assert_eq!(st(&s).votes.proposals().unwrap().open, 0);
}

const WINDOW_END: u32 = CLOSE + 5 + VOTE_PERIOD_S;
const IDLE_CODE: [u8; 32] = [8; 32];

fn closely_spaced_windows() -> Vec<u8> {
    let mut state = st(&fresh());
    state.votes.boosts_codes.push(BoostsCode {
        code: IDLE_CODE,
        from_epoch: 0,
        from_time: T0,
    });
    let s = ok(
        &state.to_bytes(),
        endpoint_proposal(ACTION_ADMIT, 1, 10, T0),
    )
    .0;
    let s = ok(&s, endpoint_proposal(ACTION_ADMIT, 2, 11, T0 + 1)).0;
    let s = ok(&s, endpoint_proposal(ACTION_ADMIT, 3, 12, T0 + 2)).0;
    let s = ok(&s, decision(&s, 3, true, 5_500, CLOSE + 2)).0;
    let s = touch(&s, 6_000, CLOSE + 3);
    let s = ok(&s, endpoint_proposal(ACTION_REMOVE, 4, 6_001, CLOSE + 4)).0;
    let s = ok(&s, endpoint_proposal(ACTION_REMOVE, 5, 6_002, CLOSE + 5)).0;

    // Both earlier admissions are still pending when the newer removals mature.
    let s = ok(&s, decision(&s, 5, true, 9_100, WINDOW_END + 20)).0;
    let s = ok(&s, decision(&s, 2, true, 9_200, WINDOW_END + 25)).0;
    let s = touch(&s, 9_999, WINDOW_END + 30);
    let s = touch(&s, 10_000, WINDOW_END + 50);
    let s = ok(&s, decision(&s, 4, true, 10_001, WINDOW_END + 60)).0;
    let s = touch(&s, 10_999, WINDOW_END + 70);
    let s = ok(&s, decision(&s, 1, true, 11_005, WINDOW_END + 80)).0;
    touch(&s, 12_000, WINDOW_END + 90)
}

#[test]
fn delayed_results_allow_shared_and_adjacent_effective_epochs() {
    let votes = st(&closely_spaced_windows()).votes;
    assert_eq!(votes.proposals().unwrap().open, 0);
    assert_eq!(votes.changes(), 5);
    assert_eq!(
        votes
            .listed
            .iter()
            .map(|window| (
                window.endpoint,
                window.admitted_epoch,
                window.removed.map(|(epoch, _)| epoch),
            ))
            .collect::<Vec<_>>(),
        [
            (hash(1), 6_000, Some(10_000)),
            (hash(1), 10_000, Some(11_000)),
            (hash(1), 12_000, None),
        ]
    );
    for (epoch, eligible) in [
        (9_000, true),
        (10_000, true),
        (11_000, false),
        (12_000, true),
    ] {
        assert_eq!(votes.eligible(&hash(1), epoch), eligible, "{epoch}");
    }
}

fn overlapping_idle(shell: u128) -> Call {
    idle_call(
        12_001,
        WINDOW_END + 110,
        WINDOW_END + 10,
        WINDOW_END + 100,
        IDLE_CODE,
        shell,
    )
}

const EXPECTED_CLIPS: [(u32, u32); 3] = [
    (WINDOW_END + 10, WINDOW_END + 30),
    (WINDOW_END + 50, WINDOW_END + 70),
    (WINDOW_END + 90, WINDOW_END + 100),
];

fn assert_idle_clips(out: &MessageOutput, expected: &[(u32, u32)]) {
    let actual = out
        .outbound_intents
        .iter()
        .map(|reply| {
            assert_eq!(reply.destination, avm(boosts(7)));
            assert_eq!(reply.method_id, method::BOOSTS_IDLE_CREDIT);
            assert_eq!(reply.fuel_fee_shells, tee_market_api::BOOSTS_CREDIT_FUEL);
            assert!(reply.extra.is_empty());
            let clip = IdleCredit::from_body(&reply.body).unwrap();
            (clip.earned_from, clip.earned_to)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        expected
            .iter()
            .map(|&(from, to)| (u64::from(from), u64::from(to)))
            .collect::<Vec<_>>()
    );
}

#[test]
fn idle_replies_clip_each_overlapping_witnessed_window_oldest_first() {
    let s = closely_spaced_windows();
    let (_, out) = ok(
        &s,
        overlapping_idle(4 * tee_market_api::ROOT_IDLE_REPLY_FUNDING),
    );
    assert_idle_clips(&out, &EXPECTED_CLIPS);
}

#[test]
fn idle_replies_stop_after_the_funded_clips() {
    let s = closely_spaced_windows();
    refused(
        &s,
        overlapping_idle(tee_market_api::ROOT_IDLE_REPLY_FUNDING - 1),
        status::NOT_COVERED,
    );
    for (shell, count) in [
        (tee_market_api::ROOT_IDLE_REPLY_FUNDING, 1),
        (3 * tee_market_api::ROOT_IDLE_REPLY_FUNDING - 1, 2),
        (3 * tee_market_api::ROOT_IDLE_REPLY_FUNDING, 3),
    ] {
        let (_, out) = ok(&s, overlapping_idle(shell));
        assert_idle_clips(&out, &EXPECTED_CLIPS[..count]);
    }
}

#[test]
fn idle_eligibility_follows_the_witnessed_epoch_boundary() {
    let s = ok(&fresh(), propose(1, ACTION_ADMIT, T0)).0;
    let s = ok(&s, decision(&s, 1, true, 5_500, CLOSE)).0;
    assert_eq!(st(&s).votes.listed[0].admitted_at, vote::PENDING);
    let s = touch(&s, 5_999, CLOSE + 50);
    assert_eq!(st(&s).votes.listed[0].admitted_at, vote::PENDING);
    let s = touch(&s, 6_002, CLOSE + 70);
    assert_eq!(st(&s).votes.listed[0].admitted_at, CLOSE + 70);
    let s = touch(&s, 6_500, CLOSE + 900);
    assert_eq!(st(&s).votes.listed[0].admitted_at, CLOSE + 70);

    let end = CLOSE + 1_000 + VOTE_PERIOD_S;
    let s = ok(&s, propose(1, ACTION_REMOVE, CLOSE + 1_000)).0;
    let s = ok(&s, decision(&s, 2, true, 9_100, end)).0;
    assert_eq!(st(&s).votes.listed[0].removed, Some((10_000, end)));
    let s = touch(&s, 9_990, end + 400);
    let s = touch(&s, 10_001, end + 460);
    let s = touch(&s, 10_300, end + 900);
    assert_eq!(st(&s).votes.listed[0].removed, Some((10_000, end + 400)));
}

#[test]
fn each_eligibility_change_is_one_ring_event_numbered_by_the_changes() {
    let ring = |o: &MessageOutput| -> Vec<Vec<EventField>> {
        o.event_intents
            .iter()
            .filter(|e| e.event_class == tee_market_api::ELIGIBILITY_EVENT_CLASS)
            .map(|e| {
                assert_eq!(e.kind, EventKind::Internal);
                assert_eq!(e.event_name, event::ROOT_ELIGIBILITY);
                assert_eq!(e.topics, [me().0.to_vec()]);
                decode_event_fields(&e.fields_binary).unwrap()
            })
            .collect()
    };
    let fields = |admitted: u64, removed: u64, seq: u64| {
        vec![
            EventField {
                name: "admitted_epoch".into(),
                value: EventValue::U64(admitted),
            },
            EventField {
                name: "endpoint".into(),
                value: EventValue::Data(hash(1).to_vec()),
            },
            EventField {
                name: "removed_epoch".into(),
                value: EventValue::U64(removed),
            },
            EventField {
                name: "seq".into(),
                value: EventValue::U64(seq),
            },
        ]
    };
    let (s, opened) = ok(&fresh(), propose(1, ACTION_ADMIT, T0));
    assert!(ring(&opened).is_empty());
    let (s, output) = ok(&s, decision(&s, 1, true, 5_500, CLOSE));
    assert_eq!(ring(&output), [fields(6_000, u64::MAX, 1)]);
    let end = CLOSE + 1_000 + VOTE_PERIOD_S;
    let s = ok(&s, propose(1, ACTION_REMOVE, CLOSE + 1_000)).0;
    let (s, output) = ok(&s, decision(&s, 2, true, 9_100, end));
    assert_eq!(ring(&output), [fields(6_000, 10_000, 2)]);
    assert_eq!(st(&s).votes.changes(), 2);
}

#[test]
fn the_proposal_counters_and_eligibility_state_round_trip() {
    let s = ok(&fresh(), propose(1, ACTION_ADMIT, T0)).0;
    let s = ok(&s, propose(2, ACTION_ADMIT, T0)).0;
    let s = ok(&s, decision(&s, 1, true, 5_500, CLOSE)).0;
    let decoded = st(&s);
    assert_eq!(decoded.to_bytes(), s);
    assert_eq!(decoded.votes.listed.len(), 1);
    assert_eq!(decoded.votes.proposals().unwrap().open, 1);

    let mut old = s.clone();
    old[0] &= !ROLE_VOTES;
    assert!(State::from_bytes(&old).is_err());
}

#[test]
fn the_child_reports_its_original_supply_and_releases_custody_after_the_result() {
    let (root_state, output) = ok(&fresh(), propose(1, ACTION_ADMIT, T0));
    let deploy = &output.outbound_intents[0];
    let init = MiningVoteInit::from_bytes(&deploy.body[288 + 8..]).unwrap();
    let crossing = st(&root_state).total_locked;
    assert_eq!(init.closes_at, CLOSE);
    let mut child_call = Call::new(
        deploy.destination,
        Caller::Internal(avm(me())),
        0,
        deploy.body.clone(),
        T0,
    );
    child_call.value = deploy
        .extra
        .iter()
        .map(|c| (c.currency_id, c.amount))
        .collect();
    let child = testing::state(&testing::init::<MiningVote>(child_call));
    let yes = (crossing / 10 + 1).max(tee_market_api::MIN_BALLOT);
    let voter = Caller::Internal(avm(boosts(7)));
    let mut cast = Call::new(
        deploy.destination,
        voter,
        method::MINING_VOTE_VOTE,
        Vote {
            id: 1,
            choice: CHOICE_YES,
            wallet_key: [7; 32],
            locked: yes,
        }
        .to_body(),
        CLOSE - 1,
    );
    cast.value = vec![
        (NACKL_CURRENCY_ID, yes),
        (SHELL_CURRENCY_ID, tee_market_api::ROOT_REPLY_FUNDING),
    ];
    let child = testing::state(&testing::call::<MiningVote>(&child, cast));
    let mut reclaim = Call::new(
        deploy.destination,
        voter,
        method::MINING_VOTE_RECLAIM,
        Reclaim {
            id: 1,
            choice: CHOICE_YES,
            wallet_key: [7; 32],
            locked: yes,
            amount: yes,
        }
        .to_body(),
        CLOSE,
    );
    reclaim.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_REPLY_FUNDING)];
    reclaim.balance = vec![
        (NACKL_CURRENCY_ID, yes + 1),
        (SHELL_CURRENCY_ID, tee_market_api::ROOT_REPLY_FUNDING),
    ];
    let early = testing::call::<MiningVote>(&child, reclaim.clone());
    assert_eq!(
        early.outbound_intents[0].extra,
        common::shell(tee_market_api::ROOT_REPLY)
    );
    assert_eq!(testing::state(&early), child);

    let mut moved = st(&root_state);
    moved.reward.network_start = CLOSE;
    let mut finalize = Call::new(
        deploy.destination,
        Caller::Internal(avm(a(2))),
        method::MINING_VOTE_FINALIZE,
        common::abi_bytes(&[]),
        CLOSE,
    );
    finalize.seq_no = 5_999;
    // This fixture runs the ordinary MiningVote dependency (fresh default).
    // Only its native route reservation differs from the legacy fixture.
    use tee_market_api::provider_funding;
    finalize.value = vec![(SHELL_CURRENCY_ID, provider_funding::FINALIZE_FUNDING)];
    let request = testing::call::<MiningVote>(&child, finalize);
    let query = &request.outbound_intents[0];
    assert_eq!(deploy.fuel_fee_shells, tee_market_api::MINING_FUEL);
    assert_eq!(
        query.fuel_fee_shells,
        provider_funding::POPULATION_RECEIVER_FUEL
    );
    let mut query_call = at(
        addr(deploy.destination),
        query.method_id,
        query.body.clone(),
        6000,
        CLOSE,
    );
    query_call.value = query
        .extra
        .iter()
        .map(|c| (c.currency_id, c.amount))
        .collect();
    let handler = request.callback_intents[0].handler_method_id;
    let response =
        testing::call_with_callback_request::<MiningRoot>(&moved.to_bytes(), query_call, handler);
    assert_eq!(response.status_code, 0);
    assert!(response.outbound_intents.is_empty());
    let mut response_call = Call::new(
        deploy.destination,
        Caller::Internal(avm(me())),
        handler,
        response.callback_result_body.clone(),
        CLOSE,
    );
    response_call.callback = Some(CallbackHeader {
        cause_msg_hash: [9; 32],
        cause_address: deploy.destination,
        status_code: 0,
    });
    response_call.balance = vec![(SHELL_CURRENCY_ID, 100 * tee_market_api::ROOT_REPLY_FUNDING)];
    let outcome = testing::call::<MiningVote>(&testing::state(&request), response_call);
    assert_eq!(outcome.status_code, 0, "{outcome:?}");
    let result = &outcome.outbound_intents[0];
    assert_eq!(result.destination, avm(me()));
    assert_eq!(
        result.fuel_fee_shells,
        provider_funding::DECISION_RECEIVER_FUEL
    );
    let (state, output) = ok(
        &moved.to_bytes(),
        at(
            addr(deploy.destination),
            result.method_id,
            result.body.clone(),
            6_001,
            CLOSE,
        ),
    );
    assert_eq!(
        testing::field(&output.event_intents[0], "supply"),
        Some((yes + 1).max(crossing))
    );
    assert_eq!(
        testing::field(&output.event_intents[0], "accepted"),
        Some(1)
    );
    let mut ack = Call::new(
        deploy.destination,
        Caller::Internal(avm(me())),
        outcome.callback_intents[0].handler_method_id,
        vec![],
        CLOSE,
    );
    ack.callback = Some(CallbackHeader {
        cause_msg_hash: [10; 32],
        cause_address: deploy.destination,
        status_code: 0,
    });
    ack.balance = vec![
        (NACKL_CURRENCY_ID, yes + 1),
        (SHELL_CURRENCY_ID, 100 * tee_market_api::ROOT_REPLY_FUNDING),
    ];
    let acknowledged = testing::call::<MiningVote>(&testing::state(&outcome), ack);
    assert_eq!(acknowledged.status_code, 0);
    assert!(acknowledged.outbound_intents.is_empty());
    let finalized = testing::state(&acknowledged);
    let returned = testing::call::<MiningVote>(&finalized, reclaim);
    assert_eq!(returned.outbound_intents[0].extra[0].amount, yes);
    // The creator's initial one-base-unit ballot is still held; only its
    // own final reclaim can empty custody and trigger the residue transfer.
    assert_eq!(returned.outbound_intents.len(), 1);
    let mut creator = Call::new(
        deploy.destination,
        Caller::Internal(avm(boosts(1))),
        method::MINING_VOTE_RECLAIM,
        Reclaim {
            id: 1,
            wallet_key: [1; 32],
            choice: CHOICE_YES,
            locked: 1,
            amount: 1,
        }
        .to_body(),
        CLOSE,
    );
    creator.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_REPLY_FUNDING)];
    creator.balance = vec![
        (NACKL_CURRENCY_ID, 1),
        (SHELL_CURRENCY_ID, 2 * tee_market_api::ROOT_REPLY_FUNDING),
    ];
    let returned = testing::call::<MiningVote>(&testing::state(&returned), creator);
    assert_eq!(returned.status_code, 0);
    assert_eq!(returned.outbound_intents[0].extra[0].amount, 1);
    let sweep = &returned.outbound_intents[1];
    let mut deposit = at(
        addr(deploy.destination),
        sweep.method_id,
        sweep.body.clone(),
        6_002,
        CLOSE,
    );
    deposit.value = sweep
        .extra
        .iter()
        .map(|currency| (currency.currency_id, currency.amount))
        .collect();
    let (same, receipt) = ok(&state, deposit);
    assert_eq!(same, state);
    assert!(receipt.event_intents.is_empty() && receipt.outbound_intents.is_empty());
    assert!(st(&state).votes.eligible(&hash(1), 7_000));
    assert!(!st(&state).votes.eligible(&hash(1), 6_000));
}

#[test]
fn only_the_current_root_population_after_closure_is_returned_to_the_exact_child() {
    let initial = fresh();
    let (created, out) = ok(&initial, propose(1, ACTION_ADMIT, T0));
    let init = MiningVoteInit::from_bytes(&out.outbound_intents[0].body[296..]).unwrap();
    let mut changed = st(&created);
    changed.total_locked = 123456;
    let mut query = at(
        proposal(&created, 1),
        method::ROOT_VOTE_POPULATION,
        MiningVoteDecision {
            terms: init,
            id: 1,
            accepted: false,
            yes: 1,
            no: 0,
            supply: 0,
        }
        .to_body(),
        6000,
        CLOSE,
    );
    query.value = vec![(
        SHELL_CURRENCY_ID,
        tee_market_api::ROOT_FEE + tee_market_api::ROOT_REPLY,
    )];
    refused(&changed.to_bytes(), query.clone(), status::MALFORMED);
    let out =
        testing::call_with_callback_request::<MiningRoot>(&changed.to_bytes(), query.clone(), 1);
    assert_eq!(out.status_code, 0);
    assert!(out.outbound_intents.is_empty());
    let response = tee_market_api::VotePopulation::from_body(&out.callback_result_body).unwrap();
    assert_eq!((response.id, response.locked), (1, 123456));
    query.time = CLOSE - 1;
    refused(&changed.to_bytes(), query.clone(), status::UNAUTHORIZED);
    query.time = CLOSE;
    let mut foreign_child = query.clone();
    foreign_child.from = Caller::Internal(avm(a(8)));
    refused(&changed.to_bytes(), foreign_child, status::UNAUTHORIZED);

    let mut wrong_terms = query.clone();
    let mut request = MiningVoteDecision::from_body(&query.body).unwrap();
    request.terms.ids.packages.mining_root[0] ^= 1;
    wrong_terms.body = request.to_body();
    refused(&changed.to_bytes(), wrong_terms, status::UNAUTHORIZED);
    let mut wrong_id = query.clone();
    let mut request = MiningVoteDecision::from_body(&query.body).unwrap();
    request.id += 1;
    wrong_id.body = request.to_body();
    refused(&changed.to_bytes(), wrong_id, status::UNAUTHORIZED);

    query.value[0].1 -= 1;
    let output = testing::call_with_callback_request::<MiningRoot>(&changed.to_bytes(), query, 1);
    assert_eq!(output.status_code, status::NOT_COVERED);
    assert!(output.callback_result_body.is_empty());
    assert!(output.state_update.is_none() && output.event_intents.is_empty());
    assert!(output.outbound_intents.is_empty());
}

fn unconfigured_root() -> (tee_market_api::Shared, MessageOutput) {
    let shared = shared();
    let call = Call::new(
        avm(k1::mining_root(&shared)),
        Caller::Internal(avm(k1::multisig(&shared))),
        0,
        testing::envelope(
            shared.ids.packages.mining_root,
            shared.gosh,
            k1::MINING_ROOT_SALT,
            &k1::root_init(&shared),
        ),
        T0,
    );
    let out = testing::init::<MiningRoot>(call);
    assert_eq!(out.status_code, 0, "{out:?}");
    (shared, out)
}

#[test]
fn root_constructor_has_no_emission_or_opening_custody_parameters() {
    let (shared, out) = unconfigured_root();
    let state = crate::tests::legacy_initialized_state(&testing::state(&out));
    assert!(!state.reward_configured);
    assert_eq!(state.total_locked, 0);
    assert_eq!(k1::root_init(&shared), k1::ids_bytes(&shared.ids));
    assert_eq!(state.shared, shared);
    assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
    assert!(!out
        .event_intents
        .iter()
        .any(|e| e.event_name == event::ROOT_REWARD));
    let mut legacy = k1::root_init(&shared);
    legacy.extend_from_slice(b"REWD");
    RewardConfig::genesis(42).encode(&mut legacy);
    12345u128.encode(&mut legacy);
    let output = testing::init::<MiningRoot>(Call::new(
        avm(k1::mining_root(&shared)),
        Caller::Internal(avm(k1::multisig(&shared))),
        0,
        testing::envelope(
            shared.ids.packages.mining_root,
            shared.gosh,
            k1::MINING_ROOT_SALT,
            &legacy,
        ),
        T0,
    ));
    assert_eq!(output.status_code, status::MALFORMED);
    assert!(output.state_update.is_none());
}

#[test]
fn proposal_opening_accepts_the_last_close_time_id_and_locked_amount() {
    let mut state = st(&fresh());
    state.total_locked = u128::MAX;
    state.votes.proposals = vote::Proposals {
        next_id: u64::MAX - 1,
        open: u64::MAX - 1,
    }
    .to_bytes();
    let last_open = u32::MAX - VOTE_PERIOD_S;
    let mut call = propose(1, ACTION_ADMIT, last_open);
    let mut request = Propose::from_body(&call.body).unwrap();
    request.amount = u128::MAX;
    call.body = request.to_body();
    call.value[0].1 = u128::MAX;
    call.balance[0].1 = u128::MAX;
    let (full, output) = ok(&state.to_bytes(), call.clone());
    let counters = st(&full).votes.proposals().unwrap();
    assert_eq!((counters.next_id, counters.open), (u64::MAX, u64::MAX));
    let child = &output.outbound_intents[0];
    assert_eq!(child.extra[0].amount, u128::MAX);
    assert_eq!(&child.body[288..296], &u64::MAX.to_le_bytes());
    assert_eq!(
        MiningVoteInit::from_bytes(&child.body[296..])
            .unwrap()
            .closes_at,
        u32::MAX
    );

    let mut too_late = call.clone();
    too_late.time += 1;
    refused(&state.to_bytes(), too_late, status::MALFORMED);
    refused(&full, propose(2, ACTION_ADMIT, last_open), status::FULL);
    state.total_locked -= 1;
    refused(&state.to_bytes(), call, status::UNAUTHORIZED);
}

mod deployed_children;
mod eligibility_windows;
mod published_events;
mod whole_addresses;

#[test]
fn population_uses_the_ordered_root_prefix_of_imports_and_recognized_withdrawals() {
    let (opening, first_import, last_import) = (70, 19, 53);
    let (first_unlock, last_unlock) = (5, 11);
    let (shared, initialized) = unconfigured_root();
    let root = k1::mining_root(&shared);
    let custodian = |wallet_key| k1::boosts(&shared, &k1::wallet(&shared, &[wallet_key; 32]));

    // Every recognized unit enters through an authenticated Boosts transition.
    let transition = |wallet_key, imported, unlocked| {
        let mut call = at(
            custodian(wallet_key),
            method::ROOT_LEVEL_TRANSITION,
            LevelUpdate {
                wallet_key: [wallet_key; 32],
                join: imported > 0,
                old_level: 0,
                new_level: 0,
                unlocked,
                imported,
            }
            .to_body(),
            6_000,
            CLOSE,
        );
        call.to = avm(root);
        call
    };
    let legacy = crate::tests::legacy_initialized_state(&testing::state(&initialized)).to_bytes();
    let (opening_state, _) = ok(&legacy, transition(1, opening, 0));
    let mut proposal = propose(1, ACTION_ADMIT, T0);
    proposal.to = avm(root);
    proposal.from = Caller::Internal(avm(custodian(1)));
    let (opened, deployed) = ok(&opening_state, proposal);
    assert_eq!(st(&opened).total_locked, opening);
    let child = &deployed.outbound_intents[0];
    let terms = MiningVoteInit::from_bytes(&child.body[296..]).unwrap();
    let mut invalid = transition(2, first_import, 0);
    invalid.from = Caller::Internal(avm(custodian(9)));
    refused(&opened, invalid, status::UNAUTHORIZED);
    let (before, _) = ok(&opened, transition(2, first_import, 0));
    let (before, _) = ok(&before, transition(1, 0, first_unlock));

    let original = MiningVoteDecision {
        terms,
        id: 1,
        accepted: false,
        yes: 1,
        no: 0,
        supply: 0,
    };
    let mut query = at(
        addr(child.destination),
        method::ROOT_VOTE_POPULATION,
        original.to_body(),
        6_000,
        CLOSE,
    );
    query.to = avm(root);
    query.value = vec![(
        SHELL_CURRENCY_ID,
        tee_market_api::ROOT_FEE + tee_market_api::ROOT_REPLY,
    )];
    let answered = testing::call_with_callback_request::<MiningRoot>(&before, query, 1);
    assert_eq!(answered.status_code, 0);
    assert!(answered.outbound_intents.is_empty());
    let response =
        tee_market_api::VotePopulation::from_body(&answered.callback_result_body).unwrap();
    assert_eq!(
        (response.id, response.locked),
        (1, opening + first_import - first_unlock)
    );
    assert_eq!(testing::applied(&before, &answered), before);

    let (after, _) = ok(&before, transition(3, last_import, 0));
    let (after, _) = ok(&after, transition(1, 0, last_unlock));
    assert_eq!(
        st(&after).total_locked,
        opening + first_import + last_import - first_unlock - last_unlock
    );
    assert_eq!(response.locked, opening + first_import - first_unlock);
}

mod proposal_records;

/// V §2: an unknown action or choice, and a proposal of an account that is no canonical Boosts.
#[test]
fn a_proposal_of_an_unknown_form_or_a_foreign_account_is_refused() {
    let s = fresh();
    for action in [0, 3] {
        refused(&s, propose(1, action, T0), status::MALFORMED);
    }
    for choice in [0, 3] {
        let mut c = propose(1, ACTION_ADMIT, T0);
        let mut body = Propose::from_body(&c.body).unwrap();
        body.choice = choice;
        c.body = body.to_body();
        refused(&s, c, status::MALFORMED);
    }
    let mut foreign = propose(1, ACTION_ADMIT, T0);
    foreign.from = Caller::Internal(common::avm(k1::wallet(&shared(), &[1; 32])));
    refused(&s, foreign, status::UNAUTHORIZED);
    let mut other_amount = propose(1, ACTION_ADMIT, T0);
    other_amount.value[0].1 = 2;
    refused(&s, other_amount, status::UNAUTHORIZED);
    ok(&s, propose(1, ACTION_ADMIT, T0));
}

#[test]
fn only_proposal_surplus_returns_to_the_canonical_wallet() {
    for surplus in [1, 97, 1_000_000_000_000] {
        let mut call = propose(1, ACTION_ADMIT, T0);
        call.value[1].1 = tee_market_api::PROPOSAL_CREATION_ATTACHMENT
            + tee_market_api::WALLET_SIMPLE_RECEIVE_ROUTE
            + surplus;
        let (state, output) = ok(&fresh(), call);
        assert_eq!(
            avm(proposal(&state, 1)),
            output.outbound_intents[0].destination
        );
        let [deploy, refund] = &output.outbound_intents[..] else {
            panic!("one deployment and one return")
        };
        assert_eq!(refund.destination, avm(k1::wallet(&shared(), &[1; 32])));
        assert_eq!(refund.method_id, method::RECEIVE);
        assert_eq!(
            refund.fuel_fee_shells,
            tee_market_api::WALLET_SIMPLE_RECEIVE_FUEL
        );
        assert_eq!(
            refund.extra,
            [CurrencyAmount {
                currency_id: SHELL_CURRENCY_ID,
                amount: surplus
            }]
        );
        assert_eq!(
            deploy.extra[0],
            CurrencyAmount {
                currency_id: NACKL_CURRENCY_ID,
                amount: 1
            }
        );
        assert_eq!(
            deploy.extra[1],
            CurrencyAmount {
                currency_id: SHELL_CURRENCY_ID,
                amount: 500_000_000_000 + tee_market_api::INIT_FEE + tee_market_api::MINING_ROUTE
            }
        );
    }
}
