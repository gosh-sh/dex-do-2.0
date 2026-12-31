use super::*;
use common::avm;
use common::testing::{self, a, envelope, shared, Call};
use tee_market_api::{ACTION_ADMIT, CHOICE_NO, CHOICE_YES, MIN_BALLOT};

const PACKAGE: [u8; 32] = [41; 32];
const ID: u64 = 7;
const OPENED: u32 = 1_000_000;
const CLOSES: u32 = OPENED + tee_market_api::VOTE_PERIOD_S;
const N: u128 = MIN_BALLOT;
const POPULATION_ROUTE: u128 = POPULATION_FUEL + tee_market_api::DELIVERY_FEE;
const GOVERNANCE_EXTRA: u128 = (POPULATION_ROUTE - MINING_ROUTE) + (RESULT_ROUTE - MINING_ROUTE);

fn terms() -> MiningVoteInit {
    MiningVoteInit {
        root_account: [0; 32],
        initial_ballot: None,
        ids: shared().ids,
        endpoint: b"https://provider.example/v1".to_vec(),
        action: ACTION_ADMIT,
        closes_at: CLOSES,
    }
}

fn root() -> Address {
    k1::mining_root(&shared())
}

fn child(id: u64) -> Address {
    k1::mining_vote(&root(), &PACKAGE, id, &terms())
}

fn deploy() -> Call {
    Call::new(
        avm(child(ID)),
        Caller::Internal(avm(root())),
        0,
        envelope(
            PACKAGE,
            root().account_id(),
            &ID.to_le_bytes(),
            &terms().to_bytes(),
        ),
        OPENED,
    )
}

fn fresh() -> Vec<u8> {
    testing::state(&testing::init::<MiningVote>(deploy()))
}

fn boost(n: u8) -> Address {
    k1::boosts(&shared(), &k1::wallet(&shared(), &[n; 32]))
}

fn call(from: Address, method: u64, body: Vec<u8>, time: u32) -> Call {
    let mut call = Call::new(
        avm(child(ID)),
        Caller::Internal(avm(from)),
        method,
        body,
        time,
    );
    call.balance = vec![
        (NACKL_CURRENCY_ID, 100 * N),
        (SHELL_CURRENCY_ID, 100 * tee_market_api::ROOT_REPLY_FUNDING),
    ];
    call
}

fn ballot(n: u8, id: u64, choice: u8, _locked: u128, extra: u128, time: u32) -> Call {
    let mut call = call(
        boost(n),
        method::MINING_VOTE_VOTE,
        Vote {
            id,
            choice,
            wallet_key: [n; 32],
            locked: extra,
        }
        .to_body(),
        time,
    );
    call.value = vec![
        (NACKL_CURRENCY_ID, extra),
        (SHELL_CURRENCY_ID, tee_market_api::ROOT_REPLY_FUNDING),
    ];
    call
}

fn reclaim(n: u8, id: u64, choice: u8, amount: u128, time: u32) -> Call {
    let mut call = call(
        boost(n),
        method::MINING_VOTE_RECLAIM,
        Reclaim {
            id,
            choice,
            wallet_key: [n; 32],
            locked: amount,
            amount,
        }
        .to_body(),
        time,
    );
    call.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_REPLY_FUNDING)];
    call
}

fn finalize(time: u32) -> Call {
    let mut call = call(
        a(2),
        method::MINING_VOTE_FINALIZE,
        common::abi_bytes(&[]),
        time,
    );
    call.value = vec![(SHELL_CURRENCY_ID, FINALIZE_FUNDING)];
    // Native extra already includes this separate governance reserve.
    call.balance[1].1 += GOVERNANCE_EXTRA;
    call
}

fn population_callback(query: &MessageOutput, locked: u128, time: u32) -> Call {
    let [callback] = &query.callback_intents[..] else {
        panic!("one population callback intent")
    };
    assert_eq!(callback.outbound_index, 0);
    let mut answer = call(
        root(),
        callback.handler_method_id,
        tee_market_api::VotePopulation { id: ID, locked }.to_body(),
        time,
    );
    answer.balance[1].1 += RESULT_ROUTE - MINING_ROUTE;
    answer.callback = Some(CallbackHeader {
        cause_msg_hash: [9; 32],
        cause_address: avm(child(ID)),
        status_code: 0,
    });
    answer
}

fn ok(state: &[u8], call: Call) -> (Vec<u8>, MessageOutput) {
    let closing = call.method == method::MINING_VOTE_FINALIZE;
    let time = call.time;
    let balance = call.balance.clone();
    let mut output = testing::call::<MiningVote>(state, call);
    if closing && output.status_code == 0 {
        let pending = testing::state(&output);
        assert_eq!(
            output.outbound_intents[0].method_id,
            method::ROOT_VOTE_POPULATION
        );
        assert_eq!(output.outbound_intents[0].fuel_fee_shells, POPULATION_FUEL);
        let mut answer = population_callback(&output, 22 * N, time);
        answer.balance = balance;
        let shell = answer
            .balance
            .iter_mut()
            .find(|(currency, _)| *currency == SHELL_CURRENCY_ID)
            .unwrap();
        shell.1 = shell
            .1
            .checked_sub(ROOT_FEE + ROOT_REPLY + POPULATION_ROUTE + tee_market_api::CALLBACK_FEE)
            .unwrap();
        output = testing::call::<MiningVote>(&pending, answer);
    }
    (testing::applied(state, &output), output)
}

fn refused(state: &[u8], call: Call, code: u32) {
    assert_refusal(&testing::call::<MiningVote>(state, call), code);
}

fn assert_refusal(output: &MessageOutput, code: u32) {
    assert_eq!(output.status_code, code, "{output:?}");
    assert!(output.state_update.is_none());
    assert!(
        output.outbound_intents.is_empty()
            && output.event_intents.is_empty()
            && output.callback_intents.is_empty()
            && output.callback_result_body.is_empty()
    );
}

fn reply(output: &MessageOutput, to: Address, method: u64, nackl: u128) -> VoteResult {
    assert!(output.callback_intents.is_empty());
    let message = output.outbound_intents.first().expect("answer");
    assert_eq!(message.destination, avm(to));
    assert_eq!(message.method_id, method);
    assert_eq!(message.fuel_fee_shells, MINING_FUEL);
    assert_eq!(
        message
            .extra
            .iter()
            .filter(|v| v.currency_id == NACKL_CURRENCY_ID)
            .map(|v| v.amount)
            .sum::<u128>(),
        nackl
    );
    assert_eq!(
        message
            .extra
            .iter()
            .filter(|v| v.currency_id == SHELL_CURRENCY_ID)
            .map(|v| v.amount)
            .sum::<u128>(),
        ROOT_REPLY
    );
    VoteResult::from_body(&message.body).unwrap()
}

fn data(raw: &[u8]) -> State {
    State::from_bytes(&raw[1..]).unwrap()
}

#[test]
fn only_root_initializes_the_exact_child_and_publishes_its_initialization() {
    let output = testing::init::<MiningVote>(deploy());
    let state = data(&testing::state(&output));
    assert_eq!(state.terms, terms());
    assert_eq!((state.id, state.yes, state.no, state.held), (ID, 0, 0, 0));
    let [opened] = &output.event_intents[..] else {
        panic!("one opened event")
    };
    assert_eq!(opened.event_class, MINING_VOTE_OPENED_EVENT_CLASS);
    assert_eq!(opened.kind, EventKind::Internal);
    assert_eq!(testing::field(opened, "id"), Some(ID.into()));
    assert_eq!(opened.topics, [child(ID).0.to_vec()]);

    for sender in [
        a(8),
        k1::multisig(&shared()),
        Address::new([8; 32], root().account_id()),
    ] {
        let mut wrong = deploy();
        wrong.from = Caller::Internal(avm(sender));
        let output = testing::init::<MiningVote>(wrong);
        assert_eq!(output.status_code, status::UNAUTHORIZED);
        assert!(output.event_intents.is_empty());
    }

    let mut wrong = deploy();
    wrong.to = avm(child(ID + 1));
    let output = testing::init::<MiningVote>(wrong);
    assert_eq!(output.status_code, status::UNAUTHORIZED);
    assert!(output.event_intents.is_empty());

    let mut publication = deploy();
    publication.from = Caller::External([8; 32]);
    let output = testing::init::<MiningVote>(publication);
    assert!(output.event_intents.is_empty());
    refused(
        &testing::state(&output),
        finalize(CLOSES),
        status::MALFORMED,
    );
}

#[test]
fn votes_count_received_currency_in_the_correct_contract() {
    let raw = fresh();
    let mut not_boosts = ballot(3, ID, CHOICE_YES, N, 2 * N, OPENED);
    not_boosts.from = Caller::Internal(avm(boost(4)));
    refused(&raw, not_boosts, status::UNAUTHORIZED);
    let mut wrong_reply_funding = ballot(3, ID, CHOICE_YES, N, 2 * N, OPENED);
    wrong_reply_funding.value[1].1 -= 1;
    refused(&raw, wrong_reply_funding, status::NOT_COVERED);

    for bad in [
        ballot(3, ID, CHOICE_YES, N - 1, N - 1, OPENED),
        ballot(3, ID + 1, CHOICE_YES, N, 2 * N, OPENED),
        ballot(3, ID, 3, N, 2 * N, OPENED),
        ballot(3, ID, CHOICE_YES, N, 2 * N, CLOSES),
    ] {
        let status = if bad.time >= CLOSES {
            status::CLOSED
        } else {
            status::MALFORMED
        };
        refused(&raw, bad, status);
    }

    let mut excess = ballot(3, ID, CHOICE_YES, 0, 2 * N, OPENED);
    let mut body = Vote::from_body(&excess.body).unwrap();
    body.locked = 3 * N;
    excess.body = body.to_body();
    refused(&raw, excess, status::MALFORMED);
    let (mut raw, accepted) = ok(&raw, ballot(3, ID, CHOICE_YES, N, 4 * N, CLOSES - 1));
    assert_eq!(
        reply(&accepted, boost(3), method::BOOSTS_VOTE_RESULT, 0),
        VoteResult {
            id: ID,
            choice: CHOICE_YES,
            locked: 4 * N,
            amount: 4 * N,
            accepted: true
        }
    );
    for (voter, choice, amount, tally) in [
        (4, CHOICE_NO, N, (4 * N, N, 5 * N)),
        (5, CHOICE_YES, 2 * N, (6 * N, N, 7 * N)),
        (6, CHOICE_NO, 3 * N, (6 * N, 4 * N, 10 * N)),
    ] {
        let (next, output) = ok(&raw, ballot(voter, ID, choice, amount, amount, CLOSES - 1));
        assert_eq!(
            reply(&output, boost(voter), method::BOOSTS_VOTE_RESULT, 0),
            VoteResult {
                id: ID,
                choice,
                locked: amount,
                amount,
                accepted: true,
            }
        );
        let state = data(&next);
        assert_eq!((state.yes, state.no, state.held), tally);
        raw = next;
    }
}

#[test]
fn the_result_precedes_reclaim_and_the_last_return_sweeps_only_the_remainder() {
    let (raw, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 2 * N, 4 * N, OPENED));
    let (raw, _) = ok(&raw, ballot(4, ID, CHOICE_NO, 0, N, CLOSES - 1));
    for when in [CLOSES - 1, CLOSES] {
        let (unchanged, early) = ok(&raw, reclaim(3, ID, CHOICE_YES, 4 * N, when));
        assert_eq!(unchanged, raw);
        assert!(!reply(&early, boost(3), method::BOOSTS_RECLAIM_RESULT, 0).accepted);
        assert_eq!(early.outbound_intents.len(), 1);
    }
    refused(&raw, finalize(CLOSES - 1), status::NOT_READY);

    let (raw, output) = ok(&raw, finalize(CLOSES));
    let [message] = &output.outbound_intents[..] else {
        panic!("one decision")
    };
    assert_eq!(message.destination, avm(root()));
    assert_eq!(message.method_id, method::ROOT_VOTE_DECIDED);
    assert_eq!(message.extra, common::shell(ROOT_FEE));
    assert_eq!(message.fuel_fee_shells, RESULT_FUEL);
    assert_eq!(
        MiningVoteDecision::from_body(&message.body).unwrap(),
        MiningVoteDecision {
            terms: terms(),
            id: ID,
            accepted: true,
            yes: 4 * N,
            no: N,
            supply: 22 * N
        }
    );

    let mut ack = result_callback(&output, 0);
    ack.balance = vec![
        (NACKL_CURRENCY_ID, 5 * N),
        (SHELL_CURRENCY_ID, 100 * tee_market_api::ROOT_REPLY_FUNDING),
    ];
    let (raw, acknowledged) = ok(&raw, ack);
    assert!(data(&raw).result_applied);
    assert!(acknowledged.outbound_intents.is_empty());

    let (same, too_much) = ok(&raw, reclaim(3, ID, CHOICE_YES, 6 * N, CLOSES));
    assert_eq!(same, raw);
    assert!(!reply(&too_much, boost(3), method::BOOSTS_RECLAIM_RESULT, 0).accepted);
    let (raw, partial) = ok(&raw, reclaim(3, ID, CHOICE_YES, 4 * N, CLOSES));
    assert_eq!(partial.outbound_intents.len(), 1);
    let r = reply(&partial, boost(3), method::BOOSTS_RECLAIM_RESULT, 4 * N);
    assert_eq!(
        (r.id, r.locked, r.amount, r.accepted),
        (ID, 4 * N, 4 * N, true)
    );

    let mut last = reclaim(4, ID, CHOICE_NO, N, CLOSES);
    last.balance = vec![
        (NACKL_CURRENCY_ID, 3 * N),
        (
            SHELL_CURRENCY_ID,
            tee_market_api::ROOT_REPLY_FUNDING + MINING_ROUTE,
        ),
        (3, 7),
    ];
    let (raw, returned) = ok(&raw, last);
    assert_eq!(
        reply(&returned, boost(4), method::BOOSTS_RECLAIM_RESULT, N),
        VoteResult {
            id: ID,
            choice: CHOICE_NO,
            locked: N,
            amount: N,
            accepted: true,
        }
    );
    let [payment, sweep] = &returned.outbound_intents[..] else {
        panic!("return and sweep")
    };
    assert_eq!(
        payment.extra,
        [
            CurrencyAmount {
                currency_id: NACKL_CURRENCY_ID,
                amount: N,
            },
            CurrencyAmount {
                currency_id: SHELL_CURRENCY_ID,
                amount: ROOT_REPLY,
            }
        ]
    );
    assert_eq!(sweep.fuel_fee_shells, MINING_FUEL);
    assert_eq!(
        (sweep.destination, sweep.method_id),
        (avm(root()), method::ROOT_VOTE_FUNDS)
    );
    assert_eq!(
        sweep.extra,
        [
            CurrencyAmount {
                currency_id: NACKL_CURRENCY_ID,
                amount: 2 * N
            },
            CurrencyAmount {
                currency_id: 3,
                amount: 7
            },
        ]
    );
    let state = data(&raw);
    assert_eq!((state.yes, state.no, state.held), (4 * N, N, 0));
    refused(&raw, finalize(CLOSES + 1), status::CLOSED);
    let mut empty = finalize(CLOSES + 1);
    empty.value.clear();
    refused(&raw, empty, status::CLOSED);
}

#[test]
fn an_empty_proposal_sweeps_after_its_result_and_batches_native_currency_entries() {
    let raw = fresh();
    refused(&raw, finalize(CLOSES - 1), status::NOT_READY);
    let mut close = finalize(CLOSES);
    // The test's previous free balance is unchanged: add only the dedicated
    // population and decision reserves which the new feature consumes.
    let available = 5 * tee_market_api::ROOT_REPLY_FUNDING + GOVERNANCE_EXTRA;
    close.balance = vec![(SHELL_CURRENCY_ID, available)];
    close.balance.extend((3..=11).map(|id| (id, 1)));
    let (raw, output) = ok(&raw, close);
    let [decision] = &output.outbound_intents[..] else {
        panic!("one decision before acknowledgement")
    };
    assert_eq!(decision.method_id, method::ROOT_VOTE_DECIDED);
    let mut ack = result_callback(&output, 0);
    ack.balance = vec![(
        SHELL_CURRENCY_ID,
        available - POPULATION_ROUTE - RESULT_ROUTE - 2 * tee_market_api::CALLBACK_FEE,
    )];
    ack.balance.extend((3..=11).map(|id| (id, 1)));
    let (raw, output) = ok(&raw, ack);
    let [first, second] = &output.outbound_intents[..] else {
        panic!("two sweeps after acknowledged result")
    };
    for sweep in [first, second] {
        assert_eq!(
            (sweep.destination, sweep.method_id),
            (avm(root()), method::ROOT_VOTE_FUNDS)
        );
        assert!(sweep.extra.len() <= 8);
    }
    let balances: Vec<_> = first
        .extra
        .iter()
        .chain(&second.extra)
        .map(|c| (c.currency_id, c.amount))
        .collect();
    let mut expected = vec![(
        SHELL_CURRENCY_ID,
        available
            - 2 * MINING_ROUTE
            - POPULATION_ROUTE
            - RESULT_ROUTE
            - 2 * tee_market_api::CALLBACK_FEE,
    )];
    expected.extend((3..=11).map(|id| (id, 1)));
    assert_eq!(balances, expected);
    assert!(data(&raw).decided);
}

#[test]
fn each_proposal_is_independent_and_a_tie_cannot_pass() {
    let (raw, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, 20 * N, OPENED));
    let (raw, _) = ok(&raw, ballot(4, ID, CHOICE_NO, 0, 20 * N, OPENED));
    let (_, output) = ok(&raw, finalize(CLOSES));
    let decision = MiningVoteDecision::from_body(&output.outbound_intents[0].body).unwrap();
    assert_eq!((decision.accepted, decision.supply), (false, 40 * N));

    let mut other = deploy();
    other.to = avm(child(ID + 1));
    other.body = envelope(
        PACKAGE,
        root().account_id(),
        &(ID + 1).to_le_bytes(),
        &terms().to_bytes(),
    );
    assert_eq!(
        data(&testing::state(&testing::init::<MiningVote>(other))).held,
        0
    );
}

#[test]
fn no_early_result_and_only_the_current_authenticated_root_answer_decides() {
    struct MismatchedCallbackSource;

    impl Contract for MismatchedCallbackSource {
        fn init(input: MessageInput<'_>) -> MessageOutput {
            MiningVote::init(input)
        }

        fn process_message(mut input: MessageInput<'_>) -> MessageOutput {
            let CanonicalMessage::Internal(mut message) = input.message else {
                panic!("internal callback")
            };
            // Call uses the same address for the runtime caller and the message source.
            message.source = avm(a(8));
            input.message = CanonicalMessage::Internal(message);
            MiningVote::process_message(input)
        }
    }

    let (state, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, 4 * N, OPENED));
    // Even a sufficiently large YES tally cannot complete before the deadline.
    refused(&state, finalize(CLOSES - 1), status::NOT_READY);
    let mut empty = finalize(CLOSES);
    empty.value.clear();
    refused(&state, empty.clone(), status::NOT_COVERED);
    let mut short = finalize(CLOSES);
    short.value[0].1 -= 1;
    refused(&state, short.clone(), status::NOT_COVERED);
    let queried = testing::call::<MiningVote>(&state, finalize(CLOSES));
    assert_eq!(queried.status_code, 0);
    assert_eq!(queried.outbound_intents.len(), 1);
    assert_eq!(
        queried.outbound_intents[0].method_id,
        method::ROOT_VOTE_POPULATION
    );
    let waiting = testing::state(&queried);
    assert!(!data(&waiting).decided);
    refused(&waiting, finalize(CLOSES), status::NOT_READY);
    refused(&waiting, empty, status::NOT_READY);
    refused(&waiting, short, status::NOT_READY);
    let answer = population_callback(&queried, 10 * N, CLOSES);
    let inconsistent = testing::call::<MismatchedCallbackSource>(&waiting, answer.clone());
    assert_refusal(&inconsistent, status::UNAUTHORIZED);
    let mut stranger = answer.clone();
    stranger.from = Caller::Internal(avm(a(8)));
    refused(&waiting, stranger, status::UNAUTHORIZED);
    let mut wrong_cause = answer.clone();
    wrong_cause.callback.as_mut().unwrap().cause_address = avm(child(ID + 1));
    refused(&waiting, wrong_cause, status::UNAUTHORIZED);
    let mut wrong_handler = answer.clone();
    wrong_handler.method += 1;
    refused(&waiting, wrong_handler, status::UNAUTHORIZED);
    let mut wrong_id = answer.clone();
    wrong_id.body = tee_market_api::VotePopulation {
        id: ID + 1,
        locked: 10 * N,
    }
    .to_body();
    refused(&waiting, wrong_id, status::UNAUTHORIZED);
    let mut wrong_currency = answer;
    wrong_currency.value = vec![(NACKL_CURRENCY_ID, 1)];
    refused(&waiting, wrong_currency, status::MALFORMED);

    for (population, accepted) in [(100 * N, false), (10 * N, true)] {
        let reply = population_callback(&queried, population, CLOSES);
        let out = testing::call::<MiningVote>(&waiting, reply.clone());
        assert_eq!(out.status_code, 0, "{out:?}");
        let decision = MiningVoteDecision::from_body(&out.outbound_intents[0].body).unwrap();
        assert_eq!((decision.accepted, decision.supply), (accepted, population));
        let after = testing::state(&out);
        assert_eq!(data(&after).population, Some(population));
        refused(&after, reply, status::UNAUTHORIZED);
    }
}

#[test]
fn population_refusal_releases_only_the_original_attempt_and_preserves_ballots() {
    let (raw, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, N, OPENED));
    let first = testing::call::<MiningVote>(&raw, finalize(CLOSES));
    assert_eq!(first.status_code, 0);
    let first_id = first.callback_intents[0].handler_method_id;
    let waiting = testing::state(&first);
    let mut refusal = call(root(), first_id, vec![], CLOSES);
    refusal.callback = Some(CallbackHeader {
        cause_msg_hash: [9; 32],
        cause_address: avm(child(ID)),
        status_code: 58,
    });
    let mut wrong = refusal.clone();
    wrong.method += 1;
    refused(&waiting, wrong, status::UNAUTHORIZED);
    let (available, failure) = ok(&waiting, refusal.clone());
    assert!(failure.outbound_intents.is_empty() && failure.event_intents.is_empty());
    assert!(!data(&available).awaiting_population);
    assert_eq!((data(&available).yes, data(&available).held), (N, N));
    let second = testing::call::<MiningVote>(&available, finalize(CLOSES));
    assert_eq!(second.status_code, 0);
    assert_ne!(first_id, second.callback_intents[0].handler_method_id);
    let retry_pending = testing::state(&second);
    refused(&retry_pending, refusal, status::UNAUTHORIZED);
    refused(
        &retry_pending,
        population_callback(&first, 10 * N, CLOSES),
        status::UNAUTHORIZED,
    );
}

fn result_callback(output: &MessageOutput, code: u32) -> Call {
    assert_eq!(
        output.outbound_intents[0].method_id,
        method::ROOT_VOTE_DECIDED
    );
    assert_eq!(output.outbound_intents[0].fuel_fee_shells, RESULT_FUEL);
    let mut ack = call(
        root(),
        output.callback_intents[0].handler_method_id,
        vec![],
        CLOSES,
    );
    ack.callback = Some(CallbackHeader {
        cause_msg_hash: [10; 32],
        cause_address: avm(child(ID)),
        status_code: code,
    });
    ack
}

#[test]
fn refused_result_retries_only_the_fixed_decision_and_never_while_unknown() {
    let (raw, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, 4 * N, OPENED));
    let (waiting, dispatch) = ok(&raw, finalize(CLOSES));
    assert!(data(&waiting).awaiting_result);
    refused(&waiting, finalize(CLOSES), status::CLOSED);
    let original = dispatch.outbound_intents[0].body.clone();
    let failure = result_callback(&dispatch, 58);
    let (ready, failed) = ok(&waiting, failure.clone());
    assert!(failed.outbound_intents.is_empty());
    assert!(data(&ready).decided);
    assert!(!data(&ready).awaiting_result && !data(&ready).result_applied);
    let mut retry = finalize(CLOSES);
    retry.value.clear();
    let second = testing::call::<MiningVote>(&ready, retry.clone());
    assert_eq!(second.status_code, 0);
    assert_eq!(second.outbound_intents.len(), 1);
    assert_eq!(
        second.outbound_intents[0].method_id,
        method::ROOT_VOTE_DECIDED
    );
    assert_eq!(second.outbound_intents[0].body, original);
    assert_ne!(
        second.callback_intents[0].handler_method_id,
        dispatch.callback_intents[0].handler_method_id
    );
    let pending = testing::state(&second);
    refused(&pending, failure, status::UNAUTHORIZED);
    refused(&pending, retry.clone(), status::CLOSED);
    let ack = result_callback(&second, 0);
    let (done, _) = ok(&pending, ack.clone());
    assert!(data(&done).result_applied);
    refused(&done, ack, status::CLOSED);
    refused(&done, retry, status::CLOSED);
}

#[test]
fn a_ballot_refuses_held_overflow_even_when_the_selected_side_still_fits() {
    let mut first = ballot(3, ID, CHOICE_YES, 0, u128::MAX - N, OPENED);
    first.balance[0].1 = u128::MAX - N;
    let (raw, _) = ok(&fresh(), first);
    let mut last = ballot(4, ID, CHOICE_NO, 0, N, OPENED);
    last.balance[0].1 = u128::MAX;
    let (full, _) = ok(&raw, last);
    let before = data(&full);
    assert_eq!(
        (before.yes, before.no, before.held),
        (u128::MAX - N, N, u128::MAX)
    );
    assert!(!before.decided && before.population.is_none());
    let mut overflow = ballot(5, ID, CHOICE_NO, 0, N, OPENED);
    overflow.balance[0].1 = u128::MAX;
    refused(&full, overflow, status::FULL);
}

#[test]
fn the_last_callback_attempt_is_usable_but_cannot_be_incremented() {
    let mut raw = fresh();
    let mut state = data(&raw);
    // Seed the counter one step before saturation.
    state.callback_attempt = u64::MAX - 1;
    raw.truncate(1);
    state.encode(&mut raw);
    let query = testing::call::<MiningVote>(&raw, finalize(u32::MAX));
    assert_eq!(query.status_code, 0);
    assert_eq!(query.callback_intents[0].handler_method_id, u64::MAX);
    let pending = testing::state(&query);
    let answer = population_callback(&query, 10 * N, u32::MAX);

    let mut rejected = answer.clone();
    rejected.body.clear();
    rejected.callback.as_mut().unwrap().status_code = 58;
    let (retryable, output) = ok(&pending, rejected);
    assert!(output.outbound_intents.is_empty() && output.callback_intents.is_empty());
    let waiting = data(&retryable);
    assert!(!waiting.awaiting_population && !waiting.decided && waiting.population.is_none());
    refused(&retryable, finalize(u32::MAX), status::FULL);

    let (decided, output) = ok(&pending, answer);
    assert!(data(&decided).decided);
    assert_eq!(data(&decided).population, Some(10 * N));
    assert!(output.outbound_intents.is_empty() && output.callback_intents.is_empty());
    refused(&decided, finalize(u32::MAX), status::FULL);
}

#[test]
fn a_population_answer_without_dispatch_funding_keeps_its_decision() {
    let (raw, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, 4 * N, OPENED));
    let query = testing::call::<MiningVote>(&raw, finalize(CLOSES));
    assert_eq!(query.status_code, 0);
    let pending = testing::state(&query);
    let required = ROOT_FEE + RESULT_ROUTE + tee_market_api::CALLBACK_FEE;
    let mut answer = population_callback(&query, 10 * N, CLOSES);
    answer.balance = vec![
        (NACKL_CURRENCY_ID, 4 * N),
        (SHELL_CURRENCY_ID, required - 1),
    ];
    let (decided, output) = ok(&pending, answer);
    assert!(output.outbound_intents.is_empty() && output.callback_intents.is_empty());
    assert!(output.event_intents.is_empty());
    let decision = data(&decided);
    assert!(decision.decided && !decision.awaiting_population && !decision.result_dispatched);
    assert_eq!(
        (decision.population, decision.yes, decision.no),
        (Some(10 * N), 4 * N, 0)
    );
    refused(
        &decided,
        population_callback(&query, 100 * N, CLOSES + 1),
        status::CLOSED,
    );

    let mut perform = finalize(CLOSES + 1);
    perform.value.clear();
    perform.balance = vec![
        (NACKL_CURRENCY_ID, 4 * N),
        (SHELL_CURRENCY_ID, required - 1),
    ];
    refused(&decided, perform.clone(), status::NOT_COVERED);
    perform.balance[1].1 = required;
    let dispatch = testing::call::<MiningVote>(&decided, perform.clone());
    assert_eq!(dispatch.status_code, 0);
    let [message] = &dispatch.outbound_intents[..] else {
        panic!("one fixed decision")
    };
    assert_eq!(
        (message.destination, message.method_id),
        (avm(root()), method::ROOT_VOTE_DECIDED)
    );
    assert_eq!(message.fuel_fee_shells, RESULT_FUEL);
    assert_eq!(message.extra, common::shell(ROOT_FEE));
    assert_eq!(
        MiningVoteDecision::from_body(&message.body).unwrap(),
        MiningVoteDecision {
            terms: terms(),
            id: ID,
            accepted: true,
            yes: 4 * N,
            no: 0,
            supply: 10 * N,
        }
    );
    assert_eq!(
        dispatch.callback_intents,
        [CallbackIntent {
            outbound_index: 0,
            handler_method_id: query.callback_intents[0].handler_method_id + 1,
        }]
    );
    refused(&testing::state(&dispatch), perform, status::CLOSED);
}

mod fixed_terms;
mod refused_messages;
mod whole_addresses;

#[test]
fn custody_may_return_before_the_result_ack_but_the_sweep_waits() {
    let (raw, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, N, OPENED));
    let (pending, decision) = ok(&raw, finalize(CLOSES));
    let dispatch_state = data(&pending);
    assert!(dispatch_state.awaiting_result && !dispatch_state.result_applied);
    assert_eq!(dispatch_state.held, N);
    let [dispatched] = &decision.outbound_intents[..] else {
        panic!("only the result before acknowledgement")
    };
    assert_eq!(
        (dispatched.destination, dispatched.method_id),
        (avm(root()), method::ROOT_VOTE_DECIDED)
    );
    let mut last = reclaim(3, ID, CHOICE_YES, N, CLOSES);
    last.balance = vec![
        (NACKL_CURRENCY_ID, N),
        (SHELL_CURRENCY_ID, 3 * tee_market_api::ROOT_REPLY_FUNDING),
    ];
    let (empty, returned) = ok(&pending, last);
    assert_eq!(data(&empty).held, 0);
    assert!(reply(&returned, boost(3), method::BOOSTS_RECLAIM_RESULT, N).accepted);
    assert_eq!(returned.outbound_intents.len(), 1);

    let mut ack = result_callback(&decision, 0);
    ack.balance = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_REPLY_FUNDING)];
    let (done, terminal) = ok(&empty, ack);
    assert!(data(&done).result_applied);
    let [sweep] = &terminal.outbound_intents[..] else {
        panic!("one sweep")
    };
    assert_eq!(
        (sweep.destination, sweep.method_id),
        (avm(root()), method::ROOT_VOTE_FUNDS)
    );
    assert_eq!(
        sweep.extra,
        common::shell(tee_market_api::ROOT_REPLY_FUNDING - MINING_ROUTE)
    );
    assert_eq!(sweep.fuel_fee_shells, MINING_FUEL);
}

mod attached_ballots;
mod closing;
mod removal;

mod event_sizes;

#[test]
fn explicit_early_yes_closes_only_on_authoritative_root_ack_and_keeps_custody() {
    let (raw, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, 6 * N, OPENED));
    let (raw, _) = ok(&raw, ballot(4, ID, CHOICE_NO, 0, 2 * N, OPENED + 1));
    let before = data(&raw);
    // Native reader fixture for the canonical Root's complete locked snapshot.
    let event = EventIntent {
        input_index: 0,
        kind: EventKind::Internal,
        event_class: tee_market_api::ROOT_TOTAL_LOCKED_CLASS,
        event_name: event::ROOT_TOTAL_LOCKED.into(),
        topics: vec![root().0.to_vec()],
        fields_binary: common::event_fields(&[("total_locked", EventValue::U128(10 * N))]),
    };
    let mut request = finalize(OPENED + 2);
    request.value = vec![(SHELL_CURRENCY_ID, EARLY_FINALIZE_FUNDING)];
    let early = testing::call_with_events::<MiningVote>(&raw, request, &[(root(), event)]);
    assert_eq!(early.status_code, 0, "{early:?}");
    let [decision] = early.outbound_intents.as_slice() else {
        panic!("one result, no population call")
    };
    assert_eq!(decision.method_id, method::ROOT_VOTE_EARLY_DECIDED);
    assert_eq!(decision.destination, avm(root()));
    assert_eq!(decision.extra, common::shell(ROOT_FEE));
    assert_eq!(decision.fuel_fee_shells, RESULT_FUEL);
    let body = MiningVoteDecision::from_body(&decision.body).unwrap();
    assert_eq!(
        (body.id, body.accepted, body.yes, body.no, body.supply),
        (ID, true, 6 * N, 2 * N, 10 * N)
    );
    assert_eq!(early.callback_intents.len(), 1);
    let pending = testing::applied(&raw, &early);
    let p = data(&pending);
    assert!(p.awaiting_result && !p.decided && !p.result_dispatched && !p.result_applied);
    assert!(p.population.is_none());
    assert_eq!((p.yes, p.no, p.held), (before.yes, before.no, before.held));
    // The Root's actual committed population may differ from the block-start
    // observation. Its native successful typed ACK supplies the real value.
    let answer = population_callback(&early, 11 * N, OPENED + 3);
    let ack = testing::call::<MiningVote>(&pending, answer);
    assert_eq!(ack.status_code, 0, "{ack:?}");
    assert!(ack.outbound_intents.is_empty());
    let closed = testing::applied(&pending, &ack);
    let s = data(&closed);
    assert!(s.decided && s.result_dispatched && s.result_applied && !s.awaiting_result);
    assert_eq!(s.population, Some(11 * N));
    assert_eq!((s.yes, s.no, s.held), (before.yes, before.no, before.held));
    // Original deadline and ordinary accepted reclaim continue unchanged.
    let (returned, out) = ok(&closed, reclaim(3, ID, CHOICE_YES, 6 * N, CLOSES));
    assert!(reply(&out, boost(3), method::BOOSTS_RECLAIM_RESULT, 6 * N).accepted);
    assert_eq!(data(&returned).held, 2 * N);
}

#[test]
fn ordinary_funded_vote_and_reclaim_deliver_existing_reply_fee_to_boosts() {
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let raw = fresh();
        let mut ballot = ballot(3, ID, CHOICE_YES, 0, N, OPENED);
        ballot.mode = mode;
        assert_eq!(ballot.value[1].1, tee_market_api::ROOT_REPLY_FUNDING);
        let accepted = testing::call::<MiningVote>(&raw, ballot);
        assert_eq!(accepted.status_code, 0);
        assert_eq!(accepted.outbound_intents.len(), 1);
        assert!(reply(&accepted, boost(3), method::BOOSTS_VOTE_RESULT, 0).accepted);
        let raw = testing::applied(&raw, &accepted);
        assert_eq!((data(&raw).yes, data(&raw).held), (N, N));
        let (raw, decision) = ok(&raw, finalize(CLOSES));
        let (raw, _) = ok(&raw, result_callback(&decision, 0));
        assert!(data(&raw).result_applied);
        let mut last = reclaim(3, ID, CHOICE_YES, N, CLOSES);
        last.mode = mode;
        let shell = 10 * tee_market_api::ROOT_REPLY_FUNDING;
        last.balance = vec![(NACKL_CURRENCY_ID, N), (SHELL_CURRENCY_ID, shell)];
        assert_eq!(last.value[0].1, tee_market_api::ROOT_REPLY_FUNDING);
        let returned = testing::call::<MiningVote>(&raw, last);
        assert_eq!(returned.status_code, 0);
        assert!(reply(&returned, boost(3), method::BOOSTS_RECLAIM_RESULT, N).accepted);
        let [payment, sweep] = returned.outbound_intents.as_slice() else {
            panic!("return and sweep")
        };
        assert_eq!(
            payment
                .extra
                .iter()
                .filter(|v| v.currency_id == SHELL_CURRENCY_ID)
                .map(|v| v.amount)
                .sum::<u128>(),
            ROOT_REPLY
        );
        assert_eq!(
            (sweep.destination, sweep.method_id),
            (avm(root()), method::ROOT_VOTE_FUNDS)
        );
        assert_eq!(
            sweep.extra,
            common::shell(shell - tee_market_api::ROOT_REPLY_FUNDING - MINING_ROUTE)
        );
        assert_eq!(sweep.fuel_fee_shells, MINING_FUEL);
        let done = data(&testing::applied(&raw, &returned));
        assert_eq!((done.yes, done.no, done.held), (N, 0, 0));
    }
}
