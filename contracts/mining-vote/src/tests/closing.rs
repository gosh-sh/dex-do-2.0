//! Vote §§2, 3 at their edges: the second at which ballots end and the result may be asked
//! for, and the greatest tallies and populations that the result still represents.
use super::*;

/// NACKL is voted before closing; at and after closing anyone finalizes. Neither depends on
/// the turnout: a proposal that everybody already voted for is not decided earlier.
#[test]
fn a_ballot_ends_and_the_result_starts_at_closes_at_whatever_the_turnout() {
    let everybody = 22 * N;
    for turnout in [0, N, everybody] {
        let mut state = fresh();
        if turnout > 0 {
            state = ok(&state, ballot(3, ID, CHOICE_YES, 0, turnout, OPENED)).0;
        }
        for (time, before_closing) in [(CLOSES - 1, true), (CLOSES, false), (CLOSES + 1, false)] {
            let vote = ballot(4, ID, CHOICE_NO, 0, N, time);
            let mut unfunded = finalize(time);
            unfunded.value.clear();
            if before_closing {
                let (voted, out) = ok(&state, vote);
                assert!(reply(&out, boost(4), method::BOOSTS_VOTE_RESULT, 0).accepted);
                let voted = data(&voted);
                assert_eq!((voted.yes, voted.no), (turnout, N));
                refused(&state, finalize(time), status::NOT_READY);
                refused(&state, unfunded, status::NOT_READY);
            } else {
                refused(&state, vote, status::CLOSED);
                refused(&state, unfunded, status::NOT_COVERED);
                let asked = testing::call::<MiningVote>(&state, finalize(time));
                assert_eq!(asked.status_code, 0);
                let [request] = asked.outbound_intents.as_slice() else {
                    panic!("one population request")
                };
                assert_eq!(
                    (request.destination, request.method_id),
                    (avm(root()), method::ROOT_VOTE_POPULATION)
                );
                let asked = data(&testing::state(&asked));
                assert!(asked.awaiting_population && !asked.decided);
            }
        }
    }
}

/// The result of these tallies for `population`: the committed decision, or `None` when the
/// answer is refused with `full` and changes nothing.
fn result(yes: u128, no: u128, population: u128) -> Option<(bool, u128)> {
    let mut state = fresh();
    let mut held = 0;
    for (voter, choice, amount) in [(3, CHOICE_YES, yes), (4, CHOICE_NO, no)] {
        if amount > 0 {
            held += amount;
            let mut vote = ballot(voter, ID, choice, 0, amount, OPENED);
            vote.balance[0].1 = held;
            state = ok(&state, vote).0;
        }
    }
    assert_eq!((data(&state).yes, data(&state).no), (yes, no));
    let asked = testing::call::<MiningVote>(&state, finalize(CLOSES));
    let waiting = testing::state(&asked);
    let answer = population_callback(&asked, population, CLOSES);
    let out = testing::call::<MiningVote>(&waiting, answer.clone());
    if out.status_code != 0 {
        assert_refusal(&out, status::FULL);
        // Nor is it stored when the balance does not cover the dispatch of a result.
        let mut unfunded = answer;
        unfunded.balance = vec![(NACKL_CURRENCY_ID, held)];
        refused(&waiting, unfunded, status::FULL);
        return None;
    }
    let decided = data(&testing::state(&out));
    assert!(decided.decided);
    assert_eq!(decided.population, Some(population));
    let decision = MiningVoteDecision::from_body(&out.outbound_intents[0].body).unwrap();
    assert_eq!((decision.yes, decision.no), (yes, no));
    Some((decision.accepted, decision.supply))
}

/// Vote §2: `10*Y >= T_effective + 8*N` in checked `u128` arithmetic. The greatest operands
/// that fit give a committed result; one more is refused with `full`, never a rejection.
/// `Y + N` alone cannot overflow here: a ballot that does not fit the custody is refused.
#[test]
fn a_result_that_does_not_fit_is_refused_and_is_not_a_rejection() {
    const MAX: u128 = u128::MAX;
    // 10*Y.
    let yes = MAX / 10;
    assert_eq!(result(yes, 0, 10 * yes), Some((true, 10 * yes)));
    assert_eq!(result(yes, 0, 10 * yes + 1), Some((false, 10 * yes + 1)));
    assert_eq!(result(yes + 1, 0, 0), None);
    // T_effective + 8*N with the population as T_effective.
    let (yes, no) = (3 * N, 2 * N);
    let most = MAX - 8 * no;
    assert_eq!(result(yes, no, most), Some((false, most)));
    assert_eq!(result(yes, no, most + 1), None);
    // The same sum with the turnout Y + N as T_effective.
    let no = (MAX - N) / 9;
    assert_eq!(result(N, no, 0), Some((false, N + no)));
    assert_eq!(result(N, no + 1, 0), None);
    // 8*N.
    assert_eq!(result(N, MAX / 8 + 1, 0), None);
}

#[test]
fn the_population_at_the_answer_or_the_ballots_if_larger_decide_the_result() {
    for (at_reply, yes, no, accepted, effective) in [
        (201, 20, 0, false, 201),
        (200, 20, 0, true, 200),
        (10, 6, 5, true, 11),
        (1_000, 99, 0, false, 1_000),
        (1_000, 101, 0, true, 1_000),
    ] {
        let actual = result(yes * N, no * N, at_reply * N);
        assert_eq!(actual, Some((accepted, effective * N)));
    }
}

#[test]
fn an_unrelated_wallet_can_fund_exactly_one_population_query_at_or_after_closing() {
    let source = fresh();
    for (time, funding, code) in [
        (CLOSES - 1, FINALIZE_FUNDING, status::NOT_READY),
        (CLOSES, FINALIZE_FUNDING - 1, status::NOT_COVERED),
        (CLOSES, FINALIZE_FUNDING, 0),
        (CLOSES + 1_000_000, FINALIZE_FUNDING, 0),
    ] {
        let mut c = finalize(time);
        c.from = Caller::Internal(avm(a(8)));
        c.value = vec![(SHELL_CURRENCY_ID, funding)];
        let out = testing::call::<MiningVote>(&source, c);
        assert_eq!(out.status_code, code);
        if code != 0 {
            assert_refusal(&out, code);
            continue;
        }
        let [query] = &out.outbound_intents[..] else {
            panic!("one population query")
        };
        assert_eq!(query.destination, avm(root()));
        assert_eq!(query.fuel_fee_shells, POPULATION_FUEL);
        assert_eq!(out.callback_intents.len(), 1);
    }
}

#[test]
fn an_hour_of_silence_never_replaces_the_original_population_query() {
    let (voted, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, 2 * N, OPENED));
    let first = testing::call::<MiningVote>(&voted, finalize(CLOSES));
    let waiting = testing::state(&first);
    for elapsed in [0, 3600] {
        let time = CLOSES + elapsed;
        if elapsed != 0 {
            refused(&waiting, finalize(time), status::NOT_READY);
        }
        let reply = population_callback(&first, 20 * N, time);
        let mut wire = 24u32.to_le_bytes().to_vec();
        wire.extend_from_slice(&ID.to_le_bytes());
        wire.extend_from_slice(&(20 * N).to_le_bytes());
        assert_eq!(reply.body, wire);
        let (decided, out) = ok(&waiting, reply);
        assert_eq!(data(&decided).population, Some(20 * N));
        let decision = MiningVoteDecision::from_body(&out.outbound_intents[0].body).unwrap();
        assert_eq!((decision.accepted, decision.supply), (true, 20 * N));
    }
}

#[test]
fn only_the_root_deploys_this_number_and_publishes_all_three_initial_fields() {
    let mut other = deploy();
    other.from = Caller::Internal(avm(k1::wallet(&shared(), &[8; 32])));
    let wrong = testing::init::<MiningVote>(other);
    assert_eq!(wrong.status_code, status::UNAUTHORIZED);
    assert!(wrong.event_intents.is_empty() && wrong.state_update.is_none());
    let opened = testing::init::<MiningVote>(deploy());
    assert_eq!(data(&testing::state(&opened)).id, ID);
    let [published] = &opened.event_intents[..] else {
        panic!("one opened event")
    };
    assert_eq!(published.event_name, "tee.mining_vote.opened");
    let digest = tee_market_api::blake3::hash(&terms().to_bytes());
    assert_eq!(
        published.fields_binary,
        common::event_fields(&[
            ("closes_at", EventValue::U64(u64::from(OPENED) + 604_800)),
            ("id", EventValue::U64(ID)),
            ("init_hash", EventValue::Data(digest.to_vec())),
        ])
    );
}

#[test]
fn two_voters_and_the_root_share_exactly_one_final_sweep_in_either_order() {
    let (one, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, N, OPENED));
    let (two, _) = ok(&one, ballot(4, ID, CHOICE_NO, 0, N, OPENED));
    let (waiting, dispatch) = ok(&two, finalize(CLOSES));
    for sequence in [[0, 3, 4], [3, 4, 0]] {
        let mut state = waiting.clone();
        let mut remaining = 2 * N;
        for (index, actor) in sequence.into_iter().enumerate() {
            let mut action = match actor {
                0 => result_callback(&dispatch, 0),
                3 => reclaim(3, ID, CHOICE_YES, N, CLOSES),
                _ => reclaim(4, ID, CHOICE_NO, N, CLOSES),
            };
            action.balance = vec![(SHELL_CURRENCY_ID, 4 * tee_market_api::ROOT_REPLY_FUNDING)];
            if remaining > 0 {
                action.balance.push((NACKL_CURRENCY_ID, remaining));
            }
            action.balance.sort();
            let (after, out) = ok(&state, action);
            if actor != 0 {
                assert!(reply(&out, boost(actor), method::BOOSTS_RECLAIM_RESULT, N).accepted);
                remaining -= N;
            }
            assert_eq!(data(&after).held, remaining);
            let sweeps: Vec<_> = out
                .outbound_intents
                .iter()
                .filter(|o| o.method_id == method::ROOT_VOTE_FUNDS)
                .collect();
            assert_eq!(sweeps.len(), usize::from(index == 2));
            if let Some(msg) = sweeps.first() {
                let route = if actor == 0 {
                    0
                } else {
                    tee_market_api::ROOT_REPLY_FUNDING
                };
                assert_eq!(msg.destination, avm(root()));
                assert_eq!(
                    msg.extra,
                    common::shell(4 * tee_market_api::ROOT_REPLY_FUNDING - route - MINING_ROUTE)
                );
                assert_eq!(out.outbound_intents.last(), Some(*msg));
            }
            state = after;
        }
    }
}
