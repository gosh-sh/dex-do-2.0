//! Boosts §5, Vote §2: a removal is decided by the same rule as an admission.
use super::*;

/// An open removal with its own address, holding `yes` and `no`.
fn removal(yes: u128, no: u128) -> (Address, Vec<u8>) {
    let mut terms = terms();
    terms.action = ACTION_REMOVE;
    let child = k1::mining_vote(&root(), &PACKAGE, ID, &terms);
    let mut deploy = deploy();
    deploy.to = avm(child);
    deploy.body = envelope(
        PACKAGE,
        root().account_id(),
        &ID.to_le_bytes(),
        &terms.to_bytes(),
    );
    let mut state = testing::state(&testing::init::<MiningVote>(deploy));
    for (voter, choice, amount) in [(3, CHOICE_YES, yes), (4, CHOICE_NO, no)] {
        let mut vote = ballot(voter, ID, choice, 0, amount, OPENED);
        vote.to = avm(child);
        state = ok(&state, vote).0;
    }
    (child, state)
}

/// 10*Y equal to T + 8*N accepts the removal, one unit less of Y does not. The population is
/// asked with the fee and the answer route attached.
#[test]
fn a_removal_is_accepted_exactly_at_the_vote_boundary() {
    let population = 14 * N;
    for (yes, accepted) in [(3 * N, true), (3 * N - 1, false)] {
        let (child, state) = removal(yes, 2 * N);
        let mut close = finalize(CLOSES);
        close.to = avm(child);
        let asked = testing::call::<MiningVote>(&state, close);
        assert_eq!(asked.outbound_intents[0].extra, common::shell(20_000_000));
        let mut answer = population_callback(&asked, population, CLOSES);
        answer.to = avm(child);
        answer.callback.as_mut().unwrap().cause_address = avm(child);
        let out = testing::call::<MiningVote>(&testing::state(&asked), answer);
        assert_eq!(out.status_code, 0, "{out:?}");
        let [result] = out.outbound_intents.as_slice() else {
            panic!("one result: {out:?}")
        };
        assert_eq!(result.method_id, method::ROOT_VOTE_DECIDED);
        let result = MiningVoteDecision::from_body(&result.body).unwrap();
        assert_eq!(result.terms.action, ACTION_REMOVE);
        assert_eq!((result.yes, result.no), (yes, 2 * N));
        assert_eq!((result.accepted, result.supply), (accepted, population));
    }
}
