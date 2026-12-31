//! What never changes in a proposal contract: its code, the least ballot and its currencies, the
//! choice bytes, the price of the closing and a vote without ballots
//! (`TEE_Boosts_NACKL_Vote.md` §1 to §4; `TEE_Market.md` G6).
use super::*;

/// V §1: the contract is immutable, so nobody replaces its code and no second deploy its state.
#[test]
fn a_proposal_contract_is_never_upgraded_or_deployed_again() {
    let (raw, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, N, OPENED));
    for from in [
        Caller::Internal(avm(root())),
        Caller::Internal(avm(k1::multisig(&shared()))),
        Caller::Internal(avm(boost(3))),
        Caller::External([8; 32]),
    ] {
        let body = [&b"ACUG"[..], &[7; 32], &[8; 32], &[0; 4]].concat();
        let mut upgrade = call(root(), method::CODE_UPGRADE, body, OPENED);
        upgrade.from = from;
        let output = testing::call::<MiningVote>(&raw, upgrade);
        assert_ne!(output.status_code, 0);
        assert_refusal(&output, output.status_code);
        assert!(output.code_upgrade_intent.is_none());
    }
    let again = testing::init_on::<MiningVote>(&raw, deploy());
    assert_ne!(again.status_code, 0);
    assert_refusal(&again, again.status_code);
}

/// V §4: a ballot carries NACKL and SHELL and no other currency.
#[test]
fn a_ballot_with_one_unit_of_a_third_currency_is_refused() {
    let raw = fresh();
    let mut vote = ballot(3, ID, CHOICE_YES, 0, N, OPENED);
    ok(&raw, vote.clone());
    vote.value.push((7, 1));
    refused(&raw, vote, status::MALFORMED);
}

/// V §4: a ballot takes at least 1 NACKL, which is 1,000,000,000 base units.
#[test]
fn the_least_ballot_is_one_billion_base_units() {
    let raw = fresh();
    let vote = |amount| ballot(3, ID, CHOICE_YES, 0, amount, OPENED);
    refused(&raw, vote(999_999_999), status::MALFORMED);
    let (taken, _) = ok(&raw, vote(1_000_000_000));
    assert_eq!(data(&taken).yes, 1_000_000_000);
}

/// V §3: choice 1 votes YES and choice 2 votes NO.
#[test]
fn the_choice_byte_1_counts_for_yes_and_2_for_no() {
    for (choice, yes, no) in [(1, N, 0), (2, 0, N)] {
        let mut vote = ballot(3, ID, CHOICE_YES, 0, N, OPENED);
        // The body is its length (u32), the ID (u64), the choice byte, the key and the amount.
        vote.body[12] = choice;
        let (raw, _) = ok(&fresh(), vote);
        assert_eq!((data(&raw).yes, data(&raw).no), (yes, no));
    }
}

/// M G6: the caller of `mining_vote.finalize` funds both native routes and existing tariffs.
#[test]
fn the_closing_requires_its_exact_native_and_business_funding() {
    let raw = fresh();
    #[cfg(feature = "provider-eligibility-prototype")]
    assert_eq!(
        FINALIZE_FUNDING,
        tee_market_api::provider_funding::FINALIZE_FUNDING
    );
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    assert_eq!(FINALIZE_FUNDING, VOTE_FINALIZE_FUNDING);
    let paid = |shell| {
        let mut call = finalize(CLOSES);
        call.value = vec![(SHELL_CURRENCY_ID, shell)];
        call
    };
    refused(&raw, paid(FINALIZE_FUNDING - 1), status::NOT_COVERED);
    let output = testing::call::<MiningVote>(&raw, paid(FINALIZE_FUNDING));
    assert_eq!(output.status_code, 0);
    let [request] = &output.outbound_intents[..] else {
        panic!("one population request")
    };
    assert_eq!(request.method_id, method::ROOT_VOTE_POPULATION);
    assert_eq!(request.fuel_fee_shells, POPULATION_FUEL);
}

/// V §2: zero turnout fails, also with nothing locked anywhere.
#[test]
fn a_vote_without_ballots_decides_against_the_proposal() {
    let query = testing::call::<MiningVote>(&fresh(), finalize(CLOSES));
    let waiting = testing::state(&query);
    for population in [0, N] {
        let (_, output) = ok(&waiting, population_callback(&query, population, CLOSES));
        let [message] = &output.outbound_intents[..] else {
            panic!("one decision")
        };
        assert_eq!(message.method_id, method::ROOT_VOTE_DECIDED);
        let decision = MiningVoteDecision::from_body(&message.body).unwrap();
        assert!(!decision.accepted);
        assert_eq!((decision.yes, decision.no), (0, 0));
    }
}

/// V §3: the contract keeps sums and no record of a voter: a hundred ballots take no more room than
/// none, and the state holds none of their addresses.
#[test]
fn a_ballot_leaves_no_record_of_its_voter() {
    let mut raw = fresh();
    let empty = raw.len();
    for n in 1..=100 {
        raw = ok(&raw, ballot(n, ID, CHOICE_YES, 0, N, OPENED)).0;
        assert_eq!(raw.len(), empty, "after {n} ballots");
    }
    assert_eq!(data(&raw).yes, 100 * N);
    for voter in (1..=100).map(boost) {
        for id in [voter.dapp_id(), voter.account_id()] {
            assert!(!raw.windows(32).any(|bytes| bytes == id));
        }
    }
}

/// V §4: only the canonical Boosts of the named key votes, and it is its whole address: neither its
/// account in another DApp, nor another account of its DApp, nor an external message.
#[test]
fn a_ballot_comes_from_the_whole_address_of_the_boosts() {
    let raw = fresh();
    let vote = ballot(3, ID, CHOICE_YES, 0, N, OPENED);
    ok(&raw, vote.clone());
    let (own, other) = (boost(3), boost(4));
    for from in [
        Caller::Internal(avm(Address::new(other.dapp_id(), own.account_id()))),
        Caller::Internal(avm(Address::new(own.dapp_id(), other.account_id()))),
        Caller::External(own.account_id()),
    ] {
        let mut stranger = vote.clone();
        stranger.from = from;
        refused(&raw, stranger, status::UNAUTHORIZED);
    }
}

/// M G6: anyone tops the contract up by an ordinary `receive`, which changes no state and sends
/// nothing.
#[test]
fn anyone_tops_up_a_proposal() {
    let raw = fresh();
    let stranger = Address::new([77; 32], [78; 32]);
    for from in [Caller::Internal(avm(stranger)), Caller::External([7; 32])] {
        let body = tee_market_api::RECEIVE_BODY.to_vec();
        let mut top_up = call(root(), method::RECEIVE, body, OPENED);
        top_up.from = from;
        top_up.value = vec![(SHELL_CURRENCY_ID, 5)];
        let output = testing::call::<MiningVote>(&raw, top_up);
        assert_eq!(testing::applied(&raw, &output), raw);
        assert!(output.outbound_intents.is_empty() && output.event_intents.is_empty());
        assert!(output.callback_intents.is_empty());
    }
}
