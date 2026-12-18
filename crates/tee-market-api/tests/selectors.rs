use tee_market_api::method;

#[test]
fn verifier_selectors_match_the_dispatched_method_names() {
    for (name, selector) in [
        ("tee.challenge", method::VERIFIER_CHALLENGE),
        ("tee.verify", method::VERIFIER_VERIFY),
    ] {
        let digest = blake3::hash(name.as_bytes());
        assert_eq!(
            selector,
            u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap()),
            "{name}",
        );
    }
}

#[test]
fn eligibility_selectors_match_their_method_names() {
    for (name, selector) in [
        ("mining_root.propose", method::ROOT_PROPOSE),
        ("mining_root.vote_decided", method::ROOT_VOTE_DECIDED),
        ("mining_root.vote_funds", method::ROOT_VOTE_FUNDS),
        ("mining_vote.vote", method::MINING_VOTE_VOTE),
        ("mining_vote.reclaim", method::MINING_VOTE_RECLAIM),
        ("mining_vote.finalize", method::MINING_VOTE_FINALIZE),
        ("mining_root.idle", method::ROOT_IDLE),
        (
            "mining_root.eligibility_list",
            method::ROOT_ELIGIBILITY_LIST,
        ),
        (
            "mining_root.set_boosts_codes",
            method::ROOT_SET_BOOSTS_CODES,
        ),
        ("boosts.vote", method::BOOSTS_VOTE),
        ("boosts.vote_result", method::BOOSTS_VOTE_RESULT),
        ("boosts.reclaim_result", method::BOOSTS_RECLAIM_RESULT),
        ("boosts.vote_reclaim", method::BOOSTS_VOTE_RECLAIM),
        ("boosts.idle_credit", method::BOOSTS_IDLE_CREDIT),
        ("book.eligibility_page", method::BOOK_ELIGIBILITY_PAGE),
        ("book.eligibility_sync", method::BOOK_ELIGIBILITY_SYNC),
    ] {
        let digest = blake3::hash(name.as_bytes());
        assert_eq!(
            selector,
            u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap()),
            "{name}",
        );
    }
}
