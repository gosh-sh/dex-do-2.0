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
        (
            "mining_root.vote_early_decided",
            method::ROOT_VOTE_EARLY_DECIDED,
        ),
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

#[test]
fn miner_order_transfer_selector_matches_the_shared_funding_protocol() {
    let digest = blake3::hash(b"miner.order.transfer");
    assert_eq!(
        method::MINER_ORDER_TRANSFER,
        u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap())
    );
    assert_eq!(tee_market_api::MINER_ORDER_TURNOVER_FUEL, 108_000_000_000);
    assert_eq!(
        tee_market_api::MINER_ORDER_TURNOVER_REPLY_FUEL,
        120_000_000_000
    );
    assert_eq!(tee_market_api::MINER_ORDER_CLEANUP_FUEL, 1_000_000_000);
    assert_eq!(
        tee_market_api::MINER_ORDER_INDEXED_TURNOVER_REPLY_FUEL,
        1_000_000_000
    );
    assert_eq!(
        tee_market_api::MINER_ORDER_INDEXED_NOTIFY_FUEL,
        1_300_000_000
    );
    assert_eq!(
        tee_market_api::MINER_ORDER_INDEXED_NOTIFY_FUNDING,
        3_300_000_000
    );
    assert_eq!(tee_market_api::VERIFIER_NOTIFY_FUNDING, 110_000_000_000);
    assert_eq!(
        tee_market_api::CODE_STORE_DAUGHTER_FORWARD_FUNDING,
        110_000_000_000
    );
    assert_eq!(
        tee_market_api::VERIFIER_DELIVERY_CHAIN_FUNDING,
        220_000_000_000
    );
    assert_eq!(tee_market_api::MINER_ORDER_REFUND_FUNDING, 2_000_000_000);
    assert_eq!(
        tee_market_api::MINER_ORDER_TURNOVER_REPLY_FUNDING,
        124_000_000_000
    );
    assert_eq!(tee_market_api::MINER_ORDER_COLLECT_FUNDING, 234_000_000_000);
}

#[test]
fn stream_close_keeps_its_selector_and_uses_empty_abi_bytes() {
    let digest = blake3::hash(b"stream.close");
    assert_eq!(
        method::STREAM_CLOSE,
        u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap())
    );
    let body = tee_market_api::k1::abi_bytes(&[]);
    assert_eq!(body, [0; 4]);
    assert_eq!(tee_market_api::codec::body_bytes(&body), Ok(&[][..]));
}
