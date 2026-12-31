use tee_market_api::status::*;

#[test]
fn status_codes_follow_section_3_2() {
    let table = [
        (UNAUTHORIZED, 1001),
        (MALFORMED, 1002),
        (NOT_ACTIVE, 1003),
        (FULL, 1004),
        (NOT_READY, 1005),
        (CLOSED, 1006),
        (NOT_COVERED, 1007),
        (NO_CHALLENGE, 1101),
        (BAD_ANSWER, 1103),
        (VERIFY_ERROR_BASE, 1200),
        (NO_OFFER, 1301),
        (TERMS_CHANGED, 1302),
        (BAD_OFFER, 1303),
        (BAD_CERT, 1401),
        (NOT_EXPIRED, 1402),
        (HANDOVER_SENT, 1403),
        (BAD_HANDOVER, 1404),
        (BAD_BINDING, 1601),
        (BAD_MANIFEST, 1602),
        (NO_PROVIDER_EVIDENCE, 1603),
        (UNDERPAID, 1801),
        (NOT_ADMITTED, 1802),
        (UNKNOWN_PROVIDER, 1803),
    ];
    for (code, canon) in table {
        assert_eq!(code, canon);
    }
    let mut codes: Vec<u32> = table.iter().map(|t| t.0).collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), table.len());
}

#[test]
fn fixed_fees_are_the_runtime_values() {
    assert_eq!(tee_market_api::FEE_UNIT, 1_000_000_000);
    assert_eq!(tee_market_api::INIT_FEE, 10_000_000_000);
    assert_eq!(tee_market_api::CALLBACK_FEE, 1_000_000_000);
    assert_eq!(tee_market_api::DELIVERY_FEE, 1_000_000_000);
    assert_eq!(tee_market_api::CALL_FEE, 10_000_000); // existing commercial tariff unchanged
    assert_eq!(tee_market_api::RENT_BYTES, 1_441);
    assert_eq!(
        tee_market_api::RENT_FEE,
        (tee_market_api::RENT_BYTES + tee_market_api::STREAM_EXTRA_RENT_BYTES) * (3_600 + 1_200)
    );
    assert_eq!(tee_market_api::PAYOUT_FEE, tee_market_api::ROUTE);
    assert_eq!(tee_market_api::WALLET_RECEIVER_FUEL, 1_000_000_000);
    assert_eq!(tee_market_api::WALLET_SIMPLE_RECEIVE_FUEL, 400_000_000);
    assert_eq!(tee_market_api::WALLET_SIMPLE_RECEIVE_ROUTE, 1_400_000_000);
    assert_eq!(tee_market_api::VERIFIER_REPLY_FUEL, 6_700_000_000);
    assert_eq!(tee_market_api::VERIFIER_REPLY_ROUTE, 7_700_000_000);
    assert_eq!(tee_market_api::VERIFIER_DEPLOY_RESULT_FUEL, 1_500_000_000);
    assert_eq!(tee_market_api::VERIFIER_DEPLOY_RESULT_ROUTE, 2_500_000_000);
    assert_eq!(tee_market_api::ROUTE, 2_000_000_000);
    assert_eq!(tee_market_api::BOOSTS_DEPLOY_FUNDING, 26_000_000_000);
    assert_eq!(tee_market_api::ROOT_INITIAL_JOIN_FUEL, 1_000_000_000);
    assert_eq!(tee_market_api::ROOT_INITIAL_JOIN_ROUTE, 2_000_000_000);
    assert_eq!(tee_market_api::BOOSTS_INIT_FUEL, 1_000_000_000);
    assert_eq!(tee_market_api::BOOSTS_INIT_ROUTE, 2_000_000_000);
    assert_eq!(tee_market_api::WALLET_BOOSTS_FUNDING, 28_000_000_000);
    assert_eq!(tee_market_api::ROOT_GET_TAP_FUEL, 1_500_000_000);
    assert_eq!(tee_market_api::ROOT_GET_TAP_ROUTE, 2_500_000_000);
    assert_eq!(tee_market_api::ROOT_CLAIM_MAX_FUEL, 10_000_000_000);
    assert_eq!(tee_market_api::ROOT_CLAIM_MAX_ROUTE, 11_000_000_000);
    assert_eq!(tee_market_api::ROOT_LEVEL_TRANSITION_FUEL, 1_000_000_000);
    assert_eq!(tee_market_api::ROOT_LEVEL_TRANSITION_ROUTE, 2_000_000_000);
    assert_eq!(tee_market_api::SANDBOX_REFERRAL_FUEL, 2_200_000_000);
    assert_eq!(tee_market_api::SANDBOX_REFERRAL_FUNDING, 4_200_000_000);
    assert_eq!(
        tee_market_api::MINER_ORDER_ORDER_GENERIC_FUEL,
        tee_market_api::FEE_UNIT
    );
    assert_eq!(
        tee_market_api::SANDBOX_RELEASE_DAUGHTER_FUNDING,
        5_000_000_000
    );
    assert_eq!(tee_market_api::MINER_ORDER_RECEIVE_FUEL, 1_000_000_000);
    assert_eq!(tee_market_api::MINER_ORDER_REFUND_FUNDING, 2_000_000_000);
}
