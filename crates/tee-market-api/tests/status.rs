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
    assert_eq!(
        (tee_market_api::INIT_FEE, tee_market_api::CALLBACK_FEE),
        (10, 1)
    );
    assert_eq!(tee_market_api::RENT_BYTES, 1_204);
    assert_eq!(
        tee_market_api::RENT_FEE,
        tee_market_api::RENT_BYTES * (3_600 + 1_200)
    );
    assert_eq!(tee_market_api::PAYOUT_FEE, tee_market_api::ROUTE);
}
