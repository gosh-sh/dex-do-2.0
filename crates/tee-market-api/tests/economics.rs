use tee_market_api::economics::{
    checked_min_order_money, checked_min_order_money_for, commission, deal_network_fee,
    invoice_keep, rent_fee, request_network_fee,
};
use tee_market_api::{
    BOOSTS_ROOT_FUNDING, BOOSTS_ROUTE, CALLBACK_FEE, DEAL_NETWORK_FEE, DEFAULT_CLOSING_S,
    DEFAULT_STREAM_IDLE_S, INIT_FEE, PAYOUT_FEE, RENT_BYTES, RENT_FEE, REQUEST_NETWORK_FEE, ROUTE,
    STREAM_TERMINAL_ROUTES, WORK_DELIVERY_COST,
};

#[test]
fn default_duration_helpers_match_the_compatibility_constants() {
    assert_eq!(rent_fee(DEFAULT_CLOSING_S, DEFAULT_STREAM_IDLE_S), RENT_FEE);
    assert_eq!(
        deal_network_fee(DEFAULT_CLOSING_S, DEFAULT_STREAM_IDLE_S),
        DEAL_NETWORK_FEE
    );
    assert_eq!(
        request_network_fee(DEFAULT_CLOSING_S, DEFAULT_STREAM_IDLE_S),
        REQUEST_NETWORK_FEE
    );
    assert_eq!(
        checked_min_order_money_for(32_768, DEFAULT_CLOSING_S, DEFAULT_STREAM_IDLE_S),
        checked_min_order_money(32_768)
    );
}

#[test]
fn non_default_duration_helpers_use_the_stored_terms() {
    let closing_s = 2_592_000;
    let stream_idle_s = 3_600;
    let rent = RENT_BYTES * (2_592_000 + 3_600);
    let deal = INIT_FEE + CALLBACK_FEE + rent + PAYOUT_FEE + STREAM_TERMINAL_ROUTES;
    let request = PAYOUT_FEE;

    assert_eq!(rent_fee(closing_s, stream_idle_s), rent);
    assert_eq!(deal_network_fee(closing_s, stream_idle_s), deal);
    assert_eq!(request_network_fee(closing_s, stream_idle_s), request);
    assert_eq!(
        checked_min_order_money_for(32_768, closing_s, stream_idle_s),
        Some(32_768 + commission(32_768) + deal + request)
    );
}

#[test]
fn a_free_order_only_needs_native_deal_funding() {
    assert_eq!(checked_min_order_money(0), Some(DEAL_NETWORK_FEE));
}

#[test]
fn checked_minimum_rejects_u128_overflow() {
    assert_eq!(
        checked_min_order_money_for(u128::MAX, DEFAULT_CLOSING_S, DEFAULT_STREAM_IDLE_S),
        None
    );
    assert_eq!(
        rent_fee(u32::MAX, u32::MAX),
        RENT_BYTES * (u128::from(u32::MAX) * 2)
    );
}

#[test]
fn the_deal_fee_carries_terminal_routes_without_an_extra_storage_window() {
    assert_eq!(
        deal_network_fee(DEFAULT_CLOSING_S, DEFAULT_STREAM_IDLE_S),
        INIT_FEE + CALLBACK_FEE + RENT_FEE + PAYOUT_FEE + STREAM_TERMINAL_ROUTES
    );
    // A minimum order still pays one worst-case request. G8: an invoice
    // keeps only the close funding, so the order's idle/closing rent stays
    // for native rent rather than being reserved again by every invoice.
    for (closing_s, idle_s) in [(DEFAULT_CLOSING_S, DEFAULT_STREAM_IDLE_S), (2_592_000, 60)] {
        let worst = 32_768;
        let money = checked_min_order_money_for(worst, closing_s, idle_s).unwrap() - CALLBACK_FEE;
        let after_handover = money + PAYOUT_FEE;
        assert!(after_handover - invoice_keep() >= worst);
        let rent = RENT_BYTES * (u128::from(closing_s) + u128::from(idle_s));
        assert!(after_handover - invoice_keep() - rent >= worst);
    }
    assert_eq!(invoice_keep(), PAYOUT_FEE + STREAM_TERMINAL_ROUTES);
}

#[test]
fn the_work_delivery_cost_is_only_the_streams_route() {
    // The stream's paid message is moneyless. The seller wallet funds the
    // Boosts operation and its onward effects.
    assert_eq!(BOOSTS_ROOT_FUNDING, 30_000_000);
    assert_eq!(WORK_DELIVERY_COST, ROUTE);
    assert_eq!(WORK_DELIVERY_COST, 10_001);
    assert_eq!(REQUEST_NETWORK_FEE, PAYOUT_FEE);
    assert_eq!(
        DEAL_NETWORK_FEE,
        INIT_FEE + CALLBACK_FEE + RENT_BYTES * 4_800 + PAYOUT_FEE + 4 * ROUTE
    );
}

#[test]
fn boosts_operation_funding_is_exactly_three_hundredths_of_a_shell() {
    assert_eq!(tee_market_api::BOOSTS_BUY_FUNDING, 30_000_000);
    assert_eq!(BOOSTS_ROOT_FUNDING, 30_000_000);
    assert_eq!(tee_market_api::MINING_FUEL, 100_000);
    assert_eq!(tee_market_api::BOOSTS_DEPLOY_FUNDING, 5_000_000_010);
    assert_eq!(tee_market_api::WALLET_BOOSTS_FUNDING, 5_000_100_011);
    assert_eq!(BOOSTS_ROUTE, 100_001);
    assert_eq!(
        BOOSTS_ROOT_FUNDING
            - 2 * BOOSTS_ROUTE
            - tee_market_api::ROOT_FEE
            - tee_market_api::ROOT_REPLY
            - CALLBACK_FEE,
        9_799_997
    );
    assert_eq!(tee_market_api::BOOSTS_RENT_BYTES, 580);
}
