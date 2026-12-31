use tee_market_api::economics::{
    checked_min_manual_order_money, checked_min_manual_order_money_for_rates,
    checked_min_order_money, checked_min_order_money_for, commission, deal_minimum_funding,
    deal_network_fee, deal_network_fee_for_rates, deal_obligations, first_book_report_funding,
    invoice_keep, offer_deal_fee, rent_fee, rent_fee_for_rates, request_network_fee, stream_rent,
};
use tee_market_api::{
    Prices, RateRow, Rates, BOOSTS_ROOT_FUNDING, BOOSTS_ROUTE, CALLBACK_FEE, DEAL_NETWORK_FEE,
    INIT_FEE, PAYOUT_FEE, RENT_BYTES, RENT_FEE, REQUEST_NETWORK_FEE, ROUTE, STREAM_DEPLOY_ROUTE,
    STREAM_OPENING_ROUTES, STREAM_RENT_RESERVE_S, STREAM_TERMINAL_ROUTES, WORK_DELIVERY_COST,
};

#[test]
fn fixed_reserve_helpers_preserve_the_previous_default_funding() {
    assert_eq!(STREAM_RENT_RESERVE_S, 4_800);
    assert_eq!(RENT_BYTES, 1_441);
    assert_eq!(
        rent_fee(),
        6_916_800 + tee_market_api::STREAM_EXTRA_RENT_BYTES * 4_800
    );
    assert_eq!(rent_fee(), RENT_FEE);
    assert_eq!(deal_network_fee(), DEAL_NETWORK_FEE);
    assert_eq!(offer_deal_fee(), DEAL_NETWORK_FEE);
    assert_eq!(request_network_fee(), REQUEST_NETWORK_FEE);
    assert_eq!(
        checked_min_order_money_for(32_768),
        checked_min_order_money(32_768)
    );
    // Independent wire-length calculation for one numeric row: 34-byte
    // prefix plus five 15-byte prices; reserve keeps its 1,300-byte base.
    let rates = Rates::from_chat(vec![RateRow {
        up_to: 4096,
        prices: Prices {
            input: 3,
            cached: 1,
            write_short: 4,
            write_long: 5,
            output: 9,
        },
    }]);
    let rent = (1_300 + 34 + 5 * 15 + tee_market_api::STREAM_EXTRA_RENT_BYTES) * 4_800;
    assert_eq!(rent_fee_for_rates(&rates), rent);
    let deal = INIT_FEE
        + CALLBACK_FEE
        + STREAM_DEPLOY_ROUTE
        + STREAM_OPENING_ROUTES
        + rent
        + PAYOUT_FEE
        + STREAM_TERMINAL_ROUTES;
    assert_eq!(deal_network_fee_for_rates(&rates), deal);
    assert_eq!(
        checked_min_manual_order_money_for_rates(&rates, 32_768, 50, 77),
        Some(32_768 + commission(32_768) + deal + PAYOUT_FEE + first_book_report_funding(&rates))
    );
    assert_eq!(
        checked_min_manual_order_money(32_768, 50, 77),
        Some(
            32_768
                + commission(32_768)
                + DEAL_NETWORK_FEE
                + PAYOUT_FEE
                + first_book_report_funding(&rates)
        )
    );
}

#[test]
fn a_manual_quote_funds_one_report_inside_the_deal() {
    use tee_market_api::economics::{
        checked_manual_order_quote_for_rates, checked_min_opening_money_for_rates,
    };
    let rates = Rates::from_chat(vec![RateRow {
        up_to: 4096,
        prices: Prices {
            input: 3,
            cached: 1,
            write_short: 4,
            write_long: 5,
            output: 9,
        },
    }]);
    let opening = checked_min_opening_money_for_rates(&rates, 32_768, 50).unwrap();
    let report = first_book_report_funding(&rates) + 1_000_000_000;
    let quote = checked_manual_order_quote_for_rates(&rates, 32_768, 50, report).unwrap();
    assert_eq!(
        (quote.opening, quote.invoice_report, quote.total),
        (opening + 1_000_000_000, report, opening + 1_000_000_000)
    );
    assert_eq!(
        quote.total,
        checked_min_manual_order_money_for_rates(&rates, 32_768, 50, report).unwrap()
    );
    assert!(checked_manual_order_quote_for_rates(&rates, 32_768, 50, u128::MAX).is_none());
    assert!(checked_manual_order_quote_for_rates(&rates, 32_768, 10_001, 0).is_none());
    assert_eq!(
        checked_manual_order_quote_for_rates(&rates, 32_768, 50, 0)
            .unwrap()
            .total,
        opening
    );
}

#[test]
fn deal_funded_quote_matches_independent_python_fixture() {
    use tee_market_api::economics::checked_manual_order_quote_for_rates;
    let rates = Rates::from_chat(vec![RateRow {
        up_to: 4096,
        prices: Prices {
            input: 1,
            cached: 1,
            write_short: 1,
            write_long: 1,
            output: 1,
        },
    }]);
    let q = checked_manual_order_quote_for_rates(&rates, 100_001, 333, 68_000_000_000).unwrap();
    assert_eq!(
        (q.opening, q.invoice_report, q.total),
        (
            30_006_866_532
                + tee_market_api::STREAM_EXTRA_RENT_BYTES * 4_800
                + 68_000_000_000u128.max(first_book_report_funding(&rates)),
            68_000_000_000,
            30_006_866_532
                + tee_market_api::STREAM_EXTRA_RENT_BYTES * 4_800
                + 68_000_000_000u128.max(first_book_report_funding(&rates))
        )
    );
}

#[test]
fn eligibility_quote_is_whole_bounded_pages_and_separates_receiver_fuel() {
    use tee_market_api::{
        eligibility_prepaid_pages, eligibility_sync_quote, BOOK_ELIGIBILITY_PAGE_FUNDING,
        ELIGIBILITY_PAGE, MAX_ELIGIBILITY_PAGES,
    };
    for (windows, pages) in [
        (0, 1),
        (1, 1),
        (64, 1),
        (65, 2),
        (
            MAX_ELIGIBILITY_PAGES * ELIGIBILITY_PAGE as usize,
            MAX_ELIGIBILITY_PAGES,
        ),
    ] {
        let q = eligibility_sync_quote(windows).unwrap();
        assert_eq!(q.page_count, pages);
        assert_eq!(q.page_funding, 65_010_000_000u128 * pages as u128);
        assert_eq!(q.book_overhead, 5_010_000_000);
        assert_eq!(q.total, q.page_funding + q.book_overhead);
        assert_eq!(q.receiver_fuel, 64_000_000_000);
        assert_eq!(eligibility_prepaid_pages(q.page_funding), Some(pages));
        assert_eq!(eligibility_prepaid_pages(q.page_funding - 1), None);
        assert_eq!(eligibility_prepaid_pages(q.page_funding + 1), None);
    }
    assert_eq!(
        eligibility_sync_quote(MAX_ELIGIBILITY_PAGES * ELIGIBILITY_PAGE as usize + 1),
        None
    );
    assert_eq!(eligibility_prepaid_pages(0), None);
    assert_eq!(
        eligibility_prepaid_pages(
            BOOK_ELIGIBILITY_PAGE_FUNDING * (MAX_ELIGIBILITY_PAGES as u128 + 1)
        ),
        None
    );
}

#[test]
fn generic_rent_helper_uses_actual_duration_and_rounds_up() {
    assert_eq!(stream_rent(86_400, 0), Some(0));
    assert_eq!(stream_rent(86_400, 60), Some(60));
    assert_eq!(stream_rent(86_400, 2_592_000), Some(2_592_000));
    assert_eq!(stream_rent(1, 1), Some(1));
    assert_eq!(stream_rent(u128::MAX, 2), None);
    // Fixed reserve only; these arguments are actual rates and fees, not timeouts.
    assert_eq!(deal_obligations(86_400, 10, 20), Some(4_800 + 10 + 20));
    assert_eq!(
        deal_minimum_funding(30, 86_400, 10, 20),
        Some(30 + 4_800 + 10 + 20)
    );
    assert_eq!(deal_obligations(86_400, u128::MAX, 20), None);
    assert_eq!(deal_minimum_funding(u128::MAX, 86_400, 10, 20), None);
}

#[test]
fn a_free_order_only_needs_native_deal_funding() {
    let ordinary = Rates::from_chat(vec![RateRow {
        up_to: 4096,
        prices: Prices {
            input: 0,
            cached: 0,
            write_short: 0,
            write_long: 0,
            output: 0,
        },
    }]);
    assert_eq!(
        checked_min_order_money(0),
        Some(DEAL_NETWORK_FEE + first_book_report_funding(&ordinary))
    );
}

#[test]
fn checked_minimum_rejects_u128_overflow() {
    assert_eq!(checked_min_order_money_for(u128::MAX), None);
}

#[test]
fn the_deal_fee_carries_terminal_routes_without_an_extra_storage_window() {
    assert_eq!(
        deal_network_fee(),
        INIT_FEE
            + CALLBACK_FEE
            + STREAM_DEPLOY_ROUTE
            + STREAM_OPENING_ROUTES
            + RENT_FEE
            + PAYOUT_FEE
            + STREAM_TERMINAL_ROUTES
    );
    // A minimum order still pays one worst-case request. G8: an invoice
    // keeps only the close funding; the initial rent is not charged again.
    let worst = 32_768;
    let money = checked_min_order_money_for(worst).unwrap() - CALLBACK_FEE;
    let after_handover = money + PAYOUT_FEE;
    let report = first_book_report_funding(&Rates::from_chat(vec![RateRow {
        up_to: 4096,
        prices: Prices {
            input: 0,
            cached: 0,
            write_short: 0,
            write_long: 0,
            output: 0,
        },
    }]));
    assert!(after_handover - invoice_keep() - report >= worst);
    assert!(
        after_handover
            - invoice_keep()
            - report
            - (RENT_BYTES + tee_market_api::STREAM_EXTRA_RENT_BYTES) * 4_800
            >= worst
    );
    assert_eq!(invoice_keep(), PAYOUT_FEE + STREAM_TERMINAL_ROUTES);
}

#[test]
fn the_work_delivery_cost_is_only_the_streams_route() {
    // The stream's paid message is moneyless. The seller wallet funds the
    // Boosts operation and its onward effects.
    assert_eq!(BOOSTS_ROOT_FUNDING, 30_000_000);
    assert_eq!(WORK_DELIVERY_COST, ROUTE);
    assert_eq!(WORK_DELIVERY_COST, 2 * tee_market_api::FEE_UNIT);
    assert_eq!(REQUEST_NETWORK_FEE, PAYOUT_FEE);
    assert_eq!(
        DEAL_NETWORK_FEE,
        INIT_FEE
            + CALLBACK_FEE
            + STREAM_DEPLOY_ROUTE
            + STREAM_OPENING_ROUTES
            + (RENT_BYTES + tee_market_api::STREAM_EXTRA_RENT_BYTES) * 4_800
            + PAYOUT_FEE
            + 3 * ROUTE
            + tee_market_api::BOOK_ENDED_ROUTE
    );
}

#[test]
fn report_receiver_reserve_follows_signed_shape_and_keeps_business_fee_separate() {
    use tee_market_api::economics::{
        book_report_fuel, book_report_fuel_with_coverage, book_report_funding,
    };
    use tee_market_api::{method, InvoiceList, InvoiceRow, DELIVERY_FEE, FEE_UNIT};
    let rates = Rates::from_chat(vec![RateRow {
        up_to: 4096,
        prices: Prices {
            input: 3,
            cached: 1,
            write_short: 4,
            write_long: 5,
            output: 9,
        },
    }]);
    let row = |n| InvoiceRow::chat(n, 600, 90, 200, 0, 0, 1, 1, 1, 0);
    let one = InvoiceList { rows: vec![row(1)] };
    assert_eq!(book_report_fuel(&rates, &one), 2 * FEE_UNIT);
    assert_eq!(
        book_report_fuel_with_coverage(&rates, &one, true),
        5 * FEE_UNIT
    );
    let mut high_rates = rates.clone();
    for line in &mut high_rates.lines {
        line.price = u64::MAX;
    }
    let mut high_row = row(1);
    high_row.usage[0].count = u32::MAX;
    let large = InvoiceList {
        rows: (1..=1024)
            .map(|n| {
                let mut r = high_row.clone();
                r.n = n;
                r
            })
            .collect(),
    };
    assert!(book_report_fuel(&high_rates, &large) > book_report_fuel(&rates, &large));
    assert_eq!(
        book_report_funding(&rates, &one),
        2 * FEE_UNIT + DELIVERY_FEE
    );
    let list = InvoiceList {
        rows: (1..=17).map(row).collect(),
    };
    assert_eq!(book_report_fuel(&rates, &list), 2 * FEE_UNIT);
    assert_eq!(
        book_report_funding(&rates, &InvoiceList { rows: vec![] }),
        0
    );
    assert_eq!(
        tee_market_api::book_call_funding(method::MARKET_NEXT),
        tee_market_api::BOOK_FEE
            + tee_market_api::STREAM_FUND_ROUTE
            + tee_market_api::STREAM_FUND_RETURN_FUNDING
    );
    assert_eq!(
        tee_market_api::book_call_funding(method::MARKET_ORDER),
        tee_market_api::BOOK_FEE + tee_market_api::BOOK_ORDER_NATIVE
    );
    assert_eq!(tee_market_api::BOOK_FEE, 10_000_000);
}

#[test]
fn boosts_operation_funding_preserves_three_hundredths_and_adds_native_routes() {
    assert_eq!(tee_market_api::BOOSTS_BUY_FUNDING, 30_000_000);
    assert_eq!(BOOSTS_ROOT_FUNDING, 30_000_000);
    assert_eq!(tee_market_api::ROOT_FEE, 10_000_000);
    assert_eq!(tee_market_api::ROOT_REPLY, 10_000_000);
    assert_eq!(tee_market_api::MINING_FUEL, 2_000_000_000);
    assert_eq!(tee_market_api::BOOSTS_DEPLOY_FUNDING, 26_000_000_000);
    assert_eq!(tee_market_api::ROOT_INITIAL_JOIN_FUEL, 1_000_000_000);
    assert_eq!(tee_market_api::ROOT_INITIAL_JOIN_ROUTE, 2_000_000_000);
    assert_eq!(tee_market_api::WALLET_BOOSTS_FUNDING, 28_000_000_000);
    assert_eq!(BOOSTS_ROUTE, 3_000_000_000);
    assert_eq!(tee_market_api::ROOT_GET_TAP_FUEL, 1_500_000_000);
    assert_eq!(tee_market_api::ROOT_GET_TAP_ROUTE, 2_500_000_000);
    assert_eq!(tee_market_api::BOOSTS_PAID_FUEL, 1_600_000_000);
    assert_eq!(tee_market_api::BOOSTS_PAID_ROUTE, 2_600_000_000);
    assert_eq!(tee_market_api::BOOSTS_CREDIT_FUEL, 1_600_000_000);
    assert_eq!(tee_market_api::BOOSTS_PROVIDER_IDLE_FUNDING, 0);
    assert_eq!(tee_market_api::BOOSTS_CREDIT_ROUTE, 2_600_000_000);
    assert_eq!(tee_market_api::BOOSTS_NACKL_FUEL, 1_500_000_000);
    assert_eq!(tee_market_api::BOOSTS_NACKL_ROUTE, 2_500_000_000);
    assert_eq!(tee_market_api::ROOT_CREDIT_REPLY_FUNDING, 2_510_000_000);
    assert_eq!(tee_market_api::ROOT_IDLE_REPLY_FUNDING, 2_610_000_000);
    assert_eq!(
        tee_market_api::ROOT_CLAIM_FUNDING,
        tee_market_api::ROOT_TAP_REWARD_ROUTE
            + tee_market_api::CALLBACK_FEE
            + tee_market_api::ROOT_CREDIT_REPLY_FUNDING
    );
    assert_eq!(tee_market_api::BOOSTS_BUY_ATTACHMENT, 6_030_000_000);
    assert_eq!(
        tee_market_api::BOOSTS_PAID_ATTACHMENT,
        tee_market_api::ROOT_GET_TAP_ROUTE + 30_000_000
    );
    // A work report funds its immediate tap, not a future claim a second time.
    assert_eq!(
        tee_market_api::BOOSTS_PAID_ATTACHMENT - tee_market_api::ROOT_GET_TAP_ROUTE,
        tee_market_api::BOOSTS_ROOT_FUNDING
    );
    assert_eq!(tee_market_api::BOOSTS_RENT_BYTES, 640);
}

#[test]
fn invoice_reserve_covers_stream_sdk_vectors() {
    use tee_market_api::{method, Encode, InvoiceList, InvoiceRow, LineCount, FEE_UNIT};
    for (count, used, measured) in [
        (1, 3, 796_057),
        (64, 3, 3_808_456),
        (256, 3, 12_950_860),
        (512, 3, 25_165_448),
        (1024, 3, 49_617_897),
        (1024, 0, 14_876_341),
        (1024, 7, 107_831_465),
        (529, 17, 121_714_561),
        (22, 441, 170_712_921),
        (1024, 1, 54_683_978),
    ] {
        let mut list = InvoiceList {
            rows: (1..=count)
                .map(|n| InvoiceRow {
                    n,
                    first_token_ms: 2 * u32::from(used > 0),
                    generation_ms: 3 * u32::from(used > 0),
                    status: if used == 0 { 4 } else { 1 },
                    code: if used == 0 { 502 } else { 200 },
                    usage: (0..used).map(|line| LineCount { line, count: 1 }).collect(),
                })
                .collect(),
        };

        // Fill the remaining report room with the start of row 23.
        if used == tee_market_api::MAX_PRICE_KEYS as u16 {
            let mut last = list.rows[0].clone();
            last.n = 23;
            last.usage.truncate(5);
            list.rows.push(last);
        }
        assert!(list.valid_numbers());
        let keys = usize::from(used.max(1));
        assert!(
            4 + 148 + list.bytes_len() + Rates::HEAD_LEN + Rates::LINE_LEN * keys
                <= tee_market_api::MAX_MESSAGE_BODY
        );
        let mut fields = vec![0; tee_market_api::REGISTRATION_LEN];
        list.encode(&mut fields);
        fields.extend([0; 64]);
        let fuel = tee_market_api::message_fuel(method::STREAM_INVOICE, &fields);
        assert_eq!(fuel, tee_market_api::economics::invoice_fuel(&list));
        let base = tee_market_api::SIGNATURE_FUEL;
        assert!(fuel > base);
        assert!(fuel.is_multiple_of(FEE_UNIT));
        fields.push(1);
        assert_eq!(
            tee_market_api::message_fuel(method::STREAM_INVOICE, &fields),
            fuel
        );
        assert!(fuel >= measured * 1000, "{count} x {used}");
    }
}

#[test]
fn sell_reserve_covers_book_rollover_and_varies_with_the_signed_offer() {
    use tee_market_api::{message_fuel, method, Encode, Rates, FEE_UNIT, REGISTRATION_LEN};
    let sell = |count, bytes| {
        let mut fields = vec![0; 32 + REGISTRATION_LEN];
        let lines = (1..=count)
            .map(|up_to| tee_market_api::RateLine {
                kind: 17,
                size: 0,
                variant: 0,
                up_to,
                price: 1_000_001,
            })
            .collect();
        let rates = Rates {
            text_sha256: [0; 32],
            lines,
        };
        assert!(rates.valid());
        rates.encode(&mut fields);
        fields.resize(bytes, 0);
        message_fuel(method::MARKET_SELL, &fields)
    };
    assert!(message_fuel(method::MARKET_ORDER, &[0; 65_000]) >= 32_422_525_000);
    assert!(sell(4300, 65_412) >= 22_284_816_000);
    assert!(sell(17, 600) >= 73_874_174_000);
    assert!(sell(17, 65_412) >= 80_469_024_000);
    assert!(sell(17, 600) < sell(17, 65_412));
    assert!(sell(17, 65_412) < sell(4304, 65_412));
    assert_eq!(
        message_fuel(method::STREAM_REFUSAL, &[0; 8 + tee_market_api::CERT_LEN]),
        3 * FEE_UNIT
    );
}

#[test]
fn dynamic_reward_claim_protects_the_exact_shape_and_rounds_up() {
    use tee_market_api::{
        root_claim_fuel, root_claim_funding, CALLBACK_FEE, DELIVERY_FEE, ROOT_CLAIM_MAX_FUEL,
        ROOT_CLAIM_MAX_FUNDING, ROOT_CREDIT_REPLY_FUNDING,
    };
    assert_eq!(tee_market_api::root_claim_ready_fuel(0, 0), 0);
    assert_eq!(tee_market_api::root_claim_ready_fuel(1, 1), 1_700_000_000);
    // The prepared base is 1.6; the full protected fallback is unchanged.
    for portions in 1..=1024 {
        for levels in 1..=core::cmp::min(portions as u32, 97) {
            let ready_expected =
                (1_600_000_000u128 + 3_000_000 * portions as u128 + 45_000_000 * levels as u128)
                    .div_ceil(100_000_000)
                    * 100_000_000;
            let pending_expected =
                (3_300_000_000u128 + 2_400_000 * portions as u128 + 43_000_000 * levels as u128)
                    .div_ceil(100_000_000)
                    * 100_000_000;
            let ready = tee_market_api::root_claim_ready_fuel(portions, levels);
            assert_eq!(ready, ready_expected);
            assert_eq!(root_claim_fuel(portions, levels), pending_expected);
            assert_eq!(
                root_claim_funding(portions, levels),
                pending_expected + DELIVERY_FEE + CALLBACK_FEE + ROOT_CREDIT_REPLY_FUNDING
            );
            assert!(ready <= pending_expected);
        }
    }
    assert_eq!(
        tee_market_api::root_claim_ready_fuel(1024, 97),
        9_100_000_000
    );
    assert!(tee_market_api::root_claim_ready_fuel(1024, 97) < ROOT_CLAIM_MAX_FUEL);
    assert_eq!(root_claim_fuel(0, 0), 0);
    assert_eq!(root_claim_funding(0, 0), 0);
    assert_eq!(root_claim_funding(1, 1), 7_910_000_000);
    assert_eq!(root_claim_fuel(1, 1), 3_400_000_000);
    assert_eq!(root_claim_fuel(23, 1), 3_400_000_000);
    assert_eq!(root_claim_fuel(24, 1), 3_500_000_000);
    assert_eq!(root_claim_fuel(1024, 1), 5_900_000_000);
    assert_eq!(root_claim_fuel(1024, 97), ROOT_CLAIM_MAX_FUEL);
    assert_eq!(root_claim_funding(1024, 97), ROOT_CLAIM_MAX_FUNDING);
    assert_eq!(
        root_claim_funding(1, 1),
        root_claim_fuel(1, 1) + DELIVERY_FEE + CALLBACK_FEE + ROOT_CREDIT_REPLY_FUNDING
    );
}
