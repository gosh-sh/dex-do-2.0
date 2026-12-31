use crate::{
    InvoiceList, Rates, CALLBACK_FEE, DELIVERY_FEE, FEE_UNIT, INIT_FEE, PAYOUT_FEE, RENT_BYTES,
    STREAM_DEPLOY_ROUTE, STREAM_EXTRA_RENT_BYTES, STREAM_OPENING_ROUTES, STREAM_RENT_RESERVE_S,
    STREAM_TERMINAL_ROUTES,
};

/// Storage rent for the fixed 4,800-second initial reserve, not a timeout.
pub fn rent_fee() -> u128 {
    (RENT_BYTES + STREAM_EXTRA_RENT_BYTES) * u128::from(STREAM_RENT_RESERVE_S)
}

/// The one-time network fee reserved by a deal with these stream terms.
pub fn deal_network_fee() -> u128 {
    deal_minimum_funding(
        INIT_FEE + CALLBACK_FEE + STREAM_DEPLOY_ROUTE + STREAM_OPENING_ROUTES,
        (RENT_BYTES + STREAM_EXTRA_RENT_BYTES) * 86_400,
        PAYOUT_FEE,
        STREAM_TERMINAL_ROUTES,
    )
    .expect("fixed Stream funding fits in u128")
}

/// Conservative native account reserve size, including the measured local
/// minute extension only when that prototype is selected, plus variable rates.
pub fn stream_rent_bytes(rates: &Rates) -> u128 {
    1300 + STREAM_EXTRA_RENT_BYTES + rates.bytes_len() as u128
}
pub fn rent_fee_for_rates(rates: &Rates) -> u128 {
    stream_rent_bytes(rates) * u128::from(STREAM_RENT_RESERVE_S)
}
/// Measured receiver class for a Wallet deal-opened notice. Validation of
/// cached-input tiers additionally searches the ordinary input tiers.
/// Reserve separately from the price of the deal; actual unused internal
/// FUEL is credited to the receiving Wallet by the runtime.
pub fn wallet_opened_fuel(rates: &Rates) -> u128 {
    let lines = rates.lines.len() as u128;
    let cached = rates.lines.iter().filter(|l| l.kind == 1).count() as u128;
    let fuel_units = 500_000 + 5_000 * lines + 12_000 * cached;
    fuel_units.div_ceil(1_000_000) * FEE_UNIT
}

/// Stream Init validates the rate list and emits two complete open notices.
/// Its measured receiver cost therefore uses its own size-dependent class.
pub fn stream_deploy_fuel(rates: &Rates) -> u128 {
    let lines = rates.lines.len() as u128;
    let cached = rates.lines.iter().filter(|l| l.kind == 1).count() as u128;
    let fuel_units = 500_000 + 9_000 * lines + 16_000 * cached;
    fuel_units.div_ceil(1_000_000) * FEE_UNIT
}

pub fn stream_deploy_route_for_rates(rates: &Rates) -> u128 {
    stream_deploy_fuel(rates) + DELIVERY_FEE
}

pub fn stream_opening_routes_for_rates(rates: &Rates) -> u128 {
    2 * (wallet_opened_fuel(rates) + DELIVERY_FEE)
}

pub fn deal_network_fee_for_rates(rates: &Rates) -> u128 {
    INIT_FEE
        + CALLBACK_FEE
        + stream_deploy_route_for_rates(rates)
        + stream_opening_routes_for_rates(rates)
        + rent_fee_for_rates(rates)
        + PAYOUT_FEE
        + STREAM_TERMINAL_ROUTES
}
/// One deal-funded opening budget, including the first report. `invoice_report`
/// is the exact known report's cost for display, not a second attachment;
/// `total` equals `opening` (the value of the Book order).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManualOrderQuote {
    pub opening: u128,
    pub invoice_report: u128,
    pub total: u128,
}

/// Minimum value carried by the Book order, excluding its own call overhead.
/// Reserve one legal report of a worst-case single request (G8/B4). The slot
/// backing remains the unchanged separate deal_network_fee_for_rates amount.
pub fn checked_min_opening_money_for_rates(
    rates: &Rates,
    worst_reserve: u128,
    commission_bp: u32,
) -> Option<u128> {
    checked_min_opening_money_for_rates_with_coverage(rates, worst_reserve, commission_bp, false)
}

pub fn checked_min_opening_money_for_rates_with_coverage(
    rates: &Rates,
    worst_reserve: u128,
    commission_bp: u32,
    covered: bool,
) -> Option<u128> {
    if commission_bp > 10_000 {
        return None;
    }
    worst_reserve
        .checked_add(commission_for(worst_reserve, commission_bp))?
        .checked_add(deal_network_fee_for_rates(rates))?
        .checked_add(first_book_report_funding_with_coverage(rates, covered))?
        .checked_add(if rates.lines.iter().any(|l| l.price > 0) {
            PAYOUT_FEE
        } else {
            0
        })
}

pub fn checked_manual_order_quote_for_rates(
    rates: &Rates,
    worst_reserve: u128,
    commission_bp: u32,
    invoice_report: u128,
) -> Option<ManualOrderQuote> {
    let opening = checked_min_opening_money_for_rates(rates, worst_reserve, commission_bp)?
        .checked_add(invoice_report.saturating_sub(first_book_report_funding(rates)))?;
    Some(ManualOrderQuote {
        opening,
        invoice_report,
        total: opening,
    })
}

/// Complete manual order funding, including the actual first report once.
/// No part of this budget is attached separately to Stream.invoice/refusal.
pub fn checked_min_manual_order_money_for_rates(
    rates: &Rates,
    worst_reserve: u128,
    commission_bp: u32,
    invoice_report: u128,
) -> Option<u128> {
    Some(
        checked_manual_order_quote_for_rates(rates, worst_reserve, commission_bp, invoice_report)?
            .total,
    )
}
/// Receiver reserve for actual signed rows and frozen rates. This is a
/// measured native execution envelope, not a commercial fee. Fresh Books
/// use bounded history and indexed coverage; the ordinary path never pays
/// for a covered referral's additional price comparison.
pub fn book_report_fuel(rates: &Rates, list: &InvoiceList) -> u128 {
    book_report_fuel_with_coverage(rates, list, false)
}

pub fn book_report_fuel_with_coverage(rates: &Rates, list: &InvoiceList, covered: bool) -> u128 {
    let rows = list.rows.len() as u128;
    let usage = list.rows.iter().map(|r| r.usage.len() as u128).sum();
    report_fuel_counts(
        rows,
        usage,
        rates.lines.len() as u128,
        distinct_rate_keys(rates),
        coverage_work(rates, covered) + large_arithmetic_work(rates, list),
    )
}

fn distinct_rate_keys(rates: &Rates) -> u128 {
    (usize::from(!rates.lines.is_empty())
        + rates
            .lines
            .windows(2)
            .filter(|p| p[0].key() != p[1].key())
            .count()) as u128
}

fn coverage_work(rates: &Rates, covered: bool) -> u128 {
    if !covered {
        return 0;
    }
    let mut possible = [false; 26];
    for l in &rates.lines {
        if let Some(p) = possible.get_mut(l.kind as usize) {
            *p = true;
        }
    }
    for kind in 0..=14u8 {
        let key = crate::RateKey {
            kind,
            size: 0,
            variant: 0,
        };
        possible[kind as usize] |= possible[if key.is_input() { 0 } else { 4 }];
    }
    possible[24] = true;
    let mut keys = 0u128;
    let mut ranges = 0u128;
    for (i, p) in possible.iter().enumerate() {
        if *p {
            keys += match i {
                14 | 17 | 18 | 22 => 99,
                15 => 24,
                _ => 1,
            };
            if i == 0 || !possible[i - 1] {
                ranges += 1;
            }
        }
    }
    400_000 + 18_000 * keys + 80_000 * ranges
}

// A capped allocation can invoke the exact wide multiply/divide path. At
// most one row is partially paid; full high-value rows have a smaller bound.
// This does not burden ordinary low-value rows or change their payment.
fn large_arithmetic_work(rates: &Rates, list: &InvoiceList) -> u128 {
    let (mut uses, mut widest) = (0u128, 0u128);
    for row in &list.rows {
        let raw = row.usage.iter().fold(0u128, |sum, u| {
            sum.saturating_add(
                rates
                    .lines
                    .get(u.line as usize)
                    .map_or(0, |l| u128::from(l.price) * u128::from(u.count)),
            )
        });
        if raw > u128::from(u64::MAX) {
            let n = row.usage.len() as u128;
            uses += n;
            widest = widest.max(n);
        }
    }
    1_000 * uses + 25_000 * widest
}

/// G6, S2: Stream execution only. The Book report travels separately.
/// AVM 1.2 measured 14.88 SHELL for 1024 declined rows, 49.62 for
/// 1024 three-line rows and 121.57 for 529 seventeen-line rows.
/// A full report with 441 different keys used 170.72 for 9707 lines.
/// Round up each component independently in whole SHELL.
pub fn invoice_fuel(list: &InvoiceList) -> u128 {
    let rows = list.rows.len() as u128;
    let used = list
        .rows
        .iter()
        .map(|row| row.usage.len() as u128)
        .sum::<u128>();
    crate::SIGNATURE_FUEL + (rows.div_ceil(16) + used.div_ceil(48)) * FEE_UNIT
}

fn first_large_arithmetic_work(rates: &Rates, keys: u128) -> u128 {
    let (mut total, mut max) = (0u128, 0u64);
    let mut previous = None;
    for l in &rates.lines {
        let key = l.key();
        if previous.is_some_and(|p| p != key) {
            total += u128::from(max);
            max = 0;
        }
        previous = Some(key);
        max = max.max(l.price);
    }
    total += u128::from(max);
    if total * u128::from(u32::MAX) > u128::from(u64::MAX) {
        26_000 * keys
    } else {
        0
    }
}

fn report_fuel_counts(rows: u128, usage: u128, lines: u128, keys: u128, coverage: u128) -> u128 {
    if rows == 0 {
        return 0;
    }
    let bound = 1_500_000 + 7_500 * rows + 3_500 * usage + 1_800 * lines + 2_200 * keys + coverage;
    bound.div_ceil(1_000_000) * FEE_UNIT
}

/// One worst-case signed row, at most one tier per distinct rate key.
pub fn first_book_report_funding(rates: &Rates) -> u128 {
    first_book_report_funding_with_coverage(rates, false)
}

pub fn first_book_report_funding_with_coverage(rates: &Rates, covered: bool) -> u128 {
    let keys = distinct_rate_keys(rates);
    report_fuel_counts(
        1,
        keys,
        rates.lines.len() as u128,
        keys,
        coverage_work(rates, covered) + first_large_arithmetic_work(rates, keys),
    ) + DELIVERY_FEE
}

fn default_first_book_report_funding() -> u128 {
    report_fuel_counts(1, 5, 5, 5, 0) + DELIVERY_FEE
}

/// The deal funds the actual outbound report before seller payment and commission.
pub fn book_report_funding(rates: &Rates, list: &InvoiceList) -> u128 {
    book_report_funding_with_coverage(rates, list, false)
}

pub fn book_report_funding_with_coverage(rates: &Rates, list: &InvoiceList, covered: bool) -> u128 {
    let fuel = book_report_fuel_with_coverage(rates, list, covered);
    if fuel == 0 {
        0
    } else {
        fuel + DELIVERY_FEE
    }
}

/// SHELL an invoice leaves for the fixed G6 funding of the actual close: the
/// final payout and the terminal message routes. G8: the initial reserve is
/// not charged again on invoices; native rent is paid from the actual balance.
pub fn invoice_keep() -> u128 {
    PAYOUT_FEE + STREAM_TERMINAL_ROUTES
}

/// The per-request network fee reserved by a deal with these stream terms.
/// Epoch work delivery is an independent effect and is not charged per
/// request.
pub fn request_network_fee() -> u128 {
    PAYOUT_FEE
}

/// G8: one seller payout route when the request can pay a positive amount.
pub fn request_payout_funding(principal_bound: u128) -> u128 {
    if principal_bound == 0 {
        0
    } else {
        PAYOUT_FEE
    }
}

/// Minimum seller backing per offer slot. The Book takes the slot's frozen
/// backing on order. Handover returns that backing less the payout fee.
/// The seller's wallet supplies Boosts funding from its own balance.
pub fn offer_deal_fee() -> u128 {
    deal_network_fee()
}

/// Mandatory Book and both Wallet terminal notices (no work/payout).
pub const fn stream_close_notice_routes() -> u128 {
    crate::BOOK_ENDED_ROUTE + 2 * crate::ROUTE
}

/// Missing native SHELL for an ordinary Stream close, excluding the caller's
/// own message execution reserve. Use the actual post-rent usable balance
/// before the close attachment. Authority and timeout remain contract checks.
pub fn stream_close_shortfall(
    state: &crate::StreamState,
    usable_balance: u128,
    now: u64,
) -> Option<u128> {
    if state.done {
        return None;
    }
    let final_close = now > state.last_activity.saturating_add(1200);
    let due = state.epoch.paid_n != 0
        && state.epoch.amount != 0
        && (final_close || state.epoch.epoch != crate::mining_epoch(now));
    let required = if final_close {
        stream_close_notice_routes()
    } else {
        0
    } + if due { crate::ROUTE } else { 0 };
    Some(required.saturating_sub(usable_balance))
}

/// G8: a stream's storage rent for `seconds` at `rent_per_day`, the actual
/// native rent rate for the maximum legal Stream storage footprint over one
/// day, rounded up. `None` on overflow.
pub fn stream_rent(rent_per_day: u128, seconds: u64) -> Option<u128> {
    let rent = rent_per_day.checked_mul(u128::from(seconds))?;
    Some(rent.div_ceil(86_400))
}

/// G8: rent through the fixed initial reserve horizon, plus the final payout
/// and terminal routes.
pub fn deal_obligations(rent_per_day: u128, payout: u128, final_close: u128) -> Option<u128> {
    stream_rent(rent_per_day, STREAM_RENT_RESERVE_S)?
        .checked_add(payout)?
        .checked_add(final_close)
}

/// G8: the one minimum-funding calculation of a new deal before its requests,
/// shared by the book, the buyer's quote and top-up and the seller's
/// admission: the init and deploy callback charges (`deploy`) and
/// `deal_obligations`.
pub fn deal_minimum_funding(
    deploy: u128,
    rent_per_day: u128,
    payout: u128,
    final_close: u128,
) -> Option<u128> {
    deploy.checked_add(deal_obligations(rent_per_day, payout, final_close)?)
}

pub fn div_small(x: u128, d: u32) -> (u128, u32) {
    let d = u64::from(d.max(1));
    let mut q = 0u128;
    let mut r = 0u64;
    for shift in [96u32, 64, 32, 0] {
        let cur = (r << 32) | ((x >> shift) as u64 & 0xffff_ffff);
        q |= u128::from(cur / d) << shift;
        r = cur % d;
    }
    (q, r as u32)
}

#[cfg(test)]
fn div_ceil_small(x: u128, d: u32) -> u128 {
    let (q, r) = div_small(x, d);
    q + u128::from(r != 0)
}

pub fn amount(
    rates: &Rates,
    input: u64,
    cached: u64,
    write_short: u64,
    write_long: u64,
    output: u64,
) -> Option<u128> {
    rates.amount(input, cached, write_short, write_long, output)
}
pub fn reserve(rates: &Rates, max_tokens: Option<u32>) -> Option<u128> {
    rates.reserve(max_tokens)
}
pub fn commission_for(money: u128, commission_bp: u32) -> u128 {
    let bp = u128::from(commission_bp);
    let q = money / 10_000;
    let r = money % 10_000;
    q * bp + (r * bp).div_ceil(10_000)
}

/// Starting market commission: 50 basis points (0.5%).
pub fn commission(money: u128) -> u128 {
    commission_for(money, 50)
}

pub fn worst_reserve(rates: &Rates) -> Option<u128> {
    rates.reserve(None)
}

pub fn order_covered(money: u128, worst_reserve: u128) -> bool {
    checked_min_order_money(worst_reserve).is_some_and(|minimum| money >= minimum)
}

pub fn min_order_money(worst_reserve: u128) -> u128 {
    checked_min_order_money(worst_reserve).unwrap_or(u128::MAX)
}

pub fn checked_min_order_money(worst_reserve: u128) -> Option<u128> {
    checked_min_order_money_for(worst_reserve)
}

/// The Book's opening minimum at the starting commission rate.
pub fn checked_min_order_money_for(worst_reserve: u128) -> Option<u128> {
    checked_opening_money(worst_reserve, 50)
}

/// B4, G8 and S3: total deal funding, including the actual first report
/// (at least the ordinary single-request report quote).
pub fn checked_min_manual_order_money(
    worst_reserve: u128,
    commission_bp: u32,
    invoice_report: u128,
) -> Option<u128> {
    if commission_bp > 10_000 {
        return None;
    }
    checked_opening_money(worst_reserve, commission_bp)?
        .checked_add(invoice_report.saturating_sub(default_first_book_report_funding()))
}

fn checked_opening_money(worst_reserve: u128, commission_bp: u32) -> Option<u128> {
    worst_reserve
        .checked_add(commission_for(worst_reserve, commission_bp))?
        .checked_add(deal_network_fee())?
        .checked_add(default_first_book_report_funding())?
        .checked_add(request_payout_funding(worst_reserve))
}

pub fn invoice_payout(
    rates: &Rates,
    balance: u128,
    input: u64,
    cached: u64,
    write_short: u64,
    write_long: u64,
    output: u64,
) -> Option<u128> {
    rates
        .amount(input, cached, write_short, write_long, output)
        .map(|a| a.min(balance.saturating_sub(PAYOUT_FEE)))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{Prices, RateRow};
    const P: Prices = Prices {
        input: 1_000_000,
        cached: 250_000,
        write_short: 1_000_000,
        write_long: 1_000_000,
        output: 4_000_000,
    };
    fn row(prices: Prices, context_length: u32) -> Rates {
        Rates::from_chat(alloc::vec![RateRow {
            up_to: context_length,
            prices
        }])
    }

    #[test]
    fn opened_receiver_budget_is_rate_size_and_cache_aware() {
        let ordinary = row(P, 4096);
        assert_eq!(wallet_opened_fuel(&ordinary), FEE_UNIT);
        assert_eq!(stream_deploy_fuel(&ordinary), FEE_UNIT);
        assert_eq!(
            stream_opening_routes_for_rates(&ordinary),
            STREAM_OPENING_ROUTES
        );
        let sample = |first: u8, last: u8, per_kind: u32| Rates {
            text_sha256: [0; 32],
            lines: (first..=last)
                .flat_map(|kind| {
                    (1..=per_kind).map(move |up_to| crate::RateLine {
                        kind,
                        size: 0,
                        variant: 0,
                        up_to,
                        price: 1,
                    })
                })
                .collect(),
        };
        let largest_single = sample(0, 0, 4304);
        let largest_paired = sample(0, 1, 2152);
        let largest_cache = sample(1, 1, 4304);
        assert!(largest_single.valid() && largest_paired.valid() && largest_cache.valid());
        assert_eq!(wallet_opened_fuel(&largest_single), 23 * FEE_UNIT);
        assert_eq!(wallet_opened_fuel(&largest_paired), 48 * FEE_UNIT);
        assert_eq!(wallet_opened_fuel(&largest_cache), 74 * FEE_UNIT);
        assert_eq!(stream_deploy_fuel(&largest_single), 40 * FEE_UNIT);
        assert_eq!(stream_deploy_fuel(&largest_paired), 74 * FEE_UNIT);
        assert_eq!(stream_deploy_fuel(&largest_cache), 109 * FEE_UNIT);
        for rates in [&largest_single, &largest_paired, &largest_cache] {
            let opening = 2 * (wallet_opened_fuel(rates) + DELIVERY_FEE);
            assert_eq!(stream_opening_routes_for_rates(rates), opening);
            assert_eq!(
                deal_network_fee_for_rates(rates),
                INIT_FEE
                    + CALLBACK_FEE
                    + stream_deploy_route_for_rates(rates)
                    + opening
                    + rent_fee_for_rates(rates)
                    + PAYOUT_FEE
                    + STREAM_TERMINAL_ROUTES
            );
        }
    }

    #[test]
    fn request_fee_carries_only_request_effects() {
        assert_eq!(offer_deal_fee(), deal_network_fee());
        assert_eq!(request_network_fee(), PAYOUT_FEE);
    }

    #[test]
    fn deal_minimum_funding_follows_g8() {
        // The fixed G8 rate is RENT_BYTES SHELL base units per second.
        let per_day = RENT_BYTES * 86_400;
        assert_eq!(stream_rent(per_day, 1), Some(RENT_BYTES));
        let obligations = RENT_BYTES * (1_200 + 3_600) + 10_001 + 7;
        assert_eq!(deal_obligations(per_day, 10_001, 7), Some(obligations));
        assert_eq!(
            deal_minimum_funding(11, per_day, 10_001, 7),
            Some(11 + obligations)
        );
        assert_eq!(deal_obligations(36, 10_001, 7), Some(2 + 10_001 + 7));
        // A rate that is not a whole number per second rounds up once.
        assert_eq!(stream_rent(86_401, 1), Some(2));
        assert_eq!(stream_rent(u128::MAX, 2), None);
        assert_eq!(deal_minimum_funding(u128::MAX, 0, 1, 0), None);
    }

    #[test]
    fn amount_follows_g3() {
        assert_eq!(
            amount(&row(P, 8000), 1_000, 400, 0, 0, 500),
            Some(600 + 100 + 2_000)
        );
        assert_eq!(amount(&row(P, 8000), 10, 11, 0, 0, 0), None);
        let cheap = Prices {
            input: 1,
            cached: 1,
            write_short: 1,
            write_long: 1,
            output: 1,
        };
        assert_eq!(amount(&row(cheap, 1_000_000), 999_999, 0, 0, 0, 0), Some(0));
    }

    #[test]
    fn reserve_follows_g3() {
        assert_eq!(reserve(&row(P, 8000), None), Some(4_000_000));
        assert_eq!(reserve(&row(P, 8000), Some(1_000)), Some(4_000_000));
        assert_eq!(reserve(&row(P, 8000), Some(8_001)), Some(4_000_000));
        let odd = Prices {
            input: 3,
            cached: 1,
            write_short: 3,
            write_long: 3,
            output: 3,
        };
        assert_eq!(reserve(&row(odd, 1), None), Some(3));
    }

    #[test]
    fn min_order_money_is_covered() {
        for reserve in [0u128, 1, 999, 32_000, 10u128.pow(20)] {
            let m = min_order_money(reserve);
            assert!(order_covered(m, reserve), "{reserve}");
            assert!(!order_covered(m - 1, reserve), "{reserve}");
        }
    }

    #[test]
    fn commission_is_exact_over_the_whole_u128_range() {
        assert_eq!(commission(0), 0);
        assert_eq!(commission(1), 1);
        assert_eq!(commission(200), 1);
        assert_eq!(commission(201), 2);
        assert_eq!(commission(1u128 << 127), (1u128 << 127).div_ceil(200));
        assert_eq!(commission(u128::MAX), u128::MAX / 200 + 1);
        assert_eq!(commission(u128::MAX / 5), (u128::MAX / 5).div_ceil(200));
        for m in [0u128, 1, 199, 200, 999, 1_000, 123_456_789] {
            assert_eq!(commission(m), (m * 50).div_ceil(10_000));
        }
    }

    #[test]
    fn small_division_matches_u128_division() {
        let xs = [
            0u128,
            1,
            999_999,
            1_000_000,
            u64::MAX as u128,
            u128::MAX,
            1u128 << 100,
            12_345_678_901_234_567_890_123,
        ];
        for x in xs {
            for d in [1u32, 3, 995, 1_000, 1_000_000, u32::MAX] {
                assert_eq!(
                    div_small(x, d),
                    (x / u128::from(d), (x % u128::from(d)) as u32)
                );
                assert_eq!(div_ceil_small(x, d), x.div_ceil(u128::from(d)));
            }
        }
    }

    #[test]
    fn payout_is_not_capped_by_opening_deposit_and_is_capped_by_balance() {
        assert_eq!(
            invoice_payout(&row(P, 8000), u128::MAX, 1_000, 0, 0, 0, 1_000),
            Some(5_000)
        );
        assert_eq!(
            invoice_payout(&row(P, 8000), u128::MAX, 8_000, 0, 0, 0, 8_000),
            Some(40_000)
        );
        assert_eq!(
            invoice_payout(&row(P, 8000), PAYOUT_FEE + 7, 1_000, 0, 0, 0, 1_000),
            Some(7)
        );
        assert_eq!(
            invoice_payout(&row(P, 8000), 0, 1_000, 0, 0, 0, 1_000),
            Some(0)
        );
    }
}

#[cfg(test)]
mod pricing_rent_tests {
    use super::*;
    #[test]
    fn actual_native_footprints_are_funded_once() {
        assert_eq!(STREAM_RENT_RESERVE_S, 4_800);
        assert_eq!(crate::RENT_BYTES, 1441);
        assert_eq!(rent_fee(), (1441 + crate::STREAM_EXTRA_RENT_BYTES) * 4800);
        assert_eq!(offer_deal_fee(), deal_network_fee());
        assert_eq!(crate::book::offer_rent(20_000), 763 * 20_000 * 2);
        let rates = Rates::from_chat(alloc::vec![crate::RateRow {
            up_to: u32::MAX,
            prices: crate::Prices {
                input: 1,
                cached: 1,
                write_short: 1,
                write_long: 1,
                output: 1
            }
        }]);
        assert_eq!(
            stream_rent_bytes(&rates),
            1409 + crate::STREAM_EXTRA_RENT_BYTES
        );
        assert_eq!(
            rent_fee_for_rates(&rates),
            (1409 + crate::STREAM_EXTRA_RENT_BYTES) * 4800
        );
    }
}
