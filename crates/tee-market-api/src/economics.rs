use crate::{
    Prices, CALLBACK_FEE, DEFAULT_CLOSING_S, DEFAULT_STREAM_IDLE_S, INIT_FEE, PAYOUT_FEE,
    PRICE_UNIT_TOKENS, RENT_BYTES, STREAM_TERMINAL_ROUTES,
};

/// Storage rent for one stream's closing and idle windows.
///
/// The parameters contract accepts positive `u32` durations, so the product
/// is bounded well below `u128::MAX` and this helper can return the exact fee
/// without an optional overflow result.
pub fn rent_fee(closing_s: u32, stream_idle_s: u32) -> u128 {
    RENT_BYTES * (u128::from(closing_s) + u128::from(stream_idle_s))
}

/// The one-time network fee reserved by a deal with these stream terms.
pub fn deal_network_fee(closing_s: u32, stream_idle_s: u32) -> u128 {
    deal_minimum_funding(
        INIT_FEE + CALLBACK_FEE,
        RENT_BYTES * 86_400,
        PAYOUT_FEE,
        STREAM_TERMINAL_ROUTES,
        closing_s,
        stream_idle_s,
    )
    .expect("fixed Stream funding fits in u128")
}

/// SHELL an invoice leaves for the fixed G6 funding of the actual close: the
/// final payout and the terminal message routes. G8: the deal's times
/// reserve no rent; native rent is paid from the actual balance.
pub fn invoice_keep() -> u128 {
    PAYOUT_FEE + STREAM_TERMINAL_ROUTES
}

/// The per-request network fee reserved by a deal with these stream terms.
/// Epoch work delivery is an independent effect and is not charged per
/// request.
pub fn request_network_fee(_closing_s: u32, _stream_idle_s: u32) -> u128 {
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
pub fn offer_deal_fee(closing_s: u32, stream_idle_s: u32) -> u128 {
    deal_network_fee(closing_s, stream_idle_s)
}

/// G8: a stream's storage rent for `seconds` at `rent_per_day`, the actual
/// native rent rate for the maximum legal Stream storage footprint over one
/// day, rounded up. `None` on overflow.
pub fn stream_rent(rent_per_day: u128, seconds: u64) -> Option<u128> {
    let rent = rent_per_day.checked_mul(u128::from(seconds))?;
    Some(rent.div_ceil(86_400))
}

/// G8: rent through one idle and closing interval, plus the final payout
/// and terminal routes.
pub fn deal_obligations(
    rent_per_day: u128,
    payout: u128,
    final_close: u128,
    closing_s: u32,
    stream_idle_s: u32,
) -> Option<u128> {
    let seconds = u64::from(closing_s) + u64::from(stream_idle_s);
    stream_rent(rent_per_day, seconds)?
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
    closing_s: u32,
    stream_idle_s: u32,
) -> Option<u128> {
    deploy.checked_add(deal_obligations(
        rent_per_day,
        payout,
        final_close,
        closing_s,
        stream_idle_s,
    )?)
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

fn div_ceil_small(x: u128, d: u32) -> u128 {
    let (q, r) = div_small(x, d);
    q + u128::from(r != 0)
}

pub fn amount(prices: &Prices, input: u64, cached: u64, output: u64) -> Option<u128> {
    if cached > input {
        return None;
    }
    let sum = u128::from(input - cached)
        .checked_mul(u128::from(prices.input))?
        .checked_add(u128::from(cached).checked_mul(u128::from(prices.cached))?)?
        .checked_add(u128::from(output).checked_mul(u128::from(prices.output))?)?;
    Some(div_small(sum, PRICE_UNIT_TOKENS as u32).0)
}

pub fn reserve(prices: &Prices, context_length: u32, max_tokens: Option<u32>) -> Option<u128> {
    let l = u128::from(context_length);
    let p_in = u128::from(prices.input);
    let p_out = u128::from(prices.output);
    let numerator = match max_tokens {
        None => l * p_in.max(p_out),
        Some(m) if m <= context_length => l * p_in + u128::from(m) * p_out.saturating_sub(p_in),
        Some(_) => return None,
    };
    Some(div_ceil_small(numerator, PRICE_UNIT_TOKENS as u32))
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

pub fn worst_reserve(prices: &Prices, context_length: u32) -> Option<u128> {
    reserve(prices, context_length, None)
}

pub fn order_covered(money: u128, worst_reserve: u128) -> bool {
    checked_min_order_money(worst_reserve).is_some_and(|minimum| money >= minimum)
}

pub fn min_order_money(worst_reserve: u128) -> u128 {
    checked_min_order_money(worst_reserve).unwrap_or(u128::MAX)
}

pub fn checked_min_order_money(worst_reserve: u128) -> Option<u128> {
    checked_min_order_money_for(worst_reserve, DEFAULT_CLOSING_S, DEFAULT_STREAM_IDLE_S)
}

/// The Book's opening minimum at the starting commission rate.
pub fn checked_min_order_money_for(
    worst_reserve: u128,
    closing_s: u32,
    stream_idle_s: u32,
) -> Option<u128> {
    checked_opening_money(worst_reserve, 50, closing_s, stream_idle_s)
}

/// B4, G8 and S3: a manual purchase funds the opening and one full invoice,
/// including the report even when there is no seller payment.
pub fn checked_min_manual_order_money(
    worst_reserve: u128,
    commission_bp: u32,
    closing_s: u32,
    stream_idle_s: u32,
    invoice_report: u128,
) -> Option<u128> {
    if commission_bp > 10_000 {
        return None;
    }
    checked_opening_money(worst_reserve, commission_bp, closing_s, stream_idle_s)?
        .checked_add(invoice_report)
}

fn checked_opening_money(
    worst_reserve: u128,
    commission_bp: u32,
    closing_s: u32,
    stream_idle_s: u32,
) -> Option<u128> {
    worst_reserve
        .checked_add(commission_for(worst_reserve, commission_bp))?
        .checked_add(deal_network_fee(closing_s, stream_idle_s))?
        .checked_add(request_payout_funding(worst_reserve))
}

pub fn invoice_payout(
    prices: &Prices,
    context_length: u32,
    balance: u128,
    input: u64,
    cached: u64,
    output: u64,
) -> Option<u128> {
    let cap = worst_reserve(prices, context_length)?;
    amount(prices, input, cached, output)
        .map(|a| a.min(cap).min(balance.saturating_sub(PAYOUT_FEE)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: Prices = Prices {
        input: 1_000_000,
        cached: 250_000,
        output: 4_000_000,
    };

    #[test]
    fn request_fee_carries_only_request_effects() {
        assert_eq!(offer_deal_fee(1_200, 3_600), deal_network_fee(1_200, 3_600));
        assert_eq!(request_network_fee(1_200, 3_600), PAYOUT_FEE);
    }

    #[test]
    fn deal_minimum_funding_follows_g8() {
        // The fixed G8 rate is RENT_BYTES SHELL base units per second.
        let per_day = RENT_BYTES * 86_400;
        assert_eq!(stream_rent(per_day, 1), Some(RENT_BYTES));
        let obligations = RENT_BYTES * (1_200 + 3_600) + 10_001 + 7;
        assert_eq!(
            deal_obligations(per_day, 10_001, 7, 1_200, 3_600),
            Some(obligations)
        );
        assert_eq!(
            deal_minimum_funding(11, per_day, 10_001, 7, 1_200, 3_600),
            Some(11 + obligations)
        );
        assert_eq!(
            deal_obligations(36, 10_001, 7, 1_200, 3_600),
            Some(2 + 10_001 + 7)
        );
        // A rate that is not a whole number per second rounds up once.
        assert_eq!(stream_rent(86_401, 1), Some(2));
        assert_eq!(stream_rent(u128::MAX, 2), None);
        assert_eq!(deal_minimum_funding(u128::MAX, 0, 1, 0, 1, 1), None);
    }

    #[test]
    fn amount_follows_g3() {
        assert_eq!(amount(&P, 1_000, 400, 500), Some(600 + 100 + 2_000));
        assert_eq!(amount(&P, 10, 11, 0), None);
        let cheap = Prices {
            input: 1,
            cached: 1,
            output: 1,
        };
        assert_eq!(amount(&cheap, 999_999, 0, 0), Some(0));
    }

    #[test]
    fn reserve_follows_g3() {
        assert_eq!(reserve(&P, 8_000, None), Some(32_000));
        assert_eq!(reserve(&P, 8_000, Some(1_000)), Some(8_000 + 3_000));
        assert_eq!(reserve(&P, 8_000, Some(8_001)), None);
        let odd = Prices {
            input: 3,
            cached: 1,
            output: 3,
        };
        assert_eq!(reserve(&odd, 1, None), Some(1));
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
    fn payout_is_capped_by_reserve_and_balance() {
        let worst = worst_reserve(&P, 8_000).unwrap();
        assert_eq!(
            invoice_payout(&P, 8_000, u128::MAX, 1_000, 0, 1_000),
            Some(5_000)
        );
        assert_eq!(
            invoice_payout(&P, 8_000, u128::MAX, 8_000, 0, 8_000),
            Some(worst)
        );
        assert_eq!(
            invoice_payout(&P, 8_000, PAYOUT_FEE + 7, 1_000, 0, 1_000),
            Some(7)
        );
        assert_eq!(invoice_payout(&P, 8_000, 0, 1_000, 0, 1_000), Some(0));
    }
}
