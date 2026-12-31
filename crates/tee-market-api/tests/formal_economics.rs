//! Formal cases MK-05.P10, MK-05.P11 and MK-05.N10 of the test specification
//! (section 4.3). The expected values were computed outside this crate with
//! exact unbounded integers from Market G3 and G8: they are fixed data, not
//! a second call of the calculation under test.
use tee_market_api::economics::{amount, commission_for, reserve};
use tee_market_api::{Prices, RateRow, Rates};

const U64: u64 = u64::MAX;

fn rates(input: u64, cached: u64, output: u64, up_to: u32) -> Rates {
    Rates::from_chat(vec![RateRow {
        up_to,
        prices: Prices {
            input,
            cached,
            write_short: input,
            write_long: input,
            output,
        },
    }])
}

/// MK-05.P10, Market G3: `A = floor(((I - C) p_input + C p_cached + O p_output) / 1_000_000)`
/// in u128, including mixed cache, the rounding boundary and the largest representable sums.
#[test]
fn mk05_p10_amount_matches_the_exact_g3_formula() {
    #[rustfmt::skip]
    let vectors: [([u64; 3], [u64; 3], u128); 9] = [
        ([1_000_000, 250_000, 4_000_000], [1000, 0, 500], 3000),
        ([1_000_000, 250_000, 4_000_000], [1000, 1000, 0], 250),
        ([1_000_000, 250_000, 4_000_000], [1234, 567, 89], 1164),
        ([7, 3, 11], [999_999, 1, 1], 7),
        ([1, 1, 1], [999_999, 0, 0], 0),
        ([1, 1, 1], [1_000_000, 0, 0], 1),
        ([0, 0, 0], [U64, U64, U64], 0),
        ([U64, U64, U64], [4_294_967_295, 2_147_483_648, 4_294_967_295], 158_456_324_991_635_187_031_078),
        ([U64, 0, U64], [U64, 0, 0], 340_282_366_920_938_463_426_481_119_284_349),
    ];
    for ([pi, pc, po], [input, cached, output], expected) in vectors {
        assert_eq!(
            amount(&rates(pi, pc, po, u32::MAX), input, cached, 0, 0, output),
            Some(expected),
            "prices {pi}/{pc}/{po}, tokens {input}/{cached}/{output}"
        );
    }
    assert_eq!(
        amount(&rates(U64, U64, U64, u32::MAX), U64, U64, 0, 0, 1),
        Some(340_282_366_920_938_463_444_927_863_358_058)
    );
}

/// #342 V4: the deposit is one million tokens at the greatest token price.
#[test]
fn mk05_p10_reserve_matches_the_exact_g3_formula() {
    #[rustfmt::skip]
    let vectors: [([u64; 2], u32, Option<u32>, u128); 9] = [
        ([1_000_000, 4_000_000], 4096, None, 4000000),
        ([4_000_000, 1_000_000], 4096, None, 4000000),
        ([1_000_000, 4_000_000], 4096, Some(100), 4000000),
        ([4_000_000, 1_000_000], 4096, Some(100), 4000000),
        ([3, 7], 1_000_001, None, 7),
        ([U64, U64], u32::MAX, None, U64 as u128),
        ([U64, 0], u32::MAX, Some(u32::MAX), U64 as u128),
        ([1, 1], 1_000_000, None, 1),
        ([1, 1], 1_000_001, None, 1),
    ];
    for ([pi, po], length, max_tokens, expected) in vectors {
        assert_eq!(
            reserve(&rates(pi, 0, po, length), max_tokens),
            Some(expected),
            "prices {pi}/{po}, L {length}, m {max_tokens:?}"
        );
    }
    // Individual context lengths and output limits do not change the deposit.
    assert_eq!(reserve(&rates(5, 0, 9, 10), Some(11)), Some(9));
}

/// MK-05.N10, Market G3: cached tokens above the input tokens and a sum outside u128
/// give no amount; equal cached and input tokens are valid.
#[test]
fn mk05_n10_amount_refuses_cached_above_input_and_u128_overflow() {
    assert_eq!(amount(&rates(5, 5, 5, u32::MAX), 3, 4, 0, 0, 0), None);
    assert_eq!(amount(&rates(5, 5, 5, u32::MAX), 4, 4, 0, 0, 0), Some(0));
    assert_eq!(
        amount(&rates(U64, U64, U64, u32::MAX), U64, 0, 0, 0, U64),
        None
    );
    assert_eq!(
        amount(&rates(U64, U64, U64, u32::MAX), U64, 1, 0, 0, U64),
        None
    );
}

/// MK-05.P11, Market G8: the commission on a paid amount is
/// `ceil(pay * commission_bp / 10000)`, exactly, up to the largest u128 amount.
#[test]
fn mk05_p11_commission_is_the_exact_ceiling() {
    let max = u128::MAX;
    #[rustfmt::skip]
    let vectors: [(u128, u32, u128); 11] = [
        (0, 50, 0),
        (1, 50, 1),
        (199, 50, 1),
        (200, 50, 1),
        (201, 50, 2),
        (10_000, 1, 1),
        (9_999, 1, 1),
        (max, 50, 1_701_411_834_604_692_317_316_873_037_158_841_058),
        (max, 10_000, max),
        (max, 0, 0),
        (12_345_678_901_234_567_890_123, 77, 95_061_727_539_506_172_754),
    ];
    for (money, bp, expected) in vectors {
        assert_eq!(commission_for(money, bp), expected, "{money} at {bp} bp");
    }
}

#[test]
fn v4_opening_deposit_is_not_a_request_price_cap() {
    let r = rates(1_000_000, 500_000, 4_000_000, 4096);
    assert_eq!(reserve(&r, None), Some(4_000_000));
    let due = 8_000_000;
    assert_eq!(amount(&r, 0, 0, 0, 0, 2_000_000), Some(due));
    assert_eq!(
        tee_market_api::economics::invoice_payout(&r, u128::MAX, 0, 0, 0, 0, 2_000_000),
        Some(due)
    );
}
