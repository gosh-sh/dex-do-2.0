//! Market G3 and the case "rates" of the test specification: the row, the amount and the reserve,
//! counted here from the text of the rule and compared with the crate.
use tee_market_api::{Decode, Encode, Prices, RateRow, Rates};

/// The price list of a row: input, cached, write_short, write_long, output.
type List = [u64; 5];

fn rates(rows: &[(u32, List)]) -> Rates {
    let row = |&(up_to, [input, cached, write_short, write_long, output]): &(u32, List)| RateRow {
        up_to,
        prices: Prices {
            input,
            cached,
            write_short,
            write_long,
            output,
        },
    };
    Rates::from_chat(rows.iter().map(row).collect())
}

/// The sum of a request in millionths of a base unit at one price list.
fn sum(list: &List, [ordinary, cached, short, long, output]: [u64; 5]) -> u128 {
    [ordinary, cached, short, long, output]
        .iter()
        .zip(list)
        .map(|(n, p)| u128::from(*n) * u128::from(*p))
        .sum()
}

const FIRST: List = [
    5_000_000_000,
    500_000_000,
    6_250_000_000,
    12_500_000_000,
    30_000_000_000,
];
const SECOND: List = [
    10_000_000_000,
    1_000_000_000,
    12_500_000_000,
    25_000_000_000,
    45_000_000_000,
];

#[test]
fn the_example_of_the_canon_pays_a_thousand_tokens_at_the_input_price() {
    let rates = rates(&[(272_000, FIRST), (1_050_000, SECOND)]);
    // 0.09975 SHELL and 3.045 SHELL, with 10^9 base units in one SHELL.
    let paid = rates.amount(12_000, 4_000, 3_000, 4_000, 800);
    assert_eq!(paid, Some(99_750_000));
    assert_eq!(rates.amount(300_000, 0, 0, 0, 1_000), Some(3_045_000_000));
    assert_eq!(rates.reserve(None), Some(45_000_000_000));
}

#[test]
fn the_input_selects_the_row_and_the_other_rows_change_nothing() {
    let lists = [FIRST, SECOND, [7, 3, 9, 1, 2]];
    let limits = [100, 101, 5_000];
    for count in 1..=3 {
        let rows: Vec<_> = (0..count).map(|i| (limits[i], lists[i])).collect();
        let last = limits[count - 1];
        for input in [
            0,
            1,
            99,
            100,
            101,
            102,
            4_999,
            5_000,
            5_001,
            u64::from(u32::MAX),
        ] {
            let expected = (0..count)
                .find(|&i| input <= u64::from(limits[i]))
                .unwrap_or(count - 1);
            let parts = [input - input / 4 * 3, input / 4, input / 4, input / 4, 77];
            let amount = rates(&rows).amount(input, input / 4, input / 4, input / 4, 77);
            assert_eq!(
                amount,
                Some(sum(&lists[expected], parts) / 1_000_000),
                "{input} of {last}"
            );
            for other in (0..count).filter(|&i| i != expected) {
                let mut changed = rows.clone();
                changed[other].1 = [u64::MAX; 5];
                assert_eq!(
                    rates(&changed).amount(input, input / 4, input / 4, input / 4, 77),
                    amount
                );
            }
        }
    }
}

#[test]
fn parts_above_the_input_have_no_amount() {
    let rates = rates(&[(100, FIRST)]);
    assert!(rates.amount(10, 4, 3, 3, 0).is_some());
    for parts in [
        [4, 3, 4],
        [11, 0, 0],
        [0, 11, 0],
        [0, 0, 11],
        [u64::MAX, 1, 0],
    ] {
        assert_eq!(rates.amount(10, parts[0], parts[1], parts[2], 0), None);
    }
}

/// V4: one million tokens at the highest price, irrespective of individual context limits.
fn dearest(rows: &[(u32, List)]) -> u128 {
    rows.iter()
        .flat_map(|(_, prices)| prices)
        .copied()
        .max()
        .unwrap()
        .into()
}

#[test]
fn the_deposit_is_the_highest_token_price() {
    // Prices of about a million, so that one token moves the sum by about one base unit.
    let cheap: List = [3_000_001, 1_000_000, 2_000_000, 3_000_000, 1_000_003];
    let writes: List = [2_000_000, 0, 9_000_007, 4_000_000, 5_000_000];
    let long: List = [2_000_000, 0, 1_000_000, 12_000_011, 6_000_000];
    let output: List = [1_000_000, 0, 1_500_000, 2_000_000, 31_000_013];
    let free: List = [0; 5];
    let lists = [cheap, writes, long, output, free];
    for a in lists {
        for b in lists {
            for c in lists {
                let three = [(7, a), (8, b), (23, c)];
                for rows in [&three[2..], &three[1..], &three[..]] {
                    let limits = (0..=23).map(Some).chain([None]);
                    for max_tokens in limits {
                        assert_eq!(
                            rates(rows).reserve(max_tokens),
                            Some(dearest(rows)),
                            "{rows:?} {max_tokens:?}"
                        );
                    }
                    assert_eq!(rates(rows).reserve(Some(24)), Some(dearest(rows)));
                }
            }
        }
    }
}

/// The reserve of the two rows of the example in G3, with its dearest request beside each number.
#[test]
fn the_reserve_of_the_two_rows_of_the_example() {
    let first: List = [1_000_000, 100_000, 1_250_000, 2_000_000, 4_000_000];
    let second: List = [2_000_000, 200_000, 2_500_000, 4_000_000, 6_000_000];
    let as_written = rates(&[(1_000, first), (3_000, second)]);
    // Input 1,001 and output 1,999; input 2,500 and output 500.
    assert_eq!(as_written.reserve(None), Some(6_000_000));
    assert_eq!(as_written.reserve(Some(500)), Some(6_000_000));
    let exchanged = rates(&[(1_000, second), (3_000, first)]);
    // Input 0 and output 3,000; input 2,600 and output 400.
    assert_eq!(exchanged.reserve(None), Some(6_000_000));
    assert_eq!(exchanged.reserve(Some(400)), Some(6_000_000));
}

#[test]
fn three_rows_with_the_largest_numbers_count_and_travel() {
    let top = [u64::MAX; 5];
    let rows = [(u32::MAX - 2, top), (u32::MAX - 1, top), (u32::MAX, top)];
    let value = rates(&rows);
    let most = u128::from(u32::MAX) * u128::from(u64::MAX);
    assert_eq!(value.reserve(None), Some(u128::from(u64::MAX)));
    let tokens = u64::from(u32::MAX);
    assert_eq!(
        value.amount(tokens, 0, 0, tokens, tokens),
        Some(2 * most / 1_000_000)
    );
    let bytes = value.to_bytes();
    assert_eq!(bytes.len(), 259);
    assert_eq!(Rates::from_bytes(&bytes).unwrap(), value);
}

#[test]
fn the_form_of_the_rates_is_checked() {
    let row = |up_to| (up_to, FIRST);
    for (rows, valid) in [
        (vec![], false),
        (vec![row(1)], true),
        (vec![row(0)], true),
        (vec![row(5), row(6), row(7)], true),
        (vec![row(5), row(5)], false),
        (vec![row(6), row(5)], false),
        (vec![row(5), row(6), row(7), row(8)], true),
        (vec![(5, [10, 10, 0, 0, 0])], true),
        (vec![(5, [10, 11, 99, 99, 99])], false),
        (vec![row(5), (6, [10, 11, 99, 99, 99])], false),
    ] {
        let value = rates(&rows);
        assert_eq!(value.valid(), valid, "{rows:?}");
        assert_eq!(Rates::from_bytes(&value.to_bytes()).is_ok(), valid);
        if !valid {
            assert_eq!(value.amount(1, 0, 0, 0, 1), None);
            assert_eq!(value.reserve(None), None);
        }
    }
}

/// V4: the highest token line determines deposit even when not used in a request.
#[test]
fn the_long_write_can_set_the_reserve_at_each_output_limit() {
    for output in [1_000_000, 5_000_000] {
        for long in [2_000_001, 3_000_000] {
            let r = rates(&[(1000, [2_000_001, 2_000_001, 2_000_001, long, output])]);
            for cap in [None, Some(0), Some(1), Some(1000)] {
                assert_eq!(
                    r.reserve(cap),
                    Some(u128::from(long.max(output))),
                    "{long} {output} {cap:?}"
                );
            }
            assert_eq!(r.reserve(Some(1001)), Some(u128::from(long.max(output))));
        }
    }
}

fn numeric(lines: &[(u8, u8, u8, u32, u64)]) -> Rates {
    Rates {
        text_sha256: <sha2::Sha256 as sha2::Digest>::digest(b"pricing text").into(),
        lines: lines
            .iter()
            .map(
                |&(kind, size, variant, up_to, price)| tee_market_api::RateLine {
                    kind,
                    size,
                    variant,
                    up_to,
                    price,
                },
            )
            .collect(),
    }
}

#[test]
fn v4_all_pricing_methods_and_zero_price_rules() {
    let max = u32::MAX;
    for (kind, expected) in [
        (0, 0),
        (15, 1),
        (17, 2),
        (19, 3),
        (21, 4),
        (22, 5),
        (23, 6),
        (24, 7),
        (25, 7),
    ] {
        let rates = numeric(&[(kind, 0, 0, max, 1)]);
        assert_eq!(rates.method(), Some(expected), "kind {kind}");
    }
    let same_unit = numeric(&[(4, 0, 0, max, 3), (14, 5, 0, max, 1)]);
    assert_eq!(same_unit.method(), Some(0));
    let mixed_result = numeric(&[(4, 0, 0, max, 3), (17, 5, 0, max, 1)]);
    assert_eq!(mixed_result.method(), None);
    assert_eq!(
        numeric(&[(4, 0, 0, max, 0), (17, 5, 0, max, 1)]).method(),
        Some(2)
    );
    assert_eq!(
        numeric(&[(4, 0, 0, max, 0), (17, 5, 0, max, 0)]).method(),
        Some(0)
    );
    assert_eq!(
        numeric(&[(0, 0, 0, max, 1), (16, 0, 0, max, 1), (25, 0, 0, max, 100)]).method(),
        Some(0)
    );
    assert_eq!(
        numeric(&[(0, 0, 0, max, 0), (16, 0, 0, max, 1)]).method(),
        Some(1)
    );
    assert_eq!(
        numeric(&[(18, 5, 0, max, 1), (20, 0, 0, max, 1)]).method(),
        Some(2)
    );
}

#[test]
fn v4_numerical_keys_and_wildcards_are_precise() {
    use tee_market_api::RateKey;
    let valid_keys = (0u8..=26)
        .flat_map(|kind| {
            (0u8..=9).flat_map(move |size| {
                (0u8..=11).map(move |variant| RateKey {
                    kind,
                    size,
                    variant,
                })
            })
        })
        .filter(|k| k.valid())
        .count();
    assert_eq!(valid_keys, 441);
    let max = u32::MAX;
    let rates = numeric(&[
        (17, 0, 0, max, 10),
        (17, 0, 2, max, 20),
        (17, 5, 0, max, 30),
        (17, 5, 1, 100, 40),
        (17, 5, 1, 200, 50),
    ]);
    let find = |size, variant, length| {
        rates
            .find(
                RateKey {
                    kind: 17,
                    size,
                    variant,
                },
                length,
            )
            .map(|(_, l)| l.price)
    };
    assert_eq!(find(5, 1, 100), Some(40));
    assert_eq!(find(5, 1, 101), Some(50));
    assert_eq!(find(5, 1, u64::MAX), Some(50));
    assert_eq!(find(5, 2, 1), Some(30));
    assert_eq!(find(6, 2, 1), Some(20));
    assert_eq!(find(6, 3, 1), Some(10));
    assert!(rates
        .find(
            RateKey {
                kind: 19,
                size: 0,
                variant: 0
            },
            1
        )
        .is_none());
    let fallback = numeric(&[(0, 0, 0, max, 7), (4, 0, 0, max, 9)]);
    assert_eq!(
        fallback
            .find(
                RateKey {
                    kind: 10,
                    size: 0,
                    variant: 0
                },
                4
            )
            .unwrap()
            .1
            .price,
        7
    );
    assert_eq!(
        fallback
            .find(
                RateKey {
                    kind: 14,
                    size: 5,
                    variant: 1
                },
                4
            )
            .unwrap()
            .1
            .price,
        9
    );
    for invalid in [
        (0, 1, 0, max, 1),
        (14, 9, 0, max, 1),
        (15, 6, 0, max, 1),
        (15, 1, 4, max, 1),
        (17, 0, 11, max, 1),
        (26, 0, 0, max, 1),
    ] {
        let rates = numeric(&[invalid]);
        assert!(!rates.valid());
        assert!(Rates::from_bytes(&rates.to_bytes()).is_err());
    }
}

#[test]
fn v4_approved_examples_and_billed_usage_validation() {
    use tee_market_api::{InvoiceRow, LineCount, TokenTotals};
    let row = |usage: &[(u16, u32)]| InvoiceRow {
        n: 1,
        first_token_ms: 10,
        generation_ms: 20,
        status: 1,
        code: 200,
        usage: usage
            .iter()
            .map(|&(line, count)| LineCount { line, count })
            .collect(),
    };
    let max = u32::MAX;
    let chat = numeric(&[
        (0, 0, 0, max, 15_000_000_000),
        (1, 0, 0, max, 1_500_000_000),
        (2, 0, 0, max, 15_000_000_000),
        (3, 0, 0, max, 15_000_000_000),
        (4, 0, 0, max, 60_000_000_000),
    ]);
    assert_eq!(
        row(&[(0, 1000), (1, 200), (4, 800)]).due(&chat),
        Some(63_300_000)
    );
    assert_eq!(chat.reserve(None), Some(60_000_000_000));
    let two = numeric(&[
        (0, 0, 0, 200_000, 2_000_000_000),
        (0, 0, 0, max, 4_000_000_000),
        (1, 0, 0, 200_000, 200_000_000),
        (1, 0, 0, max, 400_000_000),
        (4, 0, 0, 200_000, 12_000_000_000),
        (4, 0, 0, max, 18_000_000_000),
    ]);
    assert_eq!(
        row(&[(1, 200_000), (3, 50_000), (5, 1000)]).due(&two),
        Some(838_000_000)
    );
    assert!(row(&[(0, 200_000), (2, 50_000), (4, 1000)])
        .due(&two)
        .is_none());
    let film = numeric(&[
        (17, 5, 0, max, 280_000_000_000),
        (18, 5, 0, max, 168_000_000_000),
    ]);
    let work = row(&[(0, 8000), (1, 4000)]);
    assert_eq!(work.due(&film), Some(2_912_000_000));
    assert_eq!(
        tee_market_api::economics::commission_for(work.due(&film).unwrap(), 50),
        14_560_000
    );
    assert_eq!(film.reserve(None), Some(0));
    assert_eq!(work.token_totals(&film), Some(TokenTotals::default()));
    let tokens = numeric(&[
        (0, 0, 0, max, 1),
        (1, 0, 0, max, 1),
        (2, 0, 0, max, 1),
        (3, 0, 0, max, 1),
        (4, 0, 0, max, 1),
        (5, 0, 0, max, 1),
        (6, 0, 0, max, 1),
        (7, 0, 0, max, 1),
        (8, 0, 0, max, 1),
        (9, 0, 0, max, 1),
        (10, 0, 0, max, 1),
        (11, 0, 0, max, 1),
        (12, 0, 0, max, 1),
        (13, 0, 0, max, 1),
        (14, 5, 0, max, 1),
        (24, 0, 0, max, 1),
        (25, 0, 0, max, 1),
    ]);
    let all = row(&(0u16..17).map(|i| (i, 10)).collect::<Vec<_>>());
    assert_eq!(
        all.token_totals(&tokens),
        Some(TokenTotals {
            input: 100,
            cached: 40,
            output: 50,
            write_short: 10,
            write_long: 10
        })
    );
    for bad in [
        vec![(0, 0)],
        vec![(0, 1), (0, 2)],
        vec![(2, 1), (0, 1)],
        vec![(17, 1)],
    ] {
        assert!(row(&bad).due(&tokens).is_none(), "{bad:?}");
    }
}

#[test]
fn input_only_media_uses_actual_input_length_for_second_tier() {
    use tee_market_api::{InvoiceRow, LineCount, RateLine};
    // Transcribed audio seconds (20) and characters read aloud (21).
    for (kind, method) in [(20, 3), (21, 4)] {
        let rates = Rates {
            text_sha256: [0; 32],
            lines: vec![
                RateLine {
                    kind,
                    size: 0,
                    variant: 0,
                    up_to: 100,
                    price: 1_000_000,
                },
                RateLine {
                    kind,
                    size: 0,
                    variant: 0,
                    up_to: u32::MAX,
                    price: 2_000_000,
                },
            ],
        };
        assert_eq!(rates.method(), Some(method));
        let row = |line, count| InvoiceRow {
            n: 1,
            first_token_ms: 0,
            generation_ms: 0,
            status: 1,
            code: 200,
            usage: vec![LineCount { line, count }],
        };
        let above = row(1, 150);
        assert_eq!(above.due(&rates), Some(300));
        assert_eq!(above.request_length(&rates), Some(150));
        let below = row(0, 100);
        assert_eq!(below.request_length(&rates), Some(100));
        assert_eq!(below.due(&rates), Some(100));
        assert!(!rates.prepare().unwrap().valid_row(&row(0, 150)));
    }
}

#[test]
fn media_result_line_wins_and_only_same_unit_inputs_supply_fallback() {
    use tee_market_api::{InvoiceRow, LineCount, RateLine};
    let line = |kind, up_to, price| RateLine {
        kind,
        size: 0,
        variant: 0,
        up_to,
        price,
    };
    // Wrong-unit input and free wrong-unit result must not affect audio length.
    let rates = Rates {
        text_sha256: [0; 32],
        lines: vec![
            line(4, u32::MAX, 0),
            line(16, u32::MAX, 1_000_000),
            line(19, 100, 1_000_000),
            line(19, u32::MAX, 2_000_000),
            line(20, 100, 1_000_000),
            line(20, u32::MAX, 2_000_000),
        ],
    };
    assert_eq!(rates.method(), Some(3));
    let row = |usage| InvoiceRow {
        n: 1,
        first_token_ms: 0,
        generation_ms: 0,
        status: 1,
        code: 200,
        usage,
    };
    let count = |line, count| LineCount { line, count };
    let mixed = row(vec![
        count(0, 1000),
        count(1, 1000),
        count(2, 10),
        count(4, 150),
    ]);
    assert_eq!(mixed.request_length(&rates), Some(10));
    assert_eq!(mixed.due(&rates), Some(1160));
    let input_only = row(vec![count(0, 1000), count(1, 1000), count(5, 150)]);
    assert_eq!(input_only.request_length(&rates), Some(150));
    assert_eq!(input_only.due(&rates), Some(1300));
    let unrelated = row(vec![count(0, 1000), count(1, 1000)]);
    assert_eq!(unrelated.request_length(&rates), Some(0));
    // Zero-use lines are forbidden by the signed usage format. Presence, not
    // a zero numerical result, defines the hypothetical raw selection.
    let invalid = row(vec![count(2, 0), count(4, 150)]);
    assert!(!rates.prepare().unwrap().valid_row(&invalid));
    // Presence is independent of price: a free result in the method's
    // unit still chooses the tier for the paid input.
    let free_result = Rates {
        text_sha256: [0; 32],
        lines: vec![
            line(19, u32::MAX, 0),
            line(20, 100, 1_000_000),
            line(20, u32::MAX, 2_000_000),
        ],
    };
    assert_eq!(free_result.method(), Some(3));
    let mixed = row(vec![count(0, 10), count(1, 150)]);
    assert_eq!(mixed.request_length(&free_result), Some(10));
    assert_eq!(mixed.due(&free_result), Some(150));
}
