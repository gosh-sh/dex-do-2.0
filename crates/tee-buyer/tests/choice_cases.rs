//! Market C1, the choice among the offers of a model: the exact shares and orders of the case table
//! (TEE_Miner_Rule_Cases.md, TEE_Market.md 5.9), computed from the rule and not from the program.
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tee_buyer::{choose, digest, fraction, origin, Medians, Offer, OfferId, Sort};
use tee_market_api::Rates;
use tee_miner_provider_api::prices::PriceList as _;

const ENDPOINT: &str = "https://bench.example/v1";
/// A draw within the recovery share of 5 %, and one above it.
const RECOVERY: f64 = 0.0499;
const NO_RECOVERY: f64 = 0.0501;

/// An offer whose comparison price is `price`: the typical request here is one input token.
fn offer(seller: u8, price: u64) -> Offer {
    Offer {
        seller_wallet: [seller; 64],
        miner_pubkey: [0; 32],
        tls_spki_sha256: [0; 32],
        rates: Rates::chat([0; 32], &[(4096, [price, 0, price, price, 0])]),
        provider: ENDPOINT.into(),
        text: vec![],
        ordered: 0,
        signed_at: 1,
        expires_at: 2,
        protected: None,
    }
}

fn id(seller: u8) -> OfferId {
    ([seller; 64], digest(ENDPOINT))
}

fn tuning(min_requests: u64, share: u64) -> Value {
    json!({"pause_threshold":{"min_requests":min_requests,"ratio_percent":200,"margin_points":5},
        "recovery_share_percent":share})
}

/// Failures and requests of a seller's offer in the window.
type Results<'a> = &'a [(u8, usize, usize)];

fn history(results: Results<'_>) -> BTreeMap<OfferId, Vec<bool>> {
    results
        .iter()
        .map(|&(seller, failed, requests)| {
            (id(seller), (0..requests).map(|n| n < failed).collect())
        })
        .collect()
}

/// How often each seller is chosen over an even grid of 36 × 36 values of the two draws after the
/// one for the recovery share.
fn shares(
    offers: &[Offer],
    results: Results<'_>,
    tuning: &Value,
    sort: Option<Sort>,
    medians: &Medians,
    recovery: f64,
) -> BTreeMap<u8, u32> {
    let (offers, history) = (offers.iter().collect::<Vec<_>>(), history(results));
    let mut chosen = BTreeMap::new();
    for cell in 0..36 * 36 {
        let at = |cell: u32| (f64::from(cell) + 0.5) / 36.0;
        let mut draws = [recovery, at(cell / 36), at(cell % 36)].into_iter();
        let draw = || draws.next().unwrap_or(0.0);
        let offer = choose(&offers, &history, tuning, sort, medians, draw).unwrap();
        *chosen.entry(offer.seller_wallet[0]).or_insert(0) += 1;
    }
    chosen
}

fn by_input() -> Medians {
    Medians {
        typical: Some([1, 0, 0, 0, 0]),
        ..Medians::default()
    }
}

/// C1 step 5: free offers alone, of these the highest rank, and an even tie.
#[test]
fn c1_free_offers_of_the_highest_rank_share_every_session_evenly() {
    let offers = [offer(1, 0), offer(2, 0), offer(3, 0), offer(4, 1)];
    let ranks = [(1, 1, 10), (2, 1, 10), (3, 5, 10), (4, 0, 10)];
    let got = shares(
        &offers,
        &ranks,
        &tuning(1000, 5),
        None,
        &by_input(),
        NO_RECOVERY,
    );
    assert_eq!(got, BTreeMap::from([(1, 648), (2, 648)]));
}

/// C1 step 5: an offer is drawn with the weight 1/price², then the highest rank at its price gets
/// the session: 4 : 1 : 1 over a price and two offers at its double.
#[test]
fn c1_a_price_is_drawn_by_its_offers_and_its_highest_rank_gets_the_session() {
    let offers = [offer(1, 7), offer(2, 14), offer(3, 14)];
    let share = |ranks| {
        shares(
            &offers,
            ranks,
            &tuning(1000, 5),
            None,
            &by_input(),
            NO_RECOVERY,
        )
    };
    let got = share(&[(1, 5, 10), (2, 1, 10), (3, 0, 10)]);
    assert_eq!(got, BTreeMap::from([(1, 864), (3, 432)]));
    let got = share(&[(1, 5, 10), (2, 0, 10), (3, 0, 10)]);
    assert_eq!(got, BTreeMap::from([(1, 864), (2, 216), (3, 216)]));
}

/// C1 step 3: a paused offer gets nothing beside the recovery share and nothing at all at a share
/// of 0; once its results have left the window it competes as if it had never been paused.
#[test]
fn c1_a_paused_offer_gets_nothing_beside_the_recovery_share() {
    let offers = [offer(1, 7), offer(2, 14), offer(3, 14)];
    let failing: Results<'_> = &[(1, 10, 10), (2, 0, 10), (3, 0, 10)];
    let share = |results, percent, draw| {
        shares(
            &offers,
            results,
            &tuning(10, percent),
            None,
            &by_input(),
            draw,
        )
    };
    let others = BTreeMap::from([(2, 648), (3, 648)]);
    assert_eq!(share(failing, 5, NO_RECOVERY), others);
    assert_eq!(share(failing, 5, RECOVERY), BTreeMap::from([(1, 1296)]));
    assert_eq!(share(failing, 0, 0.0), others);
    let left = share(&[(2, 0, 10), (3, 0, 10)], 5, NO_RECOVERY);
    assert_eq!(left, BTreeMap::from([(1, 864), (2, 216), (3, 216)]));
}

/// C1 step 3 "Speed": at 200 % an offer is slow from half the median of the other offers that have
/// 10 speeds, or below the minimum speed of the application, which alone counts beside an order.
#[test]
fn c1_an_offer_is_slow_from_half_the_median_or_below_the_minimum_speed() {
    let gets = |own: (u128, u64), minimum, sort, alone: bool| {
        let speeds = [
            (1, own),
            (2, (90, 10)),
            (3, (100, 10)),
            (4, (120, 10)),
            (5, (400, 9)),
        ];
        let speeds =
            speeds.map(|(seller, (speed, count))| (id(seller), (fraction(speed, 1), count)));
        let medians = Medians {
            speeds: speeds.into_iter().collect(),
            minimum,
            ..by_input()
        };
        let offers: Vec<_> = (1..=if alone { 1 } else { 5 })
            .map(|seller| offer(seller, 7))
            .collect();
        let got = sessions(&offers, &[], &tuning(10, 5), sort, &medians, 20, 20);
        got.get(&1).copied().unwrap_or_default()
    };
    // Among 8,000 sessions, a slow seller receives just the 400 recovery
    // sessions, a tied seller one fifth, and a sole candidate every session.
    for (own, minimum, sort, alone, expected) in [
        ((50, 10), None, None, false, 400),
        ((51, 10), None, None, false, 1600),
        ((50, 9), None, None, false, 1600),
        ((59, 10), Some(60), None, false, 400),
        ((60, 10), Some(60), None, false, 1600),
        ((50, 10), None, Some(Sort::Price), false, 1600),
        ((50, 10), Some(60), Some(Sort::Price), false, 400),
        ((50, 10), None, None, true, 8000),
    ] {
        assert_eq!(gets(own, minimum, sort, alone), expected);
    }
}

/// C1 step 6: each order down to its last offer; one without the median comes after those with it.
#[test]
fn c1_each_order_of_the_application_down_to_the_last_offer() {
    let all = [offer(1, 5), offer(2, 3), offer(3, 4), offer(4, 9)];
    let of = |values: &[(u8, u128)]| {
        let entry = |&(seller, value)| (id(seller), (fraction(value, 1), 3));
        values.iter().map(entry).collect::<BTreeMap<_, _>>()
    };
    let medians = Medians {
        speeds: of(&[(1, 30), (2, 40)]),
        first_tokens: of(&[(1, 200), (2, 500), (3, 50)]),
        ..by_input()
    };
    let results = [(1, 0, 3), (2, 1, 1), (3, 0, 1), (4, 2, 2)];
    for (sort, expected) in [
        (Sort::Price, [2, 3, 1, 4]),
        (Sort::Speed, [2, 1, 3, 4]),
        (Sort::Latency, [3, 1, 2, 4]),
    ] {
        let (mut left, mut order) = (all.to_vec(), Vec::new());
        while !left.is_empty() {
            let got = shares(
                &left,
                &results,
                &tuning(10, 5),
                Some(sort),
                &medians,
                NO_RECOVERY,
            );
            assert_eq!(got.len(), 1, "{got:?}");
            let first = *got.keys().next().unwrap();
            left.retain(|offer| offer.seller_wallet[0] != first);
            order.push(first);
        }
        assert_eq!(order, expected);
    }
}

/// C1: the origin of an endpoint is its exact scheme, host and port, never a part of a name.
#[test]
fn c1_an_origin_is_the_exact_host_and_port_of_the_endpoint() {
    for (endpoint, expected) in [
        ("https://api.a.example/v1", "https://api.a.example"),
        ("https://api.a.example/openai", "https://api.a.example"),
        (
            "https://api.a.example:8443/v1",
            "https://api.a.example:8443",
        ),
        ("https://xapi.a.example/v1", "https://xapi.a.example"),
        (
            "https://api.a.example.evil.example/v1",
            "https://api.a.example.evil.example",
        ),
        ("https://evil.example/api.a.example", "https://evil.example"),
    ] {
        assert_eq!(origin(endpoint), Some(expected));
    }
}

/// Integrate the recovery gate apart from the two independent uniform
/// draws for price and ties. Each cell has the same mass.
fn sessions(
    rows: &[Offer],
    results: Results<'_>,
    settings: &Value,
    sort: Option<Sort>,
    stats: &Medians,
    prices: u32,
    ties: u32,
) -> BTreeMap<u8, u32> {
    let book = rows.iter().collect::<Vec<_>>();
    let log = history(results);
    let mid = |i: u32, n: u32| (f64::from(i) + 0.5) / f64::from(n);
    let mut counts = BTreeMap::new();
    for i in 0..prices {
        for j in 0..ties {
            for (gate, mass) in [(RECOVERY, 1), (NO_RECOVERY, 19)] {
                let mut draws = [gate, mid(i, prices), mid(j, ties), mid(i, prices)].into_iter();
                let selected = choose(&book, &log, settings, sort, stats, || {
                    draws.next().unwrap_or_default()
                })
                .unwrap();
                let slot = rows
                    .iter()
                    .position(|row| std::ptr::eq(row, selected))
                    .unwrap()
                    + 1;
                *counts.entry(u8::try_from(slot).unwrap()).or_default() += mass;
            }
        }
    }
    counts
}

#[test]
fn the_replacement_must_be_no_dearer_than_the_offer_drawn() {
    let rates = tuning(10, 5);
    let failures = [(1, 10, 10), (2, 0, 10), (3, 0, 10)];
    for (prices, draws, expected) in [
        ([1, 2, 2], 1, 1),
        ([2, 2, 2], 1, 1),
        ([3, 2, 2], 1, 0),
        ([2, 1, 4], 17, 1),
        ([1, 0, 0], 1, 0),
        ([0, 0, 0], 1, 1),
    ] {
        let rows = [
            offer(1, prices[0]),
            offer(2, prices[1]),
            offer(3, prices[2]),
        ];
        for sort in [None, Some(Sort::Price)] {
            let got = sessions(&rows, &failures, &rates, sort, &by_input(), draws, 2);
            let target = if sort.is_some() && draws == 17 {
                0
            } else {
                expected * 2
            };
            assert_eq!(
                got.get(&1).copied().unwrap_or_default(),
                target,
                "{prices:?}"
            );
            assert_eq!(got.values().sum::<u32>(), draws * 40);
        }
    }
    let rows = [offer(1, 1), offer(2, 2), offer(3, 2)];
    let off = sessions(&rows, &failures, &tuning(10, 0), None, &by_input(), 1, 2);
    assert_eq!(off, BTreeMap::from([(2, 20), (3, 20)]));
    let expired = sessions(&rows, &failures[1..], &rates, None, &by_input(), 6, 2);
    assert_eq!(expired, BTreeMap::from([(1, 160), (2, 40), (3, 40)]));
}

#[test]
fn a_common_recovery_budget_cannot_raise_the_mean_price() {
    let many: Vec<_> = (1..=41)
        .map(|id| offer(id, if id <= 20 { 1 } else { 2 }))
        .collect();
    let bad: Vec<_> = (1..=41)
        .map(|id| (id, if id <= 20 { 10 } else { 0 }, 10))
        .collect();
    let selected = sessions(&many, &bad, &tuning(10, 5), None, &by_input(), 20, 21);
    for i in 1..=41 {
        assert_eq!(selected[&i], if i <= 20 { 21 } else { 380 });
    }
    let mut second = offer(1, 3);
    second.provider = "https://second.example/v1".into();
    let rows = [offer(1, 3), second, offer(3, 1), offer(4, 1)];
    let failures = [(1, 10, 10), (3, 0, 10), (4, 0, 10)];
    for share in [5, 0] {
        let counts = sessions(
            &rows,
            &failures,
            &tuning(10, share),
            None,
            &by_input(),
            19,
            2,
        );
        assert_eq!(
            counts.get(&1).copied().unwrap_or(0),
            if share == 5 { 2 } else { 0 }
        );
        assert_eq!(counts[&2], if share == 5 { 38 } else { 40 });
        assert_eq!(counts[&3], 360);
        assert_eq!(counts[&4], 360);
        let cost: u32 = counts
            .iter()
            .map(|(i, n)| if *i <= 2 { 3 * n } else { *n })
            .sum();
        assert_eq!(cost * 19, 21 * 760);
    }
}

#[test]
fn slow_and_paused_peers_split_only_the_affordable_recovery_draws() {
    let rows = [offer(1, 5), offer(2, 4), offer(3, 5), offer(4, 9)];
    let refs = rows.iter().collect::<Vec<_>>();
    let failures = history(&[(1, 0, 10), (2, 10, 10), (3, 0, 10), (4, 10, 10)]);
    let metrics = Medians {
        minimum: Some(60),
        speeds: BTreeMap::from([(id(3), (fraction(59, 1), 10))]),
        ..by_input()
    };
    let policy = tuning(10, 5);
    let mut counts = [0; 4];
    for i in 0..100_000 {
        let mut draws = [
            (f64::from(i) + 0.5) / 100_000.0,
            0.5,
            if i % 2 == 0 { 0.25 } else { 0.75 },
        ]
        .into_iter();
        let chosen = choose(&refs, &failures, &policy, None, &metrics, || {
            draws.next().unwrap()
        })
        .unwrap();
        counts[usize::from(chosen.seller_wallet[0]) - 1] += 1;
    }
    assert_eq!(counts, [95000, 2500, 2500, 0]);
}

#[test]
fn the_pause_boundaries_and_an_empty_ordinary_pool_are_exact() {
    let offers = [offer(1, 1), offer(2, 2), offer(3, 2), offer(4, 2)];
    for (peers, requests, failures, paused) in [
        ([1, 2, 5], 100, 8, false),
        ([1, 2, 5], 100, 9, true),
        ([5, 5, 10], 100, 19, false),
        ([5, 5, 10], 100, 20, true),
        ([1, 2, 5], 9, 9, false),
        ([1, 2, 5], 10, 10, true),
    ] {
        let log = [
            (1, failures, requests),
            (2, peers[0], 50),
            (3, peers[1], 50),
            (4, peers[2], 50),
        ];
        let chosen = shares(
            &offers,
            &log,
            &tuning(10, 5),
            None,
            &by_input(),
            NO_RECOVERY,
        );
        assert_eq!(!chosen.contains_key(&1), paused);
    }
    let mut policy = tuning(10, 5);
    policy["pause_threshold"]["ratio_percent"] = json!(100);
    policy["pause_threshold"]["margin_points"] = json!(0);
    let tied = sessions(
        &offers[..2],
        &[(1, 5, 10), (2, 5, 10)],
        &policy,
        None,
        &by_input(),
        5,
        1,
    );
    assert_eq!(tied, BTreeMap::from([(1, 80), (2, 20)]));
}

#[test]
fn the_default_request_matches_the_eight_independent_price_references() {
    let a = [100, 10, 125, 200, 400];
    let b = [50, 40, 0, 0, 100];
    let c = [1, 0, 1, 1, 0];
    let zero = [0; 5];
    let unit = u64::MAX;
    for (first, last, total) in [
        (a, None, 2_225_000u128),
        (b, None, 3_700_000),
        (c, None, 8000),
        ([1, 0, 1, 1, 1], None, 9000),
        ([unit; 5], None, 89_000 * u128::from(unit)),
        (a, Some(b), 3_700_000),
        (c, Some(zero), 1),
        (zero, None, 0),
    ] {
        let list = |rows: &[(u32, [u64; 5])]| Rates::chat([0; 32], rows);
        let mut actual = offer(1, 1);
        actual.rates = match last {
            Some(other) => list(&[(50_000, first), (200_000, other)]),
            None => list(&[(50_000, first)]),
        };
        let mut reference = offer(2, 1);
        let prices = if total > u128::from(unit) {
            [unit; 5]
        } else if total == 1 {
            [0, 0, 0, 0, 0]
        } else {
            [0, 0, 0, 0, u64::try_from(total / 1000).unwrap()]
        };
        reference.rates = if total == 1 {
            list(&[(1, [0, 0, 0, 0, 1]), (200_000, prices)])
        } else {
            list(&[(200_000, prices)])
        };
        let fixed = [&actual, &reference];
        let policy = tuning(10, 0);
        let results = BTreeMap::new();
        for draw in [0.25, 0.75] {
            let mut sequence = [NO_RECOVERY, draw].into_iter();
            let got = choose(
                &fixed,
                &results,
                &policy,
                Some(Sort::Price),
                &Medians::default(),
                || sequence.next().unwrap(),
            )
            .unwrap();
            assert_eq!(
                got.seller_wallet[0],
                if draw < 0.5 { 1 } else { 2 },
                "{total}"
            );
        }
    }
}

#[test]
fn failure_rank_of_an_unseen_offer_is_the_exact_midpoint() {
    for (outcomes, expected) in [
        (vec![(1, 1, 10), (2, 1, 4), (3, 1, 2)], fraction(3, 4)),
        (
            vec![(1, 1, 10), (2, 1, 4), (3, 1, 2), (5, 0, 2)],
            fraction(33, 40),
        ),
    ] {
        let log = history(&outcomes);
        let ranks = log
            .values()
            .map(|list| {
                fraction(
                    list.iter().filter(|v| !**v).count() as u128,
                    list.len() as u128,
                )
            })
            .collect::<Vec<_>>();
        let (num, den) = tee_buyer::median(ranks.into_iter()).unwrap();
        assert_eq!(num * expected.1, den * expected.0);
        let rows: Vec<_> = (1..=if outcomes.len() == 3 { 4 } else { 5 })
            .map(|n| offer(n, 1))
            .collect();
        let speeds = rows
            .iter()
            .map(|r| {
                (
                    r.id(),
                    (
                        fraction(
                            if matches!(r.seller_wallet[0], 2 | 4) {
                                2
                            } else {
                                1
                            },
                            1,
                        ),
                        3,
                    ),
                )
            })
            .collect();
        let data = Medians {
            speeds,
            ..by_input()
        };
        let records = rows.iter().collect::<Vec<_>>();
        let mut winners = Vec::new();
        for tie in [0.2, 0.8] {
            let mut draws = [NO_RECOVERY, tie].into_iter();
            let selected = choose(
                &records,
                &log,
                &tuning(1000, 0),
                Some(Sort::Speed),
                &data,
                || draws.next().unwrap(),
            )
            .unwrap();
            winners.push(selected.seller_wallet[0]);
        }
        // D and B tie before E arrives. D alone now outranks B.
        assert_eq!(winners, if outcomes.len() == 3 { [2, 4] } else { [4, 4] });
    }
}

#[test]
fn the_just_failed_route_cannot_take_a_session_during_its_pause() {
    let mut seed = 3517u32;
    let mut draw = || {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        f64::from(seed) / 4294967296.0
    };
    for (free, failed, expected) in [
        (false, false, [16000, 8000, 0, 1000, 0]),
        (true, false, [0, 0, 0, 0, 25000]),
        (false, true, [0, 22222, 0, 2778, 0]),
    ] {
        let mut pool = vec![offer(1, 1), offer(2, 2), offer(3, 2), offer(4, 4)];
        if free {
            pool.push(offer(5, 0));
        }
        let results = history(&[
            (1, usize::from(failed), 10),
            (2, 0, 10),
            (3, 1, 100),
            (4, 0, 10),
        ]);
        let refs = pool.iter().collect::<Vec<_>>();
        let mut totals = [0i32; 5];
        let settings = tuning(10, 0);
        for _ in 0..25000 {
            let row = choose(&refs, &results, &settings, None, &by_input(), &mut draw).unwrap();
            totals[usize::from(row.seller_wallet[0]) - 1] += 1;
        }
        for (actual, target) in totals.into_iter().zip(expected) {
            if target == 0 || target == 25000 {
                assert_eq!(actual, target);
            } else {
                assert!((actual - target).abs() <= 350, "{totals:?}");
            }
        }
    }
}

#[test]
fn explicit_orders_choose_the_least_expensive_fastest_and_first_response() {
    let offers = [offer(1, 1), offer(2, 2), offer(3, 2), offer(4, 4)];
    let log = history(&[(1, 0, 10), (2, 0, 10), (3, 1, 100), (4, 0, 10)]);
    let refs = offers.iter().collect::<Vec<_>>();
    let table = |values: [u128; 4]| {
        values
            .into_iter()
            .enumerate()
            .map(|(i, v)| (offers[i].id(), (fraction(v, 1), 10)))
            .collect()
    };
    let metrics = Medians {
        speeds: table([10, 14, 30, 17]),
        first_tokens: table([90, 65, 41, 20]),
        ..by_input()
    };
    for (sort, expected) in [(Sort::Price, 1), (Sort::Speed, 3), (Sort::Latency, 4)] {
        let winner = choose(&refs, &log, &tuning(10, 0), Some(sort), &metrics, || 0.4).unwrap();
        assert_eq!(winner.id(), id(expected));
    }
}
