//! B §5 and Vote §5: the mining eligibility list gates the Book's mining
//! benchmark and nothing else. Trade, payments and published results run alike
//! whatever the Book knows of the list.
use super::*;
#[cfg(not(feature = "provider-eligibility-prototype"))]
use tee_market_api::EligibilityPage;
use tee_market_api::EligibilityWindow;

const FOREVER: u64 = u64::MAX;

fn window(endpoint: [u8; 32], admitted_epoch: u64, removed_epoch: u64) -> EligibilityWindow {
    EligibilityWindow {
        endpoint,
        admitted_epoch,
        removed_epoch,
    }
}

/// The window of the test endpoint, open since epoch 0.
fn listed_endpoint() -> EligibilityWindow {
    window(sha256(ENDPOINT), 0, FOREVER)
}

/// `c` on `state`, reading the market values and, unless `changes` is `None`,
/// the root's ring with these changes.
fn run(state: &[u8], c: &Call, changes: Option<&[(u64, EligibilityWindow)]>) -> MessageOutput {
    use market_ring::tests::{input_reads, ring_part, with_market_and_eligibility};
    let bytes = match changes {
        Some(changes) => with_market_and_eligibility(state, c, &values(), changes),
        None => {
            let class = tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes());
            let class = u64::from_le_bytes(class[..8].try_into().unwrap());
            let market = encode_event_fields(&[EventField {
                name: "market".into(),
                value: EventValue::Data(market_json(&values())),
            }])
            .unwrap();
            let part = ring_part(class, event::PARAMS_MARKET, params(), &[market]);
            input_reads(state, c, &[(avm(params()), class, part)])
        }
    };
    let out = Book::process_message(decode_message_input(&bytes).unwrap());
    assert_eq!(out.status_code, 0, "{out:?}");
    out
}

/// A fully paid report of 17 fresh, 3 cached and 4 output tokens.
fn report(d: &Deal, n: u64, block: u32, time: u32) -> Call {
    let mut c = full_closed(d, n, 0);
    c.time = time;
    c.seq_no = block;
    c
}

/// The benchmark totals of `n` such reports: 17 x 2 + 3 x 0.5 + 4 x 8 = 67.5
/// SHELL base units are paid as 67 and counted in millionths.
fn work(n: u128) -> HourTotals {
    work_for(n, 67, wallet(SELLER))
}

/// Independent cumulative floors of the actual price allocation of this report.
pub(super) fn work_for(n: u128, amount: u128, seller: Address) -> HourTotals {
    let mut hour = hour_totals(
        17 * n,
        3 * n,
        4 * n,
        0,
        0,
        n as u64,
        amount * 1_000_000 * n,
        if n == 0 {
            SellerClass::Empty
        } else {
            SellerClass::Sole(seller)
        },
    );
    if n > 0 {
        let paid = amount * 1_000_000;
        let ordinary = 34_000_000 * paid / 67_500_000;
        let with_cache = 35_500_000 * paid / 67_500_000;
        hour.keys[0].paid = ordinary * n;
        hour.keys[1].paid = (with_cache - ordinary) * n;
        hour.keys[2].paid = (paid - with_cache) * n;
    }
    hour
}

fn counted(raw: &[u8]) -> HourTotals {
    book(raw).boosts.current
}

/// The Book's sync record: last applied change, stale, the change count of a
/// list being read and its next index.
#[cfg(not(feature = "provider-eligibility-prototype"))]
fn sync(raw: &[u8]) -> Option<(u64, bool, Option<u64>, u32)> {
    book(raw).retained.into_iter().find_map(|r| match r {
        RetainedBookRecord::EligibilitySync {
            seq,
            stale,
            reading,
            next,
        } => Some((seq, stale, reading, next)),
        _ => None,
    })
}

#[cfg(not(feature = "provider-eligibility-prototype"))]
fn page(raw: &[u8], seq: u64, start: u32, more: bool, windows: Vec<EligibilityWindow>) -> Vec<u8> {
    let p = EligibilityPage {
        seq,
        start,
        more,
        windows,
    };
    let root = k1::mining_root(&shared());
    ok(
        raw,
        to(root, method::BOOK_ELIGIBILITY_PAGE, p.to_body(), 0, NOW + 2),
    )
    .0
}

/// All of a Book's state but its knowledge of the list and the benchmark.
fn business(raw: &[u8]) -> BookState {
    let mut b = book(raw);
    b.retained = retained_of(&b);
    b.retained
        .retain(|r| !matches!(r, RetainedBookRecord::MiningEligibility { .. }));
    b.boosts = BookBoosts::default();
    b
}

/// What one accepted trade did, but for the list and the benchmark.
#[derive(Debug, PartialEq)]
struct Traded {
    events: Vec<EventIntent>,
    sent: Vec<OutboundIntent>,
    callbacks: Vec<CallbackIntent>,
    state: BookState,
}

/// One history of trades on `state`: a second seller's sell, an order, two
/// reports of the running deal, a top-up, its end and a withdrawal.
fn history(
    state: &[u8],
    d: &Deal,
    changes: Option<&[(u64, EligibilityWindow)]>,
) -> (Vec<Traded>, Vec<u8>) {
    let mut refusal = ClosedArgs::from_body(&closed_body(d, 2, 0)).unwrap();
    refusal.list.rows[0].status = 4;
    refusal.list.rows[0].usage.clear();
    let ended = EndedArgs {
        handover: true,
        seller_wallet: d.terms.seller.wallet,
    };
    let trades = [
        to(
            wallet(STRANGER),
            method::MARKET_SELL,
            sell(STRANGER, NOW.into()),
            OFFER_DEAL_FEE,
            NOW + 2,
        ),
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 2,
        ),
        report(d, 1, 1, NOW + 2),
        to(
            d.stream,
            method::MARKET_CLOSED,
            refusal.to_body(),
            0,
            NOW + 2,
        ),
        to(
            wallet(BUYER),
            method::MARKET_NEXT,
            next_body(d),
            5_000,
            NOW + 2,
        ),
        to(d.stream, method::MARKET_ENDED, ended.to_body(), 0, NOW + 2),
        to(
            wallet(STRANGER),
            method::MARKET_WITHDRAW,
            Vec::new(),
            0,
            NOW + 2,
        ),
    ];
    let mut raw = state.to_vec();
    let mut traded = Vec::new();
    for c in trades {
        let out = run(&raw, &c, changes);
        raw = testing::applied(&raw, &out);
        traded.push(Traded {
            events: out.event_intents,
            sent: out.outbound_intents,
            callbacks: out.callback_intents,
            state: business(&raw),
        });
    }
    (traded, raw)
}

/// Pairs identical trades with eligibility present and not: every result,
/// payment and record is the same, only the mining benchmark differs.
#[test]
fn trades_and_payments_run_alike_with_and_without_eligibility() {
    let (unlisted, d) = with_deal();
    let present = mining(&unlisted);
    let none: &[(u64, EligibilityWindow)] = &[];
    let (expected, after) = history(&present, &d, Some(none));
    assert_eq!(counted(&after), work(1));
    assert_eq!(expected.len(), 7);

    #[cfg(not(feature = "provider-eligibility-prototype"))]
    {
        // A change the Book never saw makes its records stale.
        let missed = [(2, listed_endpoint())];
        let stale = testing::state(&run(&unlisted, &report(&d, 9, 1, NOW + 1), Some(&missed)));
        assert_eq!(sync(&stale), Some((0, true, None, 0)));
        let half = page(&unlisted, 7, 0, true, vec![listed_endpoint()]);
        assert_eq!(sync(&half), Some((0, false, Some(7), 1)));
        let never = {
            let mut b = book(&present);
            b.retained
                .retain(|r| !matches!(r, RetainedBookRecord::EligibilitySync { .. }));
            encode(&b).0
        };
        for (name, state, changes) in [
            ("endpoint not listed", &unlisted, Some(none)),
            ("records stale", &stale, Some(none)),
            ("list never read", &never, Some(none)),
            ("list half read", &half, Some(none)),
            ("message without the ring read", &present, None),
        ] {
            let (traded, after) = history(state, &d, changes);
            assert_eq!(traded, expected, "{name}");
            assert_eq!(counted(&after), work(0), "{name}");
        }
    }
    #[cfg(feature = "provider-eligibility-prototype")]
    for (name, state, changes) in [
        ("provider not listed", &unlisted, Some(none)),
        ("no native provider read", &present, None),
    ] {
        let (traded, after) = history(state, &d, changes);
        assert_eq!(traded, expected, "{name}");
        assert_eq!(counted(&after), work(0), "{name}");
    }
}

/// Trade between two pages neither moves the reading nor counts; after the
/// last page the same Book counts the next paid request.
#[cfg(not(feature = "provider-eligibility-prototype"))]
#[test]
fn trades_between_two_pages_leave_the_reading_where_it_was() {
    let (s, d) = with_deal();
    let half = page(&s, 7, 0, true, vec![listed_endpoint()]);
    let (_, traded) = history(&half, &d, Some(&[(7, listed_endpoint())]));
    assert_eq!(sync(&traded), Some((0, false, Some(7), 1)));
    assert_eq!(counted(&traded), work(0));
    let read = page(&traded, 7, 1, false, Vec::new());
    assert_eq!(sync(&read), Some((7, false, None, 0)));
    let after = testing::state(&run(&read, &report(&d, 3, 1, NOW + 3), Some(&[])));
    assert_eq!(counted(&after), work(1));
}

/// Pages of two lists never make one: only the pages of the list being read,
/// in their order, complete it.
#[cfg(not(feature = "provider-eligibility-prototype"))]
#[test]
fn pages_of_two_lists_never_complete_one() {
    let (s, d) = with_deal();
    let other = window([9; 32], 0, FOREVER);
    let count = |raw: &[u8]| {
        counted(&testing::state(&run(
            raw,
            &report(&d, 1, 1, NOW + 3),
            Some(&[]),
        )))
    };
    let first = page(&s, 7, 0, true, vec![listed_endpoint()]);
    // The second page of a later list does not continue list 7.
    assert_eq!(page(&first, 8, 1, false, vec![other]), first);
    assert_eq!(count(&first), work(0));
    // A first page starts list 8 anew; the rest of list 7 is then foreign.
    let second = page(&first, 8, 0, true, vec![other]);
    assert_eq!(sync(&second), Some((0, false, Some(8), 1)));
    assert_eq!(page(&second, 7, 1, false, Vec::new()), second);
    let read = page(&second, 8, 1, false, vec![listed_endpoint()]);
    assert_eq!(sync(&read), Some((8, false, None, 0)));
    assert_eq!((count(&second), count(&read)), (work(0), work(1)));
}

/// The ring keeps the last five changes: a Book five behind catches up at its
/// next paid request, one that is six behind has a gap and becomes stale.
#[cfg(not(feature = "provider-eligibility-prototype"))]
#[test]
fn five_missed_changes_are_applied_and_a_sixth_is_a_gap() {
    let (s, d) = with_deal();
    let changes: Vec<_> = (1..=7u8)
        .map(|n| {
            let w = if n == 1 {
                listed_endpoint()
            } else {
                window([n; 32], 0, FOREVER)
            };
            (u64::from(n), w)
        })
        .collect();
    let close = |raw: &[u8], n, ring: &[(u64, EligibilityWindow)]| {
        assert!(ring.len() <= 5);
        testing::state(&run(raw, &report(&d, n, 1, NOW + 2), Some(ring)))
    };
    let five = close(&s, 1, &changes[..5]);
    assert_eq!(sync(&five), Some((5, false, None, 0)));
    assert_eq!(counted(&five), work(1));
    let one = close(&s, 1, &changes[..1]);
    let five_more = close(&one, 2, &changes[1..6]);
    assert_eq!(sync(&five_more), Some((6, false, None, 0)));
    assert_eq!(counted(&five_more), work(2));
    // Six behind: the ring already lost the next change.
    let gap = close(&s, 1, &changes[1..6]);
    assert_eq!(sync(&gap), Some((0, true, None, 0)));
    assert_eq!(counted(&gap), work(0));
    let gap = close(&one, 2, &changes[2..7]);
    assert_eq!(sync(&gap), Some((1, true, None, 0)));
    assert_eq!(counted(&gap), work(1));
}

/// A removal and a missed change end the counting of later work. The deal's
/// requests are still reported, and work counted before stays in the
/// benchmark of the closed hour.
#[cfg(not(feature = "provider-eligibility-prototype"))]
#[test]
fn work_counted_before_a_removal_stays_and_its_deal_goes_on() {
    let (s, d) = with_deal();
    let admitted = [(1, listed_endpoint())];
    let removed = [admitted[0], (2, window(sha256(ENDPOINT), 0, 1_000))];
    let missed = [(3, window([9; 32], 0, FOREVER))];
    let s = testing::state(&run(&s, &report(&d, 1, 1, NOW + 1), Some(&admitted)));
    assert_eq!(counted(&s), work(1));
    // The removal takes effect with the first block of its epoch.
    let last = testing::state(&run(&s, &report(&d, 2, 999, NOW + 2), Some(&removed)));
    assert_eq!(counted(&last), work(2));
    for ring in [&removed[..], &missed[..]] {
        let out = run(&s, &report(&d, 2, 1_000, NOW + 2), Some(ring));
        let [e, rows] = out.event_intents.as_slice() else {
            panic!("result and rows")
        };
        assert_eq!(rows.event_name, "tee.request.rows");
        assert_eq!(e.event_name, "tee.request.closed");
        assert_eq!(testing::field(e, "amount"), Some(67));
        let after = testing::state(&out);
        assert_eq!(counted(&after), work(1));
        let hour = testing::state(&run(&after, &receive(0, 3_600), Some(&[])));
        let boosts = book(&hour).boosts;
        assert_eq!((boosts.snapshot, boosts.current), (work(1), work(0)));
    }
}

/// M #15: every deal of this Book names its provider, so a report without one has not the form of
/// a report. The same report with it is published and counted.
#[test]
fn a_report_without_a_provider_is_refused() {
    let (s, d) = with_deal();
    let s = mining(&s);
    let current = report(&d, 1, 1, NOW + 2);
    let mut without = current.clone();
    let raw = tee_market_api::codec::body_bytes(&current.body).unwrap();
    without.body = common::abi_bytes(&raw[..raw.len() - 32]);
    assert_eq!(refused(&s, without), status::MALFORMED);
    let with = testing::state(&run(&s, &current, Some(&[])));
    assert_eq!(counted(&with), work(1));
}

/// The raw 80-byte records behind the offers of a Book without failed deploys, by their tag.
#[cfg(not(feature = "provider-eligibility-prototype"))]
fn tags(raw: &[u8]) -> Vec<u8> {
    let b = book(raw);
    assert!(b.failed.0.is_empty());
    let start =
        1 + tee_market_api::book::HEADER_LEN + b.offers.len() * tee_market_api::book::OFFER_LEN;
    let (records, rest) = raw[start..].as_chunks::<80>();
    assert!(rest.is_empty());
    records.iter().map(|r| r[0]).collect()
}

/// B §5: during and after the reading of a list the Book holds one sync record, of tag 14, and a
/// record of tag 13 for each listed endpoint.
#[cfg(not(feature = "provider-eligibility-prototype"))]
#[test]
fn a_book_keeps_exactly_one_sync_record_of_tag_14() {
    let other = window([9; 32], 0, FOREVER);
    let listed = listed();
    let reading = page(&listed, 7, 0, true, vec![listed_endpoint()]);
    let read = page(&reading, 7, 1, false, vec![other]);
    for (state, endpoints) in [(&listed, 0), (&reading, 1), (&read, 2)] {
        let mut expected = vec![13; endpoints];
        expected.push(14);
        let mut found = tags(state);
        found.sort_unstable();
        assert_eq!(found, expected);
    }
}

/// B §5: the first page of a list drops what the Book held before: an endpoint that the new list
/// no longer names counts no more.
#[cfg(not(feature = "provider-eligibility-prototype"))]
#[test]
fn a_new_list_forgets_the_endpoints_of_the_old_one() {
    let (s, d) = with_deal();
    let count = |raw: &[u8]| {
        let out = run(raw, &report(&d, 1, 1, NOW + 3), Some(&[]));
        counted(&testing::state(&out))
    };
    let held = page(&s, 7, 0, false, vec![listed_endpoint()]);
    assert_eq!(count(&held), work(1));
    let other = window([9; 32], 0, FOREVER);
    let renewed = page(&held, 8, 0, false, vec![other]);
    let endpoints: Vec<_> = book(&renewed)
        .retained
        .into_iter()
        .filter_map(|r| match r {
            RetainedBookRecord::MiningEligibility { endpoint, .. } => Some(endpoint),
            _ => None,
        })
        .collect();
    assert_eq!(endpoints, [[9; 32]]);
    assert_eq!(count(&renewed), work(0));
}

#[test]
fn the_wrong_eligibility_account_cannot_count_a_completed_payment() {
    let (unlisted, deal) = with_deal();
    let state = mining(&unlisted);
    let invoice = report(&deal, 9, 1, NOW + 1);
    let correct = market_ring::tests::with_market_and_eligibility(&state, &invoice, &values(), &[]);
    let normal = Book::process_message(decode_message_input(&correct).unwrap());
    assert_eq!(normal.status_code, 0);
    assert_eq!(counted(&testing::state(&normal)), work(1));
    let root = k1::mining_root(&common::testing::shared());
    #[cfg(feature = "provider-eligibility-prototype")]
    let root = k1::provider_eligibility(
        &root,
        &tee_market_api::provider_admission::PROVIDER_ELIGIBILITY_PACKAGE,
        &sha256(ENDPOINT),
    );
    let mut foreign = correct;
    let positions = foreign
        .windows(64)
        .enumerate()
        .filter_map(|(offset, bytes)| (bytes == root.0).then_some(offset))
        .collect::<Vec<_>>();
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    assert_eq!(positions.len(), 1);
    #[cfg(feature = "provider-eligibility-prototype")]
    assert_eq!(positions.len(), 2);
    foreign[positions[0] + 63] ^= 1;
    let out = Book::process_message(decode_message_input(&foreign).unwrap());
    assert_eq!(out.status_code, 0);
    assert!(out
        .event_intents
        .iter()
        .any(|e| e.event_name == event::REQUEST_CLOSED));
    let after = testing::state(&out);
    assert_eq!(counted(&after), counted(&state));
    assert_eq!(business(&after), business(&testing::state(&normal)));
}

#[test]
fn the_first_write_after_three_silent_hours_closes_the_paid_hour_and_two_empty_ones_once() {
    let (state, d) = with_deal();
    let posted = |n, amount| {
        let mut call = report(&d, n, 10, NOW + 2);
        let mut args = ClosedArgs::from_body(&call.body).unwrap();
        args.list.rows[0].status = 6;
        args.amount = amount;
        call.body = args.to_body();
        testing::state(&run(&state, &call, Some(&[(1, listed_endpoint())])))
    };
    let mut args = ClosedArgs::from_body(&report(&d, 1, 10, NOW + 1).body).unwrap();
    args.amount = 0;
    let mut none = report(&d, 1, 10, NOW + 1);
    none.body = args.to_body();
    let no_work = testing::state(&run(&state, &none, Some(&[(1, listed_endpoint())])));
    assert_eq!(book(&no_work).boosts.first_paid, None);
    for amount in [41u128, 67] {
        let paid = posted(2, amount);
        let hour = book(&paid).boosts;
        assert_eq!(hour.first_paid, Some(0));
        let totals = work_for(1, amount, wallet(SELLER));
        assert_eq!(hour.current, totals);
        assert_eq!(hour.snapshot, HourTotals::default());
        let next = ok(&paid, receive(0, 3 * 3600 + 5)).0;
        let done = book(&next).boosts;
        assert_eq!(done.hour, 3);
        assert_eq!(done.snapshot, totals);
        assert_eq!(done.current, HourTotals::default());
        let repeated = ok(&next, receive(0, 3 * 3600 + 6)).0;
        assert_eq!(book(&repeated).boosts, done);
        let f = chat_prices(&d.terms.seller.rates, 0);
        let charge = 17 * u128::from(f.input) + 3 * u128::from(f.cached) + 4 * u128::from(f.output);
        assert_eq!(
            eligible(&done, &d.terms.seller.rates),
            2 * charge < 3 * totals.k
        );
    }
}

#[cfg(not(feature = "provider-eligibility-prototype"))]
#[test]
fn a_sale_an_order_and_a_paid_close_apply_the_two_changes_that_a_refusal_skips() {
    let (s, d) = with_deal();
    let s = page(&s, 4, 0, false, vec![listed_endpoint()]);
    let endpoint = [0x82; 32];
    let changes = [
        (5, window(endpoint, 2000, FOREVER)),
        (6, window(endpoint, 2000, 6000)),
    ];
    let mut unpaid = ClosedArgs::from_body(&closed_body(&d, 2, 0)).unwrap();
    unpaid.list.rows[0].status = 4;
    unpaid.list.rows[0].usage.clear();
    let cases = [
        to(
            wallet(STRANGER),
            method::MARKET_SELL,
            sell(STRANGER, NOW.into()),
            OFFER_DEAL_FEE,
            NOW + 2,
        ),
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 2,
        ),
        report(&d, 1, 4010, NOW + 2),
        to(
            d.stream,
            method::MARKET_CLOSED,
            unpaid.to_body(),
            0,
            NOW + 2,
        ),
    ];
    for (n, mut call) in cases.into_iter().enumerate() {
        call.seq_no = 4010;
        let changes = Some(changes.as_slice());
        let after = testing::applied(&s, &run(&s, &call, changes));
        assert_eq!(
            sync(&after),
            Some((if n == 3 { 4 } else { 6 }, false, None, 0)),
            "case {n}"
        );
        assert_eq!(book(&after).retained.iter().any(|rec|matches!(rec,RetainedBookRecord::MiningEligibility{endpoint:id,admitted_epoch:2000,removed_epoch:6000} if *id==endpoint)),n!=3);
    }
}

#[cfg(not(feature = "provider-eligibility-prototype"))]
#[test]
fn only_the_second_paid_report_enters_the_benchmark_after_an_empty_snapshot() {
    let (s, d) = with_deal();
    let empty = page(&s, 0, 0, false, vec![]);
    let out = run(&empty, &report(&d, 1, 1, NOW + 1), Some(&[]));
    let first = testing::applied(&empty, &out);
    assert_eq!(counted(&first), work(0));
    assert_eq!(testing::field(&out.event_intents[0], "amount"), Some(67));
    let listed = page(&first, 1, 0, false, vec![listed_endpoint()]);
    let out = run(&listed, &report(&d, 2, 2, NOW + 3), Some(&[]));
    let second = testing::applied(&listed, &out);
    assert_eq!(counted(&second), work(1));
    assert_eq!(testing::field(&out.event_intents[0], "amount"), Some(67));
}

#[cfg(not(feature = "provider-eligibility-prototype"))]
#[test]
fn sync_pays_one_route_and_only_the_remainder_goes_to_the_exact_list() {
    use tee_market_api::{EligibilityList, BOOK_ELIGIBILITY_PAGE_FUNDING, ROOT_ELIGIBILITY_FUEL};
    let (s, _) = with_deal();
    let funding = tee_market_api::book_call_funding(method::BOOK_ELIGIBILITY_SYNC);
    let least = funding + BOOK_ELIGIBILITY_PAGE_FUNDING;
    for paid in [
        least - 1,
        least,
        least + 1,
        least + BOOK_ELIGIBILITY_PAGE_FUNDING,
        funding
            + BOOK_ELIGIBILITY_PAGE_FUNDING * (tee_market_api::MAX_ELIGIBILITY_PAGES as u128 + 1),
    ] {
        let mut c = to(
            wallet(STRANGER),
            method::BOOK_ELIGIBILITY_SYNC,
            Vec::new(),
            0,
            NOW,
        );
        c.value = vec![(SHELL_CURRENCY_ID, paid)];
        c.balance = c.value.clone();
        if tee_market_api::eligibility_prepaid_pages(paid - funding).is_none() {
            assert_eq!(refused(&s, c), 1007);
            continue;
        }
        let (_, out) = ok(&s, c);
        let [m] = out.outbound_intents.as_slice() else {
            panic!("one list request")
        };
        assert_eq!(
            (m.destination, m.method_id),
            (
                avm(k1::mining_root(&shared())),
                method::ROOT_ELIGIBILITY_LIST
            )
        );
        assert_eq!(m.extra, shell(paid - funding));
        assert_eq!(m.fuel_fee_shells, ROOT_ELIGIBILITY_FUEL);
        let sent = EligibilityList::from_body(&m.body).unwrap();
        let init = book(&s).init;
        assert_eq!(sent.model_hash, init.model_hash);
        assert_eq!(sent.model_name, init.model_name);
        assert_eq!(sent.flags, init.flags);
    }
}

/// Fresh local binary provider feature: only the authorized current native
/// event affects the benchmark. Trade and emitted reports remain identical.
#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn fresh_binary_admission_gates_only_benchmark_and_never_replicates_list() {
    use market_ring::tests::{input_reads, ring_part};
    use tee_market_api::{
        provider_admission::PROVIDER_ELIGIBILITY_PACKAGE,
        provider_admission::{Admission, EVENT_CLASS, EVENT_NAME, FIELD_NAME},
    };
    let (state, deal) = with_deal();
    let mut fresh = book(&state);
    fresh.retained.retain(|r| {
        !matches!(
            r,
            RetainedBookRecord::MiningEligibility { .. }
                | RetainedBookRecord::EligibilitySync { .. }
        )
    });
    let state = encode(&fresh).0;
    let provider = sha256(ENDPOINT);
    let root = k1::mining_root(&fresh.init.shared);
    let authority = k1::provider_eligibility(&root, &PROVIDER_ELIGIBILITY_PACKAGE, &provider);
    let now = 32 * 86_400;
    let c = report(&deal, 1, 1000, now);
    let market_class = u64::from_le_bytes(
        tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes())[..8]
            .try_into()
            .unwrap(),
    );
    let market = ring_part(
        market_class,
        event::PARAMS_MARKET,
        params(),
        &[common::event_fields(&[(
            "market",
            EventValue::Data(market_json(&values())),
        )])],
    );
    let row = |revision: u64, time: u32, admitted: bool, provider: [u8; 32]| {
        (
            time,
            common::event_fields(&[(
                FIELD_NAME,
                EventValue::Data(
                    Admission {
                        provider,
                        revision,
                        admitted,
                    }
                    .to_bytes(),
                ),
            )]),
        )
    };
    let ring = |topic: Address, events: &[(u32, Vec<u8>)]| {
        let mut part = vec![0, 0, events.len() as u8, 0];
        for (i, (time, fields)) in events.iter().enumerate() {
            part.extend_from_slice(&[0x41; 32]);
            (100u64 + i as u64).encode(&mut part);
            time.encode(&mut part);
            (i as u32).encode(&mut part);
            EVENT_CLASS.encode(&mut part);
            (EVENT_NAME.len() as u16).encode(&mut part);
            1u16.encode(&mut part);
            (fields.len() as u32).encode(&mut part);
            part.extend_from_slice(EVENT_NAME.as_bytes());
            64u16.encode(&mut part);
            topic.encode(&mut part);
            part.extend_from_slice(fields);
        }
        part
    };
    let run = |source: Address, topic: Address, events: Option<Vec<(u32, Vec<u8>)>>| {
        let mut reads = vec![(avm(params()), market_class, market.clone())];
        if let Some(events) = events {
            reads.push((avm(source), EVENT_CLASS, ring(topic, &events)))
        }
        Book::process_message(decode_message_input(&input_reads(&state, &c, &reads)).unwrap())
    };
    // A real canonical description from 31 days earlier is still current.
    let old = row(1, 86_400, true, provider);
    let baseline = run(authority, authority, Some(vec![old.clone()]));
    assert_eq!(baseline.status_code, 0);
    let after = testing::state(&baseline);
    assert_eq!(counted(&after), work(1));
    let before = business(&after);
    for (name, source, topic, events, eligible) in [
        (
            "open old",
            authority,
            authority,
            Some(vec![old.clone()]),
            true,
        ),
        (
            "retained suffix",
            authority,
            authority,
            Some(vec![row(7, 86_400, true, provider)]),
            true,
        ),
        (
            "readmission",
            authority,
            authority,
            Some(vec![
                old.clone(),
                row(2, 90_000, false, provider),
                row(3, 90_000, true, provider),
            ]),
            true,
        ),
        (
            "removed indefinitely",
            authority,
            authority,
            Some(vec![old.clone(), row(2, 90_000, false, provider)]),
            false,
        ),
        ("missing declaration", authority, authority, None, false),
        (
            "empty native ring",
            authority,
            authority,
            Some(vec![]),
            false,
        ),
        (
            "wrong source",
            Address::new(authority.dapp_id(), [0x42; 32]),
            authority,
            Some(vec![old.clone()]),
            false,
        ),
        (
            "wrong topic",
            authority,
            root,
            Some(vec![old.clone()]),
            false,
        ),
        (
            "wrong provider",
            authority,
            authority,
            Some(vec![row(1, 86_400, true, [0x45; 32])]),
            false,
        ),
        (
            "future event",
            authority,
            authority,
            Some(vec![row(1, now + 1, true, provider)]),
            false,
        ),
        (
            "gapped history",
            authority,
            authority,
            Some(vec![old.clone(), row(3, 90_000, true, provider)]),
            false,
        ),
        (
            "nonalternating ordinal",
            authority,
            authority,
            Some(vec![old.clone(), row(2, 90_000, true, provider)]),
            false,
        ),
    ] {
        let out = run(source, topic, events);
        assert_eq!(out.status_code, 0, "{name}");
        let after = testing::state(&out);
        assert_eq!(counted(&after), work(u128::from(eligible)), "{name}");
        assert_eq!(business(&after), before, "{name}");
        assert_eq!(out.event_intents, baseline.event_intents, "{name}");
        assert_eq!(out.outbound_intents, baseline.outbound_intents, "{name}");
        assert_eq!(out.callback_intents, baseline.callback_intents, "{name}");
        assert!(
            !book(&after).retained.iter().any(|r| matches!(
                r,
                RetainedBookRecord::MiningEligibility { .. }
                    | RetainedBookRecord::EligibilitySync { .. }
            )),
            "{name}"
        );
    }
    // A legacy full-list record in a carried test state cannot be a fallback
    // proof. Old data stays untouched; this feature is not a migration.
    let old_state = mining(&state);
    let no_read = Book::process_message(
        decode_message_input(&input_reads(
            &old_state,
            &c,
            &[(avm(params()), market_class, market)],
        ))
        .unwrap(),
    );
    assert_eq!(no_read.status_code, 0);
    let after = testing::state(&no_read);
    assert_eq!(counted(&after), work(0));
    assert!(book(&after)
        .retained
        .iter()
        .any(|r| matches!(r, RetainedBookRecord::MiningEligibility { .. })));

    let page = tee_market_api::EligibilityPage {
        seq: 1,
        start: 0,
        more: false,
        windows: vec![listed_endpoint()],
    };
    for (sender, method, body, expected) in [
        (
            root,
            method::BOOK_ELIGIBILITY_PAGE,
            page.to_body(),
            status::NOT_READY,
        ),
        (
            wallet(STRANGER),
            method::BOOK_ELIGIBILITY_PAGE,
            page.to_body(),
            status::UNAUTHORIZED,
        ),
        (
            wallet(STRANGER),
            method::BOOK_ELIGIBILITY_SYNC,
            Vec::new(),
            status::NOT_READY,
        ),
    ] {
        let out = call(&state, to(sender, method, body, 0, NOW));
        assert_eq!(out.status_code, expected);
        assert!(
            out.state_update.is_none()
                && out.outbound_intents.is_empty()
                && out.event_intents.is_empty()
        );
    }
}
