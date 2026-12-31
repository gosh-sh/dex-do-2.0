//! B6 list accounting: row-by-row G3 settlement, historical eligibility and one publication.
use super::*;

fn rows(count: usize) -> InvoiceList {
    InvoiceList {
        rows: (0..count)
            .map(|n| {
                InvoiceRow::chat(
                    n as u64 + 1,
                    100,
                    100,
                    0,
                    0,
                    0,
                    10,
                    20,
                    if n % 2 == 0 { 1 } else { 6 },
                    200,
                )
            })
            .collect(),
    }
}

fn batch_report(d: &Deal, list: InvoiceList) -> ClosedArgs {
    let rates = d.terms.seller.rates.clone();
    let amount = list.rows.iter().map(|r| r.due(&rates).unwrap()).sum();
    ClosedArgs {
        report_hash: sha256(&list.to_bytes()),
        amount,
        commission_bp: d.terms.commission_bp,
        list,
        seller_wallet: d.terms.seller.wallet,
        rates,
        provider_id: sha256(&d.terms.seller.provider),
    }
}

fn report_call(d: &Deal, report: &ClosedArgs, commission: u128, time: u32) -> Call {
    let mut c = to(
        d.stream,
        method::MARKET_CLOSED,
        report.to_body(),
        commission,
        time,
    );
    c.balance = vec![(2, 1_000_000_000_000)];
    c
}

fn covered_mining() -> (Vec<u8>, Deal) {
    let (s, d) = covered_deal();
    let s = mining(&x7_snapshot(&s, SellerClass::Multiple));
    let (s, _) = ok(&s, receive(0, X7_AT));
    (s, d)
}

fn aggregate_event(out: &MessageOutput, report: &ClosedArgs, commission: u128) {
    let events: Vec<_> = out
        .event_intents
        .iter()
        .filter(|e| e.event_name == event::REQUEST_CLOSED)
        .collect();
    let [e] = events.as_slice() else {
        panic!("one B6 report event")
    };
    let payload: Vec<u8> = report
        .list
        .rows
        .iter()
        .flat_map(|row| row.to_bytes())
        .collect();
    let rows = testing::joined_numbered(&out.event_intents, "tee.request.rows", "rows");
    assert_eq!(rows, payload);
    let chunks: Vec<_> = out
        .event_intents
        .iter()
        .filter(|e| e.event_name == "tee.request.rows")
        .collect();
    assert!(chunks.iter().all(|chunk| testing::event_size(chunk) <= 500));
    assert_eq!(testing::event_size(e), 333);
    assert_eq!(testing::field(e, "amount"), Some(report.amount));
    assert_eq!(testing::field(e, "commission"), Some(commission));
    assert_eq!(
        testing::field(e, "count"),
        Some(report.list.rows.len() as u128)
    );
    assert_eq!(
        testing::fields(e)
            .into_iter()
            .find(|f| f.0 == "report_hash")
            .unwrap()
            .1,
        report.report_hash
    );
}

#[test]
fn batch_invoice_book_fully_funded_lists_match_singletons_in_one_hour() {
    let (s, d) = covered_mining();
    let snapshot = book(&s).boosts.snapshot;
    for count in [1, 17, 64, 256, 512, 1024] {
        let list = rows(count);
        let report = batch_report(&d, list.clone());
        let n = count as u128;
        assert_eq!(report.amount, 1000 * n);
        let commission = 5 * n;
        let (after, out) = ok(&s, report_call(&d, &report, commission, X7_AT));
        aggregate_event(&out, &report, commission);
        assert_eq!(referral_amount(&out), [n]); // sum floor(5 * 2500 / 10000), NOT floor(5*n/4)
        assert_eq!(out.outbound_intents.len(), 2); // one B10 and one B9
        assert_eq!(book(&after).fund_next, (book(&s).fund_next + 1) % SHARED);
        let b = book(&after).boosts;
        let mut expected = hour_totals(
            100 * n,
            0,
            100 * n,
            0,
            0,
            count as u64,
            1_000_000_000 * n,
            SellerClass::Sole(d.terms.seller.wallet),
        );
        expected.keys[0].paid = 200_000_000 * n;
        expected.keys[1].paid = 800_000_000 * n;
        assert_eq!(b.current, expected);
        assert_eq!(b.snapshot, snapshot);
        // Same rows, same prior snapshot, ample actual balance. Different B10
        // count is intentional, so compare only benchmark/referral economics.
        let mut singles = s.clone();
        let mut entitlement = 0;
        for row in list.rows {
            let one = batch_report(&d, InvoiceList { rows: vec![row] });
            let (next, out) = ok(&singles, report_call(&d, &one, 5, X7_AT));
            entitlement += referral_amount(&out).into_iter().sum::<u128>();
            singles = next;
        }
        assert_eq!(book(&singles).boosts, b);
        assert_eq!(entitlement, n);
    }
}

#[test]
fn batch_invoice_book_partial_zero_refusals_and_hour_boundary() {
    let (s, d) = covered_mining();
    let mut list = rows(5);
    // Signed order includes an intervening refusal, which never consumes funds.
    list.rows[1].status = 3;
    list.rows[1].usage.clear();
    let mut report = batch_report(&d, list);
    report.amount = 2_500;
    let (after, out) = ok(&s, report_call(&d, &report, 12, X7_AT));
    assert_eq!(referral_amount(&out), [2]); // full 2 rows, capped third, zero fourth
    aggregate_event(&out, &report, 12);
    let b = book(&after).boosts;
    assert_eq!(
        (
            b.current.n,
            b.current.k,
            count_of(&b.current, 0),
            count_of(&b.current, 4)
        ),
        (3, 2_500_000_000, 300, 300)
    );
    report.amount = 0;
    for row in &mut report.list.rows {
        row.n += 5;
    }
    report.report_hash = sha256(&report.list.to_bytes());
    let (zero, out) = ok(&after, report_call(&d, &report, 0, X7_AT + 1));
    aggregate_event(&out, &report, 0);
    assert!(referral_amount(&out).is_empty());
    assert_eq!(book(&zero).boosts, b);
    // The next hour relies on the preceding closed-hour snapshot, not the
    // newly added rows. Use a valid new report once. Same seller only -> no referral.
    let next_time = 4 * 3600 + 1;
    let mut next_rows = rows(17);
    for row in &mut next_rows.rows {
        row.n += 10;
    }
    report = batch_report(&d, next_rows);
    let (next, out) = ok(&zero, report_call(&d, &report, 85, next_time));
    assert_eq!(book(&next).boosts.snapshot, b.current);
    assert_eq!(book(&next).boosts.current.n, 17);
    assert!(referral_amount(&out).is_empty());
    aggregate_event(&out, &report, 85);
}

#[test]
fn batch_invoice_book_g3_reserve_capped_answer_counts_but_earns_no_referral() {
    let (s, d) = covered_mining();
    let mut list = rows(1);
    set_chat_row(
        &mut list.rows[0],
        &d.terms.seller.rates,
        100,
        2_000_000,
        0,
        0,
        0,
    );
    let mut report = batch_report(&d, list);
    report.amount = report.rates.reserve(None).unwrap();
    let _r = &report.list.rows[0];
    assert!(report.rates.amount(100, 0, 0, 0, 2_000_000).unwrap() > report.amount);
    assert_eq!(report.amount, report.rates.reserve(None).unwrap());
    let commission = economics::commission_for(report.amount, report.commission_bp);
    let (next, out) = ok(&s, report_call(&d, &report, commission, X7_AT));
    aggregate_event(&out, &report, commission);
    assert!(referral_amount(&out).is_empty());
    assert_eq!(book(&next).boosts.current.n, 1);
    assert_eq!(book(&next).boosts.current.k, report.amount * 1_000_000);
}

#[test]
fn batch_invoice_book_oversized_totals_are_refused_without_effect() {
    let (s, d) = covered_mining();
    let report = batch_report(&d, rows(17));
    assert_eq!(
        refused(&s, report_call(&d, &report, 86, X7_AT)),
        status::MALFORMED
    );
    let mut excessive = report.clone();
    excessive.amount += 1;
    assert_eq!(
        refused(&s, report_call(&d, &excessive, 85, X7_AT)),
        status::MALFORMED
    );
}

#[test]
fn batch_invoice_book_sdk_vectors() {
    use std::io::Write;
    let (small, deal) = covered_mining();
    // Legal near-ceiling state: cover/eligibility records plus existing maximum
    // offer footprint and authenticated historical failed-deploy liabilities.
    let mut b = book(&small);
    // Use B1's actual lifetime and authentic payload at the report time.
    // The full_book helper uses an earlier eligibility snapshot.
    let (active, _) = ok(
        &ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell_with_slots(SELLER, X7_AT.into(), 2),
            2 * OFFER_DEAL_FEE,
            X7_AT,
        ),
    );
    let template = book(&active).offers.remove(0);
    b.offers = (0..FULL_OFFERS)
        .map(|n| {
            let mut args = SellArgs::from_body(&sell_with_slots(SELLER, X7_AT.into(), 2)).unwrap();
            args.wallet_pubkey = [0x91; 32];
            args.wallet_pubkey[..4].copy_from_slice(&(n as u32).to_le_bytes());
            sign_sell_args(&mut args, &miner(SELLER));
            let mut offer = template.clone();
            offer.seller_wallet = k1::wallet(&shared(), &args.wallet_pubkey);
            offer.wallet_pubkey = args.wallet_pubkey;
            offer.offer_sig = args.offer_sig;
            offer
        })
        .collect();
    b.offers.sort_unstable_by_key(|o| o.seller_wallet.0);
    let room = MAX_STATE.checked_sub(encode(&b).0.len()).unwrap() / 80;
    let first = b.order_counter + 1;
    b.order_counter += room as u64;
    b.failed = FailedDeploys(
        (first..=b.order_counter)
            .map(|counter| FailedDeploy {
                stream: k1::stream(&me(), &stream_code().package_id, counter, &deal.terms),
                amount: 9,
            })
            .collect(),
    );
    let large = encode(&b).0;
    assert!(large.len() <= MAX_STATE && large.len() + 80 > MAX_STATE);
    assert_eq!(book(&large), b);
    let mut vectors =
        std::env::var_os("MARKET_BOOK_BATCH_VECTORS").map(|p| std::fs::File::create(p).unwrap());
    for (name, state) in [("small", small), ("ceiling", large)] {
        for count in [1, 17, 64, 256, 512, 1024] {
            let report = batch_report(&deal, rows(count));
            let commission = count as u128 * 5;
            let mut c = report_call(&deal, &report, commission, X7_AT + 1);
            let owed = State::open(&state).unwrap().liabilities;
            c.balance[0].1 = owed + 1_000_000_000_000;
            c.mode = if name == "ceiling" {
                StateOutputMode::DataPatchList
            } else {
                StateOutputMode::FullReplace
            };
            let raw = market_input(&state, &c);
            let out = Book::process_message(decode_message_input(&raw).unwrap());
            assert_eq!(out.status_code, 0);
            aggregate_event(&out, &report, commission);
            assert_eq!(referral_amount(&out), [count as u128]);
            assert_eq!(out.outbound_intents.len(), 2);
            if name == "ceiling" {
                within_runtime_caps(&out);
            }
            let after = testing::applied(&state, &out);
            assert_eq!(book(&after).boosts.current.n, count as u64);
            if let Some(file) = &mut vectors {
                let hex =
                    |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
                writeln!(file,"{{\"name\":\"{name}-{count}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1031000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"1031\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}",hex(&raw),hex(&encode_message_output(&out).unwrap())).unwrap();
            }
        }
    }
}

#[test]
fn b7_cleanup_after_maximum_report_resource_vector() {
    use std::io::Write;
    let (small, deal) = covered_mining();
    let mut b = book(&small);
    let template = book(&full_book(NOW)).offers.remove(0);
    b.offers = (0..FULL_OFFERS)
        .map(|n| {
            let mut offer = template.clone();
            let mut key = [0x91; 32];
            key[..4].copy_from_slice(&(n as u32).to_le_bytes());
            offer.seller_wallet = k1::wallet(&shared(), &key);
            offer
        })
        .collect();
    b.offers.sort_unstable_by_key(|o| o.seller_wallet.0);
    let room = (MAX_STATE - encode(&b).0.len()) / 80;
    let first = b.order_counter + 1;
    b.order_counter += room as u64;
    b.failed = FailedDeploys(
        (first..=b.order_counter)
            .map(|counter| FailedDeploy {
                stream: k1::stream(&me(), &stream_code().package_id, counter, &deal.terms),
                amount: 9,
            })
            .collect(),
    );
    let mut vector = std::env::var_os("MARKET_BOOK_RENT_REPORT_VECTOR")
        .map(|path| std::fs::File::create(path).unwrap());
    for (name, randomized) in [("uniform", false), ("nonuniform-future-replay", true)] {
        let mut b = b.clone();
        let now = X7_AT + 1;
        if randomized {
            for (i, offer) in b.offers.iter_mut().enumerate() {
                offer.expires_at = u64::from(now) - 300 + ((i * 397) % 300) as u64;
                offer.replay_horizon = u64::from(now) + 600;
            }
        }
        let state = encode(&b).0;
        assert!(state.len() <= MAX_STATE && state.len() + 80 > MAX_STATE);
        let report = batch_report(&deal, rows(1024));
        let mut c = report_call(&deal, &report, 5120, now);
        c.mode = StateOutputMode::DataPatchList;
        c.fuel = HIGH_BOOK_RESERVE;
        c.balance[0].1 = State::open(&state).unwrap().liabilities + 1_000_000_000_000;
        let raw = market_input(&state, &c);
        let out = Book::process_message(decode_message_input(&raw).unwrap());
        within_runtime_caps(&out);
        aggregate_event(&out, &report, 5120);
        let removed = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == event::OFFER_DELETED)
            .count();
        let business_events = out.event_intents.len() - removed;
        assert!(
            business_events > 1,
            "closed report plus exact primary row parts"
        );
        assert_eq!(removed, 1);
        let mut low = c.clone();
        low.fuel = HIGH_BOOK_RESERVE - tee_market_api::FEE_UNIT;
        let baseline =
            Book::process_message(decode_message_input(&market_input(&state, &low)).unwrap());
        assert_eq!(
            encode_message_output(&out).unwrap(),
            encode_message_output(&baseline).unwrap()
        );
        assert!(out.event_intents.len() <= common::MAX_EVENTS_PER_CALL);
        assert_eq!(
            book(&testing::applied(&state, &out)).offers.len(),
            FULL_OFFERS - removed
        );
        if let Some(file) = &mut vector {
            let hex =
                |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
            writeln!(file,"{{\"name\":\"ceiling-1024-report-{name}-expiries-{removed}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":128000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"128\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}",hex(&raw),hex(&encode_message_output(&out).unwrap())).unwrap();
        }
    }
}
