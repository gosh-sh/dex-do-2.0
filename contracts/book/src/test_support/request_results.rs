//! B5, B6, B11, B12 and X7.2: what the Book publishes about a request and a
//! deal, what it pays for one, and a top-up the deal cannot take.
use super::*;

const UNIT: u128 = OFFER_DEAL_FEE;

/// The one External event of `out` under the Book's own topic (§3.1).
fn published(out: &MessageOutput) -> (&str, Vec<(String, EventValue)>) {
    let first = &out.event_intents[0];
    if first.event_name == "tee.request.closed" {
        let rows = testing::joined_numbered(&out.event_intents, "tee.request.rows", "rows");
        let n = testing::field(first, "count").unwrap() as u16;
        let framed = [&n.to_le_bytes()[..], &rows[..]].concat();
        let list = InvoiceList::from_bytes(&framed).unwrap();
        assert_eq!(list.rows.len(), usize::from(n));
        assert!(out.event_intents[1..]
            .iter()
            .all(|e| e.event_name == "tee.request.rows"));
    } else {
        assert_eq!(out.event_intents.len(), 1);
    }
    read(first)
}

/// The name and the values of one External event under the Book's own topic.
fn read(e: &EventIntent) -> (&str, Vec<(String, EventValue)>) {
    assert_eq!((e.kind, e.event_class), (EventKind::External, 1300));
    assert_eq!(e.topics, [me().0.to_vec()]);
    let fields = decode_event_fields(&e.fields_binary).unwrap();
    (
        &e.event_name,
        fields.into_iter().map(|f| (f.name, f.value)).collect(),
    )
}

fn named(fields: &[(&str, EventValue)]) -> Vec<(String, EventValue)> {
    fields
        .iter()
        .map(|(n, v)| ((*n).into(), v.clone()))
        .collect()
}

#[test]
fn b6_a_request_result_publishes_the_summary_and_every_exact_row() {
    let (s, d) = with_deal();
    for (status, code) in [(6, 200), (5, 503)] {
        let paid = status == 6;
        let args = closed_report(
            0x0102_0304_0506_0708,
            ClosedEntry {
                status,
                code,
                input: if paid { 1011 } else { 0 },
                cached: if paid { 202 } else { 0 },
                write_short: if paid { 88 } else { 0 },
                write_long: if paid { 99 } else { 0 },
                output: if paid { 303 } else { 0 },
                first_token_ms: 404,
                generation_ms: 505,
                amount: if paid { 606 } else { 0 },
            },
            d.terms.seller.wallet,
            d.terms.seller.rates.clone(),
            sha256(ENDPOINT),
        );
        let commission = if paid { 3 } else { 0 };
        let (_, out) = ok(
            &s,
            to(
                d.stream,
                method::MARKET_CLOSED,
                args.to_body(),
                commission,
                NOW + 2,
            ),
        );
        assert_eq!(
            published(&out),
            (
                "tee.request.closed",
                named(&[
                    ("amount", EventValue::U128(args.amount)),
                    ("commission", EventValue::U128(commission)),
                    ("count", EventValue::U64(1)),
                    ("report_hash", EventValue::Data(args.report_hash.to_vec())),
                    (
                        "seller_wallet",
                        EventValue::Address(avm(d.terms.seller.wallet))
                    ),
                    ("stream", EventValue::Address(avm(d.stream))),
                ])
            )
        );
        assert_eq!(
            testing::joined_numbered(&out.event_intents, "tee.request.rows", "rows"),
            args.list.rows[0].to_bytes()
        );
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
    }
}

/// Two deals number their requests alike. Each result names its own stream,
/// whose deploy event names the provider, so neither can stand for the other.
#[test]
fn b6_equal_request_numbers_of_two_deals_are_two_results() {
    let providers = [endpoint(b"a"), endpoint(b"b")];
    let mut s = ready();
    for provider in &providers {
        let mut args = sell_args(SELLER, NOW.into());
        args.offer.provider = provider.clone();
        args.add_slots = 2;
        sign_sell_args(&mut args, &miner(SELLER));
        let c = to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            2 * UNIT,
            NOW,
        );
        s = ok(&s, c).0;
    }
    let mut streams = Vec::new();
    for provider in &providers {
        let order = to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body_for(provider, PRICES, CTX),
            money(),
            NOW + 2,
        );
        let (after, out) = ok(&s, order);
        s = after;
        let d = dealt(&out);
        // B5: the rates of the deal follow its deploy event.
        let [deployed, rates] = out.event_intents.as_slice() else {
            panic!("the deploy and its rates: {:?}", out.event_intents)
        };
        assert_eq!(rates.event_name, "tee.stream.rates");
        let (name, fields) = read(deployed);
        assert_eq!(name, "tee.stream.deployed");
        let [(_, EventValue::Data(terms))] = fields.as_slice() else {
            panic!("the packed terms")
        };
        assert_eq!(terms[..32], d.stream.account_id());
        assert_eq!(terms[321..], sha256(provider));
        let (_, out) = ok(
            &s,
            to(
                d.stream,
                method::MARKET_CLOSED,
                closed_body(&d, 1, 5),
                0,
                NOW + 3,
            ),
        );
        let (_, fields) = published(&out);
        assert!(fields.contains(&("count".into(), EventValue::U64(1))));
        assert!(fields.contains(&("stream".into(), EventValue::Address(avm(d.stream)))));
        streams.push(d.stream);
    }
    assert_ne!(streams[0], streams[1]);
}

#[test]
fn b12_an_ended_deal_is_one_event_for_both_values_of_handover() {
    let (s, d) = with_deal();
    for (handover, value) in [(false, 0), (true, 1)] {
        let body = EndedArgs {
            handover,
            seller_wallet: d.terms.seller.wallet,
        }
        .to_body();
        let (after, out) = ok(&s, to(d.stream, method::MARKET_ENDED, body, 4_321, NOW + 2));
        assert_eq!(
            published(&out),
            (
                "tee.stream.ended",
                named(&[
                    ("handover", EventValue::U64(value)),
                    (
                        "seller_wallet",
                        EventValue::Address(avm(d.terms.seller.wallet))
                    ),
                    ("stream", EventValue::Address(avm(d.stream))),
                ])
            )
        );
        // The attached SHELL stays in the Book, which records nothing.
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
        assert_eq!(after, s);
    }
}

/// B5, B14: a failed deploy is published as a failure and paid back. It is no
/// request, no ended deal and no paid work of the benchmark.
#[test]
fn b5_a_failed_deploy_counts_as_no_request_and_no_deal() {
    let (s, d) = with_deal();
    let s = mining(&s);
    let before = book(&s).boosts;
    let returned = money() - CALLBACK_FEE + UNIT;
    let out = call(
        &s,
        capacity_callback(d.stream, 63, returned, StateOutputMode::FullReplace),
    );
    let stream = ("stream".to_string(), EventValue::Address(avm(d.stream)));
    assert_eq!(
        published(&out),
        (
            "tee.stream.failed",
            vec![
                ("amount".to_string(), EventValue::U128(returned)),
                stream.clone()
            ]
        )
    );
    let failed = testing::state(&out);
    assert_eq!(book(&failed).boosts, before);
    let (paid, out) = ok(
        &failed,
        to(
            wallet(STRANGER),
            method::MARKET_RECLAIM,
            reclaim_body(&d),
            0,
            NOW + 4,
        ),
    );
    assert_eq!(published(&out), ("tee.stream.reclaimed", vec![stream]));
    assert_eq!(book(&paid).boosts, before);
    // The same Book counts the same deal's request once a stream reports it.
    let mut report = funded_closed(&d, 1, 0);
    report.time = NOW + 4;
    let (counted, out) = ok(&s, report);
    assert_eq!(published(&out).0, "tee.request.closed");
    assert_ne!(book(&counted).boosts, before);
}

/// The stream of the order `out`, deployed with the money the Book sent.
fn deployed(out: &MessageOutput) -> (Vec<u8>, u128) {
    let deploy = &out.outbound_intents[0];
    let mut init = Call::new(
        deploy.destination,
        Caller::Internal(avm(me())),
        deploy.method_id,
        deploy.body.clone(),
        NOW + 1,
    );
    let balance = deploy.extra[0].amount;
    init.value = vec![(2, balance)];
    init.balance = init.value.clone();
    (
        testing::state(&testing::init::<stream::Stream>(init)),
        balance,
    )
}

fn handover(d: &Deal) -> Vec<u8> {
    let (enc, ciphertext) = ([1; 32], [1; 16]);
    let signature = miner(SELLER)
        .sign(&sha256(&tee_market_api::handover_preimage(
            &d.stream,
            &enc,
            &ciphertext,
        )))
        .to_bytes();
    let mut body = b"{\"ciphertext\":".to_vec();
    json::write_hex(&ciphertext, &mut body);
    body.extend_from_slice(b",\"enc\":");
    json::write_hex(&enc, &mut body);
    body.extend_from_slice(b",\"miner_sig\":");
    json::write_hex(&signature, &mut body);
    body.push(b'}');
    common::abi_bytes(&body)
}

/// B11, S7: a deal without its handover, a closing deal and an ended deal take
/// no money. The Book passes the top-up and its separate return funding on;
/// the stream refunds the whole principal to the payer, staying as it was.
#[test]
fn b11_a_top_up_the_deal_cannot_take_returns_to_its_payer() {
    // The order takes the only slot, so no later write deletes an old offer.
    let (book_state, ordered) = ok(
        &listed_with_slots(1),
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 1,
        ),
    );
    let d = dealt(&ordered);
    let (fresh, balance) = deployed(&ordered);
    let act = |state: &[u8], from: Address, method_id, body: Vec<u8>, time| {
        let mut c = Call::new(
            avm(d.stream),
            Caller::Internal(avm(from)),
            method_id,
            body,
            time,
        );
        c.balance = vec![(2, balance)];
        testing::state(&testing::call::<stream::Stream>(state, c))
    };
    let close = || common::abi_bytes(&[]);
    let open = act(
        &fresh,
        wallet(SELLER),
        method::STREAM_HANDOVER,
        handover(&d),
        NOW + 2,
    );
    let closing = act(&open, wallet(BUYER), method::STREAM_CLOSE, close(), NOW + 3);
    let after = NOW + 2 + 1_201;
    let ended = act(&closing, a(STRANGER), method::STREAM_CLOSE, close(), after);

    let top_up = 777_000;
    let fund = |state: &[u8], time| {
        let (kept, out) = ok(
            &book_state,
            to(
                wallet(BUYER),
                method::MARKET_NEXT,
                next_body(&d),
                top_up,
                time,
            ),
        );
        assert_eq!((kept, out.event_intents.len()), (book_state.clone(), 0));
        let [m] = out.outbound_intents.as_slice() else {
            panic!("one top-up")
        };
        assert_eq!(
            (m.destination, m.method_id, m.extra[0].amount),
            (
                avm(d.stream),
                method::STREAM_FUND,
                top_up + tee_market_api::STREAM_FUND_RETURN_FUNDING
            )
        );
        let mut c = Call::new(
            m.destination,
            Caller::Internal(avm(me())),
            m.method_id,
            m.body.clone(),
            time,
        );
        assert_eq!(m.fuel_fee_shells, tee_market_api::STREAM_FUND_FUEL);
        c.value = vec![(2, top_up + tee_market_api::STREAM_FUND_RETURN_FUNDING)];
        c.balance = vec![(
            2,
            balance + top_up + tee_market_api::STREAM_FUND_RETURN_FUNDING,
        )];
        ok_stream(state, c)
    };
    for (name, state, time) in [
        ("without a handover", &fresh, NOW + 2),
        ("closing", &closing, NOW + 4),
        ("ended", &ended, after + 1),
    ] {
        let (unchanged, out) = fund(state, time);
        assert_eq!(&unchanged, state, "{name}");
        let back = top_up;
        assert_eq!(sent_to(&out, wallet(BUYER)), [back], "{name}");
        assert_eq!(out.outbound_intents.len(), 1, "{name}");
        let [e] = out.event_intents.as_slice() else {
            panic!("one event")
        };
        assert_eq!(e.event_name, "tee.stream.refunded", "{name}");
        assert_eq!(testing::field(e, "amount"), Some(back), "{name}");
    }
    // The open deal takes the same top-up.
    let (funded, out) = fund(&open, NOW + 3);
    assert_ne!(funded, open);
    assert!(out.outbound_intents.is_empty());
    assert_eq!(out.event_intents[0].event_name, "tee.stream.funded");
}

fn ok_stream(state: &[u8], c: Call) -> (Vec<u8>, MessageOutput) {
    let out = testing::call::<stream::Stream>(state, c);
    (testing::state(&out), out)
}

/// X7.2: the entitlement is a share of the SHELL that came with the report.
/// No commission, or one too small for a whole unit, pays nothing, however
/// much the Book itself holds.
#[test]
fn x7_2_the_referral_is_a_share_of_the_commission_that_came() {
    let (s, d) = covered_deal();
    let s = x7_snapshot(&s, SellerClass::Multiple);
    // This write deletes the offer that expired meanwhile (B7).
    let (s, _) = ok(&s, receive(0, X7_AT));
    // 2,500 of 10,000 basis points.
    for (commission, share) in [
        (0, None),
        (3, None),
        (4, Some(1)),
        (7, Some(1)),
        (8, Some(2)),
    ] {
        let mut c = funded_closed(&d, 17, commission);
        c.balance = vec![(2, 1_000_000_000_000)];
        let (_, out) = ok(&s, c);
        let paid: Vec<u128> = share.into_iter().collect();
        assert_eq!(referral_amount(&out), paid, "{commission}");
        assert!(published(&out)
            .1
            .contains(&("commission".into(), EventValue::U128(commission))));
    }
}

/// X7: nobody sponsors a referral the Book cannot pay. The unpaid part leaves
/// no debt, so a later request pays its own entitlement only.
#[test]
fn x7_an_unpaid_referral_leaves_no_debt() {
    let (s, d) = covered_deal();
    let s = x7_snapshot(&s, SellerClass::Multiple);
    // This write deletes the offer that expired meanwhile (B7).
    let (s, _) = ok(&s, receive(0, X7_AT));
    let (short, out) = ok(&s, funded_closed(&d, 17, 4_000));
    assert!(out.outbound_intents.is_empty());
    let mut rich = funded_closed(&d, 18, 4_000);
    rich.balance = vec![(2, 1_000_000_000_000)];
    let (_, out) = ok(&short, rich);
    let top_up = values().top_up.into();
    assert_eq!(referral_amount(&out), [1_000]);
    // The other transfer is B10's top-up of a shared contract.
    let amounts: Vec<u128> = out
        .outbound_intents
        .iter()
        .map(|o| o.extra[0].amount)
        .collect();
    assert_eq!(amounts, [top_up, 1_000]);
}

/// B10, B14: what came back from a failed deploy stays protected until the reclaim of its own
/// deal, which takes exactly that amount out of the protected sum.
#[test]
fn b14_a_reclaim_releases_only_the_return_of_its_own_deal() {
    let protected = |raw: &[u8]| State::open(raw).unwrap().liabilities;
    let returns = [money() - CALLBACK_FEE + UNIT, 123_456];
    let mut state = listed_with_slots(3);
    let deals = returns.map(|returned| {
        let order = to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 1,
        );
        let (ordered, out) = ok(&state, order);
        let deal = dealt(&out);
        let failure = capacity_callback(deal.stream, 63, returned, StateOutputMode::FullReplace);
        state = testing::state(&call(&ordered, failure));
        deal
    });
    // One allotment of the offer is left beside the two returns.
    assert_eq!(protected(&state), UNIT + returns[0] + returns[1]);
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let (first, _) = reclaim_settled(state.clone(), &deals[0], mode);
        assert_eq!(protected(&first), UNIT + returns[1]);
        let (both, _) = reclaim_settled(first, &deals[1], mode);
        assert_eq!(protected(&both), UNIT);
    }
}

/// G6: money that comes back to a Book is only balance. Of a failed deployment the Book keeps what the canon
/// names (B14): the actual return and the seller's backing; of any other return nothing.
#[test]
fn returned_money_leaves_no_record_but_the_failed_deployment() {
    let s = listed();
    assert_eq!(ok(&s, receive(77_777, NOW)).0, s);
    let (s, deal) = with_deal();
    let failure = |stream| capacity_callback(stream, 1_006, 77_777, StateOutputMode::FullReplace);
    assert_eq!(ok(&s, failure(wallet(SELLER))).0, s);
    let failed = book(&ok(&s, failure(deal.stream)).0);
    let before = book(&s);
    assert_eq!(failed.failed.0.len(), before.failed.0.len() + 1);
    assert_eq!(failed.offers, before.offers);
    let kept: Vec<_> = retained_of(&failed)
        .into_iter()
        .filter(|r| !retained_of(&before).contains(r))
        .collect();
    let backing = RetainedBookRecord::FailedBacking {
        account: deal.stream.account_id(),
        handover_backing: deal.terms.handover_backing,
    };
    assert_eq!(kept, [backing]);
}

/// Sandbox X7.2, B6: a paid request of a covered deal whose report the Book refuses. The payment
/// stands in the stream, the Book keeps its benchmark, its money and its records, the returned
/// commission starts nothing, and the next report is its own request's, never the refused one's.
#[test]
fn x7_2_a_report_that_the_book_refuses_leaves_only_the_payment() {
    let rates = single_rates(PRICES, CTX);
    // The buyer funds both legitimate reports when opening the deal.
    let opening =
        covered_money() + economics::first_book_report_funding_with_coverage(&rates, true);
    let (order, referral) = covered_order(1, opening, 5, wallet(42));
    let (s, ordered) = ok(&with_referral(&referral), order);
    let d = dealt(&ordered);
    let registration = book(&s).offers[0].registration;
    let (stream, mut balance) = deployed(&ordered);
    balance -= 2 * ROUTE; // actual two wallet-opened notices at Init
    let act = |state: &[u8], method_id, body: Vec<u8>, time, balance: &mut u128| {
        let from = Caller::Internal(avm(wallet(SELLER)));
        let mut c = Call::new(avm(d.stream), from, method_id, body, time);
        c.value = Vec::new();
        c.balance = vec![(2, *balance)];
        let (state, out) = ok_stream(state, c);
        assert_eq!(out.status_code, 0);
        *balance -= out
            .outbound_intents
            .iter()
            .map(|o| {
                o.extra.iter().map(|v| v.amount).sum::<u128>()
                    + o.fuel_fee_shells
                    + common::DELIVERY_FEE
            })
            .sum::<u128>()
            + CALLBACK_FEE * out.callback_intents.len() as u128;
        (state, out)
    };
    let (open, _) = act(
        &stream,
        method::STREAM_HANDOVER,
        handover(&d),
        NOW + 2,
        &mut balance,
    );
    let invoice = |n| {
        let row =
            InvoiceRow::chat_with(&d.terms.seller.rates, n, 1000, 1000, 0, 0, 0, 1, 2, 1, 200)
                .unwrap();
        let pre = tee_market_api::Tmu5 {
            miner_pubkey: d.terms.seller.miner_pubkey,
            context: sha256(&tee_market_api::context_preimage(&d.stream, n)),
            model_hash: MODEL,
            usage: row.usage,
            first_token_ms: 1,
            generation_ms: 2,
            status: 1,
            code: 200,
        }
        .preimage();
        let mut cert = pre.clone();
        cert.extend_from_slice(&miner(SELLER).sign(&sha256(&pre)).to_bytes());
        invoice_body(&d, registration, n, tee_market_api::Certificate(cert))
    };
    // The stream's one report of a request, as the Book receives it.
    let report = |out: &MessageOutput| {
        let sent = out.outbound_intents.iter();
        let sent: Vec<_> = sent
            .filter(|o| o.method_id == method::MARKET_CLOSED)
            .collect();
        let [m] = sent.as_slice() else {
            panic!("one report: {sent:?}")
        };
        let commission = m.extra[0].amount;
        let args = ClosedArgs::from_body(&m.body).unwrap();
        assert_eq!(
            m.fuel_fee_shells,
            economics::book_report_fuel_with_coverage(&args.rates, &args.list, true)
        );
        let mut c = to(d.stream, m.method_id, m.body.clone(), commission, X7_AT);
        c.balance = vec![(2, 1_000_000_000_000)];
        let n = ClosedArgs::from_body(&m.body).unwrap().list.rows[0].n;
        (n, commission, c)
    };
    let (paid, out) = act(
        &open,
        method::STREAM_INVOICE,
        invoice(1),
        NOW + 3,
        &mut balance,
    );
    // 1,000 * 2 + 1,000 * 8, and 50 basis points of it.
    assert_eq!(sent_to(&out, wallet(SELLER)), [10_000]);
    let (n, commission, first) = report(&out);
    assert_eq!((n, commission), (1, 50));

    let healthy = mining(&x7_snapshot(&s, SellerClass::Multiple));
    let (healthy, _) = ok(&healthy, receive(0, X7_AT));
    // The sum of the running hour has no room for the request, so the Book cannot count it.
    let mut full = book(&healthy);
    full.boosts.current = HourTotals {
        n: 1,
        k: u128::MAX,
        effective_length: 1,
        class: SellerClass::Sole(wallet(SELLER)),
        keys: vec![KeyTotal {
            key: RateKey {
                kind: 0,
                size: 0,
                variant: 0,
            },
            count: 1,
            paid: u128::MAX,
        }],
    };
    let full = encode(&full).0;
    assert_eq!(book(&full).boosts.current.k, u128::MAX);
    assert_eq!(refused(&full, first.clone()), status::MALFORMED);
    // With room for it the same report earns the referral: 2,500 basis points of 50.
    let (_, out) = ok(&healthy, first);
    assert_eq!(referral_amount(&out), [12]);

    let mut back = Call::new(
        avm(d.stream),
        Caller::Internal(avm(me())),
        0,
        Vec::new(),
        NOW + 4,
    );
    back.callback = Some(CallbackHeader {
        status_code: status::MALFORMED,
        cause_address: avm(d.stream),
        cause_msg_hash: [1; 32],
    });
    back.value = vec![(2, commission)];
    balance += commission;
    back.balance = vec![(2, balance)];
    let (after, out) = ok_stream(&paid, back);
    assert_eq!((out.status_code, &after), (0, &paid));
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());

    let (_, out) = act(
        &after,
        method::STREAM_INVOICE,
        invoice(2),
        NOW + 5,
        &mut balance,
    );
    let (n, _, second) = report(&out);
    assert_eq!(n, 2);
    let (counted, out) = ok(&healthy, second);
    assert_eq!(referral_amount(&out), [12]);
    let hour = book(&counted).boosts.current;
    assert_eq!(
        (count_of(&hour, 0), count_of(&hour, 1), count_of(&hour, 4)),
        (1_000, 0, 1_000)
    );
}

#[test]
fn a_reader_can_reprice_both_rows_using_only_the_published_rates_and_counts() {
    let (listed, _) = listed_v4(2);
    let (mut state, deployment) = ok(
        &listed,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_v4(rates_v4(2)).to_body(),
            money() * 10,
            NOW + 1,
        ),
    );
    let (stream, _, terms) = deal_v4(&deployment);
    let event = deployment
        .event_intents
        .iter()
        .find(|e| e.event_name == event::STREAM_RATES)
        .unwrap();
    assert_eq!(event.event_name, event::STREAM_RATES);
    let bytes = testing::joined_numbered(&deployment.event_intents, event::STREAM_RATES, "rates");
    let rates = Rates::from_bytes(&bytes).unwrap();
    assert_eq!(rates.lines.len(), 10);
    for (n, input) in [(1, CTX), (2, CTX + 1)] {
        let report = closed_report(
            n,
            tee_market_api::ClosedEntry {
                status: 1,
                code: 0,
                input: input.into(),
                cached: 3,
                output: 4,
                write_short: 5,
                write_long: 7,
                first_token_ms: 10,
                generation_ms: 20,
                amount: terms.seller.rates.amount(input.into(), 3, 5, 7, 4).unwrap(),
            },
            terms.seller.wallet,
            terms.seller.rates.clone(),
            sha256(ENDPOINT),
        );
        let (next, out) = ok(
            &state,
            to(stream, method::MARKET_CLOSED, report.to_body(), 2, NOW + 2),
        );
        state = next;
        let (name, fields) = published(&out);
        assert_eq!(name, event::REQUEST_CLOSED);
        let row = ClosedArgs::from_body(&report.to_body()).unwrap().list.rows[0].clone();
        assert_eq!(row.n, n);
        assert!(fields.contains(&("count".into(), EventValue::U64(1))));
        assert!(fields.contains(&(
            "report_hash".into(),
            EventValue::Data(report.report_hash.to_vec())
        )));
        let usage = row.token_totals(&rates).unwrap();
        let used = usage.input;
        assert_eq!(used, u64::from(input));
        let p = chat_prices(&rates, usize::from(input > CTX));
        let read = usage.cached;
        let short = usage.write_short;
        let long = usage.write_long;
        let total = (used - read - short - long) * p.input
            + read * p.cached
            + short * p.write_short
            + long * p.write_long
            + usage.output * p.output;
        assert!(fields.contains(&(
            "amount".into(),
            EventValue::U128(u128::from(total / 1_000_000))
        )));
    }
}

#[test]
fn the_hour_counts_disjoint_token_buckets_and_only_the_amount_actually_paid() {
    let (listed, _) = listed_v4(2);
    let (state, deployment) = ok(
        &listed,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_v4(rates_v4(2)).to_body(),
            money() * 10,
            NOW + 1,
        ),
    );
    let (stream, _, terms) = deal_v4(&deployment);
    let mut state = mining(&state);
    for (n, input, cached, short, long, output, paid) in
        [(1, 100, 11, 13, 17, 7, 333), (2, 200, 19, 23, 29, 11, 41)]
    {
        let amount = terms
            .seller
            .rates
            .amount(input, cached, short, long, output)
            .unwrap();
        if n == 1 {
            assert_eq!(amount, paid);
        } else {
            assert!(amount > paid);
        }
        let args = closed_report(
            n,
            tee_market_api::ClosedEntry {
                status: 1,
                code: 0,
                input,
                cached,
                output,
                write_short: short,
                write_long: long,
                first_token_ms: 10,
                generation_ms: 20,
                amount: paid,
            },
            terms.seller.wallet,
            terms.seller.rates.clone(),
            sha256(ENDPOINT),
        );
        state = ok(
            &state,
            to(
                stream,
                method::MARKET_CLOSED,
                args.to_body(),
                economics::commission_for(args.amount, args.commission_bp),
                NOW + 2,
            ),
        )
        .0;
    }
    let hour = book(&state).boosts.current;
    assert_eq!(
        (
            count_of(&hour, 0),
            count_of(&hour, 1),
            count_of(&hour, 2),
            count_of(&hour, 3),
            count_of(&hour, 4)
        ),
        (188, 30, 36, 46, 18)
    );
    assert_eq!((hour.n, hour.k), (2, 374_000_000));
}

#[test]
fn the_stream_refunds_a_post_close_fund_to_the_actual_sender_of_next() {
    let (state, out) = ok(
        &listed_with_slots(1),
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 1,
        ),
    );
    let d = dealt(&out);
    let (fresh, balance) = deployed(&out);
    let close = |s: &[u8], who, time| {
        let mut c = Call::new(
            avm(d.stream),
            Caller::Internal(avm(who)),
            method::STREAM_CLOSE,
            common::abi_bytes(&[]),
            time,
        );
        c.balance = vec![(2, balance)];
        ok_stream(s, c).0
    };
    let closing = close(&fresh, wallet(BUYER), NOW + 2);
    let after = NOW + 1 + 1_201;
    let ended = close(&closing, a(STRANGER), after);
    for payer in [wallet(BUYER), wallet(STRANGER)] {
        let sum = 777_000;
        let (same, out) = ok(
            &state,
            to(payer, method::MARKET_NEXT, next_body(&d), sum, after + 1),
        );
        assert_eq!(same, state);
        let [m] = out.outbound_intents.as_slice() else {
            panic!("one fund")
        };
        assert_eq!(
            (m.destination, m.method_id, m.extra[0].amount),
            (
                avm(d.stream),
                method::STREAM_FUND,
                sum + tee_market_api::STREAM_FUND_RETURN_FUNDING
            )
        );
        let mut c = Call::new(
            m.destination,
            Caller::Internal(avm(me())),
            m.method_id,
            m.body.clone(),
            after + 1,
        );
        c.value = vec![(2, sum + tee_market_api::STREAM_FUND_RETURN_FUNDING)];
        c.balance = vec![(
            2,
            balance + sum + tee_market_api::STREAM_FUND_RETURN_FUNDING,
        )];
        let (kept, back) = ok_stream(&ended, c);
        assert_eq!(kept, ended);
        assert_eq!(sent_to(&back, payer), [sum]);
        assert_eq!(back.outbound_intents.len(), 1);
    }
}
