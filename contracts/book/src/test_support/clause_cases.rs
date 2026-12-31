//! Clauses of the market canon with one case each: open markets, literal money, old signatures,
//! room made by several deletions, hours, and the exact owners of a covered attribution.
use super::*;

/// The same offer body signed again under another domain than its own.
fn signed_under(mut args: SellArgs, domain: &[u8]) -> Vec<u8> {
    let own = b"tee-market/v5/offer";
    let preimage = offer_preimage_with_boost(
        &me(),
        &args.wallet_pubkey,
        &args.offer,
        args.expires_at,
        args.add_slots,
        args.slot_backing,
        args.boost_previous_signed_at,
        args.boost_through,
        args.signed_at,
    )
    .unwrap();
    assert!(preimage.starts_with(own));
    let preimage = [domain, &preimage[own.len()..]].concat();
    args.offer_sig = miner(SELLER).sign(&sha256(&preimage)).to_bytes();
    args.to_body()
}

fn sale(body: Vec<u8>) -> Call {
    to(
        wallet(SELLER),
        method::MARKET_SELL,
        body,
        OFFER_DEAL_FEE,
        NOW,
    )
}

/// G10, TM-18: an offer signed under the previous domain, or named by the previous provider name
/// in place of its endpoint, is no offer of this market.
#[test]
fn an_offer_of_the_previous_form_is_refused() {
    let args = sell_args(SELLER, NOW.into());
    let current = signed_under(args.clone(), b"tee-market/v5/offer");
    ok(&ready(), sale(current));
    for domain in [
        &b"tee-market/v4/offer"[..],
        b"tee-market/v3/offer",
        b"tee-market/v2/offer",
        b"tee-market/v1/offer",
    ] {
        let old = sale(signed_under(args.clone(), domain));
        assert_eq!(refused(&ready(), old), status::BAD_OFFER);
    }
    let mut named = args.clone();
    named.offer.provider = b"openrouter".to_vec();
    assert_ne!(refused(&ready(), sale(named.to_body())), 0);

    // The body before the slots, their backing, the signed expiry and the earned interval.
    let mut fields = Vec::new();
    args.wallet_pubkey.encode(&mut fields);
    args.registration.encode(&mut fields);
    args.offer.encode(&mut fields);
    args.signed_at.encode(&mut fields);
    args.offer_sig.encode(&mut fields);
    assert_eq!(
        refused(&ready(), sale(common::abi_bytes(&fields))),
        status::MALFORMED
    );
}

/// B1: a cached price may equal the input price.
#[test]
fn an_offer_with_equal_input_and_cached_prices_is_stored() {
    let mut args = sell_args(SELLER, NOW.into());
    chat_line(&mut args.offer.rates, 1, 0).price = 2_000_000;
    chat_line(&mut args.offer.rates, 0, 0).price = 2_000_000;
    sign_sell_args(&mut args, &miner(SELLER));
    let (s, _) = ok(&ready(), sale(args.to_body()));
    let stored = chat_prices(&args.offer.rates, 0);
    assert_eq!(book(&s).offers[0].rates_sha256, args.offer.rates.digest());
    assert_eq!((stored.input, stored.cached), (2_000_000, 2_000_000));
    // Such a table has no signed form, and the Book refuses it before it looks at the signature.
    chat_line(&mut args.offer.rates, 1, 0).price += 1;
    assert_eq!(refused(&ready(), sale(args.to_body())), status::MALFORMED);
}

/// B13, B1 and M §3: the literal names of the first two Book events; the offer event names a long
/// endpoint by its SHA-256.
#[test]
fn the_book_and_offer_events_have_their_literal_names() {
    let created = deploy_book();
    assert_eq!(created.event_intents.len(), 1);
    assert_eq!(created.event_intents[0].event_name, "tee.book.created");
    let mut args = sell_args(SELLER, NOW.into());
    args.offer.provider = max_endpoint();
    sign_sell_args(&mut args, &miner(SELLER));
    let (_, out) = ok(&ready(), sale(args.to_body()));
    let stored = &out.event_intents[0];
    assert_eq!(stored.event_name, "tee.offer.stored");
    let fields = testing::fields(stored);
    let provider = fields.iter().find(|(name, _)| name == "provider").unwrap();
    assert_eq!(provider.1, sha256(&max_endpoint()));
}

/// G6: the Book's fee of an order is 0.01 SHELL; the rest of the value is the deal's money.
#[test]
fn the_order_fee_is_ten_million_units() {
    let order = |value: u128| {
        let body = order_body(PRICES, CTX);
        let mut c = to(wallet(BUYER), method::MARKET_ORDER, body, 0, NOW + 1);
        c.value = vec![(SHELL_CURRENCY_ID, value)];
        c.balance = c.value.clone();
        c
    };
    let least = money();
    let funding = tee_market_api::book_call_funding(method::MARKET_ORDER);
    assert_eq!(tee_market_api::BOOK_FEE, 10_000_000);
    assert_eq!(
        funding,
        tee_market_api::BOOK_FEE + tee_market_api::BOOK_ORDER_NATIVE
    );
    let bought = |value| dealt(&ok(&listed(), order(value)).1).terms.deal_money;
    assert_eq!(bought(least + funding), least);
    assert_eq!(bought(least + 1 + funding - 1), least);
    assert_eq!(bought(least + 1 + funding), least + 1);
    let short = order(least + funding - 1);
    assert_eq!(refused(&listed(), short), status::NOT_COVERED);
}

/// B7: while there is still no room, a write deletes the next expired offers in the order of their
/// expiry, and no more than it needs.
#[test]
fn an_order_deletes_expired_offers_in_order_until_it_fits() {
    let required = pending_deploy_bytes();
    let freed = tee_market_api::book::OFFER_LEN - RetainedBookRecord::LEN;
    for needed in [2usize, 3] {
        // Room for the deal is missing by just under `needed` offers.
        let lacking = (needed * freed).min(required + freed - 2);
        let mut b = book(&capacity_book(
            (required + 2).saturating_sub(lacking).max(2),
        ));
        let others: Vec<_> = b
            .offers
            .iter()
            .enumerate()
            .filter(|(_, o)| o.seller_wallet != wallet(SELLER))
            .map(|(i, _)| i)
            .take(5)
            .collect();
        // Expiry runs against the order in which the offers are stored.
        for (age, i) in others.iter().enumerate() {
            b.offers[*i].expires_at = u64::from(NOW) - age as u64;
        }
        let s = encode(&b).0;
        let slack = admitted_capacity() - s.len();
        let count = (required - slack).div_ceil(freed);
        assert!(
            count >= 2,
            "one deletion must not suffice: {slack} {required} {freed}"
        );
        let oldest_first: Vec<_> = others
            .iter()
            .rev()
            .map(|i| b.offers[*i].seller_wallet)
            .collect();
        let mut c = to(
            wallet(100),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 1,
        );
        c.mode = StateOutputMode::DataPatchList;
        let out = call(&s, c);
        assert_eq!(out.status_code, 0);
        let deleted: Vec<_> = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == "tee.offer.deleted")
            .map(|e| {
                let fields = testing::fields(e);
                let seller = fields.iter().find(|(n, _)| n == "seller_wallet").unwrap();
                seller.1.clone()
            })
            .collect();
        let expected: Vec<_> = oldest_first
            .iter()
            .take(count)
            .map(|w| w.0.to_vec())
            .collect();
        assert_eq!(deleted, expected);
        let after = testing::applied(&s, &out);
        assert!(State::open(&after).unwrap().reserved_len().unwrap() <= MAX_STATE);
        let left = book(&after).offers;
        assert_eq!(left.len(), b.offers.len() - count);
        for kept in &oldest_first[count..] {
            assert!(left.iter().any(|o| o.seller_wallet == *kept));
        }
    }
}

/// B §2: the end of an eligible offer and an uncapped renewal carry no earned interval.
#[test]
fn an_offer_off_and_an_empty_interval_carry_zeros() {
    let stored_at = 7_020;
    let state = ok(
        &boost_ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell(SELLER, 7_000),
            OFFER_DEAL_FEE,
            stored_at,
        ),
    )
    .0;
    assert!(book(&state).offers[0].eligible);
    let intervals = |out: &MessageOutput, method_id| -> Vec<_> {
        out.outbound_intents
            .iter()
            .filter(|m| m.method_id == method_id)
            .map(|m| OfferNotice::from_body(&m.body).unwrap())
            .map(|n| (n.earned_from, n.earned_to))
            .collect()
    };
    let withdraw = to(
        wallet(SELLER),
        method::MARKET_WITHDRAW,
        Vec::new(),
        0,
        stored_at + 100,
    );
    let out = call(&state, holding(&state, withdraw, 10 * ROUTE));
    assert_eq!(intervals(&out, method::WALLET_OFFER_OFF), [(0, 0)]);
    let renewed = |through: u64| {
        let mut args = sell_args(SELLER, 7_150);
        args.add_slots = 0;
        args.boost_previous_signed_at = 7_000;
        args.boost_through = through;
        sign_sell_args(&mut args, &miner(SELLER));
        let renewal = to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            0,
            7_150,
        );
        let (_, out) = ok(&state, holding(&state, renewal, 10 * ROUTE));
        intervals(&out, method::WALLET_OFFER_ON)
    };
    let stored = u64::from(stored_at);
    assert_eq!(renewed(stored + 1), [(stored, stored + 1)]);
    assert_eq!(renewed(stored), [(0, 0)]);
    assert_eq!(renewed(stored - 1), [(0, 0)]);
}

/// B §2: the Book opens in the hour after its first positive paid request, whichever of the two
/// paid statuses comes first; the price is good enough in both hours.
#[test]
fn a_book_opens_in_the_hour_after_its_first_paid_request() {
    let (_, d) = with_deal();
    let rates = &d.terms.seller.rates;
    for status in [1, 6] {
        let entry = ClosedEntry {
            status,
            code: 200,
            input: 100,
            cached: 20,
            write_short: 0,
            write_long: 0,
            output: 10,
            first_token_ms: 0,
            generation_ms: 0,
            amount: 250,
        };
        let mut hours = BookBoosts {
            hour: 7,
            ..BookBoosts::default()
        };
        let row = InvoiceRow::chat_with(
            rates,
            1,
            entry.input as u32,
            entry.output as u32,
            entry.cached as u32,
            0,
            0,
            0,
            0,
            status,
            200,
        )
        .unwrap();
        paid_request(
            &mut hours,
            &row,
            rates,
            entry.amount,
            d.terms.seller.wallet,
            true,
        )
        .unwrap();
        // The price of the running hour, seen as a finished one, would do.
        let mut seen = hours.clone();
        seen.snapshot = seen.current.clone();
        assert_eq!(seen.first_paid, Some(7));
        assert!(!eligible(&seen, rates), "status {status}");
        close_hours(&mut hours, 8).unwrap();
        assert!(eligible(&hours, rates), "status {status}");
    }
}

/// B9, X7.2: the end of a Stream removes its own covered attribution only, and the end of an
/// ordinary Stream removes none.
#[test]
fn an_end_removes_only_its_own_attribution() {
    let mut s = listed_with_slots(3);
    let mut deals = Vec::new();
    for id in [1, 2] {
        let (order, mut r) = covered_order(id, covered_money(), 5, wallet(42));
        r.lease_nonce = [id; 32];
        s = ok(&s, referral_call(lease_of(&r), &r, NOW)).0;
        let (next, out) = ok(&s, order);
        deals.push(dealt(&out));
        s = next;
    }
    let ordinary = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        order_body(PRICES, CTX),
        money(),
        NOW + 1,
    );
    let (s, out) = ok(&s, ordinary);
    let ordinary = dealt(&out);
    let held = |s: &[u8]| (attributed(s, &deals[0]), attributed(s, &deals[1]));
    assert_eq!(held(&s), (true, true));
    let (s, _) = ok(&s, ended(&ordinary));
    assert_eq!(held(&s), (true, true));
    let before = book(&s).retained;
    let (s, _) = ok(&s, ended(&deals[0]));
    let own = deals[0].stream.account_id();
    let others: Vec<_> = before
        .into_iter()
        .filter(
            |r| !matches!(r, RetainedBookRecord::CoveredStream { account, .. } if *account == own),
        )
        .collect();
    // The last record takes the place of the removed one.
    let sorted = |records: Vec<RetainedBookRecord>| {
        let mut records: Vec<_> = records.iter().map(|r| format!("{r:?}")).collect();
        records.sort();
        records
    };
    assert_eq!(sorted(book(&s).retained), sorted(others));
    assert_eq!(held(&s), (false, true));
    let (s, _) = ok(&s, ended(&deals[1]));
    assert_eq!(held(&s), (false, false));
}

/// X7.2: a fully paid request of status 1 or 6 earns the same referral; no other status earns one.
#[test]
fn only_the_two_paid_statuses_earn_the_referral() {
    let (s, d) = covered_deal();
    let s = x7_snapshot(&s, SellerClass::Multiple);
    let commission = 1_000_000_000_000;
    for status in 0..=6 {
        let mut c = funded_closed(&d, 17, commission);
        let mut args = ClosedArgs::from_body(&c.body).unwrap();
        args.list.rows[0].status = status;
        if (3..=5).contains(&status) {
            args.list.rows[0].usage.clear();
            args.amount = 0;
            c.value = vec![(2, 0)];
        }
        c.body = args.to_body();
        if status == 0 || status == 2 {
            assert_eq!(refused(&s, c), status::MALFORMED);
        } else {
            let (_, out) = ok(&s, c);
            let expected: &[u128] = if matches!(status, 1 | 6) {
                &[250_000_000_000]
            } else {
                &[]
            };
            assert_eq!(referral_amount(&out), expected, "status {status}");
        }
    }
}

/// N1, B13: a stranger opens the Book of a new model and sells a new endpoint in it, and a buyer
/// orders there; no permission is asked for, so nothing goes to the parameters contract.
#[test]
fn a_new_model_and_a_new_endpoint_need_no_permission() {
    let model = tee_market_api::ModelName::new(b"new/model").unwrap();
    let s = shared();
    let address = k1::book(&s, &model, 0);
    let deployed = testing::init::<Book>(Call::new(
        avm(address),
        Caller::External([0x57; 32]),
        0xd3,
        envelope(
            s.ids.packages.book,
            s.gosh,
            &k1::book_salt(&model, 0),
            &k1::shared_init(&s),
        ),
        NOW,
    ));
    assert_eq!(deployed.status_code, 0);
    let provider = endpoint(b"never-seen-before");
    let mut args = sell_args(STRANGER, NOW.into());
    args.offer.provider = provider.clone();
    let preimage = offer_preimage_with_boost(
        &address,
        &args.wallet_pubkey,
        &args.offer,
        args.expires_at,
        args.add_slots,
        args.slot_backing,
        0,
        0,
        args.signed_at,
    )
    .unwrap();
    args.offer_sig = miner(STRANGER).sign(&sha256(&preimage)).to_bytes();
    let mut sale = to(
        wallet(STRANGER),
        method::MARKET_SELL,
        args.to_body(),
        OFFER_DEAL_FEE,
        NOW,
    );
    sale.to = avm(address);
    let state = synced(&testing::state(&deployed));
    let (state, sold) = ok(&state, sale);
    assert_eq!(book(&state).offers[0].provider, provider);
    let mut order = OrderArgs::from_body(&order_body_for(&provider, PRICES, CTX)).unwrap();
    order.seller_wallet = wallet(STRANGER);
    let mut order = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        order.to_body(),
        money(),
        NOW + 1,
    );
    order.to = avm(address);
    let (_, bought) = ok(&state, order);
    assert_eq!(book(&testing::state(&bought)).order_counter, 1);
    for out in [&deployed, &sold, &bought] {
        assert!(sent_to(out, params()).is_empty());
        assert!(out
            .outbound_intents
            .iter()
            .all(|m| m.destination != avm(params())));
        // MK-02: nor is an event of the parameters contract read for them.
        assert!(out.outbound_event_reads.is_empty());
    }
}

/// G6: a withdrawal pays the seller that sold; a sponsor named in its body is `malformed`, and no
/// method moves the Book's money to a named account.
#[test]
fn a_withdrawal_names_no_sponsor() {
    let sponsor = wallet(77);
    let own = to(
        wallet(SELLER),
        method::MARKET_WITHDRAW,
        Vec::new(),
        0,
        NOW + 1,
    );
    let (_, out) = ok(&listed(), own.clone());
    assert!(!sent_to(&out, wallet(SELLER)).is_empty());
    assert!(sent_to(&out, sponsor).is_empty());
    let mut named = own.clone();
    let body = [&own.body[4..], &sponsor.0].concat();
    named.body = common::abi_bytes(&body);
    assert_eq!(refused(&listed(), named), status::MALFORMED);
    let mut transfer = own;
    transfer.method = method::MINER_ORDER_TRANSFER;
    transfer.body = common::abi_bytes(&sponsor.0);
    assert_eq!(refused(&listed(), transfer), status::MALFORMED);
}

/// B4, G11: over the whole life of an ordinary deal the Book asks only for the callback of the
/// Stream's deploy; a payment has no receipt, and a repeated deploy callback pays nothing more.
#[test]
fn an_ordinary_deal_has_one_callback_and_no_receipt() {
    let mut s = ready();
    let mut outputs = Vec::new();
    let mut run = |s: &mut Vec<u8>, c: Call| {
        let out = call(s, c);
        assert_eq!(out.status_code, 0, "{out:?}");
        *s = testing::applied(s, &out);
        outputs.push(out);
    };
    run(&mut s, sale(sell(SELLER, NOW.into())));
    let order = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        order_body(PRICES, CTX),
        money(),
        NOW + 1,
    );
    let deal = dealt(&call(&s, order.clone()));
    run(&mut s, order);
    for amount in [40, 0, 40] {
        let c = capacity_callback(deal.stream, 0, amount, StateOutputMode::FullReplace);
        run(&mut s, c);
    }
    run(&mut s, funded_closed(&deal, 1, 1_000));
    run(&mut s, ended(&deal));
    let asked: Vec<_> = outputs
        .iter()
        .flat_map(|o| &o.callback_intents)
        .map(|c| c.handler_method_id)
        .collect();
    assert_eq!(asked, [method::MARKET_DEPLOYED]);
    let to_stream: Vec<_> = outputs
        .iter()
        .flat_map(|o| sent_to(o, deal.stream))
        .collect();
    assert_eq!(to_stream.len(), 2, "the deploy and one forwarded reserve");
    assert_eq!(to_stream[1], 40);
}

/// B1, G10: each otherwise admissible message carries the original miner
/// signature, except for the one signed by the wallet owner instead.
#[test]
fn the_book_distinguishes_the_wallet_signer_from_the_registered_miner() {
    let owner = SigningKey::from_bytes(&[0x38; 32]);
    let owner_key = owner.verifying_key().to_bytes();
    let mut original = sell_args(SELLER, NOW.into());
    original.wallet_pubkey = owner_key;
    sign_sell_args(&mut original, &miner(SELLER));
    let caller = k1::wallet(&shared(), &owner_key);
    let send = |args: &SellArgs| {
        to(
            caller,
            method::MARKET_SELL,
            args.to_body(),
            OFFER_DEAL_FEE,
            NOW,
        )
    };
    let state = ready();
    for field in ["rate", "endpoint", "signer"] {
        let mut other = original.clone();
        match field {
            "rate" => chat_line(&mut other.offer.rates, 4, 0).price -= 1,
            "endpoint" => other.offer.provider[8] = b'b',
            "signer" => sign_sell_args(&mut other, &owner),
            _ => unreachable!(),
        }
        assert_eq!(refused(&state, send(&other)), status::BAD_OFFER, "{field}");
        sign_sell_args(&mut other, &miner(SELLER));
        let (stored, _) = ok(&state, send(&other));
        assert_eq!(book(&stored).offers.len(), 1);
    }
    let (stored, _) = ok(&state, send(&original));
    assert_eq!(book(&stored).offers[0].provider, original.offer.provider);
    assert_eq!(
        book(&stored).offers[0].rates_sha256,
        original.offer.rates.digest()
    );
}
