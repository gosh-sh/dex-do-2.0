//! B1, B4, B6, G3 and G12: the rates of an offer with keyed price tiers, from the signed `sell` to the order,
//! the events of the deal and a later change of the offer. The bytes are written here by hand.
use super::*;

/// G12: the big-endian bytes of `rates`.
fn wire(rates: &Rates) -> Vec<u8> {
    let mut out = rates.text_sha256.to_vec();
    out.extend((rates.lines.len() as u16).to_be_bytes());
    for line in &rates.lines {
        out.extend([line.kind, line.size, line.variant]);
        out.extend(line.up_to.to_be_bytes());
        out.extend(line.price.to_be_bytes());
    }
    out
}

/// A signed offer of `SELLER` with these rates; it adds two slots.
fn offered(rates: Rates, signed_at: u32) -> Call {
    let dated = sell_args(SELLER, signed_at.into());
    let mut args = args_v4(1);
    (args.signed_at, args.expires_at) = (dated.signed_at, dated.expires_at);
    args.add_slots = 2;
    args.offer.rates = rates;
    args.slot_backing = v4_slot_fee().max(economics::deal_network_fee_for_rates(&args.offer.rates));
    if let Some(preimage) = args.preimage(&me()) {
        args.offer_sig = miner(SELLER).sign(&sha256(&preimage)).to_bytes();
    }
    let funds = 2 * args.slot_backing;
    to(
        wallet(SELLER),
        method::MARKET_SELL,
        args.to_body(),
        funds,
        signed_at,
    )
}

fn ordered(rates: Rates, time: u32) -> Call {
    let body = order_v4(rates).to_body();
    let money = 1_000_000_000_000_000_000_000_000_000_000;
    to(wallet(BUYER), method::MARKET_ORDER, body, money, time)
}

/// The same order as a covered purchase, and the Book that knows its referral.
pub(super) fn covered(state: &[u8], rates: Rates) -> (Vec<u8>, Call) {
    let (mut call, mut r) = covered_order(1, 10 * covered_money(), 5, wallet(42));
    let mut args = OrderArgs::from_body(&call.body).unwrap();
    args.rates = rates;
    call.body = args.to_body();
    let mut value = Vec::new();
    vec![tee_market_api::Amount {
        currency_id: SHELL_CURRENCY_ID,
        amount: 10 * covered_money() + tee_market_api::book_call_funding(method::MARKET_ORDER),
    }]
    .encode(&mut value);
    r.purchase_sha256 = Purchase {
        buyer_wallet: wallet(BUYER).0,
        nonce: 7,
        book: me().0,
        method: method::MARKET_ORDER,
        value,
        fuel_fee_shells: 5,
        body_sha256: sha256(&call.body),
        authorization_id: [1; 32],
    }
    .sha256();
    (ok(state, referral_call(lease_of(&r), &r, NOW)).0, call)
}

/// §3.1: the event with the rates stands directly behind the one that opens or extends the deal.
#[test]
fn the_rates_of_a_deal_follow_the_event_of_its_deploy() {
    for rows in [1, 2, 3] {
        let (state, stored) = listed_v4(rows);
        let expected = wire(&rates_v4(rows));
        assert_eq!(expected.len(), 34 + 15 * 5 * rows);
        let field = |e: &EventIntent, name: &str| {
            let of = testing::fields(e);
            of.into_iter().find(|(n, _)| n == name).unwrap().1
        };
        let offer = &stored.event_intents[0];
        let opening = &stored.event_intents[1];
        assert_eq!(opening.event_name, "tee.offer.endpoint");
        assert_eq!(field(offer, "rates_sha256"), rates_v4(rows).digest());
        let revealed = testing::joined_numbered(&stored.event_intents, "tee.offer.list", "data");
        assert_eq!(revealed, expected);
        let (with_referral, covered) = covered(&state, rates_v4(rows));
        for (first, state, call) in [
            (
                "tee.stream.deployed",
                &state,
                ordered(rates_v4(rows), NOW + 1),
            ),
            ("tee.stream.extended", &with_referral, covered),
        ] {
            let (_, out) = ok(state, call);
            let named = |name: &str| out.event_intents.iter().position(|e| e.event_name == name);
            let at = named(first).unwrap();
            assert_eq!(named("tee.stream.rates"), Some(at + 1), "{first}");
            let e = &out.event_intents[at + 1];
            assert_eq!(names(e), ["part", "parts", "rates", "stream"]);
            assert_eq!(
                testing::joined_numbered(&out.event_intents, "tee.stream.rates", "rates"),
                expected
            );
            let (stream, _, _) = deal_v4(&out);
            let decoded = decode_event_fields(&e.fields_binary).unwrap();
            let address = &decoded.iter().find(|f| f.name == "stream").unwrap().value;
            assert_eq!(*address, EventValue::Address(avm(stream)));
            assert!(testing::event_size(e) <= 500, "{first}, {rows} rows");
        }
    }
}

/// B4: an order names the rates byte for byte.
#[test]
fn an_order_with_any_other_rates_is_refused() {
    let offer = rates_v4(2);
    let (state, _) = listed_v4(2);
    ok(&state, ordered(offer.clone(), NOW + 1));
    let mut others = 0;
    for at in 0..wire(&offer).len() {
        let mut bytes = wire(&offer);
        bytes[at] ^= 1;
        let Ok(changed) = Rates::from_bytes(&bytes) else {
            continue;
        };
        if changed != offer {
            let code = refused(&state, ordered(changed, NOW + 1));
            assert_eq!(code, status::TERMS_CHANGED, "byte {at}");
            others += 1;
        }
    }
    // Each of the fourteen numbers was changed in its last byte at least.
    assert!(others >= 14, "{others}");
    // The rows in the other order do not rise, so they are no rates at all.
    let mut turned = offer.clone();
    turned.lines.reverse();
    let code = refused(&state, ordered(turned, NOW + 1));
    assert_eq!(code, status::MALFORMED);
    let mut short = offer.clone();
    short.lines.pop();
    let code = refused(&state, ordered(short, NOW + 1));
    assert_eq!(code, status::TERMS_CHANGED);
}

/// B1, G3: which rates an offer can have. A price for written tokens may stand above the input price.
#[test]
fn an_offer_accepts_valid_keyed_tiers_and_rejects_invalid_order_and_cached_prices() {
    let mut rates = rates_v4(3);
    for kind in 0..5 {
        for (i, bound) in [1000, 2000, 3000].into_iter().enumerate() {
            chat_line(&mut rates, kind, i).up_to = bound;
        }
    }
    let with = |change: &dyn Fn(&mut Rates)| {
        let mut r = rates.clone();
        change(&mut r);
        r
    };
    for valid in [
        rates.clone(),
        with(&|r| r.lines.retain(|l| l.up_to == 3000)),
        with(&|r| {
            let price = chat_prices(r, 0).input;
            chat_line(r, 2, 0).price = price + 1;
        }),
        with(&|r| r.lines.iter_mut().for_each(|l| l.price = 0)),
        with(&|r| {
            let price = chat_prices(r, 2).input;
            chat_line(r, 1, 2).price = price;
        }),
        with(&|r| {
            let mut more: Vec<_> = r
                .lines
                .iter()
                .filter(|l| l.up_to == 3000)
                .copied()
                .collect();
            for l in &mut more {
                l.up_to = 4000;
            }
            r.lines.extend(more);
            r.lines.sort_by_key(|l| (l.key(), l.up_to));
        }),
    ] {
        let (raw, _) = ok(&ready(), offered(valid.clone(), NOW));
        let state = State::open(&raw).unwrap();
        let i = state
            .find(wallet(SELLER), &sha256(ENDPOINT))
            .unwrap()
            .unwrap();
        assert_eq!(state.offer(i).unwrap().rates_sha256, valid.digest());
    }
    for (what, bad) in [
        ("empty", with(&|r| r.lines.clear())),
        ("equal bound", with(&|r| chat_line(r, 0, 1).up_to = 1000)),
        (
            "decreasing bound",
            with(&|r| chat_line(r, 0, 1).up_to = 999),
        ),
        (
            "cached above input",
            with(&|r| {
                let price = chat_prices(r, 2).input;
                chat_line(r, 1, 2).price = price + 1;
            }),
        ),
        ("invalid kind", with(&|r| r.lines[0].kind = 26)),
    ] {
        assert_eq!(
            refused(&ready(), offered(bad, NOW)),
            status::MALFORMED,
            "{what}"
        );
    }
}

/// G10: the signature counts only over the bytes under the tag of this form.
#[test]
fn an_offer_signed_under_another_tag_is_refused() {
    let mut args = args_v4(3);
    let preimage = args.preimage(&me()).unwrap().to_vec();
    let bytes = preimage.strip_prefix(b"tee-market/v5/offer\0").unwrap();
    for (tag, taken) in [
        ("tee-market/v5/offer", true),
        ("tee-market/v4/offer", false),
        ("tee-market/v5/tee-offer", false),
    ] {
        let signed = [tag.as_bytes(), &[0], bytes].concat();
        args.offer_sig = miner(SELLER).sign(&sha256(&signed)).to_bytes();
        let funds = 3 * v4_slot_fee();
        let call = to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            funds,
            NOW,
        );
        if taken {
            ok(&ready(), call);
        } else {
            assert_eq!(refused(&ready(), call), status::BAD_OFFER, "{tag}");
        }
    }
}

/// B2, B3, B6: a deal keeps its rates when the offer is renewed, or withdrawn and made again: its money and
/// its results go on, while a new order needs the new rates.
#[test]
fn a_deal_outlives_the_offer_it_was_ordered_from() {
    let (listed, _) = listed_v4(2);
    let (ordered_from, out) = ok(&listed, ordered(rates_v4(2), NOW + 1));
    let (stream, _, terms) = deal_v4(&out);
    let withdraw = to(
        wallet(SELLER),
        method::MARKET_WITHDRAW,
        Vec::new(),
        0,
        NOW + 2,
    );
    let (withdrawn, _) = ok(&ordered_from, withdraw);
    assert!(book(&withdrawn).offers.is_empty());
    let mut other = rates_v4(1);
    other.lines.iter_mut().for_each(|l| l.up_to = CTX / 2);
    chat_line(&mut other, 0, 0).price += 1;
    for before in [ordered_from, withdrawn] {
        let (state, _) = ok(&before, offered(other.clone(), NOW + 3));
        let old = refused(&state, ordered(rates_v4(2), NOW + 4));
        assert_eq!(old, status::TERMS_CHANGED);
        let (_, out) = ok(&state, ordered(other.clone(), NOW + 4));
        assert_eq!(deal_v4(&out).2.seller.rates, other);

        let next = to(
            wallet(BUYER),
            method::MARKET_NEXT,
            stream.to_body(),
            7_000,
            NOW + 4,
        );
        let (_, out) = ok(&state, next);
        let [fund] = &out.outbound_intents[..] else {
            panic!("one fund: {out:?}")
        };
        assert_eq!(
            (fund.destination, fund.method_id, fund.extra[0].amount),
            (
                avm(stream),
                method::STREAM_FUND,
                7_000 + tee_market_api::STREAM_FUND_RETURN_FUNDING
            )
        );
        let result = |status, tokens: u64, amount, commission| {
            let entry = ClosedEntry {
                status,
                code: 200,
                input: tokens,
                cached: 0,
                output: tokens,
                write_short: 0,
                write_long: 0,
                first_token_ms: 1,
                generation_ms: 1,
                amount,
            };
            let args = closed_report(
                1,
                entry,
                terms.seller.wallet,
                terms.seller.rates.clone(),
                sha256(ENDPOINT),
            );
            to(
                stream,
                method::MARKET_CLOSED,
                args.to_body(),
                commission,
                NOW + 5,
            )
        };
        for (status, tokens, amount, commission) in [(1, 9, 77, 1), (3, 0, 0, 0)] {
            let (after, out) = ok(&state, result(status, tokens, amount, commission));
            let [e, rows] = &out.event_intents[..] else {
                panic!("result and rows: {out:?}")
            };
            assert_eq!(rows.event_name, "tee.request.rows");
            assert_eq!(e.event_name, "tee.request.closed");
            assert_eq!(testing::field(e, "amount"), Some(amount));
            assert_eq!(testing::field(e, "commission"), Some(commission));
            if status == 3 {
                assert_eq!(book(&after).boosts, book(&state).boosts);
            }
        }
        let mut foreign = result(1, 9, 77, 1);
        foreign.from = Caller::Internal(avm(wallet(STRANGER)));
        assert_eq!(refused(&state, foreign), status::UNAUTHORIZED);
    }
}

#[test]
fn the_seller_key_and_the_miner_key_do_different_jobs_in_a_sale_and_its_renewal() {
    let make = |sender, args: &SellArgs, time| {
        to(
            sender,
            method::MARKET_SELL,
            args.to_body(),
            u128::from(args.add_slots) * args.slot_backing,
            time,
        )
    };
    let seller = wallet(SELLER);
    let original = args_v4(2);
    let first = make(seller, &original, NOW);
    for sender in [wallet(STRANGER), wallet(BUYER)] {
        assert_eq!(refused(&ready(), make(sender, &original, NOW)), 1001);
    }
    let mut other = original.clone();
    other.wallet_pubkey = [BUYER; 32];
    assert_eq!(refused(&ready(), make(seller, &other, NOW)), 1001);
    let (listed, notice) = ok(&ready(), first);
    assert_eq!(book(&listed).offers.len(), 1);
    assert!(notice.event_intents.len() >= 3);
    assert_eq!(notice.event_intents[1].event_name, "tee.offer.endpoint");
    let mut next = original.clone();
    next.add_slots = 0;
    next.signed_at += 1;
    sign_sell_args(&mut next, &miner(SELLER));
    let before = book(&listed);
    for change in 0..5 {
        let mut bad = next.clone();
        let now = NOW + 1;
        match change {
            0 => bad.offer_sig[0] ^= 1,
            1 => chat_line(&mut bad.offer.rates, 4, 0).price += 1,
            2 => bad.offer.provider = endpoint(b"changed"),
            3 => sign_sell_args(&mut bad, &miner(BUYER)),
            _ => {
                bad.expires_at = bad.signed_at + u64::from(values().offer_lifetime_s) + 1;
                sign_sell_args(&mut bad, &miner(SELLER));
            }
        }
        assert_eq!(
            refused(&listed, make(seller, &bad, now)),
            1303,
            "case {change}"
        );
        assert_eq!(book(&listed), before);
    }
    let mut unknown = next.clone();
    unknown.offer.provider = endpoint(b"unknown");
    sign_sell_args(&mut unknown, &miner(SELLER));
    assert_eq!(refused(&listed, make(seller, &unknown, NOW + 1)), 1303);
    let (after, _) = ok(&listed, make(seller, &next, NOW + 1));
    let renewed = book(&after);
    assert_eq!(renewed.offers.len(), 1);
    assert_eq!(renewed.offers[0].signed_at, next.signed_at);
    assert_eq!(renewed.offers[0].remaining_slots, 3);
}

#[test]
fn the_endpoint_rates_and_backing_of_each_version_can_be_recovered_from_the_store_and_the_deploy() {
    for n in 1..=3 {
        let (raw, out) = listed_v4(n);
        let args = args_v4(n);
        let b = book(&raw);
        let [record] = b.offers.as_slice() else {
            panic!("one stored offer")
        };
        let notice = &out.event_intents[0];
        let opening = &out.event_intents[1];
        assert_eq!(opening.event_name, "tee.offer.endpoint");
        assert_eq!(
            testing::fields(opening)
                .into_iter()
                .find(|(k, _)| k == "endpoint")
                .unwrap()
                .1,
            ENDPOINT
        );
        let fields = testing::fields(notice);
        let field = |key: &str| fields.iter().find(|(k, _)| k == key).unwrap().1.clone();
        assert_eq!(record.stored_at, u64::from(NOW));
        assert_eq!(record.signed_at, args.signed_at);
        assert_eq!(record.expires_at, args.expires_at);
        assert_eq!(record.slot_backing, args.slot_backing);
        assert_eq!(record.provider, ENDPOINT);
        assert_eq!(record.rates_sha256, args.offer.rates.digest());
        assert_eq!(field("provider"), sha256(&record.provider));
        assert_eq!(field("rates_sha256"), args.offer.rates.digest());
        let (_, deployment) = ok(&raw, ordered(rates_v4(n), NOW + 1));
        let (address, count, terms) = deal_v4(&deployment);
        let first = deployment
            .event_intents
            .iter()
            .find(|e| e.event_name == "tee.stream.deployed")
            .unwrap();
        let mut packed = Vec::new();
        packed.extend(address.account_id());
        packed.extend(terms.seller.wallet.0);
        packed.extend(terms.buyer_wallet.0);
        packed.extend(terms.buyer_pubkey);
        packed.extend(terms.buyer_box_pubkey);
        packed.extend(terms.seller.miner_pubkey);
        packed.extend(terms.seller.tls_spki_sha256);
        packed.extend(u64::from(terms.commission_bp).to_be_bytes());
        packed.extend(count.to_be_bytes());
        packed.extend(terms.deal_money.to_be_bytes());
        packed.push(32);
        packed.extend(sha256(ENDPOINT));
        assert_eq!(packed.len(), 353);
        assert_eq!(testing::fields(first), [("terms".into(), packed)]);
        assert_eq!(terms.seller.provider, ENDPOINT);
        assert_eq!(terms.seller.rates.digest(), record.rates_sha256);
        let mut renewal = args;
        chat_line(&mut renewal.offer.rates, 4, 0).price += 1;
        renewal.add_slots = 0;
        renewal.signed_at += 2;
        sign_sell_args(&mut renewal, &miner(SELLER));
        let (changed, output) = ok(
            &raw,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                renewal.to_body(),
                0,
                NOW + 2,
            ),
        );
        let refreshed = &book(&changed).offers[0];
        assert_eq!(refreshed.stored_at, u64::from(NOW + 2));
        assert_eq!(refreshed.rates_sha256, renewal.offer.rates.digest());
        assert_eq!(refreshed.remaining_slots, 3);
        assert_eq!(
            testing::fields(&output.event_intents[0])
                .iter()
                .find(|(name, _)| name == "rates_sha256")
                .unwrap()
                .1,
            renewal.offer.rates.digest()
        );
    }
}

#[test]
fn an_order_needs_a_current_snapshot_a_live_version_and_the_two_exact_sized_identifiers() {
    let (state, _) = listed_v4(2);
    let terms = order_v4(rates_v4(2));
    let send = |body: Vec<u8>, time| {
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            body,
            10 * money(),
            time,
        )
    };
    let order = send(terms.to_body(), NOW + 1);
    let missing = testing::call::<Book>(&state, order.clone());
    assert_eq!(missing.status_code, 1005);
    assert!(missing.outbound_intents.is_empty() && missing.state_update.is_none());
    for name in ["provider", "buyer_box_pubkey"] {
        let mut short = terms.to_body();
        let word = if name == "provider" {
            terms.provider.clone()
        } else {
            terms.buyer_box_pubkey.to_vec()
        };
        let start = short.windows(32).position(|s| s == word).unwrap();
        short.remove(start);
        let actual = (short.len() - 4) as u32;
        short[..4].copy_from_slice(&actual.to_le_bytes());
        assert_eq!(refused(&state, send(short, NOW + 1)), 1002, "{name}");
    }
    for change in 0..2 {
        let mut wrong = terms.clone();
        if change == 0 {
            wrong.provider[0] ^= 1;
        } else {
            wrong.seller_wallet = wallet(STRANGER);
        }
        assert_eq!(refused(&state, send(wrong.to_body(), NOW + 1)), 1301);
    }
    let e = book(&state).offers[0].expires_at as u32;
    assert_eq!(refused(&state, send(terms.to_body(), e)), 1301);
    let (next, out) = ok(&state, send(terms.to_body(), e - 1));
    assert_eq!(book(&next).offers[0].remaining_slots, 2);
    let (_, _, deal) = deal_v4(&out);
    assert_eq!(deal.seller.rates, terms.rates);
}

#[test]
fn the_shape_of_each_quote_and_the_registration_are_checked_before_the_first_slot_is_stored() {
    let source = ready();
    let valid = args_v4(2);
    let send = |caller, args: &SellArgs| {
        to(
            caller,
            method::MARKET_SELL,
            args.to_body(),
            3 * v4_slot_fee(),
            NOW,
        )
    };
    let request = send(wallet(SELLER), &valid);
    let missing = testing::call::<Book>(&source, request);
    assert_eq!(missing.status_code, 1005);
    assert!(missing.state_update.is_none() && missing.outbound_intents.is_empty());
    assert_eq!(refused(&source, send(wallet(STRANGER), &valid)), 1001);
    let mut same = valid.clone();
    let price = chat_prices(&same.offer.rates, 0).input;
    chat_line(&mut same.offer.rates, 1, 0).price = price;
    sign_sell_args(&mut same, &miner(SELLER));
    let (stored, _) = ok(&source, send(wallet(SELLER), &same));
    assert_eq!(
        book(&stored).offers[0].rates_sha256,
        same.offer.rates.digest()
    );
    for fix in 0..5 {
        let mut bad = valid.clone();
        let rows = &mut bad.offer.rates.lines;
        match fix {
            0 => rows.clear(),
            1 => rows[0].kind = 26,
            2 => rows[1].up_to = rows[0].up_to,
            3 => {
                let price = chat_prices(&bad.offer.rates, 0).input;
                chat_line(&mut bad.offer.rates, 1, 0).price = price + 1;
            }
            _ => bad.offer.provider = b"https://API.example.com/v1".to_vec(),
        }
        let call = send(wallet(SELLER), &bad);
        assert_eq!(refused(&source, call), 1002, "case {fix}");
    }
}

#[test]
fn a_new_endpoint_fixes_one_public_digest_and_a_canonical_string_only() {
    for s in [
        &b"https://API.example.org/v1"[..],
        &b"https://api.example.org:443"[..],
        &b"https://api.example.org/"[..],
    ] {
        let mut args = args_v4(1);
        args.offer.provider = s.to_vec();
        let call = to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            3 * v4_slot_fee(),
            NOW,
        );
        assert_eq!(refused(&ready(), call), 1002);
    }
    let (raw, out) = listed_v4(1);
    let b = book(&raw);
    let stored = &b.offers[0];
    assert_eq!(stored.provider_id, sha256(&stored.provider));
    assert_eq!(stored.provider, ENDPOINT);
    assert!(testing::fields(&out.event_intents[0])
        .contains(&("provider".to_owned(), sha256(ENDPOINT).to_vec())));
}

#[test]
fn the_two_handover_bits_are_booleans_even_when_no_money_moves() {
    let (state, stream) = with_deal();
    for flag in [0u8, 1, 2] {
        let mut call = ended(&stream);
        assert_eq!(call.body.len(), 69);
        call.body[4] = flag;
        let out = super::call(&state, call);
        assert_eq!(out.status_code, if flag == 2 { 1002 } else { 0 });
        if flag == 2 {
            assert!(
                out.state_update.is_none()
                    && out.event_intents.is_empty()
                    && out.outbound_intents.is_empty()
            );
        } else {
            assert_eq!(out.status_code, 0);
            assert!(out
                .outbound_intents
                .iter()
                .all(|i| i.method_id == method::RECEIVE));
        }
    }
}

#[test]
fn admission_requires_the_miners_exact_bytes_and_no_later_wallet_edit_can_hide_the_change() {
    let original = args_v4(3);
    let send = |changed: &SellArgs| {
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            changed.to_body(),
            3 * v4_slot_fee(),
            NOW,
        )
    };
    let digest = sha256(&original.offer.provider);
    for counter in 0..3 {
        let mut bad = original.clone();
        match counter {
            0 => chat_line(&mut bad.offer.rates, 4, 0).price += 1,
            1 => bad.offer.provider = endpoint(b"b"),
            _ => sign_sell_args(&mut bad, &miner(BUYER)),
        }
        let out = call(&ready(), send(&bad));
        assert_eq!(out.status_code, 1303);
        assert!(out.state_update.is_none() && out.event_intents.is_empty());
    }
    let (after, _) = ok(&ready(), send(&original));
    assert_eq!(book(&after).offers[0].provider_id, digest);
    assert_eq!(
        book(&after).offers[0].rates_sha256,
        original.offer.rates.digest()
    );
}

#[test]
fn an_order_short_of_the_last_unit_never_advances_the_counter_or_keeps_a_partial_deploy() {
    let before = listed_with_slots(3);
    let backing = book(&before).offers[0].slot_backing;
    let mut bid = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        order_body(PRICES, CTX),
        money(),
        NOW + 1,
    );
    let offered = bid.value[0].1;
    let (after, out) = ok(&before, bid.clone());
    let deal = dealt(&out);
    let next = book(&after);
    let [stored] = next.offers.as_slice() else {
        panic!("one listing")
    };
    assert_eq!(deal.counter, 1);
    assert_eq!(deal.terms.handover_backing, backing);
    assert_eq!((stored.remaining_slots, stored.funds), (2, 2 * backing));
    assert_eq!(book(&after).order_counter, 1);
    bid.value[0].1 = offered - 1;
    let answer = call(&before, bid);
    assert_eq!(answer.status_code, 1007);
    assert!(
        answer.state_update.is_none()
            && answer.outbound_intents.is_empty()
            && answer.event_intents.is_empty()
    );
}

#[test]
fn the_latest_snapshot_must_come_from_parameters_even_if_the_rest_of_the_ring_is_exact() {
    use market_ring::tests::{input_reads, ring_part};
    let source = ready();
    let sale = offered(rates_v4(1), NOW);
    let market_class = tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes());
    let market_class = u64::from_le_bytes(market_class[..8].try_into().unwrap());
    let field = encode_event_fields(&[EventField {
        name: "market".into(),
        value: EventValue::Data(market_json(&values())),
    }])
    .unwrap();
    let raw = |owner| {
        input_reads(
            &source,
            &sale,
            &[(
                avm(owner),
                market_class,
                ring_part(
                    market_class,
                    event::PARAMS_MARKET,
                    owner,
                    std::slice::from_ref(&field),
                ),
            )],
        )
    };
    for owner in [wallet(STRANGER), params()] {
        let input = raw(owner);
        let result = Book::process_message(decode_message_input(&input).unwrap());
        if owner == params() {
            assert_eq!(result.status_code, 0);
            assert_eq!(book(&testing::state(&result)).offers.len(), 1);
        } else {
            assert_eq!(result.status_code, 1005);
            assert!(
                result.state_update.is_none()
                    && result.event_intents.is_empty()
                    && result.outbound_intents.is_empty()
            );
        }
    }
}

/// G12: the envelope uses little-endian lengths. Each list or price
/// vector inside it is one Data field, with its own big-endian numbers.
#[test]
fn the_rate_vector_and_the_list_are_single_data_fields_at_both_widths() {
    for count in [1, 3] {
        let len = 34 + 15 * 5 * count;
        let (_, out) = listed_v4(count);
        let offered = &out.event_intents[0];
        let opening = &out.event_intents[1];
        assert_eq!(opening.event_name, "tee.offer.endpoint");
        let rates = wire(&rates_v4(count));
        assert_eq!(rates.len(), len);
        let mut fields = offered.fields_binary.as_slice();
        let n = u16::from_le_bytes(fields[..2].try_into().unwrap());
        fields = &fields[4..];
        let mut found = 0;
        for _ in 0..n {
            let name = usize::from(u16::from_le_bytes(fields[..2].try_into().unwrap()));
            let length = usize::from(u16::from_le_bytes(fields[3..5].try_into().unwrap()));
            let (field, rest) = fields.split_at(5 + name + length);
            if &field[5..5 + name] == b"rates_sha256" {
                assert_eq!((field[2], length), (7, 32));
                assert_eq!(field[5 + name..], rates_v4(count).digest());
                found += 1;
            }
            fields = rest;
        }
        assert!(fields.is_empty());
        assert_eq!(found, 1);
        for amount in [0u128, 1, u128::MAX] {
            let short = if amount == u128::MAX {
                u64::MAX
            } else {
                u64::try_from(amount).unwrap()
            };
            let ids = [0u64, 1, u64::MAX].map(u64::to_be_bytes).concat();
            let items = [
                ("amount", EventValue::U128(amount)),
                ("byte", EventValue::Data(vec![amount as u8])),
                ("count", EventValue::U64(short)),
                ("flag", EventValue::U64(u64::from(amount != 0))),
                ("list", EventValue::Data(ids)),
                ("rates", EventValue::Data(rates.clone())),
            ];
            let sdk = items
                .iter()
                .map(|(k, v)| EventField {
                    name: (*k).into(),
                    value: v.clone(),
                })
                .collect::<Vec<_>>();
            let fields = common::event_fields(&items);
            let returned = decode_event_fields(&fields).unwrap();
            assert_eq!(returned.len(), items.len());
            assert_eq!(returned[0].value, EventValue::U128(amount));
            assert_eq!(returned[2].value, EventValue::U64(short));
            let EventValue::Data(raw) = &returned[4].value else {
                panic!("one list")
            };
            assert_eq!(raw.len(), 24);
            assert_eq!(
                raw.as_chunks::<8>()
                    .0
                    .iter()
                    .map(|p| u64::from_be_bytes(*p))
                    .collect::<Vec<_>>(),
                [0, 1, u64::MAX]
            );
            assert_eq!(
                common::event_fields(&items),
                encode_event_fields(&sdk).unwrap()
            );
        }
    }
}

#[test]
fn signed_offer_text_is_opened_in_order_and_not_stored_as_bulk_state() {
    let mut args = args_v4(2);
    args.offer.text = (0..1_024).map(|i| (i % 251) as u8).collect();
    args.offer.rates.text_sha256 = sha256(&args.offer.text);
    sign_sell_args(&mut args, &miner(SELLER));
    let send = |a: &SellArgs| {
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            a.to_body(),
            u128::from(a.add_slots) * a.slot_backing,
            NOW,
        )
    };
    let (state, out) = ok(&ready(), send(&args));
    let mut expected = wire(&args.offer.rates);
    expected.extend_from_slice(&args.offer.text);
    let chunks: Vec<_> = out
        .event_intents
        .iter()
        .filter(|e| e.event_name == "tee.offer.list")
        .collect();
    assert!(chunks.len() > 1);
    assert!(chunks
        .iter()
        .all(|e| testing::event_size(e) <= common::MAX_EVENT_BYTES));
    assert_eq!(
        testing::joined_numbered(&out.event_intents, "tee.offer.list", "data"),
        expected
    );
    assert_eq!(
        book(&state).offers[0].rates_sha256,
        sha256(&wire(&args.offer.rates))
    );
    let mut altered = args.clone();
    altered.offer.text[0] ^= 1;
    assert_eq!(refused(&ready(), send(&altered)), status::BAD_OFFER);
    altered.offer.rates.text_sha256 = sha256(&altered.offer.text);
    assert_eq!(refused(&ready(), send(&altered)), status::BAD_OFFER);
    let (without_text, _) = listed_v4(2);
    assert_eq!(
        state.len(),
        without_text.len(),
        "the complete list and text are not persisted in Book"
    );
}
