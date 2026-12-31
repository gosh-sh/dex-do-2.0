//! B1 to B5: the allotments of an offer, what its signature binds and what an
//! order must match. Expected values come from the rules, not from the Book.
use super::*;

const UNIT: u128 = OFFER_DEAL_FEE;

/// The slots, the funds and the running liabilities of the only offer.
fn allotment(raw: &[u8]) -> (u32, u128, u128) {
    let b = book(raw);
    let [o] = b.offers.as_slice() else {
        panic!("one offer")
    };
    (
        o.remaining_slots,
        o.funds,
        State::open(raw).unwrap().liabilities,
    )
}

/// A signed version of `SELLER`'s offer that adds `slots` funded slots.
fn version(signed_at: u32, slots: u32) -> Call {
    to(
        wallet(SELLER),
        method::MARKET_SELL,
        sell_with_slots(SELLER, signed_at.into(), slots),
        u128::from(slots) * UNIT,
        signed_at,
    )
}

fn sale_of(seller: u8, provider: &[u8], slots: u32) -> Call {
    let mut args = sell_args(seller, NOW.into());
    args.offer.provider = provider.to_vec();
    args.add_slots = slots;
    sign_sell_args(&mut args, &miner(seller));
    to(
        wallet(seller),
        method::MARKET_SELL,
        args.to_body(),
        u128::from(slots) * UNIT,
        NOW,
    )
}

fn order_at(buyer: Address, body: Vec<u8>, time: u32) -> Call {
    to(buyer, method::MARKET_ORDER, body, money(), time)
}

#[test]
fn b2_a_version_keeps_the_remaining_slots_and_adds_only_its_own() {
    let order =
        |raw: &[u8], time| call(raw, order_at(wallet(BUYER), order_body(PRICES, CTX), time));
    let first = ok(&ready(), version(NOW, 3)).0;
    assert_eq!(allotment(&first), (3, 3 * UNIT, 3 * UNIT));
    let consumed = testing::state(&order(&first, NOW + 1));
    assert_eq!(allotment(&consumed), (2, 2 * UNIT, 2 * UNIT));

    // A renewal without new slots keeps the slots, their backing and the
    // liabilities; it does not restore the consumed slot.
    let renewed = ok(&consumed, version(NOW + 2, 0)).0;
    assert_eq!(allotment(&renewed), (2, 2 * UNIT, 2 * UNIT));
    let stored = &book(&renewed).offers[0];
    assert_eq!(
        (stored.signed_at, stored.stored_at, stored.expires_at),
        (u64::from(NOW) + 2, u64::from(NOW) + 2, u64::from(NOW) + 302)
    );
    assert_eq!(stored.slot_backing, UNIT);

    // The next version adds exactly its own funded slots.
    let extended = ok(&renewed, version(NOW + 3, 4)).0;
    assert_eq!(allotment(&extended), (6, 6 * UNIT, 6 * UNIT));

    // The renewed offer sells the two remaining slots and no third one.
    let one = testing::state(&order(&renewed, NOW + 3));
    assert_eq!(allotment(&one), (1, UNIT, UNIT));
    let none = testing::state(&order(&one, NOW + 4));
    assert!(book(&none).offers.is_empty());
    assert_eq!(
        refused(
            &none,
            order_at(wallet(BUYER), order_body(PRICES, CTX), NOW + 5)
        ),
        status::NO_OFFER
    );
}

/// B1 rejects an overflow: here only the count of sold slots overflows, while
/// the backing of all slots still fits.
#[test]
fn b1_the_count_of_sold_slots_never_wraps() {
    for (remaining, accepted) in [
        (u32::MAX - 2, true),
        (u32::MAX - 1, false),
        (u32::MAX, false),
    ] {
        let mut b = book(&listed_with_slots(1));
        b.offers[0].remaining_slots = remaining;
        b.offers[0].funds = u128::from(remaining) * UNIT;
        let state = encode(&b).0;
        if accepted {
            let all = u128::from(u32::MAX) * UNIT;
            assert_eq!(
                allotment(&ok(&state, version(NOW + 1, 2)).0),
                (u32::MAX, all, all)
            );
        } else {
            assert_ne!(refused(&state, version(NOW + 1, 2)), 0, "{remaining}");
        }
    }
}

/// G10: the signature binds the Book, which is the Book of one model.
#[test]
fn g10_an_offer_sells_only_the_model_it_was_signed_for() {
    let other_model = tee_market_api::ModelName::new(b"other").unwrap();
    let other = k1::book(&shared(), &other_model, 0);
    let ready_other = {
        let s = shared();
        let mut deploy = Call::new(
            avm(other),
            Caller::External([SELLER; 32]),
            0xd3,
            envelope(
                s.ids.packages.book,
                s.gosh,
                &k1::book_salt(&other_model, 0),
                &k1::shared_init(&s),
            ),
            NOW,
        );
        deploy.balance = Vec::new();
        synced(&testing::state(&testing::init::<Book>(deploy)))
    };
    let signed_for = |book: &Address| {
        let mut args = sell_args(SELLER, NOW.into());
        let preimage = offer_preimage_with_boost(
            book,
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
        args.offer_sig = miner(SELLER).sign(&sha256(&preimage)).to_bytes();
        args.to_body()
    };
    for (state, at) in [(ready(), me()), (ready_other, other)] {
        for signed in [me(), other] {
            let mut c = to(
                wallet(SELLER),
                method::MARKET_SELL,
                signed_for(&signed),
                UNIT,
                NOW,
            );
            c.to = avm(at);
            if signed == at {
                assert_eq!(book(&ok(&state, c).0).offers.len(), 1);
            } else {
                assert_eq!(refused(&state, c), status::BAD_OFFER);
            }
        }
    }
}

/// B4: an offer is orderable while `expires_at > now`. The seller's own order
/// is one that B7 prunes nothing for, so the order itself meets the expiry.
#[test]
fn b4_an_order_meets_an_offer_only_before_its_signed_expiry() {
    let s = listed();
    let expires_at = NOW + 300;
    assert_eq!(book(&s).offers[0].expires_at, u64::from(expires_at));
    for buyer in [wallet(BUYER), wallet(SELLER)] {
        let order = |time| order_at(buyer, order_body(PRICES, CTX), time);
        let deal = dealt(&ok(&s, order(expires_at - 1)).1);
        assert_eq!(deal.terms.buyer_wallet, buyer);
        for time in [expires_at, expires_at + 1] {
            assert_eq!(refused(&s, order(time)), status::NO_OFFER, "{time}");
        }
    }
}

/// B4: each of the five prices and the context length must equal the offer's.
#[test]
fn b4_an_order_names_every_frozen_term_of_the_offer() {
    let s = listed();
    // Twice the least money: no changed term is refused for its funding.
    let order = |prices, ctx| {
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(prices, ctx),
            2 * money(),
            NOW + 1,
        )
    };
    let deal = dealt(&ok(&s, order(PRICES, CTX)).1);
    assert_eq!(deal.terms.seller.rates, single_rates(PRICES, CTX));
    for (changed, prices, ctx) in [
        (
            "input",
            Prices {
                input: PRICES.input + 1,
                ..PRICES
            },
            CTX,
        ),
        (
            "input",
            Prices {
                input: PRICES.input - 1,
                ..PRICES
            },
            CTX,
        ),
        (
            "cached",
            Prices {
                cached: PRICES.cached + 1,
                ..PRICES
            },
            CTX,
        ),
        (
            "cached",
            Prices {
                cached: PRICES.cached - 1,
                ..PRICES
            },
            CTX,
        ),
        (
            "output",
            Prices {
                output: PRICES.output + 1,
                ..PRICES
            },
            CTX,
        ),
        (
            "output",
            Prices {
                output: PRICES.output - 1,
                ..PRICES
            },
            CTX,
        ),
        (
            "write_short",
            Prices {
                write_short: PRICES.write_short + 1,
                ..PRICES
            },
            CTX,
        ),
        (
            "write_long",
            Prices {
                write_long: PRICES.write_long - 1,
                ..PRICES
            },
            CTX,
        ),
        ("context_length", PRICES, CTX + 1),
        ("context_length", PRICES, CTX - 1),
    ] {
        assert_eq!(
            refused(&s, order(prices, ctx)),
            status::TERMS_CHANGED,
            "{changed}"
        );
    }
}

/// B4: the offer is the one of the named seller wallet and provider id.
#[test]
fn b4_an_order_finds_only_the_exact_seller_and_provider() {
    let other = endpoint(b"other");
    let s = ok(&ready(), sale_of(SELLER, ENDPOINT, 1)).0;
    let s = ok(&s, sale_of(STRANGER, &other, 1)).0;
    let order = |seller: Address, provider: &[u8]| {
        let mut args = OrderArgs::from_body(&order_body_for(provider, PRICES, CTX)).unwrap();
        args.seller_wallet = seller;
        order_at(wallet(BUYER), args.to_body(), NOW + 1)
    };
    for (seller, provider) in [(SELLER, ENDPOINT), (STRANGER, other.as_slice())] {
        let deal = dealt(&ok(&s, order(wallet(seller), provider)).1);
        assert_eq!(
            (deal.terms.seller.wallet, deal.terms.seller.provider),
            (wallet(seller), provider.to_vec())
        );
    }
    let one_byte_more = [ENDPOINT, b"/"].concat();
    for (seller, provider) in [
        (wallet(SELLER), other.as_slice()),
        (wallet(STRANGER), ENDPOINT),
        (wallet(SELLER), one_byte_more.as_slice()),
        (wallet(BUYER), ENDPOINT),
        (
            Address::new([0x66; 32], wallet(SELLER).account_id()),
            ENDPOINT,
        ),
    ] {
        assert_eq!(
            refused(&s, order(seller, provider)),
            status::NO_OFFER,
            "{seller:?}"
        );
    }
}

/// B4, B5, S1: a deal freezes the seller's registered keys, the order's two
/// fresh keys and the terms of the signed offer.
#[test]
fn b5_a_deal_freezes_the_signed_offer_and_the_keys_of_both_sides() {
    let key = miner(0x21);
    let mut args = sell_args(SELLER, NOW.into());
    args.registration.miner_pubkey = key.verifying_key().to_bytes();
    args.registration.tls_spki_sha256 = [0x71; 32];
    sign_sell_args(&mut args, &key);
    let s = ok(
        &ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            UNIT,
            NOW,
        ),
    )
    .0;
    let mut order = OrderArgs::from_body(&order_body(PRICES, CTX)).unwrap();
    order.buyer_pubkey = [0xa1; 32];
    order.buyer_box_pubkey = [0xa2; 32];
    let deal = dealt(&ok(&s, order_at(wallet(BUYER), order.to_body(), NOW + 1)).1);
    assert_eq!(
        deal.terms,
        StreamTerms {
            model_hash: MODEL,
            model_name: tee_market_api::ModelName::new(b"model").unwrap(),
            flags: 0,
            buyer_wallet: wallet(BUYER),
            buyer_pubkey: [0xa1; 32],
            buyer_box_pubkey: [0xa2; 32],
            seller: Seller {
                wallet: wallet(SELLER),
                miner_pubkey: key.verifying_key().to_bytes(),
                tls_spki_sha256: [0x71; 32],
                rates: single_rates(PRICES, CTX),
                provider: ENDPOINT.to_vec(),
            },
            commission_bp: 50,
            deal_money: money(),
            handover_backing: UNIT,
            covered: None,
            protected: None,
        }
    );
    // A key of 31 bytes is malformed: the box key starts after the seller's
    // address, the 4 + 32 bytes of the provider id and the buyer's first key.
    let mut short = tee_market_api::codec::body_bytes(&order.to_body())
        .unwrap()
        .to_vec();
    short.remove(64 + 36 + 32);
    assert_eq!(
        refused(
            &s,
            order_at(wallet(BUYER), common::abi_bytes(&short), NOW + 1)
        ),
        status::MALFORMED
    );
}

/// B3 with an unresolved order: the withdrawal pays back only the slots that
/// are left and touches neither another offer nor the deploy in flight.
#[test]
fn b3_a_withdrawal_takes_one_offer_and_no_order_in_flight() {
    let (kept, taken) = (endpoint(b"a"), endpoint(b"b"));
    let s = ok(&ready(), sale_of(SELLER, &kept, 3)).0;
    let s = ok(&s, sale_of(SELLER, &taken, 2)).0;
    let (s, out) = ok(
        &s,
        order_at(wallet(BUYER), order_body_for(&taken, PRICES, CTX), NOW + 1),
    );
    let deal = dealt(&out);
    let before = book(&s);
    let (withdrawn, out) = ok(
        &s,
        to(
            wallet(SELLER),
            method::MARKET_WITHDRAW,
            withdraw_body(&taken),
            0,
            NOW + 2,
        ),
    );
    assert_eq!(sent_to(&out, wallet(SELLER)), [UNIT]);
    assert_eq!(out.outbound_intents.len(), 1);
    let after = book(&withdrawn);
    let others: Vec<_> = before
        .offers
        .iter()
        .filter(|o| o.provider == kept)
        .cloned()
        .collect();
    assert_eq!((others.len(), others[0].remaining_slots), (1, 3));
    assert_eq!(after.offers, others);
    assert_eq!((before.deploying, after.deploying), (1, 1));
    let unresolved: Vec<_> = retained_of(&after)
        .into_iter()
        .filter(|r| !matches!(r, RetainedBookRecord::OfferReplay { .. }))
        .collect();
    assert_eq!(unresolved, retained_of(&before));

    // The original order still resolves: its failed deploy returns the whole
    // backing to the seller and the rest to the buyer (B14).
    let returned = money() - CALLBACK_FEE + UNIT;
    let failed = testing::state(&call(
        &withdrawn,
        capacity_callback(deal.stream, 63, returned, StateOutputMode::FullReplace),
    ));
    let (_, out) = ok(
        &failed,
        to(
            wallet(STRANGER),
            method::MARKET_RECLAIM,
            reclaim_body(&deal),
            0,
            NOW + 4,
        ),
    );
    assert_eq!(sent_to(&out, wallet(SELLER)), [UNIT]);
    assert_eq!(sent_to(&out, wallet(BUYER)), [returned - UNIT]);
}

/// B1: one signed offer with one registration is stored until the second before the
/// registration ends and is `not_active` from `expires_at` on.
#[test]
fn b1_a_registration_counts_only_before_its_expiry() {
    let end = NOW + 10;
    let mut args = sell_args(SELLER, NOW.into());
    args.registration.expires_at = end.into();
    args.expires_at = end.into();
    sign_sell_args(&mut args, &miner(SELLER));
    let arriving = |time| {
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            UNIT,
            time,
        )
    };
    for time in [NOW, end - 1] {
        let stored = book(&ok(&ready(), arriving(time)).0).offers;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].registration, args.registration);
    }
    for time in [end, end + 1] {
        assert_eq!(refused(&ready(), arriving(time)), status::NOT_ACTIVE);
    }
}

#[test]
fn renewal_charges_only_the_new_slots_and_returns_the_surplus() {
    let first = listed_with_slots(2);
    let renewal = |backing, deposit| {
        let mut args = sell_args(SELLER, (NOW + 1).into());
        args.add_slots = 3;
        args.slot_backing = backing;
        sign_sell_args(&mut args, &miner(SELLER));
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            deposit,
            NOW + 1,
        )
    };
    let (next, out) = ok(&first, renewal(UNIT, 3 * UNIT + PAYOUT_FEE + 137));
    assert_eq!(allotment(&next), (5, 5 * UNIT, 5 * UNIT));
    let refunds: Vec<_> = out
        .outbound_intents
        .iter()
        .filter(|m| m.destination == avm(wallet(SELLER)) && m.method_id == method::RECEIVE)
        .flat_map(|m| &m.extra)
        .map(|v| (v.currency_id, v.amount))
        .collect();
    assert_eq!(refunds, [(2, 137)]);
    assert_eq!(
        refused(&first, renewal(UNIT, 3 * UNIT - 1)),
        status::NOT_COVERED
    );

    let huge = u128::MAX / 3 + 1;
    let mut b = book(&first);
    b.offers[0].slot_backing = huge;
    b.offers[0].funds = 2 * huge;
    let large = encode(&b).0;
    assert_eq!(refused(&large, renewal(huge, 0)), status::MALFORMED);
}

#[test]
fn fixed_fee_admission_does_not_resize_the_offer() {
    let mut market = values();
    let mut args = sell_args(SELLER, NOW.into());
    args.add_slots = 2;
    args.slot_backing = economics::deal_network_fee_for_rates(&args.offer.rates);
    sign_sell_args(&mut args, &miner(SELLER));
    let mut state = ok(
        &ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            2 * args.slot_backing,
            NOW,
        ),
    )
    .0;
    let order = |state: &[u8], time, market: &tee_market_api::MarketValues| {
        let c = order_at(wallet(BUYER), order_body(PRICES, CTX), time);
        let read = market_ring::tests::with_market_and_eligibility(state, &c, market, &[]);
        Book::process_message(decode_message_input(&read).unwrap())
    };
    let first = order(&state, NOW + 1, &market);
    state = testing::applied(&state, &first);
    assert_eq!(allotment(&state).0, 1);
    // A change to a market parameter does not rescale the initial rent reserve.
    market.referral_bp += 1;
    assert_eq!(allotment(&state).0, 1);
    let last = order(&state, NOW + 2, &market);
    let empty = testing::applied(&state, &last);
    assert!(book(&empty).offers.is_empty());
    assert_eq!(
        order(&empty, NOW + 4, &market).status_code,
        status::NO_OFFER
    );
}

#[test]
fn the_replaced_miner_cannot_sign_for_the_current_registration() {
    let first = ready();
    let mut args = sell_args(SELLER, NOW.into());
    let replacement = miner(5);
    assert_ne!(
        args.registration.miner_pubkey,
        replacement.verifying_key().to_bytes()
    );
    args.registration.miner_pubkey = replacement.verifying_key().to_bytes();
    let sale = |signer: &SigningKey| {
        let mut signed = args.clone();
        sign_sell_args(&mut signed, signer);
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            signed.to_body(),
            UNIT,
            NOW,
        )
    };
    assert_eq!(refused(&first, sale(&miner(SELLER))), status::BAD_OFFER);
    let next = ok(&first, sale(&replacement)).0;
    assert_eq!(book(&next).offers.len(), 1);
}

#[test]
fn the_book_accepts_extreme_tiers_and_prices_without_a_peer_ceiling() {
    let (listed, _) = listed_v4(1);
    let mut sale = args_v4(1);
    sale.signed_at += 1;
    let rates = &mut sale.offer.rates;
    *rates = Rates::from_chat(vec![tee_market_api::RateRow {
        up_to: u32::MAX,
        prices: tee_market_api::Prices {
            input: 500_000_000,
            cached: 250_000_000,
            write_short: 700_000_000,
            write_long: 900_000_000,
            output: 1_000_000_000,
        },
    }]);
    sale.offer_sig = miner(SELLER)
        .sign(&sha256(&sale.preimage(&me()).unwrap()))
        .to_bytes();
    let (renewed, _) = ok(
        &listed,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sale.to_body(),
            3 * v4_slot_fee(),
            NOW + 1,
        ),
    );
    let (_, out) = ok(
        &renewed,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_v4(sale.offer.rates.clone()).to_body(),
            money() * 100,
            NOW + 2,
        ),
    );
    assert_eq!(deal_v4(&out).2.seller.rates, sale.offer.rates);
}

#[test]
fn the_offer_id_is_exactly_one_digest_and_never_the_provider_url() {
    let source = listed_with_slots(2);
    let digest = sha256(ENDPOINT);
    let withdraw = |provider: Vec<u8>| {
        let body = WithdrawArgs { provider }.to_body();
        to(wallet(SELLER), method::MARKET_WITHDRAW, body, 0, NOW + 1)
    };
    for bad in [
        vec![],
        digest[..31].to_vec(),
        [digest.as_slice(), &[1]].concat(),
        ENDPOINT.to_vec(),
    ] {
        assert_eq!(refused(&source, withdraw(bad)), status::MALFORMED);
    }
    let mut extra = withdraw(digest.to_vec());
    extra.body.push(0);
    assert_eq!(refused(&source, extra), status::MALFORMED);
    let (gone, _) = ok(&source, withdraw(digest.to_vec()));
    assert!(book(&gone).offers.is_empty());
}

#[test]
fn a_deployment_event_has_the_same_wire_size_for_a_short_and_a_maximal_endpoint() {
    for endpoint in [b"https://a.co".to_vec(), max_endpoint()] {
        assert!(matches!(endpoint.len(), 12 | 255));
        let (listed, _) = ok(&ready(), sale_of(SELLER, &endpoint, 2));
        let order = order_at(
            wallet(BUYER),
            order_body_for(&endpoint, PRICES, CTX),
            NOW + 1,
        );
        let (_, work) = ok(&listed, order);
        let deal = dealt(&work);
        assert_eq!(deal.terms.seller.provider, endpoint);
        let deployed = work
            .event_intents
            .iter()
            .find(|e| e.event_name == event::STREAM_DEPLOYED)
            .unwrap();
        assert_eq!(testing::event_size(deployed), 441);
        let fields = testing::fields(deployed);
        assert_eq!(fields.len(), 1);
        assert!(fields[0].1.ends_with(&sha256(&endpoint)));
        assert!(!fields[0]
            .1
            .windows(endpoint.len())
            .any(|part| part == endpoint));
    }
}

#[test]
fn an_expired_version_never_lends_its_four_slots_to_the_next_signature() {
    let source = listed_with_slots(4);
    let time = NOW + 301;
    let renewed = |slots| {
        let c = version(time, slots);
        holding(&source, c, 10 * ROUTE)
    };
    let (after, out) = ok(&source, renewed(1));
    let refunds: Vec<_> = out
        .outbound_intents
        .iter()
        .filter(|o| o.destination == avm(wallet(SELLER)) && o.method_id == method::RECEIVE)
        .flat_map(|m| &m.extra)
        .map(|a| a.amount)
        .collect();
    assert_eq!(refunds, [4 * UNIT - PAYOUT_FEE]);
    assert_eq!(allotment(&after), (1, UNIT, UNIT));
    let entry = &book(&after).offers[0];
    assert_eq!(entry.signed_at, u64::from(time));
}

#[test]
fn the_stream_at_counter_seven_uses_the_raw_terms_and_not_a_prefixed_buffer() {
    let source = listed_with_slots(2);
    let mut previous = book(&source);
    let mut destinations = Vec::new();
    for count in [7u64, 8] {
        previous.order_counter = count - 1;
        let (after, out) = ok(
            &encode(&previous).0,
            order_at(wallet(BUYER), order_body(PRICES, CTX), NOW + 1),
        );
        assert_eq!(book(&after).order_counter, count);
        let spawn = out
            .outbound_intents
            .iter()
            .find(|send| send.method_id == stream_code().deploy_method)
            .unwrap();
        let body = &spawn.body;
        assert_eq!(&body[..4], b"ACDP");
        let init = &body[k1::DEPLOY_HEADER_BYTES + 8..];
        let derive = |raw: &[u8]| {
            let mut input = b"AVM_ACCOUNT_ID".to_vec();
            input.extend(0u16.to_le_bytes());
            input.extend(stream_code().package_id);
            input.extend(me().account_id());
            input.extend(8u16.to_le_bytes());
            input.extend(count.to_le_bytes());
            input.extend(tee_market_api::blake3::hash(raw));
            tee_market_api::blake3::hash(&input)
        };
        let expected = Address::new(me().dapp_id(), derive(init));
        assert_eq!(common::addr(spawn.destination), expected);
        let mut changed = init.to_vec();
        changed[0] ^= 1;
        assert_ne!(derive(&changed), expected.account_id());
        let mut framed = (init.len() as u32).to_le_bytes().to_vec();
        framed.extend_from_slice(init);
        assert_ne!(derive(&framed), expected.account_id());
        destinations.push(expected);
    }
    assert_ne!(destinations[0], destinations[1]);
}
