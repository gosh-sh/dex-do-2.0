//! What an expiry, a mismatched purchase and a changed market leave of offers, authorizations
//! and frozen terms.
use super::*;
use market_ring::tests::{input_reads, ring_part};

fn sale(endpoint: &[u8], signed_at: u64, expires_at: u64) -> Call {
    let mut args = sell_args(SELLER, signed_at);
    args.offer.provider = endpoint.to_vec();
    args.expires_at = expires_at;
    sign_sell_args(&mut args, &miner(SELLER));
    to(
        wallet(SELLER),
        method::MARKET_SELL,
        args.to_body(),
        OFFER_DEAL_FEE,
        u32::try_from(signed_at).unwrap(),
    )
}

/// M B4: a withdrawn allotment stays refused until the latest expiry of its signed versions. One
/// second before it the record is kept, at it the record goes.
#[test]
fn a_withdrawn_offer_is_remembered_until_the_latest_expiry_of_its_versions() {
    let now = u64::from(NOW);
    let first = sale(ENDPOINT, now, now + 100);
    let second = sale(ENDPOINT, now + 1, now + 250);
    let state = ok(&ready(), first.clone()).0;
    let state = ok(&state, second.clone()).0;
    let withdraw = to(
        wallet(SELLER),
        method::MARKET_WITHDRAW,
        Vec::new(),
        0,
        NOW + 2,
    );
    let withdrawn = ok(&state, withdraw).0;
    let horizons = |state: &[u8]| -> Vec<u64> {
        book(state)
            .retained
            .iter()
            .filter_map(|record| match record {
                RetainedBookRecord::OfferReplay { expires_at, .. } => Some(*expires_at),
                _ => None,
            })
            .collect()
    };
    assert_eq!(horizons(&withdrawn), [now + 250]);
    let kept = ok(&withdrawn, receive(0, NOW + 249)).0;
    assert_eq!(horizons(&kept), [now + 250]);
    for (mut replay, time) in [(first, NOW + 99), (second, NOW + 249)] {
        replay.time = time;
        assert_eq!(refused(&withdrawn, replay), status::BAD_OFFER);
    }
    let gone = ok(&kept, receive(0, NOW + 250)).0;
    assert_eq!(horizons(&gone), []);
}

/// M G10: the same digest must open to the same full endpoint. A stored endpoint that is not the
/// opening of its own digest makes the Book refuse the call, and nothing changes.
#[test]
fn a_digest_that_opens_to_another_endpoint_is_refused() {
    let now = u64::from(NOW);
    let state = ok(&ready(), sale(ENDPOINT, now, now + 300)).0;
    let renewal = sale(ENDPOINT, now + 1, now + 301);
    assert_eq!(call(&state, renewal.clone()).status_code, 0);
    let mut other = ENDPOINT.to_vec();
    *other.last_mut().unwrap() = b'2';
    let at: Vec<_> = (0..state.len())
        .filter(|i| state[*i..].starts_with(ENDPOINT))
        .collect();
    let [at] = at[..] else {
        panic!("one stored endpoint: {at:?}")
    };
    let mut changed = state;
    changed[at..at + other.len()].copy_from_slice(&other);
    assert_eq!(refused(&changed, renewal), status::MALFORMED);
}

/// M B7, T §9.2: an expiry deletes only the expired one of a wallet's two offers and names its
/// provider; the other offer keeps its funds and its slot.
#[test]
fn an_expiry_deletes_one_of_two_offers_and_names_its_provider() {
    let now = u64::from(NOW);
    let state = ok(&ready(), sale(&endpoint(b"a"), now, now + 100)).0;
    let state = ok(&state, sale(&endpoint(b"b"), now, now + 200)).0;
    let expired = |out: &MessageOutput| -> Vec<Vec<u8>> {
        out.event_intents
            .iter()
            .filter(|e| e.event_name == event::OFFER_DELETED)
            .map(|e| testing::fields(e)[0].1.clone())
            .collect()
    };
    let (_, out) = ok(&state, receive(0, NOW + 99));
    assert!(expired(&out).is_empty());
    let (after, out) = ok(&state, receive(0, NOW + 100));
    assert_eq!(expired(&out), [sha256(&endpoint(b"a")).to_vec()]);
    let [left] = &book(&after).offers[..] else {
        panic!("one offer is left")
    };
    assert_eq!(left.provider, endpoint(b"b"));
    assert_eq!((left.funds, left.remaining_slots), (OFFER_DEAL_FEE, 1));
}

/// The covered purchase of `covered_order` with the body that `change` gives, authorized as such.
fn covered_with(change: &dyn Fn(&mut OrderArgs)) -> (Call, SandboxReferral) {
    let (mut order, mut referral) = covered_order(1, covered_money(), 5, wallet(42));
    let mut args = OrderArgs::from_body(&order.body).unwrap();
    change(&mut args);
    order.body = args.to_body();
    let mut value = Vec::new();
    vec![tee_market_api::Amount {
        currency_id: SHELL_CURRENCY_ID,
        amount: order.value[0].1,
    }]
    .encode(&mut value);
    referral.purchase_sha256 = Purchase {
        buyer_wallet: wallet(BUYER).0,
        nonce: 7,
        book: me().0,
        method: method::MARKET_ORDER,
        value,
        fuel_fee_shells: 5,
        body_sha256: sha256(&order.body),
        authorization_id: [1; 32],
    }
    .sha256();
    (order, referral)
}

/// Sandbox X6, X7.1: a covered order that does not match the eligible offer is `terms_changed`
/// and consumes no authorization, so the matching order still uses it.
#[test]
fn a_covered_order_with_other_terms_consumes_no_authorization() {
    let protected = tee_market_api::Protected {
        tee_profile_sha256: [0xa1; 32],
        offer_evidence_sha256: [0xa2; 32],
    };
    let mut dearer = PRICES;
    dearer.output += 1;
    let changes: [&dyn Fn(&mut OrderArgs); 3] = [
        &|o| o.protected = Some(protected),
        &|o| o.rates = single_rates(dearer, CTX),
        &|o| o.rates = single_rates(PRICES, CTX - 1),
    ];
    let (matching, own) = covered_with(&|_| {});
    for change in changes {
        let (mut order, mut referral) = covered_with(change);
        let state = with_referral(&referral);
        assert_eq!(refused(&state, order.clone()), status::TERMS_CHANGED);
        assert!(book(&state).retained.iter().any(|record| matches!(
            record,
            RetainedBookRecord::ReferralPurchase {
                consumed: false,
                ..
            }
        )));
        (order, referral) = (matching.clone(), own);
        assert_eq!(ok(&with_referral(&referral), order).0[0], ROLE_BOOK);
    }
}

/// Sandbox X7.1: the inference seller of a covered order is not the buyer's own wallet; an
/// ordinary order of the same wallet for its own offer is allowed.
#[test]
fn a_covered_order_for_the_buyers_own_offer_is_refused() {
    let own = to(
        wallet(BUYER),
        method::MARKET_SELL,
        sell(BUYER, NOW.into()),
        OFFER_DEAL_FEE,
        NOW,
    );
    let listed_too = |state: &[u8]| ok(state, own.clone()).0;
    let (order, referral) = covered_with(&|o| o.seller_wallet = wallet(BUYER));
    let state = listed_too(&with_referral(&referral));
    assert_eq!(refused(&state, order.clone()), status::UNAUTHORIZED);
    let mut args = OrderArgs::from_body(&order.body).unwrap();
    args.covered = None;
    let mut ordinary = order;
    ordinary.body = args.to_body();
    assert_eq!(ok(&state, ordinary).0[0], ROLE_BOOK);
    let (other, referral) = covered_with(&|_| {});
    let state = listed_too(&with_referral(&referral));
    assert_eq!(ok(&state, other).0[0], ROLE_BOOK);
}

/// Sandbox X7.2, X11.4: B4 freezes the rate of the ring's latest market. A later market changes
/// neither the deal nor what its paid work earns.
#[test]
fn a_rate_that_changes_after_the_order_leaves_the_deals_rate() {
    let (order, referral) = covered_order(1, covered_money(), 5, wallet(42));
    let state = with_referral(&referral);
    // The published market with its referral rate.
    let class = tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes());
    let class = u64::from_le_bytes(class[..8].try_into().unwrap());
    let run = |state: &[u8], call: &Call, bp: u32| {
        let json = market_json(&MarketValues {
            referral_bp: bp,
            ..values()
        });
        let market = encode_event_fields(&[EventField {
            name: "market".into(),
            value: EventValue::Data(json),
        }])
        .unwrap();
        let ring = ring_part(class, event::PARAMS_MARKET, params(), &[market]);
        let read = input_reads(state, call, &[(avm(params()), class, ring)]);
        let out = Book::process_message(decode_message_input(&read).unwrap());
        (testing::applied(state, &out), out)
    };
    let (state, out) = run(&state, &order, 1_500);
    let deal = dealt(&out);
    assert_eq!(deal.terms.covered.as_ref().unwrap().referral_bp, 1_500);
    let mut held = book(&state);
    held.boosts = book(&x7_snapshot(&state, SellerClass::Multiple)).boosts;
    let mut raw = vec![ROLE_BOOK];
    held.encode(&mut raw);
    let commission = 1_000_000_000_000;
    for later in [0, 1_500, 9_000] {
        let (after, out) = run(&raw, &funded_closed(&deal, 17, commission), later);
        assert_eq!(referral_amount(&out), [commission / 10_000 * 1_500]);
        let frozen = book(&after).retained.into_iter().find_map(|r| match r {
            RetainedBookRecord::CoveredStream { referral_bp, .. } => Some(referral_bp),
            _ => None,
        });
        assert_eq!(frozen, Some(1_500));
    }
}

/// Sandbox X7.2, GOSH Sandbox §9: a referral is an ordinary `receive` with an empty body, never
/// paid work, so it earns nothing in mining.
#[test]
fn a_referral_is_an_ordinary_receive_and_never_paid_work() {
    let (state, deal) = covered_deal();
    let state = x7_snapshot(&state, SellerClass::Multiple);
    let (_, out) = ok(&state, funded_closed(&deal, 17, 1_000_000_000_000));
    let paid: Vec<_> = out
        .outbound_intents
        .iter()
        .filter(|m| m.destination == avm(wallet(42)))
        .collect();
    let [referral] = paid[..] else {
        panic!("one referral: {out:?}")
    };
    assert_eq!(referral.method_id, method::RECEIVE);
    assert_eq!(referral.body, tee_market_api::RECEIVE_BODY);
    assert!(out
        .outbound_intents
        .iter()
        .all(|m| m.method_id != method::WALLET_PAID && m.method_id != method::BOOSTS_PAID));
}

/// M B13: `receive` and `closed` without a market snapshot keep the whole received value and
/// every obligation as it was.
#[test]
fn receive_and_closed_without_a_snapshot_keep_the_value_and_the_obligations() {
    let (state, deal) = covered_deal();
    let state = ok(
        &x7_snapshot(&state, SellerClass::Multiple),
        receive(0, X7_AT),
    )
    .0;
    let owed = |state: &[u8]| State::open(state).unwrap().liabilities;
    let commission = 1_000_000_000_000;
    let out = testing::call::<Book>(&state, funded_closed(&deal, 17, commission));
    assert_eq!(out.status_code, 0);
    let [closed, rows] = &out.event_intents[..] else {
        panic!("result and rows: {out:?}")
    };
    assert_eq!(rows.event_name, "tee.request.rows");
    assert_eq!(
        testing::field(closed, "commission"),
        Some(commission),
        "the value that arrived"
    );
    assert!(out.outbound_intents.is_empty());
    assert_eq!(owed(&testing::applied(&state, &out)), owed(&state));

    let plain = testing::call::<Book>(&state, receive(commission, X7_AT));
    assert_eq!(plain.status_code, 0);
    assert!(plain.outbound_intents.is_empty() && plain.event_intents.is_empty());
    let after = testing::applied(&state, &plain);
    assert_eq!(owed(&after), owed(&state));
    assert_eq!(book(&after).offers, book(&state).offers);
    assert_eq!(book(&after).retained, book(&state).retained);
}

/// Sandbox X11.1, X11.2: the order, the S1 terms and the B14 opening of one covered purchase use
/// the same extension dispatch: the opening is the deployed terms byte for byte, and terms
/// without the extension, or with the other one too, open nothing.
#[test]
fn a_covered_failed_deploy_is_reclaimed_only_by_its_extended_terms() {
    let (order, referral) = covered_order(1, covered_money(), 5, wallet(42));
    let (state, out) = ok(&with_referral(&referral), order);
    let deal = dealt(&out);
    assert!(deal.terms.covered.is_some() && deal.terms.protected.is_none());
    let returned = deal.terms.handover_backing + deal.terms.deal_money - CALLBACK_FEE;
    let answer = capacity_callback(deal.stream, 63, returned, StateOutputMode::FullReplace);
    let failed = testing::state(&call(&state, answer));
    let mut ordinary = deal.clone();
    ordinary.terms.covered = None;
    let mut both = deal.clone();
    both.terms.protected = Some(tee_market_api::Protected {
        tee_profile_sha256: [0xa1; 32],
        offer_evidence_sha256: [0xa2; 32],
    });
    for other in [ordinary, both] {
        assert_ne!(call(&failed, reclaim_by(&other, 0)).status_code, 0);
    }
    let out = call(&failed, reclaim_by(&deal, 0));
    assert_eq!(out.status_code, 0);
    assert!(reclaimed(&out));
}

/// Sandbox X11.4: the state limit of a Book is the pinned SDK's `max_account_data_bytes`.
#[test]
fn a_books_state_limit_is_the_native_account_limit() {
    assert_eq!(MAX_STATE, 4_194_304);
}

#[test]
fn the_same_top_up_from_an_unrelated_account_keeps_the_books_terms_and_liabilities() {
    let state = ready();
    for amount in [1, 51, 1_000_000_000] {
        let call = receive(amount, NOW + 1);
        assert_eq!(call.from, Caller::Internal(avm(wallet(STRANGER))));
        let (after, out) = ok(&state, call);
        assert_eq!(book(&after), book(&state));
        assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
    }
}

#[test]
fn each_withdrawn_signature_is_dead_on_its_own_final_second_and_the_later_one() {
    let now = u64::from(NOW);
    let first = sale(ENDPOINT, now, now + 100);
    let second = sale(ENDPOINT, now + 1, now + 250);
    let (listed, _) = ok(&ready(), first.clone());
    let (updated, _) = ok(&listed, second.clone());
    let withdraw = |t| {
        to(
            wallet(SELLER),
            method::MARKET_WITHDRAW,
            withdraw_body(ENDPOINT),
            0,
            t,
        )
    };
    let (removed, out) = ok(&updated, withdraw(NOW + 2));
    assert_eq!(out.event_intents.len(), 1);
    let fields = testing::fields(&out.event_intents[0]);
    assert!(fields.contains(&("provider".into(), sha256(ENDPOINT).to_vec())));
    assert!(fields.contains(&("seller_wallet".into(), wallet(SELLER).0.to_vec())));
    assert!(fields.contains(&("signed_at".into(), (now + 1).to_le_bytes().to_vec())));
    let (still, again) = ok(&removed, withdraw(NOW + 3));
    assert!(again.event_intents.is_empty());
    assert!(book(&still).offers.is_empty());
    for (mut call, t) in [
        (first.clone(), 99),
        (second.clone(), 249),
        (first, 250),
        (second, 250),
    ] {
        call.time = NOW + t;
        assert_eq!(refused(&still, call), 1303);
    }
    let gone = ok(&still, receive(0, NOW + 251)).0;
    assert!(!book(&gone)
        .retained
        .iter()
        .any(|r| matches!(r, RetainedBookRecord::OfferReplay { .. })));
}

#[test]
fn equality_at_the_old_signature_and_the_endpoints_of_the_offer_lifetime_are_separate_checks() {
    let now = u64::from(NOW);
    let life = u64::from(values().offer_lifetime_s);
    let signed = now + 5;
    let (saved, _) = ok(&ready(), sale(ENDPOINT, signed, signed + 2));
    let (long, _) = ok(&ready(), sale(ENDPOINT, signed, signed + life));
    for (stamp, end, code) in [
        (signed - 1, signed + life, 1303),
        (signed, signed + life, 1303),
        (signed + 1, signed + 30, 0),
        (signed + 1, signed + 1, 1303),
        (signed + 1, signed + 2, 0),
        (signed + 1, signed + 1 + life, 0),
        (signed + 1, signed + 2 + life, 1303),
    ] {
        let mut args = sell_args(SELLER, stamp);
        args.expires_at = end;
        args.registration.expires_at = signed + life + 100;
        args.add_slots = 0;
        if stamp > signed && end == signed + 30 {
            let below = to(
                wallet(SELLER),
                method::MARKET_SELL,
                sale(ENDPOINT, stamp, end).body,
                OFFER_DEAL_FEE,
                NOW + 6,
            );
            assert_eq!(refused(&long, below), status::BAD_OFFER);
        }
        sign_sell_args(&mut args, &miner(SELLER));
        let out = call(
            &saved,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                args.to_body(),
                0,
                NOW + 6,
            ),
        );
        assert_eq!(out.status_code, code, "{stamp} {end}");
        if code == 0 {
            let b = book(&testing::state(&out));
            assert_eq!(b.offers.len(), 1);
            assert_eq!(
                (b.offers[0].signed_at, b.offers[0].expires_at),
                (stamp, end)
            );
        } else {
            assert!(out.state_update.is_none() && out.event_intents.is_empty());
        }
    }
}

#[test]
fn one_character_and_the_longest_name_each_publish_a_single_book_creation() {
    let common = shared();
    for bytes in [b"m".as_slice(), &[b'X'; 128]] {
        let model = tee_market_api::ModelName::new(bytes).unwrap();
        let salt = k1::book_salt(&model, 0);
        let out = testing::init::<Book>(Call::new(
            avm(k1::book(&common, &model, 0)),
            Caller::External([SELLER; 32]),
            0xd3,
            envelope(
                common.ids.packages.book,
                common.gosh,
                &salt,
                &k1::shared_init(&common),
            ),
            NOW,
        ));
        assert_eq!(out.status_code, 0);
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
        let init = book(&testing::state(&out)).init;
        assert_eq!(init.model_name.as_bytes(), bytes);
        assert_eq!(init.model_hash, sha256(bytes));
        assert_eq!(init.flags, 0);
        let [event] = &out.event_intents[..] else {
            panic!("one creation")
        };
        assert_eq!(event.event_name, "tee.book.created");
        let fields = testing::fields(event);
        for (k, v) in [
            ("model_name", bytes.to_vec()),
            ("model_hash", sha256(bytes).to_vec()),
            ("flags", 0u64.to_le_bytes().to_vec()),
        ] {
            assert!(fields.contains(&(k.to_owned(), v)));
        }
    }
}

#[test]
fn a_market_snapshot_under_a_different_sender_cannot_raise_the_referral_on_the_next_order() {
    use market_ring::tests::{input_reads, ring_part};
    let (make, permit) = covered_order(1, covered_money(), 5, wallet(42));
    let state = with_referral(&permit);
    let class = tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes());
    let class = u64::from_le_bytes(class[..8].try_into().unwrap());
    let run = |who, bp| {
        let data = market_json(&MarketValues {
            referral_bp: bp,
            ..values()
        });
        let event = encode_event_fields(&[EventField {
            name: "market".into(),
            value: EventValue::Data(data),
        }])
        .unwrap();
        let ring = ring_part(class, event::PARAMS_MARKET, who, &[event]);
        let raw = input_reads(&state, &make, &[(avm(who), class, ring)]);
        Book::process_message(decode_message_input(&raw).unwrap())
    };
    for bp in [0, 100, 200, 1000, 10_000] {
        let direct = run(params(), bp);
        assert_eq!(direct.status_code, 0);
        let t = dealt(&direct).terms;
        assert_eq!(t.covered.unwrap().referral_bp, bp);
        let seller = run(wallet(SELLER), bp);
        assert_eq!(seller.status_code, 1005);
        assert!(seller.outbound_intents.is_empty() && seller.state_update.is_none());
    }
}

#[test]
fn publication_after_the_order_cannot_replace_the_frozen_share_of_a_funded_deal() {
    use market_ring::tests::{input_reads, ring_part};
    let (start, work) = covered_deal();
    for frozen in [0, 100, 200, 1000] {
        let old = ok(
            &x7_snapshot(&start, SellerClass::Multiple),
            receive(0, X7_AT),
        )
        .0;
        let mut stored = book(&old);
        let mut count = 0;
        for entry in &mut stored.retained {
            if let RetainedBookRecord::CoveredStream { referral_bp, .. } = entry {
                *referral_bp = frozen;
                count += 1;
            }
        }
        assert_eq!(count, 1);
        let mut raw = vec![ROLE_BOOK];
        stored.encode(&mut raw);
        let mut result = funded_closed(&work, 17, 999);
        result.balance = vec![(2, 1_000_000_000_000)];
        for latest in [0, 200, 10_000] {
            let hash = tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes());
            let class = u64::from_le_bytes(hash[..8].try_into().unwrap());
            let data = market_json(&MarketValues {
                referral_bp: latest,
                ..values()
            });
            let fields = encode_event_fields(&[EventField {
                name: "market".into(),
                value: EventValue::Data(data),
            }])
            .unwrap();
            let ring = ring_part(class, event::PARAMS_MARKET, params(), &[fields]);
            let call = input_reads(&raw, &result, &[(avm(params()), class, ring)]);
            let answer = Book::process_message(decode_message_input(&call).unwrap());
            let credit = 999 * u128::from(frozen) / 10_000;
            assert_eq!(answer.status_code, 0);
            assert_eq!(
                referral_amount(&answer),
                if credit == 0 {
                    Vec::new()
                } else {
                    vec![credit]
                }
            );
        }
    }
}

#[test]
fn withdrawing_one_of_two_providers_returns_only_its_slots_once() {
    let now = u64::from(NOW);
    let (a, b) = (endpoint(b"a"), endpoint(b"b"));
    let s = ok(&ready(), sale(&a, now, now + 100)).0;
    let s = ok(&s, sale(&a, now + 1, now + 101)).0;
    let s = ok(&s, sale(&b, now + 2, now + 102)).0;
    let withdraw = |who| {
        to(
            wallet(who),
            method::MARKET_WITHDRAW,
            withdraw_body(&a),
            0,
            NOW + 3,
        )
    };
    let (after, out) = ok(&s, withdraw(SELLER));
    let live = book(&after);
    assert_eq!(live.offers.len(), 1);
    assert_eq!(live.offers[0].provider, b);
    assert_eq!(
        (live.offers[0].remaining_slots, live.offers[0].funds),
        (1, OFFER_DEAL_FEE)
    );
    assert_eq!(sent_to(&out, wallet(SELLER)), [2 * OFFER_DEAL_FEE]);
    let [deleted] = out.event_intents.as_slice() else {
        panic!("one deletion")
    };
    assert_eq!(deleted.event_name, event::OFFER_DELETED);
    assert_eq!(testing::fields(deleted)[0].1, sha256(&a));
    assert_eq!(testing::fields(deleted)[2].1, (now + 1).to_le_bytes());
    for (before, who) in [(&s, STRANGER), (&after, SELLER)] {
        let (kept, out) = ok(before, withdraw(who));
        assert_eq!(book(&kept).offers, book(before).offers);
        assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
    }
}

#[test]
fn a_visible_market_is_read_by_its_author_and_a_malformed_successor_blocks_orders() {
    let class = tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes());
    let class = u64::from_le_bytes(class[..8].try_into().unwrap());
    let event_for = |who, data: &[Vec<u8>]| {
        let fields: Vec<_> = data
            .iter()
            .map(|bytes| {
                encode_event_fields(&[EventField {
                    name: "market".into(),
                    value: EventValue::Data(bytes.clone()),
                }])
                .unwrap()
            })
            .collect();
        (
            avm(who),
            class,
            ring_part(class, event::PARAMS_MARKET, who, &fields),
        )
    };
    let run = |s: &[u8], c: &Call, records: &[Vec<u8>]| {
        let mut other = values();
        other.commission_bp = 10_000;
        let foreign = event_for(wallet(STRANGER), &[market_json(&other)]);
        let reads = input_reads(s, c, &[foreign, event_for(params(), records)]);
        Book::process_message(decode_message_input(&reads).unwrap())
    };
    let mut next = values();
    next.offer_lifetime_s -= 1;
    let first = market_json(&values());
    let later = market_json(&next);
    for (visible, ttl) in [
        (vec![first.clone()], values().offer_lifetime_s),
        (vec![first.clone(), later], next.offer_lifetime_s),
    ] {
        let sell = sale(ENDPOINT, NOW.into(), u64::from(NOW + ttl));
        let out = run(&ready(), &sell, &visible);
        assert_eq!(out.status_code, 0);
        assert_eq!(
            book(&testing::state(&out)).offers[0].expires_at,
            u64::from(NOW + ttl)
        );
    }
    let order = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        order_body(PRICES, CTX),
        money(),
        NOW + 1,
    );
    let valid = r#"{"book_keep":0,"commission_bp":50,"invoice_s":60,"offer_lifetime_s":300,"referral_bp":100,"top_up":0}"#;
    let five = valid.replace(r#""referral_bp":100,"#, "");
    {
        let out = run(&listed(), &order, &[valid.as_bytes().to_vec()]);
        assert_eq!(out.status_code, 0);
        assert_eq!(dealt(&out).terms.commission_bp, 50);
    }
    for bad in [
        five,
        valid.replace(r#""top_up":0"#, r#""closing_s":1200,"top_up":0"#),
        valid.replace(r#""top_up":0"#, r#""stream_idle_s":3600,"top_up":0"#),
        valid.replace("referral_bp", "fee_bp"),
        valid.replace(":50,", r#":50,"commission_bp":50,"#),
        valid.replace(":50,", ":10001,"),
        valid.replace("300", r#""300""#),
        valid.replace(r#""top_up":0"#, r#""top_up":18446744073709551616"#),
    ] {
        let out = run(&listed(), &order, &[first.clone(), bad.into_bytes()]);
        assert_eq!(out.status_code, 1005);
        assert!(
            out.state_update.is_none()
                && out.outbound_intents.is_empty()
                && out.event_intents.is_empty()
        );
    }
}

#[test]
fn the_answer_is_bound_to_the_exact_extended_init_and_unused_funds_follow_its_address() {
    let (make, permission) = covered_order(1, covered_money(), 5, wallet(42));
    let (pending, out) = ok(&with_referral(&permission), make);
    let d = dealt(&out);
    let b = book(&pending);
    assert_eq!(b.deploying, 1);
    assert_eq!(d.terms.seller.provider, ENDPOINT);
    assert_eq!(
        tee_market_api::book::stream_init(&retained_of(&b), d.counter),
        Some((d.stream.account_id(), k1::stream_init(&d.terms)))
    );
    let returned = d.terms.handover_backing + d.terms.deal_money - CALLBACK_FEE;
    let answer = |stream, code| {
        capacity_callback(
            stream,
            code,
            if code == 0 { 77_777 } else { returned },
            StateOutputMode::FullReplace,
        )
    };
    let stranger = Address::new(me().dapp_id(), [0x91; 32]);
    assert!(b.retained.contains(&RetainedBookRecord::Deploy {
        account: d.stream.account_id(),
        counter: d.counter,
        handover_backing: d.terms.handover_backing
    }));
    let wrong = call(&pending, answer(stranger, 0));
    assert_eq!(testing::applied(&pending, &wrong), pending);
    assert!(wrong.event_intents.is_empty() && wrong.outbound_intents.is_empty());
    for code in [0, 63] {
        let (after, out) = ok(&pending, answer(d.stream, code));
        let done = book(&after);
        assert_eq!(done.deploying, 0);
        assert_eq!(done.offers, b.offers);
        assert_eq!(done.order_counter, b.order_counter);
        let attribution = done.retained.iter().any(|r| matches!(r, RetainedBookRecord::CoveredStream{account,..} if *account==d.stream.account_id()));
        assert_eq!(attribution, code == 0);
        if code == 0 {
            assert_eq!(sent_to(&out, d.stream), [77_777]);
            assert_eq!(out.outbound_intents[0].method_id, method::RECEIVE);
            assert_eq!(out.outbound_intents.len(), 1);
            assert!(done.failed.0.is_empty());
            assert!(tee_market_api::book::stream_init(&retained_of(&done), d.counter).is_none());
        } else {
            assert_eq!(
                done.failed.0,
                [FailedDeploy {
                    stream: d.stream,
                    amount: returned
                }]
            );
            assert!(done.retained.contains(&RetainedBookRecord::FailedBacking {
                account: d.stream.account_id(),
                handover_backing: d.terms.handover_backing
            }));
            assert_eq!(
                tee_market_api::book::stream_init(&retained_of(&done), d.counter),
                Some((d.stream.account_id(), k1::stream_init(&d.terms)))
            );
            let (cleared, paid) = reclaim_settled(after.clone(), &d, StateOutputMode::FullReplace);
            assert_eq!(
                paid,
                [
                    (d.terms.seller.wallet, d.terms.handover_backing),
                    (d.terms.buyer_wallet, returned - d.terms.handover_backing)
                ]
            );
            assert_eq!(refused(&cleared, reclaim_by(&d, 0)), status::CLOSED);
            assert_eq!(
                out.event_intents
                    .iter()
                    .filter(|e| e.event_name == event::STREAM_FAILED)
                    .count(),
                1
            );
            assert!(out.outbound_intents.is_empty());
        }
        let replay = call(&after, answer(d.stream, code));
        assert_eq!(testing::applied(&after, &replay), after);
        assert!(replay.outbound_intents.is_empty() && replay.event_intents.is_empty());
    }
}

#[test]
fn an_order_releases_exactly_one_slot_at_the_last_unit_and_half_of_its_frozen_backing() {
    let market = values();
    let minimum = economics::offer_deal_fee();
    for backing in [minimum + 1, 2 * minimum] {
        let mut args = sell_args(SELLER, NOW.into());
        args.add_slots = 3;
        args.slot_backing = backing;
        sign_sell_args(&mut args, &miner(SELLER));
        let sell = to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            3 * backing,
            NOW,
        );
        let raw = market_ring::tests::with_market_and_eligibility(&ready(), &sell, &market, &[]);
        let before = testing::state(&Book::process_message(decode_message_input(&raw).unwrap()));
        let required = economics::offer_deal_fee();
        assert_eq!(required, minimum);
        assert!(backing > required);
        let mut order = to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 1,
        );
        let listing_balance = sell.value[0].1;
        order.balance[0].1 += listing_balance;
        let read = market_ring::tests::with_market_and_eligibility(&before, &order, &market, &[]);
        let out = Book::process_message(decode_message_input(&read).unwrap());
        assert_eq!(out.status_code, 0);
        let deal = dealt(&out);
        assert_eq!(deal.terms.handover_backing, backing);
        let [deployment] = &out.outbound_intents[..] else {
            panic!("one deployment")
        };
        let total = deployment.extra[0].amount;
        assert_eq!(
            total,
            money() - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE + backing
        );

        let before_free = listing_balance - book(&before).offers[0].funds;
        let after = book(&testing::applied(&before, &out));
        let after_free = order.balance[0].1
            - total
            - CALLBACK_FEE
            - tee_market_api::STREAM_DEPLOY_ROUTE
            - after.offers[0].funds;
        assert_eq!(
            after_free,
            before_free + tee_market_api::book_call_funding(method::MARKET_ORDER)
        );

        assert_eq!(
            (after.offers[0].remaining_slots, after.offers[0].funds),
            (2, 2 * backing)
        );
    }
}

#[test]
fn the_same_offer_fits_only_after_the_callback_gives_its_reserved_room_back() {
    let source = capacity_book(pending_deploy_bytes());
    let before = book(&source);
    let next = wallet(220);
    assert!(before.offers.iter().all(|o| o.seller_wallet != next));
    let order = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        order_body(PRICES, CTX),
        money(),
        NOW + 1,
    );
    let (pending, out) = ok(&source, order);
    let child = dealt(&out);
    let seller = 220;
    let sell = to(
        wallet(seller),
        method::MARKET_SELL,
        sell(seller, (NOW + 1).into()),
        OFFER_DEAL_FEE,
        NOW + 1,
    );
    assert_eq!(refused(&pending, sell.clone()), status::FULL);
    let (cleared, _) = ok(
        &pending,
        capacity_callback(child.stream, 0, 0, StateOutputMode::FullReplace),
    );
    assert_eq!(book(&cleared).deploying, 0);
    let (sold, _) = ok(&cleared, sell);
    assert!(book(&sold).offers.iter().any(|o| o.seller_wallet == next));
}

#[test]
fn each_covered_order_freezes_only_the_latest_rate_of_its_parameters_account() {
    let (make, permission) = covered_order(1, covered_money(), 5, wallet(42));
    let state = with_referral(&permission);
    let hash = tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes());
    let class = u64::from_le_bytes(hash[..8].try_into().unwrap());
    let publish = |who, bp| {
        let data = market_json(&MarketValues {
            referral_bp: bp,
            ..values()
        });
        let fields = encode_event_fields(&[EventField {
            name: "market".into(),
            value: EventValue::Data(data),
        }])
        .unwrap();
        (
            avm(who),
            class,
            ring_part(class, event::PARAMS_MARKET, who, &[fields]),
        )
    };
    for (bp, other) in [
        (0, None),
        (100, None),
        (200, None),
        (200, Some(9900)),
        (1000, None),
        (2000, None),
        (10000, None),
    ] {
        let mut parts = vec![publish(params(), bp)];
        if let Some(alien) = other {
            parts.push(publish(wallet(STRANGER), alien));
        }
        let raw = input_reads(&state, &make, &parts);
        let opened = Book::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(opened.status_code, 0);
        let d = dealt(&opened);
        let deployment = &opened.outbound_intents[0];
        let h = k1::DEPLOY_HEADER_BYTES + 8;
        assert_eq!(deployment.body[h..], k1::stream_init(&d.terms));
        assert_eq!(avm(d.stream), deployment.destination);
        assert_eq!(d.terms.covered.as_ref().unwrap().referral_bp, bp);
        let s = testing::applied(&state, &opened);
        let mut live = book(&s);
        assert!(live.retained.iter().any(|r| matches!(r, RetainedBookRecord::CoveredStream{account,referral_bp,..} if *account==d.stream.account_id() && *referral_bp==bp)));
        live.boosts = book(&x7_snapshot(&s, SellerClass::Multiple)).boosts;
        let s = encode(&live).0;
        let mut report = funded_closed(&d, 17, 999);
        report.balance = vec![(2, 1_000_000_000_000)];
        let newer = publish(params(), 1);
        let read = input_reads(&s, &report, &[publish(wallet(STRANGER), 10000), newer]);
        let out = Book::process_message(decode_message_input(&read).unwrap());
        assert_eq!(out.status_code, 0);
        let amount = 999 * u128::from(bp) / 10000;
        let expected: Vec<_> = (amount != 0).then_some(amount).into_iter().collect();
        assert_eq!(referral_amount(&out), expected);
    }
}

/// B1/B2: an expired offer has no remaining allotment to renew; this is a
/// bad offer, not an unpaid operational fee, and no backing is carried over.
#[test]
fn expired_offer_without_a_new_slot_increment_is_bad_offer() {
    let state = ok(&ready(), sale(ENDPOINT, NOW.into(), u64::from(NOW) + 1)).0;
    for value in [0, OFFER_DEAL_FEE] {
        let mut args = sell_args(SELLER, u64::from(NOW) + 2);
        args.add_slots = 0;
        args.expires_at = u64::from(NOW) + 100;
        sign_sell_args(&mut args, &miner(SELLER));
        let call = to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            value,
            NOW + 2,
        );
        assert_eq!(refused(&state, call), status::BAD_OFFER);
    }
}

/// Even an internally constructed sell must use a supported inference platform.
#[test]
fn sell_refuses_a_zero_registration_platform() {
    let mut args = sell_args(SELLER, NOW.into());
    args.registration.platform = 0;
    sign_sell_args(&mut args, &miner(SELLER));
    assert_eq!(
        refused(
            &ready(),
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                args.to_body(),
                OFFER_DEAL_FEE,
                NOW
            )
        ),
        status::MALFORMED
    );
}
