//! What a covered purchase commits to, and what its referral takes from the Book: the rate, the
//! hour, the free surplus and the remaining records.
use super::*;

/// `state` with the referral rate `bp` in its covered attributions.
fn at_rate(state: &[u8], bp: u32) -> Vec<u8> {
    let mut b = book(state);
    let mut set = 0;
    for r in &mut b.retained {
        if let RetainedBookRecord::CoveredStream { referral_bp, .. } = r {
            *referral_bp = bp;
            set += 1;
        }
    }
    assert!(set > 0);
    encode(&b).0
}

/// A covered deal in a Book that has already deleted the offer that expired meanwhile (B7).
fn covered(class: SellerClass) -> (Vec<u8>, Deal) {
    let (s, d) = covered_deal();
    let (s, _) = ok(&x7_snapshot(&s, class), receive(0, X7_AT));
    (s, d)
}

fn holding(mut c: Call, balance: u128) -> Call {
    c.balance = vec![(2, balance)];
    c
}

/// Sandbox X7.2: the referral is the whole part of commission times the frozen rate: 1,000 units
/// at 3,333 basis points give 333, and at the rate zero nothing is sent.
#[test]
fn a_referral_is_the_floor_of_the_deals_own_rate() {
    let (s, d) = covered(SellerClass::Multiple);
    let paid = |bp| {
        let c = holding(funded_closed(&d, 17, 1_000), 1_000_000_000_000);
        referral_amount(&ok(&at_rate(&s, bp), c).1)
    };
    assert_eq!(paid(3_333), [333]);
    assert_eq!(paid(3_339), [333]);
    assert_eq!(paid(3_340), [334]);
    assert_eq!(paid(0), []);
}

/// Sandbox X7.2, B9, B10: the free surplus pays the top-up of a shared contract first. When it
/// covers only that, no referral leaves; one unit below the entitlement pays the surplus, and from
/// the entitlement on exactly the entitlement.
#[test]
fn the_top_up_goes_first_and_the_referral_ends_at_its_entitlement() {
    let (s, d) = covered(SellerClass::Multiple);
    let route = FUEL + common::DELIVERY_FEE;
    let top_up = u128::from(values().top_up);
    let protected = State::open(&s).unwrap().liabilities + u128::from(values().book_keep);
    let sent = |balance| {
        let (_, out) = ok(&s, holding(funded_closed(&d, 17, 4_000), balance));
        let amounts = out.outbound_intents.iter();
        let amounts: Vec<u128> = amounts.map(|o| o.extra[0].amount).collect();
        (amounts, referral_amount(&out))
    };
    let after_top_up = protected + top_up + route;
    assert_eq!(sent(after_top_up + 1), (vec![top_up], vec![]));
    assert_eq!(sent(after_top_up + route), (vec![top_up], vec![]));
    // 2,500 basis points of 4,000 are 1,000.
    for (surplus, paid) in [(1, 1), (999, 999), (1_000, 1_000), (1_001, 1_000)] {
        assert_eq!(
            sent(after_top_up + route + surplus),
            (vec![top_up, paid], vec![paid]),
            "{surplus}"
        );
    }
}

/// Sandbox X7.2, B §2: the first call of a new hour is a covered paid request. The Book closes the
/// past hour before it decides, so the other seller's request of that hour earns the referral;
/// work of the running hour, and the seller's own past work, earn none.
#[test]
fn the_first_request_of_an_hour_is_measured_by_the_hours_before_it() {
    let (s, d) = covered_deal();
    let s = mining(&at_rate(&s, X7_BP));
    let mut other = d.clone();
    other.terms.seller.wallet = wallet(STRANGER);
    let at = |deal: &Deal, n, time| {
        let mut c = holding(funded_closed(deal, n, 4), 1_000_000_000_000);
        c.time = time;
        c
    };
    let work = |seller| super::mining_eligibility::work_for(1, 67, wallet(seller));
    let (past, now) = (X7_AT - 3_600, X7_AT);

    let (first, _) = ok(&s, at(&other, 1, past));
    let (next, out) = ok(&first, at(&d, 2, now));
    let hours = book(&next).boosts;
    assert_eq!(hours.hour, 3);
    assert_eq!(hours.snapshot, work(STRANGER));
    assert_eq!(hours.current, work(SELLER));
    assert_eq!(referral_amount(&out), [1]);

    let (_, out) = ok(&first, at(&d, 2, past + 1));
    assert_eq!(referral_amount(&out), []);
    let (own, _) = ok(&s, at(&d, 1, past));
    let (_, out) = ok(&own, at(&d, 2, now));
    assert_eq!(referral_amount(&out), []);
}

/// B §2: only work with at least one token opens the benchmark, whatever was paid for it.
#[test]
fn a_benchmark_without_a_token_makes_no_offer_eligible() {
    let mut hours = book(&boost_ready()).boosts;
    let free = Prices {
        input: 0,
        cached: 0,
        write_short: 0,
        write_long: 0,
        output: 0,
    };
    for (u, expected) in [(0, false), (1, true)] {
        set_count(&mut hours.snapshot, 0, u);
        assert!(hours.snapshot.k > 0);
        assert_eq!(eligible(&hours, &single_rates(free, CTX)), expected, "{u}");
    }
}

/// Sandbox X7.1, W1: the installed commitment holds for the one signed Purchase. A commitment to
/// another nonce, method or Book, or to a body with one other field, authorizes nothing and stays.
#[test]
fn a_commitment_to_any_other_purchase_authorizes_nothing() {
    let (order, own) = covered_order(1, covered_money(), 5, wallet(42));
    let commit = |change: &dyn Fn(&mut Purchase)| {
        let mut value = Vec::new();
        vec![tee_market_api::Amount {
            currency_id: SHELL_CURRENCY_ID,
            amount: order.value[0].1,
        }]
        .encode(&mut value);
        let mut purchase = Purchase {
            buyer_wallet: wallet(BUYER).0,
            nonce: 7,
            book: me().0,
            method: method::MARKET_ORDER,
            value,
            fuel_fee_shells: 5,
            body_sha256: sha256(&order.body),
            authorization_id: [1; 32],
        };
        change(&mut purchase);
        let mut referral = own;
        referral.purchase_sha256 = purchase.sha256();
        with_referral(&referral)
    };
    assert_eq!(commit(&|_| {}), with_referral(&own));
    ok(&commit(&|_| {}), order.clone());

    let body = |change: &dyn Fn(&mut OrderArgs)| {
        let mut args = OrderArgs::from_body(&order.body).unwrap();
        change(&mut args);
        let digest = sha256(&args.to_body());
        assert_ne!(digest, sha256(&order.body));
        commit(&move |p| p.body_sha256 = digest)
    };
    for (name, state) in [
        ("nonce", commit(&|p| p.nonce = 8)),
        ("method", commit(&|p| p.method = method::MARKET_SELL)),
        ("book", commit(&|p| p.book = a(77).0)),
        ("price", body(&|o| chat_line(&mut o.rates, 4, 0).price += 1)),
        ("signing key", body(&|o| o.buyer_pubkey[0] ^= 1)),
        ("box key", body(&|o| o.buyer_box_pubkey[0] ^= 1)),
        ("provider", body(&|o| o.provider[0] ^= 1)),
    ] {
        assert_eq!(
            refused(&state, order.clone()),
            status::UNAUTHORIZED,
            "{name}"
        );
        assert!(
            book(&state).retained.iter().any(|r| matches!(
                r,
                RetainedBookRecord::ReferralPurchase {
                    consumed: false,
                    ..
                }
            )),
            "{name}"
        );
    }
}

/// B2, G10: a new offer needs at least one slot and a backing; a renewal without slots is only for
/// an offer that the Book holds.
#[test]
fn a_new_offer_needs_a_slot_and_its_backing() {
    let sale = |change: &dyn Fn(&mut SellArgs)| {
        let mut args = sell_args(SELLER, NOW.into());
        change(&mut args);
        sign_sell_args(&mut args, &miner(SELLER));
        let from = wallet(SELLER);
        to(
            from,
            method::MARKET_SELL,
            args.to_body(),
            OFFER_DEAL_FEE,
            NOW,
        )
    };
    ok(&ready(), sale(&|_| {}));
    for change in [
        &(|a: &mut SellArgs| a.add_slots = 0) as &dyn Fn(&mut SellArgs),
        &|a| a.slot_backing = 0,
    ] {
        assert_eq!(refused(&ready(), sale(change)), status::BAD_OFFER);
    }
}

/// Sandbox X7.2, G7: neither the deploy of a covered Stream nor its answer declares an event read.
#[test]
fn a_covered_deploy_and_its_answer_read_no_events() {
    let (order, referral) = covered_order(1, covered_money(), 5, wallet(42));
    let (s, out) = ok(&with_referral(&referral), order);
    assert!(out.outbound_event_reads.is_empty());
    let answer = capacity_callback(dealt(&out).stream, 0, 40, StateOutputMode::FullReplace);
    let (_, out) = ok(&s, answer);
    assert_eq!(out.outbound_intents.len(), 1);
    assert!(out.outbound_event_reads.is_empty());
}

#[test]
fn the_two_frozen_rates_of_the_same_commission_are_clipped_only_after_the_route_and_top_up() {
    let (state, d) = covered(SellerClass::Multiple);
    let route = FUEL + common::DELIVERY_FEE;
    let base = State::open(&state).unwrap().liabilities
        + u128::from(values().book_keep)
        + u128::from(values().top_up)
        + 2 * route;
    for (bp, share) in [(0, 0), (1_000, 99), (2_000, 199), (10_000, 999)] {
        let terms = at_rate(&state, bp);
        for free in [0, 50, 999] {
            let call = holding(funded_closed(&d, 17, 999), base + free);
            let (after, out) = ok(&terms, call);
            let expected = u128::min(share, free);
            let shares = referral_amount(&out);
            if expected == 0 {
                assert!(shares.is_empty());
            } else {
                assert_eq!(shares, [expected]);
            }
            assert_eq!(
                State::open(&after).unwrap().liabilities,
                State::open(&terms).unwrap().liabilities
            );
            let (_, second) = ok(
                &after,
                holding(funded_closed(&d, 18, 999), 1_000_000_000_000),
            );
            assert_eq!(referral_amount(&second).into_iter().sum::<u128>(), share);
        }
    }
}

#[test]
fn an_eligibility_close_from_the_wrong_account_cannot_spend_a_deals_attribution() {
    let (saved, d) = covered(SellerClass::Multiple);
    let invoice = funded_closed(&d, 17, 999);
    for (_, sender) in [
        ("buyer", wallet(BUYER)),
        ("seller", wallet(SELLER)),
        ("foreign", Address::new([10; 32], d.stream.account_id())),
    ] {
        let mut wrong = invoice.clone();
        wrong.from = Caller::Internal(avm(sender));
        let out = call(&saved, wrong);
        assert_eq!(out.status_code, status::UNAUTHORIZED);
        assert!(
            out.state_update.is_none()
                && out.event_intents.is_empty()
                && out.outbound_intents.is_empty()
        );
    }
    let (_, out) = ok(&at_rate(&saved, 1000), holding(invoice, 1_000_000_000_000));
    assert_eq!(referral_amount(&out), [99]);
}

#[test]
fn a_clipped_referral_cannot_reduce_the_failed_childs_reclaim() {
    let (state, d) = covered(SellerClass::Multiple);
    let (_, failed) = with_deal();
    let unit = 1_000_000_000u128;
    let mut ledger = book(&state);
    ledger.failed.0.push(FailedDeploy {
        stream: failed.stream,
        amount: failed.terms.handover_backing + 5 * unit,
    });
    ledger.retained.push(RetainedBookRecord::FailedBacking {
        account: failed.stream.account_id(),
        handover_backing: failed.terms.handover_backing,
    });
    let raw = encode(&ledger).0;
    let route = FUEL + common::DELIVERY_FEE;
    let liabilities = State::open(&raw).unwrap().liabilities;
    let balance = liabilities
        + u128::from(values().book_keep)
        + u128::from(values().top_up)
        + 2 * route
        + 3 * unit;
    let (after, out) = ok(&raw, holding(funded_closed(&d, 17, 16 * unit), balance));
    assert_eq!(referral_amount(&out), [3 * unit]);
    assert_eq!(book(&after).failed.0, ledger.failed.0);
    let (cleared, paid) = reclaim_settled(after, &failed, StateOutputMode::FullReplace);
    assert_eq!(
        paid,
        [
            (failed.terms.seller.wallet, failed.terms.handover_backing),
            (failed.terms.buyer_wallet, 5 * unit)
        ]
    );
    assert!(book(&cleared).failed.0.is_empty());
}

#[test]
fn two_rows_of_the_frozen_deal_set_the_benchmark_and_the_referral_independently_of_a_new_quote() {
    let (listed, _) = listed_v4(2);
    let (permit, order) = super::rated_offers::covered(&listed, rates_v4(2));
    let (after, out) = ok(&permit, order);
    let d = dealt(&out);
    let state = mining(&at_rate(&x7_snapshot(&after, SellerClass::Multiple), 1_000));
    assert_eq!(d.terms.seller.rates, rates_v4(2));
    let mut entry = ClosedArgs::from_body(&full_closed(&d, 11, 0).body).unwrap();
    assert_eq!(entry.rates, d.terms.seller.rates);
    set_chat_row(&mut entry.list.rows[0], &entry.rates, CTX + 1, 1, 0, 0, 0);
    entry.amount = entry.list.rows[0].due(&entry.rates).unwrap();
    entry.commission_bp = 10_000;
    let report = |args: &ClosedArgs, commission| {
        let mut c = funded_closed(&d, 11, commission);
        c.body = args.to_body();
        holding(c, 1_000_000_000_000)
    };
    let paid = report(&entry, 999);
    let mut stranger = paid.clone();
    stranger.from = Caller::Internal(avm(wallet(STRANGER)));
    assert_eq!(refused(&state, stranger), status::UNAUTHORIZED);
    let (after, out) = ok(&state, paid);
    assert_eq!(book(&after).boosts.current.n, 1);
    assert_eq!(book(&after).boosts.current.k, 1_000_000 * entry.amount);
    assert_eq!(referral_amount(&out), [99]);
    assert_eq!(sent_to(&out, wallet(42)), [99]);
    for status in [1, 6] {
        let mut cut = entry.clone();
        cut.list.rows[0].status = status;
        let (_, full) = ok(&state, report(&cut, 999));
        assert_eq!(referral_amount(&full), [99]);
        cut.amount -= 1;
        let (_, short) = ok(&state, report(&cut, 999));
        assert!(referral_amount(&short).is_empty());
        assert_eq!(
            testing::fields(
                short
                    .event_intents
                    .iter()
                    .find(|e| e.event_name == event::REQUEST_CLOSED)
                    .unwrap()
            )
            .into_iter()
            .find(|(k, _)| k == "amount")
            .unwrap()
            .1,
            cut.amount.to_le_bytes()
        );
    }
    let e = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::REQUEST_CLOSED)
        .unwrap();
    assert_eq!(testing::field(e, "commission"), Some(999));
    entry.list.rows[0].status = 5;
    entry.list.rows[0].usage.clear();
    entry.amount = 0;
    let (empty, out) = ok(&state, report(&entry, 0));
    assert_eq!(book(&empty).boosts.current.n, 0);
    assert_eq!(
        testing::field(
            out.event_intents
                .iter()
                .find(|e| e.event_name == event::REQUEST_CLOSED)
                .unwrap(),
            "commission"
        ),
        Some(0)
    );
    assert!(referral_amount(&out).is_empty());
}

#[test]
fn an_authorization_is_used_once_and_is_never_spent_by_a_failed_order() {
    for (beneficiary, refusal) in [
        (wallet(42), None),
        (wallet(SELLER), Some(status::UNAUTHORIZED)),
        (wallet(BUYER), Some(status::UNAUTHORIZED)),
    ] {
        let (good, r) = covered_order(1, covered_money(), 5, beneficiary);
        let sender = lease_of(&r);
        let (pending, issued) = ok(&listed(), referral_call(sender, &r, NOW));
        assert!(issued.event_intents.is_empty() && issued.outbound_intents.is_empty());
        let repeated = referral_call(sender, &r, NOW + 1);
        assert_eq!(refused(&pending, repeated.clone()), 1006);
        let expires = r.ends_at as u32;
        assert_eq!(refused(&listed(), referral_call(sender, &r, expires)), 1006);
        let mut late = good.clone();
        late.time = expires;
        let expired = call(&pending, late);
        assert_ne!(expired.status_code, 0);
        assert!(expired.state_update.is_none() && expired.outbound_intents.is_empty());
        if let Some(code) = refusal {
            let result = call(&pending, good);
            assert_eq!(result.status_code, code);
            assert!(result.state_update.is_none());
        } else {
            let (poor, short) = covered_order(1, covered_money() - 1, 5, beneficiary);
            assert_eq!(refused(&with_referral(&short), poor), 1007);
            let mut last = good.clone();
            last.time = expires - 1;
            let (after, out) = ok(&pending, last);
            assert!(attributed(&after, &dealt(&out)));
            assert_eq!(refused(&after, repeated), 1006);
            assert_eq!(refused(&after, good), 1006);
        }
    }
}

#[test]
fn the_benchmark_ignores_commission_and_excludes_equality_at_three_halves() {
    let (s, d) = covered_deal();
    let mut past = d.clone();
    past.terms.seller.wallet = wallet(STRANGER);
    let mut prior = funded_closed(&past, 9, 5);
    prior.time = X7_AT - 3600;
    let mut args = ClosedArgs::from_body(&prior.body).unwrap();
    set_chat_row(&mut args.list.rows[0], &args.rates, 500, 0, 0, 0, 0);
    args.amount = 1000;
    prior.body = args.to_body();
    let (paid, _) = ok(&mining(&s), holding(prior, 1_000_000_000_000));
    let mut state = book(&paid);
    assert_eq!(
        (state.boosts.current.k, state.boosts.current.n),
        (1_000_000_000, 1)
    );
    close_hours(&mut state.boosts, 3).unwrap();
    assert_eq!(state.boosts.snapshot.k, 1_000_000_000);
    let (live, _) = ok(&encode(&state).0, receive(0, X7_AT));
    let mut state = book(&live);
    let c = funded_closed(&d, 17, 50);
    let base = ClosedArgs::from_body(&c.body).unwrap();
    let prices = chat_prices(&base.rates, 0);
    assert_eq!(base.amount, 67);
    for (class, rate, cut) in [
        (SellerClass::Multiple, 1000, 5),
        (SellerClass::Sole(wallet(SELLER)), 1000, 0),
        (SellerClass::Multiple, 0, 0),
    ] {
        for (u, cached, expected) in [(749u128, 3u128, cut), (750, 0, 0)] {
            let f = u * u128::from(prices.input) + cached * u128::from(prices.cached);
            assert_eq!(
                f,
                if cached == 0 {
                    1_500_000_000
                } else {
                    1_499_500_000
                }
            );
            state.boosts.snapshot = hour_totals(u, cached, 0, 0, 0, 1, 1_000_000_000, class);
            let raw = at_rate(&encode(&state).0, rate);
            assert_eq!(
                eligible(&book(&raw).boosts, &base.rates),
                cached != 0,
                "{u}"
            );
            let (_, out) = ok(&raw, holding(c.clone(), 1_000_000_000_000));
            assert_eq!(referral_amount(&out).iter().sum::<u128>(), expected);
        }
    }
}

#[test]
fn one_unit_below_and_at_three_times_the_paid_volume_use_the_second_row() {
    let rates = rates_v4(2);
    let u = u128::from(CTX) + 1;
    let (listed, _) = listed_v4(2);
    let (permit, order) = super::rated_offers::covered(&listed, rates.clone());
    let (after, out) = ok(&permit, order);
    let d = dealt(&out);
    let s = x7_snapshot(&after, SellerClass::Multiple);
    let p = chat_prices(&rates, 1);
    // The second row prices non-cached input at 4, cached input at
    // 0.5, the two writes at 4 and 6, and output at 8.
    assert_eq!(
        (p.input, p.cached, p.write_short, p.write_long, p.output),
        (4_000_000, 500_000, 4_000_000, 6_000_000, 8_000_000)
    );
    for (delta, class, payment) in [
        (1, SellerClass::Multiple, 100),
        (0, SellerClass::Multiple, 0),
        (1, SellerClass::Sole(wallet(SELLER)), 0),
    ] {
        let o = if delta == 1 { 3u128 } else { 4 };
        let target = u * 4_000_000 + 3 * 500_000 + 2 * 4_000_000 + 6_000_000 + o * 8_000_000;
        let mut b = book(&s);
        let k = (2 * target + delta) / 3;
        assert_eq!(3 * k - 2 * target, delta);
        let mut report = funded_closed(&d, 11, 1000);
        let mut args = ClosedArgs::from_body(&full_closed(&d, 11, 0).body).unwrap();
        args.commission_bp = 10_000;
        set_chat_row(
            &mut args.list.rows[0],
            &args.rates,
            CTX + 7,
            o as u32,
            3,
            2,
            1,
        );
        args.amount = target / 1_000_000;
        report.body = args.to_body();
        b.boosts.snapshot = hour_totals(u, 3, o, 2, 1, 1, k, class);
        let raw = at_rate(&encode(&b).0, 1000);
        let (_, out) = ok(&raw, holding(report.clone(), 1_000_000_000_000));
        assert_eq!(referral_amount(&out).iter().sum::<u128>(), payment);
        b.boosts.snapshot = hour_totals(0, 0, 0, 0, 0, 1, k, class);
        let raw = at_rate(&encode(&b).0, 1000);
        let (_, out) = ok(&raw, holding(report.clone(), 1_000_000_000_000));
        assert!(referral_amount(&out).is_empty());
    }
}

#[test]
fn an_expired_offer_cannot_consume_the_live_authorization() {
    let (mut order, mut r) = covered_order(1, covered_money(), 5, wallet(42));
    let end = NOW + 300;
    let mut offer = sell_args(SELLER, NOW.into());
    offer.expires_at = u64::from(end);
    sign_sell_args(&mut offer, &miner(SELLER));
    let initial = ok(
        &ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            offer.to_body(),
            OFFER_DEAL_FEE,
            NOW,
        ),
    )
    .0;
    r.ends_at = u64::from(end) + 10;
    order.time = end;
    let active = ok(&initial, referral_call(lease_of(&r), &r, NOW + 1)).0;
    assert_eq!(refused(&active, order.clone()), 1301);
    assert!(book(&active).retained.iter().any(|r| matches!(
        r,
        RetainedBookRecord::ReferralPurchase {
            consumed: false,
            ..
        }
    )));
    let (renewed, _) = ok(
        &active,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell(SELLER, end.into()),
            OFFER_DEAL_FEE,
            end,
        ),
    );
    let (after, out) = ok(&renewed, order);
    assert!(attributed(&after, &dealt(&out)));
}
