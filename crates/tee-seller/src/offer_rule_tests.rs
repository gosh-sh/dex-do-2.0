//! P2, P8, P10, P16, P17, B §2: rules of the offers, reservations and deals,
//! each with its good and its adverse case from one setup. All events are
//! explicit local test doubles, never market contracts.
use super::*;

/// The version that the miner is asked to sign, if a tick asks for one.
fn signing(actions: &[Action]) -> Option<&Value> {
    actions.iter().find_map(|action| match action {
        Action::SignOffer { body, .. } => Some(body),
        _ => None,
    })
}
/// The handovers that the miner is asked for.
fn handovers(actions: &[Action]) -> Vec<[u8; 64]> {
    let of = |action: &Action| match action {
        Action::Handover { stream, .. } => Some(*stream),
        _ => None,
    };
    actions.iter().filter_map(of).collect()
}

/// P2: "Missing provider context metadata with no supplied bound withholds
/// offers; never invent it."
#[test]
fn p2_missing_context_metadata_without_a_bound_withholds_the_offer() {
    for (limit, bound, offered) in [
        (json!(null), None, None),
        (json!(null), Some(CONTEXT_LENGTH), Some(CONTEXT_LENGTH)),
        (json!(100), None, Some(100)),
        (json!(null), Some(100_000), Some(100_000)),
        (json!(50_000), Some(100_000), Some(50_000)),
        (json!(100_000), Some(100_000), Some(100_000)),
        (json!(100_001), Some(100_000), None),
        (json!(50_000), None, Some(50_000)),
        (json!(0), Some(100_000), None),
    ] {
        let mut s = seller();
        let mut local = config();
        local["models"][MODEL][PROVIDER]["context_length"] = limit.clone();
        let result = s.configure(&serde_json::to_vec(&local).unwrap());
        if limit == 0 {
            assert_eq!(result.unwrap_err().status, 400);
            continue;
        }
        result.unwrap();
        let mut current = status(256, 4, true);
        current["profiles"][PROVIDER]["context_lengths"][MODEL] = json!(bound);
        s.update_status(current).unwrap();
        let sell = sell_at(&mut s, NOW);
        assert_eq!(
            sell.map(|call| read_rates(&call.body["offer"]["rates"]).context_length()),
            offered,
            "limit {limit}, provider {bound:?}"
        );
    }
}

/// P3: a credential or route invalidation stops new offers, and rewrites
/// neither the accepted config nor the terms of an open deal: the restored
/// route is offered again from the same config, with no new one.
#[test]
fn p3_a_revoked_endpoint_changes_no_accepted_config_and_no_deal_terms() {
    let mut s = offered();
    let terms = |s: &Seller| {
        let deal = s.0.deal(&STREAM).expect("the open deal");
        let state = deal.state();
        (
            deal.rates.get().cloned(),
            deal.provider.clone(),
            deal.commission_bp,
            state.closing,
        )
    };
    let before = terms(&s);
    let body = |s: &Seller| s.0.sale_capacity(5)["sale_capacity"]["models"].clone();
    let requested = body(&s)[MODEL][PROVIDER]["requested"].clone();
    let mut revoked = status(256, 4, true);
    revoked["profiles"] = json!({});
    s.update_status(revoked).unwrap();
    let withdraw = withdrawal(&mut s).expect("the offer of the revoked endpoint");
    assert_eq!(terms(&s), before, "the deal keeps its original terms");
    assert_eq!(body(&s)[MODEL][PROVIDER]["requested"], requested);
    executed(&mut s, &withdraw, SENT_MS + 1_000);
    deleted_at(&mut s, PROVIDER, NOW);
    assert!(sell_at(&mut s, NOW + 1).is_none(), "no new offer");
    free(&mut s, 4);
    let sell = sell_at(&mut s, NOW + 2).expect("the same config sells again");
    assert_eq!(
        sell.body["offer"]["rates"],
        one_row(
            &json!([1_000_000, 250_000, 2_000_000]),
            CONTEXT_LENGTH.into()
        )
    );
    assert_eq!(terms(&s), before);
}

/// P4, P5, W3: the network gives the registration of an earlier miner key again while the renewal of
/// this one runs. This miner stays registered.
#[test]
fn p5_an_earlier_registration_read_again_keeps_the_current_one() {
    let mut s = offered();
    let mut earlier = registration(NOW - 100, NOW + 86_300);
    earlier["miner_pubkey"] = json!(hex::encode([0x77; 32]));
    let current = registration(NOW, NOW + 86_400);
    s.0.program().challenge_at = Some(NOW + 43_200);
    for data in [earlier, current] {
        event(&mut s, SELLER_WALLET, "tee.registration_v2", data);
    }
    assert!(s.0.program().registered(NOW + 43_200));
    assert!(s.0.program().challenge_at.is_some(), "the renewal goes on");
}

/// B §2: an outage of the pair, a lapsed registration or lost capacity inside
/// the interval ends its claim, also after it is over; the undisturbed offer
/// of the same setup claims the interval.
#[test]
fn b2_an_interval_with_an_outage_a_lapse_or_lost_capacity_is_not_claimed() {
    for (case, claimed) in [
        ("undisturbed", true),
        ("outage", false),
        ("registration", false),
        ("capacity", false),
    ] {
        let mut s = idle_offered();
        view(&mut s, 50);
        match case {
            "outage" => {
                let mut failed = status(256, 4, false);
                failed["profiles"][PROVIDER]["probe"][MODEL]["at"] = json!((NOW + 50) * 1000);
                s.update_status(failed).unwrap();
            }
            "registration" => {
                let lapsed = registration(NOW, NOW + 50);
                event(&mut s, SELLER_WALLET, "tee.registration_v2", lapsed);
            }
            "capacity" => free(&mut s, 0),
            _ => {}
        }
        // The Book still holds the version when the pair is ready again.
        let withdraw = withdrawal(&mut s);
        assert_eq!(withdraw.is_none(), claimed, "{case}");
        if let Some(call) = withdraw {
            executed(&mut s, &call, SENT_MS + 50_000);
            deleted_at(&mut s, PROVIDER, NOW);
        }
        let current = registration(NOW + 60, NOW + 86_400);
        event(&mut s, SELLER_WALLET, "tee.registration_v2", current);
        view(&mut s, 152);
        probed(&mut s, 152);
        let mut ready = s.0.program().status.clone();
        ready["profiles"][PROVIDER]["slots"] = json!({"max":8,"busy":4,"free":4});
        ready["profiles"][PROVIDER]["probe"][MODEL]["ok"] = json!(true);
        s.update_status(ready).unwrap();
        let next = sell_at(&mut s, NOW + 152).expect(case);
        let expected = if claimed {
            (json!(NOW), json!(NOW + 152))
        } else {
            (json!(0), json!(0))
        };
        assert_eq!(boost(&next), expected, "{case}");
    }
}

/// B §2: readiness is never extrapolated: a renewal signed after the last
/// chain view claims the interval only through that view.
#[test]
fn b2_the_time_after_the_last_chain_view_is_not_claimed() {
    let mut s = idle_offered();
    view(&mut s, 152);
    probed(&mut s, 152);
    let ms = |at_s: u64| (NOW + at_s) * 1000;
    s.1 .0.store(ms(160), SeqCst);
    s.0.check_clock(ms(152), &s.1).unwrap();
    assert_eq!(s.0.program().now(), NOW + 160, "the clock runs on");
    let renewal = sell_at(&mut s, NOW + 160).unwrap();
    assert_eq!(boost(&renewal), (json!(NOW), json!(NOW + 152)));
}

/// B §2: a wallet without a deal whose offer of four deals for 20,000 s the Book stored at `NOW`,
/// the first second of a benchmark hour.
fn stored_for_hours() -> Seller {
    let mut s = idle_market(seller());
    let mut four = config();
    four["models"][MODEL][PROVIDER]["deals"] = json!(4);
    s.configure(&serde_json::to_vec(&four).unwrap()).unwrap();
    let first = sell_at(&mut s, NOW).unwrap();
    executed(&mut s, &first, SENT_MS);
    stored(&mut s, NOW);
    s
}
fn idle_market(mut s: Seller) -> Seller {
    let mut long = market();
    long["offer_lifetime_s"] = json!(20_000);
    let long = json!({ "market": long });
    event(&mut s, PARAMETERS, "tee.params.market", long);
    let failed = json!({"stream":hex::encode(STREAM)});
    event(&mut s, BOOK, "tee.stream.failed", failed);
    s
}
/// The interval that the renewal claims, if one is due `at_s` seconds after `NOW`; the Book
/// stores it at once.
fn renewed(s: &mut Seller, at_s: u64) -> Option<(Value, Value)> {
    view(s, at_s);
    let sell = sell_at(s, NOW + at_s)?;
    executed(s, &sell, (NOW + at_s) * 1000 + 1);
    assert!(sell_at(s, NOW + at_s).is_none(), "one renewal at a time");
    stored(s, NOW + at_s);
    Some(boost(&sell))
}
fn claim(from_s: u64, to_s: u64) -> Option<(Value, Value)> {
    Some((json!(NOW + from_s), json!(NOW + to_s)))
}

/// B §2: "Cap exclusive end at min(boost_through, original expiry, registration expiry, end of
/// original eligible benchmark hour, actual now)" and "Requalify/renew at benchmark boundary if
/// necessary": the version that earns is renewed as soon as its hour has ended, once an hour. One
/// that does not earn, or of which that is not known, is renewed at half of its lifetime (M P8),
/// and so is one of a wallet with a deal.
#[test]
fn b2_a_version_that_earns_is_renewed_once_when_its_benchmark_hour_ends() {
    let mut s = stored_for_hours();
    s.0.version_earns(MODEL, PROVIDER, NOW, true);
    assert_eq!(renewed(&mut s, 3_599), None);
    assert_eq!(renewed(&mut s, 3_600), claim(0, 3_600));
    assert_eq!(renewed(&mut s, 3_601), None, "not known yet");
    s.0.version_earns(MODEL, PROVIDER, NOW, true);
    assert_eq!(s.0.unread_versions().len(), 1, "of the version before");
    s.0.version_earns(MODEL, PROVIDER, NOW + 3_600, true);
    assert_eq!(s.0.unread_versions(), []);
    assert_eq!(renewed(&mut s, 7_199), None);
    assert_eq!(renewed(&mut s, 7_200), claim(3_600, 7_200));

    for earns in [Some(false), None] {
        let mut s = stored_for_hours();
        if let Some(earns) = earns {
            s.0.version_earns(MODEL, PROVIDER, NOW, earns);
        }
        assert_eq!(renewed(&mut s, 3_600), None, "{earns:?}");
        probed(&mut s, 9_999);
        assert_eq!(renewed(&mut s, 9_999), None, "{earns:?}");
        assert_eq!(renewed(&mut s, 10_000), claim(0, 10_000), "{earns:?}");
    }

    let mut s = stored_for_hours();
    s.0.version_earns(MODEL, PROVIDER, NOW, true);
    let deal = stream_address(BOOK, 0x71);
    event(&mut s, BOOK, "tee.stream.deployed", deployed(deal));
    event(&mut s, BOOK, "tee.stream.rates", rates(&deal_fields(deal)));
    assert_eq!(renewed(&mut s, 3_600), None, "a pending deal");
}

/// B §2: "at most once per wallet irrespective of the number of offers": when an hour ends, one
/// version of the wallet is renewed, the first one of that hour. Another one follows only if the
/// renewal does not earn or the Book refuses it, and the refused one is not signed again.
#[test]
fn b2_the_end_of_an_hour_renews_one_version_of_a_wallet() {
    for outcome in [Some(true), Some(false), None] {
        let mut s = idle_market(two_providers().0);
        let first = first_pair_sell(&mut s);
        let other = sell_at(&mut s, NOW).unwrap();
        executed(&mut s, &first, SENT_MS + 1);
        executed(&mut s, &other, SENT_MS + 2);
        for (provider, block_time) in [(PROVIDER, NOW), (SECOND_PROVIDER, NOW + 5)] {
            let data = json!({"seller_wallet":hex::encode(SELLER_WALLET),
                "miner_pubkey":hex::encode(miner_key()),
                "provider":hex::encode(provider_digest(provider)),"signed_at":NOW});
            s.observe(Event {
                chain_order: String::new(),
                id: provider.into(),
                source: BOOK,
                name: "tee.offer.stored".into(),
                data,
                block_time,
            })
            .unwrap();
            s.0.version_earns(MODEL, provider, NOW, true);
        }
        view(&mut s, 3_600);
        let sell = sell_at(&mut s, NOW + 3_600).unwrap();
        assert_eq!(sell.body["offer"]["provider"], PROVIDER);
        assert_eq!(Some(boost(&sell)), claim(0, 3_600));
        assert!(sell_at(&mut s, NOW + 3_600).is_none(), "one of the two");
        executed(&mut s, &sell, SENT_MS + 3_600_000);
        if let Some(earns) = outcome {
            stored_for(&mut s, PROVIDER, NOW + 3_600);
            assert!(sell_at(&mut s, NOW + 3_600).is_none(), "not known yet");
            s.0.version_earns(MODEL, PROVIDER, NOW + 3_600, earns);
        } else {
            refused(&mut s, &sell, UNAUTHORIZED);
        }
        view(&mut s, 3_601);
        let next = sell_at(&mut s, NOW + 3_601);
        let next = next.map(|sell| (sell.body["offer"]["provider"].clone(), boost(&sell)));
        // Its interval starts with its storing, and names the version by `signed_at`.
        let interval = claim(0, 3_601).unwrap();
        let second = || (json!(SECOND_PROVIDER), interval.clone());
        let expected = (outcome != Some(true)).then(second);
        assert_eq!(next, expected, "{outcome:?}");
    }
}

/// M P8, T §10.9: the renewals of the hours ask for no more evidence than the ones at half
/// lifetime, and at the same time: the recheck runs before the hour ends and holds no renewal.
#[test]
fn b2_a_version_that_earns_is_rechecked_at_half_lifetime_before_its_hour_ends() {
    let mut s = stored_for_hours();
    let mut current = status(256, 4, true);
    current["profiles"][PROVIDER]["slots"] = json!({"max":5,"busy":0,"free":5});
    s.update_status(current).unwrap();
    s.0.capacity_applied(1, s.0.sale_capacity(1));
    let claims = |s: &mut Seller, at_s: u64| {
        view(s, at_s);
        kinds(&s.tick()).0
    };
    s.0.version_earns(MODEL, PROVIDER, NOW, true);
    for hour in [3_600, 7_200] {
        assert_eq!(claims(&mut s, hour - 1), Vec::<Value>::new());
        assert_eq!(renewed(&mut s, hour), claim(hour - 3_600, hour));
        s.0.version_earns(MODEL, PROVIDER, NOW + hour, true);
    }
    assert_eq!(claims(&mut s, 9_999), Vec::<Value>::new());
    let recheck = claims(&mut s, 10_000);
    assert_eq!(recheck.len(), 1);
    answer(&s, &recheck[0], true);
    probed(&mut s, 10_000);
    assert_eq!(claims(&mut s, 10_799), Vec::<Value>::new());
    assert_eq!(renewed(&mut s, 10_800), claim(7_200, 10_800));
}

/// T §9.1: a pair removed from the config stays in the observation with
/// `requested` 0 while it has unresolved reservations, and leaves it after.
#[test]
fn t9_1_a_removed_pair_with_reservations_is_shown_with_requested_zero() {
    let mut s = offered();
    let mut removed = config();
    removed["models"] = json!({});
    s.configure(&serde_json::to_vec(&removed).unwrap()).unwrap();
    let pairs = |s: &Seller| s.0.sale_capacity(6)["sale_capacity"]["models"].clone();
    // The live deal and the four standing slots.
    let shown = pairs(&s)[MODEL][PROVIDER].clone();
    assert_eq!(
        (&shown["requested"], &shown["reserved"]),
        (&json!(0), &json!(5))
    );
    let withdraw = withdrawal(&mut s).expect("a removed pair sells nothing");
    executed(&mut s, &withdraw, SENT_MS + 1_000);
    deleted_at(&mut s, PROVIDER, NOW);
    let shown = pairs(&s)[MODEL][PROVIDER].clone();
    assert_eq!(
        (&shown["requested"], &shown["reserved"]),
        (&json!(0), &json!(1))
    );
    let gone = json!({"stream":hex::encode(STREAM)});
    event(&mut s, BOOK, "tee.stream.failed", gone);
    assert!(pairs(&s)
        .get(MODEL)
        .is_none_or(|model| model.get(PROVIDER).is_none()));
}

/// T §10.9: `deals` bounds sale reservations, not the extra requests inside a
/// paid deal: with `deals` 1 its one deal runs three requests in parallel.
#[test]
fn t10_9_deals_bounds_no_parallel_request_of_a_paid_deal() {
    let mut s = seller();
    let mut one = config();
    one["models"][MODEL][PROVIDER]["deals"] = json!(1);
    s.configure(&serde_json::to_vec(&one).unwrap()).unwrap();
    assert!(sell_at(&mut s, NOW).is_none(), "the one deal is sold");
    event(
        &mut s,
        STREAM,
        "tee.stream.funded",
        json!({"amount":100_000}),
    );
    s.stream_balance(STREAM, Some(keep() + 100_000));
    for n in 1..=3 {
        s.admit(super::super::clock_tests::request(n)).unwrap();
    }
    let pair = s.0.sale_capacity(1)["sale_capacity"]["models"][MODEL][PROVIDER].clone();
    assert_eq!(
        (&pair["requested"], &pair["active"]),
        (&json!(1), &json!(3))
    );
}

/// T §9.6, M P8, P19: after a restart the offer that is still on the Book is
/// reconciled and the pair proved again before new money goes to an offer.
#[test]
fn t9_6_a_restart_funds_no_offer_before_a_passed_probe_and_the_old_offers_outcome() {
    for (proved, reconciled) in [(false, false), (true, false), (false, true), (true, true)] {
        let case = format!("proved {proved}, reconciled {reconciled}");
        let mut s = test_seller();
        s.check_clock(NOW * 1000, NOW * 1000).unwrap();
        market_state(&mut s);
        stored(&mut s, NOW - 10);
        s.update_status(status(256, 4, false)).unwrap();
        let mut old = None;
        for _ in 0..3 {
            for action in s.tick() {
                assert!(!matches!(action, Action::SignOffer { .. }), "no probe yet");
                if let Action::Wallet(call) = action {
                    assert_ne!(call.method, "sell");
                    if call.method == "withdraw" {
                        old = Some(call);
                    }
                }
            }
        }
        let old = old.expect("the offer of the earlier start is withdrawn");
        if proved {
            free(&mut s, 4);
        }
        if reconciled {
            executed(&mut s, &old, SENT_MS + 1_000);
            deleted_at(&mut s, PROVIDER, NOW - 10);
        }
        let sell = sell_at(&mut s, NOW + 1);
        assert_eq!(sell.is_some(), proved && reconciled, "{case}");
        if let Some(sell) = sell {
            assert_eq!(sell.value, OFFER_RENT + 4 * FEE);
        }
    }
}

/// T §18, M B1-B7, P3: after a start each deal's request goes to the endpoint
/// that the deal's terms name, also while only the other endpoint of its
/// model is offered.
#[test]
fn b5_after_a_start_a_deal_uses_the_endpoint_of_its_terms() {
    for (own, offered) in [(PROVIDER, SECOND_PROVIDER), (SECOND_PROVIDER, PROVIDER)] {
        let (mut s, mut local) = two_providers();
        local["models"][MODEL][own]["deals"] = json!(0);
        s.configure(&serde_json::to_vec(&local).unwrap()).unwrap();
        let deal = stream_address(BOOK, 0x71);
        let mut fields = deal_fields(deal);
        fields["provider"] = json!(own);
        event(&mut s, BOOK, "tee.stream.deployed", pack(&fields));
        event(&mut s, BOOK, "tee.stream.rates", rates(&fields));
        event(&mut s, deal, "tee.stream.funded", json!({"amount":1000}));
        s.stream_balance(deal, Some(keep() + 1000));
        event(&mut s, deal, "tee.stream.handover", handover());
        let mut asked = BTreeSet::new();
        for _ in 0..3 {
            let actions = s.tick();
            asked.extend(signing(&actions).map(|body| body["provider"].to_string()));
            let withdraws = actions.into_iter().filter_map(|action| match action {
                Action::Wallet(call) if call.method == "withdraw" => Some(call),
                _ => None,
            });
            for (i, call) in withdraws.collect::<Vec<_>>().iter().enumerate() {
                executed(&mut s, call, SENT_MS + i as u64);
            }
        }
        assert_eq!(asked, BTreeSet::from([json!(offered).to_string()]));
        let request = BuyerRequest {
            deal: hex::encode(deal),
            sig: signature(deal),
            ..super::super::clock_tests::request(1)
        };
        assert_eq!(s.admit(request).unwrap().profile, own);
    }
}

/// P16: a deal that is already closing and has no handover yet is still
/// handed over.
#[test]
fn p16_a_closing_deal_without_a_handover_is_still_handed_over() {
    let mut s = seller();
    let deal = stream_address(BOOK, 0x71);
    event(&mut s, BOOK, "tee.stream.deployed", deployed(deal));
    event(&mut s, BOOK, "tee.stream.rates", rates(&deal_fields(deal)));
    let closing = json!({"requested_at":NOW + 1_200});
    event(&mut s, deal, "tee.stream.closing", closing);
    event(&mut s, deal, "tee.stream.funded", json!({"amount":1000}));
    let asked = handovers(&s.tick());
    assert_eq!(asked.iter().filter(|stream| **stream == deal).count(), 1);
    assert!(s.0.needs_handover(&deal));
}

/// P8: "Refresh credentials and provider discovery, qualification, quota":
/// a changed credential or quota, after which the miner shows the pair not
/// yet proved, starts a new probe, and the pair is offered again only after
/// that probe passed.
#[test]
fn p8_a_changed_credential_or_quota_starts_a_new_probe_before_the_next_offer() {
    let mut s = fully_offered(4);
    // The trial above the qualified bound ended; the proved pair needs no other probe.
    let (trial, ..) = kinds(&s.tick());
    answer(&s, &trial[0], true);
    assert!(
        kinds(&s.tick()).0.is_empty(),
        "a proved pair needs no probe"
    );
    let mut changed = status(256, 2, true);
    changed["profiles"][PROVIDER]["slots"] = json!({"max":2,"busy":0,"free":2});
    changed["profiles"][PROVIDER]["probe"][MODEL] = Value::Null;
    s.update_status(changed).unwrap();
    let mut asked = Vec::new();
    for _ in 0..3 {
        let actions = s.tick();
        let (claims, signs, methods) = kinds(&actions);
        asked.extend(claims);
        assert_eq!(signs, 0, "not proved yet");
        assert!(!methods.contains(&"sell".into()));
        let withdraw = actions.into_iter().find_map(|action| match action {
            Action::Wallet(call) if call.method == "withdraw" => Some(call),
            _ => None,
        });
        if let Some(withdraw) = withdraw {
            executed(&mut s, &withdraw, SENT_MS + 1_000);
            deleted_at(&mut s, PROVIDER, NOW);
        }
    }
    assert_eq!(asked.len(), 1);
    let claim = &asked[0]["probe_claim"];
    assert_eq!(
        (&claim["provider"], &claim["model"]),
        (&json!(PROVIDER), &json!(MODEL))
    );
    answer(&s, &asked[0], true);
    probe_entry(
        &mut s,
        json!({"ok":true,"request_id":hex::encode([8;16]),"at":(NOW + 1) * 1000}),
    );
    let sell = sell_at(&mut s, NOW + 2).expect("proved again");
    assert_eq!(sell.body["add_slots"], json!(2), "the new quota");
}

/// P3, S5: the last bill ends the deal of a TDX miner whose release is set to retire at the
/// announcement, before `retire_at`.
#[test]
fn p3_a_deal_of_a_retiring_release_ends_by_its_last_bill_before_the_retirement() {
    let mut s = seller();
    let retire_at = NOW + 100;
    let data = json!({"release_id":hex::encode([9u8; 32]),"retire_at":retire_at});
    event(&mut s, RELEASES, "tee.release.retiring", data);
    let close = |s: &mut Seller| {
        wallets(s)
            .into_iter()
            .any(|call| call.method == "close" && call.to == STREAM)
    };
    let last = |a: &Action| {
        matches!(
            a,
            Action::Bill {
                stream: STREAM,
                last: true
            }
        )
    };
    assert_eq!(s.tick().iter().filter(|a| last(a)).count(), 1);
    assert!(!close(&mut s), "the last bill ends it");
    assert!(s.0.program().now() < retire_at);
    let ended = json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET),"handover":true});
    event(&mut s, BOOK, "tee.stream.ended", ended);
    assert!(
        s.0.no_deal(),
        "nothing of the old release is left at retire_at"
    );
}

/// K4: neither an absent nor an unresolved selection authorizes a view.
#[test]
fn k4_only_an_opened_selection_can_authorize_a_view() {
    let mut s = seller();
    s.0.program().selection = None;
    let sent = |s: &mut Seller, at_s: u64| {
        view(s, at_s);
        let _ = s.tick();
        s.0.program().admitted_sent.clone().unwrap_or(Value::Null)
    };
    assert!(sent(&mut s, 1).get("policy_selection").is_none());
    let selected =
        json!({"selected_code_id":hex::encode([7u8;32]),"code_hash":hex::encode([8u8;32])});
    event(&mut s, VERIFIER, "tee.code.selected", selected);
    assert_eq!(sent(&mut s, 2)["release_view"], Value::Null);
    let notice = json!({"scope":"tdx:*:*","effective_at":NOW,"critical":0});
    event(&mut s, VERIFIER, "tee.policy", notice);
    assert!(
        sent(&mut s, 3).get("policy_selection").is_none(),
        "no zero after a selection"
    );
}

/// P2: every price from zero is valid; the signed offer carries exactly the
/// configured ones.
#[test]
fn p2_zero_prices_are_offered_exactly() {
    for prices in [json!([0, 0, 0]), json!([1, 0, 1])] {
        let mut s = seller();
        let mut cheap = config();
        cheap["models"][MODEL][PROVIDER]["prices"] = prices.clone();
        s.configure(&serde_json::to_vec(&cheap).unwrap()).unwrap();
        let actions = s.tick();
        let offered = one_row(&prices, CONTEXT_LENGTH.into());
        assert_eq!(signing(&actions).unwrap()["rates"], offered);
    }
}

/// T §10.9, P2: the offered context length is the operator's positive bound
/// while the miner knows no actual one; without either the pair is not offered.
#[test]
fn p2_an_unknown_context_length_is_offered_only_under_a_bound() {
    for (bound, offered) in [(json!(100), Some(100)), (Value::Null, None)] {
        let mut s = seller();
        let mut unknown = status(256, 4, true);
        unknown["profiles"][PROVIDER]["context_lengths"][MODEL] = Value::Null;
        s.update_status(unknown).unwrap();
        let mut bounded = config();
        bounded["models"][MODEL][PROVIDER]["context_length"] = bound;
        s.configure(&serde_json::to_vec(&bounded).unwrap()).unwrap();
        let actions = s.tick();
        let signed = signing(&actions).map(|body| read_rates(&body["rates"]).context_length());
        assert_eq!(signed, offered);
        if offered.is_none() {
            assert_eq!(s.capacity_turn(1)["sale_blocked"][MODEL], "context");
        }
    }
}

/// P7: "Sell only after the actual canonical Init is verified": the created
/// event of another account with the model's hash and one of the canonical
/// book with another hash start no offer; the right one does.
#[test]
fn p7_only_the_canonical_book_with_its_own_model_hash_starts_an_offer() {
    let mut s = test_seller();
    s.check_clock(NOW * 1000, NOW * 1000).unwrap();
    for (name, data) in [
        ("tee.params.tuning", json!({"tuning":tuning()})),
        ("tee.params.market", json!({"market":market()})),
    ] {
        event(&mut s, PARAMETERS, name, data);
    }
    s.configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();
    s.update_status(status(256, 4, true)).unwrap();
    let registered = registration(NOW, NOW + 86400);
    event(&mut s, SELLER_WALLET, "tee.registration_v2", registered);
    withdrawn(&mut s, BOOK);
    for (id, source, model, offered) in [
        (1, [0x5b; 64], MODEL, false),
        (2, BOOK, "another/model", false),
        (3, BOOK, MODEL, true),
    ] {
        // A refused event changes nothing.
        let _ = s.observe(Event {
            chain_order: String::new(),
            id: vec![0x5a, id],
            source,
            name: "tee.book.created".into(),
            data: json!({"model_hash":hex::encode(Sha256::digest(model.as_bytes())),"flags":0,"model_name":model}),
            block_time: NOW,
        });
        assert_eq!(signing(&s.tick()).is_some(), offered, "{id}");
    }
}

/// P8: "publish only capacity actually reserved for it": the pair is offered
/// with its free slots while every condition holds, and each condition that
/// fails alone withholds it, although the API of the endpoint lists the model.
#[test]
fn p8_each_missing_condition_of_a_pair_alone_withholds_its_offer() {
    let sold = |change: &dyn Fn(&mut Value), registered_until: u64| {
        let mut s = seller();
        let mut current = status(256, 4, true);
        change(&mut current["profiles"]);
        s.update_status(current).unwrap();
        // Renew after the fixture's registration and observe the actual expiry.
        let registered = registration(NOW, registered_until + 1);
        s.check_clock((NOW + 1) * 1000, (NOW + 1) * 1000).unwrap();
        event(&mut s, SELLER_WALLET, "tee.registration_v2", registered);
        sell_at(&mut s, NOW).map(|call| call.body["add_slots"].clone())
    };
    let until = NOW + 86400;
    assert_eq!(sold(&|_| {}, until), Some(json!(4)));
    assert_eq!(sold(&|_| {}, NOW), None, "the registration expired");
    type Change<'a> = (&'a str, &'a dyn Fn(&mut Value));
    let failing: [Change; 4] = [
        ("no grant", &|profiles| *profiles = json!({})),
        ("no model", &|profiles| {
            profiles[PROVIDER]["models"] = json!(["another/model"]);
        }),
        ("not qualified", &|profiles| {
            profiles[PROVIDER]["probe"][MODEL] = Value::Null;
        }),
        ("no free slot", &|profiles| {
            profiles[PROVIDER]["slots"] = json!({"max":8,"busy":8,"free":0});
        }),
    ];
    for (missing, change) in failing {
        assert_eq!(sold(change, until), None, "{missing}");
    }
}

/// T §10.9: a whole probe group, from its claim to its outcome, is asked of the
/// miner's own socket only: no wallet call, signature, handover or chain read
/// comes with it, and the config has no setting for it.
#[test]
fn t10_9_a_probe_group_makes_no_chain_call_and_has_no_setting() {
    let mut s = fully_offered(4);
    let mut claimed = Vec::new();
    for done in [false, true, true] {
        let actions = s.tick();
        for action in &actions {
            match action {
                Action::ProbeClaim { body } => claimed.push(body.clone()),
                Action::SaleCapacity { .. } => {}
                other => panic!("{other:?}"),
            }
        }
        if done {
            answer(&s, &claimed[0], true);
        }
    }
    assert_eq!(claimed.len(), 1);
    for knob in ["probe_slots", "probe_claim", "trial"] {
        let mut wider = config();
        wider[knob] = json!(1);
        let refused = s.configure(&serde_json::to_vec(&wider).unwrap());
        assert!(refused.is_err(), "{knob}");
    }
}

/// P8, T §9.6: one funded allotment of the profile's four slots through all of
/// its stages: each slot counts once, as a pending deploy, a live deal, a new
/// `sell` or a standing slot; only a proved failure or the closing gives one
/// back, and at no stage are more than four promised.
#[test]
fn p8_a_funded_allotment_counts_each_slot_once_through_all_its_stages() {
    let mut s = idle_offered();
    let mut own = status(256, 4, true);
    own["profiles"][PROVIDER]["slots"] = json!({"max":4,"busy":0,"free":4});
    s.update_status(own).unwrap();
    let [live, lost] = [0x71, 0x72].map(|account| stream_address(BOOK, account));
    let resold = |s: &mut Seller, at_s: u64| {
        let sell = sell_at(s, NOW + at_s).expect("the slot is sold again");
        assert_eq!(sell.body["add_slots"], json!(1));
        assert_eq!(reserved(s, MODEL).2, 1, "a sell without its outcome");
        executed(s, &sell, SENT_MS + at_s * 1_000);
        stored(s, NOW + at_s);
    };
    assert_eq!(reserved(&s, MODEL), (4, 4, 0));
    event(&mut s, BOOK, "tee.stream.deployed", deployed(live));
    event(&mut s, BOOK, "tee.stream.rates", rates(&deal_fields(live)));
    assert_eq!(reserved(&s, MODEL), (4, 3, 0), "a pending deploy");
    event(&mut s, live, "tee.stream.funded", json!({"amount":1000}));
    event(&mut s, live, "tee.stream.handover", handover());
    assert_eq!(reserved(&s, MODEL), (4, 3, 0), "a live deal");
    event(&mut s, BOOK, "tee.stream.deployed", deployed(lost));
    event(&mut s, BOOK, "tee.stream.rates", rates(&deal_fields(lost)));
    assert_eq!(reserved(&s, MODEL), (4, 2, 0));
    assert!(sell_at(&mut s, NOW + 1).is_none(), "every slot is promised");
    let failed = json!({"stream":hex::encode(lost)});
    event(&mut s, BOOK, "tee.stream.failed", failed);
    assert_eq!(reserved(&s, MODEL), (3, 2, 0), "a proved failure");
    resold(&mut s, 2);
    assert_eq!(reserved(&s, MODEL), (4, 3, 0));
    let closing = json!({"requested_at":NOW + 1_200});
    event(&mut s, live, "tee.stream.closing", closing);
    assert_eq!(reserved(&s, MODEL), (3, 3, 0), "the closing");
    resold(&mut s, 3);
    let ended = json!({"stream":hex::encode(live),
        "seller_wallet":hex::encode(SELLER_WALLET),"handover":true});
    event(&mut s, BOOK, "tee.stream.ended", ended);
    assert_eq!(
        reserved(&s, MODEL),
        (4, 4, 0),
        "the end gives nothing twice"
    );
    assert!(sell_at(&mut s, NOW + 4).is_none());
}

/// P8, P19: a restart at each open point of the earlier start's offer: its
/// `sell` or its `withdraw` reaches the Book only after the restart. The new
/// start sells nothing before the outcome of its own `withdraw`, then the
/// whole capacity once.
#[test]
fn p8_a_restart_at_an_open_sell_or_withdraw_sells_the_capacity_once() {
    for late in ["nothing", "sell", "sell and withdraw"] {
        let mut s = seller();
        s.0.book_offers(MODEL).unwrap();
        lock(&s.0.book_offers(MODEL).unwrap())
            .get_mut(PROVIDER)
            .unwrap()
            .withdrawn_at_start = false;
        let own = withdrawal(&mut s).expect("each start withdraws first");
        assert!(sell_at(&mut s, NOW).is_none(), "{late}");
        if late != "nothing" {
            stored(&mut s, NOW - 10);
            assert!(sell_at(&mut s, NOW).is_none(), "{late}: stored");
        }
        if late == "sell and withdraw" {
            deleted_at(&mut s, PROVIDER, NOW - 10);
        }
        executed(&mut s, &own, SENT_MS + 1_000);
        if late == "sell" {
            deleted_at(&mut s, PROVIDER, NOW - 10);
        }
        let sell = sell_at(&mut s, NOW + 1).expect("the new offer");
        assert_eq!(sell.body["add_slots"], json!(4), "{late}");
        executed(&mut s, &sell, SENT_MS + 2_000);
        stored(&mut s, NOW + 1);
        assert_eq!(reserved(&s, MODEL).0, 5, "{late}: with the live deal");
        assert!(sell_at(&mut s, NOW + 2).is_none(), "{late}");
    }
}

/// P8, T §18: one account limited to one concurrent request, with 100
/// eligible models and free local slots: one slot is funded over all Books,
/// and three for a limit of three.
#[test]
fn t18_an_account_of_one_request_funds_one_slot_over_100_models() {
    let models: Vec<(String, [u8; 64])> = (0..100u8)
        .map(|i| (format!("model-{i}"), [0x80 + i; 64]))
        .map(|(model, mut book)| {
            book[..32].fill(BOOK[0]);
            (model, book)
        })
        .collect();
    let named: Vec<(&'static str, [u8; 64])> = models
        .iter()
        .map(|(model, book)| (&*Box::leak(model.clone().into_boxed_str()), *book))
        .collect();
    for (limit, count, passed) in [(1, 100, true), (3, 100, true), (8, 30, false)] {
        let mut first = test_seller().0;
        first.identities.book = books(&named[..count]);
        let mut s = Seller::new(first.identities, first.fees).unwrap();
        s.check_clock(NOW * 1000, NOW * 1000).unwrap();
        for (name, field, value) in [
            ("tee.params.tuning", "tuning", tuning()),
            ("tee.params.market", "market", market()),
        ] {
            event(&mut s, PARAMETERS, name, json!({field:value}));
        }
        let mut all = config();
        let mut pair = all["models"][MODEL].take();
        if !passed {
            pair[PROVIDER]["deals"] = json!(1000);
        }
        all["models"] = json!({});
        let mut local = status(256, 1, passed);
        let probe = local["profiles"][PROVIDER]["probe"][MODEL].take();
        let profile = &mut local["profiles"][PROVIDER];
        profile["slots"] = json!({"max":limit,"busy":0,"free":limit});
        profile["models"] = json!([]);
        profile["context_lengths"] = json!({});
        profile["probe"] = json!({});
        for (model, _) in &named[..count] {
            all["models"][model] = pair.clone();
            profile["models"].as_array_mut().unwrap().push(json!(model));
            profile["context_lengths"][model] = json!(CONTEXT_LENGTH);
            profile["probe"][model] = probe.clone();
        }
        s.configure(&serde_json::to_vec(&all).unwrap()).unwrap();
        s.update_status(local).unwrap();
        let registered = registration(NOW, NOW + 86400);
        event(&mut s, SELLER_WALLET, "tee.registration_v2", registered);
        for (model, book) in &named[..count] {
            let hash = hex::encode(Sha256::digest(model.as_bytes()));
            let created = json!({"model_hash":hash,"flags":0,"model_name":model});
            event(&mut s, *book, "tee.book.created", created);
            withdrawn(&mut s, *book);
        }
        let mut sells = Vec::new();
        for _ in 0..5 {
            for action in s.tick() {
                match action {
                    Action::SignOffer { model, .. } => {
                        assert!(passed, "an untested model was offered");
                        let reply = json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])});
                        s.signed_offer(&model, reply).unwrap();
                    }
                    Action::Wallet(call) if call.method == "sell" => sells.push(call),
                    _ => {}
                }
            }
        }
        if !passed {
            assert!(sells.is_empty());
            assert_eq!(s.0.reservations(&s.0.program()).total, 0);
            continue;
        }
        let slots = |call: &WalletCall| call.body["add_slots"].as_u64().unwrap();
        assert_eq!(sells.iter().map(slots).sum::<u64>(), limit);
        assert_eq!(s.0.reservations(&s.0.program()).total, limit);
    }
}

/// GOSH Sandbox §2: the seller's `configured` with `enabled` 0 is about new
/// rentals only: his registration, his standing offer and the open deal of
/// his inference sales stay as they are, and the offer and the registration
/// are renewed when they are due.
#[test]
fn d2_a_disabled_sandbox_leaves_the_inference_sales_unaffected() {
    let (mut s, mut same) = (offered(), offered());
    // Half of its life of 400 s comes after half of the 300 s of the offer.
    for s in [&mut s, &mut same] {
        let short = registration(NOW, NOW + 400);
        event(s, SELLER_WALLET, "tee.registration_v2", short);
    }
    let service = [0x5e; 64];
    let off = json!({"enabled":0,"min_price_per_second":"1","profile":"","slots":0});
    event(&mut s, service, "configured", off);
    let shown = |s: &mut Seller| {
        let actions = kinds(&s.tick());
        let registration = s.0.program().registration.is_some();
        (actions, registration, s.0.sale_capacity(1), funds(s))
    };
    let (left, right) = (shown(&mut s), shown(&mut same));
    assert!(left.1);
    assert_eq!(left, right);
    s.admit(super::super::clock_tests::request(1)).unwrap();
    same.admit(super::super::clock_tests::request(1)).unwrap();
    let renewed = |s: &mut Seller| {
        view(s, 152);
        probed(s, 152);
        let sell = sell_at(s, NOW + 152).expect("the renewal of the offer");
        executed(s, &sell, SENT_MS + 152_000);
        stored(s, NOW + 152);
        let mut sent = vec![sell];
        view(s, 201);
        sent.extend(wallets(s));
        let challenge = json!({"caller":hex::encode(SELLER_WALLET),
            "nonce":hex::encode([0x71;32]),"expires_at":NOW + 400});
        event(s, VERIFIER, "tee.challenge", challenge);
        assert!(s.tick().iter().any(|a| matches!(a, Action::Attest { .. })));
        let report = json!({"evidence":"LOCAL DUMMY","key_manifest":"manifest"});
        s.attested(report).unwrap();
        sent.extend(wallets(s));
        let parts = |call: WalletCall| (call.to, call.method, call.body, call.value);
        sent.into_iter().map(parts).collect::<Vec<_>>()
    };
    let (left, right) = (renewed(&mut s), renewed(&mut same));
    let calls: Vec<_> = left.iter().map(|c| (c.0, c.1.as_str())).collect();
    let expected = [
        (BOOK, "sell"),
        (VERIFIER, "challenge"),
        (VERIFIER, "verify"),
    ];
    assert_eq!(calls, expected);
    assert_eq!(left, right);
    s.admit(super::super::clock_tests::request(2)).unwrap();
}

/// T §10.9: "No new public endpoint, owner knob": the complete setting names
/// of the seller `config` and of a pair in it, which the miner checks too.
#[test]
fn t10_9_the_seller_config_has_exactly_its_settings() {
    use tee_miner_provider_api::seller_config::{PairConfig, SellerConfig};
    let of_config = serde_json::from_value::<SellerConfig>(json!({"knob":1}));
    assert_eq!(
        of_config.err().unwrap().to_string(),
        "unknown field `knob`, expected one of `address`, `collateral`, `cache_key`, `models`"
    );
    let of_pair = serde_json::from_value::<PairConfig>(json!({"knob":1}));
    assert_eq!(
        of_pair.err().unwrap().to_string(),
        "unknown field `knob`, expected one of `prices`, `rates`, `deals`, `context_length`"
    );
}

/// T §10.9: "`deals` caps sale reservations, not extra requests within a paid
/// deal or the total trial level": with `deals` 2 and both slots of the
/// provider in use by one paid deal, the higher trial is claimed at 3.
#[test]
fn t10_9_deals_bounds_no_total_trial_level() {
    let mut s = seller();
    let mut two = config();
    two["models"][MODEL][PROVIDER]["deals"] = json!(2);
    s.configure(&serde_json::to_vec(&two).unwrap()).unwrap();
    let mut current = status(256, 2, true);
    current["profiles"][PROVIDER]["slots"] = json!({"max":2,"busy":0,"free":2});
    s.update_status(current).unwrap();
    for n in 1..=2 {
        s.admit(super::super::clock_tests::request(n)).unwrap();
    }
    s.0.capacity_applied(1, s.0.sale_capacity(1));
    let (claims, signed, _) = kinds(&s.tick());
    assert_eq!(signed, 0, "no slot is left to sell");
    assert_eq!(claims.len(), 1);
    let claim = &claims[0]["probe_claim"];
    assert_eq!((&claim["total"], &claim["slots"]), (&json!(3), &json!(1)));
}

/// TM-21: a "noncritical" policy change "preserves existing expiry": the
/// registration keeps its end and is renewed at half of its life as before.
#[test]
fn tm21_a_noncritical_policy_change_keeps_the_expiry_of_the_registration() {
    let mut s = offered();
    let ends = |s: &Seller| s.0.program().registration.as_ref().unwrap().expires_at;
    assert_eq!(ends(&s), NOW + 86_400);
    let opening = format!(
        r#"{{"critical":false,"current":{{}},"effective_at":"{NOW}","previous":{{}},"scope":"tdx:*:*"}}"#
    );
    let wasm = executable(&policy_record(opening.as_bytes()), false);
    assert!(s.verifier_executable(&wasm));
    let selected = json!({"selected_code_id":hex::encode([7u8;32]),
        "code_hash":hex::encode(blake3::hash(&wasm).as_bytes())});
    event(&mut s, VERIFIER, "tee.code.selected", selected);
    let challenged = |s: &mut Seller, at_s: u64| {
        view(s, at_s);
        wallets(s).iter().any(|call| call.method == "challenge")
    };
    assert!(!challenged(&mut s, 1));
    assert_eq!(ends(&s), NOW + 86_400);
    assert!(!challenged(&mut s, 43_199));
    assert!(challenged(&mut s, 43_200));
}

/// The deploy event `event` of the deal `stream`, its funding and handover:
/// whether the seller asks for the handover, and its answer to a request.
fn read_deal(
    stream: [u8; 64],
    of_book: impl IntoIterator<Item = Event>,
) -> (bool, Result<(), (u16, &'static str)>) {
    let mut s = seller();
    // A refused event changes nothing.
    for event in of_book {
        let _ = s.observe(event);
    }
    event(&mut s, stream, "tee.stream.funded", json!({"amount":1000}));
    let asked = handovers(&s.tick()).contains(&stream);
    event(&mut s, stream, "tee.stream.handover", handover());
    s.stream_balance(stream, Some(keep() + 1000));
    let mut request = super::super::clock_tests::request(1);
    request.deal = hex::encode(stream);
    request.sig = signature(stream);
    let answer = s.admit(request).map(|_| ()).map_err(|e| (e.status, e.code));
    (asked, answer)
}

/// X11, P10, P16: the terms of an extended deploy are its S1, whose digest is
/// verified first: with one other byte in the endpoint there is no deal.
#[test]
fn p10_an_extended_deal_needs_the_s1_of_its_digest() {
    use tee_market_api::{Address, Protected, Seller as Sold, StreamTerms};
    let stream = stream_address(BOOK, 0x2b);
    let init = |provider: &str| {
        tee_market_api::k1::stream_init(&StreamTerms {
            flags: 0,
            model_hash: Sha256::digest(MODEL).into(),
            model_name: tee_market_api::ModelName::new(MODEL.as_bytes()).unwrap(),
            buyer_wallet: Address(BUYER_WALLET),
            buyer_pubkey: buyer().verifying_key().to_bytes(),
            buyer_box_pubkey: BUYER_BOX,
            seller: Sold {
                wallet: Address(SELLER_WALLET),
                miner_pubkey: miner_key(),
                tls_spki_sha256: TLS,
                rates: read_rates(&json!(one_row(
                    &json!([1_000_000, 250_000, 2_000_000]),
                    100
                ))),
                provider: provider.as_bytes().to_vec(),
            },
            commission_bp: 50,
            deal_money: 1_000_000,
            handover_backing: 1,
            protected: Some(Protected {
                tee_profile_sha256: [3; 32],
                offer_evidence_sha256: [4; 32],
            }),
            covered: None,
        })
    };
    let digest = hex::encode(tee_market_api::blake3::hash(&init(PROVIDER)));
    let deployed = |s1: Vec<u8>| Event {
        chain_order: String::new(),
        id: b"extended".to_vec(),
        source: BOOK,
        name: "tee.stream.extended".into(),
        data: json!({"stream":hex::encode(stream),"counter":2,"mask":1,
            "init_data_hash":digest,"s1":hex::encode(s1)}),
        block_time: NOW,
    };
    assert_eq!(
        read_deal(stream, [deployed(init(PROVIDER))]),
        (true, Ok(()))
    );
    // One byte of the endpoint in S1.
    let mut other = init(PROVIDER);
    let at = other
        .windows(PROVIDER.len())
        .position(|bytes| bytes == PROVIDER.as_bytes())
        .unwrap();
    other[at + "https://".len()] ^= 1;
    assert_eq!(
        read_deal(stream, [deployed(other)]),
        (false, Err((401, "unknown_deal")))
    );
}

/// P10, P16: the seller "takes the address from the event of the canonical
/// Book": the same terms from another account of its DApp are no deal.
#[test]
fn p10_only_the_deploy_event_of_the_canonical_book_makes_a_deal() {
    let stream = stream_address(BOOK, 0x2b);
    let fields = deal_fields(stream);
    // B5: the event with the rates follows directly.
    let of = |source| {
        [
            ("tee.stream.deployed", pack(&fields)),
            ("tee.stream.rates", rates(&fields)),
        ]
        .map(|(name, data)| Event {
            chain_order: String::new(),
            id: name.into(),
            source,
            name: name.into(),
            data,
            block_time: NOW,
        })
    };
    assert_eq!(read_deal(stream, of(BOOK)), (true, Ok(())));
    assert_eq!(
        read_deal(stream, of(stream_address(BOOK, 0x5b))),
        (false, Err((401, "unknown_deal")))
    );
}

/// P8, P10: the provider lowers its limit from 6 to 2 while two deals run one request each beside
/// four standing slots. The slots are withdrawn, a further request is busy, both requests are
/// invoiced as before, and nothing is sold until the limit grows.
#[test]
fn p8_a_lowered_limit_keeps_the_running_requests_and_sells_nothing_until_it_grows() {
    let mut s = seller();
    let other = stream_address(BOOK, 0x71);
    event(&mut s, BOOK, "tee.stream.deployed", deployed(other));
    event(&mut s, BOOK, "tee.stream.rates", rates(&deal_fields(other)));
    event(&mut s, other, "tee.stream.funded", json!({"amount":1000}));
    s.stream_balance(other, Some(keep() + 1000));
    event(&mut s, other, "tee.stream.handover", handover());
    let limit = |s: &mut Seller, max: u64, busy: u64| {
        let mut current = status(256, 4, true);
        current["profiles"][PROVIDER]["slots"] = json!({"max":max,"busy":busy,"free":max - busy});
        s.update_status(current).unwrap();
        s.0.capacity_applied(1, s.0.sale_capacity(1));
    };
    limit(&mut s, 6, 0);
    let mut s = offer_of(s);
    let of = |deal, n| BuyerRequest {
        deal: hex::encode(deal),
        sig: signature(deal),
        ..super::super::clock_tests::request(n)
    };
    let running = [STREAM, other].map(|deal| (deal, s.admit(of(deal, 1)).unwrap()));
    limit(&mut s, 2, 2);
    let withdraw = withdrawal(&mut s).expect("no slot is left for the offer");
    executed(&mut s, &withdraw, SENT_MS + 1);
    deleted_at(&mut s, PROVIDER, NOW);
    assert_eq!(funds(&s), Some(0));
    for deal in [STREAM, other] {
        let busy = s.admit(of(deal, 2)).unwrap_err();
        assert_eq!((busy.status, busy.code), (429, "busy"));
    }
    for (deal, admission) in running {
        let certificate = certificate(deal, 1, 1);
        let sent = s.finish(&admission, Some(certificate.clone()), true);
        let sent = sent.unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].method.as_str(), sent[0].to), ("invoice", deal));
        assert_eq!(sent[0].body["cert"], certificate);
    }
    limit(&mut s, 2, 0);
    assert!(
        sell_at(&mut s, NOW + 1).is_none(),
        "both slots are of deals"
    );
    limit(&mut s, 6, 0);
    let sell = sell_at(&mut s, NOW + 2).expect("the limit grew");
    assert_eq!(sell.value, OFFER_RENT + 4 * FEE);
}

/// P2, G3: `prices` gives one row without cache times whose writes cost the input price. `rates` ends in
/// a row without a bound; a bound in its place, both settings together are refused. The number
/// of rows has no bound.
/// The first row pays a request of its whole length, the next row one token more.
#[test]
fn p2_the_settings_prices_and_rates_give_the_stated_rows() {
    let row =
        |up_to: Value, input: u64| json!({"up_to":up_to, "prices":[input, 1, input, input, 9]});
    let rates = |rows: &[Value]| json!({"cache_short_s":300, "cache_long_s":3600, "rows":rows});
    let (first, last) = (row(json!(50), 4), row(Value::Null, 8));
    let pair = |settings: &[(&str, Value)]| {
        let mut s = seller();
        let mut known = status(256, 4, true);
        known["profiles"][PROVIDER]["context_lengths"][MODEL] = json!(100);
        s.update_status(known).unwrap();
        let mut config = config();
        let pair = config["models"][MODEL][PROVIDER].as_object_mut().unwrap();
        pair.remove("prices");
        pair.remove("context_length");
        for (name, value) in settings {
            pair.insert((*name).to_owned(), value.clone());
        }
        s.configure(&serde_json::to_vec(&config).unwrap())
            .is_ok()
            .then(|| signing(&s.tick()).map(|body| read_rates(&body["rates"])))
    };
    let prices = ("prices", json!([4, 1, 9]));
    let cache_s = |rates: &Rates| {
        let texts = [[0, 0], [300, 3_600]].map(|cache| (chat_text(cache), cache));
        let (_, cache) = texts
            .iter()
            .find(|(text, _)| rates.text_sha256 == Sha256::digest(text)[..])
            .unwrap();
        *cache
    };
    let one = pair(std::slice::from_ref(&prices)).unwrap().unwrap();
    assert_eq!((cache_s(&one), one.lines.len()), ([0, 0], 5));
    let shown = |rates: &Rates, at: usize| {
        // The lines of one kind stand together, shorter requests first.
        let count = rates.lines.len() / 5;
        let of = |kind: usize| &rates.lines[kind * count + at];
        (of(0).up_to, [0, 1, 2, 3, 4].map(|kind| of(kind).price))
    };
    assert_eq!(shown(&one, 0), (100, [4, 1, 4, 4, 9]));

    let two = pair(&[("rates", rates(&[first.clone(), last.clone()]))])
        .unwrap()
        .unwrap();
    assert_eq!((cache_s(&two), two.lines.len()), ([300, 3_600], 10));
    assert_eq!(shown(&two, 0), (50, [4, 1, 4, 4, 9]));
    assert_eq!(shown(&two, 1), (100, [8, 1, 8, 8, 9]));
    assert_eq!(
        two.find(tee_miner_provider_api::prices::key(0, 0, 0), 50)
            .unwrap()
            .1
            .price,
        4
    );
    assert_eq!(
        two.find(tee_miner_provider_api::prices::key(0, 0, 0), 51)
            .unwrap()
            .1
            .price,
        8
    );

    let four = [
        row(json!(10), 1),
        row(json!(20), 2),
        first.clone(),
        last.clone(),
    ];
    let four = pair(&[("rates", rates(&four))]).unwrap().unwrap();
    assert_eq!(four.lines.len(), 20);
    assert_eq!(shown(&four, 3), (100, [8, 1, 8, 8, 9]));
    for refused in [
        vec![("rates", rates(&[first.clone(), row(json!(100), 8)]))],
        vec![prices, ("rates", rates(&[first, last]))],
        vec![("rates", rates(&[]))],
        vec![],
    ] {
        assert!(pair(&refused).is_none(), "{refused:?}");
    }
}
