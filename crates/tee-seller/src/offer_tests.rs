//! P8, P19: the money of the offers and the outcomes of `sell` and
//! `withdraw`. Each call is the one the seller program builds, and the
//! wallet's `send` packs it (G12, W1). All events are explicit local test
//! doubles, never market contracts.
use super::{
    clock_tests::{event, market_state, wallets},
    support::*,
    *,
};

const FEE: u128 = DEAL_NETWORK_FEE;
/// The ingress nonce (W1) of a call made at `NOW`.
const SENT_MS: u64 = NOW * 1000 + 1;
const UNAUTHORIZED: u64 = 1001;

/// A seller whose first chain read set the guest clock to `NOW`, with every
/// P8 condition met, 4 free slots and, after its start's `withdraw`, a count
/// of 0.
fn seller() -> Seller {
    let mut s = test_seller();
    s.check_clock(NOW * 1000, NOW * 1000).unwrap();
    market_state(&mut s);
    s
}
/// The `sell` that the miner signs at `signed_at`, if one is due.
fn sell_at(s: &mut Seller, signed_at: u64) -> Option<WalletCall> {
    let actions = s.tick();
    sell_from_actions(s, signed_at, actions)
}

#[test]
fn b1_the_signed_backing_covers_every_route_in_the_books_minimum() {
    use tee_market_api::{CALLBACK_FEE, INIT_FEE, PAYOUT_FEE, RENT_BYTES, STREAM_TERMINAL_ROUTES};

    let mut s = seller();
    s.0.fees = Fees {
        rent_per_day: RENT_BYTES * 86_400,
        deploy: INIT_FEE + CALLBACK_FEE,
        payout: PAYOUT_FEE,
        invoice_report: 0,
        work: 0,
    };
    let call = sell_at(&mut s, NOW).unwrap();
    let market = market();
    let seconds = market["closing_s"].as_u64().unwrap() + market["stream_idle_s"].as_u64().unwrap();
    let minimum = INIT_FEE
        + CALLBACK_FEE
        + RENT_BYTES * u128::from(seconds)
        + PAYOUT_FEE
        + STREAM_TERMINAL_ROUTES;
    let slots = call.body["add_slots"].as_u64().unwrap();
    assert_eq!(amount(&call.body, "slot_backing").unwrap(), minimum);
    assert_eq!(call.value, OFFER_RENT + u128::from(slots) * minimum);
}
/// Signs each offer of `actions`; the first `sell` that follows. Offers of
/// other providers that the next ticks ask for are signed too, and their
/// sells stay queued (P8, P19: providers of a book do not wait for each other).
fn sell_from_actions(s: &mut Seller, signed_at: u64, actions: Vec<Action>) -> Option<WalletCall> {
    let sign = |s: &mut Seller, actions: &[Action]| {
        let mut signed = false;
        for action in actions {
            if let Action::SignOffer { model, .. } = action {
                let reply = json!({"signed_at":signed_at,"offer_sig":hex::encode([0x61;64])});
                s.signed_offer(model, reply).unwrap();
                signed = true;
            }
        }
        signed
    };
    let mut signed = sign(s, &actions);
    let mut sells: Vec<WalletCall> = actions
        .into_iter()
        .filter_map(|action| match action {
            Action::Wallet(call) if call.method == "sell" => Some(call),
            _ => None,
        })
        .collect();
    while signed || sells.is_empty() {
        let actions = s.tick();
        let none = !signed;
        signed = sign(s, &actions);
        sells.extend(actions.into_iter().filter_map(|action| match action {
            Action::Wallet(call) if call.method == "sell" => Some(call),
            _ => None,
        }));
        if none && !signed {
            break;
        }
    }
    let mut sells = sells.into_iter();
    let sell = sells.next();
    s.0.queued().extend(sells.map(Action::Wallet));
    sell.inspect(|c| {
        c.send_body(1).unwrap();
    })
}
fn sell_without_withdrawal(s: &mut Seller, signed_at: u64) -> WalletCall {
    let actions = s.tick();
    assert!(!actions
        .iter()
        .any(|action| { matches!(action, Action::Wallet(call) if call.method == "withdraw") }));
    sell_from_actions(s, signed_at, actions).unwrap()
}
/// The `withdraw` that is due, if one is.
fn withdrawal(s: &mut Seller) -> Option<WalletCall> {
    let withdraw = wallets(s).into_iter().find(|c| c.method == "withdraw");
    withdraw.inspect(|c| {
        c.send_body(1).unwrap();
    })
}
/// M P8, T section 10.9: the current status with a probe of the pair that
/// passed `at_s` after `NOW`: current evidence for a renewal.
fn probed(s: &mut Seller, at_s: u64) {
    let mut status = s.0.program().status.clone();
    status["profiles"][PROVIDER]["probe"][MODEL]["at"] = json!((NOW + at_s) * 1000);
    s.update_status(status).unwrap();
}
/// The free slots of the model's profile.
fn free(s: &mut Seller, slots: u32) {
    s.update_status(status(256, slots, true)).unwrap();
}
fn new_prices(s: &mut Seller, input: u64) {
    let mut changed = config();
    changed["models"][MODEL][PROVIDER]["prices"] = json!([input, 250_000, 2_000_000]);
    s.configure(&serde_json::to_vec(&changed).unwrap()).unwrap();
}
/// The node took the call with the ingress nonce `nonce`.
fn post(s: &mut Seller, call: &WalletCall, nonce: u64) {
    s.flight_sent(call, nonce);
    s.sent(call);
}
fn wallet_sent(s: &mut Seller, nonce: u64) {
    let data = json!({"nonce":nonce,"to":hex::encode(BOOK),"value":"0"});
    event(s, SELLER_WALLET, "tee.wallet.sent", data);
}
fn executed(s: &mut Seller, call: &WalletCall, nonce: u64) {
    post(s, call, nonce);
    wallet_sent(s, nonce);
}
/// G11: the seller wallet's `tee.call.failed` for `call`.
fn refused(s: &mut Seller, call: &WalletCall, status: u64) {
    let data = json!({"to":hex::encode(call.to),"nonce":s.0.flight_nonce(call),"status":status});
    event(s, SELLER_WALLET, "tee.call.failed", data);
}
fn stored(s: &mut Seller, signed_at: u64) {
    stored_for(s, PROVIDER, signed_at);
}
fn stored_for(s: &mut Seller, provider: &str, signed_at: u64) {
    let data = json!({"seller_wallet":hex::encode(SELLER_WALLET),
        "miner_pubkey":hex::encode(miner_key()),"provider":hex::encode(provider_digest(provider)),
        "signed_at":signed_at});
    s.observe(Event {
        id: format!("stored-{provider}-{signed_at}").into_bytes(),
        source: BOOK,
        name: "tee.offer.stored".into(),
        data,
        block_time: signed_at,
    })
    .unwrap();
}
fn deleted_at(s: &mut Seller, provider: &str, signed_at: u64) {
    let data = json!({"seller_wallet":hex::encode(SELLER_WALLET),
        "provider":hex::encode(provider_digest(provider)),"signed_at":signed_at});
    event(s, BOOK, "tee.offer.deleted", data);
}
/// The event view reads a block `at_s` seconds after `NOW`.
fn view(s: &mut Seller, at_s: u64) {
    view_ms(s, (NOW + at_s) * 1000);
}
fn view_ms(s: &mut Seller, ms: u64) {
    s.1 .0.store(ms, SeqCst);
    s.0.apply_update(ms, Vec::new(), &s.1).unwrap();
}
fn funds(s: &Seller) -> Option<u128> {
    lock(&s.0.book_offers(MODEL).unwrap())[PROVIDER].funds
}
/// A seller whose offer, signed at `NOW`, holds one fee for each of its 4
/// free slots.
fn offered() -> Seller {
    let mut s = seller();
    let x = sell_at(&mut s, NOW).unwrap();
    assert_eq!(x.value, OFFER_RENT + 4 * FEE);
    executed(&mut s, &x, SENT_MS);
    stored(&mut s, NOW);
    assert_eq!(funds(&s), Some(4 * FEE));
    s
}

/// G11: the ids are those of the books' method names, as the market
/// contracts' API gives them.
#[test]
fn p19_the_ids_of_sell_and_withdraw_are_those_of_the_books_names() {
    let mut s = offered();
    new_prices(&mut s, 2_000_000);
    let sell = sell_at(&mut s, NOW + 1).unwrap();
    assert_eq!(sell.method_id(), 0x201d_6a8c_56b7_afcb);
    free(&mut s, 0);
    let withdraw = withdrawal(&mut s).unwrap();
    assert_eq!(withdraw.method_id(), 0xbd59_0f00_e1a9_5b93);
}

/// M B13, event table: `tee.book.delisted` is a historical listing event
/// with no listing state, so it withdraws nothing; the offer of a configured
/// model stays.
#[test]
fn b13_a_historical_delisting_withdraws_nothing() {
    let mut s = offered();
    let hash = hex::encode(Sha256::digest(MODEL.as_bytes()));
    event(
        &mut s,
        BOOK,
        "tee.book.delisted",
        json!({"model_hash":hash,"flags":0}),
    );
    assert!(withdrawal(&mut s).is_none(), "no listing state");
    new_prices(&mut s, 2_000_000);
    assert!(sell_at(&mut s, NOW + 1).is_some(), "still offered");
}

/// One `sell` of a model is in flight at a time, so its money is not sent
/// twice before its outcome; its `tee.offer.stored` counts it.
#[test]
fn p8_a_sell_in_flight_holds_the_next_sell_of_its_model() {
    let mut s = seller();
    let x = sell_at(&mut s, NOW).unwrap();
    post(&mut s, &x, SENT_MS);
    new_prices(&mut s, 2_000_000);
    assert!(sell_at(&mut s, NOW + 1).is_none());
    wallet_sent(&mut s, SENT_MS);
    assert!(sell_at(&mut s, NOW + 1).is_none(), "no outcome yet");
    stored(&mut s, NOW);
    assert_eq!(funds(&s), Some(4 * FEE));
    let y = sell_at(&mut s, NOW + 1).unwrap();
    assert_eq!(y.value, OFFER_RENT);
    assert!(s.call_allowed(&y));
}

/// A `sell` refused with a retry status is signed anew, at the first newer
/// block, with the money that the count then needs; one signed anew so and
/// refused so again stays its model's active offer until its renewal.
#[test]
fn p8_a_sell_refused_with_a_retry_status_is_signed_anew_once() {
    for status in [NOT_READY, FULL, BAD_OFFER, NOT_COVERED] {
        let mut s = offered();
        new_prices(&mut s, 2_000_000);
        let y = sell_at(&mut s, NOW + 1).unwrap();
        executed(&mut s, &y, SENT_MS + 1000);
        refused(&mut s, &y, status);
        assert!(
            sell_at(&mut s, NOW + 1).is_none(),
            "{status}: the same block"
        );
        view(&mut s, 1);
        let z = sell_at(&mut s, NOW + 2).unwrap();
        assert_eq!(
            (z.value, &z.body["signed_at"]),
            (OFFER_RENT, &json!(NOW + 2))
        );
        assert_eq!(z.body["offer"], y.body["offer"]);
        assert!(s.call_allowed(&z), "{status}");
        executed(&mut s, &z, SENT_MS + 2000);
        refused(&mut s, &z, status);
        view(&mut s, 3);
        assert!(sell_at(&mut s, NOW + 3).is_none(), "{status}: once");
        // P8: renewed at half of the offer lifetime, after a passed probe.
        view(&mut s, 152);
        probed(&mut s, 152);
        assert!(sell_at(&mut s, NOW + 152).is_some(), "{status}");
    }
}

/// P8, W1: a `sell` that was already signed anew and then never ran, as the wallet executed a later
/// nonce first, is made again: it was refused by no one, so it is not the one that stays active.
#[test]
fn p8_a_lost_sell_that_was_signed_anew_is_made_again() {
    let mut s = offered();
    new_prices(&mut s, 2_000_000);
    let y = sell_at(&mut s, NOW + 1).unwrap();
    executed(&mut s, &y, SENT_MS + 1_000);
    refused(&mut s, &y, NOT_READY);
    view(&mut s, 1);
    let anew = sell_at(&mut s, NOW + 2).unwrap();
    post(&mut s, &anew, SENT_MS + 2_000);
    wallet_sent(&mut s, SENT_MS + 2_001);
    assert!(sell_at(&mut s, NOW + 3).is_none(), "the same block");
    view(&mut s, 2);
    let again = sell_at(&mut s, NOW + 3).expect("the lost sell is made again");
    assert_eq!(again.body["offer"], anew.body["offer"]);
}

/// P7, B13: a reselected model's existing book is not funded again: a `sell`
/// refused with `not_ready` goes out again, and no book funding goes with it.
#[test]
fn b13_a_reselected_model_sends_its_existing_book_no_value_after_not_ready() {
    let mut s = offered();
    // P7: a config that drops the model and one that selects it again.
    let mut other = config();
    other["models"] = json!({});
    s.configure(&serde_json::to_vec(&other).unwrap()).unwrap();
    s.configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();
    assert!(wallets(&mut s).iter().all(|c| c.method != "receive"));

    new_prices(&mut s, 2_000_000);
    let attempt = sell_at(&mut s, NOW + 1).unwrap();
    executed(&mut s, &attempt, SENT_MS + 1_000);
    refused(&mut s, &attempt, NOT_READY);
    assert!(wallets(&mut s).iter().all(|c| c.method != "receive"));

    view(&mut s, 1);
    let signed_anew = sell_at(&mut s, NOW + 2).unwrap();
    assert!(s.call_allowed(&signed_anew));
    assert_eq!(signed_anew.body["offer"], attempt.body["offer"]);
    executed(&mut s, &signed_anew, SENT_MS + 2_000);
    refused(&mut s, &signed_anew, NOT_READY);
    assert!(wallets(&mut s).iter().all(|c| c.method != "receive"));

    view(&mut s, 151);
    assert!(sell_at(&mut s, NOW + 151).is_none());
    view(&mut s, 152);
    probed(&mut s, 152);
    let renewal = sell_at(&mut s, NOW + 152).unwrap();
    executed(&mut s, &renewal, SENT_MS + 152_000);
    refused(&mut s, &renewal, NOT_READY);
    assert!(wallets(&mut s).iter().all(|c| c.method != "receive"));
}

/// G12, W2, P7: the `receive` that funds a book holds the empty JSON object `{}`, the one body
/// that the book takes; the wallet's `send` (W1) forwards it as the last ABI `bytes` value.
#[test]
fn p7_the_receive_of_a_book_holds_the_empty_json_object() {
    let receive = WalletCall {
        to: BOOK,
        method: "receive".into(),
        body: json!({}),
        value: 20_002,
    };
    let body = receive.send_body(1).unwrap();
    let forwarded = [
        &(tee_market_api::RECEIVE_BODY.len() as u32).to_le_bytes()[..],
        &tee_market_api::RECEIVE_BODY,
    ]
    .concat();
    assert!(body.ends_with(&forwarded), "{}", hex::encode(&body));
}

/// A `sell` refused with a defect stays its model's active offer: no new
/// `sell` goes out before its terms change or its renewal is due.
#[test]
fn p8_a_sell_refused_with_a_defect_waits_for_new_terms_or_its_renewal() {
    for status in [MALFORMED, UNAUTHORIZED] {
        for renewal in [false, true] {
            let mut s = offered();
            new_prices(&mut s, 2_000_000);
            let y = sell_at(&mut s, NOW + 1).unwrap();
            executed(&mut s, &y, SENT_MS + 1000);
            refused(&mut s, &y, status);
            view(&mut s, 2);
            assert!(sell_at(&mut s, NOW + 2).is_none(), "{status}");
            if renewal {
                view(&mut s, 151);
            } else {
                new_prices(&mut s, 3_000_000);
            }
            probed(&mut s, 151);
            assert!(sell_at(&mut s, NOW + 151).is_some(), "{status} {renewal}");
        }
    }
}

/// `VM_ACCOUNT_FROZEN` of the book: the same `sell` goes out again at the
/// first newer block after the book's next event; `not_active` of a `sell`
/// made before the registration was issued goes out again at the first newer
/// block.
#[test]
fn p19_a_frozen_book_or_an_earlier_registration_sends_the_same_sell_again() {
    for status in [FROZEN, NOT_ACTIVE] {
        let mut s = offered();
        new_prices(&mut s, 2_000_000);
        let y = sell_at(&mut s, NOW + 1).unwrap();
        if status == NOT_ACTIVE {
            let later = registration(NOW + 1, NOW + 86400);
            event(&mut s, SELLER_WALLET, "tee.registration", later);
        }
        executed(&mut s, &y, SENT_MS);
        refused(&mut s, &y, status);
        if status == FROZEN {
            view(&mut s, 1);
            assert!(wallets(&mut s).is_empty(), "no event of the book");
            event(&mut s, BOOK, "tee.unused", json!({}));
        }
        view(&mut s, 2);
        let sent: Vec<_> = wallets(&mut s).into_iter().map(|c| c.body).collect();
        assert_eq!(sent, std::slice::from_ref(&y.body), "{status}");
    }
}

/// P19: a `sell` without its `tee.wallet.sent` when the event view passes its
/// `expire_at` stays in flight: that absence does not prove non-execution, so
/// its money is not sent twice.
#[test]
fn p8_p19_a_sell_without_its_wallet_sent_is_not_signed_anew_after_its_expire_at() {
    let mut s = offered();
    new_prices(&mut s, 2_000_000);
    let y = sell_at(&mut s, NOW + 1).unwrap();
    post(&mut s, &y, SENT_MS + 1000);
    view(&mut s, 302);
    assert!(sell_at(&mut s, NOW + 302).is_none(), "up to its expire_at");
    view(&mut s, 303);
    assert!(sell_at(&mut s, NOW + 303).is_none(), "after its expire_at");
    view(&mut s, 900);
    assert!(sell_at(&mut s, NOW + 900).is_none(), "never on silence");
}

/// A `withdraw` waits for no `sell` in flight, and goes out once.
#[test]
fn p8_a_withdraw_waits_for_no_sell_in_flight() {
    let mut s = seller();
    let x = sell_at(&mut s, NOW).unwrap();
    post(&mut s, &x, SENT_MS);
    free(&mut s, 0);
    let w = withdrawal(&mut s).unwrap();
    assert!(s.0.flight_free(&w) && s.call_allowed(&w));
    post(&mut s, &w, SENT_MS + 1000);
    assert!(withdrawal(&mut s).is_none(), "once");
}

/// A refused `withdraw` waits and holds the `sell` of its model; after its
/// wait it is made again while a condition of its model fails, and before
/// the next `sell` of that model.
#[test]
fn p8_a_refused_withdraw_holds_the_sell_and_is_made_again_after_its_wait() {
    let statuses = [FROZEN, NOT_READY, NOT_COVERED, MALFORMED];
    for (slots, status) in [0, 4].into_iter().flat_map(|n| statuses.map(|s| (n, s))) {
        let mut s = offered();
        free(&mut s, 0);
        let w = withdrawal(&mut s).unwrap();
        executed(&mut s, &w, SENT_MS + 1000);
        assert_eq!(funds(&s), Some(4 * FEE));
        refused(&mut s, &w, status);
        free(&mut s, slots);
        view(&mut s, 1);
        assert!(withdrawal(&mut s).is_none(), "{slots}: its wait");
        assert!(sell_at(&mut s, NOW + 1).is_none(), "{slots}: its wait");
        event(&mut s, BOOK, "tee.unused", json!({}));
        view(&mut s, 2);
        let again = withdrawal(&mut s).unwrap();
        assert!(sell_at(&mut s, NOW + 2).is_none(), "{slots}");
        executed(&mut s, &again, SENT_MS + 2000);
        deleted_at(&mut s, PROVIDER, NOW);
        let sell = sell_at(&mut s, NOW + 3).map(|c| c.value);
        assert_eq!(sell, (slots > 0).then_some(OFFER_RENT + 4 * FEE), "{slots}");
    }
}

/// P19: a `withdraw` without its `tee.wallet.sent` when the event view passes
/// its `expire_at` stays in flight: no other `withdraw` and no `sell` of that
/// model goes out on that silence.
#[test]
fn p8_p19_a_withdraw_without_its_wallet_sent_is_not_made_again_after_its_expire_at() {
    for slots in [0, 4] {
        let mut s = offered();
        free(&mut s, 0);
        let w = withdrawal(&mut s).unwrap();
        post(&mut s, &w, SENT_MS + 1000);
        view_ms(&mut s, SENT_MS + 301_000);
        assert!(withdrawal(&mut s).is_none(), "{slots}: up to its expire_at");
        view_ms(&mut s, SENT_MS + 301_001);
        free(&mut s, slots);
        assert!(withdrawal(&mut s).is_none(), "{slots}: after its expire_at");
        assert!(sell_at(&mut s, NOW + 303).is_none(), "{slots}");
    }
}

/// A book answers a `withdraw` without an offer with no event: an executed
/// `withdraw` without an outcome holds nothing.
#[test]
fn p8_an_executed_withdraw_without_an_outcome_holds_nothing() {
    let mut s = seller();
    let w = withdraw(BOOK);
    executed(&mut s, &w, SENT_MS + 1000);
    free(&mut s, 0);
    view(&mut s, 303);
    assert_eq!(funds(&s), Some(0));
    assert!(withdrawal(&mut s).is_none());
    free(&mut s, 4);
    assert_eq!(
        sell_at(&mut s, NOW + 303).unwrap().value,
        OFFER_RENT + 4 * FEE
    );
}

/// P17: the key of a withdrawn offer counts until the `tee.wallet.sent` of
/// its `withdraw`.
#[test]
fn p17_the_critical_at_waits_for_the_wallet_sent_of_each_withdraw() {
    let mut s = offered();
    let body = |s: &Seller| {
        let program = s.0.program();
        s.0.critical_at(&program, NOW + 20)
    };
    s.0.directory_mut().deals.clear();
    s.0.program().critical.insert(NOW + 10);
    free(&mut s, 0);
    let w = withdrawal(&mut s).unwrap();
    let before = body(&s);
    assert!(before < NOW + 10, "the offer stands");
    post(&mut s, &w, SENT_MS + 1000);
    assert_eq!(body(&s), before, "posted only");
    wallet_sent(&mut s, SENT_MS + 1000);
    assert_eq!(body(&s), NOW + 10);
}

/// P8, B2, G8: each `sell` carries `offer_rent`, the book's rent for the
/// market's `offer_lifetime_s`, besides the money that the count needs; the
/// count adds only that money, once its `tee.offer.stored` appears.
#[test]
fn p8_b2_each_sell_carries_offer_rent_and_the_count_adds_only_its_funds() {
    let mut s = seller();
    let x = sell_at(&mut s, NOW).unwrap();
    assert_eq!(x.value, OFFER_RENT + 4 * FEE);
    executed(&mut s, &x, SENT_MS);
    assert_eq!(funds(&s), Some(0), "not before its tee.offer.stored");
    stored(&mut s, NOW);
    assert_eq!(funds(&s), Some(4 * FEE));
    // The renewal of a doubled `offer_lifetime_s` carries only its rent.
    let mut changed = market();
    changed["offer_lifetime_s"] = json!(600);
    event(
        &mut s,
        PARAMETERS,
        "tee.params.market",
        json!({"market":changed}),
    );
    new_prices(&mut s, 2_000_000);
    let y = sell_at(&mut s, NOW + 1).unwrap();
    assert_eq!(y.value, 2 * OFFER_RENT);
    assert!(s.call_allowed(&y));
    executed(&mut s, &y, SENT_MS + 1000);
    stored(&mut s, NOW + 1);
    assert_eq!(funds(&s), Some(4 * FEE));
}

/// P8: a `sell` that carries only `offer_rent` is sent only while its model
/// has counted funds of at least one `deal_network_fee`: once the offer and
/// its funds leave the book (B3), it is not sent, and the next `sell` carries
/// the money of every free slot.
#[test]
fn p8_a_rent_only_sell_is_sent_only_while_the_count_holds_a_fee() {
    let mut s = offered();
    new_prices(&mut s, 2_000_000);
    let y = sell_at(&mut s, NOW + 1).unwrap();
    assert_eq!(y.value, OFFER_RENT);
    assert!(s.call_allowed(&y));
    let deleted = json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(provider_digest(PROVIDER)),"signed_at":NOW});
    event(&mut s, BOOK, "tee.offer.deleted", deleted);
    assert_eq!(funds(&s), Some(0));
    assert!(!s.call_allowed(&y));
    s.dropped(&y);
    let z = sell_at(&mut s, NOW + 2).unwrap();
    assert_eq!(z.value, OFFER_RENT + 4 * FEE);
}

/// W1, owner 2026-12-10: a wallet call attaches its method's fixed tariff
/// once on top of the amount it carries: `VERIFIER_CALL_FEE` on `challenge`
/// and `verify`, `BOOK_FEE` on `sell` and `withdraw`, none on `receive`.
#[test]
fn w1_a_call_attaches_its_tariff_once_on_top_of_its_value() {
    let shell = |method: &str, value: u128| {
        let call = WalletCall {
            to: BOOK,
            method: method.into(),
            body: json!({}),
            value,
        };
        let body = call.send_body(1).unwrap();
        // Outer length, address and method; then the currency count.
        let count = u32::from_le_bytes(body[76..80].try_into().unwrap());
        (count == 1).then(|| u128::from_le_bytes(body[84..100].try_into().unwrap()))
    };
    let book = tee_market_api::BOOK_FEE;
    assert_eq!(shell("challenge", 0), Some(crate::VERIFIER_CALL_FEE));
    assert_eq!(shell("verify", 0), Some(crate::VERIFIER_CALL_FEE));
    assert_eq!(shell("tee.prepare_collateral", 0), Some(100_000_000_000));
    assert_eq!(shell("receive", 0), None);
    assert_eq!(shell("receive", 7), Some(7));
    let sell = sell_at(&mut seller(), NOW).unwrap();
    let body = sell.send_body(1).unwrap();
    let carried = u128::from_le_bytes(body[84..100].try_into().unwrap());
    assert_eq!(carried, OFFER_RENT + 4 * FEE + book);
}

/// B3, M G12: `withdraw` names the endpoint by the 32 raw bytes of its
/// SHA-256 with the length prefix 32; a noncanonical endpoint is refused.
#[test]
fn b3_withdraw_names_the_endpoint_by_its_digest() {
    let call = |provider: &str| WalletCall {
        to: BOOK,
        method: "withdraw".into(),
        body: json!({ "provider": provider }),
        value: 0,
    };
    let encoded = call(PROVIDER).send_body(1).unwrap();
    // Outer wallet envelope, address, method, the Book's tariff, fuel and body length.
    let tariff = [
        &1u32.to_le_bytes()[..],
        &2u32.to_le_bytes(),
        &tee_market_api::BOOK_FEE.to_le_bytes(),
    ]
    .concat();
    assert_eq!(encoded[76..100], tariff);
    let expected = [
        &36u32.to_le_bytes()[..],
        &32u32.to_le_bytes(),
        &provider_digest(PROVIDER),
    ]
    .concat();
    assert_eq!(encoded[120..], expected);
    for wrong in ["bench", "A", "https://bench.example/v1/"] {
        assert!(call(wrong).send_body(1).is_err(), "{wrong}");
    }
}

/// P3, P8: a start that reads an offer of its wallet before any `config` withdraws it under the
/// endpoint's digest. A `config` that names the endpoint before that withdraw executes, whether
/// it went out before or after that `config`, takes it over, so the endpoint's own offer goes out
/// after it.
#[test]
fn p3_p8_a_config_takes_over_the_withdraw_made_before_it_named_the_endpoint() {
    for sent_first in [true, false] {
        let mut s = test_seller();
        s.check_clock(NOW * 1000, NOW * 1000).unwrap();
        event(
            &mut s,
            PARAMETERS,
            "tee.params.tuning",
            json!({"tuning":tuning()}),
        );
        event(
            &mut s,
            PARAMETERS,
            "tee.params.market",
            json!({"market":market()}),
        );
        s.update_status(status(256, 4, true)).unwrap();
        let registered = registration(NOW, NOW + 86400);
        event(&mut s, SELLER_WALLET, "tee.registration", registered);
        let model_hash = hex::encode(Sha256::digest(MODEL.as_bytes()));
        event(
            &mut s,
            BOOK,
            "tee.book.created",
            json!({"model_hash":model_hash,"flags":0}),
        );
        stored_for(&mut s, PROVIDER, NOW - 10);
        let withdraw = withdrawal(&mut s).expect("the start's withdraw");
        let digest = hex::encode(provider_digest(PROVIDER));
        assert_eq!(
            withdraw.body["provider"],
            json!(format!("{UNNAMED}{digest}"))
        );
        let config = serde_json::to_vec(&config()).unwrap();
        if sent_first {
            post(&mut s, &withdraw, SENT_MS);
            s.configure(&config).unwrap();
        } else {
            s.configure(&config).unwrap();
            post(&mut s, &withdraw, SENT_MS);
        }
        wallet_sent(&mut s, SENT_MS);
        deleted_at(&mut s, PROVIDER, NOW - 10);
        let sell = sell_at(&mut s, NOW).expect("the endpoint's offer");
        assert_eq!(
            sell.body["offer"]["provider"], PROVIDER,
            "sent first: {sent_first}"
        );
    }
}

fn two_providers() -> (Seller, Value) {
    let mut s = Seller::new(test_seller().0.identities, test_seller().0.fees).unwrap();
    let mut config = config();
    config["models"][MODEL] = json!({
        PROVIDER: {"prices":[1_000_000,250_000,2_000_000],"deals":2,
            "context_length":CONTEXT_LENGTH},
        SECOND_PROVIDER: {"prices":[3_000_000,500_000,4_000_000],"deals":2,
            "context_length":CONTEXT_LENGTH},
    });
    s.check_clock(NOW * 1000, NOW * 1000).unwrap();
    market_state(&mut s);
    s.configure(&serde_json::to_vec(&config).unwrap()).unwrap();
    let mut local = status(256, 4, true);
    local["profiles"][SECOND_PROVIDER] = local["profiles"][PROVIDER].clone();
    s.update_status(local).unwrap();

    (s, config)
}

fn first_pair_sell(s: &mut Seller) -> WalletCall {
    let actions = s.tick();
    let signatures: Vec<_> = actions
        .iter()
        .filter_map(|action| match action {
            Action::SignOffer { body, .. } => Some(body),
            _ => None,
        })
        .collect();
    assert_eq!(signatures.len(), 1);
    assert_eq!(signatures[0]["provider"], PROVIDER);
    let Action::Wallet(withdraw) = actions
        .iter()
        .find(|action| matches!(action, Action::Wallet(call) if call.method == "withdraw"))
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(withdraw.body["provider"], SECOND_PROVIDER);
    executed(s, withdraw, SENT_MS);
    s.signed_offer(
        MODEL,
        json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])}),
    )
    .unwrap();
    sell_from_actions(s, NOW, Vec::new()).unwrap()
}

#[test]
fn p2_accepts_prices_for_two_profiles_of_one_model() {
    let (mut s, config) = two_providers();
    let bench = first_pair_sell(&mut s);
    assert_eq!(
        bench.body["offer"]["prices"],
        config["models"][MODEL][PROVIDER]["prices"]
    );
    assert_eq!(bench.value, OFFER_RENT + FEE);
    // P19: the other provider's `sell` does not wait for this one.
    let other = sell_at(&mut s, NOW).unwrap();
    executed(&mut s, &bench, SENT_MS + 1);
    stored(&mut s, NOW);
    assert_eq!(other.body["offer"]["provider"], SECOND_PROVIDER);
    assert_eq!(
        other.body["offer"]["prices"],
        config["models"][MODEL][SECOND_PROVIDER]["prices"]
    );
    assert_eq!(other.value, OFFER_RENT + 2 * FEE);
    executed(&mut s, &other, SENT_MS + 2);
    stored_for(&mut s, SECOND_PROVIDER, NOW);
    deleted_at(&mut s, PROVIDER, NOW);
    let offers = s.0.book_offers(MODEL).unwrap();
    let offers = lock(&offers);
    assert_eq!(offers[PROVIDER].funds, Some(0));
    assert_eq!(offers[SECOND_PROVIDER].funds, Some(2 * FEE));
}

/// P19: an executed `sell` without its outcome stays in flight past its
/// `expire_at`; on that silence P8 makes no next `sell` of its provider.
#[test]
fn p19_an_executed_sell_without_an_outcome_is_not_followed_on_silence() {
    let mut s = seller();
    let sell = sell_at(&mut s, NOW).unwrap();
    executed(&mut s, &sell, SENT_MS);
    view_ms(&mut s, SENT_MS + 300_001);
    assert!(sell_at(&mut s, NOW + 301).is_none());
    view(&mut s, 900);
    assert!(sell_at(&mut s, NOW + 900).is_none(), "never on silence");
}

/// P19: the book's late `tee.offer.stored` of an executed `sell` is its
/// outcome; the offer is the seller's and is not withdrawn.
#[test]
fn p19_a_late_stored_event_is_the_outcome_of_the_executed_sell() {
    let mut s = seller();
    let sell = sell_at(&mut s, NOW).unwrap();
    executed(&mut s, &sell, SENT_MS);
    view(&mut s, 302);
    stored(&mut s, NOW);
    // M P8: current evidence, so the expired version is not withdrawn as
    // unproven at its signed expiry.
    probed(&mut s, 302);
    assert!(withdrawal(&mut s).is_none());
    assert_eq!(funds(&s), Some(4 * FEE));
}

/// P8, P19: an unresolved `sell` of one provider does not hold the `sell`
/// of another provider of the same book; the provider tells them apart.
#[test]
fn p19_an_expired_sell_does_not_hold_another_provider_of_the_book() {
    let (mut s, _) = two_providers();
    let bench = first_pair_sell(&mut s);
    executed(&mut s, &bench, SENT_MS + 1);
    let mut local = status(256, 4, true);
    local["profiles"][SECOND_PROVIDER] = local["profiles"][PROVIDER].clone();
    local["profiles"][PROVIDER]["probe"][MODEL]["ok"] = false.into();
    s.update_status(local).unwrap();
    view(&mut s, 302);
    let other = sell_at(&mut s, NOW + 302).unwrap();
    assert_eq!(other.body["offer"]["provider"], SECOND_PROVIDER);
    assert_eq!(other.value, OFFER_RENT + 2 * FEE);
}

#[test]
fn p19_an_executed_withdraw_does_not_become_a_retry_on_expiry() {
    let mut s = offered();
    free(&mut s, 0);
    let withdraw = withdrawal(&mut s).unwrap();
    executed(&mut s, &withdraw, SENT_MS + 1000);
    free(&mut s, 4);
    view(&mut s, 303);
    assert_eq!(funds(&s), Some(4 * FEE));
    assert!(withdrawal(&mut s).is_none(), "no retry on expiry");
    assert!(
        sell_at(&mut s, NOW + 303).is_none(),
        "B1: its outcome first"
    );
    deleted_at(&mut s, PROVIDER, NOW);
    assert_eq!(
        sell_without_withdrawal(&mut s, NOW + 304).value,
        OFFER_RENT + 4 * FEE
    );
}

/// B1: a `withdraw` of a stored offer is reconciled before the next `sell`:
/// slots that return while it has no outcome send no `sell` that counts the
/// funds it withdraws.
#[test]
fn p8_a_regular_withdraw_holds_the_sell_until_its_outcome_when_slots_return() {
    let mut s = offered();
    free(&mut s, 0);
    let withdraw = withdrawal(&mut s).unwrap();
    post(&mut s, &withdraw, SENT_MS + 1000);
    free(&mut s, 4);
    assert!(sell_at(&mut s, NOW + 1).is_none(), "in flight");
    wallet_sent(&mut s, SENT_MS + 1000);
    assert!(sell_at(&mut s, NOW + 1).is_none(), "executed, not deleted");
    deleted_at(&mut s, PROVIDER, NOW);
    assert_eq!(
        sell_at(&mut s, NOW + 2).unwrap().value,
        OFFER_RENT + 4 * FEE
    );
}

/// B1: the probe of a stored offer's model fails, so its offer is withdrawn
/// with funds for 4 slots; the probe passes again before the book's outcome
/// is read. No rent-only `sell` goes out on the withdrawn funds: the next
/// `sell` follows `tee.offer.deleted` and carries the fees again.
#[test]
fn p8_b1_no_sell_before_the_outcome_of_a_withdraw_after_a_failed_probe() {
    let mut s = offered();
    s.update_status(status(256, 4, false)).unwrap();
    let withdraw = withdrawal(&mut s).unwrap();
    post(&mut s, &withdraw, SENT_MS + 1000);
    s.update_status(status(256, 4, true)).unwrap();
    assert!(sell_at(&mut s, NOW + 1).is_none(), "in flight");
    wallet_sent(&mut s, SENT_MS + 1000);
    assert_eq!(funds(&s), Some(4 * FEE));
    assert!(sell_at(&mut s, NOW + 1).is_none(), "executed, not deleted");
    deleted_at(&mut s, PROVIDER, NOW);
    assert_eq!(funds(&s), Some(0));
    assert_eq!(
        sell_at(&mut s, NOW + 2).unwrap().value,
        OFFER_RENT + 4 * FEE
    );
}

#[test]
fn p8_an_older_deletion_does_not_clear_a_newer_refused_offer() {
    let mut s = offered();
    new_prices(&mut s, 2_000_000);
    let newer = sell_at(&mut s, NOW + 1).unwrap();
    assert_eq!(newer.value, OFFER_RENT);
    executed(&mut s, &newer, SENT_MS + 1000);
    refused(&mut s, &newer, UNAUTHORIZED);
    deleted_at(&mut s, PROVIDER, NOW);
    assert_eq!(funds(&s), Some(0));
    assert!(sell_at(&mut s, NOW + 2).is_none());
}

#[test]
fn p19_depletion_does_not_bypass_the_rent_only_sell_in_flight() {
    let mut s = offered();
    new_prices(&mut s, 2_000_000);
    let renewal = sell_at(&mut s, NOW + 1).unwrap();
    assert_eq!(renewal.value, OFFER_RENT);
    executed(&mut s, &renewal, SENT_MS + 1000);
    deleted_at(&mut s, PROVIDER, NOW);
    assert_eq!(funds(&s), Some(0));
    assert!(sell_at(&mut s, NOW + 2).is_none());
    refused(&mut s, &renewal, NOT_COVERED);
    view(&mut s, 2);
    let next = sell_at(&mut s, NOW + 2).unwrap();
    assert_eq!(next.value, OFFER_RENT + 4 * FEE);
}

#[test]
fn p8_one_providers_pending_signature_does_not_hold_the_other() {
    let (mut s, _) = two_providers();
    let startup = s.tick();
    let other = startup
        .iter()
        .find_map(|action| match action {
            Action::Wallet(call) if call.method == "withdraw" => Some(call),
            _ => None,
        })
        .unwrap();
    assert_eq!(other.body["provider"], SECOND_PROVIDER);
    executed(&mut s, other, SENT_MS);
    assert!(s.tick().into_iter().any(|action| {
        matches!(action, Action::SignOffer { body, .. } if body["provider"] == SECOND_PROVIDER)
    }));
}

/// P19: a transient `sell` refusal is retried once with fresh terms, and the
/// second refusal waits for a renewal or change; neither holds the other
/// provider of the book, whose `sell` went out already.
#[test]
fn p19_the_second_retry_refusal_does_not_hold_another_provider() {
    let (mut s, _) = two_providers();
    let first = first_pair_sell(&mut s);
    let other = sell_at(&mut s, NOW).unwrap();
    assert_eq!(other.body["offer"]["provider"], SECOND_PROVIDER);
    executed(&mut s, &first, SENT_MS + 1);
    refused(&mut s, &first, BAD_OFFER);
    view(&mut s, 1);
    let retry = sell_at(&mut s, NOW + 1).unwrap();
    assert_eq!(retry.body["offer"]["provider"], PROVIDER);
    executed(&mut s, &retry, SENT_MS + 1000);
    refused(&mut s, &retry, BAD_OFFER);
    view(&mut s, 2);
    assert!(sell_at(&mut s, NOW + 2).is_none());
}

#[test]
fn p8_only_whole_handover_fees_consume_slots() {
    let mut s = offered();
    lock(&s.0.book_offers(MODEL).unwrap())
        .get_mut(PROVIDER)
        .unwrap()
        .funds = Some(4 * FEE + 1);
    // The existing deal and four whole fees fit the lowered cap.
    let mut changed = config();
    changed["models"][MODEL][PROVIDER]["deals"] = 5.into();
    s.configure(&serde_json::to_vec(&changed).unwrap()).unwrap();
    assert_eq!(sell_without_withdrawal(&mut s, NOW + 1).value, OFFER_RENT);
}

#[test]
fn p8_uses_the_probe_instead_of_a_separate_session_gate() {
    let mut s = seller();
    let mut local = status(256, 4, true);
    local["profiles"][PROVIDER]["ready"] = false.into();
    s.update_status(local).unwrap();
    assert_eq!(sell_at(&mut s, NOW).unwrap().value, OFFER_RENT + 4 * FEE);
}

fn boost(call: &WalletCall) -> (Value, Value) {
    (
        call.body["boost_previous_signed_at"].clone(),
        call.body["boost_through"].clone(),
    )
}

/// B §2: the fixture's deal has failed, so the wallet has no open deal; the
/// offer signed at `NOW` is stored.
fn idle_offered() -> Seller {
    let mut s = seller();
    event(
        &mut s,
        BOOK,
        "tee.stream.failed",
        json!({"stream":hex::encode(STREAM)}),
    );
    let x = sell_at(&mut s, NOW).unwrap();
    executed(&mut s, &x, SENT_MS);
    stored(&mut s, NOW);
    s
}

/// B §2, P8: the renewal of a stored offer that stayed idle and qualified
/// names that offer version and the completed interval through the last
/// chain read.
#[test]
fn b2_a_renewal_claims_the_completed_idle_interval_of_its_stored_offer() {
    let mut s = idle_offered();
    view(&mut s, 152);
    probed(&mut s, 152);
    let renewal = sell_at(&mut s, NOW + 152).unwrap();
    assert_eq!(boost(&renewal), (json!(NOW), json!(NOW + 152)));
}

/// B §2: the stored version was orderable only until its signed expiry, so a
/// renewal after it claims the interval through that expiry, never beyond.
#[test]
fn b2_a_late_renewal_claims_only_through_the_stored_offer_expiry() {
    let mut s = idle_offered();
    let expires = lock(&s.0.book_offers(MODEL).unwrap())[PROVIDER]
        .active
        .as_ref()
        .unwrap()
        .body["expires_at"]
        .as_u64()
        .unwrap();
    let late = expires - NOW + 100;
    view(&mut s, late);
    probed(&mut s, late);
    let renewal = sell_at(&mut s, NOW + late).unwrap();
    assert_eq!(boost(&renewal), (json!(NOW), json!(expires)));
}

/// B §2: an open deal of the wallet, or a new deal while the offer is
/// stored, leaves the renewal without an interval.
#[test]
fn b2_a_deal_of_the_wallet_leaves_the_renewal_without_an_interval() {
    let mut s = offered();
    view(&mut s, 152);
    probed(&mut s, 152);
    let renewal = sell_at(&mut s, NOW + 152).unwrap();
    assert_eq!(boost(&renewal), (json!(0), json!(0)));
    let mut s = idle_offered();
    let other = [0x77; 64];
    event(&mut s, BOOK, "tee.stream.deployed", deployed(other));
    event(
        &mut s,
        BOOK,
        "tee.stream.failed",
        json!({"stream":hex::encode(other)}),
    );
    view(&mut s, 152);
    probed(&mut s, 152);
    let renewal = sell_at(&mut s, NOW + 152).unwrap();
    assert_eq!(boost(&renewal), (json!(0), json!(0)));
}

/// B §2: an offer the book no longer stores, or one stored while its pair was
/// not qualified, is no preceding version to claim from.
#[test]
fn b2_no_interval_without_a_stored_qualified_offer() {
    let mut s = idle_offered();
    deleted_at(&mut s, PROVIDER, NOW);
    view(&mut s, 152);
    probed(&mut s, 152);
    let sell = sell_at(&mut s, NOW + 152).unwrap();
    assert_eq!(boost(&sell), (json!(0), json!(0)));
    let mut s = seller();
    event(
        &mut s,
        BOOK,
        "tee.stream.failed",
        json!({"stream":hex::encode(STREAM)}),
    );
    let x = sell_at(&mut s, NOW).unwrap();
    executed(&mut s, &x, SENT_MS);
    s.update_status(status(256, 4, false)).unwrap();
    stored(&mut s, NOW);
    free(&mut s, 4);
    view(&mut s, 152);
    probed(&mut s, 152);
    let sell = sell_at(&mut s, NOW + 152).unwrap();
    assert_eq!(boost(&sell), (json!(0), json!(0)));
}

/// M W3, G12: the seller keeps every field of the wallet's registration, and its digest is that
/// of the exact 113 bytes; a platform name that is not canonical gives none.
#[test]
fn w3_g12_the_registration_digest_is_that_of_its_exact_113_bytes() {
    let mut s = seller();
    assert_eq!(s.0.registration_sha256(), None, "a non-canonical name");
    let mut data = registration(NOW + 1, NOW + 86_400);
    data["platform"] = json!(hex::encode("snp"));
    event(&mut s, SELLER_WALLET, "tee.registration", data);
    let mut exact = [&miner_key()[..], &TLS[..], &[2], &[9; 32]].concat();
    exact.extend((NOW + 1).to_le_bytes());
    exact.extend((NOW + 86_400).to_le_bytes());
    assert_eq!(exact.len(), 113);
    let digest: [u8; 32] = Sha256::digest(&exact).into();
    assert_eq!(s.0.registration_sha256(), Some(digest));
}

/// Technical specification §18.8; market B1, B3, B5, P8, P19: the exact
/// renewal race of a loaded market. The rent-only renewal (`add_slots = 0`)
/// is in flight when an order takes the offer's final funded slot, and the
/// book deletes the offer in the order's transaction. The renewal then meets
/// no offer and the book refuses it with `bad_offer`. No `sell` goes out
/// while the renewal is unresolved; then a new offer carries a new positive
/// increment of the capacity that the live deal leaves free.
#[test]
fn p8_b1_a_renewal_refused_after_an_order_took_the_final_slot() {
    let mut s = seller();
    free(&mut s, 1);
    let first = sell_at(&mut s, NOW).unwrap();
    assert_eq!(first.body["add_slots"], json!(1));
    executed(&mut s, &first, SENT_MS);
    stored(&mut s, NOW);

    view(&mut s, 152);
    probed(&mut s, 152);
    let renewal = sell_at(&mut s, NOW + 152).unwrap();
    assert_eq!(
        renewal.body["add_slots"],
        json!(0),
        "a renewal adds no slot"
    );
    executed(&mut s, &renewal, SENT_MS + 152_000);
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    deleted_at(&mut s, PROVIDER, NOW);
    assert_eq!(funds(&s), Some(0));
    view(&mut s, 153);
    assert!(
        sell_at(&mut s, NOW + 153).is_none(),
        "the renewal is unresolved"
    );

    refused(&mut s, &renewal, BAD_OFFER);
    view(&mut s, 154);
    // B1: a new offer, not a second rent-only renewal of the deleted one,
    // with the one slot that the live deal leaves free (P8).
    let next = sell_at(&mut s, NOW + 154).unwrap();
    assert_eq!(next.body["add_slots"], json!(1));
    assert_eq!(next.value, first.value);
}

/// The shared `CALL_FEE` the verifier contract charges, which `VERIFIER_CALL_FEE` mirrors.
#[test]
fn verifier_call_fee_is_the_verifier_contract_call_fee() {
    let verifier = include_str!("../../../contracts/tee-verifier/src/lib.rs");
    assert!(verifier
        .lines()
        .any(|line| line == "pub use tee_market_api::CALL_FEE;"));
    let contract = include_str!("../../tee-market-api/src/lib.rs");
    let literal = contract
        .lines()
        .find_map(|line| line.strip_prefix("pub const CALL_FEE: u128 = "))
        .and_then(|rest| rest.strip_suffix(';'))
        .expect("the verifier contract's CALL_FEE");
    assert_eq!(
        literal.replace('_', "").parse(),
        Ok(crate::VERIFIER_CALL_FEE)
    );
}

/// M P8, T section 10.9: at half of its lifetime an offer is not renewed
/// from the qualification it was signed with; a probe of the pair that
/// passed after that signature renews it.
#[test]
fn p8_a_renewal_waits_for_a_probe_that_passed_after_its_signature() {
    let mut s = offered();
    view(&mut s, 152);
    assert!(sell_at(&mut s, NOW + 152).is_none());
    probed(&mut s, 152);
    assert!(sell_at(&mut s, NOW + 152).is_some());
}

/// `idle_offered` with its provider limit set to `max` and the sale
/// capacity applied: with `max` 4 its standing offer holds every qualified
/// provider slot.
fn fully_offered(max: u64) -> Seller {
    let mut s = idle_offered();
    let mut current = status(256, 4, true);
    current["profiles"][PROVIDER]["slots"] = json!({"max":max,"busy":0,"free":max});
    s.update_status(current).unwrap();
    s.0.capacity_applied(1, s.0.sale_capacity(1));
    s
}
/// The probe claims, signature requests and wallet methods of `actions`.
fn kinds(actions: &[Action]) -> (Vec<Value>, usize, Vec<String>) {
    let mut claims = Vec::new();
    let mut signs = 0;
    let mut wallet = Vec::new();
    for action in actions {
        match action {
            Action::ProbeClaim { body } => claims.push(body.clone()),
            Action::SignOffer { .. } => signs += 1,
            Action::Wallet(call) => wallet.push(call.method.clone()),
            _ => {}
        }
    }
    (claims, signs, wallet)
}
fn answer(s: &Seller, claim: &Value, ok: bool) {
    let id = &claim["probe_claim"]["id"];
    s.0.probe_claim_answer(claim, &json!({"probe_claim":{"id":id,"done":true,"ok":ok}}));
}
/// The current status with the probe entry `entry` of the pair.
fn probe_entry(s: &mut Seller, entry: Value) {
    let mut current = s.0.program().status.clone();
    current["profiles"][PROVIDER]["probe"][MODEL] = entry;
    s.update_status(current).unwrap();
}

/// M P8 "withdrawal when eligibility lost", T section 10.9 "revalidate ...
/// before signed expiry": an idle offer that holds all of its provider's
/// slots cannot run a recheck and has no paid response. It stays orderable
/// until its signed expiry and is then withdrawn; its returned slots carry
/// a probe group of the pair, and only fresh evidence sells it again.
#[test]
fn p8_an_unproven_full_offer_is_withdrawn_at_its_signed_expiry_and_resold_after_a_recheck() {
    let mut s = fully_offered(4);
    let expires = lock(&s.0.book_offers(MODEL).unwrap())[PROVIDER]
        .active
        .as_ref()
        .unwrap()
        .body["expires_at"]
        .as_u64()
        .unwrap();
    for at in [152, expires - NOW - 1] {
        view(&mut s, at);
        let (claims, signs, wallet) = kinds(&s.tick());
        assert!(
            claims.is_empty() && signs == 0 && wallet.is_empty(),
            "+{at}s"
        );
    }
    view(&mut s, expires - NOW);
    let withdraw = withdrawal(&mut s).expect("withdrawn at its signed expiry");
    post(&mut s, &withdraw, expires * 1000 + 1);
    wallet_sent(&mut s, expires * 1000 + 1);
    let data = json!({"seller_wallet":hex::encode(SELLER_WALLET),
        "provider":hex::encode(provider_digest(PROVIDER)),"signed_at":NOW});
    s.observe(Event {
        id: b"lapsed-deleted".to_vec(),
        source: BOOK,
        name: "tee.offer.deleted".into(),
        data,
        block_time: expires,
    })
    .unwrap();
    assert_eq!(funds(&s), Some(0));
    // The slots are back in the pool: a probe group of the pair is claimed,
    // and nothing is signed or sold before its evidence.
    let (_, signs, wallet) = kinds(&s.tick());
    assert_eq!((signs, wallet), (0, Vec::<String>::new()));
    let claim = {
        let program = s.0.program();
        let held = &program.probe_claims[PROVIDER];
        assert_eq!(held.model, MODEL);
        json!({"probe_claim":{"provider":PROVIDER,"model":MODEL,"id":held.id}})
    };
    answer(&s, &claim, true);
    probed(&mut s, expires - NOW);
    let sell = sell_at(&mut s, expires).expect("resold after the recheck");
    assert_eq!(sell.value, OFFER_RENT + 4 * FEE);
}

/// T section 10.9: a pending same-level renewal recheck is not a loss of
/// qualification. The offer and its idle interval stay while the recheck
/// runs and after its claim ended until the next status read; the read of
/// a failed recheck withdraws the offer.
#[test]
fn p8_a_pending_renewal_recheck_keeps_the_offer_until_it_fails() {
    let mut s = fully_offered(5);
    view(&mut s, 152);
    let (claims, _, _) = kinds(&s.tick());
    assert_eq!(claims.len(), 1);
    let member = hex::encode([0x42; 16]);
    probe_entry(
        &mut s,
        json!({"request_id":member,"ok":false,"first_token_ms":0,"tokens_per_s":null,"at":null}),
    );
    let (_, _, wallet) = kinds(&s.tick());
    assert!(!wallet.iter().any(|m| m == "withdraw"), "while admitted");
    assert!(lock(&s.0.book_offers(MODEL).unwrap())[PROVIDER].idle);
    answer(&s, &claims[0], false);
    let (_, _, wallet) = kinds(&s.tick());
    assert!(
        !wallet.iter().any(|m| m == "withdraw"),
        "before the next status read"
    );
    probe_entry(
        &mut s,
        json!({"request_id":member,"ok":false,"first_token_ms":0,"tokens_per_s":null,
            "at":(NOW + 152) * 1000}),
    );
    let (_, _, wallet) = kinds(&s.tick());
    assert!(wallet.iter().any(|m| m == "withdraw"), "a failed recheck");
}

/// M P8, T section 10.9: a re-sign before half lifetime (here a price
/// change) needs no new evidence, but it does not reset the evidence base:
/// re-signs more often than every half lifetime still need evidence after
/// the last proven signature.
#[test]
fn p8_re_signs_before_half_life_do_not_reset_the_renewal_evidence() {
    let mut s = offered();
    view(&mut s, 100);
    new_prices(&mut s, 2_000_000);
    let first = sell_at(&mut s, NOW + 100).expect("a re-sign before half lifetime");
    executed(&mut s, &first, SENT_MS + 1000);
    stored(&mut s, NOW + 100);
    view(&mut s, 200);
    new_prices(&mut s, 3_000_000);
    assert!(
        sell_at(&mut s, NOW + 200).is_none(),
        "no evidence after NOW"
    );
    probed(&mut s, 200);
    assert!(sell_at(&mut s, NOW + 200).is_some());
}

/// T section 10.9: the terminal answer of another provider's claim before
/// the next status read keeps the protection of a pending renewal recheck.
#[test]
fn p8_another_providers_claim_answer_keeps_the_pending_recheck() {
    let mut s = fully_offered(5);
    view(&mut s, 152);
    let (claims, _, _) = kinds(&s.tick());
    assert_eq!(claims.len(), 1);
    let member = hex::encode([0x42; 16]);
    probe_entry(
        &mut s,
        json!({"request_id":member,"ok":false,"first_token_ms":0,"tokens_per_s":null,"at":null}),
    );
    s.0.program().probe_claims.insert(
        SECOND_PROVIDER.to_owned(),
        ProbeClaim {
            model: MODEL.to_owned(),
            id: 77,
            total: 2,
            slots: 1,
            provider_slots: 0,
            recheck: false,
            due: false,
        },
    );
    answer(&s, &claims[0], true);
    let (_, _, wallet) = kinds(&s.tick());
    assert!(!wallet.iter().any(|m| m == "withdraw"), "own answer");
    let other = json!({"probe_claim":{"provider":SECOND_PROVIDER,"model":MODEL,"id":77}});
    s.0.probe_claim_answer(
        &other,
        &json!({"probe_claim":{"id":77,"done":true,"ok":true}}),
    );
    let (_, _, wallet) = kinds(&s.tick());
    assert!(
        !wallet.iter().any(|m| m == "withdraw"),
        "another provider's answer"
    );
}

/// T sections 9.1, 10.9: an entry that the miner cleared after an ordinary
/// failure is a loss of qualification even while a renewal recheck of the
/// pair is held; the offer is withdrawn.
#[test]
fn p8_a_cleared_entry_under_a_held_recheck_is_not_qualified() {
    let mut s = fully_offered(5);
    view(&mut s, 152);
    let (claims, _, _) = kinds(&s.tick());
    assert_eq!(claims.len(), 1);
    let mut current = s.0.program().status.clone();
    current["profiles"][PROVIDER]["probe"] = Value::Null;
    s.update_status(current).unwrap();
    assert!(!s.0.program().qualified(PROVIDER, MODEL));
    let (_, _, wallet) = kinds(&s.tick());
    assert!(wallet.iter().any(|m| m == "withdraw"));
}

/// M P8 "each provider/shared quota also bounds its own sum ... Reduce/
/// withdraw excess standing slots": the miner lowered the provider limit
/// below the standing offer. The offer is withdrawn, and after its outcome
/// the pair is offered again only within the lower limit.
#[test]
fn p8_a_lowered_provider_limit_withdraws_the_standing_slots_above_it() {
    let mut s = fully_offered(4);
    view(&mut s, 10);
    let _ = s.tick();
    let mut current = s.0.program().status.clone();
    current["profiles"][PROVIDER]["slots"] = json!({"max":2,"busy":0,"free":2});
    s.update_status(current).unwrap();
    view(&mut s, 11);
    let withdraw = withdrawal(&mut s).expect("4 standing slots above the provider limit 2");
    executed(&mut s, &withdraw, SENT_MS + 11_000);
    deleted_at(&mut s, PROVIDER, NOW);
    assert_eq!(funds(&s), Some(0));
    let sell = sell_at(&mut s, NOW + 12).expect("offered again within the limit");
    assert_eq!(sell.value, OFFER_RENT + 2 * FEE);
}

#[test]
fn consolidated_market_changes_keep_frozen_reservations_and_orderability() {
    use tee_market_api::{CALLBACK_FEE, INIT_FEE, PAYOUT_FEE, RENT_BYTES, STREAM_TERMINAL_ROUTES};

    for (closing, idle, expected) in [(1_200, 2_400, 4), (1_201, 3_600, 0)] {
        let mut s = seller();
        s.0.fees = Fees {
            rent_per_day: RENT_BYTES * 86_400,
            deploy: INIT_FEE + CALLBACK_FEE,
            payout: PAYOUT_FEE,
            invoice_report: 0,
            work: 0,
        };
        let original = sell_at(&mut s, NOW).unwrap();
        let backing = amount(&original.body, "slot_backing").unwrap();
        assert_eq!(
            backing,
            INIT_FEE + CALLBACK_FEE + PAYOUT_FEE + RENT_BYTES * 4_800 + STREAM_TERMINAL_ROUTES
        );
        executed(&mut s, &original, SENT_MS);
        stored(&mut s, NOW);
        let mut changed = market();
        changed["closing_s"] = json!(closing);
        changed["stream_idle_s"] = json!(idle);
        event(
            &mut s,
            PARAMETERS,
            "tee.params.market",
            json!({"market":changed}),
        );
        let capacity = s.0.sale_capacity(1);
        let pair = &capacity["sale_capacity"]["models"][MODEL][PROVIDER];
        assert_eq!(pair["reserved"], 5, "four funded slots and one live deal");
        assert_eq!(
            pair["offered"], expected,
            "closing_s={closing}, idle_s={idle}"
        );
        assert!(withdrawal(&mut s).is_some());
        assert_eq!(funds(&s), Some(4 * backing));
    }
}

#[test]
fn consolidated_the_new_config_has_no_offer_count_until_the_book_stores_its_terms() {
    let mut s = offered();
    new_prices(&mut s, 2_000_000);
    let renewed = sell_at(&mut s, NOW + 1).unwrap();
    assert_eq!(s.0.sale_capacity(2), json!({"sale_capacity":null}));
    executed(&mut s, &renewed, SENT_MS + 1000);
    assert_eq!(s.0.sale_capacity(2), json!({"sale_capacity":null}));
    stored(&mut s, NOW + 1);
    let capacity = s.0.sale_capacity(2);
    assert_eq!(
        capacity["sale_capacity"]["models"][MODEL][PROVIDER]["offered"],
        4
    );
}

/// M P8 "Qualification probes and extra running work consume only actually
/// unpromised local resources": a held probe claim takes no standing room, so
/// after the miner lowered the provider limit its slots never withdraw a
/// standing offer that still fits the new limit.
#[test]
fn p8_a_held_probe_claim_does_not_withdraw_a_fitting_offer() {
    let mut s = fully_offered(10);
    view(&mut s, 10);
    let _ = s.tick();
    let mut current = s.0.program().status.clone();
    current["profiles"][PROVIDER]["slots"] = json!({"max":5,"busy":0,"free":5});
    s.update_status(current).unwrap();
    view(&mut s, 11);
    let (_, _, control) = kinds(&s.tick());
    assert!(
        !control.iter().any(|m| m == "withdraw"),
        "4 standing slots fit the limit 5"
    );
    s.0.program().probe_claims.insert(
        PROVIDER.to_owned(),
        ProbeClaim {
            model: "other".to_owned(),
            id: 78,
            total: 6,
            slots: 6,
            provider_slots: 6,
            recheck: false,
            due: false,
        },
    );
    view(&mut s, 12);
    let (_, _, wallet) = kinds(&s.tick());
    assert!(
        !wallet.iter().any(|m| m == "withdraw"),
        "the slots of a held probe claim withdrew a standing offer that fits the limit"
    );
}

/// The slots that every pair reserves together, and those of the pair of
/// `model` alone: standing ones and ones of a `sell` without its outcome.
fn reserved(s: &Seller, model: &str) -> (u64, u64, u64) {
    let all = s.0.reservations(&s.0.program());
    let pair = &all.pairs[&(model.to_owned(), PROVIDER.to_owned())];
    (all.total, pair.standing, pair.unresolved)
}
/// The slots of the version of `model` that the miner is asked to sign.
fn asked(actions: &[Action], model: &str) -> Vec<u64> {
    let of = |action: &Action| match action {
        Action::SignOffer { model: of, body } if of == model => body["add_slots"].as_u64(),
        _ => None,
    };
    actions.iter().filter_map(of).collect()
}
/// The refusals of `sell` after which it is not made again (P19): a defect,
/// and the second one with a retry status.
const FINAL_REFUSALS: [&[u64]; 6] = [
    &[UNAUTHORIZED],
    &[MALFORMED],
    &[NOT_READY, NOT_READY],
    &[FULL, FULL],
    &[BAD_OFFER, BAD_OFFER],
    &[NOT_COVERED, NOT_COVERED],
];

const SECOND_MODEL: &str = "other";
const SECOND_BOOK: [u8; 64] = [0x63; 64];
/// An endpoint of eight slots that serves two models, probed `at_s` after `NOW`.
fn shared_endpoint(at_s: u64) -> Value {
    let mut local = status(256, 8, true);
    let probe = json!({"ok":true,"request_id":hex::encode([7;16]),"at":(NOW + at_s) * 1000});
    let profile = &mut local["profiles"][PROVIDER];
    profile["models"] = json!([MODEL, SECOND_MODEL]);
    profile["context_lengths"] = json!({MODEL:CONTEXT_LENGTH,SECOND_MODEL:CONTEXT_LENGTH});
    profile["probe"] = json!({MODEL:probe,SECOND_MODEL:probe});
    local
}
/// The `sell` of the second model that a pass makes when the miner signs at
/// once, `at_s` after `NOW`; the first model's `sell` is stored at once.
fn second_sell(s: &mut Seller, at_s: u64) -> Option<WalletCall> {
    let mut second = None;
    for _ in 0..3 {
        for action in s.tick() {
            match action {
                Action::SignOffer { model, .. } => {
                    let reply = json!({"signed_at":NOW + at_s,"offer_sig":hex::encode([0x61;64])});
                    s.signed_offer(&model, reply).unwrap();
                }
                Action::Wallet(call) if call.method == "sell" && call.to == SECOND_BOOK => {
                    second = Some(call);
                }
                Action::Wallet(call) => {
                    let open = s.0.program().flights.len() as u64;
                    executed(s, &call, SENT_MS + at_s * 1000 + open);
                    if call.method == "sell" {
                        stored(s, NOW + at_s);
                    }
                }
                _ => {}
            }
        }
    }
    second
}

/// P8 "Retain reservations for unresolved sell [...] until authenticated Book
/// execution/outcome proves the slot no longer orderable": two models share
/// an endpoint of eight slots and each sells four. The `sell` of the second
/// one is refused and not made again, so its slots are free and its next
/// version gets them at the renewal at half of the lifetime, not before.
#[test]
fn p8_a_refused_offer_of_a_shared_endpoint_is_renewed() {
    for refusals in FINAL_REFUSALS {
        let mut first = test_seller().0;
        first.identities.book = books(&[(MODEL, BOOK), (SECOND_MODEL, SECOND_BOOK)]);
        let mut s = Seller::new(first.identities, first.fees).unwrap();
        s.check_clock(NOW * 1000, NOW * 1000).unwrap();
        market_state(&mut s);
        let mut both = config();
        both["models"][SECOND_MODEL] = both["models"][MODEL].clone();
        both["models"][MODEL][PROVIDER]["deals"] = json!(4);
        both["models"][SECOND_MODEL][PROVIDER]["deals"] = json!(8);
        s.configure(&serde_json::to_vec(&both).unwrap()).unwrap();
        s.update_status(shared_endpoint(0)).unwrap();
        let hash = hex::encode(Sha256::digest(SECOND_MODEL.as_bytes()));
        let created = json!({"model_hash":hash,"flags":0});
        event(&mut s, SECOND_BOOK, "tee.book.created", created);

        let (mut at, mut sell) = (0, second_sell(&mut s, 0));
        for status in refusals {
            let call = sell.expect("the version that is refused");
            assert_eq!(call.body["add_slots"], 4, "{refusals:?}");
            at += 1;
            executed(&mut s, &call, SENT_MS + at * 1000);
            refused(&mut s, &call, *status);
            view(&mut s, at);
            sell = second_sell(&mut s, at);
        }
        assert!(sell.is_none(), "{refusals:?}: not made again");
        assert_eq!(reserved(&s, SECOND_MODEL), (4, 0, 0), "{refusals:?}");
        let renewal = 149 + refusals.len() as u64;
        view(&mut s, renewal - 1);
        s.update_status(shared_endpoint(renewal - 1)).unwrap();
        assert!(second_sell(&mut s, renewal - 1).is_none(), "{refusals:?}");
        view(&mut s, renewal + 1);
        s.update_status(shared_endpoint(renewal + 1)).unwrap();
        let next = second_sell(&mut s, renewal + 1).expect("sold again");
        assert_eq!(next.body["add_slots"], 4, "{refusals:?}");
    }
}

/// A seller with one live deal and a C_local of 3 whose `sell` of the other
/// two slots a full Book refused twice; its renewal is due.
fn refused_twice() -> Seller {
    let mut s = seller();
    let mut local = status(256, 8, true);
    local["slots"] = json!({"max":3,"busy":0,"free":3,"connections":1024});
    s.update_status(local).unwrap();
    for at in 0..2 {
        let sell = sell_at(&mut s, NOW + at).unwrap();
        assert_eq!(sell.body["add_slots"], 2);
        executed(&mut s, &sell, SENT_MS + at * 1000);
        refused(&mut s, &sell, FULL);
        view(&mut s, at + 1);
    }
    assert!(sell_at(&mut s, NOW + 2).is_none());
    view(&mut s, 152);
    probed(&mut s, 152);
    s
}

/// P8: the slots of the refused version are the ones that its renewal sells.
#[test]
fn p8_an_offer_refused_twice_is_sold_again() {
    let mut s = refused_twice();
    assert_eq!(asked(&s.tick(), MODEL), [2]);
    let reply = json!({"signed_at":NOW + 152,"offer_sig":hex::encode([0x61;64])});
    s.signed_offer(MODEL, reply).unwrap();
    let sells: Vec<_> = wallets(&mut s)
        .into_iter()
        .filter(|call| call.method == "sell")
        .map(|call| call.body["add_slots"].clone())
        .collect();
    assert_eq!(sells, [json!(2)], "sold again");
    assert_eq!(reserved(&s, MODEL), (3, 0, 2));
}

/// P8 "Sum of funded standing, unresolved sell, pending deploy and live deal
/// reservations across every pair <= C_local": new terms while the miner
/// signs the version after a refused one do not sell the refused slots too.
#[test]
fn p8_new_terms_while_the_miner_signs_promise_no_slot_twice() {
    let mut s = refused_twice();
    let mut changed = config();
    changed["models"][MODEL][PROVIDER]["deals"] = json!(4);
    s.configure(&serde_json::to_vec(&changed).unwrap()).unwrap();
    assert_eq!(asked(&s.tick(), MODEL), [2]);
    changed["models"][MODEL][PROVIDER]["prices"] = json!([2_000_000, 250_000, 2_000_000]);
    s.configure(&serde_json::to_vec(&changed).unwrap()).unwrap();
    let sell = sell_at(&mut s, NOW + 153).unwrap();
    assert!(s.0.begin_send(&sell, SENT_MS + 153_000, NOW + 153, 0));
    assert_eq!(sell.body["add_slots"], 2);
    assert_eq!(reserved(&s, MODEL), (3, 0, 2));
}

/// P8: a refused renewal changes nothing in the Book. The offer before it
/// stays on sale with its own slots only until its signed expiry; it is then
/// withdrawn, as the Book keeps none of its slots for a later version (B2),
/// and the next version sells every slot again.
#[test]
fn p8_a_refused_renewal_leaves_the_offer_before_it_until_that_expires() {
    for refusals in FINAL_REFUSALS {
        let mut s = offered();
        for (at, status) in (150..).zip(refusals) {
            view(&mut s, at);
            probed(&mut s, at);
            let renewal = sell_at(&mut s, NOW + at).unwrap();
            assert_eq!(renewal.body["add_slots"], 0, "{refusals:?}");
            executed(&mut s, &renewal, SENT_MS + at * 1000);
            refused(&mut s, &renewal, *status);
        }
        view(&mut s, 299);
        probed(&mut s, 299);
        assert!(wallets(&mut s).is_empty(), "{refusals:?}: still on sale");
        assert_eq!(reserved(&s, MODEL), (5, 4, 0), "{refusals:?}");
        view(&mut s, 300);
        let withdraw = withdrawal(&mut s).expect("its slots return");
        executed(&mut s, &withdraw, SENT_MS + 300_000);
        assert!(sell_at(&mut s, NOW + 300).is_none(), "{refusals:?}");
        deleted_at(&mut s, PROVIDER, NOW);
        let sell = sell_at(&mut s, NOW + 301).expect("sold again");
        assert_eq!(sell.body["add_slots"], 4, "{refusals:?}");
        assert_eq!(sell.value, OFFER_RENT + 4 * FEE, "{refusals:?}");
    }
}

/// An offer whose renewal is still in flight when that offer has expired.
fn renewed_too_late(lost: bool) -> (Seller, WalletCall) {
    let mut s = offered();
    view(&mut s, 150);
    probed(&mut s, 150);
    let renewal = sell_at(&mut s, NOW + 150).unwrap();
    assert_eq!(renewal.body["add_slots"], 0);
    if lost {
        post(&mut s, &renewal, SENT_MS + 150_000);
    } else {
        executed(&mut s, &renewal, SENT_MS + 150_000);
    }
    view(&mut s, 301);
    probed(&mut s, 301);
    (s, renewal)
}

/// P8, B2, P19: a renewal that never ran, or was refused for the first time,
/// after the offer before it expired: that offer is withdrawn first, so the
/// next version sells its slots and not none of them. Without its outcome the
/// renewal can still be stored, and nothing is withdrawn.
#[test]
fn p8_a_renewal_that_fails_after_the_expiry_is_sold_with_its_slots() {
    let refusals = [NOT_READY, FULL, BAD_OFFER, NOT_COVERED].map(Some);
    for outcome in [None].into_iter().chain(refusals) {
        let (mut s, renewal) = renewed_too_late(outcome.is_none());
        assert!(wallets(&mut s).is_empty(), "{outcome:?}: still in flight");
        assert_eq!(funds(&s), Some(4 * FEE), "{outcome:?}");
        match outcome {
            None => wallet_sent(&mut s, SENT_MS + 301_000),
            Some(status) => refused(&mut s, &renewal, status),
        }
        view(&mut s, 302);
        let withdraw = withdrawal(&mut s).expect("its slots return");
        executed(&mut s, &withdraw, SENT_MS + 302_000);
        deleted_at(&mut s, PROVIDER, NOW);
        let sell = sell_at(&mut s, NOW + 303).expect("sold again");
        assert_eq!(sell.body["add_slots"], 4, "{outcome:?}");
    }
    // The renewal is stored after that expiry: it stands.
    let (mut s, _) = renewed_too_late(false);
    stored(&mut s, NOW + 150);
    view(&mut s, 302);
    assert!(withdrawal(&mut s).is_none());
}

/// P8, B7: another sender's message can remove the expired offer before the
/// `withdraw` of it runs, and the Book then answers that call with no event:
/// it holds back no later version.
#[test]
fn p8_a_withdraw_that_finds_the_offer_gone_holds_back_no_renewal() {
    let (mut s, renewal) = renewed_too_late(false);
    refused(&mut s, &renewal, NOT_READY);
    view(&mut s, 302);
    let withdraw = withdrawal(&mut s).expect("its slots return");
    post(&mut s, &withdraw, SENT_MS + 302_000);
    let data = json!({"seller_wallet":hex::encode(SELLER_WALLET),
        "provider":hex::encode(provider_digest(PROVIDER)),"signed_at":NOW});
    s.observe(Event {
        id: b"pruned".to_vec(),
        source: BOOK,
        name: "tee.offer.deleted".into(),
        data,
        block_time: NOW + 303,
    })
    .unwrap();
    wallet_sent(&mut s, SENT_MS + 302_000);
    let sell = sell_at(&mut s, NOW + 304).expect("sold again");
    assert_eq!(sell.body["add_slots"], 4);
    executed(&mut s, &sell, SENT_MS + 304_000);
    stored(&mut s, NOW + 304);
    view(&mut s, 454);
    probed(&mut s, 454);
    let renewal = sell_at(&mut s, NOW + 454).expect("renewed");
    assert_eq!(renewal.body["add_slots"], 0);
}

/// B1, B7: a `withdraw` that runs after a `sell` waits for its own outcome, also once that `sell`
/// is stored.
#[test]
fn p8_a_withdraw_after_a_sell_waits_when_that_sell_is_stored() {
    let mut s = offered();
    new_prices(&mut s, 2_000_000);
    let sell = sell_at(&mut s, NOW + 1).unwrap();
    executed(&mut s, &sell, SENT_MS + 1000);
    free(&mut s, 0);
    let withdraw = withdrawal(&mut s).unwrap();
    executed(&mut s, &withdraw, SENT_MS + 2000);
    stored(&mut s, NOW + 1);
    free(&mut s, 4);
    assert!(sell_at(&mut s, NOW + 3).is_none(), "executed, not deleted");
    deleted_at(&mut s, PROVIDER, NOW + 1);
    let next = sell_at(&mut s, NOW + 3).unwrap();
    assert_eq!(next.value, OFFER_RENT + 4 * FEE);
}

/// B1, B7, P8: a stored `sell` ends only the `withdraw` of its own book and provider that the
/// wallet executed before it and that nothing refused.
#[test]
fn p8_a_stored_sell_ends_only_the_withdraw_that_ran_before_it() {
    const SOLD: u64 = SENT_MS + 5_000;
    let refusal = Some((NOT_READY, Wait::Event));
    for (to, provider, nonce, executed, refused, version, kept) in [
        (BOOK, PROVIDER, SOLD - 1, true, None, NOW + 5, false),
        (SECOND_BOOK, PROVIDER, SOLD - 1, true, None, NOW + 5, true),
        (BOOK, SECOND_PROVIDER, SOLD - 1, true, None, NOW + 5, true),
        (BOOK, PROVIDER, SOLD + 1, true, None, NOW + 5, true),
        (BOOK, PROVIDER, SOLD - 1, false, None, NOW + 5, true),
        (BOOK, PROVIDER, SOLD - 1, true, refusal, NOW + 5, true),
        (BOOK, PROVIDER, SOLD - 1, true, None, NOW + 4, true),
    ] {
        let mut s = seller();
        let flight = |to, method: &str, body, refused| Flight {
            call: WalletCall {
                to,
                method: method.into(),
                body,
                value: 0,
            },
            wallet_accepted: false,
            executed,
            refused,
            unresolved: false,
            withdraws_stored: true,
        };
        let sell = json!({"offer":{"provider":PROVIDER},"signed_at":NOW + 5});
        let mut program = s.0.program();
        program.flights = BTreeMap::from([
            (SOLD, flight(BOOK, "sell", sell, None)),
            (
                nonce,
                flight(to, "withdraw", json!({"provider":provider}), refused),
            ),
        ]);
        drop(program);
        stored(&mut s, version);
        let left = s.0.program().flights.contains_key(&nonce);
        assert_eq!(left, kept, "{provider} {nonce} {executed} {version}");
    }
}

/// P8, B2: an expired offer without a slot left has nothing to withdraw, and
/// the version after its lost renewal sells the free slots.
#[test]
fn p8_an_expired_offer_without_slots_does_not_hold_back_the_next_one() {
    let (mut s, _) = renewed_too_late(true);
    lock(&s.0.book_offers(MODEL).unwrap())
        .get_mut(PROVIDER)
        .unwrap()
        .funds = Some(0);
    wallet_sent(&mut s, SENT_MS + 301_000);
    view(&mut s, 302);
    let sell = sell_at(&mut s, NOW + 302).expect("sold again");
    assert_eq!(sell.body["add_slots"], 4);
}

/// P8, P19: only the refusal of this `sell` frees its slots: a lost one keeps
/// them until a later call of the wallet executed; the refusal of a `sell`
/// whose offer is being withdrawn frees them too, and after a restart the
/// refusal of a `sell` of the start before changes nothing.
#[test]
fn p8_only_the_outcome_of_a_sell_frees_its_slots() {
    let mut s = seller();
    let lost = sell_at(&mut s, NOW).unwrap();
    post(&mut s, &lost, SENT_MS);
    view(&mut s, 900);
    probed(&mut s, 900);
    assert!(sell_at(&mut s, NOW + 900).is_none(), "never on silence");
    assert_eq!(reserved(&s, MODEL), (5, 0, 4));
    wallet_sent(&mut s, SENT_MS + 1);
    view(&mut s, 901);
    let next = sell_at(&mut s, NOW + 901).expect("the lost one never ran");
    assert_eq!(next.body["add_slots"], 4);

    let mut s = seller();
    let sell = sell_at(&mut s, NOW).unwrap();
    executed(&mut s, &sell, SENT_MS);
    free(&mut s, 0);
    let withdraw = withdrawal(&mut s).unwrap();
    post(&mut s, &withdraw, SENT_MS + 1000);
    assert_eq!(reserved(&s, MODEL), (5, 0, 4), "withdrawn, not refused");
    refused(&mut s, &sell, UNAUTHORIZED);
    assert_eq!(reserved(&s, MODEL), (1, 0, 0));
    wallet_sent(&mut s, SENT_MS + 1000);
    free(&mut s, 4);
    let next = sell_at(&mut s, NOW + 1).expect("sold again");
    assert_eq!(next.body["add_slots"], 4);

    let mut s = seller();
    let data = json!({"to":hex::encode(BOOK),"nonce":SENT_MS - 1000,"status":UNAUTHORIZED});
    event(&mut s, SELLER_WALLET, "tee.call.failed", data);
    assert_eq!(sell_at(&mut s, NOW).unwrap().body["add_slots"], 4);
}

/// P3, P8, T §9.1: discovery can precede the first config of a new miner.
/// A failed close leaves the previous key's open deal in the same slot.
#[test]
fn p3_p8_a_new_miner_counts_a_deal_read_before_config() {
    let mut s = test_seller();
    s.check_clock(NOW * 1000, NOW * 1000).unwrap();
    let model_hash = hex::encode(Sha256::digest(MODEL.as_bytes()));
    event(
        &mut s,
        BOOK,
        "tee.book.created",
        json!({"model_hash":model_hash,"flags":0}),
    );

    let mut fields = deal_fields(STREAM);
    fields["miner_pubkey"] = json!(hex::encode([0x79; 32]));
    event(&mut s, BOOK, "tee.stream.deployed", pack(&fields));
    event(&mut s, STREAM, "tee.stream.funded", json!({"amount":1000}));
    let bytes = serde_json::to_vec(&config()).unwrap();
    s.configure(&bytes).unwrap();
    let snapshot = s.0.sale_capacity(13);
    let pairs = &snapshot["sale_capacity"]["models"][MODEL];
    assert_eq!(pairs[PROVIDER]["reserved"], 1);
    assert_eq!(pairs.as_object().unwrap().len(), 1);
    assert_eq!(
        snapshot["sale_capacity"]["models"]
            .as_object()
            .unwrap()
            .len(),
        1
    );
}

/// P3, P8, T §9.1: recovery without the endpoint still consumes local slots.
#[test]
fn p8_unknown_endpoint_survives_removal_and_restart() {
    let other = "https://other.example/v1";
    let digest = unnamed(&endpoint_digest(PROVIDER));
    let mut cold = config();
    cold["models"][MODEL][other] = cold["models"][MODEL][PROVIDER].take();
    cold["models"][MODEL]
        .as_object_mut()
        .unwrap()
        .remove(PROVIDER);
    for _ in 0..2 {
        let mut s = test_seller();
        s.check_clock(NOW * 1000, NOW * 1000).unwrap();
        event(
            &mut s,
            BOOK,
            "tee.book.created",
            json!({"model_hash":hex::encode(Sha256::digest(MODEL.as_bytes())),"flags":0}),
        );
        for stream in [STREAM, [0x67; 64]] {
            let mut fields = deal_fields(stream);
            fields["miner_pubkey"] = json!(hex::encode([0x79; 32]));
            event(&mut s, BOOK, "tee.stream.deployed", pack(&fields));
            event(&mut s, stream, "tee.stream.funded", json!({"amount":1000}));
        }
        for (seq, data, name) in [
            (13, cold.clone(), digest.as_str()),
            (14, config(), PROVIDER),
            (15, cold.clone(), PROVIDER),
        ] {
            s.configure(&serde_json::to_vec(&data).unwrap()).unwrap();
            let body = s.0.sale_capacity(seq);
            let pairs = &body["sale_capacity"]["models"][MODEL];
            assert_eq!(pairs[name]["reserved"], 2);
            assert_eq!(
                pairs.as_object().unwrap().len(),
                if seq == 14 { 1 } else { 2 }
            );
            assert_eq!(s.0.reservations(&s.0.program()).total, 2);
            if seq != 14 {
                assert_eq!(pairs[name]["requested"], 0);
                assert_eq!(pairs[name]["offered"], 0);
                assert_eq!(pairs[other]["reserved"], 0);
            }
        }
    }
}
