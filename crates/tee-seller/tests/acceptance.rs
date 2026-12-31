//! Rule-by-rule market seller contract. All events are explicit local test doubles.
#[path = "acceptance/late_facts.rs"]
mod late_facts;
mod support;
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Barrier, Mutex,
};
use support::*;
use tee_miner_provider_api::prices::PriceList as _;
use tee_seller::{Action, BuyerRequest, Event, Fees, Identities, Seller, SellerError, WalletCall};

fn fresh() -> Seller {
    with_fees(0)
}
fn with_fees(work: u128) -> Seller {
    let mut s = Seller::new(
        Identities {
            wallet: WALLET,
            wallet_address: SELLER_WALLET,
            miner: miner_key(),
            tls_spki_sha256: TLS,
            parameters: PARAMETERS,
            verifier: VERIFIER,
            book: books(&[(MODEL, BOOK)]),
            releases: RELEASES,
            platform: "tdx".into(),
        },
        Fees {
            rent_per_day: RENT_PER_DAY,
            payout: 3,
            invoice_report: 0,
            work,
            deploy: DEPLOY_FEE,
        },
    )
    .unwrap();
    let (wasm, data) = selected(0, false);
    assert!(s.verifier_executable(&wasm));
    event(&mut s, VERIFIER, "avm.account.init", data);
    s
}
fn event(s: &mut Seller, source: [u8; 64], name: &str, data: Value) {
    s.observe(Event {
        chain_order: String::new(),
        id: event_id(),
        source,
        name: name.into(),
        data,
        block_time: NOW,
    })
    .unwrap();
}
fn event_id() -> Vec<u8> {
    static ID: AtomicU64 = AtomicU64::new(1);
    ID.fetch_add(1, Ordering::Relaxed).to_be_bytes().to_vec()
}
/// The stream contract accepted a message of the seller at `at` (S5).
fn heard(s: &mut Seller, at: u64) {
    s.observe(Event {
        chain_order: String::new(),
        id: event_id(),
        source: STREAM,
        name: "tee.stream.handover".into(),
        data: handover(),
        block_time: at,
    })
    .unwrap();
}
/// The empty bills of `STREAM` that the seller asks its miner for, and whether each is the last.
fn bills(actions: Vec<Action>) -> Vec<bool> {
    let bill = |a| match a {
        Action::Bill { stream, last } if stream == STREAM => Some(last),
        _ => None,
    };
    actions.into_iter().filter_map(bill).collect()
}
fn clock(s: &mut Seller, now: u64) {
    s.check_clock(now * 1000, now * 1000).unwrap();
}
fn seed(s: &mut Seller) {
    seed_uncounted(s);
    withdrawn(s, BOOK);
}
/// The start's reads before the wallet accepted the first `withdraw` (P8).
fn seed_uncounted(s: &mut Seller) {
    // P13: chain reads set the guest clock.
    clock(s, NOW - 1);
    clock(s, NOW);
    event(
        s,
        PARAMETERS,
        "tee.params.tuning",
        json!({"tuning":tuning()}),
    );
    event(
        s,
        PARAMETERS,
        "tee.params.market",
        json!({"market":market()}),
    );
    s.configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();
    s.update_status(status(256, 4, true)).unwrap();
    event(
        s,
        SELLER_WALLET,
        "tee.registration_v2",
        registration(NOW, NOW + 86400),
    );
    event(
        s,
        BOOK,
        "tee.book.created",
        json!({"model_hash":hex::encode(sha2::Sha256::digest(MODEL.as_bytes())),"flags":0,"model_name":MODEL}),
    );
}
use sha2::Digest;
/// A deal whose actual balance is `amount` (G8).
fn ready(amount: u64) -> Seller {
    let mut s = fresh();
    seed(&mut s);
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    event(
        &mut s,
        STREAM,
        "tee.stream.funded",
        json!({"amount":amount}),
    );
    s.stream_balance(STREAM, Some(keep() + u128::from(amount)));
    event(&mut s, STREAM, "tee.stream.handover", handover());
    signed(&mut s);
    s
}
fn request(n: u64) -> BuyerRequest {
    BuyerRequest {
        deal: hex::encode(STREAM),
        n: n.to_string(),
        sig: signature(STREAM),
        body: br#"{ "model":"canonical", "messages":[], "stream":true }"#.to_vec(),
    }
}
fn err<T: std::fmt::Debug>(result: Result<T, SellerError>, status: u16, code: &str) {
    let error = result.expect_err(code);
    assert_eq!(error.status, status);
    assert_eq!(error.code, code);
}
fn wallets(actions: Vec<Action>) -> Vec<WalletCall> {
    actions
        .into_iter()
        .filter_map(|action| {
            if let Action::Wallet(call) = action {
                Some(call)
            } else {
                None
            }
        })
        .collect()
}
/// B2: the book stored the offer of this `sell` (P8).
fn stored(s: &mut Seller, sell: &WalletCall) {
    let block_time = sell.body["signed_at"].as_u64().unwrap().max(NOW);
    s.flight_sent(sell, block_time * 1000);
    s.observe(Event {
        chain_order: String::new(),
        id: event_id(),
        source: sell.to,
        name: "tee.offer.stored".into(),
        data: stored_offer(sell),
        block_time,
    })
    .unwrap();
}
fn signed(s: &mut Seller) -> Vec<WalletCall> {
    let actions = s.tick();
    for action in actions {
        if let Action::SignOffer { model, .. } = action {
            s.signed_offer(
                &model,
                json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])}),
            )
            .unwrap();
        }
    }
    wallets(s.tick())
}

#[test]
fn p2_config_is_exact_prices_are_u64_and_failed_replacement_preserves_previous() {
    let mut s = ready(1000);
    for (field, bad) in [
        (
            "models",
            json!({"canonical":{PROVIDER:{"prices":[1,2,1],"deals":1}}}),
        ),
        (
            "models",
            json!({"canonical":{PROVIDER:{"prices":[-1,0,1],"deals":1}}}),
        ),
        (
            "models",
            json!({"canonical":{PROVIDER:{"prices":[1,0,1,2],"deals":1}}}),
        ),
        // P2: a price is an integer, also when its value is whole.
        (
            "models",
            json!({"canonical":{PROVIDER:{"prices":[1.0,0,1],"deals":1}}}),
        ),
        // P2: `deals` is a required u32.
        ("models", json!({"canonical":{PROVIDER:{"prices":[1,0,1]}}})),
        (
            "models",
            json!({"canonical":{PROVIDER:{"prices":[1,0,1],"deals":-1}}}),
        ),
        (
            "models",
            json!({"canonical":{PROVIDER:{"prices":[1,0,1],"deals":u64::from(u32::MAX) + 1}}}),
        ),
        ("address", json!("seller.invalid:1023")),
        ("cache_key", json!("zz")),
        // P2: the raw collateral, the cache key or both; a raw one is a
        // typed V10 object, never a bare `kind` and `data`.
        ("cache_key", Value::Null),
        ("collateral", json!({"kind":"snp","data":{}})),
        ("collateral", json!({"kind":"nitro","data":{}})),
        ("collateral", json!({"kind":"sgx","data":{}})),
        ("deploy_cert", Value::Null),
    ] {
        let mut bad_config = config();
        bad_config[field] = bad;
        assert!(
            s.configure(&serde_json::to_vec(&bad_config).unwrap())
                .is_err(),
            "{field}"
        );
        assert!(
            s.admit(request(100 + field.len() as u64)).is_ok(),
            "invalid config cannot poison accepted config"
        );
        // Release the reservation with a distinct new fixture each iteration below.
        s = ready(1000);
    }
    for body in [
        b"[]".as_slice(),
        b"null",
        b"{",
        br#"{"address":"x:8701","address":"y:8701"}"#,
        // A JSON array is not a `config`, even in the field order.
        br#"["seller.invalid:8701","4141414141414141414141414141414141414141414141414141414141414141",null,{"canonical":{"prices":[1,1,1]}}]"#,
    ] {
        assert!(s.configure(body).is_err());
    }
    let mut extra = config();
    extra["provider_url"] = json!("https://foreign.invalid");
    assert!(s.configure(&serde_json::to_vec(&extra).unwrap()).is_err());
    let mut max = config();
    max["models"][MODEL][PROVIDER]["prices"] = json!([u64::MAX, u64::MAX, u64::MAX]);
    max["models"][MODEL][PROVIDER]["deals"] = json!(u32::MAX);
    assert!(s.configure(&serde_json::to_vec(&max).unwrap()).is_ok());
}

#[test]
fn p3_new_instance_does_not_restore_deals_admitted_numbers_or_unsubmitted_certificates() {
    let old = ready(1000);
    let admission = old.admit(request(1)).unwrap();
    let mut restarted = fresh();
    seed(&mut restarted);
    err(restarted.admit(request(1)), 401, "unknown_deal");
    assert!(!wallets(restarted.tick())
        .iter()
        .any(|c| matches!(c.method.as_str(), "invoice" | "refusal")));
    drop(admission);
}

#[test]
fn p4_challenge_attest_verify_and_registration_are_separate_steps() {
    let mut s = fresh();
    // P13: chain reads set the guest clock.
    clock(&mut s, NOW - 1);
    clock(&mut s, NOW);
    s.configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();
    s.update_status(status(256, 4, true)).unwrap();
    let calls = wallets(s.tick());
    assert!(calls
        .iter()
        .any(|c| c.to == VERIFIER && c.method == "challenge"));
    event(
        &mut s,
        VERIFIER,
        "tee.challenge",
        json!({"caller":hex::encode(SELLER_WALLET),"nonce":hex::encode([0x51;32]),"expires_at":NOW+600}),
    );
    assert!(s
        .tick()
        .iter()
        .any(|a| matches!(a,Action::Attest{nonce} if *nonce==[0x51;32])));
    s.attested(json!({"evidence":"LOCAL DUMMY","key_manifest":"manifest"}))
        .unwrap();
    let verify = wallets(s.tick())
        .into_iter()
        .find(|c| c.method == "verify")
        .expect("verify through wallet");
    assert_eq!(verify.to, VERIFIER);
    assert_eq!(verify.body["cache_key"], config()["cache_key"]);
    assert_eq!(
        verify.body["binding"],
        status(256, 4, true)["owner_binding"]
    );
    event(
        &mut s,
        VERIFIER,
        "tee.verify.result",
        json!({"caller":hex::encode(SELLER_WALLET),"code":0}),
    );
    err(s.admit(request(1)), 503, "not_ready");
    event(
        &mut s,
        SELLER_WALLET,
        "tee.registration_v2",
        registration(NOW - 1, NOW + 86400),
    );
    err(s.admit(request(1)), 503, "not_ready");
}

#[test]
fn p5_renewal_is_halfway_between_issued_at_and_expires_at() {
    for (expires, due) in [(NOW + 86400, NOW + 43200), (NOW + 5000, NOW + 2500)] {
        let mut s = fresh();
        seed(&mut s);
        event(
            &mut s,
            SELLER_WALLET,
            "tee.registration_v2",
            registration(NOW, expires),
        );
        s.tick();
        clock(&mut s, due - 1);
        assert!(!wallets(s.tick()).iter().any(|c| c.method == "challenge"));
        clock(&mut s, due);
        assert!(wallets(s.tick()).iter().any(|c| c.method == "challenge"));
    }
}

#[test]
fn p6_expired_or_replaced_registration_blocks_offers_admission_and_invoice() {
    for replacement in [false, true] {
        let mut s = ready(1000);
        let a = s.admit(request(1)).unwrap();
        if replacement {
            let mut r = registration(NOW, NOW + 86400);
            r["miner_pubkey"] = json!(hex::encode([99; 32]));
            event(&mut s, SELLER_WALLET, "tee.registration_v2", r);
        } else {
            clock(&mut s, NOW + 86400);
        }
        err(s.admit(request(2)), 503, "not_ready");
        // The invoice is kept (P3) but not sent without a registration.
        let calls = s.finish(&a, Some(certificate(STREAM, 1, 1)), true).unwrap();
        assert_eq!(calls.len(), 1);
        assert!(!s.call_allowed(&calls[0]));
        assert!(!s
            .tick()
            .iter()
            .any(|a| matches!(a, Action::SignOffer { .. })));
    }
}

// M P7, B13: a configured model is offered only on its created book, with no listing; its book
// without the event gets its native account read, one with it none, and a config without the
// model withdraws its offer.
#[test]
fn p7_offers_only_on_a_created_book_of_a_configured_model() {
    let mut s = fresh();
    // P13: chain reads set the guest clock.
    clock(&mut s, NOW - 1);
    clock(&mut s, NOW);
    for (name, data) in [
        ("tee.params.tuning", json!({"tuning":tuning()})),
        ("tee.params.market", json!({"market":market()})),
    ] {
        event(&mut s, PARAMETERS, name, data);
    }
    s.configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();
    s.update_status(status(256, 4, true)).unwrap();
    withdrawn(&mut s, BOOK);
    event(
        &mut s,
        SELLER_WALLET,
        "tee.registration_v2",
        registration(NOW, NOW + 86400),
    );
    let created = json!({"model_hash":hex::encode(sha2::Sha256::digest(MODEL.as_bytes())),"flags":0,"model_name":MODEL});
    // (offered, the book's native account read for its funding or deploy)
    let offers = |s: &mut Seller| {
        let actions = s.tick();
        let receive = actions
            .iter()
            .any(|a| matches!(a, Action::Book { model } if model == MODEL));
        let offered = actions
            .iter()
            .any(|a| matches!(a, Action::SignOffer { .. }));
        (offered, receive)
    };
    assert_eq!(
        offers(&mut s),
        (false, true),
        "no created book: its account is read"
    );
    event(&mut s, BOOK, "tee.book.created", created);
    assert_eq!(offers(&mut s), (true, false));
    let mut s = fresh();
    seed(&mut s);
    signed(&mut s);
    let mut other = config();
    other["models"] = json!({"other":other["models"][MODEL].take()});
    s.configure(&serde_json::to_vec(&other).unwrap()).unwrap();
    assert!(wallets(s.tick())
        .iter()
        .any(|c| c.to == BOOK && c.method == "withdraw"));
}

#[test]
fn p8_offer_carries_no_address_and_funds_one_handover_fee_per_free_slot() {
    let mut s = fresh();
    seed(&mut s);
    let body = s
        .tick()
        .into_iter()
        .find_map(|a| match a {
            Action::SignOffer { body, .. } => Some(body),
            _ => None,
        })
        .unwrap();
    // The key set, whatever the map order of the build's serde_json.
    let mut keys = body.as_object().unwrap().keys().collect::<Vec<_>>();
    keys.sort();
    assert_eq!(
        keys,
        [
            "add_slots",
            "book",
            "boost_previous_signed_at",
            "boost_through",
            "expires_at",
            "model",
            "provider",
            "rates",
            "slot_backing",
            "text",
            "wallet_pubkey"
        ]
    );
    s.signed_offer(
        MODEL,
        json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])}),
    )
    .unwrap();
    let sell = wallets(s.tick())
        .into_iter()
        .find(|c| c.method == "sell")
        .unwrap();
    assert!(sell.body["offer"].get("address").is_none());
    // status(256, 4): four free slots of the model, one fee each (G8, B2).
    assert_eq!(sell.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
    // G10 v2, P8: the signed allocation is those four slots of one fee each,
    // with no completed Boost interval; `sell` carries the signed fields.
    assert_eq!(body["add_slots"], 4);
    assert_eq!(body["slot_backing"], json!(DEAL_NETWORK_FEE));
    assert_eq!(body["boost_previous_signed_at"], 0);
    assert_eq!(body["boost_through"], 0);
    for name in [
        "add_slots",
        "slot_backing",
        "expires_at",
        "boost_previous_signed_at",
        "boost_through",
    ] {
        assert_eq!(sell.body[name], body[name], "{name}");
    }
    stored(&mut s, &sell);
    // B5: each order takes one handover fee; the renewal tops the funds up.
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    event(
        &mut s,
        BOOK,
        "tee.stream.deployed",
        deployed(stream_address(BOOK, 0x44)),
    );
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(stream_address(BOOK, 0x44))),
    );
    clock(&mut s, NOW + 160);
    s.update_status(probed(256, 4, NOW + 160)).unwrap();
    let renewal = s
        .tick()
        .into_iter()
        .find_map(|a| match a {
            Action::SignOffer { body, .. } => Some(body),
            _ => None,
        })
        .unwrap();
    let _ = renewal;
    s.signed_offer(
        MODEL,
        json!({"signed_at":NOW + 160,"offer_sig":hex::encode([0x61;64])}),
    )
    .unwrap();
    let sell = wallets(s.tick())
        .into_iter()
        .find(|c| c.method == "sell")
        .unwrap();
    assert_eq!(sell.value, OFFER_RENT + 2 * DEAL_NETWORK_FEE);
    stored(&mut s, &sell);
    // An order that left the offer below one fee deleted it (B3, B5): sell
    // again at once, with all its funds.
    event(&mut s, BOOK, "tee.offer.deleted", stored_data(&sell));
    let again = s
        .tick()
        .into_iter()
        .find_map(|a| match a {
            Action::SignOffer { body, .. } => Some(body),
            _ => None,
        })
        .expect("sell again at once");
    let _ = again;
    s.signed_offer(
        MODEL,
        json!({"signed_at":NOW + 161,"offer_sig":hex::encode([0x61;64])}),
    )
    .unwrap();
    let sell = wallets(s.tick())
        .into_iter()
        .find(|c| c.method == "sell")
        .unwrap();
    assert_eq!(sell.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
}

#[test]
fn p8_offers_only_while_the_view_lag_leaves_a_new_deal_its_whole_service() {
    // The seller's longest silence (S5), 1,200 s, less the 300 s of P10: 900 s
    // of lag on the monotonic clock since the last read with a newer block
    // still offers, more does not.
    let mut s = fresh();
    seed(&mut s);
    s.set_monotonic_ms(900_001);
    assert!(!s
        .tick()
        .iter()
        .any(|a| matches!(a, Action::SignOffer { .. })));
    clock(&mut s, NOW + 1);
    s.set_monotonic_ms(1_800_001);
    assert!(s
        .tick()
        .iter()
        .any(|a| matches!(a, Action::SignOffer { .. })));
    s.signed_offer(
        MODEL,
        json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])}),
    )
    .unwrap();
    assert!(wallets(s.tick()).iter().any(|c| c.method == "sell"));
    s.set_monotonic_ms(1_800_002);
    assert!(wallets(s.tick()).iter().any(|c| c.method == "withdraw"));
}

#[test]
fn p10_no_admission_before_the_deal_has_its_handover() {
    let mut s = fresh();
    seed(&mut s);
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    event(&mut s, STREAM, "tee.stream.funded", json!({"amount":1000}));
    s.stream_balance(STREAM, Some(keep() + 1000));
    err(s.admit(request(1)), 410, "closed");
    event(&mut s, STREAM, "tee.stream.handover", handover());
    assert!(
        s.admit(request(1)).is_ok(),
        "the refused number was not used"
    );
    // A handover seen before the deal (event order) still counts.
    let mut s = fresh();
    seed(&mut s);
    event(&mut s, STREAM, "tee.stream.handover", handover());
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    event(&mut s, STREAM, "tee.stream.funded", json!({"amount":1000}));
    s.stream_balance(STREAM, Some(keep() + 1000));
    assert!(s.admit(request(1)).is_ok());
}

#[test]
fn p10_g8_request_cost_includes_the_commission_of_its_reserve() {
    // L = 100, prices (1, 0.25, 2) SHELL per token: reserve 200, commission
    // ceil(200 × 5 / 1000) = 1, payout 3.
    // C10: exactly the actual balance covers it; no keep is subtracted.
    let s = &mut ready(204);
    assert_eq!(s.admit(request(1)).unwrap().cost, 204);
    let s = &mut ready(203);
    err(s.admit(request(1)), 402, "not_covered");
    // A paid invoice's commission is counted from its amount (G8).
    let s = &mut ready(420);
    assert!(s.admit(request(1)).is_ok());
    event(s, BOOK, "tee.request.closed", closed(STREAM, 1, 1, 200));
    // X1: the stream paid 200 + 1 + 3 from its native balance.
    s.stream_balance(STREAM, Some(keep() + 420 - 204));
    // 420 - (200 + 1 + 3) = 216: request 2 (204) fits, request 3 does not.
    assert!(s.admit(request(2)).is_ok());
    err(s.admit(request(3)), 402, "not_covered");
}

#[test]
fn g8_seller_admits_a_zero_principal_bound_without_payout_funding() {
    let mut s = fresh();
    seed(&mut s);
    let mut fields = deal_fields(STREAM);
    fields["prices"] = json!([0, 0, 2_000_000]);
    event(&mut s, BOOK, "tee.stream.deployed", pack(&fields));
    event(&mut s, BOOK, "tee.stream.rates", rates(&fields));
    event(
        &mut s,
        STREAM,
        "tee.stream.funded",
        json!({"amount":"1000000"}),
    );
    s.stream_balance(STREAM, Some(keep() + 2));
    event(&mut s, STREAM, "tee.stream.handover", handover());

    let mut capped = request(1);
    capped.body = br#"{ "model":"canonical", "messages":[], "max_tokens":0 }"#.to_vec();
    assert_eq!(s.admit(capped).unwrap().cost, 0);
    err(s.admit(request(2)), 402, "not_covered");
    s.stream_balance(STREAM, Some(keep() + 204));
    assert_eq!(s.admit(request(2)).unwrap().cost, 200 + 1 + 3);
}

/// The input set that this test shares, row for row, with the buyer client's C10 count in
/// tee-buyer's `mk07_the_buyer_c10_count_matches_the_g8_oracle_on_the_shared_inputs`: the deal's
/// prices, context length and commission_bp, and the request's max_tokens.
fn shared_g8_inputs() -> Vec<([u64; 3], u64, u64, Option<u64>)> {
    let mut inputs = Vec::new();
    for prices in [
        [1_000_000, 250_000, 2_000_000],
        [3_000_001, 0, 1],
        [7, 7, 7],
    ] {
        for length in [100, 64] {
            for commission_bp in [0, 50, 10_000] {
                for max in [None, Some(0), Some(37), Some(length)] {
                    inputs.push((prices, length, commission_bp, max));
                }
            }
        }
    }
    inputs
}

/// G3 and G8, independently of the product: the reserve with the request's max_tokens, its
/// commission ceil(reserve × commission_bp / 10,000) and the payout funding of these fees (3); the
/// fees of these tests fund no invoice report.
fn g8_request_cost(prices: [u64; 3], length: u64, commission_bp: u64, max: Option<u64>) -> u128 {
    let (l, input, output) = (
        u128::from(length),
        u128::from(prices[0]),
        u128::from(prices[2]),
    );
    let numerator = match max {
        None => l * input.max(output),
        Some(m) => l * input + u128::from(m) * output.saturating_sub(input),
    };
    let reserve = numerator.div_ceil(1_000_000);
    assert!(reserve > 0, "every shared row has a positive reserve");
    reserve + (reserve * u128::from(commission_bp)).div_ceil(10_000) + 3
}

/// MK-07, G8 and P10: on the shared input set the seller admits a request at exactly the free money
/// of its G3/G8 cost, charging that cost, and refuses it as `402 not_covered` one unit below.
#[test]
fn mk07_seller_admission_matches_the_g8_oracle_on_the_shared_inputs() {
    for (prices, length, commission_bp, max) in shared_g8_inputs() {
        let expected = g8_request_cost(prices, length, commission_bp, max);
        let case = format!("{prices:?} L={length} bp={commission_bp} max_tokens={max:?}");
        for (free, covered) in [(expected, true), (expected - 1, false)] {
            let mut s = fresh();
            seed(&mut s);
            let mut fields = deal_fields(STREAM);
            fields["prices"] = json!(prices);
            fields["context_length"] = json!(length);
            fields["commission_bp"] = json!(commission_bp);
            event(&mut s, BOOK, "tee.stream.deployed", pack(&fields));
            event(&mut s, BOOK, "tee.stream.rates", rates(&fields));
            event(
                &mut s,
                STREAM,
                "tee.stream.funded",
                json!({"amount":"1000000"}),
            );
            s.stream_balance(STREAM, Some(keep() + free));
            event(&mut s, STREAM, "tee.stream.handover", handover());
            let mut r = request(1);
            r.body = match max {
                None => br#"{"model":"canonical","messages":[]}"#.to_vec(),
                Some(m) => format!(r#"{{"model":"canonical","messages":[],"max_tokens":{m}}}"#)
                    .into_bytes(),
            };
            if covered {
                assert_eq!(s.admit(r).unwrap().cost, expected, "{case}");
            } else {
                let refused = s.admit(r).expect_err(&case);
                assert_eq!(
                    (refused.status, refused.code),
                    (402, "not_covered"),
                    "{case}"
                );
            }
        }
    }
}

/// P2, G12: the prices of two rows as the canon states them, by hand: the hash of the text, the
/// number of lines, and for each kind the lines of both rows.
fn two_rows(first: u32, last: u32) -> String {
    let text = br#"{"op":["/chat/completions"],"cache_s":[1800,43200]}"#;
    let mut bytes = <sha2::Sha256 as sha2::Digest>::digest(text).to_vec();
    bytes.extend_from_slice(&[0, 10]);
    for (kind, prices) in [
        (0, [5_000_000_000u64, 10_000_000_000]),
        (1, [500_000_000, 1_000_000_000]),
        (2, [6_250_000_000, 12_500_000_000]),
        (3, [12_500_000_000, 25_000_000_000]),
        (4, [30_000_000_000, 45_000_000_000]),
    ] {
        for (up_to, price) in [first, last].into_iter().zip(prices) {
            bytes.extend_from_slice(&[kind, 0, 0]);
            bytes.extend_from_slice(&up_to.to_be_bytes());
            bytes.extend_from_slice(&price.to_be_bytes());
        }
    }
    assert_eq!(bytes.len(), 34 + 10 * 15);
    hex::encode(bytes)
}

/// G3, P10, B5: a deal is served only with the rates that its own Book published for it. The
/// reserve is the dearest request over both rows, 41.80998 SHELL without an output limit and
/// 26.33 SHELL with 4,000 output tokens, and the call carries the deal's long cache time (P11).
#[test]
fn p10_the_reserve_covers_every_row_of_the_deals_own_rates() {
    for (max, reserve) in [
        ("", 41_809_980_000u128),
        (r#","max_tokens":4000"#, 26_330_000_000),
    ] {
        let cost = reserve + reserve / 200 + 3;
        for (free, covered) in [(cost, true), (cost - 1, false)] {
            let mut s = fresh();
            seed(&mut s);
            event(
                &mut s,
                BOOK,
                "tee.stream.deployed",
                pack(&deal_fields(STREAM)),
            );
            event(
                &mut s,
                STREAM,
                "tee.stream.funded",
                json!({"amount":"1000000"}),
            );
            s.stream_balance(STREAM, Some(keep() + free));
            event(&mut s, STREAM, "tee.stream.handover", handover());
            let asked = || {
                let mut r = request(1);
                r.body = format!(r#"{{"model":"canonical","messages":[]{max}}}"#).into_bytes();
                r
            };
            let refused = |s: &Seller| {
                let refused = s.admit(asked()).unwrap_err();
                (refused.status, refused.code)
            };
            let stated = json!({"rates":two_rows(272_000, 1_050_000),"stream":hex::encode(STREAM),"part":1,"parts":1});
            assert_eq!(refused(&s), (503, "not_ready"));
            event(&mut s, [0x29; 64], "tee.stream.rates", stated.clone());
            assert_eq!(refused(&s), (503, "not_ready"));
            // G12: without the text of its price list a deal is not served.
            event(&mut s, BOOK, "tee.stream.rates", stated.clone());
            assert_eq!(refused(&s), (503, "not_ready"));
            let listed = listed_view(&stated["rates"], [1800, 43_200]);
            event(&mut s, BOOK, "tee.offer.stored", listed);
            event(
                &mut s,
                BOOK,
                "tee.stream.rates",
                rates(&deal_fields(STREAM)),
            );
            if covered {
                let admitted = s.admit(asked()).unwrap();
                assert_eq!(
                    (admitted.cost, admitted.sale.cache_long_s()),
                    (cost, 43_200)
                );
            } else {
                assert_eq!(refused(&s), (402, "not_covered"));
            }
        }
    }
}

/// P2, G10, G12: the pair's rows and cache times are signed and sent as stated, the last row up to
/// the offered context length; a row that reaches this length leaves the pair without an offer.
#[test]
fn p2_the_stated_rows_are_offered_below_the_context_length() {
    for (first, offered) in [(CONTEXT_LENGTH - 1, true), (CONTEXT_LENGTH, false)] {
        let mut s = fresh();
        seed(&mut s);
        let mut c = config();
        c["models"][MODEL][PROVIDER] = json!({"deals":1,"rates":{
            "cache_short_s":1800,"cache_long_s":43200,"rows":[
            {"up_to":first,"prices":[5_000_000_000u64,500_000_000,6_250_000_000u64,12_500_000_000u64,30_000_000_000u64]},
            {"up_to":null,"prices":[10_000_000_000u64,1_000_000_000,12_500_000_000u64,25_000_000_000u64,45_000_000_000u64]}]}});
        s.configure(&serde_json::to_vec(&c).unwrap()).unwrap();
        let signed = s.tick().into_iter().find_map(|a| match a {
            Action::SignOffer { model, body } => Some((model, body)),
            _ => None,
        });
        assert_eq!(signed.is_some(), offered);
        let Some((model, body)) = signed else {
            continue;
        };
        let stated = two_rows(first, CONTEXT_LENGTH);
        assert_eq!(body["rates"], stated);
        s.signed_offer(
            &model,
            json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])}),
        )
        .unwrap();
        let sell = wallets(s.tick())
            .into_iter()
            .find(|c| c.method == "sell")
            .unwrap();
        assert_eq!(
            sell.body["offer"],
            json!({"rates":stated,"provider":PROVIDER,
                "text":hex::encode(chat_text([1800, 43_200]))})
        );
        let provider = [
            &(PROVIDER.len() as u32).to_le_bytes()[..],
            PROVIDER.as_bytes(),
        ]
        .concat();
        let text = chat_text([1800, 43_200]);
        let text = [&(text.len() as u32).to_le_bytes()[..], text.as_bytes()].concat();
        let provider = [provider, text].concat();
        let wire = hex::encode(sell.send_body(0).unwrap());
        assert!(wire.contains(&(stated + &hex::encode(provider))));
    }
}

/// P8, P10: with no unpromised slot of the profile left, an additional
/// parallel request of a deal whose funds cover it is `429 busy`, while a
/// request the free funds do not cover is `402 not_covered` first.
#[test]
fn p8_an_extra_request_without_an_unpromised_slot_is_busy_after_the_funds_check() {
    let exhausted = || {
        let mut full = status(256, 4, true);
        full["profiles"][PROVIDER]["slots"] = json!({"max":1,"busy":1,"free":0});
        full
    };
    // 420 covers two requests of 204: the second one runs in parallel.
    let s = &mut ready(420);
    s.update_status(exhausted()).unwrap();
    assert!(s.admit(request(1)).is_ok());
    err(s.admit(request(2)), 429, "busy");
    // 209 covers one request: the second one is not covered.
    let s = &mut ready(209);
    s.update_status(exhausted()).unwrap();
    assert!(s.admit(request(1)).is_ok());
    err(s.admit(request(2)), 402, "not_covered");
}

/// G8, S1: a deal's commission is `ceil(amount × commission_bp / 10,000)`
/// with the `commission_bp` of its terms (B5), for the cost of a request and
/// for a paid invoice; a later market rate does not touch the deal.
#[test]
fn g8_the_commission_follows_the_deals_commission_bp() {
    let seller = |amount: u64, commission_bp: u64| {
        let mut s = fresh();
        seed(&mut s);
        let mut fields = deal_fields(STREAM);
        fields["commission_bp"] = json!(commission_bp);
        event(&mut s, BOOK, "tee.stream.deployed", pack(&fields));
        event(&mut s, BOOK, "tee.stream.rates", rates(&fields));
        event(
            &mut s,
            STREAM,
            "tee.stream.funded",
            json!({"amount":amount}),
        );
        s.stream_balance(STREAM, Some(keep() + u128::from(amount)));
        event(&mut s, STREAM, "tee.stream.handover", handover());
        s
    };
    // Reserve 200: commission ceil(200 × 200 / 10,000) = 4, payout 3; nothing
    // is kept back.
    let s = &mut seller(207, 200);
    let mut m = market();
    m["commission_bp"] = json!(0);
    event(s, PARAMETERS, "tee.params.market", json!({"market":m}));
    assert_eq!(s.admit(request(1)).unwrap().cost, 207);
    err(seller(206, 200).admit(request(1)), 402, "not_covered");
    assert_eq!(seller(1000, 0).admit(request(1)).unwrap().cost, 203);
    assert_eq!(seller(1000, 10_000).admit(request(1)).unwrap().cost, 403);
    // A paid invoice of 200 counts 200 + 4 + payout 3: 414 - 207 = 207.
    for (amount, covered) in [(414, true), (413, false)] {
        let s = &mut seller(amount, 200);
        assert!(s.admit(request(1)).is_ok());
        event(s, BOOK, "tee.request.closed", closed(STREAM, 1, 1, 200));
        s.stream_balance(STREAM, Some(keep() + u128::from(amount) - 207));
        assert_eq!(s.admit(request(2)).is_ok(), covered, "{amount}");
    }
}

/// G8: work delivery is an epoch effect, not a charge per request, and a
/// deal keeps back no final-close or rent reserve.
#[test]
fn g8_a_request_pays_no_work_fee_and_a_deal_keeps_no_final_close_reserve() {
    let seller = |amount: u64| {
        let mut s = with_fees(4);
        seed(&mut s);
        event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
        event(
            &mut s,
            BOOK,
            "tee.stream.rates",
            rates(&deal_fields(STREAM)),
        );
        event(
            &mut s,
            STREAM,
            "tee.stream.funded",
            json!({"amount":amount}),
        );
        s.stream_balance(STREAM, Some(keep() + u128::from(amount)));
        event(&mut s, STREAM, "tee.stream.handover", handover());
        s
    };
    // Reserve 200, commission 1, payout 3; nothing kept back.
    assert_eq!(seller(204).admit(request(1)).unwrap().cost, 204);
    err(seller(203).admit(request(1)), 402, "not_covered");
    // A paid invoice of 20: 228 - (20 + 1 + 3) = 204.
    for (amount, covered) in [(228, true), (227, false)] {
        let s = &mut seller(amount);
        assert!(s.admit(request(1)).is_ok());
        event(s, BOOK, "tee.request.closed", closed(STREAM, 1, 1, 20));
        s.stream_balance(STREAM, Some(keep() + u128::from(amount) - 24));
        assert_eq!(s.admit(request(2)).is_ok(), covered, "{amount}");
    }
}

/// G8, S3: the money of a deal that covers a request is its balance less what an invoice keeps; no
/// rent of the opening reserve is held back.
#[test]
fn g8_no_rent_is_held_back_from_the_money_of_a_deal() {
    let other = stream_address(BOOK, 0x44);
    let both = |first: u64, second: &[u64]| {
        let mut s = with_fees(4);
        seed(&mut s);
        let sell = sell_at(&mut s, NOW);
        assert_eq!(sell.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
        stored(&mut s, &sell);
        event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
        event(
            &mut s,
            BOOK,
            "tee.stream.rates",
            rates(&deal_fields(STREAM)),
        );
        let fields = deal_fields(other);
        event(&mut s, BOOK, "tee.stream.deployed", pack(&fields));
        event(&mut s, BOOK, "tee.stream.rates", rates(&fields));
        event(&mut s, STREAM, "tee.stream.funded", json!({"amount":first}));
        s.stream_balance(STREAM, Some(keep() + u128::from(first)));
        let mut total = keep();
        for amount in second {
            event(&mut s, other, "tee.stream.funded", json!({"amount":amount}));
            total += u128::from(*amount);
            s.stream_balance(other, Some(total));
        }
        event(&mut s, STREAM, "tee.stream.handover", handover());
        event(&mut s, other, "tee.stream.handover", handover());
        s
    };
    let of = |n: u64| BuyerRequest {
        deal: hex::encode(other),
        sig: signature(other),
        ..request(n)
    };
    // Reserve 200, commission 1, payout 3; no rent and no headroom is
    // held back: only the close funding the invoice keeps (S3).
    let s = &mut both(204, &[204]);
    assert_eq!(s.admit(request(1)).unwrap().cost, 204);
    assert_eq!(s.admit(of(1)).unwrap().cost, 204);
    let s = &mut both(203, &[203]);
    err(s.admit(request(1)), 402, "not_covered");
    err(s.admit(of(1)), 402, "not_covered");
    // Two fundings count only through the balance: 201 + 3 = 204.
    for (second, covered) in [(3, true), (2, false)] {
        assert_eq!(both(0, &[201, second]).admit(of(1)).is_ok(), covered);
    }
    // A paid invoice of 200: 408 - (200 + 1 + 3) = 204.
    for (amount, covered) in [(408, true), (407, false)] {
        let s = &mut both(0, &[amount]);
        assert!(s.admit(of(1)).is_ok());
        event(s, BOOK, "tee.request.closed", closed(other, 1, 1, 200));
        s.stream_balance(other, Some(keep() + u128::from(amount) - 204));
        assert_eq!(s.admit(of(2)).is_ok(), covered, "{amount}");
    }
}

/// B5: the packed terms end in a length-prefixed provider and their `commission_bp` is at most
/// 10,000 (N2); other terms are malformed and make no deal.
#[test]
fn b5_terms_without_commission_bp_or_above_10000_are_malformed() {
    let mut s = fresh();
    seed(&mut s);
    let mut above = deal_fields(STREAM);
    above["commission_bp"] = json!(10_001);
    let full = deployed(STREAM)["terms"].as_str().unwrap().to_owned();
    let without_commission = [&full[..672], &full[688..]].concat();
    for terms in [pack(&above), json!({"terms":without_commission})] {
        let error = s
            .observe(Event {
                chain_order: String::new(),
                id: event_id(),
                source: BOOK,
                name: "tee.stream.deployed".into(),
                data: terms,
                block_time: NOW,
            })
            .unwrap_err();
        assert_eq!(error.code, "malformed");
    }
    event(&mut s, STREAM, "tee.stream.funded", json!({"amount":1000}));
    s.stream_balance(STREAM, Some(keep() + 1000));
    event(&mut s, STREAM, "tee.stream.handover", handover());
    err(s.admit(request(1)), 401, "unknown_deal");
}

/// N2: the `market` object requires `commission_bp`, a u32 of at most
/// 10,000; a missing, larger or unknown field is malformed.
#[test]
fn n2_the_market_requires_commission_bp_of_at_most_10000() {
    let mut s = fresh();
    let mut missing = market();
    missing.as_object_mut().unwrap().remove("commission_bp");
    let mut above = market();
    above["commission_bp"] = json!(10_001);
    let mut wide = market();
    wide["commission_bp"] = json!(u64::from(u32::MAX) + 1);
    let mut unknown = market();
    unknown["commission_per_mille"] = json!(5);
    for m in [missing, above, wide, unknown] {
        let error = s
            .observe(Event {
                chain_order: String::new(),
                id: event_id(),
                source: PARAMETERS,
                name: "tee.params.market".into(),
                data: json!({"market":m}),
                block_time: NOW,
            })
            .unwrap_err();
        assert_eq!(error.code, "malformed", "{m}");
    }
    let mut most = market();
    most["commission_bp"] = json!(10_000);
    event(
        &mut s,
        PARAMETERS,
        "tee.params.market",
        json!({"market":most}),
    );
}

/// N2: the `market` object requires `referral_bp`, a u32 of at most
/// 10,000; a missing or larger one is malformed.
#[test]
fn n2_the_market_requires_referral_bp_of_at_most_10000() {
    let mut s = fresh();
    let mut missing = market();
    missing.as_object_mut().unwrap().remove("referral_bp");
    let mut above = market();
    above["referral_bp"] = json!(10_001);
    for m in [missing, above] {
        let error = s
            .observe(Event {
                chain_order: String::new(),
                id: event_id(),
                source: PARAMETERS,
                name: "tee.params.market".into(),
                data: json!({"market":m}),
                block_time: NOW,
            })
            .unwrap_err();
        assert_eq!(error.code, "malformed", "{m}");
    }
    let mut most = market();
    most["referral_bp"] = json!(10_000);
    event(
        &mut s,
        PARAMETERS,
        "tee.params.market",
        json!({"market":most}),
    );
}

#[test]
fn p16_each_new_deal_is_handed_over_through_the_wallet() {
    let mut s = fresh();
    seed(&mut s);
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    let handed = |s: &mut Seller| {
        s.tick().iter().any(|a| matches!(a,
            Action::Handover { stream, buyer_box_pubkey } if *stream == STREAM && *buyer_box_pubkey == BUYER_BOX))
    };
    assert!(!handed(&mut s), "B5: the deal does not exist yet");
    event(
        &mut s,
        STREAM,
        "tee.stream.funded",
        json!({"amount":"1000"}),
    );
    s.stream_balance(STREAM, Some(keep() + 1000));
    assert!(handed(&mut s));
    event(
        &mut s,
        STREAM,
        "tee.stream.funded",
        json!({"amount":"1000"}),
    );
    s.stream_balance(STREAM, Some(keep() + 1000));
    assert!(!handed(&mut s), "handed over once");
    let reply = handover();
    s.handover_signed(STREAM, reply.clone()).unwrap();
    let call = wallets(s.tick())
        .into_iter()
        .find(|c| c.method == "handover")
        .unwrap();
    assert_eq!((call.to, call.value, &call.body), (STREAM, 0, &reply));
    for bad in [
        json!({"enc":hex::encode([1;31]),"ciphertext":hex::encode([2;16]),"miner_sig":hex::encode([3;64])}),
        json!({"enc":hex::encode([1;32]),"ciphertext":hex::encode([2;15]),"miner_sig":hex::encode([3;64])}),
        json!({"enc":hex::encode([1;32]),"ciphertext":hex::encode([2;300]),"miner_sig":hex::encode([3;64])}),
        json!({"enc":hex::encode([1;32]),"ciphertext":hex::encode([2;16]),"miner_sig":hex::encode([3;64]),"x":1}),
    ] {
        err(s.handover_signed(STREAM, bad), 400, "malformed");
    }
    // S9, §3.1: the longest ciphertext whose event fits the AVM limit of 500
    // bytes, 201 bytes and the ciphertext.
    let mut longest = handover();
    longest["ciphertext"] = json!(hex::encode([0x52; 299]));
    s.handover_signed(STREAM, longest).unwrap();
    // P16: once the guest clock is set, the handover is sent too.
    let mut s = fresh();
    seed(&mut s);
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    event(
        &mut s,
        STREAM,
        "tee.stream.funded",
        json!({"amount":"1000"}),
    );
    s.stream_balance(STREAM, Some(keep() + 1000));
    clock(&mut s, NOW + 11);
    s.handover_signed(STREAM, handover()).unwrap();
    assert!(wallets(s.tick()).iter().any(|c| c.method == "handover"));
    // A deal that already has its handover needs none.
    let mut s = fresh();
    seed(&mut s);
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    event(
        &mut s,
        STREAM,
        "tee.stream.funded",
        json!({"amount":"1000"}),
    );
    s.stream_balance(STREAM, Some(keep() + 1000));
    s.handover_signed(STREAM, handover()).unwrap();
    s.sent(&call);
    event(&mut s, STREAM, "tee.stream.handover", handover());
    s.tick();
    s.handover_signed(STREAM, handover()).unwrap();
    assert!(!wallets(s.tick()).iter().any(|c| c.method == "handover"));
}

/// P16: a deal gets the address only while its pair's endpoint grant is current, its model
/// discovered and the pair qualified. One that is there before, for example after a restart of
/// the miner, gets it once as soon as they are, also while it closes.
#[test]
fn p16_a_deal_is_handed_over_once_its_route_is_usable() {
    let asked = |s: &mut Seller| {
        let ours = |a: &&Action| matches!(a, Action::Handover { stream, .. } if *stream == STREAM);
        s.tick().iter().filter(ours).count()
    };
    let mut revoked = status(256, 4, true);
    revoked["profiles"] = json!({});
    let mut undiscovered = status(256, 4, true);
    undiscovered["profiles"][PROVIDER]["models"] = json!([]);
    for unusable in [revoked, undiscovered, status(256, 4, false)] {
        for closing in [false, true] {
            let mut s = fresh();
            seed(&mut s);
            s.update_status(unusable.clone()).unwrap();
            event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
            event(
                &mut s,
                BOOK,
                "tee.stream.rates",
                rates(&deal_fields(STREAM)),
            );
            event(&mut s, STREAM, "tee.stream.funded", json!({"amount":1000}));
            if closing {
                let ends = json!({"requested_at":NOW + 1200});
                event(&mut s, STREAM, "tee.stream.closing", ends);
            }
            assert_eq!(asked(&mut s), 0, "{unusable}");
            s.update_status(status(256, 4, true)).unwrap();
            assert_eq!([asked(&mut s), asked(&mut s)], [1, 0]);
            // The route was lost before the signature came: it is not sent.
            s.update_status(unusable.clone()).unwrap();
            s.handover_signed(STREAM, handover()).unwrap();
            assert!(!wallets(s.tick()).iter().any(|c| c.method == "handover"));
            s.update_status(status(256, 4, true)).unwrap();
            assert_eq!([asked(&mut s), asked(&mut s)], [1, 0]);
        }
    }
}

#[test]
fn p17_admitted_releases_of_its_platform_at_start_and_on_each_new_event() {
    let mut s = fresh();
    let admitted = |s: &mut Seller| {
        s.tick().into_iter().find_map(|a| match a {
            Action::Admitted { body } => Some(body),
            _ => None,
        })
    };
    let market = json!({"market":market()});
    event(&mut s, PARAMETERS, "tee.params.market", market);
    // T §10.13: the body needs a set guest clock (P13); with no known cutoff
    // `valid_until` is `null`.
    assert_eq!(admitted(&mut s), None);
    clock(&mut s, NOW - 1);
    clock(&mut s, NOW);
    assert_eq!(
        admitted(&mut s),
        Some(
            json!({"releases":[],"critical_at":0,"transfer_critical_at":0,
            "chain_time":NOW,"valid_until":null,"policy_selection":hex::encode([1u8; 32])})
        ),
        "at start"
    );
    assert_eq!(admitted(&mut s), None);
    let release = |index: u8, platform: &str| {
        json!({"release_id":hex::encode([index;32]),"platform":platform,
            "measurements_sha256":hex::encode([index ^ 0x80;32])})
    };
    event(&mut s, RELEASES, "tee.release.admitted", release(1, "snp"));
    assert_eq!(admitted(&mut s), None, "another platform");
    event(&mut s, VERIFIER, "tee.release.admitted", release(2, "tdx"));
    assert_eq!(admitted(&mut s), None, "another emitter");
    for index in 0..65u8 {
        event(
            &mut s,
            RELEASES,
            "tee.release.admitted",
            release(index, "tdx"),
        );
    }
    let body = admitted(&mut s).unwrap();
    let releases = body["releases"].as_array().unwrap();
    // P17, T §10.13: every release read, with no bound on their count.
    assert_eq!(releases.len(), 65, "every release read");
    assert_eq!(releases[0]["release_id"], hex::encode([0; 32]));
    assert_eq!(
        releases[64],
        json!({"release_id":hex::encode([64;32]),"measurements_sha256":hex::encode([64 ^ 0x80;32]),
            "retire_at":null})
    );
}

#[test]
fn p3_unsent_certificates_kept_in_state_are_sent_after_a_restart() {
    let mut old = ready(1000);
    let admission = old.admit(request(1)).unwrap();
    let calls = old
        .finish(&admission, Some(certificate(STREAM, 1, 1)), true)
        .unwrap();
    assert_eq!(calls.len(), 1);
    let unsent = old.take_state().unwrap();
    assert_eq!(unsent["unsent"].as_array().unwrap().len(), 1);
    let mut restarted = fresh();
    restarted.restore_state(&unsent).unwrap();
    seed(&mut restarted);
    event(
        &mut restarted,
        BOOK,
        "tee.stream.deployed",
        deployed(STREAM),
    );
    event(
        &mut restarted,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    event(
        &mut restarted,
        STREAM,
        "tee.stream.funded",
        json!({"amount":1000}),
    );
    event(&mut restarted, STREAM, "tee.stream.handover", handover());
    let invoice = wallets(restarted.tick())
        .into_iter()
        .find(|c| c.method == "invoice")
        .expect("the kept certificate is sent");
    assert_eq!(
        invoice.body,
        json!({"n":1,"cert":certificate(STREAM, 1, 1)})
    );
    assert!(
        wallets(restarted.tick())
            .iter()
            .all(|c| c.method != "invoice"),
        "the kept certificate is sent once"
    );
    err(restarted.admit(request(1)), 410, "closed");
    // Its cost stays held until the certificate is on chain.
    event(
        &mut restarted,
        BOOK,
        "tee.request.closed",
        closed(STREAM, 1, 1, 20),
    );
    assert_eq!(
        restarted.take_state().unwrap()["unsent"],
        json!([]),
        "on chain: no longer kept"
    );
}

/// T §10.12: the own state apart from the TLS key is the unsent certificates;
/// a funded `sell` and the events of the offers and deals change nothing in it.
#[test]
fn p3_the_own_state_is_the_unsent_certificates() {
    let mut s = fresh();
    seed(&mut s);
    let sell = sell_at(&mut s, NOW);
    assert_eq!(sell.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
    s.sent(&sell);
    stored(&mut s, &sell);
    view_update(&mut s, NOW, deal_events(1000));
    assert_eq!(s.take_state(), None);
    let admission = s.admit(request(1)).unwrap();
    s.finish(&admission, Some(certificate(STREAM, 1, 1)), true)
        .unwrap();
    let state = s.take_state().unwrap();
    let names: Vec<_> = state.as_object().unwrap().keys().collect();
    assert_eq!(names, ["unsent"]);
}

/// P3, T §10.12: a state of the earlier format is accepted; only its unsent
/// certificates are read from it.
#[test]
fn p3_a_state_of_the_earlier_format_is_accepted() {
    let mut old = ready(1000);
    let admission = old.admit(request(1)).unwrap();
    old.finish(&admission, Some(certificate(STREAM, 1, 1)), true)
        .unwrap();
    let mut state = old.take_state().unwrap();
    state["funds"] = json!({MODEL:"80"});
    state["funding"] = json!({MODEL:{"signed_at":NOW,"value":"20","until":NOW + 10}});
    state["counted_through"] = json!(NOW);
    let mut s = fresh();
    s.restore_state(&state).unwrap();
    seed(&mut s);
    view_update(&mut s, NOW, deal_events(1000));
    assert_eq!(
        sell_at(&mut s, NOW).value,
        OFFER_RENT + 4 * DEAL_NETWORK_FEE
    );
    err(s.admit(request(1)), 410, "closed");
}

/// P10: after a start, the numbers and the money are those of the deal's
/// closed requests and of the certificates kept unsent. Request 3, admitted
/// before the restart, holds nothing.
#[test]
fn p10_after_a_start_unresolved_admission_retains_number_and_cost() {
    // An actual balance of 5 and three requests of 206 (G8).
    let mut old = ready(5 + 3 * 206);
    assert!(old.admit(request(1)).is_ok());
    let on_chain = closed(STREAM, 1, 1, 200);
    event(&mut old, BOOK, "tee.request.closed", on_chain.clone());
    // X1: the stream paid 200, its commission 1 and the payout 3.
    let paid = 5 + 3 * 206 - 204;
    old.stream_balance(STREAM, Some(keep() + paid));
    let second = old.admit(request(2)).unwrap();
    old.finish(&second, Some(certificate(STREAM, 2, 1)), true)
        .unwrap();
    assert!(old.admit(request(3)).is_ok());
    err(old.admit(request(4)), 402, "not_covered");
    let mut s = fresh();
    s.restore_state(&old.take_state().unwrap()).unwrap();
    seed(&mut s);
    view_update(&mut s, NOW, deal_events(5 + 3 * 206));
    event(&mut s, BOOK, "tee.request.closed", on_chain);
    s.stream_balance(STREAM, Some(keep() + paid));
    signed(&mut s);
    err(s.admit(request(1)), 410, "closed");
    err(s.admit(request(2)), 410, "closed");
    err(s.admit(request(3)), 410, "closed");
    err(s.admit(request(4)), 402, "not_covered");
}

/// S1: the stream contract's `used`, the highest request number paid or
/// refused and which of the 1,023 numbers below it were; every lower number
/// counts as used.
#[derive(Default)]
struct StreamUsed {
    highest: u64,
    settled: std::collections::BTreeSet<u64>,
}
impl StreamUsed {
    /// S2, S3: the invoice or refusal of `n` is taken unless `n` is in `used`.
    fn settle(&mut self, n: u64) -> bool {
        if self.settled.contains(&n) || n + 1024 <= self.highest {
            return false;
        }
        self.settled.insert(n);
        self.highest = self.highest.max(n);
        true
    }
}

/// P10, S1: the highest admitted number less 1,024 is the first number
/// refused below it; the next one is admitted.
#[test]
fn p10_no_number_at_most_the_highest_admitted_one_less_1024_is_admitted() {
    let s = ready(5 + 3 * 206);
    let highest = s.admit(request(2048)).unwrap();
    assert!(s.finish(&highest, None, false).unwrap().is_empty());
    err(s.admit(request(1)), 410, "closed");
    err(s.admit(request(1024)), 410, "closed");
    assert!(s.admit(request(1025)).is_ok());
}

/// P10, S1: a number at least 1,024 above the lowest admitted number that is
/// running or whose certificate is not on chain yet is refused; the one
/// below it is admitted. A request released without a certificate is not
/// one of them.
#[test]
fn p10_no_number_1024_above_the_lowest_one_not_on_chain_is_admitted() {
    let mut s = ready(5 + 4 * 206);
    let released = s.admit(request(1)).unwrap();
    assert!(s.finish(&released, None, false).unwrap().is_empty());
    let lowest = s.admit(request(2)).unwrap();
    err(s.admit(request(1026)), 410, "closed");
    assert!(s.admit(request(1025)).is_ok());
    // Its certificate is not on chain yet: the bound stays.
    assert_eq!(
        s.finish(&lowest, Some(certificate(STREAM, 2, 1)), true)
            .unwrap()
            .len(),
        1
    );
    err(s.admit(request(1026)), 410, "closed");
    // On chain, the lowest one still not on chain is 1,025.
    event(&mut s, BOOK, "tee.request.closed", closed(STREAM, 2, 1, 0));
    err(s.admit(request(2049)), 410, "closed");
    assert!(s.admit(request(2048)).is_ok());
}

/// P10, S1: requests finish in another order than they were admitted; each
/// certificate the seller program sends is still taken by the stream
/// contract, whatever was paid before it.
#[test]
fn p10_requests_finished_out_of_order_are_all_payable() {
    let mut s = ready(5 + 1100 * 206);
    // P8, P10: the requests run in parallel in this deal, each in a slot
    // that no reservation holds.
    let mut wide = status(256, 4, true);
    wide["slots"] = json!({"max":2048,"busy":0,"free":2048});
    wide["profiles"][PROVIDER]["slots"] = json!({"max":2048,"busy":0,"free":2048});
    s.update_status(wide).unwrap();
    let mut admitted = Vec::new();
    for n in 1..=1100 {
        match s.admit(request(n)) {
            Ok(admission) => admitted.push(admission),
            Err(error) => assert_eq!((n, error.status, error.code), (n, 410, "closed")),
        }
    }
    let mut stream = StreamUsed::default();
    // Later requests finish first, the first one last.
    for admission in admitted.iter().rev() {
        let n = admission.n;
        let calls = s
            .finish(admission, Some(certificate(STREAM, n, 1)), true)
            .unwrap();
        assert_eq!(calls.len(), 1);
        assert!(stream.settle(n), "request {n} is no longer payable");
        event(&mut s, BOOK, "tee.request.closed", closed(STREAM, n, 1, 0));
    }
    assert_eq!(admitted.len(), 1024);
    err(s.admit(request(1)), 410, "closed");
    assert!(s.admit(request(1025)).is_ok());
}

/// P10: after a start, the highest admitted number comes from the deal's
/// `tee.request.closed` events and the lowest one not on chain from the
/// certificates kept unsent.
#[test]
fn p10_after_a_start_the_request_window_comes_from_the_chain_and_the_kept_certificates() {
    let mut old = ready(5 + 3 * 206);
    let kept = old.admit(request(2)).unwrap();
    old.finish(&kept, Some(certificate(STREAM, 2, 1)), true)
        .unwrap();
    let paid = old.admit(request(1025)).unwrap();
    old.finish(&paid, Some(certificate(STREAM, 1025, 1)), true)
        .unwrap();
    let on_chain = closed(STREAM, 1025, 1, 0);
    event(&mut old, BOOK, "tee.request.closed", on_chain.clone());
    let mut s = fresh();
    s.restore_state(&old.take_state().unwrap()).unwrap();
    seed(&mut s);
    view_update(&mut s, NOW, deal_events(5 + 3 * 206));
    event(&mut s, BOOK, "tee.request.closed", on_chain);
    signed(&mut s);
    err(s.admit(request(1)), 410, "closed");
    err(s.admit(request(1026)), 410, "closed");
    assert!(s.admit(request(3)).is_ok());
}

#[test]
fn p8_offer_uses_admitted_provider_pair_and_miner_signature() {
    let mut s = fresh();
    seed(&mut s);
    // A fresh status transition triggers the first offer when all prerequisites hold.
    s.update_status(status(256, 4, true)).unwrap();
    let actions = s.tick();
    let (model, body) = actions
        .into_iter()
        .find_map(|a| {
            if let Action::SignOffer { model, body } = a {
                Some((model, body))
            } else {
                None
            }
        })
        .expect("miner signs offer");
    assert_eq!(model, MODEL);
    assert_eq!(body["provider"], PROVIDER);
    assert_eq!(body["model"], MODEL);
    assert_eq!(
        body["rates"],
        one_row(
            &config()["models"][MODEL][PROVIDER]["prices"],
            CONTEXT_LENGTH.into()
        )
    );
    assert_eq!(body["book"], hex::encode(BOOK));
    assert_eq!(body["wallet_pubkey"], hex::encode(WALLET));
    s.signed_offer(
        &model,
        json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])}),
    )
    .unwrap();
    let sell = wallets(s.tick())
        .into_iter()
        .find(|c| c.method == "sell")
        .unwrap();
    assert_eq!(sell.to, BOOK);
    assert_eq!(sell.body["signed_at"], NOW);
    assert_eq!(sell.body["offer_sig"], hex::encode([0x61; 64]));
}

/// P8, T §4, §11.3: the measured OpenAI Chat Completions adapter serves only a
/// granted endpoint and the exact models its discovery lists. An endpoint
/// that the miner's status does not report, or a model that the endpoint's
/// discovery does not list, is never offered, even if the config selects it.
#[test]
fn p8_an_endpoint_or_model_the_miner_adapter_does_not_serve_never_offers() {
    let mut no_endpoint = status(256, 4, true);
    no_endpoint["profiles"]
        .as_object_mut()
        .unwrap()
        .remove(PROVIDER);
    let mut no_model = status(256, 4, true);
    no_model["profiles"][PROVIDER]["models"] = json!(["other"]);
    let offers = |s: &mut Seller| {
        s.tick()
            .iter()
            .any(|a| matches!(a, Action::SignOffer { .. }))
    };
    for served in [no_endpoint, no_model] {
        let mut s = fresh();
        seed(&mut s);
        s.update_status(served).unwrap();
        assert!(!offers(&mut s));
        s.update_status(status(256, 4, true)).unwrap();
        assert!(offers(&mut s));
    }
}

#[test]
fn p8_withdraws_at_either_last_slot_or_failed_probe_and_returns_immediately() {
    for (global, profile, probe) in [(0, 4, true), (256, 0, true), (256, 4, false)] {
        let mut s = fresh();
        seed(&mut s);
        signed(&mut s);
        s.update_status(status(global, profile, probe)).unwrap();
        assert!(wallets(s.tick())
            .iter()
            .any(|c| c.to == BOOK && c.method == "withdraw"));
        withdrawn(&mut s, BOOK);
        s.update_status(status(256, 4, true)).unwrap();
        assert!(s
            .tick()
            .iter()
            .any(|a| matches!(a, Action::SignOffer { .. })));
    }
}

/// P8, P10: a deal whose stream has a `tee.stream.failed` event was not
/// created (B5): it ends for the slot count, so a model with `deals` = 1
/// offers again, a restart that reads the same events reaches the same count,
/// and the deal is never served.
#[test]
fn p8_p10_a_deal_whose_stream_failed_ends_for_the_slot_count_and_is_never_served() {
    let start = || {
        let mut s = fresh();
        seed(&mut s);
        let mut one = config();
        one["models"][MODEL][PROVIDER]["deals"] = json!(1);
        s.configure(&serde_json::to_vec(&one).unwrap()).unwrap();
        s
    };
    let offers = |s: &mut Seller| {
        s.tick()
            .iter()
            .any(|a| matches!(a, Action::SignOffer { .. }))
    };
    let failed = json!({"stream":hex::encode(STREAM),"amount":"100"});
    let mut s = start();
    let sell = signed(&mut s)
        .into_iter()
        .find(|c| c.method == "sell")
        .unwrap();
    s.sent(&sell);
    stored(&mut s, &sell);
    // The order of the one deal depletes the offer and takes the last slot.
    event(&mut s, BOOK, "tee.offer.deleted", stored_data(&sell));
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    assert!(!offers(&mut s));
    event(&mut s, BOOK, "tee.stream.failed", failed.clone());
    assert!(offers(&mut s));
    err(s.admit(request(1)), 410, "closed");
    // A restart reads the same events and reaches the same count.
    let mut restarted = start();
    event(
        &mut restarted,
        BOOK,
        "tee.stream.deployed",
        deployed(STREAM),
    );
    event(
        &mut restarted,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    assert!(!offers(&mut restarted));
    event(&mut restarted, BOOK, "tee.stream.failed", failed);
    assert!(offers(&mut restarted));
    err(restarted.admit(request(1)), 410, "closed");
}

/// P8: the slot of a closing deal is free again only when its running request has ended: until then
/// it is not offered, although the other deal of the provider is idle.
#[test]
fn p8_a_closing_deal_keeps_its_slot_until_its_request_ends() {
    let mut s = fresh();
    seed(&mut s);
    for deal in [STREAM, stream_address(BOOK, 0x25)] {
        event(&mut s, BOOK, "tee.stream.deployed", deployed(deal));
        event(&mut s, BOOK, "tee.stream.rates", rates(&deal_fields(deal)));
    }
    event(&mut s, STREAM, "tee.stream.funded", json!({"amount":1000}));
    s.stream_balance(STREAM, Some(keep() + 1000));
    event(&mut s, STREAM, "tee.stream.handover", handover());
    let of_two = |busy: u32| {
        let mut slots = status(256, 4, true);
        slots["profiles"][PROVIDER]["slots"] = json!({"max":2,"busy":busy,"free":2 - busy});
        slots
    };
    let offers = |s: &mut Seller| {
        s.tick()
            .iter()
            .any(|a| matches!(a, Action::SignOffer { .. }))
    };
    s.update_status(of_two(0)).unwrap();
    let running = s.admit(request(1)).unwrap();
    event(
        &mut s,
        STREAM,
        "tee.stream.closing",
        json!({"requested_at":NOW+1200}),
    );
    s.update_status(of_two(1)).unwrap();
    assert!(!offers(&mut s));
    s.finish(&running, Some(certificate(STREAM, 1, 1)), true)
        .unwrap();
    s.update_status(of_two(0)).unwrap();
    assert!(offers(&mut s));
}

#[test]
fn p8_a_withdraw_does_not_release_funds_until_the_offer_deleted_event() {
    let mut s = fresh();
    seed(&mut s);
    let sell = signed(&mut s)
        .into_iter()
        .find(|c| c.method == "sell")
        .unwrap();
    assert_eq!(sell.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
    s.sent(&sell);
    stored(&mut s, &sell);
    // The last slot is taken and the wallet executes the `withdraw` (W1).
    s.update_status(status(256, 0, true)).unwrap();
    assert!(wallets(s.tick()).iter().any(|c| c.method == "withdraw"));
    withdrawn(&mut s, BOOK);
    // A wallet event confirms the send. Until the book event reconciles the
    // four stored fees (B1), no sell is signed or sent.
    s.update_status(status(256, 1, true)).unwrap();
    assert!(!s
        .tick()
        .iter()
        .any(|a| matches!(a, Action::SignOffer { .. })
            || matches!(a, Action::Wallet(c) if c.method == "sell")));
    event(&mut s, BOOK, "tee.offer.deleted", stored_data(&sell));
    let again = sell_at(&mut s, NOW + 2);
    assert_eq!(again.value, OFFER_RENT + DEAL_NETWORK_FEE);
    s.sent(&again);
    // The booked sell funds the free slot. Its renewal carries only rent.
    stored(&mut s, &again);
    clock(&mut s, NOW + 160);
    s.update_status(probed(256, 1, NOW + 160)).unwrap();
    assert!(s
        .tick()
        .iter()
        .any(|a| matches!(a, Action::SignOffer { .. })));
    s.signed_offer(
        MODEL,
        json!({"signed_at":NOW + 160,"offer_sig":hex::encode([0x61;64])}),
    )
    .unwrap();
    let replaced = wallets(s.tick())
        .into_iter()
        .find(|c| c.method == "sell")
        .unwrap();
    assert_eq!(replaced.value, OFFER_RENT);
}

/// P8: a `tee.offer.deleted` event concerns only the offer with its
/// `signed_at`. The deletion of the withdrawn offer X, read while the funded
/// `sell` Y is pending, keeps Y active, so no other `sell` is sent.
#[test]
fn p8_a_deletion_read_while_a_funded_sell_is_pending_keeps_the_active_offer() {
    let mut s = fresh();
    seed(&mut s);
    let signs = |s: &mut Seller| {
        s.tick()
            .iter()
            .any(|a| matches!(a, Action::SignOffer { .. }))
    };
    let x = sell_at(&mut s, NOW);
    s.sent(&x);
    stored(&mut s, &x);
    s.update_status(status(256, 0, true)).unwrap();
    let withdraw = wallets(s.tick())
        .into_iter()
        .find(|c| c.method == "withdraw")
        .unwrap();
    s.sent(&withdraw);
    withdrawn(&mut s, BOOK);
    event(&mut s, BOOK, "tee.offer.deleted", stored_data(&x));
    s.update_status(status(256, 4, true)).unwrap();
    let y = sell_at(&mut s, NOW + 1);
    assert_eq!(y.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
    s.sent(&y);
    event(&mut s, BOOK, "tee.offer.deleted", stored_data(&x));
    assert!(!signs(&mut s), "Y stays the model's active offer");
    stored(&mut s, &y);
    assert!(!signs(&mut s));
    // Y's own deletion ends it.
    event(&mut s, BOOK, "tee.offer.deleted", stored_data(&y));
    assert!(signs(&mut s));
}

/// P8: a `tee.offer.deleted` concerns only the offer with its `signed_at`.
/// The deletion of the older offer X, read after the new offer Y was stored,
/// neither ends Y nor changes the count that Y holds.
#[test]
fn p8_a_deletion_of_an_older_offer_read_after_a_new_offer_was_stored_does_not_end_it() {
    let mut s = fresh();
    seed(&mut s);
    let x = sell_at(&mut s, NOW);
    assert_eq!(x.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
    s.sent(&x);
    stored(&mut s, &x);
    let mut changed = config();
    changed["models"][MODEL][PROVIDER]["prices"] = json!([2_000_000, 250_000, 2_000_000]);
    s.configure(&serde_json::to_vec(&changed).unwrap()).unwrap();
    let y = sell_at(&mut s, NOW + 1);
    assert_eq!(y.value, OFFER_RENT, "the count covers every free slot");
    s.sent(&y);
    stored(&mut s, &y);
    event(&mut s, BOOK, "tee.offer.deleted", stored_data(&x));
    assert!(
        !s.tick()
            .iter()
            .any(|a| matches!(a, Action::SignOffer { .. })),
        "Y stays the model's active offer"
    );
    clock(&mut s, NOW + 160);
    s.update_status(probed(256, 4, NOW + 160)).unwrap();
    assert_eq!(
        sell_at(&mut s, NOW + 160).value,
        OFFER_RENT,
        "Y keeps its funds"
    );
}

/// P8: a `tee.offer.deleted` with the active offer's `signed_at` ends it, and
/// the seller program offers again at once with new funds.
#[test]
fn p8_a_deletion_with_the_active_signed_at_ends_the_offer() {
    let mut s = fresh();
    seed(&mut s);
    let x = sell_at(&mut s, NOW);
    s.sent(&x);
    stored(&mut s, &x);
    assert!(!s
        .tick()
        .iter()
        .any(|a| matches!(a, Action::SignOffer { .. })));
    event(&mut s, BOOK, "tee.offer.deleted", stored_data(&x));
    assert_eq!(
        sell_at(&mut s, NOW + 1).value,
        OFFER_RENT + 4 * DEAL_NETWORK_FEE
    );
}

/// P8, P19: deleting the depleted offer invalidates the funding of a
/// rent-only sell that has not gone out yet.
#[test]
fn p8_an_order_deletion_invalidates_a_queued_rent_only_sell() {
    let mut s = fresh();
    seed(&mut s);
    s.update_status(status(256, 1, true)).unwrap();
    let x = sell_at(&mut s, NOW);
    assert_eq!(x.value, OFFER_RENT + DEAL_NETWORK_FEE);
    s.sent(&x);
    stored(&mut s, &x);
    clock(&mut s, NOW + 299);
    s.update_status(probed(256, 1, NOW + 299)).unwrap();
    let y = sell_at(&mut s, NOW + 299);
    assert_eq!(y.value, OFFER_RENT);
    event(&mut s, BOOK, "tee.offer.deleted", stored_data(&x));
    assert!(!s.call_allowed(&y));
    s.dropped(&y);
    let again = sell_at(&mut s, NOW + 300);
    assert_eq!(again.value, OFFER_RENT + DEAL_NETWORK_FEE);
}

#[test]
fn p8_a_sell_that_is_not_sent_leaves_no_active_offer_and_no_pending_funding() {
    let mut s = fresh();
    seed(&mut s);
    let sell = signed(&mut s)
        .into_iter()
        .find(|c| c.method == "sell")
        .unwrap();
    assert_eq!(sell.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
    // The last slot is taken before the wallet sends it, so it is not sent.
    s.update_status(status(256, 0, true)).unwrap();
    assert!(!s.call_allowed(&sell));
    s.dropped(&sell);
    // A slot frees: the model is offered at once, with the funds of every
    // free slot.
    s.update_status(status(256, 4, true)).unwrap();
    assert!(s
        .tick()
        .iter()
        .any(|a| matches!(a, Action::SignOffer { .. })));
    s.signed_offer(
        MODEL,
        json!({"signed_at":NOW + 1,"offer_sig":hex::encode([0x61;64])}),
    )
    .unwrap();
    let again = wallets(s.tick())
        .into_iter()
        .find(|c| c.method == "sell")
        .unwrap();
    assert_eq!(again.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
}

#[test]
fn p8_config_and_parameter_changes_replace_or_remove_offers_at_once() {
    let mut s = fresh();
    seed(&mut s);
    signed(&mut s);
    let mut c = config();
    c["models"][MODEL][PROVIDER]["prices"] = json!([2_000_000, 250_000, 3_000_000]);
    s.configure(&serde_json::to_vec(&c).unwrap()).unwrap();
    assert!(s.tick().iter().any(
        |a| matches!(a,Action::SignOffer{body,..} if body["rates"]==one_row(&c["models"][MODEL][PROVIDER]["prices"], CONTEXT_LENGTH.into()))
    ));
    // P2: a new configured context bound is offered at once.
    c["models"][MODEL][PROVIDER]["context_length"] = json!(999);
    s.configure(&serde_json::to_vec(&c).unwrap()).unwrap();
    assert!(s
        .tick()
        .iter()
        .any(|a| matches!(a,Action::SignOffer{body,..} if read_rates(&body["rates"]).context_length()==999)));
    // T §4, §9.4: an undiscovered model or a revoked endpoint withdraws at once.
    for undiscovered in [false, true] {
        let mut s = fresh();
        seed(&mut s);
        signed(&mut s);
        let mut current = status(256, 4, true);
        if undiscovered {
            current["profiles"][PROVIDER]["models"] = json!([]);
        } else {
            current["profiles"] = json!({});
        }
        s.update_status(current).unwrap();
        assert!(wallets(s.tick()).iter().any(|c| c.method == "withdraw"));
    }
    c["models"] = json!({});
    s.configure(&serde_json::to_vec(&c).unwrap()).unwrap();
    assert!(wallets(s.tick()).iter().any(|c| c.method == "withdraw"));
}

#[test]
fn p8_offer_renewal_uses_signed_at_and_latest_lifetime() {
    let mut s = fresh();
    seed(&mut s);
    s.update_status(status(256, 1, true)).unwrap();
    let x = sell_at(&mut s, NOW);
    s.sent(&x);
    stored(&mut s, &x);
    let mut m = market();
    m["offer_lifetime_s"] = json!(400);
    event(&mut s, PARAMETERS, "tee.params.market", json!({"market":m}));
    s.update_status(probed(256, 1, NOW + 9)).unwrap();
    // P8: the stored offer is renewed at half of the latest lifetime, counted from `signed_at`.
    let mut signs = |at| {
        clock(&mut s, at);
        s.tick()
            .iter()
            .any(|a| matches!(a, Action::SignOffer { .. }))
    };
    assert_eq!([signs(NOW + 199), signs(NOW + 200)], [false, true]);
}

/// M B1, P8: no version ends before the latest expiry that the Book stored, which refuses such a
/// version also after the withdrawal of the offer. After a shorter latest lifetime the live offer
/// stays as it is, also at new prices, until its successor ends no earlier.
#[test]
fn p8_a_shorter_lifetime_renews_the_offer_when_its_successor_ends_no_earlier() {
    for case in ["renewed", "priced", "deleted"] {
        let mut s = fresh();
        seed(&mut s);
        s.update_status(status(256, 1, true)).unwrap();
        let x = sell_at(&mut s, NOW);
        assert_eq!(x.body["expires_at"], NOW + 300);
        s.sent(&x);
        stored(&mut s, &x);
        let mut m = market();
        m["offer_lifetime_s"] = json!(20);
        event(&mut s, PARAMETERS, "tee.params.market", json!({"market":m}));
        s.update_status(probed(256, 1, NOW + 9)).unwrap();
        if case == "priced" {
            let mut dearer = config();
            dearer["models"][MODEL][PROVIDER]["prices"] = json!([2_000_000, 250_000, 2_000_000]);
            s.configure(&serde_json::to_vec(&dearer).unwrap()).unwrap();
        }
        if case == "deleted" {
            event(&mut s, BOOK, "tee.offer.deleted", stored_data(&x));
        }
        for at in [NOW + 10, NOW + 150, NOW + 279] {
            clock(&mut s, at);
            let actions = s.tick();
            let signs = |a: &Action| matches!(a, Action::SignOffer { .. });
            assert!(!actions.iter().any(signs), "{case} at {at}");
            assert!(
                !wallets(actions).iter().any(|c| c.to == BOOK),
                "{case} at {at}"
            );
        }
        clock(&mut s, NOW + 280);
        let y = sell_at(&mut s, NOW + 280);
        assert_eq!(y.body["expires_at"], NOW + 300, "{case}");
    }
}

/// M B1, P8: a registration that ends before the live offer is an earlier eligibility cutoff: the
/// offer is not renewed to that end, and is withdrawn at it.
#[test]
fn p8_an_offer_is_withdrawn_when_a_registration_ends_before_it() {
    let mut s = fresh();
    seed(&mut s);
    s.update_status(status(256, 1, true)).unwrap();
    let x = sell_at(&mut s, NOW);
    s.sent(&x);
    stored(&mut s, &x);
    let shorter = registration(NOW + 1, NOW + 200);
    event(&mut s, SELLER_WALLET, "tee.registration_v2", shorter);
    s.update_status(probed(256, 1, NOW + 9)).unwrap();
    let mut actions = |at| {
        clock(&mut s, at);
        let actions = s.tick();
        let signs = |a: &Action| matches!(a, Action::SignOffer { .. });
        let signed = actions.iter().any(signs);
        let withdraws = wallets(actions).iter().any(|c| c.method == "withdraw");
        (signed, withdraws)
    };
    assert_eq!(actions(NOW + 150), (false, false));
    assert_eq!(actions(NOW + 200), (false, true));
}

#[test]
fn p10_known_deal_admission_preserves_body_and_derives_g1_g2_independently() {
    let s = ready(1000);
    let request = request(0x0102030405060708);
    let a = s.admit(request.clone()).unwrap();
    assert_eq!(a.context, context(STREAM, 0x0102030405060708));
    assert_eq!(a.deal, STREAM);
    assert_eq!(a.n, 0x0102030405060708);
    assert_eq!(a.body, request.body);
    assert_eq!(a.profile, PROVIDER);
    assert_eq!(a.model, MODEL);
    assert!(a.stream);
    assert_eq!(a.cost, 204);
}

#[test]
fn p10_and_p14_named_refusals_do_not_create_certificates() {
    let mut s = ready(1000);
    let mut bad = request(1);
    bad.sig = hex::encode([0; 64]);
    err(s.admit(bad), 401, "bad_signature");
    let mut bad = request(1);
    bad.deal = hex::encode([0x55; 64]);
    err(s.admit(bad), 401, "unknown_deal");
    let mut bad = request(1);
    bad.n = "0".into();
    err(s.admit(bad), 410, "closed");
    s.admit(request(1)).unwrap();
    err(s.admit(request(1)), 410, "closed");
    event(
        &mut s,
        STREAM,
        "tee.stream.closing",
        json!({"requested_at":NOW+1200}),
    );
    err(s.admit(request(2)), 410, "closed");
    assert!(!wallets(s.tick())
        .iter()
        .any(|c| matches!(c.method.as_str(), "invoice" | "refusal")));
}

#[test]
fn p9_p14_strict_header_and_body_parsing_bounds() {
    for mutate in 0..12 {
        let s = ready(1000);
        let mut r = request(1);
        match mutate {
            0 => r.deal = "AA".repeat(64),
            1 => r.deal = "ab".repeat(63),
            2 => r.sig = "AA".repeat(64),
            3 => r.sig = "aa".repeat(63),
            4 => r.n = "18446744073709551616".into(),
            5 => r.n = "-1".into(),
            6 => r.n = "1x".into(),
            7 => r.body = b"[]".to_vec(),
            8 => r.body = b"{".to_vec(),
            9 => r.body = br#"{"messages":[]}"#.to_vec(),
            10 => r.body = format!("{}0{}", "[".repeat(129), "]".repeat(129)).into_bytes(),
            11 => r.body = br#"{"model":"canonical","model":"foreign","messages":[]}"#.to_vec(),
            _ => unreachable!(),
        }
        err(s.admit(r), 400, "malformed");
    }
    let s = ready(1000);
    let mut r = request(1);
    r.body = vec![b' '; 4 * 1024 * 1024 + 1];
    err(s.admit(r), 413, "too_large");
}

#[test]
fn p10_the_deal_bounds_the_view_lag_and_both_registration_and_clock_are_required() {
    for reason in 0..3 {
        let mut s = ready(1000);
        match reason {
            // S5: 1,200 s after the seller's last message, less the 300 s of a message.
            0 => s.set_monotonic_ms(900_001),
            1 => {
                // A read whose block is not newer does not restart the lag.
                s.set_monotonic_ms(900_001);
                s.check_clock(NOW * 1000, NOW * 1000).unwrap();
            }
            _ => clock(&mut s, NOW + 86400),
        }
        err(s.admit(request(1)), 503, "not_ready");
    }
    let mut s = ready(1000);
    s.set_monotonic_ms(900_000);
    assert!(s.admit(request(1)).is_ok());
}

#[test]
fn p10_admission_is_atomic_under_concurrency_for_money_and_request_number() {
    for same_number in [false, true] {
        let s = Arc::new(Mutex::new(ready(211)));
        let barrier = Arc::new(Barrier::new(9));
        let handles: Vec<_> = (1..=8)
            .map(|n| {
                let s = s.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    s.lock()
                        .unwrap()
                        .admit(request(if same_number { 1 } else { n }))
                })
            })
            .collect();
        barrier.wait();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        for r in results.into_iter().filter(|r| r.is_err()) {
            err(
                r,
                if same_number { 410 } else { 402 },
                if same_number { "closed" } else { "not_covered" },
            );
        }
    }
}

#[test]
fn p10_reserve_rounding_u128_and_request_max_tokens_use_frozen_terms() {
    // max_tokens 10: reserve 110, commission ceil(0.55) = 1, payout 3.
    let s = ready(114);
    let mut r = request(1);
    r.body = br#"{"model":"canonical","messages":[],"max_tokens":10,"stream":false}"#.to_vec();
    let a = s.admit(r).unwrap();
    assert_eq!(a.cost, 114);
    assert!(!a.stream);
    let s = ready(113);
    let mut r = request(1);
    r.body = br#"{"model":"canonical","max_tokens":10}"#.to_vec();
    err(s.admit(r), 402, "not_covered");
    let mut s = ready(1000);
    // A later offered context length leaves the open deal's frozen terms.
    let mut c = config();
    c["models"][MODEL][PROVIDER]["context_length"] = json!(999);
    s.configure(&serde_json::to_vec(&c).unwrap()).unwrap();
    assert_eq!(
        s.admit(request(1)).unwrap().cost,
        204,
        "open deal keeps context_length=100"
    );
    let mut s = fresh();
    seed(&mut s);
    let mut terms = deal_fields(STREAM);
    terms["prices"] = json!([u64::MAX, 0, u64::MAX]);
    terms["context_length"] = json!(u32::MAX);
    event(&mut s, BOOK, "tee.stream.deployed", pack(&terms));
    event(&mut s, BOOK, "tee.stream.rates", rates(&terms));
    event(&mut s, STREAM, "tee.stream.handover", handover());
    event(
        &mut s,
        STREAM,
        "tee.stream.funded",
        json!({"amount":u64::MAX}),
    );
    s.stream_balance(STREAM, Some(keep() + u128::from(u64::MAX)));
    let numerator = (u32::MAX as u128) * (u64::MAX as u128);
    assert!(numerator.div_ceil(1_000_000) + 3 > u64::MAX as u128);
    err(s.admit(request(1)), 402, "not_covered");
    let mut s = fresh();
    seed(&mut s);
    let mut terms = deal_fields(STREAM);
    terms["prices"] = json!([u64::MAX, 0, u64::MAX]);
    event(&mut s, BOOK, "tee.stream.deployed", pack(&terms));
    event(&mut s, BOOK, "tee.stream.rates", rates(&terms));
    event(&mut s, STREAM, "tee.stream.handover", handover());
    event(
        &mut s,
        STREAM,
        "tee.stream.funded",
        json!({"amount":u64::MAX}),
    );
    s.stream_balance(STREAM, Some(keep() + u128::from(u64::MAX)));
    assert_eq!(s.admit(request(1)).unwrap().cost, {
        let reserve = (100u128 * u64::MAX as u128).div_ceil(1_000_000);
        reserve + (reserve * 5).div_ceil(1000) + 3
    });
}

/// G3, P10: a provider may answer up to `max_completion_tokens` instead of `max_tokens`, so a body
/// that sets it has the reserve without `max_tokens`; the check of `max_tokens` stays.
#[test]
fn p10_a_body_with_max_completion_tokens_has_the_reserve_without_max_tokens() {
    let body = |members: &str| {
        let mut r = request(1);
        r.body = format!(r#"{{"model":"canonical",{members},"messages":[]}}"#).into_bytes();
        r
    };
    for (members, cost) in [
        (r#""max_tokens":1,"max_completion_tokens":100"#, 204),
        (r#""max_completion_tokens":100,"max_tokens":1"#, 204),
        (r#""max_tokens":1,"max\u005fcompletion_tokens":100"#, 204),
        (r#""max_tokens":1,"max_completion_tokens":"100""#, 204),
        (r#""max_completion_tokens":1"#, 204),
        (r#""max_tokens":1,"max_completion_tokens":null"#, 105),
        (r#""max_completion_tokens":null,"max_tokens":1"#, 105),
        (r#""max_tokens":1"#, 105),
        (r#""max_completion_tokens":null"#, 204),
    ] {
        let covered = ready(cost).admit(body(members)).unwrap();
        assert_eq!(covered.cost, u128::from(cost), "{members}");
        let refused = ready(cost - 1).admit(body(members)).expect_err(members);
        assert_eq!((refused.status, refused.code), (402, "not_covered"));
    }
    for (members, status, code) in [
        (
            r#""max_tokens":101,"max_completion_tokens":1"#,
            413,
            "too_large",
        ),
        (
            r#""max_tokens":null,"max_completion_tokens":1"#,
            413,
            "too_large",
        ),
        (
            r#""max_completion_tokens":1,"max_completion_tokens":1"#,
            400,
            "malformed",
        ),
    ] {
        err(ready(1000).admit(body(members)), status, code);
    }
}

/// G3, P10: two requests at once whose `max_tokens` alone would fit the deal together, but whose
/// answers may run to `max_completion_tokens`: the second one is not covered.
#[test]
fn p10_a_second_request_is_not_covered_beside_an_open_max_completion_tokens() {
    let of = |n| {
        let mut r = request(n);
        r.body =
            br#"{"model":"canonical","messages":[],"max_tokens":1,"max_completion_tokens":100}"#
                .to_vec();
        r
    };
    let s = ready(2 * 105);
    assert_eq!(s.admit(of(1)).unwrap().cost, 204);
    err(s.admit(of(2)), 402, "not_covered");
}

/// M P3, L1311: a request on a deal of a pair that the accepted `config` no
/// longer sells is refused; the pair sold again serves it.
#[test]
fn p3_a_request_for_a_pair_no_longer_configured_is_refused() {
    let mut s = ready(1000);
    let mut other = config();
    other["models"] = json!({"other":other["models"][MODEL].take()});
    s.configure(&serde_json::to_vec(&other).unwrap()).unwrap();
    err(s.admit(request(1)), 401, "unknown_deal");
    s.configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();
    s.admit(request(1)).unwrap();
}

/// P10, T §4: a granted endpoint has no request overrides: the body's own
/// `max_tokens` is checked against the deal and the bytes are forwarded
/// unchanged.
#[test]
fn p10_checks_body_max_tokens_without_modifying_forwarded_bytes() {
    for (body, accepted) in [
        (json!({"model":MODEL,"max_tokens":101}), false),
        (json!({"model":MODEL,"max_tokens":100}), true),
        (json!({"model":MODEL}), true),
    ] {
        let s = ready(1000);
        let mut r = request(1);
        r.body = serde_json::to_vec(&body).unwrap();
        if accepted {
            assert_eq!(s.admit(r.clone()).unwrap().body, r.body);
        } else {
            err(s.admit(r), 413, "too_large");
        }
    }
}

#[test]
fn g8_accounting_charges_each_fee_once_and_holds_certified_cost_until_book_event() {
    let mut s = ready(209);
    let a = s.admit(request(1)).unwrap();
    err(s.admit(request(2)), 402, "not_covered");
    s.finish(&a, Some(certificate(STREAM, 1, 1)), true).unwrap();
    err(s.admit(request(2)), 402, "not_covered");
    event(&mut s, BOOK, "tee.request.closed", closed(STREAM, 1, 1, 20));
    s.stream_balance(STREAM, Some(keep() + 209 - 24));
    err(s.admit(request(2)), 402, "not_covered"); // 209-(20+1+3) = 185, below 204.
    event(&mut s, STREAM, "tee.stream.funded", json!({"amount":24})); // no rent again.
    s.stream_balance(STREAM, Some(keep() + 209));
    assert_eq!(s.admit(request(2)).unwrap().cost, 204);
    err(s.admit(request(3)), 402, "not_covered");
}

#[test]
fn p10_no_certificate_releases_money_immediately_but_number_stays_used() {
    let s = ready(211);
    let a = s.admit(request(1)).unwrap();
    assert!(s.finish(&a, None, false).unwrap().is_empty());
    err(s.admit(request(1)), 410, "closed");
    assert!(s.admit(request(2)).is_ok());
}

#[test]
fn p10_g8_refusal_holds_the_number_until_finality_with_zero_pay() {
    let mut s = ready(216);
    let a = s.admit(request(1)).unwrap();
    s.finish(&a, Some(certificate(STREAM, 1, 4)), false)
        .unwrap();
    err(s.admit(request(1)), 410, "closed");
    assert!(s.admit(request(2)).is_ok());
    event(&mut s, BOOK, "tee.request.closed", closed(STREAM, 1, 4, 0));
    err(s.admit(request(3)), 402, "not_covered");
    event(&mut s, BOOK, "tee.request.closed", closed(STREAM, 2, 1, 20));
    assert!(s.admit(request(3)).is_ok());
}

#[test]
fn p10_every_event_is_bound_to_its_canon_emitter() {
    let impostor = [0x70; 64];
    for (name, data) in [
        ("tee.stream.closing", json!({"requested_at":NOW+1200})),
        (
            "tee.stream.ended",
            json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET)}),
        ),
        ("tee.registration_v2", registration(NOW, NOW)),
        ("tee.params.market", json!({"market":null})),
    ] {
        let mut s = ready(211);
        let _ = s.observe(Event {
            chain_order: String::new(),
            id: event_id(),
            source: impostor,
            name: name.into(),
            data,
            block_time: NOW,
        });
        assert!(
            s.admit(request(1)).is_ok(),
            "forged {name} must not mutate state"
        );
    }
    let mut s = ready(211);
    s.admit(request(1)).unwrap();
    for (source, name, data) in [
        (BOOK, "tee.stream.funded", json!({"amount":10000})),
        (STREAM, "tee.request.closed", closed(STREAM, 1, 4, 0)),
    ] {
        let _ = s.observe(Event {
            chain_order: String::new(),
            id: event_id(),
            source,
            name: name.into(),
            data,
            block_time: NOW,
        });
        err(s.admit(request(2)), 402, "not_covered");
    }
    let mut s = fresh();
    seed(&mut s);
    let _ = s.observe(Event {
        chain_order: String::new(),
        id: event_id(),
        source: impostor,
        name: "tee.stream.deployed".into(),
        data: deployed(STREAM),
        block_time: NOW,
    });
    err(s.admit(request(1)), 401, "unknown_deal");
}

#[test]
fn g8_event_identity_deduplicates_replay_but_preserves_distinct_identical_funding() {
    let mut s = ready(211);
    s.admit(request(1)).unwrap();
    let funding = Event {
        chain_order: String::new(),
        id: event_id(),
        source: STREAM,
        name: "tee.stream.funded".into(),
        data: json!({"amount":208}),
        block_time: NOW,
    };
    s.observe(funding.clone()).unwrap();
    s.observe(funding).unwrap();
    // X1: the chain executed that funding once.
    s.stream_balance(STREAM, Some(keep() + 211 + 208));
    assert!(s.admit(request(2)).is_ok());
    err(s.admit(request(3)), 402, "not_covered");
    event(&mut s, STREAM, "tee.stream.funded", json!({"amount":208}));
    s.stream_balance(STREAM, Some(keep() + 211 + 2 * 208));
    assert!(
        s.admit(request(3)).is_ok(),
        "same payload with a distinct identity is another real funding"
    );
    let close = Event {
        chain_order: String::new(),
        id: event_id(),
        source: BOOK,
        name: "tee.request.closed".into(),
        data: closed(STREAM, 1, 1, 20),
        block_time: NOW,
    };
    s.observe(close.clone()).unwrap();
    s.observe(close).unwrap();
    let deployment = Event {
        chain_order: String::new(),
        id: event_id(),
        source: BOOK,
        name: "tee.stream.deployed".into(),
        data: deployed(STREAM),
        block_time: NOW,
    };
    s.observe(deployment.clone()).unwrap();
    s.observe(deployment).unwrap();
    err(s.admit(request(1)), 410, "closed");
}

#[test]
fn g8_initial_funding_before_deploy_callback_is_not_lost() {
    let mut s = fresh();
    seed(&mut s);
    event(&mut s, STREAM, "tee.stream.funded", json!({"amount":211}));
    event(&mut s, STREAM, "tee.stream.handover", handover());
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    s.stream_balance(STREAM, Some(keep() + 211));
    assert!(s.admit(request(1)).is_ok());
    err(s.admit(request(2)), 402, "not_covered");
}

#[test]
fn p3_replayed_old_deployment_is_not_served_with_new_seller_tls_identity() {
    let mut s = fresh();
    seed(&mut s);
    let mut old = deal_fields(STREAM);
    old["tls_spki_sha256"] = json!(hex::encode([0x77; 32]));
    let old = pack(&old);
    let _ = s.observe(Event {
        chain_order: String::new(),
        id: event_id(),
        source: BOOK,
        name: "tee.stream.deployed".into(),
        data: old,
        block_time: NOW,
    });
    err(s.admit(request(1)), 401, "unknown_deal");
}

#[test]
fn p10_deployment_must_match_seller_wallet_miner_tls_model_book() {
    for field in ["seller_wallet", "miner_pubkey", "tls_spki_sha256"] {
        let mut s = fresh();
        seed(&mut s);
        let mut data = deal_fields(STREAM);
        data[field] = json!(if field == "seller_wallet" {
            hex::encode([1; 64])
        } else {
            hex::encode([1; 32])
        });
        let data = pack(&data);
        let _ = s.observe(Event {
            chain_order: String::new(),
            id: event_id(),
            source: BOOK,
            name: "tee.stream.deployed".into(),
            data,
            block_time: NOW,
        });
        err(s.admit(request(1)), 401, "unknown_deal");
    }
}

#[test]
fn p12_all_five_certificate_statuses_choose_exact_wallet_call() {
    for (status, certified, method) in [
        (1, true, "invoice"),
        (6, true, "invoice"),
        (3, false, "refusal"),
        (4, false, "refusal"),
        (5, false, "refusal"),
    ] {
        let s = ready(1000);
        let a = s.admit(request(7)).unwrap();
        let cert = certificate(STREAM, 7, status);
        let calls = s.finish(&a, Some(cert.clone()), certified).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].to, STREAM);
        assert_eq!(calls[0].method, method);
        assert_eq!(calls[0].body["n"], 7);
        assert_eq!(calls[0].body["cert"], cert);
    }
    let s = ready(1000);
    let a = s.admit(request(7)).unwrap();
    // The probe certificate stays with the miner: no call of any method.
    assert!(s
        .finish(&a, Some(certificate(STREAM, 7, 2)), true)
        .unwrap_or_default()
        .is_empty());
}

/// Formal case TM-17.N10, technical sections 12.1 and 12.3, market P12: the seller program checks
/// the miner's signature over all bytes of the TMU5 preimage before it chooses a wallet call.
/// Under the original signature, a change of any one byte of the preimage or of the signature is
/// refused with no call; the unchanged certificate then gives the one invoice of the request.
#[test]
fn tm17_n10_a_certificate_changed_in_any_byte_gives_no_wallet_call() {
    let s = ready(1000);
    let a = s.admit(request(7)).unwrap();
    let cert = certificate(STREAM, 7, 1);
    let preimage = hex::decode(cert["preimage"].as_str().unwrap()).unwrap();
    let sig = hex::decode(cert["sig"].as_str().unwrap()).unwrap();
    assert_eq!((preimage.len(), sig.len()), (125, 64));
    let with = |preimage: &[u8], sig: &[u8]| json!({"preimage":hex::encode(preimage),"sig":hex::encode(sig)});
    for at in 0..preimage.len() {
        let mut changed = preimage.clone();
        changed[at] ^= 0x01;
        assert!(
            s.finish(&a, Some(with(&changed, &sig)), true).is_err(),
            "preimage byte {at}"
        );
    }
    for at in 0..sig.len() {
        let mut changed = sig.clone();
        changed[at] ^= 0x01;
        assert!(
            s.finish(&a, Some(with(&preimage, &changed)), true).is_err(),
            "signature byte {at}"
        );
    }
    let calls = s.finish(&a, Some(cert.clone()), true).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        (
            calls[0].method.as_str(),
            &calls[0].body["n"],
            &calls[0].body["cert"]
        ),
        ("invoice", &json!(7), &cert)
    );
}

/// Formal case TM-20.N11, market G2 and P10: the buyer's one request signature is over
/// SHA-256 of the literal "tee-market/v1/request", NUL and the stream address only, so it signs
/// neither `n` nor the body. The same signature admits several numbers of its deal, with the
/// same body again (the external work may repeat) and with another body; each number keeps its
/// own G1 context and its exact body.
#[test]
fn tm20_n11_one_request_signature_admits_every_number_and_body_of_its_deal() {
    use ed25519_dalek::Signer;
    let s = ready(1000);
    let sig = hex::encode(
        buyer()
            .sign(&sha2::Sha256::digest(
                [b"tee-market/v1/request\0".as_slice(), &STREAM].concat(),
            ))
            .to_bytes(),
    );
    let same = request(1).body;
    let other =
        br#"{"model":"canonical","messages":[{"role":"user","content":"again"}],"stream":true}"#
            .to_vec();
    for (n, body) in [(1, same.clone()), (2, same), (3, other)] {
        let admitted = s
            .admit(BuyerRequest {
                deal: hex::encode(STREAM),
                n: n.to_string(),
                sig: sig.clone(),
                body: body.clone(),
            })
            .unwrap();
        assert_eq!(
            (admitted.n, admitted.context, admitted.body),
            (n, context(STREAM, n), body)
        );
    }
}

/// Formal case TM-20.N10 (refusal then invoice), market P10 and P12: request `n` is finished
/// with one certificate call, once. After its refusal, a later certificate of the same request,
/// even a status 1 one, gives no invoice and no second call.
#[test]
fn tm20_n10_a_refused_request_is_never_invoiced_afterwards() {
    let s = ready(1000);
    let a = s.admit(request(7)).unwrap();
    let calls = s
        .finish(&a, Some(certificate(STREAM, 7, 3)), false)
        .unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "refusal");
    for (status, certified) in [(1, true), (6, true), (3, false)] {
        assert!(s
            .finish(&a, Some(certificate(STREAM, 7, status)), certified)
            .unwrap_or_default()
            .is_empty());
    }
}

#[test]
fn p12_http_success_alone_never_authorizes_invoice() {
    let s = ready(1000);
    let a = s.admit(request(1)).unwrap();
    assert!(!s
        .finish(&a, Some(certificate(STREAM, 1, 1)), false)
        .unwrap_or_default()
        .iter()
        .any(|c| c.method == "invoice"));
}

#[test]
fn p12_disconnect_or_move_and_closing_do_not_drop_an_admitted_invoice() {
    let mut s = ready(1000);
    let a = s.admit(request(1)).unwrap();
    event(
        &mut s,
        STREAM,
        "tee.stream.closing",
        json!({"requested_at":NOW+1200}),
    );
    assert_eq!(
        s.finish(&a, Some(certificate(STREAM, 1, 1)), true).unwrap()[0].method,
        "invoice"
    );
}

#[test]
fn p13_a_block_on_either_side_of_the_guest_clock_admits_and_keeps_offers() {
    // P13: a newer block moves the guest clock forward and an older one
    // leaves it; neither stops admission or withdraws an offer.
    for (guest_ms, block_ms) in [
        (NOW * 1000, NOW * 1000 + 1000),
        (NOW * 1000 + 1001, NOW * 1000 + 1),
        (NOW * 1000, NOW * 1000 + 1001),
        (NOW * 1000 + 5001, NOW * 1000 + 1),
    ] {
        let mut s = ready(1000);
        signed(&mut s);
        s.check_clock(guest_ms, block_ms).unwrap();
        assert!(s.admit(request(1)).is_ok());
        assert!(!wallets(s.tick()).iter().any(|c| c.method == "withdraw"));
    }
}

/// S5, P15: the last bill ends a closing deal at once. An open deal without an answer gets no bill;
/// more than 1,200 s after the seller's last message the ordinary `close` ends it, and so it does a
/// closing deal whose last bill was not accepted.
#[test]
fn p15_the_last_bill_ends_a_closing_deal_and_a_close_a_silent_one() {
    for closing in [false, true] {
        let mut s = ready(1000);
        clock(&mut s, NOW + 10);
        assert!(bills(s.tick()).is_empty());
        if closing {
            let asked = json!({"requested_at":NOW + 10});
            event(&mut s, STREAM, "tee.stream.closing", asked);
        }
        let last = if closing { vec![true] } else { vec![] };
        assert_eq!(bills(s.tick()), last, "closing {closing}");
        clock(&mut s, NOW + 1200);
        let actions = s.tick();
        assert!(bills(actions.clone()).is_empty());
        assert!(!wallets(actions).iter().any(|c| c.method == "close"));
        clock(&mut s, NOW + 1201);
        let actions = s.tick();
        assert!(bills(actions.clone()).is_empty());
        assert!(wallets(actions)
            .iter()
            .any(|c| c.to == STREAM && c.method == "close" && c.body == json!({})));
        assert!(!wallets(s.tick()).iter().any(|c| c.method == "close"));
        err(s.admit(request(1)), 410, "closed");
    }
}

/// S5, P15: only a message of the seller restarts the 1,200 s, neither a funding nor a report that
/// the buyer's own refusal can have made.
#[test]
fn p15_only_a_message_of_the_seller_restarts_his_silence() {
    for (activity, restarts) in [("fund", false), ("invoice", true), ("refusal", false)] {
        let mut s = ready(1000);
        clock(&mut s, NOW + 100);
        let (source, name, data) = match activity {
            "fund" => (STREAM, "tee.stream.funded", json!({"amount":10})),
            "invoice" => (BOOK, "tee.request.closed", closed(STREAM, 1, 1, 20)),
            _ => (BOOK, "tee.request.closed", closed(STREAM, 1, 4, 0)),
        };
        s.observe(Event {
            chain_order: String::new(),
            id: event_id(),
            source,
            name: name.into(),
            data,
            block_time: NOW + 100,
        })
        .unwrap();
        let first = if restarts { NOW + 1300 } else { NOW + 1200 };
        let closes = |s: &mut Seller| wallets(s.tick()).iter().any(|c| c.method == "close");
        clock(&mut s, first);
        assert!(!closes(&mut s), "{activity}");
        clock(&mut s, first + 1);
        assert!(closes(&mut s), "{activity}");
    }
}

#[test]
fn p3_certificate_finished_after_the_guest_clock_moved_on_or_the_registration_lapsed_is_kept() {
    for lapsed in [false, true] {
        let mut old = ready(1000);
        let admission = old.admit(request(1)).unwrap();
        if lapsed {
            clock(&mut old, NOW + 86400);
        } else {
            // P13: a newer block moves the guest clock forward.
            let _ = old.check_clock(NOW * 1000, NOW * 1000 + 6000);
        }
        old.finish(&admission, Some(certificate(STREAM, 1, 1)), true)
            .unwrap();
        let unsent = old.take_state().expect("kept in the tool state");
        assert_eq!(
            unsent["unsent"].as_array().unwrap().len(),
            1,
            "lapsed {lapsed}"
        );
        let mut restarted = fresh();
        restarted.restore_state(&unsent).unwrap();
        seed(&mut restarted);
        event(
            &mut restarted,
            BOOK,
            "tee.stream.deployed",
            deployed(STREAM),
        );
        event(
            &mut restarted,
            BOOK,
            "tee.stream.rates",
            rates(&deal_fields(STREAM)),
        );
        event(&mut restarted, STREAM, "tee.stream.handover", handover());
        assert!(wallets(restarted.tick())
            .iter()
            .any(|c| c.method == "invoice" && c.body["n"] == 1));
    }
}

/// M B13, P7: no Parameters listing decides a sale: a configured model is
/// sold without any `tee.params.book`, and that historical event withdraws
/// nothing.
#[test]
fn p7_no_parameters_listing_decides_a_sale() {
    let mut s = fresh();
    seed(&mut s);
    assert!(signed(&mut s).iter().any(|c| c.method == "sell"));
    event(&mut s, PARAMETERS, "tee.params.book", listed(false));
    assert!(!wallets(s.tick()).iter().any(|c| c.method == "withdraw"));
}

#[test]
fn p10_a_deal_of_another_model_is_an_unknown_deal() {
    let mut s = Seller::new(
        Identities {
            wallet: WALLET,
            wallet_address: SELLER_WALLET,
            miner: miner_key(),
            tls_spki_sha256: TLS,
            parameters: PARAMETERS,
            verifier: VERIFIER,
            book: books(&[(MODEL, BOOK), ("other", [0x28; 64])]),
            releases: RELEASES,
            platform: "tdx".into(),
        },
        Fees {
            rent_per_day: RENT_PER_DAY,
            payout: 3,
            invoice_report: 0,
            work: 0,
            deploy: DEPLOY_FEE,
        },
    )
    .unwrap();
    seed(&mut s);
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    event(&mut s, STREAM, "tee.stream.funded", json!({"amount":1000}));
    s.stream_balance(STREAM, Some(keep() + 1000));
    event(&mut s, STREAM, "tee.stream.handover", handover());
    let mut other = request(1);
    other.body = br#"{"model":"other","messages":[],"stream":true}"#.to_vec();
    err(s.admit(other), 401, "unknown_deal");
    assert!(s.admit(request(1)).is_ok());
}

/// Signs the model's pending offer at `signed_at` and returns its `sell`.
fn sell_at(s: &mut Seller, signed_at: u64) -> WalletCall {
    for action in s.tick() {
        if let Action::SignOffer { model, .. } = action {
            s.signed_offer(
                &model,
                json!({"signed_at":signed_at,"offer_sig":hex::encode([0x61;64])}),
            )
            .unwrap();
        }
    }
    wallets(s.tick())
        .into_iter()
        .find(|c| c.method == "sell")
        .expect("sell")
}

#[test]
fn p8_sell_money_counts_only_once_its_offer_is_stored() {
    let mut s = fresh();
    seed(&mut s);
    let first = sell_at(&mut s, NOW);
    assert_eq!(first.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
    // Its money is not counted, so a new offer carries all of it, and the
    // first one, not sent yet, is not sent.
    let mut prices = config();
    prices["models"][MODEL][PROVIDER]["prices"] = json!([2_000_000, 250_000, 2_000_000]);
    s.configure(&serde_json::to_vec(&prices).unwrap()).unwrap();
    let again = sell_at(&mut s, NOW + 1);
    assert_eq!(again.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
    assert!(!s.call_allowed(&first) && s.call_allowed(&again));
    s.dropped(&first);
    stored(&mut s, &again);
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    clock(&mut s, NOW + 160);
    s.update_status(probed(256, 4, NOW + 160)).unwrap();
    assert_eq!(
        sell_at(&mut s, NOW + 160).value,
        OFFER_RENT + DEAL_NETWORK_FEE
    );
}

fn stored_data(sell: &WalletCall) -> Value {
    stored_offer(sell)
}
/// The offer of before the start, in its `tee.offer.stored` event.
fn chain_offer() -> Value {
    json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(endpoint_digest(PROVIDER)),"miner_pubkey":hex::encode(miner_key()),
        "signed_at":NOW - 100})
}
/// The methods of a tick's calls of the seller wallet.
fn sends(s: &mut Seller) -> Vec<String> {
    let calls = wallets(s.tick()).into_iter();
    calls.map(|call| call.method).collect()
}
/// Whether a tick asks the miner to sign an offer (P8).
fn signs(s: &mut Seller) -> bool {
    s.tick()
        .iter()
        .any(|action| matches!(action, Action::SignOffer { .. }))
}

/// P8: the first `sell` waits for withdrawal of an earlier offer and accounts
/// for the already deployed deals, including a deployment still pending.
#[test]
fn p8_after_a_start_a_withdraw_goes_before_the_first_sell() {
    for (old_offer, before_withdraw, pending) in [
        (false, false, false),
        (true, true, false),
        (true, false, true),
    ] {
        let mut s = fresh();
        seed_uncounted(&mut s);
        if old_offer && before_withdraw {
            event(&mut s, BOOK, "tee.offer.stored", chain_offer());
        }
        assert_eq!(sends(&mut s), ["withdraw"]);
        assert!(!signs(&mut s));
        assert!(sends(&mut s).is_empty());
        withdrawn(&mut s, BOOK);
        if old_offer && !before_withdraw {
            event(&mut s, BOOK, "tee.offer.stored", chain_offer());
            assert_eq!(sends(&mut s), ["withdraw"]);
            withdrawn(&mut s, BOOK);
        }
        if pending {
            event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
            event(
                &mut s,
                BOOK,
                "tee.stream.rates",
                rates(&deal_fields(STREAM)),
            );
        }
        if old_offer {
            assert!(
                !signs(&mut s),
                "wallet execution alone leaves the old offer unaccounted for"
            );
            event(&mut s, BOOK, "tee.offer.deleted", chain_offer());
        }
        let sell = sell_at(&mut s, NOW);
        assert_eq!(sell.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
        assert!(s.call_allowed(&sell));
    }
}

/// P8: a `withdraw` goes out again after a `tee.offer.stored` of the wallet
/// that is of no `sell` it knows, also after the count.
#[test]
fn p8_a_withdraw_goes_out_again_after_an_offer_of_no_known_sell() {
    let mut s = fresh();
    seed(&mut s);
    event(&mut s, BOOK, "tee.offer.stored", chain_offer());
    s.update_status(status(256, 0, true)).unwrap();
    assert!(wallets(s.tick()).iter().any(|c| c.method == "withdraw"));
}

/// P3, P8: an offer of before the start, also one of another miner key, is withdrawn at once, and
/// once.
#[test]
fn p8_an_offer_of_before_the_start_is_withdrawn_at_once() {
    for miner in [miner_key(), [0x5a; 32]] {
        let mut s = fresh();
        clock(&mut s, NOW);
        // P7: the view reads the book of a model that `config` selects.
        s.configure(&serde_json::to_vec(&config()).unwrap())
            .unwrap();
        let mut offer = chain_offer();
        offer["miner_pubkey"] = json!(hex::encode(miner));
        event(&mut s, BOOK, "tee.offer.stored", offer);
        assert!(sends(&mut s).is_empty(), "wait for the wallet registration");
        event(
            &mut s,
            SELLER_WALLET,
            "tee.registration_v2",
            registration(NOW, NOW + 86400),
        );
        assert_eq!(sends(&mut s), ["withdraw"], "{miner:?}");
        seed_uncounted(&mut s);
        assert!(sends(&mut s).is_empty(), "{miner:?}");
    }
}

/// P8: a start that reads an earlier offer and its deletion withdraws first too: a `sell` of the
/// run before it can still be on its way.
#[test]
fn p8_a_start_withdraws_also_after_a_deleted_offer() {
    let mut s = fresh();
    seed_uncounted(&mut s);
    event(&mut s, BOOK, "tee.offer.stored", chain_offer());
    event(&mut s, BOOK, "tee.offer.deleted", chain_offer());
    assert_eq!(sends(&mut s), ["withdraw"]);
    assert!(!signs(&mut s));
    withdrawn(&mut s, BOOK);
    assert!(signs(&mut s));
}

/// P8, G10: an allocation that the miner signed is not sold once the free slots, and with them the
/// money that the offer lacks, have changed.
#[test]
fn p8_an_allocation_signed_before_the_free_slots_changed_is_not_sold() {
    let mut s = fresh();
    seed(&mut s);
    let request = s.tick().into_iter().find_map(|action| match action {
        Action::SignOffer { model, body } => Some((model, body)),
        _ => None,
    });
    let (model, body) = request.unwrap();
    assert_eq!(body["add_slots"], 4);
    s.update_status(status(256, 2, true)).unwrap();
    s.signed_offer(
        &model,
        json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])}),
    )
    .unwrap();
    let next = s.tick();
    assert!(next
        .iter()
        .any(|action| matches!(action, Action::SignOffer { body, .. } if body["add_slots"] == 2)));
    assert!(wallets(next).is_empty());
}

/// One chain event whose id stays the same when it is read again (P3).
fn chain_event(name: &str, data: Value, block_time: u64) -> Event {
    let mut id = name.as_bytes().to_vec();
    id.extend_from_slice(&block_time.to_be_bytes());
    Event {
        chain_order: String::new(),
        id,
        source: BOOK,
        name: name.into(),
        data,
        block_time,
    }
}
/// An event view update whose newest block is at `now` (P10).
fn view_update(s: &mut Seller, now: u64, events: Vec<Event>) {
    clock(s, now);
    let balance = native_balance(&events);
    for event in events {
        s.observe(event).unwrap();
    }
    s.stream_balance(STREAM, balance);
}
/// G8, X1: the native balance of `STREAM` after these events alone.
fn native_balance(events: &[Event]) -> Option<u128> {
    let chain = NativeBalances::default();
    chain.apply(events);
    chain.of(&STREAM)
}
/// The next `sell` at `now`, if the seller program sends one.
fn next_sell(s: &mut Seller, now: u64) -> Option<WalletCall> {
    clock(s, now);
    for action in s.tick() {
        if let Action::SignOffer { model, .. } = action {
            s.signed_offer(
                &model,
                json!({"signed_at":now,"offer_sig":hex::encode([0x61;64])}),
            )
            .unwrap();
        }
    }
    wallets(s.tick()).into_iter().find(|c| c.method == "sell")
}

#[test]
fn p10_a_view_update_does_not_hide_an_unapplied_deletion() {
    let mut s = fresh();
    seed(&mut s);
    let sell = sell_at(&mut s, NOW);
    stored(&mut s, &sell);
    // The order at NOW + 1 and the deletion at NOW + 2 are on chain; a
    // request for the deal reads its deployment at NOW + 3.
    view_update(
        &mut s,
        NOW + 3,
        vec![chain_event(
            "tee.stream.deployed",
            deployed(STREAM),
            NOW + 1,
        )],
    );
    view_update(
        &mut s,
        NOW + 4,
        vec![
            chain_event("tee.stream.deployed", deployed(STREAM), NOW + 1),
            chain_event("tee.stream.rates", rates(&deal_fields(STREAM)), NOW + 1),
            chain_event("tee.offer.deleted", stored_data(&sell), NOW + 2),
        ],
    );
    clock(&mut s, NOW + 300);
    // The book holds nothing for this seller: 4 free slots need 4 fees.
    assert_eq!(
        sell_at(&mut s, NOW + 300).value,
        OFFER_RENT + 4 * DEAL_NETWORK_FEE
    );
}

#[test]
fn p10_a_fast_buyer_on_a_freshly_funded_offer_leaves_one_fee_due() {
    let mut s = fresh();
    seed(&mut s);
    let sell = sell_at(&mut s, NOW);
    assert_eq!(sell.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
    s.sent(&sell);
    s.flight_sent(&sell, NOW * 1000);
    view_update(
        &mut s,
        NOW + 3,
        vec![
            chain_event("tee.offer.stored", stored_data(&sell), NOW + 1),
            chain_event("tee.stream.deployed", deployed(STREAM), NOW + 1),
            chain_event("tee.stream.rates", rates(&deal_fields(STREAM)), NOW + 1),
        ],
    );
    // The funds that the next `sell`s carry besides their `offer_rent`.
    let mut total = 0;
    if let Some(again) = next_sell(&mut s, NOW + 11) {
        total += again.value - OFFER_RENT;
        s.flight_sent(&again, (NOW + 11) * 1000);
        view_update(
            &mut s,
            NOW + 12,
            vec![chain_event(
                "tee.offer.stored",
                stored_data(&again),
                NOW + 12,
            )],
        );
    }
    s.update_status(probed(256, 4, NOW + 171)).unwrap();
    if let Some(renewal) = next_sell(&mut s, NOW + 171) {
        total += renewal.value - OFFER_RENT;
    }
    // The book holds 3 fees for 4 free slots: one fee is due.
    assert_eq!(total, DEAL_NETWORK_FEE);
}

/// The deal's deployment, funding and handover, with ids that stay the same
/// when they are read again.
/// The events of a deal funded with `amount` (G8).
fn deal_events(amount: u64) -> Vec<Event> {
    let mut events = vec![
        chain_event("tee.stream.deployed", deployed(STREAM), NOW),
        chain_event("tee.stream.rates", rates(&deal_fields(STREAM)), NOW),
    ];
    for (name, data) in [
        ("tee.stream.funded", json!({"amount":amount})),
        ("tee.stream.handover", handover()),
    ] {
        let mut event = chain_event(name, data, NOW);
        event.source = STREAM;
        events.push(event);
    }
    events
}

#[test]
fn p10_a_deal_funding_in_a_replayed_view_counts_once() {
    let mut s = fresh();
    seed(&mut s);
    view_update(&mut s, NOW, deal_events(203));
    view_update(&mut s, NOW, deal_events(203));
    signed(&mut s);
    // 203 does not cover the request, which needs 204.
    err(s.admit(request(1)), 402, "not_covered");
}

#[test]
fn p10_repeated_views_count_the_fee_once() {
    let mut s = fresh();
    seed(&mut s);
    let sell = sell_at(&mut s, NOW);
    stored(&mut s, &sell);
    for _ in 0..3 {
        view_update(&mut s, NOW + 2, deal_events(210));
    }
    view_update(&mut s, NOW + 2, deal_events(210));
    view_update(&mut s, NOW + 2, deal_events(210));
    view_update(&mut s, NOW + 3, deal_events(210));
    clock(&mut s, NOW + 160);
    s.update_status(probed(256, 4, NOW + 160)).unwrap();
    // The book holds 3 fees for 4 free slots: one fee is due.
    assert_eq!(
        sell_at(&mut s, NOW + 160).value,
        OFFER_RENT + DEAL_NETWORK_FEE
    );
}

#[test]
fn p10_a_view_update_with_its_handover_before_its_deployment_admits() {
    let mut s = fresh();
    seed(&mut s);
    let mut events = deal_events(1000);
    events[2..].reverse();
    // The deploy event and its rates come last.
    events.rotate_left(2);
    view_update(&mut s, NOW, events);
    signed(&mut s);
    assert!(s.admit(request(1)).is_ok());
}

/// P8: the `sell` S1 is dropped unsent after a price change; S2 of the new
/// prices, signed while S1 was queued, carries the money itself.
#[test]
fn p8_a_sell_signed_while_the_one_before_is_queued_carries_its_money() {
    let mut s = fresh();
    seed(&mut s);
    let s1 = sell_at(&mut s, NOW);
    assert_eq!(s1.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
    let mut changed = config();
    changed["models"][MODEL][PROVIDER]["prices"] = json!([2_000_000, 250_000, 2_000_000]);
    s.configure(&serde_json::to_vec(&changed).unwrap()).unwrap();
    let s2 = sell_at(&mut s, NOW + 1);
    assert_eq!(
        s2.value,
        OFFER_RENT + 4 * DEAL_NETWORK_FEE,
        "S1 is not counted"
    );
    assert!(!s.call_allowed(&s1), "S1 has the old prices");
    s.dropped(&s1);
    assert!(s.call_allowed(&s2));
}

/// P8: when a queued `sell` becomes ineligible, the replacement for the
/// recovered slots carries every fee because the first sell never went out.
#[test]
fn p8_a_sell_after_a_queued_withdrawal_carries_every_free_slots_money() {
    let mut s = fresh();
    seed(&mut s);
    let s1 = sell_at(&mut s, NOW);
    // The last slot is taken while S1 is queued.
    s.update_status(status(256, 0, true)).unwrap();
    let withdraw = wallets(s.tick())
        .into_iter()
        .find(|c| c.method == "withdraw")
        .unwrap();
    // Slots free before this ordinary withdrawal's wallet event.
    s.update_status(status(256, 4, true)).unwrap();
    let s2 = sell_at(&mut s, NOW + 1);
    assert_eq!(s2.value, OFFER_RENT + 4 * DEAL_NETWORK_FEE);
    assert!(!s.call_allowed(&s1) && s.call_allowed(&s2));
    s.sent(&withdraw);
    withdrawn(&mut s, BOOK);
    assert!(s.call_allowed(&s2));
}

/// M P8: a seller whose accepted `config` named MODEL earlier in this start
/// and now is `config`, after its start's reads; MODEL's book still exists.
fn without_model(state: Option<&Value>, config: Value) -> Seller {
    let mut s = unclocked_without_model(state, config);
    clock(&mut s, NOW - 1);
    clock(&mut s, NOW);
    s
}
/// The same before the first setting of the guest clock (P13).
fn unclocked_without_model(state: Option<&Value>, config: Value) -> Seller {
    let mut s = Seller::new(
        Identities {
            wallet: WALLET,
            wallet_address: SELLER_WALLET,
            miner: miner_key(),
            tls_spki_sha256: TLS,
            parameters: PARAMETERS,
            verifier: VERIFIER,
            book: books(&[(MODEL, BOOK), ("second", [0x77; 64])]),
            releases: RELEASES,
            platform: "tdx".into(),
        },
        Fees {
            rent_per_day: RENT_PER_DAY,
            payout: 3,
            invoice_report: 0,
            work: 0,
            deploy: DEPLOY_FEE,
        },
    )
    .unwrap();
    if let Some(state) = state {
        s.restore_state(state).unwrap();
    }
    let (wasm, data) = selected(0, false);
    assert!(s.verifier_executable(&wasm));
    event(&mut s, VERIFIER, "avm.account.init", data);
    // T §9.4: the seller applies the config the core accepted and makes no
    // membership decision; a model that a later config drops is only not
    // offered.
    s.configure(&serde_json::to_vec(&support::config()).unwrap())
        .unwrap();
    s.configure(&serde_json::to_vec(&config).unwrap()).unwrap();
    s.update_status(status(256, 4, true)).unwrap();
    event(
        &mut s,
        SELLER_WALLET,
        "tee.registration_v2",
        registration(NOW, NOW + 86400),
    );
    // N2: the market values.
    event(
        &mut s,
        PARAMETERS,
        "tee.params.market",
        json!({"market":market()}),
    );
    s
}

/// A config for the release without MODEL.
fn second_config() -> Value {
    let mut config = config();
    config["models"] = json!({"second":config["models"]["canonical"].take()});
    config
}

/// P3, M L1311: the offer of a model that the accepted `config` no longer selects is withdrawn
/// whenever the chain shows it, and the model is not offered again.
#[test]
fn p3_the_offer_of_a_model_no_longer_selected_is_withdrawn() {
    for (miner, deleted, config, sent) in [
        (miner_key(), false, second_config(), 1),
        (miner_key(), true, second_config(), 0),
        ([0x5a; 32], false, second_config(), 1),
    ] {
        let mut s = without_model(None, config);
        let withdraws = |s: &mut Seller| {
            let calls = wallets(s.tick());
            let calls: Vec<_> = calls.into_iter().filter(|c| c.to == BOOK).collect();
            assert!(calls.iter().all(|c| c.method == "withdraw"));
            calls.iter().for_each(|c| withdrawn(s, c.to));
            calls.len()
        };
        assert_eq!(withdraws(&mut s), 0, "no offer");
        let mut offer = chain_offer();
        offer["miner_pubkey"] = json!(hex::encode(miner));
        event(&mut s, BOOK, "tee.offer.stored", offer.clone());
        if deleted {
            event(&mut s, BOOK, "tee.offer.deleted", offer.clone());
        }
        assert_eq!(withdraws(&mut s), sent, "{miner:?} {deleted}");
        assert_eq!(withdraws(&mut s), 0);
        // A `sell` of before the start stored after the `withdraw`.
        offer["signed_at"] = json!(NOW - 50);
        event(&mut s, BOOK, "tee.offer.stored", offer);
        assert_eq!(withdraws(&mut s), 1);
        assert!(!signs(&mut s));
    }
}

/// P3, P17: the offers of a model no longer selected end at once, and so does the deal of this key,
/// by its last bill; a deal of another key gets no call. Both hold back the `critical_at` of a
/// critical change until they ended.
#[test]
fn p17_a_critical_change_ends_the_deals_of_a_model_no_longer_selected() {
    for own in [true, false] {
        let key = if own { miner_key() } else { [0x5a; 32] };
        let mut s = without_model(None, second_config());
        let (wasm, data) = selected(NOW + 5, true);
        assert!(s.verifier_executable(&wasm));
        event(&mut s, VERIFIER, "tee.code.selected", data);
        let mut deal = deal_fields(STREAM);
        deal["miner_pubkey"] = json!(hex::encode(key));
        event(&mut s, BOOK, "tee.stream.deployed", pack(&deal));
        event(&mut s, BOOK, "tee.stream.rates", rates(&deal));
        event(&mut s, STREAM, "tee.stream.funded", json!({"amount":1000}));
        s.stream_balance(STREAM, Some(keep() + 1000));
        event(&mut s, STREAM, "tee.stream.handover", handover());
        let mut offer = chain_offer();
        offer["miner_pubkey"] = json!(hex::encode(key));
        event(&mut s, BOOK, "tee.offer.stored", offer);
        // One tick: the (method, body) of the calls and bills about the delisted model,
        // the new `critical_at` and nothing else for it.
        let step = |s: &mut Seller| {
            let actions = s.tick();
            assert!(!actions
                .iter()
                .any(|a| matches!(a, Action::Handover { .. } | Action::SignOffer { .. })));
            let critical = actions.iter().find_map(|a| match a {
                Action::Admitted { body } => body["critical_at"].as_u64(),
                _ => None,
            });
            let last = bills(actions.clone())
                .into_iter()
                .map(|last| ("bill".to_owned(), json!(last)));
            let calls: Vec<_> = wallets(actions)
                .into_iter()
                .filter(|c| c.to == BOOK || c.to == STREAM)
                .collect();
            // W1: the wallet executes each `withdraw`.
            calls
                .iter()
                .filter(|c| c.method == "withdraw")
                .for_each(|c| withdrawn(s, c.to));
            let calls = calls.into_iter().map(|c| (c.method, c.body));
            (calls.chain(last).collect::<Vec<_>>(), critical)
        };
        let mut first = vec![("withdraw".to_owned(), json!({"provider":PROVIDER}))];
        if own {
            first.push(("bill".to_owned(), json!(true)));
        }
        assert_eq!(step(&mut s), (first, Some(0)), "{own}");
        assert_eq!(step(&mut s), (vec![], None), "{own}");
        clock(&mut s, NOW + 5);
        // T §10.13: the effective transfer mark goes out at once with the
        // deferred `critical_at` (P17).
        assert_eq!(step(&mut s), (vec![], Some(0)), "{own}");
        assert_eq!(step(&mut s), (vec![], None), "{own}");
        event(
            &mut s,
            BOOK,
            "tee.stream.ended",
            json!({"stream":hex::encode(STREAM),
                "seller_wallet":hex::encode(SELLER_WALLET),"handover":1}),
        );
        assert_eq!(step(&mut s), (vec![], Some(NOW + 5)), "{own}");
    }
}

/// P13: the `withdraw` waits for the first setting of the guest clock.
#[test]
fn p13_the_withdraw_of_a_delisted_model_waits_for_the_clock() {
    let mut s = unclocked_without_model(None, second_config());
    event(&mut s, BOOK, "tee.offer.stored", chain_offer());
    assert!(wallets(s.tick()).is_empty());
    clock(&mut s, NOW - 1);
    clock(&mut s, NOW);
    let mut sent = wallets(s.tick());
    sent.extend(wallets(s.tick()));
    sent.retain(|c| c.to == BOOK);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].method, "withdraw");
}

/// P3: the kept certificates of its deals are still sent; its other deals are
/// not handed over.
#[test]
fn p3_the_kept_certificate_of_a_delisted_model_is_sent() {
    let mut old = ready(1000);
    let admission = old.admit(request(1)).unwrap();
    old.finish(&admission, Some(certificate(STREAM, 1, 1)), true)
        .unwrap();
    let state = old.take_state().unwrap();
    for ended in [false, true] {
        let mut s = without_model(Some(&state), second_config());
        event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
        event(
            &mut s,
            BOOK,
            "tee.stream.rates",
            rates(&deal_fields(STREAM)),
        );
        event(&mut s, STREAM, "tee.stream.handover", handover());
        let actions = s.tick();
        assert!(!actions
            .iter()
            .any(|action| matches!(action, Action::Handover { .. })));
        let invoice = wallets(actions)
            .into_iter()
            .find(|c| c.method == "invoice")
            .expect("the kept certificate is sent");
        assert_eq!(
            invoice.body,
            json!({"n":1,"cert":certificate(STREAM, 1, 1)})
        );
        assert!(s.admit(request(2)).is_err());
        if ended {
            let end = json!({"stream":hex::encode(STREAM),
                "seller_wallet":hex::encode(SELLER_WALLET),"handover":1});
            event(&mut s, BOOK, "tee.stream.ended", end);
        } else {
            let closed = closed(STREAM, 1, 1, 20);
            event(&mut s, BOOK, "tee.request.closed", closed);
        }
        assert_eq!(s.take_state().unwrap()["unsent"], json!([]));
    }
    let mut s = without_model(None, second_config());
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    assert!(!s
        .tick()
        .iter()
        .any(|action| matches!(action, Action::Handover { .. })));
}

/// P3, S5: the last bill ends the deal of a removed route at once: the accepted `config` does not
/// select its pair, also when the deal was read before the `config`, or the grant of its
/// endpoint is revoked. A route that is only not usable yet, as after a restart of the miner, ends
/// no deal.
#[test]
fn p3_the_deal_of_a_removed_route_ends_at_once() {
    // The bills of the deal; no other call goes to it.
    let bill = |s: &mut Seller| {
        let actions = s.tick();
        assert!(wallets(actions.clone()).iter().all(|c| c.to != STREAM));
        bills(actions)
    };
    let open = |s: &mut Seller| {
        event(s, BOOK, "tee.stream.deployed", deployed(STREAM));
        event(s, BOOK, "tee.stream.rates", rates(&deal_fields(STREAM)));
        event(s, STREAM, "tee.stream.funded", json!({"amount":1000}));
        s.stream_balance(STREAM, Some(keep() + 1000));
        event(s, STREAM, "tee.stream.handover", handover());
    };
    let mut unselected = without_model(None, second_config());
    open(&mut unselected);
    // Read before the first `config` of this start named its pair.
    let mut early = fresh();
    let book =
        json!({"model_hash":hex::encode(sha2::Sha256::digest(MODEL)),"flags":0,"model_name":MODEL});
    event(&mut early, BOOK, "tee.book.created", book);
    open(&mut early);
    seed(&mut early);
    assert!(bill(&mut early).is_empty());
    let other = serde_json::to_vec(&second_config()).unwrap();
    early.configure(&other).unwrap();
    let mut revoked = ready(1000);
    let mut current = status(256, 4, true);
    current["profiles"] = json!({});
    revoked.update_status(current).unwrap();
    for mut s in [unselected, early, revoked] {
        assert_eq!(bill(&mut s), [true]);
        assert!(bill(&mut s).is_empty());
        err(s.admit(request(1)), 410, "closed");
    }
    let mut undiscovered = status(256, 4, false);
    undiscovered["profiles"][PROVIDER]["models"] = json!([]);
    let mut s = ready(1000);
    for unusable in [status(256, 4, false), undiscovered] {
        s.update_status(unusable).unwrap();
        assert!(bill(&mut s).is_empty());
    }
}

/// P3, P8, T section 10.9: a discovery without the model closes its deal. One
/// that waits for its discovery or its probe after a restart of the miner is
/// served, and one whose latest probe group failed waits for a pass.
#[test]
fn p3_a_model_that_the_provider_dropped_closes_its_deal_and_an_outage_does_not() {
    let closes = |s: &mut Seller| {
        let actions = s.tick();
        let close = |c: &WalletCall| c.to == STREAM && c.method == "close";
        assert!(!wallets(actions.clone()).iter().any(close));
        bills(actions)
    };
    let shown = |ready: bool, listed: bool, probe: Value| {
        let mut current = status(256, 4, true);
        let profile = &mut current["profiles"][PROVIDER];
        profile["ready"] = json!(ready);
        profile["probe"] = json!({MODEL: probe});
        if !listed {
            profile["models"] = if ready { json!(["other"]) } else { json!([]) };
        }
        current
    };
    let group = |ok: bool| json!({"request_id":"group","ok":ok,"paid":false,"first_token_ms":1,"tokens_per_s":50.0,"at":NOW * 1000});
    let mut s = ready(1000);
    // The start of the miner, then its discovery, before the first probe.
    for (n, ready) in [(1, false), (2, true)] {
        s.update_status(shown(ready, ready, Value::Null)).unwrap();
        assert!(closes(&mut s).is_empty());
        s.admit(request(n)).unwrap();
    }
    // The group after a failed one starts with no end time.
    let pending = json!({"request_id":"next","ok":false,"at":null});
    for failed in [group(false), pending] {
        s.update_status(shown(true, true, failed)).unwrap();
        assert!(closes(&mut s).is_empty());
        err(s.admit(request(3)), 503, "not_ready");
    }
    s.update_status(shown(true, true, group(true))).unwrap();
    assert!(closes(&mut s).is_empty());
    s.admit(request(3)).unwrap();
    s.update_status(shown(true, false, Value::Null)).unwrap();
    err(s.admit(request(4)), 503, "not_ready");
    // P12: the route change stops admission while the three jobs drain.
    assert!(closes(&mut s).is_empty());
    err(s.admit(request(4)), 410, "closed");
    for n in 1..=3 {
        event(&mut s, BOOK, "tee.request.closed", closed(STREAM, n, 4, 0));
    }
    assert_eq!(closes(&mut s), [true]);
    err(s.admit(request(4)), 410, "closed");
    // The model is back: its closing deal stays closed.
    s.update_status(shown(true, true, group(true))).unwrap();
    assert!(closes(&mut s).is_empty());
    err(s.admit(request(4)), 410, "closed");
    // P8: also without a free slot, as its probe runs in the slot of the deal.
    let mut full = shown(true, true, group(false));
    full["profiles"][PROVIDER]["slots"]["max"] = json!(1);
    let mut s = ready(1000);
    s.update_status(full).unwrap();
    assert!(closes(&mut s).is_empty());
    err(s.admit(request(1)), 503, "not_ready");
}

/// P3, P8: the offer of a model that the provider dropped is withdrawn, and the model is on sale
/// again once it is back.
#[test]
fn p3_a_dropped_model_is_on_sale_again_once_it_is_back() {
    let mut s = fresh();
    seed(&mut s);
    signed(&mut s);
    let mut dropped = status(256, 4, true);
    dropped["profiles"][PROVIDER]["models"] = json!(["other"]);
    s.update_status(dropped).unwrap();
    let calls = wallets(s.tick());
    assert!(calls.iter().any(|c| c.to == BOOK && c.method == "withdraw"));
    withdrawn(&mut s, BOOK);
    let signs = |s: &mut Seller| {
        let actions = s.tick();
        actions
            .iter()
            .any(|a| matches!(a, Action::SignOffer { .. }))
    };
    assert!(!signs(&mut s));
    s.update_status(status(256, 4, true)).unwrap();
    assert!(signs(&mut s));
}

/// P10: no request of a deal of a delisted model is admitted.
#[test]
fn p10_a_request_of_a_delisted_models_deal_is_refused() {
    let mut s = without_model(None, second_config());
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    event(&mut s, STREAM, "tee.stream.funded", json!({"amount":1000}));
    s.stream_balance(STREAM, Some(keep() + 1000));
    event(&mut s, STREAM, "tee.stream.handover", handover());
    err(s.admit(request(1)), 401, "unknown_deal");
    let mut other = request(1);
    other.body = br#"{"model":"second","messages":[],"stream":true}"#.to_vec();
    err(s.admit(other), 401, "unknown_deal");
}

/// Formal case TM-20.N10, Market G2 and P10: a request is admitted only with the
/// buyer's `Ed25519(buyer, SHA-256("tee-market/v1/request" || NUL || stream))`
/// over this deal's own stream. The same buyer key's signature over another
/// stream, under the G1 context domain, without the NUL or over the bare stream
/// address is `401 bad_signature` and takes neither the number nor the money: the
/// deal funds exactly one request, which the deal's own signature then gets.
#[test]
fn tm20_n10_a_request_signature_of_another_stream_or_domain_is_refused() {
    use ed25519_dalek::Signer;
    let s = ready(204);
    let sign =
        |preimage: Vec<u8>| hex::encode(buyer().sign(&sha2::Sha256::digest(preimage)).to_bytes());
    for sig in [
        signature(stream_address(BOOK, 0x25)),
        sign([b"tee-market/v1/context\0".as_slice(), &STREAM].concat()),
        sign([b"tee-market/v1/request".as_slice(), &STREAM].concat()),
        sign(STREAM.to_vec()),
    ] {
        let mut wrong = request(1);
        wrong.sig = sig;
        err(s.admit(wrong), 401, "bad_signature");
    }
    let admitted = s.admit(request(1)).unwrap();
    assert_eq!((admitted.n, admitted.cost), (1, 204));
    err(s.admit(request(2)), 402, "not_covered");
}

/// Formal cases EP-08.N10 and SEC-07.N10, Market G2 and technical section 16 item 5: the request
/// signature is checked strictly. Two signatures of the buyer's own key over this deal's exact
/// G2 digest that plain Ed25519 verification accepts or that differ only in encoding are
/// `401 bad_signature` and take neither the number nor the money: the canonical signature with
/// `S + L` in place of `S` (RFC 8032 section 5.1.7), and one whose `R` is the small-order
/// identity point. The deal's canonical signature then gets its one request.
#[test]
fn ep08_a_non_canonical_or_small_order_request_signature_is_refused() {
    use ed25519_dalek::{Signature, Verifier};
    use sha2::{Digest, Sha512};
    let s = ready(204);
    let key = buyer();
    let digest = sha2::Sha256::digest([b"tee-market/v1/request\0".as_slice(), &STREAM].concat());
    let canonical: [u8; 64] = hex::decode(signature(STREAM)).unwrap().try_into().unwrap();
    // S + L, where L is the order of the base point; S < L, so the sum fits in 32 bytes.
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut plus_order = canonical;
    let mut carry = 0;
    for (byte, order) in plus_order[32..].iter_mut().zip(ORDER) {
        let sum = u16::from(*byte) + u16::from(order) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    // R is the identity point and S = k * a for k = SHA-512(R || A || digest) mod L, so
    // [S]B - [k]A is the identity: plain verification accepts it, strict verification does not.
    fn reduce<S: From<u64> + std::ops::Add<Output = S> + std::ops::Mul<Output = S>>(
        bytes: &[u8],
        _: &S,
    ) -> S {
        bytes.iter().rev().fold(S::from(0), |k, byte| {
            k * S::from(256) + S::from(u64::from(*byte))
        })
    }
    let mut identity_r = [0; 64];
    identity_r[0] = 1;
    let k = Sha512::new()
        .chain_update(&identity_r[..32])
        .chain_update(key.verifying_key().as_bytes())
        .chain_update(digest)
        .finalize();
    let a = key.to_scalar();
    identity_r[32..].copy_from_slice(&(reduce(&k, &a) * a).to_bytes());
    let public = key.verifying_key();
    let lax = Signature::from_bytes(&identity_r);
    assert!(public.verify(&digest, &lax).is_ok());
    assert!(public.verify_strict(&digest, &lax).is_err());
    for sig in [plus_order, identity_r] {
        let mut wrong = request(1);
        wrong.sig = hex::encode(sig);
        err(s.admit(wrong), 401, "bad_signature");
    }
    let admitted = s.admit(request(1)).unwrap();
    assert_eq!((admitted.n, admitted.cost), (1, 204));
    err(s.admit(request(2)), 402, "not_covered");
}

/// Formal case SEC-17.N10, Market P6 and P10: the registration's `expires_at` is an exclusive
/// operating cutoff of admission. One second before it a request is admitted; at it and after
/// it a request is `503 not_ready` and takes neither the number nor the money. The registration
/// of the fixture expires at `NOW + 86400`.
#[test]
fn sec17_registration_drains_the_last_invoice_period_before_expiry() {
    let mut s = ready(1000);
    clock(&mut s, NOW + 86400 - 61);
    heard(&mut s, NOW + 86400 - 61);
    assert_eq!(s.admit(request(1)).unwrap().n, 1);
    for before in [60, 1] {
        let mut s = ready(1000);
        clock(&mut s, NOW + 86400 - before);
        err(s.admit(request(1)), 503, "not_ready");
    }
    for after in [0, 1] {
        let mut s = ready(1000);
        clock(&mut s, NOW + 86400 + after);
        err(s.admit(request(1)), 503, "not_ready");
        // A renewed registration admits the same number at the full cost: the refusal took
        // neither.
        event(
            &mut s,
            SELLER_WALLET,
            "tee.registration_v2",
            registration(NOW + 86400, NOW + 2 * 86400),
        );
        // Preserve the open fixture: the previous day exceeds the idle threshold.
        s.observe(Event {
            chain_order: String::new(),
            id: event_id(),
            source: STREAM,
            name: "tee.stream.funded".into(),
            data: json!({"amount":1}),
            block_time: NOW + 86400 + after,
        })
        .unwrap();
        heard(&mut s, NOW + 86400 + after);
        signed(&mut s);
        let admitted = s.admit(request(1)).unwrap();
        assert_eq!((admitted.n, admitted.cost), (1, 204));
    }
}

/// P2: "one deterministic P2 validator in core and seller": the seller
/// program's verdict on each shared case; the miner core's own test reads the
/// same file. A refused `config` leaves the accepted one.
#[test]
fn p2_the_seller_program_gives_the_shared_config_verdicts() {
    let shared: Value = serde_json::from_str(include_str!(
        "../../tee-miner-provider-api/tests/p2-config-cases.json"
    ))
    .unwrap();
    let mut s = ready(1000);
    for case in shared["cases"].as_array().unwrap() {
        let mut candidate = shared["base"].clone();
        let (parent, field) = case[0].as_str().unwrap().rsplit_once('/').unwrap();
        candidate.pointer_mut(parent).unwrap()[field] = case[1].clone();
        let accepted = s
            .configure(&serde_json::to_vec(&candidate).unwrap())
            .is_ok();
        assert_eq!(json!(accepted), case[2], "{case}");
    }
}

// N2, P12. The current authenticated invoice period must be explicit.
#[test]
fn invoice_period_from_parameters() {
    for period in [json!(1), json!(60), json!(0), json!(61), Value::Null] {
        let mut seller = fresh();
        let mut params = market();
        if period.is_null() {
            params.as_object_mut().unwrap().remove("invoice_s");
        } else {
            params["invoice_s"] = period.clone();
        }
        let result = seller.observe(Event {
            chain_order: String::new(),
            id: event_id(),
            source: PARAMETERS,
            name: "tee.params.market".into(),
            data: json!({"market":params}),
            block_time: NOW,
        });
        assert_eq!(
            result.is_ok(),
            matches!(period.as_u64(), Some(1..=60)),
            "{period}"
        );
    }
}

/// G3, P12: speech is sold by the characters of its input, so these choose the price step: a
/// certificate of the second step is billed, one of the wrong step is refused without a payment.
#[test]
fn g3_input_of_the_second_step_is_billed_and_a_wrong_step_is_not() {
    use tee_miner_provider_api::seller_config::PairRates;
    let pair: PairRates = serde_json::from_value(json!({"lines":[
            {"kind":"characters","up_to":10,"price":2_000_000},
            {"kind":"characters","price":1_000_000}],
        "text":{"op":["/audio/speech"]}}))
    .unwrap();
    let sale = pair.sale(u32::MAX, None).unwrap();
    let list = tee_market_api::Encode::to_bytes(&sale.rates);
    let mut s = fresh();
    seed(&mut s);
    let mut stored = listed_view(&json!(hex::encode(&list)), [0, 0]);
    stored["list"] = json!(hex::encode([&list[..], &sale.text_bytes()[..]].concat()));
    event(&mut s, BOOK, "tee.offer.stored", stored);
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    let mut terms = rates(&deal_fields(STREAM));
    terms["rates"] = json!(hex::encode(&list));
    event(&mut s, BOOK, "tee.stream.rates", terms);
    event(
        &mut s,
        STREAM,
        "tee.stream.funded",
        json!({"amount":10_000_000}),
    );
    s.stream_balance(STREAM, Some(keep() + 10_000_000));
    event(&mut s, STREAM, "tee.stream.handover", handover());
    let finish = |n: u64, line: u16| {
        let mut asked = request(n);
        asked.body = br#"{"model":"canonical","input":"Hello world"}"#.to_vec();
        let admitted = s.admit(asked).unwrap();
        let signed = certificate_of(STREAM, n, 1, &[(line, 11)]);
        let finished = s.finish(&admitted, Some(signed), true);
        let lists = s
            .due_invoices(true)
            .concat()
            .into_iter()
            .map(|call| call.body["list"].clone());
        (finished.is_ok(), lists.collect::<Vec<_>>())
    };
    let (billed, lists) = finish(1, 1);
    assert_eq!((billed, lists.len()), (true, 1));
    // The invoice stays the one of the first request.
    assert_eq!(finish(2, 0), (false, lists));
}

// S2, B6, P12. One finalized report consumes all and only its original
// numbers. The event without its rows contains no number, even for one row.
#[test]
fn report_numbers_require_the_rows_of_the_report() {
    use tee_market_api::{InvoiceList, InvoiceRow};
    let mut seller = ready(100000);
    let list = InvoiceList {
        rows: [3, 1]
            .into_iter()
            .map(|n| InvoiceRow {
                n,
                first_token_ms: 0,
                generation_ms: 1,
                status: 3,
                code: 429,
                usage: vec![],
            })
            .collect(),
    };
    let mut data = json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET),
        "count":2,"amount":"0","commission":"0","report_hash":hex::encode([5;32]),"rows":rows(&list)});
    for field in ["count", "rows"] {
        let mut bad = data.clone();
        bad[field] = json!(1);
        assert!(seller
            .observe(Event {
                chain_order: String::new(),
                id: event_id(),
                source: BOOK,
                name: "tee.request.closed".into(),
                data: bad,
                block_time: NOW
            })
            .is_err());
    }
    data["n"] = json!(2);
    event(&mut seller, BOOK, "tee.request.closed", data);
    for n in [1, 3] {
        assert_eq!(seller.admit(request(n)).unwrap_err().status, 410);
    }
    assert!(seller.admit(request(2)).is_ok());
}

// G8, P10. 204 covers an independent admission. A paid 10+5 answer
// keeps 20 plus 1 commission plus 3 routes, a refusal only the report.
#[test]
fn g8_completion_replaces_the_reserve_exactly_once() {
    for (status, cost) in [(1, 24), (6, 24), (3, 0), (4, 0), (5, 0)] {
        for gap in [0, 1] {
            let seller = ready(204 + cost - gap);
            if cost == 0 && gap == 1 {
                continue;
            }
            let first = seller.admit(request(1)).unwrap();
            assert!(seller.admit(request(2)).is_err());
            seller
                .finish(&first, Some(certificate(STREAM, 1, status)), true)
                .unwrap();
            assert_eq!(
                seller.admit(request(2)).is_ok(),
                gap == 0,
                "{status}: {gap}"
            );
        }
    }
}

// S1, P12. The second queue and a restart cannot restart the first timer.
#[test]
fn invoice_period_and_fifo_survive_a_sealed_restart() {
    let mut s = ready(100000);
    let at = NOW * 1000;
    for (n, status, offset) in [(7, 3, 0), (5, 1, 1), (4, 6, 2), (2, 5, 3)] {
        s.apply_read(at + offset, at + offset, vec![]).unwrap();
        let admitted = s.admit(request(n)).unwrap();
        s.finish(&admitted, Some(certificate(STREAM, n, status)), true)
            .unwrap();
    }
    let stored = s.take_state().unwrap();
    let mut restored = ready(100000);
    restored.restore_state(&stored).unwrap();
    for seller in [&mut s, &mut restored] {
        seller.apply_read(at + 59_999, at + 59_999, vec![]).unwrap();
        assert!(seller.due_invoices(false).is_empty());
        seller.apply_read(at + 60_000, at + 60_000, vec![]).unwrap();
        let groups: Vec<Vec<u64>> = seller
            .due_invoices(false)
            .iter()
            .map(|list| {
                list.iter()
                    .map(|row| row.body["n"].as_u64().unwrap())
                    .collect()
            })
            .collect();
        assert_eq!(groups, [vec![5, 4], vec![7, 2]]);
    }
}

// W1, P12. Uncertain delivery keeps every original under one exact call.
#[test]
fn signed_group_holds_every_number_and_only_its_nonce_after_restore() {
    let mut seller = ready(100000);
    let mut originals = Vec::new();
    for n in [5, 3] {
        let a = seller.admit(request(n)).unwrap();
        originals.extend(
            seller
                .finish(&a, Some(certificate(STREAM, n, 1)), true)
                .unwrap(),
        );
    }
    let call = tee_seller::invoice_attempt(&originals, [7; 64]).unwrap();
    let nonce = NOW * 1000;
    seller.flight_sent(&call, nonce);
    let state = seller.take_state().unwrap();
    for item in state["unsent"].as_array().unwrap() {
        assert_eq!(item["nonce"], nonce);
    }
    let mut restored = ready(100000);
    restored.restore_state(&state).unwrap();
    assert!(restored.due_invoices(true).is_empty());
    assert!(restored.admit(request(3)).is_err());
    assert!(restored.admit(request(5)).is_err());
    assert!(restored.admit(request(6)).is_ok());
}

// P10, P12. A crash between admission and the terminal receipt.
#[test]
fn sealed_admission_pins_number_window_and_money_before_execution() {
    let mut seller = ready(300);
    let mut sealed = status(256, 4, true);
    sealed["sealed"] = json!(true);
    seller.update_status(sealed).unwrap();
    let admission = seller.admit(request(13)).unwrap();
    let snapshot = seller.take_state().unwrap();
    let mut restored = ready(300);
    restored.restore_state(&snapshot).unwrap();
    for n in [13, 1037] {
        assert_eq!(restored.admit(request(n)).err().unwrap().status, 410);
    }
    assert_eq!(restored.admit(request(14)).err().unwrap().status, 402);
    seller
        .finish(&admission, Some(certificate(STREAM, 13, 1)), true)
        .unwrap();
    let terminal = seller.take_state().unwrap();
    assert!(terminal.get("admissions").is_none());
    assert_eq!(terminal["unsent"].as_array().unwrap().len(), 1);
}

// P12, P15. A local close cannot outrun the last unsettled result.
#[test]
fn idle_close_first_drains_terminal_rows_and_stops_admission() {
    let mut seller = ready(100000);
    let request1 = seller.admit(request(1)).unwrap();
    clock(&mut seller, NOW + 1201);
    seller
        .finish(&request1, Some(certificate(STREAM, 1, 1)), true)
        .unwrap();
    let actions = seller.tick();
    assert!(bills(actions.clone()).is_empty());
    assert!(!wallets(actions).iter().any(|c| c.method == "close"));
    assert_eq!(seller.due_invoices(false).len(), 1);
    err(seller.admit(request(2)), 410, "closed");
    event(
        &mut seller,
        BOOK,
        "tee.request.closed",
        closed(STREAM, 1, 1, 20),
    );
    assert!(seller.admit(request(2)).is_ok());
}

// 21e69a3c, 83cd204f. A competing buyer filing is not acceptance of our W1.
#[test]
fn competing_refusal_survives_restart_then_releases_only_unused_originals() {
    let mut seller = ready(100000);
    let mut originals = Vec::new();
    for n in [8, 2, 4] {
        let a = seller.admit(request(n)).unwrap();
        originals.extend(
            seller
                .finish(&a, Some(certificate(STREAM, n, 3)), true)
                .unwrap(),
        );
    }
    let signed = tee_seller::invoice_attempt(&originals, [7; 64]).unwrap();
    let nonce = NOW * 1000;
    seller.flight_sent(&signed, nonce);
    event(
        &mut seller,
        BOOK,
        "tee.request.closed",
        closed(STREAM, 2, 3, 0),
    );
    let state = seller.take_state().unwrap();
    assert_eq!(state["unsent"].as_array().unwrap().len(), 3);
    let mut restored = ready(100000);
    restored.restore_state(&state).unwrap();
    err(restored.admit(request(2)), 410, "closed");
    assert!(restored.due_invoices(true).is_empty());
    event(
        &mut restored,
        SELLER_WALLET,
        "tee.call.failed",
        json!({
            "to":hex::encode(STREAM),"nonce":nonce,"status":1006
        }),
    );
    let groups = restored.due_invoices(false);
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0]
            .iter()
            .map(|c| c.body["n"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [8, 4]
    );
    assert_eq!(
        restored.take_state().unwrap()["unsent"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

// P10, P12, S1: a buyer refusal can finalize without publication by the Book.
// A replay floor is not evidence that a specific request was ever settled.
#[test]
fn finalized_bitmap_recovers_settlement_without_a_book_report() {
    let mut seller = ready(100000);
    let mut originals = Vec::new();
    for n in [2, 3, 4] {
        let admitted = seller.admit(request(n)).unwrap();
        originals.extend(
            seller
                .finish(&admitted, Some(certificate(STREAM, n, 3)), true)
                .unwrap(),
        );
    }
    let signed = tee_seller::invoice_attempt(&originals, [7; 64]).unwrap();
    let nonce = NOW * 1000;
    seller.flight_sent(&signed, nonce);
    let mut bits = [0; tee_market_api::WINDOW_BYTES];
    bits[0] = 1;
    seller.finalized_window(&STREAM, 3, &bits, NOW);
    event(
        &mut seller,
        SELLER_WALLET,
        "tee.call.failed",
        json!({
            "to":hex::encode(STREAM),"nonce":nonce,"status":1006
        }),
    );
    let due = seller.due_invoices(false);
    assert_eq!(due.len(), 1);
    assert_eq!(
        due[0]
            .iter()
            .map(|c| c.body["n"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [2, 4]
    );
    err(seller.admit(request(3)), 410, "closed");
}

// P12, P13. The guest clock advances between two chain reads. Dispatch
// can process this completion several seconds after the terminal receipt.
#[test]
fn completion_in_a_silent_chain_starts_its_own_original_period() {
    let mut seller = ready(100000);
    let work = seller.admit(request(13)).unwrap();
    let terminal = NOW * 1000 + 38701;
    seller
        .finish_at(&work, Some(certificate(STREAM, 13, 1)), true, terminal)
        .unwrap();
    let sealed = seller.take_state().unwrap();
    assert_eq!(sealed["unsent"][0]["completed_ms"], terminal);
    let mut restored = ready(100000);
    restored.restore_state(&sealed).unwrap();
    let deadline = terminal + 60000;
    restored
        .apply_read(deadline - 1, deadline - 1, vec![])
        .unwrap();
    assert!(restored.due_invoices(false).is_empty());
    restored.apply_read(deadline, deadline, vec![]).unwrap();
    assert_eq!(restored.due_invoices(false)[0][0].body["n"], 13);
}

// P12, 21e69a3c. A wallet refusal alone cannot identify a buyer-used row.
#[test]
fn closed_waits_for_number_evidence_and_does_not_block_answers() {
    let mut seller = ready(100000);
    let mut refusals = Vec::new();
    for n in [7, 2] {
        let task = seller.admit(request(n)).unwrap();
        refusals.extend(
            seller
                .finish(&task, Some(certificate(STREAM, n, 3)), true)
                .unwrap(),
        );
    }
    let signed = tee_seller::invoice_attempt(&refusals, [7; 64]).unwrap();
    let nonce = NOW * 1000;
    seller.flight_sent(&signed, nonce);
    event(
        &mut seller,
        SELLER_WALLET,
        "tee.call.failed",
        json!({
            "to":hex::encode(STREAM),"nonce":nonce,"status":1006
        }),
    );
    assert!(seller.due_invoices(true).is_empty());
    let task = seller.admit(request(4)).unwrap();
    seller
        .finish(&task, Some(certificate(STREAM, 4, 1)), true)
        .unwrap();
    let next = seller.due_invoices(true);
    assert_eq!(next.len(), 1);
    assert_eq!(next[0][0].body["n"], 4);
    let mut used = [0; tee_market_api::WINDOW_BYTES];
    used[0] = 1;
    seller.finalized_window(&STREAM, 7, &used, NOW);
    let rows = seller.due_invoices(false);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0][0].body["n"], 4);
    assert_eq!(rows[1][0].body["n"], 2);
    assert_eq!(rows[1].len(), 1);
}

// P12: a planned stop can cross the first period without choosing a new one.
#[test]
fn planned_stop_seals_the_gate_and_waits_for_a_final_effect() {
    let mut seller = ready(100000);
    let work = seller.admit(request(23)).unwrap();
    seller.plan_stop();
    assert!(!seller.drained());
    err(seller.admit(request(24)), 503, "not_ready");
    let original = seller
        .finish(&work, Some(certificate(STREAM, 23, 1)), true)
        .unwrap();
    assert_eq!(seller.due_invoices(false)[0][0].body["n"], 23);
    let signed = tee_seller::invoice_attempt(&original, [7; 64]).unwrap();
    let nonce = NOW * 1000;
    seller.flight_sent(&signed, nonce);
    event(
        &mut seller,
        SELLER_WALLET,
        "tee.wallet.sent",
        json!({
            "to":hex::encode(STREAM),"nonce":nonce,"value":"0"
        }),
    );
    assert!(!seller.drained());
    event(
        &mut seller,
        BOOK,
        "tee.request.closed",
        closed(STREAM, 23, 1, 16),
    );
    assert!(seller.drained());
    err(seller.admit(request(24)), 503, "not_ready");
}

// T10.12, P12, P19. An unreadable protected group cannot silently turn
// into separate retries under a nonce of its own.
#[test]
fn restored_group_requires_an_original_for_every_number_and_an_intact_attempt() {
    let mut previous = ready(100000);
    let mut originals = Vec::new();
    for n in [21, 18] {
        let task = previous.admit(request(n)).unwrap();
        originals.extend(
            previous
                .finish(&task, Some(certificate(STREAM, n, 1)), true)
                .unwrap(),
        );
    }
    let signed = tee_seller::invoice_attempt(&originals, [7; 64]).unwrap();
    previous.flight_sent(&signed, NOW * 1000);
    let state = previous.take_state().unwrap();
    for (field, change) in [
        ("cert", certificate(STREAM, 91, 1)),
        ("cert", certificate(STREAM, 18, 3)),
        ("nonce", Value::Null),
        ("signed", Value::Null),
        ("signed", json!(hex::encode([9; 64]))),
        ("sequence", state["unsent"][1]["sequence"].clone()),
        ("method", json!("refusal")),
    ] {
        let mut bad = state.clone();
        bad["unsent"][0][field] = change;
        let mut restored = ready(100000);
        assert!(restored.restore_state(&bad).is_err(), "accepted {field}");
        assert!(
            restored.due_invoices(true).is_empty(),
            "partial restore of {field}"
        );
        assert!(restored.admit(request(18)).is_ok(), "orphan after {field}");
    }
}

#[test]
fn recovered_admission_does_not_prevent_stop() {
    let mut previous = ready(100000);
    let mut sealed = status(256, 4, true);
    sealed["sealed"] = json!(true);
    previous.update_status(sealed).unwrap();
    previous.admit(request(13)).unwrap();
    let mut restored = ready(100000);
    restored
        .restore_state(&previous.take_state().unwrap())
        .unwrap();
    err(restored.admit(request(13)), 410, "closed");
    err(restored.admit(request(1037)), 410, "closed");
    assert!(restored.due_invoices(true).is_empty());
    clock(&mut restored, NOW + 1201);
    assert!(wallets(restored.tick()).iter().any(|c| c.method == "close"));
    restored.plan_stop();
    assert!(restored.drained());
    event(
        &mut restored,
        BOOK,
        "tee.request.closed",
        closed(STREAM, 13, 1, 1),
    );
    assert!(restored.drained());
    assert!(restored
        .take_state()
        .is_none_or(|v| v.get("admissions").is_none()));
}

#[test]
fn address_handover_keeps_admission_open() {
    let mut s = fresh();
    seed(&mut s);
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    event(
        &mut s,
        STREAM,
        "tee.stream.funded",
        json!({"amount":100000}),
    );
    event(&mut s, STREAM, "tee.stream.handover", handover());
    s.stream_balance(STREAM, Some(keep() + 100000));
    let mut changed = config();
    changed["address"] = json!("new.example:1234");
    s.configure(&serde_json::to_vec(&changed).unwrap()).unwrap();
    clock(&mut s, NOW + 1);
    let actions = s.tick();
    assert!(actions.iter().any(|a| matches!(a, Action::Handover { .. })));
    s.admit(request(2)).unwrap();
}

#[test]
fn earlier_paid_number_releases_rejected_group() {
    let mut seller = ready(100000);
    let mut originals = Vec::new();
    for n in [8, 2, 4] {
        let a = seller.admit(request(n)).unwrap();
        originals.extend(
            seller
                .finish(&a, Some(certificate(STREAM, n, 3)), true)
                .unwrap(),
        );
    }
    let signed = tee_seller::invoice_attempt(&originals, [7; 64]).unwrap();
    let nonce = (NOW + 1) * 1000;
    seller.flight_sent(&signed, nonce);
    event(
        &mut seller,
        SELLER_WALLET,
        "tee.call.failed",
        json!({"to":hex::encode(STREAM),"nonce":nonce,"status":1006}),
    );
    event(
        &mut seller,
        BOOK,
        "tee.request.closed",
        closed(STREAM, 2, 3, 0),
    );
    let groups = seller.due_invoices(false);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].len(), 2);
}
