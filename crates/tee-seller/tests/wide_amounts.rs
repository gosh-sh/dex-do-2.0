//! Rule-by-rule market seller contract. All events are explicit local test doubles.
mod support;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use support::*;
use tee_seller::{
    offer_request, Action, BuyerRequest, Event, Fees, Identities, Seller, WalletCall,
};

fn fresh() -> Seller {
    fresh_with_deploy(DEPLOY_FEE)
}
fn fresh_with_deploy(deploy: u128) -> Seller {
    Seller::new(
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
            work: 0,
            deploy,
        },
    )
    .unwrap()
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
fn clock(s: &mut Seller, now: u64) {
    s.check_clock(now * 1000, now * 1000).unwrap();
}
fn seed(s: &mut Seller) {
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
    withdrawn(s, BOOK);
}
use sha2::Digest;
#[allow(dead_code)]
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

// Chosen in-memory event-double representation only. This does not prescribe a
// node wire ABI: the production node/wallet adapter remains unspecified.
fn amount(value: u128) -> Value {
    Value::String(value.to_string())
}
fn wide_deal() -> Seller {
    let mut s = fresh();
    seed(&mut s);
    let mut terms = deal_fields(STREAM);
    terms["prices"] = json!([u64::MAX, 0, u64::MAX]);
    terms["context_length"] = json!(2_000_000);
    event(&mut s, BOOK, "tee.stream.deployed", pack(&terms));
    event(&mut s, BOOK, "tee.stream.rates", rates(&terms));
    event(&mut s, STREAM, "tee.stream.handover", handover());
    s
}
thread_local! {
    /// G8, X1: this test's chain, with the native balance of `STREAM`.
    static CHAIN: NativeBalances = NativeBalances::default();
}
/// The chain executes the event; the seller reads the stream's balance after it.
fn on_chain(s: &mut Seller, source: [u8; 64], name: &str, data: Value) {
    let executed = Event {
        chain_order: String::new(),
        id: event_id(),
        source,
        name: name.into(),
        data: data.clone(),
        block_time: NOW,
    };
    CHAIN.with(|chain| chain.apply(&[executed]));
    event(s, source, name, data);
    read_balance(s);
}
fn read_balance(s: &mut Seller) {
    s.stream_balance(STREAM, CHAIN.with(|chain| chain.of(&STREAM)));
}
fn fund(s: &mut Seller, value: u128) {
    on_chain(
        s,
        STREAM,
        "tee.stream.funded",
        json!({"amount":amount(value)}),
    );
}
/// G8 r18: a request costs its reserve, the commission of the reserve and the
/// payout 3 it may still need.
fn cost(reserve: u128) -> u128 {
    reserve + (reserve * 5).div_ceil(1000) + 3
}
fn not_covered(s: &mut Seller, n: u64) {
    assert_eq!(s.admit(request(n)).unwrap_err().code, "not_covered");
}

#[test]
fn g3_wide_funding_preserves_u128_balance_and_exact_reserve() {
    let mut s = wide_deal();
    let reserve = 2 * u64::MAX as u128;
    fund(&mut s, cost(reserve));
    let admitted = s.admit(request(1)).unwrap();
    assert_eq!(admitted.cost, cost(reserve));
    not_covered(&mut s, 2);
    s.finish(&admitted, None, false).unwrap();
    assert_eq!(s.admit(request(2)).unwrap().cost, cost(reserve));
}

#[test]
fn g3_wide_early_funding_is_replayed_after_deployment() {
    let mut s = fresh();
    seed(&mut s);
    let reserve = 2 * u64::MAX as u128;
    fund(&mut s, cost(reserve));
    let mut terms = deal_fields(STREAM);
    terms["prices"] = json!([u64::MAX, 0, u64::MAX]);
    terms["context_length"] = json!(2_000_000);
    event(&mut s, BOOK, "tee.stream.deployed", pack(&terms));
    event(&mut s, BOOK, "tee.stream.rates", rates(&terms));
    event(&mut s, STREAM, "tee.stream.handover", handover());
    read_balance(&mut s);
    assert_eq!(s.admit(request(1)).unwrap().cost, cost(reserve));
    not_covered(&mut s, 2);
}

#[test]
fn g3_p10_wide_payment_replaces_pending_reserve_with_actual_spend() {
    let mut s = wide_deal();
    let payment = 2 * u64::MAX as u128;
    let commission = cost(payment) - payment - 3;
    // G8: no rent or keep is held back from any funding.
    for top_up in [u64::MAX as u128, u64::MAX as u128, 3 + commission] {
        fund(&mut s, top_up);
    }
    assert_eq!(s.admit(request(1)).unwrap().cost, cost(payment));
    not_covered(&mut s, 2);
    let mut paid = closed(STREAM, 1, 1, 0);
    let mut report = report(STREAM, 1, 1, 0);
    report.list.rows[0].usage = vec![
        tee_market_api::LineCount {
            line: 0,
            count: 1_000_000,
        },
        tee_market_api::LineCount {
            line: 4,
            count: 1_000_000,
        },
    ];
    paid["rows"] = json!(rows(&report.list));
    paid["amount"] = amount(payment);
    on_chain(&mut s, BOOK, "tee.request.closed", paid);
    not_covered(&mut s, 2);
    // Existing free money is zero: the paid invoice took its payout too.
    fund(&mut s, payment);
    not_covered(&mut s, 2);
    fund(&mut s, 3 + commission);
    assert_eq!(s.admit(request(2)).unwrap().cost, cost(payment));
    not_covered(&mut s, 3);
}

#[test]
fn g3_amount_support_does_not_widen_u64_prices_or_request_numbers() {
    let mut s = wide_deal();
    let mut bad = config();
    bad["models"][MODEL][PROVIDER]["prices"][0] = amount(u64::MAX as u128 + 1);
    assert!(s.configure(&serde_json::to_vec(&bad).unwrap()).is_err());
    let mut paid = closed(STREAM, 1, 1, 0);
    // G12: request numbers are inside the rows of the report, fixed u64.
    let mut rows = hex::decode(paid["rows"].as_str().unwrap()).unwrap();
    rows.splice(8..8, [1; 8]);
    paid["rows"] = json!(hex::encode(rows));
    assert!(s
        .observe(Event {
            chain_order: String::new(),
            id: event_id(),
            source: BOOK,
            name: "tee.request.closed".into(),
            data: paid,
            block_time: NOW
        })
        .is_err());
}

#[test]
fn g3_event_amount_rejects_non_decimal_and_out_of_range_values() {
    let mut s = wide_deal();
    for invalid in [
        json!(""),
        json!("-1"),
        json!("+1"),
        json!("1.0"),
        json!("1e3"),
        json!(" 1"),
        json!("1 "),
        json!("\u{0661}"),
        json!("340282366920938463463374607431768211456"),
        json!(-1),
        json!(1.5),
        json!(null),
        json!(true),
        json!([]),
    ] {
        assert!(s
            .observe(Event {
                chain_order: String::new(),
                id: event_id(),
                source: STREAM,
                name: "tee.stream.funded".into(),
                data: json!({"amount":invalid}),
                block_time: NOW
            })
            .is_err());
    }
    not_covered(&mut s, 1);
    fund(&mut s, cost(2 * u64::MAX as u128));
    assert!(
        s.admit(request(1)).is_ok(),
        "rejected event cannot poison later valid funding"
    );
}

#[test]
fn g10_g12_handover_fee_above_u64_is_signed_and_sold_as_exact_u128() {
    // One handover fee above 2^64 - 1 (G8, B5): the deployment fee is wide.
    let fee = DEAL_NETWORK_FEE + 2 * u64::MAX as u128;
    let mut s = fresh_with_deploy(DEPLOY_FEE + 2 * u64::MAX as u128);
    seed(&mut s);
    let (model, body) = s
        .tick()
        .into_iter()
        .find_map(|a| match a {
            Action::SignOffer { model, body } => Some((model, body)),
            _ => None,
        })
        .expect("P8, G10: the seller asks the miner to sign the wide allocation");
    assert_eq!(body["add_slots"], 4);
    // T §10.10: the request text carries the exact u128 integer lexeme; every
    // other field keeps its value.
    let text = String::from_utf8(offer_request(&body).unwrap()).unwrap();
    let lexeme = format!("\"slot_backing\":{fee}");
    let at = text.find(&lexeme).expect("exact integer lexeme") + lexeme.len();
    assert!(matches!(&text[at..at + 1], "," | "}"), "{text}");
    let mut sent: Value = serde_json::from_str(&text).unwrap();
    let mut kept = body.clone();
    sent.as_object_mut().unwrap().remove("slot_backing");
    kept.as_object_mut().unwrap().remove("slot_backing");
    // The miner signs the list, which has the hash of the text.
    kept.as_object_mut().unwrap().remove("text");
    assert_eq!(sent, kept);
    s.signed_offer(
        &model,
        json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])}),
    )
    .unwrap();
    let sell = wallets(s.tick())
        .into_iter()
        .find(|c| c.method == "sell")
        .expect("G12: the signed wide offer is sold");
    assert_eq!(sell.value, OFFER_RENT + 4 * fee);
    // G12: ... add_slots u32, slot_backing u128, three u64, signed_at u64, offer_sig.
    let bytes = sell.send_body(0).unwrap();
    let end = bytes.len() - 64 - 8 * 4;
    assert_eq!(bytes[end - 16..end], fee.to_le_bytes());
    assert_eq!(bytes[end - 20..end - 16], 4u32.to_le_bytes());
}
