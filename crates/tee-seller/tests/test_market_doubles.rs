//! Frozen independent checks for explicitly local test-only market doubles.
#![cfg(feature = "test-market")]
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use sha2::{Digest, Sha256};
use tee_seller::{
    test_market::{
        LocalChain, BOOK, DEAL_NETWORK_FEE, FUNDED, MODEL, OFFER_RENT, PROFILE, SELLER_WALLET,
        STREAM,
    },
    Chain, Event, WalletCall,
};

const NOW: u64 = 1_800_000_000;
/// B1, B2: each `sell` carries `offer_rent` besides the offer's funds (G8).
const RENT: u128 = OFFER_RENT as u128;
const BACKING: u64 = DEAL_NETWORK_FEE;
const TWO_SLOTS: u128 = RENT + 2 * BACKING as u128;
fn key() -> SigningKey {
    SigningKey::from_bytes(&[0x12; 32])
}
/// A deal of the local buyer that already has its handover (S9).
fn chain() -> LocalChain {
    let chain = LocalChain::new_at(key().verifying_key().to_bytes(), [0x13; 32], NOW);
    chain.validate_call(1, &sell(NOW, TWO_SLOTS)).unwrap();
    chain.validate_call(2, &handover(true)).unwrap();
    chain
}
fn offered_rates() -> tee_market_api::Rates {
    tee_seller::test_market::one_row([1_000_000, 250_000, 2_000_000], 4096)
}
fn sell(signed_at: u64, value: u128) -> WalletCall {
    sell_for(PROFILE, signed_at, value)
}
/// G10 v3: an offer signed by the miner key, as the seller wallet sends it.
fn sell_for(provider: &str, signed_at: u64, value: u128) -> WalletCall {
    signed_sell(provider, signed_at, 2, BACKING, value)
}
fn signed_sell(
    provider: &str,
    signed_at: u64,
    slots: u32,
    backing: u64,
    value: u128,
) -> WalletCall {
    let mut preimage = b"tee-market/v5/offer\0".to_vec();
    preimage.extend_from_slice(&BOOK);
    preimage.extend_from_slice(&tee_seller::test_market::wallet_key());
    let rates = hex::encode(tee_market_api::Encode::to_bytes(&offered_rates()));
    preimage.extend_from_slice(&hex::decode(&rates).unwrap());
    preimage.push(provider.len() as u8);
    preimage.extend_from_slice(provider.as_bytes());
    // G10: exact authorized allotments, a 300 s expiry, no Boost interval.
    preimage.extend_from_slice(&slots.to_be_bytes());
    preimage.extend_from_slice(&u128::from(backing).to_be_bytes());
    for value in [signed_at + 300, 0, 0, signed_at] {
        preimage.extend_from_slice(&value.to_be_bytes());
    }
    WalletCall {
        to: BOOK,
        method: "sell".into(),
        body: json!({"offer":{"rates":rates,"provider":provider,
                "text":hex::encode(tee_seller::test_market::LIST_TEXT)},"add_slots":slots,"slot_backing":backing,
            "expires_at":signed_at + 300,"boost_previous_signed_at":0,"boost_through":0,
            "signed_at":signed_at,
            "offer_sig":hex::encode(key().sign(&Sha256::digest(preimage)).to_bytes())}),
        value,
    }
}
/// The T §10.11 digest signed by the miner key, or by another key.
fn handover(valid: bool) -> WalletCall {
    let (enc, ciphertext) = ([0x51u8; 32], [0x52u8; 40]);
    let mut digest = b"tee-market/v1/handover\0".to_vec();
    digest.extend_from_slice(&STREAM);
    digest.extend_from_slice(&enc);
    digest.extend_from_slice(&ciphertext);
    let signer = if valid {
        key()
    } else {
        SigningKey::from_bytes(&[0x13; 32])
    };
    WalletCall {
        to: STREAM,
        method: "handover".into(),
        body: json!({"enc":hex::encode(enc),"ciphertext":hex::encode(ciphertext),
            "miner_sig":hex::encode(signer.sign(&Sha256::digest(digest)).to_bytes())}),
        value: 0,
    }
}
/// The events so far, read as one second later, when the current second is
/// complete; the double's clock stays.
async fn events(chain: &LocalChain) -> Vec<Event> {
    let now = chain.block_time_ms().await.unwrap() / 1000;
    chain.set_now(now + 1);
    let events = chain.next_events().await.unwrap().events;
    chain.set_now(now);
    events
}
fn call(n: u64, status: u8) -> WalletCall {
    use tee_market_api::{invoice_digest, Address, Encode, InvoiceList, InvoiceRow};
    let answer = status == 1;
    let list = InvoiceList {
        rows: vec![InvoiceRow {
            n,
            first_token_ms: u32::from(answer),
            generation_ms: 2,
            status,
            code: if answer { 200 } else { 502 },
            usage: if answer {
                vec![
                    tee_market_api::LineCount { line: 0, count: 8 },
                    tee_market_api::LineCount { line: 4, count: 4 },
                ]
            } else {
                vec![]
            },
        }],
    };
    let model_hash = Sha256::digest(MODEL.as_bytes()).into();
    let sig = key().sign(&invoice_digest(&Address(STREAM), &model_hash, &list));
    WalletCall {
        to: STREAM,
        method: "invoice".into(),
        body: json!({"list":hex::encode(list.to_bytes()),"sig":hex::encode(sig.to_bytes())}),
        value: 0,
    }
}
fn mutate(mut call: WalletCall, offset: usize) -> WalletCall {
    let mut list = hex::decode(call.body["list"].as_str().unwrap()).unwrap();
    // G4 binds Stream, model and the complete ordered usage.
    let mut stream = STREAM;
    let mut model: [u8; 32] = Sha256::digest(MODEL.as_bytes()).into();
    match offset {
        36 => stream[0] ^= 1,
        68 => model[0] ^= 1,
        128 => list[18] = 2,
        _ => unreachable!(),
    }
    let bytes = [
        b"tee-market/v1/invoice\0".as_slice(),
        &stream,
        &model,
        &list,
    ]
    .concat();
    call.body["list"] = json!(hex::encode(list));
    call.body["sig"] = json!(hex::encode(key().sign(&Sha256::digest(bytes)).to_bytes()));
    call
}

#[test]
fn invoices_validate_signed_lists_and_replay_before_recording_paid_closed_and_mining() {
    let chain = chain();
    let invoice = call(1, 1);
    chain.validate_call(NOW * 1000, &invoice).unwrap();
    assert!(chain.validate_call(NOW * 1000 + 1, &invoice).is_err());
    assert!(
        chain.validate_call(NOW * 1000, &call(2, 1)).is_err(),
        "W1 ingress nonce strictly increases"
    );
    let summary = chain.summary();
    assert_eq!(summary["invoices"].as_array().unwrap().len(), 1);
    assert_eq!(summary["closed"].as_array().unwrap().len(), 1);
    assert_eq!(summary["mining"].as_array().unwrap().len(), 1);
    assert_eq!(summary["invoices"][0]["amount"], 16);
    assert!(summary["invoices"][0].get("request_network_fee").is_none());
}

/// S3, G8: a positive group pays one payout route and its commission.
/// A refusal still reports, with no payout. The local report route costs zero.
#[test]
fn requests_take_only_the_actual_payment_from_the_deal() {
    let chain = chain();
    let balance = || {
        chain.load_summary()["deals"][0]["balance"]
            .as_u64()
            .unwrap()
    };
    let before = balance();
    chain.validate_call(NOW * 1000, &call(1, 1)).unwrap();
    assert_eq!(balance(), before - 16 - 1 - 3);
    chain.validate_call(NOW * 1000 + 1, &call(2, 4)).unwrap();
    assert_eq!(balance(), before - 16 - 1 - 3);
}

#[test]
fn valid_signatures_cannot_authorize_wrong_context_model_status_or_stream() {
    for offset in [36, 68, 128] {
        assert!(chain()
            .validate_call(NOW * 1000, &mutate(call(1, 1), offset))
            .is_err());
    }
    let mut invoice = call(1, 1);
    invoice.to[0] ^= 1;
    assert!(chain().validate_call(NOW * 1000, &invoice).is_err());
    let mut invoice = call(1, 1);
    invoice.body["sig"] = json!(hex::encode([0u8; 64]));
    assert!(chain().validate_call(NOW * 1000, &invoice).is_err());
    // G8, S3: the deal pays for the Book's report, so a bill carries no money.
    let mut invoice = call(1, 1);
    invoice.value = 1;
    assert!(chain().validate_call(NOW * 1000, &invoice).is_err());
}

#[test]
fn wallet_attaches_its_registration_and_rejects_expiry() {
    let chain = chain();
    let mut invoice = call(1, 1);
    invoice.body["wallet_pubkey"] = json!(hex::encode([0xff; 32]));
    invoice.body["registration"] = json!({"miner_pubkey":"untrusted"});
    chain.validate_call(NOW * 1000, &invoice).unwrap();
    let summary = chain.summary();
    assert_eq!(summary["invoices"][0]["registration"], chain.registration());
    let expires = chain.registration()["expires_at"].as_u64().unwrap();
    chain.set_now(expires);
    assert!(chain.validate_call(expires * 1000, &call(2, 1)).is_err());
}

#[test]
fn refusal_is_terminal_and_neither_paid_nor_mined_and_closed_deals_reject() {
    let chain = chain();
    chain.validate_call(NOW * 1000, &call(1, 4)).unwrap();
    assert!(chain.validate_call(NOW * 1000 + 1, &call(1, 1)).is_err());
    let summary = chain.summary();
    assert_eq!(summary["closed"].as_array().unwrap().len(), 1);
    assert_eq!(summary["closed"][0]["amount"], 0);
    assert_eq!(summary["invoices"].as_array().unwrap().len(), 1);
    assert_eq!(chain.load_summary()["deals"][0]["invoices"], 0);
    assert_eq!(chain.load_summary()["deals"][0]["refusals"], 1);
    assert!(summary["mining"].as_array().unwrap().is_empty());
    chain.set_now(NOW + 3601);
    chain
        .validate_call(
            (NOW + 3601) * 1000,
            &WalletCall {
                to: STREAM,
                method: "close".into(),
                body: json!({}),
                value: 0,
            },
        )
        .unwrap();
    chain.set_now(NOW + 4802);
    assert!(chain
        .validate_call((NOW + 4802) * 1000, &call(2, 1))
        .is_err());
}

#[tokio::test]
async fn sell_requires_signed_backing_and_the_order_takes_one_whole_slot() {
    let chain = LocalChain::new_at(key().verifying_key().to_bytes(), [0x13; 32], NOW);
    events(&chain).await;
    let mut with_address = sell(NOW, TWO_SLOTS);
    with_address.body["offer"]["address"] = json!("127.0.0.1:8701");
    assert!(
        chain.validate_call(1, &with_address).is_err(),
        "G10 r18 offer has no address"
    );
    assert!(
        chain.validate_call(2, &sell(NOW, TWO_SLOTS - 1)).is_err(),
        "B2 requires the entire signed backing of both slots"
    );
    let backing = u128::from(BACKING);
    let below = chain.validate_call(3, &sell(NOW, RENT - 1)).unwrap_err();
    assert!(
        below.contains("offer rent"),
        "B1 SHELL below offer_rent: {below}"
    );
    assert!(
        chain.validate_call(4, &handover(true)).is_err(),
        "no deal yet"
    );
    let attached = RENT + 2 * backing - 1;
    // One authorized slot. The surplus buys no second slot and is not stored as offer backing.
    chain
        .validate_call(5, &signed_sell(PROFILE, NOW, 1, BACKING, attached))
        .unwrap();
    // W1: the seller wallet's events come with those of the book.
    let (wallet, others): (Vec<_>, Vec<_>) = events(&chain)
        .await
        .into_iter()
        .partition(|e| e.source == SELLER_WALLET);
    let sent = wallet.last().unwrap();
    assert_eq!(sent.name, "tee.wallet.sent");
    assert_eq!(
        sent.data,
        json!({"nonce":5,"to":hex::encode(BOOK),"value":attached.to_string()})
    );
    let names: Vec<_> = others.into_iter().map(|e| (e.name, e.data)).collect();
    assert_eq!(names[0].0, "tee.offer.stored");
    assert_eq!(names[1].0, "tee.offer.list");
    assert_eq!(
        names[4].0, "tee.offer.deleted",
        "B5 consumes the only signed slot even when more SHELL came with it"
    );
    assert_eq!(
        names[4].1["signed_at"], NOW,
        "the deletion names the offer by its signed_at"
    );
    assert_eq!(names[2].0, "tee.stream.deployed");
    assert_eq!(names[3].0, "tee.stream.rates");
    let terms = hex::decode(names[2].1["terms"].as_str().unwrap()).unwrap();
    // M G12, B5: the compact terms name the endpoint by its SHA-256 digest.
    assert_eq!(terms.len(), 321 + 32);
    assert_eq!(&terms[..32], &STREAM[32..]);
    assert_eq!(terms[320], 32);
    assert_eq!(&terms[321..], Sha256::digest(PROFILE.as_bytes()).as_slice());
    // B5: the book's current `market.commission_bp`.
    assert_eq!(u64::from_be_bytes(terms[288..296].try_into().unwrap()), 50);
    assert_eq!(
        names[5],
        ("tee.stream.funded".into(), json!({"amount":FUNDED}))
    );
    assert_eq!(chain.summary()["offers"][0]["funds"], BACKING);
}

/// S9: the stream contract takes a later handover (an address change) while
/// the deal is not done, also if it is closing; only the first returns the
/// handover fee.
#[tokio::test]
async fn handover_is_signed_then_again_until_a_closing_deal_ends_and_gates_the_deal() {
    let chain = LocalChain::new_at(key().verifying_key().to_bytes(), [0x13; 32], NOW);
    let frozen = BACKING + 1;
    chain
        .validate_call(
            1,
            &signed_sell(PROFILE, NOW, 1, frozen, RENT + u128::from(frozen)),
        )
        .unwrap();
    assert!(
        chain.validate_call(2, &call(1, 1)).is_err(),
        "S2: no handover yet"
    );
    assert!(
        chain.validate_call(3, &handover(false)).is_err(),
        "S9 bad_handover"
    );
    chain.validate_call(4, &handover(true)).unwrap();
    chain.validate_call(5, &handover(true)).unwrap();
    // G8: the deal fee less the payout fee of 3.
    assert_eq!(chain.summary()["handover_fees"], json!([frozen - 3]));
    let handover_event = events(&chain)
        .await
        .into_iter()
        .find(|e| e.name == "tee.stream.handover")
        .unwrap();
    assert_eq!(handover_event.source, STREAM);
    assert_eq!(chain.summary()["handovers"][0], handover_event.data);
    chain.validate_call(6, &call(1, 1)).unwrap();
    let close = WalletCall {
        to: STREAM,
        method: "close".into(),
        body: json!({}),
        value: 0,
    };
    assert!(chain.validate_call(7, &close).is_err());
    chain.validate_call(8, &handover(true)).unwrap();
    // S5: the seller was heard at `NOW`, so anyone may end the deal only 1,200 s later.
    chain.set_now(NOW + 1200);
    assert!(chain.validate_call(9, &close).is_err());
    chain.set_now(NOW + 1201);
    chain.validate_call(10, &close).unwrap();
    assert_eq!(
        chain.validate_call(11, &handover(true)).unwrap_err(),
        "closed",
        "an ended deal takes no handover"
    );
}

#[test]
fn a_late_handover_is_refused_and_the_deal_returns_exactly_its_money() {
    let chain = LocalChain::new_at(key().verifying_key().to_bytes(), [0x13; 32], NOW);
    chain.validate_call(1, &sell(NOW, TWO_SLOTS)).unwrap();
    let close = WalletCall {
        to: STREAM,
        method: "close".into(),
        body: json!({}),
        value: 0,
    };
    // S5: the seller was silent for more than 1,200 s, so the close ends the deal.
    chain.set_now(NOW + 1201);
    chain.validate_call(2, &close).unwrap();
    let error = chain.validate_call(3, &handover(true)).unwrap_err();
    assert_eq!(error, "closed");
    let summary = chain.summary();
    assert_eq!(summary["refunds"][0]["amount"], FUNDED);
    assert!(summary["handovers"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn the_event_view_reports_a_second_complete_only_with_all_its_events() {
    let chain = LocalChain::new_at(key().verifying_key().to_bytes(), [0x13; 32], NOW);
    let history = chain.next_events().await.unwrap();
    assert!(history.events.iter().all(|e| e.block_time < NOW));
    chain.validate_call(1, &sell(NOW, TWO_SLOTS)).unwrap();
    let update = chain.next_events().await.unwrap();
    assert!(update.events.is_empty(), "events may still come at NOW");
    chain.set_now(NOW + 1);
    let update = chain.next_events().await.unwrap();
    assert!(update
        .events
        .iter()
        .any(|e| e.name == "tee.stream.deployed"));
    assert!(update.events.iter().all(|e| e.block_time <= NOW));
}

/// The load stand's lagging event view: the history stays readable, a new
/// event is readable only `lag` seconds after its block, and the call and the
/// balance it changes are current at once.
#[tokio::test]
async fn a_lagging_event_view_delays_only_the_events() {
    let chain = LocalChain::new_at(key().verifying_key().to_bytes(), [0x13; 32], NOW);
    chain.set_lag(5);
    let history = chain.next_events().await.unwrap();
    assert!(history
        .events
        .iter()
        .any(|e| e.name == "tee.registration_v2"));
    assert_eq!(history.block_time_ms, (NOW - 5) * 1000);
    chain.validate_call(1, &sell(NOW, TWO_SLOTS)).unwrap();
    chain.set_now(NOW + 5);
    let update = chain.next_events().await.unwrap();
    assert!(update.events.is_empty(), "an event before its lag passed");
    chain.set_now(NOW + 6);
    let update = chain.next_events().await.unwrap();
    assert!(update
        .events
        .iter()
        .any(|e| e.name == "tee.stream.deployed"));
}

/// The load stand's top-up (S7, C10): after every second closed request the
/// buyer brings the deal back by what it paid since its last top-up. The
/// native balance has the money at once; under a lag its `tee.stream.funded`
/// reaches the event view later.
#[tokio::test]
async fn a_top_up_is_in_the_balance_at_once_and_its_event_follows_the_lag() {
    let chain = chain();
    chain.set_lag(5);
    chain.set_top_up(2);
    // S3: the native balance also holds what the invoice keeps.
    let keep = tee_market_api::economics::invoice_keep();
    chain.validate_call(3, &call(1, 1)).unwrap();
    assert_eq!(
        chain.stream_balance(STREAM).await,
        Some(keep + FUNDED as u128 - 20)
    );
    chain.validate_call(4, &call(2, 1)).unwrap();
    assert_eq!(
        chain.stream_balance(STREAM).await,
        Some(keep + FUNDED as u128)
    );
    let deal = &chain.load_summary()["deals"][0];
    assert_eq!(
        (
            deal["funded"].clone(),
            deal["top_ups"].clone(),
            deal["amount"].clone()
        ),
        (json!(FUNDED + 40), json!(1), json!(32))
    );
    chain.set_now(NOW + 5);
    let early = chain.next_events().await.unwrap().events;
    assert!(early
        .iter()
        .all(|e| e.name != "tee.stream.funded" || e.data["amount"] != 40));
    chain.set_now(NOW + 6);
    let late = chain.next_events().await.unwrap().events;
    let funded: Vec<_> = late
        .iter()
        .filter(|e| e.name == "tee.stream.funded" && e.data["amount"] == 40)
        .collect();
    assert_eq!(funded.len(), 1);
    assert_eq!(funded[0].source, STREAM);
}

/// `TEE_Market.md` §7: a read with no newer block and no new event waits
/// (no frequent polling); a newer block ends the wait.
#[tokio::test]
async fn a_read_without_a_newer_block_or_a_new_event_waits() {
    let chain = LocalChain::new_at(key().verifying_key().to_bytes(), [0x13; 32], NOW);
    chain.next_events().await.unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(300), chain.next_events())
            .await
            .is_err(),
        "a read answered without a newer block or a new event"
    );
    chain.set_now(NOW + 1);
    let update = tokio::time::timeout(std::time::Duration::from_secs(5), chain.next_events())
        .await
        .expect("a newer block ends the wait")
        .unwrap();
    assert_eq!(update.block_time_ms, (NOW + 1) * 1000);
}

#[test]
fn a_withdrawn_offer_retains_its_signing_bound_until_expiry() {
    let chain = LocalChain::new_at(key().verifying_key().to_bytes(), [0x13; 32], NOW);
    chain.validate_call(1, &sell(NOW, TWO_SLOTS)).unwrap();
    assert!(
        chain.validate_call(2, &sell(NOW, TWO_SLOTS)).is_err(),
        "B1: a stored offer bounds `signed_at`"
    );
    let withdraw = WalletCall {
        to: BOOK,
        method: "withdraw".into(),
        body: json!({"provider":PROFILE}),
        value: 0,
    };
    chain.validate_call(3, &withdraw).unwrap();
    // B1 and B3: withdrawing the offer cannot reopen its original signature.
    assert!(chain.validate_call(4, &sell(NOW, TWO_SLOTS)).is_err());
    chain.set_now(NOW + 1);
    chain.validate_call(5, &sell(NOW + 1, TWO_SLOTS)).unwrap();
    assert_eq!(chain.summary()["offers"].as_array().unwrap().len(), 2);
}

/// A registration stated after the start is in a complete second: the next
/// read of the event view delivers it, in the same second as `register`.
#[tokio::test]
async fn a_late_registration_is_delivered_by_the_next_read_in_the_same_second() {
    let chain = LocalChain::new(key().verifying_key().to_bytes());
    let now = chain.block_time_ms().await.unwrap() / 1000;
    chain.set_now(now);
    chain.next_events().await.unwrap();
    chain.register([0x13; 32]);
    let update = chain.next_events().await.unwrap();
    assert!(
        update
            .events
            .iter()
            .any(|e| e.name == "tee.registration_v2"),
        "{:?}",
        update.events
    );
}

#[tokio::test]
async fn b3_withdrawing_one_provider_leaves_the_other_providers_offer() {
    let chain = LocalChain::new_at(key().verifying_key().to_bytes(), [0x13; 32], NOW);
    chain.validate_call(1, &sell(NOW, TWO_SLOTS)).unwrap();
    let other = sell_for("https://api.example.com/v1", NOW, TWO_SLOTS);
    chain.validate_call(2, &other).unwrap();
    let withdraw = WalletCall {
        to: BOOK,
        method: "withdraw".into(),
        body: json!({"provider":PROFILE}),
        value: 0,
    };
    chain.validate_call(3, &withdraw).unwrap();
    assert!(chain.validate_call(4, &other).is_err());
    chain.set_now(NOW + 1);
    chain.validate_call(5, &sell(NOW + 1, TWO_SLOTS)).unwrap();
    let events = events(&chain).await;
    let deleted = events
        .iter()
        .find(|e| e.name == "tee.offer.deleted")
        .unwrap();
    // M event table: the deleted offer's provider is the raw endpoint digest.
    assert_eq!(
        deleted.data["provider"],
        hex::encode(Sha256::digest(PROFILE.as_bytes()))
    );
    assert_eq!(deleted.data["signed_at"], NOW);
}

#[test]
fn closed_requests_keep_only_gaps_and_every_replay_stays_refused() {
    let chain = chain();
    let mut nonce = NOW * 1000;
    let mut close = |n: u64| {
        nonce += 1;
        chain.validate_call(nonce, &call(n, 1))
    };
    for n in 1..=50 {
        close(n).unwrap();
    }
    assert_eq!(chain.retained_requests(), 0, "a closed prefix");
    close(52).unwrap();
    assert_eq!(chain.retained_requests(), 1, "the n above a gap");
    close(51).unwrap();
    assert_eq!(chain.retained_requests(), 0);
    for n in 1..=52 {
        assert!(close(n).is_err(), "replay of {n}");
    }
    let summary = chain.summary();
    assert_eq!(summary["invoices"].as_array().unwrap().len(), 52);
}
