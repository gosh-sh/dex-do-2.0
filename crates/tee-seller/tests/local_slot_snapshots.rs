//! Pure local state tests; all fixtures are explicit test-only market events.
mod support;
use serde_json::{json, Value};
use sha2::Digest;
use std::sync::atomic::{AtomicU64, Ordering};
use support::*;
use tee_seller::{Action, BuyerRequest, Event, Fees, Identities, Seller, WalletCall};

fn fresh() -> Seller {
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
            deploy: DEPLOY_FEE,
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

fn local_slot_snapshot(global: u32, profile: u32) {
    let mut seller = ready(1000);
    seller.update_status(status(global, profile, true)).unwrap();
    assert!(!wallets(seller.tick())
        .iter()
        .any(|call| call.method == "withdraw"));
    let _active = seller.admit(request(1)).unwrap();
    assert!(
        wallets(seller.tick())
            .iter()
            .any(|call| call.method == "withdraw"),
        "successful admission must debit both global and selected-profile free slots locally"
    );
    withdrawn(&mut seller, BOOK);
    // This is a replacement snapshot, not a base for reapplying outstanding
    // admissions. Inference 1 is still pending when capacity becomes available.
    seller.update_status(status(1, 1, true)).unwrap();
    assert!(
        signed(&mut seller).iter().any(|call| call.method == "sell"),
        "authoritative status must replace the local snapshot without a second debit"
    );
}

#[test]
fn p8_local_admission_debits_last_global_slot_and_status_replaces_snapshot() {
    local_slot_snapshot(1, 4);
}

#[test]
fn p8_local_admission_debits_last_profile_slot_and_status_replaces_snapshot() {
    local_slot_snapshot(256, 1);
}
