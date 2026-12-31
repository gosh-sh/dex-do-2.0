//! P18: concurrent deals of many buyers in two books and models, admitted and
//! completed by threads on one shared seller state, as the runtime shares it.
//! All events are explicit local test doubles.
mod support;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Barrier,
    },
};
use support::*;
use tee_seller::{
    Action, Admission, BuyerRequest, Event, Fees, Identities, Seller, SellerError, WalletCall,
};

const SECOND: &str = "second";
const BOOK2: [u8; 64] = [0x28; 64];
/// Buyer deals; one more deal per model follows them.
const DEALS: usize = 32;
/// G8 with L = 100 and prices (1, 0.25, 2) SHELL: reserve 200, commission 1,
/// payout 3. No synthetic rent.
const COST: u64 = 204;

fn model(i: usize) -> &'static str {
    if i.is_multiple_of(2) {
        MODEL
    } else {
        SECOND
    }
}
fn book(model: &str) -> [u8; 64] {
    if model == MODEL {
        BOOK
    } else {
        BOOK2
    }
}
fn profile(model: &str) -> &'static str {
    if model == MODEL {
        PROVIDER
    } else {
        SECOND_PROVIDER
    }
}
fn stream(i: usize) -> [u8; 64] {
    stream_address(book(model(i)), 0x80 + i as u8)
}
fn buyer_key(i: usize) -> SigningKey {
    SigningKey::from_bytes(&[0xa0 + i as u8; 32])
}
/// Requests covered by the funds of deal `i`; deal `i` gets one more request.
fn covered(i: usize) -> u64 {
    1 + (i % 3) as u64
}

fn event(s: &mut Seller, source: [u8; 64], name: &str, data: Value) {
    static ID: AtomicU64 = AtomicU64::new(1);
    s.observe(Event {
        chain_order: String::new(),
        id: ID.fetch_add(1, Ordering::Relaxed).to_be_bytes().to_vec(),
        source,
        name: name.into(),
        data,
        block_time: NOW,
    })
    .unwrap();
}
fn clock(s: &mut Seller, now: u64) {
    s.check_clock(now * 1000, now * 1000).unwrap();
}
fn wallets(actions: Vec<Action>) -> Vec<WalletCall> {
    actions
        .into_iter()
        .filter_map(|action| match action {
            Action::Wallet(call) => Some(call),
            _ => None,
        })
        .collect()
}
/// Free slots of the miner: `free` for each of the two profiles. P8: the
/// running requests of a deal beyond its first use only unpromised slots, so
/// each profile's `max` leaves room for every parallel request of its deals
/// after its standing, unresolved and dealt slots; else `429 busy` is correct.
const PROFILE_MAX: u32 = 128;
fn two_profile_status(free: [u32; 2]) -> Value {
    let mut status = status(256, 4, true);
    let mut second = status["profiles"][PROVIDER].clone();
    second["models"] = json!([SECOND]);
    second["slots"] = json!({"max":PROFILE_MAX,"busy":PROFILE_MAX - free[1],"free":free[1]});
    second["probe"] = json!({SECOND:{"ok":true,"request_id":hex::encode([8;16])}});
    second["context_lengths"] = json!({SECOND:CONTEXT_LENGTH});
    status["profiles"][PROVIDER]["slots"] =
        json!({"max":PROFILE_MAX,"busy":PROFILE_MAX - free[0],"free":free[0]});
    status["profiles"][SECOND_PROVIDER] = second;
    status
}
fn fresh() -> Seller {
    Seller::new(
        Identities {
            wallet: WALLET,
            wallet_address: SELLER_WALLET,
            miner: miner_key(),
            tls_spki_sha256: TLS,
            parameters: PARAMETERS,
            verifier: VERIFIER,
            book: books(&[(MODEL, BOOK), (SECOND, BOOK2)]),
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
fn seed(s: &mut Seller, free: [u32; 2]) {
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
    let mut config = config();
    config["models"][SECOND][profile(SECOND)] = config["models"][MODEL][PROVIDER].clone();
    s.configure(&serde_json::to_vec(&config).unwrap()).unwrap();
    s.update_status(two_profile_status(free)).unwrap();
    event(
        s,
        SELLER_WALLET,
        "tee.registration_v2",
        registration(NOW, NOW + 86400),
    );
    for m in [MODEL, SECOND] {
        let hash = hex::encode(Sha256::digest(m.as_bytes()));
        event(
            s,
            book(m),
            "tee.book.created",
            json!({"model_hash":hash,"flags":0,"model_name":m}),
        );
        withdrawn_for(s, book(m), profile(m));
    }
}
/// The `sell` of each book at `signed_at`.
fn sells(s: &mut Seller, signed_at: u64) -> BTreeMap<[u8; 64], WalletCall> {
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
        .filter(|c| c.method == "sell")
        .map(|c| (c.to, c))
        .collect()
}
/// Deal `i` of model `model(i)` with `funds` and its handover.
fn deal(s: &mut Seller, i: usize, funds: u64) {
    let mut fields = deal_fields(stream(i));
    fields["provider"] = json!(profile(model(i)));
    fields["buyer_pubkey"] = json!(hex::encode(buyer_key(i).verifying_key().to_bytes()));
    event(s, book(model(i)), "tee.stream.deployed", pack(&fields));
    event(s, book(model(i)), "tee.stream.rates", rates(&fields));
    event(s, stream(i), "tee.stream.funded", json!({"amount":funds}));
    s.stream_balance(stream(i), Some(keep() + u128::from(funds)));
    event(s, stream(i), "tee.stream.handover", handover());
}
fn request(i: usize, n: u64, model: &str) -> BuyerRequest {
    let mut preimage = b"tee-market/v1/request\0".to_vec();
    preimage.extend_from_slice(&stream(i));
    BuyerRequest {
        deal: hex::encode(stream(i)),
        n: n.to_string(),
        sig: hex::encode(buyer_key(i).sign(&Sha256::digest(preimage)).to_bytes()),
        body: serde_json::to_vec(&json!({"model":model,"messages":[],"stream":true})).unwrap(),
    }
}
/// The miner's TMU5 certificate of request `n` of deal `i` for its model.
fn certificate_of(i: usize, n: u64) -> Value {
    let cert = certificate(stream(i), n, 1);
    let mut preimage = hex::decode(cert["preimage"].as_str().unwrap()).unwrap();
    preimage[68..100].copy_from_slice(&Sha256::digest(model(i).as_bytes()));
    // G8: keep the exact saturation boundary under every interleaving.
    // 98 input and 51 output at the fixture rates owe 200 plus 1 commission.
    // The certificate ends with the lines 0, input, and 4, output, and their counts.
    preimage[115..119].copy_from_slice(&98u32.to_be_bytes());
    preimage[121..125].copy_from_slice(&51u32.to_be_bytes());
    let sig = SigningKey::from_bytes(&MINER_SEED).sign(&Sha256::digest(&preimage));
    json!({"preimage":hex::encode(preimage),"sig":hex::encode(sig.to_bytes())})
}

#[test]
fn p18_concurrent_deals_of_many_buyers_books_and_models_keep_exact_accounting() {
    let fee = DEAL_NETWORK_FEE as u64;
    // One free slot of each profile stays after every covered request.
    let mut slots = [1u32, 1];
    for i in 0..DEALS {
        slots[i % 2] += covered(i) as u32;
    }
    let mut s = fresh();
    seed(&mut s, slots);
    let first = sells(&mut s, NOW);
    assert_eq!(first.len(), 2);
    for (book, sell) in &first {
        let m = if *book == BOOK { 0 } else { 1 };
        assert_eq!(sell.value, OFFER_RENT + slots[m] as u128 * DEAL_NETWORK_FEE);
        s.flight_sent(sell, NOW * 1000 + m as u64);
        event(&mut s, *book, "tee.offer.stored", stored_offer(sell));
    }
    // The buyer deals, then one more deal of each model.
    for i in 0..DEALS + 2 {
        let funds = if i < DEALS { covered(i) * COST } else { COST };
        deal(&mut s, i, funds);
    }
    // P8: each order took one handover fee from its own offer's funds count.
    // Both pairs passed a probe after their signatures (T section 10.9).
    clock(&mut s, NOW + 160);
    let mut probed = two_profile_status(slots);
    probed["profiles"][PROVIDER]["probe"][MODEL]["at"] = json!((NOW + 160) * 1000);
    probed["profiles"][SECOND_PROVIDER]["probe"][SECOND]["at"] = json!((NOW + 160) * 1000);
    s.update_status(probed).unwrap();
    let renewal = sells(&mut s, NOW + 160);
    for book in [BOOK, BOOK2] {
        assert_eq!(
            renewal[&book].value,
            OFFER_RENT + (DEALS as u128 / 2 + 1) * fee as u128,
            "funds count of each book"
        );
    }

    // Every buyer sends one request more than its funds cover, and one
    // request in the other model, all at once.
    let s = Arc::new(s);
    let mut jobs = Vec::new();
    for i in 0..DEALS {
        for n in 1..=covered(i) + 1 {
            jobs.push((i, n, model(i)));
        }
        jobs.push((i, 99, model(i + 1)));
    }
    let barrier = Arc::new(Barrier::new(jobs.len()));
    let handles: Vec<_> = jobs
        .into_iter()
        .map(|(i, n, m)| {
            let s = s.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                let admitted: Result<Admission, SellerError> = s.admit(request(i, n, m));
                let calls = admitted.as_ref().ok().map(|admission| {
                    // The relay runs between admission and completion.
                    std::thread::yield_now();
                    s.finish(admission, Some(certificate_of(i, n)), true)
                        .unwrap()
                });
                (
                    i,
                    n,
                    admitted.map(|_| ()).map_err(|e| (e.status, e.code)),
                    calls,
                )
            })
        })
        .collect();
    let mut admitted: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
    let mut invoices: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
    for (i, n, result, calls) in handles.into_iter().map(|h| h.join().unwrap()) {
        if n == 99 {
            assert_eq!(
                result,
                Err((401, "unknown_deal")),
                "deal {i} in the other model"
            );
            continue;
        }
        match result {
            Ok(()) => {
                admitted.entry(i).or_default().insert(n);
            }
            Err(e) => assert_eq!(e, (402, "not_covered"), "deal {i} request {n}"),
        }
        for call in calls.unwrap_or_default() {
            assert_eq!(call.method, "invoice");
            assert_eq!(call.to, stream(i), "invoice of deal {i} goes to its stream");
            assert_eq!(call.body["n"], n);
            let preimage = hex::decode(call.body["cert"]["preimage"].as_str().unwrap()).unwrap();
            assert_eq!(preimage[36..68], context(stream(i), n));
            assert_eq!(
                preimage[68..100],
                Sha256::digest(model(i).as_bytes())[..],
                "no cross-model certificate"
            );
            invoices.entry(i).or_default().push(n);
        }
    }
    for i in 0..DEALS {
        // P10 at the boundary: exactly the covered requests are admitted.
        assert_eq!(
            admitted[&i].len() as u64,
            covered(i),
            "deal {i}: admitted exactly its funds"
        );
        let mut sent = invoices[&i].clone();
        sent.sort();
        assert_eq!(
            sent,
            admitted[&i].iter().copied().collect::<Vec<_>>(),
            "deal {i}: one invoice per admitted request"
        );
    }
    let mut s = Arc::try_unwrap(s).ok().unwrap();
    // The invoices wait for their `tee.request.closed`: nothing is left free.
    for i in 0..DEALS {
        let next = covered(i) + 2;
        let refused = s.admit(request(i, next, model(i))).unwrap_err();
        assert_eq!(
            (refused.status, refused.code),
            (402, "not_covered"),
            "deal {i}"
        );
    }
    // P8: exactly one slot of each profile is left, so no offer is withdrawn;
    // one more deal of each model takes it and its offer is withdrawn.
    assert!(!wallets(s.tick()).iter().any(|c| c.method == "withdraw"));
    for (last, book) in [(DEALS, BOOK), (DEALS + 1, BOOK2)] {
        s.admit(request(last, 1, model(last))).unwrap();
        let withdrawn: Vec<_> = wallets(s.tick())
            .into_iter()
            .filter(|c| c.method == "withdraw")
            .map(|c| c.to)
            .collect();
        assert_eq!(
            withdrawn,
            vec![book],
            "only the offer whose last slot is taken"
        );
    }
}
