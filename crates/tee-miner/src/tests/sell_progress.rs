//! M P8, T §§9.1, 10.9. The real seller observation must pass the same
//! all-pairs check that precedes application of the config in the miner.
use super::seller_e2e::fixture::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use tee_seller::{Event, Fees, Identities, Seller};

#[derive(Clone, Copy, Debug, PartialEq)]
enum History {
    Empty,
    Open,
    Closing,
    Frozen,
    MissingBalance,
    MissingEnd,
}

fn seller() -> Seller {
    Seller::new(
        Identities {
            wallet: WALLET,
            wallet_address: SELLER_WALLET,
            miner: miner_key(),
            tls_spki_sha256: TLS,
            parameters: PARAMETERS,
            verifier: VERIFIER,
            book: books(&[(MODEL, BOOK), ("other", [0x44; 64])]),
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

fn replay(s: &mut Seller, old_wallet: bool, history: History) {
    let emit = |s: &mut Seller, source, name: &str, data| {
        s.observe(Event {
            chain_order: String::new(),
            id: name.as_bytes().to_vec(),
            source,
            name: name.into(),
            data,
            block_time: NOW,
        })
        .unwrap();
    };
    if old_wallet {
        emit(
            s,
            SELLER_WALLET,
            "tee.registration_v2",
            registration(NOW - 100, NOW + 1000),
        );
    }
    emit(
        s,
        BOOK,
        "tee.book.created",
        json!({"model_name":MODEL,"model_hash":hex::encode(Sha256::digest(MODEL.as_bytes())),"flags":0}),
    );
    if history != History::Empty {
        let mut fields = deal_fields(STREAM);
        if old_wallet {
            fields["miner_pubkey"] = json!(hex::encode([0x79; 32]));
        }
        emit(s, BOOK, "tee.stream.deployed", pack(&fields));
        emit(s, BOOK, "tee.stream.rates", rates(&fields));
        emit(s, STREAM, "tee.stream.funded", json!({"amount":1000}));
        if !old_wallet {
            emit(s, STREAM, "tee.stream.handover", handover());
        }
    }
    if history == History::Closing {
        emit(
            s,
            STREAM,
            "tee.stream.closing",
            json!({"requested_at":NOW + 1200}),
        );
    }
    if !old_wallet {
        emit(
            s,
            SELLER_WALLET,
            "tee.registration_v2",
            registration(NOW, NOW + 1000),
        );
    }
    if history == History::Frozen {
        let nonce = NOW * 1000 + 1;
        s.flight_sent(
            &tee_seller::WalletCall {
                to: STREAM,
                method: "close".into(),
                body: json!({}),
                value: 0,
            },
            nonce,
        );
        emit(
            s,
            SELLER_WALLET,
            "tee.wallet.sent",
            json!({"nonce":nonce,"to":hex::encode(STREAM),"value":"0"}),
        );
        emit(
            s,
            SELLER_WALLET,
            "tee.call.failed",
            json!({"nonce":nonce,"to":hex::encode(STREAM),"status":12}),
        );
    }
    // Only the native refusal of close suspends a deal (P8, P15).
    // An absent balance or zero alone proves no such refusal.
    let balance = match history {
        History::Empty => return,
        History::Frozen | History::MissingBalance => None,
        History::MissingEnd => Some(0),
        _ => Some(keep() + 1000),
    };
    s.stream_balance(STREAM, balance);
}

async fn check(
    h: &super::seller_endpoints::Endpoints,
    seq: u64,
    history: History,
    mask: u8,
) -> bool {
    let bit = |n: u8| mask & (1u8 << n) != 0;
    let (old, endpoint, model, early, restart) = (bit(0), bit(1), bit(2), bit(3), bit(4));
    let mut config = config();
    let pairs = config["models"][MODEL].take();
    config["models"] = json!({"other":pairs});
    if endpoint {
        config["models"]["other"][SECOND_PROVIDER] = config["models"]["other"][PROVIDER].clone();
    } else {
        let terms = config["models"]["other"][PROVIDER].take();
        config["models"]["other"] = json!({SECOND_PROVIDER:terms});
    }
    if model {
        config["models"][MODEL] = config["models"]["other"].clone();
    }
    let bytes = serde_json::to_vec(&config).unwrap();
    assert_eq!(h.send_config_bytes(&bytes).await.status(), 200);
    let mut s = seller();
    if restart {
        s.configure(&bytes).unwrap();
        replay(&mut s, old, history);
        let saved = s.take_state();
        s = seller();
        if let Some(state) = saved {
            s.restore_state(&state).unwrap();
        }
    }
    if early {
        s.configure(&bytes).unwrap();
    }
    replay(&mut s, old, history);
    if !early {
        s.configure(&bytes).unwrap();
    }
    let body = tee_seller::stand::capacity_observation(&s, seq);
    if report(h, &body).await != 200 {
        return false;
    }
    let public = h.status().await;
    let view = &public["sale_capacity"];
    assert_eq!(view["config_seq"], seq);
    for id in config["models"].as_object().unwrap().keys() {
        assert_eq!(public["sale_blocked"][id], "report");
    }
    let models = &view["models"];
    for (name, pairs) in config["models"].as_object().unwrap() {
        for (url, terms) in pairs.as_object().unwrap() {
            assert_eq!(models[name][url]["requested"], terms["deals"]);
        }
    }
    // This pair never had a deal. A bad history cannot consume its free slot.
    assert_eq!(models["other"][SECOND_PROVIDER]["reserved"], 0);
    let live = matches!(
        history,
        History::Open | History::MissingBalance | History::MissingEnd
    );
    let total: u64 = models
        .as_object()
        .unwrap()
        .values()
        .flat_map(|pairs| pairs.as_object().unwrap().values())
        .map(|pair| pair["reserved"].as_u64().unwrap())
        .sum();
    assert_eq!(total, u64::from(live));
    if live && model && endpoint {
        assert_eq!(models[MODEL][PROVIDER]["reserved"], 1);
    }
    true
}

#[tokio::test]
async fn sell_progress_history_product() {
    let h = super::seller_endpoints::Endpoints::start().await;
    let mut seq = 0;
    let mut rejected = 0;
    for history in [
        History::Empty,
        History::Open,
        History::Closing,
        History::Frozen,
        History::MissingBalance,
        History::MissingEnd,
    ] {
        for mask in 0u8..32 {
            seq += 1;
            if !check(&h, seq, history, mask).await {
                rejected += 1;
            }
        }
    }
    assert_eq!(rejected, 0, "rejected seller observations out of 192");
}

async fn report(h: &super::seller_endpoints::Endpoints, body: &serde_json::Value) -> u16 {
    h.seller
        .put("http://miner/v1/tool/admitted")
        .json(body)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn sale_blocked_before_report_and_after_refusal() {
    let h = super::seller_endpoints::Endpoints::start().await;
    assert_eq!(h.status().await["sale_blocked"], json!({}));
    assert_eq!(
        h.send_config_bytes(&serde_json::to_vec(&config()).unwrap())
            .await
            .status(),
        200
    );
    assert_eq!(h.status().await["sale_blocked"], json!({MODEL:"config"}));
    assert_eq!(
        report(
            &h,
            &json!({"sale_capacity":{"config_seq":1,"models":{MODEL:{"bad id":{}}}}})
        )
        .await,
        400
    );
    assert_eq!(h.status().await["sale_blocked"], json!({MODEL:"config"}));
    assert_eq!(
        report(
            &h,
            &json!({"sale_capacity":null,"sale_seq":1,"sale_blocked":{MODEL:"private url"}})
        )
        .await,
        400
    );
    let mut s = prepared(true);
    s.update_status(status(4, 4, true)).unwrap();
    let first = tee_seller::stand::capacity_observation(&s, 1);
    assert_eq!(report(&h, &first).await, 200);
    assert_eq!(h.status().await["sale_blocked"][MODEL], "report");
    assert_eq!(report(&h, &json!({"sale_capacity":null})).await, 200);
    assert_eq!(h.status().await["sale_blocked"][MODEL], "report");
    assert_eq!(
        h.send_config_bytes(&serde_json::to_vec(&config()).unwrap())
            .await
            .status(),
        200
    );
    assert_eq!(report(&h, &first).await, 200);
    assert_eq!(h.status().await["sale_blocked"][MODEL], "config");
}

fn prepared(registered: bool) -> Seller {
    let mut s = seller();
    s.configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();

    for (source, name, data) in [
        (PARAMETERS, "tee.params.tuning", json!({"tuning":tuning()})),
        (PARAMETERS, "tee.params.market", json!({"market":market()})),
        (
            SELLER_WALLET,
            "tee.registration_v2",
            registration(NOW, NOW + 86400),
        ),
    ] {
        if registered || source != SELLER_WALLET {
            s.observe(Event {
                chain_order: String::new(),
                id: name.as_bytes().to_vec(),
                source,
                name: name.into(),
                data,
                block_time: NOW,
            })
            .unwrap();
        }
    }
    s.check_clock(NOW * 1000, NOW * 1000).unwrap();
    s
}

#[tokio::test]
async fn sale_blocked_product() {
    let h = super::seller_endpoints::Endpoints::start().await;
    assert_eq!(
        h.send_config_bytes(&serde_json::to_vec(&config()).unwrap())
            .await
            .status(),
        200
    );
    for mask in 0..128 {
        let mut s = prepared(mask & 2 == 0);
        if mask & 64 != 0 {
            s.observe(Event {chain_order:String::new(),id:b"book".to_vec(),source:BOOK,name:"tee.book.created".into(),data: json!({"model_hash":hex::encode(Sha256::digest(MODEL.as_bytes())),"flags":0,"model_name":MODEL}),block_time:NOW}).unwrap();
            withdrawn(&mut s, BOOK);
            s.update_status(status(256, 4, true)).unwrap();
            for action in s.tick() {
                if let tee_seller::Action::SignOffer { model, .. } = action {
                    s.signed_offer(
                        &model,
                        json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])}),
                    )
                    .unwrap();
                }
            }
            if let Some(call) = s.tick().into_iter().find_map(|action| match action {
                tee_seller::Action::Wallet(call) if call.method == "sell" => Some(call),
                _ => None,
            }) {
                s.flight_sent(&call, NOW * 1000);
                s.observe(Event {
                    chain_order: String::new(),
                    id: b"stored".to_vec(),
                    source: BOOK,
                    name: "tee.offer.stored".into(),
                    data: stored_offer(&call),
                    block_time: NOW,
                })
                .unwrap();
            }
        }
        let mut input = status(if mask & 4 != 0 { 0 } else { 1 }, 1, true);
        let profile = &mut input["profiles"][PROVIDER];
        if mask & 8 != 0 {
            *profile = json!(null);
        }
        if mask & 8 == 0 && mask & 16 != 0 {
            profile["probe"][MODEL] =
                json!({"ok":false,"at":NOW,"failure":"probe_429","text":"private"});
        }
        if mask & 8 == 0 && mask & 32 != 0 {
            profile["models"] = json!([]);
        }
        s.update_status(input).unwrap();
        if mask & 1 != 0 {
            s.set_monotonic_ms(u64::MAX / 2);
        }
        let body = s.capacity_turn(1);
        assert_eq!(report(&h, &body).await, 200);
        let read = h.status().await;
        let offered = read["sale_capacity"]["models"][MODEL][PROVIDER]["offered"]
            .as_u64()
            .unwrap_or(0)
            > 0;
        let reason = &read["sale_blocked"][MODEL];
        assert_ne!(offered, reason.is_string(), "{mask}");
        if mask & 64 != 0 && mask & 3 == 0 {
            assert!(offered, "{mask} {reason}");
            continue;
        }
        let expected = [
            (1, "stale"),
            (2, "registration"),
            (8, "credentials"),
            (32, "model"),
            (4, "slots"),
            (16, "probe_429"),
        ]
        .into_iter()
        .find(|(flag, _)| mask & flag != 0)
        .map_or("book", |(_, word)| word);
        assert_eq!(reason, expected, "{mask}");
    }
}
