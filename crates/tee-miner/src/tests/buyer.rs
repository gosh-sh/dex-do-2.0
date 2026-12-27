//! The buyer client of market 5.9: its rules, and the one `Buyer` that reaches the chain through
//! `Wallet`.
use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
pub(super) use tee_buyer::*;
use tee_market_api::{book::RetainedBookRecord, Decode, ReclaimArgs, BOOK_FEE};
use tee_seller::{k1, method_id, Event, Fees};

/// The ready buyer program, whose own functions the test below runs.
#[allow(dead_code)]
#[path = "../../../tee-buyer/examples/buy_on_network.rs"]
mod buy_on_network;

/// The local chat APIs, whose router the tests below call.
#[allow(dead_code)]
#[path = "../../../../clients/main.rs"]
mod chat_api;

/// P14: an answer of the seller program itself, which carries no certificate.
pub(super) async fn own_answer(response: reqwest::Response, status: u16, code: &str) {
    let body = assert_error(response, status, code).await;
    assert!(body["error"].get("metadata").is_none(), "{body}");
}

fn deal(miner: &SigningKey) -> Deal {
    Deal {
        stream: stream(0x24),
        model: "canonical".into(),
        miner: miner.verifying_key().to_bytes(),
        tls_spki_sha256: [0x13; 32],
        keys: Keys::fresh(),
    }
}

fn sign(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    key.sign(&Sha256::digest(message)).to_bytes()
}

#[test]
fn c2_only_the_deals_signed_handover_to_this_buyer_gives_an_endpoint() {
    let miner = SigningKey::from_bytes(&[0x12; 32]);
    let deal = deal(&miner);
    let seal = |address: &[u8], to: [u8; 32], stream: [u8; 64]| {
        let to = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&to).unwrap();
        let info = handover_info(&stream);
        let (enc, mut sender) = hpke::setup_sender::<
            ChaCha20Poly1305,
            HkdfSha256,
            X25519HkdfSha256,
            _,
        >(&OpModeS::Base, &to, &info, &mut rand_core::OsRng)
        .unwrap();
        let ciphertext = sender.seal(address, b"").unwrap();
        (enc.to_bytes().to_vec(), ciphertext)
    };
    let event = |key: &SigningKey, (enc, ciphertext): (Vec<u8>, Vec<u8>), stream: [u8; 64]| {
        let sig = sign(
            key,
            &[&handover_info(&stream)[..], &enc, &ciphertext].concat(),
        );
        json!({"enc":hex::encode(enc),"ciphertext":hex::encode(ciphertext),
            "miner_sig":hex::encode(sig)})
    };
    let mine = |address: &[u8]| {
        let sealed = seal(address, deal.keys.box_public, deal.stream);
        deal.endpoint(&event(&miner, sealed, deal.stream))
    };
    // T §10.11, market S9: the last address whose handover event fits the
    // AVM event limit, and the first that does not.
    let longest = format!("{}:8701", "a".repeat(278));
    let too_long = format!("a{longest}");
    for address in ["seller.example:8701", "[::1]:8701", longest.as_str()] {
        assert_eq!(mine(address.as_bytes()).unwrap(), address);
    }
    for address in [
        "seller.example:8700",
        ":8701",
        "seller.example",
        "user@seller.example:8701",
        "seller.example/x:8701",
        "seller example:8701",
        "::1:8701",
        "[seller]:8701",
        "s\u{e9}ller.example:8701",
        too_long.as_str(),
    ] {
        assert_eq!(mine(address.as_bytes()), Err("endpoint"), "{address}");
    }
    assert_eq!(mine(b"\xff:8701"), Err("endpoint"));
    // Another signer, another deal's handover, another buyer's, and the void one (T §10.11).
    let sealed = || seal(b"seller.example:8701", deal.keys.box_public, deal.stream);
    let other = SigningKey::from_bytes(&[0x14; 32]);
    let cases = [
        (event(&other, sealed(), deal.stream), "signature"),
        (event(&miner, sealed(), [0x25; 64]), "signature"),
        (
            event(
                &miner,
                seal(b"seller.example:8701", deal.keys.box_public, [0x25; 64]),
                deal.stream,
            ),
            "ciphertext",
        ),
        (
            event(
                &miner,
                seal(
                    b"seller.example:8701",
                    Keys::fresh().box_public,
                    deal.stream,
                ),
                deal.stream,
            ),
            "ciphertext",
        ),
        (
            event(&miner, (vec![0; 32], vec![0; 16]), deal.stream),
            "void",
        ),
        (json!({}), "signature"),
    ];
    for (event, reason) in cases {
        assert_eq!(deal.endpoint(&event), Err(reason));
    }
}

#[test]
fn s2_s4_a_certificate_is_of_one_request_of_this_deal_and_its_seller() {
    let miner = SigningKey::from_bytes(&[0x12; 32]);
    let deal = deal(&miner);
    let preimage = |status, tokens| preimage(&deal, status, tokens, 502);
    let answer = preimage(6, [10, 5, 10]);
    let cert = deal.certificate(7, &signed(&miner, &answer)).unwrap();
    assert_eq!([cert.input, cert.output, cert.cached], [10, 5, 10]);
    assert_eq!((cert.first_token_ms, cert.generation_ms), (5, 6));
    assert_eq!((cert.status, cert.code), (6, 502));
    let changed = |at: usize| {
        let mut preimage = answer.clone();
        preimage[at] ^= 1;
        preimage
    };
    let other = SigningKey::from_bytes(&[0x14; 32]);
    for (n, cert, reason) in [
        (7, signed(&miner, &changed(0)), "preimage"),
        (7, signed(&miner, &answer[..122]), "preimage"),
        (7, signed(&other, &answer), "signature"),
        (7, signed(&miner, &changed(4)), "signature"),
        (8, signed(&miner, &answer), "context"),
        (7, signed(&miner, &changed(36)), "context"),
        (7, signed(&miner, &changed(68)), "model"),
        (7, signed(&miner, &preimage(2, [1, 1, 0])), "status"),
        (7, signed(&miner, &preimage(1, [1, 1, 2])), "tokens"),
        (7, signed(&miner, &preimage(4, [1, 0, 0])), "tokens"),
    ] {
        assert_eq!(deal.certificate(n, &cert).unwrap_err(), reason);
    }
    for status in [3, 4, 5] {
        let cert = signed(&miner, &preimage(status, [0; 3]));
        assert_eq!(deal.refusal(7, &refused(cert)).unwrap().status, status);
    }
    let paid = refused(signed(&miner, &answer));
    assert_eq!(deal.refusal(7, &paid).unwrap_err(), "status");
    assert_eq!(deal.refusal(7, &json!({})).unwrap_err(), "preimage");
}

/// Formal case TM-17.N10, technical sections 12.1 and 12.3, market S2/S4: the miner's signature
/// covers all 123 bytes of the TMU3 preimage. Under the original signature, a change of any one
/// byte of the preimage, a token count included, or of the signature is refused; the unchanged
/// certificate is accepted.
#[test]
fn tm17_n10_a_change_of_any_byte_of_a_signed_certificate_is_refused() {
    let miner = SigningKey::from_bytes(&[0x12; 32]);
    let deal = deal(&miner);
    let answer = preimage(&deal, 1, [10, 5, 2], 200);
    assert_eq!(answer.len(), 123);
    let sig = sign(&miner, &answer);
    let cert = |preimage: &[u8], sig: &[u8]| json!({"preimage":hex::encode(preimage),"sig":hex::encode(sig)});
    let accepted = deal.certificate(7, &cert(&answer, &sig)).unwrap();
    assert_eq!(
        (
            accepted.status,
            accepted.input,
            accepted.output,
            accepted.cached
        ),
        (1, 10, 5, 2)
    );
    for at in 0..answer.len() {
        let mut changed = answer.clone();
        changed[at] ^= 0x01;
        assert!(
            deal.certificate(7, &cert(&changed, &sig)).is_err(),
            "preimage byte {at}"
        );
    }
    for at in 0..sig.len() {
        let mut changed = sig;
        changed[at] ^= 0x01;
        assert!(
            deal.certificate(7, &cert(&answer, &changed)).is_err(),
            "signature byte {at}"
        );
    }
}

/// The certificate of request 7 (T §12.3).
fn preimage(deal: &Deal, status: u8, tokens: [u32; 3], code: u16) -> Vec<u8> {
    let context = [
        b"tee-market/v1/context\0".as_slice(),
        &deal.stream,
        &7u64.to_be_bytes(),
    ];
    let mut preimage = [b"TMU3".as_slice(), &deal.miner].concat();
    preimage.extend_from_slice(&Sha256::digest(context.concat()));
    preimage.extend_from_slice(&Sha256::digest("canonical"));
    for number in [tokens[0], tokens[1], tokens[2], 5, 6] {
        preimage.extend_from_slice(&number.to_be_bytes());
    }
    preimage.push(status);
    preimage.extend_from_slice(&code.to_be_bytes());
    preimage
}

fn signed(key: &SigningKey, preimage: &[u8]) -> Value {
    json!({"preimage":hex::encode(preimage),"sig":hex::encode(sign(key, preimage))})
}

fn refused(cert: Value) -> Value {
    json!({"error":{"metadata":{"certificate":cert}}})
}

#[test]
fn c4_a_busy_or_failed_seller_moves_the_session_before_the_first_token() {
    let miner = SigningKey::from_bytes(&[0x12; 32]);
    let deal = deal(&miner);
    let certified = |code| {
        refused(signed(
            &miner,
            &preimage(&deal, if code == 429 { 3 } else { 4 }, [0; 3], code),
        ))
    };
    let after = |status, error| deal.after(7, &Answer::Error(status, error)).unwrap();
    for (codes, next) in [
        (&[429, 500, 502, 503, 504, 599][..], Next::Move),
        (
            &[401, 402, 404, 405, 408, 410, 421, 423, 424, 426, 498],
            Next::Move,
        ),
        (&[400, 403, 409, 413, 422, 451, 499], Next::Application),
    ] {
        for code in codes {
            // An error answer, and a terminal error of a stream by its certificate.
            assert_eq!(after(*code, certified(*code)), next, "{code}");
            assert_eq!(after(200, certified(*code)), next, "{code}");
        }
    }
    // P14: the seller program's own answers.
    for (status, next) in [
        (503, Next::Move),
        (410, Next::NewDeal),
        (400, Next::Application),
        (401, Next::Application),
        (402, Next::Application),
        (413, Next::Application),
    ] {
        assert_eq!(
            after(status, json!({"error":{"code":"own"}})),
            next,
            "{status}"
        );
    }
    // Another request's certificate is none.
    let other = refused(signed(
        &SigningKey::from_bytes(&[0x14; 32]),
        &preimage(&deal, 4, [0; 3], 401),
    ));
    assert_eq!(after(401, other), Next::Application);
    assert_eq!(deal.after(7, &Answer::Nothing), Some(Next::Move));
}

#[test]
fn c4_text_reasoning_and_function_calls_are_tokens() {
    let token = |delta: Value| content(&json!({"choices":[{"delta":delta}]}));
    for delta in [
        json!({"content":"a"}),
        json!({"reasoning":"a"}),
        json!({"tool_calls":[{"index":0}]}),
    ] {
        assert!(token(delta));
    }
    for delta in [
        json!({"role":"assistant"}),
        json!({"content":"","reasoning":null,"tool_calls":[]}),
    ] {
        assert!(!token(delta));
    }
    assert!(!content(&json!({"choices":[],"usage":{}})));
}

#[tokio::test]
async fn c4_an_answer_is_read_up_to_its_first_token() {
    let miner = SigningKey::from_bytes(&[0x12; 32]);
    let identity = rcgen::generate_simple_self_signed(vec!["seller".into()]).unwrap();
    let mut deal = deal(&miner);
    deal.tls_spki_sha256 = Sha256::digest(identity.key_pair.public_key_der()).into();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let at = listener.local_addr().unwrap().to_string();
    let client = client(deal.tls_spki_sha256);
    // The seller's answer to request 7, which then ends, breaks or falls silent.
    let answer = async |status: &str, body: &str, then: &str| {
        let seller = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            assert_ne!(tls.read(&mut [0; 4096]).await.unwrap(), 0);
            let answer = format!("HTTP/1.1 {status}\r\nconnection: close\r\n\r\n{body}");
            tls.write_all(answer.as_bytes()).await.unwrap();
            match then {
                "ends" => tls.shutdown().await.unwrap(),
                "breaks" => drop(tls),
                _ => std::future::pending().await,
            }
            std::future::pending().await
        };
        let request = deal.request(&client, &at, 7);
        tokio::select! {
            answer = first_token(request, Duration::from_millis(500)) => answer,
            answer = seller => answer,
        }
    };
    let event = |event: Value| format!("data: {event}\n\n");
    let role = event(json!({"choices":[{"delta":{"role":"assistant"}}]}));
    let token = event(json!({"choices":[{"delta":{"content":"a"}}]}));
    let begun = format!(": keep-alive\n\n{role}");
    for then in ["falls silent", "breaks", "ends"] {
        let nothing = answer("200 OK", &begun, then).await;
        assert!(matches!(nothing, Answer::Nothing), "{then}");
    }
    let stream = begun.clone() + &token;
    match answer("200 OK", &stream, "falls silent").await {
        Answer::Tokens(read, _) => assert_eq!(read, stream.as_bytes()),
        other => panic!("{other:?}"),
    }
    // The terminal error follows the provider's own error event (T §10.6).
    let provider_error = event(json!({"error":{"message":"overloaded"}}));
    for (code, next) in [(502, Next::Move), (422, Next::Application)] {
        let terminal = refused(signed(&miner, &preimage(&deal, 4, [0; 3], code)));
        let stream = begun.clone() + &provider_error + &event(terminal) + "data: [DONE]\n\n";
        let error = answer("200 OK", &stream, "ends").await;
        assert_eq!(deal.after(7, &error), Some(next));
    }
    let busy = refused(signed(&miner, &preimage(&deal, 3, [0; 3], 429))).to_string();
    let busy = answer("429 Too Many Requests", &busy, "ends").await;
    assert_eq!(deal.after(7, &busy), Some(Next::Move));
    drop(listener);
    let nothing = first_token(deal.request(&client, &at, 7), Duration::from_secs(5)).await;
    assert!(matches!(nothing, Answer::Nothing));
}

#[test]
fn c9_a_restart_continues_a_deal_with_its_keys_and_next_number() {
    let directory = tempfile::tempdir().unwrap();
    let disk = directory.path();
    let mut kept = Kept {
        keys: Keys::fresh(),
        session: "session".into(),
        model: "canonical".into(),
        stream: None,
        next: 1,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    // Before `order`.
    kept.write(disk);
    assert_eq!(Kept::read(disk)[0].stream, None);
    kept.stream = Some([0x24; 64]);
    assert_eq!(kept.number(disk), 1);
    for file in fs::read_dir(disk).unwrap() {
        let mode = file.unwrap().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let mut restarted = Kept::read(disk).pop().unwrap();
    assert_eq!(restarted.keys.sign, kept.keys.sign);
    let secret = |kept: &Kept| kept.keys.box_secret.to_bytes();
    assert_eq!(secret(&restarted), secret(&kept));
    assert_eq!(restarted.keys.box_public, kept.keys.box_public);
    assert_eq!(
        (restarted.session.as_str(), restarted.stream),
        ("session", kept.stream)
    );
    assert_eq!(restarted.number(disk), 2);
    assert_eq!(Kept::read(disk)[0].next, 3);
    restarted.delete(disk);
    assert!(Kept::read(disk).is_empty());
}

#[test]
fn c10_the_deal_is_topped_up_before_its_free_money_runs_out() {
    let mut money = Money {
        prices: [1_000_000, 250_000, 2_000_000],
        context_length: 100,
        commission_bp: 50,
        payout_fee: 3,
        ..Money::default()
    };
    // G8: the reserve of G3, its commission and the payout it may still need.
    assert_eq!(money.cost(None), 200 + 1 + 3);
    assert_eq!(money.cost(Some(10)), 110 + 1 + 3);
    assert_eq!(money.top_up(10), None);
    // C2: the first money is 20 request costs and the network fee of the deal; X1: the free
    // money is the Stream's actual balance less its close funding (S3) and open admitted work.
    let keep = tee_market_api::economics::invoice_keep();
    money.event("tee.stream.funded", &json!({"amount":"0"}));
    money.balance = keep + 20 * 204;
    assert_eq!(money.free(), 20 * 204);
    for n in 1..=10 {
        money.open.insert(n, money.cost(None));
    }
    assert_eq!(money.top_up(10), None);
    money.open.insert(11, money.cost(Some(10)));
    let amount = money.top_up(10).unwrap();
    // G8: no rent or other reserve is added to a `next`.
    assert_eq!(amount, 10 * 204 + 114);
    // One `next` at a time.
    assert_eq!(money.top_up(10), None);
    money.event("tee.stream.funded", &json!({"amount":amount.to_string()}));
    money.balance += amount;
    assert_eq!(money.free(), 20 * 204);
    // A closed request frees its cost; what it paid is gone from the actual balance.
    let closed = |n: u64, status: u8, amount: u64| json!({"n":n,"status":status,"amount":amount.to_string()});
    money.event("tee.request.closed", &closed(1, 1, 20));
    money.balance -= 20 + 1 + 3;
    assert_eq!(money.free(), 21 * 204 - 20 - 1 - 3);
    money.event("tee.request.closed", &closed(2, 6, 20));
    money.balance -= 20 + 1 + 3;
    money.event("tee.request.closed", &closed(3, 4, 0));
    money.open.remove(&4);
    assert_eq!(money.free(), 24 * 204 - 2 * (20 + 1 + 3));
    // None to a closing deal.
    for n in 12..=40 {
        money.open.insert(n, money.cost(None));
    }
    money.event("tee.stream.closing", &json!({}));
    assert_eq!(money.top_up(10), None);
}

#[test]
fn g8_buyer_request_cost_omits_the_payout_at_a_zero_principal_bound() {
    let money = Money {
        prices: [0, 0, 2_000_000],
        context_length: 100,
        commission_bp: 50,
        payout_fee: 3,
        ..Money::default()
    };
    assert_eq!(money.cost(Some(0)), 0);
    assert_eq!(money.cost(Some(1)), 2 + 1 + 3);
    assert_eq!(money.cost(None), 200 + 1 + 3);
}

#[test]
fn g8_coverage_is_the_actual_balance_less_the_open_admitted_work() {
    let fees = Fees {
        rent_per_day: 86_400,
        payout: 3,
        invoice_report: 0,
        work: 4,
        deploy: 11,
    };
    let mut money = Money::new(
        [1_000_000, 250_000, 2_000_000],
        100,
        50,
        [1_200, 3_600],
        &fees,
    );
    let cost = 200 + 1 + 3;
    assert_eq!(money.cost(None), cost);
    // C10, S3: free money is exactly the actual balance less what the
    // Stream's invoice keeps and the open admitted work.
    let keep = tee_market_api::economics::invoice_keep();
    money.event("tee.stream.funded", &json!({"amount":"0"}));
    money.balance = keep + 2 * cost;
    assert_eq!(money.free(), 2 * cost as i128);
    money.open.insert(1, cost);
    assert_eq!(money.free(), cost as i128);
    money.open.insert(2, cost);
    assert_eq!(money.free(), 0);
    // Over-admission: a third request is not covered.
    money.open.insert(3, cost);
    assert_eq!(money.free(), -(cost as i128));
    money.open.remove(&3);
    // The top-up brings free money to 2 × DEAL_AHEAD costs, nothing more.
    let amount = money.top_up(1).unwrap();
    assert_eq!(amount, 2 * cost);
    money.balance += amount;
    money.open.clear();
    assert_eq!(money.free(), 4 * cost as i128);
}

#[test]
fn g8_c10_free_money_is_the_actual_balance_less_unsettled_admitted_work() {
    let mut money = Money {
        prices: [1_000_000, 250_000, 2_000_000],
        context_length: 100,
        commission_bp: 50,
        payout_fee: 3,
        balance: tee_market_api::economics::invoice_keep() + 10 * 204,
        ..Money::default()
    };
    let closed = |n: u64, status: u8| json!({"n":n,"status":status,"amount":"0"});
    // G8: N refusals and zero payments take nothing from the actual balance.
    for n in 1..=50 {
        money.open.insert(n, money.cost(None));
        money.event(
            "tee.request.closed",
            &closed(n, if n % 2 == 0 { 4 } else { 1 }),
        );
    }
    assert_eq!(money.free(), 10 * 204);
    // Fundings and invoices count only through the balance: no event changes it.
    money.event("tee.stream.funded", &json!({"amount":"104"}));
    money.event(
        "tee.request.closed",
        &json!({"n":51,"status":1,"amount":"100"}),
    );
    assert_eq!(money.free(), 10 * 204);
    money.balance -= 100 + 1 + 3;
    assert_eq!(money.free(), 10 * 204 - 100 - 1 - 3);
}

/// S3, C10: a balance that covers the G3 requests only without the Stream's
/// invoice keep is not free money, and the deal gets its `next`.
#[test]
fn g8_c10_the_streams_invoice_keep_is_not_free_money() {
    let fees = Fees {
        rent_per_day: 86_400,
        payout: 3,
        invoice_report: 0,
        work: 4,
        deploy: 11,
    };
    let mut money = Money::new(
        [1_000_000, 250_000, 2_000_000],
        100,
        50,
        [1_200, 3_600],
        &fees,
    );
    let cost = money.cost(None);
    let keep = tee_market_api::economics::invoice_keep();
    money.event("tee.stream.funded", &json!({"amount":"0"}));
    money.balance = keep + 2 * cost - 1;
    assert_eq!(money.free(), 2 * cost as i128 - 1);
    assert_eq!(money.top_up(1), None);
    // Native rent took most of it: the balance covers three requests only
    // without the keep, so the deal is funded back to two beyond it.
    money.balance = 3 * cost;
    assert!(money.free() < cost as i128);
    let amount = money.top_up(1).unwrap();
    assert_eq!(amount, keep - cost);
    money.balance += amount;
    assert_eq!(money.free(), 2 * cost as i128);
}

const BOOK: [u8; 64] = [0x23; 64];
const NOW: u64 = 1_800_000_000;
/// T §4: canonical endpoints of the fixture offers.
pub(super) const BENCH: &str = "https://bench.example/v1";
const OTHER: &str = "https://other.example/v1";

pub(super) fn offer(seller: u8, output_price: u64, length: u32) -> Offer {
    offer_in(&BOOK, seller, output_price, length)
}

fn offer_in(book: &[u8; 64], seller: u8, output_price: u64, length: u32) -> Offer {
    offer_for(book, seller, BENCH, output_price, length)
}

fn offer_for(book: &[u8; 64], seller: u8, provider: &str, output_price: u64, length: u32) -> Offer {
    let key = SigningKey::from_bytes(&[seller; 32]);
    let mut offer = Offer {
        seller_wallet: [seller; 64],
        wallet_pubkey: [seller; 32],
        miner_pubkey: key.verifying_key().to_bytes(),
        tls_spki_sha256: TLS,
        prices: [1_000_000, 250_000, output_price],
        provider: provider.into(),
        context_length: length,
        signed_at: NOW - 10,
        offer_sig: [0; 64],
        expires_at: NOW + 290,
        add_slots: 3,
        slot_backing: tee_market_api::economics::deal_network_fee(1200, 3600),
        boost: [NOW - 400, NOW - 20],
        protected: None,
    };
    offer.offer_sig = sign(&key, &v3_preimage(book, &offer));
    offer
}

/// G10: the v3 preimage of `offer` in `book`.
fn v3_preimage(book: &[u8; 64], offer: &Offer) -> Vec<u8> {
    let [input, cached, output] = offer.prices.map(u64::to_be_bytes);
    [
        b"tee-market/v3/offer\0".as_slice(),
        book,
        &offer.wallet_pubkey,
        &input,
        &cached,
        &output,
        &[offer.provider.len() as u8],
        offer.provider.as_bytes(),
        &offer.context_length.to_be_bytes(),
        &offer.add_slots.to_be_bytes(),
        &offer.slot_backing.to_be_bytes(),
        &offer.expires_at.to_be_bytes(),
        &offer.boost[0].to_be_bytes(),
        &offer.boost[1].to_be_bytes(),
        &offer.signed_at.to_be_bytes(),
    ]
    .concat()
}

/// B1, G12: the original `sell` input of `offer` that the book received, one ABI `bytes` value,
/// with the registration that the seller wallet wrote into it (W4).
fn sell_input(offer: &Offer) -> Vec<u8> {
    let registration = [
        &offer.miner_pubkey[..],
        &offer.tls_spki_sha256,
        &[2],
        &[9; 32],
        &(NOW - 100).to_le_bytes(),
        &(NOW + 1000).to_le_bytes(),
    ]
    .concat();
    let [input, cached, output] = offer.prices.map(u64::to_le_bytes);
    let fields = [
        &offer.wallet_pubkey[..],
        &registration,
        &input,
        &cached,
        &output,
        &(offer.provider.len() as u32).to_le_bytes(),
        offer.provider.as_bytes(),
        &offer.context_length.to_le_bytes(),
        &offer.add_slots.to_le_bytes(),
        &offer.slot_backing.to_le_bytes(),
        &offer.expires_at.to_le_bytes(),
        &offer.boost[0].to_le_bytes(),
        &offer.boost[1].to_le_bytes(),
        &offer.signed_at.to_le_bytes(),
        &offer.offer_sig,
    ]
    .concat();
    [&(fields.len() as u32).to_le_bytes()[..], &fields].concat()
}

/// C1, G10, T §4: only signed unexpired offers of a canonical endpoint are candidates; no network
/// list of providers or pairs admits or excludes one.
#[test]
fn c1_only_signed_unexpired_offers_of_a_canonical_endpoint_are_candidates() {
    let good = offer(1, 2_000_000, 100);
    let candidate = |offer: &Offer| offer.candidate(&BOOK, NOW);
    assert!(candidate(&good));
    // The book's address, the wallet, each price, the endpoint, the length, the slot increment, its
    // backing, the expiry, the Boost pair and the time are signed (G10 v3).
    assert!(!good.candidate(&[0x24; 64], NOW));
    let changes: [fn(&mut Offer); 15] = [
        |o| o.provider = OTHER.into(),
        |o| o.context_length += 1,
        |o| o.wallet_pubkey[0] ^= 1,
        |o| o.prices[0] += 1,
        |o| o.prices[1] += 1,
        |o| o.prices[2] += 1,
        |o| o.signed_at += 1,
        |o| o.add_slots += 1,
        |o| o.slot_backing += 1,
        |o| o.expires_at += 1,
        |o| o.boost[0] += 1,
        |o| o.boost[1] += 1,
        |o| o.offer_sig[0] ^= 1,
        |o| o.miner_pubkey = [2; 32],
        |o| o.expires_at = NOW,
    ];
    for change in changes {
        let mut offer = good.clone();
        change(&mut offer);
        assert!(!candidate(&offer));
    }
    // T §4: an offer signed for a noncanonical spelling is none.
    let key = SigningKey::from_bytes(&[1; 32]);
    let mut spelled = good.clone();
    spelled.provider = "https://Bench.example/v1".into();
    spelled.offer_sig = sign(&key, &v3_preimage(&BOOK, &spelled));
    assert!(!candidate(&spelled));
    assert!(candidate(&offer_for(&BOOK, 1, OTHER, 2_000_000, 100)));
}

/// G10, G12, B2, C1: the offer opens its exact endpoint, signed slot increment, backing, expiry
/// and Boost pair from its linked original `sell` whose endpoint has the event's digest; a missing
/// or stale opening, an expired signed offer and an older signature give no candidate.
#[test]
fn c1_an_offer_opens_its_signed_fields_from_its_linked_original_sell() {
    let good = offer(1, 2_000_000, 100);
    let opened = Offer::stored(&stored(&good)).unwrap();
    assert_eq!(
        (opened.add_slots, opened.slot_backing, opened.boost),
        (3, good.slot_backing, [NOW - 400, NOW - 20])
    );
    assert_eq!(opened.provider, BENCH);
    assert!(opened.candidate(&BOOK, NOW));
    // G12: the event's digest is that of the opened endpoint.
    let mut data = stored(&good);
    data["provider"] = json!(hex::encode(digest(OTHER)));
    assert!(Offer::stored(&data).is_none());
    // No linked input, or an input of another length or with bytes after its last field.
    let mut data = stored(&good);
    data.as_object_mut().unwrap().remove("input");
    assert!(Offer::stored(&data).is_none());
    let input = sell_input(&good);
    for wrong in [
        [&input[..], &[0]].concat(),
        [&(input.len() as u32 - 3).to_le_bytes()[..], &input[4..]].concat(),
        input[..input.len() - 1].to_vec(),
    ] {
        let mut data = stored(&good);
        data["input"] = json!(hex::encode(wrong));
        assert!(Offer::stored(&data).is_none());
    }
    // The `sell` of another version of the offer, which signed another expiry, does not open it.
    let mut stale = good.clone();
    stale.expires_at += 1;
    let mut data = stored(&good);
    data["input"] = json!(hex::encode(sell_input(&stale)));
    assert!(Offer::stored(&data).is_none());
    // The signed expiry: a candidate before it, none from it on.
    let key = SigningKey::from_bytes(&[1; 32]);
    let mut short = good.clone();
    short.expires_at = NOW + 1;
    short.offer_sig = sign(&key, &v3_preimage(&BOOK, &short));
    let short = Offer::stored(&stored(&short)).unwrap();
    assert!(short.candidate(&BOOK, NOW));
    assert!(!short.candidate(&BOOK, NOW + 1));
    // A v2 signature over the same fields authorizes no new slots.
    let mut v2 = good.clone();
    let mut preimage = v3_preimage(&BOOK, &v2);
    preimage[..20].copy_from_slice(b"tee-market/v2/offer\0");
    v2.offer_sig = sign(&key, &preimage);
    let v2 = Offer::stored(&stored(&v2)).unwrap();
    assert!(!v2.candidate(&BOOK, NOW));
}

/// B2, B5, C1: an offer is a candidate only while the book's events leave it a funded slot: its
/// versions' signed increments less one slot per order; a renewal does not restore a consumed slot.
#[tokio::test]
async fn c1_an_offer_without_a_remaining_funded_slot_is_no_candidate() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, bench) = chain();
    let other = add_offer(&chain, &book);
    let buyer = start(&chain, disk.path()).await;
    let providers = |view: &View| {
        let offers = buyer.candidates(view, "canonical");
        // Candidates follow their (wallet, endpoint digest) key; compare by endpoint.
        let mut providers = offers.into_iter().map(|o| o.provider).collect::<Vec<_>>();
        providers.sort();
        providers
    };
    let order_of = |account: u8, offer: &Offer| {
        let fields = order(offer, &Keys::fresh());
        chain.push(
            book,
            "tee.stream.deployed",
            deployed(&terms(account, &fields, 1, TLS)),
        );
    };
    // Two of the three signed slots of `bench` are consumed; an order of `other` takes none of them.
    order_of(1, &bench);
    order_of(2, &bench);
    order_of(3, &other);
    assert_eq!(providers(&*buyer.read().await), [BENCH, OTHER]);
    // The last one.
    order_of(4, &bench);
    assert_eq!(providers(&*buyer.read().await), [OTHER]);
    // A renewal without an increment restores no consumed slot; a new increment adds one.
    let key = SigningKey::from_bytes(&[1; 32]);
    let mut renewal = bench.clone();
    (renewal.signed_at, renewal.add_slots) = (NOW - 5, 0);
    renewal.offer_sig = sign(&key, &v3_preimage(&book, &renewal));
    store(&chain, &book, &renewal);
    assert_eq!(providers(&*buyer.read().await), [OTHER]);
    let mut increment = renewal.clone();
    (increment.signed_at, increment.add_slots) = (NOW - 4, 1);
    increment.offer_sig = sign(&key, &v3_preimage(&book, &increment));
    store(&chain, &book, &increment);
    assert_eq!(providers(&*buyer.read().await), [BENCH, OTHER]);
    order_of(5, &bench);
    assert_eq!(providers(&*buyer.read().await), [OTHER]);
}

#[test]
fn c1_failures_are_those_of_the_list() {
    for code in [
        500, 502, 504, 599, 401, 402, 404, 405, 408, 410, 421, 423, 424, 426, 498,
    ] {
        assert!(failed(4, code), "{code}");
    }
    for code in [400, 403, 409, 413, 422, 429, 451, 499, 200] {
        assert!(!failed(4, code), "{code}");
    }
    assert!(failed(5, 200));
    for status in [1, 3, 6] {
        assert!(!failed(status, 502), "{status}");
    }
}

#[test]
fn c1_the_choice_weighs_prices_then_ranks_and_pauses_failing_sellers() {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    let pick = |offers: &[&Offer], history: &[(u8, usize, usize)], draws: [f64; 3]| {
        let history = history
            .iter()
            .map(|(seller, failed, requests)| {
                (
                    ([*seller; 64], digest(BENCH)),
                    (0..*requests).map(|i| i < *failed).collect(),
                )
            })
            .collect();
        let mut draws = draws.into_iter();
        let none = BTreeMap::new();
        let choice = choose(offers, &history, &tuning, None, &none, || {
            draws.next().unwrap()
        });
        choice.map(|o| o.seller_wallet[0])
    };
    const NO_RECOVERY: f64 = 0.05;
    assert_eq!(pick(&[], &[], [NO_RECOVERY, 0.0, 0.0]), None);
    // G3 at the smallest length 100: the prices are 200 and 400, so the weights are 4 to 1.
    let (cheap, dear) = (offer(1, 2_000_000, 100), offer(2, 4_000_000, 1000));
    let two = [&cheap, &dear];
    assert_eq!(pick(&two, &[], [NO_RECOVERY, 0.79, 0.0]), Some(1));
    assert_eq!(pick(&two, &[], [NO_RECOVERY, 0.81, 0.0]), Some(2));
    // Zero price: the free candidates are chosen by rank and the random tie break, with no weighted draw.
    let free: Vec<Offer> = (3..=4)
        .map(|seller| Offer {
            prices: [0; 3],
            ..offer(seller, 0, 100)
        })
        .collect();
    let mixed = [&cheap, &free[0], &dear, &free[1]];
    for drawn in [0.0, 0.5, 0.99] {
        assert_eq!(
            pick(&mixed, &[(3, 1, 5), (1, 0, 5)], [NO_RECOVERY, drawn, 0.0]),
            Some(4)
        );
    }
    assert_eq!(pick(&mixed, &[], [NO_RECOVERY, 0.0, 0.0]), Some(3));
    assert_eq!(pick(&mixed, &[], [NO_RECOVERY, 0.99, 0.0]), Some(4));
    // Of one price: the highest rank; a seller without history has the median rank of the others.
    let same: Vec<Offer> = (1..=4)
        .map(|seller| offer(seller, 2_000_000, 100))
        .collect();
    let same: Vec<&Offer> = same.iter().collect();
    let history = [(1, 2, 5), (2, 1, 5), (3, 0, 5)];
    for drawn in [0.0, 0.3, 0.6, 0.99] {
        assert_eq!(pick(&same, &history, [NO_RECOVERY, drawn, 0.0]), Some(3));
    }
    assert_eq!(pick(&same[..2], &history, [NO_RECOVERY, 0.0, 0.9]), Some(2));
    let history = [(1, 2, 5), (2, 2, 5), (3, 2, 5)];
    for (drawn, seller) in [(0.0, 1), (0.3, 2), (0.6, 3), (0.99, 4)] {
        assert_eq!(
            pick(&same, &history, [NO_RECOVERY, 0.0, drawn]),
            Some(seller)
        );
    }
    // Paused: at least 10 requests, twice the median share of the others and 5 points above it.
    for (history, seller) in [
        ([(1, 2, 10), (2, 1, 10)], 2),
        ([(1, 1, 9), (2, 0, 10)], 1),
        ([(1, 3, 20), (2, 1, 10)], 1),
        ([(1, 1, 25), (2, 0, 25)], 1),
    ] {
        assert_eq!(pick(&two, &history, [NO_RECOVERY, 0.0, 0.0]), Some(seller));
        // RECOVERY_SHARE keeps a paused seller in some choices.
        assert_eq!(pick(&two, &history, [0.049, 0.0, 0.0]), Some(1));
    }
    // Sellers 3 to 5 have no offer, so their history does not count and neither candidate is
    // paused.
    let history = [(1, 5, 10), (2, 5, 10), (3, 0, 10), (4, 0, 10), (5, 0, 10)];
    assert_eq!(pick(&two, &history, [NO_RECOVERY, 0.0, 0.0]), Some(1));
    // 4. One length for all: the smallest of the candidates that the pause left. At length 100 both
    // reserves round up to 101, so the rank decides; at 1_000_000 they are 1_000_001 and 1_000_002,
    // so the draw decides. Seller 3 is paused.
    let history = [(1, 1, 9), (2, 0, 9), (3, 5, 10)];
    let (short, long) = (offer(1, 1_000_001, 100), offer(2, 1_000_002, 1_000_000));
    assert_eq!(
        pick(&[&short, &long], &history, [NO_RECOVERY, 0.0, 0.0]),
        Some(2)
    );
    let (first, second) = (
        offer(1, 1_000_001, 1_000_000),
        offer(2, 1_000_002, 1_000_000),
    );
    let paused = offer(3, 1_000_001, 100);
    let three = [&first, &second, &paused];
    assert_eq!(pick(&three, &history, [NO_RECOVERY, 0.0, 0.0]), Some(1));
}

/// C1 step 6: a sort takes the first seller of its order among the candidates that the pause left:
/// by price the lowest, by speed the highest median, by latency the lowest median, and on an equal
/// value the highest rank. A seller without a median comes last. Of the sellers equal in both, the
/// next draw takes one, as in step 5; without such a tie the sort makes no draw of its own.
#[test]
fn c1_a_sort_takes_the_first_seller_of_its_order() {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    let pick = |offers: &[&Offer],
                sort,
                history: &[(u8, usize, usize)],
                medians: &[(u8, u128)],
                tie: Option<f64>| {
        let history = history
            .iter()
            .map(|(seller, failed, requests)| {
                (
                    ([*seller; 64], digest(BENCH)),
                    (0..*requests).map(|i| i < *failed).collect(),
                )
            })
            .collect();
        let medians = medians
            .iter()
            .map(|(seller, m)| (([*seller; 64], digest(BENCH)), fraction(*m, 1)))
            .collect();
        // The pause's draw, with no recovery, and the draw of a tie; any other draw fails.
        let mut draws = [Some(0.05), tie].into_iter().flatten();
        let choice = choose(offers, &history, &tuning, Some(sort), &medians, || {
            draws.next().unwrap()
        });
        choice.map(|o| o.seller_wallet[0])
    };
    assert_eq!(pick(&[], Sort::Price, &[], &[], None), None);
    // G3 at the smallest length 100: the prices are 200, 400 and 400.
    let (cheap, dear) = (offer(1, 2_000_000, 100), offer(2, 4_000_000, 1000));
    let other = offer(3, 4_000_000, 1000);
    let price = |offers: &[&Offer], history: &[(u8, usize, usize)], tie| {
        pick(offers, Sort::Price, history, &[], tie)
    };
    assert_eq!(price(&[&dear, &cheap], &[(1, 3, 5)], None), Some(1));
    // On equal price the highest rank; on equal rank too, the draw.
    let ranks = [(2, 1, 5), (3, 0, 5)];
    assert_eq!(price(&[&dear, &other], &ranks, None), Some(3));
    assert_eq!(price(&[&other, &dear], &[], Some(0.0)), Some(3));
    assert_eq!(price(&[&other, &dear], &[], Some(0.99)), Some(2));
    // Seller 1, the cheapest, has no median.
    let all = [&cheap, &other, &dear];
    let medians = [(2, 80), (3, 50)];
    assert_eq!(pick(&all, Sort::Speed, &[], &medians, None), Some(2));
    assert_eq!(pick(&all, Sort::Latency, &[], &medians, None), Some(3));
    for sort in [Sort::Speed, Sort::Latency] {
        assert_eq!(pick(&all[..2], sort, &[], &medians, None), Some(3));
        // Equal medians, and no median at all: the draw, never the seller without a median.
        let equal = [(2, 60), (3, 60)];
        assert_eq!(pick(&all, sort, &[], &equal, Some(0.0)), Some(3));
        assert_eq!(pick(&all, sort, &[], &equal, Some(0.99)), Some(2));
        assert_eq!(pick(&[&dear, &cheap], sort, &[], &[], Some(0.0)), Some(2));
        assert_eq!(pick(&[&dear, &cheap], sort, &[], &[], Some(0.99)), Some(1));
        // On equal medians the higher rank, with no draw; on equal rank too, the draw.
        let ranked = [(2, 0, 5), (3, 1, 5)];
        assert_eq!(pick(&all, sort, &ranked, &equal, None), Some(2));
        let even = [(2, 1, 5), (3, 1, 5)];
        assert_eq!(pick(&all, sort, &even, &equal, Some(0.0)), Some(3));
        assert_eq!(pick(&all, sort, &even, &equal, Some(0.99)), Some(2));
        // Without a median, the higher rank too.
        let ranked = [(1, 0, 5), (2, 1, 5)];
        assert_eq!(pick(&[&dear, &cheap], sort, &ranked, &[], None), Some(1));
    }
    // Seller 2 is paused.
    let paused = [(1, 0, 10), (2, 5, 10)];
    let medians = [(1, 50), (2, 80)];
    assert_eq!(
        pick(&[&cheap, &dear], Sort::Speed, &paused, &medians, None),
        Some(1)
    );
}

#[test]
fn c1_positive_draw_counts_both_candidates_at_one_price() {
    let tune = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    let [a, b, c] = [
        offer(1, 2_000_000, 100),
        offer(2, 2_000_000, 400),
        offer(3, 4_000_000, 1000),
    ];
    let key = |offer: &Offer| {
        (
            offer.seller_wallet,
            <[u8; 32]>::from(Sha256::digest(offer.provider.as_bytes())),
        )
    };
    let history = BTreeMap::from([
        (key(&a), vec![true]),
        (key(&b), vec![false]),
        (key(&c), vec![false]),
    ]);

    // At the common length of 100 the reserves are 200, 200 and 400.
    // Their integer relative weights are 4, 4 and 1. Each midpoint
    // tests one equal cell, without prescribing its mapping to a seller.
    for candidates in [[&a, &b, &c], [&b, &c, &a], [&c, &a, &b]] {
        let mut outcomes = BTreeMap::new();
        for cell in 0..9 {
            let coin = (f64::from(cell) + 0.5) / 9.0;
            let chosen = choose(&candidates, &history, &tune, None, &BTreeMap::new(), || {
                coin
            })
            .unwrap();
            *outcomes.entry(chosen.seller_wallet[0]).or_insert(0) += 1;
        }
        assert_eq!(outcomes, BTreeMap::from([(2, 8), (3, 1)]));
    }
}

/// Market C1 step 5: the draw is exact. With the weights 4 and 1 of the prices 200 and 400 the
/// cheaper offer takes the uniform numbers below 4/5, and the word `floor(2^32 × 4/5)`, which
/// holds 4/5, defers to the next word; so does the word `floor(2^32 / 3)` of a tie of three.
#[test]
fn c1_the_draw_and_the_tie_break_are_exact() {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    let word = |word: u64| word as f64 / 4_294_967_296.0;
    let pick = |offers: &[&Offer], draws: &[f64]| {
        let mut draws = draws.iter();
        let (history, medians) = (BTreeMap::new(), BTreeMap::new());
        choose(offers, &history, &tuning, None, &medians, || {
            *draws.next().unwrap()
        })
        .map(|o| o.seller_wallet[0])
    };
    const NO_RECOVERY: f64 = 0.05;
    let (cheap, dear) = (offer(1, 2_000_000, 100), offer(2, 4_000_000, 1000));
    let fifths = (4 << 32) / 5;
    for (draws, seller) in [
        ([word(fifths - 1), 0.0], 1),
        ([word(fifths + 1), 0.0], 2),
        ([word(fifths), 0.79], 1),
        ([word(fifths), 0.81], 2),
    ] {
        let draws = [NO_RECOVERY, draws[0], draws[1], 0.0];
        assert_eq!(pick(&[&cheap, &dear], &draws), Some(seller), "{draws:?}");
    }
    let tied: Vec<Offer> = (1..=3)
        .map(|seller| offer(seller, 2_000_000, 100))
        .collect();
    let tied: Vec<&Offer> = tied.iter().collect();
    let third = (1 << 32) / 3;
    for (draws, seller) in [
        ([word(third - 1), 0.0], 1),
        ([word(third + 1), 0.0], 2),
        ([word(third), 0.3], 1),
        ([word(third), 0.4], 2),
    ] {
        let draws = [NO_RECOVERY, 0.0, draws[0], draws[1]];
        assert_eq!(pick(&tied, &draws), Some(seller), "{draws:?}");
    }
}

/// Market C1: the model's other offers of steps 2 and 3 are the other candidates that the
/// buyer's filters left, before the pause. A is free and failed 3 of 4 requests, B failed 2 of
/// 4; C failed none but the buyer's filter excludes it. Against B alone A is not paused and,
/// free, is chosen; C's history would make the median 1/4, pause A and choose B.
#[test]
fn c1_an_excluded_offer_does_not_change_the_pause_or_the_rank() {
    let tuning = json!({"pause_threshold":{"min_requests":4,"ratio_percent":200,
        "margin_points":25},"recovery_share_percent":5});
    let free = Offer {
        prices: [0; 3],
        ..offer(1, 0, 100)
    };
    let paid = offer(2, 2_000_000, 100);
    let history = [(1, 3), (2, 2), (3, 0)]
        .into_iter()
        .map(|(seller, failed)| {
            (
                ([seller; 64], digest(BENCH)),
                (0..4).map(|i| i < failed).collect(),
            )
        })
        .collect();
    let mut draws = [0.99, 0.0, 0.0].into_iter();
    let chosen = choose(
        &[&free, &paid],
        &history,
        &tuning,
        None,
        &BTreeMap::new(),
        || draws.next().unwrap(),
    );
    assert_eq!(chosen.map(|o| o.seller_wallet[0]), Some(1));
}

/// Formal cases MK-10.P10 and MK-10.N10, Market C1 step 3 and the N2 tuning
/// `PAUSE_THRESHOLD`: an offer is paused when, over the window, it has at least
/// `min_requests` requests, its failure share is at least `ratio_percent` percent of
/// the median failure share of the model's other offers and at least
/// `margin_points` percentage points above it; all three bounds are inclusive. If
/// every candidate is paused, all are used.
///
/// Sellers 1, 2 and 3 are the candidates, in the order of their prices, and each is
/// compared with the other two. The price sort takes the first seller that the exact
/// rational oracle does not pause, or seller 1 when it pauses all three.
/// The oracle compares the shares as integer cross products, independently of the
/// selector's arithmetic. Returns the cases of `side` (seller 1 paused or not by the
/// oracle) whose choice differs.
fn mk10_pause_mismatches(oracle_pauses_seller_1: bool) -> (usize, Vec<String>) {
    let (min_requests, ratio, margin) = (10i128, 200i128, 5i128);
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    let (cheap, dear) = (offer(1, 2_000_000, 100), offer(2, 4_000_000, 1000));
    let dearest = offer(3, 8_000_000, 1000);
    let candidates = [&cheap, &dear, &dearest];
    let mut checked = 0;
    let mut wrong = Vec::new();
    for n1 in [9i128, 10, 11, 20] {
        for f1 in 0..=n1 {
            for n2 in [10i128, 20] {
                for f2 in 0..=n2 {
                    for n3 in [3i128, 10, 20] {
                        for f3 in 0..=n3 {
                            let runs = [(f1, n1), (f2, n2), (f3, n3)];
                            // Seller i is paused when, with D the product of the three request
                            // counts and S the failure shares scaled by D, the others' median is
                            // (S_a + S_b) / 2D.
                            let paused = |i: usize| {
                                let d = n1 * n2 * n3;
                                let scaled = |(f, n): (i128, i128)| f * d / n;
                                let own = scaled(runs[i]);
                                let others: i128 =
                                    (0..3).filter(|j| *j != i).map(|j| scaled(runs[j])).sum();
                                runs[i].1 >= min_requests
                                    && 200 * own >= ratio * others
                                    && 100 * (2 * own - others) >= 2 * margin * d
                            };
                            let p1 = paused(0);
                            if p1 != oracle_pauses_seller_1 {
                                continue;
                            }
                            let expected = (0..3).find(|i| !paused(*i)).map_or(1, |i| i as u8 + 1);
                            let history = runs
                                .iter()
                                .enumerate()
                                .map(|(i, (f, n))| {
                                    (
                                        ([i as u8 + 1; 64], digest(BENCH)),
                                        (0..*n).map(|k| k < *f).collect(),
                                    )
                                })
                                .collect();
                            // The pause's draw, with no recovery; the sort needs no other draw.
                            let mut draws = [0.05].into_iter();
                            let chosen = choose(
                                &candidates,
                                &history,
                                &tuning,
                                Some(Sort::Price),
                                &BTreeMap::new(),
                                || draws.next().unwrap(),
                            )
                            .map(|o| o.seller_wallet[0]);
                            checked += 1;
                            if chosen != Some(expected) {
                                wrong.push(format!(
                                    "failed/requests 1={f1}/{n1} 2={f2}/{n2} 3={f3}/{n3}: \
                                     paused 1={p1}, expected {expected}, chose {chosen:?}"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    (checked, wrong)
}

#[test]
fn mk10_p10_an_offer_at_each_inclusive_pause_bound_is_paused() {
    let (checked, wrong) = mk10_pause_mismatches(true);
    assert!(checked > 0);
    assert!(
        wrong.is_empty(),
        "FAIL_PRODUCT MK-10.P10: {} of {checked} paused cases, first: {:#?}",
        wrong.len(),
        &wrong[..wrong.len().min(5)]
    );
}

#[test]
fn mk10_n10_an_offer_below_any_pause_bound_is_not_paused() {
    let (checked, wrong) = mk10_pause_mismatches(false);
    assert!(checked > 0);
    assert!(
        wrong.is_empty(),
        "FAIL_PRODUCT MK-10.N10: {} of {checked} unpaused cases, first: {:#?}",
        wrong.len(),
        &wrong[..wrong.len().min(5)]
    );
}

const PARAMS: [u8; 64] = [0x31; 64];
const WALLET: [u8; 64] = [0x42; 64];
const TLS: [u8; 32] = [0x77; 32];
/// G8 of `fees()`: the request cost (reserve, commission, payout) of an offer of `offer(1, 2_000_000, 4096)` and
/// the native Init funding of a new deal (init and callback), with no rent or close reserve.
const COST: u128 = 8_192 + 41 + 3;
const NETWORK: u128 = 11;

/// A message of the wallet: its method, its receiver, its fields and its value.
type Message = (String, [u8; 64], Vec<u8>, u128);

/// The chain of a test of the buyer client: the events that the test adds and what the wallet
/// sends.
#[derive(Default)]
struct Double {
    state: Mutex<(Vec<Event>, u64, bool)>,
    changed: Notify,
    sent: Mutex<Vec<Message>>,
    /// M B5, B14: the failed deploys' original backings that each book's state retains.
    backings: Mutex<Vec<FailedBacking>>,
    /// X1: each Stream's native balance as the chain keeps it: its fundings less each paid
    /// invoice with its commission (50 bp of the fixtures) and its payout (3).
    balances: Mutex<BTreeMap<[u8; 64], u128>>,
    /// G11: the methods the node refuses, so nothing of them goes out.
    refused: Mutex<BTreeSet<String>>,
    /// P19: the ingress nonces whose node answers that they were not consumed.
    unconsumed: Mutex<BTreeSet<u64>>,
    initialized_streams: Mutex<BTreeMap<[u8; 64], InitOpening>>,
    stand_openings: Option<Arc<dyn Wallet>>,
}

type InitOpening = ([u8; 32], Vec<u8>);

/// The B14 payout progress `(paid, pending, sends)` of a retained failed deploy.
type Progress = (u128, u64, u32);

/// One retained failed deploy: the book, the deal account, the backing and, for an actual legacy
/// record, its payout progress.
struct FailedBacking {
    book: [u8; 64],
    account: [u8; 32],
    original: ReclaimArgs,
    progress: Option<Progress>,
}

/// The backing every failed deploy of these doubles retains.
const BACKING: u128 = 0x5150;

/// B14, G12: the ordinary reclaim wire layout for the independent fixtures.
fn reclaim(terms: &[u8], model_hash: &[u8], url: &str, handover_backing: u128) -> Vec<u8> {
    let mut fields = number(terms, 376).to_le_bytes().to_vec();
    fields.extend(model_hash);
    for part in [128..256, 64..128, 256..320] {
        fields.extend(&terms[part]);
    }
    for at in [320, 328, 336] {
        fields.extend(number(terms, at).to_le_bytes());
    }
    fields.extend((number(terms, 344) as u32).to_le_bytes());
    assert_eq!(provider(terms), Some(digest(url)), "the deal's endpoint");
    fields.extend((url.len() as u32).to_le_bytes());
    fields.extend(url.as_bytes());
    for at in [352, 360, 368] {
        fields.extend((number(terms, at) as u32).to_le_bytes());
    }
    fields.extend(u128::from_be_bytes(terms[384..400].try_into().unwrap()).to_le_bytes());
    fields.extend(handover_backing.to_le_bytes());
    fields
}

/// M B5, B14, X7.1: the book state with these original S1s and other retained records.
fn book_state(retained: Vec<RetainedBookRecord>) -> Vec<u8> {
    use tee_market_api::{BookInit, BookState, Encode, Reader};
    let zeros = [0u8; 4096];
    let init = BookInit::decode(&mut Reader::new(&zeros)).unwrap();
    let state = BookState {
        init,
        offers: Vec::new(),
        order_counter: retained
            .iter()
            .filter_map(|record| match record {
                RetainedBookRecord::StreamInit { counter, .. } => Some(*counter),
                _ => None,
            })
            .max()
            .unwrap_or_default(),
        fund_next: 0,
        market: None,
        boosts: Default::default(),
        deploying: 0,
        failed: Default::default(),
        retained,
    };
    [vec![tee_market_api::ROLE_BOOK], state.to_bytes()].concat()
}

impl Double {
    /// M B5, B14: the book retains the exact S1 and backing of the failed deploy.
    fn failed_backing(&self, book: [u8; 64], compact: &[u8], backing: u128) {
        let account = compact[32..64].try_into().unwrap();
        let original = ReclaimArgs::from_bytes(&reclaim(
            compact,
            &Sha256::digest("canonical"),
            BENCH,
            backing,
        ))
        .unwrap();
        self.backings.lock().unwrap().push(FailedBacking {
            book,
            account,
            original,
            progress: None,
        });
    }
    /// M B14: an actual legacy record's payout progress `(paid, pending, sends)` of the failed
    /// deploy of `stream`, seen at the chain time `now`.
    fn payout(&self, stream: [u8; 64], progress: Progress, now: u64) {
        for backing in self.backings.lock().unwrap().iter_mut() {
            if backing.account == stream[32..] {
                backing.progress = Some(progress);
            }
        }
        self.time(now);
    }

    fn push(&self, source: [u8; 64], name: &str, data: Value) {
        let amount = data["amount"]
            .as_str()
            .map_or(0, |amount| amount.parse::<u128>().unwrap());
        let mut balances = self.balances.lock().unwrap();
        match name {
            // Fixture fundings name the free money; a deal's first funding
            // also brought what its Stream's invoice keeps (S3).
            "tee.stream.funded" => {
                let keep = || tee_market_api::economics::invoice_keep();
                *balances.entry(source).or_insert_with(keep) += amount;
            }
            "tee.request.closed"
                if amount > 0 && [1, 6].contains(&data["status"].as_u64().unwrap()) =>
            {
                let stream = hex::decode(data["stream"].as_str().unwrap()).unwrap();
                let debit = amount + (amount * 50).div_ceil(10_000) + 3;
                let balance = balances.entry(stream.try_into().unwrap()).or_default();
                *balance = balance.saturating_sub(debit);
            }
            _ => {}
        }
        drop(balances);
        let mut state = self.state.lock().unwrap();
        let (id, block_time) = (state.0.len().to_be_bytes().to_vec(), state.1);
        let name = name.to_owned();
        state.0.push(Event {
            id,
            source,
            name,
            data,
            block_time,
        });
        state.2 = true;
        drop(state);
        self.changed.notify_waiters();
    }
    fn time(&self, now: u64) {
        let mut state = self.state.lock().unwrap();
        (state.1, state.2) = (now, true);
        drop(state);
        self.changed.notify_waiters();
    }
    /// Once the client read the last change.
    async fn read(&self) {
        while self.state.lock().unwrap().2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    /// The messages of the wallet with this method, once there are `count` of them.
    async fn sent(&self, method: &str, count: usize) -> Vec<([u8; 64], Vec<u8>, u128)> {
        let of = || -> Vec<_> {
            let sent = self.sent.lock().unwrap();
            let of = sent.iter().filter(|sent| sent.0 == method);
            of.map(|sent| (sent.1, sent.2.clone(), sent.3)).collect()
        };
        let sent = async {
            loop {
                let of = of();
                if of.len() >= count {
                    return of;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), sent)
            .await
            .expect(method)
    }
}

#[async_trait]
impl Wallet for Double {
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        let mut retained = Vec::new();
        for backing in self
            .backings
            .lock()
            .unwrap()
            .iter()
            .filter(|b| b.book == account)
        {
            let account = backing.account;
            let ReclaimArgs { counter, terms } = &backing.original;
            let handover_backing = terms.handover_backing;
            retained.push(match backing.progress {
                None => RetainedBookRecord::FailedBacking {
                    account,
                    handover_backing,
                },
                Some((paid, pending, sends)) => RetainedBookRecord::LegacyFailedBacking {
                    account,
                    handover_backing,
                    paid,
                    pending,
                    sends,
                },
            });
            let s1 = tee_market_api::k1::stream_init(terms);
            retained.extend(tee_market_api::book::stream_init_records(
                account, *counter, &s1,
            ));
        }
        Some(book_state(retained))
    }
    async fn initialized_stream(
        &self,
        book: [u8; 64],
        stream: [u8; 64],
        counter: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        if let Some(stand) = &self.stand_openings {
            return stand.initialized_stream(book, stream, counter).await;
        }
        self.initialized_streams
            .lock()
            .unwrap()
            .get(&stream)
            .cloned()
    }
    async fn deploy(&self) {}
    async fn not_consumed(&self, nonce: u64, _: [u8; 64]) -> bool {
        self.unconsumed.lock().unwrap().contains(&nonce)
    }
    async fn send(&self, to: [u8; 64], method: &str, fields: Vec<u8>, value: u128) -> Sent {
        if self.refused.lock().unwrap().contains(method) {
            return Sent::Refused;
        }
        let sent = (method.to_owned(), to, fields, value);
        let mut all = self.sent.lock().unwrap();
        all.push(sent);
        // W1: the ingress nonce of this double is the number of the send.
        Sent::Unknown(Some(all.len() as u64))
    }
    async fn balance(&self, account: [u8; 64]) -> Option<u128> {
        self.balances.lock().unwrap().get(&account).copied()
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        loop {
            let changed = self.changed.notified();
            {
                let mut state = self.state.lock().unwrap();
                if std::mem::take(&mut state.2) {
                    return (state.0.clone(), state.1);
                }
            }
            changed.await;
        }
    }
}

/// K1: the book of the model `canonical` with the offer of seller 1.
fn chain() -> (Arc<Double>, [u8; 64], Offer) {
    let chain = Arc::new(Double::default());
    chain.time(NOW);
    let book = fixture_book();
    let offer = offer_in(&book, 1, 2_000_000, 4096);
    let hash = hex::encode(Sha256::digest("canonical"));
    let tuning = json!({"deal_ahead":1,"rank_window_s":1800,"recovery_share_percent":5,
        "pause_threshold":{"min_requests":10,"ratio_percent":200,"margin_points":5}});
    for (name, data) in [
        (
            "market",
            json!({"market":{"closing_s":1200,"stream_idle_s":3600,"commission_bp":50}}),
        ),
        ("tuning", json!({ "tuning": tuning })),
    ] {
        chain.push(PARAMS, &format!("tee.params.{name}"), data);
    }
    chain.push(
        book,
        "tee.book.created",
        json!({"model_hash":hash,"flags":0}),
    );
    store(&chain, &book, &offer);
    (chain, book, offer)
}

fn fixture_book() -> [u8; 64] {
    k1::book(&k1::PackageIds::Legacy([7; 320]), &[8; 32], "canonical")
}

fn stream(account: u8) -> [u8; 64] {
    let mut address = [account; 64];
    address[..32].copy_from_slice(&fixture_book()[..32]);
    address
}

/// The seller's registration and its offer stored in `book`.
fn store(chain: &Double, book: &[u8; 64], offer: &Offer) {
    let registration = json!({"miner_pubkey":hex::encode(offer.miner_pubkey),
        "tls_spki_sha256":hex::encode(TLS),"expires_at":NOW + 1000});
    chain.push(offer.seller_wallet, "tee.registration", registration);
    chain.push(*book, "tee.offer.stored", stored(offer));
}

/// B2: the `tee.offer.stored` data of `offer` with its linked original `sell` input.
fn stored(offer: &Offer) -> Value {
    let prices: Vec<u8> = offer.prices.iter().flat_map(|p| p.to_be_bytes()).collect();
    json!({"seller_wallet":hex::encode(offer.seller_wallet),
        "wallet_pubkey":hex::encode(offer.wallet_pubkey),"miner_pubkey":hex::encode(offer.miner_pubkey),
        "tls_spki_sha256":hex::encode(offer.tls_spki_sha256),
        "prices":hex::encode(prices),"provider":hex::encode(digest(&offer.provider)),
        "context_length":offer.context_length,"signed_at":offer.signed_at,
        "offer_sig":hex::encode(offer.offer_sig),"expires_at":offer.expires_at,
        "input":hex::encode(sell_input(offer))})
}

async fn start(chain: &Arc<Double>, disk: &Path) -> Arc<Buyer> {
    start_with(chain.clone(), disk).await
}

/// The client of the buyer wallet that `wallet` reaches.
async fn start_with(wallet: Arc<dyn Wallet>, disk: &Path) -> Arc<Buyer> {
    let fees = Fees {
        rent_per_day: 86_400,
        payout: 3,
        invoice_report: 0,
        work: 4,
        deploy: 11,
    };
    let (packages, gosh) = (k1::PackageIds::Legacy([7; 320]), [8; 32]);
    Buyer::start(wallet, WALLET, PARAMS, packages, gosh, fees, disk.into()).await
}

#[tokio::test]
async fn c2_a_free_offer_still_reaches_the_books_native_minimum() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, mut offer) = chain();
    let buyer = start(&chain, disk.path()).await;
    offer.prices = [0; 3];
    let view = View {
        events: chain.state.lock().unwrap().0.clone(),
        now: NOW,
    };
    // B4: the native-only opening minimum before BOOK_FEE.
    let minimum = tee_market_api::economics::checked_min_order_money_for(0, 1_200, 3_600).unwrap();
    assert_eq!(buyer.deal_money(&offer, &view), minimum);
}

#[tokio::test]
async fn c10_a_free_deal_needs_no_top_up_for_a_seller_payout() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, mut offer) = chain();
    offer.prices = [0; 3];
    let address = stream(0x61);
    let kept = Kept {
        keys: Keys::fresh(),
        model: "canonical".into(),
        session: "kept".into(),
        stream: Some(address),
        next: 1,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk.path());
    let value = tee_market_api::economics::min_order_money(0);
    let deal = terms(0x61, &order(&offer, &kept.keys), value, TLS);
    chain.push(book, "tee.stream.deployed", deployed(&deal));
    chain.push(
        address,
        "tee.stream.funded",
        json!({"amount":value.to_string()}),
    );
    hand_over(&chain, &kept.keys, address);
    // X1: use the Stream's actual remaining balance after the opening funding.
    chain.balances.lock().unwrap().insert(address, 2);

    let buyer = start(&chain, disk.path()).await;
    let deal = buyer.deal("kept", "canonical").expect("resumed free deal");
    let view = buyer.view.lock().unwrap().clone();
    buyer.duties(&deal, &view).await;
    let sent = chain.sent.lock().unwrap();
    assert!(
        sent.iter().all(|message| message.0 != "market.next"),
        "{sent:?}"
    );
}

/// B5: the terms of the deal `stream` of an `order` with these fields and this money.
fn terms(account: u8, fields: &[u8], value: u128, tls: [u8; 32]) -> Vec<u8> {
    let key_start = order_keys_start(fields);
    let (keys, prices) = fields[key_start..].split_at(64);
    let number = |at: usize| u64::from_le_bytes(prices[at..at + 8].try_into().unwrap());
    let length = u32::from_le_bytes(prices[24..28].try_into().unwrap());
    let miner = SigningKey::from_bytes(&[fields[0]; 32]).verifying_key();
    let parties = [&fields[..64], &WALLET, keys, &miner.to_bytes(), &tls];
    let mut terms = [&stream(account)[..], &parties.concat()].concat();
    let numbers = [number(0), number(8), number(16), length.into()];
    for number in numbers.into_iter().chain([1200, 3600, 50, 1]) {
        terms.extend(number.to_be_bytes());
    }
    terms.extend(value.to_be_bytes());
    terms.push((key_start - 68) as u8);
    terms.extend(&fields[68..key_start]);
    terms
}

fn order_keys_start(fields: &[u8]) -> usize {
    68 + u32::from_le_bytes(fields[64..68].try_into().unwrap()) as usize
}

fn deployed(terms: &[u8]) -> Value {
    json!({ "terms": hex::encode(&terms[32..]) })
}

/// One native internal execution and its committed funding event in stand bridge framing.
fn stand_funding(
    sender: [u8; 64],
    stream: [u8; 64],
    deploy: bool,
    envelope: &[u8],
) -> (String, String) {
    let mut message = vec![0; 176];
    message[1] = if deploy { 2 } else { 0 };
    message[4..8].copy_from_slice(&u32::try_from(envelope.len()).unwrap().to_le_bytes());
    message[48..112].copy_from_slice(&sender);
    message[112..176].copy_from_slice(&stream);
    message.extend(envelope);
    let hash = blake3::hash(&message);
    let mut execution = vec![0; 4 + 48 + 8 + 64 + 32 + 64 + 32 + 8 + 2 + 4];
    execution[..4].copy_from_slice(b"ACMI");
    execution[156..220].copy_from_slice(&stream);
    execution.extend(u32::try_from(message.len()).unwrap().to_le_bytes());
    execution.extend(message);

    // Canonical Cap'n Proto fixture for tee.stream.funded, class 1300, Stream topic and amount 1.
    let mut event = hex::decode(concat!(
        "00000000040006000000000000000000e8030000010000000000000000000000",
        "1405000000000000150000000201000021000000020100002d00000002010000",
        "3900000092000000410000000e0000006100000017000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "7465652e73747265616d2e66756e646564000000000000000100000002020000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0400000000000200050000003a0000000400000001000100616d6f756e740000",
        "040000000000000000000000010000000100000000000000"
    ))
    .unwrap();
    event[88..152].copy_from_slice(&stream);
    event[152..184].copy_from_slice(hash.as_bytes());
    event[216..280].copy_from_slice(&stream);
    (hex::encode(event), hex::encode(execution))
}

#[tokio::test]
async fn stand_purchase_needs_the_original_init_even_with_a_signed_handover() {
    let bridge = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let router = axum::Router::new()
        .route(
            "/command",
            axum::routing::post({
                let bridge = bridge.clone();
                move |axum::Json(request): axum::Json<Value>| {
                    let bridge = bridge.clone();
                    async move {
                        assert_eq!(request["command"], "events");
                        let events: Vec<_> = bridge
                            .lock()
                            .unwrap()
                            .iter()
                            .map(|row| row.0.clone())
                            .collect();
                        axum::Json(json!({"status":"ok","events":events}))
                    }
                }
            }),
        )
        .route(
            "/executions",
            axum::routing::get({
                let bridge = bridge.clone();
                move |axum::extract::Query(query): axum::extract::Query<BTreeMap<String, usize>>| {
                    let bridge = bridge.clone();
                    async move {
                        let bridge = bridge.lock().unwrap();
                        let inputs: Vec<_> = bridge
                            .iter()
                            .skip(query["after"])
                            .map(|row| &row.1)
                            .collect();
                        axum::Json(json!({"inputs":inputs,"next":bridge.len()}))
                    }
                }
            }),
        );
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let stand = super::market_run::stand_opening_wallet(format!(
        "http://{}",
        listener.local_addr().unwrap()
    ));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let (chain, book, offer) = chain();
    let mut chain = Arc::into_inner(chain).unwrap();
    chain.stand_openings = Some(stand.clone());
    let chain = Arc::new(chain);
    let disk = tempfile::tempdir().unwrap();
    let buyer = start(&chain, disk.path()).await;
    let order = tokio::spawn(async move {
        buyer
            .order(&("native-init".into(), "canonical".into()), &offer)
            .await
    });
    let (_, fields, value) = chain.sent("market.order", 1).await.remove(0);
    let kept = Kept::read(disk.path()).pop().unwrap();
    let mut compact = terms(0x71, &fields, value - BOOK_FEE, TLS);
    let s1 = ReclaimArgs::from_bytes(&reclaim(
        &compact,
        &Sha256::digest("canonical"),
        BENCH,
        BACKING,
    ))
    .unwrap();
    let code = tee_market_api::k1::child_code(&[0x73; 32], &[0x74; 32]);
    let book_address = tee_market_api::Address(book);
    let stream =
        tee_market_api::k1::stream(&book_address, &code.package_id, s1.counter, &s1.terms).0;
    compact[..64].copy_from_slice(&stream);
    bridge
        .lock()
        .unwrap()
        .push(stand_funding(book, stream, false, &[]));
    chain.push(book, "tee.stream.deployed", deployed(&compact));
    chain.push(stream, "tee.stream.funded", json!({"amount":"1"}));
    hand_over(&chain, &kept.keys, stream);
    assert_eq!(
        stand.initialized_stream(book, stream, s1.counter).await,
        None
    );
    assert!(!order.is_finished());
    assert_eq!(Kept::read(disk.path())[0].stream, None);

    let init = tee_market_api::k1::stream_init(&s1.terms);
    let envelope = tee_market_api::k1::deploy_envelope(
        &code,
        &book_address.account_id(),
        &s1.counter.to_le_bytes(),
        &init,
    );
    bridge
        .lock()
        .unwrap()
        .push(stand_funding(book, stream, true, &envelope));
    assert_eq!(
        stand.initialized_stream(book, stream, s1.counter + 1).await,
        None
    );
    assert_eq!(
        stand.initialized_stream(book, stream, s1.counter).await,
        Some((code.package_id, init))
    );
    chain.time(NOW + 1);
    let deal = tokio::time::timeout(Duration::from_secs(5), order)
        .await
        .expect("purchase waits for the opening")
        .unwrap()
        .expect("C2 accepts the original Init and signed handover");
    assert_eq!(deal.deal.stream, stream);
    assert_eq!(Kept::read(disk.path())[0].stream, Some(stream));
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
    server.abort();
}

/// C2, C6, C9, C0: a deal that fails its check is closed and never used, the money of a failed
/// deploy is reclaimed and its keys go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_a_deal_that_fails_its_check_or_its_deploy_is_closed_or_reclaimed_and_never_used() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, _) = chain();
    let buyer = start(&chain, disk.path()).await;
    tokio::spawn(buyer.clone().follow());
    let call = |session: &str| {
        let body = json!({"model":"canonical","messages":[],"session_id":session});
        let buyer = buyer.clone();
        tokio::spawn(async move { buyer.chat(body, None).await })
    };
    let first = call("first");
    let (to, fields, value) = chain.sent("market.order", 1).await.remove(0);
    // C2: both requests' principal, commission and payout, plus one deal's funding and tariff.
    let order_value = 2 * (8_192 + 41 + tee_market_api::PAYOUT_FEE)
        + tee_market_api::INIT_FEE
        + tee_market_api::CALLBACK_FEE
        + tee_market_api::RENT_BYTES * (1_200 + 3_600)
        + tee_market_api::PAYOUT_FEE
        + tee_market_api::STREAM_TERMINAL_ROUTES
        + BOOK_FEE;
    assert_eq!((to, value), (book, order_value));
    // The deal's TLS hash is not the one of the seller's registration.
    let other = terms(0x51, &fields, value, [0x99; 32]);
    chain.push(book, "tee.stream.deployed", deployed(&other));
    assert!(matches!(first.await.unwrap(), Reply::Nothing));
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x51));

    let second = call("second");
    let (_, fields, value) = chain.sent("market.order", 2).await.remove(1);
    let terms = terms(0x52, &fields, value, TLS);
    chain.push(book, "tee.stream.deployed", deployed(&terms));
    let failed = json!({"stream":hex::encode(stream(0x52)),"amount":"1"});
    chain.failed_backing(book, &terms, BACKING);
    chain.push(book, "tee.stream.failed", failed);
    assert!(matches!(second.await.unwrap(), Reply::Nothing));
    let reclaimed = chain.sent("market.reclaim", 1).await.remove(0);
    let fields = reclaim(&terms, &Sha256::digest("canonical"), BENCH, BACKING);
    assert_eq!(reclaimed, (book, fields, BOOK_FEE));
    let streams: Vec<_> = Kept::read(disk.path())
        .iter()
        .map(|kept| kept.stream)
        .collect();
    // C2, C9: the retired deal cannot resume while its original close remains unresolved.
    assert_eq!(streams, [None]);
}

/// C10, G11: a `next` that the node refused goes again; one the node took waits for its native
/// outcome, and only its definitive failure (`tee.call.failed` or its node's answer that it was not
/// consumed) lets a new `next` go; a refused `close` goes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c10_g11_next_and_close_follow_their_native_outcome() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let kept = Kept {
        keys: Keys::fresh(),
        model: "canonical".into(),
        session: "kept".into(),
        stream: Some(stream(0x61)),
        next: 3,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk.path());
    let value = 2 * COST + NETWORK;
    let deal = terms(0x61, &order(&offer, &kept.keys), value, TLS);
    chain.push(book, "tee.stream.deployed", deployed(&deal));
    let funded = json!({"amount":(value - 11).to_string()});
    chain.push(stream(0x61), "tee.stream.funded", funded);
    hand_over(&chain, &kept.keys, stream(0x61));
    let buyer = start(&chain, disk.path()).await;
    chain.refused.lock().unwrap().insert("market.next".into());
    tokio::spawn(buyer.clone().follow());
    let invoiced = |n: u64| {
        json!({"stream":hex::encode(stream(0x61)),"n":n,"seller_wallet":hex::encode([1; 64]),
            "status":1,"code":200,"amount":"8192"})
    };
    for n in 1..=2 {
        chain.push(book, "tee.request.closed", invoiced(n));
    }
    chain.read().await;
    chain.time(NOW + 1);
    chain.read().await;
    assert!(chain
        .sent
        .lock()
        .unwrap()
        .iter()
        .all(|m| m.0 != "market.next"));
    // The refusal ends: the same `next` goes at the next read.
    chain.refused.lock().unwrap().clear();
    chain.time(NOW + 2);
    let next = chain.sent("market.next", 1).await.remove(0);
    assert_eq!(next, (book, stream(0x61).to_vec(), 2 * COST + BOOK_FEE));
    // Unknown: no new `next` while its outcome is not on chain.
    chain.time(NOW + 3);
    chain.read().await;
    chain.time(NOW + 4);
    chain.read().await;
    assert_eq!(chain.sent("market.next", 1).await.len(), 1);
    // Its definitive failure lets the deal be topped up again.
    let nonce = 1 + chain
        .sent
        .lock()
        .unwrap()
        .iter()
        .position(|m| m.0 == "market.next")
        .unwrap() as u64;
    let failed = json!({"to":hex::encode(book),"nonce":nonce,"status":1301});
    chain.push(WALLET, "tee.call.failed", failed);
    assert_eq!(chain.sent("market.next", 2).await[1].2, 2 * COST + BOOK_FEE);
    // P19: the new `next` is unknown, so nothing goes, until its node answers that it was not
    // consumed: exactly one new `next` goes.
    chain.time(NOW + 4);
    chain.read().await;
    assert_eq!(chain.sent("market.next", 2).await.len(), 2);
    let nonce = chain.sent.lock().unwrap().len() as u64;
    chain.unconsumed.lock().unwrap().insert(nonce);
    chain.time(NOW + 4);
    assert_eq!(chain.sent("market.next", 3).await[2].2, 2 * COST + BOOK_FEE);
    chain.time(NOW + 4);
    chain.read().await;
    assert_eq!(chain.sent("market.next", 3).await.len(), 3);
    // C6: a refused `close` goes again once the node takes it.
    chain.refused.lock().unwrap().insert("stream.close".into());
    buyer.close("kept", "canonical");
    chain.time(NOW + 5);
    chain.read().await;
    assert!(chain
        .sent
        .lock()
        .unwrap()
        .iter()
        .all(|m| m.0 != "stream.close"));
    chain.refused.lock().unwrap().clear();
    chain.time(NOW + 6);
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x61));
}

/// C6, G11, P19: a `close` whose outcome is unknown never goes again; its node's answer that it
/// was not consumed is a definitive refusal and lets exactly one new `close` go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6_g11_an_unconsumed_close_goes_once_again() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, buyer) = resumed(disk.path(), TLS, 2, "").await;
    tokio::spawn(buyer.clone().follow());
    buyer.close("kept", "canonical");
    chain.sent("stream.close", 1).await;
    for now in 1..4 {
        chain.time(NOW + now);
        chain.read().await;
    }
    assert_eq!(chain.sent("stream.close", 1).await.len(), 1);
    // W1: the double's ingress nonce is the number of the send.
    let nonce = 1 + chain
        .sent
        .lock()
        .unwrap()
        .iter()
        .position(|m| m.0 == "stream.close")
        .unwrap() as u64;
    chain.unconsumed.lock().unwrap().insert(nonce);
    chain.time(NOW + 4);
    assert_eq!(chain.sent("stream.close", 2).await[1].0, stream(0x24));
    for now in 5..8 {
        chain.time(NOW + now);
        chain.read().await;
    }
    assert_eq!(chain.sent("stream.close", 2).await.len(), 2);
}

/// G8, G11, S5: a `close` that the Stream refused natively, here as a frozen account whose rent
/// ate its balance, does not go again on the next views.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6_g11_a_close_that_the_stream_refused_does_not_go_again() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, buyer) = resumed(disk.path(), TLS, 2, "").await;
    tokio::spawn(buyer.clone().follow());
    buyer.close("kept", "canonical");
    chain.sent("stream.close", 1).await;
    // W1: the double's ingress nonce is the number of the send; 12 is the VM's frozen account.
    let nonce = 1 + chain
        .sent
        .lock()
        .unwrap()
        .iter()
        .position(|m| m.0 == "stream.close")
        .unwrap() as u64;
    let failed = json!({"to":hex::encode(stream(0x24)),"nonce":nonce,"status":12});
    chain.push(WALLET, "tee.call.failed", failed);
    for now in 1..6 {
        chain.time(NOW + now);
        chain.read().await;
    }
    assert_eq!(chain.sent("stream.close", 1).await.len(), 1);
}

/// C2, B4: a `tee.call.failed` of the buyer wallet for an `order` means that the book refused it;
/// the client chooses again (C1), here the other seller of the book, and counts no failure of the
/// seller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_a_refused_order_chooses_again_and_counts_no_failure() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, _) = chain();
    store(&chain, &book, &offer_in(&book, 2, 2_000_000, 4096));
    let buyer = start(&chain, disk.path()).await;
    let body = json!({"model":"canonical","messages":[],"session_id":"refused"});
    let caller = buyer.clone();
    let call = tokio::spawn(async move { caller.chat(body, None).await });
    let first = chain.sent("market.order", 1).await.remove(0);
    // A failure of another nonce cannot decide this order.
    chain.push(
        WALLET,
        "tee.call.failed",
        json!({"to":hex::encode(book),"nonce":2,"status":1301}),
    );
    chain.read().await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
    chain.push(
        WALLET,
        "tee.call.failed",
        json!({"to":hex::encode(book),"nonce":1,"status":1301}),
    );
    let second = chain.sent("market.order", 2).await.remove(1);
    assert_eq!((first.0, second.0), (book, book));
    assert_ne!(first.1[..64], second.1[..64]);
    assert!(buyer.failures.lock().unwrap().is_empty());
    call.abort();
}

/// C2, C1: a deal that no call waits for any more before it is ready is closed in the background,
/// and the next call of its session chooses without its seller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_a_deal_that_no_call_waits_for_is_closed_and_the_next_call_avoids_its_seller() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, _) = chain();
    let buyer = start(&chain, disk.path()).await;
    let body = json!({"model":"canonical","messages":[],"session_id":"waiting"});
    let (waiting, call) = (buyer.clone(), body.clone());
    let waiting = tokio::spawn(async move { waiting.chat(call, None).await });
    let (_, fields, value) = chain.sent("market.order", 1).await.remove(0);
    chain.push(
        book,
        "tee.stream.deployed",
        deployed(&terms(0x53, &fields, value, TLS)),
    );
    // No handover comes, and the application stops waiting.
    waiting.abort();
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x53));
    assert!(matches!(buyer.chat(body, None).await, Reply::Nothing));
    assert_eq!(chain.sent("market.order", 1).await.len(), 1);
}

/// C6, C9, C10: a restarted client goes on with the deal on its disk, closes the open deal of its
/// wallet whose keys it does not hold and reclaims a failed deploy; it keeps the deal's money ahead
/// with one `next` at a time, closes the deal after its idle time, sends it no `next` once it
/// closed it, closes it again after its `ends_at`, and forgets its keys once it ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6_c9_c10_a_restarted_client_goes_on_closes_and_tops_up_its_deals() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let kept = Kept {
        keys: Keys::fresh(),
        model: "canonical".into(),
        session: "kept".into(),
        stream: Some(stream(0x61)),
        next: 3,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk.path());
    let value = 2 * COST + NETWORK;
    let deal = terms(0x61, &order(&offer, &kept.keys), value, TLS);
    let failed = terms(0x63, &order(&offer, &Keys::fresh()), value, TLS);
    let keyless = terms(0x62, &order(&offer, &Keys::fresh()), value, TLS);
    for terms in [&deal, &keyless, &failed] {
        chain.push(book, "tee.stream.deployed", deployed(terms));
    }
    let failure = json!({"stream":hex::encode(stream(0x63)),"amount":"1"});
    chain.failed_backing(book, &failed, BACKING);
    chain.push(book, "tee.stream.failed", failure);
    let funded = json!({"amount":(value - 11).to_string()});
    chain.push(stream(0x61), "tee.stream.funded", funded);
    hand_over(&chain, &kept.keys, stream(0x61));
    let buyer = start(&chain, disk.path()).await;
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x62));
    // C6, N3: the disk keeps no record of the failed deploy; its model is that of the pair whose
    // book it is.
    let reclaimed = chain.sent("market.reclaim", 1).await.remove(0);
    let fields = reclaim(&failed, &Sha256::digest("canonical"), BENCH, BACKING);
    assert_eq!(reclaimed, (book, fields, BOOK_FEE));
    let resumed = buyer.deal("kept", "canonical").unwrap();
    assert_eq!((resumed.deal.stream, resumed.next()), (stream(0x61), 3));

    tokio::spawn(buyer.clone().follow());
    // Two invoices of the whole reserve leave no request cost free.
    let invoiced = |n: u64| {
        json!({"stream":hex::encode(stream(0x61)),"n":n,"seller_wallet":hex::encode([1; 64]),
            "status":1,"code":200,"amount":"8192"})
    };
    for n in 1..=2 {
        chain.push(book, "tee.request.closed", invoiced(n));
    }
    let next = chain.sent("market.next", 1).await.remove(0);
    assert_eq!(next, (book, stream(0x61).to_vec(), 2 * COST + BOOK_FEE));
    // No other `next` before the funding of this one; the idle time after the last invoice.
    chain.push(book, "tee.request.closed", invoiced(3));
    chain.read().await;
    chain.time(NOW + 3_600);
    assert_eq!(chain.sent("stream.close", 2).await[1].0, stream(0x61));
    // C6: the deal that the client closed is dropped at once.
    assert!(buyer.deal("kept", "canonical").is_none());
    // The funding of that `next` and one more invoice come before the deal's closing.
    let funded = json!({"amount":(2 * COST).to_string()});
    chain.push(stream(0x61), "tee.stream.funded", funded);
    chain.push(book, "tee.request.closed", invoiced(4));
    chain.read().await;
    let closing = json!({"ends_at":NOW + 4_800,"reason":0});
    chain.push(stream(0x61), "tee.stream.closing", closing);
    chain.read().await;
    // C6: the second `close` waits for the deal's `ends_at`.
    chain.time(NOW + 4_800);
    chain.read().await;
    assert_eq!(chain.sent("stream.close", 2).await.len(), 2);
    chain.time(NOW + 4_801);
    assert_eq!(chain.sent("stream.close", 3).await[2].0, stream(0x61));
    assert_eq!(chain.sent("market.next", 1).await.len(), 1);
    let ended = json!({"stream":hex::encode(stream(0x61)),"seller_wallet":hex::encode([1; 64]),"handover":1});
    chain.push(book, "tee.stream.ended", ended);
    let gone = async {
        while !Kept::read(disk.path()).is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), gone)
        .await
        .unwrap();
}

/// C6: the buyer closes a session: the session has no deal at once, and the first `close` of its
/// deal goes out in the background.
#[tokio::test]
async fn c6_the_buyer_closes_a_session() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let kept = Kept {
        keys: Keys::fresh(),
        model: "canonical".into(),
        session: "kept".into(),
        stream: Some(stream(0x61)),
        next: 1,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk.path());
    let deal = terms(0x61, &order(&offer, &kept.keys), 2 * COST + NETWORK, TLS);
    chain.push(book, "tee.stream.deployed", deployed(&deal));
    hand_over(&chain, &kept.keys, stream(0x61));
    let buyer = start(&chain, disk.path()).await;
    assert!(buyer.deal("kept", "canonical").is_some());
    buyer.close("kept", "canonical");
    assert!(buyer.deal("kept", "canonical").is_none());
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x61));
}

/// C1: a seller's history is its results in the book over the last `RANK_WINDOW`, its deals that
/// ended without their handover and the failures that the buyer client saw itself.
#[tokio::test]
async fn c1_the_history_counts_deals_without_handover_and_own_failures() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, _) = chain();
    let buyer = start(&chain, disk.path()).await;
    let seller = |seller: u8| hex::encode([seller; 64]);
    let closed = |status: u8, code: u16| json!({"stream":hex::encode(stream(2)),"n":1,"seller_wallet":seller(2),"status":status,"code":code,"amount":"0"});
    chain.time(NOW - 2_000);
    for wallet in [2, 3] {
        let order = order(&offer(wallet, 2_000_000, 4096), &Keys::fresh());
        chain.push(
            book,
            "tee.stream.deployed",
            deployed(&terms(wallet, &order, 1, TLS)),
        );
    }
    chain.push(book, "tee.request.closed", closed(5, 502));
    chain.time(NOW);
    chain.push(book, "tee.request.closed", closed(1, 200));
    chain.push(book, "tee.request.closed", closed(4, 429));
    for (wallet, handover) in [(2, 0), (3, 1)] {
        let ended = json!({"stream":hex::encode(stream(wallet)),"seller_wallet":seller(wallet),"handover":handover});
        chain.push(book, "tee.stream.ended", ended);
    }
    buyer
        .failures
        .lock()
        .unwrap()
        .push((book, ([3; 64], digest(BENCH)), NOW));
    let view = buyer.read().await;
    let history = buyer.history(&view, book, &offers_by_stream(&view, book));
    assert_eq!(history[&([2; 64], digest(BENCH))], [false, false, true]);
    assert_eq!(history[&([3; 64], digest(BENCH))], [true]);
}

/// C1 step 6: a seller's medians are those of its status 1 and 6 events of the last `RANK_WINDOW`
/// in the book, a speed only at a `generation_ms` above 0 (T §12.3); the sort that the buyer set
/// takes the seller of the next call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_a_sort_orders_by_the_medians_of_the_status_1_and_6_events() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, _) = chain();
    store(&chain, &book, &offer_in(&book, 2, 20_000_000, 4096));
    let buyer = start(&chain, disk.path()).await;
    let closed = |seller: u8, status: u8, output: u32, first: u32, generation: u32| {
        json!({"stream":hex::encode(stream(seller)),"n":1,"seller_wallet":hex::encode([seller; 64]),"status":status,
            "code":200,"input":1,"cached":0,"output":output,"first_token_ms":first,
            "generation_ms":generation,"amount":"0"})
    };
    // Before the window, and of another book.
    chain.time(NOW - 2_000);
    for seller in [1, 2, 3] {
        let order = order(&offer(seller, 2_000_000, 4096), &Keys::fresh());
        chain.push(
            book,
            "tee.stream.deployed",
            deployed(&terms(seller, &order, 1, TLS)),
        );
    }
    chain.push(book, "tee.request.closed", closed(2, 1, 9, 1, 1));
    chain.time(NOW);
    chain.push([0x99; 64], "tee.request.closed", closed(2, 1, 9, 1, 1));
    for (seller, status, output, first, generation) in [
        (1, 1, 100, 400, 1000),
        (1, 6, 300, 600, 1000),
        (1, 4, 0, 1, 5),
        (2, 1, 500, 900, 1000),
        (2, 6, 0, 0, 0),
        (2, 5, 0, 1, 5),
        (3, 3, 0, 1, 5),
    ] {
        let event = closed(seller, status, output, first, generation);
        chain.push(book, "tee.request.closed", event);
    }
    let view = buyer.read().await;
    let medians = |sort: Sort| {
        let medians = buyer
            .medians(&view, book, sort, &offers_by_stream(&view, book))
            .into_iter();
        medians
            .map(|((seller, _), m)| (seller[0], m))
            .collect::<Vec<_>>()
    };
    let exactly = |medians: Vec<(u8, Fraction)>, expected: [(u8, u128); 2]| {
        assert_eq!(medians.len(), 2);
        for ((seller, m), (other, value)) in medians.iter().zip(expected) {
            assert_eq!(*seller, other);
            assert!(compare(m, &fraction(value, 1)).is_eq(), "{seller}: {m:?}");
        }
    };
    exactly(medians(Sort::Speed), [(1, 200), (2, 500)]);
    exactly(medians(Sort::Latency), [(1, 500), (2, 450)]);
    assert!(medians(Sort::Price).is_empty());
    // Seller 2 is ten times dearer, but the fastest.
    buyer.set_sort(Some(Sort::Speed));
    let body = json!({"model":"canonical","messages":[],"session_id":"sorted"});
    let caller = buyer.clone();
    let call = tokio::spawn(async move { caller.chat(body, None).await });
    assert_eq!(chain.sent("market.order", 1).await[0].1[..64], [2; 64]);
    call.abort();
}

#[test]
fn c7_a_session_is_its_id_or_its_first_messages() {
    let body = |messages: Value| json!({"model":"canonical","messages":messages});
    assert_eq!(session(&json!({"session_id":"id"}), Some("header")), "id");
    assert_eq!(session(&body(json!([])), Some("header")), "header");
    let (system, user) = (
        json!({"role":"system","content":"a"}),
        json!({"role":"user","content":"b"}),
    );
    let first = body(json!([system, user, {"role":"user","content":"c"}]));
    let later = body(json!([user, system, {"role":"assistant","content":"d"}]));
    assert_eq!(session(&first, None), session(&later, None));
    let other = body(json!([system, {"role":"user","content":"x"}]));
    assert_ne!(session(&first, None), session(&other, None));
}

#[test]
fn c0_a_stream_is_collected_into_one_answer() {
    let call =
        json!({"index":0,"id":"c","type":"function","function":{"name":"f","arguments":"{\"a\""}});
    let chunks = [
        json!({"id":"x","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"He"}}]}),
        json!({"id":"x","choices":[{"index":0,"delta":{"content":"llo","tool_calls":[call]}}]}),
        json!({"id":"x","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":":1}"}}]},
            "finish_reason":"tool_calls"}],"usage":{"prompt_tokens":3}}),
    ];
    let mut stream: String = chunks
        .iter()
        .map(|chunk| format!("data: {chunk}\n\n"))
        .collect();
    stream.push_str("data: [DONE]\n\n");
    let answer = collect(stream.as_bytes());
    assert_eq!(
        (&answer["id"], &answer["model"]),
        (&json!("x"), &json!("m"))
    );
    let choice = &answer["choices"][0];
    assert_eq!(choice["message"]["content"], "Hello");
    let function = json!({"name":"f","arguments":"{\"a\":1}"});
    let called = json!([{"id":"c","type":"function","function":function}]);
    assert_eq!(choice["message"]["tool_calls"], called);
    assert_eq!(choice["finish_reason"], "tool_calls");
    assert_eq!(answer["usage"]["prompt_tokens"], 3);
}

/// C7: a developer message counts as the system one.
#[test]
fn c7_a_developer_message_is_a_system_one() {
    let body = |messages: Value| json!({"model":"canonical","messages":messages});
    let (developer, user) = (
        json!({"role":"developer","content":"a"}),
        json!({"role":"user","content":"b"}),
    );
    let first = body(json!([developer, user]));
    let later = body(json!([user, developer]));
    assert_eq!(session(&first, None), session(&later, None));
}

/// C2: a deal passes its check only with every term of its order and offer, and with the seller's
/// latest registration valid for the offer's miner key and the deal's TLS hash.
#[test]
fn c2_the_check_takes_every_term_of_the_deal_and_the_registration() {
    let (offer, keys) = (offer(1, 2_000_000, 4096), Keys::fresh());
    let good = terms(0x51, &order(&offer, &keys), 1, TLS);
    let registration = json!({"miner_pubkey":hex::encode(offer.miner_pubkey),
        "tls_spki_sha256":hex::encode(TLS),"expires_at":NOW + 1});
    let check =
        |terms: &[u8], registration: &Value| checked(terms, &offer, &keys, Some(registration), NOW);
    assert!(check(&good, &registration));
    // The seller wallet, the buyer key, the box key, the miner key, the TLS hash, each price and
    // the context length.
    for at in [64, 192, 224, 256, 288, 327, 335, 343, 351, 401] {
        let mut changed = good.clone();
        changed[at] ^= 1;
        assert!(!check(&changed, &registration), "{at}");
    }
    for (name, value) in [
        ("miner_pubkey", json!(hex::encode([2; 32]))),
        ("tls_spki_sha256", json!(hex::encode([0x99; 32]))),
        ("expires_at", json!(NOW)),
    ] {
        let mut other = registration.clone();
        other[name] = value;
        assert!(!check(&good, &other), "{name}");
    }
    assert!(!checked(&good, &offer, &keys, None, NOW));
}

/// T §10.11: the `tee.stream.handover` of the deal `stream` that the miner signed: `address` for
/// the buyer of `keys`, or the void one.
fn handover(miner: &SigningKey, keys: &Keys, stream: [u8; 64], address: Option<&[u8]>) -> Value {
    let info = handover_info(&stream);
    let (enc, ciphertext) = match address {
        Some(address) => {
            let to = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&keys.box_public).unwrap();
            let (enc, mut sender) = hpke::setup_sender::<
                ChaCha20Poly1305,
                HkdfSha256,
                X25519HkdfSha256,
                _,
            >(&OpModeS::Base, &to, &info, &mut rand_core::OsRng)
            .unwrap();
            (enc.to_bytes().to_vec(), sender.seal(address, b"").unwrap())
        }
        None => (vec![0; 32], vec![0; 16]),
    };
    let sig = sign(miner, &[&info[..], &enc, &ciphertext].concat());
    json!({"enc":hex::encode(enc),"ciphertext":hex::encode(ciphertext),"miner_sig":hex::encode(sig)})
}

/// C2: the handover of seller 1's endpoint to the buyer of `keys` in the deal `stream`, which makes
/// the deal ready.
fn hand_over(chain: &Double, keys: &Keys, stream: [u8; 64]) {
    let miner = SigningKey::from_bytes(&[1; 32]);
    let handover = handover(&miner, keys, stream, Some(&b"127.0.0.1:8701"[..]));
    chain.push(stream, "tee.stream.handover", handover);
}

/// C9: a wallet whose `order` goes out only once the disk keeps the keys of its `buyer_pubkey`.
struct Stored(Arc<Double>, PathBuf);

#[async_trait]
impl Wallet for Stored {
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        self.0.account_data(account).await
    }
    async fn initialized_stream(
        &self,
        book: [u8; 64],
        stream: [u8; 64],
        counter: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        self.0.initialized_stream(book, stream, counter).await
    }
    async fn deploy(&self) {}
    async fn send(&self, to: [u8; 64], method: &str, fields: Vec<u8>, value: u128) -> Sent {
        if method == "market.order" {
            let key = |kept: &Kept| kept.keys.sign.verifying_key().to_bytes();
            let kept = Kept::read(&self.1);
            let at = order_keys_start(&fields);
            assert!(kept.iter().any(|kept| key(kept)[..] == fields[at..at + 32]));
        }
        self.0.send(to, method, fields, value).await
    }
    async fn balance(&self, account: [u8; 64]) -> Option<u128> {
        self.0.balance(account).await
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        self.0.events().await
    }
}

/// C2, C1, C9: a void handover is the buyer's own error, so its deal is closed and an order with
/// fresh keys follows; a failed deploy is reclaimed; neither is a failure of the seller. Each
/// `order` goes out once the disk keeps its keys, and only the deploy of the model's book is the
/// deal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_c2_c9_a_void_handover_or_a_failed_deploy_is_no_failure_of_the_seller() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, _) = chain();
    let wallet = Arc::new(Stored(chain.clone(), disk.path().into()));
    let buyer = start_with(wallet, disk.path()).await;
    let body = json!({"model":"canonical","messages":[],"session_id":"void"});
    let call = {
        let buyer = buyer.clone();
        tokio::spawn(async move { buyer.chat(body, None).await })
    };
    let (_, fields, value) = chain.sent("market.order", 1).await.remove(0);
    let other = deployed(&terms(0x70, &fields, value, TLS));
    chain.push([0x70; 64], "tee.stream.deployed", other);
    chain.read().await;
    let mut compact = terms(0x71, &fields, value, TLS);
    let s1 = ReclaimArgs::from_bytes(&reclaim(
        &compact,
        &Sha256::digest("canonical"),
        BENCH,
        BACKING,
    ))
    .unwrap();
    let package = [0x73; 32];
    let opened_stream = tee_market_api::k1::stream(
        &tee_market_api::Address(book),
        &package,
        s1.counter,
        &s1.terms,
    )
    .0;
    compact[..64].copy_from_slice(&opened_stream);
    chain.initialized_streams.lock().unwrap().insert(
        opened_stream,
        (package, tee_market_api::k1::stream_init(&s1.terms)),
    );
    chain.push(book, "tee.stream.deployed", deployed(&compact));
    let miner = SigningKey::from_bytes(&[1; 32]);
    let void = handover(&miner, &Keys::fresh(), opened_stream, None);
    chain.push(opened_stream, "tee.stream.handover", void);
    assert_eq!(chain.sent("stream.close", 1).await[0].0, opened_stream);
    let (_, again, value) = chain.sent("market.order", 2).await.remove(1);
    let at = order_keys_start(&fields);
    assert_ne!(again[at..at + 64], fields[at..at + 64]);
    let second = terms(0x72, &again, value, TLS);
    chain.push(book, "tee.stream.deployed", deployed(&second));
    let failed = json!({"stream":hex::encode(stream(0x72)),"amount":"1"});
    chain.failed_backing(book, &second, BACKING);
    chain.push(book, "tee.stream.failed", failed);
    assert!(matches!(call.await.unwrap(), Reply::Nothing));
    let fields = reclaim(&second, &Sha256::digest("canonical"), BENCH, BACKING);
    assert_eq!(
        chain.sent("market.reclaim", 1).await,
        [(book, fields, BOOK_FEE)]
    );
    assert!(buyer.failures.lock().unwrap().is_empty());
}

/// An HTTP/1.1 answer that ends with its connection.
fn http(status: &str, body: &str) -> String {
    format!("HTTP/1.1 {status}\r\nconnection: close\r\n\r\n{body}")
}

/// P14: the body of an answer of the seller program itself.
fn own(code: &str) -> String {
    json!({"error":{"code":code,"message":code}}).to_string()
}

/// The number of each request that reached a seller program, its body and the next numbers that
/// the disk kept when it came (C9).
type Requests = tokio::sync::mpsc::UnboundedReceiver<(u64, Value, Vec<u64>)>;

/// A seller program at a local address with a TLS key of its own: each connection gets the next of
/// `answers` once its request came; an answer of `None` never comes. It takes no connection after
/// the last answer.
async fn seller_program(disk: &Path, answers: Vec<Option<String>>) -> (String, [u8; 32], Requests) {
    seller_program_at(("127.0.0.1", 0), disk, answers).await
}

/// A seller program's TLS with a key of its own, and that key's hash.
fn seller_tls() -> (TlsAcceptor, [u8; 32]) {
    let identity = rcgen::generate_simple_self_signed(vec!["seller".into()]).unwrap();
    let spki = Sha256::digest(identity.key_pair.public_key_der()).into();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der()).into(),
        )
        .unwrap();
    (TlsAcceptor::from(Arc::new(config)), spki)
}

async fn seller_program_at(
    address: (&str, u16),
    disk: &Path,
    answers: Vec<Option<String>>,
) -> (String, [u8; 32], Requests) {
    mock_provider(address, disk, answers, false).await
}

async fn mock_provider(
    address: (&str, u16),
    disk: &Path,
    answers: Vec<Option<String>>,
    strict: bool,
) -> (String, [u8; 32], Requests) {
    let (acceptor, spki) = seller_tls();
    let listener = TcpListener::bind(address).await.unwrap();
    let at = listener.local_addr().unwrap().to_string();
    let (requests, received) = tokio::sync::mpsc::unbounded_channel();
    let disk = disk.to_owned();
    tokio::spawn(async move {
        let mut waiting = Vec::new();
        for answer in answers {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let (n, body) = read_request(&mut tls).await;
            let mut answer = answer;
            if strict {
                let allowed = ["model", "messages", "stream", "max_tokens"];
                if let Some(field) = body
                    .as_object()
                    .unwrap()
                    .keys()
                    .find(|k| !allowed.contains(&k.as_str()))
                {
                    let message = format!("property '{field}' is unsupported");
                    let error = json!({"error":{"message":message}});
                    answer = Some(http("400 Bad Request", &error.to_string()));
                }
            }
            let next = Kept::read(&disk).iter().map(|kept| kept.next).collect();
            requests.send((n, body, next)).ok();
            match answer {
                Some(answer) => {
                    tls.write_all(answer.as_bytes()).await.ok();
                    tls.shutdown().await.ok();
                }
                None => waiting.push(tls),
            }
        }
        std::future::pending::<()>().await;
    });
    (at, spki, received)
}

/// The application's own ID of a call in these tests, which no request has.
const OWN_ID: &str = "own-id-4711";

/// C3: the `Tee-Request` number and the JSON body of an HTTP/1.1 request.
async fn read_request(tls: &mut (impl tokio::io::AsyncRead + Unpin)) -> (u64, Value) {
    let mut read = Vec::new();
    loop {
        let mut chunk = [0; 4096];
        let size = tls.read(&mut chunk).await.unwrap();
        assert_ne!(size, 0, "{}", String::from_utf8_lossy(&read));
        read.extend_from_slice(&chunk[..size]);
        let Some(end) = read.windows(4).position(|four| four == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&read[..end]).to_lowercase();
        let header = |name: &str| {
            let value = |line: &str| line.strip_prefix(name)?.trim().parse::<u64>().ok();
            head.lines().find_map(value)
        };
        let length = header("content-length:").unwrap_or(0) as usize;
        if read.len() >= end + 4 + length {
            let own_id = OWN_ID.as_bytes();
            assert!(!read.windows(own_id.len()).any(|part| part == own_id));
            let body = serde_json::from_slice(&read[end + 4..end + 4 + length]).unwrap();
            return (header("tee-request:").unwrap(), body);
        }
    }
}

/// C9: the client after a restart, with the deal 0x24 of seller 1 for the session `kept` on its
/// disk, ready with its handover; the deal has the TLS hash `tls` and `next` as the number of its
/// next request, and its requests go to `at`.
async fn resumed(
    disk: &Path,
    tls: [u8; 32],
    next: u64,
    at: &str,
) -> (Arc<Double>, [u8; 64], Arc<Buyer>) {
    let (chain, book, offer) = chain();
    let kept = Kept {
        keys: Keys::fresh(),
        model: "canonical".into(),
        session: "kept".into(),
        stream: Some(stream(0x24)),
        next,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk);
    let value = 2 * COST + NETWORK;
    let terms = terms(0x24, &order(&offer, &kept.keys), value, tls);
    chain.push(book, "tee.stream.deployed", deployed(&terms));
    let funded = json!({"amount":(value - 11).to_string()});
    chain.push(stream(0x24), "tee.stream.funded", funded);
    hand_over(&chain, &kept.keys, stream(0x24));
    let buyer = start(&chain, disk).await;
    *buyer.deal("kept", "canonical").unwrap().at.lock().unwrap() = at.into();
    (chain, book, buyer)
}

/// C4, C7, C1: a deal that its seller closed answers `410 closed` while the client still holds it:
/// the call starts a new deal, and no failure of the seller is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_c4_c7_a_closed_deal_starts_a_new_deal_without_a_failure() {
    let disk = tempfile::tempdir().unwrap();
    let closed = Some(http("410 Gone", &own("closed")));
    let (at, tls, _requests) = seller_program(disk.path(), vec![closed]).await;
    let (chain, _, buyer) = resumed(disk.path(), tls, 1, &at).await;
    let body = json!({"model":"canonical","messages":[],"session_id":"kept"});
    let call = {
        let buyer = buyer.clone();
        tokio::spawn(async move { buyer.chat(body, None).await })
    };
    chain.sent("market.order", 1).await;
    assert!(buyer.deal("kept", "canonical").is_none());
    assert!(buyer.failures.lock().unwrap().is_empty());
    call.abort();
}

/// C2, C3, S9: a later handover of an open deal moves its requests to the new endpoint, and the
/// deal keeps the TLS hash of its terms, which C3 pins. A later handover that another key signed
/// moves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_a_later_handover_moves_the_deal_to_its_endpoint_under_the_same_pin() {
    let disk = tempfile::tempdir().unwrap();
    let tls = [0x13; 32];
    let (chain, _, buyer) = resumed(disk.path(), tls, 1, "127.0.0.1:8701").await;
    let deal = buyer.deal("kept", "canonical").unwrap();
    let miner = SigningKey::from_bytes(&[1; 32]);
    let foreign = SigningKey::from_bytes(&[2; 32]);
    let keys = &deal.deal.keys;
    let forged = handover(
        &foreign,
        keys,
        stream(0x24),
        Some(&b"forged.example:8701"[..]),
    );
    chain.push(stream(0x24), "tee.stream.handover", forged);
    let view = buyer.read().await;
    buyer.duties(&deal, &view).await;
    assert_eq!(*deal.at.lock().unwrap(), "127.0.0.1:8701");
    let moved = handover(&miner, keys, stream(0x24), Some(&b"moved.example:8701"[..]));
    chain.push(stream(0x24), "tee.stream.handover", moved);
    let view = buyer.read().await;
    buyer.duties(&deal, &view).await;
    assert_eq!(*deal.at.lock().unwrap(), "moved.example:8701");
    assert_eq!(deal.deal.tls_spki_sha256, tls);
    let current = buyer.deal("kept", "canonical").unwrap();
    assert!(Arc::ptr_eq(&current, &deal));
}

/// C5, C1, C10, C9: the answers of five requests of a deal before any token. A busy certificate goes
/// to the chain as the free `refusal` of its request; the seller program's own `503`, a `500`
/// without a certificate and no answer are failures that the client saw itself (§2), its own `401`
/// is none, and these failures count only over `RANK_WINDOW`; an answer without a certificate frees
/// the cost of its request. Each request goes out once the disk keeps the number after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_c5_c9_c10_what_the_client_keeps_of_the_answers_before_a_token() {
    let disk = tempfile::tempdir().unwrap();
    let miner = SigningKey::from_bytes(&[1; 32]);
    let busy = signed(&miner, &preimage(&deal(&miner), 3, [0; 3], 429));
    let answers = [
        http("429 Too Many Requests", &refused(busy.clone()).to_string()),
        http("503 Service Unavailable", &own("not_ready")),
        http("500 Internal Server Error", &own("internal")),
        http("401 Unauthorized", &own("bad_signature")),
        String::new(),
    ];
    let answers = answers.map(Some).into();
    let (at, tls, mut requests) = seller_program(disk.path(), answers).await;
    let (chain, book, buyer) = resumed(disk.path(), tls, 7, &at).await;
    let body = json!({"model":"canonical","messages":[],"stream":true,"session_id":"kept"});
    let mut replies = Vec::new();
    for _ in 0..5 {
        replies.push(match buyer.chat(body.clone(), None).await {
            Reply::Json(status, _) => status,
            Reply::Nothing => 0,
            reply => panic!("{reply:?}"),
        });
    }
    assert_eq!(replies, [429, 503, 500, 401, 0]);
    for n in 7..=11 {
        let (number, _, next) = requests.recv().await.unwrap();
        assert_eq!((number, next), (n, vec![n + 1]));
    }
    let fields = [
        &7u64.to_le_bytes()[..],
        &field(&busy, "preimage"),
        &field(&busy, "sig"),
    ]
    .concat();
    let refusal = chain.sent("stream.refusal", 1).await;
    assert_eq!(refusal, [(stream(0x24), fields, 0)]);
    assert_eq!(
        *buyer.failures.lock().unwrap(),
        vec![(book, ([1; 64], digest(BENCH)), NOW); 3]
    );
    let deal = buyer.deal("kept", "canonical").unwrap();
    let open: Vec<u64> = deal.open.lock().unwrap().keys().copied().collect();
    assert_eq!(open, [7, 11]);
    chain.time(NOW + 1_801);
    let view = buyer.read().await;
    let history = buyer.history(&view, book, &offers_by_stream(&view, book));
    assert!(!history.contains_key(&([1; 64], digest(BENCH))));
}

/// §2 "rank", C1 item 1: the rank is a share of requests. A request that got no answer and whose
/// certificate the book publishes later, a refusal or a response, is one result, not two.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_a_request_without_an_answer_and_its_later_certificate_are_one_result() {
    for (status, code) in [(4, 504), (1, 200)] {
        let disk = tempfile::tempdir().unwrap();
        let (at, tls, _requests) = seller_program(disk.path(), vec![Some(String::new())]).await;
        let (chain, book, buyer) = resumed(disk.path(), tls, 7, &at).await;
        let body = json!({"model":"canonical","messages":[],"session_id":"kept"});
        assert!(matches!(buyer.chat(body, None).await, Reply::Nothing));
        assert_eq!(buyer.failures.lock().unwrap().len(), 1);
        let closed = json!({"stream":hex::encode(stream(0x24)),"n":7,
            "seller_wallet":hex::encode([1; 64]),"status":status,"code":code,"amount":"0"});
        chain.push(book, "tee.request.closed", closed);
        let view = buyer.read().await;
        let history = buyer.history(&view, book, &offers_by_stream(&view, book));
        let results = &history[&([1; 64], digest(BENCH))];
        assert_eq!(results.len(), 1, "status {status}: {results:?}");
    }
}

/// §2 "failure", C1 item 1: a break after the first token without a terminal error is a failure
/// that the buyer client saw itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_a_break_after_the_first_token_is_a_failure() {
    let disk = tempfile::tempdir().unwrap();
    let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":"a"}}]});
    let cut = format!("HTTP/1.1 200 OK\r\ncontent-length: 9999\r\n\r\ndata: {token}\n\n");
    let (at, tls, _requests) = seller_program(disk.path(), vec![Some(cut)]).await;
    let (_chain, book, buyer) = resumed(disk.path(), tls, 7, &at).await;
    let body = json!({"model":"canonical","messages":[],"session_id":"kept"});
    let reply = buyer.chat(body, None).await;
    assert_eq!(
        *buyer.failures.lock().unwrap(),
        [(book, ([1; 64], digest(BENCH)), NOW)],
        "{reply:?}"
    );
}

/// §2 "failure", C1, G7: a stream that breaks off after its first token is one failure, also with
/// the later certificate of its request. A stream that the application drops and one that ends
/// with its terminal error are none of the client's own, and nothing moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_g7_a_streamed_answer_that_breaks_off_is_one_failure() {
    let disk = tempfile::tempdir().unwrap();
    let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":"a"}}]});
    let cut = format!("HTTP/1.1 200 OK\r\ncontent-length: 9999\r\n\r\ndata: {token}\n\n");
    let failed = http(
        "200 OK",
        &format!("data: {token}\n\ndata: {}\n\n", own("x")),
    );
    let answers = vec![Some(cut.clone()), Some(cut), Some(failed)];
    let (at, tls, _requests) = seller_program(disk.path(), answers).await;
    let (chain, book, buyer) = resumed(disk.path(), tls, 7, &at).await;
    let body = json!({"model":"canonical","messages":[],"stream":true,"session_id":"kept"});
    let rest = || async {
        match buyer.chat(body.clone(), None).await {
            Reply::Stream(_, rest) => rest,
            reply => panic!("{reply:?}"),
        }
    };
    assert!(rest().await.bytes().await.is_err());
    let own = [(book, ([1; 64], digest(BENCH)), NOW)];
    assert_eq!(*buyer.failures.lock().unwrap(), own);
    drop(rest().await);
    assert!(rest().await.bytes().await.is_ok());
    assert_eq!(*buyer.failures.lock().unwrap(), own);
    let closed = json!({"stream":hex::encode(stream(0x24)),"n":7,"status":5,"code":502});
    chain.push(book, "tee.request.closed", closed);
    let view = buyer.read().await;
    let history = buyer.history(&view, book, &offers_by_stream(&view, book));
    assert_eq!(history[&([1; 64], digest(BENCH))], [true]);
    assert!(buyer.deal("kept", "canonical").is_some());
    let sent = chain.sent.lock().unwrap();
    assert!(sent.iter().all(|sent| sent.0 != "market.order"));
}

/// C0, C4, G7: without `stream`, an answer that breaks off is no answer, never a cut one with the
/// status 200, and nothing moves; a terminal error that came before the break is the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c0_a_collected_answer_that_breaks_off_is_no_answer() {
    let disk = tempfile::tempdir().unwrap();
    let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":"a"}}]});
    let miner = SigningKey::from_bytes(&[1; 32]);
    let error = refused(signed(&miner, &preimage(&deal(&miner), 5, [0; 3], 502)));
    let cut = |events: &str| {
        Some(format!(
            "HTTP/1.1 200 OK\r\ncontent-length: 9999\r\n\r\ndata: {token}\n\n{events}"
        ))
    };
    let answers = vec![cut(&format!("data: {error}\n\n")), cut("")];
    let (at, tls, _requests) = seller_program(disk.path(), answers).await;
    let (chain, _, buyer) = resumed(disk.path(), tls, 7, &at).await;
    let body = json!({"model":"canonical","messages":[],"session_id":"kept"});
    let reply = buyer.chat(body.clone(), None).await;
    assert!(
        matches!(&reply, Reply::Json(502, body) if *body == error),
        "{reply:?}"
    );
    let reply = buyer.chat(body, None).await;
    assert!(matches!(reply, Reply::Nothing), "{reply:?}");
    assert!(buyer.deal("kept", "canonical").is_some());
    let sent = chain.sent.lock().unwrap();
    assert!(sent.iter().all(|sent| sent.0 != "market.order"));
}

/// C1 item 1: only the results of the model's own book count, also for an offer whose seller
/// wallet and provider id are in another book, and a result whose deployment that book does not
/// have counts for no offer.
#[tokio::test]
async fn c1_the_history_takes_no_result_of_another_book_or_of_an_unknown_deal() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let buyer = start(&chain, disk.path()).await;
    let other = [0x99; 64];
    let deal = deployed(&terms(2, &order(&offer, &Keys::fresh()), 1, TLS));
    chain.push(book, "tee.stream.deployed", deal);
    let closed =
        |stream: [u8; 64]| json!({"stream":hex::encode(stream),"n":1,"status":5,"code":502});
    chain.push(other, "tee.request.closed", closed(stream(2)));
    let ended = json!({"stream":hex::encode(stream(2)),"handover":0});
    chain.push(other, "tee.stream.ended", ended);
    chain.push(book, "tee.request.closed", closed(stream(3)));
    buyer
        .failures
        .lock()
        .unwrap()
        .push((other, offer.id(), NOW));
    let view = buyer.read().await;
    let history = buyer.history(&view, book, &offers_by_stream(&view, book));
    assert!(history.is_empty(), "{history:?}");
}

/// The proof check of `c1_a_row_that_the_chain_link_gives_again_is_one_event`.
struct Proves;

impl tee_seller::network::EventProof for Proves {
    fn linked_input(&self, _: &Value, _: &Value) -> Option<(u64, Vec<u8>)> {
        None
    }
}

/// A Block Manager at a local address with the event `rows` of one book, the reply to every account
/// read and the time of its newest block, and its trust root.
async fn block_manager(rows: Vec<Value>, account: Option<Value>, now: u64) -> (String, Vec<u8>) {
    use axum::response::IntoResponse;
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let root = identity.cert.der().to_vec();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let reply = move |axum::Json(request): axum::Json<Value>| {
        let query = request["query"].as_str().unwrap().to_owned();
        let after = request["variables"]["after"].as_str().unwrap_or_default();
        let book = !request["variables"]["account"].is_null();
        let rows = rows.iter().filter(|row| {
            book && row["src_account"] == request["variables"]["account"]
                && row["chain_order"].as_str().unwrap() > after
        });
        let edges: Vec<_> = rows.map(|row| json!({"node":row})).collect();
        let end = edges.last().map(|edge| edge["node"]["chain_order"].clone());
        let blockchain = if query.contains("avm_events") {
            json!({"avm_events":{"edges":edges,"pageInfo":{"endCursor":end,"hasNextPage":false}}})
        } else if query.contains("blocks(") {
            json!({"blocks":{"edges":[{"node":{"gen_utime":now}}]}})
        } else {
            json!({"block":{}})
        };
        async move { axum::Json(json!({"data":{"blockchain":blockchain}})) }
    };
    let account = move || async move {
        let missing = axum::http::StatusCode::NOT_FOUND.into_response();
        account.map_or(missing, |reply| axum::Json(reply).into_response())
    };
    let app = axum::Router::new()
        .route("/graphql", axum::routing::post(reply))
        .route("/v2/account", axum::routing::get(account));
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (acceptor, app) = (acceptor.clone(), app.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = hyper_util::service::TowerToHyperService::new(app);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (format!("https://localhost:{port}"), root)
}

/// The buyer wallet over the chain link that reads this Block Manager.
async fn linked(
    book: [u8; 64],
    rows: Vec<Value>,
    account: Option<Value>,
    now: u64,
) -> tee_buyer::network::NetworkWallet {
    let (block_manager, root) = block_manager(rows, account, now).await;
    let settings = tee_seller::network::Settings {
        block_manager,
        roots: vec![root],
        block_production_ms: 0,
        node: "http://node.invalid".into(),
        sdk: "/sdk".into(),
        wasmtime_profile: "/profile".into(),
        network_id: None,
        wallet_acab: "/acab".into(),
        key_dir: "/keys".into(),
        max_message_execution_fuel: 1,
        fuel_per_shell: 1,
        gosh: [8; 32],
        packages: k1::PackageIds::Legacy([7; 320]),
        book: tee_seller::network::BookArtifacts {
            wasm: "/wasm".into(),
            acab: "/acab".into(),
            descriptor: "/descriptor".into(),
        },
    };
    let proof = Arc::new(Proves);
    let link = tee_seller::network::NetworkChain::new(settings, &[book], &[], proof).unwrap();
    let seed = hex::encode([5; 32]);
    let link = Arc::new(link);
    tee_seller::Chain::wallet_public_key(&*link, seed.as_bytes()).unwrap();
    tee_buyer::network::NetworkWallet::new(link, &[5; 32], WALLET)
}

/// C1: the chain link gives the buyer wallet all retained rows at each read (C11), and the buyer
/// wallet keeps each of them once, so that no result is counted again at the next read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_a_row_that_the_chain_link_gives_again_is_one_event() {
    let book = fixture_book();
    let data = |name: &str, value: String| json!({"name":name,"type":"data","value":value});
    let number =
        |name: &str, value: u64| json!({"name":name,"type":"u64","value":value.to_string()});
    let row = |at: &str, name: &str, fields: Value| {
        json!({"chain_order":at,"block_id":"b","src_dapp_id":hex::encode(&book[..32]),
            "src_account":hex::encode(&book[32..]),"tx_hash":format!("{at:0>64}"),"lt":"1",
            "time":NOW,"seq":0,"kind":"EXTERNAL","event_class":"1","event_name":name,
            "topics":[],"fields":fields})
    };
    let hash = hex::encode(Sha256::digest("canonical"));
    let rows = vec![
        row("01", "tee.book.created", json!([data("model_hash", hash)])),
        row(
            "02",
            "tee.request.closed",
            json!([number("n", 1), number("status", 5)]),
        ),
    ];
    let wallet = linked(book, rows, None, NOW).await;
    for read in 1..=3 {
        let (events, _) = wallet.event_view().await.unwrap();
        let names: Vec<_> = events.iter().map(|event| event.name.as_str()).collect();
        let once = ["tee.book.created", "tee.request.closed"];
        assert_eq!(names, once, "read {read}");
    }
}

/// The account read of the buyer wallet with `shell`, whose last executed call has `nonce`, in a
/// finalized block of the second `at` (AVM SDK `network.md`).
fn wallet_read(shell: u128, nonce: u64, at: u64) -> Value {
    use base64::Engine as _;
    use tee_market_api::{blake3, Encode, ROLE_WALLET, SHELL_CURRENCY_ID};
    let packages = k1::PackageIds::Legacy([7; 320]);
    let shared = tee_market_api::k1::shared_from_init(&[8; 32], packages.as_ref()).unwrap();
    let mut state = vec![ROLE_WALLET];
    state.extend(shared.to_bytes());
    state.extend([0; 32]);
    state.extend(nonce.to_le_bytes());
    // No registration, machine, module, offer or deal.
    state.extend([0; 41]);
    let mut boc = vec![2, 0, 0, 0];
    boc.extend(WALLET);
    boc.extend([0; 17]);
    boc.extend(1u64.to_le_bytes());
    boc.extend(SHELL_CURRENCY_ID.to_le_bytes());
    boc.extend(shell.to_le_bytes());
    let code = [&[1][..], &[7; 32]].concat();
    boc.extend(&code);
    boc.extend(1u32.to_le_bytes());
    boc.extend(&code);
    boc.push(1);
    boc.extend(blake3::hash(&state));
    boc.push(1);
    boc.extend((state.len() as u64).to_le_bytes());
    boc.extend(state);
    let boc = base64::engine::general_purpose::STANDARD.encode(boc);
    json!({"boc":boc,"state_timestamp":at * 1000})
}

/// W1, P19: a program that starts again does not know its earlier message, so only the chain tells
/// it that the call never ran and never can: a later executed nonce, or the wallet's finalized state
/// past the message's end. A call that ran or can still run is never sent once more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p19_a_restarted_wallet_reads_from_the_chain_that_its_call_never_ran() {
    let nonce = NOW * 1000;
    let sent_to = |nonce: u64, to: u8| {
        let to = format!("{}:{}", hex::encode([to; 32]), hex::encode([to; 32]));
        json!({"chain_order":format!("{nonce:016}"),"block_id":"b",
            "src_dapp_id":hex::encode(&WALLET[..32]),"src_account":hex::encode(&WALLET[32..]),
            "tx_hash":format!("{nonce:064}"),"lt":"1","time":NOW,"seq":0,"kind":"EXTERNAL",
            "event_class":"1","event_name":"tee.wallet.sent","topics":[],"fields":[
                {"name":"nonce","type":"u64","value":nonce.to_string()},
                {"name":"to","type":"address","value":to},
                {"name":"value","type":"u128","value":"1"}]})
    };
    let sent = |nonce: u64| sent_to(nonce, 9);
    let (end, before) = (NOW + 300, wallet_read(1, nonce - 1, NOW + 301));
    for (now, rows, account, never) in [
        // Its message can still run, whatever the state says.
        (end, vec![], before.clone(), false),
        (end + 1, vec![], before.clone(), true),
        // The state is not past the end yet, or a call as late as this one ran.
        (end + 1, vec![], wallet_read(1, nonce - 1, end), false),
        (end + 1, vec![], wallet_read(1, nonce, end + 1), false),
        (end + 1, vec![], wallet_read(1, nonce + 1, end + 1), false),
        (NOW, vec![sent(nonce + 1)], before.clone(), true),
        (
            NOW,
            vec![sent(nonce), sent(nonce + 1)],
            before.clone(),
            false,
        ),
        // Another program with the wallet's key used this nonce for a call to another account.
        (
            end + 1,
            vec![sent_to(nonce, 8)],
            wallet_read(1, nonce, end + 1),
            true,
        ),
        (end + 1, vec![sent(nonce)], before, false),
    ] {
        let case = format!("+{} s, {} sends", now - NOW, rows.len());
        let wallet = linked(fixture_book(), rows, Some(account), now).await;
        Wallet::follow(&wallet, WALLET);
        wallet.event_view().await.unwrap();
        assert_eq!(wallet.not_consumed(nonce, [9; 64]).await, never, "{case}");
    }
}

/// W1, W5, G11: a call that the wallet cannot pay takes no nonce, so no message is spent and its
/// caller gets the refusal at once, also when only the storage rent since the wallet's last
/// transaction is missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w1_a_call_beyond_the_wallets_balance_takes_no_nonce() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    // The value 5, the FUEL reserve 1 and the delivery fee 1 of both messages and the callback fee 1.
    const TAKES: u128 = 10;
    // The rent of 557 bytes in a day and until the message ends (P19), a few seconds after `NOW`.
    let (day, rent) = (86_400, |seconds: u128| 557 * seconds);
    for (shell, idle, allocated) in [
        (TAKES - 1, None, false),
        (TAKES, None, true),
        (TAKES + rent(86_400 + 300) - 1, Some(day), false),
        (TAKES + rent(86_400 + 400), Some(day), true),
    ] {
        let mut read = wallet_read(shell, 0, NOW);
        if let Some(idle) = idle {
            let mut boc = STANDARD.decode(read["boc"].as_str().unwrap()).unwrap();
            boc[68..72].copy_from_slice(&557u32.to_le_bytes());
            boc[72..76].copy_from_slice(&(NOW as u32 - idle).to_le_bytes());
            read["boc"] = json!(STANDARD.encode(boc));
        }
        let wallet = linked(fixture_book(), Vec::new(), Some(read), NOW).await;
        let mut nonces = Vec::new();
        let mut allocate = |nonce| {
            nonces.push(nonce);
            false
        };
        let sent = wallet.send_allocated([9; 64], "market.order", vec![1], 5, &mut allocate);
        assert_eq!(sent.await, Sent::Refused);
        assert_eq!(nonces.len() == 1, allocated, "{shell}");
        let short = wallet.shortfall(5).await;
        assert_eq!(short.is_none(), allocated, "{shell}");
        if let Some((needed, balance)) = short {
            assert_eq!(balance, shell);
            assert!(
                needed > shell && (needed - TAKES).is_multiple_of(557),
                "{needed}"
            );
        }
    }
}

/// C0, C11: a call without `stream`. The seller program gets its body with `"stream": true` and
/// nothing else changed; the application gets one Chat Completions answer, or the terminal error
/// with the status of its certificate's code. The calls neither read nor write the chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c0_c11_a_call_without_stream_gets_one_answer_and_reaches_no_chain() {
    let disk = tempfile::tempdir().unwrap();
    let miner = SigningKey::from_bytes(&[1; 32]);
    let event = |event: Value| format!("data: {event}\n\n");
    let token =
        |text: &str| event(json!({"id":"x","choices":[{"index":0,"delta":{"content":text}}]}));
    // Request 7 breaks after its first token (T §10.6); request 8 is answered.
    let broken = refused(signed(&miner, &preimage(&deal(&miner), 5, [0; 3], 502)));
    let answers = [
        token("a") + &event(broken.clone()) + "data: [DONE]\n\n",
        token("Hel") + &token("lo") + "data: [DONE]\n\n",
    ];
    let answers = answers.map(|stream| Some(http("200 OK", &stream))).into();
    let (at, tls, mut requests) = seller_program(disk.path(), answers).await;
    let (chain, _, buyer) = resumed(disk.path(), tls, 7, &at).await;
    let body = json!({"model":"canonical","messages":[{"role":"user","content":"hi"}],
        "max_tokens":5,"session_id":"kept"});
    // C11: the test chain changes no more, so a read of it would wait for ever.
    let call = || tokio::time::timeout(Duration::from_secs(10), buyer.chat(body.clone(), None));
    match call().await.unwrap() {
        Reply::Json(502, error) => assert_eq!(error, broken),
        reply => panic!("{reply:?}"),
    }
    match call().await.unwrap() {
        Reply::Json(200, answer) => {
            assert_eq!(answer["choices"][0]["message"]["content"], "Hello")
        }
        reply => panic!("{reply:?}"),
    }
    let mut sent = body.clone();
    sent.as_object_mut().unwrap().remove("session_id");
    sent["stream"] = json!(true);
    for _ in 0..2 {
        assert_eq!(requests.recv().await.unwrap().1, sent);
    }
    assert!(chain.sent.lock().unwrap().is_empty());
}

/// C6: a deal that its seller closed is dropped, and the next call of its session starts a new
/// deal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6_a_deal_that_its_seller_closed_is_dropped_and_its_session_starts_a_new_deal() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, buyer) = resumed(disk.path(), TLS, 1, "").await;
    tokio::spawn(buyer.clone().follow());
    let closing = json!({"ends_at":NOW + 1_200,"reason":1});
    chain.push(stream(0x24), "tee.stream.closing", closing);
    let dropped = async {
        while buyer.deal("kept", "canonical").is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), dropped)
        .await
        .unwrap();
    let body = json!({"model":"canonical","messages":[],"session_id":"kept"});
    let call = {
        let buyer = buyer.clone();
        tokio::spawn(async move { buyer.chat(body, None).await })
    };
    chain.sent("market.order", 1).await;
    call.abort();
}

/// M B14, C6: one funded `reclaim` pays a failed deploy back, so the client sends exactly one
/// `reclaim`. While its outcome is unknown and the chain moves on, no second `reclaim` goes.
/// The wallet's `tee.call.failed` of its nonce, a definitive
/// native failure, lets exactly one new `reclaim` go (G11), and so does its node's answer that the
/// new one was not consumed (P19); `tee.stream.reclaimed` ends the deal's reclaim.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b14_c6_the_client_sends_one_reclaim_and_waits_for_its_native_result() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let failed = terms(
        0x63,
        &order(&offer, &Keys::fresh()),
        2 * COST + NETWORK,
        TLS,
    );
    chain.push(book, "tee.stream.deployed", deployed(&failed));
    let event = json!({"stream":hex::encode(stream(0x63)),"amount":"777"});
    chain.failed_backing(book, &failed, BACKING);
    chain.push(book, "tee.stream.failed", event.clone());
    let buyer = start(&chain, disk.path()).await;
    tokio::spawn(buyer.clone().follow());
    let fields = reclaim(&failed, &Sha256::digest("canonical"), BENCH, BACKING);
    assert_eq!(
        chain.sent("market.reclaim", 1).await,
        [(book, fields.clone(), BOOK_FEE)]
    );
    // The outcome is unknown: new blocks leave the original attempt unresolved.
    for now in 2..8 {
        chain.time(now);
        chain.read().await;
    }
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
    // W1: the double's ingress nonce of the first send is 1; it failed definitively.
    let call = json!({"to":hex::encode(book),"nonce":1,"status":1301});
    chain.push(WALLET, "tee.call.failed", call);
    assert_eq!(
        chain.sent("market.reclaim", 2).await[1],
        (book, fields, BOOK_FEE)
    );
    // The new `reclaim`'s outcome is unknown: nothing more goes, until its node answers that it
    // was not consumed (nonce 2).
    for now in 8..11 {
        chain.time(now);
        chain.read().await;
    }
    assert_eq!(chain.sent.lock().unwrap().len(), 2);
    chain.unconsumed.lock().unwrap().insert(2);
    chain.time(11);
    assert_eq!(chain.sent("market.reclaim", 3).await.len(), 3);
    for now in 12..15 {
        chain.time(now);
        chain.read().await;
    }
    chain.push(book, "tee.stream.reclaimed", event);
    chain.read().await;
    chain.time(15);
    chain.read().await;
    assert_eq!(chain.sent.lock().unwrap().len(), 3);
    assert!(buyer.reclaims.lock().unwrap().is_empty());
}

/// M B14, C6, G11: a `reclaim` the node refused did not go out, so the next round of the client
/// sends it, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b14_c6_a_refused_reclaim_goes_once_on_the_next_round() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let failed = terms(
        0x63,
        &order(&offer, &Keys::fresh()),
        2 * COST + NETWORK,
        TLS,
    );
    chain.push(book, "tee.stream.deployed", deployed(&failed));
    let event = json!({"stream":hex::encode(stream(0x63)),"amount":"1"});
    chain.failed_backing(book, &failed, BACKING);
    chain.push(book, "tee.stream.failed", event);
    chain
        .refused
        .lock()
        .unwrap()
        .insert("market.reclaim".into());
    let buyer = start(&chain, disk.path()).await;
    tokio::spawn(buyer.clone().follow());
    for now in 2..4 {
        chain.time(now);
        chain.read().await;
    }
    assert!(chain.sent.lock().unwrap().is_empty());
    chain.refused.lock().unwrap().clear();
    chain.time(4);
    let fields = reclaim(&failed, &Sha256::digest("canonical"), BENCH, BACKING);
    assert_eq!(
        chain.sent("market.reclaim", 1).await,
        [(book, fields, BOOK_FEE)]
    );
    for now in 5..8 {
        chain.time(now);
        chain.read().await;
    }
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
}

/// M B14: an actual legacy record whose payout is still in flight is not reclaimed; once that
/// payout's outcome leaves nothing pending, one `reclaim` goes to the joined Book.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b14_a_legacy_record_with_a_payout_in_flight_waits_for_its_outcome() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let failed = terms(
        0x63,
        &order(&offer, &Keys::fresh()),
        2 * COST + NETWORK,
        TLS,
    );
    chain.push(book, "tee.stream.deployed", deployed(&failed));
    let event = json!({"stream":hex::encode(stream(0x63)),"amount":"1"});
    chain.failed_backing(book, &failed, BACKING);
    chain.payout(stream(0x63), (0, BACKING as u64, 1), 1);
    chain.push(book, "tee.stream.failed", event);
    let buyer = start(&chain, disk.path()).await;
    tokio::spawn(buyer.clone().follow());
    for now in 2..5 {
        chain.time(now);
        chain.read().await;
    }
    assert!(chain.sent.lock().unwrap().is_empty());
    chain.payout(stream(0x63), (BACKING, 0, 1), 5);
    let fields = reclaim(&failed, &Sha256::digest("canonical"), BENCH, BACKING);
    assert_eq!(
        chain.sent("market.reclaim", 1).await,
        [(book, fields, BOOK_FEE)]
    );
    for now in 6..9 {
        chain.time(now);
        chain.read().await;
    }
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
}

/// C6: a restarted client reclaims no failed deploy of its wallet whose money came back already.
#[tokio::test]
async fn c6_a_restarted_client_reclaims_no_deploy_that_was_paid_back() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let failed = terms(
        0x63,
        &order(&offer, &Keys::fresh()),
        2 * COST + NETWORK,
        TLS,
    );
    chain.push(book, "tee.stream.deployed", deployed(&failed));
    let stream = json!({"stream":hex::encode(stream(0x63)),"amount":"1"});
    chain.push(book, "tee.stream.failed", stream.clone());
    chain.push(book, "tee.stream.reclaimed", stream);
    start(&chain, disk.path()).await;
    assert!(chain.sent.lock().unwrap().is_empty());
}

/// C6: the idle time of a deal runs from its last funding, invoice or refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6_the_idle_time_runs_from_the_last_funding_invoice_or_refusal() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, buyer) = resumed(disk.path(), TLS, 2, "").await;
    let deal = buyer.deal("kept", "canonical").unwrap();
    tokio::spawn(buyer.clone().follow());
    // A refusal 1000 s after the funding.
    chain.time(NOW + 1_000);
    let refusal = json!({"stream":hex::encode(stream(0x24)),"n":1,"seller_wallet":hex::encode([1; 64]),
        "status":4,"code":422,"amount":"0"});
    chain.push(book, "tee.request.closed", refusal);
    // Once the client read a second change, it has done what the first one asked for.
    for _ in 0..2 {
        chain.time(NOW + 4_599);
        chain.read().await;
    }
    assert!(!deal.closed.load(Ordering::SeqCst));
    chain.time(NOW + 4_601);
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x24));
}

/// C7, C8: a call of a session while a request of its deal still runs is the next request of that
/// deal, and no other deal is ordered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c7_c8_a_call_while_a_request_of_its_session_runs_is_the_next_request_of_the_deal() {
    let disk = tempfile::tempdir().unwrap();
    let (at, tls, mut requests) = seller_program(disk.path(), vec![None, None]).await;
    let (chain, _, buyer) = resumed(disk.path(), tls, 1, &at).await;
    let call = || {
        let body = json!({"model":"canonical","messages":[],"session_id":"kept"});
        let buyer = buyer.clone();
        tokio::spawn(async move { buyer.chat(body, None).await })
    };
    let first = call();
    assert_eq!(requests.recv().await.unwrap().0, 1);
    let second = call();
    let next = tokio::time::timeout(Duration::from_secs(10), requests.recv()).await;
    assert_eq!(next.expect("the second request").unwrap().0, 2);
    assert!(chain.sent.lock().unwrap().is_empty());
    first.abort();
    second.abort();
}

/// C1, C2: an offer whose TLS hash is not the one of the seller's latest registration has no
/// valid W3 and is never ordered (a deal with another TLS hash than its offer is closed by C2,
/// see `c2_a_deal_that_fails_its_check_or_its_deploy_is_closed_or_reclaimed_and_never_used`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_an_offer_without_a_valid_w3_is_never_ordered() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, mut offer) = chain();
    // The offer that the buyer reads, with its original `sell`, has another TLS hash than the
    // seller's latest registration and the deal.
    offer.tls_spki_sha256 = [0x99; 32];
    store(&chain, &book, &offer);
    let buyer = start(&chain, disk.path()).await;
    // C1: without a valid W3 for its keys the current offer is no candidate, so nothing is
    // ordered and no deal with another TLS hash than the registration's can arise.
    let view = buyer.view.lock().unwrap().clone();
    assert!(buyer.candidates(&view, "canonical").is_empty());
    let body = json!({"model":"canonical","messages":[],"session_id":"tls"});
    assert!(matches!(buyer.chat(body, None).await, Reply::Nothing));
    assert!(chain
        .sent
        .lock()
        .unwrap()
        .iter()
        .all(|m| m.0 != "market.order"));
}

/// C2, C6: a restarted client uses no deal of its disk without the endpoint of its handover; no
/// call waits for that deal any more, so it is closed in the background.
#[tokio::test]
async fn c2_c6_a_restarted_client_closes_a_deal_of_its_disk_without_its_endpoint() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let kept = Kept {
        keys: Keys::fresh(),
        model: "canonical".into(),
        session: "kept".into(),
        stream: Some(stream(0x61)),
        next: 1,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk.path());
    let deal = terms(0x61, &order(&offer, &kept.keys), 2 * COST + NETWORK, TLS);
    chain.push(book, "tee.stream.deployed", deployed(&deal));
    let buyer = start(&chain, disk.path()).await;
    assert!(buyer.deal("kept", "canonical").is_none());
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x61));
}

/// B4, M G12: the approved order bodies name the provider by the length prefix 32 and the
/// endpoint's digest.
#[test]
fn b4_order_body_matches_the_approved_provider_vectors() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../tests/e2e/market-offer-abi-vectors.json"
    ))
    .unwrap();
    let common = &fixture["common_inputs"];
    let mut keys = Keys::fresh();
    keys.box_public = field(common, "buyer_box_pubkey_hex").try_into().unwrap();
    let mut offer = offer(1, 0, 0);
    offer.seller_wallet = field(common, "seller_wallet_hex").try_into().unwrap();
    offer.prices = serde_json::from_value(common["prices"].clone()).unwrap();
    offer.context_length = common["context_length"].as_u64().unwrap() as u32;
    for vector in fixture["vectors"].as_array().unwrap() {
        if vector["method"] != "market.order" || vector["expected_abi_result"] != "valid" {
            continue;
        }
        offer.provider = vector["provider"].as_str().unwrap().into();
        let fields = order(&offer, &keys);
        let mut expected = field(vector, "body_hex");
        assert_eq!(
            hex::encode(&expected[4 + 64 + 4..4 + 64 + 4 + 32]),
            vector["provider_digest_hex"].as_str().unwrap()
        );
        assert_eq!(digest(&offer.provider).as_slice(), &expected[72..104]);
        let buyer_offset = 4 + 64 + 4 + 32;
        // The vector supplies a public key only. Compare with the fresh test key at its wire offset.
        expected[buyer_offset..buyer_offset + 32]
            .copy_from_slice(&keys.sign.verifying_key().to_bytes());
        assert_eq!(
            [&(fields.len() as u32).to_le_bytes()[..], &fields].concat(),
            expected
        );
    }
}

#[tokio::test]
async fn c4_a_move_keeps_the_other_provider_of_the_same_wallet() {
    let first = offer(1, 2_000_000, 4096);
    let mut second = first.clone();
    second.provider = OTHER.into();
    let reached = call(
        vec![&first, &second],
        |left| left.first().copied(),
        |offer| {
            std::future::ready((
                offer.provider.clone(),
                (offer.provider == BENCH).then_some(Next::Move),
            ))
        },
    )
    .await;
    assert_eq!(reached, Some((OTHER.into(), None)));
}

#[test]
fn b14_reclaim_body_matches_the_approved_provider_vectors() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../tests/e2e/market-offer-abi-vectors.json"
    ))
    .unwrap();
    let common = &fixture["common_inputs"];
    let book = field(common, "book_address_hex").try_into().unwrap();
    let model = field(common, "model_hash_hex");
    for vector in fixture["vectors"].as_array().unwrap() {
        if vector["method"] != "market.reclaim" || vector["expected_abi_result"] != "valid" {
            continue;
        }
        let mut event = field(vector, "expected_stream_account_id_hex");
        for name in [
            "seller_wallet_hex",
            "buyer_wallet_hex",
            "buyer_pubkey_hex",
            "buyer_box_pubkey_hex",
            "miner_pubkey_hex",
            "tls_spki_sha256_hex",
        ] {
            event.extend(field(common, name));
        }
        for price in common["prices"].as_array().unwrap() {
            event.extend(price.as_u64().unwrap().to_be_bytes());
        }
        for name in [
            "context_length",
            "closing_s",
            "stream_idle_s",
            "commission_bp",
        ] {
            event.extend(common[name].as_u64().unwrap().to_be_bytes());
        }
        let counter = u64::from_le_bytes(field(common, "counter_le_hex").try_into().unwrap());
        let money = u128::from_le_bytes(field(common, "deal_money_le_hex").try_into().unwrap());
        event.extend(counter.to_be_bytes());
        event.extend(money.to_be_bytes());
        // M G12: the deploy event carries the endpoint's digest, `reclaim` the endpoint.
        let id = vector["provider"].as_str().unwrap();
        event.push(32);
        event.extend(digest(id));
        let terms = decode_terms(book, &json!({"terms":hex::encode(&event)})).unwrap();
        assert_eq!(
            &terms[..64],
            field(vector, "expected_stream_address_hex").as_slice()
        );
        let backing =
            u128::from_le_bytes(field(common, "handover_backing_le_hex").try_into().unwrap());
        use tee_market_api::Encode;

        let body = ReclaimArgs::from_bytes(&reclaim(&terms, &model, id, backing))
            .unwrap()
            .to_bytes();
        assert_eq!(
            [&(body.len() as u32).to_le_bytes()[..], &body].concat(),
            field(vector, "body_hex")
        );
        event[368] = 33;
        assert!(decode_terms(book, &json!({"terms":hex::encode(&event)})).is_none());
        event[368] = 32;
        event.pop();
        assert!(decode_terms(book, &json!({"terms":hex::encode(event)})).is_none());
    }
}

fn add_offer(chain: &Double, book: &[u8; 64]) -> Offer {
    let other = offer_for(book, 1, OTHER, 2_000_000, 4096);
    store(chain, book, &other);
    other
}

#[tokio::test]
async fn c1_two_providers_of_one_wallet_have_independent_history_and_deletion() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, bench) = chain();
    let other = add_offer(&chain, &book);
    chain.time(NOW - 2000);
    for (account, offer) in [(1, &bench), (2, &other)] {
        let fields = order(offer, &Keys::fresh());
        chain.push(
            book,
            "tee.stream.deployed",
            deployed(&terms(account, &fields, 1, TLS)),
        );
    }
    chain.time(NOW);
    let closed = |account: u8, n: u64, status: u8, code: u16, first_token_ms: u32| {
        json!({"stream":hex::encode(stream(account)),"n":n,"seller_wallet":hex::encode([1;64]),
            "status":status,"code":code,"output":100,"generation_ms":1000,"first_token_ms":first_token_ms})
    };
    chain.push(book, "tee.request.closed", closed(1, 1, 1, 200, 30));
    chain.push(book, "tee.request.closed", closed(2, 1, 1, 200, 15));
    let buyer = start(&chain, disk.path()).await;
    let history = |view: &View| buyer.history(view, book, &offers_by_stream(view, book));
    let before = buyer.view.lock().unwrap().clone();
    assert_eq!(history(&before)[&bench.id()], [false]);
    assert_eq!(history(&before)[&other.id()], [false]);
    assert_eq!(buyer.candidates(&before, "canonical").len(), 2);
    chain.push(book, "tee.request.closed", closed(1, 2, 4, 502, 0));
    let after = buyer.read().await;
    let results = history(&after);
    assert_eq!(results[&bench.id()], [false, true]);
    assert_eq!(results[&other.id()], [false]);
    let medians = buyer.medians(&after, book, Sort::Latency, &offers_by_stream(&after, book));
    assert!(compare(&medians[&bench.id()], &fraction(30, 1)).is_eq());
    assert!(compare(&medians[&other.id()], &fraction(15, 1)).is_eq());
    let tuning = after.value(PARAMS, "tuning");
    let chosen = choose(
        &[&bench, &other],
        &results,
        tuning,
        None,
        &BTreeMap::new(),
        || 0.1,
    )
    .unwrap();
    assert_eq!(chosen.provider, other.provider);
    chain.push(
        book,
        "tee.offer.deleted",
        json!({"seller_wallet":hex::encode(bench.seller_wallet),
        "provider":hex::encode(digest(&bench.provider)),"signed_at":bench.signed_at}),
    );
    let after = buyer.read().await;
    let offers = buyer.candidates(&after, "canonical");
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].provider, other.provider);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c4_a_failed_open_deal_moves_to_the_other_provider_of_its_wallet() {
    let disk = tempfile::tempdir().unwrap();
    let unavailable = Some(http("503 Service Unavailable", &own("not_ready")));
    let (at, tls, _requests) = seller_program(disk.path(), vec![unavailable]).await;
    let (chain, book, buyer) = resumed(disk.path(), tls, 1, &at).await;
    let other = add_offer(&chain, &book);
    buyer.read().await;
    let body = json!({"model":"canonical","messages":[],"session_id":"kept"});
    let call = {
        let buyer = buyer.clone();
        tokio::spawn(async move { buyer.chat(body, None).await })
    };
    let (to, fields, _) = chain.sent("market.order", 1).await.remove(0);
    assert_eq!(to, book);
    assert_eq!(&fields[..64], &other.seller_wallet);
    // M G12: the order names the endpoint by its digest.
    assert_eq!(&fields[64..68], &32u32.to_le_bytes());
    assert_eq!(&fields[68..100], &digest(&other.provider));
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x24));
    call.abort();
}

/// C1: the origin of an endpoint is its parsed exact host and port, never a prefix or suffix.
#[test]
fn c1_an_origin_is_the_exact_host_and_port_of_a_canonical_endpoint() {
    assert_eq!(tee_buyer::origin(BENCH), Some("https://bench.example"));
    assert_eq!(
        tee_buyer::origin("https://bench.example"),
        Some("https://bench.example")
    );
    assert_eq!(
        tee_buyer::origin("https://bench.example:8443/v1"),
        Some("https://bench.example:8443")
    );
    for other in [
        "https://bench.example.evil.test/v1",
        "https://evil-bench.example/v1",
        "https://api.bench.example/v1",
    ] {
        assert_ne!(
            tee_buyer::origin(other),
            tee_buyer::origin(BENCH),
            "{other}"
        );
    }
    for spelling in [
        "https://bench.example:443/v1",
        "https://Bench.example/v1",
        "http://bench.example/v1",
        "https://bench.example/v1/",
        "https://user@bench.example/v1",
    ] {
        assert_eq!(tee_buyer::origin(spelling), None, "{spelling}");
    }
}

/// C1: the buyer's own filter of endpoints by origin, price and context comes before the choice:
/// a zero-price offer of another origin is not taken, the only admitted offer is taken although
/// all its requests failed, since excluded offers are not compared with it, and once its order is
/// refused no excluded offer is ordered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_the_buyers_filter_precedes_every_choice_and_never_falls_back() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, admitted) = chain();
    let suffixed = "https://bench.example.evil.test/v1";
    let mut free = offer_for(&book, 2, suffixed, 0, 4096);
    free.prices = [0; 3];
    let key = SigningKey::from_bytes(&[2; 32]);
    free.offer_sig = sign(&key, &v3_preimage(&book, &free));
    let dear = offer_in(&book, 3, 5_000_000, 4096);
    let short = offer_in(&book, 4, 2_000_000, 1024);
    for offer in [&free, &dear, &short] {
        store(&chain, &book, offer);
    }
    // History: every request of the admitted offer failed, none of the free one.
    chain.time(NOW - 100);
    for (account, offer) in [(1, &admitted), (2, &free)] {
        let fields = order(offer, &Keys::fresh());
        chain.push(
            book,
            "tee.stream.deployed",
            deployed(&terms(account, &fields, 1, TLS)),
        );
    }
    chain.time(NOW);
    for (account, status) in [(1, 5), (2, 1)] {
        for n in 1..=10 {
            let closed = json!({"stream":hex::encode(stream(account)),"n":n,
                "seller_wallet":hex::encode([account; 64]),"status":status,"code":200,
                "output":100,"generation_ms":1000,"first_token_ms":30});
            chain.push(book, "tee.request.closed", closed);
        }
    }
    let buyer = start(&chain, disk.path()).await;
    let view = buyer.view.lock().unwrap().clone();
    assert_eq!(buyer.candidates(&view, "canonical").len(), 4);
    // The history of an offer that is not a candidate does not count: next to the dear offer,
    // which has none, the admitted offer is not paused. Without the filter the free one is taken.
    let history = buyer.history(&view, book, &offers_by_stream(&view, book));
    let tuning = view.value(PARAMS, "tuning");
    let none = BTreeMap::new();
    let pick = |offers: &[&Offer]| {
        choose(offers, &history, tuning, None, &none, || 0.5).map(|o| o.seller_wallet[0])
    };
    assert_eq!(pick(&[&admitted, &dear]), Some(1));
    assert_eq!(pick(&[&admitted, &free, &dear, &short]), Some(2));
    let allow: Allow = Arc::new(|_, offer, _| {
        tee_buyer::origin(&offer.provider) == Some("https://bench.example")
            && offer.prices[2] <= 4_000_000
            && offer.context_length >= 4096
    });
    *buyer.allow.lock().unwrap() = Some(allow);
    let body = json!({"model":"canonical","messages":[],"session_id":"filtered"});
    let caller = buyer.clone();
    let call = tokio::spawn(async move { caller.chat(body, None).await });
    let (to, fields, _) = chain.sent("market.order", 1).await.remove(0);
    assert_eq!((to, &fields[..64]), (book, &admitted.seller_wallet[..]));
    let nonce = chain.sent.lock().unwrap().len() as u64;
    let failed = json!({"to":hex::encode(book),"nonce":nonce,"status":1301});
    chain.push(WALLET, "tee.call.failed", failed);
    assert!(matches!(call.await.unwrap(), Reply::Nothing));
    assert_eq!(chain.sent("market.order", 1).await.len(), 1);
}

/// Extensions X7.1: the buyer wallet with reserved ingress nonces over `chain`, whose book state
/// retains `installed`.
struct CoveredWallet {
    chain: Arc<Double>,
    installed: Mutex<Vec<tee_market_api::book::RetainedBookRecord>>,
    at: Mutex<Vec<(String, u64)>>,
}

const RESERVED: u64 = 100;
const COVER_FUEL: u128 = 9;
const ORDER: [u8; 64] = [0x0d; 64];

#[async_trait]
impl Wallet for CoveredWallet {
    async fn account_data(&self, _account: [u8; 64]) -> Option<Vec<u8>> {
        Some(book_state(self.installed.lock().unwrap().clone()))
    }
    async fn deploy(&self) {}
    async fn send(&self, to: [u8; 64], method: &str, fields: Vec<u8>, value: u128) -> Sent {
        self.chain.send(to, method, fields, value).await
    }
    async fn balance(&self, account: [u8; 64]) -> Option<u128> {
        self.chain.balance(account).await
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        self.chain.events().await
    }
    async fn reserve(&self, count: u64) -> Option<(u64, u128)> {
        assert_eq!(count, 2);
        Some((RESERVED, COVER_FUEL))
    }
    async fn send_at(
        &self,
        nonce: u64,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
    ) -> bool {
        self.at.lock().unwrap().push((method.to_owned(), nonce));
        self.chain.send(to, method, fields, value).await;
        true
    }
}

/// The lease's cover: it records each purchase and authorizes it.
#[derive(Default)]
struct TestCover(Mutex<Vec<sandbox_records::Purchase>>);

impl tee_buyer::Cover for TestCover {
    fn authorize(&self, purchase: &sandbox_records::Purchase) -> Option<([u8; 64], Vec<u8>)> {
        self.0.lock().unwrap().push(purchase.clone());
        Some((ORDER, b"authorize".to_vec()))
    }
}

/// Extensions X7.1: a covered order first sends `sandbox.authorize_order` to the Order at the
/// first reserved nonce, then the retained signed B4, with the covered suffix of its id and the
/// second nonce, only once the book's account view shows the installed authorization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn x7_1_a_covered_order_goes_only_after_its_authorization_is_installed() {
    use tee_market_api::book::RetainedBookRecord;
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, _) = chain();
    let wallet = Arc::new(CoveredWallet {
        chain: chain.clone(),
        installed: Mutex::default(),
        at: Mutex::default(),
    });
    let buyer = start_with(wallet.clone(), disk.path()).await;
    let cover = Arc::new(TestCover::default());
    *buyer.cover.lock().unwrap() = Some(cover.clone());
    let body = json!({"model":"canonical","messages":[],"session_id":"covered"});
    let caller = buyer.clone();
    let call = tokio::spawn(async move { caller.chat(body, None).await });
    let authorize = chain.sent("sandbox.authorize_order", 1).await.remove(0);
    assert_eq!(authorize, (ORDER, b"authorize".to_vec(), 0));
    let purchase = cover.0.lock().unwrap()[0].clone();
    assert_eq!(
        (
            purchase.buyer_wallet,
            purchase.nonce,
            purchase.book,
            purchase.method,
            purchase.fuel_fee_shells
        ),
        (
            WALLET,
            RESERVED + 1,
            book,
            method_id("market.order"),
            COVER_FUEL
        )
    );
    // Nothing installed yet: no B4 after another chain read.
    chain.time(NOW + 1);
    chain.read().await;
    chain.time(NOW + 2);
    chain.read().await;
    assert!(chain
        .sent
        .lock()
        .unwrap()
        .iter()
        .all(|m| m.0 != "market.order"));
    let key: [u8; 32] = Sha256::new()
        .chain_update(WALLET)
        .chain_update(purchase.authorization_id)
        .finalize()
        .into();
    *wallet.installed.lock().unwrap() = vec![
        RetainedBookRecord::ReferralPurchase {
            binding: Sha256::new()
                .chain_update(key)
                .chain_update(sandbox_records::Record::sha256(&purchase))
                .finalize()
                .into(),
            lease: [0x0d; 32],
            ends_at: NOW + 3_600,
            consumed: false,
        },
        RetainedBookRecord::ReferralAuthorization {
            key,
            beneficiary: [0x0e; 32],
            ends_at: NOW + 3_600,
        },
    ];
    chain.time(NOW + 3);
    let (to, fields, value) = chain.sent("market.order", 1).await.remove(0);
    assert_eq!(to, book);
    // The exact committed B4: its covered suffix, its body and its value.
    let suffix = [
        &[1, 2][..],
        &purchase.authorization_id,
        &(RESERVED + 1).to_le_bytes(),
    ]
    .concat();
    assert!(fields.ends_with(&suffix));
    let abi = [&(fields.len() as u32).to_le_bytes()[..], &fields].concat();
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&abi)), purchase.body_sha256);
    let mut amounts = 1u32.to_le_bytes().to_vec();
    amounts.extend(tee_market_api::SHELL_CURRENCY_ID.to_le_bytes());
    amounts.extend(value.to_le_bytes());
    assert_eq!(purchase.value, amounts);
    assert_eq!(
        *wallet.at.lock().unwrap(),
        [
            ("sandbox.authorize_order".to_owned(), RESERVED),
            ("market.order".to_owned(), RESERVED + 1)
        ]
    );
    call.abort();
}

/// X11.1, Extensions B5: an extended S1 deploy is the buyer's deal once the Book's retained exact
/// S1 bytes of its counter open the published `init_data_hash`; here its TLS hash is not the
/// registration's, so the opened deal is closed like any ordinary one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn x11_1_an_extended_deploy_is_opened_from_the_retained_s1() {
    use tee_market_api::{Address, Prices, Protected, Seller, StreamTerms};
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let wallet = Arc::new(CoveredWallet {
        chain: chain.clone(),
        installed: Mutex::default(),
        at: Mutex::default(),
    });
    let buyer = start_with(wallet.clone(), disk.path()).await;
    tokio::spawn(buyer.clone().follow());
    let body = json!({"model":"canonical","messages":[],"session_id":"extended"});
    let caller = buyer.clone();
    let first = tokio::spawn(async move { caller.chat(body, None).await });
    let (_, fields, value) = chain.sent("market.order", 1).await.remove(0);
    let at = order_keys_start(&fields);
    let number =
        |n: usize| u64::from_le_bytes(fields[at + 64 + n..at + 72 + n].try_into().unwrap());
    let s1 = StreamTerms {
        model_hash: Sha256::digest("canonical").into(),
        buyer_wallet: Address(WALLET),
        buyer_pubkey: fields[at..at + 32].try_into().unwrap(),
        buyer_box_pubkey: fields[at + 32..at + 64].try_into().unwrap(),
        seller: Seller {
            wallet: Address(fields[..64].try_into().unwrap()),
            miner_pubkey: SigningKey::from_bytes(&[fields[0]; 32])
                .verifying_key()
                .to_bytes(),
            tls_spki_sha256: [0x99; 32],
            prices: Prices {
                input: number(0),
                cached: number(8),
                output: number(16),
            },
            context_length: u32::from_le_bytes(fields[at + 88..at + 92].try_into().unwrap()),
            provider: offer.provider.as_bytes().to_vec(),
        },
        closing_s: 1200,
        stream_idle_s: 3600,
        commission_bp: 50,
        deal_money: value,
        handover_backing: 0,
        protected: Some(Protected {
            tee_profile_sha256: [1; 32],
            offer_evidence_sha256: [2; 32],
        }),
        covered: None,
    };
    let init = tee_market_api::k1::stream_init(&s1);
    let extended = |hash: &[u8]| {
        json!({"counter":1,"init_data_hash":hex::encode(hash),"mask":1,
            "stream":hex::encode(stream(0x51))})
    };
    *wallet.installed.lock().unwrap() =
        tee_market_api::book::stream_init_records(stream(0x51)[32..].try_into().unwrap(), 1, &init);
    // Another digest opens nothing; the exact one opens the deal.
    chain.push(book, "tee.stream.extended", extended(&[0; 32]));
    chain.time(NOW + 1);
    chain.read().await;
    assert!(chain
        .sent
        .lock()
        .unwrap()
        .iter()
        .all(|m| m.0 != "stream.close"));
    chain.push(
        book,
        "tee.stream.extended",
        extended(&tee_market_api::blake3::hash(&init)),
    );
    assert!(matches!(first.await.unwrap(), Reply::Nothing));
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x51));
}

/// B14, X11.1: after restart the fixed Book receives the exact failed S1 opening.
#[tokio::test]
async fn b14_a_failed_extended_deploy_is_reclaimed_with_its_original_s1() {
    use tee_market_api::{book::RetainedBookRecord, Decode, Encode, Protected, ReclaimArgs};

    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let address = stream(0x63);
    let compact = terms(0x63, &order(&offer, &Keys::fresh()), 777, TLS);
    let mut original = ReclaimArgs::from_bytes(&reclaim(
        &compact,
        &Sha256::digest("canonical"),
        BENCH,
        BACKING,
    ))
    .unwrap();
    original.terms.protected = Some(Protected {
        tee_profile_sha256: [1; 32],
        offer_evidence_sha256: [2; 32],
    });
    let init = tee_market_api::k1::stream_init(&original.terms);
    let account = address[32..].try_into().unwrap();
    let mut retained = tee_market_api::book::stream_init_records(account, original.counter, &init);
    retained.push(RetainedBookRecord::FailedBacking {
        account,
        handover_backing: BACKING,
    });
    let wallet = Arc::new(CoveredWallet {
        chain: chain.clone(),
        installed: Mutex::new(retained),
        at: Mutex::default(),
    });
    chain.push(
        book,
        "tee.stream.extended",
        json!({"counter":original.counter,"init_data_hash":hex::encode(tee_market_api::blake3::hash(&init)),
            "mask":1,"stream":hex::encode(address)}),
    );
    chain.push(
        book,
        "tee.stream.failed",
        json!({"stream":hex::encode(address),"amount":"777"}),
    );
    let _buyer = start_with(wallet, disk.path()).await;
    assert_eq!(
        *chain.sent.lock().unwrap(),
        [("market.reclaim".into(), book, original.to_bytes(), BOOK_FEE)]
    );
}

/// B5, B14 and C6. The ordinary deploy event and a backing record still need the exact S1 opening.
#[tokio::test]
async fn b14_an_ordinary_reclaim_waits_for_the_retained_s1() {
    use tee_market_api::{book::RetainedBookRecord, Decode, Encode, ReclaimArgs};

    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let address = stream(0x63);
    let compact = terms(0x63, &order(&offer, &Keys::fresh()), 777, TLS);
    let account = address[32..].try_into().unwrap();
    let wallet = Arc::new(CoveredWallet {
        chain: chain.clone(),
        installed: Mutex::new(vec![RetainedBookRecord::FailedBacking {
            account,
            handover_backing: BACKING,
        }]),
        at: Mutex::default(),
    });
    chain.push(book, "tee.stream.deployed", deployed(&compact));
    chain.push(
        book,
        "tee.stream.failed",
        json!({"stream":hex::encode(address),"amount":"777"}),
    );
    let buyer = start_with(wallet.clone(), disk.path()).await;
    assert!(chain.sent.lock().unwrap().is_empty());

    let original = ReclaimArgs::from_bytes(&reclaim(
        &compact,
        &Sha256::digest("canonical"),
        BENCH,
        BACKING,
    ))
    .unwrap();
    let mut mismatched = original.terms.clone();
    mismatched.buyer_box_pubkey = [0x81; 32];
    let parts = |s1| {
        tee_market_api::book::stream_init_records(
            account,
            original.counter,
            &tee_market_api::k1::stream_init(s1),
        )
    };
    wallet.installed.lock().unwrap().extend(parts(&mismatched));
    let view = buyer.view.lock().unwrap().clone();
    buyer.reclaim(&view, book, &compact).await;
    assert!(chain.sent.lock().unwrap().is_empty());

    wallet.installed.lock().unwrap().truncate(1);
    wallet
        .installed
        .lock()
        .unwrap()
        .extend(parts(&original.terms));
    buyer.reclaim(&view, book, &compact).await;
    buyer.reclaim(&view, book, &compact).await;
    assert_eq!(
        *chain.sent.lock().unwrap(),
        [("market.reclaim".into(), book, original.to_bytes(), BOOK_FEE)]
    );
}

/// X11.1. The finalized event's extension mask agrees with the retained S1.
#[test]
fn x11_1_the_extended_event_requires_the_exact_s1_mask() {
    use tee_market_api::{Address, CoveredTerms, Decode, Protected, ReclaimArgs};

    let (_, book, offer) = chain();
    let address = stream(0x63);
    let compact = terms(0x63, &order(&offer, &Keys::fresh()), 777, TLS);
    let original = ReclaimArgs::from_bytes(&reclaim(
        &compact,
        &Sha256::digest("canonical"),
        BENCH,
        BACKING,
    ))
    .unwrap();
    for mask in [1, 2, 3] {
        let mut s1 = original.terms.clone();
        s1.protected = (mask & 1 != 0).then_some(Protected {
            tee_profile_sha256: [1; 32],
            offer_evidence_sha256: [2; 32],
        });
        s1.covered = (mask & 2 != 0).then_some(CoveredTerms {
            lease: Address([0x83; 64]),
            beneficiary: Address([0x84; 64]),
            authorization_id: [0x85; 32],
            referral_bp: 50,
            lease_ends_at: NOW + 100,
        });
        let init = tee_market_api::k1::stream_init(&s1);
        let mut event = json!({"counter":original.counter,"init_data_hash":hex::encode(tee_market_api::blake3::hash(&init)),
            "mask":mask,"stream":hex::encode(address)});
        assert_eq!(extended_terms(book, &event, &init), Some(compact.clone()));
        for invalid in [0, (mask % 3) + 1, mask | 4] {
            event["mask"] = json!(invalid);
            assert!(
                extended_terms(book, &event, &init).is_none(),
                "mask {invalid}"
            );
        }
    }
}

/// C9 for the buyer SDK's purchases: the shutdown of a client, which dropping it is too, closes
/// and orders nothing,
/// and a client started again on the same disk resumes each purchased session with its keys,
/// request number and purchase mode. Only a manually funded session takes an explicit `next`,
/// of exactly its amount and the Book's tariff.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c9_the_sdk_resumes_each_purchase_with_its_mode_after_a_restart() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    // (account, session, (direct selection, manual funding))
    let purchases = [
        (0x71, "da", (true, false)),
        (0x72, "am", (false, true)),
        (0x73, "dm", (true, true)),
        (0x74, "aa", (false, false)),
    ];
    let value = 2 * COST + NETWORK;
    for (account, session, purchase) in purchases {
        let kept = Kept {
            keys: Keys::fresh(),
            model: "canonical".into(),
            session: session.into(),
            stream: Some(stream(account)),
            next: 2,
            purchase: Some(purchase),
            exposure: Default::default(),
            topped: None,
        };
        kept.write(disk.path());
        let deal = terms(account, &order(&offer, &kept.keys), value, TLS);
        chain.push(book, "tee.stream.deployed", deployed(&deal));
        let funded = json!({"amount":(value - 11).to_string()});
        chain.push(stream(account), "tee.stream.funded", funded);
        hand_over(&chain, &kept.keys, stream(account));
    }
    let setup = || sdk::Setup {
        address: WALLET,
        parameters: PARAMS,
        packages: k1::PackageIds::Legacy([7; 320]),
        gosh: [8; 32],
        fees: Fees {
            rent_per_day: 86_400,
            payout: 3,
            invoice_report: 0,
            work: 4,
            deploy: 11,
        },
        disk: disk.path().into(),
    };
    let first = sdk::Client::start(chain.clone(), setup()).await;
    for (_, session, _) in purchases {
        assert!(first.session(session, "canonical").is_some());
    }
    first.shutdown();
    chain.time(NOW);
    let client = Arc::new(sdk::Client::start(chain.clone(), setup()).await);
    for (account, session, purchase) in purchases {
        assert!(client.session(session, "canonical").is_some(), "{session}");
        let deal = client.buyer().deal(session, "canonical").unwrap();
        assert_eq!((deal.deal.stream, deal.next()), (stream(account), 2));
        assert_eq!(deal.kept.lock().unwrap().purchase, Some(purchase));
    }
    let sent = |method: &str| {
        let sent = chain.sent.lock().unwrap();
        sent.iter().filter(|sent| sent.0 == method).count()
    };
    assert_eq!((sent("stream.close"), sent("market.order")), (0, 0));
    let mut nexts = 0;
    for (account, session, (_, manual)) in purchases {
        let handle = client.session(session, "canonical").unwrap();
        if !manual {
            let refused = client.fund(&handle, 77).await;
            assert_eq!(refused, Err(sdk::Error::Invalid), "{session}");
            continue;
        }
        let funding = {
            let client = client.clone();
            tokio::spawn(async move { client.fund(&handle, 77).await })
        };
        nexts += 1;
        // `fund` waits for a newer view of the chain than the one it started from.
        let read = async {
            while sent("market.next") < nexts {
                chain.time(NOW);
                chain.read().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .expect("market.next");
        let sent = chain.sent("market.next", nexts).await;
        // The cancelled call still writes its deal file: wait for its end, as `disk` goes next.
        funding.abort();
        let _ = funding.await;
        let next = (book, stream(account).to_vec(), 77 + BOOK_FEE);
        assert!(sent.contains(&next), "{session}");
    }
    assert_eq!((sent("stream.close"), sent("market.order")), (0, 0));
}

/// C10, G8, P14 for the buyer SDK: a request of a manually funded deal whose free money does not
/// cover it gets the seller program's `402 not_covered`, with the reference of that request, and
/// nothing funds the deal: neither the call nor the background sends a `next` or an order. An
/// automatically funded deal with the same balance gets its background `next`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c10_an_uncovered_request_of_a_manual_deal_is_refused_and_not_funded() {
    for (session, purchase) in [
        ("am", (false, true)),
        ("dm", (true, true)),
        ("aa", (false, false)),
    ] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, book, offer) = chain();
        let not_covered = http("402 Payment Required", &own("not_covered"));
        let (at, tls, mut requests) = seller_program(disk.path(), vec![Some(not_covered)]).await;
        let kept = Kept {
            keys: Keys::fresh(),
            model: "canonical".into(),
            session: session.into(),
            stream: Some(stream(0x75)),
            next: 3,
            purchase: Some(purchase),
            exposure: Default::default(),
            topped: None,
        };
        kept.write(disk.path());
        let value = 2 * COST + NETWORK;
        let deal = terms(0x75, &order(&offer, &kept.keys), value, tls);
        chain.push(book, "tee.stream.deployed", deployed(&deal));
        let funded = json!({"amount":(value - 11).to_string()});
        chain.push(stream(0x75), "tee.stream.funded", funded);
        hand_over(&chain, &kept.keys, stream(0x75));
        // X1: the Stream's actual balance covers no request.
        chain.balances.lock().unwrap().insert(stream(0x75), 1);
        let setup = sdk::Setup {
            address: WALLET,
            parameters: PARAMS,
            packages: k1::PackageIds::Legacy([7; 320]),
            gosh: [8; 32],
            fees: Fees {
                rent_per_day: 86_400,
                payout: 3,
                invoice_report: 0,
                work: 4,
                deploy: 11,
            },
            disk: disk.path().into(),
        };
        let client = sdk::Client::start(chain.clone(), setup).await;
        // The test seller program's address; the background reads no handover before the call.
        let deal = client.buyer().deal(session, "canonical").unwrap();
        *deal.at.lock().unwrap() = at;
        let handle = client.session(session, "canonical").unwrap();
        let body = json!({"model":"canonical","messages":[]});
        let call = client.chat(body, Some(&handle));
        let answer = tokio::time::timeout(Duration::from_secs(10), call).await;
        match answer.expect("an answer") {
            Ok((request, sdk::Answer::Json(402, error))) => {
                assert_eq!(error["error"]["code"], "not_covered", "{session}");
                let sent = sdk::Request {
                    stream: stream(0x75),
                    n: 3,
                };
                assert_eq!(request, sent, "{session}");
            }
            Ok(_) => panic!("{session}: not the seller program's 402"),
            Err(error) => panic!("{session}: {error:?}"),
        }
        assert_eq!(requests.recv().await.unwrap().0, 3, "{session}");
        let sent = |method: &str| {
            let sent = chain.sent.lock().unwrap();
            sent.iter().filter(|sent| sent.0 == method).count()
        };
        // C10: the background reads the chain again; only the automatic funding sends a `next`.
        let (_, manual) = purchase;
        for _ in 0..3 {
            chain.time(NOW);
            chain.read().await;
        }
        if !manual {
            chain.sent("market.next", 1).await;
        }
        let expected = (usize::from(!manual), 0);
        assert_eq!(
            (sent("market.next"), sent("market.order")),
            expected,
            "{session}"
        );
    }
}

/// C1 step 6: medians are compared exactly. Seller 1's speeds 200 and 2000/12 and seller 2's
/// 22000/120 have the same median 550/3, so the sort draws between them, both ways; one unit
/// more output for seller 2 orders it first without a draw.
#[test]
fn c1_equal_exact_speed_medians_are_a_tie() {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    let speed = |output: u128, ms: u128| fraction(1000 * output, ms);
    let first = median([speed(2, 10), speed(2, 12)].into_iter()).unwrap();
    let tied = median([speed(22, 120)].into_iter()).unwrap();
    let faster = median([speed(23, 120)].into_iter()).unwrap();
    assert!(compare(&first, &tied).is_eq());
    let (one, two) = (offer(1, 2_000_000, 100), offer(2, 2_000_000, 100));
    let pick = |second: &Fraction, draws: &[f64]| {
        let medians = [
            (([1; 64], digest(BENCH)), first.clone()),
            (([2; 64], digest(BENCH)), second.clone()),
        ]
        .into_iter()
        .collect();
        let mut draws = draws.iter().copied();
        let chosen = choose(
            &[&one, &two],
            &BTreeMap::new(),
            &tuning,
            Some(Sort::Speed),
            &medians,
            || draws.next().unwrap(),
        );
        chosen.map(|o| o.seller_wallet[0])
    };
    // The pause's draw, with no recovery, then the tie's draw.
    assert_eq!(pick(&tied, &[0.05, 0.0]), Some(1));
    assert_eq!(pick(&tied, &[0.05, 0.99]), Some(2));
    assert_eq!(pick(&faster, &[0.05]), Some(2));
}

/// C1 step 3: with `ratio_percent` 100 and `margin_points` 0 the bounds are inclusive, so two
/// sellers each at 5 failures of 10 requests pause each other; with every candidate paused, all
/// are used and a seller is still chosen.
#[test]
fn c1_when_every_candidate_is_paused_all_are_used() {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":100,
        "margin_points":0},"recovery_share_percent":5});
    let (one, two) = (offer(1, 2_000_000, 100), offer(2, 4_000_000, 100));
    let history = [1u8, 2]
        .into_iter()
        .map(|seller| {
            (
                ([seller; 64], digest(BENCH)),
                (0..10).map(|i| i < 5).collect(),
            )
        })
        .collect();
    for sort in [None, Some(Sort::Price)] {
        // No recovery, then the draws of the choice among all of them.
        let mut draws = [0.05, 0.0, 0.0].into_iter();
        let chosen = choose(
            &[&one, &two],
            &history,
            &tuning,
            sort,
            &BTreeMap::new(),
            || draws.next().unwrap_or(0.0),
        );
        assert!(chosen.is_some());
    }
}

/// C1 steps 3 to 6: when the pause leaves no candidate, all of them are used, and the choice runs
/// over all of them as if none were paused: at prices 200 and 400 the 1/price² weights are 4 to
/// 1, so a draw below 4/5 takes seller 1 and one above takes seller 2, and the price sort takes
/// seller 1. A third seller without history is not paused, so it alone is used: the two are
/// really paused.
#[test]
fn c1_with_every_candidate_paused_the_choice_runs_over_all_of_them() {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":100,
        "margin_points":0},"recovery_share_percent":5});
    let (one, two, three) = (
        offer(1, 2_000_000, 100),
        offer(2, 4_000_000, 100),
        offer(3, 4_000_000, 100),
    );
    // Each of sellers 1 and 2 failed 5 of 10 requests: each meets the inclusive bounds against
    // the other's 5 of 10.
    let history = [1u8, 2]
        .into_iter()
        .map(|seller| {
            (
                ([seller; 64], digest(BENCH)),
                (0..10).map(|i| i < 5).collect(),
            )
        })
        .collect();
    // The recovery draw (0.05: no recovery), then the draws of the choice.
    let pick = |offers: &[&Offer], sort: Option<Sort>, drawn: f64| {
        let mut draws = [0.05, drawn, 0.0].into_iter();
        choose(offers, &history, &tuning, sort, &BTreeMap::new(), || {
            draws.next().unwrap_or(0.0)
        })
        .map(|o| o.seller_wallet[0])
    };
    let paused = [&one, &two];
    assert_eq!(pick(&paused, None, 0.79), Some(1));
    assert_eq!(pick(&paused, None, 0.81), Some(2));
    assert_eq!(pick(&paused, Some(Sort::Price), 0.0), Some(1));
    for drawn in [0.0, 0.79, 0.81, 0.99] {
        assert_eq!(pick(&[&one, &two, &three], None, drawn), Some(3));
    }
    assert_eq!(pick(&[&one, &two, &three], Some(Sort::Price), 0.0), Some(3));
}

/// C2, C6, C9: a restart resumes only a deal whose record keeps its stream. A deal that the
/// application closed, or one interrupted before its C2 check, stays unavailable. An
/// unresolved original close is preserved, and C6 continues after the native closing event.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c9_a_restart_never_resumes_a_closed_or_unchecked_deal() {
    for closed in [true, false] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, book, offer) = chain();
        let kept = Kept {
            keys: Keys::fresh(),
            model: "canonical".into(),
            session: "kept".into(),
            stream: Some(stream(0x24)),
            next: 1,
            purchase: Some((false, false)),
            exposure: Default::default(),
            topped: None,
        };
        kept.write(disk.path());
        let terms = terms(0x24, &order(&offer, &kept.keys), 2 * COST + NETWORK, TLS);
        chain.push(book, "tee.stream.deployed", deployed(&terms));
        hand_over(&chain, &kept.keys, stream(0x24));
        if closed {
            let first = start(&chain, disk.path()).await;
            let deal = first.deal("kept", "canonical").unwrap();
            first.close_deal(deal);
            chain.sent("stream.close", 1).await;
        } else {
            Kept {
                stream: None,
                ..kept
            }
            .write(disk.path());
        }
        // The restart reads a new block.
        chain.time(NOW + 1);
        let buyer = start(&chain, disk.path()).await;
        assert!(buyer.deal("kept", "canonical").is_none(), "{closed}");
        let closes = chain.sent("stream.close", 1).await;
        assert_eq!(closes.len(), 1);
        assert_eq!(closes[0].0, stream(0x24));
        assert_eq!(Kept::read(disk.path()).len(), 1);
        let end = NOW + 2;
        chain.push(stream(0x24), "tee.stream.closing", json!({"ends_at":end}));
        chain.time(end + 1);
        let deal = buyer.deals.lock().unwrap()[0].clone();
        let view = buyer.read().await;
        buyer.duties(&deal, &view).await;
        assert_eq!(chain.sent("stream.close", 2).await.len(), 2);
        chain.push(
            book,
            "tee.stream.ended",
            json!({"stream":hex::encode(stream(0x24))}),
        );
        let view = buyer.read().await;
        buyer.duties(&deal, &view).await;
        assert!(Kept::read(disk.path()).is_empty());
    }
}

/// C7, C2: two first calls of one session buy one deal: the second waits for the first's
/// opening instead of ordering its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c7_concurrent_first_calls_of_a_session_order_one_deal() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, _) = chain();
    store(&chain, &book, &offer_in(&book, 2, 2_000_000, 4096));
    let buyer = start(&chain, disk.path()).await;
    let body = json!({"model":"canonical","messages":[],"session_id":"twice"});
    let calls: Vec<_> = (0..2)
        .map(|_| {
            let (buyer, body) = (buyer.clone(), body.clone());
            tokio::spawn(async move { buyer.chat(body, None).await })
        })
        .collect();
    chain.sent("market.order", 1).await;
    // Both calls had the time to order; the second still waits for the first.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let orders = chain
        .sent
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m.0 == "market.order")
        .count();
    assert_eq!(orders, 1);
    for call in calls {
        call.abort();
    }
}

/// C1 step 5: with no zero price one candidate is drawn with weight 1/price²,
/// the price being its step 4 G3 reserve at the common context length. Over
/// every value of a uniform draw below the sum of the weights in lowest terms,
/// each candidate is chosen exactly its weight's number of times, so both sides
/// of every cell edge are exercised without assuming where an edge belongs.
#[test]
fn c1_every_draw_value_chooses_each_candidate_by_its_weight() {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    let (history, none) = (BTreeMap::new(), BTreeMap::new());
    for outputs in [
        &[2_000_000u64, 4_000_000][..],
        &[2_000_000, 4_000_000, 6_000_000],
    ] {
        let offers: Vec<Offer> = (1u8..)
            .zip(outputs)
            .map(|(seller, &output)| offer(seller, output, 100))
            .collect();
        let pool: Vec<&Offer> = offers.iter().collect();
        let squares: Vec<u128> = offers
            .iter()
            .map(|offer| reserve(offer.prices, 100, None).pow(2))
            .collect();
        let lcm = squares.iter().fold(1u128, |lcm, &square| {
            let (mut a, mut b) = (lcm, square);
            while b != 0 {
                (a, b) = (b, a % b);
            }
            lcm / a * square
        });
        let weights: Vec<u128> = squares.iter().map(|square| lcm / square).collect();
        let total: u128 = weights.iter().sum();
        let mut chosen = vec![0u128; offers.len()];
        for value in 0..total {
            // The lowest 32-bit draw whose uniform share of `total` is `value`;
            // the first draw is the recovery share, unused without history.
            let word = (value << 32).div_ceil(total);
            let mut draws = [0.05, word as f64 / 4_294_967_296.0].into_iter();
            let choice = choose(&pool, &history, &tuning, None, &none, || {
                draws.next().unwrap_or(0.0)
            })
            .unwrap();
            chosen[usize::from(choice.seller_wallet[0]) - 1] += 1;
        }
        assert_eq!(chosen, weights, "{squares:?}");
    }
}

/// The program `buy_on_network` over the SDK, with one seller's offer on the chain.
struct Program {
    chain: Arc<Double>,
    book: [u8; 64],
    host: String,
    tls: [u8; 32],
    miner: SigningKey,
    disk: tempfile::TempDir,
}

impl Program {
    async fn new(number: u8, answers: Vec<Option<String>>) -> (Self, Requests) {
        Self::with_provider(number, answers, false).await
    }

    async fn with_provider(
        number: u8,
        answers: Vec<Option<String>>,
        strict: bool,
    ) -> (Self, Requests) {
        let disk = tempfile::tempdir().unwrap();
        // C2: a handover names only the port 8701, so the seller has a loopback address of its own.
        let host = format!("127.87.{}.{number}", std::process::id() % 250 + 1);
        let (_, tls, requests) = mock_provider((&host, 8701), disk.path(), answers, strict).await;
        let chain = Arc::new(Double::default());
        let book = fixture_book();
        let (parameters, _, _) = self::chain();
        chain.state.lock().unwrap().0 = parameters.state.lock().unwrap().0[..3].to_vec();
        chain.time(NOW);
        let miner = SigningKey::from_bytes(&[1; 32]);
        let mut offer = offer_in(&book, 1, 2_000_000, 4096);
        offer.tls_spki_sha256 = tls;
        offer.offer_sig = sign(&miner, &v3_preimage(&book, &offer));
        let registration = json!({"miner_pubkey":hex::encode(offer.miner_pubkey),
            "tls_spki_sha256":hex::encode(tls),"expires_at":NOW + 1000});
        chain.push(offer.seller_wallet, "tee.registration", registration);
        chain.push(book, "tee.offer.stored", stored(&offer));
        let program = Self {
            chain,
            book,
            host,
            tls,
            miner,
            disk,
        };
        (program, requests)
    }

    /// A start of the program, with a new block for its first read.
    async fn client(&self, now: u64) -> tee_buyer::sdk::Client {
        self.chain.time(now);
        sdk_client(&self.chain, self.disk.path()).await
    }

    fn chat(&self) -> buy_on_network::Chat {
        buy_on_network::Chat {
            model: "canonical".into(),
            max_tokens: 16,
            context: 4096,
            messages: Vec::new(),
        }
    }

    fn open(&self) -> buy_on_network::Deals {
        buy_on_network::deals(self.disk.path(), "canonical", &self.book).unwrap()
    }

    /// The Book deploys the Stream of the first deal that the program ordered; its terms.
    async fn deploys(&self) -> (Vec<u8>, u128) {
        self.deploys_order(1).await
    }

    /// `deploys` of the order number `nth`.
    async fn deploys_order(&self, nth: usize) -> (Vec<u8>, u128) {
        let (_, fields, value) = self.chain.sent("market.order", nth).await.remove(nth - 1);
        let money = value - BOOK_FEE;
        let mut compact = terms(0x71, &fields, money, self.tls);
        let hash = Sha256::digest("canonical");
        let provider = [BENCH, OTHER]
            .into_iter()
            .find(|provider| fields[68..100] == digest(provider))
            .unwrap();
        let s1 = ReclaimArgs::from_bytes(&reclaim(&compact, &hash, provider, BACKING)).unwrap();
        let (package, address) = ([0x73; 32], tee_market_api::Address(self.book));
        let stream = tee_market_api::k1::stream(&address, &package, s1.counter, &s1.terms).0;
        compact[..64].copy_from_slice(&stream);
        let init = tee_market_api::k1::stream_init(&s1.terms);
        let openings = &self.chain.initialized_streams;
        openings.lock().unwrap().insert(stream, (package, init));
        self.chain
            .push(self.book, "tee.stream.deployed", deployed(&compact));
        (compact, money)
    }

    /// The chain opens the first deal that the program ordered; its Stream and its money.
    async fn opens(&self) -> ([u8; 64], u128) {
        self.opens_order(1).await
    }

    /// `opens` of the order number `nth`.
    async fn opens_order(&self, nth: usize) -> ([u8; 64], u128) {
        let (compact, money) = self.deploys_order(nth).await;
        let mut kept = Kept::read(self.disk.path()).into_iter();
        let kept = kept
            .find(|kept| compact[192..224] == kept.keys.sign.verifying_key().to_bytes())
            .unwrap();
        let stream: [u8; 64] = compact[..64].try_into().unwrap();
        let funded = json!({"amount":money.to_string()});
        self.chain.push(stream, "tee.stream.funded", funded);
        let at = format!("{}:8701", self.host);
        let handover = handover(&self.miner, &kept.keys, stream, Some(at.as_bytes()));
        self.chain.push(stream, "tee.stream.handover", handover);
        (stream, money)
    }

    /// The chain ends the deal once the client closed it, with 5 base units left.
    async fn ends(&self, stream: [u8; 64]) {
        assert_eq!(self.chain.sent("stream.close", 1).await[0].0, stream);
        let of = hex::encode(stream);
        let ended = json!({"stream":of,"seller_wallet":hex::encode([1; 64]),"handover":1});
        self.chain.push(self.book, "tee.stream.ended", ended);
        let back = json!({"stream":of,"refunded":"5"});
        self.chain.push(WALLET, "tee.deal.ended", back);
    }

    /// The command `close`: its one deal and what it prints for it.
    async fn close(&self, client: &tee_buyer::sdk::Client) -> (String, String) {
        let (state, block) = (self.disk.path(), Duration::from_millis(10));
        let (model, open) = ("canonical", self.open());
        let closed = buy_on_network::close(client, state, model, &self.book, open, block);
        let mut closed = closed.await.unwrap();
        let stream = closed.pop_first().unwrap();
        assert!(closed.is_empty() && self.open().is_empty());
        let paid = buy_on_network::paid(client, (WALLET, self.book), &stream, block).await;
        (stream, paid)
    }

    /// What `close` prints last for the deal that `ends`, whose requests cost `requests`.
    fn cost(stream: &str, money: u128, requests: u128) -> String {
        let [money, back, spent, own] = [money, 5, money - 5, money - 5 - requests];
        let [money, back, spent, own] = [money, back, spent, own].map(sdk::shell);
        format!(
            "deal {} has ended\n  \
             went into the deal: {money}\n  \
             came back: {back}\n  \
             spent: {spent}\n    \
             for the requests with their commission: {}\n    \
             for the deal's own costs on the network: {own}\n  \
             paid to the Book besides: 0.01 SHELL (10000000 units)",
            &stream[64..72],
            sdk::shell(requests)
        )
    }
}

/// C7: the session field selects the deal locally, including with an explicit handle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c7_session_field_stays_with_the_buyer() {
    let answer = Some(http("402 Payment Required", &own("not_covered")));
    let (program, mut requests) = Program::new(10, vec![answer; 3]).await;
    let client = program.client(NOW).await;
    let body = |id| json!({"model":"canonical","messages":[],"session_id":id});
    let (first, (stream, _)) = tokio::join!(client.chat(body("a"), None), program.opens());
    assert_eq!(first.unwrap().0, sdk::Request { stream, n: 1 });
    let handle = client.session("a", "canonical").unwrap();
    let second = client.chat(body("a"), Some(&handle)).await.unwrap();
    assert_eq!(second.0, sdk::Request { stream, n: 2 });
    let (third, (other, _)) = tokio::join!(client.chat(body("b"), None), program.opens_order(2));
    assert_ne!(stream, other);
    assert_eq!(
        third.unwrap().0,
        sdk::Request {
            stream: other,
            n: 1
        }
    );
    for _ in 0..3 {
        let (_, sent, _) = requests.recv().await.unwrap();
        assert_eq!(
            sent,
            json!({"model":"canonical","messages":[],"stream":true})
        );
    }
}

/// C6-C9: the program `buy_on_network` over the SDK: its first prompt orders one deal, the next
/// prompt and the prompt of a later start on the same state are requests 2 and 3 of that deal, also
/// after a failed one, which goes out once; its `close` closes the deal, waits until it ended and
/// tells what it cost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c7_c9_the_ready_program_keeps_one_deal_over_prompts_and_starts() {
    let said = |text: &str| {
        let token = json!({"choices":[{"index":0,"delta":{"content":text}}]});
        let end = json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],
            "usage":{"prompt_tokens":1,"completion_tokens":1}});
        Some(http(
            "200 OK",
            &format!("data: {token}\n\ndata: {end}\n\ndata: [DONE]\n\n"),
        ))
    };
    let failed = Some(http("402 Payment Required", &own("not_covered")));
    let answers = vec![
        said("one"),
        said("two"),
        said("three"),
        failed.clone(),
        failed,
    ];
    let (program, mut requests) = Program::with_provider(1, answers, true).await;
    let chain = &program.chain;

    let client = program.client(NOW).await;
    let mut first = program.chat();
    let mut out = Vec::new();
    let (asked, (stream, money)) = tokio::join!(first.ask(&client, "a", &mut out), program.opens());
    let deal = format!("deal {}, request", hex::encode(&stream[32..36]));
    let used = "tokens: input 1 (cached not reported, cache writes not reported), output 1, \
                finish_reason stop";
    assert_eq!(asked.unwrap(), format!("{deal} 1: {used}"));
    let asked = first.ask(&client, "b", &mut out).await.unwrap();
    assert!(asked.starts_with(&format!("{deal} 2: ")), "{asked}");
    assert_eq!(out, b"one\ntwo\n");
    client.shutdown();
    assert_eq!(chain.sent("market.order", 1).await.len(), 1);
    assert!(chain
        .sent
        .lock()
        .unwrap()
        .iter()
        .all(|sent| sent.0 != "stream.close"));

    let client = program.client(NOW + 1).await;
    let mut second = program.chat();
    let asked = second.ask(&client, "c", &mut out).await.unwrap();
    assert!(asked.starts_with(&format!("{deal} 3: ")), "{asked}");
    let refused = second.ask(&client, "d", &mut out).await.unwrap_err();
    assert!(
        refused.starts_with(&format!("{deal} 4: HTTP 402 ")),
        "{refused}"
    );
    assert_eq!(second.messages.len(), 2, "a failed prompt leaves");
    let content = |message: &Value| message["content"].as_str().unwrap().to_owned();
    // The oldest pair goes when the context would be exceeded.
    second.context = 16;
    assert!(second.ask(&client, "e", &mut out).await.is_err());
    let bodies = ["a", "a one b", "c", "c three d", "e"];
    for (n, sent) in (1..).zip(bodies) {
        let (number, body, _) = requests.recv().await.unwrap();
        let messages = body["messages"].as_array().unwrap();
        let messages: Vec<String> = messages.iter().map(content).collect();
        assert_eq!((number, messages.join(" ")), (n, sent.to_owned()));
    }
    assert_eq!(chain.sent("market.order", 1).await.len(), 1);

    let hex = hex::encode(stream);
    let open: Vec<_> = program.open().into_values().collect();
    assert_eq!(open, [Some(hex.clone())]);
    let closed = json!({"stream":hex,"n":1,"status":1,"code":200,"input":5,"cached":0,"output":7,
        "amount":"9","commission":"1"});
    chain.push(program.book, "tee.request.closed", closed);
    let closed = async { tokio::join!(program.close(&client), program.ends(stream)).0 };
    let told = tokio::time::timeout(Duration::from_secs(20), closed).await;
    let told = told.expect("the deal ended");
    let expected = format!(
        "request 1: answered (HTTP 200), 5 input tokens (0 cached), 7 output tokens, cost \
         0.000000009 SHELL (9 units) and 0.000000001 SHELL (1 units) commission\n{}",
        Program::cost(&hex, money, 10)
    );
    assert_eq!(told, (hex, expected));
}

/// C6: the record of a closing deal has no Stream, as that of an order without an outcome. `close`
/// tells that it closes the deal, and waits for no order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6_the_ready_program_waits_for_no_order_while_it_closes_a_deal() {
    let token = json!({"choices":[{"index":0,"delta":{"content":"a"},"finish_reason":"stop"}]});
    let answer = http("200 OK", &format!("data: {token}\n\n"));
    let (program, _requests) = Program::new(9, vec![Some(answer)]).await;
    let client = program.client(NOW).await;
    let (mut chat, mut out) = (program.chat(), Vec::new());
    let (asked, (stream, _)) = tokio::join!(chat.ask(&client, "a", &mut out), program.opens());
    asked.unwrap();
    let session = client.session("buy_on_network", "canonical").unwrap();
    client.close(&session).unwrap();
    let deal = hex::encode(stream);
    let open = program.open();
    let streams: BTreeSet<_> = open.values().cloned().collect();
    assert_eq!(streams, BTreeSet::from([None, Some(deal.clone())]));
    assert_eq!(
        buy_on_network::waits(&client.view(), &program.book, &open),
        [format!("closing deal {}", &deal[64..72])]
    );
}

/// C2, C9: a program that ends after its order went out and before the deal leaves an order whose
/// outcome its state does not know. `close` finds it, waits for the deal that it opens and closes
/// that; meanwhile there is nothing to close for another model. The news tell the payment, what came
/// back and once what holds the client up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c9_the_ready_program_closes_the_deal_of_an_interrupted_order() {
    let (program, _requests) = Program::new(2, Vec::new()).await;
    let client = program.client(NOW).await;
    let mut out = Vec::new();
    let mut first = program.chat();
    tokio::select! {
        asked = first.ask(&client, "a", &mut out) => panic!("{asked:?}"),
        _ = program.chain.sent("market.order", 1) => {}
    }
    let view = client.view();
    client.shutdown();
    let open: Vec<_> = program.open().into_values().collect();
    assert_eq!(open, [None], "the order has no outcome yet");
    let told = buy_on_network::waits(&view, &program.book, &program.open());
    assert!(told[0].starts_with("waiting for the outcome of an order; "));

    let client = program.client(NOW + 1).await;
    let ended = async {
        let (stream, money) = program.opens().await;
        program.chain.sent("stream.close", 1).await;
        let other = k1::book(&k1::PackageIds::Legacy([7; 320]), &[8; 32], "other");
        let other = buy_on_network::deals(program.disk.path(), "other", &other);
        assert!(other.unwrap().is_empty());
        program.ends(stream).await;
        (stream, money)
    };
    let closed = async { tokio::join!(program.close(&client), ended) };
    let news = std::sync::Mutex::new(Vec::new());
    let trouble = || Some("no node".into());
    let mut tell = Box::pin(client.news(trouble, Duration::from_millis(1), |line| {
        news.lock().unwrap().push(line)
    }));
    let ((closed, told), (stream, money)) = tokio::select! {
        closed = closed => closed,
        () = &mut tell => unreachable!(),
        () = tokio::time::sleep(Duration::from_secs(20)) => panic!("the deal did not end"),
    };
    // The end of the deal can be in the view before the news have looked at it.
    let last = tokio::time::timeout(Duration::from_millis(100), &mut tell);
    last.await.expect_err("the news never end");
    drop(tell);
    assert_eq!(closed, hex::encode(stream));
    assert_eq!(told, Program::cost(&closed, money, 0));
    let mut news = news.into_inner().unwrap();
    let trouble = news
        .iter()
        .position(|line| line == "the network: no node")
        .expect("the trouble was told");
    news.remove(trouble);
    // Each amount in SHELL and in units, the deal by its short name.
    let (short, money) = (&closed[64..72], sdk::shell(money));
    let told = [
        format!("deal {short}: {money} went in; this also cost 0.01 SHELL (10000000 units) for the Book and the network's fees"),
        format!("deal {short}: ended, 0.000000005 SHELL (5 units) came back"),
    ];
    assert_eq!(news, told);
}

/// C9: the news of a start are what happens after it. A deal of another Book, which the client reads
/// only later, has old payments: they are not told, a payment after the start is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c9_the_news_leave_out_an_old_payment_that_is_read_late() {
    let (program, _requests) = Program::new(4, Vec::new()).await;
    let client = program.client(NOW).await;
    while client.view().now == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let told = std::sync::Mutex::new(Vec::new());
    let news = client.news(
        || None,
        Duration::from_millis(1),
        |line| told.lock().unwrap().push(line),
    );
    let mut events = Vec::new();
    for (id, name, field, block_time) in [
        (0x51, "tee.stream.funded", "amount", NOW - 86_400),
        (0x52, "tee.deal.ended", "refunded", NOW - 86_400),
        (0x53, "tee.stream.funded", "amount", NOW + 1),
    ] {
        events.push(Event {
            id: vec![id],
            source: stream(id),
            name: name.into(),
            data: json!({"stream":hex::encode(stream(id)), field:"7"}),
            block_time,
        });
    }
    program.chain.state.lock().unwrap().0.extend(events);
    program.chain.time(NOW + 1);
    let news = tokio::time::timeout(Duration::from_millis(500), news);
    news.await.expect_err("the news never end");
    let told = told.into_inner().unwrap();
    let new = format!(
        "deal {}: 0.000000007 SHELL (7 units) went in",
        hex::encode(&stream(0x53)[32..36])
    );
    assert!(told.len() == 1 && told[0].starts_with(&new), "{told:?}");
}

/// C6, B14: the money of a deal that did not start comes back only by a claim. `close` waits for it
/// and says that it is back, also while the client cannot send the claim yet and has no record of
/// the deal; a later `close` knows an open claim from its record, and one that the Book refused for
/// good holds nothing up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6_the_ready_program_waits_for_the_money_of_a_deal_that_did_not_start() {
    let (program, _requests) = Program::new(5, Vec::new()).await;
    let (chain, book) = (&program.chain, program.book);
    let client = program.client(NOW).await;
    let mut out = Vec::new();
    let mut first = program.chat();
    tokio::select! {
        asked = first.ask(&client, "a", &mut out) => panic!("{asked:?}"),
        _ = chain.sent("market.order", 1) => {}
    }
    client.shutdown();

    let client = program.client(NOW + 1).await;
    let mut closed = Box::pin(program.close(&client));
    let fails = async {
        let (compact, _) = program.deploys().await;
        let of = hex::encode(&compact[..64]);
        let failure = json!({"stream":of,"amount":"1"});
        chain.push(book, "tee.stream.failed", failure);
        while !program.open().is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let state = program.disk.path();
        let open = buy_on_network::open_deals(&client, state, "canonical", &book).unwrap();
        let open: Vec<_> = open.into_values().collect();
        assert_eq!(open, [Some(of.clone())], "the claim is due");
        tokio::time::sleep(Duration::from_millis(100)).await;
        chain.failed_backing(book, &compact, BACKING);
        chain.time(NOW + 2);
        chain.sent("market.reclaim", 1).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        of
    };
    let of = tokio::select! {
        closed = &mut closed => panic!("the money is not back: {closed:?}"),
        of = fails => of,
    };
    let open: Vec<_> = program.open().into_values().collect();
    assert_eq!(open, [Some(of.clone())], "the claim is open");
    chain.push(book, "tee.stream.reclaimed", json!({"stream":of}));
    let told = tokio::time::timeout(Duration::from_secs(20), closed).await;
    let short = &of[64..72];
    let back = format!("deal {short} did not start; its money is back in the wallet");
    assert_eq!(told.expect("the money is back"), (of.clone(), back));

    let refused = json!({"book":hex::encode(book),"sent":[1],"refusal":1001});
    let claim = program.disk.path().join(of).with_extension("reclaim");
    std::fs::write(claim, refused.to_string()).unwrap();
    assert!(program.open().is_empty(), "the Book's refusal is final");
}

/// G11: a prompt without an answer names the network's own error, if the network took no message of
/// the wallet.
#[test]
fn g11_a_failed_prompt_of_the_ready_program_names_the_networks_error() {
    let error = "no seller could be used and no request went out";
    let failed = |network: Option<&str>| {
        buy_on_network::failed(error.to_owned(), network.map(str::to_owned))
    };
    assert_eq!(failed(None), error);
    let named = format!("{error}; the network took no message of the wallet: AccountKeyNotAllowed");
    assert_eq!(failed(Some("AccountKeyNotAllowed")), named);
}

/// The SDK client with the open deal 0x24 of `session`, whose requests go to a seller program with
/// `answers`.
async fn local_client(
    disk: &Path,
    session: String,
    answers: Vec<Option<String>>,
) -> (Arc<Double>, Arc<tee_buyer::sdk::Client>, Requests) {
    let (at, tls, requests) = seller_program(disk, answers).await;
    let (chain, client) = local_client_of(disk, session, at, tls).await;
    (chain, client, requests)
}

/// The SDK's client of the buyer wallet with its state on `disk`.
async fn sdk_client(chain: &Arc<Double>, disk: &Path) -> tee_buyer::sdk::Client {
    let setup = tee_buyer::sdk::Setup {
        address: WALLET,
        parameters: PARAMS,
        packages: k1::PackageIds::Legacy([7; 320]),
        gosh: [8; 32],
        fees: Fees {
            rent_per_day: 86_400,
            payout: 3,
            invoice_report: 0,
            work: 4,
            deploy: 11,
        },
        disk: disk.into(),
    };
    tee_buyer::sdk::Client::start(chain.clone(), setup).await
}

/// The same client, whose seller program is `at` with the TLS hash `tls`.
async fn local_client_of(
    disk: &Path,
    session: String,
    at: String,
    tls: [u8; 32],
) -> (Arc<Double>, Arc<tee_buyer::sdk::Client>) {
    let (chain, book, offer) = chain();
    let kept = Kept {
        keys: Keys::fresh(),
        model: "canonical".into(),
        session: session.clone(),
        stream: Some(stream(0x24)),
        next: 1,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk);
    let value = 8 * COST + NETWORK;
    let terms = terms(0x24, &order(&offer, &kept.keys), value, tls);
    chain.push(book, "tee.stream.deployed", deployed(&terms));
    let funded = json!({"amount":(value - 11).to_string()});
    chain.push(stream(0x24), "tee.stream.funded", funded);
    hand_over(&chain, &kept.keys, stream(0x24));
    let client = sdk_client(&chain, disk).await;
    let deal = client.buyer().deal(&session, "canonical").unwrap();
    *deal.at.lock().unwrap() = at;
    (chain, Arc::new(client))
}

/// A seller program with one answer: its `first` part once the request came, and `rest` when the
/// test lets it go on, unless the client closed the connection before.
struct Held {
    at: String,
    tls: [u8; 32],
    came: tokio::sync::oneshot::Receiver<()>,
    closed: tokio::sync::oneshot::Receiver<()>,
    go_on: tokio::sync::oneshot::Sender<()>,
}

async fn held_seller(first: String, rest: String) -> Held {
    let (acceptor, spki) = seller_tls();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let at = listener.local_addr().unwrap().to_string();
    let (send_came, came) = tokio::sync::oneshot::channel();
    let (send_closed, closed) = tokio::sync::oneshot::channel();
    let (go_on, going) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        read_request(&mut tls).await;
        tls.write_all(first.as_bytes()).await.unwrap();
        send_came.send(()).unwrap();
        let mut byte = [0];
        tokio::select! {
            _ = tls.read(&mut byte) => send_closed.send(()).unwrap(),
            going = going => {
                going.unwrap();
                tls.write_all(rest.as_bytes()).await.unwrap();
                tls.shutdown().await.unwrap();
                std::future::pending::<()>().await;
            }
        }
    });
    Held {
        at,
        tls: spki,
        came,
        closed,
        go_on,
    }
}

/// C8, G7: the deal pays for an admitted answer also when its caller goes away: before the first
/// token, in the stream, or while a plain call collects the answer. The client reads it to its end
/// and has its usage.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c8_an_answer_whose_caller_went_away_is_read_to_its_end() {
    let event = |event: Value| format!("data: {event}\n\n");
    let token = event(json!({"id":"x","choices":[{"index":0,"delta":{"content":"a"}}]}));
    let end = event(json!({"id":"x","choices":[],"usage":{"prompt_tokens":9}}));
    let (head, end) = (http("200 OK", ""), format!("{end}data: [DONE]\n\n"));
    let mut closed = Vec::new();
    for (case, first, rest, stream) in [
        (
            "before the first token",
            head.clone(),
            format!("{token}{end}"),
            true,
        ),
        ("in the stream", format!("{head}{token}"), end.clone(), true),
        (
            "in the stream, on a thread outside of the runtime",
            format!("{head}{token}"),
            end.clone(),
            true,
        ),
        (
            "in a collected answer",
            format!("{head}{token}"),
            end.clone(),
            false,
        ),
    ] {
        let disk = tempfile::tempdir().unwrap();
        let held = held_seller(first, rest).await;
        let (_chain, client) = local_client_of(disk.path(), "s".into(), held.at, held.tls).await;
        let body = json!({"model":"canonical","session_id":"s","stream":stream,"messages":[]});
        let call = {
            let client = client.clone();
            tokio::spawn(async move { client.chat(body, None).await })
        };
        held.came.await.unwrap();
        if case.starts_with("in the stream") {
            let Ok((_, sdk::Answer::Stream(mut answer))) = call.await.unwrap() else {
                panic!("no stream")
            };
            assert_eq!(answer.chunk().await.unwrap().unwrap(), token.as_bytes());
            if case == "in the stream" {
                drop(answer);
            } else {
                std::thread::spawn(|| drop(answer)).join().expect(case);
            }
        } else {
            // The client has read the first part.
            tokio::time::sleep(Duration::from_millis(50)).await;
            call.abort();
            assert!(call.await.is_err(), "the call was cut off");
        }
        let gone = tokio::time::timeout(Duration::from_millis(200), held.closed).await;
        if gone.is_ok() {
            closed.push(case);
            continue;
        }
        held.go_on.send(()).unwrap();
        let request = sdk::Request {
            stream: self::stream(0x24),
            n: 1,
        };
        let usage = usage_of(&client, request).await;
        assert_eq!(usage.reported, r#"{"prompt_tokens":9}"#, "{case}");
        assert!(client.buyer().failures.lock().unwrap().is_empty(), "{case}");
    }
    let none: Vec<&str> = Vec::new();
    assert_eq!(
        closed, none,
        "the client closed an answer that its deal pays for"
    );
}

/// The usage of `request` once the client has it.
async fn usage_of(client: &sdk::Client, request: sdk::Request) -> sdk::Usage {
    let usage = async {
        loop {
            if let Some(usage) = client.usage(&request).unwrap() {
                return usage;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let usage = tokio::time::timeout(Duration::from_secs(20), usage).await;
    usage.expect("the usage of an answer at its end")
}

/// C8, C9: the usage of each finished request is the provider's object, byte for byte, by the deal and
/// the number of the request, also after a restart, and until the deal ends. Zero is another report
/// than none; an answer that broke off or had no usage has none. The news tell the request whose
/// certified tokens are others.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c8_c9_the_usage_of_a_request_is_kept_until_its_deal_ends() {
    let token = json!({"choices":[{"index":0,"delta":{"content":"a"},"finish_reason":"stop"}]});
    let usages = [
        r#"{"prompt_tokens": 12, "completion_tokens":7,"cost":1.50,"prompt_tokens_details":{"cached_tokens":0,"cache_write_tokens":5}}"#,
        r#"{"completion_tokens":4,"prompt_tokens":9,"prompt_tokens_details":null}"#,
        r#"{"prompt_tokens":9,"completion_tokens":4,"prompt_tokens_details":{"cached_tokens":2}}"#,
    ];
    let answer = |usage: &str| format!("data: {token}\n\ndata: {{\"usage\":{usage}}}\n\n");
    let mut answers: Vec<_> = usages
        .iter()
        .map(|usage| http("200 OK", &answer(usage)))
        .collect();
    let cut = answer(usages[0]);
    answers.push(format!(
        "HTTP/1.1 200 OK\r\ncontent-length: 9999\r\n\r\n{cut}"
    ));
    answers.push(http("200 OK", &format!("data: {token}\n\n")));
    answers.push(http("402 Payment Required", &own("not_covered")));
    let answers = answers.into_iter().map(Some).collect();
    let (program, _requests) = Program::new(6, answers).await;
    let client = program.client(NOW).await;
    let body = json!({"model":"canonical","session_id":"s","messages":[]});
    let (first, (stream, _)) = tokio::join!(client.chat(body.clone(), None), program.opens());
    let request = |n| sdk::Request { stream, n };
    assert_eq!(first.map(|(request, _)| request), Ok(request(1)));
    let file = program
        .disk
        .path()
        .join(hex::encode(stream))
        .with_extension("usage");
    let mode = fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // A line that a full disk cut spoils no other one.
    let mut cut = fs::read(&file).unwrap();
    cut.extend(b"\n[7,{\"prompt_tok");
    fs::write(&file, cut).unwrap();
    for n in 2..=6 {
        let sent = match client.chat(body.clone(), None).await {
            Ok((sent, _)) | Err(sdk::Error::NoAnswer(Some(sent))) => sent,
            Err(error) => panic!("{error:?}"),
        };
        assert_eq!(sent, request(n));
    }
    let numbers = |usage: &sdk::Usage| [usage.input, usage.cached, usage.cache_write, usage.output];
    let kept = |client: &sdk::Client, certified: [Option<[u64; 3]>; 3]| {
        for (n, usage) in (1..).zip(usages) {
            let kept = client.usage(&request(n)).unwrap().unwrap();
            assert_eq!(kept.reported, usage);
            assert_eq!(kept.certified, certified[n as usize - 1]);
            let expected = [
                [Some(12), Some(0), Some(5), Some(7)],
                [Some(9), None, None, Some(4)],
                [Some(9), Some(2), None, Some(4)],
            ];
            assert_eq!(numbers(&kept), expected[n as usize - 1]);
        }
        for n in [4, 5, 6, 7] {
            assert_eq!(client.usage(&request(n)).unwrap(), None, "request {n}");
        }
        let other = sdk::Request {
            stream: self::stream(0x24),
            n: 1,
        };
        assert_eq!(client.usage(&other).unwrap(), None);
    };
    kept(&client, [None; 3]);

    client.shutdown();
    let client = program.client(NOW + 1).await;
    kept(&client, [None; 3]);
    let told = std::sync::Mutex::new(Vec::new());
    let mut news = Box::pin(client.news(
        || None,
        Duration::from_millis(1),
        |line| told.lock().unwrap().push(line),
    ));
    let certified = [[12, 0, 7], [9, 0, 4], [9, 0, 4]];
    let of = hex::encode(stream);
    for (n, [input, cached, output]) in (1..).zip(certified) {
        let closed = json!({"stream":of,"n":n,"status":1,"code":200,"input":input,"cached":cached,
            "output":output,"amount":"0"});
        program
            .chain
            .push(program.book, "tee.request.closed", closed);
    }
    let wait = tokio::time::timeout(Duration::from_millis(300), &mut news);
    wait.await.expect_err("the news never end");
    kept(&client, certified.map(Some));
    let expected = format!(
        "deal {}, request 3: the seller's TEE signed other tokens than the provider reported; \
         signed: input 9 (cached 0), output 4; reported tokens: input 9 (cached 2, cache writes \
         not reported), output 4",
        &of[64..72]
    );
    assert_eq!(*told.lock().unwrap(), [expected]);
    drop(news);

    let session = client.session("s", "canonical").unwrap();
    client.close(&session).unwrap();
    assert!(
        client.usage(&request(1)).unwrap().is_some(),
        "the deal is open"
    );
    program.ends(stream).await;
    let gone = async {
        while client.usage(&request(1)).unwrap().is_some() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let gone = tokio::time::timeout(Duration::from_secs(20), gone).await;
    gone.expect("the usage goes with its deal");
    assert!(!file.exists());
}

/// Waits until the client's record of `request` has what its deal paid.
async fn paid_record(client: &sdk::Client, request: sdk::Request) -> sdk::Record {
    let paid = async {
        loop {
            let mut records = client.records().unwrap().into_iter();
            let record = records.find(|record| record.request == request).unwrap();
            if record.paid.is_some() {
                return record;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let paid = tokio::time::timeout(Duration::from_secs(20), paid).await;
    paid.expect("the chain has the outcome of the request")
}

/// C8, C9: a process that ends right after it sent a request, in the middle of the answer, or after
/// its last event and before the usage is on the disk leaves the record of the request. The next
/// start lists it as lost, not as pending, with what the chain has of it, until it is acknowledged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c8_c9_a_process_that_ends_in_a_request_leaves_its_record() {
    let event = |event: Value| format!("data: {event}\n\n");
    let token = event(json!({"id":"x","choices":[{"index":0,"delta":{"content":"a"}}]}));
    let end = event(json!({"id":"x","choices":[],"usage":{"prompt_tokens":9}}));
    let whole = format!("{token}{end}data: [DONE]\n\n");
    let request = sdk::Request {
        stream: self::stream(0x24),
        n: 1,
    };
    for read in [None, Some(token), Some(whole)] {
        let running = tempfile::tempdir().unwrap();
        let first = read.as_ref().map(|read| http("200 OK", read));
        let mut held = held_seller(first.unwrap_or_default(), String::new()).await;
        let (at, tls) = (std::mem::take(&mut held.at), held.tls);
        let (chain, client) = local_client_of(running.path(), "s".into(), at, tls).await;
        let body = json!({"model":"canonical","session_id":"s","stream":true,"messages":[]});
        let mut call = {
            let client = client.clone();
            tokio::spawn(async move { client.chat_with_id(OWN_ID, body, None).await })
        };
        held.came.await.unwrap();
        let mut answer = None;
        if let Some(expected) = &read {
            let Ok((sent, sdk::Answer::Stream(mut stream))) = (&mut call).await.unwrap() else {
                panic!("no stream")
            };
            assert_eq!(sent, request);
            let mut read = Vec::new();
            while read.len() < expected.len() {
                read.extend(stream.chunk().await.unwrap().unwrap());
            }
            assert_eq!(read, expected.as_bytes());
            answer = Some(stream);
        }
        let record = |usage, certified, paid| sdk::Record {
            id: OWN_ID.into(),
            request,
            usage,
            certified,
            paid,
        };
        let (pending, lost) = (sdk::RecordedUsage::Pending, sdk::RecordedUsage::Lost);
        assert_eq!(client.records().unwrap(), [record(pending, None, None)]);
        // The disk as a process leaves it that ends here.
        let disk = tempfile::tempdir().unwrap();
        for file in fs::read_dir(running.path()).unwrap() {
            let file = file.unwrap();
            fs::copy(file.path(), disk.path().join(file.file_name())).unwrap();
        }
        // The next process has its own reader of the same chain.
        let events = chain.state.lock().unwrap().0.clone();
        let chain = Arc::new(Double::default());
        chain.state.lock().unwrap().0 = events;
        chain.time(NOW + 1);
        let client = sdk_client(&chain, disk.path()).await;
        let unpaid = record(lost.clone(), None, None);
        assert_eq!(client.records().unwrap(), [unpaid]);
        let closed = json!({"stream":hex::encode(request.stream),"n":1,"status":1,"code":200,
            "input":9,"cached":2,"output":4,"amount":"7","commission":"1"});
        chain.push(fixture_book(), "tee.request.closed", closed);
        let paid = record(lost, Some([9, 2, 4]), Some(8));
        assert_eq!(paid_record(&client, request).await, paid);
        assert_eq!(client.usage(&request).unwrap(), None);
        for _ in 0..2 {
            client.acknowledge(&request).unwrap();
            assert!(client.records().unwrap().is_empty());
        }
        call.abort();
        drop(answer);
    }
}

/// C4, C8, C9: each attempt of a call has its record with the application's ID, also the one at another
/// seller and that of a call that is cancelled without an answer; a restart reads them all back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c4_c8_c9_every_attempt_of_a_call_has_a_record_with_its_id() {
    let token = json!({"choices":[{"index":0,"delta":{"content":"a"},"finish_reason":"stop"}]});
    let usage = r#"{"prompt_tokens":9,"completion_tokens":4}"#;
    let answer = format!("data: {token}\n\ndata: {{\"usage\":{usage}}}\n\n");
    let answers = vec![
        Some(http("503 Service Unavailable", &own("not_ready"))),
        Some(http("200 OK", &answer)),
        None,
    ];
    let (program, mut requests) = Program::new(7, answers).await;
    let mut other = offer_for(&program.book, 1, OTHER, 2_000_000, 4096);
    other.tls_spki_sha256 = program.tls;
    other.offer_sig = sign(&program.miner, &v3_preimage(&program.book, &other));
    let chain = &program.chain;
    chain.push(program.book, "tee.offer.stored", stored(&other));
    let client = Arc::new(program.client(NOW).await);
    let body = json!({"model":"canonical","session_id":"s","messages":[]});
    let (answered, (first, _), (second, _)) = tokio::join!(
        client.chat_with_id(OWN_ID, body.clone(), None),
        program.opens_order(1),
        program.opens_order(2),
    );
    let request = |stream, n| sdk::Request { stream, n };
    assert_eq!(answered.map(|(request, _)| request), Ok(request(second, 1)));

    let cancelled = format!("{OWN_ID}, cancelled");
    let call = {
        let (client, id) = (client.clone(), cancelled.clone());
        tokio::spawn(async move { client.chat_with_id(&id, body, None).await })
    };
    for _ in 0..3 {
        let (_, sent, _) = requests.recv().await.unwrap();
        assert!(sent.get("session_id").is_none());
    }
    call.abort();
    assert!(call.await.is_err(), "the call was cut off");
    let read = |client: &sdk::Client| -> BTreeMap<_, _> {
        let records = client.records().unwrap().into_iter();
        let of = |record: sdk::Record| {
            let usage = match record.usage {
                sdk::RecordedUsage::Kept(usage) => Ok(usage.reported),
                none => Err(none),
            };
            (
                (record.request.stream, record.request.n),
                (record.id, usage),
            )
        };
        records.map(of).collect()
    };
    let (pending, lost) = (sdk::RecordedUsage::Pending, sdk::RecordedUsage::Lost);
    let mut expected = BTreeMap::from([
        ((first, 1), (OWN_ID.to_owned(), Err(lost.clone()))),
        ((second, 1), (OWN_ID.to_owned(), Ok(usage.to_owned()))),
        ((second, 2), (cancelled.clone(), Err(pending))),
    ]);
    assert_eq!(read(&client), expected);
    drop(client);
    let client = program.client(NOW + 1).await;
    expected.insert((second, 2), (cancelled, Err(lost)));
    assert_eq!(read(&client), expected);
}

/// C8, C9, S5: the usage of a request with the application's ID outlives its deal, also one that
/// ended while the program was down, until the application acknowledges it. The usage of a request
/// without an ID goes with the deal. The deal paid nothing for a request that it never billed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c8_c9_a_recorded_usage_outlives_its_deal_until_it_is_acknowledged() {
    let token = json!({"choices":[{"index":0,"delta":{"content":"a"},"finish_reason":"stop"}]});
    let usage = r#"{"prompt_tokens":9,"completion_tokens":4}"#;
    let answer = format!("data: {token}\n\ndata: {{\"usage\":{usage}}}\n\n");
    let whole = Some(http("200 OK", &answer));
    let cut = format!("HTTP/1.1 200 OK\r\ncontent-length: 9999\r\n\r\n{answer}");
    let (program, _requests) = Program::new(8, vec![whole.clone(), whole, Some(cut)]).await;
    let client = program.client(NOW).await;
    let body = json!({"model":"canonical","session_id":"s","messages":[]});
    let longest = format!("{OWN_ID}\n\"{}", "x".repeat(sdk::MAX_ID - OWN_ID.len() - 2));
    for id in ["", &format!("{longest}x")] {
        let refused = client.chat_with_id(id, body.clone(), None).await;
        assert_eq!(refused.err(), Some(sdk::Error::Invalid));
    }
    let call = client.chat_with_id(OWN_ID, body.clone(), None);
    let (first, (stream, _)) = tokio::join!(call, program.opens());
    let request = |n| sdk::Request { stream, n };
    assert_eq!(first.map(|(request, _)| request), Ok(request(1)));
    let second = client.chat(body.clone(), None).await;
    assert_eq!(second.map(|(request, _)| request), Ok(request(2)));
    let third = client.chat_with_id(&longest, body, None).await;
    assert_eq!(third.err(), Some(sdk::Error::NoAnswer(Some(request(3)))));
    for n in [1, 2] {
        let kept = client.usage(&request(n)).unwrap().unwrap();
        assert_eq!((kept.reported.as_str(), kept.certified), (usage, None));
    }

    client.shutdown();
    let of = hex::encode(stream);
    let closed = json!({"stream":of,"n":1,"status":1,"code":200,"input":9,"cached":0,"output":4,
        "amount":"7","commission":"1"});
    let (chain, book) = (&program.chain, program.book);
    chain.push(book, "tee.request.closed", closed);
    let ended = json!({"stream":of,"seller_wallet":hex::encode([1; 64]),"handover":1});
    chain.push(book, "tee.stream.ended", ended);
    let client = program.client(NOW + 1).await;
    let kept = paid_record(&client, request(1)).await;
    assert_eq!(
        (kept.id.as_str(), kept.certified),
        (OWN_ID, Some([9, 0, 4]))
    );
    assert_eq!(kept.paid, Some(8));
    let of_first = client.usage(&request(1)).unwrap().unwrap();
    assert_eq!(
        (of_first.input, of_first.certified),
        (Some(9), kept.certified)
    );
    assert_eq!(kept.usage, sdk::RecordedUsage::Kept(of_first));
    let lost = sdk::Record {
        id: longest,
        request: request(3),
        usage: sdk::RecordedUsage::Lost,
        certified: None,
        paid: Some(0),
    };
    assert_eq!(client.records().unwrap(), [kept, lost.clone()]);
    assert!(Kept::read(program.disk.path()).is_empty(), "the deal ended");
    assert_eq!(client.usage(&request(2)).unwrap(), None);

    client.acknowledge(&request(1)).unwrap();
    client.shutdown();
    let client = program.client(NOW + 2).await;
    assert_eq!(client.records().unwrap(), [lost]);
    client.acknowledge(&request(1)).unwrap();
    client.acknowledge(&request(3)).unwrap();
    assert_eq!(fs::read_dir(program.disk.path()).unwrap().count(), 0);
}

/// The status and the body of a POST of `body` to `path` with these headers.
async fn post_local(
    app: &axum::Router,
    path: &str,
    headers: &[(&str, &str)],
    body: &Value,
) -> (u16, String) {
    use tower::ServiceExt;
    let mut request = axum::http::Request::post(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let answer = app.clone().oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
    (status, String::from_utf8(body.unwrap().into()).unwrap())
}

const LOCAL: (&str, &str) = ("host", "127.0.0.1:8080");

/// No web page reaches a local API: a foreign `Host` and any `Origin` are refused.
async fn only_local(app: &axum::Router, path: &str, body: &Value) {
    for headers in [
        &[("host", "evil.example")][..],
        &[("host", "127.0.0.1.evil.example:8080")],
        &[],
        &[LOCAL, ("origin", "https://evil.example")],
        &[LOCAL, ("origin", "null")],
    ] {
        assert_eq!(
            post_local(app, path, headers, body).await.0,
            403,
            "{headers:?}"
        );
    }
    assert_eq!(post_local(app, "/v1/other", &[LOCAL], body).await.0, 404);
}

/// C0, C7: the Chat Completions API of `clients/openai.rs`: a stream passes unchanged, a plain call
/// gets one JSON answer, and the calls of one conversation or of one `x-session-id` are the
/// requests of one deal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c0_c7_the_local_chat_completions_api() {
    let disk = tempfile::tempdir().unwrap();
    let mut body = json!({"model":"canonical","stream":true,"messages":[
        {"role":"system","content":"s"}, {"role":"user","content":"a"}]});
    let session = tee_buyer::session(&body, None);
    let sse = |text: &str| {
        let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":text},
            "finish_reason":"stop"}]});
        format!("data: {token}\n\ndata: [DONE]\n\n")
    };
    let answers = ["one", "two", "three"].map(|text| Some(http("200 OK", &sse(text))));
    let (chain, client, mut requests) =
        local_client(disk.path(), session.clone(), answers.into()).await;
    let app = chat_api::app(client, &["canonical".into()]);
    let path = "/v1/chat/completions";
    only_local(&app, path, &body).await;
    assert_eq!(
        post_local(&app, path, &[LOCAL], &body).await,
        (200, sse("one"))
    );
    assert_eq!(requests.recv().await.unwrap().1, body);
    body["session_id"] = json!(session);

    body["stream"] = json!(false);
    let messages = body["messages"].as_array_mut().unwrap();
    messages.push(json!({"role":"assistant","content":"one"}));
    messages.push(json!({"role":"user","content":"b"}));
    let (status, answer) = post_local(&app, path, &[("host", "localhost")], &body).await;
    let answer: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(
        (status, &answer["choices"][0]["message"]["content"]),
        (200, &json!("two"))
    );

    body["messages"] = json!([{"role":"user","content":"another start"}]);
    let named = [LOCAL, ("x-session-id", &session[..])];
    assert_eq!(post_local(&app, path, &named, &body).await.0, 200);
    let (number, second, _) = requests.recv().await.unwrap();
    assert!(second.get("session_id").is_none());
    let numbers = [number, requests.recv().await.unwrap().0];
    assert_eq!(numbers, [2, 3], "the requests of one deal");
    assert!(chain
        .sent
        .lock()
        .unwrap()
        .iter()
        .all(|sent| sent.0 != "market.order"));
}

/// C0, C7: the Messages API of `clients/anthropic.rs`: a streamed tool call and a plain answer with
/// its result are requests 1 and 2 of one deal, also when a cache mark moves between them; an error
/// has the form of that API, and what cannot be translated is refused before anything is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c0_c7_the_local_messages_api() {
    let disk = tempfile::tempdir().unwrap();
    let marked = |text: &str| {
        json!([{"type":"text","text":text,
        "cache_control":{"type":"ephemeral"}}])
    };
    let mut body = json!({"model":"canonical","max_tokens":64,"stream":true,
        "system":marked("s"),"thinking":{"type":"adaptive"},"stop_sequences":["x"],
        "tools":[{"name":"weather","description":"d","input_schema":{"type":"object"}}],
        "tool_choice":{"type":"any"},
        "messages":[{"role":"user","content":marked("a")},{"role":"system","content":"m"}]});
    let first = json!({"model":"canonical","messages":[
        {"role":"system","content":"s"},{"role":"user","content":"a"}]});
    let chunk = |choice: Value| format!("data: {}\n\n", json!({"id":"x","choices":[choice]}));
    let call = |call: Value| chunk(json!({"index":0,"delta":{"tool_calls":[call]}}));
    let tool = [
        chunk(json!({"index":0,"delta":{"content":"Let "}})),
        chunk(json!({"index":0,"delta":{"content":"me"}})),
        call(json!({"index":0,"id":"c1","type":"function",
            "function":{"name":"weather","arguments":"{\"at\":"}})),
        call(json!({"index":0,"function":{"arguments":"\"Oslo\"}"}})),
        chunk(json!({"index":0,"delta":{},"finish_reason":"tool_calls"})),
        format!(
            "data: {}\n\n",
            json!({"id":"x","choices":[],"usage":{"prompt_tokens":9,
            "completion_tokens":4,"prompt_tokens_details":{"cached_tokens":2}}})
        ),
        "data: [DONE]\n\n".into(),
    ];
    let plain = chunk(json!({"index":0,"delta":{"content":"Sunny"},"finish_reason":"stop"}));
    let answers = vec![
        Some(http("200 OK", &tool.concat())),
        Some(http("200 OK", &plain)),
        Some(http("402 Payment Required", &own("not_covered"))),
    ];
    let session = tee_buyer::session(&first, None);
    let (chain, client, mut requests) = local_client(disk.path(), session, answers).await;
    let app = chat_api::app(client, &[]);
    let path = "/v1/messages?beta=true";
    only_local(&app, path, &body).await;

    let (status, stream) = post_local(&app, path, &[LOCAL], &body).await;
    assert_eq!(status, 200, "{stream}");
    let mut events = message_events(&stream);
    let mut texts = String::new();
    events.retain(|event| {
        let text = event["delta"]["text"].as_str();
        texts += text.unwrap_or_default();
        text.is_none()
    });
    assert_eq!(texts, "Let me");
    assert_eq!(events[0]["type"], "message_start");
    assert_eq!(events[0]["message"]["model"], "canonical");
    let usage = json!({"input_tokens":7,"cache_creation_input_tokens":null,
        "cache_read_input_tokens":2,"output_tokens":4});
    assert_eq!(
        events[1..],
        [
            json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
            json!({"type":"content_block_stop","index":0}),
            json!({"type":"content_block_start","index":1,"content_block":
                {"type":"tool_use","id":"c1","name":"weather","input":{}}}),
            json!({"type":"content_block_delta","index":1,"delta":
                {"type":"input_json_delta","partial_json":"{\"at\":\"Oslo\"}"}}),
            json!({"type":"content_block_stop","index":1}),
            json!({"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},
                "usage":usage}),
            json!({"type":"message_stop"}),
        ]
    );
    let (n, sent, _) = requests.recv().await.unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        sent,
        json!({"model":"canonical","max_tokens":64,"stream":true,"stop":["x"],
            "tools":[{"type":"function","function":
                {"name":"weather","description":"d","parameters":{"type":"object"}}}],
            "tool_choice":"required",
            "messages":[{"role":"system","content":"s"},{"role":"user","content":"a"},
                {"role":"user","content":"<system-reminder>\nm\n</system-reminder>"}]})
    );

    body["stream"] = json!(false);
    body["messages"] = json!([{"role":"user","content":"a"},
        {"role":"assistant","content":[{"type":"thinking","thinking":"t","signature":"s"},
            {"type":"text","text":"Let me"},
            {"type":"tool_use","id":"c1","name":"weather","input":{"at":"Oslo"}}]},
        {"role":"user","content":[{"type":"tool_result","tool_use_id":"c1","content":marked("+3")},
            {"type":"text","text":"b"}]}]);
    let (status, answer) = post_local(&app, path, &[LOCAL], &body).await;
    let answer: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!((status, &answer["stop_reason"]), (200, &json!("end_turn")));
    assert_eq!(answer["content"], json!([{"type":"text","text":"Sunny"}]));
    let (n, sent, _) = requests.recv().await.unwrap();
    assert_eq!(n, 2, "the next request of the same deal");
    assert_eq!(
        sent["messages"].as_array().unwrap()[2..],
        [
            json!({"role":"assistant","content":"Let me","tool_calls":[{"id":"c1",
                "type":"function","function":{"name":"weather","arguments":"{\"at\":\"Oslo\"}"}}]}),
            json!({"role":"tool","tool_call_id":"c1","content":"+3"}),
            json!({"role":"user","content":"b"}),
        ]
    );

    let (status, answer) = post_local(&app, path, &[LOCAL], &body).await;
    let answer: Value = serde_json::from_str(&answer).unwrap();
    let billing = json!({"type":"error",
        "error":{"type":"billing_error","message":"not_covered"}});
    assert_eq!((status, answer), (402, billing));
    let _ = requests.recv().await.unwrap();

    body["messages"] = json!([{"role":"user","content":[{"type":"image","source":{}}]}]);
    let (status, answer) = post_local(&app, path, &[LOCAL], &body).await;
    assert_eq!(status, 400, "{answer}");
    assert!(answer.contains("invalid_request_error"));
    assert!(requests.try_recv().is_err());
    assert!(chain
        .sent
        .lock()
        .unwrap()
        .iter()
        .all(|sent| sent.0 != "market.order"));
}

/// The events of a Messages stream without its pings.
fn message_events(stream: &str) -> Vec<Value> {
    let mut events = Vec::new();
    for event in stream.split_terminator("\n\n") {
        let (kind, data) = event.split_once('\n').unwrap();
        let data: Value = serde_json::from_str(data.strip_prefix("data: ").unwrap()).unwrap();
        assert_eq!(kind, format!("event: {}", data["type"].as_str().unwrap()));
        if data["type"] != "ping" {
            events.push(data);
        }
    }
    events
}

/// A conversation with tools, as a coding client keeps it: it puts together the answers with the same
/// id. Each request to the seller begins with the one before it, whose text the provider has in its
/// cache. A call with the reason `stop` is a call; one that the token limit or a filter cut is left
/// out, and the client learns why. One with invalid JSON is no error: the client tells the model. A
/// later system message stays at its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_messages_conversation_keeps_its_order() {
    let disk = tempfile::tempdir().unwrap();
    let chunk = |delta: Value, finish: Value| {
        let choice = json!({"index":0,"delta":delta,"finish_reason":finish});
        format!("data: {}\n\n", json!({"id":"x","choices":[choice]}))
    };
    let steps = [
        ("{\"n\":1}", "tool_calls", "tool_use"),
        ("{\"n\":2}", "stop", "tool_use"),
        ("{\"text\":\"a long te", "length", "max_tokens"),
        ("{\"text\":\"a long te", "content_filter", "refusal"),
        ("{\"text\":\"a long te", "stop", "tool_use"),
        ("", "length", "max_tokens"),
        ("{\"n\":5}", "tool_calls", "tool_use"),
    ];
    let answers = (1..).zip(&steps).map(|(step, (arguments, finish, _))| {
        let call = json!({"index":0,"id":format!("c{step}"),"type":"function",
            "function":{"name":"run","arguments":arguments}});
        let text = chunk(json!({"content":format!("Step {step}")}), Value::Null);
        let call = chunk(json!({"tool_calls":[call]}), json!(finish));
        Some(http("200 OK", &(text + &call)))
    });
    let answers = answers.collect();
    let (_chain, client, mut requests) = local_client(disk.path(), "cc-1".into(), answers).await;
    let app = chat_api::app(client, &[]);
    let named = [LOCAL, ("x-claude-code-session-id", "cc-1")];
    let mut history: Vec<(Value, Vec<Value>, Vec<Value>)> = Vec::new();
    let mut before: Vec<Value> = Vec::new();
    for (step, (arguments, _, reason)) in (1..).zip(&steps) {
        let mut messages = vec![
            json!({"role":"user","content":"go"}),
            json!({"role":"system","content":"today"}),
        ];
        for (_, content, results) in &history {
            messages.push(json!({"role":"assistant","content":content}));
            messages.push(json!({"role":"user","content":results}));
        }
        let body = json!({"model":"canonical","max_tokens":9,"stream":true,"system":"s",
            "tools":[{"name":"run","input_schema":{"type":"object"}}],"messages":messages});
        let (status, stream) = post_local(&app, "/v1/messages", &named, &body).await;
        assert_eq!(status, 200, "{stream}");

        let events = message_events(&stream);
        let end = &events[events.len() - 2];
        assert_eq!(end["delta"]["stop_reason"], *reason, "{stream}");
        let mut content = vec![json!({"type":"text","text":format!("Step {step}")})];
        let mut results = vec![json!({"type":"text","text":"go on"})];
        let mut called = events.iter().map(|event| event["content_block"].clone());
        if let Some(mut call) = called.find(|block| block["type"] == "tool_use") {
            let input = events
                .iter()
                .find_map(|event| event["delta"]["partial_json"].as_str());
            call["input"] = serde_json::from_str(input.unwrap()).unwrap();
            let given = serde_json::from_str(arguments);
            let given = given.unwrap_or_else(|_| json!({"INVALID_JSON":arguments}));
            assert_eq!(call["input"], given);
            let id = call["id"].clone();
            results = vec![json!({"type":"tool_result","tool_use_id":id,"content":"done"})];
            content.push(call);
        }
        assert_eq!(content.len() == 2, *reason == "tool_use");
        let id = events[0]["message"]["id"].clone();
        match history.iter_mut().find(|(known, ..)| *known == id) {
            Some((_, answer, answered)) => {
                answer.extend(content);
                answered.extend(results);
            }
            None => history.push((id, content, results)),
        }

        let (_, sent, _) = requests.recv().await.unwrap();
        let tool = json!({"type":"function",
            "function":{"name":"run","parameters":{"type":"object"}}});
        assert_eq!(sent["tools"], json!([tool]));
        let sent = sent["messages"].as_array().unwrap();
        assert!(sent.starts_with(&before), "{sent:?} after {before:?}");
        before = sent.clone();
    }
    assert_eq!(
        before[..3],
        [
            json!({"role":"system","content":"s"}),
            json!({"role":"user","content":"go"}),
            json!({"role":"user","content":"<system-reminder>\ntoday\n</system-reminder>"}),
        ]
    );
    assert_eq!(before.len(), 3 + 2 * 6);
}

/// The Messages API has a null for tokens that the provider did not report, but only for the input and
/// only in a stream; else they are 0. An error that a seller sent with the status 200 is an error in
/// both translated APIs, with the provider's own words.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_local_apis_tell_what_is_missing() {
    let disk = tempfile::tempdir().unwrap();
    let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":"a"},
        "finish_reason":"stop"}]});
    let mut answers = vec![Some(http("200 OK", &format!("data: {token}\n\n"))); 2];
    // The answer of the provider, whole or as a text.
    for raw in [own("no tools"), "no tools".into()] {
        let metadata = json!({ "raw": raw });
        let error = json!({"error":{"message":"overloaded","metadata":metadata}});
        let error = http("200 OK", &format!("data: {error}\n\n"));
        answers.extend(vec![Some(error); 2]);
    }
    let (_chain, client, _requests) = local_client(disk.path(), "s".into(), answers).await;
    let app = chat_api::app(client, &[]);
    let named = [LOCAL, ("x-session-id", "s")];
    let messages = json!({"model":"canonical","max_tokens":9,
        "messages":[{"role":"user","content":"a"}]});
    let with_stream = |body: &Value, stream: bool| {
        let mut body = body.clone();
        body["stream"] = json!(stream);
        body
    };
    let usage = |input: Value| {
        json!({"input_tokens":input,"cache_read_input_tokens":null,
            "cache_creation_input_tokens":null,"output_tokens":0})
    };
    let body = with_stream(&messages, true);
    let (_, stream) = post_local(&app, "/v1/messages", &named, &body).await;
    let events = message_events(&stream);
    assert_eq!(events[events.len() - 2]["usage"], usage(Value::Null));
    let body = with_stream(&messages, false);
    let (_, answer) = post_local(&app, "/v1/messages", &named, &body).await;
    let answer: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(answer["usage"], usage(json!(0)));

    let responses = json!({"model":"canonical","input":"a"});
    for (path, body) in [("/v1/messages", messages), ("/v1/responses", responses)] {
        for stream in [true, false] {
            let body = with_stream(&body, stream);
            let (status, answer) = post_local(&app, path, &named, &body).await;
            let answer: Value = serde_json::from_str(&answer).unwrap();
            let message = &answer["error"]["message"];
            let words = json!("overloaded: no tools");
            assert_eq!((status, message), (502, &words), "{path}");
        }
    }
}

/// The Messages API over a client with the open deal of `session`, which answers `count` times.
async fn local_messages(
    disk: &Path,
    session: String,
    count: usize,
) -> (Arc<Double>, axum::Router, Requests) {
    let end = json!({"id":"x","choices":[{"index":0,"delta":{"content":"ok"},
        "finish_reason":"stop"}]});
    let answers = vec![Some(http("200 OK", &format!("data: {end}\n\n"))); count];
    let (chain, client, requests) = local_client(disk, session, answers).await;
    (chain, chat_api::app(client, &[]), requests)
}

/// C7: the calls of one named coding session are the requests of one deal, whatever their first
/// messages are: its header names the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c7_a_named_coding_session_is_one_deal() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, app, mut requests) = local_messages(disk.path(), "cc-1".into(), 2).await;
    for (n, first) in [(1, "a title"), (2, "the conversation")] {
        let body = json!({"model":"canonical","max_tokens":9,"system":first,
            "messages":[{"role":"user","content":first}]});
        let named = [LOCAL, ("x-claude-code-session-id", "cc-1")];
        let (status, answer) = post_local(&app, "/v1/messages", &named, &body).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(requests.recv().await.unwrap().0, n);
    }
    let sent = chain.sent.lock().unwrap();
    assert!(sent.iter().all(|sent| sent.0 != "market.order"));
}

/// C7: a cache mark on the system text, a message or a tool changes no session key and reaches no
/// seller, so a client without a session header stays in its deal when the marks move.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c7_a_moved_cache_mark_opens_no_deal() {
    let disk = tempfile::tempdir().unwrap();
    let first = json!({"messages":[{"role":"system","content":"s"},{"role":"user","content":"a"}]});
    let session = tee_buyer::session(&first, None);
    let (chain, app, mut requests) = local_messages(disk.path(), session, 2).await;
    let mark = json!({"type":"ephemeral"});
    let marked = |text: &str| json!([{"type":"text","text":text,"cache_control":mark}]);
    let tool = json!({"name":"t","input_schema":{"type":"object"}});
    let mut body = json!({"model":"canonical","max_tokens":9,"system":marked("s"),"tools":[tool],
        "messages":[{"role":"user","content":marked("a")}]});
    body["tools"][0]["cache_control"] = mark.clone();
    let plain = json!({"model":"canonical","max_tokens":9,"system":"s","tools":[tool],
        "messages":[{"role":"user","content":[{"type":"text","text":"a"}]}]});
    for (n, body) in [(1, body), (2, plain)] {
        let (status, answer) = post_local(&app, "/v1/messages", &[LOCAL], &body).await;
        assert_eq!(status, 200, "{answer}");
        let (number, sent, _) = requests.recv().await.unwrap();
        assert_eq!(number, n);
        assert!(!sent.to_string().contains("cache_control"), "{sent}");
    }
    let sent = chain.sent.lock().unwrap();
    assert!(sent.iter().all(|sent| sent.0 != "market.order"));
}

/// The tool search of a client: its placeholder tool goes to no seller, a tool that it loaded is an
/// ordinary tool, and the reference to it in a result is text.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_local_messages_api_takes_tool_search() {
    let disk = tempfile::tempdir().unwrap();
    let (_, app, mut requests) = local_messages(disk.path(), "cc-1".into(), 1).await;
    let body = json!({"model":"canonical","max_tokens":9,"tools":[
        {"name":"WebFetch","description":"d","input_schema":{"type":"object"},"defer_loading":true},
        {"name":"DeferredToolPlaceholder","input_schema":{"type":"object"},"defer_loading":true}],
        "messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"c1",
            "content":[{"type":"tool_reference","tool_name":"WebFetch"}]}]}]});
    let named = [LOCAL, ("x-session-id", "cc-1")];
    let (status, answer) = post_local(&app, "/v1/messages", &named, &body).await;
    assert_eq!(status, 200, "{answer}");
    let (_, sent, _) = requests.recv().await.unwrap();
    assert_eq!(
        sent["tools"],
        json!([{"type":"function","function":{"name":"WebFetch","description":"d",
            "parameters":{"type":"object"}}}])
    );
    assert_eq!(
        sent["messages"],
        json!([{"role":"tool","tool_call_id":"c1","content":"found the tool \"WebFetch\""}])
    );
}

/// The events of a Responses stream, each with its kind twice and the next number, without those that
/// only repeat the state.
fn response_events(stream: &str) -> Vec<(String, Value)> {
    let mut events = Vec::new();
    for (number, event) in stream.split_terminator("\n\n").enumerate() {
        let (kind, data) = event.split_once('\n').unwrap();
        let mut data: Value = serde_json::from_str(data.strip_prefix("data: ").unwrap()).unwrap();
        let data = data.as_object_mut().unwrap();
        let of = data.remove("type").unwrap();
        assert_eq!(kind, format!("event: {}", of.as_str().unwrap()));
        assert_eq!(data.remove("sequence_number"), Some(json!(number)));
        if of != "response.in_progress" {
            events.push((of.as_str().unwrap().into(), json!(data)));
        }
    }
    events
}

/// C0, C7: the Responses API of `clients/responses.rs`, called as a coding tool does: a streamed text
/// with two tool calls, one of a namespace, and a plain answer with their results are requests 1 and 2
/// of the deal that the header `session-id` names. An error passes unchanged. What needs a stored
/// response or has no translation is refused before anything is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c0_c7_the_local_responses_api() {
    let disk = tempfile::tempdir().unwrap();
    let text = |role: &str, text: &str| {
        let kind = if role == "assistant" {
            "output_text"
        } else {
            "input_text"
        };
        json!({"type":"message","role":role,"content":[{"type":kind,"text":text}]})
    };
    let schema = json!({"type":"object","properties":{"cmd":{"type":"string"}}});
    let function = |name: &str| json!({"type":"function","name":name,"description":"d","strict":false,"parameters":schema});
    let mut body = json!({"model":"canonical","stream":true,"store":false,
        "instructions":"base","reasoning":{"summary":"auto"},"prompt_cache_key":"k",
        "include":["reasoning.encrypted_content"],"tool_choice":"auto","parallel_tool_calls":true,
        "tools":[function("exec_command"),{"type":"namespace","name":"mcp__maps","description":"m",
            "tools":[function("find")]}],
        "input":[text("developer","rules"),text("user","a")]});
    let chunk = |choice: Value| format!("data: {}\n\n", json!({"id":"x","choices":[choice]}));
    let call = |index: u8, id: &str, name: &str| {
        chunk(
            json!({"index":0,"delta":{"tool_calls":[{"index":index,"id":id,"type":"function",
            "function":{"name":name,"arguments":"{\"cmd\":\"ls\"}"}}]}}),
        )
    };
    let tokens = json!({"prompt_tokens":9,"completion_tokens":4,
        "prompt_tokens_details":{"cached_tokens":2,"cache_write_tokens":3},
        "completion_tokens_details":{"reasoning_tokens":1}});
    let end = format!(
        "data: {}\n\n",
        json!({"id":"x","choices":[],"usage":tokens})
    );
    let first = [
        chunk(json!({"index":0,"delta":{"reasoning":"hm"}})),
        chunk(json!({"index":0,"delta":{"content":"Let me"}})),
        call(0, "c1", "exec_command"),
        call(1, "c2", "mcp__maps__find"),
        chunk(json!({"index":0,"delta":{},"finish_reason":"tool_calls"})),
        end.clone(),
        "data: [DONE]\n\n".into(),
    ];
    let plain = chunk(json!({"index":0,"delta":{"content":"done"},"finish_reason":"stop"})) + &end;
    let answers = vec![
        Some(http("200 OK", &first.concat())),
        Some(http("200 OK", &plain)),
        Some(http("402 Payment Required", &own("not_covered"))),
    ];
    let (chain, client, mut requests) = local_client(disk.path(), "cx-1".into(), answers).await;
    let app = chat_api::app(client, &[]);
    let path = "/v1/responses";
    only_local(&app, path, &body).await;
    let named = [LOCAL, ("session-id", "cx-1")];

    let (status, stream) = post_local(&app, path, &named, &body).await;
    assert_eq!(status, 200, "{stream}");
    let mut events = response_events(&stream);
    let (kind, last) = events.pop().unwrap();
    assert_eq!(kind, "response.completed");
    let (kind, start) = events.remove(0);
    assert_eq!(kind, "response.created");
    let mut done = last["response"].clone();
    let id = done["id"]
        .as_str()
        .unwrap()
        .strip_prefix("resp_")
        .unwrap()
        .to_owned();
    assert_eq!(
        id,
        format!("{}_1", hex::encode(&self::stream(0x24)[32..36]))
    );
    let item = |kind: &str, name: Value, call_id: &str, index: u8| {
        let mut item = json!({"type":"function_call","id":format!("fc_{id}_{index}"),
            "call_id":call_id,"name":name,"arguments":"{\"cmd\":\"ls\"}","status":"completed"});
        if !kind.is_empty() {
            item["namespace"] = json!(kind);
        }
        item
    };
    let part = |text: &str| json!({"type":"output_text","text":text,"annotations":[]});
    let message = |status: &str, content: Value| {
        json!({"type":"message","id":format!("msg_{id}"),"role":"assistant","status":status,
            "content":content})
    };
    let output = [
        message("completed", json!([part("Let me")])),
        item("", json!("exec_command"), "c1", 0),
        item("mcp__maps", json!("find"), "c2", 1),
    ];
    let of_text = json!({"item_id":format!("msg_{id}"),"output_index":0,"content_index":0});
    let in_text = |field: &str, value: Value| {
        let mut data = of_text.clone();
        data[field] = value;
        data
    };
    let mut expected = vec![
        (
            "output_item.added",
            json!({"output_index":0,"item":message("in_progress", json!([]))}),
        ),
        ("content_part.added", in_text("part", part(""))),
        ("output_text.delta", in_text("delta", json!("Let me"))),
        ("output_text.done", in_text("text", json!("Let me"))),
        ("content_part.done", in_text("part", part("Let me"))),
        (
            "output_item.done",
            json!({"output_index":0,"item":output[0]}),
        ),
    ];
    for (index, item) in (1..).zip(&output[1..]) {
        let mut opened = item.clone();
        opened["arguments"] = json!("");
        opened["status"] = json!("in_progress");
        let (id, arguments) = (&item["id"], &item["arguments"]);
        expected.extend([
            (
                "output_item.added",
                json!({"output_index":index,"item":opened}),
            ),
            (
                "function_call_arguments.delta",
                json!({"item_id":id,"output_index":index,"delta":arguments}),
            ),
            (
                "function_call_arguments.done",
                json!({"item_id":id,"output_index":index,"arguments":arguments}),
            ),
            (
                "output_item.done",
                json!({"output_index":index,"item":item}),
            ),
        ]);
    }
    let expected = expected.into_iter();
    let expected: Vec<_> = expected
        .map(|(kind, data)| (format!("response.{kind}"), data))
        .collect();
    assert_eq!(events, expected);
    let usage = json!({"input_tokens":9,"output_tokens":4,"total_tokens":13,
        "input_tokens_details":{"cached_tokens":2,"cache_write_tokens":3},
        "output_tokens_details":{"reasoning_tokens":1}});
    assert_eq!(done["output"], json!(output));
    assert_eq!(done["usage"], usage);
    // The first event has the same response, still without its answer.
    for (field, value) in [
        ("status", json!("in_progress")),
        ("output", json!([])),
        ("usage", Value::Null),
    ] {
        done[field] = value;
    }
    assert_eq!(start["response"], done);

    let (n, sent, _) = requests.recv().await.unwrap();
    assert_eq!(n, 1);
    let chat = |name: &str| {
        json!({"type":"function","function":{"name":name,"description":"d","strict":false,
            "parameters":schema}})
    };
    assert_eq!(
        sent,
        json!({"model":"canonical","stream":true,"tool_choice":"auto",
            "tools":[chat("exec_command"),chat("mcp__maps__find")],
            "messages":[{"role":"system","content":"base\n\nrules"},{"role":"user","content":"a"}]})
    );

    let again = body["input"].as_array_mut().unwrap();
    again.push(json!({"type":"reasoning","summary":[],"encrypted_content":null}));
    again.extend(output);
    again.push(json!({"type":"function_call_output","call_id":"c1","output":"files"}));
    again.push(json!({"type":"function_call_output","call_id":"c2",
        "output":[{"type":"input_text","text":"Oslo"}]}));
    again.push(text("developer", "late"));
    for (field, value) in [
        ("stream", json!(false)),
        ("max_output_tokens", json!(64)),
        ("reasoning", json!({"effort":"high"})),
        ("parallel_tool_calls", json!(false)),
        (
            "tool_choice",
            json!({"type":"function","name":"find","namespace":"mcp__maps"}),
        ),
        (
            "text",
            json!({"format":{"type":"json_schema","name":"n","strict":true,"schema":schema}}),
        ),
    ] {
        body[field] = value;
    }
    let (status, answer) = post_local(&app, path, &named, &body).await;
    let mut answer: Value = serde_json::from_str(&answer).unwrap();
    assert!(answer["created_at"].as_u64().unwrap() > 1_700_000_000);
    answer["created_at"].take();
    let id = id.replace("_1", "_2");
    let expected = json!({"id":format!("resp_{id}"),"object":"response","created_at":null,
        "status":"completed","model":"canonical","error":null,"incomplete_details":null,
        "previous_response_id":null,"store":false,"usage":usage,
        "output":[{"type":"message","id":format!("msg_{id}"),"role":"assistant",
            "status":"completed","content":[part("done")]}]});
    assert_eq!((status, answer), (200, expected));
    let (n, sent, _) = requests.recv().await.unwrap();
    assert_eq!(n, 2, "the next request of the same deal");
    let of = |id: &str, name: &str| json!({"id":id,"type":"function","function":{"name":name,"arguments":"{\"cmd\":\"ls\"}"}});
    assert_eq!(
        sent["messages"].as_array().unwrap()[2..],
        [
            json!({"role":"assistant","content":"Let me",
                "tool_calls":[of("c1", "exec_command"), of("c2", "mcp__maps__find")]}),
            json!({"role":"tool","tool_call_id":"c1","content":"files"}),
            json!({"role":"tool","tool_call_id":"c2","content":"Oslo"}),
            json!({"role":"user","content":"<system-reminder>\nlate\n</system-reminder>"}),
        ]
    );
    let choice = json!({"type":"function","function":{"name":"mcp__maps__find"}});
    let format = json!({"type":"json_schema",
        "json_schema":{"name":"n","strict":true,"schema":schema}});
    // The SDK asks each seller for a stream.
    for (field, value) in [
        ("stream", json!(true)),
        ("max_tokens", json!(64)),
        ("reasoning_effort", json!("high")),
        ("parallel_tool_calls", json!(false)),
        ("tool_choice", choice),
        ("response_format", format),
    ] {
        assert_eq!(sent[field], value, "{field}");
    }

    let (status, answer) = post_local(&app, path, &named, &body).await;
    assert_eq!((status, answer), (402, own("not_covered")));
    let _ = requests.recv().await.unwrap();

    let image = json!([{"role":"user","content":[{"type":"input_image","image_url":"data:"}]}]);
    for (field, value, reason) in [
        ("store", json!(true), "store"),
        ("background", json!(true), "background"),
        (
            "previous_response_id",
            json!("resp_1"),
            "previous_response_id",
        ),
        ("tools", json!([{"type":"web_search"}]), "web_search"),
        (
            "tools",
            json!([{"type":"custom","name":"apply_patch"}]),
            "custom",
        ),
        ("input", image, "input_image"),
        (
            "input",
            json!([{"type":"web_search_call"}]),
            "web_search_call",
        ),
        ("input", Value::Null, "invalid content"),
    ] {
        let mut body = body.clone();
        body[field] = value;
        let (status, answer) = post_local(&app, path, &named, &body).await;
        assert_eq!(status, 400, "{answer}");
        let answer: Value = serde_json::from_str(&answer).unwrap();
        let message = answer["error"]["message"].as_str().unwrap();
        assert!(message.contains(reason), "{message}");
    }
    assert!(requests.try_recv().is_err());
    let sent = chain.sent.lock().unwrap();
    assert!(sent.iter().all(|sent| sent.0 != "market.order"));
}

/// A model that calls a tool without parameters can write no arguments or `null`. Both translated APIs
/// give an empty object then, which a coding tool runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tool_call_without_arguments_has_an_empty_object() {
    let disk = tempfile::tempdir().unwrap();
    let written = ["", " ", "null", "{}"];
    let answers = written.iter().map(|arguments| {
        let call = json!({"index":0,"id":"c1","type":"function",
            "function":{"name":"run","arguments":arguments}});
        let choice = json!({"index":0,"delta":{"tool_calls":[call]},"finish_reason":"tool_calls"});
        let answer = json!({"id":"x","choices":[choice]});
        Some(http("200 OK", &format!("data: {answer}\n\n")))
    });
    let answers = answers.clone().chain(answers).collect();
    let (_chain, client, _requests) = local_client(disk.path(), "s".into(), answers).await;
    let app = chat_api::app(client, &[]);
    let named = [LOCAL, ("x-session-id", "s")];
    let messages = json!({"model":"canonical","max_tokens":9,
        "messages":[{"role":"user","content":"a"}]});
    let responses = json!({"model":"canonical","input":"a"});
    for (path, body) in [("/v1/messages", messages), ("/v1/responses", responses)] {
        for arguments in written {
            let (status, answer) = post_local(&app, path, &named, &body).await;
            assert_eq!(status, 200, "{answer}");
            let answer: Value = serde_json::from_str(&answer).unwrap();
            let given = match path {
                "/v1/messages" => answer["content"][0]["input"].to_string(),
                _ => answer["output"][0]["arguments"].as_str().unwrap().into(),
            };
            assert_eq!(given, "{}", "{path} {arguments:?}");
        }
    }
}

/// A Responses stream that the token limit or a filter cut is `incomplete` and has no tool call that
/// was cut, which a coding tool would run; one without a whole answer is `failed` with its reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_responses_stream_tells_how_it_ended() {
    let disk = tempfile::tempdir().unwrap();
    let token = |finish: Value| {
        let choice = json!({"index":0,"delta":{"content":"a"},"finish_reason":finish});
        format!("data: {}\n\n", json!({"id":"x","choices":[choice]}))
    };
    let open = token(Value::Null);
    let call = json!({"index":0,"id":"c1","type":"function",
        "function":{"name":"run","arguments":"{\"text\":\"a long te"}});
    let cut = |finish: &str| {
        let choice = json!({"index":0,"delta":{"tool_calls":[call]},"finish_reason":finish});
        let cut = json!({"id":"x","choices":[choice]});
        http("200 OK", &format!("{open}data: {cut}\n\n"))
    };
    let answers = vec![
        http("200 OK", &token(json!("length"))),
        cut("length"),
        cut("content_filter"),
        http("200 OK", &format!("{open}data: {}\n\n", own("overloaded"))),
        format!("HTTP/1.1 200 OK\r\ncontent-length: 9999\r\n\r\n{open}"),
    ];
    let answers = answers.into_iter().map(Some).collect();
    let (_chain, client, _requests) = local_client(disk.path(), "cx-1".into(), answers).await;
    let app = chat_api::app(client, &[]);
    let body = json!({"model":"canonical","stream":true,"input":"a","session_id":"cx-1"});
    let limit = json!({"reason":"max_output_tokens"});
    let filter = json!({"reason":"content_filter"});
    let failed = |reason: &str| json!({"code":"server_error","message":reason});
    for (status, field, value) in [
        ("incomplete", "incomplete_details", limit.clone()),
        ("incomplete", "incomplete_details", limit),
        ("incomplete", "incomplete_details", filter),
        ("failed", "error", failed("overloaded")),
        ("failed", "error", failed("the answer broke off")),
    ] {
        let (_, stream) = post_local(&app, "/v1/responses", &[LOCAL], &body).await;
        assert!(!stream.contains("function_call"), "{stream}");
        let (kind, last) = response_events(&stream).pop().unwrap();
        assert_eq!(kind, format!("response.{status}"));
        assert_eq!(last["response"]["status"], status);
        assert_eq!(last["response"][field], value);
        assert_eq!(last["response"]["usage"], Value::Null);
    }
}

/// The tokens read from a cache and those written to it are parts of the input. The Messages API counts
/// them beside its input, so its three numbers are the whole input, whatever was reported. What was not
/// reported is null, not 0. The Responses API has its details only with a number of read tokens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_local_apis_count_each_input_token_once() {
    let disk = tempfile::tempdir().unwrap();
    let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":"a"}}]});
    let cases = [
        (
            json!({"cached_tokens":2,"cache_write_tokens":3}),
            json!([4, 2, 3]),
            json!({"cached_tokens":2,"cache_write_tokens":3}),
        ),
        (
            json!({"cached_tokens":0,"cache_write_tokens":0}),
            json!([9, 0, 0]),
            json!({"cached_tokens":0,"cache_write_tokens":0}),
        ),
        (
            json!({"cached_tokens":2}),
            json!([7, 2, null]),
            json!({"cached_tokens":2}),
        ),
        (
            json!({"cache_write_tokens":3}),
            json!([6, null, 3]),
            Value::Null,
        ),
        (Value::Null, json!([9, null, null]), Value::Null),
        // More than the input: the parts cannot be right.
        (
            json!({"cached_tokens":8,"cache_write_tokens":3}),
            json!([9, null, null]),
            json!({"cached_tokens":8,"cache_write_tokens":3}),
        ),
    ];
    let mut answers = Vec::new();
    for (details, ..) in &cases {
        let usage =
            json!({"prompt_tokens":9,"completion_tokens":4,"prompt_tokens_details":details});
        let end = json!({"id":"x","choices":[],"usage":usage});
        let answer = http("200 OK", &format!("data: {token}\n\ndata: {end}\n\n"));
        answers.extend([Some(answer.clone()), Some(answer)]);
    }
    let (_chain, client, _requests) = local_client(disk.path(), "s".into(), answers).await;
    let app = chat_api::app(client, &[]);
    let named = [LOCAL, ("x-session-id", "s")];
    for (_, messages, responses) in cases {
        let body = json!({"model":"canonical","max_tokens":9,
            "messages":[{"role":"user","content":"a"}]});
        let (_, answer) = post_local(&app, "/v1/messages", &named, &body).await;
        let usage = &serde_json::from_str::<Value>(&answer).unwrap()["usage"];
        let counts = [
            "input_tokens",
            "cache_read_input_tokens",
            "cache_creation_input_tokens",
        ];
        assert_eq!(json!(counts.map(|count| usage[count].clone())), messages);
        assert_eq!(usage["output_tokens"], 4);

        let body = json!({"model":"canonical","input":"a"});
        let (_, answer) = post_local(&app, "/v1/responses", &named, &body).await;
        let usage = &serde_json::from_str::<Value>(&answer).unwrap()["usage"];
        assert_eq!(
            *usage,
            json!({"input_tokens":9,"output_tokens":4,"total_tokens":13,
            "input_tokens_details":responses,"output_tokens_details":null})
        );
    }
}

/// C6, S5: `close` tells until when it waits, once a minute; the amounts and times are in words.
#[test]
fn c6_the_ready_program_tells_how_long_a_close_takes() {
    use buy_on_network::{clock, waiting};
    use sdk::shell;
    assert_eq!(shell(0), "0 SHELL (0 units)");
    assert_eq!(shell(7_546_525), "0.007546525 SHELL (7546525 units)");
    assert_eq!(shell(20_000_000_000), "20 SHELL (20000000000 units)");
    let local = clock(NOW + 1200);
    assert_eq!((local.len(), clock(u64::MAX)), (19, u64::MAX.to_string()));

    let deal = hex::encode([[0x51; 32], [0x52; 32]].concat());
    let mut view = View {
        events: Vec::new(),
        now: NOW,
    };
    assert_eq!(waiting(&view, Some(&deal), false), "closing deal 52525252");
    view.events.push(Event {
        id: vec![1],
        source: hex::decode(&deal).unwrap().try_into().unwrap(),
        name: "tee.stream.closing".into(),
        data: json!({"ends_at":NOW + 1200,"reason":0}),
        block_time: NOW,
    });
    let mut lines = BTreeSet::new();
    for now in NOW..=NOW + 1200 {
        view.now = now;
        lines.insert(waiting(&view, Some(&deal), false));
    }
    let line = |left| {
        format!(
            "deal 52525252 closes at {local}; until then its seller can send its last bills, \
             minutes left: {left}"
        )
    };
    assert_eq!(lines, (0..=20).map(line).collect());
    view.now = NOW + 1201;
    let ending = "deal 52525252: its closing time has passed, waiting for its end";
    assert_eq!(waiting(&view, Some(&deal), false), ending);
}

/// W1: the network's fees of the wallet's messages, of the balances of a real close. They are not
/// told when another payment moved money, or before all that came back is in the balance.
#[test]
fn w1_the_ready_program_tells_the_fees_of_the_wallets_messages() {
    let event = |name: &str, field: &str, amount: &str, block_time| Event {
        id: Vec::new(),
        source: WALLET,
        name: name.into(),
        data: json!({field:amount}),
        block_time,
    };
    let events = vec![
        event("tee.deal.ended", "refunded", "7", NOW),
        event("tee.deal.ended", "refunded", "6498063", NOW + 1),
    ];
    let mut view = View {
        events,
        now: NOW + 1,
    };
    let fees = |view: &View, since, after| {
        buy_on_network::message_fees(view, since, [4_982_204_561, after])
    };
    assert_eq!(fees(&view, NOW, 4_988_021_681), Some(680_943));
    assert_eq!(fees(&view, NOW, 4_988_021_681 - 6_498_063), None);
    assert_eq!(fees(&view, NOW + 1, 4_982_204_000), None);
    assert_eq!(fees(&view, 0, 4_988_021_681), None, "no view before");
    view.events
        .push(event("tee.stream.funded", "amount", "1", NOW + 1));
    assert_eq!(fees(&view, NOW, 4_988_021_681), None);
}
