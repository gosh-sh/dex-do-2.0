//! The buyer client of market 5.9: its rules, and the one `Buyer` that reaches the chain through
//! `Wallet`.
use super::*;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
pub(super) use tee_buyer::*;
use tee_market_api::{book::RetainedBookRecord, Decode, RateLine, Rates, ReclaimArgs};
use tee_miner_provider_api::prices::PriceList as _;
use tee_seller::{k1, method_id, Event, Fees};

mod answer_rules;
/// The ready buyer program, whose own functions the test below runs.
#[allow(dead_code)]
#[path = "../../../tee-buyer/examples/buy_on_network.rs"]
mod buy_on_network;

/// The local chat APIs, whose router the tests below call.
#[allow(dead_code)]
#[path = "../../../../clients/main.rs"]
mod chat_api;
mod session_rules;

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

pub(super) fn sign(key: &SigningKey, message: &[u8]) -> [u8; 64] {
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
    for address in ["seller.example:1024", "[::1]:65535", longest.as_str()] {
        assert_eq!(mine(address.as_bytes()).unwrap(), address);
    }
    for address in [
        "seller.example:1023",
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
    let answer = preimage(6, [10, 5, 7, 1, 2]);
    let cert = deal.certificate(7, &signed(&miner, &answer)).unwrap();
    // The input is 10 with the cached tokens and both writes.
    assert_eq!(
        tee_miner_provider_api::prices::pairs(&cert.usage),
        [(1, 7), (2, 1), (3, 2), (4, 5)]
    );
    assert_eq!((cert.first_token_ms, cert.generation_ms), (5, 6));
    assert_eq!((cert.status, cert.code), (6, 502));
    let changed = |at: usize| {
        let mut preimage = answer.clone();
        preimage[at] ^= 1;
        preimage
    };
    let lines = |status: u8, counts: &[(u16, u32)]| {
        let mut preimage = preimage(status, [0; 5]);
        preimage[112] = counts.len() as u8;
        for (line, count) in counts {
            preimage.extend_from_slice(&line.to_be_bytes());
            preimage.extend_from_slice(&count.to_be_bytes());
        }
        preimage
    };
    let other = SigningKey::from_bytes(&[0x14; 32]);
    for (n, cert, reason) in [
        (7, signed(&miner, &changed(0)), "preimage"),
        (7, signed(&miner, &answer[..answer.len() - 1]), "preimage"),
        (7, signed(&other, &answer), "signature"),
        (7, signed(&miner, &changed(4)), "signature"),
        (8, signed(&miner, &answer), "context"),
        (7, signed(&miner, &changed(36)), "context"),
        (7, signed(&miner, &changed(68)), "model"),
        (7, signed(&miner, &preimage(2, [1, 1, 0, 0, 0])), "preimage"),
        // T §12.3: each used line stands once, in order and with a count, and a refusal has none.
        (7, signed(&miner, &lines(1, &[(4, 1), (0, 1)])), "preimage"),
        (7, signed(&miner, &lines(1, &[(4, 1), (4, 1)])), "preimage"),
        (7, signed(&miner, &lines(1, &[(4, 0)])), "preimage"),
        (7, signed(&miner, &preimage(4, [1, 0, 0, 0, 0])), "preimage"),
        (7, signed(&miner, &preimage(4, [0, 0, 0, 1, 0])), "preimage"),
        (7, signed(&miner, &preimage(4, [0, 0, 0, 0, 1])), "preimage"),
    ] {
        assert_eq!(deal.certificate(n, &cert).unwrap_err(), reason);
    }
    for status in [3, 4, 5] {
        let cert = signed(&miner, &preimage(status, [0; 5]));
        assert_eq!(deal.refusal(7, &refused(cert)).unwrap().status, status);
    }
    let paid = refused(signed(&miner, &answer));
    assert_eq!(deal.refusal(7, &paid).unwrap_err(), "status");
    assert_eq!(deal.refusal(7, &json!({})).unwrap_err(), "preimage");
}

/// Formal case TM-17.N10, technical sections 12.1 and 12.3, market S2/S4: the miner's signature
/// covers all bytes of the TMU5 preimage. Under the original signature, a change of any one
/// byte of the preimage, a token count included, or of the signature is refused; the unchanged
/// certificate is accepted.
#[test]
fn tm17_n10_a_change_of_any_byte_of_a_signed_certificate_is_refused() {
    let miner = SigningKey::from_bytes(&[0x12; 32]);
    let deal = deal(&miner);
    let answer = preimage(&deal, 1, [10, 5, 2, 3, 4], 200);
    assert_eq!(answer.len(), 113 + 5 * 6);
    let sig = sign(&miner, &answer);
    let cert = |preimage: &[u8], sig: &[u8]| json!({"preimage":hex::encode(preimage),"sig":hex::encode(sig)});
    let accepted = deal.certificate(7, &cert(&answer, &sig)).unwrap();
    assert_eq!(accepted.status, 1);
    let counts = [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5)];
    assert_eq!(
        tee_miner_provider_api::prices::pairs(&accepted.usage),
        counts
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
///
/// `tokens`: input, output, cached, short and long cache write.
fn preimage(deal: &Deal, status: u8, tokens: [u32; 5], code: u16) -> Vec<u8> {
    let context = [
        b"tee-market/v1/context\0".as_slice(),
        &deal.stream,
        &7u64.to_be_bytes(),
    ];
    let mut preimage = [b"TMU5".as_slice(), &deal.miner].concat();
    preimage.extend_from_slice(&Sha256::digest(context.concat()));
    preimage.extend_from_slice(&Sha256::digest("canonical"));
    for number in [5u32, 6] {
        preimage.extend_from_slice(&number.to_be_bytes());
    }
    preimage.push(status);
    preimage.extend_from_slice(&code.to_be_bytes());
    let [input, output, cached, short, long] = tokens;
    let counts = [
        input.saturating_sub(cached + short + long),
        cached,
        short,
        long,
        output,
    ];
    let used: Vec<_> = (0u16..)
        .zip(counts)
        .filter(|(_, count)| *count > 0)
        .collect();
    preimage.extend_from_slice(&(used.len() as u16).to_be_bytes());
    for (line, count) in used {
        preimage.extend_from_slice(&line.to_be_bytes());
        preimage.extend_from_slice(&count.to_be_bytes());
    }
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
            &preimage(&deal, if code == 429 { 3 } else { 4 }, [0; 5], code),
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
        &preimage(&deal, 4, [0; 5], 401),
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
        json!({"content":null,"reasoning_content":"a"}),
        json!({"tool_calls":[{"index":0}]}),
    ] {
        assert!(token(delta));
    }
    for delta in [
        json!({"role":"assistant"}),
        json!({"content":"","reasoning":null,"tool_calls":[]}),
        json!({"content":null,"reasoning_content":""}),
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
    let client = client(deal.tls_spki_sha256, &deal.keys.sign);
    // The seller's answer to request 7, which then ends, breaks, falls silent or outlasts its deal.
    let over = tokio::sync::Notify::new();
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
                "outlasts its deal" => {
                    over.notify_one();
                    std::future::pending().await
                }
                _ => std::future::pending().await,
            }
            std::future::pending().await
        };
        let request = deal.request(&client, &at, 7);
        tokio::select! {
            answer = first_token(request, over.notified()) => answer,
            answer = seller => answer,
        }
    };
    let event = |event: Value| format!("data: {event}\n\n");
    let role = event(json!({"choices":[{"delta":{"role":"assistant"}}]}));
    let token = event(json!({"choices":[{"delta":{"content":"a"}}]}));
    let begun = format!(": keep-alive\n\n{role}");
    for then in ["outlasts its deal", "breaks", "ends"] {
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
        let terminal = refused(signed(&miner, &preimage(&deal, 4, [0; 5], code)));
        let stream = begun.clone() + &provider_error + &event(terminal) + "data: [DONE]\n\n";
        let error = answer("200 OK", &stream, "ends").await;
        assert_eq!(deal.after(7, &error), Some(next));
    }
    let busy = refused(signed(&miner, &preimage(&deal, 3, [0; 5], 429))).to_string();
    let busy = answer("429 Too Many Requests", &busy, "ends").await;
    assert_eq!(deal.after(7, &busy), Some(Next::Move));
    // §2 "failure", P9: no connection, so no seller read the request.
    drop(listener);
    let unread = first_token(deal.request(&client, &at, 7), std::future::pending()).await;
    assert!(matches!(unread, Answer::Error(503, _)), "{unread:?}");
    assert_eq!(deal.after(7, &unread), Some(Next::Move));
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
        ..Money::new(one_row([1_000_000, 250_000, 2_000_000], 100), 50, &FEES)
    };
    // G8: the reserve of G3, its commission and the payout it may still need.
    assert_eq!(money.cost(None), 200 + 1 + 3);
    assert_eq!(money.cost(Some(10)), 110 + 1 + 3);
    assert_eq!(money.top_up(), None);
    let keep = tee_market_api::economics::invoice_keep();
    let target = 2_000_000 + 10_000 + 3;
    money.event("tee.stream.funded", &json!({"amount":"0"}));
    money.balance = keep + 204;
    assert_eq!(money.top_up(), None);
    money.open.insert(1, money.cost(Some(10)));
    let amount = money.top_up().unwrap();
    assert_eq!(amount, target - (204 - 114));
    // One `next` at a time.
    assert_eq!(money.top_up(), None);
    money.event("tee.stream.funded", &json!({"amount":amount.to_string()}));
    money.balance += amount;
    assert_eq!(money.free(), target as i128);
    // A closed request frees its cost; what it paid is gone from the actual balance.
    let closed = |n: u64, status: u8, amount: u64| json!({"n":n,"status":status,"amount":amount.to_string()});
    money.event("tee.request.closed", &closed(1, 1, 20));
    money.balance -= 20 + 1 + 3;
    assert_eq!(money.free(), target as i128 + 114 - 20 - 1 - 3);
    money.open.insert(2, 204);
    money.event("tee.request.closed", &closed(2, 6, 20));
    money.balance -= 20 + 1 + 3;
    money.event("tee.request.closed", &closed(3, 4, 0));
    money.open.remove(&4);
    assert_eq!(money.free(), target as i128 + 114 - 2 * (20 + 1 + 3));
    // None to a closing deal.
    money.open.insert(12, target);
    money.event("tee.stream.closing", &json!({}));
    assert_eq!(money.top_up(), None);
}

#[test]
fn g8_buyer_request_cost_omits_the_payout_at_a_zero_principal_bound() {
    let money = Money {
        ..Money::new(one_row([0, 0, 2_000_000], 100), 50, &FEES)
    };
    assert_eq!(money.cost(Some(0)), 0);
    assert_eq!(money.cost(Some(1)), 2 + 1 + 3);
    assert_eq!(money.cost(None), 200 + 1 + 3);
}

#[test]
fn g8_coverage_is_the_actual_balance_less_the_open_admitted_work() {
    let mut money = Money::new(one_row([1_000_000, 250_000, 2_000_000], 100), 50, &FEES);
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
    // Restore the deposit net of all open work.
    let amount = money.top_up().unwrap();
    assert_eq!(amount, 2_010_003);
    money.balance += amount;
    money.open.clear();
    assert_eq!(money.free(), (amount + 2 * cost) as i128);
}

#[test]
fn g8_c10_free_money_is_the_actual_balance_less_unsettled_admitted_work() {
    let mut money = Money {
        balance: tee_market_api::economics::invoice_keep() + 10 * 204,
        ..Money::new(one_row([1_000_000, 250_000, 2_000_000], 100), 50, &FEES)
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
/// owner minimum is not free money, and the deal gets its `next`.
#[test]
fn g8_c10_the_buyers_active_minimum_is_not_free_money() {
    let mut money = Money::new(one_row([1_000_000, 250_000, 2_000_000], 100), 50, &FEES);
    let cost = money.cost(None);
    let keep = tee_market_api::economics::invoice_keep();
    money.event("tee.stream.funded", &json!({"amount":"0"}));
    money.balance = keep + 2 * cost - 1;
    assert_eq!(money.free(), 2 * cost as i128 - 1);
    assert_eq!(money.top_up(), None);
    // The automatic funding calculation includes the owner minimum.
    money.balance = 3 * cost;
    assert!(money.free() < cost as i128);
    let amount = money.top_up().unwrap();
    assert_eq!(amount, keep + 2_010_003 - 3 * cost);
    money.balance += amount;
    assert_eq!(money.free(), 2_010_003);
}

const NOW: u64 = 1_800_000_000;
/// The native charges of the fixture market.
const FEES: Fees = Fees {
    rent_per_day: 86_400,
    payout: 3,
    invoice_report: 0,
    work: 4,
    deploy: 11,
};
/// T §4: canonical endpoints of the fixture offers.
pub(super) const BENCH: &str = "https://bench.example/v1";
const OTHER: &str = "https://other.example/v1";

/// P2: the one row of `[input, cached, output]` up to `length`: both write prices are the input
/// price and no cache time is stated.
pub(super) fn one_row([input, cached, output]: [u64; 3], length: u32) -> Rates {
    let text = Sha256::digest(LIST_TEXT).into();
    Rates::chat(text, &[(length, [input, cached, input, input, output])])
}
/// G12: the text of the price lists here.
pub(super) const LIST_TEXT: &[u8] = br#"{"op":["/chat/completions"],"cache_s":[0,0]}"#;

/// G12: the bytes of `rates`: the hash of the text, the number of lines and each line, all numbers
/// big-endian.
fn rate_bytes(rates: &Rates) -> Vec<u8> {
    tee_market_api::Encode::to_bytes(rates)
}

pub(super) fn offer(seller: u8, output_price: u64, length: u32) -> Offer {
    offer_for(seller, BENCH, output_price, length)
}

fn offer_for(seller: u8, provider: &str, output_price: u64, length: u32) -> Offer {
    let key = SigningKey::from_bytes(&[seller; 32]);
    Offer {
        seller_wallet: [seller; 64],
        miner_pubkey: key.verifying_key().to_bytes(),
        tls_spki_sha256: TLS,
        rates: one_row([output_price / 2, output_price / 8, output_price], length),
        provider: provider.into(),
        text: LIST_TEXT.to_vec(),
        ordered: 0,
        signed_at: NOW - 10,
        expires_at: NOW + 290,
        protected: None,
    }
}

/// C1, T §4: only unexpired offers of a canonical endpoint are candidates; no network list of
/// providers or pairs admits or excludes one.
#[test]
fn c1_only_unexpired_offers_of_a_canonical_endpoint_are_candidates() {
    let good = offer(1, 2_000_000, 100);
    assert!(good.candidate(NOW));
    // The expiry: a candidate before it, none from it on.
    let mut short = good.clone();
    short.expires_at = NOW + 1;
    let short = Offer::stored(&stored(&short)).unwrap();
    assert!(short.candidate(NOW));
    assert!(!short.candidate(NOW + 1));
    // T §4: an offer of a noncanonical spelling is none.
    let mut spelled = good.clone();
    spelled.provider = "https://Bench.example/v1".into();
    assert!(!spelled.candidate(NOW));
    assert!(offer_for(1, OTHER, 2_000_000, 100).candidate(NOW));
}

/// G12, B2, C1: a stored offer has the exact endpoint of its `tee.offer.endpoint`, whose digest the
/// event names; without it there is no offer.
#[test]
fn c1_an_offer_opens_its_endpoint_from_the_part_of_its_event() {
    let good = offer(1, 2_000_000, 100);
    let opened = Offer::stored(&stored(&good)).unwrap();
    assert_eq!(opened.provider, BENCH);
    assert!(opened.candidate(NOW));
    for (field, other) in [
        ("provider", json!(hex::encode(digest(OTHER)))),
        ("endpoint", json!(OTHER)),
        ("endpoint", Value::Null),
    ] {
        let mut data = stored(&good);
        data[field] = other;
        assert!(Offer::stored(&data).is_none(), "{field}");
    }
}

/// B2, B5, C1: an offer is a candidate until the Book deletes it, as it does with the order of the
/// last slot; a newer version is a candidate again.
#[tokio::test]
async fn c1_an_offer_that_its_book_deleted_is_no_candidate() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, bench) = chain();
    add_offer(&chain, &book);
    let buyer = start(&chain, disk.path()).await;
    let providers = |view: &View| {
        let offers = buyer.candidates(view, "canonical");
        // Candidates follow their (wallet, endpoint digest) key; compare by endpoint.
        let mut providers = offers.into_iter().map(|o| o.provider).collect::<Vec<_>>();
        providers.sort();
        providers
    };
    let fields = order(&bench, &Keys::fresh());
    chain.deploys(book, &terms(1, &fields, 1, TLS), &rated(&fields));
    assert_eq!(providers(&*buyer.read().await), [BENCH, OTHER]);
    let deleted = json!({"seller_wallet":hex::encode(bench.seller_wallet),
        "provider":hex::encode(digest(BENCH)),"signed_at":bench.signed_at});
    chain.push(book, "tee.offer.deleted", deleted);
    assert_eq!(providers(&*buyer.read().await), [OTHER]);
    let mut renewal = bench.clone();
    renewal.signed_at = NOW - 5;
    store(&chain, &book, &renewal);
    assert_eq!(providers(&*buyer.read().await), [BENCH, OTHER]);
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
        let none = Medians::default();
        let choice = choose(offers, &history, &tuning, None, &none, || {
            draws.next().unwrap()
        });
        choice.map(|o| o.seller_wallet[0])
    };
    const NO_RECOVERY: f64 = 0.05;
    assert_eq!(pick(&[], &[], [NO_RECOVERY, 0.0, 0.0]), None);
    // How often each seller is chosen over the `cells` equal cells of one draw, the weighted one
    // or the tie break: no cell is said to belong to a seller.
    #[derive(Clone, Copy)]
    enum Of {
        Weighted,
        Tie,
    }
    type Failures<'a> = &'a [(u8, usize, usize)];
    let counts = |offers: &[&Offer], history: Failures<'_>, recovery: f64, draw: Of, cells: u8| {
        let mut chosen = BTreeMap::new();
        for cell in 0..cells {
            let at = (f64::from(cell) + 0.5) / f64::from(cells);
            let draws = match draw {
                Of::Weighted => [recovery, at, 0.0],
                Of::Tie => [recovery, 0.0, at],
            };
            *chosen
                .entry(pick(offers, history, draws).unwrap())
                .or_insert(0) += 1;
        }
        chosen
    };
    // The second price is twice the first, so the weights are 4 to 1.
    let (cheap, dear) = (offer(1, 2_000_000, 100), offer(2, 4_000_000, 1000));
    let two = [&cheap, &dear];
    let both = BTreeMap::from([(1, 4), (2, 1)]);
    let weighted =
        |history: Failures<'_>, recovery| counts(&two, history, recovery, Of::Weighted, 5);
    assert_eq!(weighted(&[], NO_RECOVERY), both);
    // Zero price: the free candidates are chosen by rank and the random tie break, with no weighted draw.
    let free: Vec<Offer> = (3..=4).map(|seller| offer(seller, 0, 100)).collect();
    let mixed = [&cheap, &free[0], &dear, &free[1]];
    for drawn in [0.0, 0.5, 0.99] {
        assert_eq!(
            pick(&mixed, &[(3, 1, 5), (1, 0, 5)], [NO_RECOVERY, drawn, 0.0]),
            Some(4)
        );
    }
    let chosen = counts(&mixed, &[], NO_RECOVERY, Of::Weighted, 2);
    assert_eq!(chosen, BTreeMap::from([(3, 1), (4, 1)]));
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
    let chosen = counts(&same, &history, NO_RECOVERY, Of::Tie, 4);
    assert_eq!(chosen, BTreeMap::from([(1, 1), (2, 1), (3, 1), (4, 1)]));
    // Paused: at least 10 requests, twice the median share of the others and 5 points above it.
    for (history, paused) in [
        ([(1, 2, 10), (2, 1, 10)], true),
        ([(1, 1, 9), (2, 0, 10)], false),
        ([(1, 3, 20), (2, 1, 10)], false),
        ([(1, 1, 25), (2, 0, 25)], false),
    ] {
        let all_to = |seller| match paused {
            true => BTreeMap::from([(seller, 5)]),
            false => both.clone(),
        };
        assert_eq!(weighted(&history, NO_RECOVERY), all_to(2), "{history:?}");
        // RECOVERY_SHARE is kept for the paused offer, which costs less here.
        assert_eq!(weighted(&history, 0.049), all_to(1), "{history:?}");
    }
    // Sellers 3 to 5 have no offer, so their history does not count and neither candidate is
    // paused.
    let history = [(1, 5, 10), (2, 5, 10), (3, 0, 10), (4, 0, 10), (5, 0, 10)];
    assert_eq!(weighted(&history, NO_RECOVERY), both);
    // 4. The cost of the typical request is not rounded and no context length changes it: the two
    // prices differ, so the draw decides and not the rank, in which seller 2 is first.
    let history = [(1, 1, 9), (2, 0, 9)];
    let (short, long) = (offer(1, 1_000_001, 100), offer(2, 1_000_002, 1_000_000));
    let chosen = counts(&[&short, &long], &history, NO_RECOVERY, Of::Weighted, 2);
    assert_eq!(chosen, BTreeMap::from([(1, 1), (2, 1)]));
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
        let medians: BTreeMap<_, _> = medians
            .iter()
            .map(|(seller, m)| (([*seller; 64], digest(BENCH)), (fraction(*m, 1), 1)))
            .collect();
        let medians = Medians {
            speeds: medians.clone(),
            first_tokens: medians,
            ..Medians::default()
        };
        // The pause's draw, with no recovery, and the draw of a tie; any other draw fails.
        let mut draws = [Some(0.05), tie].into_iter().flatten();
        let choice = choose(offers, &history, &tuning, Some(sort), &medians, || {
            draws.next().unwrap()
        });
        choice.map(|o| o.seller_wallet[0])
    };
    // The sellers that the draws of a tie take: which draw takes which of them is free.
    let tied = |choice: &dyn Fn(Option<f64>) -> Option<u8>| {
        let mut taken = [choice(Some(0.0)), choice(Some(0.99))];
        taken.sort_unstable();
        taken
    };
    assert_eq!(pick(&[], Sort::Price, &[], &[], None), None);
    // The prices of the others are twice those of the first.
    let (cheap, dear) = (offer(1, 2_000_000, 100), offer(2, 4_000_000, 1000));
    let other = offer(3, 4_000_000, 1000);
    let price = |offers: &[&Offer], history: &[(u8, usize, usize)], tie| {
        pick(offers, Sort::Price, history, &[], tie)
    };
    assert_eq!(price(&[&dear, &cheap], &[(1, 3, 5)], None), Some(1));
    // On equal price the highest rank; on equal rank too, the draw.
    let ranks = [(2, 1, 5), (3, 0, 5)];
    assert_eq!(price(&[&dear, &other], &ranks, None), Some(3));
    assert_eq!(
        tied(&|draw| price(&[&other, &dear], &[], draw)),
        [2, 3].map(Some)
    );
    // Seller 1, the cheapest, has no median.
    let all = [&cheap, &other, &dear];
    let medians = [(2, 80), (3, 50)];
    assert_eq!(pick(&all, Sort::Speed, &[], &medians, None), Some(2));
    assert_eq!(pick(&all, Sort::Latency, &[], &medians, None), Some(3));
    for sort in [Sort::Speed, Sort::Latency] {
        assert_eq!(pick(&all[..2], sort, &[], &medians, None), Some(3));
        // Equal medians, and no median at all: the draw, never the seller without a median.
        let equal = [(2, 60), (3, 60)];
        assert_eq!(
            tied(&|draw| pick(&all, sort, &[], &equal, draw)),
            [2, 3].map(Some)
        );
        assert_eq!(
            tied(&|draw| pick(&[&dear, &cheap], sort, &[], &[], draw)),
            [1, 2].map(Some)
        );
        // On equal medians the higher rank, with no draw; on equal rank too, the draw.
        let ranked = [(2, 0, 5), (3, 1, 5)];
        assert_eq!(pick(&all, sort, &ranked, &equal, None), Some(2));
        let even = [(2, 1, 5), (3, 1, 5)];
        assert_eq!(
            tied(&|draw| pick(&all, sort, &even, &equal, draw)),
            [2, 3].map(Some)
        );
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

    // The third price is twice the others, whatever the context lengths are.
    // Their integer relative weights are 4, 4 and 1. Each midpoint
    // tests one equal cell, without prescribing its mapping to a seller.
    for candidates in [[&a, &b, &c], [&b, &c, &a], [&c, &a, &b]] {
        let mut outcomes = BTreeMap::new();
        for cell in 0..9 {
            let coin = (f64::from(cell) + 0.5) / 9.0;
            let chosen = choose(
                &candidates,
                &history,
                &tune,
                None,
                &Medians::default(),
                || coin,
            )
            .unwrap();
            *outcomes.entry(chosen.seller_wallet[0]).or_insert(0) += 1;
        }
        assert_eq!(outcomes, BTreeMap::from([(2, 8), (3, 1)]));
    }
}

/// Market C1 step 5: the draw is exact. With the weights 4 and 1 of a price and its double the
/// dearer offer gets exactly one of the five equal cells of a uniform number and the cheaper one
/// the four others, and each of three tied offers one cell of three. A cell is held at its first
/// and its last value of 64 bits that holds no edge: the last of one cell and the first of the next have the
/// same first 32 bits, so the next word decides them. Which cell an offer gets is not prescribed.
#[test]
fn c1_the_draw_and_the_tie_break_are_exact() {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    let word = |word: u64| word as f64 / 4_294_967_296.0;
    // The seller of each of the `cells` equal cells of the draw that follows the draws `before`.
    let counts = |offers: &[&Offer], before: &[f64], cells: u128| {
        let mut chosen = BTreeMap::new();
        for cell in 0..cells {
            let first = u64::try_from((cell << 64).div_ceil(cells)).unwrap();
            let last = u64::try_from(((cell + 1) << 64).div_ceil(cells) - 2).unwrap();
            let sellers = [first, last].map(|value| {
                let value = [word(value >> 32), word(value & 0xffff_ffff)];
                let mut draws = before.iter().chain(&value);
                let (history, medians) = (BTreeMap::new(), Medians::default());
                let chosen = choose(offers, &history, &tuning, None, &medians, || {
                    *draws.next().unwrap()
                });
                chosen.unwrap().seller_wallet[0]
            });
            assert_eq!(sellers[0], sellers[1], "cell {cell} of {cells}");
            *chosen.entry(sellers[0]).or_insert(0) += 1;
        }
        chosen
    };
    const NO_RECOVERY: f64 = 0.05;
    let (cheap, dear) = (offer(1, 2_000_000, 100), offer(2, 4_000_000, 1000));
    let chosen = counts(&[&cheap, &dear], &[NO_RECOVERY], 5);
    assert_eq!(chosen, BTreeMap::from([(1, 4), (2, 1)]));
    let tied: Vec<Offer> = (1..=3)
        .map(|seller| offer(seller, 2_000_000, 100))
        .collect();
    let tied: Vec<&Offer> = tied.iter().collect();
    let chosen = counts(&tied, &[NO_RECOVERY, 0.0], 3);
    assert_eq!(chosen, BTreeMap::from([(1, 1), (2, 1), (3, 1)]));
}

/// Market C1: the model's other offers of steps 2 and 3 are the other candidates that the
/// buyer's filters left, before the pause. A is free and failed 3 of 4 requests, B failed 2 of
/// 4; C failed none but the buyer's filter excludes it. Against B alone A is not paused and,
/// free, is chosen; C's history would make the median 1/4, pause A and choose B.
#[test]
fn c1_an_excluded_offer_does_not_change_the_pause_or_the_rank() {
    let tuning = json!({"pause_threshold":{"min_requests":4,"ratio_percent":200,
        "margin_points":25},"recovery_share_percent":5});
    let free = offer(1, 0, 100);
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
        &Medians::default(),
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
                                &Medians::default(),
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
/// the owner minimum and native Init funding (init and callback) of a new deal.
const COST: u128 = 8_192 + 41 + 3;
const DEPOSIT: u128 = 2_000_000 + 10_000;
const NETWORK: u128 = tee_market_api::ACCOUNT_START + 11;

/// G6: what an `order`, a `next` and a `reclaim` carry beside the money of the deal.
fn order_funding() -> u128 {
    tee_market_api::book_call_funding(tee_market_api::method::MARKET_ORDER)
}
fn next_funding() -> u128 {
    tee_market_api::book_call_funding(tee_market_api::method::MARKET_NEXT)
}
fn reclaim_funding() -> u128 {
    tee_market_api::book_call_funding(tee_market_api::method::MARKET_RECLAIM)
}

/// A message of the wallet: its method, its receiver, its fields and its value.
type Message = (String, [u8; 64], Vec<u8>, u128);

/// The chain of a test of the buyer client: the events that the test adds and what the wallet
/// sends.
#[derive(Default)]
pub(super) struct Double {
    state: Mutex<(Vec<Event>, u64, bool)>,
    changed: Notify,
    pub(super) sent: Mutex<Vec<Message>>,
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
    /// The accounts of the stream contracts, where a test needs one.
    streams: Mutex<BTreeMap<[u8; 64], Vec<u8>>>,
    stand_openings: Option<Arc<dyn Wallet>>,
    /// C11: the reads of the chain that the client made, which `silent` leaves unanswered.
    reads: AtomicUsize,
    silent: AtomicBool,
    /// The next answers about what a deal lacks for its close; 0 after them.
    lacks: Mutex<VecDeque<Option<u128>>>,
}

type InitOpening = ([u8; 32], Vec<u8>);

/// One retained failed deploy: the book, deal account and original backing.
struct FailedBacking {
    book: [u8; 64],
    account: [u8; 32],
    original: ReclaimArgs,
}

/// The backing every failed deploy of these doubles retains.
const BACKING: u128 = 0x5150;

/// S1: the account of a stream contract with `terms` whose seller was heard at `last_activity`.
fn stream_account(terms: tee_market_api::StreamTerms, last_activity: u64) -> Vec<u8> {
    let state = tee_market_api::StreamState {
        terms,
        last_activity,
        ends_at: 0,
        done: false,
        handover_sent: false,
        funded: 1,
        paid: 0,
        epoch: Default::default(),
        low: 0,
        window: [0; tee_market_api::WINDOW_BYTES],
        remaining_allocations: None,
    };
    let state = tee_market_api::Encode::to_bytes(&state);
    [&[tee_market_api::ROLE_STREAM][..], &state].concat()
}

/// B14, G12: the ordinary reclaim wire layout for the independent fixtures.
fn reclaim(terms: &[u8], rates: &Rates, model: &str, url: &str, handover_backing: u128) -> Vec<u8> {
    let mut fields = number(terms, 328).to_le_bytes().to_vec();
    fields.extend(Sha256::digest(model));
    let mut name = [0; 128];
    name[..model.len()].copy_from_slice(model.as_bytes());
    fields.extend(name);
    for part in [128..256, 64..128, 256..320] {
        fields.extend(&terms[part]);
    }
    fields.extend(rate_bytes(rates));
    assert_eq!(provider(terms), Some(digest(url)), "the deal's endpoint");
    fields.extend((url.len() as u32).to_le_bytes());
    fields.extend(url.as_bytes());
    fields.extend((number(terms, 320) as u32).to_le_bytes());
    fields.extend(u128::from_be_bytes(terms[336..352].try_into().unwrap()).to_le_bytes());
    fields.extend(handover_backing.to_le_bytes());
    fields
}

/// S5: the deal at `address` was handed over and never heard of its seller again.
fn silent_seller(chain: &Double, address: [u8; 64], terms: &[u8], rates: &Rates) {
    last_heard(chain, address, terms, rates, 0);
    let heard = json!({"last_activity":0});
    chain.push(address, "tee.stream.empty_invoice", heard);
}

/// S1: the stream contract of the deal has the seller's last message at `last_activity`.
fn last_heard(chain: &Double, address: [u8; 64], terms: &[u8], rates: &Rates, last_activity: u64) {
    let original = reclaim(terms, rates, "canonical", BENCH, BACKING);
    let terms = ReclaimArgs::from_bytes(&original).unwrap().terms;
    let account = stream_account(terms, last_activity);
    chain.streams.lock().unwrap().insert(address, account);
}

/// M B5, B14, X7.1: the book state with these original S1s and other retained records.
fn book_state(retained: Vec<RetainedBookRecord>) -> Vec<u8> {
    use tee_market_api::{codec::Fixed, BookInit, BookState, Encode, Shared};
    let init = BookInit {
        shared: Shared::from_bytes(&[0; Shared::LEN]).unwrap(),
        model_name: tee_market_api::ModelName::new(b"canonical").unwrap(),
        model_hash: Sha256::digest("canonical").into(),
        flags: 0,
    };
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
    async fn touched(&self) {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.silent.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
    }
    /// M B5, B14: the book retains the exact S1 and backing of the failed deploy.
    fn failed_backing(&self, book: [u8; 64], compact: &[u8], rates: &Rates, backing: u128) {
        let account = compact[32..64].try_into().unwrap();
        let fields = reclaim(compact, rates, "canonical", BENCH, backing);
        let original = ReclaimArgs::from_bytes(&fields).unwrap();
        self.backings.lock().unwrap().push(FailedBacking {
            book,
            account,
            original,
        });
    }
    /// B5: the two events of the deploy of the deal `terms` at `rates`.
    fn deploys(&self, book: [u8; 64], terms: &[u8], rates: &Rates) {
        let deployed = json!({"terms":hex::encode(&terms[32..])});
        self.push(book, "tee.stream.deployed", deployed);
        // K1: the deal is in the DApp of its book.
        let stream = [&book[..32], &terms[32..64]].concat();
        self.rates(book, stream.try_into().unwrap(), rates);
    }
    fn rates(&self, book: [u8; 64], stream: [u8; 64], rates: &Rates) {
        let data = json!({"rates":hex::encode(rate_bytes(rates)),"stream":hex::encode(stream),"part":1,"parts":1});
        self.push(book, "tee.stream.rates", data);
    }
    fn push(&self, source: [u8; 64], name: &str, data: Value) {
        let amount = data["amount"]
            .as_str()
            .map_or(0, |amount| amount.parse::<u128>().unwrap());
        let mut balances = self.balances.lock().unwrap();
        match name {
            // Fixture fundings name the free money; a deal's first funding
            // also brought the owner minimum.
            "tee.stream.funded" => {
                let keep = tee_market_api::economics::invoice_keep;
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
            chain_order: String::new(),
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
    async fn close_funding(&self, _: [u8; 64], _: u64) -> Option<u128> {
        self.lacks.lock().unwrap().pop_front().unwrap_or(Some(0))
    }
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        self.touched().await;
        if let Some(stream) = self.streams.lock().unwrap().get(&account) {
            return Some(stream.clone());
        }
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
            retained.push(RetainedBookRecord::FailedBacking {
                account,
                handover_backing,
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
        self.touched().await;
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
        self.touched().await;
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
        self.touched().await;
        self.balances.lock().unwrap().get(&account).copied()
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        self.touched().await;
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
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    fn follow(&self, _: [u8; 64]) {}
}

/// K1: the book of the model `canonical` with the offer of seller 1.
fn chain() -> (Arc<Double>, [u8; 64], Offer) {
    let chain = Arc::new(Double::default());
    chain.time(NOW);
    let book = fixture_book();
    let offer = offer(1, 2_000_000, 4096);
    let hash = hex::encode(Sha256::digest("canonical"));
    let tuning = json!({"rank_window_s":1800,"recovery_share_percent":5,
        "pause_threshold":{"min_requests":10,"ratio_percent":200,"margin_points":5}});
    for (name, data) in [
        ("market", json!({"market":{"commission_bp":50}})),
        ("tuning", json!({ "tuning": tuning })),
    ] {
        chain.push(PARAMS, &format!("tee.params.{name}"), data);
    }
    chain.push(
        book,
        "tee.book.created",
        json!({"model_hash":hash,"flags":0,"model_name":"canonical"}),
    );
    store(&chain, &book, &offer);
    (chain, book, offer)
}

fn fixture_book() -> [u8; 64] {
    k1::book(&k1::PackageIds::fresh([7; 352]), &[8; 32], "canonical", 0)
}

fn stream(account: u8) -> [u8; 64] {
    let mut address = [account; 64];
    address[..32].copy_from_slice(&fixture_book()[..32]);
    address
}

/// The seller's registration and its offer stored in `book`.
fn store(chain: &Double, book: &[u8; 64], offer: &Offer) {
    let registration = json!({"wallet_id":hex::encode([offer.seller_wallet[0];32]),"miner_pubkey":hex::encode(offer.miner_pubkey),
        "tls_spki_sha256":hex::encode(TLS),"expires_at":NOW + 1000});
    chain.push(offer.seller_wallet, "tee.registration_v2", registration);
    chain.push(*book, "tee.offer.stored", stored(offer));
}

/// B2: the `tee.offer.stored` data of `offer` with its endpoint and price list.
pub(super) fn stored(offer: &Offer) -> Value {
    json!({"seller_wallet":hex::encode(offer.seller_wallet),
        "miner_pubkey":hex::encode(offer.miner_pubkey),
        "tls_spki_sha256":hex::encode(offer.tls_spki_sha256),
        "rates_sha256":hex::encode(Sha256::digest(rate_bytes(&offer.rates))),
        "endpoint":offer.provider,"list":hex::encode([rate_bytes(&offer.rates),offer.text.clone()].concat()),
        "provider":hex::encode(digest(&offer.provider)),"signed_at":offer.signed_at,
        "expires_at":offer.expires_at})
}

async fn start(chain: &Arc<Double>, disk: &Path) -> Arc<Buyer> {
    start_with(chain.clone(), disk).await
}

/// The client of the buyer wallet that `wallet` reaches.
async fn start_with(wallet: Arc<dyn Wallet>, disk: &Path) -> Arc<Buyer> {
    let (packages, gosh) = (k1::PackageIds::fresh([7; 352]), [8; 32]);
    Buyer::start(wallet, WALLET, PARAMS, packages, gosh, FEES, disk.into()).await
}

#[tokio::test]
async fn c2_a_free_offer_still_reaches_the_books_native_minimum() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, mut offer) = chain();
    let buyer = start(&chain, disk.path()).await;
    offer.rates = one_row([0; 3], 4096);
    let view = View {
        events: chain.state.lock().unwrap().0.clone(),
        now: NOW,
    };
    // B4: the native-only opening minimum before the Book's own funding.
    // G8: with the Book's report of its first request.
    let minimum = tee_market_api::economics::deal_network_fee_for_rates(&offer.rates)
        + tee_market_api::economics::first_book_report_funding(&offer.rates);
    assert_eq!(buyer.deal_money(&offer, &view), minimum);
}

#[tokio::test]
async fn c10_a_free_deal_needs_no_top_up_for_a_seller_payout() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, mut offer) = chain();
    offer.rates = one_row([0; 3], 4096);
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
    chain.deploys(book, &deal, &offer.rates);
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
    let keys = &fields[key_start..key_start + 64];
    let miner = SigningKey::from_bytes(&[fields[0]; 32]).verifying_key();
    let parties = [&fields[..64], &WALLET, keys, &miner.to_bytes(), &tls];
    let mut terms = [&stream(account)[..], &parties.concat()].concat();
    for number in [50u64, 1] {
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

/// B4: the rates of an `order` with these fields.
fn rated(fields: &[u8]) -> Rates {
    Rates::from_bytes(&fields[order_keys_start(fields) + 64..]).unwrap()
}

/// The stand's event frame of the `avm.account.init` of `stream`, whose deploy from the account
/// `owner` of its Book has this salt, package and hash of the Init data.
fn stand_init(
    stream: [u8; 64],
    owner: [u8; 32],
    salt: u64,
    package: [u8; 32],
    init: [u8; 32],
) -> String {
    // Canonical Cap'n Proto frame with a placeholder of its own byte for each value.
    let mut frame = String::from(concat!(
        "00000000020006000000000000000000e8030000000000001500000002010000",
        "21000000020100002d00000002010000390000008a0000000000000000000000",
        "3d00000077000000a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0",
        "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0",
        "a0a0a0a0a0a0a0a0a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7",
        "a7a7a7a7a7a7a7a761766d2e6163636f756e742e696e69740000000000000000",
        "1c0000000000020035000000420000003400000001000100490000007a000000",
        "4c00000001000100610000003200000060000000010001007500000042000000",
        "7400000001000100890000002a00000088000000010001009100000072000000",
        "9400000001000100a900000042000000a8000000010001006163636f756e7400",
        "07000000000000000100000002010000a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1696e69745f646174615f686173680000",
        "07000000000000000100000002010000a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2",
        "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a26f776e65720000000700000000000000",
        "0100000002010000a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
        "a3a3a3a3a3a3a3a37061636b6167650007000000000000000100000002010000",
        "a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4",
        "73616c740000000007000000000000000100000042000000a5a5a5a5a5a5a5a5",
        "73656c65637465645f636f646500000007000000000000000100000002010000",
        "a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6",
        "75695f6e616d650007000000000000000100000002000000"
    ));
    for (placeholder, value) in [
        ("a0", &stream[..]),
        ("a2", &init),
        ("a3", &owner),
        ("a4", &package),
        ("a5", &salt.to_le_bytes()),
    ] {
        let placeholder = placeholder.repeat(value.len());
        assert_eq!(frame.matches(&placeholder).count(), 1);
        frame = frame.replace(&placeholder, &hex::encode(value));
    }
    frame
}

#[tokio::test]
async fn stand_purchase_needs_the_original_init_even_with_a_signed_handover() {
    let bridge = Arc::new(Mutex::new((Vec::<String>::new(), String::new())));
    let router = axum::Router::new().route(
        "/command",
        axum::routing::post({
            let bridge = bridge.clone();
            move |axum::Json(request): axum::Json<Value>| {
                let bridge = bridge.clone();
                async move {
                    let (events, stream) = bridge.lock().unwrap().clone();
                    axum::Json(match request["command"].as_str().unwrap() {
                        "events" => json!({"status":"ok","events":events}),
                        command => {
                            assert_eq!(command, "inspect");
                            json!({"status":"ok","raw_state":stream})
                        }
                    })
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
    let mut compact = terms(0x71, &fields, value - order_funding(), TLS);
    let s1 = ReclaimArgs::from_bytes(&reclaim(
        &compact,
        &rated(&fields),
        "canonical",
        BENCH,
        BACKING,
    ))
    .unwrap();
    let code = tee_market_api::k1::child_code(&[0x73; 32], &[0x74; 32]);
    let book_address = tee_market_api::Address(book);
    let stream =
        tee_market_api::k1::stream(&book_address, &code.package_id, s1.counter, &s1.terms).0;
    compact[..64].copy_from_slice(&stream);
    chain.deploys(book, &compact, &rated(&fields));
    chain.push(stream, "tee.stream.funded", json!({"amount":"1"}));
    hand_over(&chain, &kept.keys, stream);
    assert_eq!(
        stand.initialized_stream(book, stream, s1.counter).await,
        None
    );
    assert!(!order.is_finished());
    assert_eq!(Kept::read(disk.path())[0].stream, None);

    let init = tee_market_api::k1::stream_init(&s1.terms);
    let state = stream_account(s1.terms.clone(), 0);
    let hash = tee_market_api::blake3::hash(&init);
    let opening = |init| {
        let owner = book_address.account_id();
        stand_init(stream, owner, s1.counter, code.package_id, init)
    };
    // The event of another Init does not open the state.
    *bridge.lock().unwrap() = (vec![opening([0; 32])], hex::encode(state));
    assert_eq!(
        stand.initialized_stream(book, stream, s1.counter).await,
        None
    );
    bridge.lock().unwrap().0 = vec![opening(hash)];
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
    // C2, G8: one deposit, commission, payout and the Book's report of the first request.
    let order_value = DEPOSIT
        + tee_market_api::PAYOUT_FEE
        + tee_market_api::economics::deal_network_fee_for_rates(&rated(&fields))
        + tee_market_api::economics::first_book_report_funding(&rated(&fields))
        + order_funding();
    assert_eq!((to, value), (book, order_value));
    // The deal's TLS hash is not the one of the seller's registration.
    let other = terms(0x51, &fields, value, [0x99; 32]);
    chain.deploys(book, &other, &rated(&fields));
    assert!(matches!(first.await.unwrap(), Reply::Nothing));
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x51));

    let second = call("second");
    let (_, fields, value) = chain.sent("market.order", 2).await.remove(1);
    let terms = terms(0x52, &fields, value, TLS);
    chain.deploys(book, &terms, &rated(&fields));
    let failed = json!({"stream":hex::encode(stream(0x52)),"amount":"1"});
    chain.failed_backing(book, &terms, &rated(&fields), BACKING);
    chain.push(book, "tee.stream.failed", failed);
    assert!(matches!(second.await.unwrap(), Reply::Nothing));
    let reclaimed = chain.sent("market.reclaim", 1).await.remove(0);
    let fields = reclaim(&terms, &rated(&fields), "canonical", BENCH, BACKING);
    assert_eq!(reclaimed, (book, fields, reclaim_funding()));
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
    chain.deploys(book, &deal, &offer.rates);
    let funded = json!({"amount":(value - NETWORK).to_string()});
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
    assert_eq!(
        next,
        (
            book,
            stream(0x61).to_vec(),
            DEPOSIT + FEES.payout + next_funding()
        )
    );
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
    assert_eq!(
        chain.sent("market.next", 2).await[1].2,
        DEPOSIT + FEES.payout + next_funding()
    );
    // P19: the new `next` is unknown, so nothing goes, until its node answers that it was not
    // consumed: exactly one new `next` goes.
    chain.time(NOW + 4);
    chain.read().await;
    assert_eq!(chain.sent("market.next", 2).await.len(), 2);
    let nonce = chain.sent.lock().unwrap().len() as u64;
    chain.unconsumed.lock().unwrap().insert(nonce);
    chain.time(NOW + 4);
    assert_eq!(
        chain.sent("market.next", 3).await[2].2,
        DEPOSIT + FEES.payout + next_funding()
    );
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

/// S5, C6: a `close` brings the money that the deal lacks. While the account's state is unknown
/// none goes out; one that brought too little (1007) changed nothing, so the state is read again
/// and one new close goes with the new amount.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6_s5_a_close_brings_what_the_deal_lacks() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, buyer) = resumed(disk.path(), TLS, 2, "").await;
    *chain.lacks.lock().unwrap() = [None, Some(5), Some(8)].into();
    tokio::spawn(buyer.clone().follow());
    buyer.close("kept", "canonical");
    let nonce = |n: usize| {
        let sent = chain.sent.lock().unwrap();
        let closes = sent
            .iter()
            .enumerate()
            .filter(|(_, m)| m.0 == "stream.close");
        closes.map(|(at, _)| at as u64 + 1).nth(n).unwrap()
    };
    for now in 1..4 {
        chain.time(NOW + now);
        chain.read().await;
    }
    let closes = chain.sent("stream.close", 1).await;
    assert_eq!((closes.len(), closes[0].2), (1, 5));
    let failed = json!({"to":hex::encode(stream(0x24)),"nonce":nonce(0),"status":1007});
    chain.push(WALLET, "tee.call.failed", failed);
    for now in 4..8 {
        chain.time(NOW + now);
        chain.read().await;
    }
    let closes = chain.sent("stream.close", 2).await;
    assert_eq!((closes.len(), closes[1].2), (2, 8));
}

/// S5, C6: a deal whose seller never handed it over ends as well: 20 minutes after its Init the
/// buyer client closes it, so its money comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6_s5_a_deal_without_a_handover_ends_after_the_silence() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let address = stream(0x24);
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
    let terms = terms(0x24, &order(&offer, &kept.keys), 2 * COST + NETWORK, TLS);
    chain.deploys(book, &terms, &offer.rates);
    chain.push(address, "tee.stream.funded", json!({"amount":"1"}));
    let buyer = start(&chain, disk.path()).await;
    let first = tokio::spawn(buyer.clone().follow());
    chain.sent("stream.close", 1).await;
    chain.push(address, "tee.stream.closing", json!({"requested_at":NOW}));
    // S5: only the contract's own time of the seller's last message lets the second close go.
    last_heard(&chain, address, &terms, &offer.rates, NOW + 5);
    for now in [1_200, 1_201, 1_205] {
        chain.time(NOW + now);
        chain.read().await;
        assert_eq!(chain.sent("stream.close", 1).await.len(), 1, "{now}");
    }
    // C9: a restarted client reads the first close from its disk.
    first.abort();
    drop(buyer);
    let record = fs::read(disk.path().join(format!("{}.close", hex::encode(address)))).unwrap();
    let record: Value = serde_json::from_slice(&record).unwrap();
    assert_eq!(record["sent"], json!([[1], null]));
    chain.time(NOW + 1_205);
    let buyer = start(&chain, disk.path()).await;
    tokio::spawn(buyer.clone().follow());
    assert_eq!(chain.sent("stream.close", 1).await.len(), 1);
    chain.time(NOW + 1_206);
    assert_eq!(chain.sent("stream.close", 2).await[1].0, address);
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
    store(&chain, &book, &offer(2, 2_000_000, 4096));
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
    chain.deploys(book, &terms(0x53, &fields, value, TLS), &rated(&fields));
    // No handover comes, and the application stops waiting.
    waiting.abort();
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x53));
    assert!(matches!(buyer.chat(body, None).await, Reply::Nothing));
    assert_eq!(chain.sent("market.order", 1).await.len(), 1);
}

/// Lets `call` come to its first wait before anything else happens, and then run on.
async fn waiting<T: Send + 'static>(
    call: impl std::future::Future<Output = T> + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    let mut call = Box::pin(call);
    tokio::select! {
        biased;
        _ = &mut call => panic!("the call does not wait"),
        () = std::future::ready(()) => {}
    }
    tokio::spawn(call)
}

/// C2: "When no call of the session waits for it any more": with two calls of one session the deal
/// stays open after the first one leaves and is closed once the second one left too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_a_deal_that_another_call_still_waits_for_stays_open() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, _) = chain();
    let buyer = start(&chain, disk.path()).await;
    let body = json!({"model":"canonical","messages":[],"session_id":"shared"});
    let call = || {
        let (buyer, body) = (buyer.clone(), body.clone());
        waiting(async move { buyer.chat(body, None).await })
    };
    let first = call().await;
    let (_, fields, value) = chain.sent("market.order", 1).await.remove(0);
    let second = call().await;
    first.abort();
    let terms = terms(0x53, &fields, value, TLS);
    chain.deploys(book, &terms, &rated(&fields));
    chain.read().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let closes = |chain: &Double| {
        let sent = chain.sent.lock().unwrap();
        sent.iter().filter(|sent| sent.0 == "stream.close").count()
    };
    assert_eq!(closes(&chain), 0, "the second call still waits");
    second.abort();
    assert_eq!(chain.sent("stream.close", 1).await.len(), 1);
}

/// C2: the call that still waits after the one that ordered has left gets its answer from the deal
/// of that order, as its first request; no second order goes out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_a_waiting_call_uses_the_deal_that_a_departed_call_ordered() {
    let end = json!({"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]});
    let answer = http("200 OK", &format!("data: {end}\n\ndata: [DONE]\n\n"));
    let (program, mut requests) = Program::new(3, vec![Some(answer)]).await;
    let client = Arc::new(program.client(NOW).await);
    let call = |text: &str| {
        let body = json!({"model":"canonical","max_tokens":16,"session_id":"shared",
            "messages":[{"role":"user","content":text}]});
        let client = client.clone();
        waiting(async move { client.chat(body, None).await })
    };
    let first = call("a").await;
    program.chain.sent("market.order", 1).await;
    let second = call("b").await;
    first.abort();
    let (stream, _) = program.opens().await;
    let answered = tokio::time::timeout(Duration::from_secs(20), second).await;
    let (request, _) = answered.expect("an answer").unwrap().unwrap();
    assert_eq!((request.stream, request.n), (stream, 1));
    assert_eq!(
        requests.recv().await.unwrap().1["messages"][0]["content"],
        "b"
    );
    let sent = program.chain.sent.lock().unwrap();
    let orders = sent.iter().filter(|sent| sent.0 == "market.order");
    assert_eq!(orders.count(), 1);
    assert!(sent.iter().all(|sent| sent.0 != "stream.close"));
}

/// C6, C9, C10: a restarted client goes on with the deal on its disk, closes the open deal of its
/// wallet whose keys it does not hold and reclaims a failed deploy; it keeps the deal's money ahead
/// with one `next` at a time, closes the deal after its idle time, sends it no `next` once it
/// closed it, closes it again once its seller was silent for more than 1,200 s (S5), and forgets
/// its keys once it ended.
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
        chain.deploys(book, terms, &offer.rates);
    }
    let failure = json!({"stream":hex::encode(stream(0x63)),"amount":"1"});
    chain.failed_backing(book, &failed, &offer.rates, BACKING);
    chain.push(book, "tee.stream.failed", failure);
    let funded = json!({"amount":(value - NETWORK).to_string()});
    chain.push(stream(0x61), "tee.stream.funded", funded);
    hand_over(&chain, &kept.keys, stream(0x61));
    last_heard(&chain, stream(0x61), &deal, &offer.rates, NOW);
    let buyer = start(&chain, disk.path()).await;
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x62));
    // C6, N3: the disk keeps no record of the failed deploy; its model is that of the pair whose
    // book it is.
    let reclaimed = chain.sent("market.reclaim", 1).await.remove(0);
    let fields = reclaim(&failed, &offer.rates, "canonical", BENCH, BACKING);
    assert_eq!(reclaimed, (book, fields, reclaim_funding()));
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
    assert_eq!(
        next,
        (
            book,
            stream(0x61).to_vec(),
            DEPOSIT + FEES.payout + next_funding()
        )
    );
    // No other `next` before the funding of this one; the seller's silence after the last invoice.
    chain.push(book, "tee.request.closed", invoiced(3));
    chain.read().await;
    chain.time(NOW + 1_201);
    assert_eq!(chain.sent("stream.close", 2).await[1].0, stream(0x61));
    // C6: the deal that the client closed is dropped at once.
    assert!(buyer.deal("kept", "canonical").is_none());
    // The funding of that `next` and one more invoice come before the deal's closing.
    let funded = json!({"amount":(DEPOSIT + FEES.payout).to_string()});
    chain.push(stream(0x61), "tee.stream.funded", funded);
    chain.push(book, "tee.request.closed", invoiced(4));
    chain.read().await;
    let closing = json!({"requested_at":NOW + 4_800});
    chain.push(stream(0x61), "tee.stream.closing", closing);
    chain.read().await;
    // C6: the client ends the deal itself only after the silence of its seller.
    last_heard(&chain, stream(0x61), &deal, &offer.rates, NOW + 9_000);
    let heard = json!({"last_activity":NOW + 9_000});
    chain.push(stream(0x61), "tee.stream.empty_invoice", heard);
    chain.time(NOW + 10_200);
    chain.read().await;
    assert_eq!(chain.sent("stream.close", 2).await.len(), 2);
    chain.time(NOW + 10_201);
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
    chain.deploys(book, &deal, &offer.rates);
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
        chain.deploys(book, &terms(wallet, &order, 1, TLS), &rated(&order));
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
    let (history, _) = buyer.history(&view, book, &offers_by_stream(&view, book));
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
    store(&chain, &book, &offer(2, 20_000_000, 4096));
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
        chain.deploys(book, &terms(seller, &order, 1, TLS), &rated(&order));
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
    let (_, answers) = buyer.history(&view, book, &offers_by_stream(&view, book));
    let exactly = |medians: BTreeMap<OfferId, (Fraction, u64)>, expected: [(u8, u128); 2]| {
        assert_eq!(medians.len(), 2);
        for (((seller, _), (m, _)), (other, value)) in medians.iter().zip(expected) {
            let seller = seller[0];
            assert_eq!(seller, other);
            assert!(compare(m, &fraction(value, 1)).is_eq(), "{seller}: {m:?}");
        }
    };
    exactly(speeds(&answers), [(1, 200), (2, 500)]);
    exactly(first_tokens(&answers), [(1, 500), (2, 450)]);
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
#[tokio::test]
async fn c2_the_check_takes_every_term_of_the_deal_and_the_registration() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let buyer = start(&chain, disk.path()).await;
    let kept = Kept {
        keys: Keys::fresh(),
        model: "canonical".into(),
        session: "kept".into(),
        stream: Some(stream(0x51)),
        next: 1,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    let good = terms(0x51, &order(&offer, &kept.keys), 1, TLS);
    let registration = json!({"wallet_id":hex::encode([offer.seller_wallet[0];32]),"miner_pubkey":hex::encode(offer.miner_pubkey),
        "tls_spki_sha256":hex::encode(TLS),"expires_at":NOW + 1});
    let open =
        |terms: &[u8], rates: &Rates| buyer.open(terms.into(), rates.clone(), book, kept.clone());
    let check = |terms: &[u8], registration: &Value| {
        checked(&open(terms, &offer.rates), &offer, Some(registration), NOW)
    };
    assert!(check(&good, &registration));
    // The text, each price and the end of a line, and one line more.
    let changes: [fn(&mut Rates); 9] = [
        |r| r.text_sha256[0] ^= 1,
        |r| r.text_sha256[31] ^= 1,
        |r| r.lines[0].up_to += 1,
        |r| r.lines[0].price += 1,
        |r| r.lines[1].price += 1,
        |r| r.lines[2].price += 1,
        |r| r.lines[3].price += 1,
        |r| r.lines[4].price += 1,
        |r| {
            r.lines.push(tee_miner_provider_api::prices::line(5, 1));
        },
    ];
    for (n, change) in changes.into_iter().enumerate() {
        let mut rates = offer.rates.clone();
        change(&mut rates);
        let deal = open(&good, &rates);
        assert!(!checked(&deal, &offer, Some(&registration), NOW), "{n}");
    }
    // The seller wallet, the buyer key, the box key, the miner key, the TLS hash and the
    // endpoint's digest.
    for at in [64, 192, 224, 256, 288, 353] {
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
    assert!(!checked(&open(&good, &offer.rates), &offer, None, NOW));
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
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    fn follow(&self, _: [u8; 64]) {}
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
    let other = terms(0x70, &fields, value, TLS);
    chain.deploys([0x70; 64], &other, &rated(&fields));
    chain.read().await;
    let mut compact = terms(0x71, &fields, value, TLS);
    let s1 = ReclaimArgs::from_bytes(&reclaim(
        &compact,
        &rated(&fields),
        "canonical",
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
    chain.deploys(book, &compact, &rated(&fields));
    let miner = SigningKey::from_bytes(&[1; 32]);
    let void = handover(&miner, &Keys::fresh(), opened_stream, None);
    chain.push(opened_stream, "tee.stream.handover", void);
    assert_eq!(chain.sent("stream.close", 1).await[0].0, opened_stream);
    let (_, again, value) = chain.sent("market.order", 2).await.remove(1);
    let at = order_keys_start(&fields);
    assert_ne!(again[at..at + 64], fields[at..at + 64]);
    let second = terms(0x72, &again, value, TLS);
    chain.deploys(book, &second, &rated(&again));
    let failed = json!({"stream":hex::encode(stream(0x72)),"amount":"1"});
    chain.failed_backing(book, &second, &rated(&again), BACKING);
    chain.push(book, "tee.stream.failed", failed);
    assert!(matches!(call.await.unwrap(), Reply::Nothing));
    let fields = reclaim(&second, &rated(&again), "canonical", BENCH, BACKING);
    assert_eq!(
        chain.sent("market.reclaim", 1).await,
        [(book, fields, reclaim_funding())]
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
    chain.deploys(book, &terms, &offer.rates);
    let funded = json!({"amount":(value - NETWORK).to_string()});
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
    let busy = signed(&miner, &preimage(&deal(&miner), 3, [0; 5], 429));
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
    let (history, _) = buyer.history(&view, book, &offers_by_stream(&view, book));
    assert!(!history.contains_key(&([1; 64], digest(BENCH))));
}

/// C4, C10, P9: a seller that takes no connection, or refuses the deal's key in the handshake, has
/// read no request. The application gets the reason, the request holds no money and is one failure of
/// the seller, and the deal stays open for the next number.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c4_c10_a_request_that_no_seller_read_holds_no_money() {
    for refuses in [false, true] {
        let disk = tempfile::tempdir().unwrap();
        let stranger = tee_seller::client_key::Known(|_: &[u8; 32]| false);
        let (acceptor, tls) = seller_tls_for(Arc::new(stranger));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap().to_string();
        if refuses {
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    assert!(acceptor.accept(tcp).await.is_err());
                }
            });
        } else {
            drop(listener);
        }
        let (chain, book, buyer) = resumed(disk.path(), tls, 7, &at).await;
        for stream in [true, false] {
            let body =
                json!({"model":"canonical","messages":[],"stream":stream,"session_id":"kept"});
            match buyer.chat(body, None).await {
                Reply::Json(503, error) => assert_eq!(error["error"]["code"], "not_ready"),
                reply => panic!("refuses {refuses}: {reply:?}"),
            }
        }
        let deal = buyer.deal("kept", "canonical").unwrap();
        assert!(deal.open.lock().unwrap().is_empty());
        assert_eq!(deal.next(), 9);
        let kept = &Kept::read(disk.path())[0];
        assert_eq!((kept.next, kept.exposure.len()), (9, 0));
        let failure = (book, ([1; 64], digest(BENCH)), NOW);
        assert_eq!(*buyer.failures.lock().unwrap(), vec![failure; 2]);
        assert!(chain.sent.lock().unwrap().is_empty());
    }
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
        let (history, _) = buyer.history(&view, book, &offers_by_stream(&view, book));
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
    let (history, _) = buyer.history(&view, book, &offers_by_stream(&view, book));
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
    let error = refused(signed(&miner, &preimage(&deal(&miner), 5, [0; 5], 502)));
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
    let deal = terms(2, &order(&offer, &Keys::fresh()), 1, TLS);
    chain.deploys(book, &deal, &offer.rates);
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
    let (history, _) = buyer.history(&view, book, &offers_by_stream(&view, book));
    assert!(history.is_empty(), "{history:?}");
}

/// A Block Manager at a local address with the event `rows` of one book, the reply to every account
/// read and the time of its newest block, and its trust root. It counts the events that it `served`
/// and refuses a search for a name in an account with more events than it `searches` in time.
async fn block_manager(
    rows: Vec<Value>,
    account: Option<Value>,
    now: u64,
    searches: usize,
    served: Arc<AtomicUsize>,
) -> (String, Vec<u8>) {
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
    // The answer to one query; `None` is a search that takes too long.
    let answer = move |query: &str, variables: &Value| {
        let after = variables["after"].as_str().unwrap_or_default();
        let book = !variables["account"].is_null();
        let name = &variables["name"];
        let from = query.split_once("time_from: ").map_or(0, |(_, from)| {
            let digits = from.split(|c: char| !c.is_ascii_digit()).next();
            digits.unwrap().parse::<u64>().unwrap()
        });
        let of_account = |row: &&Value| book && row["src_account"] == variables["account"];
        if name.is_string() && rows.iter().filter(of_account).count() > searches {
            return None;
        }
        let rows = rows.iter().filter(of_account).filter(|row| {
            row["chain_order"].as_str().unwrap() > after
                && (name.is_null() || row["event_name"] == *name)
                && row["time"].as_u64().unwrap() >= from
        });
        let mut edges: Vec<_> = rows.map(|row| json!({"node":row})).collect();
        if query.contains("last: 1") {
            edges.drain(..edges.len().saturating_sub(1));
        }
        served.fetch_add(edges.len(), Ordering::SeqCst);
        let end = edges.last().map(|edge| edge["node"]["chain_order"].clone());
        Some(json!({"edges":edges,"pageInfo":{"endCursor":end,"hasNextPage":false}}))
    };
    let reply = move |axum::Json(request): axum::Json<Value>| {
        let query = request["query"].as_str().unwrap();
        let variables = &request["variables"];
        // One request may ask for the events of several accounts, as `q0`, `q1`, ...
        let blockchain = if query.contains("q0: ") {
            let fields = query.split(": avm_events(").skip(1).enumerate();
            let pages = fields.map(|(at, field)| {
                let of = |name: &str| variables[format!("{name}{at}")].clone();
                let own = json!({"account":of("account"),"name":of("name"),"after":of("after")});
                Some((format!("q{at}"), answer(field, &own)?))
            });
            let pages: Option<serde_json::Map<_, _>> = pages.collect();
            pages.map(Value::Object)
        } else if query.contains("avm_events") {
            answer(query, variables).map(|page| json!({"avm_events":page}))
        } else if query.contains("blocks(") {
            Some(json!({"blocks":{"edges":[{"node":{"gen_utime":now}}]}}))
        } else {
            Some(json!({"block":{}}))
        };
        let reply = blockchain.map_or_else(
            || json!({"errors":[{"message":"Request timeout"}]}),
            |blockchain| json!({"data":{"blockchain":blockchain}}),
        );
        async move { axum::Json(reply) }
    };
    let account = move || async move {
        let missing = json!({"code":"account_not_found"});
        let missing = (axum::http::StatusCode::NOT_FOUND, axum::Json(missing)).into_response();
        account.map_or(missing, |reply| axum::Json(reply).into_response())
    };
    // The network's front answers 502 to the first and then to every tenth request.
    let came = std::sync::atomic::AtomicUsize::new(0);
    let refuse = move |request: axum::extract::Request, next: axum::middleware::Next| {
        let refused = came
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            .is_multiple_of(10);
        async move {
            if refused {
                return axum::response::IntoResponse::into_response(
                    axum::http::StatusCode::BAD_GATEWAY,
                );
            }
            next.run(request).await
        }
    };
    let refuse = Arc::new(refuse);
    let refuse = move |request, next| refuse(request, next);
    let app = axum::Router::new()
        .route("/graphql", axum::routing::post(reply))
        .route("/v2/account", axum::routing::get(account))
        .layer(axum::middleware::from_fn(refuse));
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
    let manager = block_manager(rows, account, now, usize::MAX, Arc::default()).await;
    linked_to(manager, &[book], 0, native_address())
}

/// The buyer wallet `address` over the chain link that reads the Block Manager at this origin under
/// this root.
fn linked_to(
    (block_manager, root): (String, Vec<u8>),
    books: &[[u8; 64]],
    block_production_ms: u64,
    address: [u8; 64],
) -> tee_buyer::network::NetworkWallet {
    let settings = tee_seller::network::Settings {
        block_managers: vec![block_manager],
        roots: vec![root],
        block_production_ms,
        nodes: vec!["http://node.invalid".into()],
        sdk: "/sdk".into(),
        wasmtime_profile: "/profile".into(),
        network_id: None,
        wallet_acab: "/acab".into(),
        key_dir: "/keys".into(),
        gosh: [8; 32],
        packages: k1::PackageIds::fresh([7; 352]),
        book: tee_seller::network::BookArtifacts {
            wasm: "/wasm".into(),
            acab: "/acab".into(),
            descriptor: "/descriptor".into(),
        },
        verifiers: Vec::new(),
    };
    let link = tee_seller::network::NetworkChain::new(settings, books, &[]).unwrap();
    tee_buyer::network::NetworkWallet::from_seed(Arc::new(link), &[5; 32], address).unwrap()
}

/// The events of a chain double as the rows of a Block Manager.
fn rows_of(events: &[Event]) -> Vec<Value> {
    let field = |(name, value): (&String, &Value)| {
        let (kind, value) = match (name.as_str(), value) {
            (_, Value::Number(number)) => ("u64", number.to_string()),
            ("amount" | "commission" | "refunded", Value::String(money)) => ("u128", money.clone()),
            ("stream" | "seller_wallet" | "to", Value::String(address)) => {
                let (dapp, account) = address.split_at(64);
                ("address", format!("{dapp}:{account}"))
            }
            ("model_name" | "endpoint", Value::String(name)) => ("data", hex::encode(name)),
            (_, Value::String(bytes)) => ("data", bytes.clone()),
            (_, value) => ("data", hex::encode(value.to_string())),
        };
        json!({"name":name,"type":kind,"value":value})
    };
    let row = |(at, event): (usize, &Event)| {
        let node = |part: usize, name: &str, fields: Vec<Value>| {
            json!({"chain_order":format!("{:012}{at:08}{part}", event.block_time),"block_id":"b",
                "src_dapp_id":hex::encode(&event.source[..32]),
                "src_account":hex::encode(&event.source[32..]),"tx_hash":format!("{at:064}"),
                "lt":"1","time":event.block_time,"seq":part,"kind":"EXTERNAL","event_class":"1",
                "event_name":name,"topics":[],"fields":fields})
        };
        let data = event.data.as_object().unwrap();
        let of = |names: &[&str]| -> Vec<Value> {
            let named = names.iter().filter_map(|name| data.get_key_value(*name));
            named.map(field).collect()
        };
        // The endpoint of an offer and the rows of a report are in parts of their events.
        let own = data
            .iter()
            .filter(|(name, _)| !["endpoint", "rows", "slots", "list"].contains(&name.as_str()));
        let mut rows = vec![node(0, &event.name, own.map(field).collect())];
        if data.contains_key("endpoint") {
            let fields = of(&["endpoint", "provider", "seller_wallet", "signed_at"]);
            rows.push(node(1, "tee.offer.endpoint", fields));
        }
        if data.contains_key("list") {
            let mut fields = vec![json!({"name":"data","type":"data","value":data["list"]})];
            fields.extend(["part", "parts"].map(|n| json!({"name":n,"type":"u64","value":"1"})));
            rows.push(node(2, "tee.offer.list", fields));
        }
        if data.contains_key("rows") {
            let mut fields = of(&["rows"]);
            fields.extend(["part", "parts"].map(|n| json!({"name":n,"type":"u64","value":"1"})));
            rows.push(node(1, "tee.request.rows", fields));
        }
        rows
    };
    events.iter().enumerate().flat_map(row).collect()
}

/// B6: the publication of the report of the request `original` in the Book, which names no request
/// number outside its rows.
fn report(original: &Event) -> Event {
    use tee_market_api::{Encode, InvoiceList, InvoiceRow};
    let data = &original.data;
    let seller = if data["stream"] == hex::encode(stream(0x72)) {
        2
    } else {
        1
    };
    let paid = data["status"] == 1;
    let list = InvoiceList {
        rows: vec![InvoiceRow::chat(
            data["n"].as_u64().unwrap(),
            if paid { 9 } else { 0 },
            if paid { 4 } else { 0 },
            0,
            0,
            0,
            10,
            100,
            if paid { 1 } else { 5 },
            if paid { 200 } else { 502 },
        )],
    };
    let mut closed = original.clone();
    closed.data = json!({"stream":data["stream"],"count":1,"seller_wallet":hex::encode([seller; 64]),
        "report_hash":hex::encode([0; 32]),"amount":if paid {"7"} else {"0"},
        "commission":if paid {"1"} else {"0"},"rows":hex::encode(&list.to_bytes()[2..])});
    closed
}

/// A buyer wallet that reads a Block Manager and sends to the chain double.
struct OverNetwork(tee_buyer::network::NetworkWallet, Arc<Double>);

#[async_trait]
impl Wallet for OverNetwork {
    async fn deploy(&self) {}
    async fn send(&self, to: [u8; 64], method: &str, fields: Vec<u8>, value: u128) -> Sent {
        self.1.send(to, method, fields, value).await
    }
    async fn balance(&self, account: [u8; 64]) -> Option<u128> {
        self.1.balance(account).await
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        self.0.events().await
    }
    async fn event_view(&self) -> Option<(Vec<Event>, u64)> {
        self.0.event_view().await
    }
    async fn open_reports(&self, view: &mut View) {
        self.0.open_reports(view).await;
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    fn follow(&self, account: [u8; 64]) {
        self.0.follow(account);
    }
    fn follow_book(&self, book: [u8; 64]) {
        self.0.follow_book(book);
    }
    fn unserved(&self, book: [u8; 64]) -> bool {
        self.0.unserved(book)
    }
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        self.1.account_data(account).await
    }
    async fn initialized_stream(
        &self,
        book: [u8; 64],
        stream: [u8; 64],
        counter: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        self.1.initialized_stream(book, stream, counter).await
    }
}

/// 3.1, C1, C6, C8, C9, C10: a client that starts in a Book with many old results does not read
/// them, and does all that the whole history leads to. The reference wallet follows the whole account
/// before opening the Book. It goes on with its open deal, whose requests from before the last
/// `RANK_WINDOW` are settled, closes its closing deal and the deal of its interrupted order, knows
/// what the request of an ended deal cost, and orders from the same seller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_c9_a_restart_in_a_book_with_many_old_results_does_the_same_without_them() {
    const OLD: usize = 3_000;
    let (packages, gosh) = (k1::PackageIds::fresh([7; 352]), [8; 32]);
    let address = native_address();
    let parameters = k1::parameters(&packages, &gosh);
    let start = |wallet: Arc<dyn Wallet>, disk: &Path| {
        let setup = sdk::Setup {
            address,
            parameters,
            packages,
            gosh,
            fees: Fees {
                rent_per_day: 86_400,
                payout: 3,
                invoice_report: 0,
                work: 4,
                deploy: 11,
            },
            disk: disk.into(),
        };
        sdk::Client::start(wallet, setup)
    };
    // The parameters contract of the network, with no share of the choice left to a paused offer.
    let network = |chain: &Double| {
        for event in &mut chain.state.lock().unwrap().0 {
            if event.source == PARAMS {
                event.source = parameters;
                if event.name == "tee.params.tuning" {
                    event.data["tuning"]["recovery_share_percent"] = json!(0);
                }
            }
        }
    };

    // The disk: an order without an outcome, an open and a closing deal, and an old request.
    let disk = tempfile::tempdir().unwrap();
    let (before, book, _) = chain();
    network(&before);
    let client = start(before.clone(), disk.path()).await;
    // The double answers a read once its chain moves on.
    let blocks = async {
        loop {
            before.time(NOW);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let ordered = tokio::select! {
        _ = client.buy("canonical", sdk::Selection::Auto, sdk::Funding::Auto) => unreachable!(),
        _ = blocks => unreachable!(),
        ordered = before.sent("market.order", 1) => ordered[0].clone(),
    };
    client.shutdown();
    let order_keys = Kept::read(disk.path()).remove(0).keys;
    let kept = |session: &str, account: u8, exposure: &[u64]| {
        let kept = Kept {
            keys: Keys::fresh(),
            model: "canonical".into(),
            session: session.into(),
            stream: Some(stream(account)),
            next: 3,
            purchase: None,
            exposure: exposure.iter().map(|n| (*n, COST)).collect(),
            topped: None,
        };
        kept.write(disk.path());
        kept
    };
    let (open, closing) = (kept("open", 0x61, &[1, 2]), kept("closing", 0x62, &[]));
    let old = sdk::Request {
        stream: stream(0x63),
        n: 1,
    };
    let record = json!({"id":OWN_ID,"book":hex::encode(book)});
    let usage = r#"[1,{"prompt_tokens":9,"completion_tokens":4}]"#;
    let file = format!("{}-1.record", hex::encode(old.stream));
    fs::write(disk.path().join(file), format!("{record}\n{usage}")).unwrap();

    // The chain: of the two sellers the first fails in the window and the second failed before it.
    let [first, second] = [1, 2].map(|seller| offer(seller, 2_000_000, 4096));
    let of = |account: u8, fields: &[u8], buyer: [u8; 64]| {
        let mut terms = terms(account, fields, 8 * COST + NETWORK, TLS);
        terms[128..192].copy_from_slice(&buyer);
        terms
    };
    let result = |stream: [u8; 64], n: usize, status: u8| {
        let code = if status == 1 { 200 } else { 502 };
        json!({"stream":hex::encode(stream),"n":n,"seller_wallet":hex::encode([1; 64]),
            "status":status,"code":code,"input":9,"cached":0,"output":4,"write_short":0,"write_long":0,"generation_ms":100,
            "first_token_ms":10,"amount":"7","commission":"1"})
    };
    let history = || {
        let (chain, ..) = chain();
        network(&chain);
        for event in &mut chain.state.lock().unwrap().0 {
            event.block_time = NOW - 100_000;
        }
        chain.time(NOW - 99_000);
        store(&chain, &book, &first);
        store(&chain, &book, &second);
        let deploy = |account, fields: &[u8], buyer| {
            chain.deploys(book, &of(account, fields, buyer), &rated(fields));
        };
        let opened = |account, fields: &[u8], keys: &Keys| {
            deploy(account, fields, address);
            let funded = json!({"amount":(8 * COST).to_string()});
            chain.push(stream(account), "tee.stream.funded", funded);
            hand_over(&chain, keys, stream(account));
        };
        chain.time(NOW - 95_000);
        for (account, offer) in [(0x71, &first), (0x72, &second)] {
            deploy(account, &order(offer, &Keys::fresh()), [0x23; 64]);
        }
        chain.time(NOW - 90_000);
        for n in 1..=OLD {
            chain.push(book, "tee.request.closed", result(stream(0x72), n, 5));
        }
        chain.time(NOW - 80_000);
        deploy(0x63, &order(&first, &Keys::fresh()), address);
        chain.push(book, "tee.request.closed", result(old.stream, 1, 1));
        let ended = json!({"stream":hex::encode(old.stream),"seller_wallet":hex::encode([1; 64]),
            "handover":1});
        chain.push(book, "tee.stream.ended", ended);
        chain.time(NOW - 40_000);
        opened(0x61, &order(&first, &open.keys), &open.keys);
        chain.push(book, "tee.request.closed", result(stream(0x61), 1, 1));
        opened(0x62, &order(&first, &closing.keys), &closing.keys);
        chain.time(NOW - 2_000);
        let closed = json!({"requested_at":NOW - 800});
        chain.push(stream(0x62), "tee.stream.closing", closed);
        let fields = order(&first, &closing.keys);
        let deal = of(0x62, &fields, address);
        silent_seller(&chain, stream(0x62), &deal, &rated(&fields));
        opened(0x64, &ordered.1, &order_keys);
        chain.time(NOW - 1_000);
        chain.push(book, "tee.request.closed", result(stream(0x61), 2, 1));
        for n in 1..=20 {
            chain.push(book, "tee.request.closed", result(stream(0x71), n, 5));
            chain.push(book, "tee.request.closed", result(stream(0x72), OLD + n, 1));
        }
        chain
    };

    let mut outcomes = Vec::new();
    for searches in [usize::MAX, 1_000] {
        let copy = tempfile::tempdir().unwrap();
        for file in fs::read_dir(disk.path()).unwrap() {
            let file = file.unwrap();
            fs::copy(file.path(), copy.path().join(file.file_name())).unwrap();
        }
        let chain = history();
        let events = chain.state.lock().unwrap().0.clone();
        let history: Vec<_> = events
            .into_iter()
            .map(|event| match event.name.as_str() {
                "tee.request.closed" => report(&event),
                _ => event,
            })
            .collect();
        let rows = rows_of(&history);
        let served = Arc::new(AtomicUsize::new(0));
        let manager = block_manager(rows, None, NOW, searches, served.clone()).await;
        let wallet = OverNetwork(linked_to(manager, &[], 20, address), chain.clone());
        if searches < OLD {
            // The unindexed manager cannot answer a named request in this Book.
            // Load its complete account before promotion, retaining the same ranking inputs.
            wallet.0.follow(book);
            wallet.0.event_view().await.unwrap();
        }
        let client = start(Arc::new(wallet), copy.path()).await;
        let mut closes: Vec<_> = chain.sent("stream.close", 2).await;
        closes.sort();
        let closes: Vec<_> = closes.into_iter().map(|close| close.0).collect();
        assert_eq!(closes, [stream(0x62), stream(0x64)], "{searches}");
        let paid = paid_record(&client, old).await;
        assert_eq!(
            (paid.certified, paid.paid),
            (Some([9, 0, 4, 0, 0]), Some(8))
        );
        let deal = client.buyer().deal("open", "canonical").unwrap();
        assert_eq!((deal.deal.stream, deal.next()), (stream(0x61), 3));
        let settled = async {
            while !deal.kept.lock().unwrap().exposure.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let settled = tokio::time::timeout(Duration::from_secs(20), settled).await;
        settled.expect("every request of the open deal has its outcome");
        let offers = client.offers("canonical").await.offers.into_iter();
        let offers = offers.map(|o| {
            (
                o.seller_wallet,
                o.slots,
                o.tokens_per_second,
                o.first_token_ms,
            )
        });
        let offers: Vec<_> = offers.collect();
        let next = tokio::select! {
            _ = client.buy("canonical", sdk::Selection::Auto, sdk::Funding::Auto) => unreachable!(),
            next = chain.sent("market.order", 1) => next[0].1[..64].to_vec(),
        };
        assert_eq!(next, second.seller_wallet, "{searches}");
        client.shutdown();
        outcomes.push((offers, served.load(Ordering::SeqCst)));
    }
    let [(offers, few), (whole, all)] = outcomes.try_into().unwrap();
    assert_eq!(offers, whole);
    assert_eq!(offers.len(), 2);
    assert!(all > OLD && few < OLD / 2, "{few} rows of {all}");
}

/// 3.1, C9, S3, S5: the program `buy_on_network` over the network. Two deals ended before the last
/// `RANK_WINDOW` while no program ran. `close` prints the whole bill of both, whose records are on the
/// disk. After it the disk has no record of them, and `bill` prints the same for each. A view that did
/// not know a deal at its first read lacks its bills, and the program says so and prints no costs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_the_bill_of_a_deal_that_ended_long_ago_has_every_request() {
    use tee_market_api::{Encode, InvoiceList, InvoiceRow};
    let (packages, gosh) = (k1::PackageIds::fresh([7; 352]), [8; 32]);
    let address = native_address();
    let (chain, book, seller) = chain();
    for event in &mut chain.state.lock().unwrap().0 {
        event.block_time = NOW - 10_000;
        if event.source == PARAMS {
            event.source = k1::parameters(&packages, &gosh);
        }
    }
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    fs::create_dir(&state).unwrap();
    let money = 8 * COST + NETWORK;
    // A bill pays 7 and the commission 1. Three requests are in one bill and the last one of the second deal in a bill of its own.
    let bills = [(0x61, &[&[1, 2, 3][..]][..]), (0x62, &[&[1, 2], &[3]])];
    for (at, (account, lists)) in bills.into_iter().enumerate() {
        chain.time(NOW - 6_000 + 1_000 * at as u64);
        let kept = Kept {
            keys: Keys::fresh(),
            model: "canonical".into(),
            session: "buy_on_network".into(),
            stream: Some(stream(account)),
            next: 4,
            purchase: None,
            exposure: BTreeMap::new(),
            topped: None,
        };
        kept.write(&state);
        let fields = order(&seller, &kept.keys);
        let mut terms = terms(account, &fields, money, TLS);
        terms[128..192].copy_from_slice(&address);
        chain.deploys(book, &terms, &rated(&fields));
        let funded = json!({"amount":(money - HELD).to_string()});
        chain.push(stream(account), "tee.stream.funded", funded);
        let of = hex::encode(stream(account));
        for numbers in lists {
            let row = |n: &u64| InvoiceRow::chat(*n, 9, 4, 0, 0, 0, 10, 100, 1, 200);
            let rows = numbers.iter().map(row).collect::<Vec<_>>();
            let count = rows.len();
            let list = InvoiceList { rows }.to_bytes();
            let closed = json!({"stream":of,"count":count,"seller_wallet":hex::encode([1; 64]),
                "report_hash":hex::encode([0; 32]),"amount":"7","status":1,
                "commission":"1","rows":hex::encode(&list[2..])});
            chain.push(book, "tee.request.closed", closed);
        }
        let ended = json!({"stream":of,"seller_wallet":hex::encode([1; 64]),"handover":1});
        chain.push(book, "tee.stream.ended", ended);
        chain.push(
            address,
            "tee.deal.ended",
            json!({"stream":of,"refunded":"5"}),
        );
    }
    // The Book goes on, so the last `RANK_WINDOW` holds no bill of the two deals.
    chain.time(NOW - 10);
    let other = json!({"stream":hex::encode(stream(0x63)),"seller_wallet":hex::encode([1; 64]),
        "handover":1});
    chain.push(book, "tee.stream.ended", other);
    let mut events = chain.state.lock().unwrap().0.clone();
    for event in &mut events {
        if event.name == "tee.request.closed" {
            event.data.as_object_mut().unwrap().remove("status");
        }
    }
    let rows = rows_of(&events);
    let (origin, root) = block_manager(rows, None, NOW, usize::MAX, Arc::default()).await;
    let network = json!({"block_managers":[origin],"roots":[hex::encode(root)],
        "nodes":["http://node.invalid"],"network_id":null,"time_to_produce_block_millis":20,
        "gosh":hex::encode(gosh),"packages":hex::encode([7; 352]),"platform":"snp",
        "fees":{"rent_per_day":"86400","payout":"3","work":"4","deploy":"11"},
        "storage_attachment":"1","storage_interval_s":1});
    fs::write(directory.path().join("network.json"), network.to_string()).unwrap();
    let key = directory.path().join("key");
    fs::write(&key, hex::encode([5; 32])).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let config = sdk::Config {
        network_dir: directory.path().into(),
        wallet_key: key,
        wallet_address: hex::encode(address),
        state: state.clone(),
    };
    let model = "canonical".to_owned();
    let models = std::slice::from_ref(&model);
    let whole = |told: &str, (account, lists): (u8, &[&[u64]])| {
        for n in 1..=3 {
            assert!(
                told.contains(&format!("request {n}: answered (HTTP 200)")),
                "{told}"
            );
        }
        assert_eq!(told.matches("settlement {").count(), 3, "{told}");
        let cost = Program::cost(
            &hex::encode(stream(account)),
            money,
            8 * lists.len() as u128,
        );
        assert!(told.ends_with(&cost), "{told}");
    };

    let open = buy_on_network::deals(&state, &model, &book).unwrap();
    assert_eq!(open.len(), 2);
    let opened = sdk::Client::open(&config, models, false).await.unwrap();
    let (client, block) = (opened.client, opened.block);
    let closed = buy_on_network::close(&client, &state, &model, &book, open, block);
    let closed = tokio::time::timeout(Duration::from_secs(20), closed).await;
    let closed: Vec<_> = closed.unwrap().unwrap().into_iter().collect();
    assert_eq!(closed, bills.map(|bill| hex::encode(stream(bill.0))));
    for (stream, bill) in closed.iter().zip(bills) {
        whole(
            &buy_on_network::paid(&client, (address, book), stream, block).await,
            bill,
        );
    }
    drop(client);

    for bill in bills {
        let told = buy_on_network::bill(&config, &model, stream(bill.0));
        let told = tokio::time::timeout(Duration::from_secs(20), told).await;
        whole(&told.unwrap().unwrap(), bill);
    }

    let client = sdk::Client::open(&config, models, false)
        .await
        .unwrap()
        .client;
    for bill in bills {
        let of = hex::encode(stream(bill.0));
        let told = buy_on_network::paid(&client, (address, book), &of, block);
        let told = tokio::time::timeout(Duration::from_secs(20), told)
            .await
            .unwrap();
        assert!(told.contains("settlement history incomplete"), "{told}");
        assert!(!told.contains("SHELL"), "{told}");
    }
}

/// C1: the chain link gives the buyer wallet all retained rows at each read (C11), and the buyer
/// wallet keeps each of them once, so that no result is counted again at the next read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_a_row_that_the_chain_link_gives_again_is_one_event() {
    let book = fixture_book();
    let event = |name: &str, data: Value| Event {
        chain_order: String::new(),
        id: Vec::new(),
        source: book,
        name: name.into(),
        data,
        block_time: NOW,
    };
    let hash = hex::encode(Sha256::digest("canonical"));
    let created = json!({"model_hash":hash,"model_name":"canonical","flags":0});
    let closed = json!({"n":1,"status":5,"stream":hex::encode(stream(1))});
    let rows = rows_of(&[
        Event {
            source: k1::parameters(&k1::PackageIds::fresh([7; 352]), &[8; 32]),
            ..event(
                "tee.params.tuning",
                json!({"tuning":{"rank_window_s":1800}}),
            )
        },
        event("tee.book.created", created),
        report(&event("tee.request.closed", closed)),
    ]);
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
pub(super) fn native_id() -> [u8; 32] {
    tee_market_api::wallet_account::multisig_identity(
        tee_market_api::Address([3; 64]),
        &[5; 32],
        false,
    )
}

fn native_address() -> [u8; 64] {
    let packages = k1::PackageIds::fresh([7; 352]);
    k1::wallet(&packages, &[8; 32], &native_id())
}

pub(super) fn wallet_bytes(nonce: u64, signer: [u8; 32]) -> Vec<u8> {
    let packages = k1::PackageIds::fresh([7; 352]);
    let state = tee_market_api::WalletState {
        shared: tee_market_api::k1::shared_from_init(&[8; 32], packages.as_ref()).unwrap(),
        key: native_id(),
        nonce,
        registration: None,
        machine: None,
        proven_hw: None,
        module: None,
        boosts_at: 0,
        boosts_portions: [0; 3],
        boosts_epoch: 0,
        boosts_offers: 0,
        boosts_deals: 0,
        boosts_counts_due: false,
        boosts_purchase_receipts: 0,
        pending_deployment: None,
        paid_deployment: None,
        migrate_boosts: false,
    };
    use tee_market_api::{
        wallet_account::{MultisigAuthority, WalletAccount},
        Encode,
    };

    WalletAccount::MultisigWallet(
        Box::new(state),
        MultisigAuthority {
            owner: tee_market_api::Address([3; 64]),
            deployment_nonce: [5; 32],
            operational_key: signer,
            registration_current: false,
            key_generation: 1,
            module_current: false,
        },
    )
    .to_bytes()
}
fn wallet_read(shell: u128, nonce: u64, at: u64) -> Value {
    let state = wallet_bytes(
        nonce,
        SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes(),
    );
    wallet_read_with_state(shell, state, at)
}

fn wallet_read_with_state(shell: u128, state: Vec<u8>, at: u64) -> Value {
    use base64::Engine as _;
    use tee_market_api::{blake3, SHELL_CURRENCY_ID};
    let mut boc = vec![2, 0, 0, 0];
    boc.extend(native_address());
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
            "src_dapp_id":hex::encode(&native_address()[..32]),"src_account":hex::encode(&native_address()[32..]),
            "tx_hash":format!("{nonce:064}"),"lt":"1","time":NOW,"seq":0,"kind":"EXTERNAL",
            "event_class":"1","event_name":"tee.wallet.sent","topics":[],"fields":[
                {"name":"nonce","type":"u64","value":nonce.to_string()},
                {"name":"to","type":"address","value":to},
                {"name":"value","type":"u128","value":"1"}]})
    };
    let sent = |nonce: u64| sent_to(nonce, 9);
    let (end, before) = (NOW + 300, wallet_read(1, nonce - 1, NOW + 301));
    use tee_market_api::{wallet_account::WalletAccount, Decode, Encode};
    let stable = WalletAccount::from_bytes(&wallet_bytes(nonce + 1, [5; 32])).unwrap();
    let single = WalletAccount::Wallet(Box::new(stable.wallet().clone())).to_bytes();
    for (now, rows, account, never) in [
        // Its message can still run, whatever the state says.
        (end, vec![], before.clone(), false),
        (end + 1, vec![], before.clone(), true),
        // The state is not past the end yet, or a call as late as this one ran.
        (end + 1, vec![], wallet_read(1, nonce - 1, end), false),
        (end + 1, vec![], wallet_read(1, nonce, end + 1), true),
        (end + 1, vec![], wallet_read(1, nonce + 1, end + 1), true),
        (
            NOW,
            vec![sent(nonce + 1)],
            wallet_read_with_state(1, single, NOW),
            false,
        ),
        // W1: only the stable Wallet rejects a smaller operational nonce across rotations.
        (
            NOW,
            vec![sent(nonce + 1)],
            wallet_read(1, nonce + 1, NOW),
            true,
        ),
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
        Wallet::follow(&wallet, native_address());
        wallet.event_view().await.unwrap();
        assert_eq!(wallet.not_consumed(nonce, [9; 64]).await, never, "{case}");
    }
}

/// W1, W5, G11: an order must keep the owner's minimum after the call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w1_a_call_beyond_the_wallets_balance_takes_no_nonce() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    // The value 5, and the reserves and fees of the call.
    // Even a one-byte order has one body unit above the ordinary receiver class.
    let method = method_id("market.order");
    let fuel = tee_market_api::message_fuel(method, &[1]);
    let body = tee_seller::send_body(&[9; 64], method, 5, fuel, &[1]);
    let takes =
        tee_market_api::ACCOUNT_MINIMUM + tee_market_api::wallet_call_cost(5, fuel, &body[4..]);
    // A transfer pays storage through the observed block.
    let day = 86_400;
    // A wallet that the network does not show yet is asked for again until the client is closed.
    for method in ["market.order", "market.next"] {
        let missing = linked(fixture_book(), Vec::new(), None, NOW).await;
        let mut unproved = |_| panic!("unproved funds");
        let sending = missing.send_allocated([9; 64], method, vec![1], 5, &mut unproved);
        let closing = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            missing.close();
        };
        let (sent, ()) = tokio::join!(sending, closing);
        assert_eq!(sent, Sent::Refused);
    }
    for (shell, idle, allocated) in [
        (takes - 1, None, false),
        (takes, None, true),
        (takes - 1, Some(day), false),
        (takes, Some(day), false),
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
        let mut next = None;
        let _ = wallet
            .send_allocated([9; 64], "market.next", vec![1], shell, &mut |nonce| {
                next = Some(nonce);
                false
            })
            .await;
        assert!(next.is_none());
        let mut small = None;
        let _ = wallet
            .send_allocated([9; 64], "market.next", vec![1], 5, &mut |nonce| {
                small = Some(nonce);
                false
            })
            .await;
        assert!(small.is_some());
        let mut next = None;
        let _ = wallet
            .send_allocated([9; 64], "market.next", vec![1], shell, &mut |nonce| {
                next = Some(nonce);
                false
            })
            .await;
        assert!(next.is_none());
        // The same wallet may close a deal even when it cannot keep the minimum.
        let mut close_nonce = None;
        let _ = wallet
            .send_allocated([9; 64], "stream.close", vec![], 0, &mut |nonce| {
                close_nonce = Some(nonce);
                false
            })
            .await;
        assert!(close_nonce.is_some());
        let short = wallet
            .order_shortfall(5, 4 * tee_market_api::FEE_UNIT, &[1])
            .await;
        assert_eq!(short.is_none(), allocated, "{shell}");
        if let Some((needed, balance)) = short {
            assert_eq!(balance, shell);
            assert!(needed > shell && needed >= takes, "{needed}");
        }
        // An ordinary transfer has no order body. Its one-unit smaller reserve still fits.
        assert_eq!(wallet.shortfall(5).await, None);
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
    let broken = refused(signed(&miner, &preimage(&deal(&miner), 5, [0; 5], 502)));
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
    let (program, mut sent) = Program::new(183, vec![None]).await;
    let chain = &program.chain;
    let disk = program.disk.path();
    let kept = Kept {
        keys: Keys::fresh(),
        model: "canonical".into(),
        session: "kept".into(),
        stream: Some(stream(0x24)),
        next: 4,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk);
    let offer = offer(1, 2_000_000, 4096);
    let amount = 2 * COST + NETWORK;
    let previous = terms(0x24, &order(&offer, &kept.keys), amount, program.tls);
    chain.deploys(program.book, &previous, &offer.rates);
    chain.push(
        stream(0x24),
        "tee.stream.funded",
        json!({"amount":(amount-11).to_string()}),
    );
    let at = format!("{}:8701", program.host);
    let evidence = handover(
        &program.miner,
        &kept.keys,
        stream(0x24),
        Some(at.as_bytes()),
    );
    chain.push(stream(0x24), "tee.stream.handover", evidence);
    let buyer = start(chain, disk).await;
    assert!(buyer.deal("kept", "canonical").is_some());
    tokio::spawn(buyer.clone().follow());
    let closing = json!({"requested_at":NOW + 1_200});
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
    let (next, _) = program.opens().await;
    assert_ne!(next, stream(0x24));
    let (n, _, mut after) = tokio::time::timeout(Duration::from_secs(8), sent.recv())
        .await
        .unwrap()
        .unwrap();
    after.sort_unstable();
    assert_eq!((n, after), (1, vec![2, 4]));
    assert_eq!(buyer.deal("kept", "canonical").unwrap().deal.stream, next);
    assert_eq!(chain.sent("market.order", 0).await.len(), 1);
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
    chain.deploys(book, &failed, &offer.rates);
    let event = json!({"stream":hex::encode(stream(0x63)),"amount":"777"});
    chain.failed_backing(book, &failed, &offer.rates, BACKING);
    chain.push(book, "tee.stream.failed", event.clone());
    let buyer = start(&chain, disk.path()).await;
    tokio::spawn(buyer.clone().follow());
    let fields = reclaim(&failed, &offer.rates, "canonical", BENCH, BACKING);
    assert_eq!(
        chain.sent("market.reclaim", 1).await,
        [(book, fields.clone(), reclaim_funding())]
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
        (book, fields, reclaim_funding())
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
    chain.deploys(book, &failed, &offer.rates);
    let event = json!({"stream":hex::encode(stream(0x63)),"amount":"1"});
    chain.failed_backing(book, &failed, &offer.rates, BACKING);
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
    let fields = reclaim(&failed, &offer.rates, "canonical", BENCH, BACKING);
    assert_eq!(
        chain.sent("market.reclaim", 1).await,
        [(book, fields, reclaim_funding())]
    );
    for now in 5..8 {
        chain.time(now);
        chain.read().await;
    }
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
}

/// Old payout-progress record tags cannot be interpreted as current backing.
#[test]
fn b14_old_payout_progress_records_are_refused() {
    let mut raw = vec![0; RetainedBookRecord::LEN];
    raw[0] = 5;
    assert!(RetainedBookRecord::read(&raw).is_err());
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
    chain.deploys(book, &failed, &offer.rates);
    let stream = json!({"stream":hex::encode(stream(0x63)),"amount":"1"});
    chain.push(book, "tee.stream.failed", stream.clone());
    chain.push(book, "tee.stream.reclaimed", stream);
    start(&chain, disk.path()).await;
    assert!(chain.sent.lock().unwrap().is_empty());
}

/// C6, S5, G5: a deal without a running answer ends 1,200 s after the seller's last message; a
/// funding is none. The next request orders a new deal by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6_a_deal_without_an_answer_ends_after_the_silence_of_its_seller() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, buyer) = resumed(disk.path(), TLS, 2, "").await;
    let deal = buyer.deal("kept", "canonical").unwrap();
    tokio::spawn(buyer.clone().follow());
    // A refusal 100 s after the funding.
    chain.time(NOW + 100);
    let refusal = json!({"stream":hex::encode(stream(0x24)),"n":1,"seller_wallet":hex::encode([1; 64]),
        "status":4,"code":422,"amount":"0"});
    chain.push(book, "tee.request.closed", refusal);
    let offered = offer(1, 2_000_000, 4096);
    let terms = terms(0x24, &order(&offered, &Keys::fresh()), COST + NETWORK, TLS);
    last_heard(&chain, stream(0x24), &terms, &offered.rates, NOW + 100);
    chain.time(NOW + 200);
    chain.push(stream(0x24), "tee.stream.funded", json!({"amount":"1"}));
    // Once the client read a second change, it has done what the first one asked for.
    for _ in 0..2 {
        chain.time(NOW + 1_300);
        chain.read().await;
    }
    assert!(!deal.closed.load(Ordering::SeqCst));
    assert!(chain.sent("stream.close", 0).await.is_empty());
    chain.time(NOW + 1_301);
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x24));
    assert!(buyer.deal("kept", "canonical").is_none());
    // The first registration and offer of the seller have expired meanwhile.
    let mut offer = offer(1, 2_000_000, 4096);
    (offer.signed_at, offer.expires_at) = (NOW + 1_301, NOW + 2_000);
    store(&chain, &book, &offer);
    let registration = json!({"wallet_id":hex::encode([offer.seller_wallet[0];32]),"miner_pubkey":hex::encode(offer.miner_pubkey),
        "tls_spki_sha256":hex::encode(TLS),"expires_at":NOW + 2_000});
    chain.push(offer.seller_wallet, "tee.registration_v2", registration);
    chain.read().await;
    let call = tokio::spawn(async move {
        let body = json!({"model":"canonical","messages":[],"session_id":"kept"});
        buyer.chat(body, None).await
    });
    assert_eq!(chain.sent("market.order", 1).await.len(), 1);
    call.abort();
}

/// C6: the client does not end a deal in which an answer runs, however long its seller is silent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6_a_deal_with_a_running_answer_is_not_ended() {
    let disk = tempfile::tempdir().unwrap();
    let (at, tls, mut requests) = seller_program(disk.path(), vec![None]).await;
    let (chain, _, buyer) = resumed(disk.path(), tls, 1, &at).await;
    let deal = buyer.deal("kept", "canonical").unwrap();
    tokio::spawn(buyer.clone().follow());
    let call = tokio::spawn(async move {
        let body = json!({"model":"canonical","messages":[],"session_id":"kept"});
        buyer.chat(body, None).await
    });
    assert_eq!(requests.recv().await.unwrap().0, 1);
    for _ in 0..2 {
        chain.time(NOW + 3_601);
        chain.read().await;
    }
    assert!(!deal.closed.load(Ordering::SeqCst));
    assert!(chain.sent("stream.close", 0).await.is_empty());
    call.abort();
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
    chain.deploys(book, &deal, &offer.rates);
    let buyer = start(&chain, disk.path()).await;
    assert!(buyer.deal("kept", "canonical").is_none());
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x61));
}

/// The rates of the approved vectors.
fn vector_rates(common: &Value) -> Rates {
    let rates = &common["rates"];
    let line = |line: &Value| {
        let number = |name: &str| line[name].as_u64().unwrap();
        RateLine {
            kind: number("kind") as u8,
            size: number("size") as u8,
            variant: number("variant") as u8,
            up_to: number("up_to") as u32,
            price: number("price"),
        }
    };
    Rates {
        text_sha256: field(rates, "text_sha256_hex").try_into().unwrap(),
        lines: rates["lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(line)
            .collect(),
    }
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
    offer.rates = vector_rates(common);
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
    let model = common["model_name"].as_str().unwrap();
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
        event.extend(common["commission_bp"].as_u64().unwrap().to_be_bytes());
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

        let body =
            ReclaimArgs::from_bytes(&reclaim(&terms, &vector_rates(common), model, id, backing))
                .unwrap()
                .to_bytes();
        assert_eq!(
            [&(body.len() as u32).to_le_bytes()[..], &body].concat(),
            field(vector, "body_hex")
        );
        event[320] = 33;
        assert!(decode_terms(book, &json!({"terms":hex::encode(&event)})).is_none());
        event[320] = 32;
        event.pop();
        assert!(decode_terms(book, &json!({"terms":hex::encode(event)})).is_none());
    }
}

fn add_offer(chain: &Double, book: &[u8; 64]) -> Offer {
    let other = offer_for(1, OTHER, 2_000_000, 4096);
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
        chain.deploys(book, &terms(account, &fields, 1, TLS), &rated(&fields));
    }
    chain.time(NOW);
    let closed = |account: u8, n: u64, status: u8, code: u16, first_token_ms: u32| {
        json!({"stream":hex::encode(stream(account)),"n":n,"seller_wallet":hex::encode([1;64]),
            "status":status,"code":code,"output":100,"generation_ms":1000,"first_token_ms":first_token_ms})
    };
    chain.push(book, "tee.request.closed", closed(1, 1, 1, 200, 30));
    chain.push(book, "tee.request.closed", closed(2, 1, 1, 200, 15));
    let buyer = start(&chain, disk.path()).await;
    let history = |view| buyer.history(view, book, &offers_by_stream(view, book));
    let before = buyer.view.lock().unwrap().clone();
    assert_eq!(history(&before).0[&bench.id()], [false]);
    assert_eq!(history(&before).0[&other.id()], [false]);
    assert_eq!(buyer.candidates(&before, "canonical").len(), 2);
    chain.push(book, "tee.request.closed", closed(1, 2, 4, 502, 0));
    let after = buyer.read().await;
    let (results, answers) = history(&after);
    assert_eq!(results[&bench.id()], [false, true]);
    assert_eq!(results[&other.id()], [false]);
    let medians = first_tokens(&answers);
    assert!(compare(&medians[&bench.id()].0, &fraction(30, 1)).is_eq());
    assert!(compare(&medians[&other.id()].0, &fraction(15, 1)).is_eq());
    let tuning = after.value(PARAMS, "tuning");
    let chosen = choose(
        &[&bench, &other],
        &results,
        tuning,
        None,
        &Medians::default(),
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
    let miner = SigningKey::from_bytes(&[1; 32]);
    for (code, local, move_on) in [
        (502, None, true),
        (429, None, true),
        (401, None, true),
        (400, None, false),
        (422, None, false),
        (503, Some(("503 Service Unavailable", "not_ready")), true),
        (401, Some(("401 Unauthorized", "bad_signature")), false),
        (402, Some(("402 Payment Required", "not_covered")), false),
    ] {
        let (unavailable, expected) = if let Some((status, reason)) = local {
            let raw = own(reason);
            (
                Some(http(status, &raw)),
                serde_json::from_str::<Value>(&raw).unwrap(),
            )
        } else {
            let v = refused(signed(
                &miner,
                &preimage(&deal(&miner), if code == 429 { 3 } else { 4 }, [0; 5], code),
            ));
            let stream = format!("data: {v}\n\ndata: [DONE]\n\n");
            (Some(http("200 OK", &stream)), v)
        };
        let disk = tempfile::tempdir().unwrap();

        let (at, tls, _requests) = seller_program(disk.path(), vec![unavailable]).await;
        let (chain, book, buyer) = resumed(disk.path(), tls, 7, &at).await;
        let other = add_offer(&chain, &book);
        buyer.read().await;
        let body = json!({"model":"canonical","messages":[],"session_id":"kept","stream":true});
        if !move_on {
            let reply = tokio::time::timeout(Duration::from_secs(8), buyer.chat(body, None))
                .await
                .unwrap();
            let Reply::Json(status, actual) = reply else {
                panic!("expected a buyer error")
            };
            assert_eq!(actual, expected, "code {code}");
            assert!(status >= 400);
            assert!(buyer.deal("kept", "canonical").is_some());
            assert!(chain.sent("market.order", 0).await.is_empty());
            assert!(chain.sent("stream.close", 0).await.is_empty());
            continue;
        }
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
        assert_eq!(chain.sent("market.order", 0).await.len(), 1);
        assert_eq!(chain.sent("stream.close", 0).await.len(), 1);
    }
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
    let free = offer_for(2, suffixed, 0, 4096);
    let dear = offer(3, 5_000_000, 4096);
    let short = offer(4, 2_000_000, 1024);
    for offer in [&free, &dear, &short] {
        store(&chain, &book, offer);
    }
    // History: every request of the admitted offer failed, none of the free one.
    chain.time(NOW - 100);
    for (account, offer) in [(1, &admitted), (2, &free)] {
        let fields = order(offer, &Keys::fresh());
        chain.deploys(book, &terms(account, &fields, 1, TLS), &rated(&fields));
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
    let (history, _) = buyer.history(&view, book, &offers_by_stream(&view, book));
    let tuning = view.value(PARAMS, "tuning");
    let none = Medians::default();
    let pick = |offers: &[&Offer]| {
        choose(offers, &history, tuning, None, &none, || 0.5).map(|o| o.seller_wallet[0])
    };
    assert_eq!(pick(&[&admitted, &dear]), Some(1));
    assert_eq!(pick(&[&admitted, &free, &dear, &short]), Some(2));
    let allow: Allow = Arc::new(|_, offer, _| {
        tee_buyer::origin(&offer.provider) == Some("https://bench.example")
            && offer.rates.lines[4].price <= 4_000_000
            && offer.rates.context_length() >= 4096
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
// X7.1: the authorization goes right before the signed order.
const COVERED_NONCE: u64 = RESERVED + 1;
const COVER_FUEL: u128 = 9 * tee_market_api::FEE_UNIT;
const ORDER: [u8; 64] = [0x0d; 64];

#[async_trait]
impl Wallet for CoveredWallet {
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        if account == ORDER {
            // Phase, network, package vector and the fixed fields of an Order without authorizations.
            return Some(vec![1; 33 + 352 + 498]);
        }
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
        assert_eq!(count, COVERED_NONCE - RESERVED + 1);
        Some((RESERVED, COVER_FUEL))
    }
    async fn send_order(
        &self,
        book: [u8; 64],
        fields: Vec<u8>,
        value: u128,
        fuel: u128,
        reserved: Option<u64>,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Option<Sent> {
        if reserved.is_none() {
            assert_eq!(
                fuel,
                tee_market_api::message_fuel(method_id("market.order"), &fields)
            );
            return self
                .chain
                .send_order(book, fields, value, fuel, None, allocated)
                .await;
        }
        // The authorized reserve is signed even when it exceeds the ordinary quote.
        assert_eq!(fuel, COVER_FUEL);
        let nonce = reserved.expect("the covered order owns the final reserved nonce");
        assert_eq!(nonce, COVERED_NONCE);
        assert!(
            self.send_at(nonce, book, "market.order", fields, value)
                .await
        );
        Some(Sent::Unknown(Some(nonce)))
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
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    fn follow(&self, _: [u8; 64]) {}
    async fn initialized_stream(
        &self,
        _: [u8; 64],
        _: [u8; 64],
        _: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        None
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
/// final reserved nonce, only once the book's account view shows the installed authorization.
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
    let funding = tee_market_api::SANDBOX_REFERRAL_FUNDING;
    assert_eq!(authorize, (ORDER, b"authorize".to_vec(), funding));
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
            COVERED_NONCE,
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
        &COVERED_NONCE.to_le_bytes(),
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
            ("market.order".to_owned(), COVERED_NONCE)
        ]
    );
    call.abort();
}

/// X11.1, Extensions B5: an extended S1 deploy is the buyer's deal once the Book's retained exact
/// S1 bytes of its counter open the published `init_data_hash`; here its TLS hash is not the
/// registration's, so the opened deal is closed like any ordinary one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn x11_1_an_extended_deploy_is_opened_from_the_retained_s1() {
    use tee_market_api::{Address, Protected, Seller, StreamTerms};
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
    let s1 = StreamTerms {
        flags: 0,
        model_hash: Sha256::digest("canonical").into(),
        model_name: tee_market_api::ModelName::new(b"canonical").unwrap(),
        buyer_wallet: Address(WALLET),
        buyer_pubkey: fields[at..at + 32].try_into().unwrap(),
        buyer_box_pubkey: fields[at + 32..at + 64].try_into().unwrap(),
        seller: Seller {
            wallet: Address(fields[..64].try_into().unwrap()),
            miner_pubkey: SigningKey::from_bytes(&[fields[0]; 32])
                .verifying_key()
                .to_bytes(),
            tls_spki_sha256: [0x99; 32],
            rates: rated(&fields),
            provider: offer.provider.as_bytes().to_vec(),
        },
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
    chain.rates(book, stream(0x51), &rated(&fields));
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
    chain.rates(book, stream(0x51), &rated(&fields));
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
        &offer.rates,
        "canonical",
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
    chain.rates(book, address, &offer.rates);
    chain.push(
        book,
        "tee.stream.failed",
        json!({"stream":hex::encode(address),"amount":"777"}),
    );
    let _buyer = start_with(wallet, disk.path()).await;
    assert_eq!(
        *chain.sent.lock().unwrap(),
        [(
            "market.reclaim".into(),
            book,
            original.to_bytes(),
            reclaim_funding()
        )]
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
    chain.deploys(book, &compact, &offer.rates);
    chain.push(
        book,
        "tee.stream.failed",
        json!({"stream":hex::encode(address),"amount":"777"}),
    );
    let buyer = start_with(wallet.clone(), disk.path()).await;
    assert!(chain.sent.lock().unwrap().is_empty());

    let original = ReclaimArgs::from_bytes(&reclaim(
        &compact,
        &offer.rates,
        "canonical",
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
        [(
            "market.reclaim".into(),
            book,
            original.to_bytes(),
            reclaim_funding()
        )]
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
        &offer.rates,
        "canonical",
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
        chain.deploys(book, &deal, &offer.rates);
        let funded = json!({"amount":(value - NETWORK).to_string()});
        chain.push(stream(account), "tee.stream.funded", funded);
        hand_over(&chain, &kept.keys, stream(account));
    }
    let setup = || sdk::Setup {
        address: WALLET,
        parameters: PARAMS,
        packages: k1::PackageIds::fresh([7; 352]),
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
    // C9: the old process has exited at restart. Aborting its reader
    // schedules cancellation, but it can still take the double's only
    // pending view until it releases the wallet.
    while Arc::strong_count(&chain) != 1 {
        tokio::task::yield_now().await;
    }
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
        let next = (book, stream(account).to_vec(), 77 + next_funding());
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
        chain.deploys(book, &deal, &offer.rates);
        let funded = json!({"amount":(value - NETWORK).to_string()});
        chain.push(stream(0x75), "tee.stream.funded", funded);
        hand_over(&chain, &kept.keys, stream(0x75));
        // X1: the Stream's actual balance covers no request.
        chain
            .balances
            .lock()
            .unwrap()
            .insert(stream(0x75), tee_market_api::ACCOUNT_MINIMUM);
        let setup = sdk::Setup {
            address: WALLET,
            parameters: PARAMS,
            packages: k1::PackageIds::fresh([7; 352]),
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
        let speeds = BTreeMap::from([
            (([1; 64], digest(BENCH)), (first.clone(), 1)),
            (([2; 64], digest(BENCH)), (second.clone(), 1)),
        ]);
        let medians = Medians {
            speeds,
            ..Default::default()
        };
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

/// Formal case MK-10, Market C1 step 3 "Speed": a slow offer gets no new session while another is
/// left. Its median is below the application's minimum or, without an order of step 6,
/// `ratio_percent` % of it is at most the median of the other candidates' medians. One draw of
/// `RECOVERY_SHARE` serves the pause and the speed.
#[test]
fn mk10_c1_a_slow_offer_is_behind_the_others() {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    const NO_RECOVERY: f64 = 0.05;
    // The offers of `speeds` (a seller, its median as a fraction, none when not judged) at one
    // price and rank: the sellers that the default choice, or the order `sort`, can take.
    let pick = |speeds: &[(u8, Option<(u128, u128)>)],
                failing: &[u8],
                sort: Option<Sort>,
                minimum: Option<u64>,
                recovery: f64| {
        let offers: Vec<Offer> = speeds
            .iter()
            .map(|(seller, _)| offer(*seller, 2_000_000, 100))
            .collect();
        let history = speeds
            .iter()
            .map(|(seller, _)| {
                let failed = failing.contains(seller);
                (([*seller; 64], digest(BENCH)), vec![failed; 10])
            })
            .collect();
        let speeds: BTreeMap<_, _> = speeds
            .iter()
            .filter_map(|(seller, speed)| {
                let (tokens, seconds) = (*speed)?;
                Some((
                    ([*seller; 64], digest(BENCH)),
                    (fraction(tokens, seconds), 10),
                ))
            })
            .collect();
        let medians = Medians {
            speeds,
            minimum,
            ..Default::default()
        };
        let candidates: Vec<&Offer> = offers.iter().collect();
        let mut taken = BTreeSet::new();
        for tie in 0..12 {
            // One recovery draw, then the draws of the choice at one value.
            let mut draws = [recovery].into_iter();
            let chosen = choose(&candidates, &history, &tuning, sort, &medians, || {
                draws.next().unwrap_or((f64::from(tie) + 0.5) / 12.0)
            });
            taken.insert(chosen.unwrap().seller_wallet[0]);
        }
        taken.into_iter().collect::<Vec<_>>()
    };
    let default =
        |speeds: &[(u8, Option<(u128, u128)>)]| pick(speeds, &[], None, None, NO_RECOVERY);
    let at = |tokens| Some((tokens, 1));
    // Two offers: exactly half is slow, a hair above is not.
    assert_eq!(default(&[(1, at(50)), (2, at(100))]), [2]);
    assert_eq!(
        default(&[(1, Some((50_000_001, 1_000_000))), (2, at(100))]),
        [1, 2]
    );
    // The median of the others: 100 of 80, 100 and 400, and 90 of 80 and 100, not the fastest.
    let four = |own| [(1, own), (2, at(80)), (3, at(100)), (4, at(400))];
    assert_eq!(default(&four(at(50))), [2, 3, 4]);
    assert_eq!(default(&four(at(51))), [1, 2, 3, 4]);
    assert_eq!(default(&four(at(45))[..3]), [2, 3]);
    assert_eq!(default(&four(at(46))[..3]), [1, 2, 3]);
    // An offer that is not judged is not slow, and without a judged other offer none is.
    assert_eq!(default(&[(1, None), (2, at(100))]), [1, 2]);
    assert_eq!(default(&[(1, at(1)), (2, None)]), [1, 2]);
    assert_eq!(default(&[(1, at(1))]), [1]);
    // Every offer left is slow: the only fast one is paused, or the minimum is above them all.
    let three = [(1, at(10)), (2, at(10)), (3, at(100)), (4, at(100))];
    assert_eq!(pick(&three, &[], None, None, NO_RECOVERY), [3, 4]);
    let failing = [(1, at(10)), (2, at(12)), (3, at(100))];
    assert_eq!(pick(&failing, &[3], None, Some(20), NO_RECOVERY), [1, 2]);
    assert_eq!(
        pick(&three, &[], None, Some(101), NO_RECOVERY),
        [1, 2, 3, 4]
    );
    // A failing offer stays behind a slow one.
    let two = [(1, at(50)), (2, at(100))];
    assert_eq!(pick(&two, &[2], None, None, NO_RECOVERY), [1]);
    // RECOVERY_SHARE is kept for the slow offer, by the same draw as for the paused one.
    assert_eq!(pick(&two, &[], None, None, 0.049), [1]);
    // An order of step 6 does not compare the speeds.
    for sort in [Sort::Price, Sort::Latency] {
        assert_eq!(pick(&two, &[], Some(sort), None, NO_RECOVERY), [1, 2]);
    }
    assert_eq!(pick(&two, &[], Some(Sort::Speed), None, NO_RECOVERY), [2]);
    // The application's minimum: a median at it is not slow, one below it is, also with an order
    // and without another judged offer.
    let near = [(1, at(60)), (2, at(100))];
    for sort in [None, Some(Sort::Price), Some(Sort::Latency)] {
        let minimum = |minimum| pick(&near, &[], sort, Some(minimum), NO_RECOVERY);
        assert_eq!(minimum(60), [1, 2]);
        assert_eq!(minimum(61), [2]);
        let alone = [(1, at(60)), (2, None)];
        assert_eq!(pick(&alone, &[], sort, Some(61), NO_RECOVERY), [2]);
    }
}

/// Formal case MK-10, Market C1 step 3 "Speed", from the events: the free offer of seller 1 is
/// taken unless it is slow, and the paid one of seller 2 otherwise. It is judged by at least
/// `min_requests` speeds of the window, recovers when they leave it, and an order of step 6 leaves
/// only the application's minimum speed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mk10_c1_the_speeds_of_the_window_decide_the_order_of_a_call() {
    // The speeds of seller 1, whether an event without a speed follows, the time of the call
    // after them, the order and the minimum that the application sets, and the seller taken.
    for (speeds, unmeasured, later, sort, minimum, seller) in [
        (10, false, 0, None, None, 2),
        (9, true, 0, None, None, 1),
        (10, false, 1800, None, None, 2),
        (10, false, 1801, None, None, 1),
        (10, false, 0, Some(Sort::Price), None, 1),
        (10, false, 0, Some(Sort::Price), Some(50), 1),
        (10, false, 0, Some(Sort::Price), Some(51), 2),
        (9, true, 0, Some(Sort::Price), Some(51), 1),
    ] {
        let case = format!("{speeds} {later} {minimum:?} {}", sort.is_some());
        let disk = tempfile::tempdir().unwrap();
        let (chain, book, _) = chain();
        // No recovery share, so that the choice is certain.
        let tuning = json!({"rank_window_s":1800,"recovery_share_percent":0,
            "pause_threshold":{"min_requests":10,"ratio_percent":200,"margin_points":5}});
        chain.push(PARAMS, "tee.params.tuning", json!({ "tuning": tuning }));
        let mut free = offer(1, 0, 4096);
        free.signed_at += 1;
        let paid = offer(2, 2_000_000, 4096);
        store(&chain, &book, &free);
        store(&chain, &book, &paid);
        chain.time(NOW - later);
        for (account, offer) in [(1, &free), (2, &paid)] {
            let fields = order(offer, &Keys::fresh());
            let deal = terms(account, &fields, 1, TLS);
            chain.deploys(book, &deal, &rated(&fields));
        }
        let answered = |account: u8, output: u32, generation: u32| {
            let closed = json!({"stream":hex::encode(stream(account)),"n":1,
                "seller_wallet":hex::encode([account; 64]),"status":1,"code":200,
                "output":output,"generation_ms":generation,"first_token_ms":30});
            chain.push(book, "tee.request.closed", closed);
        };
        (0..speeds).for_each(|_| answered(1, 50, 1000));
        if unmeasured {
            answered(1, 1, 0);
        }
        chain.time(NOW);
        (0..10).for_each(|_| answered(2, 100, 1000));
        let setup = sdk::Setup {
            address: WALLET,
            parameters: PARAMS,
            packages: k1::PackageIds::fresh([7; 352]),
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
        client.sort(sort);
        client.minimum_speed(minimum);
        let caller = client.buyer().clone();
        let body = json!({"model":"canonical","messages":[],"session_id":"speed"});
        let call = tokio::spawn(async move { caller.chat(body, None).await });
        let ordered = chain.sent("market.order", 1).await.remove(0).1;
        assert_eq!(ordered[..64], [seller; 64], "{case}");
        call.abort();
        client.shutdown();
    }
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
            &Medians::default(),
            || draws.next().unwrap_or(0.0),
        );
        assert!(chosen.is_some());
    }
}

/// C1 steps 3 to 6: when the pause leaves no candidate, all of them are used, and the choice runs
/// over all of them as if none were paused: at prices of 1 to 2 the 1/price² weights are 4 to
/// 1, so of 100 even draws 80 take seller 1 and 20 take seller 2, and the price sort always takes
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
        choose(offers, &history, &tuning, sort, &Medians::default(), || {
            draws.next().unwrap_or(0.0)
        })
        .map(|o| o.seller_wallet[0])
    };
    // How many of 100 even draws take each seller: no draw is tied to a seller.
    let shares = |offers: &[&Offer], sort: Option<Sort>| {
        let mut taken = [0; 3];
        for at in 0..100 {
            let seller = pick(offers, sort, (f64::from(at) + 0.5) / 100.0).unwrap();
            taken[usize::from(seller) - 1] += 1;
        }
        taken
    };
    let paused = [&one, &two];
    assert_eq!(shares(&paused, None), [80, 20, 0]);
    assert_eq!(shares(&paused, Some(Sort::Price)), [100, 0, 0]);
    let all = [&one, &two, &three];
    assert_eq!(shares(&all, None), [0, 0, 100]);
    assert_eq!(shares(&all, Some(Sort::Price)), [0, 0, 100]);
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
        chain.deploys(book, &terms, &offer.rates);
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
        let end = NOW + 1_201;
        silent_seller(&chain, stream(0x24), &terms, &offer.rates);
        chain.push(
            stream(0x24),
            "tee.stream.closing",
            json!({"requested_at":end}),
        );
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
    store(&chain, &book, &offer(2, 2_000_000, 4096));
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
/// the price being the step 4 cost of the typical request. Over
/// every value of a uniform draw below the sum of the weights in lowest terms,
/// each candidate is chosen exactly its weight's number of times, so both sides
/// of every cell edge are exercised without assuming where an edge belongs.
#[test]
fn c1_every_draw_value_chooses_each_candidate_by_its_weight() {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    let (history, none) = (BTreeMap::new(), Medians::default());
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
            .map(|offer| {
                // C1: 88,000 input tokens, 80,000 of them cached, 5,000 written for the short and
                // 1,000 for the long time, and 1,000 output tokens.
                let prices = |kind: usize| offer.rates.lines[kind].price;
                let of = |tokens: u128, price: u64| tokens * u128::from(price);
                let cost = of(2_000, prices(0))
                    + of(80_000, prices(1))
                    + of(5_000, prices(2))
                    + of(1_000, prices(3))
                    + of(1_000, prices(4));
                cost.pow(2)
            })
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

/// What the deployment of a deal holds of the money of its order.
const HELD: u128 = 1_000;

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
        // The seller has a loopback address of its own.
        let host = format!("127.87.{}.{number}", std::process::id() % 250 + 1);
        let (_, tls, requests) = mock_provider((&host, 8701), disk.path(), answers, strict).await;
        let chain = Arc::new(Double::default());
        let book = fixture_book();
        let (parameters, _, _) = self::chain();
        chain.state.lock().unwrap().0 = parameters.state.lock().unwrap().0[..3].to_vec();
        chain.time(NOW);
        let miner = SigningKey::from_bytes(&[1; 32]);
        let mut offer = offer(1, 2_000_000, 4096);
        offer.tls_spki_sha256 = tls;
        let registration = json!({"wallet_id":hex::encode([offer.seller_wallet[0];32]),"miner_pubkey":hex::encode(offer.miner_pubkey),
            "tls_spki_sha256":hex::encode(tls),"expires_at":NOW + 1000});
        chain.push(offer.seller_wallet, "tee.registration_v2", registration);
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
        let money = value - order_funding();
        let mut compact = terms(0x71, &fields, money, self.tls);
        let provider = [BENCH, OTHER]
            .into_iter()
            .find(|provider| fields[68..100] == digest(provider))
            .unwrap();
        let s1 = ReclaimArgs::from_bytes(&reclaim(
            &compact,
            &rated(&fields),
            "canonical",
            provider,
            BACKING,
        ))
        .unwrap();
        let (package, address) = ([0x73; 32], tee_market_api::Address(self.book));
        let stream = tee_market_api::k1::stream(&address, &package, s1.counter, &s1.terms).0;
        compact[..64].copy_from_slice(&stream);
        let init = tee_market_api::k1::stream_init(&s1.terms);
        let openings = &self.chain.initialized_streams;
        openings.lock().unwrap().insert(stream, (package, init));
        self.chain.deploys(self.book, &compact, &rated(&fields));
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
        // B5: the event is without what the deployment holds until the deal ends.
        let funded = json!({"amount":(money - HELD).to_string()});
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
        let (book, back) = (order_funding(), 5);
        let paid = money + book;
        format!(
            "deal {} has ended\n  \
             paid in all: {}\n    \
             of it to the Book for the order and the top-ups: {}\n  \
             came back: {}\n  \
             spent: {}\n    \
             for the answers with their commission: {}\n    \
             for the network, less the unused fees that came back: {}",
            &stream[64..72],
            sdk::shell(paid),
            sdk::shell(book),
            sdk::shell(back),
            sdk::shell(paid - back),
            sdk::shell(requests),
            sdk::shell(paid - back - requests)
        )
    }
}

/// S5: the unused fees of the seller's messages come back to the buyer too. A deal of six bills on a stand gave back more
/// than he paid; the bill says so and still names the price of the answers.
#[test]
fn a_bill_adds_up_when_more_came_back_than_was_paid() {
    let paid = 33_010_328_400 + 1_853_921_505 + 2_010_000_000 + 5_010_000_000;
    let told = buy_on_network::totals(paid, 7_020_000_000, 67_006_487_637, 10_932);
    let rows = [
        "",
        "  paid in all: 41.884249905 SHELL (41884249905 units)",
        "    of it to the Book for the order and the top-ups: 7.02 SHELL (7020000000 units)",
        "  came back: 67.006487637 SHELL (67006487637 units)",
        "  spent: -25.122237732 SHELL (-25122237732 units)",
        "    for the answers with their commission: 0.000010932 SHELL (10932 units)",
        "    for the network, less the unused fees that came back: -25.122248664 SHELL (-25122248664 units)",
    ];
    assert_eq!(told, rows.join("\n"));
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
        let other = k1::book(&k1::PackageIds::fresh([7; 352]), &[8; 32], "other", 0);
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
        format!(
            "deal {short}: {money} went in; this also cost {} for the Book and the network's fees",
            sdk::shell(order_funding())
        ),
        format!("deal {short}: ended, 0.000000005 SHELL (5 units) came back"),
    ];
    assert_eq!(news, told);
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
        packages: k1::PackageIds::fresh([7; 352]),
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

/// K1: a deal account in the DApp of the Book of `canonical` by the pricing `method`.
pub(super) fn deal_by(method: u64) -> [u8; 64] {
    let book = book_by(method);
    [&book[..32], &[0x24; 32]].concat().try_into().unwrap()
}

fn book_by(method: u64) -> [u8; 64] {
    let packages = k1::PackageIds::fresh([7; 352]);
    k1::book(&packages, &[8; 32], "canonical", method)
}

/// The SDK's client with the session `kept` in the `deal` that a real seller program serves: it
/// has the `rates` of an offer with this `text`, `funds` and the seller's own `handover`.
pub(super) async fn client_of_deal(
    disk: &Path,
    deal: &Deal,
    (rates, text): (Rates, Vec<u8>),
    funds: u128,
    handover: Value,
) -> (Arc<Double>, sdk::Client) {
    let (chain, _, mut offer) = chain();
    let method = rates.method().unwrap();
    let book = book_by(method);
    if method != 0 {
        let hash = hex::encode(Sha256::digest("canonical"));
        let created = json!({"model_hash":hash,"flags":method,"model_name":"canonical"});
        chain.push(book, "tee.book.created", created);
    }
    (offer.rates, offer.text) = (rates, text);
    chain.push(book, "tee.offer.stored", stored(&offer));
    let kept = Kept {
        keys: deal.keys.clone(),
        model: "canonical".into(),
        session: "kept".into(),
        stream: Some(deal.stream),
        next: 1,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk);
    let fields = order(&offer, &kept.keys);
    let mut terms = terms(0x24, &fields, funds + NETWORK, deal.tls_spki_sha256);
    terms[..64].copy_from_slice(&deal.stream);
    terms[256..288].copy_from_slice(&deal.miner);
    chain.deploys(book, &terms, &offer.rates);
    let funded = json!({"amount":funds.to_string()});
    chain.push(deal.stream, "tee.stream.funded", funded);
    chain.push(deal.stream, "tee.stream.handover", handover);
    let client = sdk_client(&chain, disk).await;
    (chain, client)
}

/// G8, C10: the money of the first `next` that the client sends once it reads the chain again.
pub(super) async fn first_next(chain: &Double) -> u128 {
    chain.time(NOW);
    chain.sent("market.next", 1).await[0].2 - next_funding()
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
    chain.deploys(book, &terms, &offer.rates);
    let funded = json!({"amount":(value - NETWORK).to_string()});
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
    let kept = |client: &sdk::Client, certified: [Option<[u64; 5]>; 3]| {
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
    // C11: the view forgets old results of other buyers, and the news miss nothing new.
    let other = |id: u8| Event {
        chain_order: String::new(),
        id: vec![id],
        source: program.book,
        name: "tee.request.closed".into(),
        data: json!({"stream":hex::encode(self::stream(0x25)),"n":id,"status":1,"code":200,
            "input":1,"cached":0,"output":1,"amount":"0"}),
        block_time: NOW,
    };
    let others = [1, 2, 3].map(other);
    program.chain.state.lock().unwrap().0.extend(others);
    program.chain.time(NOW + 1);
    let wait = tokio::time::timeout(Duration::from_millis(100), &mut news);
    wait.await.expect_err("the news never end");
    {
        let mut state = program.chain.state.lock().unwrap();
        state.0.retain(|event| event.id.len() > 1);
    }
    let certified = [[12, 0, 7, 2, 3], [9, 0, 4, 0, 0], [9, 0, 4, 0, 0]];
    let of = hex::encode(stream);
    for (n, [input, cached, output, write_short, write_long]) in (1..).zip(certified) {
        let closed = json!({"stream":of,"n":n,"status":1,"code":200,"input":input,"cached":cached,
            "output":output,"write_short":write_short,"write_long":write_long,"amount":"0"});
        program
            .chain
            .push(program.book, "tee.request.closed", closed);
    }
    // The next look finds as many events as the last one.
    let new = |event: &&Event| event.name == "tee.request.closed" && event.id.len() > 1;
    while client.view().events.iter().filter(new).count() < certified.len() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let wait = tokio::time::timeout(Duration::from_millis(300), &mut news);
    wait.await.expect_err("the news never end");
    kept(&client, certified.map(Some));
    let expected = format!(
        "deal {}, request 3: the seller's TEE signed other tokens than the provider reported; \
         signed: input 9 (cached 0, cache writes 0 short and 0 long), output 4; reported tokens: input 9 (cached 2, cache writes \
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
            "input":9,"cached":2,"output":4,"write_short":1,"write_long":2,"amount":"7",
            "commission":"1"});
        chain.push(fixture_book(), "tee.request.closed", closed);
        let paid = record(lost, Some([9, 2, 4, 1, 2]), Some(8));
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

/// C0, C4: an operation that the first seller did not take goes to the next one unchanged, and the end
/// of the deal ends the wait for its answer (S5).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c0_c4_an_operation_moves_unchanged_and_ends_with_its_deal() {
    let answers = vec![
        Some(http("503 Service Unavailable", &own("not_ready"))),
        Some(http("200 OK", "a whole answer")),
        None,
    ];
    let (program, mut requests) = Program::new(7, answers).await;
    let mut other = offer_for(1, OTHER, 2_000_000, 4096);
    other.tls_spki_sha256 = program.tls;
    let chain = &program.chain;
    chain.push(program.book, "tee.offer.stored", stored(&other));
    let client = program.client(NOW).await;
    let body = json!({"model":"canonical","input":["a","b"]});
    let operation = Operation {
        path: "/embeddings".into(),
        content_type: "application/json".into(),
        body: body.to_string().into_bytes(),
    };
    let (answered, _, (second, _)) = tokio::join!(
        client.operation(operation.clone(), None),
        program.opens_order(1),
        program.opens_order(2),
    );
    let Ok((request, sdk::Answer::Stream(mut answer))) = answered else {
        panic!("no answer of the second seller");
    };
    assert_eq!((request.stream, request.n), (second, 1));
    let mut whole = Vec::new();
    while let Some(chunk) = answer.chunk().await.unwrap() {
        whole.extend_from_slice(&chunk);
    }
    assert_eq!(whole, b"a whole answer");
    for _ in 0..2 {
        assert_eq!(requests.recv().await.unwrap().1, body);
    }
    // The next call of the model without a session is one of the same deal.
    let call = tokio::spawn(async move { client.operation(operation, None).await });
    let (n, sent, _) = requests.recv().await.unwrap();
    assert_eq!((n, sent), (2, body));
    chain.sent("market.order", 2).await;
    let ended =
        json!({"stream":hex::encode(second),"seller_wallet":hex::encode([1; 64]),"handover":1});
    chain.push(program.book, "tee.stream.ended", ended);
    // The call goes on to the next seller.
    chain.sent("market.order", 3).await;
    call.abort();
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
    let mut other = offer_for(1, OTHER, 2_000_000, 4096);
    other.tls_spki_sha256 = program.tls;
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
    let longest = format!("{OWN_ID}\n\"{}", "x".repeat(512));
    let refused = client.chat_with_id("", body.clone(), None).await;
    assert_eq!(refused.err(), Some(sdk::Error::Invalid));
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
    let closed = json!({"stream":of,"n":1,"status":1,"code":200,"input":9,"cached":0,"output":4,"write_short":0,"write_long":0,
        "amount":"7","commission":"1"});
    let (chain, book) = (&program.chain, program.book);
    chain.push(book, "tee.request.closed", closed);
    let ended = json!({"stream":of,"seller_wallet":hex::encode([1; 64]),"handover":1});
    chain.push(book, "tee.stream.ended", ended);
    let client = program.client(NOW + 1).await;
    let kept = paid_record(&client, request(1)).await;
    assert_eq!(
        (kept.id.as_str(), kept.certified),
        (OWN_ID, Some([9, 0, 4, 0, 0]))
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

/// C4, C8, C10, P14: ten calls of one session at once, of which the deal's free money covers one,
/// are ten requests with their own numbers. Each uncovered one gets the seller program's
/// `402 not_covered` once: the client sends nothing again and opens no other deal. The background
/// tops the deal up once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c4_c10_calls_at_once_beyond_the_free_money_get_their_own_refusals() {
    let disk = tempfile::tempdir().unwrap();
    let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":"green"},
        "finish_reason":"stop"}]});
    let answer = http("200 OK", &format!("data: {token}\n\ndata: [DONE]\n\n"));
    let mut answers = vec![Some(http("402 Payment Required", &own("not_covered"))); 10];
    answers[0] = Some(answer);
    let (chain, client, mut requests) = local_client(disk.path(), "many".into(), answers).await;
    // X1: what is left on the Stream covers no further request.
    let left = tee_market_api::ACCOUNT_MINIMUM;
    chain.balances.lock().unwrap().insert(stream(0x24), left);
    let app = chat_api::app(client, &[]);
    let body = json!({"model":"canonical","messages":[{"role":"user","content":"a"}]});
    let call = || {
        let (app, body) = (app.clone(), body.clone());
        async move {
            let named = [LOCAL, ("x-session-id", "many")];
            post_local(&app, "/v1/chat/completions", &named, &body).await
        }
    };
    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..10 {
        calls.spawn(call());
    }
    let mut ends = calls.join_all().await;
    ends.sort();
    assert_eq!(ends.remove(0).0, 200);
    assert_eq!(ends, vec![(402, own("not_covered")); 9]);
    let mut numbers = Vec::new();
    while let Ok((n, ..)) = requests.try_recv() {
        numbers.push(n);
    }
    numbers.sort_unstable();
    assert_eq!(numbers, (1..=10).collect::<Vec<_>>());

    for _ in 0..3 {
        chain.time(NOW);
        chain.read().await;
    }
    chain.sent("market.next", 1).await;
    let sent = chain.sent.lock().unwrap();
    let count = |method: &str| sent.iter().filter(|sent| sent.0 == method).count();
    assert_eq!((count("market.next"), count("market.order")), (1, 0));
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

/// M C3: the client connects with TLS 1.3 only: a server at the deal's address that has the pinned
/// key and speaks TLS 1.2 gets no byte of the request.
#[tokio::test]
async fn c3_a_server_that_speaks_only_tls_1_2_gets_no_request() {
    let identity = rcgen::generate_simple_self_signed(vec!["seller".into()]).unwrap();
    let mut deal = deal(&SigningKey::from_bytes(&[0x12; 32]));
    deal.tls_spki_sha256 = Sha256::digest(identity.key_pair.public_key_der()).into();
    let client = client(deal.tls_spki_sha256, &deal.keys.sign);
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let at = listener.local_addr().unwrap().to_string();
    for (version, served) in [
        (&rustls::version::TLS12, false),
        (&rustls::version::TLS13, true),
    ] {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.cert.der().clone()],
                PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der()).into(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let seller = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return false;
            };
            let read = tls.read(&mut [0; 4096]).await.is_ok_and(|n| n > 0);
            let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            tls.write_all(answer).await.unwrap();
            tls.shutdown().await.unwrap();
            read
        };
        let (answer, read) = tokio::join!(deal.request(&client, &at, 1).send(), seller);
        assert_eq!((answer.is_ok(), read), (served, served));
    }
}

/// C1: the rank is the share of the requests that did not fail, not their number: 2 failures of 9
/// rank above 1 failure of 2, at one price and among equal values of a sort.
#[test]
fn c1_the_rank_is_the_share_of_the_requests_that_did_not_fail() {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    let (steady, failing) = (offer(1, 2_000_000, 100), offer(2, 2_000_000, 100));
    let of = |seller: u8, failed: usize, requests: usize| {
        let results = (0..requests).map(|i| i < failed).collect::<Vec<bool>>();
        (([seller; 64], digest(BENCH)), results)
    };
    let history = [of(1, 2, 9), of(2, 1, 2)].into();
    let one = ((100u32.into(), 1u32.into()), 1);
    let equal = Medians {
        speeds: [steady.id(), failing.id()]
            .map(|id| (id, one.clone()))
            .into(),
        ..Medians::default()
    };
    for sort in [None, Some(tee_buyer::Sort::Speed)] {
        for drawn in [0.0, 0.3, 0.6, 0.99] {
            let chosen = choose(
                &[&failing, &steady],
                &history,
                &tuning,
                sort,
                &equal,
                || drawn,
            );
            assert_eq!(chosen.unwrap().seller_wallet, [1; 64], "{drawn}");
        }
    }
}

/// C2: a deal that no call waits for any more is closed "without sending a prompt", also when its
/// handover names a listening seller before the close.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_a_deal_that_no_call_waits_for_gets_no_prompt() {
    let disk = tempfile::tempdir().unwrap();
    // The seller has a loopback address of its own.
    let host = format!("127.89.{}.1", std::process::id() % 250 + 1);
    let listener = TcpListener::bind((&host[..], 8701)).await.unwrap();
    let at = format!("{host}:8701");
    let (chain, book, _) = chain();
    let buyer = start(&chain, disk.path()).await;
    let body = json!({"model":"canonical","messages":[],"session_id":"left"});
    let waiting = tokio::spawn({
        let buyer = buyer.clone();
        async move { buyer.chat(body, None).await }
    });
    let (_, fields, value) = chain.sent("market.order", 1).await.remove(0);
    let keys = Kept::read(disk.path()).remove(0).keys;
    waiting.abort();
    assert!(waiting.await.unwrap_err().is_cancelled());
    let miner = SigningKey::from_bytes(&[1; 32]);
    let handover = handover(&miner, &keys, stream(0x53), Some(at.as_bytes()));
    let terms = terms(0x53, &fields, value, TLS);
    chain.push(stream(0x53), "tee.stream.handover", handover);
    chain.deploys(book, &terms, &rated(&fields));
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x53));
    chain.read().await;
    let mut accept = Box::pin(listener.accept());
    let reached = futures_util::poll!(accept.as_mut());
    assert!(reached.is_pending(), "a prompt went out");
}

/// C4: a seller that is still working keeps its request after a long silence,
/// even on a connection left idle after the previous deal.
#[tokio::test]
async fn c4_a_late_first_token_on_a_kept_connection_is_delivered_once() {
    async fn frozen<F: std::future::Future>(what: &str, future: F) -> F::Output {
        let waiting = std::time::Instant::now();
        tokio::pin!(future);
        loop {
            tokio::select! {
                biased;
                output = &mut future => return output,
                _ = tokio::task::yield_now() => {}
            }
            assert!(waiting.elapsed() < Duration::from_secs(10), "{what}");
        }
    }
    async fn settled() {
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_millis(100) {
            tokio::task::yield_now().await;
        }
    }
    let disk = tempfile::tempdir().unwrap();
    let (at, tls, mut requests, answer) = kept_connection().await;
    let (chain, _, buyer) = resumed(disk.path(), tls, 1, &at).await;
    let call = || {
        let buyer = buyer.clone();
        let body = json!({"model":"canonical","messages":[],"session_id":"kept"});
        tokio::spawn(async move { buyer.chat(body, None).await })
    };
    tokio::time::pause();
    for wait_ms in [0, 19_999] {
        let mut waiting = call();
        frozen("the request on the one connection", requests.recv()).await;
        tokio::time::advance(Duration::from_millis(wait_ms)).await;
        settled().await;
        assert!(!waiting.is_finished());
        answer.send(()).unwrap();
        let reply = frozen("an answer", &mut waiting).await.unwrap();
        assert!(matches!(reply, Reply::Json(200, _)), "{reply:?}");
        settled().await;
        // The connection idles for longer than the bound.
        tokio::time::advance(Duration::from_secs(25)).await;
    }
    let waiting = call();
    frozen("the request on the one connection", requests.recv()).await;
    let given_up = || waiting.is_finished() || !chain.sent.lock().unwrap().is_empty();
    tokio::time::advance(Duration::from_millis(19_999)).await;
    settled().await;
    assert!(!given_up(), "given up before 20 s");
    tokio::time::advance(Duration::from_millis(2)).await;
    settled().await;
    assert!(!given_up(), "a clock ended the buyer's request");
    answer.send(()).unwrap();
    let reply = frozen("a late first token", waiting).await.unwrap();
    assert!(matches!(reply, Reply::Json(200, _)), "{reply:?}");
    assert!(chain.sent.lock().unwrap().is_empty());
}

/// A seller program that accepts one connection and answers each request on it only when told:
/// its address, its TLS key hash, the numbers of the requests and the release of the next answer.
async fn kept_connection() -> (
    String,
    [u8; 32],
    tokio::sync::mpsc::UnboundedReceiver<u64>,
    tokio::sync::mpsc::UnboundedSender<()>,
) {
    let (acceptor, spki) = seller_tls();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let at = listener.local_addr().unwrap().to_string();
    let (requests, received) = tokio::sync::mpsc::unbounded_channel();
    let (answer, mut answers) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        loop {
            let (n, _) = read_request(&mut tls).await;
            requests.send(n).unwrap();
            answers.recv().await.unwrap();
            let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":"a"}}]});
            let body = format!("data: {token}\n\ndata: [DONE]\n\n");
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
            tls.write_all((head + &body).as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
        }
    });
    (at, spki, received, answer)
}

/// A TLS 1.3 identity of a seller program and its key hash.
fn seller_tls() -> (TlsAcceptor, [u8; 32]) {
    seller_tls_for(rustls::server::WebPkiClientVerifier::no_client_auth())
}

/// The same, for the `clients` it takes.
fn seller_tls_for(
    clients: Arc<dyn rustls::server::danger::ClientCertVerifier>,
) -> (TlsAcceptor, [u8; 32]) {
    let identity = rcgen::generate_simple_self_signed(vec!["seller".into()]).unwrap();
    let spki = Sha256::digest(identity.key_pair.public_key_der()).into();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(clients)
        .with_single_cert(
            vec![identity.cert.der().clone()],
            PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der()).into(),
        )
        .unwrap();
    (TlsAcceptor::from(Arc::new(config)), spki)
}

/// C1: a pause compares a seller with the others of its model that have a history: with none, a
/// failing candidate is not paused; as soon as another has one, it is.
#[test]
fn c1_a_failing_candidate_without_peers_of_known_history_is_not_paused() {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    let (failing, dear) = (offer(1, 2_000_000, 100), offer(2, 4_000_000, 100));
    let of = |seller: u8, failed: usize| {
        let results = (0..10).map(|i| i < failed).collect::<Vec<bool>>();
        (([seller; 64], digest(BENCH)), results)
    };
    for (history, chosen) in [(vec![of(1, 9)], 1), (vec![of(1, 9), of(2, 0)], 2)] {
        let history = history.into_iter().collect();
        // No recovery draw, then the draw of the lowest price.
        let mut draws = [0.05, 0.0, 0.0].into_iter();
        let none = Medians::default();
        let offer = choose(&[&failing, &dear], &history, &tuning, None, &none, || {
            draws.next().unwrap()
        });
        assert_eq!(offer.unwrap().seller_wallet, [chosen; 64]);
    }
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
            chain_order: String::new(),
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
        let (_, fields, _) = chain.sent("market.order", 1).await.remove(0);
        chain.failed_backing(book, &compact, &rated(&fields), BACKING);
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

/// C6, S5: `close` tells what it waits for; the amounts and times are in words.
#[test]
fn c6_the_ready_program_tells_what_a_close_waits_for() {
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
        chain_order: String::new(),
        id: vec![1],
        source: hex::decode(&deal).unwrap().try_into().unwrap(),
        name: "tee.stream.closing".into(),
        data: json!({"requested_at":NOW + 1200}),
        block_time: NOW,
    });
    let last = "deal 52525252: waiting for the last bill of its seller";
    assert_eq!(waiting(&view, Some(&deal), false), last);
}

/// W1: the network's fees of the wallet's messages, of the balances of a real close. They are not
/// told when another payment moved money, or before all that came back is in the balance.
#[test]
fn w1_the_ready_program_tells_the_fees_of_the_wallets_messages() {
    let event = |name: &str, field: &str, amount: &str, block_time| Event {
        chain_order: String::new(),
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

/// C1 step 3: how many of 1,200 new sessions, evenly over the draws, each offer gets at these
/// comparison prices. The first `out` offers are left out: all their requests failed or, if `slow`,
/// they have a tenth of the speed of the others.
fn sessions(
    prices: &[u64],
    out: usize,
    slow: bool,
    sort: Option<Sort>,
    [ratio, margin, share]: [u64; 3],
) -> Vec<u32> {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":ratio,
        "margin_points":margin},"recovery_share_percent":share});
    let offers: Vec<Offer> = (1..)
        .zip(prices)
        .map(|(seller, price)| offer(seller, *price, 100))
        .collect();
    let candidates: Vec<&Offer> = offers.iter().collect();
    let numbered = || offers.iter().map(Offer::id).zip(0..);
    let history = numbered()
        .map(|(id, n)| (id, vec![n < out && !slow; 10]))
        .collect();
    let speed = |n| fraction(if n < out && slow { 10 } else { 100 }, 1);
    // The comparison price is the output price.
    let mut typical = TYPICAL_REQUEST;
    typical.fill(0);
    *typical.last_mut().unwrap() = 1;
    let medians = Medians {
        speeds: numbered().map(|(id, n)| (id, (speed(n), 10))).collect(),
        typical: Some(typical),
        ..Default::default()
    };
    let mut got = vec![0; prices.len()];
    for cell in 0..1200 {
        // The recovery draw, then the draws of the choice at one value.
        let mut draws = [(f64::from(cell / 60) + 0.5) / 20.0].into_iter();
        let drawn = (f64::from(cell % 60) + 0.5) / 60.0;
        let draw = || draws.next().unwrap_or(drawn);
        let chosen = choose(&candidates, &history, &tuning, sort, &medians, draw).unwrap();
        got[usize::from(chosen.seller_wallet[0]) - 1] += 1;
    }
    got
}

/// C1 step 3, M §6: 5 % of the new sessions go to an offer left out while it costs no more than the
/// offer that the other steps choose, and none while it costs more.
#[test]
fn c1_the_recovery_share_goes_to_an_offer_left_out_that_costs_no_more() {
    let by_price = Some(Sort::Price);
    let cases = [
        ("equal", [14, 14, 14, 14], false, None, 60),
        ("half the price", [7, 14, 14, 14], false, None, 60),
        ("dearer", [15, 14, 14, 14], false, None, 0),
        // The two offers at 28 are chosen at 7 of the 60 draws.
        ("dearer than one", [14, 7, 28, 28], false, None, 7),
        ("beside free ones", [7, 0, 0, 0], false, None, 0),
        ("all free", [0, 0, 0, 0], false, None, 60),
        ("ordered, equal", [14, 14, 14, 14], false, by_price, 60),
        ("ordered, dearer", [15, 14, 14, 14], false, by_price, 0),
        ("slow, equal", [14, 14, 14, 14], true, None, 60),
        ("slow, dearer", [15, 14, 14, 14], true, None, 0),
    ];
    let got = cases.map(|(name, prices, slow, sort, _)| {
        (name, sessions(&prices, 1, slow, sort, [200, 5, 5])[0])
    });
    assert_eq!(got, cases.map(|(name, .., sessions)| (name, sessions)));
    // The pause takes every offer, so none is left out: 4 to 1 by their prices.
    assert_eq!(sessions(&[7, 14], 2, false, None, [100, 0, 5]), [960, 240]);
}

/// C1 step 3: twenty paused offers have one recovery share together, not one each.
#[test]
fn c1_twenty_paused_offers_have_one_recovery_share_together() {
    let prices = [[7; 20].as_slice(), &[14; 21]].concat();
    let got = sessions(&prices, 20, false, None, [200, 5, 5]);
    assert_eq!(got[..20], [3; 20]);
}

/// C1 step 3: a seller that fails on purpose and has a second offer at the same high price gets
/// its paused offer only sessions of the second one, so that the buyers pay nothing more.
#[test]
fn c1_a_second_dear_offer_of_a_paused_seller_costs_the_buyer_nothing() {
    let prices = [30, 30, 10, 10];
    let paid = |share| {
        let got = sessions(&prices, 1, false, None, [200, 5, share]);
        let paid: u64 = (got.iter().zip(prices))
            .map(|(n, price)| u64::from(*n) * price)
            .sum();
        (got[0], got[0] + got[1], paid)
    };
    let ((paused, dear, with_share), (_, second, without)) = (paid(5), paid(0));
    assert_eq!((paused, dear, second), (3, 60, 60));
    assert_eq!(with_share, without);
}

/// C4, T §11.2: the first token has any of the names that providers give the content; a chunk with
/// only a role or with empty fields has none.
#[test]
fn c4_every_name_of_the_content_is_a_token_and_a_role_is_not() {
    let token = |delta: &Value| content(&json!({"choices":[{"delta":delta}]}));
    for delta in [
        json!({"content":"a"}),
        json!({"content":[{"type":"thinking","thinking":[{"type":"text","text":"a"}]}]}),
        json!({"refusal":"a"}),
        json!({"reasoning":"a"}),
        json!({"content":null,"reasoning_content":"a"}),
        json!({"reasoning_details":[{"type":"reasoning.text","text":"a"}]}),
        json!({"tool_calls":[{"index":0,"function":{"name":"f","arguments":"{}"}}]}),
        json!({"function_call":{"name":"f","arguments":""}}),
    ] {
        assert!(token(&delta), "{delta}");
    }
    for delta in [
        json!({}),
        json!({"role":"assistant","name":"m"}),
        json!({"role":"assistant","content":"","refusal":null,"reasoning":"","reasoning_content":null,
            "reasoning_details":[],"tool_calls":[],"function_call":{"name":"","arguments":""}}),
        json!({"content":[]}),
    ] {
        assert!(!token(&delta), "{delta}");
    }
}

/// The text of an answer in the two translated APIs, streamed and whole, when the provider sends the
/// first of it in the last list of the reasoning, and when it is a refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_translated_answer_has_the_whole_text() {
    let disk = tempfile::tempdir().unwrap();
    let thinking = json!({"type":"thinking","thinking":[{"type":"text","text":"hm"}]});
    let listed = [
        json!({"content":[thinking]}),
        json!({"content":[thinking,{"type":"text","text":"4"}]}),
        json!({"content":"2"}),
    ];
    let refused = [json!({"refusal":"I "}), json!({"refusal":"cannot"})];
    let mut cases = Vec::new();
    for path in ["/v1/messages", "/v1/responses"] {
        for stream in [true, false] {
            cases.push((path, stream, &listed[..], "42"));
            cases.push((path, stream, &refused[..], "I cannot"));
        }
    }
    let answers = cases.iter().map(|(_, _, deltas, _)| {
        let chunk = |delta| {
            format!(
                "data: {}\n\n",
                json!({"choices":[{"index":0,"delta":delta}]})
            )
        };
        Some(http(
            "200 OK",
            &deltas.iter().map(chunk).collect::<String>(),
        ))
    });
    let answers = answers.collect();
    let (_chain, client, mut requests) = local_client(disk.path(), "t-1".into(), answers).await;
    let app = chat_api::app(client, &[]);
    let named = [LOCAL, ("x-session-id", "t-1")];
    for (path, stream, _, text) in cases {
        let user = json!([{"role":"user","content":"a"}]);
        let body = json!({"model":"canonical","max_tokens":9,"stream":stream,
            "messages":user,"input":user});
        let (status, answer) = post_local(&app, path, &named, &body).await;
        assert_eq!(status, 200, "{answer}");
        let read: String = if stream {
            let events = tee_buyer::events(answer.as_bytes()).collect::<Vec<_>>();
            let texts = events
                .iter()
                .filter_map(|event| event["delta"].as_str().or(event["delta"]["text"].as_str()));
            texts.collect()
        } else {
            let answer: Value = serde_json::from_str(&answer).unwrap();
            let whole = &answer["output"][0]["content"][0]["text"];
            let text = whole.as_str().or(answer["content"][0]["text"].as_str());
            text.unwrap_or_default().into()
        };
        assert_eq!(read, text, "{path} {stream} {answer}");
        let _ = requests.recv().await.unwrap();
    }
}

/// C10, G11: a program that ends waits for the due top-up of its deal: an unread balance and a
/// refused send are tried again, and a sent `next` is awaited until it funds the deal.
#[tokio::test]
async fn c10_settle_waits_for_the_outcome_of_a_due_top_up() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, client) = local_client_of(disk.path(), "s".into(), String::new(), [0; 32]).await;
    let deal = stream(0x24);
    let keep = tee_market_api::economics::invoice_keep();
    let nexts = || {
        let sent = chain.sent.lock().unwrap();
        sent.iter().filter(|m| m.0 == "market.next").count()
    };
    chain.balances.lock().unwrap().remove(&deal);
    chain.refused.lock().unwrap().insert("market.next".into());
    let settled = client.settle();
    tokio::pin!(settled);
    let mut now = NOW;
    for step in ["no balance", "a refused send", "a send"] {
        for _ in 0..4 {
            now += 1;
            chain.time(now);
            tokio::select! {
                () = &mut settled => panic!("settled at {step}"),
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
        match step {
            "no balance" => {
                chain.balances.lock().unwrap().insert(deal, keep + 1);
            }
            "a refused send" => {
                assert_eq!(nexts(), 0);
                chain.refused.lock().unwrap().clear();
            }
            _ => assert_eq!(nexts(), 1),
        }
    }
    let more = json!({"amount":(100 * COST).to_string()});
    chain.push(deal, "tee.stream.funded", more);
    chain
        .balances
        .lock()
        .unwrap()
        .insert(deal, keep + 100 * COST);
    for _ in 0..3 {
        now += 1;
        chain.time(now);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::timeout(Duration::from_secs(5), settled)
        .await
        .expect("the deal has its money");
    assert_eq!(nexts(), 1);
}
