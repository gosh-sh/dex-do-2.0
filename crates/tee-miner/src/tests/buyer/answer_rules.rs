//! C0, C1, C4, C5, C11: rules of the buyer client's answers and of its choice, each against the
//! running client or its own choice function.
use super::*;

/// A chunk of an answer with the content `text`.
fn token(text: &str) -> String {
    let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":text}}]});
    format!("data: {token}\n\n")
}

/// An answer of the status 200 that breaks off after `events`.
fn cut(events: &str) -> String {
    format!("HTTP/1.1 200 OK\r\ncontent-length: 9999\r\n\r\n{events}")
}

/// T §12.3: the error with the certificate of request `n` of the deal 0x24.
fn certified(n: u64, status: u8, code: u16) -> Value {
    let miner = SigningKey::from_bytes(&[1; 32]);
    let mut bytes = preimage(&deal(&miner), status, [0; 5], code);
    let context = [
        b"tee-market/v1/context\0".as_slice(),
        &stream(0x24),
        &n.to_be_bytes(),
    ];
    bytes[36..68].copy_from_slice(&Sha256::digest(context.concat()));
    refused(signed(&miner, &bytes))
}

fn body(streaming: bool) -> Value {
    let mut call = provider_body(streaming);
    call["session_id"] = json!("kept");
    call
}

fn provider_body(streaming: bool) -> Value {
    json!({"model":"canonical","messages":[{"role":"user","content":"hi"}],"max_tokens":5,
        "x_unknown":{"b":[1,null],"a":"z"},"stream":streaming})
}

fn count(chain: &Double, method: &str) -> usize {
    let sent = chain.sent.lock().unwrap();
    sent.iter().filter(|sent| sent.0 == method).count()
}

/// C0: with `stream` the application gets the seller's events byte for byte: comment lines, the
/// role event, each token and the end, from the first byte. The rest is written only after the
/// client returned at the first token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c0_a_stream_is_the_sellers_events_byte_for_byte() {
    let disk = tempfile::tempdir().unwrap();
    let (acceptor, tls) = seller_tls();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let at = listener.local_addr().unwrap().to_string();
    let role = json!({"id":"x","choices":[{"index":0,"delta":{"role":"assistant","content":""}}]});
    let head = format!(
        ": PROCESSING\n\ndata: {role}\n\n: again\n\n{}",
        token("Hel")
    );
    let rest = [
        token("lo"),
        ": between\n\n".into(),
        token(" \u{e9}"),
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1}}\n\n".into(),
        "data: [DONE]\n\n".into(),
    ];
    let written = head.clone() + &rest.concat();
    let first = Arc::new(Notify::new());
    let returned = first.clone();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        read_request(&mut stream).await;
        let start = "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n".to_owned() + &head;
        stream.write_all(start.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        returned.notified().await;
        for piece in rest {
            stream.write_all(piece.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
        }
        stream.shutdown().await.unwrap();
    });
    let (_chain, _, buyer) = resumed(disk.path(), tls, 7, &at).await;
    let Reply::Stream(mut read, left) = buyer.chat(body(true), None).await else {
        panic!("no stream")
    };
    first.notify_one();
    read.extend_from_slice(&left.bytes().await.unwrap());
    assert_eq!(String::from_utf8(read).unwrap(), written);
}

/// C0: the seller gets the application's body with `"stream": true` and no other change, also
/// when the application says `"stream": false`; a terminal error after the first token gives the
/// application the status of its own certificate's code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c0_an_explicit_false_is_collected_and_a_terminal_error_keeps_its_code() {
    let disk = tempfile::tempdir().unwrap();
    let error = |n, code| certified(n, 5, code);
    let ends = [(7, 422), (8, 503)];
    let mut answers: Vec<_> = ends
        .iter()
        .map(|(n, code)| {
            let end = format!("data: {}\n\ndata: [DONE]\n\n", error(*n, *code));
            Some(http("200 OK", &(token("a") + &end)))
        })
        .collect();
    answers.push(Some(http("200 OK", &(token("Hello") + "data: [DONE]\n\n"))));
    let (at, tls, mut requests) = seller_program(disk.path(), answers).await;
    let (_chain, _, buyer) = resumed(disk.path(), tls, 7, &at).await;
    for (n, code) in ends {
        let Reply::Json(status, answer) = buyer.chat(body(false), None).await else {
            panic!("no answer")
        };
        assert_eq!((status, answer), (code, error(n, code)));
    }
    let Reply::Json(200, answer) = buyer.chat(body(false), None).await else {
        panic!("no answer")
    };
    assert_eq!(answer["choices"][0]["message"]["content"], "Hello");
    for _ in 0..3 {
        assert_eq!(requests.recv().await.unwrap().1, provider_body(true));
    }
}

/// C4, G7: after the first token nothing moves, although another seller's offer stands: a busy or
/// failed certified end, or a cut connection, sends no order and no second request, and the
/// application gets the end of this call. The same seller's error before a token does move.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c4_a_failure_after_the_first_token_moves_to_no_other_seller() {
    for streaming in [true, false] {
        let disk = tempfile::tempdir().unwrap();
        let end = |n, code| token("a") + &format!("data: {}\n\n", certified(n, 5, code));
        let answers = vec![
            Some(http("200 OK", &end(7, 429))),
            Some(http("200 OK", &end(8, 502))),
            Some(cut(&token("a"))),
            Some(http("503 Service Unavailable", &own("not_ready"))),
        ];
        let (at, tls, mut requests) = seller_program(disk.path(), answers).await;
        let (chain, book, buyer) = resumed(disk.path(), tls, 7, &at).await;
        store(&chain, &book, &super::offer(2, 2_000_000, 4096));
        let view = buyer.read().await;
        assert_eq!(buyer.candidates(&view, "canonical").len(), 2);
        for (n, code) in [(7, 429), (8, 502), (9, 0)] {
            let error = certified(n, 5, code);
            let call =
                tokio::time::timeout(Duration::from_secs(10), buyer.chat(body(streaming), None));
            match call.await.expect("answered without another seller") {
                Reply::Stream(read, rest) if streaming => match rest.bytes().await {
                    Ok(rest) => {
                        let answer = [&read[..], &rest].concat();
                        assert_eq!(terminal_error(&answer), Some(error), "{n}");
                    }
                    Err(_) => assert_eq!(code, 0, "{n}"),
                },
                Reply::Json(status, answer) if !streaming => {
                    assert_eq!((status, answer), (code, error))
                }
                Reply::Nothing if !streaming => assert_eq!(code, 0, "{n}"),
                reply => panic!("{n}: {reply:?}"),
            }
            assert_eq!(requests.recv().await.unwrap().0, n);
            assert!(requests.try_recv().is_err());
            assert_eq!(count(&chain, "market.order"), 0, "{n}");
            assert_eq!(
                buyer.deal("kept", "canonical").unwrap().deal.stream,
                stream(0x24)
            );
        }
        let call = tokio::spawn({
            let buyer = buyer.clone();
            async move { buyer.chat(body(streaming), None).await }
        });
        let (_, fields, _) = chain.sent("market.order", 1).await.remove(0);
        assert_eq!(fields[..64], [2; 64]);
        call.abort();
    }
}

/// C2: the chain opens the deal that the client orders from `seller`, which listens at `host`.
async fn opened(
    chain: &Double,
    state: &Path,
    book: [u8; 64],
    seller: u8,
    tls: [u8; 32],
    host: &str,
) {
    let (_, fields, value) = chain.sent("market.order", 1).await.remove(0);
    assert_eq!(fields[..64], [seller; 64]);
    // The keys of this order: the closed deal of the first seller is still on the disk.
    let at = order_keys_start(&fields);
    let kept = Kept::read(state)
        .into_iter()
        .find(|kept| kept.keys.sign.verifying_key().to_bytes()[..] == fields[at..at + 32])
        .unwrap();
    let mut compact = terms(0x71, &fields, value - order_funding(), tls);
    let s1 = ReclaimArgs::from_bytes(&reclaim(
        &compact,
        &rated(&fields),
        "canonical",
        BENCH,
        BACKING,
    ))
    .unwrap();
    let (package, address) = ([0x73; 32], tee_market_api::Address(book));
    let stream = tee_market_api::k1::stream(&address, &package, s1.counter, &s1.terms).0;
    compact[..64].copy_from_slice(&stream);
    let init = tee_market_api::k1::stream_init(&s1.terms);
    let openings = &chain.initialized_streams;
    openings.lock().unwrap().insert(stream, (package, init));
    chain.deploys(book, &compact, &rated(&fields));
    let funded = json!({"amount":(value - order_funding()).to_string()});
    chain.push(stream, "tee.stream.funded", funded);
    let at = format!("{host}:8701");
    let miner = SigningKey::from_bytes(&[seller; 32]);
    let handover = handover(&miner, &kept.keys, stream, Some(at.as_bytes()));
    chain.push(stream, "tee.stream.handover", handover);
}

/// C4: a call that its first seller answers busy goes with the same body, as request 1 of the new
/// deal, to the other seller. The application gets that seller's answer; when no seller is left it
/// gets the last error, not the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c4_the_other_seller_gets_the_same_request_and_the_last_error_is_the_answer() {
    let last = http("503 Service Unavailable", &own("not_ready"));
    let answered = http("200 OK", &(token("Hello") + "data: [DONE]\n\n"));
    for (part, second, status) in [(1, answered, 200), (2, last, 503)] {
        let disk = tempfile::tempdir().unwrap();
        let busy = Some(http(
            "429 Too Many Requests",
            &certified(7, 3, 429).to_string(),
        ));
        let (at, tls, mut requests) = seller_program(disk.path(), vec![busy]).await;
        let (chain, book, buyer) = resumed(disk.path(), tls, 7, &at).await;
        // The seller has a loopback address of its own.
        let host = format!("127.88.{}.{part}", std::process::id() % 250 + 1);
        let (_, tls, mut other) =
            seller_program_at((&host, 8701), disk.path(), vec![Some(second)]).await;
        let mut offer = super::offer(2, 2_000_000, 4096);
        offer.tls_spki_sha256 = tls;
        let registration = json!({"wallet_id":hex::encode([offer.seller_wallet[0];32]),"miner_pubkey":hex::encode(offer.miner_pubkey),
            "tls_spki_sha256":hex::encode(tls),"expires_at":NOW + 1000});
        chain.push(offer.seller_wallet, "tee.registration_v2", registration);
        chain.push(book, "tee.offer.stored", stored(&offer));
        buyer.read().await;
        let follow = tokio::spawn(buyer.clone().follow());
        let call = async {
            tokio::join!(
                buyer.chat(body(false), None),
                opened(&chain, disk.path(), book, 2, tls, &host)
            )
        };
        let answered = tokio::time::timeout(Duration::from_secs(20), call).await;
        follow.abort();
        let (reply, ()) = answered.expect("the call has an end");
        let Reply::Json(got, answer) = reply else {
            panic!("{reply:?}")
        };
        assert_eq!(got, status);
        if status == 503 {
            assert_eq!(answer.to_string(), own("not_ready"));
        } else {
            assert_eq!(answer["choices"][0]["message"]["content"], "Hello");
        }
        let (first, sent, _) = requests.recv().await.unwrap();
        assert_eq!((first, &sent), (7, &provider_body(true)));
        let (number, moved, _) = other.recv().await.unwrap();
        assert_eq!((number, moved), (1, sent));
        assert_eq!(count(&chain, "market.order"), 1);
    }
}

/// C4: two parallel calls of one session that their first seller answers busy. One of them opens the
/// second seller's deal, which then fails both. Each call was moved by both offers, so neither goes
/// back to the first seller: both get the second seller's error and no other deal is ordered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c4_a_parallel_call_returns_to_no_offer_that_already_failed_it() {
    let disk = tempfile::tempdir().unwrap();
    let (acceptor, tls) = seller_tls();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let at = listener.local_addr().unwrap().to_string();
    // The first seller answers when it has the requests of both calls.
    let first = tokio::spawn(async move {
        let mut calls = Vec::new();
        for _ in 0..2 {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            let (n, _) = read_request(&mut stream).await;
            calls.push((n, stream));
        }
        let busy = http("429 Too Many Requests", &own("busy"));
        let mut numbers = Vec::new();
        for (n, mut stream) in calls {
            stream.write_all(busy.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
            numbers.push(n);
        }
        numbers.sort();
        numbers
    });
    let (chain, book, buyer) = resumed(disk.path(), tls, 7, &at).await;
    let host = format!("127.89.{}.1", std::process::id() % 250 + 1);
    let failed = Some(http("503 Service Unavailable", &own("not_ready")));
    let answers = vec![failed.clone(), failed];
    let (_, tls, mut second) = seller_program_at((&host, 8701), disk.path(), answers).await;
    let mut offer = super::offer(2, 2_000_000, 4096);
    offer.tls_spki_sha256 = tls;
    let registration = json!({"wallet_id":hex::encode([offer.seller_wallet[0];32]),"miner_pubkey":hex::encode(offer.miner_pubkey),
        "tls_spki_sha256":hex::encode(tls),"expires_at":NOW + 1000});
    chain.push(offer.seller_wallet, "tee.registration_v2", registration);
    chain.push(book, "tee.offer.stored", stored(&offer));
    let view = buyer.read().await;
    assert_eq!(buyer.candidates(&view, "canonical").len(), 2);
    let follow = tokio::spawn(buyer.clone().follow());
    let calls = async {
        tokio::join!(
            buyer.chat(body(false), None),
            buyer.chat(body(false), None),
            opened(&chain, disk.path(), book, 2, tls, &host)
        )
    };
    let (one, two, ()) = tokio::select! {
        ended = calls => ended,
        orders = chain.sent("market.order", 2) => {
            panic!("a call went back to seller {}", orders[1].1[0])
        }
    };
    follow.abort();
    for reply in [one, two] {
        let Reply::Json(503, answer) = reply else {
            panic!("{reply:?}")
        };
        assert_eq!(answer.to_string(), own("not_ready"));
    }
    assert_eq!(first.await.unwrap(), [7, 8]);
    for n in [1, 2] {
        assert_eq!(second.recv().await.unwrap().0, n);
    }
    assert_eq!(count(&chain, "market.order"), 1);
}

/// C1, P14: a seller program's own error below 500 without a certificate is no failure that the
/// client saw; its own `503` is one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_only_a_5xx_without_a_certificate_is_an_own_failure() {
    let disk = tempfile::tempdir().unwrap();
    let errors = [
        ("400 Bad Request", "malformed", 400, 0),
        ("402 Payment Required", "not_covered", 402, 0),
        ("413 Payload Too Large", "too_large", 413, 0),
        ("429 Too Many Requests", "busy", 429, 0),
        ("503 Service Unavailable", "not_ready", 503, 1),
    ];
    let answers = errors.map(|(status, code, ..)| Some(http(status, &own(code))));
    let (at, tls, _requests) = seller_program(disk.path(), answers.into()).await;
    let (_chain, _, buyer) = resumed(disk.path(), tls, 7, &at).await;
    for (_, code, status, failures) in errors {
        let Reply::Json(got, answer) = buyer.chat(body(true), None).await else {
            panic!("no answer")
        };
        assert_eq!((got, answer.to_string()), (status, own(code)));
        assert_eq!(buyer.failures.lock().unwrap().len(), failures, "{code}");
    }
}

/// C5: each refusal certificate of the TEE goes to the deal as its free `refusal`, with the
/// request number, the preimage and the signature.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c5_every_certified_refusal_goes_to_the_deal() {
    let disk = tempfile::tempdir().unwrap();
    let refusals = [(7u64, 422), (8, 502)].map(|(n, code)| (n, code, certified(n, 4, code)));
    let statuses = ["422 Unprocessable Entity", "502 Bad Gateway"];
    let answers = refusals
        .iter()
        .zip(statuses)
        .map(|((.., error), status)| Some(http(status, &error.to_string())))
        .collect();
    let (at, tls, _requests) = seller_program(disk.path(), answers).await;
    let (chain, _, buyer) = resumed(disk.path(), tls, 7, &at).await;
    for (_, code, error) in &refusals {
        let Reply::Json(status, answer) = buyer.chat(body(true), None).await else {
            panic!("no answer")
        };
        assert_eq!((status, &answer), (*code, error));
    }
    let mut sent = chain.sent("stream.refusal", 2).await;
    sent.sort();
    let expected = refusals.map(|(n, _, error)| {
        let certificate = &error["error"]["metadata"]["certificate"];
        let parts = [
            &n.to_le_bytes()[..],
            &field(certificate, "preimage"),
            &field(certificate, "sig"),
        ];
        // G8, S4: the deal pays for the Book's report of the refusal.
        (stream(0x24), parts.concat(), 0)
    });
    assert_eq!(sent, expected);
}

/// C11, T §10: a call on an established deal reads nothing of the chain: with every read left
/// unanswered it gets its complete answer, and the reads and the sends stay as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c11_a_call_on_an_open_deal_makes_no_chain_read() {
    let disk = tempfile::tempdir().unwrap();
    let answer = Some(http("200 OK", &(token("Hello") + "data: [DONE]\n\n")));
    let (at, tls, _requests) = seller_program(disk.path(), vec![answer.clone(), answer]).await;
    let (chain, _, buyer) = resumed(disk.path(), tls, 7, &at).await;
    let reads = chain.reads.load(Ordering::SeqCst);
    assert!(reads > 0, "the start reads the chain");
    chain.silent.store(true, Ordering::SeqCst);
    for _ in 0..2 {
        let call = buyer.chat(body(false), None);
        let reply = tokio::time::timeout(Duration::from_secs(10), call).await;
        let Reply::Json(200, answer) = reply.expect("the call waits for the chain") else {
            panic!("no answer")
        };
        assert_eq!(answer["choices"][0]["message"]["content"], "Hello");
    }
    assert_eq!(chain.reads.load(Ordering::SeqCst), reads);
    assert!(chain.sent.lock().unwrap().is_empty());
}

/// C1, C4, C7: the client reopens a session after its seller's `410 closed` only for an automatic
/// purchase with automatic funding. Any other purchase gives the application the `410` and orders
/// nothing, also at its next call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c7_only_a_wholly_automatic_purchase_is_reopened_after_a_closed_deal() {
    for purchase in [(true, false), (false, true), (true, true), (false, false)] {
        let disk = tempfile::tempdir().unwrap();
        let closed = Some(http("410 Gone", &own("closed")));
        let (at, tls, _requests) = seller_program(disk.path(), vec![closed]).await;
        let (chain, book, offer) = chain();
        let kept = Kept {
            keys: Keys::fresh(),
            model: "canonical".into(),
            session: "kept".into(),
            stream: Some(stream(0x24)),
            next: 7,
            purchase: Some(purchase),
            exposure: Default::default(),
            topped: None,
        };
        kept.write(disk.path());
        let value = 4 * COST + NETWORK;
        let terms = terms(0x24, &order(&offer, &kept.keys), value, tls);
        chain.deploys(book, &terms, &offer.rates);
        let funded = json!({"amount":(value - 11).to_string()});
        chain.push(stream(0x24), "tee.stream.funded", funded);
        hand_over(&chain, &kept.keys, stream(0x24));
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
        let client = Arc::new(sdk::Client::start(chain.clone(), setup).await);
        let deal = client.buyer().deal("kept", "canonical").unwrap();
        *deal.at.lock().unwrap() = at;
        let handle = client.session("kept", "canonical").unwrap();
        let mut call = tokio::spawn({
            let (client, handle) = (client.clone(), handle.clone());
            async move { client.chat(body(false), Some(&handle)).await }
        });
        if purchase == (false, false) {
            tokio::select! {
                reply = &mut call => panic!("no order: {:?}", reply.unwrap().err()),
                sent = chain.sent("market.order", 1) => assert_eq!(sent.len(), 1),
            }
            call.abort();
            continue;
        }
        let answered = tokio::time::timeout(Duration::from_secs(10), call).await;
        match answered.expect("answered without a new deal").unwrap() {
            Ok((_, sdk::Answer::Json(410, answer))) => {
                assert_eq!(answer.to_string(), own("closed"))
            }
            reply => panic!("{purchase:?}: {:?}", reply.err()),
        }
        let again = client.chat(body(false), Some(&handle)).await;
        assert!(again.is_err(), "{purchase:?}");
        assert_eq!(count(&chain, "market.order"), 0, "{purchase:?}");
    }
}

/// C1, §8: the history is that of the last `rank_window_s` seconds, the value of the parameters
/// contract and no constant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_the_history_takes_the_window_of_the_parameters_contract() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, buyer) = resumed(disk.path(), TLS, 7, "").await;
    let closed = |n: u64, status: u8, code: u16| {
        json!({"stream":hex::encode(stream(0x24)),"n":n,
            "seller_wallet":hex::encode([1; 64]),"status":status,"code":code,"amount":"0"})
    };
    chain.time(NOW - 601);
    chain.push(book, "tee.request.closed", closed(1, 1, 200));
    chain.time(NOW - 599);
    chain.push(book, "tee.request.closed", closed(2, 4, 502));
    chain.time(NOW);
    let mut tuning = chain.state.lock().unwrap().0[1].data.clone();
    assert_eq!(tuning["tuning"]["rank_window_s"], 1800);
    for (window, results) in [(600, vec![true]), (3000, vec![false, true])] {
        tuning["tuning"]["rank_window_s"] = json!(window);
        chain.push(PARAMS, "tee.params.tuning", tuning.clone());
        let view = buyer.read().await;
        let (history, _) = buyer.history(&view, book, &offers_by_stream(&view, book));
        assert_eq!(history[&([1; 64], digest(BENCH))], results, "{window}");
    }
}

/// C1, W3: a candidate's seller has a latest registration that is unexpired at the view's time and
/// names the offer's miner key; an offer without any registration is none.
#[tokio::test]
async fn c1_a_candidate_needs_the_unexpired_registration_of_its_keys() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, offer) = chain();
    let unregistered = super::offer(2, 2_000_000, 4096);
    chain.push(book, "tee.offer.stored", stored(&unregistered));
    let buyer = start(&chain, disk.path()).await;
    let own = offer.miner_pubkey;
    for (key, expires_at, candidate) in [
        (own, NOW, false),
        (own, NOW + 1, true),
        (unregistered.miner_pubkey, NOW + 1000, false),
        (own, NOW + 1000, true),
    ] {
        let registration = json!({"wallet_id":hex::encode([offer.seller_wallet[0];32]),"miner_pubkey":hex::encode(key),
            "tls_spki_sha256":hex::encode(TLS),"expires_at":expires_at});
        chain.push(offer.seller_wallet, "tee.registration_v2", registration);
        let view = buyer.read().await;
        let candidates: Vec<_> = buyer
            .candidates(&view, "canonical")
            .iter()
            .map(|offer| offer.seller_wallet[0])
            .collect();
        let expected: &[u8] = if candidate { &[1] } else { &[] };
        assert_eq!(candidates, expected, "{expires_at}");
    }
}

/// C1 with `draws` as its random draws and `history` as (seller, failed, requests).
fn pick(
    offers: &[Offer],
    history: &[(u8, usize, usize)],
    sort: Option<Sort>,
    draws: [f64; 3],
) -> u8 {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    let history = history
        .iter()
        .map(|(seller, failed, requests)| {
            let results = (0..*requests).map(|i| i < *failed).collect();
            (([*seller; 64], digest(BENCH)), results)
        })
        .collect();
    let mut draws = draws.into_iter();
    let offers: Vec<&Offer> = offers.iter().collect();
    let none = Medians::default();
    let chosen = choose(&offers, &history, &tuning, sort, &none, || {
        draws.next().unwrap()
    });
    chosen.unwrap().seller_wallet[0]
}

/// C1 item 2: an offer without history ranks as the median of the others: with the ranks 1, 1 and
/// 1/5 it ties with the best two, which a mean would not, and with 1, 4/5 and 4/5 it is behind the
/// best, which the best rank would not.
#[test]
fn c1_an_offer_without_history_has_the_median_rank() {
    let offers: Vec<_> = (1..=4).map(|s| super::offer(s, 2_000_000, 100)).collect();
    let tied = [(1, 0, 5), (2, 0, 5), (3, 4, 5)];
    for (drawn, seller) in [(0.0, 1), (0.5, 2), (0.99, 4)] {
        assert_eq!(pick(&offers, &tied, None, [0.05, 0.0, drawn]), seller);
    }
    let behind = [(1, 0, 5), (2, 1, 5), (3, 1, 5)];
    for drawn in [0.0, 0.5, 0.99] {
        assert_eq!(pick(&offers, &behind, None, [0.05, 0.0, drawn]), 1);
    }
}

/// C1 item 4: the comparison price counts the input price too, not the output price alone; a free
/// output with a paid input is no free offer.
#[test]
fn c1_the_comparison_price_counts_the_input_price() {
    let priced = |seller, input, output| Offer {
        rates: one_row([input, 0, output], 100),
        ..offer(seller, output, 100)
    };
    let offers = [
        priced(1, 3_000_000, 1_000_000),
        priced(2, 1_000_000, 2_000_000),
    ];
    assert_eq!(pick(&offers, &[], Some(Sort::Price), [0.05, 0.0, 0.0]), 2);
    let offers = [priced(1, 1_000_000, 0), priced(2, 0, 0)];
    for drawn in [0.0, 0.5, 0.99] {
        assert_eq!(pick(&offers, &[], None, [0.05, drawn, 0.0]), 2);
        assert_eq!(pick(&offers, &[], None, [0.05, 0.0, drawn]), 2);
    }
}

/// C9: "The keys never leave the buyer's machine": over a deal with an answer, a refusal and its
/// close, and the order of the next one, no private key is in a message to the chain, in a request
/// with its headers or in the output of the program, raw, in hex or in base64. The public key is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c9_no_message_request_or_output_carries_a_private_key() {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;
    const NAME: &str =
        "tests::buyer::answer_rules::c9_no_message_request_or_output_carries_a_private_key";
    const CHILD: &str = "TEE_MINER_TEST_KEYS_CHILD";
    fn holds(bytes: &[u8], secret: &[u8]) -> bool {
        let forms = [
            hex::encode(secret),
            STANDARD.encode(secret),
            URL_SAFE_NO_PAD.encode(secret),
        ];
        let text = String::from_utf8_lossy(bytes);
        bytes.windows(secret.len()).any(|part| part == secret)
            || forms.iter().any(|form| text.contains(form))
    }
    let Some(shared) = std::env::var_os(CHILD) else {
        let shared = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env(CHILD, shared.path())
            .output()
            .unwrap();
        let log = [output.stdout, output.stderr].concat();
        let text = String::from_utf8_lossy(&log);
        assert!(text.contains("1 passed"), "{text}");
        let secrets = std::fs::read(shared.path().join("secrets")).unwrap();
        assert_eq!(secrets.len(), 4 * 32);
        for secret in secrets.chunks(32) {
            assert!(!holds(&log, secret));
        }
        return;
    };
    let disk = tempfile::tempdir().unwrap();
    let (acceptor, tls) = seller_tls();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let at = listener.local_addr().unwrap().to_string();
    let (chain, _, buyer) = resumed(disk.path(), tls, 7, &at).await;
    let first = Kept::read(disk.path()).remove(0).keys;
    let serving = tokio::spawn(async move {
        let mut left = Vec::new();
        for answer in [
            http("200 OK", &(token("Hello") + "data: [DONE]\n\n")),
            http(
                "422 Unprocessable Entity",
                &certified(8, 4, 422).to_string(),
            ),
        ] {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut request = Vec::new();
            loop {
                let mut chunk = [0; 4096];
                let size = tls.read(&mut chunk).await.unwrap();
                assert_ne!(size, 0);
                request.extend_from_slice(&chunk[..size]);
                let end = request.windows(4).position(|four| four == b"\r\n\r\n");
                if end
                    .is_some_and(|end| serde_json::from_slice::<Value>(&request[end + 4..]).is_ok())
                {
                    break;
                }
            }
            left.extend(request);
            tls.write_all(answer.as_bytes()).await.unwrap();
            tls.shutdown().await.ok();
        }
        left
    });
    for expected in [200, 422] {
        let Reply::Json(status, _) = buyer.chat(body(false), None).await else {
            panic!("no answer")
        };
        assert_eq!(status, expected);
    }
    let mut left = serving.await.unwrap();
    chain.sent("stream.refusal", 1).await;
    buyer.close("kept", "canonical");
    chain.sent("stream.close", 1).await;
    let next = tokio::spawn({
        let buyer = buyer.clone();
        async move { buyer.chat(body(false), None).await }
    });
    chain.sent("market.order", 1).await;
    let second = Kept::read(disk.path())
        .into_iter()
        .map(|kept| kept.keys)
        .find(|keys| keys.sign != first.sign)
        .unwrap();
    next.abort();
    for (method, to, fields, value) in chain.sent.lock().unwrap().iter() {
        left.extend(format!("{method} {} {value} ", hex::encode(to)).bytes());
        left.extend(fields);
    }
    assert!(holds(&left, &second.sign.verifying_key().to_bytes()));
    let mut secrets = Vec::new();
    for keys in [&first, &second] {
        secrets.extend(keys.sign.to_bytes());
        secrets.extend_from_slice(&keys.box_secret.to_bytes());
    }
    for secret in secrets.chunks(32) {
        assert!(!holds(&left, secret));
    }
    std::fs::write(PathBuf::from(shared).join("secrets"), secrets).unwrap();
}
