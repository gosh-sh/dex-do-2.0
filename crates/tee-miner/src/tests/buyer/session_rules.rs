//! C1, C7, C8 and C9 at their edges: one session id with two models, a stop between the kept number
//! and its request, and the two ends of the statistics window.
use super::*;

/// A complete answer stream of one token.
fn answered() -> String {
    http(
        "200 OK",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n",
    )
}

fn call_body(model: &str) -> Value {
    json!({"model":model,"messages":[],"session_id":"kept"})
}

fn orders(chain: &Double) -> Vec<[u8; 64]> {
    let sent = chain.sent.lock().unwrap();
    let orders = sent.iter().filter(|sent| sent.0 == "market.order");
    orders.map(|sent| sent.1).collect()
}

/// M08, C7: one session key maps to one open deal of the call's model. A call of the session with
/// another model orders a deal of its own in that model's book and does not touch the first deal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c7_a_second_model_of_one_session_orders_a_deal_of_its_own() {
    let disk = tempfile::tempdir().unwrap();
    let answers = vec![Some(answered()), Some(answered())];
    let (at, tls, mut requests) = seller_program(disk.path(), answers).await;
    let (chain, book, buyer) = resumed(disk.path(), tls, 1, &at).await;
    let second = buyer.book("second");
    assert_ne!(second, book);
    let offer = super::offer(1, 2_000_000, 4096);
    chain.push(second, "tee.offer.stored", stored(&offer));

    let first = buyer.deal("kept", "canonical").unwrap();
    assert!(matches!(
        buyer.chat(call_body("canonical"), None).await,
        Reply::Json(200, _)
    ));
    assert_eq!(requests.recv().await.unwrap().0, 1);
    assert!(orders(&chain).is_empty());

    let caller = buyer.clone();
    let call = tokio::spawn(async move { caller.chat(call_body("second"), None).await });
    chain.sent("market.order", 1).await;
    assert_eq!(orders(&chain), [second]);
    // The deal of the first model is still open and takes the next call of its own model.
    assert!(Arc::ptr_eq(
        &buyer.deal("kept", "canonical").unwrap(),
        &first
    ));
    assert!(matches!(
        buyer.chat(call_body("canonical"), None).await,
        Reply::Json(200, _)
    ));
    let (n, body, _) = requests.recv().await.unwrap();
    assert_eq!((n, &body["model"]), (2, &json!("canonical")));
    assert_eq!(orders(&chain), [second]);
    assert!(chain.sent("stream.close", 0).await.is_empty());
    call.abort();
}

/// M08, C7, C8: with a deal of each model open under one session id, each call goes to the deal of
/// its own model, and each deal numbers its own requests from one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c7_c8_each_model_of_one_session_uses_its_own_deal_and_numbers() {
    let disk = tempfile::tempdir().unwrap();
    let answers = || vec![Some(answered()), Some(answered())];
    let (at, tls, mut to_first) = seller_program(disk.path(), answers()).await;
    let (other_at, other_tls, mut to_second) = seller_program(disk.path(), answers()).await;

    let (chain, _, before) = resumed(disk.path(), tls, 1, &at).await;
    drop(before);

    // The second model's deal is on the same disk under the same session id.
    let packages = k1::PackageIds::fresh([7; 352]);
    let book = k1::book(&packages, &[8; 32], "second", 0);
    let offer = offer(1, 2_000_000, 4096);
    let mut other = [0x25; 64];
    other[..32].copy_from_slice(&book[..32]);
    let kept = Kept {
        keys: Keys::fresh(),
        model: "second".into(),
        session: "kept".into(),
        stream: Some(other),
        next: 1,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk.path());
    let value = 2 * COST + NETWORK;
    let terms = terms(0x25, &order(&offer, &kept.keys), value, other_tls);
    let funded = json!({"amount":(value - 11).to_string()});
    chain.push(other, "tee.stream.funded", funded);
    hand_over(&chain, &kept.keys, other);
    chain.deploys(book, &terms, &offer.rates);
    chain.time(NOW + 1);
    let buyer = start(&chain, disk.path()).await;
    for (model, at) in [("canonical", at), ("second", other_at)] {
        let deal = buyer.deal("kept", model).unwrap();
        *deal.at.lock().unwrap() = at;
    }

    for model in ["canonical", "second", "second", "canonical"] {
        let reply = buyer.chat(call_body(model), None).await;
        assert!(matches!(reply, Reply::Json(200, _)), "{model}: {reply:?}");
    }
    for (requests, model) in [(&mut to_first, "canonical"), (&mut to_second, "second")] {
        for n in 1..=2 {
            let (number, body, _) = requests.recv().await.unwrap();
            assert_eq!((number, &body["model"]), (n, &json!(model)));
        }
        assert!(requests.try_recv().is_err(), "{model}");
    }
    assert!(orders(&chain).is_empty());
}

/// M08, C8, C9: the program stops after it kept `n + 1` and before request `n` went out. The
/// restarted client gives its next call the number `n + 1`; `n` stays unused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c9_a_stop_between_the_kept_number_and_its_request_reuses_no_number() {
    let disk = tempfile::tempdir().unwrap();
    // The seller's port takes the connection and never answers the TLS hello, so the request
    // cannot go out.
    let port = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let at = port.local_addr().unwrap().to_string();
    let (seller, tls, mut requests) = seller_program(disk.path(), vec![Some(answered())]).await;
    let (chain, _, buyer) = resumed(disk.path(), tls, 7, &at).await;
    let caller = buyer.clone();
    let call = tokio::spawn(async move { caller.chat(call_body("canonical"), None).await });
    let (connection, _) = tokio::time::timeout(Duration::from_secs(10), port.accept())
        .await
        .expect("the connection of request 7")
        .unwrap();
    assert_eq!(Kept::read(disk.path())[0].next, 8, "kept before the send");
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    drop((buyer, connection));

    chain.time(NOW + 1);
    let restarted = start(&chain, disk.path()).await;
    let deal = restarted.deal("kept", "canonical").unwrap();
    *deal.at.lock().unwrap() = seller;
    assert!(matches!(
        restarted.chat(call_body("canonical"), None).await,
        Reply::Json(200, _)
    ));
    let (n, _, next) = requests.recv().await.unwrap();
    assert_eq!((n, next), (8, vec![9]));
    assert!(requests.try_recv().is_err());
}

/// MK-10, C1 items 1 and 6: the statistics are those of the last `RANK_WINDOW`. A result of the
/// view's own second counts and one that is a second older than the window does not. C1 does not
/// say whether the second exactly `RANK_WINDOW` ago is inside, so only the agreement of the four
/// statistics on it is asserted: a result, a deal without handover, an own failure and a median.
#[tokio::test]
async fn mk10_every_statistic_takes_the_same_window() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, book, _) = chain();
    let buyer = start(&chain, disk.path()).await;
    chain.time(NOW - 5_000);
    for seller in 1..=4 {
        let order = order(&offer(seller, 2_000_000, 4096), &Keys::fresh());
        chain.deploys(book, &terms(seller, &order, 1, TLS), &rated(&order));
    }
    let deployments = chain.state.lock().unwrap().0.clone();
    // Whether each statistic counts what happened at the chain time `at`.
    let counts = |at: u64| {
        chain.state.lock().unwrap().0.clone_from(&deployments);
        chain.time(at);
        for (seller, status, code) in [(1, 5, 502), (4, 1, 200)] {
            let closed = json!({"stream":hex::encode(stream(seller)),"n":1,"status":status,
                "code":code,"input":1,"cached":0,"output":1,"first_token_ms":1,
                "generation_ms":1,"amount":"0"});
            chain.push(book, "tee.request.closed", closed);
        }
        let ended = json!({"stream":hex::encode(stream(2)),"handover":0});
        chain.push(book, "tee.stream.ended", ended);
        *buyer.failures.lock().unwrap() = vec![(book, ([3; 64], digest(BENCH)), at)];
        let view = View {
            events: chain.state.lock().unwrap().0.clone(),
            now: NOW,
        };
        let streams = offers_by_stream(&view, book);
        let (history, answers) = buyer.history(&view, book, &streams);
        let medians = speeds(&answers);
        let of = |seller: u8| ([seller; 64], digest(BENCH));
        [
            history.contains_key(&of(1)),
            history.contains_key(&of(2)),
            history.contains_key(&of(3)),
            medians.contains_key(&of(4)),
        ]
    };
    assert_eq!(counts(NOW), [true; 4]);
    assert_eq!(counts(NOW - 1_799), [true; 4]);
    assert_eq!(counts(NOW - 1_801), [false; 4]);
    let edge = counts(NOW - 1_800);
    assert_eq!(edge, [edge[0]; 4]);
}

/// A13, GOSH Sandbox §5: the wallet seed without the deal's own keys recovers the money only. A
/// client on an empty disk closes the open, handed-over deal of its wallet; it has no session on
/// it, sends its seller no request and opens no handover, and a call orders a deal of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a13_a_wallet_without_the_deals_keys_only_closes_the_deal() {
    let disk = tempfile::tempdir().unwrap();
    let empty = tempfile::tempdir().unwrap();
    let (at, tls, mut requests) = seller_program(disk.path(), vec![Some(answered())]).await;
    let (chain, book, owner) = resumed(disk.path(), tls, 1, &at).await;
    let deal = owner.deal("kept", "canonical").unwrap();
    drop(owner);

    chain.time(NOW + 1);
    let recovered = start(&chain, empty.path()).await;
    assert_eq!(chain.sent("stream.close", 1).await[0].0, stream(0x24));
    assert!(recovered.deal("kept", "canonical").is_none());
    let events = chain.state.lock().unwrap().0.clone();
    let handed = events.iter().find(|e| e.name == "tee.stream.handover");
    let handed = handed.unwrap().data.clone();
    assert!(deal.deal.endpoint(&handed).is_ok());
    let keyless = tee_buyer::Deal {
        stream: deal.deal.stream,
        model: deal.deal.model.clone(),
        miner: deal.deal.miner,
        tls_spki_sha256: deal.deal.tls_spki_sha256,
        keys: Keys::fresh(),
    };
    assert_eq!(keyless.endpoint(&handed), Err("ciphertext"));

    let caller = recovered.clone();
    let call = tokio::spawn(async move { caller.chat(call_body("canonical"), None).await });
    chain.sent("market.order", 1).await;
    assert_eq!(orders(&chain), [book]);
    assert!(requests.try_recv().is_err());
    call.abort();
}
