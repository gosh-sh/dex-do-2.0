//! The private inference route of a running test buyer, and what a restart leaves of that buyer
//! (`TEE_Market.md` C0; GOSH Sandbox section 5).
use super::*;
use sandbox_supervisor::test_buyer;
use serde_json::json;
use sha2::{Digest, Sha256};
use tee_buyer::{Kept, Keys, Wallet};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DEAL: [u8; 64] = [0x24; 64];

/// A lease with an inference order, delivered, whose test buyer runs.
async fn running() -> (Setup, Delivered) {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    let assigned = assign(&s).await;
    let prepare = session_request([0x28; 32], &LEASE, "prepare");
    post(&s.router, 1, "/v1/sandbox/attest", prepare).await;
    let release = Arc::new(Notify::new());
    release.notify_one();
    {
        let mut facts = s.chain.0.lock().unwrap();
        facts.buyer_init = Some(Checkpoint {
            block_id: [0xb1; 32],
            transaction_id: [0xc1; 32],
            event_index: 3,
        });
        facts.real_start = Some(release);
    }
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    open(&s, &d, 5, [0x31; 32]).await;
    while s.lease.test_buyer().is_none() {
        tokio::task::yield_now().await;
    }
    (s, d)
}

/// A seller at a local TLS address that streams `answer` for each request, and the digest of its
/// TLS key; the body of each request goes to the receiver.
async fn seller(answer: String) -> (String, [u8; 32], tokio::sync::mpsc::Receiver<Value>) {
    let identity = rcgen::generate_simple_self_signed(vec!["seller".into()]).unwrap();
    let spki = Sha256::digest(identity.key_pair.public_key_der()).into();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert.der().clone()], key.into())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap().to_string();
    let (requests, received) = tokio::sync::mpsc::channel(2);
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut read = Vec::new();
            let body: Value = loop {
                assert_ne!(tls.read_buf(&mut read).await.unwrap(), 0);
                let head = read.windows(4).position(|four| four == b"\r\n\r\n");
                if let Some(Ok(body)) = head.map(|at| serde_json::from_slice(&read[at + 4..])) {
                    break body;
                }
            };
            requests.send(body).await.unwrap();
            let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close";
            let answer = format!("{head}\r\n\r\n{answer}");
            tls.write_all(answer.as_bytes()).await.unwrap();
            tls.shutdown().await.unwrap();
        }
    });
    (at, spki, received)
}

/// C0: the buyer client serves the Chat Completions API at `POST /v1/chat/completions`: a call
/// without `stream` gets one JSON answer, a call with it the seller's stream byte for byte, each
/// with its content type; the seller always gets a call for a stream.
#[tokio::test]
async fn c0_the_running_test_buyer_answers_with_and_without_a_stream() {
    let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":"hi"},
        "finish_reason":"stop"}]});
    let answer = format!("data: {token}\n\ndata: [DONE]\n\n");
    let (at, spki, mut requests) = seller(answer.clone()).await;
    let (s, _) = running().await;
    let buyer = s.lease.test_buyer().unwrap().buyer.clone();
    let model = policy().models.remove(0);
    let mut terms = DEAL.to_vec();
    terms.resize(256, 0);
    terms.extend([3; 32]);
    terms.extend(spki);
    terms.resize(352, 0);
    let kept = Kept {
        keys: Keys::fresh(),
        session: "s".into(),
        model: model.clone(),
        stream: Some(DEAL),
        next: 1,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(&buyer.disk);
    let deal = buyer.open(terms, one_row(0), buyer.book(&model), kept);
    *deal.at.lock().unwrap() = at;
    let session = ("s".to_owned(), model.clone());
    buyer.sessions.lock().unwrap().insert(session, deal);

    let c0 = test_buyer::router(s.lease.clone());
    let one = json!({"object":"chat.completion","id":"x","choices":[{"index":0,
        "message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}]});
    for (stream, content) in [
        (None, "application/json"),
        (Some(false), "application/json"),
        (Some(true), "text/event-stream"),
    ] {
        let mut body = json!({"model": model, "messages": [], "session_id": "s"});
        if let Some(stream) = stream {
            body["stream"] = json!(stream);
        }
        let request = Request::post("/v1/chat/completions")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = c0.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), 200, "{stream:?}");
        assert_eq!(response.headers()["content-type"], content, "{stream:?}");
        let read = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        if stream == Some(true) {
            assert_eq!(read, answer.as_bytes());
        } else {
            assert_eq!(serde_json::from_slice::<Value>(&read).unwrap(), one);
        }
        let sent = requests.recv().await.unwrap();
        assert_eq!(sent["model"], *model);
        assert_eq!(sent["stream"], true, "{stream:?}");
    }
}

/// GOSH Sandbox section 5, FR-09: the buyer counts its authorized purchases in the daughter's
/// memory, next to the only copy of its wallet key. So a daughter that restarts after a purchase
/// of unknown outcome has no buyer that could forget it: the same delivered order gives it neither
/// a key nor a test buyer, and nothing more is spent.
#[tokio::test]
async fn fr09_a_restarted_daughter_has_no_buyer_that_forgot_a_purchase() {
    let (s, d) = running().await;
    let (native, wallet) = {
        let facts = s.chain.0.lock().unwrap();
        let (native, wallet, _) = facts.real.as_ref().unwrap();
        (native.clone(), wallet.clone())
    };
    // The whole cap is authorized and its outcome is unknown.
    let cap = policy().max_total_spend;
    wallet.send([9; 64], "market.order", Vec::new(), cap).await;
    assert_eq!(wallet.spent(), cap);
    wallet.send([9; 64], "market.next", Vec::new(), 1).await;
    assert_eq!(*native.sent.lock().unwrap(), ["market.order"]);

    // The order is delivered, so it is no pending order any more.
    s.chain.0.lock().unwrap().pending = None;
    let lease = Lease::new(
        boot(),
        profile(),
        artifacts(),
        collateral(),
        Arc::new(EchoAttestor),
        s.chain.clone(),
        s.workload.clone(),
    )
    .unwrap();
    let router = lease.clone().router();
    let live = session_request([0x41; 32], &LEASE, "live");
    for (path, body) in [
        ("/v1/sandbox/assign", assign_scope()),
        ("/v1/sandbox/attest", live),
        ("/v1/sandbox/assign", d.handoff.clone()),
        ("/v1/sandbox/session", scope_body(&d.delivery)),
    ] {
        let (status, _) = post(&router, 7, path, body).await;
        assert_ne!(status, 200, "{path}");
    }
    // A buyer is started by a task of its own, which runs now if there is one.
    tokio::task::yield_now().await;
    assert!(lease.test_buyer().is_none());
    assert_eq!(s.chain.0.lock().unwrap().buyers_started.len(), 1);
    let c0 = test_buyer::router(lease);
    let model = &policy().models[0];
    let call = json!({"model": model, "messages": []}).to_string();
    let (status, answer) = post(&c0, 7, "/v1/chat/completions", call.into_bytes()).await;
    assert_eq!((status, code(&answer).as_str()), (404, "not_found"));
    assert_eq!(*native.sent.lock().unwrap(), ["market.order"]);
}

/// S8.2, S8.3 and Sandbox section 5: a late owner event proves authority for
/// the delivered key. It cannot give that key to a new supervisor.
#[test]
fn a_full_restart_between_delivery_and_the_owner_event_cannot_spend() {
    let run = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    // Drop the entire runtime with the assignment, including its chain follower.
    let (chain, delivered) = run().block_on(async {
        INFERENCE.with(|i| i.set(true));
        let s = setup();
        let assigned = assign(&s).await;
        let prepare = session_request([0x28; 32], &LEASE, "prepare");
        assert_eq!(
            post(&s.router, 1, "/v1/sandbox/attest", prepare).await.0,
            200
        );
        {
            let mut facts = s.chain.0.lock().unwrap();
            facts.buyer_init = Some(Checkpoint {
                block_id: [0xb1; 32],
                transaction_id: [0xc1; 32],
                event_index: 3,
            });
            facts.foreign = true;
        }
        let delivered = deliver(&s, &assigned, 1_000 + 3_600).await;
        open(&s, &delivered, 5, [0x31; 32]).await;
        s.lease.refresh_buyer().await;
        assert!(s.chain.0.lock().unwrap().buyers_started.is_empty());
        let chain = s.chain.clone();
        chain.0.lock().unwrap().pending = None;
        (chain, delivered)
    });
    run().block_on(async {
        INFERENCE.with(|i| i.set(true));

        let fresh = setup();
        let lease = Lease::new(
            boot(),
            profile(),
            artifacts(),
            collateral(),
            Arc::new(EchoAttestor),
            chain.clone(),
            fresh.workload.clone(),
        )
        .unwrap();
        let router = lease.clone().router();
        chain.0.lock().unwrap().foreign = false;
        lease.refresh_buyer().await;
        for (path, body) in [
            ("/v1/sandbox/assign", delivered.handoff.clone()),
            ("/v1/sandbox/session", scope_body(&delivered.delivery)),
        ] {
            assert_ne!(post(&router, 7, path, body).await.0, 200);
        }
        lease.refresh_buyer().await;
        tokio::task::yield_now().await;
        assert!(lease.test_buyer().is_none());
        assert!(chain.0.lock().unwrap().buyers_started.is_empty());
    });
}
