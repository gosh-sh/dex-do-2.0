//! Security Protocol S5 "guard the write/read that actually crosses the boundary": what crosses
//! it after the request itself is through, on the inference socket and on the daughter's listener.

use super::*;
use http_body_util::BodyExt;
use rustls::pki_types::{PrivateKeyDer, ServerName};
use tee_miner_provider_api::attested_tls::client;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// One event of a streamed answer with `text`, as a chunk of HTTP.
fn chunk(text: &str) -> String {
    let event = format!("data: {{\"choices\":[{{\"delta\":{{\"content\":\"{text}\"}}}}]}}\n\n");
    format!("{:x}\r\n{event}\r\n", event.len())
}

/// A TLS miner that streams the first piece of its answer and, once told, the later one, its last; its
/// address and the digest of its key.
pub(super) async fn miner(later: Arc<Notify>) -> (SocketAddr, [u8; 32]) {
    let pair = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    let certificate = params.self_signed(&pair).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivateKeyDer::Pkcs8(pair.serialize_der().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut stream = acceptor
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        let mut request = Vec::new();
        while !String::from_utf8_lossy(&request).contains("the prompt") {
            assert_ne!(stream.read_buf(&mut request).await.unwrap(), 0);
        }
        let head =
            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";
        let first = [head, &chunk("first")].concat();
        stream.write_all(first.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        later.notified().await;
        let _ = stream
            .write_all((chunk("later") + "0\r\n\r\n").as_bytes())
            .await;
        let _ = stream.flush().await;
        let _ = stream.read_to_end(&mut request).await;
    });
    (address, sha256(&pair.public_key_der()))
}

/// Gives the running test buyer's session "own" an open deal with a [`miner`]; its later piece
/// waits for `later`.
pub(super) async fn own_deal(lease: &Lease, later: Arc<Notify>) {
    let (address, spki) = miner(later).await;
    let running = lease.test_buyer().unwrap();
    let buyer = &running.buyer;
    let model = policy().models[0].clone();
    let miner_key = key(0x12).verifying_key().to_bytes();
    // B5: the terms of the deal.
    let mut terms = [&[0x24; 64][..], &[0x25; 64], &[7; 64], &[0; 64], &miner_key].concat();
    terms.extend(spki);
    for number in [50u64, 1] {
        terms.extend(number.to_be_bytes());
    }
    terms.extend(1_000_000u128.to_be_bytes());
    terms.push(32);
    terms.extend([0x26; 32]);
    let kept = tee_buyer::Kept {
        keys: tee_buyer::Keys::fresh(),
        session: "own".into(),
        model: model.clone(),
        stream: Some([0x24; 64]),
        next: 1,
        exposure: Default::default(),
        purchase: None,
        topped: None,
    };
    let deal = buyer.open(terms, one_row(1), buyer.book(&model), kept);
    *deal.at.lock().unwrap() = address.to_string();
    let session = ("own".to_owned(), model.clone());
    buyer.sessions.lock().unwrap().insert(session, deal);
}

/// One request of the session "own" to the inference socket for a streamed answer.
pub(super) async fn asks(lease: &Arc<Lease>) -> axum::response::Response {
    let prompt = serde_json::json!({
        "model": policy().models[0],
        "session_id": "own",
        "stream": true,
        "messages": [{"role": "user", "content": "the prompt"}],
    });
    let request = Request::post("/v1/chat/completions")
        .body(Body::from(prompt.to_string()))
        .unwrap();
    let c0 = sandbox_supervisor::test_buyer::router(lease.clone());
    let response = c0.oneshot(request).await.unwrap();
    assert_eq!(response.status().as_u16(), 200);
    response
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Then {
    GoesOn,
    Replacement,
    Stop,
}

/// GOSH Sandbox §5: an answer that streams on the inference socket ends with the authority; what
/// the seller sends after a replacement began or after the stop does not reach the workload.
#[tokio::test]
async fn a_streamed_answer_on_the_inference_socket_ends_with_the_authority() {
    for then in [Then::GoesOn, Then::Replacement, Then::Stop] {
        INFERENCE.with(|i| i.set(true));
        let s = setup();
        key_source(&s.lease, [0x15; 32]);
        let assigned = assign(&s).await;
        let prepare = session_request([0x28; 32], &LEASE, "prepare");
        let prepared = post(&s.router, 1, "/v1/sandbox/attest", prepare).await;
        assert_eq!(prepared.0, 200);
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

        let later = Arc::new(Notify::new());
        own_deal(&s.lease, later.clone()).await;
        let mut answer = asks(&s.lease).await.into_body();
        let first = answer.frame().await.unwrap().unwrap().into_data().unwrap();
        assert!(String::from_utf8_lossy(&first).contains("first"));

        match then {
            Then::GoesOn => {}
            Then::Replacement => s.lease.retire_key().await.unwrap(),
            Then::Stop => s.lease.closed().await,
        }
        later.notify_one();
        let next = answer.frame().await;
        if then == Then::GoesOn {
            let next = next.unwrap().unwrap().into_data().unwrap();
            assert!(String::from_utf8_lossy(&next).contains("later"));
        } else {
            assert!(!matches!(next, Some(Ok(_))), "{then:?} {next:?}");
        }
    }
}

/// Security Protocol S5: over the daughter's real listener a private request with a length and a
/// transfer coding gives envd the bytes of its chunks alone, and its connection ends with the
/// answer: a second request on it is never read.
#[tokio::test]
async fn a_private_body_with_two_lengths_is_read_by_its_chunks_alone() {
    let mut s = setup();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("envd.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let got = bodies.clone();
    let envd = Router::new().fallback(move |request: Request| {
        let got = got.clone();
        async move {
            let length = request.headers().get("content-length").cloned();
            let body = to_bytes(request.into_body(), usize::MAX).await.unwrap();
            got.lock().unwrap().push((length, body.to_vec()));
            "[]"
        }
    });
    tokio::spawn(async move { axum::serve(listener, envd).await.unwrap() });
    let files = std::array::from_fn(|_| socket.clone());
    let gateway = sandbox_supervisor::gateway::Gateway::new(socket, files, s.lease.clone());
    s.router = s.router.clone().fallback_service(gateway.router());

    // The first connection of the listener is number 0.
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 0, [0x31; 32]).await;
    let token = hex(&token_of(&s, &v, &d, 0).await);
    let address = listen(&s, &tls_key().0).await;
    let config = client(Some(boot().tls_spki_sha256)).unwrap();
    let name = ServerName::IpAddress(boot().endpoint.0.into());
    let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(proving(config, &key(2))));
    let mut stream = connector.connect(name, tcp).await.unwrap();

    let head = format!(
        "POST /files?path=a HTTP/1.1\r\nhost: a\r\nx-access-token: {token}\r\n\
         content-type: application/octet-stream\r\n"
    );
    let both = format!(
        "{head}content-length: 3\r\ntransfer-encoding: chunked\r\n\r\n\
         5\r\nfirst\r\n6\r\nsecond\r\n0\r\n\r\n"
    );
    let second = format!("{head}content-length: 5\r\nconnection: close\r\n\r\nagain");
    let requests = [both, second].concat();
    stream.write_all(requests.as_bytes()).await.unwrap();
    let mut answers = Vec::new();
    let _ = stream.read_to_end(&mut answers).await;
    let answers = String::from_utf8(answers).unwrap();
    assert!(answers.starts_with("HTTP/1.1 200 OK\r\n"), "{answers}");
    assert_eq!(answers.matches("HTTP/1.1").count(), 1, "{answers}");
    assert_eq!(*bodies.lock().unwrap(), [(None, b"firstsecond".to_vec())]);
}
