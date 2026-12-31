//! The C0 answers of the private inference socket (Interfaces §5): a stream frame by frame, its
//! end at the stop, and an error in its envelope.

use super::*;
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeS,
    Serializable,
};
use serde_json::json;
use tee_market_api::Encode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

const MODEL: &str = "llama-3.1-8b-instant";

/// A seller program with a TLS key of its own: it takes one request and answers it with the parts
/// that the test sends, until the test drops the sender.
async fn seller() -> (String, [u8; 32], UnboundedSender<String>) {
    let identity = rcgen::generate_simple_self_signed(vec!["seller".into()]).unwrap();
    let spki = sha256(&identity.key_pair.public_key_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(identity.key_pair.serialize_der().into());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert.der().clone()], key)
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap().to_string();
    let (parts, mut answer): (_, UnboundedReceiver<String>) = unbounded_channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let mut tls = acceptor.accept(tcp).await.unwrap();
        // The head and the small body of the request come before its answer.
        assert_ne!(tls.read(&mut [0; 16_384]).await.unwrap(), 0);
        while let Some(part) = answer.recv().await {
            if tls.write_all(part.as_bytes()).await.is_err() {
                return;
            }
            tls.flush().await.ok();
        }
        tls.shutdown().await.ok();
    });
    (at, spki, parts)
}

/// A deal of the session `kept` as the buyer's disk keeps it, with the chain events that make it
/// ready: its deploy with its rates (M B5), its money and the seller's handover.
fn deal(tls: [u8; 32]) -> (tee_buyer::Kept, Vec<tee_seller::Event>) {
    let packages = tee_seller::k1::PackageIds::fresh([7; 352]);
    let book = tee_seller::k1::book(&packages, &[8; 32], MODEL, 0);
    let mut stream = [0x24; 64];
    stream[..32].copy_from_slice(&book[..32]);
    let keys = tee_buyer::Keys::fresh();
    let miner = key(0x12);
    let mut terms = [
        &stream[..],
        &[1; 64],
        &[7; 64],
        &keys.sign.verifying_key().to_bytes(),
        &keys.box_public,
        &miner.verifying_key().to_bytes(),
        &tls,
    ]
    .concat();
    for number in [50u64, 1] {
        terms.extend(number.to_be_bytes());
    }
    terms.extend((1u128 << 80).to_be_bytes());
    terms.push(32);
    terms.extend(sha256(b"https://api.groq.com/openai/v1"));

    let info = tee_buyer::handover_info(&stream);
    let to = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&keys.box_public).unwrap();
    let (enc, mut sender) =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256, _>(
            &OpModeS::Base,
            &to,
            &info,
            &mut rand_core::OsRng,
        )
        .unwrap();
    let (enc, sealed) = (enc.to_bytes(), sender.seal(b"127.0.0.1:8701", b"").unwrap());
    let signed = sha256(&[&info[..], &enc, &sealed].concat());
    let handover = json!({"enc": hex(&enc), "ciphertext": hex(&sealed),
        "miner_sig": hex(&miner.sign(&signed).to_bytes())});
    let events = [
        (
            book,
            "tee.stream.deployed",
            json!({"terms": hex(&terms[32..])}),
        ),
        (
            book,
            "tee.stream.rates",
            json!({"rates": hex(&one_row(50).to_bytes()), "stream": hex(&stream),
                "part": 1, "parts": 1}),
        ),
        (
            stream,
            "tee.stream.funded",
            json!({"amount": (1u128 << 80).to_string()}),
        ),
        (stream, "tee.stream.handover", handover),
    ];
    let events = events.into_iter().enumerate();
    let events = events.map(|(id, (source, name, data))| tee_seller::Event {
        chain_order: String::new(),
        id: vec![id as u8],
        source,
        name: name.into(),
        data,
        block_time: 1,
    });
    let kept = tee_buyer::Kept {
        keys,
        model: MODEL.into(),
        session: "kept".into(),
        stream: Some(stream),
        next: 7,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    (kept, events.collect())
}

/// A delivered daughter whose real test buyer holds a ready deal with a new seller program.
async fn served() -> (Setup, Router, UnboundedSender<String>) {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    let assigned = assign(&s).await;
    let prepare = session_request([0x28; 32], &LEASE, "prepare");
    let (status, _) = post(&s.router, 1, "/v1/sandbox/attest", prepare).await;
    assert_eq!(status, 200);
    let (at, tls, parts) = seller().await;
    let release = Arc::new(Notify::new());
    release.notify_one();
    {
        let mut facts = s.chain.0.lock().unwrap();
        facts.buyer_init = Some(Checkpoint {
            block_id: [0xb1; 32],
            transaction_id: [0xc1; 32],
            event_index: 3,
        });
        (facts.real_start, facts.kept) = (Some(release), Some(deal(tls)));
    }
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    open(&s, &d, 5, [0x31; 32]).await;
    while s.lease.test_buyer().is_none() {
        tokio::task::yield_now().await;
    }
    let buyer = s.lease.test_buyer().unwrap().buyer.clone();
    let deal = loop {
        if let Some(deal) = buyer.deal("kept", MODEL) {
            break deal;
        }
        tokio::task::yield_now().await;
    };
    *deal.at.lock().unwrap() = at;
    let socket = sandbox_supervisor::test_buyer::router(s.lease.clone());
    (s, socket, parts)
}

async fn call(socket: &Router, stream: bool) -> axum::response::Response {
    let body = json!({"model": MODEL, "messages": [], "session_id": "kept", "stream": stream});
    let request = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    socket.clone().oneshot(request).await.unwrap()
}

fn content_type(response: &axum::response::Response) -> &str {
    response.headers()["content-type"].to_str().unwrap()
}

fn frame(text: &str) -> String {
    let token = json!({"id": "x", "choices": [{"index": 0, "delta": {"content": text}}]});
    format!("data: {token}\n\n")
}

const HEAD: &str =
    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";

/// Interfaces §5: with `stream` the socket answers 200 `text/event-stream` with exactly the
/// provider's frames, each before the next one was sent.
#[tokio::test]
async fn a_streamed_answer_passes_frame_by_frame_and_unchanged() {
    let (_s, socket, parts) = served().await;
    let first = frame("one");
    parts.send(format!("{HEAD}{first}")).unwrap();
    let response = call(&socket, true).await;
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(content_type(&response), "text/event-stream");
    let mut body = response.into_body().into_data_stream();
    let mut read = Vec::new();
    while read.len() < first.len() {
        use futures_util::StreamExt;
        read.extend(body.next().await.unwrap().unwrap());
    }
    assert_eq!(read, first.as_bytes());
    let rest = format!(": comment\n\n{}data: [DONE]\n\n", frame("two"));
    parts.send(rest.clone()).unwrap();
    drop(parts);
    let last = to_bytes(Body::from_stream(body), usize::MAX).await.unwrap();
    assert_eq!(last, rest.as_bytes());
}

/// Interfaces §5, Security Protocol S6: the stop ends a stream in flight; no frame that the
/// provider sends after it comes out of the socket.
#[tokio::test]
async fn the_stop_ends_a_streamed_answer_after_its_last_frame() {
    let (s, socket, parts) = served().await;
    let first = frame("one");
    parts.send(format!("{HEAD}{first}")).unwrap();
    let response = call(&socket, true).await;
    assert_eq!(response.status().as_u16(), 200);
    let mut body = response.into_body().into_data_stream();
    let mut read = Vec::new();
    while read.len() < first.len() {
        use futures_util::StreamExt;
        read.extend(body.next().await.unwrap().unwrap());
    }
    assert_eq!(read, first.as_bytes());
    s.lease.closed().await;
    parts.send(frame("two")).ok();
    let rest = to_bytes(Body::from_stream(body), usize::MAX).await.unwrap();
    assert!(rest.is_empty());
    let after = call(&socket, true).await;
    assert_ne!(after.status().as_u16(), 200);
}

/// Interfaces §5 "Reuse C0 response and error semantics": a refusal of the seller comes out with
/// its status and its error envelope, also for a call that asked for a stream.
#[tokio::test]
async fn an_error_answer_keeps_its_status_and_envelope() {
    for stream in [false, true] {
        let (_s, socket, parts) = served().await;
        let error = json!({"error": {"code": "invalid_request", "message": "no such field"}});
        let head = "HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n";
        parts.send(format!("{head}{error}")).unwrap();
        drop(parts);
        let response = call(&socket, stream).await;
        assert_eq!(response.status().as_u16(), 400);
        assert_eq!(content_type(&response), "application/json");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), error);
    }
}
