//! `TEE_Market.md` P9, T §10.6: the places and the buffers of the buyer endpoint are there for those
//! who paid for a deal. Somebody without a deal takes none of them from a buyer who has one.
use super::*;
use tee_seller::client_key::proving;

/// The connections that the buyer endpoint may hold.
const PLACES: usize = 8;

async fn with_slots(name: &str, value: usize) -> Harness {
    let h = Harness::start(200).await;
    h.miner.status.lock().unwrap()["slots"][name] = json!(value);
    h.runtime.refresh().await.unwrap();
    h
}

async fn socket(h: &Harness) -> tokio::net::TcpStream {
    tokio::net::TcpStream::connect(h.address).await.unwrap()
}

/// A client that proves `key`, or none.
async fn client(h: &Harness, key: Option<&SigningKey>) -> Option<Raw> {
    let tls = client_tls(&h.cert);
    let tls = match key {
        Some(key) => proving(tls, key),
        None => tls.with_no_client_auth(),
    };
    Raw::with(tls, socket(h).await).await
}

/// `request` for a deal that nobody made.
fn without_a_deal(request: Vec<u8>) -> Vec<u8> {
    let request = String::from_utf8(request).unwrap();
    let nobody = hex::encode([0x5a; 64]);
    request.replace(&hex::encode(STREAM), &nobody).into_bytes()
}

/// Sends `request` and reads its answer, of a stream only the head, or until the connection ends.
async fn ask(raw: &mut Raw, request: &[u8]) -> Vec<u8> {
    let _ = raw.stream.write_all(request).await;
    let mut answer = Vec::new();
    loop {
        if let Some(head) = answer.windows(4).position(|w| w == b"\r\n\r\n") {
            let text = String::from_utf8_lossy(&answer[..head]).to_lowercase();
            let length = text.split("content-length: ").nth(1);
            let length = length.map_or(0, |rest| rest.lines().next().unwrap().parse().unwrap());
            if answer.len() >= head + 4 + length {
                return answer;
            }
        }
        match raw.stream.read_buf(&mut answer).await {
            Ok(0) | Err(_) => return answer,
            Ok(_) => {}
        }
    }
}

/// The status line of the answer to `request` without its reason, or nothing.
async fn status_of(raw: &mut Raw, request: &[u8]) -> String {
    let answer = ask(raw, request).await;
    String::from_utf8_lossy(&answer[..answer.len().min(12)]).into_owned()
}

/// What the buyer who paid for the deal of `STREAM` gets on a new connection within ten tries.
async fn buyer(h: &Harness) -> String {
    for _ in 0..10 {
        if let Some(mut raw) = Raw::try_connect(h).await {
            let status = status_of(&mut raw, &raw_request(1, "")).await;
            if !status.is_empty() {
                return status;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    "no connection".into()
}

/// The buyer is served beside strangers who came first and hold their connections, whether they
/// leave a place free or not.
async fn a_buyer_is_served_beside<S>(who: &str, stranger: impl AsyncFn(&Harness) -> S) {
    for strangers in [PLACES - 1, PLACES] {
        let h = with_slots("connections", PLACES).await;
        let mut held = Vec::new();
        for _ in 0..strangers {
            held.push(stranger(&h).await);
        }
        let got = buyer(&h).await;
        assert_eq!(
            got, "HTTP/1.1 200",
            "the buyer beside {strangers} strangers {who}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn p9_strangers_who_send_nothing_keep_no_buyer_out() {
    a_buyer_is_served_beside("who send nothing", socket).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn p9_strangers_who_only_finish_the_handshake_keep_no_buyer_out() {
    a_buyer_is_served_beside("after the handshake", async |h: &Harness| {
        client(h, None).await
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn p9_strangers_with_a_refused_request_keep_no_buyer_out() {
    a_buyer_is_served_beside("with a refused request", async |h: &Harness| {
        let mut raw = client(h, None).await?;
        ask(&mut raw, &without_a_deal(raw_request(1, ""))).await;
        Some(raw)
    })
    .await;
}

/// Refused requests keep no place, however long they go on.
#[tokio::test]
async fn p9_strangers_who_ask_again_and_again_keep_no_buyer_out() {
    let h = with_slots("connections", PLACES).await;
    let mut held = Vec::new();
    for _ in 0..PLACES {
        held.push(client(&h, None).await.unwrap());
    }
    for _ in 0..7 {
        for raw in &mut held {
            ask(raw, &without_a_deal(raw_request(1, ""))).await;
        }
    }
    assert_eq!(buyer(&h).await, "HTTP/1.1 200", "the buyer after them");
}

/// T §10.6: a stranger's announced body, of which nothing comes, holds no buffer that a buyer needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn t10_6_announced_bodies_of_strangers_leave_the_buyer_his_buffer() {
    const BODY: usize = 4 * 1024 * 1024;
    for strangers in [1, 2] {
        // The buffers for two bodies.
        let h = with_slots("max", 2).await;
        let mut held = Vec::new();
        for _ in 0..strangers {
            let mut raw = client(&h, None).await.unwrap();
            let _ = raw
                .stream
                .write_all(&without_a_deal(request_head(1, BODY)))
                .await;
            held.push(raw);
        }
        // The seller has read the announcements.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let got = buyer(&h).await;
        assert_eq!(got, "HTTP/1.1 200", "the buyer beside {strangers} bodies");
    }
}

/// The answer to a client that proves `key`, or none, and shows a valid signature of the deal.
async fn answer(h: &Harness, key: Option<&SigningKey>) -> String {
    match client(h, key).await {
        Some(mut raw) => status_of(&mut raw, &raw_request(1, "")).await,
        None => String::new(),
    }
}

/// The seller reads `events` with the next block.
async fn reads(h: &Harness, events: impl IntoIterator<Item = Event>) {
    h.node.events.lock().unwrap().extend(events);
    h.runtime.refresh().await.unwrap();
}

/// P9: the handshake admits the buyer's key of each deal of this miner key that exists (B5) and has
/// not ended, and no other client. The buyer of a closing deal still learns that it closes (P14).
#[tokio::test]
async fn p9_only_the_key_of_an_open_deal_gets_an_answer() {
    let h = Harness::start(200).await;
    let other = SigningKey::from_bytes(&[0x5a; 32]);
    assert_eq!(answer(&h, None).await, "");
    assert_eq!(answer(&h, Some(&other)).await, "");

    let mut deal = h.deal.clone();
    deal["stream"] = json!(hex::encode(other_deal()));
    deal["buyer_pubkey"] = json!(hex::encode(other.verifying_key().to_bytes()));
    reads(&h, [event(BOOK, "tee.stream.deployed", pack(&deal))]).await;
    assert_eq!(answer(&h, Some(&other)).await, "", "not funded yet");
    let funded = json!({"amount":1000});
    reads(&h, [event(other_deal(), "tee.stream.funded", funded)]).await;
    assert_eq!(answer(&h, Some(&other)).await, "HTTP/1.1 200");

    let closing = json!({"requested_at":now() + 1200});
    reads(&h, [event(STREAM, "tee.stream.closing", closing)]).await;
    assert_eq!(answer(&h, Some(&support::buyer())).await, "HTTP/1.1 410");
    let ended = json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET),
        "handover":true});
    reads(&h, [event(BOOK, "tee.stream.ended", ended)]).await;
    assert_eq!(answer(&h, Some(&support::buyer())).await, "");
}

async fn closed(raw: &mut Raw) {
    let read = raw.stream.read_buf(&mut raw.read);
    let read = tokio::time::timeout(Duration::from_secs(5), read).await;
    assert!(matches!(read, Ok(Ok(0) | Err(_))), "{read:?}");
}

/// P9, T §9.1: a socket counts from its accept. The next socket takes the only place from the one
/// that has sent nothing, and is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn p9_a_new_handshake_takes_the_place_of_the_oldest() {
    let h = with_slots("connections", 1).await;
    // The listener accepts in the order of the connects.
    let mut silent = socket(&h).await;
    let next = socket(&h).await;
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), silent.read(&mut byte));
    let read = read.await.expect("the oldest handshake is closed");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    let mut next = Raw::over(&h, next).await;
    let status = status_of(&mut next, &raw_request(1, "")).await;
    assert_eq!(status, "HTTP/1.1 200");
}

/// P9, T §10.6: with every place taken, the connection silent longest without a purchase gives way.
/// A refused request is no purchase, but its bytes count.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn p9_a_connection_without_an_admitted_request_gives_way() {
    let h = with_slots("connections", 2).await;
    let (mut older, mut newer) = (Raw::connect(&h).await, Raw::connect(&h).await);
    for old in [true, false, true] {
        let raw = if old { &mut older } else { &mut newer };
        assert_eq!(status_of(raw, &raw_request(0, "")).await, "HTTP/1.1 410");
    }
    let mut next = Raw::connect(&h).await;
    let status = status_of(&mut next, &raw_request(1, "")).await;
    assert_eq!(status, "HTTP/1.1 200");
    closed(&mut newer).await;
    let status = status_of(&mut older, &raw_request(0, "")).await;
    assert_eq!(status, "HTTP/1.1 410");
}

/// P9, T §10.6: a connection with a purchase keeps its place, also after its answer, and a new one is
/// closed; once the deal is over, it gives way.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn p9_an_admitted_request_keeps_its_connection() {
    let h = with_slots("connections", 1).await;
    let mut paid = Raw::connect(&h).await;
    paid.send(&raw_request(1, "")).await;
    paid.until(b"first").await;
    assert_eq!(answer(&h, Some(&support::buyer())).await, "");
    paid.finish_stream(&h).await;
    assert_eq!(invoices(&h, 1).await, [1]);
    assert_eq!(answer(&h, Some(&support::buyer())).await, "");
    served(&h, &mut paid, 2, "").await;
    ended(&h);
    view_reads(&h).await;
    let _next = socket(&h).await;
    closed(&mut paid).await;
}
