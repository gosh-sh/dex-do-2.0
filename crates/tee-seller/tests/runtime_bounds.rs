//! Production-runtime bounds isolated with a test-only, controlled Unix miner.
//! The real-miner/HTTPS-provider path is independently exercised in tee-miner.
mod support;
use async_trait::async_trait;
use axum::{
    body::{Body, Bytes},
    extract::State,
    http::Response,
    routing::{get, post, put},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::StreamExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use support::*;
use tee_seller::{
    Chain, ChainUpdate, Event, Fees, Identities, Runtime, Seller, TlsIdentity, WalletCall,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener},
    sync::{mpsc, Notify},
    task::JoinHandle,
};

use std::alloc::{GlobalAlloc, Layout, System};
/// The bytes that the threads of a measured test's runtime hold on the heap
/// now and at most since the last `Heap::mark`.
struct Heap;
thread_local! {
    static MEASURED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
fn measured() -> bool {
    MEASURED.try_with(|m| m.get()).unwrap_or(false)
}
/// One measured test at a time: they share `HELD` and `PEAK`.
static MEASURE: Mutex<()> = Mutex::new(());
static HELD: AtomicI64 = AtomicI64::new(0);
static PEAK: AtomicI64 = AtomicI64::new(0);
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !measured() {
            return System.alloc(layout);
        }
        let size = layout.size() as i64;
        let held = HELD.fetch_add(size, Ordering::SeqCst) + size;
        PEAK.fetch_max(held, Ordering::SeqCst);
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if measured() {
            HELD.fetch_sub(layout.size() as i64, Ordering::SeqCst);
        }
        System.dealloc(ptr, layout)
    }
}
#[global_allocator]
static HEAP: Heap = Heap;
impl Heap {
    /// Starts a new peak at the bytes held now and returns them.
    fn mark() -> i64 {
        let held = HELD.load(Ordering::SeqCst);
        PEAK.store(held, Ordering::SeqCst);
        held
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
#[derive(Default)]
struct Node {
    /// G8, X1: the native balance of each stream.
    balances: NativeBalances,
    events: Mutex<Vec<Event>>,
    calls: Mutex<Vec<WalletCall>>,
    skew: AtomicI64,
    block_reads: AtomicUsize,
    /// P10: the deal lookups of the request path; while `hold_lookup` is set a lookup never
    /// answers.
    lookups: AtomicUsize,
    hold_lookup: AtomicBool,
}
impl Node {
    async fn block_time_ms(&self) -> Result<u64, String> {
        // P13: each read shows a newer block; its milliseconds count the reads.
        let reads = self.block_reads.fetch_add(1, Ordering::SeqCst) as u64;
        Ok((now() as i64 + self.skew.load(Ordering::SeqCst)) as u64 * 1000 + reads.min(999))
    }
}

#[async_trait]
impl Chain for Node {
    fn wallet_public_key(&self, wallet: &[u8]) -> Result<[u8; 32], String> {
        if wallet != b"LOCAL TEST-ONLY WALLET FORMAT" {
            return Err("bad test wallet".into());
        }
        Ok(WALLET)
    }
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        let events = std::mem::take(&mut *self.events.lock().unwrap());
        let events = next_block(events).await;
        self.balances.apply(&events);
        Ok(ChainUpdate {
            events,
            block_time_ms: self.block_time_ms().await?,
        })
    }
    async fn stream_balance(&self, stream: [u8; 64]) -> Option<u128> {
        self.balances.of(&stream)
    }
    async fn lookup_deal(&self, _: [u8; 64]) -> Result<ChainUpdate, String> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        if self.hold_lookup.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        Ok(ChainUpdate {
            events: vec![],
            block_time_ms: self.block_time_ms().await?,
        })
    }
    async fn wallet_send(
        &self,
        wallet: &[u8],
        _nonce: u64,
        call: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        assert_eq!(wallet, b"LOCAL TEST-ONLY WALLET FORMAT");
        self.calls.lock().unwrap().push(call);
        Ok(())
    }
}
struct MinerDouble {
    status: Mutex<Value>,
    sender: Mutex<Option<mpsc::Sender<Result<Bytes, std::io::Error>>>>,
    reply_status: u16,
    reply_body: Vec<u8>,
    receipt_reads: AtomicUsize,
    /// Request numbers of the `POST /v1/infer` calls, in order.
    infers: Mutex<Vec<u64>>,
    /// While set, the answer to `POST /v1/infer` or to the receipt request
    /// waits for `release`.
    hold_head: AtomicBool,
    hold_receipt: AtomicBool,
    release: Notify,
    /// Spaces appended to the receipt.
    receipt_pad: AtomicUsize,
}
async fn infer(
    State(state): State<Arc<MinerDouble>>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Response<Body> {
    let query = query.unwrap();
    let n = (1..=8)
        .find(|n| query.contains(&format!("context={}", hex::encode(context(STREAM, *n)))))
        .unwrap();
    state.infers.lock().unwrap().push(n);
    if state.hold_head.load(Ordering::SeqCst) {
        state.release.notified().await;
    }
    if state.reply_status != 200 {
        return Response::builder()
            .status(state.reply_status)
            .header("content-type", "application/json")
            .body(Body::from(state.reply_body.clone()))
            .unwrap();
    }
    let (tx, rx) = mpsc::channel(16);
    tx.send(Ok(Bytes::from_static(
        b"data: {\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\n",
    )))
    .await
    .unwrap();
    *state.sender.lock().unwrap() = Some(tx);
    let body = futures_util::stream::unfold(rx, |mut rx| async {
        rx.recv().await.map(|item| (item, rx))
    });
    Response::builder()
        .status(200)
        .header("content-type", "text/event-stream")
        .header("miner-request-id", hex::encode([0x71; 16]))
        .body(Body::from_stream(body))
        .unwrap()
}
async fn get_receipt(State(state): State<Arc<MinerDouble>>) -> Response<Body> {
    state.receipt_reads.fetch_add(1, Ordering::SeqCst);
    if state.hold_receipt.load(Ordering::SeqCst) {
        state.release.notified().await;
    }
    let n = *state.infers.lock().unwrap().last().unwrap();
    let mut body = serde_json::to_vec(&envelope(
        json!({"v":1,"type":"receipt","signer":hex::encode(miner_key()),
        "request_id":hex::encode([0x71;16]),"tool":"seller","context":hex::encode(context(STREAM,n)),
        "profile":PROVIDER,"model":MODEL,"model_reported":"provider/model","upstream_id":"fixture",
        "http_status":200,"stream":true,"complete":true,"stalled":false,"certified":true,
        "input_tokens":10,"cached_tokens":0,"output_tokens":5,"usage":null,"provenance":null,
        "request_sha256":hex::encode([0;32]),"response_sha256":hex::encode([0;32]),
        "started_at":now()*1000,"first_token_at":now()*1000,"finished_at":now()*1000,
        "certificate":certificate(STREAM,n,1)}),
    ))
    .unwrap();
    body.resize(body.len() + state.receipt_pad.load(Ordering::SeqCst), b' ');
    Response::builder()
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}
fn envelope(payload: Value) -> Value {
    let bytes = serde_json::to_vec(&payload).unwrap();
    let mut pre = b"tee-miner/v1/receipt\0".to_vec();
    pre.extend_from_slice(&bytes);
    json!({"payload":STANDARD.encode(bytes),"sig":hex::encode(SigningKey::from_bytes(&MINER_SEED).sign(&Sha256::digest(pre)).to_bytes())})
}
fn event(source: [u8; 64], name: &str, data: Value) -> Event {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    Event {
        id: NEXT.fetch_add(1, Ordering::SeqCst).to_be_bytes().to_vec(),
        source,
        name: name.into(),
        data,
        block_time: now(),
    }
}
struct Harness {
    _temporary: SocketDirectory,
    tasks: Vec<JoinHandle<()>>,
    miner: Arc<MinerDouble>,
    node: Arc<Node>,
    client: reqwest::Client,
    address: std::net::SocketAddr,
    runtime: Arc<Runtime>,
    clock: Arc<support::FakeClock>,
    cert: Vec<u8>,
}
impl Drop for Harness {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
impl Harness {
    async fn start(reply_status: u16) -> Self {
        let temporary = socket_directory();
        let tls = TlsIdentity::generate().unwrap();
        let hash = tls.spki_sha256();
        let cert = tls.certificate_der();
        let mut status = status(256, 4, true);
        status["tool_data"] = json!({"seller":{"wallet":1,"config":2}});
        let error_body = if reply_status == 200 {
            vec![]
        } else {
            let code = match reply_status {
                422 => "rejected_by_plugin",
                502 => "provider_error",
                504 => "provider_timeout",
                _ => "busy",
            };
            serde_json::to_vec(&json!({"error":{"code":code,"message":"Local test-only provider refusal",
                "metadata":{"provider_code":"fixture-reason","raw":"fixture raw text","certificate":certificate(STREAM,1,4)}}})).unwrap()
        };
        let miner = Arc::new(MinerDouble {
            status: Mutex::new(status),
            sender: Mutex::new(None),
            reply_status,
            reply_body: error_body,
            receipt_reads: AtomicUsize::new(0),
            infers: Mutex::new(Vec::new()),
            hold_head: AtomicBool::new(false),
            hold_receipt: AtomicBool::new(false),
            release: Notify::new(),
            receipt_pad: AtomicUsize::new(0),
        });
        let router = Router::new()
            .route(
                "/v1/status",
                get(|State(s): State<Arc<MinerDouble>>| async move {
                    Json(s.status.lock().unwrap().clone())
                }),
            )
            .route(
                "/v1/tool/data/wallet",
                get(|headers: http::HeaderMap| async move {
                    wait_for_newer(&headers, 1).await;
                    Response::builder()
                        .header("Miner-Seq", "1")
                        .body(Body::from(b"LOCAL TEST-ONLY WALLET FORMAT".as_slice()))
                        .unwrap()
                }),
            )
            .route(
                "/v1/tool/data/config",
                get(|headers: http::HeaderMap| async move {
                    wait_for_newer(&headers, 2).await;
                    Response::builder()
                        .header("Miner-Seq", "2")
                        .body(Body::from(serde_json::to_vec(&config()).unwrap()))
                        .unwrap()
                }),
            )
            .route(
                "/v1/tool/keys/{purpose}",
                put(
                    |State(s): State<Arc<MinerDouble>>,
                     axum::extract::Path(purpose): axum::extract::Path<String>,
                     Json(value): Json<Value>| async move {
                        s.status.lock().unwrap()["key_manifest"]["tools"]["seller"][purpose] =
                            value["value"].clone();
                        Json(json!({"key_manifest_hash":hex::encode([0;32])}))
                    },
                ),
            )
            // Market r18 sends (P16, P17, P3); this double accepts them.
            .route(
                "/v1/tool/admitted",
                put(|Json(body): Json<Value>| async move { Json(admitted_answer(&body)) }),
            )
            .route("/v1/tool/state", put(|| async { Json(json!({})) }))
            .route(
                "/v1/offer",
                post(|| async { Json(json!({"signed_at":now(),"offer_sig":hex::encode([0;64])})) }),
            )
            .route("/v1/handover", post(|| async { Json(handover()) }))
            .route(
                "/v1/attest",
                post(|| async { Json(json!({"evidence":"LOCAL DUMMY ONLY"})) }),
            )
            .route("/v1/infer", post(infer))
            .route("/v1/receipts/{id}", get(get_receipt))
            .with_state(miner.clone());
        let socket = temporary.path().join("miner.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let mut tasks = vec![tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        })];
        let seller = Seller::new(
            Identities {
                wallet: WALLET,
                wallet_address: SELLER_WALLET,
                miner: miner_key(),
                tls_spki_sha256: hash,
                parameters: PARAMETERS,
                verifier: VERIFIER,
                book: books(&[(MODEL, BOOK)]),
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
        .unwrap();
        let node = Arc::new(Node::default());
        let mut reg = registration(now(), now() + 86400);
        reg["tls_spki_sha256"] = json!(hex::encode(hash));
        let mut deal = deal_fields(STREAM);
        deal["tls_spki_sha256"] = json!(hex::encode(hash));
        node.events.lock().unwrap().extend([
            event(PARAMETERS, "tee.params.tuning", json!({"tuning":tuning()})),
            event(PARAMETERS, "tee.params.market", json!({"market":market()})),
            event(SELLER_WALLET, "tee.registration", reg),
            event(
                BOOK,
                "tee.book.created",
                json!({"model_hash":hex::encode(Sha256::digest(MODEL.as_bytes())),"flags":0}),
            ),
            event(BOOK, "tee.stream.deployed", pack(&deal)),
            event(STREAM, "tee.stream.funded", json!({"amount":1000})),
            event(STREAM, "tee.stream.handover", handover()),
        ]);
        let clock = Arc::new(support::FakeClock::default());
        let runtime = Runtime::new(seller, socket, node.clone(), tls, clock.clone()).unwrap();
        runtime.refresh().await.unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let serving = runtime.clone();
        tasks.push(tokio::spawn(async move {
            serving.serve(listener).await.unwrap();
        }));
        let client = reqwest::Client::builder()
            .no_proxy()
            .https_only(true)
            .http1_only()
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .max_tls_version(reqwest::tls::Version::TLS_1_3)
            .add_root_certificate(reqwest::Certificate::from_der(&cert).unwrap())
            .build()
            .unwrap();
        Self {
            _temporary: temporary,
            tasks,
            miner,
            node,
            client,
            address,
            runtime,
            clock,
            cert,
        }
    }
    async fn request(&self) -> reqwest::Response {
        self.client
            .post(format!("https://{}/v1/chat/completions", self.address))
            .header("Tee-Deal", hex::encode(STREAM))
            .header("Tee-Request", "1")
            .header("Tee-Sig", signature(STREAM))
            .json(&json!({"model":MODEL,"messages":[],"stream":true}))
            .send()
            .await
            .unwrap()
    }
    async fn fragment(&self) {
        let sender = self.miner.sender.lock().unwrap().as_ref().unwrap().clone();
        sender
            .send(Ok(Bytes::from_static(
                b"data: {\"choices\":[{\"delta\":{\"content\":\"next\"}}]}\n\n",
            )))
            .await
            .unwrap();
        tokio::task::yield_now().await;
    }
}

/// The real time that a test gives the seller's close to reach the buyer's socket once the
/// paused clock passed the bound: it only absorbs I/O delay under load, and stays far below the
/// operator's 30 s response timeout, so that timeout cannot be what closes the stream.
const CLOSE_DELIVERY: Duration = Duration::from_secs(5);

async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn p9_a_stream_pause_has_no_bound_of_its_own_and_does_not_use_operator_30_seconds() {
    let h = Harness::start(200).await;
    let response = h.request().await;
    assert_eq!(response.status(), 200);
    let mut body = response.bytes_stream();
    body.next().await.unwrap().unwrap();
    let ending = tokio::spawn(async move {
        while let Some(chunk) = body.next().await {
            if chunk.is_err() {
                break;
            }
        }
    });
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    settle().await;
    assert!(
        !ending.is_finished(),
        "stream must survive operator response timeout"
    );
    tokio::time::advance(Duration::from_secs(568)).await;
    settle().await;
    assert!(
        !ending.is_finished(),
        "599 seconds without fragment are still within the request limit"
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    settle().await;
    tokio::time::resume();
    tokio::time::timeout(CLOSE_DELIVERY, ending)
        .await
        .expect("the stream closes at the whole-request bound")
        .unwrap();
}

#[tokio::test]
async fn p9_total_response_deadline_is_600_seconds_despite_regular_fragments() {
    let h = Harness::start(200).await;
    let response = h.request().await;
    assert_eq!(response.status(), 200);
    let mut body = response.bytes_stream();
    body.next().await.unwrap().unwrap();
    let ending = tokio::spawn(async move {
        while let Some(chunk) = body.next().await {
            if chunk.is_err() {
                break;
            }
        }
    });
    tokio::time::pause();
    for _ in 0..5 {
        tokio::time::advance(Duration::from_secs(100)).await;
        h.fragment().await;
        settle().await;
        assert!(!ending.is_finished());
    }
    tokio::time::advance(Duration::from_secs(99)).await;
    settle().await;
    assert!(!ending.is_finished());
    tokio::time::advance(Duration::from_secs(2)).await;
    settle().await;
    tokio::time::resume();
    tokio::time::timeout(CLOSE_DELIVERY, ending)
        .await
        .expect("active stream must close by the whole-request bound")
        .unwrap();
}

/// Waits in real time until the miner double has seen the call that `seen` reports.
async fn reached(what: &str, seen: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !seen() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect(what);
}

/// Moves the clock well past the 600 s request limit, then lets the miner
/// double's held answer go.
async fn release_after_the_request_limit(h: &Harness) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(700)).await;
    settle().await;
    tokio::time::resume();
    h.miner.release.notify_one();
}

/// P11, T §10.6: the miner bounds the request, so the seller program waits for
/// the miner's answer with no bound of its own; an answer that comes after the
/// buyer's connection closed at the request limit is still invoiced.
#[tokio::test]
async fn p11_a_miner_head_after_the_request_limit_is_still_invoiced() {
    let h = Harness::start(200).await;
    h.miner.hold_head.store(true, Ordering::SeqCst);
    let (client, address) = (h.client.clone(), h.address);
    tokio::spawn(async move {
        let _ = client
            .post(format!("https://{address}/v1/chat/completions"))
            .header("Tee-Deal", hex::encode(STREAM))
            .header("Tee-Request", "1")
            .header("Tee-Sig", signature(STREAM))
            .json(&json!({"model":MODEL,"messages":[],"stream":true}))
            .send()
            .await;
    });
    reached("the request reaches the miner", || {
        !h.miner.infers.lock().unwrap().is_empty()
    })
    .await;
    release_after_the_request_limit(&h).await;
    assert_eq!(invoices(&h, 1).await, vec![1]);
}

/// P11, T §10.7: a receipt request waits for the end of its request, which the
/// miner bounds (§10.6); the seller program has no bound of its own on it, so a
/// receipt that comes after the request limit is still invoiced.
#[tokio::test]
async fn p11_a_receipt_after_the_request_limit_is_still_invoiced() {
    let h = Harness::start(200).await;
    h.miner.hold_receipt.store(true, Ordering::SeqCst);
    let response = h.request().await;
    let mut body = response.bytes_stream();
    body.next().await.unwrap().unwrap();
    drop(h.miner.sender.lock().unwrap().take());
    while let Some(chunk) = body.next().await {
        chunk.unwrap();
    }
    reached("the receipt request reaches the miner", || {
        h.miner.receipt_reads.load(Ordering::SeqCst) > 0
    })
    .await;
    release_after_the_request_limit(&h).await;
    assert_eq!(invoices(&h, 1).await, vec![1]);
}

/// T §17 states no bound on the miner's receipt: one longer than 4 MiB is
/// read whole and invoiced.
#[tokio::test]
async fn t17_a_receipt_longer_than_4_mib_is_invoiced() {
    let h = Harness::start(200).await;
    h.miner
        .receipt_pad
        .store(4 * 1024 * 1024 + 1, Ordering::SeqCst);
    let response = h.request().await;
    let mut body = response.bytes_stream();
    body.next().await.unwrap().unwrap();
    drop(h.miner.sender.lock().unwrap().take());
    while let Some(chunk) = body.next().await {
        chunk.unwrap();
    }
    assert_eq!(invoices(&h, 1).await, vec![1]);
}

#[tokio::test]
async fn p12_invoice_is_after_answer_even_with_immediately_available_receipt() {
    let h = Harness::start(200).await;
    let response = h.request().await;
    let mut body = response.bytes_stream();
    body.next().await.unwrap().unwrap();
    assert!(!h
        .node
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|c| matches!(c.method.as_str(), "invoice" | "refusal")));
    drop(h.miner.sender.lock().unwrap().take());
    while let Some(chunk) = body.next().await {
        chunk.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if h.node
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.method == "invoice")
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn p14_miner_422_502_504_status_content_type_and_body_are_byte_exact() {
    for status in [422, 502, 504] {
        let h = Harness::start(status).await;
        let response = h.request().await;
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.headers()["content-type"], "application/json");
        assert_eq!(response.bytes().await.unwrap().as_ref(), h.miner.reply_body);
        assert_eq!(
            h.miner.receipt_reads.load(Ordering::SeqCst),
            0,
            "direct error certificates do not need a receipt ID"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if h.node
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|c| c.method == "refusal")
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn p12_p13_certificate_after_a_failed_setting_invoices_once() {
    let h = Harness::start(200).await;
    let response = h.request().await;
    let mut body = response.bytes_stream();
    body.next().await.unwrap().unwrap();
    // P13: a newer block that the guest clock cannot be set to, read before
    // the certificate can go out.
    h.clock.fail.store(true, Ordering::SeqCst);
    h.node.skew.store(6, Ordering::SeqCst);
    assert!(h.runtime.refresh().await.is_err());
    drop(h.miner.sender.lock().unwrap().take());
    while let Some(chunk) = body.next().await {
        chunk.unwrap();
    }
    // P13: after the first setting, a failed one stops admission and offers,
    // not the invoice.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if h.node
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.method == "invoice")
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the invoice is sent after a failed setting");
    // Only a successful setting, to a later block, ends the failure; the
    // invoice is not sent again.
    h.node.skew.store(7, Ordering::SeqCst);
    h.clock.fail.store(false, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(8), async {
        while h.runtime.refresh().await.is_err() {}
    })
    .await
    .unwrap();
    h.runtime.refresh().await.unwrap();
    assert_eq!(
        h.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.method == "invoice")
            .count(),
        1
    );
}

/// A buyer connection driven byte by byte, so tests control request timing
/// and see when the seller closes the connection.
struct Raw {
    stream: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    read: Vec<u8>,
}
impl Raw {
    async fn connect(h: &Harness) -> Self {
        Self::over(h, tokio::net::TcpStream::connect(h.address).await.unwrap()).await
    }
    async fn over(h: &Harness, tcp: tokio::net::TcpStream) -> Self {
        Self::try_over(h, tcp).await.expect("TLS handshake")
    }
    /// A TLS connection, or `None` when the seller closes it unread.
    async fn try_connect(h: &Harness) -> Option<Self> {
        Self::try_over(h, tokio::net::TcpStream::connect(h.address).await.ok()?).await
    }
    async fn try_over(h: &Harness, tcp: tokio::net::TcpStream) -> Option<Self> {
        // Each send reaches the seller at once, not after the ACK of the previous one, which
        // would take real time that a paused clock does not show.
        tcp.set_nodelay(true).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(h.cert.clone().into()).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .ok()?;
        Some(Self {
            stream,
            read: Vec::new(),
        })
    }
    async fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.unwrap();
        self.stream.flush().await.unwrap();
    }
    /// Reads until `needle` and returns everything up to and including it.
    async fn until(&mut self, needle: &[u8]) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(at) = self.read.windows(needle.len()).position(|w| w == needle) {
                    return self.read.drain(..at + needle.len()).collect();
                }
                let mut chunk = [0u8; 4096];
                let n = self.stream.read(&mut chunk).await.unwrap();
                assert!(
                    n > 0,
                    "connection closed before {:?}",
                    String::from_utf8_lossy(needle)
                );
                self.read.extend_from_slice(&chunk[..n]);
            }
        })
        .await
        .expect("seller response in time")
    }
    /// Reads a complete streamed answer of the controlled miner after its
    /// first fragment arrived: ends the miner stream and reads the last chunk.
    async fn finish_stream(&mut self, h: &Harness) -> Vec<u8> {
        drop(h.miner.sender.lock().unwrap().take());
        self.until(b"\r\n0\r\n\r\n").await
    }
    /// A task that ends when the seller closes the connection.
    fn closing(mut self) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut chunk = [0u8; 4096];
            loop {
                match self.stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        })
    }
}
fn raw_request(n: u64, extra: &str) -> Vec<u8> {
    let body = serde_json::to_vec(&json!({"model":MODEL,"messages":[],"stream":true})).unwrap();
    let mut bytes = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nTee-Deal: {}\r\nTee-Request: {n}\r\nTee-Sig: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}\r\n",
        hex::encode(STREAM),
        signature(STREAM),
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(&body);
    bytes
}
async fn invoices(h: &Harness, count: usize) -> Vec<u64> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let numbers: Vec<u64> = h
                .node
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.method == "invoice")
                .map(|c| c.body["n"].as_u64().unwrap())
                .collect();
            if numbers.len() >= count {
                return numbers;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("invoices in time")
}
/// One sequential request after another: the first one completes, then the
/// next one is sent on the same TLS connection.
async fn served(h: &Harness, raw: &mut Raw, n: u64, extra: &str) -> Vec<u8> {
    raw.send(&raw_request(n, extra)).await;
    let mut response = raw.until(b"first").await;
    response.extend(raw.finish_stream(h).await);
    response
}

#[tokio::test]
async fn p9_sequential_requests_on_one_connection_are_each_served_and_invoiced() {
    let h = Harness::start(200).await;
    let mut raw = Raw::connect(&h).await;
    for n in [1, 2] {
        let response = served(&h, &mut raw, n, "").await;
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(!String::from_utf8_lossy(&response)
            .to_ascii_lowercase()
            .contains("connection: close"));
    }
    assert_eq!(*h.miner.infers.lock().unwrap(), vec![1, 2]);
    let mut numbers = invoices(&h, 2).await;
    numbers.sort();
    assert_eq!(numbers, vec![1, 2], "each request is invoiced once");
}

/// Runs `future` while the clock is paused and keeps it there. A current-thread runtime with a
/// paused clock advances it to the next timer whenever it parks, also when that park only brings
/// socket readiness; yielding beside `future` keeps the runtime from parking, so the sockets of
/// the test and the seller make progress and only `advance` moves the clock. Fails after 5 s of
/// wall time.
async fn frozen<F: std::future::Future>(what: &str, future: F) -> F::Output {
    let waiting = std::time::Instant::now();
    tokio::pin!(future);
    loop {
        tokio::select! {
            biased;
            output = &mut future => return output,
            _ = tokio::task::yield_now() => {}
        }
        assert!(waiting.elapsed() < Duration::from_secs(5), "{what}");
    }
}

/// Checks a connection bound on the paused clock. The caller pauses the clock before the events
/// that start the bound and runs them `frozen`, so the seller starts the bound at the paused
/// instant however late its tasks run: each connection is open 1 ms before `bound` and closed
/// 1 ms after it.
async fn closes_at(connections: Vec<JoinHandle<()>>, bound: Duration, open: &str, closed: &str) {
    settle().await;
    tokio::time::advance(bound - Duration::from_millis(1)).await;
    settle().await;
    for connection in &connections {
        assert!(!connection.is_finished(), "{open}");
    }
    tokio::time::advance(Duration::from_millis(2)).await;
    frozen(closed, async {
        for connection in connections {
            connection.await.unwrap();
        }
    })
    .await;
    tokio::time::resume();
}

#[tokio::test]
async fn p9_connection_without_a_request_for_10_seconds_is_closed() {
    let h = Harness::start(200).await;
    // After a response ended.
    let mut raw = Raw::connect(&h).await;
    raw.send(&raw_request(1, "")).await;
    raw.until(b"first").await;
    tokio::time::pause();
    // The idle time starts at the end of the response, not at its start.
    tokio::time::advance(Duration::from_secs(5)).await;
    frozen("the response did not end", raw.finish_stream(&h)).await;
    let after_response = raw.closing();
    // A fresh connection carries no request either.
    let fresh = frozen("the connection was not accepted", Raw::connect(&h))
        .await
        .closing();
    closes_at(
        vec![after_response, fresh],
        Duration::from_secs(10),
        "a connection idle for less than 10 s was closed",
        "a connection idle for 10 s was not closed",
    )
    .await;
}

/// Technical specification section 17: "Retry after a failed `accept`, for
/// example descriptor exhaustion | 1 s; the server keeps running". The buyer
/// endpoint survives `accept` failing with `EMFILE` and, once descriptors are
/// free, accepts the waiting connection at the 1 s retry and serves again. The
/// test lowers the process descriptor limit, so it runs in a child process of
/// its own.
#[tokio::test]
async fn buyer_endpoint_survives_descriptor_exhaustion_and_serves_again() {
    use std::os::{fd::AsRawFd, unix::net::UnixDatagram};
    const CHILD: &str = "TEE_SELLER_TEST_EMFILE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "buyer_endpoint_survives_descriptor_exhaustion_and_serves_again",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let h = Harness::start(200).await;
    let mut original = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut original) },
        0
    );
    // The probe holds the lowest free descriptor, so a soft limit just above it
    // leaves exactly the probe's descriptor for the client connection below.
    let probe = UnixDatagram::unbound().unwrap();
    let lowered = libc::rlimit {
        rlim_cur: probe.as_raw_fd() as libc::rlim_t + 1,
        rlim_max: original.rlim_max,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) }, 0);
    drop(probe);
    // The seller cannot accept this connection: `accept` fails with EMFILE.
    // Its TLS handshake waits until the seller accepts it.
    let started = std::time::Instant::now();
    let pending = tokio::net::TcpStream::connect(h.address).await.unwrap();
    let freed = async {
        // Within the first retry interval, after the failed `accept`.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            h.tasks.iter().all(|task| !task.is_finished()),
            "the seller stopped on EMFILE"
        );
        assert_eq!(
            UnixDatagram::unbound().unwrap_err().raw_os_error(),
            Some(libc::EMFILE),
            "the process must stay out of descriptors while the seller waits"
        );
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &original) },
            0
        );
    };
    let (_accepted, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(Raw::over(&h, pending), freed)
    })
    .await
    .expect("the waiting connection is never accepted");
    let accepted = started.elapsed();
    // The test's own window above the 1 s retry; no bound of the seller.
    assert!(
        (Duration::from_secs(1)..Duration::from_secs(2)).contains(&accepted),
        "the waiting connection was accepted after {accepted:?}"
    );
    let response = tokio::time::timeout(Duration::from_secs(5), h.request())
        .await
        .expect("the seller does not serve again");
    assert_eq!(response.status(), 200);
    assert!(h.tasks.iter().all(|task| !task.is_finished()));
}

#[tokio::test]
async fn p9_a_request_sent_before_the_previous_response_ended_waits_for_it() {
    let h = Harness::start(200).await;
    let mut raw = Raw::connect(&h).await;
    let mut both = raw_request(1, "");
    both.extend(raw_request(2, ""));
    raw.send(&both).await;
    raw.until(b"first").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        *h.miner.infers.lock().unwrap(),
        vec![1],
        "one request at a time per connection"
    );
    raw.finish_stream(&h).await;
    raw.until(b"first").await;
    raw.finish_stream(&h).await;
    assert_eq!(*h.miner.infers.lock().unwrap(), vec![1, 2]);
    let mut numbers = invoices(&h, 2).await;
    numbers.sort();
    assert_eq!(numbers, vec![1, 2]);
}

#[tokio::test]
async fn p9_head_and_body_bounds_hold_for_each_request_of_a_connection() {
    let h = Harness::start(200).await;
    // The head bound, 30 s from the start of the second request's head.
    let mut raw = Raw::connect(&h).await;
    served(&h, &mut raw, 1, "").await;
    tokio::time::pause();
    // The head starts 5 s after the response and its later bytes do not start it again.
    tokio::time::advance(Duration::from_secs(5)).await;
    frozen("the first byte of a head was not sent", raw.send(b"P")).await;
    settle().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    frozen(
        "more of a head was not sent",
        raw.send(b"OST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n"),
    )
    .await;
    closes_at(
        vec![raw.closing()],
        Duration::from_secs(25),
        "a head unfinished for less than 30 s closed the connection",
        "a head unfinished after 30 s did not close the connection",
    )
    .await;
    // The body bound, 30 s after the second request's head.
    let mut raw = Raw::connect(&h).await;
    served(&h, &mut raw, 2, "").await;
    let request = raw_request(3, "");
    tokio::time::pause();
    // The head ends 5 s after its first byte.
    frozen("the start of a head was not sent", raw.send(&request[..10])).await;
    settle().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    frozen(
        "the rest of a head was not sent",
        raw.send(&request[10..request.len() - 1]),
    )
    .await;
    closes_at(
        vec![raw.closing()],
        Duration::from_secs(30),
        "a body unfinished for less than 30 s after its head closed the connection",
        "a body unfinished 30 s after its head did not close the connection",
    )
    .await;
    // The body size bound on the second request; it ends the connection.
    let mut raw = Raw::connect(&h).await;
    served(&h, &mut raw, 4, "").await;
    let mut large = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
        4 * 1024 * 1024 + 1
    )
    .into_bytes();
    large.resize(large.len() + 4 * 1024 * 1024 + 1, b' ');
    let (mut reader, mut writer) = tokio::io::split(raw.stream);
    let writing = tokio::spawn(async move {
        writer.write_all(&large).await?;
        writer.flush().await
    });
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), reader.read_to_end(&mut response))
        .await
        .expect("an oversized body closes the connection")
        .ok();
    writing.abort();
    assert!(response.starts_with(b"HTTP/1.1 413 "));
    assert_eq!(*h.miner.infers.lock().unwrap(), vec![1, 2, 4]);
}

#[tokio::test]
async fn p9_connection_close_and_a_malformed_request_end_the_connection() {
    let h = Harness::start(200).await;
    let mut raw = Raw::connect(&h).await;
    served(&h, &mut raw, 1, "").await;
    served(&h, &mut raw, 2, "Connection: close\r\n").await;
    tokio::time::timeout(Duration::from_secs(2), raw.closing())
        .await
        .expect("Connection: close ends the connection after its response")
        .unwrap();
    let mut raw = Raw::connect(&h).await;
    served(&h, &mut raw, 3, "").await;
    raw.send(b"GET /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    let response = raw.until(b"\r\n\r\n").await;
    assert!(response.starts_with(b"HTTP/1.1 400 "));
    tokio::time::timeout(Duration::from_secs(2), raw.closing())
        .await
        .expect("a malformed request ends the connection")
        .unwrap();
    assert_eq!(*h.miner.infers.lock().unwrap(), vec![1, 2, 3]);
}

/// P9: a `413` answer closes the connection, also one of the admission (a
/// `max_tokens` above the deal's context length, P10).
#[tokio::test]
async fn p9_a_413_answer_of_the_admission_closes_the_connection() {
    let h = Harness::start(200).await;
    let mut raw = Raw::connect(&h).await;
    served(&h, &mut raw, 1, "").await;
    let body =
        serde_json::to_vec(&json!({"model":MODEL,"messages":[],"stream":true,"max_tokens":101}))
            .unwrap();
    let mut request = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nTee-Deal: {}\r\nTee-Request: 2\r\nTee-Sig: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        hex::encode(STREAM),
        signature(STREAM),
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(&body);
    raw.send(&request).await;
    let response = raw.until(b"\r\n\r\n").await;
    assert!(response.starts_with(b"HTTP/1.1 413 "));
    tokio::time::timeout(Duration::from_secs(2), raw.closing())
        .await
        .expect("a 413 answer ends the connection")
        .unwrap();
    assert_eq!(*h.miner.infers.lock().unwrap(), vec![1]);
}

#[tokio::test]
async fn p9_a_slowly_read_answer_is_delivered_whole() {
    let h = Harness::start(200).await;
    // A small receive buffer and a network segment size keep the kernels from
    // absorbing the answer, as on a slow network link.
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    socket.set_recv_buffer_size(16 * 1024).unwrap();
    socket.set_tcp_mss(1460).unwrap();
    socket.set_nonblocking(true).unwrap();
    let socket = tokio::net::TcpSocket::from_std_stream(socket.into());
    let mut raw = Raw::over(&h, socket.connect(h.address).await.unwrap()).await;
    raw.send(&raw_request(1, "")).await;
    raw.until(b"first").await;
    // 1 MiB of answer, more than the seller's write buffers hold.
    let sender = h.miner.sender.lock().unwrap().take().unwrap();
    tokio::spawn(async move {
        let fragment = format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{}\"}}}}]}}\n\n",
            "x".repeat(1000)
        );
        for _ in 0..1024 {
            sender
                .send(Ok(Bytes::from(fragment.clone())))
                .await
                .unwrap();
        }
    });
    // The buyer reads 20 KB/s, so the seller's buffers drain for more than 10 s
    // after the miner's answer ended.
    let mut read = std::mem::take(&mut raw.read);
    tokio::time::timeout(Duration::from_secs(120), async {
        let mut chunk = [0u8; 4096];
        while !read.ends_with(b"\r\n0\r\n\r\n") {
            tokio::time::sleep(Duration::from_millis(200)).await;
            match raw.stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => read.extend_from_slice(&chunk[..n]),
            }
        }
    })
    .await
    .expect("the answer ends in time");
    let tail = String::from_utf8_lossy(&read[read.len().saturating_sub(64)..]).into_owned();
    assert!(
        read.ends_with(b"\r\n0\r\n\r\n"),
        "lost the end of the answer: {tail:?}"
    );
    assert_eq!(read.iter().filter(|b| **b == b'x').count(), 1024 * 1000);
}

/// The head of a request numbered `n` whose body of `length` bytes follows.
/// T §10.6, `TEE_Market.md` P9 and P10: simultaneous near-4 MiB bodies are
/// held by the seller program only in the buffers that their reservations
/// cover: each body once, with no second copy while it is read and no parsed
/// copy of it at admission. Here each request then fails its signature check.
#[test]
fn t10_6_simultaneous_large_bodies_are_held_once_each() {
    let _measure = MEASURE.lock().unwrap_or_else(|e| e.into_inner());
    // Only this test's threads are measured; the other tests run beside it.
    MEASURED.with(|m| m.set(true));
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .enable_all()
        .on_thread_start(|| MEASURED.with(|m| m.set(true)))
        .build()
        .unwrap()
        .block_on(simultaneous_large_bodies());
}
async fn simultaneous_large_bodies() {
    const BODY: usize = 4 * 1024 * 1024;
    const REQUESTS: usize = 4;
    let h = Harness::start(200).await;
    h.miner.status.lock().unwrap()["slots"]["max"] = json!(REQUESTS);
    h.runtime.refresh().await.unwrap();
    // A legal body of small values, the most a parsed copy can grow from.
    let head = format!(r#"{{"model":"{MODEL}","stream":true,"messages":["#);
    let count = (BODY - head.len() - 2) / 2;
    let mut body = head.into_bytes();
    body.extend(std::iter::repeat_n(b"0,".as_slice(), count).flatten());
    body.pop();
    body.extend_from_slice(b"]}");
    assert!(body.len() <= BODY);
    let mut requests = Vec::new();
    for n in 1..=REQUESTS as u64 {
        let mut request = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nTee-Deal: {}\r\nTee-Request: {n}\r\nTee-Sig: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            hex::encode(STREAM),
            "00".repeat(64),
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(&body);
        requests.push((request, Raw::connect(&h).await));
    }
    drop(body);
    let before = Heap::mark();
    let answers: Vec<_> = requests
        .into_iter()
        .map(|(request, mut raw)| {
            tokio::spawn(async move {
                raw.send(&request).await;
                raw.until(b"\r\n\r\n").await
            })
        })
        .collect();
    for answer in answers {
        let answer = answer.await.unwrap();
        assert!(
            answer.starts_with(b"HTTP/1.1 401 "),
            "{}",
            String::from_utf8_lossy(&answer)
        );
    }
    let grown = PEAK.load(Ordering::SeqCst) - before;
    assert!(
        grown <= ((REQUESTS + 1) * BODY) as i64,
        "{grown} bytes held for {REQUESTS} bodies"
    );
}

/// T §10.6, `TEE_Market.md` P9: a body refused for want of buffer room is not
/// held: the receipt-free `503 not_ready` ends its connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn t10_6_a_body_refused_for_want_of_room_ends_its_connection() {
    const BODY: usize = 4 * 1024 * 1024;
    let h = Harness::start(200).await;
    h.miner.status.lock().unwrap()["slots"]["max"] = json!(1);
    h.runtime.refresh().await.unwrap();
    // An announced body that is never sent holds the whole budget.
    let mut held = Raw::connect(&h).await;
    held.send(&request_head(1, BODY)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut refused = Raw::connect(&h).await;
    refused.send(&request_head(2, BODY)).await;
    let answer = refused.until(b"\r\n\r\n").await;
    assert!(answer.starts_with(b"HTTP/1.1 503 "));
    tokio::time::timeout(Duration::from_secs(2), refused.closing())
        .await
        .expect("a refused body's connection ends")
        .unwrap();
    drop(held);
}

/// T §10.6, `TEE_Market.md` P10: the key index that admission parses a body
/// with is reserved in the buffer budget that holds the body. A body of many
/// small members whose index finds no room gets the receipt-free
/// `503 not_ready` before admission, and the seller program holds no more
/// than that budget for it.
#[test]
fn t10_6_a_many_key_body_beyond_the_buffer_budget_gets_a_503_within_it() {
    let _measure = MEASURE.lock().unwrap_or_else(|e| e.into_inner());
    MEASURED.with(|m| m.set(true));
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .enable_all()
        .on_thread_start(|| MEASURED.with(|m| m.set(true)))
        .build()
        .unwrap()
        .block_on(many_key_body());
}
async fn many_key_body() {
    const BUDGET: usize = 4 * 1024 * 1024;
    let h = Harness::start(200).await;
    h.miner.status.lock().unwrap()["slots"]["max"] = json!(1);
    h.runtime.refresh().await.unwrap();
    let mut body = format!(r#"{{"model":"{MODEL}","stream":true"#).into_bytes();
    let mut key = 0u64;
    while body.len() < 3 * 1024 * 1024 {
        body.extend_from_slice(format!(r#","a{key}":0"#).as_bytes());
        key += 1;
    }
    body.push(b'}');
    let mut request = request_head(1, body.len());
    request.extend_from_slice(&body);
    drop(body);
    let mut raw = Raw::connect(&h).await;
    let before = Heap::mark();
    raw.send(&request).await;
    let answer = raw.until(b"\r\n\r\n").await;
    assert!(
        answer.starts_with(b"HTTP/1.1 503 "),
        "{}",
        String::from_utf8_lossy(&answer)
    );
    let grown = PEAK.load(Ordering::SeqCst) - before;
    assert!(
        grown <= (BUDGET + BUDGET / 4) as i64,
        "{grown} bytes held for a {key}-key body"
    );
}

/// T §10.6: buyer connections are held within the measured simultaneous
/// connection budget of `slots.connections`. A connection beyond it is
/// closed before any of its bytes is read, and one is accepted again once a
/// held connection closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn t10_6_buyer_connections_beyond_the_connection_budget_are_closed() {
    use tokio::io::AsyncReadExt;
    let h = Harness::start(200).await;
    h.miner.status.lock().unwrap()["slots"]["connections"] = json!(1);
    h.runtime.refresh().await.unwrap();
    let held = Raw::connect(&h).await;
    let mut beyond = tokio::net::TcpStream::connect(h.address).await.unwrap();
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), beyond.read(&mut byte))
        .await
        .expect("a connection beyond the budget is closed");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    drop(held);
    // Once the seller program sees the held connection close, a new one is
    // served; until then a new one is closed unread like the one above.
    let mut raw = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(raw) = Raw::try_connect(&h).await {
                return raw;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("a connection is accepted again once the held one closed");
    raw.send(&raw_request(1, "")).await;
    let served = raw.until(b"\r\n\r\n").await;
    assert!(
        served.starts_with(b"HTTP/1.1 200 "),
        "{}",
        String::from_utf8_lossy(&served)
    );
}

fn request_head(n: u64, length: usize) -> Vec<u8> {
    format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nTee-Deal: {}\r\nTee-Request: {n}\r\nTee-Sig: {}\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n",
        hex::encode(STREAM),
        signature(STREAM),
    )
    .into_bytes()
}

/// T §10.6 and §18.8, `TEE_Market.md` P9 and P10: the seller program holds
/// buyer request bodies only within its aggregate budget, one 4 MiB body
/// bound for each request of the miner's C_local (`slots.max`). A body that
/// does not fit gets the receipt-free `503 not_ready` before it is read and
/// before admission; the admitted request keeps running, and once a held body
/// is gone a large legal request is served again.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn t18_8_large_bodies_beyond_the_aggregate_budget_get_a_receipt_free_503() {
    const BODY: usize = 4 * 1024 * 1024;
    let h = Harness::start(200).await;
    h.miner.status.lock().unwrap()["slots"]["max"] = json!(2);
    h.runtime.refresh().await.unwrap();
    // Existing work: request 1 is admitted and waits for the miner's head.
    h.miner.hold_head.store(true, Ordering::SeqCst);
    let mut existing = Raw::connect(&h).await;
    existing.send(&raw_request(1, "")).await;
    reached("request 1 at the miner", || {
        h.miner.infers.lock().unwrap().len() == 1
    })
    .await;
    // Seventeen 4 MiB bodies announced at once: the 8 MiB budget, less the
    // running request's body, holds one of them.
    let mut waiting = Vec::new();
    for n in 2..=18 {
        let mut raw = Raw::connect(&h).await;
        waiting.push(tokio::spawn(async move {
            raw.send(&request_head(n, BODY)).await;
            let mut head = Vec::new();
            let answered = tokio::time::timeout(Duration::from_secs(5), async {
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let mut chunk = [0u8; 4096];
                    match raw.stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => head.extend_from_slice(&chunk[..read]),
                    }
                }
            })
            .await
            .is_ok();
            (answered.then_some(head), raw)
        }));
    }
    let mut refused = 0;
    let mut held = Vec::new();
    for task in waiting {
        let (head, raw) = task.await.unwrap();
        match head {
            Some(head) => {
                assert!(
                    head.starts_with(b"HTTP/1.1 503 "),
                    "{}",
                    String::from_utf8_lossy(&head)
                );
                assert!(String::from_utf8_lossy(&head).contains("not_ready"));
                refused += 1;
            }
            None => held.push(raw),
        }
    }
    assert_eq!((refused, held.len()), (16, 1));
    assert_eq!(
        h.miner.infers.lock().unwrap().len(),
        1,
        "no refused body was admitted"
    );
    // The running request is not lost.
    h.miner.hold_head.store(false, Ordering::SeqCst);
    h.miner.release.notify_one();
    existing.until(b"first").await;
    existing.finish_stream(&h).await;
    assert_eq!(invoices(&h, 1).await, vec![1]);
    // The announced body that was never sent ends with its connection; its
    // reservation goes with it, and a large legal request is served.
    drop(held);
    let text = "x".repeat(BODY - 200);
    let body = serde_json::to_vec(
        &json!({"model":MODEL,"messages":[{"role":"user","content":text}],"stream":true}),
    )
    .unwrap();
    assert!(body.len() <= BODY);
    let mut large = Raw::connect(&h).await;
    let mut request = request_head(2, body.len());
    request.extend_from_slice(&body);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            large.send(&request).await;
            let mut head = [0u8; 12];
            large.stream.read_exact(&mut head).await.unwrap();
            if &head == b"HTTP/1.1 200" {
                return;
            }
            // The held body's end may not have released its reservation yet.
            assert_eq!(&head, b"HTTP/1.1 503");
            large = Raw::connect(&h).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a large legal request is served");
    large.until(b"first").await;
    assert_eq!(*h.miner.infers.lock().unwrap(), vec![1, 2]);
}

/// Market P9 (a request head ends within 30 s of its first byte) and test specification line
/// 268: the one deal lookup of a request for a deal whose handover the seller program has not
/// seen stays inside the original request-head bound. A lookup still unanswered at that bound
/// gives 503 not_ready, and the request reaches no miner.
#[tokio::test]
async fn p9_the_deal_lookup_of_a_request_stays_inside_the_request_head_bound() {
    let h = Harness::start(200).await;
    h.node.hold_lookup.store(true, Ordering::SeqCst);
    let unseen = [0x5a; 64];
    let request = h
        .client
        .post(format!("https://{}/v1/chat/completions", h.address))
        .header("Tee-Deal", hex::encode(unseen))
        .header("Tee-Request", "1")
        .header("Tee-Sig", signature(unseen))
        .json(&json!({"model":MODEL,"messages":[],"stream":true}))
        .send();
    let answer = tokio::spawn(request);
    reached("the request looks its deal up", || {
        h.node.lookups.load(Ordering::SeqCst) == 1
    })
    .await;
    tokio::time::pause();
    let held = tokio::time::Instant::now();
    let response = answer.await.unwrap().unwrap();
    let waited = held.elapsed();
    tokio::time::resume();
    assert_eq!(response.status(), 503);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"]["code"], "not_ready");
    assert!(
        // The runtime's timer rounds a deadline up to its next millisecond.
        waited > Duration::from_secs(29) && waited <= Duration::from_millis(30_001),
        "the lookup ends at the request-head bound, not later: {waited:?}"
    );
    assert_eq!(h.node.lookups.load(Ordering::SeqCst), 1);
    assert!(h.miner.infers.lock().unwrap().is_empty());
}
