//! Production-runtime bounds isolated with a test-only, controlled Unix miner.
//! The real-miner/HTTPS-provider path is independently exercised in tee-miner.
#[path = "support/silent_link.rs"]
mod silent_link;
#[path = "runtime_bounds/strangers.rs"]
mod strangers;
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
        atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use support::*;
use tee_seller::{
    network::NetworkChain, Chain, ChainUpdate, Event, Fees, Identities, Runtime, Seller,
    TlsIdentity, WalletCall,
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
    hold_view: AtomicBool,
    fail_view: AtomicBool,
    release_view: Notify,
    view_started: Notify,
    /// 3.1: the next read of the event view, or of a deal's account, is one through this link, whose
    /// first request is never answered.
    silent_view: Mutex<Option<NetworkChain>>,
    silent_account: Mutex<Option<NetworkChain>>,
    /// W1: the content that the Wallet itself refuses: the first invoice while it is `Some(None)`.
    refused: Mutex<Option<Option<Value>>>,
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
    async fn wallet_binding(&self, _: [u8; 64]) -> Result<([u8; 32], Option<[u8; 32]>), String> {
        Ok((WALLET, Some(WALLET)))
    }
    fn wallet_public_key(&self, wallet: &[u8]) -> Result<[u8; 32], String> {
        if wallet != b"LOCAL TEST-ONLY WALLET FORMAT" {
            return Err("bad test wallet".into());
        }
        Ok(WALLET)
    }
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        if self.hold_view.load(Ordering::SeqCst) {
            self.view_started.notify_one();
            self.release_view.notified().await;
        }
        if self.fail_view.swap(false, Ordering::SeqCst) {
            return Err("view refused".into());
        }
        let silent = self.silent_view.lock().unwrap().take();
        silent_link::silent_read(silent).await;
        let events = std::mem::take(&mut *self.events.lock().unwrap());
        let events = next_block(events).await;
        self.balances.apply(&events);
        Ok(ChainUpdate {
            events,
            block_time_ms: self.block_time_ms().await?,
        })
    }
    async fn stream_balance(&self, stream: [u8; 64]) -> Option<u128> {
        let silent = self.silent_account.lock().unwrap().take();
        silent_link::silent_read(silent).await;
        self.balances.of(&stream)
    }
    async fn wallet_send(
        &self,
        wallet: &[u8],
        nonce: u64,
        call: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        assert_eq!(wallet, b"LOCAL TEST-ONLY WALLET FORMAT");
        if call.method == "invoice" {
            if let Some(refused) = self.refused.lock().unwrap().as_mut() {
                if *refused.get_or_insert_with(|| call.body.clone()) == call.body {
                    let reason = tee_seller::network::WALLET_REFUSED;
                    return Err(tee_seller::SendError::Refused(reason.into()));
                }
            }
            self.events.lock().unwrap().push(event(
                SELLER_WALLET,
                "tee.wallet.sent",
                json!({"nonce":nonce,"to":hex::encode(call.to),"value":call.value.to_string()}),
            ));
        }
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
    /// The receipts that `DELETE` named.
    deleted: Mutex<Vec<String>>,
    /// The contexts that `DELETE /v1/infer` named; the first one is not answered: with `502`, or
    /// never while `hold_end` is set.
    ended: Mutex<Vec<String>>,
    hold_end: AtomicBool,
    /// While set, the connection of a `POST /v1/infer` breaks without a reply.
    lose_reply: AtomicBool,
    /// The `POST /v1/infer` calls that came. While `hold_registration` is set, each waits for
    /// `register` before the miner knows its request.
    came: AtomicUsize,
    hold_registration: AtomicBool,
    register: Notify,
    /// Request numbers of the `POST /v1/infer` calls, in order.
    infers: Mutex<Vec<u64>>,
    /// The deal of the last of them.
    deal: Mutex<[u8; 64]>,
    /// While set, the answer to `POST /v1/infer` or to the receipt request
    /// waits for `release`.
    hold_head: AtomicBool,
    hold_receipt: AtomicBool,
    release: Notify,
    /// Spaces appended to the receipt.
    receipt_pad: AtomicUsize,
    /// The status of the certificate of the receipt.
    outcome: AtomicU8,
}
async fn infer(
    State(state): State<Arc<MinerDouble>>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Response<Body> {
    let query = query.unwrap();
    let named =
        |stream, n: &u64| query.contains(&format!("context={}", hex::encode(context(stream, *n))));
    let (deal, n) = [STREAM, other_deal()]
        .into_iter()
        .find_map(|deal| Some((deal, (1..=8).find(|n| named(deal, n))?)))
        .unwrap();
    *state.deal.lock().unwrap() = deal;
    state.came.fetch_add(1, Ordering::SeqCst);
    if state.hold_registration.load(Ordering::SeqCst) {
        state.register.notified().await;
    }
    state.infers.lock().unwrap().push(n);
    let lost = state.lose_reply.load(Ordering::SeqCst);
    assert!(!lost, "local test-only lost reply");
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
/// T §10.6: ends the running request of a context; one that the miner does not know is no error.
async fn end_infer(
    State(state): State<Arc<MinerDouble>>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> (http::StatusCode, Json<Value>) {
    let first = {
        let mut ended = state.ended.lock().unwrap();
        ended.push(query.unwrap());
        ended.len() == 1
    };
    if first && state.hold_end.load(Ordering::SeqCst) {
        std::future::pending::<()>().await;
    }
    if first {
        return (http::StatusCode::BAD_GATEWAY, Json(json!({})));
    }
    if !state.infers.lock().unwrap().is_empty() {
        state.sender.lock().unwrap().take();
        state.release.notify_one();
    }
    (http::StatusCode::OK, Json(json!({})))
}
async fn get_receipt(State(state): State<Arc<MinerDouble>>) -> Response<Body> {
    state.receipt_reads.fetch_add(1, Ordering::SeqCst);
    if state.hold_receipt.load(Ordering::SeqCst) {
        state.release.notified().await;
    }
    let n = *state.infers.lock().unwrap().last().unwrap();
    let deal = *state.deal.lock().unwrap();
    let mut body = serde_json::to_vec(&envelope(
        json!({"v":1,"type":"receipt","signer":hex::encode(miner_key()),
        "request_id":hex::encode([0x71;16]),"tool":"seller","context":hex::encode(context(deal,n)),
        "profile":PROVIDER,"model":MODEL,"model_reported":"provider/model","upstream_id":"fixture",
        "http_status":200,"stream":true,"complete":true,"ended_by_seller":false,"certified":true,
        "input_tokens":10,"cached_tokens":0,"output_tokens":5,"usage":null,"provenance":null,
        "request_sha256":hex::encode([0;32]),"response_sha256":hex::encode([0;32]),
        "started_at":now()*1000,"first_token_at":now()*1000,"finished_at":now()*1000,
        "certificate":certificate(deal,n,state.outcome.load(Ordering::SeqCst))}),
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
        chain_order: String::new(),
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
    /// The terms of the deal of `STREAM`.
    deal: Value,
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
        Self::funded(reply_status, 1000).await
    }

    async fn funded(reply_status: u16, amount: u64) -> Self {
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
            deleted: Mutex::default(),
            ended: Mutex::default(),
            hold_end: AtomicBool::new(false),
            lose_reply: AtomicBool::new(false),
            came: AtomicUsize::new(0),
            hold_registration: AtomicBool::new(false),
            register: Notify::new(),
            infers: Mutex::new(Vec::new()),
            deal: Mutex::new(STREAM),
            hold_head: AtomicBool::new(false),
            hold_receipt: AtomicBool::new(false),
            release: Notify::new(),
            receipt_pad: AtomicUsize::new(0),
            outcome: AtomicU8::new(1),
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
                        .body(Body::from(
                            [&WALLET[..], b"LOCAL TEST-ONLY WALLET FORMAT"].concat(),
                        ))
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
            .route("/v1/invoice", post(invoice_signer))
            .route("/v1/infer", post(infer).delete(end_infer))
            .route(
                "/v1/receipts/{id}",
                get(get_receipt).delete(
                    |State(s): State<Arc<MinerDouble>>,
                     axum::extract::Path(id): axum::extract::Path<String>| async move {
                        s.deleted.lock().unwrap().push(id);
                        Json(json!({}))
                    },
                ),
            )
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
            event(PARAMETERS, "tee.params.market", {let mut period=market();period["invoice_s"]=json!(1);json!({"market":period})}),
            event(SELLER_WALLET, "tee.registration_v2", reg),
            event(
                BOOK,
                "tee.book.created",
                json!({"model_hash":hex::encode(Sha256::digest(MODEL.as_bytes())),"flags":0,"model_name":MODEL}),
            ),
            event(BOOK, "tee.stream.deployed", pack(&deal)),
            event(BOOK, "tee.stream.rates", rates(&deal)),
            event(STREAM, "tee.stream.funded", json!({"amount":amount})),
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
            .use_preconfigured_tls(buyer_tls(&cert))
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
            deal,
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

/// Longer than any time limit that a program could mean.
const LONG: Duration = Duration::from_secs(30 * 86_400);

async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

/// Lets `LONG` pass on the runtime's clock: whatever a limit ended would be ended after it.
async fn long_after() {
    tokio::time::pause();
    settle().await;
    tokio::time::advance(LONG).await;
    settle().await;
    tokio::time::resume();
}

/// S5: the event view shows the deal closing.
fn closing(h: &Harness) {
    let asked = json!({"requested_at":now()});
    let event = event(STREAM, "tee.stream.closing", asked);
    h.node.events.lock().unwrap().push(event);
}
/// S5: the event view shows the end of the deal.
fn ended(h: &Harness) {
    let deal = json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET),
        "handover":true});
    let event = event(BOOK, "tee.stream.ended", deal);
    h.node.events.lock().unwrap().push(event);
}

/// M P9: a silent provider and a late fragment do not end an answer; the miner does.
#[tokio::test]
async fn p9_an_answer_goes_on_until_the_miner_ends_it() {
    let h = Harness::start(200).await;
    let mut raw = Raw::connect(&h).await;
    raw.send(&raw_request(1, "")).await;
    raw.until(b"first").await;
    for _ in 0..3 {
        long_after().await;
        h.fragment().await;
        raw.until(b"next").await;
    }
    raw.finish_stream(&h).await;
    assert_eq!(invoices(&h, 1).await, vec![1]);
}

/// M P9: a miner answer that breaks off breaks the buyer's answer at once.
#[tokio::test]
async fn p9_an_answer_that_the_miner_breaks_off_ends() {
    let h = Harness::start(200).await;
    let mut raw = Raw::connect(&h).await;
    raw.send(&raw_request(1, "")).await;
    raw.until(b"first").await;
    let sender = h.miner.sender.lock().unwrap().take().unwrap();
    sender
        .send(Err(std::io::Error::other("LOCAL TEST-ONLY break")))
        .await
        .unwrap();
    ends(raw.closing(), "a broken answer ends its connection").await;
}

/// M P9, P10, T §10.7: an answer goes on when its deal ends, and the buyer gets it to its end. Its
/// receipt is then deleted, and no invoice goes out.
#[tokio::test]
async fn p9_an_answer_outlives_its_deal_and_is_not_invoiced() {
    let h = Harness::start(200).await;
    let mut raw = Raw::connect(&h).await;
    raw.send(&raw_request(1, "")).await;
    raw.until(b"first").await;
    closing(&h);
    ended(&h);
    view_reads(&h).await;
    h.fragment().await;
    raw.until(b"next").await;
    raw.finish_stream(&h).await;
    reached("the receipt is deleted", || {
        *h.miner.deleted.lock().unwrap() == [hex::encode([0x71; 16])]
    })
    .await;
    assert!(h.miner.ended.lock().unwrap().is_empty());
    let calls = h.node.calls.lock().unwrap();
    assert!(calls.iter().all(|c| c.method != "invoice"));
}

/// Waits in real time for the seller's close; this only absorbs I/O delay.
async fn ends(connection: JoinHandle<()>, what: &str) {
    tokio::time::timeout(Duration::from_secs(5), connection)
        .await
        .expect(what)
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

/// Waits until the event view has read the chain anew.
async fn view_reads(h: &Harness) {
    let reads = h.node.block_reads.load(Ordering::SeqCst);
    reached("the view reads the chain", || {
        h.node.block_reads.load(Ordering::SeqCst) > reads + 3
    })
    .await;
}

/// M P9, S5: an answer is never cut because its deal closes: however late it ends, the seller asks
/// the miner to end nothing and invoices it.
#[tokio::test]
async fn p9_an_answer_of_a_closing_deal_runs_to_its_end_and_is_invoiced() {
    let h = Harness::start(200).await;
    let mut raw = Raw::connect(&h).await;
    raw.send(&raw_request(1, "")).await;
    raw.until(b"first").await;
    closing(&h);
    h.node.skew.store(5000, Ordering::SeqCst);
    view_reads(&h).await;
    h.fragment().await;
    raw.until(b"next").await;
    raw.finish_stream(&h).await;
    assert_eq!(invoices(&h, 1).await, vec![1]);
    assert!(h.miner.ended.lock().unwrap().is_empty());
}

/// A request that has come to the miner, which does not know it before `register`.
async fn unregistered(h: &Harness) -> Raw {
    h.miner.hold_head.store(true, Ordering::SeqCst);
    h.miner.hold_registration.store(true, Ordering::SeqCst);
    let mut raw = Raw::connect(h).await;
    raw.send(&raw_request(1, "")).await;
    reached("the request reaches the miner", || {
        h.miner.came.load(Ordering::SeqCst) == 1
    })
    .await;
    raw
}

/// M P9, P10: a deal closes, and its buyer left a request that the miner has not answered. The
/// request runs on, and its answer is invoiced.
#[tokio::test]
async fn p10_a_request_that_its_buyer_left_runs_on_in_a_closing_deal() {
    let h = Harness::start(200).await;
    drop(unregistered(&h).await);
    closing(&h);
    view_reads(&h).await;
    h.miner.register.notify_one();
    h.miner.release.notify_one();
    reached("the miner answers", || {
        h.miner.sender.lock().unwrap().is_some()
    })
    .await;
    view_reads(&h).await;
    assert!(h.miner.ended.lock().unwrap().is_empty());
    drop(h.miner.sender.lock().unwrap().take());
    assert_eq!(invoices(&h, 1).await, vec![1]);
}

/// M P10, T §10.6: a reply is lost, so the miner is asked to end the request. An end without any
/// answer, or with a failure, is asked again at the next read of the event view.
#[tokio::test]
async fn p10_an_end_that_is_not_confirmed_is_asked_again() {
    for unanswered in [false, true] {
        let h = Harness::start(200).await;
        h.miner.hold_end.store(unanswered, Ordering::SeqCst);
        h.miner.lose_reply.store(true, Ordering::SeqCst);
        assert_eq!(h.request().await.status(), 503);
        reached("the end is asked again", || {
            h.miner.ended.lock().unwrap().len() >= 2
        })
        .await;
    }
}

/// M P9: one read of the event view, as after an outage, shows the deal already over before the
/// miner knows the request. The buyer still gets the whole answer.
#[tokio::test]
async fn p9_a_request_without_an_answer_yet_outlives_its_deal() {
    let h = Harness::start(200).await;
    let mut raw = unregistered(&h).await;
    closing(&h);
    ended(&h);
    view_reads(&h).await;
    h.miner.register.notify_one();
    h.miner.release.notify_one();
    raw.until(b"first").await;
    raw.finish_stream(&h).await;
    assert!(h.miner.ended.lock().unwrap().is_empty());
}

/// P11, T §10.6: the seller program waits for the miner's answer with no bound of its own.
#[tokio::test]
async fn p11_a_late_miner_head_is_still_invoiced() {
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
    long_after().await;
    h.miner.release.notify_one();
    reached("the miner answers", || {
        h.miner.sender.lock().unwrap().is_some()
    })
    .await;
    drop(h.miner.sender.lock().unwrap().take());
    assert_eq!(invoices(&h, 1).await, vec![1]);
}

/// P11, T §10.7: a receipt request waits for the end of its request with no bound of its own.
#[tokio::test]
async fn p11_a_late_receipt_is_still_invoiced() {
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
    long_after().await;
    h.miner.release.notify_one();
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

/// P12: a refusal, like an invoice, goes out after the whole answer and never inside it.
#[tokio::test]
async fn p12_a_refusal_is_after_the_answer_too() {
    let h = Harness::start(200).await;
    h.miner.outcome.store(3, Ordering::SeqCst);
    let mut body = h.request().await.bytes_stream();
    body.next().await.unwrap().unwrap();
    let settled = || {
        let calls = h.node.calls.lock().unwrap();
        let of = calls.iter().map(|call| {
            if is_refusal_list(call) {
                "refusal_list".to_owned()
            } else {
                call.method.clone()
            }
        });
        of.filter(|method| matches!(method.as_str(), "invoice" | "refusal_list" | "refusal"))
            .collect::<Vec<_>>()
    };
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
    assert_eq!(h.miner.receipt_reads.load(Ordering::SeqCst), 0);
    assert!(settled().is_empty());
    drop(h.miner.sender.lock().unwrap().take());
    while let Some(chunk) = body.next().await {
        chunk.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while settled().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(settled(), ["refusal_list"]);
}

/// M P12: a buyer who does not read his answer delays its invoice only until the event view shows
/// the deal closing, however long that takes; he still gets the whole answer after the deal ended.
#[tokio::test]
async fn p12_the_invoice_of_an_unread_answer_goes_out_when_the_deal_closes() {
    let h = Harness::start(200).await;
    h.miner.status.lock().unwrap()["slots"]["connections"] = json!(1);
    h.runtime.refresh().await.unwrap();
    let mut raw = slow_buyer(&h).await;
    raw.send(&raw_request(1, "")).await;
    raw.until(b"first").await;
    let sender = h.miner.sender.lock().unwrap().take().unwrap();
    // More than the kernels and the seller's write buffer take.
    for _ in 0..3 {
        sender
            .send(Ok(Bytes::from(vec![b'x'; 1024 * 1024])))
            .await
            .unwrap();
    }
    drop(sender);
    long_after().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let invoiced = || {
        h.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.method == "invoice")
    };
    assert!(!invoiced(), "the answer is not delivered yet");
    closing(&h);
    assert_eq!(invoices(&h, 1).await, vec![1]);
    // The deal still lasts, so its connection keeps the only place.
    let beyond = Raw::try_connect(&h).await;
    assert!(beyond.is_none(), "a new connection takes no place in use");
    ended(&h);
    h.runtime.refresh().await.unwrap();
    // Let the connection observe the end of the deal before the buyer starts reading.
    // A manual refresh alone does not wake the connection's view reader.
    view_reads(&h).await;
    let mut chunk = vec![0; 65_536];
    while !raw.read.ends_with(b"\r\n0\r\n\r\n") {
        let read = raw.stream.read(&mut chunk).await.unwrap();
        assert!(read > 0, "the end of the deal cuts an unread answer");
        raw.read.extend_from_slice(&chunk[..read]);
    }
    assert!(raw.read.len() > 3 * 1024 * 1024);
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
                if h.node.calls.lock().unwrap().iter().any(is_refusal_list) {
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
        Self::with(buyer_tls(&h.cert), tcp).await
    }
    async fn with(tls: rustls::ClientConfig, tcp: tokio::net::TcpStream) -> Option<Self> {
        // Each send reaches the seller at once, not after the ACK of the previous one, which
        // would take real time that a paused clock does not show.
        tcp.set_nodelay(true).unwrap();
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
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
        tokio::time::timeout(Duration::from_secs(5), self.read_until(needle))
            .await
            .expect("seller response in time")
    }
    /// The same without a time limit, for a test that measures something else.
    async fn read_until(&mut self, needle: &[u8]) -> Vec<u8> {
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
                .flat_map(|c| {
                    use tee_market_api::{Decode, InvoiceList};
                    let list = InvoiceList::from_bytes(
                        &hex::decode(c.body["list"].as_str().unwrap()).unwrap(),
                    )
                    .unwrap();
                    list.rows.into_iter().map(|row| row.n)
                })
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

/// W1, P19: a bill that the Wallet itself refused holds up nothing: the seller serves and bills on.
#[tokio::test]
async fn w1_a_seller_with_one_refused_bill_serves_and_bills_on() {
    let h = Harness::start(200).await;
    *h.node.refused.lock().unwrap() = Some(None);
    let mut raw = Raw::connect(&h).await;
    served(&h, &mut raw, 1, "").await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while h.node.refused.lock().unwrap().as_ref().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the first bill");
    for n in [2, 3] {
        assert!(served(&h, &mut raw, n, "")
            .await
            .starts_with(b"HTTP/1.1 200 OK\r\n"));
        while !invoices(&h, 1).await.contains(&n) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    assert!(h.runtime.refresh().await.is_ok());
}

/// M P9: a connection has no time limit, neither a fresh one nor one kept after an answer.
#[tokio::test]
async fn p9_a_kept_connection_is_served_however_late_its_request_comes() {
    let h = Harness::start(200).await;
    let mut kept = Raw::connect(&h).await;
    served(&h, &mut kept, 1, "").await;
    let mut fresh = Raw::connect(&h).await;
    long_after().await;
    served(&h, &mut kept, 2, "").await;
    served(&h, &mut fresh, 3, "").await;
    assert_eq!(*h.miner.infers.lock().unwrap(), vec![1, 2, 3]);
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
    let end = raw.finish_stream(&h).await;
    assert!(!end.windows(8).any(|w| w == b"HTTP/1.1"));
    let second = raw.until(b"first").await;
    assert!(second.starts_with(b"HTTP/1.1 200 "));
    raw.finish_stream(&h).await;
    assert_eq!(*h.miner.infers.lock().unwrap(), vec![1, 2]);
    let mut numbers = invoices(&h, 2).await;
    numbers.sort();
    assert_eq!(numbers, vec![1, 2]);
}

#[tokio::test]
async fn p9_a_late_head_and_body_are_served_and_a_body_beyond_its_size_is_not() {
    let h = Harness::start(200).await;
    let mut raw = Raw::connect(&h).await;
    served(&h, &mut raw, 1, "").await;
    // A head and a body that come in parts, long after each other.
    let request = raw_request(2, "");
    let body = request.len() - 1;
    for part in [&request[..1], &request[1..10], &request[10..body]] {
        raw.send(part).await;
        long_after().await;
    }
    raw.send(&request[body..]).await;
    raw.until(b"first").await;
    raw.finish_stream(&h).await;
    // The body size bound on the second request; it ends the connection.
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

/// A buyer connection that takes few unread bytes.
async fn slow_buyer(h: &Harness) -> Raw {
    // A small receive buffer and a network segment size keep the kernels from
    // absorbing the answer, as on a slow network link.
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    socket.set_recv_buffer_size(16 * 1024).unwrap();
    socket.set_tcp_mss(1460).unwrap();
    socket.set_nonblocking(true).unwrap();
    let socket = tokio::net::TcpSocket::from_std_stream(socket.into());
    Raw::over(h, socket.connect(h.address).await.unwrap()).await
}

#[tokio::test]
async fn p9_a_slowly_read_answer_is_delivered_whole() {
    let h = Harness::start(200).await;
    let mut raw = slow_buyer(&h).await;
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

/// P9: the end of the deal cuts no answer that the miner has ended and the buyer still reads.
#[tokio::test]
async fn p9_an_answer_still_read_after_its_deal_is_delivered_whole() {
    let h = Harness::start(200).await;
    let mut raw = slow_buyer(&h).await;
    raw.send(&raw_request(1, "")).await;
    raw.until(b"first").await;
    ended(&h);
    view_reads(&h).await;
    let sender = h.miner.sender.lock().unwrap().take().unwrap();
    for _ in 0..3 {
        sender
            .send(Ok(Bytes::from(vec![b'x'; 1024 * 1024])))
            .await
            .unwrap();
    }
    drop(sender);
    let mut read = std::mem::take(&mut raw.read);
    let mut chunk = [0u8; 4096];
    while !read.ends_with(b"\r\n0\r\n\r\n") {
        tokio::time::sleep(Duration::from_millis(5)).await;
        match raw.stream.read(&mut chunk).await {
            Ok(length) if length > 0 => read.extend_from_slice(&chunk[..length]),
            _ => break,
        }
    }
    assert_eq!(read.iter().filter(|byte| **byte == b'x').count(), 3 << 20);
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
                raw.read_until(b"\r\n\r\n").await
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
    // An announced body that still comes holds the whole budget.
    let mut held = Raw::connect(&h).await;
    held.send(&request_head(1, BODY)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut refused = Raw::connect(&h).await;
    held.send(b"{").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    refused.send(&request_head(2, BODY)).await;
    let answer = refused.until(b"\r\n\r\n").await;
    assert!(answer.starts_with(b"HTTP/1.1 503 "));
    refused.until(br#""not_ready""#).await;
    tokio::time::timeout(Duration::from_secs(2), refused.closing())
        .await
        .expect("a refused body's connection ends")
        .unwrap();
    // The body that comes was kept: its rest completes the request.
    held.send(&padded_body(BODY)[1..]).await;
    held.until(b"first").await;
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

/// T §10.6, M P9: buyer connections are held within the measured budget of
/// `slots.connections`. Only the longest silent connection without a
/// purchase gives way. Otherwise the new connection closes unread.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn t10_6_a_new_connection_beyond_the_budget_takes_the_place_of_one_without_a_request() {
    let h = Harness::start(200).await;
    h.miner.status.lock().unwrap()["slots"]["connections"] = json!(3);
    h.runtime.refresh().await.unwrap();
    let mut carried = Raw::connect(&h).await;
    served(&h, &mut carried, 1, "").await;
    // No byte comes from it, not even of a TLS handshake.
    let mut silent = tokio::net::TcpStream::connect(h.address).await.unwrap();
    let mut talking = Raw::connect(&h).await;
    // Two connections never carried a request; the longer silent one goes.
    let mut fourth = Raw::connect(&h).await;
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), silent.read(&mut byte)).await;
    assert!(matches!(read, Ok(Ok(0) | Err(_))), "{read:?}");
    // The older one speaks last. Each time the seller program has read the
    // bytes: the end of a handshake reaches it after the client is connected.
    unfinished(&mut fourth).await;
    unfinished(&mut talking).await;
    let mut fifth = Raw::connect(&h).await;
    let read = tokio::time::timeout(Duration::from_secs(5), fourth.stream.read(&mut byte)).await;
    assert!(matches!(read, Ok(Ok(0) | Err(_))), "{read:?}");
    // Only the connections without a purchase can give way.
    let mut sixth = Raw::connect(&h).await;
    ends(talking.closing(), "the talking connection gives way").await;
    // Two answers are running. The third connection is silent between
    // requests of its open deal and must keep its place too.
    let mut running = Vec::new();
    for (n, raw) in (2..).zip([&mut fifth, &mut sixth]) {
        raw.send(&raw_request(n, "")).await;
        raw.until(b"first").await;
        running.push(h.miner.sender.lock().unwrap().take());
    }
    let mut beyond = tokio::net::TcpStream::connect(h.address).await.unwrap();
    let read = tokio::time::timeout(Duration::from_secs(5), beyond.read(&mut byte))
        .await
        .expect("a connection beyond the budget is closed");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    // The held ones are still served.
    for (raw, sender) in [fifth, sixth].iter_mut().zip(running) {
        *h.miner.sender.lock().unwrap() = sender;
        h.fragment().await;
        raw.until(b"next").await;
    }
    served(&h, &mut carried, 4, "").await;
}

/// M P9: the bytes of a TLS handshake count: a connection that has just sent
/// one of them stays, and the one silent for longer gives way.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn p9_a_connection_in_its_handshake_is_not_silent() {
    let h = Harness::start(200).await;
    h.miner.status.lock().unwrap()["slots"]["connections"] = json!(2);
    h.runtime.refresh().await.unwrap();
    let mut shaking = tokio::net::TcpStream::connect(h.address).await.unwrap();
    let mut silent = Raw::connect(&h).await;
    unfinished(&mut silent).await;
    let name = "localhost".try_into().unwrap();
    let mut client = rustls::ClientConnection::new(Arc::new(buyer_tls(&h.cert)), name).unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    shaking.write_all(&hello).await.unwrap();
    // The answer shows that the seller program has read the ClientHello.
    shaking.read_exact(&mut [0u8; 1]).await.unwrap();
    let _new = Raw::connect(&h).await;
    ends(silent.closing(), "the longer silent connection gives way").await;
}

/// Sends a request without its body and returns once the seller program has
/// read these bytes: it asks for the body, which does not come.
async fn unfinished(raw: &mut Raw) {
    raw.send(
        b"POST / HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n",
    )
    .await;
    raw.until(b"HTTP/1.1 100 Continue\r\n\r\n").await;
}

/// A legal request body of `length` bytes, its end filled with spaces.
fn padded_body(length: usize) -> Vec<u8> {
    let mut body = serde_json::to_vec(&json!({"model":MODEL,"messages":[],"stream":true})).unwrap();
    body.resize(length, b' ');
    body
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
/// bound for each request of the miner's C_local (`slots.max`). An announced
/// body that does not come gives its room to the next one; the admitted
/// request keeps running, and a large legal request is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn t18_8_announced_bodies_that_do_not_come_hold_no_room() {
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
    // Seventeen 4 MiB bodies announced one after the other and never sent: the
    // 8 MiB budget, less the running request's body, holds one of them.
    let mut waiting = Vec::new();
    for n in (2..=18).rev() {
        let mut raw = Raw::connect(&h).await;
        raw.send(&request_head(n, BODY)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        waiting.push(raw);
    }
    let mut held = waiting.pop().unwrap();
    for silent in waiting {
        ends(silent.closing(), "a silent body gives way").await;
    }
    assert_eq!(
        h.miner.infers.lock().unwrap().len(),
        1,
        "no announced body was admitted"
    );
    // The running request is not lost.
    h.miner.hold_head.store(false, Ordering::SeqCst);
    h.miner.release.notify_one();
    existing.until(b"first").await;
    existing.finish_stream(&h).await;
    assert_eq!(invoices(&h, 1).await, vec![1]);
    // The last announced body was kept: once it comes, its request is served.
    held.send(&padded_body(BODY)).await;
    held.until(b"first").await;
    held.finish_stream(&h).await;
    assert_eq!(invoices(&h, 2).await, vec![1, 2]);
    // Two announced bodies take the whole budget; the one silent for longer
    // gives its room to a large legal request.
    let mut longer = Raw::connect(&h).await;
    longer.send(&request_head(3, BODY)).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut second = Raw::connect(&h).await;
    second.send(&request_head(4, BODY)).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let text = "x".repeat(BODY - 200);
    let body = serde_json::to_vec(
        &json!({"model":MODEL,"messages":[{"role":"user","content":text}],"stream":true}),
    )
    .unwrap();
    assert!(body.len() <= BODY);
    let mut large = Raw::connect(&h).await;
    let mut request = request_head(5, body.len());
    request.extend_from_slice(&body);
    large.send(&request).await;
    large.until(b"first").await;
    ends(longer.closing(), "the longer silent body gives way").await;
    large.finish_stream(&h).await;
    assert_eq!(invoices(&h, 3).await, vec![1, 2, 5]);
    // The other one was kept.
    second.send(&padded_body(BODY)).await;
    second.until(b"first").await;
    assert_eq!(*h.miner.infers.lock().unwrap(), vec![1, 2, 5, 4]);
}

/// A second deal, of another buyer connection.
fn other_deal() -> [u8; 64] {
    stream_address(BOOK, 0x2f)
}

/// T §10.6, "Actual CVM capacity": "A slow buyer [...] must not exhaust the guest or starve
/// unrelated streams, settlement or chain observation": while a buyer reads nothing of a long
/// answer, the seller reads the next block, which brings another deal, serves that deal's answer
/// whole and invoices it; the slow answer goes on afterwards.
#[tokio::test]
async fn t10_6_a_buyer_that_does_not_read_starves_no_other_deal() {
    let h = Harness::start(200).await;
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    socket.set_recv_buffer_size(16 * 1024).unwrap();
    socket.set_nonblocking(true).unwrap();
    let socket = tokio::net::TcpSocket::from_std_stream(socket.into());
    let mut slow = Raw::over(&h, socket.connect(h.address).await.unwrap()).await;
    slow.send(&raw_request(1, "")).await;
    slow.until(b"first").await;
    let sender = h.miner.sender.lock().unwrap().take().unwrap();
    // 3 MiB, below the 4 MiB that the seller holds for one buyer.
    let fragment = Bytes::from(format!(
        "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{}\"}}}}]}}\n\n",
        "x".repeat(16 * 1024)
    ));
    for _ in 0..192 {
        sender.send(Ok(fragment.clone())).await.unwrap();
    }

    let mut deal = h.deal.clone();
    deal["stream"] = json!(hex::encode(other_deal()));
    h.node.events.lock().unwrap().extend([
        event(BOOK, "tee.stream.deployed", pack(&deal)),
        event(BOOK, "tee.stream.rates", rates(&deal)),
        event(other_deal(), "tee.stream.funded", json!({"amount":1000})),
        event(other_deal(), "tee.stream.handover", handover()),
    ]);
    let reads = h.node.block_reads.load(Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(5), h.runtime.refresh())
        .await
        .expect("the next block is read")
        .unwrap();
    assert!(h.node.block_reads.load(Ordering::SeqCst) > reads);
    let request = String::from_utf8(raw_request(1, ""))
        .unwrap()
        .replace(&hex::encode(STREAM), &hex::encode(other_deal()))
        .replace(&signature(STREAM), &signature(other_deal()));
    let mut other = Raw::connect(&h).await;
    other.send(request.as_bytes()).await;
    let mut answer = other.until(b"\r\n\r\n").await;
    let head = String::from_utf8_lossy(&answer).into_owned();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    answer.extend(other.finish_stream(&h).await);
    assert!(String::from_utf8_lossy(&answer).contains("first"));
    assert_eq!(invoices(&h, 1).await, [1]);
    let to: Vec<_> = {
        let calls = h.node.calls.lock().unwrap();
        let of = |c: &&WalletCall| c.method == "invoice";
        calls.iter().filter(of).map(|c| c.to).collect()
    };
    assert_eq!(to, [other_deal()]);
    *h.miner.deal.lock().unwrap() = STREAM;
    drop(sender);
    tokio::time::timeout(Duration::from_secs(60), async {
        let (mut read, mut chunk) = (Vec::new(), [0u8; 16 * 1024]);
        while !read.ends_with(b"\r\n0\r\n\r\n") {
            let n = slow.stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "the slow answer broke off");
            read.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .expect("the slow answer ends whole");
    assert_eq!(invoices(&h, 2).await.len(), 2);
}

/// T §10.9: "No new public endpoint": the buyer port takes a probe claim as little as any unknown
/// path, and these are all its paths.
#[tokio::test]
async fn t10_9_the_buyer_port_has_no_path_for_a_probe_claim() {
    let h = Harness::start(200).await;
    let claim = json!({"probe_claim":{"id":9,"provider":PROVIDER,"model":MODEL,
        "total":2,"slots":2}});
    for path in ["/v1/tool/admitted", "/v1/probe", "/v1/unknown"] {
        let url = format!("https://{}{path}", h.address);
        let answer = h.client.post(url).json(&claim).send().await.unwrap();
        assert_eq!(answer.status(), 400, "{path}");
        let body: Value = answer.json().await.unwrap();
        assert_eq!(body["error"]["code"], "malformed", "{path}");
    }
    assert!(h.miner.infers.lock().unwrap().is_empty());
    let source = include_str!("../src/transport.rs");
    let paths = source.split("match parts.uri.path() {").nth(1).unwrap();
    // Every other path is an operation of the deal, and its price list has none of these.
    let paths = paths.split("path => {").next().unwrap();
    let quoted = paths.split('"').skip(1).step_by(2);
    let named: Vec<_> = quoted.filter(|text| text.starts_with('/')).collect();
    assert_eq!(
        named,
        [
            "/v1/chat/completions",
            "/v1/sandbox/qualify",
            "/v1/sandbox/receipt"
        ]
    );
}

#[tokio::test]
async fn p9_malformed_buyer_headers_stop_before_inference() {
    let h = Harness::start(200).await;
    let valid = [
        ("Tee-Deal", hex::encode(STREAM)),
        ("Tee-Request", "1".into()),
        ("Tee-Sig", signature(STREAM)),
    ];
    for (name, value) in &valid {
        let mut variants = vec![vec![], vec![value.clone(), value.clone()]];
        if *name == "Tee-Request" {
            for n in ["+1", "18446744073709551616", "0"] {
                variants.push(vec![n.into()]);
            }
        } else {
            let mut uppercase = value.to_ascii_uppercase();
            if uppercase == *value {
                uppercase.replace_range(..1, "A");
            }
            variants.push(vec![uppercase]);
            variants.push(vec![value[..127].to_owned()]);
        }
        for replacements in variants {
            let mut request = h
                .client
                .post(format!("https://{}/v1/chat/completions", h.address));
            for (field, original) in &valid {
                if field == name {
                    for replacement in &replacements {
                        request = request.header(*field, replacement);
                    }
                } else {
                    request = request.header(*field, original);
                }
            }
            let answer = request
                .json(&json!({"model":MODEL,"messages":[],"stream":true}))
                .send()
                .await
                .unwrap();
            // P10 rejects a decimal zero at admission.
            let zero = *name == "Tee-Request" && replacements == ["0"];
            assert_eq!(
                answer.status(),
                if zero { 410 } else { 400 },
                "{name} {replacements:?}"
            );
            let body: serde_json::Value = answer.json().await.unwrap();
            assert_eq!(
                body["error"]["code"],
                if zero { "closed" } else { "malformed" }
            );
            assert!(h.miner.infers.lock().unwrap().is_empty());
        }
    }
    let mut raw = Raw::connect(&h).await;
    served(&h, &mut raw, 1, "").await;
    assert_eq!(*h.miner.infers.lock().unwrap(), [1]);
}

/// P14: each refusal is final at the seller and sends no call to the miner.
#[tokio::test]
async fn p14_admission_errors_have_the_public_codes_and_no_inference() {
    for (status, code) in [
        (402, "not_covered"),
        (413, "too_large"),
        (429, "busy"),
        (410, "closed"),
        (503, "not_ready"),
    ] {
        let h = Harness::funded(200, if status == 402 { 1 } else { 1000 }).await;
        // P10: a failed view decides nothing about a deal that the seller does not know.
        let deal = if status == 503 { [0x5a; 64] } else { STREAM };
        h.node.hold_view.store(status == 503, Ordering::SeqCst);
        let mut running = None;
        if status == 429 {
            h.miner.status.lock().unwrap()["profiles"][PROVIDER]["slots"] =
                json!({"max":1,"busy":1,"free":0});
            h.runtime.refresh().await.unwrap();
            let mut first = Raw::connect(&h).await;
            first.send(&raw_request(1, "")).await;
            first.until(b"first").await;
            running = Some(first);
        }
        let mut body = json!({"model":MODEL,"messages":[],"stream":true});
        if status == 413 {
            body["max_tokens"] = json!(101);
        }
        let answer = h
            .client
            .post(format!("https://{}/v1/chat/completions", h.address))
            .header("Tee-Deal", hex::encode(deal))
            .header("Tee-Request", if status == 410 { "0" } else { "2" })
            .header("Tee-Sig", signature(deal))
            .json(&body)
            .send();
        let view = async {
            if status == 503 {
                h.node.view_started.notified().await;
                long_after().await;
                h.node.release_view.notify_one();
                h.node.view_started.notified().await;
                h.node.fail_view.store(true, Ordering::SeqCst);
                h.node.release_view.notify_one();
            }
        };
        let answer = tokio::join!(answer, view).0.unwrap();
        assert_eq!(answer.status(), status, "{code}");
        let error: Value = answer.json().await.unwrap();
        assert_eq!(error["error"]["code"], code);
        assert!(error["error"]["message"].is_string());
        assert_eq!(
            h.miner.infers.lock().unwrap().len(),
            usize::from(running.is_some())
        );
        if let Some(mut raw) = running {
            raw.finish_stream(&h).await;
        }
    }
}

/// P12: a buyer who closes during the stream still owes the certified usage.
#[tokio::test]
async fn p12_a_disconnected_buyer_and_a_complete_stream_each_invoice_the_certificate() {
    for disconnect in [true, false] {
        let h = Harness::start(200).await;
        let mut raw = Raw::connect(&h).await;
        raw.send(&raw_request(1, "")).await;
        raw.until(b"first").await;
        let sender = h.miner.sender.lock().unwrap().take().unwrap();
        assert_eq!(h.miner.receipt_reads.load(Ordering::SeqCst), 0);
        assert!(h
            .node
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|c| !matches!(c.method.as_str(), "invoice" | "refusal")));
        if disconnect {
            drop(raw);
            drop(sender);
        } else {
            drop(sender);
            raw.until(b"\r\n0\r\n\r\n").await;
        }
        assert_eq!(invoices(&h, 1).await, [1]);
        let calls = h.node.calls.lock().unwrap();
        let outcomes: Vec<_> = calls
            .iter()
            .filter(|c| matches!(c.method.as_str(), "invoice" | "refusal"))
            .collect();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].method, "invoice");
        let original = certificate(STREAM, 1, 1);
        let mut expected = vec![1, 0];
        expected.extend(1u64.to_le_bytes());
        expected.extend_from_slice(
            &hex::decode(original["preimage"].as_str().unwrap()).unwrap()[100..],
        );
        assert_eq!(outcomes[0].body["list"], hex::encode(expected));
        assert_eq!(outcomes[0].body["sig"].as_str().unwrap().len(), 128);
    }
}

/// 3.1, P10: a read of the event view or of an account whose first request is never answered only
/// makes the running program late: a completed answer is still invoiced.
#[tokio::test]
async fn p10_a_read_without_an_answer_does_not_keep_a_closing_deal_from_its_invoice() {
    for view in [true, false] {
        let h = Harness::start(200).await;
        let mut raw = Raw::connect(&h).await;
        raw.send(&raw_request(1, "")).await;
        raw.until(b"first").await;
        let silent = if view {
            &h.node.silent_view
        } else {
            &h.node.silent_account
        };
        *silent.lock().unwrap() = Some(silent_link::silent_link().await);
        reached("the silent read is open", || {
            silent.lock().unwrap().is_none()
        })
        .await;
        closing(&h);
        raw.finish_stream(&h).await;
        let invoiced = tokio::time::timeout(Duration::from_secs(60), invoices(&h, 1)).await;
        assert!(
            invoiced.is_ok(),
            "no invoice after a silent read, view {view}"
        );
    }
}

/// P10: a missing deal waits for the next view, including its failure.
#[tokio::test]
async fn p10_an_invented_deal_starts_no_read() {
    let h = Harness::start(200).await;
    h.node.hold_view.store(true, Ordering::SeqCst);
    let unseen = [0x5a; 64];
    let request = String::from_utf8(raw_request(1, "")).unwrap();
    let request = request
        .replace(&hex::encode(STREAM), &hex::encode(unseen))
        .replace(&signature(STREAM), &signature(unseen));
    let answers = [(false, "401", "unknown_deal"), (true, "503", "not_ready")];
    h.node.view_started.notified().await;
    for (fails, status, code) in answers {
        let mut raw = Raw::connect(&h).await;
        raw.send(request.as_bytes()).await;
        long_after().await;
        h.node.release_view.notify_one();
        h.node.view_started.notified().await;
        h.node.fail_view.store(fails, Ordering::SeqCst);
        h.node.release_view.notify_one();
        let head = raw.until(b"\r\n\r\n").await;
        let head = String::from_utf8_lossy(&head).into_owned();
        assert!(head.starts_with(&format!("HTTP/1.1 {status} ")), "{head}");
        raw.until(format!("\"{code}\"").as_bytes()).await;
        h.node.view_started.notified().await;
    }
    h.miner.status.lock().unwrap()["slots"]["connections"] = json!(1);
    h.node.hold_view.store(false, Ordering::SeqCst);
    h.runtime.refresh().await.unwrap();
    let mut raw = Raw::connect(&h).await;
    raw.send(request.as_bytes()).await;
    long_after().await;
    let mut next = Raw::connect(&h).await;
    ends(raw.closing(), "a request waiting for the view gives way").await;
    served(&h, &mut next, 1, "").await;
    assert_eq!(*h.miner.infers.lock().unwrap(), vec![1]);
}
