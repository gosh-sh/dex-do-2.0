//! Regression for overlapping P8 snapshots and admission, using only public Runtime APIs.
//! No provider, chain deployment or hardware trust is established by these tests.
mod support;
use async_trait::async_trait;
use axum::{
    body::{Body, Bytes},
    extract::State,
    http::Response,
    routing::{get, post, put},
    Json, Router,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use support::*;
use tee_seller::{
    Chain, ChainUpdate, Event, Fees, Identities, Runtime, Seller, TlsIdentity, WalletCall,
};
use tokio::{
    net::{TcpListener, UnixListener},
    sync::{mpsc, Notify},
    task::JoinHandle,
};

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
    stored_offer: Mutex<Option<Value>>,
    events: Mutex<Vec<Event>>,
    event_reads: AtomicUsize,
    event_changed: Notify,
    calls: Mutex<Vec<WalletCall>>,
    close_attempts: Mutex<Vec<(u64, [u8; 64])>>,
    skew: AtomicI64,
    fixed_block_ms: AtomicU64,
    block_reads: AtomicUsize,
    stall: AtomicBool,
    resume: Notify,
    stalled_read: Notify,
    call_changed: Notify,
    /// While set, the node answers each wallet send that the wallet cannot
    /// pay it.
    unpaid: AtomicBool,
    unpaid_sends: AtomicUsize,
}
impl Node {
    async fn block_time_ms(&self) -> Result<u64, String> {
        self.block_reads.fetch_add(1, Ordering::SeqCst);
        while self.stall.load(Ordering::SeqCst) {
            let resume = self.resume.notified();
            self.stalled_read.notify_one();
            resume.await;
        }
        let fixed = self.fixed_block_ms.load(Ordering::SeqCst);
        if fixed != 0 {
            return Ok(fixed);
        }
        Ok((now() as i64 + self.skew.load(Ordering::SeqCst)) as u64 * 1000)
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
        let read = self.event_reads.fetch_add(1, Ordering::SeqCst);
        self.event_changed.notify_one();
        // Park the background chain feed; explicit refresh calls still complete.
        if read == 1 {
            std::future::pending::<()>().await;
        }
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
    async fn wallet_send(
        &self,
        wallet: &[u8],
        nonce: u64,
        call: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        assert_eq!(wallet, b"LOCAL TEST-ONLY WALLET FORMAT");
        if call.method == "close" {
            self.close_attempts.lock().unwrap().push((nonce, call.to));
        }
        if self.unpaid.load(Ordering::SeqCst) {
            self.unpaid_sends.fetch_add(1, Ordering::SeqCst);
            return Err(tee_seller::SendError::Refused(
                "cannot pay the external: InsufficientBalance".into(),
            ));
        }
        if matches!(call.method.as_str(), "sell" | "withdraw") {
            let mut events = self.events.lock().unwrap();
            events.push(event(
                SELLER_WALLET,
                "tee.wallet.sent",
                json!({"nonce":nonce,"to":hex::encode(call.to),"value":call.value.to_string()}),
            ));
            let mut current = self.stored_offer.lock().unwrap();
            if call.method == "sell" {
                let stored = stored_offer(&call);
                *current = Some(stored.clone());
                events.push(event(call.to, "tee.offer.stored", stored));
            } else if let Some(deleted) = current.take() {
                events.push(event(call.to, "tee.offer.deleted", deleted));
            }
        }
        self.calls.lock().unwrap().push(call);
        self.call_changed.notify_one();
        Ok(())
    }
}
// This test-only miner takes its slot before awaiting the provider-header barrier.
// It can also wait before it takes the slot, and drop the connection there.
struct HeaderGatedMinerDouble {
    hold_status: AtomicBool,
    old_snapshot: Mutex<Option<Value>>,
    snapshot_captured: Notify,
    release_snapshot: Notify,
    block_tool_poll: AtomicBool,
    tool_resume: Notify,
    /// Tool-data reads that wait for a greater `Miner-Seq` (T §10.4).
    parked_tool_reads: AtomicUsize,
    tool_parked: Notify,
    // The body remains held until harness cleanup.
    completed_no_certificate: AtomicBool,
    infer_calls: AtomicUsize,
    status_reads: AtomicUsize,
    status_changed: Notify,
    status: Mutex<Value>,
    sender: Mutex<Option<mpsc::Sender<Result<Bytes, std::io::Error>>>>,
    accepted: AtomicBool,
    occupied: Notify,
    release_headers: Notify,
    headers_released: AtomicBool,
    watch_start: AtomicBool,
    premature_reads: AtomicUsize,
    /// Spaces appended to the offer reply.
    offer_pad: usize,
    held_header_reads: AtomicUsize,
    post_header_reads: AtomicUsize,
    hold_slot: AtomicBool,
    before_slot: Notify,
    release_slot: Notify,
    drop_before_head: AtomicBool,
}
async fn infer(State(state): State<Arc<HeaderGatedMinerDouble>>) -> Response<Body> {
    state.infer_calls.fetch_add(1, Ordering::SeqCst);
    if state.completed_no_certificate.load(Ordering::SeqCst) {
        // A completed local miner response with neither receipt id nor certificate.
        // Unlike the occupied-slot cases, this mode has no header or body barrier.
        return Response::builder()
            .status(503)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"error":{"code":"fixture_no_certificate","message":"Local test-only uncertified failure"}}"#))
            .unwrap();
    }
    if state.hold_slot.load(Ordering::SeqCst) {
        state.before_slot.notify_one();
        state.release_slot.notified().await;
    }
    if state.drop_before_head.load(Ordering::SeqCst) {
        // Unwinding out of the handler ends its connection task, so the
        // connection closes before any response head.
        panic!("the test-only miner drops the connection before the head");
    }
    {
        let mut status = state.status.lock().unwrap();
        for slots in ["slots", "profile_slots"] {
            let slot = if slots == "slots" {
                &mut status["slots"]
            } else {
                &mut status["profiles"][PROVIDER]["slots"]
            };
            let free = slot["free"].as_u64().unwrap();
            slot["free"] = json!(free - 1);
            slot["busy"] = json!(slot["busy"].as_u64().unwrap() + 1);
        }
    }
    state.accepted.store(true, Ordering::SeqCst);
    state.occupied.notify_one();
    state.release_headers.notified().await;
    state.headers_released.store(true, Ordering::SeqCst);
    let (tx, rx) = mpsc::channel(1);
    *state.sender.lock().unwrap() = Some(tx);
    let body = futures_util::stream::unfold(rx, |mut rx| async {
        rx.recv().await.map(|item| (item, rx))
    });
    Response::builder()
        .status(200)
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(body))
        .unwrap()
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
    miner: Arc<HeaderGatedMinerDouble>,
    node: Arc<Node>,
    client: reqwest::Client,
    address: std::net::SocketAddr,
    runtime: Arc<Runtime>,
    /// The SPKI hash of the seller's TLS key, which its deals name.
    tls_hash: [u8; 32],
}
impl Drop for Harness {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
impl Harness {
    /// `handed`: the deal has its handover, so a last bill can end it (P15).
    async fn start(global_free: u32, profile_free: u32, handed: bool) -> Self {
        Self::start_with(global_free, profile_free, handed, 0).await
    }
    async fn start_with(
        global_free: u32,
        profile_free: u32,
        handed: bool,
        offer_pad: usize,
    ) -> Self {
        let temporary = socket_directory();
        let tls = TlsIdentity::generate().unwrap();
        let hash = tls.spki_sha256();
        let cert = tls.certificate_der();
        let mut status = status(global_free, profile_free, true);
        status["tool_data"] = json!({"seller":{"wallet":1,"config":2}});
        let miner = Arc::new(HeaderGatedMinerDouble {
            hold_status: AtomicBool::new(false),
            old_snapshot: Mutex::new(None),
            snapshot_captured: Notify::new(),
            release_snapshot: Notify::new(),
            block_tool_poll: AtomicBool::new(false),
            tool_resume: Notify::new(),
            parked_tool_reads: AtomicUsize::new(0),
            tool_parked: Notify::new(),
            completed_no_certificate: AtomicBool::new(false),
            infer_calls: AtomicUsize::new(0),
            status_reads: AtomicUsize::new(0),
            status_changed: Notify::new(),
            status: Mutex::new(status),
            sender: Mutex::new(None),
            accepted: AtomicBool::new(false),
            occupied: Notify::new(),
            release_headers: Notify::new(),
            headers_released: AtomicBool::new(false),
            watch_start: AtomicBool::new(false),
            premature_reads: AtomicUsize::new(0),
            offer_pad,
            held_header_reads: AtomicUsize::new(0),
            post_header_reads: AtomicUsize::new(0),
            hold_slot: AtomicBool::new(false),
            before_slot: Notify::new(),
            release_slot: Notify::new(),
            drop_before_head: AtomicBool::new(false),
        });
        let router = Router::new()
            .route(
                "/v1/status",
                get(|State(s): State<Arc<HeaderGatedMinerDouble>>| async move {
                    // Capture bytes before waiting, so the held response cannot
                    // accidentally observe the later occupied state.
                    let snapshot = s.status.lock().unwrap().clone();
                    if s.hold_status.swap(false, Ordering::SeqCst) {
                        *s.old_snapshot.lock().unwrap() = Some(snapshot.clone());
                        s.block_tool_poll.store(true, Ordering::SeqCst);
                        s.snapshot_captured.notify_one();
                        s.release_snapshot.notified().await;
                    }
                    s.status_reads.fetch_add(1, Ordering::SeqCst);
                    s.status_changed.notify_one();
                    if s.watch_start.load(Ordering::SeqCst) {
                        if !s.accepted.load(Ordering::SeqCst) {
                            s.premature_reads.fetch_add(1, Ordering::SeqCst);
                        } else if !s.headers_released.load(Ordering::SeqCst) {
                            s.held_header_reads.fetch_add(1, Ordering::SeqCst);
                        } else {
                            s.post_header_reads.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    Json(snapshot)
                }),
            )
            .route(
                "/v1/tool/data/wallet",
                get(|State(s): State<Arc<HeaderGatedMinerDouble>>, headers: http::HeaderMap| async move {
                    // T §10.4: a read that has seen this sequence waits for a
                    // greater one, which this double never has.
                    if headers.get("miner-seq").is_some_and(|seen| seen == "1") {
                        s.parked_tool_reads.fetch_add(1, Ordering::SeqCst);
                        s.tool_parked.notify_one();
                        std::future::pending::<()>().await;
                    }
                    if s.block_tool_poll.load(Ordering::SeqCst) {
                        s.tool_resume.notified().await;
                    }
                    Response::builder()
                        .header("Miner-Seq", "1")
                        .body(Body::from([&WALLET[..],b"LOCAL TEST-ONLY WALLET FORMAT"].concat()))
                        .unwrap()
                }),
            )
            .route(
                "/v1/tool/data/config",
                get(|State(s): State<Arc<HeaderGatedMinerDouble>>, headers: http::HeaderMap| async move {
                    // T §10.4: a read that has seen this sequence waits for a
                    // greater one, which this double never has.
                    if headers.get("miner-seq").is_some_and(|seen| seen == "2") {
                        s.parked_tool_reads.fetch_add(1, Ordering::SeqCst);
                        s.tool_parked.notify_one();
                        std::future::pending::<()>().await;
                    }
                    if s.block_tool_poll.load(Ordering::SeqCst) {
                        s.tool_resume.notified().await;
                    }
                    Response::builder()
                        .header("Miner-Seq", "2")
                        .body(Body::from(serde_json::to_vec(&config()).unwrap()))
                        .unwrap()
                }),
            )
            .route(
                "/v1/tool/keys/{purpose}",
                put(
                    |State(s): State<Arc<HeaderGatedMinerDouble>>,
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
                post(|State(s): State<Arc<HeaderGatedMinerDouble>>| async move {
                    let reply = json!({"signed_at":now(),"offer_sig":hex::encode([0;64])});
                    let mut body = serde_json::to_vec(&reply).unwrap();
                    body.resize(body.len() + s.offer_pad, b' ');
                    Response::builder()
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap()
                }),
            )
            .route("/v1/handover", post(|| async { Json(handover()) }))
            .route(
                "/v1/attest",
                post(|| async { Json(json!({"evidence":"LOCAL DUMMY ONLY"})) }),
            )
            .route("/v1/invoice", post(invoice_signer))
            .route("/v1/infer", post(infer))
            .with_state(miner.clone())
            .layer(axum::middleware::map_response(
                |mut response: Response<Body>| async move {
                    // No pooled Unix connection survives setup: aborting the listener
                    // below deterministically produces a local transport failure.
                    response
                        .headers_mut()
                        .insert("connection", "close".parse().unwrap());
                    response
                },
            ));
        let socket = temporary.path().join("miner.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let mut tasks = vec![tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        })];
        let mut seller = Seller::new(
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
        // P7, P8: the start's withdraw is of a book that the miner's `config` selects.
        seller
            .configure(&serde_json::to_vec(&config()).unwrap())
            .unwrap();
        withdrawn(&mut seller, BOOK);
        let node = Arc::new(Node::default());
        let mut reg = registration(now(), now() + 86400);
        reg["tls_spki_sha256"] = json!(hex::encode(hash));
        let mut deal = deal_fields(STREAM);
        deal["tls_spki_sha256"] = json!(hex::encode(hash));
        node.events.lock().unwrap().extend([
            event(PARAMETERS, "tee.params.tuning", json!({"tuning":tuning()})),
            event(PARAMETERS, "tee.params.market", json!({"market":market()})),
            event(SELLER_WALLET, "tee.registration_v2", reg),
            event(
                BOOK,
                "tee.book.created",
                json!({"model_hash":hex::encode(Sha256::digest(MODEL.as_bytes())),"flags":0,"model_name":MODEL}),
            ),
            event(BOOK, "tee.stream.deployed", pack(&deal)),
            event(BOOK, "tee.stream.rates", rates(&deal)),
            event(STREAM, "tee.stream.funded", json!({"amount":211})),
        ]);
        if handed {
            let handover = event(STREAM, "tee.stream.handover", handover());
            node.events.lock().unwrap().push(handover);
        }
        let runtime = Runtime::new(
            seller,
            socket,
            node.clone(),
            tls,
            Arc::new(support::FakeClock::default()),
        )
        .unwrap();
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
            .pool_max_idle_per_host(0)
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
            tls_hash: hash,
        }
    }
    async fn request(&self, n: u64) -> reqwest::Response {
        self.client
            .post(format!("https://{}/v1/chat/completions", self.address))
            .header("connection", "close")
            .header("Tee-Deal", hex::encode(STREAM))
            .header("Tee-Request", n.to_string())
            .header("Tee-Sig", signature(STREAM))
            .json(&json!({"model":MODEL,"messages":[],"stream":true}))
            .send()
            .await
            .unwrap()
    }
}

async fn wait_for_call(node: &Node, method: &str, minimum: usize) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let changed = node.call_changed.notified();
            if node
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|call| call.method == method)
                .count()
                >= minimum
            {
                return;
            }
            changed.await;
        }
    })
    .await
    .expect("required wallet action must occur while provider headers are gated");
}

async fn bounded<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(3), future)
        .await
        .expect("explicit local regression barrier must complete")
}
/// The miner served a status read after the first `reads`, and the seller
/// program applied it: it applies a status answer as soon as its body
/// arrives, without any further read. The short pause is not load-bearing:
/// an old snapshot is refused by its read sequence and by the heads answered
/// since it began, whichever read the seller program applies first.
async fn post_header_status_applied(h: &Harness, reads: usize) {
    bounded(async {
        loop {
            let changed = h.miner.status_changed.notified();
            if h.miner.status_reads.load(Ordering::SeqCst) > reads {
                break;
            }
            changed.await;
        }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
}
async fn background_is_parked(h: &Harness) {
    let node = &h.node;
    bounded(async {
        loop {
            let changed = node.event_changed.notified();
            if node.event_reads.load(Ordering::SeqCst) >= 2 {
                return;
            }
            changed.await;
        }
    })
    .await;
    // T §10.4: both tool-data reads wait for a greater `Miner-Seq`.
    bounded(async {
        loop {
            let parked = h.miner.tool_parked.notified();
            if h.miner.parked_tool_reads.load(Ordering::SeqCst) >= 2 {
                return;
            }
            parked.await;
        }
    })
    .await;
}
async fn stale_snapshot_case(headers_first: bool) {
    let h = Arc::new(Harness::start(1, 1, true).await);
    background_is_parked(&h).await;
    wait_for_call(&h.node, "sell", 1).await;
    let initial_sells = h
        .node
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|call| call.method == "sell")
        .count();

    h.miner.hold_status.store(true, Ordering::SeqCst);
    let refreshing = h.runtime.clone();
    let old_refresh = tokio::spawn(async move { refreshing.refresh().await });
    bounded(h.miner.snapshot_captured.notified()).await;
    let old = h.miner.old_snapshot.lock().unwrap().clone().unwrap();
    assert_eq!(old["slots"]["free"], 1);
    assert_eq!(old["profiles"][PROVIDER]["slots"]["free"], 1);

    let buyer = h.clone();
    let request = tokio::spawn(async move { buyer.request(1).await });
    bounded(h.miner.occupied.notified()).await;
    wait_for_call(&h.node, "withdraw", 1).await;
    assert_eq!(h.miner.status.lock().unwrap()["slots"]["free"], 0);
    assert!(!request.is_finished(), "miner headers are explicitly held");

    let mut response = None;
    if headers_first {
        let reads = h.miner.status_reads.load(Ordering::SeqCst);
        h.miner.release_headers.notify_one();
        response = Some(bounded(request).await.unwrap());
        // The background event feed and tool poll are parked. Thus the only
        // possible next status read is the post-header status completion.
        post_header_status_applied(&h, reads).await;
        assert!(h.miner.sender.lock().unwrap().is_some(), "body stays open");
    }

    h.miner.release_snapshot.notify_one();
    bounded(old_refresh).await.unwrap().unwrap();
    assert_eq!(h.miner.status.lock().unwrap()["slots"]["free"], 0);
    if !headers_first {
        assert!(!h.miner.headers_released.load(Ordering::SeqCst));
    }
    assert_eq!(
        h.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| call.method == "sell")
            .count(),
        initial_sells,
        "a status snapshot started before admission must not resell an occupied slot"
    );
    // Keep the buyer response alive through the assertion. Neither completion,
    // a new request, a chain event nor a timer makes this assertion progress.
    drop(response);
}
/// T §17 states no bound on the miner's offer reply: one longer than 4096
/// bytes is read and offered.
#[tokio::test]
async fn t17_an_offer_reply_longer_than_4096_bytes_is_offered() {
    let h = Harness::start_with(1, 1, true, 4096 + 1).await;
    wait_for_call(&h.node, "sell", 1).await;
}

#[tokio::test]
async fn p8_old_free_response_cannot_replace_newer_full_status_while_body_is_held() {
    stale_snapshot_case(true).await;
}
#[tokio::test]
async fn p8_status_started_before_admission_cannot_replace_local_debit_before_headers() {
    stale_snapshot_case(false).await;
}

#[tokio::test]
async fn p8_old_post_admission_snapshot_cannot_replace_newer_full_status() {
    let h = Arc::new(Harness::start(1, 1, true).await);
    background_is_parked(&h).await;
    wait_for_call(&h.node, "sell", 1).await;
    let initial_sells = h
        .node
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|call| call.method == "sell")
        .count();
    let buyer = h.clone();
    let request = tokio::spawn(async move { buyer.request(1).await });
    bounded(h.miner.occupied.notified()).await;
    wait_for_call(&h.node, "withdraw", 1).await;
    assert!(!request.is_finished(), "miner headers are explicitly held");

    // A different, external miner permit frees while this inference remains
    // occupied. This is a fixture capacity transition, not another local buyer
    // request. Both GETs below start after the sole seller admission.
    {
        let mut snapshot = h.miner.status.lock().unwrap();
        for slot in ["slots", "profile_slots"] {
            let slot = if slot == "slots" {
                &mut snapshot["slots"]
            } else {
                &mut snapshot["profiles"][PROVIDER]["slots"]
            };
            slot["free"] = json!(1);
            slot["busy"] = json!(slot["max"].as_u64().unwrap() - 1);
        }
    }
    h.miner.hold_status.store(true, Ordering::SeqCst);
    let refreshing = h.runtime.clone();
    let old_refresh = tokio::spawn(async move { refreshing.refresh().await });
    bounded(h.miner.snapshot_captured.notified()).await;
    let old = h.miner.old_snapshot.lock().unwrap().clone().unwrap();
    assert_eq!(old["slots"]["free"], 1);
    assert_eq!(old["profiles"][PROVIDER]["slots"]["free"], 1);

    // External activity retakes that last permit before the newer GET. There
    // is no seller admission between the old and new snapshots, so an
    // admission-only freshness floor cannot satisfy this ordering assertion.
    {
        let mut snapshot = h.miner.status.lock().unwrap();
        for slot in ["slots", "profile_slots"] {
            let slot = if slot == "slots" {
                &mut snapshot["slots"]
            } else {
                &mut snapshot["profiles"][PROVIDER]["slots"]
            };
            slot["free"] = json!(0);
            slot["busy"] = slot["max"].clone();
        }
    }
    let reads = h.miner.status_reads.load(Ordering::SeqCst);
    h.miner.release_headers.notify_one();
    let response = bounded(request).await.unwrap();
    assert_eq!(response.status(), 200);
    // Both unrelated background sources are parked, so the next status read
    // is the newer post-header full snapshot.
    post_header_status_applied(&h, reads).await;
    assert!(h.miner.sender.lock().unwrap().is_some(), "body stays open");

    h.miner.release_snapshot.notify_one();
    bounded(old_refresh).await.unwrap().unwrap();
    assert_eq!(h.miner.status.lock().unwrap()["slots"]["free"], 0);
    assert_eq!(
        h.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| call.method == "sell")
            .count(),
        initial_sells,
        "an older post-admission snapshot must not resell after newer full status"
    );
    drop(response);
}

/// P8: a request counts against the free slots from its admission until a
/// status read that began after the miner answered its head, or after its
/// relay to the miner ended without an answer.
#[tokio::test]
async fn p8_a_request_holds_its_slot_until_a_status_read_after_its_head_or_a_dropped_connection() {
    for drop_connection in [false, true] {
        let h = Arc::new(Harness::start(1, 1, true).await);
        background_is_parked(&h).await;
        wait_for_call(&h.node, "sell", 1).await;
        let sells = || {
            h.node
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|call| call.method == "sell")
                .count()
        };
        let initial_sells = sells();
        h.miner.hold_slot.store(true, Ordering::SeqCst);
        h.miner
            .drop_before_head
            .store(drop_connection, Ordering::SeqCst);
        let buyer = h.clone();
        let request = tokio::spawn(async move { buyer.request(1).await });
        // The request is admitted and the offer withdrawn while the miner
        // waits before it takes the slot.
        bounded(h.miner.before_slot.notified()).await;
        wait_for_call(&h.node, "withdraw", 1).await;
        if drop_connection {
            h.miner.release_slot.notify_one();
            assert_eq!(bounded(request).await.unwrap().status(), 503);
            // The next status read frees the slot.
            h.runtime.refresh().await.unwrap();
            assert!(
                sells() > initial_sells,
                "a status read after the connection dropped before the head must offer the slot again"
            );
        } else {
            // This status read shows the slot free, as the miner has not
            // taken it yet.
            h.runtime.refresh().await.unwrap();
            assert_eq!(
                sells(),
                initial_sells,
                "a status read that began before the miner answered the head must not offer the slot"
            );
        }
    }
}

/// P15: a deal without an answer gets its `close` only once a chain read brings a block more than
/// 1,200 s after its seller's last message, never by the guest clock alone: the event feed is
/// parked, and the tool poll still wakes the dispatcher every second.
#[tokio::test]
async fn p15_a_silent_deal_is_closed_only_after_a_chain_read_passes_the_silence() {
    let h = Arc::new(Harness::start(1, 1, true).await);
    background_is_parked(&h).await;
    let closes = || h.node.close_attempts.lock().unwrap().len();
    h.node
        .fixed_block_ms
        .store((now() + 1210) * 1000, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(closes(), 0, "no close without a chain read");
    let _ = h.runtime.refresh().await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(closes(), 1, "closed after the chain read");
    let _ = h.runtime.refresh().await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(closes(), 1, "the silent deal is closed once");
}

/// P3, P19: the wallet executed the close of a deal of an earlier key, but neither outcome arrived.
/// Once the event view passes its expiry, its identity is logged once and another close goes out,
/// until the view shows the end of the deal (P15).
#[tokio::test]
async fn p15_a_close_without_an_outcome_is_sent_again_until_the_deal_ends() {
    const CHILD: &str = "TEE_SELLER_TEST_CLOSE_WITHOUT_OUTCOME_CHILD";
    const TEST: &str = "p15_a_close_without_an_outcome_is_sent_again_until_the_deal_ends";
    let other = stream_address(BOOK, 0x25);
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--format", "terse"])
            .env_clear()
            .env("TMPDIR", std::env::temp_dir())
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}{stderr}");
        let reports: Vec<Value> = stdout
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|line| {
                [
                    "at_expire_at",
                    "call_unresolved",
                    "call_without_outcome",
                    "wallet_unpaid",
                ]
                .iter()
                .any(|key| line.get(*key).is_some())
            })
            .collect();
        assert_eq!(
            reports,
            [
                json!({"at_expire_at":true}),
                json!({"call_unresolved":{"to":hex::encode(other),"method":"close",
                    "nonce":reports_nonce(&stdout),
                    "action":"Check the destination state and wallet nonce if history is missing. No second payment."}}),
            ],
            "{stdout}"
        );
        return;
    }

    let h = Harness::start(0, 0, true).await;
    background_is_parked(&h).await;
    let node = &h.node;
    let mut deal = deal_fields(other);
    deal["miner_pubkey"] = json!(hex::encode([0x99; 32]));
    node.events.lock().unwrap().extend([
        Event {
            block_time: now() - 1_300,
            ..event(BOOK, "tee.stream.deployed", pack(&deal))
        },
        event(BOOK, "tee.stream.rates", rates(&deal)),
        event(other, "tee.stream.funded", json!({"amount":211})),
    ]);
    node.fixed_block_ms
        .store((now() + 10) * 1000, Ordering::SeqCst);
    h.runtime.refresh().await.unwrap();
    let nonce = {
        let attempts = node.close_attempts.lock().unwrap();
        let &[(nonce, to)] = attempts.as_slice() else {
            panic!("expected one close");
        };
        assert_eq!(to, other);
        nonce
    };
    let expire_at = nonce.div_ceil(1000) + 300;
    node.events.lock().unwrap().push(Event {
        chain_order: String::new(),
        block_time: nonce.div_ceil(1000),
        ..event(
            SELLER_WALLET,
            "tee.wallet.sent",
            json!({"nonce":nonce,"to":hex::encode(other),"value":"0"}),
        )
    });
    node.fixed_block_ms
        .store(expire_at * 1000, Ordering::SeqCst);
    h.runtime.refresh().await.unwrap();
    assert_eq!(node.close_attempts.lock().unwrap().len(), 1);
    println!("{}", json!({"at_expire_at":true}));

    node.fixed_block_ms
        .store((expire_at + 1) * 1000, Ordering::SeqCst);
    h.runtime.refresh().await.unwrap();
    assert_eq!(node.close_attempts.lock().unwrap().len(), 2);
    let ended = json!({"stream":hex::encode(other),"seller_wallet":hex::encode(SELLER_WALLET)});
    node.events
        .lock()
        .unwrap()
        .push(event(BOOK, "tee.stream.ended", ended));
    node.fixed_block_ms
        .store((expire_at + 600) * 1000, Ordering::SeqCst);
    h.runtime.refresh().await.unwrap();
    assert_eq!(node.close_attempts.lock().unwrap().len(), 2);
}

/// The nonce of the `call_unresolved` line of the child's output.
fn reports_nonce(stdout: &str) -> Value {
    stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find_map(|line| line.get("call_unresolved").map(|c| c["nonce"].clone()))
        .unwrap_or(Value::Null)
}

/// P19: of two deals with a silent seller, the unpaid first `close` stays first and is the
/// only call tried, once at each newer block; both go out once when the
/// wallet is funded.
#[tokio::test]
async fn p19_an_unpaid_close_goes_out_once_the_wallet_is_funded() {
    let h = Arc::new(Harness::start(1, 1, false).await);
    background_is_parked(&h).await;
    let other = stream_address(BOOK, 0x25);
    let mut deal = deal_fields(other);
    deal["tls_spki_sha256"] = json!(hex::encode(h.tls_hash));
    h.node.events.lock().unwrap().extend([
        event(BOOK, "tee.stream.deployed", pack(&deal)),
        event(BOOK, "tee.stream.rates", rates(&deal)),
        event(other, "tee.stream.funded", json!({"amount":211})),
    ]);
    let closes = || {
        let calls = h.node.calls.lock().unwrap();
        calls.iter().filter(|call| call.method == "close").count()
    };
    let silent_s = now() + 1210;
    h.node.unpaid.store(true, Ordering::SeqCst);
    for tries in 1..=2 {
        h.node
            .fixed_block_ms
            .store((silent_s + tries as u64) * 1000, Ordering::SeqCst);
        let _ = h.runtime.refresh().await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(closes(), 0);
        let sends = h.node.unpaid_sends.load(Ordering::SeqCst);
        assert_eq!(sends, tries, "once at each newer block");
    }
    h.node.unpaid.store(false, Ordering::SeqCst);
    h.node
        .fixed_block_ms
        .store((silent_s + 3) * 1000, Ordering::SeqCst);
    let _ = h.runtime.refresh().await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(closes(), 2);
}

/// T §16, item 2: "statuses and error codes ... the public account, method, nonce, status and
/// amount and the network node's error text": the whole output of a run with an offer, a deal, a
/// refused call and an unpaid wallet is these lines and no other field.
#[tokio::test]
async fn t16_2_the_whole_output_of_a_run_has_only_the_allowed_fields() {
    const CHILD: &str = "TEE_SELLER_TEST_WHOLE_OUTPUT_CHILD";
    const TEST: &str = "t16_2_the_whole_output_of_a_run_has_only_the_allowed_fields";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--format", "terse"])
            .env_clear()
            .env("TMPDIR", std::env::temp_dir())
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{stdout}");
        assert_eq!(String::from_utf8_lossy(&output.stderr), "");
        // The other lines are the test harness's own.
        let own = |line: &&str| {
            !matches!(*line, "" | "running 1 test" | ".")
                && !line.starts_with("test result: ok. 1 passed; ")
        };
        let lines: Vec<Value> = stdout
            .lines()
            .filter(own)
            .map(|line| serde_json::from_str(line).unwrap_or_else(|_| json!(line)))
            .collect();
        assert_eq!(
            lines,
            [
                json!({"call_refused":{"to":hex::encode(STREAM),"method":"close","status":1001}}),
                // The first handover, whose execution this double never shows.
                json!({"call_unexecuted":{"to":hex::encode(STREAM),"method":"handover"}}),
                json!({"wallet_unpaid":{"error":"cannot pay the external: InsufficientBalance",
                    "fund":"seller wallet (G6)"}}),
            ]
        );
        return;
    }

    let h = Harness::start(4, 4, false).await;
    background_is_parked(&h).await;
    let node = &h.node;
    // The offer is on the Book, and the deal is closed once its seller was silent long enough.
    bounded(async {
        while node.stored_offer.lock().unwrap().is_none() {
            h.runtime.refresh().await.unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await;
    let at_s = now() + 1210;
    node.fixed_block_ms.store(at_s * 1000, Ordering::SeqCst);
    h.runtime.refresh().await.unwrap();
    let (nonce, _) = node.close_attempts.lock().unwrap()[0];
    let sent = json!({"nonce":nonce,"to":hex::encode(STREAM),"value":"0"});
    let refused = json!({"to":hex::encode(STREAM),"nonce":nonce,"status":1001});
    let other = stream_address(BOOK, 0x25);
    let mut deal = deal_fields(other);
    deal["tls_spki_sha256"] = json!(hex::encode(h.tls_hash));
    node.events.lock().unwrap().extend([
        event(SELLER_WALLET, "tee.wallet.sent", sent),
        event(SELLER_WALLET, "tee.call.failed", refused),
        event(BOOK, "tee.stream.deployed", pack(&deal)),
        event(BOOK, "tee.stream.rates", rates(&deal)),
        event(other, "tee.stream.funded", json!({"amount":211})),
    ]);
    node.unpaid.store(true, Ordering::SeqCst);
    for later in 1..=3 {
        node.fixed_block_ms
            .store((at_s + 10 * later) * 1000, Ordering::SeqCst);
        let _ = h.runtime.refresh().await;
    }
    assert!(node.unpaid_sends.load(Ordering::SeqCst) > 0);
}
