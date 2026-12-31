//! Local test-only Unix miner and chain doubles for the pre-header P8 and P10 boundaries.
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
    calls: Mutex<Vec<WalletCall>>,
    skew: AtomicI64,
    block_reads: AtomicUsize,
    stall: AtomicBool,
    resume: Notify,
    stalled_read: Notify,
    call_changed: Notify,
}
impl Node {
    async fn block_time_ms(&self) -> Result<u64, String> {
        // P13: each read shows a newer block; its milliseconds count the reads.
        let reads = self.block_reads.fetch_add(1, Ordering::SeqCst) as u64;
        while self.stall.load(Ordering::SeqCst) {
            let resume = self.resume.notified();
            self.stalled_read.notify_one();
            resume.await;
        }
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
struct HeaderGatedMinerDouble {
    // Enabled only by the supplemental completed-response/no-certificate case.
    completed_no_certificate: AtomicBool,
    // Enabled only by the answer-cut-before-its-head case.
    cut_before_head: AtomicBool,
    // Enabled only by the receipt-free `503 not_ready` case.
    refused_not_ready: AtomicBool,
    receipt_calls: AtomicUsize,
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
    held_header_reads: AtomicUsize,
    post_header_reads: AtomicUsize,
}
async fn infer(State(state): State<Arc<HeaderGatedMinerDouble>>) -> Response<Body> {
    state.infer_calls.fetch_add(1, Ordering::SeqCst);
    if state.cut_before_head.load(Ordering::SeqCst) {
        // The miner's connection ends before any response head.
        panic!("local test-only miner cuts its answer before its head");
    }
    if state.refused_not_ready.load(Ordering::SeqCst) {
        // T section 10.6 step 2: no terminal room, refused before admission.
        return Response::builder()
            .status(503)
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"error":{"code":"not_ready","message":"Local test-only refusal"}}"#,
            ))
            .unwrap();
    }
    if state.completed_no_certificate.load(Ordering::SeqCst) {
        // A completed local miner response with neither receipt id nor certificate.
        // Unlike the occupied-slot cases, this mode has no header or body barrier.
        return Response::builder()
            .status(503)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"error":{"code":"fixture_no_certificate","message":"Local test-only uncertified failure"}}"#))
            .unwrap();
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
}
impl Drop for Harness {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
impl Harness {
    async fn start(global_free: u32, profile_free: u32) -> Self {
        let temporary = socket_directory();
        let tls = TlsIdentity::generate().unwrap();
        let hash = tls.spki_sha256();
        let cert = tls.certificate_der();
        let mut status = status(global_free, profile_free, true);
        status["tool_data"] = json!({"seller":{"wallet":1,"config":2}});
        let miner = Arc::new(HeaderGatedMinerDouble {
            completed_no_certificate: AtomicBool::new(false),
            cut_before_head: AtomicBool::new(false),
            refused_not_ready: AtomicBool::new(false),
            receipt_calls: AtomicUsize::new(0),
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
            held_header_reads: AtomicUsize::new(0),
            post_header_reads: AtomicUsize::new(0),
        });
        let router = Router::new()
            .route(
                "/v1/status",
                get(|State(s): State<Arc<HeaderGatedMinerDouble>>| async move {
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
                post(|| async { Json(json!({"signed_at":now(),"offer_sig":hex::encode([0;64])})) }),
            )
            .route("/v1/handover", post(|| async { Json(handover()) }))
            .route(
                "/v1/attest",
                post(|| async { Json(json!({"evidence":"LOCAL DUMMY ONLY"})) }),
            )
            .route("/v1/infer", post(infer))
            .route(
                "/v1/receipts/{id}",
                get(|State(s): State<Arc<HeaderGatedMinerDouble>>| async move {
                    s.receipt_calls.fetch_add(1, Ordering::SeqCst);
                    http::StatusCode::NOT_FOUND
                })
                .delete(
                    |State(s): State<Arc<HeaderGatedMinerDouble>>| async move {
                        s.receipt_calls.fetch_add(1, Ordering::SeqCst);
                        http::StatusCode::NOT_FOUND
                    },
                ),
            )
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
            event(STREAM, "tee.stream.handover", handover()),
        ]);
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

async fn last_slot_is_withdrawn_before_headers(global_free: u32, profile_free: u32) {
    let h = Arc::new(Harness::start(global_free, profile_free).await);
    wait_for_call(&h.node, "sell", 1).await;
    // T section 10.9: the start's higher probe claim ends deferred, and its
    // terminal outcome takes one status read after the first; let it pass.
    tokio::time::timeout(Duration::from_secs(2), async {
        while h.miner.status_reads.load(Ordering::SeqCst) < 2 {
            h.miner.status_changed.notified().await;
        }
    })
    .await
    .expect("the status read after the start's probe claim");
    h.miner.watch_start.store(true, Ordering::SeqCst);
    let request_harness = h.clone();
    let request = tokio::spawn(async move { request_harness.request(1).await });
    tokio::time::timeout(Duration::from_secs(2), h.miner.occupied.notified())
        .await
        .expect("test miner must acquire its last global or profile slot");
    // The explicit barrier prevents any response headers. The local admission
    // snapshot must already remove the offer without an unsafe early status GET.
    wait_for_call(&h.node, "withdraw", 1).await;
    assert!(!h.miner.headers_released.load(Ordering::SeqCst));
    assert!(
        !request.is_finished(),
        "buyer is still waiting for miner headers"
    );
    assert_eq!(h.miner.premature_reads.load(Ordering::SeqCst), 0);
    assert_eq!(
        h.miner.held_header_reads.load(Ordering::SeqCst),
        0,
        "the local debit must not race POST acceptance with a status GET"
    );

    // Another inference frees capacity before these headers arrive. A new
    // authoritative status supersedes the local admission debit: it must not
    // subtract this still-open request from the new snapshot a second time.
    {
        let mut status = h.miner.status.lock().unwrap();
        status["slots"]["free"] = json!(1);
        status["slots"]["busy"] = json!(status["slots"]["max"].as_u64().unwrap() - 1);
        status["profiles"][PROVIDER]["slots"]["free"] = json!(1);
        status["profiles"][PROVIDER]["slots"]["busy"] = json!(3);
    }
    h.miner.release_headers.notify_one();
    let response = tokio::time::timeout(Duration::from_secs(2), request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 200);
    wait_for_call(&h.node, "sell", 2).await;
    assert!(h.miner.post_header_reads.load(Ordering::SeqCst) >= 1);
    assert!(
        h.miner.sender.lock().unwrap().is_some(),
        "inference body remains open"
    );
    assert_eq!(h.miner.premature_reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn p8_last_global_slot_withdraws_before_headers_then_authoritative_status_replaces_debit() {
    last_slot_is_withdrawn_before_headers(1, 4).await;
}

#[tokio::test]
async fn p8_last_profile_slot_withdraws_before_headers_then_authoritative_status_replaces_debit() {
    last_slot_is_withdrawn_before_headers(4, 1).await;
}

#[tokio::test]
async fn p10_transport_failure_releases_reserve_and_preserves_used_n_while_chain_is_stalled() {
    // 210 funding minus deal fees (2 rent + 3 payout) leaves exactly 205:
    // reserve 200 plus one request's network fees 2 + 3.
    let h = Harness::start(1, 1).await;
    // T §10.6: a refusal after the reservation releases the number.
    // The following failures must still reach inference with the chain stalled.
    let reads = h.miner.status_reads.load(Ordering::SeqCst);
    h.miner.refused_not_ready.store(true, Ordering::SeqCst);
    assert_eq!(h.request(1).await.status(), 503);
    assert_eq!(h.miner.infer_calls.load(Ordering::SeqCst), 1);
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let changed = h.miner.status_changed.notified();
            if h.miner.status_reads.load(Ordering::SeqCst) >= reads + 2 {
                break;
            }
            changed.await;
        }
    })
    .await
    .expect("the refusal is classified");
    h.miner.refused_not_ready.store(false, Ordering::SeqCst);
    h.tasks[0].abort();
    h.node.stall.store(true, Ordering::SeqCst);
    let first = tokio::time::timeout(Duration::from_secs(1), h.request(1))
        .await
        .expect("transport failure must return without chain recovery");
    assert_eq!(first.status(), 503);
    assert_eq!(
        first.json::<Value>().await.unwrap()["error"]["code"],
        "not_ready"
    );
    tokio::time::timeout(Duration::from_secs(1), h.node.stalled_read.notified())
        .await
        .expect("control-plane chain read is explicitly held pending");
    assert!(h.node.stall.load(Ordering::SeqCst));

    // Each call creates a new TCP connection; the cached chain clock/view and
    // registration are valid throughout these short local requests.
    let second = tokio::time::timeout(Duration::from_secs(1), h.request(2))
        .await
        .expect("released reserve must be reusable before chain recovery");
    assert_eq!(
        second.status(),
        503,
        "completed uncertified transport failure must not retain 205 and produce 402"
    );
    assert_eq!(
        second.json::<Value>().await.unwrap()["error"]["code"],
        "not_ready"
    );
    assert!(h.node.stall.load(Ordering::SeqCst));
    let replay = tokio::time::timeout(Duration::from_secs(1), h.request(1))
        .await
        .expect("used request replay must be rejected from local state");
    assert_eq!(replay.status(), 410);
    assert_eq!(
        replay.json::<Value>().await.unwrap()["error"]["code"],
        "closed"
    );
    assert!(h.node.stall.load(Ordering::SeqCst));

    // Chain recovery is cleanup only, strictly after all accounting/replay assertions.
    h.node.stall.store(false, Ordering::SeqCst);
    h.node.resume.notify_waiters();
    assert!(
        h.runtime.refresh().await.is_err(),
        "test miner remains disconnected"
    );
}

#[tokio::test]
async fn p10_completed_uncertified_body_releases_reserve_before_chain_recovery() {
    // The same 210 funding leaves exactly one 205-cost request. Only this case
    // enables the completed-response mode; all original five tests keep theirs.
    let h = Harness::start(1, 1).await;
    h.miner
        .completed_no_certificate
        .store(true, Ordering::SeqCst);
    let initial_status_reads = h.miner.status_reads.load(Ordering::SeqCst);
    h.node.stall.store(true, Ordering::SeqCst);
    let first = tokio::time::timeout(Duration::from_secs(1), h.request(1))
        .await
        .expect("completed upstream failure must not wait for chain recovery");
    assert_eq!(first.status(), 503);
    assert!(first.headers().get("miner-request-id").is_none());
    let first_body = tokio::time::timeout(Duration::from_secs(1), first.json::<Value>())
        .await
        .expect("uncertified response body must finish while chain reads are stalled")
        .unwrap();
    assert_eq!(first_body["error"]["code"], "fixture_no_certificate");
    assert!(first_body["error"].get("metadata").is_none());
    assert_eq!(h.miner.infer_calls.load(Ordering::SeqCst), 1);

    // One status read follows headers; the other follows body delivery and
    // certificate classification. Seeing both makes this accounting assertion
    // independent of task scheduling after the buyer finishes consuming bytes.
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let changed = h.miner.status_changed.notified();
            if h.miner.status_reads.load(Ordering::SeqCst) >= initial_status_reads + 2 {
                break;
            }
            changed.await;
        }
    })
    .await
    .expect("completed body must reach post-classification status refresh");
    tokio::time::timeout(Duration::from_secs(1), h.node.stalled_read.notified())
        .await
        .expect("chain control read stays explicitly held");
    assert!(h.node.stall.load(Ordering::SeqCst));

    let second = tokio::time::timeout(Duration::from_secs(1), h.request(2))
        .await
        .expect("released uncertified-body reserve must be reusable while chain is stalled");
    assert_eq!(
        second.status(),
        503,
        "completed uncertified body must release 205 locally instead of returning 402"
    );
    assert_eq!(
        second.json::<Value>().await.unwrap()["error"]["code"],
        "fixture_no_certificate"
    );
    assert_eq!(
        h.miner.infer_calls.load(Ordering::SeqCst),
        2,
        "request two must actually reach the local miner, not fail seller readiness"
    );
    assert!(h.node.stall.load(Ordering::SeqCst));

    let replay = tokio::time::timeout(Duration::from_secs(1), h.request(1))
        .await
        .expect("request number replay is decided locally during the chain stall");
    assert_eq!(replay.status(), 410);
    assert_eq!(
        replay.json::<Value>().await.unwrap()["error"]["code"],
        "closed"
    );
    assert_eq!(h.miner.infer_calls.load(Ordering::SeqCst), 2);
    assert!(h.node.stall.load(Ordering::SeqCst));

    // Unblock only for cleanup, after every accounting and replay assertion.
    h.node.stall.store(false, Ordering::SeqCst);
    h.node.resume.notify_waiters();
    h.runtime.refresh().await.unwrap();
}

/// `TEE_Market.md` P10: an answer of the miner cut before its head is an unknown outcome, not
/// evidence of a refusal before admission. The request keeps its claim while the chain is stalled:
/// its cost stays held, so the next request of the one-request funding gets `402`, and its number
/// stays used; no receipt read, `DELETE` or invoice follows.
#[tokio::test]
async fn p10_an_answer_cut_before_its_head_keeps_its_claim() {
    // The same 210 funding leaves exactly one 205-cost request.
    let h = Harness::start(1, 1).await;
    h.miner.cut_before_head.store(true, Ordering::SeqCst);
    h.node.stall.store(true, Ordering::SeqCst);
    let first = tokio::time::timeout(Duration::from_secs(1), h.request(1))
        .await
        .expect("a cut answer must return without chain recovery");
    assert_eq!(first.status(), 503);
    assert_eq!(
        first.json::<Value>().await.unwrap()["error"]["code"],
        "not_ready"
    );
    assert_eq!(h.miner.infer_calls.load(Ordering::SeqCst), 1);

    let second = tokio::time::timeout(Duration::from_secs(1), h.request(2))
        .await
        .expect("the held cost is decided locally while the chain is stalled");
    assert_eq!(second.status(), 402, "the cut request keeps its 205");
    let replay = tokio::time::timeout(Duration::from_secs(1), h.request(1))
        .await
        .expect("request number replay is decided locally");
    assert_eq!(replay.status(), 410);
    assert_eq!(h.miner.infer_calls.load(Ordering::SeqCst), 1);

    // Unblock only for cleanup, after the accounting assertions.
    h.node.stall.store(false, Ordering::SeqCst);
    h.node.resume.notify_waiters();
    h.runtime.refresh().await.unwrap();
    assert_eq!(h.miner.receipt_calls.load(Ordering::SeqCst), 0);
    assert!(!h
        .node
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|call| call.method == "invoice"));
}

/// `TEE_Market.md` P10, T section 10.6 step 2: the miner's receipt-free `503 not_ready` is a
/// definitive refusal before admission. The provisional claim is released at once while the chain
/// is stalled: the next request of the one-request funding reaches the miner, and the refused
/// number is not consumed, so the buyer may send it again.
#[tokio::test]
async fn p10_a_receipt_free_not_ready_releases_the_claim_and_keeps_n_free() {
    // The same 210 funding leaves exactly one 205-cost request.
    let h = Harness::start(1, 1).await;
    h.miner.refused_not_ready.store(true, Ordering::SeqCst);
    h.node.stall.store(true, Ordering::SeqCst);
    for (n, calls) in [(1, 1), (2, 2), (1, 3)] {
        let reads = h.miner.status_reads.load(Ordering::SeqCst);
        let response = tokio::time::timeout(Duration::from_secs(1), h.request(n))
            .await
            .expect("decided without chain recovery");
        assert_eq!(response.status(), 503, "request {n}");
        assert_eq!(
            response.json::<Value>().await.unwrap()["error"]["code"],
            "not_ready"
        );
        assert_eq!(h.miner.infer_calls.load(Ordering::SeqCst), calls);
        // The status read after the classification follows the release.
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let changed = h.miner.status_changed.notified();
                if h.miner.status_reads.load(Ordering::SeqCst) >= reads + 2 {
                    break;
                }
                changed.await;
            }
        })
        .await
        .expect("the refusal is classified");
    }
    h.node.stall.store(false, Ordering::SeqCst);
    h.node.resume.notify_waiters();
    h.runtime.refresh().await.unwrap();
    assert_eq!(h.miner.receipt_calls.load(Ordering::SeqCst), 0);
}
