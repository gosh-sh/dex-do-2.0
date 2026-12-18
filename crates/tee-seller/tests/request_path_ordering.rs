//! Production-runtime bounds isolated with a test-only, controlled Unix miner.
//! The real-miner/HTTPS-provider path is independently exercised in tee-miner.
mod support;
use async_trait::async_trait;
use axum::{
    body::{Body, Bytes},
    extract::State,
    http::Response,
    response::IntoResponse,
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
        atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicUsize, Ordering},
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
    /// The streams whose balance was read, in order.
    balance_reads: Mutex<Vec<[u8; 64]>>,
    /// P10: the events that a deal lookup finds; none when empty.
    lookups: Mutex<Vec<Event>>,
    events: Mutex<Vec<Event>>,
    calls: Mutex<Vec<WalletCall>>,
    skew: AtomicI64,
    block_reads: AtomicUsize,
    stall: AtomicBool,
    resume: Notify,
    /// The tool states saved so far when each call was sent.
    saved_before: Mutex<Vec<(String, usize)>>,
    states: Arc<Mutex<Vec<Vec<u8>>>>,
    /// The invoices sent, also seen by the miner double.
    invoices_sent: Arc<AtomicUsize>,
}
impl Node {
    async fn block_time_ms(&self) -> Result<u64, String> {
        // P13: each read shows a newer block; its milliseconds count the reads.
        let reads = self.block_reads.fetch_add(1, Ordering::SeqCst) as u64;
        while self.stall.load(Ordering::SeqCst) {
            self.resume.notified().await;
        }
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
        self.balance_reads.lock().unwrap().push(stream);
        self.balances.of(&stream)
    }
    async fn lookup_deal(&self, _: [u8; 64]) -> Result<ChainUpdate, String> {
        let events = self.lookups.lock().unwrap().clone();
        if !events.is_empty() {
            // A deal lookup does not wait for the stalled event view.
            return Ok(ChainUpdate {
                events,
                block_time_ms: now() * 1000,
            });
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
        let saved = self.states.lock().unwrap().len();
        self.saved_before
            .lock()
            .unwrap()
            .push((call.method.clone(), saved));
        if call.method == "invoice" {
            self.invoices_sent.fetch_add(1, Ordering::SeqCst);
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
    receipt: Mutex<Value>,
    receipt_reads: AtomicUsize,
    /// The receipt reads still to cut halfway (T §10.7).
    receipt_cuts: AtomicUsize,
    receipt_deletes: AtomicUsize,
    /// `GET /v1/status` answers served, each counted once its snapshot is taken.
    status_reads: AtomicUsize,
    accepted: AtomicBool,
    watch_start: AtomicBool,
    premature_reads: AtomicUsize,
    pre_read: Notify,
    states: Arc<Mutex<Vec<Vec<u8>>>>,
    /// T §10.12, §6.1: a status other than 0 fails `PUT /v1/tool/state`
    /// with it, `500 internal` or `413 too_large`; `refused` keeps those bodies.
    refuse_state: AtomicU16,
    refused: Mutex<Vec<Vec<u8>>>,
    /// The next stored `PUT /v1/tool/state` keeps its answer until `release_state`.
    hold_state: AtomicBool,
    release_state: Notify,
    /// `POST /v1/infer` calls.
    infers: AtomicUsize,
    /// A status other than 0: the provider's own error answer that the miner
    /// passes on (T §10.6, step 7).
    provider_status: AtomicU16,
    provider_body: Mutex<Vec<u8>>,
    provider_content_type: Mutex<&'static str>,
    invoices_sent: Arc<AtomicUsize>,
    /// At each receipt `DELETE`: the tool states stored and the invoices sent.
    deleted_at: Mutex<Vec<(usize, usize)>>,
}
async fn infer(State(state): State<Arc<MinerDouble>>) -> Response<Body> {
    state.infers.fetch_add(1, Ordering::SeqCst);
    if state.watch_start.load(Ordering::SeqCst) {
        // The old ordering gets a free snapshot here. The corrected ordering
        // cannot read until this POST has acquired the last slot and answered.
        let _ = tokio::time::timeout(Duration::from_millis(100), state.pre_read.notified()).await;
        state.accepted.store(true, Ordering::SeqCst);
        let mut status = state.status.lock().unwrap();
        status["slots"]["free"] = json!(0);
        status["slots"]["busy"] = status["slots"]["max"].clone();
        status["profiles"][PROVIDER]["slots"]["free"] = json!(0);
        status["profiles"][PROVIDER]["slots"]["busy"] = json!(4);
    }
    let provider_status = state.provider_status.load(Ordering::SeqCst);
    if provider_status != 0 {
        return Response::builder()
            .status(provider_status)
            .header("content-type", *state.provider_content_type.lock().unwrap())
            .header("miner-request-id", hex::encode([0x71; 16]))
            .body(Body::from(state.provider_body.lock().unwrap().clone()))
            .unwrap();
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
    let bytes = serde_json::to_vec(&*state.receipt.lock().unwrap()).unwrap();
    let cut = state
        .receipt_cuts
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok();
    let body = if cut {
        // The answer stops halfway and its connection breaks.
        let half = Bytes::from(bytes[..bytes.len() / 2].to_vec());
        Body::from_stream(futures_util::stream::iter([
            Ok(half),
            Err(std::io::Error::other("local test-only cut")),
        ]))
    } else {
        Body::from(bytes)
    };
    Response::builder()
        .header("content-type", "application/json")
        .body(body)
        .unwrap()
}
async fn delete_receipt(State(state): State<Arc<MinerDouble>>) -> Json<Value> {
    let stored = state.states.lock().unwrap().len();
    let sent = state.invoices_sent.load(Ordering::SeqCst);
    state.deleted_at.lock().unwrap().push((stored, sent));
    state.receipt_deletes.fetch_add(1, Ordering::SeqCst);
    Json(json!({}))
}
/// The receipt of request `n` of `STREAM` with `cert` (T §10.7).
fn receipt(n: u64, cert: Value) -> Value {
    envelope(
        json!({"v":1,"type":"receipt","signer":hex::encode(miner_key()),
        "request_id":hex::encode([0x71;16]),"tool":"seller","context":hex::encode(context(STREAM,n)),
        "profile":PROVIDER,"model":MODEL,"model_reported":"provider/model","upstream_id":"fixture",
        "http_status":200,"stream":true,"complete":true,"stalled":false,"certified":true,
        "input_tokens":10,"cached_tokens":0,"output_tokens":5,"usage":null,"provenance":null,
        "request_sha256":hex::encode([0;32]),"response_sha256":hex::encode([0;32]),
        "started_at":now()*1000,"first_token_at":now()*1000,"finished_at":now()*1000,
        "certificate":cert}),
    )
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
    tls_spki_sha256: [u8; 32],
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
        let mut status = status(1, 1, true);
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
        let states = Arc::new(Mutex::new(Vec::new()));
        let invoices_sent = Arc::new(AtomicUsize::new(0));
        let miner = Arc::new(MinerDouble {
            status: Mutex::new(status),
            sender: Mutex::new(None),
            reply_status,
            reply_body: error_body,
            receipt: Mutex::new(receipt(1, certificate(STREAM, 1, 1))),
            receipt_reads: AtomicUsize::new(0),
            receipt_cuts: AtomicUsize::new(0),
            receipt_deletes: AtomicUsize::new(0),
            status_reads: AtomicUsize::new(0),
            accepted: AtomicBool::new(false),
            watch_start: AtomicBool::new(false),
            premature_reads: AtomicUsize::new(0),
            pre_read: Notify::new(),
            states: states.clone(),
            refuse_state: AtomicU16::new(0),
            refused: Mutex::new(Vec::new()),
            hold_state: AtomicBool::new(false),
            release_state: Notify::new(),
            infers: AtomicUsize::new(0),
            provider_status: AtomicU16::new(0),
            provider_body: Mutex::new(br#"{"error":{"message":"mock status"}}"#.to_vec()),
            provider_content_type: Mutex::new("application/json"),
            invoices_sent: invoices_sent.clone(),
            deleted_at: Mutex::new(Vec::new()),
        });
        let router = Router::new()
            .route(
                "/v1/status",
                get(|State(s): State<Arc<MinerDouble>>| async move {
                    if s.watch_start.load(Ordering::SeqCst) && !s.accepted.load(Ordering::SeqCst) {
                        s.premature_reads.fetch_add(1, Ordering::SeqCst);
                        s.pre_read.notify_one();
                    }
                    let snapshot = s.status.lock().unwrap().clone();
                    s.status_reads.fetch_add(1, Ordering::SeqCst);
                    Json(snapshot)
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
            .route(
                "/v1/tool/state",
                put(
                    |State(s): State<Arc<MinerDouble>>, body: Bytes| async move {
                        let refuse = s.refuse_state.load(Ordering::SeqCst);
                        if refuse != 0 {
                            s.refused.lock().unwrap().push(body.to_vec());
                            let code = if refuse == 413 {
                                "too_large"
                            } else {
                                "internal"
                            };
                            return (
                                http::StatusCode::from_u16(refuse).unwrap(),
                                Json(json!({"error":{"code":code,
                                    "message":"Local test-only refusal"}})),
                            )
                                .into_response();
                        }
                        s.states.lock().unwrap().push(body.to_vec());
                        if s.hold_state.swap(false, Ordering::SeqCst) {
                            s.release_state.notified().await;
                        }
                        Json(json!({})).into_response()
                    },
                ),
            )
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
            .route("/v1/receipts/{id}", get(get_receipt).delete(delete_receipt))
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
        let node = Arc::new(Node {
            states,
            invoices_sent,
            ..Node::default()
        });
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
            event(STREAM, "tee.stream.funded", json!({"amount":211})),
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
            tls_spki_sha256: hash,
        }
    }
    async fn request(&self, n: u64) -> reqwest::Response {
        self.request_to(STREAM, n).await
    }
    async fn request_to(&self, stream: [u8; 64], n: u64) -> reqwest::Response {
        self.try_request_to(stream, n).await.unwrap()
    }
    async fn try_request_to(
        &self,
        stream: [u8; 64],
        n: u64,
    ) -> Result<reqwest::Response, reqwest::Error> {
        self.client
            .post(format!("https://{}/v1/chat/completions", self.address))
            .header("Tee-Deal", hex::encode(stream))
            .header("Tee-Request", n.to_string())
            .header("Tee-Sig", signature(stream))
            .json(&json!({"model":MODEL,"messages":[],"stream":true}))
            .send()
            .await
    }
    /// The invoices the wallet sent.
    fn invoices(&self) -> usize {
        self.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.method == "invoice")
            .count()
    }
    /// Request 1 is answered and its answer read to the end.
    async fn finish_first(&self) {
        let response = self.request(1).await;
        assert_eq!(response.status(), 200);
        let mut body = response.bytes_stream();
        body.next().await.unwrap().unwrap();
        *self.miner.sender.lock().unwrap() = None;
        while body.next().await.is_some() {}
    }
    /// Waits for a refused `PUT /v1/tool/state` that carried the
    /// certificate of request 1.
    async fn refused_first(&self) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !self
                .miner
                .refused
                .lock()
                .unwrap()
                .iter()
                .any(|s| keeps_first(s))
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("a refused PUT carried the certificate");
    }
    /// Waits for the first invoice.
    async fn first_invoice(&self) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.invoices() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("an invoice is sent");
    }
    /// Waits for `count` more reads of the event view.
    async fn reads(&self, count: usize) {
        let reads = self.node.block_reads.load(Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.node.block_reads.load(Ordering::SeqCst) < reads + count {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }
}

/// Whether a tool state keeps the certificate of request 1 (T §10.12).
fn keeps_first(state: &[u8]) -> bool {
    keeps(state, 1)
}

/// Whether a tool state keeps the certificate of request `n` (T §10.12).
fn keeps(state: &[u8], n: u64) -> bool {
    let value: Value = serde_json::from_slice(state).unwrap();
    value["unsent"]
        .as_array()
        .is_some_and(|list| list.iter().any(|item| item["n"] == n))
}

#[tokio::test]
async fn p8_start_snapshot_follows_post_headers_and_withdraws_during_open_body() {
    let h = Harness::start(200).await;
    assert!(h
        .node
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|c| c.method == "sell"));
    h.miner.watch_start.store(true, Ordering::SeqCst);
    let response = h.request(1).await;
    assert_eq!(response.status(), 200);
    let mut body = response.bytes_stream();
    body.next().await.unwrap().unwrap();
    assert!(h.miner.accepted.load(Ordering::SeqCst));
    assert_eq!(
        h.miner.premature_reads.load(Ordering::SeqCst),
        0,
        "request-start status must not precede miner POST acceptance"
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if h.node
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.method == "withdraw")
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("last occupied slot must withdraw its offer while inference body remains open");
    assert!(
        h.miner.sender.lock().unwrap().is_some(),
        "body remains held open"
    );
    assert_eq!(h.miner.receipt_reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn p10_known_deal_transport_failure_returns_before_stalled_chain_and_releases_reserve() {
    let h = Harness::start(200).await;
    h.tasks[0].abort();
    h.node.stall.store(true, Ordering::SeqCst);
    let response = tokio::time::timeout(Duration::from_secs(2), h.request(1))
        .await
        .expect("known-deal transport error must not wait for stalled chain dispatch");
    assert_eq!(response.status(), 503);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["error"]["code"], "not_ready");
    h.node.stall.store(false, Ordering::SeqCst);
    h.node.resume.notify_waiters();
    assert!(
        h.runtime.refresh().await.is_err(),
        "miner remains disconnected"
    );
    // Funding covers exactly one reserve. A second 503 (rather than 402)
    // establishes that queued uncertified completion released that reserve.
    let second = tokio::time::timeout(Duration::from_secs(2), h.request(2))
        .await
        .unwrap();
    assert_eq!(second.status(), 503);
    assert_eq!(
        second.json::<Value>().await.unwrap()["error"]["code"],
        "not_ready"
    );
}

/// M P10, G8, P14: a request for a deal first seen on the request path reads only the deal,
/// never its balance: it is answered `402 not_covered` until a background read brings the
/// balance, and then admitted.
#[tokio::test(flavor = "multi_thread")]
async fn p10_a_deal_first_seen_on_the_request_path_reads_no_balance() {
    const OTHER: [u8; 64] = stream_address(BOOK, 0x2b);
    let h = Harness::start(200).await;
    let mut other = deal_fields(OTHER);
    other["tls_spki_sha256"] = json!(hex::encode(h.tls_spki_sha256));
    other["order_counter"] = json!(2);
    // The chain holds the deal, its handover and its funding; the event view has not read them.
    h.node.lookups.lock().unwrap().extend([
        event(BOOK, "tee.stream.deployed", pack(&other)),
        event(OTHER, "tee.stream.handover", handover()),
    ]);
    h.node
        .balances
        .apply(&[event(OTHER, "tee.stream.funded", json!({"amount":211}))]);
    // The event view stops inside its next read, before it reads balances.
    h.node.stall.store(true, Ordering::SeqCst);
    h.reads(1).await;
    let refused = h.request_to(OTHER, 1).await;
    assert_eq!(refused.status(), 402);
    assert_eq!(
        refused.json::<Value>().await.unwrap()["error"]["code"],
        "not_covered"
    );
    let reads_of_other = || {
        h.node
            .balance_reads
            .lock()
            .unwrap()
            .iter()
            .filter(|stream| **stream == OTHER)
            .count()
    };
    assert_eq!(reads_of_other(), 0, "a balance read on the request path");
    assert_eq!(h.miner.infers.load(Ordering::SeqCst), 0);
    assert_eq!(h.invoices(), 0);
    // The background read brings the balance; the deal's request is then admitted.
    h.node.lookups.lock().unwrap().clear();
    h.node.stall.store(false, Ordering::SeqCst);
    h.node.resume.notify_waiters();
    h.reads(2).await;
    assert!(reads_of_other() > 0);
    let admitted = h.request_to(OTHER, 1).await;
    assert_eq!(admitted.status(), 200);
}

/// M P10 (test specification M09): for a deal the event view has not read,
/// each fact the request-path lookup misses is refused on its own: no
/// deployed event is `401 unknown_deal`, a handover without its deployed
/// event too, and a deployed event without a handover is `410 closed`; a
/// later request of that deal looks the handover up again and passes on to
/// the funds check (`402 not_covered`, its balance not yet read). The miner
/// gets no request.
#[tokio::test(flavor = "multi_thread")]
async fn p10_each_fact_missing_from_the_request_path_lookup_is_refused_on_its_own() {
    let h = Harness::start(200).await;
    let deal = |byte: u8, counter: u64| {
        let address = stream_address(BOOK, byte);
        let mut fields = deal_fields(address);
        fields["tls_spki_sha256"] = json!(hex::encode(h.tls_spki_sha256));
        fields["order_counter"] = json!(counter);
        (address, event(BOOK, "tee.stream.deployed", pack(&fields)))
    };
    let code = |response: reqwest::Response| async move {
        let status = response.status().as_u16();
        let body: Value = response.json().await.unwrap();
        (status, body["error"]["code"].as_str().unwrap().to_string())
    };
    let set = |events: Vec<Event>| *h.node.lookups.lock().unwrap() = events;
    // Neither fact.
    let (none, _) = deal(0x2c, 2);
    set(vec![]);
    assert_eq!(
        code(h.request_to(none, 1).await).await,
        (401, "unknown_deal".into())
    );
    // The handover alone.
    let (no_deployed, _) = deal(0x2d, 3);
    set(vec![event(no_deployed, "tee.stream.handover", handover())]);
    assert_eq!(
        code(h.request_to(no_deployed, 1).await).await,
        (401, "unknown_deal".into())
    );
    // The deployed event alone.
    let (no_handover, deployed) = deal(0x2e, 4);
    set(vec![deployed.clone()]);
    assert_eq!(
        code(h.request_to(no_handover, 1).await).await,
        (410, "closed".into())
    );
    // The handover appears: the next request looks it up again.
    set(vec![
        deployed,
        event(no_handover, "tee.stream.handover", handover()),
    ]);
    assert_eq!(
        code(h.request_to(no_handover, 1).await).await,
        (402, "not_covered".into())
    );
    assert_eq!(h.miner.infers.load(Ordering::SeqCst), 0);
    assert_eq!(h.invoices(), 0);
}

/// M P10: a receipt that cannot be read after admission is an unknown outcome, not evidence
/// of non-execution: the request keeps its claim on the deal's money and its receipt stays.
#[tokio::test(flavor = "multi_thread")]
async fn p10_an_unreadable_receipt_keeps_the_claim_and_its_exposure() {
    let h = Harness::start(200).await;
    *h.miner.receipt.lock().unwrap() = json!({"payload":"","sig":hex::encode([0; 64])});
    h.finish_first().await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while h.miner.receipt_reads.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the receipt is read");
    h.reads(2).await;
    assert_eq!(h.miner.receipt_deletes.load(Ordering::SeqCst), 0);
    // Funding covers exactly one reserve, which request 1 still holds.
    let second = h.request(2).await;
    assert_eq!(second.status(), 402);
    assert_eq!(h.invoices(), 0);
}

/// T §12.1 (TM-17): a receipt whose signed payload was changed after signing, that another key
/// signed, or that the miner key signed for another request's context or another signer is no
/// receipt of this request: no invoice, the receipt stays and the request keeps its claim.
#[tokio::test(flavor = "multi_thread")]
async fn t12_1_an_altered_or_foreign_receipt_is_not_invoiced_and_keeps_the_claim() {
    let signed = receipt(1, certificate(STREAM, 1, 1));
    let payload = STANDARD
        .decode(signed["payload"].as_str().unwrap())
        .unwrap();
    let text = String::from_utf8(payload).unwrap();
    let mut changed = signed.clone();
    let altered = text.replace("\"output_tokens\":5", "\"output_tokens\":6");
    assert_ne!(altered, text);
    changed["payload"] = json!(STANDARD.encode(altered));
    let mut foreign = signed.clone();
    let mut pre = b"tee-miner/v1/receipt\0".to_vec();
    pre.extend_from_slice(text.as_bytes());
    let other = SigningKey::from_bytes(&[0x55; 32]).sign(&Sha256::digest(pre));
    foreign["sig"] = json!(hex::encode(other.to_bytes()));
    let mut fields: Value = serde_json::from_str(&text).unwrap();
    fields["context"] = json!(hex::encode(context(STREAM, 2)));
    let other_context = envelope(fields.clone());
    fields["context"] = json!(hex::encode(context(STREAM, 1)));
    fields["signer"] = json!(hex::encode([0x55; 32]));
    let other_signer = envelope(fields);
    let cases = [
        ("changed", changed),
        ("foreign", foreign),
        ("other_context", other_context),
        ("other_signer", other_signer),
    ];
    for (name, bad) in cases {
        let h = Harness::start(200).await;
        *h.miner.receipt.lock().unwrap() = bad;
        h.finish_first().await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while h.miner.receipt_reads.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the receipt is read");
        h.reads(2).await;
        assert_eq!(h.miner.receipt_deletes.load(Ordering::SeqCst), 0, "{name}");
        // Funding covers exactly one reserve, which request 1 still holds.
        assert_eq!(h.request(2).await.status(), 402, "{name}");
        assert_eq!(h.invoices(), 0, "{name}");
    }
}

/// P3, T §10.12, §15: a finished certificate is kept in the tool state at
/// once, whatever the clock, and saved before the wallet sends its invoice.
async fn finish_with_skew(skew: i64) {
    let h = Harness::start(200).await;
    let response = h.request(1).await;
    assert_eq!(response.status(), 200);
    let mut body = response.bytes_stream();
    body.next().await.unwrap().unwrap();
    // P13: a newer block that the guest clock cannot be set to.
    h.clock.fail.store(skew != 0, Ordering::SeqCst);
    h.node.skew.store(skew, Ordering::SeqCst);
    if skew != 0 {
        // The failed setting comes before the certificate can go out.
        assert!(h.runtime.refresh().await.is_err());
    }
    *h.miner.sender.lock().unwrap() = None;
    while body.next().await.is_some() {}
    drop(body);
    let kept = |states: &[Vec<u8>]| {
        states.iter().position(|state| {
            let value: Value = serde_json::from_slice(state).unwrap();
            value["unsent"]
                .as_array()
                .is_some_and(|list| list.iter().any(|item| item["n"] == 1))
        })
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        while kept(&h.miner.states.lock().unwrap()).is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the certificate is in the tool state");
    if skew != 0 {
        // P13: after the first setting, a failed one stops admission and
        // offers, not the invoice.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let _ = h.runtime.refresh().await;
                if h.node
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|c| c.method == "invoice")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the invoice is sent after a failed setting");
        // Only a successful setting, to a later block, ends the failure.
        h.node.skew.store(1, Ordering::SeqCst);
        h.clock.fail.store(false, Ordering::SeqCst);
    }
    // P13: the next chain read sets the guest clock.
    tokio::time::timeout(Duration::from_secs(skew as u64 + 2), async {
        while h.runtime.refresh().await.is_err() {}
    })
    .await
    .unwrap();
    let saved = h
        .node
        .saved_before
        .lock()
        .unwrap()
        .iter()
        .find(|(method, _)| method == "invoice")
        .map(|(_, saved)| *saved)
        .expect("the invoice is sent");
    let first = kept(&h.miner.states.lock().unwrap()).unwrap();
    assert!(first < saved, "saved before the wallet send");
}

#[tokio::test(flavor = "multi_thread")]
async fn p3_certificate_is_saved_before_its_invoice_is_sent() {
    finish_with_skew(0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn p3_certificate_finished_after_a_failed_setting_is_kept_and_sent() {
    finish_with_skew(10).await;
}

/// P13, P14: a guest clock that cannot be set answers `503 not_ready` until
/// a chain read sets it.
#[tokio::test(flavor = "multi_thread")]
async fn p13_a_guest_clock_that_cannot_be_set_answers_503_not_ready_until_a_read_sets_it() {
    let h = Harness::start(200).await;
    // The newest block is 3 s ahead of the guest clock, which cannot be set.
    h.clock.fail.store(true, Ordering::SeqCst);
    h.node.skew.store(3, Ordering::SeqCst);
    assert!(h.runtime.refresh().await.is_err());
    let response = h.request(1).await;
    assert_eq!(response.status(), 503);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["error"]["code"], "not_ready");
    h.clock.fail.store(false, Ordering::SeqCst);
    h.runtime.refresh().await.unwrap();
    assert_eq!(h.request(1).await.status(), 200);
}

/// P8, T §10.9: a request that ends with a failure certificate makes the
/// seller program read the status; where that status shows the model's
/// latest probe not passed, the model's offer is withdrawn at once.
#[tokio::test]
async fn p8_a_failure_certificate_reads_the_status_and_a_failed_probe_withdraws_at_once() {
    let h = Harness::start(200).await;
    // Free slots stay after this request, so only the probe can withdraw.
    {
        let mut status = h.miner.status.lock().unwrap();
        status["slots"] = json!({"max":256,"busy":0,"free":256,"connections":1024});
        status["profiles"][PROVIDER]["slots"] = json!({"max":4,"busy":0,"free":4});
    }
    h.runtime.refresh().await.unwrap();
    let withdraws = || {
        h.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.method == "withdraw")
            .count()
    };
    let before = withdraws();
    let reads = h.miner.status_reads.load(Ordering::SeqCst);
    let response = h.request(1).await;
    assert_eq!(response.status(), 200);
    let mut body = response.bytes_stream();
    body.next().await.unwrap().unwrap();
    // The status read after the head is served while the probe passed.
    tokio::time::timeout(Duration::from_secs(2), async {
        while h.miner.status_reads.load(Ordering::SeqCst) == reads {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("a status read after the head");
    assert_eq!(withdraws(), before, "no withdraw while the probe passed");
    // The miner starts the probe before it gives out the failure
    // certificate (T §10.9), so the status shows it not passed.
    h.miner.status.lock().unwrap()["profiles"][PROVIDER]["probe"][MODEL]["ok"] = json!(false);
    *h.miner.receipt.lock().unwrap() = receipt(1, certificate(STREAM, 1, 5));
    *h.miner.sender.lock().unwrap() = None;
    while body.next().await.is_some() {}
    tokio::time::timeout(Duration::from_secs(2), async {
        while withdraws() == before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the failure certificate's status read withdraws the offer at once");
    assert_eq!(h.miner.receipt_reads.load(Ordering::SeqCst), 1);
}

/// G1, G2, P10, P12: one deal's request signature is the same for every
/// request of the deal, so the buyer reuses the exact `Tee-Sig` bytes on the
/// HTTPS path. Each number is admitted under it once, each certificate is
/// invoiced once, and a repeated number under the same signature is
/// `410 closed`.
#[tokio::test]
async fn g2_one_signature_admits_many_requests_of_its_deal_each_once() {
    let h = Harness::start(200).await;
    // Free money for three requests of 204 (G3, G8).
    h.node
        .events
        .lock()
        .unwrap()
        .push(event(STREAM, "tee.stream.funded", json!({"amount":1000})));
    h.reads(2).await;
    let sig = signature(STREAM);
    for n in 1..=3 {
        *h.miner.receipt.lock().unwrap() = receipt(n, certificate(STREAM, n, 1));
        let response = h
            .client
            .post(format!("https://{}/v1/chat/completions", h.address))
            .header("Tee-Deal", hex::encode(STREAM))
            .header("Tee-Request", n.to_string())
            .header("Tee-Sig", sig.clone())
            .json(&json!({"model":MODEL,"messages":[],"stream":true}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "request {n}");
        let mut body = response.bytes_stream();
        body.next().await.unwrap().unwrap();
        *h.miner.sender.lock().unwrap() = None;
        while body.next().await.is_some() {}
        tokio::time::timeout(Duration::from_secs(10), async {
            while h.invoices() < n as usize {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the request's certificate is invoiced");
    }
    let repeated = h
        .client
        .post(format!("https://{}/v1/chat/completions", h.address))
        .header("Tee-Deal", hex::encode(STREAM))
        .header("Tee-Request", "2")
        .header("Tee-Sig", sig)
        .json(&json!({"model":MODEL,"messages":[],"stream":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(repeated.status(), 410);
    h.reads(2).await;
    assert_eq!(h.invoices(), 3);
    assert_eq!(h.miner.infers.load(Ordering::SeqCst), 3);
}

/// T §10.7, P11, P12: a receipt read cut in transfer is read again at the
/// next read of the event view; its request gets one invoice, and the
/// receipt is deleted in the miner once.
#[tokio::test(flavor = "multi_thread")]
async fn p12_a_cut_receipt_read_is_read_again_and_invoiced_once() {
    let h = Harness::start(200).await;
    h.miner.receipt_cuts.store(1, Ordering::SeqCst);
    let response = h.request(1).await;
    assert_eq!(response.status(), 200);
    let mut body = response.bytes_stream();
    body.next().await.unwrap().unwrap();
    *h.miner.sender.lock().unwrap() = None;
    while body.next().await.is_some() {}
    drop(body);
    let invoices = || {
        h.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.method == "invoice")
            .count()
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while invoices() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the certificate of a cut read is invoiced");
    // Two more reads of the event view send nothing more.
    let reads = h.node.block_reads.load(Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(10), async {
        while h.node.block_reads.load(Ordering::SeqCst) < reads + 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(invoices(), 1);
    assert_eq!(h.miner.receipt_reads.load(Ordering::SeqCst), 2);
    assert_eq!(h.miner.receipt_deletes.load(Ordering::SeqCst), 1);
}

/// P3, T §10.12, §15: an invoice is sent only after a tool state that keeps
/// its certificate was stored, and its receipt is deleted in the miner only
/// after that send (§10.7). While the miner fails the `PUT`, both wait; a
/// dispatch after a stored `PUT` sends the invoice once and then deletes.
#[tokio::test(flavor = "multi_thread")]
async fn p3_an_invoice_waits_while_its_tool_state_is_not_stored() {
    let h = Harness::start(200).await;
    h.miner.refuse_state.store(500, Ordering::SeqCst);
    h.finish_first().await;
    h.refused_first().await;
    h.reads(2).await;
    assert_eq!(h.invoices(), 0, "an invoice without a stored state");
    assert_eq!(h.miner.receipt_reads.load(Ordering::SeqCst), 1);
    assert_eq!(
        h.miner.receipt_deletes.load(Ordering::SeqCst),
        0,
        "a receipt deleted before its certificate was stored"
    );
    h.miner.refuse_state.store(0, Ordering::SeqCst);
    h.first_invoice().await;
    let saved = h
        .node
        .saved_before
        .lock()
        .unwrap()
        .iter()
        .find(|(method, _)| method == "invoice")
        .map(|(_, saved)| *saved)
        .unwrap();
    let first = h
        .miner
        .states
        .lock()
        .unwrap()
        .iter()
        .position(|s| keeps_first(s))
        .unwrap();
    assert!(first < saved, "stored before the wallet send");
    h.reads(2).await;
    assert_eq!(h.invoices(), 1);
    assert_eq!(h.miner.infers.load(Ordering::SeqCst), 1);
    let deleted = h.miner.deleted_at.lock().unwrap().clone();
    assert_eq!(deleted.len(), 1);
    assert!(
        first < deleted[0].0 && deleted[0].1 == 1,
        "deleted after the stored state and the invoice: {deleted:?}"
    );
}

/// T §15, §6.1: a `PUT` refused with `413 too_large` keeps the earlier
/// behavior: the invoice is sent although no stored state keeps it.
#[tokio::test(flavor = "multi_thread")]
async fn p3_a_tool_state_put_refused_as_too_large_does_not_hold_the_invoice() {
    let h = Harness::start(200).await;
    h.miner.refuse_state.store(413, Ordering::SeqCst);
    h.finish_first().await;
    h.first_invoice().await;
    assert!(h
        .miner
        .refused
        .lock()
        .unwrap()
        .iter()
        .any(|s| keeps_first(s)));
    assert!(!h
        .miner
        .states
        .lock()
        .unwrap()
        .iter()
        .any(|s| keeps_first(s)));
}

/// M P10, T §10.7: on a sealing miner a `413 too_large` withholds the invoice and keeps its
/// receipt; once a store fits, the stored record keeps the certificate and the ingress nonce of
/// the send, and the invoice goes out exactly once.
#[tokio::test(flavor = "multi_thread")]
async fn p10_a_sealing_miner_withholds_the_invoice_after_413_until_its_record_is_stored() {
    let h = Harness::start(200).await;
    h.miner.status.lock().unwrap()["sealed"] = json!(true);
    h.runtime.refresh().await.unwrap();
    h.miner.refuse_state.store(413, Ordering::SeqCst);
    h.finish_first().await;
    h.refused_first().await;
    h.reads(3).await;
    assert_eq!(h.invoices(), 0, "an invoice sent without a stored record");
    assert!(h.runtime.kept_receipt(&STREAM, 1).is_some());
    assert_eq!(h.miner.receipt_deletes.load(Ordering::SeqCst), 0);
    h.miner.refuse_state.store(0, Ordering::SeqCst);
    h.first_invoice().await;
    h.reads(3).await;
    assert_eq!(h.invoices(), 1);
    let saved = h
        .node
        .saved_before
        .lock()
        .unwrap()
        .iter()
        .find(|(method, _)| method == "invoice")
        .map(|(_, saved)| *saved)
        .unwrap();
    let states = h.miner.states.lock().unwrap();
    let record: Value = serde_json::from_slice(&states[saved - 1]).unwrap();
    let record = record["unsent"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["n"] == 1)
        .cloned()
        .expect("the stored state before the send keeps the certificate");
    assert!(record["nonce"].as_u64().is_some(), "{record}");
}

/// T §15, P10, P14: while the miner refuses the tool state with `413 too_large`, the seller
/// program still sends each certificate, which lives only in its memory, and answers every new
/// request of every deal `503 not_ready`. It tries a store only when its state shrinks, never when
/// it grows, here when the stream records a kept certificate, and admits requests again once that
/// store succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn t15_a_state_refused_as_too_large_stops_admission_until_a_store_succeeds() {
    const OTHER: [u8; 64] = stream_address(BOOK, 0x2a);
    let h = Harness::start(200).await;
    // A second deal of this seller, and funding for three requests of the first.
    let mut other = deal_fields(OTHER);
    other["tls_spki_sha256"] = json!(hex::encode(h.tls_spki_sha256));
    other["order_counter"] = json!(2);
    h.node.events.lock().unwrap().extend([
        event(BOOK, "tee.stream.deployed", pack(&other)),
        event(OTHER, "tee.stream.funded", json!({"amount":211})),
        event(OTHER, "tee.stream.handover", handover()),
        event(STREAM, "tee.stream.funded", json!({"amount":800})),
    ]);
    h.reads(2).await;
    h.miner.refuse_state.store(413, Ordering::SeqCst);
    // Requests 1 and 2 run; the miner double answers one at a time, so the
    // second ends the first answer.
    let first = h.request(1).await;
    assert_eq!(first.status(), 200);
    let mut first = first.bytes_stream();
    first.next().await.unwrap().unwrap();
    let second = h.request(2).await;
    assert_eq!(second.status(), 200);
    let mut second = second.bytes_stream();
    second.next().await.unwrap().unwrap();
    while first.next().await.is_some() {}
    drop(first);
    h.refused_first().await;
    h.first_invoice().await;
    let stored = h.miner.states.lock().unwrap().len();
    for (stream, n) in [(OTHER, 1), (STREAM, 3)] {
        let refused = h.request_to(stream, n).await;
        assert_eq!(refused.status(), 503);
        assert_eq!(
            refused.json::<Value>().await.unwrap()["error"]["code"],
            "not_ready"
        );
    }
    assert_eq!(h.miner.infers.load(Ordering::SeqCst), 2);
    // Request 2 ends: its certificate is sent, and the grown state is not
    // stored.
    *h.miner.receipt.lock().unwrap() = receipt(2, certificate(STREAM, 2, 1));
    *h.miner.sender.lock().unwrap() = None;
    while second.next().await.is_some() {}
    drop(second);
    tokio::time::timeout(Duration::from_secs(10), async {
        while h.invoices() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the second certificate is sent");
    h.reads(2).await;
    assert!(
        !h.miner.refused.lock().unwrap().iter().any(|s| keeps(s, 2)),
        "a grown state was stored"
    );
    // The miner would now take the state, but nothing shrank: requests stay
    // refused.
    h.miner.refuse_state.store(0, Ordering::SeqCst);
    h.reads(2).await;
    assert_eq!(h.miner.states.lock().unwrap().len(), stored);
    assert_eq!(h.request(3).await.status(), 503);
    // The stream records certificate 1: the state shrinks and is stored.
    h.node.events.lock().unwrap().push(event(
        BOOK,
        "tee.request.closed",
        closed(STREAM, 1, 1, 200),
    ));
    tokio::time::timeout(Duration::from_secs(10), async {
        while h.miner.states.lock().unwrap().len() == stored {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the smaller state is stored");
    let last = h.miner.states.lock().unwrap().last().unwrap().clone();
    assert!(!keeps(&last, 1) && keeps(&last, 2));
    // The seller program takes the store's answer right after the miner
    // stored it; from then on the requests of both deals are admitted.
    let admitted = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let response = h.request_to(OTHER, 1).await;
            if response.status() != 503 {
                return response.status();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a stored state admits requests again");
    assert_eq!(admitted, 200);
    assert_eq!(h.request(3).await.status(), 200);
    assert_eq!(h.miner.infers.load(Ordering::SeqCst), 4);
}

/// T §15: a certificate that finishes while the miner stores the state that ends a `413` refusal
/// is stored next, so a restart loses no invoice of a finished request.
#[tokio::test(flavor = "multi_thread")]
async fn t15_a_certificate_finished_while_the_refusal_ends_is_stored_next() {
    let h = Harness::start(200).await;
    let funded = event(STREAM, "tee.stream.funded", json!({"amount":800}));
    h.node.events.lock().unwrap().push(funded);
    h.reads(2).await;
    h.miner.refuse_state.store(413, Ordering::SeqCst);
    let first = h.request(1).await;
    assert_eq!(first.status(), 200);
    let mut first = first.bytes_stream();
    first.next().await.unwrap().unwrap();
    let second = h.request(2).await;
    assert_eq!(second.status(), 200);
    let mut second = second.bytes_stream();
    second.next().await.unwrap().unwrap();
    while first.next().await.is_some() {}
    drop(first);
    h.refused_first().await;
    h.first_invoice().await;
    // The stream records certificate 1: the smaller state is stored, and the
    // miner holds its answer.
    h.miner.hold_state.store(true, Ordering::SeqCst);
    h.miner.refuse_state.store(0, Ordering::SeqCst);
    let stored = h.miner.states.lock().unwrap().len();
    h.node.events.lock().unwrap().push(event(
        BOOK,
        "tee.request.closed",
        closed(STREAM, 1, 1, 200),
    ));
    tokio::time::timeout(Duration::from_secs(10), async {
        while h.miner.states.lock().unwrap().len() == stored {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the smaller state is stored");
    let held = h.miner.states.lock().unwrap().last().unwrap().clone();
    assert!(!keeps(&held, 1) && !keeps(&held, 2));
    // Request 2 ends while that answer is held.
    *h.miner.receipt.lock().unwrap() = receipt(2, certificate(STREAM, 2, 1));
    *h.miner.sender.lock().unwrap() = None;
    while second.next().await.is_some() {}
    drop(second);
    tokio::time::timeout(Duration::from_secs(10), async {
        while h.miner.receipt_reads.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the receipt of request 2 is read");
    h.miner.release_state.notify_one();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !h.miner.states.lock().unwrap().iter().any(|s| keeps(s, 2)) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the certificate of request 2 is stored");
}

/// T §10.7: a 413 still lets the invoice go out, but its receipt waits
/// until the miner stores a state with the certificate or the stream records it.
async fn invoice_with_a_memory_only_certificate(h: &Harness) {
    h.miner.refuse_state.store(413, Ordering::SeqCst);
    h.finish_first().await;
    h.first_invoice().await;
    h.runtime.refresh().await.unwrap();
    assert_eq!(h.invoices(), 1);
    assert!(h.runtime.kept_receipt(&STREAM, 1).is_some());
    assert!(!h
        .miner
        .states
        .lock()
        .unwrap()
        .iter()
        .any(|s| keeps_first(s)));
    assert_eq!(
        h.miner.receipt_deletes.load(Ordering::SeqCst),
        0,
        "the certificate is only in seller memory"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn t10_7_after_413_the_receipt_waits_for_a_stored_certificate() {
    let h = Harness::start(200).await;
    h.node
        .events
        .lock()
        .unwrap()
        .push(event(STREAM, "tee.stream.funded", json!({"amount":800})));
    h.runtime.refresh().await.unwrap();

    // Keep a refusal for request 2 while the miner still accepts stores.
    *h.miner.receipt.lock().unwrap() = receipt(2, certificate(STREAM, 2, 5));
    let second = h.request(2).await;
    assert_eq!(second.status(), 200);
    let mut second = second.bytes_stream();
    second.next().await.unwrap().unwrap();
    *h.miner.sender.lock().unwrap() = None;
    while second.next().await.is_some() {}
    drop(second);
    tokio::time::timeout(Duration::from_secs(10), async {
        while h.miner.receipt_deletes.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the stored refusal's receipt is deleted");
    assert!(h.runtime.kept_receipt(&STREAM, 2).is_some());
    // The mock reuses its receipt ID. Count deletes for request 1 from here.
    h.miner.deleted_at.lock().unwrap().clear();
    h.miner.receipt_deletes.store(0, Ordering::SeqCst);
    *h.miner.receipt.lock().unwrap() = receipt(1, certificate(STREAM, 1, 1));

    invoice_with_a_memory_only_certificate(&h).await;
    h.miner.refuse_state.store(0, Ordering::SeqCst);
    h.runtime.refresh().await.unwrap();
    assert_eq!(
        h.miner.receipt_deletes.load(Ordering::SeqCst),
        0,
        "a store waits for the state to shrink"
    );
    h.node
        .events
        .lock()
        .unwrap()
        .push(event(BOOK, "tee.request.closed", closed(STREAM, 2, 5, 0)));
    h.runtime.refresh().await.unwrap();

    let states = h.miner.states.lock().unwrap();
    let deleted = h.miner.deleted_at.lock().unwrap();
    assert_eq!(deleted.len(), 1);
    assert!(keeps_first(&states[deleted[0].0 - 1]));
    assert!(!keeps(&states[deleted[0].0 - 1], 2));
    assert_eq!(deleted[0].1, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn t10_7_after_413_the_receipt_can_be_deleted_when_the_stream_records_it() {
    let h = Harness::start(200).await;
    invoice_with_a_memory_only_certificate(&h).await;
    h.node.events.lock().unwrap().push(event(
        BOOK,
        "tee.request.closed",
        json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET),
            "n":1,"status":1,"amount":"10"}),
    ));
    h.reads(2).await;
    h.runtime.refresh().await.unwrap();

    assert!(h.runtime.kept_receipt(&STREAM, 1).is_none());
    assert!(!h
        .miner
        .states
        .lock()
        .unwrap()
        .iter()
        .any(|s| keeps_first(s)));
    assert_eq!(h.miner.receipt_deletes.load(Ordering::SeqCst), 1);
}

/// T §15, §10.7: a seller program that stops after the receipt read and
/// before a stored state keeps the certificate leaves the receipt in the
/// miner.
#[tokio::test(flavor = "multi_thread")]
async fn t15_a_stop_before_the_stored_state_leaves_the_receipt_in_the_miner() {
    let mut h = Harness::start(200).await;
    h.miner.refuse_state.store(500, Ordering::SeqCst);
    h.finish_first().await;
    h.refused_first().await;
    h.reads(2).await;
    // The seller program stops.
    h.tasks[1].abort();
    assert!((&mut h.tasks[1]).await.unwrap_err().is_cancelled());
    assert_eq!(h.miner.receipt_reads.load(Ordering::SeqCst), 1);
    assert_eq!(
        h.miner.receipt_deletes.load(Ordering::SeqCst),
        0,
        "the miner keeps the receipt"
    );
    assert_eq!(h.invoices(), 0);
}

/// T §10.6, §10.7, P12: an inference answer that breaks after its head is
/// settled from its receipt: one inference, one receipt read, one invoice.
#[tokio::test(flavor = "multi_thread")]
async fn p12_an_inference_answer_cut_after_its_head_is_invoiced_once_from_its_receipt() {
    let h = Harness::start(200).await;
    let response = h.request(1).await;
    assert_eq!(response.status(), 200);
    let mut body = response.bytes_stream();
    body.next().await.unwrap().unwrap();
    let sender = h.miner.sender.lock().unwrap().take().unwrap();
    sender
        .send(Err(std::io::Error::other("local test-only cut")))
        .await
        .unwrap();
    drop(sender);
    while let Some(chunk) = body.next().await {
        if chunk.is_err() {
            break;
        }
    }
    drop(body);
    tokio::time::timeout(Duration::from_secs(10), async {
        while h.invoices() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the certificate of a cut answer is invoiced");
    h.reads(2).await;
    assert_eq!(h.invoices(), 1);
    assert_eq!(h.miner.infers.load(Ordering::SeqCst), 1);
    assert_eq!(h.miner.receipt_reads.load(Ordering::SeqCst), 1);
    assert_eq!(h.miner.receipt_deletes.load(Ordering::SeqCst), 1);
}

/// M P14, T §10.6 step 7, §8.2: the provider's own `429` to an admitted attempt
/// reaches the buyer with that status and the TMU3 refusal certificate of its
/// receipt in `error.metadata.certificate`, as C5 reads it; P12 sends the
/// same certificate as the request's refusal.
#[tokio::test(flavor = "multi_thread")]
async fn p14_a_provider_refusal_of_an_admitted_attempt_carries_its_certificate() {
    let h = Harness::start(200).await;
    h.miner.provider_status.store(429, Ordering::SeqCst);
    // The certificate of status 4 with the provider's status as its code (T §12.3).
    let mut preimage =
        hex::decode(certificate(STREAM, 1, 4)["preimage"].as_str().unwrap()).unwrap();
    preimage[121..123].copy_from_slice(&429u16.to_be_bytes());
    let sig = SigningKey::from_bytes(&MINER_SEED).sign(&Sha256::digest(&preimage));
    let cert = json!({"preimage":hex::encode(&preimage),"sig":hex::encode(sig.to_bytes())});
    let signed = receipt(1, cert.clone());
    let mut payload: Value = serde_json::from_slice(
        &STANDARD
            .decode(signed["payload"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    payload["http_status"] = json!(429);
    payload["certified"] = json!(false);
    *h.miner.receipt.lock().unwrap() = envelope(payload);
    let response = h.request(1).await;
    assert_eq!(response.status(), 429);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"]["metadata"]["certificate"], cert, "{body}");
    assert_eq!(preimage[120], 4);
    assert_eq!(body["error"]["metadata"]["provider_code"], 429);
    assert!(body["error"]["metadata"]["raw"]
        .as_str()
        .is_some_and(|raw| raw.contains("mock status")));
    let refusals = || {
        h.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.method == "refusal")
            .count()
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while refusals() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the refusal certificate is sent");
    assert_eq!(h.miner.receipt_reads.load(Ordering::SeqCst), 1);
}

/// An admitted provider response may contain a field named certificate. Only
/// a valid TMU3 refusal for the original admission can bypass receipt opening.
#[tokio::test(flavor = "multi_thread")]
async fn p14_provider_cannot_supply_a_fake_refusal_certificate() {
    let h = Harness::start(200).await;
    h.miner.provider_status.store(502, Ordering::SeqCst);
    // Correct shape and a real signature, but for another request number.
    let fake = certificate(STREAM, 2, 4);
    *h.miner.provider_body.lock().unwrap() = serde_json::to_vec(&json!({
        "error": {"message": "provider error", "metadata": {"certificate": fake}}
    }))
    .unwrap();
    let mut preimage =
        hex::decode(certificate(STREAM, 1, 4)["preimage"].as_str().unwrap()).unwrap();
    preimage[121..123].copy_from_slice(&502u16.to_be_bytes());
    let sig = SigningKey::from_bytes(&MINER_SEED).sign(&Sha256::digest(&preimage));
    let cert = json!({"preimage":hex::encode(&preimage),"sig":hex::encode(sig.to_bytes())});
    let signed = receipt(1, cert.clone());
    let mut payload: Value = serde_json::from_slice(
        &STANDARD
            .decode(signed["payload"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    payload["http_status"] = json!(502);
    payload["certified"] = json!(false);
    *h.miner.receipt.lock().unwrap() = envelope(payload);
    let response = h.request(1).await;
    assert_eq!(response.status(), 502);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"]["metadata"]["certificate"], cert, "{body}");
    assert_eq!(h.miner.receipt_reads.load(Ordering::SeqCst), 1);
}

/// The receipt of request 1 for a provider answer with `status`: uncertified,
/// with the refusal certificate of status 4 and the provider's status as its
/// code (T §12.3), or none.
fn provider_refusal(status: u16, refused: bool) -> (Value, Value) {
    let mut preimage =
        hex::decode(certificate(STREAM, 1, 4)["preimage"].as_str().unwrap()).unwrap();
    preimage[121..123].copy_from_slice(&status.to_be_bytes());
    let sig = SigningKey::from_bytes(&MINER_SEED).sign(&Sha256::digest(&preimage));
    let cert = json!({"preimage":hex::encode(&preimage),"sig":hex::encode(sig.to_bytes())});
    let signed = receipt(1, cert.clone());
    let mut payload: Value = serde_json::from_slice(
        &STANDARD
            .decode(signed["payload"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    payload["http_status"] = json!(status);
    payload["certified"] = json!(false);
    if !refused {
        payload["certificate"] = Value::Null;
    }
    (envelope(payload), cert)
}

/// M P14 and T §10.6, Concurrency: a cut receipt read must not turn an
/// admitted refusal into an uncertified answer or wait for the event view.
#[tokio::test(flavor = "multi_thread")]
async fn p14_a_failed_receipt_read_does_not_hold_the_answer_for_the_event_view() {
    let h = Harness::start(200).await;
    h.miner.provider_status.store(429, Ordering::SeqCst);
    let (receipt, cert) = provider_refusal(429, true);
    *h.miner.receipt.lock().unwrap() = receipt;
    h.miner.receipt_cuts.store(1, Ordering::SeqCst);
    h.node.stall.store(true, Ordering::SeqCst);
    let body = tokio::time::timeout(Duration::from_secs(5), async {
        let response = h.request(1).await;
        assert_eq!(response.status(), 429);
        response.json::<Value>().await.unwrap()
    })
    .await
    .expect("the answer does not wait for the stalled event view");
    assert_eq!(body["error"]["metadata"]["certificate"], cert);
    h.node.stall.store(false, Ordering::SeqCst);
    h.node.resume.notify_waiters();
    let refusals = || {
        h.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.method == "refusal")
            .count()
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while refusals() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the refusal certificate is sent after delivery");
    assert_eq!(h.miner.receipt_reads.load(Ordering::SeqCst), 2);
}

/// M P14/P10: when neither local read can obtain the original certificate,
/// even an apparent provider-supplied certificate is not a complete response.
/// Settlement still uses the original receipt after the event view recovers.
#[tokio::test(flavor = "multi_thread")]
async fn p14_unavailable_receipt_fails_delivery_and_preserves_the_original() {
    let h = Harness::start(200).await;
    h.miner.provider_status.store(429, Ordering::SeqCst);
    let fake = certificate(STREAM, 2, 4);
    *h.miner.provider_body.lock().unwrap() = serde_json::to_vec(&json!({
        "error": {"metadata": {"certificate": fake}}
    }))
    .unwrap();
    let (receipt, _) = provider_refusal(429, true);
    *h.miner.receipt.lock().unwrap() = receipt;
    h.miner.receipt_cuts.store(usize::MAX, Ordering::SeqCst);
    h.node.stall.store(true, Ordering::SeqCst);
    let failed = tokio::time::timeout(Duration::from_secs(5), async {
        match h.try_request_to(STREAM, 1).await {
            Err(_) => true,
            Ok(response) => response.bytes().await.is_err(),
        }
    })
    .await
    .expect("buyer delivery does not wait for the event view");
    assert!(failed, "an uncertified admitted refusal was delivered");
    assert!(h.miner.receipt_reads.load(Ordering::SeqCst) >= 2);
    assert_eq!(h.miner.receipt_deletes.load(Ordering::SeqCst), 0);
    assert_eq!(h.invoices(), 0);

    h.miner.receipt_cuts.store(0, Ordering::SeqCst);
    h.node.stall.store(false, Ordering::SeqCst);
    h.node.resume.notify_waiters();
    let refusals = || {
        h.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.method == "refusal")
            .count()
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while refusals() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the original refusal is settled after recovery");
    assert_eq!(refusals(), 1);
}

/// M P14/P10: a signed envelope without the required refusal certificate
/// does not authorize either an uncertified answer or release of the original.
#[tokio::test(flavor = "multi_thread")]
async fn p14_a_receipt_without_a_refusal_certificate_is_not_a_complete_answer() {
    let h = Harness::start(200).await;
    h.miner.provider_status.store(429, Ordering::SeqCst);
    let (receipt, _) = provider_refusal(429, false);
    *h.miner.receipt.lock().unwrap() = receipt;
    let failed = tokio::time::timeout(Duration::from_secs(5), async {
        match h.try_request_to(STREAM, 1).await {
            Err(_) => true,
            Ok(response) => response.bytes().await.is_err(),
        }
    })
    .await
    .expect("a malformed refusal fails delivery");
    assert!(
        failed,
        "a receipt without a refusal certificate was delivered"
    );
    h.reads(2).await;
    assert_eq!(h.miner.receipt_deletes.load(Ordering::SeqCst), 0);
    assert_eq!(h.invoices(), 0);
    assert_eq!(
        h.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.method == "refusal")
            .count(),
        0
    );
}

/// T §10.6, step 7, M P11: a held answer whose authentic certificate is
/// already carried keeps the miner's `Content-Type` and exact bytes.
#[tokio::test(flavor = "multi_thread")]
async fn p14_an_unrewritten_held_answer_keeps_its_content_type() {
    let h = Harness::start(200).await;
    h.miner.provider_status.store(429, Ordering::SeqCst);
    *h.miner.provider_content_type.lock().unwrap() = "text/plain";
    let (receipt, cert) = provider_refusal(429, true);
    let body = serde_json::to_vec(&json!({
        "error": {"message": "slow down", "metadata": {"certificate": cert}}
    }))
    .unwrap();
    *h.miner.provider_body.lock().unwrap() = body.clone();
    *h.miner.receipt.lock().unwrap() = receipt;
    let response = h.request(1).await;
    assert_eq!(response.status(), 429);
    assert_eq!(response.headers()["content-type"], "text/plain");
    assert_eq!(&response.bytes().await.unwrap()[..], body.as_slice());
}

/// T §17, §11.2 rule 2: the rewritten body of a large provider answer keeps
/// its certificate within the delivery buffer; `raw` is cut to 1 KiB.
#[tokio::test(flavor = "multi_thread")]
async fn p14_a_large_provider_refusal_keeps_its_certificate_within_the_buffer() {
    let h = Harness::start(200).await;
    h.miner.provider_status.store(429, Ordering::SeqCst);
    // Each quote doubles when escaped, so the whole text would exceed 4 MiB.
    *h.miner.provider_body.lock().unwrap() = vec![b'"'; 3 * 1024 * 1024];
    let (receipt, cert) = provider_refusal(429, true);
    *h.miner.receipt.lock().unwrap() = receipt;
    let response = h.request(1).await;
    assert_eq!(response.status(), 429);
    assert_eq!(response.headers()["content-type"], "application/json");
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"]["metadata"]["certificate"], cert);
    assert!(body["error"]["metadata"]["raw"]
        .as_str()
        .is_some_and(|raw| raw.len() == 1024 && raw.bytes().all(|b| b == b'"')));
}
