//! Production-runtime bounds isolated with a test-only, controlled Unix miner.
//! The real-miner/HTTPS-provider path is independently exercised in tee-miner.
#[path = "request_path_ordering/refusal_after_answer.rs"]
mod refusal_after_answer;
mod support;
use async_trait::async_trait;
use axum::{
    body::{Body, Bytes},
    extract::{RawQuery, State},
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
    /// Each balance read of these streams waits for `release_balances`.
    held_balances: Mutex<Vec<[u8; 64]>>,
    release_balances: Notify,
    /// The balance reads that wait now.
    waiting_balances: AtomicUsize,
    blocked: Notify,
    silent: AtomicBool,
    answer: Notify,
    events: Mutex<Vec<Event>>,
    calls: Mutex<Vec<WalletCall>>,
    skew: AtomicI64,
    block_reads: AtomicUsize,
    stall: AtomicBool,
    /// While set, a read of the event view that brings events does not end.
    hold_events: AtomicBool,
    resume: Notify,
    /// The tool states saved so far when each call was sent.
    saved_before: Mutex<Vec<(String, usize)>>,
    states: Arc<Mutex<Vec<Vec<u8>>>>,
    /// The invoices sent, also seen by the miner double.
    invoices_sent: Arc<AtomicUsize>,
}
impl Node {
    async fn answered(&self) {
        if self.silent.load(Ordering::SeqCst) {
            self.blocked.notify_one();
            self.answer.notified().await;
        }
    }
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
        self.answered().await;
        let events = std::mem::take(&mut *self.events.lock().unwrap());
        let events = next_block(events).await;
        self.balances.apply(&events);
        while !events.is_empty() && self.hold_events.load(Ordering::SeqCst) {
            self.resume.notified().await;
        }
        Ok(ChainUpdate {
            events,
            block_time_ms: self.block_time_ms().await?,
        })
    }
    async fn stream_balance(&self, stream: [u8; 64]) -> Option<u128> {
        self.balance_reads.lock().unwrap().push(stream);
        let release = self.release_balances.notified();
        if self.held_balances.lock().unwrap().contains(&stream) {
            self.waiting_balances.fetch_add(1, Ordering::SeqCst);
            release.await;
            self.waiting_balances.fetch_sub(1, Ordering::SeqCst);
        }
        self.balances.of(&stream)
    }
    async fn wallet_send(
        &self,
        wallet: &[u8],
        nonce: u64,
        call: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        assert_eq!(wallet, b"LOCAL TEST-ONLY WALLET FORMAT");
        let saved = self.states.lock().unwrap().len();
        self.saved_before
            .lock()
            .unwrap()
            .push((call.method.clone(), saved));
        if call.method == "invoice" {
            self.events.lock().unwrap().push(event(
                SELLER_WALLET,
                "tee.wallet.sent",
                json!({"nonce":nonce,"to":hex::encode(call.to),"value":call.value.to_string()}),
            ));
            self.invoices_sent.fetch_add(1, Ordering::SeqCst);
        }
        if call.body["provider"] == SECOND_PROVIDER {
            // W1: the wallet's native record of the executed call, which a later read shows.
            let sent =
                json!({"nonce":nonce,"to":hex::encode(call.to),"value":call.value.to_string()});
            let sent = event(SELLER_WALLET, "tee.wallet.sent", sent);
            self.events.lock().unwrap().push(sent);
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
    fits: AtomicUsize,
    refuse_state: AtomicU16,
    refused: Mutex<Vec<Vec<u8>>>,
    /// The next stored `PUT /v1/tool/state` keeps its answer until `release_state`.
    hold_state: AtomicBool,
    release_state: Notify,
    /// `POST /v1/infer` calls.
    infers: AtomicUsize,
    /// The query of each of them.
    queries: Mutex<Vec<String>>,
    /// The next `POST /v1/infer` breaks its connection without an answer.
    reject_once: AtomicBool,
    lose_reply: AtomicBool,
    end_queries: Mutex<Vec<String>>,
    accept_end: AtomicBool,
    /// A status other than 0: the provider's own error answer that the miner
    /// passes on (T §10.6, step 7).
    provider_status: AtomicU16,
    provider_body: Mutex<Vec<u8>>,
    provider_content_type: Mutex<&'static str>,
    invoices_sent: Arc<AtomicUsize>,
    /// At each receipt `DELETE`: the tool states stored and the invoices sent.
    deleted_at: Mutex<Vec<(usize, usize)>>,
    /// The `config` has a second pair, the evidence of whose provider does not come.
    second_pair: tokio::sync::watch::Sender<bool>,
    /// The requests for an offer of that pair, which get no answer.
    silent_offers: AtomicUsize,
    /// The next request of this method and path prefix goes without its answer.
    fault: Mutex<Option<(&'static str, Fault)>>,
}

/// How a request goes without its answer.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// A front answers with this status.
    Status(u16),
    /// The connection breaks before the miner has the request.
    Broken,
    /// The connection breaks after the miner did it.
    Lost,
    /// This request and all others get a 502 until this time.
    Outage(tokio::time::Instant),
}

async fn faults(
    State(miner): State<Arc<MinerDouble>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response<Body> {
    let call = format!("{} {}", request.method(), request.uri().path());
    let fault = {
        let mut fault = miner.fault.lock().unwrap();
        match *fault {
            Some((_, Fault::Outage(end))) => {
                (tokio::time::Instant::now() < end).then_some(Fault::Status(502))
            }
            Some((of, _)) if call.starts_with(of) => fault.take().map(|(_, fault)| fault),
            _ => None,
        }
    };
    match fault {
        None => return next.run(request).await,
        Some(Fault::Status(status)) => {
            let page = Response::builder().status(status);
            return page.body(Body::from("<html>front</html>")).unwrap();
        }
        Some(Fault::Lost) => drop(next.run(request).await),
        Some(_) => {}
    }
    // The server drops the connection of a handler that panics.
    panic!("the connection breaks off");
}
async fn end_infer(
    State(state): State<Arc<MinerDouble>>,
    RawQuery(query): RawQuery,
) -> axum::http::StatusCode {
    state.end_queries.lock().unwrap().push(query.unwrap());
    if state.accept_end.load(Ordering::SeqCst) {
        axum::http::StatusCode::OK
    } else {
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    }
}

async fn infer(State(state): State<Arc<MinerDouble>>, RawQuery(query): RawQuery) -> Response<Body> {
    state.infers.fetch_add(1, Ordering::SeqCst);
    state.queries.lock().unwrap().extend(query);
    if state.reject_once.swap(false, Ordering::SeqCst) {
        return Response::builder()
            .status(503)
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"error":{"code":"not_ready","message":"not ready"}}"#,
            ))
            .unwrap();
    }
    let lost = state.lose_reply.swap(false, Ordering::SeqCst);
    assert!(!lost, "local test-only lost reply");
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
        "http_status":200,"stream":true,"complete":true,"ended_by_seller":false,"certified":true,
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
            fits: AtomicUsize::new(usize::MAX),
            refuse_state: AtomicU16::new(0),
            refused: Mutex::new(Vec::new()),
            hold_state: AtomicBool::new(false),
            release_state: Notify::new(),
            infers: AtomicUsize::new(0),
            queries: Mutex::default(),
            reject_once: AtomicBool::new(false),
            lose_reply: AtomicBool::new(false),
            end_queries: Mutex::new(Vec::new()),
            accept_end: AtomicBool::new(false),
            provider_status: AtomicU16::new(0),
            provider_body: Mutex::new(br#"{"error":{"message":"mock status"}}"#.to_vec()),
            provider_content_type: Mutex::new("application/json"),
            invoices_sent: invoices_sent.clone(),
            deleted_at: Mutex::new(Vec::new()),
            second_pair: tokio::sync::watch::channel(false).0,
            silent_offers: AtomicUsize::new(0),
            fault: Mutex::new(None),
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
                        .body(Body::from(
                            [&WALLET[..], b"LOCAL TEST-ONLY WALLET FORMAT"].concat(),
                        ))
                        .unwrap()
                }),
            )
            .route(
                "/v1/tool/data/config",
                get(
                    |State(s): State<Arc<MinerDouble>>, headers: http::HeaderMap| async move {
                        let mut second = s.second_pair.subscribe();
                        let seq = 2 + u64::from(*second.borrow());
                        tokio::select! {
                            () = wait_for_newer(&headers, seq) => {}
                            _ = second.changed() => {}
                        }
                        let (mut config, second) = (config(), *second.borrow());
                        if second {
                            let pairs = &mut config["models"][MODEL];
                            pairs[SECOND_PROVIDER] = pairs[PROVIDER].clone();
                        }
                        Response::builder()
                            .header("Miner-Seq", (2 + u64::from(second)).to_string())
                            .body(Body::from(serde_json::to_vec(&config).unwrap()))
                            .unwrap()
                    },
                ),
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
                        let refuse = match s.refuse_state.load(Ordering::SeqCst) {
                            _ if body.len() > s.fits.load(Ordering::SeqCst) => 413,
                            status
                                if keeps_first(&body)
                                    || s.status.lock().unwrap()["sealed"] == true
                                        && serde_json::from_slice::<Value>(&body).unwrap()
                                            ["admissions"]
                                            .is_array() =>
                            {
                                status
                            }
                            _ => 0,
                        };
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
                post(
                    |State(s): State<Arc<MinerDouble>>, Json(body): Json<Value>| async move {
                        if body["provider"] == SECOND_PROVIDER {
                            s.silent_offers.fetch_add(1, Ordering::SeqCst);
                            std::future::pending::<()>().await;
                        }
                        Json(json!({"signed_at":now(),"offer_sig":hex::encode([0;64])}))
                    },
                ),
            )
            .route("/v1/handover", post(|| async { Json(handover()) }))
            .route(
                "/v1/attest",
                post(|| async { Json(json!({"evidence":"LOCAL DUMMY ONLY"})) }),
            )
            .route("/v1/invoice", post(invoice_signer))
            .route("/v1/infer", post(infer).delete(end_infer))
            .route("/v1/receipts/{id}", get(get_receipt).delete(delete_receipt))
            .with_state(miner.clone())
            .layer(axum::middleware::from_fn_with_state(miner.clone(), faults))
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
            event(PARAMETERS, "tee.params.market", {let mut period=market();period["invoice_s"]=json!(1);json!({"market":period})}),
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
            .filter(|c| c.method == "invoice" && !is_refusal_list(c))
            .count()
    }
    /// The deal holds the only slot and has free money for two requests of 204 (G3, G8).
    async fn one_slot_for_two(&self) {
        for (name, count) in [("max", 1), ("busy", 0), ("free", 1)] {
            let mut status = self.miner.status.lock().unwrap();
            status["slots"][name] = json!(count);
            status["profiles"][PROVIDER]["slots"][name] = json!(count);
        }
        let more = event(STREAM, "tee.stream.funded", json!({"amount":204}));
        self.node.events.lock().unwrap().push(more);
        self.runtime.refresh().await.unwrap();
        self.reads(2).await;
    }
    /// Waits until the slot of the deal takes request `n`.
    async fn free_slot(&self, n: u64, case: &str) {
        for _ in 0..500 {
            match self.request(n).await.status().as_u16() {
                200 => return,
                status => assert!([429, 503].contains(&status), "{case}: {status}"),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{case}: the slot stays taken");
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

/// P18: a finished request is invoiced while an offer waits for the evidence of its provider.
#[tokio::test]
async fn p18_an_offer_without_its_evidence_does_not_hold_the_invoice() {
    let h = Harness::start(200).await;
    {
        let mut status = h.miner.status.lock().unwrap();
        status["profiles"][SECOND_PROVIDER] = status["profiles"][PROVIDER].clone();
        (status["slots"]["free"], status["slots"]["busy"]) = (json!(4), json!(252));
    }
    h.miner.second_pair.send_replace(true);
    let asked = async {
        while h.miner.silent_offers.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let asked = tokio::time::timeout(Duration::from_secs(10), asked).await;
    asked.expect("the offer asks for its signature");
    h.finish_first().await;
    h.first_invoice().await;
}

#[tokio::test]
async fn p10_known_deal_transport_failure_returns_before_stalled_chain_and_releases_reserve() {
    let h = Harness::start(200).await;
    // The miner has already granted a reservation when the transport fails.
    h.miner.reject_once.store(true, Ordering::SeqCst);
    assert_eq!(h.request(1).await.status(), 503);
    assert_eq!(h.miner.infers.load(Ordering::SeqCst), 1);
    h.reads(2).await;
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

/// Sends request 1 of `stream` and leaves it open.
fn open(h: &Arc<Harness>, stream: [u8; 64]) -> JoinHandle<reqwest::Response> {
    let h = h.clone();
    tokio::spawn(async move { h.request_to(stream, 1).await })
}

/// P10: the current read cannot decide a miss. All waiting buyers share the following one.
#[tokio::test(flavor = "multi_thread")]
async fn p10_unknown_deals_share_the_next_view_while_known_deals_run() {
    const OTHER: [u8; 64] = stream_address(BOOK, 0x2b);
    let h = Arc::new(Harness::start(200).await);
    h.node.silent.store(true, Ordering::SeqCst);
    h.node.blocked.notified().await;
    let strangers: Vec<_> = (0..20)
        .map(|i| open(&h, stream_address(BOOK, 0x40 + i)))
        .collect();
    let waiting = open(&h, OTHER);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut other = deal_fields(OTHER);
    other["tls_spki_sha256"] = json!(hex::encode(h.tls_spki_sha256));
    other["order_counter"] = json!(2);
    h.node.events.lock().unwrap().extend([
        event(BOOK, "tee.stream.deployed", pack(&other)),
        event(BOOK, "tee.stream.rates", rates(&other)),
        event(OTHER, "tee.stream.funded", json!({"amount":211})),
        event(OTHER, "tee.stream.handover", handover()),
    ]);
    assert_eq!(h.request(1).await.status(), 200);
    h.node.answer.notify_one();
    h.node.blocked.notified().await;
    assert!(!waiting.is_finished());
    for stranger in &strangers {
        assert!(!stranger.is_finished());
    }
    h.node.answer.notify_one();
    let served = tokio::time::timeout(Duration::from_secs(10), waiting);
    let served = served.await.expect("the view brings the handover");
    assert_eq!(served.unwrap().status(), 200);
    for stranger in strangers {
        assert_eq!(stranger.await.unwrap().status(), 401);
    }
}

/// P16, G8, X1: a new deal's handover waits for no balance read, and the balances of all deals are
/// read together. The deal serves nothing before its balance is read, nor with a balance below the
/// cost of a request; it serves once a read balance covers one.
#[tokio::test(flavor = "multi_thread")]
async fn g8_a_handed_over_deal_serves_nothing_until_a_read_balance_covers_it() {
    const OTHER: [u8; 64] = stream_address(BOOK, 0x2b);
    let h = Harness::start(200).await;
    let mut other = deal_fields(OTHER);
    other["tls_spki_sha256"] = json!(hex::encode(h.tls_spki_sha256));
    other["order_counter"] = json!(2);
    let deployed = event(BOOK, "tee.stream.deployed", pack(&other));
    let rates = event(BOOK, "tee.stream.rates", rates(&other));
    let not_covered = async || {
        let refused = h.request_to(OTHER, 1).await;
        assert_eq!(refused.status(), 402);
        let body: Value = refused.json().await.unwrap();
        assert_eq!(body["error"]["code"], "not_covered");
        assert_eq!(h.miner.infers.load(Ordering::SeqCst), 0);
    };
    let until = async |what: &str, seen: &(dyn Fn() -> bool + Sync)| {
        let within = Duration::from_secs(10);
        tokio::time::timeout(within, async {
            while !seen() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}"));
    };
    // The view brings the handover of the deal, whose balance read does not end.
    let handed_over = event(OTHER, "tee.stream.handover", handover());
    *h.node.held_balances.lock().unwrap() = vec![OTHER];
    // The sends of the reads before end while the view still reads the block of the new deal, so
    // only the end of that read brings its handover.
    h.node.hold_events.store(true, Ordering::SeqCst);
    let few = event(OTHER, "tee.stream.funded", json!({"amount":203}));
    let new = [deployed, rates, few, handed_over];
    h.node.events.lock().unwrap().extend(new);
    until("the view reads the deal", &|| {
        h.node.events.lock().unwrap().is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    h.node.hold_events.store(false, Ordering::SeqCst);
    h.node.resume.notify_one();
    let handed_over = || {
        let calls = h.node.calls.lock().unwrap();
        calls
            .iter()
            .any(|c| c.method == "handover" && c.to == OTHER)
    };
    until("the handover", &handed_over).await;
    let waiting = |count| h.node.waiting_balances.load(Ordering::SeqCst) == count;
    until("the held balance read", &|| waiting(1)).await;
    not_covered().await;
    // The read balance is one short of the request's cost, and both deals are read at once.
    *h.node.held_balances.lock().unwrap() = vec![STREAM, OTHER];
    h.node.release_balances.notify_waiters();
    until("two balance reads at once", &|| waiting(2)).await;
    not_covered().await;
    h.node.held_balances.lock().unwrap().clear();
    h.node.release_balances.notify_waiters();
    let more = event(OTHER, "tee.stream.funded", json!({"amount":1}));
    h.node.events.lock().unwrap().push(more);
    h.reads(3).await;
    assert_eq!(h.request_to(OTHER, 1).await.status(), 200);
}

/// M P10 (test specification M09): each missing fact is refused on its own. A deal that the event
/// view has not read is `401 unknown_deal`; a deal without a handover is `410 closed`; once the
/// view brings the handover, a request passes on to the funds check (`402 not_covered`). The miner
/// gets no request.
#[tokio::test(flavor = "multi_thread")]
async fn p10_each_fact_missing_from_the_request_path_is_refused_on_its_own() {
    const OTHER: [u8; 64] = stream_address(BOOK, 0x2c);
    let h = Harness::start(200).await;
    let mut fields = deal_fields(OTHER);
    fields["tls_spki_sha256"] = json!(hex::encode(h.tls_spki_sha256));
    fields["order_counter"] = json!(2);
    let deployed = event(BOOK, "tee.stream.deployed", pack(&fields));
    let rates = event(BOOK, "tee.stream.rates", rates(&fields));
    let handed_over = event(OTHER, "tee.stream.handover", handover());
    let refused = async || {
        let response = h.request_to(OTHER, 1).await;
        let status = response.status().as_u16();
        let body: Value = response.json().await.unwrap();
        (status, body["error"]["code"].as_str().unwrap().to_string())
    };
    assert_eq!(refused().await, (401, "unknown_deal".into()));
    let funded = event(OTHER, "tee.stream.funded", json!({"amount":1}));
    h.node
        .events
        .lock()
        .unwrap()
        .extend([deployed, rates, funded]);
    h.reads(2).await;
    assert_eq!(refused().await, (410, "closed".into()));
    h.node.events.lock().unwrap().push(handed_over);
    h.reads(2).await;
    assert_eq!(refused().await, (402, "not_covered".into()));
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

/// T §10.6, §10.7, M P8, P10: a request holds the slot of its deal only while the miner runs it. The
/// slot is free for the next request once the answer is delivered or the miner answers the receipt
/// read: also after the buyer left or the answer broke, and also when the receipt gives no outcome,
/// which leaves the money of the request claimed.
#[tokio::test(flavor = "multi_thread")]
async fn p10_a_request_with_an_unknown_outcome_leaves_the_slot_of_its_deal() {
    for readable in [true, false] {
        for end in ["read", "left", "cut"] {
            let h = Harness::start(200).await;
            h.one_slot_for_two().await;
            if !readable {
                *h.miner.receipt.lock().unwrap() = json!({"payload":"","sig":hex::encode([0; 64])});
            }
            let mut response = Some(h.request(1).await);
            assert_eq!(response.as_ref().unwrap().status(), 200);
            assert_eq!(h.request(2).await.status(), 429, "request 1 runs");
            let sender = h.miner.sender.lock().unwrap().take().unwrap();
            if end == "left" {
                response = None;
                // The seller program sees at a later chunk that the buyer left.
                for _ in 0..10 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let chunk = Bytes::from_static(b"data: {}\n\n");
                    sender.send(Ok(chunk)).await.unwrap();
                }
            } else if end == "cut" {
                let cut = std::io::Error::other("local test-only cut");
                sender.send(Err(cut)).await.unwrap();
            }
            drop(sender);
            if let Some(response) = response {
                assert_eq!(response.bytes().await.is_ok(), end == "read");
            }
            h.free_slot(2, &format!("{end}, readable receipt: {readable}"))
                .await;
            if !readable {
                assert_eq!(h.request(3).await.status(), 402, "{end}");
            }
        }
    }
}

/// T §10.6, M P8, P10: only the miner's confirmation releases the slot after a lost reply.
/// The claim stays even when the request ends.
#[tokio::test]
async fn p10_a_lost_reply_keeps_the_slot_until_the_miner_confirms_the_end() {
    let h = Harness::start(200).await;
    h.one_slot_for_two().await;
    h.miner.lose_reply.store(true, Ordering::SeqCst);
    assert_eq!(h.request(1).await.status(), 503);
    assert_eq!(h.miner.infers.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(h.request(2).await.status(), 429, "request 1 may still run");
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(600)).await;
    tokio::time::resume();
    assert_eq!(h.request(2).await.status(), 429);
    let expected = format!("context={}", hex::encode(context(STREAM, 1)));
    {
        let queries = h.miner.end_queries.lock().unwrap();
        assert!(!queries.is_empty() && queries.iter().all(|query| query == &expected));
    }
    h.miner.accept_end.store(true, Ordering::SeqCst);
    h.free_slot(2, "after the miner confirms the end").await;
    assert_eq!(h.request(3).await.status(), 402);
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
            .filter(|c| c.method == "invoice" && !is_refusal_list(c))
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
    finalize_first(&h).await;
    assert_eq!(h.miner.receipt_deletes.load(Ordering::SeqCst), 1);
}

/// T §10.6, §10.7, §10.12, M P3, P10, P12: whichever request to the miner gets no answer while a
/// buyer's request is served and settled, its invoice goes out once and its receipt is deleted.
#[tokio::test(flavor = "multi_thread")]
async fn p10_a_served_request_is_invoiced_despite_each_miner_request_without_an_answer() {
    let mut cycles = tokio::task::JoinSet::new();
    for call in [
        "GET /v1/receipts/",
        "DELETE /v1/receipts/",
        "PUT /v1/tool/state",
        "GET /v1/status",
        "PUT /v1/tool/admitted",
        "POST /v1/offer",
        "outage",
    ] {
        for fault in [
            Fault::Status(502),
            Fault::Status(500),
            Fault::Status(429),
            Fault::Broken,
            Fault::Lost,
        ] {
            cycles.spawn(async move {
                let h = Harness::start(200).await;
                let response = h.request(1).await;
                assert_eq!(response.status(), 200);
                let mut body = response.bytes_stream();
                body.next().await.unwrap().unwrap();
                *h.miner.fault.lock().unwrap() = Some(match call {
                    "outage" => {
                        let end = tokio::time::Instant::now() + Duration::from_secs(3);
                        (call, Fault::Outage(end))
                    }
                    _ => (call, fault),
                });
                *h.miner.sender.lock().unwrap() = None;
                while body.next().await.is_some() {}
                let settled = tokio::time::timeout(Duration::from_secs(20), async {
                    while h.invoices() == 0 {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    let closed = event(BOOK, "tee.request.closed", closed(STREAM, 1, 1, 10));
                    h.node.events.lock().unwrap().push(closed);
                    while h.miner.receipt_deletes.load(Ordering::SeqCst) == 0 {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                });
                let settled = settled.await.is_ok();
                assert!(settled, "{call} {fault:?}: {} invoices", h.invoices());
                h.reads(2).await;
                assert_eq!(h.invoices(), 1, "{call} {fault:?}");
            });
        }
    }
    let mut failed = 0;
    while let Some(cycle) = cycles.join_next().await {
        failed += usize::from(cycle.is_err());
    }
    assert_eq!(failed, 0, "requests that were not settled");
}

/// P3, T §10.12, §15: an invoice is sent only after a tool state that keeps
/// its certificate was stored, and its receipt is deleted in the miner only
/// after finalized use (§10.7). While the miner fails the `PUT`, both wait; a
/// dispatch after a stored `PUT` sends once and keeps the receipt until settlement.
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
    finalize_first(&h).await;
    let deleted = h.miner.deleted_at.lock().unwrap().clone();
    assert_eq!(deleted.len(), 1);
    assert!(
        first < deleted[0].0 && deleted[0].1 == 1,
        "deleted after the stored state and the invoice: {deleted:?}"
    );
}

/// T §15: a `PUT` of the tool state that fails otherwise than with `413` stops admission too:
/// request 2 is refused before any provider work, and is served once a store succeeded.
#[tokio::test(flavor = "multi_thread")]
async fn t15_a_failed_state_write_stops_admission_until_a_store_succeeds() {
    let h = Harness::start(200).await;
    let funded = event(STREAM, "tee.stream.funded", json!({"amount":800}));
    h.node.events.lock().unwrap().push(funded);
    h.reads(2).await;
    h.miner.refuse_state.store(500, Ordering::SeqCst);
    h.finish_first().await;
    h.refused_first().await;
    h.reads(2).await;
    let refused = h.request(2).await;
    assert_eq!(refused.status(), 503);
    assert_eq!(
        refused.json::<Value>().await.unwrap()["error"]["code"],
        "not_ready"
    );
    assert_eq!(h.miner.infers.load(Ordering::SeqCst), 1);
    assert_eq!(h.invoices(), 0);
    // The invoice of request 1 goes out only after its certificate was stored.
    h.miner.refuse_state.store(0, Ordering::SeqCst);
    h.first_invoice().await;
    assert_eq!(h.request(2).await.status(), 200);
    assert_eq!(h.miner.infers.load(Ordering::SeqCst), 2);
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

#[tokio::test(flavor = "multi_thread")]
async fn failed_sealed_admission_never_reaches_inference() {
    let h = Harness::start(200).await;
    h.miner.status.lock().unwrap()["sealed"] = json!(true);
    h.runtime.refresh().await.unwrap();
    h.miner.refuse_state.store(413, Ordering::SeqCst);
    assert_eq!(h.request(1).await.status(), 503);
    assert_eq!(h.miner.infers.load(Ordering::SeqCst), 0);
    assert_eq!(h.invoices(), 0);
}

/// M P10, T §10.7: on a sealing miner a `413 too_large` withholds the invoice and keeps its
/// receipt; once a store fits, the stored record keeps the certificate and the ingress nonce of
/// the send, and the invoice goes out exactly once.
#[tokio::test(flavor = "multi_thread")]
async fn p10_a_sealing_miner_withholds_the_invoice_after_413_until_its_record_is_stored() {
    let h = Harness::start(200).await;
    h.miner.status.lock().unwrap()["sealed"] = json!(true);
    h.runtime.refresh().await.unwrap();
    let response = h.request(1).await;
    assert_eq!(response.status(), 200);
    h.miner.refuse_state.store(413, Ordering::SeqCst);
    let mut body = response.bytes_stream();
    body.next().await.unwrap().unwrap();
    *h.miner.sender.lock().unwrap() = None;
    while body.next().await.is_some() {}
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

/// M P11 (T §10.12): each call names the long cache time in the rates of its own deal, also 0.
#[tokio::test(flavor = "multi_thread")]
async fn p11_each_call_names_the_long_cache_time_of_its_deal() {
    const OTHER: [u8; 64] = stream_address(BOOK, 0x2d);
    let h = Harness::start(200).await;
    let mut other = deal_fields(OTHER);
    other["tls_spki_sha256"] = json!(hex::encode(h.tls_spki_sha256));
    other["order_counter"] = json!(2);
    // G12: the text of the price list states the long cache time, here 43,200 s.
    let mut stated = rates(&other);
    stated["rates"] = json!(chat_rates(
        [0, 43_200],
        &[(100, [1_000_000, 250_000, 1_000_000, 1_000_000, 2_000_000])]
    ));
    let [(_, mut stored), (_, list)] = listed_offer(&stated["rates"], [0, 43_200]);
    stored["list"] = list["data"].clone();
    let stored = event(BOOK, "tee.offer.stored", stored);
    h.node.events.lock().unwrap().extend([
        stored,
        event(BOOK, "tee.stream.deployed", pack(&other)),
        event(BOOK, "tee.stream.rates", stated),
        event(OTHER, "tee.stream.funded", json!({"amount":211})),
        event(OTHER, "tee.stream.handover", handover()),
    ]);
    h.reads(2).await;
    for (stream, seconds) in [(OTHER, "43200"), (STREAM, "0")] {
        assert_eq!(h.request_to(stream, 1).await.status(), 200);
        let query = h.miner.queries.lock().unwrap().pop().unwrap();
        let named: Vec<_> = query
            .split('&')
            .filter_map(|pair| pair.strip_prefix("cache_long_s="))
            .collect();
        assert_eq!(named, [seconds], "{query}");
    }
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
        event(BOOK, "tee.stream.rates", rates(&other)),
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

/// M P10, T §6.1: the certificate of an admitted request always fits the
/// miner's state, however little room the miner's other items leave, and a
/// request without that room gets `503 not_ready` with its number free.
#[tokio::test(flavor = "multi_thread")]
async fn p10_a_request_is_admitted_only_with_real_room_for_its_certificate() {
    let h = Harness::start(200).await;
    h.node
        .events
        .lock()
        .unwrap()
        .push(event(STREAM, "tee.stream.funded", json!({"amount":800})));
    h.reads(2).await;
    // The miner has room for the seller key alone.
    h.miner.fits.store(100, Ordering::SeqCst);
    let refused = h.request(1).await;
    assert_eq!(refused.status(), 503);
    assert_eq!(
        refused.json::<Value>().await.unwrap()["error"]["code"],
        "not_ready"
    );
    assert_eq!(h.miner.refused.lock().unwrap().len(), 1);
    assert_eq!(h.miner.infers.load(Ordering::SeqCst), 0);
    // Exactly the measured room for one record.
    let actual = h.miner.refused.lock().unwrap().last().unwrap().len();
    h.miner.fits.store(actual, Ordering::SeqCst);
    let first = h.request(1).await;
    assert_eq!(first.status(), 200);
    assert_eq!(h.request(2).await.status(), 503);
    assert_eq!(h.miner.infers.load(Ordering::SeqCst), 1);
    h.miner.refused.lock().unwrap().clear();
    let mut body = first.bytes_stream();
    body.next().await.unwrap().unwrap();
    *h.miner.sender.lock().unwrap() = None;
    while body.next().await.is_some() {}
    h.first_invoice().await;
    assert!(keeps_first(h.miner.states.lock().unwrap().last().unwrap()));
    assert!(h.miner.refused.lock().unwrap().is_empty());
    // B6: only settlement frees the space. The rejected number was not consumed.
    h.node.events.lock().unwrap().push(event(
        BOOK,
        "tee.request.closed",
        closed(STREAM, 1, 1, 200),
    ));
    h.runtime.refresh().await.unwrap();
    h.reads(2).await;
    assert_eq!(h.request(2).await.status(), 200);
}

/// M P10: requests that come together all get their room.
#[tokio::test(flavor = "multi_thread")]
async fn p10_requests_that_come_together_all_get_their_room() {
    let h = Harness::start(200).await;
    h.node
        .events
        .lock()
        .unwrap()
        .push(event(STREAM, "tee.stream.funded", json!({"amount":800})));
    h.reads(2).await;
    let answers = futures_util::future::join_all((1..=3).map(|n| h.request(n))).await;
    let answers: Vec<_> = answers
        .iter()
        .map(|answer| answer.status().as_u16())
        .collect();
    assert_eq!(answers, [200; 3]);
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
    h.reads(3).await;
    assert!(h.runtime.kept_receipt(&STREAM, 2).is_some());
    assert_eq!(h.miner.receipt_deletes.load(Ordering::SeqCst), 0);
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

    assert!(h.runtime.kept_receipt(&STREAM, 1).is_some());
    let states = h.miner.states.lock().unwrap();
    let deleted = h.miner.deleted_at.lock().unwrap();
    assert_eq!(deleted.len(), 1);
    assert!(keeps_first(&states[deleted[0].0 - 1]));
    assert!(!keeps(&states[deleted[0].0 - 1], 2));
    assert_eq!(deleted[0].1, 2, "both queues became due together");
}

#[tokio::test(flavor = "multi_thread")]
async fn t10_7_after_413_the_receipt_can_be_deleted_when_the_stream_records_it() {
    let h = Harness::start(200).await;
    invoice_with_a_memory_only_certificate(&h).await;
    h.node
        .events
        .lock()
        .unwrap()
        .push(event(BOOK, "tee.request.closed", closed(STREAM, 1, 1, 10)));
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
    finalize_first(&h).await;
    assert_eq!(h.miner.receipt_deletes.load(Ordering::SeqCst), 1);
}

/// M P14, T §10.6 step 7, §8.2: the provider's own `429` to an admitted attempt
/// reaches the buyer with that status and the TMU5 refusal certificate of its
/// receipt in `error.metadata.certificate`, as C5 reads it; P12 sends the
/// same certificate as the request's refusal.
#[tokio::test(flavor = "multi_thread")]
async fn p14_a_provider_refusal_of_an_admitted_attempt_carries_its_certificate() {
    let h = Harness::start(200).await;
    h.miner.provider_status.store(429, Ordering::SeqCst);
    // The certificate of status 4 with the provider's status as its code (T §12.3).
    let mut preimage =
        hex::decode(certificate(STREAM, 1, 4)["preimage"].as_str().unwrap()).unwrap();
    preimage[109..111].copy_from_slice(&429u16.to_be_bytes());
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
    assert_eq!(preimage[108], 4);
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
            .filter(|c| is_refusal_list(c))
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
/// a valid TMU5 refusal for the original admission can bypass receipt opening.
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
    preimage[109..111].copy_from_slice(&502u16.to_be_bytes());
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
    preimage[109..111].copy_from_slice(&status.to_be_bytes());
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
            .filter(|c| is_refusal_list(c))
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
            .filter(|c| is_refusal_list(c))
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
            .filter(|c| is_refusal_list(c))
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

/// T §10.7: "A receipt read that ends without a complete answer is read again at the next read of
/// the event view, and its request gets one invoice": while the event view stalls nothing is read
/// or invoiced; its next read brings one more read and one invoice.
#[tokio::test(flavor = "multi_thread")]
async fn t10_7_a_cut_receipt_read_waits_for_the_next_read_of_the_event_view() {
    let h = Harness::start(200).await;
    h.miner.receipt_cuts.store(1, Ordering::SeqCst);
    let response = h.request(1).await;
    assert_eq!(response.status(), 200);
    let mut body = response.bytes_stream();
    body.next().await.unwrap().unwrap();
    h.node.stall.store(true, Ordering::SeqCst);
    // The event view stands: no read is counted any more.
    let mut views = usize::MAX;
    while views != h.node.block_reads.load(Ordering::SeqCst) {
        views = h.node.block_reads.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    *h.miner.sender.lock().unwrap() = None;
    while body.next().await.is_some() {}
    drop(body);
    let reads = || h.miner.receipt_reads.load(Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(10), async {
        while reads() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the receipt is read after the answer");
    // The test's observation window; the seller program has no timer here.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!((reads(), h.invoices()), (1, 0));
    h.node.stall.store(false, Ordering::SeqCst);
    h.node.resume.notify_waiters();
    let after = h.node.block_reads.load(Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(10), async {
        while h.invoices() == 0 || h.node.block_reads.load(Ordering::SeqCst) < after + 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the next read of the event view repeats the receipt read");
    assert_eq!((reads(), h.invoices()), (2, 1));
}

// P12, T 10.7. Wallet admission does not finalize any covered number.
#[tokio::test(flavor = "multi_thread")]
async fn invoice_receipt_waits_for_finalized_use() {
    let h = Harness::start(200).await;
    h.finish_first().await;
    h.first_invoice().await;
    h.reads(2).await;
    assert_eq!(h.miner.receipt_deletes.load(Ordering::SeqCst), 0);
    finalize_first(&h).await;
    assert_eq!(h.miner.receipt_deletes.load(Ordering::SeqCst), 1);
}

async fn finalize_first(h: &Harness) {
    assert_eq!(h.miner.receipt_deletes.load(Ordering::SeqCst), 0);
    h.node
        .events
        .lock()
        .unwrap()
        .push(event(BOOK, "tee.request.closed", closed(STREAM, 1, 1, 10)));
    h.runtime.refresh().await.unwrap();
    h.reads(2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn signed_list_uses_the_miner_socket_and_one_wallet_ingress() {
    let h = Harness::start(200).await;
    h.finish_first().await;
    h.first_invoice().await;
    let calls = h.node.calls.lock().unwrap();
    let call = calls.iter().find(|call| call.method == "invoice").unwrap();
    let list = hex::decode(call.body["list"].as_str().expect("signed G12 list")).unwrap();
    assert_eq!(
        list.len(),
        2 + 8 + (tee_market_api::InvoiceRow::MIN_LEN - 8) + 2 * 6
    );
    assert_eq!(&list[..2], &1u16.to_le_bytes());
    assert_eq!(&list[2..10], &1u64.to_le_bytes());
    // G8, S3: the deal pays for the Book's report, so the seller attaches nothing.
    assert_eq!(call.value, 0);
    assert_eq!(
        hex::decode(call.body["sig"].as_str().unwrap())
            .unwrap()
            .len(),
        64
    );
}
