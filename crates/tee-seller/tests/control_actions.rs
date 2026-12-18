//! P16: a failing control action or a failed setting of the guest clock
//! never keeps a new deal from its handover, and a changed `address` sends each
//! open deal a new one; P10, P18: the event view never
//! waits for the wallet write queue. Local test-only miner and node doubles.
mod support;
use async_trait::async_trait;
use axum::{
    body::Body,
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
    sync::Notify,
};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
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

#[derive(Default)]
struct Node {
    events: Mutex<Vec<Event>>,
    calls: Mutex<Vec<WalletCall>>,
    skew: AtomicI64,
    block_reads: AtomicUsize,
    /// While set, each wallet send waits for `release`.
    hold: AtomicBool,
    held: Notify,
    /// While set, each wallet send is refused.
    refuse: AtomicBool,
    /// While set, each wallet send runs and its answer is lost.
    lose: AtomicBool,
    /// While set, the connection drops before the wallet sees the send.
    lose_before_send: AtomicBool,
    /// While set, the node shows no newer block.
    frozen: AtomicBool,
    release: Notify,
}
impl Node {
    async fn block_time_ms(&self) -> Result<u64, String> {
        // P10: while `frozen`, the node keeps showing its first block.
        if self.frozen.load(Ordering::SeqCst) {
            return Ok(1);
        }
        // P13: each read shows a newer block: the wall time in milliseconds
        // and one more millisecond per read, so a block is newer than a guest
        // clock that was set to an earlier one.
        let reads = self.block_reads.fetch_add(1, Ordering::SeqCst) as u64;
        let wall_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        Ok((wall_ms + self.skew.load(Ordering::SeqCst) * 1000) as u64 + reads)
    }
}

#[async_trait]
impl Chain for Node {
    fn wallet_public_key(&self, wallet: &[u8]) -> Result<[u8; 32], String> {
        // Trailing spaces are the padding of `MinerDouble::pad`.
        if wallet.trim_ascii_end() != b"LOCAL TEST-ONLY WALLET FORMAT" {
            return Err("bad test wallet".into());
        }
        Ok(WALLET)
    }
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        let events = std::mem::take(&mut *self.events.lock().unwrap());
        let events = next_block(events).await;
        let block_time_ms = self.block_time_ms().await?;
        Ok(ChainUpdate {
            events,
            block_time_ms,
        })
    }
    async fn lookup_deal(&self, _: [u8; 64]) -> Result<ChainUpdate, String> {
        let block_time_ms = self.block_time_ms().await?;
        Ok(ChainUpdate {
            events: vec![],
            block_time_ms,
        })
    }
    async fn wallet_send(
        &self,
        _: &[u8],
        nonce: u64,
        call: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        if self.lose_before_send.load(Ordering::SeqCst) {
            return Err(tee_seller::SendError::unknown());
        }
        if self.refuse.load(Ordering::SeqCst) {
            return Err(tee_seller::SendError::Refused("refused".into()));
        }
        while self.hold.load(Ordering::SeqCst) {
            let release = self.release.notified();
            self.held.notify_one();
            release.await;
        }
        if self.lose.load(Ordering::SeqCst) {
            self.calls.lock().unwrap().push(call);
            return Err(tee_seller::SendError::unknown());
        }
        // W1: the wallet's native record of the executed call, which a later read shows.
        let sent = json!({"nonce":nonce,"to":hex::encode(call.to),"value":call.value.to_string()});
        self.events
            .lock()
            .unwrap()
            .push(event(SELLER_WALLET, "tee.wallet.sent", sent));
        self.calls.lock().unwrap().push(call);
        Ok(())
    }
}

struct MinerDouble {
    status: Mutex<Value>,
    attest_ok: AtomicBool,
    attest_posts: AtomicUsize,
    handover_ok: AtomicBool,
    handover_posts: AtomicUsize,
    config: Mutex<(u64, Value)>,
    /// Wakes the tool-data reads that wait for a newer `config` (T §10.4).
    config_changed: tokio::sync::Notify,
    admitted_fails: AtomicUsize,
    admitted_bodies: Mutex<Vec<Value>>,
    admitted_statuses: Mutex<Vec<u16>>,
    /// Spaces appended to the status and the tool data.
    pad: AtomicUsize,
    /// Spaces appended to the attestation and handover replies.
    reply_pad: AtomicUsize,
}

impl MinerDouble {
    fn padded(pad: &AtomicUsize, mut bytes: Vec<u8>) -> Body {
        bytes.resize(bytes.len() + pad.load(Ordering::SeqCst), b' ');
        Body::from(bytes)
    }
    /// T §10.11: the answer follows the current `config` (here its `address`,
    /// unencrypted and padded).
    fn handover(&self) -> Value {
        let mut reply = handover();
        let address = format!(
            "{:<32}",
            self.config.lock().unwrap().1["address"].as_str().unwrap()
        );
        reply["ciphertext"] = json!(hex::encode(address));
        reply
    }
}

struct Harness {
    _temporary: SocketDirectory,
    task: tokio::task::JoinHandle<()>,
    miner: Arc<MinerDouble>,
    node: Arc<Node>,
    runtime: Arc<Runtime>,
    clock: Arc<support::FakeClock>,
    tls: [u8; 32],
}
impl Drop for Harness {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Harness {
    async fn start(attest_ok: bool, handover_ok: bool) -> Self {
        let temporary = socket_directory();
        let tls = TlsIdentity::generate().unwrap();
        let hash = tls.spki_sha256();
        let mut status = status(256, 4, true);
        status["tool_data"] = json!({"seller":{"wallet":1,"config":2}});
        let miner = Arc::new(MinerDouble {
            status: Mutex::new(status),
            attest_ok: AtomicBool::new(attest_ok),
            attest_posts: AtomicUsize::new(0),
            handover_ok: AtomicBool::new(handover_ok),
            handover_posts: AtomicUsize::new(0),
            config: Mutex::new((2, config())),
            config_changed: tokio::sync::Notify::new(),
            admitted_fails: AtomicUsize::new(0),
            admitted_bodies: Mutex::new(Vec::new()),
            admitted_statuses: Mutex::new(Vec::new()),
            pad: AtomicUsize::new(0),
            reply_pad: AtomicUsize::new(0),
        });
        let router = Router::new()
            .route(
                "/v1/status",
                get(|State(s): State<Arc<MinerDouble>>| async move {
                    let status = serde_json::to_vec(&*s.status.lock().unwrap()).unwrap();
                    Response::builder()
                        .header("content-type", "application/json")
                        .body(MinerDouble::padded(&s.pad, status))
                        .unwrap()
                }),
            )
            .route(
                "/v1/tool/data/wallet",
                get(
                    |State(s): State<Arc<MinerDouble>>, headers: http::HeaderMap| async move {
                        wait_for_newer(&headers, 1).await;
                        Response::builder()
                            .header("Miner-Seq", "1")
                            .body(MinerDouble::padded(
                                &s.pad,
                                b"LOCAL TEST-ONLY WALLET FORMAT".to_vec(),
                            ))
                            .unwrap()
                    },
                ),
            )
            .route(
                "/v1/tool/data/config",
                get(
                    |State(s): State<Arc<MinerDouble>>, headers: http::HeaderMap| async move {
                        let seen = headers
                            .get("miner-seq")
                            .and_then(|value| value.to_str().ok())
                            .and_then(|value| value.parse::<u64>().ok());
                        let (seq, config) = loop {
                            let changed = s.config_changed.notified();
                            let current = s.config.lock().unwrap().clone();
                            if seen.is_none_or(|seen| current.0 > seen) {
                                break current;
                            }
                            changed.await;
                        };
                        Response::builder()
                            .header("Miner-Seq", seq.to_string())
                            .body(MinerDouble::padded(
                                &s.pad,
                                serde_json::to_vec(&config).unwrap(),
                            ))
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
            .route(
                "/v1/tool/admitted",
                put(
                    |State(s): State<Arc<MinerDouble>>, Json(body): Json<Value>| async move {
                        // T §9.1: the sale-capacity observation is not a release list.
                        if body.get("sale_capacity").is_some() || body.get("probe_claim").is_some()
                        {
                            return Response::builder()
                                .header("content-type", "application/json")
                                .body(Body::from(admitted_answer(&body).to_string()))
                                .unwrap();
                        }
                        s.admitted_bodies.lock().unwrap().push(body);
                        let status = if s.admitted_fails.load(Ordering::SeqCst) > 0 {
                            s.admitted_fails.fetch_sub(1, Ordering::SeqCst);
                            503
                        } else {
                            200
                        };
                        s.admitted_statuses.lock().unwrap().push(status);
                        Response::builder()
                            .status(status)
                            .header("content-type", "application/json")
                            .body(Body::from(if status == 200 {
                                "{}"
                            } else {
                                r#"{"error":{"code":"not_ready","message":"x"}}"#
                            }))
                            .unwrap()
                    },
                ),
            )
            .route("/v1/tool/state", put(|| async { Json(json!({})) }))
            .route(
                "/v1/offer",
                post(|| async { Json(json!({"signed_at":now(),"offer_sig":hex::encode([0;64])})) }),
            )
            .route(
                "/v1/attest",
                post(|State(s): State<Arc<MinerDouble>>| async move {
                    s.attest_posts.fetch_add(1, Ordering::SeqCst);
                    if s.attest_ok.load(Ordering::SeqCst) {
                        Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(MinerDouble::padded(
                                &s.reply_pad,
                                br#"{"evidence":"LOCAL DUMMY ONLY"}"#.to_vec(),
                            ))
                            .unwrap()
                    } else {
                        // T 9.3: the attestation source did not respond.
                        Response::builder()
                            .status(503)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                r#"{"error":{"code":"attestation_unavailable","message":"x"}}"#,
                            ))
                            .unwrap()
                    }
                }),
            )
            .route(
                "/v1/handover",
                post(|State(s): State<Arc<MinerDouble>>| async move {
                    s.handover_posts.fetch_add(1, Ordering::SeqCst);
                    if s.handover_ok.load(Ordering::SeqCst) {
                        Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(MinerDouble::padded(
                                &s.reply_pad,
                                serde_json::to_vec(&s.handover()).unwrap(),
                            ))
                            .unwrap()
                    } else {
                        Response::builder()
                            .status(503)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                r#"{"error":{"code":"not_ready","message":"x"}}"#,
                            ))
                            .unwrap()
                    }
                }),
            )
            .with_state(miner.clone());
        let socket = temporary.path().join("miner.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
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
        // A valid registration that is due for its P5 renewal.
        let mut reg = registration(now() - 50_000, now() + 36_400);
        reg["tls_spki_sha256"] = json!(hex::encode(hash));
        node.events.lock().unwrap().extend([
            event(PARAMETERS, "tee.params.tuning", json!({"tuning":tuning()})),
            event(PARAMETERS, "tee.params.market", json!({"market":market()})),
            event(SELLER_WALLET, "tee.registration", reg),
            event(
                BOOK,
                "tee.book.created",
                json!({"model_hash":hex::encode(Sha256::digest(MODEL.as_bytes())),"flags":0}),
            ),
        ]);
        let clock = Arc::new(support::FakeClock::default());
        let runtime = Runtime::new(seller, socket, node.clone(), tls, clock.clone()).unwrap();
        Self {
            _temporary: temporary,
            task,
            miner,
            node,
            runtime,
            clock,
            tls: hash,
        }
    }
    fn deal_events(&self) -> [Event; 2] {
        self.deal(STREAM)
    }
    /// A new `config` with this `address` and first price.
    fn configure(&self, address: &str, price: u64) {
        let mut config = self.miner.config.lock().unwrap();
        config.0 += 1;
        config.1["address"] = json!(address);
        config.1["models"][MODEL][PROVIDER]["prices"][0] = json!(price);
        drop(config);
        self.miner.config_changed.notify_waiters();
    }
    fn stream_event(&self, stream: [u8; 64], name: &str, data: Value) {
        let event = event(stream, name, data);
        self.node.events.lock().unwrap().push(event);
    }
    /// A deal of this seller that exists.
    fn deal(&self, stream: [u8; 64]) -> [Event; 2] {
        let mut deal = deal_fields(stream);
        deal["tls_spki_sha256"] = json!(hex::encode(self.tls));
        [
            event(BOOK, "tee.stream.deployed", pack(&deal)),
            event(stream, "tee.stream.funded", json!({"amount":"1000"})),
        ]
    }
    /// The addresses handed over to `stream`, in the order of the sends.
    fn handed(&self, stream: [u8; 64]) -> Vec<String> {
        let calls = self.node.calls.lock().unwrap();
        calls
            .iter()
            .filter(|c| c.method == "handover" && c.to == stream)
            .map(|c| {
                let text = hex::decode(c.body["ciphertext"].as_str().unwrap()).unwrap();
                String::from_utf8(text).unwrap().trim_end().to_owned()
            })
            .collect()
    }
    fn calls(&self, method: &str) -> usize {
        self.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.method == method)
            .count()
    }
    async fn refreshes(&self, count: usize) {
        for _ in 0..count {
            let _ = self.runtime.refresh().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// The registration renewal's attestation keeps failing (T §9.3); the new
/// deal's handover still runs.
async fn handover_with_attest(attest_ok: bool) -> (usize, usize, usize) {
    let h = Harness::start(attest_ok, true).await;
    h.refreshes(2).await;
    assert_eq!(h.calls("challenge"), 1, "P5 renewal challenge sent");
    h.node.events.lock().unwrap().push(event(
        VERIFIER,
        "tee.challenge",
        json!({"caller":hex::encode(SELLER_WALLET),"nonce":hex::encode([0x81;32]),
            "expires_at":now() + 600}),
    ));
    h.node.events.lock().unwrap().extend(h.deal_events());
    h.refreshes(3).await;
    (
        h.miner.attest_posts.load(Ordering::SeqCst),
        h.miner.handover_posts.load(Ordering::SeqCst),
        h.calls("handover"),
    )
}

/// T §17 states no bound on the answers of the local miner: a status and
/// tool data longer than 1 MiB are read whole.
#[tokio::test(flavor = "multi_thread")]
async fn t17_a_long_status_and_tool_data_are_read_whole() {
    let h = Harness::start(true, true).await;
    h.miner.pad.store(1024 * 1024 + 1, Ordering::SeqCst);
    h.refreshes(2).await;
    assert_eq!(
        h.calls("challenge"),
        1,
        "status, wallet and config are read"
    );
}

/// T §17 states no bound on the answers of the local miner: attestation and
/// handover replies longer than 4 MiB are read whole.
#[tokio::test(flavor = "multi_thread")]
async fn t17_long_attestation_and_handover_replies_are_read_whole() {
    let h = Harness::start(true, true).await;
    h.miner
        .reply_pad
        .store(4 * 1024 * 1024 + 1, Ordering::SeqCst);
    h.refreshes(2).await;
    assert_eq!(h.calls("challenge"), 1);
    h.node.events.lock().unwrap().push(event(
        VERIFIER,
        "tee.challenge",
        json!({"caller":hex::encode(SELLER_WALLET),"nonce":hex::encode([0x81;32]),
            "expires_at":now() + 600}),
    ));
    h.node.events.lock().unwrap().extend(h.deal_events());
    h.refreshes(3).await;
    // Both replies are read: one attestation and its `verify`, one handover.
    assert_eq!(
        (
            h.miner.attest_posts.load(Ordering::SeqCst),
            h.calls("verify"),
            h.handed(STREAM),
        ),
        (1, 1, vec![OLD.to_owned()])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn p16_a_failing_attestation_does_not_hold_the_handover() {
    let (attests, posts, calls) = handover_with_attest(false).await;
    assert!(attests >= 2, "the attestation is retried");
    assert_eq!((posts, calls), (1, 1));
    let (attests, posts, calls) = handover_with_attest(true).await;
    assert_eq!((attests, posts, calls), (1, 1, 1));
}

/// One `POST /v1/handover` fails, then one round sees a failed setting of the
/// guest clock: the handover is retried, never discarded.
async fn handover_after_clock_blip(blip: bool) -> (usize, usize) {
    let h = Harness::start(true, false).await;
    h.refreshes(2).await;
    h.node.events.lock().unwrap().extend(h.deal_events());
    h.refreshes(1).await;
    assert!(h.miner.handover_posts.load(Ordering::SeqCst) >= 1);
    h.miner.handover_ok.store(true, Ordering::SeqCst);
    if blip {
        // P13: a newer block that the guest clock cannot be set to.
        h.clock.fail.store(true, Ordering::SeqCst);
        h.node.skew.store(3, Ordering::SeqCst);
        h.refreshes(1).await;
        h.node.skew.store(0, Ordering::SeqCst);
        h.clock.fail.store(false, Ordering::SeqCst);
        // P13: the next chain read sets the guest clock.
        tokio::time::timeout(Duration::from_secs(5), async {
            while h.runtime.refresh().await.is_err() {}
        })
        .await
        .unwrap();
    }
    h.refreshes(3).await;
    (
        h.miner.handover_posts.load(Ordering::SeqCst),
        h.calls("handover"),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn p16_a_failed_setting_never_discards_the_handover() {
    let (posts, calls) = handover_after_clock_blip(true).await;
    assert_eq!((posts, calls), (2, 1));
    let (posts, calls) = handover_after_clock_blip(false).await;
    assert_eq!((posts, calls), (2, 1));
}

const OLD: &str = "seller.invalid:8701";
const NEW: &str = "moved.invalid:8701";

/// A harness with one handed-over deal, its handover on chain.
async fn handed_over() -> Harness {
    let h = Harness::start(true, true).await;
    h.refreshes(2).await;
    h.node.events.lock().unwrap().extend(h.deal_events());
    h.refreshes(1).await;
    h.stream_event(STREAM, "tee.stream.handover", handover());
    h.refreshes(1).await;
    assert_eq!(h.handed(STREAM), [OLD]);
    h
}

/// P2, P16: a new `config` with another `address` sends each deal handed over
/// earlier one new handover, unless it is closing or ended; a deal without a
/// handover gets its first one.
#[tokio::test(flavor = "multi_thread")]
async fn p16_a_changed_address_hands_over_each_open_deal_once_more() {
    let h = handed_over().await;
    // Handed over before this start.
    let (restored, closing, ended, missed) = (
        stream_address(BOOK, 0x61),
        stream_address(BOOK, 0x62),
        stream_address(BOOK, 0x63),
        stream_address(BOOK, 0x64),
    );
    for stream in [restored, closing, ended, missed] {
        let deal = h.deal(stream);
        h.node.events.lock().unwrap().extend(deal);
    }
    for stream in [restored, closing, ended] {
        h.stream_event(stream, "tee.stream.handover", handover());
    }
    h.stream_event(
        closing,
        "tee.stream.closing",
        json!({"ends_at":now() + 1000}),
    );
    let over = json!({"stream":hex::encode(ended),
        "seller_wallet":hex::encode(SELLER_WALLET),"handover":true});
    h.stream_event(BOOK, "tee.stream.ended", over);
    h.refreshes(1).await;
    // Handed over before this start: once at the start (P16).
    assert_eq!(h.handed(restored), [OLD]);
    assert_eq!(h.handed(missed), [OLD]);
    // P19: their streams accept them, so the next handover to each may go out.
    for stream in [restored, missed] {
        h.stream_event(stream, "tee.stream.handover", handover());
    }
    // Another price is no other address.
    h.configure(OLD, 900_000);
    h.refreshes(2).await;
    assert_eq!(h.calls("handover"), 3);
    h.configure(NEW, 900_000);
    h.refreshes(3).await;
    assert_eq!(h.handed(STREAM), [OLD, NEW]);
    assert_eq!(h.handed(restored), [OLD, NEW]);
    assert_eq!(h.handed(missed), [OLD, NEW]);
    assert_eq!(h.calls("handover"), 6);
    // The event of the new handover asks for nothing.
    h.stream_event(STREAM, "tee.stream.handover", handover());
    h.refreshes(2).await;
    assert_eq!(h.calls("handover"), 6);
    h.configure(OLD, 900_000);
    h.refreshes(2).await;
    assert_eq!(h.handed(STREAM), [OLD, NEW, OLD]);
}

/// A failing `POST /v1/handover` and a refused send are retried, and a deal
/// that closes meanwhile gets nothing more.
#[tokio::test(flavor = "multi_thread")]
async fn p16_a_refused_new_handover_is_retried_until_the_deal_closes() {
    let h = handed_over().await;
    h.miner.handover_ok.store(false, Ordering::SeqCst);
    h.configure(NEW, 1_000_000);
    h.refreshes(2).await;
    assert_eq!(h.handed(STREAM), [OLD]);
    h.node.refuse.store(true, Ordering::SeqCst);
    h.miner.handover_ok.store(true, Ordering::SeqCst);
    h.refreshes(2).await;
    assert_eq!(h.handed(STREAM), [OLD]);
    h.node.refuse.store(false, Ordering::SeqCst);
    h.refreshes(2).await;
    assert_eq!(h.handed(STREAM), [OLD, NEW]);
    h.node.refuse.store(true, Ordering::SeqCst);
    h.configure(OLD, 1_000_000);
    h.refreshes(2).await;
    h.stream_event(
        STREAM,
        "tee.stream.closing",
        json!({"ends_at":now() + 1000}),
    );
    h.refreshes(1).await;
    h.node.refuse.store(false, Ordering::SeqCst);
    h.refreshes(2).await;
    assert_eq!(h.handed(STREAM), [OLD, NEW]);
}

/// P19: a send whose answer is lost may have run, so it stays in flight with
/// its nonce: it does not go out again before the event view passes its
/// `expire_at`, while a refused one goes out again (above).
#[tokio::test(flavor = "multi_thread")]
async fn p19_a_send_without_an_answer_does_not_go_out_again_before_its_expire_at() {
    let h = handed_over().await;
    h.node.lose.store(true, Ordering::SeqCst);
    h.configure(NEW, 1_000_000);
    h.refreshes(4).await;
    assert_eq!(h.handed(STREAM), [OLD, NEW]);
}

/// P16, P19: a send lost before the wallet sees it stays in flight: absence
/// of its `tee.wallet.sent`, even past its expiry, does not prove
/// non-execution, so no other handover goes out on that silence.
#[tokio::test(flavor = "multi_thread")]
async fn p16_p19_a_lost_unexecuted_handover_is_not_sent_again_on_silence() {
    let h = Harness::start(true, true).await;
    h.refreshes(2).await;
    h.node.lose_before_send.store(true, Ordering::SeqCst);
    h.node.events.lock().unwrap().extend(h.deal_events());
    h.refreshes(1).await;
    assert_eq!(h.miner.handover_posts.load(Ordering::SeqCst), 1);
    assert!(h.handed(STREAM).is_empty());

    h.stream_event(
        STREAM,
        "tee.stream.closing",
        json!({"ends_at":now() + 1000}),
    );
    h.refreshes(1).await;
    h.configure(NEW, 1_000_000);
    h.node.lose_before_send.store(false, Ordering::SeqCst);
    h.refreshes(2).await;
    assert!(h.handed(STREAM).is_empty());

    h.node.skew.store(400, Ordering::SeqCst);
    h.refreshes(2).await;
    assert!(h.handed(STREAM).is_empty());
}

/// P16: the stream's event confirms the handover even if the wallet response
/// and event are missing. The address does not go out again at expiry.
#[tokio::test(flavor = "multi_thread")]
async fn p16_the_stream_event_confirms_a_handover_with_a_lost_reply() {
    let h = Harness::start(true, true).await;
    h.refreshes(2).await;
    h.node.lose.store(true, Ordering::SeqCst);
    h.node.events.lock().unwrap().extend(h.deal_events());
    h.refreshes(1).await;
    assert_eq!(h.handed(STREAM), [OLD]);
    let outcome = h
        .node
        .calls
        .lock()
        .unwrap()
        .iter()
        .find(|call| call.to == STREAM && call.method == "handover")
        .unwrap()
        .body
        .clone();
    h.stream_event(STREAM, "tee.stream.handover", outcome);
    h.refreshes(1).await;
    h.node.skew.store(400, Ordering::SeqCst);
    h.refreshes(2).await;
    assert_eq!(h.handed(STREAM), [OLD]);
    assert_eq!(h.miner.handover_posts.load(Ordering::SeqCst), 1);
}

/// The buyer uses the newest handover, so a waiting one with the earlier
/// address is never sent: neither a first nor a later one.
#[tokio::test(flavor = "multi_thread")]
async fn p16_a_waiting_handover_with_the_earlier_address_is_replaced() {
    let h = Harness::start(true, true).await;
    h.refreshes(2).await;
    h.node.refuse.store(true, Ordering::SeqCst);
    h.node.events.lock().unwrap().extend(h.deal_events());
    h.refreshes(2).await;
    h.configure(NEW, 1_000_000);
    h.refreshes(2).await;
    h.configure("third.invalid:8701", 1_000_000);
    h.refreshes(2).await;
    h.node.refuse.store(false, Ordering::SeqCst);
    h.refreshes(2).await;
    assert_eq!(h.handed(STREAM), ["third.invalid:8701"]);
}

/// The address changes while the first handover is being sent, or after its
/// send and before its event: the new one follows it.
#[tokio::test(flavor = "multi_thread")]
async fn p16_a_handover_sent_but_not_seen_is_followed_by_the_new_one() {
    for held in [false, true] {
        let h = Harness::start(true, true).await;
        h.refreshes(2).await;
        h.node.hold.store(held, Ordering::SeqCst);
        h.node.events.lock().unwrap().extend(h.deal_events());
        if held {
            let runtime = h.runtime.clone();
            let sending = tokio::spawn(async move { runtime.refresh().await });
            h.node.held.notified().await;
            h.configure(NEW, 1_000_000);
            h.node.hold.store(false, Ordering::SeqCst);
            h.node.release.notify_one();
            let _ = sending.await.unwrap();
        } else {
            h.refreshes(1).await;
            assert_eq!(h.handed(STREAM), [OLD]);
            h.configure(NEW, 1_000_000);
            h.miner.handover_ok.store(false, Ordering::SeqCst);
        }
        h.refreshes(2).await;
        h.stream_event(STREAM, "tee.stream.handover", handover());
        h.miner.handover_ok.store(true, Ordering::SeqCst);
        h.refreshes(2).await;
        assert_eq!(h.handed(STREAM), [OLD, NEW]);
    }
}

/// P16: at a start with restored keys the chain shows deals handed over
/// earlier, whatever the process before it sent: with the current address,
/// changed or not, each open one gets one handover, a deal without one gets
/// its first, and a failing `POST /v1/handover` or send is retried.
#[tokio::test(flavor = "multi_thread")]
async fn p16_a_start_hands_over_each_open_deal_of_the_chain_once() {
    // The process before: the new address did not get out.
    let before = handed_over().await;
    before.node.refuse.store(true, Ordering::SeqCst);
    before.configure(NEW, 1_000_000);
    before.refreshes(2).await;
    assert_eq!(before.handed(STREAM), [OLD]);
    drop(before);
    for (address, failing) in [(OLD, false), (NEW, false), (NEW, true)] {
        let h = Harness::start(true, !failing).await;
        h.configure(address, 1_000_000);
        let (closing, ended, missed) = (
            stream_address(BOOK, 0x62),
            stream_address(BOOK, 0x63),
            stream_address(BOOK, 0x64),
        );
        for stream in [STREAM, closing, ended, missed] {
            let deal = h.deal(stream);
            h.node.events.lock().unwrap().extend(deal);
        }
        for stream in [STREAM, closing, ended] {
            h.stream_event(stream, "tee.stream.handover", handover());
        }
        h.stream_event(
            closing,
            "tee.stream.closing",
            json!({"ends_at":now() + 1000}),
        );
        let over = json!({"stream":hex::encode(ended),
            "seller_wallet":hex::encode(SELLER_WALLET),"handover":true});
        h.stream_event(BOOK, "tee.stream.ended", over);
        h.refreshes(2).await;
        if failing {
            assert_eq!(h.calls("handover"), 0);
            h.node.refuse.store(true, Ordering::SeqCst);
            h.miner.handover_ok.store(true, Ordering::SeqCst);
            h.refreshes(2).await;
            assert_eq!(h.calls("handover"), 0);
            h.node.refuse.store(false, Ordering::SeqCst);
        }
        h.refreshes(2).await;
        assert_eq!(h.handed(STREAM), [address]);
        assert_eq!(h.handed(missed), [address]);
        assert_eq!(h.calls("handover"), 2);
        // Its own event is no reason for another one.
        h.stream_event(STREAM, "tee.stream.handover", handover());
        h.refreshes(2).await;
        assert_eq!(h.calls("handover"), 2);
    }
}

/// P16: a first handover that the node did not take, also with the event view
/// behind, is no handover: after a changed address the deal gets its first one
/// with the new address.
#[tokio::test(flavor = "multi_thread")]
async fn p16_a_deal_whose_first_handover_was_not_taken_gets_one_with_the_new_address() {
    for stale in [false, true] {
        let h = Harness::start(true, true).await;
        h.refreshes(2).await;
        h.node.refuse.store(true, Ordering::SeqCst);
        let deal = h.deal(STREAM);
        h.node.events.lock().unwrap().extend(deal);
        h.refreshes(1).await;
        assert_eq!(h.miner.handover_posts.load(Ordering::SeqCst), 1);
        if stale {
            h.clock
                .monotonic_ahead
                .fetch_add(1_000_000, Ordering::SeqCst);
            // P10: the node shows no newer block from here on.
            h.node.frozen.store(true, Ordering::SeqCst);
        }
        h.refreshes(1).await;
        h.node.refuse.store(false, Ordering::SeqCst);
        h.node.frozen.store(false, Ordering::SeqCst);
        h.configure(NEW, 1_000_000);
        h.refreshes(3).await;
        assert_eq!(h.handed(STREAM), [NEW], "stale: {stale}");
    }
}

/// P16: a later handover goes out whatever the event view's lag, signed or
/// not.
#[tokio::test(flavor = "multi_thread")]
async fn p16_a_later_handover_goes_out_whatever_the_view_lag() {
    for signed in [false, true] {
        let h = handed_over().await;
        if signed {
            h.node.refuse.store(true, Ordering::SeqCst);
            h.configure(NEW, 1_000_000);
            h.refreshes(1).await;
        }
        h.node.frozen.store(true, Ordering::SeqCst);
        h.clock
            .monotonic_ahead
            .fetch_add(1_000_000, Ordering::SeqCst);
        h.node.refuse.store(false, Ordering::SeqCst);
        if !signed {
            h.configure(NEW, 1_000_000);
        }
        h.refreshes(2).await;
        assert_eq!(h.handed(STREAM), [OLD, NEW], "signed: {signed}");
        h.node.frozen.store(false, Ordering::SeqCst);
        h.refreshes(3).await;
        assert_eq!(h.handed(STREAM), [OLD, NEW], "signed: {signed}");
    }
}

/// P17, T §10.13: a failed `PUT /v1/tool/admitted` is not retried with its
/// old list once a newer list exists; the miner keeps the latest.
#[tokio::test(flavor = "multi_thread")]
async fn p17_a_failed_admitted_list_never_replaces_a_newer_one() {
    let h = Harness::start(true, true).await;
    h.miner.admitted_fails.store(2, Ordering::SeqCst);
    h.refreshes(1).await;
    h.node.events.lock().unwrap().push(event(
        RELEASES,
        "tee.release.admitted",
        json!({"release_id":hex::encode([1u8;32]),"platform":"tdx",
            "measurements_sha256":hex::encode([0x81u8;32])}),
    ));
    h.refreshes(3).await;
    let bodies = h.miner.admitted_bodies.lock().unwrap().clone();
    let statuses = h.miner.admitted_statuses.lock().unwrap().clone();
    let accepted = bodies
        .iter()
        .zip(&statuses)
        .filter(|(_, status)| **status == 200)
        .map(|(body, _)| body["releases"].as_array().unwrap().len())
        .collect::<Vec<_>>();
    assert_eq!(accepted.last(), Some(&1), "{accepted:?}");
}

/// P10, P18: the event view waits only for the chain. While the task that
/// drains the wallet write queue waits for a wallet send, new chain events
/// are still read.
#[tokio::test(flavor = "multi_thread")]
async fn p18_the_event_view_reads_the_chain_while_a_wallet_send_waits() {
    let h = Harness::start(true, true).await;
    h.node.hold.store(true, Ordering::SeqCst);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let serving = h.runtime.clone();
    let server = tokio::spawn(async move {
        let _ = serving.serve(listener).await;
    });
    // The P5 renewal challenge and the offer are wallet calls; one waits.
    tokio::time::timeout(Duration::from_secs(10), h.node.held.notified())
        .await
        .expect("a wallet send waits");
    for round in 0..2 {
        h.node.events.lock().unwrap().push(event(
            PARAMETERS,
            "tee.params.tuning",
            json!({"tuning":tuning()}),
        ));
        tokio::time::timeout(Duration::from_secs(5), async {
            while !h.node.events.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("event {round} read while the wallet send waits"));
    }
    h.node.hold.store(false, Ordering::SeqCst);
    h.node.release.notify_one();
    server.abort();
}
