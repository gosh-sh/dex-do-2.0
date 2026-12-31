//! P1, P17: the seller program's first miner call at start reads `wallet`,
//! and its first `PUT /v1/tool/admitted` comes after the books of that
//! wallet's offers and deals; at a start without a restored slot the miner's
//! other tool endpoints answer `503 not_ready` until that body (T §6.1). A body is sent at every start, at each new
//! release or policy event of its platform and when the deals that a passed
//! critical change ends have ended, while the last setting of the guest clock
//! succeeded (P17, P13). P8: the first `sell` to a book waits for its accepted
//! `withdraw`. P7: no offer before its created book. Local test-only miner and
//! node doubles.
mod support;
#[path = "start_order/unread_state.rs"]
mod unread_state;
use async_trait::async_trait;
use axum::{body::Bytes, extract::State, http::Method, http::Uri, response::Response, Router};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use support::*;
use tee_seller::{
    daughter_chain::package, network::code, sandbox::Rent, BookAccount, Chain, ChainUpdate, Event,
    Fees, Funds, GuestClock, Identities, Runtime, Seller, TlsIdentity, WalletCall,
};
use tokio::net::UnixListener;

/// One base time for selection events and their packaged openings.
fn policy_time() -> u64 {
    static AT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *AT.get_or_init(|| now_ms() / 1000)
}
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// The node: one batch of events per read, then a newer block at each read;
/// `fail_reads` reads fail.
#[derive(Default)]
struct Node {
    recovery: Mutex<Vec<(tokio::time::Instant, u64)>>,
    recovery_failures: AtomicU64,
    outcomes: Mutex<Vec<Event>>,
    invoices: AtomicU64,

    reads: AtomicU64,
    batches: Mutex<VecDeque<Vec<Event>>>,
    fail_reads: AtomicU64,
    /// When set, each read takes one permit: the test lets reads through.
    gate: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    /// Each read through the gate: when it began and whether it succeeded.
    attempts: Mutex<Vec<(tokio::time::Instant, bool)>>,
    /// How far the blocks are ahead of the host clock.
    ahead_ms: AtomicU64,
    challenge_sent: AtomicBool,
    /// K4: that many asks for the code of the verifier come before the network has given it.
    code_unread: AtomicU64,
    /// The same for the code of an earlier selection.
    earlier_unread: AtomicU64,
}
/// K4: the published code of `selected`, as the chain link gives it.
fn verifier_code(selected: code::Selected) -> Option<Arc<[u8]>> {
    let at = policy_time();
    let critical = [1, at - 109, at - 91, at - 5, at + 5].map(|at| support::selected(at, true).0);
    let mut codes = critical.into_iter().chain([support::selected(0, false).0]);
    let code = codes.find(|wasm| package(blake3::hash(wasm).as_bytes()) == selected.package);
    code.map(Arc::from)
}
impl Node {
    fn block(&self) -> u64 {
        let ahead = self.ahead_ms.load(Ordering::SeqCst);
        now_ms() - 900 + self.reads.fetch_add(1, Ordering::SeqCst).min(899) + ahead
    }
}
#[async_trait]
impl Chain for Node {
    async fn earlier_code(&self, selected: code::Selected) -> Option<Arc<[u8]>> {
        let one_less = |n: u64| n.checked_sub(1);
        let unread = &self.earlier_unread;
        let unread = unread.fetch_update(Ordering::SeqCst, Ordering::SeqCst, one_less);
        verifier_code(selected).filter(|_| unread.is_err())
    }
    async fn selected_code(&self, _: [u8; 64], selected: code::Selected) -> Option<Arc<[u8]>> {
        let one_less = |n: u64| n.checked_sub(1);
        let unread = &self.code_unread;
        let unread = unread.fetch_update(Ordering::SeqCst, Ordering::SeqCst, one_less);
        verifier_code(selected).filter(|_| unread.is_err())
    }
    async fn wallet_binding(&self, _: [u8; 64]) -> Result<([u8; 32], Option<[u8; 32]>), String> {
        Ok((WALLET, Some(WALLET)))
    }
    fn wallet_public_key(&self, _: &[u8]) -> Result<[u8; 32], String> {
        Ok(WALLET)
    }
    async fn restored_calls(&self, _: &[u64]) -> Result<Vec<Event>, String> {
        self.recovery.lock().unwrap().push((
            tokio::time::Instant::now(),
            self.reads.load(Ordering::SeqCst),
        ));
        if self
            .recovery_failures
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err("Wallet history unavailable".into());
        }
        Ok(self.outcomes.lock().unwrap().clone())
    }
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        let gate = self.gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            gate.acquire().await.unwrap().forget();
        }
        let fails = self.fail_reads.load(Ordering::SeqCst) > 0;
        self.attempts
            .lock()
            .unwrap()
            .push((tokio::time::Instant::now(), !fails));
        if fails {
            self.fail_reads.fetch_sub(1, Ordering::SeqCst);
            return Err("one transient chain read error".into());
        }
        let events = self.batches.lock().unwrap().pop_front().unwrap_or_default();
        // A gate permit is itself the newer block.
        let events = if self.gate.lock().unwrap().is_some() {
            events
        } else {
            next_block(events).await
        };
        Ok(ChainUpdate {
            events,
            block_time_ms: self.block(),
        })
    }
    async fn wallet_send(
        &self,
        _: &[u8],
        _: u64,
        call: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        if call.method == "invoice" {
            self.invoices.fetch_add(1, Ordering::SeqCst);
        }
        if call.method == "challenge" {
            self.challenge_sent.store(true, Ordering::SeqCst);
        }
        Err(tee_seller::SendError::Refused("not used".into()))
    }
}

/// A miner at a start without a sealed slot (T §6.1): every tool endpoint
/// except `PUT /v1/tool/admitted` answers `503 not_ready` until its first
/// body; the seller program's state is empty. With `restored` it restored its
/// slot and serves `seller/wallet` before any body; with `fail_wallet` the
/// read of `seller/wallet` fails. `refuse_admitted` admitted
/// bodies are refused.
/// `state`, when set, is the stored state; `states` lists every stored one.
/// After a body it serves its status and, unless `withhold_wallet`, the
/// tool data `seller/wallet` (P1). A later body with a `critical_at` above
/// its key mark makes it start fresh (T §6.1): its `sign` is then
/// `FRESH_SIGN`, and its tool data and the seller program's state are gone.
#[derive(Default)]
struct Miner {
    signing: Mutex<Vec<u64>>,
    calls: Mutex<Vec<(String, Value, u64)>>,
    refuse_admitted: AtomicU64,
    withhold_wallet: AtomicBool,
    restored: AtomicBool,
    fail_wallet: AtomicBool,
    state: Mutex<Option<Value>>,
    states: Mutex<Vec<Value>>,
    mark: Mutex<Option<u64>>,
    fresh: AtomicBool,
    /// Tool key registrations succeed.
    accept_keys: AtomicBool,
    /// `GET /v1/status` answers `503 not_ready`.
    withhold_status: AtomicBool,
    /// The tool data `seller/config`; with it offers are signed.
    config: Option<Vec<u8>>,
    /// A newer `seller/config`, under `Miner-Seq` 3 (T §10.4).
    config_update: Mutex<Option<Vec<u8>>>,
    config_changed: tokio::sync::Notify,
    /// Each tool-data read: its path and its `Miner-Seq` header.
    tool_reads: Mutex<Vec<(String, Option<u64>)>>,
    /// The status reports no passed probe (T §10.9).
    probe_failed: AtomicBool,
    /// The `config_seq` of each `sale_capacity` observation, in the order the miner took them;
    /// with `slow_capacity` the next one arrives late.
    capacities: Mutex<Vec<Option<u64>>>,
    slow_capacity: AtomicBool,
    /// The tool data `seller/policy` under `Miner-Seq` 4 (T §15).
    policy: Option<Vec<u8>>,
    /// The requests so far and the one that gets no answer.
    requests: AtomicUsize,
    fault: Option<(usize, Fault)>,
    outage: Mutex<Option<tokio::time::Instant>>,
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
    /// This request and all others get a 502 for this time.
    Outage(Duration),
}
const FAULTS: [Fault; 4] = [
    Fault::Status(502),
    Fault::Status(429),
    Fault::Broken,
    Fault::Lost,
];

async fn faults(
    State(m): State<Arc<Miner>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let front = |status: u16| {
        let page = Response::builder().status(status);
        page.body("<html>front</html>".into()).unwrap()
    };
    let at = m.requests.fetch_add(1, Ordering::SeqCst);
    let Some((number, fault)) = m.fault else {
        return next.run(request).await;
    };
    if let Fault::Outage(time) = fault {
        let began = {
            let mut outage = m.outage.lock().unwrap();
            if at == number {
                *outage = Some(tokio::time::Instant::now());
            }
            *outage
        };
        if began.is_some_and(|began| began.elapsed() < time) {
            return front(502);
        }
    } else if at == number {
        match fault {
            Fault::Status(status) => return front(status),
            Fault::Lost => drop(next.run(request).await),
            _ => {}
        }
        // The server drops the connection of a handler that panics.
        panic!("the connection breaks off");
    }
    next.run(request).await
}
const FRESH_SIGN: [u8; 32] = [0x5a; 32];
const NOT_READY: &str = r#"{"error":{"code":"not_ready","message":"x"}}"#;
async fn miner(
    State(m): State<Arc<Miner>>,
    method: Method,
    uri: Uri,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    let call = format!("{method} {}", uri.path());
    let seen = headers
        .get("miner-seq")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if uri.path().starts_with("/v1/tool/data/") {
        m.tool_reads
            .lock()
            .unwrap()
            .push((uri.path().to_owned(), seen));
    }
    let admitted = m.calls.lock().unwrap().iter().any(|(c, body, _)| {
        // T 6.1, 10.13: a cleared release view makes no keys.
        c == "PUT /v1/tool/admitted"
            && (*body != json!({"release_view":null}) || m.restored.load(Ordering::SeqCst))
    });
    let value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    m.calls
        .lock()
        .unwrap()
        .push((call.clone(), value.clone(), now_ms()));
    if call == "POST /v1/invoice" {
        let n = u64::from_le_bytes(body[98..106].try_into().unwrap());
        m.signing.lock().unwrap().push(n);
        return Response::builder()
            .status(200)
            .body(invoice_signer(body).await.into())
            .unwrap();
    }
    let stored = m.state.lock().unwrap().clone();
    let (status, body): (u16, String) = match (call.as_str(), admitted) {
        ("GET /v1/tool/data/wallet", _) if m.fail_wallet.load(Ordering::SeqCst) => {
            (500, r#"{"error":{"code":"internal","message":"x"}}"#.into())
        }
        ("GET /v1/tool/data/wallet", admitted)
            if (admitted || m.restored.load(Ordering::SeqCst))
                && !m.withhold_wallet.load(Ordering::SeqCst) =>
        {
            wait_for_newer(&headers, 1).await;
            return Response::builder()
                .header("miner-seq", "1")
                .body(
                    [&WALLET[..], b"LOCAL TEST-ONLY WALLET FORMAT"]
                        .concat()
                        .into(),
                )
                .unwrap();
        }
        ("GET /v1/tool/data/config", true) if m.config.is_some() => {
            // T §10.4: a read with `Miner-Seq` waits for a greater one.
            let (seq, config) = loop {
                let changed = m.config_changed.notified();
                let current = match m.config_update.lock().unwrap().clone() {
                    Some(update) => (3, update),
                    None => (2, m.config.clone().unwrap()),
                };
                if seen.is_none_or(|seen| current.0 > seen) {
                    break current;
                }
                changed.await;
            };
            return Response::builder()
                .header("miner-seq", seq.to_string())
                .body(config.into())
                .unwrap();
        }
        ("GET /v1/tool/data/policy", true) if m.policy.is_some() => {
            wait_for_newer(&headers, 4).await;
            return Response::builder()
                .header("miner-seq", "4")
                .body(m.policy.clone().unwrap().into())
                .unwrap();
        }
        ("POST /v1/offer", true) if m.config.is_some() => (
            200,
            json!({"signed_at":now_ms() / 1000,"offer_sig":hex::encode([0x61; 64])}).to_string(),
        ),
        ("GET /v1/status", true) if !m.withhold_status.load(Ordering::SeqCst) => {
            let probe_failed = m.probe_failed.load(Ordering::SeqCst);
            let mut status = status(256, 4, !probe_failed);
            if probe_failed {
                // Enable the test's challenge marker with the passing status.
                status["owner_binding"] = Value::Null;
            }
            let profile = &mut status["profiles"][PROVIDER];
            profile["probe"][SECOND] = profile["probe"][MODEL].clone();
            // T §4: the endpoint discovered SECOND too.
            profile["models"]
                .as_array_mut()
                .unwrap()
                .push(json!(SECOND));
            profile["context_lengths"][SECOND] = json!(CONTEXT_LENGTH);
            if m.fresh.load(Ordering::SeqCst) {
                status["key_manifest"]["sign"] = json!(hex::encode(FRESH_SIGN));
            }
            (200, status.to_string())
        }
        ("GET /v1/tool/state", true) if stored.is_some() => (200, stored.unwrap().to_string()),
        ("PUT /v1/tool/state", true) => {
            *m.state.lock().unwrap() = Some(value.clone());
            m.states.lock().unwrap().push(value);
            (200, "{}".into())
        }
        // T §9.1: the sale-capacity observation is not a release list.
        ("PUT /v1/tool/admitted", _) if value.get("sale_capacity").is_some() => {
            if m.slow_capacity.swap(false, Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let seq = value["sale_capacity"]["config_seq"].as_u64();
            m.capacities.lock().unwrap().push(seq);
            (200, "{}".into())
        }
        // T section 10.9: a probe claim is answered as the core does.
        ("PUT /v1/tool/admitted", _) if value.get("probe_claim").is_some() => {
            (200, admitted_answer(&value).to_string())
        }
        ("PUT /v1/tool/admitted", _) if m.refuse_admitted.load(Ordering::SeqCst) > 0 => {
            m.refuse_admitted.fetch_sub(1, Ordering::SeqCst);
            (503, NOT_READY.into())
        }
        // K4, T §10.13: an unresolved selection clears the view.
        ("PUT /v1/tool/admitted", _) if value == json!({"release_view":null}) => (200, "{}".into()),
        ("PUT /v1/tool/admitted", true) if value.get("local_release").is_some() => {
            (200, "{}".into())
        }
        ("PUT /v1/tool/admitted", _) => {
            let critical_at = value["critical_at"].as_u64().unwrap();
            let mut mark = m.mark.lock().unwrap();
            if mark.is_some_and(|mark| critical_at > mark) {
                m.fresh.store(true, Ordering::SeqCst);
                m.withhold_wallet.store(true, Ordering::SeqCst);
                *m.state.lock().unwrap() = None;
            }
            *mark = Some(mark.map_or(critical_at, |mark| mark.max(critical_at)));
            (200, "{}".into())
        }
        ("GET /v1/tool/state", true) => (
            404,
            r#"{"error":{"code":"not_found","message":"x"}}"#.into(),
        ),
        (key, true)
            if key.starts_with("PUT /v1/tool/keys/") && m.accept_keys.load(Ordering::SeqCst) =>
        {
            (200, r#"{"key_manifest_hash":"00"}"#.into())
        }
        _ => (503, NOT_READY.into()),
    };
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(body.into())
        .unwrap()
}

struct Harness {
    _dir: SocketDirectory,
    socket: PathBuf,
    miner: Arc<Miner>,
    task: tokio::task::JoinHandle<()>,
}
fn harness(miner_state: Miner) -> Harness {
    let dir = socket_directory();
    let socket = dir.path().join("miner.sock");
    let miner_state = Arc::new(miner_state);
    let router = Router::new()
        .fallback(miner)
        .layer(axum::middleware::from_fn_with_state(
            miner_state.clone(),
            faults,
        ))
        .with_state(miner_state.clone());
    let listener = UnixListener::bind(&socket).unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    Harness {
        _dir: dir,
        socket,
        miner: miner_state,
        task,
    }
}
fn seller(tls_spki_sha256: [u8; 32], wallet: [u8; 32], miner: [u8; 32]) -> Result<Seller, String> {
    seller_of(books(&[(MODEL, BOOK)]), tls_spki_sha256, wallet, miner)
}
fn seller_of(
    book: tee_seller::BookOf,
    tls_spki_sha256: [u8; 32],
    wallet: [u8; 32],
    miner: [u8; 32],
) -> Result<Seller, String> {
    let mut s = Seller::new(
        Identities {
            wallet,
            // M K1: the wallet's address follows from its key.
            wallet_address: if wallet == WALLET {
                SELLER_WALLET
            } else {
                [0; 64]
            },
            miner,
            tls_spki_sha256,
            parameters: PARAMETERS,
            verifier: VERIFIER,
            book,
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
    )?;
    let data = selected(0, false).1;
    s.observe(event("init", VERIFIER, "avm.account.init", data, 0))
        .unwrap();
    Ok(s)
}
fn event(id: &str, source: [u8; 64], name: &str, data: Value, block_time: u64) -> Event {
    Event {
        chain_order: match id {
            "sent" => "02",
            "failed" => "03",
            _ => "01",
        }
        .into(),
        id: id.as_bytes().to_vec(),
        source,
        name: name.into(),
        data,
        block_time,
    }
}
fn market_event(block_time: u64) -> Event {
    event(
        "market",
        PARAMETERS,
        "tee.params.market",
        json!({ "market": market() }),
        block_time,
    )
}
fn admitted_puts(m: &Miner) -> Vec<(Value, u64)> {
    m.calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(c, v, _)| c == "PUT /v1/tool/admitted" && v.get("sale_capacity").is_none())
        .map(|(_, v, t)| (v.clone(), *t))
        .collect()
}
async fn start(h: &Harness, node: Arc<Node>) -> Result<Arc<Runtime>, String> {
    tokio::time::timeout(
        Duration::from_secs(20),
        Runtime::start(
            h.socket.clone(),
            node,
            seller,
            Arc::new(FakeClock::default()),
        ),
    )
    .await
    .expect("the start completes")
}

#[tokio::test(flavor = "multi_thread")]
async fn p1_a_fresh_start_reads_wallet_and_then_sends_the_admitted_body() {
    let h = harness(Miner::default());
    let node = Arc::new(Node::default());
    let time = now_ms() / 1000;
    node.batches.lock().unwrap().push_back(vec![
        market_event(time - 1),
        event(
            "release",
            RELEASES,
            "tee.release.admitted",
            json!({"release_id":hex::encode([1u8;32]),"platform":"tdx",
                "measurements_sha256":hex::encode([0x81u8;32])}),
            time - 1,
        ),
    ]);
    let runtime = start(&h, node).await.unwrap();
    let calls = h.miner.calls.lock().unwrap().clone();
    // T §6.1: without a restored slot `wallet` answers `503 not_ready`, and
    // the next miner call is the admitted body.
    assert_eq!(calls[0].0, "GET /v1/tool/data/wallet", "{calls:?}");
    assert_eq!(calls[1].0, "PUT /v1/tool/admitted", "{calls:?}");
    let mut body = calls[1].1.clone();
    let chain_time = body["chain_time"].as_u64().unwrap();
    assert!(chain_time >= time - 1);
    // T §10.13: no known cutoff, so no finite one is invented.
    assert_eq!(body["valid_until"], Value::Null);
    let fields = body.as_object_mut().unwrap();
    fields.remove("chain_time");
    fields.remove("valid_until");
    assert_eq!(
        body,
        json!({"releases":[{"release_id":hex::encode([1u8;32]),
            "measurements_sha256":hex::encode([0x81u8;32]),"retire_at":null}],"critical_at":0,
            "transfer_critical_at":0,"policy_selection":hex::encode([1u8; 32])})
    );
    assert!(
        calls.iter().any(|(c, _, _)| c == "PUT /v1/tool/state"),
        "{calls:?}"
    );
    drop(runtime);
    h.task.abort();
}

/// P13: a transient chain read error does not end the start; the start
/// reads the chain only in its retried loop.
#[tokio::test(flavor = "multi_thread")]
async fn p13_a_transient_chain_read_error_does_not_end_the_start() {
    let h = harness(Miner::default());
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(now_ms() / 1000 - 1)]);
    node.fail_reads.store(1, Ordering::SeqCst);
    let runtime = start(&h, node).await.expect("the start completes");
    assert_eq!(admitted_puts(&h.miner).len(), 1);
    drop(runtime);
    h.task.abort();
}

/// P1, P17: a restored `wallet` that cannot be read is not an absent one:
/// the start reads it again and sends no admitted body before, so no body can
/// make the miner destroy keys that an offer or a deal of that wallet holds.
#[tokio::test(flavor = "multi_thread")]
async fn p1_an_unknown_wallet_at_start_withholds_the_admitted_body() {
    let h = harness(Miner {
        restored: AtomicBool::new(true),
        fail_wallet: AtomicBool::new(true),
        ..Miner::default()
    });
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(now_ms() / 1000 - 1)]);
    let starting = tokio::spawn({
        let (socket, node) = (h.socket.clone(), node.clone());
        async move { Runtime::start(socket, node, seller, Arc::new(FakeClock::default())).await }
    });
    observed("a second read of the wallet", || {
        h.miner.calls.lock().unwrap().len() >= 2
    })
    .await;
    assert!(!starting.is_finished());
    let calls = h.miner.calls.lock().unwrap().clone();
    let calls: Vec<_> = calls.iter().map(|(c, _, _)| c.as_str()).collect();
    assert_eq!(calls, ["GET /v1/tool/data/wallet"; 2]);
    assert_eq!(node.reads.load(Ordering::SeqCst), 0, "no chain read");
    h.miner.fail_wallet.store(false, Ordering::SeqCst);
    let started = tokio::time::timeout(Duration::from_secs(20), starting).await;
    drop(started.unwrap().unwrap().expect("the start completes"));
    assert_eq!(admitted_puts(&h.miner).len(), 1);
    h.task.abort();
}

/// P1, P3, P17: whichever request of the start gets no answer, the start completes, with the TLS
/// key that the miner keeps, and it sends no admitted body before it knows the wallet.
async fn start_despite(restored: bool, fault: Option<(usize, Fault)>) -> usize {
    let key = json!({"tls":hex::encode([7u8; 32]),"unsent":[]});
    let h = harness(Miner {
        restored: AtomicBool::new(restored),
        state: Mutex::new(restored.then(|| key.clone())),
        accept_keys: AtomicBool::new(true),
        fault,
        ..Miner::default()
    });
    let node = Arc::new(Node::default());
    let market = market_event(now_ms() / 1000 - 1);
    node.batches.lock().unwrap().push_back(vec![market]);
    let started = tokio::time::timeout(
        Duration::from_secs(40),
        Runtime::start(
            h.socket.clone(),
            node,
            seller,
            Arc::new(FakeClock::default()),
        ),
    );
    let started = started
        .await
        .unwrap_or_else(|_| panic!("{restored} {fault:?}: the start hangs"));
    if let Err(error) = started {
        panic!("{restored} {fault:?}: the start ends: {error}");
    }
    let states = h.miner.states.lock().unwrap().clone();
    assert_eq!(
        states.len(),
        usize::from(!restored),
        "{fault:?}: {states:?}"
    );
    let calls = h.miner.calls.lock().unwrap().clone();
    assert_eq!(calls[0].0, "GET /v1/tool/data/wallet", "{fault:?}");
    h.task.abort();
    h.miner.requests.load(Ordering::SeqCst)
}

#[tokio::test(flavor = "multi_thread")]
async fn p1_p17_the_start_survives_each_request_without_an_answer() {
    let mut starts = tokio::task::JoinSet::new();
    for restored in [false, true] {
        let requests = start_despite(restored, None).await;
        assert!(requests >= 6, "{requests}");
        for number in 0..requests {
            for fault in FAULTS {
                starts.spawn(start_despite(restored, Some((number, fault))));
            }
        }
        for number in [0, requests / 2] {
            let outage = Fault::Outage(Duration::from_secs(5));
            starts.spawn(start_despite(restored, Some((number, outage))));
        }
    }
    let mut failed = 0;
    while let Some(start) = starts.join_next().await {
        failed += usize::from(start.is_err());
    }
    assert_eq!(failed, 0, "starts that did not complete");
}

/// Until `seen` holds, within a test observation window.
async fn observed(what: &str, seen: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !seen() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("not observed: {what}"));
}

/// `TEE_Market.md` §7: an empty update is read again at once, with no pause of the seller
/// program's own, also after a refused admitted body; the adapter waits for
/// a newer block. With blocks held (each gate permit is one newer block) the
/// start makes no read at all.
#[tokio::test(flavor = "multi_thread")]
async fn empty_updates_are_read_again_at_once_and_held_blocks_hold_the_reads() {
    let h = harness(Miner {
        refuse_admitted: AtomicU64::new(u64::MAX),
        ..Miner::default()
    });
    let node = Arc::new(Node::default());
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *node.gate.lock().unwrap() = Some(gate.clone());
    // T §10.13: the market's values give the view's freshness bound.
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(now_ms() / 1000 - 1)]);
    let start_node = node.clone();
    let socket = h.socket.clone();
    let task = tokio::spawn(async move {
        Runtime::start(socket, start_node, seller, Arc::new(FakeClock::default())).await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        node.reads.load(Ordering::SeqCst),
        0,
        "a read without a block"
    );
    let started = std::time::Instant::now();
    gate.add_permits(20);
    observed("20 empty reads", || node.reads.load(Ordering::SeqCst) == 20).await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the empty updates were paused: {:?}",
        started.elapsed()
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        node.reads.load(Ordering::SeqCst),
        20,
        "a read without a block"
    );
    assert_eq!(admitted_puts(&h.miner).len(), 20, "one body per read");
    task.abort();
    h.task.abort();
}

/// T §10.13, P10: a refused admitted body is sent again exactly once per read
/// of the event view, and not without one.
#[tokio::test(flavor = "multi_thread")]
async fn t10_13_a_refused_admitted_body_is_sent_again_once_per_read_of_the_event_view() {
    let h = harness(Miner {
        refuse_admitted: AtomicU64::new(3),
        ..Miner::default()
    });
    let node = Arc::new(Node::default());
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *node.gate.lock().unwrap() = Some(gate.clone());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(now_ms() / 1000 - 1)]);
    let start_node = node.clone();
    let socket = h.socket.clone();
    let task = tokio::spawn(async move {
        Runtime::start(socket, start_node, seller, Arc::new(FakeClock::default())).await
    });
    for sent in 1..=3 {
        gate.add_permits(1);
        observed("one more admitted body", || {
            admitted_puts(&h.miner).len() == sent
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            admitted_puts(&h.miner).len(),
            sent,
            "a body sent again without a read"
        );
    }
    gate.add_permits(1000);
    let runtime = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .unwrap()
        .unwrap()
        .expect("the start completes");
    assert_eq!(
        admitted_puts(&h.miner).len(),
        4,
        "three refused, one accepted"
    );
    drop(runtime);
    h.task.abort();
}

/// P1, P13: a refused admitted body is sent again at the next read of the
/// start loop.
#[tokio::test(flavor = "multi_thread")]
async fn p1_a_refused_admitted_body_is_sent_again_at_the_next_read() {
    let h = harness(Miner {
        refuse_admitted: AtomicU64::new(1),
        ..Miner::default()
    });
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(now_ms() / 1000 - 1)]);
    // The next block is already there (it carries an event), so the next read
    // answers at once; the body goes out again at that read, with no pause.
    node.batches.lock().unwrap().push_back(vec![event(
        "other-next",
        [0x77; 64],
        "other.event",
        json!({}),
        now_ms() / 1000 - 1,
    )]);
    let runtime = start(&h, node).await.unwrap();
    let puts = admitted_puts(&h.miner);
    assert_eq!(puts.len(), 2);
    assert!(puts[1].1 - puts[0].1 < 1000, "{puts:?}");
    drop(runtime);
    h.task.abort();
}

/// P1, P13: the start reads the history of many non-empty updates without
/// a pause between them.
#[tokio::test(flavor = "multi_thread")]
async fn p1_the_start_catches_up_without_a_pause_per_update() {
    let h = harness(Miner::default());
    let node = Arc::new(Node::default());
    let time = now_ms() / 1000;
    for i in 0..40 {
        node.batches.lock().unwrap().push_back(vec![event(
            &format!("other-{i}"),
            [0x77; 64],
            "other.event",
            json!({}),
            time - 1,
        )]);
    }
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(time - 1)]);
    let started = now_ms();
    let runtime = start(&h, node).await.unwrap();
    let took = now_ms() - started;
    assert!(took < 2000, "the start took {took} ms");
    drop(runtime);
    h.task.abort();
}

/// T §10.12, P3: the first start stores its TLS key and no certificate; a
/// restart with that state, the funds of its offer and a deal on chain stores
/// nothing.
#[tokio::test(flavor = "multi_thread")]
async fn p1_a_start_stores_only_the_tls_key_and_a_restart_stores_nothing() {
    let time = now_ms() / 1000 - 3;
    let h = harness(Miner::default());
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(time)]);
    drop(start(&h, node).await.unwrap());
    let states = h.miner.states.lock().unwrap().clone();
    assert_eq!(states.len(), 1, "{states:?}");
    let names: Vec<_> = states[0].as_object().unwrap().keys().collect();
    assert_eq!(names, ["tls", "unsent"]);
    assert_eq!(states[0]["unsent"], json!([]));
    let spki = TlsIdentity::load(h.socket.clone())
        .await
        .unwrap()
        .0
        .spki_sha256();
    h.task.abort();

    let h = harness(Miner {
        state: Mutex::new(Some(states[0].clone())),
        ..Miner::default()
    });
    let mut deal = deal_fields(STREAM);
    deal["tls_spki_sha256"] = json!(hex::encode(spki));
    let node = Arc::new(Node::default());
    node.batches.lock().unwrap().push_back(vec![
        market_event(time),
        event("deal", BOOK, "tee.stream.deployed", pack(&deal), time),
        event("rates", BOOK, "tee.stream.rates", rates(&deal), time),
    ]);
    let runtime = start(&h, node).await.unwrap();
    let _ = runtime.refresh().await;
    let states = h.miner.states.lock().unwrap().clone();
    assert!(states.is_empty(), "{states:?}");
    drop(runtime);
    h.task.abort();
}

/// P3, T §6.1, §10.12: a restart restores a stored state above 256 KiB; the
/// miner keeps a sealed state up to 1 MiB.
#[tokio::test(flavor = "multi_thread")]
async fn p3_a_restart_restores_a_stored_state_above_256_kib() {
    let time = now_ms() / 1000 - 3;
    let h = harness(Miner::default());
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(time)]);
    drop(start(&h, node).await.unwrap());
    let mut state = h.miner.states.lock().unwrap()[0].clone();
    h.task.abort();
    state["unsent"] = (1..=600u64)
        .map(|n| {
            json!({"stream":hex::encode(STREAM),"n":n,"method":"invoice",
                "cert":certificate(STREAM, n, 1),"cost":"1","sequence":n,"completed_ms":0,"due":false,"settled":false})
        })
        .collect();
    let size = state.to_string().len();
    assert!(256 * 1024 < size && size < 1024 * 1024, "{size}");
    let h = harness(Miner {
        state: Mutex::new(Some(state.clone())),
        ..Miner::default()
    });
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(time)]);
    let runtime = start(&h, node).await.expect("the stored state is restored");
    let (_, restored) = TlsIdentity::load(h.socket.clone()).await.unwrap();
    assert_eq!(restored["unsent"], state["unsent"]);
    drop(runtime);
    h.task.abort();
}

/// AVM `errors.md`.
const VM_ACCOUNT_FROZEN: u64 = 12;
const VM_INSUFFICIENT_BALANCE: u64 = 56;
/// A node with books. `calls` are those that the seller wallet accepted and
/// executed (W1); it accepts none to a book of `refused`.
#[derive(Default)]
struct BookNode {
    /// The reads of the wallet's Boosts account, on a network whose packages are known; the first
    /// one gets no answer.
    boosts_reads: Option<AtomicUsize>,
    node: Node,
    refused: Mutex<Vec<[u8; 64]>>,
    /// While set, the node accepts no `sell`; how many it refused.
    refuse_sells: AtomicBool,
    refused_sells: AtomicUsize,
    /// The status with which the called contract refuses the next call (P19).
    fails: Mutex<Option<u64>>,
    /// The called contract is frozen; the reads of its state.
    frozen: AtomicBool,
    /// While set, the read of that state fails.
    funds_unknown: AtomicBool,
    funds_reads: AtomicUsize,
    /// How long that read takes, in milliseconds.
    funds_ms: AtomicU64,
    /// `BOOK`'s money and unpaid storage rent, and the time of its last storage phase.
    shell: Mutex<u128>,
    liabilities: Mutex<u128>,
    debt: Mutex<u128>,
    paid_at: AtomicU32,
    /// The account bytes of `BOOK`, which pay rent.
    bytes: AtomicU32,
    calls: Mutex<Vec<WalletCall>>,
    stored_offers: Mutex<BTreeMap<[u8; 64], Value>>,
    /// The book `BOOK` has its code.
    exists: AtomicBool,
    /// While set, a payment to `BOOK` leaves the wallet and stays on its way.
    late: AtomicBool,
    /// For each deploy of that book, whether it succeeds and whether the book exists then.
    deploys: Mutex<VecDeque<(bool, bool)>>,
    /// The native account reads of `BOOK`.
    reads: AtomicUsize,
    /// While set, each wallet send runs and its answer is lost (P19).
    lose: AtomicBool,
    /// While set, the connection drops before the wallet sees the send.
    lose_before_send: AtomicBool,
    /// The next deploy's unknown result (P19).
    deploy_unknown: Mutex<Option<tee_seller::SendError>>,
    /// The node's text of a `network-status` read of that deploy, once it left the queue
    /// unconsumed; the status reads.
    deploy_status: Mutex<Option<String>>,
    status_reads: AtomicUsize,
    idle_eligible: Option<bool>,
    idle_reads: Mutex<Vec<([u8; 32], u64, u64)>>,
}
#[async_trait]
impl Chain for BookNode {
    async fn earlier_code(&self, selected: code::Selected) -> Option<Arc<[u8]>> {
        self.node.earlier_code(selected).await
    }
    async fn selected_code(
        &self,
        verifier: [u8; 64],
        selected: code::Selected,
    ) -> Option<Arc<[u8]>> {
        self.node.selected_code(verifier, selected).await
    }
    async fn wallet_binding(&self, _: [u8; 64]) -> Result<([u8; 32], Option<[u8; 32]>), String> {
        Ok((WALLET, Some(WALLET)))
    }
    fn wallet_public_key(&self, _: &[u8]) -> Result<[u8; 32], String> {
        Ok(WALLET)
    }
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        self.node.next_events().await
    }
    async fn native_account(
        &self,
        address: [u8; 64],
    ) -> Result<Option<tee_seller::NativeAccount>, String> {
        let wallet = tee_market_api::Address(SELLER_WALLET);
        let boosts = tee_market_api::k1::boosts(&common::testing::shared(), &wallet).0;
        if self.boosts_reads.is_none() || address != boosts {
            return Ok(None);
        }
        // Init with no work, pending purchases, elections or migration.
        let mut data = vec![tee_market_api::ROLE_BOOSTS];
        data.extend(wallet.0);
        data.extend(
            [0; 64 + 4 + 4 + 8 + 16 + 16 + 1 + 16 + 1 + 1 + 8 + 8 + 2 + 2 + 64 + 1 + 4 + 1 + 8],
        );
        Ok(Some(tee_seller::NativeAccount {
            data,
            code: [1; 32],
            shell: tee_market_api::ROOT_CLAIM_FUNDING,
            nackl: 0,
            time_ms: u64::MAX,
        }))
    }
    async fn active_balance(&self, _: [u8; 64]) -> Result<Option<(u128, u128)>, String> {
        let Some(reads) = &self.boosts_reads else {
            return Ok(None);
        };
        match reads.fetch_add(1, Ordering::SeqCst) {
            0 => Err("no answer".into()),
            // The account falls below its minimum after its first good read.
            1 => Ok(Some((tee_market_api::ROOT_CLAIM_FUNDING, 0))),
            _ => Ok(Some((0, 0))),
        }
    }
    fn market(&self) -> Option<tee_market_api::Shared> {
        let known = self.boosts_reads.is_some();
        known.then(common::testing::shared)
    }
    async fn idle_boost_eligible(
        &self,
        endpoint: [u8; 32],
        from: u64,
        through: u64,
    ) -> Option<bool> {
        self.idle_reads
            .lock()
            .unwrap()
            .push((endpoint, from, through));
        self.idle_eligible
    }
    async fn funds(&self, account: [u8; 64]) -> Option<Funds> {
        let rent = Rent {
            frozen: self.frozen.load(Ordering::SeqCst),
            due: *self.debt.lock().unwrap(),
            last_paid: self.paid_at.load(Ordering::SeqCst),
            bytes: self.bytes.load(Ordering::SeqCst),
        };
        // Only `BOOK` has such a state here; any other book has its rent paid.
        assert!(account == BOOK || rent == Rent::default());
        self.funds_reads.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(self.funds_ms.load(Ordering::SeqCst))).await;
        let known = !self.funds_unknown.load(Ordering::SeqCst);
        known.then(|| Funds {
            shell: *self.shell.lock().unwrap(),
            rent,
            held: *self.liabilities.lock().unwrap(),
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
        if self.refused.lock().unwrap().contains(&call.to) {
            return Err(tee_seller::SendError::Refused("not accepted".into()));
        }
        if call.method == "sell" && self.refuse_sells.load(Ordering::SeqCst) {
            self.refused_sells.fetch_add(1, Ordering::SeqCst);
            return Err(tee_seller::SendError::Refused("not accepted".into()));
        }
        // W1: the wallet executes the send.
        let sent = json!({"nonce":nonce,"to":hex::encode(call.to),"value":call.value.to_string()});
        let mut outcomes = vec![event(
            &format!("sent {nonce}"),
            SELLER_WALLET,
            "tee.wallet.sent",
            sent,
            nonce.div_ceil(1000),
        )];
        let mut fails = self.fails.lock().unwrap().take();
        let mut debt = self.debt.lock().unwrap();
        if call.to == BOOK && call.method == "receive" && self.late.load(Ordering::SeqCst) {
            // The test credits it.
        } else if call.to == BOOK && call.method == "receive" {
            *self.shell.lock().unwrap() += call.value - std::mem::take(&mut *debt);
            let at = u32::try_from(nonce.div_ceil(1000)).unwrap();
            self.paid_at.store(at, Ordering::SeqCst);
            self.frozen.store(false, Ordering::SeqCst);
        } else if call.to == BOOK && *debt > 0 {
            fails = Some(if self.frozen.load(Ordering::SeqCst) {
                VM_ACCOUNT_FROZEN
            } else {
                VM_INSUFFICIENT_BALANCE
            });
        }
        if let Some(status) = fails {
            outcomes.push(event(
                &format!("failed {nonce}"),
                SELLER_WALLET,
                "tee.call.failed",
                json!({"nonce":nonce,"to":hex::encode(call.to),"status":status}),
                nonce.div_ceil(1000),
            ));
        } else if call.method == "withdraw" {
            if let Some(deleted) = self.stored_offers.lock().unwrap().remove(&call.to) {
                outcomes.push(event(
                    &format!("withdrawn {nonce}"),
                    call.to,
                    "tee.offer.deleted",
                    deleted,
                    nonce.div_ceil(1000),
                ));
            }
        }
        let mut batches = self.node.batches.lock().unwrap();
        match batches.back_mut() {
            Some(batch) => batch.extend(outcomes),
            None => batches.push_back(outcomes),
        }
        self.calls.lock().unwrap().push(call);
        if self.lose.load(Ordering::SeqCst) {
            return Err(tee_seller::SendError::unknown());
        }
        Ok(())
    }
    /// P7: the native account of `BOOK`: with code once deployed, else with the money that it
    /// received, else absent.
    async fn book_account(&self, model: &str, _: u64) -> Result<BookAccount, String> {
        assert_eq!(model, MODEL);
        self.reads.fetch_add(1, Ordering::SeqCst);
        let shell = *self.shell.lock().unwrap();
        Ok(if self.exists.load(Ordering::SeqCst) {
            BookAccount::Initialized
        } else if shell > 0 {
            BookAccount::Uninitialized { shell }
        } else {
            BookAccount::Absent
        })
    }
    async fn message_status(&self, node: &str, message_hash: &str) -> Option<String> {
        assert_eq!((node, message_hash), ("http://node.invalid", "deploy-hash"));
        self.status_reads.fetch_add(1, Ordering::SeqCst);
        self.deploy_status.lock().unwrap().clone()
    }
    async fn book_init_funding(&self) -> Result<u128, String> {
        Ok(BOOK_INIT_FUNDING)
    }
    async fn deploy_book(
        &self,
        wallet: &[u8],
        model: &str,
        _: u64,
    ) -> Result<(), tee_seller::SendError> {
        assert_eq!(wallet, b"LOCAL TEST-ONLY WALLET FORMAT");
        assert_eq!(model, MODEL);
        let funded = *self.shell.lock().unwrap() >= BOOK_INIT_FUNDING;
        assert!(funded, "the book's address has its money before the deploy");
        let deploy = self.deploys.lock().unwrap().pop_front();
        let (deployed, exists) = deploy.expect("no other deploy");
        if exists && !self.exists.swap(true, Ordering::SeqCst) {
            self.node
                .batches
                .lock()
                .unwrap()
                .push_back(vec![book_deployed()]);
        }
        if let Some(error) = self.deploy_unknown.lock().unwrap().take() {
            return Err(error);
        }
        deployed
            .then_some(())
            .ok_or_else(|| tee_seller::SendError::Refused("not accepted".into()))
    }
}

/// P7, K2: the Book startup funding of this chain double.
const BOOK_INIT_FUNDING: u128 = tee_market_api::ACCOUNT_START;
const SECOND: &str = "second";
const SECOND_BOOK: [u8; 64] = [0x28; 64];
type BookEvent = ([u8; 64], &'static str, Value);
/// P7: the AVM's deploy event of the book `BOOK`.
fn book_deployed() -> Event {
    let data = json!({"account":hex::encode(BOOK)});
    event(
        "deployed",
        BOOK,
        "avm.account.init",
        data,
        now_ms() / 1000 - 100,
    )
}
fn created(model: &str, book: [u8; 64]) -> BookEvent {
    let model_hash = hex::encode(Sha256::digest(model.as_bytes()));
    let data = json!({"model_hash":model_hash,"flags":0,"model_name":model});
    (book, "tee.book.created", data)
}
/// A restarted runtime of `node` with every P8 condition met for `models`,
/// registered with its kept TLS key, their created books and the offers it had
/// there before the start.
async fn offering(
    node: &Arc<BookNode>,
    models: &'static [(&'static str, [u8; 64])],
) -> (Harness, Arc<Runtime>) {
    let stored = json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(endpoint_digest(PROVIDER)),
        "miner_pubkey":hex::encode(miner_key()),"signed_at":now_ms() / 1000 - 100});
    let books = models.iter().flat_map(|(model, book)| {
        node.stored_offers
            .lock()
            .unwrap()
            .insert(*book, stored.clone());
        let stored = (*book, "tee.offer.stored", stored.clone());
        [created(model, *book), stored]
    });
    selling(node, models, books.collect()).await
}
/// The same runtime with these events of its books.
async fn selling(
    node: &Arc<BookNode>,
    models: &'static [(&'static str, [u8; 64])],
    books: Vec<BookEvent>,
) -> (Harness, Arc<Runtime>) {
    let mut config = config();
    for (model, _) in models {
        config["models"][*model] = config["models"][MODEL].clone();
    }
    let h = harness(Miner {
        state: Mutex::new(Some(json!({"tls":hex::encode([0x11u8; 32]),"unsent":[]}))),
        accept_keys: AtomicBool::new(true),
        config: Some(serde_json::to_vec(&config).unwrap()),
        ..Miner::default()
    });
    let time = policy_time() - 100;
    let mut events = vec![
        (PARAMETERS, "tee.params.tuning", json!({"tuning":tuning()})),
        (PARAMETERS, "tee.params.market", json!({"market":market()})),
    ];
    events.extend(books);
    let event = |(i, (source, name, data)): (usize, ([u8; 64], &str, Value))| {
        event(&i.to_string(), source, name, data, time)
    };
    let events = events.into_iter().enumerate().map(event).collect();
    node.node.batches.lock().unwrap().push_back(events);
    let seller = move |tls_spki_sha256, wallet, miner| {
        seller_of(support::books(models), tls_spki_sha256, wallet, miner)
    };
    let runtime = tokio::time::timeout(
        Duration::from_secs(20),
        Runtime::start(
            h.socket.clone(),
            node.clone(),
            seller,
            Arc::new(FakeClock::default()),
        ),
    )
    .await
    .expect("the start completes")
    .unwrap();
    // The registration of the kept TLS key (P3).
    let spki = TlsIdentity::load(h.socket.clone())
        .await
        .unwrap()
        .0
        .spki_sha256();
    let mut registered = registration(time, time + 86_400);
    registered["tls_spki_sha256"] = json!(hex::encode(spki));
    let registered = event((
        usize::MAX,
        (SELLER_WALLET, "tee.registration_v2", registered),
    ));
    node.node
        .batches
        .lock()
        .unwrap()
        .push_back(vec![registered]);
    (h, runtime)
}

async fn renew_stored_offer(node: &Arc<BookNode>) -> (u64, u64, Value) {
    let (h, runtime) = selling(node, &[(MODEL, BOOK)], vec![created(MODEL, BOOK)]).await;
    let refresh = || async {
        tokio::time::timeout(Duration::from_secs(8), runtime.refresh())
            .await
            .expect("the seller reads another view")
            .unwrap();
    };
    for _ in 0..4 {
        refresh().await;
    }
    let signed_at = node
        .calls
        .lock()
        .unwrap()
        .iter()
        .find(|call| call.method == "sell")
        .unwrap()
        .body["signed_at"]
        .as_u64()
        .unwrap();
    let stored_at = signed_at + 1;
    node.node.batches.lock().unwrap().push_back(vec![event(
        "offer now stored", BOOK, "tee.offer.stored",
        json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(endpoint_digest(PROVIDER)),
            "miner_pubkey":hex::encode(miner_key()),"signed_at":signed_at}),
        stored_at,
    )]);
    refresh().await;
    refresh().await;
    let mut update = config();
    update["models"][MODEL][PROVIDER]["prices"][0] = json!(1_000_001);
    *h.miner.config_update.lock().unwrap() = Some(serde_json::to_vec(&update).unwrap());
    h.miner.config_changed.notify_waiters();
    refresh().await;
    let requests = h.miner.calls.lock().unwrap();
    let (_, renewal, _) = requests
        .iter()
        .filter(|(method, _, _)| method == "POST /v1/offer")
        .nth(1)
        .expect("the miner receives the ordinary offer renewal");
    let calls = node.calls.lock().unwrap();
    let renewed = calls
        .iter()
        .filter(|call| call.method == "sell")
        .nth(1)
        .expect("the wallet sends the signed renewal");
    for field in ["boost_previous_signed_at", "boost_through"] {
        assert_eq!(renewed.body[field], renewal[field]);
    }
    h.task.abort();
    (signed_at, stored_at, renewal.clone())
}

/// B §2 and §5: an ordinary renewal still signs when mining eligibility cannot be confirmed.
#[tokio::test(flavor = "multi_thread")]
async fn b2_a_renewal_without_confirmed_eligibility_signs_no_idle_interval() {
    // The events of the provider say no, or cannot be read.
    for idle_eligible in [Some(false), None] {
        let node = Arc::new(BookNode {
            shell: Mutex::new(tee_market_api::ACCOUNT_MINIMUM),
            idle_eligible,
            ..BookNode::default()
        });
        let (_, _, renewal) = renew_stored_offer(&node).await;
        assert_eq!(renewal["boost_previous_signed_at"], 0);
        assert_eq!(renewal["boost_through"], 0);
        assert_eq!(node.idle_reads.lock().unwrap().len(), 1);
    }
}

/// B §2 and §5: the provider's events confirm the interval from the original Book store, and the signature
/// names the original version.
#[tokio::test(flavor = "multi_thread")]
async fn b2_a_renewal_signs_the_interval_confirmed_for_the_original_endpoint() {
    let node = Arc::new(BookNode {
        shell: Mutex::new(tee_market_api::ACCOUNT_MINIMUM),
        idle_eligible: Some(true),
        ..BookNode::default()
    });
    let (signed_at, stored_at, renewal) = renew_stored_offer(&node).await;
    assert_eq!(renewal["boost_previous_signed_at"], signed_at);
    let through = renewal["boost_through"].as_u64().unwrap();
    assert!(through > stored_at);
    assert_eq!(
        *node.idle_reads.lock().unwrap(),
        [(endpoint_digest(PROVIDER), stored_at, through)],
    );
}

/// P8: after a start a `withdraw` goes before the first `sell` to a book, which
/// waits for the book to delete the old offer and then funds every free slot.
/// A stored offer whose `withdraw` is not accepted holds new capacity of every
/// book: its slots are not reconciled (P8: restart recovery before new
/// capacity).
#[tokio::test(flavor = "multi_thread")]
async fn p8_the_first_sell_to_a_book_waits_for_its_accepted_withdraw() {
    let node = Arc::new(BookNode::default());
    *node.shell.lock().unwrap() = tee_market_api::ACCOUNT_MINIMUM;
    node.refused.lock().unwrap().push(BOOK);
    let (h, runtime) = offering(&node, &[(MODEL, BOOK), (SECOND, SECOND_BOOK)]).await;
    let sell = |book| (book, "sell", OFFER_RENT + 4 * DEAL_NETWORK_FEE);
    let expected = [
        vec![(SECOND_BOOK, "withdraw", 0)],
        vec![(BOOK, "withdraw", 0), sell(BOOK), sell(SECOND_BOOK)],
    ];
    for expected in expected {
        for _ in 0..4 {
            let _ = runtime.refresh().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let calls = std::mem::take(&mut *node.calls.lock().unwrap());
        let mut calls: Vec<_> = calls
            .iter()
            .map(|c| (c.to, c.method.as_str(), c.value))
            .collect();
        calls.sort();
        let mut expected = expected;
        expected.sort();
        assert_eq!(calls, expected);
        node.refused.lock().unwrap().clear();
    }
    drop(runtime);
    h.task.abort();
}

/// The calls of a method that the wallet executed.
fn executed(node: &BookNode, method: &str) -> usize {
    let calls = node.calls.lock().unwrap();
    calls.iter().filter(|call| call.method == method).count()
}

/// P19: money that makes a frozen Book active again comes without an event. The seller program
/// reads the state of the contract that refused as frozen, and of no other, pays the debt of the Book
/// of its offer, and sends the call again once it is active.
#[tokio::test(flavor = "multi_thread")]
async fn p19_a_call_that_a_frozen_book_refused_goes_out_again_once_it_is_active() {
    let node = Arc::new(BookNode::default());
    *node.shell.lock().unwrap() = tee_market_api::ACCOUNT_MINIMUM;
    node.frozen.store(true, Ordering::SeqCst);
    *node.debt.lock().unwrap() = 1_044;
    *node.shell.lock().unwrap() = 0;
    // An unknown state neither pays nor sends again.
    node.funds_unknown.store(true, Ordering::SeqCst);
    let (h, runtime) = offering(&node, &[(MODEL, BOOK)]).await;
    refresh(&runtime).await;
    assert!(node.funds_reads.load(Ordering::SeqCst) > 1);
    assert_eq!(book_calls(&node), ["withdraw"]);
    node.funds_unknown.store(false, Ordering::SeqCst);
    refresh(&runtime).await;
    let calls = ["withdraw", "receive", "withdraw", "sell"];
    assert_eq!(book_calls(&node), calls);
    // A new event from the recovered Book prompts a fresh read without a second payment.
    let signed_at = node.calls.lock().unwrap().last().unwrap().body["signed_at"]
        .as_u64()
        .unwrap();
    node.node.batches.lock().unwrap().push_back(vec![event(
        "recovered book", BOOK, "tee.offer.stored",
        json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(endpoint_digest(PROVIDER)),
            "miner_pubkey":hex::encode(miner_key()),"signed_at":signed_at}),
        signed_at + 1,
    )]);
    let reads = node.funds_reads.load(Ordering::SeqCst);
    refresh(&runtime).await;
    assert!(node.funds_reads.load(Ordering::SeqCst) > reads);
    assert_eq!(book_calls(&node), calls);
    drop(runtime);
    h.task.abort();
}

/// P7, P19: a Book that owes storage rent refuses every call and emits no event. The seller program
/// pays exactly that rent with one `receive`; the refused `withdraw` then goes out again, and
/// the offer after it.
#[tokio::test(flavor = "multi_thread")]
async fn p7_a_book_that_owes_rent_is_paid_and_takes_the_refused_withdraw_and_the_offer() {
    let node = Arc::new(BookNode::default());
    *node.shell.lock().unwrap() = tee_market_api::ACCOUNT_MINIMUM;
    *node.debt.lock().unwrap() = 1_044;
    *node.shell.lock().unwrap() = 0;
    // The first native view is unavailable until the refusal.
    node.funds_unknown.store(true, Ordering::SeqCst);
    let (h, runtime) = offering(&node, &[(MODEL, BOOK)]).await;
    refresh(&runtime).await;
    assert_eq!(book_calls(&node), ["withdraw"]);
    node.funds_unknown.store(false, Ordering::SeqCst);
    refresh(&runtime).await;
    let calls = ["withdraw", "receive", "withdraw", "sell"];
    assert_eq!(book_calls(&node), calls);
    assert_eq!(node.calls.lock().unwrap()[1].value, 2_000_001_044);
    drop(runtime);
    h.task.abort();
}

/// P7, P8: a Book whose money ends before the offer does gets, before the `sell`, what its rent up to
/// that time costs above its own money.
#[tokio::test(flavor = "multi_thread")]
async fn p7_a_book_gets_the_rent_up_to_the_expiry_of_an_offer_before_it() {
    let node = Arc::new(BookNode::default());
    *node.shell.lock().unwrap() = tee_market_api::ACCOUNT_MINIMUM;
    let paid = u32::try_from(now_ms() / 1000).unwrap();
    node.paid_at.store(paid, Ordering::SeqCst);
    node.bytes.store(5_000, Ordering::SeqCst);
    *node.shell.lock().unwrap() = 1_000_000;
    let (h, runtime) = offering(&node, &[(MODEL, BOOK)]).await;
    refresh(&runtime).await;
    assert_eq!(book_calls(&node), ["receive", "withdraw", "sell"]);
    let calls = node.calls.lock().unwrap().clone();
    assert_eq!(calls[0].value, 1_999_000_000);
    drop(runtime);
    h.task.abort();
}

async fn refresh(runtime: &Runtime) {
    for _ in 0..8 {
        let _ = runtime.refresh().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The methods of the seller wallet's calls to `BOOK`, its only book, in their order.
fn book_calls(node: &BookNode) -> Vec<String> {
    let calls = node.calls.lock().unwrap();
    assert!(calls.iter().all(|call| call.to == BOOK));
    calls.iter().map(|call| call.method.clone()).collect()
}

/// P19: the running program reads that state itself, after each read of the event view.
#[tokio::test(flavor = "multi_thread")]
async fn p19_the_served_program_follows_a_frozen_book() {
    let node = Arc::new(BookNode::default());
    *node.shell.lock().unwrap() = tee_market_api::ACCOUNT_MINIMUM;
    node.frozen.store(true, Ordering::SeqCst);
    *node.debt.lock().unwrap() = 1_044;
    *node.shell.lock().unwrap() = 0;
    node.funds_unknown.store(true, Ordering::SeqCst);
    let (h, runtime) = offering(&node, &[(MODEL, BOOK)]).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let served = tokio::spawn(runtime.serve(listener));
    let until = |done: fn(&BookNode) -> bool| {
        let node = node.clone();
        async move {
            let wait = async {
                while !done(&node) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(20), wait).await
        }
    };
    let read = until(|node| node.funds_reads.load(Ordering::SeqCst) > 1).await;
    read.expect("the program reads the frozen book");
    assert_eq!(executed(&node, "withdraw"), 1);
    node.funds_unknown.store(false, Ordering::SeqCst);
    let sent = until(|node| executed(node, "withdraw") == 2 && executed(node, "sell") == 1).await;
    sent.expect("the refused withdraw goes out again");
    served.abort();
    h.task.abort();
}

/// P7, P8: the running program makes the offer that waits for the money of its Book after the block
/// whose read shows it, and waits for no other block.
#[tokio::test(flavor = "multi_thread")]
async fn p7_a_held_offer_goes_out_after_the_block_that_shows_the_money() {
    let node = Arc::new(BookNode::default());
    *node.shell.lock().unwrap() = 0;
    node.late.store(true, Ordering::SeqCst);
    let (h, runtime) = offering(&node, &[(MODEL, BOOK)]).await;
    refresh(&runtime).await;
    assert_eq!(book_calls(&node), ["receive", "withdraw"]);
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *node.node.gate.lock().unwrap() = Some(gate.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let served = tokio::spawn(runtime.serve(listener));
    tokio::time::sleep(Duration::from_millis(500)).await;
    *node.shell.lock().unwrap() = 1_000_000_000_000;
    let now = u32::try_from(now_ms() / 1000).unwrap();
    node.paid_at.store(now + 1, Ordering::SeqCst);
    // The read ends after the pass that starts with the block.
    node.funds_ms.store(500, Ordering::SeqCst);
    gate.add_permits(1);
    let sold = async {
        while executed(&node, "sell") == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let sold = tokio::time::timeout(Duration::from_secs(20), sold).await;
    sold.expect("the offer goes out without another block");
    served.abort();
    h.task.abort();
}

/// P8, P19: a `sell` that the node refuses does not run and holds nothing: the same offer goes
/// out again at the next pass and is stored once after the node takes calls again.
#[tokio::test(flavor = "multi_thread")]
async fn p8_a_sell_that_the_node_refused_goes_out_again() {
    let node = Arc::new(BookNode::default());
    *node.shell.lock().unwrap() = tee_market_api::ACCOUNT_MINIMUM;
    node.refuse_sells.store(true, Ordering::SeqCst);
    let (h, runtime) = selling(&node, &[(MODEL, BOOK)], vec![created(MODEL, BOOK)]).await;
    let refresh = || async {
        for _ in 0..8 {
            let _ = runtime.refresh().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    refresh().await;
    assert!(node.refused_sells.load(Ordering::SeqCst) > 1);
    assert_eq!(executed(&node, "sell"), 0);
    node.refuse_sells.store(false, Ordering::SeqCst);
    refresh().await;
    assert_eq!(executed(&node, "sell"), 1);
    let posts = h.miner.calls.lock().unwrap();
    let signed = posts.iter().filter(|(call, _, _)| call == "POST /v1/offer");
    assert_eq!(signed.count(), 1, "one signed offer");
    drop(posts);
    drop(runtime);
    h.task.abort();
}

/// P7, K2, B13: the book of a configured model, with no listing, without its
/// `tee.book.created` event: an absent one gets the native charge of its deploy once and a deploy,
/// which another may make first; one with code gets neither. The offer waits
/// for that event.
#[tokio::test(flavor = "multi_thread")]
async fn p7_an_offer_waits_for_its_created_book() {
    for (exists, deploys) in [
        (true, vec![]),
        (false, vec![(true, true)]),
        (false, vec![(false, true)]),
        // Refused before the money is there.
        (false, vec![(false, false), (true, true)]),
    ] {
        let case = format!("{exists} {deploys:?}");
        let balance = if exists {
            tee_market_api::ACCOUNT_MINIMUM
        } else {
            0
        };
        let node = Arc::new(BookNode {
            exists: AtomicBool::new(exists),
            shell: Mutex::new(balance),
            deploys: Mutex::new(deploys.into()),
            ..BookNode::default()
        });
        let (h, runtime) = selling(&node, &[(MODEL, BOOK)], vec![]).await;
        if exists {
            node.node
                .batches
                .lock()
                .unwrap()
                .push_back(vec![book_deployed()]);
        }
        // P7: no network list of providers or models gates the start of a book.
        let tuning = (PARAMETERS, "tee.params.tuning", json!({"tuning":tuning()}));
        for (id, (source, name, data), expected) in [
            (
                "selected",
                tuning,
                if exists {
                    vec![]
                } else {
                    vec![("receive", BOOK_INIT_FUNDING)]
                },
            ),
            (
                "created",
                created(MODEL, BOOK),
                vec![("withdraw", 0), ("sell", OFFER_RENT + 4 * DEAL_NETWORK_FEE)],
            ),
        ] {
            let next = event(id, source, name, data, now_ms() / 1000 - 100);
            node.node.batches.lock().unwrap().push_back(vec![next]);
            for _ in 0..4 {
                let _ = runtime.refresh().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let calls = std::mem::take(&mut *node.calls.lock().unwrap());
            assert!(calls.iter().all(|call| call.to == BOOK), "{case} {id}");
            let calls: Vec<_> = calls.iter().map(|c| (c.method.as_str(), c.value)).collect();
            assert_eq!(calls, expected, "{case} {id}");
        }
        assert!(node.deploys.lock().unwrap().is_empty(), "{case}");
        assert!(node.exists.load(Ordering::SeqCst), "{case}");
        drop(runtime);
        h.task.abort();
    }
}

/// P7: the book of a model that the accepted `config` no longer selects is
/// not deployed, and its `receive` is not sent again on expiry alone (P19).
#[tokio::test(flavor = "multi_thread")]
async fn p7_a_book_of_a_model_no_longer_selected_is_not_deployed() {
    let node = Arc::new(BookNode {
        deploys: Mutex::new([(false, false)].into()),
        ..BookNode::default()
    });
    let (h, runtime) = selling(&node, &[(MODEL, BOOK)], vec![]).await;
    let refresh = || async {
        for _ in 0..4 {
            let _ = runtime.refresh().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        std::mem::take(&mut *node.calls.lock().unwrap()).len()
    };
    // The deploy is refused once; the model is no longer selected at the next try.
    tokio::time::timeout(Duration::from_secs(20), async {
        while !node.deploys.lock().unwrap().is_empty() {
            let _ = runtime.refresh().await;
        }
    })
    .await
    .expect("a deploy");
    let mut other = config();
    other["models"] = json!({});
    *h.miner.config_update.lock().unwrap() = Some(serde_json::to_vec(&other).unwrap());
    h.miner.config_changed.notify_waiters();
    assert_eq!(refresh().await, 1);
    assert_eq!(refresh().await, 0);
    // P7, P19: the event view passes the `expire_at` of the first `receive`,
    // 300 s after its nonce; it is not sent again on expiry alone.
    node.node.ahead_ms.store(400_000, Ordering::SeqCst);
    assert_eq!(refresh().await, 0);
    assert_eq!(refresh().await, 0);
    drop(runtime);
    h.task.abort();
}

/// P7, P19: a `receive` whose answer the node lost stays in flight until its
/// book's `tee.book.created` event, so it goes out once before its `expire_at`.
#[tokio::test(flavor = "multi_thread")]
async fn p7_a_receive_without_an_answer_goes_out_once_before_its_expire_at() {
    let node = Arc::new(BookNode {
        lose: AtomicBool::new(true),
        deploys: Mutex::new([(true, true)].into()),
        ..BookNode::default()
    });
    let (h, runtime) = selling(&node, &[(MODEL, BOOK)], vec![]).await;
    for _ in 0..4 {
        let _ = runtime.refresh().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let calls = std::mem::take(&mut *node.calls.lock().unwrap());
    let calls: Vec<_> = calls
        .iter()
        .map(|c| (c.to, c.method.as_str(), c.value))
        .collect();
    assert_eq!(calls, [(BOOK, "receive", BOOK_INIT_FUNDING)]);
    drop(runtime);
    h.task.abort();
}

/// P7, P19: a lost send that the wallet never executed cannot fund the
/// deploy, and it is not sent again on expiry alone.
#[tokio::test(flavor = "multi_thread")]
async fn p7_a_lost_unexecuted_receive_cannot_fund_a_deploy() {
    let node = Arc::new(BookNode {
        lose_before_send: AtomicBool::new(true),
        deploys: Mutex::new([(true, true)].into()),
        ..BookNode::default()
    });
    let (h, runtime) = selling(&node, &[(MODEL, BOOK)], vec![]).await;
    let _ = runtime.refresh().await;
    node.lose_before_send.store(false, Ordering::SeqCst);
    let _ = runtime.refresh().await;
    assert!(node.calls.lock().unwrap().is_empty());
    assert!(!node.exists.load(Ordering::SeqCst));

    node.node.ahead_ms.store(400_000, Ordering::SeqCst);
    let _ = runtime.refresh().await;
    let _ = runtime.refresh().await;
    assert!(node.calls.lock().unwrap().is_empty());
    assert!(!node.exists.load(Ordering::SeqCst));
    drop(runtime);
    h.task.abort();
}

/// P7: an executed receive with a lost reply: the book's native account, funded
/// without code, decides the deploy, not the wallet's acceptance event; no
/// second funding goes out.
#[tokio::test(flavor = "multi_thread")]
async fn p7_an_executed_receive_with_a_lost_reply_deploys_from_the_native_account() {
    let node = Arc::new(BookNode {
        lose: AtomicBool::new(true),
        deploys: Mutex::new([(true, true)].into()),
        ..BookNode::default()
    });
    let (h, runtime) = selling(&node, &[(MODEL, BOOK)], vec![]).await;
    let _ = runtime.refresh().await;
    assert_eq!(node.calls.lock().unwrap().len(), 1);
    let acceptance = node.node.batches.lock().unwrap().pop_front().unwrap();
    assert_eq!(acceptance[0].name, "tee.wallet.sent");
    let _ = runtime.refresh().await;
    assert!(node.exists.load(Ordering::SeqCst));

    node.node.batches.lock().unwrap().push_back(acceptance);
    let _ = runtime.refresh().await;
    assert!(node.exists.load(Ordering::SeqCst));
    assert_eq!(node.calls.lock().unwrap().len(), 1);
    drop(runtime);
    h.task.abort();
}

/// P7, P19: a funded book's deploy that the node queued without a native outcome is awaited at
/// that node by its message hash: no other deploy goes out while the book reads funded without
/// code, and only the node's definitive rejection of the original lets the next deploy go out.
#[tokio::test(flavor = "multi_thread")]
async fn p7_a_deploy_without_a_native_outcome_is_awaited_not_sent_again() {
    let node = Arc::new(BookNode {
        shell: Mutex::new(BOOK_INIT_FUNDING),
        deploy_unknown: Mutex::new(Some(tee_seller::SendError::Unknown {
            message_hash: Some("deploy-hash".into()),
            node: Some("http://node.invalid".into()),
        })),
        deploys: Mutex::new([(true, false), (true, true)].into()),
        ..BookNode::default()
    });
    let (h, runtime) = selling(&node, &[(MODEL, BOOK)], vec![]).await;
    for _ in 0..8 {
        let _ = runtime.refresh().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(node.deploys.lock().unwrap().len(), 1, "one deploy went out");
    assert!(node.status_reads.load(Ordering::SeqCst) > 0);
    assert!(!node.exists.load(Ordering::SeqCst));
    *node.deploy_status.lock().unwrap() = Some("MESSAGE_EXPIRED".into());
    for _ in 0..8 {
        let _ = runtime.refresh().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(node.deploys.lock().unwrap().is_empty());
    assert!(node.exists.load(Ordering::SeqCst));
    let funded = node.calls.lock().unwrap().is_empty();
    assert!(funded, "no funding of a funded book");
    drop(runtime);
    h.task.abort();
}

/// P7, P19: after a lost reply, an uninitialized account cannot distinguish a pending deploy
/// from a rejected one. A new deploy must wait for that distinction.
#[tokio::test(flavor = "multi_thread")]
async fn p7_a_lost_deploy_response_does_not_authorize_another_deploy() {
    let node = Arc::new(BookNode {
        shell: Mutex::new(BOOK_INIT_FUNDING),
        deploy_unknown: Mutex::new(Some(tee_seller::SendError::unknown())),
        deploys: Mutex::new([(true, false), (true, true)].into()),
        ..BookNode::default()
    });
    let (h, runtime) = selling(&node, &[(MODEL, BOOK)], vec![]).await;
    for _ in 0..8 {
        let _ = runtime.refresh().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(node.deploys.lock().unwrap().len(), 1);
    assert!(node.calls.lock().unwrap().is_empty());
    drop(runtime);
    h.task.abort();
}

/// P7, P19: a lost deploy goes out again each time that the event view passed its `expire_at` while
/// the book's account still has no code: no attempt can run any more. The book is not funded again.
#[tokio::test(flavor = "multi_thread")]
async fn p7_a_lost_deploy_goes_out_again_past_its_expire_at() {
    let named = || tee_seller::SendError::Unknown {
        message_hash: Some("deploy-hash".into()),
        node: Some("http://node.invalid".into()),
    };
    let unknowns: [fn() -> tee_seller::SendError; 2] = [tee_seller::SendError::unknown, named];
    for unknown in unknowns {
        let node = Arc::new(BookNode {
            deploy_unknown: Mutex::new(Some(unknown())),
            deploys: Mutex::new([(true, false), (true, false), (true, false), (true, true)].into()),
            ..BookNode::default()
        });
        let (h, runtime) = selling(&node, &[(MODEL, BOOK)], vec![]).await;
        let refresh = || async {
            for _ in 0..8 {
                let _ = runtime.refresh().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        refresh().await;
        for (left, ahead_ms) in [(3, 400_000), (2, 800_000), (1, 1_200_000)] {
            assert_eq!(node.deploys.lock().unwrap().len(), left, "one deploy");
            let lost = (left > 1).then(unknown);
            *node.deploy_unknown.lock().unwrap() = lost;
            node.node.ahead_ms.store(ahead_ms, Ordering::SeqCst);
            refresh().await;
        }
        assert!(node.deploys.lock().unwrap().is_empty());
        assert!(node.exists.load(Ordering::SeqCst));
        let calls = std::mem::take(&mut *node.calls.lock().unwrap());
        let funding = calls.iter().filter(|c| c.method == "receive").count();
        assert_eq!(funding, 1, "one funding");
        drop(runtime);
        h.task.abort();
    }
}

/// P7: the book's actual native account decides after a start, not the seller
/// program's memory. A book without code receives what it lacks of its startup funding and its
/// deploy, and an initialized book needs no further action.
async fn book_from_native_account(shell: u128, exists: bool) -> (Vec<(String, u128)>, bool) {
    let node = Arc::new(BookNode {
        shell: Mutex::new(shell),
        exists: AtomicBool::new(exists),
        deploys: Mutex::new(if exists { vec![] } else { vec![(true, true)] }.into()),
        ..BookNode::default()
    });
    let (h, runtime) = selling(&node, &[(MODEL, BOOK)], vec![]).await;
    for _ in 0..8 {
        let _ = runtime.refresh().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let calls = std::mem::take(&mut *node.calls.lock().unwrap());
    assert!(calls.iter().all(|call| call.to == BOOK));
    let calls = calls.iter().map(|c| (c.method.clone(), c.value)).collect();
    assert!(node.deploys.lock().unwrap().is_empty(), "{shell} {exists}");
    assert!(node.reads.load(Ordering::SeqCst) > 0);
    let deployed = node.exists.load(Ordering::SeqCst);
    drop(runtime);
    h.task.abort();
    (calls, deployed)
}
#[tokio::test(flavor = "multi_thread")]
async fn p7_an_absent_book_is_funded_once_and_deployed() {
    let (calls, deployed) = book_from_native_account(0, false).await;
    assert_eq!(calls, [("receive".to_owned(), BOOK_INIT_FUNDING)]);
    assert!(deployed);
}
#[tokio::test(flavor = "multi_thread")]
async fn p7_a_funded_undeployed_book_is_deployed_without_new_funding() {
    for shell in [BOOK_INIT_FUNDING, BOOK_INIT_FUNDING + 1] {
        let (calls, deployed) = book_from_native_account(shell, false).await;
        assert_eq!(calls, []);
        assert!(deployed);
    }
}
/// Anyone can send money to the address of a book before its first seller opens it.
#[tokio::test(flavor = "multi_thread")]
async fn p7_an_undeployed_book_gets_exactly_what_it_lacks_and_is_deployed() {
    for shell in [1, BOOK_INIT_FUNDING - 1] {
        let (calls, deployed) = book_from_native_account(shell, false).await;
        assert_eq!(calls, [("receive".to_owned(), BOOK_INIT_FUNDING - shell)]);
        assert!(deployed);
    }
}
/// P7, P19: the payment of what a book lacks is not repeated while it is on its way, neither
/// after another sender's transfer nor after a restart; the book is deployed once it arrived.
#[tokio::test(flavor = "multi_thread")]
async fn p7_the_payment_on_its_way_to_a_book_is_not_repeated() {
    let node = Arc::new(BookNode {
        shell: Mutex::new(1),
        late: AtomicBool::new(true),
        deploys: Mutex::new([(true, true)].into()),
        ..BookNode::default()
    });
    let refresh = |runtime: Arc<Runtime>| async move {
        for _ in 0..4 {
            let _ = runtime.refresh().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let paid = || {
        let calls = node.calls.lock().unwrap();
        let paid = |c: &WalletCall| (c.to, c.method.clone(), c.value);
        calls.iter().map(paid).collect::<Vec<_>>()
    };
    let once = [(BOOK, "receive".to_owned(), BOOK_INIT_FUNDING - 1)];
    let (h, runtime) = selling(&node, &[(MODEL, BOOK)], vec![]).await;
    refresh(runtime.clone()).await;
    assert_eq!(paid(), once);
    *node.shell.lock().unwrap() += BOOK_INIT_FUNDING / 2;
    refresh(runtime.clone()).await;
    assert_eq!(paid(), once, "after another sender's transfer");
    drop(runtime);
    h.task.abort();

    let sent = json!({"nonce":1,"to":hex::encode(BOOK),"value":once[0].2.to_string()});
    let history = vec![(SELLER_WALLET, "tee.wallet.sent", sent)];
    let (h, runtime) = selling(&node, &[(MODEL, BOOK)], history).await;
    refresh(runtime.clone()).await;
    assert_eq!(paid(), once, "after a restart");
    assert!(!node.exists.load(Ordering::SeqCst));
    *node.shell.lock().unwrap() += once[0].2;
    refresh(runtime.clone()).await;
    assert_eq!(paid(), once);
    assert!(node.exists.load(Ordering::SeqCst));
    drop(runtime);
    h.task.abort();
}
#[tokio::test(flavor = "multi_thread")]
async fn p7_a_book_with_code_is_neither_funded_nor_deployed() {
    let (calls, deployed) = book_from_native_account(0, true).await;
    assert_eq!(calls, []);
    assert!(deployed);
}

/// P17, P1: a critical change passed while a deal of the seller wallet was
/// open, and the seller program restarts: its first body has the previous
/// `critical_at`, and the new one goes out once the deal has ended.
#[tokio::test(flavor = "multi_thread")]
async fn p17_a_restart_sends_the_previous_critical_at_until_the_deal_has_ended() {
    let h = harness(Miner::default());
    let time = policy_time() - 100;
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(time)]);
    drop(start(&h, node.clone()).await.unwrap());
    let kept = h.miner.state.lock().unwrap().clone();
    let mut deal = deal_fields(STREAM);
    deal["tls_spki_sha256"] = json!(hex::encode(
        TlsIdentity::load(h.socket.clone())
            .await
            .unwrap()
            .0
            .spki_sha256()
    ));
    let mut old_deal = deal_fields(stream_address(BOOK, 0x78));
    old_deal["miner_pubkey"] = json!(hex::encode([0x79; 32]));
    h.task.abort();
    let h = harness(Miner {
        state: Mutex::new(kept),
        restored: AtomicBool::new(true),
        ..Miner::default()
    });
    let policy = |at| selected(at, true).1;
    let (book, name, data) = created(MODEL, BOOK);
    node.batches.lock().unwrap().push_back(vec![
        market_event(time),
        // P3, P17: the book is known by its created event, with no `config`.
        event("created", book, name, data, time - 30),
        event(
            "first",
            VERIFIER,
            "tee.code.selected",
            policy(time - 9),
            time - 9,
        ),
        // A deal of earlier keys that has ended holds nothing.
        event(
            "ended deal",
            BOOK,
            "tee.stream.deployed",
            pack(&old_deal),
            time - 20,
        ),
        event(
            "ended early",
            BOOK,
            "tee.stream.ended",
            json!({"stream":old_deal["stream"],"seller_wallet":hex::encode(SELLER_WALLET),
                "handover":true}),
            time - 10,
        ),
        event(
            "registration",
            SELLER_WALLET,
            "tee.registration_v2",
            registration(time, time + 86_400),
            time,
        ),
        event("deal", BOOK, "tee.stream.deployed", pack(&deal), time),
        event("rates", BOOK, "tee.stream.rates", rates(&deal), time),
        event(
            "funded",
            STREAM,
            "tee.stream.funded",
            json!({"amount":1000}),
            time,
        ),
        event(
            "second",
            VERIFIER,
            "tee.code.selected",
            policy(time + 9),
            time,
        ),
    ]);
    let runtime = start(&h, node.clone()).await.unwrap();
    // P1: the restored `wallet` is read before the first body, which the
    // wallet's open deal holds at the previous `critical_at`.
    let calls = h.miner.calls.lock().unwrap().clone();
    assert_eq!(calls[0].0, "GET /v1/tool/data/wallet", "{calls:?}");
    assert_eq!(calls[1].0, "PUT /v1/tool/admitted", "{calls:?}");
    let puts = || -> Vec<Value> {
        let puts = admitted_puts(&h.miner);
        puts.into_iter()
            .map(|(b, _)| b["critical_at"].clone())
            .collect()
    };
    assert_eq!(puts(), [json!(time - 9)]);
    // T §10.13: each successful observation refreshes the unchanged view.
    let _ = runtime.refresh().await;
    assert_eq!(puts(), [json!(time - 9), json!(time - 9)]);
    node.batches.lock().unwrap().push_back(vec![event(
        "ended",
        BOOK,
        "tee.stream.ended",
        json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET),
            "handover":true}),
        time + 20,
    )]);
    let _ = runtime.refresh().await;
    assert_eq!(puts(), [json!(time - 9), json!(time - 9), json!(time + 9)]);
    drop(runtime);
    h.task.abort();
}

/// P17, P1: a critical change passed while an offer of the seller wallet
/// stood, of this miner's keys or of others, and the seller program restarts
/// without an open deal: its first body has the previous `critical_at`, the
/// `withdraw` goes out, and the new one goes out once the seller wallet
/// executed it. An offer of keys younger than the change holds nothing.
#[tokio::test(flavor = "multi_thread")]
async fn p17_a_restart_withdraws_a_standing_offer_before_the_new_critical_at() {
    for (key, age) in [(miner_key(), 0), ([0x79; 32], 0), (miner_key(), 20)] {
        let h = harness(Miner {
            state: Mutex::new(Some(json!({"tls":hex::encode([0x11u8; 32]),"unsent":[]}))),
            restored: AtomicBool::new(true),
            accept_keys: AtomicBool::new(true),
            config: Some(serde_json::to_vec(&config()).unwrap()),
            ..Miner::default()
        });
        let time = policy_time() - 100;
        let node = Arc::new(BookNode::default());
        *node.shell.lock().unwrap() = tee_market_api::ACCOUNT_MINIMUM;
        let policy = |at| selected(at, true).1;
        let mut keys = registration(time + age, time + 86_400);
        keys["miner_pubkey"] = json!(hex::encode(key));
        let stored = json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(endpoint_digest(PROVIDER)),
            "miner_pubkey":hex::encode(key),"signed_at":time});
        let (book, name, data) = created(MODEL, BOOK);
        let mut history = vec![
            market_event(time),
            // P3, P17: the book is known by its created event before the `config`.
            event("created", book, name, data, time - 30),
            event(
                "first",
                VERIFIER,
                "tee.code.selected",
                policy(time - 9),
                time - 9,
            ),
            event("keys", SELLER_WALLET, "tee.registration_v2", keys, time),
            event("stored", BOOK, "tee.offer.stored", stored, time),
            event(
                "second",
                VERIFIER,
                "tee.code.selected",
                policy(time + 9),
                time,
            ),
        ];
        if key != miner_key() {
            // R2: the predecessor's offer is ours to withdraw only once this key is current.
            history.push(event(
                "successor",
                SELLER_WALLET,
                "tee.registration_v2",
                registration(time, time + 86_400),
                time,
            ));
        }
        node.node.batches.lock().unwrap().push_back(history);
        let clock = Arc::new(FakeClock::default());
        let runtime = tokio::time::timeout(
            Duration::from_secs(20),
            Runtime::start(h.socket.clone(), node.clone(), seller, clock),
        )
        .await
        .expect("the start completes")
        .unwrap();
        let puts = || -> Vec<Value> {
            let puts = admitted_puts(&h.miner);
            puts.into_iter()
                .map(|(b, _)| b["critical_at"].clone())
                .collect()
        };
        if age > 0 {
            assert_eq!(puts(), [json!(time + 9)], "{key:?}");
            drop(runtime);
            h.task.abort();
            continue;
        }
        assert_eq!(puts(), [json!(time - 9)], "{key:?}");
        let _ = runtime.refresh().await;
        let calls = node.calls.lock().unwrap().clone();
        let calls: Vec<_> = calls.iter().map(|c| c.method.as_str()).collect();
        assert_eq!(calls, ["challenge", "withdraw"], "{key:?}");
        // T §10.13: each successful observation refreshes the unchanged view.
        assert_eq!(puts(), [json!(time - 9), json!(time - 9)], "{key:?}");
        let _ = runtime.refresh().await;
        let expected = [json!(time - 9), json!(time - 9), json!(time + 9)];
        assert_eq!(puts(), expected, "{key:?}");
        drop(runtime);
        h.task.abort();
    }
}

/// P17, P3: a critical change passed while an offer and a deal of the seller
/// wallet stood in the book of a model that the restored `config` no longer
/// selects, and the seller program restarts with nothing of that book in its
/// own state: the book's `tee.book.created` event makes it known, so the
/// first body has the previous `critical_at`; the offer is withdrawn, the deal
/// is not handed over, and the new `critical_at` goes out once both ended.
#[tokio::test(flavor = "multi_thread")]
async fn p17_a_restart_holds_the_previous_critical_at_for_a_removed_model() {
    let time = policy_time() - 100;
    // A first start keeps the TLS key in the seller program's state.
    let first = harness(Miner::default());
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(time)]);
    drop(start(&first, node).await.unwrap());
    let kept = first.miner.state.lock().unwrap().clone();
    let tls = TlsIdentity::load(first.socket.clone()).await.unwrap().0;
    first.task.abort();
    // The restored `config` selects `MODEL` only.
    let h = harness(Miner {
        state: Mutex::new(kept),
        restored: AtomicBool::new(true),
        accept_keys: AtomicBool::new(true),
        config: Some(serde_json::to_vec(&config()).unwrap()),
        ..Miner::default()
    });
    let node = Arc::new(BookNode::default());
    *node.shell.lock().unwrap() = tee_market_api::ACCOUNT_MINIMUM;
    let stream = stream_address(SECOND_BOOK, 0x2c);
    let mut deal = deal_fields(stream);
    deal["tls_spki_sha256"] = json!(hex::encode(tls.spki_sha256()));
    let stored = json!({"seller_wallet":hex::encode(SELLER_WALLET),
        "provider":hex::encode(endpoint_digest(PROVIDER)),
        "miner_pubkey":hex::encode(miner_key()),"signed_at":time});
    node.stored_offers
        .lock()
        .unwrap()
        .insert(SECOND_BOOK, stored.clone());
    let policy = |at| selected(at, true).1;
    let (book, name, data) = created(SECOND, SECOND_BOOK);
    let keys = registration(time, time + 86_400);
    node.node.batches.lock().unwrap().push_back(vec![
        market_event(time),
        event("created", book, name, data, time - 30),
        event(
            "first",
            VERIFIER,
            "tee.code.selected",
            policy(time - 9),
            time - 9,
        ),
        event("keys", SELLER_WALLET, "tee.registration_v2", keys, time),
        event("stored", SECOND_BOOK, "tee.offer.stored", stored, time),
        event(
            "deal",
            SECOND_BOOK,
            "tee.stream.deployed",
            pack(&deal),
            time,
        ),
        event("rates", SECOND_BOOK, "tee.stream.rates", rates(&deal), time),
        event(
            "funded",
            stream,
            "tee.stream.funded",
            json!({"amount":1000}),
            time,
        ),
        event(
            "second",
            VERIFIER,
            "tee.code.selected",
            policy(time + 9),
            time,
        ),
    ]);
    // M K1: the book of `SECOND` is its K1 book although no `config` selects it.
    let seller = |tls_spki_sha256, wallet, miner| {
        let books = books(&[(MODEL, BOOK), (SECOND, SECOND_BOOK)]);
        seller_of(books, tls_spki_sha256, wallet, miner)
    };
    let clock = Arc::new(FakeClock::default());
    let runtime = tokio::time::timeout(
        Duration::from_secs(20),
        Runtime::start(h.socket.clone(), node.clone(), seller, clock),
    )
    .await
    .expect("the start completes")
    .unwrap();
    // The bodies of T §10.13 with a `critical_at`, not the probe claims of T §10.9.
    let marks = || -> Vec<Value> {
        let puts = admitted_puts(&h.miner);
        puts.into_iter()
            .filter_map(|(b, _)| b.get("critical_at").cloned())
            .collect()
    };
    let last = || marks().last().cloned().unwrap();
    assert_eq!(marks(), [json!(time - 9)]);
    let _ = runtime.refresh().await;
    let calls = |to: [u8; 64]| -> Vec<String> {
        let calls = node.calls.lock().unwrap();
        calls
            .iter()
            .filter(|c| c.to == to)
            .map(|c| c.method.clone())
            .collect()
    };
    assert_eq!(calls(SECOND_BOOK), ["withdraw"]);
    assert_eq!(last(), json!(time - 9));
    // The offer is deleted; the deal still holds the previous `critical_at`.
    let _ = runtime.refresh().await;
    assert_eq!(last(), json!(time - 9));
    node.node.batches.lock().unwrap().push_back(vec![event(
        "ended",
        SECOND_BOOK,
        "tee.stream.ended",
        json!({"stream":hex::encode(stream),"seller_wallet":hex::encode(SELLER_WALLET),
            "handover":true}),
        time + 20,
    )]);
    let _ = runtime.refresh().await;
    assert_eq!(last(), json!(time + 9));
    assert_eq!(calls(SECOND_BOOK), ["withdraw"]);
    assert!(!calls(stream).contains(&"handover".to_owned()));
    drop(runtime);
    h.task.abort();
}

/// A guest clock that records every set with the clock's reading just before it.
#[derive(Default)]
struct RecordingClock {
    inner: FakeClock,
    sets: Mutex<Vec<(u64, u64)>>,
}
impl GuestClock for RecordingClock {
    fn now_ms(&self) -> u64 {
        self.inner.now_ms()
    }
    fn set_ms(&self, ms: u64) -> bool {
        let before = self.inner.now_ms();
        self.sets.lock().unwrap().push((before, ms));
        self.inner.set_ms(ms)
    }
}

/// P13: the start sets the guest clock at its first chain read and never
/// sets it back when it applies the kept read to the state it creates after
/// it has loaded the TLS key.
#[tokio::test(flavor = "multi_thread")]
async fn p13_the_start_never_sets_the_guest_clock_back() {
    let h = harness(Miner::default());
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(now_ms() / 1000 - 1)]);
    let clock = Arc::new(RecordingClock::default());
    let runtime = tokio::time::timeout(
        Duration::from_secs(20),
        Runtime::start(h.socket.clone(), node, seller, clock.clone()),
    )
    .await
    .expect("the start completes")
    .unwrap();
    let sets = clock.sets.lock().unwrap().clone();
    assert!(!sets.is_empty());
    assert!(
        sets.iter().skip(1).all(|(before, to)| to > before),
        "a set after the first moved the clock back: {sets:?}"
    );
    drop(runtime);
    h.task.abort();
}

/// A node whose first read is answered 100 ms faster than its later ones, so
/// after the start no later block is later than the guest clock.
#[derive(Default)]
struct SlowerLater {
    reads: AtomicU64,
    batches: Mutex<VecDeque<Vec<Event>>>,
}
#[async_trait]
impl Chain for SlowerLater {
    async fn earlier_code(&self, selected: code::Selected) -> Option<Arc<[u8]>> {
        verifier_code(selected)
    }
    async fn selected_code(&self, _: [u8; 64], selected: code::Selected) -> Option<Arc<[u8]>> {
        verifier_code(selected)
    }
    async fn wallet_binding(&self, _: [u8; 64]) -> Result<([u8; 32], Option<[u8; 32]>), String> {
        Ok((WALLET, Some(WALLET)))
    }
    fn wallet_public_key(&self, _: &[u8]) -> Result<[u8; 32], String> {
        Ok(WALLET)
    }
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        let first = self.reads.fetch_add(1, Ordering::SeqCst) == 0;
        let block_time_ms = now_ms() - if first { 900 } else { 1000 };
        let events = self.batches.lock().unwrap().pop_front().unwrap_or_default();
        let events = next_block(events).await;
        Ok(ChainUpdate {
            events,
            block_time_ms,
        })
    }
    async fn wallet_send(
        &self,
        _: &[u8],
        _: u64,
        _: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        Err(tee_seller::SendError::Refused("not used".into()))
    }
}

/// P13, P17, T §10.13: after the start the guest clock is set, so the seller
/// program sends the admitted body at each successful chain observation, even
/// unchanged and when no later block is later than the guest clock.
#[tokio::test(flavor = "multi_thread")]
async fn p17_after_the_start_the_admitted_body_follows_each_observation() {
    let h = harness(Miner::default());
    let node = Arc::new(SlowerLater::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(now_ms() / 1000 - 1)]);
    let runtime = tokio::time::timeout(
        Duration::from_secs(20),
        Runtime::start(
            h.socket.clone(),
            node.clone(),
            seller,
            Arc::new(FakeClock::default()),
        ),
    )
    .await
    .expect("the start completes")
    .unwrap();
    assert_eq!(admitted_puts(&h.miner).len(), 1, "the start's body");
    // Twelve chain reads without an event: one refresh each.
    for _ in 0..12 {
        let _ = runtime.refresh().await;
    }
    assert_eq!(admitted_puts(&h.miner).len(), 13, "one per observation");
    node.batches.lock().unwrap().push_back(vec![event(
        "policy",
        VERIFIER,
        "tee.code.selected",
        selected(0, false).1,
        now_ms() / 1000 - 1,
    )]);
    let _ = runtime.refresh().await;
    assert_eq!(admitted_puts(&h.miner).len(), 14, "at the platform's event");
    drop(runtime);
    h.task.abort();
}

/// A node that answers its reads with the queued block times, the last one
/// again once the queue is empty, and one batch of events per read.
#[derive(Default)]
struct QueuedBlocks {
    blocks: Mutex<VecDeque<u64>>,
    batches: Mutex<VecDeque<Vec<Event>>>,
}
#[async_trait]
impl Chain for QueuedBlocks {
    async fn earlier_code(&self, selected: code::Selected) -> Option<Arc<[u8]>> {
        verifier_code(selected)
    }
    async fn selected_code(&self, _: [u8; 64], selected: code::Selected) -> Option<Arc<[u8]>> {
        verifier_code(selected)
    }
    async fn wallet_binding(&self, _: [u8; 64]) -> Result<([u8; 32], Option<[u8; 32]>), String> {
        Ok((WALLET, Some(WALLET)))
    }
    fn wallet_public_key(&self, _: &[u8]) -> Result<[u8; 32], String> {
        Ok(WALLET)
    }
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        let block_time_ms = {
            let mut blocks = self.blocks.lock().unwrap();
            if blocks.len() > 1 {
                blocks.pop_front().unwrap()
            } else {
                blocks[0]
            }
        };
        let events = self.batches.lock().unwrap().pop_front().unwrap_or_default();
        let events = next_block(events).await;
        Ok(ChainUpdate {
            events,
            block_time_ms,
        })
    }
    async fn wallet_send(
        &self,
        _: &[u8],
        _: u64,
        _: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        Err(tee_seller::SendError::Refused("not used".into()))
    }
}

/// P10, P13, P17: the state the start creates keeps the lag and the newest
/// block of the start's reads. The first read's block is 10 s ahead with a
/// critical change effective 5 s ahead, the miner refuses that body, and
/// every later read comes from a node 9 s behind it: the start delivers the
/// body with that `critical_at`, and a later read sends no body below it.
#[tokio::test(flavor = "multi_thread")]
async fn p17_after_a_start_on_a_lagging_node_no_body_goes_below_the_delivered_one() {
    let h = harness(Miner {
        refuse_admitted: AtomicU64::new(1),
        ..Miner::default()
    });
    let now = policy_time();
    let node = Arc::new(QueuedBlocks::default());
    *node.blocks.lock().unwrap() = VecDeque::from([(now + 10) * 1000, (now + 1) * 1000]);
    node.batches.lock().unwrap().push_back(vec![
        market_event(now),
        event(
            "critical",
            VERIFIER,
            "tee.code.selected",
            selected(policy_time() + 5, true).1,
            now,
        ),
    ]);
    let runtime = tokio::time::timeout(
        Duration::from_secs(20),
        Runtime::start(
            h.socket.clone(),
            node.clone(),
            seller,
            Arc::new(FakeClock::default()),
        ),
    )
    .await
    .expect("the start completes")
    .unwrap();
    let puts = admitted_puts(&h.miner);
    assert_eq!(puts.len(), 2, "the refused body and the delivered one");
    assert_eq!(puts[1].0["critical_at"], now + 5);
    let _ = runtime.refresh().await;
    // T §10.13: the refresh repeats the delivered body, never a lower one.
    let puts = admitted_puts(&h.miner);
    assert_eq!(puts.len(), 3, "{puts:?}");
    assert_eq!(puts[2].0["critical_at"], now + 5);
    drop(runtime);
    h.task.abort();
}

/// P1: after the body, the seller program publishes its TLS key and waits for
/// `wallet`; the wallet key comes from that tool data and the miner key from
/// the miner's status, which exists only after the body (T §6.1).
#[tokio::test(flavor = "multi_thread")]
async fn p1_the_wallet_and_miner_keys_come_after_the_body_from_the_miner() {
    let h = harness(Miner::default());
    h.miner.withhold_wallet.store(true, Ordering::SeqCst);
    let node = Arc::new(Node::default());
    let time = now_ms() / 1000;
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(time - 1)]);
    let keys = Arc::new(Mutex::new(Vec::new()));
    let seen = keys.clone();
    let start = tokio::spawn(Runtime::start(
        h.socket.clone(),
        node,
        move |tls, wallet, miner| {
            seen.lock().unwrap().push((wallet, miner));
            seller(tls, wallet, miner)
        },
        Arc::new(FakeClock::default()),
    ));
    waits_after_the_tls_key(&h.miner, 0).await;
    assert!(!start.is_finished(), "the start waits for the wallet");
    let calls: Vec<String> = h
        .miner
        .calls
        .lock()
        .unwrap()
        .iter()
        .map(|c| c.0.clone())
        .collect();
    let first = |call: &str| calls.iter().skip(2).position(|c| c == call);
    // P1, T §6.1: `wallet` answers `503 not_ready` before the first body.
    assert_eq!(calls[0], "GET /v1/tool/data/wallet", "{calls:?}");
    assert_eq!(calls[1], "PUT /v1/tool/admitted", "{calls:?}");
    let tls = first("PUT /v1/tool/keys/tls_spki_sha256").expect("TLS key published");
    assert!(
        tls < first("GET /v1/tool/data/wallet").unwrap(),
        "{calls:?}"
    );
    // Only the zero-key view was made so far.
    assert_eq!(*keys.lock().unwrap(), vec![([0; 32], [0; 32])]);
    h.miner.withhold_wallet.store(false, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(20), start)
        .await
        .expect("the start completes")
        .unwrap()
        .unwrap();
    assert_eq!(keys.lock().unwrap()[1], (WALLET, miner_key()));
}

/// Waits until a start, whose miner calls begin at `from`, published its TLS key and then read
/// `wallet` again: the state in which it waits for the wallet.
async fn waits_after_the_tls_key(miner: &Miner, from: usize) {
    let waits = || {
        let calls = miner.calls.lock().unwrap();
        let mut calls = calls[from..].iter();
        calls.any(|c| c.0 == "PUT /v1/tool/keys/tls_spki_sha256")
            && calls.any(|c| c.0 == "GET /v1/tool/data/wallet")
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        while !waits() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the start publishes the TLS key and waits for the wallet");
}

/// The wallet and miner keys each seller of a start was made with.
type Keys = Arc<Mutex<Vec<([u8; 32], [u8; 32])>>>;

/// P17, P1, T §6.1: a body with a greater `critical_at` makes the miner start
/// fresh with new keys and no tool data. The seller program then stops
/// serving and repeats its start: it sends the body, publishes a new TLS key,
/// waits for `wallet` again and takes the miner's new key from its status.
#[tokio::test(flavor = "multi_thread")]
async fn p17_after_a_fresh_miner_start_the_seller_program_starts_again() {
    let h = harness(Miner::default());
    let node = Arc::new(Node::default());
    let time = policy_time();
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(time - 1)]);
    let keys = Arc::new(Mutex::new(Vec::new()));
    let keep = |keys: Keys| {
        move |tls, wallet, miner| {
            keys.lock().unwrap().push((wallet, miner));
            seller(tls, wallet, miner)
        }
    };
    let clock = Arc::new(FakeClock::default());
    let runtime = tokio::time::timeout(
        Duration::from_secs(20),
        Runtime::start(
            h.socket.clone(),
            node.clone(),
            keep(keys.clone()),
            clock.clone(),
        ),
    )
    .await
    .expect("the start completes")
    .unwrap();
    assert_eq!(keys.lock().unwrap()[1], (WALLET, miner_key()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let serving = tokio::spawn(runtime.clone().serve(listener));
    let critical = event(
        "critical",
        VERIFIER,
        "tee.code.selected",
        selected(policy_time() - 5, true).1,
        time - 1,
    );
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![critical.clone()]);
    let _ = runtime.refresh().await;
    tokio::time::timeout(Duration::from_secs(20), serving)
        .await
        .expect("serving ends at the fresh start")
        .unwrap()
        .unwrap();
    drop(runtime);
    // A new start reads the chain's events again, from its own connection: a read of the former
    // start that is still under way takes none of them.
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(time - 1), critical]);
    let before = h.miner.calls.lock().unwrap().len();
    let restart = tokio::spawn(Runtime::start(
        h.socket.clone(),
        node.clone(),
        keep(keys.clone()),
        clock,
    ));
    waits_after_the_tls_key(&h.miner, before).await;
    assert!(
        !restart.is_finished(),
        "the start waits for the wallet again"
    );
    let calls: Vec<(String, Value)> = h.miner.calls.lock().unwrap()[before..]
        .iter()
        .map(|c| (c.0.clone(), c.1.clone()))
        .collect();
    // P1, T §6.1: the fresh miner answers `wallet` with `503 not_ready`.
    assert_eq!(calls[0].0, "GET /v1/tool/data/wallet", "{calls:?}");
    assert_eq!(calls[1].0, "PUT /v1/tool/admitted", "{calls:?}");
    assert_eq!(calls[1].1["critical_at"], time - 5);
    let tls = |calls: &[(String, Value)]| {
        calls
            .iter()
            .find(|c| c.0 == "PUT /v1/tool/keys/tls_spki_sha256")
            .map(|c| c.1["value"].clone())
            .expect("TLS key published")
    };
    let first: Vec<(String, Value)> = h.miner.calls.lock().unwrap()[..before]
        .iter()
        .map(|c| (c.0.clone(), c.1.clone()))
        .collect();
    assert_ne!(tls(&calls), tls(&first), "a new TLS key, as P3 has it");
    h.miner.withhold_wallet.store(false, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(20), restart)
        .await
        .expect("the start completes")
        .unwrap()
        .unwrap();
    assert_eq!(*keys.lock().unwrap().last().unwrap(), (WALLET, FRESH_SIGN));
    h.task.abort();
}

/// P17: when a body makes the miner start fresh,
/// the seller program repeats its start and publishes its TLS key again.
/// Here that body goes to the miner while the start still waits for `wallet`.
#[tokio::test(flavor = "multi_thread")]
async fn p17_a_fresh_miner_start_during_the_wallet_wait_publishes_the_tls_key_again() {
    fresh_start_during_the_wallet_wait(false).await;
}

/// The same when the start read no `sign` before that body: it cannot tell
/// whether the body made the miner start fresh, so it starts again.
#[tokio::test(flavor = "multi_thread")]
async fn p17_a_body_delivered_before_any_sign_was_read_publishes_the_tls_key_again() {
    fresh_start_during_the_wallet_wait(true).await;
}

async fn fresh_start_during_the_wallet_wait(withhold_status: bool) {
    let h = harness(Miner::default());
    h.miner.accept_keys.store(true, Ordering::SeqCst);
    h.miner.withhold_wallet.store(true, Ordering::SeqCst);
    h.miner
        .withhold_status
        .store(withhold_status, Ordering::SeqCst);
    let node = Arc::new(Node::default());
    let time = now_ms() / 1000;
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(time - 1)]);
    let keys: Keys = Arc::new(Mutex::new(Vec::new()));
    let seen = keys.clone();
    let start = tokio::spawn(Runtime::start(
        h.socket.clone(),
        node.clone(),
        move |tls, wallet, miner| {
            seen.lock().unwrap().push((wallet, miner));
            seller(tls, wallet, miner)
        },
        Arc::new(FakeClock::default()),
    ));
    waits_after_the_tls_key(&h.miner, 0).await;
    assert!(!start.is_finished(), "the start waits for the wallet");
    let published = |m: &Miner| {
        m.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.0 == "PUT /v1/tool/keys/tls_spki_sha256")
            .count()
    };
    assert_eq!(
        published(&h.miner),
        1,
        "the TLS key was published to the first keys"
    );
    // A critical change of the platform is read while the start waits.
    node.batches.lock().unwrap().push_back(vec![event(
        "critical",
        VERIFIER,
        "tee.code.selected",
        selected(policy_time() - 5, true).1,
        time - 1,
    )]);
    tokio::time::timeout(Duration::from_secs(20), async {
        while !h.miner.fresh.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the body with the greater critical_at reaches the miner");
    let fresh_from = h.miner.calls.lock().unwrap().len();
    h.miner.withhold_status.store(false, Ordering::SeqCst);
    h.miner.withhold_wallet.store(false, Ordering::SeqCst);
    let runtime = tokio::time::timeout(Duration::from_secs(20), start)
        .await
        .expect("the start completes")
        .unwrap()
        .unwrap();
    assert_eq!(
        *keys.lock().unwrap().last().unwrap(),
        (WALLET, FRESH_SIGN),
        "the seller was built with the fresh miner's key"
    );
    let _ = runtime.refresh().await;
    let _ = runtime.refresh().await;
    let after: Vec<String> = h.miner.calls.lock().unwrap()[fresh_from..]
        .iter()
        .map(|c| c.0.clone())
        .collect();
    drop(runtime);
    h.task.abort();
    assert!(
        after
            .iter()
            .any(|c| c == "PUT /v1/tool/keys/wallet_ed25519"),
        "control: the wallet key is published to the fresh miner: {after:?}"
    );
    // The second publication follows the fresh start; it may come before
    // this test saw the start, so all publications are counted.
    assert_eq!(
        published(&h.miner),
        2,
        "the fresh miner gets the seller's TLS key once: {after:?}"
    );
}

/// Starts a seller program on `h` and serves it until the test ends.
async fn serving(h: &Harness, node: Arc<Node>) -> tokio::task::JoinHandle<Result<(), String>> {
    let time = now_ms() / 1000;
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(time - 1)]);
    let runtime = tokio::time::timeout(
        Duration::from_secs(20),
        Runtime::start(
            h.socket.clone(),
            node,
            seller,
            Arc::new(FakeClock::default()),
        ),
    )
    .await
    .expect("the start completes")
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    tokio::spawn(runtime.serve(listener))
}

fn configured() -> Miner {
    Miner {
        accept_keys: AtomicBool::new(true),
        config: Some(serde_json::to_vec(&config()).unwrap()),
        ..Miner::default()
    }
}

/// P2: the program listens for its buyers on the port of `config.address`. A `config` with
/// another port moves the listener, and the connections of the earlier port stay open.
#[tokio::test(flavor = "multi_thread")]
async fn p2_the_program_listens_on_the_port_of_its_config() {
    use tokio::io::AsyncReadExt as _;
    let ports = [0; 2].map(|_| std::net::TcpListener::bind("0.0.0.0:0").unwrap());
    let [first, second] = ports.map(|port| port.local_addr().unwrap().port());
    let at = |port: u16| {
        let mut config = config();
        config["address"] = json!(format!("seller.invalid:{port}"));
        serde_json::to_vec(&config).unwrap()
    };
    let h = harness(Miner {
        config: Some(at(first)),
        ..configured()
    });
    let node = Arc::new(Node::default());
    let runtime = start(&h, node).await.unwrap();
    let serve = tokio::spawn(runtime.serve(None));
    let connected = |port: u16| async move {
        let connect = async {
            loop {
                match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                }
            }
        };
        let connect = tokio::time::timeout(Duration::from_secs(10), connect).await;
        connect.expect("the port opens")
    };
    let mut earlier = connected(first).await;
    *h.miner.config_update.lock().unwrap() = Some(at(second));
    h.miner.config_changed.notify_waiters();
    connected(second).await;
    let refused = tokio::net::TcpStream::connect(("127.0.0.1", first)).await;
    assert!(refused.is_err());
    let read = tokio::time::timeout(Duration::from_millis(200), earlier.read(&mut [0; 1])).await;
    assert!(read.is_err(), "the earlier connection stays open");
    serve.abort();
    h.task.abort();
}

/// P1, P3, P9: a restarted program listens only once it has read its open deals, so the first
/// connection that it takes from the buyer of one gets an answer.
#[tokio::test(flavor = "multi_thread")]
async fn p9_a_restart_listens_once_it_knows_its_open_deals() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let free = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let mut config = config();
    config["address"] = json!(format!("seller.invalid:{port}"));
    let config = serde_json::to_vec(&config).unwrap();
    let time = now_ms() / 1000 - 100;
    let node = Arc::new(Node::default());
    let first = vec![market_event(time)];
    node.batches.lock().unwrap().push_back(first);
    let h = harness(configured());
    drop(start(&h, node.clone()).await.unwrap());
    let tls = TlsIdentity::load(h.socket.clone()).await.unwrap().0;
    let state = Mutex::new(h.miner.state.lock().unwrap().clone());
    h.task.abort();
    let h = harness(Miner {
        state,
        restored: AtomicBool::new(true),
        config: Some(config),
        ..configured()
    });
    let mut deal = deal_fields(STREAM);
    deal["tls_spki_sha256"] = json!(hex::encode(tls.spki_sha256()));
    let (book, name, data) = created(MODEL, BOOK);
    let funded = json!({"amount":1000});
    let registered = registration(time, time + 86_400);
    node.batches.lock().unwrap().push_back(vec![
        market_event(time),
        event("created", book, name, data, time),
        event(
            "registration",
            SELLER_WALLET,
            "tee.registration_v2",
            registered,
            time,
        ),
        event("deal", BOOK, "tee.stream.deployed", pack(&deal), time),
        event("rates", BOOK, "tee.stream.rates", rates(&deal), time),
        event("funded", STREAM, "tee.stream.funded", funded, time),
    ]);
    // The chain gives nothing yet.
    let blocks = Arc::new(tokio::sync::Semaphore::new(0));
    *node.gate.lock().unwrap() = Some(blocks.clone());
    let socket = h.socket.clone();
    let clock = Arc::new(FakeClock::default());
    let serve = tokio::spawn(async move {
        let runtime = Runtime::start(socket, node, seller, clock).await?;
        runtime.serve(None).await
    });
    let calls = || h.miner.calls.lock().unwrap().len();
    observed("the start reads the wallet", || calls() > 0).await;
    let connect = || tokio::net::TcpStream::connect(("127.0.0.1", port));
    assert!(connect().await.is_err());
    blocks.add_permits(1000);
    let tcp = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match connect().await {
                Ok(tcp) => break tcp,
                Err(_) => tokio::time::sleep(Duration::from_millis(1)).await,
            }
        }
    });
    let tcp = tcp.await.expect("the port opens");
    let tls = support::buyer_tls(&tls.certificate_der());
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let mut tls = tls
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n";
    tls.write_all(request).await.unwrap();
    let mut answer = [0; 12];
    tls.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"HTTP/1.1 400");
    serve.abort();
    h.task.abort();
}

/// T §10.4: a new `config` reaches the seller program through its waiting
/// read, without any explicit refresh; the next read waits from its sequence.
#[tokio::test(flavor = "multi_thread")]
async fn t10_4_a_new_config_is_installed_through_the_waiting_read() {
    let h = harness(configured());
    let serve = serving(&h, Arc::new(Node::default())).await;
    let waiting = || {
        h.miner
            .tool_reads
            .lock()
            .unwrap()
            .iter()
            .any(|(path, seen)| path == "/v1/tool/data/config" && *seen == Some(2))
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while !waiting() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the read waits from sequence 2");
    let mut update = config();
    update["models"][MODEL][PROVIDER]["prices"][0] = json!(1_000_001);
    *h.miner.config_update.lock().unwrap() = Some(serde_json::to_vec(&update).unwrap());
    h.miner.config_changed.notify_waiters();
    // The seller program installed sequence 3: its next read waits from it.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let installed = h
                .miner
                .tool_reads
                .lock()
                .unwrap()
                .iter()
                .any(|(path, seen)| path == "/v1/tool/data/config" && *seen == Some(3));
            if installed {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("sequence 3 installed without a refresh");
    serve.abort();
    h.task.abort();
}

/// T §10.4, P2: a rejected `config` is not the applied sequence: the read
/// cursor stays at the last applied one, and the data is read again at the
/// next read of the event view rather than skipped.
#[tokio::test(flavor = "multi_thread")]
async fn t10_4_a_rejected_config_keeps_the_applied_sequence() {
    let h = harness(configured());
    let node = Arc::new(Node::default());
    let serve = serving(&h, node.clone()).await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *node.gate.lock().unwrap() = Some(gate.clone());
    let reads_from = |seq: u64| {
        h.miner
            .tool_reads
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, seen)| path == "/v1/tool/data/config" && *seen == Some(seq))
            .count()
    };
    observed("the read waits from sequence 2", || reads_from(2) > 0).await;
    let mut rejected = config();
    rejected["address"] = json!("seller.invalid:1023");
    *h.miner.config_update.lock().unwrap() = Some(serde_json::to_vec(&rejected).unwrap());
    h.miner.config_changed.notify_waiters();
    // The test's observation window; the seller program has no timer here.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    gate.add_permits(2);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(reads_from(3), 0, "the rejected sequence is never applied");
    serve.abort();
    h.task.abort();
}

/// T §10.4: after a failed tool-data read or install the seller program
/// reads again only at its next read of its event view: with chain reads held there is no
/// retry, and one chain read gives one retry.
#[tokio::test(flavor = "multi_thread")]
async fn t10_4_a_failed_read_or_install_is_retried_at_the_next_read_of_the_event_view() {
    // No `config` (reads fail) and refused key declarations (installs fail).
    let h = harness(Miner::default());
    let node = Arc::new(Node::default());
    let serve = serving(&h, node.clone()).await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *node.gate.lock().unwrap() = Some(gate.clone());
    let declares = || {
        h.miner
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.0 == "PUT /v1/tool/keys/tls_spki_sha256")
            .count()
    };
    // The test's observation windows; the seller program has no timer here.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let reads = node.reads.load(Ordering::SeqCst);
    let (tool, before) = (h.miner.tool_reads.lock().unwrap().len(), declares());
    h.miner.accept_keys.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        node.reads.load(Ordering::SeqCst),
        reads,
        "chain reads are held"
    );
    assert_eq!(
        h.miner.tool_reads.lock().unwrap().len(),
        tool,
        "no read without a chain read"
    );
    assert_eq!(declares(), before, "no retry without a chain read");
    // One chain read: exactly one retry, which now declares the TLS key.
    gate.add_permits(1);
    tokio::time::timeout(Duration::from_secs(10), async {
        while declares() == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the chain read retries the install");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(node.reads.load(Ordering::SeqCst), reads + 1);
    assert_eq!(declares(), before + 1, "one chain read, one retry");
    serve.abort();
    h.task.abort();
}

/// `TEE_Market.md` §7: while serving, an empty update is read again at once,
/// with no pause of the seller program's own, and held blocks hold the reads.
#[tokio::test(flavor = "multi_thread")]
async fn serving_reads_empty_updates_again_at_once_and_held_blocks_hold_the_reads() {
    let h = harness(Miner::default());
    let node = Arc::new(Node::default());
    let serve = serving(&h, node.clone()).await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *node.gate.lock().unwrap() = Some(gate.clone());
    // Longer than one block of the test chain: a read already past the gate
    // has ended before the count.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let reads = node.reads.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        node.reads.load(Ordering::SeqCst),
        reads,
        "a read without a block"
    );
    let started = std::time::Instant::now();
    gate.add_permits(20);
    observed("20 empty reads", || {
        node.reads.load(Ordering::SeqCst) == reads + 20
    })
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the empty updates were paused: {:?}",
        started.elapsed()
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        node.reads.load(Ordering::SeqCst),
        reads + 20,
        "a read without a block"
    );
    serve.abort();
    h.task.abort();
}

/// M P8: while the latest probe has not passed, the seller program reads the
/// status at each read of its event view; once it passed, it does not.
#[tokio::test(flavor = "multi_thread")]
async fn p8_the_status_is_read_at_each_event_view_read_while_the_probe_has_not_passed() {
    let h = harness(configured());
    h.miner.probe_failed.store(true, Ordering::SeqCst);
    let node = Arc::new(Node::default());
    let serve = serving(&h, node.clone()).await;
    let status_reads = || {
        h.miner
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.0 == "GET /v1/status")
            .count() as u64
    };
    // Each gate permit is one newer block (`TEE_Market.md` §7): a read of the event view.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *node.gate.lock().unwrap() = Some(gate.clone());
    // Longer than one block of the test chain: a read already past the gate
    // has ended, with its status read, before the count.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let (reads, statuses) = (node.reads.load(Ordering::SeqCst), status_reads());
    gate.add_permits(5);
    observed("five reads and their status reads", || {
        node.reads.load(Ordering::SeqCst) == reads + 5 && status_reads() >= statuses + 5
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(status_reads(), statuses + 5, "one status read per read");
    h.miner.probe_failed.store(false, Ordering::SeqCst);
    let statuses = status_reads();
    gate.add_permits(1);
    observed("the status read that shows the passed probe", || {
        status_reads() == statuses + 1
    })
    .await;
    let statuses = statuses + 1;
    // T section 10.9: the passed pair's higher trial is claimed once; the
    // core defers it, and its terminal outcome takes one more status read.
    // The passing status also enables the wallet challenge. Dispatch handles
    // the claim reply before sending that challenge, so wait for the send
    // before releasing the block that should observe the outcome.
    observed("the challenge after the probe claim dispatch", || {
        node.challenge_sent.load(Ordering::SeqCst)
    })
    .await;
    assert_eq!(
        h.miner
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, body, _)| body.get("probe_claim").is_some())
            .count(),
        1,
        "one higher trial after the passing status"
    );
    assert_eq!(status_reads(), statuses, "no status read without a block");
    gate.add_permits(1);
    observed("the status read after the claim's outcome", || {
        status_reads() == statuses + 1
    })
    .await;
    let (reads, statuses) = (node.reads.load(Ordering::SeqCst), status_reads());
    gate.add_permits(3);
    observed("three reads", || {
        node.reads.load(Ordering::SeqCst) == reads + 3
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        status_reads(),
        statuses,
        "no status read once the probe passed"
    );
    serve.abort();
    h.task.abort();
}

/// A guest clock whose monotonic clock is the test runtime's paused time.
struct PausedClock {
    guest: FakeClock,
    start: tokio::time::Instant,
}
impl PausedClock {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            guest: FakeClock::default(),
            start: tokio::time::Instant::now(),
        })
    }
}
impl GuestClock for PausedClock {
    fn now_ms(&self) -> u64 {
        self.guest.now_ms()
    }
    fn set_ms(&self, ms: u64) -> bool {
        self.guest.set_ms(ms)
    }
    fn monotonic_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

/// Lets `reads` more reads through the gate, `fail` of them failing, and
/// waits until they are made.
async fn let_reads(node: &Node, gate: &tokio::sync::Semaphore, reads: usize, fail: u64) {
    let made = node.attempts.lock().unwrap().len() + reads;
    node.fail_reads.store(fail, Ordering::SeqCst);
    gate.add_permits(reads);
    while node.attempts.lock().unwrap().len() < made {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `TEE_Market.md` §5.8: checks the pause after each failed read and returns
/// the pauses in seconds. The first pause after a successful read is 1 s;
/// each further failed read in a row makes it 1 s longer while the view's
/// lag (P10), from the last successful read, is within the P8 bound, here
/// the seller's longest silence (S5), 1200 s, less 300 s; then it keeps its length.
fn failed_read_pauses(node: &Node) -> Vec<u64> {
    let bound = Duration::from_secs(1200 - 300);
    let attempts = node.attempts.lock().unwrap().clone();
    let (mut fresh, mut pause, mut pauses) = (None, 0, Vec::new());
    for pair in attempts.windows(2) {
        let ((at, ok), (next, _)) = (pair[0], pair[1]);
        if ok {
            (fresh, pause) = (Some(at), 0);
            continue;
        }
        if pause == 0 || fresh.is_some_and(|fresh| at - fresh <= bound) {
            pause += 1;
        }
        assert_eq!(next - at, Duration::from_secs(pause), "after {pauses:?}");
        pauses.push(pause);
    }
    pauses
}

/// `TEE_Market.md` §5.8: a failed read of the chain at the start is repeated
/// after 1 s, then after 2, 3 and so on, until the view's lag passes the P8
/// bound; then the pause keeps its length. A successful read ends the pauses.
#[tokio::test(start_paused = true)]
async fn m5_8_failed_reads_at_the_start_pause_one_second_longer_each_time() {
    let h = harness(Miner {
        refuse_admitted: AtomicU64::new(u64::MAX),
        ..Miner::default()
    });
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let node = Arc::new(Node {
        gate: Mutex::new(Some(gate.clone())),
        ..Node::default()
    });
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(now_ms() / 1000 - 1)]);
    let starting = tokio::spawn(Runtime::start(
        h.socket.clone(),
        node.clone(),
        seller,
        PausedClock::new(),
    ));
    let_reads(&node, &gate, 1, 0).await;
    let_reads(&node, &gate, 47, 46).await;
    let_reads(&node, &gate, 3, 2).await;
    let pauses = failed_read_pauses(&node);
    assert_eq!(pauses.len(), 48, "{pauses:?}");
    assert_eq!(pauses[..3], [1, 2, 3], "{pauses:?}");
    assert!(
        pauses[43] >= 40 && pauses[43..46] == [pauses[43]; 3],
        "{pauses:?}"
    );
    assert_eq!(pauses[46..], [1, 2], "{pauses:?}");
    starting.abort();
    h.task.abort();
}

/// `TEE_Market.md` §5.8: a failed read of the event view while serving is
/// repeated after 1 s, then after 2, 3 and so on, until the view's lag passes
/// the P8 bound; then the pause keeps its length.
#[tokio::test(start_paused = true)]
async fn m5_8_failed_reads_of_the_event_view_pause_one_second_longer_each_time() {
    let h = harness(Miner::default());
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let node = Arc::new(Node {
        gate: Mutex::new(Some(gate.clone())),
        ..Node::default()
    });
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(now_ms() / 1000 - 1)]);
    let starting = tokio::spawn(Runtime::start(
        h.socket.clone(),
        node.clone(),
        seller,
        PausedClock::new(),
    ));
    while !starting.is_finished() {
        if gate.available_permits() == 0 {
            gate.add_permits(1);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let runtime = starting.await.unwrap().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let serving = tokio::spawn(runtime.clone().serve(listener));
    let_reads(&node, &gate, 47, 46).await;
    let pauses = failed_read_pauses(&node);
    assert_eq!(pauses.len(), 46, "{pauses:?}");
    assert_eq!(pauses[..3], [1, 2, 3], "{pauses:?}");
    assert!(
        pauses[43] >= 40 && pauses[43..] == [pauses[43]; 3],
        "{pauses:?}"
    );
    serving.abort();
    drop(runtime);
    h.task.abort();
}

/// T §9.1, §10.11, P16: a start withdraws the sale-capacity observation of
/// an earlier start before it reads `wallet` or applies a `config`, so no
/// handover is signed for a sequence this start has not applied.
#[tokio::test(flavor = "multi_thread")]
async fn p16_a_start_withdraws_the_earlier_applied_sequence_before_applying_one() {
    let h = harness(Miner::default());
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(now_ms() / 1000 - 1)]);
    let runtime = start(&h, node).await.unwrap();
    let calls = h.miner.calls.lock().unwrap().clone();
    let withdrawn = calls
        .iter()
        .position(|(c, v, _)| c == "PUT /v1/tool/admitted" && *v == json!({"sale_capacity":null}))
        .expect("the observation is withdrawn");
    let applied = calls
        .iter()
        .position(|(c, v, _)| c == "PUT /v1/tool/admitted" && v["sale_capacity"].is_object());
    assert!(
        applied.is_none_or(|applied| withdrawn < applied),
        "{calls:?}"
    );
    // P1: the wait for `wallet` after the first body; its read before that
    // body answered `503 not_ready` (T §6.1).
    let wallet = calls
        .iter()
        .rposition(|(c, _, _)| c == "GET /v1/tool/data/wallet")
        .unwrap();
    assert!(withdrawn < wallet, "{calls:?}");
    drop(runtime);
    h.task.abort();
}

/// T §9.1, §10.11, P16: the miner signs a handover only for the sequence of its last sale-capacity
/// observation, so a change of the counts that is still on its way when a newer `config` is applied
/// does not reach the miner after that `config`'s own observation.
#[tokio::test(flavor = "multi_thread")]
async fn p16_an_observation_of_the_earlier_config_does_not_follow_the_newer_one() {
    let h = harness(configured());
    let node = Arc::new(Node::default());
    let runtime = start(&h, node.clone()).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let serve = tokio::spawn(runtime.serve(listener));
    let capacities = || h.miner.capacities.lock().unwrap().clone();
    let earlier = || capacities().iter().filter(|seq| **seq == Some(2)).count();
    // Without the market's parameters the applied sequence has no counts.
    observed("no counts yet", || {
        earlier() == 1 && capacities().last() == Some(&None)
    })
    .await;
    h.miner.slow_capacity.store(true, Ordering::SeqCst);
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(now_ms() / 1000 - 1)]);
    observed("the counts are on their way", || {
        !h.miner.slow_capacity.load(Ordering::SeqCst)
    })
    .await;
    let mut update = config();
    update["address"] = json!("moved.invalid:8701");
    *h.miner.config_update.lock().unwrap() = Some(serde_json::to_vec(&update).unwrap());
    h.miner.config_changed.notify_waiters();
    observed("both observations", || {
        earlier() == 2 && capacities().contains(&Some(3))
    })
    .await;
    assert_eq!(capacities().last(), Some(&Some(3)), "{:?}", capacities());
    serve.abort();
    h.task.abort();
}

/// K4, T §15: the operator's `seller/policy` resend opens the selection of
/// its code hash; an opening whose code hash is not the BLAKE3 of its WASM
/// opens nothing.
#[tokio::test(flavor = "multi_thread")]
async fn k4_the_seller_policy_resend_opens_the_selection_only_with_its_code_hash() {
    let json =
        br#"{"critical":false,"current":{},"effective_at":"1","previous":{},"scope":"tdx:*:*"}"#;
    let mut record = b"tee.policy.v1\0".to_vec();
    record.extend((json.len() as u32).to_le_bytes());
    record.extend(json);
    let mut data = vec![1, 0, 0x41, 0, 0x0b, record.len() as u8];
    data.extend(&record);
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    wasm.extend([11, data.len() as u8]);
    wasm.extend(&data);
    let code_hash = *blake3::hash(&wasm).as_bytes();
    for (stated, opens) in [(code_hash, true), ([8u8; 32], false)] {
        use base64::Engine as _;
        let policy = json!({"code_hash":hex::encode(stated),
            "wasm":base64::engine::general_purpose::STANDARD.encode(&wasm)});
        let h = harness(Miner {
            policy: Some(serde_json::to_vec(&policy).unwrap()),
            accept_keys: AtomicBool::new(true),
            ..Miner::default()
        });
        let node = Arc::new(Node::default());
        let time = now_ms() / 1000;
        node.batches.lock().unwrap().push_back(vec![
            market_event(time - 1),
            event(
                "release",
                RELEASES,
                "tee.release.admitted",
                json!({"release_id":hex::encode([1u8;32]),"platform":"tdx",
                    "measurements_sha256":hex::encode([0x81u8;32])}),
                time - 1,
            ),
        ]);
        // The release opening is packaged at startup. The next selection
        // needs its own opening from the operator.
        node.batches.lock().unwrap().push_back(vec![event(
            "selected",
            VERIFIER,
            "tee.code.selected",
            json!({"selected_code_id":hex::encode([7u8;32]),
                    "code_hash":hex::encode(code_hash)}),
            time - 1,
        )]);
        let runtime = start(&h, node.clone()).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let serve = tokio::spawn(runtime.serve(listener));
        let selected = || {
            admitted_puts(&h.miner)
                .iter()
                .any(|(body, _)| body["policy_selection"] == hex::encode([7u8; 32]))
        };
        if opens {
            observed("the opened selection", selected).await;
        } else {
            let policy_read = || {
                h.miner
                    .tool_reads
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(path, _)| path == "/v1/tool/data/policy")
            };
            observed("the policy read", policy_read).await;
            let reads = node.reads.load(Ordering::SeqCst);
            observed("later reads", || {
                node.reads.load(Ordering::SeqCst) > reads + 2
            })
            .await;
            assert!(!selected(), "a wrong code hash opens nothing");
        }
        serve.abort();
        h.task.abort();
    }
}

/// K4: the very first body carries the opened selection and its passed cutoff.
#[tokio::test(flavor = "multi_thread")]
async fn k4_start_requires_the_selected_opening() {
    let data = selected(1, true).1;
    for name in ["tee.code.selected", "avm.account.init"] {
        let h = harness(Miner {
            accept_keys: AtomicBool::new(true),
            ..Miner::default()
        });
        let node = Arc::new(Node::default());
        let time = now_ms() / 1000;
        node.batches.lock().unwrap().push_back(vec![
            market_event(time - 1),
            event("selected", VERIFIER, name, data.clone(), time - 1),
        ]);
        let runtime = Runtime::start(
            h.socket.clone(),
            node,
            seller,
            Arc::new(FakeClock::default()),
        )
        .await
        .unwrap();
        let body = &admitted_puts(&h.miner)[0].0;
        assert_eq!(body["policy_selection"], hex::encode([1u8; 32]));
        assert_eq!(body["critical_at"], 1);
        assert_eq!(body["transfer_critical_at"], 1);
        drop(runtime);
        h.task.abort();
    }
}

/// T §10.5: `wallet_ed25519` is the public key of the seller program's wallet and
/// `tls_spki_sha256` the SHA-256 of the DER SubjectPublicKeyInfo of the certificate that its
/// buyer endpoint serves.
#[tokio::test(flavor = "multi_thread")]
async fn the_declared_keys_are_the_wallet_key_and_the_key_of_the_served_certificate() {
    let h = harness(configured());
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(now_ms() / 1000 - 1)]);
    let runtime = start(&h, node.clone()).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(runtime.serve(listener));
    let declared = |purpose: &str| {
        let call = format!("PUT /v1/tool/keys/{purpose}");
        let calls = h.miner.calls.lock().unwrap();
        calls
            .iter()
            .filter(|(c, _, _)| *c == call)
            .map(|(_, body, _)| body.clone())
            .collect::<Vec<_>>()
    };
    observed("the wallet key", || !declared("wallet_ed25519").is_empty()).await;
    observed("the TLS key", || !declared("tls_spki_sha256").is_empty()).await;
    // P9: only the buyer of a deal gets an answer.
    let mut deal = deal_fields(STREAM);
    deal["tls_spki_sha256"] = declared("tls_spki_sha256")[0]["value"].clone();
    let (at, funded) = (now_ms() / 1000, json!({"amount":1000}));
    node.batches.lock().unwrap().push_back(vec![
        event("deal", BOOK, "tee.stream.deployed", pack(&deal), at),
        event("rates", BOOK, "tee.stream.rates", rates(&deal), at),
        event("funded", STREAM, "tee.stream.funded", funded, at),
    ]);
    let client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .tls_info(true)
        .identity(buyer_identity())
        .build()
        .unwrap();
    // T §10.6: no buyer connection is held before the first accepted status.
    let served = async {
        loop {
            match client.get(format!("https://{address}/")).send().await {
                Ok(response) => return response,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    };
    let response = tokio::time::timeout(Duration::from_secs(10), served)
        .await
        .unwrap();
    let info = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .unwrap();
    let (_, leaf) = x509_parser::parse_x509_certificate(info.peer_certificate().unwrap()).unwrap();
    let spki = hex::encode(Sha256::digest(leaf.public_key().raw));
    for body in declared("tls_spki_sha256") {
        assert_eq!(body, json!({ "value": spki }));
    }
    for body in declared("wallet_ed25519") {
        assert_eq!(body, json!({ "value": hex::encode(WALLET) }));
    }
    task.abort();
    h.task.abort();
}

/// GOSH Sandbox §3, T §10.12: a start with the key of an open rental in its state declares that key to
/// the miner again, and the current Wallet key after it, which stays the declared one.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_declares_the_keys_of_the_open_rentals_before_the_current_one() {
    let old = ed25519_dalek::SigningKey::from_bytes(&[0x21; 32]);
    let row = [hex::encode([0x44; 64]), hex::encode(old.to_bytes())];
    let h = harness(configured());
    *h.miner.state.lock().unwrap() =
        Some(json!({"tls":hex::encode([7u8; 32]),"unsent":[],"order_keys":[row]}));
    let serve = serving(&h, Arc::new(Node::default())).await;
    let declared = || {
        let calls = h.miner.calls.lock().unwrap();
        let wallet = calls
            .iter()
            .filter(|(call, _, _)| call == "PUT /v1/tool/keys/wallet_ed25519");
        let value = wallet.map(|(_, body, _)| body["value"].as_str().unwrap().to_owned());
        value.collect::<Vec<_>>()
    };
    let wanted = [
        hex::encode(old.verifying_key().to_bytes()),
        hex::encode(WALLET),
    ];
    observed("both keys", || declared().len() >= 2).await;
    assert_eq!(declared(), wanted);
    serve.abort();
    h.task.abort();
}

/// T §10.4, §10.13: a `config` that cannot be applied is not reported as applied: every sale
/// capacity keeps sequence 2 after sequence 3 was read; the same data is read again from
/// sequence 2, and once it is valid it is applied and reported as 3.
#[tokio::test(flavor = "multi_thread")]
async fn t10_4_a_config_that_cannot_be_applied_is_not_reported_until_it_is() {
    let h = harness(configured());
    let serve = serving(&h, Arc::new(Node::default())).await;
    let reads_from_2 = || {
        let reads = h.miner.tool_reads.lock().unwrap();
        let config = |(path, seen): &&(String, Option<u64>)| {
            path == "/v1/tool/data/config" && *seen == Some(2)
        };
        reads.iter().filter(config).count()
    };
    let reported = || -> Vec<u64> {
        let calls = h.miner.calls.lock().unwrap();
        let sequence = |(call, body, _): &(String, Value, u64)| {
            (call == "PUT /v1/tool/admitted")
                .then(|| body["sale_capacity"]["config_seq"].as_u64())
                .flatten()
        };
        calls.iter().filter_map(sequence).collect()
    };
    observed("the read waits from sequence 2", || reads_from_2() > 0).await;
    let update = |address: &str| {
        let mut config = config();
        config["address"] = json!(address);
        *h.miner.config_update.lock().unwrap() = Some(serde_json::to_vec(&config).unwrap());
        h.miner.config_changed.notify_waiters();
    };
    let before = reads_from_2();
    update("seller.invalid:1023");
    observed("the rejected data is read again", || {
        reads_from_2() >= before + 3
    })
    .await;
    let sequences = reported();
    assert!(!sequences.is_empty());
    assert!(sequences.iter().all(|seq| *seq == 2), "{sequences:?}");
    update("seller.invalid:8701");
    observed("sequence 3 is reported once applied", || {
        reported().last() == Some(&3)
    })
    .await;
    serve.abort();
    h.task.abort();
}

/// M §5.8: recovering the sealed Wallet history is part of startup.
#[tokio::test(flavor = "multi_thread")]
async fn wallet_recovery_waits_one_then_two_seconds_and_resumes_startup() {
    let h = harness(Miner::default());
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(now_ms() / 1000 - 1)]);
    node.recovery_failures.store(2, Ordering::SeqCst);
    let runtime = start(&h, node.clone()).await.unwrap();
    let attempts = node.recovery.lock().unwrap();
    assert_eq!(attempts.len(), 3);
    assert!(attempts[1].0 - attempts[0].0 >= Duration::from_secs(1));
    assert!(attempts[2].0 - attempts[1].0 >= Duration::from_secs(2));
    drop(runtime);
    h.task.abort();
}

/// P1, P19: the first body unlocks the imported wallet. Its book must
/// supply the deal before recovery, and that batch must survive startup.
#[tokio::test(flavor = "multi_thread")]
async fn handoff_keeps_the_deal_before_invoice_recovery() {
    let time = policy_time() - 100;
    let first = harness(Miner::default());
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(time)]);
    drop(start(&first, node).await.unwrap());
    let mut state = first.miner.states.lock().unwrap()[0].clone();
    let (tls, _) = TlsIdentity::load(first.socket.clone()).await.unwrap();
    first.task.abort();
    // Two originals share one signed attempt and one Wallet outcome.
    state["unsent"] = (1..=2u64).map(|n| json!({
        "stream":hex::encode(STREAM),"n":n,"method":"invoice",
        "cert":certificate(STREAM, n, 1),"cost":"1","nonce":17,"signed":hex::encode([0x37;64]),"sequence":n,"completed_ms":time*1000,"due":true,"settled":false
    })).collect();
    let h = harness(Miner {
        state: Mutex::new(Some(state)),
        ..Miner::default()
    });
    let node = Arc::new(Node::default());
    let mut deal = deal_fields(STREAM);
    deal["tls_spki_sha256"] = json!(hex::encode(tls.spki_sha256()));
    let (book, name, data) = created(MODEL, BOOK);
    node.batches.lock().unwrap().extend([
        vec![market_event(time)],
        vec![
            event("created", book, name, data, time - 30),
            event("deal", BOOK, "tee.stream.deployed", pack(&deal), time),
            event("rates", BOOK, "tee.stream.rates", rates(&deal), time),
            event(
                "funded",
                STREAM,
                "tee.stream.funded",
                json!({"amount":1000}),
                time,
            ),
            event(
                "second",
                VERIFIER,
                "tee.code.selected",
                selected(time + 9, true).1,
                time,
            ),
        ],
    ]);
    *node.outcomes.lock().unwrap() = vec![
        event(
            "sent",
            SELLER_WALLET,
            "tee.wallet.sent",
            json!({"nonce":17,"to":hex::encode(STREAM),"value":"0"}),
            time + 1,
        ),
        event(
            "failed",
            SELLER_WALLET,
            "tee.call.failed",
            json!({"nonce":17,"to":hex::encode(STREAM),"status":1007}),
            time + 2,
        ),
    ];
    let runtime = start(&h, node.clone()).await.unwrap();
    assert_eq!(node.recovery.lock().unwrap()[0].1, 2);
    assert_eq!(node.reads.load(Ordering::SeqCst), 2);
    // P17: the open deal holds the first body's mark until it ends.
    let marks = || {
        admitted_puts(&h.miner)
            .into_iter()
            .map(|(body, _)| body["critical_at"].clone())
            .collect::<Vec<_>>()
    };
    let _ = runtime.refresh().await;
    assert_eq!(marks(), [json!(0), json!(0)]);
    assert_eq!(node.invoices.load(Ordering::SeqCst), 0);
    node.batches.lock().unwrap().push_back(vec![event(
        "ended", BOOK, "tee.stream.ended",
        json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET),"handover":true}),
        time + 20,
    )]);
    let _ = runtime.refresh().await;
    assert_eq!(marks().last(), Some(&json!(time + 9)));
    h.task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn paid_import() {
    recover_at(1).await;
}

#[tokio::test]
async fn paid_import_same_second() {
    recover_at(0).await;
}

async fn recover_at(delay: u64) {
    let time = policy_time() - 100;
    let first = harness(Miner::default());
    let node = Arc::new(Node::default());
    node.batches
        .lock()
        .unwrap()
        .push_back(vec![market_event(time)]);
    drop(start(&first, node).await.unwrap());
    let mut state = first.miner.states.lock().unwrap()[0].clone();
    let (tls, _) = TlsIdentity::load(first.socket.clone()).await.unwrap();
    first.task.abort();
    state["unsent"] = json!([{
        "stream":hex::encode(STREAM),"n":1,"method":"invoice",
        "cert":certificate(STREAM, 1, 1),"cost":"1","nonce":17,"signed":hex::encode([0x37;64]),"sequence":1,"completed_ms":time*1000,"due":true,"settled":false
    }]);
    // A second row was never submitted. A positive control proves
    // that the imported certificates can reach the signer.
    let mut unsigned = state["unsent"][0].clone();
    unsigned["n"] = json!(2);
    unsigned["sequence"] = json!(2);
    unsigned["cert"] = certificate(STREAM, 2, 1);
    unsigned["nonce"] = Value::Null;
    unsigned["signed"] = Value::Null;
    state["unsent"].as_array_mut().unwrap().push(unsigned);
    let h = harness(Miner {
        state: Mutex::new(Some(state)),
        config: Some(serde_json::to_vec(&config()).unwrap()),
        ..Miner::default()
    });
    let node = Arc::new(Node::default());
    let mut deal = deal_fields(STREAM);
    deal["tls_spki_sha256"] = json!(hex::encode(tls.spki_sha256()));
    let (book, name, data) = created(MODEL, BOOK);
    node.outcomes.lock().unwrap().extend([
        event(
            "sent",
            SELLER_WALLET,
            "tee.wallet.sent",
            json!({"nonce":17,"to":hex::encode(STREAM),"value":"0"}),
            time + delay,
        ),
        event(
            "failed",
            SELLER_WALLET,
            "tee.call.failed",
            json!({"nonce":17,"to":hex::encode(STREAM),"status":1007}),
            time + 2 * delay,
        ),
    ]);
    node.batches.lock().unwrap().extend([
        vec![market_event(time)],
        vec![
            event("created", book, name, data, time - 30),
            event("deal", BOOK, "tee.stream.deployed", pack(&deal), time),
            event("rates", BOOK, "tee.stream.rates", rates(&deal), time),
            event(
                "funded",
                STREAM,
                "tee.stream.funded",
                json!({"amount":1000}),
                time,
            ),
            event(
                "registered",
                SELLER_WALLET,
                "tee.registration_v2",
                registration(time, time + 86400),
                time,
            ),
            event(
                "second",
                VERIFIER,
                "tee.code.selected",
                selected(time + 9, true).1,
                time,
            ),
        ],
    ]);
    let runtime = start(&h, node.clone()).await.unwrap();

    for i in 1..=3 {
        if i == 2 {
            node.batches.lock().unwrap().push_back(vec![event(
                "later",
                SELLER_WALLET,
                "tee.wallet.sent",
                json!({"nonce":19,"to":hex::encode(BOOK),"value":"0"}),
                time + 3,
            )]);
        }
        let _ = runtime.refresh().await;
    }
    let requests = h.miner.signing.lock().unwrap().clone();
    assert!(requests.contains(&2), "paid.awake {requests:?}");
    assert!(!requests.contains(&1), "paid.import {requests:?}");
    assert_eq!(node.recovery.lock().unwrap()[0].1, 2, "paid.order");
    h.task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_existing_prefund_at_the_boundary_moves_only_the_deploy() {
    let node = Arc::new(BookNode {
        shell: Mutex::new(BOOK_INIT_FUNDING),
        deploys: Mutex::new([(true, true)].into()),
        ..BookNode::default()
    });
    let old = json!({"nonce":71,"to":hex::encode(BOOK),"value":"7"});
    let history = vec![(SELLER_WALLET, "tee.wallet.sent", old)];
    let (h, runtime) = selling(&node, &[(MODEL, BOOK)], history).await;
    for _ in 0..8 {
        let _ = runtime.refresh().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(node.calls.lock().unwrap().is_empty());
    assert!(node.exists.load(Ordering::SeqCst));
    assert!(node.deploys.lock().unwrap().is_empty());
    drop(runtime);
    h.task.abort();
}

/// G8: a read of the Boosts account without an answer at the start is made again with the next
/// view, and the account is also looked at later and then gets its money once.
#[tokio::test(flavor = "multi_thread")]
async fn g8_the_boosts_account_is_read_again_after_a_read_without_an_answer() {
    let node = Arc::new(BookNode {
        boosts_reads: Some(AtomicUsize::new(0)),
        ..BookNode::default()
    });
    let (h, runtime) = offering(&node, &[(MODEL, BOOK)]).await;
    let reads = || node.boosts_reads.as_ref().unwrap().load(Ordering::SeqCst);
    let wallet = tee_market_api::Address(SELLER_WALLET);
    let boosts = tee_market_api::k1::boosts(&common::testing::shared(), &wallet).0;
    let funded = || {
        let calls = node.calls.lock().unwrap();
        calls.iter().filter(|call| call.to == boosts).count()
    };
    let _ = runtime.refresh().await;
    assert_eq!((reads(), funded()), (2, 0));
    for _ in 0..3 {
        node.node.ahead_ms.fetch_add(600_000, Ordering::SeqCst);
        for _ in 0..3 {
            let _ = runtime.refresh().await;
        }
    }
    assert!(reads() > 2);
    assert_eq!(funded(), 1);
    drop(runtime);
    h.task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn empty_blocks_do_not_poll_a_quiet_book() {
    let node = Arc::new(BookNode::default());
    let (h, runtime) = offering(&node, &[(MODEL, BOOK)]).await;
    for _ in 0..3 {
        let _ = runtime.refresh().await;
    }
    let before = node.funds_reads.load(Ordering::SeqCst);
    assert!(before > 0);
    for _ in 0..5 {
        let _ = runtime.refresh().await;
    }
    assert_eq!(node.funds_reads.load(Ordering::SeqCst), before);
    drop(runtime);
    h.task.abort();
}

/// K4, P17, T 6.1, 10.13: the code of the verifier comes only from the network, and not with the
/// first read. A new miner has no keys after the cleared view, so the start goes on to the view that
/// makes them. The registered miner then gets its local opening too.
#[tokio::test(flavor = "multi_thread")]
async fn k4_a_new_miner_gets_its_release_view_once_the_network_gives_the_code() {
    let mut config = config();
    config["collateral"] = json!({"kind":"snp","data":{"ark_der":"AA==",
        "intermediate_der":"AA==","vek_der":"AA==","crls_der":[]}});
    let h = harness(Miner {
        config: Some(serde_json::to_vec(&config).unwrap()),
        ..configured()
    });
    let node = Arc::new(Node {
        code_unread: AtomicU64::new(1),
        ..Node::default()
    });
    let time = now_ms() / 1000 - 1;
    let release = hex::encode([9; 32]);
    let measurements = r#"{"os_images":[],"uki":[]}"#;
    let digest = hex::encode(Sha256::digest(measurements));
    let body = format!(
        r#"{{"csp_ids":[],"measurements":{measurements},"module":false,"release_id":"{release}"}}"#
    );
    let admitted = json!({"release_id":release,"platform":"tdx","measurements_sha256":digest,
        "body":hex::encode(body)});
    let deploy = selected(0, false).1;
    node.batches.lock().unwrap().push_back(vec![
        market_event(time),
        event("release", RELEASES, "tee.release.admitted", admitted, time),
        event("deploy", VERIFIER, "avm.account.init", deploy, time),
    ]);
    let runtime = start(&h, node.clone()).await.expect("the start completes");
    let puts = admitted_puts(&h.miner);
    assert_eq!(puts[0].0, json!({"release_view":null}));
    let view = &puts[1].0;
    assert_eq!(view["policy_selection"], hex::encode([1; 32]));
    assert_eq!(
        view["releases"],
        json!([{"release_id":release,"measurements_sha256":digest,"retire_at":null}])
    );

    let mut registered = registration(time, time + 86_400);
    registered["tls_spki_sha256"] = {
        let calls = h.miner.calls.lock().unwrap();
        let key = |call: &&(String, Value, u64)| call.0 == "PUT /v1/tool/keys/tls_spki_sha256";
        calls.iter().find(key).unwrap().1["value"].clone()
    };
    node.batches.lock().unwrap().push_back(vec![event(
        "registration",
        SELLER_WALLET,
        "tee.registration_v2",
        registered,
        time,
    )]);
    let _ = runtime.refresh().await;
    let puts = admitted_puts(&h.miner);
    let opening = puts
        .iter()
        .position(|(body, _)| body["local_release"] == release);
    let opening = opening.expect("the local opening");
    assert_eq!(
        puts[opening - 1].0["policy_selection"],
        hex::encode([1; 32])
    );
    let cleared = |(body, _): &&(Value, u64)| *body == json!({"release_view":null});
    assert_eq!(puts.iter().filter(cleared).count(), 1, "{puts:?}");
    drop(runtime);
    h.task.abort();
}

/// T 6.1, 10.13: a restored miner has its keys, so its start does not wait for the code of the
/// verifier. The release view goes out once the network gives that code.
#[tokio::test(flavor = "multi_thread")]
async fn k4_a_restored_miner_starts_before_the_network_gives_the_code() {
    let h = harness(Miner {
        restored: AtomicBool::new(true),
        ..configured()
    });
    let node = Arc::new(Node {
        code_unread: AtomicU64::new(u64::MAX),
        ..Node::default()
    });
    let market = market_event(now_ms() / 1000 - 1);
    node.batches.lock().unwrap().push_back(vec![market]);
    let runtime = start(&h, node.clone()).await.expect("the start completes");
    let views = || -> Vec<_> { admitted_puts(&h.miner).into_iter().map(|p| p.0).collect() };
    assert_eq!(views(), [json!({"release_view":null})]);
    node.code_unread.store(0, Ordering::SeqCst);
    let _ = runtime.refresh().await;
    let opened = |body: &Value| body["policy_selection"] == hex::encode([1; 32]);
    assert!(views().iter().any(opened), "{:?}", views());
    drop(runtime);
    h.task.abort();
}

/// K4, P17: a critical change counts also when a later selection replaced it, so no release view goes
/// out before its code is read.
#[tokio::test(flavor = "multi_thread")]
async fn k4_the_release_view_waits_for_the_code_of_an_earlier_selection() {
    let h = harness(configured());
    let node = Arc::new(Node {
        earlier_unread: AtomicU64::new(3),
        ..Node::default()
    });
    let (critical, time) = (policy_time() - 109, policy_time() - 100);
    let selection = |id: &str, at: u64, data: Value| {
        let mut event = event(id, VERIFIER, "tee.code.selected", data, at);
        event.chain_order = id.into();
        event
    };
    node.batches.lock().unwrap().push_back(vec![
        market_event(time),
        selection("04", time, selected(critical, true).1),
        selection("05", time + 1, selected(1, true).1),
    ]);
    let runtime = start(&h, node).await.expect("the start completes");
    let puts = admitted_puts(&h.miner);
    assert_eq!(puts[0].0, json!({"release_view":null}));
    assert_eq!(puts[1].0["critical_at"], critical, "{puts:?}");
    assert_eq!(puts[1].0["transfer_critical_at"], critical);
    drop(runtime);
    h.task.abort();
}
