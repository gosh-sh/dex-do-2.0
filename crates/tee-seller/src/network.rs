//! The chain link of a network (`TEE_Market.md` introduction, 3.1): the seller program and the
//! buyer client send their wallet's messages through a network node that the AVM SDK selects,
//! and read the contracts' events from a Block Manager of the network over TLS, through its
//! `blockchain { avm_events }`, which serves the events of finalized blocks only. Every value that
//! a rule takes of the chain is in an event or its parts (`avm_events`) or in an account.

use crate::{
    avm_events,
    daughter::{Appraiser, Authorization, Daughter, DaughterAppraiser, Trust},
    daughter_chain as dc,
    daughter_tls::Tls,
    k1, sandbox,
    sandbox::Rent,
    sdk_key_file,
    state::{decode_hex, strict_json, Terms},
    stream_opening::{ExtendedStream, S1_FIELD},
    transport::boosts_account,
    BookAccount, Chain, ChainUpdate, Event, Fees, Funds, Identities, NativeAccount, Runtime,
    SandboxRun, Seller, SendError, SystemClock, WalletCall,
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use futures_util::{
    future::BoxFuture,
    stream::{FuturesUnordered, StreamExt},
};
use sandbox_records::{NetworkRelease, Record};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    path::{Path, PathBuf},
    process::Output,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        Arc, Mutex, OnceLock, Weak,
    },
    time::Duration,
};
use tee_market_api::{external_fuel, DEPLOY_FUEL};
use tokio::{process::Command, sync::Mutex as AsyncMutex, time::Instant};
use zeroize::Zeroizing;

pub mod code;

/// What the chain link of a network is given.
#[derive(Clone)]
pub struct Settings {
    /// The HTTPS origins of the Block Managers that the program reads (introduction).
    pub block_managers: Vec<String>,
    /// The trust roots of that Block Manager's certificate, DER.
    pub roots: Vec<Vec<u8>>,
    /// `time_to_produce_block_millis` of the network's global configuration: a read of the
    /// event view starts once per this time, and at once after a read that took longer.
    pub block_production_ms: u64,
    /// Ordered node API addresses for the AVM SDK; it follows the node's answer
    /// to the producer itself (AVM SDK `cli-reference.md`, Network client).
    pub nodes: Vec<String>,
    /// The AVM SDK's `avm-local-stand`.
    pub sdk: PathBuf,
    /// The Wasmtime profile and the AVM network id, if not the default one, that the SDK signs
    /// each message for.
    pub wasmtime_profile: PathBuf,
    pub network_id: Option<[u8; 32]>,
    /// The ACAB of the standard wallet, with which the SDK encodes its `send` (#18).
    pub wallet_acab: PathBuf,
    /// The directory on a memory-only filesystem of the key file of each call (T §16, item 1).
    pub key_dir: PathBuf,
    /// K1: the GOSH DApp id and the package ids.
    pub gosh: [u8; 32],
    pub packages: k1::PackageIds,
    /// K1, P7: the approved code in the configured Book package.
    pub book: BookArtifacts,
    /// K4, T §15: the exact public executables of the verifier contracts from the approved release,
    /// used by the package of their code when the network does not give it.
    pub verifiers: Vec<Arc<[u8]>>,
}

/// The WASM module, ACAB and descriptor of a contract's published code.
#[derive(Clone)]
pub struct BookArtifacts {
    pub wasm: PathBuf,
    pub acab: PathBuf,
    pub descriptor: PathBuf,
}

/// What a buyer Wallet's view retains (C11).
#[derive(Default)]
struct Spending {
    events: Placed,
    /// The deals of other buyers, in hex.
    foreign: BTreeSet<String>,
    /// The place and the time of the opening of every other deal, in hex.
    opened: BTreeMap<String, (String, u64)>,
    block_time_ms: u64,
}

/// 3.1: the field that the buyer's view adds to the `tee.stream.ended` of a deal between whose opening
/// and end it lacks events, so what the deal paid is not known.
pub const INCOMPLETE: &str = "incomplete";

/// C1, N2: the `RANK_WINDOW` of a `tee.params.tuning`.
fn rank_window(event: &Event) -> Option<u64> {
    event.data["tuning"]["rank_window_s"].as_u64()
}

/// Whether `row` has the field `name` with this value.
fn has_field(row: &Value, name: &str, value: &str) -> bool {
    let named = |f: &Value| f["name"] == name && f["value"] == *value;
    row["fields"]
        .as_array()
        .is_some_and(|fields| fields.iter().any(named))
}

/// The reason of a read whose GraphQL reply has errors or no data.
const QUERY_FAILED: &str = "the Block Manager query failed";

/// The code of the Block Manager's own answer that an account is not there; the network's front has
/// none.
const NO_ACCOUNT: &str = "account_not_found";

/// The reason of a read that needs events which no Block Manager that answers has now.
const LATE: &str = "no Block Manager that answers has all events";

/// 3.1: events that no Block Manager which answers has now: those between two `chain_order`s, the
/// first one a cursor. They are asked for again with each read.
type Gap = (String, String);

/// Events by their `chain_order` and id.
type Placed = BTreeMap<(String, Vec<u8>), Event>;

/// 3.1: whether the reason is that of a read to which no Block Manager gave an answer of use.
fn unread(reason: &str) -> bool {
    reason.contains("Block Manager")
}

/// The rows of a query, the cursor after the last page and what is missing between them.
type Pages = (Vec<Value>, Option<String>, Vec<Gap>);

/// Links to one Block Manager share a client and its rate limit.
struct Line {
    client: reqwest::Client,
    /// Until when the network refuses the requests of this address, and how often in a row it did.
    limited: Mutex<(Option<Instant>, u64)>,
}

type Origin = (String, Vec<Vec<u8>>);

/// One Block Manager of the network.
struct Manager {
    origin: String,
    client: reqwest::Client,
    line: Arc<Line>,
    /// The `chain_order` of the newest block that it gave.
    newest: Mutex<String>,
}

impl Manager {
    fn graphql(&self, query: &str, variables: &Value) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{}/graphql", self.origin))
            .json(&json!({"query": query, "variables": variables}))
    }
}

/// By the DApp, the account and the event name of a query.
type Whole = BTreeMap<[Option<String>; 3], (String, String)>;

/// What a read does once each Block Manager was asked and one of them is still awaited.
#[derive(Clone, Copy, PartialEq)]
enum Wait {
    /// It takes rows with a gap or an answer of no use: only one account or block needs it.
    Goes,
    /// It takes rows with a gap.
    Rows,
    /// It needs the whole history.
    Whole,
}

/// What became of one request at one Block Manager.
struct Asked {
    /// Whether the request goes there again, else after `pause` since `sent`.
    due: bool,
    sent: Instant,
    pause: Duration,
    /// The newest block that the Block Manager gave before.
    newest: String,
    /// Its page is in a gap.
    lacks: bool,
    /// Its answer was not there after a block production time: rows in hand wait no longer, and the
    /// next same read takes the answer.
    late: bool,
    /// It is not there: the connection broke, or the network's front answers in its place.
    gone: bool,
    /// The last answer that is of no use.
    last: Option<Result<(reqwest::StatusCode, Value), &'static str>>,
    open: FuturesUnordered<BoxFuture<'static, Sent>>,
}

impl Asked {
    /// Whether no usable answer is awaited.
    fn done(&self) -> bool {
        self.gone || self.lacks || self.last.is_some()
    }

    /// Its open copies go on without a reader, until the last one drops them.
    fn go_on(&mut self) {
        let copies = std::mem::take(&mut self.open).into_iter().map(|copy| {
            let mut task = tokio::task::JoinSet::new();
            task.spawn(copy);
            let answer = async move {
                let answer = task.join_next().await.and_then(Result::ok);
                answer.unwrap_or_else(|| Err("the request ended".into()))
            };
            Box::pin(answer) as BoxFuture<'static, Sent>
        });
        self.open = copies.collect();
    }
}

/// Leaves of a page of events those before `stop`, where the next page begins.
fn cut(page: &mut Value, stop: &str) {
    if let Some(edges) = page["edges"].as_array_mut() {
        edges.retain(|edge| edge["node"]["chain_order"].as_str() < Some(stop));
    }
    page["pageInfo"] = json!({"endCursor": stop, "hasNextPage": true, "cut": true});
}

/// Where the events of a page end; nothing for the last page, which reaches the newest block.
fn end_of(page: &Value) -> Option<&str> {
    let info = &page["pageInfo"];
    info["endCursor"]
        .as_str()
        .filter(|_| info["hasNextPage"] != false)
}

/// The `chain_order` of the `avm.account.init` that begins a page of events, else empty.
fn first_init(page: &Value) -> String {
    let first = &page["edges"][0]["node"];
    let init = first["event_name"] == crate::daughter_chain::ACCOUNT_INIT;
    let order = first["chain_order"].as_str().filter(|_| init);
    order.unwrap_or_default().to_owned()
}

/// Cuts a page of the events after `cursor` at the first gap that it passes (Block Manager AVM Event
/// Index, Gaps). When `cursor` itself is in a gap, the error is the end of that gap, if it has one.
fn before_gaps(page: &mut Value, cursor: &str) -> Result<(), Option<String>> {
    let end = end_of(page);
    let gaps = page["gaps"].as_array().into_iter().flatten();
    let passed = gaps
        .map(|gap| {
            let after = gap["after_chain_order"].as_str().unwrap_or_default();
            (after, gap["before_chain_order"].as_str())
        })
        .filter(|(after, before)| {
            end.is_none_or(|end| *after < end) && before.is_none_or(|before| before > cursor)
        });
    let (within, later): (Vec<_>, Vec<_>) = passed.partition(|(after, _)| *after <= cursor);
    let ends = within.into_iter().map(|(_, before)| before);
    if let Some(last) = ends.max_by_key(|before| (before.is_none(), *before)) {
        return Err(last.map(str::to_owned));
    }
    let first = later.into_iter().map(|(after, _)| after.to_owned()).min();
    if let Some(stop) = first {
        cut(page, &stop);
    }
    Ok(())
}

/// The cursor of the next read: before the first missing part, else `after`.
fn before_missing(gaps: &[Gap], after: Option<String>) -> Option<String> {
    match gaps.first() {
        Some((from, _)) => Some(from.clone()).filter(|from| !from.is_empty()),
        None => after,
    }
}

fn in_order(block_time_ms: u64, events: Vec<(String, Event)>) -> ChainUpdate {
    let events = events.into_iter().map(|(_, event)| event).collect();
    ChainUpdate {
        events,
        block_time_ms,
    }
}

/// The cursor of the field `name` of a request for events, `q0`, `q1`, ... or the only one.
fn cursor<'a>(variables: &'a Value, name: &str) -> &'a str {
    let number = name.strip_prefix('q').unwrap_or_default();
    let cursor = variables[format!("after{number}")].as_str();
    cursor.unwrap_or_default()
}

/// The DApp, the account and the event name of that field.
fn events_key(variables: &Value, name: &str) -> [Option<String>; 3] {
    let number = name.strip_prefix('q').unwrap_or_default();
    let of = |name: &str| variables[format!("{name}{number}")].as_str();
    ["dapp", "account", "name"].map(|name| of(name).map(str::to_owned))
}

/// The page after the gap that ends first of those that `waiting` Block Managers have at `cursor`.
/// Its events are missing if another one of the `count` can have them.
fn past_gap(
    waiting: BTreeMap<usize, (Option<String>, Value)>,
    cursor: &str,
    count: usize,
) -> Value {
    let missing = waiting.len() < count;
    let (end, mut page) = waiting
        .into_values()
        .min_by(|(a, _), (b, _)| (a.is_none(), a).cmp(&(b.is_none(), b)))
        .unwrap_or_default();
    if let Some(end) = &end {
        if end_of(&page).is_none_or(|last| last > end.as_str()) {
            cut(&mut page, end);
        }
    }
    // Agreement about a closed interval lets ordinary work pass it.
    // An open end still covers the current head.
    let name = if missing || end.is_none() {
        "missing"
    } else {
        "lost"
    };
    page[name] = json!([cursor, end.as_deref().unwrap_or(cursor)]);
    page
}

/// The next answer among the open copies of a request, and the Block Manager that gave it.
async fn next_answer(asks: &mut [Asked]) -> Option<(usize, Sent)> {
    let open = asks.iter_mut().enumerate();
    let open = open.map(|(from, ask)| (&mut ask.open).map(move |answer| (from, answer)));
    futures_util::stream::select_all(open).next().await
}

/// Questions for the newest block of the other Block Managers.
#[derive(Default)]
struct Looks {
    started: Option<Instant>,
    running: tokio::task::JoinSet<Option<(usize, String)>>,
}

impl Line {
    fn of(origin: &str, roots: &[Vec<u8>]) -> Result<Arc<Self>, String> {
        static ALL: Mutex<BTreeMap<Origin, Weak<Line>>> = Mutex::new(BTreeMap::new());
        let mut all = ALL.lock().unwrap();
        let origin = (origin.to_owned(), roots.to_vec());
        if let Some(line) = all.get(&origin).and_then(Weak::upgrade) {
            return Ok(line);
        }
        all.retain(|_, line| line.strong_count() > 0);
        let mut client = tee_miner_provider_api::watched_client()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .tls_built_in_root_certs(false);
        for root in roots {
            let root = reqwest::Certificate::from_der(root).map_err(|_| "invalid trust root")?;
            client = client.add_root_certificate(root);
        }
        let client = client
            .build()
            .map_err(|_| "cannot build the Block Manager client")?;
        let line = Arc::new(Self {
            client,
            limited: Mutex::default(),
        });
        all.insert(origin, Arc::downgrade(&line));
        Ok(line)
    }

    /// Until when the network refuses requests, none when it takes them.
    fn limit(&self) -> Option<Instant> {
        let (limited, _) = *self.limited.lock().unwrap();
        limited.filter(|until| *until > Instant::now())
    }

    async fn ready(&self) {
        while let Some(until) = self.limit() {
            tokio::time::sleep_until(until).await;
        }
    }

    /// The network refused a request for its limit: the next one goes after a pause, which grows
    /// with each refusal in a row. The refusals of requests sent together are one.
    fn refused(&self, retry_after: Option<&str>) {
        let (now, mut limited) = (Instant::now(), self.limited.lock().unwrap());
        limited.1 += u64::from(limited.0 <= Some(now));
        limited.0 = limited
            .0
            .max(Some(now + limit_pause(retry_after, limited.1)));
    }
}

/// The status and complete body of one answer, or why there is none.
type Sent = Result<(reqwest::StatusCode, Vec<u8>), String>;

async fn sent(line: Arc<Line>, request: reqwest::RequestBuilder) -> Sent {
    line.ready().await;
    let response = request.send().await.map_err(cause)?;
    let status = response.status();
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        let after = response
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok());
        line.refused(after);
    } else if line.limit().is_none() {
        line.limited.lock().unwrap().1 = 0;
    }
    Ok((status, response.bytes().await.map_err(cause)?.to_vec()))
}

/// The cause tells a refused certificate, as with a wrong clock, from a broken connection or an
/// unknown name.
fn cause(error: reqwest::Error) -> String {
    let mut cause: &dyn std::error::Error = &error;
    while let Some(source) = cause.source() {
        cause = source;
    }
    cause.to_string()
}

/// The `chain_order` of a Block Manager's newest block, else its answer that is of no use or why
/// there is none.
async fn newest_order(line: Arc<Line>, request: reqwest::RequestBuilder) -> Result<String, Sent> {
    let (status, body) = sent(line, request).await.map_err(Err)?;
    if !status.is_success() {
        return Err(Ok((status, body)));
    }
    let reply: Value = serde_json::from_slice(&body).unwrap_or_default();
    let order = &reply["data"]["blockchain"]["blocks"]["edges"][0]["node"]["chain_order"];
    // Without its body, which answers another question.
    let order = order.as_str().map(str::to_owned);
    order.ok_or(Ok((status, Vec::new())))
}

/// Each refusal adds a second. The network can ask us to wait longer.
fn limit_pause(retry_after: Option<&str>, refusal: u64) -> Duration {
    let seconds = retry_after.and_then(|text| text.trim().parse::<u32>().ok());
    Duration::from_secs(refusal.max(seconds.map_or(0, u64::from)))
}

/// AVM SDK `network.md`: a refusal without an error of the node has the code `HTTP <status>`. The
/// network's front gives it in the place of the node.
fn no_node(code: &Value) -> bool {
    code.as_str().is_some_and(|code| code.starts_with("HTTP "))
}

/// P19, D3: whether the same signed message goes to the next node. After an attempt that may
/// have reached a node, only `consumed` shows what became of the message: a refusal by another
/// node can come from the copy that ran.
fn send_again(reply: &Value, reached: bool, uncertain: &mut bool) -> bool {
    let code = reply["http_status"].as_u64();
    // A rate-limited poll already has a queue identity.
    if code == Some(429) && reply["status"] == "failed" {
        return false;
    }
    let limited = code == Some(429) && reply["status"] == "refused";
    let again = matches!(code, Some(408 | 429 | 500..=599))
        || reply["error"]["code"] == "HTTP 200"
        || reply["status"] == "refused" && no_node(&reply["error"]["code"])
        || reply["status"].as_str().is_none_or(str::is_empty);
    *uncertain |= again && reached && !limited;
    again
}

fn seconds_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Pause only between complete passes. Never start another attempt past expiry.
fn next_node(
    tried: usize,
    count: usize,
    expires: u64,
    now: u64,
    rounds: &mut u64,
) -> Option<Duration> {
    let remaining = expires.checked_sub(now)?;
    if remaining == 0 {
        return None;
    }
    if !(tried + 1).is_multiple_of(count) {
        return Some(Duration::ZERO);
    }
    *rounds += 1;
    Some(Duration::from_secs(remaining.min(*rounds)))
}

/// Submit the same signed bytes through the SDK on each node. The module's
/// connector marks a request only after the authenticated handshake.
pub fn submit_to_nodes(
    nodes: &[String],
    message: &[u8],
    hash: [u8; 32],
    expire_at: u32,
    any_reached: Option<Arc<AtomicBool>>,
    connect: impl FnMut(
        &str,
        std::time::Instant,
        Arc<AtomicBool>,
    ) -> io::Result<Box<dyn avm_network_client::Connection>>,
) -> Result<Value, String> {
    submit_observed(
        nodes,
        SignedSubmission {
            message,
            hash,
            expire_at,
        },
        any_reached,
        connect,
        |_| {},
        || false,
        None,
    )
}

/// W1: a signed `wallet.send` that no event shows yet.
#[derive(Clone)]
struct OpenSend {
    wallet: [u8; 64],
    nonce: u64,
    arguments: Vec<u8>,
    /// A node took it into a block before its end.
    arrived: bool,
    /// The newest state of the Wallet that was read before it went out.
    before: Option<WalletSeen>,
}

/// What the Wallet reads of its own state when it decides about a `send` (W1, W4, W6).
#[derive(Clone, Debug, PartialEq, Eq)]
struct WalletFacts {
    key: [u8; 32],
    authority: tee_market_api::wallet_account::Authority,
    registration: Option<tee_market_api::Registration>,
    module: Option<tee_market_api::ModuleRegistration>,
    pending_deployment: Option<tee_market_api::PendingDeployment>,
}

/// One read state of a Wallet.
#[derive(Clone)]
struct WalletSeen {
    facts: WalletFacts,
    /// The last number that it executed.
    nonce: u64,
    shell: u128,
    time_ms: u64,
}

impl WalletSeen {
    fn new(data: &[u8], shell: u128, time_ms: u64) -> Option<Self> {
        use tee_market_api::{wallet_account::WalletAccount, Decode as _};
        let account = WalletAccount::from_bytes(data).ok()?;
        let wallet = account.wallet();
        Some(Self {
            facts: WalletFacts {
                key: wallet.key,
                authority: account.authority(),
                registration: wallet.registration,
                module: wallet.module,
                pending_deployment: wallet.pending_deployment,
            },
            nonce: wallet.nonce,
            shell,
            time_ms,
        })
    }

    /// Whether a send that it refused since `before` can only meet the same refusal: its facts are the
    /// same, and what the refusal cost has not come back.
    fn same_refusal(&self, before: &Self) -> bool {
        self.facts == before.facts && self.shell < before.shell
    }
}

/// W1, P19: the external sends of this program. A Wallet that refuses a send keeps the whole reserve and
/// gives no event, so the same content is not paid again while the Wallet's facts are the same and no money
/// came: each repetition is paid by what came since the one before.
#[derive(Clone, Default)]
pub struct Sends(Arc<Mutex<OpenSends>>);

#[derive(Default)]
struct OpenSends {
    /// By the hash of the message.
    open: BTreeMap<[u8; 32], OpenSend>,
    /// The state before each refused send, with the time of the state that showed the refusal.
    refused: BTreeMap<([u8; 64], Vec<u8>), WalletSeen>,
    /// The newest state read of each Wallet.
    seen: BTreeMap<[u8; 64], WalletSeen>,
}

/// P19: the reason of a send that is not paid again.
pub const WALLET_REFUSED: &str = "the wallet itself refused this call";

impl Sends {
    /// Before the message goes out.
    pub fn opened(&self, hash: [u8; 32], (wallet, nonce): ([u8; 64], u64), arguments: &[u8]) {
        let mut sends = self.0.lock().unwrap();
        let send = OpenSend {
            wallet,
            nonce,
            arguments: arguments.to_vec(),
            arrived: false,
            before: sends.seen.get(&wallet).cloned(),
        };
        sends.open.insert(hash, send);
    }

    /// A read state of `wallet`; a Block Manager that is behind changes nothing.
    fn saw(&self, wallet: &[u8; 64], seen: Option<WalletSeen>) {
        let Some(seen) = seen else { return };
        let mut sends = self.0.lock().unwrap();
        let last = sends.seen.get(wallet);
        if last.is_none_or(|last| last.time_ms <= seen.time_ms) {
            sends.seen.insert(*wallet, seen);
        }
    }

    /// The answer of a node about the message.
    pub fn answered(&self, hash: &[u8; 32], outcome: &Value) {
        if outcome["status"] == "consumed" {
            if let Some(send) = self.0.lock().unwrap().open.get_mut(hash) {
                send.arrived = true;
            }
        }
    }

    /// An event of the message.
    fn ran(&self, hash: &[u8; 32]) {
        self.0.lock().unwrap().open.remove(hash);
    }

    /// This open send and the hash of its message.
    fn open(&self, wallet: &[u8; 64], nonce: u64) -> Option<([u8; 32], OpenSend)> {
        let sends = self.0.lock().unwrap();
        let mut open = sends.open.iter();
        let of = |send: &OpenSend| send.wallet == *wallet && send.nonce == nonce;
        let (hash, send) = open.find(|(_, send)| of(send))?;
        Some((*hash, send.clone()))
    }
}

/// The last number that the Wallet executed, the time of its state in seconds and whether it is a stable Wallet.
fn progress(account: &NativeAccount) -> Result<(u64, u64, bool), String> {
    use tee_market_api::{wallet_account::WalletAccount, Decode as _};
    let decoded = WalletAccount::from_bytes(&account.data).map_err(|_| "invalid Wallet state")?;
    let stable = matches!(decoded, WalletAccount::MultisigWallet(..));
    Ok((decoded.wallet().nonce, account.time_ms / 1000, stable))
}

/// The signed wallet bytes, their authenticated identifier and expiry travel together.
pub struct SignedSubmission<'a> {
    pub message: &'a [u8],
    pub hash: [u8; 32],
    pub expire_at: u32,
}

/// Release the business reader before repeating a queued message.
/// A subsequent refusal of any one copy cannot authorize a different signature.
pub fn submit_observed(
    nodes: &[String],
    signed: SignedSubmission<'_>,
    any_reached: Option<Arc<AtomicBool>>,
    mut connect: impl FnMut(
        &str,
        std::time::Instant,
        Arc<AtomicBool>,
    ) -> io::Result<Box<dyn avm_network_client::Connection>>,
    mut observe: impl FnMut(Value),
    included: impl Fn() -> bool,
    mut first: Option<Value>,
) -> Result<Value, String> {
    let SignedSubmission {
        message,
        hash,
        expire_at,
    } = signed;
    let mut queued: Option<String> = None;
    let submit = |endpoint: &str| {
        if included() {
            return None;
        }
        let reached = Arc::new(AtomicBool::new(false));
        let mut through = |origin: &str, deadline| connect(origin, deadline, reached.clone());
        if let Some(origin) = &queued {
            let status =
                avm_network_client::message_status_through(&mut through, origin, None, hash)
                    .unwrap_or_default();
            if status["status"] == "consumed" {
                return Some((status, true));
            }
            if seconds_now() >= u64::from(expire_at) {
                return None;
            }
        }
        // The last SDK argument bounds its local polling only. Zero asks for
        // one status read. The signed expiry in message is never changed.
        let mut origin = endpoint.to_owned();
        loop {
            if included() {
                return None;
            }
            let mut reply = first.take().unwrap_or_else(|| {
                avm_network_client::submit_external_through(
                    &mut through,
                    &origin,
                    None,
                    None,
                    message,
                    hash,
                    0,
                )
                .unwrap_or_default()
            });
            if let Some(flag) = &any_reached {
                flag.fetch_or(reached.load(SeqCst), SeqCst);
            }
            // The SDK's automatic producer redirect shares its polling cutoff.
            let producer = reply["error"]["data"]["producers"][0].as_str();
            let redirect = matches!(
                reply["error"]["code"].as_str(),
                Some("WRONG_PRODUCER" | "NOT_BLOCK_PRODUCER" | "THREAD_MISMATCH")
            );
            if let (true, Some(host)) = (redirect, producer) {
                let scheme = origin.split_once("://").map_or("https", |v| v.0);
                let target = if host.contains("://") {
                    host.to_owned()
                } else {
                    format!("{scheme}://{host}")
                };
                if (scheme != "https" || target.starts_with("https://"))
                    && seconds_now() < u64::from(expire_at)
                {
                    origin = target;
                    std::thread::sleep(SDK_POLL);
                    if seconds_now() < u64::from(expire_at) {
                        continue;
                    }
                }
            }
            // Keep the SDK's status cadence while the first node verifies
            // the POST. A transient 404 is common during verification.
            if pending(&reply) && queued.is_none() {
                let start = std::time::Instant::now();
                while start.elapsed() < REPEAT_STEP && seconds_now() < u64::from(expire_at) {
                    let Some(at) = node(&reply) else {
                        break;
                    };
                    std::thread::sleep(SDK_POLL);
                    if included() {
                        return None;
                    }
                    if seconds_now() >= u64::from(expire_at) {
                        break;
                    }
                    let Ok(mut status) =
                        avm_network_client::message_status_through(&mut through, &at, None, hash)
                    else {
                        break;
                    };
                    for field in ["status", "http_status", "error"] {
                        reply[field] = status[field].take();
                    }
                    if !pending(&reply) {
                        break;
                    }
                }
            }
            if pending(&reply) && queued.is_none() {
                queued = node(&reply);
                // The original node can later reject its own copy even if
                // another node has already executed this hash. Retain the
                // hash for correlation without granting that node a veto.
                let mut identity = reply.clone();
                identity["url"] = Value::Null;
                observe(identity);
            }
            return Some((reply, reached.load(SeqCst)));
        }
    };
    deliver(
        nodes,
        expire_at.into(),
        submit,
        seconds_now,
        std::thread::sleep,
    )
}

// AVM SDK avm-network-client POLL_INTERVAL, also used for producer redirects.
const SDK_POLL: Duration = Duration::from_millis(500);
const REPEAT_STEP: Duration = Duration::from_secs(5);

fn pending(reply: &Value) -> bool {
    matches!(reply["status"].as_str(), Some("queued" | "not_final"))
        || reply["status"] == "failed" && matches!(reply["http_status"].as_u64(), Some(404 | 429))
}

/// Before acceptance, back off between passes. Once a node has taken the
/// message, space every subsequent copy by another five seconds.
fn deliver(
    nodes: &[String],
    expires: u64,
    mut submit: impl FnMut(&str) -> Option<(Value, bool)>,
    now: impl Fn() -> u64,
    mut pause: impl FnMut(Duration),
) -> Result<Value, String> {
    let mut uncertain = false;
    let mut rounds = 0;
    let mut repeats = 0;
    for (tried, node) in nodes.iter().cycle().enumerate() {
        // The caller starts the initial POST. Every rotation and
        // retransmission is bounded by the signed expiry.
        if tried > 0 && now() >= expires {
            break;
        }
        let sent_at = now();
        let Some((reply, reached)) = submit(node) else {
            break;
        };
        if reply["status"] == "consumed" {
            return Ok(reply);
        }
        if repeats == 0 && !pending(&reply) && !send_again(&reply, reached, &mut uncertain) {
            if uncertain {
                break;
            }
            return Ok(reply);
        }
        if pending(&reply) || repeats > 0 {
            repeats += 1;
            let due = sent_at.saturating_add(repeats * REPEAT_STEP.as_secs());
            if due >= expires {
                break;
            }
            pause(Duration::from_secs(due.saturating_sub(now())));
        } else if let Some(delay) = next_node(tried, nodes.len(), expires, now(), &mut rounds) {
            pause(delay);
        } else {
            break;
        }
    }
    Err("no native submission outcome".into())
}

/// Whether a GraphQL reply has data and no errors.
fn answers(reply: &Value) -> bool {
    reply["errors"].is_null() && reply["data"].is_object()
}

/// The variables of `EVENTS`.
fn event_variables(
    account: Option<&[u8; 64]>,
    name: Option<&str>,
    after: Option<&str>,
) -> Map<String, Value> {
    let half = |half: &[u8]| Value::from(hex::encode(half));
    Map::from_iter([
        ("dapp".into(), account.map(|a| half(&a[..32])).into()),
        ("account".into(), account.map(|a| half(&a[32..])).into()),
        ("name".into(), name.into()),
        ("after".into(), after.into()),
    ])
}

/// `EVENTS` for `count` accounts in one request: the fields `q0`, `q1`, ... with their variables.
fn joined_events(count: usize) -> String {
    let (parameters, field) = EVENTS
        .strip_prefix("query(")
        .and_then(|query| query.strip_suffix(" } }"))
        .and_then(|query| query.split_once(") { blockchain { "))
        .expect("the events query");
    let of = |text: &str, at: usize| {
        ["dapp", "account", "name", "after"]
            .iter()
            .fold(text.to_owned(), |text, name| {
                text.replace(&format!("${name}"), &format!("${name}{at}"))
            })
    };
    let parameters: Vec<_> = (0..count).map(|at| of(parameters, at)).collect();
    let fields: Vec<_> = (0..count)
        .map(|at| format!("q{at}: {}", of(field, at)))
        .collect();
    format!(
        "query({}) {{ blockchain {{ {} }} }}",
        parameters.join(", "),
        fields.join(" ")
    )
}

/// The `chain_order` of a row, empty for one that is no event.
fn order_of(row: &Value) -> String {
    row["chain_order"].as_str().unwrap_or_default().to_owned()
}

/// The event of an `avm_events` row.
fn served(row: Value) -> Result<avm_events::Event, String> {
    serde_json::from_value(row).map_err(|_| "invalid event row".into())
}

/// M 3.1: the pace of the event view while no message of the program waits for its effect.
pub const IDLE_VIEW: Duration = Duration::from_secs(5);

/// M 3.1: a send can shorten the idle wait already in progress.
pub struct EventPace(tokio::sync::watch::Sender<bool>);

impl Default for EventPace {
    fn default() -> Self {
        Self(tokio::sync::watch::channel(false).0)
    }
}

impl EventPace {
    pub fn waiting(&self, waiting: bool) {
        self.0.send_replace(waiting);
    }

    pub async fn wait(&self, last: Instant, block: Duration) {
        let mut waiting = self.0.subscribe();
        tokio::select! {
            _ = tokio::time::sleep_until(last + IDLE_VIEW) => return,
            _ = waiting.wait_for(|pending| *pending) => {}
        }
        tokio::time::sleep_until(last + block).await;
    }
}

/// The chain link of one wallet: the queries of its event view and the AVM SDK that sends its
/// messages.
pub struct NetworkChain {
    settings: Settings,
    /// The messages are signed and sent in this process (`client`).
    in_process: bool,
    /// The index of the node that answered last. The next message goes there first.
    node: AtomicUsize,
    /// W1: operator calls (including customer Sandbox payments) may share a millisecond.
    operator_nonce: AsyncMutex<u64>,
    managers: Vec<Manager>,
    /// The index of the Block Manager that the reads go to.
    manager: AtomicUsize,
    /// The greatest `chain_order` read. The network gives a block and an event the same one at
    /// every Block Manager, so a cursor is valid at each. Another one takes over the reads only
    /// once it has this block, so no read goes back in time.
    seen: Mutex<String>,
    /// The `chain_order` at which the market begins, once a page needs it.
    begin: OnceLock<String>,
    /// Of each query of events the cursor after its last page, and the newest block before that
    /// page: the blocks between them have no event of the query, so a gap there hides nothing.
    whole: Mutex<Whole>,
    /// Whether the last read of the event view lacks events.
    incomplete: AtomicBool,
    /// Signed messages still eligible for resubmission by a sender thread.
    repeating: Arc<Mutex<BTreeSet<[u8; 32]>>>,
    sends: Sends,
    /// The last missing boundary in a read that another manager can still complete.
    missing: Mutex<Option<String>>,
    /// The furthest common gap in an external reader's current snapshot.
    lost_end: Mutex<Option<String>>,
    looks: Mutex<Looks>,
    /// K1: the wallet's address, set before the program signs.
    wallet: OnceLock<[u8; 64]>,
    /// The books, which the view follows from the Wallet address on (B5);
    /// a `config` adds the books of its models (P7).
    books: Mutex<Vec<[u8; 64]>>,
    /// The start of the last read of the event view and whether it was applied; one read at a time.
    reads: AsyncMutex<Option<(Instant, bool)>>,
    pace: EventPace,
    /// P10: when the last read of the event view got its newest block.
    newest_read: Mutex<Option<Instant>>,
    queries: Mutex<Vec<Query>>,
    /// C11: finalized Buyer observations retained before the shared cursors advance.
    spending_events: Mutex<BTreeMap<[u8; 64], Spending>>,
    /// P3, P17: the books of the wallet's offers and deals are followed.
    discovered: AtomicBool,
    /// X11.1: discovery events whose S1 was not yet available.
    unopened: Mutex<Vec<Event>>,
    program_view: bool,
    /// The readers outside of the event view take only the whole history.
    whole_only: bool,
    /// By the Block Manager and the read: requests that a read past a gap left without an answer.
    late: Mutex<BTreeMap<(usize, String), Asked>>,
    wallet_tail: OnceLock<Option<String>>,
    /// G8: the release of the seller's Sandbox service, whose balance the seller program keeps.
    service: Option<NetworkRelease>,
    seller_events: OnceLock<SellerEvents>,
    /// Why the last read of the buyer's event view failed; none after one that succeeded.
    view_error: Mutex<Option<String>>,
    /// The accounts whose history was checked, with the error of one whose first events no Block
    /// Manager has. The view leaves such a Book out.
    unserved: Mutex<BTreeMap<[u8; 64], Option<String>>>,
    /// Why the last `send` had no effect.
    send_error: Mutex<Option<String>>,
    /// K4: `Settings::verifiers` by the packages of their codes, and the asked packages that none of
    /// them has.
    verifiers: BTreeMap<[u8; 32], Arc<[u8]>>,
    codes: code::Codes,
    missing_verifiers: Mutex<BTreeSet<[u8; 32]>>,
}

struct SellerEvents {
    wallet: [u8; 64],
    sandbox: Option<(sandbox_records::NetworkRelease, [u8; 64])>,
    /// The cursor of verified Sandbox creation discovery. Only the event reader advances it.
    orders_after: Mutex<Option<String>>,
    /// P19: the finalized Service configuration sends whose outcome is not yet read, which a
    /// reconnecting Seller client reads again.
    retained: Mutex<Vec<Event>>,
    /// S2: the ids of Wallet sends recovered by a complete Wallet read, which a later
    /// incremental Wallet read skips.
    recovered: Mutex<BTreeSet<Vec<u8>>>,
    /// The ids of the Service configuration sends that the view has given.
    configures: Mutex<BTreeSet<Vec<u8>>>,
    /// A Seller client connected again since the last `next_events`.
    reconnected: AtomicBool,
}

impl SellerEvents {
    /// P19: applies `event` to the Service configuration `sends` without a known outcome. A send
    /// stays until the Wallet's `tee.call.failed` of its nonce or a Service `configured` with its
    /// configuration, which the send names by its digest. Equal sends take their outcomes in the
    /// order of their nonces, in which the Service gets them. False for a `configured` without its
    /// send, which the view then has not read yet.
    fn settle(&self, sends: &mut Vec<Event>, event: &Event) -> bool {
        let Some((_, service)) = &self.sandbox else {
            return true;
        };
        let data = &event.data;
        if event.source == *service && event.name == sandbox::CONFIGURED {
            let Some(config) = configured(data) else {
                return true;
            };
            let sent = Some(sandbox::configure_sha256(&config));
            let sent = sends
                .iter()
                .position(|send| sandbox::configure_sent(&send.data) == sent);
            return sent.map(|at| sends.remove(at)).is_some();
        }
        if event.source == self.wallet && data["to"] == hex::encode(service) {
            match event.name.as_str() {
                "tee.wallet.sent" if sandbox::configure_sent(data).is_some() => {
                    sends.push(event.clone());
                    // One that was missing comes after a later one.
                    sends.sort_by_key(|sent| sent.data["nonce"].as_u64());
                }
                "tee.call.failed" if data["status"].is_u64() => {
                    sends.retain(|sent| sent.data["nonce"] != data["nonce"]);
                }
                _ => {}
            }
        }
        true
    }
}

/// §1: the configuration of a Service `configured` event.
pub fn configured(data: &Value) -> Option<sandbox_records::SandboxConfigure> {
    use sandbox_records::Record as _;
    let profile = hex::decode(data["profile"].as_str()?).ok()?;
    Some(sandbox_records::SandboxConfigure {
        enabled: match data["enabled"].as_u64()? {
            0 => false,
            1 => true,
            _ => return None,
        },
        profile: sandbox_records::Profile::from_canonical(&profile).ok()?,
        min_price_per_second: data["min_price_per_second"].as_str()?.parse().ok()?,
        slots: data["slots"].as_u64()?,
    })
}

/// M 3.1: pages read but not yet applied. Only the end of the last valid
/// page advances this cursor. The account's applied cursor stays in Query.
#[derive(Clone, Default)]
struct Unfinished {
    /// M 3.1: keep the sampled tail and each named cursor until the suffix takes over.
    tail: Option<u64>,
    named: BTreeMap<&'static str, Unfinished>,
    /// The main rows are complete. Any outstanding companion reads are in `named`.
    complete: bool,
    /// A named Book prefix and the inclusive time of its unfinished suffix.
    prefix: Option<(u64, Vec<Value>)>,
    rows: Vec<Value>,
    after: Option<String>,
    gaps: Vec<Gap>,
    lost: Vec<Gap>,
}

/// One query of the event view: the events of one contract, after the last row read.
#[derive(Clone)]
struct Query {
    account: [u8; 64],
    /// A book, whose B5 deployments name its deals.
    book: bool,
    /// The only event that is read, every one without it.
    name: Option<&'static str>,
    after: Option<String>,
    unfinished: Unfinished,
    /// The cursor after the last row read, and what is missing before it; `after` is before that.
    read_to: Option<String>,
    gaps: Vec<Gap>,
    /// What every Block Manager lacked at the first read of a client.
    lost: Vec<Gap>,
    /// The time from which on the results of a Book were read.
    results_from: u64,
    canonical_book: bool,
    sandbox_order: Option<Arc<sandbox::VerifiedOrder>>,
    /// Extended deployments whose account opening could not be read.
    pending_extended: Vec<Value>,
    /// The deals of a book that ended while it has `pending_extended`.
    ends: BTreeSet<[u8; 64]>,
    /// B5, B12, D4: the book told the end of this deal, or this Sandbox order its close, so the
    /// next read is the last one.
    ended: bool,
    /// No rule needs a later event of this account; only its cursor is kept.
    over: bool,
    /// Of a buyer's registration query: the offers of the seller, by book and provider, with their
    /// `signed_at` and `expires_at`, and its open deals with this buyer, by stream.
    needs: BTreeMap<([u8; 64], String), (Option<u64>, u64)>,
}

impl Query {
    fn new(account: [u8; 64], book: bool) -> Self {
        Self {
            account,
            book,
            name: None,
            after: None,
            unfinished: Unfinished::default(),
            read_to: None,
            gaps: Vec::new(),
            lost: Vec::new(),
            results_from: 0,
            canonical_book: false,
            sandbox_order: None,
            pending_extended: Vec::new(),
            ends: BTreeSet::new(),
            ended: false,
            over: false,
            needs: BTreeMap::new(),
        }
    }

    /// Whether the event at `order` was read before.
    fn has_read(&self, order: &String) -> bool {
        let missing = |(from, to): &Gap| from < order && order < to;
        self.read_to.as_ref() >= Some(order) && !self.gaps.iter().any(missing)
    }

    /// C1, C2: the registrations of `seller`, needed for its offer or deal `of` until `until`.
    fn registration(
        seller: [u8; 64],
        of: ([u8; 64], String),
        signed_at: Option<u64>,
        until: u64,
    ) -> Self {
        Self {
            name: Some("tee.registration_v2"),
            needs: BTreeMap::from([(of, (signed_at, until))]),
            ..Self::new(seller, false)
        }
    }
}

/// B3, C1: the seller wallet, the provider and the signing time of an offer event.
fn offer_of(event: &Event) -> Option<([u8; 64], String, Option<u64>)> {
    let seller = decode_hex(event.data["seller_wallet"].as_str()?).ok()?;
    let provider = event.data["provider"].as_str().unwrap_or_default();
    Some((seller, provider.into(), event.data["signed_at"].as_u64()))
}

fn promote_book_query(queries: &mut [Query], book: [u8; 64]) -> bool {
    let Some(query) = queries.iter_mut().find(|query| query.account == book) else {
        return false;
    };
    if !query.book {
        query.book = true;
        query.after = None;
        query.unfinished = Unfinished::default();
    }
    true
}

const NEWEST_BLOCK: &str = "{ blockchain { blocks(last: 1) { edges { node { \
    chain_order height seq_no gen_utime } } } } }";
/// The events a page of 1,000 rows at a time; without `first` the Block Manager gives 50.
const EVENTS: &str = "query($dapp: String, $account: String, $name: String, $after: String) { \
    blockchain { avm_events(src_dapp_id: $dapp, src_account: $account, event_name: $name, \
    first: 1000, after: $after) { edges { node { chain_order block_id src_dapp_id src_account \
    tx_hash lt time seq kind event_class event_name topics fields { name type value } } } \
    pageInfo { endCursor hasNextPage } gaps { after_chain_order before_chain_order } } } }";
const FIRST_EVENT: &str =
    "query($dapp: String, $account: String) { blockchain { avm_events(src_dapp_id: $dapp, \
    src_account: $account, first: 1) { edges { node { chain_order event_name } } } } }";

/// The last event that is served of an account.
const LAST_EVENT: &str = "query($dapp: String, $account: String) { blockchain { \
    avm_events(src_dapp_id: $dapp, src_account: $account, last: 1) { \
    edges { node { time } } } } }";
/// 3.1: the events of a Book other than `tee.request.closed`, the only one of every request.
const BOOK_EVENTS: [&str; 11] = [
    dc::ACCOUNT_INIT,
    "tee.book.created",
    "tee.offer.stored",
    "tee.offer.protected",
    "tee.offer.deleted",
    "tee.stream.deployed",
    "tee.stream.extended",
    "tee.stream.rates",
    "tee.stream.failed",
    "tee.stream.reclaimed",
    "tee.stream.ended",
];
pub fn parse_wallet(value: &str) -> Result<[u8; 64], String> {
    let mut address = [0; 64];
    let (dapp, account) = value
        .split_once(':')
        .or_else(|| value.split_at_checked(64))
        .ok_or("expected full Wallet address")?;
    hex::decode_to_slice(dapp, &mut address[..32]).map_err(|_| "invalid Wallet DApp")?;
    hex::decode_to_slice(account, &mut address[32..]).map_err(|_| "invalid Wallet account")?;
    Ok(address)
}

#[derive(Clone, Copy)]
pub struct WalletDescriptor {
    pub owner: [u8; 64],
    pub nonce: [u8; 32],
    pub migrate: bool,
}

impl WalletDescriptor {
    pub fn address(&self, shared: &tee_market_api::Shared) -> [u8; 64] {
        tee_market_api::wallet_account::multisig_wallet(
            shared,
            tee_market_api::Address(self.owner),
            &self.nonce,
            self.migrate,
        )
        .0
    }
    pub fn from_args(owner: &str, nonce: &str, mode: &str) -> Result<Self, String> {
        let mut bytes = [0; 32];
        hex::decode_to_slice(nonce, &mut bytes).map_err(|_| "expected 32-byte deployment nonce")?;
        let migrate = match mode {
            "fresh" => false,
            "migrate" => true,
            _ => return Err("expected fresh or migrate".into()),
        };
        Ok(Self {
            owner: parse_wallet(owner)?,
            nonce: bytes,
            migrate,
        })
    }

    pub fn install_call(&self, address: [u8; 64], public: [u8; 32]) -> Value {
        use tee_market_api::Encode as _;
        json!({"owner":crate::network::address(&self.owner),"destination":crate::network::address(&address),
        "method":"wallet.set_operational_key",
        "method_id":tee_market_api::wallet_account::SET_OPERATIONAL_KEY.to_string(),
        "body_hex":hex::encode(public.to_body()),"operational_key":hex::encode(public)})
    }

    fn deploy(
        &self,
        shared: &tee_market_api::Shared,
        code: &tee_market_api::StreamCode,
    ) -> Result<Vec<u8>, SendError> {
        tee_market_api::wallet_account::multisig_deploy_body(
            code,
            shared,
            tee_market_api::Address(self.owner),
            &self.nonce,
            self.migrate,
        )
        .ok_or_else(|| SendError::Refused("invalid Wallet owner or wallet code package".into()))
    }
}

impl NetworkChain {
    pub fn bind_wallet(&self, address: [u8; 64]) -> Result<(), String> {
        if let Err(other) = self.wallet.set(address) {
            if self.wallet.get() != Some(&other) {
                return Err("another wallet is already open".into());
            }
        } else {
            // The lock order of `follow_book`: the books, then the queries.
            let books = self.books.lock().unwrap_or_else(|e| e.into_inner());
            let mut queries = self.queries.lock().unwrap_or_else(|e| e.into_inner());
            for book in books.iter().rev() {
                if !promote_book_query(&mut queries, *book) {
                    queries.insert(0, Query::new(*book, true));
                }
            }
            queries.push(Query::new(address, false));
        }

        Ok(())
    }
    pub fn with_wallet(self, address: [u8; 64]) -> Self {
        self.bind_wallet(address).expect("one Wallet per client");
        self
    }
    pub fn configured_wallet(&self) -> Result<[u8; 64], String> {
        self.wallet
            .get()
            .copied()
            .ok_or_else(|| "missing Wallet address".into())
    }

    async fn wallet_state_at(
        &self,
        address: &[u8; 64],
    ) -> Result<
        (
            Box<tee_market_api::WalletState>,
            tee_market_api::wallet_account::MultisigAuthority,
        ),
        String,
    > {
        use tee_market_api::{wallet_account::WalletAccount, Decode as _};
        let native =
            native(self.account_boc(address).await?, address)?.ok_or("Wallet is not deployed")?;
        let seen = WalletSeen::new(&native.data, native.shell, native.time_ms);
        self.sends.saw(address, seen);
        let WalletAccount::MultisigWallet(state, auth) =
            WalletAccount::from_bytes(&native.data).map_err(|_| "invalid Wallet state")?
        else {
            return Err("expected account-owned Wallet".into());
        };
        if Some(state.shared) != self.market()
            || tee_market_api::k1::wallet(&state.shared, &state.key).0 != *address
        {
            return Err("Wallet address does not match the finalized state".into());
        }
        Ok((state, auth))
    }

    pub async fn operational_key(
        &self,
        address: &[u8; 64],
    ) -> Result<(Option<[u8; 32]>, u64), String> {
        let (_, auth) = self.wallet_state_at(address).await?;
        Ok((
            (auth.operational_key != [0; 32]).then_some(auth.operational_key),
            auth.key_generation,
        ))
    }
    pub async fn wallet_id(&self) -> Result<[u8; 32], String> {
        Ok(self
            .wallet_state_at(&self.configured_wallet()?)
            .await?
            .0
            .key)
    }

    pub async fn check_signer(&self, wallet: &[u8]) -> Result<u64, String> {
        let public = wallet_public(wallet)?;
        let (current, generation) = self.operational_key(&self.configured_wallet()?).await?;
        if current != Some(public) {
            return Err("Wallet operational key cleared or replaced. Signing paused.".into());
        }
        Ok(generation)
    }

    async fn authorized_address(&self, wallet: &[u8]) -> Result<[u8; 64], String> {
        self.check_signer(wallet).await?;
        self.configured_wallet()
    }

    /// W7: what the state of the Boosts account says about new work. The outer error is a read
    /// without an answer, which says nothing.
    pub async fn read_working_balance(&self) -> Result<Result<Option<String>, String>, String> {
        let account = self.configured_wallet().ok();
        let account = account.and_then(|wallet| boosts_account(self.market(), &wallet));
        let Some(account) = account else {
            return Ok(Err("missing Boosts address".into()));
        };
        let Some(native) = self.native_account(account).await? else {
            return Ok(Err("Boosts not initialized".into()));
        };
        let Ok(boosts) = crate::mining::Boosts::read(&native.data) else {
            return Ok(Err("invalid Boosts state".into()));
        };
        let Some((balance, rent)) = self.contract_funds(&account).await? else {
            return Ok(Err("missing Boosts rent".into()));
        };
        Ok(boosts.working_balance(balance.min(native.shell), rent.due))
    }
}

impl NetworkChain {
    /// The link follows configured accounts and, from address binding, the Wallet, Books and
    /// the deals whose terms name the wallet as their seller or buyer wallet once it reads them.
    pub fn new(
        settings: Settings,
        books: &[[u8; 64]],
        accounts: &[[u8; 64]],
    ) -> Result<Self, String> {
        if settings.nodes.is_empty()
            || settings.nodes.iter().any(|url| url.trim().is_empty())
            || settings.block_managers.is_empty()
            || !settings
                .block_managers
                .iter()
                .all(|origin| origin.starts_with("https://"))
        {
            return Err("invalid network settings".into());
        }
        let queries = accounts
            .iter()
            .map(|account| Query::new(*account, false))
            .collect();
        let managers = settings.block_managers.iter().map(|origin| {
            let line = Line::of(origin, &settings.roots)?;
            Ok(Manager {
                origin: origin.clone(),
                client: line.client.clone(),
                line,
                newest: Mutex::default(),
            })
        });
        let managers = managers.collect::<Result<_, String>>()?;
        let verifiers = settings.verifiers.iter();
        let verifiers =
            verifiers.map(|wasm| (dc::package(blake3::hash(wasm).as_bytes()), wasm.clone()));
        Ok(Self {
            verifiers: verifiers.collect(),
            codes: Default::default(),
            missing_verifiers: Mutex::default(),
            in_process: false,
            settings,
            node: AtomicUsize::new(0),
            operator_nonce: Default::default(),
            managers,
            manager: AtomicUsize::new(0),
            seen: Mutex::default(),
            begin: OnceLock::new(),
            incomplete: AtomicBool::new(false),
            repeating: Arc::default(),
            sends: Sends::default(),
            missing: Mutex::default(),
            lost_end: Mutex::default(),
            whole: Mutex::default(),
            looks: Mutex::default(),
            wallet: OnceLock::new(),
            books: Mutex::new(books.to_vec()),
            reads: AsyncMutex::new(None),
            pace: EventPace::default(),
            newest_read: Mutex::default(),
            queries: Mutex::new(queries),
            spending_events: Mutex::default(),
            discovered: AtomicBool::new(false),
            unopened: Mutex::default(),
            program_view: false,
            whole_only: false,
            late: Mutex::default(),
            wallet_tail: OnceLock::new(),
            service: None,
            seller_events: OnceLock::new(),
            view_error: Mutex::default(),
            unserved: Mutex::default(),
            send_error: Mutex::default(),
        })
    }

    /// P1, P3: read the seller program view, restricted to this Wallet's offers.
    pub fn seller_program(mut self) -> Self {
        self.program_view = true;
        self.whole_history()
    }

    /// 3.1, GOSH Sandbox S3: what is missing fails a read, of a program that decides an authority
    /// from the whole history.
    pub fn whole_history(mut self) -> Self {
        self.whole_only = true;
        self
    }

    /// G8: the seller program also keeps the balance of its service of `release`.
    pub fn with_service(mut self, release: Option<NetworkRelease>) -> Self {
        self.service = release;
        self
    }

    /// X6, P19: the AVM network id that the SDK signs every message for: the configured one
    /// (`--network-id`), or else the default id of the AVM config.
    pub fn network_id(&self) -> [u8; 32] {
        let default = || {
            avm_config::network_execution_config([0; 32])
                .system
                .network_id
        };
        self.settings.network_id.unwrap_or_else(default)
    }

    /// K4, T §15: the exact public verifier executable of this package, from the network
    /// (`read_verifiers`), else from the approved release.
    /// Without it X6 refuses each offer whose seller that verifier registered, so the reason is
    /// printed once and `verifier_error` keeps it.
    pub fn verifier_code(&self, package: &[u8; 32]) -> Option<Arc<[u8]>> {
        let (read, reading) = self.code_read(package);
        let code = read.or_else(|| self.verifiers.get(package).cloned());
        if code.is_some() {
            self.missing_verifiers.lock().unwrap().remove(package);
        } else if !reading && self.missing_verifiers.lock().unwrap().insert(*package) {
            eprintln!("{}", self.verifier_error().unwrap_or_default());
        }
        code
    }

    /// The packages of the selected verifier codes that `verifier_code` did not find; none without one.
    pub fn verifier_error(&self) -> Option<String> {
        let missing = self.missing_verifiers.lock().unwrap();
        let packages: Vec<_> = missing.iter().map(hex::encode).collect();
        (!packages.is_empty()).then(|| {
            format!(
                "protected offers are refused: neither the network nor a verifier.wasm or \
                 nitro-verifier*.wasm of the network directory gives the selected code of the \
                 package {}",
                packages.join(", ")
            )
        })
    }

    /// `new` for a program outside a TEE, on any system: it signs its messages in this process
    /// with the AVM SDK's message codec and sends them with the SDK's network client. No SDK
    /// command runs, so the key reaches no file and no other process.
    pub fn client(
        settings: Settings,
        books: &[[u8; 64]],
        accounts: &[[u8; 64]],
    ) -> Result<Self, String> {
        let mut chain = Self::new(settings, books, accounts)?;
        chain.in_process = true;
        Ok(chain)
    }

    /// K1: the K3 contract of the GOSH DApp and the packages for which this link is configured.
    pub fn code_store(&self) -> [u8; 64] {
        k1::code_store(&self.settings.packages, &self.settings.gosh)
    }

    /// C11: the view also follows `account` from its first row.
    pub fn follow(&self, account: [u8; 64]) {
        let mut queries = self.queries.lock().unwrap_or_else(|e| e.into_inner());
        if !queries.iter().any(|query| query.account == account) {
            queries.push(Query::new(account, false));
        }
    }

    /// W1: the wallet's `send` with these arguments, the bytes that the wallet's ACAB encodes,
    /// as an external message with this ingress nonce to the bound Wallet,
    /// signed with that key by the AVM SDK, which sends it to the node and follows the node to
    /// the producer. The node that took the last send gets it first, because it needs no redirect
    /// while it is the producer. Only the node's refusal is a refusal; any other result keeps the
    /// call in flight for the finalized event view (P19).
    pub async fn send(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        arguments: &[u8],
    ) -> Result<(), SendError> {
        self.send_tracked(wallet, nonce_ms, arguments, |_| {}).await
    }

    /// W1: register the exact signed identity and release the caller's numbering
    /// guard at native client handoff, before waiting for a node's answer.
    pub async fn send_tracked(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        arguments: &[u8],
        handed: impl FnOnce([u8; 32]) + Send,
    ) -> Result<(), SendError> {
        let sent = self.send_message(wallet, nonce_ms, arguments, handed).await;
        *self.send_error.lock().unwrap() = match &sent {
            Err(SendError::Refused(reason)) => Some(reason.clone()),
            _ => None,
        };
        sent
    }

    async fn send_message(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        arguments: &[u8],
        handed: impl FnOnce([u8; 32]) + Send,
    ) -> Result<(), SendError> {
        let seed = seed(wallet).map_err(SendError::Refused)?;
        let settings = &self.settings;
        let signer = SigningKey::from_bytes(&seed);
        let to = self
            .authorized_address(wallet)
            .await
            .map_err(SendError::Refused)?;
        // P19: the message is created in the second of its nonce and expires at the SDK's
        // default, 300 s later.
        let created = nonce_ms / 1000;
        let created_at = u32::try_from(created).unwrap_or(u32::MAX);
        // The encoding of the wallet's ACAB: the length of the arguments before them.
        let length = u32::try_from(arguments.len()).unwrap_or(u32::MAX);
        let body = [&length.to_le_bytes(), arguments].concat();
        let call = Ingress {
            deploy: false,
            method: crate::method_id("wallet.send"),
            nonce: nonce_ms,
        };
        // The paid message would give the same refusal.
        if self
            .wallet_refused(&to, arguments)
            .await
            .map_err(SendError::Refused)?
        {
            return Err(SendError::Refused(WALLET_REFUSED.into()));
        }
        let fuel = tee_market_api::wallet_send_fuel(arguments);
        let reply = if self.in_process {
            None
        } else {
            let command = |node: &str| {
                let mut command = self.sdk("network-call", node);
                command
                    .arg("--address")
                    .arg(address(&to))
                    .arg("--acab")
                    .arg(&settings.wallet_acab)
                    .arg("--method")
                    .arg("wallet.send")
                    .arg("--args-json")
                    .arg(json!(format!("0x{}", hex::encode(arguments))).to_string())
                    .arg("--fuel-fee-shells")
                    .arg(fuel.to_string())
                    .arg("--nonce")
                    .arg(nonce_ms.to_string())
                    .arg("--created-at")
                    .arg(created.to_string());
                command
            };
            let expires = created + crate::state::EXTERNAL_EXPIRE_S;
            let output = self.call_sdk(command, &seed, expires).await?.stdout;
            let mut answer: Value = serde_json::from_slice(&output).unwrap_or_default();
            if !pending(&answer["outcome"]) || seconds_now() >= expires {
                let hash = answer["outcome"]["message_hash"].as_str();
                if let Some(hash) = hash.and_then(|hash| decode_hex::<32>(hash).ok()) {
                    self.sends.opened(hash, (to, nonce_ms), arguments);
                    self.sends.answered(&hash, &answer["outcome"]);
                }
                return Err(send_error(&output));
            }
            Some(answer["outcome"].take())
        };
        let outcome = self
            .submit_after(&signer, &to, call, created_at, &body, (reply, handed))
            .await?;
        // A consumed message may have failed in the wallet or been in a
        // discarded block. The matching wallet or target event can confirm it.
        Err(send_error(&outcome))
    }

    /// One command of the AVM SDK's network client, to the node at which it starts.
    fn sdk(&self, name: &str, node: &str) -> Command {
        let settings = &self.settings;
        let mut command = Command::new(&settings.sdk);
        command
            .arg(name)
            .arg("--endpoint")
            .arg(node)
            .arg("--wasmtime-profile")
            .arg(&settings.wasmtime_profile);
        if let Some(id) = settings.network_id {
            command.arg("--network-id").arg(hex::encode(id));
        }
        command
    }

    /// Keep all signed inputs fixed across SDK invocations.
    async fn call_sdk(
        &self,
        command: impl Fn(&str) -> Command,
        seed: &[u8; 32],
        expires: u64,
    ) -> Result<Output, SendError> {
        let mut uncertain = false;
        let nodes = &self.settings.nodes;
        let first = self.node.load(SeqCst);
        let mut rounds = 0;
        for tried in 0.. {
            let index = (first + tried) % nodes.len();
            let output = sdk_key_file::start(command(&nodes[index]), seed, &self.settings.key_dir)
                .map_err(|error| {
                    if uncertain {
                        SendError::unknown()
                    } else {
                        SendError::Refused(format!("the AVM SDK did not start: {error}"))
                    }
                })?
                .await
                .map_err(|_| SendError::unknown())?;
            let reply: Value = serde_json::from_slice(&output.stdout).unwrap_or_default();
            let outcome = &reply["outcome"];
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            // Only transport failures can be retried. A local SDK argument
            // error is not an outage. A cut result has no complete JSON.
            if outcome.is_null()
                && !diagnostic.is_empty()
                && !diagnostic.contains("POST ")
                && !diagnostic.contains("GET ")
            {
                return Err(SendError::unknown());
            }
            // DNS, a rejected TCP connection and authentication failures occur
            // before a POST. EOF and a write/read error alone prove nothing.
            let connected = !diagnostic.contains("POST ")
                || ![
                    "Connection refused",
                    "failed to lookup address",
                    "Name or service not known",
                    "Network is unreachable",
                    "invalid peer certificate",
                    "TLS handshake failed",
                ]
                .iter()
                .any(|reason| diagnostic.contains(reason));
            if !send_again(outcome, connected, &mut uncertain) {
                self.node.store(index, SeqCst);
                if uncertain && outcome["status"] != "consumed" {
                    return Err(SendError::unknown());
                }
                return Ok(output);
            }
            let Some(delay) = next_node(tried, nodes.len(), expires, seconds_now(), &mut rounds)
            else {
                break;
            };
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if seconds_now() >= expires {
                break;
            }
        }
        Err(SendError::unknown())
    }

    /// The status and the JSON of one request to a Block Manager, null without a success. An
    /// answer decides something only with a success and JSON for which `known` holds, or as the
    /// Block Manager's own word that an account is not there. Without one (another HTTP status, a
    /// broken connection, a cut body, GraphQL errors) the same request goes to the next Block
    /// Manager, and after all of them again after a block production time, so the read that it
    /// belongs to keeps its other answers. The first usable answer counts, also of a request that
    /// was sent before the last one; the next reads begin where it came from. Of a page of events,
    /// read after its cursor in `variables`, only the part before a gap counts.
    ///
    /// Once each was asked and none gave more, one rule holds for both: a page goes past its gap
    /// and names what is `missing`, unless every Block Manager has a gap there, and an answer that
    /// is of no use goes to the caller. A Block Manager that is not there was asked; when none
    /// answers, all are asked on. Any other one is waited for however late it answers, but the rows
    /// in hand go to the caller meanwhile, unless it needs the `whole` read: the request goes on,
    /// and the next same read takes its answer.
    async fn answered(
        &self,
        request: impl Fn(&Manager) -> reqwest::RequestBuilder,
        (query, variables): (&str, &Value),
        known: impl Fn(&Value) -> bool,
        wait: Wait,
    ) -> Result<(reqwest::StatusCode, Value), String> {
        use reqwest::StatusCode;
        let first = self.manager.load(SeqCst);
        let (mut at, mut told, mut tried) = (first, false, 0);
        let read = format!("{query}{variables}");
        let new = |manager: &Manager| Asked {
            due: true,
            sent: Instant::now(),
            pause: self.block_production(),
            newest: manager.newest.lock().unwrap().clone(),
            lacks: false,
            late: false,
            gone: false,
            last: None,
            open: FuturesUnordered::new(),
        };
        let mut asks: Vec<_> = self.managers.iter().map(new).collect();
        for (from, ask) in asks.iter_mut().enumerate() {
            let late = self.late.lock().unwrap().remove(&(from, read.clone()));
            // An authority is decided from what the Block Manager has now.
            if let Some(late) = late.filter(|_| wait != Wait::Whole) {
                *ask = late;
                if ask.sent.elapsed() >= ask.pause {
                    (ask.due, ask.pause, ask.late) = (true, ask.pause * 2, false);
                }
            }
        }
        if asks[first].late {
            at = self.next_manager(first);
        }
        let mut pages = Map::new();
        let mut gaps: BTreeMap<String, BTreeMap<_, _>> = BTreeMap::new();
        // The state of an account, but for `late_state`, has no variables: a payment since then
        // would not be in a late one and would be made again.
        let keep_open = |asks: Vec<Asked>| {
            if variables.is_null() {
                return;
            }
            for (from, mut ask) in asks.into_iter().enumerate() {
                if !ask.lacks && ask.last.is_none() && !ask.open.is_empty() {
                    ask.go_on();
                    self.late.lock().unwrap().insert((from, read.clone()), ask);
                }
            }
        };
        loop {
            let goes = |ask: &Asked| ask.late && wait == Wait::Goes;
            let refused = asks
                .iter()
                .all(|ask| ask.gone || ask.last.is_some() || goes(ask));
            let passed = |ask: &Asked| ask.done() || ask.late && wait != Wait::Whole;
            if !gaps.is_empty() && asks.iter().all(passed) {
                keep_open(asks);
                for (name, waiting) in std::mem::take(&mut gaps) {
                    let cursor = cursor(variables, &name);
                    let page = past_gap(waiting, cursor, self.managers.len());
                    pages.insert(name, page);
                }
                let reply = json!({"data": {"blockchain": pages}});
                return Ok((StatusCode::OK, reply));
            }
            if refused && gaps.is_empty() {
                if let Some(ask) = asks.iter_mut().find(|ask| ask.last.is_some()) {
                    ask.open.clear();
                    let answer = ask.last.take().unwrap();
                    keep_open(asks);
                    return answer.map_err(Into::into);
                }
            }
            let Some((from, answer)) = self.asked(&request, &mut at, &mut asks).await else {
                continue;
            };
            let mut unknown = None;
            asks[from].gone = false;
            match answer {
                // The network's front gives it, not the Block Manager, whose own error is JSON.
                Ok((status, body))
                    if (status.is_server_error() || status == StatusCode::REQUEST_TIMEOUT)
                        && serde_json::from_slice::<Map<_, _>>(&body).is_err() =>
                {
                    asks[from].gone = true;
                }
                Ok((status, body)) if status.is_success() => match serde_json::from_slice(&body) {
                    Ok(mut value) if known(&value) => {
                        let read = &mut value["data"]["blockchain"];
                        if read.is_object() {
                            let read = (from, asks[from].newest.as_str(), read.take());
                            self.keep(read, variables, &mut pages, &mut gaps).await;
                        }
                        if gaps.is_empty() {
                            if !pages.is_empty() {
                                value["data"]["blockchain"] = pages.into();
                            }
                            self.go_on_at(first, from);
                            return Ok((status, value));
                        }
                        asks[from].lacks = true;
                    }
                    Ok(_) => unknown = Some(Err(QUERY_FAILED)),
                    Err(_) => unknown = Some(Err("invalid Block Manager JSON")),
                },
                Ok((status, body)) => {
                    let reply: Value = serde_json::from_slice(&body).unwrap_or_default();
                    if reply["code"] == NO_ACCOUNT {
                        self.go_on_at(first, from);
                        return Ok((status, reply));
                    }
                    unknown = Some(Ok((status, Value::Null)));
                }
                Err(cause) => {
                    if !std::mem::replace(&mut told, true) {
                        eprintln!(
                            "the Block Manager does not answer: {cause}; it is asked until it does"
                        );
                    }
                    asks[from].gone = true;
                }
            }
            let ask = &mut asks[from];
            (ask.due, ask.pause) = (true, self.block_production());
            ask.last = unknown.or(ask.last.take());
            if from == at {
                at = self.next_manager(at);
            }
            tried += 1;
            if tried % asks.len() == 0 && asks.iter().all(|ask| ask.gone) {
                tokio::time::sleep(self.block_production()).await;
            }
        }
    }

    /// Puts the pages of events and the other fields that the Block Manager `from` read, which had
    /// the block `newest` before, into `pages`. A page whose cursor is in a gap waits in `gaps` for
    /// another Block Manager.
    async fn keep(
        &self,
        (from, newest, mut read): (usize, &str, Value),
        variables: &Value,
        pages: &mut Map<String, Value>,
        gaps: &mut BTreeMap<String, BTreeMap<usize, (Option<String>, Value)>>,
    ) {
        for (name, page) in read.as_object_mut().into_iter().flatten() {
            if pages.contains_key(name) {
                continue;
            }
            if let ("blocks", Some(order)) = (
                name.as_str(),
                page["edges"][0]["node"]["chain_order"].as_str(),
            ) {
                order.clone_into(&mut self.managers[from].newest.lock().unwrap());
            }
            let cursor = cursor(variables, name);
            let events = events_key(variables, name);
            let whole = self.whole.lock().unwrap().get(&events).cloned();
            let mut floor = match whole {
                Some((last, through)) if last == cursor => through.max(last),
                _ => cursor.to_owned(),
            };
            let gaps_named = page["gaps"].as_array().is_some_and(|gaps| !gaps.is_empty());
            if floor.is_empty() && gaps_named {
                // No event of the market is older than its begin, and none of an account than its
                // init, which mostly is the first event of this page.
                floor = first_init(page);
                if let (true, [Some(dapp), Some(account), _]) = (floor.is_empty(), &events) {
                    floor = self.first_event(dapp, account).await;
                }
                if floor.is_empty() {
                    floor = self.begin().await;
                }
            }
            if let Err(end) = before_gaps(page, &floor) {
                let waiting = gaps.entry(name.clone()).or_default();
                waiting.insert(from, (end, page.take()));
                continue;
            }
            gaps.remove(name);
            if page["pageInfo"]["hasNextPage"] == false {
                page["through"] = newest.into();
            }
            pages.insert(name.clone(), page.take());
        }
    }

    /// K1, K3: the `chain_order` of the first event of the GOSH multisig, which deploys the market's
    /// first contract; empty while no Block Manager has it.
    async fn begin(&self) -> String {
        if let Some(begin) = self.begin.get() {
            return begin.clone();
        }
        let gosh = hex::encode(self.settings.gosh);
        let begin = self.first_event(&gosh, &gosh).await;
        if !begin.is_empty() {
            let _ = self.begin.set(begin.clone());
        }
        begin
    }

    /// The `chain_order` of the `avm.account.init` of an account, its first event; empty while no
    /// Block Manager has it.
    fn first_event<'a>(&'a self, dapp: &str, account: &str) -> BoxFuture<'a, String> {
        let variables = json!({"dapp": dapp, "account": account});
        Box::pin(async move {
            let request = |manager: &Manager| manager.graphql(FIRST_EVENT, &variables);
            let answer = self.answered(request, (FIRST_EVENT, &variables), answers, Wait::Rows);
            let Ok((_, reply)) = answer.await else {
                return String::new();
            };
            first_init(&reply["data"]["blockchain"]["avm_events"])
        })
    }

    /// The next answer to a request that is sent beside its open copies, or why there is none, and
    /// the Block Manager that gave it; none when one more was asked without an answer so far. While
    /// it is awaited, the health check of the Block Manager
    /// `at` is asked once per block production time. If it says that the Block Manager is not
    /// there, there is no answer. Otherwise, also when the health check does not answer, the open
    /// ones are awaited however late their answers come. Beside them the request is sent to the
    /// next Block Manager, to each first after one block production time and then after pauses
    /// that double, so an answer that never comes holds up nothing. A request above the limit of
    /// requests goes to one without it, or again when the network says.
    async fn asked(
        &self,
        request: &impl Fn(&Manager) -> reqwest::RequestBuilder,
        at: &mut usize,
        asks: &mut [Asked],
    ) -> Option<(usize, Sent)> {
        loop {
            let (manager, due) = (&self.managers[*at], asks[*at].due);
            let there = async {
                tokio::time::sleep(self.block_production()).await;
                self.there(manager).await
            };
            tokio::select! {
                () = manager.line.ready(), if due => {
                    let ask = &mut asks[*at];
                    let copy = sent(manager.line.clone(), request(manager));
                    ask.open.push(if *at == self.manager.load(SeqCst) {
                        Box::pin(copy)
                    } else {
                        let newest = manager.graphql(NEWEST_BLOCK, &json!({}));
                        let newest = newest_order(manager.line.clone(), newest);
                        let seen = self.seen.lock().unwrap().clone();
                        Box::pin(async move {
                            let newest = match newest.await {
                                Ok(newest) => newest,
                                Err(answer) => return answer,
                            };
                            // An event's `chain_order` begins with its block's.
                            if newest < seen && !seen.starts_with(&newest) {
                                return Err("its newest block is behind".into());
                            }
                            copy.await
                        })
                    });
                    (ask.due, ask.sent) = (false, Instant::now());
                }
                there = there, if !due => {
                    let ask = &mut asks[*at];
                    if there == Some(false) {
                        ask.open.clear();
                        return Some((*at, Err("its health check fails".into())));
                    }
                    let late = std::mem::replace(&mut ask.late, true);
                    if ask.sent.elapsed() >= ask.pause {
                        (ask.due, ask.pause) = (true, ask.pause * 2);
                        eprintln!("{} gave no answer yet; the next one is asked", manager.origin);
                        *at = self.next_manager(*at);
                    }
                    if !late {
                        return None;
                    }
                }
                Some((from, answer)) = next_answer(asks) => {
                    if !matches!(answer, Ok((reqwest::StatusCode::TOO_MANY_REQUESTS, _))) {
                        return Some((from, answer));
                    }
                    (asks[from].due, asks[from].late) = (true, true);
                    if from == *at {
                        *at = self.next_manager(*at);
                    }
                    return None;
                }
            }
        }
    }

    /// The Block Manager to ask after `at`: the next one in order that has no limit of requests
    /// now, else the one whose limit ends first.
    fn next_manager(&self, at: usize) -> usize {
        let count = self.managers.len();
        (1..=count)
            .map(|step| (at + step) % count)
            .min_by_key(|next| self.managers[*next].line.limit())
            .unwrap_or(at)
    }

    /// The reads that went to the Block Manager `from` go to `to`, unless they moved already.
    fn go_on_at(&self, from: usize, to: usize) {
        let moved = self.manager.compare_exchange(from, to, SeqCst, SeqCst);
        if from != to && moved.is_ok() {
            eprintln!("the reads go on at {}", self.managers[to].origin);
        }
    }

    /// The `host:port` of the Block Manager that the reads go to.
    fn manager_address(&self) -> Option<String> {
        let origin = &self.managers[self.manager.load(SeqCst)].origin;
        let url = reqwest::Url::parse(origin).ok()?;
        Some(format!("{}:{}", url.host()?, url.port_or_known_default()?))
    }

    fn see(&self, order: &str) {
        let mut seen = self.seen.lock().unwrap();
        if seen.as_str() < order {
            order.clone_into(&mut seen);
        }
    }

    /// 3.1: the newest block. The reads go on at another Block Manager when that one had a newer
    /// block already before this read.
    async fn newest(&self) -> Result<Value, String> {
        loop {
            let at = self.manager.load(SeqCst);
            let mut newest = self.graphql(NEWEST_BLOCK, json!({})).await?;
            let node = newest["blocks"]["edges"][0]["node"].take();
            let order = node["chain_order"].as_str().unwrap_or_default();
            let Some(newer) = self.newer(order) else {
                self.see(order);
                return Ok(node);
            };
            self.go_on_at(at, newer);
        }
    }

    /// A Block Manager that had a newer block than `order` when it was asked before. The others
    /// are asked again at the pace of the idle view.
    fn newer(&self, order: &str) -> Option<usize> {
        let mut looks = self.looks.lock().unwrap();
        while let Some(look) = looks.running.try_join_next() {
            if let Ok(Some((manager, newest))) = look {
                if *newest > *order {
                    return Some(manager);
                }
            }
        }
        if looks.started.is_none_or(|at| at.elapsed() >= IDLE_VIEW) {
            *looks = Looks {
                started: Some(Instant::now()),
                ..Looks::default()
            };
            let at = self.manager.load(SeqCst);
            for (other, manager) in self.managers.iter().enumerate() {
                if other != at {
                    let newest = manager.graphql(NEWEST_BLOCK, &json!({}));
                    let newest = newest_order(manager.line.clone(), newest);
                    looks
                        .running
                        .spawn(async move { Some((other, newest.await.ok()?)) });
                }
            }
        }
        None
    }

    /// Whether the Block Manager is there: its health check `GET /v2/readiness` answers, also that
    /// its newest block is old (HTTP 503 with its own text). The network's front answers 5xx in
    /// the place of a Block Manager that is not there. None: no answer in a block production time.
    async fn there(&self, manager: &Manager) -> Option<bool> {
        let url = format!("{}/v2/readiness", manager.origin);
        let answer = tokio::time::timeout(
            self.block_production(),
            sent(manager.line.clone(), manager.client.get(url)),
        );
        Some(
            answer.await.ok()?.is_ok_and(|(status, body)| {
                !status.is_server_error() || body.starts_with(b"ready = ")
            }),
        )
    }

    /// GOSH Sandbox Security Protocol S8.2: the prefunding for an external Init of a K1
    /// wallet over its committed code (`init_wallet`). It covers the wallet's FUEL, the delivery
    /// and Init fees and the Boosts deploy and its paid route. Reusing the published selection
    /// has no publication charge.
    pub fn wallet_init_funding(&self) -> u128 {
        tee_market_api::DEPLOY_COST
            + tee_market_api::ACCOUNT_START
            + tee_market_api::WALLET_BOOSTS_FUNDING
    }

    /// One GraphQL query to the Block Manager; its `blockchain` object.
    async fn graphql(&self, query: &str, variables: Value) -> Result<Value, String> {
        self.graphql_waits(query, variables, Wait::Rows).await
    }

    async fn graphql_waits(
        &self,
        query: &str,
        variables: Value,
        wait: Wait,
    ) -> Result<Value, String> {
        let mut reply = self.reply(query, variables, answers, wait).await?;
        Ok(reply["data"]["blockchain"].take())
    }

    /// The Block Manager's whole reply to one GraphQL query for which `known` holds.
    async fn reply(
        &self,
        query: &str,
        variables: Value,
        known: impl Fn(&Value) -> bool,
        wait: Wait,
    ) -> Result<Value, String> {
        let request = |manager: &Manager| manager.graphql(query, &variables);
        let (status, reply) = self
            .answered(request, (query, &variables), known, wait)
            .await?;
        if matches!(
            status,
            reqwest::StatusCode::BAD_REQUEST | reqwest::StatusCode::PAYLOAD_TOO_LARGE
        ) {
            return Err(QUERY_FAILED.into());
        }
        if !status.is_success() {
            return Err(format!(
                "the Block Manager refused the query: HTTP {status}"
            ));
        }
        Ok(reply)
    }

    /// 3.1: the rows of `account`'s events, of `name` and since the time `from` if given, after
    /// `after`, in ascending `chain_order` until a page has no next page, and the cursor after the last row.
    async fn rows(
        &self,
        account: Option<&[u8; 64]>,
        name: Option<&str>,
        from: Option<u64>,
        after: Option<String>,
    ) -> Result<(Vec<Value>, Option<String>), String> {
        self.select_rows(account, name, from, after, |_| true).await
    }

    // Consume every page, including a completely discarded suffix, before committing a cursor.
    async fn select_rows(
        &self,
        account: Option<&[u8; 64]>,
        name: Option<&str>,
        from: Option<u64>,
        after: Option<String>,
        keep: impl FnMut(&Value) -> bool,
    ) -> Result<(Vec<Value>, Option<String>), String> {
        let read = self.select_pages(account, name, from, after, None, keep);
        match read.await? {
            (rows, after, gaps) if gaps.is_empty() => Ok((rows, after)),
            _ => Err(LATE.into()),
        }
    }

    /// 3.1: the first page of each of these queries, all in one request.
    async fn first_pages(
        &self,
        queries: &[&Query],
        wait: Wait,
    ) -> Result<Vec<Option<Value>>, String> {
        let variables = |query: &Query| {
            event_variables(Some(&query.account), query.name, query.after.as_deref())
        };
        match queries {
            [] => return Ok(Vec::new()),
            [query] => {
                let mut page = self
                    .graphql_waits(EVENTS, variables(query).into(), wait)
                    .await?;
                return Ok(vec![Some(page["avm_events"].take())]);
            }
            _ => {}
        }
        let numbered = |(at, query): (usize, &&Query)| {
            let of = variables(query).into_iter();
            of.map(move |(name, value)| (format!("{name}{at}"), value))
        };
        let variables: Map<_, _> = queries.iter().enumerate().flat_map(numbered).collect();
        let query = joined_events(queries.len());
        let mut pages = self.graphql_waits(&query, variables.into(), wait).await?;
        Ok((0..queries.len())
            .map(|at| Some(pages[format!("q{at}")].take()))
            .collect())
    }

    /// `select_rows` whose first page is already read when `first` has it, and what is missing.
    async fn select_pages(
        &self,
        account: Option<&[u8; 64]>,
        name: Option<&str>,
        from: Option<u64>,
        after: Option<String>,
        first: Option<Value>,
        keep: impl FnMut(&Value) -> bool,
    ) -> Result<Pages, String> {
        let of = (account, name, from);
        let (read, _) = self
            .pages(
                of,
                after,
                first,
                keep,
                Wait::Rows,
                &mut Unfinished::default(),
            )
            .await?;
        Ok(read)
    }

    /// `select_pages`, which waits as `wait` says, and the gaps that every Block Manager has. An
    /// event of one contract comes with its parts.
    async fn pages(
        &self,
        of: (Option<&[u8; 64]>, Option<&str>, Option<u64>),
        after: Option<String>,
        first: Option<Value>,
        mut keep: impl FnMut(&Value) -> bool,
        wait: Wait,
        progress: &mut Unfinished,
    ) -> Result<(Pages, Vec<Gap>), String> {
        let (account, name, from) = of;
        let mut kept = BTreeSet::new();
        // The transactions of the kept rows whose events have parts, which follow them.
        for row in &progress.rows {
            if avm_events::has_parts(row) {
                kept.insert(avm_events::transaction(row));
            }
        }
        let keep = |row: &Value| {
            let of = avm_events::transaction(row);
            if avm_events::is_part(row) {
                return account.is_some() && kept.contains(&of);
            }
            let keep = keep(row);
            if keep && avm_events::has_parts(row) {
                kept.insert(of);
            }
            keep
        };
        let mut saved = std::mem::take(&mut progress.named);
        let read = if progress.complete {
            // A companion page failed after the main event's last page.
            let page = std::mem::take(progress);
            ((page.rows, page.after, page.gaps), page.lost)
        } else {
            self.rows_of(of, after.clone(), first, keep, wait, progress)
                .await?
        };
        let ((rows, next, mut gaps), lost) = read;
        if account.is_none() {
            return Ok(((rows, next, gaps), lost));
        }
        let mut missing = !gaps.is_empty();
        if let (Some(name), Some(first)) = (name, rows.first()) {
            // A read by name serves no other event of its transactions.
            let from = first["time"].as_u64().or(from);
            for part in avm_events::parts_of(name) {
                let of = (account, Some(*part), from);
                let keep = |row: &Value| kept.contains(&avm_events::transaction(row));
                let page = saved.entry(*part).or_default();
                if page.complete {
                    continue;
                }
                let read = self.rows_of(of, after.clone(), None, keep, wait, page);
                match read.await {
                    Ok(((more, _, late), _)) => {
                        page.rows = more;
                        page.gaps = late;
                        page.complete = true;
                    }
                    Err(error) => {
                        progress.rows = rows;
                        progress.after = next;
                        progress.gaps = gaps;
                        progress.lost = lost;
                        progress.complete = true;
                        progress.named = saved;
                        return Err(error);
                    }
                }
            }
        }
        let mut parts = Vec::new();
        for page in saved.into_values() {
            missing |= !page.gaps.is_empty();
            parts.extend(page.rows);
        }
        let (mut rows, cut) = avm_events::with_parts(rows, parts);
        let next = cut.map_or(next, |before| before.or(after.clone()));
        if missing {
            // The parts of an event can be in what is missing: the event then is missing too.
            let orders: Vec<_> = rows.iter().map(order_of).collect();
            let mut at = 0_usize;
            rows.retain(|row| {
                let (from, to) = (at.checked_sub(1), orders.get(at + 1));
                let from = from.map_or_else(
                    || after.clone().unwrap_or_default(),
                    |at| orders[at].clone(),
                );
                at += 1;
                let whole = !avm_events::has_parts(row)
                    || serde_json::from_value::<avm_events::Event>(row.clone())
                        .is_ok_and(|event| event.is_whole());
                if !whole {
                    let end = || next.clone().unwrap_or_default();
                    gaps.push((from, to.cloned().unwrap_or_else(end)));
                }
                whole
            });
            gaps.sort();
        }
        Ok(((rows, next, gaps), lost))
    }

    /// The rows that `pages` puts together.
    async fn rows_of(
        &self,
        (account, name, from): (Option<&[u8; 64]>, Option<&str>, Option<u64>),
        mut after: Option<String>,
        mut first: Option<Value>,
        mut keep: impl FnMut(&Value) -> bool,
        wait: Wait,
        progress: &mut Unfinished,
    ) -> Result<(Pages, Vec<Gap>), String> {
        let query = match from {
            Some(from) => &EVENTS.replace(
                "after: $after)",
                &format!("after: $after, time_from: {from})"),
            ),
            None => EVENTS,
        };
        let Unfinished {
            rows,
            after: cursor,
            gaps,
            lost,
            ..
        } = progress;
        if cursor.is_some() {
            after = cursor.clone();
        }
        loop {
            let mut page = match first.take() {
                Some(page) => page,
                None => {
                    let variables = event_variables(account, name, after.as_deref());
                    let reply = self.reply(query, variables.into(), answers, wait);
                    reply.await?["data"]["blockchain"]["avm_events"].take()
                }
            };
            let Value::Array(edges) = page["edges"].take() else {
                return Err("invalid events page".into());
            };
            let next = page["pageInfo"]["hasNextPage"]
                .as_bool()
                .ok_or("invalid events page")?;
            if let Some(end) = page["pageInfo"]["endCursor"].as_str() {
                self.see(end);
                after = Some(end.to_owned());
            } else if next || !edges.is_empty() {
                return Err("invalid events page".into());
            }
            if next && edges.is_empty() && page["pageInfo"]["cut"].is_null() {
                return Err("invalid events page".into());
            }
            for (name, gaps) in [("missing", &mut *gaps), ("lost", &mut *lost)] {
                if let Some([Value::String(from), Value::String(to)]) =
                    page[name].as_array().map(Vec::as_slice)
                {
                    gaps.push((from.clone(), to.clone()));
                }
            }
            rows.extend(
                edges
                    .into_iter()
                    .map(|mut edge| edge["node"].take())
                    .inspect(|row| {
                        let hash = row["tx_hash"].as_str();
                        if let Some(hash) = hash.and_then(|id| decode_hex::<32>(id).ok()) {
                            self.repeating.lock().unwrap().remove(&hash);
                            self.sends.ran(&hash);
                        }
                    })
                    .filter(|row| keep(row)),
            );
            if next {
                *cursor = after.clone();
                continue;
            }
            // Rows since a time say nothing about those before it.
            if let (None, Some(through)) = (from, page["through"].as_str()) {
                let key = event_variables(account, name, None).into();
                let whole = (after.clone().unwrap_or_default(), through.to_owned());
                let mut known = self.whole.lock().unwrap();
                known.insert(events_key(&key, ""), whole);
            }
            let complete = std::mem::take(progress);
            return Ok(((complete.rows, after, complete.gaps), complete.lost));
        }
    }

    /// M 3.1: only a complete named read can supply the Book prefix.
    async fn first_named(
        &self,
        account: &[u8; 64],
        name: &str,
        page: &mut Unfinished,
    ) -> Result<(), String> {
        if page.complete && page.named.is_empty() {
            return Ok(());
        }
        let of = (Some(account), Some(name), None);
        let ((rows, _, gaps), _) = self
            .pages(of, None, None, |_| true, Wait::Rows, page)
            .await?;
        if !gaps.is_empty() {
            return Err(LATE.into());
        }
        page.rows = rows;
        page.complete = true;
        Ok(())
    }

    /// 3.1, C1: `view_rows` for the first read of the Book `query`, whose requests' results no
    /// program needs all. Every other event is read by its name, and the results only from the last
    /// `RANK_WINDOW` on, or from the opening of the wallet's oldest deal that has not ended or that
    /// the view follows already (C9, C10: a deal or a request record on the disk). The events that
    /// are not served yet are later than the last served one, so the next reads bring them.
    async fn first_rows(
        &self,
        query: &mut Query,
        newest: u64,
        followed: &[Query],
        buyer: bool,
    ) -> Result<(Pages, Vec<Gap>), String> {
        if let Some((from, rows)) = query.unfinished.prefix.take() {
            return self.book_suffix(query, from, rows).await;
        }
        let book = &query.account;
        let parameters = k1::parameters(&self.settings.packages, &self.settings.gosh);
        let start = &mut query.unfinished;
        let last = match start.tail {
            Some(last) => last,
            None => {
                let of =
                    json!({"dapp": hex::encode(&book[..32]), "account": hex::encode(&book[32..])});
                let last = self.graphql(LAST_EVENT, of).await?;
                let edges = last["avm_events"]["edges"]
                    .as_array()
                    .ok_or("invalid events page")?;
                let Some(edge) = edges.first() else {
                    return Ok(Default::default());
                };
                let last = edge["node"]["time"].as_u64().ok_or("invalid Book time")?;
                start.tail = Some(last);
                last
            }
        };
        // M 3.1, N2: without the window the first view is still pending.
        let tuning = "tee.params.tuning";
        let page = start.named.entry(tuning).or_default();
        self.first_named(&parameters, tuning, page).await?;
        let window = page
            .rows
            .iter()
            .rev()
            .find_map(|row| rank_window(&decoded(row, &parameters)?.1))
            .filter(|window| *window > 0);
        let Some(window) = window else {
            *page = Unfinished::default();
            return Err("the parameters have not served a rank window yet".into());
        };

        // C1: only a known window reaching time zero needs every served row.
        // In that case the existing reader also checks P3 ends and gap coverage.
        let from = last.min(newest).saturating_sub(window);
        if from == 0 {
            return self.view_rows(query, !buyer, None, Wait::Rows).await;
        }

        // The event store indexes (account, name). Keep completed names even
        // when all managers refuse one page, and resume that name at its cursor.
        let named = BOOK_EVENTS.map(|name| {
            let mut page = start.named.remove(name).unwrap_or_default();
            async move {
                let result = self.first_named(book, name, &mut page).await;
                (name, page, result)
            }
        });
        let mut status = Ok(());
        for (name, page, result) in futures_util::future::join_all(named).await {
            start.named.insert(name, page);
            status = status.and(result);
        }
        status?;
        start.named.remove(tuning);
        let prefix = std::mem::take(start).named.into_values();
        let mut rows: Vec<_> = prefix.flat_map(|page| page.rows).collect();
        rows.sort_by(|a, b| a["chain_order"].as_str().cmp(&b["chain_order"].as_str()));
        // C9/C10: only clients follow streams from disk. P3 restores
        // sealed work against the deployments and ends of this Book.
        let followed: BTreeSet<_> = followed
            .iter()
            .filter(|_| !self.program_view)
            .map(|q| hex::encode(q.account))
            .collect();
        let mut openings = BTreeMap::new();
        for (_, event) in rows.iter().filter_map(|row| decoded(row, book)) {
            // Only facts through the sampled tail can shorten the suffix.
            // A later end must not hide a close of a still open deal.
            if self.program_view && event.block_time >= last {
                continue;
            }
            let deal = self.deal(&event);
            let relevant = match deal {
                Some((_, _, sold)) if self.program_view => sold,
                Some((_, mine, _)) => mine,
                None => !buyer,
            };
            let stream = match &deal {
                Some((stream, ..)) => hex::encode(stream),
                None => event.data["stream"].as_str().unwrap_or_default().into(),
            };
            let followed = followed.contains(&stream);
            match event.name.as_str() {
                // X11.1: an extended deploy does not name its wallets. A buyer's disk names its deals.
                "tee.stream.deployed" | "tee.stream.extended" if followed || relevant => {
                    openings.insert(stream, event.block_time);
                }
                "tee.stream.ended" | "tee.stream.failed" if !followed => {
                    openings.remove(&stream);
                }
                _ => {}
            }
        }
        let from = openings.into_values().fold(from, u64::min);
        rows.retain(|row| row["time"].as_u64().is_some_and(|time| time < from));
        self.book_suffix(query, from, rows).await
    }

    async fn book_suffix(
        &self,
        query: &mut Query,
        from: u64,
        mut rows: Vec<Value>,
    ) -> Result<(Pages, Vec<Gap>), String> {
        let book = &query.account;
        // P3/P10: named reads supply the prefix. Only the complete
        // inclusive suffix supplies the live cursor, including racing rows.
        let mut ended = BTreeSet::new();
        if self.program_view {
            rows.retain(|row| self.for_seller(row, book));
            ended.extend(
                rows.iter()
                    .filter(|row| row["event_name"] == "tee.stream.ended")
                    .filter_map(|row| {
                        decoded(row, book)?.1.data["stream"]
                            .as_str()
                            .map(str::to_owned)
                    }),
            );
        }
        let of = (Some(book), None, Some(from));
        let read = self.pages(
            of,
            None,
            None,
            |row| {
                if !self.program_view {
                    return true;
                }
                if row["event_name"] == "tee.request.closed"
                    && !ended.is_empty()
                    && decoded(row, book).is_some_and(|(_, event)| {
                        event.data["stream"]
                            .as_str()
                            .is_some_and(|id| ended.contains(id))
                    })
                {
                    return false;
                }
                self.for_seller(row, book)
            },
            Wait::Rows,
            &mut query.unfinished,
        );
        let ((later, after, gaps), lost) = match read.await {
            Ok(page) => page,
            Err(error) => {
                query.unfinished.prefix = Some((from, rows));
                return Err(error);
            }
        };
        rows.extend(later);
        let after = after.ok_or("the newest events of the Book have not all their parts yet")?;
        query.results_from = from;
        Ok(((rows, Some(after), gaps), lost))
    }

    /// The same Block Managers, each read through the `client` of its origin, which reaches it by
    /// another path, under the same trust roots (D1: the deployment module's relay out of its
    /// enclave).
    pub fn with_client(
        mut self,
        client: impl Fn(&str) -> Result<reqwest::Client, String>,
    ) -> Result<Self, String> {
        for manager in &mut self.managers {
            manager.client = client(&manager.origin)?;
        }
        Ok(self)
    }

    /// P19: wait for a fresh chain read only after a definitive node refusal.
    pub async fn retry_block(&self, nonce: u64, reason: &str) -> u64 {
        eprintln!(
            "Wallet refused nonce {nonce} ({reason}), waiting for a newer block before retrying."
        );
        let mut previous = self.newest_block().await.ok();
        loop {
            tokio::time::sleep(self.block_production()).await;
            if let Ok((height, seconds)) = self.newest_block().await {
                if previous.is_some_and(|(last, _)| height > last) {
                    return seconds.saturating_mul(1000);
                }
                previous.get_or_insert((height, seconds));
            }
        }
    }

    /// W1: for calls whose nonce is assigned here. A queued or unknown result
    /// leaves the original nonce in the caller's reconciliation path.
    pub async fn send_operator_call(
        &self,
        wallet: &[u8],
        nonce: u64,
        call: WalletCall,
    ) -> (u64, Result<(), SendError>) {
        self.send_recorded(wallet, nonce, call, &mut |_| Ok(()))
            .await
    }

    /// `send_operator_call` that gives each nonce to `record` before its message goes out and
    /// sends nothing that `record` did not keep.
    pub async fn send_recorded(
        &self,
        wallet: &[u8],
        nonce: u64,
        call: WalletCall,
        record: &mut (dyn FnMut(u64) -> Result<(), String> + Send),
    ) -> (u64, Result<(), SendError>) {
        let Ok(fields) = call.fields() else {
            return (nonce, Err(SendError::Refused("invalid wallet call".into())));
        };
        let fuel = tee_market_api::message_fuel(call.method_id(), &fields);
        self.send_recorded_with_fuel(wallet, nonce, call, fuel, record)
            .await
    }

    pub async fn send_recorded_with_fuel(
        &self,
        wallet: &[u8],
        mut nonce: u64,
        call: WalletCall,
        fuel: u128,
        record: &mut (dyn FnMut(u64) -> Result<(), String> + Send),
    ) -> (u64, Result<(), SendError>) {
        let body = match call.send_body(fuel) {
            Ok(body) => body,
            Err(_) => return (nonce, Err(SendError::Refused("invalid wallet call".into()))),
        };
        loop {
            if let Err(error) = self.check_signer(wallet).await {
                return (nonce, Err(SendError::Refused(error)));
            }
            let mut last = self.operator_nonce.lock().await;
            let Ok(next) = crate::wallet_nonce(*last, nonce) else {
                return (
                    nonce,
                    Err(SendError::Refused("no next Wallet nonce".into())),
                );
            };
            nonce = next;
            if let Err(error) = record(nonce) {
                return (nonce, Err(SendError::Refused(error)));
            }
            *last = nonce;
            let result = self
                .send_tracked(wallet, nonce, &body[4..], |_| drop(last))
                .await;
            let Err(SendError::Refused(reason)) = &result else {
                return (nonce, result);
            };
            if !crate::retry_wallet_refusal(reason) {
                return (nonce, result);
            }
            let block = self.retry_block(nonce, reason).await;
            let Some(next) = nonce.checked_add(1) else {
                return (nonce, result);
            };
            nonce = next.max(block);
        }
    }

    /// The height and the time of the newest block (P10).
    pub async fn newest_block(&self) -> Result<(u64, u64), String> {
        let node = self.newest().await?;
        match (node["height"].as_u64(), node["gen_utime"].as_u64()) {
            (Some(height), Some(time)) => Ok((height, time)),
            _ => Err("invalid newest block".into()),
        }
    }

    /// 3.1: the events of `account` (any if `None`), of `name` if given, after `after`, as the
    /// Block Manager serves them, those of one account with their parts, and the cursor after the
    /// last one. A row that is no event fails the read.
    pub async fn events(
        &self,
        account: Option<&[u8; 64]>,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<(Vec<avm_events::Event>, Option<String>), String> {
        self.events_with(account, name, None, after, &[]).await
    }

    /// As `events`, but since the time `from`, if given, and only those that have the `fields`, each
    /// a name and a value.
    pub async fn events_with(
        &self,
        account: Option<&[u8; 64]>,
        name: Option<&str>,
        from: Option<u64>,
        after: Option<String>,
        fields: &[(&str, &str)],
    ) -> Result<(Vec<avm_events::Event>, Option<String>), String> {
        let read = self.with_gaps((account, name, from), after, |row| {
            let mut fields = fields.iter();
            fields.all(|(name, value)| has_field(row, name, value))
        });
        let (rows, after, gaps) = read.await?;
        let events = rows.into_iter().map(served).collect::<Result<_, _>>()?;
        Ok((events, before_missing(&gaps, after)))
    }

    /// `events`, each with its `chain_order`.
    pub async fn placed_events(
        &self,
        account: Option<&[u8; 64]>,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<(Vec<(String, avm_events::Event)>, Option<String>), String> {
        let read = self.with_gaps((account, name, None), after, |_| true);
        let (rows, after, gaps) = read.await?;
        let placed = |row: Value| {
            let order = row["chain_order"].as_str().ok_or("invalid event row")?;
            Ok::<_, String>((order.to_owned(), served(row)?))
        };
        let events = rows.into_iter().map(placed).collect::<Result<_, _>>()?;
        Ok((events, before_missing(&gaps, after)))
    }

    /// 3.1: a reader outside of the seller's event view goes on without what is missing. Its cursor
    /// stays before that, so its next read gives the missing events and all after them.
    async fn with_gaps(
        &self,
        of: (Option<&[u8; 64]>, Option<&str>, Option<u64>),
        after: Option<String>,
        keep: impl FnMut(&Value) -> bool,
    ) -> Result<Pages, String> {
        let wait = if self.whole_only {
            Wait::Whole
        } else {
            Wait::Rows
        };
        let (read, lost) = self
            .pages(of, after, None, keep, wait, &mut Unfinished::default())
            .await?;
        if self.whole_only && (!read.2.is_empty() || !lost.is_empty()) {
            return Err(LATE.into());
        }
        // A missing interval pins the cursor. Every server has reported a
        // lost interval, so the module can serve later orders (M 3.1).
        if let Some(end) = read.2.iter().map(|(_, end)| end).max() {
            let mut missing = self.missing.lock().unwrap();
            *missing = missing.take().max(Some(end.clone()));
        }
        if let Some(end) = lost.into_iter().map(|(_, end)| end).max() {
            let mut common = self.lost_end.lock().unwrap();
            *common = common.take().max(Some(end));
        }
        Ok(read)
    }

    pub fn sends(&self) -> Sends {
        self.sends.clone()
    }

    /// P19: whether the Wallet refused exactly this content and nothing new speaks for another send.
    pub async fn wallet_refused(
        &self,
        wallet: &[u8; 64],
        arguments: &[u8],
    ) -> Result<bool, String> {
        let content = (*wallet, arguments.to_vec());
        let refused = self.sends.0.lock().unwrap().refused.get(&content).cloned();
        let Some(before) = refused else {
            return Ok(false);
        };
        let state = native(self.late_state(wallet).await?, wallet)?.ok_or("missing wallet")?;
        let now = WalletSeen::new(&state.data, state.shell, state.time_ms);
        let now = now.ok_or("invalid wallet")?;
        // A Block Manager that is behind can still show the state before the refusal.
        let stands = now.time_ms < before.time_ms || now.same_refusal(&before);
        if !stands {
            self.sends.0.lock().unwrap().refused.remove(&content);
        }
        Ok(stands)
    }

    /// W1, P19: a send past its end that the finalized Wallet never executed. Before its end no node took
    /// it, its block was dropped, another number was first, or the balance was short: then it is signed
    /// again. The Wallet itself refused the content if it executed nothing else since the state before the
    /// send and has less money than then: the reserve of the refused message.
    async fn never_executed(
        &self,
        wallet: &[u8; 64],
        nonce: u64,
        state: &NativeAccount,
    ) -> Result<(), String> {
        use tee_market_api::{wallet_call_cost, Decode, SendArgs, SHELL_CURRENCY_ID};
        let Some((hash, open)) = self.sends.open(wallet, nonce) else {
            return Ok(());
        };
        let OpenSend {
            arguments,
            arrived,
            before,
            ..
        } = open;
        if arrived || self.taken(&hash).await {
            let now = WalletSeen::new(&state.data, state.shell, state.time_ms);
            let now = now.ok_or("invalid wallet")?;
            let before = before.filter(|before| {
                now.nonce < nonce && now.nonce == before.nonce && now.same_refusal(before)
            });
            let send = SendArgs::from_bytes(&arguments).map_err(|_| "invalid send")?;
            let shell = send
                .value
                .iter()
                .filter(|v| v.currency_id == SHELL_CURRENCY_ID);
            let value = shell.map(|v| v.amount).sum();
            let cost = wallet_call_cost(value, send.fuel, &arguments);
            let order = send.method == tee_market_api::method::MARKET_ORDER;
            let short = self.send_shortfall(wallet, cost, order).await?.is_some();
            if let Some(before) = before.filter(|_| !short) {
                let text = format!(
                    "{WALLET_REFUSED}: the method {:016x} to {}, number {nonce}",
                    send.method,
                    hex::encode(send.to.0)
                );
                eprintln!("{text}");
                *self.send_error.lock().unwrap() = Some(text);
                let mut sends = self.sends.0.lock().unwrap();
                let time_ms = now.time_ms;
                let before = WalletSeen { time_ms, ..before };
                sends.refused.insert((*wallet, arguments), before);
            }
        }
        self.sends.ran(&hash);
        Ok(())
    }

    /// The answer of `node` about the message with this hash.
    async fn node_status(&self, node: &str, message_hash: &str) -> Option<Vec<u8>> {
        if self.in_process {
            let (node, hash) = (node.to_owned(), decode_hex::<32>(message_hash).ok()?);
            let read = self.network_client(move |connect, _| {
                avm_network_client::message_status_through(connect, &node, None, hash)
            });
            return read.await.ok();
        }
        let mut command = Command::new(&self.settings.sdk);
        command
            .arg("network-status")
            .arg("--endpoint")
            .arg(node)
            .arg("--message-hash")
            .arg(message_hash)
            .kill_on_drop(true);
        Some(command.output().await.ok()?.stdout)
    }

    /// W1: whether a node says that a block took this message. It is asked when the answer to the send was
    /// lost; the node keeps the outcome beyond the end of the message.
    async fn taken(&self, hash: &[u8; 32]) -> bool {
        let hash = hex::encode(hash);
        for node in &self.settings.nodes {
            let reply = self.node_status(node, &hash).await.unwrap_or_default();
            let reply: Value = serde_json::from_slice(&reply).unwrap_or_default();
            if reply["outcome"]["status"] == "consumed" {
                return true;
            }
        }
        false
    }

    /// Each wallet event starts its id with the exact native ingress hash.
    /// The sender drops this watch at consumption or expiry even during a gap.
    pub fn watch_submission(&self, hash: [u8; 32]) -> impl Fn() -> bool + Send + 'static {
        struct Live(Arc<Mutex<BTreeSet<[u8; 32]>>>, [u8; 32]);
        impl Drop for Live {
            fn drop(&mut self) {
                self.0.lock().unwrap().remove(&self.1);
            }
        }
        let live = Live(self.repeating.clone(), hash);
        live.0.lock().unwrap().insert(hash);
        let included = move |live: &Live| !live.0.lock().unwrap().contains(&hash);
        move || included(&live)
    }

    /// Whether the latest event read allows opening an order.
    pub fn admission_ready(&self) -> bool {
        !self.incomplete() && self.view_error.lock().unwrap().is_none()
    }

    /// The last boundary still missing from a peer since the previous call.
    pub fn take_missing(&self) -> Option<String> {
        self.missing.lock().unwrap().take()
    }

    /// M 3.1: the last boundary reported lost by all servers in this read.
    pub fn take_lost_end(&self) -> Option<String> {
        self.lost_end.lock().unwrap().take()
    }

    /// As `events` of one account and name, since the time `from`.
    pub async fn events_since(
        &self,
        account: &[u8; 64],
        name: &str,
        from: u64,
    ) -> Result<Vec<avm_events::Event>, String> {
        let read = self.rows(Some(account), Some(name), Some(from), None);
        read.await?.0.into_iter().map(served).collect()
    }

    /// GOSH Sandbox §2, M C17.1: one read of `tee.sandbox.order_funded` across DApps after
    /// `after`, by its event name with the topics inspected here; rows that fail the cheap checks
    /// are dropped, the others are verified from the events of their own account. Returns the
    /// verified orders and the cursor after the last row; an order whose events are not served yet
    /// fails the read, so the caller keeps its cursor.
    pub async fn sandbox_orders(
        &self,
        release: &sandbox_records::NetworkRelease,
        after: Option<String>,
    ) -> Result<(Vec<sandbox::VerifiedOrder>, Option<String>), String> {
        let (orders, after, gaps) = self.orders_read(release, after).await?;
        // The reads of an order from before what is missing wait for it.
        Ok((orders, before_missing(&gaps, after)))
    }

    /// `sandbox_orders` and what is missing.
    async fn orders_read(
        &self,
        release: &sandbox_records::NetworkRelease,
        after: Option<String>,
    ) -> Result<(Vec<sandbox::VerifiedOrder>, Option<String>, Vec<Gap>), String> {
        let name = Some(sandbox::ORDER_FUNDED);
        let (rows, after, gaps) = self
            .select_pages(None, name, None, after, None, |row| {
                served(row.clone()).is_ok_and(|event| {
                    sandbox::funding_payer(&event).is_some()
                        && sandbox::funded_address(&event).is_some()
                })
            })
            .await?;
        let mut orders = Vec::new();
        for row in rows {
            let event = served(row)?;
            let (Some(payer), Some(order)) = (
                sandbox::funding_payer(&event),
                sandbox::funded_address(&event),
            ) else {
                continue;
            };
            let events = self.select_pages(Some(&order), None, None, None, None, |_| true);
            let events = events.await?.0.into_iter().map(served);
            let events = events.collect::<Result<Vec<_>, _>>()?;
            let named = |name: &str| events.iter().find(|event| event.event_name == name);
            let init = named(dc::ACCOUNT_INIT).ok_or("the order's Init is not served yet")?;
            // Any contract may emit these names; the pinned code always emits the parts.
            if init.field("package", "data") != Some(&hex::encode(release.order_package)) {
                continue;
            }
            named(sandbox::ORDER_CREATED).ok_or("the order's Terms are not served yet")?;
            let mut events = events;
            let proof = self
                .select_pages(Some(&payer), None, None, None, None, |_| true)
                .await?;
            if !proof.2.is_empty() {
                return Err("incomplete payer authority history".into());
            }
            events.extend(
                proof
                    .0
                    .into_iter()
                    .map(served)
                    .collect::<Result<Vec<_>, _>>()?,
            );
            if let Ok(verified) = sandbox::verify(&events, release) {
                if verified.order == order && verified.payer == payer {
                    orders.push(verified)
                }
            }
        }
        Ok((orders, after, gaps))
    }

    /// 3.1: the time of the newest block, `gen_utime` in seconds.
    pub async fn newest_block_time(&self) -> Result<u64, String> {
        let time = self.newest().await?["gen_utime"].as_u64();
        time.ok_or_else(|| "invalid newest block".into())
    }

    /// W1, P19: match the exact Wallet event. Missing history keeps the call open.
    pub async fn executed(
        &self,
        wallet: &[u8; 64],
        (nonce, to): (u64, &[u8; 64]),
        from: u64,
    ) -> Result<Option<bool>, String> {
        self.send_history(wallet, (nonce, to), from, false).await
    }

    async fn send_history(
        &self,
        wallet: &[u8; 64],
        (nonce, to): (u64, &[u8; 64]),
        from: u64,
        check_displacement: bool,
    ) -> Result<Option<bool>, String> {
        // W1: a later command rules out an earlier one on the stable Wallet
        // only after the history has been read in full. An exact send wins
        // even if its row arrived out of order.
        let mut later = false;
        let mut answer = None;
        let to = hex::encode(to);
        let row = |row: &Value| {
            let Some((_, event)) = decoded(row, wallet) else {
                answer = Some(Err("invalid tee.wallet.sent".into()));
                return false;
            };
            match event.data["nonce"].as_u64() {
                None => answer = Some(Err("invalid tee.wallet.sent".into())),
                Some(n) if n == nonce && answer.is_none() => {
                    answer = Some(Ok(Some(event.data["to"] == to)))
                }
                Some(n) => later |= n > nonce,
            }
            false
        };
        let ((_, _, gaps), lost) = self
            .pages(
                (Some(wallet), Some("tee.wallet.sent"), Some(from)),
                None,
                None,
                row,
                Wait::Goes,
                &mut Unfinished::default(),
            )
            .await?;
        if let Some(result) = answer {
            return result;
        }
        if !gaps.is_empty() || !lost.is_empty() {
            return Err(LATE.into());
        }
        Ok((check_displacement && later).then_some(false))
    }

    /// W1, P19. Read the finalized Wallet before its complete send history.
    pub async fn never_ran(
        &self,
        wallet: &[u8; 64],
        nonce: u64,
        to: &[u8; 64],
    ) -> Result<bool, String> {
        let state = native(self.late_state(wallet).await?, wallet)?;
        let progress = state.as_ref().map(progress).transpose()?;
        let sent = self.send_history(wallet, (nonce, to), 0, true).await?;
        let (Some(state), Some((_, now, stable))) = (state, progress) else {
            return Ok(false);
        };
        let ended = now > crate::state::expire_at(nonce);
        if ended && sent.is_none() {
            self.never_executed(wallet, nonce, &state).await?;
        }
        Ok(sent != Some(true) && (stable && sent == Some(false) || ended))
    }

    /// A displaced call cannot have a transfer outstanding. A Wallet send
    /// does not by itself establish the receiver's outcome.
    pub async fn settled(&self, wallet: &[u8; 64], nonce: u64, to: &[u8; 64]) -> bool {
        let expired = self
            .newest_block_time()
            .await
            .is_ok_and(|now| now > crate::state::expire_at(nonce));
        match self.send_history(wallet, (nonce, to), 0, true).await {
            Ok(Some(false)) => self.wallet_progress(wallet).await.is_ok_and(|state| {
                state.is_some_and(|(_, now, stable)| stable || now > crate::state::expire_at(nonce))
            }),
            Ok(Some(true)) => {
                // A stale account that still predates the exact send does not
                // prove that any transfer or callback has settled.
                expired
                    && self.wallet_progress(wallet).await.is_ok_and(|state| {
                        state.is_none_or(|(last, _, stable)| !stable || last >= nonce)
                    })
            }
            Ok(None) => expired && self.never_ran(wallet, nonce, to).await == Ok(true),
            Err(_) => false,
        }
    }

    async fn wallet_progress(&self, wallet: &[u8; 64]) -> Result<Option<(u64, u64, bool)>, String> {
        let account = native(self.late_state(wallet).await?, wallet)?;
        account.as_ref().map(progress).transpose()
    }

    /// W1, W5: what a call with `value` takes from the wallet that
    /// `account_rent` read, and its smaller balance, which `send_error` then names too; none for a
    /// wallet that can pay it. The wallet keeps one SHELL after the recorded debt, the FUEL reserve and the delivery of the external message, and then
    /// the value with the reserve, the callback and the delivery of its own message (AVM SDK
    /// `fuel-and-fees.md`). A wallet that cannot pay would spend the external message and send
    /// nothing, so no event would answer it.
    pub fn shortfall(
        &self,
        (account, rent): (Account, Option<Rent>),
        value: u128,
    ) -> Option<(u128, u128)> {
        let Account::Initialized { shell } = account else {
            return None;
        };
        self.call_shortfall(
            shell,
            Self::small_transfer_cost(value),
            rent.map_or(0, |r| r.due),
            tee_market_api::ACCOUNT_MINIMUM,
        )
    }

    // A value-only funding hint uses the standard short receive. The
    // submission path checks the actual encoded fields, also on retries.
    fn small_transfer_cost(value: u128) -> u128 {
        let fuel = tee_market_api::message_fuel(crate::method_id("receive"), b"{}");
        let body = crate::send_body(&[0; 64], crate::method_id("receive"), value, fuel, b"{}");
        tee_market_api::wallet_call_cost(value, fuel, &body[4..])
    }

    /// W1: use the time and storage state of the same authenticated read.
    pub async fn transfer_shortfall(
        &self,
        address: &[u8; 64],
        value: u128,
        order: bool,
    ) -> Result<Option<(u128, u128)>, String> {
        self.send_shortfall(address, Self::small_transfer_cost(value), order)
            .await
    }

    /// G6: the signed call includes its exact external and receiver funding.
    pub async fn send_shortfall(
        &self,
        address: &[u8; 64],
        cost: u128,
        order: bool,
    ) -> Result<Option<(u128, u128)>, String> {
        let Some((boc, at)) = self.state(address, &Value::Null, Wait::Rows).await? else {
            return Err("missing wallet".into());
        };
        let (Account::Initialized { shell }, Some(rent), _, _, data) =
            read_balances(&boc, &address[32..]).ok_or("invalid wallet")?
        else {
            return Err("uninitialized wallet".into());
        };
        let seen = at.and_then(|at| WalletSeen::new(data, shell, at));
        self.sends.saw(address, seen);
        let due = if rent.last_paid == 0 && rent.bytes == 0 {
            rent.due
        } else {
            rent.owed(at.ok_or("unknown wallet time")? / 1000)
                .ok_or("unknown wallet rent")?
        };
        let floor = if order {
            tee_market_api::ACCOUNT_MINIMUM
        } else {
            0
        };
        Ok(self.call_shortfall(shell, cost, due, floor))
    }

    fn call_shortfall(
        &self,
        shell: u128,
        value: u128,
        due: u128,
        floor: u128,
    ) -> Option<(u128, u128)> {
        let needed = value.saturating_add(floor).saturating_add(due);
        if shell >= needed {
            return None;
        }
        let text = format!("the wallet holds {shell} SHELL base units, the call takes {needed}");
        *self.send_error.lock().unwrap() = Some(text);
        Some((needed, shell))
    }

    /// V12, X12: the answers of the Nitro verifier contract `nitro` to the orders of `wallet` since
    /// the time `from`: its `deploy.result` that name the wallet and its
    /// `deploy.daughter.rechecked`.
    pub async fn module_answers(
        &self,
        nitro: &[u8; 64],
        wallet: &[u8; 64],
        from: u64,
    ) -> Result<Vec<avm_events::Event>, String> {
        let mut answers = Vec::new();
        for name in [dc::DEPLOY_RESULT, dc::DAUGHTER_RECHECKED] {
            let read = self.module_answers_after(nitro, wallet, name, from, None);
            answers.extend(read.await?.0);
        }
        Ok(answers)
    }

    /// K1: whether `account` is the verifier contract of a platform.
    fn is_verifier(&self, account: &[u8; 64]) -> bool {
        let (packages, gosh) = (&self.settings.packages, &self.settings.gosh);
        let mut platforms = ["snp", "tdx"].into_iter();
        platforms.any(|p| k1::verifier(packages, gosh, p) == Some(*account))
            || k1::nitro_verifier(packages, gosh) == *account
    }

    /// `module_answers` of one `name` after `after`, and the cursor after the last row.
    pub async fn module_answers_after(
        &self,
        nitro: &[u8; 64],
        wallet: &[u8; 64],
        name: &str,
        from: u64,
        after: Option<String>,
    ) -> Result<(Vec<avm_events::Event>, Option<String>), String> {
        let wallet = hex::encode(wallet);
        let named = [("wallet", &wallet[..])];
        let fields = match name {
            dc::DAUGHTER_RECHECKED => &[][..],
            _ => &named,
        };
        self.events_with(Some(nitro), Some(name), Some(from), after, fields)
            .await
    }

    /// B5: the stream of a deploy event, whether its S1 names this wallet as the
    /// seller or the buyer wallet, and whether as the seller wallet.
    fn deal(&self, event: &Event) -> Option<([u8; 64], bool, bool)> {
        let terms = Terms::from_event(event).ok()?;
        let wallet = self.wallet.get()?;
        let sold = terms.seller_wallet == *wallet;
        let mine = sold || terms.buyer_wallet == *wallet;
        Some((terms.stream, mine, sold))
    }

    /// Puts the opening of a deal into its event; false when there is none. A state from before the
    /// event, or from its second, does not decide that: it fails, and the next read asks again.
    async fn open_extended(
        &self,
        event: &mut Event,
        opening: ExtendedStream,
    ) -> Result<bool, String> {
        let (time, old) = (event.block_time, AtomicBool::new(false));
        let old = &old;
        let init = opening
            .load(event.source, |account| async move {
                let state = self.late_state(&account).await?;
                if let Some((_, at)) = &state {
                    let at = at.ok_or("the account's state has no time")?;
                    old.fetch_or(at / 1000 <= time, SeqCst);
                }
                data_of(state, &account)
            })
            .await?;
        let Some(init) = init else {
            if old.load(SeqCst) {
                return Err("the state is older than the deal".into());
            }
            return Ok(false);
        };
        event.data[S1_FIELD] = json!(hex::encode(init));
        Ok(true)
    }

    /// P3, P17, C6: discover Books from their first rows, including models that
    /// the current config does not select. A Buyer's scan considers purchases, not offers.
    /// True once nothing is missing.
    async fn discover(&self, wallet: &[u8; 64], buyer: bool) -> Result<bool, String> {
        let mut whole = true;
        let mut books = Vec::new();
        let mut unopened = Vec::new();
        let names = if buyer {
            ["tee.stream.deployed", "tee.stream.extended"]
        } else {
            ["tee.offer.stored", "tee.stream.deployed"]
        };
        for name in names {
            let read = self.select_pages(None, Some(name), None, None, None, |row| {
                let Some((_, event)) = emitter(row).and_then(|source| decoded(row, &source)) else {
                    return false;
                };
                if books.contains(&event.source) {
                    return false;
                }
                let mine = match name {
                    "tee.offer.stored" => event.data["seller_wallet"]
                        .as_str()
                        .is_some_and(|seller| decode_hex::<64>(seller).ok() == Some(*wallet)),
                    "tee.stream.extended" => {
                        if ExtendedStream::from_event(event.source, &event.data).is_none() {
                            return false;
                        }
                        unopened.push(event);
                        return false;
                    }
                    _ => self
                        .deal(&event)
                        .is_some_and(|(_, mine, sold)| if buyer { mine } else { sold }),
                };
                // Discovery selects queries; the per-Book read checks the Book before use.
                if mine {
                    books.push(event.source);
                }
                false
            });
            whole &= read.await?.2.is_empty();
        }
        for book in books {
            self.follow_book(book);
        }
        *self.unopened.lock().unwrap() = unopened;
        // 3.1: a Book that only events before the served ones name stays unknown.
        self.check_history(wallet).await;
        Ok(whole)
    }

    async fn discover_extended(&self, wallet: &[u8; 64]) {
        let candidates = self.unopened.lock().unwrap().clone();
        let mut unopened = Vec::new();
        for event in candidates {
            let book = event.source;
            if self.books.lock().unwrap().contains(&book) {
                continue;
            }
            let Some(opening) = ExtendedStream::from_event(book, &event.data) else {
                continue;
            };
            let terms = opening
                .load(
                    book,
                    |account| async move { self.opening_data(&account).await },
                )
                .await
                .ok()
                .flatten()
                .and_then(|init| opening.terms(&init));
            match terms {
                Some(terms)
                    if terms.buyer_wallet.0 == *wallet || terms.seller.wallet.0 == *wallet =>
                {
                    // The per-Book read still checks the Book.
                    self.follow_book(book);
                }
                Some(_) => {}
                None => unopened.push(event),
            }
        }
        *self.unopened.lock().unwrap() = unopened;
    }

    fn observe_book(&self, query: &mut Query, event: &Event) {
        if query.book && !query.canonical_book && event.name == "tee.book.created" {
            query.canonical_book =
                crate::state::created_book(&event.data).is_some_and(|(name, flags)| {
                    k1::book(&self.settings.packages, &self.settings.gosh, name, flags)
                        == query.account
                });
        }
    }

    /// Check the seller-only view before it derives Wallet, Service, Order and Book facts.
    fn seller_event(&self, seller: &SellerEvents, query: &mut Query, event: &mut Event) -> bool {
        if is_sandbox_order_event(&event.name) {
            let Some(order) = &query.sandbox_order else {
                return false;
            };
            if event.name == sandbox::ORDER_CREATED {
                sandbox::open_created(event, order);
            }
            return true;
        }
        self.observe_book(query, event);
        !is_seller_book_event(&event.name)
            || event.data["seller_wallet"] != hex::encode(seller.wallet)
            || query.canonical_book
    }

    /// S2: a Wallet event archived after the Wallet cursor passed its position is in no later
    /// incremental read. One complete read of the Wallet's sends finds the original send of the
    /// Service `configured` event: the exact Service, the `sandbox.configure` method and the digest
    /// of the configuration, of a send that the view has not given yet. `None` leaves the Service
    /// cursor at its old position.
    async fn recover_configure_send(
        &self,
        seller: &SellerEvents,
        event: &Event,
        found: &[(String, Event)],
    ) -> Option<(String, Event)> {
        let to = hex::encode(event.source);
        let config = Some(sandbox::configure_sha256(&configured(&event.data)?));
        let sent = |row: &Value| {
            decoded(row, &seller.wallet).filter(|(_, send)| {
                send.data["to"] == to
                    && sandbox::configure_sent(&send.data) == config
                    && !found.iter().any(|(_, found)| found.id == send.id)
                    && !seller.configures.lock().unwrap().contains(&send.id)
            })
        };
        let (wallet, name) = (Some(&seller.wallet), Some("tee.wallet.sent"));
        let read = self.select_rows(wallet, name, None, None, |row| sent(row).is_some());
        read.await.ok()?.0.first().and_then(sent)
    }

    /// P19: the cursor after the newest event of `wallet` at the first call; `None` for a wallet
    /// without events. Failed reads and later calls do not move it.
    async fn pinned_tail(&self, wallet: &[u8; 64]) -> Result<Option<String>, String> {
        if let Some(after) = self.wallet_tail.get() {
            return Ok(after.clone());
        }
        // What came before the newest event decides nothing here, so no gap either.
        let (events, _) = EVENTS.split_once("gaps {").expect("the events query");
        let tail = events.replace("first: 1000", "last: 1") + "} } }";
        let variables = json!({"dapp":hex::encode(&wallet[..32]),"account":hex::encode(&wallet[32..]),"name":null,"after":null});
        let newest = self.graphql(&tail, variables).await?;
        let page = &newest["avm_events"];
        let edges = page["edges"].as_array().ok_or("invalid Wallet tail")?;
        let after = page["pageInfo"]["endCursor"].as_str().map(str::to_owned);
        if after.is_none() && !edges.is_empty() {
            return Err("missing Wallet cursor".into());
        }
        Ok(self.wallet_tail.get_or_init(|| after).clone())
    }

    // P1/P4: registration and machine history. P3/P10/P19: a sealed invoice
    // or refusal can have an old nonce. S2: preserve linked Service inputs.
    // Once the Wallet cursor exists every new send can settle a live call.
    async fn view_rows(
        &self,
        query: &mut Query,
        seller: bool,
        first: Option<Value>,
        wait: Wait,
    ) -> Result<(Pages, Vec<Gap>), String> {
        let seller = seller && self.program_view;
        let own = seller && self.wallet.get() == Some(&query.account);
        // A refresh replays rows racing the named reads with the same ids.
        if own && query.read_to.is_none() {
            if let Some(after) = self.pinned_tail(&query.account).await? {
                let (mut facts, mut gaps) = (Vec::new(), Vec::new());
                for name in ["tee.machine", "tee.registration_v2"] {
                    let account = Some(&query.account);
                    let read = self.select_pages(account, Some(name), None, None, None, |_| true);
                    let (rows, _, missing) = read.await?;
                    facts.extend(rows);
                    gaps.extend(missing);
                }
                facts.sort_by(|a, b| a["chain_order"].as_str().cmp(&b["chain_order"].as_str()));
                gaps.sort();
                return Ok(((facts, Some(after), gaps), Vec::new()));
            }
        }
        let tail = self.wallet_tail.get().cloned().flatten();
        let cold_book = seller && query.book && query.after.is_none();
        let stream = |event: &Event| {
            event.data["stream"]
                .as_str()
                .and_then(|v| decode_hex::<64>(v).ok())
        };
        // P3/P10/P19: an ended stream has no payable requests. Keep its
        // deployment, linked offer inputs and end for fees and sealed cleanup.
        // Confirm every end in the cursor-bearing read before using the hint.
        let mut ended = std::collections::BTreeSet::new();
        if cold_book {
            self.select_pages(
                Some(&query.account),
                Some("tee.stream.ended"),
                None,
                None,
                None,
                |row| {
                    if let Some((_, event)) = decoded(row, &query.account) {
                        if self.wallet.get().is_some_and(|wallet| {
                            event.data["seller_wallet"]
                                .as_str()
                                .and_then(|v| decode_hex::<64>(v).ok())
                                == Some(*wallet)
                        }) {
                            ended.extend(stream(&event));
                        }
                    }
                    false
                },
            )
            .await?;
        }
        let mut confirmed = std::collections::BTreeSet::new();
        if cold_book {
            for row in &query.unfinished.rows {
                if row["event_name"] == "tee.stream.ended" {
                    confirmed.extend(decoded(row, &query.account).and_then(|(_, e)| stream(&e)));
                }
            }
        }
        let read = self
            .pages(
                (Some(&query.account), query.name, None),
                query.after.clone(),
                first,
                |row| {
                    let name = row["event_name"].as_str().unwrap_or_default();
                    if own {
                        // P1/P4: registration and machine. W2 receipts have
                        // no transition. P19/G11: keep all new outcomes.
                        return match name {
                            "tee.registration_v2" | "tee.machine" => true,
                            // A gap before the first read holds none of this start.
                            "tee.wallet.sent" | "tee.call.failed" => {
                                row["chain_order"].as_str() > tail.as_deref()
                            }
                            _ => false,
                        };
                    }
                    if cold_book && matches!(name, "tee.request.closed" | "tee.stream.ended") {
                        if let Some(id) = decoded(row, &query.account).and_then(|(_, e)| stream(&e))
                        {
                            if name == "tee.request.closed" && ended.contains(&id) {
                                return false;
                            }
                            if name == "tee.stream.ended" && self.for_seller(row, &query.account) {
                                confirmed.insert(id);
                            }
                        }
                    }
                    if seller && query.book {
                        return self.for_seller(row, &query.account);
                    }
                    true
                },
                wait,
                &mut query.unfinished,
            )
            .await?;
        if !ended.is_subset(&confirmed) {
            return Err("incomplete Book history".into());
        }
        Ok(read)
    }

    fn for_seller(&self, row: &Value, book: &[u8; 64]) -> bool {
        let Some(wallet) = self.wallet.get() else {
            return true;
        };
        let Some((_, event)) = decoded(row, book) else {
            return false;
        };
        match event.name.as_str() {
            // B5/P7: identify the Book before using its offers. P8/P19: its
            // stored/deleted offers and P10/P18: its settled requests.
            "tee.offer.stored" | "tee.offer.deleted" | "tee.request.closed"
            | "tee.stream.ended" => event.data["seller_wallet"]
                .as_str()
                .and_then(|v| decode_hex::<64>(v).ok())
                .is_none_or(|w| w == *wallet),
            // P3/P10: follow only deals sold here. Extended terms still need
            // the account opening, so leave that decision to open_extended.
            "tee.stream.deployed" => self.deal(&event).is_none_or(|(_, _, sold)| sold),
            _ => true,
        }
    }

    /// 3.1: one read of the event view: the newest block, then
    /// the queries after their last rows, together; the rows of the deals that a book names for
    /// this wallet, and of the registrations of the sellers of a buyer's book, are read in the same
    /// read. A failed read moves no cursor.
    async fn read_with<T>(
        &self,
        spending_wallet: Option<&[u8; 64]>,
        started: impl FnOnce(),
        apply: impl FnOnce(u64, Vec<(String, Event)>) -> T,
    ) -> Result<T, String> {
        let background = self.program_view && spending_wallet.is_none();
        let mut start = self.reads.lock().await;
        if let Some((last, applied)) = *start {
            if applied {
                self.pace.wait(last, self.block_production()).await;
            } else {
                tokio::time::sleep_until(last + self.block_production()).await;
            }
        }
        // M 5.8: a failed seller read uses its own backoff.
        let read_started = Instant::now();
        *start = (!background).then_some((read_started, false));
        started();
        let block_time = self.newest_block_time().await?;
        let block_time_ms = block_time.checked_mul(1000).ok_or("invalid block time")?;
        *self.newest_read.lock().unwrap() = Some(Instant::now());
        let mut incomplete = false;
        // C6, C11: a buyer needs the deals that its disk does not name only to close them in the
        // background, so its search of the network follows its first view.
        let first = spending_wallet
            .is_some_and(|wallet| !self.spending_events.lock().unwrap().contains_key(wallet));
        if let Some(wallet) = self.wallet.get() {
            if !first && !self.discovered.load(SeqCst) {
                let whole = self.discover(wallet, spending_wallet.is_some()).await?;
                self.discovered.store(whole, SeqCst);
                incomplete |= !whole;
            }
            if spending_wallet.is_some() {
                self.discover_extended(wallet).await;
            }
        }
        let (over, mut queries): (Vec<_>, Vec<_>) = self
            .queries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .partition(|query| query.over);
        // Their ends were read before this read, so it finds the last event of each.
        let last_read: BTreeSet<[u8; 64]> = queries
            .iter()
            .filter(|query| query.ended)
            .map(|query| query.account)
            .collect();
        let seller = self.seller_events.get();
        let mut orders_after = None;
        if let Some((seller, (release, _))) =
            seller.and_then(|s| s.sandbox.as_ref().map(|r| (s, r)))
        {
            let after = seller.orders_after.lock().unwrap().clone();
            if let Ok((orders, after, gaps)) = self.orders_read(release, after).await {
                incomplete |= !gaps.is_empty();
                let after = before_missing(&gaps, after);
                for order in orders
                    .into_iter()
                    .filter(|o| o.terms.seller_wallet == seller.wallet)
                {
                    if over.iter().any(|query| query.account == order.order) {
                        continue;
                    }
                    let query = match queries.iter_mut().find(|q| q.account == order.order) {
                        Some(query) => query,
                        None => {
                            queries.push(Query::new(order.order, false));
                            queries.last_mut().unwrap()
                        }
                    };
                    query.sandbox_order = Some(Arc::new(order));
                }
                orders_after = Some(after);
            }
        }
        let is_service = |account: &[u8; 64]| {
            seller
                .and_then(|seller| seller.sandbox.as_ref())
                .is_some_and(|(_, service)| service == account)
        };
        // Read the authoritative Wallet account before the independently visible Service and orders.
        let visible = |query: &Query| is_service(&query.account) || query.sandbox_order.is_some();
        queries.sort_by_key(visible);
        let mut events = Vec::new();
        // P19: the Service configuration sends whose outcome is not read yet.
        let retained = |seller: &SellerEvents| seller.retained.lock().unwrap().clone();
        let mut sends = seller.map(retained).unwrap_or_default();
        let mut recovered = Vec::new();
        // The recovered ids that this read skips, forgotten only once the read is applied.
        let mut skipped = Vec::new();
        // The first pages of the accounts from `at` on, and how many share one request.
        let mut pages = VecDeque::new();
        let mut wallet_missing = false;
        let mut failure = None;
        let mut completed = false;
        let mut together = usize::MAX;
        let mut at = 0;
        'accounts: while at < queries.len() {
            if wallet_missing && visible(&queries[at]) {
                break;
            }
            if pages.is_empty() {
                // Clients join first pages at startup too. The seller program first
                // pins its Wallet tail and reads the Book's ends before the history.
                let known: Vec<&Query> = queries[at..]
                    .iter()
                    .take(together)
                    .take_while(|q| !self.program_view || q.after.is_some())
                    // A client starts a Book with named reads and a time window.
                    .take_while(|q| {
                        seller.is_some() || !q.book || q.after.is_some() || q.read_to.is_some()
                    })
                    .take_while(|q| q.after.is_some() == queries[at].after.is_some())
                    .take_while(|q| q.unfinished.after.is_none())
                    .take_while(|query| visible(query) == visible(&queries[at]))
                    // Those with a gap ask the same again until its events come.
                    .take_while(|q| q.gaps.is_empty() == queries[at].gaps.is_empty())
                    .collect();
                let wait = if visible(&queries[at]) {
                    Wait::Goes
                } else {
                    Wait::Rows
                };
                match self.first_pages(&known, wait).await {
                    Ok(read) if read.is_empty() => pages.push_back(None),
                    Ok(read) => pages.extend(read),
                    // One of these may fail alone, or they are too many for one request.
                    Err(error) if known.len() > 1 && error == QUERY_FAILED => {
                        together = known.len() / 2;
                        continue;
                    }
                    Err(error) if known.len() == 1 => {
                        wallet_missing |= self.wallet.get() == Some(&queries[at].account);
                        incomplete |= !visible(&queries[at]);
                        failure = Some(error);
                        at += 1;
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
            let mut query = queries[at].clone();
            let optional_page = visible(&query);
            let first = pages.pop_front().flatten();
            let wait = if optional_page {
                Wait::Goes
            } else {
                Wait::Rows
            };
            let buyer = spending_wallet.is_some();
            // The seller client lists every settlement, so it takes a Book's whole history.
            let new = query.after.is_none()
                && query.read_to.is_none()
                && (query.unfinished.after.is_none() || query.unfinished.prefix.is_some());
            let read = if seller.is_none() && query.book && new {
                self.first_rows(&mut query, block_time, &queries, buyer)
                    .await
            } else {
                self.view_rows(&mut query, !buyer, first, wait).await
            };
            let ((rows, after, mut gaps), lost) = match read {
                Ok(rows) => rows,
                // A contradiction between two complete histories invalidates this snapshot.
                Err(error) if error == "incomplete Book history" => return Err(error),
                Err(error) => {
                    queries[at].unfinished = query.unfinished;
                    wallet_missing |= self.wallet.get() == Some(&query.account);
                    incomplete |= !optional_page;
                    failure = Some(error);
                    at += 1;
                    continue;
                }
            };
            // Keep re-reading for late rows (has_read deduplicates them).
            // Only a new common loss or a gap another server may fill
            // closes ordinary admission. A partial outage always waits.
            incomplete |= !gaps.is_empty();
            if query.after.is_some() || self.program_view {
                incomplete |= lost.iter().any(|gap| !query.gaps.contains(gap));
                gaps.extend(lost);
                gaps.sort();
            } else {
                query.lost.extend(lost);
            }
            let mut account_events = Vec::new();
            let pending = std::mem::take(&mut query.pending_extended);
            let opened = pending.len();
            let rows: Vec<_> = pending
                .into_iter()
                .chain(rows)
                .enumerate()
                .filter_map(|(at, row)| {
                    decoded(&row, &query.account).map(|event| (row, event, at < opened))
                })
                .collect();
            // The events can come later than the state of an account that was just deployed.
            let mut events_of = rows.iter().map(|(_, (_, event), _)| event);
            if events_of.any(|event| event.name == dc::ACCOUNT_INIT) {
                let mut checked = self.unserved.lock().unwrap();
                checked.insert(query.account, None);
            }
            // B2, X11.1: the protected listing of an offer is an event of the same `sell`.
            let of = |event: &Event| (event.id[..32].to_vec(), event.data["provider"].to_string());
            let listed = rows.iter().map(|(_, (_, event), _)| event);
            let listed = listed.filter(|e| seller.is_none() && e.name == "tee.offer.protected");
            let listed: BTreeMap<_, _> = listed.map(|e| (of(e), e.data.clone())).collect();
            // P19, S2: what this account settles counts only with its events: without the send of
            // a `configured` this account's cursor stays at its prior position.
            let (mut settled, mut found) = (sends.clone(), Vec::new());
            // The accounts that this one names, followed once its events are applied.
            let mut named = Vec::new();
            let mut ends = Vec::new();
            let mut deleted = Vec::new();
            let mut ended = BTreeSet::new();
            // Whether events came that were missing before.
            let mut late = false;
            for (row, (order, mut event), waited) in rows {
                // Read again after what was missing: only what is no single event counts anew, in
                // its order.
                let again = !waited && query.has_read(&order);
                late |= !again && !waited && query.read_to.as_ref() >= Some(&order);
                let again =
                    again && !(late && self.program_view && crate::state::repeats(&event.name));
                if again && !query.book {
                    continue;
                }
                if let Some(seller) = seller {
                    if event.source == seller.wallet
                        && seller.recovered.lock().unwrap().contains(&event.id)
                    {
                        skipped.push(event.id);
                        continue;
                    }
                    if !self.seller_event(seller, &mut query, &mut event) {
                        continue;
                    }
                    query.ended |=
                        query.sandbox_order.is_some() && event.name == sandbox::LEASE_CLOSED;
                    if !again && !seller.settle(&mut settled, &event) {
                        // S2: the send may have been archived before the Wallet cursor.
                        let Some(sent) = self.recover_configure_send(seller, &event, &found).await
                        else {
                            at += 1;
                            continue 'accounts;
                        };
                        found.push(sent);
                    }
                }
                if (spending_wallet.is_some() || self.program_view)
                    && query.book
                    && !query.canonical_book
                {
                    self.observe_book(&mut query, &event);
                    if spending_wallet.is_some() && !query.canonical_book {
                        continue;
                    }
                }
                let mut deal = (query.book && event.name == "tee.stream.deployed")
                    .then(|| self.deal(&event))
                    .flatten()
                    .filter(|(_, mine, _)| *mine);
                if !again && query.book && event.name == "tee.stream.extended" {
                    if let Some(opening) = ExtendedStream::from_event(event.source, &event.data) {
                        match self.open_extended(&mut event, opening).await {
                            Ok(true) => deal = self.deal(&event).filter(|(_, mine, _)| *mine),
                            Ok(false) => {}
                            Err(_) => {
                                query.pending_extended.push(row);
                                continue;
                            }
                        }
                    }
                }
                if event.name == "tee.offer.stored" {
                    if let Some(listing) = listed.get(&of(&event)) {
                        event.data["protected"] = listing.clone();
                    }
                }
                // K4, Extensions X12: the initial code selection of a verifier.
                if event.name == dc::ACCOUNT_INIT && self.is_verifier(&event.source) {
                    event.data = json!({"selected_code_id": event.data["selected_code"],
                        "package": event.data["package"]});
                }
                if let Some((stream, ..)) = deal {
                    named.push(Query {
                        ended: query.ends.contains(&stream),
                        ..Query::new(stream, false)
                    });
                }
                // C1, C2: of the wallet of a seller the buyer reads its registration only, while the
                // seller has an offer or an open deal with this buyer.
                if spending_wallet.is_some() {
                    match event.name.as_str() {
                        "tee.offer.stored" => {
                            named.extend(offer_of(&event).map(|(seller, provider, signed_at)| {
                                let until = event.data["expires_at"].as_u64().unwrap_or(u64::MAX);
                                let of = (query.account, provider);
                                Query::registration(seller, of, signed_at, until)
                            }))
                        }
                        "tee.offer.deleted" => deleted.extend(offer_of(&event)),
                        _ => {}
                    }
                    if let (Some((stream, ..)), Ok(terms)) = (deal, Terms::from_event(&event)) {
                        let seller = terms.seller_wallet;
                        let known = |known: &Query| known.name.is_some() && known.account == seller;
                        if queries.iter().chain(&over).chain(&named).any(known) {
                            let of = (stream, String::new());
                            named.push(Query::registration(seller, of, None, u64::MAX));
                        }
                    }
                }
                if query.canonical_book
                    && matches!(
                        event.name.as_str(),
                        "tee.stream.ended" | "tee.stream.failed"
                    )
                {
                    let stream = event.data["stream"].as_str();
                    ends.extend(stream.and_then(|s| decode_hex::<64>(s).ok()));
                }
                if event.name == "tee.stream.ended" {
                    let stream = event.data["stream"].as_str();
                    ended.extend(stream.and_then(|s| decode_hex::<64>(s).ok()));
                }
                if !again {
                    account_events.push((order, event));
                }
            }
            let begun = query.after.is_none() || !query.gaps.is_empty();
            if self.program_view && query.canonical_book && begun {
                named.retain(|q| !ended.contains(&q.account));
            }
            for query in named {
                let same = |known: &&Query| known.account == query.account;
                if let Some(known) = queries.iter_mut().find(|known| same(&&**known)) {
                    known.ended |= query.ended;
                    known.needs.extend(query.needs);
                } else if let Some(known) = over.iter().find(same) {
                    // A seller is back; its registrations go on after the last one read. A deal that
                    // was read to its end stays over.
                    if known.name.is_some() {
                        queries.push(Query {
                            needs: query.needs,
                            ..known.clone()
                        });
                    }
                } else {
                    queries.push(query);
                }
            }
            for (seller, provider, signed_at) in deleted {
                let of = (query.account, provider);
                let known = queries.iter_mut().find(|known| known.account == seller);
                if let Some(known) = known {
                    if known.needs.get(&of).is_some_and(|(at, _)| *at == signed_at) {
                        known.needs.remove(&of);
                    }
                }
            }
            for stream in &ends {
                for known in &mut queries {
                    known.ended |= known.account == *stream;
                    known.needs.remove(&(*stream, String::new()));
                }
            }
            if query.pending_extended.is_empty() {
                query.ends.clear();
            } else {
                query.ends.extend(ends);
            }
            sends = settled;
            recovered.extend(found.iter().map(|(_, sent)| sent.id.clone()));
            events.extend(found);
            events.extend(account_events);
            // 3.1: a Book is left out without its `tee.book.created`.
            let read = seller.is_some() || spending_wallet.is_some();
            if read && query.book && !query.canonical_book {
                self.check_history(&query.account).await;
            }
            query.over = last_read.contains(&query.account) && gaps.is_empty();
            query.read_to = query.read_to.max(Some(after.clone().unwrap_or_default()));
            query.after = before_missing(&gaps, after);
            query.gaps = gaps;
            queries[at] = query;
            completed = true;
            at += 1;
        }
        self.incomplete.store(incomplete, SeqCst);
        events.sort_by(|a, b| a.0.cmp(&b.0));
        if !completed {
            if let Some(error) = failure {
                let mut shared = self.queries.lock().unwrap_or_else(|e| e.into_inner());
                for query in queries {
                    if let Some(known) = shared
                        .iter_mut()
                        .find(|q| q.account == query.account && q.book == query.book)
                    {
                        known.unfinished = query.unfinished;
                    }
                }
                return Err(error);
            }
        }
        let configures = events.iter().map(|(_, event): &(_, Event)| event);
        let configures = configures.filter(|e| sandbox::configure_sent(&e.data).is_some());
        let configures: Vec<_> = configures.map(|e| e.id.clone()).collect();
        let applied = apply(block_time_ms, events);
        let mut shared = self.queries.lock().unwrap_or_else(|e| e.into_inner());
        for mut query in queries {
            let mut needs = query.needs.values();
            query.over |= query.name.is_some() && needs.all(|(_, until)| *until <= block_time);
            match shared
                .iter_mut()
                .find(|known| known.account == query.account)
            {
                Some(known) if known.book == query.book => {
                    known.after = query.after;
                    known.unfinished = query.unfinished;
                    known.read_to = query.read_to;
                    known.gaps = query.gaps;
                    known.lost = query.lost;
                    known.results_from = query.results_from;
                    known.canonical_book = query.canonical_book;
                    known.sandbox_order = query.sandbox_order;
                    known.pending_extended = query.pending_extended;
                    known.ends = query.ends;
                    known.ended = query.ended;
                    known.over = query.over;
                    known.needs = query.needs;
                }
                Some(_) => {}
                None => {
                    shared.push(query);
                }
            }
        }
        // B5 and S5: the final gap-free read has delivered every row.
        // Named registrations can still be followed again on a new sale.
        if self.program_view {
            shared.retain(|query| !query.over || query.name.is_some());
        }
        if let Some(seller) = seller {
            let mut ids = seller.recovered.lock().unwrap();
            for id in &skipped {
                ids.remove(id);
            }
            ids.extend(recovered);
            seller.configures.lock().unwrap().extend(configures);
            *seller.retained.lock().unwrap() = sends;
        }
        if let (Some(seller), Some(after)) = (seller, orders_after) {
            *seller.orders_after.lock().unwrap() = after;
        }
        *start = Some((read_started, true));
        Ok(applied)
    }

    /// 3.1: finds out once whether no Block Manager has the first events of `account`; a failed read
    /// decides nothing. The history of a deployed account begins with `avm.account.init`.
    async fn check_history(&self, account: &[u8; 64]) {
        if self.unserved.lock().unwrap().contains_key(account) {
            return;
        }
        let Ok((state, _)) = self.account_rent(account).await else {
            return;
        };
        let [dapp, id] = [&account[..32], &account[32..]].map(hex::encode);
        let lost = matches!(state, Account::Initialized { .. })
            && self.first_event(&dapp, &id).await.is_empty();
        let reason = lost.then(|| {
            let account = address(account);
            format!("{account}: no Block Manager that answers has its first events")
        });
        // The seller program has no other place for it; a buyer's is `view_error`.
        if let (Some(reason), Some(_)) = (&reason, self.seller_events.get()) {
            eprintln!("{reason}");
        }
        self.unserved.lock().unwrap().insert(*account, reason);
    }

    /// 3.1: why the view has no whole history of `account`, such as a Book that it leaves out: no
    /// Block Manager has its first events.
    pub fn unserved(&self, account: &[u8; 64]) -> Option<String> {
        self.unserved.lock().unwrap().get(account).cloned()?
    }

    /// Why the last `next_spending_events` failed or, after one that succeeded, why its view leaves a
    /// Book out (`unserved`); none without either.
    pub fn view_error(&self) -> Option<String> {
        let failed = self.view_error.lock().unwrap().clone();
        let checked = self.unserved.lock().unwrap();
        failed.or_else(|| checked.values().flatten().next().cloned())
    }

    /// Why the message of the last `send` had no effect: the node refused it, or the AVM SDK did not
    /// start. None after a message that may run.
    pub fn send_error(&self) -> Option<String> {
        self.send_error.lock().unwrap().clone()
    }

    /// C11, X1, W1: the retained Buyer view, including finalized Wallet sends.
    pub async fn next_spending_events(&self, wallet: &[u8; 64]) -> Result<ChainUpdate, String> {
        let read = self.read_with(
            Some(wallet),
            || {},
            |time, events| {
                let mut views = self.spending_events.lock().unwrap();
                let retained = views.entry(*wallet).or_default();
                retained.block_time_ms = retained.block_time_ms.max(time);
                for (order, event) in events {
                    let deal = self.deal(&event);
                    // X11.1: an extended deploy whose terms are not open does not name its wallets.
                    let extended = || {
                        let opening = ExtendedStream::from_event(event.source, &event.data);
                        let opening = opening.filter(|_| event.name == "tee.stream.extended")?;
                        Some((opening.stream, true, false))
                    };
                    match deal.or_else(extended) {
                        Some((stream, false, _)) => {
                            retained.foreign.insert(hex::encode(stream));
                        }
                        Some((stream, ..)) => {
                            let at = (order.clone(), event.block_time);
                            retained.opened.insert(hex::encode(stream), at);
                        }
                        None => {}
                    }
                    // Missing events come later, each in its place.
                    let place = (order, event.id.clone());
                    retained.events.insert(place, event);
                }
                self.forget_results(retained);
                ChainUpdate {
                    events: retained.events.values().cloned().collect(),
                    block_time_ms: retained.block_time_ms,
                }
            },
        );
        let mut read = read.await;
        if let Ok(update) = &mut read {
            self.mark_incomplete(wallet, &mut update.events);
        }
        *self.view_error.lock().unwrap() = read.as_ref().err().cloned();
        read
    }

    /// 3.1: gives the end of each deal of `wallet` the field `INCOMPLETE` if the results of its Book
    /// were read only from a time after its opening, or a part of the history of the Book or of the
    /// deal is missing between its opening and its end.
    fn mark_incomplete(&self, wallet: &[u8; 64], events: &mut [Event]) {
        let queries = self.queries.lock().unwrap_or_else(|e| e.into_inner());
        let views = self.spending_events.lock().unwrap();
        let Some(view) = views.get(wallet) else {
            return;
        };
        for event in events {
            if event.name != "tee.stream.ended" {
                continue;
            }
            let stream = event.data["stream"].as_str().unwrap_or_default();
            let Some((opening, time)) = view.opened.get(stream) else {
                continue;
            };
            let account = decode_hex::<64>(stream).ok();
            let mut of = queries
                .iter()
                .filter(|query| query.account == event.source || Some(query.account) == account);
            let missing = |(after, before): &Gap| *after < event.chain_order && before > opening;
            if of.any(|query| {
                *time < query.results_from || query.gaps.iter().chain(&query.lost).any(missing)
            }) {
                event.data[INCOMPLETE] = json!(true);
            }
        }
    }

    /// C1, N2: drops the results of other buyers' requests from before the last `RANK_WINDOW`.
    fn forget_results(&self, retained: &mut Spending) {
        let parameters = k1::parameters(&self.settings.packages, &self.settings.gosh);
        let tuning = |e: &&Event| e.source == parameters && e.name == "tee.params.tuning";
        let tuning = retained.events.values().rev().find(tuning);
        let Some(window) = tuning.and_then(rank_window) else {
            return;
        };
        let since = (retained.block_time_ms / 1000).saturating_sub(window);
        let foreign = &retained.foreign;
        retained.events.retain(|_, event| {
            event.name != "tee.request.closed"
                || event.block_time >= since
                || event.data["stream"]
                    .as_str()
                    .is_none_or(|stream| !foreign.contains(stream))
        });
    }
}

#[async_trait]
impl Chain for NetworkChain {
    fn network_id(&self) -> Option<[u8; 32]> {
        Some(NetworkChain::network_id(self))
    }

    /// G8, X1: the stream's SHELL balance in the Block Manager account read.
    async fn stream_balance(&self, stream: [u8; 64]) -> Option<u128> {
        match self.account_rent(&stream).await.ok()?.0 {
            Account::Initialized { shell } => Some(shell),
            _ => None,
        }
    }

    async fn close_funding(&self, stream: [u8; 64], now: u64) -> Option<u128> {
        let (boc, _) = self.account_boc(&stream).await.ok()??;
        let (account, rent, data) = read_account(&boc, &stream[32..])?;
        let Account::Initialized { shell } = account else {
            return None;
        };
        crate::stream_opening::close_funding(data, shell, &rent?, now)
    }

    async fn funds(&self, account: [u8; 64]) -> Option<Funds> {
        let (boc, _) = self.account_boc(&account).await.ok()??;
        match read_account(&boc, &account[32..])? {
            (Account::Initialized { shell }, Some(rent), data) => {
                Some(Funds::new(shell, rent, data))
            }
            _ => None,
        }
    }

    async fn wallet_binding(
        &self,
        address: [u8; 64],
    ) -> Result<([u8; 32], Option<[u8; 32]>), String> {
        let (state, auth) = self.wallet_state_at(&address).await?;
        Ok((
            state.key,
            (auth.operational_key != [0; 32]).then_some(auth.operational_key),
        ))
    }

    async fn working_balance(&self) -> Result<Option<String>, String> {
        self.read_working_balance().await?
    }

    fn wallet_public_key(&self, wallet: &[u8]) -> Result<[u8; 32], String> {
        wallet_public(wallet)
    }
    fn wallet_address(&self, id: &[u8; 32]) -> Option<[u8; 64]> {
        let address = tee_market_api::k1::wallet(&self.market()?, id).0;
        self.bind_wallet(address).ok()?;
        Some(address)
    }
    fn observe_seller(
        &self,
        wallet: [u8; 64],
        key: &[u8; 32],
        sandbox: Option<&sandbox_records::NetworkRelease>,
    ) {
        let sandbox = sandbox.and_then(|release| {
            let address = sandbox::service_address(release, key).ok()?;
            self.follow(address);
            Some((*release, address))
        });
        let first = self.seller_events.set(SellerEvents {
            wallet,
            sandbox,
            orders_after: Mutex::new(None),
            retained: Mutex::default(),
            recovered: Mutex::default(),
            configures: Mutex::default(),
            reconnected: AtomicBool::new(false),
        });
        if first.is_err() {
            if let Some(seller) = self.seller_events.get() {
                seller.reconnected.store(true, SeqCst);
            }
        }
    }

    fn book_address(&self, model: &str, method: u64) -> Option<[u8; 64]> {
        tee_market_api::ModelName::new(model.as_bytes())?;
        Some(k1::book(
            &self.settings.packages,
            &self.settings.gosh,
            model,
            method,
        ))
    }

    fn owned_accounts(&self, wallet: &[u8; 64], key: &[u8; 32]) -> Vec<[u8; 64]> {
        let service = self.service.as_ref();
        let service = service.and_then(|release| sandbox::service_address(release, key).ok());
        boosts_account(self.market(), wallet)
            .into_iter()
            .chain(service)
            .collect()
    }

    async fn active_balance(&self, address: [u8; 64]) -> Result<Option<(u128, u128)>, String> {
        let funds = self.contract_funds(&address).await?;
        Ok(funds.map(|(shell, rent)| (shell, rent.due)))
    }

    async fn never_ran(&self, wallet: &[u8; 64], nonce: u64, to: &[u8; 64]) -> bool {
        NetworkChain::never_ran(self, wallet, nonce, to).await == Ok(true)
    }

    fn waiting_for_effect(&self, waiting: bool) {
        self.pace.waiting(waiting);
    }

    fn cursors_advanced(&self) -> bool {
        !self.incomplete()
    }

    fn newest_block_age(&self) -> Duration {
        let read = *self.newest_read.lock().unwrap();
        read.map_or(Duration::ZERO, |read| read.elapsed())
    }

    async fn wallet_shortfall(
        &self,
        wallet: [u8; 64],
        cost: u128,
    ) -> Result<Option<(u128, u128)>, String> {
        self.send_shortfall(&wallet, cost, false).await
    }

    async fn wallet_balance(&self, wallet: [u8; 64]) -> Option<u128> {
        match self.account_rent(&wallet).await.ok()?.0 {
            Account::Uninitialized { shell } | Account::Initialized { shell } => Some(shell),
            Account::Absent => None,
        }
    }

    async fn restored_calls(&self, nonces: &[u64]) -> Result<Vec<Event>, String> {
        if !self.program_view {
            return Ok(Vec::new());
        }
        let wallet = self.wallet.get().ok_or("missing seller wallet")?;
        // P19: pin the boundary before recovering old calls or issuing the
        // first new one. Neither a recovery retry nor a failed view moves it.
        self.pinned_tail(wallet).await?;
        if nonces.is_empty() {
            return Ok(Vec::new());
        }
        let mut calls = Vec::new();
        // P3/P10: the nonces in sealed state become known only after the
        // miner has accepted its first body. P19 needs each matching send
        // and the exact native failure if any.
        for name in ["tee.wallet.sent", "tee.call.failed"] {
            // What is missing leaves only its own call open.
            let read = self.select_pages(Some(wallet), Some(name), None, None, None, |row| {
                let own = |event: &Event| {
                    let nonce = event.data["nonce"].as_u64();
                    nonce.is_some_and(|nonce| nonces.contains(&nonce))
                };
                calls.extend(decoded(row, wallet).filter(|(_, event)| own(event)));
                false
            });
            read.await?;
        }
        calls.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(calls.into_iter().map(|(_, event)| event).collect())
    }

    fn incomplete(&self) -> bool {
        self.incomplete.load(SeqCst)
    }

    async fn next_events(&self) -> Result<ChainUpdate, String> {
        self.read_with(
            None,
            || {},
            |time, events| {
                let mut update = in_order(time, events);
                let Some(seller) = self.seller_events.get() else {
                    return update;
                };
                if seller.reconnected.swap(false, SeqCst) {
                    // P19: a reconnecting Seller client reads the unresolved sends again.
                    let retained = seller.retained.lock().unwrap();
                    let mut events: Vec<Event> = retained
                        .iter()
                        .filter(|sent| update.events.iter().all(|event| event.id != sent.id))
                        .cloned()
                        .collect();
                    events.append(&mut update.events);
                    update.events = events;
                }
                update
            },
        )
        .await
    }

    /// P7, B5: the view follows `book` from its first row, at once when it
    /// follows the books already, else from the Wallet address on.
    fn follow_book(&self, book: [u8; 64]) {
        let mut books = self.books.lock().unwrap_or_else(|e| e.into_inner());
        if books.contains(&book) {
            return;
        }
        books.push(book);
        if self.wallet.get().is_some() {
            let mut queries = self.queries.lock().unwrap_or_else(|e| e.into_inner());
            if !promote_book_query(&mut queries, book) {
                queries.push(Query::new(book, true));
            }
        }
    }

    async fn read_view(
        &self,
        started: &mut (dyn FnMut() + Send),
        apply: &mut (dyn FnMut(ChainUpdate) + Send),
    ) -> Result<(), String> {
        let apply = |time, events| apply(in_order(time, events));
        self.read_with(None, started, apply).await
    }

    async fn operator_send_funded(
        &self,
        wallet: &[u8],
        nonce: u64,
        call: WalletCall,
        fuel: u128,
    ) -> (u64, Result<(), SendError>) {
        self.send_recorded_with_fuel(wallet, nonce, call, fuel, &mut |_| Ok(()))
            .await
    }

    async fn operator_send(
        &self,
        wallet: &[u8],
        nonce: u64,
        call: WalletCall,
    ) -> (u64, Result<(), SendError>) {
        self.send_operator_call(wallet, nonce, call).await
    }

    async fn wallet_send(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        call: WalletCall,
    ) -> Result<(), SendError> {
        let fuel = call
            .receiver_fuel()
            .map_err(|_| SendError::Refused("invalid wallet call".into()))?;
        self.wallet_send_with_fuel(wallet, nonce_ms, call, fuel)
            .await
    }

    async fn wallet_send_with_fuel(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        call: WalletCall,
        fuel: u128,
    ) -> Result<(), SendError> {
        let body = call
            .send_body(fuel)
            .map_err(|_| SendError::Refused("invalid wallet call".into()))?;
        // The ACAB adds the length of the body (G12).
        self.send(wallet, nonce_ms, &body[4..]).await
    }

    async fn code_upgrade(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        to: [u8; 64],
        code: &tee_market_api::StreamCode,
    ) -> Result<(), SendError> {
        let signer = SigningKey::from_bytes(&*seed(wallet).map_err(SendError::Refused)?);
        let from = self
            .authorized_address(wallet)
            .await
            .map_err(SendError::Refused)?;
        let fuel = tee_market_api::FUEL;
        let (method, body) = crate::update::upgrade_call(&from, &to, code, fuel);
        let call = Ingress {
            deploy: false,
            method,
            nonce: nonce_ms,
        };
        let created_at = u32::try_from(nonce_ms / 1000).unwrap_or(u32::MAX);
        let sent = self.submit(&signer, &from, call, created_at, &body);
        consumed(&sent.await?)
    }

    async fn message_status(&self, node: &str, message_hash: &str) -> Option<String> {
        status_refusal(&self.node_status(node, message_hash).await?)
    }

    /// P7, K1: the actual account at the model's book address, from its last finalized state.
    async fn book_account(&self, model: &str, method: u64) -> Result<BookAccount, String> {
        tee_market_api::ModelName::new(model.as_bytes()).ok_or("invalid canonical model name")?;
        let settings = &self.settings;
        let book = k1::book(&settings.packages, &settings.gosh, model, method);
        Ok(match self.account_rent(&book).await?.0 {
            Account::Absent => BookAccount::Absent,
            Account::Uninitialized { shell } => BookAccount::Uninitialized { shell },
            Account::Initialized { .. } => BookAccount::Initialized,
        })
    }

    fn market(&self) -> Option<tee_market_api::Shared> {
        let settings = &self.settings;
        tee_market_api::k1::shared_from_init(&settings.gosh, settings.packages.as_ref())
    }

    async fn selected_code(
        &self,
        verifier: [u8; 64],
        selected: code::Selected,
    ) -> Option<Arc<[u8]>> {
        self.running_code(&verifier, selected).await
    }

    async fn earlier_code(&self, selected: code::Selected) -> Option<Arc<[u8]>> {
        NetworkChain::earlier_code(self, selected).await
    }

    async fn native_account(&self, account: [u8; 64]) -> Result<Option<NativeAccount>, String> {
        native(self.account_boc(&account).await?, &account)
    }

    async fn account_events(
        &self,
        account: [u8; 64],
        name: &str,
        from: u64,
        nonce: Option<u64>,
    ) -> Result<Vec<Event>, String> {
        let (rows, _) = self
            .rows(Some(&account), Some(name), Some(from), None)
            .await?;
        let events = rows.iter().filter_map(|row| decoded(row, &account));
        let events = events.map(|(_, event)| event);
        Ok(events
            .filter(|event| nonce.is_none() || event.data["nonce"].as_u64() == nonce)
            .collect())
    }

    async fn block_seq_no(&self) -> Result<u64, String> {
        let seq_no = self.newest().await?["seq_no"].as_u64();
        seq_no.ok_or("invalid newest block".into())
    }

    /// X1: whether the account is initialized in its last finalized state.
    async fn initialized(&self, account: [u8; 64]) -> Result<bool, String> {
        let (account, _) = self.account_rent(&account).await?;
        Ok(matches!(account, Account::Initialized { .. }))
    }

    /// P7, K2: the approved fixed opening funding of a Book.
    async fn book_init_funding(&self) -> Result<u128, String> {
        Ok(tee_market_api::BOOK_START)
    }

    /// P7, K1, K2: the external deploy of the model's book over its published code, signed with
    /// the seller's key: the salt of its model, the package ids as its init data and the GOSH
    /// DApp as its owner; the money at its address pays it.
    async fn deploy_book(&self, wallet: &[u8], model: &str, method: u64) -> Result<(), SendError> {
        self.check_signer(wallet)
            .await
            .map_err(SendError::Refused)?;
        let seed = seed(wallet).map_err(SendError::Refused)?;
        let settings = &self.settings;
        if tee_market_api::ModelName::new(model.as_bytes()).is_none() {
            return Err(SendError::Refused("invalid canonical model name".into()));
        }
        let salt = k1::book_salt(model, method);
        let market = self
            .market()
            .ok_or_else(|| SendError::Refused("invalid market packages".into()))?;
        self.deploy_committed(
            &seed,
            &settings.book,
            &market.ids.packages.book,
            &salt,
            settings.packages.as_ref(),
            Some(&settings.gosh),
        )
        .await
    }
}

/// P19, AVM SDK `statuses-and-errors.md`: the outcome of a network command that did not end
/// `consumed` and final. Only the node's own code under `refused` or `failed` shows that the
/// node did not consume the message; the SDK also puts an HTTP error there, and `not_final` or
/// no outcome shows nothing.
fn send_error(stdout: &[u8]) -> SendError {
    let reply: Value = serde_json::from_slice(stdout).unwrap_or_default();
    let outcome = &reply["outcome"];
    let refused = matches!(
        (
            outcome["status"].as_str(),
            outcome["error"]["code"].as_str()
        ),
        (
            Some("refused" | "failed"),
            Some(
                "MESSAGE_REJECTED"
                    | "MESSAGE_EXPIRED"
                    | "WRONG_PRODUCER"
                    | "NOT_BLOCK_PRODUCER"
                    | "THREAD_MISMATCH"
            )
        ) | (
            Some("refused"),
            Some("INVALID_MESSAGE" | "BM_TOKEN_REQUIRED" | "INVALID_BM_TOKEN" | "QUEUE_OVERFLOW")
        )
    );
    if refused {
        return SendError::Refused(outcome_error(outcome));
    }
    SendError::Unknown {
        message_hash: outcome["message_hash"].as_str().map(str::to_owned),
        node: node(outcome),
    }
}

/// Whether the message of this outcome of `submit` was consumed and is final, or the error.
fn consumed(outcome: &[u8]) -> Result<(), SendError> {
    let reply: Value = serde_json::from_slice(outcome).unwrap_or_default();
    let status = &reply["outcome"];
    if status["status"] == "consumed" && status["error"].is_null() {
        return Ok(());
    }
    Err(send_error(outcome))
}

/// What an external message asks of its address and its ingress nonce.
struct Ingress {
    deploy: bool,
    method: u64,
    nonce: u64,
}

impl Ingress {
    /// A deploy. Its nonce 1 is the first of the key to the address, so the network takes one such
    /// message.
    fn deploy(method: u64) -> Self {
        Self {
            deploy: true,
            method,
            nonce: 1,
        }
    }
}

/// AVM `message-format.md`: a signed external message and its hash.
fn signed_external(
    signer: &SigningKey,
    config: &avm_config::AvmExecutionConfig,
    address: &[u8; 64],
    ingress: &Ingress,
    fuel: u128,
    (created_at, expire_at): (u32, u32),
    body: &[u8],
) -> Option<(Vec<u8>, [u8; 32])> {
    use avm_message_codec::{external_signed_payload_hash, message_hash, parse_message_view};
    use ed25519_dalek::Signer;
    // External, signed, with the deploy flag of a deploy, no money.
    let mut bytes = vec![1, if ingress.deploy { 3 } else { 1 }, 0, 0];
    bytes.extend(u32::try_from(body.len()).ok()?.to_le_bytes());
    bytes.extend(ingress.method.to_le_bytes());
    bytes.extend(fuel.to_le_bytes());
    bytes.extend(ingress.nonce.to_le_bytes());
    bytes.extend(created_at.to_le_bytes());
    bytes.extend(expire_at.to_le_bytes());
    bytes.extend(address);
    bytes.extend(signer.verifying_key().to_bytes());
    bytes.extend(64u16.to_le_bytes());
    bytes.resize(192, 0);
    bytes.extend(body);
    let signature = bytes.len();
    bytes.resize(signature + 64, 0);
    let avm_message_codec::MessageView::External(unsigned) =
        parse_message_view(&bytes, config).ok()?
    else {
        return None;
    };
    let digest = external_signed_payload_hash(&unsigned, config);
    bytes[signature..].copy_from_slice(&signer.sign(&digest).to_bytes());
    let hash = message_hash(&parse_message_view(&bytes, config).ok()?);
    Some((bytes, hash))
}

/// The committed code of published artifacts.
fn committed_code(
    package: &[u8; 32],
    artifacts: &BookArtifacts,
) -> Result<tee_market_api::StreamCode, SendError> {
    let hash = |path: &Path| {
        std::fs::read(path)
            .map(|bytes| *blake3::hash(&bytes).as_bytes())
            .map_err(|error| SendError::Refused(format!("{}: {error}", path.display())))
    };
    let (wasm, descriptor) = (hash(&artifacts.wasm)?, hash(&artifacts.descriptor)?);
    Ok(tee_market_api::k1::selected_code(
        package,
        &wasm,
        &descriptor,
    ))
}

/// K1: the address of a deploy over committed code, its own DApp, and the message's body.
fn committed_deploy(
    code: &tee_market_api::StreamCode,
    owner: &[u8; 32],
    salt: &[u8],
    init: &[u8],
) -> ([u8; 64], Vec<u8>) {
    let account = tee_market_api::k1::account_id(&code.package_id, owner, salt, init);
    let mut address = [0; 64];
    address[..32].copy_from_slice(&account);
    address[32..].copy_from_slice(&account);
    let envelope = tee_market_api::k1::deploy_envelope(code, owner, salt, init);
    (address, envelope)
}

/// The call of a test network's open SHELL minter (AVM SDK `shellnet-shell-minter.acab`): it sends
/// `amount` to the address `to` with the FUEL reserve of a wallet's `receive`.
fn mint_call(to: &[u8; 64], amount: u128, nonce: u64) -> (Ingress, Vec<u8>) {
    let receive = crate::method_id("wallet.receive").to_le_bytes();
    let (amount, fuel) = (
        amount.to_le_bytes(),
        tee_market_api::RECEIVE_FUEL.to_le_bytes(),
    );
    let call = Ingress {
        deploy: false,
        method: crate::method_id("shellnet.mint"),
        nonce,
    };
    (call, [&to[..], &amount, &fuel, &receive].concat())
}

/// The system's time in seconds, in which an external message is created and expires.
fn unix_s() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |now| now.as_secs() as u32)
}

/// One connection of the AVM SDK's network client to a node origin, over TLS for `https`.
fn node_connection(
    origin: &str,
    roots: rustls::RootCertStore,
    deadline: std::time::Instant,
) -> io::Result<Box<dyn avm_network_client::Connection>> {
    use avm_network_client::Connection;
    use std::net::{TcpStream, ToSocketAddrs};
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid node origin");
    let url: reqwest::Url = origin.parse().map_err(|_| invalid())?;
    let host = url.host_str().ok_or_else(invalid)?;
    let port = url.port_or_known_default().ok_or_else(invalid)?;
    let left = || deadline.saturating_duration_since(std::time::Instant::now());
    let mut opened = Err(invalid());
    for address in (host, port).to_socket_addrs()? {
        opened = TcpStream::connect_timeout(&address, left());
        if opened.is_ok() {
            break;
        }
    }
    let mut socket = opened?;
    if url.scheme() == "http" {
        return Ok(Box::new(socket));
    }
    socket.set_io_timeout(left())?;
    let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|_| invalid())?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut session =
        rustls::ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
    // A failed TLS handshake cannot have carried the POST.
    while session.is_handshaking() {
        socket.set_io_timeout(left())?;
        session.complete_io(&mut socket)?;
    }
    Ok(Box::new(TlsNode(rustls::StreamOwned::new(session, socket))))
}

struct TlsNode(rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>);

impl io::Read for TlsNode {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl io::Write for TlsNode {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write(buffer)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl avm_network_client::Connection for TlsNode {
    fn set_io_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        avm_network_client::Connection::set_io_timeout(&mut self.0.sock, timeout)
    }
}

/// AVM SDK `network.md`: the node that the outcome names, its `url` without `/v2/avm/messages`.
fn node(outcome: &Value) -> Option<String> {
    let url = outcome["url"].as_str()?;
    Some(url.strip_suffix("/v2/avm/messages")?.to_owned())
}

/// P19, AVM SDK `statuses-and-errors.md`: the node's text of a `network-status` answer that the
/// message left the queue without being consumed. A node that does not know the message answers
/// 404, which decides nothing.
fn status_refusal(stdout: &[u8]) -> Option<String> {
    let reply: Value = serde_json::from_slice(stdout).unwrap_or_default();
    if reply["outcome"]["http_status"].as_u64() == Some(404) {
        return None;
    }
    match send_error(stdout) {
        SendError::Refused(text) => Some(text),
        SendError::Unknown { .. } => None,
    }
}

fn outcome_error(outcome: &Value) -> String {
    match outcome["error"]["message"].as_str() {
        Some(message) => message.to_owned(),
        None => format!(
            "network call {}",
            outcome["status"].as_str().unwrap_or("failed")
        ),
    }
}

impl NetworkChain {
    /// GOSH Sandbox §2: the customer's committed-code external deploy of its order, signed with
    /// the order's own `customer_key` (owner_id = that key, nonce 1), with this salt and the exact
    /// canonical init bytes. The order contract checks the signature; the Wallet, whose key can be
    /// another, only pays.
    pub async fn deploy_order(
        &self,
        customer_key: &[u8],
        artifacts: &BookArtifacts,
        package: &[u8; 32],
        salt: &[u8],
        init: &[u8],
    ) -> Result<(), SendError> {
        let seed = seed(customer_key).map_err(SendError::Refused)?;
        self.deploy_committed(&seed, artifacts, package, salt, init, None)
            .await
    }

    /// Anyone may submit the inert owner-bound Init.
    pub async fn init_wallet(
        &self,
        descriptor: WalletDescriptor,
        seed: &[u8; 32],
    ) -> Result<(), SendError> {
        let shared = self
            .market()
            .ok_or_else(|| SendError::Refused("invalid market".into()))?;
        let code = committed_code(&shared.ids.packages.wallet, &self.wallet_artifacts())?;
        let address = descriptor.address(&shared);
        let body = descriptor.deploy(&shared, &code)?;
        let funding = self.wallet_init_funding();
        match self.account(&address).await.map_err(SendError::Refused)? {
            Account::Uninitialized { shell } if shell >= funding => {}
            Account::Uninitialized { shell } => {
                return Err(SendError::Refused(format!(
                    "the Wallet holds {shell} of the {funding} required SHELL base units"
                )))
            }
            _ => {
                return Err(SendError::Refused(
                    "expected an uninitialized Wallet".into(),
                ))
            }
        }
        self.consumed(
            &SigningKey::from_bytes(seed),
            &address,
            Ingress::deploy(tee_market_api::wallet_account::INIT_MULTISIG),
            &body,
        )
        .await
    }

    pub async fn create_wallet(
        &self,
        descriptor: WalletDescriptor,
        seed: &[u8; 32],
        code: &tee_market_api::StreamCode,
        minter: &[u8; 64],
        amount: u128,
    ) -> Result<[u8; 64], SendError> {
        let signer = SigningKey::from_bytes(seed);
        let shared = self
            .market()
            .ok_or_else(|| SendError::Refused("invalid market".into()))?;
        let address = descriptor.address(&shared);
        let envelope = descriptor.deploy(&shared, code)?;
        let funding = self.wallet_init_funding();
        if amount < funding {
            let text = format!("the Init of a wallet needs {funding} SHELL base units");
            return Err(SendError::Refused(text));
        }
        let held = match self.account(&address).await.map_err(SendError::Refused)? {
            Account::Initialized { .. } => {
                self.operational_key(&address)
                    .await
                    .map_err(SendError::Refused)?;
                return Ok(address);
            }
            Account::Uninitialized { shell } => shell,
            Account::Absent => 0,
        };
        if held < amount {
            let (call, body) = mint_call(&address, amount - held, u64::from(unix_s()) * 1_000);
            let sent = self.consumed(&signer, minter, call, &body).await;
            self.reached(
                &address,
                sent,
                None,
                |account| matches!(account, Account::Uninitialized { shell } if *shell >= amount),
            )
            .await?;
        }
        let init = Ingress::deploy(tee_market_api::wallet_account::INIT_MULTISIG);
        let sent = self.consumed(&signer, &address, init, &envelope).await;
        // An Init that fails keeps its fee and leaves the address without code.
        let ended = |account: &Account| match account {
            Account::Initialized { .. } => true,
            Account::Uninitialized { shell } => *shell < amount,
            Account::Absent => false,
        };
        match self.reached(&address, sent, None, ended).await? {
            Some(Account::Initialized { .. }) => {
                self.operational_key(&address)
                    .await
                    .map_err(SendError::Refused)?;
                Ok(address)
            }
            _ => Err(SendError::Refused("the wallet's Init failed".into())),
        }
    }

    /// Shellnet's funding script follows the native outcome of this Wallet Init.
    pub async fn submit_wallet_init(
        &self,
        descriptor: WalletDescriptor,
        seed: &[u8; 32],
        code: &tee_market_api::StreamCode,
        created_at: u32,
    ) -> Result<Vec<u8>, SendError> {
        let signer = SigningKey::from_bytes(seed);
        let shared = self
            .market()
            .ok_or_else(|| SendError::Refused("invalid market".into()))?;
        let address = descriptor.address(&shared);
        let envelope = descriptor.deploy(&shared, code)?;
        let init = Ingress::deploy(tee_market_api::wallet_account::INIT_MULTISIG);
        self.submit(&signer, &address, init, created_at, &envelope)
            .await
    }

    /// One external message signed and sent in this process; consumed and final, or the error.
    async fn consumed(
        &self,
        signer: &SigningKey,
        address: &[u8; 64],
        ingress: Ingress,
        body: &[u8],
    ) -> Result<(), SendError> {
        let sent = self.submit(signer, address, ingress, unix_s(), body);
        consumed(&sent.await?)
    }

    /// Signs one external message in this process and sends it with the AVM SDK's network client
    /// (`submit_to_nodes`): the native outcome as the SDK reports it.
    async fn submit(
        &self,
        signer: &SigningKey,
        address: &[u8; 64],
        ingress: Ingress,
        created_at: u32,
        body: &[u8],
    ) -> Result<Vec<u8>, SendError> {
        self.submit_after(signer, address, ingress, created_at, body, (None, |_| {}))
            .await
    }

    /// The SDK command and the in-process codec sign the same inputs.
    /// Continue a queued SDK submission only when the exact hashes agree.
    async fn submit_after(
        &self,
        signer: &SigningKey,
        address: &[u8; 64],
        ingress: Ingress,
        created_at: u32,
        body: &[u8],
        (first, handed): (Option<Value>, impl FnOnce([u8; 32]) + Send),
    ) -> Result<Vec<u8>, SendError> {
        let settings = &self.settings;
        let mut config = avm_config::network_execution_config([0; 32]);
        if let Some(network_id) = settings.network_id {
            config.system.network_id = network_id;
        }
        let expire_at = created_at.saturating_add(crate::state::EXTERNAL_EXPIRE_S as u32);
        let wallet_call = ingress.method == crate::method_id("wallet.send");
        let fuel = match ingress.deploy {
            true => DEPLOY_FUEL,
            false if wallet_call => tee_market_api::wallet_send_fuel(&body[4..]),
            false => external_fuel(body.len()),
        };
        let times = (created_at, expire_at);
        let (message, hash) =
            signed_external(signer, &config, address, &ingress, fuel, times, body)
                .ok_or_else(|| SendError::Refused("invalid external message".into()))?;
        if let Some(reply) = &first {
            if reply["message_hash"] != hex::encode(hash) {
                // Preserve the command's original correlation when this
                // process cannot prove byte identity. No copy was posted.
                return Ok(json!({"outcome":reply}).to_string().into_bytes());
            }
        }
        let mut nodes = settings.nodes.clone();
        if let Some(at) = first.as_ref().and_then(node) {
            if let Some(index) = nodes.iter().position(|v| v == &at) {
                nodes.rotate_left(index);
            }
        }
        let included = self.watch_submission(hash);
        handed(hash);
        if wallet_call {
            self.sends
                .opened(hash, (*address, ingress.nonce), &body[4..]);
        }
        let sends = self.sends();
        self.network_client(move |connect, notify| {
            let through = |origin: &str, deadline, reached: Arc<AtomicBool>| {
                let connection = connect(origin, deadline)?;
                reached.store(true, SeqCst);
                Ok(connection)
            };
            let outcome = submit_observed(
                &nodes,
                SignedSubmission {
                    message: &message,
                    hash,
                    expire_at,
                },
                None,
                through,
                |reply| {
                    if wallet_call {
                        notify(reply)
                    }
                },
                included,
                first,
            )?;
            sends.answered(&hash, &outcome);
            Ok(outcome)
        })
        .await
    }

    /// One call of the AVM SDK's network client on a thread of its own, which the end of the
    /// program does not wait for: its outcome as the SDK's commands print it, which is nothing
    /// without an answer of the node.
    async fn network_client(
        &self,
        call: impl FnOnce(&mut avm_network_client::Connect, &mut dyn FnMut(Value)) -> Result<Value, String>
            + Send
            + 'static,
    ) -> Result<Vec<u8>, SendError> {
        // The public roots, as in the SDK's commands, and the network's own.
        let mut roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        for root in &self.settings.roots {
            roots
                .add(root.clone().into())
                .map_err(|_| SendError::Refused("invalid trust root".into()))?;
        }
        let (done, outcome) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let mut connect =
                |origin: &str, deadline| node_connection(origin, roots.clone(), deadline);
            let mut sender = Some(done);
            let mut notify = |value| {
                if let Some(tx) = sender.take() {
                    let _ = tx.send(Ok(value));
                }
            };
            let result = call(&mut connect, &mut notify);
            if let Some(tx) = sender {
                let _ = tx.send(result);
            }
        });
        match outcome.await {
            Ok(Ok(outcome)) => Ok(json!({"outcome":outcome}).to_string().into_bytes()),
            Ok(Err(_)) => Ok(Vec::new()),
            Err(_) => Err(SendError::unknown()),
        }
    }

    /// The standard wallet's committed code beside its ACAB.
    fn wallet_artifacts(&self) -> BookArtifacts {
        let acab = &self.settings.wallet_acab;
        BookArtifacts {
            wasm: acab.with_file_name("wallet.wasm"),
            acab: acab.clone(),
            descriptor: acab.with_file_name("wallet.descriptor"),
        }
    }

    /// GOSH Sandbox Interfaces, "Service": the Sandbox service of the seller, which its Wallet
    /// deploys into its own DApp over the published code `artifacts` with one call that carries
    /// `funding` (`sandbox::service_deploy`). A service that is already there costs nothing, and
    /// the call goes again only after the proof that the Wallet never ran it (P19).
    pub async fn deploy_service(
        &self,
        wallet: &[u8],
        artifacts: &BookArtifacts,
        release: &NetworkRelease,
        funding: u128,
    ) -> Result<[u8; 64], SendError> {
        let refused = |text: &str| SendError::Refused(text.into());
        if self.service.as_ref() != Some(release) {
            return Err(refused(
                "the service is not the service of the configured release",
            ));
        }
        let code = committed_code(&release.service_package, artifacts)?;
        let payer = self.configured_wallet().map_err(SendError::Refused)?;
        self.until_read(async || self.check_signer(wallet).await)
            .await?;
        let id = self.until_read(async || self.wallet_id().await).await?;
        let invalid = |_| refused("invalid network release");
        let address = sandbox::service_address(release, &id).map_err(invalid)?;
        loop {
            let account = self.until_read(async || self.account(&address).await);
            let held = match account.await? {
                Account::Initialized { .. } => return Ok(address),
                Account::Uninitialized { shell } => shell,
                Account::Absent => 0,
            };
            let call =
                sandbox::service_deploy(release, &id, &code, funding, held).map_err(invalid)?;
            let cost = call
                .wallet_cost()
                .map_err(|_| refused("invalid wallet call"))?;
            let short = self.until_read(async || self.send_shortfall(&payer, cost, false).await);
            if let Some((needed, held)) = short.await? {
                return Err(SendError::Refused(format!(
                    "the wallet holds {held} SHELL base units, the call takes {needed}"
                )));
            }
            let now = u64::from(unix_s()) * 1_000;
            let (nonce, sent) = self.send_operator_call(wallet, now, call).await;
            if matches!(&sent, Err(SendError::Refused(text)) if unread(text)) {
                // Nothing went out.
                tokio::time::sleep(self.block_production()).await;
                continue;
            }
            let deployed = |account: &Account| matches!(account, Account::Initialized { .. });
            let sent = self.reached(&address, sent, Some((&payer, nonce)), deployed);
            if sent.await?.is_some() {
                return Ok(address);
            }
        }
    }

    /// 3.1: makes `read` again, once per block production time, until a Block Manager gives it an
    /// answer of use.
    async fn until_read<T>(
        &self,
        read: impl AsyncFn() -> Result<T, String>,
    ) -> Result<T, SendError> {
        loop {
            match read().await {
                Err(text) if unread(&text) => {
                    tokio::time::sleep(self.block_production()).await;
                }
                other => return other.map_err(SendError::Refused),
            }
        }
    }

    /// Waits until the account at `address` shows the effect of the submission `sent`, and gives
    /// that account: one read per block production time, at which a failed read decides nothing. A
    /// refusal, also one that the queuing node reports later (P19), ends the wait.
    /// The `call` of a Wallet with its nonce also ends it with its `tee.call.failed` (G11), and
    /// only it can return None, on native proof it never ran.
    async fn reached(
        &self,
        address: &[u8; 64],
        sent: Result<(), SendError>,
        call: Option<(&[u8; 64], u64)>,
        effect: impl Fn(&Account) -> bool,
    ) -> Result<Option<Account>, SendError> {
        let queued = match sent {
            Err(SendError::Refused(text)) => return Err(SendError::Refused(text)),
            Err(SendError::Unknown {
                message_hash: Some(hash),
                node: Some(node),
            }) => Some((node, hash)),
            _ => None,
        };
        loop {
            tokio::time::sleep(self.block_production()).await;
            // Read before the account, which another call can have changed before this one failed.
            let failed = match call {
                Some((wallet, nonce)) => {
                    let name = sandbox::CALL_FAILED;
                    let events = self.account_events(*wallet, name, 0, Some(nonce)).await;
                    events.unwrap_or_default().pop()
                }
                None => None,
            };
            // The node's refusal of the message, read below, waits for no slow Block Manager.
            let state = self.account_rent(address).await.ok().map(|state| state.0);
            if let Some(account) = state.filter(&effect) {
                return Ok(Some(account));
            }
            if let (Some(failed), Some(_)) = (failed, state) {
                let status = &failed.data["status"];
                return Err(SendError::Refused(format!(
                    "the call failed with status {status}"
                )));
            }
            if let Some((wallet, nonce)) = call {
                if self.never_ran(wallet, nonce, address).await == Ok(true) {
                    return Ok(None);
                }
            }
            if let Some((node, hash)) = &queued {
                if let Some(text) = self.message_status(node, hash).await {
                    return Err(SendError::Refused(text));
                }
            }
        }
    }

    /// A committed-code external deploy signed with `seed` (nonce 1), with this salt, init bytes
    /// and owner (default: the key).
    async fn deploy_committed(
        &self,
        seed: &[u8; 32],
        artifacts: &BookArtifacts,
        package: &[u8; 32],
        salt: &[u8],
        init: &[u8],
        owner: Option<&[u8; 32]>,
    ) -> Result<(), SendError> {
        let code = committed_code(package, artifacts)?;
        let signer = SigningKey::from_bytes(seed);
        let key = signer.verifying_key().to_bytes();
        let (address, envelope) = committed_deploy(&code, owner.unwrap_or(&key), salt, init);
        let init = Ingress::deploy(code.deploy_method);
        self.consumed(&signer, &address, init, &envelope).await
    }
}

/// The actual account at an address, as the Block Manager's `GET /v2/account` shows its last
/// finalized state (AVM SDK `network.md`, "Read accounts and events").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Account {
    /// No AVM account at the address.
    Absent,
    /// An account without code (state 0) and its SHELL balance: a funded, uninitialized address.
    Uninitialized { shell: u128 },
    /// An active or frozen account (state 1 or 2) and its SHELL balance.
    Initialized { shell: u128 },
}

impl NetworkChain {
    /// The network's block production time, `time_to_produce_block_millis` (3.1).
    pub fn block_production(&self) -> Duration {
        Duration::from_millis(self.settings.block_production_ms)
    }

    /// GOSH Sandbox §2: the actual account state and SHELL balance at `address`, which the
    /// customer reconciles before funding its order address. For a reader that holds up nothing
    /// else: it waits for a slow Block Manager, where the other reads of a state fail.
    pub async fn account(&self, address: &[u8; 64]) -> Result<Account, String> {
        let state = self.state(address, &Value::Null, Wait::Rows).await?;
        Ok(balance_of(state, address)?.0)
    }

    /// §2, step 3: the SHELL balance of the contract at `address` and its storage rent state;
    /// none without the contract.
    pub async fn contract_funds(&self, address: &[u8; 64]) -> Result<Option<(u128, Rent)>, String> {
        Ok(match self.account_rent(address).await? {
            (Account::Initialized { shell }, Some(rent)) => Some((shell, rent)),
            _ => None,
        })
    }

    /// `account` and the storage rent state of the same answer; none without an AVM account.
    pub async fn account_rent(
        &self,
        address: &[u8; 64],
    ) -> Result<(Account, Option<Rent>), String> {
        balance_of(self.account_boc(address).await?, address)
    }

    /// X1: the data of the account at `address` in the same authenticated Block Manager read;
    /// none for an absent or uninitialized account.
    pub async fn account_data(&self, address: &[u8; 64]) -> Result<Option<Vec<u8>>, String> {
        data_of(self.account_boc(address).await?, address)
    }

    /// X1: `account_data` for the opening of a deal, which never changes once it is there: the
    /// answer counts however late it came.
    pub async fn opening_data(&self, address: &[u8; 64]) -> Result<Option<Vec<u8>>, String> {
        data_of(self.late_state(address).await?, address)
    }

    /// The payload of the account at `address` in the Block Manager and the time of the block of
    /// its state in milliseconds; none for an absent account. A failed read keeps no late answer.
    async fn account_boc(&self, address: &[u8; 64]) -> Result<Option<State>, String> {
        self.state(address, &Value::Null, Wait::Goes).await
    }

    /// `account_boc`, or the answer that came late to the same read before. Only for a reader for
    /// which the age of the state does not matter.
    async fn late_state(&self, address: &[u8; 64]) -> Result<Option<State>, String> {
        let kept = json!(hex::encode(address));
        self.state(address, &kept, Wait::Goes).await
    }

    async fn state(
        &self,
        address: &[u8; 64],
        kept: &Value,
        wait: Wait,
    ) -> Result<Option<State>, String> {
        let request = |manager: &Manager| {
            let account = manager.client.get(format!("{}/v2/account", manager.origin));
            account.query(&[
                ("account_id", hex::encode(&address[32..])),
                ("dapp_id", hex::encode(&address[..32])),
            ])
        };
        let known = |reply: &Value| reply["boc"].is_string();
        let (status, reply) = self.answered(request, ("", kept), known, wait).await?;
        if reply["code"] == NO_ACCOUNT {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(format!(
                "the Block Manager refused the account read: HTTP {status}"
            ));
        }
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(reply["boc"].as_str().ok_or("invalid account")?)
            .map(|boc| Some((boc, reply["state_timestamp"].as_u64())))
            .map_err(|_| "invalid account".into())
    }
}

/// The payload of an account and the time of its state (`account_boc`).
type State = (Vec<u8>, Option<u64>);

/// The account at `address`, its SHELL balance and its storage rent state.
fn balance_of(state: Option<State>, address: &[u8; 64]) -> Result<(Account, Option<Rent>), String> {
    let Some((boc, _)) = state else {
        return Ok((Account::Absent, None));
    };
    let (account, rent, _) = read_account(&boc, &address[32..]).ok_or("invalid account")?;
    Ok((account, rent))
}

/// The data of the initialized account at `address`.
fn data_of(state: Option<State>, address: &[u8; 64]) -> Result<Option<Vec<u8>>, String> {
    let Some((boc, _)) = state else {
        return Ok(None);
    };
    match read_account(&boc, &address[32..]).ok_or("invalid account")? {
        (Account::Initialized { .. }, _, data) => Ok(Some(data.to_vec())),
        _ => Ok(None),
    }
}

/// The initialized account at `address`.
fn native(state: Option<State>, address: &[u8; 64]) -> Result<Option<NativeAccount>, String> {
    let Some((boc, time_ms)) = state else {
        return Ok(None);
    };
    let time_ms = time_ms.ok_or("the account's state has no time")?;
    match read_balances(&boc, &address[32..]).ok_or("invalid account")? {
        (Account::Initialized { shell }, _, nackl, Some(code), data) => Ok(Some(NativeAccount {
            code,
            shell,
            nackl,
            data: data.to_vec(),
            time_ms,
        })),
        _ => Ok(None),
    }
}

/// The account of an AVM account payload (AVM SDK `network.md`, "Read accounts and events":
/// `02000000`, then the fixed-width little-endian fields of its table, nothing after the data);
/// a native bag of cells (`b5ee9c72`) whose header and length agree is no AVM account. Any other
/// payload, and one whose fields disagree with the table or whose data hash is not the BLAKE3 of
/// its data, is `None`: an error, not a missing account.
pub fn account_state(boc: &[u8], account_id: &[u8]) -> Option<Account> {
    read_account(boc, account_id).map(|(account, ..)| account)
}

/// `account_state`, the account's storage rent state and its data; a native account has neither.
pub fn read_account<'a>(
    boc: &'a [u8],
    account_id: &[u8],
) -> Option<(Account, Option<Rent>, &'a [u8])> {
    read_balances(boc, account_id).map(|(account, rent, _, _, data)| (account, rent, data))
}

/// `read_account` with the account's NACKL and the hash of its code.
#[allow(clippy::type_complexity)]
fn read_balances<'a>(
    boc: &'a [u8],
    account_id: &[u8],
) -> Option<(Account, Option<Rent>, u128, Option<[u8; 32]>, &'a [u8])> {
    if boc.starts_with(&[0xb5, 0xee, 0x9c, 0x72]) {
        return native_account(boc).then_some((Account::Absent, None, 0, None, &[][..]));
    }
    let rest = &mut boc.strip_prefix(&[2, 0, 0, 0])?;
    take(rest, 32)?;
    if take(rest, 32)? != account_id {
        return None;
    }
    let bytes = u32::from_le_bytes(take(rest, 4)?.try_into().ok()?);
    let last_paid = u32::from_le_bytes(take(rest, 4)?.try_into().ok()?);
    let due = option(rest, 16)?.map_or(Some(0), |due| {
        Some(u128::from_le_bytes(due.try_into().ok()?))
    })?;
    take(rest, 8)?;
    let count = u64::from_le_bytes(take(rest, 8)?.try_into().ok()?);
    let (mut shell, mut nackl) = (0u128, 0u128);
    for _ in 0..count {
        let id = u32::from_le_bytes(take(rest, 4)?.try_into().ok()?);
        let amount = u128::from_le_bytes(take(rest, 16)?.try_into().ok()?);
        match id {
            tee_market_api::SHELL_CURRENCY_ID => shell = shell.checked_add(amount)?,
            tee_market_api::NACKL_CURRENCY_ID => nackl = nackl.checked_add(amount)?,
            _ => {}
        }
    }
    let init_code_hash = option(rest, 32)?;
    let state = u32::from_le_bytes(take(rest, 4)?.try_into().ok()?);
    if state == 2 {
        // The frozen account hash.
        take(rest, 32)?;
    }
    let code_hash = option(rest, 32)?;
    let data_hash = option(rest, 32)??;
    let data = match take(rest, 1)? {
        [1] => {
            let length = u64::from_le_bytes(take(rest, 8)?.try_into().ok()?);
            take(rest, usize::try_from(length).ok()?)?
        }
        _ => return None,
    };
    // The code hash is present exactly for an account with code and equals the init code hash.
    if !rest.is_empty()
        || init_code_hash != code_hash
        || (state != 0) != code_hash.is_some()
        || blake3::hash(data).as_bytes()[..] != *data_hash
    {
        return None;
    }
    let rent = Some(Rent {
        last_paid,
        due,
        bytes,
        frozen: state == 2,
    });
    let account = match state {
        0 => Account::Uninitialized { shell },
        1 | 2 => Account::Initialized { shell },
        _ => return None,
    };
    let code = code_hash.and_then(|hash| hash.try_into().ok());
    Some((account, rent, nackl, code, data))
}

/// Whether `payload` is a native account's bag of cells whose header and length agree (AVM SDK
/// `examples/wallet/shellnet_read.py` `native_account`): one root, no absent cells, and exactly
/// the root list, the optional index, the cells and the optional checksum after the header.
fn native_account(payload: &[u8]) -> bool {
    let Some(([0xb5, 0xee, 0x9c, 0x72, flags, offset], body)) = payload.split_first_chunk::<6>()
    else {
        return false;
    };
    let (size, offset) = (usize::from(flags & 7), usize::from(*offset));
    if flags & 0x18 != 0 || !(1..=4).contains(&size) || !(1..=8).contains(&offset) {
        return false;
    }
    let Some((header, rest)) = body.split_at_checked(3 * size + offset) else {
        return false;
    };
    if rest.len() < size {
        return false;
    }
    let int = |bytes: &[u8]| bytes.iter().fold(0u128, |n, b| n << 8 | u128::from(*b));
    let (cells, roots, absent) = (
        int(&header[..size]),
        int(&header[size..2 * size]),
        int(&header[2 * size..3 * size]),
    );
    let cells_size = int(&header[3 * size..]);
    let index = if flags & 0x80 != 0 {
        cells * offset as u128
    } else {
        0
    };
    let checksum = if flags & 0x40 != 0 { 4 } else { 0 };
    cells >= 1
        && roots == 1
        && absent == 0
        && int(&rest[..size]) < cells
        && rest.len() as u128 == size as u128 + index + cells_size + checksum
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = rest.split_at_checked(n)?;
    *rest = tail;
    Some(head)
}

/// An option of `n` bytes: the byte 0, or the byte 1 and its value.
fn option<'a>(rest: &mut &'a [u8], n: usize) -> Option<Option<&'a [u8]>> {
    match take(rest, 1)? {
        [0] => Some(None),
        [1] => take(rest, n).map(Some),
        _ => None,
    }
}

/// The public key of the wallet key `wallet`, in the AVM SDK's key file format (P1): the key the
/// SDK signs a deploy with and, by default, its `owner_id` (AVM SDK `cli-reference.md`).
pub fn wallet_public(wallet: &[u8]) -> Result<[u8; 32], String> {
    let seed = seed(wallet)?;
    Ok(SigningKey::from_bytes(&seed).verifying_key().to_bytes())
}

/// T §3.5: the directory of the image with the seller program's network inputs, `network.json`,
/// and the files they name; the program's own directory on the memory-only `/run`, for the key
/// files of T §16, item 1.
const IMAGE: &str = "/etc/tee-miner/seller";
const KEYS: &str = "/run/tool/seller";

/// T §3.5: `network.json`, the network inputs of the seller program fixed in its image. Bytes are
/// lowercase hex, amounts of money decimal strings (3.1).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    block_managers: Vec<String>,
    /// The DER trust roots of the Block Manager's certificate.
    roots: Vec<String>,
    /// Ordered node API addresses, separate from the Block Manager origins.
    nodes: Vec<String>,
    network_id: Option<String>,
    time_to_produce_block_millis: u64,
    gosh: String,
    packages: String,
    /// The miner's platform kind, `snp` or `tdx`, as `tee.release.admitted` names it (P17).
    platform: String,
    fees: FeeInputs,
    /// GOSH Sandbox Security Protocol S8.4: the storage funding of an ordering wallet and of a
    /// CLOSED order, operational parameters: the SHELL for each started interval of unpaid
    /// storage, and that interval.
    storage_attachment: String,
    storage_interval_s: u64,
}

/// T §15: the fees that the seller program pays and counts (G8, P7).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeeInputs {
    rent_per_day: String,
    payout: String,
    work: String,
    deploy: String,
}

/// Approved release openings, not authority. Names only locate files; BLAKE3 must open the
/// actual native selection. Numeric suffixes permit older executables without changing network.json.
/// An image directory that does not exist holds none.
pub fn nitro_artifacts(image: &Path) -> Result<Vec<Vec<u8>>, String> {
    let mut paths = Vec::new();
    let entries = match std::fs::read_dir(image) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries.map_err(|e| e.to_string())?,
    };
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name == "nitro-verifier.wasm"
                    || name
                        .strip_prefix("nitro-verifier-")
                        .and_then(|name| name.strip_suffix(".wasm"))
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
            })
        {
            paths.push(path);
        }
    }
    paths.sort();
    paths
        .iter()
        .map(|path| std::fs::read(path).map_err(|e| e.to_string()))
        .collect()
}

/// What the start of the seller program on the network takes from its image.
pub struct Start {
    pub settings: Settings,
    pub platform: String,
    pub fees: Fees,
    pub storage: sandbox::StorageFunding,
    /// K4, T §15: the exact public executable of the platform's verifier from the approved
    /// release, `verifier.wasm` of the image, when the image carries it; without it no selection
    /// has its opening.
    pub verifier_wasm: Option<Vec<u8>>,
    /// K4: public openings of the fixed Nitro verifier's initial and subsequent executable selections.
    pub nitro_verifier_wasms: Vec<Vec<u8>>,
    /// GOSH Sandbox §3: `sandbox.json` of the image, when the image names a deployment module.
    pub sandbox: Option<SandboxInputs>,
}

impl Start {
    /// `read` of the network directory `image` for a program that uses the files that `read` names.
    /// Without one of them nothing starts, and the reason names it.
    pub fn open(image: &Path, keys: &Path) -> Result<Self, String> {
        let missing =
            |name: &str, error: io::Error| format!("{name} of the network directory: {error}");
        let json = std::fs::read(image.join("network.json"))
            .map_err(|error| missing("network.json", error))?;
        for name in [
            "avm-local-stand",
            "wasmtime-profile",
            "wallet.acab",
            "book.wasm",
            "book.acab",
            "book.descriptor",
        ] {
            std::fs::metadata(image.join(name)).map_err(|error| missing(name, error))?;
        }
        Self::read(&json, image, keys)
    }

    /// The network directory of a client that signs in its own process (`NetworkChain::client`).
    /// It needs only `network.json`: no SDK command, no Wasmtime profile and no directory for key
    /// files.
    pub fn client(image: &Path) -> Result<Self, String> {
        let json = std::fs::read(image.join("network.json"))
            .map_err(|error| format!("network.json of the network directory: {error}"))?;
        Self::read(&json, image, Path::new(""))
    }

    /// T §3.5, §15: the network inputs `network.json` of the image directory `image`, whose files
    /// `avm-local-stand`, `wasmtime-profile`, `wallet.acab`, `book.wasm`, `book.acab` and
    /// `book.descriptor` it names, and its `verifier.wasm` if present; the key files go into
    /// `keys`. A Sandbox daughter's or parent's image also holds `wallet.wasm` and
    /// `wallet.descriptor` (`NetworkChain::init_wallet`).
    pub fn read(json: &[u8], image: &Path, keys: &Path) -> Result<Self, String> {
        let inputs: Inputs = strict_json(json)
            .ok()
            .and_then(|mut value| {
                // A directory may name a BK set and system minters, which nothing reads (3.1).
                let members = value.as_object_mut()?;
                for name in [
                    "bk_set",
                    "bk_set_height",
                    "system_minters",
                    "retired_system_minters",
                ] {
                    members.remove(name);
                }
                serde_json::from_value(value).ok()
            })
            .ok_or("invalid network inputs")?;
        let invalid = || "invalid network inputs".to_owned();
        let none =
            |urls: &[String]| urls.is_empty() || urls.iter().any(|url| url.trim().is_empty());
        if none(&inputs.block_managers) || none(&inputs.nodes) {
            return Err(invalid());
        }
        let hex32 = |text: &str| decode_hex::<32>(text).map_err(|_| invalid());
        let roots = inputs
            .roots
            .iter()
            .map(|root| hex::decode(root).map_err(|_| invalid()))
            .collect::<Result<Vec<_>, _>>()?;
        let network_id = inputs.network_id.as_deref().map(hex32).transpose()?;
        if !["snp", "tdx"].contains(&inputs.platform.as_str())
            || inputs.time_to_produce_block_millis == 0
        {
            return Err(invalid());
        }
        let amount = |text: &str| text.parse::<u128>().map_err(|_| invalid());
        let f = &inputs.fees;
        let fees = Fees {
            rent_per_day: amount(&f.rent_per_day)?,
            payout: amount(&f.payout)?,
            invoice_report: Fees::market().invoice_report,
            work: amount(&f.work)?,
            deploy: amount(&f.deploy)?,
        };
        let storage = sandbox::StorageFunding {
            attachment: amount(&inputs.storage_attachment)?,
            interval_s: inputs.storage_interval_s,
        };
        if storage.attachment == 0 || storage.interval_s == 0 {
            return Err(invalid());
        }
        let gosh = hex32(&inputs.gosh)?;
        let packages = k1::PackageIds::from_hex(&inputs.packages).ok_or_else(invalid)?;
        let verifier_wasm = match std::fs::read(image.join("verifier.wasm")) {
            Ok(wasm) => Some(wasm),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return Err("cannot read verifier.wasm".to_owned()),
        };
        let nitro_verifier_wasms = nitro_artifacts(image)?;
        let verifiers = verifier_wasm.iter().chain(&nitro_verifier_wasms);
        let settings = Settings {
            block_managers: inputs.block_managers,
            roots,
            block_production_ms: inputs.time_to_produce_block_millis,
            nodes: inputs.nodes,
            sdk: image.join("avm-local-stand"),
            wasmtime_profile: image.join("wasmtime-profile"),
            network_id,
            wallet_acab: image.join("wallet.acab"),
            key_dir: keys.to_path_buf(),
            gosh,
            packages,
            book: BookArtifacts {
                wasm: image.join("book.wasm"),
                acab: image.join("book.acab"),
                descriptor: image.join("book.descriptor"),
            },
            verifiers: verifiers.map(|wasm| wasm.as_slice().into()).collect(),
        };
        Ok(Self {
            sandbox: SandboxInputs::read(image, &gosh, &packages)?,
            nitro_verifier_wasms,
            settings,
            platform: inputs.platform,
            fees,
            storage,
            verifier_wasm,
        })
    }

    /// K1: the books by tokens of the models of `profiles` and the contracts that the view follows: the
    /// parameters contract, the verifier contract of the platform and the contract with the
    /// deployer and miner code.
    pub fn contracts<'a>(
        &self,
        models: impl IntoIterator<Item = &'a String>,
    ) -> (BTreeMap<String, [u8; 64]>, [[u8; 64]; 3]) {
        let (packages, gosh) = (&self.settings.packages, &self.settings.gosh);
        let books = models
            .into_iter()
            .map(|model| (model.clone(), k1::book(packages, gosh, model, 0)))
            .collect();
        let verifier = k1::verifier(packages, gosh, &self.platform).expect("snp or tdx");
        let contracts = [
            k1::parameters(packages, gosh),
            verifier,
            k1::code_store(packages, gosh),
        ];
        (books, contracts)
    }

    /// P1, M K1: the seller reads no profile file; the book of each model
    /// that its `config` selects is the K1 book of that model.
    fn seller_inputs(&self) -> SellerInputs {
        let (_, contracts) = self.contracts(std::iter::empty());
        SellerInputs { contracts }
    }
}

struct SellerInputs {
    contracts: [[u8; 64]; 3],
}

impl SellerInputs {
    fn build(
        &self,
        start: &Start,
        tls_spki_sha256: [u8; 32],
        wallet: [u8; 32],
        miner: [u8; 32],
    ) -> Result<Seller, String> {
        let (packages, gosh) = (&start.settings.packages, &start.settings.gosh);
        let [parameters, verifier, releases] = self.contracts;
        let (book_packages, book_gosh) = (*packages, *gosh);
        Seller::new(
            Identities {
                wallet,
                wallet_address: k1::wallet(packages, gosh, &wallet),
                miner,
                tls_spki_sha256,
                parameters,
                verifier,
                book: Arc::new(move |model: &str, method| {
                    tee_market_api::ModelName::new(model.as_bytes())
                        .map(|_| k1::book(&book_packages, &book_gosh, model, method))
                }),
                releases,
                platform: start.platform.clone(),
            },
            Fees::market(),
        )
    }
}

/// T §3.4, §10: the miner's socket of this program below `/run/miner`: in the program's own
/// directory, which the init of the UKI makes before the program starts, else, in a dstack
/// container, directly in its volume.
fn tool_socket(run: &Path) -> PathBuf {
    let own = run.join("seller");
    let directory = if own.is_dir() { own.as_path() } else { run };
    directory.join("miner.sock")
}

/// T §3.5, §15: the seller program on the network, with the inputs of its image. A fresh start
/// of the miner ends the serving; the program starts again, with a new view (P1, P17).
pub async fn run() -> Result<(), String> {
    let start = Start::open(Path::new(IMAGE), Path::new(KEYS))?;
    let socket = tool_socket(Path::new("/run/miner"));
    serve(start, socket, Arc::new(SystemClock)).await
}

/// `run` with the inputs of its image, over the miner's tool socket `socket`.
pub async fn serve(
    start: Start,
    socket: PathBuf,
    clock: Arc<dyn crate::GuestClock>,
) -> Result<(), String> {
    let inputs = start.seller_inputs();
    let seller =
        |tls_spki_sha256, wallet, miner| inputs.build(&start, tls_spki_sha256, wallet, miner);
    // P12: the image supervisor's planned stop and replacement use TERM.
    // Key loss still uses the fresh-start branch below.
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| "cannot observe seller termination")?;
    loop {
        let settings = start.settings.clone();
        let chain = NetworkChain::client(settings, &[], &inputs.contracts)?
            .seller_program()
            .with_service(start.sandbox.as_ref().map(|sandbox| sandbox.release));
        let chain = Arc::new(chain);
        let runtime = Runtime::start(socket.clone(), chain.clone(), &seller, clock.clone()).await?;
        let serving = async {
            match &start.sandbox {
                Some(inputs) => {
                    let market = Arc::new(SandboxMarket {
                        chain,
                        release: inputs.release,
                        runtime: runtime.clone(),
                        signer: SandboxMarket::signer(socket.clone())?,
                        nitro_verifier_wasms: start.nitro_verifier_wasms.clone(),
                        nitro_selections: Default::default(),
                        facts: Default::default(),
                    });
                    let sandbox = inputs.run(&start, market);
                    runtime.clone().serve_with_sandbox(sandbox).await
                }
                None => runtime.clone().serve(None).await,
            }
        };
        tokio::pin!(serving);
        tokio::select! {
            result = &mut serving => result?,
            _ = term.recv() => {
                tokio::select! {
                    () = runtime.drain_for_stop() => return Ok(()),
                    result = serving => return result,
                }
            }
        }
    }
}

/// GOSH Sandbox §3, Interfaces §3: the image's inputs of the seller program's Sandbox run. The
/// DaughterManifest and the hosting entry come from chain events.
pub struct SandboxInputs {
    /// `/etc/tee-miner/network-release.json`, which the miner reads too.
    release: NetworkRelease,
    /// The module operator, whose order contract takes the daughter orders.
    operator: [u8; 32],
    /// The console tenant of the operator, for an operator without a recorded delivery.
    tenant: Option<[u8; 32]>,
    /// The `release_id` of the daughter that the parent buys.
    daughter: [u8; 32],
}

/// `sandbox.json` of the image directory.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxFile {
    daughter_release: String,
    module_operator: String,
    module_tenant: Option<String>,
}

impl SandboxInputs {
    /// The inputs of the image directory `image` for the market of `gosh` and `packages`; `None`
    /// when the image names no module.
    fn read(
        image: &Path,
        gosh: &[u8; 32],
        packages: &k1::PackageIds,
    ) -> Result<Option<Self>, String> {
        let invalid = || "invalid sandbox inputs".to_owned();
        let json = match std::fs::read(image.join("sandbox.json")) {
            Ok(json) => json,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("cannot read sandbox.json".to_owned()),
        };
        let file: SandboxFile = strict_json(&json)
            .ok()
            .and_then(|value| serde_json::from_value(value).ok())
            .ok_or_else(invalid)?;
        let release = std::fs::read(image.with_file_name("network-release.json"))
            .map_err(|_| "cannot read network-release.json")?;
        let release = NetworkRelease::from_canonical(&release).map_err(|_| invalid())?;
        // The release is of this image's market (K1).
        if release.network != *gosh
            || dc::code_store(&release) != Some(k1::code_store(packages, gosh))
        {
            return Err(invalid());
        }
        Ok(Some(Self {
            release,
            operator: decode_hex(&file.module_operator).map_err(|_| invalid())?,
            tenant: file
                .module_tenant
                .map(|tenant| decode_hex(&tenant))
                .transpose()
                .map_err(|_| invalid())?,
            daughter: decode_hex(&file.daughter_release).map_err(|_| invalid())?,
        }))
    }

    /// The Sandbox run, once the seller's wallet key is known and K3 has admitted the daughter.
    async fn run(&self, start: &Start, market: Arc<SandboxMarket>) -> SandboxRun {
        let waits = crate::sandbox_run::Waits::default();
        loop {
            let built = self.build(start, &market).await;
            match waits.note("the Sandbox run", built) {
                Ok(run) => return run,
                // M 3.1: no message of its own brings what this pass lacks.
                Err(_) => tokio::time::sleep(IDLE_VIEW).await,
            }
        }
    }

    async fn build(
        &self,
        start: &Start,
        market: &Arc<SandboxMarket>,
    ) -> Result<SandboxRun, String> {
        use crate::{module_hosting as module, sandbox_run};
        let release = self.release;
        let (network, vector) = (&release.network, &release.market_package_vector);
        let wallet = market.runtime.wallet().await.ok_or("no wallet key yet")?;
        market.chain.check_signer(&wallet).await?;
        let seller_wallet_id = market.chain.wallet_id().await?;
        let key = SigningKey::from_bytes(&*seed(&wallet)?);
        let seller_pubkey = key.verifying_key().to_bytes();
        // X14: the manifest is the opening that K3 admitted. A retired release stays open to the
        // cleanup of its rentals (M D5); the purchase and the appraiser refuse it.
        let k3 = dc::code_store(&release).ok_or("invalid market contracts")?;
        let id = hex::encode(self.daughter);
        let (own, name) = ([("release_id", &id[..])], Some(dc::DAUGHTER_ADMITTED));
        let read = market.chain.events_with(Some(&k3), name, None, None, &own);
        let (admitted, _) = read.await?;
        let (manifest, _) = dc::published_openings(network, vector, &self.daughter, &admitted)
            .filter(|(_, opened)| *opened == release)
            .ok_or("K3 has not admitted the daughter release")?;
        let verifier = dc::verifier(&release, manifest.platform()).ok_or("invalid platform")?;
        let manager: crate::daughter_tls::Control = {
            let market = market.clone();
            Arc::new(move || market.chain.manager_address())
        };
        let hosting = module::ModuleHosting::new(
            release,
            module::Target {
                operator: self.operator,
                tenant: self.tenant,
                manifest: manifest.clone(),
            },
            key,
            seller_wallet_id,
            market.clone(),
            Tls::new()?.with_manager(manager),
        )?;
        let appraiser = ChainAppraiser {
            market: market.clone(),
            verifier_wasm: start.verifier_wasm.clone().unwrap_or_default(),
            manifest: manifest.to_canonical(),
            // K4: the selections, an upgrade after the Init.
            facts: tokio::sync::Mutex::new([
                Facts::of(k3, None),
                Facts::of(verifier, Some(dc::ACCOUNT_INIT)),
                Facts::of(verifier, Some(dc::CODE_SELECTED)),
            ]),
        };
        let inputs = sandbox_run::Inputs {
            release,
            manifest,
            seller_wallet: market.chain.configured_wallet()?,
            seller_wallet_id,
            seller_operational_key: seller_pubkey,
            // The seller program has no measured source of the parent's public address, so the
            // run accepts no order with BYOP (§5 "Customer BYOP").
            parent_addresses: Vec::new(),
            wallet_init_funding: market.chain.wallet_init_funding(),
            storage: start.storage,
        };
        Ok(SandboxRun {
            lifecycle: sandbox_run::Lifecycle::new(inputs),
            market: market.clone(),
            hosting: Arc::new(hosting),
            authorization: Arc::new(appraiser),
        })
    }
}

/// The events of one query read so far and the cursor after them.
pub type EventsRead = (Vec<avm_events::Event>, Option<String>);

/// The events of one contract, each read once: those of the name and with the field `to`,
/// if given.
pub struct Facts {
    of: FactsOf,
    after: Option<String>,
    rows: Vec<avm_events::Event>,
}

type FactsOf = ([u8; 64], Option<String>, Option<[u8; 64]>);

impl Facts {
    fn of(account: [u8; 64], name: Option<&str>) -> Self {
        Self {
            of: (account, name.map(str::to_owned), None),
            after: None,
            rows: Vec::new(),
        }
    }

    async fn read(&mut self, chain: &NetworkChain) -> Result<(), String> {
        let ((account, name, to), after) = (&self.of, self.after.clone());
        let to = to.as_ref().map(address);
        let to: Vec<_> = to.iter().map(|to| ("to", &to[..])).collect();
        let events = chain.events_with(Some(account), name.as_deref(), None, after, &to);
        let (rows, after) = events.await?;
        self.rows.extend(rows);
        self.after = after;
        Ok(())
    }
}

/// Interfaces §3: the appraiser that the current K3 and verifier events authorize.
struct ChainAppraiser {
    market: Arc<SandboxMarket>,
    verifier_wasm: Vec<u8>,
    manifest: Vec<u8>,
    /// The K3 events, then the Init and the later selections of the platform's verifier.
    facts: tokio::sync::Mutex<[Facts; 3]>,
}

impl ChainAppraiser {
    async fn authorized(&self) -> Result<Option<DaughterAppraiser>, String> {
        let chain = &self.market.chain;
        let mut facts = self.facts.lock().await;
        for facts in facts.iter_mut() {
            facts.read(chain).await?;
        }
        let [admitted, init, upgrades] = &*facts;
        let selections = [&init.rows[..], &upgrades.rows[..]].concat();
        let (current, file) = (code::current(&selections), &self.verifier_wasm[..]);
        let codes = chain.codes(&init.of.0, current, &[file]).await?;
        let Some(code) = codes.last() else {
            return Ok(None);
        };
        let trust = Trust {
            critical_at: self.market.runtime.accepted_critical_at(),
            verifier_wasm: code.to_vec(),
        };
        let now = chain.newest_block_time().await?;
        let release = &self.market.release;
        Ok(DaughterAppraiser::authorized(
            &trust,
            release,
            &self.manifest,
            &admitted.rows,
            &selections,
            now,
        ))
    }
}

#[async_trait]
impl Authorization for ChainAppraiser {
    async fn appraiser(&self) -> Arc<dyn Appraiser> {
        Arc::new(Authorized(self.authorized().await.ok().flatten()))
    }
}

/// The appraiser of one pass; `None` accepts nothing.
struct Authorized(Option<DaughterAppraiser>);

impl Appraiser for Authorized {
    fn appraise(
        &self,
        evidence: &[u8],
        collateral: &[Vec<u8>],
        report_data: &[u8; 64],
    ) -> Option<Daughter> {
        let appraiser = self.0.as_ref()?;
        appraiser.appraise(evidence, collateral, report_data)
    }
    fn view(&self, decision_block: &[u8; 32]) -> Option<sandbox_records::AppraisalView> {
        self.0.as_ref()?.view(decision_block)
    }
    fn authority_until(&self, parent: &[u8; 32], until: u64) -> Option<u64> {
        self.0.as_ref()?.authority_until(parent, until)
    }
}

/// GOSH Sandbox §§2-5: the chain, the seller wallet and the measured signer of the seller
/// program's Sandbox run. `signer` reaches the seller program's own tool socket (Security
/// Protocol S4).
pub struct SandboxMarket {
    pub chain: Arc<NetworkChain>,
    pub release: sandbox_records::NetworkRelease,
    pub runtime: Arc<crate::Runtime>,
    pub signer: reqwest::Client,
    pub nitro_verifier_wasms: Vec<Vec<u8>>,
    /// The newest block time of a reading of the Nitro verifier's Init and its later selections,
    /// and those events, each read once, with the cursor after them.
    pub nitro_selections: tokio::sync::Mutex<(u64, [EventsRead; 2])>,
    /// 3.1: the events that the module route has read.
    pub facts: Mutex<BTreeMap<FactsOf, Arc<AsyncMutex<Facts>>>>,
}

impl SandboxMarket {
    /// The signer at the tool socket `socket`.
    pub fn signer(socket: PathBuf) -> Result<reqwest::Client, String> {
        crate::transport::miner_client(socket)
    }

    /// 3.1: the events of `account`, those of `name` and with the field `to`, if given; each
    /// read resumes after the last.
    pub(crate) async fn facts(
        &self,
        account: &[u8; 64],
        name: Option<&str>,
        to: Option<&[u8; 64]>,
    ) -> Result<Vec<avm_events::Event>, String> {
        let mut facts = Facts::of(*account, name);
        facts.of.2 = to.copied();
        let facts = {
            let mut read = self.facts.lock().unwrap();
            let known = read.entry(facts.of.clone());
            let new = || Arc::new(AsyncMutex::new(facts));
            known.or_insert_with(new).clone()
        };
        let mut facts = facts.lock().await;
        facts.read(&self.chain).await?;
        Ok(facts.rows.clone())
    }
}

#[async_trait]
impl crate::sandbox_run::Market for SandboxMarket {
    fn assignments(&self) -> &crate::sandbox_run::Assignments {
        self.runtime.assignments()
    }
    async fn save_assignments(&self) -> bool {
        self.runtime.save_assignments().await
    }

    async fn orders(
        &self,
        after: Option<String>,
    ) -> Result<(Vec<sandbox::VerifiedOrder>, Option<String>), String> {
        self.chain.sandbox_orders(&self.release, after).await
    }
    async fn order_events(
        &self,
        order: &[u8; 64],
        after: Option<String>,
    ) -> Result<(Vec<avm_events::Event>, Option<String>), String> {
        self.chain.events(Some(order), None, after).await
    }
    async fn call_failures(
        &self,
        wallet: &[u8; 64],
        after: Option<String>,
    ) -> Result<(Vec<avm_events::Event>, Option<String>), String> {
        let name = Some(sandbox::CALL_FAILED);
        self.chain.events(Some(wallet), name, after).await
    }
    async fn configured(
        &self,
        service: &[u8; 64],
        after: Option<String>,
    ) -> Result<(Vec<avm_events::Event>, Option<String>), String> {
        let name = Some(sandbox::CONFIGURED);
        self.chain.events(Some(service), name, after).await
    }
    async fn registration(&self, wallet: &[u8; 64]) -> Option<crate::sandbox::Registered> {
        // Security Protocol S4: the newest `tee.registration_v2` of this seller wallet.
        let name = Some(crate::sandbox::REGISTRATION);
        let rows = self.chain.events(Some(wallet), name, None).await.ok()?.0;
        rows.iter()
            .rev()
            .find_map(|event| crate::sandbox::registration(event, wallet))
    }
    async fn buyer_wallet_init(&self, key: &[u8; 32]) -> Option<sandbox_records::Checkpoint> {
        let (network, vector) = (&self.release.network, &self.release.market_package_vector);
        let wallet = sandbox_records::sbc3::wallet(network, vector, key).ok()?;
        let rows = self.chain.events(Some(&wallet), None, None).await.ok()?.0;
        crate::daughter_chain::buyer_wallet_init(&self.release, key, &rows)
    }
    async fn current_nitro_epoch(&self) -> Option<u64> {
        use crate::daughter_chain as dc;
        let nitro = dc::verifier(&self.release, "nitro")?;
        let mut known = self.nitro_selections.lock().await;
        let (newest, read) = &mut *known;
        let now = self.chain.newest_block_time().await.ok()?;
        for (name, (rows, after)) in [dc::ACCOUNT_INIT, dc::CODE_SELECTED].iter().zip(&mut *read) {
            let events = self.chain.events(Some(&nitro), Some(name), after.clone());
            let (events, cursor) = events.await.ok()?;
            rows.extend(events);
            *after = cursor;
        }
        if now < *newest {
            return None;
        }
        *newest = now;
        let [(init, _), (upgrades, _)] = read;
        let selections = [&init[..], &upgrades[..]].concat();
        let files: Vec<_> = self
            .nitro_verifier_wasms
            .iter()
            .map(Vec::as_slice)
            .collect();
        let codes = self.chain.codes(&nitro, &selections, &files).await.ok()?;
        let codes = codes.iter().map(|code| &code[..]);
        dc::nitro_epoch(&self.release, &selections, codes, now)
    }

    async fn module_recheck(
        &self,
        placement: &sandbox_records::Placement,
        lineage: &crate::daughter_chain::Lineage,
        boot_sha256: &[u8; 32],
    ) -> Option<(sandbox_records::Checkpoint, [u8; 32])> {
        use crate::daughter_chain::{self as dc, ModuleChain};
        let sandbox_records::Placement::Module {
            ordering_wallet, ..
        } = placement
        else {
            return None;
        };
        let nitro = dc::verifier(&self.release, "nitro")?;
        let nitro = self
            .chain
            .module_answers(&nitro, ordering_wallet, lineage.ordered_at)
            .await
            .ok()?;
        let chain = ModuleChain {
            code_store: &[],
            order_contract: &[],
            nitro: &nitro,
        };
        let epoch = self.current_nitro_epoch().await?;
        dc::rechecked_at_epoch(
            &self.release,
            placement,
            lineage,
            boot_sha256,
            &chain,
            epoch,
        )
    }
    async fn send(&self, call: WalletCall) -> crate::sandbox_run::Submission {
        self.runtime.sandbox_send(call).await
    }
    async fn send_with_fuel(&self, call: WalletCall, fuel: u128) -> crate::sandbox_run::Submission {
        self.runtime.sandbox_funded(call, fuel).await
    }
    async fn funded_before(
        &self,
        wallet: &[u8; 64],
        to: &[u8; 64],
        since: u64,
    ) -> Result<bool, String> {
        let (rows, _, gaps) = self
            .chain
            .with_gaps(
                (Some(wallet), Some("tee.wallet.sent"), Some(since)),
                None,
                |_| true,
            )
            .await?;
        if !gaps.is_empty() {
            return Err(LATE.into());
        }
        let target = hex::encode(to);
        for row in rows {
            let (_, event) = decoded(&row, wallet).ok_or("invalid tee.wallet.sent")?;
            if event.data["to"].as_str().ok_or("invalid tee.wallet.sent")? == target {
                return Ok(true);
            }
        }
        Ok(false)
    }
    async fn executed(
        &self,
        wallet: &[u8; 64],
        call: (u64, &[u8; 64]),
        from: u64,
    ) -> Result<Option<bool>, String> {
        let expired = self.now_s() > crate::state::expire_at(call.0);
        let ran = self.chain.executed(wallet, call, from).await?;
        Ok(ran.or(expired.then_some(false)))
    }
    async fn rent(&self, account: &[u8; 64]) -> Result<Option<Rent>, String> {
        Ok(self.chain.account_rent(account).await?.1)
    }
    async fn funds(&self, order: &[u8; 64]) -> Result<Option<(u128, Rent)>, String> {
        self.chain.contract_funds(order).await
    }
    async fn not_consumed(&self, node: &str, message_hash: &str) -> bool {
        self.chain
            .message_status(node, message_hash)
            .await
            .is_some()
    }
    async fn newest_block_time(&self) -> Result<u64, String> {
        self.chain.newest_block_time().await
    }
    async fn sign(&self, request: Vec<u8>) -> Option<Vec<u8>> {
        let response = self
            .signer
            .post("http://miner/v1/sandbox/sign")
            .header("content-type", "application/json")
            .body(request)
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        response.bytes().await.ok().map(|bytes| bytes.to_vec())
    }
    fn now_s(&self) -> u64 {
        use crate::GuestClock;
        SystemClock.now_ms() / 1000
    }
    fn block_production(&self) -> Duration {
        self.chain.block_production()
    }
}

/// The key of the file at `path` in the formats of `seed`; the SDK's key file may end its line, as
/// `openssl rand -hex 32` writes it.
pub fn read_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let file = std::fs::read(path).map(Zeroizing::new);
    let file = file.map_err(|error| format!("{}: {error}", path.display()))?;
    seed(file.trim_ascii()).map_err(|error| format!("{}: {error}", path.display()))
}

/// A new key in a new file at `path`, as 64 hex digits, which only its owner can read.
pub fn create_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let failed = |error: io::Error| format!("{}: {error}", path.display());
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(path).map_err(failed)?;
    #[cfg(windows)]
    let file = only_for_this_user(path, file).map_err(failed)?;
    let seed = Zeroizing::new(SigningKey::generate(&mut rand_core::OsRng).to_bytes());
    let digits = Zeroizing::new(hex::encode(&seed[..]));
    io::Write::write_all(&mut &file, digits.as_bytes()).map_err(failed)?;
    file.sync_all().map_err(failed)?;
    Ok(seed)
}

/// Windows has no file mode: the new, still empty file takes no access right from its directory,
/// and the user of this process gets the only one. It is then opened for this process alone, which
/// fails while somebody who opened it before still holds it.
#[cfg(windows)]
fn only_for_this_user(path: &Path, file: std::fs::File) -> io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    drop(file);
    let name = |variable| std::env::var(variable).map_err(io::Error::other);
    let user = format!("{}\\{}:F", name("USERDOMAIN")?, name("USERNAME")?);
    let mut icacls = std::process::Command::new("icacls");
    icacls.arg(path).args(["/inheritance:r", "/grant:r", &user]);
    if !icacls
        .stdout(std::process::Stdio::null())
        .status()?
        .success()
    {
        return Err(io::Error::other("cannot restrict the key file to its user"));
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).share_mode(0).open(path)
}

/// P1: the wallet key in the AVM SDK's key file format: the 32-byte seed as 64 hex digits, or
/// the JSON object `{"public": "<hex>", "secret": "<hex>"}` (AVM SDK `network.md`).
pub fn seed(wallet: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    let malformed = || "invalid wallet key".to_owned();
    let mut seed = Zeroizing::new([0; 32]);
    if hex::decode_to_slice(wallet, &mut seed[..]).is_ok() {
        return Ok(seed);
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct KeyFile {
        public: String,
        secret: Zeroizing<String>,
    }
    let key: KeyFile = serde_json::from_slice(wallet).map_err(|_| malformed())?;
    hex::decode_to_slice(key.secret.as_bytes(), &mut seed[..]).map_err(|_| malformed())?;
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    if hex::decode(&key.public).ok().as_deref() != Some(&public[..]) {
        return Err(malformed());
    }
    Ok(seed)
}

pub(crate) fn address(account: &[u8; 64]) -> String {
    format!(
        "{}:{}",
        hex::encode(&account[..32]),
        hex::encode(&account[32..])
    )
}

/// 3.1: a row of `source`'s query as the event that the programs read, with its `chain_order`:
/// its identity is its transaction and its `seq`, its time the time of its block. A row from
/// another emitter, or whose envelope has another form, is skipped; a row whose fields do not
/// have the form that its rule fixes has null data, which its consumer refuses.
fn decoded(row: &Value, source: &[u8; 64]) -> Option<(String, Event)> {
    let hex32 = |name: &str| decode_hex::<32>(row[name].as_str()?).ok();
    let emitter = emitter(row)?;
    let order = row["chain_order"].as_str()?.to_owned();
    let seq = u32::try_from(row["seq"].as_u64()?).ok()?;
    let name = row["event_name"].as_str()?.to_owned();
    if emitter != *source {
        return None;
    }
    let mut data = Map::new();
    let mut malformed = false;
    for field in row["fields"].as_array()? {
        let (Some(field_name), Some(kind)) = (field["name"].as_str(), field["type"].as_str())
        else {
            return None;
        };
        match (
            data.contains_key(field_name),
            field_value(&name, field_name, kind, &field["value"]),
        ) {
            (false, Some(value)) => {
                data.insert(field_name.to_owned(), value);
            }
            _ => malformed = true,
        }
    }
    if row["parts"]
        .as_array()
        .is_some_and(|parts| !parts.is_empty())
    {
        joined_fields(&serde_json::from_value(row.clone()).ok()?, &mut data);
    }
    let event = Event {
        chain_order: order.clone(),
        id: [&hex32("tx_hash")?[..], &seq.to_be_bytes()].concat(),
        source: emitter,
        name,
        data: if malformed {
            Value::Null
        } else {
            Value::Object(data)
        },
        block_time: row["time"].as_u64()?,
    };
    Some((order, event))
}

/// The values that the parts of `event` add to its `data`: a joined value has the last word of the
/// name of its parts, in hex; another part adds its own fields. A value without all its parts is
/// not there, which its consumer refuses.
pub(crate) fn joined_fields(event: &avm_events::Event, data: &mut Map<String, Value>) {
    for name in avm_events::parts_of(&event.event_name) {
        if event.numbered(name) {
            let key = if *name == "tee.request.rows" {
                "rows"
            } else {
                name.rsplit('.').next().unwrap_or(name)
            };
            data.extend(
                event
                    .joined(name)
                    .map(|v| (key.to_owned(), json!(hex::encode(v)))),
            );
            continue;
        }
        for field in event.part(name).into_iter().flat_map(|part| &part.fields) {
            let value = json!(field.value);
            let value = field_value(&event.event_name, &field.name, &field.kind, &value);
            if let Some(value) = value.filter(|_| !data.contains_key(&field.name)) {
                data.insert(field.name.clone(), value);
            }
        }
    }
}

fn is_sandbox_order_event(name: &str) -> bool {
    matches!(
        name,
        sandbox::ORDER_CREATED
            | "tee.sandbox.order_authorized"
            | sandbox::LEASE_DELIVERED
            | sandbox::LEASE_CLOSED
            | "tee.sandbox.refund_sent"
    )
}

fn is_seller_book_event(name: &str) -> bool {
    matches!(
        name,
        "tee.offer.stored" | "tee.offer.deleted" | "tee.request.closed"
    )
}

/// The contract that emitted a row.
fn emitter(row: &Value) -> Option<[u8; 64]> {
    let hex32 = |name: &str| decode_hex::<32>(row[name].as_str()?).ok();
    [hex32("src_dapp_id")?, hex32("src_account")?]
        .concat()
        .try_into()
        .ok()
}

/// A row's field as the seller program reads it, in the form the stand gives (`field_form`):
/// `type` names the AVM kind and `value` is a string, hex for `data` and `<dapp>:<account>` for
/// `address` (AVM `event-log.md`, Block Manager AVM Event Index). None when it has another form
/// than its entry.
fn field_value(event: &str, name: &str, kind: &str, value: &Value) -> Option<Value> {
    let text = value.as_str();
    let bytes = || hex::decode(text?).ok();
    Some(match (field_form(event, name), kind) {
        (Some(Form::Text), "data") => {
            let text = String::from_utf8(bytes()?).ok().filter(|t| t.is_ascii())?;
            json!(text)
        }
        (Some(Form::Json), "data") => strict_json(&bytes()?).ok()?,
        (None, "u64") => json!(text?.parse::<u64>().ok()?),
        (Some(Form::Amount) | None, "u128") => json!(text?.parse::<u128>().ok()?.to_string()),
        (Some(Form::Data) | None, "data") => json!(hex::encode(bytes()?)),
        (None, "text") => json!(text?),
        (None, "bool") => match text? {
            "true" => json!(true),
            "false" => json!(false),
            _ => return None,
        },
        (None, "address") => {
            let (dapp, account) = text?.split_once(':')?;
            let address = [
                decode_hex::<32>(dapp).ok()?,
                decode_hex::<32>(account).ok()?,
            ];
            json!(hex::encode(address.concat()))
        }
        (None, _) => Value::Null,
        _ => return None,
    })
}

/// The form of an event field that is not read by its wire kind alone.
pub(crate) enum Form {
    /// ASCII bytes.
    Text,
    /// Raw bytes represented as hex in an Event.
    Data,
    /// The bytes of one JSON value.
    Json,
    /// An amount of money, u128 on the wire.
    Amount,
}

/// Canon rules fix `tee.params.*` (N4), `tee.release.admitted`
/// and `tee.verified` (V10), and §3.1 the JSON and the amounts of money.
/// Every other field is read by its wire kind: B5 and S9 give raw bytes, and
/// the seller program itself checks the length of hex and the range of a number.
pub(crate) fn field_form(event: &str, name: &str) -> Option<Form> {
    Some(match (event, name) {
        ("tee.release.admitted", "platform")
        | ("tee.verified", "hw_identity")
        | ("tee.offer.stored", "endpoint")
        | ("tee.book.created", "model_name") => Form::Text,
        ("tee.request.closed", "report_hash")
        | ("tee.offer.stored" | "tee.offer.deleted", "provider")
        | ("tee.offer.stored", "rates_sha256")
        | ("tee.offer.stored", "list")
        | ("tee.stream.rates", "rates")
        | ("tee.stream.deployed", "terms")
        | ("tee.stream.extended", "init_data_hash") => Form::Data,
        ("tee.params.tuning", "tuning") | ("tee.params.market", "market") => Form::Json,
        ("tee.request.closed", "commission")
        | ("tee.stream.funded" | "tee.stream.refunded" | "tee.request.closed", "amount") => {
            Form::Amount
        }
        _ => return None,
    })
}

#[cfg(test)]
#[path = "network_appraiser_tests.rs"]
mod appraiser_tests;

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn start() -> Start {
        Start {
            settings: Settings {
                block_managers: vec!["https://block-manager.invalid".into()],
                roots: Vec::new(),
                block_production_ms: 1,
                nodes: vec!["http://node.invalid".into()],
                sdk: PathBuf::new(),
                wasmtime_profile: PathBuf::new(),
                network_id: None,
                wallet_acab: PathBuf::new(),
                key_dir: PathBuf::new(),
                gosh: [1; 32],
                packages: k1::PackageIds::fresh([2; 352]),
                book: BookArtifacts {
                    wasm: PathBuf::new(),
                    acab: PathBuf::new(),
                    descriptor: PathBuf::new(),
                },
                verifiers: Vec::new(),
            },
            platform: "snp".into(),
            fees: Fees {
                rent_per_day: 1,
                payout: 1,
                invoice_report: 0,
                work: 1,
                deploy: 1,
            },
            storage: sandbox::StorageFunding {
                attachment: 1,
                interval_s: 1,
            },
            verifier_wasm: None,
            nitro_verifier_wasms: Vec::new(),
            sandbox: None,
        }
    }

    /// T §3.4: a dstack container mounts the program's volume at `/run/miner` itself; the UKI has
    /// `/run/miner/seller`. Neither needs the socket, which the miner can make later.
    #[test]
    fn t3_4_the_tool_socket_is_found_in_both_forms_of_the_cvm() {
        let run = tempfile::tempdir().unwrap();
        let run = run.path();
        assert_eq!(tool_socket(run), run.join("miner.sock"));
        std::fs::create_dir(run.join("seller")).unwrap();
        assert_eq!(tool_socket(run), run.join("seller/miner.sock"));
    }

    /// P19, AVM SDK `network.md`: a send that the node did not refuse keeps the message hash
    /// and the node that queued it; only that node's code of an unconsumed message refuses it.
    #[test]
    fn p19_a_send_keeps_its_message_and_node_and_only_the_node_code_refuses_it() {
        let reply = |status: &str, code: &str, http: u64| {
            serde_json::to_vec(&json!({"outcome":{"status":status,"message_hash":"ab",
                "url":"http://10.0.0.1:8600/v2/avm/messages","http_status":http,
                "error":{"code":code,"message":"text"}}}))
            .unwrap()
        };
        for status in ["consumed", "not_final"] {
            assert_eq!(
                send_error(&reply(status, "", 200)),
                SendError::Unknown {
                    message_hash: Some("ab".into()),
                    node: Some("http://10.0.0.1:8600".into()),
                }
            );
        }
        assert_eq!(send_error(b"no json"), SendError::unknown());
        let expired = reply("failed", "MESSAGE_EXPIRED", 200);
        assert_eq!(status_refusal(&expired).as_deref(), Some("text"));
        assert_eq!(
            status_refusal(&reply("failed", "MESSAGE_EXPIRED", 404)),
            None
        );
        assert_eq!(status_refusal(&reply("failed", "", 200)), None);
        assert_eq!(status_refusal(&reply("queued", "", 200)), None);
        assert_eq!(status_refusal(&reply("consumed", "", 200)), None);
    }

    /// X6: the transport reads the network id that the SDK signs for, also the default one, 32
    /// bytes of 0x22 (AVM SDK `network.md`), of a network that names none.
    #[test]
    fn x6_the_chain_gives_its_network_id() {
        for (id, signed) in [(None, [0x22; 32]), (Some([7; 32]), [7; 32])] {
            let mut start = start();
            start.settings.network_id = id;
            let chain = NetworkChain::new(start.settings, &[], &[]).unwrap();
            assert_eq!(Chain::network_id(&chain), Some(signed));
        }
    }

    /// K1: the chain names the K3 contract that a release of its own network and package vector
    /// gives.
    #[test]
    fn k1_the_chain_gives_its_code_store() {
        let release = NetworkRelease {
            network: [1; 32],
            market_package_vector: [2; 352].into(),
            service_package: [3; 32],
            order_package: [4; 32],
            order_selected_code_id: [5; 32],
            order_code_hash: [6; 32],
            order_descriptor_hash: [7; 32],
        };
        for (gosh, same) in [([1; 32], true), ([9; 32], false)] {
            let mut start = start();
            start.settings.gosh = gosh;
            start.settings.packages = k1::PackageIds::fresh([2; 352]);
            let chain = NetworkChain::new(start.settings, &[], &[]).unwrap();
            assert_eq!(dc::code_store(&release) == Some(chain.code_store()), same);
        }
    }

    /// K4, M P2: "the measured reader obtains the exact public executable from the already-approved
    /// release/build artifact, available before owner binding": the seller program built from the
    /// image has the opening of its `verifier.wasm`, so the selection of that code gives a view.
    #[test]
    fn k4_the_seller_of_the_image_opens_the_selection_of_its_verifier_wasm() {
        use crate::state::support as fx;
        let record =
            br#"{"critical":false,"current":{},"effective_at":"1","previous":{},"scope":"snp:*:*"}"#;
        let mut segment = b"tee.policy.v1\0".to_vec();
        segment.extend((record.len() as u32).to_le_bytes());
        segment.extend(record);
        let mut data = vec![1, 0, 0x41, 0, 0x0b, segment.len() as u8];
        data.extend(&segment);
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        wasm.extend([11, data.len() as u8]);
        wasm.extend(&data);
        let json = json!({
            "block_managers":["https://block-manager.invalid"],"roots":[],
            "nodes":["http://node.invalid:8600"],"network_id":null,"system_minters":[],
            "time_to_produce_block_millis":330,
            "gosh":"77".repeat(32),"packages":"88".repeat(352),
            "platform":"snp",
            "fees":{"rent_per_day":"1","payout":"2","work":"3","deploy":"4"},
            "storage_attachment":"700000007","storage_interval_s":500_000,
        });
        let image = tempfile::tempdir().unwrap();
        std::fs::write(image.path().join("verifier.wasm"), &wasm).unwrap();
        let start = Start::read(
            json.to_string().as_bytes(),
            image.path(),
            Path::new("/keys"),
        );
        let start = start.unwrap();
        let inputs = start.seller_inputs();
        let [parameters, verifier, releases] = inputs.contracts;
        let own = *blake3::hash(&wasm).as_bytes();
        for (code_hash, opened) in [(own, true), ([8; 32], false)] {
            let mut seller = inputs.build(&start, fx::TLS, fx::WALLET, fx::miner_key());
            let seller = seller.as_mut().unwrap();
            // The file is of use only as the selected code.
            let chain = NetworkChain::new(start.settings.clone(), &[], &[]).unwrap();
            if let Some(wasm) = chain.verifier_code(&dc::package(&code_hash)) {
                assert!(seller.verifier_executable(&wasm));
            }
            seller.check_clock(fx::NOW * 1000, fx::NOW * 1000).unwrap();
            let events = [
                (
                    parameters,
                    "tee.params.market",
                    json!({"market":fx::market()}),
                ),
                (
                    releases,
                    "tee.release.admitted",
                    json!({"release_id":"01".repeat(32),"platform":"snp",
                        "measurements_sha256":"81".repeat(32)}),
                ),
                (
                    verifier,
                    "tee.code.selected",
                    json!({"selected_code_id":"07".repeat(32),"code_hash":hex::encode(code_hash)}),
                ),
            ];
            for (id, (source, name, data)) in events.into_iter().enumerate() {
                let event = Event {
                    chain_order: String::new(),
                    id: vec![id as u8],
                    source,
                    name: name.into(),
                    data,
                    block_time: fx::NOW,
                };
                seller.observe(event).unwrap();
            }
            let views: Vec<Value> = seller
                .tick()
                .into_iter()
                .filter_map(|action| match action {
                    crate::Action::Admitted { body } => Some(body),
                    _ => None,
                })
                .collect();
            if opened {
                assert_eq!(views.len(), 1);
                assert_eq!(views[0]["policy_selection"], "07".repeat(32));
            } else {
                assert_eq!(views, [json!({"release_view":null})]);
            }
        }
    }

    /// M W1, GOSH Sandbox Security Protocol S8.2: the prefunding of an external wallet Init is the wallet's
    /// own FUEL reserve, the delivery fee of that Init and the account Init fee, plus the
    /// Boosts deploy and its paid route.
    #[test]
    fn the_wallet_init_funding_is_the_reserve_both_fees_and_the_boosts_funding() {
        let start = start();
        let chain = NetworkChain::new(start.settings, &[], &[]).unwrap();
        assert_eq!(
            chain.wallet_init_funding(),
            DEPLOY_FUEL
                + tee_market_api::DELIVERY_FEE
                + tee_market_api::INIT_FEE
                + tee_market_api::ACCOUNT_START
                + tee_market_api::WALLET_BOOSTS_FUNDING
        );
    }

    /// The messages that a client signs in its own process are, by their hashes, those of the AVM
    /// SDK 0.7.7 commands with the same inputs at first publication.
    #[test]
    fn an_own_message_is_the_message_of_the_sdk_command() {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let mut config = avm_config::network_execution_config([0; 32]);
        let times = (1_700_000_000, 1_700_000_300);
        let address = [[5; 32], [6; 32]].concat().try_into().unwrap();
        let send = Ingress {
            deploy: false,
            method: crate::method_id("wallet.send"),
            nonce: 1_700_000_000_123,
        };
        let body = [5, 0, 0, 0, 1, 2, 3, 4, 5];
        let sent = signed_external(&signer, &config, &address, &send, 1_001, times, &body);
        assert_eq!(
            hex::encode(sent.unwrap().1),
            "625c24291b50b5e85310571b4eaf3a78f0f3b12fe22a763d7c7de5109ae18853"
        );

        let hash = |text: &str| decode_hex::<32>(text).unwrap();
        let code = tee_market_api::k1::child_code(
            &hash("94410346d7d105e2bb955c7fc55201acae3f4e21680e382aa2c6abf3c4d958c1"),
            &hash("b21c376c985df5ae915a17d9b7d2a1af0908d4a4e12fd364ef74553e07139eea"),
        );
        config.system.network_id = [0x22; 32];
        let (salt, data) = (b"salt", [1, 2, 3, 4, 5]);
        let (address, envelope) = committed_deploy(&code, &[8; 32], salt, &data);
        let init = Ingress::deploy(code.deploy_method);
        let sent = signed_external(&signer, &config, &address, &init, 1_001, times, &envelope);
        assert_eq!(
            hex::encode(sent.unwrap().1),
            "ba9bb3752c8f39386c3866ddce800717f3bfd3db5a1eefd6210ac600bb6c85f5"
        );
    }

    /// K4: the signer reads both owner upgrades from a release catalog. The release
    /// command compares the actual published ids and preimages with the contract builds.
    #[test]
    fn the_listed_codes_of_an_owner_have_their_listed_ids() {
        let entry = |name: &str, wasm: [u8; 32], descriptor: [u8; 32]| {
            let code = tee_market_api::k1::child_code(&wasm, &descriptor);
            json!({
                "name": name,
                "package_id": hex::encode(code.package_id),
                "selected_code_id": hex::encode(code.selected_code_id),
                "code_hash": hex::encode(wasm),
                "descriptor_hash": hex::encode(descriptor)
            })
        };
        let file = json!({"contracts": [
            entry("wallet", [1; 32], [2; 32]),
            entry("boosts", [3; 32], [4; 32])
        ]});
        for name in ["wallet", "boosts"] {
            let listed =
                |field| crate::update::listed(&file["contracts"], name, field).expect(field);
            let version = crate::update::version(&file, name, listed("package_id")).unwrap();
            assert_eq!(listed("selected_code_id"), version.selected_code_id);
        }
    }

    #[test]
    fn wallet_address_parse_checks_both_parts() {
        let address = [7; 64];
        assert_eq!(parse_wallet(&hex::encode(address)).unwrap(), address);
        assert_eq!(
            parse_wallet(&format!(
                "{}:{}",
                hex::encode([7; 32]),
                hex::encode([7; 32])
            ))
            .unwrap(),
            address
        );
        assert!(parse_wallet(&hex::encode([7; 32])).is_err());
    }

    /// The Boosts migration: the external Init is a signed deploy with the migration method, and
    /// the SDK's network client carries it over TLS to the node under the network's trust roots.
    #[test]
    fn a_migration_wallet_init_is_a_signed_deploy_sent_over_tls() {
        use avm_message_codec::{external_signed_payload_hash, parse_message_view, MessageView};
        use std::io::{Read, Write};
        let signer = SigningKey::from_bytes(&[7; 32]);
        let config = avm_config::network_execution_config([0; 32]);
        let (address, body, times) = ([5; 64], [6; 300], (1_000, 1_300));
        let init = Ingress::deploy(tee_market_api::wallet_account::INIT_MULTISIG);
        let (message, hash) =
            signed_external(&signer, &config, &address, &init, 9, times, &body).unwrap();
        let MessageView::External(view) = parse_message_view(&message, &config).unwrap() else {
            panic!("an external message")
        };
        assert_eq!(view.body(), body);
        let digest = external_signed_payload_hash(&view, &config);
        let signature = message.last_chunk::<64>().unwrap();
        signer
            .verifying_key()
            .verify_strict(&digest, &signature.into())
            .unwrap();
        let method = tee_market_api::wallet_account::INIT_MULTISIG;
        assert_eq!(message[1], 3);
        assert_eq!(message[8..16], method.to_le_bytes());
        // The FUEL reserve, and the first nonce of the key.
        assert_eq!(message[16..32], 9u128.to_le_bytes());
        assert_eq!(message[32..40], 1u64.to_le_bytes());
        assert_eq!(message[48..112], address);

        let certificate = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.cert.der().clone()).unwrap();
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(certificate.key_pair.serialize_der().into());
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.cert.der().clone()], key)
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!(
            "https://localhost:{}",
            listener.local_addr().unwrap().port()
        );
        let answers = [
            json!({"result":{"message_hash":hex::encode(hash),"status":"queued"}}),
            json!({"result":{"message_hash":hex::encode(hash),"status":"consumed"}}),
        ];
        let node = std::thread::spawn(move || {
            let server = Arc::new(server);
            for answer in answers {
                let session = rustls::ServerConnection::new(server.clone()).unwrap();
                let (socket, _) = listener.accept().unwrap();
                let mut stream = rustls::StreamOwned::new(session, socket);
                let mut request = Vec::new();
                let get =
                    |request: &[u8]| request.starts_with(b"GET") && request.ends_with(b"\r\n\r\n");
                while !request.ends_with(b"]") && !get(&request) {
                    let mut part = [0; 1024];
                    let read = stream.read(&mut part).unwrap();
                    request.extend(&part[..read]);
                }
                let body = answer.to_string();
                let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
                stream.write_all((head + &body).as_bytes()).unwrap();
                stream.conn.send_close_notify();
                stream.flush().unwrap();
            }
        });
        let mut connect = |origin: &str, deadline| node_connection(origin, roots.clone(), deadline);
        let outcome = avm_network_client::submit_external_through(
            &mut connect,
            &origin,
            None,
            None,
            &message,
            hash,
            u32::MAX,
        )
        .unwrap();
        assert_eq!(outcome["status"], "consumed", "{outcome}");
        node.join().unwrap();
    }

    /// P1, M K1: the seller starts without a profile file; the book of a
    /// model that a config selects is that model's K1 book.
    #[test]
    fn starts_without_profiles_and_derives_the_books() {
        let start = start();
        let mut seller = start
            .seller_inputs()
            .build(&start, [0; 32], [0; 32], [0; 32])
            .unwrap();
        let model = "gpt-oss-120b";
        let config = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
            "models":{model:{"https://api.groq.com/openai/v1":{"prices":[1,1,1],"deals":1}}}});
        seller
            .configure(&serde_json::to_vec(&config).unwrap())
            .unwrap();
        let book = k1::book(&start.settings.packages, &start.settings.gosh, model, 0);
        assert_eq!(seller.0.book_model(&book).as_deref(), Some(model));
    }
}

#[cfg(test)]
mod wallet_selector_cases {
    use super::*;
    #[test]
    fn both_modes_sign_the_owner_and_nonce() {
        use avm_message_codec::{external_signed_payload_hash, parse_message_view, MessageView};

        let signer = SigningKey::from_bytes(&[7; 32]);
        let config = avm_config::network_execution_config([0; 32]);

        let packages = tee_market_api::Packages {
            book: [2; 32],
            boosts: [3; 32],
            code_store: [4; 32],
            order: [5; 32],
            mining_root: [6; 32],
            parameters: [7; 32],
            nitro: [8; 32],
            snp: [9; 32],
            tdx: [10; 32],
            wallet: [11; 32],
            mamaboard_catalog: [12; 32],
        };
        let shared = tee_market_api::k1::shared(&[1; 32], &tee_market_api::Ids { packages });
        let times = (1_000, 1_300);
        let code =
            tee_market_api::k1::selected_code(&shared.ids.packages.wallet, &[1; 32], &[2; 32]);
        for migrate in [false, true] {
            let descriptor = WalletDescriptor {
                owner: [4; 64],
                nonce: [5; 32],
                migrate,
            };
            let address = descriptor.address(&shared);
            let body = descriptor.deploy(&shared, &code).unwrap();
            let selector = tee_market_api::wallet_account::INIT_MULTISIG;
            let init = Ingress::deploy(selector);
            let (message, _hash) =
                signed_external(&signer, &config, &address, &init, 9, times, &body).unwrap();
            let MessageView::External(view) = parse_message_view(&message, &config).unwrap() else {
                panic!("an external message")
            };
            assert_eq!(view.body(), body);
            let digest = external_signed_payload_hash(&view, &config);
            let signature = message.last_chunk::<64>().unwrap();
            signer
                .verifying_key()
                .verify_strict(&digest, &signature.into())
                .unwrap();

            assert_eq!(message[1], 3);
            assert_eq!(message[8..16], selector.to_le_bytes());
            assert_eq!(message[48..112], address);
        }
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;
    #[test]
    fn each_node_is_tried_before_the_pause_and_only_until_expiry() {
        let mut rounds = 0;
        let mut now = 0;
        let mut delays = Vec::new();
        for tried in 0.. {
            let Some(delay) = next_node(tried, 3, 5, now, &mut rounds) else {
                break;
            };
            delays.push(delay.as_secs());
            now += delay.as_secs();
        }
        assert_eq!(delays, [0, 0, 1, 0, 0, 2, 0, 0, 2]);
        assert_eq!(now, 5);
    }

    #[test]
    fn a_failure_at_any_post_keeps_the_first_possible_execution() {
        for lost in 0..5 {
            for reached in [false, true] {
                let mut uncertain = false;
                for index in 0..5 {
                    let limited = json!({"status":"refused","http_status":429});
                    let reply = if index == lost {
                        &Value::Null
                    } else {
                        &limited
                    };
                    assert!(send_again(reply, index != lost || reached, &mut uncertain));
                }
                let refused = json!({"status":"refused","http_status":400});
                assert!(!send_again(&refused, true, &mut uncertain));
                assert_eq!(uncertain, reached);
            }
        }
    }

    /// 3.1: the pause grows with each refusal of the Block Manager in a row, whatever was asked.
    #[tokio::test(start_paused = true)]
    async fn each_refusal_in_a_row_lengthens_the_pause_of_its_block_manager() {
        let line = Line::of("https://limited.invalid", &[]).unwrap();
        for seconds in 1..=3 {
            line.refused(None);
            line.refused(None);
            let pause = line.limit().unwrap() - Instant::now();
            assert_eq!(pause, Duration::from_secs(seconds));
            tokio::time::advance(pause).await;
        }
    }

    #[test]
    fn the_network_can_lengthen_each_growing_pause() {
        let said = [None, Some("soon"), Some("0"), Some("2"), Some(" 86400 ")];
        assert_eq!(
            said.map(|text| limit_pause(text, 3).as_secs()),
            [3, 3, 3, 3, 86_400]
        );
    }
}

#[cfg(test)]
mod signed_retransmission {
    use super::*;

    #[test]
    fn p19_taken_then_included_on_next_node() {
        use std::cell::Cell;
        for copies in [1, 10] {
            let signer = SigningKey::from_bytes(&[7; 32]);
            let config = avm_config::network_execution_config([0; 32]);
            let call = Ingress {
                deploy: false,
                method: crate::method_id("wallet.send"),
                nonce: 42,
            };
            let (wire, hash) = signed_external(
                &signer,
                &config,
                &[5; 64],
                &call,
                100_000,
                (0, 300),
                &[0; 4],
            )
            .unwrap();
            let now = Cell::new(0);
            let mut posts = Vec::new();
            let mut accepted = 0;
            let mut effects = 0;
            let result = deliver(
                &["a".into(), "b".into()],
                300,
                |node| {
                    posts.push((node.to_string(), now.get()));
                    let nonce = u64::from_le_bytes(wire[32..40].try_into().unwrap());
                    assert_eq!(nonce, 42);
                    assert_eq!(
                        hash,
                        signed_external(
                            &signer,
                            &config,
                            &[5; 64],
                            &call,
                            100_000,
                            (0, 300),
                            &[0; 4]
                        )
                        .unwrap()
                        .1
                    );
                    if (copies == 10 || posts.len() > 1) && nonce > accepted {
                        accepted = nonce;
                        effects += 1;
                    }
                    let state = if posts.len() > copies {
                        "consumed"
                    } else {
                        "queued"
                    };
                    Some((json!({"status":state,"http_status":200}), true))
                },
                || now.get(),
                |delay| now.set(now.get() + delay.as_secs()),
            )
            .unwrap();
            assert_eq!(result["status"], "consumed");
            assert_eq!(posts.len(), copies + 1);
            assert_eq!(posts[1], ("b".into(), 5));
            assert_eq!(now.get(), 5 * copies as u64 * (copies as u64 + 1) / 2);
            assert_eq!(effects, 1);
        }
    }

    #[test]
    fn p19_each_pass_refused_then_one_copy_queued() {
        use std::cell::Cell;
        for k in 0..10 {
            let mut calls = 0;
            let now = Cell::new(0);
            let outcome = deliver(
                &["a".into()],
                300,
                |_| {
                    calls += 1;
                    if calls <= k {
                        return Some((json!({"status":"refused","http_status":429}), true));
                    }
                    if calls == k + 1 {
                        return Some((json!({"status":"queued"}), true));
                    }
                    if calls == k + 2 {
                        return Some((json!({"status":"refused","http_status":400}), true));
                    }
                    Some((json!({"status":"consumed"}), true))
                },
                || now.get(),
                |delay| now.set(now.get() + delay.as_secs()),
            )
            .unwrap();
            assert_eq!(outcome["status"], "consumed");
            assert_eq!(now.get(), k * (k + 1) / 2 + 15);
        }
    }
    #[test]
    fn p19_stops_before_signed_expiry() {
        use std::cell::Cell;
        let now = Cell::new(0);
        let mut times = Vec::new();
        let reply = deliver(
            &["a".into()],
            15,
            |_| {
                times.push(now.get());
                Some((json!({"status":"not_final"}), true))
            },
            || now.get(),
            |d| now.set(now.get() + d.as_secs()),
        );
        assert!(reply.is_err());
        assert_eq!(times, [0, 5]);
    }
}
