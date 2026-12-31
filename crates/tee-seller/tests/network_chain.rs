//! The network chain link of `tee_seller::network` (`TEE_Market.md` introduction, 3.1, P10,
//! P13, P19, C2, C11, W1): the reads of the Block Manager's GraphQL, which a TLS server with
//! recorded answers stands in for, and the wallet's `send` through the AVM SDK, for which a shell
//! script stands in. The test against a network is off until the Block Manager read is pinned.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};
use tee_miner_provider_api::prices::PriceList as _;

use axum::body::{to_bytes, Body};
use ed25519_dalek::SigningKey;
use hyper::{body::Incoming, service::service_fn, Request, Response};
use serde_json::{json, Value};
use tee_seller::{
    avm_events::{Event, EventField},
    daughter_chain, k1, method_id,
    network::{Account, BookArtifacts, NetworkChain, Settings, Start},
    sandbox::{self, Closed as SandboxClosed},
    Chain, SendError, WalletCall,
};
use tokio::{net::TcpListener, time::Instant};

/// The rates of one row; a cache write costs the input price.
fn one_row([input, cached, output]: [u64; 3], length: u32) -> tee_market_api::Rates {
    tee_market_api::Rates::chat([0; 32], &[(length, [input, cached, input, input, output])])
}

#[path = "network_chain/code.rs"]
mod code;
#[path = "../../../tests/sandbox/daughter_chain_events.rs"]
mod fx;
mod support;
#[path = "network_chain/unserved_events.rs"]
mod unserved_events;

const GOSH: [u8; 32] = [0x77; 32];
const PACKAGES: k1::PackageIds = k1::PackageIds::fresh([0x88; 352]);
const OTHER_WALLET: [u8; 64] = [0x22; 64];
const BOOK: [u8; 64] = [0x33; 64];
const PARAMETERS: [u8; 64] = [0x44; 64];
const DEAL: [u8; 64] = stream(0x55);
const OTHER_DEAL: [u8; 64] = stream(0x66);
const fn stream(account: u8) -> [u8; 64] {
    let mut address = [account; 64];
    let mut i = 0;
    while i < 32 {
        address[i] = BOOK[i];
        i += 1;
    }
    address
}
fn descriptor(migrate: bool) -> tee_seller::network::WalletDescriptor {
    tee_seller::network::WalletDescriptor {
        owner: [0x31; 64],
        nonce: [0x47; 32],
        migrate,
    }
}

fn wallet_id() -> [u8; 32] {
    let d = descriptor(false);
    tee_market_api::wallet_account::multisig_identity(
        tee_market_api::Address(d.owner),
        &d.nonce,
        d.migrate,
    )
}

fn wallet() -> [u8; 64] {
    k1::wallet(&PACKAGES, &GOSH, &wallet_id())
}

fn encoded_wallet(state: tee_market_api::WalletState) -> Vec<u8> {
    use tee_market_api::{
        wallet_account::{MultisigAuthority, WalletAccount},
        Encode,
    };
    let d = descriptor(false);
    WalletAccount::MultisigWallet(
        Box::new(state),
        MultisigAuthority {
            owner: tee_market_api::Address(d.owner),
            deployment_nonce: d.nonce,
            operational_key: wallet_key(),
            registration_current: false,
            key_generation: 1,
            module_current: false,
        },
    )
    .to_bytes()
}

#[tokio::test]
async fn signer_rotation_and_revocation_keep_the_bound_account() {
    use tee_market_api::{wallet_account::WalletAccount, Decode, Encode};
    let client = link(Fake::default(), |_| {}).await;
    let address = wallet();
    let mut account_state = WalletAccount::from_bytes(&wallet_state(13)).unwrap();
    let replacement = [8; 32];
    let public = SigningKey::from_bytes(&replacement)
        .verifying_key()
        .to_bytes();
    for (generation, key) in [
        (1, wallet_key()),
        (2, [0; 32]),
        (3, public),
        (4, wallet_key()),
    ] {
        let WalletAccount::MultisigWallet(_, auth) = &mut account_state else {
            panic!("owner Wallet")
        };
        auth.operational_key = key;
        auth.key_generation = generation;
        client.fake.lock().unwrap().accounts.insert(
            account(&address),
            account_payload(address, &account_state.to_bytes()),
        );
        assert_eq!(
            client.chain.check_signer(seed_hex().as_bytes()).await.ok(),
            (key == wallet_key()).then_some(generation)
        );
        assert_eq!(
            client
                .chain
                .check_signer(hex::encode(replacement).as_bytes())
                .await
                .ok(),
            (key == public).then_some(generation)
        );
        assert_eq!(client.chain.wallet_id().await.unwrap(), wallet_id());
        assert_eq!(client.chain.configured_wallet().unwrap(), address);
    }
}

fn dapp(address: &[u8; 64]) -> String {
    hex::encode(&address[..32])
}
fn account(address: &[u8; 64]) -> String {
    hex::encode(&address[32..])
}

/// An `avm_events` node as the Block Manager serves it; its transaction hash follows from its
/// `chain_order`, a run of hex digits.
fn row(order: &str, source: [u8; 64], name: &str, block: &str, time: u64, fields: Value) -> Value {
    json!({
        "chain_order": order,
        "block_id": block,
        "src_dapp_id": dapp(&source),
        "src_account": account(&source),
        "tx_hash": format!("{order:0>64}"),
        "lt": "1",
        "time": time,
        "seq": 0,
        "kind": "EXTERNAL",
        "event_class": "1",
        "event_name": name,
        "topics": [account(&source)],
        "fields": fields,
    })
}

fn field(name: &str, kind: &str, value: Value) -> Value {
    json!({"name": name, "type": kind, "value": value})
}

fn data(bytes: &[u8]) -> Value {
    json!(hex::encode(bytes))
}

/// B5: a packed deployment with valid terms and the given stream and wallets.
fn terms(stream: [u8; 64], seller: [u8; 64], buyer: [u8; 64]) -> Value {
    let mut bytes = [&stream[32..], &seller, &buyer].concat();
    bytes.resize(288, 0);
    for value in [50u64, 1] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    bytes.extend_from_slice(&1_000_000u128.to_be_bytes());
    // M G12: the compact deploy event names the endpoint by its digest.
    bytes.push(32);
    bytes.extend_from_slice(&<sha2::Sha256 as sha2::Digest>::digest(
        b"https://bench.example/v1",
    ));
    json!([field("terms", "data", data(&bytes))])
}

fn deployed(order: &str, stream: [u8; 64], seller: [u8; 64], buyer: [u8; 64]) -> Value {
    row(
        order,
        BOOK,
        "tee.stream.deployed",
        &format!("{order:0>64}"),
        100,
        terms(stream, seller, buyer),
    )
}

/// The next event of the transaction of `of`, one of its parts.
fn part(of: &Value, at: u32, name: &str, fields: Value) -> Value {
    let mut part = of.clone();
    // Before every later row: `-` precedes the digits.
    part["chain_order"] = json!(format!("{}-{at}", of["chain_order"].as_str().unwrap()));
    part["seq"] = json!(of["seq"].as_u64().unwrap() + u64::from(at));
    part["event_name"] = json!(name);
    part["fields"] = fields;
    part
}

/// The parts that a contract always emits with this event, as short as they can be, for a test that
/// does not name them.
fn price_list(of: &Value) -> Option<Value> {
    (of["event_name"] == "tee.offer.stored").then(|| {
        let fields = json!([
            field("part", "u64", json!("1")),
            field("parts", "u64", json!("1")),
            field(
                "data",
                "data",
                support::listed_offer(
                    &support::rates(&support::deal_fields(support::STREAM))["rates"],
                    [0, 0]
                )[1]
                .1["data"]
                    .clone()
            ),
        ]);
        part(of, 2, "tee.offer.list", fields)
    })
}

fn least_part(of: &Value) -> Option<Value> {
    static ROWS: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| {
        let rows = support::rows(&support::report([0; 64], 1, 1, 5).list);
        json!([
            field("part", "u64", json!("1")),
            field("parts", "u64", json!("1")),
            field("rows", "data", json!(rows)),
        ])
    });
    Some(match of["event_name"].as_str()? {
        "tee.offer.stored" => {
            let endpoint = json!([
                field("endpoint", "data", data(b"https://seller.example")),
                field("slots", "u64", json!("3")),
            ]);
            part(of, 1, "tee.offer.endpoint", endpoint)
        }
        "tee.request.closed" => part(of, 1, "tee.request.rows", ROWS.clone()),
        _ => return None,
    })
}

/// The rows of `event` and its parts, the first one with the `chain_order` `order`.
fn rows_of(order: &str, event: &Event) -> Vec<Value> {
    let mut own = event.clone();
    let parts = std::mem::take(&mut own.parts);
    let mut row = json!(own);
    row["chain_order"] = json!(order);
    let mut rows = vec![row];
    for (at, event) in parts.iter().enumerate() {
        rows.push(part(
            &rows[0],
            at as u32 + 1,
            &event.event_name,
            json!(event.fields),
        ));
    }
    rows
}

/// The Block Manager's state and the requests it was sent.
struct Fake {
    long_history: bool,
    newest: u64,
    after_head: Option<Value>,
    /// A concurrent append immediately after the first time-filtered page.
    after_suffix: Option<Value>,
    /// The time of the state that an account read gives.
    state_s: u64,
    rows: Vec<Value>,
    accounts: BTreeMap<String, String>,
    /// The packed blocks by their hash, whether a request for one gets no answer, and how many
    /// requests looked for a code.
    blocks: BTreeMap<String, String>,
    silent_blocks: bool,
    code_requests: usize,
    unavailable_state: Option<String>,
    /// The account reads, in order.
    account_reads: Vec<String>,
    updates: Vec<Value>,
    /// The `after_chain_order` and `before_chain_order` of blocks whose events it does not have.
    gap: Option<(&'static str, &'static str)>,
    /// The time of the last of them.
    gap_time: Option<u64>,
    /// The most rows of an `avm_events` page, whatever the request asks for.
    page: usize,
    fail: bool,
    /// The account whose `avm_events` requests fail.
    fail_account: Option<String>,
    batch_unavailable: bool,
    /// The event name whose `avm_events` requests over every emitter fail.
    fail_name: Option<&'static str>,
    /// The answer to the `avm_events` requests of one account that resume after a given row.
    page_after: Option<(String, &'static str, Value)>,
    /// Rows archived just before the next named read of one account is answered.
    archived_before_named: Vec<Value>,
    /// The results of requests in one Book, too many to keep in `rows`: one at each of these times.
    results: Option<([u8; 64], std::ops::Range<u64>, Value)>,
    /// The named page refused until its reader can resume.
    refused_page: Option<(&'static str, Option<&'static str>)>,
    /// How many events were served.
    served: usize,
    /// A delay of the answer to `blocks(last: 1)`.
    slow: Duration,
    /// A delay of every other answer.
    delay: Duration,
    /// What each request asked for, in the order in which they came.
    came: Vec<Vec<String>>,
    requests: Vec<(Instant, Value)>,
    requested: Option<Arc<tokio::sync::Notify>>,
    /// The HTTP requests: one carries the queries of several accounts.
    posts: usize,
    /// What becomes of each next HTTP request that gets no usable answer: a status, `errors`,
    /// `null`, `cut`, `closed`, `lost` or `silent`; `answered` is one that gets its answer.
    unanswered: Vec<&'static str>,
    /// `POST /graphql` answers 502, while the health check says that the Block Manager is ready.
    no_graphql: bool,
    /// Until when the front answers 502.
    down_until: Option<Instant>,
    /// The `Retry-After` of each next HTTP request that is answered 429, if it has one.
    too_many: Vec<Option<&'static str>>,
    /// The front answers 502 to the first and then to every tenth request, and to each that comes
    /// while 40 others are open.
    front: bool,
    /// The HTTP requests that are open, the most at one time and those answered 502.
    busy: usize,
    most_busy: usize,
    bad_gateway: usize,
    /// How often the health check was asked, and whether it says that the newest block is old.
    health: usize,
    old: bool,
    /// The health check has no answer.
    mute: bool,
    /// How long the health check takes.
    slow_health: Duration,
    /// The connections that were opened.
    connections: usize,
}

impl Default for Fake {
    fn default() -> Self {
        Self {
            long_history: false,
            newest: 1_000,
            after_head: None,
            after_suffix: None,
            state_s: 1_700_000_000,
            rows: Vec::new(),
            accounts: BTreeMap::new(),
            blocks: BTreeMap::new(),
            silent_blocks: false,
            code_requests: 0,
            unavailable_state: None,
            account_reads: Vec::new(),
            updates: Vec::new(),
            gap: None,
            gap_time: None,
            page: usize::MAX,
            fail: false,
            fail_account: None,
            batch_unavailable: false,
            fail_name: None,
            page_after: None,
            archived_before_named: Vec::new(),
            results: None,
            refused_page: None,
            served: 0,
            slow: Duration::ZERO,
            delay: Duration::ZERO,
            came: Vec::new(),
            requests: Vec::new(),
            requested: None,
            posts: 0,
            unanswered: Vec::new(),
            no_graphql: false,
            down_until: None,
            too_many: Vec::new(),
            front: false,
            busy: 0,
            most_busy: 0,
            bad_gateway: 0,
            health: 0,
            old: false,
            mute: false,
            slow_health: Duration::ZERO,
            connections: 0,
        }
    }
}

impl Fake {
    /// The variables of each `avm_events` request, in order, but of those for a last event.
    fn event_reads(&self) -> Vec<Value> {
        self.requests
            .iter()
            .map(|(_, request)| request)
            .filter(|request| query(request).contains("avm_events"))
            .filter(|request| !query(request).contains("last: 1"))
            .map(|request| request["variables"].clone())
            .collect()
    }
    /// The first `most` rows of `results` that a query with these variables takes, each result with
    /// its part.
    fn results(&self, vars: &Value, from: Option<u64>, most: usize) -> Vec<Value> {
        let name = &vars["name"];
        let Some((book, times, fields)) = &self.results else {
            return Vec::new();
        };
        let names = ["tee.request.closed", "tee.request.rows"];
        if vars["account"] != account(book) || !(name.is_null() || names.iter().any(|n| name == n))
        {
            return Vec::new();
        }
        // A result comes after the other events of its second.
        let after = vars["after"]
            .as_str()
            .and_then(|row| row.split_at_checked(10));
        let next = after.map_or(0, |(at, rest)| {
            at.parse::<u64>().unwrap() + u64::from(rest > "f")
        });
        let start = times.start.max(next).max(from.unwrap_or(0));
        let after = vars["after"].as_str().unwrap_or_default();
        let results = (start..times.end).take(most).flat_map(|at| {
            let order = format!("{at:010}f");
            let fields = fields.clone();
            let closed = row(&order, *book, "tee.request.closed", "b0", at, fields);
            let rows = least_part(&closed);
            [Some(closed), rows].into_iter().flatten()
        });
        let results = results.filter(|row| {
            row["chain_order"].as_str().unwrap() > after
                && (name.is_null() || row["event_name"] == *name)
        });
        results.collect()
    }
    /// The requests other than `avm_events`, as their first word after `blockchain {`.
    fn other_reads(&self) -> Vec<String> {
        self.requests
            .iter()
            .map(|(_, request)| query(request))
            .filter(|query| !query.contains("avm_events"))
            .map(|query| {
                let rest = query.split_once("blockchain {").unwrap().1.trim_start();
                rest.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }
}

fn query(request: &Value) -> &str {
    request["query"].as_str().unwrap_or_default()
}

/// What a request asks for: the newest block or the events of an account, all or those
/// of a name, after a row.
fn asks(request: &Value) -> String {
    let vars = &request["variables"];
    if vars.get("account").is_none() {
        return "newest".into();
    }
    if query(request).contains("last: 1") {
        return last_of(vars["account"].as_str().unwrap());
    }
    events_of(
        vars["account"].as_str().unwrap_or("*"),
        vars["name"].as_str().unwrap_or("*"),
        vars["after"].as_str().unwrap_or("-"),
    )
}
fn events_of(account: &str, name: &str, after: &str) -> String {
    format!("{account} {name} {after}")
}

/// The question for the newest event of `account`.
fn last_of(account: &str) -> String {
    format!("{account} last")
}

/// The single queries of a request: one that carries the events of several accounts names each
/// field `q0`, `q1`, ... and its variables likewise.
fn queries(request: &Value) -> Vec<Value> {
    let text = query(request);
    if !text.contains("q0: ") {
        return vec![request.clone()];
    }
    let vars = &request["variables"];
    let fields: Vec<&str> = text.split(": avm_events(").skip(1).collect();
    (0..fields.len())
        .map(|at| {
            let of = |name: &str| vars[format!("{name}{at}")].clone();
            json!({"query": format!("avm_events({}", fields[at]), "variables": {
                "dapp": of("dapp"), "account": of("account"), "name": of("name"),
                "after": of("after")}})
        })
        .collect()
}

/// The answer to the HTTP request of these single queries.
fn joined(fake: &mut Fake, queries: &[Value]) -> Value {
    if let [query] = queries {
        return answer(fake, query);
    }
    let mut fields = serde_json::Map::new();
    for (at, query) in queries.iter().enumerate() {
        let mut reply = answer(fake, query);
        if !reply["errors"].is_null() {
            return reply;
        }
        let page = reply["data"]["blockchain"]["avm_events"].take();
        fields.insert(format!("q{at}"), page);
    }
    json!({"data": {"blockchain": fields}})
}

/// The Block Manager's own health check; the front answers it while the Block Manager is down.
fn readiness(fake: &mut Fake) -> Result<Response<Body>, std::io::Error> {
    fake.health += 1;
    let down = fake.down_until.is_some_and(|until| Instant::now() < until);
    let (status, body) = match (down, fake.old) {
        (true, _) => (502, ""),
        (false, true) => (503, "ready = false, diff = 31000, max_block_age = 30000"),
        (false, false) => (200, "ready = true, diff = 1013, max_block_age = 30000"),
    };
    let answer = Response::builder().status(status);
    Ok(answer.body(Body::from(body)).unwrap())
}

/// The next request without a usable answer, while one is set.
async fn unanswered(kind: &str) -> Result<Response<Body>, std::io::Error> {
    let status = |status: u16| Response::builder().status(status);
    Ok(match kind {
        "errors" => Response::new(Body::from(r#"{"data":null,"errors":[{"message":"busy"}]}"#)),
        "null" => Response::new(Body::from(r#"{"data":null}"#)),
        "cut" => Response::new(Body::from(r#"{"data":{"blockchain":"#)),
        "closed" => return Err(std::io::ErrorKind::ConnectionReset.into()),
        // The front ends a request without an answer.
        "lost" => {
            tokio::time::sleep(Duration::from_secs(3)).await;
            return Err(std::io::ErrorKind::ConnectionReset.into());
        }
        // The request never gets an answer.
        "silent" => std::future::pending().await,
        "own error" => {
            let own = Body::from(r#"{"code":"internal"}"#);
            status(500).body(own).unwrap()
        }
        // The front's answer in the place of the Block Manager's.
        code => status(code.parse().unwrap()).body(Body::empty()).unwrap(),
    })
}

/// The answer 429 while one is set.
fn limited(fake: &mut Fake) -> Option<Response<Body>> {
    fake.posts += 1;
    if fake.front && (fake.posts % 10 == 1 || fake.busy > 40) {
        fake.bad_gateway += 1;
        return Some(Response::builder().status(502).body(Body::empty()).unwrap());
    }
    let after = (!fake.too_many.is_empty()).then(|| fake.too_many.remove(0))?;
    let mut response = Response::builder().status(429);
    if let Some(after) = after {
        response = response.header("retry-after", after);
    }
    Some(response.body(Body::empty()).unwrap())
}

/// An open HTTP request of the double.
struct Open(Arc<Mutex<Fake>>);

impl Open {
    fn new(fake: &Arc<Mutex<Fake>>) -> Self {
        let mut state = fake.lock().unwrap();
        state.busy += 1;
        state.most_busy = state.most_busy.max(state.busy);
        Self(fake.clone())
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.lock().unwrap().busy -= 1;
    }
}

/// The Block Manager's answer, with the paging of `blockchain { avm_events }` (Relay, ascending
/// `chain_order`, `after` exclusive), its `blocks(last: 1)` and `bkSetUpdates`.
fn answer(fake: &mut Fake, request: &Value) -> Value {
    fake.requests.push((Instant::now(), request.clone()));
    if let Some(requested) = &fake.requested {
        requested.notify_one();
    }
    if fake.fail {
        return json!({"errors": [{"message": "Request timeout"}]});
    }
    let query = query(request);
    let vars = &request["variables"];
    if query.contains("blocks(last: 1)") {
        let node = json!({"gen_utime": fake.newest, "height": 9_300, "seq_no": 7_100,
            "chain_order": format!("{:010}", fake.newest)});
        if let Some(event) = fake.after_head.take() {
            fake.newest += 1;
            fake.rows.push(event);
        }
        return json!({"data": {"blockchain": {"blocks": {"edges": [{"node": node}]}}}});
    }
    if query.contains("block(hash: $hash)") {
        fake.code_requests += 1;
        let data = fake.blocks.get(vars["hash"].as_str().unwrap());
        let block = data.map(|data| json!({"height": 7, "data": data}));
        return json!({"data": {"blockchain": {"block": block}}});
    }
    // The deployments of every DApp, the newest page before a cursor.
    if query.contains("time_to: $until") {
        fake.code_requests += 1;
        let rows = fake.rows.iter().filter(|row| {
            row["event_name"] == "avm.account.init"
                && row["time"].as_u64() <= vars["until"].as_u64()
                && (vars["before"].is_null()
                    || row["chain_order"].as_str() < vars["before"].as_str())
        });
        let mut rows: Vec<_> = rows.cloned().collect();
        rows.sort_by(|a, b| a["chain_order"].as_str().cmp(&b["chain_order"].as_str()));
        let page = rows.split_off(rows.len().saturating_sub(fake.page));
        let start = page.first().map(|row| row["chain_order"].clone());
        let edges: Vec<_> = page.iter().map(|row| json!({"node": row})).collect();
        return json!({"data": {"blockchain": {"avm_events": {
            "edges": edges,
            "pageInfo": {"startCursor": start, "hasPreviousPage": !rows.is_empty()},
            "gaps": [],
        }}}});
    }
    if query.contains("avm_events") {
        if fake
            .fail_account
            .as_ref()
            .is_some_and(|failed| vars["account"] == json!(failed))
        {
            return json!({"errors": [{"message": "Request timeout"}]});
        }
        if let Some((account, after, page)) = &fake.page_after {
            if vars["account"] == json!(account) && vars["after"] == json!(after) {
                return page.clone();
            }
        }
        if vars["account"].is_null()
            && fake
                .fail_name
                .is_some_and(|failed| vars["name"] == json!(failed))
        {
            return json!({"errors": [{"message": "Request timeout"}]});
        }
        if fake
            .refused_page
            .is_some_and(|(name, after)| vars["name"] == name && vars["after"].as_str() == after)
        {
            return json!({"errors": [{"message": "Request timeout"}]});
        }
        if !vars["account"].is_null() && !vars["name"].is_null() {
            let archived = std::mem::take(&mut fake.archived_before_named);
            fake.rows.extend(archived);
            fake.rows
                .sort_by(|a, b| a["chain_order"].as_str().cmp(&b["chain_order"].as_str()));
        }
        let after = vars["after"].as_str().unwrap_or_default();
        let number = |name: &str| -> Option<u64> {
            query.split_once(name).map(|(_, rest)| {
                let digits = rest.split(|c: char| !c.is_ascii_digit()).next();
                digits.unwrap().parse().unwrap()
            })
        };
        let last = query.contains("last: 1");
        let from = match &fake.results {
            Some((book, times, _)) if last && vars["account"] == account(book) => {
                Some(times.end - 1)
            }
            _ => number("time_from: "),
        };
        // Without `first` the Block Manager serves pages of 50 rows.
        let first = usize::try_from(number("first: ").unwrap_or(50)).unwrap();
        let page = fake.page.min(first);
        if query.contains("last: 1")
            && vars["account"] == account(&wallet())
            && fake
                .rows
                .iter()
                .any(|r| r["src_account"] == vars["account"])
        {
            let end = fake
                .rows
                .iter()
                .rfind(|r| r["src_account"] == vars["account"])
                .unwrap();
            return json!({"data":{"blockchain":{"avm_events":{"edges":[{"node":end}],"pageInfo":{"endCursor":end["chain_order"],"hasNextPage":false}}}}});
        }

        if fake.long_history && vars["name"].is_null() && !query.contains("last: 1") {
            let history = if vars["account"] == account(&wallet())
                && vars["after"].as_str().unwrap_or_default() < "00100001"
            {
                Some((wallet(), 100_000, "tee.received"))
            } else if vars["account"] == account(&BOOK) {
                Some((BOOK, 25_000, "tee.offer.deleted"))
            } else {
                None
            };
            if let Some((source, count, name)) = history {
                let start = after.parse::<usize>().unwrap_or_default();
                if start < count {
                    let end = (start + page).min(count);
                    let edges: Vec<_> = (start + 1..=end)
                        .map(|i| {
                            let order = format!("{i:08}");
                            let fields = if source == BOOK {
                                json!([field(
                                    "seller_wallet",
                                    "address",
                                    format!("{}:{}", dapp(&[4; 64]), account(&[4; 64])).into()
                                )])
                            } else {
                                json!([])
                            };
                            let name = if source == wallet() && i % 2 == 0 {
                                "tee.wallet.sent"
                            } else {
                                name
                            };
                            let node = row(&order, source, name, "b1", 10, fields);
                            json!({"cursor":order,"node":node})
                        })
                        .collect();
                    return json!({"data":{"blockchain":{"avm_events":{"edges":edges,"pageInfo":{"endCursor":format!("{end:08}"),"hasNextPage":true}}}}});
                }
            }
        }
        let parts = fake
            .rows
            .iter()
            .filter_map(least_part)
            .chain(fake.rows.iter().filter_map(price_list));
        let own = |part: &Value| {
            let of = |row: &&Value| {
                ["chain_order", "event_name"]
                    .iter()
                    .all(|key| row[key] == part[key])
            };
            fake.rows.iter().any(|row| of(&row))
        };
        let parts = parts.filter(|part| !own(part));
        // N2: fixtures of other accounts omit the parameter contract's initial tuning.
        let initial = vars["name"] == "tee.params.tuning"
            && vars["account"].is_string()
            && !fake
                .rows
                .iter()
                .any(|r| r["src_account"] == vars["account"]);
        let tuning = initial.then(|| {
            let fields = json!([field("tuning", "data", data(br#"{"rank_window_s":1800}"#))]);
            let mut tuning = row("00", PARAMETERS, "tee.params.tuning", "b0", 0, fields);
            tuning["src_dapp_id"] = vars["dapp"].clone();
            tuning["src_account"] = vars["account"].clone();
            tuning
        });
        let mut matching: Vec<Value> = fake
            .rows
            .iter()
            .cloned()
            .chain(parts)
            .chain(tuning)
            .filter(|row| {
                (vars["dapp"].is_null() || row["src_dapp_id"] == vars["dapp"])
                    && (vars["account"].is_null() || row["src_account"] == vars["account"])
                    && (vars["name"].is_null() || row["event_name"] == vars["name"])
                    && from.is_none_or(|from| row["time"].as_u64().unwrap() >= from)
                    && row["chain_order"].as_str().unwrap() > after
            })
            .collect();
        if from.is_some() && !last && vars["name"].is_null() {
            if let Some(event) = fake.after_suffix.take() {
                fake.rows.push(event);
            }
        }
        matching.extend(fake.results(vars, from, page.saturating_add(1)));
        matching.sort_by(|a, b| a["chain_order"].as_str().cmp(&b["chain_order"].as_str()));
        if last {
            matching.drain(..matching.len().saturating_sub(1));
        }
        let edges: Vec<Value> = matching
            .iter()
            .take(page)
            .map(|row| json!({"cursor": row["chain_order"], "node": row}))
            .collect();
        fake.served += edges.len();
        let end = edges
            .last()
            .map_or(Value::Null, |edge| edge["cursor"].clone());
        let asked = query.contains("gaps { after_chain_order before_chain_order }");
        // As a live Block Manager: it names no gap that ends before the time asked for.
        let old = from.is_some_and(|from| fake.gap_time.is_some_and(|time| time < from));
        let gap = fake
            .gap
            .filter(|(_, before)| asked && !initial && !old && *before > after);
        let gaps = gap.map(
            |(after, before)| json!({"after_chain_order": after, "before_chain_order": before}),
        );
        return json!({"data": {"blockchain": {"avm_events": {
            "edges": edges,
            "pageInfo": {"endCursor": end, "hasNextPage": matching.len() > page},
            "gaps": gaps.into_iter().collect::<Vec<_>>(),
        }}}});
    }
    if query.contains("bkSetUpdates") {
        // Without `first` the Block Manager serves one page of 50 rows and no `hasNextPage`.
        let first = query.contains("first: 50");
        let bound = |name: &str| -> u64 {
            let value = query.split(name).nth(1).unwrap();
            let digits = value.trim_start().split(|c: char| !c.is_ascii_digit());
            digits.into_iter().next().unwrap().parse().unwrap()
        };
        let heights = bound("height_start:")..=bound("height_end:");
        let after = vars["after"].as_str().unwrap_or_default();
        let matching: Vec<&Value> = fake
            .updates
            .iter()
            .filter(|node| heights.contains(&node["height"].as_u64().unwrap()))
            .filter(|node| node["chain_order"].as_str().unwrap() > after)
            .collect();
        let edges: Vec<Value> = matching
            .iter()
            .take(50)
            .map(|node| json!({"node": node}))
            .collect();
        let end = edges
            .last()
            .map_or(Value::Null, |edge| edge["node"]["chain_order"].clone());
        return json!({"data": {"blockchain": {"bkSetUpdates": {
            "edges": edges,
            "pageInfo": {"endCursor": end, "hasNextPage": first && matching.len() > 50},
        }}}});
    }
    json!({"errors": [{"message": "unknown query"}]})
}

/// A certificate authority and the TLS key it certifies for 127.0.0.1.
fn authority() -> (Vec<u8>, rustls::pki_types::CertificateDer<'static>, Vec<u8>) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca.self_signed(&ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&key, &ca, &ca_key)
        .unwrap();
    (ca.der().to_vec(), leaf.der().clone(), key.serialize_der())
}

/// The Block Manager at `https://127.0.0.1:<port>` and the root that certifies it.
async fn block_manager(fake: Arc<Mutex<Fake>>) -> (String, Vec<u8>) {
    let (root, leaf, key) = authority();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            // Send TLS records immediately even when the runtime clock is paused.
            tcp.set_nodelay(true).unwrap();
            let (acceptor, fake) = (acceptor.clone(), fake.clone());
            fake.lock().unwrap().connections += 1;
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(move |request: Request<Incoming>| {
                    let fake = fake.clone();
                    async move {
                        if request.uri().path() == "/v2/readiness" {
                            let (mute, slow) = {
                                let fake = fake.lock().unwrap();
                                (fake.mute, fake.slow_health)
                            };
                            tokio::time::sleep(slow).await;
                            if mute {
                                std::future::pending::<()>().await;
                            }
                            return readiness(&mut fake.lock().unwrap());
                        }
                        let _open = Open::new(&fake);
                        let next = {
                            let mut fake = fake.lock().unwrap();
                            let down = fake.down_until.is_some_and(|until| Instant::now() < until);
                            let refused = fake.no_graphql && request.uri().path() == "/graphql";
                            let next = if down || refused {
                                Some("502")
                            } else {
                                (!fake.unanswered.is_empty()).then(|| fake.unanswered.remove(0))
                            };
                            let next = next.filter(|kind| *kind != "answered");
                            fake.posts += usize::from(next.is_some());
                            next
                        };
                        if let Some(kind) = next {
                            return unanswered(kind).await;
                        }
                        if let Some(refused) = limited(&mut fake.lock().unwrap()) {
                            return Ok(refused);
                        }
                        if request.uri().path() == "/v2/account" {
                            let account = request
                                .uri()
                                .query()
                                .unwrap_or_default()
                                .split('&')
                                .find_map(|part| part.strip_prefix("account_id="))
                                .unwrap_or_default();
                            let delay = fake.lock().unwrap().delay;
                            tokio::time::sleep(delay).await;
                            let mut state = fake.lock().unwrap();
                            state.account_reads.push(account.to_owned());
                            if state.unavailable_state.as_deref() == Some(account) {
                                return Ok(Response::builder()
                                    .status(500)
                                    .body(Body::from(r#"{"code":"internal"}"#))
                                    .unwrap());
                            }
                            return Ok(match state.accounts.get(account) {
                                Some(boc) => Response::new(Body::from(
                                    json!({"boc":boc,"state_timestamp":state.state_s * 1000 + 123})
                                        .to_string(),
                                )),
                                None => Response::builder()
                                    .status(404)
                                    .body(Body::from(r#"{"code":"account_not_found"}"#))
                                    .unwrap(),
                            });
                        }
                        assert_eq!(request.uri().path(), "/graphql");
                        let body = to_bytes(Body::new(request.into_body()), 1 << 20)
                            .await
                            .unwrap();
                        let request: Value = serde_json::from_slice(&body).unwrap();
                        let delay = {
                            let mut fake = fake.lock().unwrap();
                            let batch = queries(&request);
                            fake.came.push(batch.iter().map(asks).collect());
                            if fake.batch_unavailable && batch.len() > 1 {
                                return Ok(Response::builder()
                                    .status(500)
                                    .body(Body::from(r#"{"code":"internal"}"#))
                                    .unwrap());
                            }
                            if query(&request).contains("blocks(last: 1)") {
                                fake.slow
                            } else {
                                fake.delay
                            }
                        };
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        let silent = fake.lock().unwrap().silent_blocks;
                        if silent && query(&request).contains("block(hash: $hash)") {
                            std::future::pending::<()>().await;
                        }
                        let reply = {
                            let mut fake = fake.lock().unwrap();
                            let queries = queries(&request);
                            joined(&mut fake, &queries)
                        };
                        // A definite refusal: a read that gets no usable answer is made again.
                        let archived = "HISTORY_FIELD_UNAVAILABLE";
                        let refused = reply["errors"].as_array().is_some_and(|errors| {
                            errors.iter().any(|e| e["extensions"]["code"] != archived)
                        });
                        Ok(Response::builder()
                            .status(if refused { 400 } else { 200 })
                            .body(Body::from(reply.to_string()))
                            .unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (format!("https://127.0.0.1:{port}"), root)
}

/// A new directory on the memory-only filesystem `/dev/shm`, removed when dropped.
struct Memory(PathBuf);

impl Memory {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "tee-network-chain-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = Path::new("/dev/shm").join(name);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The stand-in for the AVM SDK, written once before any test runs it, so that no test executes
/// a file that is still open for writing. It writes its arguments to `args` in the directory of
/// its key file, its last argument, prints the file `reply` there and exits with `status`. With a
/// file `replies` there it prints and removes the first line of that and keeps the arguments of each
/// run, `args.0` on; the last reply also takes a link `sdk` there away, so that no run follows.
/// `network-status`, which has no key file, uses the directory of that link. A file `first` there
/// is the answer to one call, whose arguments go to `first-args`.
fn fake_sdk() -> PathBuf {
    static SDK: OnceLock<PathBuf> = OnceLock::new();
    SDK.get_or_init(|| {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("tee-network-sdk-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sdk");
        fs::write(
            &path,
            "#!/bin/sh\nfor key; do :; done\ndir=${key%/*}\n\
             [ \"$1\" != network-status ] || dir=${0%/*}\nprintf '%s\\n' \"$@\" >\"$dir/args\"\n\
             if [ -f \"$dir/first\" ]; then mv \"$dir/args\" \"$dir/first-args\"; cat \"$dir/first\"; \
             if [ -f \"$dir/reason\" ]; then cat \"$dir/reason\" >&2; fi; \
             mv \"$dir/first\" \"$dir/was\"; exit 2; fi\n\
             if [ -f \"$dir/replies\" ]; then\nn=0\nwhile [ -e \"$dir/args.$n\" ]; do n=$((n + 1)); done\n\
             cp \"$dir/args\" \"$dir/args.$n\"\nhead -n 1 \"$dir/replies\"\nsed -i 1d \"$dir/replies\"\n\
             [ -s \"$dir/replies\" ] || [ ! -e \"$dir/sdk\" ] || mv \"$dir/sdk\" \"$dir/sdk.$n\"\nfi\n\
             if [ -f \"$dir/reply\" ]; then cat \"$dir/reply\"; \
             elif [ ! -f \"$dir/replies\" ]; then echo '{\"outcome\":{\"status\":\"consumed\"}}'; fi\nexit \"$(cat \"$dir/status\" 2>/dev/null || echo 0)\"\n",
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    })
    .clone()
}

fn settings(manager: String, root: Vec<u8>, key_dir: &Path) -> Settings {
    Settings {
        block_managers: vec![manager],
        roots: vec![root],
        block_production_ms: 1_000,
        nodes: vec!["http://node.invalid:8600".into()],
        sdk: fake_sdk(),
        wasmtime_profile: "/release/wasmtime-profile".into(),
        network_id: None,
        wallet_acab: "/release/wallet.acab".into(),
        key_dir: key_dir.to_owned(),
        gosh: GOSH,
        packages: PACKAGES,
        book: BookArtifacts {
            wasm: "/release/book.wasm".into(),
            acab: "/release/book.acab".into(),
            descriptor: "/release/book.descriptor".into(),
        },
        verifiers: Vec::new(),
    }
}

/// The chain link of `wallet()`, whose key it has, that follows `BOOK` and `PARAMETERS`, with its
/// Block Manager.
struct Link {
    fake: Arc<Mutex<Fake>>,
    chain: NetworkChain,
    _memory: Memory,
}

async fn link(fake: Fake, change: impl FnOnce(&mut Settings)) -> Link {
    let fake = Arc::new(Mutex::new(fake));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let mut settings = settings(url, root, &memory.0);
    change(&mut settings);
    let chain = NetworkChain::new(settings, &[BOOK], &[PARAMETERS])
        .unwrap()
        .with_wallet(wallet());
    // The pace is only of the tests that name it.
    chain.waiting_for_effect(true);
    Link {
        fake,
        chain,
        _memory: memory,
    }
}

fn names(events: &[tee_seller::Event]) -> Vec<String> {
    events.iter().map(|event| event.name.clone()).collect()
}

/// Security Protocol S3: the native block time is converted to milliseconds by a checked
/// multiplication. The latest time whose milliseconds fit is read; a later one fails the read and
/// never becomes an early time.
#[tokio::test]
async fn a_block_time_that_overflows_in_milliseconds_fails_the_read() {
    let last = u64::MAX / 1000;
    for (newest, valid) in [(last, true), (last + 1, false), (u64::MAX, false)] {
        let fake = Fake {
            newest,
            ..Fake::default()
        };
        let link = link(fake, |_| {}).await;
        let read = link.chain.next_events().await;
        let time = read.ok().map(|update| update.block_time_ms);
        assert_eq!(time, valid.then_some(last * 1000), "{newest}");
    }
}

#[tokio::test]
async fn a_read_takes_the_newest_block_then_pages_each_query_from_its_first_row() {
    let fake = Fake {
        newest: 1_234,
        page: 2,
        rows: vec![
            row("01", BOOK, "tee.book.created", "b1", 10, json!([])),
            row("02", PARAMETERS, "tee.params.tuning", "b2", 11, json!([])),
            row("03", BOOK, "tee.offer.deleted", "b3", 12, json!([])),
            row("04", BOOK, "tee.offer.stored", "b4", 13, json!([])),
        ],
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let update = link.chain.next_events().await.unwrap();
    // 3.1: the newest block's time, in milliseconds, for the view's lag and the guest clock.
    assert_eq!(update.block_time_ms, 1_234_000);
    // The rows of both queries in ascending `chain_order`.
    assert_eq!(
        names(&update.events),
        [
            "tee.book.created",
            "tee.params.tuning",
            "tee.offer.deleted",
            "tee.offer.stored"
        ]
    );
    let fake = link.fake.lock().unwrap();
    assert_eq!(fake.other_reads(), ["blocks"]);
    assert!(fake.requests[0].1["query"]
        .as_str()
        .unwrap()
        .contains("blocks(last: 1)"));
    let reads = fake.event_reads();
    let read = |at: usize| {
        (
            reads[at]["account"].clone(),
            reads[at]["after"].clone(),
            reads[at]["name"].clone(),
        )
    };
    // P3, P17: first the books of the wallet's offers and deals, by name over every emitter.
    assert_eq!(reads.len(), 8);
    assert_eq!(
        read(0),
        (Value::Null, Value::Null, json!("tee.offer.stored"))
    );
    assert_eq!(
        read(1),
        (Value::Null, Value::Null, json!("tee.stream.deployed"))
    );
    // Then the accounts, together, with the tuning values that the first read of a book needs; no
    // value is served here. The book's query pages until a page has no next page; each
    // starts at its first row.
    let of = |address: [u8; 64]| -> Vec<_> {
        let reads = reads[2..].iter();
        reads
            .filter(|read| {
                read["account"] == json!(account(&address)) && read["dapp"] == json!(dapp(&address))
            })
            .map(|read| (read["after"].clone(), read["name"].clone()))
            .collect()
    };
    assert_eq!(
        of(BOOK),
        [
            (Value::Null, Value::Null),
            (json!("03"), Value::Null),
            (json!("04-1"), Value::Null)
        ]
    );
    assert_eq!(of(PARAMETERS), [(Value::Null, Value::Null)]);
    assert_eq!(of(wallet()), [(Value::Null, Value::Null)]);
}

#[tokio::test]
async fn a_read_resumes_after_the_last_row_each_query_read() {
    let fake = Fake {
        rows: vec![row("01", BOOK, "tee.book.created", "b1", 10, json!([]))],
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    link.chain.next_events().await.unwrap();
    link.fake
        .lock()
        .unwrap()
        .rows
        .push(row("02", BOOK, "tee.offer.stored", "b2", 11, json!([])));
    let update = link.chain.next_events().await.unwrap();
    assert_eq!(names(&update.events), ["tee.offer.stored"]);
    let reads = link.fake.lock().unwrap().event_reads();
    // P3, P17: the books of the wallet's offers and deals are looked for once, and the tuning values
    // are read for the first read of the book only.
    assert_eq!(reads.len(), 9);
    let second = |address: [u8; 64]| {
        let mut reads = reads[6..].iter();
        reads.find(|read| read["account"] == json!(account(&address)))
    };
    assert_eq!(second(BOOK).unwrap()["after"], json!("01"));
    // A query that has read no row yet still starts at its first row.
    assert_eq!(second(PARAMETERS).unwrap()["after"], Value::Null);
}

#[tokio::test]
async fn rows_have_the_field_forms_that_the_stand_gives() {
    let address = format!("{}:{}", dapp(&DEAL), account(&DEAL));
    let fields = |list: Vec<Value>| json!(list);
    let rows = vec![
        row(
            "01",
            PARAMETERS,
            "tee.params.market",
            "b1",
            21,
            fields(vec![field(
                "market",
                "data",
                data(br#"{"commission_bp":50}"#),
            )]),
        ),
        row(
            "02",
            PARAMETERS,
            "tee.code.selected",
            "b2",
            22,
            fields(vec![
                field("selected_code_id", "data", data(&[7; 32])),
                field("code_hash", "data", data(&[1; 32])),
            ]),
        ),
        row(
            "03",
            PARAMETERS,
            "tee.request.closed",
            "b3",
            23,
            fields(vec![
                field("stream", "address", json!(address)),
                field(
                    "amount",
                    "u128",
                    json!("340282366920938463463374607431768211455"),
                ),
                field("cached", "bool", json!("true")),
                field("commission", "u128", json!("39")),
                field("note", "text", json!("plain")),
                field("delta", "i64", json!("-5")),
                field("none", "null", Value::Null),
                field("cert", "data", data(&[0xab, 0xcd])),
            ]),
        ),
        // A field of another form than its rule fixes, and a repeated name: the row is
        // malformed and its consumer refuses it; the other rows still apply.
        row(
            "04",
            PARAMETERS,
            "tee.release.admitted",
            "b4",
            24,
            fields(vec![field("platform", "u64", json!("1"))]),
        ),
        row(
            "05",
            PARAMETERS,
            "tee.release.admitted",
            "b5",
            25,
            fields(vec![
                field("platform", "data", data(b"snp")),
                field("platform", "data", data(b"tdx")),
            ]),
        ),
        row(
            "06",
            PARAMETERS,
            "tee.verified",
            "b6",
            26,
            fields(vec![field("hw_identity", "data", data(&[0xff]))]),
        ),
    ];
    let mut envelope = row("07", PARAMETERS, "tee.params.tuning", "b7", 27, json!([]));
    envelope["tx_hash"] = json!("not hex");
    let fake = Fake {
        rows: [rows, vec![envelope]].concat(),
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let events = link.chain.next_events().await.unwrap().events;
    // A row whose envelope has another form is skipped.
    assert_eq!(events.len(), 6);
    assert_eq!(events[0].data, json!({"market": {"commission_bp": 50}}));
    assert_eq!(
        events[1].data,
        json!({"selected_code_id":"07".repeat(32),"code_hash":"01".repeat(32)})
    );
    assert_eq!(
        events[2].data,
        json!({
            "stream": hex::encode(DEAL),
            "amount": "340282366920938463463374607431768211455",
            "cached": true,
            "commission": "39",
            "note": "plain",
            "delta": null,
            "none": null,
            "cert": "abcd",
            "rows": support::rows(&support::report([0; 64], 1, 1, 5).list),
        })
    );
    assert_eq!(events[3].data, Value::Null);
    assert_eq!(events[4].data, Value::Null);
    assert_eq!(events[5].data, Value::Null);
    // The event's identity is its transaction and its `seq`, its source the emitter's address,
    // and its time the row's `time`, the time of its block.
    assert_eq!(events[0].id, [vec![0; 31], vec![1], vec![0; 4]].concat());
    assert_eq!(events[0].source, PARAMETERS);
    assert_eq!(events[0].block_time, 21);
}

#[tokio::test]
async fn a_failed_book_page_resumes_while_the_other_accounts_go_on() {
    let fake = || Fake {
        page: 1,
        rows: vec![
            row("01", BOOK, "tee.book.created", "b1", 10, json!([])),
            row("02", BOOK, "tee.offer.deleted", "b2", 11, json!([])),
            row("03", PARAMETERS, "tee.params.tuning", "b3", 12, json!([])),
        ],
        page_after: Some((
            account(&BOOK),
            "01",
            json!({"errors":[{"message":"Request timeout"}]}),
        )),
        ..Fake::default()
    };
    let (link, second) = links(fake(), fake()).await;
    let read = || async { names(&link.chain.next_events().await.unwrap().events) };
    assert_eq!(read().await, ["tee.params.tuning"]);
    assert!(link.chain.incomplete());
    assert!(read().await.is_empty());
    assert!(link.chain.incomplete());
    for manager in [&link.fake, &second] {
        manager.lock().unwrap().page_after = None;
    }
    assert_eq!(read().await, ["tee.book.created", "tee.offer.deleted"]);
    assert!(!link.chain.incomplete());
    assert!(read().await.is_empty());
    let starts = [&link.fake, &second]
        .into_iter()
        .map(|manager| {
            manager
                .lock()
                .unwrap()
                .event_reads()
                .iter()
                .filter(|v| v["account"] == account(&BOOK) && v["after"].is_null())
                .count()
        })
        .sum::<usize>();
    assert_eq!(starts, 1);
}

#[tokio::test]
async fn a_failed_account_leaves_only_its_own_cursor_in_place() {
    let fake = Fake {
        rows: vec![row("01", BOOK, "tee.book.created", "b1", 10, json!([]))],
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    link.chain.next_events().await.unwrap();
    {
        let mut fake = link.fake.lock().unwrap();
        fake.rows
            .push(row("02", BOOK, "tee.offer.stored", "b2", 11, json!([])));
        // The book's page of this read is served; the next query's fails.
        fake.fail_account = Some(account(&PARAMETERS));
    }
    let update = link.chain.next_events().await.unwrap();
    assert_eq!(names(&update.events), ["tee.offer.stored"]);
    assert!(link.chain.incomplete());
    link.fake.lock().unwrap().fail_account = None;
    assert!(link.chain.next_events().await.unwrap().events.is_empty());
    assert!(!link.chain.incomplete());
    let reads = link.fake.lock().unwrap().event_reads();
    let book_reads: Vec<&Value> = reads
        .iter()
        .filter(|read| read["account"] == json!(account(&BOOK)))
        .collect();
    assert_eq!(book_reads.len(), 3);
    assert_eq!(book_reads[1]["after"], json!("01"));
    assert_eq!(book_reads[2]["after"], json!("02-2"));
}

/// M 3.1: the book advances only through valid pages and delivers its rows together.
#[tokio::test]
async fn a_failed_or_incomplete_later_page_keeps_the_book_pending() {
    let page = |edges: Value, info: Value| json!({"data": {"blockchain": {"avm_events": {"edges": edges, "pageInfo": info}}}});
    let last = row("02", BOOK, "tee.offer.deleted", "b2", 11, json!([]));
    let edges = json!([{"cursor": "02", "node": last}]);
    for broken in [
        json!({"errors": [{"message": "Request timeout"}]}),
        page(json!([]), json!({"endCursor": "02", "hasNextPage": true})),
        page(edges.clone(), json!({"endCursor": "02"})),
        page(
            edges.clone(),
            json!({"endCursor": null, "hasNextPage": false}),
        ),
        page(
            Value::Null,
            json!({"endCursor": null, "hasNextPage": false}),
        ),
    ] {
        let fake = Fake {
            page: 1,
            rows: vec![
                row("01", BOOK, "tee.book.created", "b1", 10, json!([])),
                last.clone(),
            ],
            page_after: Some((account(&BOOK), "01", broken.clone())),
            ..Fake::default()
        };
        let link = link(fake, |_| {}).await;
        assert!(
            link.chain.next_events().await.unwrap().events.is_empty(),
            "{broken}"
        );
        assert!(link.chain.incomplete());
        link.fake.lock().unwrap().page_after = None;
        let update = link.chain.next_events().await.unwrap();
        let expected = ["tee.book.created", "tee.offer.deleted"];
        assert_eq!(names(&update.events), expected, "{broken}");
    }
}

/// 3.1: a row of another emitter, which the query did not ask for, is skipped; the rows read with
/// it are applied.
#[tokio::test]
async fn a_row_of_another_emitter_is_skipped() {
    let foreign = row("02", OTHER_DEAL, "tee.offer.deleted", "b2", 11, json!([]));
    let own = row("03", BOOK, "tee.offer.deleted", "b3", 12, json!([]));
    let page = json!({"data": {"blockchain": {"avm_events": {
        "edges": [{"node": foreign}, {"node": own}],
        "pageInfo": {"endCursor": "03", "hasNextPage": false}}}}});
    let fake = Fake {
        page: 1,
        rows: vec![
            row("01", BOOK, "tee.book.created", "b1", 10, json!([])),
            own.clone(),
        ],
        page_after: Some((account(&BOOK), "01", page)),
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let update = link.chain.next_events().await.unwrap();
    let expected = ["tee.book.created", "tee.offer.deleted"];
    assert_eq!(names(&update.events), expected);
    assert!(update.events.iter().all(|event| event.source == BOOK));
}

#[tokio::test]
async fn the_sellers_deals_are_followed_and_read_no_block() {
    let fake = Fake {
        rows: vec![
            deployed("01", DEAL, wallet(), OTHER_WALLET),
            deployed("02", OTHER_DEAL, OTHER_WALLET, OTHER_WALLET),
            row(
                "03",
                DEAL,
                "tee.stream.funded",
                "b3",
                101,
                json!([field("amount", "u128", json!("10"))]),
            ),
            row("04", DEAL, "tee.stream.closing", "b4", 102, json!([])),
            row(
                "05",
                OTHER_DEAL,
                "tee.stream.funded",
                "b5",
                103,
                json!([field("amount", "u128", json!("10"))]),
            ),
        ],
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let update = link.chain.next_events().await.unwrap();
    // P10: the seller's deal is followed in the same read; another seller's deal is not.
    assert_eq!(
        names(&update.events),
        [
            "tee.stream.deployed",
            "tee.stream.deployed",
            "tee.stream.funded",
            "tee.stream.closing"
        ]
    );
    // 3.1: these events are taken as served.
    assert_eq!(link.fake.lock().unwrap().other_reads(), ["blocks"]);
}

#[tokio::test]
async fn a_buyers_deal_is_followed_and_reads_no_block() {
    let fake = Fake {
        rows: vec![
            deployed("01", DEAL, OTHER_WALLET, wallet()),
            row(
                "02",
                DEAL,
                "tee.stream.funded",
                "b2",
                101,
                json!([field("amount", "u128", json!("10"))]),
            ),
        ],
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let update = link.chain.next_events().await.unwrap();
    // C2, C10: the buyer's deal and its funding are taken as served.
    assert_eq!(
        names(&update.events),
        ["tee.stream.deployed", "tee.stream.funded"]
    );
    assert_eq!(link.fake.lock().unwrap().other_reads(), ["blocks"]);
}

/// W1, P19: the exact event decides even if another number arrived first.
#[tokio::test]
async fn p19_a_larger_number_leaves_an_unseen_call_open() {
    let sent_to = |order: &str, time: u64, nonce: u64, to: [u8; 64]| {
        let to = format!("{}:{}", dapp(&to), account(&to));
        let fields = json!([
            field("nonce", "u64", json!(nonce.to_string())),
            field("to", "address", json!(to)),
            field("value", "u128", json!("0")),
        ]);
        row(order, wallet(), "tee.wallet.sent", "b1", time, fields)
    };
    let sent = |order: &str, time: u64, nonce: u64| sent_to(order, time, nonce, DEAL);
    for (rows, expected, reads) in [
        (vec![], None, 1),
        // Another program with the key of the wallet used the nonce for another account.
        (vec![sent_to("01", 10, 7, OTHER_WALLET)], Some(false), 1),
        (
            vec![sent_to("01", 9, 7, OTHER_WALLET), sent("02", 11, 8)],
            Some(false),
            1,
        ),
        (vec![sent("01", 10, 6)], None, 1),
        // Calls on either side cannot rule out this call.
        (vec![sent("01", 10, 6), sent("02", 11, 8)], None, 1),
        (vec![sent("01", 10, 7), sent("02", 11, 8)], Some(true), 1),
        // Read out of order.
        (vec![sent("01", 10, 8), sent("02", 11, 7)], Some(true), 1),
        (vec![sent("01", 9, 8)], None, 1),
        // The read begins at zero, including earlier finalized events.
        (vec![sent("01", 9, 7)], Some(true), 1),
        (vec![sent("01", 9, 7), sent("02", 11, 8)], Some(true), 1),
        (vec![sent("01", 9, 6), sent("02", 11, 8)], None, 1),
        (vec![sent("01", 11, 8)], None, 1),
        // An earlier nonce read after the later one does not show where the read begins.
        (
            vec![sent("01", 9, 7), sent("02", 11, 8), sent("03", 11, 6)],
            Some(true),
            1,
        ),
    ] {
        let case = format!("{rows:?}");
        let fake = Fake {
            rows,
            ..Fake::default()
        };
        let link = link(fake, |_| {}).await;
        let seller = wallet();
        let executed = || link.chain.executed(&seller, (7, &DEAL), 0);
        assert_eq!(executed().await, Ok(expected), "{case}");
        let read = link.fake.lock().unwrap().event_reads().len();
        assert_eq!(read, reads, "{case}");
        link.fake.lock().unwrap().fail_account = Some(account(&wallet()));
        assert!(executed().await.is_err(), "{case}");
    }
}

/// W1, P19: only finalized coverage and the exact send decide a call after expiry.
#[tokio::test]
async fn p19_a_finalized_state_past_the_end_proves_that_a_call_never_ran() {
    // The fake's `state_timestamp`; a message ends 300 s after the second of its nonce.
    const STATE_S: u64 = 1_700_000_000;
    let (ended, open) = ((STATE_S - 301) * 1000, (STATE_S - 300) * 1000);
    let state = |nonce: u64| {
        let state = tee_market_api::WalletState {
            shared: tee_market_api::k1::shared_from_init(&GOSH, PACKAGES.as_ref()).unwrap(),
            key: wallet_id(),
            nonce,
            registration: None,
            machine: None,
            proven_hw: None,
            module: None,
            boosts_at: 0,
            boosts_portions: [0; 3],
            boosts_epoch: 0,
            boosts_offers: 0,
            boosts_deals: 0,
            boosts_counts_due: false,
            boosts_purchase_receipts: 0,
            pending_deployment: None,
            paid_deployment: None,
            migrate_boosts: false,
        };
        Some(encoded_wallet(state))
    };
    let sent = |nonce: u64| {
        let to = format!("{}:{}", dapp(&DEAL), account(&DEAL));
        let fields = json!([
            field("nonce", "u64", json!(nonce.to_string())),
            field("to", "address", json!(to)),
            field("value", "u128", json!("0")),
        ]);
        let order = format!("{nonce:016}");
        row(&order, wallet(), "tee.wallet.sent", "b1", STATE_S, fields)
    };
    // A gap can hide the call for every value in the Wallet.
    for last in [ended - 1, ended, ended + 1] {
        let fake = || Fake {
            accounts: [(
                account(&wallet()),
                account_payload(wallet(), &state(last).unwrap()),
            )]
            .into_iter()
            .collect(),
            gap: Some(("0000000910", "0000000920")),
            newest: STATE_S,
            ..Fake::default()
        };
        let (link, _second) = links(fake(), fake()).await;
        assert!(link
            .chain
            .executed(&wallet(), (ended, &DEAL), 0)
            .await
            .is_err());
    }
    for (nonce, last, rows, expected) in [
        // Even before expiry the later send rules it out in complete history.
        (open, state(ended + 1), vec![sent(open + 1)], true),
        (ended, state(ended - 1), vec![], true),
        // Its end is not past, or the wallet executed this call or a later one.
        (open, state(ended - 1), vec![], false),
        (ended, state(ended), vec![], true),
        (ended, state(ended + 1), vec![], true),
        (ended, state(ended - 1), vec![sent(ended)], false),
        (ended, state(ended + 1), vec![sent(ended + 1)], true),
        // The exact send event prevents another attempt.
        (open, None, vec![sent(open + 1)], false),
        (ended, None, vec![sent(ended), sent(ended + 1)], false),
        // No wallet at the address.
        (ended, None, vec![], false),
    ] {
        let case = format!("{} {rows:?}", nonce == ended);
        let ran = rows.len() == 2;
        let overtaken = expected && !rows.is_empty();
        let boc = last.map(|state| (account(&wallet()), account_payload(wallet(), &state)));
        let fake = Fake {
            accounts: boc.into_iter().collect(),
            rows,
            ..Fake::default()
        };
        let link = link(fake, |_| {}).await;
        let never = link.chain.never_ran(&wallet(), nonce, &DEAL).await;
        assert_eq!(never, Ok(expected), "{case}");
        // No transfer can arrive from a call proved overtaken. A call that ran may still deliver.
        assert_eq!(
            link.chain.settled(&wallet(), nonce, &DEAL).await,
            overtaken,
            "{case}"
        );
        link.fake.lock().unwrap().newest = STATE_S;
        let settled = link.chain.settled(&wallet(), nonce, &DEAL).await;
        assert_eq!(
            settled,
            overtaken || nonce == ended && (expected || ran),
            "{case}"
        );
        // A failed read shows nothing.
        link.fake.lock().unwrap().fail_account = Some(account(&wallet()));
        let never = link.chain.never_ran(&wallet(), nonce, &DEAL).await;
        assert!(never.is_err(), "{case}");
    }
}

/// W1, W5: the network answers a call that the wallet cannot pay with no event, so the shortage is
/// known before the call, with both amounts: besides the value, the fixed minimum and the recorded
/// debt, the reserves and the fees of the call.
#[tokio::test]
async fn w1_a_wallet_that_cannot_pay_a_call_says_so_before_it() {
    let link = link(Fake::default(), |_| ()).await;
    let lacks = |shell, rent| {
        let account = Account::Initialized { shell };
        link.chain.shortfall((account, rent), 5)
    };
    let receive = tee_seller::method_id("receive");
    let body = tee_seller::send_body(&[0; 64], receive, 5, tee_market_api::FUEL, b"{}");
    let kept = tee_market_api::ACCOUNT_MINIMUM
        + tee_market_api::wallet_send_fuel(&body[4..])
        + tee_market_api::FUEL
        + 2 * tee_market_api::DELIVERY_FEE
        + tee_market_api::CALLBACK_FEE;
    for (bytes, last_paid, due) in [(557, 1_800_000_000, 0), (736, 1_798_406_632, 7), (0, 0, 0)] {
        let rent = (last_paid != 0).then_some(sandbox::Rent {
            last_paid,
            due,
            bytes,
            frozen: false,
        });
        let needed = 5 + kept + due;
        assert_eq!(lacks(needed, rent), None);
        assert_eq!(lacks(needed - 1, rent), Some((needed, needed - 1)));
    }
    let text =
        |held, needed| format!("the wallet holds {held} SHELL base units, the call takes {needed}");
    assert_eq!(link.chain.send_error(), Some(text(4 + kept, 5 + kept)));
    let wallet = Account::Initialized { shell: 7_900_000 };
    assert_eq!(
        link.chain.shortfall((wallet, None), 1_992_100_000),
        Some((1_992_100_000 + kept, 7_900_000))
    );
    assert_eq!(
        link.chain.send_error(),
        Some(text(7_900_000, 1_992_100_000 + kept))
    );
    assert_eq!(link.chain.shortfall((Account::Absent, None), 5), None);
}

/// W1, P19: the requests of that read depend on its start alone, not on the wallet's calls before
/// it, here one in each second of a rental.
#[tokio::test]
async fn p19_the_requests_for_a_lost_call_do_not_grow_with_the_rental() {
    let requests = |rental: u64| async move {
        let sent = |i: u64| {
            let to = format!("{}:{}", dapp(&DEAL), account(&DEAL));
            let fields = json!([
                field("nonce", "u64", json!((i * 1000).to_string())),
                field("to", "address", json!(to)),
                field("value", "u128", json!("0")),
            ]);
            row(
                &format!("{i:08}"),
                wallet(),
                "tee.wallet.sent",
                "b1",
                i,
                fields,
            )
        };
        let fake = Fake {
            rows: (0..rental).map(sent).collect(),
            ..Fake::default()
        };
        let link = link(fake, |_| {}).await;
        let call = (rental * 1000, &DEAL);
        let executed = link.chain.executed(&wallet(), call, rental - 300).await;
        assert_eq!(executed, Ok(None));
        let reads = link.fake.lock().unwrap().event_reads().len();
        reads
    };
    let short = requests(1_800).await;
    assert!(short > 0);
    assert_eq!(requests(18_000).await, short);
}

/// 3.1: a read whose last event has not all its parts yet gives the events before that one's
/// transaction, and the next read begins with it; the parts may come on several pages.
#[tokio::test]
async fn an_event_whose_parts_are_not_all_served_waits_with_its_transaction() {
    let body = b"{\"release_id\":\"07\"}";
    let source = |store: &NetworkChain| store.code_store();
    let link = link(Fake::default(), |_| {}).await;
    let store = source(&link.chain);
    link.chain.follow(store);
    let admitted = row("02", store, "tee.release.admitted", "b1", 11, json!([]));
    let bytes = |at: u32, value: &[u8]| {
        let fields = json!([
            field("data", "data", data(value)),
            field("part", "u64", json!(at.to_string())),
            field("parts", "u64", json!("3")),
        ]);
        part(&admitted, at, "tee.release.body", fields)
    };
    let parts = [
        bytes(1, &body[..5]),
        bytes(2, &body[5..9]),
        bytes(3, &body[9..]),
    ];
    let first = row("01", store, "tee.release.added", "b0", 10, json!([]));
    for page in [usize::MAX, 1, 2] {
        let link = self::link(
            Fake {
                page,
                ..Fake::default()
            },
            |_| {},
        )
        .await;
        link.chain.follow(store);
        let serve = |rows: Vec<Value>| link.fake.lock().unwrap().rows = rows;
        let read = async || link.chain.next_events().await.unwrap().events;
        let begun = vec![first.clone(), admitted.clone(), parts[0].clone()];
        serve(begun);
        assert_eq!(names(&read().await), ["tee.release.added"]);
        assert!(read().await.is_empty());
        let [one, two, three] = parts.clone();
        serve(vec![first.clone(), admitted.clone(), one, two, three]);
        let events = read().await;
        assert_eq!(names(&events), ["tee.release.admitted"]);
        assert_eq!(events[0].data["body"], data(body));
        assert!(read().await.is_empty());
    }
}

/// 3.1, C1, C6: a buyer's first view takes the newest block, then its accounts together, a book in
/// three steps, then the registrations of their sellers and no other
/// event of those
/// wallets, once for a seller that two offers name. Its search of the network for deals that its disk lost follows with the next read, and
/// a refresh takes two rounds. The events of all accounts come in their `chain_order`.
#[tokio::test]
async fn a_buyers_first_view_and_its_refreshes_read_their_accounts_together() {
    const SELLERS: [[u8; 64]; 2] = [[0xa1; 64], [0xa2; 64]];
    let created = |order: &str, book: [u8; 64], model: &[u8]| {
        let hash = <sha2::Sha256 as sha2::Digest>::digest(model);
        let fields = json!([
            field("model_hash", "data", data(&hash)),
            field("model_name", "data", data(model)),
            field("flags", "u64", json!("0")),
        ]);
        row(order, book, "tee.book.created", "b0", 10, fields)
    };
    let book = k1::book(&PACKAGES, &GOSH, "canonical", 0);
    let lost = k1::book(&PACKAGES, &GOSH, "lost", 0);
    let deal: [u8; 64] = [&lost[..32], &DEAL[32..]].concat().try_into().unwrap();
    let stored = |order: &str, seller: [u8; 64], block: &str| {
        let seller = format!("{}:{}", dapp(&seller), account(&seller));
        let fields = json!([field("seller_wallet", "address", json!(seller))]);
        row(order, book, "tee.offer.stored", block, 10, fields)
    };
    let plain =
        |order: &str, source: [u8; 64], name: &str| row(order, source, name, "b0", 10, json!([]));
    let network = k1::parameters(&PACKAGES, &GOSH);
    let tuning = json!([field("tuning", "data", data(br#"{"rank_window_s":1800}"#))]);
    let tuning = row("00", network, "tee.params.tuning", "b0", 9, tuning);
    let mut fake = Fake {
        newest: 2_000,
        rows: vec![
            tuning,
            created("01", book, b"canonical"),
            plain("02", SELLERS[0], "tee.registration_v2"),
            stored("03", SELLERS[0], "b1"),
            stored("031", SELLERS[0], "b1"),
            plain("04", PARAMETERS, "tee.params.tuning"),
            plain("05", SELLERS[1], "tee.registration_v2"),
            stored("06", SELLERS[1], "b2"),
            plain("07", SELLERS[0], "tee.received"),
            plain("08", wallet(), "tee.wallet.sent"),
            created("09", lost, b"lost"),
            row(
                "10",
                lost,
                "tee.stream.deployed",
                "b0",
                10,
                terms(deal, OTHER_WALLET, wallet()),
            ),
            plain("11", deal, "tee.stream.closing"),
        ],
        ..Fake::default()
    };
    for event in &mut fake.rows {
        event["time"] = json!(2_000);
    }
    let fake = Arc::new(Mutex::new(fake));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let settings = settings(url, root, &memory.0);
    let chain = NetworkChain::new(settings, &[book], &[PARAMETERS]).unwrap();
    chain.waiting_for_effect(true);
    chain.bind_wallet(wallet()).unwrap();
    let own_wallet = wallet();
    let mut views = Vec::new();
    for _ in 0..3 {
        let read = chain.next_spending_events(&own_wallet);
        views.push(read.await.unwrap().events);
    }
    let own = [
        "tee.book.created",
        "tee.registration_v2",
        "tee.offer.stored",
        "tee.offer.stored",
        "tee.params.tuning",
        "tee.registration_v2",
        "tee.offer.stored",
        "tee.wallet.sent",
    ];
    assert_eq!(names(&views[0]), own);
    assert!(views[0][2].data["endpoint"].is_string());
    assert_eq!(views[0][1].source, SELLERS[0]);
    let found = [
        "tee.book.created",
        "tee.stream.deployed",
        "tee.stream.closing",
    ];
    assert_eq!(names(&views[1]), [&own[..], &found].concat());
    assert_eq!(names(&views[2]), names(&views[1]));

    let all = |address: [u8; 64], after: &str| events_of(&account(&address), "*", after);
    let registration =
        |seller: [u8; 64], after: &str| events_of(&account(&seller), "tee.registration_v2", after);
    // The first read of a book: its last event and the network's `RANK_WINDOW`, each event but the
    // results by its name, then all events of the window.
    let first = |book: [u8; 64], parts: &[&str]| {
        let names = [
            "avm.account.init",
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
        let names = names.iter().chain(parts);
        let named: Vec<_> = names
            .map(|name| events_of(&account(&book), name, "-"))
            .collect();
        let start = [
            last_of(&account(&book)),
            events_of(&account(&network), "tee.params.tuning", "-"),
        ];
        [&start[..], &named, &[all(book, "-")]].concat()
    };
    let mut known = vec![
        all(book, "06-2"),
        all(PARAMETERS, "04"),
        all(wallet(), "08"),
        registration(SELLERS[0], "02"),
        registration(SELLERS[1], "05"),
    ];
    let asked = [
        // The first view.
        vec!["newest".into()],
        first(book, &["tee.offer.endpoint", "tee.offer.list"]),
        vec![all(PARAMETERS, "-"), all(wallet(), "-")],
        vec![registration(SELLERS[0], "-"), registration(SELLERS[1], "-")],
        // The next read, with the search for the wallet's deals.
        vec!["newest".into()],
        vec![events_of("*", "tee.stream.deployed", "-")],
        vec![events_of("*", "tee.stream.extended", "-")],
        known.clone(),
        first(lost, &[]),
        vec![all(deal, "-")],
        // A refresh.
        vec!["newest".into()],
        {
            known.extend([all(lost, "10"), all(deal, "11")]);
            known
        },
    ];
    let came = fake.lock().unwrap().came.concat();
    for (at, (came, asked)) in came.iter().zip(asked.concat()).enumerate() {
        assert_eq!(*came, asked, "{at}");
    }
    assert_eq!(came.len(), asked.concat().len());
}

/// 3.1, S2: the seller's accounts are read together, its Service after its Wallet. The failed read
/// of the Service leaves only its own cursor. The Service depends on the Wallet. Unrelated
/// accounts advance and the next read gives the remaining events once, in their order.
#[tokio::test]
async fn a_failed_account_among_those_read_together_keeps_the_rule_of_its_own() {
    let key = wallet_id();
    let release = sandbox_order::release();
    let service = tee_seller::sandbox::service_address(&release, &key).unwrap();
    let plain =
        |order: &str, source: [u8; 64], name: &str| row(order, source, name, "b0", 10, json!([]));
    let fake = Fake {
        rows: vec![
            plain("01", wallet(), "tee.received"),
            plain("02", service, "tee.sandbox.funded"),
            plain("03", BOOK, "tee.offer.deleted"),
            plain("04", PARAMETERS, "tee.params.tuning"),
        ],
        fail_account: Some(account(&service)),
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    link.chain.observe_seller(wallet(), &key, Some(&release));
    let next = || async {
        let read = link.chain.next_events().await;
        read.map(|update| names(&update.events))
    };
    // The Service's failure holds only the Service.
    assert_eq!(
        next().await.unwrap(),
        ["tee.received", "tee.offer.deleted", "tee.params.tuning"]
    );
    link.fake.lock().unwrap().fail_account = None;
    assert_eq!(next().await.unwrap(), ["tee.sandbox.funded"]);
    // The Block Manager's own error fails this read without splitting the batch.
    link.fake.lock().unwrap().batch_unavailable = true;
    assert!(next().await.is_err());
    link.fake.lock().unwrap().batch_unavailable = false;
    // The Service needs the Wallet. The Book and parameters can advance independently.
    {
        let mut fake = link.fake.lock().unwrap();
        fake.fail_account = Some(account(&wallet()));
        fake.rows.extend([
            plain("05", PARAMETERS, "tee.params.market"),
            plain("06", service, "tee.sandbox.funded"),
            plain("07", wallet(), "tee.received"),
            plain("08", BOOK, "tee.offer.deleted"),
        ]);
    }
    assert_eq!(
        next().await.unwrap(),
        ["tee.params.market", "tee.offer.deleted"]
    );
    assert!(link.chain.incomplete());
    link.fake.lock().unwrap().fail_account = None;
    assert_eq!(
        next().await.unwrap(),
        ["tee.sandbox.funded", "tee.received"]
    );
    assert!(!link.chain.incomplete());
    let of = |address: [u8; 64], after: &str| events_of(&account(&address), "*", after);
    let orders = events_of("*", tee_seller::sandbox::ORDER_FUNDED, "-");
    let newest = || vec!["newest".to_owned()];
    let later = || vec![of(BOOK, "03"), of(PARAMETERS, "04"), of(wallet(), "01")];
    assert_eq!(
        link.fake.lock().unwrap().came,
        [
            newest(),
            vec![events_of("*", "tee.offer.stored", "-")],
            vec![events_of("*", "tee.stream.deployed", "-")],
            vec![orders.clone()],
            vec![of(BOOK, "-"), of(PARAMETERS, "-"), of(wallet(), "-")],
            vec![of(service, "-")],
            newest(),
            vec![orders.clone()],
            later(),
            vec![of(service, "-")],
            newest(),
            vec![orders.clone()],
            later(),
            newest(),
            vec![orders.clone()],
            later(),
            // Each account of the failed request alone.
            vec![of(BOOK, "03")],
            vec![of(PARAMETERS, "04")],
            vec![of(wallet(), "01")],
            newest(),
            vec![orders],
            vec![of(BOOK, "08"), of(PARAMETERS, "05"), of(wallet(), "01")],
            vec![of(service, "02")],
        ]
    );
}

/// 3.1: two links to the same manager can make progress before the first repeat.
#[tokio::test]
async fn a_silent_request_does_not_hold_another_link() {
    let fake = Arc::new(Mutex::new(Fake {
        unanswered: vec!["silent"],
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let start = || {
        let mut settings = settings(url.clone(), root.clone(), &memory.0);
        settings.block_production_ms = 10_000;
        NetworkChain::new(settings, &[], &[]).unwrap()
    };
    let (first, second) = (start(), start());
    let began = Instant::now();
    let other = async {
        while fake.lock().unwrap().posts == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(second.account(&PARAMETERS).await, Ok(Account::Absent));
        assert_eq!(fake.lock().unwrap().posts, 2);
        assert!(began.elapsed() < Duration::from_secs(10));
    };
    tokio::select! {
        _ = first.account(&BOOK) => panic!("the silent request was repeated first"),
        () = other => {}
    }
}

/// 3.1: all accounts are read in order.
#[tokio::test]
async fn a_read_of_many_accounts_delivers_the_events_in_order() {
    let accounts: Vec<[u8; 64]> = (0..70).map(|account| [0x80 + account; 64]).collect();
    let rows = accounts.iter().enumerate();
    let rows = rows.map(|(at, source)| {
        row(
            &format!("{at:02}"),
            *source,
            "tee.received",
            "b0",
            10,
            json!([]),
        )
    });
    let fake = Arc::new(Mutex::new(Fake {
        rows: rows.collect(),
        delay: Duration::from_millis(50),
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let mut settings = settings(url, root, &memory.0);
    settings.block_production_ms = 10_000;
    let chain = NetworkChain::new(settings, &[], &accounts).unwrap();
    chain.waiting_for_effect(true);
    let events = chain.next_events().await.unwrap().events;
    let sources: Vec<_> = events.iter().map(|event| event.source).collect();
    assert_eq!(sources, accounts);
    let fake = fake.lock().unwrap();
    // The newest block and one joint request for all first pages.
    assert_eq!(fake.came.len(), 2);
    assert_eq!(fake.came[1].len(), accounts.len());
    assert_eq!((fake.most_busy, fake.connections), (1, 1));
}

#[tokio::test]
async fn clients_join_the_first_pages_of_their_deals_and_page_each_one_from_its_own_cursor() {
    for buyer in [false, true] {
        let fake = Fake {
            page: 1,
            rows: vec![
                row("01", DEAL, "tee.stream.funded", "b1", 10, json!([])),
                row("02", OTHER_DEAL, "tee.stream.ended", "b2", 11, json!([])),
                row("03", DEAL, "tee.stream.ended", "b3", 12, json!([])),
            ],
            ..Fake::default()
        };
        let link = link(fake, |_| {}).await;
        link.chain.follow(DEAL);
        link.chain.follow(OTHER_DEAL);
        let update = if buyer {
            link.chain.next_spending_events(&wallet()).await
        } else {
            link.chain.next_events().await
        }
        .unwrap();
        assert_eq!(
            names(&update.events),
            ["tee.stream.funded", "tee.stream.ended", "tee.stream.ended"]
        );
        let fake = link.fake.lock().unwrap();
        let of = |address: [u8; 64], after: &str| events_of(&account(&address), "*", after);
        assert!(
            fake.came
                .iter()
                .any(|request| request.contains(&of(DEAL, "-"))
                    && request.contains(&of(OTHER_DEAL, "-"))),
            "{:?}",
            fake.came
        );
        assert!(fake.came.contains(&vec![of(DEAL, "01")]));
    }
}

/// 3.1: the network limits the requests of one address, so a refresh asks for the events of all
/// its accounts in one request after that of the newest block, however many models are sold.
#[tokio::test]
async fn a_refresh_asks_for_all_accounts_in_one_request() {
    for models in [1u8, 12] {
        let books: Vec<[u8; 64]> = (0..models).map(|at| [0x80 + at; 64]).collect();
        let sources = books.iter().chain([&PARAMETERS]);
        let plain = |(at, source): (usize, &[u8; 64])| {
            let order = format!("{at:02}");
            row(&order, *source, "tee.received", "b0", 10, json!([]))
        };
        let fake = Arc::new(Mutex::new(Fake {
            rows: sources.enumerate().map(plain).collect(),
            ..Fake::default()
        }));
        let (url, root) = block_manager(fake.clone()).await;
        let memory = Memory::new();
        let settings = settings(url, root, &memory.0);
        let accounts: Vec<_> = books.iter().copied().chain([PARAMETERS]).collect();
        let chain = NetworkChain::new(settings, &[], &accounts);
        let chain = chain.unwrap();
        chain.waiting_for_effect(true);
        let first = chain.next_events().await.unwrap().events;
        assert_eq!(first.len(), accounts.len());
        fake.lock().unwrap().posts = 0;
        let last = [0x80; 64];
        let new = row("99", last, "tee.received", "b0", 11, json!([]));
        fake.lock().unwrap().rows.push(new);
        let next = chain.next_events().await.unwrap().events;
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].source, last);
        assert_eq!(fake.lock().unwrap().posts, 2, "{models} models");
        assert!(chain.next_events().await.unwrap().events.is_empty());
        assert_eq!(fake.lock().unwrap().posts, 4, "{models} models");
    }
}

/// 3.1: the network's front refuses some requests and all above a number at once with HTTP 502.
/// Only the refused request is repeated: the first view of a long history, that of a second start
/// (as after a wrong provider key) and the running view give every event once, even with concurrent links.
#[tokio::test]
async fn a_request_refused_by_the_front_is_repeated_alone() {
    let plain = |order: usize, source: [u8; 64], block: &str| {
        row(
            &format!("{order:04}"),
            source,
            "tee.received",
            block,
            10,
            json!([]),
        )
    };
    let mut fake = Fake {
        page: 50,
        delay: Duration::from_millis(70),
        front: true,
        ..Fake::default()
    };
    let accounts: Vec<[u8; 64]> = (0..60).map(|at| [0x80 + at; 64]).collect();
    fake.rows = (0..600)
        .map(|at| plain(at, accounts[at % 3], "b0"))
        .chain((600..660).map(|at| plain(at, accounts[at - 600], "b0")))
        .collect();
    let fake = Arc::new(Mutex::new(fake));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let start = || {
        let mut settings = settings(url.clone(), root.clone(), &memory.0);
        // The repeat of a refused request comes before the next refused one.
        settings.block_production_ms = 500;
        NetworkChain::new(settings, &[], &accounts).unwrap()
    };
    for _ in 0..2 {
        // Give both starts the same histories, including the same number of pages.
        fake.lock().unwrap().rows.truncate(660);
        fake.lock().unwrap().came.clear();
        let (chain, other) = (start(), start());
        chain.waiting_for_effect(true);
        let (first, second) = tokio::join!(chain.next_events(), other.next_events());
        let orders = |events: Vec<tee_seller::Event>| events.len();
        let served = fake.lock().unwrap().rows.len();
        assert_eq!(orders(first.unwrap().events), served);
        assert_eq!(orders(second.unwrap().events), served);
        {
            // Each link asks for the newest block, all first pages and the four
            // remaining pages of each of the three accounts with long histories.
            let fake = fake.lock().unwrap();
            assert_eq!(fake.came.len(), 2 * (1 + 1 + 3 * 4));
        }
        // Joined first pages leave fewer requests for the front to refuse.
        // Refresh each account so the same outage coverage still applies.
        for (at, account) in accounts.iter().enumerate() {
            let order = served + at;
            let new = plain(order, *account, "b0");
            fake.lock().unwrap().rows.push(new);
            let next = chain.next_events().await.unwrap().events;
            assert_eq!(next.len(), 1);
            assert_eq!(next[0].source, *account);
            assert_eq!(chain.account(&BOOK).await.unwrap(), Account::Absent);
        }
    }
    let fake = fake.lock().unwrap();
    assert!(fake.bad_gateway > 20, "{}", fake.bad_gateway);
    assert!(fake.most_busy > 1);
}

/// 3.1: one request without a usable answer is not known, so only it is made again, here at the next
/// Block Manager, and an outage of any length only makes the read late.
#[tokio::test]
async fn a_request_without_an_answer_is_made_again_until_one_comes() {
    let read = |unanswered: Vec<&'static str>, down: u64| async move {
        let fake = |unanswered| Fake {
            rows: vec![row("01", BOOK, "tee.received", "b1", 10, json!([]))],
            down_until: Some(Instant::now() + Duration::from_secs(down)),
            unanswered,
            ..Fake::default()
        };
        let (link, _next) = links(fake(unanswered.clone()), fake(vec![])).await;
        let read = link.chain.next_events().await.map(|u| names(&u.events));
        let state = link.chain.account(&PARAMETERS).await;
        (format!("{unanswered:?} {down}"), read, state)
    };
    let one = [
        "500", "502", "503", "504", "408", "errors", "null", "cut", "closed", "lost", "silent",
    ];
    let cases = one.into_iter().map(|kind| read(vec![kind], 0));
    let cases = cases.chain([
        read(vec!["500", "errors", "cut", "closed"], 0),
        read(vec![], 9),
        read(vec![], 40),
    ]);
    for (case, read, state) in futures_util::future::join_all(cases).await {
        assert_eq!(read, Ok(vec!["tee.received".into()]), "{case}");
        assert_eq!(state, Ok(Account::Absent), "{case}");
    }
}

/// A stream's native balance and what the chain link needs of the wallet's state.
fn wallet_state(nonce: u64) -> Vec<u8> {
    wallet_state_with(nonce, &PACKAGES)
}
fn wallet_state_with(nonce: u64, ids: &k1::PackageIds) -> Vec<u8> {
    let state = tee_market_api::WalletState {
        shared: tee_market_api::k1::shared_from_init(&GOSH, ids.as_ref()).unwrap(),
        key: wallet_id(),
        nonce,
        registration: None,
        machine: None,
        proven_hw: None,
        module: None,
        boosts_at: 0,
        boosts_portions: [0; 3],
        boosts_epoch: 0,
        boosts_offers: 0,
        boosts_deals: 0,
        boosts_counts_due: false,
        boosts_purchase_receipts: 0,
        pending_deployment: None,
        paid_deployment: None,
        migrate_boosts: false,
    };
    encoded_wallet(state)
}

fn signing_wallet() -> Fake {
    let mut fake = Fake::default();
    fake.accounts.insert(
        account(&wallet()),
        account_payload(wallet(), &wallet_state(0)),
    );
    fake
}

/// What the seller program learns from five reads of its event view, between which events of its
/// deals, its book and its Service come, and from the reads of an account, of a balance and of the
/// end of a lost call; and how many requests it made.
async fn what_the_seller_learns(
    unanswered: Vec<&'static str>,
    down: u64,
    mute: bool,
) -> (Vec<String>, Vec<String>, usize) {
    let key = wallet_id();
    let release = sandbox_order::release();
    let service = tee_seller::sandbox::service_address(&release, &key).unwrap();
    let plain =
        |order: &str, source: [u8; 64], name: &str| row(order, source, name, "b0", 10, json!([]));
    let fake = Fake {
        rows: vec![
            plain("01", BOOK, "tee.received"),
            plain("02", PARAMETERS, "tee.params.tuning"),
            deployed("03", DEAL, wallet(), OTHER_WALLET),
            plain("04", DEAL, "tee.received"),
            plain("05", wallet(), "tee.received"),
            deployed("06", OTHER_DEAL, wallet(), OTHER_WALLET),
            plain("07", OTHER_DEAL, "tee.received"),
            plain("08", DEAL, "tee.received"),
            plain("09", service, "tee.sandbox.funded"),
        ],
        page: 2,
        accounts: BTreeMap::from([
            (account(&DEAL), account_payload(DEAL, b"state")),
            (
                account(&wallet()),
                account_payload(wallet(), &wallet_state(4)),
            ),
        ]),
        down_until: Some(Instant::now() + Duration::from_secs(down)),
        unanswered,
        mute,
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    link.chain.observe_seller(wallet(), &key, Some(&release));
    let mut events = Vec::new();
    for round in 0..5 {
        let mut apply = |update: tee_seller::ChainUpdate| {
            events.extend(update.events.iter().map(|event| {
                let (id, source) = (hex::encode(&event.id), hex::encode(event.source));
                format!("{id} {} {source}", event.name)
            }));
        };
        Chain::read_view(&link.chain, &mut || {}, &mut apply)
            .await
            .unwrap();
        let mut fake = link.fake.lock().unwrap();
        match round {
            0 => fake.rows.extend([
                plain("11", DEAL, "tee.received"),
                plain("12", BOOK, "tee.received"),
                plain("13", service, "tee.sandbox.funded"),
            ]),
            1 => fake.rows.push(plain("21", OTHER_DEAL, "tee.received")),
            _ => {}
        }
    }
    events.sort_unstable();
    let facts = vec![
        format!("{:?}", link.chain.account(&DEAL).await),
        format!("{:?}", link.chain.stream_balance(DEAL).await),
        format!("{:?}", link.chain.never_ran(&wallet(), 5, &DEAL).await),
    ];
    let requests = link.fake.lock().unwrap().posts;
    (events, facts, requests)
}

/// 3.1: a request that never gets an answer, at any place of the seller's reads, also the first one
/// after an outage and also while the health check does not answer, only makes its read late: the
/// seller learns the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_request_that_is_never_answered_changes_nothing_at_any_place() {
    let (events, facts, requests) = what_the_seller_learns(vec![], 0, false).await;
    assert!(events.len() > 10 && requests > 25, "{requests}: {events:?}");
    let mut cases = tokio::task::JoinSet::new();
    for k in 0..requests {
        for (down, mute) in [(0, false), (0, true), (5, false), (5, true)] {
            let mut unanswered = vec!["answered"; k];
            unanswered.push("silent");
            cases.spawn(async move {
                let learned = what_the_seller_learns(unanswered, down, mute).await;
                (format!("{k} {down} {mute}"), learned)
            });
        }
    }
    while let Some(case) = cases.join_next().await {
        let (case, learned) = case.unwrap();
        assert_eq!((&learned.0, &learned.1), (&events, &facts), "{case}");
    }
}

/// 3.1: a failure that a silent health check does not confirm is not known: the read is asked again.
#[tokio::test]
async fn a_silent_health_check_holds_no_read() {
    let fake = Fake {
        unanswered: vec!["500", "500"],
        mute: true,
        ..Fake::default()
    };
    let link = link(fake, |settings| settings.block_production_ms = 100).await;
    assert_eq!(link.chain.account(&BOOK).await, Ok(Account::Absent));
}

/// 3.1: an answer within one block production time costs one request.
#[tokio::test]
async fn an_answer_in_time_is_asked_for_once() {
    let fake = Fake {
        delay: Duration::from_millis(300),
        ..Fake::default()
    };
    let link = link(fake, |settings| settings.block_production_ms = 3_000).await;
    assert_eq!(link.chain.account(&BOOK).await, Ok(Account::Absent));
    assert_eq!(link.fake.lock().unwrap().account_reads.len(), 1);
}

/// A read whose requests become `requests` and then are never answered, with 1.2 s for the one answer
/// and copies 0.3 and 0.9 s after the first request: how many requests it took.
async fn read_with_one_answer(requests: &[&'static str]) -> usize {
    let fake = Fake {
        delay: Duration::from_millis(1_200),
        unanswered: [requests, &["silent"; 20]].concat(),
        ..Fake::default()
    };
    let link = link(fake, |settings| settings.block_production_ms = 300).await;
    assert_eq!(link.chain.account(&BOOK).await, Ok(Account::Absent));
    let fake = link.fake.lock().unwrap();
    assert_eq!(fake.account_reads, [account(&BOOK)]);
    fake.posts
}

/// 3.1: the first answer counts, also that of an earlier request while a later copy of it is open.
#[tokio::test]
async fn the_answer_to_an_earlier_request_counts_beside_an_open_copy() {
    assert!(read_with_one_answer(&["answered"]).await > 1);
}

/// 3.1: so does the answer to an earlier request whose copy was refused for the limit of requests.
#[tokio::test]
async fn the_answer_to_an_earlier_request_counts_after_a_refused_copy() {
    assert!(read_with_one_answer(&["answered", "429"]).await > 1);
}

/// 3.1: the answer of a Block Manager that is there counts however late it comes, also while the
/// health check says that the newest block is old. The read is asked again beside it, first after
/// one block production time and then after pauses that double: here after 0.1, 0.3, 0.7 and 1.5 s.
#[tokio::test]
async fn a_slow_answer_counts_and_is_asked_for_at_a_pace_that_halves() {
    for old in [false, true] {
        let fake = Fake {
            rows: vec![row("01", BOOK, "tee.received", "b1", 10, json!([]))],
            slow: Duration::from_secs(3),
            delay: Duration::from_secs(2),
            old,
            ..Fake::default()
        };
        let link = link(fake, |settings| settings.block_production_ms = 100).await;
        let events = link.chain.next_events().await.unwrap().events;
        assert_eq!(names(&events), ["tee.received"]);
        let fake = link.fake.lock().unwrap();
        let mut asked = BTreeMap::<_, usize>::new();
        for came in &fake.came {
            *asked.entry(came).or_default() += 1;
        }
        assert!(asked.values().all(|n| (2..=5).contains(n)), "{asked:?}");
        assert!(fake.health > 10, "{}", fake.health);
    }
}

/// 3.1: a read whose first request is never answered holds up no other one and gets its answer, also
/// when the health check has none.
#[tokio::test]
async fn a_read_that_hangs_holds_up_no_other_one() {
    for mute in [false, true] {
        let fake = Fake {
            unanswered: vec!["silent"],
            mute,
            ..Fake::default()
        };
        let link = link(fake, |settings| settings.block_production_ms = 100).await;
        let hanging = async {
            assert_eq!(link.chain.account(&BOOK).await, Ok(Account::Absent));
        };
        let others = async {
            while link.fake.lock().unwrap().posts == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            for _ in 0..5 {
                link.chain.next_events().await.unwrap();
                let state = link.chain.account(&PARAMETERS).await;
                assert_eq!(state, Ok(Account::Absent));
            }
        };
        tokio::join!(hanging, others);
        // The hanging read is asked again and answered once.
        let mut reads = link.fake.lock().unwrap().account_reads.clone();
        reads.retain(|read| *read == account(&BOOK));
        assert_eq!(reads, [account(&BOOK)], "{mute}");
    }
}

/// 3.1: when the health check says that the Block Manager is not there, a read that it took has no
/// answer any more and is asked again.
#[tokio::test]
async fn a_read_taken_by_a_block_manager_that_went_away_is_asked_again() {
    let fake = Fake {
        unanswered: vec!["silent"],
        ..Fake::default()
    };
    let link = link(fake, |settings| settings.block_production_ms = 100).await;
    let goes = async {
        while link.fake.lock().unwrap().posts == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        link.fake.lock().unwrap().down_until = Some(Instant::now() + Duration::from_secs(2));
    };
    let (state, ()) = tokio::join!(link.chain.account(&BOOK), goes);
    assert_eq!(state, Ok(Account::Absent));
}

/// How long the first view of a long history takes, 640 offers in as many blocks, with 100 ms for
/// each answer: a measurement, not a check.
#[tokio::test]
#[ignore = "a measurement"]
async fn the_first_view_of_a_long_history_is_timed() {
    let book = k1::book(&PACKAGES, &GOSH, "canonical", 0);
    let hash = <sha2::Sha256 as sha2::Digest>::digest(b"canonical");
    let created = json!([
        field("model_hash", "data", data(&hash)),
        field("flags", "u64", json!("0")),
    ]);
    for front in [false, true] {
        let mut fake = Fake {
            rows: vec![row(
                "000",
                book,
                "tee.book.created",
                "d0",
                10,
                created.clone(),
            )],
            delay: Duration::from_millis(100),
            front,
            ..Fake::default()
        };
        for event in 1..=640u64 {
            let (order, id) = (format!("{event:03}"), format!("b{event}"));
            let time = 10 + event;
            fake.rows
                .push(row(&order, book, "tee.offer.stored", &id, time, json!([])));
        }
        let fake = Arc::new(Mutex::new(fake));
        let (url, root) = block_manager(fake.clone()).await;
        let memory = Memory::new();
        let settings = settings(url, root, &memory.0);
        let chain = NetworkChain::new(settings, &[book], &[]).unwrap();
        chain.waiting_for_effect(true);
        chain.bind_wallet(wallet()).unwrap();
        let began = Instant::now();
        let read = chain.next_spending_events(&wallet()).await;
        let read = read.map(|update| update.events.len());
        let time = began.elapsed();
        let error = chain.view_error();
        let fake = fake.lock().unwrap();
        println!(
            "502s {front}: {read:?} events, {error:?}, {time:?}, {} requests, {} at once",
            fake.posts, fake.most_busy
        );
    }
}

/// How long an ordinary round of the seller program takes, the event view and then the balance of
/// each deal, with 100 ms for each answer: a measurement, not a check.
#[tokio::test]
#[ignore = "a measurement"]
async fn an_ordinary_round_is_timed() {
    for count in [0u8, 1, 10, 30, 100] {
        let fake = Fake {
            delay: Duration::from_millis(100),
            slow: Duration::from_millis(100),
            ..Fake::default()
        };
        let link = link(fake, |settings| settings.block_production_ms = 330).await;
        let deals: Vec<_> = (0..count).map(|deal| [0x80 + deal; 64]).collect();
        link.chain.next_events().await.unwrap();
        let began = Instant::now();
        for _ in 0..3 {
            link.chain.next_events().await.unwrap();
            for deal in &deals {
                link.chain.stream_balance(*deal).await;
            }
        }
        println!("{count} deals: {:?} a round", began.elapsed() / 3);
    }
}

/// 3.1: a request that the network refuses for the limit of its address (HTTP 429) is repeated
/// after the longer of the growing pause and `Retry-After`. The read goes on from its
/// cursors and gives every event once, and the reads of accounts wait in the same way.
#[tokio::test]
async fn a_read_refused_for_the_request_limit_waits_and_goes_on() {
    let plain =
        |order: &str, source: [u8; 64]| row(order, source, "tee.received", "b0", 10, json!([]));
    let fake = Fake {
        rows: vec![plain("01", PARAMETERS), plain("02", wallet())],
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    assert_eq!(link.chain.next_events().await.unwrap().events.len(), 2);
    {
        let mut fake = link.fake.lock().unwrap();
        fake.rows.push(plain("03", PARAMETERS));
        fake.too_many = vec![Some("2"), Some("0")];
    }
    let began = Instant::now();
    let events = link.chain.next_events().await.unwrap().events;
    assert_eq!(events.len(), 1);
    let waited = began.elapsed();
    assert!(waited >= Duration::from_secs(3), "{waited:?}");
    assert!(waited < Duration::from_secs(10), "{waited:?}");
    link.fake.lock().unwrap().too_many = vec![None];
    assert_eq!(
        link.chain.account(&PARAMETERS).await.unwrap(),
        Account::Absent
    );
    assert!(link.chain.next_events().await.unwrap().events.is_empty());
}

/// 3.1: why the last read of the buyer's view failed is kept until a read succeeds.
#[tokio::test]
async fn a_failed_read_of_the_buyers_view_gives_its_reason() {
    let fake = Fake {
        fail: true,
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let error = link.chain.next_spending_events(&wallet()).await.err();
    assert!(error.is_some());
    assert_eq!(link.chain.view_error(), error);
    link.fake.lock().unwrap().fail = false;
    link.chain.next_spending_events(&wallet()).await.unwrap();
    assert_eq!(link.chain.view_error(), None);
}

/// The canonical Book of a model with its `tee.book.created`.
fn created_book() -> ([u8; 64], Value) {
    let book = k1::book(&PACKAGES, &GOSH, "canonical", 0);
    let created = created_fields();
    (book, row("01", book, "tee.book.created", "b1", 10, created))
}

fn created_fields() -> Value {
    let hash = <sha2::Sha256 as sha2::Digest>::digest(b"canonical");
    json!([
        field("model_hash", "data", data(&hash)),
        field("model_name", "data", data(b"canonical")),
        field("flags", "u64", json!("0")),
    ])
}

fn deal_of(book: [u8; 64], deal: [u8; 64]) -> [u8; 64] {
    [&book[..32], &deal[32..]].concat().try_into().unwrap()
}

fn address_field(name: &str, address: &[u8; 64]) -> Value {
    let address = format!("{}:{}", dapp(address), account(address));
    field(name, "address", json!(address))
}

/// One read of the view of a buyer or of the seller program.
async fn viewed(link: &Link, buyer: bool) -> Vec<tee_seller::Event> {
    let update = match buyer {
        true => link.chain.next_spending_events(&wallet()).await,
        false => link.chain.next_events().await,
    };
    update.unwrap().events
}

/// 3.1, B5: a deal whose end its Book reports is read once more, for its events before that end,
/// and then no longer. A running deal stays followed, also when a contract that is not a Book of
/// the network reports its end.
#[tokio::test]
async fn an_ended_deal_is_read_once_more_and_then_no_longer() {
    let (book, created) = created_book();
    let [running, over] = [DEAL, OTHER_DEAL].map(|deal| deal_of(book, deal));
    let [first, second] = [running, over].map(|deal| terms(deal, wallet(), OTHER_WALLET));
    let ended = |deal| json!([address_field("stream", deal)]);
    let rows = vec![
        created,
        row("02", book, "tee.stream.deployed", "b2", 11, first),
        row("03", book, "tee.stream.deployed", "b3", 11, second),
        row("05", book, "tee.stream.ended", "b5", 13, ended(&over)),
        row("06", BOOK, "tee.stream.ended", "b6", 13, ended(&running)),
    ];
    for buyer in [false, true] {
        let fake = Fake {
            rows: rows.clone(),
            ..Fake::default()
        };
        let link = link(fake, |_| {}).await;
        if !buyer {
            link.chain.observe_seller(wallet(), &wallet_id(), None);
        }
        link.chain.follow_book(book);
        let has = |events: &[tee_seller::Event], name| events.iter().any(|e| e.name == name);
        assert!(has(&viewed(&link, buyer).await, "tee.stream.ended"));
        let closing = json!([
            field("reason", "u8", json!("0")),
            field("requested_at", "u64", json!("99"))
        ]);
        let closing = row("04", over, "tee.stream.closing", "b4", 12, closing);
        link.fake.lock().unwrap().rows.push(closing);
        assert!(has(&viewed(&link, buyer).await, "tee.stream.closing"));
        link.fake.lock().unwrap().requests.clear();
        viewed(&link, buyer).await;
        let reads = link.fake.lock().unwrap().event_reads();
        let read = |deal| {
            let deal = json!(account(deal));
            reads.iter().any(|read| read["account"] == deal)
        };
        assert!(read(&running), "buyer {buyer}: a running deal is followed");
        assert!(!read(&over), "buyer {buyer}: an ended deal is read again");
    }
}

/// C1, C11, N2: of the results of other buyers' requests the buyer's view keeps those of the last
/// `RANK_WINDOW`. Those of its own deals stay, and so do those of a deal that it does not know.
#[tokio::test]
async fn the_buyers_view_forgets_the_old_results_of_other_buyers() {
    let (book, created) = created_book();
    let deals = [DEAL, OTHER_DEAL, stream(0x67)];
    let [own, other, unknown] = deals.map(|deal| deal_of(book, deal));
    let tuning = json!([field("tuning", "data", data(br#"{"rank_window_s":1800}"#))]);
    let parameters = k1::parameters(&PACKAGES, &GOSH);
    let [bought, sold] = [(own, wallet()), (other, [0x23; 64])]
        .map(|(deal, buyer)| terms(deal, OTHER_WALLET, buyer));
    let mut rows = vec![
        created,
        row("02", parameters, "tee.params.tuning", "b2", 10, tuning),
        row("03", book, "tee.stream.deployed", "b3", 11, bought),
        row("04", book, "tee.stream.deployed", "b4", 11, sold),
    ];
    for (at, deal, time) in [
        ("05", own, 1_199),
        ("06", other, 1_199),
        ("07", unknown, 1_199),
        ("08", other, 1_200),
    ] {
        let closed = json!([address_field("stream", &deal)]);
        rows.push(row(at, book, "tee.request.closed", at, time, closed));
    }
    let fake = Fake {
        rows,
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    link.chain.follow_book(book);
    link.chain.follow(parameters);
    let always = [(own, 1_199), (unknown, 1_199)];
    for (now, kept) in [
        (3_000, [&always[..], &[(other, 1_200)]].concat()),
        (3_001, always.to_vec()),
    ] {
        link.fake.lock().unwrap().newest = now;
        let view = viewed(&link, true).await;
        let results = view.iter().filter(|e| e.name == "tee.request.closed");
        let results: Vec<_> = results
            .map(|e| (e.data["stream"].clone(), e.block_time))
            .collect();
        let kept: Vec<_> = kept
            .iter()
            .map(|(of, at)| (json!(hex::encode(of)), *at))
            .collect();
        assert_eq!(results, kept, "at {now}");
    }
}

/// The canonical Book of a network whose `RANK_WINDOW` is 1,800 s, and its history: its creation and
/// the events `(time, name, fields)`.
fn history(events: &[(u64, &str, Value)]) -> ([u8; 64], Vec<Value>) {
    let (book, created) = created_book();
    let tuning = json!([field("tuning", "data", data(br#"{"rank_window_s":1800}"#))]);
    let row = |time: u64, source, name, fields| {
        row(&format!("{time:010}0"), source, name, "b0", time, fields)
    };
    let mut rows = vec![
        row(
            9,
            k1::parameters(&PACKAGES, &GOSH),
            "tee.params.tuning",
            tuning,
        ),
        row(10, book, "tee.book.created", created["fields"].clone()),
    ];
    let events = events.iter().cloned();
    rows.extend(events.map(|(time, name, fields)| row(time, book, name, fields)));
    (book, rows)
}

/// 3.1, C1: the first view of a Book takes the same requests and rows after 1,000 results of other
/// buyers' requests from before the last `RANK_WINDOW` as after 1,000,000.
#[tokio::test]
async fn the_first_view_of_a_book_does_not_grow_with_its_old_results() {
    const NEWEST: u64 = 2_000_000;
    let other = deal_of(created_book().0, OTHER_DEAL);
    let sold = terms(other, OTHER_WALLET, [0x23; 64]);
    let events = [
        (20, "tee.offer.stored", json!([])),
        (30, "tee.stream.deployed", sold),
    ];
    let (book, rows) = history(&events);
    let result = json!([address_field("stream", &other)]);
    for buyer in [false, true] {
        let (mut taken, mut results) = (Vec::new(), Vec::new());
        for old in [1_000, 1_000_000] {
            let fake = Fake {
                newest: NEWEST,
                rows: rows.clone(),
                results: Some((book, NEWEST - 1_800 - old..NEWEST, result.clone())),
                ..Fake::default()
            };
            let link = link(fake, |_| {}).await;
            link.chain.follow_book(book);
            let view = viewed(&link, buyer).await;
            let named = |name| view.iter().filter(|event| event.name == name).count();
            assert_eq!(
                (named("tee.offer.stored"), named("tee.stream.deployed")),
                (1, 1)
            );
            results.push(named("tee.request.closed"));
            let fake = link.fake.lock().unwrap();
            taken.push((fake.requests.len(), fake.served));
        }
        assert_eq!(taken[0], taken[1], "buyer {buyer}: requests and rows");
        assert_eq!(
            results,
            [1_801, 1_801],
            "buyer {buyer}: the last 1,800 s, both ends included"
        );
    }
}

/// N2: an empty named answer is retried when the initial tuning becomes visible.
#[tokio::test]
async fn a_first_book_read_waits_for_the_window() {
    let (book, mut rows) = history(&[(50_000, "tee.offer.deleted", json!([]))]);
    let tuning = rows.remove(0);
    let params = k1::parameters(&PACKAGES, &GOSH);
    rows.insert(0, row("00", params, "avm.account.init", "b0", 8, json!([])));
    let fake = Fake {
        rows,
        newest: 50_000,
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    link.chain.follow_book(book);
    let first = viewed(&link, true).await;
    assert!(!names(&first).contains(&"tee.book.created".into()));
    assert!(link.chain.incomplete());
    link.fake.lock().unwrap().rows.push(tuning);
    let next = viewed(&link, true).await;
    assert!(names(&next).contains(&"tee.book.created".into()));
    let fake = link.fake.lock().unwrap();
    let reads = fake.event_reads();
    assert_eq!(
        reads
            .iter()
            .filter(|r| r["name"] == "tee.params.tuning")
            .count(),
        2
    );
    assert_eq!(
        reads
            .iter()
            .filter(|r| r["account"] == account(&book))
            .count(),
        book_events().len() + 1
    );
}

/// M 3.1, C1: manager failover and a later view both resume just the refused page.
#[tokio::test]
async fn a_first_book_read_retries_only_the_missing_page() {
    let (book, rows) = history(&[
        (15, "tee.offer.stored", json!([])),
        (20, "tee.offer.deleted", json!([])),
        (30, "tee.offer.deleted", json!([])),
        (50_000, "tee.offer.deleted", json!([])),
    ]);
    for (name, after, both) in [
        ("tee.offer.deleted", None, false),
        ("tee.offer.deleted", None, true),
        ("tee.offer.deleted", Some("00000000200"), true),
        ("tee.offer.list", None, true),
        ("tee.params.tuning", None, true),
    ] {
        let fake = |refuse: bool| Fake {
            newest: 50_000,
            page: 1,
            rows: rows.clone(),
            refused_page: refuse.then_some((name, after)),
            ..Fake::default()
        };
        let other = Arc::new(Mutex::new(fake(both)));
        let (url, root) = block_manager(other.clone()).await;
        let link = link(fake(true), |settings| {
            settings.block_managers.push(url);
            settings.roots.push(root);
        })
        .await;
        link.chain.follow_book(book);
        let mut events = viewed(&link, false).await;
        let servers = [&link.fake, &other];
        if both {
            assert!(link.chain.incomplete());
            assert!(!names(&events).contains(&"tee.book.created".into()));
            for server in servers {
                server.lock().unwrap().refused_page = None;
            }
            events.extend(viewed(&link, false).await);
        }
        let times: Vec<_> = events
            .iter()
            .filter(|e| e.name == "tee.offer.deleted")
            .map(|e| e.block_time)
            .collect();
        assert_eq!(times, [20, 30, 50_000]);
        assert_eq!(
            events
                .iter()
                .filter(|e| e.name == "tee.offer.stored")
                .count(),
            1
        );
        let reads: Vec<_> = servers
            .iter()
            .flat_map(|s| s.lock().unwrap().event_reads())
            .collect();
        let count = |event: &str, cursor: Option<&str>| {
            reads
                .iter()
                .filter(|r| {
                    !r["account"].is_null() && r["name"] == event && r["after"].as_str() == cursor
                })
                .count()
        };
        let extra = usize::from(both) + 1;
        assert_eq!(count(name, after), 1 + extra, "{name} {after:?} {both}");
        for event in book_events()
            .into_iter()
            .chain(["tee.offer.endpoint", "tee.offer.list"])
        {
            let retries = if event == name && after.is_none() {
                extra
            } else {
                0
            };
            assert_eq!(count(event, None), 1 + retries, "{event}");
        }
        for cursor in ["00000000200", "00000000300"] {
            let retries = if after == Some(cursor) { extra } else { 0 };
            assert_eq!(count("tee.offer.deleted", Some(cursor)), 1 + retries);
        }
        for server in servers {
            let fake = server.lock().unwrap();
            for (_, request) in &fake.requests {
                let vars = &request["variables"];
                if vars["account"] == account(&book) && vars["name"].is_null() {
                    assert!(
                        query(request).contains("last: 1")
                            || query(request).contains("time_from: 48200")
                    );
                }
            }
        }
    }
}

/// 3.1, C1, C6, C9, C10: the first view has every event of a Book but results that no rule reads.
/// Its results start with the last `RANK_WINDOW` or at the opening of the wallet's oldest deal that
/// has not ended or that the view follows from the disk. The complete history is the reference.
#[tokio::test]
async fn the_first_view_of_a_book_takes_the_results_from_the_window_or_a_needed_deal_on() {
    const NEWEST: u64 = 100_000;
    let of = |deal| deal_of(created_book().0, stream(deal));
    let [ended, open, other, hidden] = [0x61, 0x62, 0x63, 0x64].map(of);
    let deployed = |time, deal, buyer| {
        let terms = terms(deal, OTHER_WALLET, buyer);
        (time, "tee.stream.deployed", terms)
    };
    let result = |time, deal| {
        let fields = json!([address_field("stream", &deal)]);
        (time, "tee.request.closed", fields)
    };
    // X11.1: a deploy that does not name its wallets.
    let extended = json!([
        address_field("stream", &hidden),
        field("counter", "u64", json!("1")),
        field("init_data_hash", "data", data(&[7; 32])),
        field("mask", "u64", json!("1")),
    ]);
    let events = [
        deployed(100, other, [0x23; 64]),
        result(110, other),
        (200, "tee.offer.stored", json!([])),
        deployed(1_000, ended, wallet()),
        result(1_500, ended),
        (
            2_000,
            "tee.stream.ended",
            json!([address_field("stream", &ended)]),
        ),
        (30_000, "tee.stream.extended", extended),
        result(30_100, hidden),
        deployed(50_000, open, wallet()),
        result(50_500, open),
        result(60_000, other),
        result(98_199, other),
        result(98_200, other),
        result(NEWEST, other),
    ];
    for (buyer, runs, followed, expected) in [
        (true, false, None, &[98_200, NEWEST][..]),
        (true, true, None, &[50_500, 60_000, 98_199, 98_200, NEWEST]),
        (
            true,
            true,
            Some(ended),
            &[1_500, 30_100, 50_500, 60_000, 98_199, 98_200, NEWEST],
        ),
        (
            false,
            true,
            None,
            &[30_100, 50_500, 60_000, 98_199, 98_200, NEWEST],
        ),
    ] {
        let case = format!(
            "buyer {buyer}, an open deal {runs}, followed {}",
            followed.is_some()
        );
        let events = events.iter().filter(|(time, ..)| runs || *time != 50_000);
        let (book, rows) = history(&events.cloned().collect::<Vec<_>>());
        let mut views = Vec::new();
        for window in [1_800, NEWEST] {
            let mut fake = Fake {
                newest: NEWEST,
                rows: rows.clone(),
                ..Fake::default()
            };
            fake.rows[0]["fields"] = json!([field(
                "tuning",
                "data",
                data(format!(r#"{{"rank_window_s":{window}}}"#).as_bytes())
            )]);
            let link = link(fake, |_| {}).await;
            if let Some(deal) = followed {
                link.chain.follow(deal);
            }
            link.chain.follow_book(book);
            views.push(viewed(&link, buyer).await);
        }
        let split = |view: &[tee_seller::Event]| -> (Vec<u64>, Vec<u64>) {
            let is_result = |event: &&tee_seller::Event| event.name == "tee.request.closed";
            let (results, others): (Vec<_>, Vec<_>) = view.iter().partition(is_result);
            let times = |events: Vec<&tee_seller::Event>| {
                events.iter().map(|event| event.block_time).collect()
            };
            (times(results), times(others))
        };
        let ((results, others), (whole, all_others)) = (split(&views[0]), split(&views[1]));
        assert_eq!(others, all_others, "{case}");
        assert_eq!(others.len(), if runs { 7 } else { 6 }, "{case}");
        assert_eq!(results, expected, "{case}");
        assert!(results.iter().all(|time| whole.contains(time)), "{case}");
        assert!(whole.contains(&1_500), "{case}: the whole history");
    }
}

/// 3.1, S3: the end of a deal of the wallet says when the view lacks events between the deal's opening
/// and its end: results from before the first read of the Book, or a gap that every Block Manager has.
#[tokio::test]
async fn the_end_of_a_deal_says_that_its_history_is_incomplete() {
    let (book, _) = created_book();
    let [own, other] = [0x61, 0x62].map(|deal| deal_of(book, stream(deal)));
    let of = |deal: &[u8; 64]| json!([address_field("stream", deal)]);
    let (_, rows) = history(&[
        (
            1_000,
            "tee.stream.deployed",
            terms(own, OTHER_WALLET, wallet()),
        ),
        (
            1_100,
            "tee.stream.deployed",
            terms(other, OTHER_WALLET, [0x23; 64]),
        ),
        (1_500, "tee.request.closed", of(&own)),
        (2_000, "tee.stream.ended", of(&own)),
        (2_100, "tee.stream.ended", of(&other)),
        (100_000, "tee.request.closed", of(&other)),
    ]);
    for (followed, gap, results, incomplete) in [
        (true, None, 1, false),
        (false, None, 0, true),
        (true, Some(("00000015001", "00000015002")), 1, true),
        (true, Some(("00000500001", "00000500002")), 1, false),
    ] {
        let case = format!("followed {followed}, gap {gap:?}");
        let fake = Fake {
            newest: 100_000,
            rows: rows.clone(),
            gap,
            ..Fake::default()
        };
        let link = link(fake, |_| {}).await;
        if followed {
            link.chain.follow(own);
        }
        link.chain.follow_book(book);
        for _ in 0..2 {
            let view = viewed(&link, true).await;
            let named = |name: &str, deal: &[u8; 64]| -> Vec<_> {
                let of = view.iter().filter(|event| event.name == name);
                let of = of.filter(|event| event.data["stream"] == hex::encode(deal));
                of.map(|event| event.data["incomplete"] == true).collect()
            };
            assert_eq!(named("tee.request.closed", &own).len(), results, "{case}");
            assert_eq!(named("tee.stream.ended", &own), [incomplete], "{case}");
            assert_eq!(named("tee.stream.ended", &other), [false], "{case}");
        }
    }
}

/// The event of a Book's deployment and each event of its contract but the results of requests and
/// the parts of events;
/// `tee.stream.rates` also by the rule B5 itself.
fn book_events() -> BTreeSet<&'static str> {
    let contract = include_str!("../../../contracts/book/avm-contract.toml");
    let events = contract.split("[[abi.events]]\nname = \"").skip(1);
    let events = events.map(|event| event.split('"').next().unwrap());
    let parts = [
        "tee.offer.endpoint",
        "tee.offer.list",
        "tee.offer.evidence",
        "tee.request.rows",
    ];
    events
        .filter(|name| *name != "tee.request.closed" && !parts.contains(name))
        .chain(["avm.account.init", "tee.stream.rates"])
        .collect()
}

/// 3.1: the first view of a Book asks by name for the event of its deployment and for each event of
/// its contract but the results
/// of requests.
#[tokio::test]
async fn the_first_view_of_a_book_asks_for_every_event_of_its_contract() {
    let (book, rows) = history(&[(2_000, "tee.offer.deleted", json!([]))]);
    let fake = Fake {
        newest: 2_000,
        rows,
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    link.chain.follow_book(book);
    viewed(&link, true).await;
    let reads = link.fake.lock().unwrap().event_reads();
    let of_book = reads
        .iter()
        .filter(|read| read["account"] == account(&book));
    let mut asked: Vec<&str> = of_book.filter_map(|read| read["name"].as_str()).collect();
    asked.sort_unstable();
    assert_eq!(asked, Vec::from_iter(book_events()));
}

/// 3.1: an event that the Block Manager serves only after the first view of a Book comes once with
/// the next read, also when that view had no event of the Book yet or the newest block is far ahead
/// of the served events.
#[tokio::test]
async fn an_event_served_after_the_first_view_of_a_book_comes_with_the_next_read() {
    let (book, rows) = history(&[
        (40_000, "tee.offer.deleted", json!([])),
        (50_500, "tee.offer.stored", json!([])),
    ]);
    for (buyer, served) in [(false, 1), (false, 3), (true, 1), (true, 3)] {
        let fake = Fake {
            newest: 100_000,
            rows: rows[..served].to_vec(),
            ..Fake::default()
        };
        let link = link(fake, |_| {}).await;
        link.chain.follow_book(book);
        let mut view = viewed(&link, buyer).await;
        assert_eq!(view.len(), served - 1, "buyer {buyer}");
        link.fake.lock().unwrap().rows = rows.clone();
        for _ in 0..2 {
            let read = viewed(&link, buyer).await;
            // The buyer's view retains its events; the seller program gets the new ones.
            if buyer {
                view.clear();
            }
            view.extend(read);
        }
        let whole = ["tee.book.created", "tee.offer.deleted", "tee.offer.stored"];
        assert_eq!(names(&view), whole, "buyer {buyer}, {served} rows at first");
    }
}

/// 3.1: a Book of which no Block Manager serves the first events is not left out of the view
/// without a word. A Book that is not deployed yet is no loss. A Book whose first events come after
/// all is in the view again.
#[tokio::test]
async fn a_book_without_its_first_events_is_an_error_not_an_empty_market() {
    let (book, created) = created_book();
    let init = row("00", book, "avm.account.init", "b0", 10, json!([]));
    let deleted = row("02", book, "tee.offer.deleted", "b2", 11, json!([]));
    let whole = vec![init, created, deleted.clone()];
    for buyer in [false, true] {
        for (rows, deployed, lost) in [
            (whole.clone(), true, false),
            (Vec::new(), false, false),
            (vec![deleted.clone()], true, true),
            (Vec::new(), true, true),
        ] {
            let mut fake = Fake {
                rows,
                ..Fake::default()
            };
            if deployed {
                let state = funded_payload(book, 1);
                fake.accounts.insert(account(&book), state);
            }
            let link = link(fake, |_| {}).await;
            if !buyer {
                link.chain.observe_seller(wallet(), &wallet_id(), None);
            }
            link.chain.follow_book(book);
            // The view of the other contracts goes on.
            for _ in 0..2 {
                viewed(&link, buyer).await;
            }
            let reason = lost.then(|| {
                let book = format!("{}:{}", dapp(&book), account(&book));
                format!("{book}: no Block Manager that answers has its first events")
            });
            assert_eq!(link.chain.unserved(&book), reason, "buyer {buyer}");
            assert_eq!(link.chain.view_error(), reason, "buyer {buyer}");
            let came = {
                let mut fake = link.fake.lock().unwrap();
                let reads = fake.account_reads.iter();
                assert!(reads.filter(|read| **read == account(&book)).count() <= 1);
                fake.rows.is_empty().then(|| fake.rows = whole.clone())
            };
            let events = viewed(&link, buyer).await;
            if came.is_some() {
                assert!(events.iter().any(|e| e.name == "tee.offer.deleted"));
                assert_eq!(link.chain.view_error(), None, "buyer {buyer}");
            }
        }
    }
}

/// 3.1: the check of a Book's history that failed is made again, also after the view has read rows of
/// that Book.
#[tokio::test]
async fn a_failed_check_of_a_books_history_is_made_again() {
    let (book, _) = created_book();
    for buyer in [false, true] {
        let mut fake = Fake {
            rows: vec![row("02", book, "tee.offer.deleted", "b2", 11, json!([]))],
            unavailable_state: Some(account(&book)),
            ..Fake::default()
        };
        fake.accounts
            .insert(account(&book), funded_payload(book, 1));
        let link = link(fake, |_| {}).await;
        if !buyer {
            link.chain.observe_seller(wallet(), &wallet_id(), None);
        }
        link.chain.follow_book(book);
        for _ in 0..2 {
            viewed(&link, buyer).await;
        }
        assert_eq!(link.chain.unserved(&book), None, "buyer {buyer}");
        link.fake.lock().unwrap().unavailable_state = None;
        viewed(&link, buyer).await;
        let reason = link.chain.unserved(&book);
        assert!(reason.is_some(), "buyer {buyer}: an empty market");
        assert_eq!(link.chain.view_error(), reason, "buyer {buyer}");
    }
}

/// V12, X12: the answers to one ordering wallet are read by name from the time of its order on, page
/// by page, each with its signed answer; those to other wallets and the earlier ones are not among
/// them.
#[tokio::test]
async fn the_module_answers_of_one_wallet_are_read_from_its_order_on() {
    const NITRO: [u8; 64] = [0x99; 64];
    let result = |order: &str, time: u64, to: [u8; 64]| {
        let fields = json!([field("wallet", "data", data(&to))]);
        row(order, NITRO, "deploy.result", "b1", time, fields)
    };
    let recheck = |order: &str, time: u64| {
        let fields = json!([field("answer_sha256", "data", data(&[1; 32]))]);
        row(
            order,
            NITRO,
            "deploy.daughter.rechecked",
            "b1",
            time,
            fields,
        )
    };
    let answered = |row: Value| {
        let signed = json!([
            field("data", "data", row["chain_order"].clone()),
            field("generation", "u64", json!("1")),
            field("module_wallet_id", "data", data(&[7; 32])),
            field("part", "u64", json!("1")),
            field("parts", "u64", json!("1")),
        ]);
        let answer = part(&row, 1, "deploy.answer_v2", signed);
        [row, answer]
    };
    let rows = [
        result("01", 9, OTHER_WALLET),
        recheck("02", 9),
        result("03", 10, OTHER_WALLET),
        result("04", 11, OTHER_DEAL),
        result("05", 12, OTHER_WALLET),
        recheck("06", 12),
    ];
    let fake = Fake {
        rows: rows.into_iter().flat_map(answered).collect(),
        page: 1,
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let answers = link.chain.module_answers(&NITRO, &OTHER_WALLET, 10);
    let answers = answers.await.unwrap();
    let read = |event: &Event| {
        let answer = event.joined("deploy.answer_v2").unwrap();
        (event.event_name.clone(), event.time, answer[0])
    };
    let expected = [
        ("deploy.result", 10, 3),
        ("deploy.result", 12, 5),
        ("deploy.daughter.rechecked", 12, 6),
    ];
    let expected = expected.map(|(name, time, answer)| (name.to_owned(), time, answer));
    assert_eq!(answers.iter().map(read).collect::<Vec<_>>(), expected);
    link.fake.lock().unwrap().fail_account = Some(account(&NITRO));
    let answers = link.chain.module_answers(&NITRO, &OTHER_WALLET, 10);
    assert!(answers.await.is_err());
}

#[tokio::test]
async fn k4_a_code_selection_is_taken_as_served() {
    let selected = row(
        "01",
        PARAMETERS,
        "tee.code.selected",
        "b1",
        100,
        json!([
            field("selected_code_id", "data", data(&[0x11; 32])),
            field("code_hash", "data", data(&[0x12; 32])),
        ]),
    );
    let fake = Fake {
        rows: vec![selected],
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    // M K4, T §15: AVM commits no event of a failed CODE_UPGRADE, so the event of a finalized
    // block is the successful native selection.
    let update = link.chain.next_events().await.unwrap();
    assert_eq!(names(&update.events), ["tee.code.selected"]);
    assert_eq!(link.fake.lock().unwrap().other_reads(), ["blocks"]);
}

#[tokio::test]
async fn the_block_manager_is_read_only_over_tls_under_the_given_roots() {
    let fake = Arc::new(Mutex::new(Fake::default()));
    let (url, _) = block_manager(fake.clone()).await;
    let (other_root, _, _) = authority();
    let memory = Memory::new();
    let chain = NetworkChain::new(
        settings(url.clone(), other_root.clone(), &memory.0),
        &[],
        &[BOOK],
    )
    .unwrap();
    chain.waiting_for_effect(true);
    let read = tokio::time::timeout(Duration::from_secs(2), chain.next_events());
    assert!(read.await.is_err());
    assert!(fake.lock().unwrap().requests.is_empty());
    let plain = url.replace("https://", "http://");
    let refused = NetworkChain::new(settings(plain, other_root, &memory.0), &[], &[BOOK]);
    assert!(refused.is_err());
}

#[tokio::test]
async fn seller_idle_view_reads_every_five_seconds() {
    let mut link = link(Fake::default(), |settings| {
        settings.block_production_ms = 300
    })
    .await;
    link.chain = link.chain.seller_program();
    link.chain.waiting_for_effect(false);
    let before = Instant::now();
    link.chain.read_view(&mut || {}, &mut |_| {}).await.unwrap();
    link.chain.read_view(&mut || {}, &mut |_| {}).await.unwrap();
    // The adapter starts the period before the first TLS handshake.
    let starts = || {
        link.fake
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|(_, req)| query(req).contains("blocks(last: 1)"))
            .map(|(at, _)| *at)
            .collect::<Vec<_>>()
    };
    let times = starts();
    assert_eq!(times.len(), 2);
    assert!(times[1] - before >= Duration::from_secs(5));
    let mut started = || {};
    let mut apply = |_| {};
    let mut read = Box::pin(link.chain.read_view(&mut started, &mut apply));
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut read)
        .await
        .is_err());
    link.chain.waiting_for_effect(true);
    read.await.unwrap();
    link.chain.read_view(&mut || {}, &mut |_| {}).await.unwrap();
    let times = starts();
    for pair in times[1..].windows(2) {
        assert!((Duration::from_millis(300)..Duration::from_secs(5)).contains(&(pair[1] - pair[0])));
    }
}

#[tokio::test]
async fn a_waiting_read_starts_once_per_block_production_time_and_at_once_after_a_longer_one() {
    let link = link(Fake::default(), |settings| {
        settings.block_production_ms = 300
    })
    .await;
    let before = Instant::now();
    let starts = |fake: &Fake| -> Vec<Instant> {
        fake.requests
            .iter()
            .filter(|(_, request)| query(request).contains("blocks(last: 1)"))
            .map(|(at, _)| *at)
            .collect()
    };
    link.chain.next_events().await.unwrap();
    link.chain.next_events().await.unwrap();
    let at = starts(&link.fake.lock().unwrap());
    assert!(at[1] - before >= Duration::from_millis(300));
    link.fake.lock().unwrap().slow = Duration::from_millis(600);
    link.chain.next_events().await.unwrap();
    let ended = Instant::now();
    link.fake.lock().unwrap().slow = Duration::ZERO;
    link.chain.next_events().await.unwrap();
    let at = starts(&link.fake.lock().unwrap());
    assert!(at[3] - ended < Duration::from_millis(300));
}

/// The seed a0 a1 … bf, as 64 hex digits, the AVM SDK's key file format.
fn seed_hex() -> String {
    hex::encode((0xa0..=0xbf).collect::<Vec<u8>>())
}

fn wallet_key() -> [u8; 32] {
    let seed: [u8; 32] = (0xa0..=0xbf).collect::<Vec<u8>>().try_into().unwrap();
    SigningKey::from_bytes(&seed).verifying_key().to_bytes()
}

#[tokio::test]
async fn the_wallet_key_is_the_key_file_of_the_avm_sdk() {
    let link = link(Fake::default(), |_| {}).await;
    let chain = &link.chain;
    assert_eq!(
        chain.wallet_public_key(seed_hex().as_bytes()),
        Ok(wallet_key())
    );
    let json = json!({"public": hex::encode(wallet_key()), "secret": seed_hex()}).to_string();
    assert_eq!(chain.wallet_public_key(json.as_bytes()), Ok(wallet_key()));
    let wrong = json!({"public": hex::encode([0; 32]), "secret": seed_hex()}).to_string();
    assert!(chain.wallet_public_key(wrong.as_bytes()).is_err());
    assert!(chain
        .wallet_public_key(&seed_hex().as_bytes()[1..])
        .is_err());
    assert!(chain
        .wallet_public_key(format!("{}\n", seed_hex()).as_bytes())
        .is_err());
}

#[test]
fn a_key_file_may_end_its_line_or_be_json() {
    let memory = Memory::new();
    let path = memory.0.join("wallet.key");
    let seed = || tee_seller::network::read_key(&path).map(|seed| hex::encode(*seed));
    let json = json!({"public": hex::encode(wallet_key()), "secret": seed_hex()}).to_string();
    for text in [seed_hex(), format!("{}\n", seed_hex()), json] {
        fs::write(&path, text).unwrap();
        assert_eq!(seed(), Ok(seed_hex()));
    }
    fs::write(&path, "not a key").unwrap();
    let error = format!("{}: invalid wallet key", path.display());
    assert_eq!(seed(), Err(error));
}

fn close_call() -> WalletCall {
    WalletCall {
        to: DEAL,
        method: "close".into(),
        body: json!({}),
        value: 0,
    }
}

#[tokio::test]
async fn a_wallet_call_is_the_wallets_send_through_the_node_that_the_sdk_selects() {
    let link = link(signing_wallet(), |settings| {
        settings.network_id = Some([0x22; 32])
    })
    .await;
    let dir = &link._memory.0;
    let nonce = 1_700_000_000_123;
    assert_eq!(
        link.chain
            .wallet_send(seed_hex().as_bytes(), nonce, close_call())
            .await,
        Err(SendError::unknown())
    );
    let args = fs::read_to_string(dir.join("args")).unwrap();
    let args: Vec<&str> = args.lines().collect();
    let body = close_call().send_body(tee_market_api::FUEL).unwrap();
    let send = json!(format!("0x{}", hex::encode(&body[4..]))).to_string();
    let wallet = format!("{}:{}", dapp(&wallet()), account(&wallet()));
    let network_id = hex::encode([0x22; 32]);
    assert_eq!(
        args[..args.len() - 1],
        [
            "network-call",
            "--endpoint",
            "http://node.invalid:8600",
            "--wasmtime-profile",
            "/release/wasmtime-profile",
            "--network-id",
            network_id.as_str(),
            "--address",
            wallet.as_str(),
            "--acab",
            "/release/wallet.acab",
            "--method",
            "wallet.send",
            "--args-json",
            send.as_str(),
            "--fuel-fee-shells",
            tee_market_api::wallet_send_fuel(&body[4..])
                .to_string()
                .as_str(),
            "--nonce",
            "1700000000123",
            "--created-at",
            "1700000000",
            "--key",
        ]
    );
    // T §16, item 1: the key file was in the memory-only directory and is gone.
    let key = Path::new(args[args.len() - 1]);
    assert_eq!(key.parent(), Some(dir.as_path()));
    assert!(!key.exists());
}

/// The `account_payload` with this balance.
fn with_shell(payload: &str, shell: u128) -> String {
    use base64::Engine as _;
    let base64 = &base64::engine::general_purpose::STANDARD;
    let mut boc = base64.decode(payload).unwrap();
    // The count of the currencies follows the storage fields and the last transaction.
    let at = 4 + 64 + 17;
    let mut balances = 1u64.to_le_bytes().to_vec();
    balances.extend(tee_market_api::SHELL_CURRENCY_ID.to_le_bytes());
    balances.extend(shell.to_le_bytes());
    boc.splice(at..at + 8, balances);
    base64.encode(boc)
}

/// W1, P19: the network keeps the whole reserve of an external message that ends inside the Wallet and gives
/// no event of it. The finalized Wallet shows that it never ran, so the same content is not paid again;
/// other content is. A call that no node took before its end is signed again. No reserve grows.
#[tokio::test]
async fn w1_a_content_that_the_wallet_refused_is_paid_once() {
    // The fake's `state_timestamp`; a message ends 300 s after the second of its nonce.
    let ended = (1_700_000_000 - 301) * 1000;
    let key = seed_hex();
    let call = |value| WalletCall {
        value,
        ..close_call()
    };
    let later = |nonce: u64, registered: bool| {
        use tee_market_api::{wallet_account::WalletAccount, Decode};
        let account = WalletAccount::from_bytes(&wallet_state(nonce)).unwrap();
        let mut account = account.wallet().clone();
        if registered {
            account.module = Some(tee_market_api::ModuleRegistration {
                operator: [6; 32],
                release_id: [5; 32],
                nitro_epoch: 1,
            });
        }
        encoded_wallet(account)
    };
    for (status, last, held, refused) in [
        ("consumed", 0, None, true),
        // No node took it before its end, a later number was first, or the balance was short.
        ("not_final", 0, None, false),
        // The answer to the send was lost; a node still names what became of the same message.
        ("lost", 0, None, true),
        ("consumed", ended + 1, None, false),
        ("consumed", 0, Some(1), false),
    ] {
        let case = format!("{status} {last} {held:?}");
        let link = link(signing_wallet(), |settings| {
            settings.sdk = settings.key_dir.join("sdk");
        })
        .await;
        let dir = &link._memory.0;
        std::os::unix::fs::symlink(fake_sdk(), dir.join("sdk")).unwrap();
        let answer = |nonce: u64, status: &str| {
            let reply = json!({"outcome":{"status":status,"http_status":200,"error":null,
                "message_hash":format!("{nonce:064x}")}});
            fs::write(dir.join("reply"), reply.to_string()).unwrap();
        };
        let paid = async |nonce: u64, value| {
            answer(
                nonce,
                if status == "lost" {
                    "not_final"
                } else {
                    status
                },
            );
            fs::write(dir.join("args"), "").unwrap();
            let sent = link.chain.wallet_send(key.as_bytes(), nonce, call(value));
            let sent = sent.await.unwrap_err();
            let args = fs::read_to_string(dir.join("args")).unwrap();
            let args: Vec<&str> = args.lines().collect();
            let at = args.iter().position(|a| *a == "--fuel-fee-shells");
            let fuel = at.map(|at| args[at + 1].parse::<u128>().unwrap());
            assert_eq!(
                fuel.is_none(),
                matches!(sent, SendError::Refused(_)),
                "{case}"
            );
            fuel
        };
        let body = call(0).send_body(tee_market_api::FUEL).unwrap();
        let fuel = Some(tee_market_api::wallet_send_fuel(&body[4..]));
        let state = |data: Vec<u8>, shell: Option<u128>| {
            let shell = shell.unwrap_or(1_000 * tee_market_api::FEE_UNIT);
            let payload = with_shell(&account_payload(wallet(), &data), shell);
            let mut fake = link.fake.lock().unwrap();
            fake.accounts.insert(account(&wallet()), payload);
        };
        // The Wallet keeps the reserve of a message that it refuses.
        state(later(0, false), Some(1_001 * tee_market_api::FEE_UNIT));
        assert_eq!(paid(ended, 0).await, fuel, "{case}");
        state(later(last, false), held);
        // Without the Wallet's state nothing is known and nothing is resent.
        link.fake.lock().unwrap().fail_account = Some(account(&wallet()));
        let never = link.chain.never_ran(&wallet(), ended, &DEAL).await;
        assert!(never.is_err(), "{case}");
        link.fake.lock().unwrap().fail_account = None;
        if status == "lost" {
            answer(ended, "consumed");
        }
        let never = link.chain.never_ran(&wallet(), ended, &DEAL).await;
        assert_eq!(never, Ok(true), "{case}");
        let again = paid(ended + 1, 0).await;
        assert_eq!(again, if refused { None } else { fuel }, "{case}");
        if refused {
            let error = link.chain.send_error().unwrap();
            assert!(
                error.contains(tee_seller::network::WALLET_REFUSED),
                "{error}"
            );
            // Another executed number changes nothing in the refusal; other content goes out.
            state(later(ended + 1, false), None);
            assert_eq!(paid(ended + 2, 0).await, None);
            assert!(paid(ended + 3, 1).await.is_some());
            // The Wallet decides by its registration, which is new.
            state(later(ended + 3, true), None);
            assert_eq!(paid(ended + 4, 0).await, fuel);
        }
    }
}

/// Market §5.8: the seller program "reaches the chain only through the seller wallet": a call to the
/// book, to the parameters or to another wallet is the same `wallet.send` to the seller wallet,
/// and its target stands only inside the arguments.
#[tokio::test]
async fn a_call_to_any_contract_goes_to_the_seller_wallet() {
    let link = link(signing_wallet(), |_| {}).await;
    let dir = &link._memory.0;
    let wallet = format!("{}:{}", dapp(&wallet()), account(&wallet()));
    for to in [[0x51; 64], [0x52; 64], [0x53; 64]] {
        let call = WalletCall { to, ..close_call() };
        let sent = link
            .chain
            .wallet_send(seed_hex().as_bytes(), 1_700_000_000_000, call)
            .await;
        assert_eq!(sent, Err(SendError::unknown()));
        let args = fs::read_to_string(dir.join("args")).unwrap();
        let args: Vec<&str> = args.lines().collect();
        let after = |name| args[args.iter().position(|arg| *arg == name).unwrap() + 1];
        assert_eq!(args[0], "network-call");
        assert_eq!(after("--address"), wallet);
        assert_eq!(after("--method"), "wallet.send");
        assert!(after("--args-json").starts_with(&format!("\"0x{}", hex::encode(to))));
        let named = args
            .iter()
            .filter(|arg| arg.contains(&hex::encode(&to[32..])));
        assert_eq!(named.count(), 1);
    }
}

/// P19: a node that refuses the request for the limit of its address (HTTP 429) took no message,
/// so the same call goes again with the same nonce and time. One refused after the message was
/// queued stays unknown.
#[tokio::test]
async fn a_send_refused_for_the_request_limit_goes_again_with_its_nonce() {
    let link = link(signing_wallet(), |_| {}).await;
    let dir = &link._memory.0;
    let limited = |status: &str| {
        json!({"outcome": {"status": status, "http_status": 429,
            "error": {"code": "HTTP 429", "message": ""}}})
        .to_string()
    };
    fs::write(dir.join("first"), limited("refused")).unwrap();
    fs::write(dir.join("reply"), r#"{"outcome":{"status":"consumed"}}"#).unwrap();
    let seed = seed_hex();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let send = || link.chain.wallet_send(seed.as_bytes(), nonce, close_call());
    assert_eq!(send().await, Err(SendError::unknown()));
    let args = |name: &str| -> Vec<String> {
        let args = fs::read_to_string(dir.join(name)).unwrap();
        args.lines().map(str::to_owned).collect()
    };
    let (first, second) = (args("first-args"), args("args"));
    assert_eq!(first[..first.len() - 1], second[..second.len() - 1]);
    assert!(second.contains(&nonce.to_string()));
    fs::remove_file(dir.join("args")).unwrap();
    fs::write(dir.join("first"), limited("failed")).unwrap();
    assert_eq!(send().await, Err(SendError::unknown()));
    assert!(
        !dir.join("args").exists(),
        "a queued message is not sent again"
    );
}

#[tokio::test]
async fn a_refused_send_carries_the_nodes_text() {
    let link = link(signing_wallet(), |_| {}).await;
    let dir = &link._memory.0;
    let reply = json!({"outcome": {"status": "refused", "error": {
        "code": "INVALID_MESSAGE",
        "message": "cannot pay the external: InsufficientBalance",
    }}});
    fs::write(dir.join("reply"), reply.to_string()).unwrap();
    fs::write(dir.join("status"), "1").unwrap();
    let error = link
        .chain
        .wallet_send(seed_hex().as_bytes(), 1_700_000_000_000, close_call())
        .await;
    assert_eq!(
        error,
        Err(SendError::Refused(
            "cannot pay the external: InsufficientBalance".into()
        ))
    );
    // A key in another form runs no SDK.
    fs::remove_file(dir.join("args")).unwrap();
    let refused = link
        .chain
        .wallet_send(b"not a key", 1_700_000_000_001, close_call())
        .await;
    assert!(refused.is_err());
    assert!(!dir.join("args").exists());
}

/// P19: without the SDK process no message went out, so the send is refused with the reason: a key
/// directory on a disk (technical specification §16, item 1) or no SDK.
#[tokio::test]
async fn p19_a_send_whose_sdk_did_not_start_is_refused_with_the_reason() {
    let disk = fake_sdk().parent().unwrap().to_owned();
    let on_disk = link(signing_wallet(), |settings| settings.key_dir = disk.clone()).await;
    let no_sdk = link(signing_wallet(), |settings| {
        settings.sdk = disk.join("none")
    })
    .await;
    for (link, reason) in [
        (on_disk, "the key file is not on a memory-only filesystem"),
        (no_sdk, "No such file or directory (os error 2)"),
    ] {
        let refused = link
            .chain
            .wallet_send(seed_hex().as_bytes(), 1_000_123, close_call())
            .await;
        let text = format!("the AVM SDK did not start: {reason}");
        assert_eq!(link.chain.send_error(), Some(text.clone()));
        assert_eq!(refused, Err(SendError::Refused(text)));
    }
}

/// W1: the reason of a send without an effect stays readable until a send that may run.
#[tokio::test]
async fn a_send_without_an_effect_says_why_until_one_that_may_run() {
    let link = link(signing_wallet(), |_| {}).await;
    let dir = &link._memory.0;
    let send = async |nonce| {
        let key = seed_hex();
        link.chain
            .wallet_send(key.as_bytes(), nonce, close_call())
            .await
    };
    assert_eq!(link.chain.send_error(), None);
    let refused = json!({"outcome": {"status": "refused", "error": {
        "code": "INVALID_MESSAGE",
        "message": "cannot pay the external: InsufficientBalance",
    }}});
    fs::write(dir.join("reply"), refused.to_string()).unwrap();
    fs::write(dir.join("status"), "1").unwrap();
    assert!(send(1_000_123).await.is_err());
    let reason = "cannot pay the external: InsufficientBalance";
    assert_eq!(link.chain.send_error().as_deref(), Some(reason));
    fs::write(
        dir.join("reply"),
        r#"{"outcome":{"status":"not_final","http_status":200}}"#,
    )
    .unwrap();
    assert_eq!(send(1_000_124).await, Err(SendError::unknown()));
    assert_eq!(link.chain.send_error(), None);
}

/// P19: the first node may hold the message after no answer, so the call is not refused when the
/// SDK then does not start for the next one.
#[tokio::test]
async fn p19_a_send_that_one_node_may_hold_is_unknown_when_the_next_one_does_not_start() {
    let link = link(signing_wallet(), |settings| {
        settings.sdk = settings.key_dir.join("sdk");
        settings.nodes.push("http://10.0.0.2:8600".into());
    })
    .await;
    let dir = &link._memory.0;
    fs::write(dir.join("replies"), "\n").unwrap();
    std::os::unix::fs::symlink(fake_sdk(), dir.join("sdk")).unwrap();
    let nonce = std::time::UNIX_EPOCH.elapsed().unwrap().as_millis() as u64;
    let key = seed_hex();
    let sent = link.chain.wallet_send(key.as_bytes(), nonce, close_call());
    assert_eq!(sent.await, Err(SendError::unknown()));
    assert_eq!(link.chain.send_error(), None);
    let args = fs::read_to_string(dir.join("args.0")).unwrap();
    assert_eq!(args.lines().nth(2), Some("http://node.invalid:8600"));
    assert!(!dir.join("sdk").exists());
}

/// P19: the first node ran this message, but its answer was lost. The next node took a copy, which
/// it refuses later, because the nonce is used. That is no call that never ran: a caller that then
/// asks the node of the send hears no refusal, and the wallet's event decides.
#[tokio::test]
async fn p19_the_later_refusal_of_a_second_copy_refuses_nothing() {
    let link = link(signing_wallet(), |settings| {
        settings.sdk = settings.key_dir.join("sdk");
        settings.nodes.push("http://10.0.0.3:8600".into());
    })
    .await;
    let dir = &link._memory.0;
    let reply = |status: &str, error: Value| {
        json!({"outcome":{"status":status,"http_status":200,"error":error,"message_hash":"ab",
            "url":"http://10.0.0.3:8600/v2/avm/messages"}})
        .to_string()
    };
    let replay = json!({"code":"MESSAGE_REJECTED","message":"NonceReplay"});
    let replies = [
        String::new(),
        reply("not_final", Value::Null),
        reply("failed", replay),
    ];
    fs::write(dir.join("replies"), replies.join("\n") + "\n").unwrap();
    std::os::unix::fs::symlink(fake_sdk(), dir.join("sdk")).unwrap();
    let nonce = std::time::UNIX_EPOCH.elapsed().unwrap().as_millis() as u64;
    let key = seed_hex();
    let sent = link.chain.wallet_send(key.as_bytes(), nonce, close_call());
    let Err(SendError::Unknown { message_hash, node }) = sent.await else {
        panic!("an unknown send");
    };
    assert!(dir.join("args.1").exists(), "the second copy");
    let refused = match (node, message_hash) {
        (Some(node), Some(hash)) => link.chain.message_status(&node, &hash).await,
        _ => None,
    };
    assert_eq!(refused, None);
}

#[tokio::test]
async fn p19_consumed_with_no_wallet_event_is_uncertain() {
    let link = link(signing_wallet(), |_| {}).await;
    let dir = &link._memory.0;
    fs::write(dir.join("reply"), r#"{"outcome":{"status":"consumed"}}"#).unwrap();
    let result = link
        .chain
        .wallet_send(seed_hex().as_bytes(), 1_000_123, close_call())
        .await;
    assert!(link.chain.next_events().await.unwrap().events.is_empty());
    assert_eq!(result, Err(SendError::unknown()));
}

#[tokio::test]
async fn p19_not_final_is_uncertain() {
    let link = link(signing_wallet(), |_| {}).await;
    let dir = &link._memory.0;
    fs::write(
        dir.join("reply"),
        r#"{"outcome":{"status":"not_final","http_status":200}}"#,
    )
    .unwrap();
    fs::write(dir.join("status"), "2").unwrap();
    assert_eq!(
        link.chain
            .wallet_send(seed_hex().as_bytes(), 1_000_123, close_call())
            .await,
        Err(SendError::unknown())
    );
}

/// P19, AVM SDK `network.md`: a send keeps its message hash and the node that queued it, and
/// one `network-status` read at that node refuses it only on the node's code of a message that
/// left the queue unconsumed; a 404 decides nothing.
#[tokio::test]
async fn p19_the_queuing_node_status_refuses_only_an_unconsumed_message() {
    // `network-status` takes no key file, so this stand-in keeps its files in its own directory.
    let dir = &status_sdk();
    let link = link(signing_wallet(), |settings| settings.sdk = dir.join("sdk")).await;
    let hash = "ab".repeat(32);
    let queued = json!({"outcome":{"status":"not_final","http_status":200,"message_hash":hash,
        "url":"http://10.0.0.2:8600/v2/avm/messages"}});
    fs::write(dir.join("reply"), queued.to_string()).unwrap();
    fs::write(dir.join("status"), "2").unwrap();
    let Err(SendError::Unknown { message_hash, node }) = link
        .chain
        .wallet_send(seed_hex().as_bytes(), 1_000_123, close_call())
        .await
    else {
        panic!("an unknown send");
    };
    let (node, message_hash) = (node.unwrap(), message_hash.unwrap());
    assert_eq!(
        (node.as_str(), &message_hash),
        ("http://10.0.0.2:8600", &hash)
    );
    for (status, http_status, code, expected) in [
        ("failed", 200, "MESSAGE_EXPIRED", Some("text")),
        ("failed", 404, "MESSAGE_EXPIRED", None),
        ("queued", 200, "", None),
        ("consumed", 200, "", None),
    ] {
        let reply = json!({"outcome":{"status":status,"http_status":http_status,
            "message_hash":hash,"error":{"code":code,"message":"text"}}});
        fs::write(dir.join("reply"), reply.to_string()).unwrap();
        let answer = link.chain.message_status(&node, &message_hash).await;
        assert_eq!(answer.as_deref(), expected, "{status} {http_status}");
        let args = fs::read_to_string(dir.join("args")).unwrap();
        let args: Vec<&str> = args.lines().collect();
        assert_eq!(
            args,
            [
                "network-status",
                "--endpoint",
                node.as_str(),
                "--message-hash",
                hash.as_str()
            ]
        );
    }
}

/// The directory of a stand-in for the AVM SDK that writes its arguments to `args` there, prints
/// the file `reply` there and exits with `status`, written once like `fake_sdk`.
fn status_sdk() -> PathBuf {
    static SDK: OnceLock<PathBuf> = OnceLock::new();
    SDK.get_or_init(|| {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("tee-status-sdk-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sdk");
        let d = dir.display();
        fs::write(
            &path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >'{d}/args'\ncat '{d}/reply'\n\
                 exit \"$(cat '{d}/status' 2>/dev/null || echo 0)\"\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        dir
    })
    .clone()
}

#[tokio::test]
async fn p19_a_lost_reply_leaves_execution_to_the_wallet_event() {
    let link = link(signing_wallet(), |_| {}).await;
    let dir = &link._memory.0;
    fs::write(dir.join("status"), "2").unwrap();
    let nonce = 1_000_123;
    let result = link
        .chain
        .wallet_send(seed_hex().as_bytes(), nonce, close_call())
        .await;
    // The node executed the signed call, but the SDK got no usable reply. The
    // Block Manager subsequently shows the nonce that the SDK sent.
    let args = fs::read_to_string(dir.join("args")).unwrap();
    let signed_nonce = args
        .split_once("--nonce\n")
        .unwrap()
        .1
        .lines()
        .next()
        .unwrap();
    link.fake.lock().unwrap().rows.push(row(
        "0001",
        wallet(),
        "tee.wallet.sent",
        "wallet-block",
        1_000,
        json!([
            field("nonce", "u64", json!(signed_nonce)),
            field(
                "to",
                "address",
                json!(format!("{}:{}", dapp(&DEAL), account(&DEAL)))
            ),
            field("value", "u128", json!("0")),
        ]),
    ));
    let update = link.chain.next_events().await.unwrap();
    assert_eq!(names(&update.events), ["tee.wallet.sent"]);
    assert_eq!(update.events[0].source, wallet());
    assert_eq!(update.events[0].data["nonce"], nonce);
    assert_eq!(result, Err(SendError::unknown()));
}

#[tokio::test]
async fn p19_a_definitive_refusal_is_distinct_from_an_ambiguous_http_error() {
    let link = link(signing_wallet(), |_| {}).await;
    let dir = &link._memory.0;
    fs::write(dir.join("status"), "2").unwrap();
    for (status, http_status, code, message, expected) in [
        (
            "refused",
            400,
            "INVALID_MESSAGE",
            "cannot pay the external: InsufficientBalance",
            "cannot pay the external: InsufficientBalance",
        ),
        (
            "failed",
            200,
            "MESSAGE_REJECTED",
            "AccountKeyNotAllowed",
            "AccountKeyNotAllowed",
        ),
        ("refused", 502, "HTTP 502", "bad gateway", ""),
        ("failed", 404, "HTTP 404", "unknown message", ""),
    ] {
        let reply = json!({"outcome": {"status": status, "http_status": http_status,
            "error": {"code": code, "message": message}}});
        fs::write(dir.join("reply"), reply.to_string()).unwrap();
        assert_eq!(
            link.chain
                .wallet_send(seed_hex().as_bytes(), 1_000_123, close_call())
                .await,
            Err(match expected {
                "" => SendError::unknown(),
                text => SendError::Refused(text.into()),
            })
        );
    }
}

/// Native deploys use the SDK network client. Read the actual signed message at its node.
fn deployed_body(request: &str) -> Vec<u8> {
    use base64::Engine as _;
    let rows: Value = serde_json::from_str(request).unwrap();
    let raw = rows[0]["body"].as_str().unwrap();
    let message = base64::engine::general_purpose::STANDARD
        .decode(raw)
        .unwrap();
    assert_eq!(message[..4], [1, 3, 0, 0]);
    assert_eq!(message[32..40], 1u64.to_le_bytes());
    assert_eq!(message[112..144], wallet_key());
    message[192..message.len() - 64].to_vec()
}

fn queued_deploy(request: &str) -> Value {
    use avm_message_codec::{message_hash, parse_message_view};
    use base64::Engine as _;
    let rows: Value = serde_json::from_str(request).unwrap();
    let raw = rows[0]["body"].as_str().unwrap();
    let message = base64::engine::general_purpose::STANDARD
        .decode(raw)
        .unwrap();
    let config = avm_config::network_execution_config([0; 32]);
    let hash = message_hash(&parse_message_view(&message, &config).unwrap());
    json!({"result":{"message_hash":hex::encode(hash),"status":"queued"},"error":null})
}

/// P19: two refused deployments carry the same body. The final status decides a queued deploy.
#[tokio::test]
async fn a_repeated_order_deploy_keeps_its_body_and_fixes_no_envelope() {
    use client_node::{node, refused, Answer};
    let (url, served) = node(vec![
        refused("MESSAGE_REJECTED"),
        refused("MESSAGE_REJECTED"),
        Answer::Of(queued_deploy),
        Answer::Json(200, json!({"result":{"status":"consumed"},"error":null})),
        Answer::Of(queued_deploy),
        refused("MESSAGE_REJECTED"),
    ]);
    let link = link(signing_wallet(), |settings| {
        settings.nodes = vec![url.clone()]
    })
    .await;
    let dir = &link._memory.0;
    let artifacts = BookArtifacts {
        wasm: dir.join("order.wasm"),
        acab: dir.join("order.acab"),
        descriptor: dir.join("order.descriptor"),
    };
    fs::write(&artifacts.wasm, b"order").unwrap();
    fs::write(&artifacts.descriptor, b"descriptor").unwrap();
    let key = seed_hex();
    let deploy = || {
        link.chain.deploy_order(
            key.as_bytes(),
            &artifacts,
            &[0x97; 32],
            b"sandbox.order",
            b"{}",
        )
    };
    let refusal = Err(SendError::Refused("the node's text".into()));
    assert_eq!(deploy().await, refusal);
    assert_eq!(deploy().await, refusal);
    assert_eq!(deploy().await, Ok(()));
    assert_eq!(deploy().await, refusal);
    let requests = served.join().unwrap();
    let body = deployed_body(&requests[0].1);
    assert_eq!(body, deployed_body(&requests[1].1));
    assert_eq!(body[40..72], [0x97; 32]);
    assert!(body.ends_with(b"sandbox.order{}"));
}

/// GOSH Sandbox §2: the customer deploys its order with the key of the order, which is not the key of
/// the Wallet that pays.
#[tokio::test]
async fn an_order_is_deployed_with_its_own_key() {
    use base64::Engine as _;
    use client_node::{node, Answer};
    let (url, served) = node(vec![
        Answer::Of(queued_deploy),
        Answer::Json(200, json!({"result":{"status":"consumed"},"error":null})),
    ]);
    let link = link(signing_wallet(), |settings| {
        settings.nodes = vec![url.clone()]
    })
    .await;
    let dir = &link._memory.0;
    let artifacts = BookArtifacts {
        wasm: dir.join("order.wasm"),
        acab: dir.join("order.acab"),
        descriptor: dir.join("order.descriptor"),
    };
    fs::write(&artifacts.wasm, b"order").unwrap();
    fs::write(&artifacts.descriptor, b"descriptor").unwrap();
    let key = hex::encode([0x42; 32]);
    let sent = link.chain.deploy_order(
        key.as_bytes(),
        &artifacts,
        &[0x97; 32],
        b"sandbox.order",
        b"{}",
    );
    assert_eq!(sent.await, Ok(()));
    let request: Value = serde_json::from_str(&served.join().unwrap()[0].1).unwrap();
    let message = request[0]["body"].as_str().unwrap();
    let engine = base64::engine::general_purpose::STANDARD;
    let message = engine.decode(message).unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]).verifying_key();
    assert_eq!(message[112..144], signer.to_bytes());
}

/// G8: the seller program keeps the balance of the Boosts account and of the Sandbox service of its
/// wallet. A failed read of a balance is not an account without one.
#[tokio::test]
async fn g8_the_accounts_of_the_seller_wallet_are_its_boosts_and_its_service() {
    use sandbox_records::{sbc3, NetworkRelease};
    let release = NetworkRelease {
        network: GOSH,
        market_package_vector: [0x88; sbc3::VECTOR_LEN].into(),
        service_package: [3; 32],
        order_package: [4; 32],
        order_selected_code_id: [5; 32],
        order_code_hash: [6; 32],
        order_descriptor_hash: [7; 32],
    };
    let service = sandbox::service_address(&release, &wallet_id()).unwrap();
    let shared = tee_market_api::k1::shared_from_init(&GOSH, PACKAGES.as_ref()).unwrap();
    let boosts = tee_market_api::k1::boosts(&shared, &tee_market_api::Address(wallet())).0;
    let mut link = link(signing_wallet(), |_| {}).await;
    let owned = |link: &Link| link.chain.owned_accounts(&wallet(), &wallet_id());
    assert_eq!(owned(&link), [boosts]);
    link.chain = link.chain.with_service(Some(release));
    assert_eq!(owned(&link), [boosts, service]);
    assert_eq!(link.chain.active_balance(service).await, Ok(None));
    link.fake.lock().unwrap().unavailable_state = Some(account(&service));
    assert!(link.chain.active_balance(service).await.is_err());
}

/// The seller's service of a release, whose Wallet can pay its deployment.
struct ServiceDeploy {
    link: Link,
    artifacts: BookArtifacts,
    release: sandbox_records::NetworkRelease,
    address: [u8; 64],
}

impl ServiceDeploy {
    const FUNDING: u128 = 20 * tee_market_api::FEE_UNIT;

    async fn new() -> Self {
        use sandbox_records::{sbc3, NetworkRelease};
        let mut link = link(signing_wallet(), |settings| {
            settings.block_production_ms = 20;
        })
        .await;
        let dir = &link._memory.0;
        let artifacts = BookArtifacts {
            wasm: dir.join("service.wasm"),
            acab: "/release/service.acab".into(),
            descriptor: dir.join("service.descriptor"),
        };
        fs::write(&artifacts.wasm, b"service").unwrap();
        fs::write(&artifacts.descriptor, b"descriptor").unwrap();
        let release = NetworkRelease {
            network: GOSH,
            market_package_vector: [0x88; sbc3::VECTOR_LEN].into(),
            service_package: [0x97; 32],
            order_package: [4; 32],
            order_selected_code_id: [5; 32],
            order_code_hash: [6; 32],
            order_descriptor_hash: [7; 32],
        };
        link.chain = link.chain.with_service(Some(release));
        link.fake.lock().unwrap().accounts.insert(
            account(&wallet()),
            funded_state(wallet(), 1 << 100, &wallet_state(0)),
        );
        let address = sandbox::service_address(&release, &wallet_id()).unwrap();
        Self {
            link,
            artifacts,
            release,
            address,
        }
    }

    async fn deploy(&self, funding: u128) -> Result<[u8; 64], SendError> {
        let (chain, key) = (&self.link.chain, seed_hex());
        chain
            .deploy_service(key.as_bytes(), &self.artifacts, &self.release, funding)
            .await
    }

    /// The account at the address of the service, as the Block Manager then shows it.
    fn shows(&self, boc: String) {
        let mut fake = self.link.fake.lock().unwrap();
        fake.accounts.insert(account(&self.address), boc);
    }

    /// The arguments of the next `wallet.send` and its ingress nonce.
    async fn sent(&self) -> (Vec<u8>, u64) {
        let args = self.link._memory.0.join("args");
        loop {
            let text = fs::read_to_string(&args).unwrap_or_default();
            let key = text.split_once("\n--key\n").map(|(_, key)| key);
            if key.is_some_and(|key| key.ends_with('\n')) {
                fs::remove_file(&args).unwrap();
                assert!(text.starts_with("network-call\n"), "{text}");
                assert!(text.contains("\nwallet.send\n"), "{text}");
                let after = |name: &str| {
                    let rest = text.split_once(&format!("\n{name}\n")).unwrap().1;
                    rest.lines().next().unwrap().to_owned()
                };
                let body: String = serde_json::from_str(&after("--args-json")).unwrap();
                let body = hex::decode(body.strip_prefix("0x").unwrap()).unwrap();
                return (body, after("--nonce").parse().unwrap());
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// The Wallet's `send` that deploys the service with `value`.
    fn expected(&self, value: u128) -> Vec<u8> {
        use sandbox_records::sbc3;
        let code = tee_market_api::k1::selected_code(
            &self.release.service_package,
            &tee_market_api::blake3::hash(b"service"),
            &tee_market_api::blake3::hash(b"descriptor"),
        );
        let init = sbc3::StableServiceInit {
            network: GOSH,
            vector: self.release.market_package_vector,
            seller_wallet_id: wallet_id(),
            order_package: self.release.order_package,
        };
        let owner = init.seller_wallet().unwrap()[32..].try_into().unwrap();
        let envelope = tee_market_api::k1::deploy_envelope(
            &code,
            &owner,
            sbc3::STABLE_SERVICE_SALT,
            &init.to_bytes(),
        );
        let mut body = self.address.to_vec();
        body.extend(0u64.to_le_bytes()); // The method of a deployment.
        body.extend(u32::from(value > 0).to_le_bytes());
        if value > 0 {
            body.extend(tee_market_api::SHELL_CURRENCY_ID.to_le_bytes());
            body.extend(value.to_le_bytes());
        }
        body.extend(tee_market_api::FUEL.to_le_bytes());
        body.extend((envelope.len() as u32).to_le_bytes());
        body.extend(envelope);
        body
    }
}

/// GOSH Sandbox Interfaces, "Service": the seller's Wallet itself deploys the service into its own
/// DApp, once, with one message that also carries the money. A service that is there needs none.
#[tokio::test]
async fn the_sellers_wallet_deploys_its_service_once() {
    use tee_market_api::{ACCOUNT_START, INIT_FEE};
    const FUNDING: u128 = ServiceDeploy::FUNDING;
    let init = sandbox_records::sbc3::StableServiceInit {
        network: GOSH,
        vector: [0x88; sandbox_records::sbc3::VECTOR_LEN].into(),
        seller_wallet_id: wallet_id(),
        order_package: [4; 32],
    };
    // The money at the address, the FUNDING of the command and what the Wallet adds.
    for (held, funding, value) in [
        (None, FUNDING, FUNDING),
        (None, 1, INIT_FEE + ACCOUNT_START),
        (Some(5), FUNDING, FUNDING - 5),
        (Some(FUNDING + 1), FUNDING, 0),
    ] {
        let service = ServiceDeploy::new().await;
        assert_eq!(service.address[..32], init.seller_wallet().unwrap()[..32]);
        assert_ne!(service.address[..32], service.address[32..]);
        if let Some(held) = held {
            service.shows(uninitialized_payload(service.address, held));
        }
        let chain = async {
            assert_eq!(service.sent().await.0, service.expected(value));
            service.shows(account_payload(service.address, b"service"));
        };
        let (deployed, ()) = tokio::join!(service.deploy(funding), chain);
        assert_eq!(deployed, Ok(service.address));
        assert_eq!(service.deploy(funding).await, Ok(service.address));
        let args = service.link._memory.0.join("args");
        assert!(!args.exists(), "a second deploy sent a message");
    }
}

/// G11: the Wallet's `tee.call.failed` of the deployment ends the command with its status, one of
/// another call does not. After a service that another start of the command deployed it is no
/// failure.
#[tokio::test]
async fn a_refused_deployment_of_the_service_ends_the_command_with_its_status() {
    for there in [false, true] {
        let service = ServiceDeploy::new().await;
        let failed = |order: &str, nonce: u64, status: u64| {
            let to = format!("{}:{}", dapp(&service.address), account(&service.address));
            let number = |name: &str, value: u64| field(name, "u64", json!(value.to_string()));
            let fields = json!([
                number("nonce", nonce),
                number("status", status),
                field("to", "address", json!(to)),
            ]);
            let row = row(order, wallet(), "tee.call.failed", order, 1_000, fields);
            service.link.fake.lock().unwrap().rows.push(row);
        };
        let chain = async {
            let (_, nonce) = service.sent().await;
            failed("01", nonce - 1, 1002);
            tokio::time::sleep(Duration::from_millis(100)).await;
            if there {
                service.shows(account_payload(service.address, b"service"));
            }
            failed("02", nonce, 1001);
        };
        let (deployed, ()) = tokio::join!(service.deploy(ServiceDeploy::FUNDING), chain);
        match there {
            true => assert_eq!(deployed, Ok(service.address)),
            false => assert!(
                matches!(&deployed, Err(SendError::Refused(text)) if text.contains("1001")),
                "{deployed:?}"
            ),
        }
    }
}

/// 3.1, P19: no answer of a Block Manager decides anything, whichever read it is: the command goes
/// on, and the Wallet pays once.
#[tokio::test]
async fn a_block_manager_without_an_answer_ends_no_deployment_of_the_service() {
    for kind in ["errors", "closed", "silent", "502"] {
        for at in 0..12 {
            let service = ServiceDeploy::new().await;
            let mut answers = vec!["answered"; at];
            answers.extend([kind; 3]);
            service.link.fake.lock().unwrap().unanswered = answers;
            let chain = async {
                let (body, _) = service.sent().await;
                assert_eq!(body, service.expected(ServiceDeploy::FUNDING));
                tokio::time::sleep(Duration::from_millis(100)).await;
                service.shows(account_payload(service.address, b"service"));
            };
            let (deployed, ()) = tokio::join!(service.deploy(ServiceDeploy::FUNDING), chain);
            assert_eq!(deployed, Ok(service.address), "{kind} {at}");
            let args = service.link._memory.0.join("args");
            assert!(!args.exists(), "{kind} {at}: the Wallet sent twice");
        }
    }
}

/// W1: a Wallet that cannot pay the deployment says so before it, because its call would send
/// nothing and no event would answer it.
#[tokio::test]
async fn a_wallet_that_cannot_pay_the_service_says_so_before_it() {
    let service = ServiceDeploy::new().await;
    let poor = funded_state(wallet(), ServiceDeploy::FUNDING, &wallet_state(0));
    let accounts = |fake: &mut Fake| fake.accounts.insert(account(&wallet()), poor);
    accounts(&mut service.link.fake.lock().unwrap());
    let deployed = service.deploy(ServiceDeploy::FUNDING).await;
    assert!(
        matches!(&deployed, Err(SendError::Refused(text)) if text.starts_with("the wallet holds")),
        "{deployed:?}"
    );
    assert!(!service.link._memory.0.join("args").exists());
}

/// K1, B5: before the program has the wallet's key the view reads neither the books nor the
/// wallet; from the key on it reads both from their first rows, and its other queries after their
/// last rows.
#[tokio::test]
async fn the_view_follows_the_wallet_and_the_books_from_address_binding() {
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![
            row("01", BOOK, "tee.book.created", "b1", 10, json!([])),
            row("02", PARAMETERS, "tee.params.tuning", "b2", 11, json!([])),
        ],
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let settings = settings(url, root, &memory.0);
    let chain = NetworkChain::new(settings, &[BOOK], &[PARAMETERS]).unwrap();
    chain.waiting_for_effect(true);
    let update = chain.next_events().await.unwrap();
    assert_eq!(names(&update.events), ["tee.params.tuning"]);
    chain.bind_wallet(wallet()).unwrap();
    let update = chain.next_events().await.unwrap();
    assert_eq!(names(&update.events), ["tee.book.created"]);
    let reads = fake.lock().unwrap().event_reads();
    let read = |at: usize| (reads[at]["account"].clone(), reads[at]["after"].clone());
    assert_eq!(reads.len(), 7);
    assert_eq!(read(0), (json!(account(&PARAMETERS)), Value::Null));
    // P3, P17: from the wallet's key on, the books of its offers and deals, by name.
    assert_eq!(reads[1]["name"], json!("tee.offer.stored"));
    assert_eq!(reads[2]["name"], json!("tee.stream.deployed"));
    // Then the accounts, together, with the tuning values for the first read of the book.
    let mut together: Vec<_> = (3..7).map(read).collect();
    together.sort_by_key(|(account, _)| account.to_string());
    let mut accounts = [
        (json!(account(&BOOK)), Value::Null),
        (json!(account(&PARAMETERS)), json!("02")),
        (
            json!(account(&k1::parameters(&PACKAGES, &GOSH))),
            Value::Null,
        ),
        (json!(account(&wallet())), Value::Null),
    ];
    accounts.sort_by_key(|(account, _)| account.to_string());
    assert_eq!(together, accounts);
}

/// P7, B5: a book that a `config` selects later is followed like the books at the start: from
/// its first row, from the wallet's key on, and once.
#[tokio::test]
async fn the_view_follows_a_book_that_a_config_selects_from_its_first_row() {
    const LATER: [u8; 64] = [0x5b; 64];
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![
            row("01", BOOK, "tee.book.created", "b1", 10, json!([])),
            row("02", LATER, "tee.book.created", "b2", 11, json!([])),
        ],
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let settings = settings(url, root, &memory.0);
    let chain = NetworkChain::new(settings, &[], &[PARAMETERS]).unwrap();
    chain.waiting_for_effect(true);
    chain.follow_book(BOOK);
    assert!(chain.next_events().await.unwrap().events.is_empty());
    chain.bind_wallet(wallet()).unwrap();
    chain.follow_book(BOOK);
    chain.follow_book(LATER);
    chain.follow_book(LATER);
    let update = chain.next_events().await.unwrap();
    assert_eq!(
        names(&update.events),
        ["tee.book.created", "tee.book.created"]
    );
    let reads = fake.lock().unwrap().event_reads();
    let book_reads = |book: &[u8; 64]| {
        reads
            .iter()
            .filter(|r| r["account"] == json!(account(book)))
            .map(|r| r["after"].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(book_reads(&BOOK), [Value::Null]);
    assert_eq!(book_reads(&LATER), [Value::Null]);
}

/// P3, P17: from the wallet's key on, the view also follows, from its first row and once, the
/// emitter of each `tee.offer.stored` of the wallet and of each `tee.stream.deployed` of a deal
/// that it sells, which one query of each name over every emitter shows.
#[tokio::test]
async fn the_view_follows_the_books_of_the_wallets_offers_and_deals() {
    const REMOVED: [u8; 64] = [0x5c; 64];
    const FOREIGN: [u8; 64] = [0x5d; 64];
    let stored = |seller: [u8; 64]| {
        let seller = format!("{}:{}", dapp(&seller), account(&seller));
        json!([field("seller_wallet", "address", json!(seller))])
    };
    let fake = Fake {
        rows: vec![
            row("01", REMOVED, "tee.book.created", "b1", 10, json!([])),
            row(
                "02",
                REMOVED,
                "tee.offer.stored",
                "b2",
                11,
                stored(wallet()),
            ),
            row(
                "03",
                FOREIGN,
                "tee.offer.stored",
                "b3",
                12,
                stored(OTHER_WALLET),
            ),
            deployed("04", DEAL, wallet(), OTHER_WALLET),
        ],
        ..Fake::default()
    };
    let fake = Arc::new(Mutex::new(fake));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let settings = settings(url, root, &memory.0);
    let chain = NetworkChain::new(settings, &[], &[PARAMETERS]).unwrap();
    chain.waiting_for_effect(true);
    chain.bind_wallet(wallet()).unwrap();
    let update = chain.next_events().await.unwrap();
    assert_eq!(
        names(&update.events),
        [
            "tee.book.created",
            "tee.offer.stored",
            "tee.stream.deployed"
        ]
    );
    assert!(chain.next_events().await.unwrap().events.is_empty());
    let reads = fake.lock().unwrap().event_reads();
    let by_name: Vec<_> = reads
        .iter()
        .filter(|r| r["account"].is_null())
        .map(|r| (r["dapp"].clone(), r["name"].clone(), r["after"].clone()))
        .collect();
    assert_eq!(
        by_name,
        [
            (Value::Null, json!("tee.offer.stored"), Value::Null),
            (Value::Null, json!("tee.stream.deployed"), Value::Null),
        ]
    );
    let book_reads = |book: &[u8; 64]| {
        reads
            .iter()
            .filter(|r| r["account"] == json!(account(book)))
            .map(|r| r["after"].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(book_reads(&REMOVED), [Value::Null, json!("02-2")]);
    assert_eq!(book_reads(&BOOK), [Value::Null, json!("04")]);
    assert!(book_reads(&FOREIGN).is_empty());
}

/// P1, P17: a failed search for the books of the wallet's offers and deals fails the whole read,
/// so no admitted body comes from a view that may miss them; the next read searches again.
#[tokio::test]
async fn a_failed_search_for_the_wallets_books_fails_the_read_and_is_made_again() {
    const REMOVED: [u8; 64] = [0x5c; 64];
    let seller = format!("{}:{}", dapp(&wallet()), account(&wallet()));
    let stored = json!([field("seller_wallet", "address", json!(seller))]);
    let fake = Fake {
        rows: vec![
            row("01", REMOVED, "tee.book.created", "b1", 10, json!([])),
            row("02", REMOVED, "tee.offer.stored", "b2", 11, stored),
        ],
        fail_name: Some("tee.stream.deployed"),
        ..Fake::default()
    };
    let fake = Arc::new(Mutex::new(fake));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let settings = settings(url, root, &memory.0);
    let chain = NetworkChain::new(settings, &[], &[PARAMETERS]).unwrap();
    chain.waiting_for_effect(true);
    chain.bind_wallet(wallet()).unwrap();
    assert!(chain.next_events().await.is_err());
    fake.lock().unwrap().fail_name = None;
    let update = chain.next_events().await.unwrap();
    assert_eq!(
        names(&update.events),
        ["tee.book.created", "tee.offer.stored"]
    );
    let reads = fake.lock().unwrap().event_reads();
    let by_name: Vec<_> = reads
        .iter()
        .filter(|r| r["account"].is_null())
        .map(|r| r["name"].clone())
        .collect();
    assert_eq!(
        by_name,
        [
            json!("tee.offer.stored"),
            json!("tee.stream.deployed"),
            json!("tee.offer.stored"),
            json!("tee.stream.deployed"),
        ]
    );
}

/// P7, K1, K2: a book's deploy is the AVM SDK's external deploy over the book's published code,
/// with the salt of its model, the package ids as its init data and the GOSH DApp as its owner,
/// signed with the seller's key through the node at which the SDK starts; a refused deploy
/// carries the node's text.
#[tokio::test]
async fn a_book_is_deployed_over_its_published_code_with_the_sellers_key() {
    use client_node::{node, refused, Answer};
    let (url, served) = node(vec![
        refused("MESSAGE_REJECTED"),
        Answer::Of(queued_deploy),
        refused("MESSAGE_REJECTED"),
        Answer::Of(queued_deploy),
        refused("INTERNAL"),
    ]);
    let dir = Memory::new();
    let link = link(signing_wallet(), |settings| {
        settings.nodes = vec![url.clone()];
        settings.book.wasm = dir.0.join("book.wasm");
        settings.book.descriptor = dir.0.join("book.descriptor");
        fs::write(&settings.book.wasm, b"book").unwrap();
        fs::write(&settings.book.descriptor, b"descriptor").unwrap();
    })
    .await;
    let key = seed_hex();
    let deploy = || link.chain.deploy_book(key.as_bytes(), "canonical", 0);
    assert_eq!(
        deploy().await,
        Err(SendError::Refused("the node's text".into()))
    );
    assert_eq!(
        deploy().await,
        Err(SendError::Refused("the node's text".into()))
    );
    let error = deploy().await.unwrap_err();
    assert!(
        matches!(error, SendError::Unknown {message_hash:Some(ref hash),node:Some(ref node)} if hash.len()==64 && node==&url)
    );
    let sent = served.join().unwrap();
    let body = deployed_body(&sent[0].1);
    let code = tee_market_api::k1::selected_code(
        &[0x88; 32],
        &tee_market_api::blake3::hash(b"book"),
        &tee_market_api::blake3::hash(b"descriptor"),
    );
    let salt = tee_seller::k1::book_salt("canonical", 0);
    assert_eq!(
        body,
        tee_market_api::k1::deploy_envelope(&code, &GOSH, &salt, PACKAGES.as_ref())
    );
    // P7, G8: after the costs of its deploy the Book has the opening amount of an account.
    assert_eq!(
        link.chain.book_init_funding().await,
        Ok(tee_market_api::ACCOUNT_START + tee_market_api::DEPLOY_COST)
    );
}

/// T §3.5: a `network.json` of the image, with two system minters, which nothing reads.
fn network_json() -> Value {
    let minter = |account: &str, code: &str, currency_id: u32| {
        json!({"dapp_id": account, "account_id": account, "selected_code_id": code,
            "currency_id": currency_id})
    };
    json!({
        "block_managers": ["https://block-manager.invalid"],
        "roots": [hex::encode(b"root")],
        "nodes": ["http://node.invalid:8600"],
        "network_id": null,
        "system_minters": [
            minter(
                "0c645e8bb3606e494feaabc3c5b185afd572c0b60936030477fcc84cf5d2f812",
                "117bed0a830b586bcbe587f7ed0258975f2bb5a430a97c0fe7306189ac5829df",
                1,
            ),
            minter(
                "51f87c509122d9596d67f96e05f84bfdeb506ffa7cd70426a2d9109be3409896",
                "b622006f9a5c603b49fb08335cc543d3a4dea1eb4edd4e84cc704a6a804c8bb8",
                2,
            ),
            minter(
                "863252081c38419430f4b7d2121517f31371f448ff884b2d12d0338513b6a01a",
                "dc34771d0753d1e61bde9ec805bf92e26444e0d5841933632a041770df6cff69",
                1,
            ),
            minter(
                "863252081c38419430f4b7d2121517f31371f448ff884b2d12d0338513b6a01a",
                "dc34771d0753d1e61bde9ec805bf92e26444e0d5841933632a041770df6cff69",
                2,
            ),
            minter(
                "863252081c38419430f4b7d2121517f31371f448ff884b2d12d0338513b6a01a",
                "dc34771d0753d1e61bde9ec805bf92e26444e0d5841933632a041770df6cff69",
                3,
            ),
            minter(
                "f722f0ad15ae9cca1e32dd9bb34cd0b89617d3554d0813d6651c8321169ffdd7",
                "a0d6e3d23ae6ac584873a54789a901226bbd9d67f2cdebbe555acdebf239b2e1",
                1,
            ),
            minter(
                "f722f0ad15ae9cca1e32dd9bb34cd0b89617d3554d0813d6651c8321169ffdd7",
                "a0d6e3d23ae6ac584873a54789a901226bbd9d67f2cdebbe555acdebf239b2e1",
                2,
            ),
            minter(
                "f722f0ad15ae9cca1e32dd9bb34cd0b89617d3554d0813d6651c8321169ffdd7",
                "a0d6e3d23ae6ac584873a54789a901226bbd9d67f2cdebbe555acdebf239b2e1",
                3,
            ),
        ],
        "time_to_produce_block_millis": 330,
        "gosh": "77".repeat(32),
        "packages": "88".repeat(352),
        "platform": "snp",
        "fees": {"rent_per_day": "1", "payout": "2", "work": "3", "deploy": "4"},
        "storage_attachment": "700000007",
        "storage_interval_s": 500_000,
    })
}

/// T §3.5, §15: the network inputs of the image name its files and the program's key directory,
/// and K1 gives the contracts that the view follows; a file with another field, an unknown
/// platform or a malformed value is refused.
#[test]
fn the_network_inputs_of_the_image() {
    for invalid in [json!([]), json!("https://old"), json!([""])] {
        let mut bad = network_json();
        bad["nodes"] = invalid;
        assert!(Start::read(
            bad.to_string().as_bytes(),
            Path::new("/image"),
            Path::new("/keys")
        )
        .is_err());
    }
    let (image, keys) = (Path::new("/image"), Path::new("/keys"));
    let json = network_json().to_string();
    let start = Start::read(json.as_bytes(), image, keys).unwrap();
    let settings = &start.settings;
    assert_eq!(settings.block_managers, ["https://block-manager.invalid"]);
    assert_eq!(settings.roots, [b"root".to_vec()]);
    assert_eq!(settings.block_production_ms, 330);
    assert_eq!(settings.nodes, ["http://node.invalid:8600"]);
    assert_eq!(settings.sdk, image.join("avm-local-stand"));
    assert_eq!(settings.wasmtime_profile, image.join("wasmtime-profile"));
    assert_eq!(settings.network_id, None);
    assert_eq!(settings.wallet_acab, image.join("wallet.acab"));
    assert_eq!(settings.key_dir, keys);
    assert_eq!((settings.gosh, settings.packages), (GOSH, PACKAGES));
    assert_eq!(settings.book.wasm, image.join("book.wasm"));
    assert_eq!(settings.book.acab, image.join("book.acab"));
    assert_eq!(settings.book.descriptor, image.join("book.descriptor"));
    assert_eq!(start.platform, "snp");
    let fees = start.fees;
    assert_eq!(
        [fees.rent_per_day, fees.payout, fees.work, fees.deploy],
        [1, 2, 3, 4]
    );
    let storage = start.storage;
    assert_eq!(
        (storage.attachment, storage.interval_s),
        (700_000_007, 500_000)
    );
    let (books, contracts) = start.contracts(&["canonical".into()]);
    assert_eq!(books.len(), 1);
    assert_eq!(
        books["canonical"],
        k1::book(&PACKAGES, &GOSH, "canonical", 0)
    );
    assert_eq!(
        contracts,
        [
            k1::parameters(&PACKAGES, &GOSH),
            k1::verifier(&PACKAGES, &GOSH, "snp").unwrap(),
            k1::code_store(&PACKAGES, &GOSH),
        ]
    );
    let mut ids = [0x99; 352];
    ids[..320].copy_from_slice(&PACKAGES.as_ref()[..320]);
    let mut with_catalog = network_json();
    with_catalog["packages"] = json!(hex::encode(ids));
    let start = Start::read(with_catalog.to_string().as_bytes(), image, keys).unwrap();
    assert_eq!(start.settings.packages, k1::PackageIds::fresh(ids));
    assert_ne!(
        start.contracts(&["canonical".into()]).0["canonical"],
        books["canonical"]
    );
    let mut configured = ids.to_vec();
    configured.extend_from_slice(b"ROOT");
    configured.extend_from_slice(&[31; 32]);
    with_catalog["packages"] = json!(hex::encode(&configured));
    let retained = Start::read(with_catalog.to_string().as_bytes(), image, keys).unwrap();
    assert_eq!(retained.settings.packages.as_ref(), configured.as_slice());
    assert_ne!(
        retained.contracts(&["canonical".into()]).0["canonical"],
        start.contracts(&["canonical".into()]).0["canonical"]
    );
    configured[352..356].copy_from_slice(b"root");
    for malformed in [&configured[..], &ids[..320], &ids[..351]] {
        with_catalog["packages"] = json!(hex::encode(malformed));
        assert!(Start::read(with_catalog.to_string().as_bytes(), image, keys).is_err());
    }
    ids[320..].fill(0);
    for (name, value) in [
        ("extra", json!(1)),
        ("platform", json!("nitro")),
        ("gosh", json!("77")),
        ("network_id", json!("22")),
        ("time_to_produce_block_millis", json!(0)),
        ("roots", json!(["not hex"])),
        ("packages", json!(hex::encode(ids))),
    ] {
        let mut json = network_json();
        json[name] = value;
        let json = json.to_string();
        assert!(Start::read(json.as_bytes(), image, keys).is_err(), "{name}");
    }
    // S8.4: the storage funding is configured and has no default.
    for (name, value) in [
        ("storage_attachment", json!("0")),
        ("storage_attachment", json!("-1")),
        ("storage_attachment", json!("1.5")),
        ("storage_attachment", json!(1)),
        ("storage_interval_s", json!(0)),
        ("storage_interval_s", json!(-1)),
        ("storage_interval_s", json!("864000")),
    ] {
        let mut json = network_json();
        json[name] = value.clone();
        let json = json.to_string();
        assert!(
            Start::read(json.as_bytes(), image, keys).is_err(),
            "{name} {value}"
        );
    }
    for name in ["storage_attachment", "storage_interval_s"] {
        let mut json = network_json();
        json.as_object_mut().unwrap().remove(name).unwrap();
        let json = json.to_string();
        assert!(Start::read(json.as_bytes(), image, keys).is_err(), "{name}");
    }
    // P7, G8: no `START_BOOK` and no final-close reserve is a fee of the seller program.
    for name in ["start_book", "final_close"] {
        let mut json = network_json();
        json["fees"][name] = json!("6");
        let json = json.to_string();
        assert!(Start::read(json.as_bytes(), image, keys).is_err(), "{name}");
    }
}

/// T §3.5: a network directory without one of the files that a program of it uses starts nothing, and
/// the reason names the file.
#[test]
fn a_network_directory_without_one_of_its_files_is_refused_by_name() {
    let image = tempfile::tempdir().unwrap();
    let open = || Start::open(image.path(), Path::new("/keys")).map(|start| start.settings);
    let names = [
        "network.json",
        "avm-local-stand",
        "wasmtime-profile",
        "wallet.acab",
        "book.wasm",
        "book.acab",
        "book.descriptor",
    ];
    for name in names {
        fs::write(image.path().join(name), network_json().to_string()).unwrap();
    }
    assert_eq!(open().unwrap().sdk, image.path().join("avm-local-stand"));
    for name in names {
        let (path, aside) = (image.path().join(name), image.path().join("aside"));
        fs::rename(&path, &aside).unwrap();
        assert_eq!(
            open().err(),
            Some(format!(
                "{name} of the network directory: No such file or directory (os error 2)"
            ))
        );
        fs::rename(&aside, &path).unwrap();
    }
}

/// K1, K2: the network directory of the Shellnet page starts a client on any system with nothing
/// else, and it is that of the page's market: its GOSH multisig and its packages.
#[test]
fn the_shellnet_network_directory_names_the_market_of_the_page() {
    let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../shellnet");
    let settings = Start::client(&page.join("network")).unwrap().settings;

    let listed: Value =
        serde_json::from_slice(&fs::read(page.join("contracts.json")).unwrap()).unwrap();
    let entry = |list: &str, name: &str| {
        let mut entries = listed[list].as_array().unwrap().iter();
        entries.find(|entry| entry["name"] == name).unwrap().clone()
    };
    let gosh = hex::encode(settings.gosh);
    let multisig = entry("market", "GOSH multisig");
    assert_eq!(multisig["address"], format!("{gosh}:{gosh}"));
    let packages = [
        "book",
        "boosts",
        "code-store",
        "miner-order",
        "mining_root",
        "parameters",
        "tee-verifier-nitro",
        "tee-verifier-snp",
        "tee-verifier-tdx",
        "wallet",
        "mamaboard-catalog",
    ];
    let id = |name: &&str| {
        entry("contracts", name)["package_id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let mut packages: String = packages.iter().map(id).collect();
    // The vector ends with the account of the mining root, whose code is upgraded in place.
    let root = entry("market", "mining root");
    let (_, account) = root["address"].as_str().unwrap().split_once(':').unwrap();
    packages += &(hex::encode("ROOT") + account);
    assert_eq!(hex::encode(settings.packages.as_ref()), packages);
}

/// 3.1: a directory written when a program still followed the BK set starts it too: its two
/// members are accepted and nothing reads them.
#[test]
fn the_network_inputs_may_still_name_a_bk_set() {
    let read = |json: &Value| {
        let json = json.to_string();
        Start::read(json.as_bytes(), Path::new("/image"), Path::new("/keys"))
    };
    let mut json = network_json();
    assert!(read(&json).is_ok());
    json["bk_set"] = json!([{"signer_index": 0, "pubkey": "ab".repeat(48),
        "owner_address": "cd".repeat(32)}]);
    json["bk_set_height"] = json!(9);
    assert!(read(&json).is_ok());
}

/// T §3.5, §15: an image without `verifier.wasm` has no verifier executable; a `verifier.wasm`
/// that cannot be read fails the start, and is not taken as absent.
#[test]
fn an_unreadable_verifier_wasm_fails_the_start() {
    let json = network_json().to_string();
    let image = tempfile::tempdir().unwrap();
    let keys = Path::new("/keys");
    let start = Start::read(json.as_bytes(), image.path(), keys).unwrap();
    assert!(start.verifier_wasm.is_none());
    let bytes = b"\0asm\x01\0\0\0\x0b\x01\0".to_vec();
    std::fs::write(image.path().join("verifier.wasm"), &bytes).unwrap();
    let start = Start::read(json.as_bytes(), image.path(), keys).unwrap();
    assert_eq!(start.verifier_wasm, Some(bytes));
    std::fs::remove_file(image.path().join("verifier.wasm")).unwrap();
    std::fs::create_dir(image.path().join("verifier.wasm")).unwrap();
    assert!(Start::read(json.as_bytes(), image.path(), keys).is_err());
}

/// 3.1: the events of an account come as they are served, with the cursor after the last one; a row
/// that is no event fails the read.
#[tokio::test]
async fn a_row_that_is_no_event_fails_the_read_of_an_accounts_events() {
    let served = row("01", BOOK, "tee.book.created", "b1", 10, json!([]));
    let fake = Fake {
        rows: vec![served.clone()],
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let read = || link.chain.events(Some(&BOOK), None, None);
    let (events, cursor) = read().await.unwrap();
    assert_eq!(events, [serde_json::from_value::<Event>(served).unwrap()]);
    assert_eq!(cursor.as_deref(), Some("01"));
    link.fake.lock().unwrap().rows[0]["fields"] = Value::Null;
    assert!(read().await.is_err());
}

/// K4, Extensions X12: for the seller and for a buyer the `avm.account.init` of a platform's own
/// verifier contract is its initial selection, whatever other fields its deploy put there.
#[tokio::test]
async fn x12_only_the_init_of_a_verifier_is_its_initial_selection() {
    let platform = |name| k1::verifier(&PACKAGES, &GOSH, name).unwrap();
    let nitro = k1::nitro_verifier(&PACKAGES, &GOSH);
    let own = json!([
        field("package", "data", data(&[0x5e; 32])),
        field("selected_code", "data", data(&[0x5d; 32])),
        field("selected_code_id", "data", data(&[0xef; 32])),
    ]);
    let taken = json!({
        "selected_code_id": hex::encode([0x5d; 32]),
        "package": hex::encode([0x5e; 32]),
    });
    // Not a verifier: the event as it is served.
    let kept = json!({
        "package": hex::encode([0x5e; 32]),
        "selected_code": hex::encode([0x5d; 32]),
        "selected_code_id": hex::encode([0xef; 32]),
    });
    for (case, account, expected) in [
        ("SNP", platform("snp"), &taken),
        ("TDX", platform("tdx"), &taken),
        ("Nitro", nitro, &taken),
        ("a foreign account", OTHER_WALLET, &kept),
    ] {
        let name = daughter_chain::ACCOUNT_INIT;
        let init = row("01", account, name, "b1", 100, own.clone());
        for buyer in [true, false] {
            let fake = Fake {
                rows: vec![init.clone()],
                ..Fake::default()
            };
            let link = link(fake, |_| {}).await;
            link.chain.follow(account);
            let events = viewed(&link, buyer).await;
            assert_eq!(names(&events), [name], "{case}");
            assert_eq!(&events[0].data, expected, "{case}");
        }
    }
}

/// The test against a network, whose settings are the JSON file that `TEE_NETWORK_CHAIN` names:
/// `image`, a directory with the image's `network.json` and the files it names (T §3.5); `keys`,
/// a directory on a memory-only filesystem; and `key`, the path of the key file of a funded
/// wallet of the market (K1). It reads the view of the contracts of the image and of that wallet,
/// sends 1 SHELL from the wallet to itself with `receive` (#19) and reads until the view holds the
/// wallet's `tee.wallet.sent` with that call's nonce (W1).
#[tokio::test]
#[ignore = "off until the Block Manager read is pinned"]
async fn network_reads_the_view_and_sends_through_the_node() {
    let path = std::env::var("TEE_NETWORK_CHAIN").expect("TEE_NETWORK_CHAIN");
    let config: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let text = |name: &str| PathBuf::from(config[name].as_str().unwrap());
    let image = text("image");
    let json = fs::read(image.join("network.json")).unwrap();
    let start = Start::read(&json, &image, &text("keys")).unwrap();
    let (_, contracts) = start.contracts(&[]);
    let (packages, gosh) = (start.settings.packages, start.settings.gosh);
    let chain = NetworkChain::new(start.settings, &[], &contracts).unwrap();
    chain.waiting_for_effect(true);
    let key = zeroize::Zeroizing::new(fs::read(text("key")).unwrap());
    let wallet = k1::wallet(&packages, &gosh, &wallet_id());
    chain.bind_wallet(wallet).unwrap();
    let update = chain.next_events().await.unwrap();
    assert!(update.block_time_ms > 0);
    assert!(update
        .events
        .iter()
        .all(|event| contracts.contains(&event.source) || event.source == wallet));
    let nonce = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let call = WalletCall {
        to: wallet,
        method: "receive".into(),
        body: json!({}),
        value: 1,
    };
    assert_eq!(
        chain.wallet_send(&key, nonce, call).await,
        Err(SendError::unknown())
    );
    loop {
        let update = chain.next_events().await.unwrap();
        if update.events.iter().any(|event| {
            event.source == wallet
                && event.name == "tee.wallet.sent"
                && event.data["nonce"] == json!(nonce)
        }) {
            break;
        }
    }
}

/// GOSH Sandbox §2: a release, Terms and the committed deploy of an authentic order.
mod sandbox_order {
    use super::*;
    use sandbox_records::{
        sbc3::{order_address, order_salt},
        NetworkRelease, OrderInit, Profile, Record, ReferralPolicy, Terms,
    };

    fn payer() -> sandbox_records::LeaseFundingWallet {
        let owner = tee_market_api::Address([0x41; 64]);
        sandbox_records::LeaseFundingWallet {
            owner: owner.0,
            deployment_nonce: [2; 32],
            migrate_boosts: false,
            wallet_id: tee_market_api::wallet_account::multisig_identity(owner, &[2; 32], false),
        }
    }
    pub fn release() -> NetworkRelease {
        NetworkRelease {
            network: [1; 32],
            market_package_vector: [2; sandbox_records::sbc3::VECTOR_LEN].into(),
            service_package: [3; 32],
            order_package: [4; 32],

            order_selected_code_id: [5; 32],
            order_code_hash: [6; 32],
            order_descriptor_hash: [7; 32],
        }
    }

    fn key(seed: u8) -> [u8; 32] {
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
    }

    pub fn terms() -> Terms {
        Terms {
            customer_pubkey: key(1),
            profile: Profile {
                vcpu: 2,
                ram_mib: 4096,
                disk_mib: 20480,
            },
            seconds: 60,
            price_per_second: 5,
            access_key: key(2),
            byop: false,
            seller_wallet: release().seller_wallet(&wallet_id()).unwrap(),
            inference: None,
            referral_policy: ReferralPolicy { covered: false },
        }
    }

    /// The order address and its rows: the deploy and the created event with its parts, whose
    /// `chain_order` is `order`.
    pub fn created(order: &str, nonce: u8) -> ([u8; 64], Vec<Value>) {
        let (address, events) = created_of(&release(), terms(), nonce);
        (address, rows(order, &events))
    }

    /// The rows of an order's Init and created event.
    pub fn rows(order: &str, [init, created, funded, proof]: &[Event; 4]) -> Vec<Value> {
        // Before the created event of the same transaction and after every earlier row.
        let first = format!(
            "{}/{}",
            &order[..order.len() - 1],
            &order[order.len() - 1..]
        );
        [
            rows_of(&first, init),
            rows_of(&format!("{first}1"), created),
            rows_of(order, funded),
            rows_of(&format!("00{order}"), proof),
        ]
        .concat()
    }

    /// The Init and the created event of an order in the market of `release` with the Terms `terms`.
    pub fn created_of(release: &NetworkRelease, terms: Terms, nonce: u8) -> ([u8; 64], [Event; 4]) {
        let init_bytes = sandbox_records::OrderInitV2 {
            funding_wallet: payer(),
            order: OrderInit {
                network: release.network,
                market_package_vector: release.market_package_vector,
                terms: terms.clone(),
            },
        }
        .to_canonical();
        let init_hash = *blake3::hash(&init_bytes).as_bytes();
        let address = order_address(&release.order_package, &key(1), &[nonce; 32], &init_hash);
        let fields = [
            fx::data("init_data_hash", &init_hash),
            fx::data("owner", &key(1)),
            fx::data("package", &release.order_package),
            fx::data("salt", &order_salt(&[nonce; 32])),
            fx::data("selected_code", &release.order_selected_code_id),
        ];
        let init = fx::event(&address, daughter_chain::ACCOUNT_INIT, &fields, nonce);
        let fields = [
            ("rent".into(), "u128", terms.rent().unwrap().to_string()),
            fx::data("terms_sha256", &terms.sha256()),
        ];
        let mut created = fx::event(&address, sandbox::ORDER_CREATED, &fields, nonce);
        created.topics.push(hex::encode(release.order_package));
        fx::numbered(&mut created, "tee.sandbox.order_init", &init_bytes, &[]);
        let descriptor = payer();
        let from = release.seller_wallet(&descriptor.wallet_id).unwrap();
        let funded = fx::event(
            &address,
            sandbox::ORDER_FUNDED,
            &[
                fx::address("payer", &from),
                ("rent".into(), "u128", terms.rent().unwrap().to_string()),
            ],
            nonce,
        );
        let proof = authority(
            from,
            descriptor.owner,
            descriptor.deployment_nonce,
            descriptor.wallet_id,
            key(6),
        );
        (address, [init, created, funded, proof])
    }
    pub fn authority(
        at: [u8; 64],
        owner: [u8; 64],
        nonce: [u8; 32],
        id: [u8; 32],
        key: [u8; 32],
    ) -> Event {
        fx::event(
            &at,
            tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT,
            &[
                fx::data("deployment_nonce", &nonce),
                fx::num("generation", 1),
                fx::num("migrate_boosts", 0),
                fx::data("operational_key", &key),
                fx::address("owner", &owner),
                fx::num("version", 1),
                fx::data("wallet_id", &id),
            ],
            1,
        )
    }
}

#[tokio::test]
async fn seller_reconnect_replays_a_pending_service_configuration_wallet_send() {
    use sandbox_records::{Profile, SandboxConfigure};

    let release = sandbox_order::release();
    let key = wallet_id();
    let config = SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_second: 5,
        slots: 1,
    };
    let call = tee_seller::sandbox::configure_call(&release, &key, &config).unwrap();
    let sent = row(
        "01",
        wallet(),
        "tee.wallet.sent",
        "b1",
        100,
        json!([
            field(
                "to",
                "address",
                json!(format!("{}:{}", dapp(&call.to), account(&call.to)))
            ),
            field("nonce", "u64", json!("100001")),
            field(
                "method",
                "u64",
                json!(method_id("sandbox.configure").to_string())
            ),
            field(
                "body_sha256",
                "data",
                data(&sandbox::configure_sha256(&config))
            ),
        ]),
    );
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![sent],
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let chain = NetworkChain::new(settings(url, root, &memory.0), &[], &[]).unwrap();
    chain.waiting_for_effect(true);
    let key = wallet_id();
    chain.bind_wallet(wallet()).unwrap();
    assert_eq!(chain.wallet_address(&key), Some(wallet()));
    assert_eq!(
        tee_seller::sandbox::service_address(&release, &key).unwrap(),
        call.to
    );
    chain.observe_seller(wallet(), &key, Some(&release));

    let update = chain.next_events().await.unwrap();
    let [pending] = update.events.as_slice() else {
        panic!("one finalized Wallet send");
    };
    let digest = Some(sandbox::configure_sha256(&config));
    assert_eq!(sandbox::configure_sent(&pending.data), digest);

    // The new client uses the same cursors while the Service outcome is still pending.
    chain.observe_seller(wallet(), &key, Some(&release));
    let reconnected = chain.next_events().await.unwrap();
    assert!(fake
        .lock()
        .unwrap()
        .event_reads()
        .iter()
        .any(|vars| { vars["account"] == account(&wallet()) && vars["after"] == "01" }));
    assert_eq!(reconnected.events.len(), 1);
    assert_eq!(reconnected.events[0].id, pending.id);
    assert_eq!(reconnected.events[0].data, pending.data);
}

/// P19: a read returns only new events; a reconnecting client reads a Service configuration send
/// again only while its outcome is unread.
#[tokio::test]
async fn seller_reads_deliver_events_once_and_retain_only_unresolved_sends() {
    use sandbox_records::{Profile, SandboxConfigure};

    let release = sandbox_order::release();
    let key = wallet_id();
    let config = SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_second: 5,
        slots: 1,
    };
    let call = tee_seller::sandbox::configure_call(&release, &key, &config).unwrap();
    let sent = row(
        "01",
        wallet(),
        "tee.wallet.sent",
        "b1",
        100,
        json!([
            field(
                "to",
                "address",
                json!(format!("{}:{}", dapp(&call.to), account(&call.to)))
            ),
            field("nonce", "u64", json!("100001")),
            field(
                "method",
                "u64",
                json!(method_id("sandbox.configure").to_string())
            ),
            field(
                "body_sha256",
                "data",
                data(&sandbox::configure_sha256(&config))
            ),
        ]),
    );
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![sent],
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let chain = NetworkChain::new(settings(url, root, &memory.0), &[], &[]).unwrap();
    chain.waiting_for_effect(true);
    let key = wallet_id();
    chain.bind_wallet(wallet()).unwrap();
    assert_eq!(chain.wallet_address(&key), Some(wallet()));
    assert_eq!(
        tee_seller::sandbox::service_address(&release, &key).unwrap(),
        call.to
    );
    chain.observe_seller(wallet(), &key, Some(&release));

    let first = chain.next_events().await.unwrap();
    assert_eq!(first.events.len(), 1);
    let again = chain.next_events().await.unwrap();
    assert!(
        again.events.is_empty(),
        "a delivered event was returned again"
    );

    let refused = row(
        "02",
        wallet(),
        "tee.call.failed",
        "b1",
        101,
        json!([
            field("nonce", "u64", json!("100001")),
            field("status", "u64", json!("3")),
            field(
                "to",
                "address",
                json!(format!("{}:{}", dapp(&call.to), account(&call.to)))
            ),
        ]),
    );
    fake.lock().unwrap().rows.push(refused);
    let outcome = chain.next_events().await.unwrap();
    let [failed] = outcome.events.as_slice() else {
        panic!("one Wallet refusal");
    };
    assert_eq!(failed.name, "tee.call.failed");
    chain.observe_seller(wallet(), &key, Some(&release));
    let reconnected = chain.next_events().await.unwrap();
    assert!(
        reconnected.events.is_empty(),
        "a resolved send was retained"
    );
}

/// GOSH Sandbox §2 and Acceptance §2 "Discovery and spam": orders are found across DApps by
/// the event name, forged rows are dropped before any further read, and only an order whose own
/// events verify is returned; the cursor resumes after the last row.
#[tokio::test]
async fn sandbox_orders_are_read_across_dapps_and_verified() {
    let (first, first_rows) = sandbox_order::created("01", 9);
    let (forger, mut forged) = sandbox_order::created("02", 10);
    forged
        .iter_mut()
        .find(|row| row["event_name"] == tee_seller::sandbox::ORDER_FUNDED)
        .unwrap()["topics"][0] = json!(hex::encode(first));
    // Another contract that emits the same names.
    let (_, mut foreign) = sandbox_order::created("03", 11);
    let package = foreign[0]["fields"].as_array_mut().unwrap().iter_mut();
    let package = package.filter(|field| field["name"] == "package");
    package.for_each(|field| field["value"] = data(&[0x5f; 32]));
    let (second, second_rows) = sandbox_order::created("04", 12);
    let fake = Fake {
        rows: [first_rows, forged, foreign, second_rows].concat(),
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let release = sandbox_order::release();
    let (orders, cursor) = link.chain.sandbox_orders(&release, None).await.unwrap();
    let found: Vec<[u8; 64]> = orders.iter().map(|order| order.order).collect();
    assert_eq!(found, [first, second]);
    assert_eq!(orders[0].terms, sandbox_order::terms());
    assert_eq!(cursor.as_deref(), Some("04"));
    let reads = link.fake.lock().unwrap().event_reads();
    assert!(reads[0]["dapp"].is_null() && reads[0]["account"].is_null());
    assert_eq!(reads[0]["name"], json!(tee_seller::sandbox::ORDER_FUNDED));
    // The forged row starts no read.
    assert_eq!(reads.len(), 6);
    assert!(reads.iter().all(|read| read["account"] != account(&forger)));
    // Resumed after the cursor: nothing new.
    let (orders, cursor) = link.chain.sandbox_orders(&release, cursor).await.unwrap();
    assert!(orders.is_empty());
    assert_eq!(cursor.as_deref(), Some("04"));
}

/// GOSH Sandbox §§2, 5: the events of one order account after a cursor.
#[tokio::test]
async fn an_orders_events_are_read_after_a_cursor() {
    let (order, mut rows) = sandbox_order::created("01", 9);
    let closed = tee_seller::sandbox::LEASE_CLOSED;
    rows.push(row("02", order, closed, "b2", 200, json!([])));
    let fake = Fake {
        rows,
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let (events, cursor) = link
        .chain
        .events(Some(&order), None, Some("01".into()))
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_name, closed);
    assert_eq!(cursor.as_deref(), Some("02"));
    let reads = link.fake.lock().unwrap().event_reads();
    assert_eq!(reads[0]["account"], json!(account(&order)));
}

/// The measured signer's tool socket as the seller program reaches it (Interfaces §4.1): it
/// records each `POST /v1/sandbox/sign` and answers it, or refuses it with `refuse`.
#[derive(Default)]
struct Signer {
    signed: Mutex<Vec<(Option<String>, Vec<u8>)>>,
    refuse: AtomicBool,
}

/// The miner's tool socket in `dir`: the wallet key as the seller's tool data `wallet` (T §10.4),
/// the key declarations it accepts and the measured signer.
async fn tool_socket(dir: &Path, signer: Arc<Signer>) -> PathBuf {
    use axum::{
        extract::State,
        routing::{get, post, put},
    };
    let router = axum::Router::new()
        .route("/v1/tool/keys/{purpose}", put(|| async { "{}" }))
        .route(
            "/v1/tool/data/wallet",
            get(|| async {
                (
                    [("miner-seq", "1")],
                    [wallet_id().as_slice(), seed_hex().as_bytes()].concat(),
                )
            }),
        )
        .route(
            "/v1/sandbox/sign",
            post(
                |State(s): State<Arc<Signer>>,
                 headers: http::HeaderMap,
                 body: axum::body::Bytes| async move {
                    let kind = headers
                        .get(http::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    s.signed.lock().unwrap().push((kind, body.to_vec()));
                    if s.refuse.load(Ordering::SeqCst) {
                        (
                            http::StatusCode::BAD_REQUEST,
                            r#"{"error":{"code":"invalid"}}"#,
                        )
                    } else {
                        (http::StatusCode::OK, r#"{"signature":"5a"}"#)
                    }
                },
            ),
        )
        .with_state(signer);
    let socket = dir.join("miner.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    socket
}

/// The `--nonce` of the last SDK run in `dir`.
fn sent_nonce(dir: &Path) -> u64 {
    let args = fs::read_to_string(dir.join("args")).unwrap();
    let args: Vec<&str> = args.lines().collect();
    let at = args.iter().position(|a| *a == "--nonce").unwrap();
    args[at + 1].parse().unwrap()
}

/// GOSH Sandbox §§2-5, Interfaces §4.1, P13, P19, W1: the seller program's Sandbox market on the
/// network reads the verified created orders and one order's events from the Block
/// Manager, sends each Sandbox call as a wallet `send` through the AVM SDK in the seller wallet's
/// one nonce order with the outcome the node proves, signs only through the measured parent's
/// tool socket and pauses one block production time between passes.
#[tokio::test]
async fn the_sandbox_market_reads_sends_and_signs_through_the_network() {
    use tee_seller::sandbox::{Outcome, LEASE_CLOSED};
    use tee_seller::sandbox_run::Market;
    let (order, mut rows) = sandbox_order::created("01", 9);
    let mut closed = row("02", order, LEASE_CLOSED, "b2", 200, json!([]));
    closed["topics"] = json!([hex::encode(order)]);
    rows.push(closed);
    let fake = Fake {
        rows,
        accounts: BTreeMap::from([(
            account(&wallet()),
            funded_state(wallet(), 1 << 80, &wallet_state(4)),
        )]),
        ..Fake::default()
    };
    let Link {
        fake,
        chain,
        _memory: memory,
    } = link(fake, |settings| settings.block_production_ms = 40).await;
    let chain = Arc::new(chain.with_wallet(wallet()));
    let nitro = daughter_chain::verifier(&sandbox_order::release(), "nitro").unwrap();
    let (initial, initial_hash) = fx::policy_wasm("nitro:*:*", 0, false);
    let (critical, critical_hash) = fx::policy_wasm("nitro:*:*", 100, true);
    let signer = Arc::new(Signer::default());
    let tools = support::socket_directory();
    let socket = tool_socket(tools.path(), signer.clone()).await;
    let tls = tee_seller::TlsIdentity::generate().unwrap();
    let seller = tee_seller::Seller::new(
        tee_seller::Identities {
            wallet: wallet_id(),
            wallet_address: wallet(),
            miner: [0x12; 32],
            tls_spki_sha256: tls.spki_sha256(),
            parameters: PARAMETERS,
            verifier: [0x99; 64],
            book: support::books(&[(support::MODEL, BOOK)]),
            releases: [0x98; 64],
            platform: "tdx".into(),
        },
        tee_seller::Fees {
            rent_per_day: 36,
            payout: 3,
            invoice_report: 0,
            work: 0,
            deploy: 15,
        },
    )
    .unwrap();
    let runtime = tee_seller::Runtime::new(
        seller,
        socket.clone(),
        chain.clone(),
        tls,
        Arc::new(tee_seller::SystemClock),
    )
    .unwrap();

    let market = tee_seller::network::SandboxMarket {
        chain,
        release: sandbox_order::release(),
        runtime: runtime.clone(),
        signer: tee_seller::network::SandboxMarket::signer(socket).unwrap(),
        nitro_verifier_wasms: vec![initial, critical],
        nitro_selections: Default::default(),
        facts: Default::default(),
    };

    // §2: the verified created orders, from the first row on, and the cursor after the last.
    let (orders, cursor) = market.orders(None).await.unwrap();
    assert_eq!(orders.iter().map(|o| o.order).collect::<Vec<_>>(), [order]);
    assert_eq!(orders[0].terms, sandbox_order::terms());
    assert_eq!(cursor.as_deref(), Some("01"));
    let (orders, cursor) = market.orders(cursor).await.unwrap();
    assert!(orders.is_empty());
    assert_eq!(cursor.as_deref(), Some("01"));
    // §§2, 5: the order's own events, from its first row on.
    let (events, cursor) = market.order_events(&order, None).await.unwrap();
    assert_eq!(
        events
            .iter()
            .map(|e| e.event_name.as_str())
            .collect::<Vec<_>>(),
        [
            daughter_chain::ACCOUNT_INIT,
            tee_seller::sandbox::ORDER_CREATED,
            tee_seller::sandbox::ORDER_FUNDED,
            LEASE_CLOSED
        ]
    );
    assert_eq!(cursor.as_deref(), Some("02"));
    let (events, _) = market.order_events(&order, cursor).await.unwrap();
    assert!(events.is_empty());
    let reads = fake.lock().unwrap().event_reads();
    assert_eq!(reads[0]["name"], json!(tee_seller::sandbox::ORDER_FUNDED));
    assert!(reads[0]["account"].is_null());
    assert_eq!(reads[1]["account"], json!(account(&order)));

    // W1: no wallet key yet, so nothing is sent.
    let dir = &memory.0;
    assert_eq!(market.send(close_call()).await.outcome, Outcome::Refused);
    assert!(!dir.join("args").exists());
    // T §10.4: the wallet key arrives as the seller's tool data.
    let _ = runtime.refresh().await;
    // P19: a message the node consumed is not wallet acceptance; the wallet's event decides.
    assert_eq!(market.send(close_call()).await.outcome, Outcome::Unknown);
    let args = fs::read_to_string(dir.join("args")).unwrap();
    assert!(args.contains("wallet.send"));
    assert!(args.contains(&format!("{}:{}", dapp(&wallet()), account(&wallet()))));
    let first = sent_nonce(dir);
    // P19: a refusal the node proves, then an unknown outcome; each takes the next nonce.
    fs::write(dir.join("status"), "1").unwrap();
    let refused = json!({"outcome": {"status": "refused", "error": {
        "code": "INVALID_MESSAGE", "message": "InsufficientBalance"}}});
    fs::write(dir.join("reply"), refused.to_string()).unwrap();
    assert_eq!(market.send(close_call()).await.outcome, Outcome::Refused);
    let second = sent_nonce(dir);
    assert!(second > first);
    let not_final = json!({"outcome": {"status": "not_final", "error": null,
        "message_hash": "original", "url": "http://accepting-node/v2/avm/messages"}});
    fs::write(dir.join("reply"), not_final.to_string()).unwrap();
    let pending = market.send(close_call()).await;
    assert_eq!(pending.outcome, Outcome::Unknown);
    let nonce = sent_nonce(dir);
    assert!(nonce > second);
    assert_eq!(pending.nonce, Some(nonce));
    assert_eq!(
        pending.status,
        Some(("http://accepting-node".into(), "original".into()))
    );

    // Interfaces §4.1: the exact request to the measured signer; only a success is an answer.
    let request = br#"{"data":{},"destination":"00","kind":"ASSIGNMENT","subject":"0"}"#.to_vec();
    assert_eq!(
        market.sign(request.clone()).await.as_deref(),
        Some(&br#"{"signature":"5a"}"#[..])
    );
    signer.refuse.store(true, Ordering::SeqCst);
    assert_eq!(market.sign(request.clone()).await, None);
    let signed = signer.signed.lock().unwrap().clone();
    let json_kind = Some("application/json".to_owned());
    assert_eq!(
        signed,
        [(json_kind.clone(), request.clone()), (json_kind, request)]
    );

    // P13 and 3.1: the guest clock, and one block production time between passes.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(market.now_s().abs_diff(now) <= 1);
    assert_eq!(market.block_production(), Duration::from_millis(40));

    // M G11: the seller wallet's `tee.call.failed`, read by its name from the wallet.
    let (failed, _) = market.call_failures(&wallet(), None).await.unwrap();
    assert!(failed.is_empty());
    let reads = fake.lock().unwrap().event_reads();
    let read = reads.last().unwrap();
    assert_eq!(read["name"], json!(tee_seller::sandbox::CALL_FAILED));
    assert_eq!(read["account"], json!(account(&wallet())));

    // 3.1: the module route resumes its reads after their last row; of the seller wallet's calls it
    // takes only those to the order contract that it asks for (W1).
    use tee_seller::module_hosting::OrderingChain;
    let events = OrderingChain::events(&market, &order, None).await.unwrap();
    assert_eq!(events.len(), 4);
    assert!(events
        .iter()
        .any(|event| event.event_name == tee_seller::sandbox::ORDER_FUNDED));
    let again = OrderingChain::events(&market, &order, None).await.unwrap();
    assert_eq!(again, events);
    let reads = fake.lock().unwrap().event_reads();
    assert_eq!(reads.last().unwrap()["after"], json!("02"));
    for (at, to, time) in [("41", OTHER_WALLET, 100), ("42", order, 300)] {
        let to = json!([address_field("to", &to)]);
        let sent = row(at, wallet(), "tee.wallet.sent", at, time, to);
        fake.lock().unwrap().rows.push(sent);
    }
    for _ in 0..2 {
        let calls = market.calls(&wallet(), "tee.wallet.sent", &order).await;
        let calls = calls.unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].tx_hash, format!("{:0>64}", "42"));
    }

    // K4, S3: the current Nitro epoch comes from the whole history of each read. A read
    // that omits a selection already read, or that fails, gives no epoch, never the older one.
    let history = [
        fx::account_init(&nitro, &[0x51; 32], &initial_hash),
        fx::code_selected(&nitro, &[0x52; 32], &critical_hash),
    ];
    for (order, event) in ["51", "52"].into_iter().zip(&history) {
        fake.lock().unwrap().rows.extend(rows_of(order, event));
    }
    let running = (account(&nitro), code::running(nitro, &critical_hash));
    fake.lock().unwrap().accounts.extend([running]);
    assert_eq!(market.current_nitro_epoch().await, Some(100));
    let omitted = fake.lock().unwrap().rows.pop().unwrap();
    assert_eq!(market.current_nitro_epoch().await, Some(100));
    fake.lock().unwrap().rows.push(omitted);
    assert_eq!(market.current_nitro_epoch().await, Some(100));
    fake.lock().unwrap().fail_account = Some(account(&nitro));
    assert_eq!(market.current_nitro_epoch().await, None);
}

/// B2, C1, X11.1: a stored offer in a view carries its endpoint, and the protected
/// listing that the same `sell` announced, with its evidence.
#[tokio::test]
async fn a_stored_offer_carries_its_endpoint_and_its_protected_listing() {
    let (book, created) = created_book();
    let provider = || field("provider", "data", data(&[5; 32]));
    let stored = json!([address_field("seller_wallet", &wallet()), provider()]);
    let stored = row("03", book, "tee.offer.stored", "b3", 12, stored);
    let listed = |provider: Value| {
        let fields = json!([provider, field("offer_sha256", "data", data(&[6; 32]))]);
        part(&stored, 2, "tee.offer.protected", fields)
    };
    let evidence = |listed: &Value, at: u32, value: &[u8]| {
        let fields = json!([
            field("data", "data", data(value)),
            field("part", "u64", json!(at.to_string())),
            field("parts", "u64", json!("2")),
        ]);
        let mut row = part(listed, at, "tee.offer.evidence", fields);
        row["seq"] = json!(2 + at);
        row
    };
    let own = listed(provider());
    let foreign = listed(field("provider", "data", data(&[7; 32])));
    for (listing, taken) in [(own, true), (foreign, false)] {
        let parts = [
            evidence(&listing, 2, &[0x0b]),
            evidence(&listing, 1, &[0x0a]),
        ];
        let rows = [
            vec![created.clone(), stored.clone(), listing],
            parts.to_vec(),
        ]
        .concat();
        for buyer in [true, false] {
            let fake = Fake {
                rows: rows.clone(),
                ..Fake::default()
            };
            let link = link(fake, |_| {}).await;
            link.chain.follow_book(book);
            let events = viewed(&link, buyer).await;
            let stored = events.iter().find(|e| e.name == "tee.offer.stored");
            let offer = &stored.unwrap().data;
            assert!(offer["endpoint"].is_string());
            let protected = &offer["protected"];
            assert_eq!(protected.is_object(), taken);
            if taken {
                assert_eq!(protected["evidence"], json!("0a0b"));
                assert_eq!(protected["offer_sha256"], data(&[6; 32]));
            }
        }
    }
}

/// B4, B14, C9: once the Book paid a failed extended deploy back, no account holds its S1. The event
/// itself names the buyer key.
#[tokio::test]
async fn a_buyers_extended_deploy_without_s1_carries_its_linked_order_input() {
    let book = k1::book(&PACKAGES, &GOSH, "extended", 0);
    let model = data(&<sha2::Sha256 as sha2::Digest>::digest(b"extended"));
    let created = json!([
        field("model_hash", "data", model),
        field("model_name", "data", data(b"extended")),
        field("flags", "u64", json!("0")),
    ]);
    let stream = format!("{}:{}", dapp(&book), account(&DEAL));
    let opening = json!([
        field("stream", "address", json!(stream)),
        field("counter", "u64", json!("1")),
        field("mask", "u64", json!("2")),
        field("init_data_hash", "data", data(&[7; 32])),
        field("buyer_pubkey", "data", data(&wallet_key())),
    ]);
    let extended = row("02", book, "tee.stream.extended", "02", 100, opening);
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![
            row("01", book, "tee.book.created", "01", 99, created),
            extended,
        ],
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake).await;
    let memory = Memory::new();
    let chain = NetworkChain::new(settings(url, root, &memory.0), &[], &[PARAMETERS]).unwrap();
    chain.bind_wallet(wallet()).unwrap();
    chain.follow_book(book);
    let events = chain.next_spending_events(&wallet()).await.unwrap().events;
    let read = events.iter().filter(|e| e.name == "tee.stream.extended");
    let read: Vec<_> = read.collect();
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].data["buyer_pubkey"], data(&wallet_key()));
    assert!(read[0].data.get("s1").is_none());
}

fn account_payload(address: [u8; 64], state: &[u8]) -> String {
    use base64::Engine as _;
    let code = [7; 32];
    let mut boc = vec![2, 0, 0, 0];
    boc.extend(address);
    boc.extend([0; 25]); // last transaction, no init balance, owner nonce, no currencies.
    boc.push(1);
    boc.extend(code);
    boc.extend(1u32.to_le_bytes());
    boc.push(1);
    boc.extend(code);
    boc.push(1);
    boc.extend(tee_market_api::blake3::hash(state));
    boc.push(1);
    boc.extend((state.len() as u64).to_le_bytes());
    boc.extend(state);
    base64::engine::general_purpose::STANDARD.encode(boc)
}

/// P19: a plain `receive` that makes a contract active again emits no event: its account state
/// answers, and an account that cannot be read or is not there does not.
#[tokio::test]
async fn p19_the_account_state_shows_whether_a_contract_is_frozen() {
    use base64::Engine as _;
    let base64 = &base64::engine::general_purpose::STANDARD;
    let active = account_payload(BOOK, b"state");
    let mut frozen = base64.decode(&active).unwrap();
    // The state after the optional init code hash, and the frozen account hash.
    let at = 4 + 64 + 25 + 33;
    assert_eq!(frozen[at..at + 4], 1u32.to_le_bytes());
    frozen.splice(at..at + 4, [&2u32.to_le_bytes()[..], &[9; 32]].concat());
    let link = link(
        Fake {
            accounts: BTreeMap::from([(account(&BOOK), base64.encode(frozen))]),
            ..Fake::default()
        },
        |_| {},
    )
    .await;
    let frozen_in = async |account| Some(link.chain.funds(account).await?.rent.frozen);
    assert_eq!(frozen_in(BOOK).await, Some(true));
    assert_eq!(frozen_in(PARAMETERS).await, None);
    let set = |change: &dyn Fn(&mut Fake)| change(&mut link.fake.lock().unwrap());
    set(&|fake| fake.unavailable_state = Some(account(&BOOK)));
    assert_eq!(frozen_in(BOOK).await, None);
    set(&|fake| {
        fake.unavailable_state = None;
        fake.accounts.insert(account(&BOOK), active.clone());
    });
    assert_eq!(frozen_in(BOOK).await, Some(false));
}

fn empty_book_state() -> Vec<u8> {
    use tee_market_api::{book, codec::Fixed as _, BookBoosts, BookInit, Shared};
    let head = book::Header {
        init: BookInit {
            shared: Shared::read(&[0; Shared::LEN]),
            model_hash: <sha2::Sha256 as sha2::Digest>::digest(b"model").into(),
            model_name: tee_market_api::ModelName::new(b"model").unwrap(),
            flags: 0,
        },
        order_counter: 7,
        fund_next: 0,
        market: None,
        boosts: BookBoosts::default(),
        deploying: 0,
        offers: 0,
        seller_root: book::NONE,
        expiry_root: book::NONE,
        liabilities: 4_471_008_672,
        failed: 0,
        retained_count: 0,
        group_count: 0,
    };
    [vec![tee_market_api::ROLE_BOOK], head.encode()].concat()
}

/// P7, B2: a Book's account state shows the offers' money that it holds; any other account's shows
/// none.
#[tokio::test]
async fn p7_the_account_state_shows_the_offers_money_of_a_book() {
    let state = empty_book_state();
    let accounts = [
        (account(&BOOK), account_payload(BOOK, &state)),
        (account(&PARAMETERS), account_payload(PARAMETERS, b"state")),
    ];
    let fake = Fake {
        accounts: accounts.into(),
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    for (account, held) in [(BOOK, 4_471_008_672), (PARAMETERS, 0)] {
        assert_eq!(link.chain.funds(account).await.unwrap().held, held);
    }
}

/// GOSH Sandbox A39, X9: the money of an order is read only from its own initialized account. A
/// package that was only published leaves no account, a deploy whose Init failed leaves SHELL at an
/// address without code, and a native account is none of the AVM: none of them has money for an
/// order. A frozen account shows that it is one, with the rent that it owes.
#[tokio::test]
async fn an_order_has_money_only_in_its_own_initialized_account() {
    use base64::Engine as _;
    let base64 = &base64::engine::general_purpose::STANDARD;
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../tests/sandbox/account-readback-vectors.json"
    ))
    .unwrap();
    let vector = |name: &str| {
        let mut all = vectors["vectors"].as_array().unwrap().iter();
        let found = all.find(|vector| vector["name"] == name).unwrap();
        base64.encode(hex::decode(found["payload"].as_str().unwrap()).unwrap())
    };
    let mut order = [0x61; 64];
    order[32..].copy_from_slice(&hex::decode(vectors["account_id"].as_str().unwrap()).unwrap());
    let link = link(Fake::default(), |_| {}).await;
    let read = async |payload: Option<String>| {
        let accounts = payload.map(|payload| (account(&order), payload));
        link.fake.lock().unwrap().accounts = accounts.into_iter().collect();
        link.chain.contract_funds(&order).await
    };
    assert_eq!(read(None).await, Ok(None), "only published");
    assert_eq!(read(Some(vector("native account"))).await, Ok(None));
    let failed = uninitialized_payload(order, 1_000_000_000_000);
    assert_eq!(read(Some(failed)).await, Ok(None), "a failed Init");
    let (_, rent) = read(Some(vector("active"))).await.unwrap().unwrap();
    assert!(!rent.frozen);
    let (_, rent) = read(Some(vector("frozen with its code hash")))
        .await
        .unwrap()
        .unwrap();
    assert!(rent.frozen);
    // The account of another address is an error and not an empty one.
    let other = funded_payload([0x62; 64], 1_000_000_000_000);
    assert!(read(Some(other)).await.is_err());
}

/// A funded address without code.
fn uninitialized_payload(address: [u8; 64], shell: u128) -> String {
    use base64::Engine as _;
    let mut boc = vec![2, 0, 0, 0];
    boc.extend(address);
    boc.extend([0; 17]); // last transaction, no init balance, owner nonce.
    boc.extend(1u64.to_le_bytes());
    boc.extend(tee_market_api::SHELL_CURRENCY_ID.to_le_bytes());
    boc.extend(shell.to_le_bytes());
    boc.push(0);
    boc.extend(0u32.to_le_bytes());
    boc.push(0);
    boc.push(1);
    boc.extend(tee_market_api::blake3::hash(b""));
    boc.push(1);
    boc.extend(0u64.to_le_bytes());
    base64::engine::general_purpose::STANDARD.encode(boc)
}

#[tokio::test]
async fn buyer_discovery_follows_books_of_bought_compact_and_extended_deals() {
    use tee_market_api::{
        codec::Fixed, Address, BookInit, BookState, Decode, Encode, Protected, Seller, Shared,
        StreamTerms,
    };
    let compact_book = k1::book(&PACKAGES, &GOSH, "compact", 0);
    let other_book = k1::book(&PACKAGES, &GOSH, "extended", 0);
    let compact = [compact_book[..32].as_ref(), DEAL[32..].as_ref()]
        .concat()
        .try_into()
        .unwrap();
    let s1 = StreamTerms {
        flags: 0,
        model_hash: <sha2::Sha256 as sha2::Digest>::digest(b"extended").into(),
        model_name: tee_market_api::ModelName::new(b"extended").unwrap(),
        buyer_wallet: Address(wallet()),
        buyer_pubkey: [8; 32],
        buyer_box_pubkey: [9; 32],
        seller: Seller {
            wallet: Address(OTHER_WALLET),
            miner_pubkey: [10; 32],
            tls_spki_sha256: [11; 32],
            rates: one_row([100, 10, 100], 4096),
            provider: b"https://bench.example/v1".to_vec(),
        },
        commission_bp: 50,
        deal_money: 80_000_000,
        handover_backing: 6_000_000,
        protected: Some(Protected {
            tee_profile_sha256: [12; 32],
            offer_evidence_sha256: [13; 32],
        }),
        covered: None,
    };
    let stream = tee_market_api::k1::stream(&Address(other_book), &[14; 32], 1, &s1).0;
    let init = tee_market_api::k1::stream_init(&s1);
    let retained =
        tee_market_api::book::stream_init_records(stream[32..].try_into().unwrap(), 1, &init);
    let state = BookState {
        init: BookInit {
            model_name: s1.model_name,
            model_hash: s1.model_hash,
            shared: Shared::from_bytes(&[0; Shared::LEN]).unwrap(),
            flags: 0,
        },
        offers: Vec::new(),
        order_counter: 1,
        fund_next: 0,
        market: None,
        boosts: Default::default(),
        deploying: 0,
        failed: Default::default(),
        retained,
    };
    let state = [vec![tee_market_api::ROLE_BOOK], state.to_bytes()].concat();
    let created = |order: &str, book: [u8; 64], model: &[u8]| {
        row(
            order,
            book,
            "tee.book.created",
            order,
            99,
            json!([
                field(
                    "model_hash",
                    "data",
                    data(&<sha2::Sha256 as sha2::Digest>::digest(model))
                ),
                field("model_name", "data", data(model)),
                field("flags", "u64", json!("0")),
            ]),
        )
    };
    let fake = Arc::new(Mutex::new(Fake {
        accounts: BTreeMap::from([(account(&other_book), account_payload(other_book, &state))]),
        rows: vec![
            created("01", compact_book, b"compact"),
            row(
                "02",
                compact_book,
                "tee.stream.deployed",
                "02",
                100,
                terms(compact, OTHER_WALLET, wallet()),
            ),
            row("03", compact, "tee.stream.closing", "b2", 101, json!([])),
            created("04", other_book, b"extended"),
            row(
                "05",
                other_book,
                "tee.stream.extended",
                "05",
                102,
                json!([
                    field(
                        "stream",
                        "address",
                        json!(format!("{}:{}", dapp(&stream), account(&stream)))
                    ),
                    field("counter", "u64", json!("1")),
                    field("mask", "u64", json!("1")),
                    field(
                        "init_data_hash",
                        "data",
                        data(&tee_market_api::blake3::hash(&init))
                    ),
                ]),
            ),
            row("06", stream, "tee.stream.closing", "b4", 103, json!([])),
        ],
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let settings = settings(url, root, &memory.0);
    let chain = NetworkChain::new(settings, &[], &[PARAMETERS]).unwrap();
    chain.waiting_for_effect(true);
    chain.bind_wallet(wallet()).unwrap();
    // C6: the search for its deals follows the buyer's first view.
    chain.next_spending_events(&wallet()).await.unwrap();
    let update = chain.next_spending_events(&wallet()).await.unwrap();
    let reads = fake.lock().unwrap().event_reads();
    for (book, stream) in [(compact_book, compact), (other_book, stream)] {
        assert!(reads.iter().any(|vars| vars["account"] == account(&book)));
        assert!(update
            .events
            .iter()
            .any(|e| e.source == stream && e.name == "tee.stream.closing"));
    }
    assert!(update
        .events
        .iter()
        .any(|e| e.source == other_book && e.data["s1"] == hex::encode(&init)));
}

#[tokio::test]
async fn buyer_discovery_revisits_the_extended_deal_when_s1_appears() {
    use tee_market_api::{
        codec::Fixed, Address, BookInit, BookState, Decode, Encode, Protected, Seller, Shared,
        StreamTerms,
    };
    let compact_book = k1::book(&PACKAGES, &GOSH, "compact", 0);
    let other_book = k1::book(&PACKAGES, &GOSH, "extended", 0);
    let compact = [compact_book[..32].as_ref(), DEAL[32..].as_ref()]
        .concat()
        .try_into()
        .unwrap();
    let s1 = StreamTerms {
        flags: 0,
        model_hash: <sha2::Sha256 as sha2::Digest>::digest(b"extended").into(),
        model_name: tee_market_api::ModelName::new(b"extended").unwrap(),
        buyer_wallet: Address(wallet()),
        buyer_pubkey: [8; 32],
        buyer_box_pubkey: [9; 32],
        seller: Seller {
            wallet: Address(OTHER_WALLET),
            miner_pubkey: [10; 32],
            tls_spki_sha256: [11; 32],
            rates: one_row([100, 10, 100], 4096),
            provider: b"https://bench.example/v1".to_vec(),
        },
        commission_bp: 50,
        deal_money: 80_000_000,
        handover_backing: 6_000_000,
        protected: Some(Protected {
            tee_profile_sha256: [12; 32],
            offer_evidence_sha256: [13; 32],
        }),
        covered: None,
    };
    let stream = tee_market_api::k1::stream(&Address(other_book), &[14; 32], 1, &s1).0;
    let init = tee_market_api::k1::stream_init(&s1);
    let retained =
        tee_market_api::book::stream_init_records(stream[32..].try_into().unwrap(), 1, &init);
    let state = BookState {
        init: BookInit {
            model_name: s1.model_name,
            model_hash: s1.model_hash,
            shared: Shared::from_bytes(&[0; Shared::LEN]).unwrap(),
            flags: 0,
        },
        offers: Vec::new(),
        order_counter: 1,
        fund_next: 0,
        market: None,
        boosts: Default::default(),
        deploying: 0,
        failed: Default::default(),
        retained,
    };
    let mut empty = state.clone();
    empty.retained.clear();
    let empty = [vec![tee_market_api::ROLE_BOOK], empty.to_bytes()].concat();
    let state = [vec![tee_market_api::ROLE_BOOK], state.to_bytes()].concat();
    let created = |order: &str, book: [u8; 64], model: &[u8]| {
        row(
            order,
            book,
            "tee.book.created",
            order,
            99,
            json!([
                field(
                    "model_hash",
                    "data",
                    data(&<sha2::Sha256 as sha2::Digest>::digest(model))
                ),
                field("model_name", "data", data(model)),
                field("flags", "u64", json!("0")),
            ]),
        )
    };
    let fake = Arc::new(Mutex::new(Fake {
        accounts: BTreeMap::from([(account(&other_book), account_payload(other_book, &empty))]),
        rows: vec![
            created("01", compact_book, b"compact"),
            row(
                "02",
                compact_book,
                "tee.stream.deployed",
                "02",
                100,
                terms(compact, OTHER_WALLET, wallet()),
            ),
            row("03", compact, "tee.stream.closing", "b2", 101, json!([])),
            created("04", other_book, b"extended"),
            row(
                "05",
                other_book,
                "tee.stream.extended",
                "05",
                102,
                json!([
                    field(
                        "stream",
                        "address",
                        json!(format!("{}:{}", dapp(&stream), account(&stream)))
                    ),
                    field("counter", "u64", json!("1")),
                    field("mask", "u64", json!("1")),
                    field(
                        "init_data_hash",
                        "data",
                        data(&tee_market_api::blake3::hash(&init))
                    ),
                ]),
            ),
            row("06", stream, "tee.stream.closing", "b4", 103, json!([])),
        ],
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let settings = settings(url, root, &memory.0);
    let chain = NetworkChain::new(settings, &[], &[PARAMETERS]).unwrap();
    chain.waiting_for_effect(true);
    chain.bind_wallet(wallet()).unwrap();
    // C6: the search for its deals follows the buyer's first view.
    chain.next_spending_events(&wallet()).await.unwrap();
    let initial = chain.next_spending_events(&wallet()).await.unwrap();
    assert!(initial
        .events
        .iter()
        .all(|event| event.source != other_book));
    fake.lock()
        .unwrap()
        .accounts
        .insert(account(&other_book), account_payload(other_book, &state));
    let update = chain.next_spending_events(&wallet()).await.unwrap();
    assert!(update
        .events
        .iter()
        .any(|e| e.source == stream && e.name == "tee.stream.closing"));
    assert!(update
        .events
        .iter()
        .any(|e| e.source == other_book && e.data["s1"] == hex::encode(&init)));
}

#[tokio::test]
async fn buyer_reconnect_replays_the_spending_events() {
    use tee_market_api::{
        codec::Fixed, Address, BookInit, BookState, Decode, Encode, Protected, Seller, Shared,
        StreamTerms,
    };
    let compact_book = k1::book(&PACKAGES, &GOSH, "compact", 0);
    let other_book = k1::book(&PACKAGES, &GOSH, "extended", 0);
    let compact = [compact_book[..32].as_ref(), DEAL[32..].as_ref()]
        .concat()
        .try_into()
        .unwrap();
    let s1 = StreamTerms {
        flags: 0,
        model_hash: <sha2::Sha256 as sha2::Digest>::digest(b"extended").into(),
        model_name: tee_market_api::ModelName::new(b"extended").unwrap(),
        buyer_wallet: Address(wallet()),
        buyer_pubkey: [8; 32],
        buyer_box_pubkey: [9; 32],
        seller: Seller {
            wallet: Address(OTHER_WALLET),
            miner_pubkey: [10; 32],
            tls_spki_sha256: [11; 32],
            rates: one_row([100, 10, 100], 4096),
            provider: b"https://bench.example/v1".to_vec(),
        },
        commission_bp: 50,
        deal_money: 80_000_000,
        handover_backing: 6_000_000,
        protected: Some(Protected {
            tee_profile_sha256: [12; 32],
            offer_evidence_sha256: [13; 32],
        }),
        covered: None,
    };
    let stream = tee_market_api::k1::stream(&Address(other_book), &[14; 32], 1, &s1).0;
    let init = tee_market_api::k1::stream_init(&s1);
    let retained =
        tee_market_api::book::stream_init_records(stream[32..].try_into().unwrap(), 1, &init);
    let state = BookState {
        init: BookInit {
            model_name: s1.model_name,
            model_hash: s1.model_hash,
            shared: Shared::from_bytes(&[0; Shared::LEN]).unwrap(),
            flags: 0,
        },
        offers: Vec::new(),
        order_counter: 1,
        fund_next: 0,
        market: None,
        boosts: Default::default(),
        deploying: 0,
        failed: Default::default(),
        retained,
    };
    let state = [vec![tee_market_api::ROLE_BOOK], state.to_bytes()].concat();
    let created = |order: &str, book: [u8; 64], model: &[u8]| {
        row(
            order,
            book,
            "tee.book.created",
            order,
            99,
            json!([
                field(
                    "model_hash",
                    "data",
                    data(&<sha2::Sha256 as sha2::Digest>::digest(model))
                ),
                field("model_name", "data", data(model)),
                field("flags", "u64", json!("0")),
            ]),
        )
    };
    let fake = Arc::new(Mutex::new(Fake {
        accounts: BTreeMap::from([(account(&other_book), account_payload(other_book, &state))]),
        rows: vec![
            created("01", compact_book, b"compact"),
            row(
                "02",
                compact_book,
                "tee.stream.deployed",
                "02",
                100,
                terms(compact, OTHER_WALLET, wallet()),
            ),
            row("03", compact, "tee.stream.closing", "b2", 101, json!([])),
            created("04", other_book, b"extended"),
            row(
                "05",
                other_book,
                "tee.stream.extended",
                "05",
                102,
                json!([
                    field(
                        "stream",
                        "address",
                        json!(format!("{}:{}", dapp(&stream), account(&stream)))
                    ),
                    field("counter", "u64", json!("1")),
                    field("mask", "u64", json!("1")),
                    field(
                        "init_data_hash",
                        "data",
                        data(&tee_market_api::blake3::hash(&init))
                    ),
                ]),
            ),
            row("06", stream, "tee.stream.closing", "b4", 103, json!([])),
        ],
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake).await;
    let memory = Memory::new();
    let settings = settings(url, root, &memory.0);
    let chain = NetworkChain::new(settings, &[], &[PARAMETERS]).unwrap();
    chain.waiting_for_effect(true);
    chain.bind_wallet(wallet()).unwrap();
    // C6: the search for its deals follows the buyer's first view.
    chain.next_spending_events(&wallet()).await.unwrap();
    let update = chain.next_spending_events(&wallet()).await.unwrap();
    assert!(update
        .events
        .iter()
        .any(|e| e.source == other_book && e.data["s1"] == hex::encode(&init)));
    let reconnected = chain.next_spending_events(&wallet()).await.unwrap();
    assert_eq!(update.events.len(), reconnected.events.len());
    assert!(reconnected
        .events
        .iter()
        .any(|e| e.source == stream && e.name == "tee.stream.closing"));
}

fn extended_terms() -> tee_market_api::StreamTerms {
    use tee_market_api::{Address, Protected, Seller, StreamTerms};

    StreamTerms {
        flags: 0,
        model_hash: <sha2::Sha256 as sha2::Digest>::digest(b"model").into(),
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        buyer_wallet: Address(OTHER_WALLET),
        buyer_pubkey: [8; 32],
        buyer_box_pubkey: [9; 32],
        seller: Seller {
            wallet: Address(wallet()),
            miner_pubkey: [10; 32],
            tls_spki_sha256: [11; 32],
            rates: one_row([100, 10, 100], 4096),
            provider: b"https://bench.example/v1".to_vec(),
        },
        commission_bp: 50,
        deal_money: 80_000_000,
        handover_backing: 6_000_000,
        protected: Some(Protected {
            tee_profile_sha256: [12; 32],
            offer_evidence_sha256: [13; 32],
        }),
        covered: None,
    }
}

/// An extended deal, its opening and the state of `BOOK` that keeps it.
fn extended_deal() -> ([u8; 64], Vec<u8>, Vec<u8>) {
    use tee_market_api::{codec::Fixed, Address, BookInit, BookState, Decode, Encode, Shared};

    let s1 = extended_terms();
    let stream = tee_market_api::k1::stream(&Address(BOOK), &[14; 32], 1, &s1).0;
    let init = tee_market_api::k1::stream_init(&s1);
    let state = BookState {
        init: BookInit {
            model_name: s1.model_name,
            model_hash: s1.model_hash,
            shared: Shared::from_bytes(&[0; Shared::LEN]).unwrap(),
            flags: 0,
        },
        offers: Vec::new(),
        order_counter: 1,
        fund_next: 0,
        market: None,
        boosts: Default::default(),
        deploying: 0,
        failed: Default::default(),
        retained: tee_market_api::book::stream_init_records(
            stream[32..].try_into().unwrap(),
            1,
            &init,
        ),
    };
    let state = [vec![tee_market_api::ROLE_BOOK], state.to_bytes()].concat();
    (stream, init, state)
}

#[tokio::test]
async fn an_unavailable_extended_opening_does_not_hold_the_book_cursor() {
    let (stream, init, state) = extended_deal();
    let fake = Fake {
        unavailable_state: Some(account(&BOOK)),
        accounts: BTreeMap::from([(account(&BOOK), account_payload(BOOK, &state))]),
        rows: vec![
            row(
                "01",
                BOOK,
                "tee.stream.extended",
                "b1",
                100,
                json!([
                    field(
                        "stream",
                        "address",
                        json!(format!("{}:{}", dapp(&stream), account(&stream)))
                    ),
                    field("counter", "u64", json!("1")),
                    field("mask", "u64", json!("1")),
                    field(
                        "init_data_hash",
                        "data",
                        data(&tee_market_api::blake3::hash(&init))
                    ),
                ]),
            ),
            row("02", BOOK, "tee.offer.deleted", "b1", 101, json!([])),
            row("03", PARAMETERS, "tee.params.tuning", "b1", 102, json!([])),
            row("04", stream, "tee.stream.closing", "b1", 103, json!([])),
        ],
        ..Fake::default()
    };
    // P10: the program must also follow the live extended stream when
    // the retained opening is already available at startup.
    let mut program = link(
        Fake {
            accounts: fake.accounts.clone(),
            rows: fake.rows.clone(),
            ..Fake::default()
        },
        |_| {},
    )
    .await;
    program.chain = program.chain.seller_program();
    program.chain.restored_calls(&[]).await.unwrap();
    let replay = program.chain.next_events().await.unwrap();
    assert_eq!(
        names(&replay.events),
        [
            "tee.stream.extended",
            "tee.offer.deleted",
            "tee.params.tuning",
            "tee.stream.closing"
        ]
    );
    assert_eq!(replay.events[0].data["s1"], hex::encode(&init));

    let link = link(fake, |_| {}).await;
    let first = link.chain.next_events().await.unwrap();
    assert_eq!(
        names(&first.events),
        ["tee.offer.deleted", "tee.params.tuning"]
    );
    {
        let mut fake = link.fake.lock().unwrap();
        fake.accounts
            .insert(account(&stream), account_payload(stream, &state));
        fake.account_reads.clear();
        fake.unavailable_state = None;
    }
    let second = link.chain.next_events().await.unwrap();
    assert_eq!(
        names(&second.events),
        ["tee.stream.extended", "tee.stream.closing"]
    );
    assert_eq!(second.events[0].data["s1"], hex::encode(init));
    assert!(link
        .fake
        .lock()
        .unwrap()
        .event_reads()
        .iter()
        .any(|vars| { vars["account"] == account(&BOOK) && vars["after"] == "02" }));
    assert!(link.chain.next_events().await.unwrap().events.is_empty());
}

/// A Service account read can be ahead of an independent Wallet read. The Service cursor must
/// not discard the authenticated effect before its actual Wallet send is available.
#[tokio::test]
async fn seller_defers_service_effect_until_its_wallet_send_is_observed() {
    use sandbox_records::{Profile, Record, SandboxConfigure};
    let release = sandbox_order::release();
    let config = SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_second: 5,
        slots: 1,
    };
    let call = tee_seller::sandbox::configure_call(&release, &wallet_id(), &config).unwrap();
    let nonce = 100001u64;
    let enabled = row(
        "02",
        call.to,
        tee_seller::sandbox::CONFIGURED,
        "b1",
        101,
        json!([
            field("enabled", "u64", json!("1")),
            field("profile", "data", data(&config.profile.to_canonical())),
            field("min_price_per_second", "u128", json!("5")),
            field("slots", "u64", json!("1")),
        ]),
    );
    let sent = row(
        "01",
        wallet(),
        "tee.wallet.sent",
        "b1",
        100,
        json!([
            field(
                "to",
                "address",
                json!(format!("{}:{}", dapp(&call.to), account(&call.to)))
            ),
            field("nonce", "u64", json!(nonce.to_string())),
            field(
                "method",
                "u64",
                json!(method_id("sandbox.configure").to_string())
            ),
            field(
                "body_sha256",
                "data",
                data(&sandbox::configure_sha256(&config))
            ),
        ]),
    );
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![enabled.clone()],
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let chain = NetworkChain::new(settings(url, root, &memory.0), &[], &[]).unwrap();
    let key = wallet_id();
    chain.bind_wallet(wallet()).unwrap();
    chain.observe_seller(wallet(), &key, Some(&release));
    assert!(chain.next_events().await.unwrap().events.is_empty());

    fake.lock().unwrap().rows.insert(0, sent);
    let read = chain.next_events().await.unwrap();
    assert_eq!(read.events.len(), 2);
    assert_eq!(read.events[0].name, "tee.wallet.sent");
    assert_eq!(read.events[1].name, tee_seller::sandbox::CONFIGURED);

    chain.observe_seller(wallet(), &key, Some(&release));
    assert!(chain.next_events().await.unwrap().events.is_empty());
}

/// S2: a Wallet send archived after the Wallet cursor has passed its position is in no later
/// incremental Wallet read. The pending Service effect recovers its original send from a complete
/// Wallet read and is applied exactly once.
#[tokio::test]
async fn seller_recovers_a_late_archived_configure_send_behind_the_wallet_cursor() {
    use sandbox_records::{Profile, Record, SandboxConfigure};
    let release = sandbox_order::release();
    let config = SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_second: 5,
        slots: 1,
    };
    let call = tee_seller::sandbox::configure_call(&release, &wallet_id(), &config).unwrap();
    let nonce = 100001u64;
    let send = |order: &str, to: [u8; 64], nonce: u64| {
        row(
            order,
            wallet(),
            "tee.wallet.sent",
            "b1",
            100,
            json!([
                field(
                    "to",
                    "address",
                    json!(format!("{}:{}", dapp(&to), account(&to)))
                ),
                field("nonce", "u64", json!(nonce.to_string())),
                field(
                    "method",
                    "u64",
                    json!(method_id("sandbox.configure").to_string())
                ),
                field(
                    "body_sha256",
                    "data",
                    data(&sandbox::configure_sha256(&config))
                ),
            ]),
        )
    };
    let enabled = row(
        "02",
        call.to,
        tee_seller::sandbox::CONFIGURED,
        "b1",
        101,
        json!([
            field("enabled", "u64", json!("1")),
            field("profile", "data", data(&config.profile.to_canonical())),
            field("min_price_per_second", "u128", json!("5")),
            field("slots", "u64", json!("1")),
        ]),
    );
    // A genuine later Wallet send is visible before the configuration send 01 is archived.
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![enabled.clone(), send("03", BOOK, nonce + 1)],
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let chain = NetworkChain::new(settings(url, root, &memory.0), &[], &[]).unwrap();
    chain.waiting_for_effect(true);
    let key = wallet_id();
    chain.bind_wallet(wallet()).unwrap();
    chain.observe_seller(wallet(), &key, Some(&release));
    let service = account(&call.to);
    let service_reads = |fake: &Arc<Mutex<Fake>>| -> Vec<Value> {
        let fake = fake.lock().unwrap();
        fake.requests
            .iter()
            .filter(|(_, request)| request["variables"]["account"] == json!(service))
            .map(|(_, request)| request["variables"]["after"].clone())
            .collect()
    };
    let mut all = Vec::new();

    // The Wallet cursor advances to 03; the Service effect waits for its cause.
    let read = chain.next_events().await.unwrap();
    assert_eq!(read.events.len(), 1);
    assert_eq!(read.events[0].data["nonce"], nonce + 1);
    all.extend(read.events);
    // Repeated reads before the late archival keep the Service cursor.
    assert!(chain.next_events().await.unwrap().events.is_empty());
    assert_eq!(service_reads(&fake), vec![Value::Null, Value::Null]);

    // Send 01 is archived late, before the Wallet cursor.
    fake.lock()
        .unwrap()
        .rows
        .insert(0, send("01", call.to, nonce));
    let read = chain.next_events().await.unwrap();
    assert_eq!(read.events.len(), 2);
    assert_eq!(read.events[0].name, "tee.wallet.sent");
    assert_eq!(read.events[0].data["nonce"], nonce);
    let digest = Some(sandbox::configure_sha256(&config));
    assert_eq!(sandbox::configure_sent(&read.events[0].data), digest);
    assert_eq!(read.events[1].name, tee_seller::sandbox::CONFIGURED);
    all.extend(read.events);
    assert_eq!(
        service_reads(&fake),
        vec![Value::Null, Value::Null, Value::Null]
    );

    // The same send delivered again after the Wallet cursor is not a second effect.
    let mut again = send("04", call.to, nonce);
    again["tx_hash"] = json!(format!("{:0>64}", "01"));
    fake.lock().unwrap().rows.push(again);
    for _ in 0..2 {
        let read = chain.next_events().await.unwrap();
        all.extend(read.events);
    }
    assert_eq!(service_reads(&fake)[3..], [json!("02"), json!("02")]);
    // A reconnecting Seller client has no unresolved send to submit again.
    chain.observe_seller(wallet(), &key, Some(&release));
    all.extend(chain.next_events().await.unwrap().events);
    let effects = all
        .iter()
        .filter(|event| event.name == tee_seller::sandbox::CONFIGURED)
        .count();
    let sends = all
        .iter()
        .filter(|event| event.data["nonce"] == nonce)
        .count();
    assert_eq!((effects, sends), (1, 1));
}

/// S2: a configuration send archived between the incremental Wallet read and the Service's
/// recovery of its cause is delivered once with its effect. A later read that sees the send after
/// the Wallet cursor and then fails keeps the send recovered, so the retry delivers it again to
/// neither the view nor a reconnecting Seller client.
#[tokio::test]
async fn a_failed_read_after_a_recovered_configure_send_delivers_it_once() {
    use sandbox_records::{Profile, Record, SandboxConfigure};
    let release = sandbox_order::release();
    let config = SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_second: 5,
        slots: 1,
    };
    let call = tee_seller::sandbox::configure_call(&release, &wallet_id(), &config).unwrap();
    let nonce = 100001u64;
    let send = |order: &str, to: [u8; 64], nonce: u64| {
        row(
            order,
            wallet(),
            "tee.wallet.sent",
            "b1",
            100,
            json!([
                field(
                    "to",
                    "address",
                    json!(format!("{}:{}", dapp(&to), account(&to)))
                ),
                field("nonce", "u64", json!(nonce.to_string())),
                field(
                    "method",
                    "u64",
                    json!(method_id("sandbox.configure").to_string())
                ),
                field(
                    "body_sha256",
                    "data",
                    data(&sandbox::configure_sha256(&config))
                ),
            ]),
        )
    };
    let enabled = row(
        "05",
        call.to,
        tee_seller::sandbox::CONFIGURED,
        "b1",
        101,
        json!([
            field("enabled", "u64", json!("1")),
            field("profile", "data", data(&config.profile.to_canonical())),
            field("min_price_per_second", "u128", json!("5")),
            field("slots", "u64", json!("1")),
        ]),
    );
    // The incremental Wallet read sees only 03; the cause 04 of the Service's 05 is archived
    // before the Service's recovery reads the Wallet.
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![send("03", BOOK, nonce + 1), enabled.clone()],
        archived_before_named: vec![send("04", call.to, nonce)],
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let chain = NetworkChain::new(settings(url, root, &memory.0), &[], &[]).unwrap();
    chain.waiting_for_effect(true);
    let key = wallet_id();
    chain.bind_wallet(wallet()).unwrap();
    chain.observe_seller(wallet(), &key, Some(&release));
    // A mandatory account read after the Wallet and the Service.
    chain.follow(PARAMETERS);
    let wallet_reads = |fake: &Arc<Mutex<Fake>>| -> Vec<Value> {
        fake.lock()
            .unwrap()
            .event_reads()
            .into_iter()
            .filter(|read| read["account"] == json!(account(&wallet())) && read["name"].is_null())
            .map(|read| read["after"].clone())
            .collect()
    };
    let mut all = Vec::new();

    // The recovery delivers 04 with 05; the Wallet cursor stays at 03.
    let read = chain.next_events().await.unwrap();
    assert_eq!(read.events.len(), 3);
    assert_eq!(read.events[1].name, "tee.wallet.sent");
    assert_eq!(read.events[1].data["nonce"], nonce);
    assert_eq!(read.events[2].name, tee_seller::sandbox::CONFIGURED);
    all.extend(read.events);

    // The Wallet advances even while the parameters are unavailable.
    fake.lock().unwrap().fail_account = Some(account(&PARAMETERS));
    all.extend(chain.next_events().await.unwrap().events);
    assert!(chain.incomplete());
    fake.lock().unwrap().fail_account = None;

    // The retry reads the Wallet after 04 and does not deliver the recovered send again.
    all.extend(chain.next_events().await.unwrap().events);
    assert_eq!(wallet_reads(&fake), [Value::Null, json!("03"), json!("04")]);
    // A reconnecting Seller client has no unresolved send to submit again.
    chain.observe_seller(wallet(), &key, Some(&release));
    all.extend(chain.next_events().await.unwrap().events);
    let effects = all
        .iter()
        .filter(|event| event.name == tee_seller::sandbox::CONFIGURED)
        .count();
    let sends = all
        .iter()
        .filter(|event| event.data["nonce"] == nonce)
        .count();
    assert_eq!((effects, sends), (1, 1));
}

/// GOSH Sandbox §3: the image's inputs of the release seller program's Sandbox run and the K3
/// admission of their daughter release.
mod sandbox_image {
    use super::*;
    use sandbox_records::{
        Artifacts, DaughterManifest, HostingProfile, Launch, NetworkRelease, Profile, ProfileEntry,
        Record, Route, Source,
    };

    pub const IDS: [u8; 352] = [0x99; 352];
    pub const DAUGHTER: [u8; 32] = [0x71; 32];
    /// The `module_operator` of the image.
    pub const OPERATOR: [u8; 32] = [0x5a; 32];

    pub fn release() -> NetworkRelease {
        NetworkRelease {
            network: GOSH,
            market_package_vector: IDS.into(),
            ..sandbox_order::release()
        }
    }

    /// The files of `/etc/tee-miner`; the image directory is their `seller`.
    pub fn write(etc: &Path) -> PathBuf {
        let image = etc.join("seller");
        fs::create_dir(&image).unwrap();
        fs::write(etc.join("network-release.json"), release().to_canonical()).unwrap();
        let sandbox = json!({"daughter_release": hex::encode(DAUGHTER),
            "module_operator": hex::encode(OPERATOR)});
        fs::write(image.join("sandbox.json"), sandbox.to_string()).unwrap();
        image
    }

    /// The K3 event that admits the daughter release, with its parts.
    pub fn admitted() -> Event {
        let release = release();
        let manifest = DaughterManifest {
            network_release_sha256: release.sha256(),
            release_id: DAUGHTER,
            launch: Launch::Uki {
                image_sha256: DAUGHTER,
                measurements: b"{}".to_vec(),
                vlek_miner_release: None,
            },
            service_binding: release.service_binding(),
            source: Source {
                snapshot_hash: [5; 32],
                build_inputs_sha256: [6; 32],
            },
            build_evidence_sha256: [7; 32],
            hosting_profiles: vec![HostingProfile {
                provider_id: "vpsbg".into(),
                route: Route::Module,
                platform: "snp".into(),
                launch: "uki".into(),
                adapter_release_id: [0x41; 32],
                artifact_release_ids: vec![DAUGHTER],
                api_manifest_sha256: [0x42; 32],
            }],
            profiles: vec![ProfileEntry {
                profile: Profile {
                    vcpu: 2,
                    ram_mib: 4096,
                    disk_mib: 20480,
                },
                artifacts: Artifacts {
                    rootfs_sha256: [9; 32],
                    runsc_sha256: [10; 32],
                    enforcement_sha256: [11; 32],
                },
            }],
        };
        let k3 = k1::code_store(&k1::PackageIds::fresh(IDS), &GOSH);
        let mut admitted = fx::daughter_admitted(&k3, &DAUGHTER, &manifest.sha256(), "snp", None);
        let text = |record: Vec<u8>| String::from_utf8(record).unwrap();
        let body = format!(
            "{{\"manifest\":{},\"manifest_sha256\":\"{}\",\"network_release\":{},\
             \"platform\":\"snp\",\"release_id\":\"{}\"}}",
            text(manifest.to_canonical()),
            hex::encode(manifest.sha256()),
            text(release.to_canonical()),
            hex::encode(DAUGHTER),
        );
        fx::numbered(
            &mut admitted,
            "tee.daughter_release.body",
            body.as_bytes(),
            &[],
        );
        admitted
    }
}

/// The miner's whole tool socket as `network::serve` uses it: it accepts every body and serves
/// the wallet key and a status with its `sign` key.
async fn start_socket(dir: &Path) -> PathBuf {
    use axum::{extract::Request, response::IntoResponse};
    let router = axum::Router::new().fallback(|request: Request| async move {
        let path = request.uri().path();
        match (request.method().as_str(), path) {
            ("GET", "/v1/tool/data/wallet") => {
                // T §10.4: a read that has seen this sequence waits for a greater one.
                if request
                    .headers()
                    .get("miner-seq")
                    .is_some_and(|seen| seen == "1")
                {
                    std::future::pending::<()>().await;
                }
                (
                    [("miner-seq", "1")],
                    [wallet_id().as_slice(), seed_hex().as_bytes()].concat(),
                )
                    .into_response()
            }
            ("GET", "/v1/status") => support::status(4, 4, true).to_string().into_response(),
            ("PUT", _) => "{}".into_response(),
            _ => (
                http::StatusCode::NOT_FOUND,
                r#"{"error":{"code":"not_found","message":"x"}}"#,
            )
                .into_response(),
        }
    });
    let socket = dir.join("miner.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    socket
}

/// The release seller program's `network::serve` over `image` until `seen` holds of the Block
/// Manager's event reads.
async fn serve_until(image: &Path, seen: impl Fn(&[Value]) -> bool) {
    serve_chain(image, Fake::default(), None, |fake| {
        seen(&fake.event_reads())
    })
    .await;
}

/// `serve_until` with the further state `fake`, until `seen` holds of the Block Manager. The wait has
/// no time limit: the program reads every event with its own requests, so the time it takes is that of the machine's load.
async fn serve_chain(
    image: &Path,
    mut fake: Fake,
    node: Option<String>,
    mut seen: impl FnMut(&mut Fake) -> bool,
) {
    fake.rows
        .splice(0..0, rows_of("01", &sandbox_image::admitted()));
    // A repeating timer on a paused clock can poll the entire history
    // thousands of times while a single TLS read is in flight. Wake on a
    // request instead. The separate node also sends outside the manager.
    let requested = node.is_none().then(Arc::<tokio::sync::Notify>::default);
    fake.requested = requested.clone();
    let ids = k1::PackageIds::fresh(sandbox_image::IDS);
    let at = k1::wallet(&ids, &GOSH, &wallet_id());
    fake.accounts.insert(
        account(&at),
        funded_state(at, 1 << 100, &wallet_state_with(0, &ids)),
    );
    let fake = Arc::new(Mutex::new(fake));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let mut json = network_json();
    if let Some(node) = node {
        json["nodes"] = json!([node]);
    }
    json["block_managers"] = json!([url]);
    json["roots"] = json!([hex::encode(root)]);
    json["packages"] = json!(hex::encode(sandbox_image::IDS));
    json["time_to_produce_block_millis"] = json!(10);
    let start = Start::read(json.to_string().as_bytes(), image, &memory.0).unwrap();
    let tools = support::socket_directory();
    let socket = start_socket(tools.path()).await;
    let clock = Arc::new(support::FakeClock::default());
    let serving = tee_seller::network::serve(start, socket, clock);
    let observed = async {
        while !seen(&mut fake.lock().unwrap()) {
            match &requested {
                Some(signal) => signal.notified().await,
                None => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    };
    tokio::select! {
        ended = serving => panic!("the seller program ended: {ended:?}"),
        () = observed => {}
    }
}

/// GOSH Sandbox §§2-3, X14: the release entry point runs the Sandbox run when the image names
/// the module and the daughter release: it opens the daughter that K3 admitted and reads the
/// customers' orders.
#[tokio::test]
async fn the_release_seller_program_runs_its_sandbox_run_with_the_images_inputs() {
    let etc = tempfile::tempdir().unwrap();
    let image = sandbox_image::write(etc.path());
    serve_until(&image, |reads| {
        reads
            .iter()
            .any(|read| read["name"] == json!(tee_seller::sandbox::ORDER_FUNDED))
    })
    .await;
}

/// M 3.1: while K3 has not admitted the image's daughter release, the program asks for it every 5 s.
#[tokio::test]
async fn an_unadmitted_daughter_release_is_asked_for_every_five_seconds() {
    let etc = tempfile::tempdir().unwrap();
    let image = sandbox_image::write(etc.path());
    let file = image.join("sandbox.json");
    let mut json: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    json["daughter_release"] = json!(hex::encode([0x72; 32]));
    fs::write(&file, json.to_string()).unwrap();
    // M 3.1: compare when the manager received the two queries. A
    // delayed wake of the observer must not shorten the measured interval.
    serve_chain(&image, Fake::default(), None, |fake| {
        let mut asked = fake.requests.iter().filter(|(_, request)| {
            query(request).contains("avm_events")
                && !query(request).contains("last: 1")
                && request["variables"]["name"] == daughter_chain::DAUGHTER_ADMITTED
        });
        let (Some((first, _)), Some((second, _))) = (asked.next(), asked.next()) else {
            return false;
        };
        assert!(*second - *first > Duration::from_secs(4));
        assert!(asked.next().is_none());
        true
    })
    .await;
}

/// The state that an account read gives of an initialized account with `shell` and no data.
fn funded_payload(address: [u8; 64], shell: u128) -> String {
    funded_state(address, shell, b"")
}

/// `funded_payload` of a contract with the state `data`.
fn funded_state(address: [u8; 64], shell: u128, data: &[u8]) -> String {
    use base64::Engine as _;
    let code = [&[1][..], &[7; 32]].concat();
    let mut boc = vec![2, 0, 0, 0];
    boc.extend(address);
    boc.extend([0; 4]); // storage used.
    boc.extend(1u32.to_le_bytes()); // the last storage payment.
    boc.extend([0; 9]); // no debt, owner nonce.
    boc.extend(1u64.to_le_bytes());
    boc.extend(tee_market_api::SHELL_CURRENCY_ID.to_le_bytes());
    boc.extend(shell.to_le_bytes());
    boc.extend(&code);
    boc.extend(1u32.to_le_bytes());
    boc.extend(&code);
    boc.push(1);
    boc.extend(tee_market_api::blake3::hash(data));
    boc.push(1);
    boc.extend((data.len() as u64).to_le_bytes());
    boc.extend(data);
    base64::engine::general_purpose::STANDARD.encode(boc)
}

/// Market D5 (the original wallet requests the disposition "including after retirement"), R7
/// ("Retirement applies to new daughter orders from the recorded `retire_at` and preserves
/// existing disposal"), GOSH Sandbox §5: the release seller program that starts after K3 retired
/// its image's daughter release still disposes of its earlier rentals. The CLOSED one that R7
/// recorded is released and then deleted; the ordered one that was not delivered is deleted at
/// once. A new order buys nothing.
#[tokio::test]
async fn a_restart_after_the_daughter_retired_disposes_of_earlier_rentals() {
    use sandbox_image::{DAUGHTER, OPERATOR};
    use sandbox_records::{crypto::sha256, sbc3, Record};
    let etc = tempfile::tempdir().unwrap();
    let image = sandbox_image::write(etc.path());
    let (posted, requests) = std::sync::mpsc::channel();
    let consumed = |request: &str| {
        let mut reply = queued_deploy(request);
        reply["result"]["status"] = json!("consumed");
        reply
    };
    let (node, served) =
        client_node::recording_node(vec![client_node::Answer::Of(consumed); 3], Some(posted));

    let release = sandbox_image::release();
    let (network, vector) = (release.network, release.market_package_vector);
    let seller = SigningKey::from_bytes(&hex::decode(seed_hex()).unwrap().try_into().unwrap());
    let seller_pubkey = seller.verifying_key().to_bytes();
    let seller_wallet = sbc3::wallet(&network, &vector, &wallet_id()).unwrap();
    let k3 = daughter_chain::code_store(&release).unwrap();
    let nitro = daughter_chain::verifier(&release, "nitro").unwrap();
    let operator_order = sbc3::operator_order(&network, &vector, &OPERATOR).unwrap();
    let terms = sandbox_records::Terms {
        seller_wallet,
        ..sandbox_order::terms()
    };
    let mut fake = Fake::default();
    let add = |fake: &mut Fake, at: &str, event: &Event| fake.rows.extend(rows_of(at, event));

    let identity = descriptor(false);
    add(
        &mut fake,
        "01a",
        &sandbox_order::authority(
            seller_wallet,
            identity.owner,
            identity.nonce,
            wallet_id(),
            seller_pubkey,
        ),
    );
    let retiring = fx::daughter_retiring(&k3, &DAUGHTER, 500);
    add(&mut fake, "02", &retiring);
    // The seller's service takes orders.
    let service = sandbox::service_address(&release, &wallet_id()).unwrap();
    let mut configured = fx::event(
        &service,
        sandbox::CONFIGURED,
        &[
            fx::num("enabled", 1),
            ("min_price_per_second".into(), "u128", "5".into()),
            fx::data("profile", &terms.profile.to_canonical()),
            fx::num("slots", 5),
        ],
        3,
    );
    configured.event_class = "1300".into();
    add(&mut fake, "03", &configured);

    // The customers' orders: 1 CLOSED, 2 ordered from the module, 3 new.
    let mut orders = Vec::new();
    fake.accounts.insert(
        account(&seller_wallet),
        funded_state(
            seller_wallet,
            1 << 100,
            &wallet_state_with(0, &k1::PackageIds::fresh(sandbox_image::IDS)),
        ),
    );
    for number in [1u8, 2, 3] {
        let at = format!("1{number}");
        let (order, events) = sandbox_order::created_of(&release, terms.clone(), number);
        fake.rows.extend(sandbox_order::rows(&at, &events));
        let verified = sandbox::verify(&events, &release).unwrap();
        orders.push(order);
        let ordering = seller.clone();

        let wallet = seller_wallet;
        if number == 3 {
            continue;
        }
        let purchase = sandbox::Purchase {
            operator: OPERATOR,
            order: number.into(),
            provider: 2,
            provider_name: "vpsbg".into(),
            hosting_profile_sha256: [0x9d; 32],
            tenant_sha256: [0x19; 32],
            release_id: DAUGHTER,
            module_release_id: [0x20; 32],
            module_generation: 3,
            price: 42,
        };
        let (paid, call) = sandbox::daughter_order(
            &release,
            &verified,
            &purchase,
            &seller,
            &wallet_id(),
            1,
            &wallet_id(),
        )
        .unwrap();
        let at = 0x20 + number;
        let order_event = fx::event(
            &operator_order,
            "deploy.order",
            &[
                fx::data("name", b"vpsbg"),
                fx::num("order", number.into()),
                ("price".into(), "u128", "42".into()),
                fx::num("provider", 2),
                fx::data("release_id", &DAUGHTER),
                fx::data("wallet", &wallet),
            ],
            at,
        );
        assert_eq!(call.body["service"], hex::encode(paid.order.service));
        let ordered = fx::daughter_ordered(
            &seller_pubkey,
            &operator_order,
            &wallet,
            number.into(),
            &call.body,
            at,
        );
        add(&mut fake, &format!("2{number}"), &order_event);
        add(&mut fake, &format!("2{number}1"), &ordered);
        if number != 1 {
            continue;
        }
        let module = SigningKey::from_bytes(&[0x21; 32]);
        let delivery = fx::ModuleDelivery {
            release,
            ordering_wallet_id: wallet_id(),
            operator: OPERATOR,
            code_store: k3,
            nitro,
            order_contract: operator_order,
            ordering,
            ordering_wallet: wallet,
            module,
            order: 1,
            provider: 2,
            release_id: DAUGHTER,
            module_release_id: [0x20; 32],
            generation: 3,
            lease: order,
            seller_wallet_id: wallet_id(),
            machine_id_sha256: [0x94; 32],
            hw_identity: [0x95; 32],
            nitro_epoch: 0,
            deployed_at: 100,
        };
        let sealed = tee_seller::address::seal(
            &delivery.ordering.verifying_key().to_bytes(),
            tee_seller::address::ANSWER,
            &delivery.ordering_wallet,
            "203.0.113.9:23456".parse().unwrap(),
        );
        let answer = delivery.tda2_at(0, [0; 32], [0x96; 32], &sealed.unwrap());
        let digest = sha256(&answer);
        for (at, event) in [
            ("31", delivery.recorded(&digest)),
            ("32", delivery.certified(&digest)),
            ("33", delivery.answered(&answer, 13)),
        ] {
            add(&mut fake, at, &event);
        }
        let bill = SandboxClosed {
            closed_at: 400,
            rent_refund: 1,
            refund: 1,
            ..Default::default()
        };
        let mut closed = fx::sandbox_closed(&order, &bill, 0x34);
        closed.event_class = "1300".into();
        add(&mut fake, "34", &closed);
        fake.accounts
            .insert(account(&order), funded_payload(order, 1));
    }
    let mut released = fx::event(
        &orders[0],
        sandbox::RELEASE_REQUESTED,
        &[fx::data("operator", &OPERATOR), fx::num("order", 1)],
        0x35,
    );
    released.event_class = "1300".into();

    // Compare the wallet, receiver, selector and order on the signed messages.
    let calls = std::cell::RefCell::new(Vec::new());
    let sent = |from: &[u8; 64], to: &[u8; 64], method: &str, order: Option<u64>| {
        calls
            .borrow_mut()
            .extend(requests.try_iter().map(|request| {
                use avm_message_codec::{parse_message_view, MessageView};
                use base64::Engine as _;
                let rows: Value = serde_json::from_str(&request).unwrap();
                let raw = rows[0]["body"].as_str().unwrap();
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(raw)
                    .unwrap();
                let config = avm_config::network_execution_config([0; 32]);
                let MessageView::External(message) = parse_message_view(&bytes, &config).unwrap()
                else {
                    panic!("an external call");
                };
                assert_eq!(bytes[8..16], method_id("wallet.send").to_le_bytes());
                assert_eq!(bytes[112..144], seller_pubkey);
                (bytes[48..112].to_vec(), message.body().to_vec())
            }));
        let call = [&to[..], &method_id(method).to_le_bytes()].concat();
        let suffix = order.map(|number| fx::abi(&json!({"order":number})));
        calls
            .borrow()
            .iter()
            .filter(|(sender, body)| {
                sender == from
                    && body[4..].starts_with(&call)
                    && suffix.as_ref().is_none_or(|end| body.ends_with(end))
            })
            .count()
    };
    let mut committed = false;
    serve_chain(&image, fake, Some(node), |fake| {
        let release = sent(&seller_wallet, &orders[0], "sandbox.release_daughter", None);
        // Both calls now have the same sender and destination. Match the order argument too.
        let deleted = |order| {
            sent(
                &seller_wallet,
                &operator_order,
                "miner.order.delete_machine",
                Some(order),
            )
        };
        if !committed {
            // R7 accepts the deletion of a recorded delivery only after the release.
            assert_eq!(deleted(1), 0);
            if release > 0 {
                add(fake, "35", &released);
                // The restarted seller waits until every possible pre-restart W1 has expired.
                // Advance the frozen chain past its startup time and the 300-second message lifetime.
                fake.newest = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 302;
                committed = true;
            }
        }
        // A call is sent once.
        let sends = [release, deleted(1), deleted(2)];
        assert!(sends.iter().all(|sends| *sends <= 1), "{sends:?}");
        sends == [1; 3]
    })
    .await;
    assert_eq!(served.join().unwrap().len(), 3);
    // Nothing is bought, funded or delivered, and no other call is made.
    assert_eq!(
        sent(
            &seller_wallet,
            &operator_order,
            "miner.order.delete_machine",
            None
        ),
        2
    );
    assert_eq!(
        sent(&seller_wallet, &operator_order, "miner.order.order", None),
        0
    );
    assert_eq!(sent(&seller_wallet, &seller_wallet, "receive", None), 0);
    for order in &orders {
        assert_eq!(sent(&seller_wallet, order, "sandbox.invoice", None), 0);
    }
}

/// Without `sandbox.json` the program serves as before and reads no Sandbox order.
/// Advance the ordinary idle polls on the runtime clock. The same TLS listener
/// and all 201 event reads must complete, including on an otherwise idle Book.
#[tokio::test(start_paused = true)]
async fn the_release_seller_program_without_sandbox_inputs_reads_no_order() {
    let etc = tempfile::tempdir().unwrap();
    let image = sandbox_image::write(etc.path());
    fs::remove_file(image.join("sandbox.json")).unwrap();
    serve_until(&image, |reads| {
        let order = json!(tee_seller::sandbox::ORDER_FUNDED);
        assert!(reads.iter().all(|read| read["name"] != order));
        reads.len() > 200
    })
    .await;
}

/// Introduction, §3.1: the seller program reads only the Block Manager that its measured release
/// names: while the release entry point reads the market and the Sandbox orders, every TCP
/// connection of its process is one to a listener of this test, which is the Block Manager of
/// `network.json`.
#[tokio::test(start_paused = true)]
async fn the_release_seller_program_connects_only_to_the_named_block_manager() {
    if !support::alone("the_release_seller_program_connects_only_to_the_named_block_manager") {
        return;
    }
    let etc = tempfile::tempdir().unwrap();
    let image = sandbox_image::write(etc.path());
    let mut connections = 0;
    serve_chain(&image, Fake::default(), None, |fake| {
        let sockets = support::tcp_sockets();
        let listeners: Vec<&String> = sockets
            .iter()
            .filter(|(_, remote)| remote.is_none())
            .map(|(local, _)| local)
            .collect();
        for (local, remote) in &sockets {
            if let Some(remote) = remote {
                connections += 1;
                assert!(
                    listeners.contains(&local) || listeners.contains(&remote),
                    "a connection from {local} to {remote}"
                );
            }
        }
        fake.event_reads().len() > 200
    })
    .await;
    assert!(connections > 0, "the reads were observed");
}

/// GOSH Sandbox §3, Interfaces §3: Sandbox inputs that are malformed, lack the NetworkRelease or
/// name another market's fail the start.
#[test]
fn malformed_sandbox_inputs_fail_the_start() {
    use sandbox_records::Record;
    let mut json = network_json();
    json["packages"] = json!(hex::encode(sandbox_image::IDS));
    let json = json.to_string();
    let read = |image: &Path| Start::read(json.as_bytes(), image, Path::new("/keys"));
    let etc = tempfile::tempdir().unwrap();
    let image = sandbox_image::write(etc.path());
    assert!(read(&image).unwrap().sandbox.is_some());
    let file = image.join("sandbox.json");
    let good: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    for (name, value) in [
        ("extra", json!(1)),
        ("daughter_release", json!("71")),
        ("module_operator", Value::Null),
        ("module_tenant", json!("9c")),
    ] {
        let mut bad = good.clone();
        bad[name] = value;
        fs::write(&file, bad.to_string()).unwrap();
        assert!(read(&image).is_err(), "{name}");
    }
    let mut named = good.clone();
    named["module_tenant"] = json!("9c".repeat(32));
    fs::write(&file, named.to_string()).unwrap();
    assert!(read(&image).is_ok());
    fs::write(&file, good.to_string()).unwrap();
    let release = etc.path().join("network-release.json");
    let mut other = sandbox_image::release();
    other.market_package_vector = sandbox_records::sbc3::Vector::fresh(core::array::from_fn(|i| {
        other.market_package_vector[i] ^ u8::from(i == 0)
    }));
    fs::write(&release, other.to_canonical()).unwrap();
    assert!(read(&image).is_err());
    fs::remove_file(&release).unwrap();
    assert!(read(&image).is_err());
}

/// B §5, the NACKL vote: the reads of the mining calls: the market, both balances and the state of
/// an account, the seq_no that numbers the epochs, and the events of one name since a time, for
/// which no block is read.
#[tokio::test]
async fn the_mining_calls_read_the_market_accounts_the_seq_no_and_events() {
    use base64::Engine as _;
    const PROPOSAL: &str = "tee.mining_root.proposal";
    let base64 = &base64::engine::general_purpose::STANDARD;
    let mut funded = base64.decode(account_payload(BOOK, b"state")).unwrap();
    // The currencies follow the address, the last transaction, the balance and the owner nonce.
    let mut money = 2u64.to_le_bytes().to_vec();
    for (id, amount) in [
        (tee_market_api::NACKL_CURRENCY_ID, 7u128),
        (tee_market_api::SHELL_CURRENCY_ID, 11),
    ] {
        money.extend(id.to_le_bytes());
        money.extend(amount.to_le_bytes());
    }
    funded.splice(85..93, money);
    let event = |order, name, time| {
        row(
            order,
            BOOK,
            name,
            "b1",
            time,
            json!([field("id", "u64", json!("5"))]),
        )
    };
    let rows = vec![
        event("01", PROPOSAL, 100),
        event("02", "tee.mining_root.decided", 200),
        event("03", PROPOSAL, 200),
        // Without the form of an event: only this row is skipped.
        row("04", BOOK, PROPOSAL, "b1", 200, Value::Null),
    ];
    let fake = Fake {
        accounts: BTreeMap::from([
            (account(&BOOK), base64.encode(&funded)),
            (account(&PARAMETERS), uninitialized_payload(PARAMETERS, 5)),
        ]),
        rows,
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let chain = &link.chain;

    let market = chain.market().unwrap();
    let wallet = tee_market_api::k1::wallet(&market, &wallet_id());
    assert_eq!(chain.wallet_address(&wallet_id()), Some(wallet.0));
    let read = chain.native_account(BOOK).await.unwrap().unwrap();
    assert_eq!((read.nackl, read.shell), (7, 11));
    assert_eq!(read.code, [7; 32]);
    assert_eq!(read.time_ms, 1_700_000_000_123);
    assert_eq!(read.data, b"state");
    for none in [PARAMETERS, OTHER_WALLET] {
        assert!(chain.native_account(none).await.unwrap().is_none());
    }
    assert_eq!(chain.block_seq_no().await, Ok(7_100));

    for (from, expected) in [(0, vec![100, 200]), (200, vec![200]), (201, vec![])] {
        let events = chain.account_events(BOOK, PROPOSAL, from, None).await;
        let events = events.unwrap();
        assert!(events
            .iter()
            .all(|event| event.name == PROPOSAL && event.source == BOOK && event.data["id"] == 5));
        let times = events.iter().map(|event| event.block_time);
        assert_eq!(times.collect::<Vec<_>>(), expected, "from {from}");
    }
    let reads = link.fake.lock().unwrap().other_reads();
    assert_eq!(reads, ["blocks"], "only the read of the seq_no");
}

/// 3.1, G11: the answers to one call of the wallet are the events that name its nonce.
#[tokio::test]
async fn the_answers_to_a_mining_call_name_its_nonce() {
    const LEVEL: &str = "tee.boosts.level";
    let nonces = ["77", "78"].map(|nonce| json!([field("nonce", "u64", json!(nonce))]));
    // Of every three events one is this call's, one another call's and one names no nonce.
    let rows = (0..80usize).map(|event| {
        let fields = nonces.get(event % 3).cloned().unwrap_or(json!([]));
        row(
            &format!("{event:03}"),
            BOOK,
            LEVEL,
            "b0",
            event as u64,
            fields,
        )
    });
    let other = row(
        "080",
        BOOK,
        "tee.boosts.withdrawn",
        "b1",
        80,
        nonces[0].clone(),
    );
    let fake = Fake {
        rows: rows.chain([other]).collect(),
        page: 7,
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let answers = async || {
        let events = link.chain.account_events(BOOK, LEVEL, 0, Some(77)).await?;
        Ok::<_, String>(events.iter().map(|event| event.block_time).collect())
    };
    let own: Vec<u64> = (0..80).step_by(3).collect();
    assert_eq!(answers().await, Ok(own));
    link.fake.lock().unwrap().fail = true;
    assert!(answers().await.is_err());
}

/// The Boosts migration: the one Init of a key goes only with its whole funding and only as the
/// wallet code of the network.
#[tokio::test]
async fn a_migration_wallet_init_needs_its_funding_and_the_code_of_the_network() {
    migration_init(PACKAGES).await;
}

#[tokio::test]
async fn migration_preserves_the_retained_root() {
    let mut init = PACKAGES.as_ref().to_vec();
    init.extend_from_slice(b"ROOT");
    init.extend_from_slice(&[42; 32]);
    migration_init(tee_seller::k1::PackageIds::from_hex(&hex::encode(init)).unwrap()).await;
}

async fn migration_init(packages: tee_seller::k1::PackageIds) {
    use client_node::{node, refused};
    let (url, served) = node(vec![refused("MESSAGE_REJECTED")]);
    let release = tempfile::tempdir().unwrap();
    for name in ["wallet.wasm", "wallet.descriptor"] {
        fs::write(release.path().join(name), b"another code").unwrap();
    }
    let acab = release.path().join("wallet.acab");
    let link = link(Fake::default(), |settings| {
        settings.packages = packages;
        settings.wallet_acab = acab;
        settings.nodes = vec![url];
    })
    .await;
    let seed: [u8; 32] = hex::decode(seed_hex()).unwrap().try_into().unwrap();
    let shared = tee_market_api::k1::shared_from_init(&GOSH, packages.as_ref()).unwrap();
    let wallet = descriptor(true).address(&shared);
    let funding = link.chain.wallet_init_funding();
    for (payload, reason) in [
        (uninitialized_payload(wallet, funding - 1), "holds"),
        (account_payload(wallet, &wallet_state(0)), "uninitialized"),
        (uninitialized_payload(wallet, funding), "the node's text"),
    ] {
        let accounts = BTreeMap::from([(account(&wallet), payload)]);
        link.fake.lock().unwrap().accounts = accounts;
        let refused = link.chain.init_wallet(descriptor(true), &seed).await;
        assert!(
            matches!(&refused, Err(SendError::Refused(text)) if text.contains(reason)),
            "{reason}: {refused:?}"
        );
    }
    let hash = tee_market_api::blake3::hash(b"another code");
    let code = tee_market_api::k1::selected_code(&[0x88; 32], &hash, &hash);
    let envelope = tee_market_api::wallet_account::multisig_deploy_body(
        &code,
        &shared,
        tee_market_api::Address(descriptor(true).owner),
        &descriptor(true).nonce,
        true,
    )
    .unwrap();
    assert_eq!(deployed_body(&served.join().unwrap()[0].1), envelope);
}

#[path = "support/client_node.rs"]
mod client_node;

/// K1: a new wallet gets its SHELL from the minter first and its Init once the SHELL is there; the
/// account at its address decides both, also when the node's answers are lost. Nothing is sent for
/// a wallet that is there, for another code or for less than the Init needs, and an Init that kept
/// its fee without a wallet is an error.
#[tokio::test]
async fn k1_a_wallet_is_created_with_the_minters_shell_and_its_own_init() {
    use base64::Engine as _;
    use client_node::{node, refused};
    const MINTER: [u8; 64] = [0x99; 64];
    // The node's own error leaves each send open.
    let (url, sent) = node(vec![refused("INTERNAL"); 3]);
    let link = link(Fake::default(), |settings| settings.nodes = vec![url]).await;
    let seed: [u8; 32] = hex::decode(seed_hex()).unwrap().try_into().unwrap();
    let wallet = wallet();
    let other = tee_market_api::k1::selected_code(&[0x89; 32], &[1; 32], &[2; 32]);
    let amount = link.chain.wallet_init_funding();
    let holds = |payload| {
        let accounts = BTreeMap::from([(account(&wallet), payload)]);
        link.fake.lock().unwrap().accounts = accounts;
    };
    let not_created = |created: Result<_, SendError>, reason: &str| {
        assert!(
            matches!(&created, Err(SendError::Refused(text)) if text.contains(reason)),
            "{reason}: {created:?}"
        );
    };
    let create = link
        .chain
        .create_wallet(descriptor(false), &seed, &other, &MINTER, amount - 1);
    not_created(create.await, "wallet code");
    let code = tee_market_api::k1::selected_code(&[0x88; 32], &[1; 32], &[2; 32]);
    let create = link
        .chain
        .create_wallet(descriptor(false), &seed, &code, &MINTER, amount - 1);
    not_created(create.await, "needs");
    assert!(link.fake.lock().unwrap().account_reads.is_empty());

    let wait = async |done: &dyn Fn() -> bool| {
        while !done() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let network = async {
        // The second read of the address follows the minter's call.
        wait(&|| link.fake.lock().unwrap().account_reads.len() > 1).await;
        holds(uninitialized_payload(wallet, amount));
        // The third read shows the money, and the fourth one has no Init yet: the wait goes on.
        wait(&|| link.fake.lock().unwrap().account_reads.len() > 3).await;
        holds(account_payload(wallet, &wallet_state(0)));
        std::future::pending::<()>().await;
    };
    let create = link
        .chain
        .create_wallet(descriptor(false), &seed, &code, &MINTER, amount);
    let created = tokio::select! {
        created = create => created,
        () = network => unreachable!(),
    };
    assert_eq!(created, Ok(wallet));
    let create = link
        .chain
        .create_wallet(descriptor(false), &seed, &code, &MINTER, amount);
    assert_eq!(create.await, Ok(wallet));

    holds(uninitialized_payload(wallet, amount));
    let reads = link.fake.lock().unwrap().account_reads.len();
    let network = async {
        wait(&|| link.fake.lock().unwrap().account_reads.len() > reads + 1).await;
        holds(uninitialized_payload(wallet, amount - 1));
    };
    let create = link
        .chain
        .create_wallet(descriptor(false), &seed, &code, &MINTER, amount);
    not_created(tokio::join!(create, network).0, "Init failed");

    let sent: Vec<(u8, Vec<u8>)> = sent
        .join()
        .unwrap()
        .iter()
        .map(|(_, request)| {
            let request: Value = serde_json::from_str(request).unwrap();
            let message = base64::engine::general_purpose::STANDARD
                .decode(request[0]["body"].as_str().unwrap())
                .unwrap();
            (message[1], message[48..112].to_vec())
        })
        .collect();
    // The flags of a signed call and of a signed deploy.
    assert_eq!(
        sent,
        [
            (1, MINTER.to_vec()),
            (3, wallet.to_vec()),
            (3, wallet.to_vec())
        ]
    );
}

/// K4, W1: the owner's key signs one message to its wallet for each move: the wallet's own upgrade,
/// and its `send` of the upgrade of the Boosts without money. The chain decides whether the wallet can pay.
#[tokio::test]
async fn k4_the_owner_moves_its_wallet_and_its_boosts_with_a_signed_message_each() {
    use base64::Engine as _;
    use client_node::{node, refused as unknown};
    use tee_market_api::{method, Encode as _, SendArgs};
    const BOOSTS: [u8; 64] = [0x99; 64];
    let (url, sent) = node(vec![unknown("INTERNAL"), unknown("INTERNAL")]);
    let link = link(Fake::default(), |settings| settings.nodes = vec![url]).await;
    let wallet = wallet();
    let code = tee_market_api::k1::selected_code(&[0x88; 32], &[1; 32], &[2; 32]);
    let nonce = std::time::UNIX_EPOCH.elapsed().unwrap().as_millis() as u64;
    let owner = seed_hex();
    let upgrade = async |shell, to, nonce| {
        let accounts = BTreeMap::from([(
            account(&wallet),
            funded_state(wallet, shell, &wallet_state(0)),
        )]);
        link.fake.lock().unwrap().accounts = accounts;
        let sent = link
            .chain
            .code_upgrade(owner.as_bytes(), nonce, to, &code)
            .await;
        sent.unwrap_err()
    };
    // Upgrades open no account. Even an empty wallet gets a native submission.
    for (balance, to, nonce) in [(0, wallet, nonce), (2_004, BOOSTS, nonce + 1)] {
        let lost = upgrade(balance, to, nonce).await;
        assert!(matches!(lost, SendError::Unknown { .. }), "{lost:?}");
    }

    let intent = [b"ACUG", &code.selected_code_id[..], &[1; 32], &[0; 4]].concat();
    let send = SendArgs {
        to: tee_market_api::Address(BOOSTS),
        method: method::CODE_UPGRADE,
        value: Vec::new(),
        fuel: tee_market_api::FUEL,
        body: intent.clone(),
    };
    let expected = [
        (method::CODE_UPGRADE, nonce, intent),
        (method::WALLET_SEND, nonce + 1, send.to_body()),
    ];
    for ((_, request), (method, nonce, body)) in sent.join().unwrap().iter().zip(expected) {
        let request: Value = serde_json::from_str(request).unwrap();
        let message = base64::engine::general_purpose::STANDARD
            .decode(request[0]["body"].as_str().unwrap())
            .unwrap();
        let number = |at: usize| u64::from_le_bytes(message[at..at + 8].try_into().unwrap());
        assert_eq!((number(8), number(32)), (method, nonce));
        assert_eq!(message[48..112], wallet);
        assert_eq!(message[112..144], wallet_key());
        assert_eq!(message[192..message.len() - 64], body);
    }
}

/// M introduction: an account is its dApp id with its account id: a served row of the followed
/// account id under another dApp is skipped, in the same page as the book's own row.
#[tokio::test]
async fn a_row_of_the_same_account_id_in_another_dapp_is_skipped() {
    let mut foreign = row("02", BOOK, "tee.offer.deleted", "b2", 11, json!([]));
    foreign["src_dapp_id"] = json!("5a".repeat(32));
    let own = row("03", BOOK, "tee.offer.stored", "b3", 12, json!([]));
    let endpoint = least_part(&own).unwrap();
    let list = price_list(&own).unwrap();
    let page = json!({"data": {"blockchain": {"avm_events": {
        "edges": [{"node": foreign}, {"node": own}, {"node": endpoint}, {"node": list}],
        "pageInfo": {"endCursor": "03-2", "hasNextPage": false}}}}});
    let fake = Fake {
        page: 1,
        rows: vec![
            row("01", BOOK, "tee.book.created", "b1", 10, json!([])),
            own.clone(),
        ],
        page_after: Some((account(&BOOK), "01", page)),
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let update = link.chain.next_events().await.unwrap();
    assert_eq!(
        names(&update.events),
        ["tee.book.created", "tee.offer.stored"]
    );
}
/// P1, P3: a filtered page still advances the cursor, including its last row.
#[tokio::test]
async fn seller_history_crosses_long_empty_pages_without_retaining_receipts() {
    let history = |long_history| Fake {
        long_history,
        rows: vec![
            row(
                "00100001",
                wallet(),
                "tee.machine",
                "b1",
                11,
                json!([
                    field("hw_identity", "data", json!(hex::encode([0; 32]))),
                    field("nitro_epoch", "u64", json!("1"))
                ]),
            ),
            row(
                "00100002",
                wallet(),
                "tee.machine",
                "b1",
                12,
                json!([
                    field("hw_identity", "data", json!(hex::encode([1; 32]))),
                    field("nitro_epoch", "u64", json!("2"))
                ]),
            ),
            row("00100003", BOOK, "tee.book.created", "b1", 13, json!([])),
        ],
        ..Default::default()
    };
    let mut long = link(history(true), |_| {}).await;
    let short = link(history(false), |_| {}).await;
    long.chain = long.chain.seller_program();

    use support::{
        books, config, miner_key, status, DEPLOY_FEE, MODEL, NOW, RELEASES, RENT_PER_DAY, TLS,
        VERIFIER,
    };
    use tee_seller::{Action, Fees, Identities, Seller};
    long.chain.restored_calls(&[]).await.unwrap();
    let read = long.chain.next_events().await.unwrap();
    let expected = short.chain.next_events().await.unwrap();
    assert_eq!(names(&read.events), names(&expected.events));
    assert_eq!(read.events.len(), 3);
    for (a, b) in read.events.iter().zip(&expected.events) {
        assert_eq!((&a.id, &a.data, a.source), (&b.id, &b.data, b.source));
    }
    let mut seller = Seller::new(
        Identities {
            wallet: wallet_id(),
            wallet_address: wallet(),
            miner: miner_key(),
            tls_spki_sha256: TLS,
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

    seller
        .check_clock((NOW - 1) * 1000, (NOW - 1) * 1000)
        .unwrap();
    seller.check_clock(NOW * 1000, NOW * 1000).unwrap();
    for event in read.events {
        seller.observe(event).unwrap();
    }
    seller
        .configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();
    seller.update_status(status(256, 4, true)).unwrap();
    assert!(seller.tick().iter().any(
        |a| matches!(a,Action::Wallet(call) if call.to==VERIFIER && call.method=="challenge")
    ));
    long.chain.follow(VERIFIER);
    long.fake.lock().unwrap().rows.push(row(
        "00100004",
        VERIFIER,
        "tee.challenge",
        "b1",
        NOW,
        json!([
            field(
                "caller",
                "address",
                json!(format!("{}:{}", dapp(&wallet()), account(&wallet())))
            ),
            field("nonce", "data", json!(hex::encode([0x83; 32]))),
            field("expires_at", "u64", json!((NOW + 600).to_string()))
        ]),
    ));
    let update = long.chain.next_events().await.unwrap();
    assert_eq!(names(&update.events), ["tee.challenge"]);
    for event in update.events {
        seller.observe(event).unwrap();
    }
    assert!(seller
        .tick()
        .iter()
        .any(|a| matches!(a,Action::Attest{nonce} if *nonce==[0x83;32])));
    seller
        .attested(json!({"nonce":hex::encode([0x83;32]),"evidence":"LOCAL TEST ATTESTATION"}))
        .unwrap();
    assert!(seller
        .tick()
        .iter()
        .any(|a| matches!(a,Action::Wallet(call) if call.to==VERIFIER && call.method=="verify")));
    long.fake.lock().unwrap().rows.push(row(
        "00100005",
        wallet(),
        "tee.wallet.sent",
        "b1",
        14,
        json!([field("nonce", "u64", json!("42"))]),
    ));
    assert_eq!(
        names(&long.chain.next_events().await.unwrap().events),
        ["tee.wallet.sent"]
    );
    assert!(long.chain.next_events().await.unwrap().events.is_empty());
}

/// P3, P10, P19: old calls come from sealed nonces, new ones from the
/// pinned cursor, even when both recovery and the initial view fail once.
#[tokio::test]
async fn wallet_recovery_keeps_the_boundary_across_failed_reads() {
    let outcome = |order, name, nonce: u64| {
        row(
            order,
            wallet(),
            name,
            "b1",
            support::NOW,
            json!([
                field("nonce", "u64", json!(nonce.to_string())),
                field(
                    "to",
                    "address",
                    json!(format!("{}:{}", dapp(&BOOK), account(&BOOK)))
                ),
                field("status", "u64", json!("1"))
            ]),
        )
    };
    let mut node = link(
        Fake {
            rows: vec![
                outcome("01", "tee.wallet.sent", 6),
                outcome("02", "tee.wallet.sent", 7),
                outcome("03", "tee.call.failed", 7),
                outcome("04", "tee.wallet.sent", 9),
            ],
            page: 1,
            ..Default::default()
        },
        |_| {},
    )
    .await;
    node.chain = node.chain.seller_program();
    node.fake.lock().unwrap().page_after = Some((
        account(&wallet()),
        "01",
        json!({"errors":[{"message":"Request timeout"}]}),
    ));
    assert!(node.chain.restored_calls(&[7, 8]).await.is_err());
    {
        let mut fake = node.fake.lock().unwrap();
        fake.page_after = None;
        fake.rows.push(outcome("05", "tee.call.failed", 9));
    }
    let old = node.chain.restored_calls(&[7, 8]).await.unwrap();
    assert_eq!(names(&old), ["tee.wallet.sent", "tee.call.failed"]);
    assert_eq!(
        old.iter()
            .map(|e| e.data["nonce"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [7, 7]
    );
    node.fake.lock().unwrap().fail_account = Some(account(&wallet()));
    assert!(node.chain.next_events().await.unwrap().events.is_empty());
    assert!(node.chain.incomplete());
    {
        let mut fake = node.fake.lock().unwrap();
        fake.fail_account = None;
        fake.rows.push(outcome("06", "tee.wallet.sent", 10));
        fake.rows.push(outcome("07", "tee.call.failed", 10));
    }
    node.chain.next_events().await.unwrap();
    let live = node.chain.next_events().await.unwrap();
    assert_eq!(
        names(&live.events),
        ["tee.call.failed", "tee.wallet.sent", "tee.call.failed"]
    );
    assert_eq!(live.events[0].data["nonce"], 9);
    assert!(node.chain.next_events().await.unwrap().events.is_empty());
    assert_eq!(
        node.fake
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|(_, r)| query(r).contains("last: 1")
                && r["variables"]["account"] == account(&wallet()))
            .count(),
        1
    );
}

/// B5, P1, P10: replay the same history through the full and seller views.
#[tokio::test]
async fn seller_book_replay_keeps_open_work_and_retires_ended_streams() {
    use support::{
        config, miner_key, status, DEPLOY_FEE, MODEL, NOW, RELEASES, RENT_PER_DAY, TLS, VERIFIER,
    };
    use tee_seller::{Fees, Identities, Seller};
    let book = k1::book(&PACKAGES, &GOSH, MODEL, 0);
    let stream = |id: u8| support::stream_address(book, id);
    let open = stream(1);
    let ended = stream(2);
    let address = |name, a: [u8; 64]| {
        field(
            name,
            "address",
            json!(format!("{}:{}", dapp(&a), account(&a))),
        )
    };
    let event = |order, name, fields| row(order, book, name, "b1", NOW, fields);
    let deployment = |stream| {
        let mut fields = support::deal_fields(stream);
        fields["seller_wallet"] = data(&wallet());
        json!([field(
            "terms",
            "data",
            support::pack(&fields)["terms"].clone()
        )])
    };
    let rates_of_deal = |deal| {
        let bytes = support::rates(&support::deal_fields(deal));
        json!([
            address("stream", deal),
            field("part", "u64", json!("1")),
            field("parts", "u64", json!("1")),
            field("rates", "data", bytes["rates"].clone())
        ])
    };
    let offer = |seller| {
        json!([
            address("seller_wallet", seller),
            field("signed_at", "u64", json!("1")),
            field("rates_sha256", "data", data(&[1; 32])),
            field("miner_pubkey", "data", data(&miner_key())),
            field(
                "provider",
                "data",
                data(&support::endpoint_digest(support::PROVIDER))
            )
        ])
    };
    let close = |deal| {
        let report = support::closed(deal, 1, 1, 5);
        json!([
            address("stream", deal),
            address("seller_wallet", wallet()),
            field("count", "u64", json!("1")),
            field("amount", "u128", json!("5")),
            field("commission", "u128", json!("0")),
            field("report_hash", "data", report["report_hash"].clone())
        ])
    };
    let mut registration = support::registration(NOW - 1, NOW + 600);
    registration["wallet_id"] = data(&wallet_id());
    registration["platform"] = data(b"tdx");
    let fields = registration
        .as_object()
        .unwrap()
        .iter()
        .map(|(key, value)| {
            if let Some(n) = value.as_u64() {
                field(key, "u64", json!(n.to_string()))
            } else {
                field(key, "data", value.clone())
            }
        })
        .collect::<Vec<_>>();
    let rows = vec![
        row(
            "01",
            wallet(),
            "tee.registration_v2",
            "b1",
            NOW,
            json!(fields),
        ),
        event(
            "02",
            "tee.book.created",
            json!([
                field(
                    "model_hash",
                    "data",
                    data(&<sha2::Sha256 as sha2::Digest>::digest(MODEL.as_bytes()))
                ),
                field("model_name", "data", data(MODEL.as_bytes())),
                field("flags", "u64", json!("0"))
            ]),
        ),
        event("03", "tee.offer.stored", offer(wallet())),
        event("04", "tee.offer.stored", offer(OTHER_WALLET)),
        event("05", "tee.stream.deployed", deployment(open)),
        event("05a", "tee.stream.rates", rates_of_deal(open)),
        event("06", "tee.stream.deployed", deployment(ended)),
        event("06a", "tee.stream.rates", rates_of_deal(ended)),
        event("07", "tee.request.closed", close(open)),
        event("08", "tee.request.closed", close(ended)),
        event(
            "09",
            "tee.stream.ended",
            json!([address("stream", ended), address("seller_wallet", wallet())]),
        ),
        row(
            "10",
            ended,
            "tee.stream.closing",
            "b1",
            NOW,
            json!([
                field("reason", "u8", json!("0")),
                field("requested_at", "u64", json!("999"))
            ]),
        ),
    ];
    let fixture = || Fake {
        rows: rows.clone(),
        ..Default::default()
    };
    let mut filtered = link(fixture(), |_| {}).await;
    filtered.chain = filtered.chain.seller_program();
    filtered.chain.restored_calls(&[]).await.unwrap();
    let full = link(fixture(), |_| {}).await;
    for node in [&filtered, &full] {
        node.chain.follow_book(book);
    }
    // M §3.1: the named end read is ahead of the paged Book read.
    // Accepting that cursor would lose the already skipped close at 08:
    // a refresh after 08 cannot return it.
    {
        let mut fake = filtered.fake.lock().unwrap();
        fake.page = 1;
        let edges = fake.rows[2..8]
            .iter()
            .map(|r| json!({"cursor":r["chain_order"],"node":r}))
            .collect::<Vec<_>>();
        fake.page_after = Some((
            account(&book),
            "02",
            json!({"data":{"blockchain":{"avm_events":{"edges":edges,"pageInfo":{"endCursor":"08","hasNextPage":false}}}}}),
        ));
    }
    assert_eq!(
        filtered.chain.next_events().await.err().unwrap(),
        "incomplete Book history"
    );
    filtered.fake.lock().unwrap().page_after = None;
    let read = filtered.chain.next_events().await.unwrap();
    let all = full.chain.next_events().await.unwrap();
    assert_eq!(
        names(&read.events),
        [
            "tee.registration_v2",
            "tee.book.created",
            "tee.offer.stored",
            "tee.stream.deployed",
            "tee.stream.rates",
            "tee.stream.deployed",
            "tee.stream.rates",
            "tee.request.closed",
            "tee.stream.ended"
        ]
    );
    assert_eq!(read.events[2].data["seller_wallet"], hex::encode(wallet()));
    assert_eq!(read.events[7].data["stream"], hex::encode(open));
    assert_eq!(all.events.len(), 12);
    let replay = |events: Vec<tee_seller::Event>| {
        let mut seller = Seller::new(
            Identities {
                wallet: wallet_id(),
                wallet_address: wallet(),
                miner: miner_key(),
                tls_spki_sha256: TLS,
                parameters: PARAMETERS,
                verifier: VERIFIER,
                book: support::books(&[(MODEL, book)]),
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
        seller
            .check_clock((NOW - 1) * 1000, (NOW - 1) * 1000)
            .unwrap();
        seller.check_clock(NOW * 1000, NOW * 1000).unwrap();
        // A close clears the first sealed invoice, an end clears all of
        // that stream's invoices. Only the second open invoice survives.
        let invoice = |stream, n| {
            json!({"stream":hex::encode(stream),"n":n,"method":"invoice",
            "cost":"5","sequence":n,"completed_ms":NOW*1000,"due":true,"settled":false,"nonce":7+n+if stream==ended {100} else {0},"signed":hex::encode([4;64]),"cert":support::certificate(stream,n,1)})
        };
        seller
            .restore_state(&json!({"unsent":[invoice(open,1),invoice(open,2),invoice(ended,1)]}))
            .unwrap();
        for event in events {
            seller.observe(event).unwrap();
        }
        seller
            .configure(&serde_json::to_vec(&config()).unwrap())
            .unwrap();
        seller.update_status(status(256, 4, true)).unwrap();
        let state = seller.take_state().unwrap();
        assert_eq!(state["unsent"].as_array().unwrap().len(), 1);
        assert_eq!(state["unsent"][0]["stream"], hex::encode(open));
        assert_eq!(state["unsent"][0]["n"], 2);
        (state, format!("{:?}", seller.tick()))
    };
    assert_eq!(replay(read.events), replay(all.events));
    let follows = async |deal| {
        filtered.fake.lock().unwrap().requests.clear();
        filtered.chain.next_events().await.unwrap();
        let fake = filtered.fake.lock().unwrap();
        fake.requests
            .iter()
            .any(|(_, r)| r["variables"]["account"] == account(&deal))
    };
    assert!(follows(open).await);
    assert!(!follows(ended).await);
    // A deal that ends later is read once more after its end and then no more.
    filtered.fake.lock().unwrap().rows.push(event(
        "11",
        "tee.stream.ended",
        json!([address("stream", open), address("seller_wallet", wallet())]),
    ));
    assert!(follows(open).await);
    assert!(follows(open).await);
    assert!(!follows(open).await);
}

/// A restart: the first view pins the wallet; it reads none of a long receipt history.
#[tokio::test]
async fn restart_pins_the_wallet_before_reading_registration_history() {
    let machine = |order: &str, chip: u8| {
        row(
            order,
            wallet(),
            "tee.machine",
            "b1",
            11,
            json!([
                field("hw_identity", "data", json!(hex::encode([chip; 32]))),
                field("nitro_epoch", "u64", json!("1"))
            ]),
        )
    };
    let mut node = link(
        Fake {
            long_history: true,
            rows: vec![machine("00100001", 0), machine("00100002", 1)],
            ..Default::default()
        },
        |_| {},
    )
    .await;
    node.chain = node.chain.seller_program();
    let read = node.chain.next_events().await.unwrap();
    let wallet_reads: Vec<_> = node
        .fake
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|(_, req)| query(req).contains("avm_events"))
        .filter(|(_, req)| req["variables"]["account"] == account(&wallet()))
        .map(|(_, req)| {
            (
                query(req).contains("last: 1"),
                req["variables"]["name"].clone(),
                req["variables"]["after"].clone(),
            )
        })
        .collect();
    assert_eq!(
        wallet_reads,
        [
            (true, Value::Null, Value::Null),
            (false, json!("tee.machine"), Value::Null),
            (false, json!("tee.registration_v2"), Value::Null)
        ]
    );
    assert_eq!(names(&read.events), ["tee.machine", "tee.machine"]);
    node.fake.lock().unwrap().rows.push(machine("00100003", 2));
    let read = node.chain.next_events().await.unwrap();
    assert_eq!(names(&read.events), ["tee.machine"]);
}

/// A first start with a wallet that has no event yet.
#[tokio::test]
async fn an_empty_wallet_delivers_each_later_seller_event_once() {
    let mut node = link(Fake::default(), |_| {}).await;
    node.chain = node.chain.seller_program();
    assert!(node.chain.restored_calls(&[]).await.unwrap().is_empty());
    assert!(node.chain.next_events().await.unwrap().events.is_empty());
    assert!(node.chain.next_events().await.unwrap().events.is_empty());
    let sent = |order: &str, name: &str| {
        row(
            order,
            wallet(),
            name,
            "b1",
            11,
            json!([field("nonce", "u64", json!("1"))]),
        )
    };
    for (order, name) in [
        ("01", "tee.received"),
        ("02", "tee.machine"),
        ("03", "tee.wallet.sent"),
        ("04", "tee.call.failed"),
        ("05", "tee.registration_v2"),
    ] {
        node.fake.lock().unwrap().rows.push(sent(order, name));
    }
    assert_eq!(
        names(&node.chain.next_events().await.unwrap().events),
        [
            "tee.machine",
            "tee.wallet.sent",
            "tee.call.failed",
            "tee.registration_v2"
        ]
    );
    node.fake
        .lock()
        .unwrap()
        .rows
        .push(sent("06", "tee.wallet.sent"));
    assert_eq!(
        names(&node.chain.next_events().await.unwrap().events),
        ["tee.wallet.sent"]
    );
}

#[tokio::test]
async fn three_full_wallet_pages_are_followed_by_only_the_two_new_events() {
    let events = [
        "tee.machine",
        "tee.wallet.sent",
        "tee.call.failed",
        "tee.registration_v2",
        "tee.wallet.sent",
        "tee.machine",
        "tee.registration_v2",
        "tee.call.failed",
    ];
    let entry = |index: usize| {
        let order = format!("{:04}", index + 1);
        row(
            &order,
            wallet(),
            events[index],
            "block",
            1_700_000_001,
            json!([field("nonce", "u64", json!((index + 1).to_string()))]),
        )
    };
    let mut node = link(
        Fake {
            newest: 1_700_000_000,
            page: 2,
            ..Fake::default()
        },
        |_| {},
    )
    .await;
    node.chain = node.chain.seller_program();
    assert!(node.chain.restored_calls(&[]).await.unwrap().is_empty());
    node.fake.lock().unwrap().rows.extend((0..6).map(entry));
    let first = node.chain.next_events().await.unwrap();
    assert_eq!(first.block_time_ms, 1_700_000_000_000);
    assert!(first.events.iter().all(|e| e.block_time == 1_700_000_001));
    assert_eq!(names(&first.events), events[..6]);
    let first_count = node.fake.lock().unwrap().requests.len();
    {
        let mut fake = node.fake.lock().unwrap();
        fake.rows.extend((6..8).map(entry));
        fake.newest += 1;
    }
    let second = node.chain.next_events().await.unwrap();
    assert_eq!(second.block_time_ms, 1_700_000_001_000);
    assert_eq!(names(&second.events), events[6..]);
    assert!(node.chain.next_events().await.unwrap().events.is_empty());
    let fake = node.fake.lock().unwrap();
    let queries = &fake.requests[first_count..];
    assert!(queries[0].1["query"]
        .as_str()
        .unwrap()
        .contains("blocks(last: 1)"));
    assert!(queries.iter().all(|(_, q)| {
        let op = q["query"].as_str().unwrap();
        op.contains("blocks(last: 1)") || op.contains("avm_events")
    }));
}

#[tokio::test]
async fn the_sellers_view_reads_no_block_signature_and_no_validator_list() {
    {
        let mut node = link(
            Fake {
                newest: 1_700_000_001,
                ..Fake::default()
            },
            |_| {},
        )
        .await;
        node.chain = node.chain.seller_program();
        assert!(node.chain.restored_calls(&[]).await.unwrap().is_empty());
        node.fake.lock().unwrap().rows.push(row(
            "0001",
            wallet(),
            "tee.machine",
            "block1",
            1_700_000_001,
            json!([]),
        ));
        let update = node.chain.next_events().await.unwrap();
        assert_eq!(names(&update.events), ["tee.machine"]);
        let fake = node.fake.lock().unwrap();
        assert!(fake.other_reads().iter().all(|op| *op == "blocks"));
        for (_, request) in &fake.requests {
            let query = request["query"].as_str().unwrap();
            assert!(!query.contains("bk_set") && !query.contains("signature"));
        }
    }
}

#[tokio::test]
async fn the_head_is_sampled_before_the_next_blocks_event_arrives() {
    let mut node = link(
        Fake {
            newest: 1_700_000_000,
            ..Fake::default()
        },
        |_| {},
    )
    .await;
    node.chain = node.chain.seller_program();
    assert!(node.chain.restored_calls(&[]).await.unwrap().is_empty());
    {
        let mut fake = node.fake.lock().unwrap();
        fake.requests.clear();
        fake.after_head = Some(row(
            "01",
            wallet(),
            "tee.machine",
            "B",
            1_700_000_001,
            json!([]),
        ));
    }
    let view = node.chain.next_events().await.unwrap();
    assert_eq!(view.block_time_ms, 1_700_000_000_000);
    assert_eq!(names(&view.events), ["tee.machine"]);
    assert_eq!(view.events[0].block_time, 1_700_000_001);
    let fake = node.fake.lock().unwrap();
    assert!(query(&fake.requests[0].1).contains("blocks(last: 1)"));
    assert!(fake
        .requests
        .iter()
        .skip(1)
        .any(|(_, q)| query(q).contains("avm_events")));
}

#[tokio::test]
async fn seller_restart_pages_only_the_required_result_suffix() {
    let newest = 300_000;
    let book = created_book().0;
    let stream = deal_of(book, DEAL);
    for opened in [10, 200_000, 299_997] {
        let (_, rows) = history(&[
            (11, "tee.offer.stored", json!([])),
            (12, "tee.offer.deleted", json!([])),
            (13, "tee.offer.stored", json!([])),
            (
                opened,
                "tee.stream.deployed",
                terms(stream, wallet(), OTHER_WALLET),
            ),
            (
                opened.max(200_001),
                "tee.stream.deployed",
                terms(deal_of(book, OTHER_DEAL), wallet(), OTHER_WALLET),
            ),
            (
                299_998,
                "tee.stream.deployed",
                terms(deal_of(book, [0x71; 64]), wallet(), OTHER_WALLET),
            ),
        ]);
        let fake = Fake {
            newest,
            rows,
            results: Some((
                book,
                100_000..300_000,
                json!([
                    address_field("stream", &stream),
                    address_field("seller_wallet", &wallet())
                ]),
            )),
            ..Fake::default()
        };
        let mut node = link(fake, |_| {}).await;
        node.chain = node.chain.seller_program();
        node.chain.follow_book(book);
        let events = viewed(&node, false).await;
        let count = |name| events.iter().filter(|e| e.name == name).count();
        assert_eq!(count("tee.stream.deployed"), 3);
        assert_eq!(count("tee.offer.stored"), 2);
        assert_eq!(count("tee.offer.deleted"), 1);
        // The last served second is 299999, even with a newer head.
        let expected = 300_000 - opened.min(newest - 1 - 1800).max(100_000);
        assert_eq!(count("tee.request.closed") as u64, expected);
        let pages = node
            .fake
            .lock()
            .unwrap()
            .event_reads()
            .iter()
            .filter(|v| v["account"] == account(&book) && v["name"].is_null())
            .count();
        // Each result has one part.
        assert_eq!(pages, (2 * expected + 7).div_ceil(1000) as usize);
        assert!(viewed(&node, false).await.is_empty());
    }
}

#[tokio::test]
async fn seller_restart_retries_the_suffix_and_delivers_racing_rows_once() {
    let (book, rows) = history(&[
        (40_000, "tee.offer.deleted", json!([])),
        (40_001, "tee.offer.stored", json!([])),
    ]);
    let fake = Fake {
        newest: 60_000,
        page: 1,
        rows,
        page_after: Some((
            account(&book),
            "00000400000",
            json!({"errors":[{"message":"Request timeout"}]}),
        )),
        ..Fake::default()
    };
    let mut node = link(fake, |_| {}).await;
    node.chain = node.chain.seller_program();
    node.chain.follow_book(book);
    let partial = node.chain.next_events().await.unwrap();
    assert!(node.chain.incomplete());
    assert!(partial.events.iter().all(|event| event.source != book));
    {
        let mut fake = node.fake.lock().unwrap();
        fake.page_after = None;
        fake.after_suffix = Some(row(
            "00000400020",
            book,
            "tee.offer.deleted",
            "b0",
            40_002,
            json!([]),
        ));
    }
    let events = viewed(&node, false).await;
    assert_eq!(
        names(&events),
        [
            "tee.book.created",
            "tee.offer.deleted",
            "tee.offer.stored",
            "tee.offer.deleted"
        ]
    );
    assert!(viewed(&node, false).await.is_empty());
}

#[tokio::test]
async fn seller_restart_a_sealed_outcome_ahead_of_the_pin_is_in_the_view_once() {
    let mut node = link(
        Fake {
            rows: vec![row("01", wallet(), "tee.machine", "b0", 1, json!([]))],
            ..Fake::default()
        },
        |_| {},
    )
    .await;
    node.chain = node.chain.seller_program();
    assert_eq!(names(&viewed(&node, false).await), ["tee.machine"]);
    let send = |order: &str, n: u64| {
        row(
            order,
            wallet(),
            "tee.wallet.sent",
            "b0",
            2,
            json!([field("nonce", "u64", json!(n.to_string()))]),
        )
    };
    node.fake.lock().unwrap().rows.push(send("02", 7));
    assert_eq!(
        names(&node.chain.restored_calls(&[7]).await.unwrap()),
        ["tee.wallet.sent"]
    );
    node.fake.lock().unwrap().rows.push(send("03", 8));
    // Its place in the view is that of every other event.
    let live = viewed(&node, false).await;
    let nonces: Vec<_> = live.iter().map(|event| &event.data["nonce"]).collect();
    assert_eq!(nonces, [7, 8]);
    assert!(viewed(&node, false).await.is_empty());
}

#[tokio::test]
async fn finalized_book_replay_survives_lag_and_same_block_page_boundaries() {
    // Sanitize the two recorded Book positions. Force both into one block
    // and cap responses at one edge, independently of the requested size.
    let first = row("01", BOOK, "tee.book.created", "b1", 10, json!([]));
    let last = row("02", BOOK, "tee.offer.deleted", "b1", 10, json!([]));
    let behind = Arc::new(Mutex::new(Fake {
        newest: 99,
        rows: vec![first.clone()],
        ..Fake::default()
    }));
    let ahead = Arc::new(Mutex::new(Fake {
        newest: 401,
        page: 1,
        rows: vec![first],
        ..Fake::default()
    }));
    let (url, root) = block_manager(behind.clone()).await;
    let (other, ca) = block_manager(ahead.clone()).await;
    let memory = Memory::new();
    let mut config = settings(url, root, &memory.0);
    config.roots.push(ca);
    config.block_managers.push(other);
    let chain = NetworkChain::new(config, &[BOOK], &[PARAMETERS]).unwrap();
    chain.bind_wallet(wallet()).unwrap();
    ahead.lock().unwrap().slow = Duration::from_millis(50);
    let initial = chain.next_events().await.unwrap();
    // The block already exists. Its second edge becomes visible only now.
    ahead.lock().unwrap().rows.push(last);
    let late = chain.next_events().await.unwrap();
    let quiet = chain.next_events().await.unwrap();
    let finalized = ["tee.book.created", "tee.offer.deleted"];
    assert_eq!(
        (
            names(&initial.events),
            names(&late.events),
            names(&quiet.events),
        ),
        (
            vec![finalized[0].to_owned()],
            vec![finalized[1].to_owned()],
            Vec::new(),
        ),
        "the faster stale source cannot omit or duplicate a finalized edge"
    );
    // Replay the complete observation on a cold cursor too.
    let rows = ahead.lock().unwrap().rows.clone();
    let replay = link(
        Fake {
            newest: 401,
            page: 1,
            rows,
            ..Fake::default()
        },
        |_| {},
    )
    .await;
    let update = replay.chain.next_events().await.unwrap();
    let reads = replay.fake.lock().unwrap().event_reads();
    let cursors: Vec<_> = reads
        .iter()
        .filter(|v| v["account"] == account(&BOOK))
        .map(|v| v["after"].clone())
        .collect();
    assert_eq!(
        (names(&update.events), cursors),
        (
            finalized.map(String::from).to_vec(),
            vec![Value::Null, json!("01")]
        ),
        "the cold replay must include the exclusive second page of the same block"
    );
}

#[tokio::test]
async fn deployed_buyer_wallet_cannot_be_topped_up_by_the_minter() {
    use client_node::node;
    let (url, sent) = node(vec![]);
    let link = link(Fake::default(), |settings| settings.nodes = vec![url]).await;
    let seed: [u8; 32] = hex::decode(seed_hex()).unwrap().try_into().unwrap();
    let wallet = wallet();
    let code = tee_market_api::k1::selected_code(&[0x88; 32], &[1; 32], &[2; 32]);
    let amount = link.chain.wallet_init_funding();
    // The initialized account has code but lacks the requested funding.
    link.fake
        .lock()
        .unwrap()
        .accounts
        .insert(account(&wallet), account_payload(wallet, &wallet_state(0)));
    let created = link
        .chain
        .create_wallet(descriptor(false), &seed, &code, &[0x99; 64], amount)
        .await;
    assert!(
        created == Ok(wallet) && sent.join().unwrap().is_empty(),
        "initialized wallet must bypass mint and Init"
    );
}

#[path = "network_chain/paid.rs"]
mod paid;

/// A Block Manager that takes a read and says nothing decides nothing, and a connection that ended
/// is opened again.
#[tokio::test]
async fn a_silent_block_manager_decides_nothing_and_is_asked_again() {
    tokio::join!(
        silence_decides_nothing(async |chain| chain.account_data(&BOOK).await.map(drop)),
        silence_decides_nothing(async |chain| chain.newest_block().await.map(drop)),
    );
}
async fn silence_decides_nothing(read: impl AsyncFn(&NetworkChain) -> Result<(), String>) {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let memory = Memory::new();
    let origin = format!("https://{}", silent.local_addr().unwrap());
    let mut settings = settings(origin, authority().0, &memory.0);
    settings.block_production_ms = 1_000;
    let chain = NetworkChain::new(settings, &[BOOK], &[PARAMETERS]).unwrap();
    let mut read = Box::pin(read(&chain));
    for _ in 0..3 {
        // The connection of the read, before its first health check; it ends with the round.
        tokio::select! {
            answer = &mut read => panic!("silence ended the read: {answer:?}"),
            socket = silent.accept() => drop(socket.unwrap()),
        }
    }
}

#[tokio::test]
async fn the_same_call_reaches_the_next_node_without_losing_a_possible_send() {
    let link = link(signing_wallet(), |s| s.nodes.push("https://second".into())).await;
    let dir = &link._memory.0;
    fs::write(dir.join("status"), "2").unwrap();
    let seed = seed_hex();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let send = || link.chain.wallet_send(seed.as_bytes(), nonce, close_call());
    let consumed = json!({"outcome":{"status":"consumed"}}).to_string();
    let refused = |message: &str| {
        json!({"outcome":{"status":"failed","http_status":200,"message_hash":"ab".repeat(32),
            "url":"https://second/v2/avm/messages",
            "error":{"code":"MESSAGE_REJECTED","message":message}}})
        .to_string()
    };
    let (mut one, mut other) = ("http://node.invalid:8600", "https://second");
    for (first, uncertain) in [
        (
            "GET http://node.invalid:8600/v2/avm/messages/abab: unexpected EOF",
            true,
        ),
        (
            r#"{"outcome":{"status":"failed","http_status":502,"message_hash":"ab","url":"https://queued/v2/avm/messages"}}"#,
            true,
        ),
        (
            r#"{"outcome":{"status":"refused","http_status":502}}"#,
            true,
        ),
        (
            r#"{"outcome":{"status":"refused","http_status":403,"error":{"code":"HTTP 403"}}}"#,
            true,
        ),
        (
            "POST http://node.invalid:8600/v2/avm/messages: Connection refused (os error 111)",
            false,
        ),
        (
            "POST http://node.invalid:8600/v2/avm/messages: failed to lookup address information",
            false,
        ),
        (
            "POST http://node.invalid:8600/v2/avm/messages: unexpected EOF",
            true,
        ),
        ("", true),
        (
            r#"{"outcome":{"status":"refused","http_status":429}}"#,
            false,
        ),
    ] {
        // The other node's `NonceReplay` can come from the copy that ran: it is no refusal then.
        for text in [None, Some("NonceReplay"), Some("MessageExpired")] {
            let last = text.map_or(consumed.clone(), refused);
            let diagnostic = first.starts_with("POST ") || first.starts_with("GET ");
            fs::write(dir.join("reason"), if diagnostic { first } else { "" }).unwrap();
            fs::write(dir.join("first"), if diagnostic { "" } else { first }).unwrap();
            fs::write(dir.join("reply"), last).unwrap();
            let result = send().await;
            let expected = match text {
                Some(text) if !uncertain => SendError::Refused(text.into()),
                _ => SendError::unknown(),
            };
            assert_eq!(result, Err(expected));
            let args = |name| fs::read_to_string(dir.join(name)).unwrap();
            let first = args("first-args").replace(one, other);
            assert!(args("args").contains(other));
            assert_eq!(
                first.split("--key").next(),
                args("args").split("--key").next()
            );
            // The next message starts at the node that answered last.
            (one, other) = (other, one);
        }
    }
}

/// The events new to a buyer's view after one more read, and the accounts that this read asked for.
async fn buyer_read(link: &Link, seen: &mut Vec<Vec<u8>>) -> (Vec<String>, Vec<Value>) {
    link.fake.lock().unwrap().requests.clear();
    let view = link.chain.next_spending_events(&wallet()).await.unwrap();
    let ids: std::collections::BTreeSet<_> = view.events.iter().map(|event| &event.id).collect();
    assert_eq!(ids.len(), view.events.len(), "applied twice");
    assert!(seen.iter().all(|id| ids.contains(id)), "lost");
    // A late event is in its place, not at the end.
    let mut new = view.events;
    new.retain(|event| !seen.contains(&event.id));
    seen.extend(new.iter().map(|event| event.id.clone()));
    let mut asked: Vec<Value> = link.fake.lock().unwrap().event_reads();
    asked.retain(|read| !read["account"].is_null());
    let mut asked: Vec<Value> = asked.iter().map(|read| read["account"].clone()).collect();
    asked.sort_by_key(|account| account.to_string());
    asked.dedup();
    (names(&new), asked)
}

/// 3.1, C11, B12: a buyer asks for no deal whose end it has read and for no seller without an offer
/// or an open deal, however many there were; it loses no event of them and applies none twice.
#[tokio::test]
async fn finished_deals_and_gone_sellers_cost_no_query() {
    let (book, _) = created_book();
    let deal = |id: u8| -> [u8; 64] { [&book[..32], &[id; 32]].concat().try_into().unwrap() };
    let address = |name, a: [u8; 64]| {
        let value = format!("{}:{}", dapp(&a), account(&a));
        field(name, "address", json!(value))
    };
    let of_book = |order: String, name, fields| row(&order, book, name, "b1", 10, fields);
    let opened = |order: String, id| {
        let terms = terms(deal(id), OTHER_WALLET, wallet());
        of_book(order, "tee.stream.deployed", terms)
    };
    let of_deal = |order: String, id, name| {
        let amount = json!([field("amount", "u128", json!("5"))]);
        row(&order, deal(id), name, "b1", 10, amount)
    };
    let ended = |order: String, id| {
        let fields = json!([
            address("stream", deal(id)),
            address("seller_wallet", OTHER_WALLET)
        ]);
        of_book(order, "tee.stream.ended", fields)
    };
    let offer = |order: String, name, signed_at: u64, expires_at: u64| {
        let fields = json!([
            address("seller_wallet", OTHER_WALLET),
            field("provider", "data", data(&[7; 32])),
            field("signed_at", "u64", json!(signed_at.to_string())),
            field("expires_at", "u64", json!(expires_at.to_string())),
        ]);
        of_book(order, name, fields)
    };
    let registered = |order: String| {
        row(
            &order,
            OTHER_WALLET,
            "tee.registration_v2",
            "b1",
            10,
            json!([]),
        )
    };
    let mut rows = vec![
        of_book("0000".into(), "tee.book.created", created_fields()),
        offer("0001".into(), "tee.offer.stored", 1, 900),
        registered("0002".into()),
    ];
    for id in 1..=30u8 {
        rows.push(opened(format!("01{id:02x}0"), id));
        rows.push(of_deal(format!("01{id:02x}1"), id, "tee.stream.funded"));
        rows.push(ended(format!("01{id:02x}2"), id));
    }
    let started = async |rows: Vec<Value>| {
        let fake = Fake {
            rows,
            ..Fake::default()
        };
        let link = link(fake, |settings| settings.block_production_ms = 100).await;
        link.chain.follow_book(book);
        link
    };
    let sorted = |accounts: &[[u8; 64]]| {
        let mut accounts: Vec<_> = accounts.iter().map(|a| json!(account(a))).collect();
        accounts.sort_by_key(|account| account.to_string());
        accounts
    };
    let own = [BOOK, book, PARAMETERS, wallet()];
    let with = |more: &[[u8; 64]]| sorted(&[&own[..], more].concat());

    let link = started(rows).await;
    let mut seen = Vec::new();
    let (first, _) = buyer_read(&link, &mut seen).await;
    let funded = first.iter().filter(|name| *name == "tee.stream.funded");
    assert_eq!(funded.count(), 30);
    // The next read is the last one of the deals; the offer has expired.
    buyer_read(&link, &mut seen).await;
    let idle = (Vec::<String>::new(), with(&[]));
    assert_eq!(buyer_read(&link, &mut seen).await, idle);

    let push = |row: Value| link.fake.lock().unwrap().rows.push(row);
    // The seller is back with a renewed registration, and a deal opens.
    push(registered("0200".into()));
    push(offer("0201".into(), "tee.offer.stored", 2, 5_000));
    push(opened("0202".into(), 31));
    push(of_deal("0203".into(), 31, "tee.stream.funded"));
    let (new, asked) = buyer_read(&link, &mut seen).await;
    assert_eq!(
        new,
        [
            "tee.registration_v2",
            "tee.offer.stored",
            "tee.stream.deployed",
            "tee.stream.funded"
        ]
    );
    assert_eq!(asked, with(&[deal(31), OTHER_WALLET]));
    // One read brings the end of this deal, the start of the next one and the end of the offer. The
    // Block Manager gave the first deal's last event only after its end.
    push(ended("0302".into(), 31));
    push(opened("0303".into(), 32));
    push(of_deal("0304".into(), 32, "tee.stream.funded"));
    push(offer("0305".into(), "tee.offer.deleted", 2, 0));
    assert_eq!(buyer_read(&link, &mut seen).await.0.len(), 4);
    push(of_deal("0301".into(), 31, "tee.stream.refunded"));
    let last = buyer_read(&link, &mut seen).await;
    assert_eq!(last.0, ["tee.stream.refunded"]);
    // The open deal still needs its seller's registration.
    push(registered("0400".into()));
    let (new, asked) = buyer_read(&link, &mut seen).await;
    assert_eq!(new, ["tee.registration_v2"]);
    assert_eq!(asked, with(&[deal(32), OTHER_WALLET]));
    let failed = json!([
        address("stream", deal(32)),
        field("amount", "u128", json!("5"))
    ]);
    push(of_book("0500".into(), "tee.stream.failed", failed));
    buyer_read(&link, &mut seen).await;
    buyer_read(&link, &mut seen).await;
    assert_eq!(buyer_read(&link, &mut seen).await, idle);

    // A restart reads the same events, each once, and then asks for as little.
    let rows = link.fake.lock().unwrap().rows.clone();
    let link = started(rows).await;
    let mut again = Vec::new();
    buyer_read(&link, &mut again).await;
    buyer_read(&link, &mut again).await;
    assert_eq!(buyer_read(&link, &mut again).await, idle);
    seen.sort();
    again.sort();
    assert_eq!(seen, again);
}

/// 3.1: a buyer reads its followed accounts once in 5 s, per block while it waits for the effect of
/// its own message, and again after one block when a read failed.
#[tokio::test]
async fn an_idle_buyer_reads_every_five_seconds() {
    let link = link(Fake::default(), |settings| {
        settings.block_production_ms = 100
    })
    .await;
    link.chain.waiting_for_effect(false);
    let me = wallet();
    let read = || link.chain.next_spending_events(&me);
    let asked = || link.fake.lock().unwrap().event_reads().len();
    read().await.unwrap();
    read().await.unwrap();
    link.fake.lock().unwrap().requests.clear();
    let mut next = Box::pin(read());
    tokio::time::pause();
    let early = tokio::time::timeout(Duration::from_millis(4_500), &mut next).await;
    assert!(early.is_err());
    assert_eq!(asked(), 0);
    tokio::time::resume();
    next.await.unwrap();
    assert_eq!(asked(), 3, "one query for each followed account");
    for (waiting, fail) in [(true, false), (false, true)] {
        link.chain.waiting_for_effect(waiting);
        link.fake.lock().unwrap().fail = fail;
        if fail {
            assert!(tokio::time::timeout(Duration::from_secs(9), read())
                .await
                .unwrap()
                .is_err());
        }
        link.fake.lock().unwrap().fail = false;
        let soon = Duration::from_secs(3);
        tokio::time::timeout(soon, read()).await.unwrap().unwrap();
    }
}

/// The chain link of `link` over two Block Managers.
async fn links(first: Fake, second: Fake) -> (Link, Arc<Mutex<Fake>>) {
    let second = Arc::new(Mutex::new(second));
    let (url, root) = block_manager(second.clone()).await;
    let link = link(first, |settings| {
        settings.block_managers.push(url);
        settings.roots.push(root);
        settings.block_production_ms = 20;
    })
    .await;
    (link, second)
}

/// The introduction, 3.1: a read goes on at the next Block Manager whatever the first one does
/// with it, from the same cursor: no event is lost and none is read twice.
#[tokio::test]
async fn a_read_goes_on_at_the_next_block_manager_from_the_same_cursor() {
    let rows = ["0000000901", "0000000902", "0000000903"]
        .map(|order| row(order, BOOK, "tee.offer.stored", "b1", 10, json!([])));
    for broken in [
        "gone", "429", "502", "errors", "null", "cut", "closed", "silent",
    ] {
        let first = Fake {
            rows: rows[..1].to_vec(),
            ..Fake::default()
        };
        let second = Fake {
            rows: rows[..2].to_vec(),
            ..Fake::default()
        };
        let (link, second) = links(first, second).await;
        assert_eq!(link.chain.next_events().await.unwrap().events.len(), 1);
        assert_eq!(second.lock().unwrap().event_reads().len(), 0, "{broken}");
        {
            let mut first = link.fake.lock().unwrap();
            match broken {
                "gone" => first.down_until = Some(Instant::now() + Duration::from_secs(3_600)),
                "429" => first.too_many = vec![Some("3600"); 100],
                kind => first.unanswered = vec![kind; 100],
            }
        }
        let read = link.chain.next_events().await.unwrap();
        assert_eq!(names(&read.events).len(), 1, "{broken}");
        second.lock().unwrap().rows = rows.to_vec();
        let read = link.chain.next_events().await.unwrap();
        assert_eq!(names(&read.events).len(), 1, "{broken}");
        assert!(link.chain.next_events().await.unwrap().events.is_empty());
    }
}

/// Block Manager AVM Event Index, Gaps: a cursor passes no blocks whose events the answering Block
/// Manager does not have without asking for them again while another one can have them. Blocks that
/// none has leave nothing missing.
#[tokio::test]
async fn a_cursor_passes_a_gap_only_when_no_block_manager_has_its_events() {
    let rows = ["0000000901", "0000000902", "0000000903"]
        .map(|order| row(order, BOOK, "tee.offer.stored", "b1", 10, json!([])));
    let fake = |rows: &[Value], gap| Fake {
        rows: rows.to_vec(),
        gap,
        ..Fake::default()
    };
    let gap = Some(("00000009015", "00000009025"));
    let gapped = [rows[0].clone(), rows[2].clone()];
    let (link, second) = links(fake(&rows[..1], None), fake(&gapped, gap)).await;
    // It is gone before the blocks of the gap.
    link.fake.lock().unwrap().newest = 901;
    assert_eq!(link.chain.next_events().await.unwrap().events.len(), 1);
    link.fake.lock().unwrap().down_until = Some(Instant::now() + Duration::from_secs(3_600));
    assert_eq!(link.chain.next_events().await.unwrap().events.len(), 1);
    assert!(link.chain.incomplete());
    assert!(link.chain.next_events().await.unwrap().events.is_empty());
    assert!(link.chain.incomplete());
    {
        let mut second = second.lock().unwrap();
        (second.rows, second.gap) = (rows.to_vec(), None);
    }
    assert_eq!(link.chain.next_events().await.unwrap().events.len(), 1);
    assert!(!link.chain.incomplete());
    assert!(link.chain.next_events().await.unwrap().events.is_empty());

    let (both, _second) = links(fake(&gapped, gap), fake(&gapped, gap)).await;
    assert_eq!(both.chain.next_events().await.unwrap().events.len(), 2);
    assert!(!both.chain.incomplete());
    let alone = self::link(fake(&gapped, gap), |_| {}).await;
    assert_eq!(alone.chain.next_events().await.unwrap().events.len(), 2);
    assert!(!alone.chain.incomplete());
}

/// 3.1: of the blocks that one Block Manager lacks the events come from the one that has them, also
/// when that one lacks others. While it is dead the other reads go on, and once it is back each of
/// the missing events comes once.
#[tokio::test]
async fn gaps_at_different_places_lose_no_event() {
    let rows = ["0000000901", "0000000902", "0000000903", "0000000904"]
        .map(|order| row(order, BOOK, "tee.offer.stored", "b1", 10, json!([])));
    let lacks = |at: usize, gap| {
        let mut rows = rows.to_vec();
        rows.remove(at);
        Fake {
            rows,
            gap: Some(gap),
            ..Fake::default()
        }
    };
    let first = || lacks(1, ("00000009015", "00000009025"));
    let second = || lacks(2, ("00000009025", "00000009035"));
    let (link, _second) = links(first(), second()).await;
    let read = link.chain.next_events().await.unwrap().events;
    assert_eq!(read.len(), 4);

    let (link, second) = links(first(), second()).await;
    second.lock().unwrap().down_until = Some(Instant::now() + Duration::from_secs(3_600));
    // This account began after the gap, so nothing of it is missing.
    let later = |order: &str, name| row(order, PARAMETERS, name, "b1", 10, json!([]));
    let began = later("0000000911", "avm.account.init");
    let first = later("0000000912", "tee.received");
    link.fake.lock().unwrap().rows.extend([began, first]);
    let mut read = Vec::new();
    for (at, book) in [("0000000913", 3), ("0000000914", 0)] {
        let soon = tokio::time::timeout(Duration::from_secs(5), link.chain.next_events());
        let events = soon.await.unwrap().unwrap().events;
        // Of the book all but the event in the gap.
        let of = |source| events.iter().filter(|event| event.source == source).count();
        assert_eq!((of(BOOK), of(PARAMETERS) > 0), (book, true));
        assert!(link.chain.incomplete());
        read.extend(events);
        let new = later(at, "tee.received");
        link.fake.lock().unwrap().rows.push(new);
    }
    let rows = link.fake.lock().unwrap().rows.clone();
    {
        let mut second = second.lock().unwrap();
        second.rows.extend(rows.into_iter().skip(3));
        second.down_until = None;
    }
    while link.chain.incomplete() {
        read.extend(link.chain.next_events().await.unwrap().events);
    }
    let of = |source| read.iter().filter(|event| event.source == source).count();
    assert_eq!((of(BOOK), of(PARAMETERS)), (4, 4));
    assert!(!link.chain.incomplete());
    assert!(link.chain.next_events().await.unwrap().events.is_empty());
}

/// 3.1: a gap of blocks that were already read at another Block Manager hides nothing, also of an
/// account without later events, so the reads go on without that one.
#[tokio::test]
async fn a_gap_read_elsewhere_before_hides_nothing() {
    let at = |order| row(order, BOOK, "tee.offer.stored", "b1", 10, json!([]));
    let whole = Fake {
        rows: vec![at("0000000901")],
        newest: 920,
        ..Fake::default()
    };
    let lacks = Fake {
        rows: vec![at("0000000901"), at("0000000930")],
        gap: Some(("00000009025", "00000009035")),
        newest: 910,
        ..Fake::default()
    };
    let (link, second) = links(whole, lacks).await;
    assert_eq!(link.chain.next_events().await.unwrap().events.len(), 1);
    link.fake.lock().unwrap().down_until = Some(Instant::now() + Duration::from_secs(3_600));
    second.lock().unwrap().newest = 940;
    assert_eq!(link.chain.next_events().await.unwrap().events.len(), 1);
    assert!(!link.chain.incomplete());
}

/// The introduction, 3.1: whatever one of two Block Managers does, at the start and later, the
/// other one suffices, and when neither gives a usable answer the reads go on once one does. Both
/// lack the events before the market's begin, as those of a network do that joined it later.
#[tokio::test]
async fn one_healthy_block_manager_always_suffices() {
    const KINDS: [&str; 10] = [
        "healthy", "gone", "behind", "403", "404", "400", "429", "502", "cut", "errors",
    ];
    let mut gosh = [0; 64];
    gosh[..32].copy_from_slice(&GOSH);
    gosh[32..].copy_from_slice(&GOSH);
    let init = row("0000000600", gosh, "avm.account.init", "b0", 5, json!([]));
    let offers = ["0000000901", "0000000902"]
        .map(|order| row(order, BOOK, "tee.offer.stored", "b1", 10, json!([])));
    let whole = || Fake {
        rows: [std::slice::from_ref(&init), &offers[..]].concat(),
        gap: Some(("", "0000000500")),
        ..Fake::default()
    };
    let becomes = |fake: &mut Fake, kind: &'static str| {
        // The requests that are open now still end at this server.
        let busy = fake.busy;
        *fake = whole();
        fake.busy = busy;
        match kind {
            "healthy" => {}
            "gone" => fake.down_until = Some(Instant::now() + Duration::from_secs(3_600)),
            "behind" => {
                fake.newest = 901;
                fake.rows.pop();
            }
            "429" => fake.too_many = vec![None],
            kind => fake.unanswered = vec![kind; 10_000],
        }
    };
    let case = async |first: &'static str, second: &'static str, running: bool| {
        let (link, other) = if running {
            let mut old = whole();
            (old.newest, _) = (901, old.rows.pop());
            let mut older = whole();
            (older.newest, _) = (901, older.rows.pop());
            links(old, older).await
        } else {
            links(whole(), whole()).await
        };
        let mut read = Vec::new();
        if running {
            read.extend(link.chain.next_events().await.unwrap().events);
            assert_eq!(read.len(), 1);
        }
        becomes(&mut link.fake.lock().unwrap(), first);
        becomes(&mut other.lock().unwrap(), second);
        let healthy = first == "healthy" || second == "healthy";
        let mut healed = healthy;
        let whole_read = async {
            while read.len() < 2 {
                let mut next = std::pin::pin!(link.chain.next_events());
                let early = tokio::time::timeout(Duration::from_millis(300), &mut next).await;
                if !std::mem::replace(&mut healed, true) {
                    becomes(&mut other.lock().unwrap(), "healthy");
                }
                let update = match early {
                    Ok(update) => update,
                    Err(_) => next.await,
                };
                match update {
                    Ok(update) => read.extend(update.events),
                    Err(error) => assert!(!healthy, "{first} {second} {running}: {error}"),
                }
            }
        };
        let done = tokio::time::timeout(Duration::from_secs(60), whole_read).await;
        assert!(done.is_ok(), "{first} {second} {running}");
        assert_eq!(read.len(), 2, "{first} {second} {running}");
    };
    for running in [false, true] {
        for first in KINDS {
            let cases = KINDS.map(|second| case(first, second, running));
            futures_util::future::join_all(cases).await;
        }
    }
}

/// A refusal says nothing about the chain: it goes to the caller only when every Block Manager
/// refuses the request, and the reads never move to one that refuses.
#[tokio::test]
async fn a_refusal_counts_only_when_every_block_manager_refuses() {
    let fake = |status, count| Fake {
        unanswered: vec![status; count],
        ..Fake::default()
    };
    let (link, second) = links(fake("403", 100), fake("404", 100)).await;
    let soon = Duration::from_secs(5);
    let read = tokio::time::timeout(soon, link.chain.next_events()).await;
    assert!(read.unwrap().is_err());
    // An account that a front does not know may be there.
    link.fake.lock().unwrap().unanswered.clear();
    second.lock().unwrap().unanswered = vec!["404"; 100];
    let absent = tokio::time::timeout(soon, link.chain.account_data(&BOOK)).await;
    assert_eq!(absent.unwrap(), Ok(None));
    link.fake.lock().unwrap().unanswered = vec!["404"; 100];
    let unknown = tokio::time::timeout(soon, link.chain.account_data(&BOOK)).await;
    assert!(unknown.unwrap().is_err());
}

/// 3.1: an answer that is of no use ends the read once every Block Manager was asked and none gave
/// a usable one. A dead one was asked, but when all are dead the read goes on.
#[tokio::test]
async fn an_answer_of_no_use_counts_once_every_block_manager_was_asked() {
    let fake = |status, count| Fake {
        unanswered: vec![status; count],
        ..Fake::default()
    };
    let soon = Duration::from_secs(5);
    let pairs = [
        ("errors", "own error"),
        ("own error", "403"),
        ("400", "null"),
    ];
    for (first, second) in pairs {
        let (link, _second) = links(fake(first, 10_000), fake(second, 10_000)).await;
        let read = tokio::time::timeout(soon, link.chain.account_data(&BOOK)).await;
        assert!(read.unwrap().is_err(), "{first} {second}");
        let (link, second) = links(fake(first, 10_000), Fake::default()).await;
        second.lock().unwrap().down_until = Some(Instant::now() + Duration::from_secs(3_600));
        let read = tokio::time::timeout(soon, link.chain.account_data(&BOOK)).await;
        assert!(read.unwrap().is_err(), "{first}");
        second.lock().unwrap().down_until = None;
        let read = async { while link.chain.account_data(&BOOK).await != Ok(None) {} };
        assert!(
            tokio::time::timeout(soon * 2, read).await.is_ok(),
            "{first}"
        );
        for fake in [&link.fake, &second] {
            fake.lock().unwrap().down_until = Some(Instant::now() + Duration::from_secs(3_600));
        }
        let read = link.chain.account_data(&BOOK);
        let early = tokio::time::timeout(Duration::from_secs(1), read).await;
        assert!(early.is_err(), "{first}");
    }
}

/// 3.1: while the second Block Manager is dead, an account whose events the first one never gives
/// holds up only itself.
#[tokio::test]
async fn one_failing_account_holds_up_only_itself_while_a_block_manager_is_dead() {
    let key = wallet_id();
    let release = sandbox_order::release();
    let service = tee_seller::sandbox::service_address(&release, &key).unwrap();
    let plain =
        |order: &str, source: [u8; 64], name: &str| row(order, source, name, "b0", 10, json!([]));
    let fake = || Fake {
        rows: vec![
            plain("0000000101", wallet(), "tee.received"),
            plain("0000000102", service, "tee.sandbox.funded"),
            plain("0000000103", BOOK, "tee.offer.deleted"),
        ],
        ..Fake::default()
    };
    for running in [false, true] {
        let (link, second) = links(fake(), fake()).await;
        link.chain.observe_seller(wallet(), &key, Some(&release));
        if running {
            link.chain.next_events().await.unwrap();
        }
        second.lock().unwrap().down_until = Some(Instant::now() + Duration::from_secs(3_600));
        {
            let mut fake = link.fake.lock().unwrap();
            fake.fail_account = Some(account(&service));
            fake.rows
                .push(plain("0000000105", BOOK, "tee.offer.deleted"));
        }
        let read = tokio::time::timeout(Duration::from_secs(20), link.chain.next_events()).await;
        let events = read.unwrap().unwrap().events;
        let of_book = events.iter().filter(|event| event.source == BOOK).count();
        assert_eq!(of_book, if running { 1 } else { 2 });
    }
}

/// 3.1: both Block Managers lack blocks inside the market's life, at different places, as those of
/// a network do. With one of them dead a buyer, and a program that reads one account, at its start
/// and running, get at once all that the other one has, and the missing event later, once and in
/// its place. An event after the gap says which part is missing.
#[tokio::test]
async fn with_one_block_manager_dead_every_reader_goes_past_a_gap_and_reads_it_later() {
    let mut rows = [
        ("0000000700", "avm.account.init"),
        ("0000000901", "tee.offer.deleted"),
        ("0000000915", "tee.offer.deleted"),
        ("0000000950", "tee.offer.deleted"),
    ]
    .map(|(order, name)| row(order, PARAMETERS, name, "b1", 10, json!([])));
    for (at, row) in rows.iter_mut().enumerate() {
        row["time"] = json!(10 + at);
    }
    let lacks = || Fake {
        rows: [&rows[..2], &rows[3..]].concat(),
        gap: Some(("0000000910", "0000000920")),
        ..Fake::default()
    };
    let other = || Fake {
        rows: rows.to_vec(),
        gap: Some(("0000000960", "0000000970")),
        ..Fake::default()
    };
    let soon = Duration::from_secs(20);
    let (link, second) = links(lacks(), other()).await;
    let dead = Some(Instant::now() + Duration::from_secs(3_600));
    second.lock().unwrap().down_until = dead;
    let buyer = async || {
        let view = link.chain.next_spending_events(&wallet()).await.unwrap();
        let times = view.events.iter().map(|event| event.block_time);
        times.collect::<Vec<_>>()
    };
    let one = async |after| {
        let read = link.chain.events(Some(&PARAMETERS), None, after);
        let (events, after) = read.await.unwrap();
        let times = events.into_iter().map(|event| event.time);
        (times.collect::<Vec<_>>(), after)
    };
    for _ in 0..2 {
        let read = tokio::time::timeout(soon, buyer()).await.unwrap();
        assert_eq!(read, [10, 11, 13]);
    }
    link.chain.take_missing();
    let (times, after) = tokio::time::timeout(soon, one(None)).await.unwrap();
    assert_eq!(times, [10, 11, 13]);
    // The next read begins where the gap does.
    assert_eq!(after.as_deref(), Some("0000000910"));
    assert_eq!(link.chain.take_missing().as_deref(), Some("0000000920"));
    assert_eq!(link.chain.take_missing(), None);
    let seller = wallet();
    let answers = link.chain.module_answers(&PARAMETERS, &seller, 10);
    let answers = tokio::time::timeout(soon, answers).await.unwrap();
    assert_eq!(answers.map(|answers| answers.len()), Ok(0));
    assert_eq!(link.chain.take_missing().as_deref(), Some("0000000920"));

    second.lock().unwrap().down_until = None;
    let later = async {
        while buyer().await.len() < 4 {}
        while one(after.clone()).await.0 != [12, 13] {}
    };
    tokio::time::timeout(soon, later).await.unwrap();
    assert_eq!(buyer().await, [10, 11, 12, 13]);
    link.chain.take_missing();
    let (times, after) = one(None).await;
    assert_eq!(times, [10, 11, 12, 13]);
    // It is at the gap of the second one, where the events end.
    assert_eq!(after.as_deref(), Some("0000000960"));
    assert_eq!(link.chain.take_missing(), None);

    // What was read while both were there is not missing when one dies.
    second.lock().unwrap().down_until = dead;
    assert_eq!(buyer().await.len(), 4);
    assert!(!link.chain.incomplete());
    assert!(one(after).await.0.is_empty());
    assert_eq!(link.chain.take_missing(), None);

    // A program that decides an authority takes no history with a missing part.
    let (link, second) = links(lacks(), other()).await;
    second.lock().unwrap().down_until = dead;
    let strict = link.chain.whole_history();
    let read = tokio::time::timeout(soon, strict.events(Some(&PARAMETERS), None, None)).await;
    assert!(read.unwrap().is_err());
}

/// P19, 3.1: a call whose `tee.wallet.sent` is among the missing events is not one that never ran,
/// though a later nonce is there: every program asks this one question before it sends again.
#[tokio::test]
async fn a_call_in_missing_events_is_not_known_to_have_never_run() {
    let sent = |order: &str, nonce: u64| {
        let to = format!("{}:{}", dapp(&BOOK), account(&BOOK));
        let fields = json!([
            field("nonce", "u64", json!(nonce.to_string())),
            field("to", "address", json!(to)),
        ]);
        row(
            order,
            wallet(),
            "tee.wallet.sent",
            "b1",
            nonce / 1000,
            fields,
        )
    };
    let rows = [
        sent("0000000901", 1_000_000),
        sent("0000000915", 2_000_000),
        sent("0000000950", 3_000_000),
    ];
    let first = Fake {
        rows: [&rows[..1], &rows[2..]].concat(),
        gap: Some(("0000000910", "0000000920")),
        ..Fake::default()
    };
    let second = Fake {
        rows: rows.to_vec(),
        ..Fake::default()
    };
    let (link, second) = links(first, second).await;
    second.lock().unwrap().down_until = Some(Instant::now() + Duration::from_secs(3_600));
    let never_ran = async |nonce| link.chain.never_ran(&wallet(), nonce, &BOOK).await;
    assert!(never_ran(2_000_000).await.is_err());
    // An event that is there still decides.
    assert_eq!(never_ran(1_000_000).await, Ok(false));
    second.lock().unwrap().down_until = None;
    let known = async { while never_ran(2_000_000).await.is_err() {} };
    let known = tokio::time::timeout(Duration::from_secs(20), known).await;
    assert!(known.is_ok());
    assert_eq!(never_ran(2_000_000).await, Ok(false));

    // A larger number still leaves this call open before expiry.
    assert_eq!(never_ran(2_500_000).await, Ok(false));
    for manager in [&link.fake, &second] {
        manager.lock().unwrap().accounts.insert(
            account(&wallet()),
            account_payload(wallet(), &wallet_state(3_000_000)),
        );
    }
    // After expiry the complete history still has no matching event.
    assert_eq!(never_ran(2_500_000).await, Ok(true));
}

/// 3.1: events since a time say nothing about those before it, so a gap before it stays missing.
#[tokio::test]
async fn an_empty_read_since_a_time_hides_no_older_gap() {
    let name = "tee.offer.deleted";
    let rows = [
        row("0000000700", BOOK, "avm.account.init", "b0", 6, json!([])),
        row("0000000915", BOOK, name, "b1", 10, json!([])),
    ];
    let first = Fake {
        rows: rows[..1].to_vec(),
        gap: Some(("0000000910", "0000000920")),
        gap_time: Some(10),
        ..Fake::default()
    };
    let second = Fake {
        rows: rows.to_vec(),
        ..Fake::default()
    };
    let (link, second) = links(first, second).await;
    let none = link.chain.events_since(&BOOK, name, 500).await.unwrap();
    assert!(none.is_empty());
    second.lock().unwrap().down_until = Some(Instant::now() + Duration::from_secs(3_600));
    let (read, _) = link
        .chain
        .events(Some(&BOOK), Some(name), None)
        .await
        .unwrap();
    assert!(read.is_empty());
    assert_eq!(link.chain.take_missing().as_deref(), Some("0000000920"));
}

/// 3.1: a Block Manager whose newest block is behind what was read takes over nothing before it
/// has that block: an account that is not there yet, or an event, would be missed.
#[tokio::test]
async fn a_block_manager_that_is_behind_waits_until_it_has_what_was_read() {
    let first = Fake {
        newest: 2_000,
        ..Fake::default()
    };
    let (link, second) = links(first, Fake::default()).await;
    link.chain.next_events().await.unwrap();
    link.fake.lock().unwrap().down_until = Some(Instant::now() + Duration::from_secs(3_600));
    let mut read = std::pin::pin!(link.chain.next_events());
    let early = tokio::time::timeout(Duration::from_millis(500), &mut read).await;
    assert!(early.is_err());
    {
        let mut second = second.lock().unwrap();
        assert!(second.event_reads().is_empty());
        second.newest = 2_000;
        second.rows = vec![row(
            "0000002000",
            BOOK,
            "tee.offer.stored",
            "b1",
            2_000,
            json!([]),
        )];
    }
    let read = read.await.unwrap();
    assert_eq!((read.block_time_ms, read.events.len()), (2_000_000, 1));
}

/// The messages of `network-call`, one to a line of `sent` beside the script. While `down-<node>`
/// is there that node takes no connection; with `lost-<node>` it takes one more message, whose
/// answer is lost, and then goes down.
const NODES_SDK: &str = r#"#!/bin/sh
dir=${0%/*}
node=${3#http://}
node=${node%%.*}
if [ -f "$dir/down-$node" ]; then echo "POST $3: Connection refused" >&2; exit 2; fi
printf '%s\n' "$*" >>"$dir/sent"
if [ -f "$dir/lost-$node" ]; then
  mv "$dir/lost-$node" "$dir/down-$node"; echo "POST $3: unexpected end of file" >&2; exit 2
fi
echo '{"outcome":{"status":"consumed"}}'
"#;

/// The clock of a simulated network: the runtime's, which `World::until` moves on.
struct WorldClock {
    base: u64,
    started: Instant,
    ahead_ms: std::sync::atomic::AtomicU64,
}

impl WorldClock {
    fn seconds(&self) -> u64 {
        self.base + self.started.elapsed().as_secs()
    }
}

impl tee_seller::GuestClock for WorldClock {
    fn monotonic_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
    fn now_ms(&self) -> u64 {
        self.base * 1000 + self.monotonic_ms() + self.ahead_ms.load(Ordering::SeqCst)
    }
    fn set_ms(&self, ms: u64) -> bool {
        let ahead = ms.saturating_sub(self.base * 1000 + self.monotonic_ms());
        self.ahead_ms.store(ahead, Ordering::SeqCst);
        true
    }
}

/// How a Block Manager stops.
#[derive(Clone, Copy)]
enum Stop {
    /// Its front answers 502.
    Gone,
    /// It answers and gets no new block.
    Old,
    /// It gets each block and calls itself ready, and every query is answered 502.
    NoGraphql,
}

/// What the stream contract of a deal keeps.
#[derive(Default)]
struct Sold {
    active: u64,
    closed: Vec<u64>,
    ended: bool,
}

/// The miner double of `World`: the answers it gave, by deal and number, whose end waits for
/// `finish`.
struct WorldMiner {
    answers: Mutex<Vec<([u8; 64], u64)>>,
    finish: tokio::sync::watch::Sender<bool>,
    keys: Mutex<BTreeMap<String, Value>>,
    clock: Arc<WorldClock>,
}

impl WorldMiner {
    async fn answer(self: Arc<Self>, request: axum::extract::Request) -> Response<Body> {
        let path = request.uri().path().to_owned();
        let query = request.uri().query().unwrap_or_default().to_owned();
        let seen = request.headers().get("miner-seq").cloned();
        let now = self.clock.seconds();
        let json = |value: Value| Response::new(Body::from(value.to_string()));
        match (request.method().as_str(), path.as_str()) {
            ("GET", "/v1/tool/data/wallet" | "/v1/tool/data/config") => {
                // T §10.4: a read that has seen this sequence waits for a greater one.
                if seen.is_some_and(|seen| seen == "1") {
                    std::future::pending::<()>().await;
                }
                let body = if path.ends_with("wallet") {
                    [wallet_id().as_slice(), seed_hex().as_bytes()].concat()
                } else {
                    support::config().to_string().into_bytes()
                };
                Response::builder()
                    .header("miner-seq", "1")
                    .body(Body::from(body))
                    .unwrap()
            }
            ("GET", "/v1/tool/data/policy") => {
                Response::builder().status(404).body(Body::empty()).unwrap()
            }
            ("GET", "/v1/status") => {
                let mut status = support::probed(256, 4, now);
                status["tool_data"] = json!({"seller": {"wallet": 1, "config": 1}});
                for (purpose, value) in &*self.keys.lock().unwrap() {
                    status["key_manifest"]["tools"]["seller"][purpose] = value.clone();
                }
                json(status)
            }
            ("PUT", "/v1/tool/admitted") => {
                let body = to_bytes(request.into_body(), 1 << 20).await.unwrap();
                json(support::admitted_answer(
                    &serde_json::from_slice(&body).unwrap(),
                ))
            }
            ("PUT", path) => {
                if let Some(purpose) = path.strip_prefix("/v1/tool/keys/") {
                    let body = to_bytes(request.into_body(), 1 << 20).await.unwrap();
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    let mut keys = self.keys.lock().unwrap();
                    keys.insert(purpose.to_owned(), body["value"].clone());
                }
                json(json!({"key_manifest_hash": hex::encode([0; 32])}))
            }
            ("POST", "/v1/offer") => {
                json(json!({"signed_at": now, "offer_sig": hex::encode([0; 64])}))
            }
            ("POST", "/v1/handover") => json(support::handover()),
            ("POST", "/v1/invoice") => {
                let body = to_bytes(request.into_body(), 1 << 20).await.unwrap();
                Response::new(Body::from(support::invoice_signer(body).await))
            }
            ("POST", "/v1/infer") => {
                let context = |stream, n| hex::encode(support::context(stream, n));
                let deals = (1..=9).map(World::deal);
                let (stream, n) = deals
                    .flat_map(|deal| (1..=9).map(move |n| (deal, n)))
                    .find(|(stream, n)| query.contains(&context(*stream, *n)))
                    .unwrap();
                let id = {
                    let mut answers = self.answers.lock().unwrap();
                    answers.push((stream, n));
                    answers.len()
                };
                let mut finish = self.finish.subscribe();
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<&str, std::io::Error>>(2);
                tokio::spawn(async move {
                    let _ = tx.send(Ok("data: {\"first\":1}\n\n")).await;
                    let _ = finish.wait_for(|finish| *finish).await;
                    let _ = tx.send(Ok("data: [DONE]\n\n")).await;
                });
                let body = futures_util::stream::unfold(rx, |mut rx| async {
                    rx.recv().await.map(|item| (item, rx))
                });
                Response::builder()
                    .header("content-type", "text/event-stream")
                    .header("miner-request-id", format!("{id:032x}"))
                    .body(Body::from_stream(body))
                    .unwrap()
            }
            ("GET", path) if path.starts_with("/v1/receipts/") => {
                let id = usize::from_str_radix(path.rsplit('/').next().unwrap(), 16).unwrap();
                let (stream, n) = self.answers.lock().unwrap()[id - 1];
                json(receipt(stream, n, id, now * 1000))
            }
            _ => json(json!({})),
        }
    }
}

/// T §10.7: the signed receipt of the answer `id`, for request `n` of `stream`.
fn receipt(stream: [u8; 64], n: u64, id: usize, at: u64) -> Value {
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    let payload = json!({
        "v": 1, "type": "receipt", "signer": hex::encode(support::miner_key()),
        "request_id": format!("{id:032x}"), "tool": "seller",
        "context": hex::encode(support::context(stream, n)), "profile": support::PROVIDER,
        "model": support::MODEL, "model_reported": "provider/model", "upstream_id": "fixture",
        "http_status": 200, "stream": true, "complete": true, "ended_by_seller": false,
        "certified": true, "input_tokens": 10, "cached_tokens": 0, "output_tokens": 5,
        "usage": null, "provenance": null, "request_sha256": hex::encode([0; 32]),
        "response_sha256": hex::encode([0; 32]), "started_at": at, "first_token_at": at,
        "finished_at": at, "certificate": support::certificate(stream, n, 1),
    });
    let payload = payload.to_string().into_bytes();
    let signed = [&b"tee-miner/v1/receipt\0"[..], &payload].concat();
    let digest = <sha2::Sha256 as sha2::Digest>::digest(signed);
    let sig = SigningKey::from_bytes(&support::MINER_SEED).sign(&digest);
    let payload = base64::engine::general_purpose::STANDARD.encode(payload);
    json!({"payload": payload, "sig": hex::encode(sig.to_bytes())})
}

fn decoded<T: tee_market_api::Decode>(reader: &mut tee_market_api::Reader) -> T {
    T::decode(reader).unwrap()
}

/// A network of two nodes and two Block Managers with a whole seller program: its messages run
/// once, and each Block Manager that is not stopped shows the result.
struct World {
    clock: Arc<WorldClock>,
    managers: [Arc<Mutex<Fake>>; 2],
    /// The Block Managers that get no new block.
    stopped: [bool; 2],
    sdk: tempfile::TempDir,
    rows: Vec<Value>,
    nonce: u64,
    accepted: std::collections::BTreeSet<u64>,
    lines: usize,
    step: Duration,
    /// The method, the receiver and the fields of each call that ran.
    ran: Vec<(&'static str, [u8; 64], Vec<u8>)>,
    /// The fields of the offer in the book.
    offer: Option<Value>,
    deals: BTreeMap<[u8; 64], Sold>,
    miner: Arc<WorldMiner>,
    tls: [u8; 32],
    buyer: reqwest::Client,
    address: std::net::SocketAddr,
    serving: tokio::task::JoinHandle<()>,
    _tools: support::SocketDirectory,
    _memory: Memory,
}

impl World {
    fn book() -> [u8; 64] {
        k1::book(&PACKAGES, &GOSH, support::MODEL, 0)
    }
    fn deal(id: u8) -> [u8; 64] {
        support::stream_address(Self::book(), id)
    }

    /// The seller program at a chain time `ago` before the host's time, with one offer sold as
    /// the deals 1 and 2.
    async fn start(ago: u64, change: impl FnOnce(&mut Settings)) -> Self {
        let host = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let clock = Arc::new(WorldClock {
            base: host.as_secs() - ago,
            started: Instant::now(),
            ahead_ms: Default::default(),
        });
        let sdk = tempfile::tempdir().unwrap();
        let path = sdk.path().join("sdk");
        fs::write(&path, NODES_SDK).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let managers = [(); 2].map(|()| Arc::new(Mutex::new(signing_wallet())));
        let (first, first_root) = block_manager(managers[0].clone()).await;
        let (second, second_root) = block_manager(managers[1].clone()).await;
        let memory = Memory::new();
        let mut settings = settings(first, first_root, &memory.0);
        settings.block_managers.push(second);
        settings.roots.push(second_root);
        settings.sdk = path;
        settings.nodes = ["first", "second"]
            .map(|node| format!("http://{node}.invalid:8600"))
            .to_vec();
        change(&mut settings);
        let contracts = [PARAMETERS, support::VERIFIER, support::RELEASES];
        let chain = NetworkChain::new(settings, &[], &contracts).unwrap();
        let chain = Arc::new(chain.seller_program());

        let miner = Arc::new(WorldMiner {
            answers: Mutex::default(),
            finish: tokio::sync::watch::Sender::new(false),
            keys: Mutex::default(),
            clock: clock.clone(),
        });
        let tools = support::socket_directory();
        let socket = tools.path().join("miner.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let double = miner.clone();
        let router = axum::Router::new()
            .fallback(move |request: axum::extract::Request| double.clone().answer(request));
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let tls = tee_seller::TlsIdentity::generate().unwrap();
        let (tls_hash, certificate) = (tls.spki_sha256(), tls.certificate_der());
        let seller = tee_seller::Seller::new(
            tee_seller::Identities {
                wallet: wallet_id(),
                wallet_address: wallet(),
                miner: support::miner_key(),
                tls_spki_sha256: tls_hash,
                parameters: PARAMETERS,
                verifier: support::VERIFIER,
                book: support::books(&[(support::MODEL, Self::book())]),
                releases: support::RELEASES,
                platform: "tdx".into(),
            },
            tee_seller::Fees {
                rent_per_day: support::RENT_PER_DAY,
                payout: 3,
                invoice_report: 0,
                work: 0,
                deploy: support::DEPLOY_FEE,
            },
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (ready, opened) = tokio::sync::oneshot::channel();
        let guest = clock.clone();
        let serving = tokio::spawn(async move {
            opened.await.unwrap();
            chain.bind_wallet(wallet()).unwrap();
            let mut seller = seller;
            for event in chain.next_events().await.unwrap().events {
                seller.observe(event).unwrap();
            }
            let runtime = tee_seller::Runtime::new(seller, socket, chain, tls, guest).unwrap();
            runtime.serve(listener).await.unwrap();
        });
        let buyer = reqwest::Client::builder()
            .no_proxy()
            .add_root_certificate(reqwest::Certificate::from_der(&certificate).unwrap())
            .identity(support::buyer_identity())
            .build()
            .unwrap();
        let mut world = Self {
            clock,
            managers,
            stopped: [false; 2],
            sdk,
            rows: Vec::new(),
            nonce: 0,
            accepted: Default::default(),
            lines: 0,
            step: Duration::from_millis(500),
            ran: Vec::new(),
            offer: None,
            deals: BTreeMap::new(),
            miner,
            tls: tls_hash,
            buyer,
            address,
            serving,
            _tools: tools,
            _memory: memory,
        };
        // P1, P4: restore the wallet and its existing registration before
        // the first dispatch, as Runtime::start does for a restored wallet.
        world.open();
        world.block();
        ready.send(()).unwrap();
        world
            .until("the first offer", |world| world.count("sell") == 1)
            .await;
        for id in [1, 2] {
            world.sell(id).await;
        }
        world
    }

    /// The registration of the seller and the events of the parameters and the book.
    fn open(&mut self) {
        let now = self.clock.seconds();
        let mut registration = support::registration(now, now + 86_400);
        registration["wallet_id"] = data(&wallet_id());
        registration["tls_spki_sha256"] = data(&self.tls);
        registration["platform"] = data(b"tdx");
        let fields = registration.as_object().unwrap().iter();
        let fields = fields.map(|(key, value)| match value.as_u64() {
            Some(number) => field(key, "u64", json!(number.to_string())),
            None => field(key, "data", value.clone()),
        });
        let fields = json!(fields.collect::<Vec<_>>());
        self.emit(wallet(), "tee.registration_v2", fields);
        for (event, name, value) in [
            ("tee.params.tuning", "tuning", support::tuning()),
            ("tee.params.market", "market", support::market()),
        ] {
            let value = data(value.to_string().as_bytes());
            self.emit(PARAMETERS, event, json!([field(name, "data", value)]));
        }
        self.emit(Self::book(), "tee.book.created", created_fields());
    }

    fn emit(&mut self, source: [u8; 64], name: &'static str, fields: Value) {
        let (now, at) = (self.clock.seconds(), self.rows.len());
        let row = row(
            &format!("{now:010}{at:04}"),
            source,
            name,
            "b1",
            now,
            fields,
        );
        self.rows.push(row);
    }

    /// Part `at` of the last event, its one part of this name.
    fn emit_part(&mut self, at: u32, name: &str, fields: Value) {
        let mut events = self.rows.iter().rev();
        let event = events.find(|row| !row["chain_order"].as_str().unwrap().contains('-'));
        let part = part(event.unwrap(), at, name, fields);
        self.rows.push(part);
    }

    /// A buyer's order makes the deal `id` from the stored offer, and the seller hands it over.
    async fn sell(&mut self, id: u8) {
        let (deal, now) = (Self::deal(id), self.clock.seconds());
        let mut fields = support::deal_fields(deal);
        fields["seller_wallet"] = data(&wallet());
        fields["tls_spki_sha256"] = data(&self.tls);
        fields["order_counter"] = json!(id);
        let terms = support::pack(&fields)["terms"].clone();
        let terms = json!([field("terms", "data", terms)]);
        self.emit(Self::book(), "tee.stream.deployed", terms);
        let rates = json!([
            field("rates", "data", support::rates(&fields)["rates"].clone()),
            address_field("stream", &deal),
            field("part", "u64", json!("1")),
            field("parts", "u64", json!("1")),
        ]);
        self.emit(Self::book(), "tee.stream.rates", rates);
        let amount = json!([field("amount", "u128", json!("1000000"))]);
        self.emit(deal, "tee.stream.funded", amount);
        let sold = Sold {
            active: now,
            ..Sold::default()
        };
        self.deals.insert(deal, sold);
        self.until("the handover of a new deal", |world| {
            world
                .ran
                .iter()
                .any(|(m, to, _)| *m == "handover" && *to == deal)
        })
        .await;
    }

    /// One block: the calls of the messages sent since run, and the running Block Managers show it.
    fn block(&mut self) {
        let sent = fs::read_to_string(self.sdk.path().join("sent")).unwrap_or_default();
        let whole = sent.rfind('\n').map_or("", |end| &sent[..end]);
        let lines: Vec<_> = whole.lines().skip(self.lines).collect();
        self.lines += lines.len();
        for line in lines {
            self.run(line);
        }
        let now = self.clock.seconds();
        let state = tee_market_api::WalletState {
            shared: tee_market_api::k1::shared_from_init(&GOSH, PACKAGES.as_ref()).unwrap(),
            key: wallet_id(),
            nonce: self.nonce,
            registration: None,
            machine: None,
            proven_hw: None,
            module: None,
            boosts_at: 0,
            boosts_portions: [0; 3],
            boosts_epoch: 0,
            boosts_offers: 0,
            boosts_deals: 0,
            boosts_counts_due: false,
            boosts_purchase_receipts: 0,
            pending_deployment: None,
            paid_deployment: None,
            migrate_boosts: false,
        };
        let state = encoded_wallet(state);
        let mut accounts =
            BTreeMap::from([(account(&wallet()), funded_state(wallet(), 1 << 80, &state))]);
        let book = Self::book();
        accounts.insert(account(&book), funded_state(book, 1 << 80, &[]));
        for (deal, sold) in &self.deals {
            let state = tee_market_api::StreamState {
                terms: extended_terms(),
                last_activity: sold.active,
                ends_at: 0,
                done: sold.ended,
                handover_sent: true,
                funded: 1,
                paid: 0,
                epoch: Default::default(),
                low: 0,
                window: [0; tee_market_api::WINDOW_BYTES],
                remaining_allocations: None,
            };
            let state = tee_market_api::Encode::to_bytes(&state);
            let state = [&[tee_market_api::ROLE_STREAM][..], &state].concat();
            accounts.insert(account(deal), funded_state(*deal, 1 << 80, &state));
        }
        if self.offer.is_none() {
            let book = Self::book();
            accounts.insert(
                account(&book),
                funded_state(book, 1 << 80, &empty_book_state()),
            );
        }
        for (manager, stopped) in self.managers.iter().zip(self.stopped) {
            if !stopped {
                let mut manager = manager.lock().unwrap();
                manager.rows.clone_from(&self.rows);
                if let Some((after, before)) = manager.gap {
                    manager.rows.retain(|row| {
                        let order = row["chain_order"].as_str().unwrap();
                        order <= after || order >= before
                    });
                }
                manager.accounts.clone_from(&accounts);
                (manager.newest, manager.state_s) = (now, now);
            }
        }
    }

    /// W1: replay protection concerns the exact message.
    fn run(&mut self, line: &str) {
        let words: Vec<_> = line.split(' ').collect();
        let after = |name: &str| {
            let at = words.iter().position(|word| *word == name).unwrap();
            words[at + 1]
        };
        let nonce = after("--nonce").parse().unwrap();
        if !self.accepted.insert(nonce) {
            return;
        }
        self.nonce = nonce;
        let hex = after("--args-json").trim_matches('"');
        let bytes = hex::decode(hex.strip_prefix("0x").unwrap()).unwrap();
        let number = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        let to: [u8; 64] = bytes[..64].try_into().unwrap();
        let method = number(64);
        let paid = bytes[72] == 1;
        let value = u128::from_le_bytes(bytes[80..96].try_into().unwrap());
        let value = if paid { value } else { 0 };
        // The money, the fuel and the two lengths stand before the fields.
        let fields = &bytes[76 + if paid { 20 } else { 0 } + 16 + 8..];
        let sent = json!([
            field("nonce", "u64", json!(nonce.to_string())),
            address_field("to", &to),
            field("value", "u128", json!(value.to_string())),
        ]);
        self.emit(wallet(), "tee.wallet.sent", sent);
        let name = [
            ("market.sell", "sell"),
            ("market.withdraw", "withdraw"),
            ("tee.stream.handover", "handover"),
            ("stream.invoice", "invoice"),
            ("stream.close", "close"),
        ];
        let name = name.into_iter().find(|(id, _)| method_id(id) == method);
        let name = name.map_or("other", |(_, name)| name);
        self.ran.push((name, to, fields.to_vec()));
        self.apply(name, to, fields);
    }

    /// What the book and the stream contracts do with a call (B2, B3, S3, S5, S9).
    fn apply(&mut self, name: &str, to: [u8; 64], fields: &[u8]) {
        let now = self.clock.seconds();
        let seller = address_field("seller_wallet", &wallet());
        match name {
            "sell" => {
                // G12: the proof hash and the registration, the rates, the endpoint, the text, the
                // slots with their backing, the expiry, the two times of the Boost and the signing.
                let mut reader = tee_market_api::Reader::new(&fields[32 + 113..]);
                let rates: tee_market_api::Rates = decoded(&mut reader);
                let rates = tee_market_api::Encode::to_bytes(&rates);
                let url: Vec<u8> = decoded(&mut reader);
                let text: Vec<u8> = decoded(&mut reader);
                let _: u32 = decoded(&mut reader);
                let _: u128 = decoded(&mut reader);
                let [expires_at, _, _, signed_at] = [(); 4].map(|()| decoded::<u64>(&mut reader));
                let hash = |bytes: &[u8]| data(&<sha2::Sha256 as sha2::Digest>::digest(bytes));
                let stored = json!([
                    seller,
                    field("signed_at", "u64", json!(signed_at.to_string())),
                    field("expires_at", "u64", json!(expires_at.to_string())),
                    field("miner_pubkey", "data", data(&support::miner_key())),
                    field("provider", "data", hash(&url)),
                    field("rates_sha256", "data", hash(&rates)),
                ]);
                let list = json!([
                    field("part", "u64", json!("1")),
                    field("parts", "u64", json!("1")),
                    field("data", "data", data(&[rates, text].concat())),
                ]);
                self.offer = Some(stored.clone());
                self.emit(to, "tee.offer.stored", stored);
                self.emit_part(2, "tee.offer.list", list);
            }
            "withdraw" => {
                if let Some(stored) = self.offer.take() {
                    self.emit(to, "tee.offer.deleted", stored);
                }
            }
            "handover" => {
                let handover = support::handover();
                let fields = handover.as_object().unwrap().iter();
                let fields = fields.map(|(key, value)| field(key, "data", value.clone()));
                let fields = json!(fields.collect::<Vec<_>>());
                self.emit(to, "tee.stream.handover", fields);
            }
            "invoice" => {
                // G12: the registration, the list and the signature; `last` ends an empty bill.
                let sold = self.deals.get_mut(&to).unwrap();
                if sold.ended {
                    return;
                }
                sold.active = now;
                let mut reader = tee_market_api::Reader::new(&fields[113..]);
                let list: tee_market_api::InvoiceList = decoded(&mut reader);
                if list.rows.is_empty() {
                    if fields.len() > 113 + 2 + 64 {
                        self.end(to);
                    } else {
                        let at = field("last_activity", "u64", json!(now.to_string()));
                        self.emit(to, "tee.stream.empty_invoice", json!([at]));
                    }
                    return;
                }
                sold.closed.extend(list.rows.iter().map(|row| row.n));
                let closed = json!([
                    address_field("stream", &to),
                    seller,
                    field("count", "u64", json!(list.rows.len().to_string())),
                    field("report_hash", "data", data(&[0; 32])),
                    field("commission", "u128", json!("0")),
                    field("amount", "u128", json!("5")),
                ]);
                let rows = json!([
                    field("part", "u64", json!("1")),
                    field("parts", "u64", json!("1")),
                    field("rows", "data", json!(support::rows(&list))),
                ]);
                self.emit(Self::book(), "tee.request.closed", closed);
                self.emit_part(1, "tee.request.rows", rows);
            }
            "close" => {
                // S5: anyone ends a deal whose seller was silent for so long.
                let sold = &self.deals[&to];
                if !sold.ended && now > sold.active + 1_200 {
                    self.end(to);
                }
            }
            _ => {}
        }
    }

    fn end(&mut self, deal: [u8; 64]) {
        self.deals.get_mut(&deal).unwrap().ended = true;
        let seller = address_field("seller_wallet", &wallet());
        let ended = json!([address_field("stream", &deal), seller]);
        self.emit(Self::book(), "tee.stream.ended", ended);
    }

    fn count(&self, method: &str) -> usize {
        self.ran.iter().filter(|(ran, ..)| *ran == method).count()
    }

    /// Lets the network and the program go on, their clock `step` for some milliseconds of the
    /// host's, until `seen` holds. Two hours of their time without it are a failure.
    async fn until(&mut self, what: &str, seen: impl Fn(&Self) -> bool) {
        let started = Instant::now();
        while !seen(self) {
            assert!(started.elapsed() < Duration::from_secs(7_200), "{what}");
            assert!(!self.serving.is_finished(), "the seller program ended");
            self.pass(self.step).await;
        }
    }

    async fn pass(&mut self, time: Duration) {
        self.block();
        tokio::time::sleep(Duration::from_millis(5)).await;
        tokio::time::pause();
        tokio::time::advance(time).await;
        tokio::time::resume();
    }

    /// The first bytes of the answer to request `n` of the deal `id`, which goes on.
    async fn ask(&self, id: u8, n: u64) -> reqwest::Response {
        let deal = Self::deal(id);
        let request = self
            .buyer
            .post(format!("https://{}/v1/chat/completions", self.address))
            .header("Tee-Deal", hex::encode(deal))
            .header("Tee-Request", n.to_string())
            .header("Tee-Sig", support::signature(deal))
            .json(&json!({"model": support::MODEL, "messages": [], "stream": true}));
        let mut answer = request.send().await.unwrap();
        if answer.status() != 200 {
            panic!("{:?}", answer.text().await);
        }
        assert!(answer.chunk().await.unwrap().is_some());
        answer
    }

    fn closed(&self, id: u8) -> &[u64] {
        &self.deals[&Self::deal(id)].closed
    }

    /// Nothing ran twice: one handover of each deal and one invoice of each request.
    fn once(&self) {
        let mut seen = std::collections::BTreeSet::new();
        for (method, to, fields) in &self.ran {
            let fields = match *method {
                "handover" => &[],
                // The number of the rows and the first one's `n`; an empty bill may come again.
                "invoice" if fields[113..115] != [0, 0] => &fields[113..123],
                _ => continue,
            };
            assert!(seen.insert((*method, *to, fields)), "{method} ran twice");
        }
    }

    fn node(&self, state: &str, node: &str) {
        fs::write(self.sdk.path().join(format!("{state}-{node}")), "").unwrap();
    }

    fn stop(&mut self, at: usize, how: Stop) {
        let mut manager = self.managers[at].lock().unwrap();
        match how {
            Stop::Gone => {
                manager.down_until = Some(Instant::now() + Duration::from_secs(1 << 30));
            }
            Stop::Old => manager.old = true,
            Stop::NoGraphql => manager.no_graphql = true,
        }
        self.stopped[at] = !matches!(how, Stop::NoGraphql);
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

/// The introduction, 3.1, D3: in the middle of an answer the first node takes one more message and
/// is gone, and the first Block Manager stops, for ever. The running deal goes on and a new one is
/// sold, by the same program and without a message that runs twice.
async fn the_first_of_two_stops(how: Stop) {
    let mut world = World::start(0, |_| {}).await;
    let answer = world.ask(1, 1).await;
    world.node("lost", "first");
    world.stop(0, how);
    world.miner.finish.send_replace(true);
    answer.bytes().await.unwrap();
    world
        .until("the invoice of the running answer", |world| {
            world.closed(1) == [1]
        })
        .await;
    let _ = world.ask(1, 2).await.bytes().await;
    world
        .until("the next invoice", |world| world.closed(1) == [1, 2])
        .await;
    world
        .until("the reads at the next Block Manager", |world| {
            !world.managers[1].lock().unwrap().account_reads.is_empty()
        })
        .await;
    // The next one fails for a moment: the reads come back to it, never to the first one only
    // because that calls itself ready.
    let reads = world.managers[0].lock().unwrap().account_reads.len();
    world.managers[1].lock().unwrap().unanswered = vec!["502"; 3];
    let sells = world.count("sell");
    world
        .until("a renewed offer", |world| world.count("sell") > sells)
        .await;
    world.sell(3).await;
    let _ = world.ask(3, 1).await.bytes().await;
    world
        .until("the invoice of the new deal", |world| {
            world.closed(3) == [1]
        })
        .await;
    assert_eq!(world.managers[0].lock().unwrap().account_reads.len(), reads);
    world.once();
}

/// 3.1, P8, P12, P15: while the events of some blocks are only at a Block Manager that is gone, the
/// running answer ends and is billed and an idle deal is closed; only new deals wait. Once it is
/// back, the missing events count once and the seller sells again.
#[tokio::test]
async fn events_that_come_later_stop_only_new_deals() {
    resume_deals(false).await;
}

#[tokio::test]
async fn send88_the_seller_sells_again_after_a_permanent_shared_gap() {
    resume_deals(true).await;
}

async fn resume_deals(common: bool) {
    let mut world = World::start(0, |_| {}).await;
    let answer = world.ask(1, 1).await;
    world.stop(1, Stop::Gone);
    let now = world.clock.seconds();
    let at = |seconds: u64| &*Box::leak(format!("{:010}", now + seconds).into_boxed_str());
    world.managers[0].lock().unwrap().gap = Some((at(1), at(60)));
    world.pass(Duration::from_secs(2)).await;
    world.miner.finish.send_replace(true);
    answer.bytes().await.unwrap();
    world
        .until("the invoice of the running answer", |world| {
            world.closed(1) == [1]
        })
        .await;
    for _ in 0..12 {
        world.pass(Duration::from_secs(30)).await;
    }
    let sells = world.count("sell");
    world
        .until("the close of the idle deal", |world| {
            world.deals[&World::deal(2)].ended
        })
        .await;
    assert_eq!(world.count("sell"), sells);
    world.stopped[1] = false;
    {
        let mut manager = world.managers[1].lock().unwrap();
        (manager.old, manager.down_until) = (false, None);
        if common {
            manager.gap = Some((at(1), at(60)));
        }
    }
    world
        .until("a renewed offer", |world| world.count("sell") > sells)
        .await;
    world.sell(3).await;
    let _ = world.ask(3, 1).await.bytes().await;
    world
        .until("the invoice of the new deal", |world| {
            world.closed(3) == [1]
        })
        .await;
    world.once();
}

#[tokio::test]
async fn deals_go_on_when_the_first_node_and_the_first_block_manager_die() {
    the_first_of_two_stops(Stop::Gone).await;
}

#[tokio::test]
async fn deals_go_on_when_the_first_block_manager_answers_and_gets_no_new_block() {
    the_first_of_two_stops(Stop::Old).await;
}

#[tokio::test]
async fn deals_go_on_when_the_first_block_manager_is_ready_and_answers_no_query() {
    the_first_of_two_stops(Stop::NoGraphql).await;
}

/// P19, S5, P8: every node and Block Manager is gone for longer than the life of a message and
/// than `stream_idle_s`. Once they are back, the same program sends the invoice of the answer that
/// ended meanwhile, closes the idle deals, renews its offer and sells again. The host's clock is
/// past the end of every message, so a node that is gone holds a message up for no real time.
#[tokio::test]
async fn the_seller_recovers_by_itself_from_an_outage_of_the_whole_network() {
    let mut world = World::start(86_400, |_| {}).await;
    let answer = world.ask(1, 1).await;
    for at in 0..2 {
        world.stop(at, Stop::Gone);
        world.node("down", ["first", "second"][at]);
    }
    world.miner.finish.send_replace(true);
    answer.bytes().await.unwrap();
    let (ran, sells) = (world.ran.len(), world.count("sell"));
    let gone = Instant::now();
    while gone.elapsed() < Duration::from_secs(3 * 3_600) {
        world.pass(Duration::from_secs(30)).await;
    }
    assert_eq!(world.ran.len(), ran);
    for at in 0..2 {
        world.stopped[at] = false;
        let mut manager = world.managers[at].lock().unwrap();
        (manager.old, manager.down_until) = (false, None);
        let node = ["first", "second"][at];
        fs::remove_file(world.sdk.path().join(format!("down-{node}"))).unwrap();
    }
    world
        .until("the invoice of the outage", |world| world.closed(1) == [1])
        .await;
    world
        .until("a renewed offer", |world| world.count("sell") > sells)
        .await;
    world.sell(3).await;
    let _ = world.ask(3, 1).await.bytes().await;
    world
        .until("the invoice of the new deal", |world| {
            world.closed(3) == [1]
        })
        .await;
    world.step = Duration::from_secs(1);
    world
        .until("the end of the idle deals", |world| {
            [1, 2].iter().all(|id| world.deals[&World::deal(*id)].ended)
        })
        .await;
    world.once();
}

/// 3.1: the client of a seller reads every 5 s while it waits for no message of its own, and it asks
/// for a Sandbox order no more once it has read the order after its close.
#[tokio::test]
async fn a_sellers_client_idles_and_asks_for_no_closed_order() {
    let release = sandbox_order::release();
    let terms = sandbox_records::Terms {
        seller_wallet: wallet(),
        ..sandbox_order::terms()
    };
    let order = |at: &str, nonce| {
        let (order, events) = sandbox_order::created_of(&release, terms.clone(), nonce);
        (order, sandbox_order::rows(at, &events))
    };
    let (closed, closed_rows) = order("01", 1);
    let (open, open_rows) = order("02", 2);
    let of_closed = |at: &str, name: &str| row(at, closed, name, "b1", 10, json!([]));
    let fake = Fake {
        rows: [closed_rows, open_rows].concat(),
        ..Fake::default()
    };
    let link = link(fake, |settings| settings.block_production_ms = 100).await;
    let me = (wallet(), wallet_id());
    link.chain.observe_seller(me.0, &me.1, Some(&release));
    // The names read and whether each order was asked for.
    let read = async || {
        link.fake.lock().unwrap().requests.clear();
        let new = names(&link.chain.next_events().await.unwrap().events);
        let asked = link.fake.lock().unwrap().event_reads();
        let asks = |order| asked.iter().any(|read| read["account"] == account(&order));
        (new, asks(closed), asks(open))
    };
    let created = tee_seller::sandbox::ORDER_FUNDED.to_owned();
    let terms = tee_seller::sandbox::ORDER_CREATED.to_owned();
    let init = "avm.account.init".to_owned();
    let opened = vec![
        init.clone(),
        terms.clone(),
        init,
        terms,
        created.clone(),
        created,
    ];
    assert_eq!(read().await, (opened, true, true));
    let push = |row| link.fake.lock().unwrap().rows.push(row);
    push(of_closed("04", tee_seller::sandbox::LEASE_CLOSED));
    let close = tee_seller::sandbox::LEASE_CLOSED.to_owned();
    assert_eq!(read().await, (vec![close], true, true));
    // A last read without an answer is no last read, and it finds a row that came late.
    link.fake.lock().unwrap().fail_account = Some(account(&closed));
    assert_eq!(read().await.0, Vec::<String>::new());
    link.fake.lock().unwrap().fail_account = None;
    push(of_closed("05", "tee.sandbox.refund_sent"));
    let late = "tee.sandbox.refund_sent".to_owned();
    assert_eq!(read().await, (vec![late], true, true));
    assert_eq!(read().await, (vec![], false, true));

    link.chain.waiting_for_effect(false);
    link.fake.lock().unwrap().requests.clear();
    let mut next = Box::pin(link.chain.next_events());
    let early = tokio::time::timeout(Duration::from_secs(3), &mut next).await;
    assert!(early.is_err());
    assert!(link.fake.lock().unwrap().event_reads().is_empty());
    link.chain.waiting_for_effect(true);
    let soon = tokio::time::timeout(Duration::from_secs(1), next).await;
    soon.unwrap().unwrap();
}

/// 3.1: an answer in hand waits for no silent Block Manager, and the next read takes what that one
/// gives, however soon it is.
#[tokio::test]
async fn an_answer_in_hand_waits_for_no_silent_block_manager() {
    let name = "tee.offer.deleted";
    let rows = [
        row("0000000700", BOOK, "avm.account.init", "b0", 6, json!([])),
        row("0000000915", BOOK, name, "b1", 10, json!([])),
    ];
    let first = |unanswered| Fake {
        rows: rows[..1].to_vec(),
        gap: Some(("0000000910", "0000000920")),
        unanswered,
        ..Fake::default()
    };
    let second = || Fake {
        rows: rows.to_vec(),
        mute: true,
        unanswered: vec!["silent"; 10_000],
        ..Fake::default()
    };
    // Far less than the pace of the idle view.
    let soon = Duration::from_secs(2);
    let (link, silent) = links(first(vec![]), second()).await;
    let read = async || {
        let read = link.chain.events(Some(&BOOK), Some(name), None);
        let read = tokio::time::timeout(soon, read).await;
        read.expect("the read waits").unwrap().0.len()
    };
    assert_eq!(read().await, 0);
    assert!(link.chain.take_missing().is_some());
    {
        let mut fake = silent.lock().unwrap();
        (fake.mute, fake.unanswered) = (false, vec![]);
    }
    let taken = async { while read().await == 0 {} };
    tokio::time::timeout(soon, taken).await.unwrap();
}

/// 3.1: a Block Manager that is there is waited for however late it answers. The seller has the
/// rows of the other one meanwhile and then the missing ones; the read of a whole history ends.
#[tokio::test]
async fn the_late_answer_of_a_slow_block_manager_ends_a_gap() {
    let rows = [
        ("0000000700", "avm.account.init"),
        ("0000000901", "tee.offer.deleted"),
        ("0000000915", "tee.offer.deleted"),
        ("0000000950", "tee.offer.deleted"),
    ]
    .map(|(order, name)| row(order, BOOK, name, "b1", 10, json!([])));
    let link = async |delay: Duration, slow_first: bool, health: Duration| {
        let quick = Fake {
            rows: [&rows[..2], &rows[3..]].concat(),
            gap: Some(("0000000910", "0000000920")),
            ..Fake::default()
        };
        let slow = Fake {
            rows: rows.to_vec(),
            delay,
            slow: delay,
            slow_health: health,
            ..Fake::default()
        };
        let (first, second) = if slow_first {
            (slow, quick)
        } else {
            (quick, slow)
        };
        let second = Arc::new(Mutex::new(second));
        let (url, root) = block_manager(second.clone()).await;
        let settings = |settings: &mut Settings| {
            settings.block_managers.push(url);
            settings.roots.push(root);
            settings.block_production_ms = 330;
        };
        (link(first, settings).await, second)
    };
    let seller = async |delay: Duration, slow_first: bool, health: Duration| {
        let (link, _second) = link(delay, slow_first, health).await;
        let begun = Instant::now();
        let (mut read, mut told) = (Vec::new(), false);
        let whole = async {
            while read.len() < 4 || link.chain.incomplete() {
                read.extend(link.chain.next_events().await.unwrap().events);
                if read.len() == 3 {
                    assert!(link.chain.incomplete());
                }
                // What the other one gave waits for nothing.
                let soon = begun.elapsed() < delay.max(Duration::from_secs(5));
                assert!(read.len() >= 3 && (read.len() == 4 || soon || told));
                told = true;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        let done = tokio::time::timeout(4 * delay + Duration::from_secs(10), whole).await;
        assert!(done.is_ok(), "{delay:?} {slow_first} {health:?}");
        assert_eq!(read.len(), 4, "{delay:?} {slow_first} {health:?}");
    };
    let strict = async |delay: Duration, slow_first: bool, health: Duration| {
        let (link, _second) = link(delay, slow_first, health).await;
        let strict = link.chain.whole_history();
        let read = strict.events(Some(&BOOK), None, None);
        let read = tokio::time::timeout(4 * delay + Duration::from_secs(10), read).await;
        let (events, _) = read.expect("the read waits").unwrap();
        assert_eq!(events.len(), 4, "{delay:?} {slow_first} {health:?}");
    };
    // One delay at a time: the files that a process can open are few.
    for delay in [50, 200, 2_000, 30_000].map(Duration::from_millis) {
        tokio::join!(
            seller(delay, false, Duration::ZERO),
            seller(delay, true, Duration::ZERO),
            seller(delay, false, delay),
            seller(delay, true, delay),
            strict(delay, false, Duration::ZERO),
            strict(delay, true, Duration::ZERO),
            strict(delay, false, delay),
            strict(delay, true, delay),
        );
    }
}

/// 3.1: one server gives an error for one Sandbox account, or for the state of one account. Whatever
/// the other one does, in each role, at the start and later: every other account goes on.
#[tokio::test(flavor = "multi_thread")]
async fn an_error_for_one_account_holds_up_no_other_whatever_the_second_server_does() {
    let key = wallet_id();
    let release = sandbox_order::release();
    let service = tee_seller::sandbox::service_address(&release, &key).unwrap();
    let plain =
        |order: &str, source: [u8; 64], name: &str| row(order, source, name, "b0", 10, json!([]));
    let fake = || Fake {
        rows: vec![
            plain("0000000101", wallet(), "tee.received"),
            plain("0000000102", service, "tee.sandbox.funded"),
            plain("0000000103", BOOK, "tee.offer.deleted"),
        ],
        ..Fake::default()
    };
    let far = Some(Instant::now() + Duration::from_secs(3_600));
    let becomes = |kind: &str, fake: &mut Fake| match kind {
        "good" => {}
        "slow" => {
            (fake.slow, fake.delay) = (Duration::from_millis(400), Duration::from_millis(400))
        }
        // It answers neither the reads nor the health check, or only the health check.
        "silent" => (fake.unanswered, fake.mute) = (vec!["silent"; 10_000], true),
        "stuck" => fake.unanswered = vec!["silent"; 10_000],
        "refusing" => fake.unanswered = vec!["closed"; 10_000],
        "502" => fake.down_until = far,
        _ => {
            fake.fail_account = Some(account(&service));
            fake.unavailable_state = Some(account(&OTHER_DEAL));
        }
    };
    let soon = Duration::from_secs(20);
    for kind in [
        "good", "slow", "silent", "stuck", "refusing", "502", "failing",
    ] {
        for (first, second) in [("failing", kind), (kind, "failing")] {
            for running in [false, true] {
                let case = format!("{first} {second} {running}");
                let (link, other) = links(fake(), fake()).await;
                link.chain.observe_seller(wallet(), &key, Some(&release));
                let mut read = Vec::new();
                if running {
                    read.extend(link.chain.next_events().await.unwrap().events);
                }
                becomes(first, &mut link.fake.lock().unwrap());
                becomes(second, &mut other.lock().unwrap());
                for fake in [&link.fake, &other] {
                    let deleted = plain("0000000105", BOOK, "tee.offer.deleted");
                    fake.lock().unwrap().rows.push(deleted);
                }
                let book = |read: &[tee_seller::Event]| {
                    read.iter().filter(|event| event.source == BOOK).count()
                };
                let whole = async {
                    while book(&read) < 2 {
                        read.extend(link.chain.next_events().await.unwrap().events);
                    }
                    // The next read has nothing new and ends too.
                    link.chain.next_events().await.unwrap();
                    link.chain.account_data(&OTHER_DEAL).await
                };
                let state = tokio::time::timeout(soon, whole).await;
                let state = state.unwrap_or_else(|_| panic!("{case}: the read waits"));
                assert!(state == Ok(None) || kind != "good", "{case}: {state:?}");
                assert_eq!(book(&read), 2, "{case}");
            }
        }
    }
}

/// P19, 3.1: a call that can be in events which every server lacks is not known to have never run;
/// a gap that is not between its neighbours says nothing about it.
#[tokio::test]
async fn a_call_in_events_that_every_server_lacks_is_not_known_to_have_never_run() {
    let sent = |order: &str, nonce: u64| {
        let to = format!("{}:{}", dapp(&DEAL), account(&DEAL));
        let fields = json!([
            field("nonce", "u64", json!(nonce.to_string())),
            field("to", "address", json!(to)),
            field("value", "u128", json!("0")),
        ]);
        row(order, wallet(), "tee.wallet.sent", "b1", 10, fields)
    };
    let init = row(
        "0000000700",
        wallet(),
        "avm.account.init",
        "b0",
        6,
        json!([]),
    );
    for (gap, known) in [
        (("0000000910", "0000000920"), false),
        (("0000000850", "0000000860"), false),
        (("0000000960", "0000000970"), false),
    ] {
        let fake = || Fake {
            rows: vec![init.clone(), sent("0000000901", 6), sent("0000000950", 8)],
            gap: Some(gap),
            ..Fake::default()
        };
        let (link, _second) = links(fake(), fake()).await;
        let ran = link.chain.executed(&wallet(), (7, &DEAL), 10).await;
        assert_eq!(ran.ok(), known.then_some(Some(false)), "{gap:?}");
    }
}

/// A shared hole costs one incomplete read. Later blocks still admit deals.
#[tokio::test]
async fn a_common_wallet_gap_allows_later_deals() {
    let rows = ["0000000700", "0000000901"]
        .map(|order| row(order, wallet(), "avm.account.init", "b0", 6, json!([])));
    let fake = || Fake {
        rows: rows.to_vec(),
        newest: 905,
        ..Fake::default()
    };
    let (link, second) = links(fake(), fake()).await;
    link.chain.next_events().await.unwrap();
    assert!(!link.chain.incomplete());
    for fake in [&link.fake, &second] {
        let mut fake = fake.lock().unwrap();
        fake.newest = 1_000;
        fake.gap = Some(("0000000910", "0000000920"));
        let later = row("0000000950", wallet(), "tee.received", "b1", 10, json!([]));
        fake.rows.push(later);
    }
    assert_eq!(link.chain.next_events().await.unwrap().events.len(), 1);
    assert!(link.chain.incomplete());
    link.chain.next_events().await.unwrap();
    assert!(link.chain.admission_ready());
    for fake in [&link.fake, &second] {
        let mut server = fake.lock().unwrap();
        server.newest += 600;
        server.rows.push(row(
            "0000000960",
            wallet(),
            "tee.received",
            "b2",
            11,
            json!([]),
        ));
    }
    assert_eq!(link.chain.next_events().await.unwrap().events.len(), 1);
    assert!(link.chain.admission_ready());
    for fake in [&link.fake, &second] {
        fake.lock().unwrap().gap = None;
    }
    link.chain.next_events().await.unwrap();
    assert!(!link.chain.incomplete());
}

/// Sandbox Security Protocol S2: a read of the whole history takes no answer that an earlier read
/// left behind, so it has every event that the servers have now.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_of_the_whole_history_takes_no_old_answer() {
    let of = |order: &str, name| row(order, BOOK, name, "b1", 10, json!([]));
    let mut rows = vec![
        of("0000000900", "avm.account.init"),
        of("0000000905", "tee.offer.stored"),
        of("0000000950", "tee.offer.stored"),
    ];
    let lacks = Fake {
        rows: rows.clone(),
        gap: Some(("0000000910", "0000000920")),
        ..Fake::default()
    };
    rows.insert(2, of("0000000915", "tee.offer.deleted"));
    let has = Fake {
        rows,
        delay: Duration::from_secs(1),
        // Its first copy gets its answer after a second; the connection of the second breaks.
        unanswered: vec!["answered", "answered", "answered", "closed"],
        ..Fake::default()
    };
    let (link, other) = links(lacks, has).await;
    let Link { chain, fake, .. } = link;
    let chain = chain.whole_history();
    assert!(chain.events(Some(&BOOK), None, None).await.is_err());
    tokio::time::sleep(Duration::from_secs(3)).await;
    for fake in [&fake, &other] {
        let new = of("0000000960", "tee.offer.stored");
        fake.lock().unwrap().rows.push(new);
    }
    let read = chain.events(Some(&BOOK), None, None).await.unwrap().0;
    assert_eq!(read.len(), 5);
}

/// 3.1: the events of the one account that only a slow server gives come with a later read.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_that_one_server_fails_comes_from_the_slow_one() {
    let key = wallet_id();
    let release = sandbox_order::release();
    let service = tee_seller::sandbox::service_address(&release, &key).unwrap();
    let plain =
        |order: &str, source: [u8; 64], name: &str| row(order, source, name, "b0", 10, json!([]));
    let fake = || Fake {
        rows: vec![
            plain("0000000101", wallet(), "tee.received"),
            plain("0000000102", service, "tee.sandbox.funded"),
        ],
        ..Fake::default()
    };
    for slow_first in [false, true] {
        let fails = Fake {
            fail_account: Some(account(&service)),
            ..fake()
        };
        let slow = Fake {
            slow: Duration::from_millis(400),
            delay: Duration::from_millis(400),
            ..fake()
        };
        let (first, second) = if slow_first {
            (slow, fails)
        } else {
            (fails, slow)
        };
        let (link, _second) = links(first, second).await;
        link.chain.observe_seller(wallet(), &key, Some(&release));
        let comes = async {
            loop {
                let events = link.chain.next_events().await.unwrap().events;
                if events.iter().any(|event| event.source == service) {
                    break;
                }
            }
        };
        let comes = tokio::time::timeout(Duration::from_secs(20), comes).await;
        assert!(comes.is_ok(), "slow first {slow_first}");
    }
}

/// 3.1: an answer counts however late it comes, also the state of one account: a new deal opens
/// from the state of its Book when one server gives an error for it and the other one needs more
/// than a block production time.
#[tokio::test(flavor = "multi_thread")]
async fn the_late_state_of_one_account_opens_its_new_deal() {
    let (stream, init, state) = extended_deal();
    let fake = Fake {
        accounts: BTreeMap::from([(account(&BOOK), account_payload(BOOK, &state))]),
        rows: vec![
            row(
                "0000000901",
                BOOK,
                "tee.stream.extended",
                "b1",
                100,
                json!([
                    field(
                        "stream",
                        "address",
                        json!(format!("{}:{}", dapp(&stream), account(&stream)))
                    ),
                    field("counter", "u64", json!("1")),
                    field("mask", "u64", json!("1")),
                    field(
                        "init_data_hash",
                        "data",
                        data(&tee_market_api::blake3::hash(&init))
                    ),
                ]),
            ),
            row(
                "0000000902",
                BOOK,
                "tee.offer.deleted",
                "b1",
                101,
                json!([]),
            ),
            row(
                "0000000903",
                PARAMETERS,
                "tee.params.tuning",
                "b1",
                102,
                json!([]),
            ),
            row(
                "0000000904",
                stream,
                "tee.stream.closing",
                "b1",
                103,
                json!([]),
            ),
        ],
        ..Fake::default()
    };
    let bad = Fake {
        unavailable_state: Some(account(&BOOK)),
        accounts: fake.accounts.clone(),
        rows: fake.rows.clone(),
        ..Fake::default()
    };
    let slow = Fake {
        delay: Duration::from_millis(100),
        ..fake
    };
    let (mut link, _other) = links(bad, slow).await;
    link.chain = link.chain.seller_program();
    link.chain.restored_calls(&[]).await.unwrap();
    let opens = async {
        loop {
            let events = link.chain.next_events().await.unwrap().events;
            if events
                .iter()
                .any(|event| event.name == "tee.stream.extended")
            {
                break;
            }
        }
    };
    let opens = tokio::time::timeout(Duration::from_secs(20), opens).await;
    assert!(opens.is_ok(), "the new deal never opens");
}

/// The event at `time` that `extended_deal` of `BOOK` gives.
fn extended_row(order: &str, time: u64) -> Value {
    let (stream, init, _) = extended_deal();
    let stream = format!("{}:{}", dapp(&stream), account(&stream));
    let hash = tee_market_api::blake3::hash(&init);
    let fields = json!([
        field("stream", "address", json!(stream)),
        field("counter", "u64", json!("1")),
        field("mask", "u64", json!("1")),
        field("init_data_hash", "data", data(&hash)),
    ]);
    row(order, BOOK, "tee.stream.extended", "b1", time, fields)
}

/// X1, 3.1: a state from before a deal says nothing about its opening. An answer that came late to a
/// read before the deal leaves the deal pending until a later state opens it.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_state_from_before_a_deal_does_not_decide_about_its_opening() {
    let (stream, _, state) = extended_deal();
    let opened = extended_row("0000000901", 200);
    let bad = Fake {
        unavailable_state: Some(account(&BOOK)),
        ..Fake::default()
    };
    // The Book before the deal: it has another state and no opening.
    let slow = Fake {
        delay: Duration::from_millis(100),
        accounts: BTreeMap::from([(account(&BOOK), account_payload(BOOK, &[0]))]),
        state_s: 200,
        ..Fake::default()
    };
    let (mut link, slow) = links(bad, slow).await;
    link.chain = link.chain.seller_program();
    link.chain.restored_calls(&[]).await.unwrap();
    // The read of another deal of the Book leaves its answer on the way.
    assert!(link.chain.opening_data(&BOOK).await.is_err());
    while !slow.lock().unwrap().account_reads.contains(&account(&BOOK)) {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    link.fake.lock().unwrap().rows.push(opened.clone());
    {
        let mut slow = slow.lock().unwrap();
        let after = BTreeMap::from([(account(&BOOK), account_payload(BOOK, &state))]);
        (slow.accounts, slow.state_s) = (after, 201);
        slow.rows.push(opened);
    }
    let opens = async {
        loop {
            let events = link.chain.next_events().await.unwrap().events;
            let mut events = events.into_iter();
            if let Some(event) = events.find(|event| event.name == "tee.stream.extended") {
                return event;
            }
        }
    };
    let event = tokio::time::timeout(Duration::from_secs(20), opens).await;
    let event = event.expect("the new deal never opens");
    assert_eq!(event.data["stream"], hex::encode(stream));
    assert!(
        event.data["s1"].is_string(),
        "the deal is given on without its opening"
    );
}

/// W1, X1, 3.1: a read that holds up nothing else waits for the Block Manager that needs more than a
/// block production time while the other one gives an error, and its answer is no older than the read.
#[tokio::test(flavor = "multi_thread")]
async fn a_state_that_only_its_reader_needs_waits_for_the_slow_block_manager() {
    let held = |shell| BTreeMap::from([(account(&DEAL), funded_payload(DEAL, shell))]);
    let bad = Fake {
        unavailable_state: Some(account(&DEAL)),
        ..Fake::default()
    };
    let slow = Fake {
        delay: Duration::from_millis(100),
        accounts: held(1),
        ..Fake::default()
    };
    let (link, slow) = links(bad, slow).await;
    let chain = &link.chain;
    let holds = |shell| Ok(Account::Initialized { shell });
    assert_eq!(chain.account(&DEAL).await, holds(1));
    // A read of one account among others leaves its answer on the way: no later read takes it.
    assert!(chain.contract_funds(&DEAL).await.is_err());
    tokio::time::sleep(Duration::from_millis(500)).await;
    slow.lock().unwrap().accounts = held(2);
    assert_eq!(chain.account(&DEAL).await, holds(2));
    let short = chain.transfer_shortfall(&DEAL, 100, false).await;
    assert_eq!(short.unwrap().unwrap().1, 2);
}

/// X1, 3.1: no read of a balance or a state takes the late answer to an earlier one, which can be
/// older than a payment; only a read of a deal's opening does.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_opening_of_a_deal_takes_a_late_state() {
    let held = |shell| BTreeMap::from([(account(&DEAL), funded_payload(DEAL, shell))]);
    let (link, slow) = links(Fake::default(), Fake::default()).await;
    let chain = &link.chain;
    let fails = |fails: bool, shell| {
        let mut bad = link.fake.lock().unwrap();
        bad.unavailable_state = fails.then(|| account(&DEAL));
        bad.accounts = held(shell);
        let mut slow = slow.lock().unwrap();
        (slow.accounts, slow.delay) = (held(shell), Duration::from_millis(100));
    };
    let late = Duration::from_millis(500);
    fails(true, 1);
    assert!(chain.account_rent(&DEAL).await.is_err());
    assert_eq!(chain.stream_balance(DEAL).await, None);
    assert!(chain.active_balance(DEAL).await.is_err());
    assert!(chain.native_account(DEAL).await.is_err());
    assert!(chain.account_data(&DEAL).await.is_err());
    assert!(chain.opening_data(&DEAL).await.is_err());
    tokio::time::sleep(late).await;
    fails(false, 2);
    let paid = Account::Initialized { shell: 2 };
    assert_eq!(chain.account(&DEAL).await, Ok(paid));
    assert_eq!(chain.contract_funds(&DEAL).await.unwrap().unwrap().0, 2);
    assert_eq!(chain.stream_balance(DEAL).await, Some(2));
    assert_eq!(chain.native_account(DEAL).await.unwrap().unwrap().shell, 2);
    fails(true, 2);
    assert_eq!(chain.opening_data(&DEAL).await, Ok(Some(Vec::new())));
}

#[tokio::test]
async fn p19_a_wallet_gap_on_both_servers_is_read_again_after_ten_minutes() {
    let fake = || Fake {
        rows: vec![row(
            "0000000901",
            wallet(),
            "avm.account.init",
            "b0",
            6,
            json!([]),
        )],
        newest: 905,
        ..Fake::default()
    };
    let (link, second) = links(fake(), fake()).await;
    link.chain.next_events().await.unwrap();
    for server in [&link.fake, &second] {
        let mut f = server.lock().unwrap();
        f.newest = 1_000;
        f.gap = Some(("0000000910", "0000000920"));
        f.rows.push(row(
            "0000000950",
            wallet(),
            "tee.received",
            "b2",
            10,
            json!([]),
        ));
    }
    link.chain.next_events().await.unwrap();
    for server in [&link.fake, &second] {
        let mut f = server.lock().unwrap();
        f.newest += 600;
        f.gap = None;
        f.rows.insert(
            1,
            row("0000000915", wallet(), "tee.received", "b1", 9, json!([])),
        );
    }
    let recovered = link.chain.next_events().await.unwrap();
    assert_eq!(
        recovered
            .events
            .iter()
            .filter(|e| e.block_time == 9)
            .count(),
        1
    );
    assert!(!link.chain.incomplete());
    assert!(link.chain.next_events().await.unwrap().events.is_empty());
}

/// Three independent calls with different nonces. A copy that arrived below
/// the accepted nonce has no send event of its own. Reconcile all three
/// concurrently from the same history, in every arrival order.
#[tokio::test]
async fn p19_parallel_calls_reconcile_in_every_nonce_order() {
    for arrival in [
        [7, 8, 9],
        [7, 9, 8],
        [8, 7, 9],
        [8, 9, 7],
        [9, 7, 8],
        [9, 8, 7],
    ] {
        let mut receipts = Vec::new();
        let mut effects = [false; 3];
        for (index, nonce) in arrival.into_iter().enumerate() {
            effects[nonce - 7] = true;
            let fields = json!([
                field("nonce", "u64", json!(nonce.to_string())),
                field(
                    "to",
                    "address",
                    json!(format!("{}:{}", dapp(&DEAL), account(&DEAL)))
                ),
                field("value", "u128", json!("0")),
            ]);
            receipts.push(row(
                &format!("{index:010}"),
                wallet(),
                "tee.wallet.sent",
                "b1",
                10,
                fields,
            ));
        }
        let manager = Fake {
            rows: receipts,
            ..Fake::default()
        };
        let link = link(manager, |_| {}).await;
        let wallet = wallet();
        let ran = |nonce| link.chain.executed(&wallet, (nonce, &DEAL), 10);
        let (a, b, c) = tokio::join!(ran(7), ran(8), ran(9));
        assert_eq!([a, b, c], effects.map(|ran| Ok(Some(ran))), "{arrival:?}");
    }
}

/// W1, P19: the present balance proves no refusal. The Wallet refused a call only if it kept its reserve and
/// neither money nor another call came in between; and only money that came since brings the call again.
#[tokio::test]
async fn w1_p19_a_call_that_met_no_money_or_no_block_goes_out_again() {
    let ended = (1_700_000_000 - 301) * 1000;
    let key = seed_hex();
    for (case, before, after, last, refused) in [
        ("the money came later", 1, 1_000, 0, false),
        ("the block was dropped", 1_000, 1_000, 0, false),
        (
            "another call had taken the money",
            1_000,
            900,
            ended - 1,
            false,
        ),
        ("the Wallet kept the reserve", 1_000, 999, 0, true),
    ] {
        let link = link(signing_wallet(), |settings| {
            settings.sdk = settings.key_dir.join("sdk");
        })
        .await;
        let dir = &link._memory.0;
        std::os::unix::fs::symlink(fake_sdk(), dir.join("sdk")).unwrap();
        let state = |shell: u128, last: u64, at: u64| {
            let shell = shell * tee_market_api::FEE_UNIT;
            let payload = with_shell(&account_payload(wallet(), &wallet_state(last)), shell);
            let mut fake = link.fake.lock().unwrap();
            fake.accounts.insert(account(&wallet()), payload);
            fake.state_s = at;
        };
        let goes = async |nonce: u64| {
            let reply = json!({"outcome":{"status":"consumed","http_status":200,"error":null,
                "message_hash":format!("{nonce:064x}")}});
            fs::write(dir.join("reply"), reply.to_string()).unwrap();
            let sent = link.chain.wallet_send(key.as_bytes(), nonce, close_call());
            matches!(sent.await, Err(SendError::Unknown { .. }))
        };
        state(before, 0, 1_700_000_000);
        assert!(goes(ended).await, "{case}");
        state(after, last, 1_700_000_000);
        let never = link.chain.never_ran(&wallet(), ended, &DEAL).await;
        assert_eq!(never, Ok(true), "{case}");
        assert_eq!(goes(ended + 1).await, !refused, "{case}");
        if refused {
            // A Block Manager that is behind still shows the money of before.
            state(before, last, 1_699_999_999);
            assert!(!goes(ended + 2).await);
            state(after, last, 1_700_000_001);
            assert!(!goes(ended + 3).await);
            state(before, last, 1_700_000_001);
            assert!(goes(ended + 4).await);
        }
    }
}
