//! The network chain link of `tee_seller::network` (`TEE_Market.md` introduction, 3.1, P10,
//! P13, P19, C2, C11, W1): the reads of the Block Manager's GraphQL, which a TLS server with
//! recorded answers stands in for, and the wallet's `send` through the AVM SDK, for which a shell
//! script stands in. The test against a network is off until the Block Manager read is pinned.

use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

use axum::body::{to_bytes, Body};
use ed25519_dalek::SigningKey;
use hyper::{body::Incoming, service::service_fn, Request, Response};
use serde_json::{json, Value};
use tee_event_proof::{Event, Inbound};
use tee_seller::{
    daughter_chain, k1, method_id,
    network::{Account, BookArtifacts, EventProof, NetworkChain, Settings, Start},
    sandbox, Chain, SendError, WalletCall,
};
use tokio::{net::TcpListener, time::Instant};

#[path = "../../../tests/sandbox/daughter_chain_events.rs"]
mod fx;
mod support;

const GOSH: [u8; 32] = [0x77; 32];
const PACKAGES: k1::PackageIds = k1::PackageIds::Legacy([0x88; 320]);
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
/// K1: the wallet of the key of `seed_hex`.
fn wallet() -> [u8; 64] {
    k1::wallet(&PACKAGES, &GOSH, &wallet_key())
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
    bytes.resize(312, 0);
    for value in [4096u64, 1200, 3600, 50, 1] {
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

/// A block as `block(hash)` serves it; the proof check is a double, so only its fields that the
/// chain link reads matter.
fn block(id: &str, height: u64) -> Value {
    json!({
        "block_id": id,
        "seq_no": height,
        "height": height,
        "thread_id": "0".repeat(68),
        "data": "",
        "block_merkle_tree_leaves": [],
        "attestations": [],
    })
}

/// The Block Manager's state and the requests it was sent.
struct Fake {
    long_history: bool,
    newest: u64,
    rows: Vec<Value>,
    blocks: BTreeMap<String, Value>,
    accounts: BTreeMap<String, String>,
    unavailable_state: Option<String>,
    /// The account reads, in order.
    account_reads: Vec<String>,
    updates: Vec<Value>,
    /// The most rows of an `avm_events` page, whatever the request asks for.
    page: usize,
    fail: bool,
    /// The account whose `avm_events` requests fail.
    fail_account: Option<String>,
    /// The event name whose `avm_events` requests over every emitter fail.
    fail_name: Option<&'static str>,
    /// The answer to the `avm_events` requests of one account that resume after a given row.
    page_after: Option<(String, &'static str, Value)>,
    /// The block whose next `block(hash)` request has this answer instead.
    block_answer: Option<(&'static str, Value)>,
    /// Rows archived just before the next named read of one account is answered.
    archived_before_named: Vec<Value>,
    /// A delay of the answer to `blocks(last: 1)`.
    slow: Duration,
    /// A delay of every other answer.
    delay: Duration,
    /// The requests being answered, and the most at one time.
    open: usize,
    most_open: usize,
    /// How many requests each round has: they are answered once all of them have come.
    rounds: Vec<usize>,
    /// What the requests asked for, in the order in which they came.
    came: Vec<String>,
    requests: Vec<(Instant, Value)>,
}

impl Default for Fake {
    fn default() -> Self {
        Self {
            long_history: false,
            newest: 1_000,
            rows: Vec::new(),
            blocks: BTreeMap::new(),
            accounts: BTreeMap::new(),
            unavailable_state: None,
            account_reads: Vec::new(),
            updates: Vec::new(),
            page: usize::MAX,
            fail: false,
            fail_account: None,
            fail_name: None,
            page_after: None,
            block_answer: None,
            archived_before_named: Vec::new(),
            slow: Duration::ZERO,
            delay: Duration::ZERO,
            open: 0,
            most_open: 0,
            rounds: Vec::new(),
            came: Vec::new(),
            requests: Vec::new(),
        }
    }
}

impl Fake {
    /// The variables of each `avm_events` request, in order.
    fn event_reads(&self) -> Vec<Value> {
        self.requests
            .iter()
            .filter(|(_, request)| query(request).contains("avm_events"))
            .map(|(_, request)| request["variables"].clone())
            .collect()
    }
    /// What the requests of each round asked for, sorted.
    fn asked(&self) -> Vec<Vec<String>> {
        let mut came = self.came.iter().cloned();
        let mut rounds: Vec<Vec<String>> = Vec::new();
        for size in &self.rounds {
            rounds.push(came.by_ref().take(*size).collect());
        }
        rounds.push(came.collect());
        rounds.iter_mut().for_each(|round| round.sort_unstable());
        rounds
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

/// What a request asks for: the newest block, a block, or the events of an account, all or those
/// of a name, after a row.
fn asks(request: &Value) -> String {
    let vars = &request["variables"];
    if let Some(block) = vars["hash"].as_str() {
        return format!("block {block}");
    }
    if vars.get("account").is_none() {
        return "newest".into();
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

/// The Block Manager's answer, with the paging of `blockchain { avm_events }` (Relay, ascending
/// `chain_order`, `after` exclusive), its `blocks(last: 1)`, `block(hash)` and `bkSetUpdates`.
fn answer(fake: &mut Fake, request: &Value) -> Value {
    fake.requests.push((Instant::now(), request.clone()));
    if fake.fail {
        return json!({"errors": [{"message": "Request timeout"}]});
    }
    let query = query(request);
    let vars = &request["variables"];
    if query.contains("blocks(last: 1)") {
        let node = json!({"gen_utime": fake.newest, "height": 9_300, "seq_no": 7_100});
        return json!({"data": {"blockchain": {"blocks": {"edges": [{"node": node}]}}}});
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
        let from = number("time_from: ");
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
        let matching: Vec<&Value> = fake
            .rows
            .iter()
            .filter(|row| {
                (vars["dapp"].is_null() || row["src_dapp_id"] == vars["dapp"])
                    && (vars["account"].is_null() || row["src_account"] == vars["account"])
                    && (vars["name"].is_null() || row["event_name"] == vars["name"])
                    && from.is_none_or(|from| row["time"].as_u64().unwrap() >= from)
                    && row["chain_order"].as_str().unwrap() > after
            })
            .collect();
        let edges: Vec<Value> = matching
            .iter()
            .take(page)
            .map(|row| json!({"cursor": row["chain_order"], "node": row}))
            .collect();
        let end = edges
            .last()
            .map_or(Value::Null, |edge| edge["cursor"].clone());
        return json!({"data": {"blockchain": {"avm_events": {
            "edges": edges,
            "pageInfo": {"endCursor": end, "hasNextPage": matching.len() > page},
        }}}});
    }
    if query.contains("block(hash") {
        let answer = fake.block_answer.take_if(|(id, _)| vars["hash"] == *id);
        if let Some((_, answer)) = answer {
            return answer;
        }
        let block = fake.blocks.get(vars["hash"].as_str().unwrap()).cloned();
        return json!({"data": {"blockchain": {"block": block}}});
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
            let (acceptor, fake) = (acceptor.clone(), fake.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(move |request: Request<Incoming>| {
                    let fake = fake.clone();
                    async move {
                        if request.uri().path() == "/v2/account" {
                            let account = request
                                .uri()
                                .query()
                                .unwrap_or_default()
                                .split('&')
                                .find_map(|part| part.strip_prefix("account_id="))
                                .unwrap_or_default();
                            let mut state = fake.lock().unwrap();
                            state.account_reads.push(account.to_owned());
                            if state.unavailable_state.as_deref() == Some(account) {
                                return Ok(Response::builder()
                                    .status(503)
                                    .body(Body::empty())
                                    .unwrap());
                            }
                            return Ok(match state.accounts.get(account) {
                                Some(boc) => Response::new(Body::from(
                                    json!({"boc":boc,"state_timestamp":1_700_000_000_123u64})
                                        .to_string(),
                                )),
                                None => {
                                    Response::builder().status(404).body(Body::empty()).unwrap()
                                }
                            });
                        }
                        assert_eq!(request.uri().path(), "/graphql");
                        let body = to_bytes(Body::new(request.into_body()), 1 << 20)
                            .await
                            .unwrap();
                        let request: Value = serde_json::from_slice(&body).unwrap();
                        let round = {
                            let mut fake = fake.lock().unwrap();
                            fake.came.push(asks(&request));
                            let mut ends = fake.rounds.iter().scan(0, |end, size| {
                                *end += size;
                                Some(*end)
                            });
                            ends.find(|end| *end >= fake.came.len()).unwrap_or(0)
                        };
                        while fake.lock().unwrap().came.len() < round {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        let delay = {
                            let mut fake = fake.lock().unwrap();
                            fake.open += 1;
                            fake.most_open = fake.most_open.max(fake.open);
                            if query(&request).contains("blocks(last: 1)") {
                                fake.slow
                            } else {
                                fake.delay
                            }
                        };
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        let reply = {
                            let mut fake = fake.lock().unwrap();
                            fake.open -= 1;
                            answer(&mut fake, &request)
                        };
                        Ok::<_, std::convert::Infallible>(Response::new(Body::from(
                            reply.to_string(),
                        )))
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

/// The proof check, a double that records what it was given.
#[derive(Default)]
struct Proof {
    refuses: AtomicBool,
    /// Each row checked, with its block.
    checked: Mutex<Vec<(Value, Value)>>,
    /// GOSH Sandbox §2: the proven event and inbound message of a row, by its `tx_hash`.
    messages: Mutex<BTreeMap<String, (Event, Inbound)>>,
    /// The authenticated native callback request handler, not a row field.
    handlers: Mutex<BTreeMap<String, u64>>,

    /// The method id and body of the linked input that the proof gives.
    input: Mutex<Option<(u64, Vec<u8>)>>,
}

impl EventProof for Proof {
    fn prove_message(&self, row: &Value, block: &Value) -> Option<(Event, Inbound)> {
        if !self.holds(row, block) {
            return None;
        }
        let messages = self.messages.lock().unwrap();
        let (event, input) = messages.get(row["tx_hash"].as_str()?)?.clone();
        // Another event of the same transaction, whose input is the same.
        if row["event_name"] != event.event_name {
            return Some((serde_json::from_value(row.clone()).unwrap(), input));
        }
        Some((event, input))
    }
    fn prove_message_with_handler(
        &self,
        row: &Value,
        block: &Value,
    ) -> Option<(Event, Inbound, Option<u64>)> {
        let (event, input) = self.prove_message(row, block)?;
        let handler = self
            .handlers
            .lock()
            .unwrap()
            .get(row["tx_hash"].as_str()?)
            .copied();
        Some((event, input, handler))
    }
    fn linked_input(&self, row: &Value, block: &Value) -> Option<(u64, Vec<u8>)> {
        if !self.holds(row, block) {
            return None;
        }
        self.input.lock().unwrap().clone()
    }
}

impl Proof {
    fn holds(&self, row: &Value, block: &Value) -> bool {
        let checked = (row.clone(), block.clone());
        self.checked.lock().unwrap().push(checked);
        !self.refuses.load(Ordering::SeqCst)
    }
    fn rows(&self) -> Vec<Value> {
        let checked = self.checked.lock().unwrap();
        checked.iter().map(|(row, _)| row.clone()).collect()
    }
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
/// its key file, its last argument, prints the file `reply` there and exits with `status`.
fn fake_sdk() -> PathBuf {
    static SDK: OnceLock<PathBuf> = OnceLock::new();
    SDK.get_or_init(|| {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("tee-network-sdk-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sdk");
        fs::write(
            &path,
            "#!/bin/sh\nfor key; do :; done\ndir=${key%/*}\nprintf '%s\\n' \"$@\" >\"$dir/args\"\n\
             [ -f \"$dir/reply\" ] && cat \"$dir/reply\"\nexit \"$(cat \"$dir/status\" 2>/dev/null || echo 0)\"\n",
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    })
    .clone()
}

fn settings(block_manager: String, root: Vec<u8>, key_dir: &Path) -> Settings {
    Settings {
        block_manager,
        roots: vec![root],
        block_production_ms: 0,
        node: "http://node.invalid:8600".into(),
        sdk: fake_sdk(),
        wasmtime_profile: "/release/wasmtime-profile".into(),
        network_id: None,
        wallet_acab: "/release/wallet.acab".into(),
        key_dir: key_dir.to_owned(),
        max_message_execution_fuel: 1_000_001,
        fuel_per_shell: 1_000,
        gosh: GOSH,
        packages: PACKAGES,
        book: BookArtifacts {
            wasm: "/release/book.wasm".into(),
            acab: "/release/book.acab".into(),
            descriptor: "/release/book.descriptor".into(),
        },
    }
}

/// The chain link of `wallet()`, whose key it has, that follows `BOOK` and `PARAMETERS`, with its
/// Block Manager.
struct Link {
    fake: Arc<Mutex<Fake>>,
    proof: Arc<Proof>,
    chain: NetworkChain,
    _memory: Memory,
}

async fn link(fake: Fake, change: impl FnOnce(&mut Settings)) -> Link {
    let fake = Arc::new(Mutex::new(fake));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let mut settings = settings(url, root, &memory.0);
    change(&mut settings);
    let proof = Arc::new(Proof::default());
    let chain = NetworkChain::new(settings, &[BOOK], &[PARAMETERS], proof.clone()).unwrap();
    chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
    Link {
        fake,
        proof,
        chain,
        _memory: memory,
    }
}

fn names(events: &[tee_seller::Event]) -> Vec<String> {
    events.iter().map(|event| event.name.clone()).collect()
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
    // B2, C1: and the block of the book's stored offer, for its linked `sell` input.
    assert_eq!(fake.other_reads(), ["blocks", "block"]);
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
    assert_eq!(reads.len(), 6);
    assert_eq!(
        read(0),
        (Value::Null, Value::Null, json!("tee.offer.stored"))
    );
    assert_eq!(
        read(1),
        (Value::Null, Value::Null, json!("tee.stream.deployed"))
    );
    // Then the accounts, together. The book's query pages until a page has no next page; each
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
        [(Value::Null, Value::Null), (json!("03"), Value::Null)]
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
    // P3, P17: the books of the wallet's offers and deals are looked for once.
    assert_eq!(reads.len(), 8);
    let second = |address: [u8; 64]| {
        let mut reads = reads[5..].iter();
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
                data(br#"{"closing_s":1200}"#),
            )]),
        ),
        row(
            "02",
            PARAMETERS,
            "tee.policy",
            "b2",
            22,
            fields(vec![
                field("scope", "data", data(b"snp")),
                field("effective_at", "u64", json!("7")),
                field("critical", "data", data(&[1])),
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
            "tee.policy",
            "b4",
            24,
            fields(vec![field("critical", "u64", json!("1"))]),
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
    assert_eq!(events[0].data, json!({"market": {"closing_s": 1200}}));
    assert_eq!(
        events[1].data,
        json!({"scope": "snp", "effective_at": 7, "critical": 1})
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
async fn a_failed_read_moves_no_cursor() {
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
    assert!(link.chain.next_events().await.is_err());
    link.fake.lock().unwrap().fail_account = None;
    let update = link.chain.next_events().await.unwrap();
    assert_eq!(names(&update.events), ["tee.offer.stored"]);
    let reads = link.fake.lock().unwrap().event_reads();
    let book_reads: Vec<&Value> = reads
        .iter()
        .filter(|read| read["account"] == json!(account(&BOOK)))
        .collect();
    assert_eq!(book_reads.len(), 3);
    assert_eq!(book_reads[1]["after"], json!("01"));
    assert_eq!(book_reads[2]["after"], json!("01"));
}

/// 3.1: pages are read until one has no next page. A later page that fails, or that says neither
/// whether a page follows nor where to resume, fails the whole read: no row of the earlier pages is
/// applied, no cursor moves, and the next read gives every row once.
#[tokio::test]
async fn a_failed_or_incomplete_later_page_fails_the_whole_read() {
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
        assert!(link.chain.next_events().await.is_err(), "{broken}");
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
    assert!(link.proof.rows().is_empty());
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
    assert!(link.proof.rows().is_empty());
}

/// W1, P13, P19: a call never ran when its wallet executed a later nonce and not its own. A
/// failed read shows nothing. A read that begins after the call,
/// as with a guest clock ahead of the chain, is decided by the complete one, made only then.
#[tokio::test]
async fn p19_a_later_executed_nonce_proves_that_a_call_never_ran() {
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
            2,
        ),
        (vec![sent("01", 10, 6)], None, 1),
        (vec![sent("01", 10, 6), sent("02", 11, 8)], Some(false), 1),
        (vec![sent("01", 10, 7), sent("02", 11, 8)], Some(true), 1),
        // Read out of order.
        (vec![sent("01", 10, 8), sent("02", 11, 7)], Some(true), 1),
        (vec![sent("01", 9, 8)], None, 1),
        // The read begins after the call.
        (vec![sent("01", 9, 7)], None, 1),
        (vec![sent("01", 9, 7), sent("02", 11, 8)], Some(true), 2),
        (vec![sent("01", 9, 6), sent("02", 11, 8)], Some(false), 2),
        (vec![sent("01", 11, 8)], Some(false), 2),
        // An earlier nonce read after the later one does not show where the read begins.
        (
            vec![sent("01", 9, 7), sent("02", 11, 8), sent("03", 11, 6)],
            Some(true),
            2,
        ),
    ] {
        let case = format!("{rows:?}");
        let fake = Fake {
            rows,
            ..Fake::default()
        };
        let link = link(fake, |_| {}).await;
        let seller = wallet();
        let executed = || link.chain.executed(&seller, (7, &DEAL), 10);
        assert_eq!(executed().await, Ok(expected), "{case}");
        let read = link.fake.lock().unwrap().event_reads().len();
        assert_eq!(read, reads, "{case}");
        assert!(link.proof.rows().is_empty(), "{case}");
        link.fake.lock().unwrap().fail_account = Some(account(&wallet()));
        assert!(executed().await.is_err(), "{case}");
    }
}

/// W1, P19: a call whose message never reached the network ends for its sender only by the chain's
/// own facts: a later executed nonce, or a finalized wallet state past the message's end that has
/// executed nothing as late. A call that ran, with or without its event read, never does.
#[tokio::test]
async fn p19_a_finalized_state_past_the_end_proves_that_a_call_never_ran() {
    // The fake's `state_timestamp`; a message ends 300 s after the second of its nonce.
    const STATE_S: u64 = 1_700_000_000;
    let (ended, open) = ((STATE_S - 301) * 1000, (STATE_S - 300) * 1000);
    let state = |nonce: u64| {
        let state = tee_market_api::WalletState {
            shared: tee_market_api::k1::shared_from_init(&GOSH, PACKAGES.as_ref()).unwrap(),
            key: wallet_key(),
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
        let state = tee_market_api::Encode::to_bytes(&state);
        Some([&[tee_market_api::ROLE_WALLET], &state[..]].concat())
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
    for (nonce, last, rows, expected) in [
        (ended, state(ended - 1), vec![], true),
        // Its end is not past, or the wallet executed this call or a later one.
        (open, state(ended - 1), vec![], false),
        (ended, state(ended), vec![], false),
        (ended, state(ended + 1), vec![], false),
        // The wallet's own events decide without the state.
        (open, None, vec![sent(open + 1)], true),
        (ended, None, vec![sent(ended), sent(ended + 1)], false),
        // No wallet at the address.
        (ended, None, vec![], false),
    ] {
        let case = format!("{} {rows:?}", nonce == ended);
        let boc = last.map(|state| (account(&wallet()), account_payload(wallet(), &state)));
        let fake = Fake {
            accounts: boc.into_iter().collect(),
            rows,
            ..Fake::default()
        };
        let link = link(fake, |_| {}).await;
        let never = link.chain.never_ran(&wallet(), nonce, &DEAL).await;
        assert_eq!(never, Ok(expected), "{case}");
        // A failed read shows nothing.
        link.fake.lock().unwrap().fail_account = Some(account(&wallet()));
        let never = link.chain.never_ran(&wallet(), nonce, &DEAL).await;
        assert!(never.is_err(), "{case}");
    }
}

/// W1, W5: the network answers a call that the wallet cannot pay with no event, so the shortage is
/// known before the call, with both amounts. The table is what the wallet contract on the AVM SDK's
/// local stand needs beside the value, that time after its last transaction and with the FUEL
/// reserve of these settings: with one unit less the call ends with `VM_INSUFFICIENT_BALANCE`.
#[tokio::test]
async fn w1_a_wallet_that_cannot_pay_a_call_says_so_before_it() {
    let link = link(Fake::default(), |settings| {
        settings.max_message_execution_fuel = 1_031_871_955;
        settings.fuel_per_shell = 1_000_000;
    })
    .await;
    let paid = 1_800_000_000;
    let rent = |due| sandbox::Rent {
        last_paid: paid,
        due,
        bytes: 557,
        frozen: false,
    };
    for (idle, beside) in [(1, 2_624), (3_600, 2_007_267), (86_400, 48_126_867)] {
        // The call can run until 300 s after its nonce (P19).
        let nonce = (u64::from(paid) + idle - 300) * 1_000;
        let lacks = |shell, rent| {
            let account = Account::Initialized { shell };
            link.chain.shortfall((account, rent), 5, nonce)
        };
        let needed = 5 + beside;
        for (needed, rent) in [
            (needed, Some(rent(0))),
            (needed + 7, Some(rent(7))),
            // The node states no rent.
            (2_072, None),
        ] {
            assert_eq!(lacks(needed, rent), None, "{idle}");
            assert_eq!(lacks(needed - 1, rent), Some((needed, needed - 1)));
        }
    }
    let text = "the wallet holds 2071 SHELL base units, the call takes 2072";
    assert_eq!(link.chain.send_error().as_deref(), Some(text));
    assert_eq!(link.chain.shortfall((Account::Absent, None), 5, 1), None);
}

/// W1, P19: the requests of that read depend on its start alone, not on the wallet's calls before
/// it, here one in each second of a rental.
#[tokio::test]
async fn p19_the_requests_for_a_lost_call_do_not_grow_with_the_rental() {
    let requests = |rental: u64| async move {
        let sent = |i: u64| {
            let to = format!("{}:{}", dapp(&DEAL), account(&DEAL));
            let fields = json!([
                field("nonce", "u64", json!(i.to_string())),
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
        let call = (rental, &DEAL);
        let executed = link.chain.executed(&wallet(), call, rental - 300).await;
        assert_eq!(executed, Ok(None));
        let reads = link.fake.lock().unwrap().event_reads().len();
        reads
    };
    let short = requests(1_800).await;
    assert!(short > 0);
    assert_eq!(requests(18_000).await, short);
}

#[tokio::test]
async fn an_event_that_fails_its_proof_or_has_none_fails_the_read() {
    // P19: the exact input of a Wallet send to the Service is read from the event's block.
    let release = sandbox_order::release();
    let config = sandbox_records::SandboxConfigure {
        enabled: true,
        profile: sandbox_order::terms().profile,
        min_price_per_minute: 5,
        slots: 1,
    };
    let call = sandbox::configure_call(&release, &wallet_key(), &config).unwrap();
    let to = format!("{}:{}", dapp(&call.to), account(&call.to));
    let fields = json!([
        field("to", "address", json!(to)),
        field("nonce", "u64", json!("100001")),
    ]);
    let fake = Fake {
        rows: vec![row("01", wallet(), "tee.wallet.sent", "b1", 100, fields)],
        blocks: BTreeMap::from([("b1".into(), block("b1", 7))]),
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let input = (method_id("wallet.send"), call.send_body(1_001).unwrap());
    *link.proof.input.lock().unwrap() = Some(input);
    link.chain
        .observe_seller(wallet(), &wallet_key(), Some(&release));
    link.proof.refuses.store(true, Ordering::SeqCst);
    assert!(link.chain.next_events().await.is_err());
    // A block that the Block Manager does not serve.
    link.proof.refuses.store(false, Ordering::SeqCst);
    link.fake.lock().unwrap().blocks.clear();
    assert!(link.chain.next_events().await.is_err());
    // The view moved past nothing: once the block holds the event, it is read.
    link.fake
        .lock()
        .unwrap()
        .blocks
        .insert("b1".into(), block("b1", 7));
    let update = link.chain.next_events().await.unwrap();
    assert_eq!(names(&update.events), ["tee.wallet.sent"]);
    let reads = link.fake.lock().unwrap().event_reads();
    let mut reads = reads
        .iter()
        .filter(|read| read["account"] == json!(account(&wallet())));
    assert!(reads.all(|read| read["after"].is_null()));
}

/// 3.1: the first view of a book reads its events in one page and each block of the events whose
/// rules take the inbound message once, at most 32 at a time, and nothing of the network's BK set
/// changes before it.
#[tokio::test]
async fn the_first_view_of_a_book_reads_only_the_blocks_it_needs_and_together() {
    let book = k1::book(&PACKAGES, &GOSH, "canonical");
    let hash = <sha2::Sha256 as sha2::Digest>::digest(b"canonical");
    let created = json!([
        field("model_hash", "data", data(&hash)),
        field("flags", "u64", json!("0")),
    ]);
    let mut fake = Fake {
        rows: vec![row("000", book, "tee.book.created", "d0", 10, created)],
        delay: Duration::from_millis(50),
        ..Fake::default()
    };
    for change in 0..485u64 {
        let id = format!("c{change}");
        fake.updates.push(
            json!({"block_id": id, "chain_order": format!("{change:08}"), "height": change,
                "thread_id": "0".repeat(68), "bk_set_update": "00"}),
        );
        fake.blocks.insert(id.clone(), block(&id, change));
    }
    // Two stored offers in a block; every seventh event is one that needs no block.
    let mut needed = Vec::new();
    for event in 1..77u64 {
        let (name, id) = match event % 7 {
            0 => ("tee.offer.deleted", format!("d{event}")),
            _ => ("tee.offer.stored", format!("b{}", event / 2)),
        };
        if name == "tee.offer.stored" && needed.last() != Some(&id) {
            needed.push(id.clone());
        }
        let order = format!("{event:03}");
        fake.rows
            .push(row(&order, book, name, &id, 10 + event, json!([])));
        fake.blocks.insert(id.clone(), block(&id, 485 + event));
    }
    assert!(needed.len() > 32);
    let served = fake.rows.clone();
    let fake = Arc::new(Mutex::new(fake));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let proof = Arc::new(Proof::default());
    *proof.input.lock().unwrap() = Some((method_id("market.sell"), vec![7]));
    let settings = settings(url, root, &memory.0);
    let chain = NetworkChain::new(settings, &[book], &[], proof).unwrap();
    chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
    let update = chain.next_spending_events(&wallet()).await.unwrap();
    assert_eq!(chain.view_error(), None);
    // The rows are applied in their order, each stored offer with its input.
    let served: Vec<&str> = served
        .iter()
        .map(|row| row["event_name"].as_str().unwrap())
        .collect();
    assert_eq!(names(&update.events), served);
    for event in &update.events {
        let stored = event.name == "tee.offer.stored";
        assert_eq!(event.data["input"] == json!("07"), stored);
    }
    let fake = fake.lock().unwrap();
    assert!(!fake.other_reads().contains(&"bkSetUpdates".to_owned()));
    let mut pages = fake.event_reads();
    pages.retain(|read| read["account"] == json!(account(&book)));
    assert_eq!(pages.len(), 1);
    let mut read: Vec<&str> = fake
        .requests
        .iter()
        .filter_map(|(_, request)| request["variables"]["hash"].as_str())
        .collect();
    read.sort_unstable();
    needed.sort_unstable();
    assert_eq!(read, needed);
    assert!((2..=32).contains(&fake.most_open), "{}", fake.most_open);
}

/// 3.1, C1, C6: a buyer's first view takes the newest block, then its accounts together, then the
/// blocks of the offers, then the registrations of their sellers and no other event of those
/// wallets. Its search of the network for deals that its disk lost follows with the next read, and
/// a refresh takes two rounds. The events of all accounts come in their `chain_order`.
#[tokio::test]
async fn a_buyers_first_view_and_its_refreshes_read_their_accounts_together() {
    const SELLERS: [[u8; 64]; 2] = [[0xa1; 64], [0xa2; 64]];
    let created = |order: &str, book: [u8; 64], model: &[u8]| {
        let hash = <sha2::Sha256 as sha2::Digest>::digest(model);
        let fields = json!([
            field("model_hash", "data", data(&hash)),
            field("flags", "u64", json!("0")),
        ]);
        row(order, book, "tee.book.created", "b0", 10, fields)
    };
    let book = k1::book(&PACKAGES, &GOSH, "canonical");
    let lost = k1::book(&PACKAGES, &GOSH, "lost");
    let deal: [u8; 64] = [&lost[..32], &DEAL[32..]].concat().try_into().unwrap();
    let stored = |order: &str, seller: [u8; 64], block: &str| {
        let seller = format!("{}:{}", dapp(&seller), account(&seller));
        let fields = json!([field("seller_wallet", "address", json!(seller))]);
        row(order, book, "tee.offer.stored", block, 10, fields)
    };
    let plain =
        |order: &str, source: [u8; 64], name: &str| row(order, source, name, "b0", 10, json!([]));
    let first = [1, 3, 2, 2];
    let second = [1, 1, 1, 6, 1];
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![
            created("01", book, b"canonical"),
            plain("02", SELLERS[0], "tee.registration"),
            stored("03", SELLERS[0], "b1"),
            plain("04", PARAMETERS, "tee.params.tuning"),
            plain("05", SELLERS[1], "tee.registration"),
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
        blocks: BTreeMap::from([("b1".into(), block("b1", 7)), ("b2".into(), block("b2", 8))]),
        rounds: [&first[..], &second, &[1, 7]].concat(),
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let proof = Arc::new(Proof::default());
    *proof.input.lock().unwrap() = Some((method_id("market.sell"), vec![7]));
    let settings = settings(url, root, &memory.0);
    let chain = NetworkChain::new(settings, &[book], &[PARAMETERS], proof).unwrap();
    chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
    let own_wallet = wallet();
    let mut views = Vec::new();
    for _ in 0..3 {
        // An account read after another one would leave a round without its last request.
        let read = chain.next_spending_events(&own_wallet);
        let read = tokio::time::timeout(Duration::from_secs(20), read);
        views.push(read.await.expect("a round").unwrap().events);
    }
    let own = [
        "tee.book.created",
        "tee.registration",
        "tee.offer.stored",
        "tee.params.tuning",
        "tee.registration",
        "tee.offer.stored",
        "tee.wallet.sent",
    ];
    assert_eq!(names(&views[0]), own);
    assert_eq!(views[0][2].data["input"], json!("07"));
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
        |seller: [u8; 64], after: &str| events_of(&account(&seller), "tee.registration", after);
    let mut known = vec![
        all(book, "06"),
        all(PARAMETERS, "04"),
        all(wallet(), "08"),
        registration(SELLERS[0], "02"),
        registration(SELLERS[1], "05"),
    ];
    let rounds = [
        // The first view.
        vec!["newest".into()],
        vec![all(book, "-"), all(PARAMETERS, "-"), all(wallet(), "-")],
        vec!["block b1".into(), "block b2".into()],
        vec![registration(SELLERS[0], "-"), registration(SELLERS[1], "-")],
        // The next read, with the search for the wallet's deals.
        vec!["newest".into()],
        vec![events_of("*", "tee.stream.deployed", "-")],
        vec![events_of("*", "tee.stream.extended", "-")],
        [&known[..], &[all(lost, "-")]].concat(),
        vec![all(deal, "-")],
        // A refresh.
        vec!["newest".into()],
        {
            known.extend([all(lost, "10"), all(deal, "11")]);
            known
        },
        vec![],
    ];
    let rounds = rounds.map(|mut round| {
        round.sort_unstable();
        round
    });
    assert_eq!(fake.lock().unwrap().asked(), rounds);
}

/// 3.1, S2: the seller's accounts are read together, its Service after its Wallet. The failed read
/// of the Service leaves only the Service's cursor, that of another account among those read
/// together fails the whole read, and the next read gives every event once, in its `chain_order`.
#[tokio::test]
async fn a_failed_account_among_those_read_together_keeps_the_rule_of_its_own() {
    let key = wallet_key();
    let release = sandbox_order::release();
    let service = tee_seller::sandbox::service_address(&release, &key).unwrap();
    let plain =
        |order: &str, source: [u8; 64], name: &str| row(order, source, name, "b0", 10, json!([]));
    let read = [1, 1, 3, 1];
    let fake = Fake {
        rows: vec![
            plain("01", wallet(), "tee.received"),
            plain("02", service, "tee.sandbox.funded"),
            plain("03", BOOK, "tee.offer.deleted"),
            plain("04", PARAMETERS, "tee.params.tuning"),
        ],
        fail_account: Some(account(&service)),
        rounds: [&[1, 1, 1, 1, 3, 1][..], &read, &read[..3], &read].concat(),
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    link.chain.observe_seller(wallet(), &key, Some(&release));
    let next = || async {
        let read = tokio::time::timeout(Duration::from_secs(20), link.chain.next_events());
        read.await
            .expect("a round")
            .map(|update| names(&update.events))
    };
    // The Service's failure holds only the Service.
    assert_eq!(
        next().await.unwrap(),
        ["tee.received", "tee.offer.deleted", "tee.params.tuning"]
    );
    link.fake.lock().unwrap().fail_account = None;
    assert_eq!(next().await.unwrap(), ["tee.sandbox.funded"]);
    // The failure of any other account, here the last of those read together, fails the read.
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
    assert!(next().await.is_err());
    link.fake.lock().unwrap().fail_account = None;
    assert_eq!(
        next().await.unwrap(),
        [
            "tee.params.market",
            "tee.sandbox.funded",
            "tee.received",
            "tee.offer.deleted"
        ]
    );
    let of = |address: [u8; 64], after: &str| events_of(&account(&address), "*", after);
    let orders = events_of("*", tee_seller::sandbox::ORDER_CREATED, "-");
    let together = |book: &str, parameters: &str, own: &str| {
        let mut round = vec![
            of(BOOK, book),
            of(PARAMETERS, parameters),
            of(wallet(), own),
        ];
        round.sort_unstable();
        round
    };
    let newest = || vec!["newest".to_owned()];
    let later = || together("03", "04", "01");
    assert_eq!(
        link.fake.lock().unwrap().asked(),
        [
            newest(),
            vec![events_of("*", "tee.offer.stored", "-")],
            vec![events_of("*", "tee.stream.deployed", "-")],
            vec![orders.clone()],
            together("-", "-", "-"),
            vec![of(service, "-")],
            newest(),
            vec![orders.clone()],
            later(),
            vec![of(service, "-")],
            newest(),
            vec![orders.clone()],
            later(),
            newest(),
            vec![orders],
            later(),
            vec![of(service, "02")],
            vec![],
        ]
    );
}

/// 3.1: however many accounts a view follows, at most 32 requests of a read are open at a time.
#[tokio::test]
async fn a_read_of_many_accounts_keeps_its_open_requests_bounded() {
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
        rounds: vec![1, 32, 32, 6],
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let settings = settings(url, root, &memory.0);
    let chain = NetworkChain::new(settings, &[], &accounts, Arc::new(Proof::default())).unwrap();
    let read = tokio::time::timeout(Duration::from_secs(20), chain.next_events());
    let events = read.await.expect("a round").unwrap().events;
    let sources: Vec<_> = events.iter().map(|event| event.source).collect();
    assert_eq!(sources, accounts);
    let fake = fake.lock().unwrap();
    assert_eq!(fake.came.len(), 71);
    assert!((2..=32).contains(&fake.most_open), "{}", fake.most_open);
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

/// 3.1: a failed request for the block of an event whose input the view opens fails the read, which
/// applies nothing, and the next read requests the block again. Without such a block, or with the
/// input of another method, the event has no input and the view moves on.
#[tokio::test]
async fn a_failed_block_request_of_an_opened_event_fails_the_read() {
    let events = [
        ("tee.release.added", PARAMETERS, "code_store.add"),
        ("tee.release.admitted", PARAMETERS, "code_store.add"),
        ("tee.offer.stored", BOOK, "market.sell"),
    ];
    let archived = json!({"message": "fields not available for data served from the history proofs \
        store: data", "extensions": {"code": "HISTORY_FIELD_UNAVAILABLE"}});
    let corrupt = json!({"message": "history proofs store row at height 7 is corrupt",
        "extensions": {"code": "HISTORY_DATA_CORRUPT"}});
    let none = json!({"blockchain": {"block": null}});
    for (name, source, method) in events {
        let served = || Fake {
            rows: vec![row("01", source, name, "b1", 10, json!([]))],
            blocks: BTreeMap::from([("b1".into(), block("b1", 7))]),
            ..Fake::default()
        };
        for answer in [
            json!({"errors": [{"message": "Request timeout"}]}),
            json!({"data": null}),
            json!({"data": none, "errors": [corrupt]}),
            json!({"data": none, "errors": [archived, corrupt]}),
        ] {
            let case = format!("{name} {answer}");
            let mut fake = served();
            fake.block_answer = Some(("b1", answer));
            let link = link(fake, |_| {}).await;
            *link.proof.input.lock().unwrap() = Some((method_id(method), vec![7]));
            assert!(link.chain.next_events().await.is_err(), "{case}");
            let events = link.chain.next_events().await.unwrap().events;
            assert_eq!(names(&events), [name], "{case}");
            assert_eq!(events[0].data["input"], json!("07"), "{case}");
        }
        for (method, answer) in [
            (method, Some(json!({"data": none}))),
            // The event is still served, the block has left the Block Manager's archives.
            (method, Some(json!({"data": none, "errors": [archived]}))),
            ("wallet.send", None),
        ] {
            let case = format!("{name} {method} {answer:?}");
            let mut fake = served();
            fake.block_answer = answer.map(|answer| ("b1", answer));
            let link = link(fake, |_| {}).await;
            *link.proof.input.lock().unwrap() = Some((method_id(method), vec![7]));
            let events = link.chain.next_events().await.unwrap().events;
            assert_eq!(names(&events), [name], "{case}");
            assert_eq!(events[0].data.get("input"), None, "{case}");
            let events = link.chain.next_events().await.unwrap().events;
            assert!(events.is_empty(), "{case}");
        }
    }
}

/// 3.1, P10: a failed request for the block of a stored offer leaves the seller's view of that Book
/// where it was: the other accounts go on, and the Book's events and those of its new deal come
/// together with the next read.
#[tokio::test]
async fn a_failed_block_request_of_a_stored_offer_holds_only_the_sellers_book() {
    let book = k1::book(&PACKAGES, &GOSH, "canonical");
    let hash = <sha2::Sha256 as sha2::Digest>::digest(b"canonical");
    let created = json!([
        field("model_hash", "data", data(&hash)),
        field("flags", "u64", json!("0")),
    ]);
    let seller = format!("{}:{}", dapp(&wallet()), account(&wallet()));
    let stored = json!([field("seller_wallet", "address", json!(seller))]);
    let deal: [u8; 64] = [&book[..32], &DEAL[32..]].concat().try_into().unwrap();
    let deployed = terms(deal, wallet(), OTHER_WALLET);
    let closing = json!([field("ends_at", "u64", json!("99"))]);
    let fake = Fake {
        rows: vec![
            row("01", book, "tee.book.created", "b1", 10, created),
            row("02", book, "tee.stream.deployed", "b2", 11, deployed),
            row("03", book, "tee.offer.stored", "b3", 12, stored),
            row("04", deal, "tee.stream.closing", "b4", 13, closing),
            row("05", PARAMETERS, "tee.params.tuning", "b5", 14, json!([])),
        ],
        blocks: BTreeMap::from([("b3".into(), block("b3", 7))]),
        block_answer: Some(("b3", json!({"errors": [{"message": "Request timeout"}]}))),
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    *link.proof.input.lock().unwrap() = Some((method_id("market.sell"), vec![7]));
    link.chain.observe_seller(wallet(), &wallet_key(), None);
    link.chain.follow_book(book);
    let events = link.chain.next_events().await.unwrap().events;
    assert_eq!(names(&events), ["tee.params.tuning"]);
    let events = link.chain.next_events().await.unwrap().events;
    assert_eq!(
        names(&events),
        [
            "tee.book.created",
            "tee.stream.deployed",
            "tee.offer.stored",
            "tee.stream.closing"
        ]
    );
    assert_eq!(events[2].data["input"], json!("07"));
}

/// V12, X12: the answers to one ordering wallet are read by name from the time of its order on, page
/// by page; those to other wallets and the earlier ones take no proof.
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
    let rows = vec![
        result("01", 9, OTHER_WALLET),
        recheck("02", 9),
        result("03", 10, OTHER_WALLET),
        result("04", 11, OTHER_DEAL),
        result("05", 12, OTHER_WALLET),
        recheck("06", 12),
    ];
    let mut fake = Fake {
        rows: rows.clone(),
        page: 1,
        ..Fake::default()
    };
    fake.blocks.insert("b1".into(), block("b1", 7));
    let link = link(fake, |_| {}).await;
    for row in &rows {
        let event: Event = serde_json::from_value(row.clone()).unwrap();
        let inbound = Inbound {
            hash: [0; 32],
            source: None,
            destination: ([0x99; 32], [0x99; 32]),
            signer: None,
            method_id: 0,
            deploy: false,
            body: Vec::new(),
            event_index: 0,
        };
        let mut messages = link.proof.messages.lock().unwrap();
        messages.insert(event.tx_hash.clone(), (event, inbound));
    }
    let answers = link.chain.module_answers(&NITRO, &OTHER_WALLET, 10);
    let times: Vec<(String, u64)> = answers
        .await
        .unwrap()
        .into_iter()
        .map(|(event, _)| (event.event_name, event.time))
        .collect();
    let expected = [
        ("deploy.result", 10),
        ("deploy.result", 12),
        ("deploy.daughter.rechecked", 12),
    ];
    assert_eq!(times, expected.map(|(name, at)| (name.to_owned(), at)));
    let proved = link.proof.rows();
    let proved: Vec<&str> = proved
        .iter()
        .filter_map(|r| r["chain_order"].as_str())
        .collect();
    assert_eq!(proved, ["03", "05", "06"]);
    // A failed proof of one of them fails the whole read.
    link.proof.refuses.store(true, Ordering::SeqCst);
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

// These are the complete selections needed for the ordinary P10 fixture.
const POINT_EVENTS: &str = "query($dapp: String, $account: String, $name: String, $after: String) {
    blockchain { avm_events(src_dapp_id: $dapp, src_account: $account, event_name: $name,
    first: 1000, after: $after) { edges { node { chain_order block_id src_dapp_id src_account
    tx_hash lt time seq kind event_class event_name topics fields { name type value } } }
    pageInfo { endCursor hasNextPage } } } }";

fn same_selection(actual: &str, required: &str) -> bool {
    // All values are variables or integer literals. Retain every name,
    // punctuation token and selection boundary, ignoring formatting.
    actual
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .eq(required.bytes().filter(|b| !b.is_ascii_whitespace()))
}

fn check_point_posts(case: &str, posts: &[(Instant, Value)], after: Value, reached_handover: bool) {
    let mut required = vec![(
        POINT_EVENTS,
        json!({"dapp":dapp(&BOOK),"account":account(&BOOK),"name":"tee.stream.deployed","after":after}),
    )];
    if reached_handover {
        required.push((POINT_EVENTS, json!({"dapp":dapp(&DEAL),"account":account(&DEAL),"name":"tee.stream.handover","after":null})));
    }
    assert_eq!(
        posts.len(),
        required.len(),
        "{case} FAIL_PRODUCT: posts={posts:?}"
    );
    for ((_, actual), (selection, variables)) in posts.iter().zip(required) {
        assert!(
            same_selection(query(actual), selection),
            "{case} FAIL_PRODUCT: unexpected selection {actual}"
        );
        assert_eq!(
            actual["variables"], variables,
            "{case} FAIL_PRODUCT: scope of {actual}"
        );
    }
}

#[test]
fn p10_selection_oracle_rejects_an_account_sibling_in_the_same_post() {
    let extra = POINT_EVENTS.replace(
        "pageInfo { endCursor hasNextPage } } }",
        "pageInfo { endCursor hasNextPage } } account(address: $account) { balance } }",
    );
    assert!(same_selection(POINT_EVENTS, POINT_EVENTS));
    assert_ne!(extra, POINT_EVENTS);
    assert!(!same_selection(&extra, POINT_EVENTS));
}

#[tokio::test]
async fn a_deal_read_takes_the_rows_after_the_view_and_moves_no_cursor() {
    let fake = Fake {
        rows: vec![row("01", BOOK, "tee.book.created", "b1", 10, json!([]))],
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    link.chain.next_events().await.unwrap();
    let before = {
        let mut fake = link.fake.lock().unwrap();
        fake.rows.push(deployed("02", DEAL, wallet(), OTHER_WALLET));
        fake.rows
            .push(deployed("03", OTHER_DEAL, OTHER_WALLET, OTHER_WALLET));
        fake.rows.push(row(
            "04",
            DEAL,
            "tee.stream.handover",
            "b4",
            130,
            json!([field("enc", "data", data(&[1]))]),
        ));
        fake.requests.len()
    };
    // P10: the deal's deployment and its handover; its newest block is that of its
    // newest row.
    let update = link.chain.lookup_deal(DEAL).await.unwrap();
    assert_eq!(
        names(&update.events),
        ["tee.stream.deployed", "tee.stream.handover"]
    );
    assert_eq!(update.block_time_ms, 130_000);
    assert!(link.proof.rows().is_empty());
    {
        let fake = link.fake.lock().unwrap();
        let reads = fake.event_reads();
        let lookups = &reads[reads.len() - 2..];
        assert_eq!(lookups[0]["account"], json!(account(&BOOK)));
        assert_eq!(lookups[0]["after"], json!("01"));
        assert_eq!(lookups[0]["name"], json!("tee.stream.deployed"));
        assert_eq!(lookups[1]["account"], json!(account(&DEAL)));
        assert_eq!(lookups[1]["after"], Value::Null);
        assert_eq!(lookups[1]["name"], json!("tee.stream.handover"));
        check_point_posts("MK-07.P02", &fake.requests[before..], json!("01"), true);
        // A read of one event reads no newest block.
        assert_eq!(
            fake.other_reads().iter().filter(|r| *r == "blocks").count(),
            1
        );
    }
    // The view still reads the book after its own last row.
    let update = link.chain.next_events().await.unwrap();
    assert_eq!(
        names(&update.events),
        [
            "tee.stream.deployed",
            "tee.stream.deployed",
            "tee.stream.handover"
        ]
    );
}

/// P10: the request path reads the deployment of a deal only while the seller does not know
/// it; for a deal the view follows, it reads only the handover that it does not see yet.
#[tokio::test]
async fn a_read_of_a_followed_deal_reads_only_its_handover() {
    let fake = Fake {
        rows: vec![deployed("01", DEAL, wallet(), OTHER_WALLET)],
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let update = link.chain.next_events().await.unwrap();
    assert_eq!(names(&update.events), ["tee.stream.deployed"]);
    let handover_only = |link: &Link, before: usize| {
        let fake = link.fake.lock().unwrap();
        let reads = fake.event_reads();
        assert_eq!(reads.len(), before + 1, "{:?}", &reads[before..]);
        assert_eq!(reads[before]["account"], json!(account(&DEAL)));
        assert_eq!(reads[before]["name"], json!("tee.stream.handover"));
    };
    let before = link.fake.lock().unwrap().event_reads().len();
    let update = link.chain.lookup_deal(DEAL).await.unwrap();
    assert!(update.events.is_empty());
    handover_only(&link, before);
    link.fake.lock().unwrap().rows.push(row(
        "02",
        DEAL,
        "tee.stream.handover",
        "b2",
        130,
        json!([]),
    ));
    let before = link.fake.lock().unwrap().event_reads().len();
    let update = link.chain.lookup_deal(DEAL).await.unwrap();
    assert_eq!(names(&update.events), ["tee.stream.handover"]);
    handover_only(&link, before);
    assert!(link.proof.rows().is_empty());
}

/// P10: the request path reads the deployment of a deal that it finds once; while the view's
/// reads fail, a later read of that deal reads only its handover after the deal's last row.
#[tokio::test]
async fn a_deal_first_read_on_the_request_path_has_its_deployment_read_once() {
    let fake = Fake {
        rows: vec![row("01", BOOK, "tee.book.created", "b1", 10, json!([]))],
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    link.chain.next_events().await.unwrap();
    let id = format!("{:0>64}", "02");
    {
        let mut fake = link.fake.lock().unwrap();
        fake.rows.push(deployed("02", DEAL, wallet(), OTHER_WALLET));
        fake.blocks.insert(id.clone(), block(&id, 7));
        // The view's reads fail after its book query.
        fake.fail_account = Some(account(&PARAMETERS));
    }
    let deployment_reads = |link: &Link| {
        let fake = link.fake.lock().unwrap();
        fake.event_reads()
            .iter()
            .filter(|read| {
                read["account"] == json!(account(&BOOK))
                    && read["name"] == json!("tee.stream.deployed")
            })
            .count()
    };
    let handover_after = |link: &Link, before: usize, after: Value| {
        let fake = link.fake.lock().unwrap();
        let reads = fake.event_reads();
        assert_eq!(reads.len(), before + 1, "{:?}", &reads[before..]);
        assert_eq!(reads[before]["account"], json!(account(&DEAL)));
        assert_eq!(reads[before]["name"], json!("tee.stream.handover"));
        assert_eq!(reads[before]["after"], after);
    };
    let update = link.chain.lookup_deal(DEAL).await.unwrap();
    assert_eq!(names(&update.events), ["tee.stream.deployed"]);
    assert_eq!(deployment_reads(&link), 1);
    assert!(link.chain.next_events().await.is_err());
    link.fake.lock().unwrap().rows.push(row(
        "03",
        DEAL,
        "tee.stream.handover",
        "b3",
        130,
        json!([]),
    ));
    let proved = link.proof.rows().len();
    let before = link.fake.lock().unwrap().event_reads().len();
    let update = link.chain.lookup_deal(DEAL).await.unwrap();
    assert_eq!(names(&update.events), ["tee.stream.handover"]);
    handover_after(&link, before, Value::Null);
    let before = link.fake.lock().unwrap().event_reads().len();
    let update = link.chain.lookup_deal(DEAL).await.unwrap();
    assert!(update.events.is_empty());
    handover_after(&link, before, json!("03"));
    assert_eq!(deployment_reads(&link), 1);
    assert_eq!(link.proof.rows().len(), proved);
    // The view follows the deal from its next read; the deal's read then takes the view's cursor.
    link.fake.lock().unwrap().fail_account = None;
    let update = link.chain.next_events().await.unwrap();
    assert_eq!(
        names(&update.events),
        ["tee.stream.deployed", "tee.stream.handover"]
    );
    let before = link.fake.lock().unwrap().event_reads().len();
    assert!(link
        .chain
        .lookup_deal(DEAL)
        .await
        .unwrap()
        .events
        .is_empty());
    handover_after(&link, before, json!("03"));
}

#[tokio::test]
async fn p10_a_failed_deployment_read_stops_the_lookup() {
    let fake = Fake {
        rows: vec![deployed("02", DEAL, wallet(), OTHER_WALLET)],
        fail_account: Some(account(&BOOK)),
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let result = link.chain.lookup_deal(DEAL).await;
    assert!(
        result.is_err(),
        "MK-07.N04 FAIL_PRODUCT: lookup accepted a failed deployment read"
    );
    let fake = link.fake.lock().unwrap();
    check_point_posts("MK-07.N04", &fake.requests, Value::Null, false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deal_read_can_find_events_read_but_not_applied() {
    let id = format!("{:0>64}", "01");
    let fake = Fake {
        rows: vec![
            deployed("01", DEAL, wallet(), OTHER_WALLET),
            row("02", DEAL, "tee.stream.handover", "b2", 130, json!([])),
        ],
        blocks: BTreeMap::from([(id.clone(), block(&id, 7))]),
        ..Fake::default()
    };
    let link = link(fake, |_| {}).await;
    let expected = ["tee.stream.deployed", "tee.stream.handover"];
    link.chain
        .read_view(&mut |pending| {
            // The view has read both rows and is about to apply them. Run the
            // request's lookup while the view's application is still pending.
            assert_eq!(names(&pending.events), expected);
            let found = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(link.chain.lookup_deal(DEAL))
            })
            .unwrap();
            assert_eq!(names(&found.events), expected);
        })
        .await
        .unwrap();
    assert!(link
        .chain
        .lookup_deal(DEAL)
        .await
        .unwrap()
        .events
        .is_empty());
}

#[tokio::test]
async fn the_block_manager_is_read_only_over_tls_under_the_given_roots() {
    let fake = Arc::new(Mutex::new(Fake::default()));
    let (url, _) = block_manager(fake.clone()).await;
    let (other_root, _, _) = authority();
    let memory = Memory::new();
    let proof = Arc::new(Proof::default());
    let chain = NetworkChain::new(
        settings(url.clone(), other_root.clone(), &memory.0),
        &[],
        &[BOOK],
        proof.clone(),
    )
    .unwrap();
    assert!(chain.next_events().await.is_err());
    assert!(fake.lock().unwrap().requests.is_empty());
    let plain = url.replace("https://", "http://");
    let refused = NetworkChain::new(settings(plain, other_root, &memory.0), &[], &[BOOK], proof);
    assert!(refused.is_err());
}

#[tokio::test]
async fn a_read_starts_once_per_block_production_time_and_at_once_after_a_longer_one() {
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
        body: json!({"reason": 0}),
        value: 0,
    }
}

#[tokio::test]
async fn a_wallet_call_is_the_wallets_send_through_the_node_that_the_sdk_selects() {
    let link = link(Fake::default(), |settings| {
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
    // The message cap in SHELL, `ceil(max_message_execution_fuel / fuel_per_shell)`, is the FUEL
    // reserve of the external message and of the message that the wallet sends.
    let body = close_call().send_body(1_001).unwrap();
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
            "1001",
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

#[tokio::test]
async fn a_refused_send_carries_the_nodes_text() {
    let link = link(Fake::default(), |_| {}).await;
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
    let on_disk = link(Fake::default(), |settings| settings.key_dir = disk.clone()).await;
    let no_sdk = link(Fake::default(), |settings| settings.sdk = disk.join("none")).await;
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
    let link = link(Fake::default(), |_| {}).await;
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

#[tokio::test]
async fn p19_consumed_with_no_wallet_event_is_uncertain() {
    let link = link(Fake::default(), |_| {}).await;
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
    let link = link(Fake::default(), |_| {}).await;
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
    let link = link(Fake::default(), |settings| settings.sdk = dir.join("sdk")).await;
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
    let link = link(Fake::default(), |_| {}).await;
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
    let link = link(Fake::default(), |_| {}).await;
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

/// P19 and AVM SDK `statuses-and-errors.md`: a Sandbox order deploy is refused only on a
/// `refused` or `failed` outcome with the node's own code, with the node's text; any other
/// result, an HTTP error among them, leaves it unknown.
#[tokio::test]
async fn an_order_deploy_is_refused_only_on_a_refused_or_failed_outcome() {
    let link = link(Fake::default(), |_| {}).await;
    let dir = &link._memory.0;
    let (key, artifacts) = (
        seed_hex(),
        BookArtifacts {
            wasm: "/release/order.wasm".into(),
            acab: "/release/order.acab".into(),
            descriptor: "/release/order.descriptor".into(),
        },
    );
    let deploy = || {
        link.chain
            .deploy_order(key.as_bytes(), &artifacts, b"sandbox.order", b"{}")
    };
    fs::write(dir.join("status"), "1").unwrap();
    let failed = json!({"outcome": {"status": "failed", "error": {
        "code": "MESSAGE_REJECTED", "message": "NonceReplay"}}});
    fs::write(dir.join("reply"), failed.to_string()).unwrap();
    assert_eq!(
        deploy().await,
        Err(SendError::Refused("NonceReplay".into()))
    );
    let not_final = json!({"outcome": {"status": "not_final", "error": null}});
    fs::write(dir.join("reply"), not_final.to_string()).unwrap();
    assert_eq!(deploy().await, Err(SendError::unknown()));
    // An HTTP error under `failed` is not the node's refusal.
    let http = json!({"outcome": {"status": "failed", "http_status": 502,
        "error": {"code": "HTTP 502", "message": "bad gateway"}}});
    fs::write(dir.join("reply"), http.to_string()).unwrap();
    assert_eq!(deploy().await, Err(SendError::unknown()));
    fs::write(dir.join("reply"), "").unwrap();
    assert_eq!(deploy().await, Err(SendError::unknown()));
}

/// GOSH Sandbox Extensions X2: the seller wallet prefunds the address of the seller's service once
/// and the wallet key deploys it there; a service that is already there needs no message.
#[tokio::test]
async fn the_sellers_service_is_funded_and_deployed_once() {
    use sandbox_records::{sbc3, NetworkRelease};
    const FUNDING: u128 = 1_000_000_000;
    let link = link(Fake::default(), |_| {}).await;
    let dir = &link._memory.0;
    let wasm = dir.join("service.wasm");
    fs::write(&wasm, b"service").unwrap();
    let artifacts = BookArtifacts {
        wasm,
        acab: "/release/service.acab".into(),
        descriptor: "/release/service.descriptor".into(),
    };
    let hash = tee_market_api::blake3::hash(b"service");
    let release = NetworkRelease {
        network: GOSH,
        market_package_vector: [0x88; sbc3::VECTOR_LEN],
        service_package: tee_market_api::k1::child_code(&hash, &[0; 32]).package_id,
        order_package: [4; 32],
        sponsor: [0; 64],
        order_selected_code_id: [5; 32],
        order_code_hash: [6; 32],
        order_descriptor_hash: [7; 32],
    };
    let address = sandbox::service_address(&release, &wallet_key()).unwrap();
    let key = seed_hex();
    let deploy = |release| {
        let (chain, artifacts) = (&link.chain, &artifacts);
        let key = key.as_bytes();
        async move {
            chain
                .deploy_service(key, artifacts, &release, FUNDING)
                .await
        }
    };
    // The account at the address after each submission, as the Block Manager then shows it.
    let sent = |command: &'static str| {
        let args = dir.join("args");
        async move {
            loop {
                let text = fs::read_to_string(&args).unwrap_or_default();
                let key = text.split_once("\n--key\n").map(|(_, key)| key);
                if text.starts_with(command) && key.is_some_and(|key| key.ends_with('\n')) {
                    return text;
                }
                tokio::task::yield_now().await;
            }
        }
    };
    let shows = |boc: String| {
        let mut fake = link.fake.lock().unwrap();
        fake.accounts.insert(account(&address), boc);
    };
    let chain = async {
        let transfer = sent("network-call").await;
        assert!(transfer.contains("\nwallet.send\n"), "{transfer}");
        assert_eq!(link.chain.initialized(address).await, Ok(false));
        shows(uninitialized_payload(address, FUNDING));
        assert_eq!(link.chain.initialized(address).await, Ok(false));
        let deployed = sent("network-deploy").await;
        let init = sbc3::ServiceInit {
            network: GOSH,
            vector: release.market_package_vector,
            seller_key: wallet_key(),
            order_package: release.order_package,
            sponsor: release.sponsor,
        };
        for part in [
            "\n--committed\n".to_owned(),
            format!("\n{}\n", hex::encode(sbc3::SERVICE_SALT)),
            hex::encode(init.to_bytes()),
        ] {
            assert!(deployed.contains(&part), "{deployed}");
        }
        // The seller key owns the account.
        assert!(!deployed.contains("--owner-id"), "{deployed}");
        shows(account_payload(address, b"service"));
    };
    let (deployed, ()) = tokio::join!(deploy(release), chain);
    assert_eq!(deployed, Ok(address));
    assert_eq!(link.chain.initialized(address).await, Ok(true));
    fs::remove_file(dir.join("args")).unwrap();
    assert_eq!(deploy(release).await, Ok(address));
    assert!(!dir.join("args").exists(), "a second deploy sent a message");
    let other = NetworkRelease {
        service_package: [3; 32],
        ..release
    };
    assert!(matches!(deploy(other).await, Err(SendError::Refused(_))));
}

/// K1, B5: before the program has the wallet's key the view reads neither the books nor the
/// wallet; from the key on it reads both from their first rows, and its other queries after their
/// last rows.
#[tokio::test]
async fn the_view_follows_the_wallet_and_the_books_from_the_wallets_key_on() {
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
    let proof = Arc::new(Proof::default());
    let chain = NetworkChain::new(settings, &[BOOK], &[PARAMETERS], proof).unwrap();
    let update = chain.next_events().await.unwrap();
    assert_eq!(names(&update.events), ["tee.params.tuning"]);
    assert_eq!(
        chain.wallet_public_key(seed_hex().as_bytes()),
        Ok(wallet_key())
    );
    let update = chain.next_events().await.unwrap();
    assert_eq!(names(&update.events), ["tee.book.created"]);
    let reads = fake.lock().unwrap().event_reads();
    let read = |at: usize| (reads[at]["account"].clone(), reads[at]["after"].clone());
    assert_eq!(reads.len(), 6);
    assert_eq!(read(0), (json!(account(&PARAMETERS)), Value::Null));
    // P3, P17: from the wallet's key on, the books of its offers and deals, by name.
    assert_eq!(reads[1]["name"], json!("tee.offer.stored"));
    assert_eq!(reads[2]["name"], json!("tee.stream.deployed"));
    // Then the accounts, together.
    let mut together: Vec<_> = (3..6).map(read).collect();
    together.sort_by_key(|(account, _)| account.to_string());
    let mut accounts = [
        (json!(account(&BOOK)), Value::Null),
        (json!(account(&PARAMETERS)), json!("02")),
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
    let chain =
        NetworkChain::new(settings, &[], &[PARAMETERS], Arc::new(Proof::default())).unwrap();
    chain.follow_book(BOOK);
    assert!(chain.next_events().await.unwrap().events.is_empty());
    chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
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
    let mut fake = Fake {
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
    let deployed_block = format!("{:0>64}", "04");
    fake.blocks
        .insert(deployed_block.clone(), block(&deployed_block, 7));
    let fake = Arc::new(Mutex::new(fake));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let settings = settings(url, root, &memory.0);
    let chain =
        NetworkChain::new(settings, &[], &[PARAMETERS], Arc::new(Proof::default())).unwrap();
    chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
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
    assert_eq!(book_reads(&REMOVED), [Value::Null, json!("02")]);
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
    let chain =
        NetworkChain::new(settings, &[], &[PARAMETERS], Arc::new(Proof::default())).unwrap();
    chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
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
    use sha2::{Digest, Sha256};
    let link = link(Fake::default(), |_| {}).await;
    let dir = &link._memory.0;
    link.chain
        .deploy_book(seed_hex().as_bytes(), "canonical")
        .await
        .unwrap();
    let args = fs::read_to_string(dir.join("args")).unwrap();
    let args: Vec<&str> = args.lines().collect();
    let salt = [&b"market.book"[..], &Sha256::digest("canonical"), &[0; 8]].concat();
    let salt = hex::encode(salt);
    let init = json!(format!("0x{}", "88".repeat(320))).to_string();
    let gosh = "77".repeat(32);
    assert_eq!(
        args[..args.len() - 1],
        [
            "network-deploy",
            "--endpoint",
            "http://node.invalid:8600",
            "--wasmtime-profile",
            "/release/wasmtime-profile",
            "--wasm",
            "/release/book.wasm",
            "--acab",
            "/release/book.acab",
            "--descriptor",
            "/release/book.descriptor",
            "--committed",
            "--salt-hex",
            salt.as_str(),
            "--init-json",
            init.as_str(),
            "--owner-id",
            gosh.as_str(),
            "--fuel-fee-shells",
            "1001",
            "--key",
        ]
    );
    // The deploy's FUEL reserve is independent of the approved fixed Book startup funding.
    assert_eq!(
        link.chain.book_init_funding().await,
        Ok(tee_market_api::BOOK_START)
    );
    let key = Path::new(args[args.len() - 1]);
    assert_eq!(key.parent(), Some(dir.as_path()));
    assert!(!key.exists());
    let reply = json!({"outcome": {"status": "refused", "error": {
        "code": "MESSAGE_REJECTED",
        "message": "cannot pay the external: InsufficientBalance",
    }}});
    fs::write(dir.join("reply"), reply.to_string()).unwrap();
    fs::write(dir.join("status"), "1").unwrap();
    let error = link
        .chain
        .deploy_book(seed_hex().as_bytes(), "canonical")
        .await
        .unwrap_err();
    assert!(error.to_string().contains("InsufficientBalance"));
    // P19: a deploy that the node queued without a final outcome keeps the original message
    // hash and the node that queued it, for its status read.
    let reply = json!({"outcome": {"status": "not_final", "message_hash": "ab",
        "url": "http://node.invalid:8600/v2/avm/messages"}});
    fs::write(dir.join("reply"), reply.to_string()).unwrap();
    let error = link
        .chain
        .deploy_book(seed_hex().as_bytes(), "canonical")
        .await
        .unwrap_err();
    assert!(matches!(error, tee_seller::SendError::Unknown {
        message_hash: Some(ref hash), node: Some(ref node),
    } if hash == "ab" && node == "http://node.invalid:8600"));
}

fn proof_fixture(name: &str) -> Value {
    let path = format!(
        "{}/../tee-event-proof/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

/// T §3.5: a `network.json` of the image, with the shellnet system minters of the event proof's
/// fixtures (`crates/tee-event-proof/tests/fixtures/SOURCES.md`).
fn network_json() -> Value {
    let minter = |account: &str, code: &str, currency_id: u32| {
        json!({"dapp_id": account, "account_id": account, "selected_code_id": code,
            "currency_id": currency_id})
    };
    json!({
        "block_manager": "https://block-manager.invalid",
        "roots": [hex::encode(b"root")],
        "node": "http://node.invalid:8600",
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
        "max_message_execution_fuel": 2_000,
        "fuel_per_shell": 3,
        "gosh": "77".repeat(32),
        "packages": "88".repeat(320),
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
    let (image, keys) = (Path::new("/image"), Path::new("/keys"));
    let json = network_json().to_string();
    let start = Start::read(json.as_bytes(), image, keys).unwrap();
    let settings = &start.settings;
    assert_eq!(settings.block_manager, "https://block-manager.invalid");
    assert_eq!(settings.roots, [b"root".to_vec()]);
    assert_eq!(settings.block_production_ms, 330);
    assert_eq!(settings.node, "http://node.invalid:8600");
    assert_eq!(settings.sdk, image.join("avm-local-stand"));
    assert_eq!(settings.wasmtime_profile, image.join("wasmtime-profile"));
    assert_eq!(settings.network_id, None);
    assert_eq!(settings.wallet_acab, image.join("wallet.acab"));
    assert_eq!(settings.key_dir, keys);
    assert_eq!(
        (settings.max_message_execution_fuel, settings.fuel_per_shell),
        (2_000, 3)
    );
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
    assert_eq!(books["canonical"], k1::book(&PACKAGES, &GOSH, "canonical"));
    assert_eq!(
        contracts,
        [
            k1::parameters(&PACKAGES, &GOSH),
            k1::verifier(&PACKAGES, &GOSH, "snp").unwrap(),
            k1::code_store(&PACKAGES, &GOSH),
        ]
    );
    let mut ids = [0x99; 352];
    ids[..320].copy_from_slice(PACKAGES.as_ref());
    let mut with_catalog = network_json();
    with_catalog["packages"] = json!(hex::encode(ids));
    let start = Start::read(with_catalog.to_string().as_bytes(), image, keys).unwrap();
    assert_eq!(start.settings.packages, k1::PackageIds::WithCatalog(ids));
    assert_ne!(
        start.contracts(&["canonical".into()]).0["canonical"],
        books["canonical"]
    );
    use tee_market_api::{k1 as native, RewardConfig, RootStart};
    let shared = native::root_shared(
        &GOSH,
        &native::ids_of(&ids).unwrap(),
        Some(&RootStart {
            reward: RewardConfig::genesis(5),
            locked_nackl: 0,
        }),
    );
    let init = native::shared_init(&shared);
    with_catalog["packages"] = json!(hex::encode(&init));
    let configured = Start::read(with_catalog.to_string().as_bytes(), image, keys).unwrap();
    let (books, contracts) = configured.contracts(&["canonical".into()]);
    let model = common::crypto::sha256(b"canonical");
    assert_eq!(books["canonical"], native::book(&shared, &model, 0).0);
    assert_eq!(
        contracts,
        [
            native::parameters(&shared).0,
            native::verifier(&shared, tee_market_api::platform::SNP)
                .unwrap()
                .0,
            native::code_store(&shared).0,
        ]
    );
    assert_eq!(
        k1::wallet(&configured.settings.packages, &GOSH, &[5; 32]),
        native::wallet(&shared, &[5; 32]).0,
    );
    for malformed in [&init[..init.len() - 1], &init[..native::IDS_LEN + 4]] {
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

/// K1, K2: the network directory of the Shellnet page starts a user's program with nothing but the
/// AVM SDK's bundle. Its contract files are the code that the network runs: a `selected_code_id`
/// commits the hashes of the WASM module and of the descriptor, and the descriptor names the ACAB.
#[test]
fn the_shellnet_network_directory_holds_the_code_of_the_network() {
    let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../shellnet");
    let sdk = tempfile::tempdir().unwrap();
    let open = || Start::with_sdk(&page.join("network"), sdk.path(), Path::new("/keys"));
    let missing = open().err().expect("no SDK");
    assert!(
        missing.contains("bin/avm-local-stand: No such file"),
        "{missing}"
    );
    for (directory, name) in [
        ("bin", "avm-local-stand"),
        ("profiles", "wasmtime-release-profile.v1"),
    ] {
        fs::create_dir(sdk.path().join(directory)).unwrap();
        fs::write(sdk.path().join(directory).join(name), "").unwrap();
    }
    let settings = open().unwrap().settings;
    assert_eq!(settings.sdk, sdk.path().join("bin/avm-local-stand"));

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
    let packages: String = packages.iter().map(id).collect();
    assert_eq!(hex::encode(settings.packages.as_ref()), packages);

    let book = fs::read(&settings.book.descriptor).unwrap();
    assert_eq!(book[1..33], fs::read(&settings.book.acab).unwrap()[8..40]);
    let wasm = blake3::hash(&fs::read(&settings.book.wasm).unwrap());
    // The wallet's own module and descriptor are not in the directory: only its ACAB is read.
    let wallet = &fs::read(&settings.wallet_acab).unwrap()[8..40];
    let wallet = [&[0], wallet, &[0; 33], &[0xa1, 1, 0, 0]].concat();
    let wallet_wasm = "1b3900aa6b6a9f13a6a7f480285da7da6d0d417f2eba3e98015ff7d1752a7676";
    let wallet_wasm = hex::decode(wallet_wasm).unwrap().try_into().unwrap();
    for (name, wasm, descriptor) in [
        ("book", *wasm.as_bytes(), book),
        ("wallet", wallet_wasm, wallet),
    ] {
        let code = tee_market_api::k1::child_code(&wasm, blake3::hash(&descriptor).as_bytes());
        let code = hex::encode(code.selected_code_id);
        assert_eq!(entry("contracts", name)["selected_code_id"], code, "{name}");
    }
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

/// A fresh market view reopens the historical and active blocks with the measured inputs.
#[test]
fn the_market_proof_replays_both_sides_of_the_bridge_upgrade() {
    let path = Path::new("../../shellnet/network");
    let facts = include_bytes!("../../../shellnet/network/network.json");
    for _ in 0..2 {
        let start = Start::read(facts, path, path).unwrap();
        let read = |file: &str| {
            serde_json::from_slice::<Value>(
                &fs::read(format!("../tee-event-proof/tests/fixtures/{file}.json")).unwrap(),
            )
            .unwrap()
        };
        for i in [1, 2, 5, 11] {
            let block = read(&format!("block{i}"));
            let row = read(&format!("row{i}"));
            assert!(start.proof.record(&row, &block).is_some());
            assert!(start.proof.prove_message(&row, &block).is_some());
        }
    }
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
    std::fs::create_dir(image.path().join("verifier.wasm")).unwrap();
    assert!(Start::read(json.as_bytes(), image.path(), keys).is_err());
}

/// The recorded shellnet event and its block, which a Block Manager serves, and the chain link to it
/// with the image's own proof check.
async fn image_chain() -> (Arc<Mutex<Fake>>, Arc<dyn EventProof>, NetworkChain) {
    let json = network_json().to_string();
    let mut start = Start::read(json.as_bytes(), Path::new("/image"), Path::new("/keys")).unwrap();
    let block = proof_fixture("shellnet-event-block.json")["data"]["blockchain"]["block"].clone();
    let row = proof_fixture("shellnet-event-row.json")["data"]["blockchain"]["avm_events"]["edges"]
        [0]["node"]
        .clone();
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![row],
        blocks: BTreeMap::from([(block["block_id"].as_str().unwrap().to_owned(), block)]),
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    start.settings.block_manager = url;
    start.settings.roots = vec![root];
    let chain = NetworkChain::new(start.settings, &[], &[], start.proof.clone()).unwrap();
    (fake, start.proof, chain)
}

/// 3.1: the image's proof check, the AVM's own code under the network that the image names, finds
/// the recorded shellnet event in its block, and no row that differs from it.
#[tokio::test]
async fn the_image_proof_checks_an_event_of_its_block() {
    let (fake, _, chain) = image_chain().await;
    let (records, _) = chain.proved_records(None, None, None).await.unwrap();
    assert_eq!(records.len(), 1);
    fake.lock().unwrap().rows[0]["seq"] = json!(1);
    assert_eq!(
        chain.proved_records(None, None, None).await,
        Err("the event's proof does not hold".into())
    );
}

/// 3.1: a block whose commitments do not hold the event and its inbound message fails the read,
/// which gives no cursor: the read repeated from the old one takes the event once they do.
#[tokio::test]
async fn a_tampered_block_or_row_fails_the_read_of_its_event() {
    let (fake, proof, chain) = image_chain().await;
    let (rows, blocks) = {
        let fake = fake.lock().unwrap();
        (fake.rows.clone(), fake.blocks.clone())
    };
    let id = rows[0]["block_id"].as_str().unwrap();
    let source: [u8; 64] = [&rows[0]["src_dapp_id"], &rows[0]["src_account"]]
        .map(|part| hex::decode(part.as_str().unwrap()).unwrap())
        .concat()
        .try_into()
        .unwrap();
    // Another digit in the place `at`.
    let flip = |value: &mut Value, at: usize| {
        let text = value.as_str().unwrap();
        let other = if text[at..].starts_with('0') {
            "1"
        } else {
            "0"
        };
        *value = json!(format!("{}{other}{}", &text[..at], &text[at + 1..]));
    };
    for case in [
        "a leaf",
        "the commitment of the AVM part",
        "the AVM part",
        "another event",
        "another message",
    ] {
        {
            let mut fake = fake.lock().unwrap();
            let Fake { rows, blocks, .. } = &mut *fake;
            let block = blocks.get_mut(id).unwrap();
            match case {
                "a leaf" => flip(&mut block["block_merkle_tree_leaves"][0], 0),
                "the commitment of the AVM part" => {
                    flip(&mut block["block_merkle_tree_leaves"][9], 0)
                }
                // The middle of the recorded `data` is in its AVM part.
                "the AVM part" => {
                    let middle = block["data"].as_str().unwrap().len() / 2;
                    flip(&mut block["data"], middle)
                }
                "another event" => rows[0]["fields"][1]["value"] = json!("2"),
                _ => flip(&mut rows[0]["tx_hash"], 0),
            }
            assert_eq!(proof.linked_input(&rows[0], block), None, "{case}");
        }
        assert_eq!(
            chain.proved_events(&source, None, None).await,
            Err("the event's proof does not hold".into()),
            "{case}"
        );
        {
            let mut fake = fake.lock().unwrap();
            (fake.rows, fake.blocks) = (rows.clone(), blocks.clone());
        }
        assert!(proof.linked_input(&rows[0], &blocks[id]).is_some());
        let (events, cursor) = chain.proved_events(&source, None, None).await.unwrap();
        assert_eq!(events[0].0.tx_hash, rows[0]["tx_hash"].as_str().unwrap());
        assert_eq!(cursor.as_deref(), rows[0]["chain_order"].as_str());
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
    let chain = NetworkChain::new(start.settings, &[], &contracts, start.proof).unwrap();
    let key = zeroize::Zeroizing::new(fs::read(text("key")).unwrap());
    let wallet = k1::wallet(&packages, &gosh, &chain.wallet_public_key(&key).unwrap());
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

    pub fn release() -> NetworkRelease {
        NetworkRelease {
            network: [1; 32],
            market_package_vector: [2; sandbox_records::sbc3::VECTOR_LEN],
            service_package: [3; 32],
            order_package: [4; 32],
            sponsor: [0; 64],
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
            minutes: 60,
            price_per_minute: 5,
            access_key: key(2),
            byop: false,
            seller_wallet: [0x51; 64],
            inference: None,
            referral_policy: ReferralPolicy { covered: false },
        }
    }

    /// The order address, its created row with `chain_order` `order` and the proven event and
    /// inbound deploy; `deploy: false` makes the inbound message an ordinary call.
    pub fn created(order: &str, nonce: u8, deploy: bool) -> ([u8; 64], Value, (Event, Inbound)) {
        created_of(&release(), terms(), order, nonce, deploy)
    }

    /// `created` for the market of `release` and the Terms `terms`.
    pub fn created_of(
        release: &NetworkRelease,
        terms: Terms,
        order: &str,
        nonce: u8,
        deploy: bool,
    ) -> ([u8; 64], Value, (Event, Inbound)) {
        let init = OrderInit {
            network: release.network,
            market_package_vector: release.market_package_vector,
            terms: terms.clone(),
        }
        .to_canonical();
        let init_hash = *blake3::hash(&init).as_bytes();
        let salt = order_salt(&[nonce; 32]);
        let address = order_address(&release.order_package, &key(1), &[nonce; 32], &init_hash);
        let mut body = b"ACDP".to_vec();
        body.extend_from_slice(&[0; 4]);
        for part in [
            release.order_selected_code_id,
            release.order_package,
            release.order_code_hash,
            release.order_descriptor_hash,
            key(1),
            init_hash,
            [0; 32],
            [0; 32],
        ] {
            body.extend_from_slice(&part);
        }
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&(salt.len() as u16).to_le_bytes());
        body.extend_from_slice(&(init.len() as u32).to_le_bytes());
        body.extend_from_slice(&[0; 16]);
        body.extend_from_slice(&salt);
        body.extend_from_slice(&init);
        let mut row = row(
            order,
            address,
            tee_seller::sandbox::ORDER_CREATED,
            &format!("{order:0>64}"),
            100,
            json!([
                field("rent", "u128", json!(terms.rent().unwrap().to_string())),
                field("terms_sha256", "data", data(&terms.sha256())),
            ]),
        );
        row["event_class"] =
            json!(tee_seller::method_id(tee_seller::sandbox::ORDER_CREATED).to_string());
        row["seq"] = json!(1);
        row["topics"] = json!([hex::encode(address), hex::encode(release.order_package)]);
        let event: Event = serde_json::from_value(row.clone()).unwrap();
        let inbound = Inbound {
            hash: [0; 32],
            source: None,
            destination: (
                address[..32].try_into().unwrap(),
                address[32..].try_into().unwrap(),
            ),
            signer: Some(key(1)),
            method_id: 0,
            deploy,
            body,
            event_index: 0,
        };
        (address, row, (event, inbound))
    }
}

#[tokio::test]
async fn seller_reconnect_replays_a_pending_service_configuration_wallet_send() {
    use sandbox_records::{Profile, Record, SandboxConfigure};

    let release = sandbox_order::release();
    let key = wallet_key();
    let config = SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_minute: 5,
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
        ]),
    );
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![sent],
        blocks: BTreeMap::from([("b1".into(), block("b1", 7))]),
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let proof = Arc::new(Proof::default());
    *proof.input.lock().unwrap() = Some((
        tee_seller::method_id("wallet.send"),
        call.send_body(1_001).unwrap(),
    ));
    let chain = NetworkChain::new(settings(url, root, &memory.0), &[], &[], proof).unwrap();
    let key = chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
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
    assert_eq!(
        pending.data["sandbox_config"],
        hex::encode(config.to_canonical())
    );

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
    let key = wallet_key();
    let config = SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_minute: 5,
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
        ]),
    );
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![sent],
        blocks: BTreeMap::from([("b1".into(), block("b1", 7))]),
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let proof = Arc::new(Proof::default());
    *proof.input.lock().unwrap() = Some((
        tee_seller::method_id("wallet.send"),
        call.send_body(1_001).unwrap(),
    ));
    let chain = NetworkChain::new(settings(url, root, &memory.0), &[], &[], proof).unwrap();
    let key = chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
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
/// the event name, forged rows are dropped before any proof, and only a verified funded init is
/// returned; the cursor resumes after the last row.
#[tokio::test]
async fn sandbox_orders_are_read_across_dapps_proved_and_verified() {
    let (first, first_row, first_proof) = sandbox_order::created("01", 9, true);
    let (_, mut forged, _) = sandbox_order::created("02", 10, true);
    forged["topics"][0] = json!(hex::encode(first));
    let (_, call_row, call_proof) = sandbox_order::created("03", 11, false);
    let (second, second_row, second_proof) = sandbox_order::created("04", 12, true);
    let mut fake = Fake {
        rows: vec![first_row, forged, call_row, second_row],
        ..Fake::default()
    };
    for order in ["01", "02", "03", "04"] {
        let id = format!("{order:0>64}");
        fake.blocks.insert(id.clone(), block(&id, 7));
    }
    let link = link(fake, |_| {}).await;
    {
        let mut messages = link.proof.messages.lock().unwrap();
        for proof in [first_proof, call_proof, second_proof] {
            messages.insert(proof.0.tx_hash.clone(), proof);
        }
    }
    let release = sandbox_order::release();
    let (orders, cursor) = link.chain.sandbox_orders(&release, None).await.unwrap();
    let found: Vec<[u8; 64]> = orders.iter().map(|order| order.order).collect();
    assert_eq!(found, [first, second]);
    assert_eq!(orders[0].terms, sandbox_order::terms());
    assert_eq!(cursor.as_deref(), Some("04"));
    // The forged row was never proved.
    let proved: Vec<Value> = link
        .proof
        .rows()
        .iter()
        .map(|row| row["chain_order"].clone())
        .collect();
    assert_eq!(proved, [json!("01"), json!("03"), json!("04")]);
    let reads = link.fake.lock().unwrap().event_reads();
    assert_eq!(reads.len(), 1);
    assert!(reads[0]["dapp"].is_null() && reads[0]["account"].is_null());
    assert_eq!(reads[0]["name"], json!(tee_seller::sandbox::ORDER_CREATED));
    // Resumed after the cursor: nothing new.
    let (orders, cursor) = link.chain.sandbox_orders(&release, cursor).await.unwrap();
    assert!(orders.is_empty());
    assert_eq!(cursor.as_deref(), Some("04"));
}

/// 3.1: a row whose proof fails or is not served fails the read; the caller keeps its cursor.
#[tokio::test]
async fn a_sandbox_order_without_a_proof_fails_the_read() {
    let (_, row, proof) = sandbox_order::created("01", 9, true);
    let mut fake = Fake {
        rows: vec![row],
        ..Fake::default()
    };
    let id = format!("{:0>64}", "01");
    fake.blocks.insert(id.clone(), block(&id, 7));
    let link = link(fake, |_| {}).await;
    link.proof.refuses.store(true, Ordering::SeqCst);
    link.proof
        .messages
        .lock()
        .unwrap()
        .insert(proof.0.tx_hash.clone(), proof);
    let release = sandbox_order::release();
    assert!(link.chain.sandbox_orders(&release, None).await.is_err());
    link.proof.refuses.store(false, Ordering::SeqCst);
    link.fake.lock().unwrap().blocks.clear();
    assert!(link.chain.sandbox_orders(&release, None).await.is_err());
}

/// GOSH Sandbox §§2, 5: the events of one order account, each proved with its inbound message.
#[tokio::test]
async fn an_orders_events_are_proved_with_their_messages() {
    let (order, created, proof) = sandbox_order::created("01", 9, true);
    let mut closed = row(
        "02",
        order,
        tee_seller::sandbox::LEASE_CLOSED,
        &format!("{:0>64}", "02"),
        200,
        json!([]),
    );
    closed["topics"] = json!([hex::encode(order)]);
    let closed_proof: Event = serde_json::from_value(closed.clone()).unwrap();
    let mut fake = Fake {
        rows: vec![created, closed],
        ..Fake::default()
    };
    for id in ["01", "02"] {
        let id = format!("{id:0>64}");
        fake.blocks.insert(id.clone(), block(&id, 7));
    }
    let link = link(fake, |_| {}).await;
    {
        let mut messages = link.proof.messages.lock().unwrap();
        let mut inbound = proof.1.clone();
        inbound.deploy = false;
        messages.insert(closed_proof.tx_hash.clone(), (closed_proof, inbound));
        messages.insert(proof.0.tx_hash.clone(), proof);
    }
    let (events, cursor) = link
        .chain
        .sandbox_order_events(&order, Some("01".into()))
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0.event_name, tee_seller::sandbox::LEASE_CLOSED);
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
            get(|| async { ([("miner-seq", "1")], seed_hex()) }),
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
/// network reads the verified created orders and one order's proved events from the Block
/// Manager, sends each Sandbox call as a wallet `send` through the AVM SDK in the seller wallet's
/// one nonce order with the outcome the node proves, signs only through the measured parent's
/// tool socket and pauses one block production time between passes.
#[tokio::test]
async fn the_sandbox_market_reads_sends_and_signs_through_the_network() {
    use tee_seller::sandbox::{Outcome, LEASE_CLOSED};
    use tee_seller::sandbox_run::Market;
    let (order, created, proof) = sandbox_order::created("01", 9, true);
    let mut closed = row(
        "02",
        order,
        LEASE_CLOSED,
        &format!("{:0>64}", "02"),
        200,
        json!([]),
    );
    closed["topics"] = json!([hex::encode(order)]);
    let closed_event: Event = serde_json::from_value(closed.clone()).unwrap();
    let mut fake = Fake {
        rows: vec![created, closed],
        ..Fake::default()
    };
    for id in ["01", "02"] {
        let id = format!("{id:0>64}");
        fake.blocks.insert(id.clone(), block(&id, 7));
    }
    let Link {
        fake,
        proof: proofs,
        chain,
        _memory: memory,
    } = link(fake, |settings| settings.block_production_ms = 40).await;
    {
        let mut messages = proofs.messages.lock().unwrap();
        let mut inbound = proof.1.clone();
        inbound.deploy = false;
        messages.insert(closed_event.tx_hash.clone(), (closed_event, inbound));
        messages.insert(proof.0.tx_hash.clone(), proof);
    }
    let chain = Arc::new(chain);
    let nitro = daughter_chain::verifier(&sandbox_order::release(), "nitro").unwrap();
    let (initial, initial_hash) = fx::policy_wasm("nitro:*:*", 0, false);
    let (critical, critical_hash) = fx::policy_wasm("nitro:*:*", 100, true);
    let signer = Arc::new(Signer::default());
    let tools = support::socket_directory();
    let socket = tool_socket(tools.path(), signer.clone()).await;
    let tls = tee_seller::TlsIdentity::generate().unwrap();
    let seller = tee_seller::Seller::new(
        tee_seller::Identities {
            wallet: wallet_key(),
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
    };

    // §2: the verified created orders, from the first row on, and the cursor after the last.
    let (orders, cursor) = market.orders(None).await.unwrap();
    assert_eq!(orders.iter().map(|o| o.order).collect::<Vec<_>>(), [order]);
    assert_eq!(orders[0].terms, sandbox_order::terms());
    assert_eq!(cursor.as_deref(), Some("01"));
    let (orders, cursor) = market.orders(cursor).await.unwrap();
    assert!(orders.is_empty());
    assert_eq!(cursor.as_deref(), Some("01"));
    // §§2, 5: the order's own proved events, from its first row on.
    let (events, cursor) = market.order_events(&order, None).await.unwrap();
    assert_eq!(
        events
            .iter()
            .map(|e| e.event_name.as_str())
            .collect::<Vec<_>>(),
        [tee_seller::sandbox::ORDER_CREATED, LEASE_CLOSED]
    );
    assert_eq!(cursor.as_deref(), Some("02"));
    let (events, _) = market.order_events(&order, cursor).await.unwrap();
    assert!(events.is_empty());
    let reads = fake.lock().unwrap().event_reads();
    assert_eq!(reads[0]["name"], json!(tee_seller::sandbox::ORDER_CREATED));
    assert!(reads[0]["account"].is_null());
    assert_eq!(reads[2]["account"], json!(account(&order)));
    assert_eq!(proofs.rows().len(), 3, "each read row is proved");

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

    // K4, S3: the current Nitro epoch comes from the whole proved history of each read. A read
    // that omits a selection already proved, or that fails, gives no epoch, never the older one.
    let history = [
        fx::account_init(&nitro, &[0x51; 32], &initial_hash),
        fx::code_selected(&nitro, &[0x52; 32], &critical_hash),
    ];
    for (order, proof) in ["51", "52"].into_iter().zip(history) {
        let id = format!("{order:0>64}");
        let selected = row(order, nitro, &proof.0.event_name, &id, 10, json!([]));
        proofs.messages.lock().unwrap().insert(id.clone(), proof);
        let mut fake = fake.lock().unwrap();
        fake.blocks.insert(id.clone(), block(&id, 7));
        fake.rows.push(selected);
    }
    assert_eq!(market.current_nitro_epoch().await, Some(100));
    let omitted = fake.lock().unwrap().rows.pop().unwrap();
    assert_eq!(market.current_nitro_epoch().await, None);
    fake.lock().unwrap().rows.push(omitted);
    assert_eq!(market.current_nitro_epoch().await, Some(100));
    fake.lock().unwrap().fail_account = Some(account(&nitro));
    assert_eq!(market.current_nitro_epoch().await, None);
}

/// B2, C1: a stored offer of a followed book carries the body of its proven linked `market.sell`
/// input, from which a buyer opens its endpoint and signed fields; an input of another method,
/// or none, adds nothing.
#[tokio::test]
async fn a_stored_offer_carries_its_linked_sell_input() {
    let seller = format!("{}:{}", dapp(&wallet()), account(&wallet()));
    let stored = json!([field("seller_wallet", "address", json!(seller))]);
    let block_id = format!("{:0>64}", "02");
    let mut fake = Fake {
        rows: vec![row("02", BOOK, "tee.offer.stored", &block_id, 11, stored)],
        ..Fake::default()
    };
    fake.blocks.insert(block_id.clone(), block(&block_id, 7));
    let fake = Arc::new(Mutex::new(fake));
    for (method, expected) in [
        ("market.sell", Some(json!("0a0b"))),
        ("market.withdraw", None),
    ] {
        let (url, root) = block_manager(fake.clone()).await;
        let memory = Memory::new();
        let settings = settings(url, root, &memory.0);
        let proof = Arc::new(Proof::default());
        *proof.input.lock().unwrap() = Some((tee_seller::method_id(method), vec![0x0a, 0x0b]));
        let chain = NetworkChain::new(settings, &[], &[PARAMETERS], proof).unwrap();
        chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
        chain.follow_book(BOOK);
        let events = chain.next_events().await.unwrap().events;
        let stored: Vec<_> = events
            .iter()
            .filter(|e| e.name == "tee.offer.stored")
            .collect();
        assert_eq!(stored.len(), 1, "{method}");
        assert_eq!(stored[0].data.get("input").cloned(), expected, "{method}");
    }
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
    assert_eq!(link.chain.frozen(BOOK).await, Some(true));
    assert_eq!(link.chain.frozen(PARAMETERS).await, None);
    let set = |change: &dyn Fn(&mut Fake)| change(&mut link.fake.lock().unwrap());
    set(&|fake| fake.unavailable_state = Some(account(&BOOK)));
    assert_eq!(link.chain.frozen(BOOK).await, None);
    set(&|fake| {
        fake.unavailable_state = None;
        fake.accounts.insert(account(&BOOK), active.clone());
    });
    assert_eq!(link.chain.frozen(BOOK).await, Some(false));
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
        Address, BookInit, BookState, Decode, Encode, Prices, Protected, Reader, Seller,
        StreamTerms,
    };
    let compact_book = k1::book(&PACKAGES, &GOSH, "compact");
    let other_book = k1::book(&PACKAGES, &GOSH, "extended");
    let compact = [compact_book[..32].as_ref(), DEAL[32..].as_ref()]
        .concat()
        .try_into()
        .unwrap();
    let s1 = StreamTerms {
        model_hash: <sha2::Sha256 as sha2::Digest>::digest(b"extended").into(),
        buyer_wallet: Address(wallet()),
        buyer_pubkey: [8; 32],
        buyer_box_pubkey: [9; 32],
        seller: Seller {
            wallet: Address(OTHER_WALLET),
            miner_pubkey: [10; 32],
            tls_spki_sha256: [11; 32],
            prices: Prices {
                input: 100,
                cached: 10,
                output: 100,
            },
            context_length: 4096,
            provider: b"https://bench.example/v1".to_vec(),
        },
        closing_s: 1200,
        stream_idle_s: 3600,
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
        init: BookInit::decode(&mut Reader::new(&[0; 4096])).unwrap(),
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
                field("flags", "u64", json!("0")),
            ]),
        )
    };
    let fake = Arc::new(Mutex::new(Fake {
        accounts: BTreeMap::from([(account(&other_book), account_payload(other_book, &state))]),
        blocks: BTreeMap::from([
            ("01".into(), block("01", 7)),
            ("02".into(), block("02", 7)),
            ("04".into(), block("04", 7)),
            ("05".into(), block("05", 7)),
        ]),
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
    let proof = Arc::new(Proof::default());
    let chain = NetworkChain::new(settings, &[], &[PARAMETERS], proof.clone()).unwrap();
    chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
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
    // 3.1: these events are taken as served.
    assert!(proof.rows().is_empty());
}

#[tokio::test]
async fn buyer_discovery_revisits_the_extended_deal_when_s1_appears() {
    use tee_market_api::{
        Address, BookInit, BookState, Decode, Encode, Prices, Protected, Reader, Seller,
        StreamTerms,
    };
    let compact_book = k1::book(&PACKAGES, &GOSH, "compact");
    let other_book = k1::book(&PACKAGES, &GOSH, "extended");
    let compact = [compact_book[..32].as_ref(), DEAL[32..].as_ref()]
        .concat()
        .try_into()
        .unwrap();
    let s1 = StreamTerms {
        model_hash: <sha2::Sha256 as sha2::Digest>::digest(b"extended").into(),
        buyer_wallet: Address(wallet()),
        buyer_pubkey: [8; 32],
        buyer_box_pubkey: [9; 32],
        seller: Seller {
            wallet: Address(OTHER_WALLET),
            miner_pubkey: [10; 32],
            tls_spki_sha256: [11; 32],
            prices: Prices {
                input: 100,
                cached: 10,
                output: 100,
            },
            context_length: 4096,
            provider: b"https://bench.example/v1".to_vec(),
        },
        closing_s: 1200,
        stream_idle_s: 3600,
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
        init: BookInit::decode(&mut Reader::new(&[0; 4096])).unwrap(),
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
                field("flags", "u64", json!("0")),
            ]),
        )
    };
    let fake = Arc::new(Mutex::new(Fake {
        accounts: BTreeMap::from([(account(&other_book), account_payload(other_book, &empty))]),
        blocks: BTreeMap::from([
            ("01".into(), block("01", 7)),
            ("02".into(), block("02", 7)),
            ("04".into(), block("04", 7)),
            ("05".into(), block("05", 7)),
        ]),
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
    let proof = Arc::new(Proof::default());
    let chain = NetworkChain::new(settings, &[], &[PARAMETERS], proof.clone()).unwrap();
    chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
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
    // 3.1: these events are taken as served.
    assert!(proof.rows().is_empty());
}

#[tokio::test]
async fn buyer_reconnect_replays_the_spending_events() {
    use tee_market_api::{
        Address, BookInit, BookState, Decode, Encode, Prices, Protected, Reader, Seller,
        StreamTerms,
    };
    let compact_book = k1::book(&PACKAGES, &GOSH, "compact");
    let other_book = k1::book(&PACKAGES, &GOSH, "extended");
    let compact = [compact_book[..32].as_ref(), DEAL[32..].as_ref()]
        .concat()
        .try_into()
        .unwrap();
    let s1 = StreamTerms {
        model_hash: <sha2::Sha256 as sha2::Digest>::digest(b"extended").into(),
        buyer_wallet: Address(wallet()),
        buyer_pubkey: [8; 32],
        buyer_box_pubkey: [9; 32],
        seller: Seller {
            wallet: Address(OTHER_WALLET),
            miner_pubkey: [10; 32],
            tls_spki_sha256: [11; 32],
            prices: Prices {
                input: 100,
                cached: 10,
                output: 100,
            },
            context_length: 4096,
            provider: b"https://bench.example/v1".to_vec(),
        },
        closing_s: 1200,
        stream_idle_s: 3600,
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
        init: BookInit::decode(&mut Reader::new(&[0; 4096])).unwrap(),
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
                field("flags", "u64", json!("0")),
            ]),
        )
    };
    let fake = Arc::new(Mutex::new(Fake {
        accounts: BTreeMap::from([(account(&other_book), account_payload(other_book, &state))]),
        blocks: BTreeMap::from([
            ("01".into(), block("01", 7)),
            ("02".into(), block("02", 7)),
            ("04".into(), block("04", 7)),
            ("05".into(), block("05", 7)),
        ]),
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
    let proof = Arc::new(Proof::default());
    let chain = NetworkChain::new(settings, &[], &[PARAMETERS], proof.clone()).unwrap();
    chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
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

#[tokio::test]
async fn an_unavailable_extended_opening_does_not_hold_the_book_cursor() {
    use tee_market_api::{
        Address, BookInit, BookState, Decode, Encode, Prices, Protected, Reader, Seller,
        StreamState, StreamTerms,
    };

    let s1 = StreamTerms {
        model_hash: [7; 32],
        buyer_wallet: Address(OTHER_WALLET),
        buyer_pubkey: [8; 32],
        buyer_box_pubkey: [9; 32],
        seller: Seller {
            wallet: Address(wallet()),
            miner_pubkey: [10; 32],
            tls_spki_sha256: [11; 32],
            prices: Prices {
                input: 100,
                cached: 10,
                output: 100,
            },
            context_length: 4096,
            provider: b"https://bench.example/v1".to_vec(),
        },
        closing_s: 1200,
        stream_idle_s: 3600,
        commission_bp: 50,
        deal_money: 80_000_000,
        handover_backing: 6_000_000,
        protected: Some(Protected {
            tee_profile_sha256: [12; 32],
            offer_evidence_sha256: [13; 32],
        }),
        covered: None,
    };
    let stream = tee_market_api::k1::stream(&Address(BOOK), &[14; 32], 1, &s1).0;
    let init = tee_market_api::k1::stream_init(&s1);
    let state = BookState {
        init: BookInit::decode(&mut Reader::new(&[0; 4096])).unwrap(),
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
    let deal = StreamState {
        terms: s1,
        last_activity: 100,
        ends_at: 0,
        done: false,
        handover_sent: false,
        funded: 0,
        paid: 0,
        epoch: Default::default(),
        low: 0,
        window: [0; tee_market_api::WINDOW_BYTES],
        remaining_allocations: None,
    };
    let deal = [vec![tee_market_api::ROLE_STREAM], deal.to_bytes()].concat();
    let fake = Fake {
        unavailable_state: Some(account(&BOOK)),
        accounts: BTreeMap::from([(account(&BOOK), account_payload(BOOK, &state))]),
        blocks: BTreeMap::from([("b1".into(), block("b1", 7))]),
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

    // P10, X11.1: a request opens the deal with one read, of its own account.
    {
        let mut fake = link.fake.lock().unwrap();
        fake.accounts
            .insert(account(&stream), account_payload(stream, &deal));
        fake.account_reads.clear();
    }
    let lookup = link.chain.lookup_deal(stream).await.unwrap();
    assert_eq!(names(&lookup.events), ["tee.stream.extended"]);
    assert_eq!(lookup.events[0].data["s1"], hex::encode(&init));
    {
        let mut fake = link.fake.lock().unwrap();
        assert_eq!(fake.account_reads, [account(&stream)]);
        fake.accounts.remove(&account(&stream));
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
async fn seller_defers_service_effect_until_its_proven_native_cause_is_observed() {
    use sandbox_records::{Profile, Record, SandboxConfigure};
    let release = sandbox_order::release();
    let config = SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_minute: 5,
        slots: 1,
    };
    let call = tee_seller::sandbox::configure_call(&release, &wallet_key(), &config).unwrap();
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
            field("min_price_per_minute", "u128", json!("5")),
            field("slots", "u64", json!("1")),
            field("sandbox_nonce", "u64", json!("100002")),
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
        ]),
    );
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![enabled.clone()],
        blocks: BTreeMap::from([("b1".into(), block("b1", 7))]),
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let proof = Arc::new(Proof::default());
    let tx = enabled["tx_hash"].as_str().unwrap().to_owned();
    let pair = |address: [u8; 64]| {
        (
            address[..32].try_into().unwrap(),
            address[32..].try_into().unwrap(),
        )
    };
    proof.messages.lock().unwrap().insert(
        tx.clone(),
        (
            serde_json::from_value(enabled).unwrap(),
            Inbound {
                hash: hex::decode(&tx).unwrap().try_into().unwrap(),
                source: Some(pair(wallet())),
                destination: pair(call.to),
                signer: None,
                method_id: tee_seller::method_id("sandbox.configure"),
                deploy: false,
                body: Vec::new(),
                event_index: 0,
            },
        ),
    );
    proof.handlers.lock().unwrap().insert(tx, nonce);
    *proof.input.lock().unwrap() = Some((
        tee_seller::method_id("wallet.send"),
        call.send_body(1_001).unwrap(),
    ));
    let chain = NetworkChain::new(settings(url, root, &memory.0), &[], &[], proof).unwrap();
    let key = chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
    chain.observe_seller(wallet(), &key, Some(&release));
    assert!(chain.next_events().await.unwrap().events.is_empty());

    fake.lock().unwrap().rows.insert(0, sent);
    let read = chain.next_events().await.unwrap();
    assert_eq!(read.events.len(), 2);
    assert_eq!(read.events[0].name, "tee.wallet.sent");
    assert_eq!(read.events[1].name, tee_seller::sandbox::CONFIGURED);
    assert_eq!(read.events[1].data["sandbox_nonce"], nonce);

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
        min_price_per_minute: 5,
        slots: 1,
    };
    let call = tee_seller::sandbox::configure_call(&release, &wallet_key(), &config).unwrap();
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
            field("min_price_per_minute", "u128", json!("5")),
            field("slots", "u64", json!("1")),
        ]),
    );
    // A genuine later Wallet send is visible before the configuration send 01 is archived.
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![enabled.clone(), send("03", BOOK, nonce + 1)],
        blocks: BTreeMap::from([("b1".into(), block("b1", 7))]),
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let proof = Arc::new(Proof::default());
    let tx = enabled["tx_hash"].as_str().unwrap().to_owned();
    let pair = |address: [u8; 64]| {
        (
            address[..32].try_into().unwrap(),
            address[32..].try_into().unwrap(),
        )
    };
    proof.messages.lock().unwrap().insert(
        tx.clone(),
        (
            serde_json::from_value(enabled).unwrap(),
            Inbound {
                hash: hex::decode(&tx).unwrap().try_into().unwrap(),
                source: Some(pair(wallet())),
                destination: pair(call.to),
                signer: None,
                method_id: tee_seller::method_id("sandbox.configure"),
                deploy: false,
                body: Vec::new(),
                event_index: 0,
            },
        ),
    );
    proof.handlers.lock().unwrap().insert(tx, nonce);
    *proof.input.lock().unwrap() = Some((
        tee_seller::method_id("wallet.send"),
        call.send_body(1_001).unwrap(),
    ));
    let chain = NetworkChain::new(settings(url, root, &memory.0), &[], &[], proof).unwrap();
    let key = chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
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
    assert_eq!(read.events[0].data["sandbox_configure"], true);
    assert_eq!(
        read.events[0].data["sandbox_config"],
        json!(hex::encode(config.to_canonical()))
    );
    assert_eq!(read.events[1].name, tee_seller::sandbox::CONFIGURED);
    assert_eq!(read.events[1].data["sandbox_nonce"], nonce);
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
        min_price_per_minute: 5,
        slots: 1,
    };
    let call = tee_seller::sandbox::configure_call(&release, &wallet_key(), &config).unwrap();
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
            field("min_price_per_minute", "u128", json!("5")),
            field("slots", "u64", json!("1")),
        ]),
    );
    // The incremental Wallet read sees only 03; the cause 04 of the Service's 05 is archived
    // before the Service's recovery reads the Wallet.
    let fake = Arc::new(Mutex::new(Fake {
        rows: vec![send("03", BOOK, nonce + 1), enabled.clone()],
        archived_before_named: vec![send("04", call.to, nonce)],
        blocks: BTreeMap::from([("b1".into(), block("b1", 7))]),
        ..Fake::default()
    }));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let proof = Arc::new(Proof::default());
    let tx = enabled["tx_hash"].as_str().unwrap().to_owned();
    let pair = |address: [u8; 64]| {
        (
            address[..32].try_into().unwrap(),
            address[32..].try_into().unwrap(),
        )
    };
    proof.messages.lock().unwrap().insert(
        tx.clone(),
        (
            serde_json::from_value(enabled).unwrap(),
            Inbound {
                hash: hex::decode(&tx).unwrap().try_into().unwrap(),
                source: Some(pair(wallet())),
                destination: pair(call.to),
                signer: None,
                method_id: tee_seller::method_id("sandbox.configure"),
                deploy: false,
                body: Vec::new(),
                event_index: 0,
            },
        ),
    );
    proof.handlers.lock().unwrap().insert(tx, nonce);
    *proof.input.lock().unwrap() = Some((
        tee_seller::method_id("wallet.send"),
        call.send_body(1_001).unwrap(),
    ));
    let chain = NetworkChain::new(settings(url, root, &memory.0), &[], &[], proof).unwrap();
    let key = chain.wallet_public_key(seed_hex().as_bytes()).unwrap();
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

    // The next read sees 04 after the Wallet cursor, then a mandatory read fails.
    fake.lock().unwrap().fail_account = Some(account(&PARAMETERS));
    assert!(chain.next_events().await.is_err());
    fake.lock().unwrap().fail_account = None;

    // The retry still reads the Wallet after 03 and does not deliver 04 again.
    all.extend(chain.next_events().await.unwrap().events);
    assert_eq!(wallet_reads(&fake), [Value::Null, json!("03"), json!("03")]);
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
            market_package_vector: IDS,
            ..sandbox_order::release()
        }
    }

    /// The files of `/etc/tee-miner`; the image directory is their `seller`.
    pub fn write(etc: &Path) -> PathBuf {
        let image = etc.join("seller");
        fs::create_dir(&image).unwrap();
        fs::write(etc.join("network-release.json"), release().to_canonical()).unwrap();
        let sandbox = json!({"daughter_release": hex::encode(DAUGHTER),
            "module_address": "198.51.100.9:8700", "module_operator": hex::encode(OPERATOR)});
        fs::write(image.join("sandbox.json"), sandbox.to_string()).unwrap();
        image
    }

    /// The K3 row that admits the daughter release, with its proven event and input.
    pub fn admitted() -> (Value, (Event, Inbound)) {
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
        let k3 = k1::code_store(&k1::PackageIds::WithCatalog(IDS), &GOSH);
        let mut row = row(
            "01",
            k3,
            "tee.daughter_release.admitted",
            &format!("{:0>64}", "01"),
            100,
            json!([
                field("manifest_sha256", "data", data(&manifest.sha256())),
                field("platform", "data", data(b"snp")),
                field("release_id", "data", data(&DAUGHTER)),
            ]),
        );
        row["event_class"] = json!("1300");
        row["topics"] = json!([hex::encode(k3)]);
        let text = |record: Vec<u8>| String::from_utf8(record).unwrap();
        let body = format!(
            "{{\"release_id\":\"{}\",\"platform\":\"snp\",\"manifest_sha256\":\"{}\",\
             \"manifest\":{},\"network_release\":{}}}",
            hex::encode(DAUGHTER),
            hex::encode(manifest.sha256()),
            text(manifest.to_canonical()),
            text(release.to_canonical()),
        );
        let inbound = Inbound {
            hash: [0; 32],
            source: Some((GOSH, GOSH)),
            destination: (k3[..32].try_into().unwrap(), k3[32..].try_into().unwrap()),
            signer: None,
            method_id: tee_seller::method_id("code_store.add_daughter"),
            deploy: false,
            body: [&(body.len() as u32).to_le_bytes()[..], body.as_bytes()].concat(),
            event_index: 0,
        };
        (row.clone(), (serde_json::from_value(row).unwrap(), inbound))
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
                ([("miner-seq", "1")], seed_hex()).into_response()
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
    serve_chain(image, Fake::default(), &[], |fake| {
        seen(&fake.event_reads())
    })
    .await;
}

/// `serve_until` with the further state `fake` and the later proven events `proofs`, until `seen`
/// holds of the Block Manager. The wait has no time limit: the program reads and proves every event
/// with its own requests, so the time it takes is that of the machine's load.
async fn serve_chain(
    image: &Path,
    mut fake: Fake,
    proofs: &[fx::Proved],
    mut seen: impl FnMut(&mut Fake) -> bool,
) {
    let (row, proven) = sandbox_image::admitted();
    fake.rows.insert(0, row);
    let id = format!("{:0>64}", "01");
    fake.blocks.insert(id.clone(), block(&id, 7));
    let fake = Arc::new(Mutex::new(fake));
    let (url, root) = block_manager(fake.clone()).await;
    let memory = Memory::new();
    let mut json = network_json();
    json["block_manager"] = json!(url);
    json["roots"] = json!([hex::encode(root)]);
    json["packages"] = json!(hex::encode(sandbox_image::IDS));
    json["time_to_produce_block_millis"] = json!(10);
    let start = Start::read(json.to_string().as_bytes(), image, &memory.0).unwrap();
    let proof = Arc::new(Proof::default());
    let tx = proven.0.tx_hash.clone();
    {
        let mut messages = proof.messages.lock().unwrap();
        messages.insert(tx, proven);
        for proven in proofs {
            messages.insert(proven.0.tx_hash.clone(), proven.clone());
        }
    }
    let tools = support::socket_directory();
    let socket = start_socket(tools.path()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let clock = Arc::new(support::FakeClock::default());
    let serving = tee_seller::network::serve(start, proof, socket, clock, listener);
    let observed = async {
        while !seen(&mut fake.lock().unwrap()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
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
            .any(|read| read["name"] == json!(tee_seller::sandbox::ORDER_CREATED))
    })
    .await;
}

/// The state that an account read gives of an initialized account with `shell` and no data.
fn funded_payload(address: [u8; 64], shell: u128) -> String {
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
    boc.extend(tee_market_api::blake3::hash(b""));
    boc.push(1);
    boc.extend(0u64.to_le_bytes());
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
    // Each send of the seller program is one line of `sent`.
    let sdk = image.join("avm-local-stand");
    let script = "#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"${0%/*}/sent\"\n";
    fs::write(&sdk, script).unwrap();
    fs::set_permissions(&sdk, fs::Permissions::from_mode(0o755)).unwrap();

    let release = sandbox_image::release();
    let (network, vector) = (release.network, release.market_package_vector);
    let seller = SigningKey::from_bytes(&hex::decode(seed_hex()).unwrap().try_into().unwrap());
    let seller_pubkey = seller.verifying_key().to_bytes();
    let seller_wallet = sbc3::wallet(&network, &vector, &seller_pubkey).unwrap();
    let k3 = daughter_chain::code_store(&release).unwrap();
    let nitro = daughter_chain::verifier(&release, "nitro").unwrap();
    let operator_order = sbc3::operator_order(&network, &vector, &OPERATOR).unwrap();
    let terms = sandbox_records::Terms {
        seller_wallet,
        ..sandbox_order::terms()
    };
    let mut fake = Fake::default();
    let mut proofs = Vec::new();
    let add = |fake: &mut Fake, at: &str, event: &Event| {
        let fields: Vec<Value> = event
            .fields
            .iter()
            .map(|f| field(&f.name, &f.kind, json!(f.value)))
            .collect();
        let source: Vec<u8> =
            hex::decode(format!("{}{}", event.src_dapp_id, event.src_account)).unwrap();
        let mut row = row(
            at,
            source.try_into().unwrap(),
            &event.event_name,
            &event.block_id,
            event.time,
            json!(fields),
        );
        row["tx_hash"] = json!(event.tx_hash);
        row["event_class"] = json!(event.event_class);
        row["topics"] = json!(event.topics);
        fake.blocks
            .insert(event.block_id.clone(), block(&event.block_id, 7));
        fake.rows.push(row);
    };

    let retiring = fx::daughter_retiring(&k3, &DAUGHTER, 500);
    add(&mut fake, "02", &retiring.0);
    proofs.push(retiring);
    // The seller's service takes orders.
    let service = sandbox::service_address(&release, &seller_pubkey).unwrap();
    let mut configured = fx::event(
        &service,
        sandbox::CONFIGURED,
        &[
            fx::num("enabled", 1),
            ("min_price_per_minute".into(), "u128", "5".into()),
            fx::data("profile", &terms.profile.to_canonical()),
            fx::num("slots", 5),
        ],
        3,
    );
    configured.event_class = "1300".into();
    add(&mut fake, "03", &configured);
    let input = fx::internal(&seller_wallet, &service, "sandbox.configure", Vec::new());
    proofs.push((configured, input));

    // The customers' orders: 1 CLOSED, 2 ordered from the module, 3 new.
    let mut orders = Vec::new();
    let mut wallets = Vec::new();
    for number in [1u8, 2, 3] {
        let at = format!("1{number}");
        let (order, created, proven) =
            sandbox_order::created_of(&release, terms.clone(), &at, number, true);
        fake.blocks
            .insert(proven.0.block_id.clone(), block(&proven.0.block_id, 7));
        fake.rows.push(created);
        let verified = sandbox::verify(&proven.0, &proven.1, &release).unwrap();
        proofs.push(proven);
        orders.push(order);
        // S8.2: the rental's own ordering wallet, of the seller's key and the rental.
        let identity = sbc3::rental_correlation(&network, &order, &seller_wallet);
        let mut preimage = b"gosh-sandbox/ordering-wallet\0".to_vec();
        preimage.extend(seller.as_bytes());
        preimage.extend(identity);
        let ordering = SigningKey::from_bytes(&sha256(&preimage));
        let ordering_pubkey = ordering.verifying_key().to_bytes();
        let wallet = sbc3::wallet(&network, &vector, &ordering_pubkey).unwrap();
        wallets.push(wallet);
        fake.accounts
            .insert(account(&wallet), funded_payload(wallet, 1 << 100));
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
        let (paid, call) =
            sandbox::daughter_order(&release, &verified, &purchase, &seller, &ordering_pubkey)
                .unwrap();
        let at = 0x20 + number;
        let input = fx::internal(
            &wallet,
            &operator_order,
            "miner.order.order",
            fx::abi(&call.body),
        );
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
        let ordered = fx::event(
            &operator_order,
            "deploy.daughter.ordered",
            &[
                fx::num("module_generation", 3),
                fx::data("module_release_id", &[0x20; 32]),
                fx::num("order", number.into()),
                fx::num("provider", 2),
                fx::data("release_id", &DAUGHTER),
                fx::data("service", &paid.service),
                fx::data("wallet", &wallet),
            ],
            at,
        );
        add(&mut fake, &format!("2{number}"), &order_event);
        add(&mut fake, &format!("2{number}1"), &ordered);
        proofs.push((order_event, input));
        if number != 1 {
            continue;
        }
        let module = SigningKey::from_bytes(&[0x21; 32]);
        let delivery = fx::ModuleDelivery {
            operator: OPERATOR,
            module_wallet: sbc3::wallet(&network, &vector, &module.verifying_key().to_bytes())
                .unwrap(),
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
            seller_pubkey,
            machine_id_sha256: [0x94; 32],
            hw_identity: [0x95; 32],
            deployed_at: 100,
        };
        let answer = delivery.tda2(0, [0; 32], [0x96; 32]);
        let digest = sha256(&answer);
        for (at, proven) in [
            ("31", delivery.recorded(&digest)),
            ("32", delivery.certified(&digest)),
            ("33", delivery.answered(&answer, 13)),
        ] {
            add(&mut fake, at, &proven.0);
            proofs.push(proven);
        }
        let mut closed = fx::event(
            &order,
            sandbox::LEASE_CLOSED,
            &[
                fx::num("closed_at", 400),
                fx::num("delivered", 0),
                ("refund".into(), "u128", "1".into()),
            ],
            0x34,
        );
        closed.event_class = "1300".into();
        add(&mut fake, "34", &closed);
        let input = fx::internal(&order, &order, "sandbox.close", Vec::new());
        proofs.push((closed, input));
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
    let input = fx::internal(
        &seller_wallet,
        &orders[0],
        "sandbox.release_daughter",
        Vec::new(),
    );
    proofs.push((released.clone(), input));

    let sent = |from: &[u8; 64], to: &[u8; 64], method: &str| {
        let from = format!("--address {}:{} ", dapp(from), account(from));
        let call = [&to[..], &method_id(method).to_le_bytes()].concat();
        let call = format!("0x{}", hex::encode(call));
        fs::read_to_string(image.join("sent"))
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains(&from) && line.contains(&call))
            .count()
    };
    let mut committed = false;
    serve_chain(&image, fake, &proofs, |fake| {
        let release = sent(&seller_wallet, &orders[0], "sandbox.release_daughter");
        let deleted = |i: usize| sent(&wallets[i], &operator_order, "miner.order.delete_machine");
        if !committed {
            // R7 accepts the deletion of a recorded delivery only after the release.
            assert_eq!(deleted(0), 0);
            if release > 0 {
                add(fake, "35", &released);
                committed = true;
            }
        }
        // A call is sent once.
        let sends = [release, deleted(0), deleted(1)];
        assert!(sends.iter().all(|sends| *sends <= 1), "{sends:?}");
        sends == [1; 3]
    })
    .await;
    // Nothing is bought, funded or delivered, and no other call is made.
    for wallet in &wallets {
        assert_eq!(sent(wallet, &operator_order, "miner.order.order"), 0);
        assert_eq!(sent(&seller_wallet, wallet, "receive"), 0);
    }
    for order in &orders {
        assert_eq!(sent(&seller_wallet, order, "sandbox.invoice"), 0);
    }
}

/// Without `sandbox.json` the program serves as before and reads no Sandbox order.
#[tokio::test]
async fn the_release_seller_program_without_sandbox_inputs_reads_no_order() {
    let etc = tempfile::tempdir().unwrap();
    let image = sandbox_image::write(etc.path());
    fs::remove_file(image.join("sandbox.json")).unwrap();
    serve_until(&image, |reads| {
        let order = json!(tee_seller::sandbox::ORDER_CREATED);
        assert!(reads.iter().all(|read| read["name"] != order));
        reads.len() > 200
    })
    .await;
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
        ("module_address", json!("module.invalid:8700")),
        ("module_operator", Value::Null),
    ] {
        let mut bad = good.clone();
        bad[name] = value;
        fs::write(&file, bad.to_string()).unwrap();
        assert!(read(&image).is_err(), "{name}");
    }
    fs::write(&file, good.to_string()).unwrap();
    let release = etc.path().join("network-release.json");
    let mut other = sandbox_image::release();
    other.market_package_vector[0] ^= 1;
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
    let wallet = tee_market_api::k1::wallet(&market, &wallet_key());
    assert_eq!(chain.wallet_address(&wallet_key()), Some(wallet.0));
    let read = chain.native_account(BOOK).await.unwrap().unwrap();
    assert_eq!((read.nackl, read.shell), (7, 11));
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

/// 3.1, G11: the answers to one call of the wallet are the events whose message has its nonce as
/// the callback handler. Their blocks are read once each, at most 32 at a time; an event whose
/// block is not served or does not hold it fails the read.
#[tokio::test]
async fn the_answers_to_a_mining_call_are_read_from_their_blocks_together() {
    const LEVEL: &str = "tee.boosts.level";
    let mut fake = Fake {
        delay: Duration::from_millis(50),
        ..Fake::default()
    };
    // Two events in a block, and one of another name, whose block no read needs.
    for event in 0..80u64 {
        let (order, id) = (format!("{event:03}"), format!("b{:02}", event / 2));
        fake.rows
            .push(row(&order, BOOK, LEVEL, &id, event, json!([])));
        fake.blocks.insert(id.clone(), block(&id, event));
    }
    fake.rows.push(row(
        "080",
        BOOK,
        "tee.boosts.withdrawn",
        "b99",
        80,
        json!([]),
    ));
    let blocks: Vec<String> = fake.blocks.keys().cloned().collect();
    let rows = fake.rows.clone();
    let link = link(fake, |_| {}).await;
    for (event, row) in rows.iter().enumerate() {
        let tx = row["tx_hash"].as_str().unwrap().to_owned();
        let input = Inbound {
            hash: [1; 32],
            source: None,
            destination: ([0; 32], [0; 32]),
            signer: None,
            method_id: 1,
            deploy: false,
            body: Vec::new(),
            event_index: 0,
        };
        let held = (serde_json::from_value(row.clone()).unwrap(), input);
        let mut messages = link.proof.messages.lock().unwrap();
        messages.insert(tx.clone(), held);
        // Of every three events one is this call's, one another call's and one has no handler.
        if event % 3 < 2 {
            let handler = 77 + event as u64 % 3;
            link.proof.handlers.lock().unwrap().insert(tx, handler);
        }
    }
    let answers = async || {
        let events = link.chain.account_events(BOOK, LEVEL, 0, Some(77)).await?;
        Ok::<_, String>(events.iter().map(|event| event.block_time).collect())
    };
    let own: Vec<u64> = (0..80).step_by(3).collect();
    assert_eq!(answers().await, Ok(own));
    {
        let fake = link.fake.lock().unwrap();
        let read = fake.requests.iter();
        let read = read.filter_map(|(_, request)| request["variables"]["hash"].as_str());
        let mut read: Vec<&str> = read.collect();
        read.sort_unstable();
        assert_eq!(read, blocks);
        assert!((2..=32).contains(&fake.most_open), "{}", fake.most_open);
    }
    link.proof.refuses.store(true, Ordering::SeqCst);
    assert!(answers().await.is_err());
    link.proof.refuses.store(false, Ordering::SeqCst);
    link.fake.lock().unwrap().blocks.remove("b39");
    assert!(answers().await.is_err());
}

/// The Boosts migration: the one Init of a key goes only with its whole funding and only as the
/// wallet code of the network.
#[tokio::test]
async fn a_migration_wallet_init_needs_its_funding_and_the_code_of_the_network() {
    let release = tempfile::tempdir().unwrap();
    for name in ["wallet.wasm", "wallet.descriptor"] {
        fs::write(release.path().join(name), b"another code").unwrap();
    }
    let acab = release.path().join("wallet.acab");
    let link = link(Fake::default(), |settings| settings.wallet_acab = acab).await;
    let seed: [u8; 32] = hex::decode(seed_hex()).unwrap().try_into().unwrap();
    let wallet = link.chain.wallet_address(&wallet_key()).unwrap();
    let funding = link.chain.wallet_init_funding();
    for (payload, reason) in [
        (uninitialized_payload(wallet, funding - 1), "holds"),
        (account_payload(wallet, b"state"), "uninitialized"),
        (uninitialized_payload(wallet, funding), "wallet code"),
    ] {
        let accounts = BTreeMap::from([(account(&wallet), payload)]);
        link.fake.lock().unwrap().accounts = accounts;
        let refused = link.chain.init_wallet_with_migration(&seed).await;
        assert!(
            matches!(&refused, Err(SendError::Refused(text)) if text.contains(reason)),
            "{reason}: {refused:?}"
        );
    }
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
            wallet: wallet_key(),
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
    assert_eq!(
        names(&old),
        ["tee.wallet.sent", "tee.call.failed", "tee.wallet.sent"]
    );
    assert_eq!(
        old.iter()
            .map(|e| e.data["nonce"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [7, 7, 9]
    );
    node.fake.lock().unwrap().fail_account = Some(account(&wallet()));
    assert!(node.chain.next_events().await.is_err());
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
    let book = k1::book(&PACKAGES, &GOSH, MODEL);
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
    let offer = |seller| {
        json!([
            address("seller_wallet", seller),
            field("signed_at", "u64", json!("1")),
            field("miner_pubkey", "data", data(&miner_key())),
            field(
                "provider",
                "data",
                data(&support::endpoint_digest(support::PROVIDER))
            )
        ])
    };
    let close = |deal| {
        json!([
            address("stream", deal),
            address("seller_wallet", wallet()),
            field("n", "u64", json!("1")),
            field("amount", "u128", json!("5")),
            field("status", "u64", json!("1"))
        ])
    };
    let mut registration = support::registration(NOW - 1, NOW + 600);
    registration["wallet_pubkey"] = data(&wallet_key());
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
        row("01", wallet(), "tee.registration", "b1", NOW, json!(fields)),
        event(
            "02",
            "tee.book.created",
            json!([field(
                "model_hash",
                "data",
                data(&<sha2::Sha256 as sha2::Digest>::digest(MODEL.as_bytes()))
            )]),
        ),
        event("03", "tee.offer.stored", offer(wallet())),
        event("04", "tee.offer.stored", offer(OTHER_WALLET)),
        event("05", "tee.stream.deployed", deployment(open)),
        event("06", "tee.stream.deployed", deployment(ended)),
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
            json!([field("ends_at", "u64", json!("999"))]),
        ),
    ];
    let fixture = || Fake {
        rows: rows.clone(),
        blocks: BTreeMap::from([("b1".into(), block("b1", 7))]),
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
            "tee.registration",
            "tee.book.created",
            "tee.offer.stored",
            "tee.stream.deployed",
            "tee.stream.deployed",
            "tee.request.closed",
            "tee.stream.ended"
        ]
    );
    assert_eq!(read.events[2].data["seller_wallet"], hex::encode(wallet()));
    assert_eq!(read.events[5].data["stream"], hex::encode(open));
    assert_eq!(all.events.len(), 10);
    let replay = |events| {
        let mut seller = Seller::new(
            Identities {
                wallet: wallet_key(),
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
            "cost":5,"nonce":7+n,"cert":support::certificate(stream,n,1)})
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
    filtered.fake.lock().unwrap().requests.clear();
    filtered.chain.next_events().await.unwrap();
    let fake = filtered.fake.lock().unwrap();
    let follows = |deal| {
        fake.requests
            .iter()
            .any(|(_, r)| r["variables"]["account"] == account(&deal))
    };
    assert!(follows(open));
    assert!(!follows(ended));
}

#[tokio::test]
async fn a_silent_block_manager_cannot_block_a_node_read() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let memory = Memory::new();
    let origin = format!("https://{}", silent.local_addr().unwrap());
    let chain = NetworkChain::new(
        settings(origin, authority().0, &memory.0),
        &[BOOK],
        &[PARAMETERS],
        Arc::new(Proof::default()),
    )
    .unwrap();
    let started = Instant::now();
    let (held, other, result, account) = tokio::time::timeout(Duration::from_secs(22), async {
        tokio::join!(
            silent.accept(),
            silent.accept(),
            chain.newest_block(),
            chain.account_data(&BOOK)
        )
    })
    .await
    .expect("silent Block Manager stalled a node read");
    let _socket = held.unwrap();
    let _account_socket = other.unwrap();
    assert_eq!(account.unwrap_err(), "cannot reach the Block Manager");
    assert_eq!(result.unwrap_err(), "cannot reach the Block Manager");
    assert!(started.elapsed() >= Duration::from_secs(15));
}
