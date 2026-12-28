//! The chain link of a network (`TEE_Market.md` introduction, 3.1): the seller program and the
//! buyer client send their wallet's messages through a network node that the AVM SDK selects,
//! and read the contracts' events from a Block Manager of the network over TLS, through its
//! `blockchain { avm_events }`, which serves the events of finalized blocks only. Where a rule
//! needs the inbound message of an event's transaction, or the event's exact record, the event's
//! block is read from the same Block Manager and its commitments are checked to hold them.

use crate::{
    daughter::{Appraiser, Daughter, DaughterAppraiser, Trust},
    daughter_chain as dc,
    daughter_tls::Tls,
    k1, mining, sandbox,
    sandbox::Rent,
    sdk_key_file,
    state::{decode_hex, strict_json, Terms},
    stream_opening::{ExtendedStream, S1_FIELD},
    BookAccount, Chain, ChainUpdate, Event, Fees, Identities, NativeAccount, Runtime, SandboxRun,
    Seller, SendError, SystemClock, WalletCall,
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use futures_util::future::join_all;
use sandbox_records::{sbc3, NetworkRelease, Record};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Output,
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc, Mutex, OnceLock, RwLock, RwLockReadGuard,
    },
    time::Duration,
};
use tokio::{process::Command, sync::Mutex as AsyncMutex, time::Instant};
use zeroize::Zeroizing;

/// What the chain link of a network is given.
#[derive(Clone)]
pub struct Settings {
    /// The HTTPS origin of the Block Manager that the program reads (introduction).
    pub block_manager: String,
    /// The trust roots of that Block Manager's certificate, DER.
    pub roots: Vec<Vec<u8>>,
    /// `time_to_produce_block_millis` of the network's global configuration: a read of the
    /// event view starts once per this time, and at once after a read that took longer.
    pub block_production_ms: u64,
    /// The base URL of the node API at which the AVM SDK starts; it follows the node's answer
    /// to the producer itself (AVM SDK `cli-reference.md`, Network client).
    pub node: String,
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
    /// The network's `max_message_execution_fuel` and `fuel_per_shell` (AVM `avm-config.md`).
    pub max_message_execution_fuel: u64,
    pub fuel_per_shell: u64,
    /// K1: the GOSH DApp id and the package ids.
    pub gosh: [u8; 32],
    pub packages: k1::PackageIds,
    /// P7: the book's published code, which the deploy of a book names (AVM SDK
    /// `cli-reference.md`, `network-deploy --committed`).
    pub book: BookArtifacts,
}

/// The WASM module, ACAB and descriptor of a contract's published code.
#[derive(Clone)]
pub struct BookArtifacts {
    pub wasm: PathBuf,
    pub acab: PathBuf,
    pub descriptor: PathBuf,
}

/// 3.1: the check of an event in its block, whose commitments must hold the event of `row`, an
/// `avm_events` node, and what is read with it.
pub trait EventProof: Send + Sync {
    /// M N5: the method id and the body of the inbound message of the event's transaction to its
    /// contract.
    fn linked_input(&self, row: &Value, block: &Value) -> Option<(u64, Vec<u8>)>;
    /// GOSH Sandbox §2: the event as its block holds it with the inbound message of its
    /// transaction.
    fn prove_message(
        &self,
        _row: &Value,
        _block: &Value,
    ) -> Option<(tee_event_proof::Event, tee_event_proof::Inbound)> {
        None
    }
    /// The same authenticated message with the native callback request handler. Adapters that
    /// cannot prove it must return no handler, never infer it from configuration content.
    fn prove_message_with_handler(
        &self,
        row: &Value,
        block: &Value,
    ) -> Option<(
        tee_event_proof::Event,
        tee_event_proof::Inbound,
        Option<u64>,
    )> {
        self.prove_message(row, block)
            .map(|(event, input)| (event, input, None))
    }
    /// The event's exact canonical record (D1).
    fn record(&self, _row: &Value, _block: &Value) -> Option<Vec<u8>> {
        None
    }
}

/// The reason of a read whose GraphQL reply has errors.
const QUERY_FAILED: &str = "the Block Manager query failed";

/// The reason of a read that needs a block which the Block Manager does not hold.
const NO_BLOCK: &str = "the Block Manager serves no such block";

/// 3.1: how many requests of one read, for the events of its accounts or for blocks, are open at a
/// time.
const READS: usize = 32;

/// 3.1: the blocks of the events of one read whose rules need more than the event itself. They are
/// read ahead in the order of the events, `READS` at a time; `None` is an answer without the
/// block, an error a failed request.
struct Blocks {
    next: VecDeque<String>,
    read: BTreeMap<String, Result<Option<Value>, String>>,
}

impl Blocks {
    /// The blocks of these rows; the events of one block follow each other.
    fn new<'a>(rows: impl IntoIterator<Item = &'a Value>) -> Self {
        let id = |row: &Value| row["block_id"].as_str().map(str::to_owned);
        let mut next: Vec<String> = rows.into_iter().filter_map(id).collect();
        next.dedup();
        Self {
            next: next.into(),
            read: BTreeMap::new(),
        }
    }
}

/// The chain link of one wallet: the queries of its event view and the AVM SDK that sends its
/// messages.
pub struct NetworkChain {
    settings: Settings,
    client: reqwest::Client,
    /// K1: the wallet's address, from its key once the program has it.
    wallet: OnceLock<[u8; 64]>,
    /// The books, which the view follows from the wallet's key on (B5);
    /// a `config` adds the books of its models (P7).
    books: Mutex<Vec<[u8; 64]>>,
    proof: Arc<dyn EventProof>,
    /// The start of the last read of the event view; one read at a time.
    reads: AsyncMutex<Option<Instant>>,
    queries: Mutex<Vec<Query>>,
    /// C11: finalized Buyer observations retained before the shared cursors advance.
    spending_events: Mutex<BTreeMap<[u8; 64], ChainUpdate>>,
    /// P3, P17: the books of the wallet's offers and deals are followed.
    discovered: AtomicBool,
    /// X11.1: discovery events whose S1 was not yet available.
    unopened: Mutex<Vec<Event>>,
    /// P10: the deals of this wallet whose deployment a read on the request path found, and
    /// the last `tee.stream.handover` row read of each, until the view follows the deal.
    looked_up: Mutex<BTreeMap<[u8; 64], Option<String>>>,
    program_view: bool,
    wallet_tail: OnceLock<Option<String>>,
    seller_events: OnceLock<SellerEvents>,
    /// Why the last read of the buyer's event view failed; none after one that succeeded.
    view_error: Mutex<Option<String>>,
    /// Why the last `send` had no effect.
    send_error: Mutex<Option<String>>,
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
    /// A Seller client connected again since the last `next_events`.
    reconnected: AtomicBool,
}

impl SellerEvents {
    /// P19: keeps each Service configuration send until its outcome is read: the Wallet's
    /// `tee.call.failed` of its nonce, or a Service `configured` with that proved native handler
    /// and the original signed configuration.
    fn retain(&self, events: &[Event]) {
        use sandbox_records::Record as _;
        let Some((_, service)) = &self.sandbox else {
            return;
        };
        let address = hex::encode(service);
        let mut sends = self.retained.lock().unwrap();
        // An exact native handler identifies its cause even when cross-account row ordering
        // does not put the Wallet event first within a read.
        sends.extend(
            events
                .iter()
                .filter(|event| {
                    event.source == self.wallet
                        && event.data["to"] == address
                        && event.data["nonce"].is_u64()
                        && event.name == "tee.wallet.sent"
                        && event.data["sandbox_configure"].as_bool() != Some(false)
                })
                .cloned(),
        );
        for event in events {
            let data = &event.data;
            if event.source == self.wallet && data["to"] == address && data["nonce"].is_u64() {
                match event.name.as_str() {
                    "tee.call.failed" if data["status"].is_u64() => {
                        sends.retain(|sent| sent.data["nonce"] != data["nonce"]);
                    }
                    _ => {}
                }
            } else if event.source == *service && event.name == sandbox::CONFIGURED {
                let Some(config) = configured(data) else {
                    continue;
                };
                let Some(nonce) = data["sandbox_nonce"].as_u64() else {
                    continue;
                };
                sends.retain(|sent| {
                    let requested = sent.data["sandbox_config"].as_str().and_then(|bytes| {
                        sandbox_records::SandboxConfigure::from_canonical(&hex::decode(bytes).ok()?)
                            .ok()
                    });
                    sent.data["nonce"].as_u64() != Some(nonce) || requested != Some(config)
                });
            }
        }
    }
}

/// A Service effect may be visible after its Wallet account was read. Keep the optional Service
/// cursor at its old position until the Wallet cause has been observed in this or an earlier read.
fn has_configure_send(
    seller: &SellerEvents,
    service: &[u8; 64],
    nonce: u64,
    events: &[(String, Event)],
) -> bool {
    let address = hex::encode(service);
    let matches = |event: &Event| {
        event.source == seller.wallet
            && event.name == "tee.wallet.sent"
            && event.data["to"] == address
            && event.data["nonce"].as_u64() == Some(nonce)
            && event.data["sandbox_configure"].as_bool() == Some(true)
    };
    events.iter().any(|(_, event)| matches(event))
        || seller.retained.lock().unwrap().iter().any(matches)
}

/// §1: the configuration of a Service `configured` event.
fn configured(data: &Value) -> Option<sandbox_records::SandboxConfigure> {
    use sandbox_records::Record as _;
    let profile = hex::decode(data["profile"].as_str()?).ok()?;
    Some(sandbox_records::SandboxConfigure {
        enabled: match data["enabled"].as_u64()? {
            0 => false,
            1 => true,
            _ => return None,
        },
        profile: sandbox_records::Profile::from_canonical(&profile).ok()?,
        min_price_per_minute: data["min_price_per_minute"].as_str()?.parse().ok()?,
        slots: data["slots"].as_u64()?,
    })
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
    canonical_book: bool,
    sandbox_order: Option<Arc<sandbox::VerifiedOrder>>,
    /// Extended deployments whose account opening could not be read.
    pending_extended: Vec<Value>,
}

impl Query {
    fn new(account: [u8; 64], book: bool) -> Self {
        Self {
            account,
            book,
            name: None,
            after: None,
            canonical_book: false,
            sandbox_order: None,
            pending_extended: Vec::new(),
        }
    }
}

fn promote_book_query(queries: &mut [Query], book: [u8; 64]) -> bool {
    let Some(query) = queries.iter_mut().find(|query| query.account == book) else {
        return false;
    };
    if !query.book {
        query.book = true;
        query.after = None;
    }
    true
}

/// The AVM configuration's `account_init_fee_shells`, a fixed value that the AVM's configuration
/// validation requires (avm-config).
pub const ACCOUNT_INIT_FEE_SHELLS: u128 = tee_market_api::INIT_FEE;

const NEWEST_BLOCK: &str = "{ blockchain { blocks(last: 1) { edges { node { gen_utime } } } } }";
const NEWEST_BLOCK_HEIGHT: &str =
    "{ blockchain { blocks(last: 1) { edges { node { height gen_utime } } } } }";
const NEWEST_BLOCK_SEQ_NO: &str =
    "{ blockchain { blocks(last: 1) { edges { node { seq_no } } } } }";
/// The events a page of 1,000 rows at a time; without `first` the Block Manager gives 50.
const EVENTS: &str = "query($dapp: String, $account: String, $name: String, $after: String) { \
    blockchain { avm_events(src_dapp_id: $dapp, src_account: $account, event_name: $name, \
    first: 1000, after: $after) { edges { node { chain_order block_id src_dapp_id src_account \
    tx_hash lt time seq kind event_class event_name topics fields { name type value } } } \
    pageInfo { endCursor hasNextPage } } } }";
const BLOCK: &str = "query($hash: String!) { blockchain { block(hash: $hash) { block_id data \
    block_merkle_tree_leaves } } }";

impl NetworkChain {
    /// The link whose view follows the `accounts` from their first rows and, once it has the
    /// wallet's key (`wallet_public_key`), the wallet and the `books` from their first rows and
    /// the deals whose terms name the wallet as their seller or buyer wallet once it reads them.
    pub fn new(
        settings: Settings,
        books: &[[u8; 64]],
        accounts: &[[u8; 64]],
        proof: Arc<dyn EventProof>,
    ) -> Result<Self, String> {
        if !settings.block_manager.starts_with("https://") || settings.fuel_per_shell == 0 {
            return Err("invalid network settings".into());
        }
        let mut client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .tls_built_in_root_certs(false);
        for root in &settings.roots {
            let root = reqwest::Certificate::from_der(root).map_err(|_| "invalid trust root")?;
            client = client.add_root_certificate(root);
        }
        let client = client
            .build()
            .map_err(|_| "cannot build the Block Manager client")?;
        let queries = accounts
            .iter()
            .map(|account| Query::new(*account, false))
            .collect();
        Ok(Self {
            settings,
            client,
            wallet: OnceLock::new(),
            books: Mutex::new(books.to_vec()),
            proof,
            reads: AsyncMutex::new(None),
            queries: Mutex::new(queries),
            spending_events: Mutex::default(),
            discovered: AtomicBool::new(false),
            unopened: Mutex::default(),
            looked_up: Mutex::new(BTreeMap::new()),
            program_view: false,
            wallet_tail: OnceLock::new(),
            seller_events: OnceLock::new(),
            view_error: Mutex::default(),
            send_error: Mutex::default(),
        })
    }

    /// P1, P3: read the seller program view, restricted to this Wallet's offers.
    pub fn seller_program(mut self) -> Self {
        self.program_view = true;
        self
    }

    /// X6, P19: the AVM network id that the SDK signs every message for (`--network-id`); none
    /// when the network uses the SDK bundle's default id.
    pub fn network_id(&self) -> Option<[u8; 32]> {
        self.settings.network_id
    }

    /// C11: the view also follows `account` from its first row.
    pub fn follow(&self, account: [u8; 64]) {
        let mut queries = self.queries.lock().unwrap_or_else(|e| e.into_inner());
        if !queries.iter().any(|query| query.account == account) {
            queries.push(Query::new(account, false));
        }
    }

    /// W1: the wallet's `send` with these arguments, the bytes that the wallet's ACAB encodes,
    /// as an external message with this ingress nonce to the K1 wallet of the key `wallet`,
    /// signed with that key by the AVM SDK, which sends it to the node and follows the node to
    /// the producer. Only the node's refusal is a refusal; any other result keeps the call in
    /// flight for the finalized event view (P19).
    pub async fn send(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        arguments: &[u8],
    ) -> Result<(), SendError> {
        let sent = self.send_message(wallet, nonce_ms, arguments).await;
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
    ) -> Result<(), SendError> {
        let seed = seed(wallet).map_err(SendError::Refused)?;
        let settings = &self.settings;
        let key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let to = k1::wallet(&settings.packages, &settings.gosh, &key);
        let mut command = self.sdk("network-call");
        // P19: the message is created in the second of its nonce and expires at the SDK's
        // default, 300 s later.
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
            .arg(self.fuel_fee_shells().to_string())
            .arg("--nonce")
            .arg(nonce_ms.to_string())
            .arg("--created-at")
            .arg((nonce_ms / 1000).to_string());
        let output = self.call_sdk(command, &seed).await?;
        // A consumed message may have failed in the wallet or been in a
        // discarded block. The matching wallet or target event can confirm it.
        Err(send_error(&output.stdout))
    }

    /// One command of the AVM SDK's network client, to the node at which it starts.
    fn sdk(&self, name: &str) -> Command {
        let settings = &self.settings;
        let mut command = Command::new(&settings.sdk);
        command
            .arg(name)
            .arg("--endpoint")
            .arg(&settings.node)
            .arg("--wasmtime-profile")
            .arg(&settings.wasmtime_profile);
        if let Some(id) = settings.network_id {
            command.arg("--network-id").arg(hex::encode(id));
        }
        command
    }

    /// Runs the SDK with the key file of `seed`. Only the SDK process sends the message, so without
    /// that process nothing was sent; after its start a failure leaves the send unknown.
    async fn call_sdk(&self, command: Command, seed: &[u8; 32]) -> Result<Output, SendError> {
        sdk_key_file::start(command, seed, &self.settings.key_dir)
            .map_err(|error| SendError::Refused(format!("the AVM SDK did not start: {error}")))?
            .await
            .map_err(|_| SendError::unknown())
    }

    /// The FUEL reserve of the external message and of the message that the wallet sends: the
    /// network's message cap in SHELL, which a reserve cannot pass (AVM SDK `fuel-and-fees.md`).
    pub fn fuel_fee_shells(&self) -> u64 {
        let settings = &self.settings;
        settings
            .max_message_execution_fuel
            .div_ceil(settings.fuel_per_shell)
    }

    /// GOSH Sandbox Security Protocol S8.2: the prefunding for an external Init of a K1
    /// wallet over its committed code (`init_wallet`). It covers the wallet's FUEL and Init
    /// fee and the Boosts deploy and its paid route. Reusing the published selection has no
    /// publication charge.
    pub fn wallet_init_funding(&self) -> u128 {
        u128::from(self.fuel_fee_shells())
            + ACCOUNT_INIT_FEE_SHELLS
            + tee_market_api::WALLET_BOOSTS_FUNDING
    }

    /// One GraphQL query to the Block Manager; its `blockchain` object.
    async fn graphql(&self, query: &str, variables: Value) -> Result<Value, String> {
        let mut reply = self.reply(query, variables).await?;
        if !reply["errors"].is_null() {
            return Err(QUERY_FAILED.into());
        }
        Ok(reply["data"]["blockchain"].take())
    }

    /// The Block Manager's whole reply to one GraphQL query, with its errors.
    async fn reply(&self, query: &str, variables: Value) -> Result<Value, String> {
        let response = self
            .client
            .post(format!("{}/graphql", self.settings.block_manager))
            .timeout(std::time::Duration::from_secs(15))
            .json(&json!({"query": query, "variables": variables}))
            .send()
            .await
            .map_err(|_| "cannot reach the Block Manager")?;
        if !response.status().is_success() {
            return Err("the Block Manager refused the query".into());
        }
        response
            .json()
            .await
            .map_err(|_| "invalid Block Manager JSON".into())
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
        mut after: Option<String>,
        mut keep: impl FnMut(&Value) -> bool,
    ) -> Result<(Vec<Value>, Option<String>), String> {
        let query = match from {
            Some(from) => &EVENTS.replace(
                "after: $after)",
                &format!("after: $after, time_from: {from})"),
            ),
            None => EVENTS,
        };
        let mut rows = Vec::new();
        loop {
            let variables = json!({
                "dapp": account.map(|account| hex::encode(&account[..32])),
                "account": account.map(|account| hex::encode(&account[32..])),
                "name": name,
                "after": after,
            });
            let mut page = self.graphql(query, variables).await?;
            let mut page = page["avm_events"].take();
            let Value::Array(edges) = page["edges"].take() else {
                return Err("invalid events page".into());
            };
            let next = page["pageInfo"]["hasNextPage"]
                .as_bool()
                .ok_or("invalid events page")?;
            if !edges.is_empty() {
                let end = page["pageInfo"]["endCursor"].as_str();
                after = Some(end.ok_or("invalid events page")?.to_owned());
            } else if next {
                return Err("invalid events page".into());
            }
            rows.extend(
                edges
                    .into_iter()
                    .map(|mut edge| edge["node"].take())
                    .filter(|row| keep(row)),
            );
            if !next {
                return Ok((rows, after));
            }
        }
    }

    /// The same Block Manager reads through `client`, which reaches it by another path, under
    /// the same trust roots (D1: the deployment module's relay out of its enclave).
    pub fn with_client(mut self, client: reqwest::Client) -> Self {
        self.client = client;
        self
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
        mut nonce: u64,
        call: WalletCall,
    ) -> (u64, Result<(), SendError>) {
        loop {
            let result = self.wallet_send(wallet, nonce, call.clone()).await;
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
        let newest = self.graphql(NEWEST_BLOCK_HEIGHT, json!({})).await?;
        let node = &newest["blocks"]["edges"][0]["node"];
        match (node["height"].as_u64(), node["gen_utime"].as_u64()) {
            (Some(height), Some(time)) => Ok((height, time)),
            _ => Err("invalid newest block".into()),
        }
    }

    /// D1: the exact canonical records of the events of `account` (any if `None`), of `name` if
    /// given, after `after`, each from its block, and the cursor after the last row. An event that
    /// its block does not hold fails the read.
    pub async fn proved_records(
        &self,
        account: Option<&[u8; 64]>,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<(Vec<Vec<u8>>, Option<String>), String> {
        let (rows, after) = self.rows(account, name, None, after).await?;
        let mut blocks = Blocks::new(&rows);
        let mut records = Vec::with_capacity(rows.len());
        for row in &rows {
            let block = self.block_of(&mut blocks, row).await?.ok_or(NO_BLOCK)?;
            let record = self.proof.record(row, block);
            records.push(record.ok_or("the event's proof does not hold")?);
        }
        Ok((records, after))
    }

    /// GOSH Sandbox §2: the event of `row` as its block holds it and its transaction's inbound
    /// message.
    async fn prove_message(
        &self,
        blocks: &mut Blocks,
        row: &Value,
    ) -> Result<(tee_event_proof::Event, tee_event_proof::Inbound), String> {
        let block = self.block_of(blocks, row).await?.ok_or(NO_BLOCK)?;
        self.proof
            .prove_message(row, block)
            .ok_or_else(|| "the event's proof does not hold".into())
    }

    /// GOSH Sandbox §2, M C17.1: one read of `tee.sandbox.order_created` across DApps after
    /// `after`, by its event name with the topics inspected here; rows that fail the cheap checks
    /// are dropped before any proof, the others are proved with their inbound deploy and verified.
    /// Returns the verified orders and the cursor after the last row; a failed proof fails the
    /// read, so the caller keeps its cursor.
    pub async fn sandbox_orders(
        &self,
        release: &sandbox_records::NetworkRelease,
        after: Option<String>,
    ) -> Result<(Vec<sandbox::VerifiedOrder>, Option<String>), String> {
        let (rows, after) = self
            .select_rows(None, Some(sandbox::ORDER_CREATED), None, after, |row| {
                sandbox::hint(row, release).is_ok()
            })
            .await?;
        let mut blocks = Blocks::new(&rows);
        let mut orders = Vec::new();
        for row in &rows {
            let (event, inbound) = self.prove_message(&mut blocks, row).await?;
            if let Ok(order) = sandbox::verify(&event, &inbound, release) {
                orders.push(order);
            }
        }
        Ok((orders, after))
    }

    /// GOSH Sandbox §§2, 5: the events of the order account `order` after `after`, each proved with
    /// its inbound message, and the cursor after the last row.
    pub async fn sandbox_order_events(
        &self,
        order: &[u8; 64],
        after: Option<String>,
    ) -> Result<
        (
            Vec<(tee_event_proof::Event, tee_event_proof::Inbound)>,
            Option<String>,
        ),
        String,
    > {
        self.proved_events(order, None, after).await
    }

    /// 3.1: the time of the newest block, `gen_utime` in seconds.
    pub async fn newest_block_time(&self) -> Result<u64, String> {
        let newest = self.graphql(NEWEST_BLOCK, json!({})).await?;
        newest["blocks"]["edges"][0]["node"]["gen_utime"]
            .as_u64()
            .ok_or_else(|| "invalid newest block".into())
    }

    /// The events of `account`, of `name` if given, after `after`, each proved with its inbound
    /// message, and the cursor after the last row.
    pub async fn proved_events(
        &self,
        account: &[u8; 64],
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<
        (
            Vec<(tee_event_proof::Event, tee_event_proof::Inbound)>,
            Option<String>,
        ),
        String,
    > {
        self.proved_to(account, name, after, None).await
    }

    /// S8.2: select Wallet payments before fetching blocks. Every selected
    /// event and its inbound message still have to pass the same proof.
    pub(crate) async fn proved_to(
        &self,
        account: &[u8; 64],
        name: Option<&str>,
        after: Option<String>,
        to: Option<&[u8; 64]>,
    ) -> Result<
        (
            Vec<(tee_event_proof::Event, tee_event_proof::Inbound)>,
            Option<String>,
        ),
        String,
    > {
        let target = to.map(address);
        let (rows, after) = self
            .select_rows(Some(account), name, None, after, |row| {
                target.as_ref().is_none_or(|to| {
                    row["fields"].as_array().is_some_and(|fields| {
                        fields
                            .iter()
                            .any(|f| f["name"] == "to" && f["value"] == *to)
                    })
                })
            })
            .await?;
        let mut blocks = Blocks::new(&rows);
        let mut events = Vec::with_capacity(rows.len());
        for row in &rows {
            events.push(self.prove_message(&mut blocks, row).await?);
        }
        Ok((events, after))
    }

    /// W1, P19: whether the wallet `wallet` executed its call `nonce` to the account `to`, as one
    /// `tee.wallet.sent` shows: its own, or that of a later nonce without its own, after which it
    /// never runs; `None` before either. The wallet executes a nonce once, so a call to another
    /// account with this nonce, of another program with the same key, also shows that it never
    /// runs. `from` only shortens the read: a clock ahead of the chain (P13) can put it after the
    /// call. So the events since `from` show that the call never ran only with an earlier nonce
    /// before the later one; without it the complete read decides, and only once a later nonce was
    /// executed.
    pub async fn executed(
        &self,
        wallet: &[u8; 64],
        (nonce, to): (u64, &[u8; 64]),
        from: u64,
    ) -> Result<Option<bool>, String> {
        let name = Some("tee.wallet.sent");
        let to = hex::encode(to);
        for from in [Some(from), None] {
            let (mut whole, mut later) = (from.is_none(), false);
            let mut answer = None;
            self.select_rows(Some(wallet), name, from, None, |row| {
                if answer.is_none() {
                    let event = decoded(row, wallet).map(|(_, e)| e);
                    match event.as_ref().and_then(|e| e.data["nonce"].as_u64()) {
                        None => answer = Some(Err("invalid tee.wallet.sent".into())),
                        Some(n) if n == nonce => {
                            answer = Some(Ok(Some(event.is_some_and(|e| e.data["to"] == to))))
                        }
                        Some(n) if n > nonce => later = true,
                        _ => whole |= !later,
                    }
                }
                false
            })
            .await?;
            if let Some(result) = answer {
                return result;
            }
            if !later {
                return Ok(None);
            }
            if whole {
                return Ok(Some(false));
            }
        }
        Ok(None)
    }

    /// W1, P19: whether the call `nonce` of the wallet `wallet` to the account `to` did not run and
    /// never can, as the chain itself shows: `executed`, or a finalized state of the wallet later
    /// than the call's `expire_at` that has executed no call as late as this one. An absent event
    /// shows nothing.
    pub async fn never_ran(
        &self,
        wallet: &[u8; 64],
        nonce: u64,
        to: &[u8; 64],
    ) -> Result<bool, String> {
        use tee_market_api::Decode as _;
        let from = (nonce / 1000).saturating_sub(crate::state::EXTERNAL_EXPIRE_S);
        if let Some(ran) = self.executed(wallet, (nonce, to), from).await? {
            return Ok(!ran);
        }
        let Some(account) = self.native_account(*wallet).await? else {
            return Ok(false);
        };
        let state = account.data.strip_prefix(&[tee_market_api::ROLE_WALLET]);
        let state = state.and_then(|state| tee_market_api::WalletState::from_bytes(state).ok());
        let last = state.ok_or("invalid wallet state")?.nonce;
        Ok(last < nonce && account.time_ms / 1000 > crate::state::expire_at(nonce))
    }

    /// W1, W5: what a call with `value` at the ingress `nonce` takes from the wallet that
    /// `account_rent` read, and its smaller balance, which `send_error` then names too; none for a
    /// wallet that can pay it. The wallet pays its storage rent, here up to the last second at which
    /// the call can run (P19), the FUEL reserve and the delivery of the external message, and then
    /// the value with the reserve, the callback and the delivery of its own message (AVM SDK
    /// `fuel-and-fees.md`). A wallet that cannot pay would spend the external message and send
    /// nothing, so no event would answer it.
    pub fn shortfall(
        &self,
        (account, rent): (Account, Option<Rent>),
        value: u128,
        nonce: u64,
    ) -> Option<(u128, u128)> {
        let Account::Initialized { shell } = account else {
            return None;
        };
        let rent = rent.and_then(|rent| rent.owed(crate::state::expire_at(nonce)));
        let fees = avm_config::network_execution_config([0; 32]).economics;
        let message = u128::from(self.fuel_fee_shells()) + fees.cross_dapp_message_fee_shells;
        let needed = value
            .saturating_add(2 * message + fees.callback_fuel_fee_shells)
            .saturating_add(rent.unwrap_or(0));
        if shell >= needed {
            return None;
        }
        let text = format!("the wallet holds {shell} SHELL base units, the call takes {needed}");
        *self.send_error.lock().unwrap() = Some(text);
        Some((needed, shell))
    }

    /// V12, X12: the proved answers of the Nitro verifier contract `nitro` to the orders of
    /// `wallet` since the time `from`: its `deploy.result` that name the wallet, the others are
    /// dropped before any proof, and its `deploy.daughter.rechecked`.
    pub async fn module_answers(
        &self,
        nitro: &[u8; 64],
        wallet: &[u8; 64],
        from: u64,
    ) -> Result<Vec<(tee_event_proof::Event, tee_event_proof::Inbound)>, String> {
        use crate::daughter_chain::{DAUGHTER_RECHECKED, DEPLOY_RESULT};
        let wallet = hex::encode(wallet);
        let mut answers = Vec::new();
        for name in [DEPLOY_RESULT, DAUGHTER_RECHECKED] {
            let (rows, _) = self
                .select_rows(Some(nitro), Some(name), Some(from), None, |row| {
                    let fields = row["fields"].as_array();
                    let names = |f: &Value| f["name"] == "wallet" && f["value"] == *wallet;
                    name == DAUGHTER_RECHECKED || fields.is_some_and(|f| f.iter().any(names))
                })
                .await?;
            let mut blocks = Blocks::new(&rows);
            for row in &rows {
                answers.push(self.prove_message(&mut blocks, row).await?);
            }
        }
        Ok(answers)
    }

    /// M N4, N5: the body of the exact N3 input of the transaction of the event of `row` from the
    /// event's block. `None` if the Block Manager holds no such block, or the block no such input
    /// that calls `method` of the event's contract; a failed request is an error.
    async fn linked_input(
        &self,
        blocks: &mut Blocks,
        row: &Value,
        method: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let block = self.block_of(blocks, row).await?;
        let input = block.and_then(|block| self.proof.linked_input(row, block));
        Ok(input
            .filter(|(id, _)| *id == crate::method_id(method))
            .map(|(_, body)| body))
    }

    /// The block of the event of `row`, one of `blocks`, `None` if the Block Manager holds none:
    /// one not yet read is read with those that follow it. A failed request fails only the events
    /// of its own block.
    async fn block_of<'a>(
        &self,
        blocks: &'a mut Blocks,
        row: &Value,
    ) -> Result<Option<&'a Value>, String> {
        let Some(id) = row["block_id"].as_str() else {
            return Ok(None);
        };
        if !blocks.read.contains_key(id) {
            let at = blocks.next.iter().position(|next| next == id);
            let at = at.ok_or("invalid block id")?;
            let end = blocks.next.len().min(at + READS);
            let ids: Vec<String> = blocks.next.drain(..end).skip(at).collect();
            let read = join_all(ids.iter().map(|id| self.block(id))).await;
            blocks.read = ids.into_iter().zip(read).collect();
        }
        let read = blocks.read[id].as_ref();
        read.map(Option::as_ref).map_err(String::clone)
    }

    /// The block `id` as `block(hash)` serves it, `None` if the answer holds no such block or says
    /// that the block's data has left the archives.
    async fn block(&self, id: &str) -> Result<Option<Value>, String> {
        let mut reply = self.reply(BLOCK, json!({"hash": id})).await?;
        let archived = |error: &Value| error["extensions"]["code"] == "HISTORY_FIELD_UNAVAILABLE";
        match &reply["errors"] {
            Value::Null => {}
            Value::Array(errors) if !errors.is_empty() && errors.iter().all(archived) => {
                return Ok(None);
            }
            _ => return Err(QUERY_FAILED.into()),
        }
        let block = reply.pointer_mut("/data/blockchain/block");
        match block.map(Value::take) {
            Some(Value::Object(block)) => Ok(Some(Value::Object(block))),
            Some(Value::Null) => Ok(None),
            _ => Err("invalid block".into()),
        }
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

    async fn open_extended(
        &self,
        event: &mut Event,
        opening: ExtendedStream,
    ) -> Result<bool, String> {
        let init = opening
            .load(event.source, |account| async move {
                self.account_data(&account).await
            })
            .await?;
        let Some(init) = init else {
            return Ok(false);
        };
        event.data[S1_FIELD] = json!(hex::encode(init));
        Ok(true)
    }

    /// P3, P17, C6: discover Books from their first rows, including models that
    /// the current config does not select. A Buyer's scan considers purchases, not offers.
    async fn discover(&self, wallet: &[u8; 64], buyer: bool) -> Result<(), String> {
        let mut books = Vec::new();
        let mut unopened = Vec::new();
        let names = if buyer {
            ["tee.stream.deployed", "tee.stream.extended"]
        } else {
            ["tee.offer.stored", "tee.stream.deployed"]
        };
        for name in names {
            self.select_rows(None, Some(name), None, None, |row| {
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
            })
            .await?;
        }
        for book in books {
            self.follow_book(book);
        }
        *self.unopened.lock().unwrap() = unopened;
        Ok(())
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
                    |account| async move { self.account_data(&account).await },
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
            let hash = event.data["model_hash"]
                .as_str()
                .and_then(|s| decode_hex(s).ok());
            query.canonical_book = hash.is_some_and(|hash| {
                k1::book_of_hash(&self.settings.packages, &self.settings.gosh, &hash)
                    == query.account
            });
        }
    }

    /// Authenticate the seller-only view before it derives Wallet, Service, Order and Book facts.
    async fn seller_event(
        &self,
        seller: &SellerEvents,
        query: &mut Query,
        blocks: &mut Blocks,
        row: &Value,
        event: &mut Event,
    ) -> Result<bool, String> {
        let service = seller.sandbox.as_ref().map(|(_, service)| service);
        if event.name == sandbox::CONFIGURED && service == Some(&event.source) {
            let block = self.block_of(blocks, row).await?.ok_or(NO_BLOCK)?;
            let (_, input, handler) = self
                .proof
                .prove_message_with_handler(row, block)
                .ok_or("the event's proof does not hold")?;
            let wallet = (
                seller.wallet[..32].try_into().unwrap(),
                seller.wallet[32..].try_into().unwrap(),
            );
            if input.source != Some(wallet)
                || input.method_id != crate::method_id("sandbox.configure")
            {
                return Ok(false);
            }
            if let Value::Object(data) = &mut event.data {
                // This is adapter evidence, not a value supplied by an event row.
                data.remove("sandbox_nonce");
                if let Some(nonce) = handler {
                    data.insert("sandbox_nonce".into(), json!(nonce));
                }
            }
            return Ok(true);
        }
        if is_sandbox_order_event(&event.name) {
            let Some(order) = &query.sandbox_order else {
                return Ok(false);
            };
            if event.name == sandbox::ORDER_CREATED {
                sandbox::open_created(event, order);
            }
            return Ok(true);
        }
        self.observe_book(query, event);
        if is_seller_book_event(&event.name)
            && event.data["seller_wallet"] == hex::encode(seller.wallet)
            && !query.canonical_book
        {
            return Ok(false);
        }
        if event.source == seller.wallet
            && event.name == "tee.wallet.sent"
            && service.is_some_and(|service| event.data["to"] == hex::encode(service))
        {
            let body = self
                .linked_input(blocks, row, "wallet.send")
                .await?
                .ok_or("the event's linked input does not hold")?;
            sandbox::open_wallet_send(event, &body)?;
        }
        Ok(true)
    }

    /// S2: a Wallet event archived after the Wallet cursor passed its position is in no later
    /// incremental read. One complete read of the Wallet's sends finds the original send of the
    /// Service `configured` event: the exact Service, nonce, `sandbox.configure` method and
    /// configuration, opened from its linked `wallet.send` input. `None` leaves the
    /// Service cursor at its old position.
    async fn recover_configure_send(
        &self,
        seller: &SellerEvents,
        configured_event: &Event,
        nonce: u64,
    ) -> Option<(String, Event)> {
        use sandbox_records::Record as _;
        let to = hex::encode(configured_event.source);
        let config = configured(&configured_event.data)?;
        let (rows, _) = self
            .select_rows(
                Some(&seller.wallet),
                Some("tee.wallet.sent"),
                None,
                None,
                |row| {
                    decoded(row, &seller.wallet).is_some_and(|(_, e)| {
                        e.data["nonce"].as_u64() == Some(nonce) && e.data["to"] == to
                    })
                },
            )
            .await
            .ok()?;
        for row in rows {
            let Some((order, mut event)) = decoded(&row, &seller.wallet) else {
                continue;
            };
            if event.data["to"] != to || event.data["nonce"].as_u64() != Some(nonce) {
                continue;
            }
            let mut block = Blocks::new([&row]);
            let body = self
                .linked_input(&mut block, &row, "wallet.send")
                .await
                .ok()??;
            sandbox::open_wallet_send(&mut event, &body).ok()?;
            let requested = event.data["sandbox_config"].as_str().and_then(|bytes| {
                sandbox_records::SandboxConfigure::from_canonical(&hex::decode(bytes).ok()?).ok()
            });
            if event.data["sandbox_configure"] == true && requested == Some(config) {
                return Some((order, event));
            }
            return None;
        }
        None
    }

    /// P19: the cursor after the newest event of `wallet` at the first call; `None` for a wallet
    /// without events. Failed reads and later calls do not move it.
    async fn pinned_tail(&self, wallet: &[u8; 64]) -> Result<Option<String>, String> {
        if let Some(after) = self.wallet_tail.get() {
            return Ok(after.clone());
        }
        let tail = EVENTS.replace("first: 1000", "last: 1");
        let variables = json!({"dapp":hex::encode(&wallet[..32]),"account":hex::encode(&wallet[32..]),"name":null,"after":null});
        let newest = self.graphql(&tail, variables).await?;
        let page = &newest["avm_events"];
        let edges = page["edges"].as_array().ok_or("invalid Wallet tail")?;
        let after = if edges.is_empty() {
            None
        } else {
            let end = page["pageInfo"]["endCursor"].as_str();
            Some(end.ok_or("missing Wallet cursor")?.to_owned())
        };
        Ok(self.wallet_tail.get_or_init(|| after).clone())
    }

    // P1/P4: registration and machine history. P3/P10/P19: a sealed invoice
    // or refusal can have an old nonce. S2: preserve linked Service inputs.
    // Once the Wallet cursor exists every new send can settle a live call.
    async fn view_rows(
        &self,
        query: &Query,
        seller: bool,
    ) -> Result<(Vec<Value>, Option<String>), String> {
        let seller = seller && self.program_view;
        let own = seller && self.wallet.get() == Some(&query.account);
        // A refresh replays rows racing the named reads with the same ids.
        if own && query.after.is_none() {
            if let Some(after) = self.pinned_tail(&query.account).await? {
                let mut facts = Vec::new();
                for name in ["tee.machine", "tee.registration"] {
                    facts.extend(
                        self.rows(Some(&query.account), Some(name), None, None)
                            .await?
                            .0,
                    );
                }
                facts.sort_by(|a, b| a["chain_order"].as_str().cmp(&b["chain_order"].as_str()));
                return Ok((facts, Some(after)));
            }
        }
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
            self.select_rows(
                Some(&query.account),
                Some("tee.stream.ended"),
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
        let result = self
            .select_rows(
                Some(&query.account),
                query.name,
                None,
                query.after.clone(),
                |row| {
                    let name = row["event_name"].as_str().unwrap_or_default();
                    if own {
                        // P1/P4: registration and machine. W2 receipts have
                        // no transition. P19/G11: keep all new outcomes.
                        return matches!(
                            name,
                            "tee.registration"
                                | "tee.machine"
                                | "tee.wallet.sent"
                                | "tee.call.failed"
                        );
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
            )
            .await?;
        if !ended.is_subset(&confirmed) {
            return Err("incomplete Book history".into());
        }
        Ok(result)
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

    /// 3.1: one read of the event view, once per block production time: the newest block, then
    /// the queries after their last rows, together; the rows of the deals that a book names for
    /// this wallet, and of the registrations of the sellers of a buyer's book, are read in the same
    /// read. A failed read moves no cursor. The request path keeps reading from the old cursors
    /// while the view applies the events.
    async fn read_with<T>(
        &self,
        spending_wallet: Option<&[u8; 64]>,
        apply: impl FnOnce(ChainUpdate) -> T,
    ) -> Result<T, String> {
        let mut start = self.reads.lock().await;
        if let Some(last) = *start {
            let period = Duration::from_millis(self.settings.block_production_ms);
            tokio::time::sleep_until(last + period).await;
        }
        *start = Some(Instant::now());
        let newest = self.graphql(NEWEST_BLOCK, json!({})).await?;
        let block_time = newest["blocks"]["edges"][0]["node"]["gen_utime"]
            .as_u64()
            .ok_or("invalid newest block")?;
        // C6, C11: a buyer needs the deals that its disk does not name only to close them in the
        // background, so its search of the network follows its first view.
        let first = spending_wallet
            .is_some_and(|wallet| !self.spending_events.lock().unwrap().contains_key(wallet));
        if let Some(wallet) = self.wallet.get() {
            if !first && !self.discovered.load(SeqCst) {
                self.discover(wallet, spending_wallet.is_some()).await?;
                self.discovered.store(true, SeqCst);
            }
            if spending_wallet.is_some() {
                self.discover_extended(wallet).await;
            }
        }
        let mut queries = self
            .queries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let seller = self.seller_events.get();
        let mut orders_after = None;
        if let Some((seller, (release, _))) =
            seller.and_then(|s| s.sandbox.as_ref().map(|r| (s, r)))
        {
            let after = seller.orders_after.lock().unwrap().clone();
            if let Ok((orders, after)) = self.sandbox_orders(release, after).await {
                for order in orders
                    .into_iter()
                    .filter(|o| o.terms.seller_wallet == seller.wallet)
                {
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
        let mut recovered = Vec::new();
        // The recovered ids that this read skips, forgotten only once the read is applied.
        let mut skipped = Vec::new();
        // The rows of the accounts from `at` on that are read together.
        let mut read = VecDeque::new();
        let mut at = 0;
        'accounts: while at < queries.len() {
            if read.is_empty() {
                let together = queries[at..]
                    .iter()
                    .take(if self.program_view && queries[at].after.is_none() {
                        8
                    } else {
                        READS
                    })
                    .take_while(|q| {
                        !self.program_view || q.after.is_none() == queries[at].after.is_none()
                    })
                    .take_while(|query| visible(query) == visible(&queries[at]))
                    .map(|query| self.view_rows(query, spending_wallet.is_none()));
                read.extend(join_all(together).await);
            }
            let mut query = queries[at].clone();
            let service = is_service(&query.account);
            let (rows, after) = match read.pop_front().ok_or("no rows")? {
                Ok(rows) => rows,
                Err(_) if visible(&query) => {
                    at += 1;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let mut account_events = Vec::new();
            let pending = std::mem::take(&mut query.pending_extended);
            let rows: Vec<_> = pending
                .into_iter()
                .chain(rows)
                .filter_map(|row| decoded(&row, &query.account).map(|event| (row, event)))
                .collect();
            // The events whose rules below take the inbound message.
            let linked = |event: &Event| match event.name.as_str() {
                "tee.release.admitted" | "tee.release.added" => true,
                "tee.offer.stored" => query.book,
                sandbox::CONFIGURED => service,
                "tee.wallet.sent" => seller.is_some_and(|seller| {
                    event.source == seller.wallet
                        && seller
                            .sandbox
                            .as_ref()
                            .is_some_and(|(_, service)| event.data["to"] == hex::encode(service))
                }),
                _ => false,
            };
            let mut blocks = Blocks::new(
                rows.iter()
                    .filter(|(_, (_, event))| linked(event))
                    .map(|(row, _)| row),
            );
            // Block or visibility gaps in optional reads leave this account's cursor at its prior
            // position. Wallet failures still fail the authoritative read.
            let optional = seller.is_some() && (visible(&query) || query.book);
            // The accounts that this one names, followed once its events are applied.
            let mut named = Vec::new();
            for (row, (order, mut event)) in rows {
                if let Some(seller) = seller {
                    if event.source == seller.wallet
                        && seller.recovered.lock().unwrap().contains(&event.id)
                    {
                        skipped.push(event.id);
                        continue;
                    }
                    match self
                        .seller_event(seller, &mut query, &mut blocks, &row, &mut event)
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => continue,
                        Err(_) if optional => {
                            at += 1;
                            continue 'accounts;
                        }
                        Err(error) => return Err(error),
                    }
                }
                if let Some(seller) = seller {
                    if service && event.name == sandbox::CONFIGURED {
                        if let Some(nonce) = event.data["sandbox_nonce"].as_u64() {
                            if !has_configure_send(seller, &query.account, nonce, &events) {
                                // S2: the send may have been archived before the Wallet cursor.
                                let Some(sent) =
                                    self.recover_configure_send(seller, &event, nonce).await
                                else {
                                    at += 1;
                                    continue 'accounts;
                                };
                                recovered.push(sent.1.id.clone());
                                events.push(sent);
                            }
                        }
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
                if query.book && event.name == "tee.stream.extended" {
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
                let method = match event.name.as_str() {
                    // T §10.13, M K3: an added entry and an admitted release open the exact
                    // `measurements` from the linked `code_store.add` input; without it, none.
                    "tee.release.admitted" | "tee.release.added" => Some("code_store.add"),
                    // B2, C1: a stored offer of a book opens its exact endpoint and signed fields
                    // from the linked original `sell` input; without it, none.
                    "tee.offer.stored" if query.book => Some("market.sell"),
                    _ => None,
                };
                if let (Some(method), Value::Object(data)) = (method, &mut event.data) {
                    match self.linked_input(&mut blocks, &row, method).await {
                        Ok(Some(input)) => {
                            data.insert("input".into(), json!(hex::encode(input)));
                        }
                        Ok(None) => {}
                        Err(_) if optional => {
                            at += 1;
                            continue 'accounts;
                        }
                        Err(error) => return Err(error),
                    }
                }
                if let Some((stream, ..)) = deal {
                    named.push(Query::new(stream, false));
                }
                // C1, C2: of the wallet of an offer's seller the buyer reads its registration only.
                if spending_wallet.is_some() && event.name == "tee.offer.stored" {
                    let seller = event.data["seller_wallet"].as_str();
                    named.extend(seller.and_then(|s| decode_hex(s).ok()).map(|seller| Query {
                        name: Some("tee.registration"),
                        ..Query::new(seller, false)
                    }));
                }
                account_events.push((order, event));
            }
            if self.program_view && query.canonical_book && query.after.is_none() {
                let ended: std::collections::BTreeSet<[u8; 64]> = account_events
                    .iter()
                    .filter(|(_, e)| e.name == "tee.stream.ended")
                    .filter_map(|(_, e)| decode_hex(e.data["stream"].as_str()?).ok())
                    .collect();
                named.retain(|q| !ended.contains(&q.account));
            }
            for query in named {
                if !queries.iter().any(|known| known.account == query.account) {
                    queries.push(query);
                }
            }
            events.extend(account_events);
            query.after = after;
            queries[at] = query;
            at += 1;
        }
        events.sort_by(|a, b| a.0.cmp(&b.0));
        let update = ChainUpdate {
            events: events.into_iter().map(|(_, event)| event).collect(),
            block_time_ms: block_time * 1000,
        };
        if let Some(seller) = seller {
            seller.retain(&update.events);
        }
        let applied = apply(update);
        let mut shared = self.queries.lock().unwrap_or_else(|e| e.into_inner());
        for query in queries {
            match shared
                .iter_mut()
                .find(|known| known.account == query.account)
            {
                Some(known) if known.book == query.book => {
                    known.after = query.after;
                    known.canonical_book = query.canonical_book;
                    known.sandbox_order = query.sandbox_order;
                    known.pending_extended = query.pending_extended;
                }
                Some(_) => {}
                None => {
                    self.looked_up
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&query.account);
                    shared.push(query);
                }
            }
        }
        if let Some(seller) = seller {
            let mut ids = seller.recovered.lock().unwrap();
            for id in &skipped {
                ids.remove(id);
            }
            ids.extend(recovered);
        }
        if let (Some(seller), Some(after)) = (seller, orders_after) {
            *seller.orders_after.lock().unwrap() = after;
        }
        Ok(applied)
    }

    /// Why the last `next_spending_events` failed; none after one that succeeded.
    pub fn view_error(&self) -> Option<String> {
        self.view_error.lock().unwrap().clone()
    }

    /// Why the message of the last `send` had no effect: the node refused it, or the AVM SDK did not
    /// start. None after a message that may run.
    pub fn send_error(&self) -> Option<String> {
        self.send_error.lock().unwrap().clone()
    }

    /// C11, X1, W1: the retained Buyer view, including finalized Wallet sends.
    pub async fn next_spending_events(&self, wallet: &[u8; 64]) -> Result<ChainUpdate, String> {
        let read = self.read_with(Some(wallet), |update| {
            let mut views = self.spending_events.lock().unwrap();
            let retained = views.entry(*wallet).or_insert_with(|| ChainUpdate {
                events: Vec::new(),
                block_time_ms: 0,
            });
            retained.block_time_ms = retained.block_time_ms.max(update.block_time_ms);
            retained.events.extend(update.events);
            ChainUpdate {
                events: retained.events.clone(),
                block_time_ms: retained.block_time_ms,
            }
        });
        let read = read.await;
        *self.view_error.lock().unwrap() = read.as_ref().err().cloned();
        read
    }
}

#[async_trait]
impl Chain for NetworkChain {
    fn network_id(&self) -> Option<[u8; 32]> {
        NetworkChain::network_id(self)
    }

    /// G8, X1: the stream's SHELL balance in the Block Manager account read.
    async fn stream_balance(&self, stream: [u8; 64]) -> Option<u128> {
        match self.account(&stream).await.ok()? {
            Account::Initialized { shell } => Some(shell),
            _ => None,
        }
    }

    async fn frozen(&self, account: [u8; 64]) -> Option<bool> {
        let (_, storage) = self.account_rent(&account).await.ok()?;
        Some(storage?.frozen)
    }

    async fn idle_boost_eligible(&self, endpoint: [u8; 32], from: u64, through: u64) -> bool {
        let Some(root) = k1::mining_root(&self.settings.packages, &self.settings.gosh) else {
            return false;
        };
        self.account_data(&root).await.is_ok_and(|state| {
            state
                .is_some_and(|state| mining::covers_idle_interval(&state, &endpoint, from, through))
        })
    }
    /// K1: the wallet's address follows from its key; from the first key on, the view also
    /// follows that wallet and the books.
    fn wallet_public_key(&self, wallet: &[u8]) -> Result<[u8; 32], String> {
        let seed = seed(wallet)?;
        let key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let address = k1::wallet(&self.settings.packages, &self.settings.gosh, &key);
        if self.wallet.set(address).is_ok() {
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
        Ok(key)
    }

    fn wallet_address(&self, key: &[u8; 32]) -> Option<[u8; 64]> {
        Some(k1::wallet(
            &self.settings.packages,
            &self.settings.gosh,
            key,
        ))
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
            reconnected: AtomicBool::new(false),
        });
        if first.is_err() {
            if let Some(seller) = self.seller_events.get() {
                seller.reconnected.store(true, SeqCst);
            }
        }
    }

    fn book_address(&self, model: &str) -> Option<[u8; 64]> {
        Some(k1::book(
            &self.settings.packages,
            &self.settings.gosh,
            model,
        ))
    }

    async fn wallet_balance(&self, wallet: [u8; 64]) -> Option<u128> {
        match self.account(&wallet).await.ok()? {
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
        let mut waiting: std::collections::BTreeSet<_> = nonces.iter().copied().collect();
        let mut calls = Vec::new();
        // P3/P10: the nonces in sealed state become known only after the
        // miner has accepted its first body. P19 needs each matching send,
        // or the first later send, and the exact native failure if any.
        for name in ["tee.wallet.sent", "tee.call.failed"] {
            self.select_rows(Some(wallet), Some(name), None, None, |row| {
                let Some((order, event)) = decoded(row, wallet) else {
                    return false;
                };
                if let Some(n) = event.data["nonce"].as_u64() {
                    let needed = if name == "tee.wallet.sent" {
                        let needed = waiting.first().is_some_and(|first| *first <= n);
                        while waiting.first().is_some_and(|first| *first <= n) {
                            waiting.pop_first();
                        }
                        needed
                    } else {
                        nonces.contains(&n)
                    };
                    if needed {
                        calls.push((order, event));
                    }
                }
                false
            })
            .await?;
        }
        calls.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(calls.into_iter().map(|(_, event)| event).collect())
    }

    async fn next_events(&self) -> Result<ChainUpdate, String> {
        self.read_with(None, |mut update| {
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
        })
        .await
    }

    /// P7, B5: the view follows `book` from its first row, at once when it
    /// follows the books already, else from the wallet's key on.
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

    async fn read_view(&self, apply: &mut (dyn FnMut(ChainUpdate) + Send)) -> Result<(), String> {
        self.read_with(None, apply).await
    }

    /// P10: a read of one deal: the B5 deploy rows of the books after the view's last rows,
    /// only for a deal that neither the view follows nor an earlier such read found, and the
    /// deal's `tee.stream.handover` rows after its own. It moves no cursor of the view, and its
    /// newest block is the block of its newest row.
    async fn lookup_deal(&self, deal: [u8; 64]) -> Result<ChainUpdate, String> {
        let queries = self
            .queries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        // P10: the view follows a deal from the read that brought its deployment on, so the
        // deployment of a followed deal is not read again on the request path.
        let followed = queries
            .iter()
            .find(|query| query.account == deal)
            .map(|query| query.after.clone());
        // P10: the deployment of a deal found on the request path is read once.
        let known = followed.clone().or_else(|| {
            self.looked_up
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&deal)
                .cloned()
        });
        let mut events = Vec::new();
        for query in queries.iter().filter(|query| query.book && known.is_none()) {
            let name = Some("tee.stream.deployed");
            let (rows, _) = self
                .rows(Some(&query.account), name, None, query.after.clone())
                .await?;
            for row in rows {
                let Some((_, event)) = decoded(&row, &query.account) else {
                    continue;
                };
                let Some((stream, ..)) = self.deal(&event) else {
                    continue;
                };
                if stream == deal {
                    events.push(event);
                }
            }
        }
        if events.is_empty() && known.is_none() {
            for query in queries
                .iter()
                .filter(|query| query.book && query.account[..32] == deal[..32])
            {
                let (rows, _) = self
                    .rows(
                        Some(&query.account),
                        Some("tee.stream.extended"),
                        None,
                        query.after.clone(),
                    )
                    .await?;
                for row in query.pending_extended.iter().chain(&rows) {
                    let Some((_, mut event)) = decoded(row, &query.account) else {
                        continue;
                    };
                    let Some(opening) = ExtendedStream::from_event(event.source, &event.data)
                        .filter(|opening| opening.stream == deal)
                    else {
                        continue;
                    };
                    // P10: the request path reads one account, the deal itself, which a
                    // deal that takes requests has initialized.
                    let state = self.account_data(&deal).await?;
                    if let Some(init) = state.and_then(|state| opening.initialized(&state)) {
                        event.data[S1_FIELD] = json!(hex::encode(init));
                        events.push(event);
                    }
                }
            }
        }
        let mine = |event: &Event| self.deal(event).is_some_and(|(_, mine, _)| mine);
        let remember = followed.is_none() && (known.is_some() || events.iter().any(mine));
        let (rows, after) = self
            .rows(
                Some(&deal),
                Some("tee.stream.handover"),
                None,
                known.flatten(),
            )
            .await?;
        if remember {
            self.looked_up
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(deal, after);
        }
        events.extend(rows.iter().filter_map(|row| Some(decoded(row, &deal)?.1)));
        let newest = events.iter().map(|event| event.block_time).max();
        Ok(ChainUpdate {
            events,
            block_time_ms: newest.unwrap_or(0) * 1000,
        })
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
        let body = call
            .send_body(self.fuel_fee_shells().into())
            .map_err(|_| SendError::Refused("invalid wallet call".into()))?;
        // The ACAB adds the length of the body (G12).
        self.send(wallet, nonce_ms, &body[4..]).await
    }

    async fn message_status(&self, node: &str, message_hash: &str) -> Option<String> {
        let mut command = Command::new(&self.settings.sdk);
        command
            .arg("network-status")
            .arg("--endpoint")
            .arg(node)
            .arg("--message-hash")
            .arg(message_hash)
            .kill_on_drop(true);
        let output = command.output().await.ok()?;
        status_refusal(&output.stdout)
    }

    /// P7, K1: the actual account at the model's book address, from its last finalized state.
    async fn book_account(&self, model: &str) -> Result<BookAccount, String> {
        let settings = &self.settings;
        let book = k1::book(&settings.packages, &settings.gosh, model);
        Ok(match self.account(&book).await? {
            Account::Absent => BookAccount::Absent,
            Account::Uninitialized { .. } => BookAccount::Uninitialized,
            Account::Initialized { .. } => BookAccount::Initialized,
        })
    }

    fn market(&self) -> Option<tee_market_api::Shared> {
        let settings = &self.settings;
        tee_market_api::k1::shared_from_init(&settings.gosh, settings.packages.as_ref())
    }

    async fn native_account(&self, account: [u8; 64]) -> Result<Option<NativeAccount>, String> {
        let Some((boc, time_ms)) = self.account_boc(&account).await? else {
            return Ok(None);
        };
        let time_ms = time_ms.ok_or("the account's state has no time")?;
        match read_balances(&boc, &account[32..]).ok_or("invalid account")? {
            (Account::Initialized { shell }, _, nackl, data) => Ok(Some(NativeAccount {
                shell,
                nackl,
                data: data.to_vec(),
                time_ms,
            })),
            _ => Ok(None),
        }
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
        let mut blocks = Blocks::new(&rows);
        let mut events = Vec::with_capacity(rows.len());
        for row in &rows {
            let Some((_, event)) = decoded(row, &account) else {
                continue;
            };
            if nonce.is_some() {
                let block = self.block_of(&mut blocks, row).await?.ok_or(NO_BLOCK)?;
                let (_, _, handler) = self
                    .proof
                    .prove_message_with_handler(row, block)
                    .ok_or("the event's proof does not hold")?;
                if handler != nonce {
                    continue;
                }
            }
            events.push(event);
        }
        Ok(events)
    }

    async fn block_seq_no(&self) -> Result<u64, String> {
        let newest = self.graphql(NEWEST_BLOCK_SEQ_NO, json!({})).await?;
        let seq_no = newest["blocks"]["edges"][0]["node"]["seq_no"].as_u64();
        seq_no.ok_or("invalid newest block".into())
    }

    /// X1: whether the account is initialized in its last finalized state.
    async fn initialized(&self, account: [u8; 64]) -> Result<bool, String> {
        let account = self.account(&account).await?;
        Ok(matches!(account, Account::Initialized { .. }))
    }

    /// P7, K2: the approved fixed funding of an absent Book.
    async fn book_init_funding(&self) -> Result<u128, String> {
        Ok(tee_market_api::BOOK_START)
    }

    /// P7, K1, K2: the external deploy of the model's book over its published code, signed with
    /// the seller's key: the salt of its model, the package ids as its init data and the GOSH
    /// DApp as its owner; the money at its address pays it.
    async fn deploy_book(&self, wallet: &[u8], model: &str) -> Result<(), SendError> {
        let seed = seed(wallet).map_err(SendError::Refused)?;
        let settings = &self.settings;
        let salt = k1::book_salt(model);
        self.deploy_committed(
            &seed,
            &settings.book,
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
    // AVM SDK `network.md`: the node that queued the message is the outcome's `url` without
    // `/v2/avm/messages`.
    let text = |value: &Value| value.as_str().map(str::to_owned);
    SendError::Unknown {
        message_hash: text(&outcome["message_hash"]),
        node: outcome["url"]
            .as_str()
            .and_then(|url| url.strip_suffix("/v2/avm/messages"))
            .map(str::to_owned),
    }
}

/// AVM `message-format.md`: the signed external deploy of a wallet in the migration mode, and its
/// hash. Its nonce 1 is the first of the key to this address, so the network takes one such message.
fn signed_wallet_init(
    signer: &SigningKey,
    config: &avm_config::AvmExecutionConfig,
    address: &[u8; 64],
    fuel: u64,
    (created_at, expire_at): (u32, u32),
    envelope: &[u8],
) -> Option<(Vec<u8>, [u8; 32])> {
    use avm_message_codec::{external_signed_payload_hash, message_hash, parse_message_view};
    use ed25519_dalek::Signer;
    let mut bytes = vec![1, 3, 0, 0]; // External, signed with the deploy flag, no money.
    bytes.extend(u32::try_from(envelope.len()).ok()?.to_le_bytes());
    bytes.extend(tee_market_api::k1::wallet_deploy_method(true).to_le_bytes());
    bytes.extend(u128::from(fuel).to_le_bytes());
    bytes.extend(1u64.to_le_bytes());
    bytes.extend(created_at.to_le_bytes());
    bytes.extend(expire_at.to_le_bytes());
    bytes.extend(address);
    bytes.extend(signer.verifying_key().to_bytes());
    bytes.extend(64u16.to_le_bytes());
    bytes.resize(192, 0);
    bytes.extend(envelope);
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
    let session =
        rustls::ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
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
    /// the key of `wallet` (owner_id = that key, nonce 1), with this salt and the exact canonical
    /// init bytes.
    pub async fn deploy_order(
        &self,
        wallet: &[u8],
        artifacts: &BookArtifacts,
        salt: &[u8],
        init: &[u8],
    ) -> Result<(), SendError> {
        let seed = seed(wallet).map_err(SendError::Refused)?;
        self.deploy_committed(&seed, artifacts, salt, init, None)
            .await
    }

    /// GOSH Sandbox Security Protocol S8.2: the daughter's own external Init of the K1 wallet of
    /// the key `seed` over the standard wallet's committed code, `wallet.wasm`,
    /// `wallet.descriptor` and the ACAB beside them (K1: salt the key, init the package ids,
    /// owner the GOSH DApp), sent only while the wallet's address holds an uninitialized funded
    /// account. A refusal means nothing was consumed.
    pub async fn init_wallet(&self, seed: &[u8; 32]) -> Result<(), SendError> {
        let settings = &self.settings;
        let wallet = self.wallet_artifacts();
        let key = SigningKey::from_bytes(seed).verifying_key().to_bytes();
        self.uninitialized_wallet(&key, 0).await?;
        let packages = settings.packages;
        self.deploy_committed(seed, &wallet, &key, packages.as_ref(), Some(&settings.gosh))
            .await
    }

    /// The Boosts migration: `init_wallet` in the mode whose Boosts awaits one migration
    /// (`wallet.init_with_migration`). A wallet keeps the mode of its Init for good. The SDK's
    /// `network-deploy` names no method, so the message is built here with the AVM's codec.
    /// Refused below `wallet_init_funding`: the Init of a key runs once, and one that fails keeps
    /// the money.
    pub async fn init_wallet_with_migration(&self, seed: &[u8; 32]) -> Result<(), SendError> {
        let settings = &self.settings;
        let refused = |text: &str| SendError::Refused(text.into());
        let signer = SigningKey::from_bytes(seed);
        let key = signer.verifying_key().to_bytes();
        let funding = self.wallet_init_funding();
        let address = self.uninitialized_wallet(&key, funding).await?;
        let artifacts = self.wallet_artifacts();
        let hash = |path: &Path| {
            std::fs::read(path)
                .map(|bytes| *blake3::hash(&bytes).as_bytes())
                .map_err(|error| SendError::Refused(error.to_string()))
        };
        let code =
            tee_market_api::k1::child_code(&hash(&artifacts.wasm)?, &hash(&artifacts.descriptor)?);
        let packages = settings.packages.as_ref();
        if tee_market_api::k1::ids_of(packages).map(|ids| ids.packages.wallet)
            != Some(code.package_id)
        {
            return Err(refused("the wallet code is not the code of the network"));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |now| now.as_secs() as u32);
        let expire_at = now.saturating_add(crate::state::EXTERNAL_EXPIRE_S as u32);
        let mut config = avm_config::network_execution_config([0; 32]);
        if let Some(network_id) = settings.network_id {
            config.system.network_id = network_id;
        }
        let (message, hash) = signed_wallet_init(
            &signer,
            &config,
            &address,
            self.fuel_fee_shells(),
            (now, expire_at),
            &tee_market_api::k1::deploy_envelope(&code, &settings.gosh, &key, packages),
        )
        .ok_or_else(|| refused("invalid wallet Init"))?;
        let node = settings.node.clone();
        let mut roots = rustls::RootCertStore::empty();
        for root in &settings.roots {
            roots
                .add(root.clone().into())
                .map_err(|_| refused("invalid trust root"))?;
        }
        let sent = tokio::task::spawn_blocking(move || {
            let mut connect =
                |origin: &str, deadline| node_connection(origin, roots.clone(), deadline);
            avm_network_client::submit_external_through(
                &mut connect,
                &node,
                None,
                None,
                &message,
                hash,
                expire_at,
            )
        });
        match sent.await {
            Ok(Ok(outcome)) if outcome["status"] == "consumed" && outcome["error"].is_null() => {
                Ok(())
            }
            Ok(Ok(outcome)) => Err(send_error(
                json!({"outcome":outcome}).to_string().as_bytes(),
            )),
            _ => Err(SendError::unknown()),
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

    /// The K1 wallet address of `key` while it holds an uninitialized account with `funding`.
    async fn uninitialized_wallet(
        &self,
        key: &[u8; 32],
        funding: u128,
    ) -> Result<[u8; 64], SendError> {
        let settings = &self.settings;
        let address = k1::wallet(&settings.packages, &settings.gosh, key);
        let account = self.account(&address).await.map_err(SendError::Refused)?;
        match account {
            Account::Uninitialized { shell } if shell >= funding => Ok(address),
            Account::Uninitialized { shell } => Err(SendError::Refused(format!(
                "the wallet address holds {shell} of the {funding} SHELL base units of its Init"
            ))),
            _ => Err(SendError::Refused(
                "the wallet address is not a funded uninitialized account".into(),
            )),
        }
    }

    /// GOSH Sandbox Extensions X2: the Sandbox service of the seller with this wallet key, at its
    /// address: the key's own external deploy of the published service code `artifacts`, prefunded
    /// from the seller wallet up to `funding`. A service that is already there costs nothing, and
    /// no unknown submission is repeated (P19): the account at the address decides it.
    pub async fn deploy_service(
        &self,
        wallet: &[u8],
        artifacts: &BookArtifacts,
        release: &NetworkRelease,
        funding: u128,
    ) -> Result<[u8; 64], SendError> {
        let refused = |text: &str| SendError::Refused(text.into());
        let key = seed(wallet).map_err(SendError::Refused)?;
        let wasm = std::fs::read(&artifacts.wasm).map_err(|error| refused(&error.to_string()))?;
        let code = tee_market_api::k1::child_code(blake3::hash(&wasm).as_bytes(), &[0; 32]);
        if code.package_id != release.service_package {
            return Err(refused("the service code is not the code of the release"));
        }
        let init = sbc3::ServiceInit {
            network: release.network,
            vector: release.market_package_vector,
            seller_key: SigningKey::from_bytes(&key).verifying_key().to_bytes(),
            order_package: release.order_package,
            sponsor: release.sponsor,
        };
        let address = init
            .address(&release.service_package)
            .map_err(|_| refused("invalid network release"))?;
        let held = match self.account(&address).await.map_err(SendError::Refused)? {
            Account::Initialized { .. } => return Ok(address),
            Account::Uninitialized { shell } => shell,
            Account::Absent => 0,
        };
        if held < funding {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |now| now.as_millis() as u64);
            let call = WalletCall {
                to: address,
                method: "receive".into(),
                body: json!({}),
                value: funding - held,
            };
            let (_, sent) = self.send_operator_call(wallet, now, call).await;
            self.reached(
                &address,
                sent,
                |account| matches!(account, Account::Uninitialized { shell } if *shell >= funding),
            )
            .await?;
        }
        let sent = self
            .deploy_committed(&key, artifacts, sbc3::SERVICE_SALT, &init.to_bytes(), None)
            .await;
        self.reached(&address, sent, |account| {
            matches!(account, Account::Initialized { .. })
        })
        .await?;
        Ok(address)
    }

    /// Waits until the account at `address` shows the effect of the submission `sent`: one read
    /// per block production time, at which a failed read decides nothing. A refusal, also one that
    /// the queuing node reports later (P19), ends the wait.
    async fn reached(
        &self,
        address: &[u8; 64],
        sent: Result<(), SendError>,
        effect: impl Fn(&Account) -> bool,
    ) -> Result<(), SendError> {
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
            if self.account(address).await.is_ok_and(|a| effect(&a)) {
                return Ok(());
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
        salt: &[u8],
        init: &[u8],
        owner: Option<&[u8; 32]>,
    ) -> Result<(), SendError> {
        let mut command = self.sdk("network-deploy");
        command
            .arg("--wasm")
            .arg(&artifacts.wasm)
            .arg("--acab")
            .arg(&artifacts.acab)
            .arg("--descriptor")
            .arg(&artifacts.descriptor)
            .arg("--committed")
            .arg("--salt-hex")
            .arg(hex::encode(salt))
            .arg("--init-json")
            .arg(json!(format!("0x{}", hex::encode(init))).to_string());
        if let Some(owner) = owner {
            command.arg("--owner-id").arg(hex::encode(owner));
        }
        command
            .arg("--fuel-fee-shells")
            .arg(self.fuel_fee_shells().to_string());
        let output = self.call_sdk(command, seed).await?;
        if output.status.success() {
            return Ok(());
        }
        Err(send_error(&output.stdout))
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
    /// customer reconciles before funding its order address.
    pub async fn account(&self, address: &[u8; 64]) -> Result<Account, String> {
        Ok(self.account_rent(address).await?.0)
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
        let Some((boc, _)) = self.account_boc(address).await? else {
            return Ok((Account::Absent, None));
        };
        let (account, rent, _) = read_account(&boc, &address[32..]).ok_or("invalid account")?;
        Ok((account, rent))
    }

    /// X1: the data of the account at `address` in the same authenticated Block Manager read;
    /// none for an absent or uninitialized account.
    pub async fn account_data(&self, address: &[u8; 64]) -> Result<Option<Vec<u8>>, String> {
        let Some((boc, _)) = self.account_boc(address).await? else {
            return Ok(None);
        };
        match read_account(&boc, &address[32..]).ok_or("invalid account")? {
            (Account::Initialized { .. }, _, data) => Ok(Some(data.to_vec())),
            _ => Ok(None),
        }
    }

    /// The payload of the account at `address` in the Block Manager and the time of the block of
    /// its state in milliseconds; none for an absent account.
    async fn account_boc(
        &self,
        address: &[u8; 64],
    ) -> Result<Option<(Vec<u8>, Option<u64>)>, String> {
        let response = self
            .client
            .get(format!("{}/v2/account", self.settings.block_manager))
            .timeout(std::time::Duration::from_secs(15))
            .query(&[
                ("account_id", hex::encode(&address[32..])),
                ("dapp_id", hex::encode(&address[..32])),
            ])
            .send()
            .await
            .map_err(|_| "cannot reach the Block Manager")?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err("the Block Manager refused the account read".into());
        }
        let reply: Value = response
            .json()
            .await
            .map_err(|_| "invalid Block Manager JSON")?;
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(reply["boc"].as_str().ok_or("invalid account")?)
            .map(|boc| Some((boc, reply["state_timestamp"].as_u64())))
            .map_err(|_| "invalid account".into())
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
    read_balances(boc, account_id).map(|(account, rent, _, data)| (account, rent, data))
}

/// `read_account` with the account's NACKL.
fn read_balances<'a>(
    boc: &'a [u8],
    account_id: &[u8],
) -> Option<(Account, Option<Rent>, u128, &'a [u8])> {
    if boc.starts_with(&[0xb5, 0xee, 0x9c, 0x72]) {
        return native_account(boc).then_some((Account::Absent, None, 0, &[][..]));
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
    match state {
        0 => Some((Account::Uninitialized { shell }, rent, nackl, data)),
        1 | 2 => Some((Account::Initialized { shell }, rent, nackl, data)),
        _ => None,
    }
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

/// 3.1: the check of the AVM's own code (`tee-event-proof`), with the network's AVM configuration.
pub struct AvmProof(tee_event_proof::Network);

impl AvmProof {
    fn with_retired(
        self,
        network_id: Option<[u8; 32]>,
        lists: &[Vec<tee_event_proof::SystemMinter>],
    ) -> Result<Self, String> {
        self.0
            .with_retired(network_id, lists)
            .map(Self)
            .map_err(|_| "invalid network".to_owned())
    }

    /// The network of this AVM network id (`None` is the default one) and system minters.
    pub fn new(
        network_id: Option<[u8; 32]>,
        system_minters: &[tee_event_proof::SystemMinter],
    ) -> Result<Self, String> {
        tee_event_proof::Network::new(network_id, system_minters)
            .map(Self)
            .map_err(|_| "invalid network".to_owned())
    }
}

impl EventProof for AvmProof {
    fn prove_message(
        &self,
        row: &Value,
        block: &Value,
    ) -> Option<(tee_event_proof::Event, tee_event_proof::Inbound)> {
        tee_event_proof::prove_event_message(&self.0, block, row).ok()
    }
    fn prove_message_with_handler(
        &self,
        row: &Value,
        block: &Value,
    ) -> Option<(
        tee_event_proof::Event,
        tee_event_proof::Inbound,
        Option<u64>,
    )> {
        tee_event_proof::prove_event_message_with_handler(&self.0, block, row).ok()
    }
    fn linked_input(&self, row: &Value, block: &Value) -> Option<(u64, Vec<u8>)> {
        let (_, input) = self.prove_message(row, block)?;
        Some((input.method_id, input.body))
    }
    fn record(&self, row: &Value, block: &Value) -> Option<Vec<u8>> {
        tee_event_proof::prove_event_record(&self.0, block, row).ok()
    }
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
    block_manager: String,
    /// The DER trust roots of the Block Manager's certificate.
    roots: Vec<String>,
    node: String,
    network_id: Option<String>,
    system_minters: Vec<Minter>,
    #[serde(default)]
    retired_system_minters: Vec<Vec<Minter>>,
    time_to_produce_block_millis: u64,
    max_message_execution_fuel: u64,
    fuel_per_shell: u64,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Minter {
    dapp_id: String,
    account_id: String,
    selected_code_id: String,
    currency_id: u32,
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
    pub proof: Arc<AvmProof>,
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
        Self::with_files(image, keys, &["avm-local-stand", "wasmtime-profile"])
    }

    /// `open` for a network directory without the files of the AVM SDK: they are those of the SDK's
    /// unpacked bundle `sdk`.
    pub fn with_sdk(image: &Path, sdk: &Path, keys: &Path) -> Result<Self, String> {
        let mut start = Self::with_files(image, keys, &[])?;
        let settings = &mut start.settings;
        settings.sdk = sdk.join("bin/avm-local-stand");
        settings.wasmtime_profile = sdk.join("profiles/wasmtime-release-profile.v1");
        for path in [&settings.sdk, &settings.wasmtime_profile] {
            let missing = |error| format!("the AVM SDK's {}: {error}", path.display());
            std::fs::metadata(path).map_err(missing)?;
        }
        Ok(start)
    }

    fn with_files(image: &Path, keys: &Path, sdk: &[&str]) -> Result<Self, String> {
        let missing =
            |name: &str, error: io::Error| format!("{name} of the network directory: {error}");
        let json = std::fs::read(image.join("network.json"))
            .map_err(|error| missing("network.json", error))?;
        let contracts = ["wallet.acab", "book.wasm", "book.acab", "book.descriptor"];
        for name in sdk.iter().chain(&contracts) {
            std::fs::metadata(image.join(name)).map_err(|error| missing(name, error))?;
        }
        Self::read(&json, image, keys)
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
                // An existing directory may still name a BK set, which nothing reads (3.1).
                let members = value.as_object_mut()?;
                members.remove("bk_set");
                members.remove("bk_set_height");
                serde_json::from_value(value).ok()
            })
            .ok_or("invalid network inputs")?;
        let invalid = || "invalid network inputs".to_owned();
        let hex32 = |text: &str| decode_hex::<32>(text).map_err(|_| invalid());
        let roots = inputs
            .roots
            .iter()
            .map(|root| hex::decode(root).map_err(|_| invalid()))
            .collect::<Result<Vec<_>, _>>()?;
        let decode = |list: &[Minter]| {
            list.iter()
                .map(|minter| {
                    Ok(tee_event_proof::SystemMinter {
                        address: (hex32(&minter.dapp_id)?, hex32(&minter.account_id)?),
                        selected_code_id: hex32(&minter.selected_code_id)?,
                        currency_id: minter.currency_id,
                    })
                })
                .collect::<Result<Vec<_>, String>>()
        };
        let minters = decode(&inputs.system_minters)?;
        let retired = inputs
            .retired_system_minters
            .iter()
            .map(|list| decode(list))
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
            invoice_report: Fees::MARKET.invoice_report,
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
        let settings = Settings {
            block_manager: inputs.block_manager,
            roots,
            block_production_ms: inputs.time_to_produce_block_millis,
            node: inputs.node,
            sdk: image.join("avm-local-stand"),
            wasmtime_profile: image.join("wasmtime-profile"),
            network_id,
            wallet_acab: image.join("wallet.acab"),
            key_dir: keys.to_path_buf(),
            max_message_execution_fuel: inputs.max_message_execution_fuel,
            fuel_per_shell: inputs.fuel_per_shell,
            gosh,
            packages,
            book: BookArtifacts {
                wasm: image.join("book.wasm"),
                acab: image.join("book.acab"),
                descriptor: image.join("book.descriptor"),
            },
        };
        Ok(Self {
            sandbox: SandboxInputs::read(image, &gosh, &packages)?,
            nitro_verifier_wasms: nitro_artifacts(image)?,
            proof: Arc::new(
                AvmProof::new(network_id, &minters)?.with_retired(network_id, &retired)?,
            ),
            settings,
            platform: inputs.platform,
            fees,
            storage,
            verifier_wasm: match std::fs::read(image.join("verifier.wasm")) {
                Ok(wasm) => Some(wasm),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(_) => return Err("cannot read verifier.wasm".to_owned()),
            },
        })
    }

    /// K1: the books of the models of `profiles` and the contracts that the view follows: the
    /// parameters contract, the verifier contract of the platform and the contract with the
    /// deployer and miner code.
    pub fn contracts<'a>(
        &self,
        models: impl IntoIterator<Item = &'a String>,
    ) -> (BTreeMap<String, [u8; 64]>, [[u8; 64]; 3]) {
        let (packages, gosh) = (&self.settings.packages, &self.settings.gosh);
        let books = models
            .into_iter()
            .map(|model| (model.clone(), k1::book(packages, gosh, model)))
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
        let mut seller = Seller::new(
            Identities {
                wallet,
                wallet_address: k1::wallet(packages, gosh, &wallet),
                miner,
                tls_spki_sha256,
                parameters,
                verifier,
                book: Arc::new(move |model_hash: &[u8; 32]| {
                    Some(k1::book_of_hash(&book_packages, &book_gosh, model_hash))
                }),
                releases,
                platform: start.platform.clone(),
            },
            Fees::MARKET,
        )?;
        // K4, T §15: a release executable without a valid opening opens no selection.
        if let Some(wasm) = &start.verifier_wasm {
            seller.verifier_executable(wasm);
        }
        Ok(seller)
    }
}

/// T §3.5, §15: the seller program on the network, with the inputs of its image. A fresh start
/// of the miner ends the serving; the program starts again, with a new view (P1, P17).
pub async fn run() -> Result<(), String> {
    let start = Start::open(Path::new(IMAGE), Path::new(KEYS))?;
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8701")
        .await
        .map_err(|_| "cannot listen on the buyer port")?;
    let proof = start.proof.clone();
    let socket = PathBuf::from("/run/miner/seller/miner.sock");
    serve(start, proof, socket, Arc::new(SystemClock), listener).await
}

/// `run` with the inputs of its image, over the miner's tool socket `socket`.
pub async fn serve(
    start: Start,
    proof: Arc<dyn EventProof>,
    socket: PathBuf,
    clock: Arc<dyn crate::GuestClock>,
    mut listener: tokio::net::TcpListener,
) -> Result<(), String> {
    let inputs = start.seller_inputs();
    let seller =
        |tls_spki_sha256, wallet, miner| inputs.build(&start, tls_spki_sha256, wallet, miner);
    loop {
        let settings = start.settings.clone();
        let chain =
            NetworkChain::new(settings, &[], &inputs.contracts, proof.clone())?.seller_program();
        let chain = Arc::new(chain);
        let runtime = Runtime::start(socket.clone(), chain.clone(), &seller, clock.clone()).await?;
        listener = match &start.sandbox {
            Some(inputs) => {
                let market = Arc::new(SandboxMarket {
                    chain,
                    release: inputs.release,
                    runtime: runtime.clone(),
                    signer: SandboxMarket::signer(socket.clone())?,
                    nitro_verifier_wasms: start.nitro_verifier_wasms.clone(),
                    nitro_selections: Default::default(),
                });
                let sandbox = inputs.run(&start, market);
                runtime.serve_with_sandbox(listener, sandbox).await?
            }
            None => runtime.serve(listener).await?,
        };
    }
}

/// GOSH Sandbox §3, Interfaces §3: the image's inputs of the seller program's Sandbox run. The
/// DaughterManifest and the hosting entry come from proved chain events.
pub struct SandboxInputs {
    /// `/etc/tee-miner/network-release.json`, which the miner reads too.
    release: NetworkRelease,
    /// The module operator, whose order contract takes the daughter orders.
    operator: [u8; 32],
    /// Where its deployment module answers. `module_hosting::AttestedModule` authenticates it.
    module: SocketAddr,
    /// The `release_id` of the daughter that the parent buys.
    daughter: [u8; 32],
}

/// `sandbox.json` of the image directory.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxFile {
    daughter_release: String,
    module_address: SocketAddr,
    module_operator: String,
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
            module: file.module_address,
            daughter: decode_hex(&file.daughter_release).map_err(|_| invalid())?,
        }))
    }

    /// The Sandbox run, once the seller's wallet key is known and K3 has admitted the daughter.
    async fn run(&self, start: &Start, market: Arc<SandboxMarket>) -> SandboxRun {
        loop {
            match self.build(start, &market).await {
                Ok(run) => return run,
                // The next block can hold what this pass lacks (M 3.1).
                Err(_) => {
                    let block = Duration::from_millis(start.settings.block_production_ms);
                    tokio::time::sleep(block).await;
                }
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
        let key = SigningKey::from_bytes(&*seed(&wallet)?);
        let seller_pubkey = key.verifying_key().to_bytes();
        // X14: the manifest is the opening that K3 admitted. A retired release stays open to the
        // cleanup of its rentals (M D5); the purchase and the appraiser refuse it.
        let k3 = dc::code_store(&release).ok_or("invalid market contracts")?;
        let (admitted, _) = market.chain.proved_events(&k3, None, None).await?;
        let (manifest, _) = dc::published_openings(network, vector, &self.daughter, &admitted)
            .filter(|(_, opened)| *opened == release)
            .ok_or("K3 has not admitted the daughter release")?;
        let verifier = dc::verifier(&release, manifest.platform()).ok_or("invalid platform")?;
        let hosting = module::ModuleHosting::new(
            release,
            module::Target {
                operator: self.operator,
                manifest: manifest.clone(),
            },
            key,
            Arc::new(module::AttestedModule::new(self.module)),
            market.clone(),
            Tls::daughters()?,
            start.storage,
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
            current: RwLock::default(),
        };
        let inputs = sandbox_run::Inputs {
            release,
            manifest,
            seller_wallet: sbc3::wallet(network, vector, &seller_pubkey)
                .map_err(|_| "invalid seller wallet")?,
            seller_pubkey,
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
            appraiser: Arc::new(appraiser),
        })
    }
}

/// The proved events of one contract, each read once.
struct Facts {
    account: [u8; 64],
    name: Option<&'static str>,
    after: Option<String>,
    rows: Vec<(tee_event_proof::Event, tee_event_proof::Inbound)>,
}

impl Facts {
    fn of(account: [u8; 64], name: Option<&'static str>) -> Self {
        Self {
            account,
            name,
            after: None,
            rows: Vec::new(),
        }
    }

    async fn read(&mut self, chain: &NetworkChain) -> Result<(), String> {
        let after = self.after.clone();
        let (rows, after) = chain.proved_events(&self.account, self.name, after).await?;
        self.rows.extend(rows);
        self.after = after;
        Ok(())
    }
}

/// Interfaces §3: the appraiser that the current proved K3 and verifier events authorize.
struct ChainAppraiser {
    market: Arc<SandboxMarket>,
    verifier_wasm: Vec<u8>,
    manifest: Vec<u8>,
    /// The K3 events, then the Init and the later selections of the platform's verifier.
    facts: tokio::sync::Mutex<[Facts; 3]>,
    current: RwLock<Option<DaughterAppraiser>>,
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
        let trust = Trust {
            critical_at: self.market.runtime.accepted_critical_at(),
            verifier_wasm: self.verifier_wasm.clone(),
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

    fn current(&self) -> RwLockReadGuard<'_, Option<DaughterAppraiser>> {
        self.current.read().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait]
impl Appraiser for ChainAppraiser {
    async fn refresh(&self) {
        let current = self.authorized().await.ok().flatten();
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = current;
    }
    fn appraise(
        &self,
        evidence: &[u8],
        collateral: &[Vec<u8>],
        report_data: &[u8; 64],
    ) -> Option<Daughter> {
        self.current()
            .as_ref()?
            .appraise(evidence, collateral, report_data)
    }
    fn view(&self, decision_block: &[u8; 32]) -> Option<sandbox_records::AppraisalView> {
        self.current().as_ref()?.view(decision_block)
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
    pub nitro_selections:
        tokio::sync::Mutex<(u64, Vec<(tee_event_proof::Event, sandbox::Inbound)>)>,
}

impl SandboxMarket {
    /// The signer at the tool socket `socket`.
    pub fn signer(socket: PathBuf) -> Result<reqwest::Client, String> {
        crate::transport::miner_client(socket)
    }
}

#[async_trait]
impl crate::sandbox_run::Market for SandboxMarket {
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
    ) -> Result<(Vec<tee_event_proof::Event>, Option<String>), String> {
        let (events, after) = self.chain.sandbox_order_events(order, after).await?;
        Ok((events.into_iter().map(|(event, _)| event).collect(), after))
    }
    async fn call_failures(
        &self,
        wallet: &[u8; 64],
        after: Option<String>,
    ) -> Result<(Vec<tee_event_proof::Event>, Option<String>), String> {
        let (events, after) = self
            .chain
            .proved_events(wallet, Some(sandbox::CALL_FAILED), after)
            .await?;
        Ok((events.into_iter().map(|(event, _)| event).collect(), after))
    }
    async fn configured(
        &self,
        service: &[u8; 64],
        after: Option<String>,
    ) -> Result<(Vec<tee_event_proof::Event>, Option<String>), String> {
        let (events, after) = self
            .chain
            .proved_events(service, Some(sandbox::CONFIGURED), after)
            .await?;
        Ok((events.into_iter().map(|(event, _)| event).collect(), after))
    }
    async fn registration(&self, wallet: &[u8; 64]) -> Option<crate::sandbox::Registered> {
        // Security Protocol S4: the newest proved `tee.registration` of this seller wallet.
        let rows = self
            .chain
            .proved_events(wallet, Some(crate::sandbox::REGISTRATION), None)
            .await
            .ok()?
            .0;
        rows.iter()
            .rev()
            .find_map(|(event, _)| crate::sandbox::registration(event, wallet))
    }
    async fn buyer_wallet_init(&self, key: &[u8; 32]) -> Option<sandbox_records::Checkpoint> {
        let (network, vector) = (&self.release.network, &self.release.market_package_vector);
        let wallet = sandbox_records::sbc3::wallet(network, vector, key).ok()?;
        let rows = self
            .chain
            .proved_events(&wallet, Some(crate::daughter_chain::ACCOUNT_INIT), None)
            .await
            .ok()?
            .0;
        crate::daughter_chain::buyer_wallet_init(&self.release, key, &rows)
    }
    async fn current_nitro_epoch(&self) -> Option<u64> {
        use crate::daughter_chain as dc;
        let nitro = dc::verifier(&self.release, "nitro")?;
        let mut known = self.nitro_selections.lock().await;
        let now = self.chain.newest_block_time().await.ok()?;
        let mut rows = self
            .chain
            .proved_events(&nitro, Some(dc::ACCOUNT_INIT), None)
            .await
            .ok()?
            .0;
        rows.extend(
            self.chain
                .proved_events(&nitro, Some(dc::CODE_SELECTED), None)
                .await
                .ok()?
                .0,
        );
        if now < known.0 || !dc::extends_known(&known.1, &rows) {
            return None;
        }
        *known = (now, rows);
        dc::nitro_epoch(
            &self.release,
            &known.1,
            self.nitro_verifier_wasms.iter().map(Vec::as_slice),
            now,
        )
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
    async fn executed(
        &self,
        wallet: &[u8; 64],
        call: (u64, &[u8; 64]),
        from: u64,
    ) -> Result<Option<bool>, String> {
        self.chain.executed(wallet, call, from).await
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

/// P1: the wallet key in the AVM SDK's key file format: the 32-byte seed as 64 hex digits, or
/// the JSON object `{"public": "<hex>", "secret": "<hex>"}` (AVM SDK `network.md`).
fn seed(wallet: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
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

fn address(account: &[u8; 64]) -> String {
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
    let event = Event {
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
        (Some(Form::Byte), "data") => match bytes()?.as_slice() {
            [byte] => json!(byte),
            _ => return None,
        },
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
    /// One byte, read as a number.
    Byte,
}

/// Canon rules fix `tee.params.*` (N4), `tee.release.admitted`, `tee.policy`
/// and `tee.verified` (V10), and §3.1 the JSON and the amounts of money.
/// Every other field is read by its wire kind: B5 and S9 give raw bytes, and
/// the seller program itself checks the length of hex and the range of a number.
pub(crate) fn field_form(event: &str, name: &str) -> Option<Form> {
    Some(match (event, name) {
        ("tee.release.admitted", "platform")
        | ("tee.policy", "scope")
        | ("tee.verified", "hw_identity") => Form::Text,
        ("tee.offer.stored" | "tee.offer.deleted", "provider")
        | ("tee.stream.deployed", "terms")
        | ("tee.stream.extended", "init_data_hash") => Form::Data,
        ("tee.params.tuning", "tuning") | ("tee.params.market", "market") => Form::Json,
        ("tee.policy", "critical") => Form::Byte,
        ("tee.stream.funded" | "tee.stream.refunded" | "tee.request.closed", "amount") => {
            Form::Amount
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start() -> Start {
        Start {
            settings: Settings {
                block_manager: "https://block-manager.invalid".into(),
                roots: Vec::new(),
                block_production_ms: 1,
                node: "http://node.invalid".into(),
                sdk: PathBuf::new(),
                wasmtime_profile: PathBuf::new(),
                network_id: None,
                wallet_acab: PathBuf::new(),
                key_dir: PathBuf::new(),
                max_message_execution_fuel: 1,
                fuel_per_shell: 1,
                gosh: [1; 32],
                packages: k1::PackageIds::Legacy([2; 320]),
                book: BookArtifacts {
                    wasm: PathBuf::new(),
                    acab: PathBuf::new(),
                    descriptor: PathBuf::new(),
                },
            },
            proof: Arc::new(AvmProof::new(None, &[]).unwrap()),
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

    /// X6: the transport reads the network id that the SDK signs for.
    #[test]
    fn x6_the_chain_gives_its_network_id() {
        for id in [None, Some([7; 32])] {
            let mut start = start();
            start.settings.network_id = id;
            let chain = NetworkChain::new(start.settings, &[], &[], start.proof).unwrap();
            assert_eq!(chain.network_id(), id);
        }
    }

    /// M W1 (`WALLET_BOOSTS_FUNDING` = 5,000,100,011 base units, `INIT_FEE` 10 units), GOSH
    /// Sandbox Security Protocol S8.2: the prefunding of an external wallet Init is the wallet's
    /// own FUEL reserve and account Init fee plus the Boosts deploy and its paid route.
    #[test]
    fn the_wallet_init_funding_is_the_reserve_the_init_fee_and_the_boosts_funding() {
        let mut start = start();
        start.settings.max_message_execution_fuel = 2_500;
        start.settings.fuel_per_shell = 1_000;
        let chain = NetworkChain::new(start.settings, &[], &[], start.proof).unwrap();
        assert_eq!(chain.fuel_fee_shells(), 3);
        assert_eq!(chain.wallet_init_funding(), 3 + 10 + 5_000_100_011);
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
        let (message, hash) =
            signed_wallet_init(&signer, &config, &address, 9, times, &body).unwrap();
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
        let method = tee_market_api::method::INIT_WITH_MIGRATION;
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
        let book = k1::book(&start.settings.packages, &start.settings.gosh, model);
        assert_eq!(seller.0.book_model(&book).as_deref(), Some(model));
    }
}
