//! The chain link of a network (`TEE_Market.md` introduction, 3.1): the seller program and the
//! buyer client send their wallet's messages through a network node that the AVM SDK selects,
//! and read the contracts' events from a Block Manager of the network over TLS, through its
//! `blockchain { avm_events }`. Before a decision that its rule makes on a proven event (P10, C2),
//! the event is proved from the proof that the same Block Manager serves.

use crate::{
    daughter::{Appraiser, Daughter, DaughterAppraiser, Trust},
    daughter_chain as dc,
    daughter_tls::Tls,
    k1, mining_eligibility, sandbox,
    sandbox::Rent,
    sdk_key_file,
    state::{decode_hex, strict_json, Terms},
    stream_opening::{ExtendedStream, S1_FIELD},
    BookAccount, Chain, ChainUpdate, Event, Fees, Identities, Runtime, SandboxRun, Seller,
    SendError, SystemClock, WalletCall,
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use sandbox_records::{sbc3, NetworkRelease, Record};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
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
use tee_event_proof::{BkSet, BkSetChange, Checkpoint};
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

/// The block and BK set changes fetched for one event, with the checkpoint used for the read.
pub struct EventEvidence {
    pub block: Value,
    pub changes: Vec<(Value, Value)>,
    checkpoint: Option<Checkpoint>,
}

/// 3.1: the check of an event's proof with the AVM SDK, from the BK set that the program holds.
pub trait EventProof: Send + Sync {
    /// The height of the pinned BK set.
    fn held_height(&self) -> u64;
    /// Selects the BK set and starting height before reading the event's BK set changes.
    fn checkpoint(&self, _thread: &str, _height: u64) -> Option<Checkpoint> {
        None
    }
    /// Whether the event of `row`, an `avm_events` node, is in its block, with the quorum of
    /// the BK set followed through the changes in the evidence.
    fn proves(&self, row: &Value, evidence: EventEvidence) -> bool;
    /// M N5: as `proves`, with the method id and the body of the inbound message of the event's
    /// transaction to its contract from the same block.
    fn linked_input(&self, row: &Value, evidence: EventEvidence) -> Option<(u64, Vec<u8>)>;
    /// GOSH Sandbox §2: as `proves`, and the proven event with the inbound message of its
    /// transaction from the same block.
    fn prove_message(
        &self,
        _row: &Value,
        _evidence: EventEvidence,
    ) -> Option<(tee_event_proof::Event, tee_event_proof::Inbound)> {
        None
    }
    /// The same authenticated message with the native callback request handler. Adapters that
    /// cannot prove it must return no handler, never infer it from configuration content.
    fn prove_message_with_handler(
        &self,
        row: &Value,
        evidence: EventEvidence,
    ) -> Option<(
        tee_event_proof::Event,
        tee_event_proof::Inbound,
        Option<u64>,
    )> {
        self.prove_message(row, evidence)
            .map(|(event, input)| (event, input, None))
    }
    /// As `proves`, with the event's exact canonical record from its block (D1).
    fn record(&self, _row: &Value, _evidence: EventEvidence) -> Option<Vec<u8>> {
        None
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
    seller_events: OnceLock<SellerEvents>,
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
    /// A deal whose seller wallet is this wallet (P10).
    sold: bool,
    after: Option<String>,
    canonical_book: bool,
    sandbox_order: Option<Arc<sandbox::VerifiedOrder>>,
    /// Proved extended deployments whose account opening could not be read.
    pending_extended: Vec<Value>,
}

impl Query {
    fn new(account: [u8; 64], book: bool, sold: bool) -> Self {
        Self {
            account,
            book,
            sold,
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
const EVENTS: &str = "query($dapp: String, $account: String, $name: String, $after: String) { \
    blockchain { avm_events(src_dapp_id: $dapp, src_account: $account, event_name: $name, \
    after: $after) { edges { node { chain_order block_id src_dapp_id src_account tx_hash lt \
    time seq kind event_class event_name topics fields { name type value } } } \
    pageInfo { endCursor hasNextPage } } } }";
const BLOCK: &str = "query($hash: String!) { blockchain { block(hash: $hash) { block_id seq_no \
    height thread_id data block_merkle_tree_leaves attestations { block_id parent_block_id \
    envelope_hash target_type aggregated_signature signature_occurrences } } } }";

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
            .map(|account| Query::new(*account, false, false))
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
            seller_events: OnceLock::new(),
        })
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
            queries.push(Query::new(account, false, false));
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
        let response = self
            .client
            .post(format!("{}/graphql", self.settings.block_manager))
            .json(&json!({"query": query, "variables": variables}))
            .send()
            .await
            .map_err(|_| "cannot reach the Block Manager")?;
        if !response.status().is_success() {
            return Err("the Block Manager refused the query".into());
        }
        let mut reply: Value = response
            .json()
            .await
            .map_err(|_| "invalid Block Manager JSON")?;
        if !reply["errors"].is_null() {
            return Err("the Block Manager query failed".into());
        }
        Ok(reply["data"]["blockchain"].take())
    }

    /// 3.1: the rows of `account`'s events, of `name` and since the time `from` if given, after
    /// `after`, in ascending `chain_order` until a page has no next page, and the cursor after the last row.
    async fn rows(
        &self,
        account: Option<&[u8; 64]>,
        name: Option<&str>,
        from: Option<u64>,
        mut after: Option<String>,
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
            rows.extend(edges.into_iter().map(|mut edge| edge["node"].take()));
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
    /// given, after `after`, each proved as `prove` does, and the cursor after the last row. An
    /// event without a holding proof fails the read.
    pub async fn proved_records(
        &self,
        account: Option<&[u8; 64]>,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<(Vec<Vec<u8>>, Option<String>), String> {
        let (rows, after) = self.rows(account, name, None, after).await?;
        let mut records = Vec::with_capacity(rows.len());
        for row in rows {
            let evidence = self.evidence(&row).await?;
            let record = self.proof.record(&row, evidence);
            records.push(record.ok_or("the event's proof does not hold")?);
        }
        Ok((records, after))
    }

    /// 3.1: proves the event of `row` from its block and the BK set changes since the held set,
    /// all from the same Block Manager; an event whose proof fails, or whose proof cannot be
    /// obtained, is not acted on, as after a failed read.
    async fn prove(&self, row: &Value) -> Result<(), String> {
        let evidence = self.evidence(row).await?;
        if self.proof.proves(row, evidence) {
            Ok(())
        } else {
            Err("the event's proof does not hold".into())
        }
    }

    /// GOSH Sandbox §2: as `prove`, returning the proven event and its transaction's inbound
    /// message.
    async fn prove_message(
        &self,
        row: &Value,
    ) -> Result<(tee_event_proof::Event, tee_event_proof::Inbound), String> {
        let evidence = self.evidence(row).await?;
        self.proof
            .prove_message(row, evidence)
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
            .rows(None, Some(sandbox::ORDER_CREATED), None, after)
            .await?;
        let mut orders = Vec::new();
        for row in rows {
            if sandbox::hint(&row, release).is_err() {
                continue;
            }
            let (event, inbound) = self.prove_message(&row).await?;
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
        let (rows, after) = self.rows(Some(account), name, None, after).await?;
        let mut events = Vec::with_capacity(rows.len());
        for row in rows {
            events.push(self.prove_message(&row).await?);
        }
        Ok((events, after))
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
            let (rows, _) = self.rows(Some(nitro), Some(name), Some(from), None).await?;
            for row in rows {
                let fields = row["fields"].as_array();
                let names = |f: &Value| f["name"] == "wallet" && f["value"] == *wallet;
                if name == DAUGHTER_RECHECKED || fields.is_some_and(|f| f.iter().any(names)) {
                    answers.push(self.prove_message(&row).await?);
                }
            }
        }
        Ok(answers)
    }

    /// M N4, N5: proves the event of `row` as `prove` does and gives the body of the exact N3
    /// input of its transaction, which must call `method` of the event's contract.
    async fn linked_input(&self, row: &Value, method: &str) -> Result<Vec<u8>, String> {
        let evidence = self.evidence(row).await?;
        match self.proof.linked_input(row, evidence) {
            Some((id, body)) if id == crate::method_id(method) => Ok(body),
            _ => Err("the event's linked input does not hold".into()),
        }
    }

    /// The block of the event of `row` and the BK set changes since the held set, each with its
    /// block.
    async fn evidence(&self, row: &Value) -> Result<EventEvidence, String> {
        let block = self.block(&row["block_id"]).await?;
        let thread = block["thread_id"].as_str().ok_or("invalid block")?;
        let height = block["height"].as_u64().ok_or("invalid block")?;
        let checkpoint = self.proof.checkpoint(thread, height);
        let start = checkpoint
            .as_ref()
            .map_or_else(|| self.proof.held_height(), Checkpoint::height);
        // `bkSetUpdates` from the held set's height through the event's block (Block Manager
        // `latest_bk_set.md`). Without `first` the Block Manager serves its default page of 50
        // rows and no `hasNextPage`, so the changes after them would be missing.
        let query = format!(
            "query($thread: String, $after: String) {{ blockchain {{ bkSetUpdates(thread_id: \
             $thread, height_start: {start}, height_end: {height}, first: 50, after: $after) {{ edges {{ \
             node {{ block_id chain_order height thread_id bk_set_update }} }} pageInfo {{ endCursor \
             hasNextPage }} }} }} }}"
        );
        let mut changes = Vec::new();
        let mut after = Value::Null;
        loop {
            let variables = json!({"thread": thread, "after": after});
            let mut page = self.graphql(&query, variables).await?;
            let mut page = page["bkSetUpdates"].take();
            let Value::Array(edges) = page["edges"].take() else {
                return Err("invalid BK set updates".into());
            };
            for mut edge in edges {
                let update = edge["node"].take();
                let block = self.block(&update["block_id"]).await?;
                changes.push((update, block));
            }
            match page["pageInfo"]["hasNextPage"].as_bool() {
                Some(false) => break,
                Some(true) if page["pageInfo"]["endCursor"].is_string() => {
                    after = page["pageInfo"]["endCursor"].take();
                }
                _ => return Err("invalid BK set updates".into()),
            }
        }
        Ok(EventEvidence {
            block,
            changes,
            checkpoint,
        })
    }

    /// The block `id` as `block(hash)` serves it.
    async fn block(&self, id: &Value) -> Result<Value, String> {
        let id = id.as_str().ok_or("invalid block id")?;
        let mut reply = self.graphql(BLOCK, json!({"hash": id})).await?;
        match reply["block"].take() {
            Value::Object(block) => Ok(Value::Object(block)),
            _ => Err("the Block Manager serves no such block".into()),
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
    /// the current config does not select. A Buyer's scan considers purchases too.
    async fn discover(&self, wallet: &[u8; 64], buyer: bool) -> Result<(), String> {
        let mut books = Vec::new();
        let mut unopened = Vec::new();
        let names = [
            "tee.offer.stored",
            "tee.stream.deployed",
            "tee.stream.extended",
        ];
        for name in names.into_iter().take(if buyer { 3 } else { 2 }) {
            let (rows, _) = self.rows(None, Some(name), None, None).await?;
            for row in rows {
                let Some((_, event)) = emitter(&row).and_then(|source| decoded(&row, &source))
                else {
                    continue;
                };
                if books.contains(&event.source) {
                    continue;
                }
                let mine = match name {
                    "tee.offer.stored" => event.data["seller_wallet"]
                        .as_str()
                        .is_some_and(|seller| decode_hex::<64>(seller).ok() == Some(*wallet)),
                    "tee.stream.extended" => {
                        if ExtendedStream::from_event(event.source, &event.data).is_none() {
                            continue;
                        }
                        unopened.push(event);
                        continue;
                    }
                    _ => self
                        .deal(&event)
                        .is_some_and(|(_, mine, sold)| if buyer { mine } else { sold }),
                };
                // Discovery selects queries. The per-Book read proves the deployment before use.
                if mine {
                    books.push(event.source);
                }
            }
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
                    // The per-Book read still proves the event and checks the Book.
                    self.follow_book(book);
                }
                Some(_) => {}
                None => unopened.push(event),
            }
        }
        *self.unopened.lock().unwrap() = unopened;
    }

    async fn observe_book(
        &self,
        query: &mut Query,
        row: &Value,
        event: &Event,
    ) -> Result<(), String> {
        if query.book && !query.canonical_book && event.name == "tee.book.created" {
            let hash = event.data["model_hash"]
                .as_str()
                .and_then(|s| decode_hex(s).ok());
            if hash.is_some_and(|hash| {
                k1::book_of_hash(&self.settings.packages, &self.settings.gosh, &hash)
                    == query.account
            }) {
                self.prove(row).await?;
                query.canonical_book = true;
            }
        }
        Ok(())
    }

    /// Authenticate the seller-only view before it derives Wallet, Service, Order and Book facts.
    async fn seller_event(
        &self,
        seller: &SellerEvents,
        query: &mut Query,
        row: &Value,
        event: &mut Event,
    ) -> Result<bool, String> {
        let service = seller.sandbox.as_ref().map(|(_, service)| service);
        if event.name == "tee.collateral" {
            // V4, V7: a proved expiry can release a preparation waiting for cache capacity.
            self.prove(row).await?;
        }
        if event.name == sandbox::CONFIGURED && service == Some(&event.source) {
            let evidence = self.evidence(row).await?;
            let (_, input, handler) = self
                .proof
                .prove_message_with_handler(row, evidence)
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
            self.prove(row).await?;
            if event.name == sandbox::ORDER_CREATED {
                sandbox::open_created(event, order);
            }
            return Ok(true);
        }
        self.observe_book(query, row, event).await?;
        if is_seller_book_event(&event.name)
            && event.data["seller_wallet"] == hex::encode(seller.wallet)
        {
            if !query.canonical_book {
                return Ok(false);
            }
            self.prove(row).await?;
        }
        if event.source == seller.wallet {
            match event.name.as_str() {
                "tee.wallet.sent"
                    if service.is_some_and(|service| event.data["to"] == hex::encode(service)) =>
                {
                    let body = self.linked_input(row, "wallet.send").await?;
                    sandbox::open_wallet_send(event, &body)?;
                }
                "tee.wallet.sent" | "tee.call.failed" | "tee.registration" => {
                    self.prove(row).await?
                }
                _ => {}
            }
        }
        Ok(true)
    }

    /// S2: a Wallet event archived after the Wallet cursor passed its position is in no later
    /// incremental read. One complete read of the Wallet's sends finds the original send of the
    /// Service `configured` event: the exact Service, nonce, `sandbox.configure` method and
    /// configuration, proved and opened from its linked `wallet.send` input. `None` leaves the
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
            .rows(Some(&seller.wallet), Some("tee.wallet.sent"), None, None)
            .await
            .ok()?;
        for row in rows {
            let Some((order, mut event)) = decoded(&row, &seller.wallet) else {
                continue;
            };
            if event.data["to"] != to || event.data["nonce"].as_u64() != Some(nonce) {
                continue;
            }
            let body = self.linked_input(&row, "wallet.send").await.ok()?;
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

    /// 3.1: one read of the event view, once per block production time: the newest block, then
    /// each query after its last row; the rows of the deals that a book names for this wallet
    /// are read in the same read. A failed read moves no cursor. The request path keeps reading
    /// from the old cursors while the view applies the events.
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
        if let Some(wallet) = self.wallet.get() {
            if !self.discovered.load(SeqCst) {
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
        if let Some(seller) = seller {
            // Read the authoritative Wallet account before the independently visible Service.
            if let Some((_, service)) = &seller.sandbox {
                let wallet_at = queries.iter().position(|q| q.account == seller.wallet);
                let service_at = queries.iter().position(|q| q.account == *service);
                if let (Some(w), Some(s)) = (wallet_at, service_at) {
                    if w > s {
                        let query = queries.remove(w);
                        queries.insert(s, query);
                    }
                }
            }
        }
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
                            queries.push(Query::new(order.order, false, false));
                            queries.last_mut().unwrap()
                        }
                    };
                    query.sandbox_order = Some(Arc::new(order));
                }
                orders_after = Some(after);
            }
        }
        let mut events = Vec::new();
        let mut recovered = Vec::new();
        // The recovered ids that this read skips, forgotten only once the read is applied.
        let mut skipped = Vec::new();
        let mut at = 0;
        'accounts: while at < queries.len() {
            let mut query = queries[at].clone();
            let service = seller
                .and_then(|seller| seller.sandbox.as_ref())
                .is_some_and(|(_, service)| *service == query.account);
            let rows = self
                .rows(Some(&query.account), None, None, query.after.clone())
                .await;
            let (rows, after) = match rows {
                Ok(rows) => rows,
                Err(_) if service || query.sandbox_order.is_some() => {
                    at += 1;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let mut account_events = Vec::new();
            let pending = std::mem::take(&mut query.pending_extended);
            let rows = pending
                .into_iter()
                .map(|row| (row, true))
                .chain(rows.into_iter().map(|row| (row, false)));
            for (row, proved) in rows {
                let Some((order, mut event)) = decoded(&row, &query.account) else {
                    continue;
                };
                if let Some(seller) = seller {
                    if event.source == seller.wallet
                        && seller.recovered.lock().unwrap().contains(&event.id)
                    {
                        skipped.push(event.id);
                        continue;
                    }
                    match self
                        .seller_event(seller, &mut query, &row, &mut event)
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => continue,
                        // Proof or visibility gaps in optional reads leave this account's cursor
                        // at its prior position. Wallet failures still fail the authoritative read.
                        Err(_) if service || query.sandbox_order.is_some() || query.book => {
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
                if spending_wallet.is_some() && query.book && !query.canonical_book {
                    self.observe_book(&mut query, &row, &event).await?;
                    if !query.canonical_book {
                        continue;
                    }
                }
                let mut deal = (query.book && event.name == "tee.stream.deployed")
                    .then(|| self.deal(&event))
                    .flatten()
                    .filter(|(_, mine, _)| *mine);
                if query.book && event.name == "tee.stream.extended" {
                    if let Some(opening) = ExtendedStream::from_event(event.source, &event.data) {
                        if !proved {
                            self.prove(&row).await?;
                        }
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
                // P10, C2: the deal's deployment and, of a deal it sells, its funding.
                // M K4, T §15: a code selection counts only as the actual successful native
                // selection, an event of its signed block; AVM commits no event of a failed
                // CODE_UPGRADE.
                if (deal.is_some() && event.name == "tee.stream.deployed")
                    || (query.sold && event.name == "tee.stream.funded")
                    || event.name == "tee.code.selected"
                    || (spending_wallet == Some(&event.source)
                        && matches!(event.name.as_str(), "tee.wallet.sent" | "tee.call.failed"))
                {
                    self.prove(&row).await?;
                }
                // T §10.13, M K3: an added entry and an admitted release open the exact
                // `measurements` from the linked `code_store.add` input; without it, none.
                if let ("tee.release.admitted" | "tee.release.added", Value::Object(data)) =
                    (event.name.as_str(), &mut event.data)
                {
                    if let Ok(input) = self.linked_input(&row, "code_store.add").await {
                        data.insert("input".into(), json!(hex::encode(input)));
                    }
                }
                // B2, C1: a stored offer of a book opens its exact endpoint and signed fields
                // from the linked original `sell` input; without it, none.
                if let ("tee.offer.stored", Value::Object(data)) =
                    (event.name.as_str(), &mut event.data)
                {
                    if query.book {
                        if let Ok(input) = self.linked_input(&row, "market.sell").await {
                            data.insert("input".into(), json!(hex::encode(input)));
                        }
                    }
                }
                if let Some((stream, _, sold)) = deal {
                    if !queries.iter().any(|query| query.account == stream) {
                        queries.push(Query::new(stream, false, sold));
                    }
                }
                account_events.push((order, event));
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

    /// C11, X1, W1: the retained Buyer view, including proved finalized Wallet sends.
    pub async fn next_spending_events(&self, wallet: &[u8; 64]) -> Result<ChainUpdate, String> {
        self.read_with(Some(wallet), |update| {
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
        })
        .await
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

    async fn idle_boost_eligible(&self, endpoint: [u8; 32], from: u64, through: u64) -> bool {
        let Some(root) = k1::mining_root(&self.settings.packages, &self.settings.gosh) else {
            return false;
        };
        self.account_data(&root).await.is_ok_and(|state| {
            state.is_some_and(|state| {
                mining_eligibility::covers_idle_interval(&state, &endpoint, from, through)
            })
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
                    queries.insert(0, Query::new(*book, true, false));
                }
            }
            queries.push(Query::new(address, false, false));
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
                queries.push(Query::new(book, true, false));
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
                let Some((stream, mine, _)) = self.deal(&event) else {
                    continue;
                };
                if stream == deal {
                    if mine {
                        self.prove(&row).await?;
                    }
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
                let rows = query
                    .pending_extended
                    .iter()
                    .map(|row| (row, true))
                    .chain(rows.iter().map(|row| (row, false)));
                for (row, proved) in rows {
                    let Some((_, mut event)) = decoded(row, &query.account) else {
                        continue;
                    };
                    let Some(opening) = ExtendedStream::from_event(event.source, &event.data)
                        .filter(|opening| opening.stream == deal)
                    else {
                        continue;
                    };
                    if !proved {
                        self.prove(row).await?;
                    }
                    if self.open_extended(&mut event, opening).await? {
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
        let acab = &settings.wallet_acab;
        let wallet = BookArtifacts {
            wasm: acab.with_file_name("wallet.wasm"),
            acab: acab.clone(),
            descriptor: acab.with_file_name("wallet.descriptor"),
        };
        let key = SigningKey::from_bytes(seed).verifying_key().to_bytes();
        let address = k1::wallet(&settings.packages, &settings.gosh, &key);
        let account = self.account(&address).await.map_err(SendError::Refused)?;
        if !matches!(account, Account::Uninitialized { .. }) {
            return Err(SendError::Refused(
                "the wallet address is not a funded uninitialized account".into(),
            ));
        }
        let packages = settings.packages;
        self.deploy_committed(seed, &wallet, &key, packages.as_ref(), Some(&settings.gosh))
            .await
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
            let sent = self.wallet_send(wallet, now, call).await;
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

    /// `account` and the storage rent state of the same answer; none without an AVM account.
    pub async fn account_rent(
        &self,
        address: &[u8; 64],
    ) -> Result<(Account, Option<Rent>), String> {
        let response = self
            .client
            .get(format!("{}/v2/account", self.settings.block_manager))
            .query(&[
                ("account_id", hex::encode(&address[32..])),
                ("dapp_id", hex::encode(&address[..32])),
            ])
            .send()
            .await
            .map_err(|_| "cannot reach the Block Manager")?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok((Account::Absent, None));
        }
        if !response.status().is_success() {
            return Err("the Block Manager refused the account read".into());
        }
        let reply: Value = response
            .json()
            .await
            .map_err(|_| "invalid Block Manager JSON")?;
        use base64::Engine as _;
        let boc = base64::engine::general_purpose::STANDARD
            .decode(reply["boc"].as_str().ok_or("invalid account")?)
            .map_err(|_| "invalid account")?;
        let (account, rent, _) = read_account(&boc, &address[32..]).ok_or("invalid account")?;
        Ok((account, rent))
    }

    /// X1: the data of the account at `address` in the same authenticated Block Manager read;
    /// none for an absent or uninitialized account.
    pub async fn account_data(&self, address: &[u8; 64]) -> Result<Option<Vec<u8>>, String> {
        let response = self
            .client
            .get(format!("{}/v2/account", self.settings.block_manager))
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
        let boc = base64::engine::general_purpose::STANDARD
            .decode(reply["boc"].as_str().ok_or("invalid account")?)
            .map_err(|_| "invalid account")?;
        match read_account(&boc, &address[32..]).ok_or("invalid account")? {
            (Account::Initialized { .. }, _, data) => Ok(Some(data.to_vec())),
            _ => Ok(None),
        }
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
    if boc.starts_with(&[0xb5, 0xee, 0x9c, 0x72]) {
        return native_account(boc).then_some((Account::Absent, None, &[][..]));
    }
    let rest = &mut boc.strip_prefix(&[2, 0, 0, 0])?;
    take(rest, 32)?;
    if take(rest, 32)? != account_id {
        return None;
    }
    // The storage used bytes.
    take(rest, 4)?;
    let last_paid = u32::from_le_bytes(take(rest, 4)?.try_into().ok()?);
    let due = option(rest, 16)?.map_or(Some(0), |due| {
        Some(u128::from_le_bytes(due.try_into().ok()?))
    })?;
    let rent = Some(Rent { last_paid, due });
    take(rest, 8)?;
    let count = u64::from_le_bytes(take(rest, 8)?.try_into().ok()?);
    let mut shell = 0u128;
    for _ in 0..count {
        let id = u32::from_le_bytes(take(rest, 4)?.try_into().ok()?);
        let amount = u128::from_le_bytes(take(rest, 16)?.try_into().ok()?);
        if id == tee_market_api::SHELL_CURRENCY_ID {
            shell = shell.checked_add(amount)?;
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
    match state {
        0 => Some((Account::Uninitialized { shell }, rent, data)),
        1 | 2 => Some((Account::Initialized { shell }, rent, data)),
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

/// 3.1: the proof check of the AVM's own code (`tee-event-proof`), with the network's AVM
/// configuration, the BK set that the image pins at its block height and the sets proven after it.
pub struct AvmProof {
    network: tee_event_proof::Network,
    held: tee_event_proof::HeldSets,
}

impl AvmProof {
    /// The network of this AVM network id (`None` is the default one) and system minters, and the
    /// BK set of these signers `(index, BLS public key, node id)` held at `height`.
    pub fn new(
        network_id: Option<[u8; 32]>,
        system_minters: &[tee_event_proof::SystemMinter],
        signers: Vec<(u16, [u8; 48], [u8; 32])>,
        height: u64,
    ) -> Result<Self, String> {
        let invalid = |_| "invalid network or BK set".to_owned();
        Ok(Self {
            network: tee_event_proof::Network::new(network_id, system_minters).map_err(invalid)?,
            held: tee_event_proof::HeldSets::new(
                tee_event_proof::BkSet::new(signers).map_err(invalid)?,
                height,
            ),
        })
    }
}

/// The changes as `tee-event-proof` takes them.
fn bk_set_changes(changes: &[(Value, Value)]) -> Vec<BkSetChange<'_>> {
    changes
        .iter()
        .map(|(update, block)| BkSetChange { update, block })
        .collect()
}

impl EventProof for AvmProof {
    fn held_height(&self) -> u64 {
        self.held.pinned_height()
    }
    fn checkpoint(&self, thread: &str, height: u64) -> Option<Checkpoint> {
        Some(self.held.checkpoint(thread, height))
    }
    fn proves(&self, row: &Value, evidence: EventEvidence) -> bool {
        let EventEvidence {
            block,
            changes,
            checkpoint,
        } = evidence;
        let Some(checkpoint) = checkpoint else {
            return false;
        };
        let prove = |held: &BkSet, own: &[BkSetChange<'_>]| {
            tee_event_proof::prove_event(&self.network, held, own, &block, row)
        };
        self.held
            .prove(checkpoint, &bk_set_changes(&changes), &block, prove)
            .is_ok()
    }
    fn prove_message(
        &self,
        row: &Value,
        evidence: EventEvidence,
    ) -> Option<(tee_event_proof::Event, tee_event_proof::Inbound)> {
        self.prove_message_with_handler(row, evidence)
            .map(|(event, input, _)| (event, input))
    }
    fn prove_message_with_handler(
        &self,
        row: &Value,
        evidence: EventEvidence,
    ) -> Option<(
        tee_event_proof::Event,
        tee_event_proof::Inbound,
        Option<u64>,
    )> {
        let EventEvidence {
            block,
            changes,
            checkpoint,
        } = evidence;
        let prove = |held: &BkSet, own: &[BkSetChange<'_>]| {
            tee_event_proof::prove_event_message_with_handler(&self.network, held, own, &block, row)
        };
        self.held
            .prove(checkpoint?, &bk_set_changes(&changes), &block, prove)
            .ok()
    }
    fn linked_input(&self, row: &Value, evidence: EventEvidence) -> Option<(u64, Vec<u8>)> {
        let (_, input) = self.prove_message(row, evidence)?;
        Some((input.method_id, input.body))
    }
    fn record(&self, row: &Value, evidence: EventEvidence) -> Option<Vec<u8>> {
        let EventEvidence {
            block,
            changes,
            checkpoint,
        } = evidence;
        let prove = |held: &BkSet, own: &[BkSetChange<'_>]| {
            tee_event_proof::prove_event_record(&self.network, held, own, &block, row)
        };
        self.held
            .prove(checkpoint?, &bk_set_changes(&changes), &block, prove)
            .ok()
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
    /// The BK set that the image pins, as the Block Manager's `bk_set` rows name its signers.
    bk_set: Vec<Signer>,
    bk_set_height: u64,
    node: String,
    network_id: Option<String>,
    system_minters: Vec<Minter>,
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
struct Signer {
    signer_index: u16,
    pubkey: String,
    owner_address: String,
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
    /// T §3.5, §15: the network inputs `network.json` of the image directory `image`, whose files
    /// `avm-local-stand`, `wasmtime-profile`, `wallet.acab`, `book.wasm`, `book.acab` and
    /// `book.descriptor` it names, and its `verifier.wasm` if present; the key files go into
    /// `keys`. A Sandbox daughter's or parent's image also holds `wallet.wasm` and
    /// `wallet.descriptor` (`NetworkChain::init_wallet`).
    pub fn read(json: &[u8], image: &Path, keys: &Path) -> Result<Self, String> {
        let inputs: Inputs = strict_json(json)
            .ok()
            .and_then(|value| serde_json::from_value(value).ok())
            .ok_or("invalid network inputs")?;
        let invalid = || "invalid network inputs".to_owned();
        let hex32 = |text: &str| decode_hex::<32>(text).map_err(|_| invalid());
        let roots = inputs
            .roots
            .iter()
            .map(|root| hex::decode(root).map_err(|_| invalid()))
            .collect::<Result<Vec<_>, _>>()?;
        let signers = inputs
            .bk_set
            .iter()
            .map(|signer| {
                let pubkey = decode_hex::<48>(&signer.pubkey).map_err(|_| invalid())?;
                Ok((signer.signer_index, pubkey, hex32(&signer.owner_address)?))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let minters = inputs
            .system_minters
            .iter()
            .map(|minter| {
                Ok(tee_event_proof::SystemMinter {
                    address: (hex32(&minter.dapp_id)?, hex32(&minter.account_id)?),
                    selected_code_id: hex32(&minter.selected_code_id)?,
                    currency_id: minter.currency_id,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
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
            proof: Arc::new(AvmProof::new(
                network_id,
                &minters,
                signers,
                inputs.bk_set_height,
            )?),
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
    let json = std::fs::read(Path::new(IMAGE).join("network.json"))
        .map_err(|_| "no network inputs in the image")?;
    let start = Start::read(&json, Path::new(IMAGE), Path::new(KEYS))?;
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
        let chain = NetworkChain::new(settings, &[], &inputs.contracts, proof.clone())?;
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
    async fn registration(
        &self,
        wallet: &[u8; 64],
    ) -> Option<[u8; sandbox_records::sbc3::REGISTRATION_LEN]> {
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
    async fn rent(&self, account: &[u8; 64]) -> Result<Option<Rent>, String> {
        Ok(self.chain.account_rent(account).await?.1)
    }
    async fn not_consumed(&self, node: &str, message_hash: &str) -> bool {
        self.chain
            .message_status(node, message_hash)
            .await
            .is_some()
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
            proof: Arc::new(AvmProof::new(None, &[], Vec::new(), 0).unwrap()),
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
