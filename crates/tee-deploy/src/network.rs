//! The deployment module's network chain (market D1, D2; technical section 22).

use crate::{
    daughter_chain::{self, Read},
    events::decode_event,
    nitro::Relays,
    orders::{
        prior_send, ChainInputs, ChainSnapshot, DeployAnswer, DeploymentChain, PriorSend,
        SendFailure, INGRESS_LIFETIME_S,
    },
    Core, Deployment, PackagedManifest,
};
use async_trait::async_trait;
use avm_config::AvmExecutionConfig;
use avm_message_codec::{
    external_signed_payload_hash, message_hash, parse_message_view, MessageView,
};
use avm_network_client::{submit_external_through, Connection};
use std::{
    borrow::Cow,
    collections::{btree_map::Entry, BTreeMap},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tee_market_api::k1;
use tee_seller::{
    daughter_chain::values,
    network::{NetworkChain, Settings},
    sandbox::{Event, Inbound},
};
use tokio::{sync::Mutex, time::Instant};

/// The followed events, each an account (any if `None`) and an event name (any if `None`); the
/// decoder keeps only the emitters that each rule names (D1, D3, K3, K4, V11, W3).
type Query = (Option<[u8; 64]>, Option<&'static str>);

pub struct NetworkDeploymentChain {
    reader: NetworkChain,
    inputs: ChainInputs,
    module: Arc<Deployment>,
    wallet: [u8; 64],
    relays: Relays,
    node: String,
    node_roots: rustls::RootCertStore,
    message_config: AvmExecutionConfig,
    /// `time_to_produce_block_millis`: a read of the view starts once per this time (P10).
    block_production: Duration,
    view: Mutex<View>,
    /// The packaged daughter releases (GOSH Sandbox Extensions X14).
    daughters: Vec<PackagedManifest>,
}

struct SignedWalletCall {
    message: SignedMessage,
    nonce: u64,
    expire_at: u32,
}

struct SignedMessage {
    bytes: Vec<u8>,
    hash: [u8; 32],
}

/// A native AVM external message that the module signs with its attested key.
struct ExternalMessage<'a> {
    deploy: bool,
    method_id: u64,
    fuel: u64,
    nonce: u64,
    created_at: u32,
    expire_at: u32,
    destination: &'a [u8; 64],
    body: &'a [u8],
}

impl ExternalMessage<'_> {
    /// The canonical message (AVM `message-format.md`) with the module key's signature over its
    /// native payload digest.
    fn signed(&self, core: &Core, config: &AvmExecutionConfig) -> Result<SignedMessage, String> {
        const EXTERNAL_HEADER_LEN: usize = 192;
        const SIGNATURE_LEN: usize = 64;

        let body_len = u32::try_from(self.body.len()).map_err(|_| "native message is too large")?;
        let mut bytes = vec![0; EXTERNAL_HEADER_LEN];
        bytes[0] = 1; // External message.
        bytes[1] = if self.deploy { 3 } else { 1 }; // Signed, and the deploy flag.
        bytes[4..8].copy_from_slice(&body_len.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.method_id.to_le_bytes());
        bytes[16..32].copy_from_slice(&u128::from(self.fuel).to_le_bytes());
        bytes[32..40].copy_from_slice(&self.nonce.to_le_bytes());
        bytes[40..44].copy_from_slice(&self.created_at.to_le_bytes());
        bytes[44..48].copy_from_slice(&self.expire_at.to_le_bytes());
        bytes[48..112].copy_from_slice(self.destination);
        bytes[112..144].copy_from_slice(&core.signing_pubkey());
        bytes[144..146].copy_from_slice(&(SIGNATURE_LEN as u16).to_le_bytes());
        bytes.extend_from_slice(self.body);
        let signature_at = bytes.len();
        bytes.resize(signature_at + SIGNATURE_LEN, 0);

        let parsed =
            parse_message_view(&bytes, config).map_err(|_| "invalid native wallet message")?;
        let MessageView::External(unsigned) = parsed else {
            return Err("invalid native wallet message kind".into());
        };
        let digest = external_signed_payload_hash(&unsigned, config);
        hex::decode_to_slice(core.sign_digest(&digest), &mut bytes[signature_at..])
            .map_err(|_| "invalid wallet message signature")?;
        let parsed = parse_message_view(&bytes, config)
            .map_err(|_| "invalid signed native wallet message")?;
        let hash = message_hash(&parsed);
        Ok(SignedMessage { bytes, hash })
    }
}

/// The native external Init of the module's own wallet (K1, D2), which the module operator funds
/// and relays to a node: the deploy of the committed wallet code that the AVM SDK's
/// `network-deploy --committed` makes, signed with the module key.
pub(crate) struct WalletDeploy {
    destination: [u8; 64],
    body: Vec<u8>,
    fuel: u64,
    message_config: AvmExecutionConfig,
}

impl WalletDeploy {
    /// `code_hash` and `descriptor_hash` are those of the committed wallet code, whose package is
    /// the packaged wallet package id.
    pub(crate) fn new(
        key: &[u8; 32],
        inputs: &ChainInputs,
        settings: &Settings,
        fuel: u64,
        code_hash: &[u8; 32],
        descriptor_hash: &[u8; 32],
    ) -> Result<Self, String> {
        let code = k1::child_code(code_hash, descriptor_hash);
        let package_ids = inputs.package_ids.as_ref();
        if package_ids[288..320] != code.package_id {
            return Err("the wallet code is not of the packaged wallet package".into());
        }
        Ok(Self {
            destination: inputs.wallet_of(key),
            body: k1::deploy_envelope(&code, &settings.gosh, key, package_ids),
            fuel,
            message_config: message_config(settings),
        })
    }

    /// The message made now, with its expiry. Its nonce is 1, the first of the module key to this
    /// address, so the network accepts one such message.
    pub(crate) fn message(&self, core: &Core) -> Result<serde_json::Value, String> {
        let (_, created_at, expire_at) = ingress_time()?;
        let message = ExternalMessage {
            deploy: true,
            method_id: k1::wallet_deploy_method(false),
            fuel: self.fuel,
            nonce: 1,
            created_at,
            expire_at,
            destination: &self.destination,
            body: &self.body,
        }
        .signed(core, &self.message_config)?;
        Ok(serde_json::json!({
            "address": hex::encode(self.destination),
            "message": hex::encode(message.bytes),
            "message_hash": hex::encode(message.hash),
            "expire_at": expire_at,
        }))
    }
}

/// The time since the Unix epoch and the creation and expiry seconds of a message made now.
fn ingress_time() -> Result<(Duration, u32, u32), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "invalid ingress time")?;
    let created_at = u32::try_from(now.as_secs()).map_err(|_| "invalid ingress time")?;
    let expire_at =
        u32::try_from(now.as_secs() + INGRESS_LIFETIME_S).map_err(|_| "invalid ingress expiry")?;
    Ok((now, created_at, expire_at))
}

/// The native codec uses the AVM message limits and the measured network ID.
fn message_config(settings: &Settings) -> AvmExecutionConfig {
    let mut config = avm_config::network_execution_config([0; 32]);
    if let Some(network_id) = settings.network_id {
        config.system.network_id = network_id;
    }
    config
}

/// The proved daughter events read so far, each account's in chain order, with the cursor after
/// its last row (K3, R2, R7, GOSH Sandbox §2).
#[derive(Default)]
struct DaughterView {
    k3: Vec<(Event, Inbound)>,
    k3_after: [Option<String>; 2],
    orders: Vec<(Event, Inbound)>,
    orders_after: Option<String>,
    leases: BTreeMap<[u8; 64], Vec<(Event, Inbound)>>,
    leases_after: BTreeMap<[u8; 64], Option<String>>,
    answers: daughter_chain::Answers,
}

struct View {
    queries: Vec<(Query, Option<String>)>,
    /// The followed events read so far, each decoded once in the order read.
    snapshot: ChainSnapshot,
    last_read: Option<Instant>,
    daughters: DaughterView,
    prior: PriorWallets,
}

/// The proved events of each earlier module wallet read so far, in chain order, with the cursor
/// after its last row (D3).
type PriorWallets = BTreeMap<[u8; 64], (Vec<(Event, Inbound)>, Option<String>)>;

impl NetworkDeploymentChain {
    /// The chain of the module and its own standard wallet (K1, W3).
    pub fn new(
        reader: NetworkChain,
        inputs: ChainInputs,
        module: Arc<Deployment>,
        settings: &Settings,
        relays: &Relays,
    ) -> Result<Self, String> {
        let wallet = inputs.wallet_of(&module.core.signing_pubkey());
        let mut node_roots = rustls::RootCertStore::empty();
        for root in &settings.roots {
            node_roots
                .add(root.clone().into())
                .map_err(|_| "invalid node trust root")?;
        }
        let queries: [Query; 5] = [
            (None, Some("deploy.order")),
            (Some(inputs.nitro_verifier), None),
            (Some(inputs.code_store), Some("tee.release.added")),
            (None, Some("tee.module.active")),
            (Some(wallet), Some("tee.call.failed")),
        ];
        Ok(Self {
            reader,
            inputs,
            module,
            wallet,
            relays: relays.clone(),
            node: settings.node.clone(),
            node_roots,
            message_config: message_config(settings),
            block_production: Duration::from_millis(settings.block_production_ms),
            view: Mutex::new(View {
                queries: queries.into_iter().map(|query| (query, None)).collect(),
                snapshot: ChainSnapshot::default(),
                last_read: None,
                daughters: DaughterView::default(),
                prior: PriorWallets::new(),
            }),
            daughters: Vec::new(),
        })
    }

    /// The packaged releases that may start new daughter attempts.
    pub fn with_daughters(mut self, daughters: Vec<PackagedManifest>) -> Self {
        self.daughters = daughters;
        self
    }

    /// W1 in the canonical AVM external message format. The module signs the native payload
    /// digest with its attested key. The SDK submission client receives the already signed bytes.
    fn signed_answer(&self, answer: &DeployAnswer) -> Result<SignedWalletCall, String> {
        let (now, created_at, expire_at) = ingress_time()?;
        let nonce = u64::try_from(now.as_millis()).map_err(|_| "invalid ingress nonce")?;
        let fuel = self.reader.fuel_fee_shells();
        let arguments = answer.wallet_arguments(fuel);
        let arguments_len =
            u32::try_from(arguments.len()).map_err(|_| "wallet call is too large")?;
        let message = ExternalMessage {
            deploy: false,
            method_id: tee_seller::method_id("wallet.send"),
            fuel,
            nonce,
            created_at,
            expire_at,
            destination: &self.wallet,
            body: &[&arguments_len.to_le_bytes(), arguments.as_slice()].concat(),
        }
        .signed(&self.module.core, &self.message_config)?;
        Ok(SignedWalletCall {
            message,
            nonce,
            expire_at,
        })
    }

    /// D3: the executed `deploy_answer` sends of `operator`'s earlier module wallets. A wallet
    /// emits `tee.wallet.sent` in the execution of each send, so its events, each proved with its
    /// W1 input, hold every one; `tee.call.failed` holds the refusals. A send that is executed
    /// later is in a later read.
    async fn prior_sends(
        &self,
        prior: &mut PriorWallets,
        snapshot: &ChainSnapshot,
        operator: [u8; 32],
    ) -> Result<Vec<PriorSend>, String> {
        let nitro = &self.inputs.nitro_verifier;
        let to = hex::encode(nitro);
        let to = format!("{}:{}", &to[..64], &to[64..]);
        let mut sends = Vec::new();
        let wallets = snapshot.prior_module_wallets.iter();
        for (wallet, _) in wallets.filter(|(_, of)| *of == operator) {
            let (events, after) = prior.entry(*wallet).or_default();
            let (read, cursor) = self
                .reader
                .proved_events(wallet, None, after.clone())
                .await?;
            events.extend(read);
            *after = cursor;
            let refusals: Vec<_> = events
                .iter()
                .filter_map(|(event, _)| {
                    let fields = [("nonce", "u64"), ("status", "u64"), ("to", "address")];
                    let values = values(event, wallet, "tee.call.failed", &fields)?;
                    (values[2] == to).then_some((values[0].parse().ok()?, values[1].parse().ok()?))
                })
                .collect();
            sends.extend(events.iter().filter_map(|(event, inbound)| {
                prior_send(event, inbound, wallet, nitro, operator, &refusals)
            }));
        }
        Ok(sends)
    }

    /// D5: the proved daughter facts of the operator's order contract, each account read after its
    /// cursor; a failed read moves no cursor.
    async fn daughter_facts(
        &self,
        view: &mut DaughterView,
        operator: &[u8; 32],
        now: u64,
    ) -> Result<Vec<crate::daughter::Facts>, String> {
        let order_contract = self.inputs.order_contract(operator);
        // A miner-only bundle still owes cleanup if the operator has an R2 daughter.
        // Discover those orders without reading the full history of unrelated miner orders.
        if self.daughters.is_empty()
            && view.orders.is_empty()
            && self
                .reader
                .proved_events(&order_contract, Some(daughter_chain::ORDERED), None)
                .await?
                .0
                .is_empty()
        {
            return Ok(Vec::new());
        }
        let mut k3 = Vec::new();
        let mut k3_after = view.k3_after.clone();
        for (name, after) in [
            daughter_chain::RELEASE_ADMITTED,
            daughter_chain::RELEASE_RETIRING,
        ]
        .into_iter()
        .zip(k3_after.iter_mut())
        {
            let (read, cursor) = self
                .reader
                .proved_events(&self.inputs.code_store, Some(name), after.clone())
                .await?;
            k3.extend(read);
            *after = cursor;
        }
        let (orders, orders_after) = self
            .reader
            .proved_events(&order_contract, None, view.orders_after.clone())
            .await?;
        let all_orders: Vec<_> = view.orders.iter().cloned().chain(orders).collect();
        let mut leases = view.leases.clone();
        let mut leases_after = view.leases_after.clone();
        for lease in daughter_chain::open_leases(&order_contract, &all_orders, &leases, now) {
            let after = leases_after.entry(lease).or_default();
            let (read, cursor) = self
                .reader
                .sandbox_order_events(&lease, after.clone())
                .await?;
            leases.entry(lease).or_default().extend(read);
            *after = cursor;
        }
        for (order, wallet, from) in daughter_chain::recorded_orders(&order_contract, &all_orders) {
            if let Entry::Vacant(unread) = view.answers.entry(order) {
                let nitro = &self.inputs.nitro_verifier;
                let answers = self.reader.module_answers(nitro, &wallet, from).await?;
                unread.insert(answers);
            }
        }
        let nitro: Vec<_> = view.answers.values().flatten().cloned().collect();
        // K3 admission precedes retirement for a release, so the two reads keep its chain order.
        let mut all_k3 = view.k3.clone();
        let (admissions, retirements): (Vec<_>, Vec<_>) = k3
            .into_iter()
            .partition(|(e, _)| e.event_name == daughter_chain::RELEASE_ADMITTED);
        all_k3.splice(0..0, admissions);
        all_k3.extend(retirements);
        let mut facts = daughter_chain::facts(
            &Read {
                code_store: &self.inputs.code_store,
                order_contract: &order_contract,
                vector: self.inputs.package_ids.as_ref(),
                k3: &all_k3,
                orders: &all_orders,
                nitro: &nitro,
                leases: &leases,
            },
            &self.daughters,
            now,
        );
        daughter_chain::withhold_unfunded(&mut facts, now, |order| async move {
            self.reader.contract_funds(&order).await.ok().flatten()
        })
        .await;
        daughter_chain::keep_recovered(&mut view.answers, &facts);
        view.k3 = all_k3;
        view.k3_after = k3_after;
        view.orders = all_orders;
        view.orders_after = orders_after;
        view.leases = leases;
        view.leases_after = leases_after;
        Ok(facts)
    }
}

#[async_trait]
impl DeploymentChain for NetworkDeploymentChain {
    /// One read of the view: the newest block, then each query after its last row, whose events
    /// are decoded onto the earlier ones; a failed read, an event whose proof does not hold or an
    /// event that fails decoding moves no cursor (3.1, D1).
    async fn snapshot(&self) -> Result<ChainSnapshot, String> {
        let mut view = self.view.lock().await;
        view.last_read = Some(Instant::now());
        let (block_height, block_time) = self.reader.newest_block().await?;
        let mut queries = view.queries.clone();
        let mut records = Vec::new();
        for ((account, name), after) in &mut queries {
            let (read, cursor) = self
                .reader
                .proved_records(account.as_ref(), *name, after.clone())
                .await?;
            records.extend(read);
            *after = cursor;
        }
        let mut snapshot = view.snapshot.clone();
        for record in &records {
            decode_event(record, &self.inputs, Some(self.wallet), &mut snapshot)
                .map_err(|_| "invalid proved event record")?;
        }
        if let Some(operator) = snapshot.operator {
            snapshot.daughters = self
                .daughter_facts(&mut view.daughters, &operator, block_time)
                .await?;
            snapshot.daughter_manifest_mismatch = daughter_chain::manifest_mismatch(
                &self.inputs.code_store,
                &view.daughters.k3,
                &self.daughters,
            );
            #[cfg(feature = "test-certificates")]
            {
                let order_contract = self.inputs.order_contract(&operator);
                snapshot.undisposed =
                    daughter_chain::undisposed(&order_contract, &view.daughters.orders);
            }
            let order_contract = self.inputs.order_contract(&operator);
            snapshot.daughter_orders = view
                .daughters
                .orders
                .iter()
                .filter_map(|(event, _)| {
                    tee_seller::daughter_chain::daughter_order_identity(event, &order_contract)
                        .map(|(order, _)| order)
                })
                .collect();
        }
        snapshot.block_height = block_height;
        snapshot.block_time = block_time;
        snapshot.event_count += records.len();
        view.queries = queries;
        view.snapshot = snapshot.clone();
        // D3: read after the results, and only while an order of the operator has no success.
        if let Some(operator) = snapshot.operator {
            let order_contract = self.inputs.order_contract(&operator);
            let open = snapshot.orders.iter().any(|event| {
                event.order_contract == order_contract
                    && !snapshot.results.iter().any(|result| {
                        result.kind == 0
                            && result.order == event.order
                            && result.wallet == event.wallet
                            && result.operator == operator
                    })
            });
            if open {
                let sends = self.prior_sends(&mut view.prior, &snapshot, operator);
                snapshot.prior_sends = Some(sends.await?);
            }
        }
        Ok(snapshot)
    }

    /// The Block Manager delivers nothing unasked: the next read is due one block production time
    /// after the last one (P10).
    async fn next_event(&self) -> Result<(), String> {
        let last = self.view.lock().await.last_read;
        if let Some(last) = last {
            tokio::time::sleep_until(last + self.block_production).await;
        }
        Ok(())
    }

    /// D2 sends the same native W1 bytes through the SDK on every producer redirect.
    /// D3 reconciles the answer against the proved chain view.
    async fn send(
        &self,
        target: [u8; 64],
        answer: DeployAnswer,
    ) -> Result<Option<u64>, SendFailure> {
        if target != self.inputs.nitro_verifier || answer.nitro_verifier != target {
            return Err(SendFailure::NotExecuted(
                "invalid deployment answer destination".into(),
            ));
        }
        let SignedWalletCall {
            message: SignedMessage { bytes, hash },
            nonce,
            expire_at,
        } = self
            .signed_answer(&answer)
            .map_err(SendFailure::NotExecuted)?;
        let node = self.node.clone();
        let roots = self.node_roots.clone();
        let relays = self.relays.clone();
        let runtime = tokio::runtime::Handle::current();
        let outcome = tokio::task::spawn_blocking(move || {
            let mut connect = |origin: &str, deadline| {
                relays
                    .node_connection(&runtime, &with_port(origin), &roots, deadline)
                    .map(|connection| Box::new(connection) as Box<dyn Connection>)
            };
            submit_external_through(&mut connect, &node, None, None, &bytes, hash, expire_at)
        })
        .await;
        match outcome {
            Ok(Ok(reply)) => submission_outcome(&reply, nonce),
            _ => Err(SendFailure::Unknown(
                "no native submission outcome".into(),
                Some(nonce),
            )),
        }
    }
}

/// The `https://` origin with its port: a node names a producer by its bare host, whose HTTPS
/// port is 443. The scheme and the host are checked by `Relays::node_connection`.
fn with_port(origin: &str) -> Cow<'_, str> {
    match origin.strip_prefix("https://") {
        Some(authority) if !authority.contains(':') => format!("{origin}:443").into(),
        _ => origin.into(),
    }
}

/// A node's queue status correlates W1. D3 still needs the actual committed input and events.
fn submission_outcome(reply: &serde_json::Value, nonce: u64) -> Result<Option<u64>, SendFailure> {
    // The node API reports known ingress refusals as HTTP 400 and known queue
    // refusals as HTTP 200. Other HTTP failures leave the outcome unknown.
    match (
        reply["http_status"].as_u64(),
        reply["status"].as_str(),
        reply["error"]["code"].as_str(),
    ) {
        (Some(200), Some("consumed"), None) => Ok(Some(nonce)),
        (
            Some(400),
            Some("refused"),
            Some(
                code @ ("INVALID_MESSAGE" | "MESSAGE_EXPIRED" | "BM_TOKEN_REQUIRED"
                | "INVALID_BM_TOKEN" | "WRONG_PRODUCER"),
            ),
        )
        | (
            Some(200),
            Some("refused" | "failed"),
            Some(
                code @ ("MESSAGE_REJECTED" | "MESSAGE_EXPIRED" | "THREAD_MISMATCH"
                | "NOT_BLOCK_PRODUCER"),
            ),
        )
        | (Some(200), Some("refused"), Some(code @ "QUEUE_OVERFLOW")) => {
            Err(SendFailure::NotExecuted(code.into()))
        }
        _ => Err(SendFailure::Unknown(
            "no native submission outcome".into(),
            Some(nonce),
        )),
    }
}
