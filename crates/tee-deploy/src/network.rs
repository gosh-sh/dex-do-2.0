//! The deployment module's network chain (market D1, D2; technical section 22).

use crate::{
    daughter::{Relay, RelayMode},
    daughter_chain::{self, Read},
    events::decode_event,
    nitro::Relays,
    orders::{
        prior_send, sent_body, unreceived, ChainInputs, ChainSnapshot, DeployAnswer, DeployResult,
        DeploymentChain, ModuleCall, PriorSend, RefusedCall, SendFailure, INGRESS_LIFETIME_S,
    },
    policy_opening::policy_opening,
    Core, Deployment, PackagedManifest,
};
use async_trait::async_trait;
use avm_config::AvmExecutionConfig;
use avm_message_codec::{
    external_signed_payload_hash, message_hash, parse_message_view, MessageView,
};
use avm_network_client::Connection;
use sandbox_records::crypto::sha256;
use std::{
    borrow::Cow,
    collections::{btree_map::Entry, BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tee_market_api::k1;
use tee_seller::{
    avm_events::Event,
    daughter_chain::{forget, package, read_on, values, CODE_SELECTED},
    network::{code::Selected, EventPace, NetworkChain, Settings},
};
use tokio::{sync::Mutex, time::Instant};

/// The followed events, each an account (any if `None`) and an event name (any if `None`); the
/// decoder keeps only the emitters that each rule names (D1, D3, K3, K4, V11, W3).
type Query = (Option<[u8; 64]>, Option<&'static str>);

/// D1: read only from the order contract of the module's operator, and not before it is known.
const ORDER: &str = "deploy.order";

pub struct NetworkDeploymentChain {
    reader: NetworkChain,
    submitted: Mutex<u64>,
    inputs: ChainInputs,
    module: Arc<Deployment>,
    wallet: [u8; 64],
    relays: Relays,
    nodes: Vec<String>,
    node_roots: rustls::RootCertStore,
    message_config: AvmExecutionConfig,
    /// `time_to_produce_block_millis`: the fast period while a delivery is pending (M 3.1).
    block_production: Duration,
    pace: EventPace,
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
    fuel: u128,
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
        bytes[16..32].copy_from_slice(&self.fuel.to_le_bytes());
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
/// native deployment identifies by its approved selection, signed with the module key.
pub(crate) struct WalletDeploy {
    pending_init: std::sync::Mutex<Option<(u32, serde_json::Value)>>,
    pub(crate) owner: tee_market_api::Address,
    wallet_id: [u8; 32],
    destination: [u8; 64],
    body: Vec<u8>,
    message_config: AvmExecutionConfig,
}

impl WalletDeploy {
    /// Select the release's Wallet code inside the K1 package of the configured network.
    pub(crate) fn new(
        inputs: &ChainInputs,
        settings: &Settings,
        code_hash: &[u8; 32],
        descriptor_hash: &[u8; 32],
    ) -> Result<Self, String> {
        let package_ids = inputs.package_ids.as_ref();
        let shared =
            k1::shared_from_init(&settings.gosh, package_ids).ok_or("invalid market packages")?;
        let package = shared.ids.packages.wallet;
        let code = k1::selected_code(&package, code_hash, descriptor_hash);
        Ok(Self {
            pending_init: std::sync::Mutex::default(),
            owner: k1::multisig(&shared),
            wallet_id: inputs.module_id(),
            destination: inputs.wallet_of(&inputs.module_id()),
            body: tee_market_api::wallet_account::multisig_deploy_body(
                &code,
                &shared,
                k1::multisig(&shared),
                &[0; 32],
                false,
            )
            .ok_or("invalid module Wallet owner")?,
            message_config: message_config(settings),
        })
    }

    /// The message made now, with its expiry. Its nonce is 1, the first of the module key to this
    /// address, so the network accepts one such message.
    pub(crate) fn message(&self, core: &Core) -> Result<serde_json::Value, String> {
        let mut pending = self.pending_init.lock().unwrap_or_else(|e| e.into_inner());
        let (_, created_at, expire_at) = ingress_time()?;
        if let Some((expires, bytes)) = pending.as_ref() {
            if created_at < *expires {
                return Ok(bytes.clone());
            }
        }
        let message = ExternalMessage {
            deploy: true,
            method_id: tee_market_api::wallet_account::INIT_MULTISIG,
            fuel: tee_market_api::DEPLOY_FUEL,
            nonce: 1,
            created_at,
            expire_at,
            destination: &self.destination,
            body: &self.body,
        }
        .signed(core, &self.message_config)?;
        let descriptor = serde_json::json!({
            "address": hex::encode(self.destination),
            "operational_key":hex::encode(core.signing_pubkey()),
            "wallet_id":hex::encode(self.wallet_id),
            "owner":hex::encode(self.owner.0),
            "deployment_nonce":hex::encode([0;32]),
            "migrate_boosts":false,
            "message": hex::encode(message.bytes),
            "message_hash": hex::encode(message.hash),
            "expire_at": expire_at,
        });
        *pending = Some((expire_at, descriptor.clone()));
        Ok(descriptor)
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

/// The daughter events read so far, each account's in chain order, with the cursor after
/// its last row (K3, R2, R7, GOSH Sandbox §2).
#[derive(Default)]
struct DaughterView {
    k3: Vec<Event>,
    k3_after: [Option<String>; 2],
    orders: Vec<Event>,
    orders_after: Option<String>,
    leases: BTreeMap<[u8; 64], Vec<Event>>,
    leases_after: BTreeMap<[u8; 64], Option<String>>,
    answers: daughter_chain::Answers,
    /// V12: each daughter order with a refused notification of its accepted answer.
    refused: Vec<(u64, Relay)>,
    /// The refused notifications whose order and answer were read already.
    noticed: Vec<RefusedCall>,
}

/// Events by their `chain_order` and account.
type Placed = BTreeMap<(String, String), Event>;

struct View {
    queries: Vec<(Query, Option<String>)>,
    /// The followed events read so far, also those that came later (3.1).
    rows: Placed,
    /// What `rows` say.
    snapshot: ChainSnapshot,
    /// M 3.1: the last shared loss crossed in a successful snapshot.
    crossed: Option<String>,
    last_read: Option<Instant>,
    daughters: DaughterView,
    prior: Prior,
    /// W6: the delivered miner orders whose wallet waits no longer.
    received: BTreeSet<u64>,
}

/// D3: what was read of the earlier module wallets so far.
#[derive(Default)]
struct Prior {
    /// The events of each wallet in chain order, with the cursor after its last row.
    wallets: BTreeMap<[u8; 64], (Vec<Event>, Option<String>)>,
    /// The answers of the operator that the Nitro verifier contract accepted, with the cursor
    /// after the last row of each name (V12).
    accepted: Vec<DeployAnswer>,
    accepted_after: [Option<String>; 3],
}

impl NetworkDeploymentChain {
    /// What the followed events `rows` say, each decoded in chain order.
    fn decoded<'a>(
        &self,
        rows: impl Iterator<Item = (&'a (String, String), &'a Event)>,
    ) -> Result<ChainSnapshot, String> {
        let mut snapshot = ChainSnapshot::default();
        for (_, event) in rows {
            decode_event(event, &self.inputs, Some(self.wallet), &mut snapshot)
                .map_err(|_| "invalid event")?;
            snapshot.event_count += 1;
        }
        let key = self.module.core.signing_pubkey();
        snapshot.registration_active &= snapshot
            .module_authority
            .is_some_and(|proof| proof.operational_key == key);
        Ok(snapshot)
    }

    #[cfg(test)]
    pub(crate) fn registered_for_send_test(&self) {
        let mut state = self.view.try_lock().unwrap();
        let mut proof = crate::tests::support::installed_module();
        proof.operational_key = self.module.core.signing_pubkey();
        proof.wallet_id = self.inputs.module_id();
        proof.owner = k1::multisig(&self.inputs.shared());
        state.snapshot.module_authority = Some(proof);
        state.snapshot.registration_active = true;
        let mut accepted = self.module.event_view.lock().unwrap();
        accepted.accept_wallet_fixture(&self.inputs, &state.snapshot);
    }

    /// The chain of the module and its own standard wallet (K1, W3).
    pub fn new(
        reader: NetworkChain,
        inputs: ChainInputs,
        module: Arc<Deployment>,
        settings: &Settings,
        relays: &Relays,
    ) -> Result<Self, String> {
        let wallet = inputs.wallet_of(&inputs.module_id());
        let mut node_roots = rustls::RootCertStore::empty();
        for root in &settings.roots {
            node_roots
                .add(root.clone().into())
                .map_err(|_| "invalid node trust root")?;
        }
        let queries: [Query; 8] = [
            (None, Some(ORDER)),
            (Some(inputs.nitro_verifier), None),
            (Some(inputs.code_store), Some("tee.release.added")),
            (Some(inputs.code_store), Some("tee.call.failed")),
            (
                Some(wallet),
                Some(tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT),
            ),
            (Some(wallet), Some("tee.module.active_v2")),
            // G6: with the refusals, the reserves that were too small (`ModuleCall::fuel`).
            (Some(wallet), Some("tee.wallet.sent")),
            (Some(wallet), Some("tee.call.failed")),
        ];
        Ok(Self {
            reader,
            submitted: Mutex::default(),
            inputs,
            module,
            wallet,
            relays: relays.clone(),
            nodes: settings.nodes.clone(),
            node_roots,
            message_config: message_config(settings),
            block_production: Duration::from_millis(settings.block_production_ms),
            pace: EventPace::default(),
            view: Mutex::new(View {
                queries: queries.into_iter().map(|query| (query, None)).collect(),
                rows: Placed::new(),
                snapshot: ChainSnapshot::default(),
                crossed: None,
                last_read: None,
                daughters: DaughterView::default(),
                prior: Prior::default(),
                received: BTreeSet::new(),
            }),
            daughters: Vec::new(),
        })
    }

    /// The packaged releases that may start new daughter attempts.
    pub fn with_daughters(mut self, daughters: Vec<PackagedManifest>) -> Self {
        self.daughters = daughters;
        self
    }

    /// K4: keeps the opening of the code that the Nitro verifier selected last, with a later read if
    /// the network has not given that code yet.
    async fn open_selection(&self, rows: &Placed) {
        let nitro = &self.inputs.nitro_verifier;
        let mut rows = rows.values().rev();
        let selected = rows.find_map(|event| {
            let fields = [("code_hash", "data"), ("selected_code_id", "data")];
            let read = values(event, nitro, CODE_SELECTED, &fields)?;
            let bytes = |at: usize| hex::decode(read[at]).ok()?.try_into().ok();
            let (hash, id): ([u8; 32], _) = (bytes(0)?, bytes(1)?);
            let (package, at) = (package(&hash), event.time);
            Some((hash, Selected { package, id, at }))
        });
        let Some((hash, selected)) = selected else {
            return;
        };
        let known = || {
            let openings = self.module.network_openings.lock();
            openings.unwrap_or_else(|error| error.into_inner())
        };
        if known().contains_key(&hash) {
            return;
        }
        let code = self.reader.running_code(nitro, selected).await;
        if let Some(opening) = code.and_then(|code| policy_opening(&code, &hash)) {
            known().insert(hash, opening);
        }
    }

    /// W1 in the canonical AVM external message format. The module signs the native payload
    /// digest with its attested key. The SDK submission client receives the already signed bytes.
    fn signed_call(&self, arguments: &[u8], previous: u64) -> Result<SignedWalletCall, String> {
        let (now, _, _) = ingress_time()?;
        let now = u64::try_from(now.as_millis()).map_err(|_| "invalid ingress nonce")?;
        let nonce = tee_seller::wallet_nonce(previous, now).map_err(|_| "no next Wallet nonce")?;
        let created_at = u32::try_from(nonce / 1000).map_err(|_| "invalid ingress time")?;
        let expire_at = u32::try_from(nonce / 1000 + INGRESS_LIFETIME_S)
            .map_err(|_| "invalid ingress expiry")?;
        let arguments_len =
            u32::try_from(arguments.len()).map_err(|_| "wallet call is too large")?;
        let fuel = tee_market_api::wallet_send_fuel(arguments);
        let message = ExternalMessage {
            deploy: false,
            method_id: tee_seller::method_id("wallet.send"),
            fuel,
            nonce,
            created_at,
            expire_at,
            destination: &self.wallet,
            body: &[&arguments_len.to_le_bytes(), arguments].concat(),
        }
        .signed(&self.module.core, &self.message_config)?;
        Ok(SignedWalletCall {
            message,
            nonce,
            expire_at,
        })
    }

    /// D3: the executed V2 answers of the stable module Wallet. A Wallet
    /// emits `tee.wallet.sent` with the digest of the body in the execution of each send, so its
    /// events hold every one; `tee.call.failed` holds the refusals and `deploy.answer_v2` of the
    /// Nitro verifier contract the accepted answers. A send that is executed later is in a later
    /// read.
    async fn prior_sends(
        &self,
        prior: &mut Prior,
        snapshot: &ChainSnapshot,
        operator: [u8; 32],
    ) -> Result<Vec<PriorSend>, String> {
        let nitro = &self.inputs.nitro_verifier;
        let to = hex::encode(nitro);
        let to = format!("{}:{}", &to[..64], &to[64..]);
        let mut sends = Vec::new();
        let of_operator = hex::encode(operator);
        // All generations share one event history.
        let wallets: BTreeSet<_> = snapshot
            .prior_module_wallets
            .iter()
            .filter(|(_, of, _)| *of == operator)
            .map(|(wallet, _, _)| wallet)
            .collect();
        for &wallet in &wallets {
            let (events, after) = prior.wallets.entry(*wallet).or_default();
            let read = self.reader.events(Some(wallet), None, after.clone());
            let (read, cursor) = read.await?;
            read_on(events, read);
            *after = cursor;
        }
        // Read after the sends, so an answer that is in none of them is not accepted yet.
        let names = [
            daughter_chain::DEPLOY_RESULT,
            tee_seller::daughter_chain::DAUGHTER_RECHECKED,
            daughter_chain::DELETE_RESULT,
        ];
        for (name, after) in names.into_iter().zip(&mut prior.accepted_after) {
            if wallets.is_empty() {
                break;
            }
            let read = self.reader.events(Some(nitro), Some(name), after.clone());
            let (read, cursor) = read.await?;
            let read: Vec<_> = read
                .iter()
                .filter_map(|event| {
                    let submitted = event
                        .parts
                        .iter()
                        .find(|p| p.event_name == "deploy.answer_v2")?
                        .field("operator", "data")?;
                    let (answer, answer_sig, _) = daughter_chain::accepted_answer(event)?;
                    (submitted == of_operator).then_some(DeployAnswer {
                        nitro_verifier: *nitro,
                        answer,
                        answer_sig,
                        relay: None,
                    })
                })
                .collect();
            // After missing events a read brings the later answers again (3.1).
            prior.accepted.retain(|answer| !read.contains(answer));
            prior.accepted.extend(read);
            *after = cursor;
        }
        for &wallet in &wallets {
            let accepted = prior.accepted.iter();
            let known = accepted.map(|answer| sent_body(answer, None)).collect();
            let events = &prior.wallets[wallet].0;
            let refusals: Vec<_> = events
                .iter()
                .filter_map(|event| {
                    let fields = [("nonce", "u64"), ("status", "u64"), ("to", "address")];
                    let values = values(event, wallet, "tee.call.failed", &fields)?;
                    (values[2] == to).then_some((values[0].parse().ok()?, values[1].parse().ok()?))
                })
                .collect();
            sends.extend(
                events.iter().filter_map(|event| {
                    prior_send(event, wallet, nitro, operator, &refusals, &known)
                }),
            );
        }
        Ok(sends)
    }

    /// D5: the daughter facts of the operator's order contract, each account read after its
    /// cursor; a failed read moves no cursor. `results` are the accepted answers and
    /// `refused_calls` the refused notifications followed so far.
    async fn daughter_facts(
        &self,
        view: &mut DaughterView,
        operator: &[u8; 32],
        now: u64,
        results: &[DeployResult],
        refused_calls: &[RefusedCall],
    ) -> Result<Vec<crate::daughter::Facts>, String> {
        let order_contract = self.inputs.order_contract(operator);
        // A miner-only bundle still owes cleanup if the operator has an R2 daughter.
        // Discover those orders without reading the full history of unrelated miner orders.
        if self.daughters.is_empty()
            && view.orders.is_empty()
            && self
                .reader
                .events(Some(&order_contract), Some(daughter_chain::ORDERED), None)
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
            let store = Some(&self.inputs.code_store);
            let (read, cursor) = self.reader.events(store, Some(name), after.clone()).await?;
            k3.extend(read);
            *after = cursor;
        }
        let (orders, orders_after) = self
            .reader
            .events(Some(&order_contract), None, view.orders_after.clone())
            .await?;
        let mut all_orders = view.orders.clone();
        read_on(&mut all_orders, orders);
        let mut refused = view.refused.clone();
        let mut noticed = view.noticed.clone();
        // The refused calls were read before the orders and the answers, so what each of them
        // refused is in these later reads.
        let new = refused_calls.iter().filter(|call| !noticed.contains(call));
        let new: Vec<_> = new.cloned().collect();
        for (call, relay) in self.refused_notices(operator, &all_orders, &new).await? {
            noticed.push(call);
            refused.push(relay);
        }
        let mut leases = view.leases.clone();
        let mut leases_after = view.leases_after.clone();
        for lease in daughter_chain::open_leases(&order_contract, &all_orders, &leases, now) {
            let after = leases_after.entry(lease).or_default();
            let (read, cursor) = self
                .reader
                .events(Some(&lease), None, after.clone())
                .await?;
            let rows = leases.entry(lease).or_default();
            read_on(rows, read);
            // The buyer order proves only its funding payer. W1 supplies that
            // account's immutable deployment tuple, including after a rotation.
            if let Some(payer) = rows.iter().find_map(tee_seller::sandbox::funding_payer) {
                let authority = tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT;
                if !rows.iter().any(|e| e.event_name == authority) {
                    let (proofs, _) = self
                        .reader
                        .events(Some(&payer), Some(authority), None)
                        .await?;
                    rows.extend(proofs);
                }
            }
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
            .partition(|e| e.event_name == daughter_chain::RELEASE_ADMITTED);
        read_on(&mut all_k3, retirements);
        forget(&mut all_k3, &admissions);
        all_k3.splice(0..0, admissions);
        let mut facts = daughter_chain::facts(
            &Read {
                code_store: &self.inputs.code_store,
                order_contract: &order_contract,
                vector: self.inputs.package_ids.as_ref(),
                k3: &all_k3,
                orders: &all_orders,
                nitro: &nitro,
                leases: &leases,
                refused: &refused,
            },
            &self.daughters,
            now,
        );
        daughter_chain::withhold_unfunded(&mut facts, now, |order| async move {
            self.reader.contract_funds(&order).await.ok().flatten()
        })
        .await;
        // T §22.6: a disposal without a recorded delivery needs the resources of every accepted
        // answer; they are read again only for a new one.
        for facts in &mut facts {
            if facts.delete != Some([0; 32]) || facts.deleted {
                continue;
            }
            let (order, wallet) = (facts.order.order, facts.order.ordering_wallet);
            let known = view.answers.get(&order).map_or(&[][..], Vec::as_slice);
            facts.undelivered = daughter_chain::answers_to(&facts.order, known);
            let read = |result: &DeployResult| {
                let mut answers = facts.undelivered.iter();
                answers.any(|answer| sha256(answer) == result.answer_sha256)
            };
            let mut of_order = results.iter().filter(|result| {
                result.order == order && result.wallet == wallet && result.operator == *operator
            });
            if !of_order.all(read) {
                let nitro = &self.inputs.nitro_verifier;
                let from = facts.ordered_at;
                let answers = self.reader.module_answers(nitro, &wallet, from).await?;
                facts.undelivered = daughter_chain::answers_to(&facts.order, &answers);
                view.answers.insert(order, answers);
            }
        }
        daughter_chain::keep_recovered(&mut view.answers, &facts);
        view.k3 = all_k3;
        view.k3_after = k3_after;
        view.orders = all_orders;
        view.orders_after = orders_after;
        view.leases = leases;
        view.leases_after = leases_after;
        view.refused = refused;
        view.noticed = noticed;
        Ok(facts)
    }

    /// V12: the relay of each `refused` notification whose daughter order in `orders` still lacks its
    /// effect. The `tee.call.sent` with the ticket of the refusal names its order and answer.
    async fn refused_notices(
        &self,
        operator: &[u8; 32],
        orders: &daughter_chain::Events,
        refused: &[RefusedCall],
    ) -> Result<Vec<(RefusedCall, (u64, Relay))>, String> {
        use daughter_chain::{accepted_answer, DELETE_RESULT, DELIVERED, DEPLOY_RESULT, DISPOSED};
        let (nitro, k3) = (self.inputs.nitro_verifier, self.inputs.code_store);
        let order_contract = self.inputs.order_contract(operator);
        let [delivered, disposed] = [DELIVERED, DISPOSED].map(tee_seller::method_id);
        let cases = daughter_chain::cases(&order_contract, orders);
        let of = hex::encode(operator);
        let mut found = Vec::new();
        for call in refused {
            let route = (call.source, call.to, call.method);
            let mut mode = if route == (nitro, k3, delivered) {
                RelayMode::Certify
            } else if route == (k3, order_contract, delivered) {
                RelayMode::Record
            } else if route == (nitro, order_contract, disposed) {
                RelayMode::Dispose
            } else {
                continue;
            };
            let (source, ticket) = (Some(&call.source), call.ticket.to_string());
            let (name, fields) = (Some("tee.call.sent"), [("ticket", &ticket[..])]);
            let sent = self.reader.events_with(source, name, None, None, &fields);
            let sent = sent.await?.0;
            let Some((order, digest)) = sent.first().and_then(|event| {
                let order = event.field("order", "u64")?.parse::<u64>().ok()?;
                Some((order, event.field("answer_sha256", "data")?))
            }) else {
                continue;
            };
            let Some(case) = cases.get(&order) else {
                continue;
            };
            let (from, answer) = (Some(case.ordered_at), [("answer_sha256", digest)]);
            if mode == RelayMode::Certify {
                let name = Some(daughter_chain::DAUGHTER_CERTIFIED);
                let certified = self
                    .reader
                    .events_with(Some(&k3), name, from, None, &answer);
                // K3 sent the notification to R7 exactly when it certified the delivery; a relay
                // of the recording goes to K3 too.
                match certified.await?.0.first() {
                    Some(certified) if call.at <= certified.time => continue,
                    Some(_) => mode = RelayMode::Record,
                    None => {}
                }
            }
            if !case.requires(mode) {
                continue;
            }
            let name = match mode {
                RelayMode::Dispose => DELETE_RESULT,
                _ => DEPLOY_RESULT,
            };
            let read = self
                .reader
                .events_with(Some(&nitro), Some(name), from, None, &answer);
            // K3 is every operator's, and the order numbers of two operators can be equal.
            let of_operator = |event: &&Event| {
                mode == RelayMode::Dispose || event.field("operator", "data") == Some(&of)
            };
            let read = read.await?.0;
            let accepted = read.iter().filter(of_operator).find_map(|event| {
                let part = event
                    .parts
                    .iter()
                    .find(|p| p.event_name == "deploy.answer_v2")?;
                let wallet_id = hex::decode(part.field("module_wallet_id", "data")?)
                    .ok()?
                    .try_into()
                    .ok()?;
                let generation = part.field("generation", "u64")?.parse().ok()?;
                Some((accepted_answer(event)?, wallet_id, generation))
            });
            found.extend(
                accepted.map(|((answer, answer_sig, _), wallet_id, generation)| {
                    let relay = Relay {
                        wallet_id,
                        generation,
                        mode,
                        answer,
                        answer_sig,
                    };
                    (call.clone(), (order, relay))
                }),
            );
        }
        Ok(found)
    }
}

// G6, G8 and D2: allow for the next answer and its required routes.
pub(crate) fn module_funded(
    funds: Option<(u128, tee_seller::sandbox::Rent)>,
    now: u64,
    daughter: bool,
) -> bool {
    use tee_market_api::{
        deploy_answer_fuel, rates::MAX_MESSAGE_BODY, ACCOUNT_MINIMUM, FUEL,
        VERIFIER_DELIVERY_CHAIN_FUNDING, VERIFIER_DEPLOY_RESULT_ROUTE, WALLET_CALL_COST,
    };
    let Some((balance, rent)) = funds else {
        return false;
    };
    let call = WALLET_CALL_COST - FUEL + deploy_answer_fuel(MAX_MESSAGE_BODY);
    let mut value = tee_seller::VERIFIER_CALL_FEE + VERIFIER_DEPLOY_RESULT_ROUTE;
    if daughter {
        value += VERIFIER_DELIVERY_CHAIN_FUNDING + tee_market_api::MODULE_TERMINAL_ROUTE;
    }
    rent.owed(now)
        .and_then(|due| balance.checked_sub(due))
        .is_some_and(|free| free >= ACCOUNT_MINIMUM + call + value)
}

#[test]
fn the_next_delivery_needs_its_answer_and_the_wallet_floor_after_rent() {
    let mut rent = tee_seller::sandbox::Rent {
        last_paid: 1,
        ..Default::default()
    };
    let balance = tee_market_api::ACCOUNT_MINIMUM + tee_market_api::WALLET_CALL_COST
        - tee_market_api::FUEL
        + tee_market_api::deploy_answer_fuel(65_536)
        + tee_seller::VERIFIER_CALL_FEE
        + tee_market_api::VERIFIER_DEPLOY_RESULT_ROUTE
        + tee_market_api::VERIFIER_DELIVERY_CHAIN_FUNDING
        + tee_market_api::MODULE_TERMINAL_ROUTE;
    assert!(!module_funded(None, 1, true));
    assert!(module_funded(Some((balance, rent)), 1, true));
    rent.due = 1;
    assert!(!module_funded(Some((balance, rent)), 1, true));
    assert!(module_funded(Some((balance + 1, rent)), 1, true));
}

#[async_trait]
impl DeploymentChain for NetworkDeploymentChain {
    /// One read of the view: the newest block, then each query after its last row or from before
    /// its missing events, whose rows join the earlier ones in their place; a failed read moves no
    /// cursor (3.1, D1). While events are missing, all new orders wait.
    async fn snapshot(&self) -> Result<ChainSnapshot, String> {
        let mut view = self.view.lock().await;
        let view = &mut *view;
        // D1: a failed read follows the failure backoff, even after an idle view.
        let started = Instant::now();
        view.last_read = None;
        self.reader.take_missing();
        self.reader.take_lost_end();
        let (block_height, block_time) = self.reader.newest_block().await?;
        loop {
            let operator = view.snapshot.operator;
            for ((account, name), after) in &mut view.queries {
                if *name == Some(ORDER) {
                    let Some(operator) = operator else {
                        continue;
                    };
                    *account = Some(self.inputs.order_contract(&operator));
                }
                let (read, cursor) = self
                    .reader
                    .placed_events(account.as_ref(), *name, after.clone())
                    .await?;
                let placed =
                    |(place, event): (String, Event)| ((place, event.src_account.clone()), event);
                view.rows.extend(read.into_iter().map(placed));
                *after = cursor;
            }
            if view.snapshot.event_count != view.rows.len() {
                view.snapshot = self.decoded(view.rows.iter())?;
            }
            // The read that finds the operator goes on with its orders, before their results.
            if operator.is_some() || view.snapshot.operator.is_none() {
                break;
            }
        }
        let mut snapshot = view.snapshot.clone();
        self.open_selection(&view.rows).await;
        if let Some(owner) = self.module.core.owner_account() {
            if snapshot.operator != Some(owner) {
                snapshot.registration_active = false;
                snapshot.operator = None;
            }
        }
        snapshot.block_height = block_height;
        snapshot.block_time = block_time;
        if let Some(operator) = snapshot.operator {
            // D1, D3: the answers and the wallets of other operators concern no order of this one.
            snapshot.results.retain(|r| r.operator == operator);
            snapshot
                .prior_module_wallets
                .retain(|(_, of, _)| *of == operator);
            let (results, refused) = (&snapshot.results, &snapshot.refused_calls);
            let daughters = &mut view.daughters;
            let facts = self.daughter_facts(daughters, &operator, block_time, results, refused);
            snapshot.daughters = facts.await?;
            snapshot.daughter_manifest_mismatch = daughter_chain::manifest_mismatch(
                &self.inputs.code_store,
                &view.daughters.k3,
                &self.daughters,
            );
            let order_contract = self.inputs.order_contract(&operator);
            #[cfg(feature = "test-certificates")]
            {
                snapshot.undisposed =
                    daughter_chain::undisposed(&order_contract, &view.daughters.orders);
            }
            snapshot.daughter_orders = view
                .daughters
                .orders
                .iter()
                .filter_map(|event| {
                    tee_seller::daughter_chain::daughter_order_identity(event, &order_contract)
                        .map(|(order, _)| order)
                })
                .collect();
            // W6, D3: read after the results.
            snapshot.unreceived = unreceived(
                &snapshot,
                operator,
                &order_contract,
                &mut view.received,
                |wallet| async move { self.reader.account_data(&wallet).await.ok().flatten() },
                |wallet| async move { self.reader.contract_funds(&wallet).await.ok().flatten() },
            )
            .await;
            // D3: only while an order of the operator has no success.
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
                let funds = self
                    .reader
                    .contract_funds(&self.wallet)
                    .await
                    .ok()
                    .flatten();
                snapshot.module_shortfall = !module_funded(funds, block_time, true);
                snapshot.miner_shortfall = !module_funded(funds, block_time, false);
            }
            // V12: a relay of an earlier wallet is among those sends too.
            let relay = snapshot.daughters.iter().any(|facts| facts.relay.is_some());
            if open || relay {
                let sends = self.prior_sends(&mut view.prior, &snapshot, operator);
                snapshot.prior_sends = Some(sends.await?);
            }
        }
        let lost = self.reader.take_lost_end();
        if self.reader.take_missing().is_some() || lost > view.crossed {
            // An unanswered peer could still have these rows. A common
            // gap closes only the first snapshot that crosses it.
            if let Some(end) = lost.as_ref().filter(|_| lost > view.crossed) {
                eprintln!("All Block Managers lack events before {end}. Check the earlier orders against the operator wallet and order accounts before delivery.");
            }
            snapshot.prior_sends = None;
            snapshot.held = snapshot.orders.iter().map(|order| order.order).collect();
        } else if snapshot.operator.is_some() {
            if let Some(end) = &lost {
                // An earlier module could have delivered these already.
                let before = self.decoded(view.rows.range(..(end.clone(), String::new())))?;
                snapshot.held = before.orders.iter().map(|order| order.order).collect();
            }
            // Each refused notification that named no relay in a whole read names none later.
            view.daughters.noticed.clone_from(&snapshot.refused_calls);
        }
        if lost > view.crossed {
            view.crossed = lost;
        }
        view.last_read = Some(started);
        Ok(snapshot)
    }

    fn waiting_for_effect(&self, waiting: bool) {
        self.pace.waiting(waiting);
    }

    async fn next_event(&self) -> Result<(), String> {
        let last = self.view.lock().await.last_read;
        if let Some(last) = last {
            self.pace.wait(last, self.block_production).await;
        }
        Ok(())
    }

    async fn wallet_refused(&self, call: &ModuleCall) -> Result<bool, String> {
        let fuel = call.fuel();
        let arguments = call.wallet_arguments(&self.inputs.nitro_verifier, fuel);
        self.reader.wallet_refused(&self.wallet, &arguments).await
    }

    async fn never_ran(&self, nonce: u64) -> Result<bool, String> {
        let to = &self.inputs.nitro_verifier;
        self.reader.never_ran(&self.wallet, nonce, to).await
    }

    async fn wallet_key(&self, wallet: &[u8; 64], order: u64) -> Result<Option<[u8; 32]>, String> {
        // R2 publishes the payer address. Resolve its finalized authority at this order's
        // position, including on recovery. A later owner call must not change the recipient.
        let operator = self
            .module
            .core
            .owner_account()
            .ok_or("waiting for operator binding")?;
        let source = self.inputs.order_contract(&operator);
        let view = self.view.lock().await;
        let placed = view
            .rows
            .iter()
            .find_map(|((position, _), event)| {
                (event.event_name == "deploy.order"
                    && event.kind == "EXTERNAL"
                    && event.src_dapp_id == hex::encode(&source[..32])
                    && event.src_account == hex::encode(&source[32..])
                    && event.field("order", "u64")?.parse::<u64>().ok()? == order
                    && event.field("wallet", "data")? == hex::encode(wallet))
                .then_some(position.clone())
            })
            .ok_or("waiting for the finalized ordering Wallet")?;
        drop(view);
        self.reader.take_missing();
        self.reader.take_lost_end();
        let authority = Some(tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT);
        let (updates, _) = self
            .reader
            .placed_events(Some(wallet), authority, None)
            .await?;
        if self.reader.take_missing().is_some() || self.reader.take_lost_end().is_some() {
            return Err("Wallet operational key events are missing".into());
        }
        Ok(self.inputs.order_key(wallet, &placed, &updates))
    }

    /// D2 sends the same native W1 bytes through the SDK on every producer redirect.
    /// D3 reconciles the answer against the chain view.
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
        self.submit(&answer.call(), answer.relay.is_some()).await
    }
    async fn register(&self, call: &ModuleCall) -> Result<Option<u64>, SendFailure> {
        self.submit(call, true).await
    }
}

impl NetworkDeploymentChain {
    /// The one way of a call from the module's Wallet to the Nitro verifier contract. `unregistered`:
    /// it needs the current key but no active registration.
    async fn submit(
        &self,
        call: &ModuleCall,
        unregistered: bool,
    ) -> Result<Option<u64>, SendFailure> {
        // W1, G6, D3. Keep the pending call and its signature. An unfunded
        // external message can consume its reserve without producing a send.
        let target = &self.inputs.nitro_verifier;
        let fuel = call.fuel();
        let arguments = call.wallet_arguments(target, fuel);
        if self
            .reader
            .wallet_refused(&self.wallet, &arguments)
            .await
            .map_err(SendFailure::NotExecuted)?
        {
            let reason = tee_seller::network::WALLET_REFUSED;
            return Err(SendFailure::NotExecuted(reason.into()));
        }
        let needed = tee_market_api::wallet_call_cost(call.value, fuel, &arguments);
        let missing = self
            .reader
            .send_shortfall(&self.wallet, needed, true)
            .await
            .map_err(SendFailure::NotExecuted)?
            .map_or(0, |(required, balance)| required - balance);
        {
            let mut worker = self
                .module
                .order_worker
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let deficit = (missing != 0).then_some(missing);
            if worker.missing_shell_units != deficit {
                worker.missing_shell_units = deficit;
                if let Some(amount) = deficit {
                    println!("tee-deploy: module wallet missing {amount} SHELL base units");
                }
            }
        }
        if missing != 0 {
            return Err(SendFailure::NotExecuted(
                "module wallet needs funding".into(),
            ));
        }
        let proof = {
            let view = self.view.lock().await;
            view.snapshot.module_authority.filter(|p| {
                p.operational_key == self.module.core.signing_pubkey()
                    && (view.snapshot.registration_active || unregistered)
                    && self.module.core.owner_account().is_none_or(|owner| {
                        match view.snapshot.operator {
                            Some(operator) => operator == owner,
                            // The registration itself names the first operator.
                            None => unregistered,
                        }
                    })
            })
        };
        if !proof.is_some_and(|p| self.module.authorized_generation() == Some(p.generation)) {
            return Err(SendFailure::NotExecuted(
                "module Wallet operational key or registration changed".into(),
            ));
        }
        let (outcome, nonce, reached) = {
            let mut last = self.submitted.lock().await;
            let SignedWalletCall {
                message: SignedMessage { bytes, hash },
                nonce,
                expire_at,
            } = self
                .signed_call(&arguments, *last)
                .map_err(SendFailure::NotExecuted)?;
            let nodes = self.nodes.clone();
            let roots = self.node_roots.clone();
            let relays = self.relays.clone();
            let runtime = tokio::runtime::Handle::current();
            self.pace.waiting(true);
            let reached = Arc::new(AtomicBool::new(false));
            let sending = reached.clone();
            let included = self.reader.watch_submission(hash);
            let sends = self.reader.sends();
            sends.opened(hash, (self.wallet, nonce), &arguments);
            let (done, outcome) = tokio::sync::oneshot::channel();
            std::thread::spawn(move || {
                let mut done = Some(done);
                let result = tee_seller::network::submit_observed(
                    &nodes,
                    tee_seller::network::SignedSubmission {
                        message: &bytes,
                        hash,
                        expire_at,
                    },
                    Some(sending),
                    |origin, deadline, attempted| {
                        relays
                            .node_connection(&runtime, &with_port(origin), &roots, deadline)
                            .map(|mut connection| {
                                connection.reached = attempted;
                                Box::new(connection) as Box<dyn Connection>
                            })
                    },
                    |reply| {
                        if let Some(tx) = done.take() {
                            let _ = tx.send(Ok(reply));
                        }
                    },
                    included,
                    None,
                );
                if let Ok(reply) = &result {
                    sends.answered(&hash, reply);
                }
                if let Some(tx) = done {
                    let _ = tx.send(result);
                }
            });
            *last = nonce;
            (outcome, nonce, reached)
        };
        let outcome = outcome.await;
        match outcome {
            Ok(Ok(reply)) => submission_outcome(&reply, nonce),
            // No node was reached, so nothing was submitted (D3).
            _ if !reached.load(Ordering::Relaxed) => {
                Err(SendFailure::NotExecuted("no connection to a node".into()))
            }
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
