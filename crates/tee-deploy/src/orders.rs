//! Chain-event deployment coordination (market D1-D4).

use crate::{
    answer::{self, Answer, AnswerBody, DeleteFailure, Resource, Step},
    certificate,
    daughter::{self, Facts, Gate},
    Deployment, Error,
};
use async_trait::async_trait;
use axum::http::StatusCode;
use futures_util::{stream::FuturesUnordered, FutureExt, StreamExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, panic::AssertUnwindSafe, sync::Arc, time::Duration};
use tee_miner_provider_api::{
    ConsoleResources, DeployProgress, DeployStep, OrderLabel, PluginError, ProviderOperationResult,
    Session,
};
use tokio::time::Instant;

pub const DEPLOY_RETRY: Duration = Duration::from_secs(600);
/// Owner decision of 2026-12-21 (technical section 22.6): a daughter's provider operation
/// that has no terminal response within one hour ends with its server released and an error
/// on that order. Ordinary retries and inspections do not reset it.
pub const PROVIDER_RESPONSE: Duration =
    Duration::from_secs(tee_seller::sandbox::PROVIDER_RESPONSE_S);
/// M D3: the module's W1 ingress lifetime, the seller's existing 300 s (`EXTERNAL_EXPIRE_S`).
pub const INGRESS_LIFETIME_S: u64 = 300;
/// M §3.2 `not_active`: the only refusal status after which D4 sends the same answer again.
pub const NOT_ACTIVE: u64 = 1003;
/// Market section 6: the machines of one attempt that may land on a
/// host the policy does not admit before the attempt fails (technical section
/// 22.2, wrong host). The value is the owner's.
pub const WRONG_HOST_LIMIT: u32 = 3;
/// Test builds: minimum time between attempts on a pinned machine or, on a network,
/// per provider, from the start of the attempt or, once it delivered a miner, from that
/// delivery (owner decision of 2026-12-23). On a network the next order then also takes a
/// pinned machine from an earlier order, a delivered rental included, whatever its state and
/// paid end (owner decision of 2026-12-21). The buyer's committed paid end still controls the
/// D5 cleanup.
#[cfg(feature = "test-certificates")]
pub const MACHINE_INTERVAL: Duration = Duration::from_secs(30 * 60);

#[derive(Default, serde::Serialize)]
pub(crate) struct WorkerStatus {
    snapshot_error: Option<&'static str>,
    wait_error: Option<&'static str>,
}

#[cfg(any(test, feature = "test-stand"))]
use crate::local_stand::safe_chain_error;

/// Release builds have no local stand (technical section 8.1): every chain
/// error keeps its fallback name.
#[cfg(not(any(test, feature = "test-stand")))]
fn safe_chain_error(_error: &str, fallback: &'static str) -> &'static str {
    fallback
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployOrder {
    /// The authenticated event envelope's emitter.
    pub order_contract: [u8; 64],
    pub order: u64,
    pub wallet: [u8; 64],
    /// The event's `name` (console plugin id), not its numeric `provider` field.
    pub provider: String,
    pub release_id: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployAnswer {
    /// The authenticated result emitter, or the target for an outgoing answer.
    pub nitro_verifier: [u8; 64],
    /// The signed answer (T §22.6); it alone names the order, the wallet and the module key.
    pub answer: Vec<u8>,
    pub answer_sig: [u8; 64],
    /// The V12 `relay` mode of a historical relay with the current `module_pubkey`; absent
    /// for a new answer.
    pub relay: Option<(&'static str, [u8; 32])>,
}

impl DeployAnswer {
    /// The JSON object of `deploy_answer` (M V12): the signed answer and its signature; a
    /// historical relay adds the current `module_pubkey` and its `relay` mode.
    pub fn fields(&self) -> String {
        let mut fields = json!({"answer": hex::encode(&self.answer), "answer_sig": hex::encode(self.answer_sig)});
        if let Some((relay, module_pubkey)) = self.relay {
            fields["module_pubkey"] = hex::encode(module_pubkey).into();
            fields["relay"] = relay.into();
        }
        fields.to_string()
    }

    /// The body of `deploy_answer` (M V12): 72 bytes of room for the registration that the module's
    /// wallet writes (W4), then the fields as one ABI `bytes` value.
    pub fn body(&self) -> Vec<u8> {
        let fields = self.fields();
        let mut body = vec![0; 72];
        body.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        body.extend_from_slice(fields.as_bytes());
        body
    }

    /// D2 and W1: arguments encoded for the module wallet's `wallet.send`. The SDK
    /// supplies the outer ABI length. The internal call carries the fixed verifier
    /// tariff and its native execution funding.
    pub fn wallet_arguments(&self, fuel: u64) -> Vec<u8> {
        wallet_send_arguments(
            &self.nitro_verifier,
            "tee.deploy_answer",
            tee_seller::VERIFIER_CALL_FEE,
            fuel,
            &self.body(),
        )
    }
}

/// W1 wallet arguments as encoded by the AVM SDK.
pub(crate) fn wallet_send_arguments(
    to: &[u8; 64],
    method: &str,
    value: u128,
    fuel: u64,
    body: &[u8],
) -> Vec<u8> {
    const SHELL: u32 = 2;
    let mut args = to.to_vec();
    args.extend(tee_seller::method_id(method).to_le_bytes());
    args.extend(u32::from(value > 0).to_le_bytes());
    if value > 0 {
        args.extend(SHELL.to_le_bytes());
        args.extend(value.to_le_bytes());
    }
    args.extend(u128::from(fuel).to_le_bytes());
    args.extend((body.len() as u32).to_le_bytes());
    args.extend_from_slice(body);
    args
}

/// Compact, verifier-authenticated event summary. The signed TDA1 payload
/// remains in the wallet message; resource references match labelled IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployResult {
    pub nitro_verifier: [u8; 64],
    pub order: u64,
    pub wallet: [u8; 64],
    /// The account id of the module operator whose module answered.
    pub operator: [u8; 32],
    pub attempt: u32,
    pub kind: u64,
    pub step: Step,
    pub code: String,
    pub machine_id_sha256: [u8; 32],
    pub image_id_sha256: [u8; 32],
    pub answer_sha256: [u8; 32],
    /// Proposed M V10 `failed_ids`: `answer::failed_id` of each deletion failure.
    pub failed_ids: Vec<[u8; 4]>,
}

impl DeployResult {
    pub fn from_answer(envelope: &DeployAnswer, operator: [u8; 32]) -> Result<Self, String> {
        // V12 summarises a TDA1 answer and a mode 0 TDA2 alike (technical section 22.6).
        let answer = if envelope.answer.starts_with(b"TDA2") {
            answer::decode_daughter(&envelope.answer)?.0
        } else {
            answer::decode(&envelope.answer)?
        };
        let (kind, step, code, machine, image) = match &answer.body {
            AnswerBody::Success {
                machine_id,
                image_id,
                ..
            } => (0, Step::Certify, String::new(), machine_id, image_id),
            AnswerBody::Failure {
                step,
                code,
                machine_id,
                image_id,
            } => (1, *step, code.clone(), machine_id, image_id),
        };
        Ok(Self {
            nitro_verifier: envelope.nitro_verifier,
            order: answer.order,
            wallet: answer.wallet,
            operator,
            attempt: answer.attempt,
            kind,
            step,
            code,
            machine_id_sha256: Sha256::digest(machine.as_bytes()).into(),
            image_id_sha256: Sha256::digest(image.as_bytes()).into(),
            answer_sha256: Sha256::digest(&envelope.answer).into(),
            failed_ids: answer
                .delete_failures
                .iter()
                .map(answer::failed_id)
                .collect(),
        })
    }

    fn names_failure(&self, entry: &DeleteFailure) -> bool {
        self.failed_ids.contains(&answer::failed_id(entry))
    }

    fn matches_resource(&self, resource: Resource, id: &str) -> bool {
        let digest: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        !id.is_empty()
            && digest
                == match resource {
                    Resource::Machine => self.machine_id_sha256,
                    Resource::Image => self.image_id_sha256,
                }
    }

    pub(crate) fn valid(&self) -> bool {
        self.attempt > 0
            && self.failed_ids.len() <= 16
            && match self.kind {
                0 => {
                    self.step == Step::Certify
                        && self.code.is_empty()
                        && self.machine_id_sha256 != Sha256::digest([]).as_slice()
                        && self.image_id_sha256 != Sha256::digest([]).as_slice()
                }
                1 => {
                    !self.code.is_empty()
                        && self.code.len() <= 32
                        && self.code.is_ascii()
                        && !self.code.contains('\0')
                }
                _ => false,
            }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ChainSnapshot {
    /// The `deploy.order` events of every emitter.
    pub orders: Vec<DeployOrder>,
    pub results: Vec<DeployResult>,
    /// The current module key and release have an active registration.
    pub registration_active: bool,
    /// The operator of the module wallet's own `tee.module.active` (W3).
    pub operator: Option<[u8; 32]>,
    /// The newest block that this read brought (P10).
    pub block_height: u64,
    /// The time of that block, the chain time of this read (D1).
    pub block_time: u64,
    /// The events of this complete read; a later complete read holds no fewer.
    pub event_count: usize,
    /// The original W1 ingress nonce and the status of each module wallet's
    /// `tee.call.failed{to, nonce, status}` with `to` = the Nitro verifier contract (G11): each
    /// proves the refusal of exactly the answer sent with that nonce (D3).
    pub answer_refusals: Vec<(u64, u64)>,
    /// The wallet and the operator of each earlier module wallet's `tee.module.active` (W3, V8),
    /// emitted by the canonical wallet of its `module_pubkey`, other than the module's own wallet.
    pub prior_module_wallets: Vec<([u8; 64], [u8; 32])>,
    /// The executed `deploy_answer` sends of those wallets, read from their proved original W1
    /// inputs (`prior_send`); `None` when that complete history cannot be established (D3).
    pub prior_sends: Option<Vec<PriorSend>>,
    /// `challenge_s` of the Nitro verifier contract's latest valid
    /// `tee.verifier.times` (D1, V11).
    pub challenge_s: Option<u32>,
    /// The module release of the latest `tee.release.added` (K3).
    pub module_release: Option<[u8; 32]>,
    /// The `effective_at` of each critical `nitro` change that the Nitro
    /// verifier contract's `tee.policy` events announce (D1, K4).
    pub critical_nitro: Vec<u64>,
    /// The proved facts of each daughter order of the operator's order contract (D5).
    pub daughters: Vec<Facts>,
    /// K3 admitted a packaged daughter release with another manifest: its orders have no facts
    /// and stay pending.
    pub daughter_manifest_mismatch: bool,
    /// Test builds: every daughter order of any release whose deletion R7 has not completed, and
    /// whether its recorded delivery is released after CLOSED (`daughter_chain::undisposed`).
    #[cfg(feature = "test-certificates")]
    pub undisposed: BTreeMap<u64, bool>,
    /// The `code_hash` of the Nitro verifier contract's latest successful
    /// native code selection, `tee.code.selected` (K4).
    pub nitro_selection: Option<[u8; 32]>,
    /// Every R2 order number from the proved order contract, including those whose signed
    /// opening cannot yet be verified. Such orders cannot fall through to miner console work.
    pub daughter_orders: std::collections::BTreeSet<u64>,
}

/// A successful recheck answer the order worker sends once (D2): a TDA1 with order 0, or a
/// mode 1 TDA2 with the original order (technical section 22.6).
pub(crate) struct Recheck {
    wallet: [u8; 64],
    order: u64,
    body: AnswerBody,
    daughter: Option<answer::Daughter>,
}

/// One executed `deploy_answer` send of an earlier module wallet (M D3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriorSend {
    /// The operator of the wallet's `tee.module.active`.
    pub operator: [u8; 32],
    pub order: u64,
    pub wallet: [u8; 64],
    pub answer_sha256: [u8; 32],
    /// The status of the same wallet's `tee.call.failed{to, nonce, status}` with this send's nonce.
    pub refusal: Option<u64>,
}

/// The `deploy_answer` send of a proved `tee.wallet.sent` of `wallet` and its executed inbound
/// message, which `tee_event_proof::prove_event_message` returns (M D3, W1): `None` for another
/// event, sender, target or method. `refusal` is the status of the wallet's
/// `tee.call.failed{to, nonce, status}` with the event's nonce, if any.
pub fn prior_send(
    event: &tee_event_proof::Event,
    inbound: &tee_event_proof::Inbound,
    wallet: &[u8; 64],
    nitro_verifier: &[u8; 64],
    operator: [u8; 32],
    refusals: &[(u64, u64)],
) -> Option<PriorSend> {
    let (dapp, account) = (&wallet[..32], &wallet[32..]);
    if event.event_name != "tee.wallet.sent"
        || event.src_dapp_id != hex::encode(dapp)
        || event.src_account != hex::encode(account)
        || inbound.source.is_some()
        || inbound.destination != (dapp.try_into().ok()?, account.try_into().ok()?)
    {
        return None;
    }
    let field = |name: &str| {
        event
            .fields
            .iter()
            .find(|field| field.name == name)?
            .value
            .as_deref()
    };
    let nonce: u64 = field("nonce")?.parse().ok()?;
    // W1 `send` arguments, one ABI `bytes` value: to, method, value, fuel, body.
    let args = tee_market_api::codec::body_bytes(&inbound.body).ok()?;
    let (to, rest) = args.split_at_checked(64)?;
    let (method, rest) = rest.split_at_checked(8)?;
    // `value`: a u32 count of 20-byte amounts (currency u32, amount u128).
    let (count, rest) = rest.split_at_checked(4)?;
    let amounts = (u32::from_le_bytes(count.try_into().ok()?) as usize).checked_mul(20)?;
    let rest = rest.get(amounts..)?;
    let (_fuel, rest) = rest.split_at_checked(16)?;
    let (length, body) = rest.split_at_checked(4)?;
    if to != nitro_verifier
        || method != &blake3::hash(b"tee.deploy_answer").as_bytes()[..8]
        || body.len() != u32::from_le_bytes(length.try_into().ok()?) as usize
    {
        return None;
    }
    // V12: 72 bytes of the W4 stamp, then {answer, answer_sig} as one ABI `bytes` value.
    let (length, fields) = body.get(72..)?.split_at_checked(4)?;
    if fields.len() != u32::from_le_bytes(length.try_into().ok()?) as usize {
        return None;
    }
    let fields: Value = serde_json::from_slice(fields).ok()?;
    let answer = hex::decode(fields["answer"].as_str()?).ok()?;
    // A TDA1 or a daughter's delivery; a mode 1 TDA2 only rechecks a recorded one (T §22.6).
    let decoded = if answer.starts_with(b"TDA2") {
        let (decoded, daughter) = answer::decode_daughter(&answer).ok()?;
        (daughter.mode == 0).then_some(decoded)?
    } else {
        answer::decode(&answer).ok()?
    };
    Some(PriorSend {
        operator,
        order: decoded.order,
        wallet: decoded.wallet,
        answer_sha256: Sha256::digest(&answer).into(),
        refusal: refusals
            .iter()
            .find(|(refused, _)| *refused == nonce)
            .map(|(_, status)| *status),
    })
}

/// The exit on a `tee.release.added` that names another module release (D1).
pub(crate) const MODULE_RELEASE_ADDED: &str = "a new deployment module image has been admitted";

/// The exit on a passed critical `nitro` change with an `effective_at` later
/// than the module's start (D1).
pub(crate) const CRITICAL_NITRO_CHANGE: &str = "a critical nitro change has passed since the start";

/// The accepted event view, which `POST /v1/attest` checks (D1).
#[derive(Default)]
pub(crate) struct EventView {
    snapshot: Option<Arc<ChainSnapshot>>,
    inputs: Option<ChainInputs>,
    /// The newest block of all reads and when the read that brought it arrived (P10).
    newest_block: Option<(u64, Instant)>,
    /// The module's start: the newest block time of the first event view it
    /// accepted (D1).
    start: Option<u64>,
}

impl EventView {
    /// Whether the view is at most the current `challenge_s` behind (D1).
    pub(crate) fn is_fresh(&self) -> bool {
        let limit = self.snapshot.as_ref().and_then(|view| view.challenge_s);
        match (self.newest_block, limit) {
            (Some((_, arrived)), Some(limit)) => {
                arrived.elapsed() <= Duration::from_secs(limit.into())
            }
            _ => false,
        }
    }
}

/// Trusted, image-owned K1 inputs. Runtime requests cannot supply them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainInputs {
    pub nitro_verifier: [u8; 64],
    /// The contract with the deployer and miner code (K3).
    pub code_store: [u8; 64],
    /// The package ids, the init data of the order contracts.
    pub package_ids: PackageIds,
}

pub use tee_seller::k1::PackageIds;

impl ChainInputs {
    /// The K1 address of a module operator's order contract.
    pub fn order_contract(&self, operator: &[u8; 32]) -> [u8; 64] {
        // The fourth package id is that of `miner_order`.
        let package_ids = self.package_ids.as_ref();
        let package = &package_ids[96..128];
        let salt = b"miner.order";
        let account = blake3::hash(
            &[
                b"AVM_ACCOUNT_ID\0\0".as_slice(),
                package,
                operator,
                &(salt.len() as u16).to_le_bytes(),
                salt,
                blake3::hash(package_ids).as_bytes(),
            ]
            .concat(),
        );
        let mut address = self.code_store;
        address[32..].copy_from_slice(account.as_bytes());
        address
    }

    /// The canonical wallet of a key (K1 `wallet`): its own DApp, owner the GOSH DApp, salt the
    /// key, init the package ids.
    pub fn wallet_of(&self, key: &[u8; 32]) -> [u8; 64] {
        let package_ids = self.package_ids.as_ref();
        let account = blake3::hash(
            &[
                b"AVM_ACCOUNT_ID\0\0".as_slice(),
                &package_ids[288..320],
                &self.code_store[..32],
                &32u16.to_le_bytes(),
                key,
                blake3::hash(package_ids).as_bytes(),
            ]
            .concat(),
        );
        [*account.as_bytes(); 2]
            .concat()
            .try_into()
            .expect("64 bytes")
    }
}

/// Trusted construction-time chain capability. `snapshot` reads the followed
/// event view; `next_event` waits for the next read. The network adapter
/// (`network::NetworkDeploymentChain`) reads proved events from the Block Manager
/// that the release names (D1); the local SDK stand adapter of test builds uses
/// its state file and development identity.
#[async_trait]
pub trait DeploymentChain: Send + Sync {
    async fn snapshot(&self) -> Result<ChainSnapshot, String>;
    async fn next_event(&self) -> Result<(), String>;
    /// `Ok` holds the original W1 ingress nonce of the consumed input when known (G11).
    /// D3 still reads the committed wallet and verifier results. A transport observation
    /// keeps the original nonce when known so a proved refusal can identify the exact W1.
    async fn send(
        &self,
        target: [u8; 64],
        answer: DeployAnswer,
    ) -> Result<Option<u64>, SendFailure>;
}

/// A send without an executed answer (D3). `NotExecuted` is a definitive native rejection
/// or no submission at all; `Unknown` is a transport observation, never a native result, so
/// the answer stays pending until a native result or refusal names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendFailure {
    NotExecuted(String),
    Unknown(String, Option<u64>),
}

impl From<SendFailure> for String {
    fn from(failure: SendFailure) -> String {
        match failure {
            SendFailure::NotExecuted(error) | SendFailure::Unknown(error, _) => error,
        }
    }
}

/// D3: only a proved non-execution lets the same answer go again.
fn not_executed(sent: &Result<Option<u64>, SendFailure>) -> bool {
    matches!(sent, Err(SendFailure::NotExecuted(_)))
}

fn ingress_nonce(sent: &Result<Option<u64>, SendFailure>) -> Option<u64> {
    match sent {
        Ok(nonce) | Err(SendFailure::Unknown(_, nonce)) => *nonce,
        Err(SendFailure::NotExecuted(_)) => None,
    }
}

#[derive(Default)]
pub(crate) struct OrderState {
    snapshot_seen: bool,
    orders: BTreeMap<([u8; 64], u64), Order>,
    registration_active: bool,
    /// Test builds: when this process began to serve the orders.
    #[cfg(feature = "test-certificates")]
    serving: Option<Instant>,
    /// Test builds: when the last pass over the orders began.
    #[cfg(feature = "test-certificates")]
    pass: Option<Instant>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ConsoleQueue {
    Provider(String),
    Pinned(String),
}

impl OrderState {
    fn deadline(&self) -> Option<Instant> {
        self.orders
            .values()
            .flat_map(|order| {
                [
                    order.next_attempt,
                    order.next_cleanup,
                    order.waits.and_then(|wait| match wait {
                        #[cfg(feature = "test-certificates")]
                        MachineWait::Until(at) => Some(at),
                        #[cfg(feature = "test-certificates")]
                        MachineWait::Chain => None,
                    }),
                    order.ends,
                ]
            })
            .flatten()
            .min()
    }
}

/// The session for console work on an order's resources: a daughter uses the verified
/// active session (canon change C6.1, daughter console scope); a miner order keeps that of
/// its earlier attempt.
fn order_session(order: &Order, active: Arc<Session>) -> Arc<Session> {
    match order.daughter {
        Some(_) => active,
        None => order.previous_session.clone().unwrap_or(active),
    }
}

/// Market D4: `DEPLOY_RETRY` is only provider pacing. An order that an early return leaves
/// waiting moves each due provider deadline to now + `DEPLOY_RETRY`; a sent answer is never
/// paced by time (D3).
fn defer_due(order: &mut Order) {
    let now = Instant::now();
    for deadline in [&mut order.next_attempt, &mut order.next_cleanup]
        .into_iter()
        .flatten()
    {
        if *deadline <= now {
            *deadline = now + DEPLOY_RETRY;
        }
    }
}

/// Test builds: the existing machine that the default plan of `provider` pins. A release build
/// pins none.
fn pinned_machine(provider: &crate::Provider) -> Option<String> {
    if cfg!(not(feature = "test-certificates")) {
        return None;
    }
    let id = provider.profile.params.get("plan")?.get("server_id")?;
    id.as_u64().map(|id| id.to_string())
}

/// Deletes one resource of an attempt or an order. Test builds: the pinned existing machine is
/// never deleted, and nothing of it stays due.
async fn delete_resource(
    provider: &crate::Provider,
    session: &Session,
    resource: Resource,
    id: &str,
) -> Result<(), PluginError> {
    let (plugin, net) = (&provider.plugin, &provider.net);
    match resource {
        Resource::Machine if pinned_machine(provider).as_deref() == Some(id) => Ok(()),
        Resource::Machine => plugin.delete_machine(net, session, id).await,
        Resource::Image => plugin.delete_image(net, session, id).await,
    }
}

/// S6: the provider answered the deletion itself with a refusal. A timeout, a 5xx answer, a
/// request to try again later and an answer that the resource is gone are none.
fn definitive_refusal(error: &PluginError) -> bool {
    matches!(error, PluginError::Provider(status @ 400..=499) if ![404, 408, 429].contains(status))
}

/// D5 and R7 use the same provider proof before mutating the order or confirming absence.
async fn delete_labelled(
    provider: &crate::Provider,
    session: &Session,
    facts: &Facts,
    order: &mut Order,
    results: &[&DeployResult],
) -> bool {
    let label = order_label(&facts.order.order_contract, facts.order.order);
    // After `PROVIDER_RESPONSE` without a terminal result the found servers are released, but
    // elapsed time never proves absence: a late resource stays due at the next pass.
    // Only the live process knows that a specific machine mutation was accepted.
    // Section 22: inspect an accepted change after 90 s, then every five minutes.
    // For an ordered machine D5 deletes it directly and verifies absence below.
    let pinned = pinned_machine(provider);
    if pinned.is_none() {
        order.inspect_at = None;
    }
    if pinned.is_some() && order.inspect_at.is_some_and(|at| Instant::now() < at) {
        return false;
    }
    let proved =
        recorded_terminal(order, results) || cleanup_proved(provider, session, &label).await;
    if !proved
        && order
            .unproved_since
            .get_or_insert_with(Instant::now)
            .elapsed()
            < PROVIDER_RESPONSE
    {
        return false;
    }
    let listing = provider.plugin.find(&provider.net, session, &label);
    // Inspect the shared console and the labelled resources on the same pass.
    // Wait for all three reads before changing anything on the machine.
    #[cfg(feature = "test-certificates")]
    let (listing, inspected) = if let (Some(_), Some(id)) = (order.inspect_at, &pinned) {
        let (ready, found, machine) = tokio::join!(
            provider.plugin.check_reuse(&provider.net, session, id),
            listing,
            provider.plugin.inspect(&provider.net, session, id),
        );
        if ready.is_err() {
            order.inspect_at = Some(Instant::now() + Duration::from_secs(300));
            return false;
        }
        order.inspect_at = None;
        (found, Some(machine))
    } else {
        (listing.await, None)
    };
    #[cfg(not(feature = "test-certificates"))]
    let listing = listing.await;
    let Ok(mut found) = listing else {
        return false;
    };
    // Test builds: the pinned existing machine is never deleted, also when its own name is the
    // label of the order that once bought it. Its stop detaches the image, and only the order
    // whose image it runs may stop it; the console deletes no image that a machine still uses.
    // The wait for the stop holds the one worker no longer than an attempt may.
    let empty = |found: &ConsoleResources| {
        let mut machines = found.machine_ids.iter();
        found.image_ids.is_empty() && machines.all(|id| pinned.as_ref() == Some(id))
    };
    #[cfg(feature = "test-certificates")]
    {
        order.vacated = empty(&found);
    }
    // The local receipt may precede the listing.
    if facts.delete == Some([0; 32]) {
        for resource in &order.resources {
            let ids = match resource.entry.resource {
                Resource::Machine => &mut found.machine_ids,
                Resource::Image => &mut found.image_ids,
            };
            if !ids.contains(&resource.entry.resource_id) {
                ids.push(resource.entry.resource_id.clone());
            }
        }
    }
    if empty(&found) {
        return proved;
    }
    #[cfg(feature = "test-certificates")]
    if let Some(id) = pinned.as_ref().filter(|_| !found.image_ids.is_empty()) {
        let machine = match inspected {
            Some(result) => result,
            None => provider.plugin.inspect(&provider.net, session, id).await,
        };
        if let Ok(machine) = machine {
            if machine
                .image_id
                .is_some_and(|image| found.image_ids.contains(&image))
            {
                // A D5 pass can submit the stop or detach. The next pass inspects it.
                let cleanup = std::sync::Mutex::new(Progress {
                    defer_poll: true,
                    ..Progress::default()
                });
                let stopped = tokio::time::timeout(
                    MACHINE_INTERVAL,
                    provider.plugin.stop_observed(
                        &provider.net,
                        session,
                        id,
                        &ConsoleProgress(&cleanup, None),
                    ),
                )
                .await;
                order.inspect_at = cleanup
                    .into_inner()
                    .unwrap_or_else(|e| e.into_inner())
                    .inspect_at;
                if !stopped.is_ok_and(|result| result.is_ok()) {
                    return false;
                }
            }
        }
    }
    let machines = found.machine_ids.iter().map(|id| (Resource::Machine, id));
    let images = found.image_ids.iter().map(|id| (Resource::Image, id));
    // A failed deletion stays due and holds back no other one. A machine that is left may still use
    // an image, so then only a machine's refusal is definitive; test builds: so may the pinned one.
    let (mut failed, mut in_use) = (false, pinned.is_some());
    for (resource, id) in machines.chain(images) {
        if let Err(error) = delete_resource(provider, session, resource, id).await {
            failed = true;
            let machine = pinned.is_none() && resource == Resource::Machine;
            order.cleanup_refused |= (machine || !in_use) && definitive_refusal(&error);
            in_use |= machine;
        } else {
            order
                .resources
                .retain(|owned| owned.entry.resource != resource || owned.entry.resource_id != *id);
        }
    }
    if failed {
        return false;
    }
    let vacated = provider
        .plugin
        .find(&provider.net, session, &label)
        .await
        .is_ok_and(|left| empty(&left));
    #[cfg(feature = "test-certificates")]
    {
        order.vacated = vacated;
    }
    proved && vacated
}

#[derive(Default)]
struct Order {
    startup: bool,
    initialized: bool,
    completed: bool,
    last: Option<DeployResult>,
    /// An attempt ran without leaving its local result, for example when delivery retired.
    unrecorded_attempt: bool,
    inspect_at: Option<Instant>,
    /// Local timeouts with terminal receipts or a machine receipt checked at cleanup.
    drained_timeouts: Vec<u32>,
    pending: Option<Pending>,
    next_attempt: Option<Instant>,
    resources: Vec<OwnedResource>,
    deletions: Vec<OwnedResource>,
    next_cleanup: Option<Instant>,
    previous_session: Option<Arc<Session>>,
    /// The proved daughter facts of this order in the current view.
    daughter: Option<Facts>,
    /// The signed TDD1 until R7 completes the deletion. Outcome 1 leaves the cleanup due.
    disposal: Option<Pending>,
    /// The provider definitively refused a deletion of the last cleanup (S6).
    cleanup_refused: bool,
    /// The V12 historical relay while the chain read proves it required.
    relay: Option<Pending>,
    /// Test builds: when this process began the last attempt of the order, or when that attempt
    /// delivered a miner.
    #[cfg(feature = "test-certificates")]
    started: Option<Instant>,
    /// Test builds: the place of the order in the turns on a pinned machine (`process_view`).
    #[cfg(feature = "test-certificates")]
    turn: Option<Instant>,
    /// Test builds: until when another order may still use the machine (`Deployment::occupied`).
    waits: Option<MachineWait>,
    /// The paid end of the daughter's ACTIVE buyer order, which has no chain event (D5).
    ends: Option<Instant>,
    /// Proved terminal attempts and a complete empty listing for this ended daughter.
    absent: bool,
    /// Test builds: the last listing, with proof or after `PROVIDER_RESPONSE`, found nothing of
    /// this daughter. It proves no absence; once its buyer order ended it frees the machine for
    /// the next order (`Deployment::occupied`).
    #[cfg(feature = "test-certificates")]
    vacated: bool,
    /// When this process first found an operation of the order without a terminal provider
    /// result (`PROVIDER_RESPONSE`); a restart starts a new hour.
    unproved_since: Option<Instant>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MachineWait {
    #[cfg(feature = "test-certificates")]
    Until(Instant),
    // A finalized buyer or disposal event can change the wait.
    #[cfg(feature = "test-certificates")]
    Chain,
}

struct Pending {
    answer: DeployAnswer,
    first_sent: Instant,
    /// A retryable refusal or non-execution of the last send is proved; only then is it sent
    /// again (D3, D4).
    refused: bool,
    /// A refusal with another status than `not_active` is proved: never sent again (D4).
    stopped: bool,
    /// The original W1 ingress nonce of the last send, which alone matches its refusal (G11).
    nonce: Option<u64>,
}

impl Pending {
    /// A signed answer just sent; only a proved non-execution may go again (D3).
    fn sent(answer: DeployAnswer, sent: Result<Option<u64>, SendFailure>) -> Self {
        let now = Instant::now();
        Pending {
            answer,
            first_sent: now,
            refused: not_executed(&sent),
            stopped: false,
            nonce: ingress_nonce(&sent),
        }
    }
}

#[derive(Clone)]
struct OwnedResource {
    entry: DeleteFailure,
    session: Arc<Session>,
}

#[derive(Default)]
struct Progress {
    defer_poll: bool,
    exchanging: bool,
    inspect_at: Option<Instant>,
    ending: bool,
    settled: bool,
    step: Option<Step>,
    machine_id: String,
    image_id: String,
    session: Option<Arc<Session>>,
    /// Test builds: the console refused the attempt before the first change of a machine.
    #[cfg(feature = "test-certificates")]
    unchanged: bool,
    /// Failed deletions of this attempt's wrong-host machines and images, each
    /// with the session of the account that owns it.
    deletions: Vec<OwnedResource>,
    /// The checked Boot of a certified daughter.
    boot: [u8; 32],
}

struct ConsoleProgress<'a>(
    &'a std::sync::Mutex<Progress>,
    Option<(&'a Deployment, &'a ChainInputs)>,
);

impl DeployProgress for ConsoleProgress<'_> {
    fn reclaimable_order_labels(&self) -> Option<Vec<String>> {
        let (module, inputs) = self.1?;
        module.reclaimable_order_labels(inputs)
    }

    fn finish_requested(&self) -> bool {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.ending || state.defer_poll && state.inspect_at.is_some()
    }

    fn exchanging(&self, active: bool) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).exchanging = active;
    }

    fn changing(&self) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.settled = false;
        state.inspect_at = None;
    }

    fn accepted(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).inspect_at =
            Some(Instant::now() + Duration::from_secs(90));
    }

    fn finished(&self) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.inspect_at = None;
        state.settled = true;
    }

    fn record(&self, step: DeployStep, machine_id: Option<&str>, image_id: Option<&str>) {
        let mut progress = self.0.lock().unwrap_or_else(|error| error.into_inner());
        progress.step = Some(match step {
            DeployStep::Request => Step::Request,
            DeployStep::Order => Step::Order,
            DeployStep::Upload => Step::Upload,
            DeployStep::Start => Step::Start,
        });
        progress.machine_id = machine_id.unwrap_or_default().to_owned();
        progress.image_id = image_id.unwrap_or_default().to_owned();
    }
}

impl Deployment {
    /// One serialized transition over the trusted followed event view. The
    /// production loop makes it only for new events or a retry deadline.
    pub async fn process_chain(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
    ) -> Result<(), String> {
        let mut state = self.orders.lock().await;
        let snapshot = self.read_view(chain, inputs).await??;
        self.process_view(chain, inputs, snapshot, &mut state, None)
            .await
    }

    /// Reads the event view and returns the accepted one: a read that holds
    /// fewer events than the accepted view leaves that view in use. The inner
    /// error ends the module with its reason: its image is not the latest
    /// admitted one, or a critical `nitro` change passed after its start (D1).
    pub(crate) async fn read_view(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
    ) -> Result<Result<Arc<ChainSnapshot>, &'static str>, String> {
        let read = chain.snapshot().await;
        self.order_worker
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .snapshot_error = match &read {
            Err(error) => Some(safe_chain_error(error, "chain_snapshot_failed")),
            // The read is whole and serves every other order.
            Ok(read) => read
                .daughter_manifest_mismatch
                .then_some("daughter_manifest_mismatch"),
        };
        let mut read = read?;
        // A bound module keeps only its operator's orders (D1).
        if let Some(operator) = self.core.owner_account() {
            let order_contract = inputs.order_contract(&operator);
            read.orders
                .retain(|event| event.order_contract == order_contract);
        }
        let read = Arc::new(read);
        let mut view = self
            .event_view
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(accepted) = &view.snapshot {
            if read.event_count < accepted.event_count {
                return Ok(Ok(accepted.clone()));
            }
        }
        if read
            .module_release
            .is_some_and(|release| release != self.module_release_id)
        {
            return Ok(Err(MODULE_RELEASE_ADDED));
        }
        let start = *view.start.get_or_insert(read.block_time);
        if read
            .critical_nitro
            .iter()
            .any(|&effective_at| start < effective_at && effective_at <= read.block_time)
        {
            return Ok(Err(CRITICAL_NITRO_CHANGE));
        }
        // K4, T §15: the current selection applies its opening from the
        // packaged executable, with no historical notice; without a matching
        // `nitro` opening the view is refused and no order is answered.
        if let Some(code_hash) = read.nitro_selection {
            let opening = self
                .verifier_openings
                .get(&code_hash)
                .filter(|opening| opening.scope.split(':').next() == Some("nitro"))
                .ok_or("unopened verifier selection")?;
            if opening.critical
                && start < opening.effective_at
                && opening.effective_at <= read.block_time
            {
                return Ok(Err(CRITICAL_NITRO_CHANGE));
            }
        }
        if view
            .newest_block
            .is_none_or(|(newest, _)| read.block_height > newest)
        {
            view.newest_block = Some((read.block_height, Instant::now()));
        }
        view.snapshot = Some(read.clone());
        self.view_changed.notify_one();
        view.inputs = Some(inputs.clone());
        Ok(Ok(read))
    }

    /// How many orders the module keeps, and how many its event view holds.
    #[cfg(test)]
    pub(crate) async fn kept_orders(&self) -> (usize, usize) {
        let kept = self.orders.lock().await.orders.len();
        let view = self.event_view.lock().unwrap();
        (kept, view.snapshot.as_ref().unwrap().orders.len())
    }

    /// The wallet of the module operator's one paid order that delivered this machine; `None`
    /// for incomplete or ambiguous lineage after identical successes are deduplicated (T §22,
    /// `POST /v1/recheck`).
    pub(crate) fn delivered_to(&self, provider: &str, machine_id: &str) -> Option<[u8; 64]> {
        let operator = self.core.owner_account()?;
        let view = self
            .event_view
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let (snapshot, inputs) = (view.snapshot.as_ref()?, view.inputs.as_ref()?);
        let order_contract = inputs.order_contract(&operator);
        let mut delivered: Option<&DeployResult> = None;
        for event in snapshot.orders.iter().filter(|event| {
            // A daughter is rechecked only through its recorded delivery (TDA2 mode 1).
            !snapshot.daughters.iter().any(|facts| {
                facts.order.order_contract == event.order_contract
                    && facts.order.order == event.order
            }) && event.order_contract == order_contract
                && event.order != 0
        }) {
            for result in checked_results(snapshot, event, inputs, &operator) {
                if result.kind != 0 || !result.matches_resource(Resource::Machine, machine_id) {
                    continue;
                }
                // Conflicting originals of one paid order are ambiguous lineage.
                if snapshot.orders.iter().any(|other| {
                    other.order_contract == order_contract
                        && other.order == event.order
                        && other != event
                }) {
                    return None;
                }
                if event.provider != provider {
                    continue;
                }
                // Identical successes are one; different ones are ambiguous lineage.
                if delivered.is_some_and(|earlier| earlier != result) {
                    return None;
                }
                delivered = Some(result);
            }
        }
        delivered.map(|result| result.wallet)
    }

    // R7 freezes the exact order. The worker and its event follower share the
    // accepted D1 view, including events that arrived while another order ran.
    fn disposal_view(&self, event: &DeployOrder) -> Option<Arc<ChainSnapshot>> {
        let view = self
            .event_view
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        view.snapshot
            .as_ref()
            .filter(|snapshot| {
                snapshot.daughters.iter().any(|facts| {
                    daughter::matches_order(facts, event)
                        && (facts.delete.is_some() || facts.deleted)
                })
            })
            .cloned()
    }

    async fn wait_for_disposal(&self, event: &DeployOrder) {
        while self.disposal_view(event).is_none() {
            self.view_changed.notified().await;
        }
    }

    // Profiles for the same pinned machine share its serial queue.
    fn console_queue(&self, name: &str) -> ConsoleQueue {
        match self.providers.get(name).and_then(pinned_machine) {
            Some(id) => ConsoleQueue::Pinned(id),
            None => ConsoleQueue::Provider(name.to_owned()),
        }
    }

    async fn process_view(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        mut snapshot: Arc<ChainSnapshot>,
        state: &mut OrderState,
        mut updates: Option<tokio::sync::watch::Receiver<Arc<ChainSnapshot>>>,
    ) -> Result<(), String> {
        if !state.snapshot_seen {
            // Classify every startup order before processing can fail or defer.
            for event in &snapshot.orders {
                state
                    .orders
                    .entry((event.order_contract, event.order))
                    .or_default()
                    .startup = true;
            }
            state.snapshot_seen = true;
            #[cfg(feature = "test-certificates")]
            {
                state.serving = Some(Instant::now());
            }
        }
        state.registration_active = snapshot.registration_active;
        // No order is taken before the module is bound (D1).
        let Some(operator) = self.core.owner_account() else {
            return Ok(());
        };
        let order_contract = inputs.order_contract(&operator);
        state
            .orders
            .retain(|(address, _), _| *address == order_contract);
        // Keep one serial pass per provider. A busy pass owns its orders until
        // completion and catches up from the newest accepted view afterwards.
        let mut running = FuturesUnordered::new();
        let mut busy = std::collections::BTreeSet::new();
        let mut failure = None;
        let mut reading_due = false;
        loop {
            let mut groups = BTreeMap::new();
            for event in &snapshot.orders {
                if event.order_contract != order_contract
                    || busy.contains(&self.console_queue(&event.provider))
                {
                    continue;
                }
                let group = groups
                    .entry(self.console_queue(&event.provider))
                    .or_insert_with(OrderState::default);
                let key = (order_contract, event.order);
                if let Some(order) = state.orders.remove(&key) {
                    group.orders.insert(key, order);
                }
            }
            for (provider, mut group) in groups {
                busy.insert(provider.clone());
                #[cfg(feature = "test-certificates")]
                {
                    group.serving = state.serving;
                    group.pass = state.pass;
                }
                let view = snapshot.clone();
                let owner = &operator;
                running.push(async move {
                    let result = self
                        .process_provider(chain, inputs, owner, &view, &provider, &mut group)
                        .await;
                    (provider, group, view, result)
                });
            }
            #[cfg(feature = "test-certificates")]
            {
                state.pass = Some(Instant::now());
            }
            loop {
                if running.is_empty() {
                    return failure.map_or(Ok(()), Err);
                }
                tokio::select! {
                    biased;
                    Some((provider, group, view, result)) = running.next() => {
                        state.orders.extend(group.orders);
                        busy.remove(&provider);
                        if let Err(error) = result {
                            failure = Some(error);
                        }
                        if !running.is_empty() && !Arc::ptr_eq(&view, &snapshot) {
                            break;
                        }
                    }
                    _ = async { updates.as_mut().unwrap().changed().await }, if updates.is_some() => {
                        snapshot = updates.as_mut().unwrap().borrow_and_update().clone();
                        reading_due = false;
                        break;
                    }
                    _ = async {
                        if let Some(at) = state.deadline() {
                            tokio::time::sleep_until(at).await;
                        } else {
                            std::future::pending().await
                        }
                    }, if updates.is_some() && !reading_due => {
                        self.orders_changed.notify_one();
                        // Keep polling active attempts during the new chain read.
                        reading_due = true;
                    }
                }
            }
        }
    }

    async fn process_provider(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        operator: &[u8; 32],
        snapshot: &ChainSnapshot,
        provider: &ConsoleQueue,
        state: &mut OrderState,
    ) -> Result<(), String> {
        explain_refusals(snapshot, state);
        let events = snapshot.orders.iter().filter(|event| {
            event.order_contract == inputs.order_contract(operator)
                && &self.console_queue(&event.provider) == provider
        });
        // Test builds: orders take turns on a pinned machine as they came (`Order::turn`), after
        // the work left for the delivered ones.
        #[cfg(feature = "test-certificates")]
        let events = {
            let now = Instant::now();
            // An order that only this pass reads may have come during the whole pass before.
            let came = state.pass.replace(now).unwrap_or(now);
            let mut events: Vec<_> = events.collect();
            events.sort_by_key(|event| {
                pinned_machine(self.providers.get(&event.provider)?)?;
                let key = (event.order_contract, event.order);
                let order = state.orders.entry(key).or_default();
                let turn = *order.turn.get_or_insert(came);
                let delivered = order.last.as_ref().is_some_and(|last| last.kind == 0);
                (!delivered).then_some(turn)
            });
            events
        };
        for event in events {
            let key = (event.order_contract, event.order);
            let mut order = state.orders.remove(&key).unwrap_or_default();
            order.waits = self.occupied(inputs, operator, snapshot, state, event);
            let disposal = self.disposal_view(event);
            let current = disposal.as_deref().unwrap_or(snapshot);
            let mut result = self
                .process_order(chain, inputs, operator, current, event, &mut order)
                .await;
            // A request accepted during provisioning goes through the same D5
            // reconciliation and signed disposal as a request seen on restart.
            if disposal.is_none() && order.daughter.is_some() {
                if let Some(latest) = self.disposal_view(event) {
                    result = self
                        .process_order(chain, inputs, operator, &latest, event, &mut order)
                        .await;
                }
            }
            state.orders.insert(key, order);
            result?;
        }
        Ok(())
    }

    pub async fn run_orders(
        self: Arc<Self>,
        chain: Arc<dyn DeploymentChain>,
        inputs: ChainInputs,
    ) -> Result<(), String> {
        loop {
            self.send_rechecks(chain.as_ref(), &inputs).await;
            let mut followed = false;
            let processed = {
                let mut state = self.orders.lock().await;
                match self.read_view(chain.as_ref(), &inputs).await {
                    Ok(Ok(snapshot)) => {
                        let (publish, updates) = tokio::sync::watch::channel(snapshot.clone());
                        tokio::select! {
                            biased;
                            processed = self.process_view(
                                chain.as_ref(),
                                &inputs,
                                snapshot,
                                &mut state,
                                Some(updates),
                            ) => processed,
                            ended = self.follow_view(chain.as_ref(), &inputs, &mut followed, publish) => {
                                return Err(ended.to_owned());
                            }
                        }
                    }
                    Ok(Err(ended)) => return Err(ended.to_owned()),
                    Err(error) => Err(error),
                }
            };
            if followed {
                // The pass worked on the view before the followed events.
                continue;
            }
            let deadline = if processed.is_err() {
                Some(Instant::now() + DEPLOY_RETRY)
            } else {
                let state = self.orders.lock().await;
                // D4: only provider pacing has a deadline, the paid end of a daughter (D5), and in
                // test builds the wait for the machine; a refused answer goes again on the chain
                // read that follows its refusal (D3).
                state.deadline()
            };
            tokio::select! {
                // Keep backoff cancellable by credentials and earlier retry deadlines.
                _ = self.next_chain_event(chain.as_ref()) => {},
                _ = self.orders_changed.notified() => {},
                _ = async {
                    match deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => {},
            }
        }
    }

    /// Waits for the next chain event; a failed wait backs off.
    async fn next_chain_event(&self, chain: &dyn DeploymentChain) {
        let event = chain.next_event().await;
        self.order_worker
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .wait_error = event
            .as_ref()
            .err()
            .map(|error| safe_chain_error(error, "chain_wait_failed"));
        if event.is_err() {
            tokio::time::sleep(DEPLOY_RETRY).await;
        }
    }

    /// Follows the event view in the background while a pass works (D1) and
    /// returns only to end the module, with the reason. `followed` then asks
    /// for another pass.
    async fn follow_view(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        followed: &mut bool,
        publish: tokio::sync::watch::Sender<Arc<ChainSnapshot>>,
    ) -> &'static str {
        let mut read_failed = false;
        loop {
            tokio::select! {
                _ = self.next_chain_event(chain) => {},
                _ = self.orders_changed.notified() => {},
                _ = tokio::time::sleep(DEPLOY_RETRY), if read_failed => {},
            }
            *followed = true;
            match self.read_view(chain, inputs).await {
                Ok(Err(ended)) => return ended,
                Ok(Ok(view)) => {
                    publish.send_replace(view);
                    read_failed = false;
                }
                Err(_) => read_failed = true,
            }
        }
    }

    /// Queues a successful recheck's answer (D2) for the order worker.
    pub(crate) fn queue_recheck(
        &self,
        wallet: [u8; 64],
        certified: &Value,
        machine_id: String,
        image_id: String,
    ) -> Result<(), Error> {
        let body = AnswerBody::Success {
            certificate: serde_json::from_value(certified["deploy_cert"].clone())
                .map_err(|_| Error::internal())?,
            machine_id,
            address: certified["address"].as_str().unwrap_or_default().to_owned(),
            image_id,
        };
        self.push_recheck(Recheck {
            wallet,
            order: 0,
            body,
            daughter: None,
        });
        Ok(())
    }

    fn push_recheck(&self, recheck: Recheck) {
        self.rechecks
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(recheck);
        self.orders_changed.notify_one();
    }

    /// The recorded delivery of this operator that holds this console machine of this provider
    /// (technical section 22, `POST /v1/recheck`): the latest one whose original TDA2 names the
    /// machine, unless it is deleted. A pinned machine (`pinned_machine`) has served the earlier
    /// ones too; a later delivery replaced them.
    pub(crate) fn delivered_daughter(&self, provider: &str, machine_id: &str) -> Option<Facts> {
        let operator = self.core.owner_account()?;
        let view = self
            .event_view
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let (snapshot, inputs) = (view.snapshot.as_ref()?, view.inputs.as_ref()?);
        let order_contract = inputs.order_contract(&operator);
        snapshot
            .daughters
            .iter()
            .filter(|facts| {
                facts.order.order_contract == order_contract
                    && facts.order.provider_name == provider
            })
            .filter_map(|facts| match original_delivery(facts)?.body {
                AnswerBody::Success {
                    certificate,
                    machine_id: id,
                    ..
                } if id == machine_id => Some((deployed_at(&certificate)?, facts)),
                _ => None,
            })
            .max_by_key(|(deployed_at, _)| *deployed_at)
            .map(|(_, facts)| facts)
            .filter(|facts| !facts.deleted)
            .cloned()
    }

    /// Queues a successful daughter recheck (technical section 22.6 mode 1): the original
    /// paid order and its original certified delivery hash, the new DeployCert and Boot.
    pub(crate) fn queue_daughter_recheck(
        &self,
        facts: &Facts,
        certified: &Value,
        image_id: String,
        boot: [u8; 32],
    ) -> Result<(), Error> {
        let original = original_delivery(facts).ok_or_else(Error::internal)?;
        let AnswerBody::Success { machine_id, .. } = original.body else {
            return Err(Error::internal());
        };
        self.push_recheck(Recheck {
            wallet: facts.order.ordering_wallet,
            order: facts.order.order,
            body: AnswerBody::Success {
                certificate: serde_json::from_value(certified["deploy_cert"].clone())
                    .map_err(|_| Error::internal())?,
                machine_id,
                address: certified["address"].as_str().unwrap_or_default().to_owned(),
                image_id,
            },
            daughter: Some(answer::Daughter {
                order_contract: facts.order.order_contract,
                provider: facts.order.provider,
                release_id: facts.order.release_id,
                generation: facts.order.module_generation,
                mode: 1,
                original_answer_sha256: facts.recorded.ok_or_else(Error::internal)?,
                boot_sha256: boot,
            }),
        });
        Ok(())
    }

    /// Sends each queued recheck answer once; D3 does not resend it (D2).
    pub(crate) async fn send_rechecks(&self, chain: &dyn DeploymentChain, inputs: &ChainInputs) {
        let rechecks = std::mem::take(
            &mut *self
                .rechecks
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        );
        for recheck in rechecks {
            let answer = Answer {
                module_pubkey: self.core.signing_pubkey(),
                module_release_id: self.module_release_id,
                wallet: recheck.wallet,
                order: recheck.order,
                attempt: 1,
                delete_failures: vec![],
                body: recheck.body,
            };
            if let Ok(answer) = self.sign_answer(inputs, &answer, recheck.daughter.as_ref()) {
                let _ = chain.send(inputs.nitro_verifier, answer).await;
            }
        }
    }

    async fn process_order(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        operator: &[u8; 32],
        snapshot: &ChainSnapshot,
        event: &DeployOrder,
        order: &mut Order,
    ) -> Result<(), String> {
        order.daughter = snapshot
            .daughters
            .iter()
            .find(|facts| daughter::matches_order(facts, event))
            .cloned();
        order.ends = None;
        if order.daughter.is_none()
            && (snapshot.daughter_orders.contains(&event.order)
                || self.daughters.contains_key(&event.release_id))
        {
            defer_due(order);
            return Ok(());
        }
        let results = checked_results(snapshot, event, inputs, operator);
        if let Some(facts) = order.daughter.clone() {
            if facts.deleted {
                order.disposal = None;
                order.pending = None;
                order.next_attempt = None;
                order.next_cleanup = None;
                return Ok(());
            }
            self.relay(chain, inputs, &facts, order, snapshot.registration_active)
                .await;
            // Technical section 22.6, daughter console scope: no console work on the order,
            // including recovery, without the frozen tenant's scope. Each console use below
            // checks it again on the session it uses.
            if self.console(&event.provider, Some(&facts)).is_err() {
                defer_due(order);
                return Ok(());
            }
            if facts.delete.is_some() {
                // R7 `delete_machine` freezes the case and "forecloses later recording":
                // no delivery answer or new attempt of this order remains due.
                order.pending = None;
                order.next_attempt = None;
                return self
                    .dispose(
                        chain,
                        inputs,
                        &facts,
                        order,
                        snapshot.registration_active,
                        &results,
                    )
                    .await;
            }
            // Market D5: the module deletes the host of an ended buyer order by itself. A sent
            // answer stays as it is.
            if facts.buyer.ended(snapshot.block_time) {
                order.pending = None;
                self.delete_host(&facts, order, &results).await;
                return Ok(());
            }
            if let daughter::BuyerOrder::Active { ends_at } = facts.buyer {
                let left = Duration::from_secs(ends_at - snapshot.block_time);
                order.ends = Instant::now().checked_add(left);
            }
        }
        if results.iter().any(|answer| answer.kind == 0) {
            order.completed = true;
            order.pending = None;
            order.next_attempt = None;
            if !order.initialized {
                if order
                    .next_cleanup
                    .is_some_and(|deadline| Instant::now() < deadline)
                {
                    return Ok(());
                }
                if let Ok((provider, active)) =
                    self.console(&event.provider, order.daughter.as_ref())
                {
                    let session = order_session(order, active);
                    order.previous_session = Some(session.clone());
                    let resources = match provider
                        .plugin
                        .find(
                            &provider.net,
                            &session,
                            &order_label(&event.order_contract, event.order),
                        )
                        .await
                    {
                        Ok(resources) => resources,
                        Err(_) => {
                            order.next_cleanup = Some(Instant::now() + DEPLOY_RETRY);
                            return Ok(());
                        }
                    };
                    collect_resources(order, &resources, session);
                    for resource in std::mem::take(&mut order.resources) {
                        add_resource(&mut order.deletions, resource.entry, resource.session);
                    }
                    order.next_cleanup = Some(Instant::now());
                    order.initialized = true;
                }
            }
            order.deletions.retain(|resource| {
                !results.iter().any(|answer| {
                    answer.kind == 0
                        && answer
                            .matches_resource(resource.entry.resource, &resource.entry.resource_id)
                })
            });
        }
        if let Some(pending) = &order.pending {
            if results.iter().any(|result| {
                order
                    .last
                    .as_ref()
                    .is_some_and(|last| result.attempt == last.attempt)
                    && result.answer_sha256 == Sha256::digest(&pending.answer.answer).as_slice()
            }) {
                order.next_attempt = Some(pending.first_sent + DEPLOY_RETRY);
                order.pending = None;
            }
        }
        self.retry_deletions(event, order).await;
        if order.completed {
            return Ok(());
        }
        if order.startup && self.prior_outcome_unknown(snapshot, event, operator, &results) {
            // D3: an unknown earlier answer keeps the order pending.
            return Ok(());
        }
        // Test builds: a new order waits for its machine before its first console discovery.
        #[cfg(feature = "test-certificates")]
        if !order.initialized {
            if order.waits.is_some() && !order.startup {
                order.next_attempt = None;
                return Ok(());
            }
            if let Some(due) = self.machine_due(&event.provider, order, false) {
                order.next_attempt = Some(due);
                return Ok(());
            }
        }
        if self
            .recover_order(chain, inputs, snapshot, event, order, &results)
            .await?
        {
            return Ok(());
        }
        // D3: silence never resends; only a proved refusal or non-execution does, read
        // again with current registration (D4), never paced by time.
        if let Some(pending) = &mut order.pending {
            if pending.refused && snapshot.registration_active {
                if order.last.as_ref().is_some_and(|last| last.kind == 0) {
                    if let Some(facts) = &order.daughter {
                        match daughter::delivery(facts, &self.module_release_id) {
                            Gate::Start => {}
                            // Read again at the next chain read.
                            Gate::Pending => return Ok(()),
                            // "If a release retires without such certification, the module
                            // stops delivery" (market D5).
                            Gate::Refused => {
                                order.pending = None;
                                return Ok(());
                            }
                        }
                    }
                    // Test builds: another order has the machine of this delivery, which the
                    // network never executed. The attempt ends as a failure instead (D4), and the
                    // order stays open for its next turn.
                    #[cfg(feature = "test-certificates")]
                    if self.moved_on(&event.provider, order.started) {
                        let bytes = &pending.answer.answer;
                        let delivery = match &order.daughter {
                            Some(_) => answer::decode_daughter(bytes)?.0,
                            None => answer::decode(bytes)?,
                        };
                        if let AnswerBody::Success {
                            machine_id,
                            image_id,
                            ..
                        } = delivery.body
                        {
                            let body = AnswerBody::Failure {
                                code: "provider_timeout".to_owned(),
                                step: Step::Certify,
                                machine_id,
                                image_id,
                            };
                            let executed = results.iter().max_by_key(|answer| answer.attempt);
                            order.last = executed.map(|answer| (*answer).clone());
                            return self
                                .queue_answer(chain, inputs, event, order, body, [0; 32])
                                .await;
                        }
                    }
                }
                let sent = chain
                    .send(inputs.nitro_verifier, pending.answer.clone())
                    .await;
                pending.refused = not_executed(&sent);
                pending.nonce = ingress_nonce(&sent);
            }
            return Ok(());
        }
        if order
            .next_attempt
            .is_some_and(|deadline| Instant::now() < deadline)
        {
            return Ok(());
        }
        // The next chain read or the end of the wait wakes it; no other deadline is due.
        if order.waits.is_some() {
            order.next_attempt = None;
            return Ok(());
        }
        // Market D5: a new provisioning attempt, creation or reuse, needs the proved
        // eligible R2 order and funded pending buyer order.
        let tenant = self
            .provider(&event.provider)
            .ok()
            .and_then(|(provider, session)| provider.tenant_of(&session));
        if order.daughter.as_ref().is_some_and(|facts| {
            daughter::gate(facts, event, &self.module_release_id, tenant) != Gate::Start
        }) {
            defer_due(order);
            return Ok(());
        }
        self.deploy_attempt(chain, inputs, event, order).await
    }

    #[cfg(feature = "test-certificates")]
    fn on_network(&self) -> bool {
        self.on_network.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// A rental on an ordered machine follows its buyer's finalized state. Every use of a
    /// pinned machine ends at the latest `MACHINE_INTERVAL` after its attempt began or delivered
    /// a miner (`machine_due`), or after this process began to serve when that is unknown,
    /// whatever the rental's state and paid end (`deploy/nitro/README.md`).
    #[cfg(feature = "test-certificates")]
    fn occupied(
        &self,
        inputs: &ChainInputs,
        operator: &[u8; 32],
        snapshot: &ChainSnapshot,
        state: &OrderState,
        event: &DeployOrder,
    ) -> Option<MachineWait> {
        if !self.on_network() {
            return None;
        }
        let pinned = self.providers.get(&event.provider).and_then(pinned_machine);
        let now = Instant::now();
        snapshot
            .orders
            .iter()
            .filter_map(|other| {
                // No chain fact ends the use of a pinned machine by a miner.
                let miner = pinned.is_some()
                    && !snapshot.daughter_orders.contains(&other.order)
                    && !self.daughters.contains_key(&other.release_id);
                if other.order_contract != event.order_contract
                    || self.console_queue(&other.provider) != self.console_queue(&event.provider)
                    || other.order == event.order
                    || !miner && !snapshot.undisposed.contains_key(&other.order)
                {
                    return None;
                }
                let facts = snapshot
                    .daughters
                    .iter()
                    .find(|f| daughter::matches_order(f, other));
                let known = state.orders.get(&(other.order_contract, other.order));
                if facts.is_some_and(|f| {
                    f.deleted
                        || (f.delete == Some([0; 32]) || f.buyer.ended(snapshot.block_time))
                            && known.is_some_and(|o| o.absent || o.vacated)
                }) {
                    return None;
                }
                // Wait for this pinned machine's inspection before taking its turn.
                if pinned.is_some() {
                    if let Some(at) = known
                        .filter(|o| ahead(o).is_some())
                        .and_then(|o| o.next_cleanup)
                    {
                        return Some(MachineWait::Until(at));
                    }
                }
                let results = checked_results(snapshot, other, inputs, operator);
                let uses_machine = |answer: &DeployResult| match &pinned {
                    Some(id) => answer.matches_resource(Resource::Machine, id),
                    None => answer.machine_id_sha256 != Sha256::digest([]).as_slice(),
                };
                let any_success = results
                    .iter()
                    .copied()
                    .chain(known.and_then(|o| o.last.as_ref()))
                    .any(|answer| answer.kind == 0);
                let delivered = any_success || facts.is_some_and(|f| f.recorded.is_some());
                if delivered && pinned.is_none() {
                    return Some(match facts.map(|f| &f.buyer) {
                        Some(daughter::BuyerOrder::Active { ends_at })
                            if *ends_at > snapshot.block_time =>
                        {
                            now.checked_add(Duration::from_secs(*ends_at - snapshot.block_time))
                                .map_or(MachineWait::Chain, MachineWait::Until)
                        }
                        _ => MachineWait::Chain,
                    });
                }
                let uses = results.iter().any(|answer| uses_machine(answer))
                    || known.is_some_and(|order| {
                        order.started.is_some()
                            || !order.resources.is_empty()
                            || order.startup && !order.initialized && !any_success
                    });
                if !uses {
                    return None;
                }
                if pinned.is_none() {
                    return Some(MachineWait::Chain);
                }
                // The attempts of this process hold the machine by `machine_due`.
                let until = state.serving? + MACHINE_INTERVAL;
                (now < until).then_some(MachineWait::Until(until))
            })
            .max()
    }

    #[cfg(not(feature = "test-certificates"))]
    fn occupied(
        &self,
        _: &ChainInputs,
        _: &[u8; 32],
        _: &ChainSnapshot,
        _: &OrderState,
        _: &DeployOrder,
    ) -> Option<MachineWait> {
        None
    }

    /// Test builds: whether the module runs on a network and packages no release of `event`.
    #[cfg(feature = "test-certificates")]
    fn unpackaged(&self, event: &DeployOrder) -> bool {
        self.on_network()
            && !self.releases.contains_key(&event.release_id)
            && !self.daughters.contains_key(&event.release_id)
    }
    #[cfg(not(feature = "test-certificates"))]
    fn unpackaged(&self, _: &DeployOrder) -> bool {
        false
    }

    /// Test builds: when `order` may next deploy under the `MACHINE_INTERVAL` of its provider;
    /// Profiles that address the same pinned server also share the interval
    /// after a delivery, an unchanged attempt or a confirmed disposal.
    #[cfg(feature = "test-certificates")]
    fn machine_clock<'a>(
        &'a self,
        provider: &'a crate::Provider,
    ) -> &'a std::sync::Mutex<Option<Instant>> {
        let Some(id) = pinned_machine(provider) else {
            return &provider.last_machine;
        };
        // BTreeMap iteration gives every alias the same representative.
        let first = self
            .providers
            .values()
            .find(|p| pinned_machine(p).as_ref() == Some(&id));
        &first.unwrap_or(provider).last_machine
    }

    /// `None` when it may now, and then an `attempt` that begins now is recorded.
    #[cfg(feature = "test-certificates")]
    fn machine_due(&self, provider: &str, order: &mut Order, attempt: bool) -> Option<Instant> {
        let provider = self.providers.get(provider)?;
        if !self.on_network() {
            pinned_machine(provider)?;
        }
        let mut last = self
            .machine_clock(provider)
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        let due = last
            .map(|last| last + MACHINE_INTERVAL)
            .filter(|due| now < *due);
        if due.is_none() && attempt {
            *last = Some(now);
            order.started = Some(now);
        }
        due
    }

    /// Test builds: the attempt of `order` that began now changed no machine. The next one of the
    /// provider is due at the retry interval, for this order before those that come later. An
    /// attempt that took no interval leaves the one of the order that has the machine.
    #[cfg(feature = "test-certificates")]
    fn machine_unchanged(&self, provider: &str, order: &mut Order) {
        let now = Instant::now();
        if let (Some(_), Some(provider)) = (order.started.take(), self.providers.get(provider)) {
            *self
                .machine_clock(provider)
                .lock()
                .unwrap_or_else(|error| error.into_inner()) =
                now.checked_sub(MACHINE_INTERVAL - DEPLOY_RETRY);
        }
        order.turn = Some(now);
    }

    /// Test builds: whether the pinned machine of `provider` moved on from the order whose last
    /// attempt began at `started`, or may have: a restarted module does not know who used it last.
    #[cfg(feature = "test-certificates")]
    fn moved_on(&self, provider: &str, started: Option<Instant>) -> bool {
        self.providers.get(provider).is_some_and(|provider| {
            let last = self
                .machine_clock(provider)
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            pinned_machine(provider).is_some() && (started.is_none() || started != *last)
        })
    }

    /// D3 restart: whether the native history of the earlier module wallets is not read, or
    /// one of their answers to this order has neither a native refusal nor a result. No timer
    /// or ingress bound decides that outcome; it stays pending until the native fact.
    fn prior_outcome_unknown(
        &self,
        snapshot: &ChainSnapshot,
        event: &DeployOrder,
        operator: &[u8; 32],
        results: &[&DeployResult],
    ) -> bool {
        // No visible earlier wallet does not establish their absence: the history is required.
        let Some(sends) = &snapshot.prior_sends else {
            return true;
        };
        sends.iter().any(|send| {
            send.operator == *operator
                && send.order == event.order
                && send.wallet == event.wallet
                && send.refusal.is_none()
                && !results
                    .iter()
                    .any(|result| result.answer_sha256 == send.answer_sha256)
        })
    }

    async fn recover_order(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        snapshot: &ChainSnapshot,
        event: &DeployOrder,
        order: &mut Order,
        results: &[&DeployResult],
    ) -> Result<bool, String> {
        let latest = results.iter().max_by_key(|answer| answer.attempt);
        if !order.initialized {
            if order
                .next_attempt
                .is_some_and(|deadline| Instant::now() < deadline)
            {
                return Ok(true);
            }
            if !snapshot.registration_active {
                // Registration events wake recovery; an expired discovery
                // deadline must not keep the worker polling while inactive.
                order.next_attempt = None;
                return Ok(true);
            }
            let provider_session = match self.console(&event.provider, order.daughter.as_ref()) {
                Ok(provider_session) => Some(provider_session),
                Err(_) if self.providers.contains_key(&event.provider) => {
                    defer_due(order);
                    return Ok(true);
                }
                Err(_) => None,
            };
            order.initialized = true;
            if let Some(answer) = latest {
                order.last = Some((*answer).clone());
                order.next_attempt = Some(Instant::now() + DEPLOY_RETRY);
            }
            if let Some((provider, active)) = provider_session {
                let session = order_session(order, active);
                order.previous_session = Some(session.clone());
                let resources = match provider
                    .plugin
                    .find(
                        &provider.net,
                        &session,
                        &order_label(&event.order_contract, event.order),
                    )
                    .await
                {
                    Ok(resources) => resources,
                    Err(_) => {
                        order.initialized = false;
                        order.next_attempt = Some(Instant::now() + DEPLOY_RETRY);
                        return Ok(true);
                    }
                };
                // Historical attempt references identify old cleanup debts.
                // Discovery supplies exact IDs without trusting arbitrary IDs.
                if let Some(latest) = &order.last {
                    let mut historical = results.to_vec();
                    historical.sort_by_key(|answer| answer.attempt);
                    for answer in historical {
                        for (resource, ids) in [
                            (Resource::Machine, &resources.machine_ids),
                            (Resource::Image, &resources.image_ids),
                        ] {
                            for id in ids {
                                if !latest.matches_resource(resource, id)
                                    && answer.matches_resource(resource, id)
                                {
                                    add_resource(
                                        &mut order.deletions,
                                        DeleteFailure {
                                            resource,
                                            resource_id: id.clone(),
                                        },
                                        session.clone(),
                                    );
                                }
                            }
                        }
                    }
                }
                // Proposed T §22.6 Restart: a labelled resource that an answer names
                // in its deletion failures is a deletion debt, never part of an
                // interrupted attempt.
                let mut resources = resources;
                for (resource, ids) in [
                    (Resource::Machine, &mut resources.machine_ids),
                    (Resource::Image, &mut resources.image_ids),
                ] {
                    ids.retain(|id| {
                        let entry = DeleteFailure {
                            resource,
                            resource_id: id.clone(),
                        };
                        let debt = results.iter().any(|answer| answer.names_failure(&entry));
                        if debt {
                            add_resource(&mut order.deletions, entry, session.clone());
                        }
                        !debt
                    });
                }
                let interrupted = interrupted_answer(&resources, results, order.last.as_ref());
                collect_resources(order, &resources, session.clone());
                if let Some((step, machine_id, image_id)) = interrupted {
                    let body = AnswerBody::Failure {
                        code: "restarted".to_owned(),
                        step,
                        machine_id,
                        image_id,
                    };
                    self.queue_answer(chain, inputs, event, order, body, [0; 32])
                        .await?;
                    return Ok(true);
                }
            }
            if order.startup {
                self.queue_answer(
                    chain,
                    inputs,
                    event,
                    order,
                    AnswerBody::Failure {
                        code: "restarted".to_owned(),
                        step: Step::Request,
                        machine_id: String::new(),
                        image_id: String::new(),
                    },
                    [0; 32],
                )
                .await?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn deploy_attempt(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        event: &DeployOrder,
        order: &mut Order,
    ) -> Result<(), String> {
        // An attempt that cannot reach the machine takes no interval of it.
        #[cfg(feature = "test-certificates")]
        if !self.unpackaged(event) {
            if let Some(due) = self.machine_due(&event.provider, order, true) {
                order.next_attempt = Some(due);
                return Ok(());
            }
        }
        let mut session_override = None;
        let mut plan = None;
        if order.last.is_some() {
            if let Ok((provider, active)) = self.console(&event.provider, order.daughter.as_ref()) {
                let session = order_session(order, active);
                let resources = match provider
                    .plugin
                    .find(
                        &provider.net,
                        &session,
                        &order_label(&event.order_contract, event.order),
                    )
                    .await
                {
                    Ok(resources) => resources,
                    Err(_) => {
                        order.next_attempt = Some(Instant::now() + DEPLOY_RETRY);
                        #[cfg(feature = "test-certificates")]
                        self.machine_unchanged(&event.provider, order);
                        return Ok(());
                    }
                };
                collect_resources(order, &resources, session.clone());
                if let Some(last) = &order.last {
                    if last.kind == 1
                        && last.code != "measurement_mismatch"
                        && last.code != "policy_rejected"
                        && last.step != Step::Stop
                        && !self.unpackaged(event)
                    {
                        // T §22.6 "Leftovers": a machine still due for deletion is not reused.
                        let due = |id: &str| {
                            order.deletions.iter().any(|debt| {
                                debt.entry.resource == Resource::Machine
                                    && debt.entry.resource_id == id
                            })
                        };
                        if let Some(machine_id) = resources
                            .machine_ids
                            .iter()
                            .find(|id| last.matches_resource(Resource::Machine, id) && !due(id))
                        {
                            if provider
                                .plugin
                                .check_reuse(&provider.net, &session, machine_id)
                                .await
                                .is_ok()
                            {
                                if let Ok(server_id) = machine_id.parse::<u64>() {
                                    if server_id > 0 {
                                        plan = Some(json!({"server_id":server_id}));
                                        session_override = Some(session);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let reused = plan
                .as_ref()
                .and_then(|plan| plan["server_id"].as_u64())
                .map(|id| id.to_string());
            let resources = std::mem::take(&mut order.resources);
            for resource in resources {
                if resource.entry.resource == Resource::Machine
                    && reused.as_deref() == Some(resource.entry.resource_id.as_str())
                {
                    order.resources.push(resource);
                } else {
                    add_resource(&mut order.deletions, resource.entry, resource.session);
                }
            }
            order.next_cleanup = Some(Instant::now());
            self.retry_deletions(event, order).await;
            // The order has its failure answer; each further one costs the module wallet its fees.
            #[cfg(feature = "test-certificates")]
            if self.unpackaged(event) {
                order.next_attempt = Some(Instant::now() + MACHINE_INTERVAL);
                return Ok(());
            }
        }
        #[cfg(feature = "test-certificates")]
        self.delete_replaced_images(inputs, event).await;
        let progress = std::sync::Mutex::new(Progress::default());
        let daughter = order.daughter.is_some();
        let attempt = self.attempt(
            chain,
            inputs,
            event,
            order.daughter.as_ref(),
            plan,
            session_override,
            &progress,
        );
        // Test builds: an attempt on a pinned machine ends with the interval that it began,
        // whatever it still waits for.
        #[cfg(feature = "test-certificates")]
        let attempt = async {
            let provider = self.providers.get(&event.provider);
            let pinned = provider.filter(|provider| pinned_machine(provider).is_some());
            let Some((provider, started)) = pinned.zip(order.started) else {
                return attempt.await;
            };
            tokio::pin!(attempt);
            let ended =
                match tokio::time::timeout_at(started + MACHINE_INTERVAL, &mut attempt).await {
                    Ok(ended) => ended,
                    Err(_) => {
                        if daughter {
                            end_call(&progress, attempt.as_mut()).await;
                        }
                        release_timed_out(provider, &progress).await
                    }
                };
            // A recheck still queued now is of the order that had the machine before.
            let mut rechecks = self
                .rechecks
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            rechecks.retain(|recheck| {
                !matches!(&recheck.body, AnswerBody::Success { machine_id, .. }
                    if pinned_machine(provider).as_ref() == Some(machine_id))
            });
            ended
        };
        let outcome = {
            let attempt = AssertUnwindSafe(attempt).catch_unwind();
            tokio::pin!(attempt);
            tokio::select! {
                biased;
                () = self.wait_for_disposal(event), if daughter => {
                    // R7 freezes delivery immediately. Keep polling a console call to
                    // its receipt, but interrupt the read-only certification wait.
                    end_call(&progress,attempt.as_mut()).await;
                    None
                }
                outcome = &mut attempt => Some(outcome),
            }
        };
        let Some(outcome) = outcome else {
            let mut progress = progress.lock().unwrap_or_else(|error| error.into_inner());
            order.inspect_at = progress.inspect_at.or(order.inspect_at);
            order.unrecorded_attempt |= !progress.terminal() && progress.inspect_at.is_none();
            if let Some(session) = &progress.session {
                keep_failed(order, &progress.machine_id, &progress.image_id, session);
            }
            order.deletions.append(&mut progress.deletions);
            return Ok(());
        };
        let boot = progress
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .boot;
        let deletions = std::mem::take(
            &mut progress
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .deletions,
        );
        let (body, session) = match outcome {
            Ok((body, session)) => (body, session),
            Err(_) => {
                let progress = progress.lock().unwrap_or_else(|error| error.into_inner());
                (
                    AnswerBody::Failure {
                        code: "internal".to_owned(),
                        step: progress.step.unwrap_or(Step::Request),
                        machine_id: progress.machine_id.clone(),
                        image_id: progress.image_id.clone(),
                    },
                    progress.session.clone(),
                )
            }
        };
        if let Some(session) = session {
            order.previous_session = Some(session.clone());
            for resource in deletions {
                add_resource(&mut order.deletions, resource.entry, resource.session);
            }
            if let AnswerBody::Success {
                machine_id,
                image_id,
                ..
            } = &body
            {
                // T §22.6 "Deletion result": outstanding deletions go on, never of the delivered
                // machine or image, also before the chain has this answer.
                order.resources.clear();
                order.deletions.retain(|debt| {
                    let delivered = match debt.entry.resource {
                        Resource::Machine => machine_id,
                        Resource::Image => image_id,
                    };
                    debt.entry.resource_id != *delivered
                });
            } else if let AnswerBody::Failure {
                machine_id,
                image_id,
                ..
            } = &body
            {
                // A timed-out attempt already released its servers; only failed
                // deletions remain, as deletion debts.
                if daughter && progress.lock().unwrap_or_else(|e| e.into_inner()).settled
                    || !matches!(&body, AnswerBody::Failure { code, .. } if code == "provider_timeout")
                {
                    keep_failed(order, machine_id, image_id, &session);
                }
            }
        }
        // Test builds: a delivered miner has the machine for a whole interval from now.
        #[cfg(feature = "test-certificates")]
        if matches!(body, AnswerBody::Success { .. }) && order.daughter.is_none() {
            if let (Some(started), Some(provider)) =
                (&mut order.started, self.providers.get(&event.provider))
            {
                *started = Instant::now();
                *self
                    .machine_clock(provider)
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) = Some(*started);
            }
        }
        let completed = matches!(body, AnswerBody::Success { .. });
        let drained = {
            let state = progress.lock().unwrap_or_else(|e| e.into_inner());
            order.inspect_at = state.inspect_at.or(order.inspect_at);
            daughter
                && matches!(&body, AnswerBody::Failure { code, .. } if code == "provider_timeout")
                && (state.inspect_at.is_some() || state.terminal())
        };
        let previous = order.last.as_ref().map(|last| last.attempt);
        let queued = self
            .queue_answer(chain, inputs, event, order, body, boot)
            .await;
        if drained && order.last.as_ref().map(|last| last.attempt) != previous {
            if let Some(last) = &order.last {
                order.drained_timeouts.push(last.attempt);
            }
        }
        // A successful Boot followed by R7 on the pre-send read is also
        // a completed console attempt, even though no delivery can be sent.
        if !(completed && self.disposal_view(event).is_some()) && !drained {
            order.unrecorded_attempt |= order.last.as_ref().map(|last| last.attempt) == previous;
        }
        // Test builds: the order comes again after those that wait once the machine is free.
        #[cfg(feature = "test-certificates")]
        if progress
            .into_inner()
            .unwrap_or_else(|error| error.into_inner())
            .unchanged
        {
            self.machine_unchanged(&event.provider, order);
        } else {
            order.turn = Some(Instant::now() + MACHINE_INTERVAL);
        }
        queued
    }

    /// Before an attempt on a pinned test machine, reclaim unused images from earlier
    /// attempts. Each network daughter's label requires its own proved R2 console scope.
    #[cfg(feature = "test-certificates")]
    async fn delete_replaced_images(&self, inputs: &ChainInputs, event: &DeployOrder) {
        let (Ok((provider, session)), Some(operator)) =
            (self.provider(&event.provider), self.core.owner_account())
        else {
            return;
        };
        // The account-wide plugin checks the complete view and concurrent
        // uploads. A second per-profile walk could bypass both protections.
        if provider.plugin.name() == "vpsbg" {
            return;
        }
        let plan = provider.profile.params.get("plan");
        if plan.and_then(|plan| plan.get("server_id")).is_none() {
            return;
        }
        let view = self
            .event_view
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .snapshot
            .clone();
        let Some(view) = view else {
            return;
        };
        let mut others: Vec<_> = view
            .orders
            .iter()
            .filter(|other| {
                other.order_contract == event.order_contract
                    && other.provider == event.provider
                    && other.order != event.order
            })
            .filter(|other| {
                if !view.daughter_orders.contains(&other.order)
                    && !self.daughters.contains_key(&other.release_id)
                {
                    return true;
                }
                view.daughters.iter().any(|facts| {
                    daughter::matches_order(facts, other)
                        && daughter::in_scope(facts, provider.tenant_of(&session))
                        && !facts.deleted
                })
            })
            .collect();
        // The latest use of the machine first, by the chain order of the answers: an order whose
        // attempts failed may follow a later one.
        others.sort_by_key(|other| {
            let mut results = view.results.iter();
            std::cmp::Reverse(results.rposition(|result| {
                result.order == other.order
                    && result.wallet == other.wallet
                    && result.operator == operator
            }))
        });
        let mut replaced = Vec::new();
        for other in others {
            let label = order_label(&other.order_contract, other.order);
            let Ok(found) = provider.plugin.find(&provider.net, &session, &label).await else {
                return;
            };
            let delivered = checked_results(&view, other, inputs, &operator)
                .iter()
                .any(|answer| answer.kind == 0);
            // D5 and R7 clean an ended daughter on their own: that its images are gone says
            // nothing about the older orders.
            let ended = view.daughters.iter().any(|facts| {
                daughter::matches_order(facts, other)
                    && (facts.delete.is_some() || facts.buyer.ended(view.block_time))
            });
            if delivered && !ended && found.image_ids.is_empty() {
                break;
            }
            replaced.push((delivered, found.image_ids));
        }
        // The image that the machine still runs goes only once the next one replaced it.
        let used = match pinned_machine(provider) {
            Some(id) => provider
                .plugin
                .inspect(&provider.net, &session, &id)
                .await
                .ok(),
            None => None,
        };
        let used = used.and_then(|machine| machine.image_id);
        let mut failed = false;
        for (delivered, image_ids) in replaced.iter().rev() {
            if *delivered && failed {
                continue;
            }
            for id in image_ids.iter().filter(|id| used.as_ref() != Some(id)) {
                failed |= provider
                    .plugin
                    .delete_image(&provider.net, &session, id)
                    .await
                    .is_err();
            }
        }
    }

    pub(super) fn reclaimable_order_labels(&self, inputs: &ChainInputs) -> Option<Vec<String>> {
        if self
            .order_worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot_error
            .is_some()
        {
            return None;
        }
        let operator = self.core.owner_account()?;
        let view = {
            let accepted = self.event_view.lock().unwrap_or_else(|e| e.into_inner());
            if !accepted.is_fresh() {
                return None;
            }
            accepted.snapshot.clone()?
        };
        view.prior_sends.as_ref()?;
        if view.daughter_manifest_mismatch || view.operator != Some(operator) {
            return None;
        }
        let mut closed = Vec::new();
        let mut open = std::collections::BTreeSet::new();
        for order in &view.orders {
            let label = order_label(&order.order_contract, order.order);
            if view.daughter_orders.contains(&order.order) {
                let facts = view
                    .daughters
                    .iter()
                    .find(|f| daughter::matches_order(f, order))?;
                if facts.deleted || facts.buyer.ended(view.block_time) {
                    closed.push(label);
                    continue;
                }
            } else if checked_results(&view, order, inputs, &operator)
                .iter()
                .any(|answer| answer.kind == 0)
            {
                closed.push(label);
                continue;
            }
            open.insert(label[..19].to_owned());
        }
        // The adapter truncates digests. Even one open order wins a collision.
        closed.retain(|label| !open.contains(&label[..19]));
        Some(closed)
    }

    #[allow(clippy::too_many_arguments)]
    async fn attempt(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        event: &DeployOrder,
        daughter: Option<&Facts>,
        plan: Option<Value>,
        session_override: Option<Arc<Session>>,
        progress: &std::sync::Mutex<Progress>,
    ) -> (AnswerBody, Option<Arc<Session>>) {
        let (provider, mut session) = match self.console(&event.provider, daughter) {
            Ok((provider, session)) => (provider, session_override.unwrap_or(session)),
            Err(error) => return (failure_body(error.refused()), None),
        };
        progress
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .session = Some(session.clone());
        let image = match daughter {
            Some(_) => self
                .daughters
                .get(&event.release_id)
                .map(|(image, _)| image),
            None => self.releases.get(&event.release_id),
        };
        let Some(image) = image else {
            return (failure_body(Error::not_found().refused()), Some(session));
        };
        if !crate::valid_image(image, &event.release_id) {
            return (failure_body(Error::internal().refused()), Some(session));
        }
        let default = provider
            .profile
            .params
            .get("plan")
            .unwrap_or(&provider.profile.params);
        let mut plan = plan;
        let label = order_label(&event.order_contract, event.order);
        let daughter_locator = if daughter.is_some() {
            let Some(operator) = self.core.owner_account() else {
                return (failure_body(Error::internal()), Some(session));
            };
            let mut locator = [0; 40];
            locator[..32].copy_from_slice(&operator);
            locator[32..].copy_from_slice(&event.order.to_be_bytes());
            Some(locator)
        } else {
            None
        };
        let observer = ConsoleProgress(
            progress,
            cfg!(feature = "test-certificates").then_some((self, inputs)),
        );
        let mut wrong_hosts = 0;
        // One deadline for the whole attempt, also across wrong-host replacements.
        let deadline = Instant::now() + PROVIDER_RESPONSE;
        loop {
            {
                let mut state = progress.lock().unwrap_or_else(|e| e.into_inner());
                if state.ending {
                    return (failure_body(Error::provider()), Some(session));
                }
                state.settled = true;
            }
            observer.record(DeployStep::Request, None, None);
            let deployed = provider.plugin.deploy(
                &provider.net,
                &session,
                image,
                plan.as_ref().unwrap_or(default),
                OrderLabel {
                    digest: &label,
                    daughter_locator,
                },
                &observer,
            );
            let deployed = if daughter.is_some() {
                match tokio::time::timeout_at(deadline, deployed).await {
                    Ok(deployed) => deployed,
                    Err(_) => return release_timed_out(provider, progress).await,
                }
            } else {
                deployed.await
            };
            {
                let mut state = progress.lock().unwrap_or_else(|e| e.into_inner());
                if let Ok(machine) = &deployed {
                    state.settled = true;
                    state.machine_id = machine.machine_id.clone();
                    state.image_id = machine.image_id.clone().unwrap_or_default();
                }
                if state.ending {
                    return (failure_body(Error::provider()), Some(session));
                }
            }
            let machine = match deployed {
                Ok(machine) => machine,
                Err(error) => {
                    #[cfg(feature = "test-certificates")]
                    {
                        let mut progress = progress.lock().unwrap_or_else(|e| e.into_inner());
                        progress.unchanged = wrong_hosts == 0 && error.step == DeployStep::Request;
                    }
                    return (failure_body(Error::deploy(error)), Some(session));
                }
            };
            let machine_id = machine.machine_id.clone();
            let image_id = machine.image_id.clone();
            {
                let mut progress = progress.lock().unwrap_or_else(|error| error.into_inner());
                progress.step = Some(Step::Certify);
                progress.machine_id = machine_id.clone();
                progress.image_id = image_id.clone().unwrap_or_default();
            }
            let at =
                |step, error: Error| error.at(step, Some(machine_id.clone()), image_id.clone());
            if machine_id.is_empty() || image_id.as_deref().is_none_or(str::is_empty) {
                return (
                    failure_body(at("certify", Error::internal())),
                    Some(session),
                );
            }
            // Technical section 22: the first try of the miner comes 90 s after
            // the start.
            tokio::time::sleep(self.first_try()).await;
            let certified = match daughter {
                Some(facts) => {
                    self.certify_ordered_daughter(event, facts, &session, machine, progress)
                        .await
                }
                None => {
                    self.certify(&event.provider, &session, machine, Some(event.release_id))
                        .await
                }
            };
            let result = match certified {
                Err(error) if error.code == "measurement_mismatch" || error.wrong_host => {
                    {
                        let mut state = progress.lock().unwrap_or_else(|e| e.into_inner());
                        state.step = Some(Step::Stop);
                        state.settled = true;
                    }
                    let stopped = provider
                        .plugin
                        .stop_observed(&provider.net, &session, &machine_id, &observer)
                        .await;
                    if stopped.is_ok() {
                        observer.finished();
                    }
                    if stopped.is_err() {
                        Err(at("stop", Error::provider()))
                    } else if observer.finish_requested() || !error.wrong_host {
                        Err(at("certify", error))
                    } else {
                        // Proposed technical section 22.2, wrong host: the stopped
                        // machine and its image are deleted at once, and the attempt
                        // orders a new machine until WRONG_HOST_LIMIT machines failed.
                        for (resource, id) in [
                            (Resource::Machine, machine_id.clone()),
                            (Resource::Image, image_id.clone().unwrap_or_default()),
                        ] {
                            if observer.finish_requested() {
                                return (failure_body(Error::provider()), Some(session));
                            }
                            if delete_resource(provider, &session, resource, &id)
                                .await
                                .is_err()
                            {
                                progress
                                    .lock()
                                    .unwrap_or_else(|error| error.into_inner())
                                    .deletions
                                    .push(OwnedResource {
                                        entry: DeleteFailure {
                                            resource,
                                            resource_id: id,
                                        },
                                        session: session.clone(),
                                    });
                            }
                        }
                        wrong_hosts += 1;
                        if observer.finish_requested() {
                            observer.finished();
                            return (failure_body(Error::provider()), Some(session));
                        }
                        if wrong_hosts < WRONG_HOST_LIMIT {
                            // A new machine, also after a reused one, is ordered
                            // with the provider's current console credential.
                            plan = None;
                            session = match self.console(&event.provider, daughter) {
                                Ok((_, current)) => current,
                                Err(error) => {
                                    return (failure_body(error.refused()), Some(session))
                                }
                            };
                            progress
                                .lock()
                                .unwrap_or_else(|error| error.into_inner())
                                .session = Some(session.clone());
                            if self
                                .may_replace(
                                    chain,
                                    inputs,
                                    event,
                                    daughter,
                                    provider.tenant_of(&session),
                                )
                                .await
                            {
                                continue;
                            }
                        }
                        Err(at(
                            "certify",
                            Error::new(StatusCode::BAD_GATEWAY, "policy_rejected"),
                        ))
                    }
                }
                result => result.map_err(|error| at("certify", error)),
            };
            let body = match result {
                Ok(result) => match serde_json::from_value(result["deploy_cert"].clone()) {
                    Ok(certificate) => AnswerBody::Success {
                        certificate,
                        machine_id,
                        address: result["address"].as_str().unwrap_or_default().to_owned(),
                        image_id: image_id.clone().unwrap_or_default(),
                    },
                    Err(_) => failure_body(at("certify", Error::internal())),
                },
                Err(error) => failure_body(error),
            };
            return (body, Some(session));
        }
    }

    /// Market D5 and GOSH Sandbox §2: a daughter's replacement machine is a new provider
    /// create, so it needs the order's current proved facts to pass the gate; an unknown
    /// read creates nothing. A miner order is replaced as before.
    async fn may_replace(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        event: &DeployOrder,
        daughter: Option<&Facts>,
        tenant: Option<[u8; 32]>,
    ) -> bool {
        if daughter.is_none() {
            return true;
        }
        let Ok(Ok(view)) = self.read_view(chain, inputs).await else {
            return false;
        };
        view.daughters
            .iter()
            .find(|facts| {
                facts.order.order_contract == event.order_contract
                    && facts.order.order == event.order
            })
            .is_some_and(|facts| {
                daughter::gate(facts, event, &self.module_release_id, tenant) == Gate::Start
            })
    }

    /// Certifies the daughter of this order (canon change C5.5) and records its checked Boot.
    async fn certify_ordered_daughter(
        &self,
        event: &DeployOrder,
        facts: &Facts,
        session: &Session,
        machine: tee_miner_provider_api::Machine,
        progress: &std::sync::Mutex<Progress>,
    ) -> Result<Value, Error> {
        let operator = self.core.owner_account().ok_or_else(Error::internal)?;
        let expected = daughter::Expected {
            network: facts.order.network,
            placement: sandbox_records::Placement::Module {
                hosting_profile_sha256: facts.order.hosting_profile_sha256,
                module_operator: operator,
                order: event.order,
                ordering_wallet: facts.order.ordering_wallet,
                provider: facts.order.provider,
            },
            release_id: event.release_id,
            ip: machine.address.parse().map_err(|_| Error::provider())?,
            machine_id_sha256: Sha256::digest(machine.machine_id.as_bytes()).into(),
        };
        let (certified, boot) = self
            .certify_daughter(&event.provider, session, machine, &expected)
            .await?;
        progress
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .boot = boot;
        Ok(certified)
    }

    async fn queue_answer(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        event: &DeployOrder,
        order: &mut Order,
        body: AnswerBody,
        boot: [u8; 32],
    ) -> Result<(), String> {
        // Market D5: "Check effective retirement from the code contract before ... sending
        // fresh delivery under V12", on a fresh read after the attempt; an unknown read holds
        // the signed delivery for the next send.
        let mut send = true;
        if order.daughter.is_some() && matches!(body, AnswerBody::Success { .. }) {
            // The fresh read never goes behind the accepted view (D1).
            let fresh = match self.read_view(chain, inputs).await {
                Ok(Ok(view)) => view
                    .daughters
                    .iter()
                    .find(|facts| {
                        facts.order.order_contract == event.order_contract
                            && facts.order.order == event.order
                    })
                    .cloned(),
                _ => None,
            };
            match fresh.as_ref().map_or(Gate::Pending, |facts| {
                daughter::delivery(facts, &self.module_release_id)
            }) {
                Gate::Start => {}
                Gate::Pending => send = false,
                // "If a release retires without such certification, the module stops
                // delivery."
                Gate::Refused => return Ok(()),
            }
        }
        // TDA2 for a daughter (technical section 22.6): "The Boot hash is zero only in a
        // failed delivery".
        let daughter = order.daughter.as_ref().map(|facts| answer::Daughter {
            order_contract: event.order_contract,
            provider: facts.order.provider,
            release_id: facts.order.release_id,
            generation: facts.order.module_generation,
            mode: 0,
            original_answer_sha256: [0; 32],
            boot_sha256: if matches!(body, AnswerBody::Success { .. }) {
                boot
            } else {
                [0; 32]
            },
        });
        let attempt = next_attempt(order)?;
        let answer = Answer {
            module_pubkey: self.core.signing_pubkey(),
            module_release_id: self.module_release_id,
            wallet: event.wallet,
            order: event.order,
            attempt,
            delete_failures: order
                .deletions
                .iter()
                .take(16)
                .map(|resource| resource.entry.clone())
                .collect(),
            body,
        };
        let envelope = self.sign_answer(inputs, &answer, daughter.as_ref())?;
        let operator = self.core.owner_account().ok_or("no module operator")?;
        let now = Instant::now();
        order.last = Some(DeployResult::from_answer(&envelope, operator)?);
        order.next_attempt = None;
        order.pending = Some(Pending {
            answer: envelope.clone(),
            first_sent: now,
            refused: false,
            stopped: false,
            nonce: None,
        });
        // The same signed answer is retained for D3; a delivery held by the D5 read was not
        // sent, so it goes at a later chain read once the read allows it.
        let sent = match send {
            true => chain.send(inputs.nitro_verifier, envelope).await,
            false => Err(SendFailure::NotExecuted("held by the D5 read".to_owned())),
        };
        if let Some(pending) = &mut order.pending {
            pending.refused = not_executed(&sent);
            pending.nonce = ingress_nonce(&sent);
        }
        Ok(())
    }

    fn sign_answer(
        &self,
        inputs: &ChainInputs,
        answer: &Answer,
        daughter: Option<&answer::Daughter>,
    ) -> Result<DeployAnswer, String> {
        let bytes = match daughter {
            Some(daughter) => answer::encode_daughter(answer, daughter)?,
            None => answer::encode(answer)?,
        };
        Ok(self.signed(inputs, bytes))
    }

    /// `deploy_answer` with the module's Ed25519 signature over SHA-256 of `bytes`.
    fn signed(&self, inputs: &ChainInputs, bytes: Vec<u8>) -> DeployAnswer {
        DeployAnswer {
            nitro_verifier: inputs.nitro_verifier,
            answer_sig: certificate::decode_hex(
                &self.core.sign_digest(&Sha256::digest(&bytes).into()),
            )
            .expect("canonical Ed25519 signature"),
            answer: bytes,
            relay: None,
        }
    }

    async fn retry_deletions(&self, event: &DeployOrder, order: &mut Order) {
        if order
            .next_cleanup
            .is_some_and(|deadline| Instant::now() < deadline)
        {
            return;
        }
        if order.deletions.is_empty() {
            order.next_cleanup = None;
            return;
        }
        let (provider, active) = if let Some(facts) = &order.daughter {
            let Ok((provider, session)) = self.console(&event.provider, Some(facts)) else {
                defer_due(order);
                return;
            };
            (provider, Some(session))
        } else {
            let Some(provider) = self.providers.get(&event.provider) else {
                order.next_cleanup = None;
                return;
            };
            (provider, None)
        };
        let mut remaining = Vec::new();
        for resource in std::mem::take(&mut order.deletions) {
            let session = active.as_ref().unwrap_or(&resource.session);
            let entry = &resource.entry;
            if delete_resource(provider, session, entry.resource, &entry.resource_id)
                .await
                .is_err()
            {
                remaining.push(resource);
            }
        }
        order.deletions = remaining;
        order.next_cleanup = (!order.deletions.is_empty()).then(|| Instant::now() + DEPLOY_RETRY);
    }
}

impl Deployment {
    /// D5: retry discovery at the provider interval until all attempts are proved
    /// terminal and the console confirms the absence of the ended order's resources.
    async fn delete_host(&self, facts: &Facts, order: &mut Order, results: &[&DeployResult]) {
        order.next_attempt = None;
        let now = Instant::now();
        if order.absent || order.next_cleanup.is_some_and(|at| now < at) {
            return;
        }
        if let Ok((provider, session)) = self.console(&facts.order.provider_name, Some(facts)) {
            order.absent = delete_labelled(provider, &session, facts, order, results).await;
        }
        order.next_cleanup = (!order.absent).then(|| ahead(order).unwrap_or(now + DEPLOY_RETRY));
    }

    /// Signed daughter disposal (technical section 22.6, market D5): follows the proved R7
    /// deletion request with cleanup of every order-labelled resource, confirms their
    /// absence and sends TDD1 until R7 completes the deletion.
    async fn dispose(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        facts: &Facts,
        order: &mut Order,
        registration_active: bool,
        results: &[&DeployResult],
    ) -> Result<(), String> {
        if let Some(pending) = &mut order.disposal {
            if pending.refused && registration_active {
                let sent = chain
                    .send(inputs.nitro_verifier, pending.answer.clone())
                    .await;
                pending.refused = not_executed(&sent);
                pending.nonce = ingress_nonce(&sent);
            }
            if answer::decode_disposal(&pending.answer.answer)?.outcome != 1 {
                return Ok(());
            }
        }
        if order
            .next_cleanup
            .is_some_and(|deadline| Instant::now() < deadline)
        {
            return Ok(());
        }
        // The signing module's serving generation at the finalized cleanup checkpoint.
        let Some((_, generation)) = facts
            .serving
            .filter(|(release, _)| *release == self.module_release_id)
        else {
            defer_due(order);
            return Ok(());
        };
        let Some(frozen) = facts.delete else {
            return Ok(());
        };
        // A recorded delivery reconciles the frozen original answer and its exact machine
        // and image; missing or conflicting history leaves the operation pending.
        let (machine_id_sha256, image_id_sha256) = if frozen == [0; 32] {
            ([0; 32], [0; 32])
        } else {
            match original_delivery(facts).map(|answer| answer.body) {
                Some(AnswerBody::Success {
                    machine_id,
                    image_id,
                    ..
                }) if facts.recorded == Some(frozen) => (
                    Sha256::digest(machine_id.as_bytes()).into(),
                    Sha256::digest(image_id.as_bytes()).into(),
                ),
                _ => {
                    defer_due(order);
                    return Ok(());
                }
            }
        };
        let Ok((provider, session)) = self.console(&facts.order.provider_name, Some(facts)) else {
            defer_due(order);
            return Ok(());
        };
        order.cleanup_refused = false;
        order.absent = delete_labelled(provider, &session, facts, order, results).await;
        // Release only this attempt's turn after proving cleanup.
        #[cfg(feature = "test-certificates")]
        if order.absent
            && frozen == [0; 32]
            && order.last.as_ref().is_none_or(|last| last.kind != 0)
        {
            if let Some(started) = order.started.take() {
                let mut last = self
                    .machine_clock(provider)
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                if *last == Some(started) {
                    *last = None;
                }
            }
        }
        order.next_cleanup =
            (!order.absent).then(|| ahead(order).unwrap_or_else(|| Instant::now() + DEPLOY_RETRY));
        // S6: outcome 1 is signed once; the debt stays and is retried.
        if !order.absent && (!order.cleanup_refused || order.disposal.is_some()) {
            return Ok(());
        }
        let statement = answer::Disposal {
            module_pubkey: self.core.signing_pubkey(),
            module_release_id: self.module_release_id,
            module_generation: generation,
            order_contract: facts.order.order_contract,
            ordering_wallet: facts.order.ordering_wallet,
            order: facts.order.order,
            provider: facts.order.provider,
            daughter_release_id: facts.order.release_id,
            delivery_answer_sha256: frozen,
            machine_id_sha256,
            image_id_sha256,
            // Outcome 2 only for an undelivered order whose release retired under K3.
            outcome: match order.absent {
                false => 1,
                true if frozen == [0; 32] && facts.retired => 2,
                true => 0,
            },
        };
        let envelope = self.signed(inputs, answer::encode_disposal(&statement)?);
        let sent = chain.send(inputs.nitro_verifier, envelope.clone()).await;
        order.disposal = Some(Pending::sent(envelope, sent));
        Ok(())
    }
}

impl Deployment {
    /// The V12 historical relay of a refused daughter notification (market D5, V12): sent
    /// while the chain read proves it required, unchanged after a proved refusal (D3).
    async fn relay(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        facts: &Facts,
        order: &mut Order,
        registration_active: bool,
    ) {
        let Some(envelope) = self.relay_answer(inputs, facts) else {
            order.relay = None;
            return;
        };
        let due = order
            .relay
            .as_ref()
            .is_none_or(|pending| pending.answer != envelope || pending.refused);
        if !registration_active || !due {
            return;
        }
        let sent = chain.send(inputs.nitro_verifier, envelope.clone()).await;
        order.relay = Some(Pending::sent(envelope, sent));
    }

    /// V12: "Before signing W1 it verifies the exact original ... original signature and
    /// proved notification outcome, the same operator and immutable order, wallet, case and
    /// resource lineage"; "for `certify` the new K3 transaction must meet both current K3
    /// cutoffs and the original purchase generation"; "for `dispose` it checks the frozen R7
    /// request". The relay keeps the original answer and signature under the current key.
    fn relay_answer(&self, inputs: &ChainInputs, facts: &Facts) -> Option<DeployAnswer> {
        let relay = facts.relay.as_ref()?;
        let o = &facts.order;
        let key = match relay.mode {
            daughter::RelayMode::Certify | daughter::RelayMode::Record => {
                let (answer, d) = answer::decode_daughter(&relay.answer).ok()?;
                let original = d.mode == 0
                    && d.order_contract == o.order_contract
                    && d.provider == o.provider
                    && d.release_id == o.release_id
                    && d.generation == o.module_generation
                    && answer.module_release_id == o.module_release_id
                    && answer.order == o.order
                    && answer.wallet == o.ordering_wallet
                    && matches!(answer.body, AnswerBody::Success { .. })
                    && facts.recorded.is_none();
                let current = relay.mode == daughter::RelayMode::Record
                    || daughter::delivery(facts, &self.module_release_id) == Gate::Start;
                if !original || !current {
                    return None;
                }
                answer.module_pubkey
            }
            daughter::RelayMode::Dispose => {
                let t = answer::decode_disposal(&relay.answer).ok()?;
                let original = t.outcome != 1
                    && t.order_contract == o.order_contract
                    && t.ordering_wallet == o.ordering_wallet
                    && t.order == o.order
                    && t.provider == o.provider
                    && t.daughter_release_id == o.release_id
                    && facts.delete == Some(t.delivery_answer_sha256)
                    && !facts.deleted;
                if !original {
                    return None;
                }
                t.module_pubkey
            }
        };
        let digest = Sha256::digest(&relay.answer);
        ed25519_dalek::VerifyingKey::from_bytes(&key)
            .ok()?
            .verify_strict(
                &digest,
                &ed25519_dalek::Signature::from_bytes(&relay.answer_sig),
            )
            .ok()?;
        Some(DeployAnswer {
            nitro_verifier: inputs.nitro_verifier,
            answer: relay.answer.clone(),
            answer_sig: relay.answer_sig,
            relay: Some((relay.mode.name(), self.core.signing_pubkey())),
        })
    }
}

/// The original signed TDA2 delivery of a recorded daughter: its bytes hash to the R7
/// recorded digest and it is a successful mode 0 answer of exactly this order (C5.8).
fn original_delivery(facts: &Facts) -> Option<Answer> {
    let bytes = facts.delivery.as_ref()?;
    if facts.recorded? != <[u8; 32]>::from(Sha256::digest(bytes)) {
        return None;
    }
    let (answer, d) = answer::decode_daughter(bytes).ok()?;
    let o = &facts.order;
    (d.mode == 0
        && d.order_contract == o.order_contract
        && d.provider == o.provider
        && d.release_id == o.release_id
        && d.generation == o.module_generation
        && answer.order == o.order
        && answer.wallet == o.ordering_wallet
        && matches!(answer.body, AnswerBody::Success { .. }))
    .then_some(answer)
}

/// The `deployed_at` of a DeployCert: the last 8 bytes of its preimage (technical section 22).
fn deployed_at(certificate: &crate::certificate::DeployCert) -> Option<u64> {
    let start = certificate.preimage.len().checked_sub(16)?;
    u64::from_str_radix(certificate.preimage.get(start..)?, 16).ok()
}

fn next_attempt(order: &Order) -> Result<u32, String> {
    order
        .last
        .as_ref()
        .map_or(Some(1), |answer| answer.attempt.checked_add(1))
        .ok_or_else(|| "deployment attempt number exhausted".to_owned())
}

/// D3, G11: a refusal proves the refusal of exactly the answer whose send had its original nonce
/// and destination.
fn explain_refusals(snapshot: &ChainSnapshot, state: &mut OrderState) {
    let in_flight = state
        .orders
        .values_mut()
        .flat_map(|order| [&mut order.pending, &mut order.disposal, &mut order.relay])
        .filter_map(|pending| {
            pending
                .as_mut()
                .filter(|pending| !pending.refused && !pending.stopped)
        });
    for pending in in_flight {
        let refusal = snapshot
            .answer_refusals
            .iter()
            .find(|(nonce, _)| pending.nonce == Some(*nonce));
        if let Some((_, status)) = refusal {
            refuse(pending, *status);
        }
    }
}

/// D4: only a W4 `not_active` for a missing module stamp lets the same answer go again after
/// registration; any other status, the actual V12 outcome included, stops it.
fn refuse(pending: &mut Pending, status: u64) {
    pending.nonce = None;
    if status == NOT_ACTIVE {
        pending.refused = true;
    } else {
        pending.stopped = true;
    }
}

fn checked_results<'a>(
    snapshot: &'a ChainSnapshot,
    event: &DeployOrder,
    inputs: &ChainInputs,
    operator: &[u8; 32],
) -> Vec<&'a DeployResult> {
    snapshot
        .results
        .iter()
        .filter(|result| {
            result.nitro_verifier == inputs.nitro_verifier
                && result.order == event.order
                && result.wallet == event.wallet
                && result.operator == *operator
                && result.valid()
        })
        .collect()
}

impl Progress {
    fn terminal(&self) -> bool {
        self.settled || self.step.is_none()
    }
}

/// R7 freezes new calls. Poll only through the current HTTP response, including
/// receipt recording in that poll. A subsequent inspection sleep belongs to D5.
async fn end_call<F: std::future::Future>(
    progress: &std::sync::Mutex<Progress>,
    mut attempt: std::pin::Pin<&mut F>,
) {
    progress.lock().unwrap_or_else(|e| e.into_inner()).ending = true;
    std::future::poll_fn(|cx| {
        let exchanging = || {
            progress
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .exchanging
        };
        if exchanging() && attempt.as_mut().poll(cx).is_pending() && exchanging() {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
}

/// Account for every attempt, including the locally produced answer before its chain result.
fn recorded_terminal(order: &Order, results: &[&DeployResult]) -> bool {
    if order.unrecorded_attempt {
        return false;
    }
    let mut records: Vec<_> = results.iter().copied().chain(order.last.as_ref()).collect();
    records.sort_unstable_by_key(|result| result.attempt);
    records.dedup();
    // After a restart a failed or missing last result leaves room for a later interrupted
    // attempt. A recorded success closes provisioning for the order.
    if order.startup && records.last().is_none_or(|last| last.kind != 0) {
        return false;
    }
    records.iter().zip(1..).all(|(result, attempt)| {
        result.attempt == attempt
            && match result.kind {
                0 => true,
                1 => {
                    order.drained_timeouts.contains(&result.attempt)
                        && result.code == "provider_timeout"
                        || matches!(result.step, Step::Request | Step::Certify)
                            && !matches!(result.code.as_str(), "internal" | "restarted")
                }
                _ => false,
            }
    })
}

/// Resolve gaps and ambiguous attempt results only through complete provider reconciliation.
async fn cleanup_proved(provider: &crate::Provider, session: &Session, label: &str) -> bool {
    provider
        .plugin
        .order_operation_results(&provider.net, session, label)
        .await
        .is_some_and(|results| {
            results.iter().all(|result| match result {
                ProviderOperationResult::Succeeded
                | ProviderOperationResult::FinalRefusal
                | ProviderOperationResult::NoEffect => true,
                ProviderOperationResult::Unknown => false,
            })
        })
}

/// `PROVIDER_RESPONSE`, or in test builds the interval of a pinned machine, elapsed: release the
/// servers the attempt identified and answer the order with `provider_timeout`, never with a
/// success. A failed deletion stays a deletion debt.
async fn release_timed_out(
    provider: &crate::Provider,
    progress: &std::sync::Mutex<Progress>,
) -> (AnswerBody, Option<Arc<Session>>) {
    let (step, machine_id, image_id, session, ending) = {
        let progress = progress.lock().unwrap_or_else(|error| error.into_inner());
        (
            progress.step.unwrap_or(Step::Request),
            progress.machine_id.clone(),
            progress.image_id.clone(),
            progress.session.clone(),
            progress.ending,
        )
    };
    for (resource, id) in [
        (Resource::Machine, &machine_id),
        (Resource::Image, &image_id),
    ] {
        let Some(session) = session.as_ref().filter(|_| !id.is_empty()) else {
            continue;
        };
        // On the shared machine R7 must inspect the selected image before
        // detaching it. Keep the receipt until that cleanup instead.
        if pinned_machine(provider).is_some() && ending {
            continue;
        }
        if delete_resource(provider, session, resource, id)
            .await
            .is_err()
        {
            progress
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .deletions
                .push(OwnedResource {
                    entry: DeleteFailure {
                        resource,
                        resource_id: id.clone(),
                    },
                    session: session.clone(),
                });
        }
    }
    let body = AnswerBody::Failure {
        code: "provider_timeout".to_owned(),
        step,
        machine_id,
        image_id,
    };
    (body, session)
}

fn add_resource(resources: &mut Vec<OwnedResource>, entry: DeleteFailure, session: Arc<Session>) {
    if !entry.resource_id.is_empty() && !resources.iter().any(|resource| resource.entry == entry) {
        resources.push(OwnedResource { entry, session });
    }
}

/// Keeps the machine and the image of a failed attempt for the next one.
fn keep_failed(order: &mut Order, machine_id: &str, image_id: &str, session: &Arc<Session>) {
    for (resource, id) in [(Resource::Machine, machine_id), (Resource::Image, image_id)] {
        let resource_id = id.to_owned();
        let entry = DeleteFailure {
            resource,
            resource_id,
        };
        add_resource(&mut order.resources, entry, session.clone());
    }
}

fn collect_resources(order: &mut Order, resources: &ConsoleResources, session: Arc<Session>) {
    for (resource, ids) in [
        (Resource::Machine, &resources.machine_ids),
        (Resource::Image, &resources.image_ids),
    ] {
        for id in ids {
            add_resource(
                &mut order.resources,
                DeleteFailure {
                    resource,
                    resource_id: id.clone(),
                },
                session.clone(),
            );
        }
    }
}

fn interrupted_answer(
    resources: &ConsoleResources,
    results: &[&DeployResult],
    latest: Option<&DeployResult>,
) -> Option<(Step, String, String)> {
    let machine = resources.machine_ids.iter().find(|id| {
        !results
            .iter()
            .any(|answer| answer.matches_resource(Resource::Machine, id))
    });
    let image = resources.image_ids.iter().find(|id| {
        !results
            .iter()
            .any(|answer| answer.matches_resource(Resource::Image, id))
    });
    let machine = if let Some(machine) = machine {
        machine.clone()
    } else {
        image?;
        let last = latest?;
        if last.kind != 1
            || last.code == "measurement_mismatch"
            || last.code == "policy_rejected"
            || last.step == Step::Stop
        {
            return None;
        }
        resources
            .machine_ids
            .iter()
            .find(|id| last.matches_resource(Resource::Machine, id))?
            .clone()
    };
    Some((
        if image.is_some() {
            Step::Start
        } else {
            Step::Upload
        },
        machine,
        image.cloned().unwrap_or_default(),
    ))
}

fn failure_body(error: Error) -> AnswerBody {
    let step = match error.step {
        Some("order") => Step::Order,
        Some("upload") => Step::Upload,
        Some("start") => Step::Start,
        Some("certify") => Step::Certify,
        Some("stop") => Step::Stop,
        _ => Step::Request,
    };
    AnswerBody::Failure {
        code: error.code.to_owned(),
        step,
        machine_id: error.machine_id.unwrap_or_default(),
        image_id: error.image_id.unwrap_or_default(),
    }
}

pub fn order_label(order_contract: &[u8; 64], order: u64) -> String {
    let mut digest = Sha256::new();
    digest.update(b"tee-deploy/v1/order\0");
    digest.update(order_contract);
    digest.update(order.to_be_bytes());
    hex::encode(digest.finalize())
}

fn ahead(order: &Order) -> Option<Instant> {
    order.inspect_at.filter(|at| Instant::now() < *at)
}
