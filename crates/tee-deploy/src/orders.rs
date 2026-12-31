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
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::{IpAddr, SocketAddr},
    panic::AssertUnwindSafe,
    sync::Arc,
    time::Duration,
};
use tee_market_api::{wallet_account::WalletAccount, Decode};
use tee_miner_provider_api::{
    daughter_locator, ConsoleResources, DeployProgress, DeployStep, OrderLabel, PluginError,
    Session,
};
use tee_seller::{
    address,
    avm_events::Event,
    daughter_chain::{given_up, RESTARTED},
    sandbox::Rent,
};
use tokio::time::Instant;

/// Market D3: read the event view every five seconds.
pub(crate) const VIEW_INTERVAL: Duration = Duration::from_secs(5);

/// Technical §22.6: count pauses, even when the console asks for a longer one.
#[derive(Default)]
pub(super) struct Pause(Duration);

impl Pause {
    pub(super) fn next(&mut self, step: Duration) -> Duration {
        self.0 = self.0.saturating_add(step);
        self.0.max(tee_deploy_vpsbg::take_retry_after())
    }

    fn deadline(&mut self) -> Instant {
        Instant::now() + self.next(Duration::from_secs(1))
    }
}

/// M D3: the module's W1 ingress lifetime, the seller's existing 300 s (`EXTERNAL_EXPIRE_S`).
pub const INGRESS_LIFETIME_S: u64 = 300;
/// M §3.2 `not_active`: the only refusal status after which D4 sends the same answer again.
pub const NOT_ACTIVE: u64 = 1003;
/// The AVM status of a call that ran out of its receiver reserve (G6): an error of this release.
pub const OUT_OF_FUEL: u64 = 31;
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) missing_shell_units: Option<u128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wallet_status: Option<&'static str>,
    /// The status with which the verifier contract refused the registration of this key (V8).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) registration_refused: Option<u64>,
    /// W1: why the registration of this key stands: the module's wallet itself refused its call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) registration_stopped: Option<&'static str>,
    /// Why the last call of the registration was not sent (`registration::NOT_SENT`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) registration_not_sent: Option<&'static str>,
    snapshot_error: Option<&'static str>,
    wait_error: Option<&'static str>,
    /// Why an order waits for the provider, by its number.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    waiting: BTreeMap<u64, &'static str>,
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
    /// A historical relay adds its mode, original receipt ID and fresh relay signature; absent
    /// for a new answer.
    pub relay: Option<(&'static str, [u8; 32], [u8; 64])>,
}

impl DeployAnswer {
    /// The JSON object of `deploy_answer` (M V12): the signed answer and its signature; a
    /// historical relay adds the receipt and current signature and its `relay` mode.
    pub fn fields(&self) -> String {
        let mut fields = json!({"answer": hex::encode(&self.answer), "answer_sig": hex::encode(self.answer_sig)});
        if let Some((relay, receipt, signature)) = self.relay {
            fields["receipt_id"] = hex::encode(receipt).into();
            fields["relay_sig"] = hex::encode(signature).into();
            fields["relay"] = relay.into();
        }
        fields.sort_all_objects();
        fields.to_string()
    }

    /// The body of `deploy_answer` (M V12): 112 bytes of room for the registration that the module's
    /// wallet writes (W4), then the fields as one ABI `bytes` value.
    pub fn body(&self) -> Vec<u8> {
        let fields = self.fields();
        let mut body = vec![0; tee_market_api::MODULE_REGISTRATION_V2_LEN];
        body.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        body.extend_from_slice(fields.as_bytes());
        body
    }

    /// V12, G6: the verifier's tariff and the funding of the messages that this answer makes it
    /// send: the result to the ordering wallet, the delivery of a daughter through the contract
    /// with the deployer and miner code, or the deletion to the order contract.
    pub(crate) fn funding(&self) -> u128 {
        use tee_market_api::{
            MODULE_TERMINAL_ROUTE, VERIFIER_DELIVERY_CHAIN_FUNDING as DELIVERY,
            VERIFIER_DEPLOY_RESULT_ROUTE as RESULT, VERIFIER_NOTIFY_FUNDING as DELETION,
        };
        let messages = match self.relay {
            Some(("dispose", ..)) => DELETION + MODULE_TERMINAL_ROUTE,
            Some(_) => DELIVERY + MODULE_TERMINAL_ROUTE,
            None => match answer::decode_disposal(&self.answer) {
                Ok(disposal) if disposal.outcome == 1 => 0,
                Ok(_) => DELETION + MODULE_TERMINAL_ROUTE,
                Err(_) => match answer::decode_daughter(&self.answer) {
                    Ok((answer, daughter))
                        if daughter.mode == 0
                            && matches!(answer.body, AnswerBody::Success { .. }) =>
                    {
                        RESULT + DELIVERY + MODULE_TERMINAL_ROUTE
                    }
                    _ => RESULT,
                },
            },
        };
        tee_seller::VERIFIER_CALL_FEE + messages
    }

    /// D2 and W1: arguments encoded for the module wallet's `wallet.send`. The SDK
    /// supplies the outer ABI length. The internal call carries `funding` and the receiver
    /// reserve `fuel`.
    pub fn wallet_arguments(&self, fuel: u128) -> Vec<u8> {
        self.call().wallet_arguments(&self.nitro_verifier, fuel)
    }

    pub(crate) fn call(&self) -> ModuleCall {
        ModuleCall {
            method: "tee.deploy_answer_v2",
            value: self.funding(),
            body: self.body(),
        }
    }
}

/// One call of the module's Wallet to the Nitro verifier contract (W1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleCall {
    pub method: &'static str,
    pub(crate) value: u128,
    /// The call's body with its ABI length.
    pub body: Vec<u8>,
}

impl ModuleCall {
    /// A call with the method's fixed funding (G6).
    pub(crate) fn new(method: &'static str, fields: &[u8]) -> Self {
        Self {
            method,
            value: tee_seller::tariff(tee_seller::method_id(method)),
            body: [&(fields.len() as u32).to_le_bytes()[..], fields].concat(),
        }
    }

    pub(crate) fn wallet_arguments(&self, target: &[u8; 64], fuel: u128) -> Vec<u8> {
        wallet_send_arguments(target, self.method, self.value, fuel, &self.body)
    }

    /// G6: the measured receiver reserve of the call.
    pub(crate) fn fuel(&self) -> u128 {
        tee_market_api::message_fuel(tee_seller::method_id(self.method), &self.body[4..])
    }
}

/// W1 wallet arguments as encoded by the AVM SDK.
pub(crate) fn wallet_send_arguments(
    to: &[u8; 64],
    method: &str,
    value: u128,
    fuel: u128,
    body: &[u8],
) -> Vec<u8> {
    const SHELL: u32 = 2;
    let method_id = tee_seller::method_id(method);
    let mut args = to.to_vec();
    args.extend(method_id.to_le_bytes());
    args.extend(u32::from(value > 0).to_le_bytes());
    if value > 0 {
        args.extend(SHELL.to_le_bytes());
        args.extend(value.to_le_bytes());
    }
    args.extend(fuel.to_le_bytes());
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
    /// W1: finalized operational key and generation of the canonical module Wallet.
    pub module_authority: Option<tee_market_api::wallet_account::WalletAuthorityProof>,
    /// The module wallet's newest challenge that no `verify` has consumed (V3).
    pub challenge: Option<crate::registration::Challenge>,
    /// The nonce and the result of the wallet's newest `verify` since its key and its challenge
    /// (V5).
    pub verified: Option<([u8; 32], u64)>,
    /// The operator of the module wallet's own `tee.module.active_v2` (W3).
    pub operator: Option<[u8; 32]>,
    /// The newest block that this read brought (P10).
    pub block_height: u64,
    /// The time of that block, the chain time of this read (D1).
    pub block_time: u64,
    /// D2: the module wallet cannot pay the next delivery from its current balance.
    pub module_shortfall: bool,
    /// D2: a miner answer only pays for the result to the buyer.
    pub miner_shortfall: bool,
    /// The events of this complete read; a later complete read holds no fewer.
    pub event_count: usize,
    /// The orders from before the end of the events that no Block Manager which answers has now:
    /// each can be over (3.1).
    pub held: std::collections::BTreeSet<u64>,
    /// The original W1 ingress nonce and the status of each module wallet's
    /// `tee.call.failed{to, nonce, status}` with `to` = the Nitro verifier contract (G11): each
    /// proves the refusal of exactly the answer sent with that nonce (D3).
    pub answer_refusals: Vec<(u64, u64)>,
    /// The refused calls of the Nitro verifier contract and of K3 (G11) that no read of the
    /// daughter facts has seen yet (V12).
    pub refused_calls: Vec<RefusedCall>,
    /// W3, V8: Wallet, operator and attested key from module activations.
    /// A restart can reuse the same address and change its operational key.
    pub prior_module_wallets: Vec<([u8; 64], [u8; 32], [u8; 32])>,
    /// The executed `deploy_answer` sends of those wallets (`prior_send`); `None` when that
    /// complete history cannot be established (D3).
    pub prior_sends: Option<Vec<PriorSend>>,
    /// `challenge_s` of the Nitro verifier contract's latest valid
    /// `tee.verifier.times` (D1, V11).
    pub challenge_s: Option<u32>,
    /// The module release of the latest `tee.release.added` (K3).
    pub module_release: Option<[u8; 32]>,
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
    /// Every R2 order number from the order contract, including those whose signed
    /// opening cannot yet be verified. Such orders cannot fall through to miner console work.
    pub daughter_orders: BTreeSet<u64>,
    /// The time of the newest success that the Nitro verifier contract accepted of an operator for
    /// one order number (V12).
    pub succeeded_at: BTreeMap<([u8; 32], u64), u64>,
    /// The delivered miner orders whose wallet never ran the success and can run it now (W6,
    /// `unreceived`).
    pub unreceived: BTreeSet<u64>,
}

/// W6, D3: the delivered miner orders of `operator` in `snapshot` whose wallet still waits for them
/// although a transaction ran on it after the newest success: it could not pay its storage rent, so
/// it ran nothing. Only a wallet whose SHELL now pays its rent up to the end of an ingress lifetime
/// is given. `data` and `funds` read an account now; a failed read shows nothing. `received` holds
/// the orders whose wallet waits no longer, which need no other read.
pub(crate) async fn unreceived<D, F>(
    snapshot: &ChainSnapshot,
    operator: [u8; 32],
    order_contract: &[u8; 64],
    received: &mut BTreeSet<u64>,
    data: impl Fn([u8; 64]) -> D,
    funds: impl Fn([u8; 64]) -> F,
) -> BTreeSet<u64>
where
    D: Future<Output = Option<Vec<u8>>>,
    F: Future<Output = Option<(u128, Rent)>>,
{
    // W1: a wallet waits for no more than one miner order, its newest.
    let mut newest = BTreeMap::new();
    for event in &snapshot.orders {
        if event.order_contract == *order_contract
            && !snapshot.daughter_orders.contains(&event.order)
        {
            let order = newest.entry(event.wallet).or_insert(event.order);
            *order = event.order.max(*order);
        }
    }
    let mut unreceived = BTreeSet::new();
    for (wallet, order) in newest {
        let Some(&succeeded_at) = snapshot.succeeded_at.get(&(operator, order)) else {
            continue;
        };
        if received.contains(&order) {
            continue;
        }
        let Some(state) = data(wallet).await else {
            continue;
        };
        let pending = match WalletAccount::from_bytes(&state) {
            Ok(WalletAccount::MultisigWallet(account, _)) => account.pending_deployment,
            _ => None,
        }
        .filter(|pending| pending.destination.0 == *order_contract);
        match pending.map(|pending| pending.order) {
            Some(Some(number)) if number == order => {}
            // The callback that numbers the order has not come yet.
            Some(None) => continue,
            _ => {
                received.insert(order);
                continue;
            }
        }
        let Some((shell, rent)) = funds(wallet).await else {
            continue;
        };
        let until = snapshot.block_time + INGRESS_LIFETIME_S;
        if u64::from(rent.last_paid) > succeeded_at
            && !rent.frozen
            && rent.owed(until).is_some_and(|owed| owed <= shell)
        {
            unreceived.insert(order);
        }
    }
    unreceived
}

/// G11: an internal call of `source` that `to` refused, with the `ticket` that its `tee.call.sent`
/// has too and the time of the event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusedCall {
    pub source: [u8; 64],
    pub to: [u8; 64],
    pub method: u64,
    pub ticket: u64,
    pub at: u64,
}

/// A successful recheck answer the order worker sends once (D2): a TDA1 with order 0, or a
/// mode 1 TDA2 with the original order (technical section 22.6). The worker fills the address of
/// its body: only the chain names the key of `wallet`.
pub(crate) struct Recheck {
    wallet: [u8; 64],
    order: u64,
    address: SocketAddr,
    body: AnswerBody,
    daughter: Option<answer::Daughter>,
}

/// One executed `deploy_answer` send of an earlier module wallet (M D3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriorSend {
    /// The operator of the wallet's `tee.module.active_v2`.
    pub operator: [u8; 32],
    /// The digest of the answer that the verifier accepted and this send carries, with its V12
    /// `relay` mode if the send is a historical relay; `None` while no event shows it.
    pub answer: Option<([u8; 32], Option<daughter::RelayMode>)>,
    /// The status of the same wallet's `tee.call.failed{to, nonce, status}` with this send's nonce.
    pub refusal: Option<u64>,
}

/// W1 records the hash of the unmodified call body. The accepted answer is
/// recoverable from the verifier's numbered parts. An earlier enclave's relay
/// signature cannot be reconstructed from its public key.
pub(crate) fn sent_body(
    sent: &DeployAnswer,
    mode: Option<daughter::RelayMode>,
) -> ([u8; 32], ([u8; 32], Option<daughter::RelayMode>)) {
    (
        Sha256::digest(sent.body()).into(),
        (Sha256::digest(&sent.answer).into(), mode),
    )
}

/// The `deploy_answer` send of a `tee.wallet.sent{body_sha256, method, nonce, to, value}` of
/// `wallet` (M D3, W1): `None` for another event, target or method. `refusals` are the nonces and
/// statuses of the wallet's `tee.call.failed`, `known` the bodies of `sent_body`.
pub(crate) fn prior_send(
    event: &Event,
    wallet: &[u8; 64],
    nitro_verifier: &[u8; 64],
    operator: [u8; 32],
    refusals: &[(u64, u64)],
    known: &BTreeMap<[u8; 32], ([u8; 32], Option<daughter::RelayMode>)>,
) -> Option<PriorSend> {
    let to = hex::encode(nitro_verifier);
    if event.event_name != "tee.wallet.sent"
        || [&event.src_dapp_id[..], &event.src_account[..]].concat() != hex::encode(wallet)
        || event.field("to", "address")? != format!("{}:{}", &to[..64], &to[64..])
        || event.field("method", "u64")?
            != tee_seller::method_id("tee.deploy_answer_v2").to_string()
    {
        return None;
    }
    let nonce: u64 = event.field("nonce", "u64")?.parse().ok()?;
    let body = hex::decode(event.field("body_sha256", "data")?).ok()?;
    let refusal = refusals.iter().find(|(refused, _)| *refused == nonce);
    Some(PriorSend {
        operator,
        answer: known.get(&body[..]).copied(),
        refusal: refusal.map(|(_, status)| *status),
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
    #[cfg(test)]
    pub(crate) fn accept_wallet_fixture(&mut self, inputs: &ChainInputs, snapshot: &ChainSnapshot) {
        self.snapshot = Some(Arc::new(snapshot.clone()));
        self.inputs = Some(inputs.clone());
    }

    pub(crate) fn accepted(&self) -> Option<Arc<ChainSnapshot>> {
        self.snapshot.clone()
    }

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

    pub fn shared(&self) -> tee_market_api::Shared {
        tee_market_api::k1::shared_from_init(
            &self.code_store[..32].try_into().expect("network prefix"),
            self.package_ids.as_ref(),
        )
        .expect("validated market packages")
    }

    pub fn wallet_of(&self, id: &[u8; 32]) -> [u8; 64] {
        tee_market_api::k1::wallet(&self.shared(), id).0
    }

    /// The operator multisig reserves deployment nonce zero for its module.
    pub fn module_id(&self) -> [u8; 32] {
        tee_market_api::wallet_account::multisig_identity(
            tee_market_api::k1::multisig(&self.shared()),
            &[0; 32],
            false,
        )
    }

    pub fn order_key(
        &self,
        wallet: &[u8; 64],
        placed: &str,
        updates: &[(String, Event)],
    ) -> Option<[u8; 32]> {
        let proof = updates
            .iter()
            .filter(|(at, _)| at.as_str() < placed)
            .filter_map(|(_, event)| self.authority(wallet, event))
            .max_by_key(|p| p.generation)?;
        (proof.operational_key != [0; 32]).then_some(proof.operational_key)
    }

    pub fn authority(
        &self,
        wallet: &[u8; 64],
        event: &Event,
    ) -> Option<tee_market_api::wallet_account::WalletAuthorityProof> {
        use tee_market_api::wallet_account::{WalletAuthorityProof, OPERATIONAL_KEY_EVENT};
        if event.kind != "EXTERNAL"
            || event.event_name != OPERATIONAL_KEY_EVENT
            || event.src_dapp_id != hex::encode(&wallet[..32])
            || event.src_account != hex::encode(&wallet[32..])
            || event.field("version", "u64")? != "1"
        {
            return None;
        }
        let data = |name| {
            hex::decode(event.field(name, "data")?)
                .ok()?
                .try_into()
                .ok()
        };
        let owner = event.field("owner", "address")?.replace(':', "");
        let proof = WalletAuthorityProof {
            wallet_id: data("wallet_id")?,
            owner: tee_market_api::Address(hex::decode(owner).ok()?.try_into().ok()?),
            deployment_nonce: data("deployment_nonce")?,
            migrate_boosts: match event.field("migrate_boosts", "u64")? {
                "0" => false,
                "1" => true,
                _ => return None,
            },
            operational_key: data("operational_key")?,
            generation: event.field("generation", "u64")?.parse().ok()?,
        };
        (proof.canonical_wallet(&self.shared())?.0 == *wallet).then_some(proof)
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
    /// The Ed25519 key of the K1 `wallet`, to which the address in its answer is encrypted
    /// (technical section 22.6); `None` for a wallet without one.
    async fn wallet_key(&self, wallet: &[u8; 64], order: u64) -> Result<Option<[u8; 32]>, String>;
    /// M 3.1: a network view reads per block while a sent answer awaits its effect.
    fn waiting_for_effect(&self, _waiting: bool) {}
    /// `Ok` holds the original W1 ingress nonce of the consumed input when known (G11).
    /// D3 still reads the committed wallet and verifier results. A transport observation
    /// keeps the original nonce when known so a proved refusal can identify the exact W1.
    async fn send(
        &self,
        target: [u8; 64],
        answer: DeployAnswer,
    ) -> Result<Option<u64>, SendFailure>;
    /// V8: sends a call of the module's own registration, as `send` an answer.
    async fn register(&self, _call: &ModuleCall) -> Result<Option<u64>, SendFailure> {
        Err(SendFailure::NotExecuted("no module Wallet".into()))
    }
    /// D3: whether the chain itself shows that the module wallet's call `nonce` to the Nitro
    /// verifier did not run and never can. Silence shows nothing.
    /// W1, P19: whether the module's Wallet itself refused this call, by its finalized state.
    async fn wallet_refused(&self, _call: &ModuleCall) -> Result<bool, String> {
        Ok(false)
    }
    async fn never_ran(&self, _nonce: u64) -> Result<bool, String> {
        Ok(false)
    }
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

pub(crate) fn ingress_nonce(sent: &Result<Option<u64>, SendFailure>) -> Option<u64> {
    match sent {
        Ok(nonce) | Err(SendFailure::Unknown(_, nonce)) => *nonce,
        Err(SendFailure::NotExecuted(_)) => None,
    }
}

#[derive(Default)]
pub(crate) struct OrderState {
    snapshot_seen: bool,
    orders: BTreeMap<([u8; 64], u64), Order>,
    /// Test builds: when this process began to serve the orders.
    #[cfg(feature = "test-certificates")]
    serving: Option<Instant>,
    /// Test builds: when the last pass over the orders began.
    #[cfg(feature = "test-certificates")]
    pass: Option<Instant>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ConsoleQueue {
    Order([u8; 64], u64),
    Pinned(String),
    /// Test builds on a network: the orders of a provider take turns (`occupied`).
    #[cfg(feature = "test-certificates")]
    Provider(String),
}

impl OrderState {
    fn waiting_for_effect(&self) -> bool {
        self.orders
            .values()
            .flat_map(|order| [&order.pending, &order.disposal, &order.relay])
            .flatten()
            .any(|pending| !pending.refused && !pending.stopped)
    }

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

/// The R2 locator of an operator's order, which the launch data of its machine name (GOSH Sandbox
/// Extensions X14).
pub(crate) fn locator(operator: &[u8; 32], order: u64) -> [u8; 40] {
    let mut locator = [0; 40];
    locator[..32].copy_from_slice(operator);
    locator[32..].copy_from_slice(&order.to_be_bytes());
    locator
}

/// Technical section 22.6 `address`: the box for the wallet's `key`, empty without one.
pub(crate) fn sealed(key: Option<[u8; 32]>, wallet: &[u8; 64], address: SocketAddr) -> Vec<u8> {
    key.and_then(|key| address::seal(&key, address::ANSWER, wallet, address))
        .map_or_else(Vec::new, |sealed| sealed.to_vec())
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

/// Keep a due operation pending while a prerequisite for its next question is missing.
fn defer_due(order: &mut Order) {
    let now = Instant::now();
    if order.next_attempt.is_some_and(|at| at <= now) {
        order.next_attempt = Some(order.questions.deadline());
    }
    if order.next_cleanup.is_some_and(|at| at <= now) {
        order.next_cleanup = Some(order.cleanup.deadline());
    }
}

/// Providers, VPSBG: a new random port for each installation.
pub(crate) fn installation_port() -> u16 {
    let ports = u32::from(daughter_locator::LAST_PORT - daughter_locator::FIRST_PORT) + 1;
    daughter_locator::FIRST_PORT + (OsRng.next_u32() % ports) as u16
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
/// locked machine, a request to try again later and an answer that the resource is gone are none.
fn definitive_refusal(error: &PluginError) -> bool {
    matches!(error, PluginError::Provider(status @ 400..=499) if ![404, 408, 409, 423, 429].contains(status))
}

/// Adds what the recorded delivery names, what the accepted answers to an undelivered order name
/// (T §22.6) and what the attempts left, except those whose absence the console already confirmed.
fn add_known(found: &mut ConsoleResources, facts: &Facts, order: &Order) {
    let mut add = |resource, id: &String| {
        let ids = match resource {
            Resource::Machine => &mut found.machine_ids,
            Resource::Image => &mut found.image_ids,
        };
        if !id.is_empty() && !ids.contains(id) && !order.gone.contains(&(resource, id.clone())) {
            ids.push(id.clone());
        }
    };
    let undelivered = facts.undelivered.iter();
    let undelivered = undelivered.filter_map(|bytes| Some(answer::decode_daughter(bytes).ok()?.0));
    for answer in original_delivery(facts).into_iter().chain(undelivered) {
        let (AnswerBody::Success {
            machine_id,
            image_id,
            ..
        }
        | AnswerBody::Failure {
            machine_id,
            image_id,
            ..
        }) = &answer.body;
        add(Resource::Machine, machine_id);
        add(Resource::Image, image_id);
        for left in &answer.delete_failures {
            add(left.resource, &left.resource_id);
        }
    }
    for left in order.resources.iter().chain(&order.deletions) {
        add(left.entry.resource, &left.entry.resource_id);
    }
}

/// D5 and R7: deletes everything that the console shows under the label of an ended order and
/// says whether a complete listing then shows nothing. Everything is read again on each pass, so a
/// restart changes nothing.
async fn delete_labelled(
    provider: &crate::Provider,
    session: &Session,
    facts: &Facts,
    order: &mut Order,
    observer: &ConsoleProgress<'_>,
) -> bool {
    order.cleanup_refused = false;
    let label = order_label(&facts.order.order_contract, facts.order.order);
    let (plugin, net) = (&provider.plugin, &provider.net);
    let pinned = pinned_machine(provider);
    // Test builds: a locked machine still carries out a change, perhaps one of this order.
    if let Some(id) = &pinned {
        if let Err(error) = plugin.check_reuse(net, session, id).await {
            let locked = "the provider keeps the machine locked";
            observer.waiting(error.is_locked().then_some(locked).or(Some(NO_ANSWER)));
            return false;
        }
    }
    let Ok(mut found) = plugin.find(net, session, &label).await else {
        observer.waiting(Some(NO_ANSWER));
        return false;
    };
    // Test builds: the pinned existing machine is never deleted, also when its own name is the
    // label of the order that once bought it. Its stop detaches the image, and only the order
    // whose image it runs may stop it; the console deletes no image that a machine still uses.
    let empty = |found: &ConsoleResources| {
        let mut machines = found.machine_ids.iter();
        found.image_ids.is_empty() && machines.all(|id| pinned.as_ref() == Some(id))
    };
    // S6: a listing alone certifies no absence, so a TDD1 also needs the confirmed deletion of
    // every machine and image that the module knows by its ID.
    // The local receipt may precede the listing.
    if facts.delete.is_some() || facts.recorded.is_none() {
        add_known(&mut found, facts, order);
    }
    if empty(&found) {
        return true;
    }
    if let Some(id) = pinned.as_ref().filter(|_| !found.image_ids.is_empty()) {
        let Ok(machine) = plugin.inspect(net, session, id).await else {
            observer.waiting(Some(NO_ANSWER));
            return false;
        };
        let runs = |image| found.image_ids.contains(&image);
        if machine.image_id.is_some_and(runs)
            && plugin
                .stop_observed(net, session, id, observer)
                .await
                .is_err()
        {
            observer.waiting(Some("the provider did not stop the machine"));
            return false;
        }
    }
    let machines = found.machine_ids.iter().map(|id| (Resource::Machine, id));
    let images = found.image_ids.iter().map(|id| (Resource::Image, id));
    // A failed deletion stays due and holds back no other one. A machine that is left may still use
    // an image, so then only a machine's refusal is definitive; test builds: so may the pinned one.
    let (mut failed, mut in_use) = (false, pinned.is_some());
    for (resource, id) in machines.chain(images) {
        match delete_resource(provider, session, resource, id).await {
            Ok(()) => order.gone.push((resource, id.clone())),
            Err(error) => {
                failed = true;
                let machine = pinned.is_none() && resource == Resource::Machine;
                order.cleanup_refused |= (machine || !in_use) && definitive_refusal(&error);
                in_use |= machine;
            }
        }
    }
    let gone = !failed
        && plugin
            .find(net, session, &label)
            .await
            .is_ok_and(|left| empty(&left));
    observer.waiting((!gone).then_some("the provider has not deleted everything of the order"));
    gone
}

#[derive(Default)]
struct Order {
    startup: bool,
    initialized: bool,
    completed: bool,
    last: Option<DeployResult>,
    /// The console did not answer whether it took the machine order of the last attempt.
    unanswered: bool,
    /// The cleanup of the ended order began.
    ended: bool,
    pending: Option<Pending>,
    questions: Pause,
    next_attempt: Option<Instant>,
    resources: Vec<OwnedResource>,
    deletions: Vec<OwnedResource>,
    cleanup: Pause,
    next_cleanup: Option<Instant>,
    previous_session: Option<Arc<Session>>,
    /// The proved daughter facts of this order in the current view.
    daughter: Option<Facts>,
    /// The signed TDD1 until R7 completes the deletion. Outcome 1 leaves the cleanup due.
    disposal: Option<Pending>,
    /// The provider definitively refused a deletion of the last cleanup (S6).
    cleanup_refused: bool,
    /// What the cleanup of this daughter deleted with the console's confirmation of its absence.
    gone: Vec<(Resource, String)>,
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
    /// The last cleanup of this daughter ended with a complete listing without its resources.
    absent: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MachineWait {
    #[cfg(feature = "test-certificates")]
    Until(Instant),
    // A finalized buyer or disposal event can change the wait.
    #[cfg(feature = "test-certificates")]
    Chain,
}

impl Order {
    /// The first cleanup of an ended order waits for no earlier retry.
    fn end(&mut self) {
        if !std::mem::replace(&mut self.ended, true) {
            self.next_cleanup = None;
            self.cleanup = Pause::default();
        }
    }

    /// When the cleanup goes on.
    fn next_pass(&mut self) -> Option<Instant> {
        (!self.absent).then(|| self.cleanup.deadline())
    }

    /// Whether a daughter gets no further attempt, the last one included before the chain has its
    /// answer (market D4).
    fn given_up(&self, results: &[&DeployResult]) -> bool {
        given_up(failures(results.iter().copied().chain(self.last.as_ref())))
    }
}

fn previous_failure<'a>(results: &[&'a DeployResult]) -> Option<&'a DeployResult> {
    results
        .iter()
        .copied()
        .filter(|r| r.kind == 1 && r.code != RESTARTED)
        .max_by_key(|r| r.attempt)
}

// D4 compares the signed step and reason, never a resource ID. Only a
// provider answer or a definite machine failure can end a rental by repetition.
fn attempt_failure(error: Error, daughter: bool, previous: Option<&DeployResult>) -> AnswerBody {
    // The adapter supplies a reason for an answered refusal, and the verifier
    // distinguishes a measured mismatch. A bare transport or local error proves neither.
    let definite = error.code == Error::mismatch().code
        || (error.code == Error::provider().code && error.reason.is_some());
    let mut body = failure_body(error, daughter);
    if daughter && definite {
        if let AnswerBody::Failure { step, code, .. } = &mut body {
            if previous.is_some_and(|last| last.step == *step && last.code == *code) {
                *code = format!("repeat_{code}");
            }
        }
    }
    body
}

/// The attempts that failed, with their codes.
fn failures<'a>(
    results: impl Iterator<Item = &'a DeployResult>,
) -> impl Iterator<Item = (u64, &'a str)> {
    let failed = results.filter(|result| result.kind == 1);
    failed.map(|result| (u64::from(result.attempt), result.code.as_str()))
}

struct Pending {
    answer: DeployAnswer,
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
        Pending {
            answer,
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
    ending: bool,
    /// No change is open at the console.
    settled: bool,
    /// `settled` before the change sent last.
    before: bool,
    step: Option<Step>,
    machine_id: String,
    image_id: String,
    session: Option<Arc<Session>>,
    /// The console did not answer whether it took the machine order.
    unanswered: bool,
    /// Test builds: the console refused the attempt before the first change of a machine.
    #[cfg(feature = "test-certificates")]
    unchanged: bool,
    /// Failed deletions of this attempt's wrong-host machines and images, each
    /// with the session of the account that owns it.
    deletions: Vec<OwnedResource>,
    /// The checked Boot of a certified daughter.
    boot: [u8; 32],
}

const NO_ANSWER: &str = "the provider does not answer";

struct ConsoleProgress<'a> {
    state: &'a std::sync::Mutex<Progress>,
    module: &'a Deployment,
    /// `None` in a cleanup, which reclaims nothing.
    inputs: Option<&'a ChainInputs>,
    order: u64,
}

impl ConsoleProgress<'_> {
    fn state(&self) -> std::sync::MutexGuard<'_, Progress> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl DeployProgress for ConsoleProgress<'_> {
    fn reclaimable_order_labels(&self) -> Option<Vec<String>> {
        self.module.reclaimable_order_labels(self.inputs?)
    }

    fn finish_requested(&self) -> bool {
        self.state().ending
    }

    fn changing(&self) {
        let mut state = self.state();
        state.before = state.settled;
        state.settled = false;
    }

    fn refused(&self) {
        let mut state = self.state();
        state.settled = state.before;
    }

    fn waiting(&self, reason: Option<&'static str>) {
        self.module.waits_for(self.order, reason);
    }

    fn finished(&self) {
        self.state().settled = true;
    }

    fn record(&self, step: DeployStep, machine_id: Option<&str>, image_id: Option<&str>) {
        let mut progress = self.state();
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
        let result = self
            .process_view(chain, inputs, snapshot, &mut state, None)
            .await;
        chain.waiting_for_effect(state.waiting_for_effect());
        result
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
        if self.wallet_deploy.get().is_some() {
            read.module_authority = read
                .module_authority
                .filter(|p| p.operational_key == self.core.signing_pubkey());
            let current = read.module_authority.is_some();
            read.registration_active &= current;
            let status = if !current {
                Some("waiting for the operator to install this start's operational key")
            } else if !read.registration_active {
                Some("waiting for registration of the installed key")
            } else {
                None
            };
            let mut worker = self.order_worker.lock().unwrap_or_else(|e| e.into_inner());
            if worker.wallet_status != status {
                if let Some(reason) = status {
                    eprintln!("tee-deploy: {reason}");
                }
                worker.wallet_status = status;
            }
        }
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
        // K4, T §15: the current selection applies its opening from the executable
        // of the network, else of the package, with no historical notice; without a matching
        // `nitro` opening the view is refused and no order is answered.
        if let Some(code_hash) = read.nitro_selection {
            let known = self.network_openings.lock();
            let known = known.unwrap_or_else(|error| error.into_inner());
            let opening = known
                .get(&code_hash)
                .or_else(|| self.verifier_openings.get(&code_hash))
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
        self.registration_due.notify_one();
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

    /// The module operator's one paid order that delivered this machine and its wallet; `None`
    /// for incomplete or ambiguous lineage after identical successes are deduplicated (T §22,
    /// `POST /v1/recheck`).
    pub(crate) fn delivered_to(&self, provider: &str, machine_id: &str) -> Option<(u64, [u8; 64])> {
        let operator = self.core.owner_account()?;
        let view = self
            .event_view
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let (snapshot, inputs) = (view.snapshot.as_ref()?, view.inputs.as_ref()?);
        let order_contract = inputs.order_contract(&operator);
        let mut successes: Vec<&DeployResult> = Vec::new();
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
                // Identical successes are one, and so is a later attempt of the same order that
                // certified the delivered machine again (W6); different ones are ambiguous lineage.
                let one = |earlier: &&DeployResult| {
                    *earlier == result
                        || earlier.order == result.order
                            && earlier.attempt != result.attempt
                            && earlier.image_id_sha256 == result.image_id_sha256
                };
                if !successes.iter().all(one) {
                    return None;
                }
                successes.push(result);
            }
        }
        let delivered = successes.first()?;
        Some((delivered.order, delivered.wallet))
    }

    // The buyer or R7 ended the order. The worker and its event follower share the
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
                        && (facts.delete.is_some()
                            || facts.deleted
                            || facts.buyer.ended(snapshot.block_time)
                            || (facts.recorded.is_none()
                                && facts.buyer.expired_before_delivery(snapshot.block_time)))
                })
            })
            .cloned()
    }

    async fn wait_for_disposal(&self, event: &DeployOrder) {
        while self.disposal_view(event).is_none() {
            self.view_changed.notified().await;
        }
    }

    /// Every order proceeds by itself (D4). Only a pinned machine serves its orders in turn, also
    /// under several profiles.
    fn console_queue(&self, event: &DeployOrder) -> ConsoleQueue {
        match self.providers.get(&event.provider).and_then(pinned_machine) {
            Some(id) => ConsoleQueue::Pinned(id),
            #[cfg(feature = "test-certificates")]
            None if self.on_network() => ConsoleQueue::Provider(event.provider.clone()),
            None => ConsoleQueue::Order(event.order_contract, event.order),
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
        let Some(operator) = self.core.owner_account() else {
            return Ok(());
        };
        let order_contract = inputs.order_contract(&operator);
        state
            .orders
            .retain(|(address, _), _| *address == order_contract);
        // Keep one serial pass per queue. A busy pass owns its orders until
        // completion and catches up from the newest accepted view afterwards.
        let mut running = FuturesUnordered::new();
        let mut busy = std::collections::BTreeSet::new();
        let mut failure = None;
        let mut reading_due = false;
        loop {
            let mut groups = BTreeMap::new();
            for event in &snapshot.orders {
                let queue = self.console_queue(event);
                if event.order_contract != order_contract || busy.contains(&queue) {
                    continue;
                }
                let (events, group): &mut (Vec<DeployOrder>, OrderState) =
                    groups.entry(queue).or_default();
                events.push(event.clone());
                let key = (order_contract, event.order);
                if let Some(order) = state.orders.remove(&key) {
                    group.orders.insert(key, order);
                }
            }
            for (queue, (events, mut group)) in groups {
                busy.insert(queue.clone());
                #[cfg(feature = "test-certificates")]
                {
                    group.serving = state.serving;
                    group.pass = state.pass;
                }
                let view = snapshot.clone();
                let owner = &operator;
                running.push(async move {
                    let result = self
                        .process_queue(chain, inputs, owner, &view, events, &mut group)
                        .await;
                    (queue, group, view, result)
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
                    Some((queue, group, view, result)) = running.next() => {
                        state.orders.extend(group.orders);
                        busy.remove(&queue);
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

    async fn process_queue(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        operator: &[u8; 32],
        snapshot: &ChainSnapshot,
        events: Vec<DeployOrder>,
        state: &mut OrderState,
    ) -> Result<(), String> {
        explain_refusals(snapshot, state);
        explain_silence(chain, state).await;
        // Test builds: orders take turns on a pinned machine as they came (`Order::turn`), after
        // the work left for the delivered and the ended ones.
        #[cfg(feature = "test-certificates")]
        let events = {
            let now = Instant::now();
            // An order that only this pass reads may have come during the whole pass before.
            let came = state.pass.replace(now).unwrap_or(now);
            let mut events = events;
            events.sort_by_key(|event| {
                pinned_machine(self.providers.get(&event.provider)?)?;
                let key = (event.order_contract, event.order);
                let order = state.orders.entry(key).or_default();
                let turn = *order.turn.get_or_insert(came);
                let delivered = order.last.as_ref().is_some_and(|last| last.kind == 0);
                let ended = snapshot.daughters.iter().any(|facts| {
                    daughter::matches_order(facts, event)
                        && (facts.delete.is_some() || facts.buyer.ended(snapshot.block_time))
                });
                (!delivered && !ended).then_some(turn)
            });
            events
        };
        for event in &events {
            let key = (event.order_contract, event.order);
            let mut order = state.orders.remove(&key).unwrap_or_default();
            order.waits = self.occupied(inputs, operator, snapshot, state, event);
            let disposal = self.disposal_view(event);
            let current = disposal.as_deref().unwrap_or(snapshot);
            let mut result = tee_deploy_vpsbg::with_retry_after(
                self.process_order(chain, inputs, operator, current, event, &mut order),
            )
            .await;
            // A request accepted during provisioning goes through the same D5
            // reconciliation and signed disposal as a request seen on restart.
            if disposal.is_none() && order.daughter.is_some() {
                if let Some(latest) = self.disposal_view(event) {
                    result = tee_deploy_vpsbg::with_retry_after(
                        self.process_order(chain, inputs, operator, &latest, event, &mut order),
                    )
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
        tokio::select! {
            ended = self.serve_orders(chain.as_ref(), &inputs) => ended,
            never = self.keep_registered(chain.as_ref(), &inputs) => match never {},
        }
    }

    async fn serve_orders(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
    ) -> Result<(), String> {
        loop {
            self.send_rechecks(chain, inputs).await;
            let mut followed = false;
            let processed = {
                let mut state = self.orders.lock().await;
                match self.read_view(chain, inputs).await {
                    Ok(Ok(snapshot)) => {
                        let (publish, updates) = tokio::sync::watch::channel(snapshot.clone());
                        tokio::select! {
                            biased;
                            processed = self.process_view(
                                chain,
                                inputs,
                                snapshot,
                                &mut state,
                                Some(updates),
                            ) => processed,
                            ended = self.follow_view(chain, inputs, &mut followed, publish) => {
                                return Err(ended.to_owned());
                            }
                        }
                    }
                    Ok(Err(ended)) => return Err(ended.to_owned()),
                    Err(error) => Err(error),
                }
            };
            let registering = self.registering.try_lock();
            let registering = registering.map_or(true, |state| state.waiting_for_effect());
            chain.waiting_for_effect(registering || self.orders.lock().await.waiting_for_effect());
            if followed {
                // The pass worked on the view before the followed events.
                continue;
            }
            let deadline = if processed.is_err() {
                Some(Instant::now() + VIEW_INTERVAL)
            } else {
                let state = self.orders.lock().await;
                // D4: only provider pacing has a deadline, the paid end of a daughter (D5), and in
                // test builds the wait for the machine; a refused answer goes again on the chain
                // read that follows its refusal (D3).
                state.deadline()
            };
            tokio::select! {
                // Keep backoff cancellable by credentials and earlier retry deadlines.
                _ = self.next_chain_event(chain) => {},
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
            tokio::time::sleep(VIEW_INTERVAL).await;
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
                _ = tokio::time::sleep(VIEW_INTERVAL), if read_failed => {},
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
        address: SocketAddr,
        machine_id: String,
        image_id: String,
    ) -> Result<(), Error> {
        let body = AnswerBody::Success {
            certificate: serde_json::from_value(certified["deploy_cert"].clone())
                .map_err(|_| Error::internal())?,
            machine_id,
            address: Vec::new(),
            image_id,
        };
        self.push_recheck(Recheck {
            wallet,
            order: 0,
            address,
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
        address: SocketAddr,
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
            address,
            body: AnswerBody::Success {
                certificate: serde_json::from_value(certified["deploy_cert"].clone())
                    .map_err(|_| Error::internal())?,
                machine_id,
                address: Vec::new(),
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
        for mut recheck in rechecks {
            let Ok(Some(key)) = chain.wallet_key(&recheck.wallet, recheck.order).await else {
                // A failed read sends nothing: the answer goes on the next pass.
                self.rechecks
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(recheck);
                continue;
            };
            if let AnswerBody::Success { address, .. } = &mut recheck.body {
                *address = sealed(Some(key), &recheck.wallet, recheck.address);
            }
            let answer = Answer {
                module_pubkey: self.core.signing_pubkey(),
                module_release_id: self.module_release_id,
                wallet: recheck.wallet,
                order: recheck.order,
                attempt: 1,
                delete_failures: vec![],
                body: recheck.body,
            };
            let _submission = self.submission.lock().await;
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
            self.relay(chain, inputs, snapshot, &facts, order).await;
            if facts.deleted {
                order.disposal = None;
                order.pending = None;
                order.next_attempt = None;
                order.next_cleanup = None;
                self.waits_for(event.order, None);
                return Ok(());
            }
            // Technical section 22.6, daughter console scope: no console work on the order,
            // including recovery, without the frozen tenant's scope. Each console use below
            // checks it again on the session it uses.
            if self.console(&event.provider, Some(&facts)).is_err()
                && !(facts.recorded.is_none()
                    && facts.delete.is_none()
                    && facts.buyer.expired_before_delivery(snapshot.block_time))
            {
                defer_due(order);
                return Ok(());
            }
            if facts.delete.is_some() {
                // R7 `delete_machine` freezes the case and "forecloses later recording":
                // no delivery answer or new attempt of this order remains due.
                order.pending = None;
                order.next_attempt = None;
                self.release_turn(&event.provider, order);
                order.end();
                return self
                    .dispose(chain, inputs, &facts, order, snapshot.registration_active)
                    .await;
            }
            // Market D5: the module deletes the host of an ended buyer order by itself. A sent
            // answer stays as it is.
            if facts.buyer.ended(snapshot.block_time) {
                order.pending = None;
                self.release_turn(&event.provider, order);
                order.end();
                self.delete_host(&facts, order).await;
                return Ok(());
            }
            if let daughter::BuyerOrder::Active { ends_at } = facts.buyer {
                let left = Duration::from_secs(ends_at - snapshot.block_time);
                order.ends = Instant::now().checked_add(left);
            }
        }
        // A recorded R7 delivery is final even when the verifier history lags.
        // Wait for its resource identities before discovery or cleanup.
        if order
            .daughter
            .as_ref()
            .is_some_and(|facts| facts.recorded.is_some())
            && !results.iter().any(|answer| answer.kind == 0)
        {
            order.pending = None;
            order.next_attempt = None;
            defer_due(order);
            return Ok(());
        }
        if results.iter().any(|answer| answer.kind == 0) {
            if !order.completed {
                order.completed = true;
                order.pending = None;
                order.next_attempt = None;
            }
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
                            order.next_cleanup = Some(order.cleanup.deadline());
                            return Ok(());
                        }
                    };
                    collect_resources(order, &resources, session);
                    for resource in std::mem::take(&mut order.resources) {
                        add_resource(&mut order.deletions, resource.entry, resource.session);
                    }
                    order.cleanup = Pause::default();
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
                // Startup recovery already waited for the earlier failures.
                if order
                    .last
                    .as_ref()
                    .is_some_and(|last| last.code != RESTARTED)
                {
                    order.next_attempt = retry_after_failure(&results);
                }
                order.pending = None;
            }
        }
        // Market D4: after the last failed attempt a sandbox order gets no further one. The server
        // is free, and the answer below names the reason.
        let given_up = !order.completed && order.given_up(&results);
        let given_up = order.daughter.clone().filter(|_| given_up);
        if let Some(facts) = &given_up {
            order.next_attempt = None;
            self.release_turn(&event.provider, order);
            order.end();
            self.delete_host(facts, order).await;
            // An unanswered purchase can appear after an empty listing.
            if order.absent
                && facts.recorded.is_none()
                && self
                    .providers
                    .get(&event.provider)
                    .is_some_and(|provider| pinned_machine(provider).is_none())
            {
                order.absent = false;
                order.next_cleanup = order.next_pass();
            }
        }
        if given_up.is_none() {
            self.retry_deletions(event, order).await;
        }
        if order.completed {
            return self
                .answer_again(chain, inputs, snapshot, event, order, &results)
                .await;
        }
        // 3.1: it can be answered or over in the events that are missing now.
        if order.pending.is_none() && snapshot.held.contains(&event.order) {
            defer_due(order);
            return Ok(());
        }
        if order.startup && self.prior_outcome_unknown(snapshot, operator) {
            // D3: an unknown earlier answer keeps the order pending.
            return Ok(());
        }
        if given_up.is_some() && order.pending.is_none() {
            return Ok(());
        }
        // Rebuild the per-order pause once from finalized answers on startup.
        if !order.initialized && order.last.is_none() {
            if let Some(latest) = results.iter().max_by_key(|answer| answer.attempt) {
                order.last = Some((*latest).clone());
                order.next_attempt = retry_after_failure(&results);
            }
        }
        if given_up.is_none()
            && order.pending.is_none()
            && (order.initialized || snapshot.registration_active)
            && order.last.as_ref().is_none_or(|answer| answer.kind != 0)
            && order.daughter.as_ref().is_some_and(|facts| {
                facts.recorded.is_none() && facts.buyer.expired_before_delivery(snapshot.block_time)
            })
        {
            self.release_turn(&event.provider, order);
            self.waits_for(event.order, None);
            return self
                .queue_answer(
                    chain,
                    inputs,
                    event,
                    order,
                    AnswerBody::Failure {
                        code: "order_time_exceeded".into(),
                        step: Step::Request,
                        machine_id: String::new(),
                        image_id: String::new(),
                    },
                    [0; 32],
                )
                .await;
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
                            Gate::Start
                                if facts.buyer.expired_before_delivery(snapshot.block_time) =>
                            {
                                order.pending = None;
                                order.last = results
                                    .iter()
                                    .max_by_key(|r| r.attempt)
                                    .map(|r| (*r).clone());
                                return Ok(());
                            }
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
                let _submission = self.submission.lock().await;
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
        // D2, G6: a paid deployment needs its signed answer. Leave the order
        // open and the provider untouched until the operator's receive arrives.
        let shortfall = if order.daughter.is_some() {
            snapshot.module_shortfall
        } else {
            snapshot.miner_shortfall
        };
        if shortfall {
            self.waits_for(event.order, Some("module_wallet_needs_funding"));
            return Ok(());
        }
        self.waits_for(event.order, None);
        self.deploy_attempt(chain, inputs, event, order, previous_failure(&results))
            .await
    }

    /// W6, D3: the wallet of this delivered order never ran the success, because it could not pay
    /// its storage rent, and can run it now. The module certifies the same machine again and sends
    /// a new answer to the same order. The outcome of that answer decides about another one; a
    /// failed certification, or a failed send, is repeated after a growing pause.
    async fn answer_again(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        snapshot: &ChainSnapshot,
        event: &DeployOrder,
        order: &mut Order,
        results: &[&DeployResult],
    ) -> Result<(), String> {
        let due = snapshot.unreceived.contains(&event.order);
        if !due {
            order.pending = None;
        }
        let on_its_way = |order: &Order| order.pending.as_ref().is_some_and(|sent| !sent.refused);
        if !due || on_its_way(order) || !snapshot.registration_active {
            // The next chain read wakes it.
            order.next_attempt = None;
            return Ok(());
        }
        let now = Instant::now();
        if order.next_attempt.is_some_and(|deadline| now < deadline) {
            return Ok(());
        }
        let body = self.delivered_again(chain, event, order, results);
        if let Ok(Ok(body)) = AssertUnwindSafe(body).catch_unwind().await {
            order.last = results
                .iter()
                .max_by_key(|answer| answer.attempt)
                .copied()
                .cloned();
            self.queue_answer(chain, inputs, event, order, body, [0; 32])
                .await?;
        }
        order.next_attempt = (!on_its_way(order)).then(|| order.questions.deadline());
        Ok(())
    }

    /// The success answer of a machine and an image that a success of this order names, certified now.
    async fn delivered_again(
        &self,
        chain: &dyn DeploymentChain,
        event: &DeployOrder,
        order: &Order,
        results: &[&DeployResult],
    ) -> Result<AnswerBody, Error> {
        let named = |resource, id: &str| {
            let mut successes = results.iter().filter(|answer| answer.kind == 0);
            successes.any(|answer| answer.matches_resource(resource, id))
        };
        let (provider, active) = self.provider(&event.provider)?;
        let label = order_label(&event.order_contract, event.order);
        let found = provider
            .plugin
            .find(&provider.net, &order_session(order, active), &label)
            .await
            .map_err(Error::plugin)?;
        let machine_id = found
            .machine_ids
            .into_iter()
            .chain(pinned_machine(provider))
            .find(|id| named(Resource::Machine, id))
            .ok_or_else(Error::not_found)?;
        let certified = self.recertify(&event.provider, event.order, &machine_id);
        #[cfg(feature = "test-certificates")]
        let certified = self.silent_guest(provider, event, certified);
        let (certified, address, image_id) = certified.await?;
        if !named(Resource::Image, &image_id) {
            return Err(Error::provider());
        }
        let key = chain.wallet_key(&event.wallet, event.order).await;
        let key = key
            .map_err(|_| Error::not_ready())?
            .ok_or_else(Error::not_ready)?;
        Ok(AnswerBody::Success {
            certificate: serde_json::from_value(certified["deploy_cert"].clone())
                .map_err(|_| Error::internal())?,
            machine_id,
            address: sealed(Some(key), &event.wallet, address),
            image_id,
        })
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
                let daughter = snapshot.daughter_orders.contains(&other.order)
                    || self.daughters.contains_key(&other.release_id);
                // No chain fact ends the use of a pinned machine by a miner.
                let miner = pinned.is_some() && !daughter;
                if other.order_contract != event.order_contract
                    || self.console_queue(other) != self.console_queue(event)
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
                // The next user of a pinned machine waits for an unlocked server itself, so an
                // ended or undelivered rental never holds one.
                if facts.is_some_and(|f| {
                    let ended = f.buyer.ended(snapshot.block_time);
                    f.deleted
                        || pinned.is_some() && (ended || f.delete.is_some())
                        || (ended || f.delete == Some([0; 32])) && known.is_some_and(|o| o.absent)
                }) {
                    return None;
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
                if daughter && !delivered && (pinned.is_some() || known.is_some_and(|o| o.absent)) {
                    return None;
                }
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
    /// provider is due at once, for this order before those that come later. An
    /// attempt that took no interval leaves the one of the order that has the machine.
    #[cfg(feature = "test-certificates")]
    fn machine_unchanged(&self, provider: &str, order: &mut Order) {
        let now = Instant::now();
        if let (Some(_), Some(provider)) = (order.started.take(), self.providers.get(provider)) {
            *self
                .machine_clock(provider)
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = None;
        }
        order.turn = Some(now);
    }

    /// Test builds: an ended or failed daughter keeps no interval of its machine.
    #[cfg(feature = "test-certificates")]
    fn release_turn(&self, provider: &str, order: &mut Order) {
        let (Some(started), Some(provider)) = (order.started.take(), self.providers.get(provider))
        else {
            return;
        };
        let mut last = self
            .machine_clock(provider)
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if *last == Some(started) {
            *last = None;
        }
    }
    #[cfg(not(feature = "test-certificates"))]
    fn release_turn(&self, _: &str, _: &mut Order) {}

    /// Why an order waits for the provider, for `GET /v1/status`.
    fn waits_for(&self, order: u64, reason: Option<&'static str>) {
        let mut worker = self
            .order_worker
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match reason {
            Some(reason) => worker.waiting.insert(order, reason),
            None => worker.waiting.remove(&order),
        };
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
    /// one of their answers has neither a native refusal nor an accepted answer. No timer
    /// or ingress bound decides that outcome; it stays pending until the native fact.
    fn prior_outcome_unknown(&self, snapshot: &ChainSnapshot, operator: &[u8; 32]) -> bool {
        // No visible earlier wallet does not establish their absence: the history is required.
        let Some(sends) = &snapshot.prior_sends else {
            return true;
        };
        sends.iter().any(|send| {
            send.operator == *operator && send.refusal.is_none() && send.answer.is_none()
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
                    Err(error) if order.daughter.is_some() && !error.is_unanswered() => {
                        let body = attempt_failure(
                            Error::plugin(error).refused(),
                            true,
                            previous_failure(results),
                        );
                        self.queue_answer(chain, inputs, event, order, body, [0; 32])
                            .await?;
                        return Ok(true);
                    }
                    Err(_) => {
                        order.initialized = false;
                        self.ask_again(event, order);
                        return Ok(true);
                    }
                };
                order.questions = Pause::default();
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
                        code: RESTARTED.to_owned(),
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
                        code: RESTARTED.to_owned(),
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

    /// The attempt of `order` that began now changed nothing: the console did not answer.
    fn ask_again(&self, event: &DeployOrder, order: &mut Order) {
        order.next_attempt = Some(order.questions.deadline());
        if order.daughter.is_some() {
            self.release_turn(&event.provider, order);
            self.waits_for(event.order, Some(NO_ANSWER));
        }
        #[cfg(feature = "test-certificates")]
        self.machine_unchanged(&event.provider, order);
    }

    async fn deploy_attempt(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        event: &DeployOrder,
        order: &mut Order,
        previous: Option<&DeployResult>,
    ) -> Result<(), String> {
        #[cfg(feature = "test-certificates")]
        if let Some(due) = self.machine_due(&event.provider, order, true) {
            order.next_attempt = Some(due);
            return Ok(());
        }
        // Read before anything is created: the answer names the machine's address to this key only.
        let Ok(Some(wallet_key)) = chain.wallet_key(&event.wallet, event.order).await else {
            order.next_attempt = Some(order.questions.deadline());
            #[cfg(feature = "test-certificates")]
            self.machine_unchanged(&event.provider, order);
            return Ok(());
        };
        let mut session_override = None;
        let mut plan = None;
        if order.last.is_some() || order.unanswered {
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
                    Err(error) if order.daughter.is_some() && !error.is_unanswered() => {
                        let body = attempt_failure(Error::plugin(error).refused(), true, previous);
                        self.release_turn(&event.provider, order);
                        return self
                            .queue_answer(chain, inputs, event, order, body, [0; 32])
                            .await;
                    }
                    Err(_) => {
                        self.ask_again(event, order);
                        return Ok(());
                    }
                };
                collect_resources(order, &resources, session.clone());
                let last = order.last.as_ref();
                if order.unanswered
                    || last.is_some_and(|last| {
                        last.kind == 1
                            && last.code != "measurement_mismatch"
                            && last.code != "policy_rejected"
                            && last.step != Step::Stop
                    })
                {
                    // T §22.6 "Leftovers": a machine still due for deletion is not reused.
                    let due = |id: &str| {
                        order.deletions.iter().any(|debt| {
                            debt.entry.resource == Resource::Machine && debt.entry.resource_id == id
                        })
                    };
                    // An unanswered purchase can leave only the order label, without a receipt.
                    let unnamed = order.unanswered
                        || last.is_some_and(|last| {
                            last.step == Step::Order
                                && last.machine_id_sha256 == <[u8; 32]>::from(Sha256::digest([]))
                        });
                    if let Some(machine_id) = resources.machine_ids.iter().find(|id| {
                        (unnamed
                            || last
                                .is_some_and(|last| last.matches_resource(Resource::Machine, id)))
                            && !due(id)
                    }) {
                        let reusable = provider
                            .plugin
                            .check_reuse(&provider.net, &session, machine_id)
                            .await;
                        match reusable {
                            // No answer refuses no machine: ordering another one now would
                            // pay twice and delete the one that the order already has.
                            Err(error) if error.is_unanswered() => {
                                self.ask_again(event, order);
                                return Ok(());
                            }
                            Err(error) if !error.is_locked() => {}
                            // The attempt waits for a locked machine itself.
                            _ => {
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
            order.next_cleanup.get_or_insert_with(Instant::now);
            self.retry_deletions(event, order).await;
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
            Some(wallet_key),
            previous,
            plan,
            session_override,
            &progress,
        );
        // Test builds: an attempt for a miner on a pinned machine ends with the interval that it
        // began, whatever it still waits for.
        #[cfg(feature = "test-certificates")]
        let attempt = async {
            let provider = self.providers.get(&event.provider);
            let pinned = provider.filter(|provider| pinned_machine(provider).is_some());
            let Some((provider, started)) = pinned.zip(order.started) else {
                return attempt.await;
            };
            let ended = if daughter {
                attempt.await
            } else {
                match tokio::time::timeout_at(started + MACHINE_INTERVAL, attempt).await {
                    Ok(ended) => ended,
                    Err(_) => release_timed_out(provider, &progress).await,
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
                    // The buyer or R7 ended the order. A console call and its change go on to
                    // their end; the read-only certification wait does not.
                    end_call(&progress,attempt.as_mut()).await;
                    None
                }
                outcome = &mut attempt => Some(outcome),
            }
        };
        let Some(outcome) = outcome else {
            let mut progress = progress.lock().unwrap_or_else(|error| error.into_inner());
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
                // A timed-out attempt for a miner already released its servers; only failed
                // deletions remain, as deletion debts.
                if daughter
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
        if daughter {
            self.waits_for(event.order, None);
            let state = progress.lock().unwrap_or_else(|e| e.into_inner());
            order.unanswered = state.unanswered;
        }
        // The request that got no answer goes again; no attempt failed.
        if order.unanswered {
            self.ask_again(event, order);
            return Ok(());
        }
        let failed = matches!(body, AnswerBody::Failure { .. });
        let queued = self
            .queue_answer(chain, inputs, event, order, body, boot)
            .await;
        // Test builds: the order comes again after those that wait once the machine is free.
        #[cfg(feature = "test-certificates")]
        if daughter {
            order.turn = Some(Instant::now());
        } else if progress
            .into_inner()
            .unwrap_or_else(|error| error.into_inner())
            .unchanged
        {
            self.machine_unchanged(&event.provider, order);
        } else {
            order.turn = Some(Instant::now() + MACHINE_INTERVAL);
        }
        if daughter && failed {
            self.release_turn(&event.provider, order);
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
            } else if cfg!(feature = "test-certificates")
                && checked_results(&view, order, inputs, &operator)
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
        wallet_key: Option<[u8; 32]>,
        previous: Option<&DeployResult>,
        plan: Option<Value>,
        session_override: Option<Arc<Session>>,
        progress: &std::sync::Mutex<Progress>,
    ) -> (AnswerBody, Option<Arc<Session>>) {
        let (provider, mut session) = match self.console(&event.provider, daughter) {
            Ok((provider, session)) => (provider, session_override.unwrap_or(session)),
            Err(error) => return (failure_body(error.refused(), daughter.is_some()), None),
        };
        progress
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .session = Some(session.clone());
        // A daughter order names its exact release. A miner order whose release the image does not
        // have gets the current miner release.
        let packaged = match daughter {
            Some(_) => self
                .daughters
                .get_key_value(&event.release_id)
                .map(|(id, (image, _))| (id, image)),
            None => [event.release_id, self.current_release]
                .iter()
                .find_map(|id| self.releases.get_key_value(id)),
        };
        let Some((release_id, image)) = packaged else {
            return (
                failure_body(Error::not_found().refused(), daughter.is_some()),
                Some(session),
            );
        };
        if !crate::valid_image(image, release_id) {
            return (
                failure_body(Error::internal().refused(), daughter.is_some()),
                Some(session),
            );
        }
        let default = provider
            .profile
            .params
            .get("plan")
            .unwrap_or(&provider.profile.params);
        let mut plan = plan;
        let label = order_label(&event.order_contract, event.order);
        let Some(operator) = self.core.owner_account() else {
            return (
                failure_body(Error::internal(), daughter.is_some()),
                Some(session),
            );
        };
        let observer = ConsoleProgress {
            state: progress,
            module: self,
            inputs: Some(inputs),
            order: event.order,
        };
        let mut replacement_pause = 0_u64;
        loop {
            {
                let mut state = progress.lock().unwrap_or_else(|e| e.into_inner());
                if state.ending {
                    return (failure_body(Error::provider(), true), Some(session));
                }
                state.settled = true;
            }
            observer.record(DeployStep::Request, None, None);
            let port = installation_port();
            let deployed = provider.plugin.deploy(
                &provider.net,
                &session,
                image,
                plan.as_ref().unwrap_or(default),
                OrderLabel {
                    digest: &label,
                    locator: locator(&operator, event.order),
                    port,
                },
                &observer,
            );
            let deployed = deployed.await;
            {
                let mut state = progress.lock().unwrap_or_else(|e| e.into_inner());
                if let Ok(machine) = &deployed {
                    state.settled = true;
                    state.machine_id = machine.machine_id.clone();
                    state.image_id = machine.image_id.clone().unwrap_or_default();
                }
                if state.ending {
                    return (failure_body(Error::provider(), true), Some(session));
                }
            }
            let machine = match deployed {
                Ok(machine) => machine,
                Err(error) => {
                    #[cfg(feature = "test-certificates")]
                    {
                        let mut progress = progress.lock().unwrap_or_else(|e| e.into_inner());
                        progress.unchanged =
                            replacement_pause == 0 && error.step == DeployStep::Request;
                    }
                    progress
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .unanswered = (daughter.is_some() || error.step != DeployStep::Order)
                        && error.error.is_unanswered();
                    return (
                        attempt_failure(Error::deploy(error), daughter.is_some(), previous),
                        Some(session),
                    );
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
                    failure_body(at("certify", Error::internal()), daughter.is_some()),
                    Some(session),
                );
            }
            let certified = match daughter {
                Some(facts) => {
                    let certified = self
                        .certify_ordered_daughter(event, facts, &session, machine, port, progress);
                    #[cfg(feature = "test-certificates")]
                    let certified = self.silent_guest(provider, event, certified);
                    certified.await
                }
                None => {
                    let release = Some(*release_id);
                    self.certify(&event.provider, &session, machine, port, release)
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
                        let reason = match error.wrong_host {
                            true => "policy_rejected",
                            false => "measurement_mismatch",
                        };
                        Err(at("stop", Error::provider().because(reason)))
                    } else if observer.finish_requested() || !error.wrong_host {
                        Err(at("certify", error))
                    } else {
                        // Proposed technical section 22.2, wrong host: the stopped
                        // machine and its image are deleted at once, and the attempt
                        // orders a new machine after a growing pause.
                        for (resource, id) in [
                            (Resource::Machine, machine_id.clone()),
                            (Resource::Image, image_id.clone().unwrap_or_default()),
                        ] {
                            if observer.finish_requested() {
                                return (failure_body(Error::provider(), true), Some(session));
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
                        if observer.finish_requested() {
                            observer.finished();
                            return (failure_body(Error::provider(), true), Some(session));
                        }
                        if daughter.is_some() && replacement_pause != 0 {
                            return (
                                failure_body(
                                    at(
                                        "certify",
                                        Error::provider().because("repeat_policy_rejected"),
                                    ),
                                    true,
                                ),
                                Some(session),
                            );
                        }
                        replacement_pause = replacement_pause.saturating_add(1);
                        tokio::time::sleep(Duration::from_secs(replacement_pause)).await;
                        {
                            // A new machine, also after a reused one, is ordered
                            // with the provider's current console credential.
                            plan = None;
                            session = match self.console(&event.provider, daughter) {
                                Ok((_, current)) => current,
                                Err(error) => {
                                    return (
                                        failure_body(error.refused(), daughter.is_some()),
                                        Some(session),
                                    )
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
                Ok(result) => match (
                    serde_json::from_value(result["deploy_cert"].clone()),
                    serde_json::from_value::<IpAddr>(result["address"].clone()),
                ) {
                    (Ok(certificate), Ok(ip)) => AnswerBody::Success {
                        certificate,
                        machine_id,
                        address: sealed(wallet_key, &event.wallet, SocketAddr::new(ip, port)),
                        image_id: image_id.clone().unwrap_or_default(),
                    },
                    _ => failure_body(at("certify", Error::internal()), daughter.is_some()),
                },
                Err(error) => attempt_failure(error, daughter.is_some(), previous),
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
                !facts.buyer.expired_before_delivery(view.block_time)
                    && daughter::gate(facts, event, &self.module_release_id, tenant) == Gate::Start
            })
    }

    /// Test builds: a guest on a pinned machine that runs without an answer. No console shows its
    /// end, so it keeps the shared machine for its interval and then until another order waits.
    #[cfg(feature = "test-certificates")]
    async fn silent_guest<T>(
        &self,
        provider: &crate::Provider,
        event: &DeployOrder,
        certified: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        if pinned_machine(provider).is_none() {
            return certified.await;
        }
        let turn = async {
            tokio::time::sleep(MACHINE_INTERVAL).await;
            // This reads the local event view for a waiting order.
            while !self.another_waits(event) {
                tokio::time::sleep(VIEW_INTERVAL).await;
            }
        };
        tokio::select! {
            biased;
            certified = certified => certified,
            () = turn => Err(Error::timeout().because("guest_silent")),
        }
    }

    /// Whether another order still needs an attempt on the machine of `event`.
    #[cfg(feature = "test-certificates")]
    fn another_waits(&self, event: &DeployOrder) -> bool {
        let view = self
            .event_view
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let Some(view) = view.snapshot.clone() else {
            return false;
        };
        let waits = |other: &DeployOrder| {
            let answers = || {
                let all = view.results.iter();
                all.filter(|answer| answer.order == other.order && answer.wallet == other.wallet)
            };
            let daughter = view
                .daughters
                .iter()
                .find(|f| daughter::matches_order(f, other));
            answers().all(|answer| answer.kind != 0)
                && daughter.is_none_or(|facts| {
                    facts.recorded.is_none()
                        && !facts.deleted
                        && !facts.buyer.ended(view.block_time)
                        && !given_up(failures(answers()))
                })
        };
        view.orders.iter().any(|other| {
            other.order != event.order
                && self.console_queue(other) == self.console_queue(event)
                && waits(other)
        })
    }

    /// Certifies the daughter of this order (canon change C5.5) and records its checked Boot.
    async fn certify_ordered_daughter(
        &self,
        event: &DeployOrder,
        facts: &Facts,
        session: &Session,
        machine: tee_miner_provider_api::Machine,
        port: u16,
        progress: &std::sync::Mutex<Progress>,
    ) -> Result<Value, Error> {
        let operator = self.core.owner_account().ok_or_else(Error::internal)?;
        let ip = machine.address.parse().map_err(|_| Error::provider())?;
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
            address: SocketAddr::new(ip, port),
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
                Ok(Ok(view)) => {
                    let facts = view
                        .daughters
                        .iter()
                        .find(|facts| daughter::matches_order(facts, event));
                    if facts.is_some_and(|facts| {
                        facts.recorded.is_none()
                            && facts.buyer.expired_before_delivery(view.block_time)
                    }) {
                        return Ok(());
                    }
                    facts.cloned()
                }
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
        let _submission = self.submission.lock().await;
        let envelope = self.sign_answer(inputs, &answer, daughter.as_ref())?;
        let operator = self.core.owner_account().ok_or("no module operator")?;
        order.last = Some(DeployResult::from_answer(&envelope, operator)?);
        order.questions = Pause::default();
        order.next_attempt = None;
        order.pending = Some(Pending {
            answer: envelope.clone(),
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
        self.signed(inputs, bytes)
    }

    pub(crate) fn wallet_authority(&self) -> Option<(ChainInputs, u64)> {
        let view = self.event_view.lock().unwrap_or_else(|e| e.into_inner());
        let proof = view.snapshot.as_ref()?.module_authority?;
        Some((view.inputs.clone()?, proof.generation))
    }

    pub(crate) fn authorized_generation(&self) -> Option<u64> {
        self.wallet_authority().map(|(_, generation)| generation)
    }

    pub(crate) fn module_signature(
        &self,
        inputs: &ChainInputs,
        domain: &[u8],
        generation: u64,
        digest: &[u8; 32],
    ) -> [u8; 64] {
        let message = tee_market_api::module_identity::preimage(
            domain,
            &inputs.shared(),
            &inputs.module_id(),
            generation,
            digest,
        );
        certificate::decode_hex(&self.core.sign_digest(&Sha256::digest(message).into()))
            .expect("canonical Ed25519 signature")
    }

    /// The answer signature is scoped to the current Wallet generation.
    fn signed(&self, inputs: &ChainInputs, bytes: Vec<u8>) -> Result<DeployAnswer, String> {
        let generation = self
            .authorized_generation()
            .ok_or("waiting for the module Wallet operational key")?;
        Ok(DeployAnswer {
            nitro_verifier: inputs.nitro_verifier,
            answer_sig: self.module_signature(
                inputs,
                tee_market_api::module_identity::ANSWER,
                generation,
                &Sha256::digest(&bytes).into(),
            ),
            answer: bytes,
            relay: None,
        })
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
            order.cleanup = Pause::default();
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
        if remaining.is_empty() {
            order.cleanup = Pause::default();
        }
        order.deletions = remaining;
        order.next_cleanup = (!order.deletions.is_empty()).then(|| order.cleanup.deadline());
    }
}

impl Deployment {
    /// D5: retry discovery after each pause until all attempts are proved
    /// terminal and the console confirms the absence of the ended order's resources.
    async fn delete_host(&self, facts: &Facts, order: &mut Order) {
        order.next_attempt = None;
        let now = Instant::now();
        if order.absent || order.next_cleanup.is_some_and(|at| now < at) {
            return;
        }
        if let Ok((provider, session)) = self.console(&facts.order.provider_name, Some(facts)) {
            order.absent = self.clean(provider, &session, facts, order).await;
        }
        order.next_cleanup = order.next_pass();
    }

    /// `delete_labelled`, whose reason to wait the status shows.
    async fn clean(
        &self,
        provider: &crate::Provider,
        session: &Session,
        facts: &Facts,
        order: &mut Order,
    ) -> bool {
        let state = std::sync::Mutex::new(Progress::default());
        let observer = ConsoleProgress {
            state: &state,
            module: self,
            inputs: None,
            order: facts.order.order,
        };
        delete_labelled(provider, session, facts, order, &observer).await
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
    ) -> Result<(), String> {
        // V12: the relay repeats the accepted TDD1 whose notification R7 refused; a new TDD1
        // never replaces it.
        let relayed = facts.relay.as_ref();
        if relayed.is_some_and(|relay| relay.mode == daughter::RelayMode::Dispose) {
            return Ok(());
        }
        if let Some(pending) = &mut order.disposal {
            if pending.refused && registration_active {
                let _submission = self.submission.lock().await;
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
        let Some((machine_id_sha256, image_id_sha256)) = disposed_resources(facts, frozen) else {
            defer_due(order);
            return Ok(());
        };
        let Ok((provider, session)) = self.console(&facts.order.provider_name, Some(facts)) else {
            defer_due(order);
            return Ok(());
        };
        order.absent = self.clean(provider, &session, facts, order).await;
        order.next_cleanup = order.next_pass();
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
        let _submission = self.submission.lock().await;
        let envelope = self.signed(inputs, answer::encode_disposal(&statement)?)?;
        let sent = chain.send(inputs.nitro_verifier, envelope.clone()).await;
        order.disposal = Some(Pending::sent(envelope, sent));
        Ok(())
    }
}

impl Deployment {
    /// The V12 historical relay of a refused daughter notification (market D5, V12): sent
    /// while the chain read proves it required, unchanged after a proved refusal (D3). One that an
    /// earlier module wallet sent without a refusal of its own is not repeated: its outcome is
    /// that of the original effect.
    async fn relay(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
        snapshot: &ChainSnapshot,
        facts: &Facts,
        order: &mut Order,
    ) {
        let Some(envelope) = self.relay_answer(inputs, facts) else {
            order.relay = None;
            return;
        };
        let digest: [u8; 32] = Sha256::digest(&envelope.answer).into();
        let mode = facts.relay.as_ref().map(|relay| relay.mode);
        let sent = |sends: &Vec<PriorSend>| {
            sends.iter().any(|send| {
                send.refusal.is_none()
                    && (send.answer.is_none() || send.answer == Some((digest, mode)))
            })
        };
        if snapshot.prior_sends.as_ref().is_none_or(sent) {
            return;
        }
        let due = order
            .relay
            .as_ref()
            .is_none_or(|pending| pending.answer != envelope || pending.refused);
        if !due || self.authorized_generation().is_none() {
            return;
        }
        let _submission = self.submission.lock().await;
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
                    && disposed_resources(facts, t.delivery_answer_sha256)
                        == Some((t.machine_id_sha256, t.image_id_sha256))
                    && !facts.deleted;
                if !original {
                    return None;
                }
                t.module_pubkey
            }
        };
        let answer_digest = Sha256::digest(&relay.answer);
        let receipt = Sha256::digest(tee_market_api::module_identity::preimage(
            tee_market_api::module_identity::ANSWER,
            &inputs.shared(),
            &relay.wallet_id,
            relay.generation,
            &answer_digest.into(),
        ));
        let mut context = Sha256::new();
        context.update(receipt);
        context.update([relay.mode as u8]);
        context.update(answer_digest);
        context.update(relay.answer_sig);
        let signature = self.module_signature(
            inputs,
            tee_market_api::module_identity::RELAY,
            self.authorized_generation()?,
            &context.finalize().into(),
        );
        ed25519_dalek::VerifyingKey::from_bytes(&key)
            .ok()?
            .verify_strict(
                &receipt,
                &ed25519_dalek::Signature::from_bytes(&relay.answer_sig),
            )
            .ok()?;
        Some(DeployAnswer {
            nitro_verifier: inputs.nitro_verifier,
            answer: relay.answer.clone(),
            answer_sig: relay.answer_sig,
            relay: Some((relay.mode.name(), receipt.into(), signature)),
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

/// The machine and image digests of a TDD1 for the R7 request `frozen`: those of the recorded
/// delivery that it names, zero without one, `None` while that history is missing or conflicts.
fn disposed_resources(facts: &Facts, frozen: [u8; 32]) -> Option<([u8; 32], [u8; 32])> {
    if frozen == [0; 32] {
        return Some(([0; 32], [0; 32]));
    }
    match original_delivery(facts)?.body {
        AnswerBody::Success {
            machine_id,
            image_id,
            ..
        } if facts.recorded == Some(frozen) => Some((
            Sha256::digest(machine_id.as_bytes()).into(),
            Sha256::digest(image_id.as_bytes()).into(),
        )),
        _ => None,
    }
}

/// The `deployed_at` of a DeployCert: the last 8 bytes of its preimage (technical section 22).
fn deployed_at(certificate: &crate::certificate::DeployCert) -> Option<u64> {
    let start = certificate.preimage.len().checked_sub(16)?;
    u64::from_str_radix(certificate.preimage.get(start..)?, 16).ok()
}

/// D4: a restart reports an interruption, never another failed attempt.
fn retry_after_failure(results: &[&DeployResult]) -> Option<Instant> {
    let count = results
        .iter()
        .filter(|answer| answer.kind == 1 && answer.code != RESTARTED)
        .map(|answer| answer.attempt)
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    (count != 0).then(|| Instant::now() + Duration::from_secs(count as u64))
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

/// D3: an answer whose outcome is unknown goes again once the chain shows that its message never
/// ran. A later Wallet send may prove this before expiry. A failed read proves nothing.
async fn explain_silence(chain: &dyn DeploymentChain, state: &mut OrderState) {
    for order in state.orders.values_mut() {
        let answers = [&mut order.pending, &mut order.disposal, &mut order.relay];
        for pending in answers.into_iter().flatten() {
            let Some(nonce) = pending.nonce else {
                continue;
            };
            if chain.never_ran(nonce).await == Ok(true) {
                pending.nonce = None;
                pending.refused = true;
            }
        }
    }
}

/// D4: only a W4 `not_active` for a missing module stamp, after registration, lets the same answer
/// go again; any other status, the actual V12 outcome included, stops it.
fn refuse(pending: &mut Pending, status: u64) {
    pending.nonce = None;
    if status == OUT_OF_FUEL {
        let call = pending.answer.call();
        eprintln!(
            "tee-deploy: release error: {} ran out of its receiver reserve of {} SHELL base units",
            call.method,
            call.fuel()
        );
    }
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

/// R7 freezes new calls. Poll on until the console has no open change of the attempt: nobody uses
/// a pinned machine before. An ordered machine is deleted, so its attempt ends by itself.
async fn end_call<F: std::future::Future>(
    progress: &std::sync::Mutex<Progress>,
    mut attempt: std::pin::Pin<&mut F>,
) {
    progress.lock().unwrap_or_else(|e| e.into_inner()).ending = true;
    std::future::poll_fn(|cx| {
        let open = || {
            let state = progress.lock().unwrap_or_else(|e| e.into_inner());
            !state.settled
        };
        if open() && attempt.as_mut().poll(cx).is_pending() && open() {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
}

/// In test builds the interval of a miner on a pinned machine elapsed: release the servers the
/// attempt identified and answer the order with `provider_timeout`, never with a success. A
/// failed deletion stays a deletion debt.
#[cfg(feature = "test-certificates")]
async fn release_timed_out(
    provider: &crate::Provider,
    progress: &std::sync::Mutex<Progress>,
) -> (AnswerBody, Option<Arc<Session>>) {
    let (step, machine_id, image_id, session) = {
        let progress = progress.lock().unwrap_or_else(|error| error.into_inner());
        (
            progress.step.unwrap_or(Step::Request),
            progress.machine_id.clone(),
            progress.image_id.clone(),
            progress.session.clone(),
        )
    };
    for (resource, id) in [
        (Resource::Machine, &machine_id),
        (Resource::Image, &image_id),
    ] {
        let Some(session) = session.as_ref().filter(|_| !id.is_empty()) else {
            continue;
        };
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

/// A failed attempt; a daughter's answer names the reason as far as it is known (market 3.2).
fn failure_body(error: Error, daughter: bool) -> AnswerBody {
    let step = match error.step {
        Some("order") => Step::Order,
        Some("upload") => Step::Upload,
        Some("start") => Step::Start,
        Some("certify") => Step::Certify,
        Some("stop") => Step::Stop,
        _ => Step::Request,
    };
    AnswerBody::Failure {
        code: match error.reason {
            Some(reason) if daughter => reason.into_owned(),
            _ => error.code.to_owned(),
        },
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
