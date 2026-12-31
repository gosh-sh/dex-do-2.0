//! Interfaces §5: the GOSH SDK adapter's supported base operations: create, connect, get_info,
//! kill, commands and files, over the native order lifecycle and the verified connection.

use crate::capsule::{self, Recovered};
use crate::connection::{call, Connector, Exchange};
use crate::envd::{self, Entry, Outcome, Output};
use crate::lifecycle::{self, advance, Lifecycle, Replacement, VerifiedDelivery};
use crate::order::{prepare, Prepared, Request};
use crate::session::{self, Appraiser, DaughterAppraiser, Module, ModuleChain, Trust};
use crate::subscription::{self, Auth, Provider};
use crate::{Error, Result};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use sandbox_records::canon::Origin;
use sandbox_records::crypto::blake3;
use sandbox_records::sbc3::CAPSULE_LEN;
use sandbox_records::{DaughterManifest, NetworkRelease, Placement, Profile, Record, Scope, A64};
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tee_seller::address;
use tee_seller::avm_events::Event;
use tee_seller::daughter_chain as facts;
use tee_seller::sandbox::{
    call_failed, close_call, held, Closed, Outcome as Submission, CALL_FAILED, ORDER_FUNDED,
};
use zeroize::Zeroizing;

pub use tee_seller::network::Account;
pub use tee_seller::network::BookArtifacts as OrderArtifacts;

/// M U4: the miner release with which this program is published. The release step writes the file.
pub(crate) const RELEASE: &str = include_str!("../../miner-release").trim_ascii();
pub(crate) const OUTDATED: Error = Error::State(
    "the network has retired the release of this program, so it pays for no sandbox: update the program",
);

const ATTEST: &str = "/v1/sandbox/attest";
const SESSION: &str = "/v1/sandbox/session";
/// The order's refusal of a close that its balance does not cover (`tee-market-api`).
const NOT_COVERED: u64 = 1007;

/// The customer's native chain link.
#[async_trait]
pub trait Chain: Send + Sync {
    /// W1 owner call with the initial inference balance attached.
    async fn install_recorded(
        &self,
        _call: tee_seller::WalletCall,
        _record: &mut (dyn FnMut(u64) -> std::result::Result<(), String> + Send),
    ) -> Submission {
        Submission::Refused
    }
    /// P19: whether the chain shows that the call `nonce` from the customer wallet to `to` did not
    /// run and no longer can.
    async fn call_never_ran(&self, to: &A64, _nonce: u64) -> bool {
        self.never_ran(to).await
    }

    /// W2: the one prefunding transfer of `value` from the customer wallet to `to`: its outcome
    /// and, when it is unknown, the node that queued its message and the message hash.
    async fn fund(&self, to: &A64, value: u128) -> (Submission, Option<(String, String)>);
    /// `fund` that gives the transfer's ingress nonce to `record` before the message goes out, and
    /// sends nothing that `record` did not keep. A link that knows no nonce gives 0.
    async fn fund_recorded(
        &self,
        to: &A64,
        value: u128,
        record: &mut (dyn FnMut(u64) -> std::result::Result<(), String> + Send),
    ) -> Submission {
        match record(0) {
            Ok(()) => self.fund(to, value).await.0,
            Err(_) => Submission::Refused,
        }
    }
    /// P19: whether the recorded transfer `nonce` to `to` is over: it ran, and its message has
    /// ended, or it did not run and no longer can. A link that knows no nonce cannot tell.
    async fn settled(&self, _to: &A64, _nonce: u64) -> bool {
        false
    }
    /// P19: whether the chain shows that this link's last call from the customer wallet to `to` did
    /// not run and no longer can. A link that knows each outcome at once has no such call.
    async fn never_ran(&self, _to: &A64) -> bool {
        false
    }
    /// P19, AVM SDK `statuses-and-errors.md`: one status read of the message `message_hash` at
    /// `node`, the node that queued it; the node's text when the message left the queue without
    /// being consumed. Any other answer decides nothing.
    async fn message_status(&self, _node: &str, _message_hash: &str) -> Option<String> {
        None
    }
    /// K1: the K3 contract of the network and the package ids for which this link is configured.
    fn code_store(&self) -> A64;
    /// The hashes of the order's code and descriptor to which `deploy` commits.
    fn order_code(&self) -> Result<([u8; 32], [u8; 32])>;
    /// The least native fees with which `deploy` creates an order that a seller can deliver (§2).
    fn order_fees(&self) -> u128;
    /// The committed-code external deploy of the exact prepared order (§2): its outcome and,
    /// when it is unknown, the node that queued its message and the message hash.
    async fn deploy(&self, order: &Prepared) -> (Submission, Option<(String, String)>);
    async fn pay_rent(
        &self,
        order: &Prepared,
    ) -> (Submission, Option<u64>, Option<(String, String)>);
    /// `pay_rent` with `fuel` for the order that gives its ingress nonce to `record` before the
    /// message goes out, and sends nothing that `record` did not keep.
    async fn pay_rent_recorded(
        &self,
        order: &Prepared,
        _fuel: u128,
        record: &mut (dyn FnMut(u64) -> std::result::Result<(), String> + Send),
    ) -> (Submission, Option<u64>, Option<(String, String)>) {
        match record(0) {
            Ok(()) => self.pay_rent(order).await,
            Err(_) => (Submission::Refused, None, None),
        }
    }
    /// Opening alone keeps the owner minimum after the initial deposit.
    async fn can_open(&self, _principal: u128) -> bool {
        true
    }
    /// `sandbox.close{}` from the canonical customer wallet (§5): its outcome, once it went out
    /// its W1 ingress nonce (M G11) and, when its outcome is unknown, the node that queued its
    /// message and the message hash.
    async fn close(&self, order: &A64) -> (Submission, Option<u64>, Option<(String, String)>);
    async fn close_funded(
        &self,
        order: &A64,
        _fuel: u128,
    ) -> (Submission, Option<u64>, Option<(String, String)>) {
        self.close(order).await
    }
    /// The order's own events after `after`.
    async fn events(
        &self,
        order: &A64,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>)>;
    /// The events of `account`, of `name` if given, after `after`, in chain order, and the cursor after the last row.
    async fn account_events(
        &self,
        account: &A64,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>)>;
    /// M K4: the executables of the selections `rows` of the verifier `contract`, from the network,
    /// else from the release's `files`.
    async fn codes(
        &self,
        _contract: &A64,
        _rows: &[Event],
        files: &[&[u8]],
    ) -> Result<Vec<Arc<[u8]>>> {
        Ok(files.iter().map(|file| Arc::from(*file)).collect())
    }
    /// V12, X12: the answers of the Nitro verifier contract `nitro` to the orders of `wallet` since
    /// `from` (`daughter_chain::recorded_since`): its `deploy.result` and, of any order, its
    /// `deploy.daughter.rechecked`.
    async fn answers(&self, nitro: &A64, _wallet: &A64, from: u64) -> Result<Vec<Event>> {
        let mut rows = self
            .account_events(nitro, Some(facts::DEPLOY_RESULT), None)
            .await?
            .0;
        let rechecked = self.account_events(nitro, Some(facts::DAUGHTER_RECHECKED), None);
        rows.extend(rechecked.await?.0);
        rows.retain(|event| event.time >= from);
        Ok(rows)
    }
    /// M V12: the `deploy.result` events of the Nitro verifier contract `nitro` since `from`.
    async fn deployments(&self, nitro: &A64, from: u64) -> Result<Vec<Event>> {
        let name = Some(facts::DEPLOY_RESULT);
        let mut rows = self.account_events(nitro, name, None).await?.0;
        rows.retain(|event| event.time >= from);
        Ok(rows)
    }
    /// The actual account state and SHELL balance at `address` (§2).
    async fn account(&self, address: &A64) -> Result<Account>;
    /// The initialized order balance and its recorded unpaid storage.
    async fn active_funds(&self, account: &A64) -> Result<Option<(u128, u128)>> {
        Ok(match self.account(account).await? {
            Account::Initialized { shell } => Some((shell, 0)),
            _ => None,
        })
    }
    /// The time of the newest block, sampled before a reading's events (M 3.1), seconds: the
    /// chain context of the client's checks (Security Protocol S3).
    async fn newest_block_time(&self) -> Result<u64>;
    /// The network's block production time, `time_to_produce_block_millis` (M 3.1).
    fn block_production(&self) -> Duration;
    /// The public key of the independent customer deploy key, which signs the deploy and owns the order (§2).
    fn wallet_pubkey(&self) -> Result<[u8; 32]>;
    fn payer_address(&self) -> A64;
}

/// The Block Manager reading and the AVM SDK sending of `tee-seller`, with the customer wallet's
/// key. A consumed message is accepted, a message the node refused or did not consume is refused,
/// and every other answer leaves the submission unknown (§2, P19).
pub struct Network {
    chain: tee_seller::network::NetworkChain,
    /// The customer wallet key, in the format the AVM SDK key file takes.
    wallet_key: std::path::PathBuf,
    payer: A64,
    deploy_key: Zeroizing<Vec<u8>>,
    artifacts: OrderArtifacts,
    /// P19: the ingress nonce of the last call to each account, for `never_ran`.
    calls: Mutex<BTreeMap<A64, u64>>,
}

impl Network {
    /// Security Protocol S2: a history with a gap renews no authority, so `chain` gives only whole
    /// histories: a read with a missing part fails.
    pub fn new(
        chain: tee_seller::network::NetworkChain,
        wallet_key: std::path::PathBuf,
        payer: A64,
        deploy_key: Zeroizing<Vec<u8>>,
        artifacts: OrderArtifacts,
    ) -> Self {
        Self {
            chain: chain.with_wallet(payer).whole_history(),
            wallet_key,
            payer,
            deploy_key,
            artifacts,
            calls: Mutex::default(),
        }
    }

    /// W1. Read the current file at submission. The transport checks finalized authority.
    fn signing_key(&self) -> Zeroizing<Vec<u8>> {
        match tee_seller::network::read_key(&self.wallet_key) {
            Ok(seed) => Zeroizing::new(hex::encode(*seed).into_bytes()),
            Err(_) => {
                eprintln!("Wallet signing paused. Cannot read the operational key.");
                Zeroizing::default()
            }
        }
    }

    /// Current authorization for a new signature, independent of the lease deploy key.
    pub async fn signing_status(&self) -> std::result::Result<u64, String> {
        self.chain.check_signer(&self.signing_key()).await
    }

    async fn call(
        &self,
        call: tee_seller::WalletCall,
        record: &mut (dyn FnMut(u64) -> std::result::Result<(), String> + Send),
    ) -> (u64, std::result::Result<(), tee_seller::SendError>) {
        let to = call.to;
        let (nonce, sent) = self
            .chain
            .send_recorded(&self.signing_key(), now_ms(), call, record)
            .await;
        let mut calls = self.calls.lock().unwrap_or_else(|e| e.into_inner());
        calls
            .entry(to)
            .and_modify(|last| *last = (*last).max(nonce))
            .or_insert(nonce);
        (nonce, sent)
    }

    fn wallet(&self) -> Option<A64> {
        Some(self.payer)
    }
}

/// A failure of the disk.
fn io(error: std::io::Error) -> Error {
    Error::Transport(error.to_string())
}

fn transfer(to: &A64, value: u128) -> tee_seller::WalletCall {
    tee_seller::WalletCall {
        to: *to,
        method: "receive".into(),
        body: serde_json::json!({}),
        value,
    }
}

fn rent_call(order: &Prepared) -> tee_seller::WalletCall {
    tee_seller::WalletCall {
        to: order.address,
        method: "sandbox.fund".into(),
        body: serde_json::json!({"bytes":hex::encode(b"{}")}),
        value: order.rent,
    }
}

fn rent_fuel(order: &Prepared) -> u128 {
    tee_seller::message_fuel(rent_call(order).method_id(), b"{}")
}

/// Writes `nonce` to `path`, whole or not at all.
fn keep_nonce(path: &std::path::Path, nonce: u64) -> std::io::Result<()> {
    let new = path.with_added_extension("new");
    let mut file = std::fs::File::create(&new)?;
    std::io::Write::write_all(&mut file, nonce.to_string().as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&new, path)
}

/// The hashes of the code and the descriptor in `artifacts`.
pub(crate) fn order_code(artifacts: &OrderArtifacts) -> Result<([u8; 32], [u8; 32])> {
    let hash = |path| std::fs::read(path).map(|bytes| blake3(&bytes));
    let code = hash(&artifacts.wasm).and_then(|wasm| Ok((wasm, hash(&artifacts.descriptor)?)));
    code.map_err(|_| Error::Invalid)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// P19: how long after its creation a message can run.
fn message_life() -> Duration {
    Duration::from_secs(tee_seller::expire_at(0))
}

/// Nothing of the submission is on the chain or can come there: the caller may decide again.
fn lost() -> Error {
    Error::Transport("the network did not take the message".into())
}

/// §2: "An unresolved submission cannot authorize repetition"; only the node's refusal of a
/// message it did not consume is a refusal.
pub fn outcome(sent: std::result::Result<(), tee_seller::SendError>) -> Submission {
    match sent {
        Ok(()) => Submission::Accepted,
        Err(tee_seller::SendError::Unknown { .. }) => Submission::Unknown,
        Err(tee_seller::SendError::Refused(_)) => Submission::Refused,
    }
}

/// P19: the node that queued a message of unknown outcome and its hash, when the send names them.
fn queued(sent: &std::result::Result<(), tee_seller::SendError>) -> Option<(String, String)> {
    match sent {
        Err(tee_seller::SendError::Unknown {
            message_hash: Some(hash),
            node: Some(node),
        }) => Some((node.clone(), hash.clone())),
        _ => None,
    }
}

#[async_trait]
impl Chain for Network {
    async fn can_open(&self, principal: u128) -> bool {
        let Some(wallet) = self.wallet() else {
            return false;
        };
        !self
            .chain
            .account_rent(&wallet)
            .await
            .is_ok_and(|funds| self.chain.shortfall(funds, principal).is_some())
    }

    async fn fund(&self, to: &A64, value: u128) -> (Submission, Option<(String, String)>) {
        let (_, sent) = self.call(transfer(to, value), &mut |_| Ok(())).await;
        let queued = queued(&sent);
        (outcome(sent), queued)
    }

    async fn fund_recorded(
        &self,
        to: &A64,
        value: u128,
        record: &mut (dyn FnMut(u64) -> std::result::Result<(), String> + Send),
    ) -> Submission {
        outcome(self.call(transfer(to, value), record).await.1)
    }

    async fn install_recorded(
        &self,
        call: tee_seller::WalletCall,
        record: &mut (dyn FnMut(u64) -> std::result::Result<(), String> + Send),
    ) -> Submission {
        outcome(self.call(call, record).await.1)
    }
    async fn call_never_ran(&self, to: &A64, nonce: u64) -> bool {
        self.chain.never_ran(&self.payer, nonce, to).await == Ok(true)
    }
    async fn settled(&self, to: &A64, nonce: u64) -> bool {
        match self.wallet() {
            Some(wallet) => self.chain.settled(&wallet, nonce, to).await,
            None => false,
        }
    }

    async fn never_ran(&self, to: &A64) -> bool {
        let nonce = {
            let calls = self.calls.lock().unwrap_or_else(|e| e.into_inner());
            calls.get(to).copied()
        };
        match nonce.zip(self.wallet()) {
            Some((nonce, wallet)) => self.chain.never_ran(&wallet, nonce, to).await == Ok(true),
            None => false,
        }
    }

    async fn message_status(&self, node: &str, message_hash: &str) -> Option<String> {
        use tee_seller::Chain as _;
        self.chain.message_status(node, message_hash).await
    }

    fn code_store(&self) -> A64 {
        self.chain.code_store()
    }

    fn order_code(&self) -> Result<([u8; 32], [u8; 32])> {
        order_code(&self.artifacts)
    }

    fn order_fees(&self) -> u128 {
        tee_seller::sandbox::order_fees()
    }

    async fn deploy(&self, order: &Prepared) -> (Submission, Option<(String, String)>) {
        let sent = self
            .chain
            .deploy_order(
                &self.deploy_key,
                &self.artifacts,
                &order.package,
                &order.salt,
                &order.init_bytes,
            )
            .await;
        let queued = queued(&sent);
        (outcome(sent), queued)
    }

    async fn pay_rent(
        &self,
        order: &Prepared,
    ) -> (Submission, Option<u64>, Option<(String, String)>) {
        self.pay_rent_recorded(order, rent_fuel(order), &mut |_| Ok(()))
            .await
    }

    async fn pay_rent_recorded(
        &self,
        order: &Prepared,
        fuel: u128,
        record: &mut (dyn FnMut(u64) -> std::result::Result<(), String> + Send),
    ) -> (Submission, Option<u64>, Option<(String, String)>) {
        if self.payer != order.payer {
            return (Submission::Refused, None, None);
        }
        let (key, call) = (self.signing_key(), rent_call(order));
        let (nonce, sent) = self
            .chain
            .send_recorded_with_fuel(&key, now_ms(), call, fuel, record)
            .await;
        let queued = queued(&sent);
        (outcome(sent), Some(nonce), queued)
    }
    async fn close(&self, order: &A64) -> (Submission, Option<u64>, Option<(String, String)>) {
        let call = close_call(order);
        self.close_funded(order, tee_seller::message_fuel(call.method_id(), &[]))
            .await
    }

    async fn close_funded(
        &self,
        order: &A64,
        fuel: u128,
    ) -> (Submission, Option<u64>, Option<(String, String)>) {
        let (nonce, sent) = self
            .chain
            .send_recorded_with_fuel(
                &self.signing_key(),
                now_ms(),
                close_call(order),
                fuel,
                &mut |_| Ok(()),
            )
            .await;
        let queued = queued(&sent);
        (outcome(sent), Some(nonce), queued)
    }

    async fn events(
        &self,
        order: &A64,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>)> {
        self.account_events(order, None, after).await
    }

    async fn account_events(
        &self,
        account: &A64,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>)> {
        self.chain
            .events(Some(account), name, after)
            .await
            .map_err(Error::Transport)
    }

    async fn codes(
        &self,
        contract: &A64,
        rows: &[Event],
        files: &[&[u8]],
    ) -> Result<Vec<Arc<[u8]>>> {
        let codes = self.chain.codes(contract, rows, files).await;
        codes.map_err(Error::Transport)
    }

    async fn answers(&self, nitro: &A64, wallet: &A64, from: u64) -> Result<Vec<Event>> {
        let answers = self.chain.module_answers(nitro, wallet, from).await;
        answers.map_err(Error::Transport)
    }

    async fn deployments(&self, nitro: &A64, from: u64) -> Result<Vec<Event>> {
        let name = facts::DEPLOY_RESULT;
        let events = self.chain.events_since(nitro, name, from).await;
        events.map_err(Error::Transport)
    }

    async fn account(&self, address: &A64) -> Result<Account> {
        self.chain.account(address).await.map_err(Error::Transport)
    }

    async fn active_funds(&self, account: &A64) -> Result<Option<(u128, u128)>> {
        let funds = self
            .chain
            .contract_funds(account)
            .await
            .map_err(Error::Transport)?;
        let Some((balance, rent)) = funds else {
            return Ok(None);
        };
        let now = self.newest_block_time().await?;
        Ok(Some((balance, rent.owed(now).unwrap_or(rent.due))))
    }

    async fn newest_block_time(&self) -> Result<u64> {
        self.chain
            .newest_block_time()
            .await
            .map_err(Error::Transport)
    }

    fn block_production(&self) -> Duration {
        self.chain.block_production()
    }

    fn payer_address(&self) -> A64 {
        self.payer
    }
    fn wallet_pubkey(&self) -> Result<[u8; 32]> {
        tee_seller::network::wallet_public(&self.deploy_key).map_err(|_| Error::Invalid)
    }
}

/// The proved events read so far of each account and event name, with the cursor after the last
/// row: each later read resumes after it (M C17.1, "Page and resume after the last processed
/// row").
type EventViews = BTreeMap<(A64, Option<&'static str>), (Proved, Option<String>)>;
type Proved = Vec<Event>;

#[derive(Default)]
pub struct ProvedEvents {
    // The nonce of each transfer whose outcome is unknown. It is not repeated until it is over.
    restoring: Mutex<BTreeMap<A64, u64>>,
    /// The nonce of the last rent payment to each order that waits for it.
    rents: Mutex<BTreeMap<A64, u64>>,
    funding_dir: Option<std::path::PathBuf>,
    views: Mutex<EventViews>,
    // S3: a subsequent connection must not revive expired authority on an older block view.
    newest_time: AtomicU64,
}

impl ProvedEvents {
    /// Keep unresolved owner payments with the saved rental across restarts.
    pub fn with_funding_dir(dir: std::path::PathBuf) -> Self {
        Self {
            funding_dir: Some(dir),
            ..Self::default()
        }
    }

    /// The file with the nonce of the rent payment of `order`.
    fn rent_file(&self, order: &Prepared) -> Option<std::path::PathBuf> {
        let name = format!("{}.rent", hex::encode(order.address));
        self.funding_dir.as_ref().map(|dir| dir.join(name))
    }
}

/// The client of one customer under one authorized NetworkRelease (Interfaces §3): the pinned
/// verifier policies of the daughter platforms and the DaughterManifest openings of the GOSH
/// release distribution, which authorize nothing until the proved K3 admission names their digest.
pub struct Client<C: Chain> {
    pub chain: C,
    pub release: NetworkRelease,
    pub connector: Arc<dyn Connector>,
    /// The pinned policy of each daughter platform, `snp` or `tdx`.
    pub trust: BTreeMap<String, Trust>,
    /// K4: public Nitro verifier executable openings, including historical selections.
    pub nitro_verifier_wasms: Vec<Vec<u8>>,
    pub manifests: Vec<Vec<u8>>,
    /// The proved facts read so far; empty at the start.
    pub proved: ProvedEvents,
}

/// A submission whose native outcome `follow` awaits: for a call through the customer wallet,
/// the wallet, its `tee.call.failed` rows already seen and the call's W1 ingress nonce (M G11);
/// and, when its outcome is unknown, the node that queued its message and the message hash (P19).
struct Awaited<'a> {
    call: Option<(&'a A64, usize, Option<u64>)>,
    queued: Option<&'a (String, String)>,
    /// The delivery is awaited, which a given up order never gets (M D4).
    delivery: bool,
}

/// `get_info`: authentic lifecycle and profile facts of the order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info {
    pub order: A64,
    /// `awaiting_funding`, `pending`, `active` or `closed`.
    pub state: &'static str,
    pub profile: Profile,
    pub seller_wallet: Option<A64>,
    pub starts_at: Option<u64>,
    pub ends_at: Option<u64>,
    /// The address box of the current binding, which only the order's access key opens.
    pub endpoint: Option<[u8; address::LEN]>,
    pub closed: Option<Closed>,
}

impl<C: Chain> Client<C> {
    /// Keep the rent and the two payments for the close beside the fixed account balance.
    /// A pending wallet call survives a restart and prevents a second payment.
    pub(crate) async fn restore_order(&self, order: &Prepared) -> Result<bool> {
        let to = order.address;
        let restoring = || {
            let work = self.proved.restoring.lock();
            work.unwrap_or_else(|e| e.into_inner())
        };
        let dir = self.proved.funding_dir.as_ref();
        let marker = dir.map(|dir| dir.join(format!("{}.funding", hex::encode(to))));
        let clear = || -> Result<()> {
            restoring().remove(&to);
            match marker.as_ref().map(std::fs::remove_file) {
                Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => {
                    Err(Error::State("cannot clear rental funding"))
                }
                _ => Ok(()),
            }
        };
        // The mark of an earlier run of the program. What became of its transfer is read before
        // the balance, which then holds a transfer that ran.
        let marked = match marker.as_ref().map(std::fs::read_to_string) {
            Some(Ok(nonce)) => Some(nonce.parse().unwrap_or(0)),
            Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(Error::State("cannot read rental funding"));
            }
            _ => None,
        };
        let pending = restoring().get(&to).copied().or(marked);
        if let Some(nonce) = pending {
            if self.chain.settled(&to, nonce).await {
                clear()?;
            } else {
                restoring().insert(to, nonce);
            }
        }
        let Some((balance, debt)) = self.chain.active_funds(&to).await? else {
            return Ok(false);
        };
        let held = held(order.rent).ok_or(Error::Invalid)?;
        if balance.saturating_sub(debt) >= held.saturating_add(tee_seller::ACCOUNT_MINIMUM) {
            clear()?;
            return Ok(false);
        }
        let missing = held
            .saturating_add(tee_seller::ACCOUNT_START)
            .saturating_add(debt)
            .saturating_sub(balance);
        if !self.chain.can_open(missing).await {
            return Err(Error::Refused);
        }
        {
            let mut work = restoring();
            if work.contains_key(&to) {
                return Ok(true);
            }
            work.insert(to, 0);
        }
        // The mark holds the nonce from the start, so that a restart finds the transfer.
        let mut kept = true;
        let mut record = |nonce: u64| {
            restoring().insert(to, nonce);
            let Some(path) = &marker else { return Ok(()) };
            let written = keep_nonce(path, nonce);
            kept = written.is_ok();
            written.map_err(|error| error.to_string())
        };
        let sent = self.chain.fund_recorded(&to, missing, &mut record).await;
        if sent == Submission::Refused {
            clear()?;
            return Err(if kept {
                Error::Refused
            } else {
                Error::State("cannot record rental funding")
            });
        }
        Ok(true)
    }

    /// Reads the order's proven events until `done` holds for its lifecycle: one read per block
    /// production time, also until the delivery or the refusal of the paid order, at once after a
    /// read that took longer (M 3.1). Each operation-specific read covers the full order scope and
    /// retains previously proved rows (S3); late archival may precede an old cursor. With an `awaited` submission a failed read decides
    /// nothing and the next read follows (X2); it ends with the status of the first
    /// `tee.call.failed` of the call's wallet to the order after its first `seen` rows that names
    /// the call's W1 ingress `nonce` (M G11), and as refused on the answer of the node that
    /// queued the submission that its message left the queue without being consumed (P19). A
    /// message that no node took gives neither: past its end it is `lost` once the chain shows
    /// that it did not run.
    async fn follow(
        &self,
        order: &Prepared,
        done: impl Fn(&Lifecycle) -> bool,
        awaited: Option<Awaited<'_>>,
    ) -> Result<Lifecycle> {
        let verified = order.verified();
        let sent = tokio::time::Instant::now();
        let mut next_read = sent;
        loop {
            tokio::time::sleep_until(next_read).await;
            next_read = tokio::time::Instant::now() + self.chain.block_production();
            let (rows, next) = match self.chain.events(&order.address, None).await {
                Ok(read) => read,
                Err(_) if awaited.is_some() => continue,
                Err(e) => return Err(e),
            };
            let current = match self.remember_current(&order.address, None, rows, next) {
                Ok(current) => current,
                Err(_) if awaited.is_some() => continue,
                Err(e) => return Err(e),
            };
            let state = advance(&self.release, &verified, Lifecycle::Absent, &current)?;
            if done(&state)
                && matches!(&state, Lifecycle::Active(_))
                && self.chain.payer_address() == order.payer
            {
                // The next reading makes a top-up that failed now.
                let _ = self.restore_order(order).await;
            }
            if done(&state) {
                return Ok(state);
            }
            let Some(awaited) = &awaited else { continue };
            if awaited.delivery && state == Lifecycle::Pending {
                if let Ok(Some(reason)) = self.given_up(order, &current).await {
                    return Err(Error::Undelivered { reason, refund: 0 });
                }
            }
            if let Some((wallet, seen, nonce)) = awaited.call {
                if let Ok(rows) = self.account_events(wallet, Some(CALL_FAILED)).await {
                    let failed = rows
                        .iter()
                        .skip(seen)
                        .filter_map(|event| call_failed(event, wallet))
                        .find(|f| f.to == order.address && Some(f.nonce) == nonce);
                    if let Some(failed) = failed {
                        return Err(Error::Failed(failed.status));
                    }
                }
            }
            if let Some((node, hash)) = awaited.queued {
                if self.chain.message_status(node, hash).await.is_some() {
                    return Err(Error::Refused);
                }
            }
            if awaited.call.is_some() || sent.elapsed() > message_life() {
                // The deploy runs once at its address, whenever it is sent again.
                let undeployed = Ok(Account::Uninitialized {
                    shell: order.reserve(),
                });
                let never_ran = match awaited.call {
                    Some((_, _, Some(nonce))) => {
                        self.chain.call_never_ran(&order.address, nonce).await
                    }
                    Some(_) => self.chain.never_ran(&order.address).await,
                    None => self.chain.account(&order.address).await == undeployed,
                };
                if never_ran {
                    return Err(lost());
                }
            }
        }
    }

    /// The proved events of `account`, of `name` if given: those read before and the rows after
    /// their cursor. Rows read after a cursor that another read has already moved are dropped,
    /// so concurrent reads never hold a row twice.
    pub(crate) async fn account_events(
        &self,
        account: &A64,
        name: Option<&'static str>,
    ) -> Result<Vec<Event>> {
        let key = (*account, name);
        let after = self
            .proved
            .views
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .and_then(|(_, cursor)| cursor.clone());
        let (more, next) = self
            .chain
            .account_events(account, name, after.clone())
            .await?;
        let mut held = self.proved.views.lock().unwrap_or_else(|e| e.into_inner());
        let (events, cursor) = held.entry(key).or_default();
        if *cursor == after {
            facts::read_on(events, more);
            if next.is_some() {
                *cursor = next;
            }
        }
        Ok(events.clone())
    }

    /// S3: an authority read is a fresh complete scope, not an incremental cursor.
    /// A delayed archived row can precede the previous cursor; a read that loses
    /// already proved rows cannot renew authority, including a concurrent stale read.
    pub(crate) async fn proved_current(
        &self,
        account: &A64,
        name: Option<&'static str>,
    ) -> Result<Vec<Event>> {
        let (current, next) = self.chain.account_events(account, name, None).await?;
        self.remember_current(account, name, current, next)
    }

    fn remember_current(
        &self,
        account: &A64,
        name: Option<&'static str>,
        current: Vec<Event>,
        next: Option<String>,
    ) -> Result<Vec<Event>> {
        let mut held = self.proved.views.lock().unwrap_or_else(|e| e.into_inner());
        let (events, cursor) = held.entry((*account, name)).or_default();
        if !facts::extends_known(events, &current) {
            return Err(Error::Unverified("incomplete authority view"));
        }
        *events = current;
        *cursor = next;
        Ok(events.clone())
    }

    /// `create`: validates the order before any principal moves, funds and deploys it exactly
    /// once, waits for the proved delivery and opens the verified session. An order whose last
    /// attempt failed is closed; the error names the reason and the refund (M D4).
    pub async fn create(&self, request: &Request, access: &SigningKey) -> Result<Sandbox> {
        // §2: the funded address is that of the key that signs the deploy and owns the order.
        if self.chain.wallet_pubkey()? != request.customer_pubkey {
            return Err(Error::Invalid);
        }
        if facts::code_store(&self.release) != Some(self.chain.code_store()) {
            return Err(Error::Unverified("network release"));
        }
        let order = prepare(&self.release, request)?;
        if order.payer != self.chain.payer_address() {
            return Err(Error::Invalid);
        }
        if access.verifying_key().to_bytes() != request.access_key {
            return Err(Error::Invalid);
        }
        // §2 "checked rent/fees": with less, the principal would stay at an address without a
        // contract, or at an order that no seller delivers.
        if request.native_fees < self.chain.order_fees() {
            return Err(Error::State("the native fees do not cover the order"));
        }
        if self.follow(&order, |_| true, None).await? != Lifecycle::Absent {
            return Err(Error::State("order exists"));
        }
        // §2: reconcile the actual balance and account state; never a second rental principal.
        // A funded uninitialized address takes only the deploy of the same validated body.
        match self.chain.account(&order.address).await? {
            Account::Absent | Account::Uninitialized { shell: 0 } => {
                self.approved().await?;
                if !self.chain.can_open(order.principal).await {
                    return Err(Error::Refused);
                }
                match self.chain.fund(&order.address, order.reserve()).await {
                    (Submission::Refused, _) => return Err(Error::Refused),
                    // §2: the deploy waits for the funding's native outcome, the funded
                    // address; a consumed funding proves nothing yet, and an unresolved one is
                    // never repeated, or its node's answer that it was not consumed decides it.
                    (_, queued) => self.funded(&order, queued.as_ref()).await?,
                }
            }
            Account::Uninitialized { shell } if shell >= order.reserve() => {}
            _ => return Err(Error::State("order address holds a balance or an account")),
        }
        // §2, X2: an unresolved deploy is never repeated; the order's native lifecycle decides
        // it, or its node's answer that it was not consumed.
        let (sent, queued) = self.chain.deploy(&order).await;
        if sent == Submission::Refused {
            return Err(Error::Refused);
        }
        let initialized = self
            .follow(
                &order,
                |s| !matches!(s, Lifecycle::Absent),
                Some(Awaited {
                    call: None,
                    queued: queued.as_ref(),
                    delivery: false,
                }),
            )
            .await?;
        if initialized != Lifecycle::AwaitingFunding {
            return Err(Error::State("lease already funded"));
        }
        self.rent(&order, access, None).await
    }

    /// §2: continues an order that an earlier run left in `awaiting_funding`: the payment of that run
    /// is awaited, and the rent goes again only once that one is over without an effect (P19).
    pub async fn resume(&self, order: &Prepared, access: &SigningKey) -> Result<Sandbox> {
        let kept = {
            let rents = self.proved.rents.lock().unwrap_or_else(|e| e.into_inner());
            rents.get(&order.address).copied()
        };
        let earlier = match (
            kept,
            self.proved.rent_file(order).map(std::fs::read_to_string),
        ) {
            (Some(nonce), _) => Some(nonce),
            (None, Some(Ok(nonce))) => {
                let bad = Error::State("cannot read the rent payment");
                Some(nonce.parse().map_err(|_| bad)?)
            }
            (None, Some(Err(e))) if e.kind() == std::io::ErrorKind::NotFound => None,
            _ => return Err(Error::State("the earlier rent payment is unknown")),
        };
        // Nothing is paid under a release that is retired by now.
        self.approved().await?;
        self.rent(order, access, earlier).await
    }

    /// The single rent payment of the deployed order, then its delivery and session. `earlier` is
    /// the nonce of a payment whose outcome is still to be read.
    async fn rent(
        &self,
        order: &Prepared,
        access: &SigningKey,
        mut earlier: Option<u64>,
    ) -> Result<Sandbox> {
        let file = self.proved.rent_file(order);
        let rents = || self.proved.rents.lock().unwrap_or_else(|e| e.into_inner());
        let fuel = rent_fuel(order);
        let state = loop {
            let resumed = earlier.is_some();
            let (nonce, queued) = match earlier.take() {
                Some(nonce) => (Some(nonce), None),
                None => {
                    let mut record = |nonce: u64| {
                        rents().insert(order.address, nonce);
                        let kept = file.as_ref().map_or(Ok(()), |path| keep_nonce(path, nonce));
                        kept.map_err(|error| error.to_string())
                    };
                    let paid = self.chain.pay_rent_recorded(order, fuel, &mut record).await;
                    let (sent, nonce, queued) = paid;
                    if sent == Submission::Refused {
                        return Err(Error::Refused);
                    }
                    (nonce, queued)
                }
            };
            let awaited = Awaited {
                call: Some((&order.payer, 0, nonce)),
                queued: queued.as_ref(),
                delivery: true,
            };
            let done = |s: &Lifecycle| matches!(s, Lifecycle::Active(_) | Lifecycle::Closed { .. });
            match self.follow(order, done, Some(awaited)).await {
                // It is over and paid nothing.
                Err(Error::Transport(_)) => {}
                Err(Error::Failed(_) | Error::Refused) if resumed => {}
                Err(Error::Failed(31)) => {
                    eprintln!("release error: the rent payment ran out of its receiver reserve of {fuel} SHELL base units");
                    break Err(Error::Failed(31));
                }
                state => break state,
            }
        };
        if state.is_ok() {
            rents().remove(&order.address);
            let _ = file.map(std::fs::remove_file);
        }
        let state = match state {
            Err(Error::Undelivered { reason, .. }) => {
                self.close_undelivered(order, reason).await?;
                return self.connect(order, access).await;
            }
            state => state?,
        };
        if !matches!(state, Lifecycle::Active(_)) {
            return Err(Error::State("closed"));
        }
        self.connect(order, access).await
    }

    /// §2, Interfaces §3: nothing is paid under a release of another network or package vector than
    /// this link's, for another code than the release's, under a release whose ids do not follow
    /// from that code (K1), or under one that no current daughter release of K3 opens. M U4: nor by a
    /// program whose own miner release is retired at the same chain time, by the same events of K3.
    async fn approved(&self) -> Result<()> {
        let r = &self.release;
        let code = (r.order_code_hash, r.order_descriptor_hash);
        let selected = tee_seller::sandbox::order_selection(r);
        if self.chain.order_code()? != code || selected != r.order_selected_code_id {
            return Err(Error::Unverified("order code"));
        }
        let now = self.chain.newest_block_time().await?;
        let mut approved = Err(Error::Unverified("daughter release"));
        for manifest in &self.manifests {
            match self.appraisers(manifest, &[now]).await {
                Err(Error::Unverified(_)) => {}
                read => {
                    approved = read.map(drop);
                    break;
                }
            }
        }
        let k3 = self.chain.code_store();
        let held = self.proved.views.lock().unwrap_or_else(|e| e.into_inner());
        let retiring = held
            .get(&(k3, None))
            .map(|(events, _)| facts::retiring(&k3, events));
        let own = |(release, at): (&[u8; 32], &u64)| hex::encode(release) == RELEASE && *at <= now;
        if retiring.is_some_and(|retiring| retiring.iter().any(own)) {
            return Err(OUTDATED);
        }
        approved
    }

    /// M K4: the pinned policy of `platform` with the executable that its `verifier` runs by its
    /// `selections`.
    async fn current_trust(
        &self,
        platform: &str,
        verifier: &A64,
        selections: &[Event],
    ) -> Result<Trust> {
        let pinned = self.trust.get(platform);
        let pinned = pinned.ok_or(Error::Unverified("daughter policy"))?;
        let current = tee_seller::network::code::current(selections);
        let files = [&pinned.verifier_wasm[..]];
        let codes = self.chain.codes(verifier, current, &files).await?;
        let code = codes.last();
        Ok(Trust {
            critical_at: pinned.critical_at,
            verifier_wasm: code.map(|code| code.to_vec()).unwrap_or_default(),
        })
    }

    /// Interfaces §3: the appraisers of the daughter release of `manifest`, one for each chain time
    /// of `times`, under the proved events of K3 and of its platform verifier, with that verifier
    /// and both readings.
    async fn appraisers(
        &self,
        manifest: &[u8],
        times: &[u64],
    ) -> Result<(Vec<DaughterAppraiser>, A64, Proved, Proved)> {
        let bad = |what| Error::Unverified(what);
        let platform = DaughterManifest::from_canonical(manifest)
            .map_err(|_| bad("daughter manifest"))?
            .platform();
        let k3 = facts::code_store(&self.release).ok_or(bad("release"))?;
        let verifier = facts::verifier(&self.release, platform).ok_or(bad("release"))?;
        let code_store = self.proved_current(&k3, None).await?;
        // K4, Extensions X12: the platform verifier's selections, its `tee.code.selected` or,
        // never upgraded, its `avm.account.init`, so all its events.
        let selections = self.proved_current(&verifier, None).await?;
        let trust = &self.current_trust(platform, &verifier, &selections).await?;
        let appraisers: Option<_> = times
            .iter()
            .map(|&time| {
                DaughterAppraiser::authorized(
                    trust,
                    &self.release,
                    manifest,
                    &code_store,
                    &selections,
                    time,
                )
            })
            .collect();
        let appraisers = appraisers.ok_or(bad("daughter release"))?;
        Ok((appraisers, verifier, code_store, selections))
    }

    /// The order address's actual account, read once per block production time (M 3.1) until
    /// it holds the principal uninitialized; an initialized account or another balance there
    /// stops the creation, and so does the answer of the node that queued the funding, `queued`,
    /// that its message left the queue without being consumed (P19), or the chain's proof
    /// that it did not run. A failed read decides nothing (X2).
    async fn funded(&self, order: &Prepared, queued: Option<&(String, String)>) -> Result<()> {
        loop {
            tokio::time::sleep(self.chain.block_production()).await;
            match self.chain.account(&order.address).await {
                Ok(Account::Uninitialized { shell }) if shell >= order.reserve() => return Ok(()),
                Ok(Account::Absent | Account::Uninitialized { shell: 0 }) | Err(_) => {}
                Ok(_) => return Err(Error::State("order address holds a balance or an account")),
            }
            if let Some((node, hash)) = queued {
                if self.chain.message_status(node, hash).await.is_some() {
                    return Err(Error::Refused);
                }
            }
            if self.chain.never_ran(&order.address).await {
                return Err(lost());
            }
        }
    }

    /// M D4: why the waiting order gets no sandbox, once the last attempt of the seller's module
    /// failed or the time since the payment exceeds the ordered time; `None` while it can still be
    /// delivered or has ended. Only the customer's wallet closes such an order:
    /// [`Client::close_undelivered`] returns its principal.
    pub async fn undelivered(&self, order: &Prepared) -> Result<Option<String>> {
        let (rows, next) = self.chain.events(&order.address, None).await?;
        let current = self.remember_current(&order.address, None, rows, next)?;
        let state = advance(
            &self.release,
            &order.verified(),
            Lifecycle::Absent,
            &current,
        )?;
        if state != Lifecycle::Pending {
            return Ok(None);
        }
        self.given_up(order, &current).await
    }

    /// The reason of `undelivered` for the waiting order with these `events`. The ordered time runs
    /// from the block of the payment in the time of the chain, as the module counts it, and it ends
    /// the wait also when no module answered or its answers cannot be read.
    async fn given_up(&self, order: &Prepared, events: &[Event]) -> Result<Option<String>> {
        let Some(created) = events.first() else {
            return Ok(None);
        };
        let failed = self.failed(order, created.time).await;
        if let Ok(Some(_)) = failed {
            return failed;
        }
        let paid = events.iter().find(|event| event.event_name == ORDER_FUNDED);
        if let Some(paid) = paid {
            let now = self.chain.newest_block_time().await?;
            if now.saturating_sub(paid.time) > order.init.order.terms.seconds {
                return Ok(Some("order_time_exceeded".into()));
            }
        }
        failed
    }

    /// The reason of the module's last attempt in the answers since `from`, the creation of the order.
    async fn failed(&self, order: &Prepared, from: u64) -> Result<Option<String>> {
        let bad = Error::Unverified("release");
        let nitro = facts::verifier(&self.release, "nitro").ok_or(bad.clone())?;
        let results = self.chain.deployments(&nitro, from).await?;
        let (network, vector) = (&self.release.network, &self.release.market_package_vector);
        for failed in facts::undelivered(&self.release, &results) {
            let contract = sandbox_records::sbc3::operator_order(network, vector, &failed.operator)
                .map_err(|_| bad.clone())?;
            let rows = self.account_events(&contract, None).await?;
            let ours = rows.iter().any(|event| {
                facts::paid_daughter_order(&contract, &rows, &self.release, event).is_some_and(
                    |(paid, seller)| {
                        paid.order == failed.order
                            && paid.ordering_wallet == failed.wallet
                            && paid.lease == order.address
                            && seller == order.init.order.terms.seller_wallet
                    },
                )
            });
            if ours {
                return Ok(Some(failed.reason));
            }
        }
        Ok(None)
    }

    /// `connect`: the order's verified current state and original Delivery, then a fresh
    /// attestation and session exchange on a new actual connection.
    /// Security Protocol S3: the checks use the chain time of this reading, the newest block
    /// sampled before its events (M 3.1), never the local clock.
    pub async fn connect(&self, order: &Prepared, access: &SigningKey) -> Result<Sandbox> {
        let now = self.chain.newest_block_time().await?;
        if now < self.proved.newest_time.fetch_max(now, Ordering::SeqCst) {
            return Err(Error::Unverified("regressing chain time"));
        }
        let Lifecycle::Active(selected) = self.follow(order, |_| true, None).await? else {
            return Err(Error::State("not active"));
        };
        if now >= selected.delivered.ends_at {
            return Err(Error::State("expired"));
        }
        if now < self.proved.newest_time.load(Ordering::SeqCst) {
            return Err(Error::Unverified("regressing chain time"));
        }
        let (rekeys, sealed) = self.current(&selected)?;
        let lease = &selected.delivery.manifest.lease;
        let endpoint = address::open(access, address::SESSION, lease, &sealed)
            .map(|at| Origin(at.ip(), at.port()))
            .ok_or(Error::Unverified("sandbox address"))?;
        let mut exchange = self.connector.open(&endpoint, access).await?;
        let (token, recovery_capsule) = self
            .session(
                &selected,
                &rekeys,
                &endpoint,
                exchange.as_mut(),
                access,
                now,
            )
            .await?;
        Ok(Sandbox {
            order: order.clone(),
            selected: *selected,
            endpoint,
            exchange,
            token,
            recovery_capsule,
        })
    }

    /// [`lifecycle::current`] over the order's events as `follow` last read them.
    fn current(
        &self,
        selected: &VerifiedDelivery,
    ) -> Result<(Vec<Replacement>, [u8; address::LEN])> {
        let held = self.proved.views.lock().unwrap_or_else(|e| e.into_inner());
        let read = held.get(&(selected.delivery.manifest.lease, None));
        let (events, _) = read.ok_or(Error::State("absent"))?;
        lifecycle::current(selected, events)
    }

    async fn session(
        &self,
        selected: &VerifiedDelivery,
        rekeys: &[Replacement],
        endpoint: &Origin,
        exchange: &mut dyn Exchange,
        access: &SigningKey,
        now: u64,
    ) -> Result<(Zeroizing<[u8; 32]>, Option<[u8; CAPSULE_LEN]>)> {
        let json = || vec![("content-type", "application/json".to_owned())];
        let spki = exchange.spki_sha256();
        let mut challenge = [0u8; 32];
        OsRng.fill_bytes(&mut challenge);
        let request = session::attest_request(selected, &challenge);
        let live = session::attest_response(
            &ok(call(exchange, http::Method::POST, ATTEST, &json(), request).await?)?,
            &challenge,
        )?;
        let scope = Scope {
            lease: selected.delivery.manifest.lease,
            delivery_sha256: selected.delivery.sha256(),
        };
        let bytes = ok(call(
            exchange,
            http::Method::POST,
            SESSION,
            &json(),
            scope.to_canonical(),
        )
        .await?)?;
        let offer = session::offer(&bytes)?;
        // Extensions X12.1: the immutable evidence objects, read on this connection.
        let openings = session::read_openings(exchange, selected, &scope, &offer, &live).await?;
        let bad = |what| Error::Unverified(what);
        // Extensions X12: an old valid rekey signature is not current authority: the daughter's
        // replacements are exactly those the order accepted.
        let presented = openings.rekeys.iter().map(|r| r.record.sha256());
        if !presented.eq(rekeys.iter().map(|r| r.0)) {
            return Err(bad("current binding"));
        }
        let m = &selected.delivery.manifest;
        let manifest = self
            .manifests
            .iter()
            .find(|b| {
                DaughterManifest::from_canonical(b)
                    .is_ok_and(|d| d.release_id == m.daughter_release)
            })
            .ok_or(bad("daughter manifest"))?;
        // Security Protocol S5: the live opening is judged now, each original one at the chain time
        // at which the order accepted it, the delivery's and then every replacement's.
        let mut times = vec![now, selected.delivered.starts_at];
        times.extend(rekeys.iter().map(|r| r.1));
        let (appraisers, verifier, code_store, selections) =
            self.appraisers(manifest, &times).await?;
        let originals: Vec<&dyn Appraiser> = appraisers[1..]
            .iter()
            .map(|a| a as &dyn Appraiser)
            .collect();
        let placement = &openings.evidence.boot.record.placement;
        let (order_contract, nitro) = match placement {
            Placement::Module {
                module_operator,
                order,
                ordering_wallet,
                ..
            } => {
                let (network, vector) =
                    (&self.release.network, &self.release.market_package_vector);
                let oc = sandbox_records::sbc3::operator_order(network, vector, module_operator)
                    .map_err(|_| bad("release"))?;
                let nitro = facts::verifier(&self.release, "nitro").ok_or(bad("release"))?;
                let order_contract = self.proved_current(&oc, None).await?;
                let from = facts::recorded_since(&oc, *order, &order_contract)
                    .ok_or(bad("module delivery"))?;
                let answers = self.chain.answers(&nitro, ordering_wallet, from).await?;
                // S3: each lease reads from its own order opening, even for the same wallet.
                let name = Some(facts::DEPLOY_RESULT);
                let answers = self.remember_current(&m.lease, name, answers, None)?;
                (order_contract, answers)
            }
            Placement::Vlek { .. } => Default::default(),
        };
        let chain = ModuleChain {
            code_store: &code_store,
            order_contract: &order_contract,
            nitro: &nitro,
        };
        let module = match placement {
            Placement::Module { .. } => Some(Module {
                release: &self.release,
                lineage: facts::module_lineage(
                    &self.release,
                    placement,
                    &m.daughter_release,
                    &m.lease,
                    &m.seller_wallet,
                    &chain,
                )
                .ok_or(bad("module delivery"))?,
                chain,
            }),
            Placement::Vlek { .. } => None,
        };
        if let Some(module) = &module {
            let nitro = facts::verifier(&self.release, "nitro").ok_or(bad("release"))?;
            let mut history = self
                .proved_current(&nitro, Some(facts::ACCOUNT_INIT))
                .await?;
            history.extend(
                self.proved_current(&nitro, Some(facts::CODE_SELECTED))
                    .await?,
            );
            let files = self.nitro_verifier_wasms.iter().map(Vec::as_slice);
            let files: Vec<_> = files.collect();
            let codes = self.chain.codes(&nitro, &history, &files).await?;
            let codes = codes.iter().map(|code| &code[..]);
            let epoch = facts::nitro_epoch(&self.release, &history, codes, now)
                .ok_or(bad("Nitro epoch opening"))?;
            if module.lineage.current_nitro_epoch != epoch {
                return Err(bad("stale Nitro epoch"));
            }
        }
        let access_record = session::check_offer(
            selected,
            &scope,
            &offer,
            &openings,
            &live,
            &spki,
            &appraisers[0],
            &originals,
            module.as_ref(),
        )?;
        // Interfaces §4.3: the opened address is the one of the current binding's Boot.
        let replaced = openings.rekeys.last().map(|r| &r.evidence.boot);
        if replaced.unwrap_or(&openings.evidence.boot).record.endpoint != *endpoint {
            return Err(bad("sandbox address"));
        }
        // Interfaces §4.3: the successful Init and original installed authority of the Session's K1
        // inference wallet, from its own proven events, not from the supplied locator.
        if let Some(i) = &m.inference {
            let sandbox_records::BuyerWalletIdentity::Stable { ref wallet_id, .. } = i.buyer_wallet
            else {
                return Err(bad("buyer Wallet identity"));
            };
            let (network, vector) = (&self.release.network, &self.release.market_package_vector);
            let wallet = sandbox_records::sbc3::wallet(network, vector, wallet_id)
                .map_err(|_| bad("release"))?;
            let events = self.proved_current(&wallet, None).await?;
            if tee_seller::daughter_chain::prepared_buyer(
                &self.release,
                &selected.payer,
                &m.lease,
                i.buyer_wallet,
                &events,
            )
            .is_none_or(|proof| Some(proof) != openings.evidence.buyer_wallet_init)
            {
                return Err(bad("buyer wallet init"));
            }
        }
        // Extensions X12: the historical appraisal views of the delivery and of each replacement
        // name the platform verifier's proved selection with a policy of its code, and proved
        // admission facts.
        let e = &openings.evidence;
        let platform = DaughterManifest::from_canonical(manifest)
            .map_err(|_| bad("daughter manifest"))?
            .platform();
        let current = self.current_trust(platform, &verifier, &selections).await?;
        let replacements = openings.rekeys.iter().flat_map(|r| {
            let a = &r.evidence.authorization;
            [&a.boot_view, &a.session_view]
        });
        for view in [&e.boot_view, &e.session_view]
            .into_iter()
            .chain(replacements)
        {
            let trusts = self.trust.values().chain([&current]);
            let named = |policy| trusts.clone().all(|trust| trust.names(policy));
            if !facts::view_holds(view, &verifier, &selections, &[&code_store])
                || !view.policies.iter().all(named)
            {
                return Err(bad("appraisal view"));
            }
        }
        if now < self.proved.newest_time.load(Ordering::SeqCst) {
            return Err(bad("regressing chain time"));
        }
        let signature = access.sign(&access_record.sha256()).to_bytes();
        let submit = session::submit_request(&scope, &access_record, &signature);
        let bytes = ok(call(exchange, http::Method::POST, SESSION, &json(), submit).await?)?;
        let (token, capsule) = session::token(&bytes, m.inference.is_some())?;
        Ok((Zeroizing::new(token), capsule))
    }

    /// After create or connect, open the capsule before paying the customer-selected
    /// balance. Reconnect with the same funding directory after an unresolved call.
    pub async fn fund_inference(
        &self,
        sandbox: &Sandbox,
        recovery_secret: &[u8; 32],
        balance: u128,
    ) -> Result<()> {
        let order = &sandbox.order;
        let payer = self.chain.payer_address();
        let recovered = sandbox.recover(&self.release, recovery_secret)?;
        let to = recovered.wallet;
        let key = recovered.buyer_wallet_pubkey;
        drop(recovered);
        let identity = sandbox
            .selected
            .delivery
            .manifest
            .inference
            .ok_or(Error::Invalid)?
            .buyer_wallet;
        if payer != order.payer
            || identity.wallet_id() != facts::session_wallet_id(&payer, &order.address)
        {
            return Err(Error::Invalid);
        }
        let (path, mark) = self.mark(&to, "funding")?;
        let events = self.proved_current(&to, None).await?;
        if facts::prepared_buyer(&self.release, &payer, &order.address, identity, &events).is_none()
        {
            // Without its creation the Wallet gets no money, and after the paid end it never does.
            if self.chain.newest_block_time().await? >= sandbox.selected.delivered.ends_at {
                return Err(Error::State(
                    "the paid time ended without an inference wallet",
                ));
            }
            return Err(Error::Unverified("buyer wallet init"));
        }
        if facts::buyer_authorized(&self.release, &payer, &order.address, identity, &events) {
            return Ok(());
        }
        if facts::wallet_authority(&self.release, &to, &events)
            != Some((identity.wallet_id(), [0; 32], 0))
        {
            return Err(Error::State("inference authority changed"));
        }
        self.never_ran((&path, &mark), &to).await?;
        let now = self.chain.newest_block_time().await?;
        let Lifecycle::Active(current) = self.follow(order, |_| true, None).await? else {
            return Err(Error::State("not active"));
        };
        if now >= current.delivered.ends_at
            || now < self.proved.newest_time.load(Ordering::SeqCst)
            || current.delivery != sandbox.selected.delivery
            || current.payer != payer
        {
            return Err(Error::State("inactive inference delivery"));
        }
        // W1 attaches SHELL to the same internal message that changes generation zero.
        self.install((&path, &mark), to, &key, balance).await
    }

    /// W1: one owner call to the inference Wallet `to` with `value` that puts `key` in force. The file
    /// `path` keeps its nonce, and another call goes out only once the chain shows that this one never
    /// ran. The events of the Wallet show its effect.
    async fn install(
        &self,
        (path, mark): (&std::path::Path, &std::fs::File),
        to: A64,
        key: &[u8; 32],
        value: u128,
    ) -> Result<()> {
        let call = tee_seller::WalletCall {
            to,
            method: "wallet.set_operational_key".into(),
            value,
            body: serde_json::json!({"bytes":hex::encode(key)}),
        };
        let mut record = |nonce: u64| {
            let dir = path.parent().ok_or("no directory of the funding")?;
            std::fs::write(path, nonce.to_string())
                .and_then(|()| mark.sync_all())
                .and_then(|()| std::fs::File::open(dir)?.sync_all())
                .map_err(|e| e.to_string())
        };
        match self.chain.install_recorded(call, &mut record).await {
            Submission::Refused => {
                mark.set_len(0).map_err(io)?;
                Err(Error::Refused)
            }
            Submission::Accepted | Submission::Unknown => Err(Error::Unresolved),
        }
    }

    /// The file of an owner call to the inference Wallet `to`, open for this program alone.
    fn mark(&self, to: &A64, name: &str) -> Result<(std::path::PathBuf, std::fs::File)> {
        let dir = self.proved.funding_dir.as_ref();
        let dir = dir.ok_or(Error::State("save the rental before funding inference"))?;
        let path = dir.join(format!("{}.{name}", hex::encode(to)));
        let mark = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .map_err(io)?;
        mark.try_lock().map_err(|_| Error::Unresolved)?;
        Ok((path, mark))
    }

    /// `Unresolved` while the call to `to` that the file `path` keeps ran or still can. A call that the
    /// recipient refused gives `Failed` once and changed nothing: the file forgets it (M G11).
    async fn never_ran(
        &self,
        (path, mark): (&std::path::Path, &std::fs::File),
        to: &A64,
    ) -> Result<()> {
        let prior = std::fs::read_to_string(path).map_err(io)?;
        if prior.is_empty() {
            return Ok(());
        }
        let nonce = prior.parse().map_err(|_| Error::Unresolved)?;
        if self.chain.call_never_ran(to, nonce).await {
            return Ok(());
        }
        let payer = self.chain.payer_address();
        let rows = self.account_events(&payer, Some(CALL_FAILED)).await?;
        let mut failed = rows.iter().filter_map(|event| call_failed(event, &payer));
        let Some(failed) = failed.find(|f| f.to == *to && f.nonce == nonce) else {
            return Err(Error::Unresolved);
        };
        mark.set_len(0).map_err(io)?;
        Err(Error::Failed(failed.status))
    }

    /// Sandbox §5, W1: after the verified close the customer's main Wallet, the owner of the inference
    /// Wallet, puts `key` in the place of the machine's key. It needs neither the machine nor the
    /// capsule, and from then on only `key` spends what the Wallet holds. Gives the Wallet once the
    /// chain shows that key; none when the rental has no such Wallet or no key was ever installed.
    /// After `Unresolved` ask again: the call goes out again only if it never ran.
    pub async fn take_inference(&self, order: &Prepared, key: &[u8; 32]) -> Result<Option<A64>> {
        let Lifecycle::Closed { selected, .. } = self.follow(order, |_| true, None).await? else {
            return Err(Error::State("the rental is not closed"));
        };
        if selected.is_none_or(|last| last.delivery.manifest.inference.is_none()) {
            return Ok(None);
        }
        let id = facts::session_wallet_id(&order.payer, &order.address);
        let to = self
            .release
            .seller_wallet(&id)
            .map_err(|_| Error::Invalid)?;
        let events = self.proved_current(&to, None).await?;
        let (current, generation) = match facts::wallet_authority(&self.release, &to, &events) {
            Some((wallet, current, generation)) if wallet == id => (current, generation),
            None if events.is_empty()
                && std::fs::read(self.mark(&to, "funding")?.0)
                    .map_err(io)?
                    .is_empty() =>
            {
                // The key and the money go only to a Wallet whose creation was seen.
                eprintln!(
                    "the chain shows no creation of the inference wallet, so no money went into it"
                );
                return Ok(None);
            }
            _ => return Err(Error::Unverified("buyer wallet init")),
        };
        if generation == 0 {
            let (path, mark) = self.mark(&to, "funding")?;
            return match self.never_ran((&path, &mark), &to).await {
                // The money of a refused call is back in the customer's Wallet.
                Ok(()) | Err(Error::Failed(_)) => Ok(None),
                Err(error) => Err(error),
            };
        }
        if current == *key {
            return Ok(Some(to));
        }
        // The key of each generation is replaced by its own call.
        let (path, mark) = self.mark(&to, &format!("{generation}.return"))?;
        self.never_ran((&path, &mark), &to).await?;
        self.install((&path, &mark), to, key, 0).await?;
        Err(Error::Unresolved)
    }

    /// How many deals the orders of the inference Wallet `wallet` opened, by its own events: each order
    /// opens one deal unless its call failed (M G11).
    pub async fn inference_deals(&self, wallet: &A64) -> Result<usize> {
        let events = self.proved_current(wallet, None).await?;
        let order = tee_seller::method_id("market.order").to_string();
        let failed = |nonce: Option<&str>| {
            let mut failed = events.iter().filter(|e| e.event_name == CALL_FAILED);
            failed.any(|e| e.field("nonce", "u64") == nonce)
        };
        let orders = events.iter().filter(|e| {
            e.event_name == "tee.wallet.sent" && e.field("method", "u64") == Some(&order)
        });
        Ok(orders.filter(|e| !failed(e.field("nonce", "u64"))).count())
    }

    /// Sandbox §5, Extensions X2. After verified closure the customer can
    /// take over outstanding deals and spend unused funds with the retained
    /// capsule, including after the process that installed the key is gone.
    pub async fn recover_inference(
        &self,
        sandbox: &Sandbox,
        secret: &[u8; 32],
    ) -> Result<Recovered> {
        let order = &sandbox.order;
        let Lifecycle::Closed {
            selected: Some(last),
            ..
        } = self.follow(order, |_| true, None).await?
        else {
            return Err(Error::State("inference rental still open or undelivered"));
        };
        if last.delivery != sandbox.selected.delivery || last.payer != order.payer {
            return Err(Error::Unverified("different inference delivery"));
        }
        let recovered = sandbox.recover(&self.release, secret)?;
        if recovered.buyer_wallet_id != facts::session_wallet_id(&order.payer, &order.address) {
            return Err(Error::Unverified("inference wallet address"));
        }
        Ok(recovered)
    }

    /// `get_info`.
    pub async fn get_info(&self, order: &Prepared) -> Result<Info> {
        let state = self.follow(order, |_| true, None).await?;
        let mut info = Info {
            order: order.address,
            state: "pending",
            profile: order.init.order.terms.profile,
            seller_wallet: None,
            starts_at: None,
            ends_at: None,
            endpoint: None,
            closed: None,
        };
        let selected = match state {
            Lifecycle::Absent => return Err(Error::State("absent")),
            Lifecycle::AwaitingFunding => {
                info.state = "awaiting_funding";
                None
            }
            Lifecycle::Pending => None,
            Lifecycle::Active(w) => {
                info.state = "active";
                Some(w)
            }
            Lifecycle::Closed { closed, selected } => {
                info.state = "closed";
                info.closed = Some(closed);
                selected
            }
        };
        if let Some(w) = selected {
            info.seller_wallet = Some(w.delivered.seller_wallet);
            info.starts_at = Some(w.delivered.starts_at);
            info.ends_at = Some(w.delivered.ends_at);
            info.endpoint = Some(self.current(&w)?.1);
        }
        Ok(info)
    }

    /// `kill`: the customer's native close and its proven outcome: the order's close or the
    /// customer wallet's proven `tee.call.failed` of it (Interfaces §5 "report actual outcome").
    /// A close that the order refuses because its balance does not cover it changed nothing: the
    /// customer tops the order up and closes again.
    pub async fn kill(&self, order: &Prepared) -> Result<Closed> {
        let closed = self.end(order, false).await?;
        closed.ok_or(Error::State("not closed"))
    }

    /// M D4: closes the order that got no sandbox for `reason` and gives that reason with the refund as
    /// the error; `Ok` when the delivery came first, which stays open. The order takes the first of a
    /// close and a delivery that meet there (GOSH Sandbox §5): a close after the delivery pays only the
    /// seconds between them.
    pub async fn close_undelivered(&self, order: &Prepared, reason: String) -> Result<()> {
        match self.end(order, true).await? {
            None => Ok(()),
            Some(closed) if closed.delivered => Err(Error::State("closed")),
            Some(Closed { refund, .. }) => Err(Error::Undelivered { reason, refund }),
        }
    }

    /// `kill`; with `undelivered` a delivered order stays open, which gives `None`.
    async fn end(&self, order: &Prepared, undelivered: bool) -> Result<Option<Closed>> {
        let mut uncovered = false;
        loop {
            let state = self.follow(order, |_| true, None).await?;
            if undelivered && matches!(state, Lifecycle::Active(_)) {
                return Ok(None);
            }
            if uncovered || matches!(state, Lifecycle::Active(_)) {
                while matches!(
                    self.restore_order(order).await,
                    Ok(true) | Err(Error::Transport(_))
                ) {
                    tokio::time::sleep(self.chain.block_production()).await;
                }
            }
            let closed = self.close(order, state).await;
            if closed != Err(Error::Failed(NOT_COVERED)) {
                return closed.map(Some);
            }
            if !matches!(
                self.restore_order(order).await,
                Ok(true) | Err(Error::Transport(_))
            ) {
                return closed.map(Some);
            }
            uncovered = true;
        }
    }

    /// One close of the order in `state`. An unknown close is never repeated: its native outcome is
    /// awaited, or its node's answer that it was not consumed refuses it (X2, P19).
    async fn close(&self, order: &Prepared, state: Lifecycle) -> Result<Closed> {
        match state {
            Lifecycle::Closed { closed, .. } => return Ok(closed),
            Lifecycle::Absent => return Err(Error::State("absent")),
            _ => {}
        }
        let wallet = order.payer;
        // Extensions X7.1: the work of the Order grows with the orders that its lease authorized.
        let name = Some("tee.sandbox.order_authorized");
        let authorized = self.account_events(&order.address, name).await?.len();
        let fuel = tee_seller::sandbox_fuel("sandbox.close", authorized);
        let seen = self.account_events(&wallet, Some(CALL_FAILED)).await?.len();
        let (sent, nonce, queued) = self.chain.close_funded(&order.address, fuel).await;
        if sent == Submission::Refused {
            return Err(Error::Refused);
        }
        let result = self
            .follow(
                order,
                |s| matches!(s, Lifecycle::Closed { .. }),
                Some(Awaited {
                    delivery: false,
                    call: Some((&wallet, seen, nonce)),
                    queued: queued.as_ref(),
                }),
            )
            .await;
        match result {
            Ok(Lifecycle::Closed { closed, .. }) => Ok(closed),
            Ok(_) => Err(Error::State("not closed")),
            Err(error) => {
                if error == Error::Failed(31) {
                    eprintln!("release error: sandbox.close ran out of its receiver reserve of {fuel} SHELL base units");
                }
                Err(error)
            }
        }
    }
}

fn ok((status, body): (u16, Vec<u8>)) -> Result<Vec<u8>> {
    if status != 200 {
        return Err(Error::Status(status));
    }
    Ok(body)
}

/// A verified live sandbox: its order, verified delivery, connection and scoped token.
pub struct Sandbox {
    pub order: Prepared,
    pub selected: VerifiedDelivery,
    /// The Origin of the current binding, to which this connection is open.
    pub endpoint: Origin,
    exchange: Box<dyn Exchange>,
    token: Zeroizing<[u8; 32]>,
    /// The recovery capsule of the inference wallet, released after the verified delivery exactly
    /// when the Session has `inference = true` (Interfaces §4.3).
    pub recovery_capsule: Option<[u8; CAPSULE_LEN]>,
}

impl Sandbox {
    /// GOSH Sandbox §5: opens the released capsule with the customer's X25519 recovery secret and
    /// checks the seed's key against the delivered Session and its canonical K1 wallet, before the
    /// customer funds that wallet.
    pub fn recover(
        &self,
        release: &NetworkRelease,
        recovery_secret: &[u8; 32],
    ) -> Result<Recovered> {
        let capsule = self
            .recovery_capsule
            .as_ref()
            .ok_or(Error::State("no inference"))?;
        capsule::recover(
            release,
            &self.selected.delivery.manifest,
            recovery_secret,
            capsule,
        )
    }

    /// `commands.run` as `user` (`None`: E2B's default `user`).
    pub async fn run(
        &mut self,
        user: Option<&str>,
        cmd: &str,
        envs: &BTreeMap<String, String>,
        cwd: Option<&str>,
        output: &mut Output<'_>,
    ) -> Result<Outcome> {
        envd::run(
            self.exchange.as_mut(),
            &self.token,
            user,
            cmd,
            envs,
            cwd,
            output,
        )
        .await
    }

    /// `commands.connect` to a process of this sandbox.
    pub async fn attach(&mut self, pid: u32, output: &mut Output<'_>) -> Result<Outcome> {
        envd::attach(self.exchange.as_mut(), &self.token, pid, output).await
    }

    /// `commands.kill` of a process of this sandbox.
    pub async fn signal(&mut self, pid: u32, kill: bool) -> Result<()> {
        envd::signal(self.exchange.as_mut(), &self.token, pid, kill).await
    }

    pub async fn read(&mut self, user: Option<&str>, path: &str) -> Result<Vec<u8>> {
        envd::read(self.exchange.as_mut(), &self.token, user, path).await
    }

    pub async fn write(
        &mut self,
        user: Option<&str>,
        path: &str,
        data: Vec<u8>,
    ) -> Result<Vec<Entry>> {
        envd::write(self.exchange.as_mut(), &self.token, user, path, data).await
    }

    pub async fn list(&mut self, user: Option<&str>, path: &str) -> Result<Vec<Entry>> {
        envd::list(self.exchange.as_mut(), &self.token, user, path).await
    }

    /// The subscription sign-in of `provider` as `user` (GOSH Sandbox §5, Customer BYOP).
    pub async fn subscription_login(
        &mut self,
        user: Option<&str>,
        provider: Provider,
        output: &mut Output<'_>,
    ) -> Result<Outcome> {
        subscription::login(self.exchange.as_mut(), &self.token, user, provider, output).await
    }

    /// The Claude Code return code for a sign-in that waits on another connection.
    pub async fn subscription_code(&mut self, user: Option<&str>, code: &str) -> Result<()> {
        subscription::code(self.exchange.as_mut(), &self.token, user, code).await
    }

    pub async fn subscription_status(
        &mut self,
        user: Option<&str>,
        provider: Provider,
    ) -> Result<Auth> {
        subscription::status(self.exchange.as_mut(), &self.token, user, provider).await
    }

    pub async fn subscription_logout(
        &mut self,
        user: Option<&str>,
        provider: Provider,
    ) -> Result<()> {
        subscription::logout(self.exchange.as_mut(), &self.token, user, provider).await
    }

    /// Installs the official client of `provider` for `user` from an artifact checked against
    /// its publisher-authenticated SHA-256 commitment (GOSH Sandbox Extensions X5).
    pub async fn subscription_install(
        &mut self,
        user: Option<&str>,
        provider: Provider,
        artifact: Vec<u8>,
        sha256: &[u8; 32],
    ) -> Result<()> {
        subscription::install(
            self.exchange.as_mut(),
            &self.token,
            user,
            provider,
            artifact,
            sha256,
        )
        .await
    }

    /// Removes the client of `provider` and its state from the home of `user`.
    pub async fn subscription_remove(
        &mut self,
        user: Option<&str>,
        provider: Provider,
    ) -> Result<()> {
        subscription::remove(self.exchange.as_mut(), &self.token, user, provider).await
    }

    /// Runs the official client only while it is signed in with the subscription.
    pub async fn subscription_run(
        &mut self,
        user: Option<&str>,
        provider: Provider,
        args: &[&str],
        output: &mut Output<'_>,
    ) -> Result<Outcome> {
        subscription::run(
            self.exchange.as_mut(),
            &self.token,
            user,
            provider,
            args,
            output,
        )
        .await
    }
}
