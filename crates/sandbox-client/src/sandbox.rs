//! Interfaces §5: the GOSH SDK adapter's supported base operations: create, connect, get_info,
//! kill, commands and files, over the native order lifecycle and the verified connection.

use crate::capsule::{self, Recovered};
use crate::connection::{call, Connector, Exchange};
use crate::envd::{self, Entry, Outcome, Output};
use crate::lifecycle::{advance, buyer_wallet_init, Lifecycle, VerifiedDelivery, ACCOUNT_INIT};
use crate::order::{prepare, Prepared, Request};
use crate::session::{self, DaughterAppraiser, Module, ModuleChain, Trust};
use crate::subscription::{self, Auth, Provider};
use crate::{Error, Result};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use sandbox_records::canon::Origin;
use sandbox_records::sbc3::CAPSULE_LEN;
use sandbox_records::{DaughterManifest, NetworkRelease, Placement, Profile, Record, Scope, A64};
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tee_event_proof::{Event, Inbound};
use tee_seller::daughter_chain as facts;
use tee_seller::sandbox::{call_failed, close_call, Closed, Outcome as Submission, CALL_FAILED};
use zeroize::Zeroizing;

pub use tee_seller::network::Account;
pub use tee_seller::network::BookArtifacts as OrderArtifacts;

const ATTEST: &str = "/v1/sandbox/attest";
const SESSION: &str = "/v1/sandbox/session";

/// The customer's native chain link.
#[async_trait]
pub trait Chain: Send + Sync {
    /// W2: the one prefunding transfer of `value` from the customer wallet to `to`: its outcome
    /// and, when it is unknown, the node that queued its message and the message hash.
    async fn fund(&self, to: &A64, value: u128) -> (Submission, Option<(String, String)>);
    /// P19, AVM SDK `statuses-and-errors.md`: one status read of the message `message_hash` at
    /// `node`, the node that queued it; the node's text when the message left the queue without
    /// being consumed. Any other answer decides nothing.
    async fn message_status(&self, _node: &str, _message_hash: &str) -> Option<String> {
        None
    }
    /// The committed-code external deploy of the exact prepared order (§2): its outcome and,
    /// when it is unknown, the node that queued its message and the message hash.
    async fn deploy(&self, order: &Prepared) -> (Submission, Option<(String, String)>);
    /// `sandbox.close{}` from the canonical customer wallet (§5): its outcome, once it went out
    /// its W1 ingress nonce (M G11) and, when its outcome is unknown, the node that queued its
    /// message and the message hash.
    async fn close(&self, order: &A64) -> (Submission, Option<u64>, Option<(String, String)>);
    /// The order's own events after `after`, each proven with its transaction's inbound message.
    async fn events(
        &self,
        order: &A64,
        after: Option<String>,
    ) -> Result<(Vec<(Event, Inbound)>, Option<String>)>;
    /// The events of `account`, of `name` if given, after `after`, each proven with its
    /// transaction's inbound message, in chain order, and the cursor after the last row.
    async fn proved(
        &self,
        account: &A64,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<(Vec<(Event, Inbound)>, Option<String>)>;
    /// V12, X12: the answers of the Nitro verifier contract `nitro` to the orders of `wallet` since
    /// `from` (`daughter_chain::recorded_since`): its `deploy.result` and, of any order, its
    /// `deploy.daughter.rechecked`.
    async fn answers(
        &self,
        nitro: &A64,
        _wallet: &A64,
        from: u64,
    ) -> Result<Vec<(Event, Inbound)>> {
        let mut rows = self
            .proved(nitro, Some(facts::DEPLOY_RESULT), None)
            .await?
            .0;
        let rechecked = self.proved(nitro, Some(facts::DAUGHTER_RECHECKED), None);
        rows.extend(rechecked.await?.0);
        rows.retain(|(event, _)| event.time >= from);
        Ok(rows)
    }
    /// The actual account state and SHELL balance at `address` (§2).
    async fn account(&self, address: &A64) -> Result<Account>;
    /// The time of the newest block, sampled before a reading's events (M 3.1), seconds: the
    /// chain context of the client's checks (Security Protocol S3).
    async fn newest_block_time(&self) -> Result<u64>;
    /// The network's block production time, `time_to_produce_block_millis` (M 3.1).
    fn block_production(&self) -> Duration;
    /// The public key of the customer wallet key, which signs the deploy and owns the order (§2).
    fn wallet_pubkey(&self) -> Result<[u8; 32]>;
}

/// The Block Manager reading and the AVM SDK sending of `tee-seller`, with the customer wallet's
/// key. A consumed message is accepted, a message the node refused or did not consume is refused,
/// and every other answer leaves the submission unknown (§2, P19).
pub struct Network {
    pub chain: Arc<tee_seller::network::NetworkChain>,
    /// The customer wallet key, in the format the AVM SDK key file takes.
    pub wallet_key: Zeroizing<Vec<u8>>,
    pub artifacts: OrderArtifacts,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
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
    async fn fund(&self, to: &A64, value: u128) -> (Submission, Option<(String, String)>) {
        use tee_seller::Chain as _;
        let call = tee_seller::WalletCall {
            to: *to,
            method: "receive".into(),
            body: serde_json::json!({}),
            value,
        };
        let sent = self
            .chain
            .wallet_send(&self.wallet_key, now_ms(), call)
            .await;
        let queued = queued(&sent);
        (outcome(sent), queued)
    }

    async fn message_status(&self, node: &str, message_hash: &str) -> Option<String> {
        use tee_seller::Chain as _;
        self.chain.message_status(node, message_hash).await
    }

    async fn deploy(&self, order: &Prepared) -> (Submission, Option<(String, String)>) {
        let sent = self
            .chain
            .deploy_order(
                &self.wallet_key,
                &self.artifacts,
                &order.salt,
                &order.init_bytes,
            )
            .await;
        let queued = queued(&sent);
        (outcome(sent), queued)
    }

    async fn close(&self, order: &A64) -> (Submission, Option<u64>, Option<(String, String)>) {
        use tee_seller::Chain as _;
        let nonce = now_ms();
        let sent = self
            .chain
            .wallet_send(&self.wallet_key, nonce, close_call(order))
            .await;
        let queued = queued(&sent);
        (outcome(sent), Some(nonce), queued)
    }

    async fn events(
        &self,
        order: &A64,
        after: Option<String>,
    ) -> Result<(Vec<(Event, Inbound)>, Option<String>)> {
        self.chain
            .sandbox_order_events(order, after)
            .await
            .map_err(Error::Transport)
    }

    async fn proved(
        &self,
        account: &A64,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<(Vec<(Event, Inbound)>, Option<String>)> {
        self.chain
            .proved_events(account, name, after)
            .await
            .map_err(Error::Transport)
    }

    async fn answers(&self, nitro: &A64, wallet: &A64, from: u64) -> Result<Vec<(Event, Inbound)>> {
        let answers = self.chain.module_answers(nitro, wallet, from).await;
        answers.map_err(Error::Transport)
    }

    async fn account(&self, address: &A64) -> Result<Account> {
        self.chain.account(address).await.map_err(Error::Transport)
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

    fn wallet_pubkey(&self) -> Result<[u8; 32]> {
        tee_seller::network::wallet_public(&self.wallet_key).map_err(|_| Error::Invalid)
    }
}

/// The proved events read so far of each account and event name, with the cursor after the last
/// row: each later read resumes after it (M C17.1, "Page and resume after the last processed
/// row").
type EventViews = BTreeMap<(A64, Option<&'static str>), (Vec<(Event, Inbound)>, Option<String>)>;

#[derive(Default)]
pub struct ProvedEvents {
    views: Mutex<EventViews>,
    // S3: a subsequent connection must not revive expired authority on an older block view.
    newest_time: AtomicU64,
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
}

/// `get_info`: authentic lifecycle and profile facts of the order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info {
    pub order: A64,
    /// `pending`, `active` or `closed`.
    pub state: &'static str,
    pub profile: Profile,
    pub seller_wallet: Option<A64>,
    pub starts_at: Option<u64>,
    pub ends_at: Option<u64>,
    pub endpoint: Option<Origin>,
    pub closed: Option<Closed>,
}

impl<C: Chain> Client<C> {
    /// Reads the order's proven events until `done` holds for its lifecycle: one read per block
    /// production time, at once after a read that took longer (M 3.1). Each operation-specific
    /// read covers the full order scope and retains previously proved rows (S3); late archival
    /// may precede an old cursor. With an `awaited` submission a failed read decides
    /// nothing and the next read follows (X2); it ends with the status of the first
    /// `tee.call.failed` of the call's wallet to the order after its first `seen` rows that names
    /// the call's W1 ingress `nonce` (M G11), and as refused on the answer of the node that
    /// queued the submission that its message left the queue without being consumed (P19).
    async fn follow(
        &self,
        order: &Prepared,
        done: impl Fn(&Lifecycle) -> bool,
        awaited: Option<Awaited<'_>>,
    ) -> Result<Lifecycle> {
        let verified = order.verified();
        let mut started: Option<tokio::time::Instant> = None;
        loop {
            if let Some(at) = started {
                tokio::time::sleep_until(at + self.chain.block_production()).await;
            }
            started = Some(tokio::time::Instant::now());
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
            if done(&state) {
                return Ok(state);
            }
            let Some(awaited) = &awaited else { continue };
            if let Some((wallet, seen, nonce)) = awaited.call {
                if let Ok(rows) = self.proved(wallet, Some(CALL_FAILED)).await {
                    let failed = rows
                        .iter()
                        .skip(seen)
                        .filter_map(|(event, _)| call_failed(event, wallet))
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
        }
    }

    /// The proved events of `account`, of `name` if given: those read before and the rows after
    /// their cursor. Rows read after a cursor that another read has already moved are dropped,
    /// so concurrent reads never hold a row twice.
    pub(crate) async fn proved(
        &self,
        account: &A64,
        name: Option<&'static str>,
    ) -> Result<Vec<(Event, Inbound)>> {
        let key = (*account, name);
        let after = self
            .proved
            .views
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .and_then(|(_, cursor)| cursor.clone());
        let (more, next) = self.chain.proved(account, name, after.clone()).await?;
        let mut held = self.proved.views.lock().unwrap_or_else(|e| e.into_inner());
        let (events, cursor) = held.entry(key).or_default();
        if *cursor == after {
            events.extend(more);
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
    ) -> Result<Vec<(Event, Inbound)>> {
        let (current, next) = self.chain.proved(account, name, None).await?;
        self.remember_current(account, name, current, next)
    }

    fn remember_current(
        &self,
        account: &A64,
        name: Option<&'static str>,
        current: Vec<(Event, Inbound)>,
        next: Option<String>,
    ) -> Result<Vec<(Event, Inbound)>> {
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
    /// once, waits for the proved delivery and opens the verified session.
    pub async fn create(&self, request: &Request, access: &SigningKey) -> Result<Sandbox> {
        // §2: the funded address is that of the key that signs the deploy and owns the order.
        if self.chain.wallet_pubkey()? != request.customer_pubkey {
            return Err(Error::Invalid);
        }
        let order = prepare(&self.release, request)?;
        if access.verifying_key().to_bytes() != request.access_key {
            return Err(Error::Invalid);
        }
        if self.follow(&order, |_| true, None).await? != Lifecycle::Absent {
            return Err(Error::State("order exists"));
        }
        // §2: reconcile the actual balance and account state; never a second rental principal.
        // A funded uninitialized address takes only the deploy of the same validated body.
        match self.chain.account(&order.address).await? {
            Account::Absent | Account::Uninitialized { shell: 0 } => {
                match self.chain.fund(&order.address, order.principal).await {
                    (Submission::Refused, _) => return Err(Error::Refused),
                    // §2: the deploy waits for the funding's native outcome, the funded
                    // address; a consumed funding proves nothing yet, and an unresolved one is
                    // never repeated, or its node's answer that it was not consumed decides it.
                    (_, queued) => self.funded(&order, queued.as_ref()).await?,
                }
            }
            Account::Uninitialized { shell } if shell >= order.principal => {}
            _ => return Err(Error::State("order address holds a balance or an account")),
        }
        // §2, X2: an unresolved deploy is never repeated; the order's native lifecycle decides
        // it, or its node's answer that it was not consumed.
        let (sent, queued) = self.chain.deploy(&order).await;
        if sent == Submission::Refused {
            return Err(Error::Refused);
        }
        let awaited = Awaited {
            call: None,
            queued: queued.as_ref(),
        };
        let state = self
            .follow(
                &order,
                |s| matches!(s, Lifecycle::Active(_) | Lifecycle::Closed { .. }),
                Some(awaited),
            )
            .await?;
        if !matches!(state, Lifecycle::Active(_)) {
            return Err(Error::State("closed"));
        }
        self.connect(&order, access).await
    }

    /// The order address's actual account, read once per block production time (M 3.1) until
    /// it holds the principal uninitialized; an initialized account or another balance there
    /// stops the creation, and so does the answer of the node that queued the funding, `queued`,
    /// that its message left the queue without being consumed (P19). A failed read decides
    /// nothing (X2).
    async fn funded(&self, order: &Prepared, queued: Option<&(String, String)>) -> Result<()> {
        loop {
            tokio::time::sleep(self.chain.block_production()).await;
            match self.chain.account(&order.address).await {
                Ok(Account::Uninitialized { shell }) if shell >= order.principal => return Ok(()),
                Ok(Account::Absent | Account::Uninitialized { shell: 0 }) | Err(_) => {}
                Ok(_) => return Err(Error::State("order address holds a balance or an account")),
            }
            if let Some((node, hash)) = queued {
                if self.chain.message_status(node, hash).await.is_some() {
                    return Err(Error::Refused);
                }
            }
        }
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
        let mut exchange = self
            .connector
            .open(&selected.delivery.manifest.endpoint)
            .await?;
        let (token, recovery_capsule) = self
            .session(&selected, exchange.as_mut(), access, now)
            .await?;
        Ok(Sandbox {
            order: order.clone(),
            selected: *selected,
            exchange,
            token,
            recovery_capsule,
        })
    }

    async fn session(
        &self,
        selected: &VerifiedDelivery,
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
        let openings = session::read_openings(exchange, &scope, &offer, &live).await?;
        let bad = |what| Error::Unverified(what);
        let m = &selected.delivery.manifest;
        let manifest = self
            .manifests
            .iter()
            .find(|b| {
                DaughterManifest::from_canonical(b)
                    .is_ok_and(|d| d.release_id == m.daughter_release)
            })
            .ok_or(bad("daughter manifest"))?;
        let platform = DaughterManifest::from_canonical(manifest)
            .map_err(|_| bad("daughter manifest"))?
            .platform();
        let k3 = facts::code_store(&self.release).ok_or(bad("release"))?;
        let verifier = facts::verifier(&self.release, platform).ok_or(bad("release"))?;
        let code_store = self.proved_current(&k3, None).await?;
        // K4, Extensions X12: the platform verifier's selections, its `tee.code.selected` or,
        // never upgraded, its `avm.account.init`, so all its events.
        let selections = self.proved_current(&verifier, None).await?;
        let trust = self.trust.get(platform).ok_or(bad("daughter policy"))?;
        let appraiser = DaughterAppraiser::authorized(
            trust,
            &self.release,
            manifest,
            &code_store,
            &selections,
            now,
        )
        .ok_or(bad("daughter release"))?;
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
                // S3: the scope of this rental's wallet, as `proved_current` keeps an account's.
                let name = Some(facts::DEPLOY_RESULT);
                let answers = self.remember_current(ordering_wallet, name, answers, None)?;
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
            let epoch = facts::nitro_epoch(
                &self.release,
                &history,
                self.nitro_verifier_wasms.iter().map(Vec::as_slice),
                now,
            )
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
            &appraiser,
            module.as_ref(),
        )?;
        // Interfaces §4.3: the successful Init of the exact Session buyer key's canonical K1
        // inference wallet, from its own proven events, not from the supplied locator.
        if let Some(i) = &m.inference {
            let key = &i.buyer_wallet_pubkey;
            let (network, vector) = (&self.release.network, &self.release.market_package_vector);
            let wallet =
                sandbox_records::sbc3::wallet(network, vector, key).map_err(|_| bad("release"))?;
            let events = self.proved_current(&wallet, Some(ACCOUNT_INIT)).await?;
            if buyer_wallet_init(&self.release, key, &events) != openings.evidence.buyer_wallet_init
            {
                return Err(bad("buyer wallet init"));
            }
        }
        // Extensions X12: the original historical appraisal views name the platform verifier's
        // proved selection and proved admission facts.
        let e = &openings.evidence;
        for view in [&e.boot_view, &e.session_view] {
            if !facts::view_holds(view, &verifier, &selections, &[&code_store]) {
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

    /// `get_info`.
    pub async fn get_info(&self, order: &Prepared) -> Result<Info> {
        let state = self.follow(order, |_| true, None).await?;
        let mut info = Info {
            order: order.address,
            state: "pending",
            profile: order.init.terms.profile,
            seller_wallet: None,
            starts_at: None,
            ends_at: None,
            endpoint: None,
            closed: None,
        };
        let selected = match state {
            Lifecycle::Absent => return Err(Error::State("absent")),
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
            info.endpoint = Some(w.delivery.manifest.endpoint);
        }
        Ok(info)
    }

    /// `kill`: the customer's native close, once, and its proven outcome: the order's close or
    /// the customer wallet's proven `tee.call.failed` of it (Interfaces §5 "report actual
    /// outcome"). An unknown close is never repeated: its native outcome is awaited, or its
    /// node's answer that it was not consumed refuses it (X2, P19).
    pub async fn kill(&self, order: &Prepared) -> Result<Closed> {
        match self.follow(order, |_| true, None).await? {
            Lifecycle::Closed { closed, .. } => return Ok(closed),
            Lifecycle::Absent => return Err(Error::State("absent")),
            _ => {}
        }
        let (network, vector) = (&self.release.network, &self.release.market_package_vector);
        let wallet =
            sandbox_records::sbc3::wallet(network, vector, &order.init.terms.customer_pubkey)
                .map_err(|_| Error::Invalid)?;
        let seen = self.proved(&wallet, Some(CALL_FAILED)).await?.len();
        let (sent, nonce, queued) = self.chain.close(&order.address).await;
        if sent == Submission::Refused {
            return Err(Error::Refused);
        }
        match self
            .follow(
                order,
                |s| matches!(s, Lifecycle::Closed { .. }),
                Some(Awaited {
                    call: Some((&wallet, seen, nonce)),
                    queued: queued.as_ref(),
                }),
            )
            .await?
        {
            Lifecycle::Closed { closed, .. } => Ok(closed),
            _ => Err(Error::State("not closed")),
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
