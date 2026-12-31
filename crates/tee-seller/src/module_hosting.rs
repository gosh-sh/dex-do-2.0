//! GOSH Sandbox §3, Security Protocol S8.3: the module route of the seller's `Hosting`. The
//! parent buys daughters from the deployment module through its existing seller wallet, and
//! recovers every attempt, placement and disposal from chain events.
#![forbid(unsafe_code)]

use crate::address;
use crate::avm_events::Event;
use crate::daughter_chain::{self as dc, ModuleChain, VERIFIED};
use crate::daughter_tls::Tls;
use crate::network::{Account, SandboxMarket};
use crate::sandbox::{self, Outcome, Rent, VerifiedOrder};
use crate::sandbox_run::{Connection, Found, Hosting, Market, Placed, Rental, Submission};
use crate::state::EXTERNAL_EXPIRE_S;
use crate::WalletCall;
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use sandbox_records::canon::Origin;
use sandbox_records::{
    sbc3, Assignment, DaughterManifest, DaughterOrder, NetworkRelease, Placement, Record, A64,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

const WALLET_SENT: &str = "tee.wallet.sent";
const SENT_FIELDS: [(&str, &str); 5] = [
    ("body_sha256", "data"),
    ("method", "u64"),
    ("nonce", "u64"),
    ("to", "address"),
    ("value", "u128"),
];
const DELETE_ORDERED: &str = "deploy.delete.order";
const DELETE_COMPLETED: &str = "deploy.delete.completed";
const REFUND_REQUESTED: &str = "deploy.daughter.refund_requested";
const REFUND_SENT: &str = "deploy.daughter.refund_sent";

/// The chain as the ordering wallets use it.
#[async_trait]
pub trait OrderingChain: Send + Sync {
    /// The events of `account`, of `name` if given, in chain order.
    async fn events(&self, account: &A64, name: Option<&str>) -> Result<Vec<Event>, String>;
    /// V12, X12: the answers of the Nitro verifier contract `nitro` to the orders of `wallet` since
    /// `from` (`daughter_chain::recorded_since`): its `deploy.result` and, of any order, its
    /// `deploy.daughter.rechecked`.
    async fn answers(&self, nitro: &A64, _wallet: &A64, from: u64) -> Result<Vec<Event>, String> {
        let mut rows = self.events(nitro, Some(dc::DEPLOY_RESULT)).await?;
        rows.extend(self.events(nitro, Some(dc::DAUGHTER_RECHECKED)).await?);
        rows.retain(|event| event.time >= from);
        Ok(rows)
    }
    /// W1, G11: the events `name` of the calls of `wallet` to `_to`; an adapter can add those of
    /// its other calls.
    async fn calls(&self, wallet: &A64, name: &str, _to: &A64) -> Result<Vec<Event>, String> {
        self.events(wallet, Some(name)).await
    }
    /// W1: preserve send/callback order for the target across event names.
    async fn reserve_history(&self, wallet: &A64, _target: &A64) -> Result<Vec<Event>, String> {
        self.events(wallet, None).await
    }
    /// W1: the operational key that the miner holds now, once the Wallet names it; `None` when that is
    /// not known, or for a chain whose key never changes.
    async fn seller_key(&self) -> Option<SigningKey> {
        None
    }
    /// T §10.12: stores the key that signs the machine order of the rental `order` until the rental has
    /// ended; whether it is stored.
    async fn keep_key(&self, _order: &A64, _key: &SigningKey) -> bool {
        true
    }
    /// The keys that `keep_key` stored, also in an earlier run.
    fn kept_keys(&self) -> Vec<SigningKey> {
        Vec::new()
    }
    /// The account and its storage rent state, of one answer.
    async fn account(&self, address: &A64) -> Result<(Account, Option<Rent>), String>;
    /// Use the seller's existing signed transaction sequence.
    async fn fund(&self, call: WalletCall) -> Submission;
    async fn fund_with_fuel(&self, call: WalletCall, _fuel: u128) -> Submission {
        self.fund(call).await
    }
    /// P19: the message left its node's queue without being consumed.
    async fn not_consumed(&self, node: &str, message_hash: &str) -> bool;
    /// The newest finalized block time, in seconds.
    async fn finalized_time(&self) -> Result<u64, String>;
    fn now_ms(&self) -> u64;
}

#[async_trait]
impl OrderingChain for SandboxMarket {
    async fn events(&self, account: &A64, name: Option<&str>) -> Result<Vec<Event>, String> {
        self.facts(account, name, None).await
    }
    async fn calls(&self, wallet: &A64, name: &str, to: &A64) -> Result<Vec<Event>, String> {
        self.facts(wallet, Some(name), Some(to)).await
    }
    async fn reserve_history(&self, wallet: &A64, target: &A64) -> Result<Vec<Event>, String> {
        self.facts(wallet, None, Some(target)).await
    }
    async fn answers(&self, nitro: &A64, wallet: &A64, from: u64) -> Result<Vec<Event>, String> {
        self.chain.module_answers(nitro, wallet, from).await
    }
    async fn account(&self, address: &A64) -> Result<(Account, Option<Rent>), String> {
        self.chain.account_rent(address).await
    }
    async fn fund(&self, call: WalletCall) -> Submission {
        self.send(call).await
    }
    async fn fund_with_fuel(&self, call: WalletCall, fuel: u128) -> Submission {
        self.runtime.sandbox_funded(call, fuel).await
    }
    async fn seller_key(&self) -> Option<SigningKey> {
        let key = crate::network::seed(&self.runtime.wallet().await?).ok()?;
        Some(SigningKey::from_bytes(&key))
    }
    async fn keep_key(&self, order: &A64, key: &SigningKey) -> bool {
        self.runtime.assignments().keep_key(order, key);
        self.runtime.save_assignments().await
    }
    fn kept_keys(&self) -> Vec<SigningKey> {
        self.runtime.assignments().order_keys()
    }
    async fn not_consumed(&self, node: &str, message_hash: &str) -> bool {
        Market::not_consumed(self, node, message_hash).await
    }
    async fn finalized_time(&self) -> Result<u64, String> {
        self.chain.newest_block_time().await
    }
    fn now_ms(&self) -> u64 {
        use crate::GuestClock;
        crate::SystemClock.now_ms()
    }
}

/// One call and the guest time in seconds after its send.
type Sent = (Submission, u64);

/// The sends of one rental whose native result this run has not seen yet.
#[derive(Clone, Default)]
struct Sends {
    /// The ordering wallet's R2, its `delete_machine` and its request for the refund.
    order: Option<Sent>,
    delete: Option<Sent>,
    refund: Option<Sent>,
    /// Why the last pass sent no R2.
    unsent: Option<String>,
    /// Interfaces §4: the public key that signed the delivered order.
    signer: Option<[u8; 32]>,
    /// The ingress nonce of the last call whose exhausted receiver reserve is reported.
    exhausted: Option<u64>,
}

/// The module operator and its daughter that the parent buys.
pub struct Target {
    pub operator: [u8; 32],
    /// The operator's console tenant that the seller's image names.
    pub tenant: Option<[u8; 32]>,
    pub manifest: DaughterManifest,
}

pub struct ModuleHosting {
    release: NetworkRelease,
    target: Target,
    seller: SigningKey,
    /// W1: the keys that replaced `seller` in this run, the newest last. An order keeps the key
    /// that signed it.
    replaced: Mutex<Vec<SigningKey>>,
    seller_wallet: A64,
    seller_wallet_id: [u8; 32],
    order_contract: A64,
    chain: Arc<dyn OrderingChain>,
    tls: Tls,
    /// The guest time of this run's start, in milliseconds.
    started_ms: u64,
    sends: Mutex<BTreeMap<[u8; 32], Sends>>,
    /// Keep a shared-wallet R2 authorization and submission in one local order.
    order_gate: tokio::sync::Mutex<()>,
}

impl ModuleHosting {
    /// The seller signs purchases and authenticates the connection with its existing mining key.
    pub fn new(
        release: NetworkRelease,
        target: Target,
        seller: SigningKey,
        seller_wallet_id: [u8; 32],
        chain: Arc<dyn OrderingChain>,
        tls: Tls,
    ) -> Result<Self, String> {
        let (network, vector) = (&release.network, &release.market_package_vector);
        let key = seller_wallet_id;
        let invalid = |_| "invalid market contracts".to_owned();
        // The last key signs new orders.
        let mut keys = chain.kept_keys();
        keys.push(seller.clone());
        Ok(Self {
            seller_wallet_id,
            seller_wallet: sbc3::wallet(network, vector, &key).map_err(invalid)?,
            order_contract: sbc3::operator_order(network, vector, &target.operator)
                .map_err(invalid)?,
            release,
            target,
            seller,
            replaced: Mutex::new(keys),
            started_ms: chain.now_ms(),
            chain,
            tls,
            sends: Mutex::default(),
            order_gate: tokio::sync::Mutex::new(()),
        })
    }

    fn sends(&self) -> MutexGuard<'_, BTreeMap<[u8; 32], Sends>> {
        self.sends.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn replaced(&self) -> MutexGuard<'_, Vec<SigningKey>> {
        self.replaced.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// W1: the newest known operational key of the seller Wallet, which signs new orders.
    async fn signer(&self) -> SigningKey {
        let held = self.chain.seller_key().await;
        let mut replaced = self.replaced();
        if let Some(key) = held {
            replaced.retain(|known| *known != key);
            replaced.push(key);
        }
        replaced.last().unwrap_or(&self.seller).clone()
    }

    /// The key with the public key `public`, if this run has held it.
    fn held(&self, public: &[u8; 32]) -> Option<SigningKey> {
        let replaced = self.replaced();
        let mut keys = std::iter::once(&self.seller).chain(replaced.iter());
        keys.find(|key| key.verifying_key().to_bytes() == *public)
            .cloned()
    }

    /// Interfaces §4: the key that signed the order of `rental`, which its daughter knows.
    fn key_of(&self, rental: &Rental) -> SigningKey {
        let signer = self.sends().get(&rental.identity).and_then(|s| s.signer);
        let key = signer.and_then(|public| self.held(&public));
        key.unwrap_or_else(|| self.seller.clone())
    }

    /// W1: the nonces of the calls of `method` to the order contract among the `calls` of `wallet`,
    /// those with this body `body` if given.
    fn sent_nonces(
        &self,
        calls: &[Event],
        wallet: &A64,
        method: &str,
        body: Option<&Value>,
    ) -> Vec<u64> {
        let method = crate::method_id(method).to_string();
        let digest = body.map(|body| {
            let body = tee_market_api::k1::abi_bytes(body.to_string().as_bytes());
            hex::encode(sandbox_records::crypto::sha256(&body))
        });
        let sent = calls.iter().filter_map(|event| {
            let v = dc::values(event, wallet, WALLET_SENT, &SENT_FIELDS)?;
            let ours = v[1] == method && sandbox::address(v[3]) == Some(self.order_contract);
            let body = digest.as_ref().is_none_or(|digest| v[0] == digest);
            (ours && body).then(|| dc::number(v[2]))?
        });
        sent.collect()
    }

    /// R2: the nonces of the orders that `wallet` sent to the order contract without a refusal: the
    /// executed ones, and those without a result among `orders`, the events of the order contract
    /// read after `calls`. The contract takes the calls of one wallet in the order of their
    /// sending and gives each executed one its `deploy.order`.
    fn sent_orders(
        &self,
        calls: &[Event],
        orders: &[Event],
        wallet: &A64,
        refused: &[u64],
    ) -> (Vec<u64>, Vec<u64>) {
        let mut sent = self.sent_nonces(calls, wallet, "miner.order.order", None);
        sent.retain(|nonce| !refused.contains(nonce));
        let by = Some(hex::encode(wallet));
        let executed = orders.iter().filter(|event| {
            event.event_name == dc::DEPLOY_ORDER && event.field("wallet", "data") == by.as_deref()
        });
        let unanswered = sent.split_off(executed.count().min(sent.len()));
        (sent, unanswered)
    }

    /// R2: the rental's paid daughter order in the order contract's events.
    fn paid(&self, order: &VerifiedOrder, wallet: &A64, rows: &[Event]) -> Option<DaughterOrder> {
        rows.iter().find_map(|event| {
            let (paid, seller) =
                dc::paid_daughter_order(&self.order_contract, rows, &self.release, event)?;
            (paid.ordering_wallet == *wallet
                && paid.lease == order.order
                && seller == self.seller_wallet)
                .then_some(paid)
        })
    }

    /// K3: whether the daughter release `id` is retired.
    async fn retired(&self, id: &[u8; 32]) -> Result<bool, String> {
        let k3 = dc::code_store(&self.release).ok_or("invalid market contracts")?;
        let now = self.chain.finalized_time().await?;
        let rows = self.chain.events(&k3, Some(dc::DAUGHTER_RETIRING)).await?;
        let fields = [("release_id", "data"), ("retire_at", "u64")];
        let id = hex::encode(id);
        // A later notice replaces the scheduled time.
        for event in rows.iter().rev() {
            let v = dc::values(event, &k3, dc::DAUGHTER_RETIRING, &fields)
                .ok_or("invalid K3 retirement notice")?;
            if v[0] == id {
                let at = dc::number(v[1]).ok_or("invalid K3 retirement time")?;
                return Ok(at <= now);
            }
        }
        Ok(false)
    }

    /// The placement of a delivery that K3 certified, R7 recorded and the Nitro verifier accepted
    /// (§3), at the address that the key of the ordering wallet opens (T §22.6).
    async fn delivered(
        &self,
        paid: &DaughterOrder,
        rows: &[Event],
    ) -> Result<Option<Placed>, String> {
        let wallet = paid.ordering_wallet;
        let placement = Placement::Module {
            module_operator: self.target.operator,
            order: paid.order,
            ordering_wallet: wallet,
            provider: paid.provider,
            hosting_profile_sha256: paid.hosting_profile_sha256,
        };
        let k3 = dc::code_store(&self.release).ok_or("invalid market contracts")?;
        let certified = self.chain.events(&k3, Some(dc::DAUGHTER_CERTIFIED)).await?;
        let nitro = dc::verifier(&self.release, "nitro").ok_or("invalid market contracts")?;
        let Some(from) = dc::recorded_since(&self.order_contract, paid.order, rows) else {
            return Ok(None);
        };
        let answers = self.chain.answers(&nitro, &wallet, from).await?;
        let chain = ModuleChain {
            code_store: &certified,
            order_contract: rows,
            nitro: &answers,
        };
        let release = &self.release;
        Ok(dc::module_lineage(
            release,
            &placement,
            &paid.release_id,
            &paid.lease,
            &self.seller_wallet,
            &chain,
        )
        .and_then(|lineage| {
            let replaced = self.replaced();
            let mut keys = std::iter::once(&self.seller).chain(replaced.iter());
            let at = keys
                .find_map(|key| address::open(key, address::ANSWER, &wallet, &lineage.address))?;
            Some(Placed {
                endpoint: Origin(at.ip(), at.port()),
                placement,
                lineage: Some(lineage),
            })
        }))
    }

    /// M D4: the reason of the last failed attempt of the paid order that gets no further one.
    async fn given_up(
        &self,
        paid: &DaughterOrder,
        rows: &[Event],
    ) -> Result<Option<String>, String> {
        let number = paid.order.to_string();
        let ordered = rows.iter().find(|event| {
            let mut fields = event.fields.iter();
            let number = Some(number.as_str());
            event.event_name == dc::DAUGHTER_ORDERED
                && fields.any(|f| f.name == "order" && f.value.as_deref() == number)
        });
        let nitro = dc::verifier(&self.release, "nitro").ok_or("invalid market contracts")?;
        let from = ordered.map_or(0, |event| event.time);
        let answers = self
            .chain
            .answers(&nitro, &paid.ordering_wallet, from)
            .await?;
        Ok(dc::undelivered(&self.release, &answers)
            .into_iter()
            .find(|order| {
                order.operator == self.target.operator
                    && order.order == paid.order
                    && order.wallet == paid.ordering_wallet
            })
            .map(|order| order.reason))
    }

    /// `sent` with the time from which its expiry counts.
    fn timed(&self, sent: Submission) -> Option<Sent> {
        Some((sent, self.chain.now_ms().div_ceil(1000)))
    }

    /// M G11, P19: whether `sent` can still take effect or already did; `refused` holds the
    /// nonces of the refusals of its wallet. AVM executes no external message in a block
    /// after its expiry: a call that the events read after the chain time `time` do not show, which
    /// is later, never runs.
    async fn unresolved(&self, (sent, at): &Sent, refused: &[u64], time: u64) -> bool {
        if sent.outcome == Outcome::Refused
            || sent.nonce.is_some_and(|n| refused.contains(&n))
            || time > at + EXTERNAL_EXPIRE_S
        {
            return false;
        }
        match &sent.status {
            Some((node, hash)) => !self.chain.not_consumed(node, hash).await,
            None => true,
        }
    }

    /// S8.2, P19: whether a call that an earlier run sent for `order` can still be executed. AVM
    /// executes no external message in a block after its expiry, so from then on the events read
    /// after the chain time `time` show every such call. An order created since the start has none.
    async fn earlier_call(&self, order: &A64, time: u64) -> Result<bool, String> {
        let expiry = self.started_ms.div_ceil(1000) + EXTERNAL_EXPIRE_S;
        if time > expiry {
            return Ok(false);
        }
        let created = self.chain.events(order, None).await?;
        Ok(!created
            .first()
            .is_some_and(|event| event.time.saturating_mul(1000) >= self.started_ms))
    }

    /// G6: whether this run sent `call` and the order contract ran out of its receiver reserve. The
    /// same amount never covers it, so it is reported once and this run does not send it again.
    fn exhausted(&self, rental: &Rental, call: &WalletCall, rows: &[Event], fuel: u128) -> bool {
        let mut sends = self.sends();
        let sends = sends.entry(rental.identity).or_default();
        let sent = match call.method.as_str() {
            "miner.order.order" => &sends.order,
            "miner.order.delete_machine" => &sends.delete,
            _ => &sends.refund,
        };
        let Some(nonce) = sent.as_ref().and_then(|(sent, _)| sent.nonce) else {
            return false;
        };
        let refused = rows
            .iter()
            .filter_map(|row| sandbox::call_failed(row, &self.seller_wallet))
            .any(|f| f.to == call.to && f.nonce == nonce && f.status == 31);
        if refused && sends.exhausted.replace(nonce) != Some(nonce) {
            println!(
                "{}",
                json!({"release_error":{"error":"out of the receiver reserve","method":call.method,
                    "to":hex::encode(call.to),"nonce":nonce,"status":31,"fuel":fuel.to_string()}})
            );
        }
        refused
    }

    fn refused(rows: &[Event], wallet: &A64, to: &A64) -> Vec<u64> {
        rows.iter()
            .filter_map(|event| sandbox::call_failed(event, wallet))
            .filter(|failed| failed.to == *to)
            .map(|failed| failed.nonce)
            .collect()
    }

    fn deletion(to: A64, order: u64) -> WalletCall {
        WalletCall {
            to,
            method: "miner.order.delete_machine".into(),
            body: json!({"order":order}),
            value: 0,
        }
    }

    /// Check the seller's spendable balance after recorded debt and the account minimum.
    async fn check_purchase_balance(&self, needed: u128) -> Result<(), String> {
        self.check_balance(needed, tee_market_api::ACCOUNT_MINIMUM)
            .await
    }

    async fn check_balance(&self, needed: u128, floor: u128) -> Result<(), String> {
        let (account, rent) = self.chain.account(&self.seller_wallet).await?;
        let Account::Initialized { shell: balance } = account else {
            return Err("the existing seller wallet has no initialized account".into());
        };
        let rent = rent.ok_or("the wallet debt is unknown")?;
        let due = if rent.bytes == 0 {
            rent.due
        } else {
            rent.owed(self.chain.finalized_time().await?)
                .ok_or("the wallet debt is unknown")?
        };
        let held = needed
            .checked_add(floor)
            .and_then(|amount| amount.checked_add(due))
            .ok_or("invalid seller wallet funding")?;
        if balance >= held {
            return Ok(());
        }
        Err(format!(
            "the seller wallet needs {} more SHELL base units for its hosting call",
            held - balance
        ))
    }

    /// W3: whether a module of the operator is registered with `release`. The Nitro verifier's
    /// `tee.verified` for a `tee.verify` of the operator names the module's wallet, whose newest
    /// `tee.module.active` names the operator and the release.
    async fn registered(&self, release: &[u8; 32]) -> Result<bool, String> {
        let nitro = dc::verifier(&self.release, "nitro").ok_or("invalid market contracts")?;
        let operator = self.target.operator;
        let verified = self.chain.events(&nitro, Some(VERIFIED)).await?;
        for wallet in dc::module_wallets(&nitro, &operator, &verified) {
            let rows = self.chain.events(&wallet, None).await?;
            let active = dc::active_module(&self.release, &wallet, &operator, &rows);
            if active.is_some_and(|(_, registered)| registered == *release) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// §3 "before spending", from the chain alone: the operator's order contract serves this
    /// release, a module of the serving release has its registration (W3), and the hosting
    /// profile (X3) and the tenant are known. Gives the purchase at the next order.
    async fn purchase(&self) -> Result<sandbox::Purchase, String> {
        if self.retired(&self.target.manifest.release_id).await? {
            return Err("K3 retired the daughter release".into());
        }
        let now = self.chain.finalized_time().await?;
        let rows = self.chain.events(&self.order_contract, None).await?;
        let id = self.target.manifest.release_id;
        let serving = dc::serving(&self.release, &self.order_contract, &id, &rows, now)
            .ok_or("no module release serves this daughter")?;
        if !self.registered(&serving.module_release_id).await? {
            return Err("no module of the serving release is registered".into());
        }
        let profiles = &self.target.manifest.hosting_profiles;
        let profiles: Vec<[u8; 32]> = profiles.iter().map(|p| p.sha256()).collect();
        // X3: the operator's current hosting entry with a hosting profile of this daughter.
        let mut purchase = serving
            .hosting
            .iter()
            .filter_map(|entry| {
                sandbox::purchase(&serving, self.target.operator, id, entry.number, [0; 32])
            })
            .find(|purchase| profiles.contains(&purchase.hosting_profile_sha256))
            .ok_or("no current hosting entry for this daughter")?;
        let recorded = || dc::recorded_tenant(&self.order_contract, purchase.provider, &rows);
        purchase.tenant_sha256 = self
            .target
            .tenant
            .or_else(recorded)
            .ok_or("the operator's tenant is unknown")?;
        Ok(purchase)
    }

    /// The log line of a pass that sent no R2, once for each new `reason`, so that a rental whose
    /// hosting is refused is never silent.
    fn unsent(&self, rental: &Rental, reason: Option<&String>) -> Option<Value> {
        let mut sends = self.sends();
        let last = &mut sends.entry(rental.identity).or_default().unsent;
        if last.as_ref() == reason {
            return None;
        }
        *last = reason.cloned();
        let order = hex::encode(rental.order.order);
        reason.map(|reason| json!({"sandbox_not_ordered":{"order":order,"error":reason}}))
    }

    /// Validate the purchase and the existing seller wallet before R2. Each check is
    /// resumed by the next call; an error means that no R2 was sent.
    async fn order(&self, rental: &Rental) -> Result<Outcome, String> {
        let _gate = self.order_gate.lock().await;
        let wallet = self.seller_wallet;
        if self.find(rental).await? != Found::None {
            return Err("the rental already has an unresolved or paid hosting order".into());
        }
        let time = self.chain.finalized_time().await?;
        let mut calls = self
            .chain
            .calls(&wallet, WALLET_SENT, &self.order_contract)
            .await?;
        calls.extend(
            self.chain
                .calls(&wallet, sandbox::CALL_FAILED, &self.order_contract)
                .await?,
        );
        let refused = Self::refused(&calls, &wallet, &self.order_contract);
        let orders = self.chain.events(&self.order_contract, None).await?;
        let (settled, unanswered) = self.sent_orders(&calls, &orders, &wallet, &refused);
        if !unanswered.is_empty() {
            return Err("the seller wallet waits for its committed R2 result".into());
        }
        let pending: Vec<_> = self
            .sends()
            .values()
            .filter_map(|s| s.order.clone())
            .collect();
        for call in pending {
            if call.0.nonce.is_some_and(|n| settled.contains(&n)) {
                continue;
            }
            if self.unresolved(&call, &refused, time).await {
                return Err("the seller wallet waits for its previous R2 result".into());
            }
        }
        let purchase = self.purchase().await?;
        let deployed = self.chain.events(&wallet, Some(dc::ACCOUNT_INIT)).await?;
        dc::buyer_wallet_init(&self.release, &self.seller_wallet_id, &deployed)
            .ok_or("missing canonical seller Wallet deployment")?;
        let seller = self.signer().await;
        let public = seller.verifying_key().to_bytes();
        let events = self
            .chain
            .events(
                &wallet,
                Some(tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT),
            )
            .await?;
        let (id, current, generation) = dc::wallet_authority(&self.release, &wallet, &events)
            .ok_or("seller Wallet authority unavailable")?;
        if id != self.seller_wallet_id || current != public || generation == 0 {
            return Err("seller Wallet working key replaced or cleared; new orders paused".into());
        }
        let (_, call) = sandbox::daughter_order(
            &self.release,
            &rental.order,
            &purchase,
            &seller,
            &id,
            generation,
            &id,
        )
        .map_err(|_| "invalid daughter order")?;
        // R2: the assigned order number has at most the decimal digits of a u64.
        let deletion = Self::deletion(self.order_contract, u64::MAX);
        let admitted = |row: &&Event| row.event_name == "tee.daughter_order.admitted";
        let fuel = tee_market_api::machine_fuel(orders.iter().filter(admitted).count());
        if self.exhausted(rental, &call, &calls, fuel) {
            return Err("the receiver reserve of this release is too small".into());
        }
        let cleanup = tee_market_api::MINER_ORDER_CLEANUP_FUEL;
        let needed = call
            .cost_with_fuel(fuel)
            .map_err(|e| e.to_string())?
            .checked_add(
                deletion
                    .cost_with_fuel(cleanup)
                    .map_err(|e| e.to_string())?,
            )
            .ok_or("invalid module price")?;
        self.check_purchase_balance(needed).await?;
        // GOSH Sandbox §3: this key co-signs the assignment, also after a key change and a restart.
        if !self.chain.keep_key(&rental.order.order, &seller).await {
            return Err("the key of the order is not stored".into());
        }
        let sent = self.chain.fund_with_fuel(call, fuel).await;
        let outcome = sent.outcome;
        self.sends().entry(rental.identity).or_default().order = self.timed(sent);
        Ok(outcome)
    }

    /// W1 evidence outlives the sender process. A committed deletion or refund for this
    /// exact order is pending until its receiver result or a native refusal is read.
    /// A different order on the same wallet never counts as this one's request.
    async fn cleanup_call(
        &self,
        wallet: &A64,
        method: &str,
        order: u64,
    ) -> Result<(Option<u64>, Vec<u64>, Vec<Event>), String> {
        let events = self
            .chain
            .reserve_history(wallet, &self.order_contract)
            .await?;
        let body = json!({"order":order});
        let latest = self.sent_nonces(&events, wallet, method, Some(&body)).pop();
        let refused = Self::refused(&events, wallet, &self.order_contract);
        Ok((latest, refused, events))
    }

    /// R3, X13.1: the ordering wallet asks the order contract for the price that it still holds
    /// for the disposed `order`, and pays the whole refund chain. The caller sees the accepted
    /// request in the contract's events. `Ok(true)` after a refusal.
    async fn refund(&self, rental: &Rental, wallet: &A64, order: u64) -> Result<bool, String> {
        // Observe the earlier-call expiry before history: a previously queued call can
        // commit in the block which makes the expiry definitive.
        let time = self.chain.finalized_time().await?;
        let earlier = self.earlier_call(&rental.order.order, time).await?;
        let (committed, refused, calls) = self
            .cleanup_call(wallet, "miner.order.transfer", order)
            .await?;
        let value = tee_market_api::MINER_ORDER_COLLECT_FUNDING;
        let call = WalletCall {
            to: self.order_contract,
            method: "miner.order.transfer".into(),
            body: json!({"order":order}),
            value,
        };
        let fuel = tee_market_api::MINER_ORDER_CLEANUP_FUEL;
        if self.exhausted(rental, &call, &calls, fuel) {
            return Ok(true);
        }
        // An earlier run with another amount may have run out of it. This one asks once more.
        let exhausted = |nonce: &u64| {
            let failed = |row| sandbox::call_failed(row, wallet);
            let mut failed = calls.iter().filter_map(failed);
            failed.any(|f| f.to == self.order_contract && f.nonce == *nonce && f.status == 31)
        };
        if let Some(nonce) = committed.filter(|nonce| !exhausted(nonce)) {
            return Ok(refused.contains(&nonce));
        }
        let refund = self
            .sends()
            .get(&rental.identity)
            .and_then(|s| s.refund.clone());
        if let Some(call) = refund {
            if call.0.nonce.is_some_and(|nonce| refused.contains(&nonce)) {
                return Ok(true);
            }
            if self.unresolved(&call, &refused, time).await {
                return Ok(false);
            }
        } else if earlier && committed.is_none() {
            return Ok(false);
        }
        self.check_balance(call.cost_with_fuel(fuel).map_err(|e| e.to_string())?, 0)
            .await?;
        let sent = self.chain.fund_with_fuel(call, fuel).await;
        self.sends().entry(rental.identity).or_default().refund = self.timed(sent);
        Ok(false)
    }
}

#[async_trait]
impl Hosting for ModuleHosting {
    async fn find(&self, rental: &Rental) -> Result<Found, String> {
        let wallet = self.seller_wallet;
        let rows = self.chain.events(&self.order_contract, None).await?;
        if let Some(paid) = self.paid(&rental.order, &wallet, &rows) {
            self.sends().entry(rental.identity).or_default().order = None;
            // A paid order stays an attempt until its whole delivery is read.
            if let Some(placed) = self.delivered(&paid, &rows).await? {
                let signer = placed.lineage.as_ref().map(|l| l.ordering_signer);
                self.sends().entry(rental.identity).or_default().signer = signer;
                return Ok(Found::Placed(Box::new(placed)));
            }
            if dc::recorded_since(&self.order_contract, paid.order, &rows).is_some() {
                return Ok(Found::Attempt);
            }
            if self.retired(&paid.release_id).await? {
                return Ok(Found::Retired);
            }
            let given_up = self.given_up(&paid, &rows).await?;
            return Ok(given_up.map_or(Found::Attempt, Found::Failed));
        }
        // No R2 yet: a call of the seller wallet to the order contract can still be one.
        let time = self.chain.finalized_time().await?;
        let earlier = self.earlier_call(&rental.order.order, time).await?;
        let mut calls = self
            .chain
            .calls(&wallet, WALLET_SENT, &self.order_contract)
            .await?;
        calls.extend(
            self.chain
                .calls(&wallet, sandbox::CALL_FAILED, &self.order_contract)
                .await?,
        );
        let refused = Self::refused(&calls, &wallet, &self.order_contract);
        let (_, mut sent) = self.sent_orders(&calls, &rows, &wallet, &refused);
        // The digest of a call names no rental: only this run knows that a call was another's.
        for (identity, sends) in self.sends().iter() {
            if *identity != rental.identity {
                let nonce = sends.order.as_ref().and_then(|call| call.0.nonce);
                sent.retain(|sent| Some(*sent) != nonce);
            }
        }
        let order = self
            .sends()
            .get(&rental.identity)
            .and_then(|s| s.order.clone());
        // Only this run knows of which rental its own unanswered call is.
        if let Some(call) = order {
            let own = call.0.nonce.is_some_and(|nonce| sent.contains(&nonce));
            if own || self.unresolved(&call, &refused, time).await {
                return Ok(Found::Attempt);
            }
        }
        if !sent.is_empty() {
            return Ok(Found::Unresolved);
        }
        // Only an initialized wallet sent an R2.
        let init = if earlier {
            self.chain.events(&wallet, Some(dc::ACCOUNT_INIT)).await?
        } else {
            Vec::new()
        };
        if earlier && !init.is_empty() {
            return Ok(Found::Unresolved);
        }
        Ok(Found::None)
    }

    async fn provision(&self, rental: &Rental) -> Outcome {
        let ordered = self.order(rental).await;
        if let Some(line) = self.unsent(rental, ordered.as_ref().err()) {
            println!("{line}");
        }
        ordered.unwrap_or(Outcome::Refused)
    }

    async fn co_sign(&self, placed: &Placed, assignment: &Assignment) -> Option<[u8; 64]> {
        let wallet = self.seller_wallet;
        let ours = matches!(
            &placed.placement,
            Placement::Module { module_operator, ordering_wallet, .. }
                if *module_operator == self.target.operator && *ordering_wallet == wallet
        );
        if !ours || assignment.seller_wallet != self.seller_wallet {
            return None;
        }
        let rows = self.chain.events(&self.order_contract, None).await.ok()?;
        if assignment.network != self.release.network
            || assignment.allocation != placed.placement.sha256()
        {
            return None;
        }
        let Placement::Module {
            order: order_number,
            provider,
            hosting_profile_sha256,
            ..
        } = &placed.placement
        else {
            return None;
        };
        let ordered = rows.iter().find(|event| {
            dc::paid_daughter_order(&self.order_contract, &rows, &self.release, event).is_some_and(
                |(paid, seller)| {
                    seller == self.seller_wallet
                        && paid.ordering_wallet == wallet
                        && paid.order == *order_number
                        && paid.lease == assignment.lease
                        && paid.provider == *provider
                        && paid.hosting_profile_sha256 == *hosting_profile_sha256
                },
            )
        })?;
        // GOSH Sandbox §3: the original key of the order co-signs, also after the Wallet has another.
        let original = dc::ordering_signer(ordered, &self.order_contract)?;
        let key = self.held(&original)?;
        Some(key.sign(&assignment.sha256()).to_bytes())
    }

    async fn clean(&self, rental: &Rental, placed: Option<&Placed>) -> Result<bool, String> {
        let _gate = self.order_gate.lock().await;
        let wallet = self.seller_wallet;
        let now = self.chain.finalized_time().await?;
        let rows = self.chain.events(&self.order_contract, None).await?;
        let Some(paid) = self.paid(&rental.order, &wallet, &rows) else {
            return Ok(self.find(rental).await? == Found::None);
        };
        let order = paid.order.to_string();
        let of = |name: &str, fields: &[(&str, &str)], at: usize| {
            rows.iter().any(|event| {
                dc::values(event, &self.order_contract, name, fields)
                    .is_some_and(|v| v[at] == order)
            })
        };
        let recorded = dc::recorded_since(&self.order_contract, paid.order, &rows).is_some();
        // R7 accepts only the module's signed confirmed absence (outcome 0 or 2).
        let completed = rows.iter().find_map(|event| {
            let fields = [
                ("answer_sha256", "data"),
                ("module_generation", "u64"),
                ("module_release_id", "data"),
                ("order", "u64"),
                ("outcome", "u64"),
            ];
            let v = dc::values(event, &self.order_contract, DELETE_COMPLETED, &fields)?;
            (v[3] == order).then_some(v)
        });
        if let Some(completed) = completed {
            // R3, R7: the price goes to the operator with a recorded delivery and when the module
            // that sold the order confirmed outcome 0; otherwise the contract still holds it.
            let outcome = completed[4];
            let sold = completed[2] == hex::encode(paid.module_release_id)
                && dc::number(completed[1]) == Some(paid.module_generation);
            let requested = [("module_generation", "u64"), ("order", "u64")];
            let sent = [("amount", "u128"), ("order", "u64")];
            if recorded
                || (outcome == "0" && sold)
                || paid.price == 0
                || of(REFUND_REQUESTED, &requested, 1)
                || of(REFUND_SENT, &sent, 1)
            {
                return Ok(true);
            }
            return self.refund(rental, &wallet, paid.order).await;
        }
        if of(
            DELETE_ORDERED,
            &[("delivery_answer_sha256", "data"), ("order", "u64")],
            1,
        ) {
            return Ok(false);
        }
        // A delivery recorded since find must go through the placed rental's release path.
        if placed.is_none() && recorded {
            return Ok(false);
        }
        let earlier = self.earlier_call(&rental.order.order, now).await?;
        let (committed, refused, calls) = self
            .cleanup_call(&wallet, "miner.order.delete_machine", paid.order)
            .await?;
        if committed.is_some_and(|nonce| !refused.contains(&nonce)) {
            return Ok(false);
        }
        let call = Self::deletion(self.order_contract, paid.order);
        let fuel = tee_market_api::MINER_ORDER_CLEANUP_FUEL;
        if self.exhausted(rental, &call, &calls, fuel) {
            return Ok(false);
        }
        let delete = self
            .sends()
            .get(&rental.identity)
            .and_then(|s| s.delete.clone());
        if let Some(call) = delete {
            if self.unresolved(&call, &refused, now).await {
                return Ok(false);
            }
        } else if earlier {
            return Ok(false);
        }
        self.check_balance(call.cost_with_fuel(fuel).map_err(|e| e.to_string())?, 0)
            .await?;
        let sent = self.chain.fund_with_fuel(call, fuel).await;
        self.sends().entry(rental.identity).or_default().delete = self.timed(sent);
        Ok(false)
    }

    async fn connect(&self, rental: &Rental, endpoint: &Origin) -> Option<Box<dyn Connection>> {
        let key = self.key_of(rental);
        Some(Box::new(self.tls.open(endpoint, &key).await.ok()?))
    }
}

#[cfg(test)]
#[path = "module_hosting_tests.rs"]
mod tests;
