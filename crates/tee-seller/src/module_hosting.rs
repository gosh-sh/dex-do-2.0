//! GOSH Sandbox §3, Security Protocol S8.3: the module route of the seller's `Hosting`. The
//! parent buys each daughter from the deployment module of one module operator with one dedicated
//! ordering wallet, and recovers every attempt, placement and disposal from proved chain events.
#![forbid(unsafe_code)]

use crate::daughter_chain::{self as dc, ModuleChain};
use crate::daughter_tls::{Tls, TlsExchange};
use crate::network::{Account, SandboxMarket};
use crate::sandbox::{self, Outcome, Rent, StorageFunding, VerifiedOrder};
use crate::sandbox_run::{Connection, Found, Hosting, Market, Placed, Rental, Submission};
use crate::state::EXTERNAL_EXPIRE_S;
use crate::WalletCall;
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use sandbox_records::canon::Origin;
use sandbox_records::crypto::sha256;
use sandbox_records::{
    sbc3, Assignment, DaughterManifest, DaughterOrder, NetworkRelease, Placement, Record, A64,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use tee_event_proof::{Event, Inbound};
use tee_miner_verifier::{
    verify_attestation_with_release_lookup, Collateral, EvidenceEnvelope, NitroCollateral,
    NitroPolicy, ProviderPolicy, ReleaseLookup, SnpPolicy, TcbPolicy, TdxPolicy,
    VerificationContext, VerificationPolicy, VerifyError,
};

const MODULE_ACTIVE: &str = "tee.module.active";
const WALLET_SENT: &str = "tee.wallet.sent";
const SENT_FIELDS: [(&str, &str); 3] = [("nonce", "u64"), ("to", "address"), ("value", "u128")];
const DELETE_ORDERED: &str = "deploy.delete.order";
const DELETE_COMPLETED: &str = "deploy.delete.completed";
/// M G6: the fixed fee of one paid delivery.
const PAID_DELIVERY_FEE: u128 = 1;
const ORDERING_KEY_DOMAIN: &[u8] = b"gosh-sandbox/ordering-wallet";

/// The module's verified attestation and the `/v1/status` answer of the same attested TLS key.
pub struct ModuleStatus {
    pub release_id: [u8; 32],
    pub module_pubkey: [u8; 32],
    pub status: Value,
}

/// GOSH Sandbox §3: the operator's deployment module over its existing API.
#[async_trait]
pub trait Module: Send + Sync {
    /// A fresh attestation, verified, and the fresh status of its TLS key.
    async fn status(&self) -> Result<ModuleStatus, String>;
}

/// T §7.3: SHA-256 of the DER root of the AWS Nitro Attestation PKI.
const AWS_NITRO_ROOT: [u8; 32] = [
    0x64, 0x1a, 0x03, 0x21, 0xa3, 0xe2, 0x44, 0xef, 0xe4, 0x56, 0x46, 0x31, 0x95, 0xd6, 0x06, 0x31,
    0x7e, 0xd7, 0xcd, 0xcc, 0x3c, 0x17, 0x56, 0xe0, 0x98, 0x93, 0xf3, 0xc6, 0x8f, 0x79, 0xbb, 0x5b,
];

/// The deployment module at `address`, which the attestation under `root` authenticates: a
/// Nitro Enclave (T §22). Its image is whatever PCR0 it attests; `ModuleHosting` then requires
/// the release id of that image to be the serving one that K3 admitted.
pub struct AttestedModule {
    address: SocketAddr,
    root: [u8; 32],
}

impl AttestedModule {
    pub fn new(address: SocketAddr) -> Self {
        Self::under(address, AWS_NITRO_ROOT)
    }

    pub fn under(address: SocketAddr, root: [u8; 32]) -> Self {
        Self { address, root }
    }

    /// The module attested in `context` and the status that its attested TLS key answers.
    pub async fn read(&self, context: &VerificationContext) -> Result<ModuleStatus, String> {
        // T §22.5: any key may answer; the attested manifest must then name the connection's leaf.
        let tls = Tls::attested()?;
        let mut module = tls.dial(self.address).await?;
        let nonce = json!({"nonce":hex::encode(context.expected_nonce)}).to_string();
        let content = [("content-type", "application/json".to_owned())];
        let evidence = answer(&mut module, "POST", "/v1/attest", &content, nonce.into()).await?;
        let evidence: EvidenceEnvelope =
            serde_json::from_slice(&evidence).map_err(|_| "invalid module evidence")?;
        let policy = |pcr0: Vec<[u8; 48]>| VerificationPolicy {
            releases: Vec::new(),
            tdx: TdxPolicy {
                root_ca_der: Vec::new(),
                modules: Vec::new(),
                xfam: Vec::new(),
                mr_config_ids: Vec::new(),
                mr_owners: Vec::new(),
                mr_owner_configs: Vec::new(),
                min_tcb_evaluation_data_number: 0,
            },
            snp: SnpPolicy {
                platforms: Vec::new(),
                uki: Vec::new(),
            },
            tcb: TcbPolicy { rules: Vec::new() },
            provider: ProviderPolicy::A,
            nitro: Some(NitroPolicy {
                root_sha256: self.root,
                pcr0,
            }),
        };
        let (verified, _) = verify_attestation_with_release_lookup(
            &evidence,
            &Collateral::Nitro(NitroCollateral {}),
            &policy(Vec::new()),
            context,
            &mut |attested| match attested {
                ReleaseLookup::Nitro { pcr0, .. } => Ok(policy(vec![pcr0])),
                _ => Err(VerifyError::PolicyRejected),
            },
        )
        .map_err(|_| "module attestation rejected")?;
        let manifest: Value = serde_json::from_slice(&evidence.key_manifest)
            .map_err(|_| "invalid module manifest")?;
        if sha256(&evidence.key_manifest) != verified.key_manifest_hash
            || manifest["v"] != 2
            || manifest["tls_spki_sha256"] != hex::encode(module.spki_sha256())
        {
            return Err("module TLS key differs from its attested key".into());
        }
        // The module closes a connection after its answer.
        let attested = module.spki_sha256();
        let mut module = tls.dial(self.address).await?;
        if module.spki_sha256() != attested {
            return Err("module TLS key differs from its attested key".into());
        }
        let status = answer(&mut module, "GET", "/v1/status", &[], Vec::new()).await?;
        Ok(ModuleStatus {
            release_id: verified.release_id,
            module_pubkey: verified.miner_pubkey,
            status: serde_json::from_slice(&status).map_err(|_| "invalid module status")?,
        })
    }
}

/// The body of a `200` answer.
async fn answer(
    module: &mut TlsExchange,
    method: &str,
    path: &str,
    headers: &[(&'static str, String)],
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let method = method.parse().map_err(|_| "invalid method")?;
    let mut out = Vec::new();
    let status = module
        .request(method, path, headers, body, &mut |chunk| {
            out.extend_from_slice(chunk)
        })
        .await?;
    match status {
        200 => Ok(out),
        _ => Err("the module does not answer".into()),
    }
}

#[async_trait]
impl Module for AttestedModule {
    async fn status(&self) -> Result<ModuleStatus, String> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let mut expected_nonce = [0; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut expected_nonce);
        self.read(&VerificationContext {
            now_seconds: now.map_err(|_| "the clock is before 1970")?.as_secs(),
            expected_nonce,
        })
        .await
    }
}

/// The chain as the ordering wallets use it.
#[async_trait]
pub trait OrderingChain: Send + Sync {
    /// The proved events of `account`, of `name` if given, in chain order.
    async fn events(
        &self,
        account: &A64,
        name: Option<&str>,
    ) -> Result<Vec<(Event, Inbound)>, String>;
    /// S8.2: only payments and refusals to this ordering wallet.
    async fn payments(
        &self,
        account: &A64,
        name: &str,
        _to: &A64,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        self.events(account, Some(name)).await
    }
    /// V12, X12: the answers of the Nitro verifier contract `nitro` to the orders of `wallet` since
    /// `from` (`daughter_chain::recorded_since`): its `deploy.result` and, of any order, its
    /// `deploy.daughter.rechecked`.
    async fn answers(
        &self,
        nitro: &A64,
        _wallet: &A64,
        from: u64,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        let mut rows = self.events(nitro, Some(dc::DEPLOY_RESULT)).await?;
        rows.extend(self.events(nitro, Some(dc::DAUGHTER_RECHECKED)).await?);
        rows.retain(|(event, _)| event.time >= from);
        Ok(rows)
    }
    /// The account and its storage rent state, of one answer.
    async fn account(&self, address: &A64) -> Result<(Account, Option<Rent>), String>;
    /// One call of the seller's own wallet.
    async fn fund(&self, call: WalletCall) -> Submission;
    /// The external Init of the funded ordering wallet of `seed` (S8.2).
    async fn init(&self, seed: &[u8; 32]);
    /// One call of the ordering wallet of `seed`.
    async fn call(&self, seed: &[u8; 32], nonce: u64, call: WalletCall) -> Submission;
    /// P19: the message left its node's queue without being consumed.
    async fn not_consumed(&self, node: &str, message_hash: &str) -> bool;
    /// The newest finalized block time, in seconds.
    async fn finalized_time(&self) -> Result<u64, String>;
    fn now_ms(&self) -> u64;
    /// The FUEL reserve of one message, in SHELL.
    fn fuel_fee_shells(&self) -> u64;
    /// S8.2: the prefunding of a wallet's external Init.
    fn wallet_init_funding(&self) -> u128;
}

#[async_trait]
impl OrderingChain for SandboxMarket {
    async fn events(
        &self,
        account: &A64,
        name: Option<&str>,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        Ok(self.chain.proved_events(account, name, None).await?.0)
    }
    async fn payments(
        &self,
        account: &A64,
        name: &str,
        to: &A64,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        Ok(self
            .chain
            .proved_to(account, Some(name), None, Some(to))
            .await?
            .0)
    }
    async fn answers(
        &self,
        nitro: &A64,
        wallet: &A64,
        from: u64,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        self.chain.module_answers(nitro, wallet, from).await
    }
    async fn account(&self, address: &A64) -> Result<(Account, Option<Rent>), String> {
        self.chain.account_rent(address).await
    }
    async fn fund(&self, call: WalletCall) -> Submission {
        self.send(call).await
    }
    async fn init(&self, seed: &[u8; 32]) {
        // The account read of the next pass decides.
        let _ = self.chain.init_wallet(seed).await;
    }
    async fn call(&self, seed: &[u8; 32], nonce: u64, call: WalletCall) -> Submission {
        let seed = zeroize::Zeroizing::new(hex::encode(seed));
        let (actual, sent) = self
            .chain
            .send_operator_call(seed.as_bytes(), nonce, call)
            .await;
        Submission::of(actual, sent)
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
    fn fuel_fee_shells(&self) -> u64 {
        self.chain.fuel_fee_shells()
    }
    fn wallet_init_funding(&self) -> u128 {
        self.chain.wallet_init_funding()
    }
}

/// The sends of one rental whose native result this run has not seen yet.
#[derive(Clone, Default)]
struct Sends {
    /// The seller wallet's payment to the ordering wallet.
    funding: Option<Submission>,
    /// The ordering wallet's R2 and its `delete_machine`.
    order: Option<Submission>,
    delete: Option<Submission>,
    /// The ordering wallet's last ingress nonce (W1).
    nonce: u64,
}

/// The module operator and its daughter that the parent buys.
pub struct Target {
    pub operator: [u8; 32],
    pub manifest: DaughterManifest,
}

pub struct ModuleHosting {
    release: NetworkRelease,
    target: Target,
    seller: SigningKey,
    seller_wallet: A64,
    order_contract: A64,
    module: Arc<dyn Module>,
    chain: Arc<dyn OrderingChain>,
    tls: Tls,
    storage: StorageFunding,
    /// The guest time of this run's start, in milliseconds.
    started_ms: u64,
    sends: Mutex<BTreeMap<[u8; 32], Sends>>,
}

impl ModuleHosting {
    /// `seller` is the seller wallet's key, `tls` validates the daughters' certificates and
    /// `storage` is the configured storage funding of the ordering wallets.
    pub fn new(
        release: NetworkRelease,
        target: Target,
        seller: SigningKey,
        module: Arc<dyn Module>,
        chain: Arc<dyn OrderingChain>,
        tls: Tls,
        storage: StorageFunding,
    ) -> Result<Self, String> {
        let (network, vector) = (&release.network, &release.market_package_vector);
        let key = seller.verifying_key().to_bytes();
        let invalid = |_| "invalid market contracts".to_owned();
        Ok(Self {
            seller_wallet: sbc3::wallet(network, vector, &key).map_err(invalid)?,
            order_contract: sbc3::operator_order(network, vector, &target.operator)
                .map_err(invalid)?,
            release,
            target,
            seller,
            module,
            started_ms: chain.now_ms(),
            chain,
            tls,
            storage,
            sends: Mutex::default(),
        })
    }

    fn sends(&self) -> MutexGuard<'_, BTreeMap<[u8; 32], Sends>> {
        self.sends.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// S8.2: the key of the rental's own ordering wallet, derived from the seller's key and the
    /// rental, so that the seller recovers it without a stored binding.
    fn ordering(&self, identity: &[u8; 32]) -> Result<(SigningKey, A64), String> {
        let mut p = ORDERING_KEY_DOMAIN.to_vec();
        p.push(0);
        p.extend_from_slice(self.seller.as_bytes());
        p.extend_from_slice(identity);
        let key = SigningKey::from_bytes(&sha256(&p));
        let wallet = sbc3::wallet(
            &self.release.network,
            &self.release.market_package_vector,
            &key.verifying_key().to_bytes(),
        )
        .map_err(|_| "invalid ordering wallet".to_owned())?;
        Ok((key, wallet))
    }

    /// R2: the rental's paid daughter order in the order contract's proved events.
    fn paid(
        &self,
        order: &VerifiedOrder,
        wallet: &A64,
        rows: &[(Event, Inbound)],
    ) -> Option<DaughterOrder> {
        rows.iter().find_map(|(event, inbound)| {
            let (paid, seller) =
                dc::paid_daughter_order(&self.order_contract, rows, &self.release, event, inbound)?;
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
        for (event, _) in rows.iter().rev() {
            let v = dc::values(event, &k3, dc::DAUGHTER_RETIRING, &fields)
                .ok_or("invalid K3 retirement notice")?;
            if v[0] == id {
                let at = dc::number(v[1]).ok_or("invalid K3 retirement time")?;
                return Ok(at <= now);
            }
        }
        Ok(false)
    }

    /// The placement of a delivery that K3 certified, R7 recorded and the Nitro verifier accepted (§3).
    async fn delivered(
        &self,
        paid: &DaughterOrder,
        rows: &[(Event, Inbound)],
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
        .map(|lineage| Placed {
            endpoint: lineage.endpoint,
            placement,
            lineage: Some(lineage),
        }))
    }

    /// M G11, P19: whether `sent` can still take effect or already did; `refused` holds the
    /// nonces of the proved refusals of its wallet.
    async fn unresolved(&self, sent: &Submission, refused: &[u64]) -> bool {
        if sent.outcome == Outcome::Refused || sent.nonce.is_some_and(|n| refused.contains(&n)) {
            return false;
        }
        match &sent.status {
            Some((node, hash)) => !self.chain.not_consumed(node, hash).await,
            None => true,
        }
    }

    /// S8.2, P19: whether a call that an earlier run sent for `order` can still be executed. AVM
    /// executes no external message in a block after its expiry, so from then on the events read
    /// after this answer show every such call. An order created since the start has none.
    async fn earlier_call(&self, order: &A64) -> Result<bool, String> {
        let expiry = self.started_ms.div_ceil(1000) + EXTERNAL_EXPIRE_S;
        if self.chain.finalized_time().await? > expiry {
            return Ok(false);
        }
        let created = self.chain.events(order, None).await?;
        Ok(!created
            .first()
            .is_some_and(|(event, _)| event.time.saturating_mul(1000) >= self.started_ms))
    }

    /// The nonces of the proved refusals at `wallet`, of calls to `to`.
    fn refused(rows: &[(Event, Inbound)], wallet: &A64, to: &A64) -> Vec<u64> {
        rows.iter()
            .filter_map(|(event, _)| sandbox::call_failed(event, wallet))
            .filter(|failed| failed.to == *to)
            .map(|failed| failed.nonce)
            .collect()
    }

    /// Whether a payment of the seller wallet to the ordering wallet can still arrive, from the
    /// chain also after a restart: it did once the wallet, which pays no rent before its Init,
    /// holds every payment, and later once its Init or a payment it received follows the last one.
    /// `account`, read before the events and paid through `last_paid`, must already include it.
    async fn paying(
        &self,
        rental: &Rental,
        wallet: &A64,
        account: Account,
        last_paid: u64,
    ) -> Result<bool, String> {
        let (seller, identity) = (&self.seller_wallet, &rental.identity);
        if self.earlier_call(&rental.order.order).await? {
            return Ok(true);
        }
        let failed = self
            .chain
            .payments(seller, sandbox::CALL_FAILED, wallet)
            .await?;
        let refused = Self::refused(&failed, seller, wallet);
        let rows = self.chain.payments(seller, WALLET_SENT, wallet).await?;
        let sent: Vec<(u64, u128, u64)> = rows
            .iter()
            .filter_map(|(event, _)| {
                let v = dc::values(event, seller, WALLET_SENT, &SENT_FIELDS)?;
                let payment = (dc::number(v[0])?, v[2].parse().ok()?, event.time);
                (sandbox::address(v[1]) == Some(*wallet) && !refused.contains(&payment.0))
                    .then_some(payment)
            })
            .collect();
        // A call that its wallet executed is in `sent` or refused.
        let pending = self.sends().entry(*identity).or_default().funding.clone();
        if let Some(call) = pending {
            let executed = sent.iter().any(|(nonce, ..)| call.nonce == Some(*nonce));
            if !executed && self.unresolved(&call, &refused).await {
                return Ok(true);
            }
            self.sends().entry(*identity).or_default().funding = None;
        }
        let Some(last) = sent.iter().map(|(.., time)| *time).max() else {
            return Ok(false);
        };
        let held = match account {
            Account::Initialized { .. } => {
                let events = self.chain.events(wallet, None).await?;
                return Ok(!events.iter().any(|(event, inbound)| {
                    let paid = event.event_name == tee_market_api::event::RECEIVED
                        && inbound
                            .source
                            .is_some_and(|(d, a)| [d, a].concat() == *seller);
                    (paid || event.event_name == dc::ACCOUNT_INIT)
                        && (last..=last_paid).contains(&event.time)
                }));
            }
            Account::Absent => 0,
            Account::Uninitialized { shell } => shell,
        };
        let total = sent
            .iter()
            .fold(0u128, |sum, (_, v, _)| sum.saturating_add(*v));
        Ok(held < total)
    }

    /// S8.2, S8.4: the ordering wallet holds `needed` SHELL. Pays what is missing with its storage
    /// funding, and never while an earlier payment can still arrive. The recorded balance does
    /// not show the rent since the wallet's last storage phase, which its next call pays first, so
    /// a wallet that outlived its reserve is paid again.
    async fn funded(&self, rental: &Rental, wallet: &A64, needed: u128) -> Result<bool, String> {
        let (account, rent) = self.chain.account(wallet).await?;
        // An account without code owes no rent.
        let (balance, owed, storage) = match account {
            Account::Absent => (0, 0, self.storage.attachment),
            Account::Uninitialized { shell } => (shell, 0, self.storage.attachment),
            Account::Initialized { shell } => {
                let now = self.chain.finalized_time().await?;
                rent.and_then(|r| {
                    let owed = r.owed(now + EXTERNAL_EXPIRE_S)?;
                    Some((shell, owed, r.reserve(now, &self.storage)?))
                })
                .ok_or("the storage time of the ordering wallet is unknown")?
            }
        };
        let invalid = "invalid ordering wallet funding";
        let held = needed.checked_add(owed).ok_or(invalid)?;
        let paid = needed.checked_add(storage).ok_or(invalid)?.max(held);
        if balance >= held {
            return Ok(true);
        }
        let last_paid = rent.map_or(0, |rent| rent.last_paid.into());
        if self.paying(rental, wallet, account, last_paid).await? {
            return Ok(false);
        }
        let sent = self
            .chain
            .fund(WalletCall {
                to: *wallet,
                method: "receive".into(),
                body: json!({}),
                value: paid - balance,
            })
            .await;
        if sent.outcome != Outcome::Refused {
            self.sends().entry(rental.identity).or_default().funding = Some(sent);
        }
        Ok(false)
    }

    /// One call of the ordering wallet: the FUEL of the external message and of the message it
    /// sends, its delivery and its callback.
    fn call_cost(&self) -> u128 {
        2 * u128::from(self.chain.fuel_fee_shells())
            + PAID_DELIVERY_FEE
            + tee_market_api::CALLBACK_FEE
    }

    async fn call(&self, identity: &[u8; 32], key: &SigningKey, call: WalletCall) -> Submission {
        let nonce = {
            let mut sends = self.sends();
            let sends = sends.entry(*identity).or_default();
            sends.nonce = self.chain.now_ms().max(sends.nonce + 1);
            sends.nonce
        };
        self.chain.call(key.as_bytes(), nonce, call).await
    }

    /// §3 "before spending": the attested module is the serving release of its operator's order
    /// contract, holds its active registration there (W3), and its active session can host this
    /// release under the installed hosting profile (X3). Gives the purchase at the next order.
    async fn purchase(&self) -> Result<sandbox::Purchase, String> {
        if self.retired(&self.target.manifest.release_id).await? {
            return Err("K3 retired the daughter release".into());
        }
        let module = self.module.status().await?;
        let wallet = sbc3::wallet(
            &self.release.network,
            &self.release.market_package_vector,
            &module.module_pubkey,
        )
        .map_err(|_| "invalid module key")?;
        let rows = self.chain.events(&wallet, Some(MODULE_ACTIVE)).await?;
        let registered = rows.last().and_then(|(event, _)| {
            let fields = [
                ("module_pubkey", "data"),
                ("nitro_epoch", "u64"),
                ("operator", "data"),
                ("release_id", "data"),
            ];
            dc::values(event, &wallet, MODULE_ACTIVE, &fields)
        });
        let registered = registered.is_some_and(|v| {
            v[0] == hex::encode(module.module_pubkey)
                && v[2] == hex::encode(self.target.operator)
                && v[3] == hex::encode(module.release_id)
        });
        if !registered {
            return Err("the module has no registration of its operator".into());
        }
        let now = self.chain.finalized_time().await?;
        let rows = self.chain.events(&self.order_contract, None).await?;
        let id = self.target.manifest.release_id;
        let serving = dc::serving(&self.release, &self.order_contract, &id, &rows, now)
            .filter(|serving| serving.module_release_id == module.release_id)
            .ok_or("the module is not the serving release for this daughter")?;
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
        let profile = hex::encode(purchase.hosting_profile_sha256);
        let id = hex::encode(id);
        purchase.tenant_sha256 = module.status["providers"][&purchase.provider_name]["daughters"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|d| d["release_id"] == id && d["hosting_profile_sha256"] == profile)
            .and_then(|d| dc::bytes(d["tenant_sha256"].as_str()?))
            .ok_or("the module cannot host this daughter now")?;
        Ok(purchase)
    }

    /// The preparation of the ordering wallet and then its one R2. Everything before R2 is
    /// resumed by the next call; an error means that no R2 was sent.
    async fn order(&self, rental: &Rental) -> Result<Outcome, String> {
        let (key, wallet) = self.ordering(&rental.identity)?;
        let purchase = self.purchase().await?;
        let public = key.verifying_key().to_bytes();
        // R2 and the later `delete_machine`.
        let mut needed = 2 * self.call_cost();
        let (account, _) = self.chain.account(&wallet).await?;
        let initialized = matches!(account, Account::Initialized { .. });
        if !initialized {
            needed += self.chain.wallet_init_funding();
        }
        let needed = needed
            .checked_add(purchase.price)
            .ok_or("invalid module price")?;
        if !self.funded(rental, &wallet, needed).await? {
            return Err("the ordering wallet waits for its funding".into());
        }
        if !initialized {
            self.chain.init(key.as_bytes()).await;
            return Err("the ordering wallet waits for its Init".into());
        }
        let init = self.chain.events(&wallet, Some(dc::ACCOUNT_INIT)).await?;
        dc::buyer_wallet_init(&self.release, &public, &init)
            .ok_or("the ordering wallet has no successful Init")?;
        let (_, call) = sandbox::daughter_order(
            &self.release,
            &rental.order,
            &purchase,
            &self.seller,
            &public,
        )
        .map_err(|_| "invalid daughter order")?;
        let sent = self.call(&rental.identity, &key, call).await;
        let outcome = sent.outcome;
        self.sends().entry(rental.identity).or_default().order = Some(sent);
        Ok(outcome)
    }
}

#[async_trait]
impl Hosting for ModuleHosting {
    async fn find(&self, rental: &Rental) -> Result<Found, String> {
        let (_, wallet) = self.ordering(&rental.identity)?;
        let rows = self.chain.events(&self.order_contract, None).await?;
        if let Some(paid) = self.paid(&rental.order, &wallet, &rows) {
            // A paid order stays an attempt until its whole delivery is proved.
            return Ok(match self.delivered(&paid, &rows).await? {
                Some(placed) => Found::Placed(Box::new(placed)),
                None if dc::recorded_since(&self.order_contract, paid.order, &rows).is_none()
                    && self.retired(&paid.release_id).await? =>
                {
                    Found::Retired
                }
                None => Found::Attempt,
            });
        }
        // No R2 yet: a call of the dedicated wallet to the order contract can still be one.
        let earlier = self.earlier_call(&rental.order.order).await?;
        let calls = self.chain.events(&wallet, None).await?;
        let refused = Self::refused(&calls, &wallet, &self.order_contract);
        let sent = calls.iter().any(|(event, _)| {
            dc::values(event, &wallet, WALLET_SENT, &SENT_FIELDS).is_some_and(|v| {
                sandbox::address(v[1]) == Some(self.order_contract)
                    && !dc::number(v[0]).is_some_and(|nonce| refused.contains(&nonce))
            })
        });
        let order = self
            .sends()
            .get(&rental.identity)
            .and_then(|s| s.order.clone());
        let unresolved = match order {
            Some(call) => self.unresolved(&call, &refused).await,
            None => false,
        };
        if sent || unresolved {
            return Ok(Found::Attempt);
        }
        // Only an initialized wallet sent an R2.
        let initialized = |(event, _): &(Event, Inbound)| event.event_name == dc::ACCOUNT_INIT;
        if earlier && calls.iter().any(initialized) {
            return Ok(Found::Unresolved);
        }
        Ok(Found::None)
    }

    async fn provision(&self, rental: &Rental) -> Outcome {
        self.order(rental).await.unwrap_or(Outcome::Refused)
    }

    async fn co_sign(&self, placed: &Placed, assignment: &Assignment) -> Option<[u8; 64]> {
        let identity = sbc3::rental_correlation(
            &self.release.network,
            &assignment.lease,
            &self.seller_wallet,
        );
        let (key, wallet) = self.ordering(&identity).ok()?;
        let ours = matches!(
            &placed.placement,
            Placement::Module { module_operator, ordering_wallet, .. }
                if *module_operator == self.target.operator && *ordering_wallet == wallet
        );
        ours.then(|| key.sign(&assignment.sha256()).to_bytes())
    }

    async fn clean(&self, rental: &Rental, placed: Option<&Placed>) -> Result<bool, String> {
        let (key, wallet) = self.ordering(&rental.identity)?;
        let rows = self.chain.events(&self.order_contract, None).await?;
        let Some(paid) = self.paid(&rental.order, &wallet, &rows) else {
            return Ok(self.find(rental).await? == Found::None);
        };
        let order = paid.order.to_string();
        let of = |name: &str, fields: &[(&str, &str)], at: usize| {
            rows.iter().any(|(event, _)| {
                dc::values(event, &self.order_contract, name, fields)
                    .is_some_and(|v| v[at] == order)
            })
        };
        // R7 accepts only the module's signed confirmed absence (outcome 0 or 2).
        let completed = [
            ("answer_sha256", "data"),
            ("order", "u64"),
            ("outcome", "u64"),
        ];
        if of(DELETE_COMPLETED, &completed, 1) {
            return Ok(true);
        }
        if of(
            DELETE_ORDERED,
            &[("delivery_answer_sha256", "data"), ("order", "u64")],
            1,
        ) {
            return Ok(false);
        }
        // A delivery recorded since find must go through the placed rental's release path.
        if placed.is_none() && dc::recorded_since(&self.order_contract, paid.order, &rows).is_some()
        {
            return Ok(false);
        }
        let calls = self
            .chain
            .events(&wallet, Some(sandbox::CALL_FAILED))
            .await?;
        let refused = Self::refused(&calls, &wallet, &self.order_contract);
        let delete = self
            .sends()
            .get(&rental.identity)
            .and_then(|s| s.delete.clone());
        if let Some(call) = delete {
            if self.unresolved(&call, &refused).await {
                return Ok(false);
            }
        }
        if self.funded(rental, &wallet, self.call_cost()).await? {
            let call = WalletCall {
                to: self.order_contract,
                method: "miner.order.delete_machine".into(),
                body: json!({"order":paid.order}),
                value: 0,
            };
            let sent = self.call(&rental.identity, &key, call).await;
            self.sends().entry(rental.identity).or_default().delete = Some(sent);
        }
        Ok(false)
    }

    async fn connect(&self, endpoint: &Origin) -> Option<Box<dyn Connection>> {
        Some(Box::new(self.tls.open(endpoint).await.ok()?))
    }
}

#[cfg(test)]
#[path = "module_hosting_tests.rs"]
mod tests;
