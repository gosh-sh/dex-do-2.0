//! The typed records of GOSH Sandbox Interfaces §§2-4, each with its exact
//! member set. `from_canonical` accepts only the canonical bytes;
//! `to_canonical` writes them; `sha256` is H(x) of Interfaces §1.

use crate::canon::{self, obj, Origin, Reader};
use crate::crypto::{ed_key_valid, kem_key_valid, sha256};
use crate::{Error, Result};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::IpAddr;

pub type Hash = [u8; 32];
/// A full address, `dapp_id || account_id`.
pub type A64 = [u8; 64];

/// One canonical Sandbox object.
pub trait Record: Sized {
    fn encode(&self, o: &mut Vec<u8>);
    fn decode(r: &mut Reader<'_>) -> Result<Self>;

    fn to_canonical(&self) -> Vec<u8> {
        let mut o = Vec::new();
        self.encode(&mut o);
        o
    }

    fn from_canonical(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes)?;
        let v = Self::decode(&mut r)?;
        r.finish()?;
        Ok(v)
    }

    /// H(x): SHA-256 of the exact canonical UTF-8 bytes.
    fn sha256(&self) -> Hash {
        sha256(&self.to_canonical())
    }
}

/// `Ed`: a canonical Ed25519 public key.
fn ed(r: &mut Reader<'_>) -> Result<[u8; 32]> {
    let k = r.hex::<32>()?;
    if ed_key_valid(&k) {
        Ok(k)
    } else {
        Err(Error::Malformed)
    }
}

pub const DAUGHTER_ORDER_DOMAIN: &str = "gosh-sandbox/daughter-order";
pub const ASSIGN_DOMAIN: &str = "gosh-sandbox/assign";
pub const ACCESS_DOMAIN: &str = "gosh-sandbox/access";
pub const REKEY_DOMAIN: &str = "gosh-sandbox/rekey";
pub const REKEY_AUTHORIZE_DOMAIN: &str = "gosh-sandbox/rekey-authorize";
pub const REKEY_START_DOMAIN: &str = "gosh-sandbox/rekey-start";
pub const COVERED_ORDER_DOMAIN: &str = "gosh-sandbox/covered-order";
pub const FINAL_DOMAIN: &str = "gosh-sandbox/referral/final";

/// Profile: requested limits, all positive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub vcpu: u64,
    pub ram_mib: u64,
    pub disk_mib: u64,
}

impl Profile {
    /// Each observed quantity reaches the requested one.
    pub fn covers(&self, requested: &Profile) -> bool {
        self.vcpu >= requested.vcpu
            && self.ram_mib >= requested.ram_mib
            && self.disk_mib >= requested.disk_mib
    }
}

impl Record for Profile {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::dec(w.key("disk_mib"), self.disk_mib);
        canon::dec(w.key("ram_mib"), self.ram_mib);
        canon::dec(w.key("vcpu"), self.vcpu);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let p = Profile {
            disk_mib: o.key("disk_mib")?.u64()?,
            ram_mib: o.key("ram_mib")?.u64()?,
            vcpu: o.key("vcpu")?.u64()?,
        };
        o.end()?;
        if p.vcpu == 0 || p.ram_mib == 0 || p.disk_mib == 0 {
            return Err(Error::Malformed);
        }
        Ok(p)
    }
}

/// The body of `sandbox.configure`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SandboxConfigure {
    pub enabled: bool,
    pub profile: Profile,
    pub min_price_per_second: u128,
    pub slots: u64,
}

impl Record for SandboxConfigure {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::bool(w.key("enabled"), self.enabled);
        canon::dec(w.key("min_price_per_second"), self.min_price_per_second);
        self.profile.encode(w.key("profile"));
        canon::dec(w.key("slots"), self.slots);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = SandboxConfigure {
            enabled: o.key("enabled")?.bool()?,
            min_price_per_second: o.key("min_price_per_second")?.u128()?,
            profile: Profile::decode(o.key("profile")?)?,
            slots: o.key("slots")?.u64()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// The body of `sandbox.release_daughter`: the module operator's 32-byte
/// account id and the original R2 order number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SandboxReleaseDaughter {
    pub operator: [u8; 32],
    pub order: u64,
}

impl Record for SandboxReleaseDaughter {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("operator"), &self.operator);
        canon::dec(w.key("order"), self.order);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = SandboxReleaseDaughter {
            operator: o.key("operator")?.hex()?,
            order: o.key("order")?.u64()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// ServiceBinding (GOSH Sandbox §4): the service and order packages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceBinding {
    pub service_package: Hash,
    pub order_package: Hash,
}

impl Record for ServiceBinding {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("order_package"), &self.order_package);
        canon::hex(w.key("service_package"), &self.service_package);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = ServiceBinding {
            order_package: o.key("order_package")?.hex()?,
            service_package: o.key("service_package")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// ReferralPolicy: exactly `{covered:bool}`; `covered` is true only with
/// `inference = true` (Interfaces §2 ReferralPolicy, Extensions X7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReferralPolicy {
    pub covered: bool,
}

impl Record for ReferralPolicy {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::bool(w.key("covered"), self.covered);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = ReferralPolicy {
            covered: o.key("covered")?.bool()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// An exact API model ID (T §4): visible ASCII, 1..128 bytes, no whitespace or controls.
fn model_id_valid(id: &str) -> bool {
    (1..=128).contains(&id.len()) && id.bytes().all(|c| (0x21..=0x7e).contains(&c))
}

/// A canonical inference endpoint URL (T §4): `https://`, a lower-case DNS hostname of
/// alphanumeric-edged `[a-z0-9-]` labels (1..63 bytes each, at most 253 in all, not an IP
/// literal), an optional port 1..65535 other than 443 without leading zero, and an optional
/// base path of nonempty unreserved segments other than `.` and `..`, without trailing slash;
/// 1..255 bytes in all.
pub fn inference_endpoint_valid(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    let label_ok = |l: &str| {
        let b = l.as_bytes();
        (1..=63).contains(&b.len())
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
            && b[0] != b'-'
            && b[b.len() - 1] != b'-'
    };
    let host_ok = (1..=253).contains(&host.len())
        && host.split('.').all(label_ok)
        && !host
            .rsplit('.')
            .next()
            .is_some_and(|l| l.bytes().all(|c| c.is_ascii_digit()));
    let port_ok = port.is_none_or(|p| {
        !p.starts_with('0')
            && p.bytes().all(|c| c.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|n| n != 0 && n != 443)
    });
    let path_ok = path.is_empty()
        || path[1..].split('/').all(|s| {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'-'))
        });
    url.len() <= 255 && host_ok && port_ok && path_ok
}

/// Nonempty, unique and sorted by unsigned UTF-8 bytes, each item valid.
fn allowlist(items: &[String], valid: fn(&str) -> bool) -> bool {
    !items.is_empty() && items.windows(2).all(|p| p[0] < p[1]) && items.iter().all(|i| valid(i))
}

/// InferencePolicy (Interfaces §2, GOSH Sandbox §5 "Optional native inference policy and
/// wallet"): the buyer-selected model and provider allowlists and native limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InferencePolicy {
    /// Exact API model IDs.
    pub models: Vec<String>,
    /// Canonical HTTPS endpoint URLs.
    pub providers: Vec<String>,
    pub max_input_price: u64,
    pub max_cached_price: u64,
    pub max_output_price: u64,
    pub max_total_spend: u128,
    /// Positive.
    pub max_tokens_per_request: u64,
    pub secure_required: bool,
    pub receipt_required: bool,
}

impl Record for InferencePolicy {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::dec(w.key("max_cached_price"), self.max_cached_price);
        canon::dec(w.key("max_input_price"), self.max_input_price);
        canon::dec(w.key("max_output_price"), self.max_output_price);
        canon::dec(w.key("max_tokens_per_request"), self.max_tokens_per_request);
        canon::dec(w.key("max_total_spend"), self.max_total_spend);
        canon::array(w.key("models"), &self.models, |o, m| canon::string(o, m));
        canon::array(w.key("providers"), &self.providers, |o, p| {
            canon::string(o, p)
        });
        canon::bool(w.key("receipt_required"), self.receipt_required);
        canon::bool(w.key("secure_required"), self.secure_required);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = InferencePolicy {
            max_cached_price: o.key("max_cached_price")?.u64()?,
            max_input_price: o.key("max_input_price")?.u64()?,
            max_output_price: o.key("max_output_price")?.u64()?,
            max_tokens_per_request: o.key("max_tokens_per_request")?.u64()?,
            max_total_spend: o.key("max_total_spend")?.u128()?,
            models: o.key("models")?.array(Reader::string)?,
            providers: o.key("providers")?.array(Reader::string)?,
            receipt_required: o.key("receipt_required")?.bool()?,
            secure_required: o.key("secure_required")?.bool()?,
        };
        o.end()?;
        if v.max_tokens_per_request == 0
            || !allowlist(&v.models, model_id_valid)
            || !allowlist(&v.providers, inference_endpoint_valid)
        {
            return Err(Error::Malformed);
        }
        Ok(v)
    }
}

/// The Terms members present exactly when `inference = true` (Interfaces §2 Terms).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TermsInference {
    /// `Kem`: the customer's X25519 recovery key.
    pub recovery_key: [u8; 32],
    pub inference_policy: InferencePolicy,
}

/// Terms (Interfaces §2, GOSH Sandbox §4). `seller_wallet` is the one selected seller: only its
/// delivery is accepted. `byop` is the required customer BYOP selection, never together with
/// `inference = true`; a covered referral requires `inference = true`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    pub customer_pubkey: [u8; 32],
    pub profile: Profile,
    pub seconds: u64,
    pub price_per_second: u128,
    pub access_key: [u8; 32],
    /// The full K1 wallet address of the selected seller.
    pub seller_wallet: A64,
    /// `Some` exactly when `inference = true`.
    pub inference: Option<TermsInference>,
    pub byop: bool,
    pub referral_policy: ReferralPolicy,
}

impl Terms {
    /// R = seconds * price_per_second, checked.
    pub fn rent(&self) -> Result<u128> {
        self.price_per_second
            .checked_mul(self.seconds.into())
            .ok_or(Error::Overflow)
    }

    /// Session.inference_policy_sha256 = H(Terms.inference_policy) when `inference = true`.
    pub fn inference_policy_sha256(&self) -> Option<Hash> {
        self.inference.as_ref().map(|i| i.inference_policy.sha256())
    }
}

impl Record for Terms {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("access_key"), &self.access_key);
        canon::bool(w.key("byop"), self.byop);
        canon::hex(w.key("customer_pubkey"), &self.customer_pubkey);
        canon::bool(w.key("inference"), self.inference.is_some());
        if let Some(i) = &self.inference {
            i.inference_policy.encode(w.key("inference_policy"));
        }
        canon::dec(w.key("price_per_second"), self.price_per_second);
        self.profile.encode(w.key("profile"));
        if let Some(i) = &self.inference {
            canon::hex(w.key("recovery_key"), &i.recovery_key);
        }
        self.referral_policy.encode(w.key("referral_policy"));
        canon::dec(w.key("seconds"), self.seconds);
        canon::hex(w.key("seller_wallet"), &self.seller_wallet);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let access_key = ed(o.key("access_key")?)?;
        let byop = o.key("byop")?.bool()?;
        let customer_pubkey = ed(o.key("customer_pubkey")?)?;
        let inference = o.key("inference")?.bool()?;
        let policy = if inference {
            Some(InferencePolicy::decode(o.key("inference_policy")?)?)
        } else {
            None
        };
        let price_per_second = o.key("price_per_second")?.u128()?;
        let profile = Profile::decode(o.key("profile")?)?;
        let inference = match policy {
            Some(inference_policy) => {
                let recovery_key = o.key("recovery_key")?.hex()?;
                if !kem_key_valid(&recovery_key) {
                    return Err(Error::Malformed);
                }
                Some(TermsInference {
                    recovery_key,
                    inference_policy,
                })
            }
            None => None,
        };
        let referral_policy = ReferralPolicy::decode(o.key("referral_policy")?)?;
        let seconds = o.key("seconds")?.u64()?;
        let t = Terms {
            access_key,
            byop,
            customer_pubkey,
            inference,
            seconds,
            price_per_second,
            profile,
            referral_policy,
            seller_wallet: o.key("seller_wallet")?.hex()?,
        };
        o.end()?;
        // BYOP excludes native inference; a covered referral requires it.
        let native = t.inference.is_some();
        if (t.byop && native) || (t.referral_policy.covered && !native) {
            return Err(Error::Malformed);
        }
        if t.seconds == 0 || t.rent()? == 0 {
            return Err(Error::Malformed);
        }
        Ok(t)
    }
}

fn market_packages(r: &mut Reader<'_>) -> Result<crate::sbc3::Vector> {
    crate::sbc3::Vector::parse(&r.hex_var()?).map_err(|_| Error::Malformed)
}

/// OrderInit: its canonical bytes are the K1 init data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderInit {
    pub network: Hash,
    pub market_package_vector: crate::sbc3::Vector,
    pub terms: Terms,
}

impl Record for OrderInit {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("market_package_vector"), &self.market_package_vector);
        canon::hex(w.key("network"), &self.network);
        self.terms.encode(w.key("terms"));
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = OrderInit {
            market_package_vector: market_packages(o.key("market_package_vector")?)?,
            network: o.key("network")?.hex()?,
            terms: Terms::decode(o.key("terms")?)?,
        };
        o.end()?;
        Ok(v)
    }
}

/// Frozen intended stable Wallet identity of a new lease. This is committed
/// by the independent customer's signed native Init, not proof of payment.
/// The order subsequently authenticates the actual internal principal payer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseFundingWallet {
    pub deployment_nonce: Hash,
    pub migrate_boosts: bool,
    pub owner: A64,
    pub wallet_id: Hash,
}
impl LeaseFundingWallet {
    pub fn address(&self, order: &OrderInit) -> Result<A64> {
        use tee_market_api::{wallet_account, Address};
        let owner = Address(self.owner);
        if self.wallet_id == [0; 32]
            || self.wallet_id
                != wallet_account::multisig_identity(
                    owner,
                    &self.deployment_nonce,
                    self.migrate_boosts,
                )
        {
            return Err(Error::Malformed);
        }
        let shared = crate::sbc3::shared(&order.network, &order.market_package_vector)?;
        let wallet = wallet_account::multisig_wallet(
            &shared,
            owner,
            &self.deployment_nonce,
            self.migrate_boosts,
        );
        if !wallet_account::valid_owner(owner, wallet) {
            return Err(Error::Malformed);
        }
        Ok(wallet.0)
    }
}
impl Record for LeaseFundingWallet {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("deployment_nonce"), &self.deployment_nonce);
        canon::bool(w.key("migrate_boosts"), self.migrate_boosts);
        canon::hex(w.key("owner"), &self.owner);
        canon::hex(w.key("wallet_id"), &self.wallet_id);
        w.end();
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = Self {
            deployment_nonce: o.key("deployment_nonce")?.hex()?,
            migrate_boosts: o.key("migrate_boosts")?.bool()?,
            owner: o.key("owner")?.hex()?,
            wallet_id: o.key("wallet_id")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// Canonical V2 external Init: independent lease customer signer and the
/// original OrderInit terms are unchanged; the actual stable payer will
/// establish custody only by the authenticated internal `sandbox.fund`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderInitV2 {
    pub funding_wallet: LeaseFundingWallet,
    pub order: OrderInit,
}
impl OrderInitV2 {
    pub const DOMAIN: &'static str = "gosh-sandbox/order-init-v2";
}
impl Record for OrderInitV2 {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::string(w.key("domain"), Self::DOMAIN);
        self.funding_wallet.encode(w.key("funding_wallet"));
        self.order.encode(w.key("order"));
        w.end();
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        if o.key("domain")?.string()? != Self::DOMAIN {
            return Err(Error::Malformed);
        }
        let v = Self {
            funding_wallet: LeaseFundingWallet::decode(o.key("funding_wallet")?)?,
            order: OrderInit::decode(o.key("order")?)?,
        };
        o.end()?;
        v.funding_wallet.address(&v.order)?;
        Ok(v)
    }
}

/// DaughterOrder, the record the seller signs for a module daughter (R2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaughterOrder {
    pub network: Hash,
    pub order_contract: A64,
    pub order: u64,
    pub service: A64,
    pub lease: A64,
    pub lease_owner: [u8; 32],
    pub lease_nonce: [u8; 32],
    pub lease_init_hash: Hash,
    pub ordering_wallet: A64,
    pub provider: u16,
    /// The exact native R1 name: ASCII, at most 16 bytes.
    pub provider_name: String,
    /// The X3 hosting profile digest frozen from the admitted R1 entry.
    pub hosting_profile_sha256: Hash,
    pub tenant_sha256: Hash,
    pub release_id: Hash,
    pub module_release_id: Hash,
    pub module_generation: u64,
    pub price: u128,
}

impl Record for DaughterOrder {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::string(w.key("domain"), DAUGHTER_ORDER_DOMAIN);
        canon::hex(
            w.key("hosting_profile_sha256"),
            &self.hosting_profile_sha256,
        );
        canon::hex(w.key("lease"), &self.lease);
        canon::hex(w.key("lease_init_hash"), &self.lease_init_hash);
        canon::hex(w.key("lease_nonce"), &self.lease_nonce);
        canon::hex(w.key("lease_owner"), &self.lease_owner);
        canon::dec(w.key("module_generation"), self.module_generation);
        canon::hex(w.key("module_release_id"), &self.module_release_id);
        canon::hex(w.key("network"), &self.network);
        canon::dec(w.key("order"), self.order);
        canon::hex(w.key("order_contract"), &self.order_contract);
        canon::hex(w.key("ordering_wallet"), &self.ordering_wallet);
        canon::dec(w.key("price"), self.price);
        canon::dec(w.key("provider"), self.provider);
        canon::string(w.key("provider_name"), &self.provider_name);
        canon::hex(w.key("release_id"), &self.release_id);
        canon::hex(w.key("service"), &self.service);
        canon::hex(w.key("tenant_sha256"), &self.tenant_sha256);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        o.key("domain")?.constant(DAUGHTER_ORDER_DOMAIN)?;
        let v = DaughterOrder {
            hosting_profile_sha256: o.key("hosting_profile_sha256")?.hex()?,
            lease: o.key("lease")?.hex()?,
            lease_init_hash: o.key("lease_init_hash")?.hex()?,
            lease_nonce: o.key("lease_nonce")?.hex()?,
            lease_owner: ed(o.key("lease_owner")?)?,
            module_generation: o.key("module_generation")?.u64()?,
            module_release_id: o.key("module_release_id")?.hex()?,
            network: o.key("network")?.hex()?,
            order: o.key("order")?.u64()?,
            order_contract: o.key("order_contract")?.hex()?,
            ordering_wallet: o.key("ordering_wallet")?.hex()?,
            price: o.key("price")?.u128()?,
            provider: o.key("provider")?.u16()?,
            provider_name: o.key("provider_name")?.string()?,
            release_id: o.key("release_id")?.hex()?,
            service: o.key("service")?.hex()?,
            tenant_sha256: o.key("tenant_sha256")?.hex()?,
        };
        o.end()?;
        if !v.provider_name.is_ascii() || v.provider_name.len() > 16 {
            return Err(Error::Malformed);
        }
        Ok(v)
    }
}

/// The distinctly signed stable-Wallet order. Every V1 order term remains
/// committed; stable Wallet ids and the seller's authority generation are
/// additionally bound to the exact order. V1 canonical bytes do not change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaughterOrderV2 {
    pub order: DaughterOrder,
    pub ordering_wallet_id: Hash,
    pub seller_generation: u64,
    pub seller_wallet_id: Hash,
}
impl Record for DaughterOrderV2 {
    fn encode(&self, out: &mut Vec<u8>) {
        let mut w = obj(out);
        canon::string(w.key("domain"), "gosh-sandbox/daughter-order-v2");
        self.order.encode(w.key("order"));
        canon::hex(w.key("ordering_wallet_id"), &self.ordering_wallet_id);
        canon::dec(w.key("seller_generation"), self.seller_generation);
        canon::hex(w.key("seller_wallet_id"), &self.seller_wallet_id);
        w.end();
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        o.key("domain")?
            .constant("gosh-sandbox/daughter-order-v2")?;
        let v = Self {
            order: DaughterOrder::decode(o.key("order")?)?,
            ordering_wallet_id: o.key("ordering_wallet_id")?.hex()?,
            seller_generation: o.key("seller_generation")?.u64()?,
            seller_wallet_id: o.key("seller_wallet_id")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// Placement; allocation = H(Placement).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Placement {
    Vlek {
        csp_id: Vec<u8>,
        /// The provider's authenticated UTF-8 allocation identifier bytes.
        allocation_id: Vec<u8>,
        /// X3: the admitted hosting profile digest.
        hosting_profile_sha256: Hash,
    },
    Module {
        module_operator: [u8; 32],
        order: u64,
        ordering_wallet: A64,
        provider: u16,
        /// X3: the hosting profile digest frozen in the DaughterOrder.
        hosting_profile_sha256: Hash,
    },
}

impl Record for Placement {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        match self {
            Placement::Vlek {
                csp_id,
                allocation_id,
                hosting_profile_sha256,
            } => {
                canon::hex(w.key("allocation_id"), allocation_id);
                canon::hex(w.key("csp_id"), csp_id);
                canon::hex(w.key("hosting_profile_sha256"), hosting_profile_sha256);
                canon::string(w.key("kind"), "vlek");
            }
            Placement::Module {
                module_operator,
                order,
                ordering_wallet,
                provider,
                hosting_profile_sha256,
            } => {
                canon::hex(w.key("hosting_profile_sha256"), hosting_profile_sha256);
                canon::string(w.key("kind"), "module");
                canon::hex(w.key("module_operator"), module_operator);
                canon::dec(w.key("order"), *order);
                canon::hex(w.key("ordering_wallet"), ordering_wallet);
                canon::dec(w.key("provider"), *provider);
            }
        }
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = if o.has("allocation_id") {
            let allocation_id = o.key("allocation_id")?.hex_var()?;
            core::str::from_utf8(&allocation_id).map_err(|_| Error::Malformed)?;
            let csp_id = o.key("csp_id")?.hex_var()?;
            let hosting_profile_sha256 = o.key("hosting_profile_sha256")?.hex()?;
            o.key("kind")?.constant("vlek")?;
            Placement::Vlek {
                csp_id,
                allocation_id,
                hosting_profile_sha256,
            }
        } else {
            let hosting_profile_sha256 = o.key("hosting_profile_sha256")?.hex()?;
            o.key("kind")?.constant("module")?;
            Placement::Module {
                hosting_profile_sha256,
                module_operator: o.key("module_operator")?.hex()?,
                order: o.key("order")?.u64()?,
                ordering_wallet: o.key("ordering_wallet")?.hex()?,
                provider: o.key("provider")?.u16()?,
            }
        };
        o.end()?;
        Ok(v)
    }
}

/// The key of a Boot: `assignment_pubkey` on vlek, `machine_id_sha256` on
/// module, never both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootKey {
    AssignmentPubkey([u8; 32]),
    MachineIdSha256(Hash),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Boot {
    pub network: Hash,
    pub placement: Placement,
    pub daughter_release: Hash,
    pub profile: Profile,
    pub tls_spki_sha256: Hash,
    pub endpoint: Origin,
    /// Random, made by the daughter at its start: H(Boot) is public, and without it anybody could
    /// find the endpoint by trying.
    pub nonce: [u8; 32],
    pub key: BootKey,
}

impl Record for Boot {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        if let BootKey::AssignmentPubkey(k) = &self.key {
            canon::hex(w.key("assignment_pubkey"), k);
        }
        canon::hex(w.key("daughter_release"), &self.daughter_release);
        self.endpoint.encode(w.key("endpoint"));
        if let BootKey::MachineIdSha256(h) = &self.key {
            canon::hex(w.key("machine_id_sha256"), h);
        }
        canon::hex(w.key("network"), &self.network);
        canon::hex(w.key("nonce"), &self.nonce);
        self.placement.encode(w.key("placement"));
        self.profile.encode(w.key("profile"));
        canon::hex(w.key("tls_spki_sha256"), &self.tls_spki_sha256);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let assignment = if o.has("assignment_pubkey") {
            Some(ed(o.key("assignment_pubkey")?)?)
        } else {
            None
        };
        let daughter_release = o.key("daughter_release")?.hex()?;
        let endpoint = Origin::decode(o.key("endpoint")?)?;
        let machine = if o.has("machine_id_sha256") {
            Some(o.key("machine_id_sha256")?.hex()?)
        } else {
            None
        };
        let network = o.key("network")?.hex()?;
        let nonce = o.key("nonce")?.hex()?;
        let placement = Placement::decode(o.key("placement")?)?;
        let profile = Profile::decode(o.key("profile")?)?;
        let tls_spki_sha256 = o.key("tls_spki_sha256")?.hex()?;
        o.end()?;
        let key = match (&placement, assignment, machine) {
            (Placement::Vlek { .. }, Some(k), None) => BootKey::AssignmentPubkey(k),
            (Placement::Module { .. }, None, Some(h)) => BootKey::MachineIdSha256(h),
            _ => return Err(Error::Malformed),
        };
        Ok(Boot {
            network,
            placement,
            daughter_release,
            profile,
            tls_spki_sha256,
            endpoint,
            nonce,
            key,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub network: Hash,
    pub allocation: Hash,
    pub boot_sha256: Hash,
    pub lease: A64,
    pub terms_sha256: Hash,
    pub challenge: [u8; 32],
    pub seller_wallet: A64,
    /// The hash of the parent's addresses and a salt, which the parent gives to the Sandbox alone
    /// (Interfaces §2 Assignment, §4.2).
    pub parent_addresses_sha256: Hash,
}

/// Interfaces §2 Assignment: SHA-256 of the canonical `{parent_addresses:IP[],salt:X32}`. The salt
/// keeps a reader of the hash from trying the possible addresses against it.
pub fn parent_addresses_sha256(addresses: &[String], salt: &[u8; 32]) -> Hash {
    let mut o = Vec::new();
    let mut w = canon::obj(&mut o);
    canon::array(w.key("parent_addresses"), addresses, |o, a| {
        canon::string(o, a)
    });
    canon::hex(w.key("salt"), salt);
    w.end();
    sha256(&o)
}

/// Interfaces §2 Assignment: the parent's addresses are canonical IP literals without port or brackets
/// (IPv4 in shortest dotted decimal, IPv6 in RFC 5952 form, never IPv4-mapped), sorted by
/// unsigned UTF-8 bytes and unique.
pub fn parent_addresses_valid(addresses: &[String]) -> bool {
    let literal = |s: &str| match s.parse::<IpAddr>() {
        Ok(IpAddr::V6(a)) if a.to_ipv4_mapped().is_some() => false,
        Ok(ip) => ip.to_string() == s,
        Err(_) => false,
    };
    addresses.windows(2).all(|p| p[0] < p[1]) && addresses.iter().all(|a| literal(a))
}

impl Record for Assignment {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("allocation"), &self.allocation);
        canon::hex(w.key("boot_sha256"), &self.boot_sha256);
        canon::hex(w.key("challenge"), &self.challenge);
        canon::string(w.key("domain"), ASSIGN_DOMAIN);
        canon::hex(w.key("lease"), &self.lease);
        canon::hex(w.key("network"), &self.network);
        canon::hex(
            w.key("parent_addresses_sha256"),
            &self.parent_addresses_sha256,
        );
        canon::hex(w.key("seller_wallet"), &self.seller_wallet);
        canon::hex(w.key("terms_sha256"), &self.terms_sha256);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let allocation = o.key("allocation")?.hex()?;
        let boot_sha256 = o.key("boot_sha256")?.hex()?;
        let challenge = o.key("challenge")?.hex()?;
        o.key("domain")?.constant(ASSIGN_DOMAIN)?;
        let v = Assignment {
            allocation,
            boot_sha256,
            challenge,
            lease: o.key("lease")?.hex()?,
            network: o.key("network")?.hex()?,
            parent_addresses_sha256: o.key("parent_addresses_sha256")?.hex()?,
            seller_wallet: o.key("seller_wallet")?.hex()?,
            terms_sha256: o.key("terms_sha256")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Artifacts {
    pub rootfs_sha256: Hash,
    pub runsc_sha256: Hash,
    pub enforcement_sha256: Hash,
}

impl Record for Artifacts {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("enforcement_sha256"), &self.enforcement_sha256);
        canon::hex(w.key("rootfs_sha256"), &self.rootfs_sha256);
        canon::hex(w.key("runsc_sha256"), &self.runsc_sha256);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = Artifacts {
            enforcement_sha256: o.key("enforcement_sha256")?.hex()?,
            rootfs_sha256: o.key("rootfs_sha256")?.hex()?,
            runsc_sha256: o.key("runsc_sha256")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// The Session's explicitly versioned Wallet authority. Legacy public keys
/// remain their exact old field/bytes. A V2 identity is an opaque stable hash,
/// not an Ed25519 key. The operational key and generation commit the initial
/// finalized session proof; subsequent canonical Wallet calls may use its
/// newly authorized operation key without changing the committed Delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuyerWalletIdentity {
    LegacyPublicKey([u8; 32]),
    Stable {
        wallet_id: Hash,
        operational_key: [u8; 32],
        generation: u64,
    },
}
impl BuyerWalletIdentity {
    pub fn wallet_id(self) -> Hash {
        match self {
            Self::LegacyPublicKey(key) => key,
            Self::Stable { wallet_id, .. } => wallet_id,
        }
    }
}

/// The Session members present exactly when `inference = true`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionInference {
    pub buyer_wallet: BuyerWalletIdentity,
    pub recovery_capsule_sha256: Hash,
    pub inference_policy_sha256: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub network: Hash,
    pub lease: A64,
    pub terms_sha256: Hash,
    pub seller_wallet: A64,
    pub parent_identity_sha256: Hash,
    pub daughter_release: Hash,
    pub boot_sha256: Hash,
    pub assignment_sha256: Hash,
    pub profile: Profile,
    pub observed_resources: Profile,
    pub artifacts: Artifacts,
    pub accounting_pubkey: [u8; 32],
    pub tls_spki_sha256: Hash,
    /// The address box of `Boot.endpoint` for `Terms.access_key` (T §22.6).
    pub endpoint: [u8; 66],
    /// `Some` exactly when `inference = true`.
    pub inference: Option<SessionInference>,
}

impl Record for Session {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("accounting_pubkey"), &self.accounting_pubkey);
        self.artifacts.encode(w.key("artifacts"));
        canon::hex(w.key("assignment_sha256"), &self.assignment_sha256);
        canon::hex(w.key("boot_sha256"), &self.boot_sha256);
        if let Some(i) = &self.inference {
            match i.buyer_wallet {
                BuyerWalletIdentity::LegacyPublicKey(key) => {
                    canon::hex(w.key("buyer_wallet_pubkey"), &key)
                }
                BuyerWalletIdentity::Stable {
                    wallet_id,
                    operational_key,
                    generation,
                } => {
                    canon::dec(w.key("buyer_generation"), generation);
                    canon::hex(w.key("buyer_operational_key"), &operational_key);
                    canon::hex(w.key("buyer_wallet_id"), &wallet_id);
                    canon::dec(w.key("buyer_wallet_identity_version"), 2u64);
                }
            }
        }
        canon::hex(w.key("daughter_release"), &self.daughter_release);
        canon::hex(w.key("endpoint"), &self.endpoint);
        canon::bool(w.key("inference"), self.inference.is_some());
        if let Some(i) = &self.inference {
            canon::hex(w.key("inference_policy_sha256"), &i.inference_policy_sha256);
        }
        canon::hex(w.key("lease"), &self.lease);
        canon::hex(w.key("network"), &self.network);
        self.observed_resources.encode(w.key("observed_resources"));
        canon::hex(
            w.key("parent_identity_sha256"),
            &self.parent_identity_sha256,
        );
        self.profile.encode(w.key("profile"));
        if let Some(i) = &self.inference {
            canon::hex(w.key("recovery_capsule_sha256"), &i.recovery_capsule_sha256);
        }
        canon::hex(w.key("seller_wallet"), &self.seller_wallet);
        canon::hex(w.key("terms_sha256"), &self.terms_sha256);
        canon::hex(w.key("tls_spki_sha256"), &self.tls_spki_sha256);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let accounting_pubkey = ed(o.key("accounting_pubkey")?)?;
        let artifacts = Artifacts::decode(o.key("artifacts")?)?;
        let assignment_sha256 = o.key("assignment_sha256")?.hex()?;
        let boot_sha256 = o.key("boot_sha256")?.hex()?;
        let buyer = if o.has("buyer_generation") {
            let generation = o.key("buyer_generation")?.u64()?;
            let operational_key = ed(o.key("buyer_operational_key")?)?;
            let wallet_id = o.key("buyer_wallet_id")?.hex()?;
            if o.key("buyer_wallet_identity_version")?.u64()? != 2 {
                return Err(Error::Malformed);
            }
            Some(BuyerWalletIdentity::Stable {
                wallet_id,
                operational_key,
                generation,
            })
        } else if o.has("buyer_wallet_pubkey") {
            Some(BuyerWalletIdentity::LegacyPublicKey(ed(
                o.key("buyer_wallet_pubkey")?
            )?))
        } else {
            None
        };
        let daughter_release = o.key("daughter_release")?.hex()?;
        let endpoint = o.key("endpoint")?.hex()?;
        let inference = o.key("inference")?.bool()?;
        let policy = if o.has("inference_policy_sha256") {
            Some(o.key("inference_policy_sha256")?.hex()?)
        } else {
            None
        };
        let lease = o.key("lease")?.hex()?;
        let network = o.key("network")?.hex()?;
        let observed_resources = Profile::decode(o.key("observed_resources")?)?;
        let parent_identity_sha256 = o.key("parent_identity_sha256")?.hex()?;
        let profile = Profile::decode(o.key("profile")?)?;
        let capsule = if o.has("recovery_capsule_sha256") {
            Some(o.key("recovery_capsule_sha256")?.hex()?)
        } else {
            None
        };
        let seller_wallet = o.key("seller_wallet")?.hex()?;
        let terms_sha256 = o.key("terms_sha256")?.hex()?;
        let tls_spki_sha256 = o.key("tls_spki_sha256")?.hex()?;
        o.end()?;
        let inference = match (inference, buyer, policy, capsule) {
            (false, None, None, None) => None,
            (true, Some(b), Some(p), Some(c)) => Some(SessionInference {
                buyer_wallet: b,
                recovery_capsule_sha256: c,
                inference_policy_sha256: p,
            }),
            _ => return Err(Error::Malformed),
        };
        Ok(Session {
            network,
            lease,
            terms_sha256,
            seller_wallet,
            parent_identity_sha256,
            daughter_release,
            boot_sha256,
            assignment_sha256,
            profile,
            observed_resources,
            artifacts,
            accounting_pubkey,
            tls_spki_sha256,
            endpoint,
            inference,
        })
    }
}

/// Delivery, the public opening of SBC3 kind 1; its digest is H(Delivery).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub manifest: Session,
    pub attestation_challenge: [u8; 32],
    pub evidence_sha256: Hash,
}

impl Record for Delivery {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("attestation_challenge"), &self.attestation_challenge);
        canon::hex(w.key("evidence_sha256"), &self.evidence_sha256);
        self.manifest.encode(w.key("manifest"));
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = Delivery {
            attestation_challenge: o.key("attestation_challenge")?.hex()?,
            evidence_sha256: o.key("evidence_sha256")?.hex()?,
            manifest: Session::decode(o.key("manifest")?)?,
        };
        o.end()?;
        Ok(v)
    }
}

/// Checkpoint: a native block-log locator; it proves nothing by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub block_id: [u8; 32],
    pub transaction_id: [u8; 32],
    pub event_index: u32,
}

impl Record for Checkpoint {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("block_id"), &self.block_id);
        canon::dec(w.key("event_index"), self.event_index);
        canon::hex(w.key("transaction_id"), &self.transaction_id);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = Checkpoint {
            block_id: o.key("block_id")?.hex()?,
            event_index: o.key("event_index")?.u32()?,
            transaction_id: o.key("transaction_id")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// FinalStatement, the final referral endorsement preimage (type only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalStatement {
    pub network: Hash,
    pub lease: A64,
    pub terms_sha256: Hash,
    pub delivery_sha256: Hash,
    pub beneficiary: A64,
    pub buyer_wallet: A64,
    pub policy_version: u64,
    pub cap: u128,
    pub rate_bps: u64,
    pub eligible_paid: u128,
    pub checkpoint: Checkpoint,
    pub evidence_sha256: Hash,
}

impl Record for FinalStatement {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("beneficiary"), &self.beneficiary);
        canon::hex(w.key("buyer_wallet"), &self.buyer_wallet);
        canon::dec(w.key("cap"), self.cap);
        self.checkpoint.encode(w.key("checkpoint"));
        canon::hex(w.key("delivery_sha256"), &self.delivery_sha256);
        canon::string(w.key("domain"), FINAL_DOMAIN);
        canon::dec(w.key("eligible_paid"), self.eligible_paid);
        canon::hex(w.key("evidence_sha256"), &self.evidence_sha256);
        canon::hex(w.key("lease"), &self.lease);
        canon::hex(w.key("network"), &self.network);
        canon::dec(w.key("policy_version"), self.policy_version);
        canon::dec(w.key("rate_bps"), self.rate_bps);
        canon::hex(w.key("terms_sha256"), &self.terms_sha256);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let beneficiary = o.key("beneficiary")?.hex()?;
        let buyer_wallet = o.key("buyer_wallet")?.hex()?;
        let cap = o.key("cap")?.u128()?;
        let checkpoint = Checkpoint::decode(o.key("checkpoint")?)?;
        let delivery_sha256 = o.key("delivery_sha256")?.hex()?;
        o.key("domain")?.constant(FINAL_DOMAIN)?;
        let v = FinalStatement {
            beneficiary,
            buyer_wallet,
            cap,
            checkpoint,
            delivery_sha256,
            eligible_paid: o.key("eligible_paid")?.u128()?,
            evidence_sha256: o.key("evidence_sha256")?.hex()?,
            lease: o.key("lease")?.hex()?,
            network: o.key("network")?.hex()?,
            policy_version: o.key("policy_version")?.u64()?,
            rate_bps: o.key("rate_bps")?.u64()?,
            terms_sha256: o.key("terms_sha256")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// Scope: the first session request, `{lease, delivery_sha256}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub lease: A64,
    pub delivery_sha256: Hash,
}

impl Record for Scope {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("delivery_sha256"), &self.delivery_sha256);
        canon::hex(w.key("lease"), &self.lease);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = Scope {
            delivery_sha256: o.key("delivery_sha256")?.hex()?,
            lease: o.key("lease")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// Access, signed by Terms.access_key over H(Access).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub network: Hash,
    pub lease: A64,
    pub request_sha256: Hash,
    pub tls_spki_sha256: Hash,
    pub challenge: [u8; 32],
}

impl Record for Access {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("challenge"), &self.challenge);
        canon::string(w.key("domain"), ACCESS_DOMAIN);
        canon::hex(w.key("lease"), &self.lease);
        canon::hex(w.key("network"), &self.network);
        canon::hex(w.key("request_sha256"), &self.request_sha256);
        canon::hex(w.key("tls_spki_sha256"), &self.tls_spki_sha256);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let challenge = o.key("challenge")?.hex()?;
        o.key("domain")?.constant(ACCESS_DOMAIN)?;
        let v = Access {
            challenge,
            lease: o.key("lease")?.hex()?,
            network: o.key("network")?.hex()?,
            request_sha256: o.key("request_sha256")?.hex()?,
            tls_spki_sha256: o.key("tls_spki_sha256")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// Rekey of Extensions X12, signed by the original Session.accounting_pubkey over H(Rekey);
/// `evidence_sha256` = H(RekeyEvidence).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rekey {
    pub network: Hash,
    pub lease: A64,
    pub delivery_sha256: Hash,
    pub previous_binding_sha256: Hash,
    pub generation: u64,
    pub boot_sha256: Hash,
    pub session_sha256: Hash,
    pub evidence_sha256: Hash,
}

impl Record for Rekey {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("boot_sha256"), &self.boot_sha256);
        canon::hex(w.key("delivery_sha256"), &self.delivery_sha256);
        canon::string(w.key("domain"), REKEY_DOMAIN);
        canon::hex(w.key("evidence_sha256"), &self.evidence_sha256);
        canon::dec(w.key("generation"), self.generation);
        canon::hex(w.key("lease"), &self.lease);
        canon::hex(w.key("network"), &self.network);
        canon::hex(
            w.key("previous_binding_sha256"),
            &self.previous_binding_sha256,
        );
        canon::hex(w.key("session_sha256"), &self.session_sha256);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let boot_sha256 = o.key("boot_sha256")?.hex()?;
        let delivery_sha256 = o.key("delivery_sha256")?.hex()?;
        o.key("domain")?.constant(REKEY_DOMAIN)?;
        let v = Rekey {
            boot_sha256,
            delivery_sha256,
            evidence_sha256: o.key("evidence_sha256")?.hex()?,
            generation: o.key("generation")?.u64()?,
            lease: o.key("lease")?.hex()?,
            network: o.key("network")?.hex()?,
            previous_binding_sha256: o.key("previous_binding_sha256")?.hex()?,
            session_sha256: o.key("session_sha256")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// RekeyStart of Interfaces §4.4: the measured parent's typed trigger of a deliberate
/// retirement of the current transport binding, signed by the original committed W4 miner key
/// over H(record); `challenge` is the daughter's one-use challenge on the current connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RekeyStart {
    pub network: Hash,
    pub lease: A64,
    pub previous_binding_sha256: Hash,
    pub challenge: [u8; 32],
}

impl Record for RekeyStart {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("challenge"), &self.challenge);
        canon::string(w.key("domain"), REKEY_START_DOMAIN);
        canon::hex(w.key("lease"), &self.lease);
        canon::hex(w.key("network"), &self.network);
        canon::hex(
            w.key("previous_binding_sha256"),
            &self.previous_binding_sha256,
        );
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let challenge = o.key("challenge")?.hex()?;
        o.key("domain")?.constant(REKEY_START_DOMAIN)?;
        let v = RekeyStart {
            challenge,
            lease: o.key("lease")?.hex()?,
            network: o.key("network")?.hex()?,
            previous_binding_sha256: o.key("previous_binding_sha256")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// AttestationOpening of Interfaces §4.3 over a Boot or a Session record:
/// the original exchange's challenge, raw evidence and verification inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationOpening<T> {
    pub record: T,
    pub challenge: [u8; 32],
    pub evidence: Vec<u8>,
    pub collateral: Vec<Vec<u8>>,
}

impl<T: Record> Record for AttestationOpening<T> {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("challenge"), &self.challenge);
        canon::array(w.key("collateral"), &self.collateral, |o, c| {
            canon::hex(o, c)
        });
        canon::hex(w.key("evidence"), &self.evidence);
        self.record.encode(w.key("record"));
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = AttestationOpening {
            challenge: o.key("challenge")?.hex()?,
            collateral: o.key("collateral")?.array(|r| r.hex_var())?,
            evidence: o.key("evidence")?.hex_var()?,
            record: T::decode(o.key("record")?)?,
        };
        o.end()?;
        Ok(v)
    }
}

/// The module route's locators of DeliveryEvidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleEvidence {
    pub certification: Checkpoint,
    pub recording: Checkpoint,
    pub machine: Checkpoint,
}

impl Record for ModuleEvidence {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        self.certification.encode(w.key("certification"));
        self.machine.encode(w.key("machine"));
        self.recording.encode(w.key("recording"));
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = ModuleEvidence {
            certification: Checkpoint::decode(o.key("certification")?)?,
            machine: Checkpoint::decode(o.key("machine")?)?,
            recording: Checkpoint::decode(o.key("recording")?)?,
        };
        o.end()?;
        Ok(v)
    }
}

/// DeliveryEvidence; Delivery.evidence_sha256 = H(DeliveryEvidence).
/// `module` is present exactly on the module route; `buyer_wallet_init` exactly when
/// Session.inference = true (Interfaces §4.3). `boot_view` and `session_view` are the parent's
/// original historical appraisals of the Boot and the Session (Extensions X12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryEvidence {
    pub boot: AttestationOpening<Boot>,
    pub boot_view: AppraisalView,
    pub assignment: Assignment,
    pub parent_signature: [u8; 64],
    pub assignment_signature: [u8; 64],
    pub session: AttestationOpening<Session>,
    pub session_view: AppraisalView,
    pub module: Option<ModuleEvidence>,
    /// The successful VM-generated Init of the canonical K1 inference wallet.
    pub buyer_wallet_init: Option<Checkpoint>,
}

impl Record for DeliveryEvidence {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        self.assignment.encode(w.key("assignment"));
        canon::hex(w.key("assignment_signature"), &self.assignment_signature);
        self.boot.encode(w.key("boot"));
        self.boot_view.encode(w.key("boot_view"));
        if let Some(c) = &self.buyer_wallet_init {
            c.encode(w.key("buyer_wallet_init"));
        }
        if let Some(m) = &self.module {
            m.encode(w.key("module"));
        }
        canon::hex(w.key("parent_signature"), &self.parent_signature);
        self.session.encode(w.key("session"));
        self.session_view.encode(w.key("session_view"));
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let assignment = Assignment::decode(o.key("assignment")?)?;
        let assignment_signature = o.key("assignment_signature")?.hex()?;
        let boot = AttestationOpening::<Boot>::decode(o.key("boot")?)?;
        let boot_view = AppraisalView::decode(o.key("boot_view")?)?;
        let buyer_wallet_init = if o.has("buyer_wallet_init") {
            Some(Checkpoint::decode(o.key("buyer_wallet_init")?)?)
        } else {
            None
        };
        let module = if o.has("module") {
            Some(ModuleEvidence::decode(o.key("module")?)?)
        } else {
            None
        };
        let v = DeliveryEvidence {
            assignment,
            assignment_signature,
            buyer_wallet_init,
            module,
            parent_signature: o.key("parent_signature")?.hex()?,
            session: AttestationOpening::<Session>::decode(o.key("session")?)?,
            session_view: AppraisalView::decode(o.key("session_view")?)?,
            boot,
            boot_view,
        };
        o.end()?;
        let module_route = matches!(v.boot.record.placement, Placement::Module { .. });
        let inference = v.session.record.inference.is_some();
        if module_route != v.module.is_some() || inference != v.buyer_wallet_init.is_some() {
            return Err(Error::Malformed);
        }
        Ok(v)
    }
}

/// PolicyOpening of Extensions X12: one verifier's actual successful native code selection and
/// the M V4 `policy_hash` of the typed fixed policy in force at the appraisal decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyOpening {
    pub verifier: A64,
    pub selection: Checkpoint,
    pub selected_code_id: [u8; 32],
    pub code_hash: Hash,
    pub policy_sha256: Hash,
}

impl Record for PolicyOpening {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("code_hash"), &self.code_hash);
        canon::hex(w.key("policy_sha256"), &self.policy_sha256);
        canon::hex(w.key("selected_code_id"), &self.selected_code_id);
        self.selection.encode(w.key("selection"));
        canon::hex(w.key("verifier"), &self.verifier);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = PolicyOpening {
            code_hash: o.key("code_hash")?.hex()?,
            policy_sha256: o.key("policy_sha256")?.hex()?,
            selected_code_id: o.key("selected_code_id")?.hex()?,
            selection: Checkpoint::decode(o.key("selection")?)?,
            verifier: o.key("verifier")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// AppraisalView of Extensions X12: `policies` sorted by verifier full address and `admissions`
/// by (block_id, transaction_id, event_index), each unique; `decision_block` is the
/// authenticated chain-time block of the actual measured decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppraisalView {
    pub decision_block: [u8; 32],
    pub policies: Vec<PolicyOpening>,
    pub admissions: Vec<Checkpoint>,
}

impl Record for AppraisalView {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::array(w.key("admissions"), &self.admissions, |o, c| c.encode(o));
        canon::hex(w.key("decision_block"), &self.decision_block);
        canon::array(w.key("policies"), &self.policies, |o, p| p.encode(o));
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = AppraisalView {
            admissions: o.key("admissions")?.array(Checkpoint::decode)?,
            decision_block: o.key("decision_block")?.hex()?,
            policies: o.key("policies")?.array(PolicyOpening::decode)?,
        };
        o.end()?;
        let at = |c: &Checkpoint| (c.block_id, c.transaction_id, c.event_index);
        let sorted = v.admissions.windows(2).all(|p| at(&p[0]) < at(&p[1]))
            && v.policies.windows(2).all(|p| p[0].verifier < p[1].verifier);
        if !sorted {
            return Err(Error::Malformed);
        }
        Ok(v)
    }
}

/// RekeyAuthorization of Extensions X12, signed by the original committed W4 miner key over
/// H(record); `recheck` is present exactly on the module route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RekeyAuthorization {
    pub network: Hash,
    pub lease: A64,
    pub delivery_sha256: Hash,
    pub previous_binding_sha256: Hash,
    pub generation: u64,
    pub candidate_spki_sha256: Hash,
    pub boot_challenge: [u8; 32],
    pub session_challenge: [u8; 32],
    pub boot_sha256: Hash,
    pub session_sha256: Hash,
    pub boot_view: AppraisalView,
    pub session_view: AppraisalView,
    pub recheck: Option<Checkpoint>,
}

impl Record for RekeyAuthorization {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("boot_challenge"), &self.boot_challenge);
        canon::hex(w.key("boot_sha256"), &self.boot_sha256);
        self.boot_view.encode(w.key("boot_view"));
        canon::hex(w.key("candidate_spki_sha256"), &self.candidate_spki_sha256);
        canon::hex(w.key("delivery_sha256"), &self.delivery_sha256);
        canon::string(w.key("domain"), REKEY_AUTHORIZE_DOMAIN);
        canon::dec(w.key("generation"), self.generation);
        canon::hex(w.key("lease"), &self.lease);
        canon::hex(w.key("network"), &self.network);
        canon::hex(
            w.key("previous_binding_sha256"),
            &self.previous_binding_sha256,
        );
        if let Some(c) = &self.recheck {
            c.encode(w.key("recheck"));
        }
        canon::hex(w.key("session_challenge"), &self.session_challenge);
        canon::hex(w.key("session_sha256"), &self.session_sha256);
        self.session_view.encode(w.key("session_view"));
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let boot_challenge = o.key("boot_challenge")?.hex()?;
        let boot_sha256 = o.key("boot_sha256")?.hex()?;
        let boot_view = AppraisalView::decode(o.key("boot_view")?)?;
        let candidate_spki_sha256 = o.key("candidate_spki_sha256")?.hex()?;
        let delivery_sha256 = o.key("delivery_sha256")?.hex()?;
        o.key("domain")?.constant(REKEY_AUTHORIZE_DOMAIN)?;
        let generation = o.key("generation")?.u64()?;
        let lease = o.key("lease")?.hex()?;
        let network = o.key("network")?.hex()?;
        let previous_binding_sha256 = o.key("previous_binding_sha256")?.hex()?;
        let recheck = if o.has("recheck") {
            Some(Checkpoint::decode(o.key("recheck")?)?)
        } else {
            None
        };
        let v = RekeyAuthorization {
            boot_challenge,
            boot_sha256,
            boot_view,
            candidate_spki_sha256,
            delivery_sha256,
            generation,
            lease,
            network,
            previous_binding_sha256,
            recheck,
            session_challenge: o.key("session_challenge")?.hex()?,
            session_sha256: o.key("session_sha256")?.hex()?,
            session_view: AppraisalView::decode(o.key("session_view")?)?,
        };
        o.end()?;
        Ok(v)
    }
}

/// RekeyEvidence of Extensions X12; Rekey.evidence_sha256 = H(RekeyEvidence). The
/// authorization names a recheck exactly on the module route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RekeyEvidence {
    pub boot: AttestationOpening<Boot>,
    pub session: AttestationOpening<Session>,
    pub authorization: RekeyAuthorization,
    pub parent_signature: [u8; 64],
}

impl Record for RekeyEvidence {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        self.authorization.encode(w.key("authorization"));
        self.boot.encode(w.key("boot"));
        canon::hex(w.key("parent_signature"), &self.parent_signature);
        self.session.encode(w.key("session"));
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = RekeyEvidence {
            authorization: RekeyAuthorization::decode(o.key("authorization")?)?,
            boot: AttestationOpening::<Boot>::decode(o.key("boot")?)?,
            parent_signature: o.key("parent_signature")?.hex()?,
            session: AttestationOpening::<Session>::decode(o.key("session")?)?,
        };
        o.end()?;
        let module_route = matches!(v.boot.record.placement, Placement::Module { .. });
        if module_route != v.authorization.recheck.is_some() {
            return Err(Error::Malformed);
        }
        Ok(v)
    }
}

/// RekeyOpening of Extensions X12: the committed record, its accounting signature and the
/// complete evidence it commits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RekeyOpening {
    pub record: Rekey,
    pub signature: [u8; 64],
    pub evidence: RekeyEvidence,
}

impl Record for RekeyOpening {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        self.evidence.encode(w.key("evidence"));
        self.record.encode(w.key("record"));
        canon::hex(w.key("signature"), &self.signature);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = RekeyOpening {
            evidence: RekeyEvidence::decode(o.key("evidence")?)?,
            record: Rekey::decode(o.key("record")?)?,
            signature: o.key("signature")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// The `sandbox.rekey{delivery,record,signature,session}` body of Extensions X12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxRekey {
    pub delivery: Delivery,
    pub record: Rekey,
    pub signature: [u8; 64],
    pub session: Session,
}

impl Record for SandboxRekey {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        self.delivery.encode(w.key("delivery"));
        self.record.encode(w.key("record"));
        self.session.encode(w.key("session"));
        canon::hex(w.key("signature"), &self.signature);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = SandboxRekey {
            delivery: Delivery::decode(o.key("delivery")?)?,
            record: Rekey::decode(o.key("record")?)?,
            session: Session::decode(o.key("session")?)?,
            signature: o.key("signature")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// CoveredOrder of Extensions X7.1, signed with the original Session accounting key over
/// H(record). `value` is the exact native W1 count/currencies/amounts byte sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveredOrder {
    pub network: Hash,
    pub lease: A64,
    pub terms_sha256: Hash,
    pub delivery_sha256: Hash,
    pub buyer_wallet: A64,
    pub nonce: u64,
    pub book: A64,
    pub method: u64,
    pub value: Vec<u8>,
    pub fuel_fee_shells: u128,
    pub body_sha256: Hash,
    pub authorization_id: [u8; 32],
}

impl CoveredOrder {
    /// X7.1 Purchase: the exact canonical subset of this CoveredOrder.
    pub fn purchase(&self) -> Purchase {
        Purchase {
            buyer_wallet: self.buyer_wallet,
            nonce: self.nonce,
            book: self.book,
            method: self.method,
            value: self.value.clone(),
            fuel_fee_shells: self.fuel_fee_shells,
            body_sha256: self.body_sha256,
            authorization_id: self.authorization_id,
        }
    }
}

impl Record for CoveredOrder {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("authorization_id"), &self.authorization_id);
        canon::hex(w.key("body_sha256"), &self.body_sha256);
        canon::hex(w.key("book"), &self.book);
        canon::hex(w.key("buyer_wallet"), &self.buyer_wallet);
        canon::hex(w.key("delivery_sha256"), &self.delivery_sha256);
        canon::string(w.key("domain"), COVERED_ORDER_DOMAIN);
        canon::dec(w.key("fuel_fee_shells"), self.fuel_fee_shells);
        canon::hex(w.key("lease"), &self.lease);
        canon::dec(w.key("method"), self.method);
        canon::hex(w.key("network"), &self.network);
        canon::dec(w.key("nonce"), self.nonce);
        canon::hex(w.key("terms_sha256"), &self.terms_sha256);
        canon::hex(w.key("value"), &self.value);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let authorization_id = o.key("authorization_id")?.hex()?;
        let body_sha256 = o.key("body_sha256")?.hex()?;
        let book = o.key("book")?.hex()?;
        let buyer_wallet = o.key("buyer_wallet")?.hex()?;
        let delivery_sha256 = o.key("delivery_sha256")?.hex()?;
        o.key("domain")?.constant(COVERED_ORDER_DOMAIN)?;
        let v = CoveredOrder {
            authorization_id,
            body_sha256,
            book,
            buyer_wallet,
            delivery_sha256,
            fuel_fee_shells: o.key("fuel_fee_shells")?.u128()?,
            lease: o.key("lease")?.hex()?,
            method: o.key("method")?.u64()?,
            network: o.key("network")?.hex()?,
            nonce: o.key("nonce")?.u64()?,
            terms_sha256: o.key("terms_sha256")?.hex()?,
            value: o.key("value")?.hex_var()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// Purchase of Extensions X7.1, the exact canonical subset of CoveredOrder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Purchase {
    pub buyer_wallet: A64,
    pub nonce: u64,
    pub book: A64,
    pub method: u64,
    pub value: Vec<u8>,
    pub fuel_fee_shells: u128,
    pub body_sha256: Hash,
    pub authorization_id: [u8; 32],
}

impl Record for Purchase {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("authorization_id"), &self.authorization_id);
        canon::hex(w.key("body_sha256"), &self.body_sha256);
        canon::hex(w.key("book"), &self.book);
        canon::hex(w.key("buyer_wallet"), &self.buyer_wallet);
        canon::dec(w.key("fuel_fee_shells"), self.fuel_fee_shells);
        canon::dec(w.key("method"), self.method);
        canon::dec(w.key("nonce"), self.nonce);
        canon::hex(w.key("value"), &self.value);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = Purchase {
            authorization_id: o.key("authorization_id")?.hex()?,
            body_sha256: o.key("body_sha256")?.hex()?,
            book: o.key("book")?.hex()?,
            buyer_wallet: o.key("buyer_wallet")?.hex()?,
            fuel_fee_shells: o.key("fuel_fee_shells")?.u128()?,
            method: o.key("method")?.u64()?,
            nonce: o.key("nonce")?.u64()?,
            value: o.key("value")?.hex_var()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// The `sandbox.authorize_order{delivery,order,signature}` body of Extensions X7.1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizeOrder {
    pub delivery: Delivery,
    pub order: CoveredOrder,
    pub signature: [u8; 64],
}

impl Record for AuthorizeOrder {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        self.delivery.encode(w.key("delivery"));
        self.order.encode(w.key("order"));
        canon::hex(w.key("signature"), &self.signature);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = AuthorizeOrder {
            delivery: Delivery::decode(o.key("delivery")?)?,
            order: CoveredOrder::decode(o.key("order")?)?,
            signature: o.key("signature")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// The `market.sandbox_referral` body of Extensions X7.1, which the Order sends to the exact
/// Book; `lease_owner`, `lease_nonce` and `lease_init_hash` open the Order's K1 identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SandboxReferral {
    pub lease_owner: [u8; 32],
    pub lease_nonce: [u8; 32],
    pub lease_init_hash: Hash,
    pub market_context_sha256: Hash,
    pub buyer_wallet: A64,
    pub authorization_id: [u8; 32],
    pub purchase_sha256: Hash,
    pub beneficiary: A64,
    pub ends_at: u64,
}

impl Record for SandboxReferral {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("authorization_id"), &self.authorization_id);
        canon::hex(w.key("beneficiary"), &self.beneficiary);
        canon::hex(w.key("buyer_wallet"), &self.buyer_wallet);
        canon::dec(w.key("ends_at"), self.ends_at);
        canon::hex(w.key("lease_init_hash"), &self.lease_init_hash);
        canon::hex(w.key("lease_nonce"), &self.lease_nonce);
        canon::hex(w.key("lease_owner"), &self.lease_owner);
        canon::hex(w.key("market_context_sha256"), &self.market_context_sha256);
        canon::hex(w.key("purchase_sha256"), &self.purchase_sha256);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = SandboxReferral {
            authorization_id: o.key("authorization_id")?.hex()?,
            beneficiary: o.key("beneficiary")?.hex()?,
            buyer_wallet: o.key("buyer_wallet")?.hex()?,
            ends_at: o.key("ends_at")?.u64()?,
            lease_init_hash: o.key("lease_init_hash")?.hex()?,
            lease_nonce: o.key("lease_nonce")?.hex()?,
            lease_owner: ed(o.key("lease_owner")?)?,
            market_context_sha256: o.key("market_context_sha256")?.hex()?,
            purchase_sha256: o.key("purchase_sha256")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// Historical body used to test rejection of the retired
/// `market.referral_settled` selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReferralSettled {
    pub request: u64,
    pub received: bool,
}

impl Record for ReferralSettled {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::bool(w.key("received"), self.received);
        canon::dec(w.key("request"), self.request);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = ReferralSettled {
            received: o.key("received")?.bool()?,
            request: o.key("request")?.u64()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// Historical body used to test rejection of the retired
/// `market.referral_claim` selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReferralClaim {
    pub stream: A64,
    pub request: u64,
}

impl Record for ReferralClaim {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::dec(w.key("request"), self.request);
        canon::hex(w.key("stream"), &self.stream);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = ReferralClaim {
            request: o.key("request")?.u64()?,
            stream: o.key("stream")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// NetworkRelease of Interfaces §3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkRelease {
    pub network: Hash,
    pub market_package_vector: crate::sbc3::Vector,
    pub service_package: Hash,
    pub order_package: Hash,
    pub order_selected_code_id: Hash,
    pub order_code_hash: Hash,
    pub order_descriptor_hash: Hash,
}

impl NetworkRelease {
    /// The ServiceBinding this release fixes.
    pub fn service_binding(&self) -> ServiceBinding {
        ServiceBinding {
            service_package: self.service_package,
            order_package: self.order_package,
        }
    }
}

impl Record for NetworkRelease {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("market_package_vector"), &self.market_package_vector);
        canon::hex(w.key("network"), &self.network);
        canon::hex(w.key("order_code_hash"), &self.order_code_hash);
        canon::hex(w.key("order_descriptor_hash"), &self.order_descriptor_hash);
        canon::hex(w.key("order_package"), &self.order_package);
        canon::hex(
            w.key("order_selected_code_id"),
            &self.order_selected_code_id,
        );
        canon::hex(w.key("service_package"), &self.service_package);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = NetworkRelease {
            market_package_vector: market_packages(o.key("market_package_vector")?)?,
            network: o.key("network")?.hex()?,
            order_code_hash: o.key("order_code_hash")?.hex()?,
            order_descriptor_hash: o.key("order_descriptor_hash")?.hex()?,
            order_package: o.key("order_package")?.hex()?,
            order_selected_code_id: o.key("order_selected_code_id")?.hex()?,
            service_package: o.key("service_package")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// The daughter's launch: the SNP measured UKI or the TDX dstack form. The
/// measurement bytes stay opaque native V10 policy bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Launch {
    Uki {
        image_sha256: Hash,
        measurements: Vec<u8>,
        vlek_miner_release: Option<Hash>,
    },
    Dstack {
        compose_sha256: Hash,
        measurements: Vec<u8>,
    },
}

impl Record for Launch {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        match self {
            Launch::Uki {
                image_sha256,
                measurements,
                vlek_miner_release,
            } => {
                canon::hex(w.key("image_sha256"), image_sha256);
                canon::string(w.key("kind"), "uki");
                canon::hex(w.key("measurements"), measurements);
                if let Some(v) = vlek_miner_release {
                    canon::hex(w.key("vlek_miner_release"), v);
                }
            }
            Launch::Dstack {
                compose_sha256,
                measurements,
            } => {
                canon::hex(w.key("compose_sha256"), compose_sha256);
                canon::string(w.key("kind"), "dstack");
                canon::hex(w.key("measurements"), measurements);
            }
        }
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = if o.has("compose_sha256") {
            let compose_sha256 = o.key("compose_sha256")?.hex()?;
            o.key("kind")?.constant("dstack")?;
            Launch::Dstack {
                compose_sha256,
                measurements: o.key("measurements")?.hex_var()?,
            }
        } else {
            let image_sha256 = o.key("image_sha256")?.hex()?;
            o.key("kind")?.constant("uki")?;
            let measurements = o.key("measurements")?.hex_var()?;
            let vlek_miner_release = if o.has("vlek_miner_release") {
                Some(o.key("vlek_miner_release")?.hex()?)
            } else {
                None
            };
            Launch::Uki {
                image_sha256,
                measurements,
                vlek_miner_release,
            }
        };
        o.end()?;
        Ok(v)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub snapshot_hash: [u8; 32],
    pub build_inputs_sha256: Hash,
}

impl Record for Source {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("build_inputs_sha256"), &self.build_inputs_sha256);
        canon::hex(w.key("snapshot_hash"), &self.snapshot_hash);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = Source {
            build_inputs_sha256: o.key("build_inputs_sha256")?.hex()?,
            snapshot_hash: o.key("snapshot_hash")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileEntry {
    pub profile: Profile,
    pub artifacts: Artifacts,
}

impl Record for ProfileEntry {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        self.artifacts.encode(w.key("artifacts"));
        self.profile.encode(w.key("profile"));
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = ProfileEntry {
            artifacts: Artifacts::decode(o.key("artifacts")?)?,
            profile: Profile::decode(o.key("profile")?)?,
        };
        o.end()?;
        Ok(v)
    }
}

pub const PLATFORM_SNP: &str = "snp";
pub const PLATFORM_TDX: &str = "tdx";
pub const LAUNCH_UKI: &str = "uki";
pub const LAUNCH_DSTACK: &str = "dstack";

/// The placement route of a hosting profile (Extensions X3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// `direct_vlek` with its CSP id and the designated SNP miner release.
    DirectVlek {
        csp_id: Vec<u8>,
        vlek_miner_release: [u8; 32],
    },
    Module,
}

/// HostingProfile of Extensions X3. `provider_id` is an R1 name (ASCII, at most 16 bytes);
/// `artifact_release_ids` is nonempty, unique and byte-sorted; direct VLEK is `snp`/`uki` only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostingProfile {
    pub provider_id: String,
    pub route: Route,
    pub platform: String,
    pub launch: String,
    pub adapter_release_id: [u8; 32],
    pub artifact_release_ids: Vec<[u8; 32]>,
    pub api_manifest_sha256: Hash,
}

impl Record for HostingProfile {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("adapter_release_id"), &self.adapter_release_id);
        canon::hex(w.key("api_manifest_sha256"), &self.api_manifest_sha256);
        canon::array(
            w.key("artifact_release_ids"),
            &self.artifact_release_ids,
            |o, id| canon::hex(o, id),
        );
        if let Route::DirectVlek { csp_id, .. } = &self.route {
            canon::hex(w.key("csp_id"), csp_id);
        }
        canon::string(w.key("launch"), &self.launch);
        canon::string(w.key("platform"), &self.platform);
        canon::string(w.key("provider_id"), &self.provider_id);
        match &self.route {
            Route::DirectVlek {
                vlek_miner_release, ..
            } => {
                canon::string(w.key("route"), "direct_vlek");
                canon::hex(w.key("vlek_miner_release"), vlek_miner_release);
            }
            Route::Module => canon::string(w.key("route"), "module"),
        }
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let adapter_release_id = o.key("adapter_release_id")?.hex()?;
        let api_manifest_sha256 = o.key("api_manifest_sha256")?.hex()?;
        let artifact_release_ids: Vec<[u8; 32]> =
            o.key("artifact_release_ids")?.array(|r| r.hex())?;
        let csp_id = if o.has("csp_id") {
            Some(o.key("csp_id")?.hex_var()?)
        } else {
            None
        };
        let launch = o.key("launch")?.string()?;
        let platform = o.key("platform")?.string()?;
        let provider_id = o.key("provider_id")?.string()?;
        let route = match (o.key("route")?.string()?.as_str(), csp_id) {
            ("direct_vlek", Some(csp_id)) => Route::DirectVlek {
                csp_id,
                vlek_miner_release: o.key("vlek_miner_release")?.hex()?,
            },
            ("module", None) => Route::Module,
            _ => return Err(Error::Malformed),
        };
        o.end()?;
        let pair_ok = matches!(
            (platform.as_str(), launch.as_str()),
            (PLATFORM_SNP, LAUNCH_UKI) | (PLATFORM_TDX, LAUNCH_DSTACK)
        );
        let direct_ok = matches!(route, Route::Module) || platform == PLATFORM_SNP;
        if !pair_ok
            || !direct_ok
            || !provider_id.is_ascii()
            || provider_id.len() > 16
            || artifact_release_ids.is_empty()
            || artifact_release_ids.windows(2).any(|p| p[0] >= p[1])
        {
            return Err(Error::Malformed);
        }
        Ok(HostingProfile {
            provider_id,
            route,
            platform,
            launch,
            adapter_release_id,
            artifact_release_ids,
            api_manifest_sha256,
        })
    }
}

/// DaughterManifest of Interfaces §3. `platform` is `snp` with a UKI launch
/// or `tdx` with a dstack launch; `profiles` is nonempty, unique and sorted by
/// canonical Profile bytes; `hosting_profiles` (X3) is nonempty, unique and sorted by
/// H(HostingProfile), each naming this release, and a direct VLEK profile names the
/// release's designated SNP miner release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaughterManifest {
    pub network_release_sha256: Hash,
    pub release_id: [u8; 32],
    pub launch: Launch,
    pub service_binding: ServiceBinding,
    pub source: Source,
    pub build_evidence_sha256: Hash,
    pub profiles: Vec<ProfileEntry>,
    pub hosting_profiles: Vec<HostingProfile>,
}

impl DaughterManifest {
    pub fn platform(&self) -> &'static str {
        match self.launch {
            Launch::Uki { .. } => PLATFORM_SNP,
            Launch::Dstack { .. } => PLATFORM_TDX,
        }
    }

    /// The entry of exactly `profile`.
    pub fn entry(&self, profile: &Profile) -> Option<&ProfileEntry> {
        self.profiles.iter().find(|e| e.profile == *profile)
    }

    /// The hosting profile with H(HostingProfile) = `sha256`.
    pub fn hosting_profile(&self, sha256: &Hash) -> Option<&HostingProfile> {
        self.hosting_profiles.iter().find(|p| p.sha256() == *sha256)
    }
}

impl Record for DaughterManifest {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::hex(w.key("build_evidence_sha256"), &self.build_evidence_sha256);
        canon::array(w.key("hosting_profiles"), &self.hosting_profiles, |o, p| {
            p.encode(o)
        });
        self.launch.encode(w.key("launch"));
        canon::hex(
            w.key("network_release_sha256"),
            &self.network_release_sha256,
        );
        canon::string(w.key("platform"), self.platform());
        canon::array(w.key("profiles"), &self.profiles, |o, e| e.encode(o));
        canon::hex(w.key("release_id"), &self.release_id);
        self.service_binding.encode(w.key("service_binding"));
        self.source.encode(w.key("source"));
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let build_evidence_sha256 = o.key("build_evidence_sha256")?.hex()?;
        let hosting_profiles = o.key("hosting_profiles")?.array(HostingProfile::decode)?;
        let launch = Launch::decode(o.key("launch")?)?;
        let network_release_sha256 = o.key("network_release_sha256")?.hex()?;
        let platform = o.key("platform")?.string()?;
        let v = DaughterManifest {
            build_evidence_sha256,
            hosting_profiles,
            launch,
            network_release_sha256,
            profiles: o.key("profiles")?.array(ProfileEntry::decode)?,
            release_id: o.key("release_id")?.hex()?,
            service_binding: ServiceBinding::decode(o.key("service_binding")?)?,
            source: Source::decode(o.key("source")?)?,
        };
        o.end()?;
        if platform != v.platform() || v.profiles.is_empty() {
            return Err(Error::Malformed);
        }
        let keys: Vec<Vec<u8>> = v
            .profiles
            .iter()
            .map(|e| e.profile.to_canonical())
            .collect();
        if keys.windows(2).any(|p| p[0] >= p[1]) {
            return Err(Error::Malformed);
        }
        let designated = match &v.launch {
            Launch::Uki {
                vlek_miner_release, ..
            } => *vlek_miner_release,
            Launch::Dstack { .. } => None,
        };
        let digests: Vec<Hash> = v.hosting_profiles.iter().map(|p| p.sha256()).collect();
        let row_ok = |p: &HostingProfile| {
            // X14: every admitted profile is supported by its release's own platform and launch.
            p.platform == v.platform()
                && p.artifact_release_ids.contains(&v.release_id)
                && match &p.route {
                    Route::DirectVlek {
                        vlek_miner_release, ..
                    } => designated == Some(*vlek_miner_release),
                    Route::Module => true,
                }
        };
        if digests.is_empty()
            || digests.windows(2).any(|p| p[0] >= p[1])
            || !v.hosting_profiles.iter().all(row_ok)
        {
            return Err(Error::Malformed);
        }
        Ok(v)
    }
}

/// Security Protocol S4: the order decision a typed Sandbox signing operation acts on.
/// `registration` is the exact W4 registration serialization of the seller's proved current
/// `tee.registration`; `authority_until` is the minimum known applicable exclusive authority
/// cutoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub block_id: [u8; 32],
    pub order_init_hash: Hash,
    pub terms_sha256: Hash,
    pub checkpoint_time: u64,
    pub authority_until: u64,
    pub registration: [u8; crate::sbc3::REGISTRATION_LEN],
}

impl Record for Decision {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        canon::dec(w.key("authority_until"), self.authority_until);
        canon::hex(w.key("block_id"), &self.block_id);
        canon::dec(w.key("checkpoint_time"), self.checkpoint_time);
        canon::hex(w.key("order_init_hash"), &self.order_init_hash);
        canon::hex(w.key("registration"), &self.registration);
        canon::hex(w.key("terms_sha256"), &self.terms_sha256);
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = Decision {
            authority_until: o.key("authority_until")?.u64()?,
            block_id: o.key("block_id")?.hex()?,
            checkpoint_time: o.key("checkpoint_time")?.u64()?,
            order_init_hash: o.key("order_init_hash")?.hex()?,
            registration: o.key("registration")?.hex()?,
            terms_sha256: o.key("terms_sha256")?.hex()?,
        };
        o.end()?;
        Ok(v)
    }
}

/// Security Protocol S4: the LEASE_DELIVERED data of the typed signer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseDelivered {
    pub decision: Decision,
    pub order_init: OrderInitV2,
    pub lease_nonce: [u8; 32],
    pub delivery: Delivery,
    pub evidence: DeliveryEvidence,
}

impl Record for LeaseDelivered {
    fn encode(&self, o: &mut Vec<u8>) {
        let mut w = obj(o);
        self.decision.encode(w.key("decision"));
        self.delivery.encode(w.key("delivery"));
        self.evidence.encode(w.key("evidence"));
        canon::hex(w.key("lease_nonce"), &self.lease_nonce);
        self.order_init.encode(w.key("order_init"));
        w.end();
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut o = r.obj()?;
        let v = LeaseDelivered {
            decision: Decision::decode(o.key("decision")?)?,
            delivery: Delivery::decode(o.key("delivery")?)?,
            evidence: DeliveryEvidence::decode(o.key("evidence")?)?,
            lease_nonce: o.key("lease_nonce")?.hex()?,
            order_init: OrderInitV2::decode(o.key("order_init")?)?,
        };
        o.end()?;
        Ok(v)
    }
}
