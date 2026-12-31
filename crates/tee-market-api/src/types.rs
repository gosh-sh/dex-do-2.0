use alloc::vec::Vec;

use crate::codec::{Decode, DecodeError, Encode, Fixed, Reader};
use crate::{Rates, StreamTerms, DEPLOY_CERT_LEN, DEPLOY_CERT_PREIMAGE_LEN, OWNER_BINDING_DOMAIN};

pub type Hash = [u8; 32];
pub type PublicKey = [u8; 32];
pub type Signature = [u8; 64];

/// The exact canonical provider API model name, visible ASCII, 1..=128 bytes.
/// Fixed state uses zero padding (not part of the name or address preimage).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModelName([u8; 128]);

impl ModelName {
    pub const MAX_LEN: usize = 128;

    pub const fn new(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > Self::MAX_LEN {
            return None;
        }
        let mut data = [0; Self::MAX_LEN];
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] < b'!' || bytes[i] > b'~' {
                return None;
            }
            data[i] = bytes[i];
            i += 1;
        }
        Some(Self(data))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..self.0.iter().position(|&b| b == 0).unwrap_or(Self::MAX_LEN)]
    }

    pub fn as_str(&self) -> &str {
        // Constructed only from visible ASCII; callers of Fixed::read must validate before use.
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

impl Fixed for ModelName {
    const LEN: usize = Self::MAX_LEN;
    fn read(b: &[u8]) -> Self {
        Self(<[u8; 128] as Fixed>::read(b))
    }
}
impl Encode for ModelName {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
    }
}
impl Decode for ModelName {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let name = Self::read(r.bytes(Self::LEN)?);
        if Self::new(name.as_bytes()) != Some(name) {
            return Err(DecodeError::Invalid);
        }
        Ok(name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 64]);

impl Address {
    pub fn new(dapp_id: [u8; 32], account_id: [u8; 32]) -> Self {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&dapp_id);
        out[32..].copy_from_slice(&account_id);
        Address(out)
    }

    pub fn dapp_id(&self) -> [u8; 32] {
        self.0[..32].try_into().unwrap_or([0; 32])
    }

    pub fn account_id(&self) -> [u8; 32] {
        self.0[32..].try_into().unwrap_or([0; 32])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Amount {
    pub currency_id: u32,
    pub amount: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamCode {
    pub selected_code_id: Hash,
    pub package_id: Hash,
    pub wasm_hash: Hash,
    pub descriptor_hash: Hash,
    pub deploy_method: u64,
}

/// K1 market package ids in their wire order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packages {
    pub book: Hash,
    pub boosts: Hash,
    pub code_store: Hash,
    pub order: Hash,
    pub mining_root: Hash,
    pub parameters: Hash,
    pub nitro: Hash,
    pub snp: Hash,
    pub tdx: Hash,
    pub wallet: Hash,
    pub mamaboard_catalog: Hash,
}

/// `ids`: the init data of the code store, verifiers, parameters,
/// mining root, mamaboard catalog, order contracts, books and wallets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ids {
    pub packages: Packages,
}

/// What a contract of the market knows to compute every K1 address: `gosh`,
/// the GOSH multisig's account id and the GOSH DApp's id (its `owner_id`, or
/// its DApp id), and `ids`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shared {
    pub gosh: Hash,
    pub ids: Ids,
    /// Existing MiningRoot account id in the same GOSH DApp; zero derives it normally.
    pub root_account: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarketValues {
    pub offer_lifetime_s: u32,
    pub invoice_s: u32,
    pub book_keep: u64,
    pub top_up: u64,
    pub commission_bp: u32,
    pub referral_bp: u32,
}

/// A deployment module's registration (W3), which its wallet writes over the
/// first `MODULE_REGISTRATION_LEN` bytes of every `tee.deploy_answer` it
/// sends (W4, V10): `operator ‖ release_id ‖ u64le nitro_epoch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleRegistration {
    pub operator: Hash,
    pub release_id: Hash,
    pub nitro_epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    pub miner_pubkey: PublicKey,
    pub tls_spki_sha256: Hash,
    pub platform: u8,
    pub release_id: Hash,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOffer {
    pub seller_wallet: Address,
    /// G10: the provider id, SHA-256 of the exact endpoint in `provider`.
    pub provider_id: Hash,
    pub wallet_pubkey: PublicKey,
    pub registration: Registration,
    pub provider: Vec<u8>,
    pub rates_sha256: Hash,
    pub signed_at: u64,
    pub offer_sig: Signature,
    pub expires_at: u64,
    pub funds: u128,
    pub eligible: bool,
    pub stored_at: u64,
    pub slot_backing: u128,
    pub remaining_slots: u32,
    pub replay_horizon: u64,
    /// Sandbox X6, X11.4: the protected offer digests.
    pub protected: Option<Protected>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BookInit {
    pub shared: Shared,
    pub model_hash: Hash,
    pub model_name: ModelName,
    pub flags: u64,
}

/// Sandbox X6, X11.1: the protected offer fields of a sell, order and S1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protected {
    pub tee_profile_sha256: Hash,
    pub offer_evidence_sha256: Hash,
}

/// Sandbox X6.1, X11.1: a protected sell's fields and its original evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedSell {
    pub protected: Protected,
    pub evidence: Vec<u8>,
}

/// Sandbox X7, X11.1: a covered order's one-use authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoveredOrder {
    pub authorization_id: Hash,
    pub expected_w1_nonce: u64,
}

/// Sandbox X7, X11.1: the covered fields of S1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoveredTerms {
    pub lease: Address,
    pub beneficiary: Address,
    pub authorization_id: Hash,
    pub referral_bp: u32,
    pub lease_ends_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithdrawArgs {
    pub provider: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FundArgs {
    pub payer: Address,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoverArgs {
    pub enc: PublicKey,
    pub ciphertext: Vec<u8>,
    pub miner_sig: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookState {
    pub init: BookInit,
    pub offers: Vec<StoredOffer>,
    pub order_counter: u64,
    pub fund_next: u8,
    pub market: Option<MarketValues>,
    pub boosts: BookBoosts,
    pub deploying: u32,
    /// Stream deploys that failed, kept until `market.reclaim` pays them back.
    pub failed: FailedDeploys,
    pub retained: Vec<crate::book::RetainedBookRecord>,
}

/// A stream deploy that failed: the SHELL its callback returned to the book.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailedDeploy {
    pub stream: Address,
    pub amount: u128,
}

/// Failed deploys in a complete snapshot. The standalone codec is entries
/// followed by their count; the indexed book layout stores their count in its
/// fixed header and appends the same 80-byte entries at the state's end.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FailedDeploys(pub Vec<FailedDeploy>);

impl Encode for FailedDeploys {
    fn encode(&self, out: &mut Vec<u8>) {
        for f in &self.0 {
            f.encode(out);
        }
        (self.0.len() as u32).encode(out);
    }
}

impl Decode for FailedDeploys {
    /// Reads the rest of the input: entries, then their count.
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let rest = r.remaining();
        let size = <FailedDeploy as Fixed>::LEN;
        if rest < 4 || !(rest - 4).is_multiple_of(size) {
            return Err(DecodeError::Invalid);
        }
        let n = (rest - 4) / size;
        let mut all = Vec::with_capacity(n);
        for _ in 0..n {
            all.push(r.get()?);
        }
        if r.get::<u32>()? as usize != n {
            return Err(DecodeError::Invalid);
        }
        Ok(FailedDeploys(all))
    }
}

/// Paid work is grouped only by the canonical numerical pricing keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyTotal {
    pub key: crate::RateKey,
    pub count: u64,
    /// Actual allocated payment, in base SHELL multiplied by 1,000,000.
    pub paid: u128,
}

pub const MAX_PRICE_KEYS: usize = 441;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HourTotals {
    pub keys: Vec<KeyTotal>,
    pub n: u64,
    pub k: u128,
    /// Sum of the effective request lengths of positively paid, eligible rows.
    pub effective_length: u128,
    pub class: SellerClass,
}

impl HourTotals {
    // n, k, effective length, fixed seller class, u16 key count, and 27 bytes per key.
    pub const FIXED_LEN: usize = 107;
    pub const KEY_LEN: usize = 27;

    pub fn encoded_len(&self) -> usize {
        Self::FIXED_LEN + Self::KEY_LEN * self.keys.len()
    }
}

/// Sandbox X7.2 `seller_class`: the distinct seller wallets of benchmark
/// entries, as empty, the sole wallet or multiple.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SellerClass {
    #[default]
    Empty,
    Sole(Address),
    Multiple,
}

impl SellerClass {
    /// The union of two classes' wallet identities.
    pub fn union(self, other: Self) -> Self {
        match (self, other) {
            (a, Self::Empty) => a,
            (Self::Empty, b) => b,
            (Self::Sole(a), Self::Sole(b)) if a == b => Self::Sole(a),
            _ => Self::Multiple,
        }
    }

    /// Whether the class holds a wallet unequal to `wallet`.
    pub fn has_other_than(&self, wallet: &Address) -> bool {
        match self {
            Self::Empty => false,
            Self::Sole(a) => a != wallet,
            Self::Multiple => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HourBucket {
    pub hour: u64,
    pub totals: HourTotals,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BookBoosts {
    pub first_paid: Option<u64>,
    pub hour: u64,
    pub current: HourTotals,
    /// Nonempty closed buckets only, at most the preceding 24 hours.
    pub buckets: Vec<HourBucket>,
    pub snapshot: HourTotals,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamState {
    pub terms: StreamTerms,
    /// Fresh Stream: last accepted seller protocol message, with Init time as
    /// fallback while awaiting its first handover.
    pub last_activity: u64,
    /// Existing wire slot, now the close request time (zero means no request).
    /// Never a closing deadline in the fresh Stream package.
    pub ends_at: u64,
    pub done: bool,
    /// The first handover is done (it returned the handover fee, S5).
    pub handover_sent: bool,
    pub funded: u128,
    pub paid: u128,
    pub epoch: EpochTotals,
    /// Lower edge of the replay bitmap, advanced by the highest settled
    /// request rather than by consecutive certificates. Older numbers stay
    /// closed even if they never produced a certificate.
    pub low: u64,
    pub window: [u8; WINDOW_BYTES],
    /// S5: remaining original allocation caps after closing without handover.
    /// They apply only to actual late B5 reserve returned by the Book.
    pub remaining_allocations: Option<RemainingAllocations>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemainingAllocations {
    pub buyer: u128,
    pub seller: u128,
}

/// Totals of the current small mining epoch, reported to the seller's Boosts once per epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpochTotals {
    pub epoch: u32,
    pub input: u64,
    pub cached: u64,
    pub output: u64,
    pub amount: u128,
    pub commission: u128,
    pub paid_n: u32,
    pub refused_n: u32,
}

pub const WINDOW: u64 = 1024;
pub const WINDOW_BYTES: usize = (WINDOW / 8) as usize;

impl StreamState {
    /// Whether the number is represented in the current bitmap. A valid
    /// certificate above this range advances the window when it is closed.
    pub fn in_window(&self, n: u64) -> bool {
        n >= self.low && n - self.low < WINDOW
    }

    pub fn is_closed(&self, n: u64) -> bool {
        if n < self.low {
            return true;
        }
        self.in_window(n) && {
            let i = (n - self.low) as usize;
            self.window[i / 8] & (1 << (i % 8)) != 0
        }
    }

    /// Record only after the caller has authenticated and checked the certificate.
    pub fn close(&mut self, n: u64) {
        if self.is_closed(n) {
            return;
        }
        if !self.in_window(n) {
            let low = n - (WINDOW - 1);
            self.shift((low - self.low).min(WINDOW) as usize);
            self.low = low;
        }
        let i = (n - self.low) as usize;
        self.window[i / 8] |= 1 << (i % 8);
    }

    fn shift(&mut self, k: usize) {
        let (bytes, bits) = (k / 8, k % 8);
        let mut next = [0u8; WINDOW_BYTES];
        for (i, slot) in next.iter_mut().enumerate() {
            let lo = self.window.get(i + bytes).copied().unwrap_or(0);
            let hi = self.window.get(i + bytes + 1).copied().unwrap_or(0);
            *slot = if bits == 0 {
                lo
            } else {
                (lo >> bits) | (hi << (8 - bits))
            };
        }
        self.window = next;
    }

    /// Settled numbers still retained in the bitmap. Numbers below `low`
    /// are also closed to replay, but may never have had a certificate.
    pub fn closed_numbers(&self) -> Vec<u64> {
        (0..WINDOW)
            .filter_map(|i| self.low.checked_add(i))
            .filter(|n| self.is_closed(*n))
            .collect()
    }
}

/// `wallet.paid`: a stream's work of one small mining
/// epoch; the receiver proves the stream by the DApp of
/// `book(model_name, 0)` (N2: only flags 0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaidArgs {
    pub model_hash: Hash,
    pub model_name: ModelName,
    pub flags: u64,
    pub totals: EpochTotals,
    /// G10 provider id of the stream's seller: SHA-256 of its exact endpoint.
    pub provider_id: Hash,
}

/// `boosts.paid`: a stream's work of one small mining epoch, forwarded by the
/// seller's wallet after it proved the stream and paid the Boosts' rent.
/// The Boosts accepts it only from its own wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoostsPaidArgs {
    pub stream: Address,
    pub model_hash: [u8; 32],
    pub wallet_key: PublicKey,
    pub totals: EpochTotals,
    pub provider_id: Hash,
}

/// `market.ended`: the book proves the stream by its DApp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndedArgs {
    pub handover: bool,
    pub seller_wallet: Address,
}

/// `wallet.deal_opened`: the wallet proves the stream by the DApp of
/// `book(model_name, 0)` (N2: only flags 0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DealOpenedArgs {
    pub role: u8,
    pub model_hash: Hash,
    pub model_name: ModelName,
    pub flags: u64,
    pub money: u128,
    pub rates: Rates,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DealEndedArgs {
    pub role: u8,
    pub model_hash: Hash,
    pub model_name: ModelName,
    pub flags: u64,
    pub refunded: u128,
    pub paid_total: u128,
    /// False for a terminal deployment that never opened a deal.
    pub opened: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfferNotice {
    pub model_hash: Hash,
    pub model_name: ModelName,
    pub flags: u64,
    pub earned_from: u64,
    pub earned_to: u64,
    /// Provider id (SHA-256 of the endpoint) of the renewed offer that
    /// earned the interval; sent only with an interval.
    pub endpoint: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendArgs {
    pub to: Address,
    pub method: u64,
    pub value: Vec<Amount>,
    pub fuel: u128,
    pub body: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerBinding {
    pub network: Hash,
    pub owner_contract: Address,
    pub owner_pubkey: PublicKey,
    pub miner_pubkey: PublicKey,
    pub nonce: Hash,
    pub owner_sig: Signature,
    pub miner_sig: Signature,
}

impl OwnerBinding {
    pub fn preimage(&self) -> [u8; 220] {
        let mut p = [0u8; 220];
        p[..26].copy_from_slice(OWNER_BINDING_DOMAIN);
        p[27] = 1;
        p[28..60].copy_from_slice(&self.network);
        p[60..124].copy_from_slice(&self.owner_contract.0);
        p[124..156].copy_from_slice(&self.owner_pubkey);
        p[156..188].copy_from_slice(&self.miner_pubkey);
        p[188..220].copy_from_slice(&self.nonce);
        p
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TeeResult {
    pub platform: u8,
    pub hw_identity: Hash,
    pub release_id: Hash,
    pub miner_pubkey: PublicKey,
    pub collateral_expires_at: u64,
    pub wallet_ed25519: Option<PublicKey>,
    pub tls_spki_sha256: Option<Hash>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaidDeployment {
    pub operator: Hash,
    pub order: u64,
    pub provider: [u8; 16],
    pub machine_id_sha256: Hash,
    pub deployed_at: u64,
    pub hw_identity: Hash,
    pub nitro_epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingDeployment {
    pub nonce: u64,
    pub destination: Address,
    pub order: Option<u64>,
    pub early: Option<PaidDeployment>,
    pub conflict: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletState {
    pub shared: Shared,
    pub key: PublicKey,
    pub nonce: u64,
    pub registration: Option<Registration>,
    /// W6: the machine of the latest `deploy.order.success`, its
    /// `hw_identity` hash and `nitro_epoch`.
    pub machine: Option<(Hash, u64)>,
    /// W3: the machine a `none` registration last matched, with its
    /// `nitro_epoch`; a `vlek` registration sets none.
    pub proven_hw: Option<(Hash, u64)>,
    /// W3: a deployment module's registration, in its own wallet.
    pub module: Option<ModuleRegistration>,
    /// The Boosts' storage rent is paid through this time, at the rate of
    /// the portions below.
    pub boosts_at: u64,
    /// Portions forwarded to the Boosts in the reward epoch `boosts_epoch`
    /// and in the two before it, which the Boosts may still hold.
    pub boosts_portions: [u32; 3],
    /// The reward epoch (block height) of the last signal forwarded to the Boosts.
    pub boosts_epoch: u64,
    /// The seller's standing eligible offers, as the books reported them.
    /// The wallet keeps the authoritative counts and sends them whole
    /// (`boosts.counts`), so a later signal repairs one the Boosts missed.
    pub boosts_offers: u32,
    /// The seller's open deals, as their streams reported them.
    pub boosts_deals: u32,
    /// The counts changed since the Boosts last ran them: the wallet could
    /// not pay its Boosts' rent up to then, so it did not send them yet.
    pub boosts_counts_due: bool,
    /// Series IV purchase receipts whose storage rent the wallet funds.
    /// Zero has the original state encoding without a trailing byte.
    pub boosts_purchase_receipts: u8,
    pub pending_deployment: Option<PendingDeployment>,
    pub paid_deployment: Option<PaidDeployment>,
    /// Constructor choice, retained for the Boosts storage funding rate.
    pub migrate_boosts: bool,
}

/// `boosts.counts`: the absolute counters of the seller's eligible offers and
/// open deals, which the wallet keeps and its Boosts takes as they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoostsCounts {
    pub offers: u32,
    pub deals: u32,
    pub earned_from: u64,
    pub earned_to: u64,
    /// With an interval: the renewed offer's provider id and the wallet's key,
    /// for the root to clip the interval (B §5).
    pub endpoint: Hash,
    pub wallet_key: PublicKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub release_id: Hash,
    pub measurements: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MinerRelease {
    pub platform: u8,
    pub release: Release,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddArgs {
    pub snapshot_hash: Hash,
    pub module: Release,
    pub miner_releases: Vec<MinerRelease>,
    pub csp_ids: Vec<u8>,
    /// X27: the SHA-256 digests of the exact measured adapter artifacts that
    /// this serving module release carries.
    pub adapter_digests: Vec<Hash>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeStoreState {
    pub init: Shared,
    /// K4: once selected code is locked, upgrades are refused forever.
    pub code_locked: bool,
    pub releases: Vec<AddArgs>,
    /// The next admission to send: a release index and an item of it, 0 for
    /// its module and `i` for miner release `i - 1`. `(releases.len(), 0)`
    /// when every admission has been sent.
    pub next_release: u32,
    pub next_item: u32,
    /// K3: each retired miner release with its `retire_at`, in the order of
    /// the first `retire`; a later `retire` of one replaces its time.
    pub retired: Vec<(Hash, u64)>,
}

/// `code_store.retire` (#38, K3): a miner release leaves the admitted
/// releases of its verifier contract and of the GOSH multisig's order
/// contract at `retire_at`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetireArgs {
    pub release_id: Hash,
    pub retire_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitArgs {
    pub release_id: Hash,
    pub measurements: Vec<u8>,
    pub csp_ids: Vec<u8>,
    pub module: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub caller: Address,
    pub nonce: Hash,
    pub issued_at: u64,
    pub code: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheEntry {
    pub key: Hash,
    pub expires_at: u64,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Module {
    pub pubkey: PublicKey,
    pub release_id: Hash,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierState {
    pub shared: Shared,
    pub platform: u8,
    pub admitted: Vec<AdmitArgs>,
    pub challenges: Vec<Challenge>,
    pub counter: u64,
    pub cache: Vec<CacheEntry>,
    pub modules: Vec<Module>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrepareArgs {
    pub collateral: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyArgs {
    pub submission: Vec<u8>,
    pub binding: OwnerBinding,
    pub deploy_cert: Option<DeployCert>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StubEvidence {
    pub nonce: Hash,
    pub tee: TeeResult,
    pub hw: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeployCert(pub [u8; DEPLOY_CERT_LEN]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeployCertFields {
    pub module_pubkey: PublicKey,
    pub module_release_id: Hash,
    pub provider: [u8; 16],
    pub machine_id_sha256: Hash,
    pub hw_identity: Hash,
    pub deployed_at: u64,
}

impl DeployCert {
    pub fn preimage(&self) -> &[u8] {
        &self.0[..DEPLOY_CERT_PREIMAGE_LEN]
    }

    pub fn signature(&self) -> Signature {
        self.0[DEPLOY_CERT_PREIMAGE_LEN..]
            .try_into()
            .unwrap_or([0; 64])
    }

    pub fn fields(&self) -> Option<DeployCertFields> {
        let p = self.preimage();
        if &p[..4] != b"TDC1" {
            return None;
        }
        Some(DeployCertFields {
            module_pubkey: p[4..36].try_into().ok()?,
            module_release_id: p[36..68].try_into().ok()?,
            provider: p[68..84].try_into().ok()?,
            machine_id_sha256: p[84..116].try_into().ok()?,
            hw_identity: p[116..148].try_into().ok()?,
            deployed_at: u64::from_be_bytes(p[148..156].try_into().ok()?),
        })
    }
}

impl DeployCertFields {
    pub fn preimage(&self) -> [u8; DEPLOY_CERT_PREIMAGE_LEN] {
        let mut p = [0u8; DEPLOY_CERT_PREIMAGE_LEN];
        p[..4].copy_from_slice(b"TDC1");
        p[4..36].copy_from_slice(&self.module_pubkey);
        p[36..68].copy_from_slice(&self.module_release_id);
        p[68..84].copy_from_slice(&self.provider);
        p[84..116].copy_from_slice(&self.machine_id_sha256);
        p[116..148].copy_from_slice(&self.hw_identity);
        p[148..156].copy_from_slice(&self.deployed_at.to_be_bytes());
        p
    }
}

macro_rules! fixed {
    ($name:ident { $($field:ident: $t:ty),* }) => {
        impl Encode for $name {
            fn encode(&self, out: &mut Vec<u8>) {
                $(self.$field.encode(out);)*
            }
        }

        impl Fixed for $name {
            const LEN: usize = 0 $(+ <$t as Fixed>::LEN)*;
            #[allow(unused_assignments)]
            fn read(b: &[u8]) -> Self {
                let mut at = 0;
                $name { $($field: {
                    let v = <$t as Fixed>::read(&b[at..]);
                    at += <$t as Fixed>::LEN;
                    v
                }),* }
            }
        }

        impl Decode for $name {
            fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
                Ok(<$name as Fixed>::read(r.bytes(<$name as Fixed>::LEN)?))
            }
        }
    };
}

/// A record with its mandatory provider digest.
macro_rules! record_hash_tail {
    ($name:ident { $($field:ident),* ; $tail:ident }) => {
        impl Encode for $name {
            fn encode(&self, out: &mut Vec<u8>) {
                $(self.$field.encode(out);)*
                self.$tail.encode(out);
            }
        }

        impl Decode for $name {
            fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
                $(let $field = r.get()?;)*
                let $tail = r.get()?;
                Ok($name { $($field,)* $tail })
            }
        }
    };
}

macro_rules! record {
    ($name:ident { $($field:ident),* }) => {
        impl Encode for $name {
            fn encode(&self, out: &mut Vec<u8>) {
                $(self.$field.encode(out);)*
            }
        }

        impl Decode for $name {
            fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
                Ok($name { $($field: r.get()?),* })
            }
        }
    };
}

fixed!(EpochTotals {
    epoch: u32,
    input: u64,
    cached: u64,
    output: u64,
    amount: u128,
    commission: u128,
    paid_n: u32,
    refused_n: u32
});
fixed!(Amount {
    currency_id: u32,
    amount: u128
});
fixed!(StreamCode {
    selected_code_id: Hash,
    package_id: Hash,
    wasm_hash: Hash,
    descriptor_hash: Hash,
    deploy_method: u64
});
fixed!(Packages {
    book: Hash,
    boosts: Hash,
    code_store: Hash,
    order: Hash,
    mining_root: Hash,
    parameters: Hash,
    nitro: Hash,
    snp: Hash,
    tdx: Hash,
    wallet: Hash,
    mamaboard_catalog: Hash
});
fixed!(Ids { packages: Packages });
fixed!(Shared {
    gosh: Hash,
    ids: Ids,
    root_account: Hash
});
fixed!(MarketValues {
    offer_lifetime_s: u32,
    invoice_s: u32,
    book_keep: u64,
    top_up: u64,
    commission_bp: u32,
    referral_bp: u32
});
fixed!(ModuleRegistration {
    operator: Hash,
    release_id: Hash,
    nitro_epoch: u64
});
impl Encode for Registration {
    fn encode(&self, out: &mut Vec<u8>) {
        self.miner_pubkey.encode(out);
        self.tls_spki_sha256.encode(out);
        self.platform.encode(out);
        self.release_id.encode(out);
        self.issued_at.encode(out);
        self.expires_at.encode(out);
    }
}
impl Fixed for Registration {
    const LEN: usize = 32 + 32 + 1 + 32 + 8 + 8;
    fn read(b: &[u8]) -> Self {
        Self {
            miner_pubkey: Fixed::read(b),
            tls_spki_sha256: Fixed::read(&b[32..]),
            platform: b[64],
            release_id: Fixed::read(&b[65..]),
            issued_at: Fixed::read(&b[97..]),
            expires_at: Fixed::read(&b[105..]),
        }
    }
}
impl Decode for Registration {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let value = <Self as Fixed>::read(r.bytes(Self::LEN)?);
        if crate::platform::name(value.platform).is_none() {
            return Err(DecodeError::Invalid);
        }
        Ok(value)
    }
}
/// Technical section 4: the canonical inference endpoint, `https://` + a
/// lower-case public DNS host + an optional non-default port + an optional
/// fixed base path without a trailing slash, 1..255 ASCII bytes in total. Any
/// other spelling is refused, never normalized.
pub fn canonical_endpoint(url: &[u8]) -> bool {
    if url.is_empty() || url.len() > 255 {
        return false;
    }
    let Some(rest) = url.strip_prefix(b"https://") else {
        return false;
    };
    let split = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(split);
    let host = match authority.iter().position(|&b| b == b':') {
        Some(colon) => {
            let port = &authority[colon + 1..];
            if port.is_empty()
                || port.len() > 5
                || port[0] == b'0'
                || !port.iter().all(u8::is_ascii_digit)
            {
                return false;
            }
            let port = port.iter().fold(0u32, |n, &d| n * 10 + u32::from(d - b'0'));
            if port > 65_535 || port == 443 {
                return false;
            }
            &authority[..colon]
        }
        None => authority,
    };
    dns_host(host) && base_path(path)
}

/// A lower-case DNS name of at least two labels, each 1..63 bytes of
/// `[a-z0-9-]` that start and end alphanumeric, at most 253 bytes, whose last
/// label is not numeric, so no IP literal, wildcard or trailing dot passes.
fn dns_host(host: &[u8]) -> bool {
    let mut labels = 0;
    let mut numeric = false;
    for label in host.split(|&b| b == b'.') {
        let (Some(first), Some(last)) = (label.first(), label.last()) else {
            return false;
        };
        if label.len() > 63
            || !first.is_ascii_alphanumeric()
            || !last.is_ascii_alphanumeric()
            || !label
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return false;
        }
        labels += 1;
        numeric = label.iter().all(u8::is_ascii_digit);
    }
    host.len() <= 253 && labels >= 2 && !numeric
}

/// Empty, or `/segment` repeated without a trailing slash; a segment is
/// nonempty unreserved ASCII `[A-Za-z0-9._~-]` and never `.` or `..`.
fn base_path(path: &[u8]) -> bool {
    let Some(rest) = path.strip_prefix(b"/") else {
        return path.is_empty();
    };
    rest.split(|&b| b == b'/').all(|segment| {
        !segment.is_empty()
            && segment != b"."
            && segment != b".."
            && segment
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(b))
    })
}

/// G12: `sell`, `reclaim` and S1 carry the exact canonical endpoint.
fn read_provider_digest(r: &mut Reader<'_>) -> Result<Vec<u8>, DecodeError> {
    if r.get::<u32>()? != 32 {
        return Err(DecodeError::Invalid);
    }
    Ok(r.bytes(32)?.to_vec())
}

/// Sandbox X11.1: after the ordinary fields, the end of the payload or
/// `version = 1` and a nonzero `mask` within `allowed`.
fn read_mask(r: &mut Reader<'_>, allowed: u8) -> Result<u8, DecodeError> {
    if r.is_empty() {
        return Ok(0);
    }
    let (version, mask) = (r.get::<u8>()?, r.get::<u8>()?);
    if version != 1 || mask == 0 || mask & !allowed != 0 {
        return Err(DecodeError::Invalid);
    }
    Ok(mask)
}

fn write_mask(out: &mut Vec<u8>, mask: u8) {
    if mask != 0 {
        out.push(1);
        out.push(mask);
    }
}

fixed!(Protected {
    tee_profile_sha256: Hash,
    offer_evidence_sha256: Hash
});
fixed!(CoveredOrder {
    authorization_id: Hash,
    expected_w1_nonce: u64
});
fixed!(CoveredTerms {
    lease: Address,
    beneficiary: Address,
    authorization_id: Hash,
    referral_bp: u32,
    lease_ends_at: u64
});

record!(StoredOffer {
    seller_wallet,
    provider_id,
    wallet_pubkey,
    registration,
    provider,
    rates_sha256,
    signed_at,
    offer_sig,
    expires_at,
    funds,
    eligible,
    stored_at,
    slot_backing,
    remaining_slots,
    replay_horizon,
    protected
});
impl Encode for BookInit {
    fn encode(&self, out: &mut Vec<u8>) {
        self.shared.encode(out);
        self.model_hash.encode(out);
        self.model_name.encode(out);
        self.flags.encode(out);
    }
}

impl Fixed for BookInit {
    const LEN: usize = Shared::LEN + Hash::LEN + ModelName::LEN + u64::LEN;
    fn read(b: &[u8]) -> Self {
        // Fixed::read is an unchecked fixed-width read; public decoding validates
        // the embedded model identity below.
        let hash_at = Shared::LEN;
        let name_at = hash_at + Hash::LEN;
        let flags_at = name_at + ModelName::LEN;
        Self {
            shared: Shared::read(b),
            model_hash: Hash::read(&b[hash_at..]),
            model_name: ModelName::read(&b[name_at..]),
            flags: u64::read(&b[flags_at..]),
        }
    }
}

impl Decode for BookInit {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let shared = r.get()?;
        let model_hash = r.get()?;
        let model_name: ModelName = r.get()?;
        let flags = r.get()?;
        #[cfg(target_arch = "wasm32")]
        let expected = avm_contract_sdk::crypto::sha256(model_name.as_bytes());
        #[cfg(not(target_arch = "wasm32"))]
        let expected: Hash = {
            use sha2::Digest;
            sha2::Sha256::digest(model_name.as_bytes()).into()
        };
        if model_hash != expected {
            return Err(DecodeError::Invalid);
        }
        Ok(Self {
            shared,
            model_hash,
            model_name,
            flags,
        })
    }
}

impl Encode for WithdrawArgs {
    fn encode(&self, out: &mut Vec<u8>) {
        self.provider.encode(out);
    }
}

impl Decode for WithdrawArgs {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            provider: read_provider_digest(r)?,
        })
    }
}

fixed!(FundArgs { payer: Address });

impl Encode for BookState {
    fn encode(&self, out: &mut Vec<u8>) {
        crate::book::encode_snapshot(self, out);
    }
}

impl Decode for BookState {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        crate::book::decode_snapshot(r.bytes(r.remaining())?)
    }
}
fixed!(FailedDeploy {
    stream: Address,
    amount: u128
});
impl Encode for HourTotals {
    fn encode(&self, out: &mut Vec<u8>) {
        self.n.encode(out);
        self.k.encode(out);
        self.effective_length.encode(out);
        self.class.encode(out);
        (self.keys.len() as u16).encode(out);
        for entry in &self.keys {
            entry.key.kind.encode(out);
            entry.key.size.encode(out);
            entry.key.variant.encode(out);
            entry.count.encode(out);
            entry.paid.encode(out);
        }
    }
}

impl Decode for HourTotals {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let n = r.get()?;
        let k = r.get()?;
        let effective_length = r.get()?;
        let class = r.get()?;
        let len = usize::from(r.get::<u16>()?);
        if len > MAX_PRICE_KEYS || r.remaining() < len * Self::KEY_LEN {
            return Err(DecodeError::Invalid);
        }
        let mut keys: Vec<KeyTotal> = Vec::with_capacity(len);
        for _ in 0..len {
            let key = crate::RateKey {
                kind: r.get()?,
                size: r.get()?,
                variant: r.get()?,
            };
            let count = r.get()?;
            let paid = r.get()?;
            if !key.valid() || keys.last().is_some_and(|last| last.key >= key) {
                return Err(DecodeError::Invalid);
            }
            keys.push(KeyTotal { key, count, paid });
        }
        if keys
            .iter()
            .try_fold(0u128, |sum, entry| sum.checked_add(entry.paid))
            != Some(k)
        {
            return Err(DecodeError::Invalid);
        }
        Ok(Self {
            keys,
            n,
            k,
            effective_length,
            class,
        })
    }
}
impl Encode for SellerClass {
    fn encode(&self, out: &mut Vec<u8>) {
        let (tag, wallet) = match self {
            Self::Empty => (0u8, Address([0; 64])),
            Self::Sole(a) => (1, *a),
            Self::Multiple => (2, Address([0; 64])),
        };
        tag.encode(out);
        wallet.encode(out);
    }
}

impl Fixed for SellerClass {
    const LEN: usize = 1 + Address::LEN;
    fn read(b: &[u8]) -> Self {
        match b[0] {
            0 => Self::Empty,
            1 => Self::Sole(Address::read(&b[1..])),
            _ => Self::Multiple,
        }
    }
}

impl Decode for SellerClass {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self::read(r.bytes(Self::LEN)?))
    }
}
record!(HourBucket { hour, totals });
impl Encode for BookBoosts {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_lazy(out);
        self.snapshot.encode(out);
    }
}
impl Decode for BookBoosts {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let mut value = Self::decode_lazy(r)?;
        value.snapshot = r.get()?;
        Ok(value)
    }
}
impl BookBoosts {
    pub fn encode_lazy(&self, out: &mut Vec<u8>) {
        self.first_paid.encode(out);
        self.hour.encode(out);
        self.current.encode(out);
        self.buckets.encode(out);
    }
    fn decode_lazy(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let first_paid = r.get()?;
        let hour = r.get()?;
        let current = r.get()?;
        let len = r.get::<u32>()? as usize;
        if len > 24 {
            return Err(DecodeError::Invalid);
        }
        let mut buckets: Vec<HourBucket> = Vec::with_capacity(len);
        for _ in 0..len {
            let bucket: HourBucket = r.get()?;
            if buckets.last().is_some_and(|old| old.hour >= bucket.hour)
                || bucket.hour >= hour
                || hour - bucket.hour > 24
            {
                return Err(DecodeError::Invalid);
            }
            buckets.push(bucket);
        }
        Ok(Self {
            first_paid,
            hour,
            current,
            buckets,
            snapshot: HourTotals::default(),
        })
    }
    /// Offline/inspection decoder for BK11. Materialize the exact logical
    /// preceding-hour snapshot only here, never in the guest hot path.
    pub fn from_lazy_bytes(raw: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(raw);
        let mut value = Self::decode_lazy(&mut r)?;
        if !r.is_empty() {
            return Err(DecodeError::Invalid);
        }
        let mut totals = HourTotals::default();
        let mut keys = alloc::collections::BTreeMap::<crate::RateKey, (u64, u128)>::new();
        for b in &value.buckets {
            let t = &b.totals;
            totals.n = totals.n.checked_add(t.n).ok_or(DecodeError::Invalid)?;
            totals.k = totals.k.checked_add(t.k).ok_or(DecodeError::Invalid)?;
            totals.effective_length = totals
                .effective_length
                .checked_add(t.effective_length)
                .ok_or(DecodeError::Invalid)?;
            totals.class = totals.class.union(t.class);
            for k in &t.keys {
                let a = keys.entry(k.key).or_default();
                a.0 = a.0.checked_add(k.count).ok_or(DecodeError::Invalid)?;
                a.1 = a.1.checked_add(k.paid).ok_or(DecodeError::Invalid)?;
            }
        }
        totals.keys = keys
            .into_iter()
            .map(|(key, (count, paid))| KeyTotal { key, count, paid })
            .collect();
        value.snapshot = totals;
        Ok(value)
    }
}
impl BookBoosts {
    pub fn encoded_len(&self) -> usize {
        1 + 8 * usize::from(self.first_paid.is_some())
            + 8
            + self.current.encoded_len()
            + 4
            + self
                .buckets
                .iter()
                .map(|b| 8 + b.totals.encoded_len())
                .sum::<usize>()
            + self.snapshot.encoded_len()
    }
}
impl Encode for OfferNotice {
    fn encode(&self, out: &mut Vec<u8>) {
        self.model_hash.encode(out);
        self.model_name.encode(out);
        self.flags.encode(out);
        if self.earned_from != 0 || self.earned_to != 0 {
            self.earned_from.encode(out);
            self.earned_to.encode(out);
            self.endpoint.encode(out);
        }
    }
}

impl Decode for OfferNotice {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let model_hash = r.get()?;
        let model_name = r.get()?;
        let flags = r.get()?;
        let (earned_from, earned_to, endpoint) = match r.remaining() {
            0 => (0, 0, [0; 32]),
            48 => (r.get()?, r.get()?, r.get()?),
            _ => return Err(DecodeError::Trailing),
        };
        Ok(Self {
            model_hash,
            model_name,
            flags,
            earned_from,
            earned_to,
            endpoint,
        })
    }
}

/// The allocation bounds are a state-only extension after the S1 fields.
/// Bit 2 remains invalid, since it carried the retired Book selection.
const STREAM_STATE_ALLOCATION_MASK: u8 = 8;

/// State keeps the X11.1 extension after the fixed request window.
impl Encode for StreamState {
    fn encode(&self, out: &mut Vec<u8>) {
        self.terms.encode_base(out, true);
        self.last_activity.encode(out);
        self.ends_at.encode(out);
        self.done.encode(out);
        self.handover_sent.encode(out);
        self.funded.encode(out);
        self.paid.encode(out);
        self.epoch.encode(out);
        self.low.encode(out);
        self.window.encode(out);
        let mask = self.terms.extension_mask()
            | (u8::from(self.remaining_allocations.is_some()) * STREAM_STATE_ALLOCATION_MASK);
        write_mask(out, mask);
        self.terms.encode_extension_fields(out);
        if let Some(bounds) = self.remaining_allocations {
            bounds.encode(out);
        }
    }
}

impl Decode for StreamState {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let mut terms = StreamTerms::decode_base(r, true)?;
        let last_activity = r.get()?;
        let ends_at = r.get()?;
        let done: bool = r.get()?;
        let handover_sent: bool = r.get()?;
        let funded = r.get()?;
        let paid = r.get()?;
        let epoch = r.get()?;
        let low = r.get()?;
        let window = r.get()?;
        let mask = read_mask(r, 3 | STREAM_STATE_ALLOCATION_MASK)?;
        terms.decode_extension_fields(r, mask)?;
        let remaining_allocations = if mask & STREAM_STATE_ALLOCATION_MASK != 0 {
            let bounds: RemainingAllocations = r.get()?;
            if !done
                || handover_sent
                || bounds.buyer > terms.deal_money
                || bounds.seller > terms.handover_backing
            {
                return Err(DecodeError::Invalid);
            }
            Some(bounds)
        } else {
            None
        };
        Ok(Self {
            terms,
            last_activity,
            ends_at,
            done,
            handover_sent,
            funded,
            paid,
            epoch,
            low,
            window,
            remaining_allocations,
        })
    }
}
record_hash_tail!(PaidArgs {
    model_hash,
    model_name,
    flags,
    totals;
    provider_id
});
record!(RemainingAllocations { buyer, seller });
record_hash_tail!(BoostsPaidArgs {
    stream,
    model_hash,
    wallet_key,
    totals;
    provider_id
});
record!(EndedArgs {
    handover,
    seller_wallet
});
record!(DealOpenedArgs {
    role,
    model_hash,
    model_name,
    flags,
    money,
    rates
});
record!(DealEndedArgs {
    role,
    model_hash,
    model_name,
    flags,
    refunded,
    paid_total,
    opened
});
record!(SendArgs {
    to,
    method,
    value,
    fuel,
    body
});
fixed!(OwnerBinding {
    network: Hash,
    owner_contract: Address,
    owner_pubkey: PublicKey,
    miner_pubkey: PublicKey,
    nonce: Hash,
    owner_sig: Signature,
    miner_sig: Signature
});
impl Encode for TeeResult {
    fn encode(&self, out: &mut Vec<u8>) {
        self.platform.encode(out);
        self.hw_identity.encode(out);
        self.release_id.encode(out);
        self.miner_pubkey.encode(out);
        self.collateral_expires_at.encode(out);
        self.wallet_ed25519.encode(out);
        self.tls_spki_sha256.encode(out);
    }
}

impl Decode for TeeResult {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let b = r.bytes(105)?;
        Ok(TeeResult {
            platform: b[0],
            hw_identity: Fixed::read(&b[1..]),
            release_id: Fixed::read(&b[33..]),
            miner_pubkey: Fixed::read(&b[65..]),
            collateral_expires_at: Fixed::read(&b[97..]),
            wallet_ed25519: r.get()?,
            tls_spki_sha256: r.get()?,
        })
    }
}
fixed!(PaidDeployment {
    operator: Hash,
    order: u64,
    provider: [u8; 16],
    machine_id_sha256: Hash,
    deployed_at: u64,
    hw_identity: Hash,
    nitro_epoch: u64
});

impl Encode for PendingDeployment {
    fn encode(&self, out: &mut Vec<u8>) {
        self.nonce.encode(out);
        self.destination.encode(out);
        self.order.encode(out);
        self.early.encode(out);
        self.conflict.encode(out);
    }
}

impl Decode for PendingDeployment {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            nonce: r.get()?,
            destination: r.get()?,
            order: r.get()?,
            early: r.get()?,
            conflict: r.get()?,
        })
    }
}

impl Encode for WalletState {
    fn encode(&self, out: &mut Vec<u8>) {
        self.shared.encode(out);
        self.key.encode(out);
        self.nonce.encode(out);
        self.registration.encode(out);
        self.machine.encode(out);
        self.proven_hw.encode(out);
        self.module.encode(out);
        self.boosts_at.encode(out);
        self.boosts_portions.encode(out);
        self.boosts_epoch.encode(out);
        self.boosts_offers.encode(out);
        self.boosts_deals.encode(out);
        self.boosts_counts_due.encode(out);
        let deployment = self.pending_deployment.is_some() || self.paid_deployment.is_some();
        if self.boosts_purchase_receipts != 0 || deployment || self.migrate_boosts {
            self.boosts_purchase_receipts.encode(out);
        }
        if deployment || self.migrate_boosts {
            self.pending_deployment.encode(out);
            self.paid_deployment.encode(out);
        }
        if self.migrate_boosts {
            true.encode(out);
        }
    }
}
impl Decode for WalletState {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let mut state = Self {
            shared: r.get()?,
            key: r.get()?,
            nonce: r.get()?,
            registration: r.get()?,
            machine: r.get()?,
            proven_hw: r.get()?,
            module: r.get()?,
            boosts_at: r.get()?,
            boosts_portions: r.get()?,
            boosts_epoch: r.get()?,
            boosts_offers: r.get()?,
            boosts_deals: r.get()?,
            boosts_counts_due: r.get()?,
            boosts_purchase_receipts: 0,
            pending_deployment: None,
            paid_deployment: None,
            migrate_boosts: false,
        };
        if !r.is_empty() {
            state.boosts_purchase_receipts = r.get()?;
            if !r.is_empty() {
                state.pending_deployment = r.get()?;
                state.paid_deployment = r.get()?;
                if !r.is_empty() {
                    state.migrate_boosts = r.get()?;
                    if !state.migrate_boosts {
                        return Err(DecodeError::Trailing);
                    }
                } else if state.pending_deployment.is_none() && state.paid_deployment.is_none() {
                    return Err(DecodeError::Trailing);
                }
            } else if state.boosts_purchase_receipts == 0 {
                return Err(DecodeError::Trailing);
            }
            if state.boosts_purchase_receipts > 24 {
                return Err(DecodeError::Invalid);
            }
        }
        Ok(state)
    }
}
impl Encode for BoostsCounts {
    fn encode(&self, out: &mut Vec<u8>) {
        self.offers.encode(out);
        self.deals.encode(out);
        self.earned_from.encode(out);
        self.earned_to.encode(out);
        self.endpoint.encode(out);
        self.wallet_key.encode(out);
    }
}

impl Decode for BoostsCounts {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let (offers, deals, earned_from, earned_to) = (r.get()?, r.get()?, r.get()?, r.get()?);
        let (endpoint, wallet_key) = (r.get()?, r.get()?);
        Ok(Self {
            offers,
            deals,
            earned_from,
            earned_to,
            endpoint,
            wallet_key,
        })
    }
}
record!(Release {
    release_id,
    measurements
});
record!(MinerRelease { platform, release });
record!(AddArgs {
    snapshot_hash,
    module,
    miner_releases,
    csp_ids,
    adapter_digests
});
record!(CodeStoreState {
    init,
    code_locked,
    releases,
    next_release,
    next_item,
    retired
});
fixed!(RetireArgs {
    release_id: Hash,
    retire_at: u64
});
record!(AdmitArgs {
    release_id,
    measurements,
    csp_ids,
    module
});
record!(Challenge {
    caller,
    nonce,
    issued_at,
    code
});
record!(CacheEntry {
    key,
    expires_at,
    data
});
fixed!(Module {
    pubkey: PublicKey,
    release_id: Hash,
    expires_at: u64
});
record!(VerifierState {
    shared,
    platform,
    admitted,
    challenges,
    counter,
    cache,
    modules
});
record!(PrepareArgs { collateral });
record!(VerifyArgs {
    submission,
    binding,
    deploy_cert
});
record!(StubEvidence { nonce, tee, hw });
impl Encode for Address {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl Fixed for Address {
    const LEN: usize = core::mem::size_of::<Address>();
    fn read(b: &[u8]) -> Self {
        Address(Fixed::read(b))
    }
}

impl Decode for Address {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Address(r.array()?))
    }
}

impl Encode for DeployCert {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl Fixed for DeployCert {
    const LEN: usize = core::mem::size_of::<DeployCert>();
    fn read(b: &[u8]) -> Self {
        DeployCert(Fixed::read(b))
    }
}

impl Decode for DeployCert {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(DeployCert(r.array()?))
    }
}
