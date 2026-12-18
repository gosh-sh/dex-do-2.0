use alloc::vec::Vec;

use crate::codec::{Decode, DecodeError, Encode, Fixed, Reader};
use crate::{
    CERT_LEN, CERT_PREIMAGE_LEN, DEPLOY_CERT_LEN, DEPLOY_CERT_PREIMAGE_LEN, OWNER_BINDING_DOMAIN,
};

pub type Hash = [u8; 32];
pub type PublicKey = [u8; 32];
pub type Signature = [u8; 64];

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
pub struct Prices {
    pub input: u64,
    pub cached: u64,
    pub output: u64,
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
    pub root_account: Hash,
    pub gosh: Hash,
    pub ids: Ids,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarketValues {
    pub offer_lifetime_s: u32,
    pub closing_s: u32,
    pub stream_idle_s: u32,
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
pub struct Offer {
    pub prices: Prices,
    pub provider: Vec<u8>,
    pub context_length: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOffer {
    pub seller_wallet: Address,
    /// G10: the provider id, SHA-256 of the exact endpoint in `offer`.
    pub provider_id: Hash,
    pub wallet_pubkey: PublicKey,
    pub registration: Registration,
    pub offer: Offer,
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
pub struct Certificate(pub [u8; CERT_LEN]);

impl Certificate {
    pub fn preimage(&self) -> &[u8] {
        &self.0[..CERT_PREIMAGE_LEN]
    }

    pub fn signature(&self) -> Signature {
        self.0[CERT_PREIMAGE_LEN..].try_into().unwrap_or([0; 64])
    }

    pub fn fields(&self) -> Option<Tmu3> {
        Tmu3::parse(self.preimage())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tmu3 {
    pub miner_pubkey: PublicKey,
    pub context: Hash,
    pub model_hash: Hash,
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub cached_tokens: u32,
    pub first_token_ms: u32,
    pub generation_ms: u32,
    pub status: u8,
    pub code: u16,
}

impl Tmu3 {
    pub fn parse(p: &[u8]) -> Option<Tmu3> {
        if p.len() != CERT_PREIMAGE_LEN || &p[..4] != b"TMU3" {
            return None;
        }
        let be = |at: usize| u32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]]);
        Some(Tmu3 {
            miner_pubkey: p[4..36].try_into().ok()?,
            context: p[36..68].try_into().ok()?,
            model_hash: p[68..100].try_into().ok()?,
            input_tokens: be(100),
            output_tokens: be(104),
            cached_tokens: be(108),
            first_token_ms: be(112),
            generation_ms: be(116),
            status: p[120],
            code: u16::from_be_bytes([p[121], p[122]]),
        })
    }

    pub fn preimage(&self) -> [u8; CERT_PREIMAGE_LEN] {
        let mut p = [0u8; CERT_PREIMAGE_LEN];
        p[..4].copy_from_slice(b"TMU3");
        p[4..36].copy_from_slice(&self.miner_pubkey);
        p[36..68].copy_from_slice(&self.context);
        p[68..100].copy_from_slice(&self.model_hash);
        p[100..104].copy_from_slice(&self.input_tokens.to_be_bytes());
        p[104..108].copy_from_slice(&self.output_tokens.to_be_bytes());
        p[108..112].copy_from_slice(&self.cached_tokens.to_be_bytes());
        p[112..116].copy_from_slice(&self.first_token_ms.to_be_bytes());
        p[116..120].copy_from_slice(&self.generation_ms.to_be_bytes());
        p[120] = self.status;
        p[121..123].copy_from_slice(&self.code.to_be_bytes());
        p
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosedEntry {
    pub status: u8,
    pub code: u16,
    pub input: u64,
    pub cached: u64,
    pub output: u64,
    pub first_token_ms: u32,
    pub generation_ms: u32,
    pub amount: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BookInit {
    pub shared: Shared,
    pub model_hash: Hash,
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
pub struct SellArgs {
    pub wallet_pubkey: PublicKey,
    pub registration: Registration,
    pub offer: Offer,
    pub signed_at: u64,
    pub boost_previous_signed_at: u64,
    pub boost_through: u64,
    pub add_slots: u32,
    pub slot_backing: u128,
    pub expires_at: u64,
    pub offer_sig: Signature,
    pub protected: Option<ProtectedSell>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithdrawArgs {
    pub provider: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderArgs {
    pub seller_wallet: Address,
    pub provider: Vec<u8>,
    pub buyer_pubkey: PublicKey,
    pub buyer_box_pubkey: PublicKey,
    pub prices: Prices,
    pub context_length: u32,
    pub protected: Option<Protected>,
    pub covered: Option<CoveredOrder>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FundArgs {
    pub payer: Address,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReclaimArgs {
    pub counter: u64,
    pub terms: StreamTerms,
}

/// `market.closed`: the result of request `n`. The book proves the stream
/// by its DApp (K1); the body carries only what the book uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedArgs {
    pub n: u64,
    pub entry: ClosedEntry,
    pub seller_wallet: Address,
    pub prices: Prices,
    /// SHA-256 of the seller endpoint in the Stream's terms (B §5).
    pub provider_id: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvoiceArgs {
    pub registration: Registration,
    pub n: u64,
    pub cert: Certificate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefusalArgs {
    pub n: u64,
    pub cert: Certificate,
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

/// Fully paid usage; cached input is disjoint from uncached input. `k` is
/// the raw token-volume × per-million-rate numerator, without division.
/// `class` is the Sandbox X7.2 seller classification of the same entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HourTotals {
    pub u: u128,
    pub c: u128,
    pub o: u128,
    pub k: u128,
    pub class: SellerClass,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
/// The seller of S1, by its wallet's address:
/// the book proved it at `sell`.
pub struct Seller {
    pub wallet: Address,
    pub miner_pubkey: PublicKey,
    pub tls_spki_sha256: Hash,
    pub prices: Prices,
    pub context_length: u32,
    pub provider: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
/// The terms of S1, 360 bytes plus the provider id and its one-byte length.
/// The stream's init data omits `book` (it is
/// `{dapp_id, dapp_id}` of the stream's own address) and the seller's wallet
/// address in place of its key.
pub struct StreamTerms {
    pub model_hash: Hash,
    pub buyer_wallet: Address,
    pub buyer_pubkey: PublicKey,
    pub buyer_box_pubkey: PublicKey,
    pub seller: Seller,
    pub closing_s: u32,
    pub stream_idle_s: u32,
    pub commission_bp: u32,
    pub deal_money: u128,
    pub handover_backing: u128,
    pub protected: Option<Protected>,
    pub covered: Option<CoveredTerms>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamState {
    pub terms: StreamTerms,
    pub last_activity: u64,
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
/// `book(model_hash, 0)` (N2: only flags 0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaidArgs {
    pub model_hash: Hash,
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
/// `book(model_hash, 0)` (N2: only flags 0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DealOpenedArgs {
    pub role: u8,
    pub model_hash: Hash,
    pub money: u128,
    pub prices: Prices,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DealEndedArgs {
    pub role: u8,
    pub model_hash: Hash,
    pub refunded: u128,
    pub paid_total: u128,
    /// False for a terminal deployment that never opened a deal.
    pub opened: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfferNotice {
    pub model_hash: Hash,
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

/// A record whose last field, a hash added for B §5, is absent in the body of
/// a sender built before it: then it decodes as zero (no provider).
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
                let $tail = if r.remaining() == 0 { [0; 32] } else { r.get()? };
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
fixed!(Prices {
    input: u64,
    cached: u64,
    output: u64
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
    closing_s: u32,
    stream_idle_s: u32,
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
fixed!(Registration {
    miner_pubkey: PublicKey,
    tls_spki_sha256: Hash,
    platform: u8,
    release_id: Hash,
    issued_at: u64,
    expires_at: u64
});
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
fn read_provider(r: &mut Reader<'_>, len: usize) -> Result<Vec<u8>, DecodeError> {
    let provider = r.bytes(len)?;
    if !canonical_endpoint(provider) {
        return Err(DecodeError::Invalid);
    }
    Ok(provider.to_vec())
}

fn read_call_provider(r: &mut Reader<'_>) -> Result<Vec<u8>, DecodeError> {
    let len = r.get::<u32>()? as usize;
    read_provider(r, len)
}

/// G12: `withdraw` and `order` carry exactly the 32 raw bytes of the
/// endpoint digest, with the length prefix exactly 32.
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

impl Encode for Offer {
    fn encode(&self, out: &mut Vec<u8>) {
        self.prices.encode(out);
        self.provider.encode(out);
        self.context_length.encode(out);
    }
}

impl Decode for Offer {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            prices: r.get()?,
            provider: read_call_provider(r)?,
            context_length: r.get()?,
        })
    }
}
record!(StoredOffer {
    seller_wallet,
    provider_id,
    wallet_pubkey,
    registration,
    offer,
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
fixed!(ClosedEntry {
    status: u8,
    code: u16,
    input: u64,
    cached: u64,
    output: u64,
    first_token_ms: u32,
    generation_ms: u32,
    amount: u128
});
fixed!(BookInit {
    shared: Shared,
    model_hash: Hash,
    flags: u64
});
impl Encode for SellArgs {
    fn encode(&self, out: &mut Vec<u8>) {
        self.wallet_pubkey.encode(out);
        self.registration.encode(out);
        self.offer.encode(out);
        self.add_slots.encode(out);
        self.slot_backing.encode(out);
        self.expires_at.encode(out);
        self.boost_previous_signed_at.encode(out);
        self.boost_through.encode(out);
        self.signed_at.encode(out);
        self.offer_sig.encode(out);
        if let Some(p) = &self.protected {
            write_mask(out, 1);
            p.protected.encode(out);
            (p.evidence.len() as u32).encode(out);
            out.extend_from_slice(&p.evidence);
        }
    }
}

impl Decode for SellArgs {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let wallet_pubkey = r.get()?;
        let registration = r.get()?;
        let offer = r.get()?;
        let add_slots = r.get()?;
        let slot_backing = r.get()?;
        let expires_at = r.get()?;
        let boost_previous_signed_at = r.get()?;
        let boost_through = r.get()?;
        let signed_at = r.get()?;
        let offer_sig = r.get()?;
        let protected = if read_mask(r, 1)? == 1 {
            let protected = r.get()?;
            let len = r.get::<u32>()? as usize;
            Some(ProtectedSell {
                protected,
                evidence: r.bytes(len)?.to_vec(),
            })
        } else {
            None
        };
        Ok(Self {
            wallet_pubkey,
            registration,
            offer,
            signed_at,
            boost_previous_signed_at,
            boost_through,
            add_slots,
            slot_backing,
            expires_at,
            offer_sig,
            protected,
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

impl Encode for OrderArgs {
    fn encode(&self, out: &mut Vec<u8>) {
        self.seller_wallet.encode(out);
        self.provider.encode(out);
        self.buyer_pubkey.encode(out);
        self.buyer_box_pubkey.encode(out);
        self.prices.encode(out);
        self.context_length.encode(out);
        write_mask(
            out,
            u8::from(self.protected.is_some()) | u8::from(self.covered.is_some()) << 1,
        );
        if let Some(p) = &self.protected {
            p.encode(out);
        }
        if let Some(c) = &self.covered {
            c.encode(out);
        }
    }
}

impl Decode for OrderArgs {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let seller_wallet = r.get()?;
        let provider = read_provider_digest(r)?;
        let buyer_pubkey = r.get()?;
        let buyer_box_pubkey = r.get()?;
        let prices = r.get()?;
        let context_length = r.get()?;
        let mask = read_mask(r, 3)?;
        Ok(Self {
            seller_wallet,
            provider,
            buyer_pubkey,
            buyer_box_pubkey,
            prices,
            context_length,
            protected: if mask & 1 != 0 { Some(r.get()?) } else { None },
            covered: if mask & 2 != 0 { Some(r.get()?) } else { None },
        })
    }
}

fixed!(FundArgs { payer: Address });
impl Encode for ReclaimArgs {
    fn encode(&self, out: &mut Vec<u8>) {
        self.counter.encode(out);
        self.terms.encode_with_provider_len(out, false);
        self.terms.encode_extension(out);
    }
}

impl Decode for ReclaimArgs {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            counter: r.get()?,
            terms: {
                let mut terms = StreamTerms::decode_with_provider_len(r, false)?;
                terms.decode_extension(r)?;
                terms
            },
        })
    }
}
record_hash_tail!(ClosedArgs {
    n,
    entry,
    seller_wallet,
    prices;
    provider_id
});
fixed!(InvoiceArgs {
    registration: Registration,
    n: u64,
    cert: Certificate
});
fixed!(RefusalArgs {
    n: u64,
    cert: Certificate
});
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
fixed!(HourTotals {
    u: u128,
    c: u128,
    o: u128,
    k: u128,
    class: SellerClass
});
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
fixed!(HourBucket {
    hour: u64,
    totals: HourTotals
});
record!(BookBoosts {
    first_paid,
    hour,
    current,
    buckets,
    snapshot
});
impl Encode for OfferNotice {
    fn encode(&self, out: &mut Vec<u8>) {
        self.model_hash.encode(out);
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
        let flags = r.get()?;
        let (earned_from, earned_to, endpoint) = match r.remaining() {
            0 => (0, 0, [0; 32]),
            16 => (r.get()?, r.get()?, [0; 32]),
            48 => (r.get()?, r.get()?, r.get()?),
            _ => return Err(DecodeError::Trailing),
        };
        Ok(Self {
            model_hash,
            flags,
            earned_from,
            earned_to,
            endpoint,
        })
    }
}
impl StreamTerms {
    fn encode_with_provider_len(&self, out: &mut Vec<u8>, short: bool) {
        self.model_hash.encode(out);
        self.buyer_wallet.encode(out);
        self.buyer_pubkey.encode(out);
        self.buyer_box_pubkey.encode(out);
        self.seller.wallet.encode(out);
        self.seller.miner_pubkey.encode(out);
        self.seller.tls_spki_sha256.encode(out);
        self.seller.prices.encode(out);
        self.seller.context_length.encode(out);
        if short {
            (self.seller.provider.len() as u8).encode(out);
            out.extend_from_slice(&self.seller.provider);
        } else {
            self.seller.provider.encode(out);
        }
        self.closing_s.encode(out);
        self.stream_idle_s.encode(out);
        self.commission_bp.encode(out);
        self.deal_money.encode(out);
        // X11.1: compatible S1 and reclaim always carry the G8 backing.
        self.handover_backing.encode(out);
    }

    /// Sandbox X11.1: the S1 extension in bit order, nothing when ordinary.
    pub fn encode_extension(&self, out: &mut Vec<u8>) {
        write_mask(out, self.extension_mask());
        self.encode_extension_fields(out);
    }

    fn extension_mask(&self) -> u8 {
        u8::from(self.protected.is_some()) | u8::from(self.covered.is_some()) << 1
    }

    fn encode_extension_fields(&self, out: &mut Vec<u8>) {
        if let Some(p) = &self.protected {
            p.encode(out);
        }
        if let Some(c) = &self.covered {
            c.encode(out);
        }
    }

    /// Sandbox X11.1: reads the S1 extension that follows the ordinary fields.
    pub fn decode_extension(&mut self, r: &mut Reader<'_>) -> Result<(), DecodeError> {
        let mask = read_mask(r, 3)?;
        self.decode_extension_fields(r, mask)
    }

    fn decode_extension_fields(&mut self, r: &mut Reader<'_>, mask: u8) -> Result<(), DecodeError> {
        if mask & 1 != 0 {
            self.protected = Some(r.get()?);
        }
        if mask & 2 != 0 {
            self.covered = Some(r.get()?);
        }
        Ok(())
    }

    fn decode_with_provider_len(r: &mut Reader<'_>, short: bool) -> Result<Self, DecodeError> {
        let model_hash = r.get()?;
        let buyer_wallet = r.get()?;
        let buyer_pubkey = r.get()?;
        let buyer_box_pubkey = r.get()?;
        let seller_wallet = r.get()?;
        let seller_miner_pubkey = r.get()?;
        let seller_tls = r.get()?;
        let prices = r.get()?;
        let context_length = r.get()?;
        let provider = if short {
            let len = r.get::<u8>()? as usize;
            read_provider(r, len)?
        } else {
            read_call_provider(r)?
        };
        let closing_s = r.get()?;
        let stream_idle_s = r.get()?;
        let commission_bp = r.get()?;
        let deal_money = r.get()?;
        let handover_backing = r.get()?;
        Ok(Self {
            model_hash,
            buyer_wallet,
            buyer_pubkey,
            buyer_box_pubkey,
            seller: Seller {
                wallet: seller_wallet,
                miner_pubkey: seller_miner_pubkey,
                tls_spki_sha256: seller_tls,
                prices,
                context_length,
                provider,
            },
            closing_s,
            stream_idle_s,
            commission_bp,
            deal_money,
            handover_backing,
            protected: None,
            covered: None,
        })
    }
}

/// S1: the ordinary fields, then the X11.1 extension to the end of the init.
impl Encode for StreamTerms {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_with_provider_len(out, true);
        self.encode_extension(out);
    }
}

impl Decode for StreamTerms {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let mut terms = Self::decode_with_provider_len(r, true)?;
        terms.decode_extension(r)?;
        Ok(terms)
    }
}
/// The allocation bounds are a state-only extension after the S1 fields.
/// Bit 2 remains invalid, since it carried the retired Book selection.
const STREAM_STATE_ALLOCATION_MASK: u8 = 8;

/// State keeps the X11.1 extension after the fixed request window.
impl Encode for StreamState {
    fn encode(&self, out: &mut Vec<u8>) {
        self.terms.encode_with_provider_len(out, true);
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
        let mut terms = StreamTerms::decode_with_provider_len(r, true)?;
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
            // Older covered Stream state carried a final count after its terms.
            // Existing account readers can still recover that immutable S1.
            if terms.covered.is_some() && r.remaining() == 8 {
                r.bytes(8)?;
            }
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
    money,
    prices
});
record!(DealEndedArgs {
    role,
    model_hash,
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

/// A wallet built before B §5 sends the 24-byte counts: no endpoint or key.
impl Decode for BoostsCounts {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let (offers, deals, earned_from, earned_to) = (r.get()?, r.get()?, r.get()?, r.get()?);
        let (endpoint, wallet_key) = if r.remaining() == 0 {
            ([0; 32], [0; 32])
        } else {
            (r.get()?, r.get()?)
        };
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

impl Encode for Certificate {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl Fixed for Certificate {
    const LEN: usize = core::mem::size_of::<Certificate>();
    fn read(b: &[u8]) -> Self {
        Certificate(Fixed::read(b))
    }
}

impl Decode for Certificate {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Certificate(r.array()?))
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
