use crate::evidence;
use crate::policy_opening::{policy_opening, PolicyOpening};
use crate::stream_opening::{ExtendedStream, S1_FIELD};
use ed25519_dalek::{Signature, VerifyingKey};
use rand_core::{OsRng, RngCore};
use sandbox_records::protected::AppraisalTime;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst},
        Arc, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard,
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tee_confidential_verify::release_profile;
use tee_market_api::economics;
use tee_miner_provider_api::seller_config::{
    self, PairConfig as PricesConfig, SellerConfig as Config,
};

pub struct Identities {
    pub wallet: [u8; 32],
    pub wallet_address: [u8; 64],
    pub miner: [u8; 32],
    pub tls_spki_sha256: [u8; 32],
    pub parameters: [u8; 64],
    pub verifier: [u8; 64],
    /// M K1: the (model, flags 0) Book address of the model with this SHA-256.
    pub book: BookOf,
    /// The contract with the deployer and miner code (`tee.release.admitted`, P17).
    pub releases: [u8; 64],
    /// The miner's platform kind as `tee.release.admitted` names it (P17).
    pub platform: String,
}

/// M K1: the Book address of the model with this SHA-256, `None` for a model without one.
pub type BookOf = Arc<dyn Fn(&[u8; 32]) -> Option<[u8; 64]> + Send + Sync>;

/// P3, P17: the name under which the seller keeps a book or an endpoint that
/// no `config` of this start names, known only by the SHA-256 in its events;
/// no model ID and no canonical endpoint has a space (T §4).
pub(crate) const UNNAMED: &str = "sha256 ";
fn unnamed(hash: &[u8; 32]) -> String {
    format!("{UNNAMED}{}", hex::encode(hash))
}

/// G8, K2.
#[derive(Clone, Copy)]
pub struct Fees {
    /// The stream contract's rent for one day.
    pub rent_per_day: u128,
    pub payout: u128,
    /// One required `market.closed` report per invoice, even with zero payment.
    pub invoice_report: u128,
    /// `work_fee`, of one work delivery.
    pub work: u128,
    /// `init_fee` and `callback_fee`.
    pub deploy: u128,
}

impl Fees {
    /// The fixed input amounts checked by the pinned market contracts.
    pub const MARKET: Self = Self {
        rent_per_day: tee_market_api::RENT_BYTES * 86_400,
        payout: tee_market_api::PAYOUT_FEE,
        invoice_report: tee_market_api::ROUTE,
        work: tee_market_api::STREAM_REPORT_COST,
        deploy: tee_market_api::INIT_FEE + tee_market_api::CALLBACK_FEE,
    };

    /// `rent_fee` of a deal with these times.
    pub fn rent(&self, closing_s: u64, idle_s: u64) -> u128 {
        economics::stream_rent(self.rent_per_day, closing_s.saturating_add(idle_s))
            .unwrap_or(u128::MAX)
    }
}

#[derive(Clone, Debug)]
pub struct Event {
    /// Unique opaque identity from the authenticated chain adapter.
    pub id: Vec<u8>,
    pub source: [u8; 64],
    pub name: String,
    pub data: Value,
    pub block_time: u64,
}

#[derive(Clone)]
pub struct BuyerRequest {
    pub deal: String,
    pub n: String,
    pub sig: String,
    pub body: Vec<u8>,
}
impl fmt::Debug for BuyerRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuyerRequest")
            .field("deal", &self.deal)
            .field("n", &self.n)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct Admission {
    pub deal: [u8; 64],
    pub n: u64,
    pub profile: String,
    pub model: String,
    pub context: [u8; 32],
    pub stream: bool,
    pub body: Vec<u8>,
    pub cost: u128,
}
impl fmt::Debug for Admission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admission")
            .field("deal", &hex::encode(self.deal))
            .field("n", &self.n)
            .field("profile", &self.profile)
            .field("model", &self.model)
            .field("cost", &self.cost)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub struct WalletCall {
    pub to: [u8; 64],
    pub method: String,
    pub body: Value,
    /// The native and commercial SHELL the call carries; its send adds the
    /// method's fixed tariff (`tariff`) once.
    pub value: u128,
}

impl WalletCall {
    fn provider(&self) -> Option<&str> {
        match self.method.as_str() {
            "sell" => self.body["offer"]["provider"].as_str(),
            "withdraw" => self.body["provider"].as_str(),
            _ => None,
        }
    }
}

/// P7: the actual native account at a book's K1 address, from its last finalized state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BookAccount {
    /// No account at the address.
    Absent,
    /// A funded account without code.
    Uninitialized,
    /// An account with code. Its K1 address follows from that code, so it is the book's.
    Initialized,
}

/// P7: what the seller program does next for a book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BookStep {
    /// Nothing: the book exists, or its funding was queued.
    Done,
    /// The external deploy of the funded book.
    Deploy,
    /// The original deploy of the funded book, still without a native outcome: its status is
    /// read at the node that queued it (`node`, `message_hash`).
    Await { node: String, message_hash: String },
    /// Read the account again after a funding or a deploy with no status locator.
    Wait,
}

#[derive(Clone, Debug)]
pub enum Action {
    Wallet(WalletCall),
    Attest {
        nonce: [u8; 32],
    },
    SignOffer {
        model: String,
        body: Value,
    },
    /// P16: `POST /v1/handover` for a new deal of this seller.
    Handover {
        stream: [u8; 64],
        buyer_box_pubkey: [u8; 32],
    },
    /// P17: `PUT /v1/tool/admitted` with this body.
    Admitted {
        body: Value,
    },
    /// T §10.13: `PUT /v1/tool/admitted` with the local public appraisal
    /// opening of the miner's own release, sent with the release view.
    LocalOpening {
        body: Value,
    },
    /// P7: the native account read of a book, then its funding or deploy as that account shows.
    Book {
        model: String,
    },
    /// T section 9.1: `PUT /v1/tool/admitted` with this `sale_capacity` body.
    SaleCapacity {
        body: Value,
    },
    /// T section 10.9: `PUT /v1/tool/admitted` with this `probe_claim` body.
    ProbeClaim {
        body: Value,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct SellerError {
    pub status: u16,
    pub code: &'static str,
}
impl SellerError {
    pub(crate) fn new(status: u16, code: &'static str) -> Self {
        Self { status, code }
    }
    pub(crate) fn malformed() -> Self {
        Self::new(400, "malformed")
    }
    pub(crate) fn not_ready() -> Self {
        Self::new(503, "not_ready")
    }
    pub fn body(&self) -> Value {
        let message = match self.code {
            "malformed" => "the request has invalid JSON or parameters".into(),
            "bad_signature" => "the buyer signature does not verify".into(),
            "unknown_deal" => "the deal is not known for this seller".into(),
            "not_covered" => "the deal has insufficient free money for this request".into(),
            "too_large" => "the request exceeds the admitted size or token limit".into(),
            "busy" => "the miner has no free request slot".into(),
            "closed" => {
                "the request number is used, or the deal is closing or has no handover".into()
            }
            _ => "the seller registration, clock or event view is not ready".to_owned(),
        };
        json!({"error":{"code":self.code,"message":message}})
    }
}
impl fmt::Display for SellerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code)
    }
}
impl std::error::Error for SellerError {}

#[cfg(test)]
#[path = "../../../tests/market_codes.rs"]
mod market_codes;

#[cfg(test)]
#[test]
fn every_code_the_seller_constructs_is_in_market_3_2() {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let canon = market_codes::canon("seller program");
    for code in market_codes::constructed(&[&source]) {
        assert!(canon.contains(&code), "{code:?} is not in market 3.2");
    }
}

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
pub(crate) mod support;

#[cfg(test)]
#[path = "concurrency_tests.rs"]
mod concurrency_tests;

#[cfg(test)]
#[path = "clock_tests.rs"]
mod clock_tests;

#[cfg(test)]
#[path = "policy_tests.rs"]
mod policy_tests;

#[cfg(test)]
#[path = "outcome_tests.rs"]
mod outcome_tests;

#[cfg(test)]
#[path = "offer_tests.rs"]
mod offer_tests;

#[cfg(test)]
#[path = "endpoint_tests.rs"]
mod endpoint_tests;

#[cfg(test)]
#[test]
fn p10_reads_of_foreign_deals_keep_no_early_events_and_no_seen_ids() {
    use support::*;
    let mut s = test_seller();
    let seen = s.0.seen().len();
    // 500 distinct foreign deals, then one of them 500 times again.
    for n in (0..500u16).chain([7; 500]) {
        let mut other = [0x77; 64];
        other[..2].copy_from_slice(&n.to_be_bytes());
        let mut fields = deal_fields(other);
        fields["seller_wallet"] = json!(hex::encode([0x99u8; 64]));
        let read = vec![
            Event {
                id: [b"handover".as_slice(), &other].concat(),
                source: other,
                name: "tee.stream.handover".into(),
                data: handover(),
                block_time: NOW,
            },
            Event {
                id: [b"deployed".as_slice(), &other].concat(),
                source: BOOK,
                name: "tee.stream.deployed".into(),
                data: pack(&fields),
                block_time: NOW,
            },
        ];
        s.apply_read(NOW * 1000, NOW * 1000, read).unwrap();
    }
    assert!(s.0.directory().early.is_empty());
    assert_eq!(s.0.seen().len(), seen);
}

/// N2: `closing_s` is at least the inference request limit of T §17 and the
/// delivery margin of G5, 900 s; a `market` object below it is malformed.
#[cfg(test)]
#[test]
fn n2_a_market_closing_time_below_900_s_is_malformed() {
    let mut market = support::market();
    market["closing_s"] = json!(899);
    assert!(matches!(parse_market(&market), Err(error) if error.code == "malformed"));
    market["closing_s"] = json!(900);
    assert_eq!(parse_market(&market).unwrap().closing_s, 900);
}

/// N2: `market` has exactly its six fields; with `view_lag_s` or any other
/// field it is malformed.
#[cfg(test)]
#[test]
fn n2_a_market_with_another_field_is_malformed() {
    assert_eq!(parse_market(&support::market()).unwrap().closing_s, 1200);
    for field in ["view_lag_s", "other"] {
        let mut market = support::market();
        market[field] = json!(10);
        assert!(matches!(parse_market(&market), Err(error) if error.code == "malformed"));
    }
}

#[cfg(test)]
pub(crate) fn test_seller() -> Seller {
    use support::*;
    Seller::new(
        Identities {
            wallet: WALLET,
            wallet_address: SELLER_WALLET,
            miner: miner_key(),
            tls_spki_sha256: TLS,
            parameters: PARAMETERS,
            verifier: VERIFIER,
            book: books(&[(MODEL, BOOK)]),
            releases: RELEASES,
            platform: "tdx".into(),
        },
        Fees {
            rent_per_day: RENT_PER_DAY,
            payout: 3,
            invoice_report: 0,
            work: 0,
            deploy: DEPLOY_FEE,
        },
    )
    .unwrap()
}

/// The offers of one book, keyed by endpoint.
type BookOffers = Arc<Mutex<BTreeMap<String, OfferState>>>;

/// P1, P2, P8: what this start sells, only from the accepted `config`: its
/// (model, endpoint) pairs, and the books, offers and admission counts of
/// every model and endpoint that a `config` of this start named (P3). The
/// request path reads it without the program lock (P18); no lock is taken
/// while it is held.
#[derive(Default)]
struct Known {
    pairs: BTreeSet<(String, String)>,
    books: BTreeMap<String, [u8; 64]>,
    offers: BTreeMap<String, BookOffers>,
    /// P8: the requests admitted for each endpoint since the start.
    admissions: BTreeMap<String, Arc<AtomicU64>>,
    /// P8: the requests of each endpoint whose head the miner answered, or
    /// whose relay to the miner ended without an answer.
    answers: BTreeMap<String, Arc<AtomicU64>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tuning {
    pause_threshold: PauseThreshold,
    recovery_share_percent: u32,
    deal_ahead: u32,
    rank_window_s: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PauseThreshold {
    min_requests: u32,
    ratio_percent: u32,
    margin_points: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Market {
    offer_lifetime_s: u32,
    closing_s: u32,
    stream_idle_s: u32,
    book_keep: u64,
    top_up: u64,
    /// G8, N2: the commission in hundredths of a percent, at most 10,000.
    commission_bp: u32,
    /// N2: the referral share of the commission (X7), at most 10,000.
    referral_bp: u32,
}
/// M W3, G12: the wallet's registration with each of its fields.
struct Registration {
    miner_pubkey: [u8; 32],
    tls_spki_sha256: [u8; 32],
    /// The platform code of a canonical platform name; none for any other name.
    platform: Option<u8>,
    issued_at: u64,
    expires_at: u64,
    release_id: [u8; 32],
}
impl Registration {
    /// M §5.1, G12: SHA-256 of the exact 113-byte registration encoding.
    fn sha256(&self) -> Option<[u8; 32]> {
        use tee_market_api::Encode;
        Some(Sha256::digest(self.native()?.to_bytes()).into())
    }

    fn native(&self) -> Option<tee_market_api::Registration> {
        Some(tee_market_api::Registration {
            miner_pubkey: self.miner_pubkey,
            tls_spki_sha256: self.tls_spki_sha256,
            platform: self.platform?,
            release_id: self.release_id,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        })
    }
}
#[derive(Default)]
struct OfferState {
    active: Option<Offer>,
    protected: Option<ProtectedOffer>,
    pending: Option<Value>,
    retry_at: u64,
    /// P8: the stored offer's handover funds, unknown until reconciled.
    funds: Option<u128>,
    /// P8, B §2: the offer version and when the Book actually stored it.
    stored: Option<StoredVersion>,
    /// P8: the startup withdrawal's wallet event has been read.
    withdrawn_at_start: bool,
    /// P8, P17: the offer key of a withdrawal to be remade, until its wallet send.
    withdraw_again: Option<[u8; 32]>,
    /// P8, P17: the miner key of the offer of each `withdraw` whose
    /// `tee.wallet.sent` (W1) is still to come, oldest first.
    withdrawing: VecDeque<[u8; 32]>,
    /// P8: the next `sell` is signed anew after one that was refused with a
    /// retry status or had no effect (P19).
    anew: bool,
    /// B §2: the stored version has stayed idle sellable availability since
    /// its `tee.offer.stored` event: no deal of the wallet, valid
    /// registration and a qualified pair at every observation.
    idle: bool,
    /// M P8: the evidence base of a version withdrawn at its signed expiry
    /// because its renewal stayed unproven; the next version waits for
    /// evidence after it.
    lapsed: Option<u64>,
}
impl OfferState {
    fn active_protection(&self) -> Option<&ProtectedOffer> {
        let active = self.active.as_ref()?;
        self.protected
            .as_ref()
            .filter(|proof| proof.signed_at == active.signed_at)
    }

    fn standing_slots(&self) -> Option<u64> {
        let funds = self.funds?;
        if funds == 0 {
            return Some(0);
        }
        let slots = funds.checked_div(self.stored?.terms?.backing)?;
        u64::try_from(slots).ok()
    }
}
#[derive(Clone, Copy)]
struct StoredVersion {
    signed_at: u64,
    block_time: u64,
    terms: Option<StoredTerms>,
}

#[derive(Clone, Copy)]
struct StoredTerms {
    backing: u128,
    expires_at: u64,
    prices: [u64; 3],
    context_length: u64,
}

impl StoredTerms {
    fn from_sell(body: &Value) -> Option<Self> {
        Some(Self {
            backing: amount(body, "slot_backing").ok()?,
            expires_at: body["expires_at"].as_u64()?,
            prices: serde_json::from_value(body["offer"]["prices"].clone()).ok()?,
            context_length: body["offer"]["context_length"].as_u64()?,
        })
    }
}
struct Offer {
    /// P17: the miner key that signed it.
    miner: [u8; 32],
    body: Value,
    signed_at: u64,
    /// P2, P8: the configured deal cap when this offer was signed.
    cap: u32,
    /// P8: it was signed anew after a `sell` that was refused with a retry
    /// status or had no effect.
    anew: bool,
    /// M P8, T section 10.9: the signed_at after which evidence renews it:
    /// its own when it was signed with current evidence or as a first
    /// version, otherwise that of the version it replaced, so a re-sign
    /// does not reset revalidation.
    proven: u64,
    /// P8: its `sell` was refused and is not made again, so the Book never
    /// stores it: it reserves no slot, and the pair's next version is due by
    /// new terms or its renewal.
    refused: bool,
}

struct ProtectedOffer {
    signed_at: u64,
    time: AppraisalTime,
    registration: [u8; 32],
    valid_until: u64,
}
/// A deal: its native S1 terms and its state under its own lock (P18).
struct Deal {
    book: [u8; 64],
    model: String,
    provider: String,
    /// P3: the miner key of the deal; a deal of another key is only closed.
    miner: [u8; 32],
    buyer: [u8; 32],
    /// P16: the buyer's box key of the deal's terms.
    buyer_box: [u8; 32],
    prices: [u64; 3],
    length: u32,
    idle_s: u64,
    /// S1: the deal's closing time, which bounds its view lag (P10).
    closing_s: u64,
    /// S1: the deal's commission rate (G8).
    commission_bp: u32,
    /// X6: the protected profile frozen in S1.
    protected_profile: Option<[u8; 32]>,
    state: Mutex<DealState>,
}
#[derive(Default)]
struct DealState {
    handover: bool,
    /// P16: the latest signed handover, the only one that may be sent.
    handover_signed: Option<Value>,
    /// P16: the wallet accepted a handover of this deal since the start.
    handover_sent: bool,
    /// P2, P16: handed over earlier; a handover with the current address is
    /// not sent yet.
    address_due: bool,
    /// P16: that handover is asked for or waits for its send.
    address_asked: bool,
    /// P8: the event view took this deal's handover fee from the count.
    fee_counted: bool,
    last_activity: u64,
    ends_at: Option<u64>,
    close_sent: bool,
    final_close_sent: bool,
    /// P3, P17: the `close` with `reason = key_change` was sent; the deal
    /// admits no request any more.
    ending: bool,
    /// P8, P10: its stream has a `tee.stream.failed` event; the deal was not
    /// created (B5).
    failed: bool,
    funding_count: u64,
    /// G8, X1: the stream's native SHELL balance in the authenticated account
    /// read after the latest event view; none when unknown.
    balance: Option<u128>,
    closed: BTreeSet<u64>,
    used: BTreeSet<u64>,
    /// P10: the highest number dropped from `used` below its window; no
    /// number up to it is admitted again.
    floor: u64,
    pending: BTreeMap<u64, Pending>,
    /// P3: this deal's certificates not yet on chain.
    unsent: BTreeMap<u64, Unsent>,
}
struct Pending {
    cost: u128,
    submitted: bool,
    /// P8, P10: an additional parallel request of its deal, admitted from an
    /// unpromised slot of `Shared::pool` that it holds while it runs.
    extra: bool,
    /// T §10.6: its answer is fully delivered, so it no longer runs; its
    /// money and certificate stay pending until its receipt is read.
    delivered: bool,
}
/// P8: one pair's distinct reservations in the common local pool, and its
/// running requests (T section 9.1).
#[derive(Default, Clone, Copy)]
struct Reserved {
    /// Funded standing order slots of the stored offer.
    standing: u64,
    /// Standing slots that the Book can still accept at the current minimum.
    offered: u64,
    /// The standing terms differ from the terms of this applied configuration.
    terms_mismatch: bool,
    /// Slots of a signed or signing `sell` whose Book outcome is not read yet.
    unresolved: u64,
    /// Pending deploy and live deals, and ended deals with running work.
    deals: u64,
    /// Running requests.
    active: u64,
}
impl Reserved {
    fn reserved(&self) -> u64 {
        self.standing
            .saturating_add(self.unresolved)
            .saturating_add(self.deals)
    }
}
/// P8: the reservations of every pair, in total and for each provider.
#[derive(Default)]
struct Reservations {
    pairs: BTreeMap<(String, String), Reserved>,
    total: u64,
    providers: BTreeMap<String, u64>,
    /// P8: a stored offer whose funds this start has not reconciled yet.
    unknown: bool,
    /// A stored offer whose funded orderability cannot yet be reported.
    standing_unknown: bool,
}
impl Reservations {
    /// P8: `slots` more unresolved slots of this pair.
    fn add(&mut self, model: &str, provider: &str, slots: u64) {
        let pair = self
            .pairs
            .entry((model.to_owned(), provider.to_owned()))
            .or_default();
        pair.unresolved = pair.unresolved.saturating_add(slots);
        self.total = self.total.saturating_add(slots);
        let sum = self.providers.entry(provider.to_owned()).or_default();
        *sum = sum.saturating_add(slots);
    }
}
/// P8, P10: what all reservations leave unpromised of C_local and of each
/// provider's limit, and the additional parallel requests running in it.
#[derive(Default, Clone)]
struct Pool {
    limit: u64,
    extra: u64,
    /// For each provider: its limit and its running additional requests.
    providers: BTreeMap<String, (u64, u64)>,
}
/// A certificate not yet on chain, kept in the seller program's own state
/// (P3, T §10.12, §15), with the receipt of its request in memory only (P11).
struct Unsent {
    call: WalletCall,
    /// The sealed request cost before the invoice report route.
    cost: u128,
    receipt: Option<Value>,
    /// M P10, P19: the ingress nonce of its native send, stored before that
    /// send on a sealing miner; it names the signed W1 attempt.
    nonce: Option<u64>,
}
/// The deals of this seller and what waits for a deal not read yet.
#[derive(Default)]
struct Directory {
    deals: BTreeMap<[u8; 64], Arc<Deal>>,
    /// P10: handovers and fundings read before their deal's deployment.
    early: BTreeMap<[u8; 64], Vec<Event>>,
    /// P3: restored certificates of a deal not rebuilt from the chain yet.
    restored: BTreeMap<[u8; 64], BTreeMap<u64, Unsent>>,
}
/// The values that chain reads, the event view and the miner's status set.
/// A request reads the ones it needs from `Shared::gate` and
/// `Shared::registered_until`, never under this lock (P18).
struct Program {
    config: Option<Config>,
    /// P2: how often `config` changed `address`.
    address_changes: u64,
    unreadable_books: BTreeSet<String>,
    status: Value,
    /// P8: the admissions of each profile that `status` already counts.
    counted: BTreeMap<String, u64>,
    status_read_sequence: u64,
    /// P8: the sequence of the last status read that replaced `status`.
    status_accepted: u64,
    registration: Option<Registration>,
    tuning: Option<Tuning>,
    market: Option<Market>,
    books_ready: BTreeSet<String>,
    /// P7: the models whose book has a native account read pending, or reads initialized.
    books_checking: BTreeSet<String>,
    /// P7: the models whose absent book this run funded; it is not funded again while its
    /// account still reads absent.
    books_funded: BTreeSet<String>,
    /// P7, P19: unresolved deployments, with the original node and message hash when known.
    books_deploying: BTreeMap<String, Option<(String, String)>>,
    admitted: VecDeque<Value>,
    /// T §10.13, M K3: the exact `measurements` bytes of each admitted
    /// release of the platform, opened from the proved event's linked input.
    measurements: BTreeMap<[u8; 32], Vec<u8>>,
    /// M K3: the `measurements` of the platform's releases of each proved
    /// `tee.release.added` entry, before their admission.
    added: BTreeMap<[u8; 32], Vec<u8>>,
    /// P17: the `effective_at` of each critical change of the miner's
    /// platform: of the opened current selection (K4) and of the historical
    /// `tee.policy` notices of earlier selections.
    critical: BTreeSet<u64>,
    /// K4, P17: the verifier's newest successful code selection, its
    /// `selected_code_id`, its `code_hash`, and its authenticated opening
    /// once supplied. A selection without its opening refuses the affected
    /// operation.
    selection: Option<([u8; 32], [u8; 32], Option<PolicyOpening>)>,
    /// K4, T §15: the openings of the exact public verifier executables of
    /// the approved release, by code hash; the raw WASM is not kept.
    openings: BTreeMap<[u8; 32], PolicyOpening>,
    /// P17: the first registration of each miner key of the seller wallet.
    first_registered: BTreeMap<[u8; 32], u64>,
    /// P3: the releases with a `tee.release.retiring` event.
    retiring: BTreeSet<[u8; 32]>,
    /// P3, P17: the seller program ends its deals and sends no offer.
    ending: bool,
    /// P17: the `critical_at` of the last body that the miner accepted.
    accepted_critical_at: u64,
    /// P17: the last body for `PUT /v1/tool/admitted`.
    admitted_sent: Option<Value>,
    /// P17: a start or a new `tee.release.admitted` or `tee.policy` event of
    /// the miner's platform asks for the body to be sent.
    admitted_due: bool,
    guest_ms: u64,
    /// P13: a chain read has set the guest clock. Until then the seller
    /// program sends nothing to the chain.
    clock_started: bool,
    /// P15, P17: the newest block's time of all chain reads so far, in
    /// milliseconds: the chain time of `critical_at` and of the closes.
    newest_block_ms: Option<u64>,
    /// P10: the newest block's time of the event view's reads, in
    /// milliseconds.
    view_block_ms: Option<u64>,
    /// P10: the guest kernel's monotonic clock, in milliseconds, at the last
    /// event view read that brought a block newer than every block of its
    /// earlier reads.
    view_fresh_ms: Option<u64>,
    /// P8, P10, P13, P17: the guest clock is set: a setting succeeded and
    /// none failed since. Offers, the admitted body and admission need it.
    clock_set: bool,
    challenge_at: Option<u64>,
    challenge_nonce: Option<[u8; 32]>,
    challenge_expires_at: Option<u64>,
    /// V11: the verifier's current lifetime of a challenge.
    challenge_s: u64,
    pending_verification: Option<Value>,
    /// P4, T §22: the hash of this machine's hardware, from the latest
    /// `tee.verified` with this miner's key.
    hardware: Option<[u8; 32]>,
    /// P4: the hardware and `nitro_epoch` of the wallet's newest
    /// `tee.machine`.
    machine: Option<([u8; 32], u64)>,
    /// P4: those that its last registration used.
    used: Option<([u8; 32], u64)>,
    /// P19: the calls in flight, by their ingress nonce (W1).
    flights: BTreeMap<u64, Flight>,
    /// P19: the event view's newest block when the node last refused an
    /// external message as unpaid; no call goes out before a newer one.
    unpaid_at: Option<u64>,
    /// P4, P19: what the refusal of the pending `verify` holds P4 for.
    hold: Option<Hold>,
    /// P4, P19: a `config`, or a `tee.policy` or `tee.release.admitted` event
    /// of the miner's platform, came since the pending `verify` was built.
    config_since: bool,
    policy_since: bool,
    /// T section 9.1: the `config` sequence whose `sale_capacity` the miner
    /// accepted on the exclusive socket, and the observation sent last.
    capacity_seq: Option<u64>,
    capacity_sent: Option<Value>,
    /// T section 10.9, M P8: the live claim of each provider's probe group,
    /// held until the core answers its outcome.
    probe_claims: BTreeMap<String, ProbeClaim>,
    /// T section 10.9: the last claim's preceding group IDs and status
    /// read. Recovery can try again on the next read, even after deferral.
    claimed_after: BTreeMap<String, (Vec<Value>, u64)>,
    /// T section 10.9 and section 18 (probe before `sell`): the model of
    /// each provider's claimed higher trial, with its group once it ended;
    /// until a later group of the pair fails, the pair keeps its prior
    /// qualified bound.
    trials: BTreeMap<String, (String, Option<Value>)>,
    /// Last provider granted a claim; rotate at the next existing trigger.
    last_probe_provider: Option<String>,
    /// A terminal claim requires a later status read before another claim.
    probe_refresh_after: Option<u64>,
    /// T section 10.9: the (provider, model) pairs of the renewal rechecks
    /// answered since the last status read; each pending entry keeps the
    /// prior pass until that later status read.
    rechecked: BTreeSet<(String, String)>,
    /// M P8: the guest second at which a certified paid response of each
    /// (model, provider) was last kept; renewal reuses normal requests.
    served: BTreeMap<(String, String), u64>,
    /// T section 10.9, M P8: after this start, a status read showed no probe
    /// group of an earlier start still running; until then its unknown
    /// claim holds new capacity.
    probes_reconciled: bool,
}
/// T section 10.9: a claim of `slots` unpromised local slots for a probe
/// group of `model` at the proposed `total`; `due` until it is sent for this
/// status read.
struct ProbeClaim {
    model: String,
    id: u64,
    total: u64,
    slots: u64,
    /// First/recovery work uses the already-qualified provider semaphore.
    /// Higher trials use tentative upstream capacity, not its old permits.
    provider_slots: u64,
    /// A same-level renewal recheck of a passed pair (M P8): while it is
    /// pending, the pair keeps its prior qualification.
    recheck: bool,
    due: bool,
}

/// P19: a call of the seller program sent through the seller wallet that
/// has no outcome yet.
struct Flight {
    call: WalletCall,
    /// P7, P16: the wallet's acceptance has been applied.
    wallet_accepted: bool,
    /// Its `tee.wallet.sent` (W1) was read.
    executed: bool,
    /// Its refusal's status, or `NEVER_RAN`, and what it waits for before it
    /// goes out again.
    refused: Option<(u64, Wait)>,
    /// P19: executed, past its `expire_at` and without an outcome; it stays
    /// in flight until its native outcome is read.
    unresolved: bool,
    /// B1, P8: a `withdraw` made while the book held its offer; a `withdraw`
    /// without an offer has no outcome event.
    withdraws_stored: bool,
}
/// P19: what a refused call waits for.
#[derive(Clone, Copy, PartialEq)]
enum Wait {
    /// The next event of its contract `to`, for a stream contract also a
    /// `tee.request.closed` of its deal from its book. A frozen contract may
    /// become active without an event, so its account state ends the wait too.
    Event,
    /// The first block of the event view newer than this one, in
    /// milliseconds.
    Block(u64),
}
/// P4, P19: what the refusal of a `verify` holds P4 for.
enum Hold {
    /// The next `config`.
    Config,
    /// The next `tee.policy` or `tee.release.admitted` event of the miner's
    /// platform.
    Policy,
    /// A restart.
    Restart,
}
/// P19: what follows the refusal of a call.
enum Next {
    Wait(Wait),
    Done,
    Defect,
}

/// P19: the node's text for an external message that its destination cannot
/// pay (AVM SDK `statuses-and-errors.md`).
pub(crate) const UNPAID: &str = "cannot pay the external: InsufficientBalance";
/// P19, W1: an external message expires the AVM SDK's default of 300 s after
/// its `created_at`, which is not later than its ingress nonce.
pub(crate) const EXTERNAL_EXPIRE_S: u64 = 300;
/// P9, T §17: the bound of a buyer request body.
pub(crate) const REQUEST_BODY: usize = 4 * 1024 * 1024;
/// W1, P19: no refusal: the wallet executed a later nonce first, so AVM never
/// runs the call (AVM SDK `owner-key-and-external-calls.md`).
const NEVER_RAN: u64 = 0;
/// AVM `errors.md`.
const FROZEN: u64 = 12;
/// §3.2.
const MALFORMED: u64 = 1002;
const NOT_ACTIVE: u64 = 1003;
const FULL: u64 = 1004;
const NOT_READY: u64 = 1005;
const CLOSED: u64 = 1006;
const NOT_COVERED: u64 = 1007;
const NO_CHALLENGE: u64 = 1101;
const BAD_OFFER: u64 = 1303;
const NOT_EXPIRED: u64 = 1402;
/// §3.2: `1200 +` `policy_rejected`, `measurement_rejected`,
/// `release_rejected`, `provider_rejected` and `expired_evidence`.
const POLICY_REJECTED: std::ops::RangeInclusive<u64> = 1209..=1212;
const EXPIRED_EVIDENCE: u64 = 1214;

/// T §10.13: the exact body that clears the miner's transfer authority.
fn release_view_cleared() -> Value {
    json!({"release_view":null})
}

/// T §10.13, P17: the `sent` view still holds for `body`: the same releases,
/// marks and selection, a `valid_until` (`null`: none) not reached at
/// `body`'s chain time and no earlier known boundary, or both clear the
/// transfer authority. A newer chain time alone sends nothing; each
/// successful P13 observation sends the body again (`admitted_due`).
fn installs(sent: Option<&Value>, body: Option<&Value>) -> bool {
    let (Some(sent), Some(body)) = (sent, body) else {
        return false;
    };
    if *body == release_view_cleared() || *sent == release_view_cleared() {
        return sent == body;
    }
    let view = |body: &Value| {
        let mut body = body.clone();
        if let Some(fields) = body.as_object_mut() {
            fields.remove("chain_time");
            fields.remove("valid_until");
        }
        body
    };
    let until = |body: &Value| body["valid_until"].as_u64().unwrap_or(u64::MAX);
    view(sent) == view(body)
        && body["chain_time"]
            .as_u64()
            .is_some_and(|chain| chain < until(sent))
        && until(body) >= until(sent)
}

/// P19: the second after which no attempt of the call with this ingress
/// nonce can run any more.
pub fn expire_at(nonce: u64) -> u64 {
    nonce.div_ceil(1000).saturating_add(EXTERNAL_EXPIRE_S)
}
/// P19: what follows the refusal of `call` with `status`; `block`: the event
/// view's newest block; `challenge_s`: V11.
fn next_after(call: &WalletCall, status: u64, block: u64, challenge_s: u64) -> Next {
    let again = Next::Wait(Wait::Block(block));
    let event = Next::Wait(Wait::Event);
    match (call.method.as_str(), status) {
        (_, FROZEN) | ("withdraw", _) => event,
        // S9: the stream's money comes with an event of the stream.
        ("handover" | "invoice", NOT_COVERED) => event,
        // V3, V11: a challenge leaves the full verifier only by its lifetime,
        // and no event shows it: every one that it holds now has ended then.
        ("challenge", FULL) => {
            let lifetime_ms = challenge_s.saturating_mul(1000);
            Next::Wait(Wait::Block(block.saturating_add(lifetime_ms)))
        }
        ("sell", NOT_READY | FULL | BAD_OFFER | NOT_COVERED) => again,
        ("sell" | "invoice", NOT_ACTIVE) => again,
        // S5: the close for the idle time or the final close follows.
        ("close", NOT_EXPIRED) if call.body["reason"] == 1 => Next::Done,
        // The time alone ends it; P15 decides whether the close is due.
        ("close", NOT_EXPIRED) => again,
        ("handover" | "invoice" | "refusal" | "close", CLOSED) => Next::Done,
        _ => Next::Defect,
    }
}
/// P4, P19: what the refusal of a `verify` with `status` holds P4 for; none:
/// P4 starts from a new `challenge` at once.
fn hold_after(status: u64) -> Option<Hold> {
    match status {
        NO_CHALLENGE | EXPIRED_EVIDENCE => None,
        // Invalid, missing or expired raw collateral or cache opening (V5).
        MALFORMED => Some(Hold::Config),
        status if POLICY_REJECTED.contains(&status) => Some(Hold::Policy),
        _ => Some(Hold::Restart),
    }
}

impl Program {
    /// K4, P17: the opening of the current selection, applied: a critical
    /// change becomes a mark at its `effective_at`, with no historical
    /// `tee.policy` notice. An opening whose scope names another platform
    /// is incompatible and opens nothing, so the selection refuses.
    fn open(&mut self, opening: Option<PolicyOpening>, platform: &str) -> Option<PolicyOpening> {
        let opening = opening.filter(|o| o.scope.split(':').next() == Some(platform))?;
        if opening.critical {
            self.critical.insert(opening.effective_at);
        }
        Some(opening)
    }
    /// P19: a call to `to` with `method` is in flight.
    fn in_flight(&self, to: &[u8; 64], method: &str) -> bool {
        self.flights
            .values()
            .any(|f| f.call.to == *to && f.call.method == method)
    }
    /// P8, P19: a `sell` of this provider's offer in `book` is in flight. Offers
    /// of other providers of the book are other effects, told apart by their
    /// provider, so they do not wait for it.
    fn sell_in_flight(&self, book: &[u8; 64], provider: &str) -> bool {
        self.flights.values().any(|f| {
            f.call.to == *book && f.call.method == "sell" && f.call.provider() == Some(provider)
        })
    }
    /// P8: the slots of this provider's `sell` in `book` that is in flight
    /// without a refusal: the Book can still store it.
    fn unresolved_sell(&self, book: &[u8; 64], provider: &str) -> Option<u64> {
        let sell = self.flights.values().find(|f| {
            f.call.to == *book && f.call.method == "sell" && f.call.provider() == Some(provider)
        });
        sell.filter(|f| f.refused.is_none())?.call.body["add_slots"].as_u64()
    }
    /// P8, B1: a refused `withdraw` of this provider's offer in `book`, or,
    /// while the book still holds that offer (`stored`), one made for it
    /// without its outcome: no `sell` goes out until `tee.offer.deleted` or
    /// the refusal reconciles the offer's funds.
    fn withdraw_waiting(&self, book: &[u8; 64], provider: &str, stored: bool) -> bool {
        self.flights.values().any(|f| {
            f.call.to == *book
                && f.call.method == "withdraw"
                && f.call.provider() == Some(provider)
                && (stored && f.withdraws_stored || f.refused.is_some())
        })
    }
    /// P19: an accept event at `block_time` ends the calls in flight to `to`
    /// with `method` that were made at or before it. An invoice or a refusal
    /// is matched only by its `n`.
    fn accepted(&mut self, to: &[u8; 64], method: &str, key: Option<u64>, block_time: u64) {
        self.flights.retain(|nonce, f| {
            let other = key.is_some_and(|n| f.call.body["n"] != n);
            f.call.to != *to || f.call.method != method || other || block_time < nonce / 1000
        });
    }
    fn accepted_offer(
        &mut self,
        book: [u8; 64],
        method: &str,
        provider: &str,
        signed_at: Option<u64>,
        block_time: u64,
    ) -> Option<Value> {
        let mut body = None;
        self.flights.retain(|nonce, f| {
            let matches = f.call.to == book
                && f.call.method == method
                && f.call.provider() == Some(provider)
                && nonce / 1000 <= block_time
                && signed_at.map_or(f.executed, |at| f.call.body["signed_at"] == at);
            if matches {
                body = Some(f.call.body.clone());
            }
            !matches
        });
        body
    }
    /// P4: the wallet's newest `tee.machine` names this hardware.
    fn names_this_hardware(&self) -> bool {
        self.hardware.is_some() && self.machine.map(|(machine, _)| machine) == self.hardware
    }
    /// P13: the guest time in seconds of the last chain read. A use of the
    /// clock between chain reads acts at the guest clock instead.
    fn now(&self) -> u64 {
        self.guest_ms / 1000
    }
    fn wallet_unpaid(&self) -> bool {
        self.unpaid_at
            .is_some_and(|at| self.view_block_ms.unwrap_or(0) <= at)
    }
    fn registered(&self, now: u64) -> bool {
        self.registration
            .as_ref()
            .is_some_and(|r| r.expires_at > now)
    }
    /// P8, T section 10.9: a passed probe, or the prior qualification of
    /// a pair whose claimed higher trial is pending or failed.
    fn qualified(&self, provider: &str, model: &str) -> bool {
        let probe = &self.status["profiles"][provider]["probe"][model];
        probe["ok"] == true
            || self
                .trials
                .get(provider)
                .is_some_and(|(trial, _)| trial == model)
            // T section 10.9: a pending same-level renewal recheck is not a
            // loss of qualification; a failed one is, and so is an entry
            // the miner cleared after an ordinary failure.
            || probe["request_id"].is_string()
                && probe["at"].is_null()
                && (self
                    .probe_claims
                    .get(provider)
                    .is_some_and(|claim| claim.recheck && claim.model == model)
                    || self
                        .rechecked
                        .contains(&(provider.to_owned(), model.to_owned())))
    }
    /// P8: an already published version cannot renew from its startup
    /// qualification. Use a completed fresh group of the exact pair, or a
    /// certified paid response of the pair kept after that signature.
    /// The timestamp is in milliseconds, whereas signed_at is chain seconds.
    fn revalidated(&self, provider: &str, model: &str, signed_at: u64, now: u64) -> bool {
        if self
            .served
            .get(&(model.to_owned(), provider.to_owned()))
            .is_some_and(|served| *served > signed_at && *served <= now)
        {
            return true;
        }
        let probe = &self.status["profiles"][provider]["probe"][model];
        probe["ok"] == true
            && probe["request_id"].is_string()
            && probe["at"].as_u64().is_some_and(|at| {
                // A completion in the same whole second does not prove that
                // it followed the previous signature.
                at / 1000 > signed_at && at / 1000 <= now
            })
    }
    /// P8: a version due for its half-lifetime renewal is not signed again
    /// until the pair shows current evidence after that version's signature.
    fn renewal_unproven(&self, provider: &str, model: &str, signed_at: u64, now: u64) -> bool {
        self.market.as_ref().is_some_and(|market| {
            now.saturating_sub(signed_at).saturating_mul(2) >= market.offer_lifetime_s as u64
        }) && !self.revalidated(provider, model, signed_at, now)
    }
    /// M P8: a new version of the pair waits for evidence after the base of
    /// its active version, or of the version that lapsed unproven.
    fn version_unproven(&self, state: &OfferState, provider: &str, model: &str, now: u64) -> bool {
        match (&state.active, state.lapsed) {
            (Some(active), _) => self.renewal_unproven(provider, model, active.proven, now),
            (None, Some(base)) => !self.revalidated(provider, model, base, now),
            (None, None) => false,
        }
    }
    /// T section 10.9: a pending or failed higher trial confers no capacity
    /// and takes none; a pass ends the trial, and a later failed group of
    /// the pair invalidates the prior qualification.
    fn follow_trials(&mut self) {
        let status = &self.status["profiles"];
        self.trials.retain(|provider, (model, group)| {
            let probe = &status[provider.as_str()]["probe"][model.as_str()];
            if probe.is_null() || probe["ok"] == true {
                return false;
            }
            if probe["at"].is_null() {
                return true;
            }
            group.get_or_insert_with(|| probe["request_id"].clone()) == &probe["request_id"]
        });
    }
    /// P7: a model of the accepted `config` whose book has no
    /// `tee.book.created` event.
    fn lacks_book(&self, model: &str) -> bool {
        !self.books_ready.contains(model) && self.configured(model)
    }
    /// P7, M K1: a model that the accepted `config` selects; no Parameters
    /// listing decides it (B13).
    fn configured(&self, model: &str) -> bool {
        self.config
            .as_ref()
            .is_some_and(|config| config.models.contains_key(model))
    }
    fn pending_attestation(&self, nonce: &[u8; 32], now: u64) -> bool {
        self.challenge_nonce.as_ref() == Some(nonce)
            && self.challenge_expires_at.is_some_and(|end| now < end)
    }
    /// P10: the event view's lag in milliseconds at the monotonic `mono_ms`.
    fn view_lag_ms(&self, mono_ms: u64) -> u64 {
        self.view_fresh_ms
            .map_or(u64::MAX, |fresh| mono_ms.saturating_sub(fresh))
    }
    /// P8: the event view's lag (P10) is at most the current `closing_s` (N2)
    /// less the inference request limit and the delivery margin.
    fn view_serves_new_deals(&self, mono_ms: u64) -> bool {
        self.market.as_ref().is_some_and(|m| {
            let served_s =
                u64::from(m.closing_s).saturating_sub(INFERENCE_LIMIT_S + DELIVERY_MARGIN_S);
            self.view_lag_ms(mono_ms) <= served_s.saturating_mul(1000)
        })
    }
}
impl Deal {
    fn state(&self) -> MutexGuard<'_, DealState> {
        lock(&self.state)
    }
}
impl DealState {
    /// P10: `n` is admitted. A number at most the highest admitted number
    /// less 1,024 is closed by that alone, so it leaves `used` (S1) and
    /// stays closed through `floor` should the highest be released.
    fn use_number(&mut self, n: u64) {
        use_number(&mut self.used, &mut self.floor, n);
    }
    /// B5: a deal exists once its stream contract emitted its first
    /// `tee.stream.funded`; its handover, also read on the request path
    /// (P10), comes only after that. A failed deploy never exists.
    fn exists(&self) -> bool {
        self.funding_count > 0 || self.handover
    }
    /// P10: `410 closed` without a handover, for a closing deal, a used `n`,
    /// an `n` at most the highest admitted number less 1,024, and an `n` at
    /// least 1,024 above the lowest admitted number that is running or whose
    /// certificate is not on chain yet (S1).
    fn closed_for(&self, n: u64) -> bool {
        let highest = self.used.last().copied().unwrap_or(0);
        n == 0
            || !self.handover
            || self.ending
            || self.ends_at.is_some()
            || self.used.contains(&n)
            || n <= self.floor
            || highest
                .checked_sub(REQUEST_WINDOW)
                .is_some_and(|below| n <= below)
            || self
                .pending
                .keys()
                .next()
                .is_some_and(|lowest| n.saturating_sub(*lowest) >= REQUEST_WINDOW)
    }
    /// A handover, funding or closing event of this deal (P10).
    fn apply(&mut self, event: &Event) -> Result<(), SellerError> {
        // P10: an event of another form than its rule fixes has null data.
        if event.data.is_null() {
            return Err(SellerError::malformed());
        }
        match event.name.as_str() {
            "tee.stream.handover" => {
                self.handover = true;
                // P16: a handover that this start did not send was made
                // before it, perhaps with an earlier address.
                if !self.handover_sent {
                    self.address_due = true;
                }
            }
            "tee.stream.funded" => {
                // G8: the money counts through the stream's native balance.
                amount(&event.data, "amount")?;
                let count = self
                    .funding_count
                    .checked_add(1)
                    .ok_or_else(SellerError::malformed)?;
                self.funding_count = count;
                self.last_activity = self.last_activity.max(event.block_time);
                if self.ends_at.is_none() {
                    self.close_sent = false;
                }
            }
            "tee.stream.closing" if self.ends_at.is_none() => {
                self.ends_at = Some(number(&event.data, "ends_at")?);
            }
            _ => {}
        }
        Ok(())
    }
    /// P16: the latest signed handover is sent.
    fn handed_over(&mut self) {
        self.handover_sent = true;
        self.address_due = false;
        self.address_asked = false;
    }
    /// P3: the kept certificates of this deal wait for their send again;
    /// one with the nonce of an earlier send comes with that nonce (P10).
    fn resume(&mut self, invoice_report: u128) -> Vec<(WalletCall, Option<u64>)> {
        let mut calls = Vec::new();
        for (n, unsent) in &self.unsent {
            if self.closed.contains(n) || self.pending.contains_key(n) {
                continue;
            }
            use_number(&mut self.used, &mut self.floor, *n);
            self.pending.insert(
                *n,
                Pending {
                    cost: unsent.cost.saturating_add(invoice_report),
                    submitted: true,
                    extra: false,
                    delivered: false,
                },
            );
            calls.push((unsent.call.clone(), unsent.nonce));
        }
        calls
    }
}

/// P13: the guest clock, the system `CLOCK_REALTIME` that the miner in the
/// same TEE also reads. Only the seller program sets it.
pub trait GuestClock: Send + Sync {
    /// The guest clock in Unix milliseconds.
    fn now_ms(&self) -> u64;
    /// Sets the guest clock to `ms`; `false` when it is not set.
    fn set_ms(&self, ms: u64) -> bool;
    /// P10: the guest kernel's monotonic clock in milliseconds, which no one
    /// sets; only its differences count.
    fn monotonic_ms(&self) -> u64 {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis() as u64
    }
}

/// The production guest clock: `clock_settime(CLOCK_REALTIME)`.
pub struct SystemClock;
impl GuestClock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u64::MAX as u128) as u64
    }
    fn set_ms(&self, ms: u64) -> bool {
        let Ok(tv_sec) = libc::time_t::try_from(ms / 1000) else {
            return false;
        };
        let time = libc::timespec {
            tv_sec,
            tv_nsec: ((ms % 1000) * 1_000_000) as libc::c_long,
        };
        // SAFETY: `time` is a valid `timespec` that outlives the call.
        unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &time) == 0 }
    }
}

/// P8: a `GET /v1/status` read and the requests of each profile whose head
/// the miner answered before it began.
pub(crate) struct StatusRead {
    sequence: u64,
    answered: BTreeMap<String, u64>,
}

/// The seller program's state, shared by all its tasks (P18). No lock is
/// shared by all deals: a request reads whether the guest clock is set, the event view and
/// the registration from atomics, finds its deal in `directory`, changes
/// only that deal's state under its lock, and counts its slot in an atomic.
///
/// Lock order: a task that holds one of these locks takes only locks later
/// in this list, so no two tasks wait for each other: `offer_view`, `program`, `directory`,
/// one book of `offers`, the `state` of one deal, `seen`, `queued`. No lock
/// is held across a wait.
pub(crate) struct Shared {
    pub(crate) identities: Identities,
    fees: Fees,
    known: RwLock<Known>,
    /// P8: offer decisions read complete book executions from the event view.
    offer_view: RwLock<()>,
    program: Mutex<Program>,
    /// P10, P13: `Program::clock_set`.
    clock_set: AtomicBool,
    /// P10: `Program::view_fresh_ms`, `u64::MAX` without one.
    view_fresh: AtomicU64,
    /// P10: the registration's `expires_at`, 0 without one.
    registered_until: AtomicU64,
    /// T §10.6: `slots.max` of the accepted status, the miner's C_local.
    slots_max: AtomicU64,
    /// T §10.6: `slots.connections` of the accepted status, the buyer socket
    /// allowance within the CVM's measured connection budget.
    connections_max: AtomicU64,
    /// T §10.6: the bytes reserved now in `body_budget`: buyer request
    /// bodies and the key index that admission parses them with.
    pub(crate) bodies: Arc<AtomicUsize>,
    directory: RwLock<Directory>,
    /// P8, P10: the unpromised local pool of additional parallel requests.
    pool: Mutex<Pool>,
    seen: Mutex<BTreeSet<Vec<u8>>>,
    queued: Mutex<Vec<Action>>,
    state_dirty: AtomicBool,
    /// T §15: the miner refused the last stored state with `413 too_large`.
    state_refused: AtomicBool,
    /// M P10: the requests holding seller terminal-record space, admitted
    /// (pending) or kept unsent, at most `RECORDS` (T §17).
    records: AtomicUsize,
}

/// The seller program's state with one owner; `Runtime` shares it among
/// its tasks. The façade's guest clock is in memory: its caller states the
/// guest clock at each chain read.
pub struct Seller(pub(crate) Shared, MemoryClock);

/// The façade's guest clock in Unix milliseconds and its monotonic clock.
#[derive(Default)]
pub(crate) struct MemoryClock(AtomicU64, AtomicU64);
impl GuestClock for MemoryClock {
    fn now_ms(&self) -> u64 {
        self.0.load(SeqCst)
    }
    fn set_ms(&self, ms: u64) -> bool {
        self.0.store(ms, SeqCst);
        true
    }
    fn monotonic_ms(&self) -> u64 {
        self.1.load(SeqCst)
    }
}

impl Seller {
    /// P1: what the seller sells comes only from its accepted `config` and
    /// the miner's status, never from a profile file.
    pub fn new(identities: Identities, fees: Fees) -> Result<Self, String> {
        Shared::new(identities, fees).map(|shared| Self(shared, MemoryClock::default()))
    }
    pub fn configure(&mut self, bytes: &[u8]) -> Result<(), SellerError> {
        self.0.configure(bytes).map(|_| ())
    }
    /// K4, T §15: the exact public executable `wasm` of a verifier of the
    /// approved release, available before owner binding; `false` when it
    /// holds no valid opening.
    pub fn verifier_executable(&mut self, wasm: &[u8]) -> bool {
        self.0.verifier_executable(wasm)
    }
    pub fn update_status(&mut self, status: Value) -> Result<(), SellerError> {
        self.0.update_status(status)
    }
    /// P10: the façade's monotonic clock reads `ms` from now on.
    pub fn set_monotonic_ms(&mut self, ms: u64) {
        self.1 .1.store(ms, SeqCst);
    }
    fn mono(&self) -> u64 {
        self.1.monotonic_ms()
    }
    /// P13: a chain read with its newest block's time in milliseconds, while
    /// the guest clock reads `guest_ms`.
    pub fn check_clock(&mut self, guest_ms: u64, block_time_ms: u64) -> Result<(), SellerError> {
        self.1 .0.store(guest_ms, SeqCst);
        self.0.check_clock(block_time_ms, &self.1)
    }
    pub fn observe(&mut self, event: Event) -> Result<(), SellerError> {
        self.0.observe(event)
    }
    /// G8, X1: the stream's native balance read after the latest event view.
    pub fn stream_balance(&mut self, stream: [u8; 64], balance: Option<u128>) {
        self.0.stream_balance(&stream, balance)
    }
    pub fn apply_read(
        &mut self,
        guest_ms: u64,
        block_time_ms: u64,
        events: Vec<Event>,
    ) -> Result<(), SellerError> {
        self.1 .0.store(guest_ms, SeqCst);
        self.0.apply_read(block_time_ms, events, &self.1)
    }
    /// The guest time of the last chain read: the façade's uses of the
    /// clock act at it.
    fn now(&self) -> u64 {
        self.0.program().now()
    }
    /// P10 at the guest time of the last chain read.
    pub fn admit(&self, request: BuyerRequest) -> Result<Admission, SellerError> {
        self.0.admit(request, self.now(), self.mono())
    }
    pub fn finish(
        &self,
        admission: &Admission,
        certificate: Option<Value>,
        certified: bool,
    ) -> Result<Vec<WalletCall>, SellerError> {
        self.0.finish(admission, certificate, certified, None)
    }
    pub fn handover_signed(&mut self, stream: [u8; 64], reply: Value) -> Result<(), SellerError> {
        self.0
            .handover_signed(stream, reply, self.0.address_changes())
    }
    pub fn take_state(&mut self) -> Option<Value> {
        self.0.take_state()
    }
    pub fn sent(&mut self, call: &WalletCall) {
        self.0.sent(call)
    }
    /// P19: the call goes out with this ingress nonce (W1).
    pub fn flight_sent(&mut self, call: &WalletCall, nonce: u64) {
        self.0.record_flight(&mut self.0.program(), call, nonce);
    }
    pub fn dropped(&mut self, call: &WalletCall) {
        self.0.dropped(call)
    }
    pub fn restore_state(&mut self, state: &Value) -> Result<(), SellerError> {
        self.0.restore_state(state)
    }
    pub fn attested(&mut self, report: Value) -> Result<(), SellerError> {
        self.0.attested(report, self.now())
    }
    pub fn signed_offer(&mut self, model: &str, reply: Value) -> Result<(), SellerError> {
        self.0.signed_offer(model, reply, self.now(), self.mono())
    }
    /// Run the normal reporting turn after the initial socket acknowledgement.
    pub fn capacity_turn(&mut self, seq: u64) -> Value {
        let first = self.0.sale_capacity(seq);
        self.0.capacity_applied(seq, first.clone());
        self.tick()
            .into_iter()
            .find_map(|action| match action {
                Action::SaleCapacity { body } => Some(body),
                _ => None,
            })
            .unwrap_or(first)
    }

    pub fn tick(&mut self) -> Vec<Action> {
        self.0.tick(self.now(), self.mono())
    }
    pub fn call_allowed(&self, call: &WalletCall) -> bool {
        self.0.call_allowed(call, self.now(), self.mono())
    }
}

impl Shared {
    /// M P10: request `n` of `state` no longer holds terminal-record space
    /// unless its record is kept unsent.
    fn release(&self, state: &DealState, n: u64) {
        if !state.unsent.contains_key(&n) {
            self.records.fetch_sub(1, SeqCst);
        }
    }
    /// K4, T §15: keeps the opening of `wasm` by its BLAKE3 code hash and
    /// opens the current selection of that code.
    pub(crate) fn verifier_executable(&self, wasm: &[u8]) -> bool {
        let code_hash = *blake3::hash(wasm).as_bytes();
        let Some(opening) = policy_opening(wasm, &code_hash) else {
            return false;
        };
        let platform = &self.identities.platform;
        let mut program = self.program();
        if matches!(program.selection, Some((_, selected, None)) if selected == code_hash) {
            let opened = program.open(Some(opening.clone()), platform);
            if let Some((_, _, slot)) = &mut program.selection {
                *slot = opened;
            }
            program.admitted_due = true;
        }
        program.openings.insert(code_hash, opening);
        true
    }
    fn new(identities: Identities, fees: Fees) -> Result<Self, String> {
        if fees.deploy.checked_add(fees.work).is_none() {
            return Err("invalid seller release inputs".into());
        }
        Ok(Self {
            identities,
            fees,
            known: RwLock::default(),
            offer_view: RwLock::default(),
            program: Mutex::new(Program {
                config: None,
                address_changes: 0,
                unreadable_books: BTreeSet::new(),
                status: Value::Null,
                counted: BTreeMap::new(),
                status_read_sequence: 0,
                status_accepted: 0,
                registration: None,
                tuning: None,
                market: None,
                books_ready: BTreeSet::new(),
                books_checking: BTreeSet::new(),
                books_funded: BTreeSet::new(),
                books_deploying: BTreeMap::new(),
                admitted: VecDeque::new(),
                measurements: BTreeMap::new(),
                added: BTreeMap::new(),
                critical: BTreeSet::new(),
                selection: None,
                openings: BTreeMap::new(),
                first_registered: BTreeMap::new(),
                retiring: BTreeSet::new(),
                ending: false,
                accepted_critical_at: 0,
                admitted_sent: None,
                admitted_due: true,
                guest_ms: 0,
                clock_started: false,
                clock_set: false,
                newest_block_ms: None,
                view_block_ms: None,
                view_fresh_ms: None,
                challenge_at: None,
                challenge_nonce: None,
                challenge_expires_at: None,
                challenge_s: tee_market_api::CHALLENGE_LIFETIME_S,
                pending_verification: None,
                hardware: None,
                machine: None,
                used: None,
                flights: BTreeMap::new(),
                unpaid_at: None,
                hold: None,
                config_since: false,
                policy_since: false,
                capacity_seq: None,
                capacity_sent: None,
                probe_claims: BTreeMap::new(),
                claimed_after: BTreeMap::new(),
                trials: BTreeMap::new(),
                last_probe_provider: None,
                probe_refresh_after: None,
                rechecked: BTreeSet::new(),
                served: BTreeMap::new(),
                probes_reconciled: false,
            }),
            clock_set: AtomicBool::new(false),
            view_fresh: AtomicU64::new(u64::MAX),
            registered_until: AtomicU64::new(0),
            slots_max: AtomicU64::new(0),
            connections_max: AtomicU64::new(0),
            bodies: Arc::new(AtomicUsize::new(0)),
            directory: RwLock::default(),
            pool: Mutex::default(),
            seen: Mutex::default(),
            queued: Mutex::default(),
            state_dirty: AtomicBool::new(false),
            state_refused: AtomicBool::new(false),
            records: AtomicUsize::new(0),
        })
    }

    /// M §5.1, G12, X6: SHA-256 of the exact 113-byte encoding of the wallet's current
    /// registration; none without one or with a platform name that is not canonical. The X6
    /// signed identities read it.
    #[allow(dead_code)]
    pub(crate) fn registration_sha256(&self) -> Option<[u8; 32]> {
        self.program().registration.as_ref()?.sha256()
    }

    pub(crate) fn protected_authority(
        &self,
        now: u64,
        mono_ms: u64,
    ) -> Option<(AppraisalTime, [u8; 32])> {
        let program = self.program();
        let time = self.protected_time_for(&program, now, mono_ms)?;
        Some((time, program.registration.as_ref()?.sha256()?))
    }

    fn protected_time_for(
        &self,
        program: &Program,
        now: u64,
        mono_ms: u64,
    ) -> Option<AppraisalTime> {
        if !program.clock_set || program.ending || !program.view_serves_new_deals(mono_ms) {
            return None;
        }
        let block_time = program.newest_block_ms? / 1000;
        let chain_time = now.max(block_time);
        let registration = program.registration.as_ref()?;
        if registration.miner_pubkey != self.identities.miner
            || registration.tls_spki_sha256 != self.identities.tls_spki_sha256
            || registration.issued_at > block_time
            || registration.expires_at <= chain_time
        {
            return None;
        }
        let release_id = hex::encode(registration.release_id);
        let release = program
            .admitted
            .iter()
            .find(|r| r["release_id"] == release_id)?;
        if release["retire_at"]
            .as_u64()
            .is_some_and(|at| at <= chain_time)
        {
            return None;
        }
        let measurements_sha256 =
            decode_hex::<32>(release["measurements_sha256"].as_str()?).ok()?;
        if Sha256::digest(program.measurements.get(&registration.release_id)?)[..]
            != measurements_sha256
        {
            return None;
        }
        let policy_selection = match &program.selection {
            Some((selection, _, Some(_))) => *selection,
            Some((_, _, None)) => return None,
            None => [0; 32],
        };
        Some(AppraisalTime {
            chain_time,
            policy_selection,
            policy_effective_at: program
                .critical
                .range(..=chain_time)
                .next_back()
                .copied()
                .unwrap_or(0),
            release_id: registration.release_id,
            measurements_sha256,
        })
    }

    fn protected_offer_current(
        &self,
        offer: &ProtectedOffer,
        program: &Program,
        now: u64,
        mono_ms: u64,
    ) -> bool {
        self.protected_time_for(program, now, mono_ms)
            .is_some_and(|time| {
                time.same_authority(offer.time)
                    && time.chain_time < offer.valid_until
                    && program.registration.as_ref().and_then(Registration::sha256)
                        == Some(offer.registration)
            })
    }
    fn program(&self) -> MutexGuard<'_, Program> {
        lock(&self.program)
    }
    fn directory(&self) -> RwLockReadGuard<'_, Directory> {
        self.directory.read().unwrap_or_else(|e| e.into_inner())
    }
    fn directory_mut(&self) -> RwLockWriteGuard<'_, Directory> {
        self.directory.write().unwrap_or_else(|e| e.into_inner())
    }
    fn known(&self) -> RwLockReadGuard<'_, Known> {
        self.known.read().unwrap_or_else(|e| e.into_inner())
    }
    /// M G12: the endpoint whose SHA-256 is the compact reference `digest`,
    /// of a `config` of this start; the seller offers no other endpoint. A
    /// pair no longer configured counts, so its offer is still withdrawn (P3);
    /// an endpoint of no such `config` is kept by its reference.
    fn provider_of(&self, digest: &[u8; 32]) -> String {
        self.known()
            .admissions
            .keys()
            .find(|url| provider_digest(url) == *digest)
            .cloned()
            .unwrap_or_else(|| unnamed(digest))
    }
    fn book_offers(&self, model: &str) -> Option<BookOffers> {
        self.known().offers.get(model).cloned()
    }
    /// The offers of every known book.
    fn all_offers(&self) -> Vec<(String, BookOffers)> {
        let known = self.known();
        known
            .offers
            .iter()
            .map(|(model, offers)| (model.clone(), offers.clone()))
            .collect()
    }
    /// M K1: the book of a known model.
    fn book(&self, model: &str) -> [u8; 64] {
        self.known().books[model]
    }
    /// P3, P17: `book`, the K1 book of the model with SHA-256 `hash`, which no
    /// `config` of this start selects, is known under its unnamed model.
    fn unnamed_book(&self, book: [u8; 64], hash: &[u8; 32]) -> String {
        let model = unnamed(hash);
        let mut known = self.known.write().unwrap_or_else(|e| e.into_inner());
        known.books.insert(model.clone(), book);
        known.offers.entry(model.clone()).or_default();
        model
    }
    /// P10: whether the accepted `config` sells this pair.
    fn sells(&self, model: &str, provider: &str) -> bool {
        self.known()
            .pairs
            .contains(&(model.to_owned(), provider.to_owned()))
    }
    fn providers(&self) -> Vec<String> {
        self.known().admissions.keys().cloned().collect()
    }
    fn admission_count(&self, provider: &str) -> u64 {
        self.known()
            .admissions
            .get(provider)
            .map_or(0, |count| count.load(SeqCst))
    }
    /// P1, P2, P3: the pairs of an accepted `config`; its new models get
    /// their K1 books, which the event view then follows. A model without a
    /// book address is not sold.
    fn know(&self, config: &Config) -> Vec<[u8; 64]> {
        let mut added = Vec::new();
        let mut known = self.known.write().unwrap_or_else(|e| e.into_inner());
        let Known {
            pairs,
            books,
            offers,
            admissions,
            answers,
        } = &mut *known;
        pairs.clear();
        let mut named = Vec::new();
        for (model, endpoints) in &config.models {
            if !books.contains_key(model) {
                let hash = Sha256::digest(model.as_bytes()).into();
                // P3: a book read before under its unnamed model.
                let kept_as = unnamed(&hash);
                if let Some(book) = books.remove(&kept_as) {
                    books.insert(model.clone(), book);
                    let kept = offers.remove(&kept_as).unwrap_or_default();
                    offers.insert(model.clone(), kept);
                    named.push((kept_as, model.clone()));
                } else {
                    let Some(book) = (self.identities.book)(&hash) else {
                        continue;
                    };
                    books.insert(model.clone(), book);
                    added.push(book);
                }
            }
            for provider in endpoints.keys() {
                pairs.insert((model.clone(), provider.clone()));
                admissions.entry(provider.clone()).or_default();
                answers.entry(provider.clone()).or_default();
            }
            offers.entry(model.clone()).or_default();
        }
        let all: Vec<_> = offers.values().cloned().collect();
        let offers: Vec<_> = pairs
            .iter()
            .map(|(model, provider)| (offers[model].clone(), provider.clone()))
            .collect();
        drop(known);
        // P3: the offers kept under the reference of an endpoint that this
        // `config` names.
        for states in all {
            let mut states = lock(&states);
            for provider in config.models.values().flat_map(BTreeMap::keys) {
                if let Some(state) = states.remove(&unnamed(&provider_digest(provider))) {
                    states.entry(provider.clone()).or_insert(state);
                }
            }
        }
        // P8: each new pair starts with its own withdraw at the start.
        for (states, provider) in offers {
            lock(&states).entry(provider).or_default();
        }
        let mut program = self.program();
        for (kept_as, model) in named {
            if program.books_ready.remove(&kept_as) {
                program.books_ready.insert(model.clone());
            }
            if program.books_checking.remove(&kept_as) {
                program.books_checking.insert(model);
            }
        }
        for flight in program.flights.values_mut() {
            self.name_withdraw(&mut flight.call);
        }
        added
    }
    /// P3: a `withdraw` made under the digest of an endpoint that a `config`
    /// of this start names is that endpoint's, as its offers are.
    fn name_withdraw(&self, call: &mut WalletCall) {
        let digest = (call.method == "withdraw")
            .then(|| call.provider())
            .flatten()
            .and_then(|provider| provider.strip_prefix(UNNAMED))
            .and_then(|digest| decode_hex::<32>(digest).ok());
        if let Some(digest) = digest {
            call.body["provider"] = json!(self.provider_of(&digest));
        }
    }
    fn seen(&self) -> MutexGuard<'_, BTreeSet<Vec<u8>>> {
        lock(&self.seen)
    }
    fn queued(&self) -> MutexGuard<'_, Vec<Action>> {
        lock(&self.queued)
    }
    fn deal(&self, address: &[u8; 64]) -> Option<Arc<Deal>> {
        self.directory().deals.get(address).cloned()
    }
    fn dirty(&self) {
        self.state_dirty.store(true, SeqCst);
    }
    /// T §15, P10: while the miner refuses the state with `413 too_large`, no
    /// new request is admitted and an added certificate stores nothing; a
    /// stored state admits requests again.
    pub(crate) fn state_refused(&self, refused: bool) {
        self.state_refused.store(refused, SeqCst);
    }
    /// T §6.1, §9.1: the miner's last read status says that it seals.
    fn sealing(&self) -> bool {
        self.program().status["sealed"] == true
    }
    /// M P10, T §10.7: a sealing miner refused the state with `413`, so no
    /// invoice or refusal goes out until a store succeeds.
    pub(crate) fn withholding(&self) -> bool {
        self.state_refused.load(SeqCst) && self.sealing()
    }
    pub(crate) fn retry_state(&self) {
        self.dirty();
    }
    /// M P10, P19: on a sealing miner the kept certificate of `call` records
    /// the ingress nonce of its next send, which a store keeps before that
    /// send; false when nothing is to be stored first.
    pub(crate) fn record_nonce(&self, call: &WalletCall, nonce: u64) -> bool {
        if !matches!(call.method.as_str(), "invoice" | "refusal") || !self.sealing() {
            return false;
        }
        let Some(n) = call.body["n"].as_u64() else {
            return false;
        };
        let Some(deal) = self.deal(&call.to) else {
            return false;
        };
        let mut state = deal.state();
        let Some(unsent) = state
            .unsent
            .get_mut(&n)
            .filter(|u| u.call.method == call.method && u.call.body == call.body)
        else {
            return false;
        };
        unsent.nonce = Some(nonce);
        drop(state);
        self.dirty();
        true
    }

    /// T §9.1: the `sale_capacity` observation of the applied `config` of
    /// sequence `seq`, with the P8 counts of each pair.
    pub(crate) fn sale_capacity(&self, seq: u64) -> Value {
        let _view = self.offer_view.read().unwrap_or_else(|e| e.into_inner());
        let program = self.program();
        let reservations = self.reservations(&program);
        observation(&program, &reservations, seq)
    }
    /// T §9.1: the miner accepted the observation of sequence `seq`; later
    /// changes of the counts go to it from `tick`.
    pub(crate) fn capacity_applied(&self, seq: u64, observation: Value) {
        let mut program = self.program();
        program.capacity_seq = Some(seq);
        program.capacity_sent = Some(observation);
    }
    /// T §9.1: `body` is still the observation to send.
    pub(crate) fn capacity_latest(&self, body: &Value) -> bool {
        self.program().capacity_sent.as_ref() == Some(body)
    }
    /// Market P2, T §9.4: the shared validator on the bytes the miner core
    /// accepted; the seller applies that result and makes no membership
    /// decision: a pair without a usable grant, discovery or qualification
    /// in the miner's status stays unsold.
    /// P7: only the books of the models that a valid `config` selects,
    /// before the start applies its events; `configure` installs it.
    pub(crate) fn know_books(&self, bytes: &[u8]) -> Vec<[u8; 64]> {
        seller_config::validate(bytes).map_or_else(|_| Vec::new(), |config| self.know(&config))
    }
    pub(crate) fn configure(&self, bytes: &[u8]) -> Result<Vec<[u8; 64]>, SellerError> {
        let config = seller_config::validate(bytes).map_err(|_| SellerError::malformed())?;
        let books = self.know(&config);
        let mut program = self.program();
        let moved = program
            .config
            .as_ref()
            .is_some_and(|previous| previous.address != config.address);
        program.config = Some(config);
        program.capacity_seq = None;
        program.claimed_after.clear();
        // P4, P19: the next `config` releases a `verify` refused for its collateral or `cache_key`.
        program.config_since = true;
        program.hold.take_if(|hold| matches!(hold, Hold::Config));
        if moved {
            program.address_changes += 1;
            self.hand_over_again();
        }
        Ok(books)
    }
    /// P2, P16: the `address` changed: `tick` asks for a new handover of each
    /// deal handed over earlier; a first one that waits for its send is asked
    /// for again.
    fn hand_over_again(&self) {
        for (stream, deal) in &self.directory().deals {
            let mut state = deal.state();
            let signed = state.handover_signed.take().is_some();
            if state.handover || state.handover_sent {
                state.address_due = true;
                state.address_asked = false;
            } else if signed {
                self.queued().push(Action::Handover {
                    stream: *stream,
                    buyer_box_pubkey: deal.buyer_box,
                });
            }
        }
    }
    /// P16: the changes of `address` so far, read before `POST /v1/handover`.
    pub(crate) fn address_changes(&self) -> u64 {
        self.program().address_changes
    }

    fn valid_status(&self, status: &Value) -> Result<(), SellerError> {
        if decode_hex::<32>(text(status, "key_manifest", "sign")?)? != self.identities.miner
            || !status["slots"].is_object()
            || !status["profiles"].is_object()
        {
            return Err(SellerError::not_ready());
        }
        Ok(())
    }
    /// P8: the requests admitted for each profile so far.
    fn admitted(&self) -> BTreeMap<String, u64> {
        self.known()
            .admissions
            .iter()
            .map(|(profile, count)| (profile.clone(), count.load(SeqCst)))
            .collect()
    }
    /// P8: the miner answered the head of a request of `profile`, or its
    /// relay to the miner ended without an answer.
    pub(crate) fn head_answered(&self, profile: &str) {
        if let Some(count) = self.known().answers.get(profile) {
            count.fetch_add(1, SeqCst);
        }
    }
    fn answered(&self) -> BTreeMap<String, u64> {
        self.known()
            .answers
            .iter()
            .map(|(profile, count)| (profile.clone(), count.load(SeqCst)))
            .collect()
    }
    /// A status that counts every request admitted so far.
    fn update_status(&self, status: Value) -> Result<(), SellerError> {
        self.valid_status(&status)?;
        let mut program = self.program();
        program.counted = self.admitted();
        self.store_budgets(&status);
        program.status = status;
        program.follow_trials();
        // T section 10.9: a probe or group still running shows no end time.
        let running = program.status["profiles"]
            .as_object()
            .is_some_and(|profiles| {
                profiles.values().any(|profile| {
                    profile["probe"].as_object().is_some_and(|probes| {
                        probes
                            .values()
                            .any(|probe| probe.get("at") == Some(&Value::Null))
                    })
                })
            });
        program.probes_reconciled |= !running;
        // P8, P10: the pool of additional requests follows the new limits.
        self.set_pool(&program, &self.reservations(&program));
        // The synchronous status installation is itself a fresh observation.
        program.status_read_sequence = program
            .status_read_sequence
            .checked_add(1)
            .ok_or_else(SellerError::not_ready)?;
        program.status_accepted = program.status_read_sequence;
        program.probe_refresh_after = None;
        program.rechecked.clear();
        Ok(())
    }
    pub(crate) fn begin_status_read(&self) -> Result<StatusRead, SellerError> {
        let mut program = self.program();
        let sequence = program
            .status_read_sequence
            .checked_add(1)
            .ok_or_else(SellerError::not_ready)?;
        program.status_read_sequence = sequence;
        Ok(StatusRead {
            sequence,
            answered: self.answered(),
        })
    }
    /// P8: a read replaces the local slot estimate unless a newer read did,
    /// or the miner answered a request's head after it began. A request
    /// counts against the free slots from its admission until a read that
    /// began after the miner answered its head.
    pub(crate) fn update_status_from_read(
        &self,
        read: StatusRead,
        status: Value,
    ) -> Result<(), SellerError> {
        let mut program = self.program();
        if read.sequence <= program.status_accepted || read.answered != self.answered() {
            return Ok(());
        }
        self.valid_status(&status)?;
        program.counted = read.answered;
        self.store_budgets(&status);
        program.status = status;
        program.follow_trials();
        // T section 10.9: a probe or group still running shows no end time.
        let running = program.status["profiles"]
            .as_object()
            .is_some_and(|profiles| {
                profiles.values().any(|profile| {
                    profile["probe"].as_object().is_some_and(|probes| {
                        probes
                            .values()
                            .any(|probe| probe.get("at") == Some(&Value::Null))
                    })
                })
            });
        program.probes_reconciled |= !running;
        // P8, P10: the pool of additional requests follows the new limits.
        self.set_pool(&program, &self.reservations(&program));
        program.status_accepted = read.sequence;
        if program
            .probe_refresh_after
            .is_some_and(|after| read.sequence > after)
        {
            program.probe_refresh_after = None;
            program.rechecked.clear();
        }
        Ok(())
    }

    /// P10, P13, P18: whether the guest clock is set, the event view and
    /// the registration as requests read them, without a lock.
    fn publish(&self, program: &Program) {
        self.clock_set.store(program.clock_set, SeqCst);
        self.view_fresh
            .store(program.view_fresh_ms.unwrap_or(u64::MAX), SeqCst);
        self.registered_until.store(
            program.registration.as_ref().map_or(0, |r| r.expires_at),
            SeqCst,
        );
    }
    /// T §10.6: C_local and the buyer socket allowance of an accepted status.
    fn store_budgets(&self, status: &Value) {
        let slots = &status["slots"];
        self.slots_max
            .store(slots["max"].as_u64().unwrap_or(0), SeqCst);
        self.connections_max
            .store(slots["connections"].as_u64().unwrap_or(0), SeqCst);
    }
    /// T §10.6: the buyer sockets the seller program may hold at once, from
    /// accept until close, read without a lock; zero before an accepted status.
    pub(crate) fn connection_budget(&self) -> usize {
        usize::try_from(self.connections_max.load(SeqCst)).unwrap_or(usize::MAX)
    }
    /// T §10.6, P9: the bytes of buyer request bodies the seller program may
    /// hold at once: one body bound for each request of the miner's C_local,
    /// read without a lock.
    pub(crate) fn body_budget(&self) -> usize {
        usize::try_from(self.slots_max.load(SeqCst))
            .unwrap_or(usize::MAX)
            .saturating_mul(REQUEST_BODY)
    }
    /// P10: the guest clock is set and at the guest time `now` the
    /// registration is valid.
    fn ready(&self, now: u64) -> bool {
        self.clock_set.load(SeqCst) && self.registered_until.load(SeqCst) > now
    }
    /// P8: the event view's lag (P10) at the monotonic `mono_ms` is within
    /// the bound at which no `sell` is sent.
    pub(crate) fn view_serves_new_deals(&self, mono_ms: u64) -> bool {
        self.program().view_serves_new_deals(mono_ms)
    }
    /// P10: the event view's lag in milliseconds at the monotonic `mono_ms`.
    fn view_lag_ms(&self, mono_ms: u64) -> u64 {
        match self.view_fresh.load(SeqCst) {
            u64::MAX => u64::MAX,
            fresh => mono_ms.saturating_sub(fresh),
        }
    }
    /// P13: a chain read whose newest block's time is `block_time_ms` sets
    /// the guest clock to it at the first read and whenever that block is
    /// later than the guest clock; it never sets the clock back. The clock is
    /// read under the program lock, so a concurrent chain read never sets it
    /// back. Only a successful setting ends a failed one; until then the read
    /// gives `not_ready`. An event view read (`view`) that brings a block
    /// newer than every block of its earlier reads restarts the view's lag on
    /// the monotonic clock (P10).
    fn check(
        &self,
        program: &mut Program,
        block_time_ms: u64,
        clock: &dyn GuestClock,
        view: bool,
    ) -> Result<(), SellerError> {
        let mut guest_ms = clock.now_ms();
        let mut set = program.clock_set;
        if !program.clock_started || block_time_ms > guest_ms {
            set = clock.set_ms(block_time_ms);
            if set {
                guest_ms = block_time_ms;
                program.clock_started = true;
            }
        }
        program.clock_set = set;
        program.guest_ms = guest_ms;
        if view
            && program
                .view_block_ms
                .is_none_or(|newest| block_time_ms > newest)
        {
            program.view_block_ms = Some(block_time_ms);
            program.view_fresh_ms = Some(clock.monotonic_ms());
        }
        self.publish(program);
        if !set {
            return Err(SellerError::not_ready());
        }
        // T §10.13, P17: each ordinary successful observation refreshes the
        // miner's installed decision, even if unchanged.
        program.admitted_due = true;
        program.newest_block_ms = program.newest_block_ms.max(Some(block_time_ms));
        self.expire_challenge(program);
        Ok(())
    }
    fn check_clock(&self, block_time_ms: u64, clock: &dyn GuestClock) -> Result<(), SellerError> {
        self.check(&mut self.program(), block_time_ms, clock, true)
    }
    /// P13: the start's chain read set the guest clock before this state
    /// existed (`Runtime::start`), so the guest clock is set and a later read
    /// never sets it back. P10: the event view's lag runs from the start's
    /// reads in `view`, stamped when they arrived. P13, P17: the chain time
    /// is that of the newest block of those reads, which never goes back.
    pub(crate) fn clock_started(&self, view: &Shared) {
        let (block, fresh, newest) = {
            let view = view.program();
            (view.view_block_ms, view.view_fresh_ms, view.newest_block_ms)
        };
        let mut program = self.program();
        program.clock_started = true;
        program.clock_set = true;
        program.view_block_ms = block;
        program.view_fresh_ms = fresh;
        program.newest_block_ms = program.newest_block_ms.max(newest);
    }
    /// P10: a deal is read from the chain once until its handover is seen.
    pub(crate) fn knows_handover(&self, address: &[u8; 64]) -> bool {
        self.deal(address).is_some_and(|deal| deal.state().handover)
    }
    /// P16: the deal is this seller's and has no handover yet, also when it
    /// is closing; a later one (P2) only while the deal is not closing.
    pub(crate) fn needs_handover(&self, address: &[u8; 64]) -> bool {
        self.deal(address).is_some_and(|deal| {
            let state = deal.state();
            if state.address_due {
                return state.ends_at.is_none();
            }
            !state.handover
        })
    }
    /// P16: this deal needs no handover now; `tick` asks for a later one
    /// again when its conditions hold.
    pub(crate) fn handover_skipped(&self, address: &[u8; 64]) {
        if let Some(deal) = self.deal(address) {
            deal.state().address_asked = false;
        }
    }
    pub(crate) fn pending_offer(&self, model: &str, body: &Value) -> bool {
        let program = self.program();
        let Some(offers) = self.book_offers(model) else {
            return false;
        };
        let mut offers = lock(&offers);
        let Some(offer) = body["provider"]
            .as_str()
            .and_then(|provider| offers.get_mut(provider))
            .filter(|offer| offer.pending.as_ref() == Some(body))
        else {
            return false;
        };
        let provider = body["provider"].as_str().unwrap_or_default();
        if program.sell_in_flight(&self.book(model), provider) {
            offer.pending = None;
            return false;
        }
        true
    }
    /// B §2: the completed interval of the original offer named in this renewal.
    pub(crate) fn idle_boost_interval(
        &self,
        model: &str,
        body: &Value,
    ) -> Option<([u8; 32], u64, u64)> {
        let provider = body["provider"].as_str()?;
        let previous = body["boost_previous_signed_at"].as_u64()?;
        let through = body["boost_through"].as_u64()?;
        let offers = self.book_offers(model)?;
        let offers = lock(&offers);
        let offer = offers.get(provider)?;
        let stored = offer.stored?;
        (offer.idle && stored.signed_at == previous && stored.block_time < through)
            .then(|| (provider_digest(provider), stored.block_time, through))
    }
    /// P17: this body is still the latest the seller program has sent and,
    /// at its sending, still the body the event view gives; otherwise the
    /// next tick builds the body anew.
    pub(crate) fn admitted_latest(&self, body: &Value) -> bool {
        let mut program = self.program();
        if program.admitted_sent.as_ref() != Some(body) {
            return false;
        }
        let current = self
            .admitted_body(&program)
            .unwrap_or_else(release_view_cleared);
        if installs(Some(body), Some(&current)) {
            return true;
        }
        program.admitted_sent = None;
        false
    }
    /// P17: the `critical_at` of the last body that the miner accepted.
    pub(crate) fn accepted_critical_at(&self) -> u64 {
        self.program().accepted_critical_at
    }
    /// P17: the miner accepted `body` and kept its keys.
    pub(crate) fn admitted_accepted(&self, body: &Value) {
        if let Some(critical_at) = body["critical_at"].as_u64() {
            self.program().accepted_critical_at = critical_at;
        }
    }
    /// T §6.1, §10.13: `body` keeps the miner's keys: it clears the transfer
    /// authority, or its `critical_at` is not above the one the miner accepted.
    pub(crate) fn admitted_keeps_keys(&self, body: &Value) -> bool {
        body["critical_at"]
            .as_u64()
            .is_none_or(|critical_at| critical_at <= self.program().accepted_critical_at)
    }
    /// P17: the start delivered `body`, built from the same chain read.
    pub(crate) fn admitted_delivered(&self, body: Value) {
        self.admitted_accepted(&body);
        let mut program = self.program();
        program.admitted_sent = Some(body);
        program.admitted_due = false;
    }
    /// P17: the body was not delivered; the next tick sends it again.
    pub(crate) fn admitted_failed(&self) {
        self.program().admitted_sent = None;
    }
    /// P17, T §10.13: the admitted releases, `critical_at` and the effective
    /// `transfer_critical_at`, while the last setting of the guest clock
    /// succeeded.
    fn admitted_body(&self, program: &Program) -> Option<Value> {
        let chain = program.newest_block_ms? / 1000;
        if !program.clock_set {
            return None;
        }
        // K4: a selection without its opening gives no view; zero is the
        // historical baseline of `tee.policy` notices.
        let selection = match &program.selection {
            Some((selected, _, Some(_))) => *selected,
            Some((_, _, None)) => return None,
            None => [0; 32],
        };
        let critical_at = self.critical_at(program, chain);
        // T §10.13: the latest effective critical change, never deferred.
        let passed = program.critical.range(..=chain).next_back().copied();
        let transfer_critical_at = passed.unwrap_or(0).max(critical_at);
        // T §10.13, P17: exclusive, at the earliest known upcoming critical
        // change or retirement; `null` when none is known.
        let upcoming = program.critical.range(chain + 1..).next().copied();
        let retiring = program
            .admitted
            .iter()
            .filter_map(|release| release["retire_at"].as_u64())
            .filter(|&at| at > chain)
            .min();
        let valid_until = [upcoming, retiring].into_iter().flatten().min();
        Some(
            json!({"releases":program.admitted,"critical_at":critical_at,
            "transfer_critical_at":transfer_critical_at,"chain_time":chain,
            "valid_until":valid_until,"policy_selection":hex::encode(selection)}),
        )
    }
    /// P17: the latest critical change at or before the chain time `chain`
    /// that the key of no open deal and of no offer of the seller wallet
    /// predates: this miner's key predates each change above the one that it
    /// accepted, another key each one after its first registration. A failed
    /// deploy holds nothing (B5).
    fn critical_at(&self, program: &Program, chain: u64) -> u64 {
        let mut keys: BTreeSet<_> = self
            .directory()
            .deals
            .values()
            .filter(|d| d.state().exists())
            .map(|d| d.miner)
            .collect();
        for (_, offers) in &self.all_offers() {
            for offer in lock(offers).values() {
                keys.extend(offer.active.as_ref().map(|a| a.miner));
                keys.extend(offer.withdrawing.iter().copied());
                keys.extend(offer.withdraw_again);
            }
        }
        let since = keys
            .into_iter()
            .map(|key| {
                if key == self.identities.miner {
                    return program.accepted_critical_at;
                }
                program.first_registered.get(&key).copied().unwrap_or(0)
            })
            .min();
        let critical = program.critical.range(..=chain.min(since.unwrap_or(chain)));
        // P17: never below the one that the miner accepted.
        let critical = critical.copied().next_back().unwrap_or(0);
        critical.max(program.accepted_critical_at)
    }
    /// P3, P17: a critical change above the one that the miner accepted has
    /// passed, or the release of this TDX miner is set to retire.
    fn ending(&self, program: &Program) -> bool {
        let retiring = program
            .registration
            .as_ref()
            .is_some_and(|r| program.retiring.contains(&r.release_id));
        let chain = program.newest_block_ms.map_or(0, |ms| ms / 1000);
        let passed = program.critical.range(..=chain).next_back();
        retiring || passed.is_some_and(|c| *c > program.accepted_critical_at)
    }
    /// At the guest time `now`.
    pub(crate) fn pending_attestation(&self, nonce: &[u8; 32], now: u64) -> bool {
        self.program().pending_attestation(nonce, now)
    }
    fn clear_challenge(&self, program: &mut Program) {
        program.challenge_at = None;
        program.challenge_nonce = None;
        program.challenge_expires_at = None;
        program.pending_verification = None;
        let verifier = self.identities.verifier;
        self.queued().retain(|action| match action {
            Action::Attest { .. } => false,
            Action::Wallet(call) => call.to != verifier || call.method != "verify",
            _ => true,
        });
    }
    /// P7: the next step for the model's book from its actual native account. An absent book
    /// is funded once with the approved starting amount. Read the account again while it is absent.
    pub(crate) fn book_read(&self, model: &str, success: bool) {
        let mut program = self.program();
        if success {
            program.unreadable_books.remove(model);
        } else {
            program.unreadable_books.insert(model.to_owned());
        }
    }
    pub(crate) fn book_step(&self, model: &str, account: BookAccount, funding: u128) -> BookStep {
        let mut program = self.program();
        match account {
            BookAccount::Absent if program.books_funded.contains(model) => BookStep::Wait,
            BookAccount::Absent => {
                program.books_checking.remove(model);
                program.books_funded.insert(model.to_owned());
                self.queued().push(Action::Wallet(WalletCall {
                    to: self.book(model),
                    method: "receive".into(),
                    body: json!({}),
                    value: funding,
                }));
                BookStep::Done
            }
            BookAccount::Uninitialized => {
                program.books_funded.remove(model);
                match program.books_deploying.get(model) {
                    Some(Some((node, hash))) => BookStep::Await {
                        node: node.clone(),
                        message_hash: hash.clone(),
                    },
                    Some(None) => BookStep::Wait,
                    None => BookStep::Deploy,
                }
            }
            BookAccount::Initialized => {
                program.books_funded.remove(model);
                program.books_deploying.remove(model);
                BookStep::Done
            }
        }
    }
    /// P7, P19: the original unknown deploy, and where to read its status if the SDK returned it.
    pub(crate) fn book_deploy_pending(&self, model: &str, status: Option<(String, String)>) {
        self.program()
            .books_deploying
            .insert(model.to_owned(), status);
    }

    pub(crate) fn book_deploy_refused(&self, model: &str) {
        self.program().books_deploying.remove(model);
    }
    pub(crate) fn book_model(&self, source: &[u8; 64]) -> Option<String> {
        self.known()
            .books
            .iter()
            .find_map(|(m, a)| (a == source).then(|| m.clone()))
    }
    fn expire_challenge(&self, program: &mut Program) {
        if program
            .challenge_expires_at
            .is_some_and(|end| program.now() >= end)
        {
            self.clear_challenge(program);
        }
    }
    /// P4, P19: the pending `verify` was refused with `status`. What its
    /// refusal waits for counts from when it was built.
    fn verify_refused(&self, program: &mut Program, status: u64) {
        self.clear_challenge(program);
        program.hold = hold_after(status).filter(|hold| match hold {
            Hold::Config => !program.config_since,
            Hold::Policy => !program.policy_since,
            Hold::Restart => true,
        });
        if program.hold.is_some() {
            println!("{}", json!({"verify_refused":{"status":status}}));
        }
    }
    /// P19, G11: the seller wallet's `tee.call.failed`. It names the contract
    /// and the original W1 ingress nonce of the refused call, which is the one
    /// call in flight with that nonce and destination and without an outcome.
    fn call_failed(&self, to: [u8; 64], nonce: u64, status: u64, block_time: u64) {
        let mut program = self.program();
        let block = program.view_block_ms.unwrap_or(0);
        let refused: Vec<u64> = program
            .flights
            .iter()
            .filter(|(n, f)| **n == nonce && f.refused.is_none() && f.call.to == to)
            .map(|(nonce, _)| *nonce)
            .collect();
        for nonce in refused {
            let call = program.flights[&nonce].call.clone();
            let next = next_after(&call, status, block, program.challenge_s);
            if status == NOT_ACTIVE && matches!(next, Next::Wait(_)) {
                // P6: a call made after the registration was issued ends it
                // until the next `tee.registration`; P4 renews it at once,
                // and the call goes out again then.
                let after = |r: &&mut Registration| r.issued_at.saturating_mul(1000) <= nonce;
                if let Some(registration) = program.registration.as_mut().filter(after) {
                    registration.expires_at = registration.expires_at.min(block_time);
                    self.publish(&program);
                    program.flights.remove(&nonce);
                    self.queued().push(Action::Wallet(call));
                    continue;
                }
            }
            match next {
                Next::Wait(wait) => {
                    if status == FROZEN {
                        println!(
                            "{}",
                            json!({"call_refused":{"to":hex::encode(to),"method":call.method,"status":status}})
                        );
                    }
                    if let Some(flight) = program.flights.get_mut(&nonce) {
                        flight.refused = Some((status, wait));
                    }
                    continue;
                }
                Next::Defect if call.method != "verify" => println!(
                    "{}",
                    json!({"call_refused":{"to":hex::encode(to),"method":call.method,"status":status}})
                ),
                _ => {}
            }
            match call.method.as_str() {
                // Each one waits for its own `tee.request.closed` or its
                // stream's `tee.stream.ended`.
                "invoice" | "refusal" => continue,
                "verify" if program.pending_verification.as_ref() == Some(&call.body) => {
                    self.verify_refused(&mut program, status);
                }
                // P4 ends for the run.
                "challenge" if matches!(next, Next::Defect) => {
                    program.hold = Some(Hold::Restart);
                    self.clear_challenge(&mut program);
                }
                "sell" => self.sell_refused(&call, false),
                _ => {}
            }
            program.flights.remove(&nonce);
        }
    }
    /// P19: the contracts that refused a call in flight as frozen.
    pub(crate) fn frozen_accounts(&self) -> BTreeSet<[u8; 64]> {
        let program = self.program();
        let frozen = |f: &&Flight| f.refused == Some((FROZEN, Wait::Event));
        let flights = program.flights.values().filter(frozen);
        flights.map(|f| f.call.to).collect()
    }
    /// P19: the account state shows that `account` is not frozen any more: the
    /// calls that it refused go out again at the first newer block.
    pub(crate) fn unfrozen(&self, account: &[u8; 64]) {
        let mut program = self.program();
        let block = program.view_block_ms.unwrap_or(0);
        for flight in program.flights.values_mut() {
            if flight.call.to == *account && flight.refused == Some((FROZEN, Wait::Event)) {
                flight.refused = Some((FROZEN, Wait::Block(block)));
            }
        }
    }
    /// P19: a refused call goes out again when its wait ends;
    /// one without an outcome is reported once when the event view passes its
    /// `expire_at`.
    fn send_again(&self) {
        let mut program = self.program();
        let Some(block) = program.view_block_ms else {
            return;
        };
        let due: Vec<u64> = program
            .flights
            .iter()
            .filter(|(nonce, f)| match f.refused {
                None => !f.unresolved && block / 1000 > expire_at(**nonce),
                Some((_, Wait::Block(at))) => block > at,
                Some((_, Wait::Event)) => false,
            })
            .map(|(nonce, _)| *nonce)
            .collect();
        for nonce in due {
            // P19: a call without an outcome is not dropped and not sent
            // again on silence: absence of `tee.wallet.sent` or of an outcome
            // past `expire_at` does not prove non-execution. It stays in
            // flight until its native outcome, and its identity is reported once.
            if let Some(flight) = program
                .flights
                .get_mut(&nonce)
                .filter(|f| f.refused.is_none())
            {
                flight.unresolved = true;
                println!(
                    "{}",
                    json!({"call_unresolved":{"to":hex::encode(flight.call.to),
                        "method":flight.call.method,"nonce":nonce}})
                );
                continue;
            }
            let Some(Flight {
                call,
                executed,
                refused,
                ..
            }) = program.flights.remove(&nonce)
            else {
                continue;
            };
            if !executed {
                println!(
                    "{}",
                    json!({"call_unexecuted":{"to":hex::encode(call.to),"method":call.method}})
                );
            }
            match call.method.as_str() {
                // P8: the book still has the offer, which is withdrawn
                // again while a condition fails and before the next `sell`.
                "withdraw" => {
                    if let (Some(model), Some(provider)) =
                        (self.book_model(&call.to), call.provider())
                    {
                        let offers = self.book_offers(&model).expect("known book");
                        let mut offers = lock(&offers);
                        let offer = offers.entry(provider.to_owned()).or_default();
                        let key = if executed {
                            offer.active.as_ref().map(|active| active.miner)
                        } else {
                            offer.withdrawing.pop_front()
                        };
                        offer.withdraw_again = Some(key.unwrap_or(self.identities.miner));
                    }
                }
                // P8 makes a `sell` that never ran again.
                "sell" if !executed => self.dropped(&call),
                "sell" if !matches!(refused, Some((FROZEN | NOT_ACTIVE, _))) => {
                    self.sell_refused(&call, true)
                }
                "handover" => self.hand_over_call(call),
                // P7 makes it again; the funding that never ran is not awaited.
                "receive" => {
                    if let (false, Some(model)) = (executed, self.book_model(&call.to)) {
                        program.books_funded.remove(&model);
                    }
                }
                _ => self.queued().push(Action::Wallet(call)),
            }
        }
    }
    /// P16: a handover goes out again; one after the first is asked for
    /// again with the current address.
    fn hand_over_call(&self, call: WalletCall) {
        if let Some(deal) = self.deal(&call.to) {
            let mut state = deal.state();
            if state.handover {
                state.address_due = true;
                return;
            }
        }
        self.queued().push(Action::Wallet(call));
    }
    /// P8: a `sell` refused with a retry status is signed
    /// anew with the money that the count then needs; one signed anew so and
    /// refused so again, or refused with a defect, stays its model's active
    /// offer, whose slots are free.
    fn sell_refused(&self, call: &WalletCall, retry: bool) {
        if let (Some(model), Some(provider)) = (self.book_model(&call.to), call.provider()) {
            let offers = self.book_offers(&model).expect("known book");
            let mut offers = lock(&offers);
            if let Some(offer) = offers.get_mut(provider) {
                let sent = |a: &&mut Offer| call.body["signed_at"] == a.signed_at;
                match offer.active.as_mut().filter(sent) {
                    Some(active) if retry && !active.anew => {
                        offer.active = None;
                        offer.anew = true;
                    }
                    Some(active) => active.refused = true,
                    None => {}
                }
            }
        }
    }
    /// G11: the ingress nonce of the newest call in flight equal to `call`.
    #[cfg(test)]
    pub(crate) fn flight_nonce(&self, call: &WalletCall) -> u64 {
        let program = self.program();
        let same = |f: &&Flight| {
            f.call.to == call.to && f.call.method == call.method && f.call.body == call.body
        };
        let nonces = program.flights.iter().filter(|(_, f)| same(f));
        nonces.map(|(nonce, _)| *nonce).max().unwrap_or(0)
    }
    /// P8: a `sell` of an offer waits for the outcome of the one before; P16:
    /// so does a deal's handover, which a new address signs anew. Any other
    /// call goes at once, as its own ingress nonce tells its outcome apart
    /// (G11, P19).
    pub(crate) fn flight_free(&self, call: &WalletCall) -> bool {
        let program = self.program();
        match call.method.as_str() {
            "sell" => !program.sell_in_flight(&call.to, call.provider().unwrap_or_default()),
            "handover" => !program.in_flight(&call.to, "handover"),
            _ => true,
        }
    }
    /// M P10, P19: a restored certificate whose record names the nonce of an
    /// earlier send is not sent with a new nonce: that attempt goes back in
    /// flight, and its own refusal, `tee.wallet.sent` and the stream's
    /// `tee.request.closed` decide it as for any call in flight; on silence
    /// it stays unresolved. A certificate without a nonce goes out again.
    fn resumed(&self, calls: Vec<(WalletCall, Option<u64>)>) {
        for (call, nonce) in calls {
            match nonce {
                Some(nonce) => {
                    self.record_flight(&mut self.program(), &call, nonce);
                }
                None => self.queued().push(Action::Wallet(call)),
            }
        }
    }
    /// P19: the call goes out with this ingress nonce (W1); whether it is a
    /// call that P19 keeps in flight.
    #[cfg(test)]
    pub(crate) fn flight_sent(&self, call: &WalletCall, nonce: u64) {
        self.record_flight(&mut self.program(), call, nonce);
    }
    pub(crate) fn begin_send(&self, call: &WalletCall, nonce: u64, now: u64, mono_ms: u64) -> bool {
        let _view = (call.method == "sell")
            .then(|| self.offer_view.read().unwrap_or_else(|e| e.into_inner()));
        let mut program = self.program();
        if call.method == "sell"
            && (program.sell_in_flight(&call.to, call.provider().unwrap_or_default())
                || !self.sell_allowed(&program, call, now, mono_ms))
        {
            return false;
        }
        self.record_flight(&mut program, call, nonce);
        true
    }
    /// P19: every call stays in flight with its ingress nonce until its outcome.
    fn record_flight(&self, program: &mut Program, call: &WalletCall, nonce: u64) {
        let mut call = call.clone();
        self.name_withdraw(&mut call);
        let withdraws_stored = call.method == "withdraw"
            && self
                .book_model(&call.to)
                .and_then(|model| self.book_offers(&model))
                .zip(call.provider())
                .is_some_and(|(offers, provider)| {
                    lock(&offers)
                        .get(provider)
                        .is_some_and(|offer| offer.stored.is_some())
                });
        let flight = Flight {
            call,
            wallet_accepted: false,
            executed: false,
            refused: None,
            unresolved: false,
            withdraws_stored,
        };
        program.flights.insert(nonce, flight);
    }
    /// P19: a definitively unsent call leaves no attempt to reconcile. Keep
    /// its certificate and reserve for the next authorized send.
    pub(crate) fn flight_unsent(&self, nonce: u64) {
        let flight = self.program().flights.remove(&nonce);
        let Some(flight) = flight else { return };
        let Some(n) = flight.call.body["n"].as_u64() else {
            return;
        };
        let Some(deal) = self.deal(&flight.call.to) else {
            return;
        };
        let mut state = deal.state();
        if let Some(kept) = state
            .unsent
            .get_mut(&n)
            .filter(|kept| kept.nonce == Some(nonce))
        {
            kept.nonce = None;
            self.dirty();
        }
    }
    fn apply_wallet_acceptance(
        &self,
        flight: &mut Flight,
        books_ready: &BTreeSet<String>,
        books_checking: &mut BTreeSet<String>,
    ) {
        if !std::mem::replace(&mut flight.wallet_accepted, true) {
            self.sent_with(&flight.call, books_ready, books_checking);
        }
    }
    /// P19: the node refused an external message as unpaid with this text;
    /// it is reported once, until the node takes one.
    pub(crate) fn unpaid(&self, error: &str) {
        let mut program = self.program();
        if program.unpaid_at.is_none() {
            println!(
                "{}",
                json!({"wallet_unpaid":{"error":error,"fund":"seller wallet (G6)"}})
            );
        }
        program.unpaid_at = Some(program.view_block_ms.unwrap_or(0));
    }
    /// P19: the node took an external message.
    pub(crate) fn paid(&self) {
        self.program().unpaid_at = None;
    }
    /// P19: the node refused an external message as unpaid, and the event
    /// view has no newer block since.
    pub(crate) fn wallet_unpaid(&self) -> bool {
        self.program().wallet_unpaid()
    }

    /// The event view applies one chain update: its guest clock (P13), then
    /// its events in order.
    pub(crate) fn apply_update(
        &self,
        block_time_ms: u64,
        events: Vec<Event>,
        guest_clock: &dyn GuestClock,
    ) -> Result<(), SellerError> {
        let _view = self.offer_view.write().unwrap_or_else(|e| e.into_inner());
        let clock = self.check_clock(block_time_ms, guest_clock);
        // Historic events remain useful even while the guest clock is not set.
        for event in events {
            if let Err(error) = self.observe(event) {
                skipped(error);
            }
        }
        self.send_again();
        clock
    }
    fn observe(&self, event: Event) -> Result<(), SellerError> {
        if event.id.is_empty() {
            return Err(SellerError::malformed());
        }
        if self.seen().contains(&event.id) {
            return Ok(());
        }
        // P19: an event of a contract, for a stream contract also a
        // `tee.request.closed` of its deal from its book, ends the wait of
        // its refused calls at the first newer block.
        let stream = (event.name == "tee.request.closed"
            && self.book_model(&event.source).is_some())
        .then(|| decode_hex::<64>(event.data["stream"].as_str().unwrap_or_default()).ok())
        .flatten();
        let mut program = self.program();
        let block = program.view_block_ms.unwrap_or(0);
        for flight in program.flights.values_mut() {
            let of_it = flight.call.to == event.source || Some(flight.call.to) == stream;
            if let (true, Some((_, wait @ Wait::Event))) = (of_it, flight.refused.as_mut()) {
                *wait = Wait::Block(block);
            }
        }
        drop(program);
        self.apply_event(&event, true)?;
        self.seen().insert(event.id);
        Ok(())
    }

    /// P10: a deal read on the request path changes no funds count and does
    /// not advance the event view. The event view applies the deployment
    /// again and takes its fee then; every other read event of a deal it
    /// holds is seen, and the events of any other deal are dropped.
    pub(crate) fn apply_read(
        &self,
        block_time_ms: u64,
        mut events: Vec<Event>,
        guest_clock: &dyn GuestClock,
    ) -> Result<(), SellerError> {
        let clock = self.check(&mut self.program(), block_time_ms, guest_clock, false);
        // The deployment first, so the read keeps only events of a deal it holds.
        events.sort_by_key(|event| !Terms::is_deploy(&event.name));
        for event in events {
            if event.id.is_empty() {
                skipped(SellerError::malformed());
                continue;
            }
            let deployed = Terms::is_deploy(&event.name);
            if !deployed && self.deal(&event.source).is_none() {
                continue;
            }
            if !self.seen().contains(&event.id) {
                if let Err(error) = self.apply_event(&event, false) {
                    skipped(error);
                } else if !deployed {
                    self.seen().insert(event.id);
                }
            }
        }
        clock
    }

    /// B5: the order consumed one whole frozen `slot_backing` allotment of
    /// the offer's signed `sell`; without that signed sell the funds are
    /// unknown until reconciled.
    fn take_deal_fee(&self, deal: &Deal) {
        // A deal read under its unnamed model keeps it once a `config` names it.
        let Some(offers) = self.book_offers(&deal.model) else {
            return;
        };
        let mut offers = lock(&offers);
        if let Some(offer) = offers.get_mut(&deal.provider) {
            let backing = offer
                .stored
                .and_then(|stored| stored.terms)
                .map(|terms| terms.backing);
            // Empty funds stay empty; others without that sell become unknown.
            offer.funds = offer.funds.filter(|funds| *funds == 0).or(offer
                .funds
                .zip(backing)
                .map(|(funds, backing)| funds.saturating_sub(backing)));
        }
    }

    fn apply_event(&self, event: &Event, view: bool) -> Result<(), SellerError> {
        let data = &event.data;
        let source = event.source;
        let identities = &self.identities;
        match event.name.as_str() {
            "tee.params.tuning" if source == identities.parameters => {
                let t: Tuning = serde_json::from_value(data["tuning"].clone())
                    .map_err(|_| SellerError::malformed())?;
                if t.recovery_share_percent > 100 || t.deal_ahead < 1 || t.rank_window_s < 1 {
                    return Err(SellerError::malformed());
                }
                let _ = (
                    t.pause_threshold.min_requests,
                    t.pause_threshold.ratio_percent,
                    t.pause_threshold.margin_points,
                );
                self.program().tuning = Some(t);
            }
            "tee.params.market" if source == identities.parameters => {
                let market = parse_market(&data["market"])?;
                let mut program = self.program();
                program.market = Some(market);
                self.publish(&program);
            }
            "tee.release.admitted" if source == identities.releases => {
                let release = json!({
                    "release_id":hex::encode(decode_hex::<32>(string(data, "release_id")?)?),
                    "measurements_sha256":hex::encode(decode_hex::<32>(string(data, "measurements_sha256")?)?),
                    "retire_at":null});
                if string(data, "platform")? == identities.platform {
                    let release_id = decode_hex::<32>(string(data, "release_id")?)?;
                    let digest = decode_hex::<32>(string(data, "measurements_sha256")?)?;
                    let own = platform_byte(&identities.platform);
                    let linked = added_releases(data).and_then(|releases| {
                        releases
                            .into_iter()
                            .find(|(p, id, _)| Some(*p) == own && *id == release_id)
                    });
                    let mut program = self.program();
                    // T §10.13, M K3, M 229: the exact `measurements` of the release, from this
                    // event's linked `add` input or, after a continuing empty `add`, from the
                    // entry's `tee.release.added`; only bytes of the event's digest.
                    let bytes = match linked {
                        Some((_, _, bytes)) => Some(bytes),
                        None => program.added.get(&release_id).cloned(),
                    };
                    if let Some(bytes) =
                        bytes.filter(|bytes| <[u8; 32]>::from(Sha256::digest(bytes)) == digest)
                    {
                        program.measurements.insert(release_id, bytes);
                    }
                    // P4, P19: it releases a `verify` refused by the policy.
                    program.policy_since = true;
                    program.hold.take_if(|hold| matches!(hold, Hold::Policy));
                    // P17: every admitted release of the platform that was read.
                    program.admitted.push_back(release);
                }
            }
            // M K3: the entry's original `add` input holds the exact `measurements` of
            // every release that later admissions, also continuing ones, admit.
            "tee.release.added" if source == identities.releases => {
                let own = platform_byte(&identities.platform);
                if let Some(releases) = added_releases(data) {
                    let mut program = self.program();
                    for (platform, id, bytes) in releases {
                        if Some(platform) == own {
                            program.added.insert(id, bytes);
                        }
                    }
                }
            }
            "tee.release.retiring" if source == identities.releases => {
                let release = decode_hex::<32>(string(data, "release_id")?)?;
                let retire_at = number(data, "retire_at")?;
                let mut program = self.program();
                // T §10.13: the K3 cutoff of an admitted release, from the event.
                let id = hex::encode(release);
                for admitted in &mut program.admitted {
                    if admitted["release_id"] == id.as_str() {
                        admitted["retire_at"] = json!(retire_at);
                    }
                }
                // P3: only a TDX miner cannot pass its keys (T §6.2).
                if identities.platform == "tdx" {
                    program.retiring.insert(release);
                }
            }
            // K4: a successful native code selection of the verifier. Its
            // policy is the `tee.policy.v1` record of the selected WASM.
            "tee.code.selected" if source == identities.verifier => {
                let selected = decode_hex::<32>(string(data, "selected_code_id")?)?;
                let code_hash = decode_hex::<32>(string(data, "code_hash")?)?;
                let mut program = self.program();
                let opening = program.openings.get(&code_hash).cloned();
                let opening = program.open(opening, &identities.platform);
                program.policy_since = true;
                program.hold.take_if(|hold| matches!(hold, Hold::Policy));
                program.admitted_due = true;
                program.selection = Some((selected, code_hash, opening));
            }
            // K4: the historical notice of an old selection.
            "tee.policy" if source == identities.verifier => {
                let scope = string(data, "scope")?;
                let effective_at = number(data, "effective_at")?;
                let critical = match number(data, "critical")? {
                    0 => false,
                    1 => true,
                    _ => return Err(SellerError::malformed()),
                };
                if !scope.is_ascii() {
                    return Err(SellerError::malformed());
                }
                let platform = scope.split(':').next();
                let mut program = self.program();
                // P17: each change of the miner's platform sends the body,
                // and a critical one also when its `effective_at` passes.
                if platform == Some(identities.platform.as_str()) {
                    // P4, P19: it releases a `verify` refused by the policy.
                    program.policy_since = true;
                    program.hold.take_if(|hold| matches!(hold, Hold::Policy));
                    program.admitted_due = true;
                    if critical {
                        program.critical.insert(effective_at);
                    }
                }
            }
            "tee.registration" if source == identities.wallet_address => {
                let issued_at = number(data, "issued_at")?;
                let expires_at = number(data, "expires_at")?;
                let miner = decode_hex::<32>(string(data, "miner_pubkey")?)?;
                let release_id = decode_hex::<32>(string(data, "release_id")?)?;
                let tls = decode_hex::<32>(string(data, "tls_spki_sha256")?)?;
                // M W3: the wallet emits the platform's name as its data bytes.
                let name = hex::decode(string(data, "platform")?).ok();
                let platform = [
                    tee_market_api::platform::TDX,
                    tee_market_api::platform::SNP,
                    tee_market_api::platform::NITRO,
                ]
                .into_iter()
                .find(|code| tee_market_api::platform::name(*code) == name.as_deref());
                let matches = decode_hex::<32>(string(data, "wallet_pubkey")?)?
                    == identities.wallet
                    && miner == identities.miner
                    && tls == identities.tls_spki_sha256;
                let mut program = self.program();
                program.first_registered.entry(miner).or_insert(issued_at);
                if matches && program.names_this_hardware() {
                    program.used = program.machine;
                }
                if !matches {
                    program.registration = None;
                } else if program.challenge_at.is_none_or(|at| issued_at >= at) {
                    program.registration = Some(Registration {
                        miner_pubkey: miner,
                        tls_spki_sha256: tls,
                        platform,
                        issued_at,
                        expires_at,
                        release_id,
                    });
                    self.clear_challenge(&mut program);
                    // P19: a registration of this key ends a hold of P4.
                    program.hold = None;
                }
                self.publish(&program);
            }
            "tee.challenge" if source == identities.verifier => {
                if decode_hex::<64>(string(data, "caller")?)? != identities.wallet_address {
                    return Ok(());
                }
                let mut program = self.program();
                program.accepted(&source, "challenge", None, event.block_time);
                if program.challenge_at.is_some() {
                    let nonce = decode_hex::<32>(string(data, "nonce")?)?;
                    let expires_at = number(data, "expires_at")?;
                    self.clear_challenge(&mut program);
                    program.challenge_at = Some(event.block_time);
                    program.challenge_nonce = Some(nonce);
                    program.challenge_expires_at = Some(expires_at);
                    if expires_at > program.now() {
                        self.queued().push(Action::Attest { nonce });
                    } else {
                        self.expire_challenge(&mut program);
                    }
                }
            }
            "tee.verifier.times" if source == identities.verifier => {
                self.program().challenge_s = number(data, "challenge_s")?;
            }
            "tee.machine" if source == identities.wallet_address => {
                let hardware = decode_hex::<32>(string(data, "hw_identity")?)?;
                let epoch = number(data, "nitro_epoch")?;
                self.program().machine = Some((hardware, epoch));
            }
            "tee.verified" if source == identities.verifier => {
                if decode_hex::<32>(string(data, "miner_pubkey")?)? == identities.miner {
                    self.program().hardware = machine_hash(string(data, "hw_identity")?)?;
                }
            }
            "tee.verify.result" if source == identities.verifier => {
                if decode_hex::<64>(string(data, "caller")?)? == identities.wallet_address {
                    let code = number(data, "code")?;
                    let mut program = self.program();
                    // P19: only the refusal of the pending `verify` of this
                    // run, made at or before it, holds P4.
                    let pending = program.flights.iter().any(|(nonce, f)| {
                        f.call.method == "verify"
                            && program.pending_verification.as_ref() == Some(&f.call.body)
                            && nonce / 1000 <= event.block_time
                    });
                    program.accepted(&source, "verify", None, event.block_time);
                    if code != 0 && pending {
                        self.verify_refused(&mut program, code);
                    } else if code != 0 {
                        self.clear_challenge(&mut program);
                    }
                }
            }
            "tee.wallet.sent" if source == identities.wallet_address => {
                let nonce = number(data, "nonce")?;
                let mut program = self.program();
                let block = program.view_block_ms.unwrap_or(0);
                let Program {
                    flights,
                    books_ready,
                    books_checking,
                    ..
                } = &mut *program;
                // P8, P19: the outcome of every earlier call that the wallet
                // has not executed.
                for (_, lost) in flights.range_mut(..nonce) {
                    if !lost.executed && lost.refused.is_none() {
                        lost.refused = Some((NEVER_RAN, Wait::Block(block)));
                    }
                }
                let withdrawal = flights.get_mut(&nonce).and_then(|flight| {
                    self.apply_wallet_acceptance(flight, books_ready, books_checking);
                    let first = !std::mem::replace(&mut flight.executed, true);
                    (first && flight.call.method == "withdraw")
                        .then(|| (flight.call.to, flight.call.provider().map(str::to_owned)))
                });
                if let Some((book, Some(provider))) = withdrawal {
                    if let Some(model) = self.book_model(&book) {
                        let offers = self.book_offers(&model).expect("known book");
                        let mut offers = lock(&offers);
                        let offer = offers.entry(provider).or_default();
                        offer.withdrawing.pop_front();
                        offer.withdraw_again = None;
                        offer.withdrawn_at_start = true;
                        // A no-op startup withdraw has no B3 event. A known offer keeps
                        // its funds until the book deletes that offer.
                        if offer.stored.is_none() {
                            offer.funds.get_or_insert(0);
                        }
                    }
                }
            }
            // G11: only the original W1 ingress nonce names the refused call; a
            // historical method-only refusal names none, and its outcome stays unknown.
            "tee.call.failed"
                if source == identities.wallet_address && data.get("nonce").is_some() =>
            {
                let to = decode_hex::<64>(string(data, "to")?)?;
                let status = number(data, "status")?;
                let nonce = number(data, "nonce")?;
                self.call_failed(to, nonce, status, event.block_time);
            }
            "tee.book.created" => {
                let model = match self.book_model(&source) {
                    Some(model) => {
                        if decode_hex::<32>(string(data, "model_hash")?)?
                            != <[u8; 32]>::from(Sha256::digest(model.as_bytes()))
                        {
                            return Err(SellerError::malformed());
                        }
                        Some(model)
                    }
                    // P3, P17: the K1 book of a model that no `config` of this
                    // start selects, so its offers and deals of the seller
                    // wallet are read too.
                    None => string(data, "model_hash")
                        .and_then(decode_hex::<32>)
                        .ok()
                        .filter(|hash| (identities.book)(hash) == Some(source))
                        .map(|hash| self.unnamed_book(source, &hash)),
                };
                if let Some(model) = model {
                    // B13: membership only; the values come from `tee.params.market` (N4).
                    let mut program = self.program();
                    program.accepted(&source, "receive", None, event.block_time);
                    if !program.in_flight(&source, "receive") {
                        program.books_funded.remove(&model);
                    }
                    program.books_ready.insert(model);
                    self.publish(&program);
                }
            }
            "tee.offer.stored" => {
                // P8: the funds of a `sell` count once its offer is stored.
                if let Some(model) = self.book_model(&source) {
                    if decode_hex::<64>(string(data, "seller_wallet")?)?
                        == identities.wallet_address
                    {
                        let signed_at = number(data, "signed_at")?;
                        let digest = event_provider(string(data, "provider")?)?;
                        let miner = decode_hex(string(data, "miner_pubkey")?)?;
                        let provider = self.provider_of(&digest);
                        let no_deal = self.no_deal();
                        let mut program = self.program();
                        let idle = no_deal
                            && program.registered(event.block_time)
                            && program.qualified(&provider, &model);
                        // B7: a `withdraw` that ran before this `sell` and found its offer
                        // already deleted got no event of its own.
                        let own = |f: &Flight| {
                            f.call.to == source && f.call.provider() == Some(provider.as_str())
                        };
                        let sold = program.flights.iter().find_map(|(nonce, f)| {
                            let sold = f.call.method == "sell"
                                && f.call.body["signed_at"] == signed_at
                                && own(f);
                            sold.then_some(*nonce)
                        });
                        program.flights.retain(|nonce, f| {
                            let ran = f.call.method == "withdraw" && f.executed;
                            let passed = ran && f.refused.is_none() && own(f);
                            !(passed && sold.is_some_and(|sold| *nonce < sold))
                        });
                        let sell = program.accepted_offer(
                            source,
                            "sell",
                            &provider,
                            Some(signed_at),
                            event.block_time,
                        );
                        let offers = self.book_offers(&model).expect("known book");
                        let mut offers = lock(&offers);
                        let offer = offers.entry(provider).or_default();
                        if offer
                            .stored
                            .is_some_and(|stored| stored.signed_at == signed_at)
                        {
                            return Ok(());
                        }
                        let terms = sell.as_ref().and_then(StoredTerms::from_sell);
                        let previous = offer.stored.and_then(|stored| stored.terms);
                        let funds =
                            if previous.is_some_and(|terms| terms.expires_at <= event.block_time) {
                                Some(0)
                            } else {
                                offer.funds
                            };
                        offer.stored = Some(StoredVersion {
                            signed_at,
                            block_time: event.block_time,
                            terms,
                        });
                        offer.idle = idle && terms.is_some();
                        if let Some((terms, sell)) = terms.zip(sell) {
                            offer.funds =
                                funds
                                    .zip(sell["add_slots"].as_u64())
                                    .and_then(|(funds, slots)| {
                                        u128::from(slots)
                                            .checked_mul(terms.backing)?
                                            .checked_add(funds)
                                    });
                        } else {
                            // P3, P8: a stored offer of no sell known to this start.
                            offer.funds = None;
                            offer.protected = None;
                            offer.active = Some(Offer {
                                miner,
                                body: Value::Null,
                                signed_at,
                                cap: 0,
                                anew: false,
                                proven: signed_at,
                                refused: false,
                            });
                        }
                    }
                }
            }
            "tee.offer.deleted" => {
                if let Some(model) = self.book_model(&source) {
                    let wallet = decode_hex::<64>(string(data, "seller_wallet")?)?;
                    let signed_at = number(data, "signed_at")?;
                    if wallet == identities.wallet_address {
                        let digest = event_provider(string(data, "provider")?)?;
                        let provider = self.provider_of(&digest);
                        self.program().accepted_offer(
                            source,
                            "withdraw",
                            &provider,
                            None,
                            event.block_time,
                        );
                        let offers = self.book_offers(&model).expect("known book");
                        let mut offers = lock(&offers);
                        let Some(offer) = offers.get_mut(&provider) else {
                            return Ok(());
                        };
                        if offer
                            .stored
                            .is_some_and(|stored| stored.signed_at == signed_at)
                        {
                            offer.stored = None;
                            offer.funds = Some(0);
                            offer.active.take_if(|a| a.signed_at == signed_at);
                        }
                    }
                }
            }
            "tee.stream.deployed" | "tee.stream.extended" => return self.deployed(event, view),
            "tee.stream.handover" | "tee.stream.funded" => {
                if event.name == "tee.stream.handover" {
                    let mut program = self.program();
                    // P16: the matching outcome confirms this handover even
                    // when its wallet acceptance was missed.
                    let Program {
                        flights,
                        books_ready,
                        books_checking,
                        ..
                    } = &mut *program;
                    for (nonce, flight) in flights {
                        if flight.call.to == source
                            && flight.call.method == "handover"
                            && flight.call.body == *data
                            && *nonce / 1000 <= event.block_time
                        {
                            self.apply_wallet_acceptance(flight, books_ready, books_checking);
                        }
                    }
                    program.accepted(&source, "handover", None, event.block_time);
                }
                if let Some(deal) = self.deal_or_keep(event, view)? {
                    self.apply_to(&deal, event)?;
                }
            }
            "tee.stream.closing" => {
                // P19
                self.program()
                    .accepted(&source, "close", None, event.block_time);
                if let Some(deal) = self.deal(&source) {
                    self.apply_to(&deal, event)?;
                }
            }
            "tee.request.closed" if self.book_model(&source).is_some() => {
                let address = decode_hex::<64>(string(data, "stream")?)?;
                let Some(deal) = self.deal(&address) else {
                    return Ok(());
                };
                if source != deal.book
                    || decode_hex::<64>(string(data, "seller_wallet")?)?
                        != identities.wallet_address
                {
                    return Ok(());
                }
                let n = number(data, "n")?;
                if n == 0 {
                    return Ok(());
                }
                let mut program = self.program();
                // P19
                program.accepted(&address, "invoice", Some(n), event.block_time);
                program.accepted(&address, "refusal", Some(n), event.block_time);
                drop(program);
                let status = number(data, "status");
                let paid = amount(data, "amount");
                let mut guard = deal.state();
                let state = &mut *guard;
                if state.closed.contains(&n) {
                    return Ok(());
                }
                let status = status?;
                if !matches!(status, 1 | 3 | 4 | 5 | 6) {
                    return Err(SellerError::malformed());
                }
                // G8: what a paid invoice paid is gone from the native balance.
                if let (1 | 6, Err(error)) = (status, paid) {
                    return Err(error);
                }
                state.closed.insert(n);
                state.use_number(n);
                let held = state
                    .pending
                    .remove(&n)
                    .inspect(|pending| self.stopped(&deal.provider, pending))
                    .is_some();
                if state.unsent.remove(&n).is_some() {
                    self.dirty();
                    self.records.fetch_sub(1, SeqCst);
                } else if held {
                    self.records.fetch_sub(1, SeqCst);
                }
                state.last_activity = state.last_activity.max(event.block_time);
                if state.ends_at.is_none() {
                    state.close_sent = false;
                }
            }
            // P10: a deal whose stream was not created (B5) ends for the slot
            // count of P8. It is never served: no stream contract emits its
            // `tee.stream.handover` (K1), so P10 answers `410 closed`.
            "tee.stream.failed" if self.book_model(&source).is_some() => {
                let address = decode_hex::<64>(string(data, "stream")?)?;
                if let Some(deal) = self.deal(&address).filter(|d| d.book == source) {
                    deal.state().failed = true;
                }
            }
            "tee.stream.ended" if self.book_model(&source).is_some() => {
                let address = decode_hex::<64>(string(data, "stream")?)?;
                if self.deal(&address).is_some_and(|d| d.book == source)
                    && decode_hex::<64>(string(data, "seller_wallet")?)?
                        == identities.wallet_address
                {
                    // P19: the end of the stream ends its calls in flight.
                    self.program().flights.retain(|_, f| f.call.to != address);
                    let mut directory = self.directory_mut();
                    let deal = directory.deals.remove(&address);
                    directory.early.remove(&address);
                    let restored = directory.restored.remove(&address);
                    drop(directory);
                    let held = deal.as_ref().map_or(0, |deal| {
                        let state = deal.state();
                        state.unsent.len()
                            + state
                                .pending
                                .keys()
                                .filter(|n| !state.unsent.contains_key(n))
                                .count()
                    }) + restored.as_ref().map_or(0, BTreeMap::len);
                    if deal.is_some_and(|deal| !deal.state().unsent.is_empty())
                        || restored.is_some_and(|kept| !kept.is_empty())
                    {
                        self.dirty();
                    }
                    self.records.fetch_sub(held, SeqCst);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// P10, P16: a new deal of this seller becomes known with the events
    /// kept for it, at once for every request (P3).
    fn deployed(&self, event: &Event, view: bool) -> Result<(), SellerError> {
        let Some(model) = self.book_model(&event.source) else {
            return Ok(());
        };
        let terms = Terms::from_event(event)?;
        let provider = self.provider_of(&terms.provider);
        if terms.seller_wallet != self.identities.wallet_address
            || (terms.miner == self.identities.miner
                && terms.tls != self.identities.tls_spki_sha256)
        {
            return Ok(());
        }
        let address = terms.stream;
        let mut directory = self.directory_mut();
        if let Some(deal) = directory.deals.get(&address).cloned() {
            drop(directory);
            // A deal read on the request path left its fee to the event view.
            if view && !std::mem::replace(&mut deal.state().fee_counted, true) {
                self.take_deal_fee(&deal);
            }
            return Ok(());
        }
        // P10: a `buyer_pubkey` that is no Ed25519 point verifies no
        // signature, so the deal's requests get `401`.
        let mut state = DealState {
            fee_counted: view,
            last_activity: event.block_time,
            ..DealState::default()
        };
        let early = directory.early.remove(&address).unwrap_or_default();
        let applied = early.iter().try_for_each(|saved| state.apply(saved));
        let exists = state.funding_count > 0;
        state.unsent = directory.restored.remove(&address).unwrap_or_default();
        let resumed = if applied.is_ok() {
            state.resume(self.fees.invoice_report)
        } else {
            Vec::new()
        };
        let deal = Arc::new(Deal {
            book: event.source,
            model,
            provider,
            miner: terms.miner,
            buyer: terms.buyer,
            buyer_box: terms.buyer_box,
            prices: terms.prices,
            length: terms.length,
            idle_s: terms.idle_s,
            closing_s: terms.closing_s,
            commission_bp: terms.commission_bp,
            protected_profile: terms.protected_profile,
            state: Mutex::new(state),
        });
        directory.deals.insert(address, deal.clone());
        drop(directory);
        // B §2: a deal of the wallet ends the idle interval of every offer.
        for (_, offers) in self.all_offers() {
            lock(&offers)
                .values_mut()
                .for_each(|offer| offer.idle = false);
        }
        if view {
            self.take_deal_fee(&deal);
        }
        if exists {
            self.hand_over(address, &deal);
        }
        self.resumed(resumed);
        applied
    }
    /// P16: the handover of a deal that exists, also of a closing one; none
    /// of another key and none of a pair that the accepted `config` no longer
    /// sells (P3, M L1382).
    fn hand_over(&self, stream: [u8; 64], deal: &Deal) {
        if deal.miner == self.identities.miner && self.sells(&deal.model, &deal.provider) {
            self.queued().push(Action::Handover {
                stream,
                buyer_box_pubkey: deal.buyer_box,
            });
        }
    }
    /// The known deal of a handover or funding event; the event view keeps
    /// such an event of a deal it has not read yet for its deployment.
    fn deal_or_keep(&self, event: &Event, view: bool) -> Result<Option<Arc<Deal>>, SellerError> {
        if let Some(deal) = self.deal(&event.source) {
            return Ok(Some(deal));
        }
        if !view || !self.unknown_source(&event.source) {
            return Ok(None);
        }
        let malformed = event.data.is_null()
            || event.name == "tee.stream.funded" && amount(&event.data, "amount").is_err();
        let mut directory = self.directory_mut();
        // A deal read on the request path may have become known meanwhile.
        if let Some(deal) = directory.deals.get(&event.source) {
            return Ok(Some(deal.clone()));
        }
        // The malformed event of an emitter that is no pending deal of this
        // seller (P3) is ignored.
        if malformed {
            return if directory.restored.contains_key(&event.source) {
                Err(SellerError::malformed())
            } else {
                Ok(None)
            };
        }
        // Seen at once, so the deployment applies it and nothing else does.
        if self.seen().insert(event.id.clone()) {
            directory
                .early
                .entry(event.source)
                .or_default()
                .push(event.clone());
        }
        Ok(None)
    }
    /// The event view and a deal read change a deal under its lock, and
    /// each event counts in it once (P10, P18).
    fn apply_to(&self, deal: &Deal, event: &Event) -> Result<(), SellerError> {
        let mut state = deal.state();
        if self.seen().contains(&event.id) {
            return Ok(());
        }
        let existed = state.funding_count > 0;
        state.apply(event)?;
        self.seen().insert(event.id.clone());
        // B5: a deal exists once its stream contract emitted its first funding.
        if !existed && state.funding_count > 0 {
            self.hand_over(event.source, deal);
        }
        Ok(())
    }

    /// P10 at `now`, the guest time in seconds, and `mono_ms`, the monotonic
    /// clock. The request is parsed and its signature checked with no lock
    /// held; its number and cost are taken under its deal's lock alone (P18).
    pub(crate) fn admit(
        &self,
        request: BuyerRequest,
        now: u64,
        mono_ms: u64,
    ) -> Result<Admission, SellerError> {
        if request.body.len() > REQUEST_BODY {
            return Err(SellerError::new(413, "too_large"));
        }
        let address = decode_hex::<64>(&request.deal)?;
        let signature = Signature::from_bytes(&decode_hex::<64>(&request.sig)?);
        if request.n.is_empty() || !request.n.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SellerError::malformed());
        }
        let n: u64 = request.n.parse().map_err(|_| SellerError::malformed())?;
        let body = request_head(&request.body, &self.bodies, self.body_budget())?;
        let object = body.as_object().ok_or_else(SellerError::malformed)?;
        let model = object
            .get("model")
            .and_then(Value::as_str)
            .ok_or_else(SellerError::malformed)?
            .to_owned();
        let stream = match object.get("stream") {
            None => false,
            Some(v) => v.as_bool().ok_or_else(SellerError::malformed)?,
        };
        if !self.ready(now) || self.state_refused.load(SeqCst) {
            return Err(SellerError::not_ready());
        }
        // P3: a deal made with other keys is not served.
        let deal = self
            .deal(&address)
            .filter(|deal| deal.miner == self.identities.miner)
            .ok_or_else(|| SellerError::new(401, "unknown_deal"))?;
        // P10: the deal must be in this model's book; M P8: a pair that the
        // accepted `config` no longer sells takes no new request.
        if deal.model != model || !self.sells(&model, &deal.provider) {
            return Err(SellerError::new(401, "unknown_deal"));
        }
        if deal.state().closed_for(n) {
            return Err(SellerError::new(410, "closed"));
        }
        // P10: a handed-over deal is served while the view lag leaves each
        // invoice of a closing it cannot see time to arrive before `ends_at`.
        let served_s = deal
            .closing_s
            .saturating_sub(INFERENCE_LIMIT_S + DELIVERY_MARGIN_S);
        if self.view_lag_ms(mono_ms) > served_s.saturating_mul(1000) {
            return Err(SellerError::not_ready());
        }
        let mut digest = Sha256::new();
        digest.update(b"tee-market/v1/request\0");
        digest.update(address);
        unlocked();
        VerifyingKey::from_bytes(&deal.buyer)
            .map_err(|_| SellerError::new(401, "bad_signature"))?
            .verify_strict(&digest.finalize(), &signature)
            .map_err(|_| SellerError::new(401, "bad_signature"))?;
        // T §4: a granted endpoint has no request overrides; the body is sent as is.
        let max = max_tokens(&body, deal.length)?;
        // G8, S3: the reserve, commission, mandatory report and any seller payout.
        let reserve = reserve(deal.length, deal.prices, max)?;
        let payout = if reserve > 0 { self.fees.payout } else { 0 };
        let cost = reserve
            .checked_add(commission(reserve, deal.commission_bp))
            .and_then(|cost| cost.checked_add(payout))
            .and_then(|cost| cost.checked_add(self.fees.invoice_report))
            .ok_or_else(|| SellerError::new(402, "not_covered"))?;
        {
            // P10: the number and the money are taken together.
            let mut state = deal.state();
            if state.closed_for(n) {
                return Err(SellerError::new(410, "closed"));
            }
            if self.free_money(&state) < cost {
                return Err(SellerError::new(402, "not_covered"));
            }
            // P8, P10: a request while another of this deal runs is an
            // additional parallel request: only from an unpromised slot.
            let extra = state
                .pending
                .values()
                .any(|pending| !pending.submitted && !pending.delivered);
            if extra && !self.claim_extra(&deal.provider) {
                return Err(SellerError::new(429, "busy"));
            }
            let pending = Pending {
                cost,
                submitted: false,
                extra,
                delivered: false,
            };
            // M P10: one maximal terminal record is reserved before n is
            // consumed; without room, the receipt-free `503 not_ready`.
            if self
                .records
                .fetch_update(SeqCst, SeqCst, |held| (held < *RECORDS).then_some(held + 1))
                .is_err()
            {
                self.stopped(&deal.provider, &pending);
                return Err(SellerError::not_ready());
            }
            state.use_number(n);
            state.pending.insert(n, pending);
        }
        // P8: the slot is counted before the miner can wait for provider
        // headers, until a status read that began after the miner answered
        // the request's head.
        if let Some(count) = self.known().admissions.get(&deal.provider) {
            count.fetch_add(1, SeqCst);
        }
        Ok(Admission {
            deal: address,
            n,
            profile: deal.provider.clone(),
            model,
            context: request_context(address, n),
            stream,
            body: request.body,
            cost,
        })
    }

    /// P12: the miner's certificate of an admitted request; it is checked
    /// before any lock is taken (P18). P11: the receipt stays with it.
    /// M P10: the miner refused the request before admission with the
    /// receipt-free `503 not_ready` (T §10.6 step 2). On that definitive
    /// outcome the provisional claim is released: its money, and its number
    /// is not consumed.
    pub(crate) fn refused_before_admission(&self, admission: &Admission) {
        let Some(deal) = self.deal(&admission.deal) else {
            return;
        };
        let mut state = deal.state();
        if state
            .pending
            .get(&admission.n)
            .is_some_and(|pending| pending.cost == admission.cost && !pending.submitted)
        {
            if let Some(pending) = state.pending.remove(&admission.n) {
                self.stopped(&deal.provider, &pending);
            }
            state.used.remove(&admission.n);
            self.release(&state, admission.n);
        }
    }
    /// T §10.6, P8: one funded slot authorizes one simultaneous request; the
    /// answer of this one is fully delivered, so its slot is free for the next
    /// request of the deal before its receipt is read.
    pub(crate) fn delivered(&self, admission: &Admission) {
        let Some(deal) = self.deal(&admission.deal) else {
            return;
        };
        let mut state = deal.state();
        if let Some(pending) = state
            .pending
            .get_mut(&admission.n)
            .filter(|pending| pending.cost == admission.cost && !pending.submitted)
        {
            self.stopped(&deal.provider, pending);
            pending.extra = false;
            pending.delivered = true;
        }
    }
    pub(crate) fn finish(
        &self,
        admission: &Admission,
        certificate: Option<Value>,
        certified: bool,
        receipt: Option<Value>,
    ) -> Result<Vec<WalletCall>, SellerError> {
        let checked = certificate
            .as_ref()
            .map(|cert| self.certificate_status(admission, cert));
        let context = request_context(admission.deal, admission.n) == admission.context;
        unlocked();
        let Some(deal) = self.deal(&admission.deal) else {
            return Ok(Vec::new());
        };
        let mut guard = deal.state();
        let state = &mut *guard;
        let Some(pending) = state.pending.get_mut(&admission.n) else {
            return Ok(Vec::new());
        };
        if pending.cost != admission.cost || deal.model != admission.model || !context {
            return Err(SellerError::malformed());
        }
        // P8: the request no longer runs; its unpromised slot is free.
        self.stopped(&deal.provider, pending);
        pending.extra = false;
        let (Some(cert), Some(checked)) = (certificate, checked) else {
            state.pending.remove(&admission.n);
            self.release(state, admission.n);
            return Ok(Vec::new());
        };
        if pending.submitted {
            return Ok(Vec::new());
        }
        let method = match checked? {
            1 | 6 if certified => "invoice",
            3..=5 => "refusal",
            _ => return Ok(Vec::new()),
        };
        // P3, T §15: kept at once; the clock, the registration (P6) and the
        // deal's end decide only when it is sent (`call_allowed`).
        pending.submitted = true;
        let served = method == "invoice";
        let call = WalletCall {
            to: admission.deal,
            method: method.into(),
            body: json!({"n":admission.n,"cert":certificate_record(&cert)}),
            value: 0,
        };
        state.unsent.insert(
            admission.n,
            Unsent {
                call: call.clone(),
                // Keep the original sealed cost representation. Resume adds the report route.
                cost: admission.cost - self.fees.invoice_report,
                receipt,
                nonce: None,
            },
        );
        // T §15: while the state is refused, a store is tried only when it shrinks.
        if !self.state_refused.load(SeqCst) {
            self.dirty();
        }
        if served {
            // M P8: the paid response is current evidence of its pair.
            drop(guard);
            let mut program = self.program();
            let now = program.now();
            program
                .served
                .insert((deal.model.clone(), deal.provider.clone()), now);
        }
        Ok(vec![call])
    }
    /// The status of the miner's TMU3 certificate of this admission.
    pub(crate) fn certificate_status(
        &self,
        admission: &Admission,
        cert: &Value,
    ) -> Result<u8, SellerError> {
        let preimage = decode_hex::<123>(string(cert, "preimage")?)?;
        let sig = Signature::from_bytes(&decode_hex::<64>(string(cert, "sig")?)?);
        if &preimage[..4] != b"TMU3"
            || preimage[4..36] != self.identities.miner
            || preimage[36..68] != admission.context
            || preimage[68..100] != <[u8; 32]>::from(Sha256::digest(admission.model.as_bytes()))
        {
            return Err(SellerError::malformed());
        }
        VerifyingKey::from_bytes(&self.identities.miner)
            .map_err(|_| SellerError::malformed())?
            .verify_strict(&Sha256::digest(preimage), &sig)
            .map_err(|_| SellerError::malformed())?;
        let input = u32::from_be_bytes(preimage[100..104].try_into().expect("fixed certificate"));
        let cached = u32::from_be_bytes(preimage[108..112].try_into().expect("fixed certificate"));
        if cached > input {
            return Err(SellerError::malformed());
        }
        Ok(preimage[120])
    }

    /// P16: the miner's `POST /v1/handover` answer becomes the wallet's
    /// `handover` call to the stream contract. An answer asked for before
    /// the latest change of `address` (P2) is asked for again.
    pub(crate) fn handover_signed(
        &self,
        stream: [u8; 64],
        reply: Value,
        address_changes: u64,
    ) -> Result<(), SellerError> {
        let object = reply.as_object().ok_or_else(SellerError::malformed)?;
        // S9, §3.1: the event's 201 bytes and the ciphertext fit the AVM
        // limit of 500 bytes.
        let ciphertext = hex::decode(string(&reply, "ciphertext")?)
            .ok()
            .filter(|c| (16..=299).contains(&c.len()))
            .ok_or_else(SellerError::malformed)?;
        let body = json!({"enc":hex::encode(decode_hex::<32>(string(&reply, "enc")?)?),
            "ciphertext":hex::encode(ciphertext),
            "miner_sig":hex::encode(decode_hex::<64>(string(&reply, "miner_sig")?)?)});
        if object.len() != 3 {
            return Err(SellerError::malformed());
        }
        let program = self.program();
        if program.address_changes != address_changes {
            return Err(SellerError::not_ready());
        }
        let needed = self.needs_handover(&stream);
        if let Some(deal) = self.deal(&stream) {
            let mut state = deal.state();
            state.handover_signed = needed.then(|| body.clone());
            state.address_asked &= needed;
        }
        if needed {
            self.queued().push(Action::Wallet(WalletCall {
                to: stream,
                method: "handover".into(),
                body,
                value: 0,
            }));
        }
        Ok(())
    }

    /// P3, T §10.12, §15: the seller program's own state apart from its TLS
    /// key, the certificates not yet on chain, when they changed since the
    /// last call; requests and completions are not stopped.
    pub(crate) fn take_state(&self) -> Option<Value> {
        if !self.state_dirty.swap(false, SeqCst) {
            return None;
        }
        let mut unsent = BTreeMap::new();
        let deals: Vec<_> = {
            let directory = self.directory();
            for (stream, kept) in &directory.restored {
                for (n, item) in kept {
                    unsent.insert((*stream, *n), unsent_value(stream, *n, item));
                }
            }
            directory
                .deals
                .iter()
                .map(|(stream, deal)| (*stream, deal.clone()))
                .collect()
        };
        for (stream, deal) in deals {
            for (n, item) in &deal.state().unsent {
                unsent.insert((stream, *n), unsent_value(&stream, *n, item));
            }
        }
        let unsent: Vec<Value> = unsent.into_values().collect();
        Some(json!({ "unsent": unsent }))
    }
    /// X6: the deal's C2 buyer key, book, provider and model.
    pub(crate) fn deal_parties(
        &self,
        stream: &[u8; 64],
    ) -> Option<([u8; 32], [u8; 64], String, String)> {
        let deal = self.deal(stream)?;
        Some((
            deal.buyer,
            deal.book,
            deal.provider.clone(),
            deal.model.clone(),
        ))
    }
    pub(crate) fn deal_protected_profile(&self, stream: &[u8; 64]) -> Option<[u8; 32]> {
        self.deal(stream)?.protected_profile
    }
    /// P11: the receipt kept with the certificate of request `n`, until its
    /// stream records that certificate or ends (P3).
    pub(crate) fn kept_receipt(&self, stream: &[u8; 64], n: u64) -> Option<Value> {
        self.deal(stream)?.state().unsent.get(&n)?.receipt.clone()
    }
    /// P3: an invoice or refusal still kept unsent waits for its send.
    pub(crate) fn kept_unsent(&self, call: &WalletCall) -> bool {
        if !matches!(call.method.as_str(), "invoice" | "refusal") {
            return false;
        }
        let Some(n) = call.body["n"].as_u64() else {
            return false;
        };
        let directory = self.directory();
        match directory.deals.get(&call.to) {
            Some(deal) => deal.state().unsent.contains_key(&n),
            None => directory
                .restored
                .get(&call.to)
                .is_some_and(|kept| kept.contains_key(&n)),
        }
    }
    /// P7, P16: the node took this call.
    pub(crate) fn sent(&self, call: &WalletCall) {
        let mut program = self.program();
        let Program {
            books_ready,
            books_checking,
            ..
        } = &mut *program;
        self.sent_with(call, books_ready, books_checking);
    }
    fn sent_with(
        &self,
        call: &WalletCall,
        books_ready: &BTreeSet<String>,
        books_checking: &mut BTreeSet<String>,
    ) {
        if call.method == "receive" {
            if let Some(model) = self.book_model(&call.to) {
                if !books_ready.contains(&model) && books_checking.insert(model.clone()) {
                    // P7: the node took the funding; the book's account is read again.
                    self.queued().push(Action::Book { model });
                }
            }
            return;
        }
        if call.method == "handover" {
            if let Some(deal) = self.deal(&call.to) {
                let mut state = deal.state();
                if state.handover_signed.as_ref() == Some(&call.body) {
                    state.handed_over();
                } else {
                    // P2: `address` changed during the send.
                    state.handover_sent = true;
                    state.address_due = true;
                }
            }
        }
    }
    /// P8: a `sell` that is not sent is not its model's active offer.
    pub(crate) fn dropped(&self, call: &WalletCall) {
        if call.method == "handover" {
            if let Some(deal) = self.deal(&call.to) {
                let mut state = deal.state();
                if state.handover_signed.as_ref() == Some(&call.body) {
                    state.handover_signed = None;
                    state.address_asked = false;
                }
            }
            return;
        }
        if call.method != "sell" {
            return;
        }
        if let (Some(model), Some(provider)) = (self.book_model(&call.to), call.provider()) {
            let offers = self.book_offers(&model).expect("known book");
            let mut offers = lock(&offers);
            if let Some(offer) = offers.get_mut(provider) {
                offer
                    .active
                    .take_if(|a| call.body["signed_at"] == a.signed_at);
            }
        }
    }
    pub(crate) fn unsent_failed(&self) {
        self.dirty();
    }

    /// P3: certificates kept unsent before a restart are sent again once
    /// their deal is rebuilt from the chain (P10).
    fn restore_state(&self, state: &Value) -> Result<(), SellerError> {
        let mut streams = BTreeSet::new();
        for item in state["unsent"]
            .as_array()
            .ok_or_else(SellerError::malformed)?
        {
            let stream = decode_hex::<64>(string(item, "stream")?)?;
            let n = number(item, "n")?;
            let method = string(item, "method")?;
            if n == 0 || !matches!(method, "invoice" | "refusal") || !item["cert"].is_object() {
                return Err(SellerError::malformed());
            }
            let cost = amount(item, "cost")?;
            let nonce = match &item["nonce"] {
                Value::Null => None,
                value => Some(value.as_u64().ok_or_else(SellerError::malformed)?),
            };
            let call = WalletCall {
                to: stream,
                method: method.into(),
                body: json!({"n":n,"cert":certificate_record(&item["cert"])}),
                value: 0,
            };
            let kept = Unsent {
                call,
                cost,
                receipt: None,
                nonce,
            };
            self.records.fetch_add(1, SeqCst);
            let mut directory = self.directory_mut();
            match directory.deals.get(&stream) {
                Some(deal) => {
                    deal.state().unsent.insert(n, kept);
                }
                None => {
                    directory
                        .restored
                        .entry(stream)
                        .or_default()
                        .insert(n, kept);
                }
            }
            streams.insert(stream);
        }
        for stream in streams {
            if let Some(deal) = self.deal(&stream) {
                let calls = deal.state().resume(self.fees.invoice_report);
                self.resumed(calls);
            }
        }
        Ok(())
    }
    fn unknown_source(&self, source: &[u8; 64]) -> bool {
        self.book_model(source).is_none()
            && *source != self.identities.parameters
            && *source != self.identities.wallet_address
            && *source != self.identities.verifier
            && *source != self.identities.releases
    }

    fn attested(&self, report: Value, now: u64) -> Result<(), SellerError> {
        let mut program = self.program();
        self.attest(&mut program, report, now)
    }
    /// The miner's report for the challenge `nonce`, while it is pending at
    /// `now`; before the first setting of the guest clock it is kept for
    /// another try (P13).
    pub(crate) fn attested_for(
        &self,
        nonce: &[u8; 32],
        report: Value,
        now: u64,
    ) -> Result<(), SellerError> {
        let mut program = self.program();
        if program.clock_started && !program.pending_attestation(nonce, now) {
            return Ok(());
        }
        self.attest(&mut program, report, now)
    }
    fn attest(&self, program: &mut Program, report: Value, now: u64) -> Result<(), SellerError> {
        if !program.clock_started
            || !program
                .challenge_nonce
                .as_ref()
                .is_some_and(|nonce| program.pending_attestation(nonce, now))
        {
            return Err(SellerError::not_ready());
        }
        let config = program.config.as_ref().ok_or_else(SellerError::not_ready)?;
        let binding = program
            .status
            .get("owner_binding")
            .filter(|v| !v.is_null())
            .ok_or_else(SellerError::not_ready)?;
        // P2: the configured cache key when supplied, else the raw collateral.
        let body = match (&config.cache_key, &config.collateral) {
            (Some(key), _) => json!({"evidence":report,"cache_key":key,"binding":binding}),
            (None, collateral) => {
                json!({"evidence":report,"collateral":collateral,"binding":binding})
            }
        };
        program.pending_verification = Some(body.clone());
        // P19: what a refusal of this `verify` waits for counts from now.
        program.config_since = false;
        program.policy_since = false;
        self.queued().push(Action::Wallet(WalletCall {
            to: self.identities.verifier,
            method: "verify".into(),
            body,
            value: 0,
        }));
        program.challenge_nonce = None;
        Ok(())
    }

    fn signed_offer(
        &self,
        model: &str,
        reply: Value,
        now: u64,
        mono_ms: u64,
    ) -> Result<(), SellerError> {
        let body = self
            .book_offers(model)
            .and_then(|offers| {
                lock(&offers)
                    .values()
                    .find_map(|offer| offer.pending.clone())
            })
            .ok_or_else(SellerError::malformed)?;
        self.signed_offer_for(model, &body, body.clone(), reply, now, mono_ms)
    }

    /// P8: the miner signed this offer, and its reply arrived at `now`.
    pub(crate) fn signed_offer_for(
        &self,
        model: &str,
        requested: &Value,
        body: Value,
        reply: Value,
        now: u64,
        mono_ms: u64,
    ) -> Result<(), SellerError> {
        let signed_at = number(&reply, "signed_at")?;
        decode_hex::<64>(string(&reply, "offer_sig")?)?;
        let _view = self.offer_view.read().unwrap_or_else(|e| e.into_inner());
        let program = self.program();
        let provider = string(requested, "provider")?;
        let cap = self.pair_capacity(&program, model, provider);
        let free = self.pair_slots(&program, model, provider, cap);
        let desired = self.desired_offer(&program, model, provider, now, mono_ms, free);
        let offers = self.book_offers(model).ok_or_else(SellerError::malformed)?;
        let mut offers = lock(&offers);
        let state = offers
            .get_mut(provider)
            .ok_or_else(SellerError::malformed)?;
        if state
            .pending
            .take_if(|pending| pending == requested)
            .is_none()
        {
            // Status or configuration may have changed while the miner was signing.
            return Ok(());
        }
        // P19: the `sell` before it went out while the miner was signing.
        let book = &self.book(model);
        if program.sell_in_flight(book, provider)
            || program.withdraw_waiting(book, provider, state.stored.is_some())
            || desired
                .as_ref()
                .is_none_or(|desired| !same_terms(desired, &body))
            || state.standing_slots().is_some_and(|slots| slots > cap)
        {
            return Ok(());
        }
        if program.version_unproven(state, provider, model, now) {
            return Ok(());
        }
        if let Some(active) = state
            .active
            .as_ref()
            .filter(|offer| signed_at <= offer.signed_at)
        {
            state.retry_at = active.signed_at.saturating_add(1);
            return Ok(());
        }
        let mut offer = Map::new();
        for name in ["prices", "provider", "context_length"] {
            offer.insert(name.into(), body[name].clone());
        }
        // P8: `offer_rent` and the money that brings the handover funds to one
        // fee for each free slot (G8, B2); the signed allocation must still be
        // exactly that increment.
        let (Some(value), Some(rent)) = (
            self.offer_value(&program, state, free),
            self.offer_rent(&program),
        ) else {
            return Ok(());
        };
        if self
            .allocation(&program, value)
            .is_none_or(|(slots, backing)| {
                slots != body["add_slots"] || backing != body["slot_backing"]
            })
        {
            return Ok(());
        }
        let mut call = json!({"offer":offer,"signed_at":signed_at,"offer_sig":reply["offer_sig"]});
        for name in OFFER_V2_FIELDS {
            call[name] = body[name].clone();
        }
        let protected =
            self.signed_protected_offer(&program, model, &body, &reply, now, mono_ms)?;
        if let Some((opening, _)) = &protected {
            call["protected"] = opening.clone();
        }
        let call = WalletCall {
            to: self.book(model),
            method: "sell".into(),
            body: call,
            value: rent.saturating_add(value),
        };
        if let Some((original, _)) = &protected {
            // W1 must carry the original protected opening in the actual native payload.
            use tee_market_api::{codec::body_bytes, Decode, SellArgs, SendArgs};
            let bad = SellerError::not_ready;
            let wire = call.send_body(0)?;
            let send =
                SendArgs::from_bytes(body_bytes(&wire).map_err(|_| bad())?).map_err(|_| bad())?;
            let native = SellArgs::from_bytes(body_bytes(&send.body).map_err(|_| bad())?)
                .map_err(|_| bad())?;
            if native.protected != Some(evidence::protected_sell(original)?) {
                return Err(bad());
            }
        }
        self.queued().push(Action::Wallet(call));
        state.protected = protected.map(|(_, proof)| proof);
        // M P8: a re-sign without evidence after the base keeps that base.
        let proven = state
            .active
            .as_ref()
            .map(|active| active.proven)
            .filter(|base| !program.revalidated(provider, model, *base, now))
            .unwrap_or(signed_at);
        state.lapsed = None;
        state.active = Some(Offer {
            miner: self.identities.miner,
            body,
            signed_at,
            cap: self
                .pair_config(&program, model, provider)
                .expect("eligible pair")
                .deals,
            anew: std::mem::take(&mut state.anew),
            proven,
            refused: false,
        });
        state.retry_at = 0;
        Ok(())
    }

    fn signed_protected_offer(
        &self,
        program: &Program,
        model: &str,
        body: &Value,
        reply: &Value,
        now: u64,
        mono_ms: u64,
    ) -> Result<Option<(Value, ProtectedOffer)>, SellerError> {
        let Some(selected) = body.get("tee_profile_sha256") else {
            if ["tee_profile_sha256", "offer_evidence_sha256", "evidence"]
                .iter()
                .any(|field| reply.get(*field).is_some())
            {
                return Err(SellerError::malformed());
            }
            return Ok(None);
        };
        let bad = SellerError::not_ready;
        let provider = string(body, "provider")?;
        let profile = release_profile(provider, model).ok_or_else(bad)?;
        let time = self
            .protected_time_for(program, now, mono_ms)
            .ok_or_else(bad)?;
        if reply.as_object().map_or(0, Map::len) != 5 || reply["tee_profile_sha256"] != *selected {
            return Err(bad());
        }
        let opening = json!({
            "tee_profile_sha256": reply["tee_profile_sha256"],
            "offer_evidence_sha256": reply["offer_evidence_sha256"],
            "evidence": reply["evidence"],
        });
        let opened = evidence::protected_sell(&opening)?;
        let verified = evidence::appraise_offer(&opened, profile, time)?;
        let register = program.registration.as_ref().ok_or_else(bad)?;
        let valid_until = register.expires_at.min(verified.valid_until);
        let expires_at = number(body, "expires_at")?;
        let signed_at = number(reply, "signed_at")?;
        if expires_at > valid_until || expires_at <= time.chain_time || signed_at > time.chain_time
        {
            return Err(bad());
        }
        let prices: [u64; 3] = serde_json::from_value(body["prices"].clone()).map_err(|_| bad())?;
        let args = tee_market_api::SellArgs {
            wallet_pubkey: self.identities.wallet,
            registration: register.native().ok_or_else(bad)?,
            offer: tee_market_api::Offer {
                provider: provider.as_bytes().to_vec(),
                prices: tee_market_api::Prices {
                    input: prices[0],
                    cached: prices[1],
                    output: prices[2],
                },
                context_length: u32::try_from(number(body, "context_length")?)
                    .map_err(|_| bad())?,
            },
            signed_at,
            boost_previous_signed_at: number(body, "boost_previous_signed_at")?,
            boost_through: number(body, "boost_through")?,
            add_slots: u32::try_from(number(body, "add_slots")?).map_err(|_| bad())?,
            slot_backing: amount(body, "slot_backing")?,
            expires_at,
            offer_sig: decode_hex::<64>(string(reply, "offer_sig")?)?,
            protected: Some(opened),
        };
        let book = tee_market_api::Address(self.book(model));
        let preimage = tee_market_api::protected_offer_preimage(&args, &book).ok_or_else(bad)?;
        VerifyingKey::from_bytes(&self.identities.miner)
            .map_err(|_| bad())?
            .verify_strict(
                &Sha256::digest(preimage),
                &Signature::from_bytes(&args.offer_sig),
            )
            .map_err(|_| bad())?;
        Ok(Some((
            opening,
            ProtectedOffer {
                signed_at,
                time,
                registration: register.sha256().ok_or_else(bad)?,
                valid_until,
            },
        )))
    }

    /// P13: the periodic work at `now`, the guest time in seconds, and
    /// `mono_ms`, the monotonic clock.
    pub(crate) fn tick(&self, now: u64, mono_ms: u64) -> Vec<Action> {
        let _view = self.offer_view.read().unwrap_or_else(|e| e.into_inner());
        let mut program = self.program();
        // P13: nothing goes to the chain before the first setting of the
        // guest clock; a later failed setting stops admission and, as a
        // failed P8 condition, offers, whose `withdraw` still goes out.
        let started = program.clock_started;
        let mut actions = if started {
            std::mem::take(&mut *self.queued())
        } else {
            Vec::new()
        };
        if started && program.config.is_some() && !program.status["owner_binding"].is_null() {
            // P5: renew halfway between `issued_at` and `expires_at`.
            let due = program
                .registration
                .as_ref()
                .is_none_or(|r| now >= r.issued_at + r.expires_at.saturating_sub(r.issued_at) / 2);
            // P4: the wallet's newest machine is this hardware, and the
            // registration used another one or another `nitro_epoch`.
            let due = due || program.names_this_hardware() && program.machine != program.used;
            // P19: a refused `verify` may hold P4.
            if due && program.challenge_at.is_none() && program.hold.is_none() {
                program.challenge_at = Some(now);
                actions.push(Action::Wallet(WalletCall {
                    to: self.identities.verifier,
                    method: "challenge".into(),
                    body: json!({}),
                    value: 0,
                }));
            }
        }
        // P17: at a start, at each new release or policy event of the
        // miner's platform, and when the body changes, as when the deals that
        // a critical change ends have ended.
        program.ending = self.ending(&program);
        // T §10.13: a failed P13 setting or an unresolved selection clears
        // the miner's transfer authority, once.
        let body = self.admitted_body(&program).or_else(|| {
            let cleared = release_view_cleared();
            (started && program.admitted_sent.as_ref() != Some(&cleared)).then_some(cleared)
        });
        if let Some(body) = body {
            if program.admitted_due || !installs(program.admitted_sent.as_ref(), Some(&body)) {
                program.admitted_due = false;
                program.admitted_sent = Some(body.clone());
                let view = body != release_view_cleared();
                actions.push(Action::Admitted { body });
                // T §6.2, §10.13: the local opening goes with each release view.
                if let Some(opening) = view.then(|| local_opening(&program)).flatten() {
                    actions.push(Action::LocalOpening { body: opening });
                }
            }
        }
        let lifetime = program.market.as_ref().map(|m| m.offer_lifetime_s as u64);
        let fee = self.handover_fee(&program);
        let deal_counts = self.open_deals();
        let no_deal = self.no_deal();
        let registered = program.registered(now);
        let queued_sells: BTreeSet<_> = actions
            .iter()
            .filter_map(|action| match action {
                Action::Wallet(call) if call.method == "sell" => {
                    Some((call.to, call.provider().map(str::to_owned)))
                }
                _ => None,
            })
            .collect();
        // P8: one common local pool for the offers of all Books.
        use tee_miner_provider_api::seller_config::SaleBlock as Block;
        let mut blocked = BTreeMap::new();
        let mut reservations = self.reservations(&program);
        let pool = self.set_pool(&program, &reservations);
        // M P8: each provider limit also bounds its own sum. After the miner
        // lowered a limit, standing slots above it are withdrawn and their
        // originals reconciled before they are offered again. A probe claim
        // takes only unpromised slots, so only the pairs' own reservations
        // count here.
        let mut sums: BTreeMap<String, u64> = BTreeMap::new();
        for ((_, provider), pair) in &reservations.pairs {
            let sum = sums.entry(provider.clone()).or_default();
            *sum = sum.saturating_add(pair.reserved());
        }
        let mut excess: BTreeMap<String, u64> = sums
            .into_iter()
            .filter_map(|(provider, sum)| {
                let max = program.status["profiles"][&provider]["slots"]["max"].as_u64()?;
                Some((provider, sum.saturating_sub(max)))
            })
            .collect();
        let mut renewal_rechecks = BTreeSet::new();
        for (model, states) in &self.all_offers() {
            let book = self.book(model);
            let mut states = lock(states);
            let mut next = None;
            let mut book_eligible = false;
            for (provider, state) in states.iter_mut() {
                let config = self.pair_config(&program, model, provider);
                let open = deal_counts
                    .get(&(model.clone(), provider.clone()))
                    .copied()
                    .unwrap_or(0);
                let cap = config.map_or(0, |pair| u64::from(pair.deals).saturating_sub(open));
                let free = self
                    .free_slots(&program, provider, cap)
                    .min(self.pool_slots(&program, &reservations, &pool, model, provider));
                let terms = self.offer_terms(&program, model, provider, now, mono_ms, free);
                book_eligible |= terms.is_some();
                let has_terms = terms.is_some();
                let desired = terms.filter(|_| program.books_ready.contains(model));
                // P8, P19: a `sell` of this provider in flight or queued; the
                // offers of other providers are other effects (P19).
                let sell_busy = program.sell_in_flight(&book, provider)
                    || queued_sells.contains(&(book, Some(provider.clone())));
                let unresolved = program.unresolved_sell(&book, provider).unwrap_or(0);
                let protected_current = state.active_protection().is_none_or(|offer| {
                    self.protected_offer_current(offer, &program, now, mono_ms)
                });
                // M P8 "withdrawal when eligibility lost", T section 10.9
                // "revalidate before signed expiry": a version whose renewal
                // stays unproven through its signed expiry is withdrawn, so
                // its slots return and a recheck can run in them.
                let lapsed = state.active.as_ref().is_some_and(|active| {
                    active.body["expires_at"]
                        .as_u64()
                        .is_some_and(|expires| now >= expires)
                        && program.renewal_unproven(provider, model, active.proven, now)
                });
                // P8, B2: the version after the stored one was refused or never
                // ran, and the Book leaves no slot of an expired offer to a
                // later version: its slots are withdrawn, and the next one
                // sells them again. A version without its outcome is active.
                let outlived = state
                    .active
                    .as_ref()
                    .map_or(state.funds != Some(0), |a| a.refused)
                    && state
                        .stored
                        .and_then(|stored| stored.terms)
                        .is_some_and(|terms| terms.expires_at <= now);
                let standing = reservations
                    .pairs
                    .get(&(model.clone(), provider.clone()))
                    .map_or(0, |pair| pair.standing);
                let over_limit = match excess.get_mut(provider) {
                    Some(excess) if *excess > 0 && standing > 0 => {
                        *excess = excess.saturating_sub(standing);
                        true
                    }
                    _ => false,
                };
                let eligible = desired.is_some()
                    && protected_current
                    && !lapsed
                    && !outlived
                    && !over_limit
                    && standing.saturating_add(unresolved) <= cap
                    && !fee
                        .zip(state.stored.and_then(|stored| stored.terms))
                        .is_some_and(|(current, stored)| stored.backing != current);
                let foreign = state
                    .active
                    .as_ref()
                    .is_some_and(|a| a.miner != self.identities.miner);
                let waiting = program.withdraw_waiting(&book, provider, state.stored.is_some());
                // P8: only the first configured endpoint supplies a reason.
                // A funded offer on any endpoint removes it below.
                if config.is_some()
                    && program.capacity_seq.is_some()
                    && !blocked.contains_key(model)
                {
                    let pair = reservations
                        .pairs
                        .get(&(model.clone(), provider.clone()))
                        .copied()
                        .unwrap_or_default();
                    let profile = &program.status["profiles"][provider];
                    let probe = &profile["probe"][model];
                    let reason = if program.market.is_none() {
                        Block::Market
                    } else if !program.clock_set || !program.view_serves_new_deals(mono_ms) {
                        Block::Stale
                    } else if reservations.standing_unknown {
                        Block::Standing
                    } else if pair.offered > 0 && pair.terms_mismatch {
                        Block::Terms
                    } else if program.ending {
                        Block::Ending
                    } else if !registered {
                        Block::Registration
                    } else if program.wallet_unpaid() {
                        Block::Wallet
                    } else if profile.is_null() {
                        Block::Credentials
                    } else if profile["ready"] != true {
                        if probe["failure"] == "probe_auth" {
                            Block::ProbeAuth
                        } else {
                            Block::Credentials
                        }
                    } else if !profile["models"]
                        .as_array()
                        .is_some_and(|models| models.iter().any(|id| id == model))
                    {
                        Block::Model
                    } else if !program.probes_reconciled {
                        Block::Reconcile
                    } else if reservations.unknown {
                        Block::Standing
                    } else if cap == 0 {
                        Block::Demand
                    } else if !program.qualified(provider, model)
                        && !probe.is_null()
                        && probe["at"].is_null()
                    {
                        Block::Running
                    } else if free == 0 && !program.probe_claims.is_empty() {
                        Block::Claim
                    } else if free == 0 {
                        Block::Slots
                    } else if !program.qualified(provider, model) {
                        if probe.is_null() {
                            Block::Probe
                        } else {
                            serde_json::from_value(probe["failure"].clone())
                                .unwrap_or(Block::Failed)
                        }
                    } else if !has_terms
                        && program.status["profiles"][provider]["context_lengths"][model]
                            .as_u64()
                            .is_some_and(|actual| {
                                config
                                    .and_then(|pair| pair.context_length)
                                    .is_some_and(|limit| u64::from(limit) > actual)
                            })
                    {
                        Block::Context
                    } else if !has_terms || !protected_current {
                        Block::Protection
                    } else if program.unreadable_books.contains(model)
                        && !program.books_ready.contains(model)
                    {
                        Block::BookRead
                    } else if !program.books_ready.contains(model) {
                        Block::Book
                    } else if !state.withdrawn_at_start
                        || waiting
                        || foreign
                        || state.withdraw_again.is_some()
                    {
                        Block::Withdrawal
                    } else if state.funds.is_none() {
                        Block::Standing
                    } else if lifetime.is_none() || fee.is_none() {
                        Block::Market
                    } else if over_limit {
                        Block::Slots
                    } else if !eligible {
                        Block::Terms
                    } else {
                        Block::Sell
                    };
                    blocked.insert(model.clone(), reason);
                }
                // B §2: any observed loss of idle availability ends the claim
                // of this stored version.
                state.idle &= eligible
                    && no_deal
                    && registered
                    && !foreign
                    && program.qualified(provider, model);
                if !eligible
                    || !state.withdrawn_at_start
                    || state.funds.is_none()
                    || state.withdraw_again.is_some()
                    || foreign
                    || waiting
                {
                    state.pending = None;
                    let held = !eligible && state.funds.is_some_and(|funds| funds > 0);
                    let needs =
                        state.active.is_some() && (!eligible || foreign || state.funds.is_none());
                    let initial = eligible && !state.withdrawn_at_start;
                    if started
                        && state.withdrawing.is_empty()
                        && (needs
                            || !waiting && (initial || held || state.withdraw_again.is_some()))
                    {
                        let retry_key = state.withdraw_again.unwrap_or(self.identities.miner);
                        let active = state.active.take();
                        if lapsed {
                            state.lapsed = active.as_ref().map(|a| a.proven);
                        }
                        let key = active.map_or(retry_key, |a| a.miner);
                        state.withdrawing.push_back(key);
                        actions.push(Action::Wallet(WalletCall {
                            to: book,
                            method: "withdraw".into(),
                            body: json!({"provider":provider}),
                            value: 0,
                        }));
                    }
                    continue;
                }
                let Some(lifetime) = lifetime else { continue };
                let body = desired.expect("eligible offer");
                let configured_cap = config.expect("eligible pair").deals;
                let needs = state.active.as_ref().is_none_or(|a| {
                    !same_terms(&a.body, &body)
                        || a.cap != configured_cap
                        || now.saturating_sub(a.signed_at).saturating_mul(2) >= lifetime
                });
                state.pending.take_if(|pending| !same_terms(pending, &body));
                if needs && program.version_unproven(state, provider, model, now) {
                    // Preserve existing obligations; only defer a new signed
                    // version until this pair has fresh demonstrated availability.
                    state.pending = None;
                    renewal_rechecks.insert((model.clone(), provider.clone()));
                    continue;
                }
                if needs
                    && !sell_busy
                    && state.pending.is_none()
                    && next.is_none()
                    && now >= state.retry_at
                {
                    // P8, G10: the exact allocation and its deadline that the
                    // miner signs, with the completed idle interval of the
                    // stored version it renews (B §2).
                    let through = (program.view_block_ms.unwrap_or(0) / 1000).min(now);
                    let earned = state
                        .active
                        .as_ref()
                        .zip(state.stored)
                        .filter(|(a, stored)| state.idle && a.signed_at == stored.signed_at)
                        .map_or((0, 0), |(a, stored)| {
                            // B §2: the version is orderable only until its
                            // signed expiry.
                            let through = a.body["expires_at"]
                                .as_u64()
                                .map_or(0, |expires| through.min(expires));
                            if through > stored.block_time {
                                (stored.signed_at, through)
                            } else {
                                (0, 0)
                            }
                        });
                    let value = self.offer_value(&program, state, free);
                    let allocation = value.and_then(|value| self.allocation(&program, value));
                    let expires = program
                        .registration
                        .as_ref()
                        .map(|r| now.saturating_add(lifetime).min(r.expires_at));
                    // P8: the new slots are reserved before the miner signs.
                    let held = reservations
                        .pairs
                        .get(&(model.clone(), provider.clone()))
                        .map_or(0, |pair| pair.unresolved);
                    let reserved = allocation.as_ref().is_some_and(|(slots, _)| {
                        let slots = slots.as_u64().unwrap_or(0);
                        self.take_slots(provider, slots.saturating_sub(held))
                            .then(|| reservations.add(model, provider, slots))
                            .is_some()
                    });
                    if let (true, Some((slots, backing)), Some(expires)) =
                        (reserved, allocation, expires)
                    {
                        let mut body = body;
                        body["add_slots"] = slots.clone();
                        body["slot_backing"] = backing.clone();
                        body["expires_at"] = json!(expires);
                        body["boost_previous_signed_at"] = json!(earned.0);
                        body["boost_through"] = json!(earned.1);
                        next = Some((provider.clone(), body));
                    }
                }
            }
            if let Some((provider, body)) = next {
                states.get_mut(&provider).expect("known provider").pending = Some(body.clone());
                actions.push(Action::SignOffer {
                    model: model.clone(),
                    body,
                });
            }
            if started
                && program.lacks_book(model)
                && book_eligible
                && !program.in_flight(&book, "receive")
                && program.books_checking.insert(model.clone())
            {
                // P7: the actual native account of the book decides.
                actions.push(Action::Book {
                    model: model.clone(),
                });
            }
        }
        // T §9.1: the miner gets the counts whenever they change, and `null`
        // while the event view is too stale for P8.
        if let Some(seq) = program.capacity_seq {
            let mut body = if program.view_serves_new_deals(mono_ms) {
                observation(&program, &reservations, seq)
            } else {
                json!({ "sale_capacity": null })
            };
            for (model, pairs) in program.config.iter().flat_map(|config| &config.models) {
                if pairs.keys().any(|provider| {
                    body["sale_capacity"]["models"][model][provider]["offered"]
                        .as_u64()
                        .is_some_and(|n| n > 0)
                }) {
                    blocked.remove(model);
                } else {
                    blocked.entry(model.clone()).or_insert(Block::Config);
                }
            }
            if !blocked.is_empty() {
                body["sale_seq"] = json!(seq);
                body["sale_blocked"] = json!(blocked);
            }
            if program.capacity_sent.as_ref() != Some(&body) {
                program.capacity_sent = Some(body.clone());
                actions.push(Action::SaleCapacity { body });
            }
        }
        // T section 10.6 (line 605), 10.9: only after the miner accepted the
        // applied seller config.
        if started {
            self.claim_probes(
                &mut program,
                &mut reservations,
                &renewal_rechecks,
                &mut actions,
            );
        }
        // P15: the closes are judged by the newest block's time.
        let chain = program.newest_block_ms.map(|ms| ms / 1000);
        let configured = program.config.is_some();
        let ending = program.ending;
        drop(program);
        if let (true, Some(chain)) = (started, chain) {
            let deals: Vec<_> = self
                .directory()
                .deals
                .iter()
                .map(|(address, deal)| (*address, deal.clone()))
                .collect();
            for (address, deal) in deals {
                let mut guard = deal.state();
                let state = &mut *guard;
                // P15: a deal known only from a request-path read has no last
                // funding, invoice or refusal from the event view yet. A failed
                // deploy gets no call (B5; P3, P15, P17).
                if !state.fee_counted || !state.exists() {
                    continue;
                }
                let own = deal.miner == self.identities.miner;
                let ending = ending || !own;
                // P2, P16: a deal handed over earlier gets the current
                // address, but no deal of the old keys (P3) and none of a
                // pair that the accepted `config` no longer sells.
                if state.address_due
                    && !state.address_asked
                    && state.ends_at.is_none()
                    && own
                    && self.sells(&deal.model, &deal.provider)
                    && configured
                {
                    state.address_asked = true;
                    actions.push(Action::Handover {
                        stream: address,
                        buyer_box_pubkey: deal.buyer_box,
                    });
                }
                let reason = match state.ends_at {
                    Some(end) if chain > end && !state.final_close_sent => {
                        state.final_close_sent = true;
                        0
                    }
                    // P3, P17: `key_change` (S5).
                    None if ending && !state.ending => {
                        state.ending = true;
                        1
                    }
                    None if chain > state.last_activity.saturating_add(deal.idle_s)
                        && !state.close_sent =>
                    {
                        state.close_sent = true;
                        0
                    }
                    _ => continue,
                };
                actions.push(Action::Wallet(WalletCall {
                    to: address,
                    method: "close".into(),
                    body: json!({ "reason": reason }),
                    value: 0,
                }));
            }
        }
        actions
    }

    fn pair_config<'a>(
        &self,
        program: &'a Program,
        model: &str,
        provider: &str,
    ) -> Option<&'a PricesConfig> {
        program.config.as_ref()?.models.get(model)?.get(provider)
    }
    /// B §2: the wallet has no pending or open deal.
    fn no_deal(&self) -> bool {
        !self
            .directory()
            .deals
            .values()
            .any(|deal| !deal.state().failed)
    }
    /// P3, P8, T §9.1: discovery may precede the first config. Count the
    /// frozen deal under the names learned for its Book and endpoint digest.
    fn reservation_pair(&self, deal: &Deal) -> (String, String) {
        let model = if deal.model.starts_with(UNNAMED) {
            self.book_model(&deal.book)
        } else {
            None
        };
        let provider = deal
            .provider
            .strip_prefix(UNNAMED)
            .and_then(|digest| decode_hex::<32>(digest).ok())
            .map(|digest| self.provider_of(&digest));
        (
            model.unwrap_or_else(|| deal.model.clone()),
            provider.unwrap_or_else(|| deal.provider.clone()),
        )
    }
    fn reserves_pair(&self, deal: &Deal, model: &str, provider: &str) -> bool {
        if deal.provider.starts_with(UNNAMED) || deal.model.starts_with(UNNAMED) {
            let (name, endpoint) = self.reservation_pair(deal);
            name == model && endpoint == provider
        } else {
            deal.model == model && deal.provider == provider
        }
    }
    fn open_deals(&self) -> BTreeMap<(String, String), u64> {
        let mut counts = BTreeMap::new();
        for deal in self.directory().deals.values() {
            let state = deal.state();
            if state.fee_counted && state.ends_at.is_none() && !state.failed {
                *counts.entry(self.reservation_pair(deal)).or_default() += 1;
            }
        }
        counts
    }
    fn pair_capacity(&self, program: &Program, model: &str, provider: &str) -> u64 {
        let open = self
            .directory()
            .deals
            .values()
            .filter(|deal| {
                self.reserves_pair(deal, model, provider) && {
                    let state = deal.state();
                    state.fee_counted && state.ends_at.is_none() && !state.failed
                }
            })
            .count() as u64;
        self.pair_config(program, model, provider)
            .map_or(0, |pair| u64::from(pair.deals).saturating_sub(open))
    }
    /// P8: the remaining capacity of this pair, bounded by the miner and profile slots.
    fn free_slots(&self, program: &Program, provider: &str, cap: u64) -> u64 {
        let providers = self.providers();
        if cap == 0 || !providers.iter().any(|known| known == provider) {
            return 0;
        }
        let since = |profile: &str| {
            self.admission_count(profile)
                .saturating_sub(program.counted.get(profile).copied().unwrap_or(0))
        };
        let miner: u64 = providers.iter().map(|profile| since(profile)).sum();
        let profile = program.status["profiles"][provider]["slots"]["free"]
            .as_u64()
            .unwrap_or(0)
            .saturating_sub(since(provider));
        program.status["slots"]["free"]
            .as_u64()
            .unwrap_or(0)
            .saturating_sub(miner)
            .min(profile)
            .min(cap)
    }
    /// P8: the distinct reservations of every pair: funded standing slots,
    /// unresolved `sell` slots, pending deploy and live deals.
    fn reservations(&self, program: &Program) -> Reservations {
        let fee = self.handover_fee(program);
        // T section 10.9: a probe group of an earlier start may still hold slots.
        let mut all = Reservations {
            unknown: !program.probes_reconciled,
            ..Reservations::default()
        };
        for (model, states) in &self.all_offers() {
            for (provider, state) in lock(states).iter() {
                let standing = state.standing_slots();
                all.standing_unknown |= state.stored.is_some()
                    && (standing.is_none() || standing != Some(0) && fee.is_none());
                all.unknown |=
                    standing.is_none() && (state.stored.is_some() || state.active.is_some());
                let signing = state
                    .pending
                    .as_ref()
                    .map_or(0, |body| body["add_slots"].as_u64().unwrap_or(0));
                let unstored = state
                    .active
                    .as_ref()
                    .filter(|a| a.miner == self.identities.miner && !a.refused)
                    .filter(|a| {
                        state
                            .stored
                            .is_none_or(|stored| stored.signed_at != a.signed_at)
                    })
                    .and_then(|a| a.body["add_slots"].as_u64())
                    // A withdrawn offer's `sell` until its outcome.
                    .or_else(|| program.unresolved_sell(&self.book(model), provider))
                    .unwrap_or(0);
                let pair = all
                    .pairs
                    .entry((model.clone(), provider.clone()))
                    .or_default();
                pair.standing = standing.unwrap_or(0);
                if let Some((terms, minimum)) =
                    state.stored.and_then(|stored| stored.terms).zip(fee)
                {
                    if terms.expires_at > program.now() && terms.backing >= minimum {
                        pair.offered = pair.standing;
                        if let Some(config) = self.pair_config(program, model, provider) {
                            let context = config.context_length.map(u64::from).or_else(|| {
                                program.status["profiles"][provider]["context_lengths"][model]
                                    .as_u64()
                            });
                            pair.terms_mismatch = config.prices != terms.prices
                                || Some(terms.context_length) != context;
                        }
                    }
                }
                pair.unresolved = signing.saturating_add(unstored);
            }
        }
        for deal in self.directory().deals.values() {
            let state = deal.state();
            let active = state.pending.values().filter(|p| !p.submitted).count() as u64;
            if state.fee_counted && state.ends_at.is_none() && !state.failed || active > 0 {
                let pair = all.pairs.entry(self.reservation_pair(deal)).or_default();
                pair.deals += 1;
                pair.active += active;
            }
        }
        // T section 10.9: a held probe claim takes its slots of C_local.
        for (provider, claim) in &program.probe_claims {
            all.total = all.total.saturating_add(claim.slots);
            let sum = all.providers.entry(provider.clone()).or_default();
            *sum = sum.saturating_add(claim.provider_slots);
        }
        for ((_, provider), pair) in &all.pairs {
            all.total = all.total.saturating_add(pair.reserved());
            let sum = all.providers.entry(provider.clone()).or_default();
            *sum = sum.saturating_add(pair.reserved());
        }
        all
    }
    /// P8, P10: the pool limits after `reservations`; it returns the pool.
    fn set_pool(&self, program: &Program, reservations: &Reservations) -> Pool {
        let mut pool = lock(&self.pool);
        pool.limit = slots_max(&program.status["slots"]).saturating_sub(reservations.total);
        for provider in &self.providers() {
            let limit = slots_max(&program.status["profiles"][provider]["slots"])
                .saturating_sub(reservations.providers.get(provider).copied().unwrap_or(0));
            pool.providers.entry(provider.clone()).or_default().0 = limit;
        }
        pool.clone()
    }
    /// P8: the slots this pair may hold in its offer: its own standing and
    /// unresolved slots and what the reservations of all pairs and the running
    /// additional requests leave unpromised of C_local and of its provider's
    /// limit. None while a stored offer is not reconciled since the start.
    fn pool_slots(
        &self,
        program: &Program,
        reservations: &Reservations,
        pool: &Pool,
        model: &str,
        provider: &str,
    ) -> u64 {
        if reservations.unknown {
            return 0;
        }
        let own = reservations
            .pairs
            .get(&(model.to_owned(), provider.to_owned()))
            .map_or(0, |pair| pair.standing.saturating_add(pair.unresolved));
        let local = slots_max(&program.status["slots"])
            .saturating_sub(reservations.total)
            .saturating_sub(pool.extra);
        let quota = slots_max(&program.status["profiles"][provider]["slots"])
            .saturating_sub(reservations.providers.get(provider).copied().unwrap_or(0))
            .saturating_sub(pool.providers.get(provider).map_or(0, |p| p.1));
        own.saturating_add(local.min(quota))
    }
    /// The running-slot bound and the common pool of P8 for this pair.
    fn pair_slots(&self, program: &Program, model: &str, provider: &str, cap: u64) -> u64 {
        let reservations = self.reservations(program);
        let pool = lock(&self.pool).clone();
        self.free_slots(program, provider, cap).min(self.pool_slots(
            program,
            &reservations,
            &pool,
            model,
            provider,
        ))
    }
    /// P8, P10: an additional parallel request of a deal takes one
    /// unpromised slot of C_local and of its provider's limit, if both have one.
    fn claim_extra(&self, provider: &str) -> bool {
        let mut guard = lock(&self.pool);
        let pool = &mut *guard;
        match pool.providers.get_mut(provider) {
            Some(entry) if entry.1 < entry.0 && pool.extra < pool.limit => {
                entry.1 += 1;
                pool.extra += 1;
                true
            }
            _ => false,
        }
    }
    /// P8: `slots` new reservations leave the unpromised pool, if it still
    /// holds them after the additional requests admitted since `tick` read it.
    fn take_slots(&self, provider: &str, slots: u64) -> bool {
        let mut guard = lock(&self.pool);
        let pool = &mut *guard;
        match pool.providers.get_mut(provider) {
            Some(entry)
                if slots <= entry.0.saturating_sub(entry.1)
                    && slots <= pool.limit.saturating_sub(pool.extra) =>
            {
                entry.0 -= slots;
                pool.limit -= slots;
                true
            }
            _ => false,
        }
    }
    /// T section 10.9, M P8: select a usable pair from the applied config
    /// and reserve unpromised capacity before authorizing its group.
    fn claim_probes(
        &self,
        program: &mut Program,
        reservations: &mut Reservations,
        renewal_rechecks: &BTreeSet<(String, String)>,
        actions: &mut Vec<Action>,
    ) {
        let mut providers = self.providers();
        if let Some(last) = &program.last_probe_provider {
            let split = providers.partition_point(|provider| provider <= last);
            providers.rotate_left(split);
        }
        for provider in &providers {
            if program.capacity_seq.is_none()
                || program.probe_refresh_after.is_some()
                || program.probe_claims.contains_key(provider)
                || reservations.unknown
            {
                continue;
            }
            let status = &program.status["profiles"][provider];
            if status["ready"] != true {
                continue;
            }
            let pairs: Vec<(&String, u64)> = program
                .config
                .iter()
                .flat_map(|config| &config.models)
                .filter_map(|(model, pairs)| Some((model, u64::from(pairs.get(provider)?.deals))))
                .filter(|(model, _)| {
                    status["models"]
                        .as_array()
                        .is_some_and(|models| models.iter().any(|id| id == model.as_str()))
                })
                .collect();
            let probe = |model: &String| &status["probe"][model.as_str()];
            let after = program.claimed_after.get(provider);
            let retry = after.is_none_or(|(_, read)| *read != program.status_accepted);
            let usable = |model: &String, deals: u64| {
                deals > 0
                    || reservations
                        .pairs
                        .get(&(model.clone(), provider.clone()))
                        .is_some_and(|pair| pair.deals > 0)
            };
            // A renewal can recheck one member within the existing bound; it
            // is not a request to promote upstream concurrency. The pair
            // whose last probe is the oldest comes first, so a model that
            // always fails does not keep the others from their renewals.
            let waiting = pairs
                .iter()
                .filter(|(model, deals)| {
                    let latest = probe(model);
                    let due = if latest["ok"] == true {
                        renewal_rechecks.contains(&((*model).clone(), provider.clone()))
                    } else {
                        latest.is_null() || !latest["at"].is_null()
                    };
                    retry && usable(model, *deals) && due
                })
                .min_by_key(|(model, _)| probe(model)["at"].as_u64())
                .map(|(model, _)| *model);
            // A higher trial of a passed pair is claimed again only once its
            // group changed since the last claim (a renewal recheck or a
            // recovery) or after a config application: a deferral retries
            // at the next existing trigger, not at every status read.
            let unclaimed = |model: &String| {
                after.is_none_or(|(groups, _)| !groups.contains(&probe(model)["request_id"]))
            };
            let higher = || {
                pairs.iter().find_map(|(model, deals)| {
                    (usable(model, *deals) && probe(model)["ok"] == true && unclaimed(model))
                        .then_some(*model)
                })
            };
            let Some(model) = waiting.or_else(higher) else {
                continue;
            };
            let ordinary_probe = waiting.is_some();
            let is_recheck = ordinary_probe && probe(model)["ok"] == true;
            let mut guard = lock(&self.pool);
            let pool = &mut *guard;
            let extra = pool.providers.get(provider).map_or(0, |entry| entry.1);
            let demand = pairs
                .iter()
                .map(|(_, deals)| deals)
                .sum::<u64>()
                .saturating_add(extra);
            let limit = slots_max(&status["slots"]);
            // Running ordinary work overlaps a higher trial and counts once.
            let running: u64 = reservations
                .pairs
                .iter()
                .filter(|((_, pair_provider), _)| pair_provider == provider)
                .map(|(_, pair)| pair.active)
                .sum();
            let (total, running) = if is_recheck {
                (1, 0)
            } else if ordinary_probe {
                if probe(model).is_null() {
                    (1, 0)
                } else {
                    let total = demand.max(1).min(limit.max(1));
                    (total, running.min(total - 1))
                }
            } else {
                if demand <= limit {
                    continue;
                }
                (demand, running)
            };
            // P8: the unused part of a limit is not a reservation. A group leaves
            // only what still-qualified pairs request within their prior
            // bounds and have not reserved yet.
            let mut requested: BTreeMap<&str, u64> = BTreeMap::new();
            for (model, pairs) in program.config.iter().flat_map(|config| &config.models) {
                for (other, pair) in pairs {
                    if (!ordinary_probe || other != provider) && program.qualified(other, model) {
                        let own = &(model.clone(), other.clone());
                        let held = reservations.pairs.get(own).map_or(0, Reserved::reserved);
                        *requested.entry(other).or_default() +=
                            u64::from(pair.deals).saturating_sub(held);
                    }
                }
            }
            let offered: u64 = requested
                .iter()
                .filter_map(|(other, slots)| {
                    let entry = pool.providers.get(*other)?;
                    Some(entry.0.saturating_sub(entry.1).min(*slots))
                })
                .sum();
            // One probe takes any unpromised slot, after the offers took theirs
            // and only until its outcome; otherwise two endpoints that
            // request all of C_local would keep each other from every probe.
            let unpromised = pool.limit.saturating_sub(pool.extra);
            let local = unpromised
                .saturating_sub(offered)
                .max(unpromised.min(u64::from(ordinary_probe)))
                .min(program.status["slots"]["free"].as_u64().unwrap_or(0));
            let provider_free = pool
                .providers
                .get(provider)
                .map_or(0, |entry| entry.0.saturating_sub(entry.1));
            let slots = total.saturating_sub(running).min(if ordinary_probe {
                local.min(provider_free)
            } else {
                local
            });
            if slots == 0 {
                continue;
            }
            let provider_slots = if ordinary_probe { slots } else { 0 };
            if provider_slots > 0 {
                let entry = pool.providers.get_mut(provider).expect("reserved provider");
                entry.0 -= provider_slots;
                let sum = reservations.providers.entry(provider.clone()).or_default();
                *sum = sum.saturating_add(provider_slots);
            }
            pool.limit -= slots;
            drop(guard);
            reservations.total = reservations.total.saturating_add(slots);
            let after = pairs
                .iter()
                .map(|(model, _)| probe(model)["request_id"].clone())
                .collect();
            let model = model.clone();
            program
                .claimed_after
                .insert(provider.clone(), (after, program.status_accepted));
            if !ordinary_probe {
                program
                    .trials
                    .insert(provider.clone(), (model.clone(), None));
            }
            // A new seller process must not alias an old completed claim
            // in a surviving miner. Polls retain the exact generated ID.
            let id = loop {
                let id = OsRng.next_u64();
                if id != 0 && !program.probe_claims.values().any(|claim| claim.id == id) {
                    break id;
                }
            };
            program.last_probe_provider = Some(provider.clone());
            program.probe_claims.insert(
                provider.clone(),
                ProbeClaim {
                    model,
                    id,
                    total,
                    slots,
                    provider_slots,
                    recheck: is_recheck,
                    due: true,
                },
            );
        }
        for (provider, claim) in &mut program.probe_claims {
            if std::mem::take(&mut claim.due) {
                actions.push(Action::ProbeClaim {
                    body: json!({"probe_claim":{"provider":provider,"model":claim.model,
                        "id":claim.id,"total":claim.total,"slots":claim.slots}}),
                });
            }
        }
    }
    /// T section 10.9: each held probe claim is asked for its outcome again.
    pub(crate) fn claims_due(&self) {
        for claim in self.program().probe_claims.values_mut() {
            claim.due = true;
        }
    }
    /// T section 10.9: the core's answer to the claim `body`: once the group
    /// ended or was deferred, its slots return to the pool. Without an answer
    /// the claim stays held.
    pub(crate) fn probe_claim_answer(&self, body: &Value, reply: &Value) {
        let claim = &body["probe_claim"];
        if reply["probe_claim"]["done"] != true || reply["probe_claim"]["id"] != claim["id"] {
            return;
        }
        let mut program = self.program();
        let held = claim["provider"]
            .as_str()
            .and_then(|provider| program.probe_claims.get(provider))
            .is_some_and(|held| claim["id"] == held.id);
        if held {
            let provider = claim["provider"].as_str().unwrap_or_default();
            if let Some(ended) = program
                .probe_claims
                .remove(provider)
                .filter(|ended| ended.recheck)
            {
                program.rechecked.insert((provider.to_owned(), ended.model));
            }
            // Do not start another group in this same dispatch from stale
            // qualification. The existing background view read refreshes it.
            program.probe_refresh_after = Some(program.status_read_sequence);
        }
    }
    /// P8: a request that ran in an unpromised slot no longer runs.
    fn stopped(&self, provider: &str, pending: &Pending) {
        if pending.extra && !pending.submitted {
            let mut guard = lock(&self.pool);
            let pool = &mut *guard;
            pool.extra = pool.extra.saturating_sub(1);
            if let Some(entry) = pool.providers.get_mut(provider) {
                entry.1 = entry.1.saturating_sub(1);
            }
        }
    }
    /// P7: an offer only in a book with its `tee.book.created` event.
    fn desired_offer(
        &self,
        program: &Program,
        model: &str,
        provider: &str,
        now: u64,
        mono_ms: u64,
        free: u64,
    ) -> Option<Value> {
        program
            .books_ready
            .contains(model)
            .then(|| self.offer_terms(program, model, provider, now, mono_ms, free))
            .flatten()
    }
    fn offer_terms(
        &self,
        program: &Program,
        model: &str,
        provider: &str,
        now: u64,
        mono_ms: u64,
        free: u64,
    ) -> Option<Value> {
        if free == 0
            || !program.clock_set
            || program.ending
            || !program.registered(now)
            || !program.view_serves_new_deals(mono_ms)
        {
            return None;
        }
        let pair = self.pair_config(program, model, provider)?;
        // P8, T §4: the miner's actual status: the endpoint's exact discovered
        // model and its passed qualification; a revoked grant has no profile.
        let status = &program.status["profiles"][provider];
        if !status["models"]
            .as_array()
            .is_some_and(|models| models.iter().any(|m| m == model))
            || !program.qualified(provider, model)
        {
            return None;
        }
        // P2: the offered bound, never above a known actual limit, or the
        // actual limit; without either the pair is not offered.
        let actual = status["context_lengths"][model]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n > 0);
        let length = match (pair.context_length, actual) {
            (Some(offered), Some(actual)) if offered > actual => return None,
            (Some(offered), _) => offered,
            (None, actual) => actual?,
        };
        let mut offer = json!({"book":hex::encode(self.book(model)),
            "wallet_pubkey":hex::encode(self.identities.wallet),
            "prices":pair.prices,"provider":provider,"model":model,"context_length":length});
        if let Some(profile) = evidence::selected_profile(provider, model) {
            self.protected_time_for(program, now, mono_ms)?;
            offer["tee_profile_sha256"] = json!(hex::encode(profile));
        }
        Some(offer)
    }
    /// Whether the wallet may send this call at the guest time `now` and the
    /// monotonic `mono_ms` (P6, P13, P15, P16, S5).
    pub(crate) fn call_allowed(&self, call: &WalletCall, now: u64, mono_ms: u64) -> bool {
        let _view = (call.method == "sell")
            .then(|| self.offer_view.read().unwrap_or_else(|e| e.into_inner()));
        let program = self.program();
        if !program.clock_started {
            return false;
        }
        if call.method == "withdraw" {
            return true;
        }
        match call.method.as_str() {
            // P7
            "receive" => self
                .book_model(&call.to)
                .is_some_and(|model| program.lacks_book(&model)),
            "verify" => {
                call.to == self.identities.verifier
                    && program.challenge_expires_at.is_some_and(|end| now < end)
                    && program.pending_verification.as_ref() == Some(&call.body)
            }
            // P8: a `sell` goes out only while it is its model's current
            // offer with `offer_rent` and the money that the count needs, so
            // one that carries only `offer_rent` only while the count holds
            // one fee for each free slot, at least one `deal_network_fee`.
            "sell" => self.sell_allowed(&program, call, now, mono_ms),
            "invoice" | "refusal" => {
                (call.method != "invoice" || program.registered(now))
                    && self.deal(&call.to).is_some_and(|deal| {
                        let state = deal.state();
                        call.body["n"].as_u64().is_some_and(|n| {
                            state.pending.contains_key(&n) && !state.closed.contains(&n)
                        }) && state.ends_at.is_none_or(|end| now <= end)
                    })
            }
            "handover" => {
                self.needs_handover(&call.to)
                    && self.deal(&call.to).is_some_and(|deal| {
                        deal.state().handover_signed.as_ref() == Some(&call.body)
                    })
            }
            // P15: by the newest block's time, not by the guest clock; a
            // `key_change` waits for no time (S5).
            "close" => {
                let chain = program.newest_block_ms.map(|ms| ms / 1000);
                self.deal(&call.to).is_some_and(|deal| {
                    let state = deal.state();
                    chain.is_some_and(|chain| match state.ends_at {
                        Some(end) => chain > end,
                        None => {
                            call.body["reason"] == 1
                                || chain > state.last_activity.saturating_add(deal.idle_s)
                        }
                    })
                })
            }
            _ => true,
        }
    }
    fn sell_allowed(&self, program: &Program, call: &WalletCall, now: u64, mono_ms: u64) -> bool {
        self.book_model(&call.to)
            .zip(call.provider())
            .is_some_and(|(model, provider)| {
                let cap = self.pair_capacity(program, &model, provider);
                let free = self.pair_slots(program, &model, provider, cap);
                let desired = self.desired_offer(program, &model, provider, now, mono_ms, free);
                let rent = self.offer_rent(program);
                let offers = self.book_offers(&model).expect("known book");
                let offers = lock(&offers);
                let Some(offer) = offers.get(provider) else {
                    return false;
                };
                let value = self.offer_value(program, offer, free);
                !program.withdraw_waiting(&call.to, provider, offer.stored.is_some())
                    && offer.standing_slots().is_none_or(|slots| slots <= cap)
                    && offer.active.as_ref().is_some_and(|a| {
                        call.body["signed_at"] == a.signed_at
                            && offer.active_protection().is_none_or(|proof| {
                                self.protected_offer_current(proof, program, now, mono_ms)
                            })
                            && self
                                .pair_config(program, &model, provider)
                                .is_some_and(|p| p.deals == a.cap)
                    })
                    && value
                        .zip(rent)
                        .map(|(value, rent)| rent.saturating_add(value))
                        == Some(call.value)
                    && value
                        .and_then(|value| self.allocation(program, value))
                        .is_some_and(|(slots, backing)| {
                            call.body["add_slots"] == slots && call.body["slot_backing"] == backing
                        })
                    && desired.is_some_and(|desired| {
                        desired["tee_profile_sha256"]
                            == call.body["protected"]["tee_profile_sha256"]
                            && ["prices", "provider", "context_length"]
                                .iter()
                                .all(|key| desired[*key] == call.body["offer"][*key])
                    })
            })
    }
    pub(crate) fn lacks_book(&self, model: &str) -> bool {
        self.program().lacks_book(model)
    }
    /// P8: a model of `config` has no passed start probe in the status read
    /// last.
    pub(crate) fn probing(&self) -> bool {
        let program = self.program();
        program.probe_refresh_after.is_some()
            || program.config.as_ref().is_some_and(|config| {
                config.models.iter().any(|(model, pairs)| {
                    pairs.keys().any(|provider| {
                        program.status["profiles"][provider]["probe"][model]["ok"] != true
                    })
                })
            })
    }
    /// P8: the money that brings the offer's counted funds to one handover
    /// fee for each of `free` slots, after earlier withdrawals are reconciled.
    fn offer_value(&self, program: &Program, offer: &OfferState, free: u64) -> Option<u128> {
        let fee = self.handover_fee(program)?;
        if !offer.withdrawn_at_start || offer.withdraw_again.is_some() {
            return None;
        }
        if offer
            .stored
            .and_then(|stored| stored.terms)
            .is_some_and(|terms| terms.backing != fee)
        {
            return None;
        }
        let funds = offer.funds?;
        Some(fee.saturating_mul(free.into()).saturating_sub(funds))
    }
    /// P8, G10: the signed slot increment and frozen per-slot backing of a
    /// `sell` that adds `value` to the offer's funds: whole handover fees.
    fn allocation(&self, program: &Program, value: u128) -> Option<(Value, Value)> {
        let fee = self.handover_fee(program)?;
        let slots = u32::try_from(value.checked_div(fee)?).ok()?;
        // A `Value` number holds at most u64: a wider backing stays its exact
        // decimal digits, which the miner request and `sell` write as the u128
        // (T §10.10, G12).
        let backing = u64::try_from(fee).map_or_else(|_| json!(fee.to_string()), |fee| json!(fee));
        Some((json!(slots), backing))
    }
    /// G8, B1, B2: `offer_rent` at the market values read last, exactly as the book charges it.
    fn offer_rent(&self, program: &Program) -> Option<u128> {
        let market = program.market.as_ref()?;
        Some(tee_market_api::book::offer_rent(market.offer_lifetime_s))
    }
    /// G8, B5: the handover fee of a deal at the market values read last.
    fn handover_fee(&self, program: &Program) -> Option<u128> {
        let market = program.market.as_ref()?;
        economics::deal_minimum_funding(
            self.fees.deploy,
            self.fees.rent_per_day,
            self.fees.payout,
            tee_market_api::STREAM_TERMINAL_ROUTES,
            market.closing_s,
            market.stream_idle_s,
        )
    }
    /// G8, S3: the stream's actual native balance less what its invoice keeps
    /// for the close and the admitted requests not yet settled on chain; none
    /// while the balance is unknown. Each request's cost includes its required
    /// report route and any seller payout route.
    fn free_money(&self, state: &DealState) -> u128 {
        let costs = state
            .pending
            .values()
            .try_fold(0u128, |total, p| total.checked_add(p.cost));
        match (state.balance, costs) {
            (Some(balance), Some(costs)) => balance
                .saturating_sub(economics::invoice_keep())
                .saturating_sub(costs),
            _ => 0,
        }
    }
    /// X1: the streams of the deals that the event view keeps.
    pub(crate) fn streams(&self) -> Vec<[u8; 64]> {
        self.directory().deals.keys().copied().collect()
    }
    /// G8, X1: the stream's native balance in the authenticated account read
    /// after the latest event view; none when that read failed.
    pub(crate) fn stream_balance(&self, stream: &[u8; 64], balance: Option<u128>) {
        if let Some(deal) = self.deal(stream) {
            deal.state().balance = balance;
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}
/// P10: an event that its rule rejects is skipped, and the other events of
/// its batch still apply; the log line has only its status and code (T §16.2).
fn skipped(error: SellerError) {
    println!(
        "{}",
        json!({"event_skipped":{"status":error.status,"code":error.code}})
    );
}
/// T §10.6: `slots.max` of a status entry.
fn slots_max(slots: &Value) -> u64 {
    slots["max"].as_u64().unwrap_or(0)
}
/// T §9.1: the observation of sequence `seq`: each configured pair's
/// `deals` and its P8 counts, and each removed pair that still has a
/// reservation with `requested` 0. Counts are u32.
fn observation(program: &Program, reservations: &Reservations, seq: u64) -> Value {
    if reservations.standing_unknown
        || reservations
            .pairs
            .values()
            .any(|pair| pair.offered > 0 && pair.terms_mismatch)
    {
        return json!({"sale_capacity":null});
    }
    let count = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
    let counts = |requested: u32, pair: Reserved| {
        json!({"requested":requested,"reserved":count(pair.reserved()),
            "offered":count(pair.offered),"active":count(pair.active)})
    };
    let mut models = Map::new();
    for (model, pairs) in program.config.iter().flat_map(|config| &config.models) {
        for (provider, pair) in pairs {
            let reserved = reservations
                .pairs
                .get(&(model.clone(), provider.clone()))
                .copied()
                .unwrap_or_default();
            models.entry(model.clone()).or_insert_with(|| json!({}))[provider] =
                counts(pair.deals, reserved);
        }
    }
    for ((model, provider), pair) in &reservations.pairs {
        let entry = models.entry(model.clone()).or_insert_with(|| json!({}));
        if entry.get(provider).is_none() && pair.reserved() > 0 {
            entry[provider] = counts(0, *pair);
        }
    }
    json!({"sale_capacity":{"config_seq":seq,"models":models}})
}
/// T §12.3, M P10: the kept certificate is its preimage and signature only.
fn certificate_record(cert: &Value) -> Value {
    json!({"preimage":cert["preimage"],"sig":cert["sig"]})
}
/// T §17, M P10: the seller state holds at most this many terminal records
/// of the largest encoded size within the 1 MiB sealed state.
static RECORDS: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
    const SEALED_STATE: usize = 1 << 20;
    let call = WalletCall {
        to: [0xff; 64],
        method: "refusal".into(),
        body: json!({"cert":{"preimage":hex::encode([0xff; 123]),"sig":hex::encode([0xff; 64])}}),
        value: 0,
    };
    let largest = Unsent {
        call,
        cost: u128::MAX,
        receipt: None,
        nonce: Some(u64::MAX),
    };
    let record = serde_json::to_vec(&unsent_value(&[0xff; 64], u64::MAX, &largest))
        .expect("fixed record")
        .len();
    let empty = serde_json::to_vec(&json!({"unsent":[]}))
        .expect("fixed state")
        .len();
    // Each record after the first is preceded by a comma.
    (SEALED_STATE - empty) / (record + 1)
});
fn unsent_value(stream: &[u8; 64], n: u64, unsent: &Unsent) -> Value {
    json!({"stream":hex::encode(stream),"n":n,"method":unsent.call.method,
        "cert":unsent.call.body["cert"],"cost":unsent.cost.to_string(),"nonce":unsent.nonce})
}
/// Where a request's signature check and a certificate's check run with no
/// lock held (P18); the tests stop a thread there.
#[cfg(not(test))]
fn unlocked() {}
#[cfg(test)]
use concurrency_tests::unlocked;

/// T §17: the inference request limit, 600 s.
const INFERENCE_LIMIT_S: u64 = 600;
/// G5: the delivery margin, 300 s.
const DELIVERY_MARGIN_S: u64 = 300;
/// S1, P10: a stream contract keeps its highest paid or refused request
/// number and the 1,023 numbers below it; the seller program admits inside
/// that window.
const REQUEST_WINDOW: u64 = 1024;
fn use_number(used: &mut BTreeSet<u64>, floor: &mut u64, n: u64) {
    used.insert(n);
    let highest = used.last().copied().unwrap_or(n);
    while used
        .first()
        .is_some_and(|lowest| highest - lowest >= REQUEST_WINDOW)
    {
        *floor = used.pop_first().map_or(*floor, |lowest| lowest.max(*floor));
    }
}

/// G8: `ceil(amount × commission_bp / 10,000)`.
fn commission(amount: u128, commission_bp: u32) -> u128 {
    amount
        .saturating_mul(u128::from(commission_bp))
        .div_ceil(10_000)
}

/// B5 and X11.1: the fields of the native opening used to serve the deal.
pub(crate) struct Terms {
    pub(crate) stream: [u8; 64],
    pub(crate) seller_wallet: [u8; 64],
    pub(crate) buyer_wallet: [u8; 64],
    /// M G12: the compact reference of the deal's endpoint.
    provider: [u8; 32],
    buyer: [u8; 32],
    buyer_box: [u8; 32],
    miner: [u8; 32],
    tls: [u8; 32],
    prices: [u64; 3],
    length: u32,
    closing_s: u64,
    idle_s: u64,
    commission_bp: u32,
    protected_profile: Option<[u8; 32]>,
}
impl Terms {
    pub(crate) fn is_deploy(name: &str) -> bool {
        matches!(name, "tee.stream.deployed" | "tee.stream.extended")
    }

    pub(crate) fn from_event(event: &Event) -> Result<Self, SellerError> {
        if event.name == "tee.stream.deployed" {
            return Self::parse(event.source, string(&event.data, "terms")?);
        }
        let opening = ExtendedStream::from_event(event.source, &event.data)
            .ok_or_else(SellerError::malformed)?;
        let init =
            hex::decode(string(&event.data, S1_FIELD)?).map_err(|_| SellerError::malformed())?;
        let terms = opening.terms(&init).ok_or_else(SellerError::malformed)?;
        let prices = terms.seller.prices;
        if terms.seller.context_length == 0
            || terms.closing_s == 0
            || terms.stream_idle_s == 0
            || terms.commission_bp > 10_000
            || prices.cached > prices.input
        {
            return Err(SellerError::malformed());
        }
        Ok(Self {
            stream: opening.stream,
            seller_wallet: terms.seller.wallet.0,
            buyer_wallet: terms.buyer_wallet.0,
            provider: Sha256::digest(&terms.seller.provider).into(),
            buyer: terms.buyer_pubkey,
            buyer_box: terms.buyer_box_pubkey,
            miner: terms.seller.miner_pubkey,
            tls: terms.seller.tls_spki_sha256,
            prices: [prices.input, prices.cached, prices.output],
            length: terms.seller.context_length,
            closing_s: terms.closing_s.into(),
            idle_s: terms.stream_idle_s.into(),
            commission_bp: terms.commission_bp,
            protected_profile: terms.protected.map(|p| p.tee_profile_sha256),
        })
    }

    fn parse(book: [u8; 64], text: &str) -> Result<Self, SellerError> {
        // M G12: a compact deploy event names the endpoint by its 32-byte
        // SHA-256 reference.
        if text.len() != 802 || text.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(SellerError::malformed());
        }
        let raw = hex::decode(text).map_err(|_| SellerError::malformed())?;
        if raw[368] != 32 {
            return Err(SellerError::malformed());
        }
        let provider: [u8; 32] = raw[369..].try_into().expect("fixed terms");
        let mut bytes = [0; 400];
        bytes[..32].copy_from_slice(&book[..32]);
        bytes[32..].copy_from_slice(&raw[..368]);
        let u64_at = |offset: usize| {
            u64::from_be_bytes(bytes[offset..offset + 8].try_into().expect("fixed terms"))
        };
        let positive = |value: u64| {
            u32::try_from(value)
                .ok()
                .filter(|v| *v > 0)
                .ok_or_else(SellerError::malformed)
        };
        let prices = [u64_at(320), u64_at(328), u64_at(336)];
        let length = positive(u64_at(344))?;
        let closing_s = positive(u64_at(352))? as u64;
        let idle_s = positive(u64_at(360))? as u64;
        let commission_bp = u32::try_from(u64_at(368))
            .ok()
            .filter(|bp| *bp <= 10_000)
            .ok_or_else(SellerError::malformed)?;
        if prices[1] > prices[0] {
            return Err(SellerError::malformed());
        }
        let field = |offset: usize| -> [u8; 32] {
            bytes[offset..offset + 32].try_into().expect("fixed terms")
        };
        Ok(Self {
            stream: bytes[..64].try_into().expect("fixed terms"),
            seller_wallet: bytes[64..128].try_into().expect("fixed terms"),
            buyer_wallet: bytes[128..192].try_into().expect("fixed terms"),
            provider,
            buyer: field(192),
            buyer_box: field(224),
            miner: field(256),
            tls: field(288),
            prices,
            length,
            closing_s,
            idle_s,
            commission_bp,
            protected_profile: None,
        })
    }
}

fn reserve(length: u32, prices: [u64; 3], max: Option<u32>) -> Result<u128, SellerError> {
    let l = length as u128;
    let numerator = match max {
        None => l * prices[0].max(prices[2]) as u128,
        Some(m) => l * prices[0] as u128 + m as u128 * prices[2].saturating_sub(prices[0]) as u128,
    };
    Ok(numerator.div_ceil(1_000_000))
}
pub(crate) fn request_context(address: [u8; 64], n: u64) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"tee-market/v1/context\0");
    hash.update(address);
    hash.update(n.to_be_bytes());
    hash.finalize().into()
}
fn max_tokens(body: &Value, length: u32) -> Result<Option<u32>, SellerError> {
    match body.get("max_tokens") {
        None => Ok(None),
        Some(v) => {
            let max = v
                .as_u64()
                .filter(|m| *m <= length as u64)
                .ok_or_else(|| SellerError::new(413, "too_large"))?;
            Ok(Some(max as u32))
        }
    }
}
fn parse_market(value: &Value) -> Result<Market, SellerError> {
    let market: Market =
        serde_json::from_value(value.clone()).map_err(|_| SellerError::malformed())?;
    if market.offer_lifetime_s == 0
        || u64::from(market.closing_s) < INFERENCE_LIMIT_S + DELIVERY_MARGIN_S
        || market.stream_idle_s == 0
        || market.commission_bp > 10_000
        || market.referral_bp > 10_000
    {
        return Err(SellerError::malformed());
    }
    let _ = (market.book_keep, market.top_up);
    Ok(market)
}
/// M K3: a miner release of an `add`: its platform byte, id and `measurements`.
type AddedRelease = (u8, [u8; 32], Vec<u8>);

/// M K3: the miner releases of a proved `code_store.add` input linked to an
/// event, in its `input` field (the ABI bytes of `AddArgs`: `snapshot_hash`,
/// the module release, the miner releases with their platform byte, release
/// id and exact `measurements`, `csp_ids`, the adapter digests); `None` for any other input, as the
/// empty body of a continuing `add`.
fn added_releases(data: &Value) -> Option<Vec<AddedRelease>> {
    struct Reader<'a>(&'a [u8]);
    impl<'a> Reader<'a> {
        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            let (head, rest) = self.0.split_at_checked(n)?;
            self.0 = rest;
            Some(head)
        }
        fn u32(&mut self) -> Option<usize> {
            Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?) as usize)
        }
        fn data(&mut self) -> Option<&'a [u8]> {
            let n = self.u32()?;
            self.take(n)
        }
    }
    let input = hex::decode(data["input"].as_str()?).ok()?;
    let mut body = Reader(&input);
    let mut args = Reader(body.data()?);
    if !body.0.is_empty() {
        return None;
    }
    args.take(32)?;
    args.take(32)?;
    args.data()?;
    let mut releases = Vec::new();
    for _ in 0..args.u32()? {
        let platform = args.take(1)?[0];
        let id = args.take(32)?.try_into().ok()?;
        releases.push((platform, id, args.data()?.to_vec()));
    }
    args.data()?;
    for _ in 0..args.u32()? {
        args.take(32)?;
    }
    args.0.is_empty().then_some(releases)
}

/// M K3: the platform byte of a miner release of `platform`.
fn platform_byte(platform: &str) -> Option<u8> {
    match platform {
        "tdx" => Some(1),
        "snp" => Some(2),
        "nitro" => Some(3),
        _ => None,
    }
}

/// T §10.13: the local public appraisal opening of the miner's registered
/// release: its exact K3 `measurements` and the raw collateral of the applied
/// `config` (market P2); `None` without either.
fn local_opening(program: &Program) -> Option<Value> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let release_id = program.registration.as_ref()?.release_id;
    let measurements = program.measurements.get(&release_id)?;
    let collateral = program.config.as_ref()?.collateral.as_ref()?;
    let collateral = serde_json::to_vec(collateral).ok()?;
    Some(json!({"local_release":hex::encode(release_id),
        "measurements":STANDARD.encode(measurements),"collateral":STANDARD.encode(collateral)}))
}

fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str, SellerError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(SellerError::malformed)
}
fn text<'a>(value: &'a Value, key: &str, subkey: &str) -> Result<&'a str, SellerError> {
    string(&value[key], subkey)
}
/// G10, G12: the v2 offer fields that the miner signs and `sell` carries
/// after `context_length`.
pub(crate) const OFFER_V2_FIELDS: [&str; 5] = [
    "add_slots",
    "slot_backing",
    "expires_at",
    "boost_previous_signed_at",
    "boost_through",
];
/// P8: two offer bodies with the same terms (G10 v1 fields), whatever their
/// allocation and deadline.
fn same_terms(a: &Value, b: &Value) -> bool {
    [
        "book",
        "wallet_pubkey",
        "prices",
        "provider",
        "model",
        "context_length",
        "tee_profile_sha256",
    ]
    .iter()
    .all(|key| a[*key] == b[*key])
}

fn number(value: &Value, key: &str) -> Result<u64, SellerError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(SellerError::malformed)
}
pub(crate) fn amount(value: &Value, key: &str) -> Result<u128, SellerError> {
    let value = value.get(key).ok_or_else(SellerError::malformed)?;
    if let Some(value) = value.as_u64() {
        return Ok(value as u128);
    }
    let digits = value.as_str().ok_or_else(SellerError::malformed)?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(SellerError::malformed());
    }
    digits.parse().map_err(|_| SellerError::malformed())
}
/// V5: a `tee.verified` `hw_identity` for SNP or TDX, the compact JSON of the
/// core's `HardwareIdentity`.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum HardwareIdentity {
    Tdx { ppid: String, fmspc: String },
    Snp { chip_id: String, key_type: String },
}
/// P4, V8, T §22: the machine a `tee.verified` `hw_identity` names, the
/// SHA-256 of its SNP `CHIP_ID` or TDX PPID; none when it is empty (Nitro).
fn machine_hash(hw_identity: &str) -> Result<Option<[u8; 32]>, SellerError> {
    if hw_identity.is_empty() {
        return Ok(None);
    }
    let digest = match serde_json::from_str(hw_identity).map_err(|_| SellerError::malformed())? {
        HardwareIdentity::Tdx { ppid, fmspc } => {
            decode_hex::<6>(&fmspc)?;
            Sha256::digest(decode_hex::<16>(&ppid)?)
        }
        HardwareIdentity::Snp { chip_id, key_type } => {
            if !matches!(key_type.as_str(), "vcek" | "vlek") {
                return Err(SellerError::malformed());
            }
            Sha256::digest(decode_hex::<64>(&chip_id)?)
        }
    };
    Ok(Some(digest.into()))
}
pub(crate) fn decode_hex<const N: usize>(text: &str) -> Result<[u8; N], SellerError> {
    if text.len() != N * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(SellerError::malformed());
    }
    let mut result = [0; N];
    hex::decode_to_slice(text, &mut result).map_err(|_| SellerError::malformed())?;
    Ok(result)
}
/// M G12: the provider reference of a compact offer event, the raw SHA-256
/// of the exact canonical endpoint.
fn event_provider(encoded: &str) -> Result<[u8; 32], SellerError> {
    decode_hex::<32>(encoded)
}
/// M G12: SHA-256 of the exact canonical endpoint bytes, the provider
/// reference of compact events, `withdraw` and `order`.
pub(crate) fn provider_digest(url: &str) -> [u8; 32] {
    Sha256::digest(url.as_bytes()).into()
}
/// M P10, T §10.6: the fields of a buyer's request body that admission reads,
/// `model`, `stream` and `max_tokens`, from a body that is one JSON object
/// without duplicate fields at any depth. The body is checked without a
/// parsed copy of it: only the keys of its open objects are indexed, as
/// offsets into the body, and a key with escapes is decoded once. The index
/// is held on the stack for objects of few keys; beyond them, each of its
/// allocations is first reserved in `used` within `budget`, the buffer budget
/// that holds the body, and without room the body gets the receipt-free
/// `503 not_ready` (T §10.6). A `max_tokens` that is not an unsigned integer
/// is kept as `null`.
fn request_head(bytes: &[u8], used: &AtomicUsize, budget: usize) -> Result<Value, SellerError> {
    use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
    use std::mem::size_of;
    /// The keys of an object held on the stack before the index allocates.
    const INLINE: usize = 8;
    /// Set in `Key::len` for a key in `Index::decoded`.
    const DECODED: u32 = 1 << 31;
    /// An object key: its offset and length in the body, or in
    /// `Index::decoded` with `DECODED` set.
    #[derive(Clone, Copy, Default)]
    struct Key {
        at: u32,
        len: u32,
    }
    struct Index<'b> {
        body: &'b [u8],
        decoded: Vec<u8>,
        used: &'b AtomicUsize,
        budget: usize,
        /// The bytes this index reserved in `used`.
        held: usize,
        /// A reservation found no room.
        full: bool,
    }
    impl Index<'_> {
        fn text(&self, key: Key) -> &[u8] {
            let (source, len) = if key.len & DECODED == 0 {
                (self.body, key.len)
            } else {
                (&self.decoded[..], key.len & !DECODED)
            };
            &source[key.at as usize..][..len as usize]
        }
        /// Room in `vec` for `more` entries, reserved first; false without room.
        fn grow<T, E: Error>(&mut self, vec: &mut Vec<T>, more: usize) -> Result<(), E> {
            if vec.capacity() - vec.len() >= more {
                return Ok(());
            }
            let add = vec.capacity().max(more);
            let bytes = add * size_of::<T>();
            let budget = self.budget;
            if self
                .used
                .fetch_update(SeqCst, SeqCst, |u| {
                    u.checked_add(bytes).filter(|total| *total <= budget)
                })
                .is_err()
            {
                self.full = true;
                return Err(E::custom("no buffer room"));
            }
            self.held += bytes;
            vec.reserve_exact(add);
            Ok(())
        }
        fn give(&mut self, bytes: usize) {
            self.used.fetch_sub(bytes, SeqCst);
            self.held -= bytes;
        }
    }
    impl Drop for Index<'_> {
        fn drop(&mut self) {
            self.used.fetch_sub(self.held, SeqCst);
        }
    }
    /// The keys of one open object.
    struct Keys {
        inline: [Key; INLINE],
        count: usize,
        spilled: Vec<Key>,
    }
    impl Keys {
        fn new() -> Self {
            Keys {
                inline: [Key::default(); INLINE],
                count: 0,
                spilled: Vec::new(),
            }
        }
        fn push<E: Error>(&mut self, index: &mut Index<'_>, key: Key) -> Result<(), E> {
            if self.spilled.is_empty() && self.count < INLINE {
                self.inline[self.count] = key;
                self.count += 1;
                return Ok(());
            }
            if self.spilled.is_empty() {
                index.grow(&mut self.spilled, 2 * INLINE)?;
                self.spilled.extend_from_slice(&self.inline);
            }
            index.grow(&mut self.spilled, 1)?;
            self.spilled.push(key);
            Ok(())
        }
        /// Fails on a key held twice, then releases the reserved entries.
        fn unique<E: Error>(mut self, index: &mut Index<'_>) -> Result<(), E> {
            let keys = if self.spilled.is_empty() {
                &mut self.inline[..self.count]
            } else {
                &mut self.spilled[..]
            };
            keys.sort_unstable_by(|a, b| index.text(*a).cmp(index.text(*b)));
            let duplicate = keys
                .windows(2)
                .any(|pair| index.text(pair[0]) == index.text(pair[1]));
            index.give(self.spilled.capacity() * size_of::<Key>());
            if duplicate {
                return Err(E::custom("duplicate field"));
            }
            Ok(())
        }
    }
    /// Reads an object key into the index.
    struct KeySeed<'i, 'b>(&'i mut Index<'b>);
    impl<'de, 'b: 'de> DeserializeSeed<'de> for KeySeed<'_, 'b> {
        type Value = Key;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Key, D::Error> {
            deserializer.deserialize_str(self)
        }
    }
    impl<'de, 'b: 'de> Visitor<'de> for KeySeed<'_, 'b> {
        type Value = Key;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a key")
        }
        fn visit_borrowed_str<E: Error>(self, v: &'de str) -> Result<Key, E> {
            let at = v.as_ptr() as usize - self.0.body.as_ptr() as usize;
            Ok(Key {
                at: at as u32,
                len: v.len() as u32,
            })
        }
        fn visit_str<E: Error>(self, v: &str) -> Result<Key, E> {
            let index = self.0;
            let mut decoded = std::mem::take(&mut index.decoded);
            let grown = index.grow(&mut decoded, v.len());
            index.decoded = decoded;
            grown?;
            let at = index.decoded.len() as u32;
            index.decoded.extend_from_slice(v.as_bytes());
            Ok(Key {
                at,
                len: v.len() as u32 | DECODED,
            })
        }
    }
    /// Any JSON value without duplicate fields; `Some` for an unsigned integer.
    struct Checked<'i, 'b>(&'i mut Index<'b>);
    impl<'de, 'b: 'de> DeserializeSeed<'de> for Checked<'_, 'b> {
        type Value = Option<u64>;
        fn deserialize<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Option<u64>, D::Error> {
            deserializer.deserialize_any(self)
        }
    }
    impl<'de, 'b: 'de> Visitor<'de> for Checked<'_, 'b> {
        type Value = Option<u64>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON value")
        }
        fn visit_u64<E>(self, v: u64) -> Result<Option<u64>, E> {
            Ok(Some(v))
        }
        fn visit_i64<E>(self, _: i64) -> Result<Option<u64>, E> {
            Ok(None)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Option<u64>, E> {
            Ok(None)
        }
        fn visit_bool<E>(self, _: bool) -> Result<Option<u64>, E> {
            Ok(None)
        }
        fn visit_str<E>(self, _: &str) -> Result<Option<u64>, E> {
            Ok(None)
        }
        fn visit_unit<E>(self) -> Result<Option<u64>, E> {
            Ok(None)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Option<u64>, A::Error> {
            while seq.next_element_seed(Checked(&mut *self.0))?.is_some() {}
            Ok(None)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Option<u64>, A::Error> {
            let index = self.0;
            let mut keys = Keys::new();
            while let Some(key) = map.next_key_seed(KeySeed(&mut *index))? {
                map.next_value_seed(Checked(&mut *index))?;
                keys.push(index, key)?;
            }
            keys.unique(index)?;
            Ok(None)
        }
    }
    struct Head<'i, 'b>(&'i mut Index<'b>);
    impl<'de, 'b: 'de> Visitor<'de> for Head<'_, 'b> {
        type Value = Map<String, Value>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let index = self.0;
            let mut head = Map::new();
            let mut keys = Keys::new();
            while let Some(key) = map.next_key_seed(KeySeed(&mut *index))? {
                let field = match index.text(key) {
                    b"model" => "model",
                    b"stream" => "stream",
                    b"max_tokens" => "max_tokens",
                    _ => "",
                };
                match field {
                    "model" => {
                        head.insert("model".into(), Value::String(map.next_value()?));
                    }
                    "stream" => {
                        head.insert("stream".into(), Value::Bool(map.next_value()?));
                    }
                    "max_tokens" => {
                        let count = map.next_value_seed(Checked(&mut *index))?;
                        head.insert("max_tokens".into(), count.into());
                    }
                    _ => {
                        map.next_value_seed(Checked(&mut *index))?;
                    }
                }
                keys.push(index, key)?;
            }
            keys.unique(index)?;
            Ok(head)
        }
    }
    let mut index = Index {
        body: bytes,
        decoded: Vec::new(),
        used,
        budget,
        held: 0,
        full: false,
    };
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let head = deserializer
        .deserialize_map(Head(&mut index))
        .and_then(|head| deserializer.end().map(|()| head));
    match head {
        Ok(head) => Ok(Value::Object(head)),
        Err(_) if index.full => Err(SellerError::not_ready()),
        Err(_) => Err(SellerError::malformed()),
    }
}
pub(crate) fn strict_json(bytes: &[u8]) -> Result<Value, SellerError> {
    seller_config::strict_json(bytes).ok_or_else(SellerError::malformed)
}
