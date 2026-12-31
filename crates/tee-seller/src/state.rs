use crate::calls;
use crate::evidence;
use crate::network::code::Selected;
use crate::policy_opening::{policy_opening, PolicyOpening};
use crate::stream_opening::{ExtendedStream, S1_FIELD};
use crate::Funds;
use ed25519_dalek::{Signature, VerifyingKey};
use rand_core::{OsRng, RngCore};
use sandbox_records::{protected::AppraisalTime, Record as _};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst},
        Arc, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tee_confidential_verify::release_profile;
use tee_market_api::{cert_status, economics, Decode as _, Encode as _, Rates, Tmu5};
use tee_miner_provider_api::endpoint::{endpoint_host, host_port};
use tee_miner_provider_api::form;
use tee_miner_provider_api::prices::{self, PriceList as _};
use tee_miner_provider_api::sale::Sale;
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
    /// M K1: the Book address of the canonical model name and the pricing method.
    pub book: BookOf,
    /// The contract with the deployer and miner code (`tee.release.admitted`, P17).
    pub releases: [u8; 64],
    /// The miner's platform kind as `tee.release.admitted` names it (P17).
    pub platform: String,
}

/// M K1: the Book address of the canonical model name and the pricing method, `None` for a model without one.
pub type BookOf = Arc<dyn Fn(&str, u64) -> Option<[u8; 64]> + Send + Sync>;
/// B13: the event's exact name must bind its hash; `flags` is the pricing method.
pub(crate) fn created_book(data: &Value) -> Option<(&str, u64)> {
    let name = data["model_name"].as_str()?;
    let flags = data["flags"].as_u64()?;
    if tee_market_api::ModelName::new(name.as_bytes()).is_none()
        || flags >= prices::METHODS
        || decode_hex::<32>(data["model_hash"].as_str()?).ok()?
            != <[u8; 32]>::from(Sha256::digest(name.as_bytes()))
    {
        return None;
    }
    Some((name, flags))
}

#[test]
fn book_creation_name_is_canonical_and_hash_bound() {
    let name = "Org/Model-v1.2";
    let good = serde_json::json!({
        "flags": 0,
        "model_hash": hex::encode(Sha256::digest(name)),
        "model_name": name,
    });
    assert_eq!(created_book(&good), Some((name, 0)));
    for wrong in ["org/Model-v1.2", "Org/Model-v1.2 ", ""] {
        let mut event = good.clone();
        event["model_name"] = serde_json::json!(wrong);
        assert!(created_book(&event).is_none());
    }
    let mut event = good.clone();
    event["flags"] = serde_json::json!(7);
    assert_eq!(created_book(&event), Some((name, 7)));
    event["flags"] = serde_json::json!(8);
    assert!(created_book(&event).is_none());
    event = good;
    event.as_object_mut().unwrap().remove("model_name");
    assert!(created_book(&event).is_none());
}

/// P3, P17: the name under which the seller keeps an endpoint that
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
    /// What the deal pays for the Book's report of one request with a short price list (S3);
    /// `report` gives it for each list.
    pub invoice_report: u128,
    /// `work_fee`, of one work delivery.
    pub work: u128,
    /// `init_fee` and `callback_fee`.
    pub deploy: u128,
}

impl Fees {
    /// The fixed input amounts checked by the pinned market contracts.
    pub fn market() -> Self {
        Self {
            rent_per_day: (tee_market_api::RENT_BYTES + tee_market_api::STREAM_EXTRA_RENT_BYTES)
                * 86_400,
            payout: tee_market_api::PAYOUT_FEE,
            invoice_report: report_funding(&one_price(), 1, false),
            work: tee_market_api::STREAM_REPORT_COST,
            deploy: tee_market_api::INIT_FEE + tee_market_api::CALLBACK_FEE,
        }
    }

    /// G8, S3: what a deal with these prices keeps for the Book's report of `rows` requests;
    /// `covered`: the deal is the covered purchase of a Sandbox order.
    pub fn report(&self, rates: &Rates, rows: usize, covered: bool) -> u128 {
        self.invoice_report
            .saturating_add(report_funding(rates, rows, covered))
            .saturating_sub(report_funding(&one_price(), 1, false))
    }
}

/// The shortest price list.
fn one_price() -> Rates {
    Rates {
        text_sha256: [0; 32],
        lines: vec![tee_market_api::RateLine {
            kind: 0,
            size: 0,
            variant: 0,
            up_to: 0,
            price: 1,
        }],
    }
}

/// G8, S3: the most that the Book's report of `rows` requests takes from a deal: each request uses
/// every price kind at its highest price.
fn report_funding(rates: &Rates, rows: usize, covered: bool) -> u128 {
    use tee_market_api::{InvoiceList, InvoiceRow, LineCount};
    if rows <= 1 {
        return economics::first_book_report_funding_with_coverage(rates, covered);
    }
    let lines = &rates.lines;
    let mut dearest = BTreeMap::new();
    for (line, rate) in lines.iter().enumerate() {
        let highest = dearest.entry(rate.key()).or_insert(line);
        if lines[*highest].price < rate.price {
            *highest = line;
        }
    }
    let count = |line| LineCount {
        line: line as u16,
        count: u32::MAX,
    };
    let row = InvoiceRow {
        n: 1,
        first_token_ms: 0,
        generation_ms: 0,
        status: 1,
        code: 200,
        usage: dearest.into_values().map(count).collect(),
    };
    let rows = vec![row; rows];
    economics::book_report_funding_with_coverage(rates, &InvoiceList { rows }, covered)
}

#[derive(Clone, Debug)]
pub struct Event {
    /// Native position across account queries. Empty for adapters without a cursor.
    pub chain_order: String,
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
    /// T section 10.6: what the deal sells, with the bytes of the offer's text.
    pub sale: Arc<Sale>,
    pub offer_text: Arc<[u8]>,
    pub body: Vec<u8>,
    pub cost: u128,
    /// The path under the provider's URL and the content type of an operation beside chat.
    pub operation: Option<(String, String)>,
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
    /// An account without code and its SHELL, which anyone can have sent.
    Uninitialized { shell: u128 },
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
    /// P15: `POST /v1/invoice` for an empty bill; the last one ends the deal (S5).
    Bill {
        stream: [u8; 64],
        last: bool,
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
            "not_found" => "the deal has no such protected request".into(),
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
pub(crate) mod offer_tests;

#[cfg(test)]
#[path = "endpoint_tests.rs"]
mod endpoint_tests;

/// N2: `market` has exactly its six fields; with `view_lag_s` or any other
/// field it is malformed.
#[cfg(test)]
#[test]
fn n2_a_market_with_another_field_is_malformed() {
    assert_eq!(
        parse_market(&support::market()).unwrap().offer_lifetime_s,
        300
    );
    for field in ["view_lag_s", "other"] {
        let mut market = support::market();
        market[field] = json!(10);
        assert!(matches!(parse_market(&market), Err(error) if error.code == "malformed"));
    }
}

#[cfg(test)]
pub(crate) fn test_seller() -> Seller {
    use support::*;
    let mut s = Seller::new(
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
    .unwrap();
    let (wasm, data) = selected(0, false);
    assert!(s.verifier_executable(&wasm));
    clock_tests::event(&mut s, VERIFIER, "avm.account.init", data);
    s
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
    /// P3, T section 10.9: the pairs that take no new request now.
    unqualified: BTreeSet<(String, String)>,
    books: BTreeMap<String, [u8; 64]>,
    /// The pricing method of each book in `books`.
    methods: BTreeMap<String, u64>,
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
    invoice_s: u32,
    offer_lifetime_s: u32,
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
    /// P2: the rates of the `sell` of the stored version.
    stored_rates: Option<Rates>,
    /// M B1, P8: the latest signed expiry of the versions that the Book
    /// stored, also after a withdrawal: no later version ends before it.
    horizon: u64,
    /// T §10.10: the end of the pair's evidence, known once the core refused a protected offer that
    /// would end after it.
    evidence_end: Option<u64>,
    /// B1: the `signed_at` of the latest version that the Book deleted. `signed_at` strictly
    /// increases for a pair, so an event of this version or an earlier one, read again, changes
    /// nothing.
    deleted: u64,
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
    /// B §2, §3: whether the stored version earns idle credit: the Book stored
    /// it as eligible and the mining list held its endpoint then. None until
    /// both accounts show it.
    earns: Option<bool>,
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

    /// B2: whether the stored offer ended by this block of the event view. The
    /// Book leaves none of its slots to a later version and returns its funds.
    fn ended(&self, view_block_ms: Option<u64>) -> bool {
        let terms = self.stored.and_then(|stored| stored.terms);
        terms.is_some_and(|terms| view_block_ms.unwrap_or(0) / 1000 >= terms.expires_at)
    }

    fn standing_slots(&self, view_block_ms: Option<u64>) -> Option<u64> {
        let funds = self.funds?;
        if funds == 0 || self.ended(view_block_ms) {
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
}

impl StoredTerms {
    fn from_sell(body: &Value) -> Option<Self> {
        Some(Self {
            backing: amount(body, "slot_backing").ok()?,
            expires_at: body["expires_at"].as_u64()?,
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
    /// P8: the most deals of its pair that were open at once since it was signed; with fewer, a
    /// slot came back.
    deals: u64,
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
    /// S1: the deal's rates, of an ordinary deal once the `tee.stream.rates`
    /// event is read that follows its deploy event (B5).
    rates: OnceLock<Rates>,
    /// The rates with their text.
    sale: OnceLock<(Arc<Sale>, Arc<[u8]>)>,
    /// S1: the deal's commission rate (G8).
    commission_bp: u32,
    /// X6: the protected profile frozen in S1.
    protected_profile: Option<[u8; 32]>,
    /// X7: S1 is of a covered order.
    covered: bool,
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
    /// P16: a handover is asked for or waits for its send.
    address_asked: bool,
    /// S5: the chain time of the seller's last message that the stream contract accepted.
    last_message: u64,
    /// P15: when the last empty bill was asked for.
    billed_at: u64,
    /// P15: an empty bill waits for the miner's signature.
    bill_asked: bool,
    /// S5: a `close` was accepted; the last bill ends the deal.
    closing: bool,
    /// P10: the deal ended; it is kept until its last running request finishes.
    ended: bool,
    /// P7, P8, P15: a native rent refusal of close suspends
    /// admission and releases the slot until the account can pay again.
    close_unpaid: bool,
    close_sent: bool,
    /// P15: when the last bill was asked for; the deal admits no request any more.
    last_billed_at: Option<u64>,
    /// P12: terminal records settle before a local close or handoff.
    draining: bool,
    /// P3, P17: its route or this miner's key goes, or it is a deal of another key. It admits no
    /// request any more, also when the pair returns before the last receipt settles.
    end_after_drain: bool,
    /// P8, P10: its stream has a `tee.stream.failed` event; the deal was not
    /// created (B5).
    failed: bool,
    /// P8: the probe of its pair runs in the slot of this deal.
    probed: bool,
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
    completion_sequence: u64,
    unsent: BTreeMap<u64, Unsent>,
}
struct Pending {
    cost: u128,
    submitted: bool,
    /// P8, P10: an additional parallel request of its deal, admitted from an
    /// unpromised slot of `Shared::pool` that it holds while it runs.
    extra: bool,
    /// T §10.6, §10.7: its answer is fully delivered, or the miner ended it
    /// with an unknown outcome, so it no longer runs; its money and
    /// certificate stay pending until its receipt is read.
    delivered: bool,
    /// P3, P10: only the number and exposure remain after restart or an unknown outcome.
    reservation_only: bool,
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
/// P8: the reservations of every pair, in total and for each provider's
/// quota pool.
#[derive(Default)]
struct Reservations {
    pairs: BTreeMap<(String, String), Reserved>,
    total: u64,
    /// By the host of the provider's endpoint, whose endpoints share one pool.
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
        let host = endpoint_host(provider).to_owned();
        let sum = self.providers.entry(host).or_default();
        *sum = sum.saturating_add(slots);
    }
}
/// P8, P10: what all reservations leave unpromised of C_local and of each
/// provider pool's limit, and the additional parallel requests running in it.
#[derive(Default, Clone)]
struct Pool {
    limit: u64,
    extra: u64,
    /// For each host: its pool's limit and its running additional requests.
    providers: BTreeMap<String, (u64, u64)>,
}
/// A certificate not yet on chain, kept in the seller program's own state
/// (P3, T §10.12, §15), with the receipt of its request in memory only (P11).
struct Unsent {
    // Already used by #14. Preserve these bytes only as part of an unresolved W1.
    settled: bool,
    // P12: request numbers are chosen by the buyer. Never use them for FIFO.
    signed: Option<[u8; 64]>,
    sequence: u64,
    completed_ms: u64,
    due: bool,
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
    admissions: BTreeMap<[u8; 64], BTreeMap<u64, u128>>,
    deals: BTreeMap<[u8; 64], Arc<Deal>>,
    /// P10: handovers and fundings read before their deal's deployment.
    early: BTreeMap<[u8; 64], Vec<Event>>,
    /// P3: restored certificates of a deal not rebuilt from the chain yet.
    restored: BTreeMap<[u8; 64], BTreeMap<u64, Unsent>>,
}
/// 3.1: the events whose last one counts or which name something else. After an older one that was
/// missing they count again, in their order; each has the same effect again.
pub(crate) fn repeats(name: &str) -> bool {
    matches!(
        name,
        "tee.params.tuning"
            | "tee.params.market"
            | "tee.release.retiring"
            | "tee.code.selected"
            | "tee.registration_v2"
            | "tee.verifier.times"
            | "tee.machine"
            | "tee.offer.stored"
            | "tee.offer.deleted"
            | "tee.request.closed"
            | "tee.stream.failed"
            | "tee.stream.ended"
    )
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
    // W3, R2: keep the wallet's latest event even after replacement or expiry.
    latest_registration: Option<(u64, String, [u8; 32])>,
    registration: Option<Registration>,
    tuning: Option<Tuning>,
    market: Option<Market>,
    books_ready: BTreeSet<String>,
    /// P7: the models whose book has a native account read pending, or reads initialized.
    books_checking: BTreeSet<String>,
    /// P7: what the seller wallet paid of a model's book for its opening, also before this start;
    /// it is not paid again until its account shows that money.
    books_funded: BTreeMap<String, u128>,
    /// P7, G8: the top-up of a Book that has no outcome yet; no other goes out before that.
    books_paying: BTreeMap<[u8; 64], u128>,
    /// P7, P19: unresolved deployments: the time after the send in ms, and the original node and
    /// message hash when known.
    books_deploying: BTreeMap<String, (u64, Option<(String, String)>)>,
    admitted: VecDeque<Value>,
    /// T §10.13, M K3: the exact `measurements` bytes of each admitted
    /// release of the platform, from the `tee.release.body` of its event.
    measurements: BTreeMap<[u8; 32], Vec<u8>>,
    /// P17: the `effective_at` of each critical change of the miner's
    /// platform: of the opened current selection (K4) and of the historical
    /// `tee.code.selected` notices of earlier selections.
    critical: BTreeSet<u64>,
    /// K4, P17: the verifier's newest successful code selection, its
    /// `selected_code_id`, the package of its code, and its authenticated opening
    /// once supplied. A selection without its opening refuses the affected
    /// operation.
    selection: Option<([u8; 32], [u8; 32], Option<PolicyOpening>)>,
    /// K4: the place of that selection in the chain; an earlier one, read again, replaces nothing.
    selected_order: String,
    /// K4, P17: by the package of its code each selection until that code is read, then `None`. A
    /// critical change of an earlier one still counts, so the current one opens after all are read.
    codes: BTreeMap<[u8; 32], Option<Selected>>,
    /// K4, T §15: the openings of the exact public verifier executables of
    /// the approved release, by the package of the code; the raw WASM is not kept.
    openings: BTreeMap<[u8; 32], PolicyOpening>,
    /// T §15: the package of the previous selection, whose opening stays.
    previous: Option<[u8; 32]>,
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
    /// P17: a start or a new `tee.release.admitted` or `tee.code.selected` event of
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
    /// G8: the finalized time of the next balance read of each Book and other account of the
    /// seller wallet. An event of the account, or a call of the wallet to it, makes it due at once.
    balance_due: BTreeMap<[u8; 64], u64>,
    /// P10: the guest kernel's monotonic clock, in milliseconds, at the last
    /// event view read that brought a block newer than every block of its
    /// earlier reads.
    view_fresh_ms: Option<u64>,
    /// 3.1: the event view lacks events that are read later.
    view_incomplete: bool,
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
    /// P4, P19: a `config`, or a `tee.code.selected` or `tee.release.admitted` event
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
    /// T section 10.9: the group IDs before the last higher trial, and the
    /// status read of the last claim. A deferred recovery can try again on
    /// the next read.
    claimed_after: BTreeMap<String, (Vec<Value>, u64)>,
    /// T section 10.9 and section 18 (probe before `sell`): the level of the
    /// claimed higher trial of each (provider, model) pair; until a later group
    /// of the pair fails, the pair keeps its prior qualified bound.
    trials: BTreeMap<(String, String), u64>,
    /// T section 10.9 "reduce/defer": the level of each host's last failed
    /// trial, until a later trial passes or a `config`.
    failed_trials: BTreeMap<String, u64>,
    /// T section 10.9 "reduce/defer": the groups in a row that failed for each
    /// (provider, model) pair.
    failed_rows: BTreeMap<(String, String), FailedRow>,
    /// P3, T section 10.9: the (provider, model) pairs whose model the provider
    /// did not have at a probe group, until a later group passes.
    gone: BTreeSet<(String, String)>,
    /// T section 10.9: how often the probes of a provider were claimed anew.
    reclaimed: BTreeMap<String, u32>,
    /// A terminal claim requires a later status read before another claim.
    probe_refresh_after: Option<u64>,
    /// T section 10.9: the (provider, model) pairs of the renewal rechecks
    /// answered since the last status read; each pending entry keeps the
    /// prior pass until that later status read.
    rechecked: BTreeSet<(String, String)>,
    /// X6: the guest second at which the core last refused the protected
    /// evidence of each (provider, model) pair.
    evidence_refused: BTreeMap<(String, String), u64>,
    /// M P8: the guest second at which a certified paid response of each
    /// (model, provider) was last kept; renewal reuses normal requests.
    served: BTreeMap<(String, String), u64>,
    /// T section 10.9, M P8: after this start, a status read showed no probe
    /// group of an earlier start still running; until then its unknown
    /// claim holds new capacity.
    probes_reconciled: bool,
}
/// T section 10.9: how long, in seconds, a failed pair waits for its next group
/// after the first, second and third failed one in a row and after each later one;
/// the last pause takes the place of the fourth when a group of the row cost money.
const PROBE_PAUSES: [u64; 5] = [1, 5, 15, 60, 600];

/// T section 10.9: groups of a pair that failed in a row, at one level of its host.
#[derive(Default)]
struct FailedRow {
    /// The request ID of the latest one, and how many there are.
    latest: Value,
    groups: usize,
    /// One of them cost the seller money.
    paid: bool,
    level: u64,
}

/// T section 10.9: a claim of `slots` unpromised local slots for a probe
/// group of `model` at the proposed `total`; `due` until it is sent for this
/// status read.
struct ProbeClaim {
    model: String,
    /// P8: the deal whose own slot the probe takes in place of an unpromised one.
    deal: Option<Arc<Deal>>,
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
    /// The monotonic time at which its group was last claimed anew.
    claimed_ms: u64,
}

/// The step by which the pause before a silent probe group is claimed anew grows.
const PROBE_AGAIN: std::time::Duration = std::time::Duration::from_secs(15);

/// A new seller process must not alias an old completed claim in a surviving
/// miner. Polls retain the exact generated ID.
fn claim_id(claims: &BTreeMap<String, ProbeClaim>) -> u64 {
    loop {
        let id = OsRng.next_u64();
        if id != 0 && !claims.values().any(|claim| claim.id == id) {
            return id;
        }
    }
}

/// P19: a call of the seller program sent through the seller wallet that
/// has no outcome yet.
struct Flight {
    call: WalletCall,
    /// P7, P16: the wallet's acceptance has been applied.
    wallet_accepted: bool,
    /// The newest block time read when it was made.
    made: u64,
    /// W1: its `tee.wallet.sent` has been read.
    executed: bool,
    /// Its refusal's status, or `NEVER_RAN`, and what it waits for before it
    /// goes out again.
    refused: Option<(u64, Wait)>,
    /// P19: recovery can see a refusal before the view reaches its position.
    refusal_order: String,
    /// P19: executed, past its `expire_at` and without an outcome; it stays
    /// in flight until its native outcome is read.
    /// P10: sent before this start, so its event can be older than the event view.
    restored: bool,
    /// P19: past its `expire_at` and without an outcome, or restored; it stays in flight
    /// until its native outcome or the proof that it never ran is read.
    unresolved: bool,
    /// B1, P8: the version this withdrawal names, including a deletion
    /// already observed before the wallet send.
    withdrawal: Option<Withdrawal>,
}

#[derive(Clone, Copy)]
enum Withdrawal {
    Stored(u64),
    Deleted,
}
impl Flight {
    /// P19: compare blocks. The guest clock only numbers calls.
    fn precedes(&self, block_time: u64) -> bool {
        self.made <= block_time
    }

    /// P19: the account that refused it cannot pay its storage rent.
    fn unpaid(&self) -> bool {
        matches!(
            self.refused,
            Some((FROZEN | INSUFFICIENT_BALANCE, Wait::Event))
        )
    }
    /// P7: money for `account`.
    fn pays(&self, account: &[u8; 64]) -> bool {
        self.call.to == *account && self.call.method == "receive"
    }
}
/// P19: what a refused call waits for.
#[derive(Clone, Copy, PartialEq)]
enum Wait {
    /// P12: a rejection alone names no consumed request. Only a finalized
    /// usage bit or a linked report resolves the competing group.
    UsedNumber,
    /// The next event of its contract `to`. A contract that could not pay its
    /// storage rent gets its money without an event, so only its account state
    /// ends the wait then (P7).
    Event,
    /// The first block of the event view newer than this one, in
    /// milliseconds.
    Block(u64),
    /// A restart: the contract refused the fixed amount of the call as too small, and the same
    /// amount never covers it.
    Restart,
}
/// P4, P19: what the refusal of a `verify` holds P4 for.
enum Hold {
    /// The next `config`.
    Config,
    /// The next `tee.code.selected` or `tee.release.admitted` event of the miner's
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
/// S5: anyone may end a deal later than this after the seller's last message to its stream.
const SELLER_SILENCE_S: u64 = 1200;
/// P9, T §17: the bound of a buyer request body.
pub(crate) const REQUEST_BODY: usize = 4 * 1024 * 1024;
/// W1, P19: no refusal: the wallet executed a later nonce first, so AVM never
/// runs the call (AVM SDK `owner-key-and-external-calls.md`).
const NEVER_RAN: u64 = 0;
/// AVM `statuses-and-errors.md`.
const ACCOUNT_NOT_FOUND: u64 = 10;
const FROZEN: u64 = 12;
const OUT_OF_FUEL: u64 = 31;
const INSUFFICIENT_BALANCE: u64 = 56;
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
        // G6: the same amount never covers it.
        ("challenge" | "verify", OUT_OF_FUEL) => Next::Defect,
        (_, OUT_OF_FUEL) => Next::Wait(Wait::Restart),
        // P7: the account's state decides the next payment.
        ("receive", _) => Next::Defect,
        ("withdraw", NOT_COVERED) => Next::Wait(Wait::Restart),
        (_, FROZEN) | ("withdraw", _) => event,
        // P7: the Book or the deal cannot pay its storage rent: its state shows when it can.
        ("sell" | "handover" | "invoice" | "refusal" | "close", INSUFFICIENT_BALANCE) => event,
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
        // The time alone ends it; P15 decides whether the close is due, and reads what the deal
        // lacks again.
        ("close", NOT_EXPIRED | NOT_COVERED) => again,
        ("handover" | "invoice" | "refusal" | "close", CLOSED) => Next::Done,
        // P15 asks for another empty bill while the deal needs one.
        ("bill", _) => Next::Done,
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

// P10: advancing old blocks reset only the monotonic part of the lag.
fn view_lag(fresh: u64, block: u64, guest: u64, mono: u64) -> u64 {
    if fresh == u64::MAX {
        return u64::MAX;
    }
    mono.saturating_sub(fresh).max(guest.saturating_sub(block))
}

impl Program {
    /// K4, P17: the opening of the current selection, applied: a critical
    /// change becomes a mark at its `effective_at`, with no historical
    /// `tee.code.selected` notice. An opening whose scope names another platform
    /// is incompatible and opens nothing, so the selection refuses.
    fn open(&mut self, opening: Option<PolicyOpening>, platform: &str) -> Option<PolicyOpening> {
        let opening = opening.filter(|o| o.scope.split(':').next() == Some(platform))?;
        if opening.critical {
            self.critical.insert(opening.effective_at);
        }
        Some(opening)
    }
    /// K4: the code of every selection is read.
    fn all_read(&self) -> bool {
        self.codes.values().all(Option::is_none)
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
                && (stored && f.withdrawal.is_some() || f.refused.is_some())
        })
    }
    /// P7: the outcome of the `receive` `call`: of the opening funding of the book of `model`, or
    /// of the last top-up of its account.
    fn receive_ended(&mut self, call: &WalletCall, model: Option<&String>) {
        if let Some(model) = model.filter(|m| self.books_funded.get(*m) == Some(&call.value)) {
            self.books_funded.remove(model);
        } else if self.books_paying.get(&call.to) == Some(&call.value) {
            self.books_paying.remove(&call.to);
        }
    }
    /// P19: an accept event at `block_time` ends the calls in flight to `to`
    /// with `method` that were made at or before it. A settlement names the invoice numbers.
    fn accepted(&mut self, to: &[u8; 64], method: &str, block_time: u64) {
        self.flights
            .retain(|_, f| f.call.to != *to || f.call.method != method || !f.precedes(block_time));
    }
    fn accepted_offer(
        &mut self,
        book: [u8; 64],
        method: &str,
        provider: &str,
        signed_at: u64,
    ) -> Option<Value> {
        let mut body = None;
        self.flights.retain(|_, f| {
            if f.call.to != book || f.call.method != method || f.call.provider() != Some(provider) {
                return true;
            }
            let matches = if method == "withdraw" {
                if !matches!(f.withdrawal, Some(Withdrawal::Stored(at)) if at == signed_at) {
                    return true;
                }
                // B1 and W1 can arrive in either order. The deletion alone
                // releases the version, but cannot prove a wallet send.
                f.withdrawal = Some(Withdrawal::Deleted);
                f.executed
            } else {
                f.call.body["signed_at"] == signed_at
            };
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
    // P3: offer and deal cleanup depends on the wallet's key, even across a TLS renewal.
    fn current_miner(&self, miner: &[u8; 32]) -> bool {
        self.latest_registration
            .as_ref()
            .is_some_and(|(_, _, key)| key == miner)
    }
    // P3, P4: a fresh key may start registration. A key already replaced must stand down.
    fn replaced(&self, miner: &[u8; 32]) -> bool {
        self.first_registered.contains_key(miner)
            && self
                .latest_registration
                .as_ref()
                .is_some_and(|(_, _, key)| key != miner)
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
                .contains_key(&(provider.to_owned(), model.to_owned()))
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
    /// P8, T §4: the miner is granted the endpoint, discovered this exact model
    /// there, and the pair is qualified; a revoked grant has no profile.
    fn usable(&self, provider: &str, model: &str) -> bool {
        self.status["profiles"][provider]["models"]
            .as_array()
            .is_some_and(|models| models.iter().any(|m| m == model))
            && self.qualified(provider, model)
    }
    /// P16: the accepted `config` sells the deal's pair and its route is usable.
    fn routed(&self, deal: &Deal) -> bool {
        let models = self.config.as_ref().map(|config| &config.models);
        models
            .and_then(|models| models.get(&deal.model))
            .is_some_and(|pairs| pairs.contains_key(&deal.provider))
            && self.usable(&deal.provider, &deal.model)
    }
    /// P3: the provider no longer has the model of the pair: the discovery of
    /// its ready endpoint lists only others, or a probe group found it gone. A
    /// pair that waits for its discovery, with no model listed yet, or for its
    /// probe, as after a restart of the miner, is not dropped, nor is one whose
    /// provider fails for a time.
    fn dropped(&self, provider: &str, model: &str) -> bool {
        let profile = &self.status["profiles"][provider];
        let unlisted =
            |models: &Vec<Value>| !models.is_empty() && !models.iter().any(|m| m == model);
        profile["ready"] == true && profile["models"].as_array().is_some_and(unlisted)
            || self.gone.contains(&(provider.to_owned(), model.to_owned()))
    }
    /// P3, P8, T section 10.9 "On invalidation stop new admissions": the pair is
    /// dropped, or a failed probe group took its qualification and none passed
    /// since. One failed request of a buyer only makes a probe due.
    fn unqualified(&self, provider: &str, model: &str) -> bool {
        let pair = (provider.to_owned(), model.to_owned());
        self.dropped(provider, model)
            || self.failed_rows.contains_key(&pair) && !self.qualified(provider, model)
    }
    /// P3: the route of the deal is removed: the accepted `config` no longer
    /// selects its pair, the miner has no grant of its endpoint any more, or its
    /// provider no longer has the model. One that is only not usable is not.
    fn removed(&self, deal: &Deal) -> bool {
        let profiles = self.status["profiles"].as_object();
        let Some((config, profiles)) = self.config.as_ref().zip(profiles) else {
            return false;
        };
        // A deal read before a `config` named its pair keeps their digests.
        let is = |kept: &str, name: &str| {
            kept == name || kept.starts_with(UNNAMED) && kept == unnamed(&provider_digest(name))
        };
        !config
            .models
            .iter()
            .filter(|(model, _)| is(&deal.model, model))
            .flat_map(|(model, pairs)| pairs.keys().map(move |provider| (model, provider)))
            .any(|(model, provider)| {
                is(&deal.provider, provider)
                    && profiles.contains_key(provider)
                    && !self.dropped(provider, model)
            })
    }
    /// P8: an already published version cannot renew from its startup
    /// qualification. Use a certified paid response of the pair kept within
    /// the last offer lifetime, or a completed group of the exact pair after
    /// that signature.
    /// The timestamp is in milliseconds, whereas signed_at is chain seconds.
    fn revalidated(&self, provider: &str, model: &str, signed_at: u64, now: u64) -> bool {
        if self
            .served
            .get(&(model.to_owned(), provider.to_owned()))
            .zip(self.market.as_ref())
            .is_some_and(|(served, market)| {
                *served <= now && now - *served < u64::from(market.offer_lifetime_s)
            })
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
    /// X6: whether the pair is offered as ordinary inference, without a TEE
    /// claim: its evidence was refused less than half an offer lifetime ago,
    /// the time after which an offer is signed anew (P8).
    fn evidence_refused(&self, provider: &str, model: &str, now: u64) -> bool {
        let pair = (provider.to_owned(), model.to_owned());
        self.evidence_refused
            .get(&pair)
            .zip(self.market.as_ref())
            .is_some_and(|(at, market)| {
                now.saturating_sub(*at).saturating_mul(2) < market.offer_lifetime_s as u64
            })
    }
    /// P8: a version due for its half-lifetime renewal is not signed again
    /// until the pair shows current evidence.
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
    /// T section 10.9: what the ended groups of each pair say. A pending or
    /// failed higher trial confers no capacity and takes none; a pass ends the
    /// trial, and a later failed group of the pair invalidates the prior
    /// qualification. A pass, an entry that the miner cleared (as for a new
    /// credential) and a lower level of the host end a row of failed groups.
    /// After a failed trial neither the recovery nor the next trial, once it
    /// passes, is a trigger for another one: a provider that always slows down
    /// or refuses under it does not run both in turn without end, and one with a
    /// limit for each minute gets one trial at a time.
    fn follow_groups(&mut self) {
        let mut trials = BTreeMap::new();
        let mut rows = BTreeMap::new();
        let profiles = self.status["profiles"].as_object();
        for (provider, profile) in profiles.into_iter().flatten() {
            let host = endpoint_host(provider);
            let level = slots_max(&profile["slots"]);
            for (model, probe) in profile["probe"].as_object().into_iter().flatten() {
                if probe.is_null() {
                    continue;
                }
                let pair = (provider.clone(), model.clone());
                let trial = self.trials.remove(&pair);
                let row = self.failed_rows.remove(&pair);
                if probe["ok"] == true {
                    let ended = trial.is_some() || row.is_some();
                    if ended && self.failed_trials.contains_key(host) {
                        if row.is_none() {
                            self.failed_trials.remove(host);
                        }
                        if let Some((groups, _)) = self.claimed_after.get_mut(provider) {
                            groups.push(probe["request_id"].clone());
                        }
                    }
                    continue;
                }
                if probe["at"].is_null() {
                    trials.extend(trial.map(|trial| (pair.clone(), trial)));
                    rows.extend(row.map(|row| (pair, row)));
                    continue;
                }
                let latest = &probe["request_id"];
                let first = row
                    .as_ref()
                    .is_none_or(|row| row.groups == 1 && row.latest == *latest);
                if let Some(trial) = trial.filter(|_| first) {
                    if row.is_none() {
                        self.failed_trials.insert(host.to_owned(), trial);
                    }
                    trials.insert(pair.clone(), trial);
                }
                let row = row.filter(|row| level >= row.level);
                let mut row = row.unwrap_or_else(|| FailedRow {
                    level,
                    ..FailedRow::default()
                });
                if row.latest != *latest {
                    row.latest = latest.clone();
                    row.groups += 1;
                    row.paid |= probe["paid"] == true;
                }
                rows.insert(pair, row);
            }
        }
        self.trials = trials;
        self.failed_rows = rows;
    }
    /// T section 10.9 "retry at the next existing trigger": a failed pair is
    /// tried again after a pause that grows with its failed groups in a row. So a
    /// provider that counts refused requests to its limit for each minute gets rid
    /// of them, and one whose answers do not pass is not paid for them each minute.
    fn retry_due(&self, provider: &str, model: &str, now: u64) -> bool {
        let probe = &self.status["profiles"][provider]["probe"][model];
        let Some(at) = probe["at"].as_u64() else {
            return false;
        };
        let pair = (provider.to_owned(), model.to_owned());
        let pause = self.failed_rows.get(&pair).map_or(0, |row| {
            PROBE_PAUSES[match row.groups {
                4.. => 3 + usize::from(row.paid),
                groups => groups.saturating_sub(1),
            }]
        });
        !(at / 1000..at.div_ceil(1000) + pause).contains(&now)
    }
    /// P7: a model of the accepted `config` whose book has no
    /// `tee.book.created` event.
    fn lacks_book(&self, model: &str) -> bool {
        !self.books_ready.contains(model) && self.configured(model)
    }
    /// P8, T section 4: the limit of the quota pool of `host`, which the miner
    /// reports with each endpoint of that host.
    fn quota(&self, host: &str) -> Option<u64> {
        let profiles = self.status["profiles"].as_object()?;
        profiles
            .iter()
            .filter(|(provider, _)| endpoint_host(provider) == host)
            .filter_map(|(_, profile)| profile["slots"]["max"].as_u64())
            .max()
    }
    /// P8, T section 10.9: the configured models that the ready endpoint
    /// `provider` lists, each with its requested `deals`.
    fn listed(&self, provider: &str) -> Vec<(&String, u64)> {
        let status = &self.status["profiles"][provider];
        if status["ready"] != true {
            return Vec::new();
        }
        self.config
            .iter()
            .flat_map(|config| &config.models)
            .filter_map(|(model, pairs)| Some((model, u64::from(pairs.get(provider)?.deals))))
            .filter(|(model, _)| {
                status["models"]
                    .as_array()
                    .is_some_and(|models| models.iter().any(|id| id == model.as_str()))
            })
            .collect()
    }
    /// P7, M K1: a model that the accepted `config` selects; no Parameters
    /// listing decides it (B13).
    fn configured(&self, model: &str) -> bool {
        self.config
            .as_ref()
            .is_some_and(|config| config.models.contains_key(model))
    }
    /// P4, V3: the verifier measures a challenge's lifetime in block time.
    fn live_challenge(&self) -> bool {
        self.challenge_expires_at
            .is_some_and(|end| self.newest_block_ms.is_some_and(|ms| ms / 1000 < end))
    }
    fn pending_attestation(&self, nonce: &[u8; 32]) -> bool {
        self.challenge_nonce.as_ref() == Some(nonce) && self.live_challenge()
    }
    /// P10: the event view's lag in milliseconds at the monotonic `mono_ms`.
    fn view_lag_ms(&self, mono_ms: u64) -> u64 {
        view_lag(
            self.view_fresh_ms.unwrap_or(u64::MAX),
            self.view_block_ms.unwrap_or(0),
            self.guest_ms,
            mono_ms,
        )
    }
    /// P8: the event view's lag (P10) is at most the seller's longest silence in a deal (S5)
    /// less the life of a message (W1), and it lacks no events (3.1).
    fn view_serves_new_deals(&self, mono_ms: u64) -> bool {
        !self.view_incomplete
            && self.market.is_some()
            && self.view_lag_ms(mono_ms) <= (SELLER_SILENCE_S - EXTERNAL_EXPIRE_S) * 1000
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
        // S1: floor excludes replay. Unsettled members still need their
        // individual closure events even when the window moved over them.
        while self.closed.first().is_some_and(|n| *n <= self.floor) {
            self.closed.pop_first();
        }
    }
    /// B5: a deal exists once its stream contract emitted its first
    /// `tee.stream.funded`; its handover comes only after that. A failed deploy never exists.
    fn exists(&self) -> bool {
        self.funding_count > 0 || self.handover
    }
    /// P8, P10: a request of this deal runs in its slot.
    fn runs(&self) -> bool {
        let mut pending = self.pending.values();
        pending.any(|pending| !pending.submitted && !pending.delivered)
    }
    /// P15: the certificate of a request of this deal is still to come.
    fn works(&self) -> bool {
        let mut pending = self.pending.values();
        pending.any(|pending| !pending.submitted && !pending.reservation_only)
    }
    /// S5: the stream contract accepted a message of the seller at the chain time `at`.
    fn heard(&mut self, at: u64) {
        if at > self.last_message {
            self.last_message = at;
            self.close_sent = false;
        }
    }
    /// S5: at the chain time `at` anyone may end the deal.
    fn silent(&self, at: u64) -> bool {
        at > self.last_message.saturating_add(SELLER_SILENCE_S)
    }
    /// P15: at `now` an empty bill is due. Two messages can still run one after the other
    /// before the deal is silent, so the first one may be lost.
    fn bill_due(&self, now: u64) -> bool {
        let last = self.last_message + SELLER_SILENCE_S - 2 * EXTERNAL_EXPIRE_S;
        now >= last.max(self.billed_at + EXTERNAL_EXPIRE_S)
    }
    fn holds_slot(&self) -> bool {
        !self.closing && !self.failed && (!self.close_unpaid || self.runs())
    }
    /// P10: `410 closed` without a handover, for a closing deal, a used `n`,
    /// an `n` at most the highest admitted number less 1,024, and an `n` at
    /// least 1,024 above the lowest admitted number that is running or whose
    /// certificate is not on chain yet (S1).
    fn closed_for(&self, n: u64) -> bool {
        let highest = self.used.last().copied().unwrap_or(0);
        n == 0
            || !self.handover
            || self.close_unpaid
            || self.end_after_drain
            || self.draining
            || self.closing
            || self.last_billed_at.is_some()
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
                self.draining = false;
                self.heard(event.block_time);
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
                if !self.closing {
                    self.draining = false;
                    self.close_sent = false;
                }
            }
            "tee.stream.closing" => {
                self.closing = true;
            }
            "tee.stream.empty_invoice" => self.heard(number(&event.data, "last_activity")?),
            _ => {}
        }
        Ok(())
    }
    /// P16: a handover is to be asked for: the first one, also while the deal
    /// closes, or a later one (P2) while it does not.
    fn handover_due(&self) -> bool {
        if self.address_asked {
            return false;
        }
        if self.address_due {
            return !self.closing;
        }
        self.exists() && !self.handover && !self.handover_sent && self.handover_signed.is_none()
    }
    /// P16: the latest signed handover is sent.
    fn handed_over(&mut self) {
        self.handover_sent = true;
        self.address_due = false;
        self.address_asked = false;
    }
    /// P3: the kept certificates of this deal wait for their send again;
    /// one with the nonce of an earlier send comes with that nonce (P10).
    fn recover_admission(&mut self, n: u64, cost: u128) -> bool {
        if self.closed.contains(&n) || self.pending.contains_key(&n) || self.unsent.contains_key(&n)
        {
            return false;
        }
        self.use_number(n);
        // Unknown execution pins the money and number without claiming a live slot.
        self.pending.insert(
            n,
            Pending {
                cost,
                submitted: false,
                extra: false,
                delivered: true,
                reservation_only: true,
            },
        );
        true
    }
    fn resume(&mut self, invoice_report: u128) -> Vec<(WalletCall, Option<u64>)> {
        let mut calls = Vec::new();
        for (n, unsent) in &self.unsent {
            self.completion_sequence = self.completion_sequence.max(unsent.sequence);
            if unsent.settled {
                self.closed.insert(*n);
                use_number(&mut self.used, &mut self.floor, *n);
                continue;
            }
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
                    reservation_only: false,
                },
            );
            if unsent.nonce.is_none() {
                calls.push((unsent.call.clone(), None));
            }
        }
        // A nonce identifies one W1 call, never one call per original.
        self.closed.retain(|n| *n > self.floor);
        let mut signed = BTreeMap::<u64, Vec<&Unsent>>::new();
        for row in self.unsent.values() {
            if let Some(nonce) = row.nonce {
                signed.entry(nonce).or_default().push(row);
            }
        }
        for (nonce, mut rows) in signed {
            rows.sort_by_key(|r| r.sequence);
            if let Some(sig) = rows[0].signed {
                let originals = rows.into_iter().map(|r| r.call.clone()).collect::<Vec<_>>();
                if let Ok(call) = crate::invoice_attempt(&originals, sig) {
                    calls.push((call, Some(nonce)));
                }
            }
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
    /// Only the miner's guest is set; no program sets the clock of Windows.
    #[cfg(windows)]
    fn set_ms(&self, _: u64) -> bool {
        false
    }
    #[cfg(not(windows))]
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

/// An event and its book or stream.
type PartsOf = (&'static str, [u8; 64]);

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
    owned_funding: RwLock<BTreeSet<[u8; 64]>>,
    /// P8: offer decisions read complete book executions from the event view.
    offer_view: RwLock<()>,
    program: Mutex<Program>,
    /// P10, P13: `Program::clock_set`.
    clock_set: AtomicBool,
    /// P10: `Program::view_fresh_ms`, `u64::MAX` without one.
    view_fresh: AtomicU64,
    view_block: AtomicU64,
    /// P10: the registration's `expires_at`, 0 without one.
    registered_until: AtomicU64,
    pub(crate) signer_paused: AtomicBool,
    seal_admissions: AtomicBool,
    /// T §10.6: `slots.max` of the accepted status, the miner's C_local.
    slots_max: AtomicU64,
    /// T §10.6: `slots.connections` of the accepted status, the buyer socket
    /// allowance within the CVM's measured connection budget.
    connections_max: AtomicU64,
    /// T §10.6: the bytes reserved now in `body_budget`: buyer request
    /// bodies and the key index that admission parses them with.
    pub(crate) bodies: Arc<AtomicUsize>,
    /// The texts of the offers of this seller by their hash.
    texts: Mutex<BTreeMap<[u8; 32], Arc<[u8]>>>,
    /// B5: the numbered parts of a value that is not complete yet, by the event and its book or
    /// stream.
    parts: Mutex<BTreeMap<PartsOf, Vec<u8>>>,
    directory: RwLock<Directory>,
    /// P8, P10: the unpromised local pool of additional parallel requests.
    pool: Mutex<Pool>,
    seen: Mutex<Seen>,
    queued: Mutex<Vec<Action>>,
    pub(crate) assignments: crate::sandbox_run::Assignments,
    state_dirty: AtomicBool,
    /// T §15: the last store of the state failed.
    state_refused: AtomicBool,
    /// M P10: the requests holding seller terminal-record space, admitted
    /// (pending) or kept unsent, including held originals (T §17).
    records: AtomicUsize,
    /// Bytes of terminal records accepted by the miner, including JSON separators.
    pub(crate) room: AtomicUsize,
    /// G12: the most kinds of lines in a price list of a deal; a request uses one line of each.
    kinds: AtomicUsize,
    stop_planned: AtomicBool,
}

/// The seller program's state with one owner; `Runtime` shares it among
/// its tasks. The interface's guest clock is in memory: its caller states the
/// guest clock at each chain read.
pub struct Seller(pub(crate) Shared, MemoryClock);

/// The interface's guest clock in Unix milliseconds and its monotonic clock.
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
    /// P10: the interface's monotonic clock reads `ms` from now on.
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
    pub fn finalized_window(
        &self,
        stream: &[u8; 64],
        low: u64,
        window: &[u8; tee_market_api::WINDOW_BYTES],
        at: u64,
    ) {
        self.0.finalized_window(stream, low, window, at);
    }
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
        self.0
            .apply_read_update(block_time_ms, events, &self.1, Duration::ZERO)
    }
    /// The guest time of the last chain read: the interface's uses of the
    /// clock act at it.
    fn now(&self) -> u64 {
        self.0.program().now()
    }
    /// P10 at the guest time of the last chain read.
    pub fn admit(&self, request: BuyerRequest) -> Result<Admission, SellerError> {
        self.0.admit_ms(request, self.1.now_ms(), self.mono())
    }
    pub fn finish(
        &self,
        admission: &Admission,
        certificate: Option<Value>,
        certified: bool,
    ) -> Result<Vec<WalletCall>, SellerError> {
        self.0.finish(admission, certificate, certified, None)
    }
    /// P12: completion at guest time, independently of the block watermark.
    pub fn finish_at(
        &self,
        admission: &Admission,
        certificate: Option<Value>,
        certified: bool,
        completed_ms: u64,
    ) -> Result<Vec<WalletCall>, SellerError> {
        self.0
            .finish_at(admission, certificate, certified, None, completed_ms)
    }
    /// P12: the originals due for T 10.8 at the last authenticated guest
    /// instant. Reading a due trigger pins it until submission or settlement.
    pub fn due_invoices(&self, drain: bool) -> Vec<Vec<WalletCall>> {
        self.0.due_invoices(self.1 .0.load(SeqCst), drain)
    }
    pub fn plan_stop(&self) {
        self.0.plan_stop();
    }
    pub fn drained(&self) -> bool {
        self.0.drained()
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
        self.0.record_nonce(call, nonce);
    }
    pub fn dropped(&mut self, call: &WalletCall) {
        self.0.dropped(call)
    }
    pub fn restore_state(&mut self, state: &Value) -> Result<(), SellerError> {
        self.0.restore_state(state)
    }
    pub fn attested(&mut self, report: Value) -> Result<(), SellerError> {
        self.0.attested(report)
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
    pub(crate) fn record_size(&self) -> usize {
        record_bytes(self.kinds.load(SeqCst))
    }

    pub(crate) fn held_bytes(&self) -> usize {
        self.records.load(SeqCst).saturating_mul(self.record_size())
    }

    /// P10: the next snapshot can release spare bytes. Reduce the admission
    /// room first so a racing request cannot take a released place.
    pub(crate) fn keep_room(&self) -> usize {
        let bytes = self.held_bytes();
        self.room.fetch_min(bytes, SeqCst);
        self.held_bytes().max(bytes)
    }

    /// P10: a claim can leave only with its last unsent row.
    fn release(&self, state: &DealState, n: u64) {
        if !state.unsent.contains_key(&n) {
            self.records.fetch_sub(1, SeqCst);
        }
    }
    /// K4: the selections without a known executable, each with whether it is the current one.
    pub(crate) fn unopened(&self) -> Vec<(Selected, bool)> {
        let program = self.program();
        let current = program.selection.as_ref().map(|(_, package, _)| *package);
        let unread = program.codes.values().flatten();
        unread.map(|s| (*s, Some(s.package) == current)).collect()
    }
    /// K4, T §15: keeps the opening of `wasm` by the package of its BLAKE3 code
    /// hash and opens the selection of that code; the current one opens after all earlier ones.
    pub(crate) fn verifier_executable(&self, wasm: &[u8]) -> bool {
        let code_hash = *blake3::hash(wasm).as_bytes();
        let opening = policy_opening(wasm, &code_hash);
        let opens = opening.is_some();
        let package = crate::daughter_chain::package(&code_hash);
        let platform = &self.identities.platform;
        let mut program = self.program();
        if let Some(code) = program.codes.get_mut(&package) {
            // A code without a policy announces no critical change.
            *code = None;
            program.open(opening.clone(), platform);
        }
        program
            .openings
            .extend(opening.map(|opening| (package, opening)));
        if let (true, Some((_, package, None))) = (program.all_read(), &program.selection) {
            let opening = program.openings.get(package).cloned();
            let opened = program.open(opening, platform);
            if let Some((_, _, slot)) = &mut program.selection {
                *slot = opened;
            }
            program.admitted_due = true;
        }
        opens
    }
    fn new(identities: Identities, fees: Fees) -> Result<Self, String> {
        if fees.deploy.checked_add(fees.work).is_none() {
            return Err("invalid seller release inputs".into());
        }
        Ok(Self {
            identities,
            fees,
            known: RwLock::default(),
            owned_funding: RwLock::default(),
            offer_view: RwLock::default(),
            program: Mutex::new(Program {
                config: None,
                address_changes: 0,
                unreadable_books: BTreeSet::new(),
                status: Value::Null,
                counted: BTreeMap::new(),
                status_read_sequence: 0,
                status_accepted: 0,
                latest_registration: None,
                registration: None,
                tuning: None,
                market: None,
                books_ready: BTreeSet::new(),
                books_checking: BTreeSet::new(),
                books_funded: BTreeMap::new(),
                books_paying: BTreeMap::new(),
                books_deploying: BTreeMap::new(),
                admitted: VecDeque::new(),
                measurements: BTreeMap::new(),
                critical: BTreeSet::new(),
                selection: None,
                selected_order: String::new(),
                codes: BTreeMap::new(),
                openings: BTreeMap::new(),
                previous: None,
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
                balance_due: BTreeMap::new(),
                view_fresh_ms: None,
                view_incomplete: false,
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
                failed_trials: BTreeMap::new(),
                failed_rows: BTreeMap::new(),
                gone: BTreeSet::new(),
                reclaimed: BTreeMap::new(),
                probe_refresh_after: None,
                rechecked: BTreeSet::new(),
                evidence_refused: BTreeMap::new(),
                served: BTreeMap::new(),
                probes_reconciled: false,
            }),
            clock_set: AtomicBool::new(false),
            view_fresh: AtomicU64::new(u64::MAX),
            view_block: AtomicU64::new(0),
            registered_until: AtomicU64::new(0),
            signer_paused: AtomicBool::new(false),
            seal_admissions: AtomicBool::new(false),
            slots_max: AtomicU64::new(0),
            connections_max: AtomicU64::new(0),
            bodies: Arc::new(AtomicUsize::new(0)),
            texts: Mutex::default(),
            parts: Mutex::default(),
            directory: RwLock::default(),
            pool: Mutex::default(),
            seen: Mutex::default(),
            queued: Mutex::default(),
            assignments: Default::default(),
            state_dirty: AtomicBool::new(false),
            state_refused: AtomicBool::new(false),
            records: AtomicUsize::new(0),
            // T §6.1 for the caller-managed interface. The socket runtime
            // starts at zero and measures each extension with the miner.
            room: AtomicUsize::new(SEALED_STATE),
            kinds: AtomicUsize::default(),
            stop_planned: AtomicBool::new(false),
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
        // K4: the verifier's code selection with its opening, as every buyer
        // takes it; a baseline without a selection gives no protected claim.
        let Some((policy_selection, _, Some(_))) = program.selection else {
            return None;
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
    pub(crate) fn book(&self, model: &str) -> [u8; 64] {
        self.known().books[model]
    }
    /// The pricing method of the book of a known model.
    pub(crate) fn method(&self, model: &str) -> u64 {
        self.known().methods.get(model).copied().unwrap_or(0)
    }
    /// G8: The Books and the other accounts due for a balance read.
    pub(crate) fn due_accounts(&self, others: &[[u8; 64]]) -> Vec<[u8; 64]> {
        let mut program = self.program();
        let now = program.view_block_ms.unwrap_or(0);
        let known = self.known();
        let mut owned: BTreeSet<_> = program
            .books_ready
            .iter()
            .filter(|model| program.configured(model))
            .filter_map(|model| known.books.get(model).copied())
            .collect();
        owned.extend(others);
        program
            .balance_due
            .retain(|account, _| owned.contains(account));
        owned
            .into_iter()
            .filter(|account| {
                let due = program.balance_due.entry(*account).or_default();
                if now < *due {
                    return false;
                }
                *due = now.saturating_add(300_000);
                true
            })
            .collect()
    }
    /// G8: the balance read of `account` had no answer, so it is due again.
    pub(crate) fn account_unread(&self, account: &[u8; 64]) {
        self.program().balance_due.remove(account);
    }
    /// P19: calls needing a history check after a later send, restart or expiry.
    pub(crate) fn unresolved_calls(&self) -> Vec<(u64, [u8; 64])> {
        let program = self.program();
        let unknown = |f: &Flight| f.unresolved && !f.executed && f.refused.is_none();
        let flights = program.flights.iter().filter(|(_, f)| unknown(f));
        flights.map(|(nonce, f)| (*nonce, f.call.to)).collect()
    }
    /// B1, P8, P19: the Book can prove the old version gone even when
    /// both its deletion and the wallet send were archived. The nonce
    /// must no longer be able to withdraw a future version.
    pub(crate) fn withdrawal_pending(&self, nonce: u64) -> bool {
        self.program()
            .flights
            .get(&nonce)
            .is_some_and(|flight| matches!(flight.withdrawal, Some(Withdrawal::Stored(_))))
    }

    pub(crate) fn reconcile_withdrawal(&self, nonce: u64, account: &crate::NativeAccount) {
        let mut program = self.program();
        let Some(flight) = program.flights.get(&nonce) else {
            return;
        };
        let Some(Withdrawal::Stored(version)) = flight.withdrawal else {
            return;
        };
        let Some(provider) = flight.call.provider() else {
            return;
        };
        let Some(model) = self.book_model(&flight.call.to) else {
            return;
        };
        let Some(offers) = self.book_offers(&model) else {
            return;
        };
        let mut offers = lock(&offers);
        let Some(offer) = offers.get_mut(provider) else {
            return;
        };
        if !offer
            .stored
            .is_some_and(|stored| stored.signed_at == version)
            || account.time_ms / 1000 <= expire_at(nonce)
            || !crate::mining::offer_absent(
                &account.data,
                &self.identities.wallet_address,
                &provider_digest(provider),
            )
        {
            return;
        }
        // Only this version is gone. No claim about who removed it or
        // how much the wallet paid follows from this observation.
        offer.deleted = offer.deleted.max(version);
        offer.stored = None;
        offer.funds = Some(0);
        offer.active.take_if(|a| a.signed_at == version);
        offer.withdrawing.pop_front();
        program.flights.remove(&nonce);
    }

    /// P19: the chain shows that the call of this nonce never ran.
    pub(crate) fn never_ran(&self, nonce: u64) {
        let mut program = self.program();
        let block = program.view_block_ms.unwrap_or(0);
        if let Some(flight) = program.flights.get_mut(&nonce) {
            flight.refused = Some((NEVER_RAN, Wait::Block(block)));
        }
    }
    /// G8: a definitively refused top-up of `to` is no longer pending, so the next read of its
    /// balance can send another one.
    fn top_up_refused(&self, to: &[u8; 64]) {
        self.owned_funding
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(to);
    }
    /// G8: restore only accounts derived from the authenticated configuration.
    pub(crate) fn restore_account(&self, to: [u8; 64], balance: u128, debt: u128) {
        let value = tee_market_api::ACCOUNT_START
            .saturating_add(debt)
            .saturating_sub(balance);
        let paid = balance.saturating_sub(debt) >= tee_market_api::ACCOUNT_MINIMUM;
        self.fund_owned(to, paid, value);
    }

    /// W7: rent and liabilities already enter the committed floor. Fund only its deficit.
    pub(crate) fn restore_boosts(&self, to: [u8; 64], balance: u128, floor: u128) {
        self.fund_owned(to, balance >= floor, floor.saturating_sub(balance));
    }

    fn fund_owned(&self, to: [u8; 64], paid: bool, value: u128) {
        if paid {
            self.program().flights.retain(|_, flight| {
                !(flight.executed && flight.call.to == to && flight.call.method == "receive")
            });
            self.owned_funding
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&to);
            return;
        }
        // Keep a single transfer pending until a finalized recovery.
        if !self.program().in_flight(&to, "receive")
            && self
                .owned_funding
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(to)
        {
            self.queued().push(Action::Wallet(WalletCall {
                to,
                method: "receive".into(),
                body: json!({}),
                value,
            }));
        }
    }

    /// P10: whether the accepted `config` sells this pair.
    fn sells(&self, model: &str, provider: &str) -> bool {
        self.known()
            .pairs
            .contains(&(model.to_owned(), provider.to_owned()))
    }
    /// P3, P8: the pairs that take no new request after the status just read.
    fn know_unqualified(&self, program: &Program) {
        let mut pairs = self.known().pairs.clone();
        pairs.retain(|(model, provider)| program.unqualified(provider, model));
        let mut known = self.known.write().unwrap_or_else(|e| e.into_inner());
        known.unqualified = pairs;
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
        let mut moved = Vec::new();
        let sold: BTreeSet<_> = self
            .directory()
            .deals
            .values()
            .map(|deal| deal.model.clone())
            .collect();
        let mut known = self.known.write().unwrap_or_else(|e| e.into_inner());
        let Known {
            pairs,
            unqualified: _,
            books,
            methods,
            offers,
            admissions,
            answers,
        } = &mut *known;
        pairs.clear();
        for (model, endpoints) in &config.models {
            let method = endpoints
                .values()
                .next()
                .map_or(0, |pair| pair.rates.method());
            if books.contains_key(model) && methods.get(model) != Some(&method) {
                // P7: the model leaves the book of its former method only when nothing of
                // this seller is left there; until then it is not sold.
                let left = offers.get(model).is_some_and(|offers| {
                    let offers = lock(offers);
                    offers
                        .values()
                        .any(|o| o.active.is_some() || o.stored.is_some())
                });
                if left || sold.contains(model) {
                    continue;
                }
                books.remove(model);
                moved.push(model.clone());
            }
            if !books.contains_key(model) {
                let Some(book) = (self.identities.book)(model, method) else {
                    continue;
                };
                books.insert(model.clone(), book);
                methods.insert(model.clone(), method);
                added.push(book);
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
        for model in moved {
            program.books_ready.remove(&model);
            program.books_checking.remove(&model);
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
    fn seen(&self) -> MutexGuard<'_, Seen> {
        lock(&self.seen)
    }
    pub(crate) fn seen_turn(&self) {
        let mut seen = self.seen();
        seen.before = std::mem::take(&mut seen.now);
    }
    fn queued(&self) -> MutexGuard<'_, Vec<Action>> {
        lock(&self.queued)
    }
    /// B5: the bytes of the field `name` of numbered events of one call, once the last part came.
    fn joined(
        &self,
        event: &'static str,
        of: [u8; 64],
        data: &Value,
        name: &str,
    ) -> Result<Option<Vec<u8>>, SellerError> {
        let bytes = hex::decode(string(data, name)?).map_err(|_| SellerError::malformed())?;
        let (part, parts) = (number(data, "part")?, number(data, "parts")?);
        let mut all = lock(&self.parts);
        if part == 1 {
            all.insert((event, of), Vec::new());
        }
        // The end of a value whose beginning is not in this view.
        let Some(value) = all.get_mut(&(event, of)) else {
            return Ok(None);
        };
        value.extend(bytes);
        Ok(if part == parts {
            all.remove(&(event, of))
        } else {
            None
        })
    }
    /// What `deal` sells, with the bytes of its text; `None` until the text is known.
    fn sale(&self, deal: &Deal) -> Option<(Arc<Sale>, Arc<[u8]>)> {
        if let Some(sale) = deal.sale.get() {
            return Some(sale.clone());
        }
        let rates = deal.rates.get()?;
        let text = lock(&self.texts).get(&rates.text_sha256)?.clone();
        let sale = Sale::read(&rates.to_bytes(), &text)?;
        Some(deal.sale.get_or_init(|| (Arc::new(sale), text)).clone())
    }
    fn deal(&self, address: &[u8; 64]) -> Option<Arc<Deal>> {
        self.directory().deals.get(address).cloned()
    }
    /// P12: the event view shows the deal closing or ended.
    pub(crate) fn deal_closing(&self, address: &[u8; 64]) -> bool {
        self.deal(address).is_none_or(|deal| deal.state().closing)
    }
    /// P9, S5: the deal ended, and so did its last running request.
    pub(crate) fn deal_over(&self, address: &[u8; 64]) -> bool {
        self.deal(address).is_none()
    }

    fn dirty(&self) {
        self.state_dirty.store(true, SeqCst);
    }
    /// T §15, P10: after a store of the state failed, no
    /// new request is admitted and an added certificate stores nothing; a
    /// stored state admits requests again.
    pub(crate) fn state_refused(&self, refused: bool) {
        self.state_refused.store(refused, SeqCst);
    }
    /// T §6.1, §9.1: the miner's last read status says that it seals.
    pub(crate) fn sealing(&self) -> bool {
        self.program().status["sealed"] == true
    }
    /// M P10, T §10.7: a store of the state of a sealing miner failed, so no
    /// invoice or refusal goes out until a store succeeds.
    pub(crate) fn withholding(&self) -> bool {
        self.state_refused.load(SeqCst) && self.sealing()
    }
    pub(crate) fn retry_state(&self) {
        self.dirty();
    }
    /// P12, P19: reserve exactly the signed originals for this nonce. A
    /// concurrent settlement can invalidate the list after it was signed.
    pub(crate) fn record_nonce(&self, call: &WalletCall, nonce: u64) -> bool {
        let numbers = call.numbers();
        if numbers.is_empty() {
            return false;
        }
        let Some(deal) = self.deal(&call.to) else {
            return false;
        };
        let Ok(sig) = decode_hex::<64>(call.body["sig"].as_str().unwrap_or_default()) else {
            return false;
        };
        let mut state = deal.state();
        let originals = numbers
            .iter()
            .filter_map(|n| {
                state
                    .unsent
                    .get(n)
                    .filter(|row| row.nonce.is_none())
                    .map(|r| r.call.clone())
            })
            .collect::<Vec<_>>();
        if originals.len() != numbers.len()
            || !crate::invoice_attempt(&originals, sig).is_ok_and(|signed| signed.body == call.body)
        {
            return false;
        }
        for n in numbers {
            let item = state.unsent.get_mut(&n).expect("tested under deal lock");
            item.nonce = Some(nonce);
            item.signed = Some(sig);
        }
        drop(state);
        if !self.state_refused.load(SeqCst) {
            self.dirty();
        }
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
        // G12: the texts of its own prices are known before the events of their offers are read.
        for pair in config.models.values().flat_map(|pairs| pairs.values()) {
            if let Some(sale) = pair.rates.sale(u32::MAX, None) {
                let text = sale.text_bytes().into();
                lock(&self.texts).insert(sale.rates.text_sha256, text);
            }
        }
        let mut program = self.program();
        let moved = program
            .config
            .as_ref()
            .is_some_and(|previous| previous.address != config.address);
        program.config = Some(config);
        program.capacity_seq = None;
        program.claimed_after.clear();
        program.failed_trials.clear();
        program.failed_rows.clear();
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
    /// P2: the port of `config.address`, where the program listens for its buyers.
    pub(crate) fn buyer_port(&self) -> Option<u16> {
        let program = self.program();
        Some(host_port(&program.config.as_ref()?.address)?.1)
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
        self.seal_admissions.store(status["sealed"] == true, SeqCst);
        program.status = status;
        program.follow_groups();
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
        self.know_unqualified(&program);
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
        self.seal_admissions.store(status["sealed"] == true, SeqCst);
        program.status = status;
        program.follow_groups();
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
        self.know_unqualified(&program);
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
        self.view_block
            .store(program.view_block_ms.unwrap_or(0), SeqCst);
        self.view_fresh
            .store(program.view_fresh_ms.unwrap_or(u64::MAX), SeqCst);
        self.registered_until.store(
            program.registration.as_ref().map_or(0, |r| {
                let drain = program
                    .market
                    .as_ref()
                    .map_or(0, |m| u64::from(m.invoice_s));
                r.expires_at.saturating_sub(drain)
            }),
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
    /// 3.1: whether the event view lacks events, which stops new deals.
    pub(crate) fn view_incomplete(&self, incomplete: bool) {
        let mut program = self.program();
        program.view_incomplete = incomplete;
        // P19: the event of a call can be missing for good, so the chain is asked itself.
        for flight in program.flights.values_mut() {
            flight.restored |= incomplete;
        }
    }
    /// P13: a chain read whose newest block's time is `block_time_ms` sets
    /// the guest clock to it at the first read and whenever that block is
    /// later than the guest clock; it never sets the clock back. The clock is
    /// read under the program lock, so a concurrent chain read never sets it
    /// back. Only a successful setting ends a failed one; until then the read
    /// gives `not_ready`. An event view read (`view`) that brings a block
    /// newer than every block of its earlier reads, which it got the time `view` ago, restarts
    /// the view's lag on the monotonic clock (P10).
    fn check(
        &self,
        program: &mut Program,
        block_time_ms: u64,
        clock: &dyn GuestClock,
        view: Option<Duration>,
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
        if let Some(age) = view.filter(|_| {
            program
                .view_block_ms
                .is_none_or(|newest| block_time_ms > newest)
        }) {
            let age = u64::try_from(age.as_millis()).unwrap_or(u64::MAX);
            program.view_block_ms = Some(block_time_ms);
            program.view_fresh_ms = Some(clock.monotonic_ms().saturating_sub(age));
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
        self.check(
            &mut self.program(),
            block_time_ms,
            clock,
            Some(Duration::ZERO),
        )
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
    /// P10: the background view has a handover for this deal.
    pub(crate) fn knows_handover(&self, address: &[u8; 64]) -> bool {
        self.deal(address).is_some_and(|deal| deal.state().handover)
    }
    /// P9: `key` is the `buyer_pubkey` of a deal of this miner key that exists (B5) and has not
    /// ended.
    pub(crate) fn has_buyer(&self, key: &[u8; 32]) -> bool {
        let of = |deal: &Arc<Deal>| deal.buyer == *key && deal.miner == self.identities.miner;
        let directory = self.directory();
        let open = |deal: &Arc<Deal>| {
            let state = deal.state();
            state.exists() && !state.ended
        };
        let found = directory.deals.values().any(|deal| of(deal) && open(deal));
        found
    }
    /// P16: the deal is this seller's, its route is usable and it has no
    /// handover yet, also when it is closing; a later one (P2) only while the
    /// deal is not closing.
    pub(crate) fn needs_handover(&self, address: &[u8; 64]) -> bool {
        self.handover_needed(&self.program(), address)
    }
    fn handover_needed(&self, program: &Program, address: &[u8; 64]) -> bool {
        self.deal(address).is_some_and(|deal| {
            let state = deal.state();
            program.routed(&deal)
                && if state.address_due {
                    !state.closing
                } else {
                    !state.handover
                }
        })
    }
    /// P16: this deal needs no handover now; `tick` asks for a later one
    /// again when its conditions hold.
    pub(crate) fn handover_skipped(&self, address: &[u8; 64]) {
        if let Some(deal) = self.deal(address) {
            deal.state().address_asked = false;
        }
    }
    /// X6: the core refused the protected evidence of the offer `body`.
    pub(crate) fn evidence_refused(&self, model: &str, body: &Value, now: u64) {
        let provider = body["provider"].as_str().unwrap_or_default();
        let pair = (provider.to_owned(), model.to_owned());
        self.program().evidence_refused.insert(pair, now);
    }
    /// T §10.10: `reply` signs the protected offer `signed`, a shorter form of the pending one, which
    /// would end after its evidence. The next one ends with that evidence.
    pub(crate) fn evidence_ends(
        &self,
        model: &str,
        signed: &Value,
        reply: &Value,
        now: u64,
        mono_ms: u64,
    ) -> Result<(), SellerError> {
        let (_, proof) = self
            .signed_protected_offer(&self.program(), model, signed, reply, now, mono_ms)?
            .ok_or_else(SellerError::malformed)?;
        let offers = self.book_offers(model).ok_or_else(SellerError::malformed)?;
        if let Some(state) = lock(&offers).get_mut(string(signed, "provider")?) {
            state.evidence_end = Some(proof.valid_until);
            state.pending = None;
        }
        Ok(())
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
    /// B §2: the stored versions, each by its model, provider and `signed_at`, of which a wallet
    /// without a deal does not know yet whether they earn.
    pub(crate) fn unread_versions(&self) -> Vec<(String, String, u64)> {
        let mut unread = Vec::new();
        if self.no_deal() {
            for (model, offers) in self.all_offers() {
                for (provider, offer) in lock(&offers).iter() {
                    let own = offer.stored.filter(|stored| stored.terms.is_some());
                    if let (Some(stored), None) = (own, offer.earns) {
                        unread.push((model.clone(), provider.clone(), stored.signed_at));
                    }
                }
            }
        }
        unread
    }
    /// B §2: what the accounts showed of the version `signed_at` of this offer.
    pub(crate) fn version_earns(&self, model: &str, provider: &str, signed_at: u64, earns: bool) {
        if let Some(offers) = self.book_offers(model) {
            if let Some(offer) = lock(&offers).get_mut(provider) {
                if offer.stored.is_some_and(|s| s.signed_at == signed_at) {
                    offer.earns = Some(earns);
                }
            }
        }
    }
    /// B §2: the Book credits the idle time of a version only up to the end of the benchmark hour
    /// in which it stored it, and a wallet earns each second once, however many offers it has. So
    /// at the chain time `at` one version that earns is due again as soon as its hour has ended:
    /// the first one of the latest hour, which holds the longest interval not claimed yet. None
    /// while a version of the present hour earns or may turn out to.
    fn hour_over(&self, at: u64) -> Option<(String, String, u64)> {
        let mut ended = Vec::new();
        for (model, offers) in self.all_offers() {
            for (provider, offer) in lock(&offers).iter() {
                let sells = offer.earns != Some(false) && offer.funds != Some(0);
                let Some(stored) = offer.stored.filter(|_| sells) else {
                    continue;
                };
                if stored.block_time / 3600 >= at / 3600 {
                    return None;
                }
                // P8: a refused renewal is not made again before its own half lifetime.
                let refused = offer.active.as_ref().is_none_or(|active| active.refused);
                if offer.earns == Some(true) && !refused {
                    let version = (model.clone(), provider.clone(), stored.signed_at);
                    ended.push((stored.block_time, version));
                }
            }
        }
        let newest = ended.into_iter();
        let newest = newest.max_by_key(|(at, _)| (at / 3600, Reverse(*at)));
        newest.map(|(_, version)| version)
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
        let (selection, _, Some(_)) = program.selection.as_ref()? else {
            return None;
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
    pub(crate) fn pending_attestation(&self, nonce: &[u8; 32]) -> bool {
        self.program().pending_attestation(nonce)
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
    /// P7: the next step for the model's book from its actual native account. A book without code
    /// gets once what its address lacks of the opening funding `funding`, and its deploy when the
    /// address has it. An account without code keeps all its money (AVM `message-semantics.md`),
    /// so a lower balance shows that the payment is still on its way.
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
        let shell = match account {
            BookAccount::Absent => 0,
            BookAccount::Uninitialized { shell } => shell,
            BookAccount::Initialized => {
                program.books_funded.remove(model);
                program.books_deploying.remove(model);
                return BookStep::Done;
            }
        };
        let block = program.view_block_ms.unwrap_or(0);
        match program.books_deploying.get(model) {
            // P19: past its `expire_at` the deploy can no longer run.
            Some((sent, _)) if block / 1000 > expire_at(*sent) => {
                program.books_deploying.remove(model);
            }
            Some((_, Some((node, hash)))) => {
                return BookStep::Await {
                    node: node.clone(),
                    message_hash: hash.clone(),
                };
            }
            Some((_, None)) => return BookStep::Wait,
            None => {}
        }
        if shell >= funding {
            program.books_funded.remove(model);
            return BookStep::Deploy;
        }
        if program.books_funded.contains_key(model) {
            return BookStep::Wait;
        }
        let value = funding - shell;
        program.books_funded.insert(model.to_owned(), value);
        program.books_checking.remove(model);
        self.queued().push(Action::Wallet(WalletCall {
            to: self.book(model),
            method: "receive".into(),
            body: json!({}),
            value,
        }));
        BookStep::Done
    }
    /// P7, P19: the original unknown deploy, sent before `now_ms`, and where to read its status if
    /// the SDK returned it.
    pub(crate) fn book_deploy_pending(
        &self,
        model: &str,
        now_ms: u64,
        status: Option<(String, String)>,
    ) {
        self.program()
            .books_deploying
            .insert(model.to_owned(), (now_ms, status));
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
        if program.challenge_expires_at.is_some() && !program.live_challenge() {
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
    fn call_failed(&self, to: [u8; 64], nonce: u64, status: u64, event: &Event) {
        let block_time = event.block_time;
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
            if call.method == "invoice" && status == CLOSED && call.body.get("list").is_some() {
                // P12: when the failure is read first, a signatures-only
                // retry would contain the same invalid rows. Wait for usage
                // evidence for this group, independently of other lists.
                if self.deal(&to).is_some_and(|deal| {
                    let state = deal.state();
                    call.numbers().iter().any(|n| state.closed.contains(n))
                }) {
                    program.flights.remove(&nonce);
                    self.release_group(&call, nonce);
                } else if let Some(flight) = program.flights.get_mut(&nonce) {
                    flight.refused = Some((CLOSED, Wait::UsedNumber));
                }
                continue;
            }
            if call.method == "receive"
                && status == ACCOUNT_NOT_FOUND
                && self
                    .book_model(&to)
                    .is_some_and(|model| program.books_funded.get(&model) == Some(&call.value))
            {
                // P7: the opening funding of a Book without an account stays at its address. It
                // was paid, and only the read of that address ends its wait.
                program.flights.remove(&nonce);
                continue;
            }
            let mut next = next_after(&call, status, block, program.challenge_s);
            if status == OUT_OF_FUEL {
                println!(
                    "{}",
                    json!({"release_error":{"error":"out of the receiver reserve","method":call.method,
                        "to":hex::encode(to),"nonce":nonce,"status":status,
                        "fuel":self.call_fuel(&call).to_string()}})
                );
                if program.flights[&nonce].restored {
                    // The run before this one sent it. This one sends the kept rows once.
                    next = Next::Wait(Wait::Block(block));
                } else if call.method == "sell" {
                    self.sell_refused(&call, false);
                }
            }
            if status == NOT_ACTIVE && matches!(next, Next::Wait(_)) {
                // P6: a call made after the registration was issued ends it
                // until the next `tee.registration_v2`; P4 renews it at once,
                // and the call goes out again then.
                let made = program.flights[&nonce].made;
                let after = |r: &&mut Registration| r.issued_at <= made;
                if let Some(registration) = program.registration.as_mut().filter(after) {
                    registration.expires_at = registration.expires_at.min(block_time);
                    self.publish(&program);
                    program.flights.remove(&nonce);
                    self.release_group(&call, nonce);
                    self.queued().push(Action::Wallet(call));
                    continue;
                }
            }
            match next {
                Next::Wait(wait) => {
                    if matches!(status, FROZEN | INSUFFICIENT_BALANCE)
                        || wait == Wait::Restart && status != OUT_OF_FUEL
                    {
                        println!(
                            "{}",
                            json!({"call_refused":{"to":hex::encode(to),"method":call.method,"status":status}})
                        );
                    }
                    if let Some(flight) = program.flights.get_mut(&nonce) {
                        if flight.call.method == "close"
                            && matches!(status, FROZEN | INSUFFICIENT_BALANCE)
                        {
                            if let Some(deal) = self.deal(&to) {
                                deal.state().close_unpaid = true;
                            }
                        }
                        flight.refused = Some((status, wait));
                        flight.refusal_order.clone_from(&event.chain_order);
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
                // P7: the debt can have taken its money, so it stays counted.
                "receive" => {
                    program.receive_ended(&call, self.book_model(&to).as_ref());
                    self.top_up_refused(&to);
                }
                _ => {}
            }
            program.flights.remove(&nonce);
        }
    }
    /// P15: the time of the newest block read.
    pub(crate) fn newest_block_s(&self) -> u64 {
        self.program().newest_block_ms.map_or(0, |ms| ms / 1000)
    }
    /// P7, P19: accounts with a refusal or pending payment. Each that refused a call
    /// because it cannot pay its storage rent, and each whose payment is under way.
    pub(crate) fn unpaid_accounts(&self) -> BTreeSet<[u8; 64]> {
        let program = self.program();
        let flights = program.flights.values().filter(|f| f.unpaid());
        let refused = flights.map(|f| f.call.to);
        refused
            .chain(program.books_paying.keys().copied())
            .collect()
    }
    /// P7, P19, G8: whether the account in the state `funds` has its fixed minimum. Then the calls
    /// that it refused go out again at the first newer block. Else the seller fills its Book up in
    /// a `receive`; a deal waits for its owner, the buyer, and no other contract gets anything.
    pub(crate) fn account_funds(&self, account: &[u8; 64], funds: &Funds) -> bool {
        let mut program = self.program();
        let block = program.view_block_ms.unwrap_or(0);
        // An execution of the account since the payment was sent is its outcome.
        let last = funds.rent.last_paid.into();
        let model = self.book_model(account);
        let calls = program.flights.iter();
        let calls = calls.filter(|(_, f)| f.pays(account) && f.precedes(last));
        for call in calls.map(|(_, f)| f.call.clone()).collect::<Vec<_>>() {
            program.receive_ended(&call, model.as_ref());
        }
        program.accepted(account, "receive", last);
        // The seller funds its Book. A refused Stream waits for the buyer.
        let kept = match model {
            Some(_) => Some(funds.held.saturating_add(tee_market_api::ACCOUNT_MINIMUM)),
            None => self.deal(account).map(|_| tee_market_api::ACCOUNT_MINIMUM),
        };

        let missing = kept
            .unwrap_or(0)
            .saturating_add(funds.rent.due)
            .saturating_sub(funds.shell);
        let paid = missing == 0 && !funds.rent.frozen;
        if paid {
            for flight in program.flights.values_mut() {
                if flight.call.to == *account && flight.unpaid() {
                    flight.refused = flight
                        .refused
                        .map(|(status, _)| (status, Wait::Block(block)));
                }
            }
            if let Some(deal) = self.deal(account) {
                deal.state().close_unpaid = false;
            }
        }
        if paid || model.is_none() || program.books_paying.contains_key(account) {
            return paid;
        }
        // A short Book keeps its offer backing and restores the opening amount.
        let value = funds
            .held
            .saturating_add(tee_market_api::ACCOUNT_START)
            .saturating_add(funds.rent.due)
            .saturating_sub(funds.shell);
        program.books_paying.insert(*account, value);
        self.queued().push(Action::Wallet(WalletCall {
            to: *account,
            method: "receive".into(),
            body: json!({}),
            value,
        }));
        false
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
                Some((_, Wait::Event | Wait::UsedNumber | Wait::Restart)) => false,
            })
            .map(|(nonce, _)| *nonce)
            .collect();
        for nonce in due {
            // P19: a call without an outcome is not dropped and not sent
            // again on silence: absence of `tee.wallet.sent` or of an outcome
            // past `expire_at` does not prove non-execution. It stays in
            // flight until its native outcome or `never_ran`, and its identity
            // is reported once.
            if let Some(flight) = program
                .flights
                .get_mut(&nonce)
                .filter(|f| f.refused.is_none())
            {
                flight.unresolved = true;
                println!(
                    "{}",
                    json!({"call_unresolved":{"to":hex::encode(flight.call.to),
                        "method":flight.call.method,"nonce":nonce,
                        "action":"Check the destination state and wallet nonce if history is missing. No second payment."}})
                );
                // P15: a close carries no money, and the deal ends once: another one goes out
                // until the event view shows its end.
                if flight.call.method == "close" {
                    if let Some(deal) = self.deal(&flight.call.to) {
                        deal.state().close_sent = false;
                    }
                }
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
                // P7 makes it again; the money that never went out is not awaited.
                "receive" => {
                    program.receive_ended(&call, self.book_model(&call.to).as_ref());
                    self.top_up_refused(&call.to);
                    program.balance_due.remove(&call.to);
                }
                // P15 asks for another one while the deal needs it.
                "bill" => {}
                "invoice" if call.body.get("list").is_some() => {
                    self.release_group(&call, nonce);
                    self.queued().push(Action::Wallet(call));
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
    fn price_lines(&self, call: &WalletCall) -> usize {
        if call.method.starts_with("sandbox.") {
            return 0;
        }
        self.deal(&call.to).map_or(0, |deal| {
            deal.rates
                .get()
                .map_or(tee_market_api::Rates::MAX_LINES, |rates| rates.lines.len())
        })
    }

    pub(crate) fn call_fuel(&self, call: &WalletCall) -> u128 {
        let fields = call.fields().unwrap_or_default();
        tee_market_api::stream_fuel(call.method_id(), &fields, self.price_lines(call))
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
    /// The place of a waiting call among the others (P18: they need no common order). S5: first
    /// the empty bills and the certificates of a closing deal, for whose end its buyer waits; P16:
    /// then handovers and other work, with new offers last.
    pub(crate) fn send_rank(&self, call: &WalletCall) -> u8 {
        let closing = || self.deal(&call.to).is_some_and(|d| d.state().closing);
        match call.method.as_str() {
            "bill" => 0,
            "invoice" | "refusal" if closing() => 0,
            "handover" => 1,
            "sell" => 3,
            _ => 2,
        }
    }
    /// P16: a deal waits for its handover to be signed or sent.
    pub(crate) fn handover_waits(&self) -> bool {
        self.queued().iter().any(|action| match action {
            Action::Handover { .. } => true,
            Action::Wallet(call) => call.method == "handover",
            _ => false,
        })
    }
    /// P8: a `sell` of an offer waits for the outcome of the one before; P16:
    /// so does a deal's handover, which a new address signs anew. Any other
    /// call goes at once, as its own ingress nonce tells its outcome apart
    /// (G11, P19).
    pub(crate) fn flight_free(&self, call: &WalletCall) -> bool {
        let program = self.program();
        // P12, W1. A distinct list may overlap Stream delivery, but its
        // external ingress may not overtake an unproved wallet acceptance.
        if call.body.get("list").is_some()
            && program.flights.values().any(|flight| {
                flight.call.method == "invoice"
                    && !flight.wallet_accepted
                    && flight.refused.is_none()
            })
        {
            return false;
        }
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
    /// it waits for `never_ran`. A certificate without a nonce goes out again.
    fn resumed(&self, calls: Vec<(WalletCall, Option<u64>)>) {
        for (call, nonce) in calls {
            match nonce {
                Some(nonce) => {
                    let mut program = self.program();
                    self.record_flight(&mut program, &call, nonce);
                    // The event view need not hold its event: only the chain's own answer shows
                    // that it never ran.
                    if let Some(flight) = program.flights.get_mut(&nonce) {
                        (flight.restored, flight.unresolved) = (true, true);
                    }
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
    /// M 3.1, P19: read each block until the business effect or refusal.
    pub(crate) fn update_event_pace(&self, chain: &dyn crate::Chain) {
        let program = self.program();
        chain.waiting_for_effect(
            program
                .flights
                .values()
                .any(|flight| flight.refused.is_none()),
        );
    }

    // R2: the wallet can change hands between planning a call and signing it.
    fn still_responsible(&self, program: &Program, call: &WalletCall) -> bool {
        match call.method.as_str() {
            "challenge" | "verify" => !program.replaced(&self.identities.miner),
            "withdraw" => program.current_miner(&self.identities.miner),
            "close" => {
                program.current_miner(&self.identities.miner)
                    || self
                        .deal(&call.to)
                        .is_some_and(|d| d.miner == self.identities.miner)
            }
            _ => true,
        }
    }

    pub(crate) fn begin_send(&self, call: &WalletCall, nonce: u64, now: u64, mono_ms: u64) -> bool {
        let _view = (call.method == "sell")
            .then(|| self.offer_view.read().unwrap_or_else(|e| e.into_inner()));
        let mut program = self.program();
        if !self.still_responsible(&program, call) {
            return false;
        }
        if call.method == "invoice" && !self.record_nonce(call, nonce) {
            return false;
        }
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
        let withdrawal = if call.method == "withdraw" {
            self.book_model(&call.to)
                .and_then(|model| self.book_offers(&model))
                .zip(call.provider())
                .and_then(|(offers, provider)| {
                    lock(&offers)
                        .get(provider)?
                        .stored
                        .map(|offer| Withdrawal::Stored(offer.signed_at))
                })
        } else {
            None
        };
        let flight = Flight {
            call,
            wallet_accepted: false,
            made: program.newest_block_ms.map_or(0, |ms| ms / 1000),
            executed: false,
            refused: None,
            refusal_order: String::new(),
            restored: false,
            unresolved: false,
            withdrawal,
        };
        program.flights.insert(nonce, flight);
    }
    /// P19: a definitively unsent call leaves no attempt to reconcile. Keep
    /// its certificate and reserve for the next authorized send.
    pub(crate) fn flight_unsent(&self, nonce: u64) {
        let flight = self.program().flights.remove(&nonce);
        let Some(flight) = flight else { return };
        self.release_group(&flight.call, nonce);
    }
    fn release_group(&self, call: &WalletCall, nonce: u64) {
        if call.method != "invoice" {
            return;
        }
        if let Some(deal) = self.deal(&call.to) {
            let mut state = deal.state();
            let before = state.unsent.len();
            state
                .unsent
                .retain(|_, r| !r.settled || r.nonce != Some(nonce));
            self.records.fetch_sub(before - state.unsent.len(), SeqCst);
            self.dirty();
            for row in state
                .unsent
                .values_mut()
                .filter(|row| row.nonce == Some(nonce))
            {
                row.nonce = None;
                row.signed = None;
                row.due = true;
                self.dirty();
            }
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
    #[cfg(test)]
    pub(crate) fn apply_update(
        &self,
        block_time_ms: u64,
        events: Vec<Event>,
        guest_clock: &dyn GuestClock,
    ) -> Result<(), SellerError> {
        self.apply_read_update(block_time_ms, events, guest_clock, Duration::ZERO)
    }
    /// `apply_update` of a read that got its newest block the time `age` ago (P10).
    pub(crate) fn apply_read_update(
        &self,
        block_time_ms: u64,
        events: Vec<Event>,
        guest_clock: &dyn GuestClock,
        age: Duration,
    ) -> Result<(), SellerError> {
        let _view = self.offer_view.write().unwrap_or_else(|e| e.into_inner());
        let clock = self.check(&mut self.program(), block_time_ms, guest_clock, Some(age));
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
            // 3.1: it comes again after an event that was missing before.
            return if repeats(&event.name) {
                self.apply_event(&event)
            } else {
                Ok(())
            };
        }
        // P19: an event of a contract ends the wait of its refused calls at
        // the first newer block. P7: not of those that it cannot pay for, and
        // an event of the book about a deal brings that deal no money: it can
        // come from the deal's work before the refusal.
        let mut program = self.program();
        program.balance_due.remove(&event.source);
        let block = program.view_block_ms.unwrap_or(0);
        for flight in program.flights.values_mut() {
            let needs_funding =
                flight.call.method == "invoice" && matches!(flight.refused, Some((NOT_COVERED, _)));
            let ends = flight.call.to == event.source
                && (flight.refusal_order.is_empty() || event.chain_order > flight.refusal_order)
                && !flight.unpaid()
                && (!needs_funding || event.name == "tee.stream.funded");
            if let (true, Some((_, wait @ Wait::Event))) = (ends, flight.refused.as_mut()) {
                *wait = Wait::Block(block);
            }
        }
        drop(program);
        self.apply_event(&event)?;
        self.seen().insert(event.id);
        Ok(())
    }

    /// B5: the order consumed one whole frozen `slot_backing` allotment of
    /// the offer's signed `sell`; without that signed sell the funds are
    /// unknown until reconciled.
    fn take_deal_fee(&self, deal: &Deal) {
        // A deal read before its model was selected already has the canonical name.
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

    fn apply_event(&self, event: &Event) -> Result<(), SellerError> {
        let data = &event.data;
        let source = event.source;
        let identities = &self.identities;
        match event.name.as_str() {
            "tee.params.tuning" if source == identities.parameters => {
                let t: Tuning = serde_json::from_value(data["tuning"].clone())
                    .map_err(|_| SellerError::malformed())?;
                if t.recovery_share_percent > 100 || t.rank_window_s < 1 {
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
                    // T §10.13, M K3, M 229: the exact `measurements` of the release; only bytes of
                    // the event's digest.
                    let bytes = admitted_measurements(data, &release_id);
                    let mut program = self.program();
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
            // K4: a successful native code selection of the verifier, the
            // first of them its deploy's (Extensions X12). Its policy is the
            // `tee.policy.v1` record of the selected WASM.
            "tee.code.selected" | crate::daughter_chain::ACCOUNT_INIT
                if source == identities.verifier =>
            {
                let selected = decode_hex::<32>(string(data, "selected_code_id")?)?;
                let package = crate::daughter_chain::selected_package(data)
                    .ok_or_else(SellerError::malformed)?;
                let mut program = self.program();
                let opening = program.openings.get(&package).cloned();
                let earlier = event.chain_order < program.selected_order;
                if opening.is_some() {
                    program.codes.insert(package, None);
                } else if !earlier || !program.codes.contains_key(&package) {
                    let (id, at) = (selected, event.block_time);
                    program
                        .codes
                        .insert(package, Some(Selected { package, id, at }));
                    // An event can come late, after the current selection has opened.
                    if let Some((_, _, slot)) = &mut program.selection {
                        *slot = None;
                    }
                }
                let opening = program.open(opening, &identities.platform);
                let opening = opening.filter(|_| program.all_read());
                if earlier {
                    return Ok(());
                }
                program.selected_order.clone_from(&event.chain_order);
                program.policy_since = true;
                program.hold.take_if(|hold| matches!(hold, Hold::Policy));
                program.admitted_due = true;
                let last = program.selection.replace((selected, package, opening));
                // T §15: the opening before the previous one is no longer required; one supplied
                // for a later selection waits for it.
                if let Some((_, last, _)) = last.filter(|(_, last, _)| *last != package) {
                    let older = program.previous.replace(last);
                    if let Some(older) = older.filter(|older| *older != package) {
                        program.openings.remove(&older);
                    }
                }
            }
            "tee.registration_v2" if source == identities.wallet_address => {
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
                let matches = decode_hex::<32>(string(data, "wallet_id")?)? == identities.wallet
                    && miner == identities.miner
                    && tls == identities.tls_spki_sha256;
                let mut program = self.program();
                program.first_registered.entry(miner).or_insert(issued_at);
                // P13: gaps may deliver an older event late. Wallet order breaks same-block ties.
                if program
                    .latest_registration
                    .as_ref()
                    .is_some_and(|(at, order, _)| (issued_at, &event.chain_order) < (*at, order))
                {
                    return Ok(());
                }
                program.latest_registration = Some((issued_at, event.chain_order.clone(), miner));
                if matches && program.names_this_hardware() {
                    program.used = program.machine;
                }
                if !matches {
                    program.registration = None;
                    if program.replaced(&identities.miner) {
                        self.clear_challenge(&mut program);
                    }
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
                program.accepted(&source, "challenge", event.block_time);
                if program.challenge_at.is_some() {
                    let nonce = decode_hex::<32>(string(data, "nonce")?)?;
                    let expires_at = number(data, "expires_at")?;
                    self.clear_challenge(&mut program);
                    program.challenge_at = Some(event.block_time);
                    program.challenge_nonce = Some(nonce);
                    program.challenge_expires_at = Some(expires_at);
                    if program.live_challenge() {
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
                    let pending = program.flights.values().any(|f| {
                        f.call.method == "verify"
                            && program.pending_verification.as_ref() == Some(&f.call.body)
                            && f.precedes(event.block_time)
                    });
                    program.accepted(&source, "verify", event.block_time);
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
                if let Some(to) = data["to"].as_str().and_then(|to| decode_hex(to).ok()) {
                    program.balance_due.remove(&to);
                }
                let block = program.view_block_ms.unwrap_or(0);
                let view_incomplete = program.view_incomplete;
                let Program {
                    flights,
                    books_ready,
                    books_checking,
                    books_funded,
                    ..
                } = &mut *program;
                // P7: also before this start; the book's account shows whether the money arrived.
                let to = data["to"].as_str().and_then(|to| decode_hex(to).ok());
                let value = data["value"].as_str().and_then(|value| value.parse().ok());
                let paid = to.and_then(|to| self.book_model(&to)).zip(value);
                if let Some((model, value)) = paid.filter(|(model, _)| !books_ready.contains(model))
                {
                    books_funded.entry(model).or_insert(value);
                }
                // P8, P19: the outcome of every earlier call that the wallet
                // has not executed. What is missing can hold its event (3.1), and of a
                // restored one the chain is asked itself.
                for (_, lost) in flights.range_mut(..nonce) {
                    let unknown = view_incomplete || lost.restored;
                    if lost.executed || lost.refused.is_some() {
                        continue;
                    }
                    if unknown {
                        // A later send makes the full history check due now.
                        lost.unresolved = true;
                    } else {
                        lost.refused = Some((NEVER_RAN, Wait::Block(block)));
                    }
                }
                let withdrawal = flights.get_mut(&nonce).and_then(|flight| {
                    self.apply_wallet_acceptance(flight, books_ready, books_checking);
                    let first = !std::mem::replace(&mut flight.executed, true);
                    (first && flight.call.method == "withdraw")
                        .then(|| (flight.call.to, flight.call.provider().map(str::to_owned)))
                });
                if flights
                    .get(&nonce)
                    .is_some_and(|f| matches!(f.withdrawal, Some(Withdrawal::Deleted)))
                {
                    flights.remove(&nonce);
                }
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
            // G11: only the original W1 ingress nonce names the refused call; the event must carry it.
            "tee.call.failed" if source == identities.wallet_address => {
                let to = decode_hex::<64>(string(data, "to")?)?;
                let status = number(data, "status")?;
                let nonce = number(data, "nonce")?;
                self.call_failed(to, nonce, status, event);
            }
            "tee.book.created" => {
                let model = match self.book_model(&source) {
                    Some(known) => {
                        let (model, method) =
                            created_book(data).ok_or_else(SellerError::malformed)?;
                        if known != model || (identities.book)(model, method) != Some(source) {
                            return Err(SellerError::malformed());
                        }
                        Some(known)
                    }
                    // P3/P17: Discover a canonical named Book even when the current
                    // config does not select it. Ignore unrelated malformed emitters.
                    // Of the books of a known model only the one of its method counts.
                    None => created_book(data)
                        .filter(|(model, method)| {
                            (identities.book)(model, *method) == Some(source)
                                && !self.known().books.contains_key(*model)
                        })
                        .map(|(model, method)| {
                            let model = model.to_owned();
                            let mut known = self.known.write().unwrap_or_else(|e| e.into_inner());
                            known.books.insert(model.clone(), source);
                            known.methods.insert(model.clone(), method);
                            known.offers.entry(model.clone()).or_default();
                            model
                        }),
                };
                if let Some(model) = model {
                    // B13: membership only; the values come from `tee.params.market` (N4).
                    let mut program = self.program();
                    program.accepted(&source, "receive", event.block_time);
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
                        if let Some(list) = data["list"].as_str() {
                            let list = hex::decode(list).map_err(|_| SellerError::malformed())?;
                            self.remember_list(decode_hex(string(data, "rates_sha256")?)?, &list)?;
                        }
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
                        let sell = program.accepted_offer(source, "sell", &provider, signed_at);
                        let offers = self.book_offers(&model).expect("known book");
                        let mut offers = lock(&offers);
                        let offer = offers.entry(provider).or_default();
                        if let Some(expires_at) = data["expires_at"].as_u64() {
                            offer.horizon = offer.horizon.max(expires_at);
                        }
                        // An event that was missing before can be older than the stored offer.
                        let older = offer.stored.is_some_and(|stored| {
                            stored.signed_at == signed_at || stored.block_time > event.block_time
                        });
                        if older || signed_at <= offer.deleted {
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
                        offer.stored_rates = sell
                            .as_ref()
                            .and_then(|sell| calls::rates(sell["offer"]["rates"].as_str()?).ok());
                        offer.stored = Some(StoredVersion {
                            signed_at,
                            block_time: event.block_time,
                            terms,
                        });
                        offer.idle = idle && terms.is_some();
                        offer.earns = None;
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
                                deals: 0,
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
                        self.program()
                            .accepted_offer(source, "withdraw", &provider, signed_at);
                        let offers = self.book_offers(&model).expect("known book");
                        let mut offers = lock(&offers);
                        let Some(offer) = offers.get_mut(&provider) else {
                            return Ok(());
                        };
                        offer.deleted = offer.deleted.max(signed_at);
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
            "tee.stream.deployed" | "tee.stream.extended" => return self.deployed(event),
            // B5: the rates of a deal follow its deploy event directly.
            "tee.stream.rates" => {
                let address = decode_hex::<64>(string(data, "stream")?)?;
                if let Some(deal) = self.deal(&address).filter(|d| d.book == source) {
                    if let Some(rates) = self.joined("tee.stream.rates", address, data, "rates")? {
                        let rates = Rates::from_bytes(&rates);
                        let rates = rates.map_err(|_| SellerError::malformed())?;
                        let kinds: BTreeSet<_> = rates.lines.iter().map(|line| line.kind).collect();
                        self.kinds.fetch_max(kinds.len(), SeqCst);
                        let _ = deal.rates.set(rates);
                    }
                }
            }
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
                    flights.retain(|_, flight| {
                        let own = flight.call.to == source && flight.call.method == "handover";
                        let shown = own && flight.call.body == *data;
                        if shown {
                            self.apply_wallet_acceptance(flight, books_ready, books_checking);
                        }
                        // P19
                        !(shown || own && flight.precedes(event.block_time))
                    });
                }
                if let Some(deal) = self.deal_or_keep(event)? {
                    self.apply_to(&deal, event)?;
                }
            }
            "tee.stream.closing" | "tee.stream.empty_invoice" => {
                // P19
                let method = if event.name == "tee.stream.closing" {
                    "close"
                } else {
                    "bill"
                };
                self.program().accepted(&source, method, event.block_time);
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
                let list = report_numbers(data)?;
                // S5: only the seller's bill brings an answer to the stream contract.
                let refusal =
                    |row: &tee_market_api::InvoiceRow| cert_status::is_refusal(row.status);
                if !list.rows.iter().all(refusal) {
                    deal.state().heard(event.block_time);
                }
                let numbers = list.rows.iter().map(|row| row.n).collect();
                self.finalized_rows(address, &deal, numbers);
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
                    // P19: the end of the stream ends its calls in flight, and what was kept of them.
                    let mut program = self.program();
                    program.flights.retain(|_, f| f.call.to != address);
                    drop(program);
                    let mut directory = self.directory_mut();
                    let deal = directory.deals.get(&address).cloned();
                    directory.early.remove(&address);
                    let claims = directory.admissions.remove(&address);
                    let restored = directory.restored.remove(&address);
                    drop(directory);
                    // P10: only the running requests go on; every bill is too late now.
                    let mut held = restored.map_or(0, |kept| kept.len())
                        + claims.map_or(0, |claims| claims.len());
                    if let Some(deal) = deal {
                        let mut state = deal.state();
                        state.ended = true;
                        state.closing = true;
                        let unsent = std::mem::take(&mut state.unsent);
                        let finished = |n: &u64| !unsent.contains_key(n);
                        held += unsent.len() + state.pending.keys().filter(|n| finished(n)).count();
                        state.pending.retain(|_, p| !p.submitted && !p.delivered);
                        held -= state.pending.len();
                    }
                    self.forget_ended(&address);
                    if held != 0 {
                        self.dirty();
                    }
                    self.records.fetch_sub(held, SeqCst);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// B2: only a complete price list authenticated by the stored event.
    fn remember_list(&self, digest: [u8; 32], list: &[u8]) -> Result<(), SellerError> {
        let mut rest = tee_market_api::Reader::new(list);
        let rates: Rates = rest.get().map_err(|_| SellerError::malformed())?;
        let text = rest
            .bytes(rest.remaining())
            .map_err(|_| SellerError::malformed())?;
        if rates.digest() == digest && rates.text_sha256 == Sha256::digest(text)[..] {
            lock(&self.texts).insert(rates.text_sha256, text.into());
        }
        Ok(())
    }

    /// P10, P16: a new deal of this seller becomes known with the events
    /// kept for it, at once for every request (P3).
    fn deployed(&self, event: &Event) -> Result<(), SellerError> {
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
        if directory.deals.contains_key(&address) {
            return Ok(());
        }
        // P10: a `buyer_pubkey` that is no Ed25519 point verifies no
        // signature, so the deal's requests get `401`.
        let mut state = DealState {
            last_message: event.block_time,
            ..DealState::default()
        };
        let early = directory.early.remove(&address).unwrap_or_default();
        let applied = early.iter().try_for_each(|saved| state.apply(saved));
        let exists = state.funding_count > 0;
        state.unsent = directory.restored.remove(&address).unwrap_or_default();
        if let Some(claims) = directory.admissions.remove(&address) {
            for (n, cost) in claims {
                if !state.recover_admission(n, cost) {
                    self.records.fetch_sub(1, SeqCst);
                    self.dirty();
                }
            }
        }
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
            rates: terms.rates.map(OnceLock::from).unwrap_or_default(),
            sale: OnceLock::new(),
            commission_bp: terms.commission_bp,
            protected_profile: terms.protected_profile,
            covered: terms.covered,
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
        self.take_deal_fee(&deal);
        if exists {
            self.hand_over(address, &deal);
        }
        self.resumed(resumed);
        applied
    }
    /// P16: the first handover of a deal that exists, also of a closing one, is
    /// asked for at once, or by `tick` as soon as its route is usable; none of
    /// another key (P3).
    fn hand_over(&self, stream: [u8; 64], deal: &Deal) {
        let routed = self.program().routed(deal);
        let mut state = deal.state();
        if deal.miner == self.identities.miner && routed && state.handover_due() {
            state.address_asked = true;
            self.queued().push(Action::Handover {
                stream,
                buyer_box_pubkey: deal.buyer_box,
            });
        }
    }
    /// The known deal of a handover or funding event; the event view keeps
    /// such an event of a deal it has not read yet for its deployment.
    fn deal_or_keep(&self, event: &Event) -> Result<Option<Arc<Deal>>, SellerError> {
        if let Some(deal) = self.deal(&event.source) {
            return Ok(Some(deal));
        }
        if !self.unknown_source(&event.source) {
            return Ok(None);
        }
        let malformed = event.data.is_null()
            || event.name == "tee.stream.funded" && amount(&event.data, "amount").is_err();
        let mut directory = self.directory_mut();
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
    /// The event view changes a deal under its lock, and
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
        let funded = !existed && state.funding_count > 0;
        drop(state);
        if funded {
            self.hand_over(event.source, deal);
        }
        Ok(())
    }

    /// P10 at `now`, the guest time in seconds, and `mono_ms`, the monotonic
    /// clock. The request is parsed and its signature checked with no lock
    /// held; its number and cost are taken under its deal's lock alone (P18).
    #[cfg(test)]
    pub(crate) fn admit(
        &self,
        request: BuyerRequest,
        now: u64,
        mono_ms: u64,
    ) -> Result<Admission, SellerError> {
        self.admit_ms(request, now.saturating_mul(1000), mono_ms)
    }

    pub(crate) fn admit_ms(
        &self,
        mut request: BuyerRequest,
        guest_ms: u64,
        mono_ms: u64,
    ) -> Result<Admission, SellerError> {
        self.admit_call(&mut request, None, guest_ms, mono_ms, None)?
            .ok_or_else(SellerError::not_ready)
    }

    /// `admit_ms` of an `operation` beside chat: its path and content type.
    pub(crate) fn admit_call(
        &self,
        request: &mut BuyerRequest,
        operation: Option<(String, String)>,
        guest_ms: u64,
        mono_ms: u64,
        space: Option<usize>,
    ) -> Result<Option<Admission>, SellerError> {
        let now = guest_ms / 1000;
        if request.body.len() > REQUEST_BODY {
            return Err(SellerError::new(413, "too_large"));
        }
        let address = decode_hex::<64>(&request.deal)?;
        let signature = Signature::from_bytes(&decode_hex::<64>(&request.sig)?);
        if request.n.is_empty()
            || (request.n.len() > 1 && request.n.starts_with('0'))
            || !request.n.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(SellerError::malformed());
        }
        let n: u64 = request.n.parse().map_err(|_| SellerError::malformed())?;
        let body = match &operation {
            Some((_, content_type)) if !form::is_json(content_type) => {
                json!({"model":form::model(content_type, &request.body)})
            }
            _ => request_head(&request.body, &self.bodies, self.body_budget())?,
        };
        let object = body.as_object().ok_or_else(SellerError::malformed)?;
        // K1: the deal has the market name; the miner sends the provider's own name.
        let model = object
            .get("model")
            .and_then(Value::as_str)
            .map(crate::market_model)
            .ok_or_else(SellerError::malformed)?
            .to_owned();
        let stream = match object.get("stream") {
            None => false,
            Some(v) => v.as_bool().ok_or_else(SellerError::malformed)?,
        };
        if self.signer_paused.load(SeqCst) || !self.ready(now) || self.state_refused.load(SeqCst) {
            return Err(SellerError::not_ready());
        }
        // P3: a deal made with other keys is not served.
        let deal = self
            .deal(&address)
            .filter(|deal| deal.miner == self.identities.miner)
            .ok_or_else(|| SellerError::new(401, "unknown_deal"))?;
        // P10: the deal must be in this model's book; P14: a closing deal is
        // `closed`, also of a removed pair; M P8: a pair that the accepted
        // `config` no longer sells takes no new request.
        if deal.model != model {
            return Err(SellerError::new(401, "unknown_deal"));
        }
        if deal.state().closed_for(n) {
            return Err(SellerError::new(410, "closed"));
        }
        if !self.sells(&model, &deal.provider) {
            return Err(SellerError::new(401, "unknown_deal"));
        }
        // P3: no private request goes to an unqualified route.
        let pair = (model, deal.provider.clone());
        if self.known().unqualified.contains(&pair) {
            return Err(SellerError::not_ready());
        }
        let (model, _) = pair;
        // P10, S5: beyond this lag a message that keeps the deal alive can come too late.
        let lag_ms = view_lag(
            self.view_fresh.load(SeqCst),
            self.view_block.load(SeqCst),
            guest_ms,
            mono_ms,
        );
        if lag_ms > (SELLER_SILENCE_S - EXTERNAL_EXPIRE_S) * 1000 {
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
        let (sale, offer_text) = self.sale(&deal).ok_or_else(SellerError::not_ready)?;
        let rates = &sale.rates;
        if let Some((path, _)) = &operation {
            if !sale.sells(Some(path)) && !form::TOKENS.op.contains(path) {
                return Err(SellerError::malformed());
            }
        }
        // T §4: a granted endpoint has no request overrides; the body is sent as is.
        // Only chat states the most tokens of its answer in a way that all providers share.
        let max = match &operation {
            None => max_tokens(&body, rates.context_length())?,
            Some(_) => None,
        };
        // G8, S3: the reserve, commission, mandatory report and any seller payout.
        // What is not priced by tokens the request says itself.
        let tokens = match sale.is_tokens() {
            true => rates.highest(rates.context_length(), max),
            false => Some(0),
        };
        let content_type = operation
            .as_ref()
            .map_or("application/json", |(_, content_type)| content_type);
        let reserve = tokens
            .zip(sale.ordered_in(content_type, &request.body))
            .and_then(|(tokens, ordered)| tokens.checked_add(ordered))
            .ok_or_else(SellerError::malformed)?;
        let payout = if reserve > 0 { self.fees.payout } else { 0 };
        let cost = reserve
            .checked_add(commission(reserve, deal.commission_bp))
            .and_then(|cost| cost.checked_add(payout))
            .and_then(|cost| cost.checked_add(self.fees.report(rates, 1, deal.covered)))
            .ok_or_else(|| SellerError::new(402, "not_covered"))?;
        {
            // P10: the number and the money are taken together.
            let mut state = deal.state();
            if state.closed_for(n) {
                return Err(SellerError::new(410, "closed"));
            }
            if self.free_money(rates, deal.covered, &state) < cost {
                return Err(SellerError::new(402, "not_covered"));
            }
            // P8, P10: a request while another of this deal runs is an
            // additional parallel request: only from an unpromised slot. None
            // runs beside the probe in the slot of this deal.
            let extra = state.runs();
            if state.probed || extra && !self.claim_extra(&deal.provider) {
                return Err(SellerError::new(429, "busy"));
            }
            let pending = Pending {
                cost,
                submitted: false,
                extra,
                delivered: false,
                reservation_only: false,
            };
            // M P10: one maximal terminal record is reserved before n is
            // consumed; without room, the receipt-free `503 not_ready`.
            let size = self.record_size();
            if self
                .records
                .fetch_update(SeqCst, SeqCst, |held| {
                    (held < space.unwrap_or_else(|| self.room.load(SeqCst)) / size)
                        .then_some(held + 1)
                })
                .is_err()
            {
                self.stopped(&deal.provider, &pending);
                // Only a validated request may trigger a measurement.
                return Ok(None);
            }
            // The reservation is visible before the stop flag is checked.
            // A concurrent drain sees either this record or a refused admission.
            if self.stop_planned.load(SeqCst) {
                self.records.fetch_sub(1, SeqCst);
                self.stopped(&deal.provider, &pending);
                return Err(SellerError::not_ready());
            }
            state.use_number(n);
            state.pending.insert(n, pending);
        }
        if self.seal_admissions.load(SeqCst) {
            self.dirty();
        }
        // P8: the slot is counted before the miner can wait for provider
        // headers, until a status read that began after the miner answered
        // the request's head.
        if let Some(count) = self.known().admissions.get(&deal.provider) {
            count.fetch_add(1, SeqCst);
        }
        Ok(Some(Admission {
            sale: sale.clone(),
            offer_text,
            deal: address,
            n,
            profile: deal.provider.clone(),
            model,
            context: request_context(address, n),
            stream,
            body: std::mem::take(&mut request.body),
            cost,
            operation,
        }))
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
            if self.seal_admissions.load(SeqCst) {
                self.dirty();
            }
            self.release(&state, admission.n);
        }
        drop(state);
        self.forget_ended(&admission.deal);
    }
    /// P10: an ended deal goes with its last running request.
    fn forget_ended(&self, address: &[u8; 64]) {
        let Some(deal) = self.deal(address) else {
            return;
        };
        let left = {
            let state = deal.state();
            if !state.ended || state.runs() {
                return;
            }
            state.pending.len()
        };
        if self.directory_mut().deals.remove(address).is_some() {
            self.records.fetch_sub(left, SeqCst);
        }
    }
    /// T §10.6, P8: one funded slot authorizes one simultaneous request; the
    /// answer of this one is fully delivered, so its slot is free for the next
    /// request of the deal before its receipt is read. The same holds for one
    /// that the miner ended and whose outcome stays unknown (M P10, P18).
    pub(crate) fn delivered(&self, admission: &Admission) {
        self.end_request(admission, false);
    }

    /// P10, P18: an unreadable receipt leaves no executable work to drain.
    pub(crate) fn unknown_result(&self, admission: &Admission) {
        self.end_request(admission, true);
    }
    fn end_request(&self, admission: &Admission, unknown: bool) {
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
            pending.reservation_only |= unknown;
        }
        drop(state);
        self.forget_ended(&admission.deal);
    }
    pub(crate) fn finish(
        &self,
        admission: &Admission,
        certificate: Option<Value>,
        certified: bool,
        receipt: Option<Value>,
    ) -> Result<Vec<WalletCall>, SellerError> {
        let completed_ms = self.program().guest_ms;
        self.finish_at(admission, certificate, certified, receipt, completed_ms)
    }
    pub(crate) fn finish_at(
        &self,
        admission: &Admission,
        certificate: Option<Value>,
        certified: bool,
        receipt: Option<Value>,
        completed_ms: u64,
    ) -> Result<Vec<WalletCall>, SellerError> {
        let checked = certificate
            .as_ref()
            .map(|cert| self.checked_original(admission, cert));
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
        if pending.submitted {
            return Ok(Vec::new());
        }
        if pending.cost != admission.cost || deal.model != admission.model || !context {
            return Err(SellerError::malformed());
        }
        // P8: the request no longer runs; its unpromised slot is free.
        self.stopped(&deal.provider, pending);
        pending.extra = false;
        if state.ended {
            // P10: a later bill is discarded.
            pending.delivered = true;
            drop(guard);
            self.forget_ended(&admission.deal);
            return Ok(Vec::new());
        }
        let (Some(cert), Some(checked)) = (certificate, checked) else {
            state.pending.remove(&admission.n);
            self.release(state, admission.n);
            return Ok(Vec::new());
        };
        let fields = checked?;
        let row = tee_market_api::InvoiceRow::from_tmu5(admission.n, &fields);
        let method = match row.status {
            1 | 6 if certified => "invoice",
            3..=5 => "refusal",
            // P10: its outcome stays unknown, so no bill comes any more.
            _ => {
                (pending.delivered, pending.reservation_only) = (true, true);
                return Ok(Vec::new());
            }
        };
        // P3, T §15: kept at once; the clock, the registration (P6) and the
        // deal's end decide only when it is sent (`call_allowed`).
        // G8: one authenticated completion replaces the admission reserve.
        // Keep the report and positive payment independent until grouped.
        let rates = deal.rates.get().ok_or_else(SellerError::not_ready)?;
        let amount = row.due(rates).ok_or_else(SellerError::malformed)?;
        let cost = amount
            .checked_add(commission(amount, deal.commission_bp))
            .and_then(|due| due.checked_add(if amount == 0 { 0 } else { self.fees.payout }))
            .ok_or_else(SellerError::malformed)?;
        pending.cost = cost
            .checked_add(self.fees.report(rates, 1, deal.covered))
            .ok_or_else(SellerError::malformed)?;
        pending.submitted = true;
        let served = method == "invoice";
        let call = WalletCall {
            to: admission.deal,
            method: method.into(),
            body: json!({"n":admission.n,"cert":certificate_record(&cert)}),
            value: 0,
        };
        state.completion_sequence = state
            .completion_sequence
            .checked_add(1)
            .ok_or_else(SellerError::malformed)?;
        state.unsent.insert(
            admission.n,
            Unsent {
                settled: false,
                signed: None,
                sequence: state.completion_sequence,
                completed_ms,
                due: state.closing,
                call: call.clone(),
                // Keep the original sealed cost representation. Resume adds the report route.
                cost,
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
    /// The status of the miner's TMU5 certificate of this admission.
    pub(crate) fn certificate_status(
        &self,
        admission: &Admission,
        cert: &Value,
    ) -> Result<u8, SellerError> {
        Ok(self.checked_original(admission, cert)?.status)
    }

    fn checked_original(&self, admission: &Admission, cert: &Value) -> Result<Tmu5, SellerError> {
        let original = self.issued_original(&admission.context, cert)?;
        if original.model_hash != <[u8; 32]>::from(Sha256::digest(&admission.model)) {
            return Err(SellerError::malformed());
        }
        Ok(original)
    }
    fn issued_original(&self, context: &[u8; 32], cert: &Value) -> Result<Tmu5, SellerError> {
        let preimage =
            hex::decode(string(cert, "preimage")?).map_err(|_| SellerError::malformed())?;
        let sig = Signature::from_bytes(&decode_hex::<64>(string(cert, "sig")?)?);
        let fields = Tmu5::parse(&preimage)
            .filter(|cert| cert.miner_pubkey == self.identities.miner && &cert.context == context)
            .ok_or_else(SellerError::malformed)?;
        VerifyingKey::from_bytes(&self.identities.miner)
            .map_err(|_| SellerError::malformed())?
            .verify_strict(&Sha256::digest(preimage), &sig)
            .map_err(|_| SellerError::malformed())?;
        Ok(fields)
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
        let needed = self.handover_needed(&program, &stream);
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
        Some(self.snapshot())
    }

    /// P3: only the originals present before the buyer listener opens.
    pub(crate) fn receipt_keys(&self) -> Vec<([u8; 64], u64)> {
        let directory = self.directory();
        let mut keys = Vec::new();
        for (stream, claims) in &directory.admissions {
            keys.extend(claims.keys().map(|n| (*stream, *n)));
        }
        for (stream, rows) in &directory.restored {
            keys.extend(rows.keys().map(|n| (*stream, *n)));
        }
        for (stream, deal) in &directory.deals {
            let state = deal.state();
            keys.extend(
                state
                    .pending
                    .keys()
                    .chain(state.unsent.keys())
                    .map(|n| (*stream, *n)),
            );
        }
        keys.sort_unstable();
        keys.dedup();
        keys
    }

    /// The signed row, including its original W1 nonce, survives a second crash.
    /// Only the envelope is volatile. A settled row stays ready for deletion.
    pub(crate) fn reattach_receipt(
        &self,
        stream: &[u8; 64],
        n: u64,
        receipt: &Option<Value>,
    ) -> bool {
        let Some(deal) = self.deal(stream) else {
            return false;
        };
        let mut state = deal.state();
        let Some(row) = state.unsent.get_mut(&n) else {
            return false;
        };
        if !row.settled {
            row.receipt = receipt.clone();
        }
        true
    }

    /// P11: rebuild only the fields used for receipt verification and P12.
    pub(crate) fn receipt_admission(&self, stream: [u8; 64], n: u64) -> Option<Admission> {
        let deal = self.deal(&stream)?;
        let (sale, offer_text) = self.sale(&deal)?;
        let cost = {
            let state = deal.state();
            state
                .pending
                .get(&n)
                .map(|p| p.cost)
                .or_else(|| state.unsent.get(&n).map(|row| row.cost))?
        };
        Some(Admission {
            deal: stream,
            n,
            profile: deal.provider.clone(),
            model: deal.model.clone(),
            context: request_context(stream, n),
            stream: false,
            sale,
            offer_text,
            body: Vec::new(),
            cost,
            operation: None,
        })
    }

    /// The caller serializes stores, including reservations, on the miner socket.
    pub(crate) fn snapshot(&self) -> Value {
        let mut unsent = BTreeMap::new();
        let mut admissions = Vec::new();
        let mut pin = |stream: &[u8; 64], n: u64, cost: u128| {
            admissions.push(json!({"stream":hex::encode(stream),"n":n,"cost":cost.to_string()}));
        };
        let deals: Vec<_> = {
            let directory = self.directory();
            for (stream, claims) in &directory.admissions {
                for (n, cost) in claims {
                    pin(stream, *n, *cost);
                }
            }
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
            let state = deal.state();
            for (n, pending) in &state.pending {
                if !pending.submitted {
                    pin(&stream, *n, pending.cost);
                }
            }
            for (n, item) in &state.unsent {
                unsent.insert((stream, *n), unsent_value(&stream, *n, item));
            }
        }
        let unsent: Vec<Value> = unsent.into_values().collect();
        let mut state = json!({"unsent":unsent});
        if let Some(rows) = self.assignments.snapshot() {
            state["assignments"] = rows;
        }
        if let Some(rows) = self.assignments.keys_snapshot() {
            state["order_keys"] = rows;
        }
        if !admissions.is_empty() {
            state["admissions"] = Value::Array(admissions);
        }
        state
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
    /// P10: request `n` was admitted and its certificate is still to come.
    pub(crate) fn request_pending(&self, stream: &[u8; 64], n: u64) -> bool {
        self.deal(stream)
            .is_some_and(|deal| deal.state().pending.contains_key(&n))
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
        if call.body.get("list").is_some() {
            let numbers = call.numbers();
            return !numbers.is_empty()
                && self.deal(&call.to).is_some_and(|deal| {
                    let state = deal.state();
                    numbers
                        .iter()
                        .all(|n| state.unsent.get(n).is_some_and(|item| item.nonce.is_none()))
                });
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
                    state.handover_sent = state.handover;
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
    /// P15: the miner signed the empty bill of this deal.
    pub(crate) fn bill_signed(&self, stream: &[u8; 64]) {
        if let Some(deal) = self.deal(stream) {
            deal.state().bill_asked = false;
        }
    }
    pub(crate) fn unsent_failed(&self) {
        self.dirty();
    }

    /// P12: a trigger is kept durably before any socket wait. Signers
    /// take copies, so completion and financial exposure never wait on I/O.
    pub(crate) fn drain_delay(&self, now_ms: u64) -> Option<u64> {
        let period = u64::from(self.program().market.as_ref()?.invoice_s) * 1000;
        self.streams()
            .into_iter()
            .filter_map(|stream| {
                let deal = self.deal(&stream)?;
                let state = deal.state();
                state
                    .unsent
                    .values()
                    .filter(|row| row.nonce.is_none() && !row.due)
                    .map(|row| {
                        row.completed_ms
                            .saturating_add(period)
                            .saturating_sub(now_ms)
                    })
                    .min()
            })
            .min()
    }

    pub(crate) fn issue_key(&self, stream: &[u8; 64]) -> Option<([u8; 32], [u8; 32])> {
        let deal = self.deal(stream)?;
        Some((Sha256::digest(deal.model.as_bytes()).into(), deal.miner))
    }

    /// P12: a planned exit never guesses the outcome of an unresolved send.
    pub(crate) fn plan_stop(&self) {
        self.stop_planned.store(true, SeqCst);
    }
    pub(crate) fn drained(&self) -> bool {
        if !self.stop_planned.load(SeqCst) {
            return false;
        }
        // P15: sealed admissions without a certificate reserve exposure only.
        // Keep them in the P10 record bound until closure or settlement.
        let directory = self.directory();
        let recovered = directory
            .admissions
            .values()
            .map(BTreeMap::len)
            .sum::<usize>()
            + directory
                .deals
                .values()
                .map(|d| {
                    d.state()
                        .pending
                        .values()
                        .filter(|p| p.reservation_only)
                        .count()
                })
                .sum::<usize>();
        self.records.load(SeqCst) == recovered
    }

    pub(crate) fn due_invoices(&self, now_ms: u64, drain: bool) -> Vec<Vec<WalletCall>> {
        let drain = drain || self.stop_planned.load(SeqCst);
        let (period, renew) = {
            let program = self.program();
            let Some(market) = &program.market else {
                return Vec::new();
            };
            let period = market.invoice_s;
            let renew = program.registration.as_ref().is_some_and(|r| {
                r.expires_at.saturating_mul(1000) <= now_ms.saturating_add(u64::from(period) * 1000)
            });
            (period, renew)
        };
        let mut lists = Vec::new();
        for stream in self.streams() {
            let Some(deal) = self.deal(&stream) else {
                continue;
            };
            let mut state = deal.state();
            let mut rows: Vec<_> = state
                .unsent
                .iter()
                .filter(|(_, r)| r.nonce.is_none())
                .collect();
            if rows.is_empty() {
                continue;
            }
            rows.sort_by_key(|(_, r)| r.sequence);
            let flush = drain
                || renew
                || state.closing
                || state.draining
                || rows.iter().any(|(_, r)| r.due);
            let mut usable = state
                .balance
                .unwrap_or(u128::MAX)
                .saturating_sub(economics::invoice_keep());
            for (n, p) in &state.pending {
                if state.unsent.get(n).is_none_or(|r| r.nonce.is_some()) {
                    usable = usable.saturating_sub(p.cost);
                }
            }
            let mut waiting = Vec::with_capacity(rows.len());
            // P12: the network's limit of a message, less what stands around the rows.
            let list = deal.rates.get().map_or(0, |rates| rates.bytes_len());
            let room = rows_room(list);
            let mut sizes = BTreeMap::new();
            for (&n, row) in rows {
                let paid = row.call.method == "invoice";
                let route = if paid && row.cost > 0 {
                    self.fees.payout
                } else {
                    0
                };
                let due = row.cost.saturating_sub(route);
                let cert = calls::certificate(&row.call.body).map_or(0, |cert| cert.0.len());
                sizes.insert(n, 8 + cert - CERT_AROUND);
                waiting.push((n, if paid { 1 } else { 3 }, due, row.completed_ms));
            }
            if state.balance.is_none() {
                usable = u128::MAX;
            }
            for group in due_groups(&waiting, now_ms, period, usable, flush, |n| sizes[&n], room) {
                let mut calls = Vec::with_capacity(group.len());
                for n in group {
                    if let Some(item) = state.unsent.get_mut(&n) {
                        if !item.due {
                            item.due = true;
                            if !self.state_refused.load(SeqCst) {
                                self.dirty();
                            }
                        }
                        calls.push(item.call.clone());
                    }
                }
                lists.push(calls);
            }
        }
        lists
    }

    /// P3: certificates kept unsent before a restart are sent again once
    /// their deal is rebuilt from the chain (P10).
    fn restore_state(&self, state: &Value) -> Result<(), SellerError> {
        let mut streams = BTreeSet::new();
        let mut seen = BTreeSet::new();
        // T 10.12: validate the entire snapshot before exposing even one row.
        let mut admissions = Vec::new();
        let restored =
            crate::sandbox_run::Assignments::restore(state).ok_or_else(SellerError::malformed)?;
        let mut terminal = Vec::new();
        let mut order = BTreeSet::new();
        let mut groups = BTreeMap::new();
        if let Some(items) = state.get("admissions") {
            for item in items.as_array().ok_or_else(SellerError::malformed)? {
                let stream = decode_hex::<64>(string(item, "stream")?)?;
                let n = number(item, "n")?;
                let cost = amount(item, "cost")?;
                if n == 0 || !seen.insert((stream, n)) {
                    return Err(SellerError::malformed());
                }
                admissions.push((stream, n, cost));
            }
        }
        for item in state["unsent"]
            .as_array()
            .ok_or_else(SellerError::malformed)?
        {
            let stream = decode_hex::<64>(string(item, "stream")?)?;
            let n = number(item, "n")?;
            let method = string(item, "method")?;
            if n == 0
                || !seen.insert((stream, n))
                || !matches!(method, "invoice" | "refusal")
                || !item["cert"].is_object()
            {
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
                settled: item["settled"]
                    .as_bool()
                    .ok_or_else(SellerError::malformed)?,
                signed: item["signed"].as_str().map(decode_hex::<64>).transpose()?,
                sequence: number(item, "sequence")?,
                completed_ms: number(item, "completed_ms")?,
                due: item["due"].as_bool().ok_or_else(SellerError::malformed)?,
                call,
                cost,
                receipt: None,
                nonce,
            };
            let original = self.issued_original(&request_context(stream, n), &item["cert"])?;
            let method_matches = match original.status {
                1 | 6 => method == "invoice",
                3..=5 => method == "refusal",
                _ => false,
            };
            if !method_matches
                || !original.valid_usage()
                || kept.sequence == 0
                || !order.insert((stream, kept.sequence))
                || kept.signed.is_some() != nonce.is_some()
                || kept.settled && nonce.is_none()
                || self.deal(&stream).is_some_and(|d| {
                    original.model_hash != <[u8; 32]>::from(Sha256::digest(d.model.as_bytes()))
                })
            {
                return Err(SellerError::malformed());
            }
            if let Some(nonce) = nonce {
                let identity = (stream, original.model_hash, method, kept.signed);
                let (bound, count) = groups.entry(nonce).or_insert((identity, 0));
                *count += 1;
                if identity != *bound || *count > tee_market_api::InvoiceList::MAX_ROWS {
                    return Err(SellerError::malformed());
                }
            }
            terminal.push((stream, n, kept));
        }
        self.assignments.replace(restored);
        for (stream, n, cost) in admissions {
            let mut directory = self.directory_mut();
            if let Some(deal) = directory.deals.get(&stream) {
                if !deal.state().recover_admission(n, cost) {
                    continue;
                }
            } else {
                directory
                    .admissions
                    .entry(stream)
                    .or_default()
                    .insert(n, cost);
            }
            self.records.fetch_add(1, SeqCst);
        }
        for (stream, n, kept) in terminal {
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

    fn attested(&self, report: Value) -> Result<(), SellerError> {
        let mut program = self.program();
        self.attest(&mut program, report)
    }
    /// P13: before the guest clock is first set, keep the report for another try.
    pub(crate) fn attested_for(&self, nonce: &[u8; 32], report: Value) -> Result<(), SellerError> {
        let mut program = self.program();
        if program.clock_started && !program.pending_attestation(nonce) {
            return Ok(());
        }
        self.attest(&mut program, report)
    }
    fn attest(&self, program: &mut Program, report: Value) -> Result<(), SellerError> {
        if !program.clock_started
            || !program
                .challenge_nonce
                .as_ref()
                .is_some_and(|nonce| program.pending_attestation(nonce))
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
            || state
                .standing_slots(program.view_block_ms)
                .is_some_and(|slots| slots > cap)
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
        for name in ["rates", "text", "provider"] {
            offer.insert(name.into(), body[name].clone());
        }
        // P8: `offer_rent` and the money that brings the handover funds to one
        // fee for each free slot (G8, B2); the signed allocation must still be
        // exactly that increment.
        let (Some(value), Some(rent)) = (
            self.offer_value(&program, state, &offer["rates"], free),
            self.offer_rent(&program),
        ) else {
            return Ok(());
        };
        if self
            .allocation(&program, &offer["rates"], value)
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
            use tee_market_api::{codec::body_bytes, Decode, Encode, SellArgs, SendArgs};
            let bad = SellerError::not_ready;
            let wire = call.send_body(0)?;
            let send =
                SendArgs::from_bytes(body_bytes(&wire).map_err(|_| bad())?).map_err(|_| bad())?;
            // W4: the wallet writes its key and registration over the head of the payload.
            let registration = program.registration.as_ref().and_then(|r| r.native());
            let stamp = [
                self.identities.wallet.to_vec(),
                registration.ok_or_else(bad)?.to_bytes(),
            ]
            .concat();
            let mut payload = body_bytes(&send.body).map_err(|_| bad())?.to_vec();
            payload
                .get_mut(..stamp.len())
                .ok_or_else(bad)?
                .copy_from_slice(&stamp);
            let native = SellArgs::from_bytes(&payload).map_err(|_| bad())?;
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
        let configured = self
            .pair_config(&program, model, provider)
            .expect("eligible pair")
            .deals;
        state.active = Some(Offer {
            miner: self.identities.miner,
            body,
            signed_at,
            cap: configured,
            anew: std::mem::take(&mut state.anew),
            proven,
            refused: false,
            deals: u64::from(configured).saturating_sub(cap),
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
        let verified = evidence::appraise_offer(&opened, &profile, time)?;
        let register = program.registration.as_ref().ok_or_else(bad)?;
        let valid_until = register.expires_at.min(verified.valid_until);
        let expires_at = number(body, "expires_at")?;
        let signed_at = number(reply, "signed_at")?;
        if expires_at > valid_until || expires_at <= time.chain_time || signed_at > time.chain_time
        {
            return Err(bad());
        }
        let args = tee_market_api::SellArgs {
            wallet_pubkey: self.identities.wallet,
            registration: register.native().ok_or_else(bad)?,
            offer: tee_market_api::Offer {
                provider: provider.as_bytes().to_vec(),
                rates: calls::rates(string(body, "rates")?).map_err(|_| bad())?,
                text: hex::decode(string(body, "text")?).map_err(|_| bad())?,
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
        let replaced = program.replaced(&self.identities.miner);
        if started
            && !self.signer_paused.load(SeqCst)
            && !replaced
            && program.config.is_some()
            && !program.status["owner_binding"].is_null()
        {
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
        let deal_counts = self.open_deals();
        let no_deal = self.no_deal();
        let registered = program.registered(now);
        let current = program.current_miner(&self.identities.miner);
        // B §2: the last second of the chain that a claim of idle time can name.
        let through = (program.view_block_ms.unwrap_or(0) / 1000).min(now);
        let hour_over = no_deal.then(|| self.hour_over(through)).flatten();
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
        // M P8: the limit of the machine bounds the sum of all pairs, and each
        // provider limit also its own sum. After the miner lowered a limit,
        // standing slots above it are withdrawn and their originals reconciled
        // before they are offered again. A probe claim takes only unpromised
        // slots or the one of its deal, so only the pairs' own reservations
        // count here.
        let mut sums: BTreeMap<String, u64> = BTreeMap::new();
        for ((_, provider), pair) in &reservations.pairs {
            let sum = sums.entry(endpoint_host(provider).to_owned()).or_default();
            *sum = sum.saturating_add(pair.reserved());
        }
        let mut excess: BTreeMap<String, u64> = sums
            .into_iter()
            .filter_map(|(host, sum)| {
                let max = program.quota(&host)?;
                Some((host, sum.saturating_sub(max)))
            })
            .collect();
        let mut local_excess = program.status["slots"]["max"]
            .as_u64()
            .map_or(0, |max| reservations.total.saturating_sub(max));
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
                let mut provider_excess = excess.get_mut(endpoint_host(provider));
                let over_limit = standing > 0
                    && (local_excess > 0 || provider_excess.as_ref().is_some_and(|e| **e > 0));
                if over_limit {
                    local_excess = local_excess.saturating_sub(standing);
                    if let Some(excess) = &mut provider_excess {
                        **excess = excess.saturating_sub(standing);
                    }
                }
                let eligible = desired.is_some()
                    && protected_current
                    && !lapsed
                    && !outlived
                    && !over_limit
                    && standing.saturating_add(unresolved) <= cap
                    && !desired
                        .as_ref()
                        .and_then(|desired| {
                            self.handover_fee(&program, &rates_of(&desired["rates"])?)
                        })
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
                    let reason = if replaced {
                        Block::Replaced
                    } else if program.market.is_none() {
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
                        && config.is_some_and(|pair| {
                            offered_length(
                                pair,
                                &program.status["profiles"][provider]["context_lengths"][model],
                            )
                            .is_none()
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
                    } else if lifetime.is_none() {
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
                    // A withdrawal names the wallet and provider, so even a startup
                    // withdrawal can remove the next machine's offer.
                    if started
                        && current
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
                // P8: the slots that deals gave back go into the offer at once and together.
                if let Some(active) = &mut state.active {
                    active.deals = active.deals.max(open);
                }
                // T §10.10: a protected version ends no later than its evidence.
                let evidence_end = state
                    .evidence_end
                    .filter(|end| *end > now && body.get("tee_profile_sha256").is_some())
                    .unwrap_or(u64::MAX);
                // M B1, P8: a version that would end before the horizon waits;
                // the stored one stays until then, or until the pair loses its
                // eligibility.
                let expires = program
                    .registration
                    .as_ref()
                    .map(|r| now.saturating_add(lifetime).min(r.expires_at))
                    .map(|expires| expires.min(evidence_end))
                    .filter(|expires| *expires >= state.horizon);
                // P8: once a later registration lets the next version end later, a version is
                // due at half of its own life, which the registration before may have cut short.
                let outgrown = |a: &Offer| {
                    let ends = a.body["expires_at"].as_u64().unwrap_or(u64::MAX);
                    let half = now.saturating_sub(a.signed_at).saturating_mul(2)
                        >= ends.saturating_sub(a.signed_at);
                    half && expires.is_some_and(|expires| expires > ends)
                        && program
                            .registration
                            .as_ref()
                            .is_some_and(|r| r.issued_at > a.signed_at)
                };
                let needs = expires.is_some()
                    && state.active.as_ref().is_none_or(|a| {
                        !same_terms(&a.body, &body)
                            || a.cap != configured_cap
                            || open < a.deals && free > standing
                            || now.saturating_sub(a.signed_at).saturating_mul(2) >= lifetime
                            || hour_over.as_ref().is_some_and(|(m, p, signed_at)| {
                                (m, p, *signed_at) == (model, provider, a.signed_at)
                            })
                            || outgrown(a)
                    });
                // A signature that comes after the offer's end is of no use.
                state.pending.take_if(|pending| {
                    !same_terms(pending, &body) || pending["expires_at"].as_u64() <= Some(now)
                });
                // B §2: a version that earns gets its evidence at the same half lifetime, so that
                // its renewal does not wait for a probe when its hour ends.
                let earns = no_deal && state.earns == Some(true);
                if (needs || earns) && program.version_unproven(state, provider, model, now) {
                    // Preserve existing obligations; only defer a new signed
                    // version until this pair has fresh demonstrated availability.
                    state.pending = None;
                    renewal_rechecks.insert((model.clone(), provider.clone()));
                    continue;
                }
                // P8, B2: from its end on, the version after an offer sells all
                // slots, once the event view has every order before that end.
                let ending = state
                    .stored
                    .and_then(|stored| stored.terms)
                    .is_some_and(|terms| terms.expires_at <= now)
                    && !state.ended(program.view_block_ms);
                if needs
                    && !ending
                    && !sell_busy
                    && state.pending.is_none()
                    && next.is_none()
                    && now >= state.retry_at
                {
                    // P8, G10: the exact allocation and its deadline that the
                    // miner signs, with the completed idle interval of the
                    // stored version it renews (B §2).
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
                    let value = self.offer_value(&program, state, &body["rates"], free);
                    let allocation =
                        value.and_then(|value| self.allocation(&program, &body["rates"], value));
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
            let mut body = if !replaced && program.view_serves_new_deals(mono_ms) {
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
                now,
                mono_ms,
                &mut actions,
            );
        }
        // P15: the closes are judged by the newest block's time.
        let chain = program.newest_block_ms.map(|ms| ms / 1000);
        if let (true, Some(chain)) = (started, chain) {
            let ending = program.ending;
            let deals: Vec<_> = self
                .directory()
                .deals
                .iter()
                .map(|(address, deal)| {
                    let state = deal.state();
                    let due = state.handover_due() && program.routed(deal);
                    let removed = !state.closing && program.removed(deal);
                    (*address, deal.clone(), due, removed)
                })
                .collect();
            drop(program);
            for (address, deal, due, removed) in deals {
                let mut guard = deal.state();
                let state = &mut *guard;
                // A failed deploy gets no call (B5; P3, P15, P17), nor does an ended deal.
                if !state.exists() || state.ended {
                    continue;
                }
                let own = deal.miner == self.identities.miner;
                if !own && !current {
                    continue;
                }
                state.end_after_drain |= ending || !own || removed;
                let ending = state.end_after_drain;
                // P2, P16: the first handover of a deal whose route was not
                // usable before, or the current address of a deal handed over
                // earlier; none of a deal of the old keys (P3).
                let handoff = due && state.handover_due() && own;
                let works = state.works();
                let silent = !works && state.silent(chain);
                state.draining = !state.closing && (ending || silent);
                // S5, P15: a running answer never sees a silent seller. S3: a bill needs the valid
                // registration of this miner's key.
                let bills = own && state.handover && registered;
                if bills && !state.bill_asked && works && state.bill_due(chain) {
                    state.bill_asked = true;
                    state.billed_at = chain;
                    actions.push(Action::Bill {
                        stream: address,
                        last: false,
                    });
                }
                let unsettled = state.pending.values().any(|p| !p.reservation_only);
                // S5, P15: any deal without an answer ends by a close after the silence, except while
                // a result of it can still be billed.
                let closes = silent && !(bills && unsettled);
                if state.draining && unsettled && !closes {
                    continue;
                }
                if handoff {
                    state.address_asked = true;
                    actions.push(Action::Handover {
                        stream: address,
                        buyer_box_pubkey: deal.buyer_box,
                    });
                }
                // P15: everything is settled, so the last bill returns the rest at once.
                let again = |at| chain >= at + EXTERNAL_EXPIRE_S;
                if closes && !state.close_sent {
                    state.close_sent = true;
                    actions.push(Action::Wallet(WalletCall {
                        to: address,
                        method: "close".into(),
                        body: json!({}),
                        value: 0,
                    }));
                } else if (state.closing || ending)
                    && bills
                    && !silent
                    && !state.bill_asked
                    && !unsettled
                    && state.last_billed_at.is_none_or(again)
                {
                    state.bill_asked = true;
                    state.last_billed_at = Some(chain);
                    actions.push(Action::Bill {
                        stream: address,
                        last: true,
                    });
                }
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
            if state.holds_slot() {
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
                    state.holds_slot()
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
        let pool: u64 = providers
            .iter()
            .filter(|other| endpoint_host(other) == endpoint_host(provider))
            .map(|other| since(other))
            .sum();
        let profile = program.status["profiles"][provider]["slots"]["free"]
            .as_u64()
            .unwrap_or(0)
            .saturating_sub(pool);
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
        // T section 10.9: a probe group of an earlier start may still hold slots.
        let mut all = Reservations {
            unknown: !program.probes_reconciled,
            ..Reservations::default()
        };
        for (model, states) in &self.all_offers() {
            for (provider, state) in lock(states).iter() {
                let fee = match &state.stored_rates {
                    Some(rates) => self.handover_fee(program, rates),
                    None => self.handover_fee(program, &NO_RATES),
                };
                let standing = state.standing_slots(program.view_block_ms);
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
                            let context = known_length(config).map(u64::from).or_else(|| {
                                program.status["profiles"][provider]["context_lengths"][model]
                                    .as_u64()
                            });
                            pair.terms_mismatch = context
                                .and_then(|n| {
                                    offered(
                                        program,
                                        config,
                                        u32::try_from(n).ok()?,
                                        model,
                                        provider,
                                    )
                                })
                                .is_none_or(|sale| state.stored_rates != Some(sale.rates));
                        }
                    }
                }
                pair.unresolved = signing.saturating_add(unstored);
            }
        }
        // P8: the endpoints whose probe runs in the slot of a deal counted here.
        let mut lent = BTreeSet::new();
        for deal in self.directory().deals.values() {
            let state = deal.state();
            let active = state
                .pending
                .values()
                .filter(|p| !p.submitted && !p.delivered)
                .count() as u64;
            if state.holds_slot() || active > 0 {
                let names = self.reservation_pair(deal);
                if state.probed {
                    lent.insert(names.1.clone());
                }
                let pair = all.pairs.entry(names).or_default();
                pair.deals += 1;
                pair.active += active;
            }
        }
        // T section 10.9: a held probe claim takes its slots of C_local, also the
        // one in the slot of a deal that ended meanwhile.
        let claims = program.probe_claims.iter();
        for (provider, claim) in claims.filter(|(provider, _)| !lent.contains(*provider)) {
            all.total = all.total.saturating_add(claim.slots);
            let host = endpoint_host(provider).to_owned();
            let sum = all.providers.entry(host).or_default();
            *sum = sum.saturating_add(claim.provider_slots);
        }
        for ((_, provider), pair) in &all.pairs {
            all.total = all.total.saturating_add(pair.reserved());
            let host = endpoint_host(provider).to_owned();
            let sum = all.providers.entry(host).or_default();
            *sum = sum.saturating_add(pair.reserved());
        }
        all
    }
    /// P8, P10: the pool limits after `reservations`; it returns the pool.
    fn set_pool(&self, program: &Program, reservations: &Reservations) -> Pool {
        let mut pool = lock(&self.pool);
        pool.limit = slots_max(&program.status["slots"]).saturating_sub(reservations.total);
        for provider in &self.providers() {
            let host = endpoint_host(provider);
            let limit = program
                .quota(host)
                .unwrap_or(0)
                .saturating_sub(reservations.providers.get(host).copied().unwrap_or(0));
            pool.providers.entry(host.to_owned()).or_default().0 = limit;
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
        let host = endpoint_host(provider);
        let local = slots_max(&program.status["slots"])
            .saturating_sub(reservations.total)
            .saturating_sub(pool.extra);
        let quota = program
            .quota(host)
            .unwrap_or(0)
            .saturating_sub(reservations.providers.get(host).copied().unwrap_or(0))
            .saturating_sub(pool.providers.get(host).map_or(0, |p| p.1));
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
        match pool.providers.get_mut(endpoint_host(provider)) {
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
        match pool.providers.get_mut(endpoint_host(provider)) {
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
    /// P8: a deal of the pair that holds its slot and runs no request.
    fn idle_deal(&self, model: &str, provider: &str) -> Option<Arc<Deal>> {
        let directory = self.directory();
        let mut deals = directory.deals.values();
        let idle = deals.find(|deal| {
            self.reserves_pair(deal, model, provider) && {
                let state = deal.state();
                !state.closing && !state.failed && !state.runs()
            }
        });
        idle.cloned()
    }
    /// T section 10.9, M P8: select a usable pair from the applied config
    /// and reserve unpromised capacity before authorizing its group.
    fn claim_probes(
        &self,
        program: &mut Program,
        reservations: &mut Reservations,
        renewal_rechecks: &BTreeSet<(String, String)>,
        now: u64,
        mono_ms: u64,
        actions: &mut Vec<Action>,
    ) {
        let mut providers = self.providers();
        // P8: the endpoint whose last claim is the oldest comes first, so one
        // that is left out while its host is busy keeps its turn.
        providers.sort_by_key(|provider| {
            let last = program.claimed_after.get(provider);
            last.map(|(_, read)| *read)
        });
        for provider in &providers {
            // P8: one group at a time in one quota pool.
            let host = endpoint_host(provider);
            let shares = |other: &String| endpoint_host(other) == host;
            if program.capacity_seq.is_none()
                || program.probe_refresh_after.is_some()
                || program.probe_claims.keys().any(shares)
                || reservations.unknown
            {
                continue;
            }
            let status = &program.status["profiles"][provider];
            let pairs = program.listed(provider);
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
            let limit = slots_max(&status["slots"]);
            let pool = lock(&self.pool);
            let free = pool.providers.get(host).is_some_and(|p| p.0 > p.1);
            let full = !free || pool.limit <= pool.extra;
            drop(pool);
            // P8: without a free slot a pair that is not qualified has one probe
            // in the slot of its own deal while that deal runs no request.
            let own = |model: &String| {
                let lends = full && !program.qualified(provider, model);
                lends.then(|| self.idle_deal(model, provider)).flatten()
            };
            let failed = program.failed_trials.get(host).copied();
            let failed = failed.filter(|failed| *failed > limit);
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
                        latest.is_null() || program.retry_due(provider, model, now)
                    };
                    retry && usable(model, *deals) && due
                })
                .map(|(model, _)| (*model, own(model)))
                // Without a free slot a model with no such deal waits, also one
                // whose last probe is older.
                .min_by_key(|(model, deal)| (full && deal.is_none(), probe(model)["at"].as_u64()))
                // Without a free slot of its host only a higher level lets an
                // unqualified model without such a deal have its probe. A due
                // recheck does not hold back the trial after a failed one, which
                // needs all the slots taken.
                .filter(|(model, deal)| {
                    free || deal.is_some() || probe(model)["ok"] == true && failed.is_none()
                });
            // A higher trial of a passed pair is claimed again only once its
            // group changed since the last trial (a renewal recheck or a
            // recovery) or after a config application: a deferral retries
            // at the next existing trigger, not at every status read.
            let unclaimed = |model: &String| {
                after.is_none_or(|(groups, _)| !groups.contains(&probe(model)["request_id"]))
            };
            let higher = || {
                pairs.iter().find_map(|(model, deals)| {
                    (usable(model, *deals) && probe(model)["ok"] == true && unclaimed(model))
                        .then_some((*model, None))
                })
            };
            let mut guard = lock(&self.pool);
            let pool = &mut *guard;
            let extra = pool.providers.get(host).map_or(0, |entry| entry.1);
            // P8: the pool has to hold what all its endpoints sell.
            let pooled = providers.iter().filter(|other| shares(other));
            let demand = pooled
                .clone()
                .flat_map(|other| program.listed(other))
                .map(|(_, deals)| deals)
                .fold(extra, u64::saturating_add);
            // T section 10.9 "reduce/defer": half of the way to a level that failed, once every
            // slot that the host has shown is taken.
            let half = failed.map_or(u64::MAX, |failed| (limit + failed).div_ceil(2));
            let raised = demand.min(half);
            let raises = raised > limit && (failed.is_none() || !free);
            // T 10.9: a passed pair's due higher trial comes before an ordinary probe, so a pair
            // that always fails holds back no other.
            // The first probe and the renewal recheck of a pair stay ahead of the trial.
            let fresh = waiting
                .as_ref()
                .is_some_and(|(model, _)| probe(model)["ok"] != false);
            let trial = (raises && !fresh).then(higher).flatten();
            let ordinary_probe = trial.is_none();
            let Some((model, deal)) = trial.or(waiting) else {
                continue;
            };
            let is_recheck = ordinary_probe && probe(model)["ok"] == true;
            // While another pair of the pool stays qualified, the failure of
            // this one says nothing about the level of the pool.
            let demonstrated = pooled.clone().any(|other| {
                let listed = program.listed(other);
                listed.iter().any(|(id, _)| {
                    (other, *id) != (provider, model) && program.qualified(other, id)
                })
            });
            // Running ordinary work overlaps a higher trial and counts once.
            let running: u64 = reservations
                .pairs
                .iter()
                .filter(|((_, other), _)| shares(other))
                .map(|(_, pair)| pair.active)
                .sum();
            let (total, running) = if !ordinary_probe {
                (raised, running)
            } else if probe(model)["ok"] == false && deal.is_none() && !demonstrated {
                let total = demand.max(1).min(limit.max(1));
                (total, running.min(total - 1))
            } else {
                // T 10.9: one ordinary recovery probe is a group of one.
                (1, 0)
            };
            // P8: the unused part of a limit is not a reservation. A group leaves
            // only what still-qualified pairs request within their prior
            // bounds and have not reserved yet.
            let mut requested: BTreeMap<&str, u64> = BTreeMap::new();
            for (model, pairs) in program.config.iter().flat_map(|config| &config.models) {
                for (provider, pair) in pairs {
                    let other = endpoint_host(provider);
                    if (!ordinary_probe || other != host) && program.qualified(provider, model) {
                        let own = &(model.clone(), provider.clone());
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
            let lent = u64::from(deal.is_some());
            let local = unpromised
                .saturating_sub(offered)
                .max(unpromised.min(u64::from(ordinary_probe)))
                .max(lent)
                .min(program.status["slots"]["free"].as_u64().unwrap_or(0));
            let provider_free = pool
                .providers
                .get(host)
                .map_or(0, |entry| entry.0.saturating_sub(entry.1))
                .max(lent);
            let slots = total.saturating_sub(running).min(if ordinary_probe {
                local.min(provider_free)
            } else {
                local
            });
            if slots == 0 {
                continue;
            }
            let provider_slots = if ordinary_probe { slots } else { 0 };
            if let Some(deal) = &deal {
                // Its slot is counted already; a request can have come meanwhile.
                drop(guard);
                let mut state = deal.state();
                if state.runs() {
                    continue;
                }
                state.probed = true;
            } else {
                if provider_slots > 0 {
                    let entry = pool.providers.get_mut(host).expect("reserved provider");
                    entry.0 -= provider_slots;
                    let sum = reservations.providers.entry(host.to_owned()).or_default();
                    *sum = sum.saturating_add(provider_slots);
                }
                pool.limit -= slots;
                drop(guard);
                reservations.total = reservations.total.saturating_add(slots);
            }
            // An ordinary probe is no trial of the other pairs' groups.
            let after = if ordinary_probe {
                after.map_or(Vec::new(), |(groups, _)| groups.clone())
            } else {
                let groups = pairs.iter().map(|(model, _)| &probe(model)["request_id"]);
                groups.cloned().collect()
            };
            let model = model.clone();
            program
                .claimed_after
                .insert(provider.clone(), (after, program.status_accepted));
            if !ordinary_probe {
                program
                    .trials
                    .insert((provider.clone(), model.clone()), running + slots);
            }
            let id = claim_id(&program.probe_claims);
            program.probe_claims.insert(
                provider.clone(),
                ProbeClaim {
                    model,
                    deal,
                    id,
                    total,
                    slots,
                    provider_slots,
                    recheck: is_recheck,
                    due: true,
                    claimed_ms: mono_ms,
                },
            );
        }
        let anew = claim_id(&program.probe_claims);
        for (provider, claim) in &mut program.probe_claims {
            if !std::mem::take(&mut claim.due) {
                continue;
            }
            let body = |id| {
                json!({"probe_claim":{"provider":provider,"model":claim.model,
                    "id":id,"total":claim.total,"slots":claim.slots}})
            };
            actions.push(Action::ProbeClaim {
                body: body(claim.id),
            });
            // A new claim ends a group whose provider has not answered at
            // all, so a recovered provider is asked again. Each further one
            // waits longer, so no provider is too slow for ever.
            let reclaimed = program.reclaimed.entry(provider.clone()).or_default();
            let pause = PROBE_AGAIN * reclaimed.saturating_add(1);
            if u128::from(mono_ms.saturating_sub(claim.claimed_ms)) >= pause.as_millis() {
                actions.push(Action::ProbeClaim { body: body(anew) });
                claim.claimed_ms = mono_ms;
                *reclaimed = reclaimed.saturating_add(1);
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
        if reply["probe_claim"]["id"] != claim["id"] {
            return;
        }
        let mut program = self.program();
        if reply["probe_claim"]["done"] != true {
            // The group of a claim made anew runs in the place of the one before.
            let provider = claim["provider"].as_str().unwrap_or_default();
            if let (Some(held), Some(id)) =
                (program.probe_claims.get_mut(provider), claim["id"].as_u64())
            {
                held.id = id;
            }
            return;
        }
        let held = claim["provider"]
            .as_str()
            .and_then(|provider| program.probe_claims.get(provider))
            .is_some_and(|held| claim["id"] == held.id);
        if held {
            let provider = claim["provider"].as_str().unwrap_or_default();
            if let Some(ended) = program.probe_claims.remove(provider) {
                if let Some(deal) = &ended.deal {
                    deal.state().probed = false;
                }
                let pair = (provider.to_owned(), ended.model);
                if reply["probe_claim"]["gone"] == true {
                    program.gone.insert(pair.clone());
                } else if reply["probe_claim"]["ok"] == true {
                    program.gone.remove(&pair);
                }
                if ended.recheck {
                    program.rechecked.insert(pair);
                }
            }
            program.reclaimed.remove(provider);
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
            if let Some(entry) = pool.providers.get_mut(endpoint_host(provider)) {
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
            || self.signer_paused.load(SeqCst)
            || !program.clock_set
            || program.ending
            || !program.registered(now)
            || !program.view_serves_new_deals(mono_ms)
        {
            return None;
        }
        let pair = self.pair_config(program, model, provider)?;
        // P8, T §4: the miner's actual status.
        if !program.usable(provider, model) {
            return None;
        }
        let status = &program.status["profiles"][provider];
        // P2: the offered bound, never above a known actual limit, or the
        // actual limit; without either the pair is not offered.
        let length = offered_length(pair, &status["context_lengths"][model])?;
        let sale = offered(program, pair, length, model, provider)?;
        // P7: only in the book of its pricing method.
        if sale.rates.method() != Some(self.method(model)) {
            return None;
        }
        let (rates, text) = (&sale.rates, sale.text_bytes());
        lock(&self.texts).insert(rates.text_sha256, text.clone().into());
        let mut offer = json!({"book":hex::encode(self.book(model)),
            "wallet_pubkey":hex::encode(self.identities.wallet),
            "rates":hex::encode(rates.to_bytes()),"text":hex::encode(text),
            "provider":provider,"model":model});
        // X6, X6.1: the claim of the exact profile that this measured release holds, at a verified
        // time and policy, which exist only while K3 admits the release with its measurements.
        // Without them the pair is offered as ordinary inference.
        let claimed = release_profile(provider, model)
            .filter(|_| self.protected_time_for(program, now, mono_ms).is_some())
            .filter(|_| !program.evidence_refused(provider, model, now));
        if let Some(claimed) = claimed {
            offer["tee_profile_sha256"] = json!(hex::encode(claimed.profile.sha256()));
        }
        Some(offer)
    }
    /// Whether the wallet may send this call at the guest time `now` and the
    /// monotonic `mono_ms` (P6, P13, P15, P16, S5).
    pub(crate) fn call_allowed(&self, call: &WalletCall, now: u64, mono_ms: u64) -> bool {
        let _view = (call.method == "sell")
            .then(|| self.offer_view.read().unwrap_or_else(|e| e.into_inner()));
        let program = self.program();
        if !program.clock_started || !self.still_responsible(&program, call) {
            return false;
        }

        if call.method == "receive"
            && self
                .owned_funding
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&call.to)
        {
            return true;
        }
        match call.method.as_str() {
            // P7
            "receive" => {
                program.books_paying.contains_key(&call.to)
                    || self
                        .book_model(&call.to)
                        .is_some_and(|model| program.lacks_book(&model))
            }
            "verify" => {
                call.to == self.identities.verifier
                    && program.live_challenge()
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
                        let numbers = call.numbers();
                        let usable =
                            |n: &u64| state.pending.contains_key(n) && !state.closed.contains(n);
                        let allowed = if numbers.is_empty() {
                            call.body["n"].as_u64().as_ref().is_some_and(usable)
                        } else {
                            numbers.iter().all(usable)
                        };
                        allowed
                    })
            }
            // P15
            "bill" => program.registered(now) && self.deal(&call.to).is_some(),
            "handover" => {
                self.handover_needed(&program, &call.to)
                    && self.deal(&call.to).is_some_and(|deal| {
                        deal.state().handover_signed.as_ref() == Some(&call.body)
                    })
            }
            // P15: by the newest block's time, not by the guest clock.
            "close" => {
                let chain = program.newest_block_ms.map(|ms| ms / 1000);
                self.deal(&call.to)
                    .is_some_and(|deal| chain.is_some_and(|chain| deal.state().silent(chain)))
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
                let rates = &call.body["offer"]["rates"];
                let value = self.offer_value(program, offer, rates, free);
                !program.withdraw_waiting(&call.to, provider, offer.stored.is_some())
                    && offer
                        .standing_slots(program.view_block_ms)
                        .is_none_or(|slots| slots <= cap)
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
                        .and_then(|value| self.allocation(program, rates, value))
                        .is_some_and(|(slots, backing)| {
                            call.body["add_slots"] == slots && call.body["slot_backing"] == backing
                        })
                    && desired.is_some_and(|desired| {
                        desired["tee_profile_sha256"]
                            == call.body["protected"]["tee_profile_sha256"]
                            && ["rates", "provider"]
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
    fn offer_value(
        &self,
        program: &Program,
        offer: &OfferState,
        rates: &Value,
        free: u64,
    ) -> Option<u128> {
        let fee = self.handover_fee(program, &rates_of(rates)?)?;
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
        let funds = if offer.ended(program.view_block_ms) {
            0
        } else {
            funds
        };
        Some(fee.saturating_mul(free.into()).saturating_sub(funds))
    }
    /// P8, G10: the signed slot increment and frozen per-slot backing of a
    /// `sell` that adds `value` to the offer's funds: whole handover fees.
    fn allocation(&self, program: &Program, rates: &Value, value: u128) -> Option<(Value, Value)> {
        let fee = self.handover_fee(program, &rates_of(rates)?)?;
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
    /// G8, B5: the handover fee of a deal with the price list `rates` at the market values
    /// read last. `rent_per_day` covers the list of a chat model; a longer one keeps more bytes.
    fn handover_fee(&self, program: &Program, rates: &Rates) -> Option<u128> {
        const LIST: usize = tee_market_api::RENT_BYTES as usize - 1_300;
        program.market.as_ref()?;
        let more = rates.bytes_len().saturating_sub(LIST) as u128 * 86_400;
        // G6: the deploy of the stream and the notices of its opening.
        let opening = economics::stream_deploy_route_for_rates(rates)
            .checked_add(economics::stream_opening_routes_for_rates(rates))?;
        economics::deal_minimum_funding(
            self.fees.deploy.checked_add(opening)?,
            self.fees.rent_per_day.checked_add(more)?,
            self.fees.payout,
            tee_market_api::STREAM_TERMINAL_ROUTES,
        )
    }
    /// G8: a live admission can complete independently. Completed rows in
    /// the same batch share the report and any nonzero payout route.
    fn free_money(&self, rates: &Rates, covered: bool, state: &DealState) -> u128 {
        let Some(balance) = state.balance else {
            return 0;
        };
        let mut available = balance.saturating_sub(economics::invoice_keep());
        let mut groups = BTreeMap::new();
        for (n, p) in &state.pending {
            let Some(row) = state.unsent.get(n) else {
                available = available.saturating_sub(p.cost);
                continue;
            };
            let paid = row.call.method == "invoice";
            let has_pay = paid && row.cost > 0;
            let payout = if has_pay { self.fees.payout } else { 0 };
            available = available.saturating_sub(row.cost.saturating_sub(payout));
            let (rows, paid) = groups.entry((row.nonce, paid)).or_insert((0, false));
            *rows += 1;
            if has_pay && !*paid {
                available = available.saturating_sub(self.fees.payout);
                *paid = true;
            }
        }
        groups.values().fold(available, |free, (rows, _)| {
            free.saturating_sub(self.fees.report(rates, *rows, covered))
        })
    }
    /// S1, S4, P12. An authenticated Stream can consume a buyer refusal
    /// before the Book publishes a report. A stale snapshot proves no absence.
    pub(crate) fn read_settlements(&self, address: &[u8; 64]) -> bool {
        self.deal(address).is_some_and(|deal| {
            let state = deal.state();
            state.balance.is_none() || !state.pending.is_empty()
        })
    }

    pub(crate) fn finalized_account(&self, address: &[u8; 64], account: &crate::NativeAccount) {
        let Some(deal) = self.deal(address) else {
            return;
        };
        let Some(current) = crate::stream_opening::stream_state(&account.data) else {
            return;
        };
        let terms = &current.terms;
        if terms.seller.wallet.0 != self.identities.wallet_address
            || terms.seller.miner_pubkey != deal.miner
            || terms.buyer_pubkey != deal.buyer
            || terms.model_hash != <[u8; 32]>::from(Sha256::digest(deal.model.as_bytes()))
            || terms.commission_bp != deal.commission_bp
            || deal.rates.get() != Some(&terms.seller.rates)
        {
            return;
        }
        // P10, S1: a paid request need not have an unsent certificate at restart.
        // Recover the replay floor without treating evicted rows as payments.
        {
            let mut state = deal.state();
            state.floor = state.floor.max(current.low.saturating_sub(1));
            for n in current.closed_numbers() {
                state.use_number(n);
            }
        }
        self.finalized_window(address, current.low, &current.window, current.last_activity);
    }

    fn finalized_window(
        &self,
        address: &[u8; 64],
        low: u64,
        window: &[u8; tee_market_api::WINDOW_BYTES],
        _at: u64,
    ) {
        let Some(deal) = self.deal(address) else {
            return;
        };
        let numbers = deal
            .state()
            .pending
            .keys()
            .filter(|n| {
                let Some(i) = n.checked_sub(low).filter(|i| *i < tee_market_api::WINDOW) else {
                    return false;
                };
                window[i as usize / 8] & (1 << (i % 8)) != 0
            })
            .copied()
            .collect::<Vec<_>>();
        if !numbers.is_empty() {
            self.finalized_rows(*address, &deal, numbers);
        }
    }

    fn finalized_rows(&self, address: [u8; 64], deal: &Deal, numbers: Vec<u64>) {
        let mut program = self.program();
        let mut guard = deal.state();
        let state = &mut *guard;
        // A buyer may use one number without accepting this group.
        // Keep the exact W1 bytes until every member settles or W1 fails.
        let used: BTreeSet<_> = numbers.iter().copied().collect();
        let mut rejected = Vec::new();
        program.flights.retain(|nonce, f| {
            // P12: a proved Closed refusal cannot execute. The earlier
            // settlement proves the number even if it preceded the send.
            let closed = f.refused == Some((CLOSED, Wait::UsedNumber));
            if f.call.to != address || f.call.method != "invoice" {
                return true;
            }
            let members = f.call.numbers();
            if closed && members.iter().any(|n| used.contains(n)) {
                rejected.push((*nonce, f.call.clone()));
                return false;
            }
            !members
                .iter()
                .all(|n| used.contains(n) || state.closed.contains(n))
        });
        drop(program);
        for n in numbers {
            if state.closed.contains(&n) {
                continue;
            }
            state.closed.insert(n);
            state.use_number(n);
            let held = state
                .pending
                .remove(&n)
                .inspect(|pending| self.stopped(&deal.provider, pending))
                .is_some();
            if let Some(row) = state.unsent.get_mut(&n) {
                row.settled = true;
                row.receipt = None;
                self.dirty();
            } else if held {
                self.dirty();
                self.records.fetch_sub(1, SeqCst);
            }
        }
        let live: BTreeSet<_> = state
            .unsent
            .values()
            .filter(|row| !row.settled)
            .filter_map(|row| row.nonce)
            .collect();
        let before = state.unsent.len();
        state
            .unsent
            .retain(|_, row| !row.settled || row.nonce.is_some_and(|nonce| live.contains(&nonce)));
        self.records.fetch_sub(before - state.unsent.len(), SeqCst);
        if !state.closing {
            state.draining = false;
            state.close_sent = false;
        }
        drop(guard);
        for (nonce, call) in rejected {
            self.release_group(&call, nonce);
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
/// 3.1: across a cursor transition the same row can occur on both sides.
#[derive(Default)]
struct Seen {
    before: BTreeSet<Vec<u8>>,
    now: BTreeSet<Vec<u8>>,
}
impl Seen {
    fn contains(&self, id: &[u8]) -> bool {
        self.now.contains(id) || self.before.contains(id)
    }
    fn insert(&mut self, id: Vec<u8>) -> bool {
        !self.before.contains(&id) && self.now.insert(id)
    }
}

/// T §6.1: both slots must accept the state. A shorter disk
/// or other tools can only reduce the space the miner accepts.
pub(crate) const SEALED_STATE: usize = 1 << 20;

/// M P10: one terminal record including the signature, nonce and separator.
fn record_bytes(kinds: usize) -> usize {
    let certificate = Tmu5::MIN_PREIMAGE_LEN + 6 * kinds;
    let call = WalletCall {
        to: [0xff; 64],
        method: "refusal".into(),
        body: json!({"cert":{"preimage":hex::encode(vec![0xff; certificate]),"sig":hex::encode([0xff; 64])}}),
        value: 0,
    };
    let largest = Unsent {
        settled: false,
        signed: Some([0xff; 64]),
        sequence: u64::MAX,
        completed_ms: u64::MAX,
        due: false,
        call,
        cost: u128::MAX,
        receipt: None,
        nonce: Some(u64::MAX),
    };
    let record = serde_json::to_vec(&unsent_value(&[0xff; 64], u64::MAX, &largest))
        .expect("fixed record")
        .len();
    record + 1
}
/// The price list in a call.
fn rates_of(rates: &Value) -> Option<Rates> {
    crate::calls::rates(rates.as_str()?).ok()
}
/// The price list of an offer whose list is not known: that of a chat model at most.
const NO_RATES: Rates = Rates {
    text_sha256: [0; 32],
    lines: Vec::new(),
};
fn unsent_value(stream: &[u8; 64], n: u64, unsent: &Unsent) -> Value {
    json!({"stream":hex::encode(stream),"n":n,"method":unsent.call.method,
        "settled":unsent.settled,"signed":unsent.signed.map(hex::encode),"sequence":unsent.sequence,"completed_ms":unsent.completed_ms,"due":unsent.due,
        "cert":unsent.call.body["cert"],"cost":unsent.cost.to_string(),"nonce":unsent.nonce})
}
/// Where a request's signature check and a certificate's check run with no
/// lock held (P18); the tests stop a thread there.
#[cfg(not(test))]
fn unlocked() {}
#[cfg(test)]
use concurrency_tests::unlocked;

/// S1, P10: a stream contract keeps its highest paid or refused request
/// number and the 1,023 numbers below it; the seller program admits inside
/// that window.
pub(crate) const REQUEST_WINDOW: u64 = tee_market_api::WINDOW;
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
    /// B5: only an extended deploy event opens them; `tee.stream.rates` has them of an ordinary one.
    rates: Option<Rates>,
    commission_bp: u32,
    protected_profile: Option<[u8; 32]>,
    covered: bool,
}
impl Terms {
    pub(crate) fn from_event(event: &Event) -> Result<Self, SellerError> {
        if event.name == "tee.stream.deployed" {
            return Self::parse(event.source, string(&event.data, "terms")?);
        }
        let opening = ExtendedStream::from_event(event.source, &event.data)
            .ok_or_else(SellerError::malformed)?;
        let init =
            hex::decode(string(&event.data, S1_FIELD)?).map_err(|_| SellerError::malformed())?;
        let terms = opening.terms(&init).ok_or_else(SellerError::malformed)?;
        if terms.commission_bp > 10_000 {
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
            rates: Some(terms.seller.rates),
            commission_bp: terms.commission_bp,
            protected_profile: terms.protected.map(|p| p.tee_profile_sha256),
            covered: terms.covered.is_some(),
        })
    }

    fn parse(book: [u8; 64], text: &str) -> Result<Self, SellerError> {
        // M G12: a compact deploy event names the endpoint by its 32-byte
        // SHA-256 reference.
        if text.len() != 706 || text.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(SellerError::malformed());
        }
        let raw = hex::decode(text).map_err(|_| SellerError::malformed())?;
        if raw[320] != 32 {
            return Err(SellerError::malformed());
        }
        let provider: [u8; 32] = raw[321..].try_into().expect("fixed terms");
        let mut bytes = [0; 352];
        bytes[..32].copy_from_slice(&book[..32]);
        bytes[32..].copy_from_slice(&raw[..320]);
        let u64_at = |offset: usize| {
            u64::from_be_bytes(bytes[offset..offset + 8].try_into().expect("fixed terms"))
        };
        let commission_bp = u32::try_from(u64_at(320))
            .ok()
            .filter(|bp| *bp <= 10_000)
            .ok_or_else(SellerError::malformed)?;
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
            rates: None,
            commission_bp,
            protected_profile: None,
            covered: false,
        })
    }
}

/// P2, G3: what a pair offers at the context `length`, the limit of its last token prices, for
/// the operation that its probe found.
fn offered(
    program: &Program,
    pair: &PricesConfig,
    length: u32,
    model: &str,
    provider: &str,
) -> Option<Sale> {
    let probe = &program.status["profiles"][provider]["probe"][model];
    pair.rates.sale(length, probe["operation"].as_str())
}
/// P2: the length that a pair offers; a pair that is not priced by tokens needs none.
fn offered_length(pair: &PricesConfig, reported: &Value) -> Option<u32> {
    let actual = reported
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n > 0);
    match (known_length(pair), actual) {
        (Some(offered), Some(actual)) if offered > actual => None,
        (Some(offered), _) => Some(offered),
        (None, actual) => actual,
    }
}
fn known_length(pair: &PricesConfig) -> Option<u32> {
    let other = (!pair.rates.is_tokens()).then_some(u32::MAX);
    pair.context_length.or(other)
}
pub(crate) fn request_context(address: [u8; 64], n: u64) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"tee-market/v1/context\0");
    hash.update(address);
    hash.update(n.to_be_bytes());
    hash.finalize().into()
}
/// P10, G3: the `max_tokens` that bounds the request's reserve. A provider may answer up to a
/// `max_completion_tokens` instead, so beside one there is none.
fn max_tokens(body: &Value, length: u32) -> Result<Option<u32>, SellerError> {
    match body.get("max_tokens") {
        None => Ok(None),
        Some(v) => {
            let max = v
                .as_u64()
                .filter(|m| *m <= length as u64)
                .ok_or_else(|| SellerError::new(413, "too_large"))?;
            Ok(body["max_completion_tokens"]
                .is_null()
                .then_some(max as u32))
        }
    }
}
fn parse_market(value: &Value) -> Result<Market, SellerError> {
    let market: Market =
        serde_json::from_value(value.clone()).map_err(|_| SellerError::malformed())?;
    if !(1..=60).contains(&market.invoice_s)
        || market.offer_lifetime_s == 0
        || market.commission_bp > 10_000
        || market.referral_bp > 10_000
    {
        return Err(SellerError::malformed());
    }
    let _ = (market.book_keep, market.top_up);
    Ok(market)
}
/// M K3: the exact `measurements` of the release `id` in the admission that its
/// `tee.release.admitted` publishes.
fn admitted_measurements(data: &Value, id: &[u8; 32]) -> Option<Vec<u8>> {
    let body = hex::decode(data["body"].as_str()?).ok()?;
    let body: crate::daughter_chain::ReleaseBody = serde_json::from_slice(&body).ok()?;
    (body.release_id == hex::encode(id)).then(|| body.measurements.get().as_bytes().to_vec())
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
/// after `provider`.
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
        "rates",
        "text",
        "provider",
        "model",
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
/// B6, P12: the Book authenticates the Stream. The numbers of the complete list of the report,
/// before any of them is released.
fn report_numbers(data: &Value) -> Result<tee_market_api::InvoiceList, SellerError> {
    let list = report_rows(data).ok_or_else(SellerError::malformed)?;
    if !list.valid_numbers() || !list.rows.iter().all(|row| row.valid_usage()) {
        return Err(SellerError::malformed());
    }
    Ok(list)
}
/// B6: the list of a `tee.request.closed`, its `count` rows.
pub fn report_rows(data: &Value) -> Option<tee_market_api::InvoiceList> {
    let count = u16::try_from(data["count"].as_u64()?).ok()?;
    let rows = hex::decode(data["rows"].as_str()?).ok()?;
    let list = [&count.to_le_bytes()[..], &rows].concat();
    tee_market_api::Decode::from_bytes(&list).ok()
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
/// `model`, `stream`, `max_tokens` and `max_completion_tokens`, from a body that is one JSON object
/// without duplicate fields at any depth. The body is checked without a
/// parsed copy of it: only the keys of its open objects are indexed, as
/// offsets into the body, and a key with escapes is decoded once. The index
/// is held on the stack for objects of few keys; beyond them, each of its
/// allocations is first reserved in `used` within `budget`, the buffer budget
/// that holds the body, and without room the body gets the receipt-free
/// `503 not_ready` (T §10.6). A token limit that is neither an unsigned
/// integer nor `null` is kept as `false`.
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
    /// Any JSON value without duplicate fields: an unsigned integer and `null` as they are, and
    /// `false` for every other value.
    struct Checked<'i, 'b>(&'i mut Index<'b>);
    impl<'de, 'b: 'de> DeserializeSeed<'de> for Checked<'_, 'b> {
        type Value = Value;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
            deserializer.deserialize_any(self)
        }
    }
    impl<'de, 'b: 'de> Visitor<'de> for Checked<'_, 'b> {
        type Value = Value;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON value")
        }
        fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_i64<E>(self, _: i64) -> Result<Value, E> {
            Ok(Value::Bool(false))
        }
        fn visit_f64<E>(self, _: f64) -> Result<Value, E> {
            Ok(Value::Bool(false))
        }
        fn visit_bool<E>(self, _: bool) -> Result<Value, E> {
            Ok(Value::Bool(false))
        }
        fn visit_str<E>(self, _: &str) -> Result<Value, E> {
            Ok(Value::Bool(false))
        }
        fn visit_unit<E>(self) -> Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
            while seq.next_element_seed(Checked(&mut *self.0))?.is_some() {}
            Ok(Value::Bool(false))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
            let index = self.0;
            let mut keys = Keys::new();
            while let Some(key) = map.next_key_seed(KeySeed(&mut *index))? {
                map.next_value_seed(Checked(&mut *index))?;
                keys.push(index, key)?;
            }
            keys.unique(index)?;
            Ok(Value::Bool(false))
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
                    b"max_completion_tokens" => "max_completion_tokens",
                    _ => "",
                };
                match field {
                    "model" => {
                        head.insert("model".into(), Value::String(map.next_value()?));
                    }
                    "stream" => {
                        head.insert("stream".into(), Value::Bool(map.next_value()?));
                    }
                    "max_tokens" | "max_completion_tokens" => {
                        let count = map.next_value_seed(Checked(&mut *index))?;
                        head.insert(field.into(), count);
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

/// The network's limit of the body of a message.
const MESSAGE: usize = tee_market_api::MAX_MESSAGE_BODY;
/// The bytes of a certificate that an invoice row leaves out: before its times, and the signature.
const CERT_AROUND: usize = 100 + tee_market_api::CERT_SIGNATURE_LEN;
/// The bytes of an invoice in the wallet's `send` beside its rows: the registration, the count and
/// the signature, and the fields of W1.
const INVOICE_AROUND: usize = 4 + 113 + 2 + 64 + 120;
/// The bytes of the stream's report to the book (B6) beside its rows and its rates.
const REPORT_AROUND: usize = 4 + 32 + 16 + 4 + 2 + 64 + 32;

/// The bytes that the rows of an invoice can have when the price list has `list` bytes.
fn rows_room(list: usize) -> usize {
    MESSAGE.saturating_sub(INVOICE_AROUND.max(REPORT_AROUND + list))
}

/// P12: (number, outcome, capped pay with commission, completion guest ms).
/// The caller excludes assigned rows and supplies the remaining oldest first. The rows of a group,
/// each of `size` bytes, fit into `room`.
fn due_groups(
    waiting: &[(u64, u8, u128, u64)],
    now_ms: u64,
    period_s: u32,
    usable: u128,
    drain: bool,
    size: impl Fn(u64) -> usize,
    room: usize,
) -> Vec<Vec<u64>> {
    let Some(first) = waiting.first() else {
        return Vec::new();
    };
    let limit = tee_market_api::InvoiceList::MAX_ROWS;
    let mut full = false;
    let mut group = |paid: bool| {
        let mut groups: Vec<Vec<u64>> = Vec::new();
        let mut used = 0;
        for &(n, status, ..) in waiting {
            if matches!(status, 1 | 6) != paid {
                continue;
            }
            match groups.last_mut() {
                Some(group) if group.len() < limit && used + size(n) <= room => {
                    group.push(n);
                    used += size(n);
                }
                _ => {
                    full |= !groups.is_empty();
                    groups.push(vec![n]);
                    used = size(n);
                }
            }
        }
        full |= groups.last().is_some_and(|group| group.len() == limit);
        groups
    };
    let mut groups = group(true);
    groups.extend(group(false));
    let total = waiting
        .iter()
        .fold(0u128, |total, (_, _, due, _)| total.saturating_add(*due));
    let deadline = first.3.saturating_add(u64::from(period_s) * 1000);
    if !drain && now_ms < deadline && !full && total.saturating_mul(2) < usable {
        return Vec::new();
    }
    groups
}
// M P12: 3d77e1c9 72800584 a553b6c8 c286d56c.
#[cfg(test)]
mod invoice_period_tests {
    use super::*;
    #[test]
    fn both_queues_share_the_oldest_deadline_and_answers_lead() {
        let waiting = [(8, 5, 0, 1000), (7, 1, 20, 60000), (1, 6, 29, 60001)];
        assert!(due_groups(&waiting, 60999, 60, 100, false, |_| 51, MESSAGE).is_empty());
        assert_eq!(
            due_groups(&waiting, 61000, 60, 100, false, |_| 51, MESSAGE),
            [vec![7, 1], vec![8]]
        );
        assert_eq!(
            due_groups(&waiting, 60001, 1, 100, false, |_| 51, MESSAGE),
            [vec![7, 1], vec![8]]
        );
        assert_eq!(
            due_groups(&waiting, 60001, 60, 98, false, |_| 51, MESSAGE),
            [vec![7, 1], vec![8]]
        );
        assert_eq!(
            due_groups(&waiting, 60001, 60, 100, true, |_| 51, MESSAGE),
            [vec![7, 1], vec![8]]
        );
        assert_eq!(
            due_groups(&waiting[..1], 61000, 60, 100, false, |_| 51, MESSAGE),
            [vec![8]]
        );
    }
    #[test]
    fn a_group_ends_before_its_rows_exceed_the_message() {
        let waiting = [(1, 1, 1, 0), (2, 1, 1, 0), (3, 1, 1, 0), (4, 3, 0, 0)];
        let groups = |room, drain| due_groups(&waiting, 0, 60, u128::MAX, drain, |_| 40, room);
        assert!(groups(120, false).is_empty());
        assert_eq!(groups(120, true), [vec![1, 2, 3], vec![4]]);
        assert_eq!(groups(119, false), [vec![1, 2], vec![3], vec![4]]);
    }
    /// G12: the longer of the invoice and the report ends the rows, exactly where the contracts do.
    #[test]
    fn the_rows_of_an_invoice_fill_the_longer_of_the_two_messages() {
        use tee_market_api::{InvoiceList, InvoiceRow, LineCount};
        for kinds in [1u8, 5, 25] {
            for lengths in [1u32, 40] {
                let line = |kind| {
                    (1..=lengths).map(move |up_to| tee_market_api::RateLine {
                        up_to,
                        ..prices::line(kind, 1)
                    })
                };
                let rates = Rates {
                    text_sha256: [0; 32],
                    lines: (0..kinds).flat_map(line).collect(),
                };
                let used = (0..u16::from(kinds)).map(|line| LineCount { line, count: 1 });
                let row = InvoiceRow {
                    n: 1,
                    first_token_ms: 1,
                    generation_ms: 1,
                    status: 1,
                    code: 200,
                    usage: used.collect(),
                };
                let count = rows_room(rates.bytes_len()) / row.bytes_len();
                let fits = |count| {
                    let rows = vec![row.clone(); count];
                    InvoiceList { rows }.report_fits(&rates)
                };
                assert!(fits(count) && !fits(count + 1), "{kinds} {lengths}");
            }
        }
    }
    #[test]
    fn a_full_queue_flushes_both_and_the_tail() {
        let mut waiting = vec![(20_000, 4, 0, 0)];
        let limit = tee_market_api::InvoiceList::MAX_ROWS;
        waiting.extend((1..=limit as u64 + 1).map(|n| (n, 1, 1, 0)));
        let lists = due_groups(&waiting, 0, 60, u128::MAX, false, |_| 51, MESSAGE);
        assert_eq!(lists[0], (1..=limit as u64).collect::<Vec<_>>());
        assert_eq!(lists[1], vec![limit as u64 + 1]);
        assert_eq!(lists[2], vec![20_000]);
        assert_eq!(lists.len(), 3);
    }
}
