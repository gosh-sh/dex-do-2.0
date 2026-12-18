#![forbid(unsafe_code)]
#![no_std]

extern crate alloc;

pub mod blake3;
pub mod book;
pub mod codec;
pub mod economics;
pub mod k1;
pub mod mamaboard;
pub mod migration;
pub mod rewards;
pub use rewards::*;
pub mod types;

pub use codec::{Decode, DecodeError, Encode, Reader};
pub use types::*;

pub const CHALLENGE_LIFETIME_S: u64 = 600;
pub const REGISTRATION_LIFETIME_S: u64 = 86_400;
pub const PRICE_UNIT_TOKENS: u128 = 1_000_000;
/// Init fee under the pinned AVM profile, in SHELL base units.
pub const INIT_FEE: u128 = 10;
/// Fee for requesting a callback under the pinned AVM profile, in SHELL base units.
pub const CALLBACK_FEE: u128 = 1;
/// Shared contract call tariff: 0.01 SHELL.
pub const CALL_FEE: u128 = 10_000_000;
/// Standard attachment and minimum for storing verified collateral: 100 SHELL including `CALL_FEE`.
/// An active cache hit requires only `CALL_FEE`.
pub const VERIFIER_PREPARE_VALUE: u128 = 100_000_000_000;
/// Fixed verifier cache header, before certificate entries.
pub const VERIFIER_CACHE_HEADER_BYTES: usize = 44;
pub const DEFAULT_CLOSING_S: u32 = 1_200;
pub const DEFAULT_STREAM_IDLE_S: u32 = 3_600;
/// G8: the canonical account overhead of a stream, in bytes.
pub const ACCOUNT_OVERHEAD_BYTES: u128 = 93;
/// Ordinary Stream fixed state including role and provider length byte,
/// without the provider id itself.
pub const STREAM_STATE_BASE_BYTES: u128 = 616;
/// Fixed G8 storage funding rate for every Stream, in SHELL base units per second.
/// `test_native_x11_stream_footprint` measured 1,200 canonical account bytes for a
/// closed Stream with mask 3 and a 255-byte endpoint. The native rent timestamp
/// can add four bytes.
pub const RENT_BYTES: u128 = 1_204;
pub const RENT_FEE: u128 = RENT_BYTES * (DEFAULT_STREAM_IDLE_S as u128 + DEFAULT_CLOSING_S as u128);
/// G8: one outgoing payment, its FUEL reserve plus the delivery fee.
pub const PAYOUT_FEE: u128 = ROUTE;
/// Length of the small mining epoch: a stream reports each epoch's paid totals
/// to the seller's Boosts once.
pub const MINING_EPOCH_S: u64 = 300;

/// The small mining epoch that contains `now`.
pub fn mining_epoch(now: u64) -> u32 {
    u32::try_from(now / MINING_EPOCH_S).unwrap_or(u32::MAX)
}
pub const BOOK_START: u128 = 1_000_000_000;
/// Fixed funding for one chargeable route under the pinned profile, including
/// the FUEL reserve and a delivery fee of one SHELL base unit.
pub const ROUTE: u128 = 10_000 + 1;
pub const DEAL_NETWORK_FEE: u128 =
    INIT_FEE + CALLBACK_FEE + RENT_FEE + PAYOUT_FEE + STREAM_TERMINAL_ROUTES;
/// The request fee includes the stream's own paid-delivery route.  Boosts
/// storage and onward-message funding are paid by the seller wallet from its
/// balance when the delivery arrives, so they are not part of the deal fees.
pub const REQUEST_NETWORK_FEE: u128 = PAYOUT_FEE;
/// Minimum backing for an offer slot at the default closing and idle durations.
pub const OFFER_DEAL_FEE: u128 = DEAL_NETWORK_FEE;
/// T §4: the longest canonical provider endpoint, in ASCII bytes.
pub const MAX_PROVIDER: usize = 255;
pub const CERT_PREIMAGE_LEN: usize = 123;
pub const CERT_SIGNATURE_LEN: usize = 64;
pub const CERT_LEN: usize = CERT_PREIMAGE_LEN + CERT_SIGNATURE_LEN;
pub const DEPLOY_CERT_PREIMAGE_LEN: usize = 156;
pub const RECEIVE_BODY: [u8; 6] = [2, 0, 0, 0, b'{', b'}'];
pub const DEPLOY_CERT_LEN: usize = DEPLOY_CERT_PREIMAGE_LEN + 64;
pub const REGISTRATION_LEN: usize = 32 + 32 + 1 + 32 + 8 + 8;
/// The module registration a module's wallet writes in front of each
/// `tee.deploy_answer` (W4, V10).
pub const MODULE_REGISTRATION_LEN: usize = 32 + 32 + 8;
pub const SHELL_CURRENCY_ID: u32 = 2;
/// Serialized bytes of one Boosts work portion: level u8, amount u128,
/// provider id \[u8; 32\].
pub const BOOSTS_PORTION_BYTES: u128 = 49;
/// Serialized bytes of a priced purchase receipt.
pub const BOOSTS_RECEIPT_BYTES: u128 = 25;
/// Fixed 580-byte base storage bound for Boosts rent funding. Includes the
/// fixed state, catalog, failed attempt, vote header, epoch recording codes,
/// two-currency account overhead and credited-through timestamp. The wallet
/// budgets elapsed storage time using this bound plus the declared widths of
/// tracked work portions and purchase receipts.
pub const BOOSTS_RENT_BYTES: u128 = 287 + 69 + 31 + 8 + 64 + 113 + 8;
/// Fixed receiver FUEL reserve for the Boosts and mining operations, in SHELL base units.
pub const MINING_FUEL: u128 = 100_000;
/// Funding for one paid mining route, including the delivery fee.
pub const MINING_ROUTE: u128 = MINING_FUEL + 1;
/// The SHELL value of the Boosts deploy, including its native Init fee.
pub const BOOSTS_DEPLOY_FUNDING: u128 = 5_000_000_000 + INIT_FEE;
/// Funding a Wallet Init sets aside for its Boosts deploy and paid route.
pub const WALLET_BOOSTS_FUNDING: u128 = BOOSTS_DEPLOY_FUNDING + MINING_ROUTE;
/// Fixed funding for one Boosts outbound: FUEL reserve plus delivery.
pub const BOOSTS_ROUTE: u128 = MINING_ROUTE;
/// Fixed tariff for the mining root's shared execution and storage (G6).
pub const ROOT_FEE: u128 = CALL_FEE;
/// Fixed attachment for each funded mining root reply or proposal reply (G6).
pub const ROOT_REPLY: u128 = ROOT_FEE;
/// SHELL every user call to a Book (`market.sell`, `market.withdraw`,
/// `market.order`, `market.next`, `market.reclaim`,
/// `book.eligibility_sync`) attaches on top of
/// the value it carries through (owner 2026-12-09). The Book keeps it for
/// its own notices and storage, so a Book never freezes.
pub const BOOK_FEE: u128 = CALL_FEE;
/// Fixed owner-purchase funding: 0.03 SHELL. Replayed purchase receipts
/// require no second payment; recorded work keeps its own claim funding.
pub const BOOSTS_BUY_FUNDING: u128 = 30_000_000;
/// Fixed seller-wallet funding per forwarded `boosts.paid`: 0.03 SHELL.
/// The Stream's work report carries no SHELL; its wallet supplies this amount.
pub const BOOSTS_ROOT_FUNDING: u128 = 30_000_000;
/// What one stream → seller wallet work delivery costs the stream.  The
/// wallet-to-Boosts leg is funded by the seller's own balance and the paid
/// body carries no SHELL, so the deal pays only this cross-DApp route fee.
pub const STREAM_REPORT_COST: u128 = ROUTE;
/// The same per-epoch delivery cost under its economic name (G8 `work_fee`).
pub const WORK_DELIVERY_COST: u128 = STREAM_REPORT_COST;
/// What a final close spends on routes: the last work delivery, both
/// `wallet.deal_ended` notifications and `market.ended` to the book, whose
/// FUEL reserve AVM debits also within the book's DApp (G6, S5).
pub const STREAM_TERMINAL_ROUTES: u128 = STREAM_REPORT_COST + 3 * ROUTE;

pub const ROLE_BOOK: u8 = 1;
pub const ROLE_STREAM: u8 = 2;
pub const ROLE_PUBLICATION: u8 = 3;
pub const ROLE_WALLET: u8 = 4;
pub const ROLE_CODE_STORE: u8 = 6;
pub const ROLE_VERIFIER: u8 = 7;
pub const ROLE_PARAMETERS: u8 = 8;
pub const ROLE_BOOSTS: u8 = 9;
pub const ROLE_MINING_ROOT: u8 = 10;
pub const ROLE_MAMABOARD_CATALOG: u8 = 11;
pub const ROLE_MINING_VOTE: u8 = 13;

/// N4 internal-event class of `tee.params.book_code`.
pub const BOOK_CODE_EVENT_CLASS: u64 = 0xe64c_3f58_432e_d90e;
/// Internal-event class of `tee.mining_root.boost_public_key`.
pub const BOOST_PUBLIC_KEY_EVENT_CLASS: u64 = 0xc202_bee0_4848_8dd0;

pub const DEAL_BUYER: u8 = 0;
pub const DEAL_SELLER: u8 = 1;

pub const WALLET_KEY_OFFSET: u32 = 1 + <Shared as codec::Fixed>::LEN as u32;

/// `stream.close` body: one byte, the reason (design record 88). The buyer's
/// close and anyone's idle or terminal close pass `NONE`; only the seller may
/// pass `KEY_CHANGE`, which starts closing an active deal at any time. An
/// address change is a repeated `tee.stream.handover`, not a close (owner's
/// decision of 24.11.2026).
pub mod close_reason {
    pub const NONE: u8 = 0;
    pub const KEY_CHANGE: u8 = 1;
}

pub mod platform {
    pub const TDX: u8 = 1;
    pub const SNP: u8 = 2;
    pub const NITRO: u8 = 3;

    pub fn name(platform: u8) -> Option<&'static [u8]> {
        match platform {
            TDX => Some(b"tdx"),
            SNP => Some(b"snp"),
            NITRO => Some(b"nitro"),
            _ => None,
        }
    }
}

pub mod evidence {
    pub const NONE: u8 = 0;
    pub const VLEK: u8 = 1;
    /// A deployment module's registration (W3); only the Nitro verifier sends it.
    pub const MODULE: u8 = 2;
}

pub mod method {
    /// Native Init selector for both the Wallet and its Boosts, outside K1.
    pub const INIT_WITH_MIGRATION: u64 = 0x247d934b2c7f7f66;
    pub const SET_BOOST_PUBLIC_KEY: u64 = 0x198d642b9bf0924f;
    /// ACAB spelling of `setBoostPublicKey`.
    pub const ROOT_SET_BOOST_PUBLIC_KEY: u64 = 0x5853396dc9d5833d;
    pub const BOOSTS_MIGRATION_CHECK_KEY: u64 = 0xc3ccd60208b07279;
    pub const BOOSTS_MIGRATION_SET: u64 = 0xc7bc6638428155a8;
    pub const BOOSTS_MIGRATION_FUND: u64 = 0x05384b9b50275e69;
    pub const BOOSTS_MIGRATION_CANCEL: u64 = 0x6eb1c2af43e7addc;
    pub const BOOSTS_PROPOSE: u64 = 0x1fccba897572a46a;
    pub const BOOSTS_INITIAL_VOTE: u64 = 0xc00c3b1bc26e654f;
    pub const ROOT_GET_TAP: u64 = 0xabb3d9ec021533a2;
    pub const ROOT_TAP_REWARD: u64 = 0x98ee5c0e23a1ca34;
    pub const ROOT_VOTE_POPULATION: u64 = 0x301dd5924796ba83;
    pub const ROOT_PROPOSE: u64 = 0x029390aac51de4c2;
    pub const ROOT_VOTE_DECIDED: u64 = 0x80f5dcb0cad670b1;
    pub const ROOT_VOTE_FUNDS: u64 = 0xbcb14d285155f220;
    pub const MINING_VOTE_VOTE: u64 = 0xb52a6a84445cc7a5;
    pub const MINING_VOTE_RECLAIM: u64 = 0xf5a1f8316e0e2102;
    pub const MINING_VOTE_FINALIZE: u64 = 0x652bdf7ff8f799c9;
    pub const BOOSTS_VOTE: u64 = 0xc99360941a104b75;
    pub const BOOSTS_VOTE_RESULT: u64 = 0x9de583c9afa0f8e8;
    pub const BOOSTS_RECLAIM_RESULT: u64 = 0xcd714e31b3fe97e2;
    pub const BOOSTS_VOTE_RECLAIM: u64 = 0x8a6b9da63ed73eff;
    pub const ROOT_IDLE: u64 = 0xffd855e1d0a55c53;
    pub const BOOSTS_IDLE_CREDIT: u64 = 0xd875390581c2ae2b;
    pub const ROOT_ELIGIBILITY_LIST: u64 = 0x4e02d0ebb0e180b7;
    pub const ROOT_SET_BOOSTS_CODES: u64 = 0x607b74d42b2de735;
    pub const BOOK_ELIGIBILITY_PAGE: u64 = 0x90bb541782044f64;
    pub const BOOK_ELIGIBILITY_SYNC: u64 = 0x8ebebf5bf88e7e8b;
    pub const ROOT_LEVEL_TRANSITION: u64 = 0x27f4a7093ddee814;
    pub const MAMABOARD_SET_SERIES: u64 = 0x9fe0c06084fd1e6d;
    pub const BOOSTS_BUY: u64 = 0xaf480d92b19009c8;
    pub const BOOSTS_GET_REWARD: u64 = 0x4b3013a59abfa06e;
    pub const BOOSTS_TRY_COMMIT: u64 = 0xa9ba7810cd1adb45;
    pub const BOOSTS_TRY_REVEAL: u64 = 0xc0717a12019c834d;
    pub const ROOT_SET_PARAMS: u64 = 0x34152774bff7ecb0;
    pub const CODE_UPGRADE: u64 = 0xc2c6c51bc610249d;
    /// GOSH multisig-only irreversible code lock (K4).
    pub const LOCK_CODE: u64 = 0x748bfe73450656fd;
    pub const WALLET_OFFER_OFF: u64 = 0x3d2457e6e92298fe;
    pub const WALLET_OFFER_ON: u64 = 0xcce67d88d31e303d;
    pub const MARKET_SELL: u64 = 0x201d6a8c56b7afcb;
    pub const MARKET_WITHDRAW: u64 = 0xbd590f00e1a95b93;
    pub const MARKET_ORDER: u64 = 0xfc922fe92b392a55;
    pub const MARKET_NEXT: u64 = 0x6665f1893cf14877;
    pub const MARKET_RECLAIM: u64 = 0xbaf72bb27045a5e0;
    /// Sandbox X7.1: the Order's one-use referral authorization notice.
    pub const MARKET_SANDBOX_REFERRAL: u64 = 0xc2daac59d5b797fb;
    /// The handler of the callback of a stream deploy (not an ABI method).
    pub const MARKET_DEPLOYED: u64 = 0x98917f40773b18f9;
    pub const BOOSTS_COUNTS: u64 = 0x6ece8660ad7fbb7b;
    pub const BOOSTS_WITHDRAW: u64 = 0xd8060ede427b1dd0;
    pub const BOOSTS_NACKL: u64 = 0xb59efac1ea3e069a;
    pub const BOOSTS_PAID: u64 = 0x971b17500f1e7ed2;
    pub const MARKET_CLOSED: u64 = 0x00922e103b079853;
    pub const MARKET_ENDED: u64 = 0x14081e4dcfb8eefe;
    pub const RECEIVE: u64 = 0xee9e623061609500;
    pub const MARKET_FUNDED: u64 = 0x80ac7b3123e6a808;
    pub const MARKET_JOIN: u64 = 0xec66928fdf68f733;
    /// Retained only for decoding pre-canon messages; it is not published in the ABI.
    pub const MARKET_COMMISSION: u64 = 0x92ef6253c3c81f79;
    pub const STREAM_INVOICE: u64 = 0x08170a7faaef35c7;
    pub const STREAM_REFUSAL: u64 = 0x9b2375582c3f839b;
    pub const STREAM_CLOSE: u64 = 0x4cb666568a6fd5f3;
    pub const STREAM_FUND: u64 = 0x84b2beb3abc6dc5b;
    pub const STREAM_HANDOVER: u64 = 0x65b738b504b9b9f6;
    pub const WALLET_SEND: u64 = 0x4378f9971132d918;
    /// The callback handler of a `wallet.send` with method 0 (a deploy).
    pub const WALLET_CALLBACK: u64 = 0x9bb7baa36154de27;
    pub const TEE_VERIFIED: u64 = 0x9de8198aeb830010;
    pub const DEPLOY_ORDER_SUCCESS: u64 = 0xd27103965b30e239;
    pub const DEPLOY_ORDER_FAILURE: u64 = 0x3dc1e6544da16d74;
    pub const WALLET_DEAL_OPENED: u64 = 0x3c21ee282f170ee5;
    pub const WALLET_DEAL_ENDED: u64 = 0x31c44fc22d688fcd;
    pub const WALLET_PAID: u64 = 0x261ff6b55dcddbd1;
    pub const CODE_STORE_ADD: u64 = 0xdac6115a39b8ae50;
    pub const MINER_ORDER: u64 = 0xe769209310a2ab61;
    pub const ORDER_ADMIT: u64 = 0xa830c01bbbd66bbd;
    pub const PARAMS_SET_TUNING: u64 = 0x8f70c7d0046f9fe5;
    pub const PARAMS_SET_MARKET: u64 = 0x986dd11378eaff27;
    pub const PARAMS_SET_BOOK_CODE: u64 = 0xba66c5efe7c8cde8;
    pub const PARAMS_JOIN: u64 = 0xe68ad8606f402054;
    pub const TEE_ADMIT: u64 = 0x1b0106d6a917b186;
    pub const VERIFIER_CHALLENGE: u64 = 0xcef10dac7179c6b2;
    pub const VERIFIER_PREPARE_COLLATERAL: u64 = 0xcf292f9224e5d70c;
    pub const VERIFIER_VERIFY: u64 = 0x62358d14c7b359ea;
    pub const TEE_RETIRE: u64 = 0x6b9e18fe26729a8a;
    pub const TEE_DEPLOY_ANSWER: u64 = 0x2b16b7b95d95988b;
    pub const ORDER_RETIRE: u64 = 0xbe2a079e6565198f;
    pub const CODE_STORE_RETIRE: u64 = 0x79ab61ee1b3785d5;
}

pub mod status {
    pub const UNAUTHORIZED: u32 = 1001;
    pub const MALFORMED: u32 = 1002;
    pub const NOT_ACTIVE: u32 = 1003;
    pub const FULL: u32 = 1004;
    pub const NOT_READY: u32 = 1005;
    /// Books use the canon's N2/B13 status slot for an absent listing.
    pub const NOT_LISTED: u32 = NOT_READY;
    pub const CLOSED: u32 = 1006;
    pub const NOT_COVERED: u32 = 1007;
    pub const NO_CHALLENGE: u32 = 1101;
    pub const BAD_ANSWER: u32 = 1103;
    pub const VERIFY_ERROR_BASE: u32 = 1200;
    pub const NO_OFFER: u32 = 1301;
    pub const TERMS_CHANGED: u32 = 1302;
    pub const BAD_OFFER: u32 = 1303;
    pub const BAD_CERT: u32 = 1401;
    pub const NOT_EXPIRED: u32 = 1402;
    pub const HANDOVER_SENT: u32 = 1403;
    pub const BAD_HANDOVER: u32 = 1404;
    pub const BAD_BINDING: u32 = 1601;
    pub const BAD_MANIFEST: u32 = 1602;
    pub const NO_PROVIDER_EVIDENCE: u32 = 1603;
    pub const UNDERPAID: u32 = 1801;
    pub const NOT_ADMITTED: u32 = 1802;
    pub const UNKNOWN_PROVIDER: u32 = 1803;
}

pub mod cert_status {
    pub const ANSWER: u8 = 1;
    pub const PROBE: u8 = 2;
    pub const BUSY: u8 = 3;
    pub const REFUSED: u8 = 4;
    pub const FAILED: u8 = 5;
    pub const ANSWER_MALFORMED_TOOL_CALL: u8 = 6;

    pub fn is_paid(status: u8) -> bool {
        status == ANSWER || status == ANSWER_MALFORMED_TOOL_CALL
    }

    pub fn is_refusal(status: u8) -> bool {
        matches!(status, BUSY | REFUSED | FAILED)
    }
}

pub mod offer_deleted {
    pub const WITHDRAWN: u64 = 1;
    pub const EXPIRED: u64 = 2;
    pub const EXHAUSTED: u64 = 3;
    pub const DELISTED: u64 = 4;
}

pub mod event {
    pub const ROOT_BOOST_PUBLIC_KEY: &str = "tee.mining_root.boost_public_key";
    pub const BOOSTS_MIGRATION_PENDING: &str = "tee.boosts.migration_pending";
    pub const BOOSTS_MIGRATION_ACTIVATED: &str = "tee.boosts.migration_activated";
    pub const BOOSTS_MIGRATION_CANCELLED: &str = "tee.boosts.migration_cancelled";
    pub const ROOT_VOTE_FACTORY: &str = "tee.mining_root.vote_factory";
    pub const CODE_LOCKED: &str = "tee.code.locked";
    pub const ROOT_REWARD: &str = "tee.mining_root.reward";
    pub const ROOT_EPOCH: &str = "tee.mining_root.epoch";
    pub const ROOT_TAP: &str = "tee.mining_root.tap";
    pub const ROOT_SHARE: &str = "tee.mining_root.share";
    pub const ROOT_COUNTS: &str = "tee.mining_root.counts";
    pub const ROOT_LEVEL: &str = "tee.mining_root.level";
    pub const ROOT_PAID: &str = "tee.mining_root.paid";
    pub const ROOT_PROPOSAL: &str = "tee.mining_root.proposal";
    pub const ROOT_INELIGIBLE: &str = "tee.mining_root.ineligible";
    pub const ROOT_OUTDATED: &str = "tee.mining_root.outdated";
    pub const ROOT_BOOSTS_CODES: &str = "tee.mining_root.boosts_codes";
    pub const ROOT_ACTIVE_PROPOSALS: &str = "tee.mining_root.active_proposals";
    pub const MINING_VOTE_OPENED: &str = "tee.mining_vote.opened";
    pub const MINING_VOTE_VOTE: &str = "tee.mining_vote.vote";
    pub const MINING_VOTE_RETURNED: &str = "tee.mining_vote.returned";
    pub const ROOT_DECIDED: &str = "tee.mining_root.decided";
    pub const ROOT_ELIGIBILITY: &str = "tee.mining_root.eligibility";
    pub const ROOT_RETURNED: &str = "tee.mining_root.returned";
    pub const BOOSTS_VOTE: &str = "tee.boosts.vote";
    pub const BOOSTS_VOTE_RETURNED: &str = "tee.boosts.vote_returned";
    pub const RELEASE_ADMITTED: &str = "tee.release.admitted";
    pub const RELEASE_ADDED: &str = "tee.release.added";
    pub const CHALLENGE: &str = "tee.challenge";
    pub const VERIFY_RESULT: &str = "tee.verify.result";
    pub const MODULE_ACTIVE: &str = "tee.module.active";
    pub const MACHINE: &str = "tee.machine";
    pub const RELEASE_RETIRING: &str = "tee.release.retiring";
    pub const REGISTRATION: &str = "tee.registration";
    pub const BOOK_CREATED: &str = "tee.book.created";
    pub const BOOSTS_CREATED: &str = "tee.boosts.created";
    pub const BOOSTS_COUNTERS: &str = "tee.boosts.counters";
    pub const BOOSTS_CREDITED: &str = "tee.boosts.credited";
    pub const BOOSTS_LEVEL: &str = "tee.boosts.level";
    pub const BOOSTS_PAID: &str = "tee.boosts.paid";
    pub const BOOSTS_NACKL: &str = "tee.boosts.nackl";
    pub const BOOSTS_WITHDRAWN: &str = "tee.boosts.withdrawn";
    pub const BOOSTS_KEY: &str = "tee.boosts.key";
    pub const BOOSTS_CLAIM: &str = "tee.boosts.claim";
    pub const BOOSTS_DROPPED: &str = "tee.boosts.dropped";
    pub const BOOSTS_SYNCED: &str = "tee.boosts.synced";
    pub const WALLET_SENT: &str = "tee.wallet.sent";
    pub const CALL_FAILED: &str = "tee.call.failed";
    pub const RECEIVED: &str = "tee.received";
    pub const WALLET_BOOSTS_DROPPED: &str = "tee.wallet.boosts_dropped";
    pub const STREAM_TOPPED_UP: &str = "tee.stream.topped_up";
    pub const OFFER_STORED: &str = "tee.offer.stored";
    /// Sandbox X11.1: a protected listing.
    pub const OFFER_PROTECTED: &str = "tee.offer.protected";
    /// Sandbox X11.1: a deploy of an extended S1.
    pub const STREAM_EXTENDED: &str = "tee.stream.extended";
    pub const OFFER_DELETED: &str = "tee.offer.deleted";
    pub const WALLET_CREATED: &str = "tee.wallet.created";
    pub const STREAM_DEPLOYED: &str = "tee.stream.deployed";
    pub const STREAM_FAILED: &str = "tee.stream.failed";
    pub const STREAM_RECLAIMED: &str = "tee.stream.reclaimed";
    pub const REQUEST_CLOSED: &str = "tee.request.closed";
    pub const STREAM_ENDED: &str = "tee.stream.ended";
    pub const STREAM_FUNDED: &str = "tee.stream.funded";
    pub const STREAM_CLOSING: &str = "tee.stream.closing";
    pub const STREAM_HANDOVER: &str = "tee.stream.handover";
    pub const STREAM_REFUNDED: &str = "tee.stream.refunded";
    pub const DEAL_ENDED: &str = "tee.deal.ended";
    pub const PARAMS_TUNING: &str = "tee.params.tuning";
    pub const PARAMS_MARKET: &str = "tee.params.market";
    pub const PARAMS_BOOK_CODE: &str = "tee.params.book_code";
}

pub const CONTEXT_DOMAIN: &[u8] = b"tee-market/v1/context";
pub const REQUEST_DOMAIN: &[u8] = b"tee-market/v1/request";
/// G10: the endpoint-market offer domain.
pub const OFFER_DOMAIN: &[u8] = b"tee-market/v3/offer";
/// Sandbox X6: the protected offer domain.
pub const PROTECTED_OFFER_DOMAIN: &[u8] = b"tee-market/v3/tee-offer";
pub const HANDOVER_DOMAIN: &[u8] = b"tee-market/v1/handover";
pub const OWNER_BINDING_DOMAIN: &[u8] = b"tee-miner/v1/owner-binding";
pub const CHALLENGE_DOMAIN: &[u8] = b"tee-verifier/v1/challenge";

pub fn context_preimage(stream: &Address, n: u64) -> [u8; 94] {
    let mut out = [0u8; 94];
    out[..21].copy_from_slice(CONTEXT_DOMAIN);
    out[22..86].copy_from_slice(&stream.0);
    out[86..].copy_from_slice(&n.to_be_bytes());
    out
}

pub fn request_preimage(stream: &Address) -> [u8; 86] {
    let mut out = [0u8; 86];
    out[..21].copy_from_slice(REQUEST_DOMAIN);
    out[22..].copy_from_slice(&stream.0);
    out
}

/// Market G10: the v3 offer preimage over the exact canonical endpoint, whose
/// signature authorizes the exact slot increment, frozen backing, expiry and
/// earned Boost interval.
#[allow(clippy::too_many_arguments)]
pub fn offer_preimage_with_boost(
    book: &Address,
    wallet_pubkey: &PublicKey,
    offer: &Offer,
    expires_at: u64,
    add_slots: u32,
    slot_backing: u128,
    boost_previous_signed_at: u64,
    boost_through: u64,
    signed_at: u64,
) -> Option<alloc::vec::Vec<u8>> {
    if !canonical_endpoint(&offer.provider) {
        return None;
    }
    let mut out = alloc::vec::Vec::with_capacity(188 + offer.provider.len());
    out.extend_from_slice(OFFER_DOMAIN);
    out.push(0);
    out.extend_from_slice(&book.0);
    out.extend_from_slice(wallet_pubkey);
    out.extend_from_slice(&offer.prices.input.to_be_bytes());
    out.extend_from_slice(&offer.prices.cached.to_be_bytes());
    out.extend_from_slice(&offer.prices.output.to_be_bytes());
    out.push(u8::try_from(offer.provider.len()).ok()?);
    out.extend_from_slice(&offer.provider);
    out.extend_from_slice(&offer.context_length.to_be_bytes());
    out.extend_from_slice(&add_slots.to_be_bytes());
    out.extend_from_slice(&slot_backing.to_be_bytes());
    out.extend_from_slice(&expires_at.to_be_bytes());
    out.extend_from_slice(&boost_previous_signed_at.to_be_bytes());
    out.extend_from_slice(&boost_through.to_be_bytes());
    out.extend_from_slice(&signed_at.to_be_bytes());
    Some(out)
}

/// Sandbox X6, G10: the protected offer preimage, the v3 preimage under
/// `tee-market/v3/tee-offer` with the X6.1 suffix `tee_profile_sha256` and
/// `offer_evidence_sha256`.
pub fn protected_offer_preimage(args: &SellArgs, book: &Address) -> Option<alloc::vec::Vec<u8>> {
    let p = args.protected.as_ref()?.protected;
    let ordinary = offer_preimage_with_boost(
        book,
        &args.wallet_pubkey,
        &args.offer,
        args.expires_at,
        args.add_slots,
        args.slot_backing,
        args.boost_previous_signed_at,
        args.boost_through,
        args.signed_at,
    )?;
    let mut out = alloc::vec::Vec::with_capacity(ordinary.len() + 68);
    out.extend_from_slice(PROTECTED_OFFER_DOMAIN);
    out.extend_from_slice(&ordinary[OFFER_DOMAIN.len()..]);
    out.extend_from_slice(&p.tee_profile_sha256);
    out.extend_from_slice(&p.offer_evidence_sha256);
    Some(out)
}

pub fn handover_preimage(
    stream: &Address,
    enc: &PublicKey,
    ciphertext: &[u8],
) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec::Vec::with_capacity(HANDOVER_DOMAIN.len() + 1 + 96 + ciphertext.len());
    out.extend_from_slice(HANDOVER_DOMAIN);
    out.push(0);
    out.extend_from_slice(&stream.0);
    out.extend_from_slice(enc);
    out.extend_from_slice(ciphertext);
    out
}

pub fn challenge_preimage(
    verifier: &Address,
    caller: &Address,
    block_rand: &[u8; 32],
    counter: u64,
) -> [u8; 194] {
    let mut out = [0u8; 194];
    out[..25].copy_from_slice(CHALLENGE_DOMAIN);
    out[26..90].copy_from_slice(&verifier.0);
    out[90..154].copy_from_slice(&caller.0);
    out[154..186].copy_from_slice(block_rand);
    out[186..194].copy_from_slice(&counter.to_be_bytes());
    out
}
