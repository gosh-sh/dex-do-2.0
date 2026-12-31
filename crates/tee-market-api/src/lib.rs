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
pub mod provider_funding;
pub mod rates;
pub mod rewards;
pub use rates::*;
pub use rewards::*;
pub mod types;

pub use codec::{Decode, DecodeError, Encode, Reader};
pub use types::*;

pub const CHALLENGE_LIFETIME_S: u64 = 600;
pub const REGISTRATION_LIFETIME_S: u64 = 86_400;
pub const PRICE_UNIT_TOKENS: u128 = 1_000_000;
/// Native AVM 1.2 fee unit in transferable SHELL base units. Storage rent
/// and transferred commercial amounts retain their original base-unit price.
pub const FEE_UNIT: u128 = 1_000_000_000;
/// Native account creation, paid once by AVM on a successful initialization.
pub const INIT_FEE: u128 = 10 * FEE_UNIT;
/// Native callback charge, independent of receiver FUEL reserve.
pub const CALLBACK_FEE: u128 = FEE_UNIT;
/// Native delivery charge for a chargeable route; AVM selects the route.
pub const DELIVERY_FEE: u128 = FEE_UNIT;
/// Shared contract call tariff: 0.01 SHELL.
pub const CALL_FEE: u128 = 10_000_000;
/// Standard attachment and minimum for storing verified collateral: 100 SHELL including `CALL_FEE`.
/// An active cache hit requires only `CALL_FEE`.
pub const VERIFIER_PREPARE_VALUE: u128 = 100_000_000_000;
/// Fixed verifier cache header, before certificate entries.
pub const VERIFIER_CACHE_HEADER_BYTES: usize = 44;
/// Initial Stream rent funding horizon, not a lifecycle timeout.
pub const STREAM_RENT_RESERVE_S: u64 = 4_800;
/// G8 fixed storage rate at this native profile, measured with three rows,
/// 255-byte endpoint, both X11 extensions and final close without handover.
/// Keep the existing conservative 1382 + 59 byte reserve even though fresh
/// Stream terms are now smaller; do not lower the initial rent funding.
pub const RENT_BYTES: u128 = 1_441;
pub const RENT_FEE: u128 = (RENT_BYTES + STREAM_EXTRA_RENT_BYTES) * STREAM_RENT_RESERVE_S as u128;
/// G8: one outgoing payment, its FUEL reserve plus the delivery fee.
pub const PAYOUT_FEE: u128 = ROUTE;
/// Length of the small mining epoch: a stream reports each epoch's paid totals
/// to the seller's Boosts once.
pub const MINING_EPOCH_S: u64 = 300;

/// The small mining epoch that contains `now`.
pub fn mining_epoch(now: u64) -> u32 {
    u32::try_from(now / MINING_EPOCH_S).unwrap_or(u32::MAX)
}
pub const BOOK_START: u128 = ACCOUNT_START + DEPLOY_COST; // P7: ACCOUNT_START after its deploy
/// Fixed funding for one chargeable route under the pinned profile, including
/// the receiver FUEL reserve and the AVM 1.2 delivery fee.
pub const ROUTE: u128 = WALLET_RECEIVER_FUEL + DELIVERY_FEE;
/// Receiver reserve for Stream creation/funding; measured ordinary init and fund.
pub const STREAM_DEPLOY_FUEL: u128 = FEE_UNIT;
pub const STREAM_DEPLOY_ROUTE: u128 = STREAM_DEPLOY_FUEL + DELIVERY_FEE;
pub const STREAM_FUND_FUEL: u128 = 2 * FEE_UNIT;
pub const STREAM_FUND_ROUTE: u128 = STREAM_FUND_FUEL + DELIVERY_FEE;
/// The Stream publishes two funded wallet-opened notices at initialization.
pub const STREAM_OPENING_ROUTES: u128 = 2 * ROUTE;
/// Book end-notice reserve for bounded BK12 history/index updates.
/// Measured legal physical maximum below one SHELL; two reserve headroom.
pub const BOOK_ENDED_FUEL: u128 = 2 * FEE_UNIT;
pub const BOOK_ENDED_ROUTE: u128 = BOOK_ENDED_FUEL + DELIVERY_FEE;
/// Caller-funded native Book operation reserves, distinct from its tariff and
/// all offer backing / purchase principal. Unused value is operating balance.
pub const BOOK_SELL_NATIVE: u128 = 3 * ROUTE;
pub const BOOK_WITHDRAW_NATIVE: u128 = 2 * ROUTE;
pub const BOOK_ORDER_NATIVE: u128 = ROUTE;
/// Reserve the possible asynchronous return independently from top-up principal.
pub const STREAM_FUND_RETURN_FUNDING: u128 = PAYOUT_FEE;
pub const BOOK_NEXT_NATIVE: u128 = STREAM_FUND_ROUTE + STREAM_FUND_RETURN_FUNDING;
pub const BOOK_RECLAIM_NATIVE: u128 = 2 * PAYOUT_FEE;
/// Total attached Book overhead, not part of the commercial value forwarded.
pub fn book_call_funding(method_id: u64) -> u128 {
    let native = match method_id {
        method::MARKET_SELL => BOOK_SELL_NATIVE,
        method::MARKET_WITHDRAW => BOOK_WITHDRAW_NATIVE,
        method::MARKET_ORDER => BOOK_ORDER_NATIVE,
        method::MARKET_NEXT => BOOK_NEXT_NATIVE,
        method::MARKET_RECLAIM => BOOK_RECLAIM_NATIVE,
        method::BOOK_ELIGIBILITY_SYNC => ROOT_ELIGIBILITY_ROUTE,
        _ => return 0,
    };
    BOOK_FEE + native
}
pub const DEAL_NETWORK_FEE: u128 = INIT_FEE
    + CALLBACK_FEE
    + STREAM_DEPLOY_ROUTE
    + STREAM_OPENING_ROUTES
    + RENT_FEE
    + PAYOUT_FEE
    + STREAM_TERMINAL_ROUTES;
/// The request fee includes the stream's own paid-delivery route.  Boosts
/// storage and onward-message funding are paid by the seller wallet from its
/// balance when the delivery arrives, so they are not part of the deal fees.
pub const REQUEST_NETWORK_FEE: u128 = PAYOUT_FEE;
/// Minimum backing for an offer slot at the default closing and idle durations.
pub const OFFER_DEAL_FEE: u128 = DEAL_NETWORK_FEE;
/// T §4: the longest canonical provider endpoint, in ASCII bytes.
pub const MAX_PROVIDER: usize = 255;

/// The owner-wallet commands whose successful result needs the W1 nonce even
/// when the native message has no callback request. Wallet appends the nonce
/// after the existing ABI bytes body, leaving the original signed input intact.
pub fn nonce_stamped_boosts_command(method_id: u64) -> bool {
    matches!(
        method_id,
        method::BOOSTS_WITHDRAW
            | method::BOOSTS_MIGRATION_SET
            | method::BOOSTS_MIGRATION_FUND
            | method::BOOSTS_MIGRATION_CANCEL
    )
}

pub const CERT_PREIMAGE_LEN: usize = 113; // minimum TMU5 preimage (no usage lines)
pub const CERT_SIGNATURE_LEN: usize = 64;
pub const CERT_LEN: usize = CERT_PREIMAGE_LEN + CERT_SIGNATURE_LEN;
pub const DEPLOY_CERT_PREIMAGE_LEN: usize = 156;
pub const RECEIVE_BODY: [u8; 6] = [2, 0, 0, 0, b'{', b'}'];
pub const DEPLOY_CERT_LEN: usize = DEPLOY_CERT_PREIMAGE_LEN + 64;
pub const REGISTRATION_LEN: usize = 32 + 32 + 1 + 32 + 8 + 8;
/// The module registration a module's wallet writes in front of each
/// `tee.deploy_answer` (W4, V10).
pub const MODULE_REGISTRATION_LEN: usize = 32 + 32 + 8;
pub const MODULE_REGISTRATION_V2_LEN: usize = MODULE_REGISTRATION_LEN + 32 + 8;
pub const SHELL_CURRENCY_ID: u32 = 2;
/// Serialized bytes of one Boosts work portion: level u8, amount u128,
/// provider id \[u8; 32\].
pub const BOOSTS_PORTION_BYTES: u128 = 49;
/// Serialized bytes of a priced purchase receipt.
pub const BOOSTS_RECEIPT_BYTES: u128 = 25;
/// Fixed 640-byte base storage bound for Boosts rent funding. Includes the
/// fixed state, catalog, failed attempt, vote header, epoch recording codes,
/// account overhead, credited timestamp, 98-byte effective-level tail. The wallet
/// budgets elapsed storage time using this bound plus the declared widths of
/// tracked work portions and purchase receipts.
pub const BOOSTS_RENT_BYTES: u128 = 249 + 69 + 31 + 8 + 64 + 113 + 8 + 98;
/// Fixed receiver FUEL reserve for the Boosts and mining operations, in SHELL base units.
pub const MINING_FUEL: u128 = 2 * FEE_UNIT;
/// Receiver class for a verified wallet registration (G6).
pub const VERIFIER_REPLY_FUEL: u128 = 6_700_000_000;
pub const VERIFIER_REPLY_ROUTE: u128 = VERIFIER_REPLY_FUEL + DELIVERY_FEE;
/// Receiver class for a successful or failed deployment answer.
pub const VERIFIER_DEPLOY_RESULT_FUEL: u128 = 1_500_000_000;
pub const VERIFIER_DEPLOY_RESULT_ROUTE: u128 = VERIFIER_DEPLOY_RESULT_FUEL + DELIVERY_FEE;
/// Conservative automatic daughter notification receiver class. Neither
/// the historical target address nor a V2 receipt proves its storage layout.
pub const VERIFIER_NOTIFY_FUEL: u128 = 108 * FEE_UNIT;
pub const VERIFIER_NOTIFY_FUNDING: u128 = VERIFIER_NOTIFY_FUEL + DELIVERY_FEE + CALLBACK_FEE;
/// Measured current indexed MinerOrder delivery/disposal receiver quote only.
/// Automatic senders do not have a target-storage proof and retain 108 below.
pub const MINER_ORDER_INDEXED_NOTIFY_FUEL: u128 = 1_300_000_000;
pub const MINER_ORDER_INDEXED_NOTIFY_FUNDING: u128 =
    MINER_ORDER_INDEXED_NOTIFY_FUEL + DELIVERY_FEE + CALLBACK_FEE;
/// Nitro's CodeStore notification separately funds the conservative onward MinerOrder route.
pub const CODE_STORE_DAUGHTER_FORWARD_FUNDING: u128 = VERIFIER_NOTIFY_FUNDING;
pub const VERIFIER_DELIVERY_CHAIN_FUNDING: u128 =
    VERIFIER_NOTIFY_FUNDING + CODE_STORE_DAUGHTER_FORWARD_FUNDING;
/// Conservative administration receiver classes (historical measured max 281M verifier, 108M order);
/// requalify the current maximum before a release.
pub const CODE_STORE_VERIFIER_ADMIN_FUEL: u128 = 300 * FEE_UNIT;
pub const CODE_STORE_ORDER_ADMIN_FUEL: u128 = 120 * FEE_UNIT;
/// Conservative CodeStore turnover request and automatic MinerOrder reply.
pub const MINER_ORDER_TURNOVER_FUEL: u128 = 108 * FEE_UNIT;
pub const MINER_ORDER_TURNOVER_REPLY_FUEL: u128 = 120 * FEE_UNIT;
/// Measured current indexed MinerOrder reply; not an automatic sender quote
/// without a verified target layout.
pub const MINER_ORDER_INDEXED_TURNOVER_REPLY_FUEL: u128 = 1_000_000_000;
/// Caller-selected receiver quote for ordinary current indexed buying Wallet
/// transfer{order} and delete_machine{order}, not the owner amount withdrawal
/// or unknown historical state. Native delivery/callback remain separate.
pub const MINER_ORDER_CLEANUP_FUEL: u128 = 1_000_000_000;
/// Receiver reserve for a MinerOrder change/refund/transfer (measured separately).
pub const MINER_ORDER_RECEIVE_FUEL: u128 = 1_000_000_000;
/// Ordinary Wallet receive and funded deal notification reserve.
pub const WALLET_RECEIVER_FUEL: u128 = 1_000_000_000;
/// Dedicated ordinary canonical Wallet RECEIVE of one SHELL currency.
/// Full legal owner Wallet measured 0.316096 SHELL including memory;
/// round up actual + 0.05 to the next tenth. Not a generic notification.
pub const WALLET_SIMPLE_RECEIVE_FUEL: u128 = 400_000_000;
pub const WALLET_SIMPLE_RECEIVE_ROUTE: u128 = WALLET_SIMPLE_RECEIVE_FUEL + DELIVERY_FEE;
/// Existing indexed V2 ordinary caller estimate, unchanged. Verify the
/// actual current admitted/hosting metadata and output mode; this is not a
/// universal maximum or a guarantee of any newly measured claim margin.
pub const MINER_ORDER_ORDER_ORDINARY_FUEL: u128 = 1_700_000_000;
/// Measured generic non-daughter purchase receiver quote for a qualified
/// current ordinary state. Keep the existing fallback for unquoted metadata.
pub const MINER_ORDER_ORDER_GENERIC_FUEL: u128 = 1_000_000_000;
/// Conservative fallback for a caller without a current-state execution quote;
/// not the default recurring ordinary purchase cost. Cold metadata may vary.
pub const MINER_ORDER_ORDER_FUEL: u128 = 120 * FEE_UNIT;
/// Final R7 refund: the receiver reserve and fixed native delivery fee.
/// CodeStore carries this funding with its reply, so operator withdrawals
/// between messages cannot consume the final refund's operational funding.
pub const MINER_ORDER_REFUND_FUNDING: u128 = MINER_ORDER_RECEIVE_FUEL + DELIVERY_FEE;
/// CodeStore reply route and callback plus the final R7 refund funding.
pub const MINER_ORDER_TURNOVER_REPLY_FUNDING: u128 =
    MINER_ORDER_TURNOVER_REPLY_FUEL + DELIVERY_FEE + CALLBACK_FEE + MINER_ORDER_REFUND_FUNDING;
/// Owner-signed SHELL value for R3 collection: request and callback, followed
/// by the funded reply and final refund. The Wallet's own route is additional.
pub const MINER_ORDER_COLLECT_FUNDING: u128 =
    MINER_ORDER_TURNOVER_FUEL + DELIVERY_FEE + CALLBACK_FEE + MINER_ORDER_TURNOVER_REPLY_FUNDING;
/// Funding for one paid mining route, including the delivery fee.
pub const MINING_ROUTE: u128 = MINING_FUEL + DELIVERY_FEE;
/// Fixed Boosts startup operating balance, independent of the actual Root join route.
/// Savings on the dedicated receiver reserve remain in Boosts.
pub const BOOSTS_DEPLOY_FUNDING: u128 = 26 * FEE_UNIT;
/// Funding a Wallet Init sets aside for its Boosts deploy and paid route.
pub const WALLET_BOOSTS_FUNDING: u128 = BOOSTS_DEPLOY_FUNDING + BOOSTS_INIT_ROUTE;
/// Receiver reserve for the ordinary Boosts Init and Root-to-Boosts reply.
/// The migration constructor shares the route but requires separate qualification.
pub const BOOSTS_INIT_FUEL: u128 = FEE_UNIT;
pub const BOOSTS_INIT_ROUTE: u128 = BOOSTS_INIT_FUEL + DELIVERY_FEE;
/// Measured ordinary Root tap reserve, with 0.05 SHELL margin rounded up to 0.1.
/// Independent of the business tariff.
pub const ROOT_GET_TAP_FUEL: u128 = 1_500_000_000;
pub const ROOT_GET_TAP_ROUTE: u128 = ROOT_GET_TAP_FUEL + DELIVERY_FEE;
/// Upper-bound tooling estimate for the compact claim protocol's full
/// supported shape. Actual senders and holds use root_claim_fuel/funding.
pub const ROOT_CLAIM_MAX_FUEL: u128 = 10_000_000_000;
pub const ROOT_CLAIM_MAX_ROUTE: u128 = ROOT_CLAIM_MAX_FUEL + DELIVERY_FEE;
/// Compatibility aliases for tooling, never a fixed per-epoch charge.
pub const ROOT_TAP_REWARD_FUEL: u128 = ROOT_CLAIM_MAX_FUEL;
pub const ROOT_TAP_REWARD_ROUTE: u128 = ROOT_CLAIM_MAX_ROUTE;
/// Fixed funding for one Boosts outbound: FUEL reserve plus delivery.
pub const BOOSTS_ROUTE: u128 = MINING_ROUTE;
/// Dedicated paid reserve: ordinary measured bounded batch incl. memory,
/// rounded upward to 0.1 SHELL; separate from the business attachment.
pub const BOOSTS_PAID_FUEL: u128 = 1_600_000_000;
pub const BOOSTS_PAID_ROUTE: u128 = BOOSTS_PAID_FUEL + DELIVERY_FEE;
/// Fixed tariff for the mining root's shared execution and storage (G6).
pub const ROOT_FEE: u128 = CALL_FEE;
/// Fixed attachment for each funded mining root reply or proposal reply (G6).
pub const ROOT_REPLY: u128 = ROOT_FEE;
/// Ordinary funded proposal reply: existing tariff plus actual native route.
pub const ROOT_REPLY_FUNDING: u128 = ROOT_REPLY + MINING_ROUTE;
/// Ordinary automatic Boosts credit may trigger an actual epoch roll.
/// Its native reserve is separate from other mining routes and custody.
pub const BOOSTS_CREDIT_FUEL: u128 = 1_600_000_000;
pub const BOOSTS_CREDIT_ROUTE: u128 = BOOSTS_CREDIT_FUEL + DELIVERY_FEE;
/// A verified Root NACKL reply can also roll two due accepted work epochs.
pub const BOOSTS_NACKL_FUEL: u128 = 1_500_000_000;
pub const BOOSTS_NACKL_ROUTE: u128 = BOOSTS_NACKL_FUEL + DELIVERY_FEE;
pub const ROOT_CREDIT_REPLY_FUNDING: u128 = ROOT_REPLY + BOOSTS_NACKL_ROUTE;
/// Legacy Root idle replies retain the ordinary credit receiver class.
pub const ROOT_IDLE_REPLY_FUNDING: u128 = ROOT_REPLY + BOOSTS_CREDIT_ROUTE;
pub const ROOT_CLAIM_MAX_FUNDING: u128 =
    ROOT_CLAIM_MAX_ROUTE + CALLBACK_FEE + ROOT_CREDIT_REPLY_FUNDING;
/// Compatibility alias: maximum estimate, not the actual protected hold.
pub const ROOT_CLAIM_FUNDING: u128 = ROOT_CLAIM_MAX_FUNDING;

/// Measured compact claim fallback quote components in native base units.
pub const ROOT_CLAIM_BASE_FUEL: u128 = 3_300_000_000;
/// Actual send only, after an authenticated Root epoch-prepared event.
/// Admission/custody always protects the full fallback quote.
pub const ROOT_CLAIM_READY_BASE_FUEL: u128 = 1_600_000_000;
/// Minimum nonempty prepared-claim receiver reserve. Larger shape quotes are unchanged.
pub const ROOT_CLAIM_READY_MIN_FUEL: u128 = 1_600_000_000;
pub const ROOT_CLAIM_PORTION_FUEL: u128 = 2_400_000;
pub const ROOT_CLAIM_LEVEL_FUEL: u128 = 43_000_000;
pub const ROOT_CLAIM_READY_PORTION_FUEL: u128 = 3_000_000;
pub const ROOT_CLAIM_READY_LEVEL_FUEL: u128 = 45_000_000;

/// Root compact claim receiver reserve for actual accepted portions and
/// distinct recorded levels. Integer base units; round up to 0.1 SHELL.
pub const fn root_claim_fuel(portions: usize, levels: u32) -> u128 {
    if portions == 0 {
        return 0;
    }
    rounded_claim_fuel(
        ROOT_CLAIM_BASE_FUEL,
        ROOT_CLAIM_PORTION_FUEL,
        ROOT_CLAIM_LEVEL_FUEL,
        portions,
        levels,
    )
}

pub const fn root_claim_ready_fuel(portions: usize, levels: u32) -> u128 {
    if portions == 0 {
        return 0;
    }
    let fuel = rounded_claim_fuel(
        ROOT_CLAIM_READY_BASE_FUEL,
        ROOT_CLAIM_READY_PORTION_FUEL,
        ROOT_CLAIM_READY_LEVEL_FUEL,
        portions,
        levels,
    );
    if fuel < ROOT_CLAIM_READY_MIN_FUEL {
        ROOT_CLAIM_READY_MIN_FUEL
    } else {
        fuel
    }
}

const fn rounded_claim_fuel(
    base: u128,
    portion_fuel: u128,
    level_fuel: u128,
    portions: usize,
    levels: u32,
) -> u128 {
    let raw = base + portion_fuel * portions as u128 + level_fuel * levels as u128;
    raw.div_ceil(FEE_UNIT / 10) * (FEE_UNIT / 10)
}

/// Full protected native liability of one occupied epoch, including the
/// actual Root receiver, delivery/callback and funded NACKL answer.
pub const fn root_claim_funding(portions: usize, levels: u32) -> u128 {
    if portions == 0 {
        0
    } else {
        root_claim_fuel(portions, levels) + DELIVERY_FEE + CALLBACK_FEE + ROOT_CREDIT_REPLY_FUNDING
    }
}
const _: () = assert!(
    ROOT_CLAIM_MAX_FUEL == root_claim_fuel(MAX_CLAIM_PORTIONS, mamaboard::MAMABOARD_LEVELS as u32)
);
pub const ROOT_IDLE_FUEL: u128 = 2 * FEE_UNIT;
pub const ROOT_IDLE_ROUTE: u128 = ROOT_IDLE_FUEL + DELIVERY_FEE;
pub const BOOSTS_IDLE_FUNDING: u128 = ROOT_IDLE_ROUTE + ROOT_IDLE_REPLY_FUNDING;
/// Fresh provider mode clips idle intervals locally; no Root idle roundtrip.
pub const BOOSTS_PROVIDER_IDLE_FUNDING: u128 = 0;
/// Provisional eligibility request for measured ordinary lists (up to 256 windows).
pub const ROOT_ELIGIBILITY_FUEL: u128 = 4 * FEE_UNIT;
pub const ROOT_ELIGIBILITY_ROUTE: u128 = ROOT_ELIGIBILITY_FUEL + DELIVERY_FEE;
/// Book-side sync receiver (53.823 SHELL measured on full legal history).
/// Separate from the downstream Root list request reserve.
pub const BOOK_ELIGIBILITY_SYNC_FUEL: u128 = 64 * FEE_UNIT;
/// Measured page receiver reserve: 56.176037 SHELL at full legal history rollover.
/// Conservative candidate; combined maximum retained-state shape remains unqualified.
pub const BOOK_ELIGIBILITY_PAGE_FUEL: u128 = 64 * FEE_UNIT;
pub const BOOK_ELIGIBILITY_PAGE_ROUTE: u128 = BOOK_ELIGIBILITY_PAGE_FUEL + DELIVERY_FEE;
pub const BOOK_ELIGIBILITY_PAGE_FUNDING: u128 = ROOT_REPLY + BOOK_ELIGIBILITY_PAGE_ROUTE;
/// Native AVM outbound limit: Root emits one message per 64-window page.
/// This is a framing bound, not a compute qualification for all 1024 pages.
pub const MAX_ELIGIBILITY_PAGES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EligibilitySyncQuote {
    pub page_count: usize,
    /// Value forwarded to Root separately from Book's own overhead.
    pub page_funding: u128,
    pub book_overhead: u128,
    /// Total attached to Book; receiver FUEL and callback are not attachment.
    pub total: u128,
    pub receiver_fuel: u128,
}

pub fn eligibility_page_count(window_count: usize) -> Option<usize> {
    let pages = window_count.div_ceil(ELIGIBILITY_PAGE as usize).max(1);
    (pages <= MAX_ELIGIBILITY_PAGES).then_some(pages)
}

/// Whole prepaid pages are explicit in the amount; excess whole pages may
/// remain as native recipient funding if the observed list shrinks.
pub fn eligibility_prepaid_pages(forwarded: u128) -> Option<usize> {
    if !forwarded.is_multiple_of(BOOK_ELIGIBILITY_PAGE_FUNDING) {
        return None;
    }
    let pages = usize::try_from(forwarded / BOOK_ELIGIBILITY_PAGE_FUNDING).ok()?;
    (pages != 0 && pages <= MAX_ELIGIBILITY_PAGES).then_some(pages)
}

/// Quote from the currently observed Root list; Root validates its actual
/// page count at execution, so callers may have to requote if it grows.
pub fn eligibility_sync_quote(window_count: usize) -> Option<EligibilitySyncQuote> {
    let page_count = eligibility_page_count(window_count)?;
    let page_funding = BOOK_ELIGIBILITY_PAGE_FUNDING.checked_mul(page_count as u128)?;
    let book_overhead = book_call_funding(method::BOOK_ELIGIBILITY_SYNC);
    Some(EligibilitySyncQuote {
        page_count,
        page_funding,
        book_overhead,
        total: page_funding.checked_add(book_overhead)?,
        receiver_fuel: BOOK_ELIGIBILITY_SYNC_FUEL,
    })
}

pub const BOOSTS_MEMBERSHIP_FUNDING: u128 = ROOT_LEVEL_TRANSITION_ROUTE + ROOT_FEE + CALLBACK_FEE;
pub const BOOSTS_VOTE_FUNDING: u128 = MINING_ROUTE + ROOT_REPLY_FUNDING + CALLBACK_FEE;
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
/// Separate native funding plus the existing 0.03 SHELL business attachment.
/// A purchase may need both queued membership directions.
pub const BOOSTS_BUY_ATTACHMENT: u128 =
    BOOSTS_BUY_FUNDING + 2 * (ROOT_LEVEL_TRANSITION_ROUTE + CALLBACK_FEE);
/// Forward only the existing business attachment and immediate Root tap route.
/// The seller funds the Boosts working balance separately; recorded claim
/// liabilities remain reserved in Boosts and are not re-funded on every report.
pub const BOOSTS_PAID_ATTACHMENT: u128 = BOOSTS_ROOT_FUNDING + ROOT_GET_TAP_ROUTE;
/// What one stream → seller wallet work delivery costs the stream.  The
/// wallet-to-Boosts leg is funded by the seller's own balance and the paid
/// body carries no SHELL, so the deal pays only this cross-DApp route fee.
pub const STREAM_REPORT_COST: u128 = ROUTE;
/// The same per-epoch delivery cost under its economic name (G8 `work_fee`).
pub const WORK_DELIVERY_COST: u128 = STREAM_REPORT_COST;
/// What a final close spends on routes: the last work delivery, both
/// `wallet.deal_ended` notifications and `market.ended` to the book, whose
/// FUEL reserve AVM debits also within the book's DApp (G6, S5).
pub const STREAM_TERMINAL_ROUTES: u128 = STREAM_REPORT_COST + 2 * ROUTE + BOOK_ENDED_ROUTE;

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
/// Internal-event class of `tee.mining_root.reward_ready`.
pub const ROOT_REWARD_READY_CLASS: u64 = 0x6e25_db44_694a_1c37;
/// Authoritative current recognized NACKL custody for early vote prechecks.
pub const ROOT_TOTAL_LOCKED_CLASS: u64 = 0x4463_3e96_cfa9_8e88;
/// Immutable epoch coefficient preparation proof (one ring, bounded list).
pub const ROOT_EPOCH_PREPARED_CLASS: u64 = 0x0a71_9e35_9a85_7f10;
/// Internal-event class of `tee.mining_root.boost_public_key`.
pub const BOOST_PUBLIC_KEY_EVENT_CLASS: u64 = 0xc202_bee0_4848_8dd0;

pub const DEAL_BUYER: u8 = 0;
pub const DEAL_SELLER: u8 = 1;

pub const WALLET_KEY_OFFSET: u32 = 1 + <Shared as codec::Fixed>::LEN as u32;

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
    pub const ROOT_ACTIVATE_MARKET: u64 = 0x8c0dd0c8819e0096;
    pub const BOOSTS_MIGRATION_CHECK_KEY: u64 = 0xc3ccd60208b07279;
    pub const BOOSTS_MIGRATION_SET: u64 = 0xc7bc6638428155a8;
    pub const BOOSTS_MIGRATION_FUND: u64 = 0x05384b9b50275e69;
    pub const BOOSTS_MIGRATION_CANCEL: u64 = 0x6eb1c2af43e7addc;
    pub const BOOSTS_PROPOSE: u64 = 0x1fccba897572a46a;
    pub const BOOSTS_INITIAL_VOTE: u64 = 0xc00c3b1bc26e654f;
    pub const ROOT_GET_TAP: u64 = 0xabb3d9ec021533a2;
    pub const ROOT_TAP_REWARD: u64 = 0x98ee5c0e23a1ca34;
    pub const ROOT_PREPARE_EPOCH: u64 = 0x64e43bdf442a209d;
    pub const ROOT_VOTE_POPULATION: u64 = 0x301dd5924796ba83;
    pub const ROOT_PROPOSE: u64 = 0x029390aac51de4c2;
    pub const ROOT_VOTE_DECIDED: u64 = 0x80f5dcb0cad670b1;
    pub const ROOT_VOTE_EARLY_DECIDED: u64 = 0xd96bd4f31fd877b8;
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
    pub const ROOT_INITIAL_JOIN: u64 = 0xf91325413833f433;
    pub const BOOSTS_INITIAL_JOINED: u64 = 0x2f944576ebcf61fa;
    pub const MAMABOARD_SET_SERIES: u64 = 0x9fe0c06084fd1e6d;
    pub const BOOSTS_BUY: u64 = 0xaf480d92b19009c8;
    pub const BOOSTS_GET_REWARD: u64 = 0x4b3013a59abfa06e;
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
    /// An empty ABI `bytes` argument. No reason field or alternate close body.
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
    pub const MINER_ORDER_TRANSFER: u64 = 0x3f0a6682ef9f398a;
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
    pub const TEE_DEPLOY_ANSWER_V2: u64 = 0xfc9feaee407a65df;
    pub const MODULE_RECEIPT_TERMINAL: u64 = 0xbd45a19ca6826589;
    pub const ORDER_RETIRE: u64 = 0xbe2a079e6565198f;
    pub const CODE_STORE_RETIRE: u64 = 0x79ab61ee1b3785d5;
    pub const WALLET_INIT_MULTISIG: u64 = 0xd1bea8e1a203bee5;
    pub const WALLET_SET_OPERATIONAL_KEY: u64 = 0x1bfeaab1715e194f;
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
    pub const ROOT_REWARD_READY: &str = "tee.mining_root.reward_ready";
    pub const ROOT_TOTAL_LOCKED: &str = "tee.mining_root.total_locked";
    pub const ROOT_EPOCH_PREPARED: &str = "tee.mining_root.epoch_prepared";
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
    pub const REGISTRATION_V2: &str = "tee.registration_v2";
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
    pub const WALLET_CREATED_V2: &str = "tee.wallet.created_v2";
    pub const STREAM_DEPLOYED: &str = "tee.stream.deployed";
    pub const STREAM_RATES: &str = "tee.stream.rates";
    pub const STREAM_FAILED: &str = "tee.stream.failed";
    pub const STREAM_RECLAIMED: &str = "tee.stream.reclaimed";
    pub const REQUEST_CLOSED: &str = "tee.request.closed";
    pub const STREAM_ENDED: &str = "tee.stream.ended";
    pub const STREAM_FUNDED: &str = "tee.stream.funded";
    pub const STREAM_CLOSING: &str = "tee.stream.closing";
    pub const STREAM_EMPTY_INVOICE: &str = "tee.stream.empty_invoice";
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
pub const OFFER_DOMAIN: &[u8] = b"tee-market/v5/offer";
/// Sandbox X6: the protected offer domain.
pub const PROTECTED_OFFER_DOMAIN: &[u8] = b"tee-market/v5/tee-offer";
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

/// Market G10: the V5 offer preimage over the exact canonical endpoint, whose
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
    if !offer.rates.valid() || !canonical_endpoint(&offer.provider) || !offer.valid_text() {
        return None;
    }
    let mut out = alloc::vec::Vec::with_capacity(188 + offer.provider.len());
    out.extend_from_slice(OFFER_DOMAIN);
    out.push(0);
    out.extend_from_slice(&book.0);
    out.extend_from_slice(wallet_pubkey);
    out.extend_from_slice(&offer.rates.to_bytes());
    out.push(u8::try_from(offer.provider.len()).ok()?);
    out.extend_from_slice(&offer.provider);
    out.extend_from_slice(&add_slots.to_be_bytes());
    out.extend_from_slice(&slot_backing.to_be_bytes());
    out.extend_from_slice(&expires_at.to_be_bytes());
    out.extend_from_slice(&boost_previous_signed_at.to_be_bytes());
    out.extend_from_slice(&boost_through.to_be_bytes());
    out.extend_from_slice(&signed_at.to_be_bytes());
    Some(out)
}

/// Sandbox X6, G10: the protected offer preimage, the V5 preimage under
/// `tee-market/v5/tee-offer` with the X6.1 suffix `tee_profile_sha256` and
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

/// The fixed balance of an active market account, in SHELL base units.
pub const ACCOUNT_MINIMUM: u128 = 1_000_000_000;
/// G8: fixed opening and restoration target, separate from the active floor.
pub const ACCOUNT_START: u128 = 2_000_000_000;

/// The receiver's FUEL reserve of an ordinary market message, in SHELL base units. On success the
/// receiver keeps what its execution does not use.
pub const FUEL: u128 = 3 * FEE_UNIT;
/// The FUEL reserve of the methods in which the receiver checks one signature:
/// `tee.deploy_answer`, an empty Stream bill and a Sandbox delivery.
pub const SIGNATURE_FUEL: u128 = 12 * FEE_UNIT;
/// The FUEL reserve of the methods that check whole TEE evidence: `tee.verify` and
/// `tee.prepare_collateral`.
pub const VERIFIER_FUEL: u128 = 350 * FEE_UNIT;
/// The measured receiver reserve of a wallet's `receive`.
pub const RECEIVE_FUEL: u128 = WALLET_RECEIVER_FUEL;
/// What a new Boosts has after its native Init fee.
pub const BOOSTS_START: u128 = BOOSTS_DEPLOY_FUNDING - INIT_FEE;
/// The FUEL reserve of an external deploy: the largest Init, of a sandbox order, takes 3,381,000
/// FUEL. The network keeps the whole reserve of an external message.
pub const DEPLOY_FUEL: u128 = 4 * FEE_UNIT;
/// What the network takes from an address for the external deploy of its account.
pub const DEPLOY_COST: u128 = DEPLOY_FUEL + DELIVERY_FEE + INIT_FEE;
/// The FUEL of an external call of the arguments' size: a fixed part and a part for each byte.
pub const EXTERNAL_FUEL_BASE: u128 = 1_000_000;
pub const EXTERNAL_FUEL_PER_BYTE: u128 = 1_200;
/// The most that the network takes from a wallet for one signed call without TEE evidence, beside the
/// value: the external message of at most 833 bytes, the wallet's own message and its callback.
pub const WALLET_CALL_COST: u128 = 2 * FEE_UNIT + DELIVERY_FEE + FUEL + DELIVERY_FEE + CALLBACK_FEE;

/// The FUEL of an external `wallet.send`, measured on the Wallet's WASM at a usual and at the largest
/// body (`contracts/wallet/tests/reserves.rs`): a fixed part and a part for each byte of the arguments.
/// The Wallet copies most bodies.
pub const SEND_COPIED_BASE: u128 = 680_000;
pub const SEND_COPIED_PER_BYTE: u128 = 1_193;
/// It reads the JSON of a module's `tee.verify` and `tee.deploy_answer_v2`.
pub const SEND_JSON_BASE: u128 = 640_000;
pub const SEND_JSON_PER_BYTE: u128 = 1_386;
/// It reads the JSON of `miner.order.order` for both forms of a daughter machine's purchase.
pub const SEND_PURCHASE_BASE: u128 = 1_030_000;
pub const SEND_PURCHASE_PER_BYTE: u128 = 1_577;
/// It reads the price list of `market.sell` and `market.order`.
pub const SEND_PRICES_BASE: u128 = 490_000;
pub const SEND_PRICES_PER_BYTE: u128 = 1_658;

/// G6: the FUEL reserve of the external `wallet.send` with these arguments (without their outer length):
/// the measured need and 0.05 SHELL, rounded up to 0.1 SHELL. The network keeps the whole reserve, and a
/// message without enough of it leaves no event.
pub fn wallet_send_fuel(arguments: &[u8]) -> u128 {
    const PROOF: &[u8] = b"\"module_wallet\"";
    let method = arguments.get(64..72).and_then(|id| id.try_into().ok());
    let (base, per_byte) = match method.map(u64::from_le_bytes) {
        Some(method::TEE_DEPLOY_ANSWER_V2) => (SEND_JSON_BASE, SEND_JSON_PER_BYTE),
        // V8: only the verifier of modules takes the proof of a module's wallet.
        Some(method::VERIFIER_VERIFY) if arguments.windows(PROOF.len()).any(|at| at == PROOF) => {
            (SEND_JSON_BASE, SEND_JSON_PER_BYTE)
        }
        Some(method::MINER_ORDER) => (SEND_PURCHASE_BASE, SEND_PURCHASE_PER_BYTE),
        Some(method::MARKET_SELL | method::MARKET_ORDER) => {
            (SEND_PRICES_BASE, SEND_PRICES_PER_BYTE)
        }
        _ => (SEND_COPIED_BASE, SEND_COPIED_PER_BYTE),
    };
    (base + per_byte * arguments.len() as u128 + 50_000).div_ceil(100_000) * (FEE_UNIT / 10)
}

/// The FUEL reserve of another external call whose body has `bytes` bytes. The network keeps the whole
/// reserve.
pub fn external_fuel(bytes: usize) -> u128 {
    (EXTERNAL_FUEL_BASE + EXTERNAL_FUEL_PER_BYTE * bytes as u128).div_ceil(1_000_000) * FEE_UNIT
}

/// W1, G6: total SHELL funding of one signed send. The encoded arguments
/// exclude the outer length word, as in the external signing path.
pub fn wallet_call_cost(value: u128, fuel: u128, arguments: &[u8]) -> u128 {
    value
        .saturating_add(fuel)
        .saturating_add(DELIVERY_FEE)
        .saturating_add(CALLBACK_FEE)
        .saturating_add(DELIVERY_FEE)
        .saturating_add(wallet_send_fuel(arguments))
}

/// S1: every Stream entry reads the frozen rates, including an empty bill.
/// Each additional stored rate line costs about 0.0063 SHELL. The first line
/// is included in the ordinary reserve.
pub fn stream_fuel(id: u64, fields: &[u8], lines: usize) -> u128 {
    let table = (lines.saturating_sub(1) as u128 * FEE_UNIT).div_ceil(150);
    message_fuel(id, fields).saturating_add(table)
}

/// G6: receiver reserve from the exact W1 method and its G12 fields before ABI wrapping.
pub fn message_fuel(method_id: u64, fields: &[u8]) -> u128 {
    priced_fuel(method_id, fields).unwrap_or(FUEL)
}

// An ordinary receiver still has a measured class. Only unknown selectors use the fallback.
fn priced_fuel(method_id: u64, fields: &[u8]) -> Option<u128> {
    const SANDBOX_CLOSE: u64 = 0x7787_4df9_8dd2_4b8c;
    const SANDBOX_SWEEP: u64 = 0x9e67_9aae_e033_1b20;
    const SANDBOX_AUTHORIZE_ORDER: u64 = 0x313a_f6aa_9867_df39;
    const SANDBOX_REKEY: u64 = 0x296e_2b5f_add2_c0d1;
    const DELETE_MACHINE: u64 = 0x2e13_10d4_fd4e_3307;
    const SANDBOX_RELEASE_DAUGHTER: u64 = 0x5c73_80dc_6d5a_f49c;
    const SANDBOX_CONFIGURE: u64 = 0x24e6_b771_5295_ade7;
    const SANDBOX_ORDER: u64 = 0xa68c_99a1_1370_2f3e;
    const HOSTING_LIST: u64 = 0x87a4_4273_ba94_3476;
    const SET_HOSTING: u64 = 0xfd8a_5056_97e6_ec03;
    const WALLET_RECEIVE: u64 = 0x545c_8dab_459b_5349;
    Some(match method_id {
        method::MINER_ORDER | method::MINER_ORDER_TRANSFER | DELETE_MACHINE => {
            MINER_ORDER_ORDER_FUEL
        }
        method::STREAM_INVOICE => {
            // W4 also stamps empty bills and Sandbox deliveries with this selector.
            // The registration is still a zero placeholder at signing time.
            fields
                .get(REGISTRATION_LEN..)
                .and_then(|bytes| InvoiceList::decode(&mut Reader::new(bytes)).ok())
                .map_or(SIGNATURE_FUEL, |list| economics::invoice_fuel(&list))
        }
        // S4: one refusal certificate. Its status requires empty usage.
        method::STREAM_REFUSAL => FUEL,
        method::MARKET_ORDER => {
            // Open validates and forwards the rates. At 4300 lines the
            // Book used 32.43 SHELL for a 64 KiB order.
            FUEL + (fields.len() as u128).div_ceil(1536) * FEE_UNIT
        }
        method::MARKET_SELL => {
            // W4: key, registration, rates. Book rollover took 73.88 SHELL
            // before the long offer text (80.47 with a full body).
            let rates = fields
                .get(32 + REGISTRATION_LEN..)
                .and_then(|bytes| Rates::decode(&mut Reader::new(bytes)).ok());
            let lines = rates.map_or(0, |r| r.lines.len() as u128);
            (80 + (fields.len() as u128).div_ceil(4096) + lines.div_ceil(32)) * FEE_UNIT
        }
        method::VERIFIER_VERIFY | method::VERIFIER_PREPARE_COLLATERAL => VERIFIER_FUEL,
        method::TEE_DEPLOY_ANSWER | SANDBOX_REKEY => SIGNATURE_FUEL,
        method::TEE_DEPLOY_ANSWER_V2 => deploy_answer_fuel(fields.len()),
        // B14: the Book reads the whole terms of the failed deal.
        method::MARKET_RECLAIM => FUEL + fields.len() as u128 / 8192 * FEE_UNIT,
        // `sandbox_fuel` adds the orders that the lease authorized.
        SANDBOX_AUTHORIZE_ORDER | SANDBOX_RELEASE_DAUGHTER | SANDBOX_SWEEP | SANDBOX_CLOSE => {
            5 * FEE_UNIT
        }
        method::MARKET_WITHDRAW
        | method::RECEIVE
        | method::MARKET_NEXT
        | method::STREAM_CLOSE
        | method::VERIFIER_CHALLENGE
        | method::STREAM_HANDOVER
        | method::ORDER_ADMIT
        | SANDBOX_CONFIGURE
        | SANDBOX_ORDER
        | HOSTING_LIST
        | SET_HOSTING
        | WALLET_RECEIVE => FUEL,
        _ => return None,
    })
}

/// G6: the receiver reserve of `tee.deploy_answer_v2` with a body of `bytes`. The verifier checks the
/// hardware evidence and reads the whole body.
pub fn deploy_answer_fuel(bytes: usize) -> u128 {
    SIGNATURE_FUEL + (bytes as u128).div_ceil(1536) * FEE_UNIT
}

/// G6: the receiver reserve of `method`, a call of a sandbox Order whose lease authorized `orders`
/// orders. The Order copies and checks each stored authorization.
pub fn sandbox_fuel(method: &str, orders: usize) -> u128 {
    let (base, each) = match method {
        "sandbox.authorize_order" | "sandbox.release_daughter" | "sandbox.sweep" => {
            (5 * FEE_UNIT, 2_800_000)
        }
        "sandbox.close" => (5 * FEE_UNIT, 9_500_000),
        "sandbox.rekey" => (SIGNATURE_FUEL, 9_500_000),
        _ => (SIGNATURE_FUEL, 0),
    };
    base + orders as u128 * each
}

/// G6: the receiver reserve of `miner.order.order` after `admitted` daughter admissions, which the
/// order contract keeps.
pub fn machine_fuel(admitted: usize) -> u128 {
    MINER_ORDER_ORDER_FUEL.max(20 * FEE_UNIT + admitted as u128 * 300_000_000)
}

/// The largest costs in SHELL that were measured on AVM 1.2, with the memory of the call.
#[test]
fn the_reserves_that_follow_the_state_cover_the_measured_costs() {
    let covers = |fuel: u128, cost: f64| assert!(cost <= fuel as f64 / 1e9, "{cost} of {fuel}");
    for (bytes, cost) in [(9_879, 16.40), (10_333, 17.01), (65_536, 47.11)] {
        covers(deploy_answer_fuel(bytes), cost);
    }
    for (bytes, cost) in [
        (772, 0.67),
        (8_257, 1.59),
        (15_757, 3.07),
        (30_757, 4.71),
        (45_757, 7.36),
        (63_427, 9.53),
    ] {
        covers(
            message_fuel(method::MARKET_RECLAIM, &alloc::vec![0; bytes]),
            cost,
        );
    }
    let names = [
        "sandbox.authorize_order",
        "sandbox.release_daughter",
        "sandbox.close",
        "sandbox.sweep",
        "sandbox.rekey",
    ];
    for (orders, costs) in [
        (0, [4.03, 0.28, 0.21, 0.18, 6.81]),
        (100, [4.21, 0.41, 0.34, 0.32, 6.96]),
        (1_900, [7.21, 2.96, 2.89, 2.87, 9.64]),
        (2_000, [9.56, 4.99, 18.70, 4.90, 25.15]),
        (5_000, [17.65, 12.86, 46.96, 12.77, 53.55]),
        (10_000, [31.20, 25.39, 93.48, 25.30, 100.21]),
        (20_000, [58.31, 51.02, 187.10, 50.93, 193.82]),
    ] {
        for (name, cost) in names.iter().zip(costs) {
            covers(sandbox_fuel(name, orders), cost);
        }
    }
    covers(sandbox_fuel("sandbox.invoice", 0), 2.49);
    for (admitted, cost) in [(1, 2.18), (10, 4.60), (30, 7.70), (100, 29.10)] {
        covers(machine_fuel(admitted), cost);
    }
    for (admitted, shell) in [(0, 120), (333, 120), (340, 122), (1_000, 320)] {
        assert_eq!(machine_fuel(admitted), shell * FEE_UNIT);
    }
}

#[test]
fn wallet_methods_use_their_measured_receiver_class() {
    for (name, reserve) in [
        ("sandbox.rekey", SIGNATURE_FUEL),
        ("sandbox.authorize_order", 5 * FEE_UNIT),
        ("tee.deploy_answer", SIGNATURE_FUEL),
        ("stream.invoice", SIGNATURE_FUEL),
        ("miner.order.order", MINER_ORDER_ORDER_FUEL),
        ("miner.order.transfer", MINER_ORDER_ORDER_FUEL),
        ("miner.order.delete_machine", MINER_ORDER_ORDER_FUEL),
        ("tee.verify", VERIFIER_FUEL),
        ("tee.prepare_collateral", VERIFIER_FUEL),
        ("market.sell", 80 * FEE_UNIT),
        ("market.withdraw", FUEL),
        ("market.order", FUEL),
        ("market.next", FUEL),
        ("market.reclaim", FUEL),
        ("stream.close", FUEL),
        ("stream.refusal", FUEL),
        ("tee.challenge", FUEL),
        ("tee.stream.handover", FUEL),
        ("sandbox.sweep", 5 * FEE_UNIT),
        ("sandbox.close", 5 * FEE_UNIT),
        ("sandbox.configure", FUEL),
        ("sandbox.order", FUEL),
        ("sandbox.release_daughter", 5 * FEE_UNIT),
        ("miner.order.hosting_list", FUEL),
        ("miner.order.set_hosting", FUEL),
        ("miner.order.admit", FUEL),
        ("wallet.receive", FUEL),
        ("receive", FUEL),
    ] {
        let digest = blake3::hash(name.as_bytes());
        let id = u64::from_le_bytes(digest[..8].try_into().unwrap());
        assert_eq!(priced_fuel(id, &[]), Some(reserve), "{name}");
        assert_eq!(message_fuel(id, &[]), reserve, "{name}");
        if name == "market.order" {
            assert_eq!(message_fuel(id, &[1]), FUEL + FEE_UNIT);
        }
    }
}

// Local canonical code-approval snapshot for the provider idle proof prototype.
pub mod provider_code_approval;

// Local 60-second subreports in one existing 300-second mining packet.
pub mod provider_minutes;

/// Local minute state adds MINS marker4 + five full 64-byte totals.
pub const MINUTE_STREAM_STATE_BYTES: u128 = 324;
pub const STREAM_EXTRA_RENT_BYTES: u128 = if cfg!(feature = "provider-eligibility-prototype") {
    MINUTE_STREAM_STATE_BYTES
} else {
    0
};

pub mod provider_admission;

/// Measured AVM 1.2 Sandbox Order callback routes; 1.235 SHELL on the
/// Book referral, 2.077 SHELL on the MinerOrder daughter release.
/// Measured normal Book referral receive, including native memory and margin.
pub const SANDBOX_REFERRAL_FUEL: u128 = 2_200_000_000;
pub const SANDBOX_RELEASE_DAUGHTER_FUEL: u128 = 3 * FEE_UNIT;
pub const SANDBOX_REFERRAL_FUNDING: u128 = SANDBOX_REFERRAL_FUEL + DELIVERY_FEE + CALLBACK_FEE;
pub const SANDBOX_RELEASE_DAUGHTER_FUNDING: u128 =
    SANDBOX_RELEASE_DAUGHTER_FUEL + DELIVERY_FEE + CALLBACK_FEE;

/// Measured ordinary Root transition incl. retained epoch advances, rounded
/// upward to 0.1 SHELL, separate from the unchanged ROOT_FEE.
pub const ROOT_LEVEL_TRANSITION_FUEL: u128 = 1_000_000_000;
pub const ROOT_LEVEL_TRANSITION_ROUTE: u128 = ROOT_LEVEL_TRANSITION_FUEL + DELIVERY_FEE;

/// Dedicated Root registration receiver reserve, independent of Boosts Init/reply.
/// Measured ordinary new/retained selected Root registration, both output modes.
pub const ROOT_INITIAL_JOIN_FUEL: u128 = 1_000_000_000;
pub const ROOT_INITIAL_JOIN_ROUTE: u128 = ROOT_INITIAL_JOIN_FUEL + DELIVERY_FEE;

// Optional Wallet admin/operational-key codec; legacy v4 business state remains unchanged.
pub mod wallet_account;

/// Stable Wallet identity signatures for Nitro modules.
pub mod module_identity;
pub const MODULE_TERMINAL_FUEL: u128 = module_identity::TERMINAL_FUEL;
pub const MODULE_TERMINAL_ROUTE: u128 = module_identity::TERMINAL_ROUTE;

#[test]
fn stream_rates_and_renewal_depend_on_the_signed_shape() {
    for k in [1, 17, 441, 1000, 4000, Rates::MAX_LINES] {
        let rates = Rates {
            text_sha256: [0; 32],
            lines: (1..=k)
                .map(|bound| RateLine {
                    kind: 17,
                    size: 0,
                    variant: 0,
                    up_to: bound as u32,
                    price: 1_000_001,
                })
                .collect(),
        };
        assert!(rates.valid());
        assert_eq!(Rates::from_bytes(&rates.to_bytes()).unwrap().lines.len(), k);
        for id in [
            method::STREAM_INVOICE,
            method::STREAM_REFUSAL,
            method::STREAM_HANDOVER,
            method::STREAM_CLOSE,
            method::STREAM_FUND,
            method::RECEIVE,
        ] {
            let reserve = stream_fuel(id, &[], rates.lines.len());
            assert!(reserve >= (1_330_000_000 + k as u128 * 6_300_000));
            assert!(reserve <= message_fuel(id, &[]) + (k as u128).div_ceil(150) * FEE_UNIT);
            assert!(reserve > message_fuel(id, &[]) || k == 1);
        }
    }
    assert_eq!(MINER_ORDER_ORDER_FUEL, 120 * FEE_UNIT);
    let renewal = message_fuel(method::MARKET_SELL, &[0; 320]);
    assert_eq!(10 * renewal, 810 * FEE_UNIT);
}
