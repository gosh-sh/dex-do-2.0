#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use avm_contract_sdk::*;
use common::crypto::{sha256, verify_strict};
#[cfg(test)]
use common::json;
#[cfg(test)]
use common::patch::Records;
use common::{
    addr, amount_of, args, dapp, internal_caller, now, respond, shell, Out, Result, FUEL,
};
use sandbox_records::{sbc3, Purchase, Record, SandboxReferral};
use tee_market_api::book::RetainedBookRecord;
use tee_market_api::economics;
use tee_market_api::status;
use tee_market_api::{
    event, k1, method, offer_preimage_with_boost, protected_offer_preimage, Address, BookBoosts,
    BookInit, BookState, ClosedArgs, Encode, EndedArgs, FailedDeploy, FailedDeploys, FundArgs,
    HourBucket, HourTotals, MarketValues, OfferNotice, OrderArgs, Prices, ReclaimArgs, SellArgs,
    Seller, SellerClass, StoredOffer, StreamTerms, WithdrawArgs, BOOK_CODE_EVENT_CLASS,
    CALLBACK_FEE, PAYOUT_FEE, ROLE_BOOK, SHELL_CURRENCY_ID,
};

mod market_ring;
mod state;
use state::{OfferSummary, State};

const SHARED: u8 = 6;
/// The book's state byte bound (M B7): the AVM account data limit. A message
/// input carries the account data outside its own input cap.
pub const MAX_STATE: usize = common::MAX_STATE_BYTES;
/// Live offers (owner decision of 24.11.2026), independently of the state cap.
pub const MAX_OFFERS: usize = 2_000;
const OFFER_ROUTE: u128 = FUEL + common::DELIVERY_FEE;

/// The user calls that pay `BOOK_FEE` on top of the money they carry
/// (owner 2026-12-09: a shared contract never freezes).
fn charged(method_id: u64) -> bool {
    matches!(
        method_id,
        method::MARKET_SELL
            | method::MARKET_WITHDRAW
            | method::MARKET_ORDER
            | method::MARKET_NEXT
            | method::MARKET_RECLAIM
            | method::BOOK_ELIGIBILITY_SYNC
    )
}

/// The SHELL a message carries for its purpose: a user call's attachment
/// less `BOOK_FEE`, which stays in the Book; a call that brings less than
/// the fee is refused.
fn carried(input: &MessageInput<'_>) -> Result<u128> {
    let attached = amount_of(input.message.extra(), SHELL_CURRENCY_ID);
    if input.message.is_callback() || !charged(input.message.method_id()) {
        return Ok(attached);
    }
    attached
        .checked_sub(tee_market_api::BOOK_FEE)
        .ok_or(status::NOT_COVERED)
}
/// K1: the stream code this book deploys, the BLAKE3 of the stream's
/// `contract.wasm` and `contract.descriptor`. `.github/market-contracts.sh
/// build` fails when the built stream differs from these literals.
pub const STREAM_WASM_HASH: [u8; 32] =
    k1::hex32("eb6d5c6fd716bffe4288525179895c2f6db57a91d9716a8f2f497f7d13a8c77f");
pub const STREAM_DESCRIPTOR_HASH: [u8; 32] =
    k1::hex32("8920065d197e157bcf5f85ce74061c8aa8668c6dab38376780469366fc32edc6");

/// The stream code of `STREAM_WASM_HASH` and `STREAM_DESCRIPTOR_HASH`.
pub fn stream_code() -> tee_market_api::StreamCode {
    k1::child_code(&STREAM_WASM_HASH, &STREAM_DESCRIPTOR_HASH)
}

/// Sandbox X11: the immutable Sandbox Order package this book accepts
/// referral authorizations from, the BLAKE3 of the order's `contract.wasm`
/// and `contract.descriptor`. `.github/market-contracts.sh build` fails when
/// the built order differs from these literals.
pub const ORDER_WASM_HASH: [u8; 32] =
    k1::hex32("dc8e674662f15392cb392612d5ae5fe18610332b2eea5118db783aef46950967");
pub const ORDER_DESCRIPTOR_HASH: [u8; 32] =
    k1::hex32("fe13bba50060d6da30c842d7af357523151cd7a42ef3da380f2c62bc14ce755a");

/// Propose the fixed receiver reserve for a same-DApp send under G6.
/// AVM determines whether the route adds a delivery fee.
fn send_local(
    out: &mut Out,
    to: Address,
    method_id: u64,
    extra: Vec<CurrencyAmount>,
    body: Vec<u8>,
) {
    out.send_with_fuel(to, method_id, extra, common::abi_bytes(&body), FUEL);
}

pub struct Book;

impl Contract for Book {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, initialize(&input))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, process(&input))
    }
}

/// K1: init `ids`, owner `gosh`; `model_hash`
/// and `flags` are in the salt.
fn book_init(deploy: &avm_contract_sdk::DeployInput<'_>) -> Option<BookInit> {
    let (model_hash, flags) = k1::book_of_salt(deploy.salt())?;
    Some(BookInit {
        shared: common::k1::shared(deploy.init_data(), deploy.owner_id())?,
        model_hash,
        flags,
    })
}

fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if !input.state.is_empty() {
        return Err(status::MALFORMED);
    }
    let deploy = input.deploy().map_err(|_| status::MALFORMED)?;
    // The seller program deploys a book by an external message; any other
    // deploy is an unused copy outside the K1 place (line 14).
    let init = book_init(&deploy).ok_or(status::MALFORMED)?;
    if init.flags != 0 {
        return Err(status::MALFORMED);
    }
    if !matches!(input.caller, Caller::External(_)) {
        return Err(status::UNAUTHORIZED);
    }
    // B13: a canonical successful Init retains model_hash and flags=0 and
    // announces the Book; it sends no listing request.
    let mut out = Out::new();
    out.event(
        event::BOOK_CREATED,
        &[addr(input.destination)],
        &[
            ("flags", EventValue::U64(init.flags)),
            ("model_hash", EventValue::Data(init.model_hash.to_vec())),
        ],
    );
    let mut state = vec![ROLE_BOOK];
    BookState {
        init,
        offers: Vec::new(),
        order_counter: 0,
        fund_next: 0,
        market: None,
        boosts: BookBoosts {
            hour: now(input) / 3600,
            ..BookBoosts::default()
        },
        deploying: 0,
        failed: FailedDeploys::default(),
        retained: Vec::new(),
    }
    .encode(&mut state);
    Ok(out.finish_raw(state))
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    if input.message.is_callback() {
        return Ok(deploy_callback(input));
    }
    common::shell_only(input.message.extra())?;
    if input.message.is_deploy() {
        return Err(status::MALFORMED);
    }
    if input.state.first() != Some(&ROLE_BOOK) {
        return Err(status::MALFORMED);
    }
    let mut book = State::open(input.state)?;
    if input.required_state_output_mode == StateOutputMode::FullReplace {
        book.enable_full_replace();
    }
    let mut out = Out::new();
    let now = now(input);
    let me = addr(input.destination);
    let approved = market_ring::book_code(input, &book.init);
    if input.message.method_id() == method::CODE_UPGRADE {
        if internal_caller(input, status::UNAUTHORIZED)? != me {
            return Err(status::UNAUTHORIZED);
        }
        let intent = common::code_upgrade_intent(input)?;
        if approved != Some((intent.target_selected_code_id, intent.expected_code_hash)) {
            return Err(status::UNAUTHORIZED);
        }
        let mut output = book.finish(input, out)?;
        output.code_upgrade_intent = Some(intent);
        return Ok(output);
    }
    close_hours(&mut book.boosts, now / 3600)?;
    let incoming = carried(input)?;
    let sender = match input.caller {
        Caller::Internal(from) => Some(addr(from)),
        _ => None,
    };
    prune_one(input, &mut book, sender, now, incoming, &mut out)?;
    if matches!(
        input.message.method_id(),
        method::RECEIVE | method::MARKET_SELL
    ) {
        if let Some((index, _)) = book.find_retained(|record| {
            matches!(record, RetainedBookRecord::OfferReplay { expires_at, .. } if expires_at <= now)
        })? {
            book.remove_retained(index)?;
        }
    }
    if input.message.method_id() != method::RECEIVE {
        let body = input.message.body();
        let unauthorized = status::UNAUTHORIZED;
        let sender = internal_caller(input, unauthorized)?;
        match input.message.method_id() {
            method::MARKET_SELL => {
                let offer: SellArgs = args(body)?;
                if k1::wallet(&book.init.shared, &offer.wallet_pubkey) != sender {
                    return Err(unauthorized);
                }
                let market = market(input, &book)?;
                // B §5: keep up with the root's eligibility changes; a Book
                // that missed some still trades, without mining.
                catch_up(&mut book, input)?;
                sell(input, &mut book, sender, offer, market, now, &mut out)?
            }
            method::MARKET_WITHDRAW => {
                let withdraw: WithdrawArgs = args(body)?;
                if let Some(i) = book.find(sender, &withdraw.provider)? {
                    delete_offer(input, &mut book, i, incoming, &mut out)?;
                }
            }
            method::MARKET_ORDER => {
                let order_args = args(body)?;
                let market = market(input, &book)?;
                // B §5: keep up with the root's eligibility changes; a Book
                // that missed some still trades, without mining.
                catch_up(&mut book, input)?;
                order(input, &mut book, sender, order_args, market, now, &mut out)?
            }
            method::MARKET_NEXT => {
                let stream: Address = args(body)?;
                if stream == me || stream.dapp_id() != dapp(input) {
                    return Err(unauthorized);
                }
                let money = incoming;
                send_local(
                    &mut out,
                    stream,
                    method::STREAM_FUND,
                    shell(money),
                    FundArgs { payer: sender }.to_bytes(),
                );
            }
            method::MARKET_CLOSED => {
                let ClosedArgs {
                    n,
                    entry,
                    seller_wallet,
                    prices,
                    provider_id,
                } = args(body)?;
                authenticate_stream(input, sender)?;
                // Sandbox X7.2: the decision uses the snapshot of the
                // preceding closed hours, before this entry is added.
                let referral = match covered_record(&book, sender.account_id())? {
                    Some((
                        _,
                        RetainedBookRecord::CoveredStream {
                            beneficiary,
                            referral_bp,
                            ..
                        },
                    )) => {
                        let entitlement = referral_entitlement(
                            &book.boosts,
                            &entry,
                            seller_wallet,
                            &prices,
                            incoming,
                            referral_bp,
                        );
                        Some((beneficiary, entitlement))
                    }
                    _ => None,
                };
                out.event(
                    event::REQUEST_CLOSED,
                    &[me],
                    &[
                        ("amount", EventValue::U128(entry.amount)),
                        ("cached", EventValue::U64(entry.cached)),
                        ("code", EventValue::U64(entry.code.into())),
                        ("commission", EventValue::U128(incoming)),
                        (
                            "first_token_ms",
                            EventValue::U64(entry.first_token_ms.into()),
                        ),
                        ("generation_ms", EventValue::U64(entry.generation_ms.into())),
                        ("input", EventValue::U64(entry.input)),
                        ("n", EventValue::U64(n)),
                        ("output", EventValue::U64(entry.output)),
                        (
                            "seller_wallet",
                            EventValue::Address(common::avm(seller_wallet)),
                        ),
                        ("status", EventValue::U64(entry.status.into())),
                        ("stream", EventValue::Address(common::avm(sender))),
                    ],
                );
                // The attached SHELL is the commission; it stays in the
                // book's balance, which B10 spends. The stream reports its
                // actual seller payment and its own deal prices, so only a
                // fully paid execution enters the market benchmark.
                let mining = tee_market_api::cert_status::is_paid(entry.status)
                    && entry.amount > 0
                    && mining_eligible(&mut book, &provider_id, input)?;
                paid_request(&mut book.boosts, &entry, seller_wallet, mining)?;
                if let Some(market) = market_ring::latest(input, &book.init) {
                    top_up_shared(input, &mut book, &market, &mut out)?;
                    if let Some((beneficiary, entitlement)) = referral {
                        pay_referral(input, &book, &market, beneficiary, entitlement, &mut out)?;
                    }
                }
            }
            method::MARKET_ENDED => {
                let EndedArgs {
                    handover,
                    seller_wallet,
                } = args(body)?;
                authenticate_stream(input, sender)?;
                if let Some((index, _)) = covered_record(&book, sender.account_id())? {
                    book.remove_retained(index)?;
                }
                out.event(
                    event::STREAM_ENDED,
                    &[me],
                    &[
                        ("handover", EventValue::U64(u64::from(handover))),
                        (
                            "seller_wallet",
                            EventValue::Address(common::avm(seller_wallet)),
                        ),
                        ("stream", EventValue::Address(common::avm(sender))),
                    ],
                );
            }
            method::MARKET_RECLAIM => {
                // Owner decision of 24.11.2026: anyone may ask, since the
                // money goes only to the two wallets of the deal's terms.
                let ReclaimArgs { counter, terms } = args(body)?;
                if counter == 0
                    || counter > book.order_counter
                    || terms.model_hash != book.init.model_hash
                {
                    return Err(status::CLOSED);
                }
                let stream = k1::stream(&me, &stream_code().package_id, counter, &terms);
                let failed = book.reclaim(stream)?;
                refund_failed(&mut book, &terms, failed, me, &mut out)?;
            }
            method::MARKET_SANDBOX_REFERRAL => sandbox_referral(input, &mut book, sender)?,
            method::BOOK_ELIGIBILITY_PAGE => {
                if sender != k1::mining_root(&book.init.shared) {
                    return Err(unauthorized);
                }
                eligibility_page(input, &mut book, args(body)?)?;
            }
            method::BOOK_ELIGIBILITY_SYNC => {
                common::empty_body(body)?;
                request_eligibility(&book, incoming, &mut out)?
            }
            _ => return Err(status::MALFORMED),
        }
    } else {
        common::empty_json(input.message.body())?;
    }
    // K4: the self-call reads the same ring again at its own native snapshot.
    let upgrade_read = approved
        .filter(|(selected, _)| *selected != input.selected_code_id)
        .map(|(selected, hash)| {
            let outbound_index = out.outbound.len() as u32;
            let body = [&b"ACUG"[..], &selected, &hash, &[0; 4]].concat();
            out.send(me, method::CODE_UPGRADE, Vec::new(), body);
            EventReadEntry {
                outbound_index,
                reads: vec![InternalEventReadRequest {
                    source: common::avm(k1::parameters(&book.init.shared)),
                    event_class: BOOK_CODE_EVENT_CLASS,
                }],
            }
        });
    let mut output = book.finish(input, out)?;
    output.outbound_event_reads.extend(upgrade_read);
    Ok(output)
}

/// Sandbox X7.1 `market.sandbox_referral`: the Order of the K1 opening in the
/// body, which must be the sender, installs one one-use referral authorization
/// of this book's own market: its purchase commitment, source lease,
/// beneficiary and immutable paid end, under the one-use key
/// `SHA-256(buyer_wallet || authorization_id)`. Lease, buyer and beneficiary
/// are independent originators `id || id`, so their account ids keep them.
fn sandbox_referral(input: &MessageInput<'_>, book: &mut State<'_>, sender: Address) -> Result<()> {
    let raw =
        tee_market_api::codec::body_bytes(input.message.body()).map_err(|_| status::MALFORMED)?;
    let r = SandboxReferral::from_canonical(raw).map_err(|_| status::MALFORMED)?;
    let order_package = k1::child_code(&ORDER_WASM_HASH, &ORDER_DESCRIPTOR_HASH).package_id;
    let lease = sbc3::order_address(
        &order_package,
        &r.lease_owner,
        &r.lease_nonce,
        &r.lease_init_hash,
    );
    if sender.0 != lease {
        return Err(status::UNAUTHORIZED);
    }
    let shared = &book.init.shared;
    let context = [&shared.gosh[..], &k1::ids_bytes(&shared.ids)].concat();
    let originator = |a: &[u8; 64]| a[..32] == a[32..];
    if r.market_context_sha256 != sha256(&context)
        || !originator(&r.buyer_wallet)
        || !originator(&r.beneficiary)
    {
        return Err(status::MALFORMED);
    }
    let key = sha256(&[&r.buyer_wallet[..], &r.authorization_id].concat());
    if r.ends_at <= now(input) {
        return Err(status::CLOSED);
    }
    // Replay protection lasts until the original paid end; then every expired
    // referral record leaves at once, so both records of one notification,
    // which share its end, always leave together.
    let now = now(input);
    while let Some((n, _)) = book.find_retained(|record| match record {
        RetainedBookRecord::ReferralPurchase { ends_at, .. }
        | RetainedBookRecord::ReferralAuthorization { ends_at, .. } => ends_at <= now,
        _ => false,
    })? {
        book.remove_retained(n)?;
    }
    let installed = book.find_retained(|record| {
        matches!(record, RetainedBookRecord::ReferralAuthorization { key: k, .. } if k == key)
    })?;
    if installed.is_some() {
        return Err(status::CLOSED);
    }
    book.append_retained(RetainedBookRecord::ReferralPurchase {
        binding: sha256(&[&key[..], &r.purchase_sha256].concat()),
        lease: lease[..32].try_into().map_err(|_| status::MALFORMED)?,
        ends_at: r.ends_at,
        consumed: false,
    })?;
    book.append_retained(RetainedBookRecord::ReferralAuthorization {
        key,
        beneficiary: r.beneficiary[..32]
            .try_into()
            .map_err(|_| status::MALFORMED)?,
        ends_at: r.ends_at,
    })
}

/// Sandbox X7.1: B4 with an authorization id consumes the installed one-use
/// referral authorization once. The Book builds the Purchase from the actual
/// buyer sender, this Book, the B4 method, the native transferred value in W1
/// encoding, the suffix nonce and id, the actual native reserve and the
/// complete body hash, and compares its digest with the installed commitment;
/// the paid end must not have passed and the beneficiary, inference seller and
/// buyer wallets must be pairwise distinct.
fn consume_referral(
    input: &MessageInput<'_>,
    book: &mut State<'_>,
    buyer: Address,
    seller: Address,
    c: tee_market_api::CoveredOrder,
    market: &MarketValues,
    now: u64,
) -> Result<tee_market_api::CoveredTerms> {
    let key = sha256(&[&buyer.0[..], &c.authorization_id].concat());
    let (beneficiary, ends_at) = match book.find_retained(|record| {
        matches!(record, RetainedBookRecord::ReferralAuthorization { key: k, .. } if k == key)
    })? {
        Some((_, RetainedBookRecord::ReferralAuthorization { beneficiary, ends_at, .. })) => {
            (beneficiary, ends_at)
        }
        _ => return Err(status::UNAUTHORIZED),
    };
    let value: Vec<tee_market_api::Amount> = input
        .message
        .extra()
        .iter()
        .map(|a| tee_market_api::Amount {
            currency_id: a.currency_id,
            amount: a.amount,
        })
        .collect();
    let mut value_bytes = Vec::new();
    value.encode(&mut value_bytes);
    let purchase = Purchase {
        buyer_wallet: buyer.0,
        nonce: c.expected_w1_nonce,
        book: addr(input.destination).0,
        method: method::MARKET_ORDER,
        value: value_bytes,
        fuel_fee_shells: input.message.fuel_fee_shells(),
        body_sha256: sha256(input.message.body()),
        authorization_id: c.authorization_id,
    }
    .sha256();
    let binding = sha256(&[&key[..], &purchase].concat());
    let (n, lease) = match book.find_retained(|record| {
        matches!(record, RetainedBookRecord::ReferralPurchase { binding: b, .. } if b == binding)
    })? {
        Some((n, RetainedBookRecord::ReferralPurchase { lease, consumed: false, .. })) => (n, lease),
        Some(_) => return Err(status::CLOSED),
        None => return Err(status::UNAUTHORIZED),
    };
    if now >= ends_at {
        return Err(status::CLOSED);
    }
    let full = |id: [u8; 32]| Address([&id[..], &id[..]].concat().try_into().unwrap_or([0; 64]));
    let beneficiary = full(beneficiary);
    if beneficiary == seller || beneficiary == buyer || seller == buyer {
        return Err(status::UNAUTHORIZED);
    }
    book.replace_retained(
        n,
        RetainedBookRecord::ReferralPurchase {
            binding,
            lease,
            ends_at,
            consumed: true,
        },
    )?;
    Ok(tee_market_api::CoveredTerms {
        lease: full(lease),
        beneficiary,
        authorization_id: c.authorization_id,
        referral_bp: market.referral_bp,
        lease_ends_at: ends_at,
    })
}

fn covered_record(
    book: &State<'_>,
    account: [u8; 32],
) -> Result<Option<(usize, RetainedBookRecord)>> {
    book.find_retained(|record| {
        matches!(record, RetainedBookRecord::CoveredStream { account: a, .. } if a == account)
    })
}

/// Sandbox X7.2 at B6: a full positive G3 payment with eligible historical
/// work earns `floor(commission * referral_bp / 10000)` of actual commission.
fn referral_entitlement(
    boosts: &BookBoosts,
    e: &tee_market_api::ClosedEntry,
    seller_wallet: Address,
    prices: &Prices,
    commission: u128,
    referral_bp: u32,
) -> u128 {
    let due = economics::amount(prices, e.input, e.cached, e.output);
    if !tee_market_api::cert_status::is_paid(e.status)
        || e.amount == 0
        || due != Some(e.amount)
        || !eligible(boosts, prices)
        || !boosts.snapshot.class.has_other_than(&seller_wallet)
    {
        return 0;
    }
    let bp = u128::from(referral_bp);
    commission / 10_000 * bp + commission % 10_000 * bp / 10_000
}

/// Sandbox X7.2, B9: an authenticated full-payment B6 pays the fixed
/// beneficiary directly, capped by free surplus after protected balances,
/// B10, `book_keep` and the actual payout route. No payment receipt is stored.
fn pay_referral(
    input: &MessageInput<'_>,
    book: &State<'_>,
    market: &MarketValues,
    beneficiary: [u8; 32],
    entitlement: u128,
    out: &mut Out,
) -> Result<()> {
    if entitlement == 0 {
        return Ok(());
    }
    let surplus = free(input, book, 0).saturating_sub(u128::from(market.book_keep) + PAYOUT_FEE);
    let amount = entitlement.min(surplus);
    if amount == 0 {
        return Ok(());
    }
    out.send_with_fuel(
        Address::new(beneficiary, beneficiary),
        method::RECEIVE,
        shell(amount),
        tee_market_api::RECEIVE_BODY.to_vec(),
        FUEL,
    );
    Ok(())
}

/// Complete snapshots are used by native fixtures only. Runtime calls use
/// `State` and never decode or re-encode the offer collection.
#[cfg(test)]
fn decode(raw: &[u8]) -> Result<(BookState, Records<[u8; 64]>)> {
    use tee_market_api::Decode;
    if raw.first() != Some(&ROLE_BOOK) {
        return Err(status::MALFORMED);
    }
    let book = BookState::from_bytes(&raw[1..]).map_err(|_| status::MALFORMED)?;
    let records = encode(&book).1;
    Ok((book, records))
}

#[cfg(test)]
pub fn encode(book: &BookState) -> (Vec<u8>, Records<[u8; 64]>) {
    let mut raw = vec![ROLE_BOOK];
    book.encode(&mut raw);
    let start = 1 + tee_market_api::book::HEADER_LEN;
    let mut offers: Vec<_> = book.offers.iter().collect();
    offers.sort_unstable_by_key(|o| o.seller_wallet);
    let at = offers
        .iter()
        .enumerate()
        .map(|(n, o)| {
            (
                o.seller_wallet.0,
                start + n * tee_market_api::book::OFFER_LEN,
            )
        })
        .collect();
    (
        raw,
        Records {
            start,
            end: start + offers.len() * tee_market_api::book::OFFER_LEN,
            at,
        },
    )
}

fn add_totals(a: &mut HourTotals, b: &HourTotals) -> Result<()> {
    *a = HourTotals {
        u: a.u.checked_add(b.u).ok_or(status::MALFORMED)?,
        c: a.c.checked_add(b.c).ok_or(status::MALFORMED)?,
        o: a.o.checked_add(b.o).ok_or(status::MALFORMED)?,
        k: a.k.checked_add(b.k).ok_or(status::MALFORMED)?,
        class: a.class.union(b.class),
    };
    Ok(())
}

/// Prices are SHELL per million tokens. Keep the numerator in that unit
/// until checking payment coverage or comparing two tariffs.
fn price_numerator(u: u128, c: u128, o: u128, p: &Prices) -> Option<u128> {
    u.checked_mul(p.input.into())?
        .checked_add(c.checked_mul(p.cached.into())?)?
        .checked_add(o.checked_mul(p.output.into())?)
}

/// Lazily materialize S[hour-1]. Empty skipped hours need no stored bucket.
fn close_hours(s: &mut BookBoosts, hour: u64) -> Result<()> {
    if hour <= s.hour {
        return Ok(());
    }
    if s.current.k > 0 && hour - s.hour <= 24 {
        s.buckets.push(HourBucket {
            hour: s.hour,
            totals: s.current,
        });
    }
    s.buckets.retain(|b| hour - b.hour <= 24);
    s.snapshot = HourTotals::default();
    for b in &s.buckets {
        add_totals(&mut s.snapshot, &b.totals)?;
    }
    s.current = HourTotals::default();
    s.hour = hour;
    Ok(())
}

/// B §5: applies the root's eligibility changes the message's ring read
/// shows, in order, and tells whether the records then hold every change.
/// A missed change marks them stale until someone pays for the list
/// (`book.eligibility_sync`); the Book never spends its own SHELL on it.
fn catch_up(book: &mut State, input: &MessageInput<'_>) -> Result<bool> {
    let Some(mut sync) = eligibility_sync(book)? else {
        return Ok(false);
    };
    if sync.stale || sync.reading.is_some() {
        return Ok(false);
    }
    let Some(changes) = market_ring::eligibility(input, &book.init) else {
        return Ok(false);
    };
    let epoch = reward_epoch(input);
    for (seq, w) in changes {
        if seq <= sync.seq {
            continue;
        }
        if seq != sync.seq + 1 {
            sync.stale = true;
            put_sync(book, sync)?;
            return Ok(false);
        }
        apply_window(book, w, epoch)?;
        sync.seq = seq;
    }
    put_sync(book, sync)?;
    Ok(true)
}

/// B §5: whether the provider is eligible for mining at the current epoch.
/// Owner 2026-12-09: a Book whose records miss a root change still trades,
/// but no deal counts for mining until someone pays for the list
/// (`book.eligibility_sync`).
fn mining_eligible(
    book: &mut State,
    provider_id: &[u8; 32],
    input: &MessageInput<'_>,
) -> Result<bool> {
    if !catch_up(book, input)? {
        return Ok(false);
    }
    let epoch = reward_epoch(input);
    Ok(book
        .find_retained(|r| {
            matches!(r, RetainedBookRecord::MiningEligibility { endpoint, .. } if endpoint == *provider_id)
        })?
        .is_some_and(|(_, r)| match r {
            RetainedBookRecord::MiningEligibility {
                endpoint,
                admitted_epoch,
                removed_epoch,
            } => tee_market_api::EligibilityWindow {
                endpoint,
                admitted_epoch,
                removed_epoch,
            }
            .eligible(epoch),
            _ => false,
        }))
}

fn reward_epoch(input: &MessageInput<'_>) -> u64 {
    let seq = u64::from(input.context.block_seq_no);
    seq - seq % tee_market_api::REWARD_EPOCH_BLOCKS
}

#[derive(Clone, Copy)]
struct Sync {
    seq: u64,
    stale: bool,
    reading: Option<u64>,
    next: u32,
}

fn eligibility_sync(book: &State) -> Result<Option<Sync>> {
    Ok(book
        .find_retained(|r| matches!(r, RetainedBookRecord::EligibilitySync { .. }))?
        .and_then(|(_, r)| match r {
            RetainedBookRecord::EligibilitySync {
                seq,
                stale,
                reading,
                next,
            } => Some(Sync {
                seq,
                stale,
                reading,
                next,
            }),
            _ => None,
        }))
}

fn put_sync(book: &mut State, s: Sync) -> Result<()> {
    let record = RetainedBookRecord::EligibilitySync {
        seq: s.seq,
        stale: s.stale,
        reading: s.reading,
        next: s.next,
    };
    match book.find_retained(|r| matches!(r, RetainedBookRecord::EligibilitySync { .. }))? {
        Some((i, _)) => book.replace_retained(i, record),
        None => book.append_retained(record),
    }
}

/// B §5 `book.eligibility_sync`: anyone, usually a seller whose deals should
/// count, pays for the root's whole list. The Book keeps `BOOK_FEE`, which
/// pays its forwarding route, and forwards the rest to the root, which
/// refuses a request that does not pay every page; the Book's own balance
/// pays nothing.
fn request_eligibility(book: &State, forward: u128, out: &mut Out) -> Result<()> {
    if forward < tee_market_api::ROOT_REPLY {
        return Err(status::NOT_COVERED);
    }
    out.send_with_fuel(
        k1::mining_root(&book.init.shared),
        method::ROOT_ELIGIBILITY_LIST,
        shell(forward),
        tee_market_api::EligibilityList {
            model_hash: book.init.model_hash,
            flags: book.init.flags,
        }
        .to_body(),
        tee_market_api::MINING_FUEL,
    );
    Ok(())
}

/// Keep continuous coverage when an admission touches the previous window.
/// A later removal of that admission keeps the same start of coverage.
fn apply_window(book: &mut State, w: tee_market_api::EligibilityWindow, epoch: u64) -> Result<()> {
    let found = book.find_retained(|r| {
        matches!(r, RetainedBookRecord::MiningEligibility { endpoint, .. } if endpoint == w.endpoint)
    })?;
    let admitted_epoch = match &found {
        Some((
            _,
            RetainedBookRecord::MiningEligibility {
                admitted_epoch,
                removed_epoch,
                ..
            },
        )) if (*admitted_epoch..=*removed_epoch).contains(&w.admitted_epoch) => *admitted_epoch,
        _ => w.admitted_epoch,
    };
    let record = RetainedBookRecord::MiningEligibility {
        endpoint: w.endpoint,
        admitted_epoch,
        removed_epoch: w.removed_epoch,
    };
    match (found, w.removed_epoch <= epoch) {
        (Some((i, _)), true) => book.remove_retained(i),
        (Some((i, _)), false) => book.replace_retained(i, record),
        (None, true) => Ok(()),
        (None, false) => book.append_retained(record),
    }
}

/// B §5: one page of the root's list. A first page drops the Book's records
/// and starts the reading; a page that does not continue the reading changes
/// nothing. After the last page the records hold every change up to its
/// `seq`.
fn eligibility_page(
    input: &MessageInput<'_>,
    book: &mut State,
    p: tee_market_api::EligibilityPage,
) -> Result<()> {
    let sync = if p.start == 0 {
        book.remove_retained_where(|r| matches!(r, RetainedBookRecord::MiningEligibility { .. }))?;
        Sync {
            seq: 0,
            stale: false,
            reading: Some(p.seq),
            next: 0,
        }
    } else {
        match eligibility_sync(book)? {
            Some(s) if s.reading == Some(p.seq) && s.next == p.start => s,
            _ => return Ok(()),
        }
    };
    let epoch = reward_epoch(input);
    let n = u32::try_from(p.windows.len()).map_err(|_| status::MALFORMED)?;
    for w in p.windows {
        apply_window(book, w, epoch)?;
    }
    put_sync(
        book,
        if p.more {
            Sync {
                next: p.start.checked_add(n).ok_or(status::MALFORMED)?,
                ..sync
            }
        } else {
            Sync {
                seq: p.seq,
                stale: false,
                reading: None,
                next: 0,
            }
        },
    )
}

fn paid_request(
    s: &mut BookBoosts,
    e: &tee_market_api::ClosedEntry,
    seller_wallet: Address,
    mining: bool,
) -> Result<()> {
    let u = e.input.checked_sub(e.cached).ok_or(status::MALFORMED)?;
    if !mining || !tee_market_api::cert_status::is_paid(e.status) || e.amount == 0 {
        return Ok(());
    }
    let k = e
        .amount
        .checked_mul(tee_market_api::PRICE_UNIT_TOKENS)
        .ok_or(status::MALFORMED)?;
    add_totals(
        &mut s.current,
        &HourTotals {
            u: u.into(),
            c: e.cached.into(),
            o: e.output.into(),
            k,
            class: SellerClass::Sole(seller_wallet),
        },
    )?;
    if s.first_paid.is_none() {
        s.first_paid = Some(s.hour);
    }
    Ok(())
}

/// Whether an offer at `p` earns Boosts now. A snapshot whose volume or
/// price product overflows `u128` is not eligible; it never refuses the sell.
pub fn eligible(s: &BookBoosts, p: &Prices) -> bool {
    if s.first_paid.is_none_or(|h| s.hour <= h) {
        return false;
    }
    let t = s.snapshot;
    let Some(q) = t.u.checked_add(t.c).and_then(|v| v.checked_add(t.o)) else {
        return false;
    };
    if q == 0 {
        return false;
    }
    let Some(f) = price_numerator(t.u, t.c, t.o, p) else {
        return false;
    };
    // Exact 2F < 3K without overflowing either product.
    (f / 3, 2 * (f % 3)) < (t.k / 2, 3 * (t.k % 2))
}

/// B10: the book's own free SHELL: its native balance after this execution's
/// own payouts, less every offer's funds and `pending`, incoming value that is
/// neither an offer's funds yet nor paid out.
fn free(input: &MessageInput<'_>, book: &State<'_>, pending: u128) -> u128 {
    amount_of(input.extra, SHELL_CURRENCY_ID)
        .saturating_sub(book.paid_out)
        .saturating_sub(book.liabilities)
        .saturating_sub(pending)
}

/// `wallet.offer_on`/`wallet.offer_off` to an eligible offer's seller. The
/// book pays the route from its free balance (commission), never from the
/// offer's funds (owner's decision of 24.11.2026); when that balance cannot
/// pay it, the notice is skipped.
fn offer_notice(
    init: &BookInit,
    free: u128,
    seller: Address,
    on: bool,
    earned: (u64, u64, [u8; 32]),
    out: &mut Out,
) -> u128 {
    if free < OFFER_ROUTE {
        return 0;
    }
    out.send_with_fuel(
        seller,
        if on {
            method::WALLET_OFFER_ON
        } else {
            method::WALLET_OFFER_OFF
        },
        Vec::new(),
        OfferNotice {
            model_hash: init.model_hash,
            flags: init.flags,
            earned_from: earned.0,
            earned_to: earned.1,
            endpoint: earned.2,
        }
        .to_body(),
        FUEL,
    );
    OFFER_ROUTE
}

pub fn prices_bytes(p: &Prices) -> Vec<u8> {
    [p.input, p.cached, p.output]
        .into_iter()
        .flat_map(u64::to_be_bytes)
        .collect()
}

#[cfg(test)]
pub(crate) fn market_json(m: &MarketValues) -> Vec<u8> {
    let mut market = b"{\"offer_lifetime_s\":".to_vec();
    json::write_num(m.offer_lifetime_s.into(), &mut market);
    market.extend_from_slice(b",\"closing_s\":");
    json::write_num(m.closing_s.into(), &mut market);
    market.extend_from_slice(b",\"stream_idle_s\":");
    json::write_num(m.stream_idle_s.into(), &mut market);
    market.extend_from_slice(b",\"book_keep\":");
    json::write_num(m.book_keep, &mut market);
    market.extend_from_slice(b",\"top_up\":");
    json::write_num(m.top_up, &mut market);
    market.extend_from_slice(b",\"commission_bp\":");
    json::write_num(m.commission_bp.into(), &mut market);
    market.push(b'}');
    market
}

pub fn offer_fields(
    s: &SellArgs,
    provider_id: &[u8; 32],
    seller: Address,
    expires_at: u64,
) -> [(&'static str, EventValue); 10] {
    [
        (
            "context_length",
            EventValue::U64(s.offer.context_length.into()),
        ),
        ("expires_at", EventValue::U64(expires_at)),
        (
            "miner_pubkey",
            EventValue::Data(s.registration.miner_pubkey.to_vec()),
        ),
        ("offer_sig", EventValue::Data(s.offer_sig.to_vec())),
        ("prices", EventValue::Data(prices_bytes(&s.offer.prices))),
        ("provider", EventValue::Data(provider_id.to_vec())),
        ("seller_wallet", EventValue::Address(common::avm(seller))),
        ("signed_at", EventValue::U64(s.signed_at)),
        (
            "tls_spki_sha256",
            EventValue::Data(s.registration.tls_spki_sha256.to_vec()),
        ),
        ("wallet_pubkey", EventValue::Data(s.wallet_pubkey.to_vec())),
    ]
}

pub fn deployed_fields(
    stream: Address,
    counter: u64,
    t: &StreamTerms,
) -> [(&'static str, EventValue); 1] {
    let mut terms = Vec::with_capacity(401);
    terms.extend_from_slice(&stream.account_id());
    terms.extend_from_slice(&t.seller.wallet.0);
    terms.extend_from_slice(&t.buyer_wallet.0);
    terms.extend_from_slice(&t.buyer_pubkey);
    terms.extend_from_slice(&t.buyer_box_pubkey);
    terms.extend_from_slice(&t.seller.miner_pubkey);
    terms.extend_from_slice(&t.seller.tls_spki_sha256);
    for v in [
        t.seller.prices.input,
        t.seller.prices.cached,
        t.seller.prices.output,
        t.seller.context_length.into(),
        t.closing_s.into(),
        t.stream_idle_s.into(),
        t.commission_bp.into(),
        counter,
    ] {
        terms.extend_from_slice(&v.to_be_bytes());
    }
    terms.extend_from_slice(&t.deal_money.to_be_bytes());
    // B5: the compact provider slot carries the endpoint digest (G10).
    terms.push(32);
    terms.extend_from_slice(&sha256(&t.seller.provider));
    [("terms", EventValue::Data(terms))]
}

fn delete_offer(
    input: &MessageInput<'_>,
    book: &mut State<'_>,
    i: u32,
    pending: u128,
    out: &mut Out,
) -> Result<()> {
    let offer = book.remove(i)?;
    if offer.replay_horizon > now(input) {
        book.append_retained(RetainedBookRecord::OfferReplay {
            key: offer_identity(offer.seller_wallet, &offer.provider),
            signed_at: offer.signed_at,
            expires_at: offer.replay_horizon,
        })?;
    }
    let me = addr(input.destination);
    book.paid_out += refund(&offer, me, out);
    if offer.eligible {
        let free = free(input, book, pending);
        book.paid_out += offer_notice(
            &book.init,
            free,
            offer.seller_wallet,
            false,
            (0, 0, [0; 32]),
            out,
        );
    }
    Ok(())
}

/// M B3/B7: deleting an offer returns its backing by an ordinary transfer;
/// the payout and its fixed funding (B10) are the offer's funds when sent.
fn refund(offer: &OfferSummary, me: Address, out: &mut Out) -> u128 {
    out.event(
        event::OFFER_DELETED,
        &[me],
        &[
            ("provider", EventValue::Data(offer.provider.clone())),
            (
                "seller_wallet",
                EventValue::Address(common::avm(offer.seller_wallet)),
            ),
            ("signed_at", EventValue::U64(offer.signed_at)),
        ],
    );
    let refunded = offer.funds.saturating_sub(PAYOUT_FEE);
    if refunded == 0 {
        return 0;
    }
    out.receive(offer.seller_wallet, shell(refunded), FUEL);
    refunded + PAYOUT_FEE
}

/// B7: remove the earliest expired offer belonging to another seller.
fn prune_one(
    input: &MessageInput<'_>,
    book: &mut State<'_>,
    sender: Option<Address>,
    now: u64,
    pending: u128,
    out: &mut Out,
) -> Result<bool> {
    let Some(i) = book.earliest_expired(now, sender)? else {
        return Ok(false);
    };
    delete_offer(input, book, i, pending, out)?;
    Ok(true)
}

/// Additional expiry deletions occur only when a new offer or a deploy's
/// failure reservation still does not fit. Fixed offer records mean one
/// deletion normally supplies all the room, independent of provider length.
fn make_room(
    input: &MessageInput<'_>,
    book: &mut State<'_>,
    sender: Address,
    now: u64,
    new_offer: bool,
    pending: u128,
    out: &mut Out,
) -> Result<()> {
    let extra = if new_offer {
        tee_market_api::book::OFFER_LEN
    } else {
        0
    };
    while book
        .reserved_len()?
        .checked_add(extra)
        .is_none_or(|n| n > MAX_STATE)
        || (new_offer && book.offers as usize >= MAX_OFFERS)
    {
        if !prune_one(input, book, Some(sender), now, pending, out)? {
            return Err(status::FULL);
        }
    }
    Ok(())
}

/// B13: the latest numeric market event visible in the message's snapshot.
fn market(input: &MessageInput<'_>, book: &State<'_>) -> Result<MarketValues> {
    market_ring::latest(input, &book.init).ok_or(status::NOT_READY)
}

fn offer_identity(seller: Address, provider: &[u8]) -> [u8; 32] {
    let mut bytes = Vec::with_capacity(64 + provider.len());
    bytes.extend_from_slice(&seller.0);
    bytes.extend_from_slice(provider);
    tee_market_api::blake3::hash(&bytes)
}

fn sell(
    input: &MessageInput<'_>,
    book: &mut State<'_>,
    seller: Address,
    s: SellArgs,
    market: MarketValues,
    now: u64,
    out: &mut Out,
) -> Result<()> {
    if s.registration.expires_at <= now {
        return Err(status::NOT_ACTIVE);
    }
    let p = s.offer.prices;
    if p.cached > p.input {
        return Err(status::MALFORMED);
    }
    let bad_offer = status::BAD_OFFER;
    let me = addr(input.destination);
    let expires_at = s.expires_at;
    // G10: the v3 preimage over the exact canonical endpoint; a protected
    // offer signs its X6.1 digests and opens its exact evidence.
    let preimage = match &s.protected {
        None => offer_preimage_with_boost(
            &me,
            &s.wallet_pubkey,
            &s.offer,
            expires_at,
            s.add_slots,
            s.slot_backing,
            s.boost_previous_signed_at,
            s.boost_through,
            s.signed_at,
        ),
        Some(p) => {
            if sha256(&p.evidence) != p.protected.offer_evidence_sha256 {
                return Err(bad_offer);
            }
            protected_offer_preimage(&s, &me)
        }
    }
    .ok_or(bad_offer)?;
    if !verify_strict(
        &s.registration.miner_pubkey,
        &sha256(&preimage),
        &s.offer_sig,
    ) {
        return Err(bad_offer);
    }
    // G10: provider id = SHA-256(exact endpoint); a digest match must open
    // to the same full endpoint.
    let provider_id = sha256(&s.offer.provider);
    let old_index = book.find(seller, &provider_id)?;
    let old = old_index.map(|i| book.offer(i)).transpose()?;
    if old
        .as_ref()
        .is_some_and(|o| o.offer.provider != s.offer.provider)
    {
        return Err(status::MALFORMED);
    }
    let replay = if old.is_none() {
        let identity = offer_identity(seller, &provider_id);
        book.find_retained(|record| {
            matches!(record, RetainedBookRecord::OfferReplay { key, expires_at, .. }
                if key == identity && expires_at > now)
        })?
    } else {
        None
    };
    if let Some((
        index,
        RetainedBookRecord::OfferReplay {
            signed_at,
            expires_at: horizon,
            ..
        },
    )) = replay
    {
        if s.signed_at <= signed_at || expires_at < horizon {
            return Err(bad_offer);
        }
        book.remove_retained(index)?;
    }
    if s.expires_at == 0
        || expires_at <= now
        || expires_at > s.signed_at.saturating_add(market.offer_lifetime_s.into())
        || expires_at > s.registration.expires_at
        || (s.boost_previous_signed_at == 0) != (s.boost_through == 0)
        || (s.boost_through != 0 && s.boost_through <= s.boost_previous_signed_at)
        || (s.boost_previous_signed_at != 0
            && old
                .as_ref()
                .is_none_or(|o| o.signed_at != s.boost_previous_signed_at))
    {
        return Err(bad_offer);
    }
    if old.as_ref().is_some_and(|o| {
        o.signed_at >= s.signed_at
            || expires_at < o.replay_horizon
            || (o.expires_at > now && s.slot_backing != o.slot_backing)
    }) || (old.is_none() && (s.add_slots == 0 || s.slot_backing == 0))
    {
        return Err(bad_offer);
    }
    let attached = carried(input)?;
    // B2: the rent stays in the book's balance. Only the remainder enters
    // the stored funds and the running liabilities.
    let rent = tee_market_api::book::offer_rent(market.offer_lifetime_s);
    let new_backing = u128::from(s.add_slots)
        .checked_mul(s.slot_backing)
        .ok_or(status::MALFORMED)?;
    let deposit = attached.checked_sub(rent).ok_or(status::NOT_COVERED)?;
    if deposit < new_backing {
        return Err(status::NOT_COVERED);
    }
    let active = old.as_ref().filter(|offer| offer.expires_at > now);
    let remaining_before = active.map_or(0, |offer| offer.remaining_slots);
    let total_slots = remaining_before
        .checked_add(s.add_slots)
        .ok_or(status::MALFORMED)?;
    let frozen_backing = s.slot_backing;
    let funds = active
        .map_or(0, |offer| offer.funds)
        .checked_add(new_backing)
        .ok_or(status::MALFORMED)?;
    let surplus = deposit - new_backing;
    let deal_fee = economics::offer_deal_fee(market.closing_s, market.stream_idle_s);
    if total_slots == 0 || frozen_backing < deal_fee {
        return Err(status::NOT_COVERED);
    }
    let eligible = eligible(&book.boosts, &p);
    let (earned_from, earned_to) = old
        .as_ref()
        .filter(|offer| {
            s.boost_previous_signed_at != 0
                && offer.eligible
                && offer.remaining_slots > 0
                && offer.registration.miner_pubkey == s.registration.miner_pubkey
        })
        .map_or((0, 0), |offer| {
            let end = s
                .boost_through
                .min(offer.expires_at)
                .min(offer.registration.expires_at)
                .min((offer.stored_at / 3600 + 1).saturating_mul(3600))
                .min(now);
            if end > offer.stored_at {
                (offer.stored_at, end)
            } else {
                (0, 0)
            }
        });
    if let Some(i) = old_index.filter(|_| active.is_none()) {
        let old = book.remove(i)?;
        book.paid_out += refund(&old, me, out);
        if old.eligible {
            let free = free(input, book, deposit);
            book.paid_out += offer_notice(&book.init, free, seller, false, (0, 0, [0; 32]), out);
        }
    }
    make_room(input, book, seller, now, active.is_none(), deposit, out)?;
    // M B1, B3, G6: the surplus returns net of the actual native cost of
    // that return, so no other party's balance funds its route.
    let returned = surplus.saturating_sub(PAYOUT_FEE);
    if returned > 0 {
        out.receive(seller, common::shell(returned), FUEL);
        book.paid_out += returned + PAYOUT_FEE;
    }
    if active.is_some_and(|offer| offer.eligible) {
        let free = free(input, book, new_backing);
        book.paid_out += offer_notice(&book.init, free, seller, false, (0, 0, [0; 32]), out);
    }
    let fields = offer_fields(&s, &provider_id, seller, expires_at);
    out.event_parts(event::OFFER_STORED, &[me], &fields);
    if s.protected.is_some() {
        // X11.1: the digest of the exact native sell payload as W4 stamped it.
        let payload = tee_market_api::codec::body_bytes(input.message.body())
            .map_err(|_| status::MALFORMED)?;
        out.event(
            event::OFFER_PROTECTED,
            &[me],
            &[
                ("offer_sha256", EventValue::Data(sha256(payload).to_vec())),
                ("provider", EventValue::Data(provider_id.to_vec())),
                ("seller_wallet", EventValue::Address(common::avm(seller))),
                ("signed_at", EventValue::U64(s.signed_at)),
            ],
        );
    }
    let offer = StoredOffer {
        seller_wallet: seller,
        provider_id,
        wallet_pubkey: s.wallet_pubkey,
        registration: s.registration,
        offer: s.offer,
        signed_at: s.signed_at,
        offer_sig: s.offer_sig,
        expires_at,
        funds,
        eligible,
        stored_at: now,
        slot_backing: frozen_backing,
        remaining_slots: total_slots,
        replay_horizon: old
            .as_ref()
            .map_or(expires_at, |o| o.replay_horizon.max(expires_at)),
        protected: s.protected.as_ref().map(|p| p.protected),
    };
    match book.find(seller, &provider_id)? {
        Some(i) => book.replace(i, offer)?,
        None => {
            book.insert(offer)?;
        }
    }
    if eligible || earned_to != 0 {
        let free_balance = free(input, book, 0);
        if eligible || free_balance >= 2 * OFFER_ROUTE {
            book.paid_out += offer_notice(
                &book.init,
                free_balance,
                seller,
                true,
                (earned_from, earned_to, provider_id),
                out,
            );
            if !eligible {
                book.paid_out += offer_notice(
                    &book.init,
                    free_balance - OFFER_ROUTE,
                    seller,
                    false,
                    (0, 0, [0; 32]),
                    out,
                );
            }
        }
    }
    Ok(())
}

fn order(
    input: &MessageInput<'_>,
    book: &mut State<'_>,
    buyer: Address,
    o: OrderArgs,
    market: MarketValues,
    now: u64,
    out: &mut Out,
) -> Result<()> {
    let me = addr(input.destination);
    // Owner decision of 24.11.2026: the buyer is the sender of `order`,
    // whatever account it is; the stream accepts its calls from it. A wallet
    // may buy from its own offer (owner decision of 24.11.2026); positive paid
    // entries are counted from the reduced closed payload.
    let i = book
        .find(o.seller_wallet, &o.provider)?
        .ok_or(status::NO_OFFER)?;
    let offer = book.offer(i)?;
    if offer.expires_at <= now {
        return Err(status::NO_OFFER);
    }
    // X11.1: an order binds exactly the offer's protected fields.
    if offer.offer.prices != o.prices
        || offer.offer.context_length != o.context_length
        || offer.protected != o.protected
    {
        return Err(status::TERMS_CHANGED);
    }
    let covered = match o.covered {
        Some(c) => Some(consume_referral(
            input,
            book,
            buyer,
            offer.seller_wallet,
            c,
            &market,
            now,
        )?),
        None => None,
    };
    let worst = economics::worst_reserve(&o.prices, o.context_length).ok_or(status::MALFORMED)?;
    let money = carried(input)?;
    // G8: the buyer funds one native lifecycle; the seller's slot backing
    // is distinct commercial custody frozen into the deal.
    let deal_fee = economics::deal_network_fee(market.closing_s, market.stream_idle_s);
    let minimum = worst
        .checked_add(economics::commission_for(worst, market.commission_bp))
        .and_then(|m| m.checked_add(economics::request_payout_funding(worst)))
        .and_then(|m| m.checked_add(deal_fee));
    if offer.remaining_slots == 0
        || offer.slot_backing < deal_fee
        || offer.funds < deal_fee
        || minimum.is_none_or(|minimum| money < minimum)
    {
        return Err(status::NOT_COVERED);
    }
    // The seller's exhausted offer is removed below before testing the final
    // reservation; it can supply the room needed by its own deploy failure.
    book.order_counter = book.order_counter.checked_add(1).ok_or(status::MALFORMED)?;
    let terms = StreamTerms {
        model_hash: book.init.model_hash,
        buyer_wallet: buyer,
        buyer_pubkey: o.buyer_pubkey,
        buyer_box_pubkey: o.buyer_box_pubkey,
        seller: Seller {
            wallet: offer.seller_wallet,
            miner_pubkey: offer.registration.miner_pubkey,
            tls_spki_sha256: offer.registration.tls_spki_sha256,
            prices: o.prices,
            context_length: o.context_length,
            provider: offer.offer.provider.clone(),
        },
        closing_s: market.closing_s,
        stream_idle_s: market.stream_idle_s,
        commission_bp: market.commission_bp,
        deal_money: money,
        handover_backing: offer.slot_backing,
        covered,
        protected: offer.protected,
    };
    let rest = money
        .checked_sub(CALLBACK_FEE)
        .and_then(|m| m.checked_add(offer.slot_backing))
        .ok_or(status::MALFORMED)?;
    let funds = offer
        .funds
        .checked_sub(offer.slot_backing)
        .ok_or(status::MALFORMED)?;
    let remaining = offer.remaining_slots - 1;
    book.set_funds(i, funds)?;
    book.set_slots(i, remaining)?;
    let counter = book.order_counter;
    let (stream, envelope) = stream_deploy(input.destination, &terms, counter);
    book.append_retained(RetainedBookRecord::Deploy {
        account: stream.account_id(),
        counter,
        handover_backing: terms.handover_backing,
    })?;
    // B5 keeps the exact S1 opening until native Init succeeds or the
    // failed deploy's actual return is reclaimed.
    let init = k1::stream_init(&terms);
    for record in tee_market_api::book::stream_init_records(stream.account_id(), counter, &init) {
        book.append_retained(record)?;
    }
    // Sandbox X7.2: B5 records the covered Stream and its fixed attribution.
    if let Some(c) = &terms.covered {
        book.append_retained(RetainedBookRecord::CoveredStream {
            account: stream.account_id(),
            beneficiary: c.beneficiary.account_id(),
            referral_bp: c.referral_bp,
        })?;
    }
    // Owner decision 22.11: the book builds every input of the deploy and
    // sends it within its DApp; the deal is published at once and the book
    // keeps no deal list. Owner decision 24.11: the deploy asks for a
    // callback, which keeps a failed deploy's SHELL for `market.reclaim`.
    out.send_with_handler(
        stream,
        stream_code().deploy_method,
        shell(rest),
        envelope,
        FUEL,
        method::MARKET_DEPLOYED,
    );
    // B10: the deploy, its route and its callback leave the free balance.
    book.paid_out += rest + CALLBACK_FEE + PAYOUT_FEE;
    // The ordinary event is a bounded projection of S1.
    if terms.protected.is_none() && terms.covered.is_none() {
        out.event(
            event::STREAM_DEPLOYED,
            &[me],
            &deployed_fields(stream, book.order_counter, &terms),
        );
    } else {
        // X11.1: an extended S1 is published by its init digest.
        let mask = u64::from(terms.protected.is_some()) | u64::from(terms.covered.is_some()) << 1;
        out.event(
            event::STREAM_EXTENDED,
            &[me],
            &[
                ("counter", EventValue::U64(book.order_counter)),
                (
                    "init_data_hash",
                    EventValue::Data(tee_market_api::blake3::hash(&init).to_vec()),
                ),
                ("mask", EventValue::U64(mask)),
                ("stream", EventValue::Address(common::avm(stream))),
            ],
        );
    }
    if remaining == 0 {
        delete_offer(input, book, i, 0, out)?;
    }
    make_room(input, book, buyer, now, false, 0, out)?;
    Ok(())
}

fn stream_deploy(me: AccountAddress, terms: &StreamTerms, counter: u64) -> (Address, Vec<u8>) {
    let me = addr(me);
    let stream = k1::stream(&me, &stream_code().package_id, counter, terms);
    let envelope = k1::deploy_envelope(
        &stream_code(),
        &me.account_id(),
        &counter.to_le_bytes(),
        &k1::stream_init(terms),
    );
    (stream, envelope)
}

/// K1 line 11: only the book deploys in its DApp and the book sends itself
/// nothing of this kind, so a sender in its DApp other than the book is one
/// of its streams.
fn authenticate_stream(input: &MessageInput<'_>, sender: Address) -> Result<()> {
    let me = addr(input.destination);
    if sender.dapp_id() != me.dapp_id() || sender == me {
        return Err(status::UNAUTHORIZED);
    }
    Ok(())
}

fn deploy_callback(input: &MessageInput<'_>) -> MessageOutput {
    let unchanged = || {
        Out::new().finish_update(match input.required_state_output_mode {
            StateOutputMode::FullReplace => StateUpdate::FullReplace(input.state.to_vec()),
            StateOutputMode::DataPatchList => StateUpdate::DataPatchList(Vec::new()),
        })
    };
    let (CanonicalMessage::Internal(message), Caller::Internal(from)) =
        (input.message, input.caller)
    else {
        return unchanged();
    };
    let Some(header) = message.callback.filter(|h| {
        message.method_id == method::MARKET_DEPLOYED
            && h.cause_address == input.destination
            && from.dapp_id == input.destination.dapp_id
            && from != input.destination
    }) else {
        return unchanged();
    };
    let Ok(mut book) = State::open_callback(input.state) else {
        return unchanged();
    };
    if !book.reserved_len().is_ok_and(|n| n <= MAX_STATE) {
        return unchanged();
    }
    if input.required_state_output_mode == StateOutputMode::FullReplace {
        book.enable_full_replace();
    }
    let result = (|| -> Result<MessageOutput> {
        common::shell_only(input.message.extra())?;
        let mut out = Out::new();
        let amount = amount_of(input.message.extra(), SHELL_CURRENCY_ID);
        let Some((index, RetainedBookRecord::Deploy { handover_backing, .. })) = book.find_retained(|record| {
            matches!(record, RetainedBookRecord::Deploy { account, .. } if account == from.account_id)
        })? else {
            return Ok(unchanged());
        };
        if header.status_code == 0 {
            book.remove_retained(index)?;
            drop_stream_init(&mut book, from.account_id)?;
            if amount > 0 {
                out.receive(addr(from), shell(amount), FUEL);
                // B5, B10: the forwarded value is no free Book credit.
                book.paid_out += amount + PAYOUT_FEE;
            }
        } else {
            book.replace_retained(
                index,
                RetainedBookRecord::FailedBacking {
                    account: from.account_id,
                    handover_backing,
                },
            )?;
            // Sandbox X7.2: a failed covered deploy has no executions to attribute.
            if let Some((n, _)) = covered_record(&book, from.account_id)? {
                book.remove_retained(n)?;
            }
            book.keep_failure(FailedDeploy {
                stream: addr(from),
                amount,
            })?;
        }
        prune_one(input, &mut book, Some(addr(from)), now(input), 0, &mut out)?;
        if header.status_code != 0 {
            out.event(
                event::STREAM_FAILED,
                &[addr(input.destination)],
                &[
                    ("amount", EventValue::U128(amount)),
                    ("stream", EventValue::Address(from)),
                ],
            );
        }
        book.finish(input, out)
    })();
    result.unwrap_or_else(|_| unchanged())
}

/// M B14: one funded reclaim atomically distributes only the actual native
/// failed-deploy return, seller backing first and the buyer the remainder.
fn refund_failed(
    book: &mut State<'_>,
    terms: &StreamTerms,
    failed: FailedDeploy,
    me: Address,
    out: &mut Out,
) -> Result<()> {
    let account = failed.stream.account_id();
    let Some((index, RetainedBookRecord::FailedBacking { handover_backing, .. })) = book.find_retained(|record| {
        matches!(record, RetainedBookRecord::FailedBacking { account: a, .. } if a == account)
    })? else {
        return Err(status::MALFORMED);
    };
    if handover_backing != terms.handover_backing {
        return Err(status::MALFORMED);
    }
    book.remove_retained(index)?;
    drop_stream_init(book, account)?;
    let seller = failed.amount.min(handover_backing);
    let buyer = failed.amount - seller;
    for (recipient, gross) in [(terms.seller.wallet, seller), (terms.buyer_wallet, buyer)] {
        let amount = gross.saturating_sub(PAYOUT_FEE);
        if amount > 0 {
            out.receive(recipient, shell(amount), FUEL);
        }
    }
    out.event(
        event::STREAM_RECLAIMED,
        &[me],
        &[("stream", EventValue::Address(common::avm(failed.stream)))],
    );
    Ok(())
}

/// B5: releases the retained S1 opening of the Stream `account`.
fn drop_stream_init(book: &mut State<'_>, account: [u8; 32]) -> Result<()> {
    book.remove_retained_where(|record| {
        matches!(record, RetainedBookRecord::StreamInit { account: a, .. } if a == account)
    })
}

fn top_up_shared(
    input: &MessageInput<'_>,
    book: &mut State<'_>,
    m: &MarketValues,
    out: &mut Out,
) -> Result<()> {
    let cost = u128::from(m.top_up) + PAYOUT_FEE;
    if m.top_up > 0 && free(input, book, 0) > u128::from(m.book_keep) + cost {
        let next = book.fund_next % SHARED;
        out.receive(
            k1::shared_contracts(&book.init.shared)[usize::from(next)],
            shell(m.top_up.into()),
            FUEL,
        );
        book.fund_next = (next + 1) % SHARED;
        book.paid_out += cost;
    }
    Ok(())
}

// The input arena holds the largest account data (`MAX_STATE`) beside the
// AVM message input cap of 1,048,576 bytes, which excludes the account data.
#[cfg(target_arch = "wasm32")]
avm_contract_sdk::export_message_contract!(Book, arena_bytes = 5_242_880);

#[cfg(test)]
mod tests;

#[cfg(test)]
mod fuzz;
