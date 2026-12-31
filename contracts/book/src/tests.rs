#[path = "test_support/authority.rs"]
mod authority;
#[path = "test_support/batch_invoice.rs"]
mod batch_invoice;
#[path = "test_support/callback_shapes.rs"]
mod callback_shapes;
#[path = "test_support/clause_cases.rs"]
mod clause_cases;
#[path = "test_support/extended_order.rs"]
mod extended_order;
#[path = "test_support/fixed_book.rs"]
mod fixed_book;
#[path = "test_support/mining_eligibility.rs"]
mod mining_eligibility;
#[path = "test_support/offer_records.rs"]
mod offer_records;

#[path = "test_support/offer_rules.rs"]
mod offer_rules;
#[path = "test_support/order_and_expiry.rs"]
mod order_and_expiry;
mod published;
#[path = "test_support/rated_offers.rs"]
mod rated_offers;
#[path = "test_support/referral_bounds.rs"]
mod referral_bounds;
#[path = "test_support/request_results.rs"]
mod request_results;

use super::*;
use common::avm;
use common::testing::{self, a, envelope, shared, values, Call};
use ed25519_dalek::{Signer, SigningKey};
use tee_market_api::{status, Decode};

/// FUEL reserve plus delivery fee of one paid cross-DApp route.
pub(super) const HIGH_BOOK_RESERVE: u128 = 128 * tee_market_api::FEE_UNIT;
const ROUTE: u128 = common::FUEL + common::DELIVERY_FEE;
use tee_market_api::{
    offer_preimage_with_boost, ClosedArgs, ClosedEntry, EndedArgs, InvoiceList, InvoiceRow, Offer,
    Prices, Registration, DEAL_NETWORK_FEE, OFFER_DEAL_FEE,
};

pub const SELLER: u8 = 2;
pub const BUYER: u8 = 3;
pub const STRANGER: u8 = 4;
pub const MODEL: [u8; 32] = [
    147, 114, 196, 112, 238, 173, 213, 236, 217, 195, 199, 76, 43, 60, 182, 51, 248, 226, 242, 250,
    215, 153, 37, 10, 15, 112, 214, 82, 182, 184, 37, 228,
];
pub const NOW: u32 = 1_000;
/// The offers of a full book: fixed records with the longest endpoint slot
/// fill the state bound before the live offer cap.
pub const FULL_OFFERS: usize = {
    let fit = (MAX_STATE - 1 - tee_market_api::book::HEADER_LEN) / tee_market_api::book::OFFER_LEN;
    if fit < MAX_OFFERS {
        fit
    } else {
        MAX_OFFERS
    }
};

pub const PRICES: Prices = Prices {
    input: 2_000_000,
    cached: 500_000,
    write_short: 2_000_000,
    write_long: 2_000_000,
    output: 8_000_000,
};
pub const CTX: u32 = 4_096;
pub fn single_rates(prices: Prices, ctx: u32) -> Rates {
    Rates::from_chat(vec![tee_market_api::RateRow { up_to: ctx, prices }])
}
pub fn chat_prices(rates: &Rates, tier: usize) -> Prices {
    let get = |kind| {
        rates
            .lines
            .iter()
            .filter(|l| l.kind == kind)
            .nth(tier)
            .unwrap()
            .price
    };
    Prices {
        input: get(0),
        cached: get(1),
        write_short: get(2),
        write_long: get(3),
        output: get(4),
    }
}
pub fn chat_line(rates: &mut Rates, kind: u8, tier: usize) -> &mut tee_market_api::RateLine {
    rates
        .lines
        .iter_mut()
        .filter(|l| l.kind == kind)
        .nth(tier)
        .unwrap()
}
fn chat_context(rates: &Rates) -> u32 {
    rates.lines.last().map_or(0, |line| line.up_to)
}
pub fn set_chat_row(
    row: &mut InvoiceRow,
    rates: &Rates,
    input: u32,
    output: u32,
    cached: u32,
    short: u32,
    long: u32,
) {
    *row = InvoiceRow::chat_with(
        rates,
        row.n,
        input,
        output,
        cached,
        short,
        long,
        row.first_token_ms,
        row.generation_ms,
        row.status,
        row.code,
    )
    .unwrap();
}
fn price_numerator(t: &HourTotals, p: &Prices) -> Option<u128> {
    [p.input, p.cached, p.write_short, p.write_long, p.output]
        .into_iter()
        .enumerate()
        .try_fold(0u128, |sum, (kind, price)| {
            sum.checked_add(count_of(t, kind as u8).checked_mul(u128::from(price))?)
        })
}
pub fn count_of(t: &HourTotals, kind: u8) -> u128 {
    t.keys
        .iter()
        .filter(|e| e.key.kind == kind)
        .map(|e| u128::from(e.count))
        .sum()
}
pub fn set_count(t: &mut HourTotals, kind: u8, count: u64) {
    let key = RateKey {
        kind,
        size: 0,
        variant: 0,
    };
    match t.keys.binary_search_by_key(&key, |e| e.key) {
        Ok(i) => t.keys[i].count = count,
        Err(i) => t.keys.insert(
            i,
            KeyTotal {
                key,
                count,
                paid: 0,
            },
        ),
    }
    if key.is_token() && key.is_input() {
        t.effective_length = t
            .keys
            .iter()
            .filter(|v| v.key.is_token() && v.key.is_input())
            .map(|v| u128::from(v.count))
            .sum();
    }
}
#[allow(clippy::too_many_arguments)]
pub fn hour_totals(
    u: u128,
    c: u128,
    o: u128,
    ws: u128,
    wl: u128,
    n: u64,
    k: u128,
    class: SellerClass,
) -> HourTotals {
    let counts = [u, c, ws, wl, o];
    let mut keys: Vec<KeyTotal> = counts
        .into_iter()
        .enumerate()
        .filter(|(_, count)| *count > 0)
        .map(|(kind, count)| KeyTotal {
            key: RateKey {
                kind: kind as u8,
                size: 0,
                variant: 0,
            },
            count: count.try_into().unwrap(),
            paid: 0,
        })
        .collect();
    if k > 0 {
        if keys.is_empty() {
            keys.push(KeyTotal {
                key: RateKey {
                    kind: 0,
                    size: 0,
                    variant: 0,
                },
                count: 0,
                paid: 0,
            });
        }
        keys[0].paid = k;
    }
    HourTotals {
        keys,
        n,
        k,
        effective_length: u + c + ws + wl,
        class,
    }
}
pub fn legacy_totals(t: &HourTotals) -> (u128, u128, u128, u128, u128, u64, u128, SellerClass) {
    (
        count_of(t, 0),
        count_of(t, 1),
        count_of(t, 4),
        count_of(t, 2),
        count_of(t, 3),
        t.n,
        t.k,
        t.class,
    )
}
fn test_paid_request(
    s: &mut BookBoosts,
    e: &ClosedEntry,
    seller: Address,
    mining: bool,
) -> Result<()> {
    let rates = single_rates(PRICES, CTX);
    let row = if tee_market_api::cert_status::is_paid(e.status) {
        InvoiceRow::chat_with(
            &rates,
            1,
            e.input.try_into().unwrap(),
            e.output.try_into().unwrap(),
            e.cached.try_into().unwrap(),
            e.write_short.try_into().unwrap(),
            e.write_long.try_into().unwrap(),
            e.first_token_ms,
            e.generation_ms,
            e.status,
            e.code,
        )
        .unwrap()
    } else {
        InvoiceRow {
            n: 1,
            first_token_ms: e.first_token_ms,
            generation_ms: e.generation_ms,
            status: e.status,
            code: e.code,
            usage: vec![],
        }
    };
    paid_request(s, &row, &rates, e.amount, seller, mining)
}
/// G10: a canonical provider endpoint (T §4).
pub const ENDPOINT: &[u8] = b"https://api.example.com/v1";

/// A canonical endpoint of the host `name` under `example.com`.
pub fn endpoint(name: &[u8]) -> Vec<u8> {
    [b"https://".as_slice(), name, b".example.com"].concat()
}

/// The longest canonical endpoint, 255 bytes (T §4).
pub fn max_endpoint() -> Vec<u8> {
    let label = [b'p'; 63];
    let url = [
        b"https://".as_slice(),
        &label,
        b".",
        &label,
        b".",
        &label,
        b".com/",
        &[b'p'; 51],
    ]
    .concat();
    assert_eq!(url.len(), tee_market_api::MAX_PROVIDER);
    url
}

pub fn miner(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

pub fn me() -> Address {
    k1::book(
        &shared(),
        &tee_market_api::ModelName::new(b"model").unwrap(),
        0,
    )
}

pub fn wallet(n: u8) -> Address {
    k1::wallet(&shared(), &[n; 32])
}

pub fn params() -> Address {
    k1::parameters(&shared())
}

fn assert_compact_ordinary_deploy(out: &MessageOutput, deal: &Deal) {
    let e = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::STREAM_DEPLOYED)
        .unwrap();
    assert!(out
        .event_intents
        .iter()
        .all(|e| e.event_name != event::STREAM_EXTENDED));
    assert_eq!(e.kind, EventKind::External);
    assert_eq!(e.topics, [me().0.to_vec()]);
    assert_eq!(names(e), ["terms"]);
    let fields = testing::fields(e);
    let packed = &fields[0].1;
    assert_eq!(packed.len(), 353, "seller/buyer compact projection");
    assert_eq!(&packed[..32], &deal.stream.account_id());
    assert_eq!(&packed[32..96], &deal.terms.seller.wallet.0);
    assert_eq!(&packed[96..160], &deal.terms.buyer_wallet.0);
    assert_eq!(&packed[160..192], &deal.terms.buyer_pubkey);
    assert_eq!(&packed[192..224], &deal.terms.buyer_box_pubkey);
    assert_eq!(&packed[224..256], &deal.terms.seller.miner_pubkey);
    assert_eq!(&packed[256..288], &deal.terms.seller.tls_spki_sha256);
    assert_eq!(
        &packed[288..296],
        &u64::from(deal.terms.commission_bp).to_be_bytes()
    );
    assert_eq!(&packed[296..304], &deal.counter.to_be_bytes());
    assert_eq!(&packed[304..320], &deal.terms.deal_money.to_be_bytes());
    assert_eq!(packed[320], 32);
    assert_eq!(&packed[321..], &sha256(&deal.terms.seller.provider));
    assert_eq!(testing::event_size(e), 441);
    assert_eq!(
        testing::joined_numbered(&out.event_intents, event::STREAM_RATES, "rates"),
        deal.terms.seller.rates.to_bytes()
    );
}

fn pending_deploy_bytes() -> usize {
    let (_, deal) = with_deal();
    (2 + tee_market_api::book::stream_init_records(
        deal.stream.account_id(),
        deal.counter,
        &k1::stream_init(&deal.terms),
    )
    .len())
        * RetainedBookRecord::LEN
}

pub fn call(state: &[u8], c: Call) -> MessageOutput {
    if matches!(c.from, Caller::Internal(_))
        && matches!(
            c.method,
            method::MARKET_SELL | method::MARKET_ORDER | method::MARKET_CLOSED
        )
    {
        let bytes = market_input(state, &c);
        return Book::process_message(decode_message_input(&bytes).unwrap());
    }
    testing::call::<Book>(state, c)
}

std::thread_local! {
    /// B §5: the root's eligibility changes a `closed` call reads.
    pub static RING: core::cell::RefCell<Vec<(u64, tee_market_api::EligibilityWindow)>> =
        const { core::cell::RefCell::new(Vec::new()) };
}

fn market_input(state: &[u8], c: &Call) -> Vec<u8> {
    if matches!(
        c.method,
        method::MARKET_SELL | method::MARKET_ORDER | method::MARKET_CLOSED
    ) {
        // These fixtures keep Parameters constant between listing replies.
        let values = state
            .get(1..)
            .and_then(|raw| tee_market_api::book::Header::decode_control(raw).ok())
            .and_then(|header| header.market)
            .unwrap_or_else(values);
        RING.with(|ring| {
            market_ring::tests::with_market_and_eligibility(state, c, &values, &ring.borrow())
        })
    } else {
        testing::raw_input(state, c)
    }
}

pub fn to(from: Address, method: u64, body: Vec<u8>, value: u128, time: u32) -> Call {
    let body = if body.is_empty() {
        if method == method::RECEIVE {
            tee_market_api::RECEIVE_BODY.to_vec()
        } else if method == method::MARKET_WITHDRAW {
            withdraw_body(ENDPOINT)
        } else {
            common::abi_bytes(&[])
        }
    } else {
        body
    };
    // Sell fixtures pass the offer funds portion.  Add the default market's
    // storage deposit so existing callers model B1/B2's attached value.
    let value = if method == method::MARKET_SELL {
        let rent = tee_market_api::book::offer_rent(values().offer_lifetime_s);
        value + rent
    } else {
        value
    };
    // Every user call also carries the separate native route funding.
    // The test argument remains its commercial/principal portion.
    let value = value + tee_market_api::book_call_funding(method);
    let mut c = Call::new(avm(me()), Caller::Internal(avm(from)), method, body, time);
    c.value = vec![(2, value)];
    c.balance = vec![(2, value)];
    c
}

/// G12: `withdraw` names the offer by the digest of its endpoint.
fn withdraw_body(provider: &[u8]) -> Vec<u8> {
    WithdrawArgs {
        provider: sha256(provider).to_vec(),
    }
    .to_body()
}

fn ok(state: &[u8], c: Call) -> (Vec<u8>, MessageOutput) {
    let out = call(state, c);
    (testing::state(&out), out)
}

fn refused(state: &[u8], c: Call) -> u32 {
    let out = call(state, c);
    assert!(
        out.state_update.is_none()
            && out.outbound_intents.is_empty()
            && out.event_intents.is_empty()
            && out.callback_intents.is_empty()
            && out.callback_result_body.is_empty()
    );
    out.status_code
}

/// The retained records a test checks: all but the Book's eligibility sync
/// record, which every ready Book holds (B §5).
pub fn retained_of(b: &BookState) -> Vec<RetainedBookRecord> {
    b.retained
        .iter()
        .copied()
        .filter(|r| !matches!(r, RetainedBookRecord::EligibilitySync { .. }))
        .collect()
}

pub fn book(s: &[u8]) -> BookState {
    assert_eq!(s[0], ROLE_BOOK);
    BookState::from_bytes(&s[1..]).unwrap()
}

/// One deal as the book created it. The book keeps no deal list (owner
/// decision of 22.11.2026), so tests read it from the stream deploy it sent.
#[derive(Clone, Debug)]
pub struct Deal {
    pub stream: Address,
    pub counter: u64,
    pub terms: StreamTerms,
}

pub fn dealt(out: &MessageOutput) -> Deal {
    let o = out
        .outbound_intents
        .iter()
        .find(|o| o.method_id == stream_code().deploy_method)
        .expect("a stream deploy");
    let e = &o.body;
    let h = k1::DEPLOY_HEADER_BYTES;
    assert_eq!(u16::from_le_bytes([e[266], e[267]]), 8);
    let counter = u64::from_le_bytes(e[h..h + 8].try_into().unwrap());
    let terms = StreamTerms::from_bytes(&e[h + 8..]).unwrap();
    assert_eq!(&e[136..168], &me().account_id()[..]);
    let stream = addr(o.destination);
    assert_eq!(
        k1::stream(&me(), &stream_code().package_id, counter, &terms),
        stream
    );
    Deal {
        stream,
        counter,
        terms,
    }
}

/// B6 fixtures open the current ordered list; no legacy wire representation.
pub(super) fn closed_report(
    n: u64,
    e: ClosedEntry,
    seller_wallet: Address,
    rates: Rates,
    provider_id: [u8; 32],
) -> ClosedArgs {
    ClosedArgs {
        report_hash: sha256(&n.to_le_bytes()),
        amount: e.amount,
        commission_bp: 50,
        list: InvoiceList {
            rows: vec![InvoiceRow::chat_with(
                &rates,
                n,
                e.input.try_into().unwrap(),
                e.output.try_into().unwrap(),
                e.cached.try_into().unwrap(),
                e.write_short.try_into().unwrap(),
                e.write_long.try_into().unwrap(),
                e.first_token_ms,
                e.generation_ms,
                e.status,
                e.code,
            )
            .unwrap()],
        },
        seller_wallet,
        rates,
        provider_id,
    }
}

fn invoice_body(
    d: &Deal,
    registration: Registration,
    n: u64,
    cert: tee_market_api::Certificate,
) -> Vec<u8> {
    let t = tee_market_api::Tmu5::parse(cert.preimage()).unwrap();
    let list = InvoiceList {
        rows: vec![InvoiceRow::from_tmu5(n, &t)],
    };
    let signature = miner(SELLER)
        .sign(&tee_market_api::invoice_digest(
            &d.stream,
            &d.terms.model_hash,
            &list,
        ))
        .to_bytes();
    tee_market_api::InvoiceArgs {
        registration,
        list,
        signature,
    }
    .to_body()
}

fn closed_body(d: &Deal, n: u64, amount: u128) -> Vec<u8> {
    let rates = &d.terms.seller.rates;
    let ctx = chat_context(rates).max(1);
    let output = ctx - 1;
    let due = rates
        .amount(1, 0, 0, 0, output.into())
        .unwrap()
        .min(rates.reserve(None).unwrap());
    closed_report(
        n,
        ClosedEntry {
            status: 1,
            code: 200,
            input: 1,
            cached: 0,
            output: output.into(),
            write_short: 0,
            write_long: 0,
            first_token_ms: 1,
            generation_ms: 1,
            amount: amount.min(due),
        },
        d.terms.seller.wallet,
        rates.clone(),
        common::crypto::sha256(&d.terms.seller.provider),
    )
    .to_body()
}

fn next_body(d: &Deal) -> Vec<u8> {
    d.stream.to_body()
}

fn reclaim_body(d: &Deal) -> Vec<u8> {
    ReclaimArgs {
        counter: d.counter,
        terms: d.terms.clone(),
    }
    .to_body()
}

pub(super) fn deploy_book() -> MessageOutput {
    deploy_book_by(Caller::External([SELLER; 32]))
}

fn deploy_book_by(deployer: Caller) -> MessageOutput {
    let s = shared();
    testing::init::<Book>(Call::new(
        avm(me()),
        deployer,
        0xd3,
        envelope(
            s.ids.packages.book,
            s.gosh,
            &k1::book_salt(&tee_market_api::ModelName::new(b"model").unwrap(), 0),
            &k1::shared_init(&s),
        ),
        NOW,
    ))
}

/// A deployed Book in working state: it holds every root eligibility
/// change, of which there are none yet (B §5).
pub fn ready() -> Vec<u8> {
    synced(&testing::state(&deploy_book()))
}

pub fn synced(raw: &[u8]) -> Vec<u8> {
    let mut b = book(raw);
    b.retained.push(RetainedBookRecord::EligibilitySync {
        seq: 0,
        stale: false,
        reading: None,
        next: 0,
    });
    let mut out = vec![ROLE_BOOK];
    b.encode(&mut out);
    out
}

/// `raw` with the test endpoint eligible for mining since epoch 0 (B §5).
pub fn mining(raw: &[u8]) -> Vec<u8> {
    let mut b = book(raw);
    b.retained.push(RetainedBookRecord::MiningEligibility {
        endpoint: common::crypto::sha256(ENDPOINT),
        admitted_epoch: 0,
        removed_epoch: u64::MAX,
    });
    let mut out = vec![ROLE_BOOK];
    b.encode(&mut out);
    out
}

fn offer() -> Offer {
    Offer {
        rates: single_rates(PRICES, CTX),
        provider: ENDPOINT.to_vec(),
        text: Vec::new(),
    }
}

pub fn sell_body(
    seller: u8,
    signer: &SigningKey,
    offer: Offer,
    signed_at: u64,
    expires_at: u64,
) -> Vec<u8> {
    let signed_expires_at = signed_at + 300;
    let pre = tee_market_api::offer_preimage_with_boost(
        &me(),
        &[seller; 32],
        &offer,
        signed_expires_at,
        1,
        DEAL_NETWORK_FEE,
        0,
        0,
        signed_at,
    )
    .unwrap_or_default();
    SellArgs {
        wallet_pubkey: [seller; 32],
        registration: Registration {
            miner_pubkey: miner(seller).verifying_key().to_bytes(),
            tls_spki_sha256: [7; 32],
            platform: 2,
            release_id: [1; 32],
            issued_at: 0,
            expires_at,
        },
        offer,
        signed_at,
        boost_previous_signed_at: 0,
        boost_through: 0,
        add_slots: 1,
        slot_backing: DEAL_NETWORK_FEE,
        expires_at: signed_expires_at,
        offer_sig: signer.sign(&sha256(&pre)).to_bytes(),
        protected: None,
    }
    .to_body()
}

pub(super) fn sign_sell_args(args: &mut SellArgs, signer: &SigningKey) {
    let preimage = offer_preimage_with_boost(
        &me(),
        &args.wallet_pubkey,
        &args.offer,
        args.expires_at,
        args.add_slots,
        args.slot_backing,
        args.boost_previous_signed_at,
        args.boost_through,
        args.signed_at,
    )
    .unwrap();
    args.offer_sig = signer.sign(&sha256(&preimage)).to_bytes();
}

pub(super) fn sell_args(seller: u8, signed_at: u64) -> SellArgs {
    SellArgs::from_body(&sell(seller, signed_at)).unwrap()
}

pub(super) fn sell(seller: u8, signed_at: u64) -> Vec<u8> {
    sell_body(seller, &miner(seller), offer(), signed_at, 100_000)
}

fn sell_with_slots(seller: u8, signed_at: u64, slots: u32) -> Vec<u8> {
    let mut args = SellArgs::from_body(&sell(seller, signed_at)).unwrap();
    args.add_slots = slots;
    sign_sell_args(&mut args, &miner(seller));
    args.to_body()
}

fn renewal_sell(seller: u8, signed_at: u64) -> Vec<u8> {
    let mut args = sell_args(seller, signed_at);
    args.add_slots = 0;
    sign_sell_args(&mut args, &miner(seller));
    args.to_body()
}

fn listed() -> Vec<u8> {
    listed_with_slots(2)
}

fn listed_with_slots(slots: u32) -> Vec<u8> {
    ok(
        &ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell_with_slots(SELLER, NOW.into(), slots),
            u128::from(slots) * OFFER_DEAL_FEE,
            NOW,
        ),
    )
    .0
}

pub(super) fn order_body(prices: Prices, ctx: u32) -> Vec<u8> {
    order_body_for(ENDPOINT, prices, ctx)
}

fn order_body_for(provider: &[u8], prices: Prices, ctx: u32) -> Vec<u8> {
    OrderArgs {
        seller_wallet: wallet(SELLER),
        provider: sha256(provider).to_vec(),
        buyer_pubkey: [0xb0; 32],
        buyer_box_pubkey: [0xbc; 32],
        rates: single_rates(prices, ctx),
        covered: None,
        protected: None,
    }
    .to_body()
}

/// No contract assigns an order to a seller: of two sellers with the same offer the Book opens the
/// deal with the one whose wallet the buyer's own order names.
#[test]
fn an_order_opens_its_deal_with_the_seller_that_it_names() {
    let sellers = [SELLER, 7];
    let mut state = ready();
    for seller in sellers {
        let mut args = sell_args(seller, NOW.into());
        args.add_slots = 2;
        sign_sell_args(&mut args, &miner(seller));
        let funds = 2 * OFFER_DEAL_FEE;
        let call = to(
            wallet(seller),
            method::MARKET_SELL,
            args.to_body(),
            funds,
            NOW,
        );
        state = ok(&state, call).0;
    }
    for seller in sellers {
        let order = OrderArgs {
            seller_wallet: wallet(seller),
            provider: sha256(&offer().provider).to_vec(),
            buyer_pubkey: [0xb0; 32],
            buyer_box_pubkey: [0xbc; 32],
            rates: single_rates(PRICES, CTX),
            covered: None,
            protected: None,
        };
        let call = to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order.to_body(),
            money(),
            NOW + 1,
        );
        let (_, out) = ok(&state, call);
        assert_eq!(dealt(&out).terms.seller.wallet, wallet(seller));
    }
}

#[test]
fn each_provider_has_its_own_offer_funds_and_replay_check() {
    let sell = |state: &[u8], provider: &[u8], time: u32, funds| {
        let mut offer = offer();
        offer.provider = provider.to_vec();
        let add_slots = (funds / OFFER_DEAL_FEE) as u32;
        let mut args = sell_args(SELLER, time.into());
        args.offer = offer;
        args.add_slots = add_slots;
        sign_sell_args(&mut args, &miner(SELLER));
        let call = to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            funds,
            time,
        );
        ok(state, call).0
    };
    let state = sell(&ready(), &endpoint(b"a"), NOW, 2 * OFFER_DEAL_FEE);
    let state = sell(&state, &endpoint(b"b"), NOW, 3 * OFFER_DEAL_FEE);
    let state = sell(&state, &endpoint(b"a"), NOW + 1, 0);
    let mut offers = book(&state).offers;
    // The book orders offers by provider id; compare them by endpoint.
    offers.sort_by(|a, b| a.provider.cmp(&b.provider));
    assert_eq!(offers.len(), 2);
    assert_eq!(
        (offers[0].signed_at, offers[0].funds),
        (u64::from(NOW + 1), 2 * OFFER_DEAL_FEE)
    );
    assert_eq!(
        (offers[1].signed_at, offers[1].funds),
        (u64::from(NOW), 3 * OFFER_DEAL_FEE)
    );

    let (state, out) = ok(
        &state,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body_for(&endpoint(b"b"), PRICES, CTX),
            money(),
            NOW + 1,
        ),
    );
    assert_eq!(dealt(&out).terms.seller.provider, endpoint(b"b"));
    let (state, out) = ok(
        &state,
        to(
            wallet(SELLER),
            method::MARKET_WITHDRAW,
            withdraw_body(&endpoint(b"a")),
            0,
            NOW + 1,
        ),
    );
    assert_eq!(
        testing::fields(&out.event_intents[0])[0],
        ("provider".into(), sha256(&endpoint(b"a")).to_vec())
    );
    let offers = book(&state).offers;
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].provider, endpoint(b"b"));
    assert_eq!(offers[0].funds, 2 * OFFER_DEAL_FEE);
}

pub(super) fn covered_money() -> u128 {
    let rates = single_rates(PRICES, CTX);
    economics::checked_min_opening_money_for_rates_with_coverage(
        &rates,
        rates.reserve(None).unwrap(),
        values().commission_bp,
        true,
    )
    .unwrap()
}

pub(super) fn money() -> u128 {
    let rates = single_rates(PRICES, CTX);
    let market = values();
    economics::checked_min_manual_order_money_for_rates(
        &rates,
        rates.reserve(None).unwrap(),
        market.commission_bp,
        0,
    )
    .unwrap()
}

#[test]
fn external_seller_deploys_a_canonical_book_without_any_listing() {
    for deployer in [
        Caller::Internal(avm(wallet(SELLER))),
        Caller::Internal(avm(a(9))),
        Caller::External([1; 32]),
    ] {
        let status = deploy_book_by(deployer).status_code;
        if matches!(deployer, Caller::External(_)) {
            assert_eq!(status, 0);
        } else {
            assert_eq!(status, 1001);
        }
    }
    // B13: Init emits tee.book.created and sends no listing request; the
    // numeric market snapshot alone makes the Book ready.
    let out = deploy_book();
    let s = testing::state(&out);
    assert_book_created(&out);
    assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
    assert_eq!(book(&s).market, None);
    // B §5: a new Book trades once someone paid for its first list reading.
    let s = synced(&s);
    let (s, _) = ok(
        &s,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell(SELLER, NOW.into()),
            1_000 * OFFER_DEAL_FEE,
            NOW,
        ),
    );
    assert_eq!(
        call(
            &s,
            to(
                wallet(BUYER),
                method::MARKET_ORDER,
                order_body(PRICES, CTX),
                money(),
                NOW,
            ),
        )
        .status_code,
        0
    );
    // N1: the retired listing methods have no effect on a new Book.
    // The historical selectors of `market.book_values`, `market.listed` and
    // `market.delisted`, whose complete body from the parameters contract was one of these two.
    for method_id in [
        0xd73f_b69d_06cf_3444,
        0xad66_241e_5c4c_0111,
        0x8c08_3a4d_3381_e849,
    ] {
        for from in [params(), wallet(STRANGER)] {
            for body in [
                common::abi_bytes(&[]),
                tee_market_api::RECEIVE_BODY.to_vec(),
            ] {
                assert_eq!(
                    refused(&s, to(from, method_id, body, 0, NOW)),
                    status::MALFORMED
                );
            }
        }
    }
    let mut wrong = Call::new(
        avm(me()),
        Caller::Internal(avm(wallet(SELLER))),
        0xd3,
        envelope(
            shared().ids.packages.book,
            shared().gosh,
            &[6; 32],
            &k1::shared_init(&shared()),
        ),
        NOW,
    );
    wrong.value = vec![];
    assert_eq!(testing::init::<Book>(wrong).status_code, status::MALFORMED);
}

#[test]
fn an_offer_is_stored_only_as_its_miner_signed_it() {
    let s = ready();
    let (s2, out) = ok(
        &s,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell(SELLER, NOW.into()),
            1_000 * OFFER_DEAL_FEE,
            NOW,
        ),
    );
    let stored = &book(&s2).offers[0];
    assert_eq!(
        (stored.signed_at, stored.expires_at),
        (u64::from(NOW), u64::from(NOW) + 300)
    );
    assert_eq!(out.event_intents[0].event_name, event::OFFER_STORED);
    assert_eq!(
        refused(
            &s,
            to(
                wallet(STRANGER),
                method::MARKET_SELL,
                sell(SELLER, NOW.into()),
                1_000 * OFFER_DEAL_FEE,
                NOW
            )
        ),
        1001
    );
    assert_eq!(
        refused(
            &s,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                sell_body(SELLER, &miner(SELLER), offer(), NOW.into(), NOW.into()),
                0,
                NOW
            )
        ),
        1003
    );
    let mut bad_prices = offer();
    chat_line(&mut bad_prices.rates, 1, 0).price = PRICES.input + 1;
    assert_eq!(
        refused(
            &s,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                sell_body(SELLER, &miner(SELLER), bad_prices, NOW.into(), 100_000),
                0,
                NOW
            )
        ),
        1002
    );
    assert_eq!(
        refused(
            &s,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                sell_body(SELLER, &miner(9), offer(), NOW.into(), 100_000),
                0,
                NOW
            )
        ),
        1303
    );
    let mut tampered = SellArgs::from_body(&sell(SELLER, NOW.into())).unwrap();
    chat_line(&mut tampered.offer.rates, 4, 0).price -= 1;
    assert_eq!(
        refused(
            &s,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                tampered.to_body(),
                0,
                NOW
            )
        ),
        1303
    );
    assert_eq!(
        refused(
            &s,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                sell(SELLER, u64::from(NOW) - 300),
                1_000 * OFFER_DEAL_FEE,
                NOW
            )
        ),
        1303
    );
    assert_eq!(
        refused(
            &s2,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                sell(SELLER, NOW.into()),
                1_000 * OFFER_DEAL_FEE,
                NOW + 1
            )
        ),
        1303
    );
    let (s3, _) = ok(
        &s2,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell(SELLER, u64::from(NOW) + 1),
            1_000 * OFFER_DEAL_FEE,
            NOW + 1,
        ),
    );
    assert_eq!(book(&s3).offers.len(), 1);
    let (s4, out) = ok(
        &s3,
        to(
            wallet(SELLER),
            method::MARKET_WITHDRAW,
            Vec::new(),
            0,
            NOW + 2,
        ),
    );
    assert!(book(&s4).offers.is_empty());
    assert_eq!(out.event_intents[0].event_name, event::OFFER_DELETED);
}

/// B1, G10: a version lives at most the offer lifetime and its registration; a renewal keeps the
/// replay horizon and, while the offer lives, the backing of its slots.
#[test]
fn a_version_keeps_its_limits_and_a_renewal_its_horizon_and_backing() {
    let now = u64::from(NOW);
    let sell = |signed_at: u64, expires_at: u64, registered: u64, backing: u128| {
        let mut args = sell_args(SELLER, signed_at);
        args.expires_at = expires_at;
        args.registration.expires_at = registered;
        args.slot_backing = backing;
        sign_sell_args(&mut args, &miner(SELLER));
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            1_000 * OFFER_DEAL_FEE,
            signed_at.try_into().unwrap(),
        )
    };
    let life = now + u64::from(values().offer_lifetime_s);
    let backing = OFFER_DEAL_FEE;
    let s = ready();
    ok(&s, sell(now, life, 100_000, backing));
    let over = sell(now, life + 1, 100_000, backing);
    assert_eq!(refused(&s, over), status::BAD_OFFER);
    let unregistered = sell(now, now + 200, now + 199, backing);
    assert_eq!(refused(&s, unregistered), status::BAD_OFFER);

    let s = ok(&s, sell(now, now + 200, now + 200, backing)).0;
    ok(&s, sell(now + 1, now + 200, 100_000, backing));
    let shorter = sell(now + 1, now + 199, 100_000, backing);
    assert_eq!(refused(&s, shorter), status::BAD_OFFER);
    let repriced = sell(now + 1, now + 200, 100_000, backing + 1);
    assert_eq!(refused(&s, repriced), status::BAD_OFFER);
    ok(&s, sell(now + 200, now + 400, 100_000, backing + 1));
}

#[test]
fn an_order_creates_a_stream_with_the_offer_terms() {
    let s = ok(
        &ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell_with_slots(SELLER, NOW.into(), 2),
            1_000 * OFFER_DEAL_FEE,
            NOW,
        ),
    )
    .0;
    let m = money();
    let (s2, out) = ok(
        &s,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            m,
            NOW + 1,
        ),
    );
    let b = book(&s2);
    assert_eq!(b.order_counter, 1);
    let deal = dealt(&out);
    let terms = &deal.terms;
    assert_eq!(chat_context(&terms.seller.rates), CTX);
    assert_eq!(
        deal.stream,
        k1::stream(&me(), &stream_code().package_id, 1, terms)
    );
    let o = &out.outbound_intents[0];
    assert_eq!(
        (o.destination, o.method_id),
        (avm(deal.stream), stream_code().deploy_method)
    );
    assert_eq!(
        o.extra[0].amount,
        m - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE + OFFER_DEAL_FEE
    );
    // Owner decision 24.11: the deploy asks for a callback, handled by market.deployed.
    assert_eq!(out.callback_intents.len(), 1);
    assert_eq!(
        out.callback_intents[0].handler_method_id,
        method::MARKET_DEPLOYED
    );
    assert_eq!(o.fuel_fee_shells, tee_market_api::STREAM_DEPLOY_FUEL);
    // Owner decision 22.11: the deal is published when the book accepts the
    // order; no deployment receipt follows and the book keeps no deal list.
    assert_eq!(out.event_intents.len(), 2);
    assert_compact_ordinary_deploy(&out, &deal);
    assert_eq!(deal.counter, b.order_counter);
    assert_eq!(
        terms.to_bytes().len(),
        453 + terms.seller.rates.bytes_len() + terms.seller.provider.len()
    );
    let mut expected = vec![RetainedBookRecord::Deploy {
        account: deal.stream.account_id(),
        counter: 1,
        handover_backing: terms.handover_backing,
    }];
    expected.extend(tee_market_api::book::stream_init_records(
        deal.stream.account_id(),
        1,
        &k1::stream_init(terms),
    ));
    assert_eq!(
        s2.len(),
        s.len()
            + expected.len() * RetainedBookRecord::LEN
            + tee_market_api::book::REFERRAL_FOOTER_LEN
    );
    assert_eq!(retained_of(&b), expected);
}

#[test]
fn deployed_event_preserves_the_full_counter_and_deal_money() {
    let (_, out) = ok(
        &listed(),
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW,
        ),
    );
    let deal = dealt(&out);
    let mut terms = deal.terms;
    let counter: u64 = 0x0102_0304_0506_0708;
    terms.deal_money = (1u128 << 120) + 123;
    let [("terms", EventValue::Data(bytes))] = deployed_fields(deal.stream, counter, &terms) else {
        panic!("one data field");
    };
    assert_eq!(bytes.len(), 353);
    assert_eq!(&bytes[296..304], &counter.to_be_bytes());
    assert_eq!(&bytes[304..320], &terms.deal_money.to_be_bytes());
}

#[test]
fn order_coverage_and_deploy_reserve_use_the_fixed_rent_interval() {
    assert_eq!(tee_market_api::STREAM_RENT_RESERVE_S, 4_800);
    let market = values();
    let rates = single_rates(PRICES, CTX);
    let deal_fee = economics::deal_network_fee_for_rates(&rates);
    assert_eq!(
        deal_fee,
        tee_market_api::INIT_FEE
            + CALLBACK_FEE
            + tee_market_api::STREAM_DEPLOY_ROUTE
            + tee_market_api::STREAM_OPENING_ROUTES
            + economics::stream_rent_bytes(&rates) * 4_800
            + tee_market_api::PAYOUT_FEE
            + tee_market_api::STREAM_TERMINAL_ROUTES
    );
    let mut b = book(&ready());
    b.market = Some(market);
    let mut args = sell_args(SELLER, NOW.into());
    args.slot_backing = deal_fee;
    sign_sell_args(&mut args, &miner(SELLER));
    let mut vectors = String::new();
    let state = encode(&b).0;
    let sell = to(
        wallet(SELLER),
        method::MARKET_SELL,
        args.to_body(),
        deal_fee,
        NOW,
    );
    vectors.push_str(&testing::vector::<Book>("fixed-rent-sell", &state, &sell));
    let (s, _) = ok(&state, sell);
    let worst = single_rates(PRICES, CTX).reserve(None).unwrap();
    let minimum = economics::checked_min_manual_order_money_for_rates(
        &single_rates(PRICES, CTX),
        worst,
        market.commission_bp,
        0,
    )
    .unwrap();
    let order = |value| {
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            value,
            NOW + 1,
        )
    };
    let short = order(minimum - 1);
    vectors.push_str(&testing::vector::<Book>(
        "fixed-rent-one-unit-short",
        &s,
        &short,
    ));
    assert_eq!(refused(&s, short), status::NOT_COVERED);
    let exact = order(minimum);
    vectors.push_str(&testing::vector::<Book>(
        "fixed-rent-exact-order",
        &s,
        &exact,
    ));
    let (s, out) = ok(&s, exact);
    assert_eq!(book(&s).order_counter, 1);
    assert_eq!(
        out.outbound_intents[0].extra[0].amount,
        minimum - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE + deal_fee
    );
    if let Some(path) = std::env::var_os("MARKET_BOOK_FIXED_RENT_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

#[test]
fn large_rate_order_funds_deploy_and_opened_separately_from_principal() {
    let rates = Rates {
        text_sha256: sha256(&[]),
        lines: (0..=1)
            .flat_map(|kind| {
                (1..=512).map(move |up_to| tee_market_api::RateLine {
                    kind,
                    size: 0,
                    variant: 0,
                    up_to,
                    price: 1,
                })
            })
            .collect(),
    };
    assert!(rates.valid());
    let deploy_fuel = economics::stream_deploy_fuel(&rates);
    let route = economics::stream_deploy_route_for_rates(&rates);
    let fee = economics::deal_network_fee_for_rates(&rates);
    assert!(deploy_fuel > tee_market_api::STREAM_DEPLOY_FUEL);
    assert!(
        economics::stream_opening_routes_for_rates(&rates) > tee_market_api::STREAM_OPENING_ROUTES
    );
    let mut args = sell_args(SELLER, NOW.into());
    args.offer.rates = rates.clone();
    args.slot_backing = fee;
    sign_sell_args(&mut args, &miner(SELLER));
    let state = ok(
        &ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            fee,
            NOW,
        ),
    )
    .0;
    let principal = rates.reserve(None).unwrap();
    let money =
        economics::checked_min_opening_money_for_rates(&rates, principal, values().commission_bp)
            .unwrap();
    let order = |amount| {
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_v4(rates.clone()).to_body(),
            amount,
            NOW + 1,
        )
    };
    assert_eq!(refused(&state, order(money - 1)), status::NOT_COVERED);
    let (_, output) = ok(&state, order(money));
    let deploy = output
        .outbound_intents
        .iter()
        .find(|intent| intent.method_id == stream_code().deploy_method)
        .unwrap();
    assert_eq!(deploy.fuel_fee_shells, deploy_fuel);
    assert_eq!(deploy.extra[0].amount, money + fee - route - CALLBACK_FEE);
    let (_, _, terms) = deal_v4(&output);
    assert_eq!(terms.deal_money, money);
    assert_eq!(terms.handover_backing, fee);
}

#[test]
fn an_underfunded_slot_cannot_cover_the_fixed_deal_fee() {
    // The fee covers the fixed reserve for this exact rate-list footprint.
    let rates = single_rates(PRICES, CTX);
    let fee = economics::deal_network_fee_for_rates(&rates);
    let mut b = book(&listed());
    b.offers[0].slot_backing = fee - 1;
    b.offers[0].funds = u128::from(b.offers[0].remaining_slots) * (fee - 1);
    let state = encode(&b).0;
    assert_eq!(
        refused(
            &state,
            to(
                wallet(BUYER),
                method::MARKET_ORDER,
                order_body(PRICES, CTX),
                money(),
                NOW + 2
            )
        ),
        status::NOT_COVERED
    );
}

/// B1, B2, G8: a new offer adds exactly `OFFER_LEN` bytes to Book state.
/// Its native rent is reserved for twice the configured offer lifetime, at
/// the stand's unchanged one SHELL base unit per byte-second.
#[test]
fn a_new_offer_adds_exactly_the_offer_record_that_offer_rent_charges() {
    let ready = ready();
    let (state, _) = ok(
        &ready,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell(SELLER, NOW.into()),
            OFFER_DEAL_FEE,
            NOW,
        ),
    );
    let grown = state.len() - ready.len();
    assert_eq!(grown, tee_market_api::book::OFFER_LEN);
    let lifetime = values().offer_lifetime_s;
    assert_eq!(
        tee_market_api::book::offer_rent(lifetime),
        grown as u128 * u128::from(lifetime) * 2
    );
}

#[test]
fn sell_requires_and_separates_the_offer_storage_rent() {
    // The Book's fee comes on top of the rent and the backing.
    let rent = tee_market_api::book::offer_rent(values().offer_lifetime_s)
        + tee_market_api::book_call_funding(method::MARKET_SELL);
    let sale = |attached, time: u32| {
        let mut call = to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell(SELLER, time.into()),
            0,
            time,
        );
        call.value = vec![(SHELL_CURRENCY_ID, attached)];
        call.balance = call.value.clone();
        call
    };
    let ready = ready();
    let mut vectors = std::env::var_os("MARKET_BOOK_DOUBLE_RENT_VECTORS")
        .map(|path| std::fs::File::create(path).unwrap());
    let mut record = |name: &str, state: &[u8], mut c: Call, expected: u32| {
        use std::io::Write as _;
        let Some(file) = vectors.as_mut() else {
            return;
        };
        // Deliberately high receiver reserve must not add cleanup.
        c.fuel = HIGH_BOOK_RESERVE;
        let raw = market_input(state, &c);
        let out = Book::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, expected, "{name}");
        let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
        writeln!(file, r#"{{"name":"{name}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":128000000,"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"128","route":"paid","remainder":"burn"}}}}"#, hex(&raw), hex(&encode_message_output(&out).unwrap())).unwrap();
    };
    assert_eq!(refused(&ready, sale(rent - 1, NOW)), status::NOT_COVERED);
    assert_eq!(
        refused(&ready, sale(rent + OFFER_DEAL_FEE - 1, NOW)),
        status::NOT_COVERED
    );
    // Funding the old single-lifetime storage reserve plus the exact slot
    // backing is now insufficient; only the additional rent is required.
    let old_rent = u128::from(values().offer_lifetime_s) * tee_market_api::book::OFFER_LEN as u128;
    record(
        "book-rent-old-single-rejected",
        &ready,
        sale(rent - old_rent + OFFER_DEAL_FEE, NOW),
        status::NOT_COVERED,
    );
    record(
        "book-rent-double-accepted",
        &ready,
        sale(rent + OFFER_DEAL_FEE, NOW),
        0,
    );
    assert_eq!(
        refused(&ready, sale(rent - old_rent + OFFER_DEAL_FEE, NOW)),
        status::NOT_COVERED
    );
    let (state, _) = ok(&ready, sale(rent + OFFER_DEAL_FEE, NOW));
    let signed = SellArgs::from_body(&sell(SELLER, NOW.into())).unwrap();
    let stored = book(&state).offers[0].clone();
    assert_eq!(stored.expires_at, signed.expires_at);
    assert_eq!(stored.slot_backing, signed.slot_backing);
    assert_eq!(stored.rates_sha256, signed.offer.rates.digest());
    assert_eq!(
        refused(&state, sale(rent - 1, NOW + 1)),
        status::NOT_COVERED
    );
    assert_eq!(book(&state).offers[0].funds, OFFER_DEAL_FEE);
    assert_eq!(State::open(&state).unwrap().liabilities, OFFER_DEAL_FEE);

    let withdrawal = to(
        wallet(SELLER),
        method::MARKET_WITHDRAW,
        Vec::new(),
        0,
        NOW + 1,
    );
    record(
        "book-rent-double-exact-backing-refund",
        &state,
        withdrawal.clone(),
        0,
    );
    let (state, out) = ok(&state, withdrawal);
    assert!(book(&state).offers.is_empty());
    assert_eq!(State::open(&state).unwrap().liabilities, 0);
    let returned = out
        .outbound_intents
        .iter()
        .find(|message| message.destination == avm(wallet(SELLER)))
        .and_then(|message| message.extra.first())
        .map(|amount| amount.amount)
        .unwrap();
    assert_eq!(returned, OFFER_DEAL_FEE);
}

fn with_deal() -> (Vec<u8>, Deal) {
    let (s, out) = ok(
        &listed(),
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 1,
        ),
    );
    (s, dealt(&out))
}

#[test]
fn closed_comes_only_from_a_stream_of_this_book_and_funds_b10() {
    let (mut s, p) = with_deal();
    let stream = p.stream;
    let body = closed_body(&p, 1, 10_000);
    let closed = |from: Address, body: Vec<u8>, balance: u128| {
        let mut c = to(from, method::MARKET_CLOSED, body, 50, NOW + 5);
        c.balance = vec![(2, balance)];
        c
    };
    assert_eq!(refused(&s, closed(a(9), body.clone(), 0)), 1001);
    // The legacy `market.commission` is gone: even the stream's call of it
    // is malformed.
    assert_eq!(
        refused(
            &s,
            to(
                stream,
                method::MARKET_COMMISSION,
                p.terms.to_bytes(),
                50,
                NOW + 5
            )
        ),
        status::MALFORMED
    );
    let (_, out) = ok(&s, closed(stream, body.clone(), 0));
    assert!(out.outbound_intents.is_empty());
    let shared = shared();
    let order = [
        k1::verifier(&shared, tee_market_api::platform::SNP).unwrap(),
        k1::verifier(&shared, tee_market_api::platform::TDX).unwrap(),
        k1::verifier(&shared, tee_market_api::platform::NITRO).unwrap(),
        k1::code_store(&shared),
        k1::mining_root(&shared),
        k1::parameters(&shared),
    ];
    let keep = values().book_keep as u128
        + values().top_up as u128
        + ROUTE
        + book(&s).offers.iter().map(|o| o.funds).sum::<u128>();
    for i in 0..7 {
        let (next, out) = ok(&s, closed(stream, body.clone(), keep + 1));
        let o = &out.outbound_intents[0];
        assert_eq!(
            (o.destination, o.extra[0].amount),
            (avm(order[(i % 6) as usize]), values().top_up.into())
        );
        s = next;
    }
    assert!(ok(&s, closed(stream, body.clone(), keep))
        .1
        .outbound_intents
        .is_empty());
}

#[test]
fn closed_and_ended_are_proven_by_the_dapp_and_exact_framing() {
    let (s, p) = with_deal();
    let closed = closed_body(&p, 1, 0);
    let ended = EndedArgs {
        handover: false,
        seller_wallet: p.terms.seller.wallet,
    }
    .to_body();
    // Any account of the book's DApp other than the book is one of its
    // streams; another DApp (even the same account id) and the book itself
    // are not.
    let sibling = Address::new(me().dapp_id(), [0x77; 32]);
    let foreign = Address::new([0x66; 32], p.stream.account_id());
    for (m, body) in [
        (method::MARKET_CLOSED, &closed),
        (method::MARKET_ENDED, &ended),
    ] {
        assert_eq!(
            ok(&s, to(p.stream, m, body.clone(), 0, NOW + 5))
                .1
                .status_code,
            0
        );
        assert_eq!(
            ok(&s, to(sibling, m, body.clone(), 0, NOW + 5))
                .1
                .status_code,
            0
        );
        for from in [foreign, me(), a(9), wallet(BUYER), params()] {
            assert_eq!(
                refused(&s, to(from, m, body.clone(), 0, NOW + 5)),
                status::UNAUTHORIZED,
                "{m:x} from {from:?}"
            );
        }
        for length in [0u8, 2, 0xff] {
            let mut bad = body.clone();
            bad[0] = length;
            assert_eq!(
                refused(&s, to(p.stream, m, bad, 0, NOW + 5)),
                status::MALFORMED,
                "{m:x} length {length}"
            );
        }
    }
}

#[test]
fn a_closed_paid_entry_updates_the_hour_and_keeps_only_b6_event_fields() {
    let (s, d) = with_deal();
    let s = mining(&s);
    let mut args = ClosedArgs::from_body(&closed_body(&d, 17, 9)).unwrap();
    args.list.rows[0].status = 1;
    set_chat_row(&mut args.list.rows[0], &args.rates, 20, 4, 3, 0, 0);
    args.amount = args.rates.amount(20, 3, 0, 0, 4).unwrap();
    let (s, out) = ok(
        &s,
        to(d.stream, method::MARKET_CLOSED, args.to_body(), 0, NOW + 1),
    );
    assert_eq!(
        legacy_totals(&book(&s).boosts.current),
        legacy_totals(&hour_totals(
            17,
            3,
            4,
            0,
            0,
            1,
            67_000_000,
            SellerClass::Sole(d.terms.seller.wallet)
        ))
    );
    let event = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::REQUEST_CLOSED)
        .unwrap();
    assert_eq!(testing::event_size(event), 333);
    assert!(testing::event_size(event) <= common::MAX_EVENT_BYTES);
    let fields = testing::fields(event);
    assert_eq!(
        fields.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        [
            "amount",
            "commission",
            "count",
            "report_hash",
            "seller_wallet",
            "stream"
        ]
    );
    assert_eq!(testing::field(event, "count"), Some(1));
    assert_eq!(testing::field(event, "amount"), Some(args.amount));
    assert_eq!(
        fields.iter().find(|(n, _)| n == "report_hash").unwrap().1,
        args.report_hash
    );
    assert_eq!(
        fields.iter().find(|(n, _)| n == "stream").unwrap().1,
        d.stream.0
    );
    assert_eq!(
        fields.iter().find(|(n, _)| n == "seller_wallet").unwrap().1,
        d.terms.seller.wallet.0
    );
}

fn names(e: &EventIntent) -> Vec<String> {
    let b = &e.fields_binary;
    let n = u16::from_le_bytes([b[0], b[1]]) as usize;
    let mut at = 4;
    let mut v = Vec::new();
    for _ in 0..n {
        let nl = u16::from_le_bytes([b[at], b[at + 1]]) as usize;
        let vl = u16::from_le_bytes([b[at + 3], b[at + 4]]) as usize;
        v.push(String::from_utf8(b[at + 5..at + 5 + nl].to_vec()).unwrap());
        at += 5 + nl + vl;
    }
    v
}

/// A live offer and actual failed deploy value with original backing.
pub(super) fn with_obligations() -> Vec<u8> {
    let (state, deal) = with_deal();
    let out = call(
        &state,
        capacity_callback(deal.stream, 63, 40, StateOutputMode::FullReplace),
    );
    assert_eq!(out.status_code, 0);
    let state = testing::state(&out);
    let b = book(&state);
    assert!(!b.offers.is_empty());
    assert_eq!(
        b.failed.0,
        [FailedDeploy {
            stream: deal.stream,
            amount: 40
        }]
    );
    let mut expected = tee_market_api::book::stream_init_records(
        deal.stream.account_id(),
        deal.counter,
        &k1::stream_init(&deal.terms),
    );
    expected.insert(
        0,
        RetainedBookRecord::FailedBacking {
            account: deal.stream.account_id(),
            handover_backing: deal.terms.handover_backing,
        },
    );
    assert_eq!(retained_of(&b), expected);
    state
}

#[test]
fn a_failed_stream_deploy_is_kept_by_its_callback_and_refunded_by_one_call() {
    use tee_market_api::codec::Fixed;

    let (s, deal) = with_deal();
    let stream = deal.stream;
    let dealt_backing = deal.terms.handover_backing;
    let callback = |method: u64, code: u32, value: u128, mode: StateOutputMode| {
        let mut c = to(stream, method, Vec::new(), value, NOW + 3);
        c.callback = Some(CallbackHeader {
            status_code: code,
            cause_address: avm(me()),
            cause_msg_hash: [1; 32],
        });
        c.mode = mode;
        c
    };
    // A success releases its reservation; another callback changes nothing.
    let out = call(
        &s,
        callback(method::MARKET_DEPLOYED, 0, 40, StateOutputMode::FullReplace),
    );
    assert_eq!(out.status_code, 0);
    let success = book(&testing::state(&out));
    assert_eq!(book(&s).deploying, 1);
    assert_eq!(success.deploying, 0);
    assert!(retained_of(&success).is_empty());
    assert_eq!(sent_to(&out, stream), [40]);
    assert!(out.event_intents.is_empty() && out.callback_intents.is_empty());
    let out = call(
        &s,
        callback(
            method::MARKET_FUNDED,
            1006,
            990_000,
            StateOutputMode::FullReplace,
        ),
    );
    assert_eq!(out.status_code, 0);
    assert_eq!(testing::state(&out), s);
    assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
    // A failure releases its reservation and appends {stream, amount}.
    let amount = money() - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE + OFFER_DEAL_FEE;
    let out = call(
        &s,
        callback(
            method::MARKET_DEPLOYED,
            63,
            amount,
            StateOutputMode::DataPatchList,
        ),
    );
    assert_eq!(out.status_code, 0);
    let Some(StateUpdate::DataPatchList(p)) = &out.state_update else {
        panic!("a patch")
    };
    assert!(p.len() <= 6);
    // The header, and from the old deploy record on: the failed entry and the
    // record that keeps the original backing (M B5, B14).
    assert!(p.iter().all(|p| {
        p.offset as usize <= tee_market_api::book::HEADER_LEN
            || p.offset as usize
                >= s.len()
                    - tee_market_api::book::REFERRAL_FOOTER_LEN
                    - book(&s).retained.len() * RetainedBookRecord::LEN
    }));
    let kept = testing::applied(&s, &out);
    assert_eq!(kept.len(), s.len() + FailedDeploy::LEN);
    // The failed opening keeps every original S1 byte; only its deploy
    // marker becomes the original backing needed by seller-first reclaim.
    let expected: Vec<_> = retained_of(&book(&s))
        .into_iter()
        .map(|record| match record {
            RetainedBookRecord::Deploy {
                account,
                handover_backing,
                ..
            } => {
                assert_eq!(handover_backing, dealt_backing);
                RetainedBookRecord::FailedBacking {
                    account,
                    handover_backing,
                }
            }
            original => original,
        })
        .collect();
    assert_eq!(retained_of(&book(&kept)), expected);
    assert_eq!(book(&kept).deploying, 0);
    assert_eq!(book(&kept).failed.0, vec![FailedDeploy { stream, amount }]);
    assert_eq!(out.event_intents[0].event_name, "tee.stream.failed");
    assert_eq!(names(&out.event_intents[0]), ["amount", "stream"]);
    assert_eq!(
        testing::field(&out.event_intents[0], "amount"),
        Some(amount)
    );
    assert_eq!(testing::fields(&out.event_intents[0])[1].1, stream.0);
    let full = call(
        &s,
        callback(
            method::MARKET_DEPLOYED,
            63,
            amount,
            StateOutputMode::FullReplace,
        ),
    );
    assert_eq!(testing::state(&full), kept);
    // `market.reclaim` by anyone pays the handover fee to the seller and the
    // rest to the buyer, both less their actual ordinary route (M B14).
    let refund = |from: Address, body: Vec<u8>| to(from, method::MARKET_RECLAIM, body, 0, NOW + 4);
    let mut wrong = deal.clone();
    wrong.counter += 1;
    assert_eq!(
        refused(&kept, refund(a(7), reclaim_body(&wrong))),
        status::CLOSED
    );
    assert_eq!(
        refused(&s, refund(a(7), reclaim_body(&deal))),
        status::CLOSED
    );
    let (_, out) = ok(&kept, refund(a(7), reclaim_body(&deal)));
    let fee = deal.terms.handover_backing;
    let paid: Vec<_> = out
        .outbound_intents
        .iter()
        .map(|o| (addr(o.destination), o.method_id, o.extra[0].amount))
        .collect();
    assert_eq!(
        paid,
        [
            (deal.terms.seller.wallet, method::RECEIVE, fee),
            (
                deal.terms.buyer_wallet,
                method::RECEIVE,
                deal.terms.deal_money - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE
            ),
        ]
    );
    assert!(reclaimed(&out));
    assert!(out.callback_intents.is_empty());
}

#[test]
fn a_reclaim_without_a_matching_retained_failure_is_closed() {
    let (s, deal) = with_deal();
    let mut retained = book(&s);
    retained.failed.0.push(FailedDeploy {
        stream: deal.stream,
        amount: money(),
    });
    let kept = encode(&retained).0;
    let reclaim = |d: &Deal| {
        to(
            a(7),
            method::MARKET_RECLAIM,
            ReclaimArgs {
                counter: d.counter,
                terms: d.terms.clone(),
            }
            .to_body(),
            0,
            NOW + 4,
        )
    };
    for changed in 0..5 {
        let mut wrong = deal.clone();
        match changed {
            0 => wrong.counter = 0,
            1 => wrong.counter += 1,
            2 => wrong.terms.model_hash[0] ^= 1,
            3 => wrong.terms.buyer_wallet = a(9),
            _ => wrong.terms.seller.provider = endpoint(b"other"),
        }
        assert_eq!(refused(&kept, reclaim(&wrong)), status::CLOSED);
    }
    assert_eq!(refused(&s, reclaim(&deal)), status::CLOSED);
    let exact = reclaim(&deal);
    assert_eq!(
        exact.body.len(),
        4 + 8 + 453 + deal.terms.seller.rates.bytes_len() + 3 + deal.terms.seller.provider.len()
    );
    let mut legacy_terms = deal.terms.to_bytes();
    legacy_terms.splice(452..452, 1u64.to_le_bytes());
    let mut legacy = deal.counter.to_le_bytes().to_vec();
    legacy.extend_from_slice(&legacy_terms);
    assert_eq!(
        refused(
            &kept,
            to(
                a(7),
                method::MARKET_RECLAIM,
                common::abi_bytes(&legacy),
                0,
                NOW + 4
            )
        ),
        status::MALFORMED
    );
    // Reject the actual preceding reclaim wire too: its two U32 timing
    // fields followed the full-width provider, before commission and amounts.
    let mut previous = tee_market_api::codec::body_bytes(&exact.body)
        .unwrap()
        .to_vec();
    let commission_at = previous.len() - 36;
    previous.splice(
        commission_at..commission_at,
        [1200u32.to_le_bytes(), 3600u32.to_le_bytes()].concat(),
    );
    let mut old = exact;
    old.body = common::abi_bytes(&previous);
    assert_eq!(refused(&kept, old), status::MALFORMED);
    let mut malformed = reclaim(&deal);
    malformed.body.pop();
    assert_eq!(refused(&kept, malformed), status::MALFORMED);
}

#[test]
fn only_own_deploy_callbacks_release_reserved_capacity() {
    let (s, deal) = with_deal();
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        for code in [0, 63] {
            for changed in 0..4 {
                let mut c = capacity_callback(deal.stream, code, 5, mode);
                match changed {
                    0 => c.method = method::MARKET_FUNDED,
                    1 => c.from = Caller::Internal(avm(a(9))),
                    2 => c.from = Caller::Internal(avm(me())),
                    _ => c.callback.as_mut().unwrap().cause_address = avm(a(9)),
                }
                let out = call(&s, c);
                assert_eq!(out.status_code, 0);
                assert_eq!(testing::applied(&s, &out), s);
                assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
            }
        }
        let out = call(&s, capacity_callback(deal.stream, 0, 0, mode));
        let completed = testing::applied(&s, &out);
        let duplicate = call(&completed, capacity_callback(deal.stream, 63, 5, mode));
        assert_eq!(testing::applied(&completed, &duplicate), completed);
        assert!(duplicate.event_intents.is_empty());
    }
}

#[test]
fn b10_a_forwarded_deploy_return_funds_no_offer_notice() {
    let (s, deal) = with_deal();
    let mut b = book(&s);
    for o in &mut b.offers {
        o.expires_at = u64::from(NOW);
        o.eligible = true;
    }
    let s = encode(&b).0;
    let returned = 10 * OFFER_ROUTE;
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        // No own free balance: only the offers' funds and the returned value.
        let c = holding(&s, capacity_callback(deal.stream, 0, returned, mode), 0);
        let out = call(&s, c);
        assert_eq!(out.status_code, 0);
        assert_eq!(sent_to(&out, deal.stream), vec![returned]);
        assert_eq!(
            out.event_intents
                .iter()
                .filter(|e| e.event_name == event::OFFER_DELETED)
                .count(),
            1
        );
        assert!(out
            .outbound_intents
            .iter()
            .all(|m| m.method_id != method::WALLET_OFFER_OFF));
    }
}

/// Native assertions freeze the callback's effects; the optional raw vectors
/// are replayed at the fixed one-SHELL budget by tests/check_callback_budget.py.
/// B7: the 2,000 live-offer ceiling is reachable with the largest offer
/// records; the next new offer is refused with `full`.
#[test]
fn b7_live_offer_ceiling_with_largest_records() {
    let sell_max = |n: u32| {
        let mut key = [0x91; 32];
        key[..4].copy_from_slice(&n.to_le_bytes());
        let mut args = SellArgs::from_body(&sell(SELLER, NOW.into())).unwrap();
        args.wallet_pubkey = key;
        args.offer.provider = max_endpoint();
        sign_sell_args(&mut args, &miner(SELLER));
        let mut c = to(
            k1::wallet(&shared(), &key),
            method::MARKET_SELL,
            args.to_body(),
            OFFER_DEAL_FEE,
            NOW,
        );
        c.mode = StateOutputMode::DataPatchList;
        c
    };
    let mut state = ready();
    for n in 0..MAX_OFFERS as u32 {
        state = testing::applied(&state, &call(&state, sell_max(n)));
    }
    assert_eq!(book(&state).offers.len(), MAX_OFFERS);
    assert!(state.len() <= MAX_STATE);
    assert_eq!(refused(&state, sell_max(MAX_OFFERS as u32)), status::FULL);
}

#[test]
fn deploy_callback_budget_vectors() {
    use std::fmt::Write as _;
    use std::io::Write as _;
    use tee_market_api::codec::Fixed;

    // Build the largest offers through authenticated sells, with the longest
    // admitted provider ids. A callback must never decode any of these offers.
    let mut state = ready();
    for n in 0..FULL_OFFERS {
        let mut key = [0x91; 32];
        key[..4].copy_from_slice(&(n as u32).to_le_bytes());
        let mut args = SellArgs::from_body(&sell(SELLER, NOW.into())).unwrap();
        args.wallet_pubkey = key;
        args.offer.provider = max_endpoint();
        sign_sell_args(&mut args, &miner(SELLER));
        let mut c = to(
            k1::wallet(&shared(), &key),
            method::MARKET_SELL,
            args.to_body(),
            OFFER_DEAL_FEE,
            NOW,
        );
        c.mode = StateOutputMode::DataPatchList;
        state = testing::applied(&state, &call(&state, c));
    }
    let mut maximum = book(&state);
    // Include the largest boosts history the book retains, not only offers.
    maximum.boosts.first_paid = Some(1);
    maximum.boosts.hour = 25;
    maximum.boosts.buckets = (1..25)
        .map(|hour| HourBucket {
            hour,
            totals: hour_totals(1, 2, 3, 0, 0, 1, 4, SellerClass::Sole(Address([0xff; 64]))),
        })
        .collect();
    assert_eq!(maximum.boosts.buckets.len(), 24);
    assert_eq!(maximum.offers.len(), FULL_OFFERS);
    assert!(maximum
        .offers
        .iter()
        .all(|o| o.provider.len() == tee_market_api::MAX_PROVIDER));

    let actual_header = tee_market_api::book::header_len(&encode(&maximum).0[1..]).unwrap();
    let callback_capacity = admitted_capacity() + actual_header - tee_market_api::book::HEADER_LEN;
    let stream = Address::new(me().dapp_id(), [7; 32]);
    let returned = 123_456;
    let callback = |method, code, amount, mode| {
        let mut c = Call::new(
            avm(me()),
            Caller::Internal(avm(stream)),
            method,
            vec![],
            NOW,
        );
        c.value = vec![(SHELL_CURRENCY_ID, amount)];
        c.balance = vec![(SHELL_CURRENCY_ID, amount)];
        c.callback = Some(CallbackHeader {
            status_code: code,
            cause_address: avm(me()),
            cause_msg_hash: [1; 32],
        });
        c.mode = mode;
        c
    };
    // common::testing::raw_input encodes ordinary internal messages. Insert
    // the canonical callback header before the currency entries and body.
    let raw_callback = |s: &[u8], c: &Call| {
        let mut raw = testing::raw_input(s, c);
        let length_at = 260 + 2 + 20 * c.balance.len() + 4 + s.len();
        let message_at = length_at + 4;
        raw[message_at + 1] = 1;
        let h = c.callback.unwrap();
        let mut header = h.cause_msg_hash.to_vec();
        header.extend_from_slice(&h.cause_address.dapp_id);
        header.extend_from_slice(&h.cause_address.account_id);
        header.extend_from_slice(&h.status_code.to_le_bytes());
        let length = u32::from_le_bytes(raw[length_at..message_at].try_into().unwrap());
        raw[length_at..message_at].copy_from_slice(&(length + header.len() as u32).to_le_bytes());
        raw.splice(message_at + 176..message_at + 176, header);
        raw
    };
    let hex = |bytes: &[u8]| {
        let mut text = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            write!(&mut text, "{b:02x}").unwrap();
        }
        text
    };
    let mut vectors = std::env::var_os("MARKET_BOOK_CALLBACK_VECTORS")
        .map(|path| std::fs::File::create(path).unwrap());
    for (name, mut b, mode, limit) in [
        (
            "foreign-callback-max-offers",
            maximum.clone(),
            StateOutputMode::DataPatchList,
            MAX_STATE,
        ),
        (
            "foreign-callback-state-ceiling",
            maximum.clone(),
            StateOutputMode::DataPatchList,
            MAX_STATE,
        ),
        (
            "foreign-callback-fullreplace-ceiling",
            maximum.clone(),
            StateOutputMode::FullReplace,
            // The wrapper and one balance entry take 59 bytes.
            65_536 - 59,
        ),
    ] {
        use tee_market_api::book::OFFER_LEN;
        let limit = reachable_size(limit);
        let kept = b.retained.len() * RetainedBookRecord::LEN;
        let len = |offers| 1 + actual_header + offers * OFFER_LEN + kept;
        if name != "foreign-callback-max-offers" {
            let count = (0..=FULL_OFFERS)
                .rev()
                .find(|&count| {
                    len(count) <= limit && (limit - len(count)).is_multiple_of(FailedDeploy::LEN)
                })
                .unwrap();
            b.offers.truncate(count);
        }
        let failed = (limit - len(b.offers.len())) / FailedDeploy::LEN;
        b.failed = FailedDeploys(
            (0..failed)
                .map(|n| {
                    let mut account = [0x81; 32];
                    account[..8].copy_from_slice(&(n as u64).to_le_bytes());
                    FailedDeploy {
                        stream: Address::new(me().dapp_id(), account),
                        amount: 1,
                    }
                })
                .collect(),
        );
        b.order_counter = failed as u64;
        let state = encode(&b).0;
        assert_eq!(book(&state), b);
        if name == "foreign-callback-max-offers" {
            assert_eq!(b.offers.len(), FULL_OFFERS);
            assert!(limit - state.len() < FailedDeploy::LEN);
        } else {
            assert_eq!(state.len(), limit);
        }
        // A refusal of a retired listing request is a foreign callback:
        // it is processed at the state ceiling and changes nothing.
        let mut c = retired_listing_refusal(NOW + 1);
        c.mode = mode;
        let raw = raw_callback(&state, &c);
        let out = Book::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0, "{name}");
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
        assert!(out.callback_result_body.is_empty());
        assert!(out.event_intents.is_empty());
        if mode == StateOutputMode::DataPatchList {
            assert_eq!(
                out.state_update,
                Some(StateUpdate::DataPatchList(Vec::new()))
            );
        }
        assert_eq!(testing::applied(&state, &out), state, "{name}");
        if let Some(file) = &mut vectors {
            let output = encode_message_output(&out).unwrap();
            writeln!(file, "{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"1\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}", hex(&raw), hex(&output)).unwrap();
        }
    }
    maximum.deploying = 1;
    maximum.retained.push(RetainedBookRecord::Deploy {
        account: stream.account_id(),
        counter: 1,
        handover_backing: OFFER_DEAL_FEE,
    });
    // Leave room for more than 70 failed deploys beside the largest offers.
    maximum
        .offers
        .truncate(FULL_OFFERS - (72 * 80usize).div_ceil(tee_market_api::book::OFFER_LEN));
    let max_failed = (callback_capacity - encode(&maximum).0.len() - 80) / 80;
    assert!(max_failed > 70);
    for failed in [0, 64, 70, max_failed] {
        let mut b = maximum.clone();
        b.failed = FailedDeploys(vec![
            FailedDeploy {
                stream: a(8),
                amount: 9
            };
            failed
        ]);
        let full = encode(&b).0;
        assert_eq!(book(&full), b);
        assert!(full.len() + 80 <= callback_capacity);
        // All capacity fixtures remain valid BK6 states; arbitrary padding
        // would invalidate its fixed-record lengths and must be refused.
        let mut ceiling = b.clone();
        let extra = (callback_capacity - 80 - full.len()) / 80;
        ceiling.failed.0.extend(vec![
            FailedDeploy {
                stream: a(8),
                amount: 9
            };
            extra
        ]);
        let mut fixtures = vec![
            ("max-offers", full.clone(), StateOutputMode::DataPatchList),
            (
                "state-ceiling",
                encode(&ceiling).0,
                StateOutputMode::DataPatchList,
            ),
        ];
        if failed != max_failed {
            while encode(&b).0.len() + 59 > 65_536 {
                b.offers.pop().unwrap();
            }
            let small = encode(&b).0;
            let mut next = b.clone();
            next.offers.push(maximum.offers[b.offers.len()].clone());
            assert!(encode(&next).0.len() + 59 > 65_536);
            let extra = (65_536 - small.len()) / 80;
            b.failed.0.extend(vec![
                FailedDeploy {
                    stream: a(8),
                    amount: 9
                };
                extra
            ]);
            fixtures.push(("fullreplace-book", small, StateOutputMode::FullReplace));
            fixtures.push((
                "fullreplace-ceiling",
                encode(&b).0,
                StateOutputMode::FullReplace,
            ));
        }
        for (fixture, s, mode) in fixtures {
            for (outcome, method, code, amount) in [
                ("success", method::MARKET_DEPLOYED, 0, returned),
                ("failure", method::MARKET_DEPLOYED, 63, returned),
                ("zero-value", method::MARKET_DEPLOYED, 63, 0),
                ("other-method", method::MARKET_FUNDED, 63, returned),
            ] {
                let name = format!("{fixture}-failed-{failed}-{outcome}");
                let c = callback(method, code, amount, mode);
                let raw = raw_callback(&s, &c);
                let input = decode_message_input(&raw).unwrap();
                assert!(input.message.is_callback());
                let out = Book::process_message(input);
                assert_eq!(out.status_code, 0, "{name}");
                assert!(out.callback_intents.is_empty());
                assert!(out.callback_result_body.is_empty());
                let announced = code != 0 && method == method::MARKET_DEPLOYED;
                let forwarded = code == 0 && method == method::MARKET_DEPLOYED;
                assert_eq!(
                    sent_to(&out, stream),
                    if forwarded { vec![amount] } else { vec![] }
                );
                assert_eq!(out.outbound_intents.len(), usize::from(forwarded));
                let mut expected = s.clone();
                let last = s.len() - RetainedBookRecord::LEN;
                if forwarded || announced {
                    expected[1 + tee_market_api::book::DEPLOYING
                        ..1 + tee_market_api::book::DEPLOYING + 4]
                        .copy_from_slice(&0u32.to_le_bytes());
                }
                if forwarded {
                    expected[1 + tee_market_api::book::GROUP_COUNT
                        ..1 + tee_market_api::book::GROUP_COUNT + 4]
                        .copy_from_slice(&0u32.to_le_bytes());
                    expected.truncate(last);
                }
                if announced {
                    expected[last] = 15; // FailedBacking replaces the original Deploy record.
                                         // BK10 directory preserves counter and exact part count;
                                         // a failed deployment only changes tag and coverage.
                    expected[last + 59] = 0;
                    let count_at = 1 + tee_market_api::book::FAILED_COUNT;
                    let count = u32::from_le_bytes(s[count_at..count_at + 4].try_into().unwrap());
                    expected[count_at..count_at + 4].copy_from_slice(&(count + 1).to_le_bytes());
                    let owed_at = 1 + tee_market_api::book::LIABILITIES;
                    let owed = u128::from_le_bytes(s[owed_at..owed_at + 16].try_into().unwrap());
                    expected[owed_at..owed_at + 16].copy_from_slice(&(owed + amount).to_le_bytes());
                    // The failed list sits just before the retained records.
                    let at = s.len() - book(&s).retained.len() * RetainedBookRecord::LEN;
                    let entry = [&stream.0[..], &amount.to_le_bytes()].concat();
                    expected.splice(at..at, entry);
                }
                assert!(testing::applied(&s, &out) == expected, "{name}");
                assert_eq!(out.event_intents.len(), usize::from(announced), "{name}");
                if announced {
                    let e = &out.event_intents[0];
                    assert_eq!(e.event_name, "tee.stream.failed");
                    assert_eq!(testing::field(e, "amount"), Some(amount));
                    assert_eq!(names(e), ["amount", "stream"]);
                }
                if mode == StateOutputMode::DataPatchList {
                    let Some(StateUpdate::DataPatchList(p)) = &out.state_update else {
                        panic!("{name}: required patch output")
                    };
                    assert!(p.len() <= 6, "{name}");
                    assert!(
                        p.iter()
                            .all(|p| p.offset as usize <= tee_market_api::book::HEADER_LEN
                                || p.offset as usize
                                    >= s.len() - book(&s).retained.len() * RetainedBookRecord::LEN),
                        "{name}"
                    );
                    assert!(
                        p.iter().map(|p| p.new_bytes.len()).sum::<usize>()
                            <= 112 + RetainedBookRecord::LEN,
                        "{name}"
                    );
                }
                if let Some(file) = &mut vectors {
                    let output = encode_message_output(&out).unwrap();
                    writeln!(file, "{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"1\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}", hex(&raw), hex(&output)).unwrap();
                }
            }
        }
        println!(
            "callback failed={failed} max_offers={} state={}",
            maximum.offers.len(),
            full.len(),
        );
    }
    // B7 is also a callback write. Exercise deletion of a seller-index root,
    // both state-output modes, the full state bound, a failed-entry append,
    // an eligible offer's refund and its commission-funded offer_off notice.
    let mut ceiling = maximum.clone();
    ceiling.failed = FailedDeploys(vec![
        FailedDeploy {
            stream: a(8),
            amount: 9
        };
        max_failed
    ]);
    let mut small = maximum.clone();
    while encode(&small).0.len() + 59 > 65_536 {
        small.offers.pop().unwrap();
    }
    let mut small_ceiling = small.clone();
    let extra = (65_536 - encode(&small_ceiling).0.len()) / 80;
    small_ceiling.failed = FailedDeploys(vec![
        FailedDeploy {
            stream: a(8),
            amount: 9
        };
        extra
    ]);
    for (fixture, mut b, mode) in [
        (
            "expired-max-offers",
            maximum.clone(),
            StateOutputMode::DataPatchList,
        ),
        (
            "expired-state-ceiling",
            ceiling,
            StateOutputMode::DataPatchList,
        ),
        (
            "expired-fullreplace-book",
            small,
            StateOutputMode::FullReplace,
        ),
        (
            "expired-fullreplace-ceiling",
            small_ceiling,
            StateOutputMode::FullReplace,
        ),
    ] {
        for offer in &mut b.offers {
            offer.expires_at = u64::from(NOW - 1);
            offer.eligible = true;
        }
        let middle = b.offers.len() / 2;
        b.offers[middle].expires_at = u64::from(NOW - 2);
        let earliest = b.offers[middle].clone();
        let s = encode(&b).0;
        for (outcome, code) in [("success", 0), ("failure", 63)] {
            let name = format!("{fixture}-{outcome}");
            let mut c = callback(method::MARKET_DEPLOYED, code, returned, mode);
            // There is enough commission to pay the optional notice after
            // protecting all other offer and retained-failure liabilities.
            c.balance = vec![(SHELL_CURRENCY_ID, 10_000_000_000_000_000_000)];
            let raw = raw_callback(&s, &c);
            let out = Book::process_message(decode_message_input(&raw).unwrap());
            assert_eq!(out.status_code, 0, "{name}");
            let after = testing::applied(&s, &out);
            let snapshot = book(&after);
            assert_eq!(snapshot.deploying, 0);
            assert_eq!(snapshot.offers.len(), b.offers.len() - 1, "{name}");
            assert!(!snapshot
                .offers
                .iter()
                .any(|o| o.seller_wallet == earliest.seller_wallet));
            assert_eq!(
                snapshot.failed.0.len(),
                b.failed.0.len() + usize::from(code != 0)
            );
            assert_eq!(
                out.event_intents
                    .iter()
                    .filter(|e| e.event_name == event::OFFER_DELETED)
                    .count(),
                1
            );
            assert_eq!(
                out.event_intents
                    .iter()
                    .filter(|e| e.event_name == event::STREAM_FAILED)
                    .count(),
                usize::from(code != 0)
            );
            let forwarded = usize::from(code == 0);
            assert_eq!(out.outbound_intents.len(), 2 + forwarded, "{name}");
            assert_eq!(
                sent_to(&out, stream),
                if forwarded == 1 {
                    vec![returned]
                } else {
                    vec![]
                }
            );
            assert_eq!(out.outbound_intents[forwarded].method_id, method::RECEIVE);
            assert_eq!(
                addr(out.outbound_intents[forwarded].destination),
                earliest.seller_wallet
            );
            assert_eq!(
                out.outbound_intents[forwarded].extra[0].amount,
                earliest.funds - PAYOUT_FEE
            );
            assert_eq!(
                out.outbound_intents[forwarded + 1].method_id,
                method::WALLET_OFFER_OFF
            );
            assert_eq!(
                addr(out.outbound_intents[forwarded + 1].destination),
                earliest.seller_wallet
            );
            assert!(after.len() <= MAX_STATE);
            if let Some(file) = &mut vectors {
                let output = encode_message_output(&out).unwrap();
                writeln!(file, "{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"1\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}", hex(&raw), hex(&output)).unwrap();
            }
        }
    }
    callback_shapes::append(&maximum, &mut vectors);
}

#[test]
fn pricing_v4_long_init_callback_budget_vectors() {
    use std::io::Write;
    use tee_market_api::{CoveredTerms, Protected, RateLine};
    let (_, d) = with_deal();
    let mut terms = d.terms;
    terms.flags = 2;
    terms.seller.provider = max_endpoint();
    terms.protected = Some(Protected {
        tee_profile_sha256: [3; 32],
        offer_evidence_sha256: [4; 32],
    });
    terms.covered = Some(CoveredTerms {
        lease: a(1),
        beneficiary: wallet(SELLER),
        authorization_id: [5; 32],
        referral_bp: 50,
        lease_ends_at: u64::from(NOW) + 3600,
    });
    terms.seller.rates = Rates {
        text_sha256: sha256(&[]),
        lines: Vec::new(),
    };
    for up_to in 1..=Rates::MAX_LINES as u32 {
        terms.seller.rates.lines.push(RateLine {
            kind: 17,
            size: 3,
            variant: 1,
            up_to,
            price: 1_000_000,
        });
        if !terms.seller.rates.valid()
            || !openable_rates(&terms.seller.rates, terms.seller.provider.len(), true)
            || (ReclaimArgs {
                counter: 1,
                terms: terms.clone(),
            })
            .to_body()
            .len()
                + 120
                > tee_market_api::MAX_MESSAGE_BODY
        {
            terms.seller.rates.lines.pop();
            break;
        }
    }
    assert!(terms.seller.rates.valid());
    let init = k1::stream_init(&terms);
    let mut b = book(&capacity_book(0));
    b.init.flags = 2;
    let book_address = k1::book(&shared(), &b.init.model_name, 2);
    let stream = k1::stream(&book_address, &stream_code().package_id, 1, &terms);
    let records = tee_market_api::book::stream_init_records(stream.account_id(), 1, &init);
    assert!(init.len() > 64_000);
    assert!(records.len() > 1700);
    // Exact reservation for failed deployment, covered attribution, and S1.
    b.failed.0.truncate(b.failed.0.len() - records.len() - 3);
    b.deploying = 1;
    b.retained.push(RetainedBookRecord::Deploy {
        account: stream.account_id(),
        counter: 1,
        handover_backing: terms.handover_backing,
    });
    b.retained.extend(records);
    b.retained.push(RetainedBookRecord::CoveredStream {
        account: stream.account_id(),
        beneficiary: wallet(SELLER).account_id(),
        referral_bp: 50,
    });
    let mut population = b.clone();
    let mut counter = 2;
    loop {
        let account =
            k1::stream(&book_address, &stream_code().package_id, counter, &terms).account_id();
        let records = tee_market_api::book::stream_init_records(account, counter, &init);
        if population.failed.0.len() < records.len() + 3 {
            break;
        }
        population
            .failed
            .0
            .truncate(population.failed.0.len() - records.len() - 3);
        population.deploying += 1;
        population.retained.push(RetainedBookRecord::Deploy {
            account,
            counter,
            handover_backing: terms.handover_backing,
        });
        population.retained.extend(records);
        population.retained.push(RetainedBookRecord::CoveredStream {
            account,
            beneficiary: wallet(SELLER).account_id(),
            referral_bp: 50,
        });
        counter += 1;
    }
    population.order_counter = population.order_counter.max(counter);
    assert!(population.deploying > 20);
    let keys: Vec<_> = (0..=25)
        .flat_map(|kind| {
            (0..=8).flat_map(move |size| {
                (0..=10).map(move |variant| RateKey {
                    kind,
                    size,
                    variant,
                })
            })
        })
        .filter(|key| key.valid())
        .map(|key| KeyTotal {
            key,
            count: 1,
            paid: 1_000_000,
        })
        .collect();
    assert_eq!(keys.len(), 441);
    let hour = HourTotals {
        n: 1,
        effective_length: keys
            .iter()
            .filter(|v| v.key.is_result() && v.key.unit() == 2)
            .map(|v| u128::from(v.count))
            .sum(),
        k: 441_000_000,
        class: SellerClass::Sole(wallet(SELLER)),
        keys,
    };
    let mut snapshot = HourTotals::default();
    for _ in 0..24 {
        add_totals(&mut snapshot, &hour).unwrap();
    }
    let history = BookBoosts {
        first_paid: Some(1),
        hour: 25,
        current: hour.clone(),
        buckets: (1..25)
            .map(|h| HourBucket {
                hour: h,
                totals: hour.clone(),
            })
            .collect(),
        snapshot,
    };
    population.boosts = history;
    let mut mixed = b.clone();
    let count = mixed.failed.0.len();
    mixed.failed.0.clear();
    for n in 0..count {
        let mut key = [0x88; 32];
        key[..8].copy_from_slice(&(n as u64).to_le_bytes());
        mixed.retained.push(RetainedBookRecord::OfferReplay {
            key,
            signed_at: NOW.into(),
            expires_at: u64::from(NOW) + 3600,
        });
    }
    let mut small_terms = terms.clone();
    small_terms.covered = None;
    small_terms.protected = None;
    small_terms.seller.provider = ENDPOINT.to_vec();
    small_terms.seller.rates.lines.truncate(1);
    let small_init = k1::stream_init(&small_terms);
    let mut small = book(&capacity_book(0));
    small.init.flags = 2;
    let mut max_stream = Address::new(book_address.dapp_id(), [0; 32]);
    let mut max_counter = 0;
    for counter in 1u64.. {
        let address = k1::stream(
            &book_address,
            &stream_code().package_id,
            counter,
            &small_terms,
        );
        let records =
            tee_market_api::book::stream_init_records(address.account_id(), counter, &small_init);
        if small.failed.0.len() < records.len() + 2 {
            break;
        }
        small
            .failed
            .0
            .truncate(small.failed.0.len() - records.len() - 2);
        small.deploying += 1;
        small.retained.push(RetainedBookRecord::Deploy {
            account: address.account_id(),
            counter,
            handover_backing: small_terms.handover_backing,
        });
        small.retained.extend(records);
        if address.account_id() > max_stream.account_id() {
            max_stream = address;
            max_counter = counter;
        }
    }
    assert!(small.deploying > 1000);
    let mut file = std::env::var_os("MARKET_BOOK_LONG_CALLBACK_VECTORS")
        .map(|path| std::fs::File::create(path).unwrap());
    for (name, b, stream, chosen_counter, init) in [
        ("single", b, stream, 1, &init),
        ("population", population, stream, 1, &init),
        ("mixed", mixed, stream, 1, &init),
        ("small-groups", small, max_stream, max_counter, &small_init),
    ] {
        let state = encode(&b).0;
        assert!(State::open(&state).unwrap().reserved_len().unwrap() <= MAX_STATE);
        println!(
            "long callback init={} rates={} state={} parts={} groups={}",
            init.len(),
            terms.seller.rates.lines.len(),
            state.len(),
            b.retained.len(),
            b.deploying
        );
        for code in [0, 63] {
            let amount = 123456;
            let mut c = capacity_callback(stream, code, amount, StateOutputMode::DataPatchList);
            c.body.clear();
            c.to = avm(book_address);
            c.callback.as_mut().unwrap().cause_address = c.to;
            c.fuel = 1;
            c.balance = vec![(SHELL_CURRENCY_ID, amount)];
            let mut raw = testing::raw_input(&state, &c);
            let length_at = 260 + 2 + 20 * c.balance.len() + 4 + state.len();
            let message_at = length_at + 4;
            raw[message_at + 1] = 1;
            let h = c.callback.unwrap();
            let mut header = h.cause_msg_hash.to_vec();
            header.extend_from_slice(&h.cause_address.dapp_id);
            header.extend_from_slice(&h.cause_address.account_id);
            header.extend_from_slice(&h.status_code.to_le_bytes());
            let length = u32::from_le_bytes(raw[length_at..message_at].try_into().unwrap());
            raw[length_at..message_at]
                .copy_from_slice(&(length + header.len() as u32).to_le_bytes());
            raw.splice(message_at + 176..message_at + 176, header);
            let out = Book::process_message(decode_message_input(&raw).unwrap());
            assert_eq!(out.status_code, 0);
            let after = book(&testing::applied(&state, &out));
            assert_eq!(after.deploying, b.deploying - 1);
            if code == 0 {
                assert!(
                    tee_market_api::book::stream_init(&after.retained, chosen_counter).is_none()
                );
            } else {
                assert_eq!(
                    tee_market_api::book::stream_init(&after.retained, chosen_counter)
                        .unwrap()
                        .1,
                    *init
                );
                assert_eq!(after.failed.0.len(), b.failed.0.len() + 1);
            }
            if name == "population" {
                assert_eq!(
                    tee_market_api::book::stream_init(&after.retained, 2)
                        .unwrap()
                        .1,
                    *init
                );
            }
            if let Some(f) = file.as_mut() {
                let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
                writeln!(f,r#"{{"name":"v4-long-init-callback-{name}-{code}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":1000000,"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"1","route":"paid","remainder":"burn"}}}}"#,hex(&raw),hex(&encode_message_output(&out).unwrap())).unwrap();
            }
        }
    }
}

#[test]
fn events_carry_the_canonical_fields() {
    let s = ready();
    let (_, out) = ok(
        &s,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell(SELLER, NOW.into()),
            1_000 * OFFER_DEAL_FEE,
            NOW,
        ),
    );
    assert_eq!(
        names(&out.event_intents[0]),
        [
            "expires_at",
            "miner_pubkey",
            "provider",
            "rates_sha256",
            "seller_wallet",
            "signed_at",
            "tls_spki_sha256"
        ]
    );
    assert_eq!(out.event_intents[0].topics, vec![me().0.to_vec()]);
    // The event carries the exact canonical rate bytes, including write prices.
    assert_eq!(
        testing::fields(&out.event_intents[0])
            .into_iter()
            .find(|(k, _)| k == "rates_sha256")
            .unwrap()
            .1,
        single_rates(PRICES, CTX).digest()
    );
    assert_eq!(
        testing::joined_numbered(&out.event_intents, "tee.offer.list", "data"),
        single_rates(PRICES, CTX).to_bytes()
    );
    assert_eq!(
        testing::fields(&out.event_intents[0])[4].1,
        wallet(SELLER).0.to_vec()
    );
    let (_, out) = ok(
        &listed(),
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 1,
        ),
    );
    let deal = dealt(&out);
    assert_compact_ordinary_deploy(&out, &deal);
    assert_eq!(
        names(&deploy_book().event_intents[0]),
        ["flags", "model_hash", "model_name"]
    );
}

#[test]
fn offer_and_deployed_events_fit_the_avm_aggregate_limit() {
    for provider in [ENDPOINT.to_vec(), max_endpoint()] {
        let mut o = offer();
        o.provider = provider.clone();
        let (listed, out) = ok(
            &ready(),
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                sell_body(SELLER, &miner(SELLER), o, NOW.into(), 100_000),
                OFFER_DEAL_FEE,
                NOW,
            ),
        );
        let mut all: Vec<String> = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == event::OFFER_STORED)
            .flat_map(names)
            .collect();
        let endpoint = out
            .event_intents
            .iter()
            .find(|e| e.event_name == "tee.offer.endpoint")
            .unwrap();
        assert_eq!(
            names(endpoint),
            [
                "endpoint",
                "provider",
                "seller_wallet",
                "signed_at",
                "slots"
            ]
        );
        assert_eq!(testing::fields(endpoint)[0].1, provider);
        assert_eq!(testing::fields(endpoint)[1].1, sha256(&provider));
        assert_eq!(testing::field(endpoint, "slots"), Some(1));
        all.sort();
        assert_eq!(
            all,
            [
                "expires_at",
                "miner_pubkey",
                "provider",
                "rates_sha256",
                "seller_wallet",
                "signed_at",
                "tls_spki_sha256"
            ]
        );
        for e in &out.event_intents {
            assert!(testing::event_size(e) <= 500);
        }
        let out = call(
            &listed,
            to(
                wallet(BUYER),
                method::MARKET_ORDER,
                order_body_for(&provider, PRICES, CTX),
                money(),
                NOW,
            ),
        );
        assert_eq!(out.status_code, 0);
        let deal = dealt(&out);
        assert_compact_ordinary_deploy(&out, &deal);
        let expected = deployed_fields(deal.stream, deal.counter, &deal.terms);
        let actual = out
            .event_intents
            .iter()
            .find(|e| e.event_name == event::STREAM_DEPLOYED)
            .unwrap();
        let EventValue::Data(projection) = &expected[0].1 else {
            panic!("compact terms")
        };
        assert_eq!(&testing::fields(actual)[0].1, projection);
    }
}

/// #337: a subscriber can recover the *remaining* capacity after the sell,
/// not just the signed increment. The maximum-length endpoint still fits.
#[test]
fn offer_endpoint_event_reports_remaining_slots_after_each_sell() {
    use std::io::Write;

    let provider = max_endpoint();
    let mut state = ready();
    let mut vectors = std::env::var_os("MARKET_BOOK_ENDPOINT_SLOTS_VECTORS")
        .map(|path| std::fs::File::create(path).unwrap());
    for (name, time, add, expected) in [
        ("fresh", NOW, 3, 3),
        ("renewal", NOW + 2, 0, 2),
        ("relist", NOW + 3, 4, 6),
        ("expired-relist", NOW + 304, 1, 1),
    ] {
        if name == "renewal" {
            // Spend one previously listed slot before the zero-add renewal.
            state = ok(
                &state,
                to(
                    wallet(BUYER),
                    method::MARKET_ORDER,
                    order_body_for(&provider, PRICES, CTX),
                    money(),
                    NOW + 1,
                ),
            )
            .0;
        }
        let mut args = sell_args(SELLER, u64::from(time));
        args.offer.provider = provider.clone();
        args.add_slots = add;
        sign_sell_args(&mut args, &miner(SELLER));
        let mut c = to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            u128::from(add) * args.slot_backing,
            time,
        );
        c.mode = StateOutputMode::DataPatchList;
        c.fuel = HIGH_BOOK_RESERVE;
        c.balance[0].1 += State::open(&state).unwrap().liabilities;
        let raw = market_input(&state, &c);
        let out = Book::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0, "{name}");
        let after = testing::applied(&state, &out);
        let stored = book(&after);
        assert_eq!(stored.offers.len(), 1, "{name}");
        assert_eq!(stored.offers[0].remaining_slots, expected, "{name}");
        let mut events = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == "tee.offer.endpoint");
        let endpoint = events.next().unwrap();
        assert!(events.next().is_none());
        let fields = decode_event_fields(&endpoint.fields_binary).unwrap();
        assert_eq!(
            fields.iter().find(|f| f.name == "slots").unwrap().value,
            EventValue::U64(u64::from(expected))
        );
        assert_eq!(testing::fields(endpoint)[0].1, provider);
        assert_eq!(testing::fields(endpoint)[1].1, sha256(&provider));
        assert_eq!(
            testing::field(endpoint, "signed_at"),
            Some(u128::from(time))
        );
        assert_eq!(testing::event_size(endpoint), 492);
        within_runtime_caps(&out);
        if let Some(file) = vectors.as_mut() {
            let hex =
                |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
            writeln!(file,"{{\"name\":\"endpoint-slots-{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":128000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"128\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}",hex(&raw),hex(&encode_message_output(&out).unwrap())).unwrap();
        }
        state = after;
    }
}

#[test]
fn a_malformed_offer_provider_is_refused() {
    for provider in [
        vec![],
        b"openrouter".to_vec(),
        b"http://api.example.com".to_vec(),
        b"https://API.example.com".to_vec(),
        b"https://api.example.com/".to_vec(),
        b"https://api.example.com:443".to_vec(),
        [max_endpoint(), b"p".to_vec()].concat(),
    ] {
        let mut args = SellArgs::from_body(&sell(SELLER, NOW.into())).unwrap();
        args.offer.provider = provider;
        assert!(
            offer_preimage_with_boost(&me(), &[SELLER; 32], &args.offer, 1, 1, 1, 0, 0, 1)
                .is_none()
        );
        assert_eq!(
            refused(
                &ready(),
                to(
                    wallet(SELLER),
                    method::MARKET_SELL,
                    args.to_body(),
                    OFFER_DEAL_FEE,
                    NOW
                )
            ),
            status::MALFORMED,
            "provider {:?}",
            args.offer.provider
        );
    }
}

#[test]
fn a_book_answers_with_the_patch_mode_it_is_asked_for() {
    let s = ready();
    let mut c = to(
        wallet(SELLER),
        method::MARKET_SELL,
        sell(SELLER, NOW.into()),
        1_000 * OFFER_DEAL_FEE,
        NOW,
    );
    c.mode = StateOutputMode::DataPatchList;
    let out = call(&s, c);
    let Some(StateUpdate::DataPatchList(p)) = &out.state_update else {
        panic!("{} {:?}", out.status_code, out.state_update)
    };
    assert!(p.iter().map(|x| x.new_bytes.len()).sum::<usize>() < s.len());
    assert_eq!(book(&testing::applied(&s, &out)).offers.len(), 1);
}

#[test]
fn the_book_state_does_not_grow_with_deals() {
    // No settled deal list: exact original S1 is retained only until its
    // native deploy callback. Every successful callback releases it again.
    let s = ready();
    let (mut s, _) = ok(
        &s,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell_with_slots(SELLER, NOW.into(), 501),
            1_000 * OFFER_DEAL_FEE,
            NOW,
        ),
    );
    // Fresh BK13 includes its one fixed four-byte referral count.
    let mut fresh = vec![ROLE_BOOK];
    tee_market_api::book::encode_snapshot_indexed(&book(&s), &mut fresh);
    s = fresh;
    let size = s.len();
    let mut streams = std::collections::BTreeSet::new();
    for n in 1..=500u64 {
        let mut c = to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW,
        );
        c.mode = StateOutputMode::DataPatchList;
        let out = call(&s, c);
        assert_eq!(out.status_code, 0, "order {n}");
        let d = dealt(&out);
        assert_eq!(d.counter, n);
        assert!(streams.insert(d.stream.0), "stream addresses stay unique");
        s = testing::applied(&s, &out);
        let init = k1::stream_init(&d.terms);
        let parts =
            tee_market_api::book::stream_init_records(d.stream.account_id(), d.counter, &init);
        assert_eq!(s.len(), size + (1 + parts.len()) * RetainedBookRecord::LEN);
        assert_eq!(
            tee_market_api::book::stream_init(&retained_of(&book(&s)), d.counter),
            Some((d.stream.account_id(), init))
        );
        let receipt = call(
            &s,
            capacity_callback(d.stream, 0, 0, StateOutputMode::DataPatchList),
        );
        assert_eq!(receipt.status_code, 0);
        s = testing::applied(&s, &receipt);
        assert_eq!(s.len(), size);
        assert!(retained_of(&book(&s)).is_empty());
    }
    assert_eq!(book(&s).order_counter, 500);
}

#[test]
fn an_order_takes_shell_only() {
    let mut c = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        order_body(PRICES, CTX),
        money(),
        NOW,
    );
    c.value.push((7, 5));
    assert_eq!(refused(&listed(), c), 1002);
}

#[test]
fn seller_funds_are_retained_and_deleted_by_one_refund_rule() {
    assert_eq!(
        refused(
            &ready(),
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                sell(SELLER, NOW.into()),
                OFFER_DEAL_FEE - 1,
                NOW
            )
        ),
        status::NOT_COVERED
    );
    let funds = 2 * OFFER_DEAL_FEE;
    let (s, receipt) = ok(
        &ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell_with_slots(SELLER, NOW.into(), 2),
            funds + PAYOUT_FEE + 7,
            NOW,
        ),
    );
    assert_eq!(receipt.outbound_intents[0].destination, avm(wallet(SELLER)));
    // M B1, B3, G6: the surplus returns net of the cost of that return.
    assert_eq!(receipt.outbound_intents[0].extra[0].amount, 7);
    let (s, _) = ok(
        &s,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            renewal_sell(SELLER, u64::from(NOW + 1)),
            0,
            NOW + 1,
        ),
    );
    assert_eq!(book(&s).offers[0].funds, funds);
    let (s1, _) = ok(
        &s,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 1,
        ),
    );
    assert_eq!(book(&s1).offers[0].funds, funds - OFFER_DEAL_FEE);
    let (s2, out) = ok(
        &s1,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 1,
        ),
    );
    assert!(book(&s2).offers.is_empty());
    assert_eq!(
        out.event_intents
            .iter()
            .filter(|e| e.event_name == event::OFFER_DELETED)
            .count(),
        1
    );
    let e = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::OFFER_DELETED)
        .unwrap();
    assert_eq!(testing::field(e, "reason"), None);
    assert_eq!(testing::field(e, "refunded"), None);
    assert!(out
        .outbound_intents
        .iter()
        .all(|o| o.method_id != method::RECEIVE));
    for (method, time) in [
        (method::MARKET_WITHDRAW, NOW + 2),
        (method::RECEIVE, NOW + 302),
    ] {
        let sender = if method == method::RECEIVE {
            wallet(STRANGER)
        } else {
            wallet(SELLER)
        };
        let (deleted, out) = ok(&s, to(sender, method, Vec::new(), 0, time));
        assert!(book(&deleted).offers.is_empty());
        let e = &out.event_intents[0];
        assert_eq!(e.event_name, event::OFFER_DELETED);
        assert_eq!(names(e), ["provider", "seller_wallet", "signed_at"]);
        assert_eq!(testing::field(e, "reason"), None);
        assert_eq!(testing::field(e, "refunded"), None);
        assert_eq!(
            testing::field(e, "signed_at"),
            Some(book(&s).offers[0].signed_at.into())
        );
        assert_eq!(
            (
                out.outbound_intents[0].destination,
                out.outbound_intents[0].extra[0].amount
            ),
            (
                avm(wallet(SELLER)),
                if method == method::MARKET_WITHDRAW {
                    funds
                } else {
                    funds - PAYOUT_FEE
                }
            )
        );
    }
}

#[test]
fn the_buyer_is_the_sender_of_order_and_its_session_keys_are_the_bodys() {
    // Owner decision of 24.11.2026: no buyer wallet key in `order` or in the
    // terms; the sender of `order` is the deal's buyer, whatever account it is.
    let s = listed();
    let args = OrderArgs::from_body(&order_body(PRICES, CTX)).unwrap();
    for buyer in [wallet(BUYER), a(BUYER)] {
        let (_, out) = ok(
            &s,
            to(buyer, method::MARKET_ORDER, args.to_body(), money(), NOW),
        );
        let t = dealt(&out).terms;
        assert_eq!(
            (t.buyer_wallet, t.buyer_pubkey, t.buyer_box_pubkey),
            (buyer, args.buyer_pubkey, args.buyer_box_pubkey)
        );
        assert_eq!(t.deal_money, money());
    }
}

#[test]
fn forged_stream_messages_are_refused_without_a_deal_list() {
    // Owner decision 22.11: closed and ended are authenticated statelessly.
    // K1 (24.11): only the book deploys in its DApp, so the sender must be an
    // account of the book's DApp other than the book; the legacy commission
    // is gone and malformed.
    let (s, d) = with_deal();
    type Body = fn(&Deal) -> Vec<u8>;
    let bodies: [(u64, Body); 2] = [
        (method::MARKET_CLOSED, |d| closed_body(d, 1, 5)),
        (method::MARKET_ENDED, |d| {
            EndedArgs {
                handover: true,
                seller_wallet: d.terms.seller.wallet,
            }
            .to_body()
        }),
    ];
    for (m, body) in bodies {
        // The genuine stream is accepted.
        assert_eq!(
            call(&s, to(d.stream, m, body(&d), 1, NOW + 2)).status_code,
            0
        );
        // Anyone outside the book's DApp, or the book itself, is refused.
        for from in [a(9), wallet(BUYER), wallet(SELLER), me()] {
            assert_eq!(
                refused(&s, to(from, m, body(&d), 1, NOW + 2)),
                status::UNAUTHORIZED
            );
        }
    }
    assert_eq!(
        refused(
            &s,
            to(d.stream, method::MARKET_COMMISSION, Vec::new(), 1, NOW + 2)
        ),
        status::MALFORMED
    );
    // The request event names the authenticated deal.
    let (_, out) = ok(
        &s,
        to(
            d.stream,
            method::MARKET_CLOSED,
            closed_body(&d, 7, 5),
            1,
            NOW + 2,
        ),
    );
    let e = &out.event_intents[0];
    assert_eq!(e.event_name, event::REQUEST_CLOSED);
    assert_eq!(e.topics, vec![me().0.to_vec()]);
    let f = testing::fields(e);
    let seller = f.iter().find(|f| f.0 == "seller_wallet").unwrap();
    assert_eq!(seller.1, wallet(SELLER).0.to_vec());
    assert_eq!(testing::field(e, "count"), Some(1));
}

#[test]
fn request_closed_reports_actual_attached_commission_including_zero_and_clipped() {
    let (s, d) = with_deal();
    // Stream's clipped-invoice regression pays 8,000 and attaches 39, although
    // its nominal commission is 40. Book publishes the actual attachment.
    assert_eq!(economics::commission_for(8_000, d.terms.commission_bp), 40);
    for commission in [0, 39] {
        let (_, out) = ok(
            &s,
            to(
                d.stream,
                method::MARKET_CLOSED,
                closed_body(&d, 7, 8_000),
                commission,
                NOW + 2,
            ),
        );
        let e = out
            .event_intents
            .iter()
            .find(|e| e.event_name == event::REQUEST_CLOSED)
            .unwrap();
        assert_eq!(testing::field(e, "commission"), Some(commission));
        assert_eq!(testing::field(e, "amount"), Some(8_000));
        assert_eq!(testing::field(e, "count"), Some(1));
        let fields = testing::fields(e);
        assert_eq!(
            fields.iter().find(|f| f.0 == "commission").unwrap().1.len(),
            16
        );
        let bytes = e.event_name.len()
            + e.topics.iter().map(Vec::len).sum::<usize>()
            + fields
                .iter()
                .map(|(name, value)| name.len() + value.len())
                .sum::<usize>();
        assert_eq!(bytes, 333);
        assert!(bytes <= common::MAX_EVENT_BYTES);
    }
}

#[test]
fn market_next_forwards_all_money_to_any_other_address_in_its_dapp() {
    // No offer and no issued order: next needs only a destination address.
    let s = ready();
    assert!(book(&s).offers.is_empty());
    assert_eq!(book(&s).order_counter, 0);
    let stream = Address::new(me().dapp_id(), [77; 32]);
    for sender in [wallet(BUYER), wallet(SELLER), wallet(STRANGER), stream] {
        let (after, out) = ok(
            &s,
            to(
                sender,
                method::MARKET_NEXT,
                stream.to_body(),
                7_000,
                NOW + 5,
            ),
        );
        assert_eq!(out.status_code, 0);
        assert_eq!(after, s);
        assert!(out.event_intents.is_empty());
        assert_eq!(out.outbound_intents.len(), 1);
        let fund = &out.outbound_intents[0];
        assert_eq!(
            (fund.destination, fund.method_id),
            (avm(stream), method::STREAM_FUND)
        );
        assert_eq!(fund.extra.len(), 1);
        assert_eq!(
            (fund.extra[0].currency_id, fund.extra[0].amount),
            (
                SHELL_CURRENCY_ID,
                7_000 + tee_market_api::STREAM_FUND_RETURN_FUNDING
            )
        );
        assert_eq!(fund.fuel_fee_shells, tee_market_api::STREAM_FUND_FUEL);
        assert_eq!(FundArgs::from_body(&fund.body).unwrap().payer, sender);
    }
    for stream in [me(), Address::new([88; 32], [77; 32])] {
        assert_eq!(
            refused(
                &s,
                to(
                    wallet(BUYER),
                    method::MARKET_NEXT,
                    stream.to_body(),
                    7_000,
                    NOW
                )
            ),
            status::UNAUTHORIZED
        );
    }
    let (_, deal) = with_deal();
    for body in [
        stream.0.to_vec(),
        reclaim_body(&deal),
        common::abi_bytes(&[0; 63]),
        common::abi_bytes(&[0; 65]),
    ] {
        assert_eq!(
            refused(&s, to(wallet(BUYER), method::MARKET_NEXT, body, 7_000, NOW)),
            status::MALFORMED
        );
    }
}

#[test]
fn settled_deals_and_commissions_leave_no_book_history() {
    let mut s = ok(
        &ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell_with_slots(SELLER, NOW.into(), 301),
            1_000 * OFFER_DEAL_FEE,
            NOW,
        ),
    )
    .0;
    // Fresh BK13 includes its one fixed four-byte referral count.
    let mut fresh = vec![ROLE_BOOK];
    tee_market_api::book::encode_snapshot_indexed(&book(&s), &mut fresh);
    s = fresh;
    let size = s.len();
    for _ in 0..300 {
        let (ordered, out) = ok(
            &s,
            to(
                wallet(BUYER),
                method::MARKET_ORDER,
                order_body(PRICES, CTX),
                money(),
                NOW,
            ),
        );
        let p = dealt(&out);
        let (ordered, _) = ok(
            &ordered,
            capacity_callback(p.stream, 0, 0, StateOutputMode::FullReplace),
        );
        let closed = closed_body(&p, 1, p.terms.deal_money);
        let (paid, out) = ok(
            &ordered,
            to(p.stream, method::MARKET_CLOSED, closed, 1, NOW),
        );
        assert_eq!(out.event_intents[0].event_name, event::REQUEST_CLOSED);
        let ended = EndedArgs {
            handover: false,
            seller_wallet: p.terms.seller.wallet,
        }
        .to_body();
        let (ended, out) = ok(&paid, to(p.stream, method::MARKET_ENDED, ended, 0, NOW));
        assert_eq!(out.event_intents[0].event_name, event::STREAM_ENDED);
        assert!(out.outbound_intents.is_empty());
        assert_eq!(ended.len(), size);
        s = ended;
    }
}

// Opt-in raw SDK vectors are consumed by avm-local-stand, which measures WASM fuel.
// Construct the bounded states through authenticated calls rather than invented storage.
#[test]
fn book_resource_vectors_at_the_storage_bound() {
    let Some(path) = std::env::var_os("MARKET_BOOK_VECTORS") else {
        return;
    };
    std::fs::write(&path, []).unwrap();
    let hex = |bytes: &[u8]| -> String {
        use std::fmt::Write;
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            write!(&mut s, "{b:02x}").unwrap();
        }
        s
    };
    let save = |name: &str, state: &[u8], mut c: Call| {
        c.mode = StateOutputMode::DataPatchList;
        let raw = market_input(state, &c);
        let input = decode_message_input(&raw).unwrap();
        let output = Book::process_message(input);
        let status = output.status_code;
        let output = encode_message_output(&output).unwrap();
        let record = format!("{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1031871955,\"output_cap\":1048576,\"direct\":true}}\n", hex(&raw), hex(&output));
        use std::io::Write;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(record.as_bytes())
            .unwrap();
        println!(
            "resource {name}: state={} output={} status={status}",
            state.len(),
            output.len()
        );
    };
    let run = |s: &[u8], mut c: Call| {
        c.mode = StateOutputMode::DataPatchList;
        let out = call(s, c);
        (out.status_code == 0).then(|| testing::applied(s, &out))
    };
    let balance = |s: &[u8]| {
        let b = book(s);
        b.offers.iter().map(|o| o.funds).sum::<u128>()
            + u128::from(values().book_keep)
            + u128::from(values().top_up)
            + 1
    };
    let funded = |s: &[u8], mut c: Call| {
        c.balance = vec![(2, balance(s))];
        c
    };
    let mut listing = sell_args(SELLER, NOW.into());
    listing.offer.provider = max_endpoint();
    listing.add_slots = 2;
    sign_sell_args(&mut listing, &miner(SELLER));
    let (listed, _) = ok(
        &ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            listing.to_body(),
            2 * OFFER_DEAL_FEE,
            NOW,
        ),
    );
    let (initial, deployed) = ok(
        &listed,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body_for(&listing.offer.provider, PRICES, CTX),
            money(),
            NOW + 1,
        ),
    );
    let p = dealt(&deployed);
    let stream = p.stream;
    let ended_body = EndedArgs {
        handover: false,
        seller_wallet: p.terms.seller.wallet,
    }
    .to_body();
    let mut offers = initial;
    let provider = endpoint(b"a");
    let sell_unique = |n: u32, time: u32| {
        let mut key = [0x91; 32];
        key[..4].copy_from_slice(&n.to_le_bytes());
        let mut args = SellArgs::from_body(&sell(SELLER, time.into())).unwrap();
        args.wallet_pubkey = key;
        args.offer.provider = provider.clone();
        sign_sell_args(&mut args, &miner(SELLER));
        to(
            k1::wallet(&shared(), &key),
            method::MARKET_SELL,
            args.to_body(),
            OFFER_DEAL_FEE,
            time,
        )
    };
    let mut n = 0;
    loop {
        let c = sell_unique(n, NOW);
        let Some(next) = run(&offers, c) else { break };
        offers = next;
        n += 1;
    }
    assert_eq!(book(&offers).offers.len(), FULL_OFFERS);
    assert!(offers.len() <= MAX_STATE);
    save("offers-max-sell-full", &offers, sell_unique(n, NOW));
    // The shortest provider ids exercise the same fixed offer records.
    assert_eq!(book(&offers).offers.len(), FULL_OFFERS);
    let mut removed_key = [0x91; 32];
    removed_key[..4].copy_from_slice(&0u32.to_le_bytes());
    let near_bound = run(
        &offers,
        funded(
            &offers,
            to(
                k1::wallet(&shared(), &removed_key),
                method::MARKET_WITHDRAW,
                withdraw_body(&provider),
                0,
                NOW,
            ),
        ),
    )
    .unwrap();
    let mut max_provider = SellArgs::from_body(&sell(SELLER, u64::from(NOW + 1))).unwrap();
    max_provider.offer.provider = max_endpoint();
    max_provider.add_slots = 0;
    sign_sell_args(&mut max_provider, &miner(SELLER));
    let c = funded(
        &near_bound,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            max_provider.to_body(),
            0,
            NOW + 1,
        ),
    );
    assert!(run(
        &near_bound,
        funded(
            &near_bound,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                max_provider.to_body(),
                0,
                NOW + 1
            )
        )
    )
    .is_some());
    save("offers-near-max-provider", &near_bound, c);
    save(
        "offers-max-sell-replace",
        &offers,
        funded(
            &offers,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                max_provider.to_body(),
                0,
                NOW + 1,
            ),
        ),
    );
    // Replacement at the count cap is allowed, while a new seller is full.
    assert!(run(
        &offers,
        funded(
            &offers,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                max_provider.to_body(),
                0,
                NOW + 1,
            ),
        ),
    )
    .is_some());
    assert_eq!(
        call(&offers, sell_unique(n + 1, NOW)).status_code,
        status::FULL
    );
    save(
        "offers-max-order",
        &offers,
        funded(
            &offers,
            to(
                wallet(BUYER),
                method::MARKET_ORDER,
                order_body_for(&max_provider.offer.provider, PRICES, CTX),
                money(),
                NOW,
            ),
        ),
    );
    save(
        "offers-max-withdraw",
        &offers,
        funded(
            &offers,
            to(
                wallet(SELLER),
                method::MARKET_WITHDRAW,
                withdraw_body(&max_provider.offer.provider),
                0,
                NOW,
            ),
        ),
    );
    // K1 (24.11): stream messages are authenticated by the sender's DApp,
    // and `next` names the deal by its K1 inputs.
    save(
        "offers-max-closed",
        &offers,
        funded(
            &offers,
            to(
                stream,
                method::MARKET_CLOSED,
                closed_body(&p, 1, p.terms.deal_money),
                1,
                NOW,
            ),
        ),
    );
    save(
        "offers-max-next",
        &offers,
        funded(
            &offers,
            to(wallet(BUYER), method::MARKET_NEXT, next_body(&p), 1, NOW),
        ),
    );
    // B10 spends commission only after protecting every offer liability.
    // The ordinary closed case above is below the route-cost threshold;
    // this case crosses it and must fund exactly one shared contract.
    let mut commission = funded(
        &offers,
        to(
            stream,
            method::MARKET_CLOSED,
            closed_body(&p, 2, 123),
            1,
            NOW,
        ),
    );
    commission.balance[0].1 += 2 * ROUTE;
    commission.mode = StateOutputMode::DataPatchList;
    let topped = call(&offers, commission.clone());
    assert_eq!(topped.status_code, 0);
    assert_eq!(topped.outbound_intents.len(), 1);
    assert_eq!(
        topped.outbound_intents[0].extra[0].amount,
        u128::from(values().top_up)
    );
    let topped_state = testing::applied(&offers, &topped);
    let before = book(&offers);
    let after = book(&topped_state);
    assert_eq!(after.offers, before.offers);
    assert_eq!(after.failed, before.failed);
    assert_eq!(after.fund_next, (before.fund_next + 1) % SHARED);
    assert_eq!(
        &offers[1 + tee_market_api::book::LIABILITIES..1 + tee_market_api::book::LIABILITIES + 16],
        &topped_state
            [1 + tee_market_api::book::LIABILITIES..1 + tee_market_api::book::LIABILITIES + 16],
        "B10 never spends offer or retained-failure liabilities",
    );
    save("offers-max-commission", &offers, commission);
    save(
        "offers-max-ended",
        &offers,
        funded(
            &offers,
            to(stream, method::MARKET_ENDED, ended_body, 1, NOW),
        ),
    );
    save(
        "offers-max-prune-payouts",
        &offers,
        funded(
            &offers,
            to(wallet(STRANGER), method::RECEIVE, Vec::new(), 0, NOW + 301),
        ),
    );
    // B7 deletes one other expired offer alongside a maximum-provider sell.
    let mut multipart = SellArgs::from_body(&sell(SELLER, u64::from(NOW + 301))).unwrap();
    multipart.offer.provider = max_endpoint();
    sign_sell_args(&mut multipart, &miner(SELLER));
    let pruned = call(
        &offers,
        funded(
            &offers,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                multipart.to_body(),
                OFFER_DEAL_FEE,
                NOW + 301,
            ),
        ),
    );
    assert_eq!(pruned.status_code, 0);
    // B7 prunes one unrelated expired offer. B1 also replaces the
    // seller's own expired offer and refunds its old backing.
    // Current sell also publishes the readable endpoint/remaining capacity
    // and one numbered rates/text list page; the old three-event assertion
    // predates the ordinary #337 discovery events.
    assert_eq!(pruned.event_intents.len(), 5);
    assert_eq!(pruned.event_intents[0].event_name, event::OFFER_DELETED);
    assert_eq!(pruned.event_intents[1].event_name, event::OFFER_DELETED);
    assert_eq!(pruned.event_intents[2].event_name, event::OFFER_STORED);
    assert_eq!(pruned.event_intents[3].event_name, "tee.offer.endpoint");
    assert_eq!(pruned.event_intents[4].event_name, "tee.offer.list");
    assert_eq!(pruned.outbound_intents.len(), 2);
    assert_eq!(
        book(&testing::state(&pruned)).offers.len(),
        FULL_OFFERS - 1,
        "the seller's own offer is replaced"
    );
    save(
        "offers-max-prune-multipart",
        &offers,
        funded(
            &offers,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                multipart.to_body(),
                OFFER_DEAL_FEE,
                NOW + 301,
            ),
        ),
    );
    save(
        "offers-max-closed-prune",
        &offers,
        funded(
            &offers,
            to(
                stream,
                method::MARKET_CLOSED,
                closed_body(&p, 2, p.terms.deal_money),
                1,
                NOW + 301,
            ),
        ),
    );
    println!(
        "resource offers={} state={}",
        book(&offers).offers.len(),
        offers.len()
    );
}

#[test]
fn b10_protects_all_offers_and_queued_prune_refunds() {
    let (s, p) = with_deal();
    let stream = p.stream;
    let (s, _) = ok(
        &s,
        to(
            wallet(STRANGER),
            method::MARKET_SELL,
            sell_with_slots(STRANGER, u64::from(NOW + 200), 3),
            3 * OFFER_DEAL_FEE,
            NOW + 200,
        ),
    );
    let body = closed_body(&p, 1, 0);
    // SELLER's old offer expires and STRANGER's offer remains; the deal's
    // money left with its deploy, so the book owes it nothing.
    let b = book(&s);
    let queued = b
        .offers
        .iter()
        .find(|o| o.seller_wallet == wallet(SELLER))
        .unwrap()
        .funds
        - PAYOUT_FEE;
    let remaining = 3 * OFFER_DEAL_FEE;
    // The queued refund and the top-up each take a paid cross-DApp route.
    let keep = u128::from(values().book_keep) + u128::from(values().top_up) + 2 * ROUTE;
    for excess in [0, 1] {
        let mut c = to(stream, method::MARKET_CLOSED, body.clone(), 0, NOW + 301);
        c.balance = vec![(2, queued + remaining + keep + excess)];
        let (next, out) = ok(&s, c);
        assert_eq!(book(&next).offers.len(), 1);
        let refund = &out.outbound_intents[0];
        assert_eq!(
            (refund.destination, refund.extra[0].amount),
            (avm(wallet(SELLER)), queued)
        );
        assert_eq!(out.outbound_intents.len(), 1 + excess as usize);
        if excess != 0 {
            assert_eq!(
                out.outbound_intents[1].extra[0].amount,
                u128::from(values().top_up)
            );
        }
    }
}

#[test]
fn external_receive_accepts_canonical_body_and_shell() {
    let state = ready();
    let mut c = to(
        wallet(STRANGER),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        777,
        NOW,
    );
    c.from = Caller::External([9; 32]);
    for value in [vec![(7, 1)], vec![(2, 777), (7, 1)], vec![(2, 777), (7, 0)]] {
        let mut foreign = c.clone();
        foreign.value = value;
        assert_eq!(refused(&state, foreign), status::MALFORMED);
    }
    let out = call(&state, c);
    assert_eq!(out.status_code, 0);
    assert_eq!(testing::state(&out), state);
    assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
}

#[test]
fn every_book_method_rejects_foreign_attached_value_before_dispatch_or_prune() {
    let listed = listed();
    let (deployed, p) = with_deal();
    let stream = p.stream;
    let report = closed_body(&p, 1, p.terms.deal_money);
    let ended = EndedArgs {
        handover: false,
        seller_wallet: p.terms.seller.wallet,
    }
    .to_body();
    let cases = [
        (
            listed.clone(),
            to(
                wallet(STRANGER),
                method::RECEIVE,
                tee_market_api::RECEIVE_BODY.to_vec(),
                777,
                NOW,
            ),
        ),
        (
            listed.clone(),
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                sell(SELLER, u64::from(NOW + 1)),
                OFFER_DEAL_FEE,
                NOW + 1,
            ),
        ),
        (
            listed.clone(),
            to(wallet(SELLER), method::MARKET_WITHDRAW, vec![], 0, NOW),
        ),
        (
            listed.clone(),
            to(
                wallet(BUYER),
                method::MARKET_ORDER,
                order_body(PRICES, CTX),
                money(),
                NOW,
            ),
        ),
        (
            deployed.clone(),
            to(
                wallet(BUYER),
                method::MARKET_NEXT,
                next_body(&p),
                5,
                NOW + 2,
            ),
        ),
        (
            deployed.clone(),
            to(stream, method::MARKET_CLOSED, report.clone(), 1, NOW + 2),
        ),
        (
            deployed,
            to(stream, method::MARKET_ENDED, ended, 0, NOW + 2),
        ),
        // A successful receive at expiry prunes and refunds the offer; refused value must prevent both.
        (
            listed,
            to(
                wallet(STRANGER),
                method::RECEIVE,
                tee_market_api::RECEIVE_BODY.to_vec(),
                777,
                NOW + 301,
            ),
        ),
    ];
    for (state, clean) in cases {
        let accepted = call(&state, clean.clone());
        assert_eq!(accepted.status_code, 0, "clean method {}", clean.method);
        if clean.method == method::RECEIVE && clean.time > NOW {
            assert!(book(&testing::state(&accepted)).offers.is_empty());
            assert!(accepted
                .event_intents
                .iter()
                .any(|e| e.event_name == event::OFFER_DELETED));
            assert!(!accepted.outbound_intents.is_empty());
        }
        let shell = clean.value[0].1;
        for value in [
            vec![(7, 1)],
            vec![(2, shell), (7, 1)],
            vec![(2, shell), (7, 0)],
        ] {
            let mut c = clean.clone();
            c.value = value;
            assert_eq!(refused(&state, c), status::MALFORMED);
        }
        let mut c = clean;
        c.balance.push((7, 1));
        assert_eq!(call(&state, c).status_code, 0);
    }
}

#[test]
fn book_init_rejects_foreign_value_and_any_init_but_ids() {
    let s = shared();
    let deploy = |init: &[u8]| {
        Call::new(
            avm(me()),
            Caller::External([SELLER; 32]),
            0xd3,
            envelope(
                s.ids.packages.book,
                s.gosh,
                &k1::book_salt(&tee_market_api::ModelName::new(b"model").unwrap(), 0),
                init,
            ),
            NOW,
        )
    };
    let clean = deploy(&k1::shared_init(&s));
    assert_eq!(testing::init::<Book>(clean.clone()).status_code, 0);
    for value in [vec![(7, 1)], vec![(2, 1), (7, 0)]] {
        let mut c = clean.clone();
        c.value = value;
        let out = testing::init::<Book>(c);
        assert_eq!(out.status_code, status::MALFORMED);
        assert!(
            out.state_update.is_none()
                && out.outbound_intents.is_empty()
                && out.event_intents.is_empty()
        );
    }
    // K1: the book has no publication copy; its init is the ids only.
    let mut longer = k1::shared_init(&s);
    longer.push(0);
    for init in [
        vec![tee_market_api::ROLE_PUBLICATION],
        longer,
        k1::shared_init(&s)[..319].to_vec(),
    ] {
        assert_eq!(
            testing::init::<Book>(deploy(&init)).status_code,
            status::MALFORMED
        );
    }
}

fn receive(value: u128, time: u32) -> Call {
    to(
        wallet(STRANGER),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        value,
        time,
    )
}

#[test]
fn a_funded_receive_sends_no_listing_request() {
    let state = ready();
    let (after, out) = ok(&state, receive(1_000_000_000, NOW + 1));
    assert_eq!(book(&after), book(&state));
    assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
    assert!(out.event_intents.is_empty());
}

#[test]
fn receive_rejects_every_body_except_one_framed_empty_json_object() {
    let s = ready();
    for body in [
        Vec::new(),
        b"{}".to_vec(),
        common::abi_bytes(&[]),
        common::abi_bytes(b"[]"),
        common::abi_bytes(br#"{"x":0}"#),
        [tee_market_api::RECEIVE_BODY.as_slice(), &[0]].concat(),
    ] {
        let c = Call::new(
            avm(me()),
            Caller::External([7; 32]),
            method::RECEIVE,
            body,
            NOW,
        );
        assert_eq!(refused(&s, c), status::MALFORMED);
    }
}

#[test]
fn books_use_distinct_pricing_flags_zero_through_seven() {
    let s = shared();
    let model = tee_market_api::ModelName::new(b"model").unwrap();
    let mut addresses = std::collections::BTreeSet::new();
    for flags in 0..=8 {
        let address = k1::book(&s, &model, flags);
        assert!(addresses.insert(address.0));
        let out = testing::init::<Book>(Call::new(
            avm(address),
            Caller::External([SELLER; 32]),
            0xd3,
            envelope(
                s.ids.packages.book,
                s.gosh,
                &k1::book_salt(&model, flags),
                &k1::shared_init(&s),
            ),
            NOW,
        ));
        if flags < 8 {
            assert_eq!(out.status_code, 0);
            assert_eq!(book(&testing::state(&out)).init.flags, flags);
            assert_eq!(
                testing::field(&out.event_intents[0], "flags"),
                Some(flags.into())
            );
        } else {
            assert_eq!(out.status_code, status::MALFORMED);
        }
    }
}

fn with_offers(count: u32) -> Vec<u8> {
    let mut s = ready();
    for n in 0..count {
        let mut key = [0x92; 32];
        key[..4].copy_from_slice(&n.to_le_bytes());
        let mut args = SellArgs::from_body(&sell(SELLER, NOW.into())).unwrap();
        args.wallet_pubkey = key;
        sign_sell_args(&mut args, &miner(SELLER));
        s = ok(
            &s,
            to(
                k1::wallet(&shared(), &key),
                method::MARKET_SELL,
                args.to_body(),
                OFFER_DEAL_FEE,
                NOW,
            ),
        )
        .0;
    }
    assert_eq!(book(&s).offers.len(), count as usize);
    s
}

fn retired_listing_refusal(time: u32) -> Call {
    // The historical selector of `tee.params.request_market`.
    let mut call = to(params(), 0x6896_4263_811b_3fc5, Vec::new(), 0, time);
    call.body.clear();
    call.callback = Some(CallbackHeader {
        status_code: status::UNAUTHORIZED,
        cause_address: avm(me()),
        cause_msg_hash: [1; 32],
    });
    call
}

#[test]
fn a_retired_listing_refusal_changes_nothing() {
    let state = listed();
    let (after, out) = ok(&state, retired_listing_refusal(NOW + 1));
    assert_eq!(after, state);
    assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
}

fn assert_book_created(out: &MessageOutput) {
    let [event] = out.event_intents.as_slice() else {
        panic!("expected book created event");
    };
    assert_eq!(event.event_name, event::BOOK_CREATED);
    assert_eq!(
        decode_event_fields(&event.fields_binary).unwrap(),
        [
            EventField {
                name: "flags".into(),
                value: EventValue::U64(0),
            },
            EventField {
                name: "model_hash".into(),
                value: EventValue::Data(MODEL.to_vec()),
            },
            EventField {
                name: "model_name".into(),
                value: EventValue::Data(b"model".to_vec()),
            },
        ]
    );
}

#[test]
fn a_wallet_may_buy_from_its_own_offer() {
    // Owner decision of 24.11.2026: no self-buy refusal in `order`.
    let s = listed();
    let args = OrderArgs::from_body(&order_body(PRICES, CTX)).unwrap();
    let (_, out) = ok(
        &s,
        to(
            wallet(SELLER),
            method::MARKET_ORDER,
            args.to_body(),
            money(),
            NOW + 1,
        ),
    );
    let deal = dealt(&out);
    assert_eq!(deal.terms.buyer_wallet, deal.terms.seller.wallet);
}

fn boost_ready() -> Vec<u8> {
    let mut b = book(&ready());
    b.boosts = BookBoosts {
        first_paid: Some(0),
        hour: 1,
        snapshot: hour_totals(
            1_000_000,
            0,
            0,
            0,
            0,
            1,
            2_000_000_000_000,
            SellerClass::Multiple,
        ),
        ..BookBoosts::default()
    };
    b.boosts.buckets.push(HourBucket {
        hour: 0,
        totals: b.boosts.snapshot.clone(),
    });
    let mut raw = vec![ROLE_BOOK];
    b.encode(&mut raw);
    raw
}

#[test]
fn legacy_index_promotion_refuses_any_incoherent_snapshot_without_state_loss() {
    let mut b = book(&listed());
    let totals = hour_totals(
        1,
        0,
        0,
        0,
        0,
        1,
        1_000_000,
        SellerClass::Sole(wallet(SELLER)),
    );
    b.boosts = BookBoosts {
        first_paid: Some(0),
        hour: 1,
        snapshot: totals.clone(),
        ..BookBoosts::default()
    };
    let order = || {
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 1,
        )
    };
    let old = encode(&b).0;
    assert_eq!(&old[1..5], &tee_market_api::book::MAGIC);
    assert_eq!(refused(&old, order()), status::NOT_READY);
    // A normal legacy drain/receive does not silently drop the snapshot.
    let drained = ok(&old, receive(0, NOW)).0;
    assert_eq!(book(&drained).boosts, b.boosts);
    assert_eq!(&drained[1..5], &tee_market_api::book::MAGIC);

    // Nonempty buckets with a different otherwise valid snapshot are also refused.
    let different = hour_totals(
        2,
        0,
        0,
        0,
        0,
        1,
        2_000_000,
        SellerClass::Sole(wallet(SELLER)),
    );
    b.boosts.buckets.push(HourBucket {
        hour: 0,
        totals: different,
    });
    assert_eq!(refused(&encode(&b).0, order()), status::NOT_READY);

    // A coherent legacy snapshot has an exact lossless promotion.
    b.boosts.buckets[0].totals = totals;
    let (promoted, _) = ok(&encode(&b).0, order());
    assert_eq!(&promoted[1..5], &tee_market_api::book::INDEXED_MAGIC);
    assert_eq!(book(&promoted).boosts, b.boosts);
}

#[test]
fn only_positive_paid_entries_open_and_populate_boosts_hours() {
    let mut s = BookBoosts {
        hour: 7,
        ..BookBoosts::default()
    };
    let (_, d) = with_deal();
    let prices = &d.terms.seller.rates;
    let seller = d.terms.seller.wallet;
    let mut e = ClosedEntry {
        status: 1,
        code: 200,
        input: 100,
        cached: 20,
        output: 10,
        write_short: 0,
        write_long: 0,
        first_token_ms: 0,
        generation_ms: 0,
        amount: 250,
    };
    for status in [0, 2, 3, 4, 5] {
        e.status = status;
        test_paid_request(&mut s, &e, seller, true).unwrap();
    }
    for status in [1, 6] {
        e.status = status;
        for amount in [0, 1, 249] {
            e.amount = amount;
            test_paid_request(&mut s, &e, seller, true).unwrap();
        }
    }
    assert_eq!(s.first_paid, Some(7));
    assert_eq!(
        legacy_totals(&s.current),
        legacy_totals(&hour_totals(
            320,
            80,
            40,
            0,
            0,
            4,
            500_000_000,
            SellerClass::Sole(seller)
        ))
    );
    close_hours(&mut s, 8).unwrap();
    assert_eq!(
        legacy_totals(&s.snapshot),
        legacy_totals(&hour_totals(
            320,
            80,
            40,
            0,
            0,
            4,
            500_000_000,
            SellerClass::Sole(seller)
        ))
    );
    assert!(!eligible(&s, prices));
    for status in [1, 6, 6] {
        e.status = status;
        e.amount = 250;
        test_paid_request(&mut s, &e, seller, true).unwrap();
    }
    assert_eq!(s.first_paid, Some(7));
    assert_eq!(
        (
            count_of(&s.current, 0),
            count_of(&s.current, 1),
            count_of(&s.current, 4),
            s.current.k
        ),
        (240, 60, 30, 750_000_000)
    );
    assert!(!eligible(&s, prices));
    close_hours(&mut s, 9).unwrap();
    assert!(eligible(&s, prices));
}

#[test]
fn capped_closed_payments_count_the_actual_amount() {
    let (s, d) = with_deal();
    let s = mining(&s);
    let mut args = ClosedArgs::from_body(&closed_body(&d, 17, 66)).unwrap();
    args.list.rows[0].status = 1;
    set_chat_row(&mut args.list.rows[0], &args.rates, 20, 4, 3, 0, 0);
    let (partial, out) = ok(
        &s,
        to(d.stream, method::MARKET_CLOSED, args.to_body(), 1, NOW + 1),
    );
    assert_eq!(out.status_code, 0);
    assert_eq!(
        book(&partial).boosts.first_paid,
        Some(u64::from(NOW + 1) / 3600)
    );
    assert_eq!(
        legacy_totals(&book(&partial).boosts.current),
        legacy_totals(&hour_totals(
            17,
            3,
            4,
            0,
            0,
            1,
            66_000_000,
            SellerClass::Sole(d.terms.seller.wallet)
        ))
    );
    let closed = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::REQUEST_CLOSED)
        .unwrap();
    assert_eq!(testing::field(closed, "amount"), Some(66));
    args.list.rows[0].n += 1;
    args.amount = 67;
    let (full, out) = ok(
        &partial,
        to(d.stream, method::MARKET_CLOSED, args.to_body(), 0, NOW + 2),
    );
    assert_eq!(out.status_code, 0);
    let first = u64::from(NOW + 2) / 3600;
    assert_eq!(book(&full).boosts.first_paid, Some(first));
    assert_eq!(
        legacy_totals(&book(&full).boosts.current),
        legacy_totals(&hour_totals(
            34,
            6,
            8,
            0,
            0,
            2,
            133_000_000,
            SellerClass::Sole(d.terms.seller.wallet)
        ))
    );
    args.list.rows[0].n += 1;
    args.amount = 66;
    let (again, out) = ok(
        &full,
        to(d.stream, method::MARKET_CLOSED, args.to_body(), 0, NOW + 3),
    );
    assert_eq!(out.status_code, 0);
    assert_eq!(book(&again).boosts.first_paid, Some(first));
    assert_eq!(
        legacy_totals(&book(&again).boosts.current),
        legacy_totals(&hour_totals(
            51,
            9,
            12,
            0,
            0,
            3,
            199_000_000,
            SellerClass::Sole(d.terms.seller.wallet)
        ))
    );
}

#[test]
fn malformed_cached_volume_and_overflow_refuse_closed_atomically() {
    let (s, d) = with_deal();
    let s = mining(&s);
    let mut args = ClosedArgs::from_body(&closed_body(&d, 17, u128::MAX)).unwrap();
    args.list.rows[0].status = 1;
    args.list.rows[0].usage = vec![
        tee_market_api::LineCount { line: 0, count: 1 },
        tee_market_api::LineCount { line: 0, count: 2 },
    ];
    assert_eq!(
        refused(
            &s,
            to(d.stream, method::MARKET_CLOSED, args.to_body(), 0, NOW + 1)
        ),
        status::MALFORMED
    );
    args.list.rows[0].usage = vec![
        tee_market_api::LineCount {
            line: 0,
            count: u32::MAX,
        },
        tee_market_api::LineCount {
            line: 4,
            count: u32::MAX,
        },
    ];
    args.amount = u128::MAX;
    args.rates = single_rates(
        Prices {
            input: u64::MAX,
            cached: 0,
            write_short: u64::MAX,
            write_long: u64::MAX,
            output: u64::MAX,
        },
        CTX,
    );
    assert_eq!(
        refused(
            &s,
            to(d.stream, method::MARKET_CLOSED, args.to_body(), 0, NOW + 1)
        ),
        status::MALFORMED
    );
    // Each multiplication still fits. It is their sum that exceeds u128.
    assert_eq!(
        price_numerator(
            &hour_totals(u64::MAX.into(), 0, 0, 0, 0, 0, 0, SellerClass::Empty),
            &chat_prices(&args.rates, 0)
        ),
        Some(u128::from(u64::MAX).pow(2))
    );
    // Refusing an aggregate overflow must not publish first_paid or a
    // partially changed vector, even to a direct caller of the accumulator.
    let mut b = BookBoosts {
        current: hour_totals(5, 7, 9, 0, 0, 1, u128::MAX, SellerClass::Empty),
        ..BookBoosts::default()
    };
    let before = b.clone();
    args.list.rows[0].usage = vec![tee_market_api::LineCount { line: 0, count: 1 }];
    args.rates = single_rates(
        Prices {
            input: 1_000_000,
            cached: 0,
            write_short: 1_000_000,
            write_long: 1_000_000,
            output: 0,
        },
        CTX,
    );
    assert_eq!(
        paid_request(
            &mut b,
            &args.list.rows[0],
            &args.rates,
            1,
            args.seller_wallet,
            true
        ),
        Err(status::MALFORMED)
    );
    assert_eq!(b, before);
}

#[test]
fn hourly_snapshot_keeps_exactly_24_closed_hours_and_handles_long_idle_gaps() {
    let mut s = BookBoosts::default();
    for hour in 0..100 {
        close_hours(&mut s, hour).unwrap();
        assert_eq!(s.snapshot.k, hour.min(24).into());
        assert!(s.buckets.len() <= 24);
        s.current = hour_totals(1, 0, 0, 0, 0, 1, 1, SellerClass::Empty);
    }
    close_hours(&mut s, 123).unwrap();
    assert_eq!(s.snapshot.k, 1, "hour 99 is still in the preceding 24");
    close_hours(&mut s, 124).unwrap();
    assert_eq!(s.snapshot.k, 0);
    close_hours(&mut s, u64::MAX / 3600).unwrap();
    assert_eq!(s.snapshot, HourTotals::default());
}

#[test]
fn boost_price_threshold_is_strict_at_fifty_percent() {
    let mut s = book(&boost_ready()).boosts;
    for (input, expected) in [(2_999_999, true), (3_000_000, false), (3_000_001, false)] {
        assert_eq!(
            eligible(
                &s,
                &single_rates(
                    Prices {
                        input,
                        cached: 0,
                        write_short: input,
                        write_long: input,
                        output: 0
                    },
                    CTX
                )
            ),
            expected
        );
    }
    s.snapshot = HourTotals::default();
    assert!(!eligible(&s, &single_rates(PRICES, CTX)));
}

#[test]
fn boost_price_comparison_keeps_sub_token_fractions_and_large_products_exact() {
    let mut s = book(&boost_ready()).boosts;
    s.snapshot = hour_totals(1, 0, 0, 0, 0, 1, 2, SellerClass::Empty);
    // Dividing either numerator by one million would erase the boundary.
    for (input, expected) in [(2, true), (3, false), (4, false)] {
        let prices = Prices {
            input,
            cached: 0,
            write_short: input,
            write_long: input,
            output: 0,
        };
        assert_eq!(eligible(&s, &single_rates(prices, CTX)), expected);
    }
    s.snapshot.k = 1_000_001;
    let prices = Prices {
        input: 1_500_001,
        cached: 0,
        write_short: 1_500_001,
        write_long: 1_500_001,
        output: 0,
    };
    assert!(
        eligible(&s, &single_rates(prices, CTX)),
        "2F is one raw unit below 3K"
    );
    // The numerator fits u128, but multiplying F or K for the comparison
    // does not. The strict equality and its two neighbors remain exact.
    set_count(&mut s.snapshot, 0, u64::MAX);
    let prices = Prices {
        input: u64::MAX,
        cached: 0,
        write_short: u64::MAX,
        write_long: u64::MAX,
        output: 0,
    };
    let f = u128::from(u64::MAX).pow(2);
    assert!(f.checked_mul(2).is_none());
    let equal = (f / 3) * 2;
    assert_eq!(f % 3, 0);
    assert!(equal.checked_mul(3).is_none());
    for (k, expected) in [
        (equal - 1, false),
        (equal, false),
        (equal + 1, true),
        (f, true),
    ] {
        s.snapshot.k = k;
        assert_eq!(eligible(&s, &single_rates(prices, CTX)), expected);
    }
}

#[test]
fn an_overflowing_snapshot_is_not_eligible_and_never_refuses_the_sell() {
    let mut s = book(&boost_ready()).boosts;
    let cheap = Prices {
        input: 1,
        cached: 0,
        write_short: 1,
        write_long: 1,
        output: 0,
    };
    assert!(eligible(&s, &single_rates(cheap, CTX)));
    set_count(&mut s.snapshot, 0, u64::MAX);
    set_count(&mut s.snapshot, 1, 1);
    assert!(!eligible(&s, &single_rates(cheap, CTX)), "volume overflow");
    set_count(&mut s.snapshot, 1, 0);
    set_count(&mut s.snapshot, 0, u64::MAX / 2);
    assert!(
        !eligible(&s, &single_rates(PRICES, CTX)),
        "price product overflow"
    );
    // The sell itself goes through as a non-eligible offer.
    let mut b = book(&boost_ready());
    set_count(&mut b.boosts.snapshot, 0, u64::MAX);
    set_count(&mut b.boosts.snapshot, 1, 1);
    let mut raw = vec![ROLE_BOOK];
    b.encode(&mut raw);
    let time = 3600;
    let body = sell_body(SELLER, &miner(SELLER), offer(), time.into(), 10_000);
    let (s, out) = ok(
        &raw,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            body,
            OFFER_DEAL_FEE,
            time,
        ),
    );
    assert!(!book(&s).offers[0].eligible);
    let stored = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::OFFER_STORED)
        .unwrap();
    assert!(testing::fields(stored).iter().all(|f| f.0 != "eligible"));
}

/// The book's balance: every offer's funds, the incoming value and `free`.
fn holding(state: &[u8], mut c: Call, free: u128) -> Call {
    let owed: u128 = book(state).offers.iter().map(|o| o.funds).sum();
    let value: u128 = c.value.iter().map(|v| v.1).sum();
    c.balance = vec![(SHELL_CURRENCY_ID, owed + value + free)];
    c
}

/// Removed book telemetry must not reappear on any of these paths.
fn assert_no_book_telemetry(out: &MessageOutput) {
    assert!(out.event_intents.iter().all(|e| !matches!(
        e.event_name.as_str(),
        "tee.book.opened" | "tee.book.hour" | "tee.book.notice_skipped"
    )));
}

#[test]
fn eligible_offer_notifications_are_paid_from_the_books_free_balance_never_the_offer() {
    // The book pays offer notices from its own balance and preserves the
    // seller's handover funds.
    let s = boost_ready();
    let time = 3600;
    let body = sell_body(SELLER, &miner(SELLER), offer(), time.into(), 10_000);
    let fee = OFFER_DEAL_FEE;
    let sell_at = |s: &[u8], value, free, at: u32, body: Vec<u8>| {
        call(
            s,
            holding(
                s,
                to(wallet(SELLER), method::MARKET_SELL, body, value, at),
                free,
            ),
        )
    };
    assert_eq!(
        sell_at(&s, fee - 1, ROUTE, time, body.clone()).status_code,
        status::NOT_COVERED
    );
    let out = sell_at(&s, fee, 10 * ROUTE, time, body.clone());
    let s1 = testing::state(&out);
    assert!(book(&s1).offers[0].eligible);
    assert_eq!(book(&s1).offers[0].funds, fee);
    let notice = out
        .outbound_intents
        .iter()
        .find(|m| m.method_id == method::WALLET_OFFER_ON)
        .unwrap();
    assert_eq!(notice.destination, avm(wallet(SELLER)));
    assert_eq!(notice.fuel_fee_shells, FUEL);
    assert_eq!(
        OfferNotice::from_body(&notice.body).unwrap(),
        OfferNotice {
            model_hash: MODEL,
            model_name: tee_market_api::ModelName::new(b"model").unwrap(),
            flags: 0,
            earned_from: 0,
            earned_to: 0,
            endpoint: [0; 32],
        }
    );
    assert_no_book_telemetry(&out);
    // The rent supplies the book's own balance for the first notice.
    let out = sell_at(&s, fee, 0, time, body);
    assert_eq!(out.status_code, 0);
    assert_eq!(book(&testing::state(&out)).offers[0].funds, fee);
    assert!(out
        .outbound_intents
        .iter()
        .any(|m| m.method_id == method::WALLET_OFFER_ON));
    assert_no_book_telemetry(&out);
    // A renewal recomputes eligibility and notifies off and on again.
    let body = renewal_sell(SELLER, (time + 1).into());
    let out = sell_at(&s1, 0, 10 * ROUTE, time + 1, body);
    let methods: Vec<_> = out.outbound_intents.iter().map(|m| m.method_id).collect();
    assert_eq!(methods, [method::WALLET_OFFER_OFF, method::WALLET_OFFER_ON]);
    let s2 = testing::state(&out);
    assert_eq!(book(&s2).offers[0].funds, fee);
    // Removal: the refund is the funds less the payout fee; the notice
    // follows from the free balance.
    let withdraw = to(
        wallet(SELLER),
        method::MARKET_WITHDRAW,
        Vec::new(),
        0,
        time + 2,
    );
    let out = call(&s2, holding(&s2, withdraw.clone(), ROUTE));
    let methods: Vec<_> = out.outbound_intents.iter().map(|m| m.method_id).collect();
    assert_eq!(methods, [method::RECEIVE, method::WALLET_OFFER_OFF]);
    assert_eq!(out.outbound_intents[0].extra[0].amount, fee);
    // G8: the payout fee is exactly the refund's route; with no other free
    // balance the withdrawal's own Book fee pays the offer_off notice.
    let out = call(&s2, holding(&s2, withdraw.clone(), 0));
    let methods: Vec<_> = out.outbound_intents.iter().map(|m| m.method_id).collect();
    assert_eq!(methods, [method::RECEIVE, method::WALLET_OFFER_OFF]);
    // Without the fee the withdrawal is refused.
    let mut unpaid = withdraw;
    unpaid.value = Vec::new();
    unpaid.balance = Vec::new();
    assert_eq!(
        call(&s2, holding(&s2, unpaid, 0)).status_code,
        status::NOT_COVERED
    );
    assert_no_book_telemetry(&out);
    // A rent-only renewal covers both notices and preserves the funds.
    let body = renewal_sell(SELLER, (time + 3).into());
    let out = sell_at(&s2, 0, 0, time + 3, body);
    assert_eq!(out.status_code, 0);
    let methods: Vec<_> = out.outbound_intents.iter().map(|m| m.method_id).collect();
    assert_eq!(methods, [method::WALLET_OFFER_OFF, method::WALLET_OFFER_ON]);
    assert_no_book_telemetry(&out);
    assert_eq!(book(&testing::state(&out)).offers[0].funds, fee);
}

#[test]
fn eligible_offers_notify_once_on_exhaustion_expiry_withdraw_and_expensive_replacement() {
    let time = 3600;
    let (s, _) = ok(
        &boost_ready(),
        holding(
            &boost_ready(),
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                sell(SELLER, time.into()),
                OFFER_DEAL_FEE,
                time,
            ),
            10 * ROUTE,
        ),
    );
    assert_eq!(book(&s).offers[0].funds, OFFER_DEAL_FEE);
    for (caller, method, body, value, at) in [
        (
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            time + 1,
        ),
        (wallet(STRANGER), method::RECEIVE, Vec::new(), 0, time + 301),
        (
            wallet(SELLER),
            method::MARKET_WITHDRAW,
            Vec::new(),
            0,
            time + 1,
        ),
    ] {
        let (next, out) = ok(
            &s,
            holding(&s, to(caller, method, body, value, at), 10 * ROUTE),
        );
        assert!(book(&next).offers.is_empty());
        assert_eq!(
            out.outbound_intents
                .iter()
                .filter(|m| m.method_id == method::WALLET_OFFER_OFF)
                .count(),
            1
        );
        let deletion = out
            .event_intents
            .iter()
            .find(|e| e.event_name == event::OFFER_DELETED)
            .unwrap();
        assert_eq!(testing::field(deletion, "reason"), None);
        assert_eq!(
            out.outbound_intents
                .iter()
                .filter(|m| m.method_id == method::WALLET_OFFER_ON)
                .count(),
            0
        );
    }
    let expensive = Offer {
        rates: single_rates(
            Prices {
                input: 3_000_000,
                cached: 0,
                write_short: 3_000_000,
                write_long: 3_000_000,
                output: 0,
            },
            CTX,
        ),
        ..offer()
    };
    let mut args = sell_args(SELLER, u64::from(time + 1));
    args.offer = expensive;
    args.add_slots = 0;
    sign_sell_args(&mut args, &miner(SELLER));
    let (s, out) = ok(
        &s,
        holding(
            &s,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                args.to_body(),
                0,
                time + 1,
            ),
            ROUTE,
        ),
    );
    assert!(!book(&s).offers[0].eligible);
    assert_eq!(book(&s).offers[0].funds, OFFER_DEAL_FEE);
    assert_eq!(out.outbound_intents.len(), 1);
    assert_eq!(out.outbound_intents[0].method_id, method::WALLET_OFFER_OFF);
    let (_, out) = ok(
        &s,
        holding(
            &s,
            to(
                wallet(SELLER),
                method::MARKET_WITHDRAW,
                Vec::new(),
                0,
                time + 2,
            ),
            ROUTE,
        ),
    );
    assert!(out
        .outbound_intents
        .iter()
        .all(|m| m.method_id != method::WALLET_OFFER_OFF));
}

#[test]
fn b10_counts_queued_boosts_off_route_before_spending_free_money() {
    let time = 3600;
    let (s, _) = ok(
        &boost_ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell_with_slots(SELLER, time.into(), 2),
            3 * OFFER_DEAL_FEE + 2 * ROUTE,
            time,
        ),
    );
    let (s, out) = ok(
        &s,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            time + 1,
        ),
    );
    let b = book(&s);
    let p = &dealt(&out);
    let body = closed_body(p, 1, 0);
    let refund = b.offers[0].funds - PAYOUT_FEE;
    // Expiry queues the ordinary refund and offer_off; B10 needs its own third route.
    let threshold =
        refund + u128::from(values().book_keep) + u128::from(values().top_up) + 3 * ROUTE;
    for excess in [0, 1] {
        let mut c = to(p.stream, method::MARKET_CLOSED, body.clone(), 0, time + 301);
        c.balance = vec![(SHELL_CURRENCY_ID, threshold + excess)];
        let (next, out) = ok(&s, c);
        assert!(book(&next).offers.is_empty());
        assert_eq!(out.outbound_intents.len(), 2 + excess as usize);
        assert_eq!(out.outbound_intents[0].extra[0].amount, refund);
        assert_eq!(out.outbound_intents[1].method_id, method::WALLET_OFFER_OFF);
    }
}

#[test]
fn book_boosts_accounting_retains_first_payment_and_hourly_snapshot_without_telemetry() {
    let (s, d) = with_deal();
    let s = mining(&s);
    let mut args = ClosedArgs::from_body(&closed_body(&d, 17, 9)).unwrap();
    args.list.rows[0].status = 1;
    set_chat_row(&mut args.list.rows[0], &args.rates, 20, 4, 3, 0, 0);
    args.amount = args.rates.amount(20, 3, 0, 0, 4).unwrap();
    let (s, out) = ok(
        &s,
        to(d.stream, method::MARKET_CLOSED, args.to_body(), 0, NOW + 1),
    );
    assert_no_book_telemetry(&out);
    assert_eq!(out.event_intents.len(), 2);
    assert_eq!(out.event_intents[0].event_name, event::REQUEST_CLOSED);
    assert_eq!(out.event_intents[1].event_name, "tee.request.rows");
    let first = u64::from(NOW + 1) / 3600;
    assert_eq!(book(&s).boosts.first_paid, Some(first));
    let totals = book(&s).boosts.current;
    let out = call(
        &s,
        to(wallet(STRANGER), method::RECEIVE, Vec::new(), 0, 7200),
    );
    assert_eq!(out.status_code, 0);
    assert_no_book_telemetry(&out);
    // The stale offer is pruned in this call; only its consumed deletion remains.
    assert_eq!(out.event_intents.len(), 1);
    assert_eq!(out.event_intents[0].event_name, event::OFFER_DELETED);
    let b = book(&testing::state(&out));
    assert_eq!(b.boosts.hour, 2);
    assert_eq!(b.boosts.first_paid, Some(first));
    assert_eq!(b.boosts.snapshot, totals);
    assert_eq!(b.boosts.current, HourTotals::default());
}

#[test]
fn the_offers_list_is_encoded_as_the_book_state() {
    let s = with_offers(30);
    let b = book(&s);
    let (raw, at) = encode(&b);
    assert_eq!(book(&raw), book(&s));
    assert!(at.ascending());
    assert_eq!(at.at.len(), 30);
    assert_eq!(decode(&s).unwrap().0, b);
}

/// A book of `FULL_OFFERS` eligible offers that all expire at `time + 300`,
/// in seller order.
fn full_book(time: u32) -> Vec<u8> {
    let (s, _) = ok(
        &boost_ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell_with_slots(SELLER, time.into(), 2),
            2 * OFFER_DEAL_FEE,
            time,
        ),
    );
    let mut b = book(&s);
    let template = b.offers[0].clone();
    assert!(template.eligible);
    b.offers = (0..FULL_OFFERS)
        .map(|n| {
            let mut o = template.clone();
            let mut key = [0x91; 32];
            key[..4].copy_from_slice(&(n as u32).to_le_bytes());
            o.seller_wallet = k1::wallet(&shared(), &key);
            o
        })
        .collect();
    b.offers.sort_unstable_by_key(|o| o.seller_wallet.0);
    encode(&b).0
}

pub(super) fn within_runtime_caps(out: &MessageOutput) {
    assert_eq!(out.status_code, 0);
    assert!(out.event_intents.len() <= 256);
    assert!(out.outbound_intents.len() <= 1024);
    assert!(encode_message_output(out).unwrap().len() <= 1_048_576);
    for e in &out.event_intents {
        assert!(testing::event_size(e) <= common::MAX_EVENT_BYTES);
        assert_eq!(e.topics, vec![me().0.to_vec()], "{}", e.event_name);
    }
    let Some(StateUpdate::DataPatchList(p)) = &out.state_update else {
        panic!("a large book answers with a patch list")
    };
    assert!(p.len() <= common::MAX_PATCH_RANGES);
    assert!(p.iter().map(|x| x.new_bytes.len()).sum::<usize>() <= common::MAX_PATCH_BYTES);
}

#[test]
fn two_thousand_offers_expiring_at_once_leave_one_per_write_without_self_calls() {
    let time = 3_600;
    let mut s = full_book(time);
    let each = book(&s).offers[0].funds;
    let mut refunds = std::collections::BTreeMap::new();
    for left in (0..FULL_OFFERS).rev() {
        let mut c = to(wallet(STRANGER), method::RECEIVE, Vec::new(), 0, time + 301);
        c.mode = StateOutputMode::DataPatchList;
        let out = call(&s, c);
        within_runtime_caps(&out);
        assert_eq!(
            out.event_intents
                .iter()
                .filter(|e| e.event_name == event::OFFER_DELETED)
                .count(),
            1
        );
        assert!(!out
            .outbound_intents
            .iter()
            .any(|m| addr(m.destination) == me()));
        assert_no_book_telemetry(&out);
        assert_eq!(
            out.outbound_intents.len(),
            1,
            "no commission funds offer_off notices"
        );
        assert_eq!(out.outbound_intents[0].method_id, method::RECEIVE);
        assert_eq!(out.outbound_intents[0].fuel_fee_shells, FUEL);
        for m in &out.outbound_intents {
            if m.method_id == method::RECEIVE {
                assert!(refunds
                    .insert(addr(m.destination), m.extra[0].amount)
                    .is_none());
            }
        }
        s = testing::applied(&s, &out);
        assert_eq!(book(&s).offers.len(), left);
    }
    assert_eq!(refunds.len(), FULL_OFFERS);
    assert!(refunds.values().all(|&amount| amount == each - PAYOUT_FEE));
    let out = call(
        &s,
        to(wallet(STRANGER), method::RECEIVE, Vec::new(), 0, time + 301),
    );
    assert_eq!(out.status_code, 0);
    assert!(out.event_intents.is_empty());
}

#[test]
fn every_method_of_a_full_book_stays_within_the_runtime_caps() {
    let time = 3600;
    let s = full_book(time);
    assert!(s.len() <= MAX_STATE, "{}", s.len());
    let b = book(&s);
    let seller = b.offers[FULL_OFFERS / 2].seller_wallet;
    let funds: u128 = b.offers.iter().map(|o| o.funds).sum();
    let run = |mut c: Call| {
        c.mode = StateOutputMode::DataPatchList;
        c.balance = vec![(2, funds + 10_000_000_000)];
        let out = call(&s, c);
        within_runtime_caps(&out);
        testing::applied(&s, &out)
    };
    let mut args = OrderArgs::from_body(&order_body(PRICES, CTX)).unwrap();
    args.seller_wallet = seller;
    args.provider = sha256(&b.offers[FULL_OFFERS / 2].provider).to_vec();
    let after = run(to(
        wallet(BUYER),
        method::MARKET_ORDER,
        args.to_body(),
        money(),
        time,
    ));
    assert_eq!(book(&after).offers.len(), FULL_OFFERS);
    let after = run(to(
        seller,
        method::MARKET_WITHDRAW,
        withdraw_body(&b.offers[FULL_OFFERS / 2].provider),
        0,
        time,
    ));
    assert_eq!(book(&after).offers.len(), FULL_OFFERS - 1);
    assert_eq!(
        call(
            &s,
            to(
                wallet(BUYER),
                method::MARKET_SELL,
                sell(BUYER, time.into()),
                OFFER_DEAL_FEE,
                time
            )
        )
        .status_code,
        status::FULL
    );
    run(to(
        wallet(STRANGER),
        method::RECEIVE,
        Vec::new(),
        0,
        time + 7200,
    ));
}

fn capacity_callback(stream: Address, code: u32, amount: u128, mode: StateOutputMode) -> Call {
    let mut c = to(stream, method::MARKET_DEPLOYED, Vec::new(), amount, NOW + 3);
    c.callback = Some(CallbackHeader {
        status_code: code,
        cause_address: avm(me()),
        cause_msg_hash: [1; 32],
    });
    c.mode = mode;
    c
}

/// Fresh records are multiples of eight bytes. The fixed header and role
/// determine the physically reachable residue, including at the state cap.
fn reachable_size(limit: usize) -> usize {
    let base = 1 + tee_market_api::book::HEADER_LEN;
    limit - (limit - base) % 8
}
/// Offer count varies the residue modulo the 80-byte failed deployment entry.
fn admitted_capacity() -> usize {
    MAX_STATE - (crate::state::MAX_BENCHMARK_HEADER - tee_market_api::book::HEADER_LEN)
}

fn capacity_book(slack: usize) -> Vec<u8> {
    capacity_book_at(admitted_capacity(), slack)
}

fn capacity_book_at(limit: usize, slack: usize) -> Vec<u8> {
    let mut b = book(&listed());
    let template = b.offers[0].clone();
    let target = reachable_size(limit - slack);
    let count = (3..83)
        .find(|&n| {
            (target - 1 - tee_market_api::book::HEADER_LEN - n * tee_market_api::book::OFFER_LEN)
                .is_multiple_of(80)
        })
        .unwrap();
    b.offers = (0..count)
        .map(|n| {
            let mut o = template.clone();
            let seller = SELLER + n as u8;
            o.seller_wallet = wallet(seller);
            o.wallet_pubkey = [seller; 32];
            o
        })
        .collect();
    let free = target - encode(&b).0.len();
    b.failed = FailedDeploys(
        (0..free / 80)
            .map(|n| {
                let mut stream = avm(me());
                stream.account_id = [0x81; 32];
                stream.account_id[..8].copy_from_slice(&(n as u64).to_le_bytes());
                FailedDeploy {
                    stream: addr(stream),
                    amount: 1,
                }
            })
            .collect(),
    );
    b.order_counter = b.failed.0.len() as u64;
    let state = encode(&b).0;
    assert_eq!(state.len(), target);
    state
}

#[test]
fn more_than_sixty_four_failed_deploys_remain_reclaimable() {
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let mut state = listed_with_slots(70);
        let mut deals = Vec::new();
        let returned =
            money() - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE + OFFER_DEAL_FEE;
        for _ in 0..70 {
            let mut c = to(
                wallet(BUYER),
                method::MARKET_ORDER,
                order_body(PRICES, CTX),
                money(),
                NOW + 1,
            );
            c.mode = mode;
            let out = call(&state, c);
            assert_eq!(out.status_code, 0);
            state = testing::applied(&state, &out);
            let deal = dealt(&out);
            let out = call(&state, capacity_callback(deal.stream, 63, returned, mode));
            assert_eq!(out.status_code, 0);
            state = testing::applied(&state, &out);
            deals.push(deal);
        }
        assert_eq!(book(&state).failed.0.len(), deals.len());
        for (i, deal) in deals.iter().enumerate() {
            assert!(book(&state).failed.0.contains(&FailedDeploy {
                stream: deal.stream,
                amount: returned
            }));
            let (settled, paid) = reclaim_settled(state, deal, mode);
            state = settled;
            assert_eq!(
                paid.iter().map(|p| p.0).collect::<Vec<_>>(),
                [deal.terms.seller.wallet, deal.terms.buyer_wallet]
            );
            assert_eq!(paid.iter().map(|p| p.1).sum::<u128>(), returned);
            assert_eq!(book(&state).failed.0.len(), deals.len() - i - 1);
        }
    }
}

#[test]
fn an_order_without_room_for_its_failure_is_full_without_effects() {
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let mut c = to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 1,
        );
        c.mode = mode;
        // M B5, B14: the deploy record and, on failure, a failed entry beside
        // the record that keeps its original backing.
        assert_eq!(
            refused(&capacity_book(pending_deploy_bytes() - 8), c.clone()),
            status::FULL
        );
        let state = capacity_book(pending_deploy_bytes());
        let failures = book(&state).failed.0.len();
        let out = call(&state, c);
        assert_eq!(out.status_code, 0);
        let deal = dealt(&out);
        let state = testing::applied(&state, &out);
        assert_eq!(book(&state).deploying, 1);
        let returned =
            money() - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE + OFFER_DEAL_FEE;
        let out = call(&state, capacity_callback(deal.stream, 63, returned, mode));
        assert_eq!(out.status_code, 0);
        let state = testing::applied(&state, &out);
        assert_eq!(
            state.len(),
            reachable_size(admitted_capacity()) + tee_market_api::book::REFERRAL_FOOTER_LEN
        );
        assert_eq!(book(&state).deploying, 0);
        assert_eq!(book(&state).failed.0.len(), failures + 1);
        // Each step of the reclaim fits a full book; the settled failed
        // entry and its retained backing both go.
        let (settled, _) = reclaim_settled(state, &deal, mode);
        assert_eq!(
            settled.len(),
            reachable_size(admitted_capacity()) + tee_market_api::book::REFERRAL_FOOTER_LEN
                - pending_deploy_bytes()
        );
    }
}

#[test]
fn an_order_cannot_use_the_oversized_state_shrink_escape() {
    let mut b = book(&capacity_book_at(MAX_STATE, 0));
    b.offers
        .iter_mut()
        .find(|o| o.seller_wallet == wallet(SELLER + 1))
        .unwrap()
        .expires_at = NOW.into();
    let overflow_records = tee_market_api::book::OFFER_LEN.div_ceil(80) + 1;
    b.failed.0.extend(vec![
        FailedDeploy {
            stream: a(9),
            amount: 1,
        };
        overflow_records
    ]);
    let state = encode(&b).0;
    // Too many failed deploys outweigh the one offer record the receive deletes.
    assert_eq!(
        state.len(),
        reachable_size(MAX_STATE) + overflow_records * 80
    );
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let mut c = to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 1,
        );
        c.mode = mode;
        assert_eq!(refused(&state, c), status::FULL);
        let mut c = to(a(9), method::RECEIVE, Vec::new(), 0, NOW + 1);
        c.mode = mode;
        let out = call(&state, c);
        assert_eq!(out.status_code, 0);
        let smaller = testing::applied(&state, &out);
        assert!(smaller.len() < state.len() && smaller.len() > MAX_STATE);
        assert_eq!(book(&smaller).offers.len(), b.offers.len() - 1);
    }
}

#[test]
fn in_flight_deploys_reserve_failure_room_across_other_writes() {
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let mut b = book(&capacity_book(2 * pending_deploy_bytes()));
        let offer = b
            .offers
            .iter_mut()
            .find(|offer| offer.seller_wallet == wallet(SELLER))
            .unwrap();
        offer.remaining_slots = 5;
        offer.funds = 5 * OFFER_DEAL_FEE;
        let mut state = encode(&b).0;
        let initial_failures = book(&state).failed.0.len();
        let order = || {
            let mut c = to(
                wallet(BUYER),
                method::MARKET_ORDER,
                order_body(PRICES, CTX),
                money(),
                NOW + 1,
            );
            c.mode = mode;
            c
        };
        let mut deals = Vec::new();
        for _ in 0..2 {
            let out = call(&state, order());
            assert_eq!(out.status_code, 0);
            state = testing::applied(&state, &out);
            deals.push(dealt(&out));
        }
        assert_eq!(book(&state).deploying, 2);
        // Each in-flight deploy reserves its failed entry beside its record.
        assert_eq!(
            state.len(),
            reachable_size(admitted_capacity()) + tee_market_api::book::REFERRAL_FOOTER_LEN
                - 2 * 80
        );
        assert_eq!(refused(&state, order()), status::FULL);

        // Renewing the same provider does not consume any callback room.
        let seller = SELLER;
        let mut sell = to(
            wallet(seller),
            method::MARKET_SELL,
            renewal_sell(seller, (NOW + 1).into()),
            0,
            NOW + 1,
        );
        sell.mode = mode;
        let replacement = call(&state, sell.clone());
        assert_eq!(replacement.status_code, 0);
        assert_eq!(testing::applied(&state, &replacement).len(), state.len());

        // The fixed boosts header also leaves every reservation intact.
        let mut body = ClosedArgs::from_body(&closed_body(&deals[0], 1, 1)).unwrap();
        body.list.rows[0].status = 1;
        body.amount = body.rates.amount(1, 0, 0, 0, 1).unwrap();
        let mut closed = to(
            deals[0].stream,
            method::MARKET_CLOSED,
            body.to_body(),
            0,
            NOW + 2,
        );
        closed.mode = mode;
        let updated = call(&state, closed.clone());
        assert_eq!(updated.status_code, 0);
        assert_eq!(testing::applied(&state, &updated).len(), state.len());

        // Success releases a reservation, permitting one more order.
        let out = call(&state, capacity_callback(deals[0].stream, 0, 0, mode));
        assert_eq!(out.status_code, 0);
        state = testing::applied(&state, &out);
        assert_eq!(book(&state).deploying, 1);
        let out = call(&state, order());
        assert_eq!(out.status_code, 0);
        state = testing::applied(&state, &out);
        let third = dealt(&out);
        assert_eq!(refused(&state, order()), status::FULL);

        // A positive failure converts exactly its reservation into a kept
        // liability. The other in-flight deploy still owns its whole slot.
        let returned =
            money() - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE + OFFER_DEAL_FEE;
        let out = call(
            &state,
            capacity_callback(deals[1].stream, 63, returned, mode),
        );
        assert_eq!(out.status_code, 0);
        state = testing::applied(&state, &out);
        let b = book(&state);
        assert_eq!(b.deploying, 1);
        assert_eq!(b.failed.0.len(), initial_failures + 1);
        assert_eq!(
            b.failed.0.last(),
            Some(&FailedDeploy {
                stream: deals[1].stream,
                amount: returned
            })
        );
        assert!(state.len() <= MAX_STATE);
        assert_eq!(refused(&state, order()), status::FULL);
        let replacement = call(&state, sell.clone());
        assert_eq!(replacement.status_code, 0);
        assert_eq!(testing::applied(&state, &replacement).len(), state.len());
        let updated = call(&state, closed.clone());
        assert_eq!(updated.status_code, 0);
        assert_eq!(testing::applied(&state, &updated).len(), state.len());

        let out = call(&state, capacity_callback(third.stream, 63, 0, mode));
        assert_eq!(out.status_code, 0);
        state = testing::applied(&state, &out);
        let b = book(&state);
        assert_eq!(b.deploying, 0);
        assert_eq!(b.failed.0.len(), initial_failures + 2);
        assert_eq!(
            b.failed.0.last(),
            Some(&FailedDeploy {
                stream: third.stream,
                amount: 0,
            })
        );
        assert_eq!(
            state.len(),
            reachable_size(admitted_capacity()) + tee_market_api::book::REFERRAL_FOOTER_LEN
        );
        assert_eq!(refused(&state, order()), status::FULL);
        let mut reclaim = to(
            a(9),
            method::MARKET_RECLAIM,
            reclaim_body(&third),
            0,
            NOW + 4,
        );
        reclaim.mode = mode;
        let out = call(&state, reclaim.clone());
        assert_eq!(out.status_code, 0);
        assert!(out.outbound_intents.is_empty());
        assert!(reclaimed(&out));
        state = testing::applied(&state, &out);
        assert_eq!(
            state.len(),
            reachable_size(admitted_capacity()) + tee_market_api::book::REFERRAL_FOOTER_LEN
                - pending_deploy_bytes()
        );
        assert!(!book(&state)
            .failed
            .0
            .iter()
            .any(|f| f.stream == third.stream));
        assert_eq!(refused(&state, reclaim), status::CLOSED);
        let out = call(&state, closed);
        assert_eq!(out.status_code, 0);
        state = testing::applied(&state, &out);
        let out = call(&state, sell);
        assert_eq!(out.status_code, 0);
        state = testing::applied(&state, &out);
        assert!(state.len() <= MAX_STATE);
    }
}

#[test]
fn the_offer_event_carries_the_32_byte_endpoint_digest_for_any_endpoint() {
    let s = ready();
    for (provider, parts) in [(endpoint(b"a"), 1), (max_endpoint(), 1)] {
        let mut o = offer();
        o.provider = provider.clone();
        let (_, out) = ok(
            &s,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                sell_body(SELLER, &miner(SELLER), o, NOW.into(), 100_000),
                OFFER_DEAL_FEE,
                NOW,
            ),
        );
        let stored: Vec<_> = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == event::OFFER_STORED)
            .collect();
        assert_eq!(stored.len(), parts);
        let total: usize = stored.iter().map(|e| testing::event_size(e)).sum();
        assert_eq!(total, 367);
        assert!(total <= common::MAX_EVENT_BYTES);
    }
}

#[test]
fn arithmetic_boundaries_refuse_atomically_without_spending_offer_money() {
    for (counter, deploying, expected) in [
        (u64::MAX, 0, status::MALFORMED),
        (0, u32::MAX, status::MALFORMED),
    ] {
        let mut b = book(&listed());
        b.order_counter = counter;
        b.deploying = deploying;
        assert_eq!(
            refused(
                &encode(&b).0,
                to(
                    wallet(BUYER),
                    method::MARKET_ORDER,
                    order_body(PRICES, CTX),
                    money(),
                    NOW
                )
            ),
            expected
        );
    }
    let mut b = book(&listed());
    b.offers[0].funds = u128::MAX;
    assert_eq!(
        refused(
            &encode(&b).0,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                sell(SELLER, (NOW + 1).into()),
                OFFER_DEAL_FEE,
                NOW + 1
            )
        ),
        status::MALFORMED
    );
    assert_eq!(
        refused(
            &ready(),
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                {
                    let mut args = sell_args(SELLER, NOW.into());
                    args.add_slots = 2;
                    args.slot_backing = u128::MAX;
                    sign_sell_args(&mut args, &miner(SELLER));
                    args.to_body()
                },
                0,
                NOW
            )
        ),
        status::MALFORMED
    );
}

#[test]
fn a_full_book_accepts_a_signed_replacement_but_not_an_extra_seller() {
    let time = 3600;
    let mut b = book(&full_book(time));
    // Retain a real, independently signed offer among the 2,000 entries.
    b.offers[0].seller_wallet = wallet(SELLER);
    b.offers[0].wallet_pubkey = [SELLER; 32];
    b.offers[0].provider = ENDPOINT.to_vec();
    b.offers.sort_unstable_by_key(|o| o.seller_wallet.0);
    let before = encode(&b).0;
    let mut c = to(
        wallet(SELLER),
        method::MARKET_SELL,
        renewal_sell(SELLER, u64::from(time + 1)),
        0,
        time + 1,
    );
    c.mode = StateOutputMode::DataPatchList;
    c.balance = vec![(2, 10_000_000_000_000)];
    let out = call(&before, c);
    let after = book(&testing::applied(&before, &out));
    assert_eq!(after.offers.len(), FULL_OFFERS);
    let replacement = after
        .offers
        .iter()
        .find(|o| o.seller_wallet == wallet(SELLER))
        .unwrap();
    assert_eq!(replacement.signed_at, u64::from(time + 1));
    assert_eq!(
        replacement.funds,
        b.offers
            .iter()
            .find(|o| o.seller_wallet == wallet(SELLER))
            .unwrap()
            .funds
    );
    assert_eq!(
        refused(
            &before,
            to(
                wallet(BUYER),
                method::MARKET_SELL,
                sell(BUYER, u64::from(time + 1)),
                OFFER_DEAL_FEE,
                time + 1
            )
        ),
        status::FULL
    );
}

#[test]
fn one_deals_money_is_conserved_from_order_through_final_close() {
    use tee_market_api::provider_minutes::{MinuteBuckets, PaidPacket, MINUTE_BUCKET_BYTES};
    use tee_market_api::{Certificate, Encode, RefusalArgs, StreamState, Tmu5};
    // The real Stream constructor now appends a canonical minute companion.
    // Decode and validate both sections; the commercial ledger still uses
    // the same base state and aggregate totals.
    let stream_state = |raw: &[u8]| {
        assert_eq!(raw[0], tee_market_api::ROLE_STREAM);
        let body = &raw[1..];
        if let Some(at) = body.len().checked_sub(4 + MINUTE_BUCKET_BYTES) {
            if body.get(at..at + 4) == Some(b"MINS") {
                let base = StreamState::from_bytes(&body[..at]).unwrap();
                let buckets = MinuteBuckets::from_bytes(&body[at + 4..]).unwrap();
                buckets.validate(&base.epoch).unwrap();
                return base;
            }
        }
        StreamState::from_bytes(body).unwrap()
    };
    // Expected credits and balances come from the scenario's fixed amounts,
    // independently of the outbound messages under test.
    let check = |out: &MessageOutput, expected: &[(Address, u64, u128)]| {
        let actual: Vec<_> = out
            .outbound_intents
            .iter()
            .map(|o| {
                if o.method_id == method::MARKET_CLOSED {
                    let report = ClosedArgs::from_body(&o.body).unwrap();
                    assert_eq!(
                        o.fuel_fee_shells,
                        economics::book_report_fuel(&report.rates, &report.list)
                    );
                } else if o.method_id == method::MARKET_ENDED {
                    assert_eq!(o.fuel_fee_shells, tee_market_api::BOOK_ENDED_FUEL);
                } else if o.method_id == method::STREAM_FUND {
                    // The Book's top-up forwarding has its separately paid
                    // route; it does not debit the deal's buyer principal.
                    assert_eq!(o.fuel_fee_shells, tee_market_api::STREAM_FUND_FUEL);
                } else {
                    assert_eq!(o.fuel_fee_shells, FUEL);
                }
                assert!(o.extra.iter().all(|v| v.currency_id == 2));
                (
                    common::addr(o.destination),
                    o.method_id,
                    o.extra.iter().map(|v| v.amount).sum(),
                )
            })
            .collect();
        assert_eq!(actual, expected, "outbound recipient/method/value ledger");
    };
    let initial = money() + 50_000_000;
    // Keep this offer alive through the closing period so that book credits
    // consist solely of this deal's commission, with no expiry refund mixed in.
    let mut market = values();
    market.offer_lifetime_s = 10_000;
    let mut b = book(&ready());
    b.market = Some(market);
    let ready = encode(&b).0;
    let mut args = sell_args(SELLER, NOW.into());
    args.expires_at = u64::from(NOW + market.offer_lifetime_s);
    args.add_slots = 2;
    sign_sell_args(&mut args, &miner(SELLER));
    let (listed, _) = ok(
        &ready,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            2 * OFFER_DEAL_FEE + tee_market_api::book::offer_rent(market.offer_lifetime_s)
                - tee_market_api::book::offer_rent(values().offer_lifetime_s),
            NOW,
        ),
    );
    let offer_before = book(&listed).offers[0].funds;
    let mut order_call = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        order_body(PRICES, CTX),
        initial,
        NOW + 1,
    );
    order_call.balance = vec![(2, offer_before + initial)];
    let (mut bs, ordered) = ok(&listed, order_call);
    let d = dealt(&ordered);
    assert_eq!(offer_before - book(&bs).offers[0].funds, OFFER_DEAL_FEE);
    let deploy = &ordered.outbound_intents[0];
    assert_eq!(
        deploy.extra[0].amount + CALLBACK_FEE + tee_market_api::STREAM_DEPLOY_ROUTE,
        initial + OFFER_DEAL_FEE
    );
    check(
        &ordered,
        &[(
            d.stream,
            stream_code().deploy_method,
            initial + OFFER_DEAL_FEE - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE,
        )],
    );
    assert_eq!(ordered.callback_intents.len(), 1);
    let offer_left = offer_before - OFFER_DEAL_FEE;
    let mut book_balance = offer_left;
    let mut balance = initial + OFFER_DEAL_FEE - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE;
    let mut seller_credit = 0;
    let mut buyer_credit = 0;
    let mut book_commission = 0;
    let mut fees = CALLBACK_FEE + tee_market_api::STREAM_DEPLOY_ROUTE;
    let mut init = Call::new(
        deploy.destination,
        Caller::Internal(avm(me())),
        deploy.method_id,
        deploy.body.clone(),
        NOW + 1,
    );
    init.balance = vec![(2, balance)];
    init.value = vec![(2, balance)];
    let out = testing::init::<stream::Stream>(init);
    let mut ss = testing::state(&out);
    check(
        &out,
        &[
            (wallet(BUYER), method::WALLET_DEAL_OPENED, 0),
            (wallet(SELLER), method::WALLET_DEAL_OPENED, 0),
        ],
    );
    assert!(out.callback_intents.is_empty());
    balance -= 2 * ROUTE;
    fees += 2 * ROUTE;
    assert_eq!(
        initial + offer_before,
        balance + book_balance + seller_credit + buyer_credit + fees
    );
    let expected_initial_funded = initial - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE;
    assert_eq!(stream_state(&ss).funded, expected_initial_funded);
    let handover = |byte: u8| {
        let enc = [byte; 32];
        let ciphertext = [byte; 16];
        let sig = miner(SELLER)
            .sign(&sha256(&tee_market_api::handover_preimage(
                &d.stream,
                &enc,
                &ciphertext,
            )))
            .to_bytes();
        let hex = |v: &[u8]| v.iter().map(|x| format!("{x:02x}")).collect::<String>();
        common::abi_bytes(
            format!(
                "{{\"ciphertext\":\"{1}\",\"enc\":\"{0}\",\"miner_sig\":\"{2}\"}}",
                hex(&enc),
                hex(&ciphertext),
                hex(&sig)
            )
            .as_bytes(),
        )
    };
    let certificate = |n, status| {
        let t = Tmu5 {
            miner_pubkey: d.terms.seller.miner_pubkey,
            context: sha256(&tee_market_api::context_preimage(&d.stream, n)),
            model_hash: MODEL,
            usage: InvoiceRow::chat_with(
                &d.terms.seller.rates,
                n,
                if status == 4 { 0 } else { 10 },
                if status == 4 { 0 } else { 10 },
                0,
                0,
                0,
                1,
                2,
                status,
                200,
            )
            .unwrap()
            .usage,
            first_token_ms: 1,
            generation_ms: 2,
            status,
            code: 200,
        };
        let pre = t.preimage();
        let mut bytes = pre.clone();
        bytes.extend_from_slice(&miner(SELLER).sign(&sha256(&pre)).to_bytes());
        Certificate(bytes)
    };
    let registration = book(&bs).offers[0].registration;
    let topup = 12_345_678;
    let mut total_in = initial + OFFER_DEAL_FEE;
    let mut report_reserves = 0u128;
    let request_payment = 100; // floor((10*2,000,000 + 10*8,000,000)/1,000,000)

    // ceil(100 * 50 / 10,000)
    let request_commission = 1;
    // The handover pays its ordinary native route once.
    let handover_payment = OFFER_DEAL_FEE - tee_market_api::PAYOUT_FEE;
    let mut handover_payouts = 0;
    let mut buyer_refunds = 0;
    let mut ended_notices = 0;
    // Handover, paid request, refusal, endpoint replacement, book-routed topup,
    // close request, a subsequent invoice, and final close after seller silence.
    let end = NOW + 6 + 1200;
    let steps = [
        (
            wallet(SELLER),
            method::STREAM_HANDOVER,
            handover(1),
            NOW + 2,
            0,
        ),
        (
            wallet(SELLER),
            method::STREAM_INVOICE,
            invoice_body(&d, registration, 1, certificate(1, 1)),
            NOW + 3,
            0,
        ),
        (
            wallet(BUYER),
            method::STREAM_REFUSAL,
            RefusalArgs {
                n: 2,
                cert: certificate(2, 4),
            }
            .to_body(),
            NOW + 4,
            0,
        ),
        (
            wallet(SELLER),
            method::STREAM_HANDOVER,
            handover(2),
            NOW + 4,
            0,
        ),
        (me(), method::STREAM_FUND, Vec::new(), NOW + 5, topup),
        (
            wallet(BUYER),
            method::STREAM_CLOSE,
            common::abi_bytes(&[]),
            NOW + 6,
            0,
        ),
        (
            wallet(SELLER),
            method::STREAM_INVOICE,
            invoice_body(&d, registration, 3, certificate(3, 6)),
            end,
            0,
        ),
        (
            wallet(STRANGER),
            method::STREAM_CLOSE,
            common::abi_bytes(&[]),
            end + 1201,
            0,
        ),
    ];
    let mut paid = 0;
    let mut reported = (0, 0);
    for (step, (who, method_id, mut body, time, mut incoming)) in steps.into_iter().enumerate() {
        let mut report_funding = 0u128;
        if method_id == method::STREAM_FUND {
            let mut next_call = to(
                wallet(BUYER),
                method::MARKET_NEXT,
                next_body(&d),
                incoming,
                time,
            );
            next_call.balance = vec![(2, book_balance + incoming)];
            let next = call(&bs, next_call);
            check(
                &next,
                &[(
                    d.stream,
                    method::STREAM_FUND,
                    topup + tee_market_api::STREAM_FUND_RETURN_FUNDING,
                )],
            );
            assert!(next.callback_intents.is_empty());
            bs = testing::state(&next);
            let forward = next
                .outbound_intents
                .iter()
                .find(|o| o.method_id == method::STREAM_FUND)
                .unwrap();
            assert_eq!(
                forward.extra[0].amount,
                incoming + tee_market_api::STREAM_FUND_RETURN_FUNDING
            );
            incoming = forward.extra[0].amount;
            body = forward.body.clone();
            total_in += incoming;
        } else if matches!(method_id, method::STREAM_INVOICE | method::STREAM_REFUSAL) {
            let list = if method_id == method::STREAM_INVOICE {
                tee_market_api::StreamInvoice::from_body(&body)
                    .unwrap()
                    .invoice
                    .list
            } else {
                let a = RefusalArgs::from_body(&body).unwrap();
                let t = Tmu5::parse(&a.cert.0[..a.cert.0.len() - 64]).unwrap();
                InvoiceList {
                    rows: vec![InvoiceRow::from_tmu5(a.n, &t)],
                }
            };
            assert_eq!(incoming, 0, "invoice/refusal carries no SHELL");
            report_funding = economics::book_report_funding(&d.terms.seller.rates, &list);
            report_reserves += report_funding;
        }
        balance += incoming;
        let mut c = Call::new(
            avm(d.stream),
            Caller::Internal(avm(who)),
            method_id,
            body,
            time,
        );
        c.balance = vec![(2, balance)];
        if incoming > 0 {
            c.value = vec![(2, incoming)];
        }
        let out = testing::call::<stream::Stream>(&ss, c);
        assert_eq!(
            out.status_code, 0,
            "lifecycle method {method_id} at {time}: {out:?}"
        );
        ss = testing::state(&out);
        // Each step has an independent expected balance transition and exact
        // outbound recipient/method/value set. In particular the final refund
        // must reach the buyer, regardless of total debits remaining unchanged.
        // The final ordinary refund pays only its actual native route.
        // S5: the final close also keeps the fixed funding of `ended` (G6),
        // whose FUEL reserve AVM debits within the book's DApp too.
        let refund = if step == 7 {
            balance - (4 * ROUTE + tee_market_api::BOOK_ENDED_ROUTE)
        } else {
            0
        };
        let expected = match step {
            0 => vec![(wallet(SELLER), method::RECEIVE, handover_payment)],
            1 => vec![
                (wallet(SELLER), method::RECEIVE, request_payment),
                (me(), method::MARKET_CLOSED, request_commission),
            ],
            2 => vec![(me(), method::MARKET_CLOSED, 0)],
            3..=5 => vec![],
            6 => vec![
                (wallet(SELLER), method::WALLET_PAID, 0),
                (wallet(SELLER), method::RECEIVE, request_payment),
                (me(), method::MARKET_CLOSED, request_commission),
            ],
            7 => vec![
                (wallet(SELLER), method::WALLET_PAID, 0),
                (wallet(BUYER), method::RECEIVE, refund),
                (me(), method::MARKET_ENDED, 0),
                (wallet(BUYER), method::WALLET_DEAL_ENDED, 0),
                (wallet(SELLER), method::WALLET_DEAL_ENDED, 0),
            ],
            _ => unreachable!(),
        };
        check(&out, &expected);
        assert!(out.callback_intents.is_empty());
        let expected_cost = match step {
            0 => handover_payment + ROUTE,
            1 => request_payment + request_commission + ROUTE + report_funding,
            2 => report_funding,
            3..=5 => 0,
            6 => request_payment + request_commission + 2 * ROUTE + report_funding,
            7 => refund + 4 * ROUTE + tee_market_api::BOOK_ENDED_ROUTE,
            _ => unreachable!(),
        };
        balance -= expected_cost;
        fees += CALLBACK_FEE * out.callback_intents.len() as u128;
        for notice in &out.outbound_intents {
            let amount: u128 = notice.extra.iter().map(|v| v.amount).sum();
            fees += notice.fuel_fee_shells + common::DELIVERY_FEE;
            if notice.method_id == method::RECEIVE {
                if notice.destination == avm(wallet(SELLER)) {
                    seller_credit += amount;
                    handover_payouts += usize::from(step == 0);
                } else {
                    assert_eq!(notice.destination, avm(wallet(BUYER)));
                    buyer_credit += amount;
                    buyer_refunds += 1;
                }
            }
        }
        for notice in &out.outbound_intents {
            if notice.method_id == method::WALLET_PAID {
                let totals = match PaidPacket::<tee_market_api::PaidArgs>::from_body(&notice.body)
                    .unwrap()
                {
                    PaidPacket::Legacy(report) => report.totals,
                    PaidPacket::Minutes(packet) => packet.report.totals,
                };
                reported.0 += totals.paid_n;
                reported.1 += totals.refused_n;
            } else if notice.method_id == method::MARKET_CLOSED {
                let entry = ClosedArgs::from_body(&notice.body).unwrap();
                paid += entry.amount;
                let commission = notice.extra.iter().map(|v| v.amount).sum();
                assert_eq!(
                    commission,
                    economics::commission_for(entry.amount, d.terms.commission_bp)
                );
                book_commission += commission;
                book_balance += commission;
                let mut c = to(
                    d.stream,
                    method::MARKET_CLOSED,
                    notice.body.clone(),
                    commission,
                    time,
                );
                c.balance = vec![(2, book_balance)];
                let closed = call(&bs, c);
                check(&closed, &[]);
                let event = closed
                    .event_intents
                    .iter()
                    .find(|e| e.event_name == event::REQUEST_CLOSED)
                    .unwrap();
                assert_eq!(testing::field(event, "commission"), Some(commission));
                bs = testing::state(&closed);
            } else if notice.method_id == method::MARKET_ENDED {
                let mut c = to(d.stream, method::MARKET_ENDED, notice.body.clone(), 0, time);
                c.balance = vec![(2, book_balance)];
                let ended = call(&bs, c);
                check(&ended, &[]);
                assert_eq!(ended.event_intents.len(), 1);
                assert_eq!(ended.event_intents[0].event_name, event::STREAM_ENDED);
                assert_eq!(
                    testing::field(&ended.event_intents[0], "handover"),
                    Some(1u128)
                );
                bs = testing::state(&ended);
                ended_notices += 1;
            }
        }
        let expected_seller = handover_payment
            + request_payment
                * match step {
                    0 => 0,
                    1..=5 => 1,
                    _ => 2,
                };
        assert_eq!(seller_credit, expected_seller);
        assert_eq!(buyer_credit, refund);
        assert_eq!(
            book_commission,
            request_commission
                * match step {
                    0 => 0,
                    1..=5 => 1,
                    _ => 2,
                }
        );
        assert_eq!(book_balance, offer_left + book_commission);
        assert_eq!(book(&bs).offers[0].funds, offer_left);
        assert_eq!(
            total_in,
            balance + seller_credit + buyer_credit + book_commission + fees,
            "deal ledger after step {step}"
        );
        assert_eq!(
            total_in + offer_left,
            balance + book_balance + seller_credit + buyer_credit + fees,
            "book and stream ledger after step {step}"
        );
        let state = stream_state(&ss);
        assert_eq!(
            state.funded,
            expected_initial_funded + if step >= 4 { topup } else { 0 }
        );
        assert_eq!(
            state.paid,
            request_payment
                * match step {
                    0 => 0,
                    1..=5 => 1,
                    _ => 2,
                }
        );
        for e in &out.event_intents {
            assert_eq!(testing::field(e, "bal"), None, "{}", e.event_name);
        }
    }
    let final_state = stream_state(&ss);
    assert!(final_state.done);
    assert!([1, 2, 3].into_iter().all(|n| final_state.is_closed(n)));
    assert_eq!(reported, (2, 1));
    assert_eq!(final_state.paid, paid);
    assert_eq!(
        paid,
        2 * single_rates(PRICES, CTX).amount(10, 0, 0, 0, 10).unwrap()
    );
    assert_eq!(balance, 0);
    assert_eq!((handover_payouts, buyer_refunds, ended_notices), (1, 1, 1));
    assert_eq!(seller_credit, handover_payment + 2 * request_payment);
    assert_eq!(book_commission, 2 * request_commission);
    // Only the native deploy callback remains; ordinary payouts request none.
    assert_eq!(
        fees,
        CALLBACK_FEE
            + tee_market_api::STREAM_DEPLOY_ROUTE
            + 10 * ROUTE
            + tee_market_api::BOOK_ENDED_ROUTE
            + report_reserves
    );
    assert_eq!(
        buyer_credit,
        initial + topup + tee_market_api::STREAM_FUND_RETURN_FUNDING
            - CALLBACK_FEE
            - tee_market_api::STREAM_DEPLOY_ROUTE
            - 9 * ROUTE
            - tee_market_api::BOOK_ENDED_ROUTE
            - report_reserves
            - 2 * request_payment
            - 2 * request_commission
    );
    assert_eq!(
        total_in,
        seller_credit + buyer_credit + book_commission + fees
    );
}

/// Identical fixtures for the immutable baseline and indexed candidate.
/// Native outputs freeze semantics; the SDK measures the real WASM entrypoint.
#[test]
fn book_fuel_vectors() {
    use std::fmt::Write as _;
    use std::io::Write as _;
    let Some(path) = std::env::var_os("MARKET_BOOK_FUEL_VECTORS") else {
        return;
    };
    let mut vectors = std::fs::File::create(path).unwrap();
    let hex = |bytes: &[u8]| {
        let mut text = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            write!(&mut text, "{b:02x}").unwrap();
        }
        text
    };
    let (base, deal) = with_deal();
    for count in [0, 100, 1_000, FULL_OFFERS] {
        let mut b = book(&base);
        let template = b.offers[0].clone();
        b.offers = (0..count)
            .map(|n| {
                let mut offer = template.clone();
                if n > 0 {
                    let mut key = [0x91; 32];
                    key[..4].copy_from_slice(&(n as u32).to_le_bytes());
                    offer.seller_wallet = k1::wallet(&shared(), &key);
                }
                if n != 0 {
                    offer.provider = max_endpoint();
                }
                offer
            })
            .collect();
        b.offers.sort_unstable_by_key(|o| o.seller_wallet.0);
        let state = encode(&b).0;
        let mut failure =
            capacity_callback(deal.stream, 63, 123_456, StateOutputMode::DataPatchList);
        failure.time = NOW + 2;
        let cases = [
            (
                "order",
                to(
                    wallet(BUYER),
                    method::MARKET_ORDER,
                    order_body(PRICES, CTX),
                    money(),
                    NOW + 2,
                ),
            ),
            (
                "next",
                to(
                    wallet(BUYER),
                    method::MARKET_NEXT,
                    next_body(&deal),
                    1,
                    NOW + 2,
                ),
            ),
            (
                "sell",
                to(
                    wallet(SELLER),
                    method::MARKET_SELL,
                    sell(SELLER, (NOW + 2).into()),
                    OFFER_DEAL_FEE,
                    NOW + 2,
                ),
            ),
            (
                "withdraw",
                to(
                    wallet(SELLER),
                    method::MARKET_WITHDRAW,
                    Vec::new(),
                    0,
                    NOW + 2,
                ),
            ),
            (
                "closed",
                to(
                    deal.stream,
                    method::MARKET_CLOSED,
                    closed_body(&deal, 1, 123),
                    1,
                    NOW + 2,
                ),
            ),
            (
                "callback-success",
                capacity_callback(deal.stream, 0, 0, StateOutputMode::DataPatchList),
            ),
            ("callback-failure", failure),
        ];
        for (method, mut c) in cases {
            c.mode = StateOutputMode::DataPatchList;
            c.balance = vec![(SHELL_CURRENCY_ID, 10_000_000_000_000)];
            let mut raw = market_input(&state, &c);
            if let Some(header) = c.callback {
                c.body.clear();
                raw = testing::raw_input(&state, &c);
                let length_at = 260 + 2 + 20 * c.balance.len() + 4 + state.len();
                let message_at = length_at + 4;
                raw[message_at + 1] = 1;
                let mut bytes = header.cause_msg_hash.to_vec();
                bytes.extend_from_slice(&header.cause_address.dapp_id);
                bytes.extend_from_slice(&header.cause_address.account_id);
                bytes.extend_from_slice(&header.status_code.to_le_bytes());
                let length = u32::from_le_bytes(raw[length_at..message_at].try_into().unwrap());
                raw[length_at..message_at]
                    .copy_from_slice(&(length + bytes.len() as u32).to_le_bytes());
                raw.splice(message_at + 176..message_at + 176, bytes);
            }
            let out = Book::process_message(decode_message_input(&raw).unwrap());
            assert_eq!(
                out.status_code,
                if count == 0 && method == "order" {
                    status::NO_OFFER
                } else {
                    0
                },
                "{count}-{method}"
            );
            let output = encode_message_output(&out).unwrap();
            let name = format!("offers-{count}-{method}");
            writeln!(vectors, "{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":500000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"500\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}", hex(&raw), hex(&output)).unwrap();
        }
    }
}

#[test]
fn b7_cohorts_delete_one_earliest_other_offer_on_each_write() {
    let mut b = book(&full_book(3_600));
    let own = b.offers[0].seller_wallet;
    let target = b.offers[FULL_OFFERS - 1].seller_wallet;
    b.offers[0].expires_at = 3_899;
    b.offers[1].expires_at = 3_897;
    b.offers[2].expires_at = 3_896;
    let earliest = b.offers[2].seller_wallet;
    b.offers[FULL_OFFERS - 1].expires_at = 10_000;
    let s = encode(&b).0;
    let mut order = OrderArgs::from_body(&order_body(PRICES, CTX)).unwrap();
    order.seller_wallet = target;
    order.provider = sha256(&b.offers[FULL_OFFERS - 1].provider).to_vec();
    for (name, mut c, removed) in [
        (
            "withdraw",
            to(
                own,
                method::MARKET_WITHDRAW,
                withdraw_body(&b.offers[0].provider),
                0,
                3_901,
            ),
            2,
        ),
        (
            "order",
            to(
                wallet(BUYER),
                method::MARKET_ORDER,
                order.to_body(),
                money(),
                3_901,
            ),
            1,
        ),
        (
            "sell",
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                sell(SELLER, 3_901),
                OFFER_DEAL_FEE,
                3_901,
            ),
            0,
        ),
    ] {
        c.mode = StateOutputMode::DataPatchList;
        c.balance = vec![(SHELL_CURRENCY_ID, 10_000_000_000_000)];
        let out = call(&s, c);
        assert_eq!(out.status_code, 0, "{name}");
        let after = book(&testing::applied(&s, &out));
        assert_eq!(after.offers.len(), FULL_OFFERS - removed, "{name}");
        assert!(
            !after.offers.iter().any(|o| o.seller_wallet == earliest),
            "{name}"
        );
        assert_eq!(
            out.event_intents
                .iter()
                .filter(|e| e.event_name == event::OFFER_DELETED)
                .count(),
            if name == "withdraw" { 2 } else { 1 },
            "{name}"
        );
        assert!(
            !out.outbound_intents
                .iter()
                .any(|o| addr(o.destination) == me()),
            "no prune self-call"
        );
    }
}

#[test]
fn b7_an_expired_sender_funds_new_slots_and_recovers_old_backing() {
    let mut b = book(&listed());
    let old = &mut b.offers[0];
    old.expires_at = NOW.into();
    old.slot_backing = OFFER_DEAL_FEE + 25;
    old.remaining_slots = 3;
    old.funds = u128::from(old.remaining_slots) * old.slot_backing;
    let old_funds = old.funds;
    let old_signed_at = old.signed_at;
    let state = encode(&b).0;
    assert_eq!(
        refused(
            &state,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                renewal_sell(SELLER, (NOW + 1).into()),
                0,
                NOW + 1
            )
        ),
        status::BAD_OFFER
    );
    let (after, out) = ok(
        &state,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell(SELLER, (NOW + 1).into()),
            OFFER_DEAL_FEE,
            NOW + 1,
        ),
    );
    assert_eq!(out.status_code, 0);
    let replacement = &book(&after).offers[0];
    assert_eq!(replacement.remaining_slots, 1);
    assert_eq!(replacement.slot_backing, OFFER_DEAL_FEE);
    assert_eq!(
        replacement.funds,
        u128::from(replacement.remaining_slots) * replacement.slot_backing
    );
    assert_eq!(State::open(&after).unwrap().liabilities, replacement.funds);
    let refund = out
        .outbound_intents
        .iter()
        .find(|notice| notice.method_id == method::RECEIVE)
        .unwrap();
    assert_eq!(refund.extra[0].amount, old_funds - PAYOUT_FEE);
    assert!(out
        .event_intents
        .iter()
        .any(|e| e.event_name == event::OFFER_DELETED));
    assert_eq!(
        refused(
            &state,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                sell(SELLER, old_signed_at),
                OFFER_DEAL_FEE,
                NOW + 1
            )
        ),
        status::BAD_OFFER
    );
}

#[test]
fn b7_full_books_make_room_in_expiry_order_and_refuse_without_expired_offers() {
    // An ordinary backing return adds no retained receipt. One earliest
    // expired deletion supplies room even at the exact byte bound.
    for mut b in [book(&full_book(NOW)), book(&capacity_book(1))] {
        let sender = wallet(100);
        let sell = || {
            let mut c = to(
                sender,
                method::MARKET_SELL,
                sell(100, (NOW + 1).into()),
                OFFER_DEAL_FEE,
                NOW + 1,
            );
            c.mode = StateOutputMode::DataPatchList;
            c.balance = vec![(SHELL_CURRENCY_ID, 10_000_000_000_000)];
            c
        };
        let live = encode(&b).0;
        assert_eq!(refused(&live, sell()), status::FULL);
        // Deliberately reverse expiry order relative to seller order.
        b.offers[0].expires_at = NOW.into();
        b.offers[1].expires_at = u64::from(NOW - 1);
        b.offers[2].expires_at = u64::from(NOW - 2);
        for offer in &mut b.offers[..3] {
            offer.replay_horizon = offer.expires_at;
        }
        let earliest = b.offers[2].clone();
        let s = encode(&b).0;
        let out = call(&s, sell());
        assert_eq!(out.status_code, 0);
        let after = testing::applied(&s, &out);
        assert!(after.len() <= MAX_STATE);
        let offers = book(&after).offers;
        assert_eq!(offers.len(), b.offers.len());
        assert!(offers.iter().any(|o| o.seller_wallet == sender));
        assert!(!offers
            .iter()
            .any(|o| o.seller_wallet == earliest.seller_wallet));
        assert!(offers
            .iter()
            .any(|o| o.seller_wallet == b.offers[0].seller_wallet));
        assert!(offers
            .iter()
            .any(|o| o.seller_wallet == b.offers[1].seller_wallet));
        let deleted: Vec<_> = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == event::OFFER_DELETED)
            .collect();
        assert_eq!(deleted.len(), 1);
        assert_eq!(
            testing::field(deleted[0], "signed_at"),
            Some(earliest.signed_at.into())
        );
    }
}

#[test]
fn b7_deploy_reservation_can_use_only_the_earliest_expired_others_room() {
    // Keep exactly enough slack for one expired offer to provide the
    // remainder of the actual retained S1/deploy/failure reservation.
    let required = pending_deploy_bytes();
    // Deletion preserves its signed-offer replay record until the horizon.
    let freed = tee_market_api::book::OFFER_LEN - RetainedBookRecord::LEN;
    let mut b = book(&capacity_book(
        required - freed + tee_market_api::book::REFERRAL_FOOTER_LEN,
    ));
    // Keep the requested seller live and make two other expiries distinct.
    let mut others = b
        .offers
        .iter_mut()
        .filter(|o| o.seller_wallet != wallet(SELLER));
    let later = others.next().unwrap();
    later.expires_at = NOW.into();
    let later_seller = later.seller_wallet;
    let first = others.next().unwrap();
    first.expires_at = u64::from(NOW - 1);
    let earliest = first.seller_wallet;
    let s = encode(&b).0;
    let slack = admitted_capacity() - s.len() - tee_market_api::book::REFERRAL_FOOTER_LEN;
    assert!(slack < required, "the deploy must need an expiry deletion");
    assert!(slack + freed >= required);
    let mut c = to(
        wallet(100),
        method::MARKET_ORDER,
        order_body(PRICES, CTX),
        money(),
        NOW + 1,
    );
    c.mode = StateOutputMode::DataPatchList;
    let out = call(&s, c);
    assert_eq!(out.status_code, 0);
    let raw = testing::applied(&s, &out);
    assert!(State::open(&raw).unwrap().reserved_len().unwrap() <= MAX_STATE);
    let after = book(&raw);
    assert_eq!(after.offers.len(), b.offers.len() - 1);
    assert_eq!(after.deploying, 1);
    assert!(!after.offers.iter().any(|o| o.seller_wallet == earliest));
    assert!(after.offers.iter().any(|o| o.seller_wallet == later_seller));
}

#[test]
fn a_signed_allotment_cannot_replay_after_withdrawal_or_exhaustion() {
    let offered = to(
        wallet(SELLER),
        method::MARKET_SELL,
        sell(SELLER, NOW.into()),
        OFFER_DEAL_FEE,
        NOW,
    );
    let (state, _) = ok(&ready(), offered.clone());
    let withdraw = to(
        wallet(SELLER),
        method::MARKET_WITHDRAW,
        Vec::new(),
        0,
        NOW + 1,
    );
    let order = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        order_body(PRICES, CTX),
        money(),
        NOW + 1,
    );
    for remove in [withdraw, order] {
        let (removed, _) = ok(&state, remove);
        assert!(book(&removed).offers.is_empty());
        let mut replay = offered.clone();
        replay.time = NOW + 1;
        assert_eq!(refused(&removed, replay), status::BAD_OFFER);
        let mut shorter = sell_args(SELLER, u64::from(NOW + 1));
        shorter.expires_at -= 2;
        sign_sell_args(&mut shorter, &miner(SELLER));
        let successor = to(
            wallet(SELLER),
            method::MARKET_SELL,
            shorter.to_body(),
            OFFER_DEAL_FEE,
            NOW + 1,
        );
        assert_eq!(refused(&removed, successor), status::BAD_OFFER);
        let (pruned, _) = ok(&removed, receive(0, NOW + 300));
        assert!(book(&pruned)
            .retained
            .iter()
            .all(|record| !matches!(record, RetainedBookRecord::OfferReplay { .. })));
    }
}

#[test]
fn offer_backing_covers_a_deal_per_signed_slot() {
    let mut args = sell_args(SELLER, NOW.into());
    args.add_slots = 2;
    args.slot_backing = economics::deal_network_fee_for_rates(&args.offer.rates) - 1;
    sign_sell_args(&mut args, &miner(SELLER));
    let underbacked = to(
        wallet(SELLER),
        method::MARKET_SELL,
        args.to_body(),
        2 * args.slot_backing,
        NOW,
    );
    assert_eq!(refused(&ready(), underbacked), status::NOT_COVERED);
}

#[test]
fn boost_renewal_uses_the_old_offer_and_its_original_hour() {
    let signed_at = 7_000u64;
    let stored_at = 7_020u32;
    let expires_at = 7_300u64;
    let (state, _) = ok(
        &boost_ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell(SELLER, signed_at),
            OFFER_DEAL_FEE,
            stored_at,
        ),
    );
    assert!(book(&state).offers[0].eligible);
    assert_eq!(book(&state).offers[0].expires_at, expires_at);
    let at = 7_250;
    let mut args = sell_args(SELLER, u64::from(at));
    chat_line(&mut args.offer.rates, 0, 0).price = 9_000_000;
    args.add_slots = 0;
    args.boost_previous_signed_at = signed_at;
    args.boost_through = 7_400;
    sign_sell_args(&mut args, &miner(SELLER));
    // G10: each substitution keeps the original signature. Even an
    // earlier expiry or a shorter earned interval needs a fresh signature.
    for field in ["endpoint", "capacity", "expiry", "earned interval"] {
        let mut other = args.clone();
        match field {
            "endpoint" => other.offer.provider[8] = b'b',
            "capacity" => other.add_slots = 1,
            "expiry" => other.expires_at -= 1,
            "earned interval" => other.boost_through -= 1,
            _ => unreachable!(),
        }
        let call = to(
            wallet(SELLER),
            method::MARKET_SELL,
            other.to_body(),
            u128::from(other.add_slots) * other.slot_backing,
            at,
        );
        assert_eq!(
            refused(&state, holding(&state, call, 5 * ROUTE)),
            status::BAD_OFFER,
            "{field}"
        );
    }
    let renewal = to(wallet(SELLER), method::MARKET_SELL, args.to_body(), 0, at);
    let (state, out) = ok(&state, holding(&state, renewal, 5 * ROUTE));
    assert!(!book(&state).offers[0].eligible);
    let interval = out
        .outbound_intents
        .iter()
        .find(|intent| intent.method_id == method::WALLET_OFFER_ON)
        .unwrap();
    let interval = OfferNotice::from_body(&interval.body).unwrap();
    assert_eq!(
        (interval.earned_from, interval.earned_to),
        (u64::from(stored_at), 7_200)
    );
}

/// B §2, §3: idle seconds are earned only by an offer that the Book had stored as eligible. The
/// renewal of an offer whose price was too high names the same interval and earns nothing.
#[test]
fn the_renewal_of_an_ineligible_offer_earns_no_idle_seconds() {
    let (signed_at, stored_at, at) = (7_000u64, 7_020u32, 7_150u32);
    for (price, earned) in [(PRICES.input, (7_020, 7_150)), (9_000_000, (0, 0))] {
        let mut first = sell_args(SELLER, signed_at);
        chat_line(&mut first.offer.rates, 0, 0).price = price;
        sign_sell_args(&mut first, &miner(SELLER));
        let sold = to(
            wallet(SELLER),
            method::MARKET_SELL,
            first.to_body(),
            OFFER_DEAL_FEE,
            stored_at,
        );
        let (state, _) = ok(&boost_ready(), sold);
        assert_eq!(book(&state).offers[0].eligible, earned != (0, 0));

        let mut renewal = sell_args(SELLER, at.into());
        renewal.add_slots = 0;
        renewal.boost_previous_signed_at = signed_at;
        renewal.boost_through = 7_400;
        sign_sell_args(&mut renewal, &miner(SELLER));
        let body = renewal.to_body();
        let renewed = to(wallet(SELLER), method::MARKET_SELL, body, 0, at);
        let (state, out) = ok(&state, holding(&state, renewed, 5 * ROUTE));
        assert!(book(&state).offers[0].eligible);
        let notice = out
            .outbound_intents
            .iter()
            .find(|m| m.method_id == method::WALLET_OFFER_ON)
            .unwrap();
        let notice = OfferNotice::from_body(&notice.body).unwrap();
        assert_eq!((notice.earned_from, notice.earned_to), earned);
    }
}

#[test]
fn successful_deploy_reserve_goes_only_to_the_original_stream() {
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let (state, deal) = with_deal();
        let other_stream = Address::new(me().dapp_id(), [0xc1; 32]);
        let out = call(&state, capacity_callback(other_stream, 0, 40, mode));
        assert_eq!(testing::applied(&state, &out), state);
        let callback = capacity_callback(deal.stream, 0, 40, mode);
        let out = call(&state, callback.clone());
        let kept = testing::applied(&state, &out);
        assert_eq!(sent_to(&out, deal.stream), [40]);
        assert_eq!(
            State::open(&kept).unwrap().liabilities,
            book(&kept).offers[0].funds
        );
        assert!(out.callback_intents.is_empty());
        assert!(retained_of(&book(&kept)).is_empty());
        let again = call(&kept, callback);
        assert_eq!(testing::applied(&kept, &again), kept);
        assert!(again.outbound_intents.is_empty());
        let next = call(&kept, receive(0, NOW + 4));
        assert!(
            next.outbound_intents.is_empty(),
            "receive starts no hidden reserve retry"
        );
    }
}

/// Market B4 and test specification line 128 (MK-03): when no unused reserve returns to the
/// Book, as on a native direct receiver credit or an absent return, the Book forwards nothing.
#[test]
fn mk03_without_a_return_to_the_book_no_reserve_is_forwarded() {
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let (state, deal) = with_deal();
        // Direct receiver credit: the deploy succeeds and no unused reserve returns to the Book.
        let out = call(&state, capacity_callback(deal.stream, 0, 0, mode));
        assert_eq!(out.status_code, 0);
        assert!(sent_to(&out, deal.stream).is_empty());
        assert!(out.outbound_intents.is_empty());
        let kept = testing::applied(&state, &out);
        // The callback of the same deploy comes again, without and with a value.
        for amount in [0, 40] {
            let again = call(&kept, capacity_callback(deal.stream, 0, amount, mode));
            assert_eq!(testing::applied(&kept, &again), kept);
            assert!(again.outbound_intents.is_empty());
        }
        // Absent return: a later receive forwards nothing either.
        for before in [&state, &kept] {
            let (_, out) = ok(before, receive(0, NOW + 4));
            assert!(sent_to(&out, deal.stream).is_empty());
            assert!(out.outbound_intents.is_empty());
            assert!(out.callback_intents.is_empty());
        }
    }
}

/// Sandbox X6, X11.1: a protected sell signs its digests under the tee-offer domain and opens
/// its exact evidence; an order binds those digests, and its S1 is published by its digest.
#[test]
fn x6_a_protected_offer_binds_its_digests_into_the_order_and_s1() {
    let evidence = b"offer evidence".to_vec();
    let protected = tee_market_api::Protected {
        tee_profile_sha256: [0xA1; 32],
        offer_evidence_sha256: sha256(&evidence),
    };
    let protected_sell = |evidence: &[u8], sign_as_ordinary: bool| {
        let mut args = sell_args(SELLER, NOW.into());
        args.add_slots = 2;
        args.protected = Some(tee_market_api::ProtectedSell {
            protected,
            evidence: evidence.to_vec(),
        });
        if sign_as_ordinary {
            sign_sell_args(&mut args, &miner(SELLER));
        } else {
            let preimage = tee_market_api::protected_offer_preimage(&args, &me()).unwrap();
            args.offer_sig = miner(SELLER).sign(&sha256(&preimage)).to_bytes();
        }
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            2 * OFFER_DEAL_FEE,
            NOW,
        )
    };
    assert_eq!(
        refused(&ready(), protected_sell(b"other evidence", false)),
        status::BAD_OFFER
    );
    assert_eq!(
        refused(&ready(), protected_sell(&evidence, true)),
        status::BAD_OFFER
    );
    let (state, out) = ok(&ready(), protected_sell(&evidence, false));
    assert_eq!(book(&state).offers[0].protected, Some(protected));
    let names: Vec<_> = out
        .event_intents
        .iter()
        .map(|e| e.event_name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            event::OFFER_STORED,
            "tee.offer.endpoint",
            "tee.offer.list",
            event::OFFER_PROTECTED,
            "tee.offer.evidence"
        ]
    );

    let order = |protected| {
        let mut args = OrderArgs::from_body(&order_body(PRICES, CTX)).unwrap();
        args.protected = protected;
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            args.to_body(),
            money(),
            NOW + 1,
        )
    };
    assert_eq!(refused(&state, order(None)), status::TERMS_CHANGED);
    let other = tee_market_api::Protected {
        tee_profile_sha256: [0xA3; 32],
        ..protected
    };
    assert_eq!(refused(&state, order(Some(other))), status::TERMS_CHANGED);
    let (_, out) = ok(&state, order(Some(protected)));
    let deal = dealt(&out);
    assert_eq!(deal.terms.protected, Some(protected));
    let names: Vec<_> = out
        .event_intents
        .iter()
        .map(|e| e.event_name.as_str())
        .collect();
    assert!(names.contains(&event::STREAM_EXTENDED), "{names:?}");
    assert!(!names.contains(&event::STREAM_DEPLOYED), "{names:?}");
}

/// G8: the order minimum covers the fixed 4,800-second reserve once.
#[test]
fn g8_order_has_no_additional_active_rent_interval() {
    let (s, _) = ok(
        &ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell(SELLER, NOW.into()),
            OFFER_DEAL_FEE,
            NOW,
        ),
    );
    let market = values();
    let worst = single_rates(PRICES, CTX).reserve(None).unwrap();
    let deal = tee_market_api::INIT_FEE
        + CALLBACK_FEE
        + tee_market_api::STREAM_DEPLOY_ROUTE
        + tee_market_api::STREAM_OPENING_ROUTES
        + economics::stream_rent_bytes(&single_rates(PRICES, CTX))
            * u128::from(tee_market_api::STREAM_RENT_RESERVE_S)
        + tee_market_api::PAYOUT_FEE
        + tee_market_api::STREAM_TERMINAL_ROUTES;
    let minimum = worst
        + economics::commission_for(worst, market.commission_bp)
        + economics::request_network_fee()
        + economics::first_book_report_funding(&single_rates(PRICES, CTX))
        + deal;
    let order = |money| {
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money,
            NOW + 1,
        )
    };
    assert_eq!(refused(&s, order(minimum - 1)), status::NOT_COVERED);
    assert_eq!(book(&ok(&s, order(minimum)).0).order_counter, 1);
}

#[test]
fn g8_free_order_covers_native_funding_without_a_request_payout() {
    let prices = Prices {
        input: 0,
        cached: 0,
        write_short: 0,
        write_long: 0,
        output: 0,
    };
    let mut args = sell_args(SELLER, NOW.into());
    args.offer.rates = single_rates(prices, CTX);
    sign_sell_args(&mut args, &miner(SELLER));
    let (state, _) = ok(
        &ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            OFFER_DEAL_FEE,
            NOW,
        ),
    );
    let only_deal_funding = economics::deal_network_fee_for_rates(&args.offer.rates)
        + economics::first_book_report_funding(&args.offer.rates);
    let order = |money| {
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(prices, CTX),
            money,
            NOW + 1,
        )
    };
    assert_eq!(
        refused(&state, order(only_deal_funding - 1)),
        status::NOT_COVERED
    );
    assert_eq!(
        book(&ok(&state, order(only_deal_funding)).0).order_counter,
        1
    );
}

/// Sandbox X7.1: a `market.sandbox_referral` of the Order opened by
/// `owner`, `nonce` and `init_hash`, with this book's market context.
fn referral(owner: u8, id: u8, purchase: u8, ends_at: u64) -> SandboxReferral {
    let s = shared();
    let context = [&s.gosh[..], &k1::ids_bytes(&s.ids)].concat();
    SandboxReferral {
        lease_owner: [owner; 32],
        lease_nonce: [owner ^ 0x55; 32],
        lease_init_hash: [owner ^ 0xaa; 32],
        market_context_sha256: sha256(&context),
        buyer_wallet: wallet(41).0,
        authorization_id: [id; 32],
        purchase_sha256: [purchase; 32],
        beneficiary: wallet(42).0,
        ends_at,
    }
}

fn lease_of(r: &SandboxReferral) -> Address {
    let package = k1::child_code(&ORDER_WASM_HASH, &ORDER_DESCRIPTOR_HASH).package_id;
    Address(sbc3::order_address(
        &package,
        &r.lease_owner,
        &r.lease_nonce,
        &r.lease_init_hash,
    ))
}

fn referral_call(from: Address, r: &SandboxReferral, time: u32) -> Call {
    let body = common::abi_bytes(&r.to_canonical());
    to(from, method::MARKET_SANDBOX_REFERRAL, body, 0, time)
}

#[test]
fn x7_1_the_exact_order_installs_one_one_use_referral_authorization() {
    let ends = u64::from(NOW) + 600;
    let r = referral(3, 1, 9, ends);
    let lease = lease_of(&r);
    let (s, out) = ok(&ready(), referral_call(lease, &r, NOW));
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
    let key = sha256(&[&r.buyer_wallet[..], &r.authorization_id].concat());
    assert_eq!(
        retained_of(&book(&s)),
        vec![
            RetainedBookRecord::ReferralPurchase {
                binding: sha256(&[&key[..], &[9; 32]].concat()),
                lease: lease.0[..32].try_into().unwrap(),
                ends_at: ends,
                consumed: false,
            },
            RetainedBookRecord::ReferralAuthorization {
                key,
                beneficiary: r.beneficiary[..32].try_into().unwrap(),
                ends_at: ends,
            },
        ]
    );
    // One use per (buyer_wallet, authorization_id), also with another purchase.
    let again = referral(3, 1, 10, ends);
    assert_eq!(
        refused(&s, referral_call(lease, &again, NOW + 1)),
        status::CLOSED
    );
    // Another id of the same Order is another authorization.
    let other = referral(3, 2, 10, ends);
    let (two, _) = ok(&s, referral_call(lease, &other, NOW + 1));
    assert_eq!(retained_of(&book(&two)).len(), 4);
}

#[test]
fn x7_1_a_referral_comes_only_from_the_opened_order_of_this_market() {
    let r = referral(3, 1, 9, u64::from(NOW) + 600);
    let lease = lease_of(&r);
    let s = ready();
    // Any other sender, including another Order or the buyer, is refused.
    for from in [wallet(41), lease_of(&referral(4, 1, 9, 0)), me()] {
        assert_eq!(
            refused(&s, referral_call(from, &r, NOW)),
            status::UNAUTHORIZED
        );
    }
    let mut foreign = r;
    foreign.market_context_sha256[0] ^= 1;
    assert_eq!(
        refused(&s, referral_call(lease, &foreign, NOW)),
        status::MALFORMED
    );
    for field in [0, 1] {
        let mut split = r;
        if field == 0 {
            split.buyer_wallet[63] ^= 1;
        } else {
            split.beneficiary[63] ^= 1;
        }
        assert_eq!(
            refused(&s, referral_call(lease, &split, NOW)),
            status::MALFORMED
        );
    }
    let mut body = common::abi_bytes(&r.to_canonical());
    body.push(b' ');
    assert_eq!(
        refused(&s, to(lease, method::MARKET_SANDBOX_REFERRAL, body, 0, NOW)),
        status::MALFORMED
    );
}

#[test]
fn x7_1_replay_protection_lasts_until_the_original_paid_end() {
    let ends = u64::from(NOW) + 600;
    let r = referral(3, 1, 9, ends);
    let lease = lease_of(&r);
    let (s, _) = ok(&ready(), referral_call(lease, &r, NOW));
    let late = (ends - 1) as u32;
    assert_eq!(refused(&s, referral_call(lease, &r, late)), status::CLOSED);
    // At the end the next notification removes the expired records first.
    let next = referral(3, 2, 10, ends + 600);
    let (after, _) = ok(&s, referral_call(lease, &next, ends as u32));
    let retained = retained_of(&book(&after));
    assert_eq!(retained.len(), 2);
    assert!(retained.iter().all(|record| match record {
        RetainedBookRecord::ReferralPurchase { ends_at, .. }
        | RetainedBookRecord::ReferralAuthorization { ends_at, .. } => *ends_at == ends + 600,
        _ => false,
    }));
}

/// Sandbox X7.1: a covered B4 of `wallet(BUYER)` with authorization `id`,
/// its attached money and native reserve, and the referral of
/// beneficiary `beneficiary` that commits exactly to it.
fn covered_order(id: u8, money: u128, fuel: u128, beneficiary: Address) -> (Call, SandboxReferral) {
    let body = OrderArgs {
        seller_wallet: wallet(SELLER),
        provider: sha256(ENDPOINT).to_vec(),
        buyer_pubkey: [0xb0; 32],
        buyer_box_pubkey: [0xbc; 32],
        rates: single_rates(PRICES, CTX),
        covered: Some(tee_market_api::CoveredOrder {
            authorization_id: [id; 32],
            expected_w1_nonce: 7,
        }),
        protected: None,
    }
    .to_body();
    let mut value = Vec::new();
    // The purchase commits to the order's whole value, the Book's fee too.
    vec![tee_market_api::Amount {
        currency_id: SHELL_CURRENCY_ID,
        amount: money + tee_market_api::book_call_funding(method::MARKET_ORDER),
    }]
    .encode(&mut value);
    let purchase = Purchase {
        buyer_wallet: wallet(BUYER).0,
        nonce: 7,
        book: me().0,
        method: method::MARKET_ORDER,
        value,
        fuel_fee_shells: fuel,
        body_sha256: sha256(&body),
        authorization_id: [id; 32],
    };
    let mut r = referral(3, id, 0, u64::from(NOW) + 2);
    r.buyer_wallet = wallet(BUYER).0;
    r.purchase_sha256 = purchase.sha256();
    r.beneficiary = beneficiary.0;
    let mut c = to(wallet(BUYER), method::MARKET_ORDER, body, money, NOW + 1);
    c.fuel = fuel;
    (c, r)
}

fn with_referral(r: &SandboxReferral) -> Vec<u8> {
    ok(&listed(), referral_call(lease_of(r), r, NOW)).0
}

#[test]
fn g8_a_covered_order_uses_the_same_rent_for_money_and_backing() {
    let minimum = covered_money();
    assert!(
        minimum > money(),
        "covered benchmark route is separately funded"
    );
    let (short, referral) = covered_order(1, minimum - 1, 5, wallet(42));
    assert_eq!(
        refused(&with_referral(&referral), short),
        status::NOT_COVERED
    );

    let (funded, referral) = covered_order(1, minimum, 5, wallet(42));
    // A covered order must use the same fixed per-slot backing as a plain order.
    let mut current = book(&listed());
    let fee = economics::deal_network_fee_for_rates(&single_rates(PRICES, CTX));
    current.offers[0].slot_backing = fee - 1;
    current.offers[0].funds = u128::from(current.offers[0].remaining_slots) * (fee - 1);
    let (state, _) = ok(
        &encode(&current).0,
        referral_call(lease_of(&referral), &referral, NOW),
    );
    assert_eq!(refused(&state, funded.clone()), status::NOT_COVERED);

    let (_, out) = ok(&with_referral(&referral), funded);
    let deal = dealt(&out);
    assert_eq!(deal.terms.handover_backing, OFFER_DEAL_FEE);
    assert_eq!(deal.terms.deal_money, minimum);
}

#[test]
fn x7_1_a_covered_order_consumes_its_exact_authorization_once() {
    let (b4, r) = covered_order(1, covered_money(), 5, wallet(42));
    let s = with_referral(&r);
    let (after, out) = ok(&s, b4.clone());
    let deal = dealt(&out);
    let lease = lease_of(&r);
    assert_eq!(
        deal.terms.covered,
        Some(tee_market_api::CoveredTerms {
            lease,
            beneficiary: wallet(42),
            authorization_id: [1; 32],
            referral_bp: values().referral_bp,
            lease_ends_at: r.ends_at,
        })
    );
    assert!(book(&after)
        .retained
        .contains(&RetainedBookRecord::ReferralPurchase {
            binding: sha256(
                &[
                    &sha256(&[&r.buyer_wallet[..], &r.authorization_id].concat())[..],
                    &r.purchase_sha256,
                ]
                .concat()
            ),
            lease: lease.0[..32].try_into().unwrap(),
            ends_at: r.ends_at,
            consumed: true,
        }));
    // One use: the same signed B4 again is refused.
    assert_eq!(refused(&after, b4), status::CLOSED);
}

#[test]
fn x7_1_a_covered_order_refuses_any_difference_from_the_commitment() {
    let (b4, r) = covered_order(1, covered_money(), 5, wallet(42));
    let s = with_referral(&r);
    // Another reserve, value, sender or id than the signed purchase.
    let mut fuel = b4.clone();
    fuel.fuel = 6;
    let (more, _) = covered_order(1, covered_money() + 1, 5, wallet(42));
    let mut sender = b4.clone();
    sender.from = Caller::Internal(avm(wallet(BUYER + 10)));
    let (other_id, _) = covered_order(2, covered_money(), 5, wallet(42));
    for c in [fuel, more, sender, other_id] {
        assert_eq!(refused(&s, c), status::UNAUTHORIZED);
    }
    // No authorization at all.
    assert_eq!(refused(&listed(), b4.clone()), status::UNAUTHORIZED);
    // Not before the original paid end.
    let mut late = b4.clone();
    late.time = r.ends_at as u32;
    assert_eq!(refused(&s, late), status::CLOSED);
    // The beneficiary must differ from the inference seller and the buyer.
    for beneficiary in [wallet(SELLER), wallet(BUYER)] {
        let (b4, r) = covered_order(1, covered_money(), 5, beneficiary);
        assert_eq!(refused(&with_referral(&r), b4), status::UNAUTHORIZED);
    }
}

#[test]
fn x7_2_b5_records_the_covered_stream_attribution_until_a_failed_deploy() {
    let (b4, r) = covered_order(1, covered_money(), 5, wallet(42));
    let (s, out) = ok(&with_referral(&r), b4);
    let stream = dealt(&out).stream;
    let attribution = RetainedBookRecord::CoveredStream {
        account: stream.account_id(),
        beneficiary: wallet(42).account_id(),
        referral_bp: values().referral_bp,
    };
    assert!(book(&s).retained.contains(&attribution));
    assert!(out
        .event_intents
        .iter()
        .any(|e| e.event_name == "tee.stream.extended"));
    let deployed = |code: u32| {
        let mut c = to(stream, method::MARKET_DEPLOYED, Vec::new(), 40, NOW + 1);
        c.callback = Some(CallbackHeader {
            status_code: code,
            cause_address: avm(me()),
            cause_msg_hash: [1; 32],
        });
        c.mode = StateOutputMode::FullReplace;
        testing::state(&call(&s, c))
    };
    // A deployed covered Stream keeps it; a failed deploy has nothing to attribute.
    let success = deployed(0);
    let failure = deployed(63);
    assert!(book(&success).retained.contains(&attribution));
    assert!(!book(&failure).retained.contains(&attribution));
    // Fresh index has no second body or ordinary copy after successful
    // deployment, yet the same frozen beneficiary is discoverable.
    assert_eq!(&success[1..5], &tee_market_api::book::INDEXED_MAGIC);
    let indexed = State::open_callback(&success).unwrap();
    assert_eq!(
        indexed.group_coverage(stream.account_id()).unwrap(),
        Some(attribution)
    );
    assert!(indexed.group(stream.account_id()).unwrap().is_none());
    assert!(indexed
        .find_covered_retained(stream.account_id())
        .unwrap()
        .is_none());
    assert!(State::open_callback(&failure)
        .unwrap()
        .group_coverage(stream.account_id())
        .unwrap()
        .is_none());
}

#[test]
fn x7_2_seller_class_is_the_union_of_distinct_wallets() {
    let (one, two) = (SellerClass::Sole(wallet(1)), SellerClass::Sole(wallet(2)));
    assert_eq!(SellerClass::Empty.union(one), one);
    assert_eq!(one.union(SellerClass::Empty), one);
    assert_eq!(one.union(one), one);
    assert_eq!(one.union(two), SellerClass::Multiple);
    assert_eq!(SellerClass::Multiple.union(one), SellerClass::Multiple);
    assert!(!SellerClass::Empty.has_other_than(&wallet(1)));
    assert!(!one.has_other_than(&wallet(1)));
    assert!(one.has_other_than(&wallet(2)));
    assert!(SellerClass::Multiple.has_other_than(&wallet(1)));
    // Each hour keeps the class of its own entries; the snapshot is their
    // union over the preceding closed hours.
    let paid = ClosedEntry {
        status: 1,
        code: 200,
        input: 1,
        cached: 0,
        output: 1,
        write_short: 0,
        write_long: 0,
        first_token_ms: 0,
        generation_ms: 0,
        amount: 1,
    };
    let mut s = BookBoosts::default();
    test_paid_request(&mut s, &paid, wallet(1), true).unwrap();
    test_paid_request(&mut s, &paid, wallet(1), true).unwrap();
    assert_eq!(s.current.class, one);
    close_hours(&mut s, 1).unwrap();
    assert_eq!(s.buckets[0].totals.class, one);
    assert_eq!(s.snapshot.class, one);
    // A refused or zero entry is not a benchmark entry.
    let mut refused_entry = paid;
    refused_entry.status = 3;
    test_paid_request(&mut s, &refused_entry, wallet(2), true).unwrap();
    refused_entry.status = 1;
    refused_entry.amount = 0;
    test_paid_request(&mut s, &refused_entry, wallet(2), true).unwrap();
    assert_eq!(s.current.class, SellerClass::Empty);
    test_paid_request(&mut s, &paid, wallet(2), true).unwrap();
    close_hours(&mut s, 2).unwrap();
    assert_eq!(s.snapshot.class, SellerClass::Multiple);
    close_hours(&mut s, 25).unwrap();
    assert_eq!(s.snapshot.class, two, "hour 0 left the preceding 24");
}

/// B6 time: hour 3, after the paid hours 1 and 2.
const X7_AT: u32 = 3 * 3_600 + 1;
const X7_BP: u32 = 2_500;

/// The state with an eligible snapshot of `class` and, for a covered stream,
/// its frozen referral rate set to `X7_BP`.
fn x7_snapshot(s: &[u8], class: SellerClass) -> Vec<u8> {
    let mut b = book(s);
    b.boosts = BookBoosts {
        first_paid: Some(1),
        hour: 3,
        snapshot: hour_totals(1, 0, 0, 0, 0, 1, u128::MAX / 4, class),
        ..BookBoosts::default()
    };
    for r in &mut b.retained {
        if let RetainedBookRecord::CoveredStream { referral_bp, .. } = r {
            *referral_bp = X7_BP;
        }
    }
    let mut raw = vec![ROLE_BOOK];
    b.encode(&mut raw);
    raw
}

fn covered_deal() -> (Vec<u8>, Deal) {
    let (b4, r) = covered_order(1, covered_money(), 5, wallet(42));
    let (s, out) = ok(&with_referral(&r), b4);
    (s, dealt(&out))
}

fn full_closed(d: &Deal, n: u64, commission: u128) -> Call {
    let mut args = ClosedArgs::from_body(&closed_body(d, n, 0)).unwrap();
    args.list.rows[0].status = 1;
    set_chat_row(&mut args.list.rows[0], &args.rates, 20, 4, 3, 0, 0);
    args.amount = args.list.rows[0].due(&args.rates).unwrap();
    to(
        d.stream,
        method::MARKET_CLOSED,
        args.to_body(),
        commission,
        X7_AT,
    )
}

/// Synthetic accounting fixture for tests of the Book's native surplus,
/// without tying the amount to the micro-price example deal. The preceding
/// snapshot prices stay unchanged; the paid row uses a higher second tier.
/// Every report still obeys G3 and the per-row commission ceiling.
fn funded_closed(d: &Deal, n: u64, commission: u128) -> Call {
    let mut c = full_closed(d, n, 0);
    let mut args = ClosedArgs::from_body(&c.body).unwrap();
    // Synthetic commission percentage for accounting-only fixtures.
    args.commission_bp = 10_000;
    if commission > args.amount {
        let mut prices = chat_prices(&args.rates, 0);
        // At mean input 1 the old price tier still determines eligibility.
        let original = tee_market_api::RateRow { up_to: 1, prices };
        prices.input = 0;
        prices.cached = 0;
        prices.write_short = 0;
        prices.write_long = 0;
        prices.output = u64::try_from(commission * 1000).unwrap();
        args.rates = Rates::from_chat(vec![
            original,
            tee_market_api::RateRow { up_to: CTX, prices },
        ]);
        set_chat_row(&mut args.list.rows[0], &args.rates, 2, 1000, 0, 0, 0);
        args.amount = commission;
        assert_eq!(args.list.rows[0].due(&args.rates), Some(commission));
    }
    c.body = args.to_body();
    c.value = vec![(2, commission)];
    c.balance = vec![(2, commission)];
    c
}

fn referral_amount(out: &MessageOutput) -> Vec<u128> {
    sent_to(out, wallet(42))
}

#[test]
fn x7_2_only_a_covered_authenticated_stream_pays_a_referral() {
    let (ordinary, d) = with_deal();
    let (_, out) = ok(
        &x7_snapshot(&ordinary, SellerClass::Multiple),
        funded_closed(&d, 17, 1_000_000_000_000),
    );
    assert!(referral_amount(&out).is_empty());
    let (covered, d) = covered_deal();
    let mut forged = funded_closed(&d, 17, 1_000_000_000_000);
    forged.from = Caller::Internal(avm(wallet(77)));
    assert_eq!(refused(&covered, forged), status::UNAUTHORIZED);
}

#[test]
fn x7_2_b6_pays_the_actual_full_payment_referral_without_receipts() {
    let (s, d) = covered_deal();
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let s = x7_snapshot(&s, SellerClass::Multiple);
        let commission = 1_000_000_000_000;
        let mut c = funded_closed(&d, 17, commission);
        c.mode = mode;
        let out = call(&s, c);
        assert_eq!(out.status_code, 0);
        let after = testing::applied(&s, &out);
        assert_eq!(referral_amount(&out), [commission / 4]);
        assert!(out.callback_intents.is_empty());
        let b = book(&after);
        let original: u128 = b.offers.iter().map(|o| o.funds).sum::<u128>()
            + b.failed.0.iter().map(|f| f.amount).sum::<u128>();
        assert_eq!(State::open(&after).unwrap().liabilities, original);
        assert!(
            attributed(&after, &d),
            "the immutable beneficiary remains until normal end"
        );
    }
}

#[test]
fn b6_commits_the_request_when_the_market_snapshot_is_absent() {
    let (state, deal) = covered_deal();
    let state = x7_snapshot(&state, SellerClass::Multiple);
    let (state, _) = ok(&state, receive(0, X7_AT));
    let closing = funded_closed(&deal, 17, 1_000_000_000_000);
    let out = testing::call::<Book>(&state, closing);
    assert_eq!(out.status_code, 0);
    assert_eq!(out.event_intents.len(), 2);
    assert_eq!(out.event_intents[0].event_name, event::REQUEST_CLOSED);
    assert_eq!(out.event_intents[1].event_name, "tee.request.rows");
    assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
    let after = testing::applied(&state, &out);
    assert!(attributed(&after, &deal));
    assert_eq!(book(&after).fund_next, book(&state).fund_next);
}

#[test]
fn x7_2_b6_uses_the_preceding_snapshot_and_only_full_positive_native_work() {
    let (s, d) = covered_deal();
    for class in [SellerClass::Empty, SellerClass::Sole(d.terms.seller.wallet)] {
        let (_, out) = ok(
            &x7_snapshot(&s, class),
            funded_closed(&d, 17, 1_000_000_000_000),
        );
        assert!(referral_amount(&out).is_empty());
    }
    let mut args = ClosedArgs::from_body(&full_closed(&d, 17, 0).body).unwrap();
    for (amount, status, commission) in [(args.amount - 1, 1, 1), (0, 1, 0), (0, 3, 0)] {
        args.amount = amount;
        args.list.rows[0].status = status;
        if status == 3 {
            args.list.rows[0].usage.clear();
        }
        let c = to(
            d.stream,
            method::MARKET_CLOSED,
            args.to_body(),
            commission,
            X7_AT,
        );
        let (_, out) = ok(&x7_snapshot(&s, SellerClass::Multiple), c);
        assert!(referral_amount(&out).is_empty());
    }
    let mut b = book(&x7_snapshot(&s, SellerClass::Multiple));
    b.boosts.snapshot.k = 0;
    for key in &mut b.boosts.snapshot.keys {
        key.paid = 0;
    }
    let mut raw = vec![ROLE_BOOK];
    b.encode(&mut raw);
    let (_, out) = ok(&raw, funded_closed(&d, 17, 1_000_000_000_000));
    assert!(referral_amount(&out).is_empty());
}

#[test]
fn x7_2_b9_uses_only_free_surplus_after_b10_and_book_keep() {
    let (s, d) = covered_deal();
    let s = x7_snapshot(&s, SellerClass::Multiple);
    let (s, _) = ok(&s, receive(0, X7_AT));
    let (_, out) = ok(&s, funded_closed(&d, 17, 1_003));
    assert!(referral_amount(&out).is_empty());
    let route = FUEL + common::DELIVERY_FEE;
    let commission = State::open(&s).unwrap().liabilities
        + u128::from(values().book_keep)
        + u128::from(values().top_up)
        + 2 * route
        + 7;
    let (_, out) = ok(&s, funded_closed(&d, 18, commission));
    assert_eq!(referral_amount(&out), [7]);
    assert!(7 < commission / 4);
    assert!(out.callback_intents.is_empty());
}

fn ended(d: &Deal) -> Call {
    let body = EndedArgs {
        handover: true,
        seller_wallet: d.terms.seller.wallet,
    }
    .to_body();
    to(d.stream, method::MARKET_ENDED, body, 0, X7_AT)
}

fn attributed(s: &[u8], d: &Deal) -> bool {
    book(s).retained.iter().any(|r| {
        matches!(r, RetainedBookRecord::CoveredStream { account, .. }
        if *account == d.stream.account_id())
    })
}

#[test]
fn x7_2_normal_end_discards_only_its_immutable_attribution() {
    let (s, d) = covered_deal();
    let (ordinary, od) = with_deal();
    let mut old = ended(&od);
    let bytes = [&old.body[4..], &[1, 2], &0u64.to_le_bytes()].concat();
    old.body = common::abi_bytes(&bytes);
    assert_eq!(refused(&ordinary, old), status::MALFORMED);
    let s = x7_snapshot(&s, SellerClass::Multiple);
    let (s, out) = ok(&s, funded_closed(&d, 1, 1_000_000_000_000));
    assert_eq!(referral_amount(&out), [250_000_000_000]);
    let (after, out) = ok(&s, ended(&d));
    assert!(!attributed(&after, &d));
    assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
    assert!(out
        .event_intents
        .iter()
        .any(|e| e.event_name == event::STREAM_ENDED));
}

/// Sandbox X7.1: the purchase commitment and the one-use authorization of
/// one notification are one authorization: a B4 whose Purchase was opened
/// by one Order's notification never joins another notification's lease,
/// end and beneficiary, and a consumed or expired one never revives.
#[test]
fn x7_1_two_notifications_never_cross_join() {
    let (b4, r) = covered_order(2, covered_money(), 5, wallet(42));
    // One Order commits to the B4 of id 2 under its own id 1.
    let mut first = r;
    first.authorization_id = [1; 32];
    // Another Order installs id 2 with another commitment, end and beneficiary.
    let mut second = referral(3, 2, 9, r.ends_at + 1);
    second.lease_nonce = [0x77; 32];
    second.buyer_wallet = r.buyer_wallet;
    second.beneficiary = wallet(43).0;
    let s = with_referral(&first);
    let (s, _) = ok(&s, referral_call(lease_of(&second), &second, NOW));
    assert_eq!(refused(&s, b4.clone()), status::UNAUTHORIZED);
    // The exact notification still authorizes it once.
    let s = with_referral(&r);
    let (after, _) = ok(&s, b4.clone());
    assert_eq!(refused(&after, b4.clone()), status::CLOSED);
    // An expired notification installs nothing.
    let mut other = r;
    other.authorization_id = [5; 32];
    let late = r.ends_at as u32;
    assert_eq!(
        refused(&ready(), referral_call(lease_of(&other), &other, late)),
        status::CLOSED
    );
    // A consumed authorization is not installed again before its end.
    assert_eq!(
        refused(&after, referral_call(lease_of(&r), &r, NOW + 1)),
        status::CLOSED
    );
}

#[test]
fn x7_2_retired_payment_selectors_cannot_start_a_referral_retry() {
    let (s, deal) = covered_deal();
    let settled = sandbox_records::ReferralSettled {
        request: 17,
        received: true,
    };
    assert_eq!(
        refused(
            &s,
            to(
                deal.stream,
                0x304ce9a0f6a21a90, // Former market.referral_settled.
                common::abi_bytes(&settled.to_canonical()),
                0,
                NOW
            )
        ),
        status::MALFORMED
    );
    let claim = sandbox_records::ReferralClaim {
        request: 17,
        stream: deal.stream.0,
    };
    assert_eq!(
        refused(
            &s,
            to(
                wallet(42),
                0xa0db5bf959dc8fb0, // Former market.referral_claim.
                common::abi_bytes(&claim.to_canonical()),
                PAYOUT_FEE,
                NOW
            )
        ),
        status::MALFORMED
    );
}

/// Sandbox X7.1: expired referral records leave in one pass, both records of
/// each notification together.
#[test]
fn x7_1_expired_referral_pairs_leave_together() {
    let ends = u64::from(NOW) + 600;
    let one = referral(3, 1, 9, ends);
    let two = referral(3, 2, 10, ends);
    let lease = lease_of(&one);
    let (s, _) = ok(&ready(), referral_call(lease, &one, NOW));
    let (s, _) = ok(&s, referral_call(lease, &two, NOW));
    let next = referral(3, 3, 11, ends + 600);
    let (after, _) = ok(&s, referral_call(lease, &next, ends as u32));
    let key = |r: &SandboxReferral| sha256(&[&r.buyer_wallet[..], &r.authorization_id].concat());
    let index = State::open_callback(&after).unwrap();
    // Exactly one expired pair, tied deterministically by key, is removed.
    let (first, second) = if key(&one) < key(&two) {
        (&one, &two)
    } else {
        (&two, &one)
    };
    assert!(index.referral_pair(&key(first)).unwrap().is_none());
    assert_eq!(
        index
            .referral_pair(&key(second))
            .unwrap()
            .unwrap()
            .1
            .ends_at,
        ends
    );
    assert_eq!(
        index.referral_pair(&key(&next)).unwrap().unwrap().1.ends_at,
        ends + 600
    );
    assert_eq!(retained_of(&book(&after)).len(), 4);
    // Expired pair cannot be used; the next ordinary notification removes
    // it together, not a half, while preserving the previous live pair.
    let final_ref = referral(3, 4, 12, ends + 600);
    let (after, _) = ok(&after, referral_call(lease, &final_ref, ends as u32 + 1));
    let index = State::open_callback(&after).unwrap();
    assert!(index.referral_pair(&key(second)).unwrap().is_none());
    assert!(index.referral_pair(&key(&next)).unwrap().is_some());
    assert!(index.referral_pair(&key(&final_ref)).unwrap().is_some());
    assert_eq!(retained_of(&book(&after)).len(), 4);
}

#[test]
fn indexed_referral_native_vectors() {
    use std::io::Write;
    use tee_market_api::book::{ReferralPair, REFERRAL_ITEM_LEN};
    use tee_market_api::{LineCount, RateLine};
    let mut vectors = std::env::var_os("MARKET_BOOK_REFERRAL_INDEX_VECTORS")
        .map(|p| std::fs::File::create(p).unwrap());
    let now = 25 * 3600;
    let make = |n: u64, end: u64| {
        let mut r = referral(3, 1, 9, end);
        r.authorization_id[..8].copy_from_slice(&n.to_le_bytes());
        r.purchase_sha256[..8].copy_from_slice(&n.to_be_bytes());
        r.lease_nonce[..8].copy_from_slice(&n.to_le_bytes());
        r
    };
    let pair = |r: &SandboxReferral| {
        let key = sha256(&[&r.buyer_wallet[..], &r.authorization_id].concat());
        ReferralPair {
            key,
            binding: sha256(&[&key[..], &r.purchase_sha256].concat()),
            lease: lease_of(r).account_id(),
            beneficiary: r.beneficiary[..32].try_into().unwrap(),
            ends_at: r.ends_at,
            consumed: false,
        }
    };
    let snapshot = |b: &BookState| {
        let mut s = vec![ROLE_BOOK];
        tee_market_api::book::encode_snapshot_indexed(b, &mut s);
        s
    };
    for (name, large, offers, replace_same) in [
        ("representative", false, false, false),
        ("max-live-with-room", true, false, false),
        ("max-expiry-existing-offers", true, true, false),
        ("max-same-key-reuse", true, false, true),
    ] {
        if large && vectors.is_none() {
            continue;
        }
        let mut b = if offers {
            book(&full_book(NOW))
        } else {
            book(&ready())
        };
        if large {
            let rates = Rates {
                text_sha256: sha256(&[]),
                lines: (0..=25)
                    .flat_map(|kind| {
                        (0..=8).flat_map(move |size| {
                            (0..=10).map(move |variant| RateKey {
                                kind,
                                size,
                                variant,
                            })
                        })
                    })
                    .filter(|k| k.valid())
                    .map(|k| RateLine {
                        kind: k.kind,
                        size: k.size,
                        variant: k.variant,
                        up_to: u32::MAX,
                        price: if k.is_result() && k.unit() != 0 {
                            0
                        } else {
                            2_000_000
                        },
                    })
                    .collect(),
            };
            let all = InvoiceRow {
                n: 1,
                first_token_ms: 0,
                generation_ms: 1,
                status: 1,
                code: 0,
                usage: (0..441).map(|line| LineCount { line, count: 1 }).collect(),
            };
            b.boosts = BookBoosts::default();
            for h in 0..=24 {
                close_hours(&mut b.boosts, h).unwrap();
                paid_request(
                    &mut b.boosts,
                    &all,
                    &rates,
                    all.due(&rates).unwrap(),
                    wallet(STRANGER),
                    true,
                )
                .unwrap();
            }
        }
        // One normal earliest expired offer and replay tombstone, plus
        // lawful near-capacity referral occupancy.
        if offers {
            for (i, o) in b.offers.iter_mut().enumerate() {
                o.expires_at = u64::from(now) - 300 + ((i * 397) % 300) as u64;
                o.replay_horizon = u64::from(now) + 600;
            }
        }
        let base = snapshot(&b);
        let room =
            (MAX_STATE - State::open(&base).unwrap().reserved_len().unwrap()) / REFERRAL_ITEM_LEN;
        let expired = offers || replace_same;
        let count = if large {
            room - usize::from(!expired)
        } else {
            3
        };
        let first = make(
            1,
            if expired {
                u64::from(now)
            } else {
                u64::from(now) + 600
            },
        );
        for n in 1..=count {
            let r = if n == 1 {
                first
            } else {
                make(n as u64, u64::from(now) + 600)
            };
            b.retained.extend(pair(&r).records());
        }
        let state = snapshot(&b);
        if large {
            assert!(state.len() > MAX_STATE - 20_000);
            assert!(State::open(&state).unwrap().reserved_len().unwrap() <= MAX_STATE);
        }
        let mut next = if replace_same {
            first
        } else {
            make(count as u64 + 1, u64::from(now) + 900)
        };
        if replace_same {
            next.ends_at = u64::from(now) + 900;
            next.purchase_sha256[31] ^= 1;
        }
        let mut c = referral_call(lease_of(&next), &next, now);
        c.value = Vec::new();
        c.balance = vec![(
            SHELL_CURRENCY_ID,
            State::open(&state).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT,
        )];
        c.mode = if state.len() + 128 <= 65536 {
            StateOutputMode::FullReplace
        } else {
            StateOutputMode::DataPatchList
        };
        c.fuel = tee_market_api::SANDBOX_REFERRAL_FUEL;
        let raw = market_input(&state, &c);
        let out = Book::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0, "{name}");
        let after = testing::applied(&state, &out);
        let index = State::open_callback(&after).unwrap();
        assert_eq!(
            index.referral_pair(&pair(&next).key).unwrap().unwrap().1,
            pair(&next)
        );
        if expired && !replace_same {
            assert!(index.referral_pair(&pair(&first).key).unwrap().is_none());
        }
        assert_eq!(
            book(&after)
                .retained
                .iter()
                .filter(|r| matches!(r, RetainedBookRecord::ReferralAuthorization { .. }))
                .count(),
            count + usize::from(!expired)
        );
        if offers {
            assert_eq!(book(&after).offers.len(), 1999);
        }
        if let Some(f) = &mut vectors {
            writeln!(f,r#"{{"name":"referral-{name}-pairs{count}-physical{}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":3000000,"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"3","route":"paid","remainder":"burn"}}}}"#,state.len(),lazy_vector_hex(&raw),lazy_vector_hex(&encode_message_output(&out).unwrap())).unwrap();
        }
    }
}

/// Extensions B5, X11.1: before the deploy intent of an extended S1 the Book
/// retains its exact bytes and counter, whose BLAKE3 is the published
/// `init_data_hash`; a successful deploy callback releases them.
#[test]
fn x11_1_the_book_retains_the_exact_extended_s1() {
    let (b4, r) = covered_order(1, covered_money(), 5, wallet(42));
    let s = with_referral(&r);
    let (after, out) = ok(&s, b4);
    let deal = dealt(&out);
    let init = k1::stream_init(&deal.terms);
    let retained = retained_of(&book(&after));
    assert_eq!(
        tee_market_api::book::stream_init(&retained, deal.counter),
        Some((deal.stream.account_id(), init.clone()))
    );
    assert_eq!(
        tee_market_api::blake3::hash(
            &tee_market_api::book::stream_init(&retained, deal.counter)
                .unwrap()
                .1
        ),
        tee_market_api::blake3::hash(&init)
    );
    let mut c = to(
        deal.stream,
        method::MARKET_DEPLOYED,
        Vec::new(),
        40,
        NOW + 3,
    );
    c.callback = Some(CallbackHeader {
        status_code: 0,
        cause_address: avm(me()),
        cause_msg_hash: [1; 32],
    });
    let deployed = testing::state(&call(&after, c));
    assert_eq!(
        tee_market_api::book::stream_init(&retained_of(&book(&deployed)), deal.counter),
        None
    );
}

/// A failed native deploy retains only the actual returned aggregate and original backing.
fn failed_deal() -> (Vec<u8>, Deal) {
    let (s, deal) = with_deal();
    let amount = deal.terms.handover_backing + deal.terms.deal_money
        - CALLBACK_FEE
        - tee_market_api::STREAM_DEPLOY_ROUTE;
    let failed = testing::state(&call(
        &s,
        capacity_callback(deal.stream, 63, amount, StateOutputMode::FullReplace),
    ));
    (failed, deal)
}

fn reclaim_by(deal: &Deal, value: u128) -> Call {
    to(
        wallet(STRANGER),
        method::MARKET_RECLAIM,
        reclaim_body(deal),
        value,
        NOW + 4,
    )
}

fn reclaimed(out: &MessageOutput) -> bool {
    out.event_intents
        .iter()
        .any(|e| e.event_name == event::STREAM_RECLAIMED)
}

fn reclaim_settled(
    state: Vec<u8>,
    deal: &Deal,
    mode: StateOutputMode,
) -> (Vec<u8>, Vec<(Address, u128)>) {
    let mut c = reclaim_by(deal, 0);
    c.mode = mode;
    let out = call(&state, c);
    assert_eq!(out.status_code, 0);
    assert!(reclaimed(&out) && out.callback_intents.is_empty());
    let paid = out
        .outbound_intents
        .iter()
        .map(|o| (addr(o.destination), o.extra[0].amount))
        .collect();
    (testing::applied(&state, &out), paid)
}

#[test]
fn b14_one_funded_reclaim_atomically_pays_the_original_seller_then_buyer() {
    let (failed, deal) = failed_deal();
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let (done, paid) = reclaim_settled(failed.clone(), &deal, mode);
        assert_eq!(
            paid,
            [
                (deal.terms.seller.wallet, deal.terms.handover_backing),
                (
                    deal.terms.buyer_wallet,
                    deal.terms.deal_money - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE
                ),
            ]
        );
        assert!(book(&done).failed.0.is_empty());
        assert!(retained_of(&book(&done)).is_empty());
        assert_eq!(refused(&done, reclaim_by(&deal, 0)), status::CLOSED);
    }
}

#[test]
fn b14_a_reclaim_uses_only_the_actual_return_not_the_callers_funding() {
    for returned in [0, OFFER_DEAL_FEE / 2, OFFER_DEAL_FEE + 123_456] {
        let (state, deal) = with_deal();
        let failed = testing::state(&call(
            &state,
            capacity_callback(deal.stream, 63, returned, StateOutputMode::FullReplace),
        ));
        let (done, plain) = reclaim_settled(failed.clone(), &deal, StateOutputMode::FullReplace);
        let (_, funded) = ok(
            &failed,
            reclaim_by(&deal, deal.terms.handover_backing + deal.terms.deal_money),
        );
        let payments: Vec<_> = funded
            .outbound_intents
            .iter()
            .map(|o| (addr(o.destination), o.extra[0].amount))
            .collect();
        assert_eq!(
            payments, plain,
            "caller funding cannot fabricate returned principal"
        );
        let gross_seller = returned.min(deal.terms.handover_backing);
        let gross_buyer = returned - gross_seller;
        let expected: Vec<_> = [
            (deal.terms.seller.wallet, gross_seller),
            (deal.terms.buyer_wallet, gross_buyer),
        ]
        .into_iter()
        .filter(|(_, gross)| *gross > 0)
        .collect();
        assert_eq!(plain, expected);
        assert!(
            book(&done).failed.0.is_empty(),
            "no phantom entitlement remains after allocating the actual return"
        );
        assert_eq!(refused(&done, reclaim_by(&deal, 0)), status::CLOSED);
    }
}

#[test]
fn b14_sub_route_return_uses_separately_funded_native_payout() {
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let (state, deal) = with_deal();
        let returned = PAYOUT_FEE - 1;
        let failed = testing::applied(
            &state,
            &call(&state, capacity_callback(deal.stream, 63, returned, mode)),
        );
        let mut reclaim = reclaim_by(&deal, 0);
        reclaim.mode = mode;
        let out = call(&failed, reclaim.clone());
        assert_eq!(out.status_code, 0);
        assert!(reclaimed(&out));
        assert_eq!(sent_to(&out, deal.terms.seller.wallet), [returned]);
        assert!(out.callback_intents.is_empty());
        let done = testing::applied(&failed, &out);
        assert!(book(&done).failed.0.is_empty());
        assert_eq!(refused(&done, reclaim), status::CLOSED);
    }
}

#[test]
fn b7_deleted_offer_backing_returns_without_a_receipt_gate_on_a_new_signed_sell() {
    let funds = 2 * OFFER_DEAL_FEE;
    let (deleted, out) = ok(
        &listed(),
        to(
            wallet(SELLER),
            method::MARKET_WITHDRAW,
            Vec::new(),
            0,
            NOW + 2,
        ),
    );
    assert_eq!(sent_to(&out, wallet(SELLER)), [funds]);
    assert!(out.callback_intents.is_empty());
    assert!(retained_of(&book(&deleted))
        .iter()
        .all(|r| matches!(r, RetainedBookRecord::OfferReplay { .. })));
    let c = to(
        wallet(SELLER),
        method::MARKET_SELL,
        sell_with_slots(SELLER, u64::from(NOW + 3), 2),
        funds,
        NOW + 3,
    );
    let (again, _) = ok(&deleted, c);
    assert_eq!(book(&again).offers[0].funds, funds);
    let replay = to(
        wallet(SELLER),
        method::MARKET_SELL,
        sell_with_slots(SELLER, u64::from(NOW + 3), 2),
        funds,
        NOW + 3,
    );
    assert_eq!(refused(&again, replay), status::BAD_OFFER);
}

/// The SHELL that `out` sends to `to`, one entry per message.
fn sent_to(out: &MessageOutput, to: Address) -> Vec<u128> {
    out.outbound_intents
        .iter()
        .filter(|o| o.destination == avm(to))
        .map(|o| o.extra.iter().map(|v| v.amount).sum())
        .collect()
}

#[test]
fn b1_a_sell_surplus_returns_net_of_the_cost_of_that_return() {
    // M B1, B3, G6: the surplus is not capacity; the Book returns it net of
    // the actual native route of that return, never from its own balance.
    let sale = |surplus: u128| {
        let mut c = to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell(SELLER, NOW.into()),
            OFFER_DEAL_FEE + surplus,
            NOW,
        );
        c.balance = c.value.clone();
        call(&ready(), c)
    };
    let out = sale(PAYOUT_FEE + 7);
    assert_eq!(out.status_code, 0);
    assert_eq!(sent_to(&out, wallet(SELLER)), [7]);
    assert_eq!(book(&testing::state(&out)).offers[0].funds, OFFER_DEAL_FEE);
    for surplus in [0, 1, PAYOUT_FEE] {
        let out = sale(surplus);
        assert_eq!(out.status_code, 0);
        assert!(sent_to(&out, wallet(SELLER)).is_empty(), "{surplus}");
    }
}

#[test]
fn g11_a_refused_sell_order_or_next_keeps_nothing_of_its_money() {
    // M B1, B4, B11, G6, G11: a refused call commits no effect, so its whole
    // value returns natively with the sender's callback.
    let s = listed();
    let sale = |from: Address, value: u128| {
        to(
            from,
            method::MARKET_SELL,
            sell(SELLER, (NOW + 1).into()),
            value,
            NOW + 1,
        )
    };
    assert_eq!(
        refused(&s, sale(wallet(STRANGER), OFFER_DEAL_FEE)),
        status::UNAUTHORIZED
    );
    assert_eq!(
        refused(&ready(), sale(wallet(SELLER), 0)),
        status::NOT_COVERED
    );
    let order =
        |body: Vec<u8>, value: u128| to(wallet(BUYER), method::MARKET_ORDER, body, value, NOW + 1);
    let mut other = PRICES;
    other.input += 1;
    for (state, c, code) in [
        (
            ready(),
            order(order_body(PRICES, CTX), money()),
            status::NO_OFFER,
        ),
        (
            s.clone(),
            order(order_body(other, CTX), money()),
            status::TERMS_CHANGED,
        ),
        (
            s.clone(),
            order(order_body(PRICES, CTX), money() - 1),
            status::NOT_COVERED,
        ),
    ] {
        assert_eq!(refused(&state, c), code);
    }
    for stream in [me(), Address::new([88; 32], [77; 32])] {
        assert_eq!(
            refused(
                &s,
                to(
                    wallet(BUYER),
                    method::MARKET_NEXT,
                    stream.to_body(),
                    7_000,
                    NOW + 1
                )
            ),
            status::UNAUTHORIZED
        );
    }
}

#[test]
fn g11_unknown_and_refused_callbacks_keep_the_book_unchanged() {
    // G11: a callback that matches no original effect of this Book, in every
    // handler domain, success or refusal, changes nothing and sends nothing.
    let (s, deal) = with_deal();
    for domain in 0..8u64 {
        for code in [0, status::UNAUTHORIZED, 56] {
            for from in [deal.stream, wallet(SELLER), wallet(STRANGER)] {
                let handler = domain << 61 | 0x0123_4567_89ab;
                let mut c = to(from, handler, Vec::new(), 9_000, NOW + 3);
                c.body.clear();
                c.callback = Some(CallbackHeader {
                    status_code: code,
                    cause_address: avm(me()),
                    cause_msg_hash: [3; 32],
                });
                let out = call(&s, c);
                assert_eq!(out.status_code, 0, "{domain} {code}");
                assert_eq!(testing::applied(&s, &out), s, "{domain} {code}");
                assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
                assert!(out.callback_intents.is_empty());
            }
        }
    }
}

/// B §5: the root refuses a list request that does not pay every page and the AVM returns its SHELL to the
/// Book: it stays there. The Book sends it neither to the payer nor on, and the next request
/// forwards only what came with it.
#[cfg(not(feature = "provider-eligibility-prototype"))]
#[test]
fn b5_the_returned_shell_of_a_refused_list_request_stays_in_the_book() {
    let (s, _) = with_deal();
    let root = k1::mining_root(&shared());
    let request = |raw: &[u8], paid| {
        let sync = method::BOOK_ELIGIBILITY_SYNC;
        let (state, out) = ok(raw, to(wallet(STRANGER), sync, Vec::new(), paid, NOW));
        assert_eq!(out.outbound_intents.len(), 1);
        assert_eq!(out.outbound_intents[0].destination, avm(root));
        (state, out.outbound_intents[0].extra.clone())
    };
    let reply = tee_market_api::BOOK_ELIGIBILITY_PAGE_FUNDING;
    let (mut raw, sent) = request(&s, 3 * reply);
    assert_eq!(sent, shell(3 * reply));
    for code in [status::NOT_COVERED, status::UNAUTHORIZED] {
        let list = method::ROOT_ELIGIBILITY_LIST;
        let mut returned = to(root, list, Vec::new(), 3 * reply, NOW + 1);
        returned.callback = Some(CallbackHeader {
            status_code: code,
            cause_address: avm(me()),
            cause_msg_hash: [3; 32],
        });
        let out = call(&raw, returned);
        assert_eq!(out.status_code, 0);
        assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
        assert_eq!(testing::applied(&raw, &out), raw);
        raw = testing::applied(&raw, &out);
    }
    assert_eq!(request(&raw, reply).1, shell(reply));
}

#[cfg(not(feature = "provider-eligibility-prototype"))]
#[test]
fn only_a_mining_eligible_endpoint_enters_the_benchmark() {
    use tee_market_api::{EligibilityList, EligibilityPage, EligibilityWindow};
    let (s, d) = with_deal();
    let mut args = ClosedArgs::from_body(&closed_body(&d, 17, 9)).unwrap();
    args.list.rows[0].status = 1;
    set_chat_row(&mut args.list.rows[0], &args.rates, 20, 4, 3, 0, 0);
    args.amount = args.rates.amount(20, 3, 0, 0, 4).unwrap();
    let endpoint = common::crypto::sha256(ENDPOINT);
    let root = k1::mining_root(&shared());
    let window = |endpoint, removed_epoch| EligibilityWindow {
        endpoint,
        admitted_epoch: 0,
        removed_epoch,
    };
    let close = |raw: &[u8], ring: Vec<(u64, EligibilityWindow)>| {
        RING.with(|r| *r.borrow_mut() = ring);
        let out = ok(
            raw,
            to(d.stream, method::MARKET_CLOSED, args.to_body(), 0, NOW + 1),
        );
        RING.with(|r| r.borrow_mut().clear());
        assert!(out
            .1
            .outbound_intents
            .iter()
            .all(|m| m.method_id != method::ROOT_ELIGIBILITY_LIST));
        out.0
    };
    let counts = |raw: &[u8]| book(raw).boosts.current != HourTotals::default();
    let sync = |raw: &[u8]| {
        book(raw).retained.into_iter().find_map(|r| match r {
            RetainedBookRecord::EligibilitySync {
                seq,
                stale,
                reading,
                next,
            } => Some((seq, stale, reading, next)),
            _ => None,
        })
    };
    let records = |raw: &[u8]| {
        book(raw)
            .retained
            .into_iter()
            .filter(|r| matches!(r, RetainedBookRecord::MiningEligibility { .. }))
            .count()
    };
    let page = |raw: &[u8], p: &EligibilityPage| {
        ok(
            raw,
            to(root, method::BOOK_ELIGIBILITY_PAGE, p.to_body(), 0, NOW + 2),
        )
        .0
    };

    // A Book with current records applies the next change.
    let admitted = close(&s, vec![(1, window(endpoint, u64::MAX))]);
    assert!(counts(&admitted));
    assert_eq!(sync(&admitted), Some((1, false, None, 0)));

    // A missed change: the records are stale and no deal counts for mining,
    // but the Book still trades (owner 2026-12-09) and asks nobody.
    let stale = close(&s, vec![(2, window(endpoint, u64::MAX))]);
    assert!(!counts(&stale));
    assert_eq!(sync(&stale), Some((0, true, None, 0)));
    assert!(!counts(&close(
        &stale,
        vec![(1, window(endpoint, u64::MAX))]
    )));
    for c in [
        to(
            wallet(STRANGER),
            method::MARKET_SELL,
            sell(STRANGER, NOW.into()),
            3 * OFFER_DEAL_FEE,
            NOW,
        ),
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW,
        ),
    ] {
        // Trading runs on a stale Book and leaves its sync record as it was.
        let out = call(&stale, c);
        assert_eq!(out.status_code, 0);
        assert_eq!(
            sync(&testing::applied(&stale, &out)),
            Some((0, true, None, 0))
        );
    }
    // A Book that never read the list counts no mining either.
    let mut never = book(&s);
    never
        .retained
        .retain(|r| !matches!(r, RetainedBookRecord::EligibilitySync { .. }));
    let never = {
        let mut out = vec![ROLE_BOOK];
        never.encode(&mut out);
        out
    };
    assert!(!counts(&close(
        &never,
        vec![(1, window(endpoint, u64::MAX))]
    )));
    for c in [
        to(
            wallet(STRANGER),
            method::MARKET_SELL,
            sell(STRANGER, NOW.into()),
            3 * OFFER_DEAL_FEE,
            NOW,
        ),
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW,
        ),
    ] {
        let out = call(&never, c);
        assert_eq!(out.status_code, 0);
        assert_eq!(sync(&testing::applied(&never, &out)), None);
    }

    // Anyone pays for the list; the Book keeps its fee, which pays its
    // route, and forwards the rest; it spends nothing of its own.
    assert_eq!(
        refused(
            &s,
            to(
                wallet(STRANGER),
                method::BOOK_ELIGIBILITY_SYNC,
                Vec::new(),
                tee_market_api::ROOT_REPLY - 1,
                NOW
            )
        ),
        status::NOT_COVERED
    );
    let paid = 3 * tee_market_api::BOOK_ELIGIBILITY_PAGE_FUNDING;
    let (_, out) = ok(
        &s,
        to(
            wallet(STRANGER),
            method::BOOK_ELIGIBILITY_SYNC,
            Vec::new(),
            paid,
            NOW,
        ),
    );
    let [m] = out.outbound_intents.as_slice() else {
        panic!("one request")
    };
    assert_eq!(
        (m.destination, m.method_id),
        (avm(root), method::ROOT_ELIGIBILITY_LIST)
    );
    assert_eq!(m.fuel_fee_shells, tee_market_api::ROOT_ELIGIBILITY_FUEL);
    assert_eq!(
        m.extra,
        shell(3 * tee_market_api::BOOK_ELIGIBILITY_PAGE_FUNDING)
    );
    let x = EligibilityList::from_body(&m.body).unwrap();
    assert_eq!((x.model_hash, x.flags), (MODEL, 0));

    let one = EligibilityPage {
        seq: 3,
        start: 0,
        more: false,
        windows: vec![window([9; 32], 0), window(endpoint, u64::MAX)],
    };
    assert_eq!(
        refused(
            &s,
            to(
                wallet(STRANGER),
                method::BOOK_ELIGIBILITY_PAGE,
                one.to_body(),
                0,
                NOW
            )
        ),
        status::UNAUTHORIZED
    );
    let listed = page(&stale, &one);
    // A window closed by the current epoch leaves no record.
    assert_eq!(records(&listed), 1);
    assert_eq!(sync(&listed), Some((3, false, None, 0)));
    let counted = close(
        &listed,
        vec![(2, window(endpoint, 0)), (3, window(endpoint, u64::MAX))],
    );
    assert!(counts(&counted));

    // The next change in the ring applies: the removal ends the record.
    let removed = close(
        &listed,
        vec![(3, window(endpoint, u64::MAX)), (4, window(endpoint, 0))],
    );
    assert!(!counts(&removed));
    assert_eq!(records(&removed), 0);
    assert_eq!(sync(&removed), Some((4, false, None, 0)));

    // A missed change makes the records stale until the list is read again.
    let gap = close(&listed, vec![(6, window(endpoint, u64::MAX))]);
    assert!(!counts(&gap));
    assert_eq!(sync(&gap), Some((3, true, None, 0)));
    assert!(!counts(&close(&gap, vec![(4, window(endpoint, u64::MAX))])));

    // The list in pages; a page out of order changes nothing.
    let first = EligibilityPage {
        seq: 7,
        start: 0,
        more: true,
        windows: vec![window(endpoint, u64::MAX)],
    };
    let half = page(&gap, &first);
    assert_eq!(sync(&half), Some((0, false, Some(7), 1)));
    assert!(!counts(&close(&half, Vec::new())));
    for wrong in [
        EligibilityPage {
            seq: 8,
            start: 1,
            more: false,
            windows: Vec::new(),
        },
        EligibilityPage {
            seq: 7,
            start: 2,
            more: false,
            windows: Vec::new(),
        },
    ] {
        assert_eq!(page(&half, &wrong), half);
    }
    let end = EligibilityPage {
        seq: 7,
        start: 1,
        more: false,
        windows: Vec::new(),
    };
    let done = page(&half, &end);
    assert_eq!(sync(&done), Some((7, false, None, 0)));
    assert!(counts(&close(&done, vec![(7, window(endpoint, u64::MAX))])));
}

#[cfg(not(feature = "provider-eligibility-prototype"))]
#[test]
fn touching_mining_windows_count_through_the_next_removal_on_ring_and_pages() {
    use tee_market_api::{EligibilityPage, EligibilityWindow};

    let (state, deal) = with_deal();
    let mut args = ClosedArgs::from_body(&closed_body(&deal, 17, 9)).unwrap();
    args.list.rows[0].status = 1;
    set_chat_row(&mut args.list.rows[0], &args.rates, 20, 4, 3, 0, 0);
    args.amount = args.rates.amount(20, 3, 0, 0, 4).unwrap();
    let root = k1::mining_root(&shared());
    let window = |admitted_epoch, removed_epoch| EligibilityWindow {
        endpoint: common::crypto::sha256(ENDPOINT),
        admitted_epoch,
        removed_epoch,
    };
    let changes = [
        (1, window(6000, u64::MAX)),
        (2, window(6000, 10000)),
        (3, window(10000, u64::MAX)),
        (4, window(10000, 11000)),
        (5, window(12000, u64::MAX)),
    ];
    let close = |raw: &[u8], block, ring: Vec<_>| {
        let mut call = to(
            deal.stream,
            method::MARKET_CLOSED,
            args.to_body(),
            0,
            NOW + 1,
        );
        call.seq_no = block;
        RING.with(|r| *r.borrow_mut() = ring);
        let (after, _) = ok(raw, call);
        RING.with(|r| r.borrow_mut().clear());
        count_of(&book(&after).boosts.current, 0)
    };
    for (block, seq, expected) in [(9300, 3, 17), (10000, 4, 17), (11000, 5, 0), (12000, 5, 17)] {
        assert_eq!(
            close(&state, block, changes[..seq].to_vec()),
            expected,
            "ring at block {block}"
        );
    }

    for (block, seq, expected) in [(9300, 3, 17), (10000, 4, 17), (11000, 5, 0), (12000, 5, 17)] {
        let page = |raw: &[u8], start, more, windows| {
            let p = EligibilityPage {
                seq,
                start,
                more,
                windows,
            };
            let mut call = to(root, method::BOOK_ELIGIBILITY_PAGE, p.to_body(), 0, NOW);
            call.seq_no = block;
            ok(raw, call).0
        };
        let mut later = vec![changes[if seq == 3 { 2 } else { 3 }].1];
        if seq == 5 {
            later.push(changes[4].1);
        }
        let first = page(&state, 0, true, vec![changes[1].1]);
        assert_eq!(close(&first, block, Vec::new()), 0, "unfinished list");
        let all = page(&first, 1, false, later);
        assert_eq!(
            close(&all, block, Vec::new()),
            expected,
            "pages at block {block}"
        );
    }

    // A close learned after the paged admission must retain the continuous start.
    let mut book = State::open(&state).unwrap();
    apply_window(&mut book, changes[1].1, 9000).unwrap();
    apply_window(&mut book, changes[2].1, 9000).unwrap();
    apply_window(&mut book, changes[3].1, 10000).unwrap();
    let (_, retained) = book
        .find_retained(|r| matches!(r, RetainedBookRecord::MiningEligibility { .. }))
        .unwrap()
        .unwrap();
    assert_eq!(
        retained,
        RetainedBookRecord::MiningEligibility {
            endpoint: changes[0].1.endpoint,
            admitted_epoch: 6000,
            removed_epoch: 11000,
        }
    );
}

#[test]
fn book_name_is_exact_and_maximum_event_fits_native_cap() {
    let shared = shared();
    let init = k1::shared_init(&shared);
    for raw in [b"Org/Model-v1.2".as_slice(), &[b'X'; 128]] {
        let model = tee_market_api::ModelName::new(raw).unwrap();
        let salt = k1::book_salt(&model, 0);
        let out = testing::init::<Book>(Call::new(
            avm(k1::book(&shared, &model, 0)),
            Caller::External([SELLER; 32]),
            0xd3,
            envelope(shared.ids.packages.book, shared.gosh, &salt, &init),
            NOW,
        ));
        assert_eq!(out.status_code, 0);
        let state = book(&testing::state(&out));
        assert_eq!(state.init.model_name.as_bytes(), raw);
        assert_eq!(state.init.model_hash, common::crypto::sha256(raw));
        let event = &out.event_intents[0];
        assert!(testing::event_size(event) <= 500);
        let fields = decode_event_fields(&event.fields_binary).unwrap();
        assert_eq!(
            fields
                .iter()
                .find(|f| f.name == "model_name")
                .unwrap()
                .value,
            EventValue::Data(raw.to_vec())
        );
    }
    for raw in [b"".as_slice(), b"has space", b"nul\0name", &[b'X'; 129]] {
        let salt = [b"market.book".as_slice(), raw, &[0; 8]].concat();
        let out = testing::init::<Book>(Call::new(
            avm(me()),
            Caller::External([SELLER; 32]),
            0xd3,
            envelope(shared.ids.packages.book, shared.gosh, &salt, &init),
            NOW,
        ));
        assert_eq!(out.status_code, status::MALFORMED);
        assert!(out.event_intents.is_empty());
    }
}

mod purchase_limits;

fn rates_v4(n: usize) -> Rates {
    Rates::from_chat(
        (0..n)
            .map(|i| tee_market_api::RateRow {
                up_to: CTX * (i as u32 + 1),
                prices: Prices {
                    input: PRICES.input * (i as u64 + 1),
                    cached: PRICES.cached,
                    write_short: PRICES.input * 2,
                    write_long: PRICES.input * 3,
                    output: PRICES.output,
                },
            })
            .collect(),
    )
}
fn v4_slot_fee() -> u128 {
    economics::deal_network_fee_for_rates(&rates_v4(3))
}
fn args_v4(n: usize) -> SellArgs {
    let s = sell_args(SELLER, NOW.into());
    let mut v = SellArgs {
        wallet_pubkey: s.wallet_pubkey,
        registration: s.registration,
        offer: tee_market_api::Offer {
            rates: rates_v4(n),
            provider: s.offer.provider,
            text: Vec::new(),
        },
        signed_at: s.signed_at,
        boost_previous_signed_at: 0,
        boost_through: 0,
        add_slots: 3,
        slot_backing: v4_slot_fee(),
        expires_at: s.expires_at,
        offer_sig: [0; 64],
        protected: None,
    };
    v.offer_sig = miner(SELLER)
        .sign(&sha256(&v.preimage(&me()).unwrap()))
        .to_bytes();
    v
}
fn listed_v4(n: usize) -> (Vec<u8>, MessageOutput) {
    ok(
        &ready(),
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            args_v4(n).to_body(),
            3 * v4_slot_fee(),
            NOW,
        ),
    )
}
fn order_v4(rates: Rates) -> OrderArgs {
    OrderArgs {
        seller_wallet: wallet(SELLER),
        provider: sha256(ENDPOINT).to_vec(),
        buyer_pubkey: [0xb0; 32],
        buyer_box_pubkey: [0xbc; 32],
        rates,
        protected: None,
        covered: None,
    }
}
fn deal_v4(out: &MessageOutput) -> (Address, u64, StreamTerms) {
    let o = out
        .outbound_intents
        .iter()
        .find(|o| o.method_id == stream_code().deploy_method)
        .unwrap();
    let e = &o.body;
    let h = k1::DEPLOY_HEADER_BYTES;
    assert_eq!(u16::from_le_bytes([e[266], e[267]]), 8);
    let counter = u64::from_le_bytes(e[h..h + 8].try_into().unwrap());
    let terms = StreamTerms::from_bytes(&e[h + 8..]).unwrap();
    (common::addr(o.destination), counter, terms)
}
#[test]
fn v4_signed_offer_preserves_all_rows_and_bounded_event() {
    for n in 1..=3 {
        let (s, out) = listed_v4(n);
        assert_eq!(out.status_code, 0);
        let state = State::open(&s).unwrap();
        let i = state
            .find(wallet(SELLER), &sha256(ENDPOINT))
            .unwrap()
            .unwrap();
        assert_eq!(state.offer(i).unwrap().rates_sha256, rates_v4(n).digest());
        let event = out
            .event_intents
            .iter()
            .find(|e| e.event_name == event::OFFER_STORED)
            .unwrap();
        assert_eq!(testing::event_size(event), 367);
        assert!(testing::event_size(event) <= 500);
        assert_eq!(
            testing::joined_numbered(&out.event_intents, "tee.offer.list", "data"),
            rates_v4(n).to_bytes()
        );
        let owned_names = names(event);
        let names: Vec<_> = owned_names.iter().map(String::as_str).collect();
        assert!(
            names.contains(&"rates_sha256")
                && !names.contains(&"prices")
                && !names.contains(&"offer_sig")
                && !names.contains(&"wallet_pubkey")
        );
    }
}
#[test]
fn v4_order_freezes_rates_and_selects_stream_package() {
    let (state, _) = listed_v4(3);
    let (state, out) = ok(
        &state,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_v4(rates_v4(3)).to_body(),
            money() * 10,
            NOW + 1,
        ),
    );
    let (stream, counter, terms) = deal_v4(&out);
    assert_eq!(terms.seller.rates, rates_v4(3));
    assert_eq!(
        stream,
        k1::stream(&me(), &stream_code().package_id, counter, &terms)
    );
    let events: Vec<_> = out
        .event_intents
        .iter()
        .map(|e| e.event_name.as_str())
        .collect();
    assert_eq!(events, [event::STREAM_DEPLOYED, event::STREAM_RATES]);
    assert_eq!(testing::event_size(&out.event_intents[0]), 441);
    assert_eq!(testing::event_size(&out.event_intents[1]), 439);
    assert_eq!(book(&state).offers[0].remaining_slots, 2);
    let mut wrong = order_v4(rates_v4(3));
    wrong.rates.text_sha256[0] ^= 1;
    assert_eq!(
        refused(
            &state,
            to(
                wallet(BUYER),
                method::MARKET_ORDER,
                wrong.to_body(),
                money() * 10,
                NOW + 2
            )
        ),
        status::TERMS_CHANGED
    );
    assert_ne!(
        call(
            &state,
            to(
                wallet(BUYER),
                method::MARKET_ORDER,
                order_body(PRICES, CTX),
                money() * 10,
                NOW + 2
            )
        )
        .status_code,
        0
    );
}
#[test]
fn one_and_two_row_offers_and_deals_keep_their_own_rates() {
    let (v4, _) = listed_v4(2);
    let (both, _) = ok(
        &v4,
        to(
            wallet(STRANGER),
            method::MARKET_SELL,
            sell_with_slots(STRANGER, NOW.into(), 2),
            2 * OFFER_DEAL_FEE,
            NOW,
        ),
    );
    let mut one_row: OrderArgs = OrderArgs::from_body(&order_body(PRICES, CTX)).unwrap();
    one_row.seller_wallet = wallet(STRANGER);
    let (both, out) = ok(
        &both,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            one_row.to_body(),
            money(),
            NOW + 1,
        ),
    );
    assert_eq!(out.status_code, 0);
    let deal = dealt(&out);
    assert_eq!(
        deal.stream,
        k1::stream(&me(), &stream_code().package_id, deal.counter, &deal.terms)
    );
    assert_compact_ordinary_deploy(&out, &deal);
    assert!(out
        .event_intents
        .iter()
        .any(|e| e.event_name == event::STREAM_RATES));
    let (_, modern) = ok(
        &both,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_v4(rates_v4(2)).to_body(),
            money() * 10,
            NOW + 1,
        ),
    );
    assert_eq!(deal_v4(&modern).2.seller.rates, rates_v4(2));
}
#[test]
fn v4_offer_signature_and_fourth_row_are_not_accepted() {
    let mut s = args_v4(3);
    chat_line(&mut s.offer.rates, 3, 0).price += 1;
    assert_eq!(
        refused(
            &ready(),
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                s.to_body(),
                3 * v4_slot_fee(),
                NOW
            )
        ),
        status::BAD_OFFER
    );
    let mut four = args_v4(3);
    four.offer
        .rates
        .lines
        .push(*four.offer.rates.lines.last().unwrap());
    assert_eq!(
        refused(
            &ready(),
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                four.to_body(),
                3 * v4_slot_fee(),
                NOW
            )
        ),
        status::MALFORMED
    );
}
#[test]
fn v4_closed_reports_five_buckets_and_rejects_malformed_usage() {
    let (s, _) = listed_v4(2);
    let (s, out) = ok(
        &s,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_v4(rates_v4(2)).to_body(),
            money() * 10,
            NOW + 1,
        ),
    );
    let (stream, _, terms) = deal_v4(&out);
    let entry = tee_market_api::ClosedEntry {
        status: 1,
        code: 0,
        input: 20,
        cached: 3,
        output: 4,
        write_short: 5,
        write_long: 7,
        first_token_ms: 10,
        generation_ms: 20,
        amount: terms.seller.rates.amount(20, 3, 5, 7, 4).unwrap(),
    };
    let c = closed_report(
        1,
        entry,
        terms.seller.wallet,
        terms.seller.rates,
        sha256(ENDPOINT),
    );
    let (_, out) = ok(
        &s,
        to(
            stream,
            method::MARKET_CLOSED,
            c.to_body(),
            economics::commission_for(c.amount, c.commission_bp),
            NOW + 2,
        ),
    );
    assert_eq!(out.status_code, 0);
    let e = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::REQUEST_CLOSED)
        .unwrap();
    assert_eq!(testing::event_size(e), 333);
    assert_eq!(testing::field(e, "count"), Some(1));
    let decoded = ClosedArgs::from_body(&c.to_body()).unwrap();
    assert_eq!(
        decoded.list.rows[0]
            .token_totals(&decoded.rates)
            .unwrap()
            .write_short,
        5
    );
    let mut bad = c;
    bad.list.rows[0].usage.push(tee_market_api::LineCount {
        line: u16::MAX,
        count: 100,
    });
    assert_eq!(
        refused(
            &s,
            to(stream, method::MARKET_CLOSED, bad.to_body(), 0, NOW + 2)
        ),
        status::MALFORMED
    );
}
#[test]
fn v4_failed_deploy_reclaims_only_exact_original_terms_once() {
    let (state, _) = listed_v4(3);
    let (state, out) = ok(
        &state,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_v4(rates_v4(3)).to_body(),
            money() * 10,
            NOW + 1,
        ),
    );
    let (stream, counter, terms) = deal_v4(&out);
    let gross = terms.deal_money - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE
        + terms.handover_backing;
    let callback = capacity_callback(stream, 63, gross, StateOutputMode::FullReplace);
    let (failed, result) = ok(&state, callback);
    assert_eq!(result.status_code, 0);
    let mut args = ReclaimArgs { counter, terms };
    chat_line(&mut args.terms.seller.rates, 2, 0).price += 1;
    assert_eq!(
        refused(
            &failed,
            to(a(7), method::MARKET_RECLAIM, args.to_body(), 0, NOW + 3)
        ),
        status::CLOSED
    );
    chat_line(&mut args.terms.seller.rates, 2, 0).price -= 1;
    let (reclaimed, out) = ok(
        &failed,
        to(a(7), method::MARKET_RECLAIM, args.to_body(), 0, NOW + 3),
    );
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents.len(), 2);
    assert_eq!(
        out.outbound_intents
            .iter()
            .map(|o| o.extra[0].amount)
            .sum::<u128>(),
        gross
    );
    assert_eq!(
        refused(
            &reclaimed,
            to(a(7), method::MARKET_RECLAIM, args.to_body(), 0, NOW + 4)
        ),
        status::CLOSED
    );
}

/// Canonical Book entrypoint vectors, measured by the SDK production WASM.
#[test]
fn v4_book_fuel_vectors() {
    use std::io::Write as _;
    let Some(path) = std::env::var_os("MARKET_BOOK_V4_VECTORS") else {
        return;
    };
    let mut file = std::fs::File::create(path).unwrap();
    let mut record = |name: &str, state: &[u8], mut c: Call| {
        c.mode = StateOutputMode::DataPatchList;
        c.balance = vec![(SHELL_CURRENCY_ID, 10_000_000_000_000)];
        if c.callback.is_some() {
            // Native failure callbacks carry no body, not an ABI-framed empty message.
            c.body.clear();
        }
        let mut raw = market_input(state, &c);
        if let Some(h) = c.callback {
            let length_at = 260 + 2 + 20 * c.balance.len() + 4 + state.len();
            let message_at = length_at + 4;
            raw[message_at + 1] = 1;
            let mut header = h.cause_msg_hash.to_vec();
            header.extend_from_slice(&h.cause_address.dapp_id);
            header.extend_from_slice(&h.cause_address.account_id);
            header.extend_from_slice(&h.status_code.to_le_bytes());
            let length = u32::from_le_bytes(raw[length_at..message_at].try_into().unwrap());
            raw[length_at..message_at]
                .copy_from_slice(&(length + header.len() as u32).to_le_bytes());
            raw.splice(message_at + 176..message_at + 176, header);
        }
        let output = Book::process_message(decode_message_input(&raw).unwrap());
        let expected = match name {
            "v4-sell-rent-one-below" | "v4-order-one-below" => status::NOT_COVERED,
            "v4-terms-changed" => status::TERMS_CHANGED,
            "v4-malformed-usage" => status::MALFORMED,
            _ => 0,
        };
        assert_eq!(output.status_code, expected, "{name}");
        if name == "v4-max-book-deploy-success" {
            assert!(output
                .outbound_intents
                .iter()
                .any(|o| o.extra.iter().any(|v| v.amount == 40)));
        }
        if name == "v4-max-book-deploy-failed" {
            assert!(output
                .event_intents
                .iter()
                .any(|e| e.event_name == event::STREAM_FAILED));
        }
        let output = encode_message_output(&output).unwrap();
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        writeln!(file, "{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":500000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"500\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}", hex(&raw), hex(&output)).unwrap();
    };
    let ready = ready();
    for n in 1..=3 {
        record(
            &format!("v4-sell-{n}"),
            &ready,
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                args_v4(n).to_body(),
                3 * v4_slot_fee(),
                NOW,
            ),
        );
    }
    record(
        "v4-sell-rent-one-below",
        &ready,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            args_v4(3).to_body(),
            3 * v4_slot_fee() - 1,
            NOW,
        ),
    );
    let (state, _) = listed_v4(3);
    record(
        "v4-order-3",
        &state,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_v4(rates_v4(3)).to_body(),
            money() * 10,
            NOW + 1,
        ),
    );
    let market = values();
    let worst = rates_v4(3).reserve(None).unwrap();
    let min = worst
        + economics::commission_for(worst, market.commission_bp)
        + economics::request_payout_funding(worst)
        + economics::deal_network_fee_for_rates(&rates_v4(3))
        + economics::first_book_report_funding(&rates_v4(3));
    for (name, value) in [
        ("v4-order-exact-minimum", min),
        ("v4-order-one-below", min - 1),
    ] {
        record(
            name,
            &state,
            to(
                wallet(BUYER),
                method::MARKET_ORDER,
                order_v4(rates_v4(3)).to_body(),
                value,
                NOW + 1,
            ),
        );
    }
    let mut wrong = order_v4(rates_v4(3));
    chat_line(&mut wrong.rates, 2, 0).price += 1;
    record(
        "v4-terms-changed",
        &state,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            wrong.to_body(),
            money() * 10,
            NOW + 1,
        ),
    );
    record(
        "v4-withdraw",
        &state,
        to(
            wallet(SELLER),
            method::MARKET_WITHDRAW,
            withdraw_body(ENDPOINT),
            0,
            NOW + 1,
        ),
    );
    let (state, out) = ok(
        &state,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_v4(rates_v4(3)).to_body(),
            money() * 10,
            NOW + 1,
        ),
    );
    let (stream, _, terms) = deal_v4(&out);
    let mut c = closed_report(
        1,
        tee_market_api::ClosedEntry {
            status: 1,
            code: 0,
            input: 20,
            cached: 3,
            output: 4,
            write_short: 5,
            write_long: 7,
            first_token_ms: 10,
            generation_ms: 20,
            amount: terms.seller.rates.amount(20, 3, 5, 7, 4).unwrap(),
        },
        terms.seller.wallet,
        terms.seller.rates,
        sha256(ENDPOINT),
    );
    let mine = mining(&state);
    let closed = to(
        stream,
        method::MARKET_CLOSED,
        c.to_body(),
        economics::commission_for(c.amount, c.commission_bp),
        NOW + 2,
    );
    record("v4-closed-paid-mining", &mine, closed.clone());
    let accumulated = ok(&mine, closed).0;
    assert_eq!(book(&accumulated).boosts.current.n, 1);
    let mut next = args_v4(3);
    next.signed_at = 3600;
    next.expires_at = 3900;
    sign_sell_args(&mut next, &miner(SELLER));
    record(
        "v4-close-hour-and-sell",
        &accumulated,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            next.to_body(),
            3 * v4_slot_fee(),
            3600,
        ),
    );
    c.list.rows[0].usage.push(tee_market_api::LineCount {
        line: u16::MAX,
        count: 100,
    });
    record(
        "v4-malformed-usage",
        &state,
        to(
            stream,
            method::MARKET_CLOSED,
            c.to_body(),
            economics::commission_for(c.amount, c.commission_bp),
            NOW + 2,
        ),
    );
    record(
        "single-row-sell",
        &ready,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell_with_slots(SELLER, NOW.into(), 2),
            2 * OFFER_DEAL_FEE,
            NOW,
        ),
    );
    record(
        "single-row-order",
        &listed(),
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 1,
        ),
    );
    let mut full = book(&state);
    let template = full.offers[0].clone();
    full.offers = (0..MAX_OFFERS)
        .map(|n| {
            let mut offer = template.clone();
            if n > 0 {
                let mut key = [0x91; 32];
                key[..4].copy_from_slice(&(n as u32).to_le_bytes());
                offer.seller_wallet = k1::wallet(&shared(), &key);
            }
            offer
        })
        .collect();
    full.offers
        .sort_unstable_by_key(|offer| offer.seller_wallet.0);
    let mut full_raw = vec![ROLE_BOOK];
    full.encode(&mut full_raw);
    assert!(full_raw.len() <= MAX_STATE);
    let mut renew = args_v4(3);
    renew.add_slots = 0;
    renew.signed_at += 1;
    sign_sell_args(&mut renew, &miner(SELLER));
    record(
        "v4-max-book-renewal",
        &full_raw,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            renew.to_body(),
            0,
            NOW + 2,
        ),
    );
    record(
        "v4-max-book-order",
        &full_raw,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_v4(rates_v4(3)).to_body(),
            money() * 10,
            NOW + 2,
        ),
    );
    record(
        "v4-max-book-withdraw",
        &full_raw,
        to(
            wallet(SELLER),
            method::MARKET_WITHDRAW,
            withdraw_body(ENDPOINT),
            0,
            NOW + 2,
        ),
    );
    for (name, code) in [
        ("v4-max-book-deploy-success", 0),
        ("v4-max-book-deploy-failed", 63),
    ] {
        record(
            name,
            &full_raw,
            capacity_callback(stream, code, 40, StateOutputMode::DataPatchList),
        );
    }
}
#[test]
fn v4_rent_and_stream_backing_exact_funding_and_renewal() {
    let market = values();
    assert_eq!(
        economics::stream_rent_bytes(&rates_v4(3)),
        1559 + tee_market_api::STREAM_EXTRA_RENT_BYTES
    );
    assert_eq!(tee_market_api::book::OFFER_LEN, 763);
    let offer_rent = tee_market_api::book::offer_rent(market.offer_lifetime_s);
    assert_eq!(
        offer_rent,
        tee_market_api::book::OFFER_LEN as u128 * u128::from(market.offer_lifetime_s) * 2
    );
    let mut args = args_v4(3);
    args.add_slots = 1;
    args.offer_sig = miner(SELLER)
        .sign(&sha256(&args.preimage(&me()).unwrap()))
        .to_bytes();
    let send = |a: &SellArgs, funded: u128, now| {
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            a.to_body(),
            funded,
            now,
        )
    };
    let state = ready();
    let c = send(&args, args.slot_backing, NOW);
    assert_eq!(
        c.value[0].1,
        args.slot_backing + offer_rent + tee_market_api::book_call_funding(method::MARKET_SELL)
    );
    let mut short = c.clone();
    short.value[0].1 -= 1;
    assert_eq!(refused(&state, short), status::NOT_COVERED);
    let (listed, _) = ok(&state, c);
    assert_eq!(book(&listed).offers[0].funds, args.slot_backing);
    let mut under = args.clone();
    under.slot_backing -= 1;
    under.offer_sig = miner(SELLER)
        .sign(&sha256(&under.preimage(&me()).unwrap()))
        .to_bytes();
    assert_eq!(
        refused(&state, send(&under, under.slot_backing, NOW)),
        status::NOT_COVERED
    );
    let mut renewal = args.clone();
    renewal.signed_at += 1;
    renewal.add_slots = 0;
    renewal.offer_sig = miner(SELLER)
        .sign(&sha256(&renewal.preimage(&me()).unwrap()))
        .to_bytes();
    let (renewed, _) = ok(&listed, send(&renewal, 0, NOW + 1));
    assert_eq!(book(&renewed).offers[0].funds, args.slot_backing);
    let mut changed = renewal.clone();
    changed.slot_backing += 1;
    changed.signed_at += 1;
    changed.offer_sig = miner(SELLER)
        .sign(&sha256(&changed.preimage(&me()).unwrap()))
        .to_bytes();
    assert_eq!(
        refused(&renewed, send(&changed, 0, NOW + 2)),
        status::BAD_OFFER
    );
    let r = renewal.offer.rates.clone();
    let worst = r.reserve(None).unwrap();
    let minimum = worst
        + economics::commission_for(worst, market.commission_bp)
        + economics::request_payout_funding(worst)
        + economics::deal_network_fee_for_rates(&r)
        + economics::first_book_report_funding(&r);
    let order = |m| {
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_v4(r.clone()).to_body(),
            m,
            NOW + 2,
        )
    };
    assert_eq!(refused(&renewed, order(minimum - 1)), status::NOT_COVERED);
    let (_, out) = ok(&renewed, order(minimum));
    assert_eq!(deal_v4(&out).2.handover_backing, args.slot_backing);
    assert_eq!(deal_v4(&out).2.deal_money, minimum);
}

#[test]
fn populated_hours_select_rate_at_mean_total_input_and_sum_all_five_buckets() {
    // At mean input 10 the first row is selected, at 11 the second.
    let mut rates = Rates::from_chat(vec![
        tee_market_api::RateRow {
            up_to: 10,
            prices: Prices {
                input: 2,
                cached: 1,
                write_short: 3,
                write_long: 4,
                output: 5,
            },
        },
        tee_market_api::RateRow {
            up_to: 20,
            prices: Prices {
                input: 5,
                cached: 5,
                write_short: 5,
                write_long: 5,
                output: 5,
            },
        },
    ]);
    let mut boosts = BookBoosts {
        first_paid: Some(1),
        hour: 2,
        snapshot: hour_totals(5, 4, 2, 6, 5, 2, 42, SellerClass::Multiple),
        ..BookBoosts::default()
    };
    // F=62, K=42, so 124<126. This uses all five categories.
    assert_eq!(
        price_numerator(&boosts.snapshot, &chat_prices(&rates, 0)),
        Some(62)
    );
    assert!(eligible(&boosts, &rates));
    boosts.snapshot.k = 41;
    assert!(!eligible(&boosts, &rates));
    boosts.snapshot.k = 42;
    set_count(&mut boosts.snapshot, 2, 8);
    assert!(!eligible(&boosts, &rates));
    for kind in 0..5 {
        let price = chat_line(&mut rates, kind, 0).price;
        chat_line(&mut rates, kind, 1).price = price;
    }
    boosts.snapshot.k = 46;
    assert!(eligible(&boosts, &rates));
    boosts.snapshot.n = 0;
    assert!(!eligible(&boosts, &rates));
}

#[test]
fn fresh_book_rejects_retired_three_price_listing_and_order_frames() {
    // Construct representative pre-v4 wire fixtures without introducing any
    // old decoder or compatibility path in production.
    let s = sell_args(SELLER, NOW.into());
    let mut stale_sell = Vec::new();
    s.wallet_pubkey.encode(&mut stale_sell);
    s.registration.encode(&mut stale_sell);
    PRICES.input.encode(&mut stale_sell);
    PRICES.cached.encode(&mut stale_sell);
    PRICES.output.encode(&mut stale_sell);
    s.offer.provider.encode(&mut stale_sell);
    CTX.encode(&mut stale_sell);
    s.add_slots.encode(&mut stale_sell);
    s.slot_backing.encode(&mut stale_sell);
    s.expires_at.encode(&mut stale_sell);
    s.boost_previous_signed_at.encode(&mut stale_sell);
    s.boost_through.encode(&mut stale_sell);
    s.signed_at.encode(&mut stale_sell);
    s.offer_sig.encode(&mut stale_sell);
    assert_eq!(
        refused(
            &ready(),
            to(
                wallet(SELLER),
                method::MARKET_SELL,
                common::abi_bytes(&stale_sell),
                OFFER_DEAL_FEE,
                NOW
            )
        ),
        status::MALFORMED
    );

    let mut stale_order = order_body(PRICES, CTX);
    let canonical_rates = single_rates(PRICES, CTX).to_bytes();
    let at = stale_order.len() - canonical_rates.len();
    let old_prices = [
        PRICES.input.to_le_bytes(),
        PRICES.cached.to_le_bytes(),
        PRICES.output.to_le_bytes(),
    ]
    .concat();
    let stale = [old_prices, CTX.to_le_bytes().to_vec()].concat();
    stale_order.splice(at.., stale);
    // Rewrite the ABI bytes length after replacing the rate tail.
    let len = (stale_order.len() - 4) as u32;
    stale_order[..4].copy_from_slice(&len.to_le_bytes());
    assert_eq!(
        refused(
            &listed(),
            to(
                wallet(BUYER),
                method::MARKET_ORDER,
                stale_order,
                money(),
                NOW + 1
            )
        ),
        status::MALFORMED
    );
}

/// The same offer identity has both a consumed history and a withdrawal history.
#[test]
fn old_signatures_stay_spent_through_the_last_live_second() {
    let offered = to(
        wallet(SELLER),
        method::MARKET_SELL,
        sell(SELLER, NOW.into()),
        OFFER_DEAL_FEE,
        NOW,
    );
    let (active, _) = ok(&ready(), offered.clone());
    let expiry = book(&active).offers[0].replay_horizon;
    let end = u32::try_from(expiry).unwrap();
    let withdraw = to(
        wallet(SELLER),
        method::MARKET_WITHDRAW,
        Vec::new(),
        0,
        NOW + 1,
    );
    let buy = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        order_body(PRICES, CTX),
        money(),
        NOW + 1,
    );
    for close in [buy, withdraw] {
        let (stopped, _) = ok(&active, close);
        assert!(book(&stopped).offers.is_empty());
        let (read, _) = ok(&stopped, receive(0, end - 1));
        assert!(book(&read).retained.iter().any(|entry| matches!(
            entry,
            RetainedBookRecord::OfferReplay { signed_at, expires_at, .. }
                if *signed_at == u64::from(NOW) && *expires_at == expiry
        )));
        let mut replay = offered.clone();
        replay.time = end - 1;
        let denied = call(&read, replay);
        assert_eq!(denied.status_code, status::BAD_OFFER);
        assert!(denied.state_update.is_none());
        assert!(denied.outbound_intents.is_empty());
        let (past, _) = ok(&read, receive(0, end));
        assert!(!book(&past)
            .retained
            .iter()
            .any(|r| matches!(r, RetainedBookRecord::OfferReplay { .. })));
        let next = to(
            wallet(SELLER),
            method::MARKET_SELL,
            sell(SELLER, u64::from(end)),
            OFFER_DEAL_FEE,
            end,
        );
        let (fresh, _) = ok(&past, next);
        assert_eq!(book(&fresh).offers[0].remaining_slots, 1);
    }
}

#[test]
fn two_underfunded_frozen_slots_cannot_be_combined_into_one_deal() {
    let fee = economics::deal_network_fee_for_rates(&single_rates(PRICES, CTX));
    let mut before = book(&listed_with_slots(2));
    // Even if the sum of two frozen backings would cover a deal, one slot must
    // cover the entire per-deal fee independently.
    before.offers[0].slot_backing = fee - 1;
    before.offers[0].funds = 2 * (fee - 1);
    let state = encode(&before).0;
    let refused = call(
        &state,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 2,
        ),
    );
    assert_eq!(refused.status_code, status::NOT_COVERED);
    assert!(refused.state_update.is_none());
    assert!(refused.outbound_intents.is_empty());
    assert!(refused.event_intents.is_empty());
    assert!(refused.callback_intents.is_empty());
}

#[test]
fn a_renewal_restores_no_spent_slot_and_the_last_order_erases_the_offer() {
    let initial = listed_with_slots(2);
    let buy = |now| {
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            now,
        )
    };
    let (used, _) = ok(&initial, buy(NOW + 1));
    let refresh = to(
        wallet(SELLER),
        method::MARKET_SELL,
        renewal_sell(SELLER, (NOW + 2).into()),
        0,
        NOW + 2,
    );
    let (extended, _) = ok(&used, refresh);
    assert_eq!(book(&extended).offers[0].remaining_slots, 1);
    assert_eq!(book(&extended).offers[0].funds, OFFER_DEAL_FEE);
    let (gone, output) = ok(&extended, buy(NOW + 3));
    assert!(!output.outbound_intents.is_empty());
    assert!(book(&gone).offers.is_empty());
    assert_eq!(refused(&gone, buy(NOW + 4)), status::NO_OFFER);
}

#[test]
fn a_short_order_after_a_purchase_cannot_change_the_remaining_slot() {
    let order = |amount, time| {
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            amount,
            time,
        )
    };
    let (history, _) = ok(&listed(), order(money(), NOW + 1));
    assert_eq!(book(&history).offers[0].remaining_slots, 1);
    let output = call(&history, order(money() - 1, NOW + 2));
    assert_eq!(output.status_code, status::NOT_COVERED);
    assert!(output.state_update.is_none());
    assert!(output.outbound_intents.is_empty());
    assert!(output.event_intents.is_empty());
    assert!(output.callback_intents.is_empty());
    let (spent, _) = ok(&history, order(money(), NOW + 3));
    assert!(book(&spent).offers.is_empty());
}

/// Exact native entrypoint vectors for the pinned SDK resource replay.
#[test]
fn b7_cleanup_resource_vectors() {
    use std::fmt::Write as _;
    use std::io::Write as _;
    let Some(path) = std::env::var_os("MARKET_BOOK_RENT_VECTORS") else {
        return;
    };
    let mut file = std::fs::File::create(path).unwrap();
    let hex = |bytes: &[u8]| {
        let mut s = String::new();
        for b in bytes {
            write!(&mut s, "{b:02x}").unwrap();
        }
        s
    };
    for count in [1, 8, 32, 64, 128, FULL_OFFERS] {
        for commission in [false, true] {
            let mut b = book(&full_book(NOW));
            b.offers.truncate(count);
            let state = encode(&b).0;
            let liability: u128 = b.offers.iter().map(|o| o.funds).sum();
            let mut c = to(wallet(STRANGER), method::RECEIVE, Vec::new(), 0, NOW + 301);
            c.mode = StateOutputMode::DataPatchList;
            c.balance = vec![(
                SHELL_CURRENCY_ID,
                liability + if commission { 10_000_000_000_000 } else { 0 },
            )];
            c.fuel = FUEL;
            let raw = market_input(&state, &c);
            let out = Book::process_message(decode_message_input(&raw).unwrap());
            within_runtime_caps(&out);
            let removed = count.min(1);
            assert_eq!(out.event_intents.len(), removed);
            assert_eq!(
                book(&testing::applied(&state, &out)).offers.len(),
                count - removed
            );
            assert_eq!(
                out.outbound_intents.len(),
                removed * if commission { 2 } else { 1 }
            );
            let refund: u128 = out
                .outbound_intents
                .iter()
                .filter(|m| m.method_id == method::RECEIVE)
                .flat_map(|m| m.extra.iter())
                .map(|v| v.amount)
                .sum();
            assert_eq!(refund, (b.offers[0].funds - PAYOUT_FEE) * removed as u128);
            let name = format!("cleanup-{count}-commission-{commission}");
            let output = encode_message_output(&out).unwrap();
            writeln!(file, "{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":500000000,\"output_cap\":1048576,\"direct\":true}}", hex(&raw), hex(&output)).unwrap();
        }
    }
}

#[test]
fn b7_one_cleanup_regardless_of_receiver_reserve() {
    use std::io::Write as _;
    let mut vectors = std::env::var_os("MARKET_BOOK_RENT_LOW_VECTORS")
        .map(|path| std::fs::File::create(path).unwrap());
    let start = full_book(NOW);
    let initial = book(&start);
    let liability: u128 = initial.offers.iter().map(|o| o.funds).sum();
    let each = initial.offers[0].funds;
    let mut baseline = None;
    for reserve in [
        0,
        2 * tee_market_api::FEE_UNIT,
        HIGH_BOOK_RESERVE - tee_market_api::FEE_UNIT,
        HIGH_BOOK_RESERVE,
    ] {
        let mut c = to(wallet(STRANGER), method::RECEIVE, Vec::new(), 0, NOW + 301);
        c.mode = StateOutputMode::DataPatchList;
        c.fuel = reserve;
        c.balance = vec![(SHELL_CURRENCY_ID, liability)];
        let raw = market_input(&start, &c);
        let out = Book::process_message(decode_message_input(&raw).unwrap());
        within_runtime_caps(&out);
        let removed = 1;
        let output = encode_message_output(&out).unwrap();
        if let Some(expected) = &baseline {
            assert_eq!(&output, expected, "extra FUEL cannot add cleanup");
        } else {
            baseline = Some(output);
        }
        assert_eq!(out.event_intents.len(), removed);
        assert_eq!(out.outbound_intents.len(), removed);
        assert_eq!(
            book(&testing::applied(&start, &out)).offers.len(),
            FULL_OFFERS - removed
        );
        let recipients: std::collections::BTreeSet<_> = out
            .outbound_intents
            .iter()
            .map(|m| addr(m.destination))
            .collect();
        assert_eq!(recipients.len(), removed);
        assert!(out
            .outbound_intents
            .iter()
            .all(|m| m.method_id == method::RECEIVE
                && m.extra[0].amount == each - PAYOUT_FEE
                && m.fuel_fee_shells == FUEL));
        assert!(!recipients.contains(&me()));
        if let Some(file) = &mut vectors {
            let hex =
                |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
            let budget = if reserve == 0 {
                1_031_871_955
            } else {
                reserve / tee_market_api::FEE_UNIT * 1_000_000
            };
            writeln!(file, "{{\"name\":\"cleanup-low-reserve-{reserve}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":{budget},\"output_cap\":1048576,\"direct\":true}}", hex(&raw), hex(&encode_message_output(&out).unwrap())).unwrap();
        }
    }
}

#[test]
fn b7_bounded_cleanup_keeps_patches_valid_across_expiry_orders() {
    let original = book(&full_book(NOW));
    for multiplier in [1, 17, 47, 127, 263, 397, 997, 1999] {
        let mut b = original.clone();
        for (i, offer) in b.offers.iter_mut().enumerate() {
            offer.expires_at = u64::from(NOW) + 1 + ((i * multiplier) % 300) as u64;
        }
        let state = encode(&b).0;
        let liability: u128 = b.offers.iter().map(|o| o.funds).sum();
        let mut c = to(wallet(STRANGER), method::RECEIVE, Vec::new(), 0, NOW + 301);
        c.mode = StateOutputMode::DataPatchList;
        c.fuel = HIGH_BOOK_RESERVE;
        c.balance = vec![(SHELL_CURRENCY_ID, liability)];
        let out = call(&state, c);
        within_runtime_caps(&out);
        let after = book(&testing::applied(&state, &out));
        assert_eq!(after.offers.len(), FULL_OFFERS - 1);
        assert_eq!(out.event_intents.len(), 1);
    }
}

/// #337: the largest legal protected sell retains exact evidence with
/// the canonical one expired-offer refund in the same execution.
#[test]
fn event337_protected_maximum_network_body_and_expiry_cleanup() {
    use std::io::Write;
    let state = full_book(NOW);
    let time = NOW + 301;
    let mut args = sell_args(SELLER, time.into());
    args.add_slots = 2;
    args.protected = Some(tee_market_api::ProtectedSell {
        protected: tee_market_api::Protected {
            tee_profile_sha256: [0xA1; 32],
            offer_evidence_sha256: [0; 32],
        },
        evidence: vec![0],
    });
    let overhead = args.to_body().len() - 1;
    let evidence: Vec<_> = (0..65_536 - 120 - overhead)
        .map(|i| (i % 251) as u8)
        .collect();
    let protected = args.protected.as_mut().unwrap();
    protected.protected.offer_evidence_sha256 = sha256(&evidence);
    protected.evidence = evidence.clone();
    let preimage = tee_market_api::protected_offer_preimage(&args, &me()).unwrap();
    args.offer_sig = miner(SELLER).sign(&sha256(&preimage)).to_bytes();
    let body = args.to_body();
    assert_eq!(
        body.len() + 120,
        65_536,
        "complete legal wrapped AVM message body"
    );
    let mut c = to(
        wallet(SELLER),
        method::MARKET_SELL,
        body,
        2 * OFFER_DEAL_FEE,
        time,
    );
    c.mode = StateOutputMode::DataPatchList;
    c.fuel = HIGH_BOOK_RESERVE;
    c.balance[0].1 = State::open(&state).unwrap().liabilities + c.value[0].1 + 1_000_000_000_000;
    let raw = market_input(&state, &c);
    let out = Book::process_message(decode_message_input(&raw).unwrap());
    within_runtime_caps(&out);
    assert_eq!(
        testing::joined_numbered(&out.event_intents, "tee.offer.evidence", "data"),
        evidence
    );
    let deleted = out
        .event_intents
        .iter()
        .filter(|e| e.event_name == event::OFFER_DELETED)
        .count();
    assert_eq!(deleted, 1);
    assert_eq!(
        book(&testing::applied(&state, &out)).offers.len(),
        FULL_OFFERS + 1 - deleted
    );
    let stored = out
        .event_intents
        .iter()
        .filter(|e| e.event_name == event::OFFER_STORED)
        .count();
    assert_eq!(stored, 1, "the business event was not displaced by cleanup");
    if let Some(path) = std::env::var_os("MARKET_BOOK_RENT_EVIDENCE_VECTOR") {
        let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        let mut file = std::fs::File::create(path).unwrap();
        writeln!(file,"{{\"name\":\"337-protected-max-body-expiry-cleanup\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":128000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"128\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}",hex(&raw),hex(&encode_message_output(&out).unwrap())).unwrap();
    }
}

#[test]
fn b7_finish_preserves_primary_payout_and_upgrade_without_extra_cleanup() {
    let state = full_book(NOW);
    let liabilities = State::open(&state).unwrap().liabilities;
    for (fuel, callback, upgrade) in [
        (FUEL, false, false),
        (100_000, false, false),
        (FUEL, true, true),
    ] {
        let mut c = to(wallet(STRANGER), method::RECEIVE, Vec::new(), 0, NOW + 301);
        c.mode = StateOutputMode::DataPatchList;
        c.fuel = HIGH_BOOK_RESERVE;
        let primary_amount = 1_000_000_000;
        let primary_route = fuel + common::DELIVERY_FEE;
        let callback_funding = if callback { CALLBACK_FEE } else { 0 };
        let upgrade_funding = if upgrade { PAYOUT_FEE } else { 0 };
        c.balance = vec![(
            SHELL_CURRENCY_ID,
            liabilities + primary_amount + primary_route + callback_funding + upgrade_funding,
        )];
        let raw = market_input(&state, &c);
        let input = decode_message_input(&raw).unwrap();
        let mut out = Out::new();
        if callback {
            out.send_with_handler(
                wallet(BUYER),
                method::RECEIVE,
                shell(primary_amount),
                vec![1],
                fuel,
                9,
            );
        } else {
            out.send_with_fuel(
                wallet(BUYER),
                method::RECEIVE,
                shell(primary_amount),
                vec![1],
                fuel,
            );
        }
        let approved = upgrade.then_some(([0x31; 32], [0x32; 32]));
        let output =
            finish_book_state(&input, State::open(&state).unwrap(), out, approved).unwrap();
        within_runtime_caps(&output);
        assert_eq!(output.outbound_intents[0].extra[0].amount, primary_amount);
        assert_eq!(output.callback_intents.len(), usize::from(callback));
        assert_eq!(output.outbound_event_reads.len(), usize::from(upgrade));
        assert!(output.event_intents.is_empty());
        assert!(output
            .outbound_intents
            .iter()
            .all(|m| m.method_id != method::WALLET_OFFER_OFF));
        assert_eq!(output.outbound_intents.len(), 1 + usize::from(upgrade));
    }
}

/// B7: the single canonical cleanup is also safe in the legal native
/// FullReplace account range, not just a large DataPatchList Book.
#[test]
fn b7_qualified_cleanup_small_fullreplace_vector() {
    use std::io::Write;
    let mut b = book(&full_book(NOW));
    b.offers.truncate(128);
    // Keep the entire canonical account image, not just offer payloads, below
    // the SDK FullReplace admission ceiling (128 bytes conservative header).
    let state = loop {
        let bytes = encode(&b).0;
        if bytes.len() + 128 < 65_536 {
            break bytes;
        }
        b.offers.pop().expect("a small Book fits");
    };
    let count = b.offers.len();
    let deleted = count.min(1);
    assert!(deleted > 0);
    let mut c = to(wallet(STRANGER), method::RECEIVE, Vec::new(), 0, NOW + 301);
    c.mode = StateOutputMode::FullReplace;
    c.fuel = HIGH_BOOK_RESERVE;
    c.balance = vec![(SHELL_CURRENCY_ID, State::open(&state).unwrap().liabilities)];
    let raw = market_input(&state, &c);
    let out = Book::process_message(decode_message_input(&raw).unwrap());
    assert_eq!(out.status_code, 0);
    assert!(matches!(
        out.state_update,
        Some(StateUpdate::FullReplace(_))
    ));
    assert_eq!(out.event_intents.len(), deleted);
    assert!(out
        .event_intents
        .iter()
        .all(|e| testing::event_size(e) <= common::MAX_EVENT_BYTES));
    assert!(encode_message_output(&out).unwrap().len() <= 1_048_576);
    assert_eq!(book(&testing::state(&out)).offers.len(), count - deleted);
    assert_eq!(out.outbound_intents.len(), deleted);
    assert!(out
        .outbound_intents
        .iter()
        .all(|m| m.method_id == method::RECEIVE));
    if let Some(path) = std::env::var_os("MARKET_BOOK_RENT_SMALL_VECTOR") {
        let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        let mut file = std::fs::File::create(path).unwrap();
        writeln!(file,"{{\"name\":\"b7-fullreplace-{count}-offers-{deleted}-deletions\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":128000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"128\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}",hex(&raw),hex(&encode_message_output(&out).unwrap())).unwrap();
    }
}

/// V4: matched history uses only the actual payment attributed to the same
/// numerical key, not another resolution's money or an unrounded price.
#[test]
fn pricing_v4_resolution_comparison_conserves_actual_paid_numerator() {
    use tee_market_api::{LineCount, RateLine};
    let line = |size, price| RateLine {
        kind: 17,
        size,
        variant: 0,
        up_to: u32::MAX,
        price,
    };
    let rates = Rates {
        text_sha256: sha256(&[]),
        lines: vec![line(3, 1_000_000), line(7, 4_000_000)],
    };
    let row = InvoiceRow {
        n: 1,
        usage: vec![
            LineCount { line: 0, count: 5 },
            LineCount { line: 1, count: 5 },
        ],
        first_token_ms: 0,
        generation_ms: 1,
        status: 1,
        code: 0,
    };
    assert_eq!(rates.method(), Some(2));
    assert_eq!(row.due(&rates), Some(25));
    let candidate = |size, price| Rates {
        text_sha256: sha256(&[]),
        lines: vec![line(size, price)],
    };
    let mut history = BookBoosts::default();
    paid_request(&mut history, &row, &rates, 25, wallet(SELLER), true).unwrap();
    close_hours(&mut history, 1).unwrap();
    assert_eq!(history.snapshot.k, 25_000_000);
    assert_eq!(
        history.snapshot.keys.iter().map(|v| v.paid).sum::<u128>(),
        history.snapshot.k
    );
    assert_eq!(history.snapshot.keys[0].paid, 5_000_000);
    assert_eq!(history.snapshot.keys[1].paid, 20_000_000);
    assert!(eligible(&history, &candidate(3, 1_000_000)));
    assert!(!eligible(&history, &candidate(3, 1_500_000)));
    assert!(eligible(&history, &candidate(7, 4_000_000)));
    assert!(!eligible(&history, &candidate(5, 1_000_000)));
    assert!(eligible(&history, &candidate(0, 3_000_000)));
    assert!(!eligible(&history, &candidate(0, 3_750_000)));
    let mut partial = BookBoosts::default();
    paid_request(&mut partial, &row, &rates, 11, wallet(SELLER), true).unwrap();
    close_hours(&mut partial, 1).unwrap();
    assert_eq!(partial.snapshot.keys[0].paid, 2_200_000);
    assert_eq!(partial.snapshot.keys[1].paid, 8_800_000);
    assert_eq!(partial.snapshot.k, 11_000_000);
    assert!(!eligible(&partial, &candidate(3, 1_000_000)));
    // Two fractional base-unit prices settle once, not once per line.
    let fractional = Rates {
        text_sha256: sha256(&[]),
        lines: vec![line(3, 600_000), line(7, 600_000)],
    };
    let tiny = InvoiceRow {
        usage: vec![
            LineCount { line: 0, count: 1 },
            LineCount { line: 1, count: 1 },
        ],
        ..row
    };
    assert_eq!(tiny.due(&fractional), Some(1));
    let mut rounded = BookBoosts::default();
    paid_request(&mut rounded, &tiny, &fractional, 1, wallet(SELLER), true).unwrap();
    assert_eq!(rounded.current.k, 1_000_000);
    assert_eq!(rounded.current.keys[0].paid, 500_000);
    assert_eq!(rounded.current.keys[1].paid, 500_000);
    let wide = 1u128 << 120;
    assert_eq!(mul_div(wide / 2, wide - 2, wide), Some(wide / 2 - 1));
}

/// #342 follow-up: use the effective length of each positively paid
/// request, not the result-key total of the entire mixed hourly history.
#[test]
fn pricing_v4_effective_length_paid_mixed_history() {
    use std::io::Write;
    use tee_market_api::{cert_status, LineCount, RateLine};
    let line = |kind, up_to, price| RateLine {
        kind,
        size: 0,
        variant: 0,
        up_to,
        price,
    };
    let input_only = Rates {
        text_sha256: sha256(&[]),
        lines: vec![line(18, 10, 1_000_000), line(18, u32::MAX, 4_000_000)],
    };
    let candidate = Rates {
        text_sha256: sha256(&[]),
        lines: vec![line(18, 10, 1_000_000), line(18, u32::MAX, 3_000_000)],
    };
    let mixed = Rates {
        text_sha256: sha256(&[]),
        lines: vec![
            line(0, u32::MAX, 0),  // unrelated token input is not a second
            line(16, u32::MAX, 0), // unrelated media unit is not a film second
            line(17, u32::MAX, 1_000_000),
            line(18, u32::MAX, 1_000_000),
        ],
    };
    let row = |n, usage: Vec<LineCount>| InvoiceRow {
        n,
        usage,
        first_token_ms: 0,
        generation_ms: 1,
        status: cert_status::ANSWER,
        code: 0,
    };
    let input = row(1, vec![LineCount { line: 1, count: 20 }]);
    let result = row(
        2,
        vec![
            LineCount {
                line: 0,
                count: 1000,
            },
            LineCount {
                line: 1,
                count: 500,
            },
            LineCount { line: 2, count: 5 },
            LineCount {
                line: 3,
                count: 100,
            },
        ],
    );
    let fallback = row(
        3,
        vec![
            LineCount {
                line: 0,
                count: 1000,
            },
            LineCount {
                line: 1,
                count: 500,
            },
            LineCount { line: 3, count: 7 },
        ],
    );
    assert_eq!(input_only.method(), Some(2));
    assert_eq!(mixed.method(), Some(2));
    assert_eq!(input.request_length(&input_only), Some(20));
    assert_eq!(input.due(&input_only), Some(80));
    assert_eq!(result.request_length(&mixed), Some(5));
    assert_eq!(result.due(&mixed), Some(105));
    assert_eq!(fallback.request_length(&mixed), Some(7));
    assert_eq!(fallback.due(&mixed), Some(7));

    // Exercise the real Book message entrypoint, save SDK replay vectors.
    let mut b = book(&ready());
    b.init.flags = 2;
    let book_address = k1::book(&shared(), &b.init.model_name, 2);
    let stream = Address::new(book_address.dapp_id(), [0x87; 32]);
    let mut state = mining(&encode(&b).0);
    let mut file = std::env::var_os("MARKET_BOOK_INPUT_LENGTH_VECTORS")
        .map(|path| std::fs::File::create(path).unwrap());
    let mut apply = |name: &str, state: &[u8], mut c: Call| {
        c.to = avm(book_address);
        c.mode = StateOutputMode::DataPatchList;
        c.fuel = FUEL;
        c.balance[0].1 += State::open(state).unwrap().liabilities + 1_000_000_000;
        let raw = market_input(state, &c);
        let out = Book::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0, "{name}");
        if let Some(f) = file.as_mut() {
            let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
            writeln!(f,r#"{{"name":"v4-effective-length-{name}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":1031871955,"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"10000","route":"paid","remainder":"burn"}}}}"#,hex(&raw),hex(&encode_message_output(&out).unwrap())).unwrap();
        }
        testing::applied(state, &out)
    };
    let report = |rates: Rates, row: InvoiceRow| {
        let amount = row.due(&rates).unwrap();
        let list = InvoiceList { rows: vec![row] };
        ClosedArgs {
            report_hash: sha256(&list.to_bytes()),
            amount,
            commission_bp: 0,
            list,
            seller_wallet: wallet(SELLER),
            rates,
            provider_id: sha256(ENDPOINT),
        }
    };
    state = apply(
        "input",
        &state,
        to(
            stream,
            method::MARKET_CLOSED,
            report(input_only, input).to_body(),
            0,
            NOW + 1,
        ),
    );
    let paid = book(&state).boosts;
    assert_eq!(
        (
            paid.current.n,
            paid.current.k,
            paid.current.effective_length
        ),
        (1, 80_000_000, 20)
    );
    state = apply(
        "result-next-hour",
        &state,
        to(
            stream,
            method::MARKET_CLOSED,
            report(mixed.clone(), result).to_body(),
            0,
            3601,
        ),
    );
    let paid = book(&state).boosts;
    assert_eq!(paid.snapshot.effective_length, 20);
    assert_eq!(paid.current.effective_length, 5);
    state = apply(
        "mixed-snapshot",
        &state,
        to(wallet(STRANGER), method::RECEIVE, Vec::new(), 0, 7201),
    );
    let paid = book(&state).boosts;
    assert_eq!(
        (
            paid.snapshot.n,
            paid.snapshot.k,
            paid.snapshot.effective_length
        ),
        (2, 185_000_000, 25)
    );
    assert_eq!(count_of(&paid.snapshot, 17), 5);
    assert_eq!(count_of(&paid.snapshot, 18), 120);
    // Mean 12, F=120*3, matched K=180 => not eligible. Old aggregate
    // presence would use floor(5/2)=2 and incorrectly select price 1.
    assert!(!eligible(&paid, &candidate));
    state = apply(
        "first-hour-expires",
        &state,
        to(
            wallet(STRANGER),
            method::RECEIVE,
            Vec::new(),
            0,
            25 * 3600 + 1,
        ),
    );
    let paid = book(&state).boosts;
    assert_eq!((paid.snapshot.n, paid.snapshot.effective_length), (1, 5));
    assert!(eligible(&paid, &candidate));
    state = apply(
        "last-hour-expires",
        &state,
        to(
            wallet(STRANGER),
            method::RECEIVE,
            Vec::new(),
            0,
            26 * 3600 + 1,
        ),
    );
    assert_eq!(book(&state).boosts.snapshot, HourTotals::default());

    // A positive partial payment counts the original effective length
    // exactly once; a zero payment or non-mining request does not.
    let mut partial = BookBoosts::default();
    paid_request(&mut partial, &fallback, &mixed, 1, wallet(SELLER), true).unwrap();
    paid_request(&mut partial, &fallback, &mixed, 0, wallet(SELLER), true).unwrap();
    paid_request(&mut partial, &fallback, &mixed, 1, wallet(SELLER), false).unwrap();
    assert_eq!(
        (
            partial.current.n,
            partial.current.k,
            partial.current.effective_length
        ),
        (1, 1_000_000, 7)
    );
    // Book 0 retains all input-token lengths across modalities, not
    // output tokens; Book 7 retains one effective unit per paid request.
    let tokens = Rates {
        text_sha256: sha256(&[]),
        lines: vec![
            line(0, u32::MAX, 1_000_000),
            line(1, u32::MAX, 1_000_000),
            line(6, u32::MAX, 1_000_000),
            line(9, u32::MAX, 1_000_000),
            line(12, u32::MAX, 1_000_000),
        ],
    };
    let text = row(
        4,
        vec![
            LineCount { line: 0, count: 2 },
            LineCount { line: 1, count: 3 },
            LineCount { line: 2, count: 7 },
            LineCount { line: 3, count: 11 },
            LineCount {
                line: 4,
                count: 101,
            },
        ],
    );
    assert_eq!(tokens.method(), Some(0));
    let mut text_history = BookBoosts::default();
    paid_request(
        &mut text_history,
        &text,
        &tokens,
        text.due(&tokens).unwrap(),
        wallet(SELLER),
        true,
    )
    .unwrap();
    assert_eq!(
        (
            text_history.current.n,
            text_history.current.effective_length
        ),
        (1, 23)
    );
    let requests = Rates {
        text_sha256: sha256(&[]),
        lines: vec![line(24, u32::MAX, 1_000_000), line(25, u32::MAX, 1_000_000)],
    };
    let request = row(
        5,
        vec![
            LineCount { line: 0, count: 1 },
            LineCount { line: 1, count: 9 },
        ],
    );
    assert_eq!(requests.method(), Some(7));
    let mut request_history = BookBoosts::default();
    paid_request(
        &mut request_history,
        &request,
        &requests,
        request.due(&requests).unwrap(),
        wallet(SELLER),
        true,
    )
    .unwrap();
    assert_eq!(
        (
            request_history.current.n,
            request_history.current.effective_length
        ),
        (1, 1)
    );
    let mut a = HourTotals {
        effective_length: u128::MAX,
        ..HourTotals::default()
    };
    let before = a.clone();
    assert_eq!(
        add_totals(
            &mut a,
            &HourTotals {
                effective_length: 1,
                ..HourTotals::default()
            }
        ),
        Err(status::MALFORMED)
    );
    assert_eq!(a, before);
}

fn v5_film_rates() -> Rates {
    let lines = (0..17)
        .map(|i| tee_market_api::RateLine {
            kind: 17,
            size: (i / 3 + 1) as u8,
            variant: (i % 3 + 1) as u8,
            up_to: u32::MAX,
            price: 1_000_000,
        })
        .collect();
    Rates {
        text_sha256: sha256(&[]),
        lines,
    }
}

/// V4 full legal message boundaries and all 441 comparison keys. The state
/// is synthetic, encoded using valid rows/amounts, and is replayable on the
/// pinned SDK; the full-system stand is a separate release gate.
#[test]
fn pricing_v4_maximum_reports_and_sparse_hour_rollover() {
    use std::io::Write;
    use tee_market_api::{LineCount, RateLine};
    let rates = v5_film_rates();
    assert_eq!(rates.method(), Some(2));
    let all: Vec<_> = (0..=25)
        .flat_map(|kind| {
            (0..=8).flat_map(move |size| {
                (0..=10).map(move |variant| RateKey {
                    kind,
                    size,
                    variant,
                })
            })
        })
        .filter(|key| key.valid())
        .map(|key| RateLine {
            kind: key.kind,
            size: key.size,
            variant: key.variant,
            up_to: u32::MAX,
            price: if key.is_result() && key.unit() != 2 {
                0
            } else {
                1_000_000
            },
        })
        .collect();
    assert_eq!(all.len(), tee_market_api::MAX_PRICE_KEYS);
    let comprehensive = Rates {
        text_sha256: sha256(&[]),
        lines: all,
    };
    assert_eq!(comprehensive.method(), Some(2));
    let row = InvoiceRow {
        n: 1,
        first_token_ms: 0,
        generation_ms: 1,
        status: 1,
        code: 0,
        usage: (0..comprehensive.lines.len())
            .map(|line| LineCount {
                line: line as u16,
                count: 1,
            })
            .collect(),
    };
    assert!(row.valid_for(&comprehensive));
    let mut history = BookBoosts::default();
    for hour in 0..=24 {
        close_hours(&mut history, hour).unwrap();
        paid_request(
            &mut history,
            &row,
            &comprehensive,
            row.due(&comprehensive).unwrap(),
            wallet(SELLER),
            true,
        )
        .unwrap();
    }
    assert_eq!(history.buckets.len(), 24);
    assert!(history.buckets.iter().all(|b| b.totals.keys.len() == 441));
    assert_eq!(history.current.keys.len(), 441);
    assert_eq!(history.snapshot.keys.len(), 441);
    assert_eq!(
        history.snapshot.effective_length,
        24 * u128::from(row.request_length(&comprehensive).unwrap())
    );
    let mut b = book(&full_book(NOW));
    b.init.flags = 2;
    b.boosts = history;
    for offer in &mut b.offers {
        offer.rates_sha256 = rates.digest();
    }
    let state = mining(&encode(&b).0);
    let book_address = k1::book(&shared(), &b.init.model_name, 2);
    let stream = Address::new(book_address.dapp_id(), [0x87; 32]);
    assert!(tee_market_api::book::header_len(&state[1..]).unwrap() > 65_536);
    assert_eq!(book(&state).offers.len(), 2_000);
    let mut file = std::env::var_os("MARKET_BOOK_V5_MAX_VECTORS")
        .map(|path| std::fs::File::create(path).unwrap());
    let mut sparse = book(&capacity_book(80));
    sparse.init.flags = 2;
    let sparse = mining(&encode(&sparse).0);
    let list = InvoiceList {
        rows: vec![row.clone()],
    };
    let amount = row.due(&comprehensive).unwrap();
    let report = ClosedArgs {
        report_hash: sha256(&list.to_bytes()),
        amount,
        commission_bp: 0,
        list,
        seller_wallet: wallet(SELLER),
        rates: comprehensive.clone(),
        provider_id: sha256(ENDPOINT),
    };
    let mut c = to(stream, method::MARKET_CLOSED, report.to_body(), 0, NOW + 1);
    c.to = avm(book_address);
    c.mode = StateOutputMode::DataPatchList;
    c.fuel = HIGH_BOOK_RESERVE;
    c.balance[0].1 += State::open(&sparse).unwrap().liabilities + 1_000_000_000;
    let reserved = State::open(&sparse).unwrap().reserved_len().unwrap();
    let raw = market_input(&sparse, &c);
    let out = Book::process_message(decode_message_input(&raw).unwrap());
    assert_eq!(out.status_code, 0);
    let grown = testing::applied(&sparse, &out);
    assert!(
        tee_market_api::book::header_len(&grown[1..]).unwrap()
            > tee_market_api::book::header_len(&sparse[1..]).unwrap()
    );
    assert!(grown.len() <= MAX_STATE);
    assert_eq!(
        State::open(&grown).unwrap().reserved_len().unwrap(),
        reserved
    );
    assert_eq!(book(&grown).offers.len(), book(&sparse).offers.len());
    assert_eq!(book(&grown).boosts.current.k, amount * 1_000_000);
    if let Some(f) = file.as_mut() {
        let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
        writeln!(f,r#"{{"name":"v5-sparse-capacity-growth","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":128000000,"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"128","route":"paid","remainder":"burn"}}}}"#,hex(&raw),hex(&encode_message_output(&out).unwrap())).unwrap();
    }
    let tiered = Rates {
        text_sha256: sha256(&[]),
        lines: (1..=2000)
            .map(|up_to| RateLine {
                kind: 17,
                size: 3,
                variant: 1,
                up_to,
                price: 1_000_000,
            })
            .collect(),
    };
    assert!(tiered.valid());
    let mut wide = rates.clone();
    for line in &mut wide.lines {
        line.price = u64::MAX;
    }
    for (count, used, rates, units, partial) in [
        (1024, 7, &rates, 1, false),
        (529, 17, &rates, 1, false),
        (1024, 1, &tiered, 1, false),
        (1024, 7, &wide, u32::MAX, true),
    ] {
        let list = InvoiceList {
            rows: (1..=count)
                .map(|n| InvoiceRow {
                    n,
                    first_token_ms: 1,
                    generation_ms: 2,
                    status: 1,
                    code: 0,
                    usage: (0..used)
                        .map(|line| LineCount { line, count: units })
                        .collect(),
                })
                .collect(),
        };
        assert!(list.valid_for(rates), "{count}x{used}");
        let due = list.rows[0].due(rates).unwrap();
        let amount = due * u128::from(count) - if partial { due / 2 } else { 0 };
        let report = ClosedArgs {
            report_hash: sha256(&list.to_bytes()),
            amount,
            commission_bp: if partial { 0 } else { 50 },
            list,
            seller_wallet: wallet(SELLER),
            rates: rates.clone(),
            provider_id: sha256(ENDPOINT),
        };
        let mut c = to(
            stream,
            method::MARKET_CLOSED,
            report.to_body(),
            if partial { 0 } else { u128::from(count) },
            25 * 3600,
        );
        c.to = avm(book_address);
        c.mode = StateOutputMode::DataPatchList;
        c.fuel = HIGH_BOOK_RESERVE;
        c.balance[0].1 += State::open(&state).unwrap().liabilities + 1_000_000_000;
        let raw = market_input(&state, &c);
        let out = Book::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0, "{count}x{used}");
        let after = testing::applied(&state, &out);
        let after = book(&after);
        assert_eq!(after.boosts.buckets.len(), 24);
        assert_eq!(after.boosts.current.k, amount * 1_000_000);
        assert_eq!(
            after
                .boosts
                .current
                .keys
                .iter()
                .map(|v| v.paid)
                .sum::<u128>(),
            after.boosts.current.k
        );
        assert_eq!(after.boosts.snapshot.keys.len(), 441);
        assert_eq!(after.offers.len(), 2_000 - 1);
        let parts = testing::joined_numbered(&out.event_intents, "tee.request.rows", "rows");
        assert_eq!(parts, report.list.to_bytes()[2..]);
        assert!(out.event_intents.len() <= 256);
        assert!(out
            .event_intents
            .iter()
            .all(|e| testing::event_size(e) <= 500));
        if let Some(f) = file.as_mut() {
            let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
            writeln!(f,"{{\"name\":\"v5-film-{count}x{used}-partial-{partial}-keys441\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":128000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"128\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}",hex(&raw),hex(&encode_message_output(&out).unwrap())).unwrap();
        }
    }

    for max_text in [false, true] {
        let when = 25 * 3600;
        let mut args = sell_args(SELLER, when.into());
        args.offer.rates = rates.clone();
        args.offer.provider = ENDPOINT.to_vec();
        args.slot_backing = economics::deal_network_fee_for_rates(&args.offer.rates);
        args.offer.text = Vec::new();
        if max_text {
            let room = tee_market_api::MAX_MESSAGE_BODY - 120 - args.to_body().len();
            let prefix = b"{\"description\":\"";
            let suffix = b"\"}";
            args.offer.text = prefix.to_vec();
            args.offer.text.resize(room - suffix.len(), b'x');
            args.offer.text.extend_from_slice(suffix);
        }
        args.offer.rates.text_sha256 = sha256(&args.offer.text);
        args.offer_sig = miner(SELLER)
            .sign(&sha256(&args.preimage(&book_address).unwrap()))
            .to_bytes();
        let body = args.to_body();
        if max_text {
            assert_eq!(body.len() + 120, tee_market_api::MAX_MESSAGE_BODY);
        }
        let mut c = to(
            wallet(SELLER),
            method::MARKET_SELL,
            body,
            args.slot_backing,
            when,
        );
        c.to = avm(book_address);
        c.mode = StateOutputMode::DataPatchList;
        c.fuel = HIGH_BOOK_RESERVE;
        c.balance[0].1 += State::open(&state).unwrap().liabilities + 1_000_000_000;
        let raw = market_input(&state, &c);
        let out = Book::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0, "sale max_text={max_text}");
        let after = testing::applied(&state, &out);
        let stored = State::open(&after).unwrap();
        let i = stored
            .find(wallet(SELLER), &sha256(ENDPOINT))
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.offer(i).unwrap().rates_sha256,
            args.offer.rates.digest()
        );
        let mut opening = args.offer.rates.to_bytes();
        opening.extend_from_slice(&args.offer.text);
        assert_eq!(
            testing::joined_numbered(&out.event_intents, "tee.offer.list", "data"),
            opening
        );
        assert!(out.event_intents.len() <= 256);
        assert!(out
            .event_intents
            .iter()
            .all(|e| testing::event_size(e) <= 500));
        if let Some(f) = file.as_mut() {
            let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
            writeln!(f,"{{\"name\":\"v5-film-sell-maxtext-{max_text}-keys441\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":128000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"128\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}",hex(&raw),hex(&encode_message_output(&out).unwrap())).unwrap();
        }
    }
}

#[test]
fn same_hour_independent_methods_preserve_exact_history_and_roll_at_boundary() {
    let (state, deal) = with_deal();
    let mut b = book(&state);
    let rates = deal.terms.seller.rates.clone();
    let report = ClosedArgs::from_body(&closed_body(&deal, 1, 10_000)).unwrap();
    let row = &report.list.rows[0];
    let due = row.due(&rates).unwrap();
    paid_request(&mut b.boosts, row, &rates, due, wallet(SELLER), true).unwrap();
    close_hours(&mut b.boosts, 1).unwrap();
    paid_request(&mut b.boosts, row, &rates, due, wallet(SELLER), true).unwrap();
    let state = encode(&b).0;
    let history_bytes = |s: &[u8]| {
        let end = tee_market_api::book::header_len(&s[1..]).unwrap();
        s[1 + tee_market_api::book::BOOSTS_LEN..1 + end].to_vec()
    };
    let before = history_bytes(&state);
    assert!(State::open_history_independent(&state, 1)
        .unwrap()
        .preserves_history());
    assert!(!State::open_history_independent(&state, 2)
        .unwrap()
        .preserves_history());
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        for (from, method, body, value) in [
            (
                deal.stream,
                method::MARKET_ENDED,
                EndedArgs {
                    handover: true,
                    seller_wallet: wallet(SELLER),
                }
                .to_body(),
                0,
            ),
            (wallet(BUYER), method::MARKET_NEXT, next_body(&deal), 123),
            (
                wallet(SELLER),
                method::MARKET_WITHDRAW,
                withdraw_body(ENDPOINT),
                0,
            ),
            (
                wallet(BUYER),
                method::RECEIVE,
                tee_market_api::RECEIVE_BODY.to_vec(),
                0,
            ),
        ] {
            let at_hour = |hour: u32| {
                let mut c = to(from, method, body.clone(), value, 3600 * hour + 1);
                c.mode = mode;
                c.balance[0].1 +=
                    State::open(&state).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT;
                let out = call(&state, c);
                assert_eq!(out.status_code, 0);
                testing::applied(&state, &out)
            };
            let same = at_hour(1);
            assert_eq!(history_bytes(&same), before);
            assert_eq!(book(&same).boosts, b.boosts);
            let rollover = at_hour(2);
            let mut expected = b.boosts.clone();
            close_hours(&mut expected, 2).unwrap();
            assert_eq!(book(&rollover).boosts, expected);
        }
    }
}

#[test]
fn report_allocation_preserves_existing_per_row_raw_rounding_and_limits() {
    let (_, deal) = with_deal();
    let mut report = ClosedArgs::from_body(&closed_body(&deal, 1, 10_000)).unwrap();
    let row = report.list.rows[0].clone();
    let due = row.due(&report.rates).unwrap();
    report.list.rows = (1..=4).map(|n| InvoiceRow { n, ..row.clone() }).collect();
    for bp in [0, 50, 2500, 10_000, 10_001] {
        report.commission_bp = bp;
        for amount in [0, due / 2, due, 2 * due + due / 2, 4 * due, 4 * due + 1] {
            report.amount = amount;
            for commission in [0, 1, amount / 2, amount, amount + 1] {
                let expected = report.list.allocate(&report.rates, bp, amount, commission);
                let prepared = report.rates.prepare().unwrap();
                let actual = allocate_report(&report, prepared, commission);
                assert_eq!(
                    actual
                        .as_ref()
                        .ok()
                        .map(|r| r.iter().map(|(_, a, c)| (*a, *c)).collect::<Vec<_>>()),
                    expected
                );
                if let Ok(allocations) = actual {
                    for (row, (raw, _, _)) in report.list.rows.iter().zip(allocations) {
                        assert_eq!(raw, row.raw_price(&report.rates).unwrap());
                    }
                }
            }
        }
    }
}

/// Qualify the actual Book reserve rather than a large measurement-only
/// preview. Legacy Book fixtures remain high funded and are not exported
/// as new low-reserve cases.
fn lazy_vector_fuel(state: &[u8], c: &Call, exact: bool) -> u128 {
    if !exact || state[1..5] != tee_market_api::book::INDEXED_MAGIC {
        return 127 * tee_market_api::FEE_UNIT;
    }
    match c.method {
        method::MARKET_CLOSED => {
            let report = ClosedArgs::from_body(&c.body).unwrap();
            let Caller::Internal(sender) = c.from else {
                panic!("closed caller")
            };
            let covered = State::open_callback(state)
                .unwrap()
                .group_coverage(sender.account_id)
                .unwrap()
                .is_some();
            economics::book_report_fuel_with_coverage(&report.rates, &report.list, covered)
        }
        method::MARKET_ENDED => tee_market_api::BOOK_ENDED_FUEL,
        method::MARKET_SELL => 5 * tee_market_api::FEE_UNIT,
        method::MARKET_ORDER => 3 * tee_market_api::FEE_UNIT,
        _ => 127 * tee_market_api::FEE_UNIT,
    }
}
fn lazy_vector_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        text.push(HEX[usize::from(byte >> 4)] as char);
        text.push(HEX[usize::from(byte & 15)] as char);
    }
    text
}
fn lazy_vector_reserve(raw: &[u8]) -> u128 {
    let count = u16::from_le_bytes(raw[260..262].try_into().unwrap()) as usize;
    let state_len_at = 262 + count * 20;
    let state_len =
        u32::from_le_bytes(raw[state_len_at..state_len_at + 4].try_into().unwrap()) as usize;
    let message_at = state_len_at + 4 + state_len + 4;
    let fuel = u128::from_le_bytes(raw[message_at + 16..message_at + 32].try_into().unwrap());
    assert_eq!(fuel % tee_market_api::FEE_UNIT, 0);
    fuel / tee_market_api::FEE_UNIT
}

#[test]
fn lazy_history_exact_parity_and_resource_vectors() {
    use std::io::Write;
    use tee_market_api::{LineCount, RateLine};
    let keys: Vec<_> = (0..=25)
        .flat_map(|kind| {
            (0..=8).flat_map(move |size| {
                (0..=10).map(move |variant| RateKey {
                    kind,
                    size,
                    variant,
                })
            })
        })
        .filter(|k| k.valid())
        .collect();
    assert_eq!(keys.len(), 441);
    let comprehensive = Rates {
        text_sha256: sha256(&[]),
        lines: keys
            .iter()
            .map(|k| RateLine {
                kind: k.kind,
                size: k.size,
                variant: k.variant,
                up_to: u32::MAX,
                price: if k.is_result() && k.unit() != 2 {
                    0
                } else {
                    1_000_000
                },
            })
            .collect(),
    };
    assert_eq!(comprehensive.method(), Some(2));
    let rates = v5_film_rates();
    let make_row = |_rates: &Rates, used: usize, n: u64| InvoiceRow {
        n,
        first_token_ms: 0,
        generation_ms: 1,
        status: 1,
        code: 0,
        usage: (0..used)
            .map(|i| LineCount {
                line: i as u16,
                count: 1,
            })
            .collect(),
    };
    let all_row = make_row(&comprehensive, 441, 1);
    let mut history = BookBoosts::default();
    for h in 0..=24 {
        close_hours(&mut history, h).unwrap();
        paid_request(
            &mut history,
            &all_row,
            &comprehensive,
            all_row.due(&comprehensive).unwrap(),
            wallet(SELLER),
            true,
        )
        .unwrap();
    }
    let state_bytes = |b: &BookState, lazy: bool| {
        let mut raw = vec![ROLE_BOOK];
        if lazy {
            tee_market_api::book::encode_snapshot_indexed(b, &mut raw);
        } else {
            b.encode(&mut raw);
        }
        raw
    };
    let exact = std::env::var_os("MARKET_BOOK_LAZY_EXACT_RESERVE").is_some();
    let mut vectors = std::env::var_os("MARKET_BOOK_LAZY_HISTORY_VECTORS")
        .map(|path| std::fs::File::create(path).unwrap());
    let mut execute = |name: &str, state: &[u8], mut c: Call| {
        c.fuel = lazy_vector_fuel(state, &c, exact);
        let raw = market_input(state, &c);
        let out = Book::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0, "{name}");
        if let Some(f) = vectors
            .as_mut()
            .filter(|_| !exact || state[1..5] == tee_market_api::book::INDEXED_MAGIC)
        {
            let hex = lazy_vector_hex;
            let reserve = lazy_vector_reserve(&raw);
            let budget = reserve * 1_000_000;
            writeln!(f,r#"{{"name":"{name}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":{budget},"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"{reserve}","route":"paid","remainder":"burn"}}}}"#,hex(&raw),hex(&encode_message_output(&out).unwrap())).unwrap();
        }
        (testing::applied(state, &out), out)
    };
    let mut b = book(&full_book(NOW));
    b.init.flags = 2;
    b.boosts = history.clone();
    for o in &mut b.offers {
        o.rates_sha256 = rates.digest();
        o.expires_at = 25u64 * 3600 + 300;
        o.replay_horizon = o.expires_at;
    }
    // Real admitted provider proof through market_input; 2,000 live offers.
    b.retained.push(RetainedBookRecord::MiningEligibility {
        endpoint: sha256(ENDPOINT),
        admitted_epoch: 0,
        removed_epoch: u64::MAX,
    });
    let address = k1::book(&shared(), &b.init.model_name, 2);
    let stream = Address::new(address.dapp_id(), [0x87; 32]);
    let report_call = |state: &[u8], report: &ClosedArgs, when: u32, mode| {
        let mut c = to(stream, method::MARKET_CLOSED, report.to_body(), 0, when);
        c.to = avm(address);
        c.mode = mode;
        c.balance[0].1 += State::open(state).unwrap().liabilities;
        c
    };
    let mut max_rates = comprehensive.clone();
    // Exactly the maximum legal combined rate lines with all 441 distinct keys in one row.
    let max_lines =
        (tee_market_api::MAX_MESSAGE_BODY - 4 - 148 - 2 - 21 - 6 * 441 - Rates::HEAD_LEN)
            / Rates::LINE_LEN;
    let key = RateKey {
        kind: 17,
        size: 3,
        variant: 1,
    };
    for n in 1..=(max_lines - 441) {
        max_rates.lines.push(RateLine {
            kind: key.kind,
            size: key.size,
            variant: key.variant,
            up_to: n as u32,
            price: 1_000_000,
        });
    }
    max_rates.lines.sort_unstable_by_key(|l| (l.key(), l.up_to));
    assert!(max_rates.valid());
    let length = all_row.request_length(&comprehensive).unwrap();
    let max_usage: Vec<_> = keys
        .iter()
        .map(|&key| LineCount {
            line: max_rates.find(key, length).unwrap().0,
            count: 1,
        })
        .collect();
    assert_eq!(max_usage.len(), 441);
    let max_row = InvoiceRow {
        usage: max_usage,
        ..all_row.clone()
    };
    let max_tiers_for_arithmetic = max_rates.clone();
    let cases = [
        ("ordinary1", rates.clone(), vec![make_row(&rates, 1, 1)]),
        ("ordinary7", rates.clone(), vec![make_row(&rates, 7, 1)]),
        (
            "rows1024x1",
            rates.clone(),
            (1..=1024).map(|n| make_row(&rates, 1, n)).collect(),
        ),
        (
            "rows1024x7",
            rates.clone(),
            (1..=1024).map(|n| make_row(&rates, 7, n)).collect(),
        ),
        (
            "rows529x17",
            rates.clone(),
            (1..=529).map(|n| make_row(&rates, 17, n)).collect(),
        ),
        ("wide441", comprehensive.clone(), vec![all_row]),
        ("max-combined", max_rates, vec![max_row]),
    ];
    for lazy in [false, true] {
        let state = state_bytes(&b, lazy);
        for (case, rates, rows) in &cases {
            // Legacy first rollover and fresh ordinary/same-hour paths both retain exact totals.
            let hour = if lazy && *case == "ordinary1" { 24 } else { 25 };
            let list = InvoiceList { rows: rows.clone() };
            assert!(list.valid_for(rates), "{case}");
            assert!(list.report_fits(rates), "{case}");
            let amount = rows.iter().map(|r| r.due(rates).unwrap()).sum();
            let report = ClosedArgs {
                report_hash: sha256(&list.to_bytes()),
                amount,
                commission_bp: 0,
                list,
                seller_wallet: wallet(SELLER),
                rates: rates.clone(),
                provider_id: sha256(ENDPOINT),
            };
            let mut expected = b.boosts.clone();
            close_hours(&mut expected, hour).unwrap();
            for row in rows {
                paid_request(
                    &mut expected,
                    row,
                    rates,
                    row.due(rates).unwrap(),
                    wallet(SELLER),
                    true,
                )
                .unwrap();
            }
            let name = format!(
                "lazy={lazy}-{case}-rate-lines{}-rows{}-usage{}-hour{hour}",
                rates.lines.len(),
                rows.len(),
                rows.iter().map(|r| r.usage.len()).sum::<usize>()
            );
            let (after, out) = execute(
                &name,
                &state,
                report_call(
                    &state,
                    &report,
                    hour as u32 * 3600,
                    StateOutputMode::DataPatchList,
                ),
            );
            assert_eq!(book(&after).boosts, expected, "{name}");
            assert_eq!(
                testing::joined_numbered(&out.event_intents, "tee.request.rows", "rows"),
                report.list.to_bytes()[2..]
            );
        }
        let mut ended = to(
            stream,
            method::MARKET_ENDED,
            EndedArgs {
                handover: true,
                seller_wallet: wallet(SELLER),
            }
            .to_body(),
            0,
            25 * 3600,
        );
        ended.to = avm(address);
        ended.mode = StateOutputMode::DataPatchList;
        ended.balance[0].1 += State::open(&state).unwrap().liabilities;
        let (after, _) = execute(
            &format!("lazy={lazy}-ended-full-book-441keys"),
            &state,
            ended,
        );
        let mut expected = b.boosts.clone();
        close_hours(&mut expected, 25).unwrap();
        assert_eq!(book(&after).boosts, expected);
    }
    // Numeric worst case: sequential allocation can cap at most one paid
    // row. With u64 prices and u32 counts, its proportional share uses the
    // exact checked 128-bit fallback, unlike nearly-full rows.
    let mut huge_simple = rates.clone();
    let mut huge_all = comprehensive.clone();
    let mut huge_tiers = max_tiers_for_arithmetic;
    for table in [&mut huge_simple, &mut huge_all, &mut huge_tiers] {
        for line in &mut table.lines {
            if line.price != 0 {
                line.price = u64::MAX;
            }
        }
        assert!(table.valid());
    }
    let mut huge_row = make_row(&huge_all, 441, 1);
    for usage in &mut huge_row.usage {
        usage.count = u32::MAX;
    }
    assert!(huge_row.valid_for(&huge_all));
    let huge_length = huge_row.request_length(&huge_all).unwrap();
    let mut tier_row = huge_row.clone();
    tier_row.usage = keys
        .iter()
        .map(|key| LineCount {
            line: huge_tiers.find(*key, huge_length).unwrap().0,
            count: u32::MAX,
        })
        .collect();
    assert!(tier_row.valid_for(&huge_tiers));
    let mut many_rows: Vec<_> = (1..=1024u64)
        .map(|n| make_row(&huge_simple, 7, n))
        .collect();
    for row in &mut many_rows {
        for usage in &mut row.usage {
            usage.count = u32::MAX;
        }
    }
    let fresh = state_bytes(&b, true);
    for (name, table, rows) in [
        ("441keys", huge_all, vec![huge_row]),
        ("4178tiers-441keys", huge_tiers, vec![tier_row]),
        ("1024rows-last-partial", huge_simple, many_rows),
    ] {
        let list = InvoiceList { rows };
        assert!(list.valid_for(&table) && list.report_fits(&table));
        let due: u128 = list.rows.iter().map(|r| r.due(&table).unwrap()).sum();
        let amount = due - list.rows.last().unwrap().due(&table).unwrap() / 2;
        let report = ClosedArgs {
            report_hash: sha256(&list.to_bytes()),
            amount,
            commission_bp: 0,
            list,
            seller_wallet: wallet(SELLER),
            rates: table.clone(),
            provider_id: sha256(ENDPOINT),
        };
        let mut expected = b.boosts.clone();
        close_hours(&mut expected, 25).unwrap();
        let mut left = amount;
        for row in &report.list.rows {
            let paid = row.due(&table).unwrap().min(left);
            left -= paid;
            paid_request(&mut expected, row, &table, paid, wallet(SELLER), true).unwrap();
        }
        assert_eq!(left, 0);
        let (after, _) = execute(
            &format!("arithmetic-exact-{name}"),
            &fresh,
            report_call(&fresh, &report, 25 * 3600, StateOutputMode::DataPatchList),
        );
        assert_eq!(book(&after).boosts, expected);
    }

    // Largest ordinary FullReplace input (host uses patch above 65,536 B).
    let mut threshold = b.clone();
    threshold.boosts = BookBoosts {
        hour: 24,
        ..BookBoosts::default()
    };
    let base = state_bytes(
        &BookState {
            offers: Vec::new(),
            ..threshold.clone()
        },
        true,
    )
    .len();
    threshold
        .offers
        .truncate((65_536 - base) / tee_market_api::book::OFFER_LEN);
    let threshold_state = state_bytes(&threshold, true);
    assert!(
        threshold_state.len() <= 65_536
            && 65_536 - threshold_state.len() < tee_market_api::book::OFFER_LEN
    );
    let row = make_row(&rates, 1, 1);
    let list = InvoiceList {
        rows: vec![row.clone()],
    };
    let amount = row.due(&rates).unwrap();
    let report = ClosedArgs {
        report_hash: sha256(&list.to_bytes()),
        amount,
        commission_bp: 0,
        list,
        seller_wallet: wallet(SELLER),
        rates: rates.clone(),
        provider_id: sha256(ENDPOINT),
    };
    for h in [24u64, 25] {
        let mut expected = threshold.boosts.clone();
        close_hours(&mut expected, h).unwrap();
        paid_request(&mut expected, &row, &rates, amount, wallet(SELLER), true).unwrap();
        let (after, _) = execute(
            &format!("threshold-ordinary-{}bytes-hour{h}", threshold_state.len()),
            &threshold_state,
            report_call(
                &threshold_state,
                &report,
                h as u32 * 3600,
                StateOutputMode::FullReplace,
            ),
        );
        assert_eq!(book(&after).boosts, expected);
    }
    // Hot sell/order on sparse books, with valid history in different legal
    // kinds. Legacy reference eligibility includes wildcard/token fallbacks.
    for kinds in [0usize, 20, 99, 441] {
        let mut b = book(&listed());
        b.init.flags = 2;
        b.boosts = if kinds == 0 {
            BookBoosts {
                hour: 24,
                ..BookBoosts::default()
            }
        } else {
            let mut h = history.clone();
            for t in
                core::iter::once(&mut h.current).chain(h.buckets.iter_mut().map(|b| &mut b.totals))
            {
                t.keys.truncate(kinds);
                t.k = t.keys.iter().map(|k| k.paid).sum();
            }
            h.snapshot = HourTotals::default();
            for bucket in &h.buckets {
                add_totals(&mut h.snapshot, &bucket.totals).unwrap();
            }
            h
        };
        let offer = &mut b.offers[0];
        offer.rates_sha256 = rates.digest();
        offer.expires_at = 25u64 * 3600 + 300;
        offer.replay_horizon = offer.expires_at;
        offer.slot_backing = economics::deal_network_fee_for_rates(&rates);
        offer.funds = u128::from(offer.remaining_slots) * offer.slot_backing;
        let state = state_bytes(&b, true);
        let mode = if state.len() <= 65_536 {
            StateOutputMode::FullReplace
        } else {
            StateOutputMode::DataPatchList
        };
        let when = 25 * 3600;
        let mut args = sell_args(STRANGER, u64::from(when));
        args.offer.rates = rates.clone();
        args.slot_backing = economics::deal_network_fee_for_rates(&rates);
        args.offer_sig = miner(STRANGER)
            .sign(&sha256(&args.preimage(&address).unwrap()))
            .to_bytes();
        let mut sell = to(
            wallet(STRANGER),
            method::MARKET_SELL,
            args.to_body(),
            args.slot_backing,
            when,
        );
        sell.to = avm(address);
        sell.mode = mode;
        sell.balance[0].1 += State::open(&state).unwrap().liabilities;
        let (after, _) = execute(&format!("lazy-sell-{kinds}keys-{:?}", mode), &state, sell);
        let mut expected = b.boosts.clone();
        close_hours(&mut expected, 25).unwrap();
        assert_eq!(book(&after).boosts, expected);
        let index = State::open(&after)
            .unwrap()
            .find(wallet(STRANGER), &sha256(ENDPOINT))
            .unwrap()
            .unwrap();
        assert_eq!(
            State::open(&after).unwrap().offer(index).unwrap().eligible,
            eligible(&expected, &rates)
        );
        let mut order = to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_v4(rates.clone()).to_body(),
            economics::checked_min_opening_money_for_rates(
                &rates,
                rates.reserve(None).unwrap(),
                values().commission_bp,
            )
            .unwrap(),
            when,
        );
        order.to = avm(address);
        order.mode = mode;
        order.balance[0].1 += State::open(&state).unwrap().liabilities;
        let (after, _) = execute(&format!("lazy-order-{kinds}keys-{:?}", mode), &state, order);
        assert_eq!(book(&after).boosts, expected);
    }
}

#[test]
fn lazy_covered_referral_wildcards_match_reference() {
    use std::io::Write;
    use tee_market_api::{LineCount, RateLine};
    let exact = std::env::var_os("MARKET_BOOK_LAZY_EXACT_RESERVE").is_some();
    let mut file = std::env::var_os("MARKET_BOOK_LAZY_COVERED_VECTORS")
        .map(|p| std::fs::File::create(p).unwrap());
    for flag in [0u64, 2] {
        let comprehensive = Rates {
            text_sha256: sha256(&[]),
            lines: (0..=25)
                .flat_map(|kind| {
                    (0..=8).flat_map(move |size| {
                        (0..=10).map(move |variant| RateKey {
                            kind,
                            size,
                            variant,
                        })
                    })
                })
                .filter(|k| k.valid())
                .map(|k| RateLine {
                    kind: k.kind,
                    size: k.size,
                    variant: k.variant,
                    up_to: u32::MAX,
                    price: if k.is_result() && k.unit() != flag {
                        0
                    } else {
                        2_000_000
                    },
                })
                .collect(),
        };
        assert_eq!(comprehensive.method(), Some(flag));
        let all = InvoiceRow {
            n: 1,
            first_token_ms: 0,
            generation_ms: 1,
            status: 1,
            code: 0,
            usage: (0..441).map(|line| LineCount { line, count: 1 }).collect(),
        };
        let mut history = BookBoosts::default();
        for h in 0..=24 {
            close_hours(&mut history, h).unwrap();
            paid_request(
                &mut history,
                &all,
                &comprehensive,
                all.due(&comprehensive).unwrap(),
                wallet(STRANGER),
                true,
            )
            .unwrap();
        }
        let rates = if flag == 2 {
            Rates {
                text_sha256: sha256(&[]),
                lines: vec![RateLine {
                    kind: 17,
                    size: 0,
                    variant: 0,
                    up_to: u32::MAX,
                    price: 1_000_000,
                }],
            }
        } else {
            single_rates(
                Prices {
                    input: 1_000_000,
                    cached: 1_000_000,
                    write_short: 1_000_000,
                    write_long: 1_000_000,
                    output: 1_000_000,
                },
                CTX,
            )
        };
        let mut b = book(&full_book(NOW));
        b.init.flags = flag;
        b.boosts = history.clone();
        for o in &mut b.offers {
            o.expires_at = 25u64 * 3600 + 300;
            o.replay_horizon = o.expires_at;
        }
        let address = k1::book(&shared(), &b.init.model_name, flag);
        let mut target_key = [0x91; 32];
        target_key[..4].copy_from_slice(&0u32.to_le_bytes());
        let target_seller = k1::wallet(&shared(), &target_key);
        let target = b
            .offers
            .iter_mut()
            .find(|o| o.seller_wallet == target_seller)
            .unwrap();
        target.rates_sha256 = rates.digest();
        target.slot_backing = economics::deal_network_fee_for_rates(&rates);
        target.funds = u128::from(target.remaining_slots) * target.slot_backing;
        b.retained.push(RetainedBookRecord::MiningEligibility {
            endpoint: sha256(ENDPOINT),
            admitted_epoch: 0,
            removed_epoch: u64::MAX,
        });
        let (_, d) = with_deal();
        let mut terms = d.terms;
        terms.model_name = b.init.model_name;
        terms.model_hash = b.init.model_hash;
        terms.flags = flag;
        terms.seller.rates = rates.clone();
        terms.handover_backing = economics::deal_network_fee_for_rates(&rates);
        terms.deal_money = economics::checked_min_opening_money_for_rates_with_coverage(
            &rates,
            rates.reserve(None).unwrap(),
            values().commission_bp,
            true,
        )
        .unwrap();
        let lease_package = k1::child_code(&ORDER_WASM_HASH, &ORDER_DESCRIPTOR_HASH).package_id;
        let lease = Address(sandbox_records::sbc3::order_address(
            &lease_package,
            &[12; 32],
            &[13; 32],
            &[14; 32],
        ));
        terms.covered = Some(tee_market_api::CoveredTerms {
            lease,
            beneficiary: wallet(42),
            authorization_id: [0; 32],
            referral_bp: 1000,
            lease_ends_at: 25 * 3600 + 600,
        });
        let pack = stream_code().package_id;
        let snapshot = |b: &BookState| {
            let mut state = vec![ROLE_BOOK];
            tee_market_api::book::encode_snapshot_indexed(b, &mut state);
            state
        };
        let base = snapshot(&b);
        let room = (MAX_STATE - State::open(&base).unwrap().reserved_len().unwrap())
            / RetainedBookRecord::LEN;
        // Every covered record has the canonical K1 address of a successful
        // distinct opening. Keep room for the last pending deploy group,
        // then fill the remaining slots with distinct live offer tombstones.
        let count = if file.is_some() {
            room.saturating_sub(40)
        } else {
            3
        };
        assert!(count > 0);
        let mut wide_coverage = None;
        for n in 1..=count {
            terms.covered.as_mut().unwrap().authorization_id[..8]
                .copy_from_slice(&(n as u64).to_le_bytes());
            let opened = if file.is_some() && flag == 2 && n + 1 == count {
                // A genuine distinct covered opening with the largest legal
                // combined tariff+usage shape, before the final tombstones.
                let mut max_rates = comprehensive.clone();
                let max_lines = (tee_market_api::MAX_MESSAGE_BODY
                    - 4
                    - 148
                    - 2
                    - 21
                    - 6 * 441
                    - Rates::HEAD_LEN)
                    / Rates::LINE_LEN;
                let key = RateKey {
                    kind: 17,
                    size: 3,
                    variant: 1,
                };
                for i in 1..=(max_lines - 441) {
                    max_rates.lines.push(RateLine {
                        kind: key.kind,
                        size: key.size,
                        variant: key.variant,
                        up_to: i as u32,
                        price: 2_000_000,
                    });
                }
                max_rates.lines.sort_unstable_by_key(|l| (l.key(), l.up_to));
                assert!(max_rates.valid());
                let length = all.request_length(&comprehensive).unwrap();
                let mut row = all.clone();
                row.usage = comprehensive
                    .lines
                    .iter()
                    .map(|l| LineCount {
                        line: max_rates.find(l.key(), length).unwrap().0,
                        count: 1,
                    })
                    .collect();
                assert!(row.valid_for(&max_rates));
                let mut wide_terms = terms.clone();
                wide_terms.seller.rates = max_rates.clone();
                wide_terms.handover_backing = economics::deal_network_fee_for_rates(&max_rates);
                wide_terms.deal_money =
                    economics::checked_min_opening_money_for_rates_with_coverage(
                        &max_rates,
                        max_rates.reserve(None).unwrap(),
                        values().commission_bp,
                        true,
                    )
                    .unwrap();
                let opened = k1::stream(&address, &pack, n as u64, &wide_terms);
                wide_coverage = Some((opened, max_rates, row));
                opened
            } else {
                k1::stream(&address, &pack, n as u64, &terms)
            };
            b.retained.push(RetainedBookRecord::CoveredStream {
                account: opened.account_id(),
                beneficiary: wallet(42).account_id(),
                referral_bp: 1000,
            });
        }
        b.order_counter = count as u64;
        terms.covered.as_mut().unwrap().authorization_id[..8]
            .copy_from_slice(&(count as u64).to_le_bytes());
        let stream = k1::stream(&address, &pack, b.order_counter, &terms);
        // The last ordinary deal was successfully opened and has no retained coverage.
        b.order_counter += 1;
        terms.covered = None;
        terms.deal_money = economics::checked_min_opening_money_for_rates(
            &rates,
            rates.reserve(None).unwrap(),
            values().commission_bp,
        )
        .unwrap();
        let ordinary = k1::stream(&address, &pack, b.order_counter, &terms);
        let wide_ordinary = wide_coverage.as_ref().map(|(_, rates, _)| {
            let mut terms = terms.clone();
            terms.seller.rates = rates.clone();
            terms.handover_backing = economics::deal_network_fee_for_rates(rates);
            terms.deal_money = economics::checked_min_opening_money_for_rates(
                rates,
                rates.reserve(None).unwrap(),
                values().commission_bp,
            )
            .unwrap();
            b.order_counter += 1;
            k1::stream(&address, &pack, b.order_counter, &terms)
        });
        if file.is_some() {
            for n in count..room {
                let mut key = [0x92; 32];
                key[..8].copy_from_slice(&(n as u64).to_le_bytes());
                let seller = k1::wallet(&shared(), &key);
                b.retained.push(RetainedBookRecord::OfferReplay {
                    key: offer_identity(seller, &sha256(ENDPOINT)),
                    signed_at: 25 * 3600 - 1,
                    expires_at: 25 * 3600 + 300,
                });
            }
        }
        let state = snapshot(&b);
        if file.is_some() {
            let reserved = State::open(&state).unwrap().reserved_len().unwrap();
            assert!(reserved <= MAX_STATE && MAX_STATE - reserved < 80);
            assert!(state.len() > MAX_STATE - 20_000, "physical {}", state.len());
        }

        let row = InvoiceRow {
            n: 1,
            first_token_ms: 0,
            generation_ms: 1,
            status: 1,
            code: 0,
            usage: vec![LineCount {
                line: 0,
                count: 100_000,
            }],
        };
        assert!(row.valid_for(&rates));
        let amount = row.due(&rates).unwrap();
        let commission = economics::commission_for(amount, 50);
        let list = InvoiceList {
            rows: vec![row.clone()],
        };
        let report = ClosedArgs {
            report_hash: sha256(&list.to_bytes()),
            amount,
            commission_bp: 50,
            list,
            seller_wallet: wallet(SELLER),
            rates: rates.clone(),
            provider_id: sha256(ENDPOINT),
        };
        let mut expected = history;
        close_hours(&mut expected, 25).unwrap();
        // Independent legacy oracle: same wildcard/fallback price decision and wallet class.
        assert_eq!(
            crate::history::History::open(&state[1..], 25)
                .unwrap()
                .eligible(&rates),
            eligible(&expected, &rates)
        );
        assert_eq!(
            crate::history::History::open(&state[1..], 25)
                .unwrap()
                .class(),
            expected.snapshot.class
        );
        let mut c = to(
            stream,
            method::MARKET_CLOSED,
            report.to_body(),
            commission,
            25 * 3600,
        );
        c.to = avm(address);
        c.mode = StateOutputMode::DataPatchList;
        c.fuel = lazy_vector_fuel(&state, &c, exact);
        c.balance[0].1 += State::open(&state).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT;
        let raw = market_input(&state, &c);
        let out = Book::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0);
        paid_request(&mut expected, &row, &rates, amount, wallet(SELLER), true).unwrap();
        assert_eq!(book(&testing::applied(&state, &out)).boosts, expected);
        if let Some(f) = file.as_mut() {
            let hex = lazy_vector_hex;
            let mut record = |name: &str, raw: &[u8], out: &MessageOutput| {
                if exact && name.starts_with("legacy-") {
                    return;
                }
                let reserve = lazy_vector_reserve(raw);
                let budget = reserve * 1_000_000;
                writeln!(f,r#"{{"name":"{name}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":{budget},"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"{reserve}","route":"paid","remainder":"burn"}}}}"#,hex(raw),hex(&encode_message_output(out).unwrap())).unwrap();
            };
            record(
                &format!(
                    "lazy-covered-flag{flag}-441keys-physical{}-retained{}",
                    state.len(),
                    b.retained.len()
                ),
                &raw,
                &out,
            );
            if let Some((wide, max_rates, row)) = wide_coverage {
                let amount = row.due(&max_rates).unwrap();
                let commission = economics::commission_for(amount, 50);
                let list = InvoiceList { rows: vec![row] };
                assert!(list.report_fits(&max_rates));
                let report = ClosedArgs {
                    report_hash: sha256(&list.to_bytes()),
                    amount,
                    commission_bp: 50,
                    list,
                    seller_wallet: wallet(SELLER),
                    rates: max_rates,
                    provider_id: sha256(ENDPOINT),
                };
                let mut c = to(
                    wide,
                    method::MARKET_CLOSED,
                    report.to_body(),
                    commission,
                    25 * 3600,
                );
                c.to = avm(address);
                c.mode = StateOutputMode::DataPatchList;
                c.fuel = lazy_vector_fuel(&state, &c, exact);
                c.balance[0].1 +=
                    State::open(&state).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT;
                let raw = market_input(&state, &c);
                let out = Book::process_message(decode_message_input(&raw).unwrap());
                assert_eq!(out.status_code, 0);
                record(
                    &format!(
                        "lazy-covered-max-combined-{}rate-lines-441usage-physical{}",
                        report.rates.lines.len(),
                        state.len()
                    ),
                    &raw,
                    &out,
                );
                let mut ordinary_wide = c.clone();
                ordinary_wide.from = Caller::Internal(avm(wide_ordinary.unwrap()));
                ordinary_wide.fuel = lazy_vector_fuel(&state, &ordinary_wide, exact);
                let raw = market_input(&state, &ordinary_wide);
                let out = Book::process_message(decode_message_input(&raw).unwrap());
                assert_eq!(out.status_code, 0);
                record(
                    &format!(
                        "indexed-ordinary-max-combined-{}rate-lines-441usage-physical{}",
                        report.rates.lines.len(),
                        state.len()
                    ),
                    &raw,
                    &out,
                );
                // Combine maximum legal numeric partial payment, all
                // comparable history kinds, and the physical coverage index.
                // This is a separate genuine covered opening at the same
                // historical counter, with its own immutable huge terms.
                let mut huge_rates = report.rates.clone();
                for line in &mut huge_rates.lines {
                    if line.price != 0 {
                        line.price = u64::MAX;
                    }
                }
                let mut huge_row = report.list.rows[0].clone();
                for usage in &mut huge_row.usage {
                    usage.count = u32::MAX;
                }
                let huge_length = huge_row.request_length(&huge_rates).unwrap();
                huge_row.usage = report.list.rows[0]
                    .usage
                    .iter()
                    .map(|u| LineCount {
                        line: huge_rates
                            .find(report.rates.lines[u.line as usize].key(), huge_length)
                            .unwrap()
                            .0,
                        count: u32::MAX,
                    })
                    .collect();
                assert!(huge_row.valid_for(&huge_rates));
                let mut huge_terms = terms.clone();
                huge_terms.seller.rates = huge_rates.clone();
                huge_terms.handover_backing = economics::deal_network_fee_for_rates(&huge_rates);
                huge_terms.deal_money =
                    economics::checked_min_opening_money_for_rates_with_coverage(
                        &huge_rates,
                        huge_rates.reserve(None).unwrap(),
                        values().commission_bp,
                        true,
                    )
                    .unwrap();
                let mut authorization_id = [0; 32];
                authorization_id[..8].copy_from_slice(&((count - 1) as u64).to_le_bytes());
                huge_terms.covered = Some(tee_market_api::CoveredTerms {
                    lease,
                    beneficiary: wallet(42),
                    authorization_id,
                    referral_bp: 1000,
                    lease_ends_at: 25 * 3600 + 600,
                });
                let huge_stream = k1::stream(&address, &pack, (count - 1) as u64, &huge_terms);
                let mut huge_book = b.clone();
                let old=huge_book.retained.iter_mut().find(|r|matches!(r,RetainedBookRecord::CoveredStream{account,..} if *account==wide.account_id())).unwrap();
                *old = RetainedBookRecord::CoveredStream {
                    account: huge_stream.account_id(),
                    beneficiary: wallet(42).account_id(),
                    referral_bp: 1000,
                };
                let huge_state = snapshot(&huge_book);
                assert_eq!(huge_state.len(), state.len());
                let amount = huge_row.due(&huge_rates).unwrap() / 2;
                let commission = economics::commission_for(amount, 50);
                let list = InvoiceList {
                    rows: vec![huge_row],
                };
                let huge_report = ClosedArgs {
                    report_hash: sha256(&list.to_bytes()),
                    amount,
                    commission_bp: 50,
                    list,
                    seller_wallet: wallet(SELLER),
                    rates: huge_rates,
                    provider_id: sha256(ENDPOINT),
                };
                let mut huge_call = to(
                    huge_stream,
                    method::MARKET_CLOSED,
                    huge_report.to_body(),
                    commission,
                    25 * 3600,
                );
                huge_call.to = avm(address);
                huge_call.mode = StateOutputMode::DataPatchList;
                huge_call.fuel = lazy_vector_fuel(&huge_state, &huge_call, exact);
                huge_call.balance[0].1 +=
                    State::open(&huge_state).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT;
                let raw = market_input(&huge_state, &huge_call);
                let out = Book::process_message(decode_message_input(&raw).unwrap());
                assert_eq!(out.status_code, 0);
                let mut oracle = b.boosts.clone();
                close_hours(&mut oracle, 25).unwrap();
                paid_request(
                    &mut oracle,
                    &huge_report.list.rows[0],
                    &huge_report.rates,
                    amount,
                    wallet(SELLER),
                    true,
                )
                .unwrap();
                assert_eq!(book(&testing::applied(&huge_state, &out)).boosts, oracle);
                record(
                    &format!(
                        "arithmetic-exact-covered-max-combined-{}rate-lines-441usage-physical{}",
                        huge_report.rates.lines.len(),
                        huge_state.len()
                    ),
                    &raw,
                    &out,
                );

                // Widest lawful signed tariff list + 255-byte provider,
                // all 441 historic keys, near-physical active directory.
                let mut wide_book = b.clone();
                let wide_target = wide_book
                    .offers
                    .iter_mut()
                    .find(|o| o.seller_wallet == target_seller)
                    .unwrap();
                wide_target.provider = max_endpoint();
                wide_target.provider_id = sha256(&wide_target.provider);
                wide_target.rates_sha256 = report.rates.digest();
                wide_target.slot_backing = economics::deal_network_fee_for_rates(&report.rates);
                wide_target.funds =
                    u128::from(wide_target.remaining_slots) * wide_target.slot_backing;
                let wide_state = snapshot(&wide_book);
                assert!(openable_rates(&report.rates, max_endpoint().len(), false));
                let now = 25 * 3600;
                let mut sale = sell_args(SELLER, u64::from(now));
                sale.wallet_pubkey = target_key;
                sale.offer.provider = max_endpoint();
                sale.offer.rates = report.rates.clone();
                sale.add_slots = 0;
                sale.slot_backing = economics::deal_network_fee_for_rates(&report.rates);
                sale.offer_sig = miner(SELLER)
                    .sign(&sha256(&sale.preimage(&address).unwrap()))
                    .to_bytes();
                let sale_body = sale.to_body();
                assert!(sale_body.len() + 120 <= tee_market_api::MAX_MESSAGE_BODY);
                let mut sale_call = to(target_seller, method::MARKET_SELL, sale_body, 0, now);
                sale_call.to = avm(address);
                sale_call.mode = StateOutputMode::DataPatchList;
                sale_call.fuel = if exact { 32 } else { 64 } * tee_market_api::FEE_UNIT;
                sale_call.balance[0].1 +=
                    State::open(&wide_state).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT;
                let raw = market_input(&wide_state, &sale_call);
                let out = Book::process_message(decode_message_input(&raw).unwrap());
                assert_eq!(out.status_code, 0, "widest legal renewal");
                record(
                    &format!(
                        "indexed-wide-sell-{}rates-{}body-physical{}",
                        report.rates.lines.len(),
                        sale_call.body.len(),
                        wide_state.len()
                    ),
                    &raw,
                    &out,
                );

                let mut open = order_v4(report.rates.clone());
                open.seller_wallet = target_seller;
                open.provider = sha256(&max_endpoint()).to_vec();
                let money = economics::checked_min_opening_money_for_rates(
                    &report.rates,
                    report.rates.reserve(None).unwrap(),
                    values().commission_bp,
                )
                .unwrap();
                let mut buy = to(
                    wallet(BUYER),
                    method::MARKET_ORDER,
                    open.to_body(),
                    money,
                    now,
                );
                buy.to = avm(address);
                buy.mode = StateOutputMode::DataPatchList;
                buy.fuel = if exact { 36 } else { 64 } * tee_market_api::FEE_UNIT;
                buy.balance[0].1 +=
                    State::open(&wide_state).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT;
                let raw = market_input(&wide_state, &buy);
                let out = Book::process_message(decode_message_input(&raw).unwrap());
                assert_eq!(
                    out.status_code,
                    status::FULL,
                    "wide order physically refused atomically"
                );
                assert!(
                    out.outbound_intents.is_empty()
                        && out.event_intents.is_empty()
                        && out.state_update.is_none()
                );
                record(
                    &format!(
                        "indexed-wide-order-full-{}rates-{}body-physical{}",
                        report.rates.lines.len(),
                        buy.body.len(),
                        wide_state.len()
                    ),
                    &raw,
                    &out,
                );

                // Previously finished covered deals can free exactly the
                // space required for the large S1; retain >27k active rows.
                let mut removed = 0usize;
                wide_book.retained.retain(|r| {
                    if removed < 2300 && matches!(r, RetainedBookRecord::CoveredStream { .. }) {
                        removed += 1;
                        false
                    } else {
                        true
                    }
                });
                assert_eq!(removed, 2300);
                let wide_trimmed = snapshot(&wide_book);
                let raw = market_input(&wide_trimmed, &buy);
                let out = Book::process_message(decode_message_input(&raw).unwrap());
                assert_eq!(out.status_code, 0, "widest legal opening");
                let pending = testing::applied(&wide_trimmed, &out);
                let (stream, _, terms) = deal_v4(&out);
                assert_eq!(terms.seller.rates, report.rates);
                assert_eq!(terms.seller.provider, max_endpoint());
                assert!(
                    State::open_callback(&pending)
                        .unwrap()
                        .group(stream.account_id())
                        .unwrap()
                        .unwrap()
                        .1
                        .pending
                );
                record(
                    &format!(
                        "indexed-wide-order-{}rates-{}body-physical{}",
                        report.rates.lines.len(),
                        buy.body.len(),
                        wide_trimmed.len()
                    ),
                    &raw,
                    &out,
                );
            }
            {
                // Largest row-count batch on this same physical maximum:
                // one used tier per distinct frozen rate, exact base commission.
                let rows: Vec<_> = (1..=1024u64)
                    .map(|n| InvoiceRow {
                        n,
                        first_token_ms: 0,
                        generation_ms: 1,
                        status: 1,
                        code: 0,
                        usage: (0..rates.lines.len())
                            .map(|line| LineCount {
                                line: line as u16,
                                count: 1,
                            })
                            .collect(),
                    })
                    .collect();
                let list = InvoiceList { rows };
                assert!(list.valid_for(&rates) && list.report_fits(&rates));
                let amount = list.rows.iter().map(|r| r.due(&rates).unwrap()).sum();
                let commission = list
                    .rows
                    .iter()
                    .map(|r| economics::commission_for(r.due(&rates).unwrap(), 50))
                    .sum();
                let batch = ClosedArgs {
                    report_hash: sha256(&list.to_bytes()),
                    amount,
                    commission_bp: 50,
                    list,
                    seller_wallet: wallet(SELLER),
                    rates: rates.clone(),
                    provider_id: sha256(ENDPOINT),
                };
                let mut batch_call = to(
                    ordinary,
                    method::MARKET_CLOSED,
                    batch.to_body(),
                    commission,
                    25 * 3600,
                );
                batch_call.to = avm(address);
                batch_call.mode = StateOutputMode::DataPatchList;
                batch_call.fuel = lazy_vector_fuel(&state, &batch_call, exact);
                batch_call.balance[0].1 +=
                    State::open(&state).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT;
                let batch_raw = market_input(&state, &batch_call);
                let batch_out = Book::process_message(decode_message_input(&batch_raw).unwrap());
                assert_eq!(batch_out.status_code, 0);
                record(
                    &format!(
                        "indexed-max-ordinary-batch-flag{flag}-rows1024-usage{}-physical{}",
                        batch.list.rows.iter().map(|r| r.usage.len()).sum::<usize>(),
                        state.len()
                    ),
                    &batch_raw,
                    &batch_out,
                );
            }
            // The final covered report's authenticated close removes only
            // the active directory entry; other stands and retained rows stay.
            let mut end_call = to(
                stream,
                method::MARKET_ENDED,
                EndedArgs {
                    handover: true,
                    seller_wallet: wallet(SELLER),
                }
                .to_body(),
                0,
                25 * 3600,
            );
            end_call.to = avm(address);
            end_call.mode = StateOutputMode::DataPatchList;
            end_call.fuel = lazy_vector_fuel(&state, &end_call, exact);
            end_call.balance[0].1 +=
                State::open(&state).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT;
            let end_raw = market_input(&state, &end_call);
            let end_out = Book::process_message(decode_message_input(&end_raw).unwrap());
            assert_eq!(end_out.status_code, 0);
            let ended = testing::applied(&state, &end_out);
            let ended_state = State::open_callback(&ended).unwrap();
            assert!(ended_state
                .group_coverage(stream.account_id())
                .unwrap()
                .is_none());
            assert_eq!(
                ended_state.group_count + 1,
                State::open_callback(&state).unwrap().group_count
            );
            record(
                &format!("indexed-covered-ended-flag{flag}-physical{}", state.len()),
                &end_raw,
                &end_out,
            );

            // At the physical ceiling renewal of an existing offer consumes
            // no extra slot; a new deploy cannot fit and must fail atomically.
            let now = 25 * 3600;
            let mut args = sell_args(SELLER, u64::from(now));
            args.wallet_pubkey = target_key;
            args.offer.rates = rates.clone();
            args.add_slots = 0;
            args.slot_backing = economics::deal_network_fee_for_rates(&rates);
            args.offer_sig = miner(SELLER)
                .sign(&sha256(&args.preimage(&address).unwrap()))
                .to_bytes();
            let mut renewal = to(target_seller, method::MARKET_SELL, args.to_body(), 0, now);
            renewal.to = avm(address);
            renewal.mode = StateOutputMode::DataPatchList;
            renewal.fuel = lazy_vector_fuel(&state, &renewal, exact);
            renewal.balance[0].1 +=
                State::open(&state).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT;
            let renewal_raw = market_input(&state, &renewal);
            let renewal_out = Book::process_message(decode_message_input(&renewal_raw).unwrap());
            assert_eq!(renewal_out.status_code, 0, "max indexed renewal");
            let renewed = testing::applied(&state, &renewal_out);
            assert_eq!(State::open_callback(&renewed).unwrap().offers, 2_000);
            record(
                &format!("indexed-max-renewal-flag{flag}-physical{}", state.len()),
                &renewal_raw,
                &renewal_out,
            );

            let mut opening = order_v4(rates.clone());
            opening.seller_wallet = target_seller;
            let mut order = to(
                wallet(BUYER),
                method::MARKET_ORDER,
                opening.to_body(),
                economics::checked_min_opening_money_for_rates(
                    &rates,
                    rates.reserve(None).unwrap(),
                    values().commission_bp,
                )
                .unwrap(),
                now,
            );
            order.to = avm(address);
            order.mode = StateOutputMode::DataPatchList;
            order.fuel = lazy_vector_fuel(&state, &order, exact);
            order.balance[0].1 +=
                State::open(&state).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT;
            let rejected_raw = market_input(&state, &order);
            let rejected = Book::process_message(decode_message_input(&rejected_raw).unwrap());
            assert_eq!(rejected.status_code, status::FULL);
            assert!(rejected.outbound_intents.is_empty() && rejected.event_intents.is_empty());
            record(
                &format!("indexed-max-order-full-flag{flag}-physical{}", state.len()),
                &rejected_raw,
                &rejected,
            );

            // Release only ordinary tombstones to allow a new deployment;
            // the maximum active coverage directory remains unchanged.
            let mut trimmed = b.clone();
            trimmed
                .retained
                .retain(|r| !matches!(r, RetainedBookRecord::OfferReplay { .. }));
            let trimmed = snapshot(&trimmed);
            let opened_raw = market_input(&trimmed, &order);
            let opened = Book::process_message(decode_message_input(&opened_raw).unwrap());
            assert_eq!(opened.status_code, 0, "near-max indexed opening");
            let (pending, _, _) = deal_v4(&opened);
            let pending_state = testing::applied(&trimmed, &opened);
            assert!(
                State::open_callback(&pending_state)
                    .unwrap()
                    .group(pending.account_id())
                    .unwrap()
                    .unwrap()
                    .1
                    .pending
            );
            record(
                &format!("indexed-max-order-flag{flag}-physical{}", trimmed.len()),
                &opened_raw,
                &opened,
            );

            // Canonical successful deploy callback with no transferred
            // remainder; it removes exactly its pending group body/row.
            let mut callback = capacity_callback(pending, 0, 0, StateOutputMode::DataPatchList);
            callback.to = avm(address);
            callback.time = now + 1;
            callback.fuel = tee_market_api::FEE_UNIT;
            callback.callback.as_mut().unwrap().cause_address = avm(address);
            callback.balance[0].1 += State::open(&pending_state).unwrap().liabilities;
            let mut callback_raw = testing::raw_input(&pending_state, &callback);
            let length_at = 260 + 2 + 20 * callback.balance.len() + 4 + pending_state.len();
            let message_at = length_at + 4;
            callback_raw[message_at + 1] = 1;
            let h = callback.callback.unwrap();
            let mut header = h.cause_msg_hash.to_vec();
            header.extend_from_slice(&h.cause_address.dapp_id);
            header.extend_from_slice(&h.cause_address.account_id);
            header.extend_from_slice(&h.status_code.to_le_bytes());
            let length =
                u32::from_le_bytes(callback_raw[length_at..message_at].try_into().unwrap());
            callback_raw[length_at..message_at]
                .copy_from_slice(&(length + header.len() as u32).to_le_bytes());
            callback_raw.splice(message_at + 176..message_at + 176, header);
            let callback_out = Book::process_message(decode_message_input(&callback_raw).unwrap());
            assert_eq!(callback_out.status_code, 0);
            let completed = testing::applied(&pending_state, &callback_out);
            assert!(State::open_callback(&completed)
                .unwrap()
                .group(pending.account_id())
                .unwrap()
                .is_none());
            record(
                &format!("indexed-max-callback-flag{flag}"),
                &callback_raw,
                &callback_out,
            );

            // The one mandatory B7 cleanup can coincide with an ordinary
            // report at the physical ceiling. Use nonuniform expiries and
            // still-live replay horizon: AVL removal + tombstone insertion.
            let mut expired_book = b.clone();
            for (i, offer) in expired_book.offers.iter_mut().enumerate() {
                offer.expires_at = 25 * 3600 - 300 + ((i * 397) % 300) as u64;
                offer.replay_horizon = 25 * 3600 + 600;
            }
            let expired = snapshot(&expired_book);
            assert_eq!(expired.len(), state.len());
            let mut ordinary_expiry = to(
                ordinary,
                method::MARKET_CLOSED,
                report.to_body(),
                commission,
                25 * 3600,
            );
            ordinary_expiry.to = avm(address);
            ordinary_expiry.mode = StateOutputMode::DataPatchList;
            ordinary_expiry.fuel = lazy_vector_fuel(&expired, &ordinary_expiry, exact);
            ordinary_expiry.balance[0].1 +=
                State::open(&expired).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT;
            let raw = market_input(&expired, &ordinary_expiry);
            let out = Book::process_message(decode_message_input(&raw).unwrap());
            assert_eq!(out.status_code, 0);
            assert_eq!(
                out.event_intents
                    .iter()
                    .filter(|e| e.event_name == event::OFFER_DELETED)
                    .count(),
                1
            );
            let after = testing::applied(&expired, &out);
            assert_eq!(book(&after).offers.len(), 1999);
            assert_eq!(book(&after).boosts, expected);
            let mut high = ordinary_expiry.clone();
            high.fuel = HIGH_BOOK_RESERVE;
            let high_raw = market_input(&expired, &high);
            let high_out = Book::process_message(decode_message_input(&high_raw).unwrap());
            assert_eq!(
                encode_message_output(&out).unwrap(),
                encode_message_output(&high_out).unwrap()
            );
            record(
                &format!(
                    "indexed-ordinary-one-expiry-flag{flag}-physical{}",
                    expired.len()
                ),
                &raw,
                &out,
            );
            record(
                &format!(
                    "indexed-ordinary-one-expiry-high-flag{flag}-physical{}",
                    expired.len()
                ),
                &high_raw,
                &high_out,
            );

            let legacy = (!exact).then(|| encode(&b).0);
            if let Some(legacy) = &legacy {
                assert!(legacy.len() <= MAX_STATE && MAX_STATE - legacy.len() < 80);
                let mut covered_legacy = to(
                    stream,
                    method::MARKET_CLOSED,
                    report.to_body(),
                    commission,
                    25 * 3600,
                );
                covered_legacy.to = avm(address);
                covered_legacy.mode = StateOutputMode::DataPatchList;
                covered_legacy.fuel = 127 * tee_market_api::FEE_UNIT;
                covered_legacy.balance[0].1 +=
                    State::open(legacy).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT;
                let legacy_raw = market_input(legacy, &covered_legacy);
                let legacy_out = Book::process_message(decode_message_input(&legacy_raw).unwrap());
                assert_eq!(legacy_out.status_code, 0);
                assert_eq!(
                    book(&testing::applied(legacy, &legacy_out)).boosts,
                    expected
                );
                record(
                    &format!("legacy-covered-flag{flag}-physical{}", legacy.len()),
                    &legacy_raw,
                    &legacy_out,
                );
            }
            for method_id in [method::MARKET_CLOSED, method::MARKET_ENDED] {
                let body = if method_id == method::MARKET_CLOSED {
                    report.to_body()
                } else {
                    EndedArgs {
                        handover: true,
                        seller_wallet: wallet(SELLER),
                    }
                    .to_body()
                };
                let mut c = to(
                    ordinary,
                    method_id,
                    body,
                    if method_id == method::MARKET_CLOSED {
                        commission
                    } else {
                        0
                    },
                    25 * 3600,
                );
                c.to = avm(address);
                c.mode = StateOutputMode::DataPatchList;
                c.fuel = lazy_vector_fuel(&state, &c, exact);
                c.balance[0].1 +=
                    State::open(&state).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT;
                let raw = market_input(&state, &c);
                let out = Book::process_message(decode_message_input(&raw).unwrap());
                assert_eq!(out.status_code, 0);
                record(
                    &format!(
                        "lazy-{}-flag{flag}-physical{}-retained{}",
                        if method_id == method::MARKET_CLOSED {
                            "ordinary"
                        } else {
                            "ended"
                        },
                        state.len(),
                        b.retained.len()
                    ),
                    &raw,
                    &out,
                );
                if let Some(legacy) = &legacy {
                    let mut legacy_call = to(
                        ordinary,
                        method_id,
                        if method_id == method::MARKET_CLOSED {
                            report.to_body()
                        } else {
                            EndedArgs {
                                handover: true,
                                seller_wallet: wallet(SELLER),
                            }
                            .to_body()
                        },
                        if method_id == method::MARKET_CLOSED {
                            commission
                        } else {
                            0
                        },
                        25 * 3600,
                    );
                    legacy_call.to = avm(address);
                    legacy_call.mode = StateOutputMode::DataPatchList;
                    legacy_call.fuel = 127 * tee_market_api::FEE_UNIT;
                    legacy_call.balance[0].1 +=
                        State::open(legacy).unwrap().liabilities + 10 * tee_market_api::FEE_UNIT;
                    let raw = market_input(legacy, &legacy_call);
                    let out = Book::process_message(decode_message_input(&raw).unwrap());
                    assert_eq!(out.status_code, 0);
                    record(
                        &format!(
                            "legacy-{}-flag{flag}-physical{}",
                            if method_id == method::MARKET_CLOSED {
                                "ordinary"
                            } else {
                                "ended"
                            },
                            legacy.len()
                        ),
                        &raw,
                        &out,
                    );
                }
            }
        }
    }
}
