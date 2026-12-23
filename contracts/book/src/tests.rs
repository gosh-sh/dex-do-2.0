#[path = "test_support/callback_shapes.rs"]
mod callback_shapes;
#[path = "test_support/fixed_book.rs"]
mod fixed_book;

use super::*;
use common::avm;
use common::testing::{self, a, envelope, shared, values, Call};
use ed25519_dalek::{Signer, SigningKey};
use tee_market_api::{status, Decode};

/// FUEL reserve plus delivery fee of one paid cross-DApp route.
const ROUTE: u128 = common::FUEL + common::DELIVERY_FEE;
use tee_market_api::{
    ClosedArgs, ClosedEntry, EndedArgs, Offer, Prices, Registration, DEAL_NETWORK_FEE,
    OFFER_DEAL_FEE,
};

pub const SELLER: u8 = 2;
pub const BUYER: u8 = 3;
pub const STRANGER: u8 = 4;
pub const MODEL: [u8; 32] = [5; 32];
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
    output: 8_000_000,
};
pub const CTX: u32 = 4_096;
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
    k1::book(&shared(), &MODEL, 0)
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
    assert_eq!(
        packed.len(),
        401,
        "unchanged seller/buyer compact projection"
    );
    assert_eq!(&packed[..32], &deal.stream.account_id());
    assert_eq!(&packed[32..96], &deal.terms.seller.wallet.0);
    assert_eq!(&packed[96..160], &deal.terms.buyer_wallet.0);
    assert_eq!(&packed[160..192], &deal.terms.buyer_pubkey);
    assert_eq!(&packed[192..224], &deal.terms.buyer_box_pubkey);
    assert_eq!(&packed[224..256], &deal.terms.seller.miner_pubkey);
    assert_eq!(&packed[256..288], &deal.terms.seller.tls_spki_sha256);
    for (offset, value) in [
        (288, deal.terms.seller.prices.input),
        (296, deal.terms.seller.prices.cached),
        (304, deal.terms.seller.prices.output),
        (312, u64::from(deal.terms.seller.context_length)),
        (320, u64::from(deal.terms.closing_s)),
        (328, u64::from(deal.terms.stream_idle_s)),
        (336, u64::from(deal.terms.commission_bp)),
    ] {
        assert_eq!(&packed[offset..offset + 8], &value.to_be_bytes());
    }
    assert_eq!(&packed[344..352], &deal.counter.to_be_bytes());
    assert_eq!(&packed[352..368], &deal.terms.deal_money.to_be_bytes());
    assert_eq!(packed[368], 32);
    assert_eq!(&packed[369..], &sha256(&deal.terms.seller.provider));
    assert_eq!(testing::event_size(e), 489);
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
        value + tee_market_api::book::offer_rent(values().offer_lifetime_s)
    } else {
        value
    };
    // Every user call also pays the Book's fee, which stays in the Book.
    let value = if charged(method) {
        value + tee_market_api::BOOK_FEE
    } else {
        value
    };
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

fn closed_body(d: &Deal, n: u64, amount: u128) -> Vec<u8> {
    ClosedArgs {
        n,
        entry: ClosedEntry {
            status: 0,
            code: 0,
            input: 1,
            cached: 0,
            output: 1,
            first_token_ms: 1,
            generation_ms: 1,
            amount,
        },
        seller_wallet: d.terms.seller.wallet,
        prices: d.terms.seller.prices,
        provider_id: common::crypto::sha256(&d.terms.seller.provider),
    }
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
            &k1::book_salt(&MODEL, 0),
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
        prices: PRICES,
        provider: ENDPOINT.to_vec(),
        context_length: CTX,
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
    .unwrap();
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
        prices,
        context_length: ctx,
        covered: None,
        protected: None,
    }
    .to_body()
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
    offers.sort_by(|a, b| a.offer.provider.cmp(&b.offer.provider));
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
    assert_eq!(offers[0].offer.provider, endpoint(b"b"));
    assert_eq!(offers[0].funds, 2 * OFFER_DEAL_FEE);
}

pub(super) fn money() -> u128 {
    economics::min_order_money(economics::worst_reserve(&PRICES, CTX).unwrap())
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
    // `market.delisted`.
    for method_id in [
        0xd73f_b69d_06cf_3444,
        0xad66_241e_5c4c_0111,
        0x8c08_3a4d_3381_e849,
    ] {
        for from in [params(), wallet(STRANGER)] {
            assert_eq!(
                refused(&s, to(from, method_id, common::abi_bytes(&[]), 0, NOW)),
                status::MALFORMED
            );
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
    bad_prices.prices.cached = PRICES.input + 1;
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
    tampered.offer.prices.output -= 1;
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
    assert_eq!(
        (
            terms.closing_s,
            terms.stream_idle_s,
            terms.seller.context_length
        ),
        (1_200, 3_600, CTX)
    );
    assert_eq!(
        deal.stream,
        k1::stream(&me(), &stream_code().package_id, 1, terms)
    );
    let o = &out.outbound_intents[0];
    assert_eq!(
        (o.destination, o.method_id),
        (avm(deal.stream), stream_code().deploy_method)
    );
    assert_eq!(o.extra[0].amount, m - CALLBACK_FEE + OFFER_DEAL_FEE);
    // Owner decision 24.11: the deploy asks for a callback, handled by market.deployed.
    assert_eq!(out.callback_intents.len(), 1);
    assert_eq!(
        out.callback_intents[0].handler_method_id,
        method::MARKET_DEPLOYED
    );
    assert_eq!(o.fuel_fee_shells, FUEL);
    // Owner decision 22.11: the deal is published when the book accepts the
    // order; no deployment receipt follows and the book keeps no deal list.
    assert_eq!(out.event_intents.len(), 1);
    assert_compact_ordinary_deploy(&out, &deal);
    assert_eq!(deal.counter, b.order_counter);
    assert_eq!(terms.to_bytes().len(), 361 + terms.seller.provider.len());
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
    assert_eq!(s2.len(), s.len() + expected.len() * RetainedBookRecord::LEN);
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
    assert_eq!(bytes.len(), 401);
    assert_eq!(&bytes[344..352], &counter.to_be_bytes());
    assert_eq!(&bytes[352..368], &terms.deal_money.to_be_bytes());
}

#[test]
fn order_coverage_and_deploy_reserve_use_the_market_durations() {
    let mut market = values();
    market.closing_s = 2_592_000;
    market.stream_idle_s = 3_600;
    let deal_fee = economics::offer_deal_fee(market.closing_s, market.stream_idle_s);
    let mut b = book(&ready());
    b.market = Some(market);
    let mut args = sell_args(SELLER, NOW.into());
    args.slot_backing = deal_fee;
    sign_sell_args(&mut args, &miner(SELLER));
    let (s, _) = ok(
        &encode(&b).0,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            deal_fee,
            NOW,
        ),
    );
    let worst = economics::worst_reserve(&PRICES, CTX).unwrap();
    let minimum =
        economics::checked_min_order_money_for(worst, market.closing_s, market.stream_idle_s)
            .unwrap();
    assert_eq!(
        refused(
            &s,
            to(
                wallet(BUYER),
                method::MARKET_ORDER,
                order_body(PRICES, CTX),
                minimum - 1,
                NOW + 1,
            ),
        ),
        status::NOT_COVERED
    );
    let (s, out) = ok(
        &s,
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            minimum,
            NOW + 1,
        ),
    );
    assert_eq!(book(&s).order_counter, 1);
    assert_eq!(
        out.outbound_intents[0].extra[0].amount,
        minimum - CALLBACK_FEE + deal_fee
    );
}

#[test]
fn increased_market_rent_requires_the_seller_to_cover_the_current_deal_fee() {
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
    let mut market = values();
    market.closing_s = 2_592_000;
    market.stream_idle_s = 3_600;
    let mut b = book(&s);
    b.market = Some(market);
    let s = encode(&b).0;
    assert_eq!(book(&s).offers[0].funds, OFFER_DEAL_FEE);
    assert_eq!(
        refused(
            &s,
            to(
                wallet(BUYER),
                method::MARKET_ORDER,
                order_body(PRICES, CTX),
                economics::checked_min_order_money_for(
                    economics::worst_reserve(&PRICES, CTX).unwrap(),
                    2_592_000,
                    3_600,
                )
                .unwrap(),
                NOW + 2,
            ),
        ),
        status::NOT_COVERED
    );
}

/// B1, G8: `offer_rent` is the incremental native storage of a stored offer: a new offer adds
/// exactly `OFFER_LEN` bytes to the book's account data, which the rent formula charges per
/// byte-second at the stand profile's `storage_price_per_byte_second` of one SHELL base unit.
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
        grown as u128 * u128::from(lifetime)
    );
}

#[test]
fn sell_requires_and_separates_the_offer_storage_rent() {
    // The Book's fee comes on top of the rent and the backing.
    let rent =
        tee_market_api::book::offer_rent(values().offer_lifetime_s) + tee_market_api::BOOK_FEE;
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
    assert_eq!(refused(&ready, sale(rent - 1, NOW)), status::NOT_COVERED);
    assert_eq!(
        refused(&ready, sale(rent + OFFER_DEAL_FEE - 1, NOW)),
        status::NOT_COVERED
    );
    let (state, _) = ok(&ready, sale(rent + OFFER_DEAL_FEE, NOW));
    assert_eq!(
        refused(&state, sale(rent - 1, NOW + 1)),
        status::NOT_COVERED
    );
    assert_eq!(book(&state).offers[0].funds, OFFER_DEAL_FEE);
    assert_eq!(State::open(&state).unwrap().liabilities, OFFER_DEAL_FEE);

    let (state, out) = ok(
        &state,
        to(
            wallet(SELLER),
            method::MARKET_WITHDRAW,
            Vec::new(),
            0,
            NOW + 1,
        ),
    );
    assert!(book(&state).offers.is_empty());
    assert_eq!(State::open(&state).unwrap().liabilities, 0);
    let returned = out
        .outbound_intents
        .iter()
        .find(|message| message.destination == avm(wallet(SELLER)))
        .and_then(|message| message.extra.first())
        .map(|amount| amount.amount)
        .unwrap();
    assert_eq!(returned, OFFER_DEAL_FEE - PAYOUT_FEE);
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
    let body = closed_body(&p, 1, 0);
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
    args.entry.status = 1;
    args.entry.input = 20;
    args.entry.cached = 3;
    args.entry.output = 4;
    args.entry.amount = economics::amount(&args.prices, 20, 3, 4).unwrap();
    let (s, out) = ok(
        &s,
        to(d.stream, method::MARKET_CLOSED, args.to_body(), 0, NOW + 1),
    );
    assert_eq!(
        book(&s).boosts.current,
        HourTotals {
            u: 17,
            c: 3,
            o: 4,
            k: 67_000_000,
            class: SellerClass::Sole(d.terms.seller.wallet),
        }
    );
    let event = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::REQUEST_CLOSED)
        .unwrap();
    assert_eq!(testing::event_size(event), 396);
    assert!(testing::event_size(event) <= common::MAX_EVENT_BYTES);
    let fields = testing::fields(event);
    assert_eq!(
        fields.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        [
            "amount",
            "cached",
            "code",
            "commission",
            "first_token_ms",
            "generation_ms",
            "input",
            "n",
            "output",
            "seller_wallet",
            "status",
            "stream"
        ]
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
    let amount = money() - CALLBACK_FEE + OFFER_DEAL_FEE;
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
            || p.offset as usize >= s.len() - book(&s).retained.len() * RetainedBookRecord::LEN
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
    let fee = deal.terms.handover_backing - PAYOUT_FEE;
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
                deal.terms.deal_money - CALLBACK_FEE - PAYOUT_FEE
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
        4 + 8 + 364 + deal.terms.seller.provider.len()
    );
    let mut legacy_terms = deal.terms.to_bytes();
    legacy_terms.splice(324..324, 1u64.to_le_bytes());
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
            totals: HourTotals {
                u: 1,
                c: 2,
                o: 3,
                k: 4,
                class: SellerClass::Sole(Address([0xff; 64])),
            },
        })
        .collect();
    assert_eq!(maximum.boosts.buckets.len(), 24);
    assert_eq!(maximum.offers.len(), FULL_OFFERS);
    assert!(maximum
        .offers
        .iter()
        .all(|o| o.offer.provider.len() == tee_market_api::MAX_PROVIDER));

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
            // The wrapper and one balance entry take 59 bytes. Valid book
            // states have even lengths, so the canonical image is 65,535.
            65_536 - 60,
        ),
    ] {
        use tee_market_api::book::{HEADER_LEN, OFFER_LEN};
        let kept = b.retained.len() * RetainedBookRecord::LEN;
        let len = |offers| 1 + HEADER_LEN + offers * OFFER_LEN + kept;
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
    let max_failed = (MAX_STATE - encode(&maximum).0.len() - 80) / 80;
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
        assert!(full.len() + 80 <= MAX_STATE);
        // All capacity fixtures remain valid BK3 states; arbitrary padding
        // would invalidate its fixed-record lengths and must be refused.
        let mut ceiling = b.clone();
        let extra = (MAX_STATE - 80 - full.len()) / 80;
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
                if forwarded {
                    expected.truncate(last);
                }
                if announced {
                    expected[last] = 15; // FailedBacking replaces the original Deploy record.
                    expected[last + 33..last + 49].copy_from_slice(&OFFER_DEAL_FEE.to_le_bytes());
                    expected[last + 49..].fill(0);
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
                assert_eq!(testing::applied(&s, &out), expected, "{name}");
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
            "context_length",
            "expires_at",
            "miner_pubkey",
            "offer_sig",
            "prices",
            "provider",
            "seller_wallet",
            "signed_at",
            "tls_spki_sha256",
            "wallet_pubkey"
        ]
    );
    assert_eq!(out.event_intents[0].topics, vec![me().0.to_vec()]);
    // The offer event is consumed independently of the little-endian state ABI.
    // Prices are input, cached input and output, each an unsigned u64 big-endian.
    assert_eq!(
        testing::fields(&out.event_intents[0])
            .into_iter()
            .find(|(name, _)| name == "prices")
            .unwrap()
            .1,
        [
            0, 0, 0, 0, 0, 0x1e, 0x84, 0x80, 0, 0, 0, 0, 0, 0x07, 0xa1, 0x20, 0, 0, 0, 0, 0, 0x7a,
            0x12, 0x00,
        ]
    );
    assert_eq!(
        testing::fields(&out.event_intents[0])[6].1,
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
        ["flags", "model_hash"]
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
        let mut all: Vec<String> = out.event_intents.iter().flat_map(names).collect();
        all.sort();
        assert_eq!(
            all,
            [
                "context_length",
                "expires_at",
                "miner_pubkey",
                "offer_sig",
                "prices",
                "provider",
                "seller_wallet",
                "signed_at",
                "tls_spki_sha256",
                "wallet_pubkey"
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
            (avm(wallet(SELLER)), funds - PAYOUT_FEE)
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
    assert_eq!(testing::field(e, "n"), Some(7));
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
        assert_eq!(testing::field(e, "n"), Some(7));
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
        assert_eq!(bytes, 396);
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
            (SHELL_CURRENCY_ID, 7_000)
        );
        assert_eq!(fund.fuel_fee_shells, FUEL);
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
    let (initial, p) = with_deal();
    let stream = p.stream;
    let ended_body = EndedArgs {
        handover: false,
        seller_wallet: p.terms.seller.wallet,
    }
    .to_body();
    let mut initial_book = book(&initial);
    initial_book.offers[0].offer.provider = max_endpoint();
    let mut offers = encode(&initial_book).0;
    let sell_unique = |n: u32, time: u32| {
        let mut key = [0x91; 32];
        key[..4].copy_from_slice(&n.to_le_bytes());
        let mut args = SellArgs::from_body(&sell(SELLER, time.into())).unwrap();
        args.wallet_pubkey = key;
        args.offer.provider = b"a".to_vec();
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
                withdraw_body(b"a"),
                0,
                NOW,
            ),
        ),
    )
    .unwrap();
    let mut max_provider = SellArgs::from_body(&sell(SELLER, u64::from(NOW + 1))).unwrap();
    max_provider.offer.provider = max_endpoint();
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
            2 * ROUTE,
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
    assert_eq!(pruned.event_intents.len(), 2);
    assert_eq!(pruned.event_intents[0].event_name, event::OFFER_DELETED);
    assert_eq!(pruned.event_intents[1].event_name, event::OFFER_STORED);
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
            envelope(s.ids.packages.book, s.gosh, &k1::book_salt(&MODEL, 0), init),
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
fn a_book_with_flags_is_not_deployed() {
    let s = shared();
    let out = testing::init::<Book>(Call::new(
        avm(k1::book(&s, &MODEL, 1)),
        Caller::External([SELLER; 32]),
        0xd3,
        envelope(
            s.ids.packages.book,
            s.gosh,
            &k1::book_salt(&MODEL, 1),
            &k1::shared_init(&s),
        ),
        NOW,
    ));
    assert_eq!(out.status_code, status::MALFORMED);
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
        snapshot: HourTotals {
            u: 1_000_000,
            c: 0,
            o: 0,
            k: 2_000_000_000_000,
            class: SellerClass::Multiple,
        },
        ..BookBoosts::default()
    };
    let mut raw = vec![ROLE_BOOK];
    b.encode(&mut raw);
    raw
}

#[test]
fn only_positive_paid_entries_open_and_populate_boosts_hours() {
    let mut s = BookBoosts {
        hour: 7,
        ..BookBoosts::default()
    };
    let (_, d) = with_deal();
    let prices = &d.terms.seller.prices;
    let seller = d.terms.seller.wallet;
    let mut e = ClosedEntry {
        status: 1,
        code: 200,
        input: 100,
        cached: 20,
        output: 10,
        first_token_ms: 0,
        generation_ms: 0,
        amount: 250,
    };
    for status in [0, 2, 3, 4, 5] {
        e.status = status;
        paid_request(&mut s, &e, seller, true).unwrap();
    }
    for status in [1, 6] {
        e.status = status;
        for amount in [0, 1, 249] {
            e.amount = amount;
            paid_request(&mut s, &e, seller, true).unwrap();
        }
    }
    assert_eq!(s.first_paid, Some(7));
    assert_eq!(
        s.current,
        HourTotals {
            u: 320,
            c: 80,
            o: 40,
            k: 500_000_000,
            class: SellerClass::Sole(seller),
        }
    );
    close_hours(&mut s, 8).unwrap();
    assert_eq!(
        s.snapshot,
        HourTotals {
            u: 320,
            c: 80,
            o: 40,
            k: 500_000_000,
            class: SellerClass::Sole(seller),
        }
    );
    assert!(!eligible(&s, prices));
    for status in [1, 6] {
        e.status = status;
        e.amount = 300;
        paid_request(&mut s, &e, seller, true).unwrap();
    }
    assert_eq!(s.first_paid, Some(7));
    assert_eq!(
        (s.current.u, s.current.c, s.current.o, s.current.k),
        (160, 40, 20, 600_000_000)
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
    args.entry.status = 1;
    args.entry.input = 20;
    args.entry.cached = 3;
    args.entry.output = 4;
    let (partial, out) = ok(
        &s,
        to(
            d.stream,
            method::MARKET_CLOSED,
            args.to_body(),
            100,
            NOW + 1,
        ),
    );
    assert_eq!(out.status_code, 0);
    assert_eq!(
        book(&partial).boosts.first_paid,
        Some(u64::from(NOW + 1) / 3600)
    );
    assert_eq!(
        book(&partial).boosts.current,
        HourTotals {
            u: 17,
            c: 3,
            o: 4,
            k: 66_000_000,
            class: SellerClass::Sole(d.terms.seller.wallet),
        }
    );
    let closed = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::REQUEST_CLOSED)
        .unwrap();
    assert_eq!(testing::field(closed, "amount"), Some(66));
    args.n += 1;
    args.entry.amount = 67;
    let (full, out) = ok(
        &partial,
        to(d.stream, method::MARKET_CLOSED, args.to_body(), 0, NOW + 2),
    );
    assert_eq!(out.status_code, 0);
    let first = u64::from(NOW + 2) / 3600;
    assert_eq!(book(&full).boosts.first_paid, Some(first));
    assert_eq!(
        book(&full).boosts.current,
        HourTotals {
            u: 34,
            c: 6,
            o: 8,
            k: 133_000_000,
            class: SellerClass::Sole(d.terms.seller.wallet),
        }
    );
    args.n += 1;
    args.entry.amount = 66;
    let (again, out) = ok(
        &full,
        to(d.stream, method::MARKET_CLOSED, args.to_body(), 0, NOW + 3),
    );
    assert_eq!(out.status_code, 0);
    assert_eq!(book(&again).boosts.first_paid, Some(first));
    assert_eq!(
        book(&again).boosts.current,
        HourTotals {
            u: 51,
            c: 9,
            o: 12,
            k: 199_000_000,
            class: SellerClass::Sole(d.terms.seller.wallet),
        }
    );
}

#[test]
fn malformed_cached_volume_and_overflow_refuse_closed_atomically() {
    let (s, d) = with_deal();
    let s = mining(&s);
    let mut args = ClosedArgs::from_body(&closed_body(&d, 17, u128::MAX)).unwrap();
    args.entry.status = 1;
    args.entry.input = 1;
    args.entry.cached = 2;
    assert_eq!(
        refused(
            &s,
            to(d.stream, method::MARKET_CLOSED, args.to_body(), 0, NOW + 1)
        ),
        status::MALFORMED
    );
    args.entry.input = u64::MAX;
    args.entry.cached = 0;
    args.entry.output = u64::MAX;
    args.prices = Prices {
        input: u64::MAX,
        cached: 0,
        output: u64::MAX,
    };
    assert_eq!(
        refused(
            &s,
            to(d.stream, method::MARKET_CLOSED, args.to_body(), 0, NOW + 1)
        ),
        status::MALFORMED
    );
    // Each multiplication still fits. It is their sum that exceeds u128.
    assert_eq!(
        price_numerator(u64::MAX.into(), 0, 0, &args.prices),
        Some(u128::from(u64::MAX).pow(2))
    );
    // Refusing an aggregate overflow must not publish first_paid or a
    // partially changed vector, even to a direct caller of the accumulator.
    let mut b = BookBoosts {
        current: HourTotals {
            u: 5,
            c: 7,
            o: 9,
            k: u128::MAX,
            ..HourTotals::default()
        },
        ..BookBoosts::default()
    };
    let before = b.clone();
    args.entry.input = 1;
    args.entry.output = 0;
    args.prices = Prices {
        input: 1_000_000,
        cached: 0,
        output: 0,
    };
    assert_eq!(
        paid_request(&mut b, &args.entry, args.seller_wallet, true),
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
        s.current = HourTotals {
            u: 1,
            k: 1,
            ..HourTotals::default()
        };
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
                &Prices {
                    input,
                    cached: 0,
                    output: 0
                }
            ),
            expected
        );
    }
    s.snapshot = HourTotals::default();
    assert!(!eligible(&s, &PRICES));
}

#[test]
fn boost_price_comparison_keeps_sub_token_fractions_and_large_products_exact() {
    let mut s = book(&boost_ready()).boosts;
    s.snapshot = HourTotals {
        u: 1,
        k: 2,
        ..HourTotals::default()
    };
    // Dividing either numerator by one million would erase the boundary.
    for (input, expected) in [(2, true), (3, false), (4, false)] {
        let prices = Prices {
            input,
            cached: 0,
            output: 0,
        };
        assert_eq!(eligible(&s, &prices), expected);
    }
    s.snapshot.k = 1_000_001;
    let prices = Prices {
        input: 1_500_001,
        cached: 0,
        output: 0,
    };
    assert!(eligible(&s, &prices), "2F is one raw unit below 3K");
    // The numerator fits u128, but multiplying F or K for the comparison
    // does not. The strict equality and its two neighbors remain exact.
    s.snapshot.u = 1u128 << 64;
    let prices = Prices {
        input: u64::MAX,
        cached: 0,
        output: 0,
    };
    let f = (1u128 << 64) * u128::from(u64::MAX);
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
        assert_eq!(eligible(&s, &prices), expected);
    }
}

#[test]
fn an_overflowing_snapshot_is_not_eligible_and_never_refuses_the_sell() {
    let mut s = book(&boost_ready()).boosts;
    let cheap = Prices {
        input: 1,
        cached: 0,
        output: 0,
    };
    assert!(eligible(&s, &cheap));
    s.snapshot.u = u128::MAX;
    s.snapshot.c = 1;
    assert!(!eligible(&s, &cheap), "volume overflow");
    s.snapshot.c = 0;
    s.snapshot.u = u128::MAX / 2;
    assert!(!eligible(&s, &PRICES), "price product overflow");
    // The sell itself goes through as a non-eligible offer.
    let mut b = book(&boost_ready());
    b.boosts.snapshot.u = u128::MAX;
    b.boosts.snapshot.c = 1;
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
    assert_eq!(out.outbound_intents[0].extra[0].amount, fee - PAYOUT_FEE);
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
        prices: Prices {
            input: 3_000_000,
            cached: 0,
            output: 0,
        },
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
    args.entry.status = 1;
    args.entry.input = 20;
    args.entry.cached = 3;
    args.entry.output = 4;
    args.entry.amount = economics::amount(&args.prices, 20, 3, 4).unwrap();
    let (s, out) = ok(
        &s,
        to(d.stream, method::MARKET_CLOSED, args.to_body(), 0, NOW + 1),
    );
    assert_no_book_telemetry(&out);
    assert_eq!(out.event_intents.len(), 1);
    assert_eq!(out.event_intents[0].event_name, event::REQUEST_CLOSED);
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
    args.provider = sha256(&b.offers[FULL_OFFERS / 2].offer.provider).to_vec();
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
        withdraw_body(&b.offers[FULL_OFFERS / 2].offer.provider),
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

/// Round the requested size down when necessary: the header plus role
/// and all records are even. Offer count varies the residue modulo the
/// 80-byte failed deployment entry.
fn capacity_book(slack: usize) -> Vec<u8> {
    let mut b = book(&listed());
    let template = b.offers[0].clone();
    let target = (MAX_STATE - slack) & !1;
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
        let returned = money() - CALLBACK_FEE + OFFER_DEAL_FEE;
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
            assert_eq!(paid.iter().map(|p| p.1).sum::<u128>(), returned - 2 * ROUTE);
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
            refused(&capacity_book(pending_deploy_bytes() - 2), c.clone()),
            status::FULL
        );
        let state = capacity_book(pending_deploy_bytes());
        let failures = book(&state).failed.0.len();
        let out = call(&state, c);
        assert_eq!(out.status_code, 0);
        let deal = dealt(&out);
        let state = testing::applied(&state, &out);
        assert_eq!(book(&state).deploying, 1);
        let returned = money() - CALLBACK_FEE + OFFER_DEAL_FEE;
        let out = call(&state, capacity_callback(deal.stream, 63, returned, mode));
        assert_eq!(out.status_code, 0);
        let state = testing::applied(&state, &out);
        assert_eq!(state.len(), MAX_STATE);
        assert_eq!(book(&state).deploying, 0);
        assert_eq!(book(&state).failed.0.len(), failures + 1);
        // Each step of the reclaim fits a full book; the settled failed
        // entry and its retained backing both go.
        let (settled, _) = reclaim_settled(state, &deal, mode);
        assert_eq!(settled.len(), MAX_STATE - pending_deploy_bytes());
    }
}

#[test]
fn an_order_cannot_use_the_oversized_state_shrink_escape() {
    let mut b = book(&capacity_book(0));
    b.offers
        .iter_mut()
        .find(|o| o.seller_wallet == wallet(SELLER + 1))
        .unwrap()
        .expires_at = NOW.into();
    b.failed.0.extend(
        [FailedDeploy {
            stream: a(9),
            amount: 1,
        }; 10],
    );
    let state = encode(&b).0;
    // Ten failed deploys outweigh the one offer record the receive deletes.
    assert_eq!(state.len(), MAX_STATE + 10 * 80);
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
        assert_eq!(state.len(), MAX_STATE - 2 * 80);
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
        body.entry.status = 1;
        body.entry.amount = economics::amount(&body.prices, 1, 0, 1).unwrap();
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
        let returned = money() - CALLBACK_FEE + OFFER_DEAL_FEE;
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
        assert_eq!(state.len(), MAX_STATE);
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
        assert_eq!(state.len(), MAX_STATE - pending_deploy_bytes());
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
        assert_eq!(total, 461 + 32);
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
    b.offers[0].offer.provider = ENDPOINT.to_vec();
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
    use tee_market_api::{
        Certificate, Encode, InvoiceArgs, RefusalArgs, StreamState, Tmu3, CERT_LEN,
    };
    // Expected credits and balances come from the scenario's fixed amounts,
    // independently of the outbound messages under test.
    let check = |out: &MessageOutput, expected: &[(Address, u64, u128)]| {
        let actual: Vec<_> = out
            .outbound_intents
            .iter()
            .map(|o| {
                assert_eq!(o.fuel_fee_shells, FUEL);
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
        deploy.extra[0].amount + CALLBACK_FEE,
        initial + OFFER_DEAL_FEE
    );
    check(
        &ordered,
        &[(
            d.stream,
            stream_code().deploy_method,
            initial + OFFER_DEAL_FEE - CALLBACK_FEE,
        )],
    );
    assert_eq!(ordered.callback_intents.len(), 1);
    let offer_left = offer_before - OFFER_DEAL_FEE;
    let mut book_balance = offer_left;
    let mut balance = initial + OFFER_DEAL_FEE - CALLBACK_FEE;
    let mut seller_credit = 0;
    let mut buyer_credit = 0;
    let mut book_commission = 0;
    let mut fees = CALLBACK_FEE;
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
    let expected_initial_funded = initial - CALLBACK_FEE;
    assert_eq!(
        StreamState::from_bytes(&ss[1..]).unwrap().funded,
        expected_initial_funded
    );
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
                "{{\"enc\":\"{}\",\"ciphertext\":\"{}\",\"miner_sig\":\"{}\"}}",
                hex(&enc),
                hex(&ciphertext),
                hex(&sig)
            )
            .as_bytes(),
        )
    };
    let certificate = |n, status| {
        let t = Tmu3 {
            miner_pubkey: d.terms.seller.miner_pubkey,
            context: sha256(&tee_market_api::context_preimage(&d.stream, n)),
            model_hash: MODEL,
            input_tokens: 10,
            cached_tokens: 0,
            output_tokens: 10,
            first_token_ms: 1,
            generation_ms: 2,
            status,
            code: 200,
        };
        let pre = t.preimage();
        let mut bytes = [0; CERT_LEN];
        bytes[..123].copy_from_slice(&pre);
        bytes[123..].copy_from_slice(&miner(SELLER).sign(&sha256(&pre)).to_bytes());
        Certificate(bytes)
    };
    let registration = book(&bs).offers[0].registration;
    let topup = 12_345_678;
    let mut total_in = initial + OFFER_DEAL_FEE;
    let request_payment = 100; // floor((10*2,000,000 + 10*8,000,000)/1,000,000)

    // ceil(100 * 50 / 10,000)
    let request_commission = 1;
    // The handover pays its ordinary native route once.
    let handover_payment = OFFER_DEAL_FEE - tee_market_api::PAYOUT_FEE;
    let mut handover_payouts = 0;
    let mut buyer_refunds = 0;
    let mut ended_notices = 0;
    // Handover, paid request, refusal, endpoint replacement, book-routed topup,
    // first close, final invoice at ends_at, and final close by anyone.
    let end = NOW + 6 + d.terms.closing_s;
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
            InvoiceArgs {
                registration,
                n: 1,
                cert: certificate(1, 1),
            }
            .to_body(),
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
            common::abi_bytes(&[0]),
            NOW + 6,
            0,
        ),
        (
            wallet(SELLER),
            method::STREAM_INVOICE,
            InvoiceArgs {
                registration,
                n: 3,
                cert: certificate(3, 6),
            }
            .to_body(),
            end,
            0,
        ),
        (
            wallet(STRANGER),
            method::STREAM_CLOSE,
            common::abi_bytes(&[0]),
            end + 1,
            0,
        ),
    ];
    let mut paid = 0;
    let mut reported = (0, 0);
    for (step, (who, method_id, mut body, time, incoming)) in steps.into_iter().enumerate() {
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
            check(&next, &[(d.stream, method::STREAM_FUND, topup)]);
            assert!(next.callback_intents.is_empty());
            bs = testing::state(&next);
            let forward = next
                .outbound_intents
                .iter()
                .find(|o| o.method_id == method::STREAM_FUND)
                .unwrap();
            assert_eq!(forward.extra[0].amount, incoming);
            body = forward.body.clone();
            total_in += incoming;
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
        let refund = if step == 7 { balance - 5 * ROUTE } else { 0 };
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
            1 => request_payment + request_commission + ROUTE,
            2..=5 => 0,
            6 => request_payment + request_commission + 2 * ROUTE,
            7 => refund + 5 * ROUTE,
            _ => unreachable!(),
        };
        balance -= expected_cost;
        fees += CALLBACK_FEE * out.callback_intents.len() as u128;
        for notice in &out.outbound_intents {
            let amount: u128 = notice.extra.iter().map(|v| v.amount).sum();
            if notice.destination.dapp_id != d.stream.dapp_id()
                || notice.method_id == method::MARKET_ENDED
            {
                fees += ROUTE;
            }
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
                let totals = tee_market_api::PaidArgs::from_body(&notice.body)
                    .unwrap()
                    .totals;
                reported.0 += totals.paid_n;
                reported.1 += totals.refused_n;
            } else if notice.method_id == method::MARKET_CLOSED {
                let entry = ClosedArgs::from_body(&notice.body).unwrap();
                paid += entry.entry.amount;
                let commission = notice.extra.iter().map(|v| v.amount).sum();
                assert_eq!(
                    commission,
                    economics::commission_for(entry.entry.amount, d.terms.commission_bp)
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
        let state = StreamState::from_bytes(&ss[1..]).unwrap();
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
    let final_state = StreamState::from_bytes(&ss[1..]).unwrap();
    assert!(final_state.done);
    assert!([1, 2, 3].into_iter().all(|n| final_state.is_closed(n)));
    assert_eq!(reported, (2, 1));
    assert_eq!(final_state.paid, paid);
    assert_eq!(paid, 2 * economics::amount(&PRICES, 10, 0, 10).unwrap());
    assert_eq!(balance, 0);
    assert_eq!((handover_payouts, buyer_refunds, ended_notices), (1, 1, 1));
    assert_eq!(seller_credit, handover_payment + 2 * request_payment);
    assert_eq!(book_commission, 2 * request_commission);
    // Only the native deploy callback remains; ordinary payouts request none.
    assert_eq!(fees, CALLBACK_FEE + 11 * ROUTE);
    assert_eq!(
        buyer_credit,
        initial + topup - CALLBACK_FEE - 10 * ROUTE - 2 * request_payment - 2 * request_commission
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
                    offer.offer.provider = max_endpoint();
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
    order.provider = sha256(&b.offers[FULL_OFFERS - 1].offer.provider).to_vec();
    for (name, mut c, removed) in [
        (
            "withdraw",
            to(
                own,
                method::MARKET_WITHDRAW,
                withdraw_body(&b.offers[0].offer.provider),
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
        status::NOT_COVERED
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
    let mut b = book(&capacity_book(required - freed));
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
    let slack = MAX_STATE - s.len();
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
    args.slot_backing = OFFER_DEAL_FEE - 1;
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
    args.offer.prices.input = 9_000_000;
    args.add_slots = 0;
    args.boost_previous_signed_at = signed_at;
    args.boost_through = 7_400;
    sign_sell_args(&mut args, &miner(SELLER));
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
    assert_eq!(names, [event::OFFER_STORED, event::OFFER_PROTECTED]);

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

/// G8: the order minimum covers the idle and closing intervals once.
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
    let worst = economics::worst_reserve(&PRICES, CTX).unwrap();
    let deal = tee_market_api::INIT_FEE
        + CALLBACK_FEE
        + tee_market_api::RENT_BYTES
            * (u128::from(market.closing_s) + u128::from(market.stream_idle_s))
        + tee_market_api::PAYOUT_FEE
        + tee_market_api::STREAM_TERMINAL_ROUTES;
    let minimum = worst
        + economics::commission_for(worst, market.commission_bp)
        + economics::request_network_fee(market.closing_s, market.stream_idle_s)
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
        output: 0,
    };
    let mut args = sell_args(SELLER, NOW.into());
    args.offer.prices = prices;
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
    let only_deal_funding = DEAL_NETWORK_FEE;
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
        prices: PRICES,
        context_length: CTX,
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
        amount: money + tee_market_api::BOOK_FEE,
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
    let minimum = money();
    let (short, referral) = covered_order(1, minimum - 1, 5, wallet(42));
    assert_eq!(
        refused(&with_referral(&referral), short),
        status::NOT_COVERED
    );

    let (funded, referral) = covered_order(1, minimum, 5, wallet(42));
    // The slot was valid at listing, when the idle window was one second shorter.
    let mut listing = book(&ready());
    let mut previous_market = values();
    previous_market.stream_idle_s -= 1;
    listing.market = Some(previous_market);
    let mut offer = sell_args(SELLER, NOW.into());
    offer.slot_backing = OFFER_DEAL_FEE - 1;
    sign_sell_args(&mut offer, &miner(SELLER));
    let (listed, _) = ok(
        &encode(&listing).0,
        to(
            wallet(SELLER),
            method::MARKET_SELL,
            offer.to_body(),
            offer.slot_backing,
            NOW,
        ),
    );
    let mut current = book(&listed);
    current.market = Some(values());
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
    let (b4, r) = covered_order(1, money(), 5, wallet(42));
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
    let (b4, r) = covered_order(1, money(), 5, wallet(42));
    let s = with_referral(&r);
    // Another reserve, value, sender or id than the signed purchase.
    let mut fuel = b4.clone();
    fuel.fuel = 6;
    let (more, _) = covered_order(1, money() + 1, 5, wallet(42));
    let mut sender = b4.clone();
    sender.from = Caller::Internal(avm(wallet(BUYER + 10)));
    let (other_id, _) = covered_order(2, money(), 5, wallet(42));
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
        let (b4, r) = covered_order(1, money(), 5, beneficiary);
        assert_eq!(refused(&with_referral(&r), b4), status::UNAUTHORIZED);
    }
}

#[test]
fn x7_2_b5_records_the_covered_stream_attribution_until_a_failed_deploy() {
    let (b4, r) = covered_order(1, money(), 5, wallet(42));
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
    assert!(book(&deployed(0)).retained.contains(&attribution));
    assert!(!book(&deployed(63)).retained.contains(&attribution));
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
        first_token_ms: 0,
        generation_ms: 0,
        amount: 1,
    };
    let mut s = BookBoosts::default();
    paid_request(&mut s, &paid, wallet(1), true).unwrap();
    paid_request(&mut s, &paid, wallet(1), true).unwrap();
    assert_eq!(s.current.class, one);
    close_hours(&mut s, 1).unwrap();
    assert_eq!(s.buckets[0].totals.class, one);
    assert_eq!(s.snapshot.class, one);
    // A refused or zero entry is not a benchmark entry.
    let mut refused_entry = paid;
    refused_entry.status = 3;
    paid_request(&mut s, &refused_entry, wallet(2), true).unwrap();
    refused_entry.status = 1;
    refused_entry.amount = 0;
    paid_request(&mut s, &refused_entry, wallet(2), true).unwrap();
    assert_eq!(s.current.class, SellerClass::Empty);
    paid_request(&mut s, &paid, wallet(2), true).unwrap();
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
        snapshot: HourTotals {
            u: 1,
            k: u128::MAX / 4,
            class,
            ..HourTotals::default()
        },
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
    let (b4, r) = covered_order(1, money(), 5, wallet(42));
    let (s, out) = ok(&with_referral(&r), b4);
    (s, dealt(&out))
}

fn full_closed(d: &Deal, n: u64, commission: u128) -> Call {
    let mut args = ClosedArgs::from_body(&closed_body(d, n, 0)).unwrap();
    args.entry.status = 1;
    args.entry.input = 20;
    args.entry.cached = 3;
    args.entry.output = 4;
    args.entry.amount = economics::amount(&args.prices, 20, 3, 4).unwrap();
    to(
        d.stream,
        method::MARKET_CLOSED,
        args.to_body(),
        commission,
        X7_AT,
    )
}

fn referral_amount(out: &MessageOutput) -> Vec<u128> {
    sent_to(out, wallet(42))
}

#[test]
fn x7_2_only_a_covered_authenticated_stream_pays_a_referral() {
    let (ordinary, d) = with_deal();
    let (_, out) = ok(
        &x7_snapshot(&ordinary, SellerClass::Multiple),
        full_closed(&d, 17, 1_000_000_000_000),
    );
    assert!(referral_amount(&out).is_empty());
    let (covered, d) = covered_deal();
    let mut forged = full_closed(&d, 17, 1_000_000_000_000);
    forged.from = Caller::Internal(avm(wallet(77)));
    assert_eq!(refused(&covered, forged), status::UNAUTHORIZED);
}

#[test]
fn x7_2_b6_pays_the_actual_full_payment_referral_without_receipts() {
    let (s, d) = covered_deal();
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let s = x7_snapshot(&s, SellerClass::Multiple);
        let commission = 1_000_000_000_000;
        let mut c = full_closed(&d, 17, commission);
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
    let closing = full_closed(&deal, 17, 1_000_000_000_000);
    let out = testing::call::<Book>(&state, closing);
    assert_eq!(out.status_code, 0);
    assert_eq!(out.event_intents.len(), 1);
    assert_eq!(out.event_intents[0].event_name, event::REQUEST_CLOSED);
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
            full_closed(&d, 17, 1_000_000_000_000),
        );
        assert!(referral_amount(&out).is_empty());
    }
    let mut args = ClosedArgs::from_body(&full_closed(&d, 17, 0).body).unwrap();
    let mut entries = Vec::new();
    args.entry.amount -= 1;
    entries.push(args.entry);
    args.entry.amount = 0;
    entries.push(args.entry);
    args.entry.status = 3;
    entries.push(args.entry);
    for entry in entries {
        args.entry = entry;
        let c = to(
            d.stream,
            method::MARKET_CLOSED,
            args.to_body(),
            1_000_000_000_000,
            X7_AT,
        );
        let (_, out) = ok(&x7_snapshot(&s, SellerClass::Multiple), c);
        assert!(referral_amount(&out).is_empty());
    }
    let mut b = book(&x7_snapshot(&s, SellerClass::Multiple));
    b.boosts.snapshot.k = 0;
    let mut raw = vec![ROLE_BOOK];
    b.encode(&mut raw);
    let (_, out) = ok(&raw, full_closed(&d, 17, 1_000_000_000_000));
    assert!(referral_amount(&out).is_empty());
}

#[test]
fn x7_2_b9_uses_only_free_surplus_after_b10_and_book_keep() {
    let (s, d) = covered_deal();
    let s = x7_snapshot(&s, SellerClass::Multiple);
    let (s, _) = ok(&s, receive(0, X7_AT));
    let (_, out) = ok(&s, full_closed(&d, 17, 1_003));
    assert!(referral_amount(&out).is_empty());
    let route = FUEL + common::DELIVERY_FEE;
    let commission = State::open(&s).unwrap().liabilities
        + u128::from(values().book_keep)
        + u128::from(values().top_up)
        + 2 * route
        + 7;
    let (_, out) = ok(&s, full_closed(&d, 18, commission));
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
    let (s, out) = ok(&s, full_closed(&d, 1, 1_000_000_000_000));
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
    let (b4, r) = covered_order(2, money(), 5, wallet(42));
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
    let key = sha256(&[&next.buyer_wallet[..], &next.authorization_id].concat());
    assert_eq!(
        retained_of(&book(&after)),
        vec![
            RetainedBookRecord::ReferralPurchase {
                binding: sha256(&[&key[..], &[11; 32]].concat()),
                lease: lease.0[..32].try_into().unwrap(),
                ends_at: ends + 600,
                consumed: false,
            },
            RetainedBookRecord::ReferralAuthorization {
                key,
                beneficiary: next.beneficiary[..32].try_into().unwrap(),
                ends_at: ends + 600,
            },
        ]
    );
}

/// Extensions B5, X11.1: before the deploy intent of an extended S1 the Book
/// retains its exact bytes and counter, whose BLAKE3 is the published
/// `init_data_hash`; a successful deploy callback releases them.
#[test]
fn x11_1_the_book_retains_the_exact_extended_s1() {
    let (b4, r) = covered_order(1, money(), 5, wallet(42));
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
    let amount = deal.terms.handover_backing + deal.terms.deal_money - CALLBACK_FEE;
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
                (
                    deal.terms.seller.wallet,
                    deal.terms.handover_backing - PAYOUT_FEE
                ),
                (
                    deal.terms.buyer_wallet,
                    deal.terms.deal_money - CALLBACK_FEE - PAYOUT_FEE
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
        .map(|(wallet, gross)| (wallet, gross.saturating_sub(PAYOUT_FEE)))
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
fn b14_sub_route_return_creates_no_empty_native_payout() {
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
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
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
    assert_eq!(sent_to(&out, wallet(SELLER)), [funds - PAYOUT_FEE]);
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

#[test]
fn only_a_mining_eligible_endpoint_enters_the_benchmark() {
    use tee_market_api::{EligibilityList, EligibilityPage, EligibilityWindow};
    let (s, d) = with_deal();
    let mut args = ClosedArgs::from_body(&closed_body(&d, 17, 9)).unwrap();
    args.entry.status = 1;
    args.entry.input = 20;
    args.entry.cached = 3;
    args.entry.output = 4;
    args.entry.amount = economics::amount(&args.prices, 20, 3, 4).unwrap();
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
    let paid = 3 * tee_market_api::ROOT_REPLY;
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
    assert_eq!(m.fuel_fee_shells, tee_market_api::MINING_FUEL);
    assert_eq!(m.extra, shell(3 * tee_market_api::ROOT_REPLY));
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

#[test]
fn touching_mining_windows_count_through_the_next_removal_on_ring_and_pages() {
    use tee_market_api::{EligibilityPage, EligibilityWindow};

    let (state, deal) = with_deal();
    let mut args = ClosedArgs::from_body(&closed_body(&deal, 17, 9)).unwrap();
    args.entry.status = 1;
    args.entry.input = 20;
    args.entry.cached = 3;
    args.entry.output = 4;
    args.entry.amount = economics::amount(&args.prices, 20, 3, 4).unwrap();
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
        book(&after).boosts.current.u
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
