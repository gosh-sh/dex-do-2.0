use super::*;
use common::avm;
use common::testing::{self, a, envelope, Call};
use tee_market_api::mamaboard::{pack_series, CHANCES_PPB, CHANCE_ONE, PRICES, SERIES_BYTES};

/// The test ids with the Boosts package of the wallet's literals (K1), so the
/// wallet's init accepts them.
fn shared() -> tee_market_api::Shared {
    let mut ids = testing::ids();
    ids.packages.boosts = wallet::boosts_code().package_id;
    tee_market_api::k1::shared(&testing::DAPP, &ids)
}
use tee_market_api::{k1, StreamTerms};

const NOW: u32 = 7_000;
const WALLET: u8 = 0x41;
const KEY: [u8; 32] = [7; 32];
const MODEL: [u8; 32] = [5; 32];
pub(crate) const PROVIDER: [u8; 32] = [0x9d; 32];

pub(crate) fn wallet() -> Address {
    k1::wallet(&shared(), &KEY)
}

pub(crate) fn root() -> Address {
    k1::mining_root(&shared())
}

fn catalog() -> Address {
    k1::mamaboard_catalog(&shared())
}

fn fresh_root() -> mining_root::State {
    let shared = shared();
    let deployed = testing::init::<mining_root::MiningRoot>(Call::new(
        avm(root()),
        Caller::Internal(avm(k1::multisig(&shared))),
        0,
        envelope(
            shared.ids.packages.mining_root,
            shared.gosh,
            k1::MINING_ROOT_SALT,
            &k1::shared_init(&shared),
        ),
        NOW,
    ));
    let mut root = mining_root::State::from_bytes(&testing::state(&deployed)).unwrap();
    root.votes.listed.push(mining_root::vote::Listed {
        endpoint: PROVIDER,
        admitted_epoch: 0,
        admitted_at: 0,
        removed: None,
    });
    // The `selected_code_id` of every test call.
    root.votes.boosts_codes = vec![mining_root::vote::BoostsCode {
        code: [8; 32],
        from_epoch: 0,
        from_time: 0,
    }];
    root
}

pub(crate) fn me() -> Address {
    k1::boosts(&shared(), &wallet())
}

fn deploy_with(from: Caller, init: &[u8]) -> MessageOutput {
    testing::init::<Boosts>(Call::new(
        avm(me()),
        from,
        0,
        envelope(
            shared().ids.packages.boosts,
            wallet().account_id(),
            &k1::boosts_salt(),
            init,
        ),
        NOW,
    ))
}

fn deploy_by(from: Caller) -> MessageOutput {
    deploy_with(from, &k1::boosts_init(&shared()))
}

pub(crate) fn fresh() -> Vec<u8> {
    testing::state(&deploy_by(Caller::Internal(avm(wallet()))))
}

pub(crate) fn state(raw: &[u8]) -> BoostsState {
    assert_eq!(raw[0], ROLE_BOOSTS);
    BoostsState::from_bytes(&raw[1..]).unwrap()
}

fn from(who: Address, m: u64, body: Vec<u8>, time: u32) -> Call {
    let body =
        if m == method::BOOSTS_WITHDRAW && (body.is_empty() || body == common::abi_bytes(&[])) {
            KEY.to_body()
        } else {
            body
        };
    Call::new(
        avm(me()),
        Caller::Internal(avm(who)),
        m,
        if body.is_empty() {
            common::abi_bytes(&[])
        } else {
            body
        },
        time,
    )
}

fn ok(s: &[u8], mut c: Call) -> (Vec<u8>, MessageOutput) {
    let time = c.time;
    if c.method == method::BOOSTS_COUNTS && c.value.is_empty() {
        c.value = vec![(SHELL_CURRENCY_ID, (BOOSTS_ROUTE + ROOT_REPLY))];
        if c.balance.is_empty() {
            // A funded Boosts holds the request money for its recorded work.
            c.balance = vec![(
                SHELL_CURRENCY_ID,
                3 * (BOOSTS_ROUTE + ROOT_REPLY + CALLBACK_FEE),
            )];
        }
    }
    let mut out = call(s, c);
    let mut raw = testing::state(&out);
    // The root of these tests lists every endpoint: it answers an idle
    // request with the whole interval (its clipping is tested in mining_root).
    for idle in sent(&out, method::ROOT_IDLE)
        .iter()
        .map(|m| tee_market_api::Idle::from_body(&m.body).unwrap())
        .collect::<Vec<_>>()
    {
        let credit = call(
            &raw,
            from(
                root(),
                method::BOOSTS_IDLE_CREDIT,
                tee_market_api::IdleCredit {
                    earned_from: idle.earned_from,
                    earned_to: idle.earned_to,
                }
                .to_body(),
                time,
            ),
        );
        raw = testing::state(&credit);
        out.event_intents.extend(credit.event_intents);
    }
    (raw, out)
}

fn refused(s: &[u8], c: Call) -> u32 {
    let out = call(s, c);
    assert!(
        out.state_update.is_none()
            && out.outbound_intents.is_empty()
            && out.event_intents.is_empty()
    );
    out.status_code
}

type Snapshot = (u64, Vec<u8>);
type CatalogRead = (Address, u64, Vec<Snapshot>);

// Certain-chance fixture for deterministic sequencing; v18 probability tests
// below use the actual default prices, chances and rollback entries.
fn initial_series(series: u8) -> Option<Series> {
    let first = usize::from(series - 1) * usize::from(SERIES_LEVELS);
    if first >= PRICES.len() {
        return None;
    }
    Some(core::array::from_fn(|i| {
        (PRICES[first + i] as u64, CHANCE_ONE, 0)
    }))
}

fn call(s: &[u8], c: Call) -> MessageOutput {
    let request = (c.method == method::BOOSTS_BUY)
        .then(|| tee_market_api::BoostsBuyArgs::from_body(&c.body).ok())
        .flatten();
    let bounds = request.and_then(|b| {
        let last = b.expected_level.checked_add(b.levels)?;
        (last <= MAX_LEVEL).then(|| series_of(b.expected_level + 1)..=series_of(last))
    });
    let Some(series) = bounds else {
        return testing::call::<Boosts>(s, c);
    };
    let reads: Vec<_> = series
        .map(|series| {
            let class = series_class(series);
            let snapshots = initial_series(series)
                .map(|terms| vec![(class, pack_series(&terms).to_vec())])
                .unwrap_or_default();
            (catalog(), class, snapshots)
        })
        .collect();
    with_reads(s, &c, &reads)
}

fn with_reads(state: &[u8], c: &Call, reads: &[CatalogRead]) -> MessageOutput {
    let mut raw = testing::raw_input(state, c);
    let count = u8::try_from(reads.len()).unwrap();
    let mut requests = vec![count, 0, 0, 0];
    let mut replies = vec![count, 0, 0, 0];
    for (index, (source, class, snapshots)) in reads.iter().enumerate() {
        source.encode(&mut requests);
        class.encode(&mut requests);
        (index as u16).encode(&mut replies);
        (snapshots.len() as u16).encode(&mut replies);
        for (event_class, terms) in snapshots {
            let fields = encode_event_fields(&[EventField {
                name: "levels".into(),
                value: EventValue::Data(terms.clone()),
            }])
            .unwrap();
            replies.extend_from_slice(&[0; 48]);
            event_class.encode(&mut replies);
            (SERIES_EVENT.len() as u16).encode(&mut replies);
            0u16.encode(&mut replies);
            (fields.len() as u32).encode(&mut replies);
            replies.extend_from_slice(SERIES_EVENT.as_bytes());
            replies.extend_from_slice(&fields);
        }
    }
    let length_at = 260 + 2 + 20 * c.balance.len() + 4 + state.len();
    let message_at = length_at + 4;
    let msg_len = u32::from_le_bytes(raw[length_at..message_at].try_into().unwrap());
    raw[length_at..message_at].copy_from_slice(&(msg_len + requests.len() as u32).to_le_bytes());
    raw[message_at + 1] |= 8;
    let section_at = message_at + 176;
    raw.splice(section_at..section_at, requests);
    raw.truncate(raw.len() - 4);
    (replies.len() as u32).encode(&mut raw);
    raw.extend_from_slice(&replies);
    Boosts::process_message(decode_message_input(&raw).unwrap())
}

#[test]
fn packed_calls_and_receive_reject_missing_or_mismatched_framing() {
    let s = fresh();
    let packed = BoostsCounts {
        offers: 1,
        deals: 0,
        earned_from: 0,
        earned_to: 0,
        endpoint: PROVIDER,
        wallet_key: KEY,
    };
    for body in [
        packed.to_bytes(),
        packed.to_body()[..3].to_vec(),
        [packed.to_body().as_slice(), &[0]].concat(),
    ] {
        assert_eq!(
            refused(
                &s,
                Call::new(
                    avm(me()),
                    Caller::Internal(avm(wallet())),
                    method::BOOSTS_COUNTS,
                    body,
                    NOW
                )
            ),
            status::MALFORMED
        );
    }
    for body in [
        Vec::new(),
        b"{}".to_vec(),
        common::abi_bytes(b"[]"),
        common::abi_bytes(br#"{"x":0}"#),
    ] {
        assert_eq!(
            refused(
                &s,
                Call::new(avm(me()), Caller::External(KEY), method::RECEIVE, body, NOW)
            ),
            status::MALFORMED
        );
    }
    let (_, out) = ok(
        &s,
        Call::new(
            avm(me()),
            Caller::External(KEY),
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            NOW,
        ),
    );
    assert!(out.outbound_intents.is_empty());
}

/// A change of the wallet's counts: (offers, deals) steps.
type Change = (i64, i64);
const OFFER_ON: Change = (1, 0);
const OFFER_OFF: Change = (-1, 0);
const DEAL_ON: Change = (0, 1);
const DEAL_OFF: Change = (0, -1);

fn counts(offers: u32, deals: u32) -> Vec<u8> {
    BoostsCounts {
        offers,
        deals,
        earned_from: 0,
        earned_to: 0,
        endpoint: PROVIDER,
        wallet_key: KEY,
    }
    .to_body()
}

fn earned_counts(offers: u32, deals: u32, from: u64, to: u64) -> Vec<u8> {
    BoostsCounts {
        offers,
        deals,
        earned_from: from,
        earned_to: to,
        endpoint: PROVIDER,
        wallet_key: KEY,
    }
    .to_body()
}

/// The absolute counts a wallet sends after `c`, from the counts `s` holds.
fn counted(s: &[u8], c: Change) -> Vec<u8> {
    let st = state(s);
    let step = |n: u32, d: i64| u32::try_from((i64::from(n) + d).max(0)).unwrap();
    counts(step(st.offers, c.0), step(st.deals, c.1))
}

fn signal(s: &[u8], c: Change, time: u32, earned_from: Option<u32>) -> (Vec<u8>, MessageOutput) {
    let st = state(s);
    let step = |n: u32, d: i64| u32::try_from((i64::from(n) + d).max(0)).unwrap();
    let offers = step(st.offers, c.0);
    let deals = step(st.deals, c.1);
    let body = earned_from.map_or_else(
        || {
            if st.offers == 0 && c.0 > 0 {
                earned_counts(offers, deals, u64::from(time), u64::from(time))
            } else {
                counts(offers, deals)
            }
        },
        |start| earned_counts(offers, deals, start.into(), time.into()),
    );
    ok(s, from(wallet(), method::BOOSTS_COUNTS, body, time))
}

fn names(out: &MessageOutput) -> Vec<&str> {
    out.event_intents
        .iter()
        .map(|e| e.event_name.as_str())
        .collect()
}

#[test]
fn only_its_wallet_deploys_a_boosts_account() {
    let out = deploy_by(Caller::Internal(avm(wallet())));
    assert_eq!(out.status_code, 0);
    assert_eq!(out.event_intents[0].event_name, event::CREATED);
    // K1: the deployer is `{own dapp, own dapp}`, the wallet; a stranger,
    // another wallet, the GOSH multisig, the root or another account of the
    // wallet's DApp is refused without effects.
    let other_wallet = k1::wallet(&shared(), &[8; 32]);
    for who in [
        a(9),
        a(8),
        other_wallet,
        root(),
        Address::new(wallet().dapp_id(), [0x77; 32]),
        Address::new([0x77; 32], wallet().dapp_id()),
    ] {
        let out = deploy_by(Caller::Internal(avm(who)));
        assert_eq!(out.status_code, status::UNAUTHORIZED, "{who:?}");
        assert!(out.state_update.is_none() && out.event_intents.is_empty());
    }
    assert_eq!(state(&fresh()).level, 0);
}

#[test]
fn any_external_deploy_is_the_unused_copy_that_publishes_the_code() {
    let long = vec![0xee; 400];
    for init in [
        k1::boosts_init(&shared()),
        Vec::new(),
        vec![ROLE_PUBLICATION],
        long,
    ] {
        for key in [[WALLET; 32], KEY, wallet().account_id()] {
            let out = deploy_with(Caller::External(key), &init);
            assert_eq!(testing::state(&out), vec![ROLE_PUBLICATION]);
            assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
        }
    }
    // The copy takes nothing from its wallet.
    let copy = vec![ROLE_PUBLICATION];
    assert_eq!(
        refused(
            &copy,
            from(wallet(), method::BOOSTS_COUNTS, counts(1, 0), NOW)
        ),
        status::MALFORMED
    );
}

#[test]
fn boosts_init_carries_root_and_catalog_addresses() {
    let init = k1::boosts_init(&shared());
    assert_eq!(init, [root().0, catalog().0].concat());
    let st = state(&fresh());
    assert_eq!((st.wallet, st.mining_root), (wallet(), root()));
    assert_eq!(st.catalog, catalog());
    for bad in [&init[1..], &[init.as_slice(), &[0]].concat()[..], &[][..]] {
        assert_eq!(
            deploy_with(Caller::Internal(avm(wallet())), bad).status_code,
            status::MALFORMED
        );
    }
    // In another DApp the wallet is not the first contract.
    let mut c = Call::new(
        avm(me()),
        Caller::Internal(avm(wallet())),
        0xd3,
        envelope(
            shared().ids.packages.boosts,
            wallet().account_id(),
            &k1::boosts_salt(),
            &init,
        ),
        NOW,
    );
    c.to.dapp_id[0] ^= 1;
    assert_eq!(
        testing::init::<Boosts>(c.clone()).status_code,
        status::UNAUTHORIZED
    );
    // A deploy on an existing state is malformed.
    c.to = avm(me());
    assert_eq!(
        testing::init_on::<Boosts>(&fresh(), c).status_code,
        status::MALFORMED
    );
}

#[test]
fn verified_idle_intervals_credit_once_and_ignore_stale_counters() {
    let s = fresh();
    let (s, out) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(9, 0, 100, 160),
            200,
        ),
    );
    assert_eq!(state(&s).balance, 60);
    assert!(names(&out).contains(&event::CREDITED));
    let (s, _) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(0, 0, 100, 160),
            210,
        ),
    );
    assert_eq!(state(&s).balance, 60);
    let (s, _) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(0, 0, 160, 190),
            220,
        ),
    );
    assert_eq!(state(&s).balance, 90);
}

#[test]
fn verified_idle_interval_clamps_to_chain_time_and_watermark_is_monotonic() {
    let s = fresh();
    let (s, _) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(1, 0, 100, 10_000),
            200,
        ),
    );
    assert_eq!(state(&s).balance, 100);
    assert_eq!(state(&s).credited_through, 200);
    let (s, _) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(1, 0, 150, 180),
            220,
        ),
    );
    assert_eq!(state(&s).balance, 100);
    assert_eq!(state(&s).credited_through, 200);
}

#[test]
fn overlapping_root_clips_do_not_credit_idle_seconds_twice() {
    let mut root_state = fresh_root();
    root_state.votes.listed = vec![
        mining_root::vote::Listed {
            endpoint: PROVIDER,
            admitted_epoch: 0,
            admitted_at: NOW + 5,
            removed: Some((1_000, NOW + 25)),
        },
        mining_root::vote::Listed {
            endpoint: PROVIDER,
            admitted_epoch: 1_000,
            admitted_at: NOW + 40,
            removed: None,
        },
    ];
    let root_state = root_state.to_bytes();
    let now = NOW + 100;
    let mut s = fresh();
    for (from_s, to_s, expected) in [
        (NOW + 10, NOW + 65, [(15, NOW + 25, 15), (40, NOW + 65, 25)]),
        (NOW + 5, NOW + 90, [(40, NOW + 65, 0), (65, NOW + 90, 25)]),
        (NOW + 5, NOW + 90, [(65, NOW + 90, 0), (65, NOW + 90, 0)]),
    ] {
        let mut idle = Call::new(
            avm(root()),
            Caller::Internal(avm(me())),
            method::ROOT_IDLE,
            tee_market_api::Idle {
                wallet_key: KEY,
                endpoint: PROVIDER,
                earned_from: from_s.into(),
                earned_to: to_s.into(),
                code: [8; 32],
            }
            .to_body(),
            now,
        );
        idle.seq_no = 1_001;
        idle.value = vec![(SHELL_CURRENCY_ID, 2 * ROOT_REPLY)];
        let replies = testing::call::<mining_root::MiningRoot>(&root_state, idle);
        assert_eq!(replies.status_code, 0);
        assert_eq!(replies.outbound_intents.len(), expected.len());
        for (reply, (balance, through, seconds)) in
            replies.outbound_intents.into_iter().zip(expected)
        {
            assert_eq!(reply.destination, avm(me()));
            assert_eq!(reply.method_id, method::BOOSTS_IDLE_CREDIT);
            let (next, out) = ok(&s, from(root(), reply.method_id, reply.body, now));
            let credited = out
                .event_intents
                .iter()
                .find(|e| e.event_name == event::CREDITED);
            assert_eq!(
                credited.and_then(|e| testing::field(e, "seconds")),
                (seconds > 0).then_some(seconds)
            );
            assert_eq!(
                (state(&next).balance, state(&next).credited_through),
                (balance, u64::from(through))
            );
            s = next;
        }
    }
}

#[test]
fn inverted_verified_interval_credits_zero_without_advancing_watermark() {
    let s = fresh();
    let (s, out) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(1, 0, 200, 100),
            300,
        ),
    );
    assert_eq!(state(&s).balance, 0);
    assert_eq!(state(&s).credited_through, 0);
    assert!(!names(&out).contains(&event::CREDITED));
}

#[test]
fn one_boost_per_second_while_an_offer_stands_and_no_deal_is_open() {
    let s = fresh();
    let (s, _) = signal(&s, OFFER_ON, NOW, None);
    let (s, _) = signal(&s, OFFER_ON, NOW + 10, Some(NOW));
    assert_eq!((state(&s).accrued, state(&s).balance), (0, 10));
    let (s, _) = signal(&s, DEAL_ON, NOW + 30, Some(NOW + 10));
    assert_eq!((state(&s).accrued, state(&s).balance), (0, 30));
    let (s, _) = signal(&s, DEAL_OFF, NOW + 100, None);
    assert_eq!(
        (state(&s).accrued, state(&s).balance),
        (0, 30),
        "no Boosts while a deal is open"
    );
    let (s, out) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(0, 0, u64::from(NOW + 100), u64::from(NOW + 150)),
            NOW + 150,
        ),
    );
    assert_eq!((state(&s).balance, state(&s).level), (80, 0));
    assert_eq!(names(&out), [event::COUNTERS, event::CREDITED]);
    assert_eq!(testing::field(&out.event_intents[1], "seconds"), Some(50));
    let (s, _) = signal(&s, OFFER_OFF, NOW + 500, None);
    let st = state(&s);
    assert_eq!((st.offers, st.accrued, st.balance), (0, 0, 80));
    let (s, _) = signal(&s, OFFER_OFF, NOW + 900, None);
    assert_eq!(state(&s).balance, 80, "nothing accrues without an offer");
}

#[test]
fn the_counts_are_absolute_so_a_later_signal_repairs_a_missed_one() {
    // Review 24.11: the runtime runs no message of a Boosts in rent debt, so
    // the wallet sends its own counts whole instead of +1/-1 steps.
    let send = |s: &[u8], offers, deals, time| {
        ok(
            s,
            from(wallet(), method::BOOSTS_COUNTS, counts(offers, deals), time),
        )
    };
    let (s, _) = send(&fresh(), 2, 0, NOW);
    // The wallet's "deal opened" (2, 1) never ran; its "offer withdrawn"
    // carries the deal too.
    let (s, out) = send(&s, 1, 1, NOW + 40);
    let st = state(&s);
    assert_eq!((st.offers, st.deals, st.balance), (1, 1, 0));
    assert_eq!(testing::field(&out.event_intents[0], "deals"), Some(1));
    let (s, out) = send(&s, 1, 1, NOW + 100);
    assert_eq!(names(&out), [event::COUNTERS]);
    let st = state(&s);
    assert_eq!((st.offers, st.deals, st.balance), (1, 1, 0));
    let (s, _) = send(&s, 1, 0, NOW + 200);
    let (s, _) = send(&s, 1, 0, NOW + 260);
    assert_eq!(state(&s).balance, 0);
}

#[test]
fn purchases_spend_exactly_the_requested_levels_before_series_iv() {
    let (s, _) = signal(&fresh(), OFFER_ON, NOW, None);
    let (s, _) = signal(&s, OFFER_OFF, NOW + 17_500, Some(NOW));
    let (s, out) = purchase(&s, 2, NOW + 17_500, 1);
    assert_eq!((state(&s).level, state(&s).balance), (2, 15_000));
    let e = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::LEVEL)
        .unwrap();
    for (field, value) in [
        ("level_before", 0),
        ("level_after", 2),
        ("price", 2500),
        ("root_sent", 1),
    ] {
        assert_eq!(testing::field(e, field), Some(value));
    }
    let (s, _) = purchase(&s, 3, NOW + 17_500, 1);
    assert_eq!((state(&s).level, state(&s).balance), (5, 0));
    let (s, _) = signal(&s, OFFER_ON, NOW + 20_000, None);
    let (s, _) = signal(&s, OFFER_OFF, NOW + 20_000 + 14_410_000, Some(NOW + 20_000));
    let (s, _) = purchase(&s, 67, NOW + 20_000 + 14_410_000, 1);
    assert_eq!((state(&s).level, state(&s).balance), (72, 17_500));
    let mut c = buy_at(72, 1, NOW, 1);
    c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_BUY_FUNDING)];
    assert_eq!(refused(&s, c), status::NOT_COVERED);
}

#[test]
fn counters_never_authorize_boosts_accrual() {
    let (s, _) = signal(&fresh(), OFFER_ON, NOW, None);
    let (s, out) = ok(
        &s,
        from(wallet(), method::BOOSTS_COUNTS, counts(0, 0), NOW + 20_000),
    );
    assert_eq!((state(&s).level, state(&s).balance), (0, 0));
    assert!(!names(&out).contains(&event::LEVEL));
    assert!(out.outbound_intents.is_empty());
}

#[test]
fn the_v18_catalog_preserves_the_first_72_levels() {
    assert_eq!(PRICES[..72].iter().sum::<u128>(), 14_410_000);
    assert_eq!(PRICES[72..].iter().sum::<u128>(), 185_600_800);
    assert_eq!(PRICES.iter().sum::<u128>(), 200_010_800);
}

pub(crate) const RICH: u128 = 10_000_000_000;

fn terms(seller: Address) -> StreamTerms {
    StreamTerms {
        model_hash: MODEL,
        buyer_wallet: k1::wallet(&shared(), &[3; 32]),
        buyer_pubkey: [0xb0; 32],
        buyer_box_pubkey: [0xbc; 32],
        seller: tee_market_api::Seller {
            wallet: seller,
            provider: b"openrouter".to_vec(),
            miner_pubkey: [9; 32],
            tls_spki_sha256: [8; 32],
            prices: tee_market_api::Prices {
                input: 2_000_000,
                cached: 500_000,
                output: 8_000_000,
            },
            context_length: 4_096,
        },
        closing_s: 1_200,
        stream_idle_s: 3_600,
        commission_bp: 50,
        deal_money: 50_000_000,
        handover_backing: 50_000_000,
        covered: None,
        protected: None,
    }
}

fn stream(counter: u64) -> Address {
    let book = k1::book(&shared(), &MODEL, 0);
    k1::stream(
        &book,
        &testing::stream_code().package_id,
        counter,
        &terms(wallet()),
    )
}

fn delivery_body(counter: u64, amount: u128) -> Vec<u8> {
    BoostsPaidArgs {
        stream: stream(counter),
        model_hash: MODEL,
        wallet_key: KEY,
        totals: tee_market_api::EpochTotals {
            epoch: 23,
            input: 1_000,
            cached: 100,
            output: 200,
            amount,
            commission: 7,
            paid_n: 2,
            refused_n: 1,
        },
        provider_id: PROVIDER,
    }
    .to_body()
}

fn at(who: Address, m: u64, body: Vec<u8>, seq: u32, balance: u128) -> Call {
    let mut c = from(who, m, body, NOW);
    c.seq_no = seq;
    c.balance = vec![(2, balance)];
    c
}

/// One stream's work of one small mining epoch, forwarded by the wallet at
/// block `seq`.
fn deliver(s: &[u8], counter: u64, amount: u128, seq: u32) -> (Vec<u8>, MessageOutput) {
    ok(
        s,
        at(
            wallet(),
            method::BOOSTS_PAID,
            delivery_body(counter, amount),
            seq,
            RICH,
        ),
    )
}

fn reply(epoch: u64, portions: u16, nackl: u128) -> Call {
    let mut c = from(
        root(),
        method::BOOSTS_NACKL,
        NacklReply { epoch, portions }.to_body(),
        NOW,
    );
    if nackl > 0 {
        c.value = vec![(NACKL_CURRENCY_ID, nackl)];
    }
    c
}

fn get_reward(s: &[u8], seq: u32) -> (Vec<u8>, MessageOutput) {
    ok(
        s,
        at(wallet(), method::BOOSTS_GET_REWARD, Vec::new(), seq, RICH),
    )
}

fn sent(out: &MessageOutput, m: u64) -> Vec<&OutboundIntent> {
    out.outbound_intents
        .iter()
        .filter(|o| o.method_id == m)
        .collect()
}

fn requests(out: &MessageOutput) -> Vec<TapReward> {
    out.outbound_intents
        .iter()
        .enumerate()
        .filter(|(_, o)| o.method_id == method::ROOT_TAP_REWARD)
        .map(|(index, o)| {
            assert_eq!(o.destination, avm(root()));
            assert_eq!(o.fuel_fee_shells, MINING_FUEL);
            assert_eq!(o.extra[0].amount, ROOT_REPLY, "funds the NACKL route");
            assert!(out.callback_intents.iter().any(|c| {
                c.outbound_index == index as u32 && c.handler_method_id == method::ROOT_TAP_REWARD
            }));
            TapReward::from_body(&o.body).unwrap()
        })
        .collect()
}

fn amounts(taps: &[Work]) -> Vec<(u8, u128)> {
    taps.iter().map(|w| (w.level, w.amount)).collect()
}

#[test]
fn only_the_wallet_signals_and_delivers_and_only_the_root_pays() {
    let s = fresh();
    for m in [
        method::BOOSTS_COUNTS,
        method::BOOSTS_WITHDRAW,
        method::BOOSTS_GET_REWARD,
    ] {
        assert_eq!(
            refused(&s, from(a(9), m, Vec::new(), NOW)),
            status::UNAUTHORIZED
        );
        assert_eq!(
            refused(&s, from(root(), m, Vec::new(), NOW)),
            status::UNAUTHORIZED
        );
    }
    let mut c = reply(1_000, 1, 5);
    c.from = Caller::Internal(avm(wallet()));
    assert_eq!(refused(&s, c), status::UNAUTHORIZED);
    assert_eq!(
        refused(&s, from(wallet(), method::BOOSTS_COUNTS, vec![1], NOW)),
        status::MALFORMED
    );
    assert_eq!(
        refused(
            &s,
            from(
                wallet(),
                method::BOOSTS_COUNTS,
                [counts(1, 0), vec![0]].concat(),
                NOW
            )
        ),
        status::MALFORMED
    );
    // Owner decision 23.11: a delivery is taken only from this Boosts' own
    // wallet, which authenticated the stream and paid the rent; the stream
    // itself, another stream, the root or a stranger cannot deliver.
    let good = delivery_body(1, 5);
    let other = k1::wallet(&shared(), &[8; 32]);
    for who in [stream(1), stream(2), root(), a(9), other] {
        assert_eq!(
            refused(&s, at(who, method::BOOSTS_PAID, good.clone(), 10, RICH)),
            status::UNAUTHORIZED
        );
    }
    assert_eq!(
        refused(
            &s,
            at(wallet(), method::BOOSTS_PAID, delivery_body(1, 0), 10, RICH)
        ),
        status::MALFORMED
    );
}

#[test]
fn the_legacy_report_and_claim_path_is_gone() {
    let (s, _) = deliver(&fresh(), 1, 1, 10);
    for name in ["boosts.report", "boosts.reported", "boosts.claim"] {
        let id = u64::from_le_bytes(
            tee_market_api::blake3::hash(name.as_bytes())[..8]
                .try_into()
                .unwrap(),
        );
        for (who, code) in [
            (wallet(), status::MALFORMED),
            (root(), status::UNAUTHORIZED),
        ] {
            assert_eq!(
                refused(&s, at(who, id, (0u64, [7u8; 32]).to_bytes(), 9_000, RICH)),
                code,
                "{name}"
            );
        }
    }
}

#[test]
fn each_delivery_is_a_separate_portion_tapped_at_once() {
    let s = fresh();
    let (s, out) = deliver(&s, 1, 70, 2_100);
    assert_eq!(names(&out), [event::KEY, event::SYNCED, event::PAID]);
    let paid = &out.event_intents[2];
    // The only topic is the Boosts itself; the stream is a field.
    assert_eq!(paid.topics.len(), 1);
    assert!(out.event_intents.iter().all(|e| e.topics == paid.topics));
    assert_eq!(
        testing::fields(paid)
            .into_iter()
            .find(|f| f.0 == "stream")
            .map(|f| f.1.len()),
        Some(64)
    );
    for (f, v) in [
        ("amount", 70),
        ("mining_epoch", 23),
        ("input", 1_000),
        ("cached", 100),
        ("output", 200),
        ("commission", 7),
        ("paid_n", 2),
        ("refused_n", 1),
    ] {
        assert_eq!(testing::field(paid, f), Some(v), "{f}");
    }
    assert_eq!(testing::field(paid, "epoch"), None);
    assert_eq!(testing::field(paid, "level"), None);
    let taps = sent(&out, method::ROOT_GET_TAP);
    assert_eq!(taps.len(), 1);
    assert_eq!(taps[0].destination, avm(root()));
    assert_eq!(taps[0].fuel_fee_shells, MINING_FUEL);
    // TVM getTap: work, epoch_start = seq - seq mod 1000, current level.
    assert_eq!(
        TapInput::from_body(&taps[0].body).unwrap(),
        TapInput {
            amount: 70,
            epoch: 2_000,
            level: 0,
            wallet_key: KEY,
            provider: PROVIDER,
            code: [8; 32],
        }
    );
    // The first message to the root counts this account into level 0.
    let joined = sent(&out, method::ROOT_LEVEL_TRANSITION);
    assert_eq!(
        LevelUpdate::from_body(&joined[0].body).unwrap(),
        LevelUpdate {
            unlocked: 0,
            wallet_key: KEY,
            join: true,
            old_level: 0,
            new_level: 0,
            imported: 0,
        }
    );
    assert_eq!(state(&s).wallet_key, Some(KEY));
    // Another deal's stream, same epoch: a separate portion.
    let (s, out) = deliver(&s, 2, 30, 2_999);
    assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
    let (s, _) = signal(&s, OFFER_ON, NOW, None);
    let (s, out) = {
        let mut c = at(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(0, 0, u64::from(NOW), u64::from(NOW + 2_501)),
            2_100,
            RICH,
        );
        c.time = NOW + 2_501;
        ok(&s, c)
    };
    assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
    let (s, out) = purchase(&s, 2, NOW + 2_501, 2_100);
    let moved = sent(&out, method::ROOT_LEVEL_TRANSITION);
    let m = LevelUpdate::from_body(&moved[0].body).unwrap();
    assert_eq!((m.join, m.old_level, m.new_level), (false, 0, 2));
    let (s, _) = deliver(&s, 1, 5, 2_100);
    let st = state(&s);
    assert_eq!(st.epoch_start, 2_000);
    assert_eq!(amounts(&st.taps), [(0, 70), (0, 30), (2, 5)]);
    assert!(st.old_taps.is_empty());
}

#[test]
fn a_finished_epoch_is_requested_automatically_and_deleted_at_once() {
    let s = fresh();
    let (s, _) = deliver(&s, 1, 3, 1_100);
    let (s, _) = deliver(&s, 2, 5, 1_900);
    // The first action of epoch 2000 shifts epoch 1000 into the previous
    // slot; it is not finished yet (TVM: `_epochStartOld + 1000 < current`).
    let (s, out) = deliver(&s, 1, 4, 2_100);
    assert!(requests(&out).is_empty());
    let st = state(&s);
    assert_eq!((st.epoch_start_old, st.epoch_start), (1_000, 2_000));
    assert_eq!(amounts(&st.old_taps), [(0, 3), (0, 5)]);
    assert_eq!(amounts(&st.taps), [(0, 4)]);
    // Any later action in epoch 3000 sends it, here an offer signal: fire and
    // forget, the portions are gone before any answer.
    let (s, out) = ok(
        &s,
        at(
            wallet(),
            method::BOOSTS_COUNTS,
            counted(&s, OFFER_ON),
            3_000,
            RICH,
        ),
    );
    let r = requests(&out);
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].epoch, r[0].wallet_key), (1_000, KEY));
    assert_eq!(
        r[0].portions
            .iter()
            .map(|p| (p.epoch, p.level, p.amount))
            .collect::<Vec<_>>(),
        [(1_000, 0, 3), (1_000, 0, 5)]
    );
    let claim = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::CLAIM)
        .unwrap();
    assert_eq!(testing::field(claim, "amount"), Some(8));
    assert_eq!(testing::field(claim, "portions"), Some(2));
    let st = state(&s);
    assert_eq!((st.epoch_start_old, st.epoch_start), (2_000, 3_000));
    assert_eq!(amounts(&st.old_taps), [(0, 4)]);
    assert!(st.taps.is_empty());
    // Nothing can send epoch 1000 again: not the owner, not a delivery, not
    // the root's NACKL.
    let (s, out) = get_reward(&s, 3_500);
    assert!(requests(&out).is_empty());
    let (s, out) = deliver(&s, 1, 1, 3_999);
    assert!(requests(&out).is_empty());
    let (s, out) = ok(&s, reply(1_000, 2, 900));
    assert!(requests(&out).is_empty());
    assert_eq!(state(&s).locked, 900);
    // Epoch 2000 goes on the first action of epoch 4000 (the owner's
    // harmless TVM `getReward`), exactly once.
    let (s, out) = get_reward(&s, 4_000);
    let r = requests(&out);
    assert_eq!((r.len(), r[0].epoch), (1, 2_000));
    let (_, out) = get_reward(&s, 4_001);
    assert!(requests(&out).is_empty());
}

#[test]
fn a_long_pause_sends_the_old_epoch_once_and_drops_nothing() {
    let (s, _) = deliver(&fresh(), 1, 3, 1_100);
    // Many epochs later: the current work shifts and is requested in the
    // same call (TVM `_updateEpoch` then `_sendTapReward`).
    let (s, out) = deliver(&s, 1, 9, 9_500);
    let r = requests(&out);
    assert_eq!((r.len(), r[0].epoch, r[0].portions.len()), (1, 1_000, 1));
    let st = state(&s);
    assert_eq!((st.epoch_start_old, st.epoch_start), (1_000, 9_000));
    assert!(st.old_taps.is_empty());
    assert_eq!(amounts(&st.taps), [(0, 9)]);
    assert!(!names(&out).contains(&event::DROPPED));
}

#[test]
fn the_root_pays_in_nackl_that_is_locked() {
    let (s, out) = ok(&fresh(), reply(1_000, 3, 777));
    assert_eq!(state(&s).locked, 777);
    let e = &out.event_intents[0];
    assert_eq!(e.event_name, event::NACKL);
    assert_eq!(testing::field(e, "portions"), Some(3));
    let mut c = reply(1_000, 3, 1);
    c.value.push((2, 1));
    assert_eq!(refused(&s, c), status::MALFORMED);
}

#[test]
fn without_shell_for_a_route_the_portion_or_the_request_is_dropped() {
    let s = fresh();
    let (s, _) = signal(&s, OFFER_ON, NOW, None);
    let (s, out) = signal(&s, OFFER_OFF, NOW + 3_000, Some(NOW));
    assert!(
        out.outbound_intents
            .iter()
            .all(|o| o.method_id == method::ROOT_IDLE),
        "no key yet"
    );
    assert_eq!((state(&s).level, state(&s).root_level), (0, None));
    let (s, out) = ok(
        &s,
        at(wallet(), method::BOOSTS_PAID, delivery_body(1, 1), 10, 0),
    );
    assert!(out.outbound_intents.is_empty());
    assert_eq!(names(&out), [event::KEY, event::DROPPED]);
    let d = &out.event_intents[1];
    assert_eq!(testing::field(d, "reason"), Some(dropped::NO_ROUTE.into()));
    assert!(state(&s).taps.is_empty());
    let (s, out) = ok(
        &s,
        at(
            wallet(),
            method::BOOSTS_COUNTS,
            counted(&s, DEAL_ON),
            10,
            RICH,
        ),
    );
    let m = LevelUpdate::from_body(&sent(&out, method::ROOT_LEVEL_TRANSITION)[0].body).unwrap();
    assert_eq!((m.join, m.old_level, m.new_level), (true, 0, 0));
    // A finished epoch that cannot be requested is reported and deleted.
    let (s, _) = deliver(&s, 1, 6, 1_100);
    let (s, out) = ok(
        &s,
        at(
            wallet(),
            method::BOOSTS_GET_REWARD,
            Vec::new(),
            3_000,
            BOOSTS_ROUTE + ROOT_REPLY,
        ),
    );
    assert!(requests(&out).is_empty());
    let d = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::DROPPED)
        .unwrap();
    assert_eq!(testing::field(d, "reason"), Some(dropped::NO_ROUTE.into()));
    assert_eq!(testing::field(d, "amount"), Some(6));
    assert_eq!(state(&s).portions(), 0);
}

#[test]
fn reward_claim_refusals_are_observable_without_reopening_the_claim() {
    let (raw, _) = deliver(&fresh(), 1, 6, 1_100);
    let (raw, claimed) = ok(
        &raw,
        at(
            wallet(),
            method::BOOSTS_GET_REWARD,
            Vec::new(),
            3_000,
            (BOOSTS_ROUTE + ROOT_REPLY) + CALLBACK_FEE,
        ),
    );
    assert_eq!(requests(&claimed).len(), 1);
    assert_eq!(state(&raw).portions(), 0);
    for (from, code, cause) in [
        (root(), status::NOT_COVERED, me()),
        (root(), 0, me()),
        (wallet(), status::NOT_COVERED, me()),
        (root(), status::NOT_COVERED, wallet()),
    ] {
        let mut c = at(from, method::ROOT_TAP_REWARD, Vec::new(), 3_001, RICH);
        c.body.clear();
        c.callback = Some(CallbackHeader {
            cause_msg_hash: [1; 32],
            cause_address: avm(cause),
            status_code: code,
        });
        c.mode = StateOutputMode::DataPatchList;
        let out = testing::call::<Boosts>(&raw, c);
        assert_eq!(testing::applied(&raw, &out), raw);
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
        if from == root() && code != 0 && cause == me() {
            assert_eq!(names(&out), ["tee.call.failed"]);
            let event = &out.event_intents[0];
            assert_eq!(testing::event_size(event), 172);
            assert_eq!(event.topics, [me().0.to_vec()]);
            assert_eq!(
                testing::field(event, "nonce"),
                Some(method::ROOT_TAP_REWARD.into())
            );
            assert_eq!(testing::field(event, "status"), Some(code.into()));
            assert_eq!(testing::fields(event)[2].1, root().0);
        } else {
            assert!(out.event_intents.is_empty());
        }
    }
}

#[test]
fn an_epoch_holds_the_bounded_portion_count_and_reports_a_full_drop() {
    let mut st = state(&fresh());
    st.wallet_key = Some(KEY);
    st.root_level = Some(0);
    st.epoch_start = 9_000;
    st.epoch_start_old = 8_000;
    let full = vec![
        Work {
            level: 3,
            amount: u128::MAX,
            provider: PROVIDER,
        };
        MAX_EPOCH_PORTIONS
    ];
    st.taps = full.clone();
    st.old_taps = full;
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    assert_eq!(
        raw.len(),
        287 - 37 + 64 + 1 + 4 + 1 + 2 * 49 * MAX_EPOCH_PORTIONS + 8,
        "the largest state stays far below the arena"
    );
    let mut c = at(
        wallet(),
        method::BOOSTS_PAID,
        delivery_body(1, 1),
        9_500,
        RICH,
    );
    c.mode = StateOutputMode::DataPatchList;
    let out = testing::call::<Boosts>(&raw, c);
    assert_eq!(out.status_code, 0);
    assert!(out.outbound_intents.is_empty());
    assert_eq!(names(&out), [event::DROPPED]);
    assert_eq!(
        testing::field(&out.event_intents[0], "reason"),
        Some(dropped::FULL.into())
    );
    // A full epoch is requested in one message within the body limit.
    let mut c = at(
        wallet(),
        method::BOOSTS_GET_REWARD,
        Vec::new(),
        10_000,
        RICH,
    );
    c.mode = StateOutputMode::DataPatchList;
    let out = testing::call::<Boosts>(&raw, c);
    let raw = testing::applied(&raw, &out);
    let r = requests(&out);
    assert_eq!(r[0].portions.len(), MAX_EPOCH_PORTIONS);
    assert!(sent(&out, method::ROOT_TAP_REWARD)[0].body.len() < 65_536);
    assert_eq!(state(&raw).portions(), MAX_EPOCH_PORTIONS);
    let mut over = raw.clone();
    let at_len = raw.len() - 8 - 69 - 2 - 49 * MAX_EPOCH_PORTIONS - 2;
    over[at_len..at_len + 2].copy_from_slice(&((MAX_EPOCH_PORTIONS + 1) as u16).to_le_bytes());
    assert!(BoostsState::from_bytes(&over[1..]).is_err());
    // Sustained load never holds more than two epochs.
    let mut s = fresh();
    for e in 1..20u32 {
        for k in 0..50 {
            s = deliver(&s, 1, 1, e * 1_000 + k).0;
        }
        assert!(state(&s).portions() <= 100);
    }
}

#[test]
fn the_fixed_state_fits_the_rent_bound() {
    let mut st = state(&fresh());
    st.generation = u32::MAX;
    st.wallet_key = Some([7; 32]);
    st.root_level = Some(1);
    st.commit = Some(TryCommit {
        hash: [1; 32],
        level: 1,
        block: 1,
    });
    st.failure = Some(FailedAttempt {
        generation: 0,
        receipt: PurchaseReceipt {
            before: 72,
            balance: 1,
            price: 1,
        },
        reset: 72,
    });
    st.pending_votes.push(PendingVote {
        callback_id: 1,
        record: VoteRecord {
            id: 1,
            proposal: root(),
            choice: CHOICE_YES,
            locked: 1,
            free: 0,
        },
        reclaim: false,
    });
    // Both epochs hold work recorded by one code, which is kept with it.
    st.taps = vec![Work::default()];
    st.old_taps = vec![Work::default()];
    st.taps_code = [8; 32];
    st.old_taps_code = [9; 32];
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    assert_eq!(
        raw.len() as u128 + 113
            - (VoteRecord::BYTES as u128 + 1 + 8)
            - 2 * tee_market_api::BOOSTS_PORTION_BYTES,
        tee_market_api::BOOSTS_RENT_BYTES
    );
    st.taps.push(Work::default());
    let mut more = vec![ROLE_BOOSTS];
    st.encode(&mut more);
    assert_eq!(
        (more.len() - raw.len()) as u128,
        tee_market_api::BOOSTS_PORTION_BYTES
    );
}

#[test]
fn withdrawal_returns_only_nackl_and_keeps_shell_except_actual_reset_costs() {
    let s = fresh();
    let (s, _) = signal(&s, OFFER_ON, NOW, None);
    let (s, _) = signal(&s, OFFER_OFF, NOW + 3_000, Some(NOW));
    let (s, _) = purchase(&s, 2, NOW + 3_000, 10);
    let (s, _) = deliver(&s, 1, 1, 10);
    assert_eq!(state(&s).root_level, Some(2));
    let (s, _) = ok(&s, reply(0, 1, 900));
    let before = state(&s);
    assert_eq!((before.level, before.balance, before.locked), (2, 500, 900));
    // One nonempty epoch keeps exactly one already funded reward request.
    let claim_funding = BOOSTS_ROUTE + CALLBACK_FEE + ROOT_REPLY;
    let balance = claim_funding + 5 * BOOSTS_ROUTE + ROOT_FEE;
    let (s, out) = ok(
        &s,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 11, balance),
    );
    let after = state(&s);
    assert_eq!((after.level, after.balance, after.locked), (0, 500, 0));
    assert_eq!(after.root_level, Some(0));
    assert_eq!(after.generation, before.generation + 1);
    let m = LevelUpdate::from_body(&sent(&out, method::ROOT_LEVEL_TRANSITION)[0].body).unwrap();
    assert_eq!((m.join, m.old_level, m.new_level), (false, 2, 0));
    let o = sent(&out, method::RECEIVE)[0];
    assert_eq!(o.destination, avm(wallet()));
    let back: Vec<_> = o.extra.iter().map(|c| (c.currency_id, c.amount)).collect();
    // All SHELL stays except the actual root reset; the owner gets only NACKL.
    assert_eq!(back, [(NACKL_CURRENCY_ID, 900)]);
    let shell_debit: u128 = out
        .outbound_intents
        .iter()
        .map(|m| {
            m.extra
                .iter()
                .filter(|v| v.currency_id == SHELL_CURRENCY_ID)
                .map(|v| v.amount)
                .sum::<u128>()
                + if m.destination.dapp_id == avm(wallet()).dapp_id {
                    0
                } else {
                    BOOSTS_ROUTE
                }
        })
        .sum();
    assert_eq!(shell_debit, BOOSTS_ROUTE + ROOT_FEE);
    assert_eq!(balance - shell_debit, claim_funding + 4 * BOOSTS_ROUTE);
    assert!(out.callback_intents.is_empty());
    let w = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::WITHDRAWN)
        .unwrap();
    assert_eq!(testing::field(w, "level_before"), Some(2));
    assert_eq!(testing::field(w, "shell"), Some(0));
    let (s, out) = ok(
        &s,
        at(
            wallet(),
            method::BOOSTS_WITHDRAW,
            Vec::new(),
            12,
            claim_funding,
        ),
    );
    assert!(out.outbound_intents.is_empty());
    assert_eq!(state(&s).locked, 0);
    assert_eq!(state(&s).generation, before.generation + 2);
}

#[test]
fn every_event_has_sorted_fields_within_500_bytes() {
    let s = fresh();
    let (s, a1) = signal(&s, OFFER_ON, NOW, None);
    let (s, a2) = signal(&s, OFFER_OFF, NOW + 20_000, Some(NOW));
    let mut big = BoostsPaidArgs::from_body(&delivery_body(1, u128::MAX)).unwrap();
    big.totals.input = u64::MAX;
    big.totals.cached = u64::MAX;
    big.totals.output = u64::MAX;
    big.totals.commission = u128::MAX;
    big.totals.epoch = u32::MAX;
    let (s, a3) = ok(
        &s,
        at(wallet(), method::BOOSTS_PAID, big.to_body(), 10, RICH),
    );
    let paid = a3
        .event_intents
        .iter()
        .find(|e| e.event_name == event::PAID)
        .unwrap();
    assert_eq!(
        paid.fields_binary,
        common::event_fields(&[
            ("amount", EventValue::U128(u128::MAX)),
            ("cached", EventValue::U64(u64::MAX)),
            ("commission", EventValue::U128(u128::MAX)),
            ("input", EventValue::U64(u64::MAX)),
            ("mining_epoch", EventValue::U64(u32::MAX.into())),
            ("model_hash", EventValue::Data(big.model_hash.to_vec())),
            ("output", EventValue::U64(u64::MAX)),
            ("paid_n", EventValue::U64(big.totals.paid_n.into())),
            ("refused_n", EventValue::U64(big.totals.refused_n.into())),
            ("stream", EventValue::Address(avm(big.stream))),
        ])
    );
    let (s, a4) = get_reward(&s, 2_000);
    let (s, a5) = ok(&s, reply(0, 1, u128::MAX));
    let (_, a6) = ok(
        &s,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 2_001, RICH),
    );
    let (_, a7) = ok(
        &s,
        at(wallet(), method::BOOSTS_PAID, delivery_body(1, 1), 3_000, 0),
    );
    let created = deploy_by(Caller::Internal(avm(wallet())));
    for out in [&created, &a1, &a2, &a3, &a4, &a5, &a6, &a7] {
        for e in &out.event_intents {
            let f: Vec<_> = testing::fields(e).into_iter().map(|(n, _)| n).collect();
            let mut sorted = f.clone();
            sorted.sort();
            assert_eq!(f, sorted, "{}", e.event_name);
            assert!(testing::event_size(e) <= 500, "{}", e.event_name);
        }
    }
    assert!(names(&a3).contains(&event::PAID));
    assert!(names(&a7).contains(&event::DROPPED));
}

#[test]
fn steady_deliveries_hold_at_most_three_portions() {
    // One delivery per 300 s mining epoch, 900 blocks apart: a portion lives
    // in its own epoch and the next, so the Boosts holds at most three, and
    // the wallet's rent counts only those epochs (review 23.11).
    let mut s = fresh();
    let mut max = 0;
    for i in 0..288u32 {
        let (next, _) = deliver(&s, 1, 5, 5 + 900 * i);
        s = next;
        max = max.max(state(&s).portions());
    }
    assert_eq!(max, 3);
}

fn buy_call(levels: u8, time: u32, seq: u32) -> Call {
    buy_at(0, levels, time, seq)
}

fn buy_at(expected_level: u8, levels: u8, time: u32, seq: u32) -> Call {
    buy_generation(0, expected_level, levels, time, seq)
}

fn buy_generation(
    expected_generation: u32,
    expected_level: u8,
    levels: u8,
    time: u32,
    seq: u32,
) -> Call {
    let mut c = at(
        wallet(),
        method::BOOSTS_BUY,
        tee_market_api::BoostsBuyArgs {
            wallet_key: KEY,
            levels,
            expected_level,
            expected_generation,
        }
        .to_body(),
        seq,
        RICH,
    );
    c.time = time;
    c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_BUY_FUNDING)];
    c
}

fn purchase(s: &[u8], levels: u8, time: u32, seq: u32) -> (Vec<u8>, MessageOutput) {
    let st = state(s);
    let mut current = s.to_vec();
    if st.offers > 0 && st.deals == 0 && u64::from(time) > st.credited_through.max(u64::from(NOW)) {
        current = ok(
            s,
            from(
                wallet(),
                method::BOOSTS_COUNTS,
                earned_counts(
                    st.offers,
                    st.deals,
                    st.credited_through.max(u64::from(NOW)),
                    u64::from(time),
                ),
                time,
            ),
        )
        .0;
    }
    ok(
        &current,
        buy_generation(
            state(&current).generation,
            state(&current).level,
            levels,
            time,
            seq,
        ),
    )
}

fn installed(level: u8, balance: u128) -> Vec<u8> {
    let mut s = state(&fresh());
    s.level = level;
    s.balance = balance;
    s.wallet_key = Some(KEY);
    s.root_level = Some(level);
    let mut raw = vec![ROLE_BOOSTS];
    s.encode(&mut raw);
    raw
}

#[test]
fn buy_requires_the_newest_valid_snapshot_from_each_exact_catalog_key() {
    let s = installed(72, 999_999);
    let c = buy_at(72, 1, NOW, 1);
    let class = series_class(4);
    let seed = initial_series(4).unwrap();
    let snapshot = pack_series(&seed).to_vec();
    let same_account = Address::new([2; 32], catalog().account_id());
    let same_dapp = Address::new(catalog().dapp_id(), [3; 32]);
    for read in [
        (catalog(), class, Vec::new()),
        (same_account, class, vec![(class, snapshot.clone())]),
        (same_dapp, class, vec![(class, snapshot.clone())]),
        (catalog(), class + 1, vec![(class, snapshot.clone())]),
        (catalog(), class, vec![(class + 1, snapshot.clone())]),
        (
            catalog(),
            class,
            vec![(class, snapshot.clone()), (class, vec![0; 239])],
        ),
    ] {
        let out = with_reads(&s, &c, &[read]);
        assert_eq!(out.status_code, status::NOT_READY);
        assert!(out.state_update.is_none());
        assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
    }
    let out = testing::call::<Boosts>(&s, c.clone());
    assert_eq!(out.status_code, status::NOT_READY);

    let mut repriced = seed;
    repriced[0].0 = 17;
    let live = pack_series(&repriced).to_vec();
    let out = with_reads(
        &s,
        &c,
        &[(catalog(), class, vec![(class, snapshot), (class, live)])],
    );
    assert_eq!(out.status_code, 0);
    let bought = testing::state(&out);
    assert_eq!(
        (state(&bought).level, state(&bought).balance),
        (73, 999_982)
    );
    assert_eq!(state(&bought).purchases[0].price, 17);
    let original = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::LEVEL)
        .unwrap();
    repriced[0].0 = 27;
    for replay in [
        testing::call::<Boosts>(&bought, c.clone()),
        with_reads(
            &bought,
            &c,
            &[(
                catalog(),
                class,
                vec![(class, pack_series(&repriced).to_vec())],
            )],
        ),
    ] {
        assert_eq!(replay.status_code, 0);
        assert_eq!(testing::state(&replay), bought);
        assert!(replay.outbound_intents.is_empty());
        assert_eq!(replay.event_intents[0].event_name, event::PURCHASE_REPLAYED);
        assert_eq!(
            replay.event_intents[0].fields_binary,
            original.fields_binary
        );
    }
}

#[test]
fn a_cross_series_buy_uses_both_prices_and_refuses_a_probabilistic_part() {
    let c = buy_at(23, 2, NOW, 1);
    let s = installed(23, 100);
    let (a, b) = (series_class(1), series_class(2));
    let mut first = initial_series(1).unwrap();
    let mut second = initial_series(2).unwrap();
    first[23] = (5, CHANCE_ONE, 0);
    second[0] = (9, 900, 0);
    let read =
        |class, terms: &Series| (catalog(), class, vec![(class, pack_series(terms).to_vec())]);
    for reads in [
        vec![read(a, &first)],
        vec![read(a, &first), read(b, &second)],
    ] {
        let out = with_reads(&s, &c, &reads);
        assert_eq!(out.status_code, status::NOT_READY);
        assert!(out.state_update.is_none());
    }
    second[0].1 = CHANCE_ONE;
    let out = with_reads(&s, &c, &[read(a, &first), read(b, &second)]);
    assert_eq!(out.status_code, 0);
    let bought = state(&testing::state(&out));
    assert_eq!((bought.level, bought.balance), (25, 86));
}

#[test]
fn an_appended_series_does_not_extend_the_purchase_limit() {
    let s = installed(96, 7);
    let c = buy_at(96, 1, NOW, 1);
    let class = series_class(5);
    let series = [(7, CHANCE_ONE, 0); SERIES_LEVELS as usize];
    let out = with_reads(
        &s,
        &c,
        &[(
            catalog(),
            class,
            vec![(class, pack_series(&series).to_vec())],
        )],
    );
    assert_eq!(out.status_code, status::MALFORMED);
    assert!(out.state_update.is_none());
    assert!(out.outbound_intents.is_empty());
}

#[test]
fn series_iv_purchases_are_sequential_and_preserve_global_populations_once() {
    let mut s = installed(72, PRICES[72..].iter().sum());
    let mut root_state = fresh_root();
    root_state.levels[72] = 1;
    let mut first_result = None;
    for before in 72..96 {
        let old_balance = state(&s).balance;
        let request = buy_at(before, 1, NOW, 1);
        let (next, out) = ok(&s, request);
        s = next;
        assert_eq!(state(&s).level, before + 1);
        assert_eq!(state(&s).balance, old_balance - PRICES[usize::from(before)]);
        assert!(state(&s).commit.is_none());
        let transitions = sent(&out, method::ROOT_LEVEL_TRANSITION);
        assert_eq!(transitions.len(), 1);
        let x = transitions[0];
        let root_out = testing::call::<mining_root::MiningRoot>(
            &root_state.to_bytes(),
            paying(
                Call::new(
                    x.destination,
                    Caller::Internal(avm(me())),
                    x.method_id,
                    x.body.clone(),
                    NOW,
                ),
                &x.extra,
            ),
        );
        assert_eq!(root_out.status_code, 0);
        root_state = mining_root::State::from_bytes(&testing::state(&root_out)).unwrap();
        assert_eq!(root_state.levels.iter().sum::<i64>(), 1);
        for (level, count) in root_state.levels.iter().enumerate() {
            assert_eq!(*count, i64::from(level == usize::from(before + 1)));
        }
        let original = out
            .event_intents
            .iter()
            .find(|e| e.event_name == event::LEVEL)
            .unwrap();
        let (same, repeat) = ok(&s, buy_at(before, 1, NOW + 1, 1));
        assert_eq!(same, s);
        assert!(repeat.outbound_intents.is_empty());
        assert_eq!(repeat.event_intents.len(), 1);
        assert_eq!(repeat.event_intents[0].event_name, event::PURCHASE_REPLAYED);
        assert_eq!(
            repeat.event_intents[0].fields_binary,
            original.fields_binary
        );
        assert!(testing::event_size(&repeat.event_intents[0]) <= 500);
        if before == 72 {
            first_result = Some(original.fields_binary.clone());
        }
    }
    assert_eq!((state(&s).level, state(&s).balance), (96, 0));
    assert_eq!(state(&s).purchases.len(), 24);
    // A delayed duplicate of the first purchase still returns its own original
    // balance/result after all later parts have been bought.
    let (same, repeat) = ok(&s, buy_at(72, 1, NOW + 10, 1));
    assert_eq!(same, s);
    assert!(repeat.outbound_intents.is_empty());
    assert_eq!(repeat.event_intents.len(), 1);
    assert_eq!(repeat.event_intents[0].event_name, event::PURCHASE_REPLAYED);
    assert_eq!(repeat.event_intents[0].fields_binary, first_result.unwrap());
    assert_eq!(refused(&s, buy_at(96, 1, NOW, 1)), status::MALFORMED);
}

#[test]
fn series_iv_refuses_skips_and_insufficient_balance_without_a_deduction() {
    let s = installed(72, PRICES[72] - 1);
    assert_eq!(refused(&s, buy_at(72, 1, NOW, 1)), status::NOT_COVERED);
    assert_eq!(state(&s).level, 72);
    assert_eq!(state(&s).balance, PRICES[72] - 1);
    let s = installed(72, u128::MAX);
    assert_eq!(refused(&s, buy_at(72, 2, NOW, 1)), status::MALFORMED);
    assert_eq!(refused(&s, buy_at(73, 1, NOW, 1)), status::MALFORMED);
    assert_eq!(
        refused(&installed(71, u128::MAX), buy_at(71, 2, NOW, 1)),
        status::MALFORMED
    );
    let (_, out) = purchase(&installed(72, PRICES[72]), 1, NOW, 1);
    let level = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::LEVEL)
        .unwrap();
    assert_eq!(testing::field(level, "level_after"), Some(73));
    assert_eq!(testing::field(level, "balance"), Some(0));
}

#[test]
fn the_last_series_iii_level_can_be_bought_exactly() {
    let s = installed(71, PRICES[71]);
    assert_eq!(refused(&s, buy_at(71, 2, NOW, 1)), status::MALFORMED);
    let (bought, _) = ok(&s, buy_at(71, 1, NOW, 1));
    let after = state(&bought);
    assert_eq!((after.level, after.balance), (72, 0));
}

#[test]
fn a_funded_purchase_replays_after_spending_the_entire_boosts_balance() {
    let s = installed(72, PRICES[72]);
    let (bought, first) = purchase(&s, 1, NOW, 1);
    assert_eq!(state(&bought).balance, 0);
    let (unchanged, repeat) = ok(&bought, buy_at(72, 1, NOW + 1, 2));
    assert_eq!(unchanged, bought);
    assert!(repeat.outbound_intents.is_empty());
    assert_eq!(repeat.event_intents[0].event_name, event::PURCHASE_REPLAYED);
    let original = first
        .event_intents
        .iter()
        .find(|e| e.event_name == event::LEVEL)
        .unwrap();
    assert_eq!(
        repeat.event_intents[0].fields_binary,
        original.fields_binary
    );
}

#[test]
fn catalog_state_preserves_levels_balances_and_work() {
    let mut original = state(&installed(72, 123_456));
    original.taps = vec![Work {
        level: 71,
        amount: 12,
        provider: PROVIDER,
    }];
    original.old_taps = vec![Work {
        level: 70,
        amount: 34,
        provider: PROVIDER,
    }];
    let bytes = original.to_bytes();
    let decoded = BoostsState::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, original);
    assert_eq!(decoded.to_bytes(), bytes);
    assert!(decoded.purchases.is_empty());
    // Pre-catalog state belongs to a separately deployed immutable contract.
    let old = &bytes[..bytes.len() - 69];
    assert!(BoostsState::from_bytes(old).is_err());
    let mut old_with_receipt_count = old.to_vec();
    old_with_receipt_count.push(0);
    assert!(BoostsState::from_bytes(&old_with_receipt_count).is_err());
}

#[test]
fn all_series_iv_purchase_receipts_fit_the_wallets_rent_budget() {
    let mut s = state(&installed(96, 0));
    let empty_len = s.to_bytes().len();
    s.purchases = (72..96)
        .map(|before| PurchaseReceipt {
            before,
            balance: 0,
            price: PRICES[usize::from(before)] as u64,
        })
        .collect();
    let raw = s.to_bytes();
    let receipt_bytes = 24 * tee_market_api::BOOSTS_RECEIPT_BYTES as usize;
    assert_eq!(raw.len() - empty_len, receipt_bytes);
    assert_eq!(BoostsState::from_bytes(&raw).unwrap(), s);
    assert_eq!(BoostsState::from_bytes(&raw).unwrap().to_bytes(), raw);
    s.generation = u32::MAX;
    let raw = s.to_bytes();
    assert_eq!(raw.len() - empty_len, receipt_bytes);
    assert_eq!(BoostsState::from_bytes(&raw).unwrap(), s);
}

#[test]
fn withdrawal_starts_a_new_installation_path_with_buyable_series_iv() {
    let s = installed(72, 2 * PRICES[72] + 14_410_000);
    let old_request = buy_generation(0, 72, 1, NOW, 1);
    let (s, _) = ok(&s, old_request);
    assert_eq!(state(&s).purchases.len(), 1);
    let (s, _) = ok(
        &s,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1, RICH),
    );
    assert_eq!(state(&s).level, 0);
    assert_eq!(state(&s).generation, 1);
    assert!(state(&s).purchases.is_empty());
    // A generation remains stored even when there are no receipts.
    assert_eq!(BoostsState::from_bytes(&s[1..]).unwrap().to_bytes(), s[1..]);
    let (s, _) = purchase(&s, 72, NOW, 1);
    assert_eq!(state(&s).level, 72);
    assert_eq!(
        refused(&s, buy_generation(0, 72, 1, NOW, 1)),
        status::MALFORMED
    );
    let (s, out) = purchase(&s, 1, NOW, 1);
    assert_eq!((state(&s).level, state(&s).balance), (73, 0));
    assert_eq!(sent(&out, method::ROOT_LEVEL_TRANSITION).len(), 1);
    // Validate the generation before looking up an otherwise matching receipt.
    assert_eq!(
        refused(&s, buy_generation(0, 72, 1, NOW, 1)),
        status::MALFORMED
    );
    let (same, replay) = ok(&s, buy_generation(1, 72, 1, NOW + 1, 1));
    assert_eq!(same, s);
    assert!(replay.outbound_intents.is_empty());
    let original = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::LEVEL)
        .unwrap();
    assert_eq!(replay.event_intents.len(), 1);
    assert_eq!(replay.event_intents[0].event_name, event::PURCHASE_REPLAYED);
    assert_eq!(
        replay.event_intents[0].fields_binary,
        original.fields_binary
    );
}

#[test]
fn generation_overflow_refuses_withdrawal_without_any_effect() {
    let mut original = state(&installed(73, 123));
    original.generation = u32::MAX;
    original.locked = 456;
    original.purchases.push(PurchaseReceipt {
        before: 72,
        balance: 123,
        price: 42,
    });
    let mut s = vec![ROLE_BOOSTS];
    original.encode(&mut s);
    assert_eq!(
        refused(
            &s,
            at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1, RICH)
        ),
        status::FULL
    );
    assert_eq!(state(&s), original);
}

#[test]
fn generation_suffix_roundtrips_and_refuses_partial_counters() {
    let original = state(&installed(72, 123));
    let base = original.to_bytes();
    assert_eq!(BoostsState::from_bytes(&base).unwrap().generation, 0);
    let mut generated = original.clone();
    generated.generation = 1;
    let bytes = generated.to_bytes();
    let generation_start = base.len() - 13;
    assert_eq!(&bytes[..generation_start], &base[..generation_start]);
    assert_eq!(
        &bytes[generation_start..generation_start + 5],
        &[1, 0, 0, 0, 0]
    );
    assert_eq!(BoostsState::from_bytes(&bytes).unwrap(), generated);
    for count_bytes in 0..5 {
        assert!(BoostsState::from_bytes(&bytes[..generation_start + count_bytes]).is_err());
    }
    for count_bytes in 1..8 {
        assert!(BoostsState::from_bytes(&bytes[..generation_start + 5 + count_bytes]).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(BoostsState::from_bytes(&trailing).is_err());
}

#[test]
fn purchase_is_atomic_and_requires_attached_shell_even_on_a_rich_account() {
    let (s, _) = signal(&fresh(), OFFER_ON, NOW, None);
    let time = NOW + 3000;
    assert_eq!(refused(&s, buy_call(1, time, 1)), status::NOT_COVERED);
    let (s, _) = signal(&s, OFFER_OFF, time, Some(NOW));
    for amount in [0, BOOSTS_ROUTE - 1, tee_market_api::BOOSTS_BUY_FUNDING - 1] {
        let mut c = buy_call(2, time, 1);
        c.value = vec![(SHELL_CURRENCY_ID, amount)];
        assert_eq!(refused(&s, c), status::NOT_COVERED);
    }
    assert_eq!(refused(&s, buy_call(3, time, 1)), status::NOT_COVERED);
    for n in [0, MAX_LEVEL + 1, u8::MAX] {
        assert_eq!(refused(&s, buy_call(n, time, 1)), status::MALFORMED);
    }
    let mut stranger = buy_call(1, time, 1);
    stranger.from = Caller::Internal(avm(a(9)));
    assert_eq!(refused(&s, stranger), status::UNAUTHORIZED);
    let (s, out) = purchase(&s, 2, time, 1);
    assert_eq!(
        (state(&s).level, state(&s).balance, state(&s).deals),
        (2, 500, 0)
    );
    assert_eq!(state(&s).wallet_key, Some(KEY));
    assert_eq!(state(&s).root_level, Some(2));
    let o = sent(&out, method::ROOT_LEVEL_TRANSITION);
    assert_eq!(o.len(), 1);
    assert_eq!(o[0].fuel_fee_shells + common::DELIVERY_FEE, BOOSTS_ROUTE);
    let x = LevelUpdate::from_body(&o[0].body).unwrap();
    assert_eq!((x.join, x.old_level, x.new_level), (true, 0, 2));
    for e in &out.event_intents {
        assert!(testing::event_size(e) <= 500);
    }
}

#[test]
fn an_unfunded_withdrawal_refuses_without_reset_or_deferred_transition() {
    let (s, _) = signal(&fresh(), OFFER_ON, NOW, None);
    let (s, _) = purchase(&s, 2, NOW + 3000, 1);
    assert_eq!(
        refused(&s, at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1, 0)),
        status::NOT_COVERED
    );
    assert_eq!((state(&s).level, state(&s).root_level), (2, Some(2)));
    let (s, out) = ok(
        &s,
        at(
            wallet(),
            method::BOOSTS_WITHDRAW,
            Vec::new(),
            1,
            BOOSTS_ROUTE + ROOT_FEE,
        ),
    );
    let x = LevelUpdate::from_body(&sent(&out, method::ROOT_LEVEL_TRANSITION)[0].body).unwrap();
    assert_eq!((x.join, x.old_level, x.new_level), (false, 2, 0));
    let (_, out) = get_reward(&s, 1);
    assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
}

#[test]
fn purchase_uses_existing_work_funding_for_finished_epoch_rewards() {
    let (s, _) = signal(&fresh(), OFFER_ON, NOW, None);
    let (s, _) = deliver(&s, 1, 6, 1100);
    let (s, _) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(1, 0, u64::from(NOW), u64::from(NOW + 3000)),
            NOW + 3000,
        ),
    );
    let c = buy_call(1, NOW + 3000, 3000);
    let (s, out) = ok(&s, c);
    assert_eq!(requests(&out).len(), 1);
    assert_eq!(sent(&out, method::ROOT_LEVEL_TRANSITION).len(), 1);
    assert_eq!(state(&s).portions(), 0);
    assert!(!names(&out).contains(&event::DROPPED));
}

#[test]
fn wallet_to_boosts_to_root_counts_a_buyer_without_any_deal_and_changes_b() {
    use tee_market_api::{Amount, SendArgs};
    let deployed = testing::init::<wallet::Wallet>(Call::new(
        avm(wallet()),
        Caller::External(KEY),
        0,
        envelope(
            shared().ids.packages.wallet,
            shared().gosh,
            &KEY,
            &k1::shared_init(&shared()),
        ),
        NOW,
    ));
    assert_eq!(deployed.status_code, 0);
    let mut w = testing::state(&deployed);
    let mut r = fresh_root().to_bytes();
    let (s, _) = signal(&fresh(), OFFER_ON, NOW, None);
    let mut s = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(1, 0, u64::from(NOW), u64::from(NOW + 3000)),
            NOW + 3000,
        ),
    )
    .0;
    let before_b = mining_root::coefficients(&[0; tee_market_api::MAMABOARD_LEVELS]);
    for (nonce, levels, expected) in [(1, 1, 1), (2, 1, 2)] {
        let send = SendArgs {
            to: me(),
            method: method::BOOSTS_BUY,
            value: vec![Amount {
                currency_id: SHELL_CURRENCY_ID,
                amount: tee_market_api::BOOSTS_BUY_FUNDING,
            }],
            fuel: 0,
            body: tee_market_api::BoostsBuyArgs {
                wallet_key: [0xff; 32],
                levels,
                expected_level: state(&s).level,
                expected_generation: state(&s).generation,
            }
            .to_body(),
        };
        let mut c = Call::new(
            avm(wallet()),
            Caller::External(KEY),
            method::WALLET_SEND,
            send.to_body(),
            NOW + 3000,
        );
        c.nonce = nonce;
        c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
        let out = testing::call::<wallet::Wallet>(&w, c);
        assert_eq!(out.status_code, 0);
        w = testing::state(&out);
        let buy = sent(&out, method::BOOSTS_BUY)[0];
        assert_eq!(buy.fuel_fee_shells, MINING_FUEL);
        assert_eq!(
            tee_market_api::BoostsBuyArgs::from_body(&buy.body)
                .unwrap()
                .wallet_key,
            KEY
        );
        let mut c = from(wallet(), method::BOOSTS_BUY, buy.body.clone(), NOW + 3000);
        c.value = buy
            .extra
            .iter()
            .map(|a| (a.currency_id, a.amount))
            .collect();
        c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
        let (next, out) = ok(&s, c);
        s = next;
        assert_eq!(state(&s).level, expected);
        assert_eq!(state(&s).deals, 0);
        assert_eq!(state(&s).portions(), 0);
        let x = sent(&out, method::ROOT_LEVEL_TRANSITION)[0];
        let out = testing::call::<mining_root::MiningRoot>(
            &r,
            paying(
                Call::new(
                    x.destination,
                    Caller::Internal(avm(me())),
                    x.method_id,
                    x.body.clone(),
                    NOW + 3000,
                ),
                &x.extra,
            ),
        );
        assert_eq!(out.status_code, 0);
        r = testing::state(&out);
        let root = mining_root::State::from_bytes(&r).unwrap();
        assert_eq!(root.levels.iter().sum::<i64>(), 1);
        assert_eq!(root.levels[usize::from(expected)], 1);
        assert_ne!(mining_root::coefficients(&root.levels), before_b);
        let changes: Vec<_> = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == tee_market_api::event::ROOT_COUNTS)
            .collect();
        assert_eq!(changes.len(), if nonce == 1 { 1 } else { 2 });
        for e in changes {
            let level = testing::field(e, "level").unwrap() as usize;
            assert_eq!(testing::field(e, "count"), Some(root.levels[level] as u128));
            assert_eq!(testing::field(e, "negative"), Some(0));
            assert!(testing::event_size(e) <= 500);
        }
    }
}

#[test]
fn a_refused_withdrawal_preserves_the_next_purchases_original_level() {
    let (s, _) = signal(&fresh(), OFFER_ON, NOW, None);
    let (s, _) = purchase(&s, 2, NOW + 5000, 1);
    assert_eq!(
        refused(&s, at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1, 0)),
        status::NOT_COVERED
    );
    let (_, out) = purchase(&s, 1, NOW + 20_000, 1);
    let m = sent(&out, method::ROOT_LEVEL_TRANSITION);
    assert_eq!(m.len(), 1);
    let x = LevelUpdate::from_body(&m[0].body).unwrap();
    assert_eq!((x.join, x.old_level, x.new_level), (false, 2, 3));
}

#[test]
fn a_purchase_uses_prepaid_funding_for_both_real_finished_epoch_requests() {
    let (s, _) = signal(&fresh(), OFFER_ON, NOW, None);
    let (s, _) = deliver(&s, 1, 6, 1100);
    let (s, _) = deliver(&s, 1, 7, 2100);
    let (_, out) = purchase(&s, 1, NOW + 3000, 4000);
    assert_eq!(requests(&out).len(), 2);
    assert_eq!(sent(&out, method::ROOT_LEVEL_TRANSITION).len(), 1);
    assert!(!names(&out).contains(&event::DROPPED));
    let shell_debit: u128 = out
        .outbound_intents
        .iter()
        .map(|o| {
            o.fuel_fee_shells
                + common::DELIVERY_FEE
                + o.extra
                    .iter()
                    .filter(|a| a.currency_id == SHELL_CURRENCY_ID)
                    .map(|a| a.amount)
                    .sum::<u128>()
        })
        .sum();
    // Work delivery prepaid the real reward requests; the purchase adds
    // only its own level transition funding.
    assert_eq!(
        shell_debit,
        BOOSTS_ROUTE + ROOT_FEE + 2 * (BOOSTS_ROUTE + ROOT_REPLY)
    );
}

#[test]
fn sales_and_no_sales_owner_claims_receive_a_forwarded_mint() {
    for sales in [true, false] {
        let (s, _) = signal(&fresh(), OFFER_ON, NOW, None);
        let (s, _) = purchase(&s, 2, NOW + 3000, 1000);
        let mut root_state = fresh_root();
        // Another account's level count must survive this account's claims.
        root_state.reward.reward_adjustment = 1_000_000;
        root_state.reward.calc_reward_num = 1;
        root_state.levels[2] = 1;
        root_state.levels[5] = 3;
        let levels = root_state.levels;
        let mut r = root_state.to_bytes();
        let (s, delivered) = deliver(&s, 1, 70, 1100);
        let delivered_state = state(&s);
        assert_eq!(
            (
                delivered_state.level,
                delivered_state.root_level,
                delivered_state.locked
            ),
            (2, Some(2), 0)
        );
        let tap = sent(&delivered, method::ROOT_GET_TAP)[0];
        let input = TapInput::from_body(&tap.body).unwrap();
        assert_eq!((input.epoch, input.level, input.amount), (1000, 2, 70));
        let mut c = Call::new(
            tap.destination,
            Caller::Internal(avm(me())),
            tap.method_id,
            tap.body.clone(),
            NOW + 3000,
        );
        c.seq_no = 1100;
        c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
        let c = paying(c, &tap.extra);
        let tapped = testing::call::<mining_root::MiningRoot>(&r, c);
        assert_eq!(tapped.status_code, 0);
        r = testing::state(&tapped);
        // Exactly one epoch later is deliberately too early (Miner.getReward).
        let (s, early) = get_reward(&s, 2000);
        assert!(requests(&early).is_empty());
        let early_state = state(&s);
        assert_eq!(
            (
                early_state.level,
                early_state.root_level,
                early_state.locked
            ),
            (2, Some(2), 0)
        );
        let (s, claimed) = if sales {
            deliver(&s, 2, 30, 3000)
        } else {
            get_reward(&s, 3000)
        };
        assert_eq!(
            sent(&claimed, method::ROOT_GET_TAP).len(),
            usize::from(sales)
        );
        let claimed_state = state(&s);
        assert_eq!(
            (
                claimed_state.level,
                claimed_state.root_level,
                claimed_state.locked
            ),
            (2, Some(2), 0)
        );
        if sales {
            let tap = sent(&claimed, method::ROOT_GET_TAP)[0];
            assert_eq!(TapInput::from_body(&tap.body).unwrap().level, 2);
        }
        let req = requests(&claimed);
        assert_eq!(req.len(), 1);
        assert_eq!(
            (
                req[0].epoch,
                req[0].portions[0].level,
                req[0].portions[0].amount
            ),
            (1000, 2, 70)
        );
        let claim = sent(&claimed, method::ROOT_TAP_REWARD)[0];
        let mut c = Call::new(
            claim.destination,
            Caller::Internal(avm(me())),
            claim.method_id,
            claim.body.clone(),
            NOW + 3000,
        );
        c.seq_no = 3000;
        c.value = claim
            .extra
            .iter()
            .map(|v| (v.currency_id, v.amount))
            .collect();
        c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
        // The root is the system minter: the claim mints and forwards at once.
        let raw = testing::raw_input(&r, &c);
        let (rewarded, mints) =
            <mining_root::MiningRoot as avm_contract_sdk::MintContract>::process_mint_message(
                avm_contract_sdk::decode_message_input(&raw).unwrap(),
            );
        assert_eq!(rewarded.status_code, 0);
        assert_eq!(
            mining_root::State::from_bytes(&testing::state(&rewarded))
                .unwrap()
                .levels,
            levels
        );
        let amount = 1_000_000 * tee_market_api::MINING_DUR_TAP;
        assert_eq!(
            mints,
            [CurrencyAmount {
                currency_id: NACKL_CURRENCY_ID,
                amount,
            }]
        );
        assert_eq!(rewarded.outbound_intents.len(), 1);
        let payout = &rewarded.outbound_intents[0];
        assert_eq!(payout.destination, avm(me()));
        assert_eq!(payout.method_id, method::BOOSTS_NACKL);
        assert_eq!(payout.fuel_fee_shells, MINING_FUEL);
        assert_eq!(payout.extra, mints);
        assert_eq!(
            NacklReply::from_body(&payout.body).unwrap(),
            NacklReply {
                epoch: 0,
                portions: 0,
            }
        );
        let before = state(&s);
        let mut c = at(root(), payout.method_id, payout.body.clone(), 3000, RICH);
        c.value = payout
            .extra
            .iter()
            .map(|v| (v.currency_id, v.amount))
            .collect();
        let (s, credited) = ok(&s, c);
        assert!(names(&credited).contains(&event::NACKL));
        let after = state(&s);
        assert_eq!(
            (after.locked, after.level, after.balance, after.accrued),
            (
                before.locked + amount,
                before.level,
                before.balance,
                before.accrued
            )
        );
        for out in [&delivered, &early, &claimed, &rewarded, &credited] {
            assert!(sent(out, method::RECEIVE).is_empty());
            assert!(sent(out, method::BOOSTS_WITHDRAW).is_empty());
            assert!(sent(out, method::ROOT_LEVEL_TRANSITION).is_empty());
            assert!(!names(out).contains(&event::WITHDRAWN));
        }
        let (_, duplicate) = get_reward(&s, 3001);
        assert!(requests(&duplicate).is_empty());
    }
}

#[test]
fn only_explicit_owner_withdrawal_resets_level_and_preserves_other_boosts_state() {
    let mut initial = state(&fresh());
    initial.wallet_key = Some(KEY);
    initial.root_level = Some(2);
    initial.level = 2;
    initial.locked = 900;
    initial.accrued = 123;
    initial.balance = 10_456;
    initial.offers = 2;
    initial.deals = 1;
    initial.since = u64::from(NOW);
    initial.epoch_start = 1000;
    initial.taps.push(Work {
        level: 2,
        amount: 7,
        provider: PROVIDER,
    });
    let mut s = vec![ROLE_BOOSTS];
    initial.encode(&mut s);
    for who in [root(), a(9), k1::wallet(&shared(), &[8; 32])] {
        assert_eq!(
            refused(&s, at(who, method::BOOSTS_WITHDRAW, Vec::new(), 1100, RICH)),
            status::UNAUTHORIZED
        );
    }
    for c in [
        at(wallet(), method::BOOSTS_COUNTS, counts(2, 1), 1100, RICH),
        at(wallet(), method::BOOSTS_GET_REWARD, Vec::new(), 1100, RICH),
        at(
            wallet(),
            method::BOOSTS_PAID,
            delivery_body(2, 9),
            1100,
            RICH,
        ),
        at(
            root(),
            method::BOOSTS_NACKL,
            NacklReply {
                epoch: 0,
                portions: 0,
            }
            .to_body(),
            1100,
            RICH,
        ),
        at(
            wallet(),
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            1100,
            RICH,
        ),
    ] {
        let (next, out) = ok(&s, c);
        assert_eq!((state(&next).level, state(&next).locked), (2, 900));
        assert!(sent(&out, method::RECEIVE).is_empty());
        assert!(!names(&out).contains(&event::WITHDRAWN));
    }
    let (bought, out) = purchase(&s, 1, NOW, 1100);
    assert_eq!((state(&bought).level, state(&bought).locked), (3, 900));
    assert!(sent(&out, method::RECEIVE).is_empty());
    assert!(!names(&out).contains(&event::WITHDRAWN));
    let (next, out) = ok(
        &s,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1100, RICH),
    );
    let mut expected = initial;
    expected.level = 0;
    expected.root_level = Some(0);
    expected.locked = 0;
    expected.generation += 1;
    expected.commit = None;
    expected.failure = None;
    expected.purchases.clear();
    assert!(out.callback_intents.is_empty());
    assert_eq!(state(&next), expected);
    let returned = sent(&out, method::RECEIVE);
    assert_eq!(returned.len(), 1);
    assert_eq!(returned[0].destination, avm(wallet()));
    assert_eq!(
        returned[0]
            .extra
            .iter()
            .find(|v| v.currency_id == NACKL_CURRENCY_ID)
            .unwrap()
            .amount,
        900
    );
    let transition =
        LevelUpdate::from_body(&sent(&out, method::ROOT_LEVEL_TRANSITION)[0].body).unwrap();
    assert_eq!(
        (transition.join, transition.old_level, transition.new_level),
        (false, 2, 0)
    );
    let mut root_state = fresh_root();
    root_state.epoch_start = 1000;
    // Two other accounts share our level and another three use level five.
    root_state.total_locked = transition.unlocked;
    root_state.levels[2] = 3;
    root_state.levels[5] = 3;
    let root_out = testing::call::<mining_root::MiningRoot>(
        &root_state.to_bytes(),
        paying(
            Call::new(
                avm(root()),
                Caller::Internal(avm(me())),
                method::ROOT_LEVEL_TRANSITION,
                transition.to_body(),
                NOW,
            ),
            &common::shell(ROOT_FEE),
        ),
    );
    assert_eq!(root_out.status_code, 0);
    root_state.levels[2] -= 1;
    root_state.levels[0] += 1;
    assert_eq!(
        mining_root::State::from_bytes(&testing::state(&root_out))
            .unwrap()
            .levels,
        root_state.levels
    );
}

#[test]
fn withdrawal_updates_root_for_a_recognized_amount_or_an_unreported_reset() {
    let mut before = state(&fresh());
    before.wallet_key = Some(KEY);
    for (locked, root_level, expected) in [
        (0, None, true),
        (0, Some(0), false),
        (0, Some(2), true),
        (900, Some(0), true),
    ] {
        before.locked = locked;
        before.level = root_level.unwrap_or(0);
        before.root_level = root_level;
        let mut raw = vec![ROLE_BOOSTS];
        before.encode(&mut raw);
        let (raw, output) = ok(
            &raw,
            at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1100, RICH),
        );
        let moved = sent(&output, method::ROOT_LEVEL_TRANSITION);
        assert_eq!(moved.len(), usize::from(expected));
        if let Some(message) = moved.first() {
            assert_eq!(message.destination, avm(root()));
            let update = LevelUpdate::from_body(&message.body).unwrap();
            assert_eq!(
                (update.unlocked, update.imported, update.new_level),
                (locked, 0, 0)
            );
            assert_eq!(
                (update.join, update.old_level),
                (root_level.is_none(), root_level.unwrap_or(0))
            );
        }
        assert_eq!(
            sent(&output, method::RECEIVE).len(),
            usize::from(locked != 0)
        );
        assert_eq!((state(&raw).locked, state(&raw).root_level), (0, Some(0)));
    }
}

#[test]
fn every_owner_action_checks_the_complete_wallet_address_before_decoding() {
    let s = fresh();
    let w = wallet();
    let impostors = [
        Caller::Internal(avm(Address::new([0xee; 32], w.account_id()))),
        Caller::Internal(avm(k1::wallet(&shared(), &[8; 32]))),
        Caller::Internal(avm(Address::new(w.dapp_id(), [0xee; 32]))),
        Caller::External(KEY),
    ];
    for method in [
        method::BOOSTS_COUNTS,
        method::BOOSTS_BUY,
        method::BOOSTS_PAID,
        method::BOOSTS_GET_REWARD,
        method::BOOSTS_WITHDRAW,
        method::BOOSTS_TRY_COMMIT,
        method::BOOSTS_TRY_REVEAL,
    ] {
        for who in impostors {
            let c = Call::new(avm(me()), who, method, common::abi_bytes(&[]), NOW);
            assert_eq!(refused(&s, c), status::UNAUTHORIZED, "method {method}");
        }
    }
    let r = root();
    for who in [
        Caller::External(KEY),
        Caller::Internal(avm(Address::new([0xee; 32], r.account_id()))),
        Caller::Internal(avm(Address::new(r.dapp_id(), [0xee; 32]))),
    ] {
        let c = Call::new(
            avm(me()),
            who,
            method::BOOSTS_NACKL,
            common::abi_bytes(&[]),
            NOW,
        );
        assert_eq!(refused(&s, c), status::UNAUTHORIZED);
    }
}

#[test]
fn nackl_locked_maximum_accepts_zero_but_refuses_overflow_atomically() {
    let (s, _) = ok(&fresh(), reply(0, 1, u128::MAX));
    assert_eq!(state(&s).locked, u128::MAX);
    let (same, out) = ok(&s, reply(u64::MAX, u16::MAX, 0));
    assert_eq!(state(&same).locked, u128::MAX);
    assert_eq!(testing::field(&out.event_intents[0], "amount"), Some(0));
    assert_eq!(refused(&s, reply(0, 1, 1)), status::MALFORMED);
    assert_eq!(state(&s).locked, u128::MAX);
}

#[test]
fn boosted_owner_purchase_refuses_a_changed_wallet_key_and_pending_commit() {
    let mut initial = state(&fresh());
    initial.wallet_key = Some(KEY);
    initial.balance = u128::MAX;
    let mut s = vec![ROLE_BOOSTS];
    initial.encode(&mut s);
    let mut c = buy_call(1, NOW, 1);
    c.body = tee_market_api::BoostsBuyArgs {
        wallet_key: [8; 32],
        levels: 1,
        expected_level: 0,
        expected_generation: 0,
    }
    .to_body();
    assert_eq!(refused(&s, c), status::UNAUTHORIZED);
    initial.commit = Some(TryCommit {
        hash: [0; 32],
        level: 1,
        block: 0,
    });
    let mut pending = vec![ROLE_BOOSTS];
    initial.encode(&mut pending);
    assert_eq!(refused(&pending, buy_call(1, NOW, 1)), status::CLOSED);
}

#[test]
fn accrual_and_credit_saturate_without_wrapping_at_u128_maximum() {
    let mut initial = state(&fresh());
    initial.offers = 1;
    initial.since = u64::from(NOW) + 100;
    initial.accrued = u128::MAX;
    initial.balance = u128::MAX;
    let mut s = vec![ROLE_BOOSTS];
    initial.encode(&mut s);
    let (s, _) = ok(&s, from(wallet(), method::BOOSTS_COUNTS, counts(1, 0), NOW));
    assert_eq!(state(&s).accrued, u128::MAX);
    assert_eq!(state(&s).balance, u128::MAX);
    let (s, _) = purchase(&s, 1, NOW + 200, 1);
    assert_eq!(state(&s).balance, u128::MAX - PRICES[0]);
    assert_eq!(state(&s).accrued, u128::MAX);
}

#[test]
fn random_purchases_stay_disabled_even_with_a_seeded_commit() {
    let s = fresh();
    assert_eq!(
        refused(
            &s,
            from(
                wallet(),
                method::BOOSTS_TRY_COMMIT,
                ([1u8; 32], 1u8).to_body(),
                NOW
            )
        ),
        status::NOT_READY
    );
    assert_eq!(
        refused(
            &s,
            from(
                wallet(),
                method::BOOSTS_TRY_REVEAL,
                [1u8; 32].to_body(),
                NOW
            )
        ),
        status::NOT_READY
    );
    let mut initial = state(&s);
    initial.commit = Some(TryCommit {
        hash: [0; 32],
        level: 1,
        block: 1,
    });
    let mut pending = vec![ROLE_BOOSTS];
    initial.encode(&mut pending);
    assert_eq!(
        refused(
            &pending,
            at(
                wallet(),
                method::BOOSTS_TRY_REVEAL,
                [1u8; 32].to_body(),
                2,
                RICH
            )
        ),
        status::NOT_READY
    );
}

fn attempt_rand(c: &Call, generation: u32, before: u8, chance: u32, wins: bool) -> [u8; 32] {
    (0u32..)
        .map(|i| {
            let mut rand = [0; 32];
            rand[..4].copy_from_slice(&i.to_le_bytes());
            rand
        })
        .find(|rand| attempt_succeeds(rand, &addr(c.to), generation, before, chance) == wins)
        .unwrap()
}

#[test]
fn attempts_follow_their_chance_and_certain_levels_never_draw() {
    let me = Address([5; 64]);
    assert!(attempt_succeeds(&[0; 32], &me, 0, 10, CHANCE_ONE));
    assert!(!(0u8..=255).any(|i| attempt_succeeds(&[i; 32], &me, 0, 80, 0)));
    let chance = CHANCES_PPB[72];
    let draws = 20_000u32;
    let wins = (0..draws)
        .filter(|i| {
            let mut rand = [0; 32];
            rand[..4].copy_from_slice(&i.to_le_bytes());
            attempt_succeeds(&rand, &me, 0, 72, chance)
        })
        .count();
    let expected = f64::from(chance) / f64::from(CHANCE_ONE) * f64::from(draws);
    assert!((wins as f64 - expected).abs() < 0.01 * f64::from(draws));
}

#[test]
fn a_failed_attempt_burns_its_price_resets_to_72_and_replays_its_result() {
    let s = installed(73, 1_000_000);
    let class = series_class(4);
    let mut terms = initial_series(4).unwrap();
    terms[1] = (72_000, 500_000_000, 72);
    let read = (
        catalog(),
        class,
        vec![(class, pack_series(&terms).to_vec())],
    );
    let mut c = buy_at(73, 1, NOW, 1);

    c.rand = attempt_rand(&c, 0, 73, 500_000_000, true);
    let won = with_reads(&s, &c, std::slice::from_ref(&read));
    assert_eq!(won.status_code, 0);
    let after = state(&testing::state(&won));
    assert_eq!(
        (after.level, after.balance, after.generation),
        (74, 928_000, 0)
    );
    assert!(won
        .event_intents
        .iter()
        .any(|e| e.event_name == event::LEVEL));

    c.rand = attempt_rand(&c, 0, 73, 500_000_000, false);
    let lost = with_reads(&s, &c, std::slice::from_ref(&read));
    assert_eq!(lost.status_code, 0);
    let failed = testing::state(&lost);
    let after = state(&failed);
    assert_eq!(
        (after.level, after.balance, after.generation),
        (72, 928_000, 1)
    );
    assert!(after.purchases.is_empty());
    assert_eq!(after.root_level, Some(72));
    assert!(!lost.outbound_intents.is_empty());
    let original = lost
        .event_intents
        .iter()
        .find(|e| e.event_name == event::ATTEMPT_FAILED)
        .unwrap();

    let replay = with_reads(&failed, &c, std::slice::from_ref(&read));
    assert_eq!(replay.status_code, 0);
    assert_eq!(testing::state(&replay), failed);
    assert!(replay.outbound_intents.is_empty());
    assert_eq!(replay.event_intents[0].event_name, event::PURCHASE_REPLAYED);
    assert_eq!(
        replay.event_intents[0].fields_binary,
        original.fields_binary
    );

    let stale = buy_at(72, 1, NOW, 2);
    assert_eq!(refused(&failed, stale), status::MALFORMED);
    let next = buy_generation(1, 72, 1, NOW, 2);
    let (again, _) = ok(&failed, next);
    assert_eq!(state(&again).level, 73);
}

#[test]
fn v18_failures_charge_each_new_attempt_and_preserve_replay() {
    use tee_market_api::mamaboard::initial_reset;

    let terms: Series = core::array::from_fn(|i| {
        (
            PRICES[72 + i] as u64,
            CHANCES_PPB[72 + i],
            initial_reset(73 + i as u8),
        )
    });
    let class = series_class(4);
    let read = (
        catalog(),
        class,
        vec![(class, pack_series(&terms).to_vec())],
    );
    for before in [72u8, 73, 74, 94, 95] {
        let price = PRICES[usize::from(before)];
        let reset = initial_reset(before + 1);
        let next_price = PRICES[usize::from(reset)];
        let balance = price + 2 * next_price;
        let original = installed(before, balance);
        let mut request = buy_generation(0, before, 1, NOW, 1);
        request.rand = attempt_rand(&request, 0, before, CHANCES_PPB[usize::from(before)], false);
        let lost = with_reads(&original, &request, std::slice::from_ref(&read));
        assert_eq!(lost.status_code, 0);
        let failed = testing::state(&lost);
        let after = state(&failed);
        assert_eq!((after.level, after.root_level), (reset, Some(reset)));
        assert_eq!((after.balance, after.generation), (balance - price, 1));
        assert_eq!(after.failure.unwrap().receipt.price, price as u64);

        let replay = with_reads(&failed, &request, std::slice::from_ref(&read));
        assert_eq!(replay.status_code, 0);
        assert_eq!(testing::state(&replay), failed);
        assert!(replay.outbound_intents.is_empty());

        let mut next = buy_generation(1, reset, 1, NOW, 2);
        next.rand = attempt_rand(&next, 1, reset, CHANCES_PPB[usize::from(reset)], false);
        let retry = with_reads(&failed, &next, std::slice::from_ref(&read));
        assert_eq!(retry.status_code, 0);
        let after_retry = state(&testing::state(&retry));
        assert_eq!(after_retry.balance, balance - price - next_price);
        assert_eq!(after_retry.generation, 2);
        assert_eq!(after_retry.level, initial_reset(reset + 1));

        request.rand = attempt_rand(&request, 0, before, CHANCES_PPB[usize::from(before)], true);
        let won = with_reads(&original, &request, std::slice::from_ref(&read));
        assert_eq!(won.status_code, 0);
        let after_win = state(&testing::state(&won));
        assert_eq!(
            (after_win.level, after_win.balance),
            (before + 1, balance - price)
        );
    }
}

#[test]
fn a_closed_level_refuses_the_attempt() {
    let s = installed(72, 1_000_000);
    let class = series_class(4);
    let mut terms = initial_series(4).unwrap();
    terms[0].1 = 0;
    let out = with_reads(
        &s,
        &buy_at(72, 1, NOW, 1),
        &[(
            catalog(),
            class,
            vec![(class, pack_series(&terms).to_vec())],
        )],
    );
    assert_eq!(out.status_code, status::CLOSED);
    assert!(out.state_update.is_none());
}

#[test]
fn a_failed_attempt_returns_to_the_reset_level_of_its_catalog_entry() {
    let s = installed(90, 10_000_000);
    let class = series_class(4);
    let mut terms = initial_series(4).unwrap();
    terms[18] = (4_320_000, 500_000_000, 84);
    let read = (
        catalog(),
        class,
        vec![(class, pack_series(&terms).to_vec())],
    );
    let mut c = buy_at(90, 1, NOW, 1);
    c.rand = attempt_rand(&c, 0, 90, 500_000_000, false);
    let lost = with_reads(&s, &c, std::slice::from_ref(&read));
    assert_eq!(lost.status_code, 0);
    let after = state(&testing::state(&lost));
    assert_eq!((after.level, after.root_level), (84, Some(84)));
    let failed = lost
        .event_intents
        .iter()
        .find(|e| e.event_name == event::ATTEMPT_FAILED)
        .unwrap();
    let fields = decode_event_fields(&failed.fields_binary).unwrap();
    assert!(fields
        .iter()
        .any(|f| f.name == "level_after" && f.value == EventValue::U64(84)));
}

#[test]
fn a_buy_without_a_valid_catalog_snapshot_never_takes_a_free_price() {
    let s = installed(72, 1_000_000);
    let class = series_class(4);
    let mut zero = initial_series(4).unwrap();
    zero[0].0 = 0;
    let truncated = pack_series(&initial_series(4).unwrap())[..SERIES_BYTES - 1].to_vec();
    for snapshots in [
        Vec::new(),
        vec![(class, pack_series(&zero).to_vec())],
        vec![(class, truncated)],
    ] {
        let out = with_reads(&s, &buy_at(72, 1, NOW, 1), &[(catalog(), class, snapshots)]);
        assert_eq!(out.status_code, status::NOT_READY);
        assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
    }
}

#[test]
fn withdrawal_has_no_receipt_gate_and_does_not_repeat_the_nackl_transfer() {
    let mut st = state(&fresh());
    st.locked = 900;
    st.commit = Some(TryCommit {
        hash: [1; 32],
        level: 1,
        block: 1,
    });
    st.failure = Some(FailedAttempt {
        generation: 0,
        receipt: PurchaseReceipt {
            before: 72,
            balance: 123,
            price: 42,
        },
        reset: 72,
    });
    st.generation = 1;
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    let (done, out) = ok(
        &raw,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 11, RICH),
    );
    let after = state(&done);
    assert_eq!((after.locked, after.level), (0, 0));
    assert!(after.commit.is_none() && after.failure.is_none() && after.purchases.is_empty());
    assert!(out.callback_intents.is_empty());
    let payment = sent(&out, method::RECEIVE)[0];
    assert_eq!(
        payment
            .extra
            .iter()
            .find(|c| c.currency_id == NACKL_CURRENCY_ID)
            .unwrap()
            .amount,
        900
    );
    let (_, second) = ok(
        &done,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 12, 0),
    );
    assert!(sent(&second, method::RECEIVE).is_empty());
}

#[test]
fn purchase_replay_needs_no_new_transition_funding() {
    let s = installed(72, PRICES[72]);
    let (done, _) = ok(&s, buy_generation(0, 72, 1, NOW, 1));
    let mut replay = buy_generation(0, 72, 1, NOW, 1);
    replay.value.clear();
    replay.balance = vec![(SHELL_CURRENCY_ID, 0)];
    let (same, out) = ok(&done, replay);
    assert_eq!(same, done);
    assert!(out.outbound_intents.is_empty());
    assert_eq!(names(&out), [event::PURCHASE_REPLAYED]);
}

fn acug(target: u8, hash: u8) -> Vec<u8> {
    [b"ACUG".as_slice(), &[target; 32], &[hash; 32], &[0; 4]].concat()
}

#[test]
fn k4_boosts_upgrades_only_from_its_own_wallet() {
    let s = fresh();
    let (after, out) = ok(&s, from(wallet(), method::CODE_UPGRADE, acug(9, 7), 1_000));
    assert_eq!(after, s);
    assert_eq!(
        out.code_upgrade_intent,
        Some(CodeUpgradeIntent {
            target_selected_code_id: [9; 32],
            expected_code_hash: [7; 32],
        })
    );
    for who in [root(), catalog(), a(9), k1::wallet(&shared(), &[0x33; 32])] {
        assert_eq!(
            refused(&s, from(who, method::CODE_UPGRADE, acug(9, 7), 1_000)),
            status::UNAUTHORIZED
        );
    }
    let external = Call::new(
        avm(me()),
        Caller::External(KEY),
        method::CODE_UPGRADE,
        acug(9, 7),
        1_000,
    );
    assert_eq!(refused(&s, external), status::UNAUTHORIZED);
    for body in [
        acug(8, 7),
        acug(9, 0),
        acug(0, 7),
        acug(9, 7)[..71].to_vec(),
    ] {
        assert_eq!(
            refused(&s, from(wallet(), method::CODE_UPGRADE, body, 1_000)),
            status::MALFORMED
        );
    }
}

#[test]
fn idle_seconds_are_credited_only_as_the_root_clips_them() {
    let s = fresh();
    let mut c = from(
        wallet(),
        method::BOOSTS_COUNTS,
        earned_counts(1, 0, 100, 160),
        200,
    );
    c.value = vec![(SHELL_CURRENCY_ID, (BOOSTS_ROUTE + ROOT_REPLY))];
    c.balance = c.value.clone();
    let out = call(&s, c);
    let raw = testing::state(&out);
    assert_eq!(state(&raw).balance, 0);
    assert!(!names(&out).contains(&event::CREDITED));
    let request = sent(&out, method::ROOT_IDLE);
    assert_eq!(request.len(), 1);
    assert_eq!(request[0].destination, avm(root()));
    assert_eq!(
        tee_market_api::Idle::from_body(&request[0].body).unwrap(),
        tee_market_api::Idle {
            wallet_key: KEY,
            endpoint: PROVIDER,
            earned_from: 100,
            earned_to: 160,
            code: [8; 32],
        }
    );

    let mut poor = from(
        wallet(),
        method::BOOSTS_COUNTS,
        earned_counts(1, 0, 100, 160),
        200,
    );
    poor.value = vec![(SHELL_CURRENCY_ID, BOOSTS_ROUTE)];
    poor.balance = poor.value.clone();
    assert!(sent(&call(&s, poor), method::ROOT_IDLE).is_empty());
    // Recorded work keeps its actual reward-request funding.
    let mut reserved = from(
        wallet(),
        method::BOOSTS_COUNTS,
        earned_counts(1, 0, 100, 160),
        200,
    );
    reserved.value = vec![(SHELL_CURRENCY_ID, (BOOSTS_ROUTE + ROOT_REPLY))];
    let mut held = state(&s);
    held.taps.push(Work {
        level: 0,
        amount: 1,
        provider: PROVIDER,
    });
    let mut held_state = vec![ROLE_BOOSTS];
    held.encode(&mut held_state);
    reserved.balance = vec![(
        SHELL_CURRENCY_ID,
        2 * (BOOSTS_ROUTE + ROOT_REPLY) + CALLBACK_FEE - 1,
    )];
    assert!(sent(&call(&held_state, reserved), method::ROOT_IDLE).is_empty());

    let credit = |who: Address, from_s: u64, to_s: u64| {
        from(
            who,
            method::BOOSTS_IDLE_CREDIT,
            tee_market_api::IdleCredit {
                earned_from: from_s,
                earned_to: to_s,
            }
            .to_body(),
            200,
        )
    };
    assert_eq!(
        refused(&raw, credit(wallet(), 120, 150)),
        status::UNAUTHORIZED
    );
    let (raw, out) = ok(&raw, credit(root(), 120, 150));
    assert_eq!(
        (state(&raw).balance, state(&raw).credited_through),
        (30, 150)
    );
    assert!(names(&out).contains(&event::CREDITED));
    let (raw, _) = ok(&raw, credit(root(), 100, 150));
    assert_eq!(state(&raw).balance, 30);
}

#[test]
fn an_epoch_recorded_by_two_codes_is_claimed_as_mixed() {
    let (s, _) = deliver(&fresh(), 1, 1, 10);
    assert_eq!(state(&s).taps_code, [8; 32]);
    let mut st = state(&s);
    st.taps_code = [7; 32];
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    let (s, _) = deliver(&raw, 1, 1, 20);
    assert_eq!(state(&s).taps_code, tee_market_api::MIXED_BOOSTS_CODE);
    // A legacy epoch without a code decodes as zero and stays mixed with new work.
    let mut st = state(&s);
    st.taps_code = [0; 32];
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    assert_eq!(state(&raw).taps_code, [0; 32]);
    let (s, _) = deliver(&raw, 1, 1, 30);
    assert_eq!(state(&s).taps_code, tee_market_api::MIXED_BOOSTS_CODE);
}

#[test]
fn both_epoch_codes_round_trip() {
    let (s, _) = deliver(&fresh(), 1, 1, 10);
    let mut st = state(&s);
    st.old_taps = st.taps.clone();
    st.old_taps_code = [9; 32];
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    assert_eq!(state(&raw), st);
}

/// K4: an upgrade from its own wallet keeps the Boosts obligations: the level, the boosts
/// balance, the held portion and the locked NACKL keep their exact state bytes.
#[test]
fn k4_a_boosts_upgrade_keeps_balances_and_locked_nackl() {
    let s = fresh();
    let (s, _) = signal(&s, OFFER_ON, NOW, None);
    let (s, _) = signal(&s, OFFER_OFF, NOW + 3_000, Some(NOW));
    let (s, _) = purchase(&s, 2, NOW + 3_000, 10);
    let (s, _) = deliver(&s, 1, 1, 10);
    let (s, _) = ok(&s, reply(0, 1, 900));
    let before = state(&s);
    assert_eq!((before.level, before.balance, before.locked), (2, 500, 900));
    let (after, out) = ok(
        &s,
        from(wallet(), method::CODE_UPGRADE, acug(9, 7), NOW + 3_000),
    );
    assert!(out.code_upgrade_intent.is_some());
    assert_eq!(after, s);
}

/// A Boosts message delivered to the root with the SHELL it attached.
fn paying(mut c: Call, extra: &[CurrencyAmount]) -> Call {
    c.value = extra.iter().map(|v| (v.currency_id, v.amount)).collect();
    c
}

#[test]
fn a_retired_withdrawal_suffix_is_read_and_dropped_on_upgrade() {
    let original = state(&fresh());
    let mut bytes = original.to_bytes();
    original.generation.encode(&mut bytes);
    900u128.encode(&mut bytes);
    0u128.encode(&mut bytes);
    let decoded = BoostsState::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, original);
    assert_eq!(decoded.to_bytes().len() + 36, bytes.len());
    let last = bytes.len() - 36;
    bytes[last] = 1;
    assert!(BoostsState::from_bytes(&bytes).is_err());
}

#[test]
fn withdrawal_keeps_one_real_claim_per_nonempty_epoch_without_storage_advance() {
    let mut st = state(&fresh());
    st.wallet_key = Some(KEY);
    st.epoch_start = 1000;
    st.epoch_start_old = 0;
    st.taps = vec![
        Work {
            level: 0,
            amount: 1,
            provider: PROVIDER
        };
        2
    ];
    st.old_taps = vec![Work {
        level: 0,
        amount: 2,
        provider: PROVIDER,
    }];
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    let claim_funding = BOOSTS_ROUTE + CALLBACK_FEE + ROOT_REPLY;
    let balance = 2 * claim_funding + BOOSTS_ROUTE + ROOT_FEE + 123;
    let (after, out) = ok(
        &raw,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1100, balance),
    );
    assert!(sent(&out, method::RECEIVE).is_empty());
    // No NACKL is locked: even the123 surplus SHELL stays after the reset.
    let reset = sent(&out, method::ROOT_LEVEL_TRANSITION)[0];
    assert_eq!(reset.extra, common::shell(ROOT_FEE));
    assert_eq!(balance - BOOSTS_ROUTE - ROOT_FEE, 2 * claim_funding + 123);
    assert!(out.callback_intents.is_empty());
    let mut c = at(
        wallet(),
        method::BOOSTS_GET_REWARD,
        Vec::new(),
        3000,
        2 * claim_funding,
    );
    c.value.clear();
    let (after, claims) = ok(&after, c);
    assert_eq!(requests(&claims).len(), 2);
    assert_eq!(state(&after).portions(), 0);
    assert!(!names(&claims).contains(&event::DROPPED));
}

#[test]
fn withdrawal_cannot_spend_the_only_funding_of_one_recorded_claim() {
    let mut st = state(&installed(1, 123));
    st.locked = 900;
    st.taps = vec![Work {
        level: 1,
        amount: 7,
        provider: PROVIDER,
    }];
    st.taps_code = [8; 32];
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    let claim_funding = BOOSTS_ROUTE + CALLBACK_FEE + ROOT_REPLY;
    assert_eq!(claim_funding, 10_100_002);
    assert_eq!(
        refused(
            &raw,
            at(
                wallet(),
                method::BOOSTS_WITHDRAW,
                Vec::new(),
                11,
                claim_funding
            )
        ),
        status::NOT_COVERED
    );
    assert_eq!(state(&raw), st);
    let required = claim_funding + 2 * BOOSTS_ROUTE + ROOT_FEE;
    assert_eq!(
        refused(
            &raw,
            at(
                wallet(),
                method::BOOSTS_WITHDRAW,
                Vec::new(),
                11,
                required - 1
            )
        ),
        status::NOT_COVERED
    );
    assert_eq!(state(&raw), st);
    let (after, out) = ok(
        &raw,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 11, required),
    );
    assert_eq!(state(&after).root_level, Some(0));
    assert_eq!(state(&after).taps, st.taps);
    assert_eq!(sent(&out, method::ROOT_LEVEL_TRANSITION).len(), 1);
    assert_eq!(
        sent(&out, method::RECEIVE)[0].extra,
        vec![CurrencyAmount {
            currency_id: NACKL_CURRENCY_ID,
            amount: 900
        }]
    );
    assert!(out.callback_intents.is_empty());
    let (_, claimed) = ok(
        &after,
        at(
            wallet(),
            method::BOOSTS_GET_REWARD,
            Vec::new(),
            2000,
            claim_funding,
        ),
    );
    assert_eq!(requests(&claimed).len(), 1);
    assert!(!names(&claimed).contains(&event::DROPPED));
}

#[test]
fn sync_preserves_recorded_claims_and_first_delivery_exposes_its_join_cost() {
    let claim_funding = BOOSTS_ROUTE + CALLBACK_FEE + ROOT_REPLY;
    let transition = BOOSTS_ROUTE + ROOT_FEE;
    for joined in [false, true] {
        let mut st = state(&fresh());
        st.wallet_key = Some(KEY);
        st.root_level = joined.then_some(0);
        st.level = 1;
        st.taps = vec![Work {
            level: 0,
            amount: 7,
            provider: PROVIDER,
        }];
        let mut raw = vec![ROLE_BOOSTS];
        st.encode(&mut raw);
        let (after, out) = ok(
            &raw,
            at(
                wallet(),
                method::BOOSTS_GET_REWARD,
                Vec::new(),
                11,
                claim_funding,
            ),
        );
        assert_eq!(state(&after).root_level, st.root_level);
        assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
        let mut buy = buy_generation(0, 1, 1, NOW, 11);
        buy.balance = vec![(SHELL_CURRENCY_ID, transition)];
        assert_eq!(refused(&raw, buy), status::NOT_COVERED);
    }
    let first_join_shortfall =
        transition + transition + claim_funding - tee_market_api::BOOSTS_ROOT_FUNDING;
    assert_eq!(first_join_shortfall, 300_004);
    for extra_join_funding in [0, first_join_shortfall - 1, first_join_shortfall] {
        let mut c = at(
            wallet(),
            method::BOOSTS_PAID,
            delivery_body(1, 7),
            11,
            tee_market_api::BOOSTS_ROOT_FUNDING + extra_join_funding,
        );
        c.value = c.balance.clone();
        let (after, out) = ok(&fresh(), c);
        let admits_work = extra_join_funding >= first_join_shortfall;
        // The real join is sent first and its cost is actually debited.
        // Work is not accepted unless the remaining balance still funds
        // its tap and real claim. No new fixed funding or reserve is added.
        assert_eq!(sent(&out, method::ROOT_LEVEL_TRANSITION).len(), 1);
        assert_eq!(state(&after).root_level, Some(0));
        assert_eq!(
            sent(&out, method::ROOT_GET_TAP).len(),
            usize::from(admits_work)
        );
        assert_eq!(state(&after).taps.len(), usize::from(admits_work));
        assert_eq!(names(&out).contains(&event::DROPPED), !admits_work);
        if !admits_work {
            // Its next ordinary fixed-funded delivery needs no second join.
            let remaining = tee_market_api::BOOSTS_ROOT_FUNDING + extra_join_funding - transition;
            let mut next = at(
                wallet(),
                method::BOOSTS_PAID,
                delivery_body(2, 9),
                12,
                remaining + tee_market_api::BOOSTS_ROOT_FUNDING,
            );
            next.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_ROOT_FUNDING)];
            let (_, next) = ok(&after, next);
            assert_eq!(sent(&next, method::ROOT_GET_TAP).len(), 1);
            assert!(sent(&next, method::ROOT_LEVEL_TRANSITION).is_empty());
            assert!(!names(&next).contains(&event::DROPPED));
        }
        if admits_work {
            assert_eq!(
                out.outbound_intents
                    .iter()
                    .map(|o| o.method_id)
                    .collect::<Vec<_>>(),
                [method::ROOT_LEVEL_TRANSITION, method::ROOT_GET_TAP]
            );
        }
        let (_, claimed) = ok(
            &after,
            at(
                wallet(),
                method::BOOSTS_GET_REWARD,
                Vec::new(),
                2000,
                claim_funding,
            ),
        );
        assert_eq!(requests(&claimed).len(), usize::from(admits_work));
        assert!(!names(&claimed).contains(&event::DROPPED));
    }
}

#[test]
fn paid_admission_preserves_held_claims_and_funds_only_a_new_nonempty_epoch() {
    let claim_funding = BOOSTS_ROUTE + CALLBACK_FEE + ROOT_REPLY;
    let tap_funding = BOOSTS_ROUTE + ROOT_FEE;
    for current_empty in [false, true] {
        let mut st = state(&installed(1, 123));
        st.epoch_start = 1000;
        st.epoch_start_old = 0;
        let held = vec![Work {
            level: 1,
            amount: 7,
            provider: PROVIDER,
        }];
        if current_empty {
            st.old_taps = held;
            st.old_taps_code = [8; 32];
        } else {
            st.taps = held;
            st.taps_code = [8; 32];
        }
        let mut raw = vec![ROLE_BOOSTS];
        st.encode(&mut raw);
        let new_claim = if current_empty { claim_funding } else { 0 };
        let required = claim_funding + tap_funding + new_claim;
        for available in [claim_funding, required - 1] {
            let (after, out) = ok(
                &raw,
                at(
                    wallet(),
                    method::BOOSTS_PAID,
                    delivery_body(1, 9),
                    1100,
                    available,
                ),
            );
            assert_eq!(state(&after), st);
            assert!(out.outbound_intents.is_empty());
            assert_eq!(names(&out), [event::DROPPED]);
            assert_eq!(
                testing::field(&out.event_intents[0], "reason"),
                Some(dropped::NO_ROUTE.into())
            );
            let (_, claim) = ok(
                &after,
                at(
                    wallet(),
                    method::BOOSTS_GET_REWARD,
                    Vec::new(),
                    3000,
                    claim_funding,
                ),
            );
            assert_eq!(requests(&claim).len(), 1);
            assert!(!names(&claim).contains(&event::DROPPED));
        }
        let mut funded = at(
            wallet(),
            method::BOOSTS_PAID,
            delivery_body(1, 9),
            1100,
            required,
        );
        funded.value = vec![(SHELL_CURRENCY_ID, tap_funding + new_claim)];
        let (after, out) = ok(&raw, funded);
        assert_eq!(sent(&out, method::ROOT_GET_TAP).len(), 1);
        assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
        assert_eq!(state(&after).portions(), 2);
        assert!(!names(&out).contains(&event::DROPPED));
        let claims = 1 + usize::from(current_empty);
        let (_, claimed) = ok(
            &after,
            at(
                wallet(),
                method::BOOSTS_GET_REWARD,
                Vec::new(),
                3000,
                claim_funding * claims as u128,
            ),
        );
        assert_eq!(requests(&claimed).len(), claims);
        assert!(!names(&claimed).contains(&event::DROPPED));
    }
}

#[test]
fn a_fresh_purchase_requires_exactly_the_fixed_three_hundredths_funding() {
    assert_eq!(tee_market_api::BOOSTS_BUY_FUNDING, 30_000_000);
    let initial = installed(0, PRICES[0]);
    let mut c = buy_generation(0, 0, 1, NOW, 11);
    c.value = vec![(SHELL_CURRENCY_ID, 29_999_999)];
    assert_eq!(refused(&initial, c.clone()), status::NOT_COVERED);
    c.value[0].1 = 30_000_000;
    c.balance = vec![(SHELL_CURRENCY_ID, 29_999_999)];
    assert_eq!(refused(&initial, c.clone()), status::NOT_COVERED);
    c.balance[0].1 = 30_000_000;
    let (after, out) = ok(&initial, c);
    assert_eq!(state(&after).level, 1);
    assert_eq!(sent(&out, method::ROOT_LEVEL_TRANSITION).len(), 1);
    assert_eq!(out.outbound_intents[0].extra, common::shell(ROOT_FEE));
}

#[test]
fn first_paid_work_joins_before_root_snapshot_and_receives_its_epoch_reward() {
    let claim_funding = BOOSTS_ROUTE + CALLBACK_FEE + ROOT_REPLY;
    let transition = BOOSTS_ROUTE + ROOT_FEE;
    // Only the existing real join, tap and one recorded-work claim are funded.
    let balance = 2 * transition + claim_funding;
    let mut c = at(
        wallet(),
        method::BOOSTS_PAID,
        delivery_body(1, 1_000),
        11,
        balance,
    );
    c.value = vec![(SHELL_CURRENCY_ID, balance)];
    let (boosts_state, delivery) = ok(&fresh(), c);
    let mut initial_root = fresh_root();
    assert!(initial_root.levels.iter().all(|&n| n == 0));
    initial_root.reward.reward_adjustment = 1_000;
    initial_root.reward.calc_reward_num = 1;
    let mut root_state = initial_root.to_bytes();
    // Deliver exactly the actual outbound order to the real Root handlers.
    // Old order GET_TAP,join creates B=all0 and pays this first work nothing.
    for effect in &delivery.outbound_intents {
        assert_eq!(effect.destination, avm(root()));
        let mut c = paying(
            Call::new(
                effect.destination,
                Caller::Internal(avm(me())),
                effect.method_id,
                effect.body.clone(),
                NOW,
            ),
            &effect.extra,
        );
        c.seq_no = 11;
        c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
        let output = testing::call::<mining_root::MiningRoot>(&root_state, c);
        assert_eq!(output.status_code, 0);
        root_state = testing::state(&output);
    }
    let recorded = mining_root::State::from_bytes(&root_state).unwrap();
    assert_eq!(recorded.levels[0], 1);
    let epoch = recorded.taps.iter().find(|e| e.epoch == 0).unwrap();
    assert_eq!(epoch.taps[0], 1_000);
    assert!(epoch.coefficients[0] > 0);
    assert_eq!(
        delivery
            .outbound_intents
            .iter()
            .map(|o| o.method_id)
            .collect::<Vec<_>>(),
        [method::ROOT_LEVEL_TRANSITION, method::ROOT_GET_TAP]
    );
    // The original claim money remains enough, with no second payment.
    let (_, claimed) = ok(
        &boosts_state,
        at(
            wallet(),
            method::BOOSTS_GET_REWARD,
            Vec::new(),
            2000,
            claim_funding,
        ),
    );
    let claim = sent(&claimed, method::ROOT_TAP_REWARD)[0];
    let mut c = paying(
        Call::new(
            claim.destination,
            Caller::Internal(avm(me())),
            claim.method_id,
            claim.body.clone(),
            NOW,
        ),
        &claim.extra,
    );
    c.seq_no = 2000;
    c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
    let input = testing::raw_input(&root_state, &c);
    let (rewarded, mints) =
        <mining_root::MiningRoot as avm_contract_sdk::MintContract>::process_mint_message(
            decode_message_input(&input).unwrap(),
        );
    assert_eq!(rewarded.status_code, 0);
    let amount = 1_000 * tee_market_api::MINING_DUR_TAP;
    assert_eq!(
        mints,
        [CurrencyAmount {
            currency_id: NACKL_CURRENCY_ID,
            amount
        }]
    );
    assert_eq!(rewarded.outbound_intents.len(), 1);
    assert_eq!(rewarded.outbound_intents[0].destination, avm(me()));
    assert_eq!(rewarded.outbound_intents[0].extra, mints);
}
