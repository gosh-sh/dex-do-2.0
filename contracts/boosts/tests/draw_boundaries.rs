// Compile the contract source with a one-shot digest fixture for exact boundary draws.
// The ordinary Boosts library and its tests use the unmodified hash implementation.
extern crate self as tee_market_api;
extern crate tee_market_api as market_api;

pub use market_api::*;

#[path = "../src/lib.rs"]
pub mod contract;

use avm_contract_sdk::{Caller, EventIntent, EventKind, EventValue};
use common::testing::{self, Call};
use contract::{event as boost_event, Boosts, BoostsState, EffectiveLevel, Membership};
use mamaboard::{
    initial_reset, pack_series, series_class, Series, CHANCES_PPB, PRICES, SERIES_EVENT,
};
use std::cell::Cell;

thread_local! {
    static NEXT_DRAW: Cell<Option<u32>> = const { Cell::new(None) };
}

pub mod blake3 {
    pub fn hash(input: &[u8]) -> [u8; 32] {
        let Some(draw) = super::NEXT_DRAW.take() else {
            return market_api::blake3::hash(input);
        };
        let mut digest = [0; 32];
        digest[..8].copy_from_slice(&u64::from(draw).to_le_bytes());
        digest
    }
}

// GOV-05 and test specification line 306. Each row is price, threshold PPB,
// and board level after failure, in target level order 73 through 96.
const DEFAULT_TERMS: Series = [
    (141_680, 800_000_000, 72),
    (212_520, 786_956_522, 72),
    (708_400, 773_913_043, 73),
    (708_400, 760_869_565, 74),
    (708_400, 747_826_087, 75),
    (1_062_600, 734_782_609, 76),
    (2_833_600, 721_739_130, 77),
    (2_833_600, 708_695_652, 78),
    (3_542_000, 695_652_174, 79),
    (4_250_400, 682_608_696, 80),
    (5_667_200, 669_565_217, 81),
    (6_375_600, 656_521_739, 82),
    (6_375_600, 643_478_261, 83),
    (7_084_000, 630_434_783, 84),
    (11_334_400, 617_391_304, 85),
    (12_751_200, 604_347_826, 86),
    (12_751_200, 591_304_348, 87),
    (12_751_200, 578_260_870, 88),
    (12_751_200, 565_217_391, 89),
    (12_751_200, 552_173_913, 90),
    (17_001_600, 539_130_435, 91),
    (17_001_600, 526_086_957, 92),
    (17_001_600, 513_043_478, 93),
    (17_001_600, 500_000_000, 94),
];

#[test]
fn default_draw_neighbors_preserve_exact_purchase_replay() {
    let defaults: Series = core::array::from_fn(|i| {
        (
            PRICES[72 + i].try_into().unwrap(),
            CHANCES_PPB[72 + i],
            initial_reset(73 + i as u8),
        )
    });
    assert_eq!(defaults, DEFAULT_TERMS);
    let catalog = testing::a(3);
    let root = testing::a(4);
    let wallet = Address::new(testing::DAPP, testing::DAPP);
    let destination = testing::at(5);
    let wallet_key = [6; 32];
    // M W1: the wallet key stands in the metadata of the deploy.
    let mut constructor = testing::envelope(
        [1; 32],
        wallet.account_id(),
        &[],
        &(root, catalog).to_bytes(),
    );
    let metadata = common::event_fields(&[("wallet_key", EventValue::Data(wallet_key.to_vec()))]);
    constructor[284..286].copy_from_slice(&(metadata.len() as u16).to_le_bytes());
    constructor.extend(metadata);
    let mut init = Call::new(
        destination,
        Caller::Internal(common::avm(wallet)),
        0,
        constructor,
        1,
    );
    init.balance = vec![(SHELL_CURRENCY_ID, 100_000 * BOOSTS_BUY_FUNDING)];
    let init = testing::init::<Boosts>(init);
    let mut initial = BoostsState::from_bytes(&testing::state(&init)[1..]).unwrap();
    initial.wallet_key = Some(wallet_key);
    let reads = [(
        catalog,
        EventIntent {
            input_index: 0,
            kind: EventKind::Internal,
            event_class: series_class(4),
            event_name: SERIES_EVENT.into(),
            topics: vec![],
            fields_binary: common::event_fields(&[(
                "levels",
                EventValue::Data(pack_series(&defaults).to_vec()),
            )]),
        },
    )];
    for (before, (price, threshold, reset)) in (72u8..=95).zip(DEFAULT_TERMS) {
        let price = u128::from(price);
        initial.level = before;
        initial.root_level = Some(before);
        initial.membership = Some(Membership {
            effective: Some(EffectiveLevel {
                epoch: 0,
                level: before,
            }),
            ..Membership::default()
        });
        initial.balance = price + 7;
        let mut original = vec![ROLE_BOOSTS];
        initial.encode(&mut original);

        for (draw, after, generation, event_name) in [
            (threshold - 1, before + 1, 0, boost_event::LEVEL),
            (threshold, reset, 1, boost_event::ATTEMPT_FAILED),
            (threshold + 1, reset, 1, boost_event::ATTEMPT_FAILED),
        ] {
            let case = format!("pre-level {before}, threshold {threshold}, draw {draw}");
            let mut request = Call::new(
                destination,
                Caller::Internal(common::avm(wallet)),
                method::BOOSTS_BUY,
                BoostsBuyArgs {
                    wallet_key,
                    levels: 1,
                    expected_level: before,
                    expected_generation: 0,
                }
                .to_body(),
                1,
            );
            request.value = vec![(SHELL_CURRENCY_ID, BOOSTS_BUY_ATTACHMENT)];
            request.balance = vec![(SHELL_CURRENCY_ID, 100_000 * BOOSTS_BUY_FUNDING)];
            NEXT_DRAW.set(Some(draw));
            let fresh = testing::call_with_events::<Boosts>(&original, request.clone(), &reads);
            assert_eq!(fresh.status_code, 0, "{case}");
            assert_eq!(NEXT_DRAW.take(), None, "{case}: fresh attempt must draw");
            let purchased = testing::state(&fresh);
            let state = BoostsState::from_bytes(&purchased[1..]).unwrap();
            assert_eq!(
                (state.level, state.generation, state.balance),
                (after, generation, 7),
                "{case}"
            );
            // The Root learns a change of the level alone: a reset to the level held sends nothing.
            assert_eq!(
                fresh.outbound_intents.len(),
                usize::from(after != before),
                "{case}"
            );
            let outcome = fresh
                .event_intents
                .iter()
                .find(|e| e.event_name == event_name)
                .unwrap_or_else(|| panic!("{case}: missing {event_name}"));

            // The identical business request has no catalog read, no funding,
            // a new block random value and insufficient Boosts for a fresh debit.
            request.value.clear();
            request.balance.clear();
            request.rand = [0xa5; 32];
            NEXT_DRAW.set(Some(draw));
            let replay = testing::call::<Boosts>(&purchased, request);
            assert_eq!(replay.status_code, 0, "{case}: replay");
            assert_eq!(NEXT_DRAW.take(), Some(draw), "{case}: replay drew again");
            assert_eq!(testing::state(&replay), purchased, "{case}: replay state");
            assert!(
                replay.outbound_intents.is_empty(),
                "{case}: replay sent to Root"
            );
            let [receipt] = replay.event_intents.as_slice() else {
                panic!("{case}: replay must emit exactly one receipt");
            };
            assert_eq!(receipt.event_name, boost_event::PURCHASE_REPLAYED, "{case}");
            assert_eq!(
                receipt.topics,
                [common::addr(destination).0.to_vec()],
                "{case}"
            );
            assert_eq!(
                receipt.fields_binary,
                common::event_fields(&[
                    ("balance", EventValue::U128(7)),
                    ("level_after", EventValue::U64(u64::from(after))),
                    ("level_before", EventValue::U64(u64::from(before))),
                    ("price", EventValue::U128(price)),
                    ("root_sent", EventValue::U64(u64::from(after != before))),
                ]),
                "{case}: exact replay receipt"
            );
            assert_eq!(receipt.fields_binary, outcome.fields_binary, "{case}");
        }
    }
}

#[test]
fn draw_matches_the_independent_blake3_vector() {
    #[rustfmt::skip]
    let seed = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\
                 \x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\
                 \x20\x21\x22\x23\x24\x25\x26\x27\x28\x29\x2a\x2b\x2c\x2d\x2e\x2f\
                 \x30\x31\x32\x33\x34\x35\x36\x37\x38\x39\x3a\x3b\x3c\x3d\x3e\x3f\
                 \x40\x41\x42\x43\x44\x45\x46\x47\x48\x49\x4a\x4b\x4c\x4d\x4e\x4f\
                 \x50\x51\x52\x53\x54\x55\x56\x57\x58\x59\x5a\x5b\x5c\x5d\x5e\x5f\
                 \x78\x56\x34\x12\x52";
    let rand = seed[..32].try_into().unwrap();
    let address = Address(seed[32..96].try_into().unwrap());
    let generation = u32::from_le_bytes(seed[96..100].try_into().unwrap());
    let before = seed[100];
    let draw = 815_996_325;
    assert!(!boosts::attempt_succeeds(
        rand, &address, generation, before, draw
    ));
    assert!(boosts::attempt_succeeds(
        rand,
        &address,
        generation,
        before,
        draw + 1
    ));
}
