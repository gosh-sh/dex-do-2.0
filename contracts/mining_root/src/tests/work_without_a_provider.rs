//! Vote §5: work that names no provider is neither tapped nor paid.
use super::*;

const WORK: u128 = 5;
const EPOCH: u64 = 1_000;

/// A tap of an accepted code that names no provider, and a tap that ends before both of them.
#[test]
fn work_without_a_provider_enters_no_tap_record() {
    let root = effective_population(&configured(1_000), &[(0, 1)]);
    let unnamed = TapInput {
        provider: [0; 32],
        ..TapInput::from_body(&tap(1, EPOCH, 0, WORK)).unwrap()
    };
    let raw = unnamed.to_bytes();
    let short = common::abi_bytes(&raw[..raw.len() - 64]);
    let refusal = call(boosts(1), method::ROOT_GET_TAP, short, 1_001);
    refused(&root, refusal, status::MALFORMED);

    let work = call(boosts(1), method::ROOT_GET_TAP, unnamed.to_body(), 1_001);
    let (after, out) = ok(&root, work);
    assert!(st(&after).taps.iter().all(|epoch| epoch.epoch != EPOCH));
    let skip = out.event_intents.last().unwrap();
    assert_eq!(skip.event_name, event::ROOT_INELIGIBLE);
    assert_eq!(testing::field(skip, "amount"), Some(WORK));
    assert_eq!(testing::field(skip, "epoch"), Some(EPOCH.into()));
}

/// Work that names its provider makes the epoch payable, but only to itself.
#[test]
fn a_claim_without_a_provider_mints_nothing() {
    let root = effective_population(&configured(1_000), &[(0, 1)]);
    let named = tap(1, EPOCH, 0, WORK);
    let (root, _) = ok(&root, call(boosts(1), method::ROOT_GET_TAP, named, 1_001));
    for (provider, paid) in [([0; 32], false), (PROVIDER, true)] {
        let claim = claim_by(provider, 1, EPOCH, &[(0, WORK)]);
        let request = funded(call(boosts(1), method::ROOT_TAP_REWARD, claim, 3_001));
        let (after, out) = ok(&root, request);
        let reward = requested_nackl(&out);
        assert_eq!(reward > 0, paid);
        assert_eq!(
            st(&after).reward.reward_sum,
            st(&root).reward.reward_sum + reward
        );
    }
}
