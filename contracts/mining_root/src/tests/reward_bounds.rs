//! The numbers of the reward rules, each at its value and one step beyond (`TEE_Boosts_NACKL.md` §5).
use super::*;

/// B §5, the example of the canon: every portion is floored alone, so two portions of level 2 earn
/// 42 each and together less than the 85 of their sum.
#[test]
fn two_portions_earn_their_own_floors_and_less_than_their_sum() {
    let mut state = st(&configured(1));
    let mut epoch = TapEpoch {
        epoch: 0,
        basic_reward: 100,
        taps: [0; MAMABOARD_LEVELS],
        coefficients: [0; MAMABOARD_VECTOR_SIZE],
    };
    (epoch.taps[0], epoch.taps[2]) = (1, 2);
    (epoch.coefficients[0], epoch.coefficients[2]) = (1 << 32, 3 << 32);
    state.taps = vec![epoch];
    let root = state.to_bytes();
    let paid = |seller, portions: &[(u8, u128)]| {
        let claim = claim(seller, 0, portions);
        let claim = call(boosts(seller), method::ROOT_TAP_REWARD, claim, 2_001);
        let (after, out) = ok(&root, funded(claim));
        assert_eq!(st(&after).reward.reward_sum, requested_nackl(&out));
        requested_nackl(&out)
    };
    assert_eq!(paid(1, &[(2, 1), (2, 1)]), 84);
    assert_eq!(paid(1, &[(2, 2)]), 85);
    assert_eq!(paid(2, &[(0, 1)]), 14);
}

/// M §G6: a `tap_reward` carries 0.01 SHELL, which also pays for the answer.
#[test]
fn a_reward_request_carries_exactly_ten_million_units() {
    let root = effective_population(&configured(1_000), &[(0, 1)]);
    let work = call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 5), 10);
    let root = ok(&root, work).0;
    let request = |shell| {
        let claim = claim(1, 0, &[(0, 5)]);
        let mut request = call(boosts(1), method::ROOT_TAP_REWARD, claim, 2_001);
        request.value = vec![(SHELL_CURRENCY_ID, shell)];
        request
    };
    refused(
        &root,
        request(tee_market_api::ROOT_CREDIT_REPLY_FUNDING - 1),
        1_007,
    );
    let (_, out) = ok(&root, request(tee_market_api::ROOT_CREDIT_REPLY_FUNDING));
    assert_eq!(requested_nackl(&out), 330_000);
}

/// B §5: a newly listed code starts at the next epoch and at the chain time of the call; a code that
/// a new list keeps also keeps its start.
#[test]
fn a_kept_boosts_code_keeps_its_start_and_a_new_one_starts_with_the_call() {
    let (kept, new) = ([0x0c; 32], [0x0d; 32]);
    let list = |root: &[u8], codes: Vec<[u8; 32]>, seq, time| {
        let set = at(
            multisig(),
            method::ROOT_SET_BOOSTS_CODES,
            codes.to_body(),
            seq,
            time,
        );
        ok(root, set).0
    };
    let root = list(&fresh(), vec![kept], 1_500, T0);
    let root = list(&root, vec![new, kept], 2_500, T0 + 100);
    let codes = st(&root).votes.boosts_codes;
    let starts: Vec<_> = codes
        .iter()
        .map(|c| (c.code, c.from_epoch, c.from_time))
        .collect();
    assert_eq!(starts, [(new, 3_000, T0 + 100), (kept, 2_000, T0)]);
}

/// B §5: the adjustment is calculated again when more than `min_reward_period` seconds passed.
#[test]
fn the_adjustment_waits_for_the_whole_reward_period() {
    let config = RewardConfig {
        calc_reward_num: 7,
        min_reward_period: 520_000,
        ..config(900)
    };
    let set = call(multisig(), method::ROOT_SET_PARAMS, config.to_body(), 1);
    let root = ok(&fresh(), set).0;
    for (time, calculated) in [(T0 + 520_000, 7), (T0 + 520_001, 8)] {
        let work = at(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 1), 10, time);
        let root = ok(&root, work).0;
        assert_eq!(st(&root).reward.calc_reward_num, calculated);
    }
}

/// B §5: a record is created only inside the 6000-block window up to the current epoch, and the root
/// holds at most 32 of them.
#[test]
fn an_epoch_record_starts_at_most_6000_blocks_back_and_is_one_of_32() {
    let work = |epoch, seq| call(boosts(1), method::ROOT_GET_TAP, tap(1, epoch, 0, 1), seq);
    let root = ok(&configured(1), work(12_000, 12_345)).0;
    refused(&root, work(5_000, 12_345), status::CLOSED);
    let root = ok(&root, work(6_000, 12_345)).0;
    let epochs: Vec<_> = st(&root).taps.iter().map(|record| record.epoch).collect();
    assert_eq!(epochs, [12_000, 6_000]);

    let holding = |records: u64| {
        let mut state = st(&root);
        let record = state.taps[0].clone();
        state.epoch_start = 40_000;
        state.taps = (0..records)
            .map(|n| TapEpoch {
                epoch: 1_000 * n,
                ..record.clone()
            })
            .collect();
        state.to_bytes()
    };
    let root = ok(&holding(31), work(39_000, 40_100)).0;
    assert_eq!(st(&root).taps.len(), 32);
    refused(&holding(32), work(39_000, 40_100), status::FULL);
}

#[test]
fn the_frozen_reward_uses_its_low_word_before_each_floor() {
    for basic_reward in [100, (1u128 << 64) + 100] {
        for empty in [true, false] {
            let mut s = st(&configured(1));
            let mut e = TapEpoch {
                epoch: 0,
                basic_reward,
                taps: [0; MAMABOARD_LEVELS],
                coefficients: [0; MAMABOARD_VECTOR_SIZE],
            };
            if !empty {
                (e.taps[0], e.taps[2]) = (1, 2);
            }
            (e.coefficients[0], e.coefficients[2]) = (1 << 32, 3 << 32);
            s.taps = vec![e];
            for (seller, work, expected) in
                [(1, &[(2, 1u128), (2, 1)][..], 84), (2, &[(0, 1)][..], 14)]
            {
                let body = claim(seller, 0, work);
                let (after, out) = ok(
                    &s.to_bytes(),
                    funded(call(boosts(seller), method::ROOT_TAP_REWARD, body, 2001)),
                );
                let reward = if empty { 0 } else { expected };
                assert_eq!(requested_nackl(&out), reward);
                assert_eq!(st(&after).reward.reward_sum, reward);
                assert_eq!(out.outbound_intents.is_empty(), empty);
            }
        }
    }
}

#[test]
fn a_reward_configuration_over_the_schedule_opens_an_unpaid_epoch() {
    let mut base = config(1000);
    base.reward_sum = 1_000_000_000_000_000_000;
    base.network_start = T0;
    base.reward_last_time = T0;
    base.calc_reward_num = 0;
    let set = call(multisig(), method::ROOT_SET_PARAMS, base.to_body(), 1);
    let start = ok(&fresh(), set).0;
    let s = effective_population(&start, &[(0, 1)]);
    let (zero, _) = ok(
        &s,
        at(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 1), 10, T0 + 1),
    );
    assert_eq!(st(&zero).reward.reward_adjustment, 0);
    assert_eq!(st(&zero).taps[0].basic_reward, 0);
    let (same, out) = ok(
        &zero,
        funded(call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, 0, &[(0, 1)]),
            2001,
        )),
    );
    assert_eq!(st(&same).reward.reward_sum, base.reward_sum);
    assert!(out.outbound_intents.is_empty());
    assert_eq!(requested_nackl(&out), 0);
}

#[test]
fn the_last_unit_and_the_first_rejected_one_for_work_and_history() {
    let root = configured(1);
    let work = |amount| call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, amount), 10);
    for seed in [1u64, 2, u64::MAX - 1] {
        let (s, _) = ok(&root, work(u128::from(seed)));
        let room = u128::from(u64::MAX - seed);
        refused(&s, work(room + 1), 1004);
        let (full, _) = ok(&s, work(room));
        assert_eq!(st(&full).taps[0].taps[0], u64::MAX);
        refused(&full, work(1), 1004);
    }
    for adjustment in [u128::MAX / 330, u128::MAX / 330 + 1] {
        let mut settings = config(adjustment);
        settings.calc_reward_num = 1;
        let s = ok(
            &fresh(),
            call(multisig(), method::ROOT_SET_PARAMS, settings.to_body(), 1),
        )
        .0;
        if adjustment > u128::MAX / 330 {
            refused(&s, work(1), 1004);
        } else {
            let (after, _) = ok(&s, work(1));
            assert_eq!(st(&after).taps[0].basic_reward, adjustment * 330);
        }
    }
}

#[test]
fn the_two_limits_of_a_portion_are_independent_of_the_total_to_be_paid() {
    let mut state = st(&configured(1));
    let mut e = TapEpoch {
        epoch: 0,
        basic_reward: u64::MAX.into(),
        taps: [0; MAMABOARD_LEVELS],
        coefficients: [0; MAMABOARD_VECTOR_SIZE],
    };
    e.taps[0] = 1;
    e.coefficients[0] = 1;
    e.coefficients[2] = u64::MAX;
    for (basic, weight, amount, sum, expected) in [
        (u64::MAX, 1, u64::MAX, 0, None),
        (1, 1, 1, u128::MAX - 1, Some(1)),
        (1, 1, 1, u128::MAX, None),
        (u64::MAX, u64::MAX, u64::MAX, 0, None),
    ] {
        e.basic_reward = basic.into();
        e.coefficients[2] = weight;
        state.taps = vec![e.clone()];
        state.reward.reward_sum = sum;
        let root = state.to_bytes();
        let request = funded(call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, 0, &[(2, amount.into())]),
            2001,
        ));
        if let Some(value) = expected {
            let (after, out) = ok(&root, request);
            assert_eq!(requested_nackl(&out), value);
            assert_eq!(st(&after).reward.reward_sum, sum + value);
        } else {
            let raw = testing::raw_input(&root, &request);
            let (out, mints) = <MiningRoot as avm_contract_sdk::MintContract>::process_mint_message(
                avm_contract_sdk::decode_message_input(&raw).unwrap(),
            );
            assert_eq!(out.status_code, status::FULL);
            assert!(
                out.state_update.is_none()
                    && out.event_intents.is_empty()
                    && out.outbound_intents.is_empty()
                    && mints.is_empty()
            );
        }
    }
}

#[test]
fn work_of_the_configuration_epoch_keeps_its_first_price_after_a_parameter_write() {
    let root = effective_population(&configured(1000), &[(0, 1)]);
    let (worked, _) = ok(
        &root,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 1), 10),
    );
    let mut replacement = config(2000);
    replacement.calc_reward_num = 1;
    let (updated, _) = ok(
        &worked,
        call(
            multisig(),
            method::ROOT_SET_PARAMS,
            replacement.to_body(),
            20,
        ),
    );
    let (later, _) = ok(
        &updated,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 1), 30),
    );
    let (two, _) = ok(
        &later,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 1000, 0, 1), 1010),
    );
    for (epoch, units, credit) in [(0, 2, 330000), (1000, 1, 660000)] {
        let (next, out) = ok(
            &two,
            funded(call(
                boosts(1),
                method::ROOT_TAP_REWARD,
                claim(1, epoch, &[(0, units)]),
                3001,
            )),
        );
        assert_eq!(requested_nackl(&out), credit);
        assert_eq!(st(&next).reward.reward_sum, credit);
        assert_eq!(st(&next).taps, st(&two).taps);
    }
}
