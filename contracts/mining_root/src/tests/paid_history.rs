//! What the root keeps and pays of earlier work, and the bytes and sums of its reward parameters
//! (`TEE_Boosts_NACKL.md` §5; `TEE_Boosts_NACKL_Vote.md` §4 and §5; `TEE_Boosts_Migration.md`).
use super::*;

/// B §5 and V §5: a removal takes no earned work back and a new admission keeps the earlier window;
/// an epoch between two windows pays nothing.
#[test]
fn work_of_an_earlier_window_is_paid_after_a_removal_and_a_new_admission() {
    const OTHER: [u8; 32] = [0x5e; 32];
    let mut state = st(&configured(1_000));
    let mut other = state.votes.listed[0].clone();
    other.endpoint = OTHER;
    state.votes.listed.push(other);
    let root = effective_population(&state.to_bytes(), &[(0, 1)]);
    let work = call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 5), 10);
    let root = ok(&root, work).0;
    // The work of another provider gives epoch 1000 a record.
    let between = TapInput {
        provider: OTHER,
        ..TapInput::from_body(&tap(1, 1_000, 0, 5)).unwrap()
    };
    let work = call(boosts(1), method::ROOT_GET_TAP, between.to_body(), 1_010);
    let root = ok(&root, work).0;

    let request = |epoch, provider| {
        let claim = claim_by(provider, 1, epoch, &[(0, 5)]);
        funded(call(boosts(1), method::ROOT_TAP_REWARD, claim, 3_001))
    };
    for (removed, admitted_again) in [(false, false), (true, false), (true, true)] {
        let mut state = st(&root);
        if removed {
            state.votes.listed[0].removed = Some((1_000, T0));
        }
        if admitted_again {
            let mut again = st(&root).votes.listed[0].clone();
            again.admitted_epoch = 2_000;
            state.votes.listed.push(again);
        }
        let root = state.to_bytes();
        assert_forward(&ok(&root, request(0, PROVIDER)).1, 1, 330_000);
        assert_eq!(
            requested_nackl(&ok(&root, request(1_000, OTHER)).1),
            330_000
        );
        let unpaid = if removed { 0 } else { 330_000 };
        assert_eq!(
            requested_nackl(&ok(&root, request(1_000, PROVIDER)).1),
            unpaid
        );
    }
}

/// B §5: a reward sum beyond `uint128`, of one request or of the stored total, refuses the whole
/// request.
#[test]
fn a_reward_sum_beyond_uint128_refuses_the_whole_request() {
    const SHARE: u128 = 1 << 126;
    let mut state = st(&configured(1));
    let mut epoch = TapEpoch {
        epoch: 0,
        basic_reward: 1 << 46,
        taps: [0; MAMABOARD_LEVELS],
        coefficients: [0; MAMABOARD_VECTOR_SIZE],
    };
    epoch.taps[0] = 1;
    epoch.coefficients[..3].copy_from_slice(&[1, 1 << 34, 1 << 34]);
    state.taps = vec![epoch];
    // Each of these portions earns 2^46 * 2^46 * 2^34 / 1, and no level more than two of them.
    let portions = [(1, 1 << 46), (1, 1 << 46), (2, 1 << 46), (2, 1 << 46)];
    for (reward_sum, count, fits) in [
        (0, 3, true),
        (0, 4, false),
        (u128::MAX - SHARE, 1, true),
        (u128::MAX - SHARE + 1, 1, false),
    ] {
        state.reward.reward_sum = reward_sum;
        let root = state.to_bytes();
        let claim = claim(1, 0, &portions[..count]);
        let request = funded(call(boosts(1), method::ROOT_TAP_REWARD, claim, 2_001));
        if fits {
            let (after, out) = ok(&root, request);
            assert_eq!(requested_nackl(&out), count as u128 * SHARE);
            let sum = st(&after).reward.reward_sum;
            assert_eq!(sum, reward_sum + count as u128 * SHARE);
            continue;
        }
        let raw = testing::raw_input(&root, &request);
        let input = avm_contract_sdk::decode_message_input(&raw).unwrap();
        let (out, mints) =
            <MiningRoot as avm_contract_sdk::MintContract>::process_mint_message(input);
        assert_eq!(out.status_code, status::FULL);
        assert!(mints.is_empty());
        refused(&root, request, status::FULL);
    }
}

/// B §5: the seven values of `set_params`, their widths and their order.
#[test]
fn set_params_reads_its_seven_values_in_the_order_of_the_canon() {
    let words = [13u32, 14, 15, 16, 17].map(u32::to_le_bytes);
    let sums = [11u128, 12].map(u128::to_le_bytes);
    let body = common::abi_bytes(&[sums.concat(), words.concat()].concat());
    let set = call(multisig(), method::ROOT_SET_PARAMS, body, 1);
    let (root, out) = ok(&unconfigured(), set);
    let reward = st(&root).reward;
    let published = out
        .event_intents
        .iter()
        .find(|e| e.event_name == "tee.mining_root.reward")
        .unwrap();
    for (name, stored, value) in [
        ("reward_sum", reward.reward_sum, 11),
        ("reward_adjustment", reward.reward_adjustment, 12),
        ("reward_period", reward.reward_period.into(), 13),
        ("min_reward_period", reward.min_reward_period.into(), 14),
        ("reward_last_time", reward.reward_last_time.into(), 15),
        ("calc_reward_num", reward.calc_reward_num.into(), 16),
        ("network_start", reward.network_start.into(), 17),
    ] {
        assert_eq!(stored, value, "{name}");
        assert_eq!(testing::field(published, name), Some(value), "{name}");
    }
}

/// G: `set_params` replaces the reward parameters alone; the root keeps its own epochs, its members
/// of each level and the locked NACKL.
#[test]
fn set_params_keeps_the_epochs_the_levels_and_the_locked_nackl() {
    let mut root = configured(1_000);
    for (seller, new_level) in [(1, 3), (2, 5)] {
        let mut joined = LevelUpdate::from_body(&level(seller, true, 0, new_level)).unwrap();
        joined.imported = 700;
        let joined = joined.to_body();
        let joined = call(boosts(seller), method::ROOT_LEVEL_TRANSITION, joined, 10);
        root = ok(&root, joined).0;
    }
    let work = call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 3, 5), 10);
    let mut expected = st(&ok(&root, work).0);
    assert_eq!(expected.taps[0].taps[3], 5);
    assert_eq!((expected.levels[3], expected.levels[5]), (1, 1));
    assert_eq!(expected.total_locked, 1_400);

    let set = config(2_000).to_body();
    let set = call(multisig(), method::ROOT_SET_PARAMS, set, 10);
    let (after, _) = ok(&expected.to_bytes(), set);
    expected.reward = config(2_000);
    assert_eq!(st(&after), expected);
}

/// B §5: idle seconds of a Boosts whose code is not in the list are published as seconds, with epoch
/// 0, and nothing is credited.
#[test]
fn idle_seconds_of_an_unlisted_code_are_published_and_not_credited() {
    let root = fresh();
    for code in [[0x0c; 32], [0; 32], tee_market_api::MIXED_BOOSTS_CODE] {
        let idle = tee_market_api::Idle {
            wallet_key: key(1),
            endpoint: PROVIDER,
            earned_from: 100,
            earned_to: 250,
            code,
        };
        let idle = funded(call(boosts(1), method::ROOT_IDLE, idle.to_body(), 1_010));
        let (_, out) = ok(&root, idle);
        assert!(out.outbound_intents.is_empty());
        let [outdated] = &out.event_intents[..] else {
            panic!("one event")
        };
        assert_eq!(outdated.event_name, "tee.mining_root.outdated");
        assert_eq!(testing::field(outdated, "amount"), Some(150));
        assert_eq!(testing::field(outdated, "epoch"), Some(0));
        let fields = testing::fields(outdated);
        let value = |name| &fields.iter().find(|(field, _)| field == name).unwrap().1;
        assert_eq!(value("boosts"), &boosts(1).0);
        assert_eq!(value("code"), &code);
    }
}

/// V §4: the last funds of a proposal come from a contract of the root's DApp; nobody else moves the
/// time of a window with them.
#[test]
fn the_last_funds_of_a_proposal_come_only_from_the_roots_dapp() {
    let mut state = st(&fresh());
    state.votes.listed[0].removed = Some((1_000, T0));
    let root = state.to_bytes();
    let deposit = |from| {
        let body = common::abi_bytes(&[]);
        let mut deposit = at(multisig(), method::ROOT_VOTE_FUNDS, body, 500, T0 + 50);
        deposit.from = from;
        deposit
    };
    let child = Address::new(shared().gosh, [0x77; 32]);
    let (after, _) = ok(&root, deposit(Caller::Internal(avm(child))));
    assert_eq!(st(&after).votes.listed[0].removed, Some((1_000, T0 + 50)));
    let stranger = Address::new([0x66; 32], child.account_id());
    for from in [
        Caller::Internal(avm(stranger)),
        Caller::External([0x77; 32]),
    ] {
        refused(&root, deposit(from), status::UNAUTHORIZED);
    }
}

#[test]
fn the_seven_words_replace_only_the_reward_settings_while_seven_units_stay_locked() {
    let mut buy = LevelUpdate::from_body(&level(1, true, 0, 3)).unwrap();
    buy.imported = 7;
    let base = ok(
        &configured(1_000),
        call(boosts(1), method::ROOT_LEVEL_TRANSITION, buy.to_body(), 10),
    )
    .0;
    let before = st(&base);
    assert_eq!(before.total_locked, 7);
    let next = config(2_000);
    let body = next.to_body();
    refused(
        &base,
        call(a(8), method::ROOT_SET_PARAMS, body.clone(), 11),
        status::UNAUTHORIZED,
    );
    let (updated, _) = ok(&base, call(multisig(), method::ROOT_SET_PARAMS, body, 11));
    let mut expected = before;
    expected.reward = next;
    assert_eq!(st(&updated), expected);
    assert_eq!(st(&updated).total_locked, 7);
}

#[test]
fn params_code_selection_and_migration_all_require_the_same_multisig() {
    let root = configured(1_000);
    let mut upgrade = b"ACUG".to_vec();
    upgrade.extend([33; 32]);
    upgrade.extend([44; 32]);
    upgrade.extend(0u32.to_le_bytes());
    let codes = vec![[0x51u8; 32]].to_body();
    for (selector, payload) in [
        (method::ROOT_SET_PARAMS, config(2_000).to_body()),
        (method::ROOT_SET_BOOSTS_CODES, codes),
        (method::CODE_UPGRADE, upgrade.clone()),
    ] {
        for from in [a(8), boosts(1), k1::wallet(&shared(), &key(1))] {
            refused(
                &root,
                call(from, selector, payload.clone(), 10),
                status::UNAUTHORIZED,
            );
        }
        let out = testing::call::<MiningRoot>(&root, call(multisig(), selector, payload, 10));
        assert_eq!(out.status_code, 0);
        if selector == method::CODE_UPGRADE {
            assert_eq!(testing::state(&out), root);
            assert!(out.code_upgrade_intent.is_some());
        }
    }
    upgrade[68] = 1;
    upgrade.push(7);
    let invalid =
        testing::call::<MiningRoot>(&root, call(multisig(), method::CODE_UPGRADE, upgrade, 10));
    assert_eq!(invalid.status_code, status::MALFORMED);
    assert!(invalid.code_upgrade_intent.is_none());
    assert!(invalid.state_update.is_none());
}

#[test]
fn an_absent_epoch_and_a_zero_share_both_leave_the_reward_unminted() {
    let start = effective_population(&configured(1_000), &[(0, 1)]);
    let (worked, _) = ok(
        &start,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 5), 10),
    );
    let mut tiny = st(&worked);
    tiny.taps[0].basic_reward = 1;
    let worked = tiny.to_bytes();
    for (epoch, units) in [(1_000, 5), (0, 1)] {
        let c = funded(call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, epoch, &[(0, units)]),
            3_010,
        ));
        let (after, out) = ok(&worked, c);
        assert!(out.outbound_intents.is_empty());
        assert_eq!(st(&after).reward.reward_sum, st(&worked).reward.reward_sum);
        assert_eq!(st(&after).total_locked, st(&worked).total_locked);
        let paid = out
            .event_intents
            .iter()
            .find(|e| e.event_name == event::ROOT_PAID);
        if epoch == 0 {
            assert_eq!(testing::field(paid.unwrap(), "amount"), Some(0));
        } else {
            assert!(paid.is_none());
        }
    }
}
