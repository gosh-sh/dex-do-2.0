use super::*;
use crate::math_oracle as oracle;
use common::{
    avm,
    testing::{self, a, shared, Call},
};
use tee_market_api::{Tap, CALLBACK_FEE};

/// The selector of the former separate minter, whose late callbacks the root ignores.
const MINTER_MINT: u64 = 0xc4db2a1a22cdefc6;

const T0: u32 = 1_000_000;
const PROVIDER: [u8; 32] = [0x9d; 32];
/// The `selected_code_id` every test call runs with.
const CODE: [u8; 32] = [8; 32];

fn me() -> Address {
    k1::mining_root(&shared())
}
fn multisig() -> Address {
    k1::multisig(&shared())
}
fn key(n: u16) -> [u8; 32] {
    let mut k = [0x5a; 32];
    k[..2].copy_from_slice(&n.to_le_bytes());
    k
}
fn boosts(n: u16) -> Address {
    let w = k1::wallet(&shared(), &key(n));
    k1::boosts(&shared(), &w)
}
fn at(from: Address, method: u64, body: Vec<u8>, seq: u32, time: u32) -> Call {
    let mut c = Call::new(avm(me()), Caller::Internal(avm(from)), method, body, time);
    c.seq_no = seq;
    c.balance = vec![(2, 1_000_000)];
    // Every call leaves the root its fee unless a test attaches more.
    c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_FEE)];
    c
}
fn call(from: Address, method: u64, body: Vec<u8>, seq: u32) -> Call {
    at(from, method, body, seq, T0)
}
fn fresh() -> Vec<u8> {
    let init = k1::shared_init(&shared());
    let c = call(
        multisig(),
        0,
        testing::envelope(
            shared().ids.packages.mining_root,
            shared().gosh,
            k1::MINING_ROOT_SALT,
            &init,
        ),
        1,
    );
    let mut s = st(&testing::state(&testing::init::<MiningRoot>(c)));
    s.votes.listed.push(crate::vote::Listed {
        endpoint: PROVIDER,
        admitted_epoch: 0,
        admitted_at: 0,
        removed: None,
    });
    s.votes.boosts_codes = vec![crate::vote::BoostsCode {
        code: CODE,
        from_epoch: 0,
        from_time: 0,
    }];
    s.to_bytes()
}
fn st(raw: &[u8]) -> State {
    State::from_bytes(raw).unwrap()
}
/// A reward claim runs through the SDK mint dispatch: the root mints exactly
/// the NACKL it forwards. Other calls are ordinary messages.
fn ok(s: &[u8], c: Call) -> (Vec<u8>, MessageOutput) {
    if c.method != method::ROOT_TAP_REWARD || c.callback.is_some() {
        let o = testing::call::<MiningRoot>(s, c);
        return (testing::applied(s, &o), o);
    }
    let raw = testing::raw_input(s, &c);
    let (o, mints) = <MiningRoot as avm_contract_sdk::MintContract>::process_mint_message(
        avm_contract_sdk::decode_message_input(&raw).unwrap(),
    );
    avm_contract_sdk::encode_mint_output(&o, &mints).unwrap();
    let minted: u128 = mints
        .iter()
        .map(|m| {
            assert_eq!(m.currency_id, NACKL_CURRENCY_ID);
            m.amount
        })
        .sum();
    assert_eq!(minted, requested_nackl(&o));
    // Without the system mint the same claim cannot pay.
    let plain = testing::call::<MiningRoot>(s, c);
    if minted > 0 {
        assert_eq!(plain.status_code, MINT_UNAVAILABLE);
    } else {
        assert_eq!(plain, o);
    }
    (testing::applied(s, &o), o)
}
fn refused(s: &[u8], c: Call, status: u32) {
    let o = testing::call::<MiningRoot>(s, c);
    assert_eq!(o.status_code, status, "{o:?}");
    assert!(
        o.state_update.is_none()
            && o.outbound_intents.is_empty()
            && o.event_intents.is_empty()
            && o.code_upgrade_intent.is_none()
    );
}
fn tap(n: u16, epoch: u64, level: u8, amount: u128) -> Vec<u8> {
    TapInput {
        amount,
        epoch,
        level,
        wallet_key: key(n),
        provider: PROVIDER,
        code: CODE,
    }
    .to_body()
}
fn level(n: u16, join: bool, old: u8, new: u8) -> Vec<u8> {
    LevelUpdate {
        unlocked: 0,
        wallet_key: key(n),
        join,
        old_level: old,
        new_level: new,
        imported: 0,
    }
    .to_body()
}
fn claim(n: u16, epoch: u64, portions: &[(u8, u128)]) -> Vec<u8> {
    claim_by(PROVIDER, n, epoch, portions)
}
fn claim_by(provider: [u8; 32], n: u16, epoch: u64, portions: &[(u8, u128)]) -> Vec<u8> {
    TapReward {
        epoch,
        wallet_key: key(n),
        portions: portions
            .iter()
            .map(|&(level, amount)| Tap {
                epoch,
                level,
                amount,
                provider,
            })
            .collect(),
        code: CODE,
    }
    .to_body()
}
fn funded(mut c: Call) -> Call {
    c.value = vec![(SHELL_CURRENCY_ID, REPLY_ROUTE)];
    c
}
/// A minted reward as it leaves the root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reward {
    to: Address,
    amount: u128,
}
/// NACKL the root minted and forwarded; zero when it sent nothing.
fn requested_nackl(o: &MessageOutput) -> u128 {
    assert_eq!(o.status_code, 0, "{o:?}");
    match o.outbound_intents.as_slice() {
        [] => 0,
        [m] => reward_of(m).amount,
        _ => panic!("expected at most one reward: {o:?}"),
    }
}
fn reward_of(m: &OutboundIntent) -> Reward {
    assert_eq!(m.method_id, method::BOOSTS_NACKL);
    assert_eq!(m.fuel_fee_shells, MINING_FUEL);
    Reward {
        to: addr(m.destination),
        amount: m
            .extra
            .iter()
            .filter(|c| c.currency_id == NACKL_CURRENCY_ID)
            .map(|c| c.amount)
            .sum(),
    }
}
fn config(adj: u128) -> RewardConfig {
    RewardConfig {
        reward_adjustment: adj,
        ..RewardConfig::genesis(T0)
    }
}
fn configured(adj: u128) -> Vec<u8> {
    ok(
        &fresh(),
        call(
            multisig(),
            method::ROOT_SET_PARAMS,
            config(adj).to_body(),
            1,
        ),
    )
    .0
}

#[test]
fn deployment_and_governance_are_full_multisig_address_only() {
    let init = k1::shared_init(&shared());
    let deploy = testing::envelope(
        shared().ids.packages.mining_root,
        shared().gosh,
        k1::MINING_ROOT_SALT,
        &init,
    );
    testing::only_the_multisig_deploys::<MiningRoot>(avm(me()), &deploy);
    let s = fresh();
    assert_eq!(st(&s).reward, RewardConfig::genesis(T0));
    assert_eq!(st(&s).shared, shared());
    for from in [
        a(7),
        Address::new([7; 32], shared().gosh),
        boosts(1),
        k1::wallet(&shared(), &key(1)),
    ] {
        refused(
            &s,
            call(from, method::ROOT_SET_PARAMS, config(5).to_body(), 1),
            status::UNAUTHORIZED,
        );
    }
    let (s, o) = ok(
        &s,
        call(multisig(), method::ROOT_SET_PARAMS, config(5).to_body(), 1),
    );
    assert_eq!(st(&s).reward, config(5));
    assert_eq!(o.event_intents[0].event_name, event::ROOT_REWARD);
    // K1 line 14: the GOSH multisig deploys only in its own DApp; in another
    // DApp only that DApp's first contract does.
    let mut c = call(multisig(), 0, deploy.clone(), 1);
    c.to.dapp_id[0] ^= 1;
    assert_eq!(
        testing::init::<MiningRoot>(c.clone()).status_code,
        status::UNAUTHORIZED
    );
    c.from = Caller::Internal(AccountAddress {
        dapp_id: c.to.dapp_id,
        account_id: c.to.dapp_id,
    });
    assert_eq!(testing::init::<MiningRoot>(c).status_code, 0);
}

#[test]
fn the_separate_minter_methods_are_gone() {
    // The former `set_minter` and `nackl_minted` selectors.
    for m in [0x6e7feb6468759e81, 0x37baca97fa3e9ab5] {
        refused(
            &fresh(),
            call(multisig(), m, a(42).to_body(), 1),
            status::MALFORMED,
        );
    }
}

#[test]
fn an_external_deploy_is_an_unused_copy_and_a_publication_init_is_malformed() {
    let deploy = |from: Caller, owner: [u8; 32], init: &[u8]| {
        let mut c = call(
            multisig(),
            0,
            testing::envelope(
                shared().ids.packages.mining_root,
                owner,
                k1::MINING_ROOT_SALT,
                init,
            ),
            1,
        );
        c.from = from;
        testing::init::<MiningRoot>(c)
    };
    let init = k1::shared_init(&shared());
    let external = testing::state(&deploy(Caller::External([3; 32]), shared().gosh, &init));
    let mut unlisted = st(&fresh());
    unlisted.votes.listed.clear();
    unlisted.votes.boosts_codes.clear();
    assert_eq!(st(&external), unlisted);
    assert_eq!(
        external[0],
        ROLE_CATALOG_MINING_ROOT | ROLE_VOTES | ROLE_ROOT_META
    );
    let longer = [init.as_slice(), &[0]].concat();
    for bad in [
        &[tee_market_api::ROLE_PUBLICATION][..],
        &init[1..],
        &longer[..],
    ] {
        for from in [Caller::External([3; 32]), Caller::Internal(avm(multisig()))] {
            let o = deploy(from, shared().gosh, bad);
            assert_eq!(o.status_code, status::MALFORMED);
            assert!(o.state_update.is_none() && o.event_intents.is_empty());
        }
    }
    // Owner `gosh`: another owner is another, unused root that knows no
    // canonical Boosts of the real `gosh`.
    let copy = testing::state(&deploy(Caller::Internal(avm(multisig())), [5; 32], &init));
    assert_eq!(st(&copy).shared, k1::shared(&[5; 32], &shared().ids));
    refused(
        &copy,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, true, 0, 50),
            1,
        ),
        status::UNAUTHORIZED,
    );
}

#[test]
fn level_transitions_only_from_the_canonical_boosts_of_the_named_wallet() {
    let s = fresh();
    // A forged sender, another wallet's Boosts, or the wallet itself: no effects.
    let wallet = k1::wallet(&shared(), &key(1));
    let b = boosts(1);
    // K1: the Boosts is proven by its DApp (the wallet's) and its account.
    let elsewhere = Address::new(shared().gosh, b.account_id());
    let other_account = Address::new(b.dapp_id(), [0x5b; 32]);
    for from in [
        a(8),
        boosts(2),
        wallet,
        multisig(),
        elsewhere,
        other_account,
    ] {
        refused(
            &s,
            call(
                from,
                method::ROOT_LEVEL_TRANSITION,
                level(1, true, 0, 50),
                1,
            ),
            status::UNAUTHORIZED,
        );
    }
    refused(
        &s,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, true, 0, MAMABOARD_LEVELS as u8),
            1,
        ),
        status::MALFORMED,
    );
    let (s, o) = ok(
        &s,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, true, 0, 3),
            1,
        ),
    );
    assert_eq!(o.event_intents[0].event_name, event::ROOT_LEVEL);
    let l = st(&s).levels;
    assert_eq!((l[0], l[3]), (0, 1));
    // Delivery order does not matter: a later move may arrive first.
    let (s1, o) = ok(
        &s,
        call(
            boosts(2),
            method::ROOT_LEVEL_TRANSITION,
            level(2, false, 5, 6),
            1,
        ),
    );
    let negative = o
        .event_intents
        .iter()
        .find(|e| e.event_name == event::ROOT_COUNTS && testing::field(e, "level") == Some(5))
        .unwrap();
    assert_eq!(testing::field(negative, "count"), Some(1));
    assert_eq!(testing::field(negative, "negative"), Some(1));
    assert!(testing::event_size(negative) <= 500);
    let (s1, _) = ok(
        &s1,
        call(
            boosts(2),
            method::ROOT_LEVEL_TRANSITION,
            level(2, true, 0, 5),
            1,
        ),
    );
    let l = st(&s1).levels;
    assert_eq!((l[0], l[3], l[5], l[6]), (0, 1, 0, 1));
}

#[test]
fn thousands_of_sellers_do_not_grow_or_brick_the_root() {
    let mut s = configured(1);
    let size = s.len();
    for n in 0..5_000u16 {
        s = ok(
            &s,
            call(
                boosts(n),
                method::ROOT_LEVEL_TRANSITION,
                level(n, true, 0, (n % 70) as u8),
                1,
            ),
        )
        .0;
        s = ok(
            &s,
            call(boosts(n), method::ROOT_GET_TAP, tap(n, 0, 1, 1), 1),
        )
        .0;
        // Each canonical Boosts claims its epoch once; the root keeps no list.
    }
    let state = st(&s);
    assert_eq!(state.levels.iter().sum::<i64>(), 5_000);
    assert_eq!(state.taps.len(), 1);
    assert_eq!(state.taps[0].taps[1], 5_000);
    // Only the bounded epoch record grows: header, per-level work and the
    // fixed200u64 coefficient snapshot; seller count adds no state.
    assert_eq!(
        s.len(),
        size + 8 + 16 + 8 * MAMABOARD_LEVELS + 8 * MAMABOARD_VECTOR_SIZE
    );
    let (s, o) = ok(
        &s,
        funded(call(
            boosts(7),
            method::ROOT_TAP_REWARD,
            claim(7, 0, &[(1, 1)]),
            2001,
        )),
    );
    assert_eq!(o.status_code, 0);
    let mut body = b"ACUG".to_vec();
    body.extend([33; 32]);
    body.extend([44; 32]);
    body.extend([0; 4]);
    let o = testing::call::<MiningRoot>(&s, call(multisig(), method::CODE_UPGRADE, body, 1));
    assert_eq!(o.status_code, 0);
    assert!(o.code_upgrade_intent.is_some());
}

#[test]
fn code_upgrade_reads_only_the_state_prefix_and_is_owner_only() {
    assert_eq!(method::CODE_UPGRADE, CODE_UPGRADE_METHOD_ID);
    let s = fresh();
    let mut body = b"ACUG".to_vec();
    body.extend([33; 32]);
    body.extend([44; 32]);
    body.extend([0; 4]);
    refused(
        &s,
        call(a(8), method::CODE_UPGRADE, body.clone(), 1),
        status::UNAUTHORIZED,
    );
    let owner = multisig();
    let o = testing::call::<MiningRoot>(&s, call(owner, method::CODE_UPGRADE, body.clone(), 1));
    assert_eq!(testing::state(&o), s);
    assert_eq!(
        o.code_upgrade_intent.unwrap().target_selected_code_id,
        [33; 32]
    );
    // Even a state whose tail no longer decodes can be upgraded away from.
    let mut broken = s.clone();
    broken.truncate(1 + shared().to_bytes().len() + 3);
    let o =
        testing::call::<MiningRoot>(&broken, call(owner, method::CODE_UPGRADE, body.clone(), 1));
    assert_eq!(o.status_code, 0);
    refused(
        &broken,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 1), 1),
        status::MALFORMED,
    );
    for b in [
        body[..71].to_vec(),
        [body.as_slice(), &[0]].concat(),
        vec![0; 72],
    ] {
        refused(
            &s,
            call(owner, method::CODE_UPGRADE, b, 1),
            status::MALFORMED,
        );
    }
}

#[test]
fn k4_lock_code_is_multisig_only_idempotent_and_blocks_upgrade() {
    let s = fresh();
    assert!(!st(&s).code_locked);
    let lock = |state: &[u8], from| {
        testing::call::<MiningRoot>(
            state,
            call(
                from,
                method::LOCK_CODE,
                tee_market_api::RECEIVE_BODY.to_vec(),
                1,
            ),
        )
    };
    let unauthorized = lock(&s, a(8));
    assert_eq!(unauthorized.status_code, status::UNAUTHORIZED);
    let first = lock(&s, multisig());
    assert_eq!(first.status_code, 0);
    let locked = testing::state(&first);
    assert!(st(&locked).code_locked);
    assert_eq!(first.event_intents.len(), 1);
    assert_eq!(first.event_intents[0].event_name, "tee.code.locked");
    assert_eq!(testing::fields(&first.event_intents[0])[0].1, vec![8; 32]);
    let repeated = lock(&locked, multisig());
    assert_eq!(repeated.status_code, 0);
    assert!(repeated.event_intents.is_empty());
    let mut upgrade = b"ACUG".to_vec();
    upgrade.extend([33; 32]);
    upgrade.extend([44; 32]);
    upgrade.extend([0; 4]);
    let refused =
        testing::call::<MiningRoot>(&locked, call(multisig(), method::CODE_UPGRADE, upgrade, 1));
    assert_eq!(refused.status_code, status::UNAUTHORIZED);
}

#[test]
fn legacy_report_and_claim_selectors_are_gone() {
    let s = fresh();
    for name in [
        "mining_root.report",
        "mining_root.claim",
        "boosts.report",
        "boosts.reported",
        "boosts.claim",
    ] {
        let id = u64::from_le_bytes(
            tee_market_api::blake3::hash(name.as_bytes())[..8]
                .try_into()
                .unwrap(),
        );
        refused(
            &s,
            funded(call(boosts(1), id, claim(1, 0, &[(0, 1)]), 9000)),
            status::MALFORMED,
        );
    }
}

#[test]
fn a_tap_creates_its_epoch_and_prunes_only_on_the_first_tap_of_a_newer_epoch() {
    let mut s = configured(1);
    // Records for epochs 0..=6000 while the root advances one epoch at a time.
    for e in 0..=6u64 {
        let seq = (e * 1000 + 10) as u32;
        s = ok(
            &s,
            call(boosts(1), method::ROOT_GET_TAP, tap(1, e * 1000, 0, 1), seq),
        )
        .0;
    }
    assert_eq!(st(&s).taps.len(), 7);
    // Within epoch 7000 the first tap prunes epoch 0 only; later taps prune nothing.
    let (s, o) = ok(
        &s,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 6000, 0, 1), 7_001),
    );
    let pruned: Vec<_> = o
        .event_intents
        .iter()
        .filter(|e| e.event_name == event::ROOT_EPOCH && testing::field(e, "created") == Some(0))
        .collect();
    assert_eq!(pruned.len(), 1);
    let epochs: Vec<_> = st(&s).taps.iter().map(|t| t.epoch).collect();
    assert_eq!(epochs, [1000, 2000, 3000, 4000, 5000, 6000, 7000]);
    // Simulate many stale records: a later epoch still prunes at most five.
    let mut many = st(&s);
    many.taps = (0..12u64)
        .map(|e| TapEpoch {
            epoch: e * 1000,
            basic_reward: 0,
            taps: [0; MAMABOARD_LEVELS],
            coefficients: [0; MAMABOARD_VECTOR_SIZE],
        })
        .collect();
    many.epoch_start = 11_000;
    let raw = many.to_bytes();
    let (raw, _) = ok(
        &raw,
        call(
            boosts(1),
            method::ROOT_GET_TAP,
            tap(1, 11_000, 0, 1),
            11_500,
        ),
    );
    assert_eq!(st(&raw).taps.len(), 12, "same epoch: no pruning");
    let (raw, _) = ok(
        &raw,
        call(
            boosts(1),
            method::ROOT_GET_TAP,
            tap(1, 12_000, 0, 1),
            12_000,
        ),
    );
    let epochs: Vec<_> = st(&raw).taps.iter().map(|t| t.epoch).collect();
    assert_eq!(
        epochs,
        [5000, 6000, 7000, 8000, 9000, 10_000, 11_000, 12_000]
    );
    // Out-of-window and future records are never created.
    refused(
        &raw,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 1000, 0, 1), 12_000),
        status::CLOSED,
    );
    refused(
        &raw,
        call(
            boosts(1),
            method::ROOT_GET_TAP,
            tap(1, 13_000, 0, 1),
            12_999,
        ),
        status::MALFORMED,
    );
}

#[test]
fn the_tap_history_is_capped_with_full_before_any_change() {
    let mut s = st(&configured(1));
    s.epoch_start = 40_000;
    s.taps = (0..MAX_TAP_EPOCHS as u64)
        .map(|i| TapEpoch {
            epoch: 34_000 + 1000 * (i % 4),
            basic_reward: 0,
            taps: [0; MAMABOARD_LEVELS],
            coefficients: [0; MAMABOARD_VECTOR_SIZE],
        })
        .collect();
    let raw = s.to_bytes();
    refused(
        &raw,
        call(
            boosts(1),
            method::ROOT_GET_TAP,
            tap(1, 39_000, 0, 1),
            40_100,
        ),
        status::FULL,
    );
    // An existing record still accepts taps at the cap.
    ok(
        &raw,
        call(
            boosts(1),
            method::ROOT_GET_TAP,
            tap(1, 34_000, 0, 1),
            40_100,
        ),
    );
    let mut over = raw.clone();
    over[1 + shared().to_bytes().len() + 1 + 52 + 8] = (MAX_TAP_EPOCHS + 1) as u8;
    assert!(State::from_bytes(&over).is_err());
}

#[test]
fn a_reward_request_for_a_missing_history_does_nothing() {
    let s = configured(1_000);
    let (s, _) = ok(
        &s,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, true, 0, 0),
            10,
        ),
    );
    let (s, _) = ok(
        &s,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 5), 10),
    );
    // Epoch 0 is pruned by the first tap of epoch 7000.
    let (s, _) = ok(
        &s,
        call(boosts(2), method::ROOT_GET_TAP, tap(2, 7000, 0, 5), 7_010),
    );
    assert!(st(&s).taps.iter().all(|t| t.epoch != 0));
    // TVM `tapReward` returns: no NACKL, no message, no event, no change.
    let (s2, o) = ok(
        &s,
        funded(call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, 0, &[(0, 5)]),
            7_020,
        )),
    );
    assert_eq!(o.status_code, 0);
    assert!(o.outbound_intents.is_empty() && o.event_intents.is_empty());
    assert_eq!(s2, s);
    // A missing history has no outgoing effect and therefore needs no route.
    let (s3, o) = ok(
        &s,
        call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, 0, &[(0, 5)]),
            7_020,
        ),
    );
    assert_eq!(s3, s);
    assert!(o.outbound_intents.is_empty() && o.event_intents.is_empty());
}

#[test]
fn a_held_history_mints_and_forwards_an_addressed_reward() {
    let s = configured(1_000);
    let (s, _) = ok(
        &s,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, true, 0, 0),
            10,
        ),
    );
    let (s, _) = ok(
        &s,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 5), 10),
    );
    let mut c = funded(call(
        boosts(1),
        method::ROOT_TAP_REWARD,
        claim(1, 0, &[(0, 5)]),
        2_001,
    ));
    // The forward's route comes with the claim: the root never pays it,
    // however rich it is.
    c.value = vec![(SHELL_CURRENCY_ID, REPLY_ROUTE - 1)];
    refused(&s, c.clone(), status::NOT_COVERED);

    c.value[0].1 += 1;
    let (claimed, out) = ok(&s, c);
    let amount = 330_000;
    assert_eq!(
        reward_of(&out.outbound_intents[0]),
        Reward {
            to: boosts(1),
            amount,
        },
        "the only tapper gets the whole basic reward"
    );
    assert_forward(&out, 1, amount);
    assert_eq!(st(&claimed).reward.reward_sum, amount);
    assert_eq!(claimed.len(), s.len());
}

fn assert_forward(o: &MessageOutput, n: u16, amount: u128) {
    assert_forward_to(o, me(), boosts(n), amount);
}

fn assert_forward_to(o: &MessageOutput, root: Address, boosts: Address, amount: u128) {
    assert_eq!(o.outbound_intents.len(), 1);
    let forward = &o.outbound_intents[0];
    assert_eq!(forward.destination, avm(boosts));
    assert_eq!(forward.method_id, method::BOOSTS_NACKL);
    assert_eq!(forward.fuel_fee_shells, MINING_FUEL);
    // Sent once, without a callback: a refusal is the Boosts owner's loss.
    assert!(o.callback_intents.is_empty());
    assert_eq!(
        forward.extra,
        [CurrencyAmount {
            currency_id: NACKL_CURRENCY_ID,
            amount,
        }]
    );
    assert_eq!(
        NacklReply::from_body(&forward.body).unwrap(),
        NacklReply {
            epoch: 0,
            portions: 0,
        }
    );
    let forwarded = o
        .event_intents
        .iter()
        .find(|e| e.event_name == REWARD_FORWARDED)
        .unwrap();
    assert_eq!(forwarded.topics, [root.0.to_vec()]);
    assert_eq!(testing::field(forwarded, "amount"), Some(amount));
    let fields = testing::fields(forwarded);
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[1].1, boosts.0);
    assert!(testing::event_size(forwarded) <= common::MAX_EVENT_BYTES);
}

#[test]
fn ordinary_receive_still_accepts_shell_and_refuses_nackl() {
    let state = fresh();
    let mut c = call(
        a(42),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        2_002,
    );
    c.value = vec![(SHELL_CURRENCY_ID, 330_000)];
    let (unchanged, out) = ok(&state, c.clone());
    assert_eq!(unchanged, state);
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());

    c.value = vec![(NACKL_CURRENCY_ID, 330_000)];
    c.from = Caller::Internal(avm(a(43)));
    refused(&state, c, status::MALFORMED);
}

#[test]
fn five_hundred_rewards_mint_and_forward_independently() {
    const CLAIMS: u16 = 500;
    let mut initial = st(&configured(1_000));
    initial.levels[0] = i64::from(CLAIMS);
    let mut taps = [0; MAMABOARD_LEVELS];
    taps[0] = u64::from(CLAIMS);
    let mut b = [0; MAMABOARD_VECTOR_SIZE];
    b.copy_from_slice(&coefficients(&initial.levels));
    initial.taps.push(TapEpoch {
        epoch: 0,
        basic_reward: 330_000,
        taps,
        coefficients: b,
    });
    let mut state = initial.to_bytes();
    let state_len = state.len();
    let amount = 330_000 / u128::from(CLAIMS);
    for n in 1..=CLAIMS {
        let c = funded(call(
            boosts(n),
            method::ROOT_TAP_REWARD,
            claim(n, 0, &[(0, 1)]),
            2_001,
        ));
        let (next, out) = ok(&state, c);
        assert_eq!(next.len(), state_len);
        assert_forward(&out, n, amount);
        state = next;
    }
    assert_eq!(st(&state).reward.reward_sum, 330_000);
}

/// Encode the FIFO suffix produced by the previous deployed code.
fn append_legacy_queue(raw: &mut Vec<u8>, count: usize, phase: Option<u8>) {
    let mut entry = boosts(2).to_bytes();
    125u128.encode(&mut entry);
    NacklReply {
        epoch: 0,
        portions: 1,
    }
    .encode(&mut entry);
    u16::try_from(count).unwrap().encode(raw);
    raw.extend(entry.repeat(count));
    raw.extend(phase);
}

fn reward_callback_call(from: Address, method: u64, code: u32) -> Call {
    let mut c = call(from, method, Vec::new(), 2_002);
    c.fuel = CALLBACK_FEE;
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [1; 32],
        cause_address: avm(me()),
        status_code: code,
    });
    c
}

fn assert_failed(o: &MessageOutput, from: Address, method: u64, code: u32) {
    assert_eq!(o.event_intents.len(), 1);
    let event = &o.event_intents[0];
    assert_eq!(event.event_name, "tee.call.failed");
    assert_eq!(event.topics, [me().0.to_vec()]);
    assert_eq!(testing::event_size(event), 172);
    assert_eq!(testing::field(event, "nonce"), Some(method.into()));
    assert_eq!(testing::field(event, "status"), Some(code.into()));
    assert_eq!(testing::fields(event)[2].1, from.0);
}

#[test]
fn route_refusals_are_observable_without_servicing_the_legacy_queue() {
    let mut raw = configured(1_000);
    raw.extend([0x6d; 64]);
    let count = (MAX_ACCOUNT_DATA_BYTES - raw.len() - 3) / (64 + 16 + 8 + 2);
    append_legacy_queue(&mut raw, count, Some(1));
    for (from, method, code, emits) in [
        (a(42), MINTER_MINT, 59, false),
        (boosts(1), method::BOOSTS_NACKL, 0, false),
        (boosts(1), method::BOOSTS_NACKL, status::FULL, false),
    ] {
        let mut callback = reward_callback_call(from, method, code);
        callback.mode = StateOutputMode::DataPatchList;
        let (unchanged, out) = ok(&raw, callback);
        assert_eq!(unchanged, raw);
        assert_eq!(
            out.state_update,
            Some(StateUpdate::DataPatchList(Vec::new()))
        );
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
        if emits {
            assert_failed(&out, from, method, code);
        } else {
            assert!(out.event_intents.is_empty());
        }
    }
}

#[test]
fn k4_upgrade_preserves_root_state_and_drops_the_old_queue_on_write() {
    let mut old = st(&configured(1_000));
    old.votes = Default::default();
    old.shared.ids.packages.mamaboard_catalog = [0; 32];
    let legacy_root = k1::mining_root(&old.shared);
    let legacy_wallet = k1::wallet(&old.shared, &key(1));
    let legacy_boosts = k1::boosts(&old.shared, &legacy_wallet);
    old.levels[0] = 5;
    old.epoch_start = REWARD_EPOCH_BLOCKS;
    old.reward.reward_sum = 330_000;
    old.reward.calc_reward_num = 1;
    let mut taps = [0; MAMABOARD_LEVELS];
    taps[0] = 5;
    let mut b = [0; MAMABOARD_VECTOR_SIZE];
    b.copy_from_slice(&coefficients(&old.levels));
    old.taps.push(TapEpoch {
        epoch: 0,
        basic_reward: 330_000,
        taps,
        coefficients: b,
    });

    let mut prefix = vec![ROLE_MINING_ROOT];
    assert_eq!(k1::shared_init(&old.shared).len(), k1::LEGACY_IDS_LEN);
    old.shared.gosh.encode(&mut prefix);
    prefix.extend_from_slice(&k1::shared_init(&old.shared));
    old.code_locked.encode(&mut prefix);
    old.reward.encode(&mut prefix);
    old.epoch_start.encode(&mut prefix);
    1u16.encode(&mut prefix);
    old.taps[0].encode(&mut prefix);
    for count in old.levels {
        (count as u64).encode(&mut prefix);
    }
    Address([0x6d; 64]).encode(&mut prefix);

    let mut body = b"ACUG".to_vec();
    body.extend([33; 32]);
    body.extend([44; 32]);
    body.extend([0; 4]);
    for (mode, count, phase) in [
        (StateOutputMode::FullReplace, 0, None),
        (StateOutputMode::FullReplace, 1, None),
        (StateOutputMode::FullReplace, 1, Some(1)),
        (StateOutputMode::DataPatchList, 500, Some(2)),
    ] {
        let mut legacy = prefix.clone();
        if count > 0 {
            append_legacy_queue(&mut legacy, count, phase);
        }
        let mut upgrade = call(multisig(), method::CODE_UPGRADE, body.clone(), 2_001);
        upgrade.mode = mode;
        upgrade.to = avm(legacy_root);
        let (raw, upgraded) = ok(&legacy, upgrade);
        assert!(upgraded.code_upgrade_intent.is_some());
        assert_eq!(raw, legacy);
        assert_eq!(st(&raw), old);

        let mut claim = funded(call(
            legacy_boosts,
            method::ROOT_TAP_REWARD,
            {
                // A Boosts built before the code was carried sends none.
                let mut r = TapReward::from_body(&claim_by([0; 32], 1, 0, &[(0, 5)])).unwrap();
                r.code = [0; 32];
                r.to_body()
            },
            2_002,
        ));
        claim.mode = mode;
        claim.to = avm(legacy_root);
        let (raw, claimed) = ok(&raw, claim);
        let amount = 330_000;
        assert_forward_to(&claimed, legacy_root, legacy_boosts, amount);
        assert_eq!(raw[0], ROLE_MINING_ROOT | ROLE_VOTES | ROLE_ROOT_META);
        let gated = vote::Votes {
            gated_from: Some(3_000),
            ..vote::Votes::default()
        };
        // The former minter's tail is dropped on the write.
        assert_eq!(
            raw.len(),
            prefix.len() - 64 + 32 + 4 + gated.to_bytes().len() + 140 + 20
        );
        let mut expected = old.clone();
        expected.reward.reward_sum += amount;
        expected.total_locked += amount;
        expected.votes = gated;
        assert_eq!(st(&raw), expected);
    }
}

#[test]
fn every_portion_is_floored_separately_and_shares_are_aggregated_per_level() {
    let s = configured(1_000_000);
    let mut s = s;
    for (n, l) in [(1u16, 0u8), (2, 2), (3, 2), (4, 5)] {
        s = ok(
            &s,
            call(
                boosts(n),
                method::ROOT_LEVEL_TRANSITION,
                level(n, true, 0, l),
                10,
            ),
        )
        .0;
    }
    for (n, l, g) in [(1u16, 2u8, 1u128), (1, 2, 1), (2, 0, 1), (3, 5, 7)] {
        s = ok(
            &s,
            call(boosts(n), method::ROOT_GET_TAP, tap(n, 0, l, g), 10),
        )
        .0;
    }
    let e = st(&s).taps[0].clone();
    let b = coefficients(&st(&s).levels);
    let d = math::denominator(&b, &tap_vector(&e.taps)).unwrap();
    let one = share(e.basic_reward, 1, &b, 2, d).unwrap();
    let mut counts: Vec<u64> = st(&s).levels.iter().map(|&c| c as u64).collect();
    counts.resize(MAMABOARD_VECTOR_SIZE, 0);
    assert_eq!(
        Some(one),
        oracle::calc_miner_reward(e.basic_reward, 1, &tap_vector(&e.taps), &counts, 2)
    );
    let (_, o) = ok(
        &s,
        funded(call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, 0, &[(2, 1), (2, 1)]),
            2_001,
        )),
    );
    let shares: Vec<_> = o
        .event_intents
        .iter()
        .filter(|e| e.event_name == event::ROOT_SHARE)
        .collect();
    assert_eq!(shares.len(), 1);
    assert_eq!(testing::field(shares[0], "portions"), Some(2));
    assert_eq!(testing::field(shares[0], "amount"), Some(2 * one));
    assert_eq!(requested_nackl(&o), 2 * one);
    // Combining the two portions would floor once.
    assert!(share(e.basic_reward, 2, &b, 2, d).unwrap() >= 2 * one);
    for e in &o.event_intents {
        assert!(testing::event_size(e) <= common::MAX_EVENT_BYTES);
        let f = testing::fields(e);
        assert!(f.windows(2).all(|w| w[0].0 < w[1].0));
    }
}

/// A line-by-line transcription of `MobileVerifiersContractGameRoot`:
/// `ensureBalance`, `calcRewardAdjustment`, `getTap` (record creation) and
/// `tapReward` (`_reward_sum`), with TVM `uint32` time fields.
struct Sol {
    reward_sum: u128,
    reward_adjustment: u128,
    reward_last_time: u32,
    min_reward_period: u32,
    reward_period: u32,
    calc_reward_num: u32,
    network_start: u32,
    epoch_start: u64,
    tap_data: alloc::collections::BTreeMap<u64, u128>,
}
impl Sol {
    fn ensure_balance(&mut self, now: u32) {
        if (self.reward_last_time + self.min_reward_period < now) || (self.calc_reward_num == 0) {
            self.calc_reward_adjustment(now);
        }
    }
    fn calc_reward_adjustment(&mut self, now: u32) {
        self.reward_period = (self.reward_period * self.calc_reward_num + now
            - self.reward_last_time)
            / (self.calc_reward_num + 1);
        self.reward_last_time = now;
        self.calc_reward_num += 1;
        self.reward_adjustment = oracle::adjustment(
            self.reward_sum,
            self.reward_period.into(),
            self.reward_adjustment,
            (now - self.network_start).into(),
        );
    }
    fn get_tap(&mut self, seq: u64, now: u32, tap_epoch_start: u64) {
        self.ensure_balance(now);
        let epoch_start = seq - seq % 1000;
        if self.epoch_start < epoch_start {
            self.epoch_start = epoch_start;
            self.tap_data
                .insert(epoch_start, self.reward_adjustment * MINING_DUR_TAP);
            for _ in 0..5 {
                let Some((&data, _)) = self.tap_data.iter().next() else {
                    break;
                };
                if data + MINER_REWARD_DELAY >= self.epoch_start {
                    break;
                }
                self.tap_data.remove(&data);
            }
        }
        if !self.tap_data.contains_key(&tap_epoch_start) {
            self.tap_data
                .insert(tap_epoch_start, self.reward_adjustment * MINING_DUR_TAP);
        }
    }
    fn tap_reward(&mut self, now: u32, reward: u128) {
        self.ensure_balance(now);
        self.reward_sum += reward;
    }
}

#[test]
fn basic_reward_and_the_adjustment_evolve_like_the_tvm_game_root() {
    let cfg = RewardConfig {
        reward_sum: 0,
        reward_adjustment: 1_000_000_000_000,
        reward_period: 520_000,
        min_reward_period: 520_000,
        reward_last_time: T0,
        calc_reward_num: 0,
        network_start: T0,
    };
    let mut s = ok(
        &fresh(),
        call(multisig(), method::ROOT_SET_PARAMS, cfg.to_body(), 1),
    )
    .0;
    let mut sol = Sol {
        reward_sum: 0,
        reward_adjustment: cfg.reward_adjustment,
        reward_last_time: T0,
        min_reward_period: 520_000,
        reward_period: 520_000,
        calc_reward_num: 0,
        network_start: T0,
        epoch_start: 0,
        tap_data: Default::default(),
    };
    for n in 1..=3u16 {
        s = ok(
            &s,
            call(
                boosts(n),
                method::ROOT_LEVEL_TRANSITION,
                level(n, true, 0, n as u8 * 3),
                1,
            ),
        )
        .0;
    }
    let mut time = T0;
    let mut claimed = 0;
    let mut seen = alloc::collections::BTreeSet::new();
    for step in 0..40u64 {
        time += [1, 7_000, 300_000, 520_001, 1_200_000][(step % 5) as usize];
        let seq = 1_000 * (step + 1) + 17;
        let e = seq - seq % 1000;
        let n = (step % 3 + 1) as u16;
        let l = n as u8 * 3;
        s = ok(
            &s,
            at(
                boosts(n),
                method::ROOT_GET_TAP,
                tap(n, e, l, 100 + u128::from(step as u32)),
                seq as u32,
                time,
            ),
        )
        .0;
        sol.get_tap(seq, time, e);
        if step >= 3 && step % 2 == 1 {
            let old = e - 2000;
            if st(&s).taps.iter().any(|t| t.epoch == old) {
                let g = 100 + u128::from(step as u32) - 2;
                let n = ((step - 2) % 3 + 1) as u16;
                let (s2, o) = ok(
                    &s,
                    funded(at(
                        boosts(n),
                        method::ROOT_TAP_REWARD,
                        claim(n, old, &[(n as u8 * 3, g)]),
                        seq as u32,
                        time,
                    )),
                );
                let paid = requested_nackl(&o);
                sol.tap_reward(time, paid);
                claimed += u128::from(paid > 0);
                s = s2;
            }
        }
        let root = st(&s);
        let r = root.reward;
        assert_eq!(r.reward_sum, sol.reward_sum, "step {step}");
        assert_eq!(r.reward_adjustment, sol.reward_adjustment, "step {step}");
        assert_eq!(r.reward_period, sol.reward_period, "step {step}");
        assert_eq!(r.reward_last_time, sol.reward_last_time, "step {step}");
        assert_eq!(r.calc_reward_num, sol.calc_reward_num, "step {step}");
        assert_eq!(root.epoch_start, sol.epoch_start, "step {step}");
        let ours: Vec<_> = root
            .taps
            .iter()
            .map(|t| (t.epoch, t.basic_reward))
            .collect();
        let theirs: Vec<_> = sol.tap_data.iter().map(|(e, b)| (*e, *b)).collect();
        let mut ours = ours;
        ours.sort();
        seen.extend(ours.iter().map(|x| x.1));
        assert_eq!(ours, theirs, "step {step}");
    }
    assert!(claimed > 5);
    assert!(sol.calc_reward_num > 5 && sol.reward_sum > 0);
    assert!(
        seen.len() > 3,
        "basicReward must change over time: {seen:?}"
    );
}

#[test]
fn an_adjustment_above_the_schedule_becomes_zero_and_the_call_proceeds() {
    // Owner rule (21.11.2026): where the TVM node aborts on the underflow of
    // `calc_mbk(...) - mbmt`, the root sets the adjustment to 0 instead.
    assert!(math::adjustment(u128::MAX, 520_000, 900, 10).is_none());
    assert_eq!(reward_adjustment(u128::MAX, 520_000, 900, 10), 0);
    assert_eq!(reward_adjustment(u128::MAX, 520_000, 900, 3_000_000_000), 0);
    for (sum, period, prev, t) in [(0, 520_000, 1_000_000, 5), (1 << 40, 1, 1 << 50, 1 << 20)] {
        assert_eq!(
            reward_adjustment(sum, period, prev, t),
            oracle::adjustment(sum, period, prev, t)
        );
    }
    let mut r = config(900);
    r.reward_sum = u128::MAX;
    assert!(ensure_balance(&mut r, T0 + 10));
    assert_eq!(r.reward_adjustment, 0);
    assert!(!ensure_balance(&mut r, T0 + 20));
    // On the root: the tap that triggers the recalculation is accepted, and
    // its new epoch gets basicReward 0, so its request mints nothing.
    let mut cfg = config(900);
    cfg.reward_sum = u128::MAX;
    let (s, _) = ok(
        &fresh(),
        call(multisig(), method::ROOT_SET_PARAMS, cfg.to_body(), 1),
    );
    let (s, _) = ok(
        &s,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, true, 0, 0),
            10,
        ),
    );
    let (s, o) = ok(
        &s,
        at(
            boosts(1),
            method::ROOT_GET_TAP,
            tap(1, 1_000, 0, 5),
            1_010,
            T0 + 10,
        ),
    );
    assert_eq!(o.status_code, 0);
    let root = st(&s);
    assert_eq!(root.reward.reward_adjustment, 0);
    assert_eq!(root.taps.last().unwrap().basic_reward, 0);
    let (s2, o) = ok(
        &s,
        funded(at(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, 1_000, &[(0, 5)]),
            2_001,
            T0 + 20,
        )),
    );
    assert_eq!(requested_nackl(&o), 0);
    assert!(o.outbound_intents.is_empty());
    assert_eq!(st(&s2).reward.reward_sum, u128::MAX);
}

#[test]
fn all_events_are_sorted_and_bounded_and_patch_output_matches() {
    let joined = |s: &[u8]| {
        ok(
            s,
            call(
                boosts(1),
                method::ROOT_LEVEL_TRANSITION,
                level(1, true, 0, 9),
                10,
            ),
        )
        .0
    };
    let max_tap = tap(1, 0, 9, u64::MAX.into());
    let mut c = call(boosts(1), method::ROOT_GET_TAP, max_tap.clone(), 10);
    c.mode = StateOutputMode::DataPatchList;
    let (_, o) = ok(&joined(&configured(u128::MAX / MINING_DUR_TAP)), c);
    assert_eq!(o.status_code, 0);
    let (s, _) = ok(
        &joined(&configured(1)),
        call(boosts(1), method::ROOT_GET_TAP, max_tap, 10),
    );
    let mut c = funded(call(
        boosts(1),
        method::ROOT_TAP_REWARD,
        claim(1, 0, &[(9, u64::MAX.into())]),
        2_001,
    ));
    c.mode = StateOutputMode::DataPatchList;
    let (_, o2) = ok(&s, c);
    assert_eq!(o2.status_code, 0);
    assert!(requested_nackl(&o2) > 0);
    for e in o.event_intents.iter().chain(&o2.event_intents) {
        assert!(
            testing::event_size(e) <= common::MAX_EVENT_BYTES,
            "{}",
            e.event_name
        );
        let f = testing::fields(e);
        assert!(f.windows(2).all(|w| w[0].0 < w[1].0), "{}", e.event_name);
    }
}

#[test]
fn a_claim_carries_at_most_the_body_bounded_portion_count() {
    let s = configured(1);
    let (s, _) = ok(
        &s,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 1), 10),
    );
    let many: Vec<_> = (0..=tee_market_api::MAX_CLAIM_PORTIONS)
        .map(|_| (0u8, 1u128))
        .collect();
    refused(
        &s,
        funded(call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, 0, &many),
            2_001,
        )),
        status::MALFORMED,
    );
    let body = claim(1, 0, &many[1..]);
    assert!(body.len() < 65_536);
    let (_, o) = ok(
        &s,
        funded(call(boosts(1), method::ROOT_TAP_REWARD, body, 2_001)),
    );
    let paid = o
        .event_intents
        .iter()
        .find(|e| e.event_name == event::ROOT_PAID)
        .unwrap();
    assert_eq!(
        testing::field(paid, "portions"),
        Some(tee_market_api::MAX_CLAIM_PORTIONS as u128)
    );
    // Mixed epochs in one claim are malformed.
    let mut r = TapReward::from_body(&claim(1, 0, &[(0, 1)])).unwrap();
    r.portions.push(Tap {
        epoch: 1000,
        level: 0,
        amount: 1,
        provider: PROVIDER,
    });
    refused(
        &s,
        funded(call(boosts(1), method::ROOT_TAP_REWARD, r.to_body(), 2_001)),
        status::MALFORMED,
    );
}

/// A config whose adjustment is not recalculated at `T0`.
fn pinned(adj: u128) -> Vec<u8> {
    let cfg = RewardConfig {
        calc_reward_num: 1,
        ..config(adj)
    };
    ok(
        &fresh(),
        call(multisig(), method::ROOT_SET_PARAMS, cfg.to_body(), 1),
    )
    .0
}

#[test]
fn a_level_total_is_uint64_like_tvm_tap_data() {
    let s = pinned(1);
    // An amount that does not fit TVM `uint64 tap` is refused before any change.
    refused(
        &s,
        call(
            boosts(1),
            method::ROOT_GET_TAP,
            tap(1, 0, 3, 1u128 << 64),
            10,
        ),
        status::FULL,
    );
    let (s, _) = ok(
        &s,
        call(
            boosts(1),
            method::ROOT_GET_TAP,
            tap(1, 0, 3, u64::MAX.into()),
            10,
        ),
    );
    assert_eq!(st(&s).taps[0].taps[3], u64::MAX);
    // `tapData[mbiCur] += tap` would exceed 2^64 - 1: TVM throws.
    refused(
        &s,
        call(boosts(2), method::ROOT_GET_TAP, tap(2, 0, 3, 1), 10),
        status::FULL,
    );
    // Other levels are separate totals.
    let (s, _) = ok(
        &s,
        call(
            boosts(2),
            method::ROOT_GET_TAP,
            tap(2, 0, 4, u64::MAX.into()),
            10,
        ),
    );
    assert_eq!(st(&s).taps[0].taps[4], u64::MAX);
}

#[test]
fn a_basic_reward_overflow_refuses_the_tap_that_creates_the_record() {
    let limit = u128::MAX / MINING_DUR_TAP;
    let (s, _) = ok(
        &pinned(limit),
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 1), 10),
    );
    assert_eq!(st(&s).taps[0].basic_reward, limit * MINING_DUR_TAP);
    // TVM `_reward_adjustment * MINING_DUR_TAP` in uint128 throws.
    refused(
        &pinned(limit + 1),
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 1), 10),
        status::FULL,
    );
}

#[test]
fn an_i128_overflow_refuses_the_whole_reward_request() {
    let joined = ok(
        &pinned(u128::from(u64::MAX) / MINING_DUR_TAP),
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, true, 0, 0),
            10,
        ),
    )
    .0;
    let (s, _) = ok(
        &joined,
        call(
            boosts(1),
            method::ROOT_GET_TAP,
            tap(1, 0, 0, u64::MAX.into()),
            10,
        ),
    );
    let e = st(&s).taps[0].clone();
    let mut counts: Vec<u64> = st(&s).levels.iter().map(|&c| c as u64).collect();
    counts.resize(MAMABOARD_VECTOR_SIZE, 0);
    let vector = tap_vector(&e.taps);
    // rpc * tap overflows i128: the TVM node panics, the root refuses with
    // `full` and no payment, event or state change.
    assert_eq!(
        oracle::calc_miner_reward(e.basic_reward, u64::MAX.into(), &vector, &counts, 0),
        None
    );
    refused(
        &s,
        funded(call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, 0, &[(0, 1), (0, u64::MAX.into())]),
            2_001,
        )),
        status::FULL,
    );
    // tap = 1 fits and pays exactly the reference.
    let expected = oracle::calc_miner_reward(e.basic_reward, 1, &vector, &counts, 0).unwrap();
    let (_, o) = ok(
        &s,
        funded(call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, 0, &[(0, 1)]),
            2_001,
        )),
    );
    assert_eq!(requested_nackl(&o), expected);
    // A claimed amount of 2^64 + 1 is narrowed to 1, like TVM `as u64`.
    let (_, o) = ok(
        &s,
        funded(call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, 0, &[(0, (1u128 << 64) + 1)]),
            2_001,
        )),
    );
    assert_eq!(requested_nackl(&o), expected);
}

#[test]
fn tap_and_reward_check_both_address_components_and_the_named_wallet() {
    let s = fresh();
    let b = boosts(1);
    let senders = [
        Address::new([0xee; 32], b.account_id()),
        Address::new(b.dapp_id(), [0xee; 32]),
        boosts(2),
        k1::wallet(&shared(), &key(1)),
    ];
    for (method, body) in [
        (method::ROOT_GET_TAP, tap(1, 0, 0, 1)),
        (method::ROOT_TAP_REWARD, claim(1, 0, &[(0, 1)])),
    ] {
        for sender in senders {
            refused(
                &s,
                funded(call(sender, method, body.clone(), 1)),
                status::UNAUTHORIZED,
            );
        }
        let mut c = funded(call(b, method, body.clone(), 1));
        c.from = Caller::External(key(1));
        refused(&s, c, status::UNAUTHORIZED);
    }
}

#[test]
fn level_count_overflows_refuse_the_entire_transition() {
    for (old_count, new_count, join, old, new) in [
        (i64::MAX, 0, true, 0, 0),
        (i64::MIN, 0, false, 1, 2),
        (1, i64::MAX, false, 1, 2),
    ] {
        let mut state = st(&fresh());
        state.levels[old] = old_count;
        state.levels[new] = if old == new { old_count } else { new_count };
        refused(
            &state.to_bytes(),
            call(
                boosts(1),
                method::ROOT_LEVEL_TRANSITION,
                level(1, join, old as u8, new as u8),
                1,
            ),
            status::FULL,
        );
    }
    refused(
        &fresh(),
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, true, 1, 2),
            1,
        ),
        status::MALFORMED,
    );
}

#[test]
fn every_governance_method_rejects_multisig_lookalikes_and_external_keys() {
    let s = fresh();
    let owner = multisig();
    for who in [
        Caller::Internal(avm(Address::new([0xee; 32], owner.account_id()))),
        Caller::Internal(avm(Address::new(owner.dapp_id(), [0xee; 32]))),
        Caller::Internal(avm(k1::wallet(&shared(), &key(1)))),
        Caller::External(shared().gosh),
    ] {
        for method in [
            method::ROOT_SET_PARAMS,
            method::LOCK_CODE,
            method::CODE_UPGRADE,
        ] {
            let mut c = call(owner, method, vec![], 1);
            c.from = who;
            refused(&s, c, status::UNAUTHORIZED);
        }
    }
}

#[test]
fn upgrade_refuses_zero_self_hash_and_nonempty_migration_fields() {
    let mut good = b"ACUG".to_vec();
    good.extend([33; 32]);
    good.extend([44; 32]);
    good.extend([0; 4]);
    for (range, value) in [(4..36, 0), (4..36, 8), (36..68, 0), (68..72, 1)] {
        let mut body = good.clone();
        body[range].fill(value);
        refused(
            &fresh(),
            call(multisig(), method::CODE_UPGRADE, body, 1),
            status::MALFORMED,
        );
    }
}

/// B §5 (owner 2026-12-09): the root keeps no debt for a refused reward. A
/// callback still arriving for a forward of an earlier build changes nothing
/// and the NACKL it returns stays in the root's balance.
#[test]
fn a_refused_reward_is_forfeited_and_nothing_is_owed() {
    let raw = configured(1_000);
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        for code in [0, status::FULL, 12] {
            let mut c = reward_callback_call(boosts(1), method::BOOSTS_NACKL, code);
            c.value = vec![(NACKL_CURRENCY_ID, 40)];
            c.mode = mode;
            let (s, o) = ok(&raw, c);
            assert_eq!(s, raw);
            assert!(o.event_intents.is_empty() && o.outbound_intents.is_empty());
        }
    }
    // A tail of an earlier build (a former minter and its owed list) is
    // dropped on the next write and nothing in it is paid.
    let mut old = raw.clone();
    old.extend([0; 64]);
    old.extend(0u16.to_le_bytes());
    old.extend(1u16.to_le_bytes());
    old.extend(boosts(1).0);
    old.extend(40u128.to_le_bytes());
    assert_eq!(st(&old), st(&raw));
    // Only the known shapes of such a tail decode.
    for bad in [&[0u8][..], &[7, 7, 7]] {
        let mut corrupt = old.clone();
        corrupt.extend(bad);
        assert!(State::from_bytes(&corrupt).is_err());
    }
    let (s, o) = ok(
        &old,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, true, 0, 0),
            10,
        ),
    );
    assert!(o.outbound_intents.is_empty());
    assert_eq!(s.len(), st(&s).to_bytes().len());
    assert!(s.len() < old.len());
}

#[test]
fn only_work_of_an_eligible_provider_is_tapped_and_paid() {
    let s = configured(1_000);
    let (s, _) = ok(
        &s,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, true, 0, 0),
            10,
        ),
    );
    let stranger = [0x5e; 32];
    let foreign = TapInput {
        amount: 5,
        epoch: 0,
        level: 0,
        wallet_key: key(1),
        provider: stranger,
        code: CODE,
    }
    .to_body();
    let (skipped, o) = ok(&s, call(boosts(1), method::ROOT_GET_TAP, foreign, 10));
    assert_eq!(o.status_code, 0);
    assert_eq!(
        (st(&skipped).taps, st(&skipped).epoch_start),
        (st(&s).taps, st(&s).epoch_start)
    );
    assert!(o.outbound_intents.is_empty());
    let ineligible = o
        .event_intents
        .iter()
        .find(|e| e.event_name == event::ROOT_INELIGIBLE)
        .unwrap();
    assert_eq!(testing::field(ineligible, "amount"), Some(5));
    assert_eq!(testing::field(ineligible, "epoch"), Some(0));

    let (s, _) = ok(
        &s,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 5), 10),
    );
    let (unpaid, o) = ok(
        &s,
        funded(call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim_by(stranger, 1, 0, &[(0, 5)]),
            2_001,
        )),
    );
    assert_eq!(o.status_code, 0);
    assert!(o.outbound_intents.is_empty());
    assert!(o
        .event_intents
        .iter()
        .all(|e| e.event_name != event::ROOT_SHARE));
    assert_eq!(st(&unpaid).reward.reward_sum, st(&s).reward.reward_sum);

    let (_, o) = ok(
        &s,
        funded(call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, 0, &[(0, 5)]),
            2_001,
        )),
    );
    assert_eq!(o.outbound_intents.len(), 1);
    assert_eq!(reward_of(&o.outbound_intents[0]).amount, 330_000);
    // A root deployed with the vote exempts no work without a provider; the
    // upgrade test covers work held from before the gating.
    assert_eq!(st(&s).votes.gated_from, Some(0));
    let (_, o) = ok(
        &s,
        funded(call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim_by([0; 32], 1, 0, &[(0, 5)]),
            2_001,
        )),
    );
    assert!(o.outbound_intents.is_empty());

    let mut removed = st(&s);
    removed.votes.listed[0].removed = Some((1_000, T0));
    let removed = removed.to_bytes();
    let (_, o) = ok(
        &removed,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 1), 10),
    );
    assert!(o
        .event_intents
        .iter()
        .all(|e| e.event_name != event::ROOT_INELIGIBLE));
    let (_, o) = ok(
        &removed,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 1_000, 0, 1), 1_010),
    );
    assert!(o
        .event_intents
        .iter()
        .any(|e| e.event_name == event::ROOT_INELIGIBLE));

    // Work without a provider from before the gating epoch still taps.
    let mut upgraded = st(&s);
    upgraded.votes.gated_from = Some(1_000);
    let upgraded = upgraded.to_bytes();
    let legacy = |epoch: u64| {
        TapInput {
            amount: 5,
            epoch,
            level: 0,
            wallet_key: key(1),
            provider: [0; 32],
            code: [0; 32],
        }
        .to_body()
    };
    let (_, o) = ok(
        &upgraded,
        call(boosts(1), method::ROOT_GET_TAP, legacy(0), 10),
    );
    assert!(o
        .event_intents
        .iter()
        .all(|e| e.event_name != event::ROOT_INELIGIBLE));
    let (_, o) = ok(
        &upgraded,
        call(boosts(1), method::ROOT_GET_TAP, legacy(1_000), 1_010),
    );
    assert!(o
        .event_intents
        .iter()
        .any(|e| e.event_name == event::ROOT_OUTDATED));
}

#[test]
fn idle_intervals_are_clipped_to_the_eligible_chain_time() {
    let idle = |endpoint: [u8; 32], from: u64, to: u64| {
        tee_market_api::Idle {
            wallet_key: key(1),
            endpoint,
            earned_from: from,
            earned_to: to,
            code: CODE,
        }
        .to_body()
    };
    let paid = |c: Call| {
        let mut c = c;
        c.value = vec![(SHELL_CURRENCY_ID, REPLY_ROUTE)];
        c
    };
    let credit = |o: &MessageOutput| {
        assert_eq!(o.outbound_intents.len(), 1);
        assert_eq!(o.outbound_intents[0].destination, avm(boosts(1)));
        assert_eq!(o.outbound_intents[0].method_id, method::BOOSTS_IDLE_CREDIT);
        let c = tee_market_api::IdleCredit::from_body(&o.outbound_intents[0].body).unwrap();
        (c.earned_from, c.earned_to)
    };
    let mut listed = st(&fresh());
    listed.votes.listed[0].admitted_at = 150;
    let s = listed.to_bytes();
    let (_, o) = ok(
        &s,
        paid(call(
            boosts(1),
            method::ROOT_IDLE,
            idle(PROVIDER, 100, 200),
            10,
        )),
    );
    assert_eq!(credit(&o), (150, 200));
    // Idle seconds before the Boosts code was listed earn nothing.
    let mut late = st(&s);
    late.votes.boosts_codes[0].from_time = 170;
    let (_, o) = ok(
        &late.to_bytes(),
        paid(call(
            boosts(1),
            method::ROOT_IDLE,
            idle(PROVIDER, 100, 200),
            10,
        )),
    );
    assert_eq!(credit(&o), (170, 200));
    refused(
        &s,
        paid(call(
            boosts(2),
            method::ROOT_IDLE,
            idle(PROVIDER, 100, 200),
            10,
        )),
        status::UNAUTHORIZED,
    );
    let mut short = call(boosts(1), method::ROOT_IDLE, idle(PROVIDER, 100, 200), 10);
    short.value = vec![(SHELL_CURRENCY_ID, REPLY_ROUTE - 1)];
    refused(&s, short, status::NOT_COVERED);
    let (_, o) = ok(
        &s,
        paid(call(
            boosts(1),
            method::ROOT_IDLE,
            idle([0x5e; 32], 100, 200),
            10,
        )),
    );
    assert!(o.outbound_intents.is_empty());
    let (_, o) = ok(
        &s,
        paid(call(
            boosts(1),
            method::ROOT_IDLE,
            idle(PROVIDER, 100, 150),
            10,
        )),
    );
    assert!(o.outbound_intents.is_empty());

    // The removal epoch has begun, so the witnessed removal time is final.
    let mut removed = st(&s);
    removed.votes.listed[0].removed = Some((0, 180));
    let s = removed.to_bytes();
    let (_, o) = ok(
        &s,
        paid(call(
            boosts(1),
            method::ROOT_IDLE,
            idle(PROVIDER, 100, 200),
            10,
        )),
    );
    assert_eq!(credit(&o), (150, 180));
    let (_, o) = ok(
        &s,
        paid(call(
            boosts(1),
            method::ROOT_IDLE,
            idle(PROVIDER, 180, 300),
            10,
        )),
    );
    assert!(o.outbound_intents.is_empty());
}

#[test]
fn a_canonical_book_paying_every_page_gets_the_whole_eligibility_list() {
    let book = k1::book(&shared(), &[5; 32], 0);
    let body = tee_market_api::EligibilityList {
        model_hash: [5; 32],
        flags: 0,
    }
    .to_body();
    let paid = |from: Address, money: u128| {
        let mut c = call(from, method::ROOT_ELIGIBILITY_LIST, body.clone(), 10);
        c.value = vec![(SHELL_CURRENCY_ID, money)];
        c
    };
    let mut s = st(&fresh());
    s.votes.listed[0].admitted_epoch = 3_000;
    s.votes.listed[0].removed = Some((9_000, 77));
    for i in 1..=tee_market_api::ELIGIBILITY_PAGE {
        s.votes.listed.push(vote::Listed {
            endpoint: [i as u8; 32],
            admitted_epoch: 4_000,
            admitted_at: 1,
            removed: None,
        });
    }
    let n = s.votes.listed.len() as u64;
    let s = s.to_bytes();
    refused(&s, paid(book, 2 * REPLY_ROUTE - 1), status::NOT_COVERED);
    refused(
        &s,
        paid(Address([0x44; 64]), 2 * REPLY_ROUTE),
        status::UNAUTHORIZED,
    );
    let (_, o) = ok(&s, paid(book, 2 * REPLY_ROUTE));
    let pages: Vec<_> = o
        .outbound_intents
        .iter()
        .map(|m| {
            assert_eq!(m.destination, avm(book));
            assert_eq!(m.method_id, method::BOOK_ELIGIBILITY_PAGE);
            assert_eq!(m.fuel_fee_shells, MINING_FUEL);
            assert!(m.extra.is_empty());
            tee_market_api::EligibilityPage::from_body(&m.body).unwrap()
        })
        .collect();
    let [first, last] = pages.as_slice() else {
        panic!("two pages")
    };
    assert_eq!((first.seq, first.start, first.more), (n + 1, 0, true));
    assert_eq!(
        first.windows.len(),
        tee_market_api::ELIGIBILITY_PAGE as usize
    );
    assert_eq!(
        (
            first.windows[0].endpoint,
            first.windows[0].admitted_epoch,
            first.windows[0].removed_epoch
        ),
        (PROVIDER, 3_000, 9_000)
    );
    assert_eq!(
        (last.seq, last.start, last.more),
        (n + 1, tee_market_api::ELIGIBILITY_PAGE, false)
    );
    assert_eq!(
        last.windows,
        [tee_market_api::EligibilityWindow {
            endpoint: [tee_market_api::ELIGIBILITY_PAGE as u8; 32],
            admitted_epoch: 4_000,
            removed_epoch: u64::MAX,
        }]
    );
}

#[test]
fn only_work_of_an_accepted_boosts_code_is_tapped_paid_and_idle_credited() {
    let s = configured(1_000);
    let (s, _) = ok(
        &s,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, true, 0, 0),
            10,
        ),
    );
    let other = [0x0c; 32];
    let tap_with = |code: [u8; 32]| {
        TapInput {
            amount: 5,
            epoch: 0,
            level: 0,
            wallet_key: key(1),
            provider: PROVIDER,
            code,
        }
        .to_body()
    };
    for code in [other, [0; 32], tee_market_api::MIXED_BOOSTS_CODE] {
        let (same, o) = ok(
            &s,
            call(boosts(1), method::ROOT_GET_TAP, tap_with(code), 10),
        );
        assert_eq!(st(&same).taps, st(&s).taps);
        let e = o
            .event_intents
            .iter()
            .find(|e| e.event_name == event::ROOT_OUTDATED)
            .unwrap();
        assert_eq!(testing::field(e, "amount"), Some(5));
    }
    let (s, _) = ok(
        &s,
        call(boosts(1), method::ROOT_GET_TAP, tap_with(CODE), 10),
    );
    let claim_with = |code: [u8; 32]| {
        let mut r = TapReward::from_body(&claim(1, 0, &[(0, 5)])).unwrap();
        r.code = code;
        funded(call(boosts(1), method::ROOT_TAP_REWARD, r.to_body(), 2_001))
    };
    for code in [other, [0; 32], tee_market_api::MIXED_BOOSTS_CODE] {
        let (same, o) = ok(&s, claim_with(code));
        assert!(o.outbound_intents.is_empty());
        assert_eq!(st(&same).reward.reward_sum, st(&s).reward.reward_sum);
        assert!(o
            .event_intents
            .iter()
            .any(|e| e.event_name == event::ROOT_OUTDATED));
    }
    let (_, o) = ok(&s, claim_with(CODE));
    assert_eq!(requested_nackl(&o), 330_000);

    // The multisig keeps at most two codes; a removed code earns nothing more.
    for bad in [
        Vec::<[u8; 32]>::new(),
        vec![[0; 32]],
        vec![tee_market_api::MIXED_BOOSTS_CODE],
        vec![other, other],
        vec![other, CODE, [0x0d; 32]],
    ] {
        refused(
            &s,
            call(multisig(), method::ROOT_SET_BOOSTS_CODES, bad.to_body(), 1),
            status::MALFORMED,
        );
    }
    let mut c = call(
        a(42),
        method::ROOT_SET_BOOSTS_CODES,
        vec![other].to_body(),
        1,
    );
    c.from = Caller::Internal(avm(a(42)));
    refused(&s, c, status::UNAUTHORIZED);
    let (moved, o) = ok(
        &s,
        call(
            multisig(),
            method::ROOT_SET_BOOSTS_CODES,
            vec![other].to_body(),
            1,
        ),
    );
    assert_eq!(o.event_intents[0].event_name, event::ROOT_BOOSTS_CODES);
    assert_eq!(
        st(&moved).votes.boosts_codes,
        vec![crate::vote::BoostsCode {
            code: other,
            from_epoch: 1_000,
            from_time: T0,
        }]
    );
    let (_, o) = ok(&moved, claim_with(CODE));
    assert!(o.outbound_intents.is_empty());
    // Work of `other` refused before it was listed is not paid once listed:
    // a newly listed code counts from the next epoch.
    let (_, o) = ok(&moved, claim_with(other));
    assert!(o.outbound_intents.is_empty());
    assert!(o
        .event_intents
        .iter()
        .any(|e| e.event_name == event::ROOT_OUTDATED));
    let (_, o) = ok(
        &moved,
        call(boosts(1), method::ROOT_GET_TAP, tap_with(other), 10),
    );
    assert!(o
        .event_intents
        .iter()
        .any(|e| e.event_name == event::ROOT_OUTDATED));
    // A code kept in the new list keeps its acceptance start.
    let (both, _) = ok(
        &moved,
        call(
            multisig(),
            method::ROOT_SET_BOOSTS_CODES,
            vec![CODE, other].to_body(),
            2_500,
        ),
    );
    let codes = st(&both).votes.boosts_codes;
    assert_eq!(
        codes
            .iter()
            .map(|c| (c.code, c.from_epoch))
            .collect::<Vec<_>>(),
        vec![(CODE, 3_000), (other, 1_000)]
    );
    let (_, o) = ok(
        &both,
        call(
            boosts(1),
            method::ROOT_GET_TAP,
            TapInput {
                amount: 5,
                epoch: 2_000,
                level: 0,
                wallet_key: key(1),
                provider: PROVIDER,
                code: other,
            }
            .to_body(),
            2_600,
        ),
    );
    assert!(o
        .event_intents
        .iter()
        .any(|e| e.event_name == event::ROOT_TAP));
}

#[test]
fn every_unanswered_call_leaves_the_root_its_fee() {
    let s = fresh();
    for m in [
        method::ROOT_GET_TAP,
        method::ROOT_LEVEL_TRANSITION,
        method::ROOT_VOTE_DECIDED,
        method::ROOT_TAP_REWARD,
    ] {
        let mut c = call(boosts(1), m, Vec::new(), 10);
        c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_FEE - 1)];
        refused(&s, c, status::NOT_COVERED);
    }
}

#[test]
fn one_epoch_uses_one_population_even_after_an_earlier_claimant_withdraws() {
    // Reachable population fixture:20,000 level48 owners and one level72 A.
    // Canonical messages below exercise real tap/mint/transition handlers;
    // the72->0 transition is exactly the one ordinary Boosts withdrawal sends.
    let mut initial = st(&configured(1_000));
    initial.levels[48] = 20_000;
    initial.levels[72] = 1;
    let (state, _) = ok(
        &initial.to_bytes(),
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 72, 1_000), 10),
    );
    let (state, _) = ok(
        &state,
        call(boosts(2), method::ROOT_GET_TAP, tap(2, 0, 48, 1_000), 11),
    );
    let (state, paid_a) = ok(
        &state,
        funded(call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, 0, &[(72, 1_000)]),
            2_001,
        )),
    );
    assert_eq!(requested_nackl(&paid_a), 293_306);
    let (state, _) = ok(
        &state,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, false, 72, 0),
            2_002,
        ),
    );
    assert_eq!((st(&state).levels[72], st(&state).levels[0]), (0, 1));
    let (state, paid_b) = ok(
        &state,
        funded(call(
            boosts(2),
            method::ROOT_TAP_REWARD,
            claim(2, 0, &[(48, 1_000)]),
            2_003,
        )),
    );
    let total = requested_nackl(&paid_a) + requested_nackl(&paid_b);
    // Old code pays330,000 to B, making total623,306. Shared B pays the
    // original complementary share, with one unallocated unit from flooring.
    assert_eq!(requested_nackl(&paid_b), 36_693);
    assert_eq!(total, 329_999);
    assert!(total <= 330_000);
    assert_eq!(st(&state).reward.reward_sum, total);
}

#[test]
fn epoch_coefficients_are_mandatory_frozen_at_creation_and_encoded_once() {
    let mut initial = st(&configured(1_000));
    initial.levels[48] = 20_000;
    initial.levels[72] = 1;
    let before = initial.to_bytes();
    let expected = coefficients(&initial.levels);
    let (state, _) = ok(
        &before,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 72, 1_000), 10),
    );
    let epoch = st(&state).taps[0].clone();
    assert_eq!(epoch.coefficients.as_slice(), expected.as_slice());
    assert_eq!(
        state.len() - before.len(),
        8 + 16 + 8 * MAMABOARD_LEVELS + 8 * MAMABOARD_VECTOR_SIZE
    );
    let encoded = epoch.to_bytes();
    assert_eq!(
        encoded.len(),
        8 + 16 + 8 * MAMABOARD_LEVELS + 8 * MAMABOARD_VECTOR_SIZE
    );
    assert_eq!(TapEpoch::from_bytes(&encoded).unwrap(), epoch);
    let coefficient_start = 8 + 16 + 8 * MAMABOARD_LEVELS;
    for (i, &b) in epoch.coefficients.iter().enumerate() {
        assert_eq!(
            &encoded[coefficient_start + 8 * i..coefficient_start + 8 * (i + 1)],
            &b.to_le_bytes()
        );
    }
    for length in [coefficient_start, coefficient_start + 8, encoded.len() - 1] {
        assert!(TapEpoch::from_bytes(&encoded[..length]).is_err());
    }
    let (changed, _) = ok(
        &state,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, false, 72, 0),
            11,
        ),
    );
    assert_eq!(st(&changed).taps[0], epoch);
    // A subsequently created record uses the population then actually present.
    let expected_next = coefficients(&st(&changed).levels);
    let (next, _) = ok(
        &changed,
        call(boosts(2), method::ROOT_GET_TAP, tap(2, 1_000, 48, 1), 1_010),
    );
    assert_eq!(
        st(&next)
            .taps
            .iter()
            .find(|e| e.epoch == 1_000)
            .unwrap()
            .coefficients
            .as_slice(),
        expected_next.as_slice()
    );
    assert_ne!(expected, expected_next);
}

#[test]
fn level_transitions_move_the_aggregate_by_their_imported_and_unlocked_deltas_in_order() {
    let update = |n, join, old_level, new_level, unlocked, imported| {
        LevelUpdate {
            unlocked,
            wallet_key: key(n),
            join,
            old_level,
            new_level,
            imported,
        }
        .to_body()
    };
    let mut state = fresh();
    assert_eq!(st(&state).total_locked, 0);
    for (index, (n, join, old, new, unlocked, imported, expected)) in [
        (1, true, 0, 3, 0, 700, 700),
        (2, true, 0, 5, 0, 300, 1_000),
        (1, false, 3, 0, 200, 0, 800),
        (2, false, 5, 0, 300, 0, 500),
    ]
    .into_iter()
    .enumerate()
    {
        let (next, _) = ok(
            &state,
            call(
                boosts(n),
                method::ROOT_LEVEL_TRANSITION,
                update(n, join, old, new, unlocked, imported),
                index as u32 + 2,
            ),
        );
        assert_eq!(
            st(&next).total_locked,
            expected,
            "recognized NACKL after transition {}",
            index + 1
        );
        state = next;
    }
    refused(
        &state,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            update(1, false, 0, 0, 501, 0),
            6,
        ),
        status::MALFORMED,
    );
}
