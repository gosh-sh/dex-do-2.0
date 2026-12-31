use super::*;
use crate::math_oracle as oracle;
use common::{
    avm,
    testing::{self, a, shared, Call},
};
use tee_market_api::{Tap, CALLBACK_FEE};

mod published;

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
    let body = if method == method::ROOT_LEVEL_TRANSITION {
        match LevelUpdate::from_body(&body) {
            Ok(update) => EpochLevelUpdate(update).to_body(),
            Err(_) => body,
        }
    } else {
        body
    };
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
fn unconfigured() -> Vec<u8> {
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
    let mut s = legacy_initialized_state(&testing::state(&testing::init::<MiningRoot>(c)));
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
fn fresh() -> Vec<u8> {
    ok(
        &unconfigured(),
        call(
            multisig(),
            method::ROOT_SET_PARAMS,
            RewardConfig::genesis(T0).to_body(),
            1,
        ),
    )
    .0
}
// Historical tests explicitly construct the pre-provider form from the
// empty real constructor state. Only the exact empty journal is removed;
// fresh provider tests keep the authentic tagged state.
pub(crate) fn legacy_initialized_state(raw: &[u8]) -> State {
    #[cfg(feature = "provider-eligibility-prototype")]
    {
        assert_eq!(raw[0], ROLE_PROVIDER_SHADOW);
        let footer = provider_journal::initial_footer();
        assert!(raw.ends_with(&footer));
        State::from_bytes(&raw[..raw.len() - footer.len()]).unwrap()
    }
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    State::from_bytes(raw).unwrap()
}

fn st(raw: &[u8]) -> State {
    State::from_bytes(raw).unwrap()
}
/// A reward claim runs through the SDK mint dispatch: the root mints exactly
/// the NACKL it forwards. Other calls are ordinary messages.
fn run_call(state: &[u8], call: Call) -> MessageOutput {
    if call.method == method::ROOT_LEVEL_TRANSITION
        && call.callback.is_none()
        && matches!(call.from, Caller::Internal(_))
    {
        testing::call_with_callback_request::<MiningRoot>(state, call, 1)
    } else {
        testing::call::<MiningRoot>(state, call)
    }
}

fn ok(s: &[u8], c: Call) -> (Vec<u8>, MessageOutput) {
    if c.method != method::ROOT_TAP_REWARD || c.callback.is_some() {
        let o = run_call(s, c);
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
    let o = run_call(s, c);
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
    let reply = if c.method == method::ROOT_IDLE {
        tee_market_api::ROOT_IDLE_REPLY_FUNDING
    } else {
        REPLY_ROUTE
    };
    c.value = vec![(SHELL_CURRENCY_ID, reply)];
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
    assert_eq!(m.fuel_fee_shells, tee_market_api::BOOSTS_NACKL_FUEL);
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
/// Fixture for a test whose members are already effective at its initial epoch.
/// Real membership joins and cuts are exercised separately.
fn effective_population(raw: &[u8], levels: &[(usize, i64)]) -> Vec<u8> {
    let mut s = st(raw);
    assert!(s.population.is_empty());
    for &(level, count) in levels {
        s.levels[level] = count;
    }
    s.to_bytes()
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
    let s = unconfigured();
    assert!(!st(&s).reward_configured);
    assert_eq!(st(&s).reward, RewardConfig::genesis(0));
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
    assert!(st(&s).reward_configured);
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
    let mut unlisted = st(&unconfigured());
    unlisted.votes.listed.clear();
    unlisted.votes.boosts_codes.clear();
    assert_eq!(legacy_initialized_state(&external), unlisted);
    #[cfg(feature = "provider-eligibility-prototype")]
    assert_eq!(external[0], ROLE_PROVIDER_SHADOW);
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    assert_eq!(external[0], ROLE_CATALOG_MINING_ROOT | ROLE_VOTES);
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
    assert_eq!(
        legacy_initialized_state(&copy).shared,
        k1::shared(&[5; 32], &shared().ids)
    );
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
        size + 8 + 16 + 8 * MAMABOARD_LEVELS + 8 * MAMABOARD_VECTOR_SIZE + 8 + 8 * MAMABOARD_LEVELS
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
    assert_eq!(testing::applied(&locked, &repeated), locked);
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
    over[1 + 32 + k1::IDS_LEN + 1 + 52 + 8] = (MAX_TAP_EPOCHS + 1) as u8;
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
    let s = effective_population(&s, &[(0, 1)]);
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
    assert_eq!(forward.fuel_fee_shells, tee_market_api::BOOSTS_NACKL_FUEL);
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
fn old_root_roles_and_minter_tails_are_refused() {
    let raw = configured(1_000);
    for role in [
        tee_market_api::ROLE_MINING_ROOT,
        ROLE_CATALOG_MINING_ROOT,
        ROLE_CATALOG_MINING_ROOT | ROLE_VOTES | 0x40,
    ] {
        let mut old = raw.clone();
        old[0] = role;
        #[cfg(feature = "provider-eligibility-prototype")]
        if role == ROLE_PROVIDER_SHADOW {
            // The borrowed internal tagged prefix is decodable, but it is
            // not a valid account without a checked PJ02 pending footer.
            refused(
                &old,
                call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 1), 10),
                status::MALFORMED,
            );
            continue;
        }
        assert!(State::from_bytes(&old).is_err());
    }
    for phase in [None, Some(1), Some(2)] {
        let mut old = raw.clone();
        old.extend([0x6d; 64]);
        append_legacy_queue(&mut old, 1, phase);
        assert!(State::from_bytes(&old).is_err());
        refused(
            &old,
            call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 1), 10),
            status::MALFORMED,
        );
    }
}

#[test]
fn every_portion_is_floored_separately_and_shares_are_aggregated_per_level() {
    let mut s = effective_population(&configured(1_000_000), &[(0, 1), (2, 2), (5, 1)]);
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
    let mut paused_cap = None;
    assert!(ensure_balance(&mut r, &mut paused_cap, T0 + 10));
    assert_eq!(r.reward_adjustment, 0);
    assert_eq!(paused_cap, Some(900));
    assert!(!ensure_balance(&mut r, &mut paused_cap, T0 + 20));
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
fn reward_recovers_after_schedule_catches_up_without_repricing_frozen_epochs() {
    // Start with a transferred adjustment whose minted sum leads the schedule
    // at the next calculation, but not forever. The cap remains TVM's 900.
    let mut cfg = config(900);
    cfg.reward_period = 1_000;
    cfg.min_reward_period = 10;
    cfg.calc_reward_num = 1;
    cfg.reward_sum = math::circulating(550) * 225 / 1000;
    let (raw, _) = ok(
        &fresh(),
        call(multisig(), method::ROOT_SET_PARAMS, cfg.to_body(), 1),
    );
    let raw = effective_population(&raw, &[(9, 1)]);
    let vectors = std::cell::RefCell::new(Vec::new());
    let run = |raw: &[u8], c: Call| {
        if std::env::var_os("TEE_REWARD_PAUSE_VECTORS").is_some() {
            let input = testing::raw_input(raw, &c);
            let (out, mints) = <MiningRoot as avm_contract_sdk::MintContract>::process_mint_message(
                avm_contract_sdk::decode_message_input(&input).unwrap(),
            );
            let output = avm_contract_sdk::encode_mint_output(&out, &mints).unwrap();
            let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
            vectors.borrow_mut().push(format!(
                "{{\"name\":\"pause-{}-{}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1031871955,\"output_cap\":1048576,\"direct\":true}}\n",
                c.method, c.seq_no, hex(&input), hex(&output)
            ));
        }
        ok(raw, c)
    };
    let take = |raw: &[u8], epoch, t| {
        run(
            raw,
            at(
                boosts(1),
                method::ROOT_GET_TAP,
                tap(1, epoch, 9, 5),
                epoch as u32 + 10,
                T0 + t,
            ),
        )
    };
    let pay = |raw: &[u8], epoch, seq, t| {
        run(
            raw,
            funded(at(
                boosts(1),
                method::ROOT_TAP_REWARD,
                claim(1, epoch, &[(9, 5)]),
                seq,
                T0 + t,
            )),
        )
    };
    let (raw, _) = take(&raw, 1_000, 1);
    let old = st(&raw).taps.last().unwrap().basic_reward;
    assert_eq!(old, 900 * MINING_DUR_TAP);
    let (raw, _) = take(&raw, 2_000, 11);
    assert_eq!(st(&raw).reward.reward_adjustment, 0);
    assert_eq!(st(&raw).paused_reward_cap, Some(900));
    assert_eq!(st(&raw).taps.last().unwrap().basic_reward, 0);
    // A previous positive epoch still pays; that mint cannot unpause a cut.
    let (raw, o) = pay(&raw, 1_000, 2011, 21);
    assert_eq!(requested_nackl(&o), old);
    assert_eq!(st(&raw).reward.reward_last_time, T0 + 11);
    // A second due recalculation is still above schedule.
    let (raw, _) = take(&raw, 3_000, 22);
    assert_eq!(st(&raw).reward.reward_adjustment, 0);
    assert_eq!(st(&raw).paused_reward_cap, Some(900));
    assert_eq!(st(&raw).taps.last().unwrap().basic_reward, 0);
    // The schedule overtakes the sum; the next due calculation resumes, never
    // increasing the pre-pause cap. Paused epochs stay frozen at zero.
    let (raw, _) = take(&raw, 4_000, 1_000);
    assert_eq!(st(&raw).reward.reward_adjustment, 900);
    assert_eq!(st(&raw).paused_reward_cap, None);
    assert_eq!(st(&raw).taps.last().unwrap().basic_reward, old);
    let (raw, o) = pay(&raw, 2_000, 4011, 1_001);
    assert_eq!(requested_nackl(&o), 0);
    let (raw, o) = pay(&raw, 3_000, 4012, 1_002);
    assert_eq!(requested_nackl(&o), 0);
    let (raw, o) = pay(&raw, 4_000, 5001, 1_003);
    assert_eq!(requested_nackl(&o), old);
    assert_eq!(st(&raw).reward.reward_sum, cfg.reward_sum + 2 * old);
    if let Some(path) = std::env::var_os("TEE_REWARD_PAUSE_VECTORS") {
        std::fs::write(path, vectors.into_inner().concat()).unwrap();
    }
}

#[test]
fn pause_tail_is_strict_and_governance_zero_clears_it() {
    let mut cfg = config(900);
    cfg.reward_sum = math::circulating(550) * 225 / 1000;
    cfg.reward_period = 1_000;
    cfg.min_reward_period = 10;
    cfg.calc_reward_num = 1;
    let (raw, _) = ok(
        &fresh(),
        call(multisig(), method::ROOT_SET_PARAMS, cfg.to_body(), 1),
    );
    let raw = effective_population(&raw, &[(9, 1)]);
    let c = at(
        boosts(1),
        method::ROOT_GET_TAP,
        tap(1, 1000, 9, 5),
        1010,
        T0 + 11,
    );
    let (paused, out) = ok(&raw, c);
    let state = st(&paused);
    assert_eq!(state.paused_reward_cap, Some(900));
    assert_eq!(&paused[paused.len() - 20..paused.len() - 16], b"RPSE");
    assert_eq!(state.to_bytes(), paused);
    let event = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::ROOT_REWARD)
        .unwrap();
    assert_eq!(testing::field(event, "reward_adjustment"), Some(0));
    for invalid in [
        paused[..paused.len() - 1].to_vec(),
        [paused.as_slice(), b"X"].concat(),
        [paused.as_slice(), &paused[paused.len() - 20..]].concat(),
        [&paused[..paused.len() - 16], &[0; 16]].concat(),
    ] {
        assert!(State::from_bytes(&invalid).is_err());
    }
    let mut invalid = state;
    invalid.reward_configured = false;
    assert!(State::from_bytes(&invalid.to_bytes()).is_err());
    invalid.reward_configured = true;
    invalid.reward.reward_adjustment = 1;
    assert!(State::from_bytes(&invalid.to_bytes()).is_err());
    // Explicit zero replaces the whole config, even if a temporary pause exists.
    cfg.reward_adjustment = 0;
    let (raw, _) = ok(
        &paused,
        at(
            multisig(),
            method::ROOT_SET_PARAMS,
            cfg.to_body(),
            1011,
            T0 + 12,
        ),
    );
    assert_eq!(st(&raw).paused_reward_cap, None);
    let (raw, _) = ok(
        &raw,
        at(
            boosts(1),
            method::ROOT_GET_TAP,
            tap(1, 2000, 9, 5),
            2010,
            T0 + 22,
        ),
    );
    assert_eq!(st(&raw).paused_reward_cap, None);
    let (raw, _) = ok(
        &raw,
        at(
            boosts(1),
            method::ROOT_GET_TAP,
            tap(1, 3000, 9, 5),
            3010,
            T0 + 1_000,
        ),
    );
    assert_eq!(st(&raw).reward.reward_adjustment, 0);
    assert_eq!(st(&raw).paused_reward_cap, None);
}

#[test]
fn a_rounded_zero_on_recovery_keeps_the_pause_cap_until_positive() {
    // At t=1000 the due average is 499s. The schedule leads the minted sum
    // by one base unit, so TVM integer division with cap=2 gives Some(0).
    let mut cfg = config(2);
    cfg.reward_period = 1_000;
    cfg.min_reward_period = 10;
    cfg.calc_reward_num = 1;
    cfg.reward_sum = math::circulating(1_499) * 225 / 1000 - 1;
    let (raw, _) = ok(
        &fresh(),
        call(multisig(), method::ROOT_SET_PARAMS, cfg.to_body(), 1),
    );
    let raw = effective_population(&raw, &[(9, 1)]);
    let vectors = std::cell::RefCell::new(Vec::new());
    let run = |raw: &[u8], c: Call| {
        if std::env::var_os("TEE_REWARD_ROUNDED_ZERO_VECTORS").is_some() {
            let input = testing::raw_input(raw, &c);
            let (out, mints) = <MiningRoot as avm_contract_sdk::MintContract>::process_mint_message(
                avm_contract_sdk::decode_message_input(&input).unwrap(),
            );
            let output = avm_contract_sdk::encode_mint_output(&out, &mints).unwrap();
            let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
            vectors.borrow_mut().push(format!(
                "{{\"name\":\"rounded-zero-{}-{}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1031871955,\"output_cap\":1048576,\"direct\":true}}\n",
                c.method, c.seq_no, hex(&input), hex(&output)
            ));
        }
        ok(raw, c)
    };
    let take = |raw: &[u8], epoch, t| {
        run(
            raw,
            at(
                boosts(1),
                method::ROOT_GET_TAP,
                tap(1, epoch, 9, 5),
                epoch as u32 + 10,
                T0 + t,
            ),
        )
    };
    let (raw, _) = take(&raw, 1_000, 11);
    assert_eq!(st(&raw).paused_reward_cap, Some(2));
    let (raw, _) = take(&raw, 2_000, 22);
    let previous = st(&raw);
    assert_eq!(previous.paused_reward_cap, Some(2));
    assert_eq!(math::adjustment(cfg.reward_sum, 499, 2, 1_000), Some(0));
    let (raw, _) = take(&raw, 3_000, 1_000);
    let rounded = st(&raw);
    assert_eq!(rounded.reward.reward_period, 499);
    assert_eq!(rounded.reward.reward_adjustment, 0);
    assert_eq!(rounded.taps.last().unwrap().basic_reward, 0);
    assert_eq!(rounded.paused_reward_cap, Some(2));
    // An ordinary (not paused) recalculation remains exactly TVM's Some(0).
    let mut ordinary = previous.reward;
    ordinary.reward_adjustment = 2;
    let mut no_pause = None;
    assert!(ensure_balance(&mut ordinary, &mut no_pause, T0 + 1_000));
    assert_eq!(ordinary.reward_adjustment, 0);
    assert_eq!(no_pause, None);
    let (raw, _) = take(&raw, 4_000, 2_000);
    assert_eq!(st(&raw).reward.reward_adjustment, 2);
    assert_eq!(st(&raw).paused_reward_cap, None);
    // No retroactive issuance from the zero-valued epoch; the new one pays.
    let (raw, out) = run(
        &raw,
        funded(at(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, 3_000, &[(9, 5)]),
            4011,
            T0 + 2_001,
        )),
    );
    assert_eq!(requested_nackl(&out), 0);
    let (_, out) = run(
        &raw,
        funded(at(
            boosts(1),
            method::ROOT_TAP_REWARD,
            claim(1, 4_000, &[(9, 5)]),
            5001,
            T0 + 2_002,
        )),
    );
    assert_eq!(requested_nackl(&out), 2 * MINING_DUR_TAP);
    if let Some(path) = std::env::var_os("TEE_REWARD_ROUNDED_ZERO_VECTORS") {
        std::fs::write(path, vectors.into_inner().concat()).unwrap();
    }
}

#[test]
fn real_zero_after_schedule_calculation_is_not_a_pause() {
    let mut cfg = config(900);
    cfg.reward_sum = math::circulating(2_000_000_001) * 225 / 1000;
    let mut cap = None;
    // At the terminal schedule, exact equality is Some(0), not underflow.
    assert!(ensure_balance(&mut cfg, &mut cap, T0 + 2_000_000_001));
    assert_eq!(cfg.reward_adjustment, 0);
    assert_eq!(cap, None);
    // If already paused, the retained cap never produces extra issuance when
    // the terminal schedule cannot grow further.
    let mut cap = Some(900);
    cfg.min_reward_period = 1;
    assert!(ensure_balance(&mut cfg, &mut cap, T0 + 2_000_000_003));
    assert_eq!(cfg.reward_adjustment, 0);
    assert_eq!(cap, Some(900));
}

#[test]
fn all_events_are_sorted_and_bounded_and_patch_output_matches() {
    let joined = |s: &[u8]| effective_population(s, &[(9, 1)]);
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
    let joined = effective_population(&pinned(u128::from(u64::MAX) / MINING_DUR_TAP), &[(0, 1)]);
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
    // Old minter custody and owed queues are not state formats of this market.
    let mut old = raw.clone();
    old.extend([0; 64]);
    old.extend(0u16.to_le_bytes());
    old.extend(1u16.to_le_bytes());
    old.extend(boosts(1).0);
    old.extend(40u128.to_le_bytes());
    assert!(State::from_bytes(&old).is_err());
    refused(
        &old,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 1), 10),
        status::MALFORMED,
    );
}

#[test]
fn only_work_of_an_eligible_provider_is_tapped_and_paid() {
    let s = configured(1_000);
    let s = effective_population(&s, &[(0, 1)]);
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
    let upgraded = st(&s);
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
        c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_IDLE_REPLY_FUNDING)];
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
    short.value = vec![(
        SHELL_CURRENCY_ID,
        tee_market_api::ROOT_IDLE_REPLY_FUNDING - 1,
    )];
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
    let book = k1::book(
        &shared(),
        &tee_market_api::ModelName::new(b"model").unwrap(),
        0,
    );
    let body = tee_market_api::EligibilityList {
        model_hash: [
            147, 114, 196, 112, 238, 173, 213, 236, 217, 195, 199, 76, 43, 60, 182, 51, 248, 226,
            242, 250, 215, 153, 37, 10, 15, 112, 214, 82, 182, 184, 37, 228,
        ],
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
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
    refused(
        &s,
        paid(book, 2 * tee_market_api::BOOK_ELIGIBILITY_PAGE_FUNDING - 1),
        status::NOT_COVERED,
    );
    refused(
        &s,
        paid(
            Address([0x44; 64]),
            2 * tee_market_api::BOOK_ELIGIBILITY_PAGE_FUNDING,
        ),
        status::UNAUTHORIZED,
    );
    let mut wrong = tee_market_api::EligibilityList::from_body(&body).unwrap();
    wrong.model_name = tee_market_api::ModelName::new(b"other").unwrap();
    let mut wrong_call = paid(book, 2 * tee_market_api::BOOK_ELIGIBILITY_PAGE_FUNDING);
    wrong_call.body = wrong.to_body();
    refused(&s, wrong_call, status::UNAUTHORIZED);
    let (_, o) = ok(
        &s,
        paid(book, 2 * tee_market_api::BOOK_ELIGIBILITY_PAGE_FUNDING),
    );
    let pages: Vec<_> = o
        .outbound_intents
        .iter()
        .map(|m| {
            assert_eq!(m.destination, avm(book));
            assert_eq!(m.method_id, method::BOOK_ELIGIBILITY_PAGE);
            assert_eq!(
                m.fuel_fee_shells,
                tee_market_api::BOOK_ELIGIBILITY_PAGE_FUEL
            );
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
    let s = effective_population(&s, &[(0, 1)]);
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
        8 + 16 + 8 * MAMABOARD_LEVELS + 8 * MAMABOARD_VECTOR_SIZE + 8 + 8 * MAMABOARD_LEVELS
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

#[test]
fn zerostate_refuses_mining_until_tvm_parameters_are_installed() {
    let state = unconfigured();
    let before = st(&state);
    assert!(!before.reward_configured);
    assert_eq!(before.total_locked, 0);
    assert!(before.taps.is_empty());
    refused(
        &state,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 1), 1),
        status::NOT_READY,
    );
    let claim = TapReward {
        wallet_key: key(1),
        epoch: 0,
        portions: Vec::new(),
        code: CODE,
    };
    let mint_call = call(boosts(1), method::ROOT_TAP_REWARD, claim.to_body(), 1);
    let raw = testing::raw_input(&state, &mint_call);
    let output = <MiningRoot as avm_contract_sdk::MintContract>::process_mint_message(
        avm_contract_sdk::decode_message_input(&raw).unwrap(),
    );
    assert_eq!(output.0.status_code, status::NOT_READY);
    assert!(output.1.is_empty());
    assert!(output.0.state_update.is_none());
    // Custody accounting and governance are usable while emission is disabled.
    let (state, _) = ok(
        &state,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            LevelUpdate {
                wallet_key: key(1),
                join: true,
                old_level: 0,
                new_level: 0,
                imported: 12,
                unlocked: 0,
            }
            .to_body(),
            1,
        ),
    );
    assert_eq!(st(&state).total_locked, 12);
    assert!(!st(&state).reward_configured);
    let params = RewardConfig::genesis(42);
    let (configured, installed) = ok(
        &state,
        call(multisig(), method::ROOT_SET_PARAMS, params.to_body(), 1),
    );
    let ready = installed
        .event_intents
        .iter()
        .find(|e| e.event_name == event::ROOT_REWARD_READY)
        .unwrap();
    assert_eq!(ready.kind, EventKind::Internal);
    assert_eq!(ready.event_class, tee_market_api::ROOT_REWARD_READY_CLASS);
    assert_eq!(ready.topics, vec![me().0.to_vec()]);
    assert_eq!(testing::field(ready, "configured"), Some(1));
    assert_eq!(
        tee_market_api::ROOT_REWARD_READY_CLASS,
        u64::from_le_bytes(
            tee_market_api::blake3::hash(event::ROOT_REWARD_READY.as_bytes())[..8]
                .try_into()
                .unwrap()
        )
    );
    assert!(st(&configured).reward_configured);
    assert_eq!(st(&configured).reward, params);
    assert_eq!(st(&configured).total_locked, 12);
    assert_eq!(st(&configured).shared, before.shared);
    // A configured zero adjustment is present, and must not be confused with absence.
    let (_, output) = ok(
        &configured,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 1), 1),
    );
    assert_eq!(output.status_code, 0);
}

#[test]
fn every_set_params_publishes_readiness_and_old_root_state_is_refused() {
    let configured = configured(7);
    let mut truncated = configured.clone();
    let marker = truncated.windows(4).position(|w| w == b"RCFG").unwrap();
    truncated.truncate(marker);
    assert!(State::from_bytes(&truncated).is_err());
    for initial in [unconfigured(), configured] {
        let before = st(&initial);
        let mut current = initial;
        for adjustment in [11, 13] {
            let params = config(adjustment);
            let (next, output) = ok(
                &current,
                call(multisig(), method::ROOT_SET_PARAMS, params.to_body(), 1),
            );
            let events: Vec<_> = output
                .event_intents
                .iter()
                .filter(|e| e.event_name == event::ROOT_REWARD_READY)
                .collect();
            assert_eq!(events.len(), 1);
            let event = events[0];
            assert_eq!(event.kind, EventKind::Internal);
            assert_eq!(event.event_class, tee_market_api::ROOT_REWARD_READY_CLASS);
            assert_eq!(event.topics, vec![me().0.to_vec()]);
            assert_eq!(testing::field(event, "configured"), Some(1));
            let after = st(&next);
            assert!(after.reward_configured);
            assert_eq!(after.reward, params);
            assert_eq!(after.total_locked, before.total_locked);
            assert_eq!(after.levels, before.levels);
            assert_eq!(after.taps, before.taps);
            current = next;
        }
    }
}

#[test]
fn receive_callback_and_upgrade_witness_windows_without_rewriting_private_bytes() {
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        for removal in [false, true] {
            for kind in 0..3 {
                let mut before = st(&fresh());
                // A stored epoch exercises the complete header/taps/coefficients
                // width before the length-delimited vote section.
                before.taps = vec![TapEpoch {
                    epoch: 1000,
                    basic_reward: 41,
                    taps: [17; MAMABOARD_LEVELS],
                    coefficients: [29; MAMABOARD_VECTOR_SIZE],
                }];
                before.votes.listed = vec![vote::Listed {
                    endpoint: PROVIDER,
                    admitted_epoch: if removal { 0 } else { 6000 },
                    admitted_at: if removal { T0 - 100 } else { vote::PENDING },
                    removed: removal.then_some((7000, T0)),
                }];
                let private_tail = b"future private state bytes, not a minter queue";
                let mut raw = before.to_bytes();
                raw.extend_from_slice(private_tail);
                let mut c = match kind {
                    0 => call(a(19), method::RECEIVE, common::abi_bytes(b"{}"), 6002),
                    1 => reward_callback_call(a(19), MINTER_MINT, 0),
                    _ => {
                        let mut body = b"ACUG".to_vec();
                        body.extend([33; 32]);
                        body.extend([44; 32]);
                        body.extend([0; 4]);
                        call(multisig(), method::CODE_UPGRADE, body, 6002)
                    }
                };
                c.mode = mode;
                c.seq_no = 6002;
                c.time = T0 + 70;
                let output = testing::call::<MiningRoot>(&raw, c);
                assert_eq!(output.status_code, 0, "{kind} {removal} {output:?}");
                assert!(output.outbound_intents.is_empty() && output.callback_intents.is_empty());
                assert_eq!(output.event_intents.len(), usize::from(kind == 2));
                assert_eq!(output.code_upgrade_intent.is_some(), kind == 2);
                let actual = testing::applied(&raw, &output);
                let mut expected = before.clone();
                expected.votes.witness(6002, T0 + 70);
                let mut wanted = expected.to_bytes();
                wanted.extend_from_slice(private_tail);
                assert_eq!(actual, wanted, "{kind} {removal}");
                assert!(matches!(
                    (mode, output.state_update),
                    (
                        StateOutputMode::FullReplace,
                        Some(StateUpdate::FullReplace(_))
                    ) | (
                        StateOutputMode::DataPatchList,
                        Some(StateUpdate::DataPatchList(_))
                    )
                ));
                // The normal idle path uses the earlier successful message's witness.
                let idle = tee_market_api::Idle {
                    wallet_key: key(1),
                    endpoint: PROVIDER,
                    earned_from: (T0 - 100).into(),
                    earned_to: (T0 + 100).into(),
                    code: CODE,
                };
                let mut req = call(
                    boosts(1),
                    method::ROOT_IDLE,
                    idle.to_body(),
                    if removal { 7500 } else { 6500 },
                );
                req.time = T0 + 100;
                req.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_IDLE_REPLY_FUNDING)];
                let result = testing::call::<MiningRoot>(&expected.to_bytes(), req);
                assert_eq!(result.status_code, 0, "{result:?}");
                let credit =
                    tee_market_api::IdleCredit::from_body(&result.outbound_intents[0].body)
                        .unwrap();
                assert_eq!(
                    (credit.earned_from, credit.earned_to),
                    if removal {
                        ((T0 - 100).into(), (T0 + 70).into())
                    } else {
                        ((T0 + 70).into(), (T0 + 100).into())
                    }
                );
            }
        }
    }
}

#[test]
fn failed_receive_callback_and_upgrade_do_not_commit_window_witnesses() {
    let mut state = st(&fresh());
    state.votes.listed[0].admitted_epoch = 6000;
    state.votes.listed[0].admitted_at = vote::PENDING;
    let raw = state.to_bytes();
    let mut bad_receive = call(
        a(19),
        method::RECEIVE,
        common::abi_bytes(b"{\"extra\":1}"),
        6002,
    );
    bad_receive.time = T0 + 70;
    refused(&raw, bad_receive, status::MALFORMED);
    let mut callback = reward_callback_call(a(19), MINTER_MINT, 0);
    callback.from = Caller::External([19; 32]);
    callback.seq_no = 6002;
    callback.time = T0 + 70;
    refused(&raw, callback, status::MALFORMED);
    let mut body = b"ACUG".to_vec();
    body.extend([33; 32]);
    body.extend([44; 32]);
    body.extend([0; 4]);
    let mut upgrade = call(a(19), method::CODE_UPGRADE, body, 6002);
    upgrade.time = T0 + 70;
    refused(&raw, upgrade, status::UNAUTHORIZED);
}

#[test]
fn empty_current_votes_witness_but_malformed_votes_preserve_upgrade_paths() {
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let mut legacy = st(&fresh());
        legacy.votes.boosts_codes.clear();
        legacy.votes.listed[0].admitted_epoch = 6000;
        legacy.votes.listed[0].admitted_at = vote::PENDING;
        let raw = legacy.to_bytes();
        let votes = legacy.votes.to_bytes();
        let offsets: Vec<_> = raw
            .windows(votes.len())
            .enumerate()
            .filter(|(_, window)| *window == votes.as_slice())
            .map(|(i, _)| i)
            .collect();
        assert_eq!(offsets.len(), 1);
        let mut malformed = raw.clone();
        malformed[offsets[0]..offsets[0] + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        for kind in 0..3 {
            let mut c = match kind {
                0 => call(a(19), method::RECEIVE, common::abi_bytes(b"{}"), 6002),
                1 => reward_callback_call(a(19), MINTER_MINT, 0),
                _ => {
                    let mut body = b"ACUG".to_vec();
                    body.extend([33; 32]);
                    body.extend([44; 32]);
                    body.extend([0; 4]);
                    call(multisig(), method::CODE_UPGRADE, body, 6002)
                }
            };
            c.mode = mode;
            c.seq_no = 6002;
            c.time = T0 + 70;
            let output = testing::call::<MiningRoot>(&raw, c.clone());
            assert_eq!(output.status_code, 0, "{kind} {output:?}");
            let after = st(&testing::applied(&raw, &output));
            assert_eq!(after.votes.listed[0].admitted_at, T0 + 70);
            assert!(after.votes.boosts_codes.is_empty());
            assert_eq!(after.reward, legacy.reward);
            assert_eq!(after.total_locked, legacy.total_locked);
            let output = testing::call::<MiningRoot>(&malformed, c);
            assert_eq!(output.status_code, 0, "{kind} {output:?}");
            assert_eq!(testing::applied(&malformed, &output), malformed);
            assert!(output.outbound_intents.is_empty() && output.callback_intents.is_empty());
            assert_eq!(output.event_intents.len(), usize::from(kind == 2));
            assert_eq!(output.code_upgrade_intent.is_some(), kind == 2);
        }
    }
}

mod external_events;
mod paid_history;
mod reward_bounds;

#[test]
fn receive_witnesses_small_and_large_window_sets_with_stored_epochs() {
    for (windows, epochs) in [(1usize, 1usize), (1000, MAX_TAP_EPOCHS)] {
        let mut before = st(&fresh());
        before.epoch_start = 64_000;
        before.taps = (0..epochs)
            .map(|i| TapEpoch {
                epoch: (i as u64) * REWARD_EPOCH_BLOCKS,
                basic_reward: 41,
                taps: [17; MAMABOARD_LEVELS],
                coefficients: [29; MAMABOARD_VECTOR_SIZE],
            })
            .collect();
        before.votes.listed = (0..windows)
            .map(|i| {
                let mut endpoint = [0x9d; 32];
                endpoint[..8].copy_from_slice(&(i as u64).to_le_bytes());
                vote::Listed {
                    endpoint,
                    admitted_epoch: 64_000,
                    admitted_at: vote::PENDING,
                    removed: Some((65_000, T0)),
                }
            })
            .collect();
        let raw = before.to_bytes();
        for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
            let mut c = call(a(19), method::RECEIVE, common::abi_bytes(b"{}"), 64_002);
            c.mode = mode;
            c.time = T0 + 70;
            c.fuel = tee_market_api::MINING_FUEL;
            let output = testing::call::<MiningRoot>(&raw, c.clone());
            assert_eq!(output.status_code, 0, "{windows} {mode:?} {output:?}");
            let mut expected = before.clone();
            expected.votes.witness(64_002, T0 + 70);
            assert_eq!(testing::applied(&raw, &output), expected.to_bytes());
            assert!(
                output.event_intents.is_empty()
                    && output.outbound_intents.is_empty()
                    && output.callback_intents.is_empty()
            );
            assert!(output.code_upgrade_intent.is_none());
            assert!(matches!(
                (mode, &output.state_update),
                (
                    StateOutputMode::FullReplace,
                    Some(StateUpdate::FullReplace(_))
                ) | (
                    StateOutputMode::DataPatchList,
                    Some(StateUpdate::DataPatchList(_))
                )
            ));
            if let Some(dir) = std::env::var_os("TEEMINER_ROOT_RECEIVE_CAPTURES") {
                let dir = std::path::PathBuf::from(dir);
                std::fs::create_dir_all(&dir).unwrap();
                let name = format!(
                    "receive-{windows}-windows-{epochs}-epochs-{}",
                    if mode == StateOutputMode::FullReplace {
                        "full"
                    } else {
                        "patch"
                    }
                );
                std::fs::write(
                    dir.join(format!("{name}.jsonl")),
                    testing::vector::<MiningRoot>(&name, &raw, &c),
                )
                .unwrap();
                std::fs::write(
                    dir.join(format!("{name}.input.bin")),
                    testing::raw_input(&raw, &c),
                )
                .unwrap();
                std::fs::write(
                    dir.join(format!("{name}.expected.bin")),
                    avm_contract_sdk::encode_message_output(&output).unwrap(),
                )
                .unwrap();
            }
        }
    }
}

mod event_records;
mod work_without_a_provider;

#[test]
fn population_cuts_include_no_work_boundaries_and_use_receiver_epoch_for_late_transitions() {
    let raw = effective_population(&configured(1000), &[(0, 1), (89, 1)]);
    // The first miner's tap freezes epoch zero before the other miner has tapped.
    let (raw, _) = ok(
        &raw,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 100), 10),
    );
    let before = st(&raw).taps[0].clone();
    assert!(before.coefficients[89] > 0);
    assert_eq!(before.coefficients[90], 0);
    // A cross-thread transition is processed at a later logical epoch; its
    // activation must be the receiver's next epoch, not its origin's epoch.
    let o = testing::call_with_callback_request::<MiningRoot>(
        &raw,
        call(
            boosts(2),
            method::ROOT_LEVEL_TRANSITION,
            level(2, false, 89, 90),
            3_120,
        ),
        method::ROOT_LEVEL_TRANSITION,
    );
    assert_eq!(o.status_code, 0);
    assert_eq!(
        <(u64, u8)>::from_body(&o.callback_result_body).unwrap(),
        (4_000, 90)
    );
    let raw = testing::applied(&raw, &o);
    let st1 = st(&raw);
    assert_eq!(st1.levels[90], 1);
    let cuts = &st1.population;
    assert_eq!(
        cuts.iter().map(|c| c.epoch).collect::<Vec<_>>(),
        vec![0, 1000, 2000, 3000]
    );
    assert!(cuts.iter().all(|c| c.levels[89] == 1 && c.levels[90] == 0));
    // Late work on previously untouched epoch 2000 must use its old count cut.
    let (raw, _) = ok(
        &raw,
        call(
            boosts(2),
            method::ROOT_GET_TAP,
            tap(2, 2000, 89, 100),
            4_050,
        ),
    );
    let after = st(&raw);
    let late = after.taps.iter().find(|t| t.epoch == 2000).unwrap();
    let next = after.taps.iter().find(|t| t.epoch == 4000).unwrap();
    assert!(late.coefficients[89] > 0);
    assert_eq!(late.coefficients[90], 0);
    assert_eq!(next.coefficients[89], 0);
    assert!(next.coefficients[90] > 0);
    assert_eq!(after.taps[0], before);
}

#[test]
fn epoch_level_wire_requires_current_version_and_native_result_route() {
    let raw = configured(1000);
    for imported in [0, 900] {
        let update = LevelUpdate {
            wallet_key: key(2),
            join: true,
            old_level: 0,
            new_level: 1,
            unlocked: 0,
            imported,
        };
        let old = update.to_body();
        let versioned = EpochLevelUpdate(update).to_body();
        // This is the exact decoder used by the legacy Root before touching counts.
        assert_eq!(args::<LevelUpdate>(&old).unwrap(), update);
        assert_eq!(args::<LevelUpdate>(&versioned), Err(status::MALFORMED));
        let c = call(
            boosts(2),
            method::ROOT_LEVEL_TRANSITION,
            versioned.clone(),
            10,
        );
        let refusal = testing::call::<MiningRoot>(&raw, c.clone());
        assert_eq!(refusal.status_code, status::MALFORMED);
        assert!(refusal.state_update.is_none() && refusal.event_intents.is_empty());
        let accepted = testing::call_with_callback_request::<MiningRoot>(
            &raw,
            c,
            method::ROOT_LEVEL_TRANSITION,
        );
        assert_eq!(accepted.status_code, 0);
        assert_eq!(
            <(u64, u8)>::from_body(&accepted.callback_result_body).unwrap(),
            (1000, 1)
        );
        let after = st(&testing::applied(&raw, &accepted));
        assert_eq!(after.levels[1], 1);
        assert_eq!(after.total_locked, imported);
        let mut legacy_call = Call::new(
            avm(me()),
            Caller::Internal(avm(boosts(2))),
            method::ROOT_LEVEL_TRANSITION,
            old,
            T0,
        );
        legacy_call.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_FEE)];
        let legacy = testing::call_with_callback_request::<MiningRoot>(&raw, legacy_call, 1);
        assert_eq!(legacy.status_code, status::MALFORMED);
        assert!(legacy.state_update.is_none() && legacy.event_intents.is_empty());
    }
}

#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn native_code_approval_ring_preserves_original_cutoffs_and_external_event() {
    use avm_contract_sdk::{
        decode_event_fields, EventField, EventKind, EventValue, StateOutputMode,
    };
    use tee_market_api::provider_code_approval::{Approval, Snapshot, EVENT_CLASS, EVENT_NAME};
    let other = [0x31; 32];
    let retained = Approval {
        code: CODE,
        from_epoch: 0,
        from_time: 0,
    };
    let admitted = Approval {
        code: other,
        from_epoch: 2000,
        from_time: T0 + 100,
    };
    let readmitted = Approval {
        code: CODE,
        from_epoch: 5000,
        from_time: T0 + 400,
    };
    let mut raw = fresh();
    let mut vectors = alloc::string::String::new();
    for (name, seq, time, codes, expected) in [
        (
            "approval-append",
            1500,
            T0 + 100,
            vec![CODE, other],
            vec![retained, admitted],
        ),
        (
            "approval-retain-reorder",
            2500,
            T0 + 200,
            vec![other, CODE],
            vec![admitted, retained],
        ),
        (
            "approval-remove",
            3500,
            T0 + 300,
            vec![other],
            vec![admitted],
        ),
        (
            "approval-readd",
            4500,
            T0 + 400,
            vec![CODE, other],
            vec![readmitted, admitted],
        ),
        (
            "approval-repeat",
            5500,
            T0 + 500,
            vec![CODE, other],
            vec![readmitted, admitted],
        ),
    ] {
        let mut c = at(
            multisig(),
            method::ROOT_SET_BOOSTS_CODES,
            codes.to_body(),
            seq,
            time,
        );
        c.mode = StateOutputMode::DataPatchList;
        // Actual native SDK ABI input and output, not a hand-built event.
        let input = testing::raw_input(&raw, &c);
        let out = MiningRoot::process_message(decode_message_input(&input).unwrap());
        assert_eq!(out.status_code, 0, "{name}");
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
        assert_eq!(out.event_intents.len(), 2, "{name}");
        let external = &out.event_intents[0];
        assert_eq!(external.kind, EventKind::External);
        assert_eq!(external.event_name, event::ROOT_BOOSTS_CODES);
        assert_eq!(external.topics, vec![me().0.to_vec()]);
        assert_eq!(
            external.fields_binary,
            common::event_fields(&[("codes", EventValue::Data(codes.concat()))])
        );
        let internal = &out.event_intents[1];
        assert_eq!(internal.kind, EventKind::Internal);
        assert_eq!(internal.event_class, EVENT_CLASS);
        assert_eq!(internal.event_name, EVENT_NAME);
        assert_eq!(internal.topics, vec![me().0.to_vec()]);
        assert!(testing::event_size(internal) <= 500);
        let fields = decode_event_fields(&internal.fields_binary).unwrap();
        let [EventField {
            name: field,
            value: EventValue::Data(bytes),
        }] = fields.as_slice()
        else {
            panic!("approval wire")
        };
        assert_eq!(field, "approvals");
        assert_eq!(bytes.len(), 1 + 44 * expected.len());
        let snapshot = Snapshot::from_bytes(bytes).unwrap();
        assert_eq!(snapshot.approvals, expected, "{name}");
        raw = testing::applied(&raw, &out);
        let s = st(&raw);
        assert_eq!(
            s.votes
                .boosts_codes
                .iter()
                .map(|e| Approval {
                    code: e.code,
                    from_epoch: e.from_epoch,
                    from_time: e.from_time
                })
                .collect::<Vec<_>>(),
            expected
        );
        if std::env::var_os("ROOT_CODE_APPROVAL_VECTORS").is_some() {
            let hex = |b: &[u8]| {
                b.iter()
                    .map(|x| alloc::format!("{x:02x}"))
                    .collect::<alloc::string::String>()
            };
            let encoded = encode_message_output(&out).unwrap();
            vectors+=&alloc::format!("{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":2000000,\"output_cap\":1048576,\"direct\":true}}\n",hex(&input),hex(&encoded));
        }
    }
    // Invalid/unauthorized code changes must not publish the trusted ring.
    refused(
        &raw,
        at(
            a(42),
            method::ROOT_SET_BOOSTS_CODES,
            vec![CODE].to_body(),
            6000,
            T0 + 600,
        ),
        status::UNAUTHORIZED,
    );
    refused(
        &raw,
        at(
            multisig(),
            method::ROOT_SET_BOOSTS_CODES,
            vec![CODE, CODE].to_body(),
            6000,
            T0 + 600,
        ),
        status::MALFORMED,
    );
    if let Some(path) = std::env::var_os("ROOT_CODE_APPROVAL_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn fresh_event_authority_counts_every_currently_approved_boosts_version() {
    use tee_market_api::provider_code_approval::{Snapshot, EVENT_CLASS};
    const NEXT_CODE: [u8; 32] = [9; 32];
    let mut state = st(&configured(1_000));
    state.shared.ids.packages.boosts = [0x93; 32];
    state.votes.listed.clear();
    state.votes.boosts_codes = vec![crate::vote::BoostsCode {
        code: CODE,
        from_epoch: 0,
        from_time: 0,
    }];
    state.levels[0] = 2;
    let shared = state.shared;
    let root = k1::mining_root(&shared);
    let provider = [0x4e; 32];
    let mut raw = state.to_bytes();
    raw[0] = ROLE_PROVIDER_SHADOW;
    raw.extend(provider_journal::initial_footer());
    let root_call = |n, method, body, seq, value| {
        let sender = k1::boosts(&shared, &k1::wallet(&shared, &key(n)));
        let mut c = Call::new(avm(root), Caller::Internal(avm(sender)), method, body, T0);
        c.seq_no = seq;
        c.balance = vec![(SHELL_CURRENCY_ID, 2000 * tee_market_api::FEE_UNIT)];
        c.value = vec![(SHELL_CURRENCY_ID, value)];
        c
    };
    let work = |n, code, epoch, seq| {
        root_call(
            n,
            method::ROOT_GET_TAP,
            TapInput {
                amount: 5,
                epoch,
                level: 0,
                wallet_key: key(n),
                provider,
                code,
            }
            .to_body(),
            seq,
            tee_market_api::ROOT_FEE,
        )
    };
    let approve = |codes: Vec<[u8; 32]>, seq| {
        let mut c = root_call(1, method::ROOT_SET_BOOSTS_CODES, codes.to_body(), seq, 0);
        c.from = Caller::Internal(avm(k1::multisig(&shared)));
        c
    };
    let vectors = std::cell::RefCell::new(alloc::string::String::new());
    let record = |name: &str, state: &[u8], mut c: Call, reserve: u128| {
        if std::env::var_os("ROOT_APPROVED_VERSIONS_VECTORS").is_none() {
            return;
        }
        c.fuel = reserve * tee_market_api::FEE_UNIT;
        let input = testing::raw_input(state, &c);
        let (output, mints) = <MiningRoot as avm_contract_sdk::MintContract>::process_mint_message(
            avm_contract_sdk::decode_message_input(&input).unwrap(),
        );
        assert_eq!(output.status_code, 0);
        let raw = avm_contract_sdk::encode_mint_output(&output, &mints).unwrap();
        let hex = |b: &[u8]| {
            b.iter()
                .map(|x| alloc::format!("{x:02x}"))
                .collect::<alloc::string::String>()
        };
        let fuel_budget = reserve * 1_000_000;
        vectors.borrow_mut().push_str(&alloc::format!(
            "{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":{fuel_budget},\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"{reserve}\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}\n",
            hex(&input),hex(&raw),
        ));
    };
    let stored = |b: &[u8]| {
        State::from_bytes(&b[..b.len() - provider_journal::initial_footer().len()]).unwrap()
    };

    // A later version of the same canonical package earns only after the
    // existing multisig list approves that selected code and its epoch.
    let (unchanged, rejected) = ok(&raw, work(2, NEXT_CODE, 0, 10));
    assert!(rejected
        .event_intents
        .iter()
        .any(|e| e.event_name == event::ROOT_OUTDATED));
    assert!(stored(&unchanged).taps.is_empty());
    let mut foreign_approval = approve(vec![CODE, NEXT_CODE], 11);
    foreign_approval.from = Caller::Internal(avm(a(99)));
    refused(&unchanged, foreign_approval, status::UNAUTHORIZED);

    let governance = approve(vec![CODE, NEXT_CODE], 11);
    record("approve-next-version", &unchanged, governance.clone(), 12);
    let (approved, notice) = ok(&unchanged, governance);
    let event = notice
        .event_intents
        .iter()
        .find(|e| e.event_class == EVENT_CLASS)
        .unwrap();
    let fields = decode_event_fields(&event.fields_binary).unwrap();
    let [EventField {
        name: field,
        value: EventValue::Data(bytes),
    }] = fields.as_slice()
    else {
        panic!("one approval snapshot");
    };
    assert_eq!(field, "approvals");
    let snapshot = Snapshot::from_bytes(bytes).unwrap();
    assert!(snapshot.accepts_paid(&CODE, 0));
    assert!(!snapshot.accepts_paid(&NEXT_CODE, 0));
    assert!(snapshot.accepts_paid(&NEXT_CODE, 1000));
    let (unchanged, rejected) = ok(&approved, work(2, NEXT_CODE, 0, 12));
    assert!(rejected
        .event_intents
        .iter()
        .any(|e| e.event_name == event::ROOT_OUTDATED));
    assert!(stored(&unchanged).taps.is_empty());

    // An approved code remains subject to the canonical full source and
    // valid reward epoch, level and amount checks.
    let mut foreign = work(2, NEXT_CODE, 1000, 1010);
    foreign.from = Caller::Internal(avm(a(99)));
    refused(&unchanged, foreign, status::UNAUTHORIZED);
    refused(
        &unchanged,
        work(2, NEXT_CODE, 2000, 1010),
        status::MALFORMED,
    );
    let first_tap = work(1, CODE, 1000, 1010);
    let new_tap = work(2, NEXT_CODE, 1000, 1011);
    let tap_reserve = tee_market_api::ROOT_GET_TAP_FUEL / tee_market_api::FEE_UNIT;
    record(
        "first-approved-tap",
        &unchanged,
        first_tap.clone(),
        tap_reserve,
    );
    let (next, original) = ok(&unchanged, first_tap);
    record("next-approved-tap", &next, new_tap.clone(), tap_reserve);
    let (counted, later) = ok(&next, new_tap);
    for out in [&original, &later] {
        assert!(out
            .event_intents
            .iter()
            .any(|e| e.event_name == event::ROOT_TAP));
        assert!(!out.event_intents.iter().any(|e| matches!(
            e.event_name.as_str(),
            event::ROOT_INELIGIBLE | event::ROOT_OUTDATED
        )));
    }
    let fresh = stored(&counted);
    assert!(fresh.votes.listed.is_empty());
    assert_eq!(
        fresh.taps.iter().find(|e| e.epoch == 1000).unwrap().taps[0],
        10
    );
    let claim = |n, code| {
        root_call(
            n,
            method::ROOT_TAP_REWARD,
            TapReward {
                epoch: 1000,
                wallet_key: key(n),
                portions: vec![Tap {
                    epoch: 1000,
                    level: 0,
                    amount: 5,
                    provider,
                }],
                code,
            }
            .to_body(),
            3001,
            REPLY_ROUTE,
        )
    };
    // Two originally approved versions use the identical denominator and
    // the original per-portion reward formula in the same epoch.
    for (name, n, code) in [
        ("first-approved-claim", 1, CODE),
        ("next-approved-claim", 2, NEXT_CODE),
    ] {
        let request = claim(n, code);
        record(
            name,
            &counted,
            request.clone(),
            tee_market_api::ROOT_TAP_REWARD_FUEL / tee_market_api::FEE_UNIT,
        );
        let (_, reward) = ok(&counted, request);
        assert_eq!(reward.outbound_intents.len(), 1);
        assert_eq!(reward_of(&reward.outbound_intents[0]).amount, 165_000);
    }
    // Existing current-list policy: retirement prevents later claims using
    // that old code, without affecting the other approved version.
    let (retired, _) = ok(&counted, approve(vec![NEXT_CODE], 1012));
    let (_, stale) = ok(&retired, claim(1, CODE));
    assert!(stale
        .event_intents
        .iter()
        .any(|e| e.event_name == event::ROOT_OUTDATED));
    assert!(stale.outbound_intents.is_empty());
    let (_, still_approved) = ok(&retired, claim(2, NEXT_CODE));
    assert_eq!(
        reward_of(&still_approved.outbound_intents[0]).amount,
        165_000
    );
    if let Some(path) = std::env::var_os("ROOT_APPROVED_VERSIONS_VECTORS") {
        std::fs::write(path, vectors.into_inner()).unwrap();
    }
}

#[cfg(feature = "provider-eligibility-prototype")]
fn assert_fresh_provider_init_events(out: &MessageOutput, root: Address) {
    assert_eq!(out.event_intents.len(), 2);
    assert_eq!(out.event_intents[0].event_name, event::ROOT_VOTE_FACTORY);
    let locked = &out.event_intents[1];
    assert_eq!(locked.event_name, event::ROOT_TOTAL_LOCKED);
    assert_eq!(locked.kind, EventKind::Internal);
    assert_eq!(locked.event_class, tee_market_api::ROOT_TOTAL_LOCKED_CLASS);
    assert_eq!(locked.topics, vec![root.0.to_vec()]);
    assert_eq!(
        locked.fields_binary,
        common::event_fields(&[("total_locked", EventValue::U128(0))])
    );
}

#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn fresh_provider_init_publishes_zero_locked_baseline() {
    let shared = shared();
    let root = k1::mining_root(&shared);
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let mut c = Call::new(
            avm(root),
            Caller::Internal(avm(k1::multisig(&shared))),
            0,
            testing::envelope(
                shared.ids.packages.mining_root,
                shared.gosh,
                k1::MINING_ROOT_SALT,
                &k1::root_init(&shared),
            ),
            T0,
        );
        c.mode = mode;
        c.fuel = 12 * tee_market_api::FEE_UNIT;
        c.balance = vec![(SHELL_CURRENCY_ID, 100 * tee_market_api::FEE_UNIT)];
        let mut raw = testing::raw_input(&[], &c);
        let msg = 260 + 2 + 20 * c.balance.len() + 4 + 4;
        raw[msg + 1] |= 2;
        let out = MiningRoot::init(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0);
        assert_fresh_provider_init_events(&out, root);
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
        let state = legacy_initialized_state(&testing::applied(&[], &out));
        assert_eq!(state.total_locked, 0);
        assert!(!state.reward_configured);
    }
}

#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn fresh_provider_init_preserves_every_configured_k1_and_canonical_sender() {
    // All IDs synthetic except the two public historical/current package
    // identities, used only to exercise the fixed-package and fresh forms.
    let old = k1::hex32("4f78bf541aafd916a67bba7c261408fc4ce286d0fe66ce04c794d76627f99d31");
    let new = k1::hex32("5ae9f6c56d1f3b30b39767f3702e15d944e663a879dc08fded6f92991b6f24c3");
    let extra = [0x93; 32];
    let mut vectors = alloc::string::String::new();
    for boost_package in [old, new, extra] {
        let mut shared = shared();
        shared.ids.packages.boosts = boost_package;
        let constructor = k1::root_init(&shared);
        let root = k1::mining_root(&shared);
        let owner = k1::multisig(&shared);
        let mut init = Call::new(
            avm(root),
            Caller::Internal(avm(owner)),
            0,
            testing::envelope(
                shared.ids.packages.mining_root,
                shared.gosh,
                k1::MINING_ROOT_SALT,
                &constructor,
            ),
            T0,
        );
        init.fuel = 12 * tee_market_api::FEE_UNIT;
        init.balance = vec![(SHELL_CURRENCY_ID, 100 * tee_market_api::FEE_UNIT)];
        let mut raw_input = testing::raw_input(&[], &init);
        let msg = 260 + 2 + 20 * init.balance.len() + 4 + 4;
        raw_input[msg + 1] |= 2;
        let input = avm_contract_sdk::decode_message_input(&raw_input).unwrap();
        assert!(input.message.is_deploy());
        let out = MiningRoot::init(input);
        assert_eq!(out.status_code, 0);
        assert_fresh_provider_init_events(&out, root);
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
        let raw = testing::state(&out);
        assert_eq!(raw.len(), 1436);
        assert_eq!(&raw[33..385], &constructor);
        assert_eq!(&raw[1..33], &shared.gosh);
        let state = legacy_initialized_state(&raw);
        assert_eq!(state.shared, shared);
        assert_eq!(state.reward, RewardConfig::genesis(0));
        assert!(!state.reward_configured);
        assert_eq!(state.total_locked, 0);
        assert!(state.votes.listed.is_empty() && state.votes.boosts_codes.is_empty());
        assert!(state.taps.is_empty() && state.population.is_empty());
        assert!(state.levels.iter().all(|n| *n == 0));
        let hex = |b: &[u8]| {
            b.iter()
                .map(|x| alloc::format!("{x:02x}"))
                .collect::<alloc::string::String>()
        };
        let encoded = avm_contract_sdk::encode_message_output(&out).unwrap();
        let name = alloc::format!("disabled-init-{}", hex(&boost_package[..4]));
        vectors.push_str(&alloc::format!(
            r#"{{"name":"{name}","entrypoint":"init","input":"{}","output":"{}","vm_status":0,"fuel_budget":12000000,"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"12","route":"paid","remainder":"burn"}}}}"#,
            hex(&raw_input), hex(&encoded)
        ));
        vectors.push('\n');
        let child = k1::boosts(&shared, &k1::wallet(&shared, &key(1)));
        let invoke = |id, from, body, seq| {
            let mut c = Call::new(avm(root), Caller::Internal(avm(from)), id, body, T0);
            c.seq_no = seq;
            c.balance = vec![(SHELL_CURRENCY_ID, 2000 * tee_market_api::FEE_UNIT)];
            c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_FEE)];
            c
        };
        let (raw, _) = ok(
            &raw,
            invoke(
                method::ROOT_SET_PARAMS,
                owner,
                RewardConfig::genesis(T0).to_body(),
                1,
            ),
        );
        let (raw, _) = ok(
            &raw,
            invoke(
                method::ROOT_SET_BOOSTS_CODES,
                owner,
                vec![CODE].to_body(),
                2,
            ),
        );
        let tap = |code| {
            TapInput {
                amount: 5,
                epoch: 1000,
                level: 0,
                wallet_key: key(1),
                provider: PROVIDER,
                code,
            }
            .to_body()
        };
        let mut foreign_tuple = shared;
        foreign_tuple.ids.packages.boosts = if boost_package == old { new } else { old };
        let foreign = k1::boosts(&foreign_tuple, &k1::wallet(&foreign_tuple, &key(1)));
        refused(
            &raw,
            invoke(method::ROOT_GET_TAP, foreign, tap(CODE), 1010),
            status::UNAUTHORIZED,
        );
        let (unchanged, rejected) = ok(
            &raw,
            invoke(method::ROOT_GET_TAP, child, tap([9; 32]), 1010),
        );
        assert!(rejected
            .event_intents
            .iter()
            .any(|e| e.event_name == event::ROOT_OUTDATED));
        let (counted, noticed) = ok(
            &unchanged,
            invoke(method::ROOT_GET_TAP, child, tap(CODE), 1010),
        );
        assert!(noticed
            .event_intents
            .iter()
            .any(|e| e.event_name == event::ROOT_TAP));
        assert!(!noticed
            .event_intents
            .iter()
            .any(|e| e.event_name == event::ROOT_INELIGIBLE));
        let footer = provider_journal::initial_footer();
        assert!(counted.ends_with(&footer));
        let s = State::from_bytes(&counted[..counted.len() - footer.len()]).unwrap();
        assert_eq!(s.taps.iter().find(|t| t.epoch == 1000).unwrap().taps[0], 5);
        assert!(s.votes.listed.is_empty());
    }
    if let Some(path) = std::env::var_os("ROOT_FIXED_K1_INIT_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}
