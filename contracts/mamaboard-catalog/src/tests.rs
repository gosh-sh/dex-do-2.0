use super::*;
use common::testing::{self, at, envelope, multisig, shared, Call};
use common::{abi_bytes, avm};
use tee_market_api::mamaboard::CHANCE_ONE;

fn me() -> AccountAddress {
    avm(k1::mamaboard_catalog(&shared()))
}

fn deployment(from: Caller, to: AccountAddress) -> Call {
    let s = shared();
    Call::new(
        to,
        from,
        0xd3,
        envelope(
            s.ids.packages.mamaboard_catalog,
            s.gosh,
            k1::CATALOG_SALT,
            &k1::shared_init(&s),
        ),
        1,
    )
}

fn init() -> MessageOutput {
    testing::init::<MamaboardCatalog>(deployment(Caller::Internal(multisig()), me()))
}

fn command(method: u64, body: Vec<u8>) -> Call {
    Call::new(me(), Caller::Internal(multisig()), method, body, 1)
}

fn set_series(series: u8, packed: &[u8]) -> Call {
    let mut raw = vec![series];
    raw.extend_from_slice(packed);
    command(method::MAMABOARD_SET_SERIES, abi_bytes(&raw))
}

fn prices(price: u64, chance: u32) -> [u8; SERIES_BYTES] {
    pack_series(&[(price, chance, 0); SERIES_LEVELS as usize])
}

fn refused(state: &[u8], call: Call, code: u32) {
    let output = testing::call::<MamaboardCatalog>(state, call);
    assert_eq!(output.status_code, code);
    assert!(output.state_update.is_none());
    assert!(output.event_intents.is_empty());
    assert!(output.code_upgrade_intent.is_none());
}

fn assert_snapshots(events: &[EventIntent], series: u8, packed: &[u8]) {
    let [ring, external] = events else {
        panic!("one internal and one external snapshot expected");
    };
    assert_eq!(ring.kind, EventKind::Internal);
    assert_eq!(ring.event_class, u64::from(series));
    assert_eq!(ring.event_name, SERIES_EVENT);
    assert!(ring.topics.is_empty());
    assert!(testing::event_size(ring) <= common::MAX_EVENT_BYTES);
    assert_eq!(
        testing::fields(ring),
        vec![("levels".into(), packed.to_vec())]
    );
    assert_eq!(external.kind, EventKind::External);
    assert_eq!(external.event_class, SERIES_EVENT_ID);
    assert_eq!(external.event_name, SERIES_EVENT);
    assert!(external.topics.is_empty());
    assert!(testing::event_size(external) <= common::MAX_EVENT_BYTES);
    assert_eq!(
        testing::fields(external),
        vec![
            ("levels".into(), packed.to_vec()),
            ("series".into(), u64::from(series).to_le_bytes().to_vec()),
        ]
    );
}

#[test]
fn init_emits_seed_snapshots_at_the_k1_address() {
    let output = init();
    let state = testing::state(&output);
    assert_eq!(state.len(), HEADER_BYTES + 4 * SERIES_BYTES);
    assert_eq!(output.event_intents.len(), 8);
    for (index, packed) in state[HEADER_BYTES..]
        .as_chunks::<SERIES_BYTES>()
        .0
        .iter()
        .enumerate()
    {
        let series = index as u8 + 1;
        assert_snapshots(
            &output.event_intents[index * 2..index * 2 + 2],
            series,
            packed,
        );
        for (i, (price, chance, reset)) in decode_series(series, packed)
            .unwrap()
            .into_iter()
            .enumerate()
        {
            let level = index * usize::from(SERIES_LEVELS) + i;
            assert_eq!(u128::from(price), PRICES[level]);
            assert_eq!(chance, CHANCES_PPB[level]);
            assert_eq!(
                reset,
                if level >= 72 {
                    (level - 1).max(72) as u8
                } else {
                    0
                }
            );
        }
    }
    let wrong_sender = testing::init::<MamaboardCatalog>(deployment(Caller::Internal(at(8)), me()));
    assert_eq!(wrong_sender.status_code, status::UNAUTHORIZED);
    let wrong_destination =
        testing::init::<MamaboardCatalog>(deployment(Caller::Internal(multisig()), at(8)));
    assert_eq!(wrong_destination.status_code, status::UNAUTHORIZED);
    let publication = testing::init::<MamaboardCatalog>(deployment(
        Caller::External([8; 32]),
        AccountAddress {
            dapp_id: [8; 32],
            account_id: [8; 32],
        },
    ));
    assert_eq!(publication.status_code, 0);
}

#[test]
fn only_the_full_multisig_address_can_change_a_series() {
    let before = testing::state(&init());
    let updated = prices(7_500, CHANCE_ONE);
    let mut call = set_series(2, &updated);
    for sender in [
        Caller::Internal(at(8)),
        Caller::Internal(AccountAddress {
            dapp_id: [8; 32],
            account_id: multisig().account_id,
        }),
        Caller::External(multisig().account_id),
    ] {
        call.from = sender;
        refused(&before, call.clone(), status::UNAUTHORIZED);
    }
    call = set_series(2, &updated);
    call.mode = StateOutputMode::DataPatchList;
    let output = testing::call::<MamaboardCatalog>(&before, call.clone());
    let after = testing::applied(&before, &output);
    let offset = HEADER_BYTES + SERIES_BYTES;
    assert_eq!(&after[..offset], &before[..offset]);
    assert_eq!(&after[offset..offset + SERIES_BYTES], &updated);
    assert_eq!(
        &after[offset + SERIES_BYTES..],
        &before[offset + SERIES_BYTES..]
    );
    assert_snapshots(&output.event_intents, 2, &updated);

    let noop = testing::call::<MamaboardCatalog>(&after, call);
    assert_eq!(testing::applied(&after, &noop), after);
    assert!(noop.event_intents.is_empty());
}

#[test]
fn append_requires_the_next_complete_series_with_valid_chances() {
    let mut state = testing::state(&init());
    let deterministic = prices(800, CHANCE_ONE);
    for bad in [
        set_series(0, &deterministic),
        set_series(3, &prices(800, CHANCE_ONE - 1)),
        set_series(5, &deterministic[..SERIES_BYTES - 1]),
        set_series(4, &prices(800, CHANCE_ONE + 1)),
        set_series(6, &deterministic),
    ] {
        refused(&state, bad, status::MALFORMED);
    }
    for next in 5..=MAX_SERIES {
        let output = testing::call::<MamaboardCatalog>(&state, set_series(next, &deterministic));
        let appended = testing::applied(&state, &output);
        assert_eq!(&appended[..state.len()], state.as_slice());
        assert_eq!(&appended[state.len()..], &deterministic);
        assert_snapshots(&output.event_intents, next, &deterministic);
        state = appended;
    }
    refused(
        &state,
        set_series(MAX_SERIES + 1, &deterministic),
        status::MALFORMED,
    );
}

#[test]
fn k4_upgrade_and_permanent_code_lock_require_the_multisig() {
    assert_eq!(method::CODE_UPGRADE, CODE_UPGRADE_METHOD_ID);
    assert_eq!(
        method::MAMABOARD_SET_SERIES.to_le_bytes(),
        tee_market_api::blake3::hash(b"mamaboard.set_series")[..8]
    );

    let state = testing::state(&init());
    let mut body = b"ACUG".to_vec();
    body.extend([41; 32]);
    body.extend([42; 32]);
    body.extend([0; 4]);
    let upgrade = command(method::CODE_UPGRADE, body);
    let mut foreign = upgrade.clone();
    foreign.from = Caller::Internal(at(8));
    refused(&state, foreign, status::UNAUTHORIZED);
    let mut malformed = upgrade.clone();
    malformed.body.push(0);
    refused(&state, malformed, status::MALFORMED);
    let output = testing::call::<MamaboardCatalog>(&state, upgrade.clone());
    assert_eq!(testing::state(&output), state);
    let intent = output.code_upgrade_intent.unwrap();
    assert_eq!(intent.target_selected_code_id, [41; 32]);
    assert_eq!(intent.expected_code_hash, [42; 32]);

    let lock = command(method::LOCK_CODE, tee_market_api::RECEIVE_BODY.to_vec());
    let mut foreign = lock.clone();
    foreign.from = Caller::Internal(at(8));
    refused(&state, foreign, status::UNAUTHORIZED);
    let output = testing::call::<MamaboardCatalog>(&state, lock.clone());
    let locked = testing::state(&output);
    assert_eq!(output.event_intents.len(), 1);
    assert_eq!(output.event_intents[0].event_name, event::CODE_LOCKED);
    assert_eq!(
        testing::fields(&output.event_intents[0]),
        vec![("selected_code_id".into(), vec![8; 32])]
    );
    refused(&locked, upgrade, status::UNAUTHORIZED);
    let noop = testing::call::<MamaboardCatalog>(&locked, lock);
    assert_eq!(testing::state(&noop), locked);
    assert!(noop.event_intents.is_empty());
}

#[test]
fn a_series_refuses_zero_prices_and_resets_at_or_above_their_level() {
    let state = testing::state(&init());
    let mut terms = decode_series(4, &prices(800, 600_000_000)).unwrap();
    terms[0].0 = 0;
    refused(
        &state,
        set_series(4, &pack_series(&terms)),
        status::MALFORMED,
    );
    let mut terms = decode_series(4, &prices(800, 600_000_000)).unwrap();
    terms[0].2 = 73;
    refused(
        &state,
        set_series(4, &pack_series(&terms)),
        status::MALFORMED,
    );
    terms[0].2 = 72;
    terms[23].2 = 95;
    let packed = pack_series(&terms);
    let output = testing::call::<MamaboardCatalog>(&state, set_series(4, &packed));
    assert_eq!(output.status_code, 0);
    assert_snapshots(&output.event_intents, 4, &packed);
}
