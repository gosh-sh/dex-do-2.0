//! A migration that still waits for its key or its record, and the import that the root has not
//! accepted (`TEE_Boosts_Migration.md`; `TEE_Boosts_NACKL_Vote.md` §2).
use super::*;

/// Where the 302 bytes of a migration start: the key slot, the phase and the record. Only the levels
/// that the root counts follow them.
fn slot(raw: &[u8]) -> usize {
    let levels = tests::state(raw).membership.unwrap().to_bytes();
    let at = raw.len() - levels.len() - 4 - 302;
    assert_eq!(raw[at - 4..at], *b"MIG1");
    at
}

fn section(raw: &[u8]) -> (&[u8], u8, &[u8]) {
    let at = slot(raw);
    (&raw[at..at + 32], raw[at + 32], &raw[at + 33..at + 302])
}

/// A Boosts whose root has not published a key yet.
fn without_key(m: &Market) -> Vec<u8> {
    testing::state(&m.init(Some(m.root), &[]))
}

/// The key slot is zero until a key is captured; the record is zero before it arrives and after a
/// cancellation, also when it was stored before.
#[test]
fn a_migration_without_its_key_or_its_record_holds_zeros() {
    let m = Market::new();
    let cancelled = |raw: &[u8]| {
        let body = common::abi_bytes(&[]);
        let cancel = m.command(m.wallet, method::BOOSTS_MIGRATION_CANCEL, body, 0, 0);
        testing::state(&testing::call::<Boosts>(raw, cancel))
    };
    let no_key = without_key(&m);
    let published = m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY);
    let checked = m.check_key(&no_key, m.wallet, Some(m.root), &[published]);
    let no_record = testing::state(&checked);
    let stored = testing::state(&m.set(&no_record, &m.record(1, STAKE), 0));
    assert_ne!(section(&stored).2, [0; 269]);
    for (raw, phase, captured) in [
        (&no_key, 5, [0; 32]),
        (&no_record, 1, key(1)),
        (&cancelled(&no_key), 4, [0; 32]),
        (&cancelled(&no_record), 4, key(1)),
        (&cancelled(&stored), 4, key(1)),
    ] {
        assert_eq!(section(raw), (&captured[..], phase, &[0; 269][..]));
        assert!(BoostsState::from_bytes(&raw[1..]).is_ok());
    }
    let slot = slot(&no_key);
    for at in [slot, slot + 31] {
        let mut changed = no_key.clone();
        changed[at] = 1;
        assert!(BoostsState::from_bytes(&changed[1..]).is_err());
    }
}

/// While it waits for its key or its record, a Boosts takes SHELL and the counts of its wallet, and
/// neither starts anything.
#[test]
fn a_waiting_migration_takes_shell_and_counts() {
    let m = Market::new();
    for (raw, phase) in [
        (without_key(&m), Phase::AwaitingKey),
        (m.fresh(), Phase::AwaitingData),
    ] {
        let before = tests::state(&raw);
        assert_eq!(before.migration.as_ref().unwrap().phase, phase);
        let body = tee_market_api::RECEIVE_BODY.to_vec();
        let mut top_up = m.command(m.wallet, method::RECEIVE, body, 0, 0);
        top_up.value = vec![(SHELL_CURRENCY_ID, SHELL)];
        let taken = testing::call::<Boosts>(&raw, top_up);
        assert_eq!(testing::state(&taken), raw);
        assert!(taken.outbound_intents.is_empty());

        let counts = BoostsCounts {
            offers: 2,
            deals: 0,
            earned_from: NOW.into(),
            earned_to: u64::from(NOW) + 50,
            endpoint: [0x9d; 32],
            wallet_key: OWNER,
        };
        let body = counts.to_body();
        let counted = m.command(m.wallet, method::BOOSTS_COUNTS, body, 0, 0);
        let counted = testing::call::<Boosts>(&raw, counted);
        assert!(counted.outbound_intents.is_empty());
        let mut expected = before;
        expected.offers = 2;
        assert_eq!(tests::state(&testing::state(&counted)), expected);
    }
}

/// The root counts an import when it accepts the transition of the activation, not before. A refusal
/// leaves its sum as it was, and its callback only keeps the import at the Boosts for the next one.
#[test]
fn a_refused_import_is_counted_nowhere() {
    let m = Market::new();
    let activated = m.set(&m.fresh(), &m.record(1, STAKE), STAKE);
    let import = emitted(&activated, method::ROOT_LEVEL_TRANSITION);
    let mut unpaid = import.clone();
    unpaid.extra.clear();
    let refusal = m.transition(&m.root_state, &unpaid, m.boosts);
    refused(refusal, status::NOT_COVERED);

    let active = testing::state(&activated);
    let answered = |handler| {
        let mut callback = m.command(m.root, handler, vec![], 0, STAKE);
        callback.callback = Some(CallbackHeader {
            cause_msg_hash: [9; 32],
            cause_address: avm(m.boosts),
            status_code: status::NOT_COVERED,
        });
        testing::call::<Boosts>(&active, callback)
    };
    for handler in [0, 1] {
        let out = answered(handler);
        assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
        if out.status_code == 0 {
            assert_eq!(testing::applied(&active, &out), active);
        }
    }
    let out = answered(method::ROOT_LEVEL_TRANSITION);
    assert!(out.outbound_intents.is_empty());
    let [failed] = out.event_intents.as_slice() else {
        panic!("one event: {out:?}")
    };
    assert_eq!(failed.event_name, tee_market_api::event::CALL_FAILED);
    let mut expected = tests::state(&active);
    let levels = expected.membership.as_mut().unwrap();
    assert_eq!(levels.pending.take().unwrap().imported, STAKE);
    levels.imported = STAKE;
    assert_eq!(tests::state(&testing::applied(&active, &out)), expected);
    let accepted = testing::state(&m.transition(&m.root_state, import, m.boosts));
    let sum = |raw: &[u8]| RootState::from_bytes(raw).unwrap().total_locked;
    assert_eq!((sum(&m.root_state), sum(&accepted)), (0, STAKE));
}
