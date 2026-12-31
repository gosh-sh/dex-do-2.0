//! The time and the events of a migration (`TEE_Boosts_Migration.md`, funding, activation and
//! cancellation).
use super::*;

/// The idle-credit watermark starts at the activation time, not at the time of the record.
#[test]
fn the_idle_watermark_starts_at_the_activation_and_not_at_the_record() {
    let m = Market::new();
    let recorded = m.set(&m.fresh(), &m.record(1, STAKE), STAKE / 2);
    let mut fund = m.command(
        m.wallet,
        method::BOOSTS_MIGRATION_FUND,
        common::abi_bytes(&[]),
        STAKE / 2,
        STAKE,
    );
    fund.time = NOW + 200;
    let active = testing::call::<Boosts>(&testing::state(&recorded), fund);
    let active = tests::state(&testing::state(&active));
    assert_eq!(
        (active.level, active.credited_through),
        (23, u64::from(NOW + 200))
    );
}

/// B §6: every migration event names its fields in sorted order and takes at most 500 bytes.
#[test]
fn migration_events_are_sorted_and_at_most_500_bytes() {
    let m = Market::new();
    let pending = m.set(&m.fresh(), &m.record(1, u128::MAX), 1);
    let activated = m.set(&m.fresh(), &m.record(1, STAKE), u128::MAX);
    let cancel = m.command(
        m.wallet,
        method::BOOSTS_MIGRATION_CANCEL,
        common::abi_bytes(&[]),
        0,
        u128::MAX - 1,
    );
    let cancelled = testing::call::<Boosts>(&testing::state(&pending), cancel);
    for (out, name) in [
        (pending, "tee.boosts.migration_pending"),
        (activated, "tee.boosts.migration_activated"),
        (cancelled, "tee.boosts.migration_cancelled"),
    ] {
        let event = out.event_intents.iter().find(|e| e.event_name == name);
        let event = event.expect(name);
        let fields: Vec<_> = testing::fields(event).into_iter().map(|f| f.0).collect();
        assert!(fields.is_sorted(), "{name}: {fields:?}");
        assert!(testing::event_size(event) <= 500, "{name}");
    }
}
