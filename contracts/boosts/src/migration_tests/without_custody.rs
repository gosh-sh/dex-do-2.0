//! Boosts migration, activation: a record that needs no NACKL activates without a deposit.
use super::*;

/// The Root gets the ordinary level transition once, with nothing imported: the member that joined
/// at level zero in Init moves to the imported level and the recognized NACKL does not change.
#[test]
fn an_activation_without_nackl_reports_the_level_and_imports_nothing() {
    let m = Market::new();
    let out = m.set(&m.fresh(), &m.record(1, 0), 0);
    let active = tests::state(&testing::state(&out));
    assert_eq!((active.level, active.balance, active.locked), (23, 81, 0));
    assert_eq!(active.credited_through, u64::from(NOW + 100));
    let [transition] = out.outbound_intents.as_slice() else {
        panic!("one Root transition: {out:?}")
    };
    assert_eq!(
        tee_market_api::EpochLevelUpdate::from_body(&transition.body)
            .unwrap()
            .0,
        LevelUpdate {
            unlocked: 0,
            wallet_key: OWNER,
            join: false,
            old_level: 0,
            new_level: 23,
            imported: 0,
        }
    );
    let applied = m.transition(&m.joined_root_state(), transition, m.boosts);
    let root = RootState::from_bytes(&testing::state(&applied)).unwrap();
    assert_eq!(
        (root.total_locked, root.levels[0], root.levels[23]),
        (0, 0, 1)
    );
}
