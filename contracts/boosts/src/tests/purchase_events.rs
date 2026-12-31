//! The events of purchases (`TEE_Boosts_NACKL.md` §6).
use super::*;

/// B §6: the events of a won, a lost and a repeated purchase name their fields in sorted order and
/// take at most 500 bytes.
#[test]
fn purchase_events_are_sorted_and_at_most_500_bytes() {
    let series = |chance| {
        let mut terms = initial_series(4).unwrap();
        terms[0] = (u64::MAX, chance, 72);
        let class = series_class(4);
        (
            catalog(),
            class,
            vec![(class, pack_series(&terms).to_vec())],
        )
    };
    let rich = installed(72, u128::MAX);
    let request = buy_at(72, 1, NOW, 1);
    let won = with_reads(&rich, &request, &[series(CHANCE_ONE)]);
    let mut losing = request.clone();
    losing.rand = attempt_rand(&losing, 0, 72, 1, false);
    let lost = with_reads(&rich, &losing, &[series(1)]);
    let again = with_reads(&testing::state(&lost), &losing, &[series(1)]);
    for (out, name) in [
        (won, "tee.boosts.level"),
        (lost, "tee.boosts.attempt_failed"),
        (again, "tee.boosts.purchase_replayed"),
    ] {
        let event = out.event_intents.iter().find(|e| e.event_name == name);
        let event = event.expect(name);
        let fields: Vec<_> = testing::fields(event).into_iter().map(|f| f.0).collect();
        assert!(fields.is_sorted(), "{name}: {fields:?}");
        assert!(testing::event_size(event) <= 500, "{name}");
    }
}
