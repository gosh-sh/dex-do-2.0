//! The least ballot, written out.
use super::*;

/// Market §5.1: a ballot on an open proposal carries at least one whole NACKL, 10^9 base units.
#[test]
fn a_ballot_carries_at_least_one_whole_nackl() {
    let s = locked(5_000_000_000);
    assert_eq!(refused(&s, vote(3, 999_999_999)), status::MALFORMED);
    let (_, out) = ok(&s, vote(3, 1_000_000_000));
    let sent = out.outbound_intents[0].extra.iter();
    let sent = sent.filter(|c| c.currency_id == NACKL_CURRENCY_ID);
    assert_eq!(sent.map(|c| c.amount).collect::<Vec<_>>(), [1_000_000_000]);
}
