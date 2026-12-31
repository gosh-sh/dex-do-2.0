//! Vote §2: mining rewards recognized while a proposal is open may be voted before it closes.
use super::*;

#[test]
fn a_reward_that_lands_after_the_opening_is_voted_in_the_same_proposal() {
    // The whole earlier lock is already committed to the open proposal 3.
    let s = ok(&locked(N), vote(3, N)).0;
    let s = ok(&s, voted(3, CHOICE_YES, N, N)).0;
    assert_eq!(state(&s).locked, 0);
    assert_eq!(refused(&s, vote(3, N)), status::MALFORMED);

    let reward = from(
        root(),
        method::BOOSTS_NACKL,
        NacklReply {
            epoch: 0,
            portions: 0,
        }
        .to_body(),
        vec![(NACKL_CURRENCY_ID, N + 5)],
    );
    let s = ok(&s, reward).0;
    let (s, out) = ok(&s, vote(3, N + 5));
    let [ballot] = out.outbound_intents.as_slice() else {
        panic!("one ballot: {out:?}")
    };
    assert_eq!(ballot.destination, avm(proposal(3)));
    assert_eq!(ballot.extra[0].currency_id, NACKL_CURRENCY_ID);
    assert_eq!(ballot.extra[0].amount, N + 5);
    let s = ok(&s, voted(3, CHOICE_YES, N + 5, N + 5)).0;
    let [record] = state(&s).votes[..] else {
        panic!("one record of the proposal")
    };
    assert_eq!((record.id, record.locked), (3, 2 * N + 5));
}
