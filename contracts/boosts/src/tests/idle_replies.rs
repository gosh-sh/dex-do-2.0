//! The Root answers one idle request with one message per eligible window. Whatever their order, no
//! second is credited twice and an earlier window never moves the credited time back.
use super::*;

#[test]
fn the_later_window_first_leaves_nothing_for_the_earlier_one() {
    let mut root_state = fresh_root();
    root_state.votes.listed = vec![
        mining_root::vote::Listed {
            endpoint: PROVIDER,
            admitted_epoch: 0,
            admitted_at: NOW,
            removed: Some((1_000, NOW + 25)),
        },
        mining_root::vote::Listed {
            endpoint: PROVIDER,
            admitted_epoch: 1_000,
            admitted_at: NOW + 40,
            removed: None,
        },
    ];
    let mut idle = Call::new(
        avm(root()),
        Caller::Internal(avm(me())),
        method::ROOT_IDLE,
        tee_market_api::Idle {
            wallet_key: KEY,
            endpoint: PROVIDER,
            earned_from: (NOW + 10).into(),
            earned_to: (NOW + 65).into(),
            code: [8; 32],
        }
        .to_body(),
        NOW + 100,
    );
    idle.seq_no = 1_001;
    idle.value = vec![(
        SHELL_CURRENCY_ID,
        2 * tee_market_api::ROOT_IDLE_REPLY_FUNDING,
    )];
    let answered = testing::call::<mining_root::MiningRoot>(&root_state.to_bytes(), idle);
    let [earlier, later] = answered.outbound_intents.as_slice() else {
        panic!("two windows: {answered:?}")
    };
    assert!(earlier.extra.is_empty() && later.extra.is_empty());
    let credit = |s: &[u8], reply: &OutboundIntent| {
        let (raw, out) = ok(
            s,
            from(root(), reply.method_id, reply.body.clone(), NOW + 100),
        );
        assert!(out.outbound_intents.is_empty(), "no other funding");
        let after = state(&raw);
        (raw, after.balance, after.credited_through)
    };
    let through = u64::from(NOW + 65);
    let (s, balance, credited) = credit(&fresh(), later);
    assert_eq!((balance, credited), (25, through));
    for reply in [earlier, later, earlier] {
        let (_, balance, credited) = credit(&s, reply);
        assert_eq!((balance, credited), (25, through));
    }
    // In the Root's own order both windows count: 15 and 25 seconds.
    let (s, balance, credited) = credit(&fresh(), earlier);
    assert_eq!((balance, credited), (15, u64::from(NOW + 25)));
    let (_, balance, credited) = credit(&s, later);
    assert_eq!((balance, credited), (40, through));
}
