//! Test specification FR-01 and Extensions X3: what the module refuses after a paid daughter order.
use super::*;

/// Test specification FR-01, the paid R2 without an initialized buyer order: the module starts
/// nothing for it, neither answers nor refuses the payment, and holds no capacity for it, so the
/// next paid order of the same module is served at once and exactly once.
#[tokio::test(start_paused = true)]
async fn a_paid_order_without_its_buyer_order_holds_no_capacity_and_stays_paid() {
    let (s, t) = (state(vec![Attempt::Success]), target(2));
    let m = daughter_module(s.clone(), t, Some(TENANT));
    let mut unknown = facts();
    unknown.buyer = BuyerOrder::Unknown;
    let c = daughter_chain(unknown.clone());
    for _ in 0..3 {
        step(&m, &c).await;
        tokio::time::advance(RETRY).await;
    }
    assert!(s.lock().unwrap().plans.is_empty());
    let calls = s.lock().unwrap().calls.clone();
    assert!(
        calls.iter().all(|call| call.starts_with("find:")),
        "{calls:?}"
    );
    assert!(c.sent.lock().unwrap().is_empty());
    let mut served = facts();
    served.order.order = 2;
    served.order.lease = [0x5a; 64];
    let BuyerOrder::Pending { order, .. } = &mut served.buyer else {
        unreachable!()
    };
    *order = served.order.lease;
    {
        let mut view = c.snapshot.lock().unwrap();
        view.orders.push(DeployOrder {
            order: 2,
            ..daughter_event()
        });
        view.daughters.push(served);
    }
    step(&m, &c).await;
    step(&m, &c).await;
    let sent = tda2(&c);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0.order, 2);
    assert!(matches!(sent[0].0.body, AnswerBody::Success { .. }));
    assert_eq!(s.lock().unwrap().plans.len(), 1);
    let view = c.snapshot.lock().unwrap();
    assert_eq!(view.orders[0], daughter_event());
    assert_eq!(view.daughters[0], unknown);
}

/// Extensions X3: the recheck is bound to the hosting profile of the original paid order. A genuine
/// Boot that names another profile fails it, and nothing goes on the chain; under the profile of
/// the order the same request sends its answer of mode 1 once.
#[tokio::test(start_paused = true)]
async fn a_recheck_takes_only_the_hosting_profile_of_the_paid_order() {
    let (_, t, m, c) = delivered().await;
    let request = json!({"provider":"dummy","machine_id":"123"});
    let sent = c.sent.lock().unwrap().len();
    let paid = *t.hosting_profile.lock().unwrap();
    *t.hosting_profile.lock().unwrap() = [0x59; 32];
    let recheck = || {
        crate::recheck(
            axum::extract::State(m.clone()),
            signed_recheck(&m, &request),
        )
    };
    assert!(recheck().await.is_err());
    m.send_rechecks(&c, &chain_inputs()).await;
    assert_eq!(c.sent.lock().unwrap().len(), sent);
    *t.hosting_profile.lock().unwrap() = paid;
    assert!(recheck().await.is_ok());
    for _ in 0..2 {
        m.send_rechecks(&c, &chain_inputs()).await;
        let sent_now = tda2(&c);
        assert_eq!(sent_now.len(), sent + 1);
        assert_eq!(sent_now[sent].1.mode, 1);
    }
}
