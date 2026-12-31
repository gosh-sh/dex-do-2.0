//! GOSH Sandbox §§2, 3: each seller serves its own orders, each machine its own order.
use super::*;

/// FR-02, GOSH Sandbox §2 item 4: from one page with the paid orders of two sellers a seller takes
/// its own alone: the other's gets no slot, no provisioning, no assignment, signature or delivery.
#[tokio::test]
async fn a_seller_takes_only_its_own_of_two_sellers_orders() {
    let (mine, mut other) = (order(0x44), order(0x43));
    other.terms.seller_wallet = OTHER_WALLET;
    other.terms_sha256 = other.terms.sha256();
    let (market, hosting) = fresh(&[other.clone(), mine.clone()]);
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 2));
    run.steps(8).await;
    assert_eq!(run.life.used(), 1);
    assert!(run.life.stage(&other.order).is_none());
    let hosting = hosting.state();
    assert_eq!(hosting.provisions, 1);
    let assigned: Vec<A64> = hosting.assigned.values().map(|a| a.lease).collect();
    assert_eq!(assigned, [mine.order]);
    let state = market.state();
    let delivered: Vec<A64> = state.sent.iter().map(|call| call.to).collect();
    assert_eq!(delivered, [mine.order]);
    assert_eq!(state.signed.len(), 2);
}

/// A11, GOSH Sandbox §3: a restarted seller finds two direct machines of equal profile and assigns
/// each to the order whose rental correlation it carries, and creates no other machine.
#[tokio::test]
async fn a_restart_assigns_each_of_two_equal_machines_to_its_own_order() {
    let (a, b) = (order(0x44), order(0x45));
    // The machines carry the orders crosswise to their own order.
    let (market, hosting) = fresh(&[a.clone(), b.clone()]);
    hosting.holds(&a, vlek(2));
    hosting.holds(&b, vlek(1));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 2));
    run.steps(6).await;
    let hosting = hosting.state();
    assert_eq!(hosting.provisions, 0);
    assert_eq!(hosting.assigned.len(), 2);
    assert_eq!(hosting.assigned[&vec![2]].lease, a.order);
    assert_eq!(hosting.assigned[&vec![1]].lease, b.order);
    assert_eq!(market.sends("sandbox.invoice"), 2);
}

/// A11, GOSH Sandbox §5: after a restart with two equal machines the end of one rental deletes the
/// machine that carries this rental alone. Until the route confirms it, a further restart included,
/// the order stays undisposed and its slot charged; the other rental goes on.
#[tokio::test]
async fn after_a_restart_only_the_machine_of_the_ended_rental_is_deleted() {
    let (a, b) = (order(0x44), order(0x45));
    let (market, hosting) = fresh(&[a.clone(), b.clone()]);
    hosting.holds(&a, vlek(2));
    hosting.holds(&b, vlek(1));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 2));
    run.steps(6).await;
    market.event(closed(&a.order));
    hosting.state().fault = Some("clean_unconfirmed");
    run.steps(3).await;
    assert!(run.life.stage(&a.order).is_some());
    assert_eq!(run.life.used(), 2);
    // The second restart, between the deletion and its confirmation.
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 2));
    run.steps(6).await;
    assert!(hosting.state().cleaned.is_empty());
    assert_eq!(run.life.used(), 2);
    hosting.state().fault = None;
    run.steps(3).await;
    let state = hosting.state();
    assert_eq!(state.cleaned, [a.order]);
    let left: Vec<_> = state.resources.values().map(|p| p.endpoint).collect();
    assert_eq!(left, [vlek(1).endpoint]);
    assert_eq!(state.assigned[&vec![1]].lease, b.order);
    assert_eq!(state.provisions, 0);
    drop(state);
    assert_eq!(run.life.used(), 1);
    assert!(run.life.stage(&b.order).is_some());
}
