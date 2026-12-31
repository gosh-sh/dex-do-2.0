//! GOSH Sandbox §§1-5, Security Protocol S4: rules of the seller's run, each with its good and
//! its adverse case from one setup.
use super::*;

/// §2, step 4: "Recheck current PENDING before spending on the hosting route and signing
/// delivery": a close after the reservation buys no server, and one after the Assignment gets no
/// LEASE_DELIVERED signature and no invoice.
#[tokio::test]
async fn a_close_after_the_reservation_or_the_assignment_buys_and_signs_nothing_more() {
    for (steps, provisions, signed) in [(1, 0, 0), (4, 1, 1)] {
        for close in [false, true] {
            let a = order(0x44);
            let (market, hosting) = fresh(std::slice::from_ref(&a));
            let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
            run.steps(steps).await;
            assert_eq!(hosting.state().provisions, provisions);
            assert_eq!(market.state().signed.len(), signed);
            if close {
                market.event(closed(&a.order));
            }
            run.steps(5).await;
            let signed_all = market.state().signed.len();
            let invoices = market.sends("sandbox.invoice");
            let left = (hosting.state().provisions, signed_all, invoices);
            let expected = if close {
                (provisions, signed, 0)
            } else {
                (1, 2, 1)
            };
            assert_eq!(left, expected, "{steps} steps, close {close}");
        }
    }
}

/// §1: "No [...] extra registered Miner, shared customer disk or parent redeploy per customer":
/// two customers at a time get two servers with an assignment each; the parent sends nothing but
/// their invoices, and the end of one leaves the server of the other.
#[tokio::test]
async fn a_second_customer_gets_an_own_server_and_no_new_parent() {
    let (a, b) = (order(0x44), order(0x45));
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 2));
    run.steps(2).await;
    hosting.state().creates = Some(vlek(2));
    market.state().orders.push(b.clone());
    run.steps(8).await;
    let sent: Vec<_> = {
        let state = market.state();
        let calls = state.sent.iter();
        calls.map(|call| (call.to, call.method.clone())).collect()
    };
    assert_eq!(sent.len(), 2, "{sent:?}");
    for order in [&a, &b] {
        assert!(sent.contains(&(order.order, "sandbox.invoice".into())));
    }
    let assigned: Vec<_> = {
        let state = hosting.state();
        let of = |(server, a): (&Vec<u8>, &Assignment)| (server.clone(), a.lease);
        state.assigned.iter().map(of).collect()
    };
    assert_eq!(assigned, [(vec![1], a.order), (vec![2], b.order)]);
    assert_eq!(hosting.state().provisions, 2);
    market.event(delivered(&b.order, 3_700));
    market.event(closed(&a.order));
    run.steps(2).await;
    assert_eq!(hosting.state().cleaned, [a.order]);
    let left: Vec<_> = hosting.state().resources.values().cloned().collect();
    assert_eq!(left, [vlek(2)]);
}

/// Security Protocol §2: "Historical parent registration expiry alone does not cancel already
/// delivered work": a delivered rental runs to its paid end after the registration expired, and
/// after it is gone.
#[tokio::test]
async fn a_delivered_rental_outlives_the_registration_of_its_parent() {
    let a = order(0x44);
    for registered_until in [Some(200), None] {
        let (mut run, market, hosting, _) = delivered_rental(&a).await;
        market.state().registered_until = Some(registered_until);
        for (now, closes) in [(3_699, 0), (3_700, 1)] {
            market.state().now = now;
            run.steps(3).await;
            assert_eq!(run.life.stage(&a.order), Some(Stage::Active));
            assert_eq!(market.sends("sandbox.close"), closes, "{now}");
            assert!(hosting.state().cleaned.is_empty());
        }
    }
}

/// Interfaces §4.4: a predecessor binding that the order has already replaced starts no rekey:
/// for a moved daughter that still serves the current key nothing is asked or signed.
#[tokio::test]
async fn a_replaced_binding_gets_no_rekey_start() {
    let a = order(0x44);
    for stale in [false, true] {
        let (mut run, market, hosting, _) = delivered_rental(&a).await;
        if stale {
            market.event(rekey_event(&a.order, 1, &[0x36; 32], &[0x37; 32]));
        }
        for placed in hosting.state().resources.values_mut() {
            placed.endpoint = origin(9);
        }
        run.steps(3).await;
        assert_eq!(hosting.state().starts.is_empty(), stale);
        assert_eq!(hosting.state().start_challenges == 0, stale);
        let signed = market
            .state()
            .signed
            .iter()
            .any(|kind| kind == "REKEY_START");
        assert_eq!(signed, !stale);
    }
}

/// §2: the native state of an order that contradicts its events, no account behind a PENDING
/// order, stops new operations; neither of the two is chosen, and the order goes on once they
/// agree.
#[tokio::test]
async fn an_order_without_its_account_gets_no_slot_and_no_server() {
    let a = order(0x44);
    for reserved in [false, true] {
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        if reserved {
            run.steps(1).await;
            assert_eq!(run.phase(&a.order), Phase::Provision);
        }
        market.state().rent = Some(Ok(None));
        run.steps(3).await;
        assert_eq!((run.phase(&a.order), run.life.used()), (Phase::Waiting, 0));
        assert_eq!(hosting.state().provisions, 0);
        market.state().rent = None;
        run.steps(2).await;
        assert_eq!(hosting.state().provisions, 1);
    }
}

/// Security Protocol §1: a partial or unavailable listing of the hosting route is an error, never
/// the absence of the rental: nothing is bought and the slot is kept.
#[tokio::test]
async fn an_unavailable_listing_is_not_the_absence_of_a_rental() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(1).await;
    assert_eq!(run.phase(&a.order), Phase::Provision);
    hosting.state().fault = Some("find_fails");
    run.steps(3).await;
    assert_eq!((hosting.state().provisions, run.life.used()), (0, 1));
    hosting.state().fault = None;
    run.steps(1).await;
    assert_eq!(hosting.state().provisions, 1);
}

/// X12.2: the parent "reconstructs the evidence and verifies H and the accounting signature": a
/// Rekey under the right signature of the accounting key that names another evidence, Boot or
/// generation than the parent holds is never submitted; the right one is.
#[tokio::test]
async fn a_signed_rekey_of_other_openings_is_never_submitted() {
    for (fault, sent) in [
        (Some("rekey_evidence"), 0),
        (Some("rekey_signature"), 0),
        (Some("rekey_boot"), 0),
        (Some("rekey_generation"), 0),
        (None, 1),
    ] {
        let a = order(0x44);
        let (mut run, market, hosting, _) = delivered_rental(&a).await;
        hosting.state().candidate = Some([0x14; 32]);
        hosting.state().fault = fault;
        run.steps(2).await;
        assert!(!hosting.state().rekeys.is_empty(), "{fault:?}");
        assert_eq!(market.sends("sandbox.rekey"), sent, "{fault:?}");
        if fault.is_none() {
            let committed = commit_rekey(&market, &hosting, &a.order);
            let state = hosting.state();
            let [opening] = &state.committed_rekeys[..] else {
                panic!("one committed replacement")
            };
            assert_eq!(opening.evidence.authorization, state.rekeys[0]);
            assert_eq!(opening.record.generation, 1);
            assert_eq!(
                opening.record.boot_sha256,
                opening.evidence.boot.record.sha256()
            );
            assert_eq!(
                opening.record.session_sha256,
                opening.evidence.session.record.sha256()
            );
            assert_eq!(opening.record.evidence_sha256, opening.evidence.sha256());
            assert_eq!(opening.record, committed.record);
            assert_eq!(opening.signature, committed.signature);
        }
    }
}

/// GOSH Sandbox §2: a slot number below the delivered leases takes none of them away and admits
/// nothing: with two delivered, the third order gets its server only once both slots above the new
/// number are free.
#[cfg(not(feature = "test-certificates"))]
#[tokio::test]
async fn a_slot_number_below_the_delivered_leases_ends_none_of_them() {
    let (a, b, c) = (order(0x44), order(0x45), order(0x46));
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 2));
    run.steps(2).await;
    hosting.state().creates = Some(vlek(2));
    market.state().orders.push(b.clone());
    run.steps(8).await;
    for order in [&a, &b] {
        market.event(delivered(&order.order, 3_700));
    }
    market.configure(config(true, 1));
    hosting.state().creates = Some(vlek(3));
    market.state().orders.push(c.clone());
    run.steps(4).await;
    for order in [&a, &b] {
        assert_eq!(run.life.stage(&order.order), Some(Stage::Active));
    }
    assert!(hosting.state().cleaned.is_empty());
    assert_eq!(market.sends("sandbox.close"), 0);
    for (ended, provisions) in [(&a, 2), (&b, 3)] {
        assert_eq!(run.phase(&c.order), Phase::Waiting);
        market.event(closed(&ended.order));
        run.steps(4).await;
        assert_eq!(hosting.state().provisions, provisions);
    }
}

/// Security Protocol S4: a restarted parent takes no authority from what the hosting says of an
/// assignment: after the Assignment and before its delivery it signs neither another one nor the
/// delivery, buys no server and sends no invoice.
#[tokio::test]
async fn a_restart_after_the_assignment_signs_and_delivers_nothing() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(4).await;
    assert_eq!(market.state().signed, ["ASSIGNMENT"]);
    let mut restarted = Run::new(market.clone(), hosting.clone(), config(true, 1));
    restarted.steps(6).await;
    assert_eq!(restarted.phase(&a.order), Phase::Placed(vlek(1)));
    assert_eq!(market.state().signed, ["ASSIGNMENT"]);
    assert_eq!(market.sends("sandbox.invoice"), 0);
    assert_eq!(hosting.state().provisions, 1);
}

/// Extensions X12: "The original measured parent obtains the candidate endpoint from authenticated
/// direct allocation lookup [...], independently verifies fresh Boot and Session on that exact
/// provisional TLS connection": a new key whose Boot names another endpoint than the allocation is
/// not authorized; the Boot of the allocation's endpoint is.
#[tokio::test]
async fn a_rekey_candidate_of_another_endpoint_is_never_authorized() {
    let a = order(0x44);
    let (mut run, market, hosting, _) = delivered_rental(&a).await;
    hosting.state().candidate = Some([0x14; 32]);
    hosting.state().fault = Some("boot_endpoint");
    run.steps(3).await;
    assert_eq!(market.state().signed, ["ASSIGNMENT", "LEASE_DELIVERED"]);
    assert!(hosting.state().rekeys.is_empty());
    assert_eq!(market.sends("sandbox.rekey"), 0);
    hosting.state().fault = None;
    run.steps(1).await;
    assert_eq!(hosting.state().rekeys.len(), 1);
    assert_eq!(market.sends("sandbox.rekey"), 1);
}

/// Extensions X12.1: "The parent records both at the actual original verification": the order's
/// next block arrives between the appraisals, so the Boot view names the block before it and the
/// Session view the block of the signed Decision after it.
#[tokio::test]
async fn the_boot_and_the_session_view_name_the_block_of_their_own_appraisal() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut later = order_event(&a.order, "noted", Vec::new());
    later.block_id = "11".repeat(32);
    hosting.state().during_boot = Some((market.clone(), later));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(5).await;
    let handoffs = hosting.state().handoffs.clone();
    let [(_, evidence, decision)] = &handoffs[..] else {
        panic!("{} handoffs", handoffs.len())
    };
    assert_eq!(evidence.boot_view.decision_block, [0; 32]);
    assert_eq!(evidence.session_view.decision_block, [0x11; 32]);
    assert_eq!(decision.block_id, [0x11; 32]);
}

/// Security Protocol S3: "A frozen account cannot satisfy funded active PENDING": its whole
/// balance went into its storage rent, so the order gets no slot and no server; the same order
/// with its money gets both.
#[tokio::test]
async fn a_frozen_order_gets_no_slot_and_no_server() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    market.state().now = 2_000_000_000;
    let state = |frozen| Rent {
        last_paid: 2_000_000_000,
        due: 0,
        bytes: 0,
        frozen,
    };
    market.state().rent = Some(Ok(Some(state(true))));
    market.state().balance = Some(Ok(0));
    run.steps(4).await;
    assert_eq!((run.phase(&a.order), run.life.used()), (Phase::Waiting, 0));
    assert_eq!(hosting.state().provisions, 0);
    market.state().rent = Some(Ok(Some(state(false))));
    market.state().balance = Some(Ok(a.rent
        + 2 * tee_market_api::PAYOUT_FEE
        + tee_market_api::ACCOUNT_MINIMUM));
    run.steps(2).await;
    assert_eq!(hosting.state().provisions, 1);
}
