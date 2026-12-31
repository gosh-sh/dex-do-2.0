//! P3, P4, P8: a fact that comes late or not at all is waited for and never guessed.
use super::*;

fn offers(s: &mut Seller) -> bool {
    s.tick()
        .iter()
        .any(|a| matches!(a, Action::SignOffer { .. }))
}

/// M03, M P8: the closing event of a deal without a running request frees its slot in the same
/// tick, before any newer status; with a running request the slot stays until that request ends.
#[test]
fn p8_a_closing_deal_without_a_running_request_frees_its_slot_at_once() {
    for running in [false, true] {
        let mut s = fresh();
        seed(&mut s);
        for deal in [STREAM, stream_address(BOOK, 0x25)] {
            event(&mut s, BOOK, "tee.stream.deployed", deployed(deal));
            event(&mut s, BOOK, "tee.stream.rates", rates(&deal_fields(deal)));
        }
        event(&mut s, STREAM, "tee.stream.funded", json!({"amount":1000}));
        s.stream_balance(STREAM, Some(keep() + 1000));
        event(&mut s, STREAM, "tee.stream.handover", handover());
        let mut two = status(256, 4, true);
        two["profiles"][PROVIDER]["slots"] = json!({"max":2,"busy":0,"free":2});
        s.update_status(two).unwrap();
        assert!(!offers(&mut s), "both slots are promised");
        let admission = running.then(|| s.admit(request(1)).unwrap());
        let closing = json!({"requested_at":NOW + 1200});
        event(&mut s, STREAM, "tee.stream.closing", closing);
        assert_eq!(offers(&mut s), !running);
        if let Some(admission) = admission {
            s.finish(&admission, Some(certificate(STREAM, 1, 1)), true)
                .unwrap();
            assert!(offers(&mut s), "the request ended");
        }
    }
}

/// M15, M P3, P10: after a restart whose original deployment is not read, the deal's requests are
/// refused and its kept certificate is neither sent nor dropped, although the funding and the
/// handover are known. Once the deployment is read, the certificate goes out and its number stays
/// used.
#[test]
fn p3_a_kept_certificate_waits_for_the_deployment_of_its_deal() {
    let mut old = ready(1000);
    let admission = old.admit(request(1)).unwrap();
    old.finish(&admission, Some(certificate(STREAM, 1, 1)), true)
        .unwrap();
    let kept = old.take_state().unwrap();
    let mut s = fresh();
    s.restore_state(&kept).unwrap();
    seed(&mut s);
    let mut deployment = deal_events(1000);
    for event in deployment.split_off(2) {
        s.observe(event).unwrap();
    }
    s.stream_balance(STREAM, Some(keep() + 1000));
    let invoices = |s: &mut Seller| {
        let calls = wallets(s.tick()).into_iter();
        calls.filter(|c| c.method == "invoice").collect::<Vec<_>>()
    };
    for n in [1, 2] {
        err(s.admit(request(n)), 401, "unknown_deal");
    }
    assert!(invoices(&mut s).is_empty());
    if let Some(state) = s.take_state() {
        assert_eq!(state["unsent"], kept["unsent"]);
    }

    for event in deployment {
        s.observe(event).unwrap();
    }
    s.stream_balance(STREAM, Some(keep() + 1000));
    let sent = invoices(&mut s);
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (sent[0].to, &sent[0].body["cert"]),
        (STREAM, &certificate(STREAM, 1, 1))
    );
    err(s.admit(request(1)), 410, "closed");
    assert!(s.admit(request(2)).is_ok());
}

/// MP-01, M W3, P4, P6: the verifier's `tee.verified` is not the registration. Until the wallet's
/// own later W3 event no offer is signed or sent and no request is admitted; after it both are.
#[test]
fn p6_nothing_is_sold_between_the_verified_report_and_the_registration() {
    let mut s = fresh();
    clock(&mut s, NOW - 1);
    clock(&mut s, NOW);
    let tuning = json!({"tuning":tuning()});
    event(&mut s, PARAMETERS, "tee.params.tuning", tuning);
    let market = json!({"market":market()});
    event(&mut s, PARAMETERS, "tee.params.market", market);
    s.configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();
    s.update_status(status(256, 4, true)).unwrap();
    let model_hash = hex::encode(sha2::Sha256::digest(MODEL.as_bytes()));
    let created = json!({"model_hash":model_hash,"flags":0,"model_name":MODEL});
    event(&mut s, BOOK, "tee.book.created", created);
    withdrawn(&mut s, BOOK);
    for event in deal_events(1000) {
        s.observe(event).unwrap();
    }
    s.stream_balance(STREAM, Some(keep() + 1000));
    assert!(wallets(s.tick()).iter().any(|c| c.method == "challenge"));
    let caller = hex::encode(SELLER_WALLET);
    let challenge = json!({"caller":caller,"nonce":hex::encode([0x51; 32]),"expires_at":NOW + 600});
    event(&mut s, VERIFIER, "tee.challenge", challenge);
    s.tick();
    s.attested(json!({"evidence":"LOCAL DUMMY","key_manifest":"manifest"}))
        .unwrap();
    assert!(wallets(s.tick()).iter().any(|c| c.method == "verify"));

    let hardware = json!({"kind":"tdx","ppid":hex::encode([0x52; 16]),"fmspc":hex::encode([0; 6])});
    let verified = json!({"wallet":caller,"miner_pubkey":hex::encode(miner_key()),
        "hw_identity":hardware.to_string(),"expires_at":NOW + 86400});
    event(&mut s, VERIFIER, "tee.verified", verified);
    let result = json!({"caller":caller,"code":0});
    event(&mut s, VERIFIER, "tee.verify.result", result);
    for _ in 0..3 {
        let actions = s.tick();
        assert!(!actions
            .iter()
            .any(|a| matches!(a, Action::SignOffer { .. })));
        assert!(!wallets(actions).iter().any(|c| c.method == "sell"));
        err(s.admit(request(1)), 503, "not_ready");
    }

    let registration = registration(NOW, NOW + 86400);
    event(&mut s, SELLER_WALLET, "tee.registration_v2", registration);
    assert!(signed(&mut s).iter().any(|c| c.method == "sell"));
    assert!(s.admit(request(1)).is_ok());
}
