//! P7, P10, P12: what a refused call, the end of a stream and a lowered
//! capacity leave of the seller's payments, receipts and requests.
use super::*;

/// Seller restores Book liabilities and the fixed minimum. The buyer owns the Stream.
#[test]
fn p7_a_refused_book_gets_the_minimum_and_the_due_debt() {
    const BYTES: u32 = 5_000;
    for (method, to, kept) in [("withdraw", BOOK, 0), ("close", STREAM, ACCOUNT_MINIMUM)] {
        let mut s = ready();
        let refused = if to == BOOK {
            let mut dearer = config();
            dearer["models"][MODEL][PROVIDER]["deals"] = json!(0);
            s.configure(&serde_json::to_vec(&dearer).unwrap()).unwrap();
            one(calls(s.tick(), method, to))
        } else {
            built(&mut s, method)
        };
        executed(&mut s, &refused, SENT_MS);
        failed(&mut s, &refused, INSUFFICIENT_BALANCE);
        let rent = Rent {
            last_paid: u32::try_from(NOW - 100).unwrap(),
            due: 7,
            bytes: BYTES,
            frozen: false,
        };
        assert!(!s.0.account_funds(&to, &Funds::new(4, rent, b"")));

        if to == STREAM {
            assert!(calls(s.tick(), "receive", to).is_empty());
            continue;
        }
        let expected = tee_market_api::ACCOUNT_START + 7 - 4 + kept;
        assert_eq!(
            one(calls(s.tick(), "receive", to)).value,
            expected,
            "{method}"
        );
    }
}

/// P10, P3: the receipt stays in memory "until its stream records that
/// certificate or ends": the closing of the stream leaves it, its end alone
/// drops it.
#[test]
fn p10_a_kept_receipt_ends_with_its_stream() {
    let mut s = ready();
    let admission = s.admit(request(1)).unwrap();
    let receipt = json!({"kept":"receipt"});
    let certificate = certificate(STREAM, 1, 1);
    s.0.finish(&admission, Some(certificate), true, Some(receipt.clone()))
        .unwrap();
    assert_eq!(s.0.kept_receipt(&STREAM, 1), Some(receipt.clone()));
    let closing = json!({"requested_at":NOW + 1200});
    event(&mut s, STREAM, "tee.stream.closing", closing);
    assert_eq!(s.0.kept_receipt(&STREAM, 1), Some(receipt));
    let ended = json!({"stream":hex::encode(STREAM),
        "seller_wallet":hex::encode(SELLER_WALLET),"handover":true});
    event(&mut s, BOOK, "tee.stream.ended", ended);
    assert_eq!(s.0.kept_receipt(&STREAM, 1), None);
}

/// P8: a lost quota refuses excess new work "while preserving original
/// settlement": the live deal is not closed, its running request is still
/// invoiced with its own number and certificate, and a further one is busy.
#[test]
fn p8_a_lowered_quota_refuses_new_work_and_keeps_the_settlement() {
    let mut s = ready();
    let running = s.admit(request(1)).unwrap();
    let mut lowered = status(256, 4, true);
    lowered["profiles"][PROVIDER]["slots"] = json!({"max":1,"busy":1,"free":0});
    s.update_status(lowered).unwrap();
    assert!(calls(s.tick(), "close", STREAM).is_empty());
    let busy = s.admit(request(2)).unwrap_err();
    assert_eq!((busy.status, busy.code), (429, "busy"));
    let certificate = certificate(STREAM, 1, 1);
    let invoice = one(s.finish(&running, Some(certificate.clone()), true).unwrap());
    assert_eq!((invoice.method.as_str(), invoice.to), ("invoice", STREAM));
    assert_eq!(invoice.body["n"], 1);
    assert_eq!(invoice.body["cert"], certificate);
    assert!(calls(s.tick(), "close", STREAM).is_empty());
}

/// P19: a malformed, unauthorized, bad_cert or bad_handover refusal "is
/// reported, not blindly retried": the log has exactly one `call_refused` line
/// for each, with the callee, the method and the status. The log is standard
/// output, so the refusals run in a child process of this test.
#[test]
fn p19_each_defect_is_reported_once_with_its_callee_method_and_status() {
    const NAME: &str =
        "state::outcome_tests::rule_tests::p19_each_defect_is_reported_once_with_its_callee_method_and_status";
    const CHILD: &str = "TEE_SELLER_TEST_REFUSED_CHILD";
    let refusals = [
        ("handover", UNHANDED, 1002),
        ("handover", UNHANDED, 1001),
        ("handover", UNHANDED, 1404),
        ("invoice", STREAM, 1002),
        ("invoice", STREAM, 1001),
        ("invoice", STREAM, 1401),
    ];
    if std::env::var_os(CHILD).is_some() {
        for (method, _, status) in refusals {
            let mut s = ready();
            let call = built(&mut s, method);
            executed(&mut s, &call, SENT_MS);
            failed(&mut s, &call, status);
            // Later blocks report and send nothing more.
            assert!(again(&mut s, 1).is_empty(), "{method} {status}");
            assert!(again(&mut s, 400).is_empty(), "{method} {status}");
        }
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--nocapture"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success() && log.contains("1 passed"), "{log}");
    let lines: Vec<Value> = log
        .lines()
        .filter_map(|line| serde_json::from_str(&line[line.find('{')?..]).ok())
        .filter(|line: &Value| line.get("call_refused").is_some())
        .collect();
    let expected = refusals.map(|(method, to, status)| {
        json!({"call_refused":{"to":hex::encode(to),"method":method,"status":status}})
    });
    assert_eq!(lines, expected);
}

/// P16: a handover counts only once its stream recorded it: the wallet's
/// acceptance of the call opens no deal, its `tee.stream.handover` does.
#[test]
fn p16_the_wallets_acceptance_of_a_handover_opens_no_deal() {
    let mut s = ready();
    let call = built(&mut s, "handover");
    let first = |s: &Seller| {
        let mut request = request(1);
        request.deal = hex::encode(UNHANDED);
        request.sig = signature(UNHANDED);
        s.admit(request).map(|_| ()).map_err(|e| (e.status, e.code))
    };
    executed(&mut s, &call, SENT_MS);
    assert_eq!(first(&s), Err((410, "closed")));
    event(&mut s, UNHANDED, "tee.stream.handover", handover());
    assert_eq!(first(&s), Ok(()));
}

/// P10, P19: the exposure of a completed request survives the refusal of its
/// invoice: with money for one reserve the next request stays uncovered until
/// the stream recorded the first one.
#[test]
fn p10_the_exposure_of_a_request_survives_the_refusal_of_its_invoice() {
    let cost = ready().admit(request(1)).unwrap().cost;
    let mut s = ready();
    s.stream_balance(STREAM, Some(keep() + cost));
    let invoice = settled(&mut s, 1, "invoice");
    executed(&mut s, &invoice, SENT_MS);
    failed(&mut s, &invoice, NOT_READY);
    let second = |s: &Seller| {
        let admitted = s.admit(request(2)).map(|_| ());
        admitted.map_err(|e| (e.status, e.code))
    };
    assert_eq!(second(&s), Err((402, "not_covered")));
    let recorded = closed(STREAM, 1, 1, 0);
    event(&mut s, BOOK, "tee.request.closed", recorded);
    s.stream_balance(STREAM, Some(keep() + cost));
    assert_eq!(second(&s), Ok(()));
}

/// P18, P19: the program stops after the W1 send of an invoice and before its
/// outcome: the restored record keeps the nonce of that send, and only its
/// outcome decides: a recorded certificate ends it without a second send,
/// even after later blocks, and a refusal sends the same invoice again once.
#[test]
fn p19_a_stop_between_a_send_and_its_outcome_pays_the_certificate_once() {
    for recorded in [true, false] {
        let mut old = ready();
        old.0.program().status["sealed"] = json!(true);
        let invoice = built(&mut old, "invoice");
        old.0.flight_sent(&invoice, SENT_MS);
        assert!(old.0.record_nonce(&invoice, SENT_MS));
        let stored = old.take_state().unwrap();
        assert_eq!(stored["unsent"][0]["nonce"], SENT_MS);
        let mut s = ready();
        s.restore_state(&stored).unwrap();
        let mut sent = std::mem::take(&mut *s.0.queued());
        sent.extend(again(&mut s, 1).into_iter().map(Action::Wallet));
        assert!(calls(sent, "invoice", STREAM).is_empty(), "an open send");
        if recorded {
            wallet_sent(&mut s, SENT_MS);
            event(&mut s, BOOK, "tee.request.closed", closed(STREAM, 1, 1, 9));
        } else {
            failed(&mut s, &invoice, FROZEN);
        }
        event_of(&mut s, STREAM);
        money_of(&mut s, STREAM, FROZEN);
        let mut resent = Vec::new();
        for at_s in [2, 3, 400] {
            let more = again(&mut s, at_s);
            resent.extend(more.into_iter().filter(|c| c.method == "invoice"));
        }
        let expected = if recorded {
            vec![]
        } else {
            vec![send(&invoice)]
        };
        assert_eq!(sends(&resent), expected, "recorded {recorded}");
    }
}

/// P10, P18: "external work may repeat": a request whose number was not kept
/// before a stop is admitted again after the restart and reaches the provider
/// a second time; its number is invoiced once and used up by its record.
#[test]
fn p10_a_repeated_number_after_a_stop_is_paid_once() {
    let mut old = ready();
    old.admit(request(1)).unwrap();
    assert!(old
        .take_state()
        .is_none_or(|kept| kept["unsent"] == json!([])));
    let mut s = ready();
    let invoice = settled(&mut s, 1, "invoice");
    executed(&mut s, &invoice, SENT_MS);
    let used = |s: &Seller| {
        s.admit(request(1))
            .map(|_| ())
            .map_err(|e| (e.status, e.code))
    };
    assert_eq!(used(&s), Err((410, "closed")));
    event(&mut s, BOOK, "tee.request.closed", closed(STREAM, 1, 1, 9));
    assert_eq!(used(&s), Err((410, "closed")));
    for at_s in [1, 2, 400] {
        let more = again(&mut s, at_s);
        assert!(more.iter().all(|call| call.method != "invoice"), "{more:?}");
    }
}

/// P7: the seller pays the rent also of "a Book that still holds an offer
/// which the seller has to withdraw", once; the Book of a model that has no
/// offer of his left, or never had one, refuses nothing and gets nothing.
#[test]
fn p7_the_book_of_a_dropped_model_is_paid_only_while_it_holds_an_offer() {
    let rent = || Rent {
        due: 1_044,
        ..Rent::default()
    };
    let mut dropped = config();
    dropped["models"] = json!({});
    let dropped = serde_json::to_vec(&dropped).unwrap();
    for (case, holds) in [("standing", true), ("left", false), ("never", false)] {
        let mut s = if case == "never" {
            let mut s = test_seller();
            s.check_clock(NOW * 1000, NOW * 1000).unwrap();
            super::super::clock_tests::market_state(&mut s);
            s
        } else {
            ready()
        };
        if case == "left" {
            let deleted = json!({"seller_wallet":hex::encode(SELLER_WALLET),
                "provider":hex::encode(endpoint_digest(PROVIDER)),"signed_at":NOW});
            event(&mut s, BOOK, "tee.offer.deleted", deleted);
        }
        s.configure(&dropped).unwrap();
        let mut paid = Vec::new();
        let mut nonce = SENT_MS;
        for at_s in 0..3 {
            let mut sent = again(&mut s, at_s);
            sent.extend(s.tick().into_iter().filter_map(|action| match action {
                Action::Wallet(call) => Some(call),
                _ => None,
            }));
            for call in &sent {
                nonce += 1;
                executed(&mut s, call, nonce);
                if call.method == "withdraw" {
                    failed(&mut s, call, INSUFFICIENT_BALANCE);
                }
            }
            paid.extend(sent.into_iter().filter(|call| call.method == "receive"));
            for account in s.0.unpaid_accounts() {
                s.0.account_funds(&account, &Funds::new(0, rent(), b""));
            }
        }
        let to: Vec<_> = paid.iter().map(|call| (call.to, call.value)).collect();
        let expected: &[_] = if holds { &[(BOOK, 2_000_001_044)] } else { &[] };
        assert_eq!(to, expected, "{case}");
    }
}

/// P10: a request admitted before a restart whose certificate was not
/// recorded "holds no money afterwards": one that needs the whole backing is
/// admitted again.
#[test]
fn p10_an_uncertified_request_holds_no_money_after_a_restart() {
    // 100 tokens of context at 2 per token, 50 bp of it and the payout of 3.
    const COST: u128 = 200 + 1 + 3;
    let funded = |more: u128| {
        let mut s = ready();
        s.stream_balance(STREAM, Some(keep() + more));
        s
    };
    let admitted = |s: &Seller, n: u64| {
        s.admit(request(n))
            .map(|_| ())
            .map_err(|e| (e.status, e.code))
    };
    assert_eq!(
        admitted(&funded(COST - 1), 1),
        Err((402, "not_covered")),
        "one unit less"
    );
    let mut old = funded(COST);
    assert_eq!(admitted(&old, 1), Ok(()));
    assert_eq!(admitted(&old, 2), Err((402, "not_covered")));
    let kept = old.take_state().unwrap_or(json!({"unsent":[]}));
    let mut s = test_seller();
    s.restore_state(&kept).unwrap();
    s.check_clock(NOW * 1000, NOW * 1000).unwrap();
    super::super::clock_tests::market_state(&mut s);
    s.stream_balance(STREAM, Some(keep() + COST));
    assert_eq!(admitted(&s, 1), Ok(()));
}

/// P7, K2: an absent book gets its whole opening funding. Money that anyone sent to its address
/// lowers that funding by itself, and enough of it needs none: one deploy follows. While the outcome of that deploy is
/// open the program sends nothing more, and it asks for the status where the SDK named one.
#[test]
fn p7_a_prefunded_book_gets_what_is_missing_and_one_deploy() {
    for (shell, missing) in [
        (0, Some(1_011)),
        (1, Some(1_010)),
        (1_010, Some(1)),
        (1_011, None),
        (5_000, None),
    ] {
        let mut s = ready();
        s.0.program().books_ready.remove(MODEL);
        again(&mut s, 0);
        let step = |s: &Seller, shell| {
            let account = match shell {
                0 => BookAccount::Absent,
                _ => BookAccount::Uninitialized { shell },
            };
            s.0.book_step(MODEL, account, BOOK_FUNDING)
        };
        if let Some(value) = missing {
            assert_eq!(step(&s, shell), BookStep::Done, "{shell}");
            assert_eq!(one(calls(s.tick(), "receive", BOOK)).value, value);
            assert_eq!(step(&s, shell), BookStep::Wait, "{shell}: on its way");
        }
        assert_eq!(step(&s, shell.max(BOOK_FUNDING)), BookStep::Deploy);
        s.0.book_deploy_pending(MODEL, SENT_MS, None);
        assert_eq!(step(&s, shell), BookStep::Wait, "{shell}");
        let answered = Some(("node".into(), "hash".into()));
        s.0.book_deploy_pending(MODEL, SENT_MS, answered);
        let status = BookStep::Await {
            node: "node".into(),
            message_hash: "hash".into(),
        };
        assert_eq!(step(&s, shell), status, "{shell}");
        assert!(calls(s.tick(), "receive", BOOK).is_empty(), "{shell}");
    }
}

/// P3, P12, P19. The sealed ingress was never delivered. The chain's own answer
/// is the first fact that can free the original list.
#[test]
fn paid_pre_send() {
    let mut old = ready();
    old.0.program().status["sealed"] = json!(true);
    let list = built(&mut old, "invoice");
    old.0.flight_sent(&list, SENT_MS);
    assert!(old.0.record_nonce(&list, SENT_MS));
    let state = old.take_state().unwrap();
    drop(old);
    let mut s = ready();
    s.restore_state(&state).unwrap();
    assert!(calls(s.tick(), "invoice", STREAM).is_empty());
    assert!(again(&mut s, 1).iter().all(|c| c.method != "invoice"));
    // A later call of the wallet proves nothing: the event of the restored one can be missing.
    wallet_sent(&mut s, SENT_MS + 1);
    assert!(again(&mut s, 2).iter().all(|c| c.method != "invoice"));
    s.0.never_ran(SENT_MS);
    let retry = again(&mut s, 3);
    let actual: Vec<_> = retry
        .iter()
        .filter(|c| c.method == "invoice")
        .map(|c| &c.body)
        .collect();
    assert_eq!(actual, [&list.body], "paid.retry");
    s.flight_sent(&list, SENT_MS + 2000);
    event(&mut s, BOOK, "tee.request.closed", closed(STREAM, 1, 1, 20));
    assert!(again(&mut s, 4).iter().all(|c| c.method != "invoice"));
    assert!(s.due_invoices(true).is_empty());
}

/// W7: startup funding includes exactly one future claim, independently of rent.
#[test]
fn w7_before_paid_work_only_the_actual_deficit_is_sent_once() {
    let mut s = ready();
    let account = [0x73; 64];
    let needed = tee_market_api::ROOT_CLAIM_FUNDING + 11;
    let available = needed - 1;
    s.0.restore_boosts(account, available, needed);
    let transfer = one(calls(s.tick(), "receive", account));
    assert_eq!(transfer.value, 1);
    s.0.restore_boosts(account, available, needed);
    assert!(calls(s.tick(), "receive", account).is_empty());
    s.0.restore_boosts(account, needed, needed);
    assert!(calls(s.tick(), "receive", account).is_empty());
}

/// G8. A startup account gets the exact observed deficit from its owner.
#[test]
fn g8_startup_balance_and_recorded_debt_set_the_receive_amount() {
    let mut s = ready();
    let account = [0x73; 64];
    let floor = tee_market_api::ACCOUNT_MINIMUM;
    s.0.restore_account(account, floor + 11, 11);
    assert!(calls(s.tick(), "receive", account).is_empty());
    s.0.restore_account(account, floor + 10, 11);
    let transfer = one(calls(s.tick(), "receive", account));
    assert_eq!(transfer.value, tee_market_api::ACCOUNT_START - (floor - 1));
    assert_eq!(transfer.body, json!({}));
}
