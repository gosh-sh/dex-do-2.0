//! P19: the outcomes of the calls of the seller program, read from the
//! events of the seller wallet. Each call is the one the seller program
//! builds, and the wallet's `send` packs it (G12, W1). All events are
//! explicit local test doubles.
use super::{
    clock_tests::{event, ready, request},
    support::*,
    *,
};

/// The ingress nonce (W1) of a call made at `NOW`.
const SENT_MS: u64 = NOW * 1000 + 1;
const NONCE: [u8; 32] = [0x71; 32];
/// A funded deal of this seller without its handover.
const UNHANDED: [u8; 64] = stream_address(BOOK, 0x91);
/// A funded deal of another miner key of this wallet (P3), which gets a
/// `key_change` close.
const FOREIGN: [u8; 64] = stream_address(BOOK, 0x94);
const UNAUTHORIZED: u64 = 1001;
/// The calls of P19 apart from `sell` and `withdraw` (P8) and `receive` (P7).
const SIX: [&str; 6] = [
    "challenge",
    "verify",
    "handover",
    "invoice",
    "refusal",
    "close",
];

/// The refusals that an event of the contract ends: money or, of a frozen
/// contract, the payment of its whole debt.
const EVENT_ENDS: [(&str, u64); 8] = [
    ("challenge", FROZEN),
    ("verify", FROZEN),
    ("handover", FROZEN),
    ("handover", NOT_COVERED),
    ("invoice", FROZEN),
    ("invoice", NOT_COVERED),
    ("refusal", FROZEN),
    ("close", FROZEN),
];

/// The wallet calls to `to` with `method` among `actions`.
fn calls(actions: Vec<Action>, method: &str, to: [u8; 64]) -> Vec<WalletCall> {
    actions
        .into_iter()
        .filter_map(|action| match action {
            Action::Wallet(call) if call.method == method && call.to == to => Some(call),
            _ => None,
        })
        .collect()
}
/// P7, K2: the native charge of the book's deploy that the chain adapter derives.
const BOOK_FUNDING: u128 = 1_011;
/// P7: the tick asks for the book's native account; it reads absent, and the
/// funding `receive` goes out with exactly the native charge of its deploy.
fn absent_book(s: &mut Seller) -> WalletCall {
    let ticked = s.tick();
    let read = |a: &Action| matches!(a, Action::Book { model } if model == MODEL);
    assert!(ticked.iter().any(read), "{ticked:?}");
    let step = s.0.book_step(MODEL, BookAccount::Absent, BOOK_FUNDING);
    assert_eq!(step, BookStep::Done);
    let receive = one(calls(s.tick(), "receive", BOOK));
    assert_eq!(receive.value, BOOK_FUNDING);
    receive
}
fn one(mut calls: Vec<WalletCall>) -> WalletCall {
    assert_eq!(calls.len(), 1, "{calls:?}");
    calls.remove(0)
}
/// What a call goes out as.
fn send(call: &WalletCall) -> ([u8; 64], String, Value, u128) {
    let body = call.body.clone();
    (call.to, call.method.clone(), body, call.value)
}
fn sends(calls: &[WalletCall]) -> Vec<([u8; 64], String, Value, u128)> {
    calls.iter().map(send).collect()
}
/// A funded deal `stream` of this wallet and the miner key `miner`.
fn deal(s: &mut Seller, stream: [u8; 64], miner: [u8; 32]) {
    let mut fields = deal_fields(stream);
    fields["miner_pubkey"] = json!(hex::encode(miner));
    event(s, BOOK, "tee.stream.deployed", pack(&fields));
    event(s, stream, "tee.stream.funded", json!({"amount":1000}));
    s.stream_balance(stream, Some(keep() + 1000));
}
/// The invoice or the refusal of request `n` of `STREAM`.
fn settled(s: &mut Seller, n: u64, method: &str) -> WalletCall {
    let status = if method == "invoice" { 1 } else { 3 };
    let admission = s.admit(request(n)).unwrap();
    let certificate = Some(certificate(STREAM, n, status));
    let found = s.finish(&admission, certificate, true).unwrap();
    one(found.into_iter().filter(|c| c.method == method).collect())
}
/// The call `method` as the seller program builds it at `NOW`; `key_change`
/// is the close of `FOREIGN`. The wallet's `send` packs it.
fn built(s: &mut Seller, method: &str) -> WalletCall {
    let call = match method {
        "challenge" => {
            // The renewal is due.
            let registration = s.0.program().registration.take();
            let call = one(calls(s.tick(), method, VERIFIER));
            s.0.program().registration = registration;
            call
        }
        "verify" => {
            {
                let mut program = s.0.program();
                program.challenge_at = Some(NOW);
                program.challenge_nonce = Some(NONCE);
                program.challenge_expires_at = Some(NOW + 40);
            }
            let report = json!({"evidence":"LOCAL DUMMY","key_manifest":"manifest"});
            s.0.attested_for(&NONCE, report, NOW).unwrap();
            one(calls(s.tick(), method, VERIFIER))
        }
        "handover" => {
            deal(s, UNHANDED, miner_key());
            s.handover_signed(UNHANDED, handover()).unwrap();
            one(calls(s.tick(), method, UNHANDED))
        }
        "invoice" => settled(s, 1, method),
        "refusal" => settled(s, 2, method),
        "close" => {
            let deal = s.0.deal(&STREAM).unwrap();
            deal.state().last_activity = NOW - deal.idle_s - 1;
            one(calls(s.tick(), method, STREAM))
        }
        "key_change" => {
            deal(s, FOREIGN, [0x99; 32]);
            one(calls(s.tick(), "close", FOREIGN))
        }
        _ => unreachable!("{method}"),
    };
    call.send_body(1).expect(method);
    call
}
fn wallet_sent(s: &mut Seller, nonce: u64) {
    let data = json!({"nonce":nonce,"to":hex::encode(STREAM),"value":"0"});
    event(s, SELLER_WALLET, "tee.wallet.sent", data);
}
/// The call goes out with the ingress nonce `nonce` and the wallet executes it.
fn executed(s: &mut Seller, call: &WalletCall, nonce: u64) {
    s.0.flight_sent(call, nonce);
    wallet_sent(s, nonce);
}
/// G11: the seller wallet's `tee.call.failed` for `call`.
fn failed(s: &mut Seller, call: &WalletCall, status: u64) {
    let data = json!({"to":hex::encode(call.to),"nonce":s.0.flight_nonce(call),"status":status});
    event(s, SELLER_WALLET, "tee.call.failed", data);
}
/// An event of the contract `to` that no rule of the seller program uses.
fn event_of(s: &mut Seller, to: [u8; 64]) {
    event(s, to, "tee.unused", json!({}));
}
/// The event view reads a block `at_s` seconds after `NOW`; the wallet calls
/// that the seller program then sends again.
fn again(s: &mut Seller, at_s: u64) -> Vec<WalletCall> {
    let ms = (NOW + at_s) * 1000;
    s.1 .0.store(ms, SeqCst);
    s.0.apply_update(ms, Vec::new(), &s.1).unwrap();
    let queued = std::mem::take(&mut *s.0.queued());
    queued
        .into_iter()
        .filter_map(|action| match action {
            Action::Wallet(call) => Some(call),
            _ => None,
        })
        .collect()
}
/// The calls in flight to `to`.
/// P19: no call equal to `call` is in flight any more.
fn ended_call(s: &Seller, call: &WalletCall) -> bool {
    s.0.flight_nonce(call) == 0
}
fn in_flight(s: &Seller, to: [u8; 64]) -> usize {
    let program = s.0.program();
    program.flights.values().filter(|f| f.call.to == to).count()
}
/// Whether the next tick starts P4 with a `challenge` while the renewal is due.
fn challenges(s: &mut Seller) -> bool {
    let registration = s.0.program().registration.take();
    let sent = !calls(s.tick(), "challenge", VERIFIER).is_empty();
    s.0.program().registration = registration;
    sent
}

/// G11: the ids are those of the contracts' method names, as the market
/// contracts' API gives them.
#[test]
fn p19_the_method_ids_are_those_of_the_contracts_names() {
    let mut s = ready();
    for (method, id) in [
        ("challenge", 0xcef1_0dac_7179_c6b2),
        ("verify", 0x6235_8d14_c7b3_59ea),
        ("handover", 0x65b7_38b5_04b9_b9f6),
        ("invoice", 0x0817_0a7f_aaef_35c7),
        ("refusal", 0x9b23_7558_2c3f_839b),
        ("close", 0x4cb6_6656_8a6f_d5f3),
    ] {
        assert_eq!(built(&mut s, method).method_id(), id, "{method}");
    }
}

/// G11, P19: every call stays in flight with its own ingress nonce, and the
/// next call to the same contract and method goes at once, as its nonce tells
/// its outcome apart; a deal's handover waits for the one before (P16). A call
/// that the node did not take is not in flight.
#[test]
fn p19_a_call_in_flight_holds_no_other_call_of_its_contract_and_method() {
    for method in SIX {
        let mut s = ready();
        let x = built(&mut s, method);
        assert!(s.0.flight_free(&x));
        s.0.flight_sent(&x, SENT_MS);
        assert_eq!(s.0.flight_free(&x), method != "handover", "{method}");
        assert_eq!(s.0.flight_nonce(&x), SENT_MS, "{method}");
        s.0.flight_unsent(SENT_MS);
        assert_eq!(
            s.0.flight_nonce(&x),
            0,
            "{method}: the node did not take it"
        );
    }
}

/// An accept event ends each call in flight of its contract and method made
/// at or before the event's block time, and no other call.
#[test]
fn p19_an_accept_event_ends_only_its_own_calls_made_at_or_before_it() {
    let caller = hex::encode(SELLER_WALLET);
    let accepts = [
        (
            "challenge",
            VERIFIER,
            "tee.challenge",
            json!({"caller":caller,"nonce":hex::encode([1u8;32]),"expires_at":NOW + 500}),
        ),
        (
            "verify",
            VERIFIER,
            "tee.verify.result",
            json!({"caller":caller,"code":0}),
        ),
        ("handover", UNHANDED, "tee.stream.handover", handover()),
        (
            "close",
            STREAM,
            "tee.stream.closing",
            json!({"ends_at":NOW + 30}),
        ),
    ];
    for (index, (_, source, name, data)) in accepts.iter().enumerate() {
        for (made_ms, made_before) in [(SENT_MS, true), ((NOW + 1) * 1000, false)] {
            let mut s = ready();
            let x: Vec<_> = accepts.iter().map(|(m, ..)| built(&mut s, m)).collect();
            for (k, call) in (0..).zip(&x) {
                s.0.flight_sent(call, made_ms + k);
            }
            event(&mut s, *source, name, data.clone());
            for (other, call) in x.iter().enumerate() {
                let ended = made_before && other == index;
                assert_eq!(ended_call(&s, call), ended, "{name} {}", call.method);
            }
        }
    }
    // Another caller's events are not this wallet's.
    for (method, name) in [
        ("challenge", "tee.challenge"),
        ("verify", "tee.verify.result"),
    ] {
        let mut s = ready();
        let x = built(&mut s, method);
        s.0.flight_sent(&x, SENT_MS);
        let data = json!({"caller":hex::encode([0x77u8;64]),"code":0,
            "nonce":hex::encode([1u8;32]),"expires_at":NOW + 500});
        event(&mut s, VERIFIER, name, data);
        assert!(!ended_call(&s, &x), "{method}");
    }
}

/// A call refused with `not_covered` or `VM_ACCOUNT_FROZEN` stays in flight
/// and waits for the next event of its contract `to`; it goes out again at
/// the first newer block after that event, once, and never after a timer of
/// its own.
#[test]
fn p19_a_retry_waits_for_an_event_of_its_contract_then_the_first_newer_block() {
    for (method, status) in EVENT_ENDS {
        let mut s = ready();
        let x = built(&mut s, method);
        executed(&mut s, &x, SENT_MS);
        failed(&mut s, &x, status);
        assert!(!ended_call(&s, &x), "{method} {status}");
        assert!(again(&mut s, 1).is_empty(), "{method} {status}: no event");
        event_of(&mut s, PARAMETERS);
        assert!(
            again(&mut s, 2).is_empty(),
            "{method} {status}: another contract"
        );
        assert!(again(&mut s, 280).is_empty(), "{method} {status}: no timer");
        event_of(&mut s, x.to);
        assert!(
            again(&mut s, 280).is_empty(),
            "{method} {status}: the same block"
        );
        let sent = again(&mut s, 281);
        assert_eq!(sends(&sent), [send(&x)], "{method} {status}");
        assert!(again(&mut s, 282).is_empty(), "{method} {status}: once");
    }
}

/// A refused call that waits for an event of its contract does not go out
/// again without it, also not once its `expire_at` passed, which is 300 s
/// after the send.
#[test]
fn p19_the_expiry_of_a_refused_call_does_not_end_its_wait_for_an_event() {
    for (method, status) in EVENT_ENDS {
        let mut s = ready();
        let x = built(&mut s, method);
        executed(&mut s, &x, SENT_MS);
        failed(&mut s, &x, status);
        for at in [280, 300, 301, 302, 601, 602, 900] {
            let sent = again(&mut s, at);
            assert!(sent.is_empty(), "{method} {status}: sent again at {at} s");
        }
        event_of(&mut s, x.to);
        let sent = again(&mut s, 901);
        assert_eq!(sends(&sent), [send(&x)], "{method} {status}");
    }
}

/// P19: a frozen contract that a plain `receive` made active emits no event,
/// so the account state, read after each block, ends the wait as well: the
/// call goes out again once at the first newer block.
#[test]
fn p19_a_frozen_contract_is_followed_by_its_account_state() {
    for method in SIX {
        let mut s = ready();
        let x = built(&mut s, method);
        executed(&mut s, &x, SENT_MS);
        assert!(s.0.frozen_accounts().is_empty(), "{method}");
        failed(&mut s, &x, FROZEN);
        assert_eq!(s.0.frozen_accounts(), [x.to].into(), "{method}");
        s.0.unfrozen(&PARAMETERS);
        assert!(again(&mut s, 1).is_empty(), "{method}: another contract");
        s.0.unfrozen(&x.to);
        assert!(s.0.frozen_accounts().is_empty(), "{method}");
        assert!(again(&mut s, 1).is_empty(), "{method}: the same block");
        assert_eq!(sends(&again(&mut s, 2)), [send(&x)], "{method}");
        assert!(again(&mut s, 3).is_empty(), "{method}: once");
    }
    // Only a frozen contract is read: money of a stream comes with an event.
    let mut s = ready();
    let x = built(&mut s, "invoice");
    executed(&mut s, &x, SENT_MS);
    failed(&mut s, &x, NOT_COVERED);
    assert!(s.0.frozen_accounts().is_empty());
    s.0.unfrozen(&x.to);
    assert!(again(&mut s, 1).is_empty());
}

/// P19, V3, V11: a full verifier has room again when a challenge that it holds
/// expires, which no event shows: the `challenge` goes out again once every
/// one that it held at the refusal has expired, and not before.
#[test]
fn p19_a_full_verifier_is_asked_again_after_the_lifetime_of_its_challenges() {
    for changed in [None, Some(900)] {
        let mut s = ready();
        let x = built(&mut s, "challenge");
        if let Some(challenge_s) = changed {
            let times = json!({"challenge_s":challenge_s,"registration_s":604_800});
            event(&mut s, x.to, "tee.verifier.times", times);
        }
        let lifetime_s = changed.unwrap_or(600);
        executed(&mut s, &x, SENT_MS);
        failed(&mut s, &x, FULL);
        event_of(&mut s, x.to);
        for at_s in [1, 300, lifetime_s - 1, lifetime_s] {
            assert!(again(&mut s, at_s).is_empty(), "{at_s}");
            assert!(!ended_call(&s, &x), "{at_s}");
        }
        assert_eq!(sends(&again(&mut s, lifetime_s + 1)), [send(&x)]);
        assert!(again(&mut s, 2 * lifetime_s).is_empty(), "once");
    }
}

/// P15, P19: time alone ends `not_expired` of a close for the idle time and of
/// the final close: it goes out again at the next block while it is due, and
/// after a later activity of the deal not before its idle time.
#[test]
fn p15_a_close_refused_as_early_goes_out_again_at_the_next_block() {
    for finally in [false, true] {
        let mut s = ready();
        let x = if finally {
            s.0.deal(&STREAM).unwrap().state().ends_at = Some(NOW - 1);
            one(calls(s.tick(), "close", STREAM))
        } else {
            built(&mut s, "close")
        };
        executed(&mut s, &x, SENT_MS);
        failed(&mut s, &x, NOT_EXPIRED);
        assert!(again(&mut s, 0).is_empty(), "{finally}: the same block");
        assert_eq!(sends(&again(&mut s, 1)), [send(&x)], "{finally}");
        assert!(s.call_allowed(&x), "{finally}");
        assert!(again(&mut s, 2).is_empty(), "{finally}: once");
    }
    let mut s = ready();
    let x = built(&mut s, "close");
    executed(&mut s, &x, SENT_MS);
    event(&mut s, STREAM, "tee.stream.funded", json!({"amount":1}));
    failed(&mut s, &x, NOT_EXPIRED);
    again(&mut s, 1);
    assert!(!s.call_allowed(&x), "the deal is in use");
    let idle_s = s.0.deal(&STREAM).unwrap().idle_s;
    again(&mut s, idle_s);
    assert!(calls(s.tick(), "close", STREAM).is_empty());
    again(&mut s, idle_s + 1);
    assert_eq!(one(calls(s.tick(), "close", STREAM)).body, x.body);
}

/// P8, P19, W1: AVM runs the external messages of a wallet only in the order
/// of their ingress nonces, so the execution of a later call proves that an
/// earlier one without `tee.wallet.sent` never runs: it goes out again. No
/// other call in flight ends so.
#[test]
fn p19_a_call_below_an_executed_nonce_never_ran_and_goes_out_again() {
    for method in SIX {
        let mut s = ready();
        let x = built(&mut s, method);
        s.0.flight_sent(&x, SENT_MS);
        wallet_sent(&mut s, SENT_MS - 1);
        assert!(again(&mut s, 1).is_empty(), "{method}: an earlier nonce");
        wallet_sent(&mut s, SENT_MS + 1);
        assert!(again(&mut s, 1).is_empty(), "{method}: the same block");
        assert_eq!(sends(&again(&mut s, 2)), [send(&x)], "{method}");
        assert!(again(&mut s, 400).is_empty(), "{method}: once");

        let mut s = ready();
        let x = built(&mut s, method);
        executed(&mut s, &x, SENT_MS);
        wallet_sent(&mut s, SENT_MS + 1);
        assert!(again(&mut s, 2).is_empty(), "{method}: it ran");
        assert!(!ended_call(&s, &x), "{method}: it ran");
    }
    // P7: so is the funding of a book.
    let mut s = ready();
    s.0.program().books_ready.remove(MODEL);
    let x = absent_book(&mut s);
    s.0.flight_sent(&x, SENT_MS);
    let step = |s: &Seller| s.0.book_step(MODEL, BookAccount::Absent, BOOK_FUNDING);
    assert_eq!(step(&s), BookStep::Wait);
    wallet_sent(&mut s, SENT_MS + 1);
    again(&mut s, 1);
    assert_eq!(step(&s), BookStep::Done);
    let funding = one(calls(s.tick(), "receive", BOOK));
    assert_eq!(send(&funding), send(&x));
}

/// Status 6, which a call never gets (AVM `errors.md`), is no status that P19
/// names: like any other, it is a defect, and the call does not go out again,
/// neither at the first newer block nor after an event of its contract, also
/// for a `verify` and the first handover, an invoice or a refusal of a deal
/// whose `tee.stream.closing` was read.
#[test]
fn p19_status_6_is_a_defect() {
    for method in SIX {
        let mut s = ready();
        let x = built(&mut s, method);
        if matches!(method, "handover" | "invoice" | "refusal") {
            let closing = json!({"ends_at":NOW + 30});
            event(&mut s, x.to, "tee.stream.closing", closing);
        }
        executed(&mut s, &x, SENT_MS);
        failed(&mut s, &x, 6);
        assert!(again(&mut s, 1).is_empty(), "{method}: a newer block");
        event_of(&mut s, x.to);
        assert!(again(&mut s, 2).is_empty(), "{method}: after an event");
    }
}

/// A refusal of an invoice concerns only the invoice with its nonce (G11). A `tee.request.closed` of the deal from its book ends
/// its own invoice and the wait of the others; the stream's end ends them all.
#[test]
fn p19_a_refusal_of_an_invoice_concerns_only_the_one_with_its_nonce() {
    let mut s = ready();
    let x: Vec<_> = (1..=4).map(|n| settled(&mut s, n, "invoice")).collect();
    for (nonce, call) in (SENT_MS..).zip(&x) {
        assert!(s.0.flight_free(call));
        s.0.flight_sent(call, nonce);
    }
    for nonce in SENT_MS..SENT_MS + 3 {
        wallet_sent(&mut s, nonce);
    }
    failed(&mut s, &x[0], FROZEN);
    assert_eq!(in_flight(&s, STREAM), 4);
    failed(&mut s, &x[2], FROZEN);
    assert!(again(&mut s, 1).is_empty());
    event(&mut s, BOOK, "tee.request.closed", closed(STREAM, 2, 1, 16));
    assert!(again(&mut s, 1).is_empty(), "the same block");
    let sent = again(&mut s, 2);
    assert_eq!(sends(&sent), [send(&x[0]), send(&x[2])]);
    let ended = json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET)});
    assert_eq!(in_flight(&s, STREAM), 1);
    event(&mut s, BOOK, "tee.stream.ended", ended);
    assert_eq!(in_flight(&s, STREAM), 0);
}

/// A request's `tee.request.closed` ends its own refusal in flight.
#[test]
fn p19_a_closed_request_ends_its_refusal() {
    let mut s = ready();
    let x = built(&mut s, "refusal");
    executed(&mut s, &x, SENT_MS);
    event(&mut s, BOOK, "tee.request.closed", closed(STREAM, 2, 3, 0));
    failed(&mut s, &x, FROZEN);
    event_of(&mut s, STREAM);
    assert!(again(&mut s, 1).is_empty());
    assert_eq!(in_flight(&s, STREAM), 0);
}

/// G11: a historical method-only `tee.call.failed` has no original ingress
/// nonce and proves the refusal of no call, not even of the one call in flight
/// to its contract with its method: that call stays in flight and nothing goes
/// out again.
#[test]
fn g11_a_historical_method_only_refusal_refuses_no_call() {
    let mut s = ready();
    let x = settled(&mut s, 1, "invoice");
    executed(&mut s, &x, SENT_MS);
    let data = json!({"to":hex::encode(x.to),"method":x.method_id(),"status":FROZEN});
    event(&mut s, SELLER_WALLET, "tee.call.failed", data);
    assert!(s.0.program().flights[&SENT_MS].refused.is_none());
    event_of(&mut s, STREAM);
    assert!(again(&mut s, 2).is_empty(), "unknown");
    assert!(again(&mut s, 900).is_empty(), "no resend");
    assert_eq!(in_flight(&s, STREAM), 1);
}

/// G11: a `tee.call.failed` of the seller wallet concerns only the call with
/// its original W1 ingress nonce and destination, not every call of its method.
#[test]
fn p19_a_refusal_concerns_only_the_call_with_its_nonce_and_destination() {
    let mut s = ready();
    let x = built(&mut s, "close");
    executed(&mut s, &x, SENT_MS);
    let to = |to: [u8; 64], nonce: u64| json!({"to":hex::encode(to),"nonce":nonce,"status":CLOSED});
    for (source, data) in [
        (SELLER_WALLET, to([0x77; 64], SENT_MS)),
        (SELLER_WALLET, to(STREAM, SENT_MS + 1)),
        ([0x77; 64], to(STREAM, SENT_MS)),
    ] {
        event(&mut s, source, "tee.call.failed", data);
    }
    assert!(
        !ended_call(&s, &x),
        "another contract's, nonce's or wallet's"
    );
    failed(&mut s, &x, CLOSED);
    assert!(ended_call(&s, &x));
}

/// A done status or a defect ends the call, which does not go out again; a
/// `key_change` close refused with `not_expired` is done (S5).
#[test]
fn p19_a_done_status_or_a_defect_ends_the_call() {
    for (method, statuses) in [
        ("handover", [CLOSED, 1404]),
        ("close", [CLOSED, UNAUTHORIZED]),
        ("key_change", [CLOSED, NOT_EXPIRED]),
    ] {
        for status in statuses {
            let mut s = ready();
            let x = built(&mut s, method);
            executed(&mut s, &x, SENT_MS);
            failed(&mut s, &x, status);
            assert!(ended_call(&s, &x), "{method} {status}");
            event_of(&mut s, x.to);
            assert!(again(&mut s, 1).is_empty(), "{method} {status}");
            assert!(again(&mut s, 400).is_empty(), "{method} {status}");
        }
    }
    // The certificate of an invoice stays kept until its request is closed (P3).
    for status in [CLOSED, UNAUTHORIZED] {
        let mut s = ready();
        let x = built(&mut s, "invoice");
        executed(&mut s, &x, SENT_MS);
        failed(&mut s, &x, status);
        event_of(&mut s, STREAM);
        assert!(again(&mut s, 1).is_empty(), "{status}");
        assert!(s.0.kept_unsent(&x), "{status}");
    }
}

/// S5, P15: after a refused `key_change` close the close for the idle time
/// follows by its own rule.
#[test]
fn p19_after_a_refused_key_change_the_idle_close_follows() {
    let mut s = ready();
    let x = built(&mut s, "key_change");
    assert_eq!(x.body, json!({"reason":1}));
    executed(&mut s, &x, SENT_MS);
    failed(&mut s, &x, NOT_EXPIRED);
    let idle_s = s.0.deal(&FOREIGN).unwrap().idle_s;
    for at_s in [1, idle_s] {
        again(&mut s, at_s);
        assert!(calls(s.tick(), "close", FOREIGN).is_empty(), "{at_s}");
    }
    again(&mut s, idle_s + 1);
    let close = one(calls(s.tick(), "close", FOREIGN));
    assert_eq!(close.body, json!({"reason":0}));
}

/// P16: a refused handover after the first is asked for again with the
/// current address once its wait ends.
#[test]
fn p19_a_refused_later_handover_is_asked_for_again() {
    let mut s = ready();
    s.0.deal(&STREAM).unwrap().state().address_due = true;
    s.handover_signed(STREAM, handover()).unwrap();
    let x = one(calls(s.tick(), "handover", STREAM));
    x.send_body(1).unwrap();
    executed(&mut s, &x, SENT_MS);
    s.sent(&x);
    failed(&mut s, &x, FROZEN);
    event_of(&mut s, STREAM);
    assert!(again(&mut s, 1).is_empty());
    let asked = |s: &mut Seller| {
        s.tick()
            .iter()
            .filter(|a| matches!(a, Action::Handover { stream, .. } if *stream == STREAM))
            .count()
    };
    assert_eq!(asked(&mut s), 1);
    assert_eq!(asked(&mut s), 0);
}

/// P16, P19: the handover of a start that the wallet executed hands the deal
/// over; with the guest clock ahead of the block time its event does not end
/// it, and when the event view passes its `expire_at` it stays in flight
/// and no other handover is asked for.
#[test]
fn p16_an_executed_handover_of_a_start_is_its_last_one() {
    let mut s = ready();
    s.handover_signed(STREAM, handover()).unwrap();
    let x = one(calls(s.tick(), "handover", STREAM));
    x.send_body(1).unwrap();
    executed(&mut s, &x, (NOW + 1) * 1000);
    s.sent(&x);
    event(&mut s, STREAM, "tee.stream.handover", x.body.clone());
    assert!(!ended_call(&s, &x));
    assert!(again(&mut s, 302).is_empty());
    // P19: without its outcome it stays in flight past its `expire_at`.
    assert!(!ended_call(&s, &x));
    let asked = s
        .tick()
        .into_iter()
        .filter(|a| matches!(a, Action::Handover { stream, .. } if *stream == STREAM))
        .count();
    assert_eq!(asked, 0);
}

/// P19: a call without an outcome when the event view passes its
/// `expire_at` stays in flight, unresolved, whether or not its
/// `tee.wallet.sent` was read, and no other close goes out on that silence.
#[test]
fn p19_a_call_without_an_outcome_stays_in_flight_past_its_expire_at() {
    let mut s = ready();
    let x = built(&mut s, "close");
    s.0.flight_sent(&x, NOW * 1000);
    let reported = |s: &Seller| s.0.program().flights[&(NOW * 1000)].unresolved;
    assert!(again(&mut s, 300).is_empty(), "up to its expire_at");
    assert!(!reported(&s), "it can still run in this block");
    assert!(again(&mut s, 301).is_empty(), "absence of tee.wallet.sent");
    assert!(reported(&s));
    assert!(!ended_call(&s, &x), "unresolved, still in flight");
    assert!(calls(s.tick(), "close", STREAM).is_empty());

    let mut s = ready();
    let x = built(&mut s, "close");
    executed(&mut s, &x, NOW * 1000);
    assert!(again(&mut s, 300).is_empty());
    assert!(calls(s.tick(), "close", STREAM).is_empty());
    assert!(again(&mut s, 301).is_empty());
    assert!(!ended_call(&s, &x), "unresolved, still in flight");
    assert!(calls(s.tick(), "close", STREAM).is_empty());
    assert!(again(&mut s, 900).is_empty(), "never sent again on silence");

    // Its `tee.wallet.sent` is in the read whose block passes it.
    let mut s = ready();
    let x = built(&mut s, "close");
    s.0.flight_sent(&x, NOW * 1000);
    let sent = Event {
        id: b"late".to_vec(),
        source: SELLER_WALLET,
        name: "tee.wallet.sent".into(),
        data: json!({"nonce":NOW * 1000,"to":hex::encode(STREAM),"value":"0"}),
        block_time: NOW + 1,
    };
    let ms = (NOW + 400) * 1000;
    s.1 .0.store(ms, SeqCst);
    s.0.apply_update(ms, vec![sent], &s.1).unwrap();
    assert!(s.0.queued().is_empty());
}

/// P7: selecting a model again alone sends no new book funding: a book whose
/// funding `receive` already went out gets none for a config that drops the
/// model and one that selects it again.
#[test]
fn p7_selecting_a_model_again_alone_sends_no_new_book_funding() {
    let mut s = ready();
    s.0.program().books_ready.remove(MODEL);
    let x = absent_book(&mut s);
    executed(&mut s, &x, SENT_MS);
    failed(&mut s, &x, MALFORMED);
    assert!(calls(s.tick(), "receive", BOOK).is_empty(), "a defect");
    let mut other = config();
    other["models"] = json!({});
    s.configure(&serde_json::to_vec(&other).unwrap()).unwrap();
    s.configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();
    assert!(
        calls(s.tick(), "receive", BOOK).is_empty(),
        "selected again"
    );
}

/// P7, P19: a `receive` stays in flight until its book's `tee.book.created`
/// event; when the event view passes its `expire_at` without that event, no
/// other goes out, whether or not the wallet executed it.
#[test]
fn p7_a_receive_is_not_sent_again_on_expiry_alone() {
    for run in [false, true] {
        let mut s = ready();
        s.0.program().books_ready.remove(MODEL);
        let x = absent_book(&mut s);
        if run {
            executed(&mut s, &x, NOW * 1000);
        } else {
            s.0.flight_sent(&x, NOW * 1000);
        }
        assert!(calls(s.tick(), "receive", BOOK).is_empty(), "{run}");
        assert!(again(&mut s, 300).is_empty(), "{run}: up to its expire_at");
        assert!(calls(s.tick(), "receive", BOOK).is_empty(), "{run}");
        assert!(again(&mut s, 301).is_empty(), "{run}");
        assert!(calls(s.tick(), "receive", BOOK).is_empty(), "{run}");
    }
    // Its book's event ends it, and no other goes out.
    let mut s = ready();
    s.0.program().books_ready.remove(MODEL);
    let x = absent_book(&mut s);
    executed(&mut s, &x, NOW * 1000);
    let model_hash = hex::encode(Sha256::digest(MODEL.as_bytes()));
    let data = json!({"model_hash":model_hash,"flags":0});
    event(&mut s, BOOK, "tee.book.created", data);
    assert!(ended_call(&s, &x));
    assert!(again(&mut s, 301).is_empty());
    assert!(calls(s.tick(), "receive", BOOK).is_empty());
}

/// P7, B13: a `sell` refused with `not_ready` waits for a valid numeric
/// snapshot. Its existing book is not funded again: no funding and no
/// listing or membership query goes to it.
#[test]
fn p7_a_refused_sell_sends_its_existing_book_no_value() {
    let mut s = ready();
    let sell = WalletCall {
        to: BOOK,
        method: "sell".into(),
        body: json!({"offer":{"provider":PROVIDER},"signed_at":NOW}),
        value: 0,
    };
    executed(&mut s, &sell, SENT_MS);
    failed(&mut s, &sell, NOT_READY);
    let funded = |calls: Vec<WalletCall>| {
        calls
            .into_iter()
            .filter(|call| call.to == BOOK && (call.value != 0 || call.method == "receive"))
            .collect::<Vec<_>>()
    };
    let ticked = s
        .tick()
        .into_iter()
        .filter_map(|action| match action {
            Action::Wallet(call) => Some(call),
            _ => None,
        })
        .collect();
    let funded = [funded(ticked), funded(again(&mut s, 1))];
    assert!(funded.iter().all(Vec::is_empty), "{funded:?}");
    let receive = WalletCall {
        to: BOOK,
        method: "receive".into(),
        body: json!({}),
        value: BOOK_FUNDING,
    };
    assert!(!s.0.call_allowed(&receive, NOW, NOW * 1000));
}

/// P19: an executed `challenge` without an outcome stays in flight past its
/// `expire_at`: no new `challenge` goes out on that silence.
#[test]
fn p19_a_challenge_without_an_outcome_stays_in_flight() {
    for numbered in [false, true] {
        let mut s = ready();
        let x = built(&mut s, "challenge");
        if numbered {
            let mut program = s.0.program();
            program.challenge_nonce = Some(NONCE);
            program.challenge_expires_at = Some(NOW + 500);
        }
        executed(&mut s, &x, NOW * 1000);
        again(&mut s, 300);
        assert!(s.0.program().challenge_at.is_some());
        assert!(again(&mut s, 301).is_empty());
        assert!(!ended_call(&s, &x), "{numbered}");
        assert!(!challenges(&mut s), "{numbered}");
    }
}

/// P4: what the refusal of the pending `verify` holds P4 for: nothing after
/// `no_challenge` or `expired_evidence`; the next `config` after `malformed`;
/// the next `tee.policy` or `tee.release.admitted` event of the miner's
/// platform after a policy status; a restart after a defect. A
/// `tee.registration` of this key ends every hold.
#[test]
fn p19_the_refusal_of_the_pending_verify_holds_p4_by_its_status() {
    let release = |s: &mut Seller, what: &str| match what {
        "config" => s
            .configure(&serde_json::to_vec(&config()).unwrap())
            .unwrap(),
        "policy" => {
            let policy = json!({"scope":"tdx:*:*","effective_at":NOW - 1,"critical":0});
            event(s, VERIFIER, "tee.policy", policy);
        }
        "admitted" => {
            let admitted = json!({"release_id":hex::encode([1u8;32]),"platform":"tdx",
                "measurements_sha256":hex::encode([0x81u8;32])});
            event(s, RELEASES, "tee.release.admitted", admitted);
        }
        _ => event(
            s,
            SELLER_WALLET,
            "tee.registration",
            registration(NOW, NOW + 86400),
        ),
    };
    for (status, holds) in [
        (NO_CHALLENGE, ""),
        (EXPIRED_EVIDENCE, ""),
        (MALFORMED, "config"),
        (1209, "policy admitted"),
        (1212, "policy admitted"),
        (UNAUTHORIZED, "restart"),
    ] {
        for what in ["config", "policy", "admitted", "registration"] {
            let mut s = ready();
            let x = built(&mut s, "verify");
            executed(&mut s, &x, SENT_MS);
            failed(&mut s, &x, status);
            assert!(ended_call(&s, &x), "{status}");
            assert!(s.0.program().challenge_at.is_none(), "{status}");
            assert_eq!(s.0.program().hold.is_some(), !holds.is_empty(), "{status}");
            release(&mut s, what);
            let free = holds.is_empty() || holds.contains(what) || what == "registration";
            assert_eq!(challenges(&mut s), free, "{status} {what}");
        }
    }
}

/// P4: a refusal read in the `verify`'s accept event holds P4 like a
/// `tee.call.failed`. What it waits for counts from when the `verify` was
/// built; the refusal of a `verify` of an earlier run, or one with an earlier
/// block time than the `verify`, holds nothing.
#[test]
fn p19_what_a_refused_verify_waits_for_counts_from_its_build() {
    let result = |s: &mut Seller, code: u64| {
        let data = json!({"caller":hex::encode(SELLER_WALLET),"code":code});
        event(s, VERIFIER, "tee.verify.result", data);
    };
    let mut s = ready();
    let x = built(&mut s, "verify");
    executed(&mut s, &x, SENT_MS);
    result(&mut s, MALFORMED);
    assert!(s.0.program().hold.is_some());
    assert!(!challenges(&mut s));

    let mut s = ready();
    let x = built(&mut s, "verify");
    executed(&mut s, &x, SENT_MS);
    s.configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();
    result(&mut s, MALFORMED);
    assert!(
        s.0.program().hold.is_none(),
        "a config came since its build"
    );
    assert!(challenges(&mut s));

    for made_ms in [None, Some((NOW + 1) * 1000)] {
        let mut s = ready();
        let x = built(&mut s, "verify");
        if let Some(made_ms) = made_ms {
            executed(&mut s, &x, made_ms);
        }
        result(&mut s, UNAUTHORIZED);
        assert!(s.0.program().hold.is_none(), "{made_ms:?}");
        assert!(challenges(&mut s), "{made_ms:?}");
    }
}

/// P4: a defect of a `challenge` ends P4 for the run; a retry does not.
#[test]
fn p19_a_defect_of_a_challenge_ends_p4_for_the_run() {
    for (status, ends) in [(MALFORMED, true), (UNAUTHORIZED, true), (FULL, false)] {
        let mut s = ready();
        let x = built(&mut s, "challenge");
        executed(&mut s, &x, SENT_MS);
        failed(&mut s, &x, status);
        assert_eq!(s.0.program().hold.is_some(), ends, "{status}");
        if ends {
            assert!(s.0.program().challenge_at.is_none(), "{status}");
            s.configure(&serde_json::to_vec(&config()).unwrap())
                .unwrap();
            assert!(!challenges(&mut s), "{status}");
        }
    }
}

/// P6: `not_active` of an invoice made before the wallet's registration was
/// issued goes out again at the first newer block; one of an invoice made
/// after it ends that registration until the wallet's next
/// `tee.registration`, P4 renews it at once, and the invoice waits for it.
#[test]
fn p19_not_active_of_an_invoice_made_after_the_registration_ends_it() {
    for (issued_at, after) in [(NOW + 1, false), (NOW, true)] {
        let mut s = ready();
        let x = built(&mut s, "invoice");
        let renewed = registration(issued_at, NOW + 86400);
        event(&mut s, SELLER_WALLET, "tee.registration", renewed);
        executed(&mut s, &x, SENT_MS);
        failed(&mut s, &x, NOT_ACTIVE);
        assert_eq!(s.0.program().registered(NOW), !after, "{after}");
        assert_eq!(s.call_allowed(&x), !after, "{after}");
        if !after {
            assert!(again(&mut s, 0).is_empty());
            assert_eq!(sends(&again(&mut s, 1)), [send(&x)]);
            continue;
        }
        assert_eq!(sends(&again(&mut s, 0)), [send(&x)]);
        let challenge = calls(s.tick(), "challenge", VERIFIER);
        assert_eq!(challenge.len(), 1, "P4 renews at once");
        let renewed = registration(NOW, NOW + 86400);
        event(&mut s, SELLER_WALLET, "tee.registration", renewed);
        assert!(s.call_allowed(&x));
    }
}

/// P3: the calls in flight are in memory only: after a start the events of
/// the earlier run concern no call, and the kept certificate stays kept.
#[test]
fn p19_a_restarted_seller_program_has_no_call_in_flight() {
    let mut old = ready();
    let x = built(&mut old, "invoice");
    old.0.flight_sent(&x, SENT_MS);
    let kept = old.take_state().unwrap();
    let mut s = ready();
    s.restore_state(&kept).unwrap();
    assert_eq!(in_flight(&s, STREAM), 0);
    wallet_sent(&mut s, SENT_MS);
    failed(&mut s, &x, FROZEN);
    event_of(&mut s, STREAM);
    again(&mut s, 1);
    assert_eq!(in_flight(&s, STREAM), 0);
    assert!(s.0.kept_unsent(&x));
}

/// M P10: a restored certificate whose record names the nonce of its earlier
/// send is reconciled with that attempt, not sent with a new nonce: silence
/// sends nothing, and the attempt's own refusal sends it again once.
#[test]
fn p10_a_restored_record_with_a_nonce_waits_for_the_outcome_of_that_send() {
    let mut old = ready();
    let x = built(&mut old, "invoice");
    let mut kept = old.take_state().unwrap();
    kept["unsent"][0]["nonce"] = json!(SENT_MS);
    let mut s = ready();
    s.restore_state(&kept).unwrap();
    assert_eq!(in_flight(&s, STREAM), 1);
    assert_eq!(s.0.flight_nonce(&x), SENT_MS);
    let queued = std::mem::take(&mut *s.0.queued());
    assert!(calls(queued, "invoice", STREAM).is_empty(), "a new send");
    let silent = again(&mut s, 0);
    assert!(!silent.iter().any(|c| c.method == "invoice"), "{silent:?}");
    failed(&mut s, &x, FROZEN);
    event_of(&mut s, STREAM);
    let resent: Vec<_> = again(&mut s, 1)
        .into_iter()
        .filter(|c| c.method == "invoice")
        .collect();
    assert_eq!(sends(&resent), [send(&x)]);
}

/// P19: a definitive pre-submission refusal resolves the attempt while the
/// original certified work must still be settled after a restart.
#[test]
fn p19_a_definitively_unsent_invoice_resumes_after_restart() {
    let mut old = ready();
    old.0.program().status["sealed"] = json!(true);
    let invoice = built(&mut old, "invoice");
    old.0.flight_sent(&invoice, SENT_MS);
    assert!(old.0.record_nonce(&invoice, SENT_MS));
    let before = old.take_state().unwrap();
    assert_eq!(before["unsent"][0]["nonce"], SENT_MS);

    old.0.flight_unsent(SENT_MS);
    let kept = old.take_state().expect("persist the definitive refusal");
    assert_eq!(kept["unsent"][0]["nonce"], Value::Null);
    assert_eq!(kept["unsent"][0]["cert"], before["unsent"][0]["cert"]);
    assert_eq!(kept["unsent"][0]["cost"], before["unsent"][0]["cost"]);

    let mut restarted = ready();
    restarted.restore_state(&kept).unwrap();
    assert_eq!(in_flight(&restarted, STREAM), 0);
    let queued = std::mem::take(&mut *restarted.0.queued());
    assert_eq!(sends(&calls(queued, "invoice", STREAM)), [send(&invoice)]);
}

/// The node's refusal of an unpaid external message: nothing goes out
/// through the seller wallet until the event view reads a newer block, and a
/// message that the node takes ends it.
#[test]
fn p19_an_unpaid_wallet_sends_again_at_the_first_newer_block() {
    let mut s = ready();
    assert!(!s.0.wallet_unpaid());
    s.0.unpaid(UNPAID);
    assert!(s.0.wallet_unpaid());
    again(&mut s, 0);
    assert!(s.0.wallet_unpaid(), "the same block");
    again(&mut s, 1);
    assert!(!s.0.wallet_unpaid());
    s.0.unpaid(UNPAID);
    s.0.paid();
    assert!(!s.0.wallet_unpaid());
}
