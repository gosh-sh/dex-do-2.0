//! P19: the outcomes of the calls of the seller program, read from the
//! events of the seller wallet. Each call is the one the seller program
//! builds, and the wallet's `send` packs it (G12, W1). All events are
//! explicit local test doubles.
use super::{
    clock_tests::{event, event_at, ready, request},
    support::*,
    *,
};
use crate::sandbox::Rent;
use tee_market_api::ACCOUNT_MINIMUM;

mod refused_facts_tests;

/// The ingress nonce (W1) of a call made at `NOW`.
const SENT_MS: u64 = NOW * 1000 + 1;
const NONCE: [u8; 32] = [0x71; 32];
/// A funded deal of this seller without its handover.
const UNHANDED: [u8; 64] = stream_address(BOOK, 0x91);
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

/// The refusals that wait for the contract's money: an event of it or, of a
/// contract that cannot pay its storage rent, the payment of its whole debt.
const EVENT_ENDS: [(&str, u64); 12] = [
    ("challenge", FROZEN),
    ("verify", FROZEN),
    ("handover", FROZEN),
    ("handover", NOT_COVERED),
    ("handover", INSUFFICIENT_BALANCE),
    ("invoice", FROZEN),
    ("invoice", NOT_COVERED),
    ("invoice", INSUFFICIENT_BALANCE),
    ("refusal", FROZEN),
    ("refusal", INSUFFICIENT_BALANCE),
    ("close", FROZEN),
    ("close", INSUFFICIENT_BALANCE),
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
    event(s, BOOK, "tee.stream.rates", rates(&fields));
    event(s, stream, "tee.stream.funded", json!({"amount":1000}));
    s.stream_balance(stream, Some(keep() + 1000));
}
/// The invoice or the refusal of request `n` of `STREAM`.
fn settled(s: &mut Seller, n: u64, method: &str) -> WalletCall {
    let status = if method == "invoice" { 1 } else { 3 };
    let admission = s.admit(request(n)).unwrap();
    let certificate = Some(certificate(STREAM, n, status));
    let found = s.finish(&admission, certificate, true).unwrap();
    let original = one(found.into_iter().filter(|c| c.method == method).collect());
    // Test the W1 list bytes for both completion classes. The signer check
    // has its own real-socket test and no call here reaches the network.
    crate::invoice_attempt(&[original], [0x37; 64]).unwrap()
}
/// The call `method` as the seller program builds it at `NOW`. The
/// wallet's `send` packs it.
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
            s.0.attested_for(&NONCE, report).unwrap();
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
            // These fixtures build several unrelated wallet methods in sequence.
            // Settle every preceding list before requesting the local close (P12).
            for n in [1, 2] {
                if s.0.request_pending(&STREAM, n) {
                    let status = if n == 1 { 1 } else { 3 };
                    event(
                        s,
                        BOOK,
                        "tee.request.closed",
                        closed(STREAM, n, status, if n == 1 { 16 } else { 0 }),
                    );
                }
            }
            let deal = s.0.deal(&STREAM).unwrap();
            deal.state().last_message = NOW - 1_201;
            one(calls(s.tick(), method, STREAM))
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
/// What ends the wait of a call that `to` refused with `status`: for want of
/// its storage rent the account that can pay (P7), else an event of `to`.
fn money_of(s: &mut Seller, to: [u8; 64], status: u64) {
    if matches!(status, FROZEN | INSUFFICIENT_BALANCE) {
        let paid = Funds::new(ACCOUNT_MINIMUM, Rent::default(), b"");
        assert!(s.0.account_funds(&to, &paid));
    } else if status == NOT_COVERED {
        event_of(s, to);
        assert!(again(s, 1).is_empty());
        event(s, to, "tee.stream.funded", json!({"amount":1000}));
    } else {
        event_of(s, to);
    }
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

/// S5, P16: a certificate goes before the handovers once its deal closes, because the buyer's money
/// returns only after it; the handovers go before every other call.
#[test]
fn s5_p16_only_a_certificate_of_a_closing_deal_goes_before_a_handover() {
    let mut s = ready();
    let calls = SIX.map(|method| built(&mut s, method));
    let ranks = |s: &Seller| calls.each_ref().map(|call| s.0.send_rank(call));
    assert_eq!(ranks(&s), [2, 2, 1, 2, 2, 2]);
    let asked = json!({"requested_at":NOW});
    event(&mut s, STREAM, "tee.stream.closing", asked);
    assert_eq!(ranks(&s), [2, 2, 1, 0, 0, 2]);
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
        ("refusal", tee_market_api::method::STREAM_INVOICE),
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
        if x.method == "invoice" {
            assert!(!s.0.flight_free(&x));
            wallet_sent(&mut s, SENT_MS);
        }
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
/// at or before the event's block time, and no other call. A block read before
/// a call was made shows that it was made later. A handover is named by its bytes.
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
            json!({"requested_at":NOW + 30}),
        ),
    ];
    for (index, (_, source, name, data)) in accepts.iter().enumerate() {
        for made_before in [true, false] {
            let mut s = ready();
            let x: Vec<_> = accepts.iter().map(|(m, ..)| built(&mut s, m)).collect();
            if !made_before {
                again(&mut s, 1);
            }
            for (nonce, call) in (SENT_MS..).zip(&x) {
                s.0.flight_sent(call, nonce);
            }
            event(&mut s, *source, name, data.clone());
            for (other, call) in x.iter().enumerate() {
                let ended = other == index && (made_before || call.method == "handover");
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
/// and waits for the next event of its contract `to`, of a frozen one for the
/// account that can pay; it goes out again at the first newer block after
/// that, once, and never after a timer of its own.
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
        if status != NOT_COVERED {
            // P7: an event does not show that the account can pay.
            event_of(&mut s, x.to);
        }
        assert!(again(&mut s, 280).is_empty(), "{method} {status}: no timer");
        money_of(&mut s, x.to, status);
        assert!(
            again(&mut s, 280).is_empty(),
            "{method} {status}: the same block"
        );
        let sent = again(&mut s, 281);
        assert_eq!(sends(&sent), [send(&x)], "{method} {status}");
        assert!(again(&mut s, 282).is_empty(), "{method} {status}: once");
    }
}

/// P7 "Send the refused call again only after the account can pay", P19 "for
/// full/frozen/not_covered wait for actual state/funding change": the book's
/// `tee.request.closed` of an earlier request comes from the deal's work
/// before the refusal, although the view holds it after the refusal, and
/// brings the deal no money. The call goes out once the deal has it.
#[test]
fn p7_a_closed_request_of_the_deal_does_not_end_the_wait_for_its_money() {
    for (method, status) in [
        ("invoice", FROZEN),
        ("invoice", NOT_COVERED),
        ("invoice", INSUFFICIENT_BALANCE),
        ("refusal", FROZEN),
        ("refusal", INSUFFICIENT_BALANCE),
        ("close", FROZEN),
        ("close", INSUFFICIENT_BALANCE),
    ] {
        let mut s = ready();
        let x = built(&mut s, method);
        executed(&mut s, &x, SENT_MS);
        failed(&mut s, &x, status);
        event(&mut s, BOOK, "tee.request.closed", closed(STREAM, 3, 1, 16));
        for at in [1, 2, 900] {
            let sent = again(&mut s, at);
            assert!(sent.is_empty(), "{method} {status}: sent again at {at} s");
        }
        money_of(&mut s, STREAM, status);
        let sent = again(&mut s, 901);
        assert_eq!(sends(&sent), [send(&x)], "{method} {status}");
        assert!(again(&mut s, 902).is_empty(), "{method} {status}: once");
    }
}

/// A refused call that waits for its contract's money does not go out again
/// without it, also not once its `expire_at` passed, which is 300 s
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
        money_of(&mut s, x.to, status);
        let sent = again(&mut s, 901);
        assert_eq!(sends(&sent), [send(&x)], "{method} {status}");
    }
}

/// P19: a frozen contract that a plain `receive` made active emits no event,
/// so the account state, read after each block, ends the wait: the call goes
/// out again once at the first newer block.
#[test]
fn p19_a_frozen_contract_is_followed_by_its_account_state() {
    for method in SIX {
        let mut s = ready();
        let x = built(&mut s, method);
        executed(&mut s, &x, SENT_MS);
        assert!(s.0.unpaid_accounts().is_empty(), "{method}");
        failed(&mut s, &x, FROZEN);
        assert_eq!(s.0.unpaid_accounts(), [x.to].into(), "{method}");
        let paid = Funds::new(ACCOUNT_MINIMUM, Rent::default(), b"");
        assert!(s.0.account_funds(&PARAMETERS, &paid));
        assert!(again(&mut s, 1).is_empty(), "{method}: another contract");
        assert!(s.0.account_funds(&x.to, &paid));
        assert!(s.0.unpaid_accounts().is_empty(), "{method}");
        assert!(again(&mut s, 1).is_empty(), "{method}: the same block");
        assert_eq!(sends(&again(&mut s, 2)), [send(&x)], "{method}");
        assert!(again(&mut s, 3).is_empty(), "{method}: once");
    }
    // Only an account without the money for its rent is read: a stream's money comes with an event.
    let mut s = ready();
    let x = built(&mut s, "invoice");
    executed(&mut s, &x, SENT_MS);
    failed(&mut s, &x, NOT_COVERED);
    assert!(s.0.unpaid_accounts().is_empty());
    let paid = Funds::new(ACCOUNT_MINIMUM, Rent::default(), b"");
    assert!(s.0.account_funds(&x.to, &paid));
    assert!(again(&mut s, 1).is_empty());
}

/// A definitive refusal waits for the buyer's transfer. The seller does
/// not spend another wallet's money to restore this Stream.
#[test]
fn p15_a_deal_that_owes_rent_waits_for_the_buyer_then_closes_once() {
    for (status, frozen) in [(INSUFFICIENT_BALANCE, false), (FROZEN, true)] {
        let mut s = ready();
        let x = built(&mut s, "close");
        executed(&mut s, &x, SENT_MS);
        failed(&mut s, &x, status);
        let rent = Rent {
            due: 83_320_919,
            frozen,
            ..Rent::default()
        };
        let low = Funds::new(0, rent, b"");
        assert_eq!(s.0.unpaid_accounts(), [x.to].into());
        assert_eq!(s.0.open_deals().values().sum::<u64>(), 0);
        for at in [1, 900, 86_400] {
            assert!(!s.0.account_funds(&x.to, &low));
            assert!(calls(s.tick(), "receive", x.to).is_empty());
            assert!(again(&mut s, at).is_empty());
        }
        let paid = Funds::new(ACCOUNT_MINIMUM, Rent::default(), b"");
        assert!(s.0.account_funds(&x.to, &paid));
        assert_eq!(s.0.open_deals().values().sum::<u64>(), 1);
        assert!(!ended_call(&s, &x));
        assert!(s.0.unpaid_accounts().is_empty());
        assert_eq!(sends(&again(&mut s, 86_401)), [send(&x)]);
        assert!(again(&mut s, 86_402).is_empty(), "once");
    }
}

/// P7, P19: the seller pays the rent of no contract but its Books and its deals.
#[test]
fn p7_a_verifier_that_owes_rent_is_not_paid() {
    let mut s = ready();
    let x = built(&mut s, "challenge");
    executed(&mut s, &x, SENT_MS);
    failed(&mut s, &x, FROZEN);
    let rent = Rent {
        due: 1_044,
        frozen: true,
        ..Rent::default()
    };
    assert!(!s.0.account_funds(&x.to, &Funds::new(0, rent, b"")));
    assert!(again(&mut s, 1).is_empty());
}

/// P7: the seller pays so only the Book of a model that it offers: a Book of another model, or of
/// one it offered before, gets nothing, also when it refused the withdrawal of an old offer.
#[test]
fn p7_the_book_of_a_model_that_is_not_offered_is_not_paid() {
    let mut s = ready();
    let withdraw = WalletCall {
        to: [0x24; 64],
        method: "withdraw".into(),
        body: json!({"provider":hex::encode(miner_key())}),
        value: 0,
    };
    executed(&mut s, &withdraw, SENT_MS);
    failed(&mut s, &withdraw, FROZEN);
    let owing = || {
        let rent = Rent {
            due: 1_044,
            frozen: true,
            ..Rent::default()
        };
        Funds::new(0, rent, b"")
    };
    assert!(!s.0.account_funds(&withdraw.to, &owing()));
    assert!(calls(s.tick(), "receive", withdraw.to).is_empty());
    let other = stream_address(BOOK, 0x68);
    let mut fields = deal_fields(other);
    fields["seller_wallet"] = json!(hex::encode([0x45; 64]));
    event(&mut s, BOOK, "tee.stream.deployed", pack(&fields));
    event(&mut s, BOOK, "tee.stream.rates", rates(&fields));
    event(&mut s, other, "tee.stream.funded", json!({"amount":1000}));
    assert!(!s.0.account_funds(&other, &owing()));
    assert!(calls(s.tick(), "receive", other).is_empty());
    // The Book of the offered model gets the same debt.
    assert!(!s.0.account_funds(&BOOK, &owing()));
    one(calls(s.tick(), "receive", BOOK));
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

/// S5, P15, P19: time alone ends `not_expired` of a close after the seller's silence: it goes out
/// again at the next block while it is due, and after a later message of the seller not before the
/// deal is silent again.
#[test]
fn p15_a_close_refused_as_early_goes_out_again_at_the_next_block() {
    let mut s = ready();
    let x = built(&mut s, "close");
    executed(&mut s, &x, SENT_MS);
    failed(&mut s, &x, NOT_EXPIRED);
    assert!(again(&mut s, 0).is_empty(), "the same block");
    assert_eq!(sends(&again(&mut s, 1)), [send(&x)]);
    // S5: a close that brought too little changed nothing and goes again as well.
    let mut poor = ready();
    let y = built(&mut poor, "close");
    executed(&mut poor, &y, NOW * 1000);
    failed(&mut poor, &y, NOT_COVERED);
    assert!(again(&mut poor, 0).is_empty(), "the same block");
    assert_eq!(sends(&again(&mut poor, 1)), [send(&y)]);
    assert!(s.call_allowed(&x));
    assert!(again(&mut s, 2).is_empty(), "once");

    let mut s = ready();
    let x = built(&mut s, "close");
    executed(&mut s, &x, SENT_MS);
    s.0.deal(&STREAM).unwrap().state().heard(NOW);
    failed(&mut s, &x, NOT_EXPIRED);
    again(&mut s, 1);
    assert!(!s.call_allowed(&x), "the seller was heard");
    again(&mut s, 1_200);
    assert!(calls(s.tick(), "close", STREAM).is_empty());
    again(&mut s, 1_201);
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

/// P7, G11: the opening funding of a Book without an account stays at its address, and the wallet
/// reports it with status 10. It was paid: a read that does not show it yet sends no second one,
/// and the read that shows it deploys the Book. A frozen account returned the money.
#[test]
fn p7_a_book_funding_without_an_account_is_not_paid_twice() {
    for (status, repeated) in [(10, false), (FROZEN, true)] {
        let mut s = ready();
        s.0.program().books_ready.remove(MODEL);
        let x = absent_book(&mut s);
        executed(&mut s, &x, SENT_MS);
        failed(&mut s, &x, status);
        let mut paid = Vec::new();
        for _ in 0..3 {
            s.0.book_step(MODEL, BookAccount::Absent, BOOK_FUNDING);
            paid.extend(calls(s.tick(), "receive", BOOK));
        }
        assert_eq!(!paid.is_empty(), repeated, "{status}");
        if !repeated {
            let held = BookAccount::Uninitialized {
                shell: BOOK_FUNDING,
            };
            assert_eq!(s.0.book_step(MODEL, held, BOOK_FUNDING), BookStep::Deploy);
        }
    }
}

/// P19, 3.1: while events are missing, the event of a later call does not show that an earlier one
/// never ran, for each call that sends money or a bill: its own event can be missing. Nothing goes
/// out twice. When the missing event comes, the call has run; when the chain shows that it never
/// ran, it goes out again.
#[test]
fn p19_a_call_that_can_be_in_missing_events_does_not_go_out_again() {
    for method in SIX {
        for ran in [true, false] {
            let mut s = ready();
            let x = built(&mut s, method);
            s.0.flight_sent(&x, SENT_MS);
            s.0.view_incomplete(true);
            wallet_sent(&mut s, SENT_MS + 1);
            assert!(again(&mut s, 1).is_empty(), "{method}: gap before expiry");
            assert_eq!(
                s.0.unresolved_calls(),
                [(SENT_MS, x.to)],
                "{method}: ask the chain"
            );
            assert!(again(&mut s, 400).is_empty(), "{method}: not known");
            s.0.view_incomplete(false);
            if ran {
                wallet_sent(&mut s, SENT_MS);
                assert!(again(&mut s, 401).is_empty(), "{method}: it ran");
            } else {
                s.0.never_ran(SENT_MS);
                let mut calls = again(&mut s, 401);
                calls.extend(again(&mut s, 402));
                calls.extend(again(&mut s, 403));
                assert_eq!(sends(&calls), [send(&x)], "{method}: once");
            }
        }
    }
}

/// P19, 3.1: events that every Block Manager lacks never come. After them the event of a later call
/// still does not show that an earlier one never ran: only the chain itself does.
#[test]
fn p19_a_call_that_can_be_in_lost_events_does_not_go_out_again() {
    for method in SIX {
        let mut s = ready();
        let x = built(&mut s, method);
        s.0.flight_sent(&x, SENT_MS);
        s.0.view_incomplete(true);
        s.0.view_incomplete(false);
        wallet_sent(&mut s, SENT_MS + 1);
        assert!(again(&mut s, 2).is_empty(), "{method}: not known");
        s.0.never_ran(SENT_MS);
        let mut calls = again(&mut s, 3);
        calls.extend(again(&mut s, 4));
        calls.extend(again(&mut s, 5));
        assert_eq!(sends(&calls), [send(&x)], "{method}: once");
    }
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
            let closing = json!({"requested_at":NOW + 30});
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
/// its own invoice and not the wait of the others, which the deal's money ends; the stream's end ends
/// them all.
#[test]
fn p19_a_refusal_of_an_invoice_concerns_only_the_one_with_its_nonce() {
    let mut s = ready();
    let x: Vec<_> = (1..=4).map(|n| settled(&mut s, n, "invoice")).collect();
    for (nonce, call) in (SENT_MS..).zip(&x) {
        assert!(s.0.flight_free(call));
        s.0.flight_sent(call, nonce);
        if nonce < SENT_MS + 3 {
            wallet_sent(&mut s, nonce);
        }
    }
    failed(&mut s, &x[0], FROZEN);
    assert_eq!(in_flight(&s, STREAM), 4);
    failed(&mut s, &x[2], FROZEN);
    assert!(again(&mut s, 1).is_empty());
    event(&mut s, BOOK, "tee.request.closed", closed(STREAM, 2, 1, 16));
    assert_eq!(in_flight(&s, STREAM), 3);
    assert!(again(&mut s, 2).is_empty(), "no money");
    money_of(&mut s, STREAM, FROZEN);
    let sent = again(&mut s, 3);
    assert_eq!(sends(&sent), [send(&x[0]), send(&x[2])]);
    let ended = json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET)});
    assert_eq!(in_flight(&s, STREAM), 1);
    event(&mut s, BOOK, "tee.stream.ended", ended);
    assert_eq!(in_flight(&s, STREAM), 0);
}

/// P9, P10: a request that runs when its deal ends keeps the deal, and with it the slot, until its
/// answer ends; the later bill is discarded, and the deal takes no other request.
#[test]
fn p10_an_ended_deal_goes_with_its_last_running_request() {
    let mut s = ready();
    let running = [1, 2].map(|n| s.0.admit(request(n), NOW, 0).unwrap());
    let ended = json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET)});
    event(&mut s, BOOK, "tee.stream.ended", ended);
    assert!(s.0.deal(&STREAM).is_some());
    assert_eq!(s.0.admit(request(3), NOW, 0).unwrap_err().status, 410);
    let paid = Some(certificate(STREAM, 1, 1));
    let bills = s.0.finish(&running[0], paid, true, None).unwrap();
    assert!(bills.is_empty());
    assert!(s.0.deal(&STREAM).is_some(), "the second one runs");
    s.0.unknown_result(&running[1]);
    assert!(s.0.deal(&STREAM).is_none());
    assert_eq!(s.0.records.load(SeqCst), 0);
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

/// The event that shows the outcome of `call`: its source, name and data.
fn outcome(call: &WalletCall) -> ([u8; 64], &'static str, Value) {
    let caller = hex::encode(SELLER_WALLET);
    match call.method.as_str() {
        "challenge" => {
            let nonce = hex::encode(NONCE);
            let data = json!({"caller":caller,"nonce":nonce,"expires_at":NOW + 40});
            (VERIFIER, "tee.challenge", data)
        }
        "verify" => (
            VERIFIER,
            "tee.verify.result",
            json!({"caller":caller,"code":0}),
        ),
        "handover" => (call.to, "tee.stream.handover", call.body.clone()),
        "invoice" if call.numbers() == [2] => {
            (BOOK, "tee.request.closed", closed(call.to, 2, 3, 0))
        }
        "invoice" => (BOOK, "tee.request.closed", closed(call.to, 1, 1, 16)),
        "refusal" => (BOOK, "tee.request.closed", closed(call.to, 2, 3, 0)),
        "close" => (call.to, "tee.stream.closing", json!({"ends_at":NOW + 30})),
        "receive" => {
            let model_hash = hex::encode(Sha256::digest(MODEL.as_bytes()));
            let data = json!({"model_hash":model_hash,"flags":0,"model_name":MODEL});
            (BOOK, "tee.book.created", data)
        }
        method => unreachable!("{method}"),
    }
}
/// `built`, and the `receive` that funds a book.
fn built_or_receive(s: &mut Seller, method: &str) -> WalletCall {
    if method != "receive" {
        return built(s, method);
    }
    s.0.program().books_ready.remove(MODEL);
    absent_book(s)
}

/// P13, P19: the guest clock, which numbers the calls, can be ahead of the block times or behind
/// them: the event of a call's outcome ends it all the same, also when it is read before the
/// call's `tee.wallet.sent`.
#[test]
fn p19_the_outcome_of_a_call_ends_it_with_the_guest_clock_off_the_block_times() {
    for sent_ms in [SENT_MS + 1_000, SENT_MS + 30_000, SENT_MS - 1_000] {
        for method in SIX.into_iter().chain(["receive"]) {
            for sent_first in [true, false] {
                let mut s = ready();
                let x = built_or_receive(&mut s, method);
                s.0.flight_sent(&x, sent_ms);
                if sent_first {
                    wallet_sent(&mut s, sent_ms);
                }
                let (source, name, data) = outcome(&x);
                event(&mut s, source, name, data);
                assert!(ended_call(&s, &x), "{method} {sent_ms} {sent_first}");
            }
        }
    }
}

/// P19: an event of an earlier call, read again, ends no later call, also one that a guest clock
/// behind the block times numbered, whether or not its `tee.wallet.sent` was read.
#[test]
fn p19_an_old_event_read_again_ends_no_later_call() {
    for method in SIX.into_iter().chain(["receive"]) {
        for ran in [false, true] {
            let mut s = ready();
            again(&mut s, 5);
            let x = built_or_receive(&mut s, method);
            s.0.flight_sent(&x, SENT_MS);
            if ran {
                let data = json!({"nonce":SENT_MS,"to":hex::encode(x.to),"value":"0"});
                event_at(&mut s, SELLER_WALLET, "tee.wallet.sent", data, NOW + 5);
            }
            let (source, name, mut data) = outcome(&x);
            // The number of the request, and the handover's own bytes, name these.
            match method {
                "invoice" | "refusal" => data = closed(STREAM, 9, 1, 16),
                "handover" => data["enc"] = json!(hex::encode([0x54; 32])),
                _ => {}
            }
            event(&mut s, source, name, data);
            assert!(!ended_call(&s, &x), "{method} {ran}");
        }
    }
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
    let error = s
        .observe(Event {
            chain_order: String::new(),
            id: b"bad".to_vec(),
            source: SELLER_WALLET,
            name: "tee.call.failed".into(),
            data,
            block_time: NOW,
        })
        .unwrap_err();
    assert_eq!(error.code, "malformed");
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

/// A done status or a defect ends the call, which does not go out again.
#[test]
fn p19_a_done_status_or_a_defect_ends_the_call() {
    for (method, statuses) in [
        ("handover", [CLOSED, 1404]),
        ("close", [CLOSED, UNAUTHORIZED]),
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
    money_of(&mut s, STREAM, FROZEN);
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

/// P16: a refused first handover that waits while its pair's route is lost is
/// not sent; the deal gets a new one once the route is usable again.
#[test]
fn p16_a_refused_handover_dropped_without_a_route_is_asked_for_again() {
    let mut s = ready();
    let x = built(&mut s, "handover");
    executed(&mut s, &x, SENT_MS);
    s.sent(&x);
    failed(&mut s, &x, FROZEN);
    money_of(&mut s, UNHANDED, FROZEN);
    let x = one(again(&mut s, 1));
    let usable = s.0.program().status.clone();
    let mut unqualified = usable.clone();
    unqualified["profiles"][PROVIDER]["probe"][MODEL]["ok"] = json!(false);
    s.update_status(unqualified).unwrap();
    assert!(!s.call_allowed(&x));
    s.dropped(&x);
    let asked = |s: &mut Seller| {
        s.tick()
            .iter()
            .filter(|a| matches!(a, Action::Handover { stream, .. } if *stream == UNHANDED))
            .count()
    };
    assert_eq!(asked(&mut s), 0);
    s.update_status(usable).unwrap();
    assert_eq!([asked(&mut s), asked(&mut s)], [1, 0]);
}

/// P16, P19: the handover of a start that the wallet executed hands the deal
/// over; its event ends it, also with the guest clock ahead of the block time,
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
    assert!(ended_call(&s, &x));
    assert!(again(&mut s, 302).is_empty());
    let asked = s
        .tick()
        .into_iter()
        .filter(|a| matches!(a, Action::Handover { stream, .. } if *stream == STREAM))
        .count();
    assert_eq!(asked, 0);
}

/// P19: a call without an outcome when the event view passes its
/// `expire_at` stays in flight, unresolved, whether or not its
/// `tee.wallet.sent` was read; P15: one more close goes out then.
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
    assert_eq!(calls(s.tick(), "close", STREAM).len(), 1);
    assert!(calls(s.tick(), "close", STREAM).is_empty());

    let mut s = ready();
    let x = built(&mut s, "close");
    executed(&mut s, &x, NOW * 1000);
    assert!(again(&mut s, 300).is_empty());
    assert!(calls(s.tick(), "close", STREAM).is_empty());
    assert!(again(&mut s, 301).is_empty());
    assert!(!ended_call(&s, &x), "unresolved, still in flight");
    assert_eq!(calls(s.tick(), "close", STREAM).len(), 1);
    assert!(calls(s.tick(), "close", STREAM).is_empty());
    assert!(again(&mut s, 900).is_empty(), "the other one can still run");

    // Its `tee.wallet.sent` is in the read whose block passes it.
    let mut s = ready();
    let x = built(&mut s, "close");
    s.0.flight_sent(&x, NOW * 1000);
    let sent = Event {
        chain_order: String::new(),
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
    let data = json!({"model_hash":model_hash,"flags":0,"model_name":MODEL});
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
            super::policy_tests::select(s, NOW - 1, false);
        }
        "admitted" => {
            let admitted = json!({"release_id":hex::encode([1u8;32]),"platform":"tdx",
                "measurements_sha256":hex::encode([0x81u8;32])});
            event(s, RELEASES, "tee.release.admitted", admitted);
        }
        _ => event(
            s,
            SELLER_WALLET,
            "tee.registration_v2",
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

/// P4, P19: the verifier can report a refusal in a block whose producer
/// is behind the producer of the wallet block.
#[test]
fn a_refused_verify_can_precede_its_wallet_send_in_block_time() {
    let mut s = ready();
    let x = built(&mut s, "verify");
    s.0.flight_sent(&x, SENT_MS);
    let data = json!({"nonce":SENT_MS,"to":hex::encode(VERIFIER),"value":"0"});
    event_at(&mut s, SELLER_WALLET, "tee.wallet.sent", data, NOW + 1);
    let result = json!({"caller":hex::encode(SELLER_WALLET),"code":MALFORMED});
    event(&mut s, VERIFIER, "tee.verify.result", result);
    assert!(ended_call(&s, &x));
    assert!(s.0.program().hold.is_some());
    assert!(!challenges(&mut s));
}

/// P4: a refusal read in the `verify`'s accept event holds P4 like a
/// `tee.call.failed`. What it waits for counts from when the `verify` was
/// built; the refusal of a `verify` of an earlier run, or one with an earlier
/// block time than the `verify`, holds nothing. The guest clock does not count (P13).
#[test]
fn p19_what_a_refused_verify_waits_for_counts_from_its_build() {
    let result = |s: &mut Seller, code: u64| {
        let data = json!({"caller":hex::encode(SELLER_WALLET),"code":code});
        event(s, VERIFIER, "tee.verify.result", data);
    };
    for sent_ms in [SENT_MS, SENT_MS + 1_000, SENT_MS + 30_000] {
        let mut s = ready();
        let x = built(&mut s, "verify");
        executed(&mut s, &x, sent_ms);
        result(&mut s, MALFORMED);
        assert!(s.0.program().hold.is_some(), "{sent_ms}");
        assert!(!challenges(&mut s), "{sent_ms}");
    }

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

    for later in [false, true] {
        let mut s = ready();
        let x = built(&mut s, "verify");
        if later {
            again(&mut s, 1);
            s.0.flight_sent(&x, SENT_MS);
            let data = json!({"nonce":SENT_MS,"to":hex::encode(VERIFIER),"value":"0"});
            event_at(&mut s, SELLER_WALLET, "tee.wallet.sent", data, NOW + 1);
        }
        result(&mut s, UNAUTHORIZED);
        assert!(s.0.program().hold.is_none(), "{later}");
        assert!(challenges(&mut s), "{later}");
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
/// `tee.registration`, P4 renews it at once, and the invoice waits for it. The
/// block times decide it, not the guest clock (P13).
#[test]
fn p19_not_active_of_an_invoice_made_after_the_registration_ends_it() {
    for (issued_at, sent_ms, after) in [
        (NOW + 1, SENT_MS, false),
        (NOW + 1, SENT_MS + 30_000, false),
        (NOW, SENT_MS, true),
        (NOW, SENT_MS - 1_000, true),
    ] {
        let mut s = ready();
        let x = built(&mut s, "invoice");
        let renewed = registration(issued_at, NOW + 86400);
        event(&mut s, SELLER_WALLET, "tee.registration_v2", renewed);
        executed(&mut s, &x, sent_ms);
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
        event(&mut s, SELLER_WALLET, "tee.registration_v2", renewed);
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
    old.0.record_nonce(&x, SENT_MS);
    let kept = old.take_state().unwrap();
    let mut s = ready();
    s.restore_state(&kept).unwrap();
    assert_eq!(in_flight(&s, STREAM), 1);
    assert_eq!(s.0.flight_nonce(&x), SENT_MS);
    let queued = std::mem::take(&mut *s.0.queued());
    assert!(calls(queued, "invoice", STREAM).is_empty(), "a new send");
    let silent = again(&mut s, 0);
    assert!(!silent.iter().any(|c| c.method == "invoice"), "{silent:?}");
    failed(&mut s, &x, FROZEN);
    money_of(&mut s, STREAM, FROZEN);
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
    let originals = calls(queued, "invoice", STREAM);
    assert_eq!(originals.len(), 1);
    let restored = crate::invoice_attempt(&originals, [0x37; 64]).unwrap();
    assert_eq!(send(&restored), send(&invoice));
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

#[path = "outcome_rule_tests.rs"]
mod rule_tests;

// W1, P12. An unknown external outcome prevents overtaking, but a wallet
// acceptance is enough to release the next nonce before Stream settlement.
#[test]
fn p12_disjoint_after_the_wallet_has_accepted_the_previous_nonce() {
    let mut s = ready();
    let a = settled(&mut s, 1, "invoice");
    let b = settled(&mut s, 2, "invoice");
    assert!(s.0.flight_free(&a));
    s.0.flight_sent(&a, SENT_MS);
    assert!(!s.0.flight_free(&b), "silence is not acceptance");
    wallet_sent(&mut s, SENT_MS);
    assert!(s.0.flight_free(&b));
    assert_eq!(in_flight(&s, STREAM), 1);
}

/// P12, P19. An accepted dispatch reservation must already own the complete
/// group before the event worker or a state writer can see the flight.
#[test]
fn p12_a_wallet_reservation_already_pins_the_signed_group() {
    let mut seller = ready();
    seller.0.program().status["sealed"] = json!(true);
    let list = built(&mut seller, "invoice");
    assert!(seller.0.begin_send(&list, SENT_MS, NOW, 0));
    let state = seller.take_state().unwrap();
    assert_eq!(state["unsent"][0]["nonce"], SENT_MS);
    assert_eq!(state["unsent"][0]["signed"], list.body["sig"]);
    assert!(!seller.0.begin_send(&list, SENT_MS + 1, NOW, 0));
    seller.0.flight_unsent(SENT_MS);
    assert!(seller.0.begin_send(&list, SENT_MS + 2, NOW, 0));
}

/// P1, P3, P19. The wallet recovery read can pass the book and stream
/// cursors. An older funding row cannot release a newer refusal.
#[test]
fn same_second_history_at_every_restart_and_handoff_cut() {
    let mut old = ready();
    let invoice = built(&mut old, "invoice");
    old.0.record_nonce(&invoice, SENT_MS);
    let sealed = old.take_state().unwrap();
    let row = |i: usize, source, name: &str, data| Event {
        chain_order: format!("{i:04x}"),
        id: (100 - i).to_be_bytes().to_vec(),
        source,
        name: name.into(),
        data,
        block_time: NOW,
    };
    let mut seed = 7u32;
    for _ in 0..8 {
        let mut draw = || {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            seed >> 16
        };
        let failure = 4 + draw() as usize % 10;
        let history: Vec<_> = (0..16)
            .map(|i| match i {
                0 => row(
                    i,
                    SELLER_WALLET,
                    "tee.wallet.sent",
                    json!({"nonce":SENT_MS,"to":hex::encode(STREAM),"value":"0"}),
                ),
                n if n == failure => row(
                    i,
                    SELLER_WALLET,
                    "tee.call.failed",
                    json!({"nonce":SENT_MS,"to":hex::encode(STREAM),"status":NOT_COVERED}),
                ),
                2 => row(i, BOOK, "tee.request.closed", closed(STREAM, 3, 1, 16)),
                _ if draw() % 5 == 0 => row(i, STREAM, "tee.stream.funded", json!({"amount":1000})),
                _ => row(i, STREAM, "tee.unused", json!({})),
            })
            .collect();
        let replay = |events: Vec<Event>| {
            let mut s = ready();
            s.restore_state(&sealed).unwrap();
            for e in events {
                s.observe(e).unwrap();
            }
            let flights = in_flight(&s, STREAM);
            let retry = again(&mut s, 1)
                .into_iter()
                .filter(|c| c.method == "invoice")
                .collect::<Vec<_>>();
            (flights, sends(&retry), s.take_state())
        };
        let full = replay(history.clone());
        for cut in 0..=history.len() {
            for handoff in [false, true] {
                let mut events = history[..cut].to_vec();
                if handoff {
                    events.reverse();
                }
                let mut ids = events.iter().map(|e| e.id.clone()).collect();
                let calls = history
                    .iter()
                    .filter(|e| e.source == SELLER_WALLET)
                    .cloned()
                    .collect();
                crate::transport::finish_history(&mut events, &mut ids, calls);
                events.extend(
                    history[cut..]
                        .iter()
                        .filter(|e| e.source != SELLER_WALLET)
                        .cloned(),
                );
                assert_eq!(
                    replay(events),
                    full,
                    "seed {seed}, cut {cut}, handoff {handoff}"
                );
            }
        }
    }
}

/// G8: a top-up that was refused, or that never ran, is made again by the same program; one whose
/// outcome is not known is not.
#[test]
fn g8_a_refused_top_up_is_made_again() {
    // The Book has a model, the other account is one such as the Boosts of the wallet.
    for to in [BOOK, [0x5e; 64]] {
        for outcome in ["defect", "never ran", "unknown"] {
            let mut s = ready();
            let payments = |s: &mut Seller| {
                s.0.restore_account(to, 5, 0);
                calls(s.tick(), "receive", to)
            };
            let first = one(payments(&mut s));
            s.0.flight_sent(&first, NOW * 1000);
            assert!(payments(&mut s).is_empty(), "{outcome}");
            let mut later = NOW + 1;
            if outcome == "defect" {
                event(
                    &mut s,
                    SELLER_WALLET,
                    "tee.call.failed",
                    json!({"nonce":NOW*1000,"to":hex::encode(to),"status":CLOSED}),
                );
            } else {
                later = crate::expire_at(NOW * 1000) + 1;
                again(&mut s, later - NOW);
                assert_eq!(s.0.unresolved_calls(), [(NOW * 1000, to)]);
                if outcome == "never ran" {
                    s.0.never_ran(NOW * 1000);
                }
            }
            again(&mut s, later + 1 - NOW);
            let again = payments(&mut s).len();
            assert_eq!(again, usize::from(outcome != "unknown"), "{outcome}");
        }
    }
}

/// P12, P19. Guest milliseconds are explicit. Recovery, a second completion
/// and a delayed wallet outcome must all preserve the first deadline.
#[test]
fn p12_original_deadline_across_restart_and_wallet_outcomes() {
    let finish = |s: &Seller, n, ms| {
        let admission = s.admit(request(n)).unwrap();
        s.finish_at(&admission, Some(certificate(STREAM, n, 1)), true, ms)
            .unwrap();
    };
    let start = NOW * 1000;
    let deadline = start + market()["invoice_s"].as_u64().unwrap() * 1000;
    for restart in [false, true] {
        let mut s = ready();
        s.0.program().status["sealed"] = json!(true);
        finish(&s, 2, start);
        finish(&s, 1, deadline - 1);
        if restart {
            let state = s.take_state().unwrap();
            s = ready();
            s.restore_state(&state).unwrap();
        }
        let due = |s: &Seller, at| {
            s.0.due_invoices(at, false)
                .iter()
                .map(|rows| crate::invoice_attempt(rows, [0x37; 64]).unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(s.0.drain_delay(deadline - 1), Some(1));
        assert!(due(&s, deadline - 1).is_empty());
        let first = one(due(&s, deadline));
        assert_eq!(first.numbers(), [2, 1]);
        assert!(s.0.begin_send(&first, deadline, NOW, 0));
        finish(&s, 3, deadline + 1);
        let next = deadline + 1 + (deadline - start);
        assert_eq!(s.0.drain_delay(next - 1), Some(1));
        assert!(due(&s, next - 1).is_empty());
        let second = one(due(&s, next));
        assert_eq!(second.numbers(), [3]);
        assert!(!s.0.flight_free(&second));
        wallet_sent(&mut s, deadline);
        assert!(s.0.flight_free(&second));
        assert!(s.0.begin_send(&second, next, NOW, 0));
        assert!(due(&s, next + 1).is_empty());
        s.0.flight_unsent(next);
        let retry = one(due(&s, next + 1));
        assert_eq!(retry.numbers(), [3]);
        assert!(s.0.begin_send(&retry, next + 1, NOW, 0));
        assert!(due(&s, next + 2).is_empty());
    }
}

#[test]
fn g8_a_short_book_restores_once_without_an_offer_or_refused_call() {
    let mut s = ready();
    let read = |s: &mut Seller, shell| {
        let funds = Funds {
            shell,
            held: 20,
            rent: Rent {
                due: 7,
                ..Rent::default()
            },
        };
        s.0.account_funds(&BOOK, &funds);
        calls(s.tick(), "receive", BOOK)
    };
    assert!(read(&mut s, ACCOUNT_MINIMUM + 27).is_empty());
    let payment = one(read(&mut s, 999_998_989));
    assert_eq!(payment.value, 1_000_001_038);
    assert!(read(&mut s, 999_998_989).is_empty());
}

/// P19: a call whose message was lost is asked about past its `expire_at` and, once the chain shows
/// that it never ran, goes out again at the next block as it was: once for each such loss, however
/// many follow each other. While nothing shows it, or once the call ran, none goes out.
#[test]
fn p19_a_lost_call_goes_out_again_after_each_proof_that_it_never_ran() {
    for method in SIX {
        for losses in 0..4 {
            let mut s = ready();
            let x = built(&mut s, method);
            let (mut nonce, mut at) = (SENT_MS, 1);
            for loss in 0..=losses {
                s.0.flight_sent(&x, nonce);
                assert!(again(&mut s, at).is_empty(), "{method} {loss}");
                assert!(s.0.unresolved_calls().is_empty(), "{method} {loss}");
                let ran = loss == losses;
                if ran {
                    wallet_sent(&mut s, nonce);
                }
                at = crate::expire_at(nonce) + 1 - NOW;
                assert!(again(&mut s, at).is_empty(), "{method} {loss}: silence");
                let asked = (!ran).then_some((nonce, x.to));
                assert_eq!(s.0.unresolved_calls(), Vec::from_iter(asked), "{method}");
                assert!(again(&mut s, at + 1).is_empty(), "{method}: silence");
                if ran {
                    break;
                }
                s.0.never_ran(nonce);
                assert!(s.0.unresolved_calls().is_empty(), "{method} {loss}");
                assert_eq!(sends(&again(&mut s, at + 2)), [send(&x)], "{method} {loss}");
                assert!(ended_call(&s, &x), "{method} {loss}");
                assert!(again(&mut s, at + 3).is_empty(), "{method} {loss}: once");
                at += 4;
                nonce = (NOW + at) * 1000;
            }
        }
    }
}

/// P4, P19: a lost `verify` whose challenge expired meanwhile does not go out again; the next
/// registration starts with a new `challenge`.
#[test]
fn p19_a_lost_verify_of_an_expired_challenge_gives_way_to_a_new_challenge() {
    let mut s = ready();
    let x = built(&mut s, "verify");
    assert!(s.call_allowed(&x));
    s.0.flight_sent(&x, SENT_MS);
    let past = crate::expire_at(SENT_MS) + 1 - NOW;
    again(&mut s, past);
    assert_eq!(s.0.unresolved_calls(), [(SENT_MS, VERIFIER)]);
    s.0.never_ran(SENT_MS);
    again(&mut s, past + 1);
    assert!(!s.call_allowed(&x));
    assert!(challenges(&mut s));
}

/// A bill sent at `SENT_MS`, and the state that a restart then restores.
fn sent_before_restart(method: &str) -> (WalletCall, Value) {
    let mut old = ready();
    old.0.program().status["sealed"] = json!(true);
    let x = built(&mut old, method);
    old.0.flight_sent(&x, SENT_MS);
    assert!(old.0.record_nonce(&x, SENT_MS));
    let kept = old.take_state().unwrap();
    (x, kept)
}

/// P19, 3.1: the event of a restored bill can be older than the event view, or missing. So the event
/// of a later call does not show that it never ran, only the chain's own answer does.
#[test]
fn p19_a_restored_bill_is_not_sent_again_after_a_later_call() {
    for method in ["invoice", "refusal"] {
        let (x, kept) = sent_before_restart(method);
        let mut s = ready();
        s.restore_state(&kept).unwrap();
        let resent = |s: &mut Seller, at| {
            let sent = again(s, at).into_iter().map(Action::Wallet).collect();
            sends(&calls(sent, &x.method, STREAM))
        };
        wallet_sent(&mut s, SENT_MS + 1);
        assert_eq!(s.0.unresolved_calls(), [(SENT_MS, STREAM)], "{method}");
        assert_eq!(resent(&mut s, 1), [], "{method}: not known");
        assert_eq!(resent(&mut s, 400), [], "{method}: not known");
        s.0.never_ran(SENT_MS);
        assert_eq!(resent(&mut s, 401), [send(&x)], "{method}");
        assert_eq!(resent(&mut s, 402), [], "{method}: once");
    }
}

/// M P10, P19: a restored certificate whose earlier send was lost goes out again with the same
/// body after the proof.
#[test]
fn p10_a_restored_record_whose_send_never_ran_goes_out_again() {
    let (x, kept) = sent_before_restart("invoice");
    let mut s = ready();
    s.restore_state(&kept).unwrap();
    let past = crate::expire_at(SENT_MS) + 1 - NOW;
    again(&mut s, past);
    assert_eq!(s.0.unresolved_calls(), [(SENT_MS, STREAM)]);
    s.0.never_ran(SENT_MS);
    let resent = calls(
        again(&mut s, past + 1)
            .into_iter()
            .map(Action::Wallet)
            .collect(),
        "invoice",
        STREAM,
    );
    assert_eq!(sends(&resent), [send(&x)]);
}

#[test]
fn g6_signed_invoice_budget_counts_both_receivers_and_the_external_body_once() {
    use tee_market_api::{wallet_send_fuel, FEE_UNIT, FUEL, WALLET_CALL_COST};
    let mut s = ready();
    let mut a = settled(&mut s, 1, "invoice");
    a.value = 90 * FEE_UNIT;
    let signed = a.funded_send().unwrap().0;
    let reserve = 14 * FEE_UNIT;
    assert_eq!(signed, a.send_body(reserve).unwrap());
    assert_eq!(
        a.invoice_budget().unwrap(),
        a.attached() + WALLET_CALL_COST - FUEL - 2 * FEE_UNIT
            + reserve
            + wallet_send_fuel(&signed[4..])
            + ACCOUNT_MINIMUM
    );
}

/// G6: a call that ran out of its receiver reserve goes out once, with the fixed amount.
#[test]
fn a_call_out_of_fuel_is_not_sent_again() {
    for method in ["invoice", "refusal", "close", "handover"] {
        let mut s = ready();
        let call = built(&mut s, method);
        let fuel = s.0.call_fuel(&call);
        executed(&mut s, &call, SENT_MS);
        failed(&mut s, &call, OUT_OF_FUEL);
        assert_eq!(s.0.call_fuel(&call), fuel);
        event_of(&mut s, call.to);
        for at in [1, 301, 1_000] {
            let sent = again(&mut s, at);
            assert!(
                sent.iter()
                    .all(|c| c.method != method || c.body != call.body),
                "{method}"
            );
        }
    }
}

/// G6, P4: the registration waits for a restart, as after any other defect of the release.
#[test]
fn a_registration_call_out_of_fuel_holds_the_registration() {
    for method in ["challenge", "verify"] {
        let mut s = ready();
        let call = built(&mut s, method);
        executed(&mut s, &call, SENT_MS);
        failed(&mut s, &call, OUT_OF_FUEL);
        assert!(!challenges(&mut s), "{method}");
    }
}

/// G6, P12: the rows of a bill that ran out of its reserve stay in the state. The other bills go on.
#[test]
fn p19_out_of_fuel_keeps_the_rows_of_the_failed_list_and_the_others_go_on() {
    let mut s = ready();
    let a = settled(&mut s, 1, "invoice");
    let b = settled(&mut s, 2, "invoice");
    executed(&mut s, &a, SENT_MS);
    executed(&mut s, &b, SENT_MS + 1);
    failed(&mut s, &a, OUT_OF_FUEL);
    assert!(again(&mut s, 1).is_empty());
    event(&mut s, BOOK, "tee.request.closed", closed(STREAM, 2, 1, 16));
    let c = settled(&mut s, 3, "invoice");
    executed(&mut s, &c, SENT_MS + 2);
    event(&mut s, BOOK, "tee.request.closed", closed(STREAM, 3, 1, 16));
    assert_eq!(in_flight(&s, STREAM), 1);
    assert!(again(&mut s, 2).is_empty());
    let deal = s.0.deal(&STREAM).unwrap();
    let kept: Vec<u64> = deal.state().unsent.keys().copied().collect();
    assert_eq!(kept, [1]);
}

#[test]
fn w1_running_invoices_precede_new_offers() {
    let mut s = ready();
    let invoice = settled(&mut s, 1, "invoice");
    let mut offer = invoice.clone();
    offer.method = "sell".into();
    assert!(s.0.send_rank(&invoice) < s.0.send_rank(&offer));
}

/// P19: both servers lack the bill for ten minutes. The later nonce
/// alone cannot replace it, and the recovered receipt settles it once.
#[test]
fn p19_the_bill_survives_ten_minutes_of_missing_events_without_restart() {
    for included in [true, false] {
        let mut seller = ready();
        let invoice = settled(&mut seller, 1, "invoice");
        seller.0.flight_sent(&invoice, SENT_MS);
        seller.0.view_incomplete(true);
        wallet_sent(&mut seller, SENT_MS + 1);
        for at in [1, 299, 300, 301, 600] {
            assert!(again(&mut seller, at).is_empty());
        }
        seller.0.view_incomplete(false);
        if included {
            wallet_sent(&mut seller, SENT_MS);
        } else {
            seller.0.never_ran(SENT_MS);
        }
        let due = again(&mut seller, 601);
        if included {
            assert!(due.is_empty());
        } else {
            assert_eq!(sends(&due), [send(&invoice)]);
            executed(&mut seller, &invoice, SENT_MS + 2);
        }
        event(
            &mut seller,
            BOOK,
            "tee.request.closed",
            closed(STREAM, 1, 1, 16),
        );
        assert!(ended_call(&seller, &invoice));
        assert!(again(&mut seller, 602).is_empty());
    }
}

/// G6, P10: a bill that an earlier run sent goes out once more, so a corrected release settles it.
#[test]
fn a_restored_invoice_out_of_fuel_is_sent_once_by_the_next_run() {
    let (invoice, kept) = sent_before_restart("invoice");
    let mut seller = ready();
    seller.restore_state(&kept).unwrap();
    wallet_sent(&mut seller, SENT_MS);
    let failure = json!({"to":hex::encode(STREAM),"nonce":SENT_MS,"status":OUT_OF_FUEL});
    for _ in 0..2 {
        event(
            &mut seller,
            SELLER_WALLET,
            "tee.call.failed",
            failure.clone(),
        );
    }
    assert_eq!(sends(&again(&mut seller, 1)), [send(&invoice)]);
    executed(&mut seller, &invoice, SENT_MS + 1);
    failed(&mut seller, &invoice, OUT_OF_FUEL);
    for at in [2, 302, 1_000] {
        assert!(again(&mut seller, at).is_empty());
    }
    let deal = seller.0.deal(&STREAM).unwrap();
    assert_eq!(deal.state().unsent.len(), 1);
}
