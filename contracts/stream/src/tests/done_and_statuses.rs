//! What a done deal, a certificate of another status, a signature of another length and a failed
//! receiver leave unchanged.
use super::*;

fn handed_over_and_done(ends_at: u32) -> Vec<u8> {
    let mut s = deal(&open());
    assert!(s.handover_sent);
    s.done = true;
    s.ends_at = ends_at.into();
    raw(s)
}

fn answer(n: u64, time: u32) -> Call {
    let body = invoice(n, cert(n, cert_status::ANSWER, 600, 200, 90));
    from(seller_at(), method::STREAM_INVOICE, body, time)
}

/// S2, S5: a done deal takes no invoice, neither before its close-request time nor after its own final
/// close, though the number is unused and the money is there.
#[test]
fn a_done_deal_settles_no_unused_number() {
    let ends_at = NOW + 100;
    for time in [NOW, ends_at] {
        let done = handed_over_and_done(ends_at);
        assert_eq!(refused(&done, answer(1, time)), 1006);
    }
    let mut closing = deal(&open());
    closing.ends_at = ends_at.into();
    let closing = raw(closing);
    ok(&closing, answer(1, ends_at));
    let last = from(at(STRANGER), method::STREAM_CLOSE, Vec::new(), NOW + 1_201);
    let closed = ok(&closing, last).0;
    assert!(deal(&closed).done && !deal(&closed).is_closed(1));
    assert_eq!(refused(&closed, answer(1, NOW + 1_202)), 1006);
}

/// S2: an invoice needs a certificate of status 1 or 6; every other status is `bad_cert`.
#[test]
fn an_invoice_takes_only_the_two_paid_statuses() {
    for status in 0..=u8::MAX {
        let body = invoice(1, cert(1, status, 600, 200, 90));
        let call = from(seller_at(), method::STREAM_INVOICE, body, NOW);
        if status == 1 || status == 6 {
            assert!(deal(&ok(&open(), call).0).is_closed(1));
        } else {
            assert_eq!(refused(&open(), call), 1401, "status {status}");
        }
    }
}

/// S6: `miner_sig` has 64 bytes; one byte less or more is `malformed`.
#[test]
fn a_handover_signature_has_64_bytes() {
    let mut waiting = deal(&open());
    waiting.handover_sent = false;
    let waiting = raw(waiting);
    let domain = b"tee-market/v1/handover\0";
    let body = handover_body(a(STREAM), domain, &[7; 32], &[8; 16], &miner());
    let json = String::from_utf8(body[4..].to_vec()).unwrap();
    let send = |json: &str| {
        let body = common::abi_bytes(json.as_bytes());
        from(seller_at(), method::STREAM_HANDOVER, body, NOW)
    };
    let (head, sig) = json.split_once(r#""miner_sig":""#).unwrap();
    let sig = &sig[..128];
    let with = |sig: &str| format!(r#"{head}"miner_sig":"{sig}"}}"#);
    assert_eq!(with(sig), json);
    ok(&waiting, send(&json));
    for wrong in [sig[2..].to_string(), format!("{sig}00")] {
        assert_eq!(refused(&waiting, send(&with(&wrong))), 1002);
    }
}

/// S3, S5, Sandbox X7.2: a receiver that fails to take its money or its report undoes nothing. The
/// invoice and the final close stay committed, and no payment or report is sent again.
#[test]
fn a_failed_receiver_undoes_neither_an_invoice_nor_a_close() {
    let failed = |state: &[u8], sent: &OutboundIntent| {
        for status_code in [1001, 1002, 1005, 1006, 1007] {
            let mut c = from(sent.destination, sent.method_id, Vec::new(), NOW + 20);
            c.callback = Some(CallbackHeader {
                cause_msg_hash: [1; 32],
                cause_address: at(STREAM),
                status_code,
            });
            let returned = sent.extra.iter().map(|x| (x.currency_id, x.amount));
            c.value = returned.collect();
            let (same, out) = ok(state, c);
            assert_eq!(same, state);
            assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
        }
    };
    let (settled, out) = ok(&covered_open(), answer(1, NOW));
    let sent: Vec<_> = out.outbound_intents.iter().map(|o| o.method_id).collect();
    assert_eq!(sent, [method::RECEIVE, method::MARKET_CLOSED]);
    assert!(deal(&settled).is_closed(1));
    for sent in &out.outbound_intents {
        failed(&settled, sent);
    }
    let mut closing = deal(&settled);
    closing.ends_at = NOW.into();
    let last = from(at(STRANGER), method::STREAM_CLOSE, Vec::new(), NOW + 1_201);
    let (closed, out) = ok(&raw(closing), last);
    assert!(deal(&closed).done);
    assert!(out
        .outbound_intents
        .iter()
        .any(|o| o.destination == buyer_at() && o.method_id == method::RECEIVE));
    for sent in &out.outbound_intents {
        failed(&closed, sent);
    }
}
