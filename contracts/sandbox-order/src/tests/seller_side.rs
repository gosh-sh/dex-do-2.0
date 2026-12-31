//! What the selected seller's wallet cannot do to the customer's order, and the exact body of the
//! call that it makes.

use super::*;

/// GOSH Sandbox §5 `sandbox.close`: before the paid end neither the selected seller's wallet nor
/// that of its parent ends the order, PENDING or ACTIVE; the refusal pays and emits nothing.
#[test]
fn the_seller_cannot_close_before_the_paid_end() {
    let refused = |order, s: &[u8], seed, time| {
        let out = close(order, s, wallet(seed), time);
        assert_eq!(out.status_code, status::UNAUTHORIZED);
        assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
    };
    let (order, s) = created();
    refused(order, &s, SELLER, T0 + 1);
    let (order, s, c) = delivered();
    let end = T0 + 10 + 3_600;
    refused(order, &s, c.seller, end - 1);
    refused(order, &s, c.parent, end - 1);
    assert_eq!(close(order, &s, wallet(c.seller), end).status_code, 0);
}

/// Extensions X12: `sandbox.rekey{delivery,record,signature,session}` has exactly these members.
#[test]
fn the_rekey_body_has_exactly_its_four_members() {
    let (order, s, c) = delivered();
    let opening = c.opening(order);
    let (record, session, body) = successor(&c, order, 1, sha256(&opening), 0x51);
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    let signature: String = sk(30)
        .sign(&record.sha256())
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let four = [
        format!("\"delivery\":{}", text(opening)),
        format!("\"record\":{}", text(record.to_canonical())),
        format!("\"session\":{}", text(session.to_canonical())),
        format!("\"signature\":\"{signature}\""),
    ];
    let written =
        |members: &[String]| common::abi_bytes(format!("{{{}}}", members.join(",")).as_bytes());
    assert_eq!(written(&four), body);
    let status = |body| rekey_call(order, &s, wallet(c.seller), body, T0 + 20).status_code;
    let more = [&four[..], &["\"zz\":\"1\"".into()]].concat();
    assert_eq!(status(written(&more)), status::MALFORMED);
    for n in 0..4 {
        let mut other = four.to_vec();
        other.insert(n, four[n].clone());
        assert_eq!(status(written(&other)), status::MALFORMED);
        other.drain(n..n + 2);
        assert_eq!(status(written(&other)), status::MALFORMED);
    }
    assert_eq!(status(body), 0);
}
