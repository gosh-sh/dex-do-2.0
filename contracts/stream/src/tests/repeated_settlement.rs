//! A settled request is not settled again.
use super::*;

/// S2, S3: the number of a paid request is used up. Its invoice a second time, another invoice of
/// the same number and a refusal of it pay nobody and report nothing to the Book.
#[test]
fn a_settled_request_is_paid_and_reported_once() {
    let paid = |output| {
        let body = invoice_args(1, cert(1, cert_status::ANSWER, 600, 200, output), u64::MAX);
        from(seller_at(), method::STREAM_INVOICE, body.to_body(), NOW)
    };
    let (state, out) = ok(&covered_open(), paid(90));
    let sent: Vec<_> = out.outbound_intents.iter().map(|o| o.method_id).collect();
    assert_eq!(sent, [method::RECEIVE, method::MARKET_CLOSED]);
    assert_eq!(refused(&state, paid(90)), status::CLOSED);
    assert_eq!(refused(&state, paid(91)), status::CLOSED);
    {
        let who = buyer_at();
        let body = refusal(1, cert(1, cert_status::REFUSED, 0, 0, 0));
        let c = from(who, method::STREAM_REFUSAL, body, NOW);
        assert_eq!(refused(&state, c), status::CLOSED);
    }
}
