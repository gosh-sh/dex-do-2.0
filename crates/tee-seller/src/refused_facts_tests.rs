use super::*;

/// The statuses `bad_cert` and `bad_handover` (M §3.2).
const BAD_CERT: u64 = 1401;
const BAD_HANDOVER: u64 = 1404;

/// M P19: a genuine defect ends its call, which goes out no more, also after an event of its
/// contract, once its account can pay and after a day of newer blocks, while the same call refused
/// by a frozen contract does. The certificate stays kept until its request is closed.
#[test]
fn p19_a_bad_certificate_or_handover_is_never_sent_again() {
    for (method, defect) in [
        ("invoice", BAD_CERT),
        ("refusal", BAD_CERT),
        ("handover", BAD_HANDOVER),
    ] {
        for (status, goes_out) in [(defect, false), (FROZEN, true)] {
            let mut s = ready();
            let x = built(&mut s, method);
            executed(&mut s, &x, SENT_MS);
            failed(&mut s, &x, status);
            let mut sent = Vec::new();
            for at_s in [1, 400, 86_000] {
                event_of(&mut s, x.to);
                money_of(&mut s, x.to, FROZEN);
                sent.extend(again(&mut s, at_s));
            }
            let again = sends(&sent).contains(&send(&x));
            assert_eq!(again, goes_out, "{method} {status}");
            assert_eq!(s.0.kept_unsent(&x), method != "handover", "{method}");
        }
    }
}

/// M §3.1: a row whose fields have another form than its rule fixes is skipped; the rows before
/// and after it, read together with it, are applied.
#[test]
fn a_malformed_row_between_two_others_is_skipped_alone() {
    let s = ready();
    let deployed = |stream: [u8; 64]| pack(&deal_fields(stream));
    let (first, bad, last) = (0xa1, 0xa2, 0xa3);
    let stream = |byte: u8| stream_address(BOOK, byte);
    let mut malformed = deployed(stream(bad));
    malformed = match malformed {
        Value::Object(fields) => {
            let of_another_form = fields.into_iter().map(|(name, _)| (name, json!(1)));
            Value::Object(of_another_form.collect())
        }
        other => panic!("{other}"),
    };
    let row = |id: u8, data: Value| Event {
        chain_order: String::new(),
        id: vec![0xee, id],
        source: BOOK,
        name: "tee.stream.deployed".into(),
        data,
        block_time: NOW,
    };
    let events = vec![
        row(1, deployed(stream(first))),
        row(2, malformed),
        row(3, Value::Null),
        row(4, deployed(stream(last))),
    ];
    let ms = (NOW + 1) * 1000;
    s.1 .0.store(ms, SeqCst);
    s.0.apply_update(ms, events, &s.1).unwrap();
    let known = [first, bad, last].map(|byte| s.0.deal(&stream(byte)).is_some());
    assert_eq!(known, [true, false, true]);
}
