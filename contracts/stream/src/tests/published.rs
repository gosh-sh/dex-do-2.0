//! M §3.1, S9 and Sandbox X11.1: the values of the stream's own events, what a handover keeps, and the
//! tag of the extended state.
use super::*;

#[test]
fn a_top_up_publishes_no_field_and_changes_no_accounting() {
    let s = open();
    let mut c = from(
        at(STRANGER),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        NOW + 10,
    );
    c.value = vec![(2, 7)];
    let (after, out) = ok(&s, c);
    assert_eq!(after, s);
    assert!(out.outbound_intents.is_empty());
    let [e] = &out.event_intents[..] else {
        panic!("one event")
    };
    assert_eq!(e.event_name, "tee.stream.topped_up");
    assert_eq!(e.topics, [a(STREAM).0.to_vec()]);
    assert!(testing::fields(e).is_empty());
}

/// S5: a reader learns only the close-request timestamp from the event.
#[test]
fn the_start_of_closing_publishes_only_its_timestamp() {
    let (closing, out) = ok(
        &open(),
        from(buyer_at(), method::STREAM_CLOSE, Vec::new(), NOW + 10),
    );
    let requested_at = u64::from(NOW) + 10;
    let state = deal(&closing);
    assert_eq!(state.ends_at, requested_at);
    assert_eq!(state.last_activity, u64::from(NOW));
    let [e] = &out.event_intents[..] else {
        panic!("one event")
    };
    assert_eq!(e.event_name, "tee.stream.closing");
    assert_eq!(
        testing::fields(e),
        [(
            "requested_at".to_string(),
            requested_at.to_le_bytes().to_vec()
        )]
    );
}

/// S9: the endpoint lives in the event only: a handover, the first or a later one, stores none of its
/// fields; both refresh seller activity and the first sets its flag.
#[test]
fn a_handover_stores_none_of_its_fields() {
    let mut before = deal(&open());
    before.handover_sent = false;
    let s = raw(before.clone());
    let handover = |enc: u8, ciphertext: u8| {
        handover_body(
            a(STREAM),
            b"tee-market/v1/handover\0",
            &[enc; 32],
            &[ciphertext; 130],
            &miner(),
        )
    };
    let (first, _) = ok(
        &s,
        from(
            seller_at(),
            method::STREAM_HANDOVER,
            handover(0xe1, 0xc1),
            NOW,
        ),
    );
    let expected = StreamState {
        handover_sent: true,
        ..before
    };
    assert_eq!(first, raw(expected));
    let (second, out) = ok(
        &first,
        from(
            seller_at(),
            method::STREAM_HANDOVER,
            handover(0xe2, 0xc2),
            NOW + 1,
        ),
    );
    let mut expected = deal(&first);
    expected.last_activity = u64::from(NOW + 1);
    assert_eq!(second, raw(expected));
    assert!(testing::fields(&out.event_intents[0]).contains(&("enc".into(), vec![0xe2; 32])));
}

/// X11.1: the state names its extension by `version = 1` and a mask behind the ordinary fields. Another
/// tag, a cut or a longer extension is no state of a deal.
#[test]
fn x11_a_state_with_another_extension_tag_is_malformed() {
    let receive = |state: &[u8]| {
        let c = from(
            at(STRANGER),
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            NOW,
        );
        call(state, c).status_code
    };
    let (ordinary, covered) = (open(), covered_open());
    let tag = ordinary.len();
    assert_eq!(covered[..tag], ordinary[..]);
    assert_eq!(covered[tag..tag + 2], [1, 2]);
    assert_eq!((receive(&ordinary), receive(&covered)), (0, 0));
    // An unknown bit is refused also beside the bit of the fields that follow.
    let unknown = [4, 16, 32, 64, 128].map(|bit| [1, 2 | bit]);
    for other in [[0, 2], [2, 2], [1, 0], [1, 1]].into_iter().chain(unknown) {
        let mut state = covered.clone();
        state[tag..tag + 2].copy_from_slice(&other);
        assert_eq!(receive(&state), status::MALFORMED, "{other:?}");
    }
    assert_eq!(receive(&covered[..covered.len() - 1]), status::MALFORMED);
    // Nor is a mask without a bit and without a field behind it an extension.
    for (state, more) in [
        (&covered, vec![0]),
        (&ordinary, vec![0]),
        (&ordinary, vec![1, 0]),
    ] {
        let longer = [&state[..], &more[..]].concat();
        assert_eq!(receive(&longer), status::MALFORMED, "{more:?}");
    }
}
