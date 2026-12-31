//! N2 to N4 and K4: each number at its bound and beyond it, the published tuning, and no upgrade.
use super::*;

fn set(name: &str, object: &str) -> Call {
    let method = match name {
        "market" => method::PARAMS_SET_MARKET,
        _ => method::PARAMS_SET_TUNING,
    };
    from(multisig(), method, &format!(r#"{{"{name}":{object}}}"#))
}

/// The event publishes exactly this object under its own name.
fn assert_published(e: &EventIntent, name: &str, object: &str) {
    assert_eq!(e.event_name, format!("tee.params.{name}"));
    assert_eq!(e.topics, [addr(me()).0.to_vec()]);
    assert_eq!(
        decode_event_fields(&e.fields_binary).unwrap(),
        [EventField {
            name: name.into(),
            value: EventValue::Data(object.as_bytes().to_vec()),
        }]
    );
}

/// N2: every number is taken at its bound and refused one beyond it.
#[test]
fn n2_each_number_is_taken_at_its_bound_and_refused_beyond_it() {
    let (s, _) = deployed();
    let market = core::str::from_utf8(START_MARKET).unwrap();
    let tuning = core::str::from_utf8(START_TUNING).unwrap();
    for (object, start, field, bound, beyond) in [
        ("market", market, r#""offer_lifetime_s":"#, "1", "0"),
        ("market", market, r#""invoice_s":"#, "1", "0"),
        ("market", market, r#""commission_bp":"#, "10000", "10001"),
        ("market", market, r#""referral_bp":"#, "10000", "10001"),
        (
            "market",
            market,
            r#""offer_lifetime_s":"#,
            "4294967295",
            "4294967296",
        ),
        (
            "market",
            market,
            r#""book_keep":"#,
            "18446744073709551615",
            "18446744073709551616",
        ),
        (
            "market",
            market,
            r#""top_up":"#,
            "18446744073709551615",
            "18446744073709551616",
        ),
        (
            "tuning",
            tuning,
            r#""recovery_share_percent":"#,
            "100",
            "101",
        ),
        ("tuning", tuning, r#""rank_window_s":"#, "1", "0"),
        (
            "tuning",
            tuning,
            r#""min_requests":"#,
            "4294967295",
            "4294967296",
        ),
        (
            "tuning",
            tuning,
            r#""ratio_percent":"#,
            "4294967295",
            "4294967296",
        ),
        (
            "tuning",
            tuning,
            r#""margin_points":"#,
            "4294967295",
            "4294967296",
        ),
    ] {
        let with = |number: &str| {
            let (before, after) = start.split_once(field).unwrap();
            let after = after.trim_start_matches(|c: char| c.is_ascii_digit());
            format!("{before}{field}{number}{after}")
        };
        let (after, out) = ok(&s, set(object, &with(bound)));
        assert_ne!(after, s, "{field}{bound}");
        assert_eq!(out.event_intents.len(), 1);
        assert_published(&out.event_intents[0], object, &with(bound));
        assert_eq!(
            refused(&s, set(object, &with(beyond))),
            status::MALFORMED,
            "{field}{beyond}"
        );
    }
}

/// N2, N4: init publishes the starting tuning of the canon and set_tuning the new one, whole.
#[test]
fn n4_init_and_set_tuning_publish_the_whole_tuning() {
    let (s, out) = deployed();
    assert_eq!(out.event_intents[0].kind, EventKind::External);
    assert_published(
        &out.event_intents[0],
        "tuning",
        r#"{"pause_threshold":{"margin_points":5,"min_requests":10,"ratio_percent":200},"rank_window_s":1800,"recovery_share_percent":5}"#,
    );
    let tuning = r#"{"pause_threshold":{"margin_points":7,"min_requests":11,"ratio_percent":300},"rank_window_s":60,"recovery_share_percent":9}"#;
    let (_, out) = ok(&s, set("tuning", tuning));
    assert!(out.outbound_intents.is_empty());
    assert_eq!(out.event_intents.len(), 1);
    assert_eq!(out.event_intents[0].kind, EventKind::External);
    assert_published(&out.event_intents[0], "tuning", tuning);
}

/// K4: nobody upgrades this contract, not even the multisig: the native upgrade call names no code.
#[test]
fn k4_no_caller_upgrades_the_parameters_contract() {
    let (s, _) = deployed();
    let body = [&b"ACUG"[..], &[0x31; 32], &[0x32; 32], &0u32.to_le_bytes()].concat();
    let wallet = avm(k1::wallet(&shared(), &[7; 32]));
    for who in [
        Caller::Internal(multisig()),
        Caller::Internal(wallet),
        Caller::External(DAPP),
    ] {
        let call = Call::new(me(), who, CODE_UPGRADE_METHOD_ID, body.clone(), NOW);
        assert_ne!(refused(&s, call), 0);
    }
}

/// G12: a field name is the name that its spelling decodes to: an escaped spelling keeps the place of the
/// name, and a second spelling of a name is that name twice.
#[test]
fn g12_an_escaped_name_keeps_its_identity_and_place() {
    let (s, _) = deployed();
    let market = core::str::from_utf8(START_MARKET).unwrap();
    // The backslash sorts before every letter: a comparison of the raw spellings would refuse this.
    let escaped = market.replace(r#""top_up""#, r#""\u0074op_up""#);
    let (after, _) = ok(&s, set("market", &escaped));
    assert_eq!(state(&after).2, state(&s).2);
    // And would take these.
    for bad in [
        market
            .replace(r#","top_up":0"#, "")
            .replace(r#"{"book_keep""#, r#"{"\u0074op_up":0,"book_keep""#),
        market.replace(r#""book_keep":0"#, r#""\u0062ook_keep":0,"book_keep":0"#),
    ] {
        assert_eq!(refused(&s, set("market", &bad)), status::MALFORMED, "{bad}");
    }
}

/// N5: white space between the tokens is accepted and not stored: the state and the event are those
/// of the compact text.
#[test]
fn n5_white_space_between_the_tokens_is_not_stored() {
    let (s, _) = deployed();
    for (name, compact) in [
        (
            "market",
            r#"{"book_keep":1,"commission_bp":2,"invoice_s":60,"offer_lifetime_s":9,"referral_bp":0,"top_up":3}"#,
        ),
        (
            "tuning",
            r#"{"pause_threshold":{"margin_points":6,"min_requests":12,"ratio_percent":201},"rank_window_s":1801,"recovery_share_percent":6}"#,
        ),
    ] {
        let mut spaced = compact.to_string();
        for token in ["{", "}", ":", ","] {
            spaced = spaced.replace(token, &format!(" \r\n\t{token}\n  "));
        }
        assert!(spaced.len() > compact.len() + 50);
        let (written, plain) = ok(&s, set(name, compact));
        let (after, out) = ok(&s, set(name, &spaced));
        assert_eq!(after, written);
        assert!(after
            .windows(compact.len())
            .any(|w| w == compact.as_bytes()));
        let [event] = &out.event_intents[..] else {
            panic!("one event: {out:?}")
        };
        assert_eq!(
            decode_event_fields(&event.fields_binary).unwrap(),
            [EventField {
                name: name.into(),
                value: EventValue::Data(compact.as_bytes().to_vec()),
            }]
        );
        assert_eq!(out.event_intents, plain.event_intents);
    }
}
