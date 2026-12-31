//! N2, N4: the exact members and number forms of the published values.
use super::*;

fn tuning(json: &str) -> Call {
    let body = format!(r#"{{"tuning":{json}}}"#);
    from(multisig(), method::PARAMS_SET_TUNING, &body)
}

/// N2: `tuning` has exactly its fields, and `pause_threshold` exactly its three, all unsigned
/// integers.
#[test]
fn every_tuning_field_is_required_and_an_unsigned_integer() {
    let (s, _) = deployed();
    let start = r#"{"pause_threshold":{"margin_points":5,"min_requests":10,"ratio_percent":200},"rank_window_s":1800,"recovery_share_percent":5}"#;
    assert_eq!(start.as_bytes(), START_TUNING);
    ok(&s, tuning(start));
    let mut bad = Vec::new();
    for (field, value) in [
        ("margin_points", "5"),
        ("min_requests", "10"),
        ("ratio_percent", "200"),
        ("rank_window_s", "1800"),
        ("recovery_share_percent", "5"),
    ] {
        let member = format!(r#""{field}":{value}"#);
        assert_eq!(start.matches(&member).count(), 1);
        for (from, to) in [
            (format!("{member},"), String::new()),
            (format!(",{member}"), String::new()),
        ] {
            let missing = start.replacen(&from, &to, 1);
            if missing != start && json::parse(missing.as_bytes()).is_some() {
                bad.push(missing);
            }
        }
        bad.push(start.replace(&member, &format!(r#""{field}":"{value}""#)));
        bad.push(start.replace(&member, &format!(r#""{field}":-{value}"#)));
    }
    let threshold =
        r#""pause_threshold":{"margin_points":5,"min_requests":10,"ratio_percent":200},"#;
    bad.push(start.replace(threshold, ""));
    bad.push(start.replace(r#""ratio_percent":200"#, r#""ratio_percent":200,"x":0"#));
    // One text without each of the six fields, two of another type for each number, one extra.
    assert!(bad.len() >= 6 + 10, "{bad:?}");
    for text in bad {
        assert_ne!(text, start);
        assert_eq!(refused(&s, tuning(&text)), status::MALFORMED, "{text}");
    }
}

/// N2: the numbers of `tuning` are u32: the largest is stored, the next is `malformed`.
#[test]
fn the_rank_window_is_u32() {
    let (s, _) = deployed();
    let start = core::str::from_utf8(START_TUNING).unwrap();
    let member = r#""rank_window_s":1800"#;
    {
        let (name, _) = member.split_once(':').unwrap();
        let with = |value: u64| start.replace(member, &format!("{name}:{value}"));
        let (stored, _) = ok(&s, tuning(&with(4_294_967_295)));
        assert_eq!(state(&stored).1, with(4_294_967_295).as_bytes());
        assert_eq!(refused(&s, tuning(&with(4_294_967_296))), status::MALFORMED);
    }
}

/// N4: `selected_code_id` too is exactly 32 bytes of lowercase hex.
#[test]
fn a_selected_code_id_is_exact_lowercase_hex() {
    let (s, _) = deployed();
    let call = |selected: &str| {
        let hash = "cd".repeat(32);
        let body = format!(r#"{{"code_hash":"{hash}","selected_code_id":{selected}}}"#);
        from(multisig(), method::PARAMS_SET_BOOK_CODE, &body)
    };
    let quoted = |text: String| format!(r#""{text}""#);
    ok(&s, call(&quoted("ab".repeat(32))));
    for bad in [
        quoted("AB".repeat(32)),
        quoted("ab".repeat(31)),
        quoted("ab".repeat(33)),
        "7".to_string(),
    ] {
        assert_eq!(refused(&s, call(&bad)), status::MALFORMED, "{bad}");
    }
}

/// N1: anyone tops up the parameters contract, and nothing else happens.
#[test]
fn a_stranger_tops_up_the_parameters() {
    let (s, _) = deployed();
    for who in [
        Caller::Internal(testing::at(7)),
        Caller::External([0x37; 32]),
    ] {
        let body = tee_market_api::RECEIVE_BODY.to_vec();
        let mut c = Call::new(me(), who, method::RECEIVE, body, NOW);
        c.value = vec![(2, 5_000)];
        c.balance = vec![(2, 5_000)];
        let (after, out) = ok(&s, c);
        assert_eq!(after, s);
        assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
    }
}

const NEW_TUNING: &str = r#"{"pause_threshold":{"margin_points":6,"min_requests":12,"ratio_percent":201},"rank_window_s":1801,"recovery_share_percent":6}"#;
const NEW_MARKET: &str = r#"{"book_keep":1,"commission_bp":51,"invoice_s":60,"offer_lifetime_s":20001,"referral_bp":3,"top_up":4}"#;

fn put(who: AccountAddress, name: &str, object: &str) -> Call {
    let method = match name {
        "market" => method::PARAMS_SET_MARKET,
        _ => method::PARAMS_SET_TUNING,
    };
    from(who, method, &format!(r#"{{"{name}":{object}}}"#))
}

/// The two JSON records as the state has them: the tuning, then the market.
fn records(s: &[u8]) -> (String, String) {
    let mut r = Reader::new(&s[2..]);
    let _: Shared = r.get().unwrap();
    let mut text = || String::from_utf8(r.get::<Vec<u8>>().unwrap()).unwrap();
    (text(), text())
}

fn published(e: &EventIntent, kind: EventKind, name: &str, object: &str) {
    assert_eq!((e.kind, e.event_name.as_str()), (kind, name));
    assert_eq!(e.topics, [addr(me()).0.to_vec()]);
    let field = name.strip_prefix("tee.params.").unwrap();
    let bytes = object.as_bytes().to_vec();
    assert_eq!(testing::fields(e), [(field.to_owned(), bytes)]);
}

#[test]
fn the_deploy_stores_and_publishes_both_starting_records() {
    let (s, out) = deployed();
    let tuning = r#"{"pause_threshold":{"margin_points":5,"min_requests":10,"ratio_percent":200},"rank_window_s":1800,"recovery_share_percent":5}"#;
    let market = r#"{"book_keep":0,"commission_bp":50,"invoice_s":60,"offer_lifetime_s":20000,"referral_bp":0,"top_up":0}"#;
    assert_eq!(records(&s), (tuning.into(), market.into()));
    assert_eq!(out.event_intents.len(), 2);
    let [first, second] = &out.event_intents[..] else {
        panic!()
    };
    published(first, EventKind::External, "tee.params.tuning", tuning);
    published(second, EventKind::Internal, "tee.params.market", market);
}

#[test]
fn each_call_of_the_multisig_replaces_its_own_record_alone() {
    let (mut s, _) = deployed();
    let old = records(&s);
    let shared = shared();
    let model = tee_market_api::ModelName::new(b"model").unwrap();
    let operator = AccountAddress {
        dapp_id: [8; 32],
        account_id: [8; 32],
    };
    let strangers = [
        avm(k1::book(&shared, &model, 0)),
        avm(k1::wallet(&shared, &[7; 32])),
        operator, // the multisig of a module operator
    ];
    for (name, new, kind, bad) in [
        (
            "tuning",
            NEW_TUNING,
            EventKind::External,
            (
                r#""recovery_share_percent":6"#,
                r#""recovery_share_percent":101"#,
            ),
        ),
        (
            "market",
            NEW_MARKET,
            EventKind::Internal,
            (r#""offer_lifetime_s":20001"#, r#""offer_lifetime_s":0"#),
        ),
    ] {
        let beyond = new.replace(bad.0, bad.1);
        assert_ne!(beyond, new);
        assert_eq!(refused(&s, put(multisig(), name, &beyond)), 1002);
        for who in strangers {
            assert_eq!(refused(&s, put(who, name, new)), 1001);
        }
        let (after, out) = ok(&s, put(multisig(), name, new));
        assert_eq!(out.event_intents.len(), 1);
        assert!(out.outbound_intents.is_empty());
        published(
            &out.event_intents[0],
            kind,
            &format!("tee.params.{name}"),
            new,
        );
        s = after;
        let market = if name == "market" { new } else { &old.1 };
        assert_eq!(records(&s), (NEW_TUNING.into(), market.into()));
    }
    let (_, _, values) = state(&s);
    assert_eq!(
        (values.offer_lifetime_s, values.top_up, values.referral_bp),
        (20001, 4, 3)
    );
    for who in strangers {
        let call = from(who, method::PARAMS_SET_BOOK_CODE, &book_code(1, 2));
        assert_eq!(refused(&s, call), 1001);
    }
    // No code of this contract is ever changed or locked, also not by the multisig (K4).
    let upgrade = [&b"ACUG"[..], &[0x31; 32], &[0x32; 32], &[0; 4]].concat();
    let upgrade = Call::new(
        me(),
        Caller::Internal(multisig()),
        CODE_UPGRADE_METHOD_ID,
        upgrade,
        NOW,
    );
    assert_eq!(refused(&s, upgrade), 1002);
    let lock = from(multisig(), tee_market_api::method::LOCK_CODE, "{}");
    assert_eq!(refused(&s, lock), 1002);
}

#[test]
fn one_changed_place_of_a_record_decides_and_the_largest_market_fits_its_event() {
    let (s, _) = deployed();
    let (tuning, market) = records(&s);
    let largest = r#"{"book_keep":18446744073709551615,"commission_bp":10000,"invoice_s":60,"offer_lifetime_s":4294967295,"referral_bp":10000,"top_up":18446744073709551615}"#;
    assert_eq!(largest.len(), 151);
    let (after, out) = ok(&s, put(multisig(), "market", largest));
    assert_eq!(records(&after).1, largest);
    assert!(testing::event_size(&out.event_intents[0]) <= 500);

    for (name, start, from, to, status) in [
        (
            "tuning",
            &tuning,
            r#""recovery_share_percent":5"#,
            r#""recovery_share_percent":0"#,
            0,
        ),
        (
            "tuning",
            &tuning,
            r#""rank_window_s":1800"#,
            r#""rank_window_s":1"#,
            0,
        ),
        (
            "tuning",
            &tuning,
            r#""rank_window_s":1800"#,
            r#""rank_window_s":0"#,
            1002,
        ),
        (
            "tuning",
            &tuning,
            r#""rank_window_s":1800"#,
            r#""rank_window_s":1.0"#,
            1002,
        ),
        (
            "tuning",
            &tuning,
            r#""rank_window_s":1800"#,
            r#""rank_window_s":1800,"rank_window_s":1800"#,
            1002,
        ),
        (
            "tuning",
            &tuning,
            r#""rank_window_s":1800"#,
            r#""rank_window_s":1.8e3"#,
            1002,
        ),
        (
            "tuning",
            &tuning,
            r#""rank_window_s":1800"#,
            r#""rank_window_s":01800"#,
            1002,
        ),
        (
            "tuning",
            &tuning,
            r#"{"margin_points":5,"min_requests":10,"ratio_percent":200}"#,
            "200",
            1002,
        ),
        (
            "tuning",
            &tuning,
            r#""margin_points":5,"min_requests":10"#,
            r#""min_requests":10,"margin_points":5"#,
            1002,
        ),
        (
            "market",
            &market,
            r#""offer_lifetime_s":20000"#,
            r#""offer_lifetime_s":20000.0"#,
            1002,
        ),
        (
            "market",
            &market,
            r#""offer_lifetime_s":20000"#,
            r#""offer_lifetime_s":2e4"#,
            1002,
        ),
        (
            "market",
            &market,
            r#""offer_lifetime_s":20000"#,
            r#""offer_lifetime_s":020000"#,
            1002,
        ),
        (
            "market",
            &market,
            r#""offer_lifetime_s":20000"#,
            r#""offer_lifetime_s":20000,"offer_lifetime_s":20000"#,
            1002,
        ),
        (
            "market",
            &market,
            r#""top_up":0"#,
            r#""top_up":0,"x":0"#,
            1002,
        ),
        (
            "market",
            &market,
            r#""book_keep":0,"commission_bp":50"#,
            r#""commission_bp":50,"book_keep":0"#,
            1002,
        ),
    ] {
        assert_eq!(start.matches(from).count(), 1, "{from}");
        let call = put(multisig(), name, &start.replace(from, to));
        if status == 0 {
            ok(&s, call);
        } else {
            assert_eq!(refused(&s, call), status, "{to}");
        }
    }
}

#[test]
fn the_book_code_event_has_two_raw_fields_and_each_wrong_digest_is_refused() {
    let (s, _) = deployed();
    let call = |hash: &str, selected: &str| {
        let body = format!(r#"{{"code_hash":"{hash}","selected_code_id":"{selected}"}}"#);
        from(multisig(), method::PARAMS_SET_BOOK_CODE, &body)
    };
    let (hash, selected) = ("cd".repeat(32), "0a".repeat(32));
    let (after, out) = ok(&s, call(&hash, &selected));
    assert_eq!(after, s);
    assert_eq!(out.event_intents.len(), 1);
    let e = &out.event_intents[0];
    assert_eq!(
        (e.kind, e.event_name.as_str()),
        (EventKind::Internal, "tee.params.book_code")
    );
    let digest = tee_market_api::blake3::hash(b"tee.params.book_code");
    assert_eq!(e.event_class.to_le_bytes(), digest[..8]);
    let emitter = k1::parameters(&shared());
    assert_eq!(e.topics, [emitter.0.to_vec()]);
    let expected = [("code_hash", 0xcd), ("selected_code_id", 0x0a)];
    let expected = expected.map(|(name, byte)| (name.to_owned(), vec![byte; 32]));
    assert_eq!(testing::fields(e), expected);
    for wrong in [
        "CD".repeat(32),
        hash[1..].into(),
        format!("{hash}c"),
        format!("0x{hash}"),
    ] {
        assert_eq!(refused(&s, call(&wrong, &selected)), 1002, "{wrong}");
        assert_eq!(refused(&s, call(&hash, &wrong)), 1002, "{wrong}");
    }
    for body in [
        format!(r#"{{"code_hash":"{hash}"}}"#),
        format!(r#"{{"selected_code_id":"{selected}"}}"#),
        format!(r#"{{"code_hash":"{hash}","selected_code_id":"{selected}","x":0}}"#),
    ] {
        let call = from(multisig(), method::PARAMS_SET_BOOK_CODE, &body);
        assert_eq!(refused(&s, call), 1002, "{body}");
    }
}

#[test]
fn the_referral_changes_in_one_internal_market_record_and_never_wraps_at_the_cap() {
    let (mut current, init) = deployed();
    let mut previous = records(&current).1;
    assert_market_ring_event(&init.event_intents[1], previous.as_bytes());
    for bp in [100, 200, 1_000, 2_000, 0, 10_000, 10_001] {
        let label = r#""referral_bp":"#;
        let start = previous.find(label).unwrap() + label.len();
        let end = start + previous[start..].find(',').unwrap();
        let mut next = previous.clone();
        next.replace_range(start..end, &bp.to_string());
        assert_ne!(next, previous);
        let write = put(multisig(), "market", &next);
        if bp == 10_001 {
            assert_eq!(refused(&current, write), 1002);
            assert_eq!(records(&current).1, previous);
        } else {
            let (after, out) = ok(&current, write);
            assert_eq!(records(&after).1, next);
            assert_eq!(state(&after).2.referral_bp, bp);
            let [published] = &out.event_intents[..] else {
                panic!("one record")
            };
            assert_market_ring_event(published, next.as_bytes());
            assert!(out.outbound_intents.is_empty());
            previous = next;
            current = after;
        }
    }
}

#[test]
fn the_first_market_and_its_successor_bind_the_class_to_the_whole_network_account() {
    let (state, out) = deployed();
    let before = records(&state).1;
    let revised = before.replace(r#""referral_bp":0"#, r#""referral_bp":200"#);
    let initial = before.replace(r#""referral_bp":0"#, r#""referral_bp":100"#);
    let (first, begin) = ok(&state, put(multisig(), "market", &initial));
    let (_, changed) = ok(&first, put(multisig(), "market", &revised));
    for (record, data) in [
        (&out.event_intents[1], before),
        (&begin.event_intents[0], initial),
        (&changed.event_intents[0], revised),
    ] {
        assert_eq!(record.event_class, 0x0fdd0f8eb92c016d);
        assert_market_ring_event(record, data.as_bytes());
    }
}

#[test]
fn refused_updates_preserve_the_last_two_published_records() {
    let (initial, _) = deployed();
    let (tuning, market) = records(&initial);
    for (name, value, kind, expected) in [
        (
            "tuning",
            NEW_TUNING,
            EventKind::External,
            (NEW_TUNING.to_owned(), market.clone()),
        ),
        (
            "market",
            NEW_MARKET,
            EventKind::Internal,
            (tuning.clone(), NEW_MARKET.to_owned()),
        ),
    ] {
        let (stored, out) = ok(&initial, put(multisig(), name, value));
        assert_eq!(records(&stored), expected);
        let [event] = &out.event_intents[..] else {
            panic!("one update")
        };
        published(event, kind, &format!("tee.params.{name}"), value);
        let later = if name == "market" {
            NEW_MARKET.replace("20001", "20002")
        } else {
            NEW_TUNING.replace("1801", "1802")
        };
        assert_ne!(later, value);
        assert_eq!(refused(&stored, put(testing::at(7), name, &later)), 1001);
        assert_eq!(records(&stored), expected);
        let spaced = value.replace(
            ':', " 	:
 ",
        );
        let (again, out) = ok(&initial, put(multisig(), name, &spaced));
        assert_eq!(again, stored);
        assert_eq!(out.event_intents.len(), 1);
        published(
            &out.event_intents[0],
            kind,
            &format!("tee.params.{name}"),
            value,
        );
    }
}
