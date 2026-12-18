use super::*;
use common::avm;
use common::testing::{self, envelope, multisig, shared, Call, DAPP};
use tee_market_api::{k1, status};

const NOW: u32 = 1_000;

fn me() -> AccountAddress {
    avm(k1::parameters(&shared()))
}

fn deployed() -> (Vec<u8>, MessageOutput) {
    let s = shared();
    let out = testing::init::<Parameters>(Call::new(
        me(),
        Caller::Internal(multisig()),
        0xd3,
        envelope(
            s.ids.packages.parameters,
            s.gosh,
            k1::PARAMETERS_SALT,
            &k1::shared_init(&s),
        ),
        NOW,
    ));
    (testing::state(&out), out)
}

/// N2: the stored shared identity, tuning and market.
fn state(s: &[u8]) -> (Shared, Vec<u8>, MarketValues) {
    assert_eq!(&s[..2], &[ROLE_PARAMETERS, STATE_VERSION]);
    let mut r = Reader::new(&s[2..]);
    let shared: Shared = r.get().unwrap();
    let tuning: Vec<u8> = r.get().unwrap();
    let _market_json: Vec<u8> = r.get().unwrap();
    let market: MarketValues = r.get().unwrap();
    assert!(r.is_empty());
    (shared, tuning, market)
}

fn body(json: &str) -> Vec<u8> {
    k1::abi_bytes(json.as_bytes())
}

fn from(who: AccountAddress, method: u64, json: &str) -> Call {
    let mut c = Call::new(me(), Caller::Internal(who), method, body(json), NOW);
    c.value = vec![(2, tee_market_api::BOOK_START)];
    c.balance = vec![(2, tee_market_api::BOOK_START)];
    c
}

fn book_code(selected: u8, hash: u8) -> String {
    format!(
        r#"{{"code_hash":"{}","selected_code_id":"{}"}}"#,
        format!("{hash:02x}").repeat(32),
        format!("{selected:02x}").repeat(32)
    )
}

fn ok(s: &[u8], c: Call) -> (Vec<u8>, MessageOutput) {
    let out = testing::call::<Parameters>(s, c);
    assert_eq!(out.status_code, 0);
    (testing::state(&out), out)
}

fn refused(s: &[u8], c: Call) -> u32 {
    let out = testing::call::<Parameters>(s, c);
    assert!(
        out.state_update.is_none()
            && out.outbound_intents.is_empty()
            && out.event_intents.is_empty()
            && out.callback_intents.is_empty()
            && out.callback_result_body.is_empty()
            && out.code_upgrade_intent.is_none()
    );
    out.status_code
}

fn method_id(name: &str) -> u64 {
    u64::from_le_bytes(
        tee_market_api::blake3::hash(name.as_bytes())[..8]
            .try_into()
            .unwrap(),
    )
}

#[test]
fn receive_requires_one_framed_empty_json_object() {
    let (s, _) = deployed();
    for body in [
        Vec::new(),
        b"{}".to_vec(),
        common::abi_bytes(&[]),
        common::abi_bytes(b"[]"),
        common::abi_bytes(br#"{"x":0}"#),
        [tee_market_api::RECEIVE_BODY.as_slice(), &[0]].concat(),
    ] {
        assert_eq!(
            refused(
                &s,
                Call::new(me(), Caller::External([7; 32]), method::RECEIVE, body, NOW)
            ),
            status::MALFORMED
        );
    }
}

#[test]
fn init_sets_the_starting_values_of_section_6() {
    let (s, out) = deployed();
    let (stored, tuning, market) = state(&s);
    assert_eq!(
        market,
        MarketValues {
            offer_lifetime_s: 300,
            closing_s: 1_200,
            stream_idle_s: 3_600,
            book_keep: 0,
            top_up: 0,
            commission_bp: 50,
            referral_bp: 0
        }
    );
    assert_eq!(tuning, START_TUNING);
    let names: Vec<_> = out
        .event_intents
        .iter()
        .map(|e| e.event_name.as_str())
        .collect();
    assert_eq!(names, [event::PARAMS_TUNING, event::PARAMS_MARKET]);
    assert_eq!(out.event_intents[0].kind, EventKind::External);
    assert_market_ring_event(&out.event_intents[1], START_MARKET);
    assert_eq!(stored, shared());
}

#[test]
fn only_the_multisig_changes_values_or_approves_book_code() {
    let (s, _) = deployed();
    let stranger = testing::at(7);
    let market = core::str::from_utf8(START_MARKET).unwrap();
    let tuning = core::str::from_utf8(START_TUNING).unwrap();
    for (m, j) in [
        (
            method::PARAMS_SET_MARKET,
            format!(r#"{{"market":{market}}}"#),
        ),
        (
            method::PARAMS_SET_TUNING,
            format!(r#"{{"tuning":{tuning}}}"#),
        ),
        (method::PARAMS_SET_BOOK_CODE, book_code(1, 2)),
    ] {
        assert_eq!(refused(&s, from(stranger, m, &j)), status::UNAUTHORIZED);
        let wallet = avm(k1::wallet(&shared(), &[7; 32]));
        assert_eq!(refused(&s, from(wallet, m, &j)), status::UNAUTHORIZED);
        let book = avm(k1::book(&shared(), &[3; 32], 0));
        assert_eq!(refused(&s, from(book, m, &j)), status::UNAUTHORIZED);
        // K1: the multisig is `{own dapp, own dapp}`, nothing else of the
        // GOSH DApp's id.
        for who in [
            tee_market_api::Address::new([7; 32], DAPP),
            tee_market_api::Address::new(DAPP, [7; 32]),
        ] {
            assert_eq!(refused(&s, from(avm(who), m, &j)), status::UNAUTHORIZED);
        }
        assert_eq!(
            refused(
                &s,
                Call::new(me(), Caller::External(DAPP), m, body(&j), NOW)
            ),
            status::UNAUTHORIZED
        );
        ok(&s, from(multisig(), m, &j));
    }
}

#[test]
fn n1_retired_listing_methods_are_unknown() {
    let (s, _) = deployed();
    for name in [
        "tee.params.set_pair",
        "tee.params.set_providers",
        "tee.params.set_book",
        "tee.params.request_market",
    ] {
        let book = avm(k1::book(&shared(), &[3; 32], 0));
        for who in [multisig(), book] {
            assert_eq!(
                refused(&s, from(who, method_id(name), "{}")),
                status::MALFORMED,
                "{name}"
            );
        }
    }
}

#[test]
fn n4_set_book_code_publishes_one_internal_ring_event_and_stores_nothing() {
    let (s, _) = deployed();
    assert_eq!(
        method::PARAMS_SET_BOOK_CODE,
        method_id("tee.params.set_book_code")
    );
    let (after, out) = ok(
        &s,
        from(
            multisig(),
            method::PARAMS_SET_BOOK_CODE,
            &book_code(0xab, 0xcd),
        ),
    );
    assert_eq!(after, s);
    assert!(out.outbound_intents.is_empty());
    assert_eq!(out.event_intents.len(), 1);
    let e = &out.event_intents[0];
    assert_eq!(e.kind, EventKind::Internal);
    assert_eq!(e.event_class, method_id(event::PARAMS_BOOK_CODE));
    assert_eq!(e.event_name, "tee.params.book_code");
    assert_eq!(e.topics, [addr(me()).0.to_vec()]);
    assert_eq!(
        decode_event_fields(&e.fields_binary).unwrap(),
        [
            EventField {
                name: "code_hash".into(),
                value: EventValue::Data(vec![0xcd; 32]),
            },
            EventField {
                name: "selected_code_id".into(),
                value: EventValue::Data(vec![0xab; 32]),
            },
        ]
    );
    let lower = "ab".repeat(32);
    for bad in [
        format!(
            r#"{{"code_hash":"{}","selected_code_id":"{lower}"}}"#,
            "CD".repeat(32)
        ),
        format!(
            r#"{{"code_hash":"{}","selected_code_id":"{lower}"}}"#,
            "cd".repeat(31)
        ),
        format!(
            r#"{{"code_hash":"{}","selected_code_id":"{lower}"}}"#,
            "cd".repeat(33)
        ),
        format!(r#"{{"code_hash":7,"selected_code_id":"{lower}"}}"#),
        format!(r#"{{"selected_code_id":"{lower}"}}"#),
        format!(r#"{{"code_hash":"{lower}","selected_code_id":"{lower}","x":0}}"#),
        "{}".to_string(),
    ] {
        assert_eq!(
            refused(&s, from(multisig(), method::PARAMS_SET_BOOK_CODE, &bad)),
            status::MALFORMED,
            "{bad}"
        );
    }
}

#[test]
fn set_tuning_checks_its_form() {
    let (s, _) = deployed();
    let tuning = core::str::from_utf8(START_TUNING)
        .unwrap()
        .replace("\"deal_ahead\":10", "\"deal_ahead\":3");
    let (s, _) = ok(
        &s,
        from(
            multisig(),
            method::PARAMS_SET_TUNING,
            &format!(r#"{{"tuning":{tuning}}}"#),
        ),
    );
    assert_eq!(state(&s).1, tuning.as_bytes());
    for (from_v, to_v) in [
        ("\"deal_ahead\":10", "\"deal_ahead\":0"),
        (
            "\"recovery_share_percent\":5",
            "\"recovery_share_percent\":101",
        ),
        ("\"rank_window_s\":1800", "\"rank_window_s\":0"),
    ] {
        let bad = core::str::from_utf8(START_TUNING)
            .unwrap()
            .replace(from_v, to_v);
        assert_eq!(
            refused(
                &s,
                from(
                    multisig(),
                    method::PARAMS_SET_TUNING,
                    &format!(r#"{{"tuning":{bad}}}"#)
                )
            ),
            status::MALFORMED
        );
    }
}

#[test]
fn the_json_reader_is_strict() {
    for bad in [
        "",
        "{",
        "{\"a\":01}",
        "{\"a\":1.5}",
        "{\"a\":1e3}",
        "{\"a\":1,}",
        "[1 2]",
        "{\"a\":1}x",
        "{\"a\":18446744073709551616}",
        "[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]",
    ] {
        assert!(json::parse(bad.as_bytes()).is_none(), "{bad}");
    }
    let v = json::parse(b" {\"a\" : [ \"x\" , \"y\" ] , \"b\":null } ").unwrap();
    let [a, b] = v.fields(["a", "b"]).unwrap();
    assert_eq!(a.strings().unwrap(), vec![&b"x"[..], b"y"]);
    assert!(b.is_null());
    assert!(v.fields(["a"]).is_none());
}

fn assert_market_ring_event(e: &EventIntent, market: &[u8]) {
    let hash = tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes());
    let class = u64::from_le_bytes(hash[..8].try_into().unwrap());
    assert_eq!(e.kind, EventKind::Internal);
    assert_eq!(e.event_class, class);
    assert_eq!(e.event_name, event::PARAMS_MARKET);
    assert_eq!(e.topics, [addr(me()).0.to_vec()]);
    assert_eq!(
        decode_event_fields(&e.fields_binary).unwrap(),
        [EventField {
            name: "market".into(),
            value: EventValue::Data(market.to_vec()),
        }]
    );
}

#[test]
fn set_market_publishes_one_ring_event() {
    let (s, _) = deployed();
    let market = r#"{"offer_lifetime_s":9,"closing_s":900,"stream_idle_s":1,"book_keep":123,"top_up":456,"commission_bp":789,"referral_bp":0}"#;
    let (after, out) = ok(
        &s,
        from(
            multisig(),
            method::PARAMS_SET_MARKET,
            &format!(r#"{{"market":{market}}}"#),
        ),
    );
    assert!(out.outbound_intents.is_empty());
    assert_eq!(out.event_intents.len(), 1);
    assert_market_ring_event(&out.event_intents[0], market.as_bytes());
    assert_eq!(state(&after).2.offer_lifetime_s, 9);
}

#[test]
fn only_the_multisig_deploys_the_parameters_contract() {
    let s = shared();
    let pkg = s.ids.packages.parameters;
    let deploy = envelope(pkg, s.gosh, k1::PARAMETERS_SALT, &k1::shared_init(&s));
    testing::only_the_multisig_deploys::<Parameters>(me(), &deploy);
    let by = |from: Caller, deploy: &[u8]| {
        testing::init::<Parameters>(Call::new(me(), from, 0xd3, deploy.to_vec(), NOW))
    };
    // K1 line 14: an internal deploy only from `{own dapp, own dapp}`; a
    // wallet (the first contract of its own DApp) or a book is refused.
    for who in [
        k1::wallet(&s, &[7; 32]),
        k1::book(&s, &[3; 32], 0),
        tee_market_api::Address::new([7; 32], DAPP),
    ] {
        let out = by(Caller::Internal(avm(who)), &deploy);
        assert_eq!(out.status_code, status::UNAUTHORIZED, "{who:?}");
        assert!(out.state_update.is_none() && out.event_intents.is_empty());
    }
    // An external deploy is the unused copy: the same state as the K1 one,
    // never a publication byte; a publication init is malformed.
    let external = testing::state(&by(Caller::External([3; 32]), &deploy));
    assert_eq!(external, deployed().0);
    assert_eq!(external[0], ROLE_PARAMETERS);
    for init in [
        vec![tee_market_api::ROLE_PUBLICATION],
        k1::shared_init(&s)[1..].to_vec(),
    ] {
        let bad = envelope(pkg, s.gosh, k1::PARAMETERS_SALT, &init);
        for from in [Caller::External([3; 32]), Caller::Internal(multisig())] {
            assert_eq!(by(from, &bad).status_code, status::MALFORMED);
        }
    }
    // The owner is `gosh`: another owner is another, unused account.
    let other = envelope(pkg, [5; 32], k1::PARAMETERS_SALT, &k1::shared_init(&s));
    let copy = testing::state(&by(Caller::Internal(multisig()), &other));
    assert_eq!(state(&copy).0, k1::shared(&[5; 32], &s.ids));
}

#[test]
fn market_and_tuning_hold_exactly_the_n2_fields() {
    let (s, _) = deployed();
    let set = |m: u64, body: String| from(multisig(), m, &body);
    let market = core::str::from_utf8(START_MARKET).unwrap();
    // N2: `market` has no `view_lag_s`, so no bound ties it to `closing_s`.
    let (_, out) = ok(
        &s,
        set(
            method::PARAMS_SET_MARKET,
            format!(r#"{{"market":{market}}}"#),
        ),
    );
    assert_eq!(out.status_code, 0);
    let lagged = format!("{},\"view_lag_s\":10}}", &market[..market.len() - 1]);
    assert_eq!(
        refused(
            &s,
            set(
                method::PARAMS_SET_MARKET,
                format!(r#"{{"market":{lagged}}}"#)
            )
        ),
        1002
    );
    let short = market.replace("\"closing_s\":1200", "\"closing_s\":899");
    assert_eq!(
        refused(
            &s,
            set(
                method::PARAMS_SET_MARKET,
                format!(r#"{{"market":{short}}}"#)
            )
        ),
        1002
    );
    let shortest = market.replace("\"closing_s\":1200", "\"closing_s\":900");
    let (_, out) = ok(
        &s,
        set(
            method::PARAMS_SET_MARKET,
            format!(r#"{{"market":{shortest}}}"#),
        ),
    );
    assert_eq!(out.status_code, 0);
    // N2: `tuning` is pause_threshold, recovery_share_percent, deal_ahead
    // and rank_window_s; any other field is malformed.
    let tuning = core::str::from_utf8(START_TUNING).unwrap();
    let (_, out) = ok(
        &s,
        set(
            method::PARAMS_SET_TUNING,
            format!(r#"{{"tuning":{tuning}}}"#),
        ),
    );
    assert_eq!(out.status_code, 0);
    for field in [
        "view_lag_s",
        "spare_deals",
        "first_token_margin_s",
        "renew_after_s",
        "renew_before_s",
    ] {
        let extra = format!("{},\"{field}\":10}}", &tuning[..tuning.len() - 1]);
        assert_eq!(
            refused(
                &s,
                set(
                    method::PARAMS_SET_TUNING,
                    format!(r#"{{"tuning":{extra}}}"#)
                )
            ),
            1002,
            "{field}"
        );
    }
}

#[test]
fn every_parameter_event_uses_the_inclusive_500_byte_guard() {
    for (name, field) in [
        (event::PARAMS_TUNING, "tuning"),
        (event::PARAMS_MARKET, "market"),
    ] {
        let overhead = event_bytes(name, 1, &[(field, EventValue::Data(vec![]))]);
        assert_eq!(
            event_fits(
                name,
                &[(field, EventValue::Data(vec![b'x'; 500 - overhead]))]
            ),
            Ok(())
        );
        assert_eq!(
            event_fits(
                name,
                &[(field, EventValue::Data(vec![b'x'; 501 - overhead]))]
            ),
            Err(1002)
        );
    }
}

#[test]
fn all_entry_points_refuse_foreign_value_without_effects() {
    use common::testing::{multisig, shared};
    let s = deployed().0;
    let methods = vec![
        (method::RECEIVE, body("{}")),
        (method::PARAMS_SET_BOOK_CODE, body(&book_code(0x11, 0x22))),
        (
            method::PARAMS_SET_TUNING,
            body(&format!(
                r#"{{"tuning":{}}}"#,
                core::str::from_utf8(START_TUNING).unwrap()
            )),
        ),
        (
            method::PARAMS_SET_MARKET,
            body(&format!(
                r#"{{"market":{}}}"#,
                core::str::from_utf8(START_MARKET).unwrap()
            )),
        ),
    ];
    for (method, body) in &methods {
        let mut c = Call::new(
            me(),
            Caller::Internal(multisig()),
            *method,
            body.clone(),
            NOW,
        );
        c.balance = vec![(2, tee_market_api::BOOK_START)];
        assert_eq!(
            testing::call::<Parameters>(&s, c).status_code,
            0,
            "method {method}"
        );
    }
    for value in [vec![(2, 1), (7, 1)], vec![(7, 0)]] {
        let mut c = Call::new(
            me(),
            Caller::Internal(multisig()),
            0,
            envelope(
                shared().ids.packages.parameters,
                DAPP,
                k1::PARAMETERS_SALT,
                &k1::shared_init(&shared()),
            ),
            NOW,
        );
        c.value = value.clone();
        let out = testing::init::<Parameters>(c);
        assert_eq!(out.status_code, status::MALFORMED);
        assert!(
            out.state_update.is_none()
                && out.event_intents.is_empty()
                && out.outbound_intents.is_empty()
        );
        for (method, body) in &methods {
            let mut c = Call::new(
                me(),
                Caller::Internal(multisig()),
                *method,
                body.clone(),
                NOW,
            );
            c.value = value.clone();
            let out = testing::call::<Parameters>(&s, c);
            assert_eq!(out.status_code, status::MALFORMED, "method {method}");
            assert!(
                out.state_update.is_none()
                    && out.event_intents.is_empty()
                    && out.outbound_intents.is_empty()
            );
        }
    }
}

#[test]
fn n3_set_market_accepts_the_historical_six_fields_as_referral_zero() {
    let (s, _) = deployed();
    let seven = r#"{"offer_lifetime_s":9,"closing_s":900,"stream_idle_s":1,"book_keep":2,"top_up":3,"commission_bp":4,"referral_bp":5}"#;
    let (s, _) = ok(
        &s,
        from(
            multisig(),
            method::PARAMS_SET_MARKET,
            &format!(r#"{{"market":{seven}}}"#),
        ),
    );
    assert_eq!(state(&s).2.referral_bp, 5);
    let six = r#"{"offer_lifetime_s":9,"closing_s":900,"stream_idle_s":1,"book_keep":2,"top_up":3,"commission_bp":4}"#;
    let (after, out) = ok(
        &s,
        from(
            multisig(),
            method::PARAMS_SET_MARKET,
            &format!(r#"{{"market":{six}}}"#),
        ),
    );
    assert_market_ring_event(&out.event_intents[0], six.as_bytes());
    assert_eq!(
        state(&after).2,
        MarketValues {
            offer_lifetime_s: 9,
            closing_s: 900,
            stream_idle_s: 1,
            book_keep: 2,
            top_up: 3,
            commission_bp: 4,
            referral_bp: 0,
        }
    );
    for bad in [
        r#"{"offer_lifetime_s":9,"closing_s":900,"stream_idle_s":1,"book_keep":2,"top_up":3}"#,
        r#"{"offer_lifetime_s":9,"closing_s":900,"stream_idle_s":1,"book_keep":2,"top_up":3,"referral_bp":0}"#,
        r#"{"offer_lifetime_s":9,"closing_s":900,"stream_idle_s":1,"book_keep":2,"top_up":3,"commission_bp":4,"referral_bp":10001}"#,
        r#"{"offer_lifetime_s":9,"closing_s":900,"stream_idle_s":1,"book_keep":2,"top_up":3,"commission_bp":4,"referral_bp":"1"}"#,
    ] {
        assert_eq!(
            refused(
                &after,
                from(
                    multisig(),
                    method::PARAMS_SET_MARKET,
                    &format!(r#"{{"market":{bad}}}"#)
                )
            ),
            status::MALFORMED,
            "{bad}"
        );
    }
}
