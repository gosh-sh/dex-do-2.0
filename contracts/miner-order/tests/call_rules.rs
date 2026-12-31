//! R1 and R5: the size of the hosting list, who may call, what a call returns and how names are read.
mod support;
use avm_contract_sdk::EventValue;
use support::*;

/// The frame as a native callback of the call with this body.
fn as_callback(mut input: Vec<u8>, body: &[u8]) -> Vec<u8> {
    let message = input.len() - 8 - (176 + 20 + body.len());
    input[message + 1] |= 1;
    let length = (176 + 100 + 20 + body.len()) as u32;
    input[message - 4..message].copy_from_slice(&length.to_le_bytes());
    let header = [
        [0x77; 32].to_vec(),
        address_bytes(ORDER),
        0u32.to_le_bytes().to_vec(),
    ]
    .concat();
    input.splice(message + 176..message + 176, header);
    input
}

/// The frame as an ordinary call that asks for a callback at handler 42.
fn with_callback_request(mut input: Vec<u8>, body: &[u8]) -> Vec<u8> {
    let message = input.len() - 8 - (176 + 20 + body.len());
    input[message + 1] |= 1 << 2;
    let length = (176 + 8 + 20 + body.len()) as u32;
    input[message - 4..message].copy_from_slice(&length.to_le_bytes());
    input.splice(message + 176..message + 176, 42u64.to_le_bytes());
    input
}

/// R1, X3: the runtime takes 500 bytes of one event; the name, the topic and the field name of
/// `miner.order.hosting` are 90 of them, so the longest list has 410 bytes and one more byte is over.
#[test]
fn r1_a_list_of_410_bytes_fills_its_event_and_one_byte_more_is_over() {
    let list = |last_price: &str| {
        let mut entries: Vec<String> = (0..6)
            .map(|i| format!(r#"{{"name":"1234567890123456","number":1000{i},"price":100000}}"#))
            .collect();
        entries.push(format!(
            r#"{{"name":"1234567890123456","number":10009,"price":{last_price}}}"#
        ));
        format!("[{}]", entries.join(","))
    };
    for (price, bytes) in [("100000000", 410), ("1000000000", 411)] {
        let entries = list(price);
        assert_eq!(entries.len(), bytes);
        let mut f = Fixture::new();
        let output = f.hosting(&entries);
        assert_eq!(output.status_code, 0);
        let published = &output.event_intents[0];
        assert_eq!(published.event_name, "miner.order.hosting");
        // R5: the event carries the stored array, which has the bytes of the input in another order.
        let fields = common::testing::fields(published);
        assert_eq!(fields.len(), 1);
        assert_eq!(
            (fields[0].0.as_str(), fields[0].1.len()),
            ("hosting", bytes)
        );
        assert_eq!(common::testing::event_size(published), 90 + bytes);
    }
    assert_eq!(90 + 410, common::MAX_EVENT_BYTES);
}

/// R5: a callback and an external caller are refused in every method, also with the address or the key of
/// the one who may call.
#[test]
fn r5_a_callback_and_an_external_key_neither_lock_the_code_nor_order() {
    let f = Fixture::ready();
    let order = format!(r#"{{"provider":7,"release_id":"{RELEASE}"}}"#);
    for (sender, name, json, value) in [
        (OWNER, "lock_code", "{}", 0),
        (WALLET, "miner.order.order", order.as_str(), 100),
    ] {
        let body = abi(json.as_bytes());
        let call = |external| {
            frame(
                &f.state,
                sender,
                name,
                &body,
                (value, f.balance, 0),
                false,
                external,
            )
        };
        assert_eq!(invoke(&call(false), false).status_code, 0, "{name}");
        refused(&invoke(&as_callback(call(false), &body), false), 1001);
        refused(&invoke(&call(true), false), 1001);
    }
}

/// R5: only an accepted order returns data; every other method returns none, also when a callback is asked.
#[test]
fn r5_no_other_call_returns_data() {
    let f = Fixture::ready();
    let release = format!(r#"{{"release_id":"{RELEASE}"}}"#);
    let retire = format!(r#"{{"release_id":"{RELEASE}","retire_at":2000}}"#);
    let order = format!(r#"{{"provider":7,"release_id":"{RELEASE}"}}"#);
    for (sender, name, json, returned) in [
        (WALLET, "miner.order.order", order.as_str(), 8),
        (OWNER, "miner.order.set_hosting", r#"{"hosting":[]}"#, 0),
        (OWNER, "miner.order.transfer", r#"{"amount":1}"#, 0),
        (STORE, "miner.order.admit", release.as_str(), 0),
        (STORE, "miner.order.retire", retire.as_str(), 0),
        (OWNER, "lock_code", "{}", 0),
        (WALLET, "receive", "{}", 0),
    ] {
        let body = abi(json.as_bytes());
        let call = frame(
            &f.state,
            sender,
            name,
            &body,
            (100, f.balance, 0),
            false,
            false,
        );
        let output = invoke(&with_callback_request(call, &body), false);
        assert_eq!(output.status_code, 0, "{name}");
        assert_eq!(output.callback_result_body.len(), returned, "{name}");
    }
}

/// G12: the order of names is that of their decoded bytes, at the top and inside an entry; an escaped
/// spelling is the same name.
#[test]
fn g12_an_escaped_name_keeps_its_identity_and_place() {
    let mut f = Fixture::new();
    let output = f.call(
        OWNER,
        "miner.order.set_hosting",
        r#"{"\u0068osting":[{"name":"dummy","\u006eumber":7,"price":100}]}"#,
        0,
    );
    event(
        &output,
        "miner.order.hosting",
        vec![field(
            "hosting",
            EventValue::Data(br#"[{"number":7,"name":"dummy","price":100}]"#.to_vec()),
        )],
    );
    for entry in [
        // The backslash of the raw spelling sorts before every letter; the name does not.
        r#"{"\u0070rice":100,"name":"dummy","number":7}"#,
        r#"{"\u006eame":"dummy","name":"dummy","number":7,"price":100}"#,
    ] {
        let before = f.state.clone();
        refused(&f.hosting(&format!("[{entry}]")), 1002);
        assert_eq!(f.state, before);
    }
}

#[test]
fn w6_a_refused_order_answers_without_a_number_and_the_good_one_with_8() {
    let mut f = Fixture::ready();
    for _ in 0..7 {
        assert_eq!(f.order(100).status_code, 0);
    }
    let before = f.state.clone();
    let mut ask = |provider: u16, release: &str, value: u128| {
        let body = format!(r#"{{"provider":{provider},"release_id":"{release}"}}"#);
        let body = abi(body.as_bytes());
        let amounts = (value, f.balance, 0);
        let input = frame(
            &f.state,
            WALLET,
            "miner.order.order",
            &body,
            amounts,
            false,
            false,
        );
        let output = invoke(&with_callback_request(input, &body), false);
        if output.status_code == 0 {
            f.state = state(&output);
        }
        assert_eq!(f.state == before, output.status_code != 0);
        output
    };
    // `refused` reads the answer too: it is empty.
    refused(&ask(8, RELEASE, 100), 1803);
    refused(&ask(7, &"cd".repeat(32), 100), 1802);
    refused(&ask(7, RELEASE, 99), 1801);
    refused(&ask(7, &RELEASE[2..], 100), 1002);
    refused(
        &ask(7, RELEASE, 100 + tee_market_api::MINER_ORDER_REFUND_FUNDING),
        1007,
    );
    let good = ask(7, RELEASE, 101 + tee_market_api::MINER_ORDER_REFUND_FUNDING);
    assert_eq!(good.callback_result_body, [8, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(good.outbound_intents.len(), 1);
    assert_eq!(good.outbound_intents[0].body, abi(b"{}"));
}

#[test]
fn r5_each_call_is_an_ordinary_message_of_its_account_with_one_exact_object() {
    let f = Fixture::ready();
    let release = format!(r#"{{"release_id":"{RELEASE}"}}"#);
    let retire = format!(r#"{{"release_id":"{RELEASE}","retire_at":2000}}"#);
    let order = format!(r#"{{"provider":7,"release_id":"{RELEASE}"}}"#);
    for (sender, name, good, first) in [
        (
            WALLET,
            "miner.order.order",
            order.as_str(),
            r#""provider":7"#,
        ),
        (
            OWNER,
            "miner.order.set_hosting",
            r#"{"hosting":[]}"#,
            r#""hosting":[]"#,
        ),
        (
            OWNER,
            "miner.order.transfer",
            r#"{"amount":1}"#,
            r#""amount":1"#,
        ),
        (
            STORE,
            "miner.order.admit",
            release.as_str(),
            &release[1..release.len() - 1],
        ),
        (STORE, "miner.order.retire", retire.as_str(), &retire[1..79]),
        (OWNER, "lock_code", "{}", ""),
        (WALLET, "receive", "{}", ""),
    ] {
        let call = |body: &[u8], external| {
            let amounts = (100, f.balance, 0);
            frame(&f.state, sender, name, body, amounts, false, external)
        };
        let body = abi(good.as_bytes());
        assert_eq!(invoke(&call(&body, false), false).status_code, 0, "{name}");
        let mut bad = vec![
            [body.as_slice(), &[0]].concat(),
            abi(format!("{good}{good}").as_bytes()),
            abi(b"[]"),
            abi(b""),
            vec![],
        ];
        if first.is_empty() {
            bad.push(abi(br#"{"x":1}"#));
        } else {
            assert!(good[1..].starts_with(first), "{name}");
            let rest = good[1 + first.len()..].trim_start_matches(',');
            bad.push(abi(format!("{{{rest}").as_bytes()));
            let comma = if rest == "}" { "" } else { "," };
            bad.push(abi(format!("{{{first},{first}{comma}{rest}").as_bytes()));
            bad.push(abi(
                format!(r#"{},"x":1}}"#, &good[..good.len() - 1]).as_bytes()
            ));
        }
        for body in &bad {
            refused(&invoke(&call(body, false), false), 1002);
        }
        if name == "receive" {
            continue;
        }
        refused(&invoke(&call(&body, true), false), 1001);
        let answer = invoke(&as_callback(call(&body, false), &body), false);
        if name == "miner.order.transfer" {
            // Only the answer to a turnover request arrives here (R5): it moves no money.
            assert_eq!(state(&answer), f.state);
            assert!(answer.outbound_intents.is_empty() && answer.event_intents.is_empty());
            continue;
        }
        refused(&answer, 1001);
    }
}

#[test]
fn the_six_ordinary_receivers_do_not_let_an_answer_execute_a_management_call() {
    let f = Fixture::ready();
    let release = format!(r#"{{"release_id":"{RELEASE}"}}"#);
    let retire = format!(r#"{{"release_id":"{RELEASE}","retire_at":2000}}"#);
    let order = format!(r#"{{"provider":7,"release_id":"{RELEASE}"}}"#);
    for (sender, name, json) in [
        (WALLET, "miner.order.order", order.as_str()),
        (OWNER, "miner.order.set_hosting", r#"{"hosting":[]}"#),
        (OWNER, "miner.order.transfer", r#"{"amount":1}"#),
        (STORE, "miner.order.admit", release.as_str()),
        (STORE, "miner.order.retire", retire.as_str()),
        (OWNER, "lock_code", "{}"),
        (WALLET, "receive", "{}"),
    ] {
        let call = |body: &[u8], external| {
            frame(
                &f.state,
                sender,
                name,
                body,
                (100, f.balance, 0),
                false,
                external,
            )
        };
        let body = abi(json.as_bytes());
        let good = invoke(&call(&body, false), false);
        assert_eq!(good.status_code, 0, "{name}");
        let requested = invoke(&with_callback_request(call(&body, false), &body), false);
        assert_eq!(requested.status_code, 0);
        assert_eq!(
            requested.callback_result_body,
            if name == "miner.order.order" {
                1u64.to_le_bytes().to_vec()
            } else {
                Vec::new()
            }
        );
        for malformed in [
            abi(format!("{json}{{}}").as_bytes()),
            abi(b"[]"),
            abi(b""),
            vec![],
            abi(br#"{"x":1}"#),
        ] {
            refused(&invoke(&call(&malformed, false), false), 1002);
        }
        if name == "receive" {
            continue;
        }
        refused(&invoke(&call(&body, true), false), 1001);
        let reply = invoke(&as_callback(call(&body, false), &body), false);
        if name == "miner.order.transfer" {
            assert_eq!(state(&reply), f.state);
            assert!(reply.outbound_intents.is_empty() && reply.event_intents.is_empty());
        } else {
            refused(&reply, 1001);
        }
    }
}

#[test]
fn eight_is_assigned_only_once_after_the_underpaid_request_and_the_answer_does_not_send_it() {
    let mut f = Fixture::ready();
    let offered = r#"[{"name":"N","number":1,"price":100}]"#;
    assert_eq!(f.hosting(offered).status_code, 0);
    let raw = format!(r#"{{"provider":1,"release_id":"{RELEASE}"}}"#);
    for n in 1..=7 {
        order_event(
            &f.call(WALLET, "miner.order.order", &raw, 100),
            n,
            1,
            b"N",
            100,
        );
    }
    let body = abi(raw.as_bytes());
    let ask = |v, callback| {
        let frame = frame(
            &f.state,
            WALLET,
            "miner.order.order",
            &body,
            (v, f.balance, 0),
            false,
            false,
        );
        invoke(
            &if callback {
                with_callback_request(frame, &body)
            } else {
                frame
            },
            false,
        )
    };
    let declined = ask(99, true);
    refused(&declined, 1801);
    let before: serde_json::Value = serde_json::from_slice(&f.state[36..]).unwrap();
    assert_eq!(before["orders"], 7);
    for cb in [true, false] {
        let out = ask(100, cb);
        assert_eq!(out.status_code, 0);
        if !cb {
            order_event(&out, 8, 1, b"N", 100);
        }
        assert_eq!(
            out.callback_result_body,
            if cb {
                vec![8, 0, 0, 0, 0, 0, 0, 0]
            } else {
                Vec::new()
            }
        );
        assert!(out.outbound_intents.is_empty());
        let after: serde_json::Value = serde_json::from_slice(&state(&out)[36..]).unwrap();
        assert_eq!(after["orders"], 8);
    }
}

#[test]
fn the_counter_callback_has_no_effect_for_a_different_sender_and_no_ordinary_call_can_impersonate_it(
) {
    let f = Fixture::ready();
    let value = abi(b"{}");
    let out = invoke(
        &frame(
            &f.state,
            WALLET,
            "receive",
            &value,
            (51, f.balance + 51, 0),
            false,
            false,
        ),
        false,
    );
    assert_eq!(out.status_code, 0);
    assert_eq!(state(&out), f.state);
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
    let saved = f.state.clone();
    for suffix in [vec![], vec![3u8; 8]] {
        let c = frame(
            &f.state,
            WALLET,
            "miner.order.transfer",
            &suffix,
            (0, f.balance, 0),
            false,
            false,
        );
        let answer = invoke(&as_callback(c, &suffix), false);
        assert!(answer.event_intents.is_empty() && answer.outbound_intents.is_empty());
        if answer.status_code == 0 {
            assert_eq!(state(&answer), saved);
        } else {
            assert!(answer.state_update.is_none());
        }
    }
}

#[test]
fn bad_lengths_do_not_let_a_second_object_or_an_object_with_swapped_members_enter_the_saved_list() {
    let mut f = Fixture::ready();
    let good = r#"{"hosting":[{"name":"first","number":0,"price":2},{"name":"second","number":1,"price":3}]}"#;
    let input = abi(good.as_bytes());
    assert_eq!(
        f.call(OWNER, "miner.order.set_hosting", good, 0)
            .status_code,
        0
    );
    let saved = f.state.clone();
    for altered in [
        good.replace(
            r#""name":"first","number":0"#,
            r#""number":0,"name":"first""#,
        ),
        good.replace(
            r#""name":"second","number":1"#,
            r#""number":1,"name":"second""#,
        ),
        good.replace("first", "first\u{0000}"),
        format!("{good}{good}"),
    ] {
        refused(&f.call(OWNER, "miner.order.set_hosting", &altered, 0), 1002);
        assert_eq!(f.state, saved);
    }
    for n in [input.len() - 5, input.len() - 3] {
        let mut payload = input.clone();
        payload[..4].copy_from_slice(&(n as u32).to_le_bytes());
        refused(
            &f.call_raw(OWNER, "miner.order.set_hosting", &payload, 0),
            1002,
        );
    }
}

#[test]
fn a_retirement_cannot_create_an_admission_and_a_failed_order_never_consumes_the_counter() {
    let mut f = Fixture::ready();
    let before = f.state.clone();
    let unknown = "de".repeat(32);
    let release = format!(r#"{{"release_id":"{unknown}"}}"#);
    let body = format!(r#"{{"provider":7,"release_id":"{unknown}"}}"#);
    let retire = format!(r#"{{"release_id":"{unknown}","retire_at":2000}}"#);
    refused(&f.call(OWNER, "miner.order.retire", &retire, 0), 1802);
    refused(&f.call(WALLET, "miner.order.order", &body, 100), 1802);
    assert_eq!(f.state, before);
    assert_eq!(
        f.call(OWNER, "miner.order.admit", &release, 0).status_code,
        0
    );
    assert_eq!(
        f.call(WALLET, "miner.order.order", &body, 100).status_code,
        0
    );
    let saved = f.state.clone();
    let after = serde_json::from_slice::<serde_json::Value>(&saved[36..]).unwrap();
    assert_eq!(after["orders"], 1);
    let fields=abi(br#"{"hosting":[{"name":"a","number":0,"price":0},{"name":"b","number":65535,"price":340282366920938463463374607431768211455}]}"#);
    let applied = f.call_raw(OWNER, "miner.order.set_hosting", &fields, 0);
    assert_eq!(applied.status_code, 0);
    let rows = serde_json::from_slice::<serde_json::Value>(&f.state[36..]).unwrap();
    assert_eq!(rows["hosting"][0]["number"], 0);
    assert_eq!(rows["hosting"][1]["number"], 65535);
    assert_eq!(
        rows["hosting"][1]["price"].to_string(),
        u128::MAX.to_string()
    );
}

#[test]
fn the_seven_framed_calls_reject_a_length_one_byte_to_either_side() {
    let f = Fixture::ready();
    let admit = format!(r#"{{"release_id":"{RELEASE}"}}"#);
    let retire = format!(r#"{{"release_id":"{RELEASE}","retire_at":2000}}"#);
    let order = format!(r#"{{"provider":7,"release_id":"{RELEASE}"}}"#);
    for (who, name, object) in [
        (WALLET, "miner.order.order", order.as_str()),
        (OWNER, "miner.order.set_hosting", r#"{"hosting":[]}"#),
        (OWNER, "miner.order.transfer", r#"{"amount":1}"#),
        (STORE, "miner.order.admit", admit.as_str()),
        (STORE, "miner.order.retire", retire.as_str()),
        (OWNER, "lock_code", "{}"),
        (WALLET, "receive", "{}"),
    ] {
        let bytes = abi(object.as_bytes());
        let send = |data: &[u8]| {
            invoke(
                &frame(&f.state, who, name, data, (100, f.balance, 0), false, false),
                false,
            )
        };
        assert_eq!(send(&bytes).status_code, 0);
        for advertised in [object.len() - 1, object.len() + 1] {
            let mut bad = bytes.clone();
            bad[..4].copy_from_slice(&(advertised as u32).to_le_bytes());
            refused(&send(&bad), 1002);
        }
        let prefixed = [&[0; 72][..], &bytes].concat();
        refused(&send(&prefixed), 1002);
    }
}

#[test]
fn a_status_and_counter_are_exactly_the_only_native_answers_after_order_seven() {
    let mut f = Fixture::ready();
    for _ in 0..7 {
        assert_eq!(f.order(100).status_code, 0);
    }
    let before = f.state.clone();
    let args = format!(r#"{{"provider":7,"release_id":"{RELEASE}"}}"#);
    for (provider, amount, code) in [(7, 99, 1801), (8, 100, 1803), (7, 100, 0)] {
        let body = abi(args.replace(":7", &format!(":{provider}")).as_bytes());
        let ordinary = frame(
            &before,
            WALLET,
            "miner.order.order",
            &body,
            (amount, f.balance, 0),
            false,
            false,
        );
        for requested in [false, true] {
            let frame = if requested {
                with_callback_request(ordinary.clone(), &body)
            } else {
                ordinary.clone()
            };
            let out = invoke(&frame, false);
            assert_eq!(out.status_code, code);
            if code != 0 {
                refused(&out, code);
                continue;
            }
            assert_eq!(
                out.callback_result_body,
                if requested {
                    8u64.to_le_bytes().to_vec()
                } else {
                    vec![]
                }
            );
            assert!(out.outbound_intents.is_empty());
            assert_eq!(out.event_intents[0].event_name, "deploy.order");
            let stored: serde_json::Value = serde_json::from_slice(&state(&out)[36..]).unwrap();
            assert_eq!(stored["orders"], 8);
        }
    }
}

#[test]
fn the_event_contains_both_list_entries_in_state_order_and_a_failed_replacement_is_silent() {
    let mut f = Fixture::ready();
    let rows = r#"[{"name":"a","number":0,"price":0},{"name":"b","number":65535,"price":17}]"#;
    let published = f.hosting(rows);
    let compact = br#"[{"number":0,"name":"a","price":0},{"number":65535,"name":"b","price":17}]"#;
    let saved = f.state.clone();
    assert!(saved.windows(compact.len()).any(|p| p == compact));
    event(
        &published,
        "miner.order.hosting",
        vec![field("hosting", EventValue::Data(compact.to_vec()))],
    );
    let other = r#"{"hosting":[{"name":"c","number":5,"price":8}]}"#;
    refused(&f.call(WALLET, "miner.order.set_hosting", other, 0), 1001);
    assert_eq!(f.state, saved);
    refused(
        &f.call(
            OWNER,
            "miner.order.set_hosting",
            r#"{"hosting":[{"price":0,"number":5,"name":"x"}]}"#,
            0,
        ),
        1002,
    );
    assert_eq!(f.state, saved);
}
