mod support;
use avm_contract_sdk::EventValue;
use support::*;

#[test]
fn sdk060_owner_key_is_initialized_and_retained_by_every_state_transition() {
    let manifest = include_str!("../avm-contract.toml");
    assert!(manifest.contains("owner_key_offset = 4"));
    let mut f = Fixture::new();
    assert_eq!(
        avm_contract_sdk::owner_key(&f.state, 4),
        Some(OWNER.account_id)
    );
    for output in [
        f.hosting(r#"[{"name":"dummy","number":7,"price":100}]"#),
        f.admit(),
        f.order(100),
        f.call(OWNER, "miner.order.transfer", r#"{"amount":1}"#, 0),
        f.call(WALLET, "receive", "{}", 0),
    ] {
        assert_eq!(
            avm_contract_sdk::owner_key(&state(&output), 4),
            Some(OWNER.account_id)
        );
    }
    let before = f.state.clone();
    refused(&f.order(99), 1801);
    assert_eq!(f.state, before);
}

#[test]
fn r1_initialization_is_permissionless_empty_and_announces_hosting() {
    let output = invoke(&deployment(), true);
    event(
        &output,
        "miner.order.hosting",
        vec![field("hosting", EventValue::Data(b"[]".to_vec()))],
    );
    assert!(output.outbound_intents.is_empty());
    let mut f = Fixture::new();
    refused(&f.order(100), 1803);
    // K1: the init data is the package ids alone.
    let init = [package_ids().as_slice(), &[0]].concat();
    for init in [
        &init[..319],
        &init[..],
        &[],
        br#"{"code_store":"","package_ids":{}}"#,
    ] {
        refused(&invoke(&deployment_with(OWNER, init), true), 1002);
    }
}

#[test]
fn r1_hosting_replacement_applies_to_the_next_order_and_emits_stored_json() {
    let mut f = Fixture::ready();
    let entries = r#"[{"name":"other","number":7,"price":150}]"#;
    let output = f.hosting(entries);
    let stored = output.event_intents[0].fields_binary[16..].to_vec();
    event(
        &output,
        "miner.order.hosting",
        vec![field("hosting", EventValue::Data(stored.clone()))],
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&stored).unwrap(),
        serde_json::from_str::<serde_json::Value>(entries).unwrap()
    );
    refused(&f.order(149), 1801);
    order_event(&f.order(150), 1, 7, b"other", 150);
    assert_eq!(f.hosting("[]").status_code, 0);
    refused(&f.order(150), 1803);
}

#[test]
fn r1_hosting_rejects_bad_shape_duplicate_numbers_and_out_of_range_values() {
    let bad = [
        r#"{}"#,
        r#"null"#,
        r#"[{"name":"x","number":7,"price":1},{"name":"y","number":7,"price":2}]"#,
        r#"[{"name":"x","number":65536,"price":1}]"#,
        r#"[{"name":"x","number":-1,"price":1}]"#,
        r#"[{"name":"x","number":1.0,"price":1}]"#,
        r#"[{"name":"12345678901234567","number":1,"price":1}]"#,
        r#"[{"name":"\u00e9","number":1,"price":1}]"#,
        r#"[{"name":"x","number":1,"price":-1}]"#,
        r#"[{"name":"x","number":1,"price":340282366920938463463374607431768211456}]"#,
        r#"[{"name":"x","number":1,"price":"1"}]"#,
        r#"[{"extra":0,"name":"x","number":1,"price":1}]"#,
        r#"[{"number":1,"number":2,"name":"x","price":1}]"#,
        r#"[{"name":"x","number":1}]"#,
    ];
    for entries in bad {
        let mut f = Fixture::ready();
        let before = f.state.clone();
        refused(&f.hosting(entries), 1002);
        assert_eq!(f.state, before);
        order_event(&f.order(100), 1, 7, b"dummy", 100);
    }
}

#[test]
fn r1_valid_boundary_numbers_names_zero_and_u128_max_prices_are_preserved() {
    let mut f = Fixture::new();
    let entries = format!(
        r#"[{{"name":"","number":0,"price":0}},{{"name":"1234567890123456","number":65535,"price":{0}}}]"#,
        u128::MAX
    );
    assert_eq!(f.hosting(&entries).status_code, 0);
    assert_eq!(f.admit().status_code, 0);
    let output = f.call(
        WALLET,
        "miner.order.order",
        &format!(r#"{{"provider":65535,"release_id":"{RELEASE}"}}"#),
        u128::MAX,
    );
    order_event(&output, 1, 65535, b"1234567890123456", u128::MAX);
    assert!(output.outbound_intents.is_empty());
    let output = f.call(
        WALLET,
        "miner.order.order",
        &format!(r#"{{"provider":0,"release_id":"{RELEASE}"}}"#),
        0,
    );
    order_event(&output, 2, 0, b"", 0);
}

#[test]
fn r2_exact_payment_emits_exact_typed_order_and_numbers_only_accepted_orders() {
    let mut f = Fixture::ready();
    refused(&f.order(99), 1801);
    let output = f.order(100);
    order_event(&output, 1, 7, b"dummy", 100);
    assert!(output.outbound_intents.is_empty());
    order_event(&f.order(100), 2, 7, b"dummy", 100);
}

#[test]
fn r2_callback_contains_only_the_assigned_order() {
    let mut f = Fixture::ready();
    let first = f.order(100);
    assert!(first.callback_result_body.is_empty());
    assert!(invoke(&deployment(), true).callback_result_body.is_empty());

    let body = abi(format!(r#"{{"provider":7,"release_id":"{RELEASE}"}}"#).as_bytes());
    let mut input = frame(
        &f.state,
        WALLET,
        "miner.order.order",
        &body,
        (100, 100, 0),
        false,
        false,
    );
    let message_length = 176 + 20 + body.len();
    let message_start = input.len() - 8 - message_length;
    input[message_start + 1] |= 1 << 2;
    input[message_start - 4..message_start]
        .copy_from_slice(&((message_length + 8) as u32).to_le_bytes());
    input.splice(
        message_start + 176..message_start + 176,
        42u64.to_le_bytes(),
    );
    let mut output = invoke(&input, false);
    assert_eq!(
        std::mem::take(&mut output.callback_result_body),
        2u64.to_le_bytes()
    );
    order_event(&output, 2, 7, b"dummy", 100);
}

#[test]
fn r2_each_semantic_refusal_has_legal_status_and_no_application_effects() {
    let mut f = Fixture::ready();
    let before = f.state.clone();
    refused(&f.order(99), 1801);
    refused(
        &f.call(
            WALLET,
            "miner.order.order",
            &format!(r#"{{"provider":7,"release_id":"{}"}}"#, "cd".repeat(32)),
            100,
        ),
        1802,
    );
    refused(
        &f.call(
            WALLET,
            "miner.order.order",
            &format!(r#"{{"provider":8,"release_id":"{RELEASE}"}}"#),
            100,
        ),
        1803,
    );
    refused(&f.call(WALLET, "miner.order.order", "{}", 100), 1002);
    assert_eq!(f.state, before);
}

#[test]
fn r2_local_change_returns_only_excess_to_original_wallet_with_receive_abi() {
    let mut f = Fixture::ready();
    let route = tee_market_api::MINER_ORDER_REFUND_FUNDING;
    for value in [101, 100 + route] {
        refused(&f.order(value), 1007);
    }
    let output = f.order(100 + route + 21);
    order_event(&output, 1, 7, b"dummy", 100);
    assert_eq!(output.outbound_intents.len(), 1);
    let message = &output.outbound_intents[0];
    assert_eq!(message.destination, WALLET);
    assert_eq!(message.method_id, method("receive"));
    assert_eq!(message.body, abi(b"{}"));
    // G6, R2: the reserve is always proposed and the change pays its fixed
    // outgoing funding, whatever the inbound FUEL; AVM selects the route.
    assert_eq!(
        message.fuel_fee_shells,
        miner_order_contract::RECEIVE_RESERVE
    );
    assert_eq!(
        message.extra,
        vec![avm_contract_sdk::CurrencyAmount {
            currency_id: SHELL,
            amount: 21
        }]
    );
}

#[test]
fn r3_owner_only_transfer_checks_current_balance_and_sends_receive() {
    let mut f = Fixture::ready();
    refused(
        &f.call(WALLET, "miner.order.transfer", r#"{"amount":1}"#, 0),
        1001,
    );
    refused(
        &f.call(OWNER, "miner.order.transfer", r#"{"amount":10001}"#, 0),
        1002,
    );
    // R3 for an R7 order account (C15.10): the balance after the withdrawal's
    // fixed outgoing funding, whatever the inbound FUEL (G6).
    let balance = f.balance;
    let paid = |state: &[u8], amount: u128| {
        invoke(
            &frame(
                state,
                OWNER,
                "miner.order.transfer",
                &abi(format!(r#"{{"amount":{amount}}}"#).as_bytes()),
                (0, balance, 7),
                false,
                false,
            ),
            false,
        )
        .status_code
    };
    assert_eq!(paid(&f.state, 9999), 1002);
    assert_eq!(paid(&f.state, 9998), 0);
    let local = f.call(OWNER, "miner.order.transfer", r#"{"amount":9999}"#, 0);
    assert_eq!(local.status_code, 1002);
    let output = f.call(OWNER, "miner.order.transfer", r#"{"amount":9998}"#, 0);
    assert_eq!(output.status_code, 0);
    assert!(output.event_intents.is_empty());
    assert_eq!(output.outbound_intents.len(), 1);
    let sent = &output.outbound_intents[0];
    assert_eq!(sent.destination, OWNER);
    assert_eq!(sent.method_id, method("receive"));
    assert_eq!(sent.body, abi(b"{}"));
    // R3, G6: the measured reserve of the operator's `receive`, never the inbound reserve.
    assert_eq!(sent.fuel_fee_shells, miner_order_contract::RECEIVE_RESERVE);
    let input = frame(
        &f.state,
        OWNER,
        "miner.order.transfer",
        &abi(br#"{"amount":1}"#),
        (0, f.balance, 7),
        false,
        false,
    );
    let output = invoke(&input, false);
    assert_eq!(output.status_code, 0);
    assert_eq!(
        output.outbound_intents[0].fuel_fee_shells,
        miner_order_contract::RECEIVE_RESERVE
    );
    assert_eq!(
        sent.extra,
        vec![avm_contract_sdk::CurrencyAmount {
            currency_id: SHELL,
            amount: 9998
        }]
    );
}

#[test]
fn r1_r3_r6_authority_checks_compare_complete_internal_address() {
    for sender in [
        WALLET,
        avm_contract_sdk::AccountAddress {
            dapp_id: [0x99; 32],
            account_id: OWNER.account_id,
        },
    ] {
        let mut f = Fixture::ready();
        refused(
            &f.call(sender, "miner.order.set_hosting", r#"{"hosting":[]}"#, 0),
            1001,
        );
        refused(
            &f.call(sender, "miner.order.transfer", r#"{"amount":1}"#, 0),
            1001,
        );
    }
    for sender in [
        WALLET,
        avm_contract_sdk::AccountAddress {
            dapp_id: [0x99; 32],
            account_id: STORE.account_id,
        },
    ] {
        let mut f = Fixture::new();
        refused(
            &f.call(
                sender,
                "miner.order.admit",
                &format!(r#"{{"release_id":"{RELEASE}"}}"#),
                0,
            ),
            1001,
        );
    }
}

#[test]
fn r6_code_store_admission_is_idempotent_and_enables_orders() {
    let mut f = Fixture::new();
    assert_eq!(
        f.hosting(r#"[{"name":"dummy","number":7,"price":100}]"#)
            .status_code,
        0
    );
    refused(&f.order(100), 1802);
    for _ in 0..2 {
        let output = f.admit();
        assert_eq!(output.status_code, 0);
        assert!(output.event_intents.is_empty());
        assert!(output.outbound_intents.is_empty());
    }
    order_event(&f.order(100), 1, 7, b"dummy", 100);
}

#[test]
fn r6_duplicate_live_admission_preserves_retirement_then_fresh_admission_restores_orders() {
    let mut f = Fixture::ready();
    let cutoff = f.now + 1;
    let retire = |f: &mut Fixture, date: u32| {
        f.call(
            STORE,
            "miner.order.retire",
            &format!(r#"{{"release_id":"{RELEASE}","retire_at":{date}}}"#),
            0,
        )
    };

    assert_eq!(retire(&mut f, cutoff).status_code, 0);
    let scheduled = f.state.clone();
    assert_eq!(f.admit().status_code, 0);
    assert_eq!(f.state, scheduled);
    order_event(&f.order(100), 1, 7, b"dummy", 100);

    f.now = cutoff;
    let before_refusals = f.state.clone();
    refused(&f.order(100), 1802);
    refused(&retire(&mut f, cutoff + 1), 1802);
    assert_eq!(f.state, before_refusals);

    assert_eq!(f.admit().status_code, 0);
    order_event(&f.order(100), 2, 7, b"dummy", 100);
}

#[test]
fn r5_all_calls_reject_missing_duplicate_unknown_fields_and_invalid_abi() {
    let calls = [
        (
            OWNER,
            "miner.order.set_hosting",
            r#"{"hosting":[],"hosting":[]}"#,
        ),
        (OWNER, "miner.order.set_hosting", r#"{"hosting":[],"x":0}"#),
        (OWNER, "miner.order.transfer", r#"{"amount":1,"amount":2}"#),
        (OWNER, "miner.order.transfer", r#"{"amount":1,"x":0}"#),
        (OWNER, "miner.order.transfer", r#"{}"#),
        (
            STORE,
            "miner.order.admit",
            r#"{"release_id":"ab","release_id":"ab"}"#,
        ),
        (STORE, "miner.order.admit", r#"{}"#),
        (
            STORE,
            "miner.order.admit",
            r#"{"release_id":"abababababababababababababababababababababababababababababababab","x":0}"#,
        ),
        (
            WALLET,
            "miner.order.order",
            r#"{"provider":7,"provider":7,"release_id":"abababababababababababababababababababababababababababababababab"}"#,
        ),
        (
            WALLET,
            "miner.order.order",
            r#"{"provider":7,"release_id":"abababababababababababababababababababababababababababababababab","x":0}"#,
        ),
        (WALLET, "receive", r#"{"x":0}"#),
    ];
    for (sender, name, json) in calls {
        let mut f = Fixture::ready();
        refused(&f.call(sender, name, json, 100), 1002);
    }
    for name in [
        "miner.order.order",
        "miner.order.set_hosting",
        "miner.order.transfer",
        "miner.order.admit",
        "miner.order.retire",
        "receive",
    ] {
        for body in [
            b"{}".to_vec(),
            vec![],
            vec![255, 255, 255, 255],
            abi(b"{} ").into_iter().chain([0]).collect(),
        ] {
            let mut f = Fixture::ready();
            let sender = match name {
                "miner.order.admit" | "miner.order.retire" => STORE,
                _ => OWNER,
            };
            refused(&f.call_raw(sender, name, &body, 100), 1002);
        }
    }
}

#[test]
fn r5_numeric_and_release_encodings_are_strict_and_lossless() {
    let mut f = Fixture::ready();
    for provider in ["-1", "65536", "1.5", "7.0", "\"7\"", "null"] {
        refused(
            &f.call(
                WALLET,
                "miner.order.order",
                &format!(r#"{{"provider":{provider},"release_id":"{RELEASE}"}}"#),
                100,
            ),
            1002,
        );
    }
    for release in [
        "AB".repeat(32),
        "ab".repeat(31),
        format!("0x{RELEASE}"),
        "gg".repeat(32),
    ] {
        refused(
            &f.call(
                STORE,
                "miner.order.admit",
                &format!(r#"{{"release_id":"{release}"}}"#),
                0,
            ),
            1002,
        );
        refused(
            &f.call(
                WALLET,
                "miner.order.order",
                &format!(r#"{{"provider":7,"release_id":"{release}"}}"#),
                100,
            ),
            1002,
        );
    }
    for amount in [
        "-1",
        "1.0",
        "\"1\"",
        "340282366920938463463374607431768211456",
    ] {
        refused(
            &f.call(
                OWNER,
                "miner.order.transfer",
                &format!(r#"{{"amount":{amount}}}"#),
                0,
            ),
            1002,
        );
    }
}

#[test]
fn receive_is_empty_json_only_permissionless_and_does_not_create_an_order() {
    let mut f = Fixture::ready();
    let before = f.state.clone();
    let output = f.call(WALLET, "receive", "{}", 123);
    assert_eq!(output.status_code, 0);
    assert_eq!(f.state, before);
    assert!(output.event_intents.is_empty());
    assert!(output.outbound_intents.is_empty());
    order_event(&f.order(100), 1, 7, b"dummy", 100);
}

#[test]
fn external_pubkey_cannot_impersonate_owner_or_code_store_account() {
    let f = Fixture::ready();
    for (sender, name, body) in [
        (
            OWNER,
            "miner.order.set_hosting",
            r#"{"hosting":[]}"#.to_owned(),
        ),
        (OWNER, "miner.order.transfer", r#"{"amount":1}"#.to_owned()),
        (
            STORE,
            "miner.order.admit",
            format!(r#"{{"release_id":"{RELEASE}"}}"#),
        ),
        (
            OWNER,
            "miner.order.admit",
            format!(r#"{{"release_id":"{RELEASE}"}}"#),
        ),
        (
            STORE,
            "miner.order.retire",
            format!(r#"{{"release_id":"{RELEASE}","retire_at":1}}"#),
        ),
    ] {
        let frame = frame(
            &f.state,
            sender,
            name,
            &abi(body.as_bytes()),
            (0, f.balance, 0),
            false,
            true,
        );
        refused(&invoke(&frame, false), 1001);
    }
}

#[test]
fn r2_order_counter_exhaustion_never_wraps_or_commits_an_order() {
    let mut f = Fixture::ready();
    let key = f.state[4..36].to_vec();
    let json = &f.state[36..];
    let mut stored: serde_json::Value =
        serde_json::from_slice(json).expect("saved ABI bytes JSON state");
    assert!(
        stored.get("orders").is_some(),
        "state exposes the stored R2 u64 counter"
    );
    stored["orders"] = serde_json::json!(u64::MAX);
    f.state = abi(&[key, serde_json::to_vec(&stored).unwrap()].concat());
    let before = f.state.clone();
    refused(&f.order(100), 1002);
    assert_eq!(f.state, before);
}

#[test]
fn corrupted_saved_state_fails_without_application_effects() {
    let mut f = Fixture::ready();
    for state in [vec![], abi(b"not-json"), abi(b"{}"), abi(b"null")] {
        f.state = state;
        refused(&f.order(100), 1002);
    }
}

#[test]
fn r2_paid_reverse_route_change_pays_its_reserve_and_delivery_from_excess() {
    let f = Fixture::ready();
    let body = abi(format!(r#"{{"provider":7,"release_id":"{RELEASE}"}}"#).as_bytes());
    // A successfully admitted nonzero ordinary inbound reserve identifies the
    // paid reverse route in the immutable routing view. The change carries the
    // measured reserve of the wallet's `receive`, not the inbound 50 (G6, R2).
    // The pinned delivery price is one SHELL. Actual owner debits are qualified separately.
    let reserve = miner_order_contract::RECEIVE_RESERVE;
    assert_ne!(reserve, 50);
    let route = tee_market_api::MINER_ORDER_REFUND_FUNDING;
    for (attached, expected) in [
        (100, None),
        (100 + route + 1, Some(1u128)),
        (100 + route + 49, Some(49)),
    ] {
        let input = frame(
            &f.state,
            WALLET,
            "miner.order.order",
            &body,
            (attached, f.balance, 50),
            false,
            false,
        );
        let output = invoke(&input, false);
        order_event(&output, 1, 7, b"dummy", 100);
        if let Some(amount) = expected {
            assert_eq!(output.outbound_intents.len(), 1);
            let send = &output.outbound_intents[0];
            assert_eq!(send.destination, WALLET);
            assert_eq!(send.method_id, method("receive"));
            assert_eq!(send.body, abi(b"{}"));
            assert_eq!(send.fuel_fee_shells, reserve);
            assert_eq!(
                send.extra,
                vec![avm_contract_sdk::CurrencyAmount {
                    currency_id: SHELL,
                    amount
                }]
            );
        } else {
            assert!(
                output.outbound_intents.is_empty(),
                "no positive change remains after its own fee"
            );
        }
    }
}

#[test]
fn r5_callbacks_cannot_authorize_management_or_place_an_order() {
    let f = Fixture::ready();
    for (sender, method_name, json, value) in [
        (
            OWNER,
            "miner.order.set_hosting",
            r#"{"hosting":[]}"#.to_owned(),
            0,
        ),
        (
            OWNER,
            "miner.order.transfer",
            r#"{"amount":1}"#.to_owned(),
            0,
        ),
        (
            STORE,
            "miner.order.admit",
            format!(r#"{{"release_id":"{RELEASE}"}}"#),
            0,
        ),
        (
            OWNER,
            "miner.order.admit",
            format!(r#"{{"release_id":"{RELEASE}"}}"#),
            0,
        ),
        (
            STORE,
            "miner.order.retire",
            format!(r#"{{"release_id":"{RELEASE}","retire_at":1}}"#),
            0,
        ),
        (
            WALLET,
            "miner.order.order",
            format!(r#"{{"provider":7,"release_id":"{RELEASE}"}}"#),
            100,
        ),
    ] {
        let body = abi(json.as_bytes());
        let mut input = frame(
            &f.state,
            sender,
            method_name,
            &body,
            (value, f.balance, 0),
            false,
            false,
        );
        // ACMI ends with the canonical message followed by its output-mode suffix.
        let message_start = input.len() - 8 - (176 + 20 + body.len());
        input[message_start + 1] |= 1;
        let message_length = (176 + 100 + 20 + body.len()) as u32;
        input[message_start - 4..message_start].copy_from_slice(&message_length.to_le_bytes());
        let header = [
            [0x77; 32].to_vec(),
            address_bytes(ORDER),
            0u32.to_le_bytes().to_vec(),
        ]
        .concat();
        input.splice(message_start + 176..message_start + 176, header);
        let output = invoke(&input, false);
        if method_name == "miner.order.transfer" {
            // A genuine terminal callback ignores its body: this is not an
            // operator withdrawal even when the body contains an amount.
            assert_eq!(output.status_code, 0);
            assert!(output.outbound_intents.is_empty() && output.callback_intents.is_empty());
            assert!(output.event_intents.is_empty());
            assert_eq!(state(&output), f.state);
        } else {
            refused(&output, 1001);
        }
    }
}

/// K1: the GOSH multisig's address is `{dapp_id = owner_id, account_id = owner_id}`,
/// and a rule that accepts a call only from it compares the sender's whole address.
#[test]
fn k1_owner_is_the_multisig_whole_address_owner_id_owner_id() {
    assert_eq!(
        OWNER.dapp_id, OWNER.account_id,
        "the GOSH DApp id is the multisig's account id"
    );
    let mut f = Fixture::new();
    assert_eq!(
        f.call(OWNER, "miner.order.set_hosting", r#"{"hosting":[]}"#, 0)
            .status_code,
        0
    );
    // Deployed in another DApp, that DApp joined with owner_id is not the multisig.
    let elsewhere = avm_contract_sdk::AccountAddress {
        dapp_id: [0x77; 32],
        account_id: ORDER.account_id,
    };
    let state = state(&invoke(&at(deployment(), elsewhere), true));
    let impostor = avm_contract_sdk::AccountAddress {
        dapp_id: elsewhere.dapp_id,
        account_id: OWNER.account_id,
    };
    for (sender, status) in [(impostor, 1001), (OWNER, 0)] {
        let call = frame(
            &state,
            sender,
            "miner.order.set_hosting",
            &abi(br#"{"hosting":[]}"#),
            (0, 10_000, 0),
            false,
            false,
        );
        assert_eq!(invoke(&at(call, elsewhere), false).status_code, status);
    }
}

/// G6, R6: admission and retirement with the widest body, the AVM mode
/// threshold, and the serialized patch capacity. The verifier stand replays
/// the cases written to `CARGO_TARGET_TMPDIR` against the order module.
#[test]
fn g6_r6_admit_and_retire_at_512_ids_at_the_largest_state_and_body() {
    use avm_contract_sdk::StateUpdate;
    let id = |index: usize| {
        let mut id = [255; 32];
        id[30] = 100 + (index / 156) as u8;
        id[31] = 100 + (index % 156) as u8;
        id
    };
    // Four entries of the widest form, and one that fills the rest of the 410 bytes.
    let widest = |number: u16| {
        format!(
            r#"{{"number":{number},"name":"{}","price":{}}}"#,
            "n".repeat(16),
            u128::MAX
        )
    };
    let hosting = format!(
        r#"[{},{},{},{},{{"number":65531,"name":"{}","price":0}}]"#,
        widest(65535),
        widest(65534),
        widest(65533),
        widest(65532),
        "n".repeat(8)
    );
    assert_eq!(hosting.len(), 410);
    let initial = Fixture::new().state;
    let fields = std::str::from_utf8(&initial[36..])
        .unwrap()
        .strip_suffix(r#""hosting":[],"orders":0,"admitted":[]}"#)
        .unwrap()
        .to_string();
    let encode = |admitted: &[([u8; 32], u64)]| {
        let json = format!(
            r#"{fields}"hosting":{hosting},"orders":{},"admitted":{}}}"#,
            u64::MAX,
            serde_json::to_string(admitted).unwrap()
        );
        abi(&[&initial[4..36], json.as_bytes()].concat())
    };
    let empty_bytes = encode(&[]).len();
    let row_bytes = encode(&[(id(0), u64::MAX)]).len() - empty_bytes + 1;
    let capacity = (262_144 - empty_bytes + 1) / row_bytes;
    assert!(capacity > 513);
    let mut cases = String::new();
    for (name, target, patch, held, status) in [
        ("admit", 511, false, 511, 0),
        ("admit", 511, true, 511, 0),
        ("admit", 511, false, 512, 0),
        ("admit", 511, true, 512, 0),
        ("retire", 511, false, 512, 0),
        ("retire", 511, true, 512, 0),
        ("admit", capacity - 1, true, capacity - 1, 0),
        ("admit", capacity - 1, true, capacity, 0),
        ("admit", capacity, true, capacity, 1004),
        ("retire", capacity - 1, true, capacity, 0),
    ] {
        let release = hex(&id(target));
        let mut body = if name == "retire" {
            format!(
                r#"{{"release_id":"{release}","retire_at":{}}}"#,
                u64::MAX - 1
            )
        } else {
            format!(r#"{{"release_id":"{release}"}}"#)
        }
        .into_bytes();
        body.resize(65_532, b' ');
        let body = abi(&body);
        let mut admitted: Vec<_> = (0..held).map(|index| (id(index), u64::MAX)).collect();
        if !patch {
            // A byte of 99 instead of 255 takes one decimal digit less.
            for index in 0..encode(&admitted).len() - 65_536 {
                admitted[index / 30].0[index % 30] = 99;
            }
        }
        let state = encode(&admitted);
        assert_eq!(state.len() > 65_536, patch);
        assert!(patch || state.len() == 65_536);
        let mut input = frame(
            &state,
            STORE,
            &format!("miner.order.{name}"),
            &body,
            (0, 10_000, 0),
            false,
            false,
        );
        input[252] = u8::from(patch);
        let output = invoke(&input, false);
        assert_eq!(output.status_code, status);
        if status == 0 {
            let next = match output.state_update.as_ref().unwrap() {
                StateUpdate::FullReplace(bytes) if !patch => bytes.clone(),
                StateUpdate::DataPatchList(patches) if patch => {
                    assert!(patches.len() <= common::MAX_PATCH_RANGES);
                    assert!(patches.iter().map(|p| p.new_bytes.len()).sum::<usize>() < state.len());
                    common::testing::apply(&state, patches)
                }
                _ => panic!("the required state output mode"),
            };
            if name == "retire" {
                admitted[target].1 = u64::MAX - 1;
            } else if target == held {
                admitted.push((id(target), u64::MAX));
            }
            assert_eq!(next, encode(&admitted));
        } else {
            refused(&output, status);
        }
        let expected = avm_contract_sdk::encode_message_output(&output).unwrap();
        let case = serde_json::json!({"case":format!("g6-{name}"),"entrypoint":"process_message","input":hex(&input),
            "output":hex(&expected),"vm_status":0,"fuel_budget":1_031_871_955_u64,"output_cap":1_048_576});
        cases.push_str(&format!("{case}\n"));
    }
    let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(directory).unwrap();
    std::fs::write(directory.join("g6.jsonl"), cases).unwrap();
}
