//! K3: what a certification, an association and a turnover decision are keyed by, the cutoff
//! inside one block, and the literal records of the class.
use super::*;

const SECOND: Hash = [0x0f; 32];

fn retired(state: &[u8], at: u32, time: u32) -> Vec<u8> {
    testing::state(&run(
        state,
        multisig(),
        crate::CODE_STORE_RETIRE_DAUGHTER,
        retire_body(&DAUGHTER, at.into()),
        time,
    ))
}

/// `ready()` with a second allowed operator.
fn two_operators() -> Vec<u8> {
    testing::state(&run(
        &ready(),
        multisig(),
        crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
        allow_body(&DAUGHTER, &SECOND, &binding()),
        NOW,
    ))
}

fn turnover(state: &[u8], from: Address) -> MessageOutput {
    run(
        state,
        avm(from),
        crate::ORDER_TRANSFER,
        abi(r#"{"module_generation":1,"order":7}"#),
        NOW,
    )
}

/// Every event field is `Data`, except these numbers and the native address.
fn assert_kinds(out: &MessageOutput) {
    for e in &out.event_intents {
        let fields = testing::fields(e);
        let typed: Vec<_> = fields
            .iter()
            .map(|(name, bytes)| {
                let value = match name.as_str() {
                    "retire_at" | "module_generation" | "order" | "part" | "parts" => {
                        EventValue::U64(u64::from_le_bytes(bytes.as_slice().try_into().unwrap()))
                    }
                    "order_contract" => EventValue::Address(AccountAddress {
                        dapp_id: bytes[..32].try_into().unwrap(),
                        account_id: bytes[32..].try_into().unwrap(),
                    }),
                    _ => EventValue::Data(bytes.clone()),
                };
                (name.as_str(), value)
            })
            .collect();
        assert_eq!(
            e.fields_binary,
            common::event_fields(&typed),
            "{}",
            e.event_name
        );
    }
}

/// K3: the profile digest belongs to the key: two profiles of one release are two associations
/// of the same order contract, each notified with its own digest.
#[test]
fn two_profiles_of_a_release_are_two_associations_of_one_operator() {
    let first = module_profile(&DAUGHTER);
    let second = HostingProfile {
        provider_id: "other".into(),
        ..first.clone()
    };
    let mut m = manifest(&DAUGHTER, "snp", None);
    m.hosting_profiles.push(second.clone());
    m.hosting_profiles.sort_by_key(|p| p.sha256());
    let s = add(&fresh(), &publication(0x40, &[]));
    let mut s = testing::state(&run(
        &s,
        multisig(),
        crate::CODE_STORE_ADD_DAUGHTER,
        opening_body(&DAUGHTER, "snp", &m, &network_release(), None),
        NOW,
    ));
    let body = allow_body(&DAUGHTER, &OPERATOR, &binding());
    let body = String::from_utf8(body[4..].to_vec()).unwrap();
    for (profile, name) in [(&first, "vpsbg"), (&second, "other")] {
        let own = body.replace(&hexs(&first.sha256()), &hexs(&profile.sha256()));
        let out = run(
            &s,
            multisig(),
            crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
            abi(&own),
            NOW,
        );
        s = testing::state(&out);
        let [sent] = &out.outbound_intents[..] else {
            panic!("one notice: {out:?}")
        };
        assert_eq!(sent.destination, avm(order_of(&OPERATOR)));
        let text = String::from_utf8(sent.body[4..].to_vec()).unwrap();
        assert!(text.contains(&format!(
            r#""hosting_profile_sha256":"{}""#,
            hexs(&profile.sha256())
        )));
        assert!(text.contains(&format!(r#""provider_name":"{name}""#)));
        assert_kinds(&out);
    }
    let expected = [&first, &second].map(|p| daughter::Association {
        order_contract: order_of(&OPERATOR).0,
        profile_sha256: p.sha256(),
        binding: binding(),
    });
    assert_eq!(daughters(&s).releases[0].orders, expected);
}

/// K3: the retirement body has exactly its two members, and a class change without room in the
/// account state is `full` as a whole.
#[test]
fn a_retirement_body_is_exact_and_an_admission_without_room_is_full() {
    let s = ready();
    let id = hexs(&DAUGHTER);
    for bad in [
        format!(r#"{{"release_id":"{id}"}}"#),
        r#"{"retire_at":9005}"#.into(),
        format!(r#"{{"release_id":"{id}","retire_at":9005,"x":1}}"#),
        format!(r#"{{"release_id":"{id}","retire_at":"9005"}}"#),
        format!(
            r#"{{"release_id":"{}","retire_at":9005}}"#,
            id.to_uppercase()
        ),
    ] {
        let method = crate::CODE_STORE_RETIRE_DAUGHTER;
        assert_refused(
            &run(&s, multisig(), method, abi(&bad), NOW),
            status::MALFORMED,
        );
    }
    assert_eq!(MAX_STATE, 4_194_304);
    let id = [0xd2; 32];
    for (method, body) in [
        (
            crate::CODE_STORE_ADD_DAUGHTER,
            add_daughter_body(&id, "snp", None),
        ),
        (
            crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
            allow_body(&DAUGHTER, &SECOND, &binding()),
        ),
    ] {
        let grows = testing::state(&run(&s, multisig(), method, body.clone(), NOW)).len() - s.len();
        let fits = padded(MAX_STATE - grows);
        let out = run(&fits, multisig(), method, body.clone(), NOW);
        assert_eq!(testing::state(&out).len(), MAX_STATE);
        let short = padded(MAX_STATE - grows + 1);
        assert_refused(&run(&short, multisig(), method, body, NOW), status::FULL);
    }
}

/// K3: without a serving publication no delivery is certified.
#[test]
fn a_delivery_before_any_publication_is_not_ready() {
    let s = testing::state(&run(
        &fresh(),
        multisig(),
        crate::CODE_STORE_ADD_DAUGHTER,
        add_daughter_body(&DAUGHTER, "snp", None),
        NOW,
    ));
    assert_refused(&deliver(&s, &fields(), None, NOW), status::NOT_READY);
}

/// K3: at one block time the execution order decides: a retirement that ran first closes, a
/// certification that ran first stays pending and is relayed.
#[test]
fn the_execution_order_decides_a_retirement_and_a_certification_of_one_block() {
    let s = ready();
    assert_refused(
        &deliver(&retired(&s, NOW, NOW), &fields(), None, NOW),
        status::CLOSED,
    );
    let certified = testing::state(&deliver(&s, &fields(), None, NOW));
    let r = retired(&certified, NOW, NOW);
    assert_eq!(daughters(&r).pending, daughters(&certified).pending);
    assert_eq!(daughters(&r).pending.len(), 1);
    let out = deliver(&r, &fields(), Some("record"), NOW);
    assert_eq!(out.outbound_intents.len(), 1);
}

/// K3, C11: a certification belongs to its order contract, order and generation; the same order
/// number of another operator, or of the next generation, is certified beside it.
#[test]
fn a_certification_is_keyed_by_its_contract_order_and_generation() {
    let s = two_operators();
    let first = fields();
    let s = testing::state(&deliver(&s, &first, None, NOW));
    let mut second = first.clone();
    second.order_contract = order_of(&SECOND);
    let out = deliver(&s, &second, None, NOW);
    assert_eq!(names(&out), ["deploy.daughter.delivered"]);
    assert_eq!(out.outbound_intents[0].destination, avm(order_of(&SECOND)));
    let s = add(&testing::state(&out), &publication(0x41, &[]));
    let mut later = first.clone();
    later.module = [0x41; 32];
    later.submitting = [0x41; 32];
    later.generation = 2;
    let out = deliver(&s, &later, None, NOW);
    assert_eq!(names(&out), ["deploy.daughter.delivered"]);
    assert_kinds(&out);
    let s = testing::state(&out);
    let pending: Vec<_> = daughters(&s)
        .pending
        .iter()
        .map(|p| (p.order_contract, p.order, p.module_generation))
        .collect();
    let (one, two) = (order_of(&OPERATOR).0, order_of(&SECOND).0);
    let mut expected = [(one, 7, 1), (two, 7, 1), (one, 7, 2)];
    expected.sort_unstable();
    assert_eq!(pending, expected);

    // G11: the receipt of one leaves the others, and the callback asks for nothing further.
    let handler = crate::ORDER_DAUGHTER_DELIVERED;
    let failed = callback(&s, avm(first.order_contract), handler, 1006, Vec::new());
    let done = callback(&s, avm(first.order_contract), handler, 0, receipt(&first));
    for out in [&failed, &done] {
        assert_eq!(out.status_code, 0);
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
    }
    assert_eq!(names(&failed), ["tee.call.failed"]);
    let left: Vec<_> = daughters(&testing::state(&done))
        .pending
        .iter()
        .map(|p| (p.order_contract, p.order, p.module_generation))
        .collect();
    let mut expected = [(two, 7, 1), (one, 7, 2)];
    expected.sort_unstable();
    assert_eq!(left, expected);
    // Each receipt discards the certification of its own contract and generation.
    let answered = |f: &Fields| {
        let done = callback(&s, avm(f.order_contract), handler, 0, receipt(f));
        daughters(&testing::state(&done))
            .pending
            .iter()
            .map(|p| (p.order_contract, p.order, p.module_generation))
            .collect::<Vec<_>>()
    };
    assert_eq!(answered(&second), [(one, 7, 1), (one, 7, 2)]);
    let mut expected = [(one, 7, 1), (two, 7, 1)];
    expected.sort_unstable();
    assert_eq!(answered(&later), expected);
}

/// G11: the matching receipt takes back exactly what the certification wrote.
#[test]
fn a_matching_receipt_restores_the_state_before_the_certification() {
    let s = ready();
    let f = fields();
    let certified = testing::state(&deliver(&s, &f, None, NOW));
    let handler = crate::ORDER_DAUGHTER_DELIVERED;
    let done = callback(&certified, avm(f.order_contract), handler, 0, receipt(&f));
    assert_eq!(testing::state(&done), s);
}

/// K3: a pending certification stops the turnover of its own order contract only.
#[test]
fn a_pending_order_of_one_contract_does_not_hold_the_refund_of_another() {
    let s = testing::state(&deliver(&two_operators(), &fields(), None, NOW));
    let s = add(&s, &publication(0x41, &[]));
    assert_refused(&turnover(&s, order_of(&OPERATOR)), status::NOT_READY);
    let out = turnover(&s, order_of(&SECOND));
    assert_eq!(names(&out), ["deploy.daughter.refund_authorized"]);
    assert_eq!(out.outbound_intents[0].destination, avm(order_of(&SECOND)));
    assert_kinds(&out);
}

/// GOSH Sandbox Security Protocol §2: `retire_at` and `module_generation` are U64, every other
/// member of the class events is Data.
#[test]
fn the_class_events_have_their_native_value_kinds() {
    let s = add(&fresh(), &publication(0x40, &[]));
    let admitted = run(
        &s,
        multisig(),
        crate::CODE_STORE_ADD_DAUGHTER,
        add_daughter_body(&DAUGHTER, "snp", None),
        NOW,
    );
    let retiring = run(
        &ready(),
        multisig(),
        crate::CODE_STORE_RETIRE_DAUGHTER,
        retire_body(&DAUGHTER, 9_005),
        NOW,
    );
    assert!(!testing::joined_numbered(
        &admitted.event_intents,
        "tee.daughter_release.body",
        "data"
    )
    .is_empty());
    assert_eq!(retiring.event_intents.len(), 1);
    for out in [admitted, retiring] {
        assert_kinds(&out);
    }
}

/// G11: a refused order call comes back to an isolated execution of this contract.
#[test]
fn the_built_descriptor_isolates_each_message() {
    let manifest = include_str!("../../avm-contract.toml");
    let mode = manifest
        .lines()
        .find(|l| l.trim_start().starts_with("execution_mode"));
    assert_eq!(mode, Some(r#"execution_mode = "message_isolated""#));
}

/// G11: the answer of R7 finds its commitment at the end of the largest daughter section, in a state
/// of the largest size; a receipt removes exactly it and a refusal keeps every record.
#[test]
fn g11_the_answer_of_r7_commits_at_the_largest_state() {
    let mut f = fields();
    f.order = u64::MAX;
    let certify = |state: &[u8]| {
        let mut c = funded_call(
            avm(me()),
            Caller::Internal(nitro()),
            crate::ORDER_DAUGHTER_DELIVERED,
            delivered_body(&f, None),
            NOW,
        );
        c.mode = StateOutputMode::DataPatchList;
        testing::call::<CodeStore>(state, c)
    };
    // A pending record takes 144 bytes; the most that a certification's patch still keeps.
    let mut pending = common::MAX_PATCH_BYTES / 144 + 1;
    let mut before = filled(MAX_STATE - 144, pending);
    while certify(&before).status_code != 0 {
        pending -= 1;
        before = filled(MAX_STATE - 144, pending);
    }
    let out = certify(&before);
    let [_] = &out.callback_intents[..] else {
        panic!("one callback: {out:?}")
    };
    let state = testing::applied(&before, &out);
    assert_eq!(state.len(), MAX_STATE);
    assert_eq!(daughters(&state).pending.len(), pending + 1);

    let answer = |status_code, body| {
        let h = crate::ORDER_DAUGHTER_DELIVERED;
        let r7 = Caller::Internal(avm(f.order_contract));
        let mut c = funded_call(avm(me()), r7, h, body, NOW);
        c.callback = Some(CallbackHeader {
            cause_msg_hash: [9; 32],
            cause_address: avm(me()),
            status_code,
        });
        c.mode = StateOutputMode::DataPatchList;
        c
    };
    let (receipt, refusal) = (answer(0, receipt(&f)), answer(1006, Vec::new()));
    let done = testing::call::<CodeStore>(&state, receipt);
    assert_eq!(done.status_code, 0);
    assert_eq!(testing::applied(&state, &done), before);
    let failed = testing::call::<CodeStore>(&state, refusal);
    assert_eq!(names(&failed), [daughter::CALL_FAILED]);
    assert_eq!(testing::applied(&state, &failed), state);
}

/// K4: an upgrade between two steps changes nothing of the daughters in flight: the same later
/// messages give the same outputs, with the same recipients and amounts, as without it.
#[test]
fn an_upgrade_keeps_every_daughter_in_flight() {
    let mut second = fields();
    second.order = 8;
    // One certification waits for its receipt; the order 7 is not certified.
    let open = testing::state(&deliver(&ready(), &second, None, NOW));
    let body = [&b"ACUG"[..], &[0x71; 32], &[0x72; 32], &[0; 4]].concat();
    let out = run(&open, multisig(), method::CODE_UPGRADE, body, NOW);
    assert_eq!(out.status_code, 0);
    assert!(out.code_upgrade_intent.is_some());
    let upgraded = testing::applied(&open, &out);
    assert_eq!(upgraded, open);
    let steps = |mut s: Vec<u8>| {
        let mut outputs = Vec::new();
        let mut take = |s: &mut Vec<u8>, out: MessageOutput| {
            assert_eq!(out.status_code, 0, "{out:?}");
            *s = testing::applied(s, &out);
            outputs.push(out);
        };
        let r7 = avm(second.order_contract);
        let h = crate::ORDER_DAUGHTER_DELIVERED;
        let out = callback(&s, r7, h, 0, receipt(&second));
        take(&mut s, out);
        let next = add(&s, &publication(0x41, &[]));
        s = next;
        let out = turnover(&s, order_of(&OPERATOR));
        take(&mut s, out);
        let out = testing::call::<CodeStore>(&s, {
            let mut c = funded_call(
                avm(me()),
                Caller::Internal(multisig()),
                crate::CODE_STORE_RETIRE_DAUGHTER,
                retire_body(&DAUGHTER, 9_005),
                NOW,
            );
            c.mode = StateOutputMode::FullReplace;
            c
        });
        take(&mut s, out);
        (s, outputs)
    };
    let (plain, expected) = steps(open);
    let (state, outputs) = steps(upgraded);
    assert_eq!(state, plain);
    assert_eq!(outputs, expected);
    assert_eq!(outputs.len(), 3);
    assert!(daughters(&state).pending.is_empty());
    let [turned] = &outputs[1].outbound_intents[..] else {
        panic!("one decision: {:?}", outputs[1])
    };
    assert_eq!(turned.destination, avm(order_of(&OPERATOR)));
}

/// Capture the actual native request/callback input bytes for SDK replay. The
/// test's ordinary Call fixture serializes no callback metadata by default.
fn ticket_vector(name: &str, state: &[u8], call: &Call, request: Option<u64>) {
    let Ok(path) = std::env::var("MARKET_K3_TICKET_VECTORS") else {
        return;
    };
    use std::io::Write;
    let mut raw = testing::raw_input(state, call);
    let n = 176 + call.body.len() + 20 * call.value.len();
    let at = raw.len() - 4 - n;
    let fields = if let Some(handler) = request {
        raw[at + 1] = 4;
        handler.to_le_bytes().to_vec()
    } else if let Some(c) = call.callback {
        raw[at + 1] = 1;
        [
            &c.cause_msg_hash[..],
            &c.cause_address.dapp_id,
            &c.cause_address.account_id,
            &c.status_code.to_le_bytes(),
        ]
        .concat()
    } else {
        Vec::new()
    };
    raw[at - 4..at].copy_from_slice(&((n + fields.len()) as u32).to_le_bytes());
    raw.splice(at + 176..at + 176, fields);
    let output = CodeStore::process_message(decode_message_input(&raw).unwrap());
    let output = encode_message_output(&output).unwrap();
    // Nitro already attaches 108 base SHELL units to its notification. The
    // callback budget here is a separate synthetic paid-preview allowance.
    let reserve = if request.is_some() { 108u64 } else { 1000 };
    let fuel = reserve * 1_000_000;
    let row = format!(
        r#"{{"name":"{name}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":{fuel},"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"{reserve}","route":"paid","remainder":"burn"}}}}"#,
        hexs(&raw),
        hexs(&output)
    );
    writeln!(
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap(),
        "{row}"
    )
    .unwrap();
}

#[test]
fn delivery_ticket_is_forwarded_and_failure_receipt_keeps_exact_pending_identity() {
    let state = two_operators();
    let first = fields();
    let mut second = first.clone();
    second.order_contract = order_of(&SECOND);
    let ticket = |sequence| {
        common::daughter_ticket::handler(sequence, crate::ORDER_DAUGHTER_DELIVERED).unwrap()
    };
    let call = |state: &[u8], f: &Fields, sequence| {
        let call = funded_call(
            avm(me()),
            Caller::Internal(nitro()),
            crate::ORDER_DAUGHTER_DELIVERED,
            delivered_body(f, None),
            NOW,
        );
        ticket_vector(
            &format!("k3-ticket-delivery-{sequence}"),
            state,
            &call,
            Some(ticket(sequence)),
        );
        testing::call_with_callback_request::<CodeStore>(state, call, ticket(sequence))
    };
    let out = call(&state, &first, 1);
    assert_eq!(out.status_code, 0);
    assert_eq!(out.callback_intents[0].handler_method_id, ticket(1));
    let sent: std::collections::BTreeMap<_, _> = testing::fields(
        out.event_intents
            .iter()
            .find(|e| e.event_name == "tee.call.sent")
            .unwrap(),
    )
    .into_iter()
    .collect();
    assert_eq!(sent["ticket"], ticket(1).to_le_bytes());
    assert_eq!(sent["answer_sha256"], first.answer);
    let state = testing::state(&out);
    let out = call(&state, &second, 2);
    assert_eq!(out.status_code, 0);
    assert_eq!(out.callback_intents[0].handler_method_id, ticket(2));
    let state = testing::state(&out);
    for (f, sequence) in [(&second, 2), (&first, 1)] {
        let mut call = funded_call(
            avm(me()),
            Caller::Internal(avm(f.order_contract)),
            ticket(sequence),
            Vec::new(),
            NOW,
        );
        call.callback = Some(CallbackHeader {
            cause_msg_hash: [9; 32],
            cause_address: avm(me()),
            status_code: 1006,
        });
        ticket_vector(
            &format!("k3-ticket-failure-{sequence}"),
            &state,
            &call,
            None,
        );
        let failure = callback(
            &state,
            avm(f.order_contract),
            ticket(sequence),
            1006,
            Vec::new(),
        );
        assert_eq!(testing::state(&failure), state);
        let fields: std::collections::BTreeMap<_, _> = testing::fields(&failure.event_intents[0])
            .into_iter()
            .collect();
        assert_eq!(fields["ticket"], ticket(sequence).to_le_bytes());
        assert_eq!(
            fields["method"],
            crate::ORDER_DAUGHTER_DELIVERED.to_le_bytes()
        );
    }
    let mut call = funded_call(
        avm(me()),
        Caller::Internal(avm(first.order_contract)),
        ticket(1),
        receipt(&first),
        NOW,
    );
    call.callback = Some(CallbackHeader {
        cause_msg_hash: [9; 32],
        cause_address: avm(me()),
        status_code: 0,
    });
    ticket_vector("k3-ticket-success", &state, &call, None);
    let mut wrong_dapp = avm(first.order_contract);
    wrong_dapp.dapp_id[0] ^= 1;
    assert_refused(
        &callback(&state, wrong_dapp, ticket(1), 1006, Vec::new()),
        status::UNAUTHORIZED,
    );
    let wrong_class =
        common::daughter_ticket::handler(1, common::daughter_ticket::DELETED).unwrap();
    assert_refused(
        &callback(
            &state,
            avm(first.order_contract),
            wrong_class,
            1006,
            Vec::new(),
        ),
        status::UNAUTHORIZED,
    );
    let wrong_call = funded_call(
        avm(me()),
        Caller::Internal(nitro()),
        crate::ORDER_DAUGHTER_DELIVERED,
        delivered_body(&first, Some("record")),
        NOW,
    );
    assert_refused(
        &testing::call_with_callback_request::<CodeStore>(&state, wrong_call, wrong_class),
        status::UNAUTHORIZED,
    );
    let done = callback(
        &state,
        avm(first.order_contract),
        ticket(1),
        0,
        receipt(&first),
    );
    let state = testing::state(&done);
    let duplicate = callback(
        &state,
        avm(first.order_contract),
        ticket(1),
        0,
        receipt(&first),
    );
    assert_eq!(testing::state(&duplicate), state);
    assert_eq!(daughters(&state).pending.len(), 1);
    let done = callback(
        &state,
        avm(second.order_contract),
        ticket(2),
        0,
        receipt(&second),
    );
    assert!(daughters(&testing::state(&done)).pending.is_empty());
}

#[test]
fn exact_ticket_forward_and_success_at_the_largest_state() {
    let mut f = fields();
    f.order = u64::MAX;
    let ticket = common::daughter_ticket::handler(1, crate::ORDER_DAUGHTER_DELIVERED).unwrap();
    let request = |state: &[u8]| {
        let mut call = funded_call(
            avm(me()),
            Caller::Internal(nitro()),
            crate::ORDER_DAUGHTER_DELIVERED,
            delivered_body(&f, None),
            NOW,
        );
        call.mode = StateOutputMode::DataPatchList;
        let out = testing::call_with_callback_request::<CodeStore>(state, call.clone(), ticket);
        (call, out)
    };
    let mut pending = common::MAX_PATCH_BYTES / 144 + 1;
    let mut before = filled(MAX_STATE - 144, pending);
    while request(&before).1.status_code != 0 {
        pending -= 1;
        before = filled(MAX_STATE - 144, pending);
    }
    let (call, out) = request(&before);
    ticket_vector("k3-max-tagged-forward", &before, &call, Some(ticket));
    assert_eq!(out.callback_intents[0].handler_method_id, ticket);
    let state = testing::applied(&before, &out);
    assert_eq!(state.len(), MAX_STATE);
    let r7 = Caller::Internal(avm(f.order_contract));
    let mut receipt = funded_call(avm(me()), r7, ticket, receipt(&f), NOW);
    receipt.callback = Some(CallbackHeader {
        cause_msg_hash: [9; 32],
        cause_address: avm(me()),
        status_code: 0,
    });
    receipt.mode = StateOutputMode::DataPatchList;
    ticket_vector("k3-max-tagged-success", &state, &receipt, None);
    let done = testing::call::<CodeStore>(&state, receipt);
    assert_eq!(testing::applied(&state, &done), before);
}
