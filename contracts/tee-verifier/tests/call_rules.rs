//! What every call of a verifier contract needs, takes and publishes (M V1, V4, V10; T section 20.3).
mod support;

use avm_contract_sdk::{AccountAddress, MessageOutput, CODE_UPGRADE_METHOD_ID};
use serde_json::{json, Value};
use support::*;

/// `method` with `body` from `sender` to this contract's account in the DApp `dapp`.
fn call_in(
    dapp: [u8; 32],
    state: &[u8],
    sender: AccountAddress,
    method: u64,
    body: &[u8],
) -> MessageOutput {
    let mut bytes = frame_paying(state, sender, "", body, NOW, false, PAID);
    let wire = 290 + state.len();
    bytes[wire + 8..wire + 16].copy_from_slice(&method.to_le_bytes());
    // The receiver's DApp stands in the context and in the message.
    for at in [156, wire + 112] {
        assert_eq!(bytes[at..at + 32], DAPP);
        bytes[at..at + 32].copy_from_slice(&dapp);
    }
    if method == support::method("tee.deploy_answer_v2") {
        owner::attach_event(
            &mut bytes,
            wire - 4,
            owner::Module::new().address,
            &owner::proof(0x11),
        );
    }
    invoke(&bytes, false)
}

/// V1, K1: every call but `receive` is `malformed` when the contract's DApp is not its deploy's
/// `owner_id`, or when its state is not in the contract's own encoding.
#[test]
fn v1_every_call_but_receive_needs_the_gosh_dapp_and_the_contracts_own_state() {
    let mut f = Fixture::new();
    assert_eq!(f.admit(RELEASE, measurements(), vec![]).status_code, 0);
    let nonce = f.challenge(WALLET, 0);
    #[cfg(feature = "snp")]
    let verify = snp_verify(nonce, synthetic::ReportCase::Good);
    #[cfg(feature = "tdx")]
    let verify = tdx_fixture(nonce)["verify"].clone();
    #[cfg(feature = "nitro")]
    let verify = nitro_fixture(nonce, WALLET)["verify"].clone();
    let body = |value: &Value| abi(&json_bytes(value).unwrap());
    let release = hex::encode(RELEASE);
    let mut calls = vec![
        (
            "tee.admit",
            store(),
            body(
                &json!({"release_id":release,"measurements":measurements(),"csp_ids":[],"module":false}),
            ),
        ),
        (
            "tee.retire",
            store(),
            body(&json!({"release_id":release,"retire_at":NOW})),
        ),
        ("tee.challenge", OTHER, body(&json!({}))),
        ("tee.verify", WALLET, body(&verify)),
        (
            "tee.set_times",
            OWNER,
            body(&json!({"challenge_s":1,"registration_s":2})),
        ),
        ("lock_code", OWNER, body(&json!({}))),
        (
            "avm.code_upgrade",
            OWNER,
            [b"ACUG".as_slice(), &[0x71; 32], &[0x72; 32], &[0; 4]].concat(),
        ),
    ];
    if let Some(preparation) = preparation() {
        calls.push(("tee.prepare_collateral", WALLET, body(&preparation)));
    }

    // The cache keeps its entries in the order of their expiry. The challenge of 116 bytes is last.
    let entry =
        |id: u8, expires_at: u64| [&[id; 32][..], &expires_at.to_le_bytes(), &abi(b"x")].concat();
    let (first, second) = (entry(9, NOW as u64 + 1), entry(8, NOW as u64 + 2));
    let cache = f.state.len() - 116 - 8;
    let framed = |body: &[u8]| [&(body.len() as u32).to_le_bytes()[..], body].concat();
    let with = |entries: [&[u8]; 2]| {
        framed(
            &[
                &f.state[4..cache],
                &2u32.to_le_bytes(),
                &entries.concat(),
                &f.state[cache + 4..],
            ]
            .concat(),
        )
    };
    let own = with([&first, &second]);
    let mut other_schema = own.clone();
    other_schema[36..40].copy_from_slice(b"TVS9");
    let foreign = [
        ("another entry order", with([&second, &first])),
        (
            "a byte behind the last field",
            framed(&[&own[4..], &[0]].concat()),
        ),
        ("another schema", other_schema),
    ];

    for (name, sender, body) in &calls {
        let method = if *name == "avm.code_upgrade" {
            CODE_UPGRADE_METHOD_ID
        } else {
            method(name)
        };
        assert_eq!(
            call_in(DAPP, &own, *sender, method, body).status_code,
            0,
            "{name}"
        );
        let elsewhere = call_in([0x77; 32], &own, *sender, method, body);
        assert_eq!(elsewhere.status_code, 1002, "{name} in another DApp");
        refused(&elsewhere, 1002);
        for (case, state) in &foreign {
            let output = call_in(DAPP, state, *sender, method, body);
            assert_eq!(output.status_code, 1002, "{name}: {case}");
            refused(&output, 1002);
        }
    }
    // `receive` reads neither.
    let (receive, empty) = (method("receive"), body(&json!({})));
    assert_eq!(
        call_in([0x77; 32], &own, WALLET, receive, &empty).status_code,
        0
    );
    for (case, state) in &foreign {
        let output = call_in(DAPP, state, WALLET, receive, &empty);
        assert_eq!(output.status_code, 0, "receive: {case}");
    }
}

/// V1: the same for the answer of a module, which here is well formed and has no valid signature.
#[cfg(feature = "nitro")]
#[test]
fn v1_a_modules_answer_needs_the_gosh_dapp_too() {
    let f = Fixture::new();
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32])
        .verifying_key()
        .to_bytes();
    // A signed failure answer of the module `key` for the order 1 of `WALLET`.
    let mut answer = b"TDA1".to_vec();
    answer.extend_from_slice(&key);
    answer.extend_from_slice(&RELEASE);
    answer.extend_from_slice(&address_bytes(WALLET));
    answer.extend_from_slice(&1u64.to_be_bytes());
    answer.extend_from_slice(&1u32.to_be_bytes());
    answer.push(0);
    answer.push(1);
    let mut code = [0; 32];
    code[..14].copy_from_slice(b"provider_error");
    answer.extend_from_slice(&code);
    answer.extend_from_slice(&[0, 0, 0]);
    let call = json!({"answer":hex::encode(answer),"answer_sig":"00".repeat(64)});
    let body = [
        &owner::stamp(OPERATOR, RELEASE, 0)[..],
        &abi(&json_bytes(&call).unwrap()),
    ]
    .concat();
    let method = method("tee.deploy_answer_v2");
    let here = call_in(DAPP, &f.state, module_address(), method, &body);
    refused(&here, 1103);
    refused(
        &call_in([0x77; 32], &f.state, module_address(), method, &body),
        1002,
    );
}

/// V4: what a preparation brings above its price stays with the verifier, for a new entry and for
/// a stored one.
#[cfg(any(feature = "snp", feature = "tdx"))]
#[test]
fn v4_the_surplus_of_a_preparation_stays_with_the_verifier() {
    let mut f = Fixture::new();
    let body = abi(&json_bytes(&preparation().unwrap()).unwrap());
    for price in [
        tee_market_api::VERIFIER_PREPARE_VALUE,
        tee_verifier_contract::CALL_FEE,
    ] {
        let output = f.raw_paying(WALLET, "tee.prepare_collateral", &body, 2 * price);
        assert_eq!(output.status_code, 0);
        assert!(output.outbound_intents.is_empty(), "nothing goes back");
        assert!(output.callback_intents.is_empty());
    }
}

/// G12, V10: a field name is the name that its spelling decodes to: an escaped spelling keeps the
/// place of the name, and a second spelling of a name is that name twice.
#[test]
fn v10_an_escaped_name_keeps_its_identity_and_place() {
    let f = Fixture::new();
    let set = |body: &str| {
        let method = method("tee.set_times");
        call_in(DAPP, &f.state, OWNER, method, &abi(body.as_bytes()))
    };
    let escaped = r#"{"challenge_s":1,"\u0072egistration_s":2}"#;
    assert_eq!(set(escaped).status_code, 0);
    for bad in [
        r#"{"\u0072egistration_s":2,"challenge_s":1}"#,
        r#"{"challenge_s":1,"\u0063hallenge_s":1,"registration_s":2}"#,
    ] {
        refused(&set(bad), 1002);
    }
}

/// V10: a Nitro verifier has no `prepare_collateral`, and the collateral of its `verify` is exactly
/// `{"kind":"nitro","data":{}}`.
#[cfg(feature = "nitro")]
#[test]
fn v10_nitro_takes_no_preparation_and_only_the_empty_collateral() {
    let mut f = Fixture::new();
    let nonce = f.challenge(module_address(), 0);
    let sample = module_report(nonce);
    assert_eq!(
        f.call(store(), "tee.admit", &sample["admit"]).status_code,
        0
    );
    let verify = &sample["verify"];
    assert_eq!(verify["collateral"], json!({"kind":"nitro","data":{}}));
    let preparation = json!({"evidence":verify["evidence"],"collateral":verify["collateral"]});
    refused(
        &f.call(module_address(), "tee.prepare_collateral", &preparation),
        1002,
    );
    for collateral in [
        json!({"kind":"nitro"}),
        json!({"kind":"nitro","data":null}),
        json!({"kind":"nitro","data":{"x":0}}),
        json!({"kind":"nitro","data":{},"x":0}),
        json!({"kind":"Nitro","data":{}}),
        json!({"kind":"snp","data":{}}),
        json!({"kind":"tdx","data":{}}),
    ] {
        let mut call = verify.clone();
        call["collateral"] = collateral.clone();
        let output = f.call(module_address(), "tee.verify", &call);
        assert_eq!(output.status_code, 1002, "{collateral}");
        refused(&output, 1002);
    }
    // None of them used the one-time number.
    result(
        &f.call(module_address(), "tee.verify", verify),
        module_address(),
        0,
    );
}

/// V5, V10: `tee.verified` has exactly `hardware` as its `hw_identity`, and `total` bytes in all.
#[cfg(any(feature = "snp", feature = "tdx"))]
fn names_the_hardware(output: &MessageOutput, body: &Value, hardware: &str, total: usize) {
    use avm_contract_sdk::EventValue;
    result(output, WALLET, 0);
    let sent = routed(output, "tee.verified", WALLET);
    assert_eq!(
        sent["tee"]["hw_identity"],
        serde_json::from_str::<Value>(hardware).unwrap()
    );
    let miner = hex::decode(body["binding"]["miner_pubkey"].as_str().unwrap()).unwrap();
    event(
        output,
        "tee.verified",
        vec![
            ("wallet", EventValue::Data(address_bytes(WALLET))),
            ("miner_pubkey", EventValue::Data(miner)),
            ("hw_identity", EventValue::Data(hardware.into())),
            (
                "expires_at",
                EventValue::U64(sent["expires_at"].as_u64().unwrap()),
            ),
        ],
    );
    let verified = output
        .event_intents
        .iter()
        .find(|event| event.event_name == "tee.verified")
        .unwrap();
    assert_eq!(aggregate_bytes(verified), total);
}

/// T section 20.3: on SNP the hardware is the CHIP_ID of the report and the type of the key that
/// signed it. V10: its JSON has 173 bytes, so the largest `tee.verified` has 392.
#[cfg(feature = "snp")]
#[test]
fn v10_tee_verified_names_the_chip_and_the_key_type_in_392_bytes() {
    for key_type in ["vcek", "vlek"] {
        let mut f = Fixture::new();
        let admitted = f.admit(RELEASE, snp_measurements(), vec!["tee-test-csp"]);
        assert_eq!(admitted.status_code, 0);
        let nonce = f.challenge(WALLET, 0);
        let body = if key_type == "vcek" {
            snp_verify(nonce, synthetic::ReportCase::Good)
        } else {
            vlek_verify(nonce)
        };
        let attestation = body["evidence"]["attestation"].as_str().unwrap();
        let document: Value = rmp_serde::from_slice(&hex::decode(attestation).unwrap()).unwrap();
        let report: Vec<u8> =
            serde_json::from_value(document["platform"]["data"]["report"].clone()).unwrap();
        // SEV-SNP ABI: CHIP_ID is the 64 bytes at 0x1a0 of the attestation report.
        let chip = hex::encode(&report[0x1a0..0x1e0]);
        let hardware = format!(r#"{{"kind":"snp","chip_id":"{chip}","key_type":"{key_type}"}}"#);
        assert_eq!(hardware.len(), 173);
        let output = f.call(WALLET, "tee.verify", &body);
        names_the_hardware(&output, &body, &hardware, 392);
    }
}

/// T section 20.3: on TDX the hardware is the PPID and the FMSPC of the PCK certificate, here the
/// PPID that the fixture's certificate was made with and the FMSPC that its TCB info covers.
#[cfg(feature = "tdx")]
#[test]
fn v10_tee_verified_names_the_ppid_and_the_fmspc_of_the_pck_certificate() {
    use sha2::{Digest, Sha256};
    let mut f = Fixture::new();
    let nonce = f.challenge(WALLET, 0);
    let sample = tdx_fixture(nonce);
    let admitted = f.call(store(), "tee.admit", &sample["admit"]);
    assert_eq!(admitted.status_code, 0);
    let body = &sample["verify"];
    let ppid = hex::encode(&Sha256::digest(b"synthetic TEST TDX PPID")[..16]);
    let tcb_info = body["collateral"]["data"]["tcb_info"].as_str().unwrap();
    let tcb_info: Value = serde_json::from_str(tcb_info).unwrap();
    let fmspc = tcb_info["fmspc"].as_str().unwrap().to_ascii_lowercase();
    assert_eq!(fmspc.len(), 12);
    let hardware = format!(r#"{{"kind":"tdx","ppid":"{ppid}","fmspc":"{fmspc}"}}"#);
    let output = f.call(WALLET, "tee.verify", body);
    names_the_hardware(&output, body, &hardware, 392 - 173 + hardware.len());
}
