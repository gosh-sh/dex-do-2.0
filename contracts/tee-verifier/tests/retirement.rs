//! V2, V5, V6, V7, V10: release admission, verification and retirement.
mod support;

use avm_contract_sdk::{EventValue, MessageOutput};
use serde_json::{json, Value};
use support::*;

const RETIRE_AT: u32 = NOW + 100;

/// The `admit` call of the platform's release, as a miner release, and the `verify` call of its passing report for `nonce`.
fn release(nonce: [u8; 32]) -> (Value, Value) {
    #[cfg(feature = "snp")]
    {
        (
            json!({"release_id":hex::encode(RELEASE),"measurements":snp_measurements(),
                "csp_ids":[],"module":false}),
            snp_verify(nonce, synthetic::ReportCase::Good),
        )
    }
    #[cfg(not(feature = "snp"))]
    {
        #[cfg(feature = "tdx")]
        let mut fixture = tdx_fixture(nonce);
        #[cfg(feature = "nitro")]
        let mut fixture = nitro_fixture(nonce, WALLET);
        fixture["admit"]["module"] = json!(false);
        (fixture["admit"].clone(), fixture["verify"].clone())
    }
}

/// A contract with the release admitted, and the release's `admit` call.
fn admitted(patch: bool) -> (Fixture, Value) {
    let mut f = Fixture::new();
    f.patch = patch;
    let (admit, _) = release([0; 32]);
    assert_eq!(f.call(store(), "tee.admit", &admit).status_code, 0);
    (f, admit)
}

fn retire(f: &mut Fixture, admit: &Value, retire_at: u64) -> MessageOutput {
    let call = json!({"release_id":admit["release_id"],"retire_at":retire_at});
    f.call(store(), "tee.retire", &call)
}

fn retired(f: &mut Fixture, admit: &Value, retire_at: u64) {
    let output = retire(f, admit, retire_at);
    assert_eq!(output.status_code, 0);
    assert!(output.event_intents.is_empty());
    assert!(output.outbound_intents.is_empty());
}

/// The release's passing report for the contract's challenge number `counter`.
fn verify(f: &mut Fixture, counter: u64) -> MessageOutput {
    let nonce = f.challenge(WALLET, counter);
    let (_, body) = release(nonce);
    let output = f.call(WALLET, "tee.verify", &body);
    refused(&f.call(WALLET, "tee.verify", &body), 1101);
    output
}

/// The report passed, with the expiry in the event and in the call #7; returns that expiry.
fn passed(output: &MessageOutput) -> u64 {
    result(output, WALLET, 0);
    let sent = routed(output, "tee.verified", WALLET);
    let expires_at = sent["expires_at"].as_u64().unwrap();
    let tee = serde_json::from_value(sent["tee"].clone()).unwrap();
    verified_event(output, WALLET, &tee, expires_at);
    expires_at
}

/// The report is refused as one of a release never admitted: `release_rejected` on TDX, and
/// `measurement_rejected` of a UKI and on Nitro (T §18 item 5, §20.2).
fn rejected(output: &MessageOutput) {
    result(
        output,
        WALLET,
        if cfg!(feature = "tdx") { 1211 } else { 1210 },
    );
    assert_eq!(output.event_intents.len(), 1);
    assert!(output.outbound_intents.is_empty());
}

#[test]
fn v2_v6_a_release_passes_until_retire_at_and_its_registrations_expire_by_it() {
    rejected(&verify(&mut Fixture::new(), 0));
    for patch in [false, true] {
        let (mut f, admit) = admitted(patch);
        assert!(passed(&verify(&mut f, 0)) > RETIRE_AT.into());
        retired(&mut f, &admit, RETIRE_AT.into());
        for (counter, now) in [(1, NOW), (2, RETIRE_AT - 1)] {
            f.now = now;
            assert_eq!(passed(&verify(&mut f, counter)), u64::from(RETIRE_AT));
        }
        for (counter, now) in [(3, RETIRE_AT), (4, RETIRE_AT + 1)] {
            f.now = now;
            rejected(&verify(&mut f, counter));
        }
    }
}

#[test]
fn v2_only_the_k1_code_store_retires() {
    let (mut f, admit) = admitted(false);
    let before = f.state.clone();
    let call = json!({"release_id":admit["release_id"],"retire_at":0});
    for sender in [OWNER, WALLET, destination()] {
        refused(&f.call(sender, "tee.retire", &call), 1001);
        assert_eq!(f.state, before);
    }
    passed(&verify(&mut f, 0));
    retired(&mut f, &admit, 0);
    rejected(&verify(&mut f, 1));
}

#[test]
fn v2_admit_keeps_the_date_even_after_the_release_is_retired() {
    let (mut f, admit) = admitted(false);
    retired(&mut f, &admit, RETIRE_AT.into());
    let dated = f.state.clone();
    assert_eq!(f.call(store(), "tee.admit", &admit).status_code, 0);
    assert_eq!(f.state, dated);
    f.now = RETIRE_AT;
    rejected(&verify(&mut f, 0));
    let before = f.state.clone();
    assert_eq!(f.call(store(), "tee.admit", &admit).status_code, 0);
    assert_eq!(f.state, before);
    rejected(&verify(&mut f, 1));
}

#[test]
fn v2_a_later_retire_replaces_the_date_until_the_release_is_retired() {
    let (mut f, admit) = admitted(false);
    for retire_at in [RETIRE_AT, RETIRE_AT + 200, RETIRE_AT + 100] {
        retired(&mut f, &admit, retire_at.into());
    }
    f.now = RETIRE_AT + 99;
    assert_eq!(passed(&verify(&mut f, 0)), u64::from(RETIRE_AT + 100));
    f.now = RETIRE_AT + 100;
    rejected(&verify(&mut f, 1));
    let before = f.state.clone();
    refused(&retire(&mut f, &admit, u64::from(RETIRE_AT) + 200), 1002);
    assert_eq!(f.state, before);
    rejected(&verify(&mut f, 2));
}

#[test]
fn v2_the_least_date_retires_at_once_and_the_greatest_never() {
    let (mut f, admit) = admitted(false);
    let expires_at = passed(&verify(&mut f, 0));
    retired(&mut f, &admit, u64::MAX);
    assert_eq!(passed(&verify(&mut f, 1)), expires_at);
    retired(&mut f, &admit, 0);
    rejected(&verify(&mut f, 2));
}

#[test]
fn v5_verification_still_accepts_an_admitted_release_with_33_live_releases() {
    let (mut f, admit) = admitted(true);
    for seed in 1..=32u8 {
        let mut other = admit.clone();
        #[cfg(not(feature = "nitro"))]
        let other_id = hex::encode([seed; 32]);
        #[cfg(feature = "nitro")]
        let other_id = {
            use sha2::{Digest, Sha256};
            let pcr0 = [seed; 48];
            other["measurements"]["pcr0"] = json!([hex::encode(pcr0)]);
            hex::encode(Sha256::digest(pcr0))
        };
        #[cfg(feature = "snp")]
        {
            other["measurements"]["uki"][0]["release_id"] = json!(other_id);
            other["measurements"]["uki"][0]["measurement"] = json!(hex::encode([seed; 48]));
        }
        other["release_id"] = json!(other_id);
        assert_eq!(f.call(store(), "tee.admit", &other).status_code, 0);
    }

    passed(&verify(&mut f, 0));
    retired(&mut f, &admit, RETIRE_AT.into());
    f.now = RETIRE_AT;
    rejected(&verify(&mut f, 1));
}

#[cfg(feature = "snp")]
#[test]
fn v5_uki_selects_the_first_live_release_sharing_a_measurement() {
    let (mut f, admit) = admitted(true);
    for (seed, retires) in [(1, NOW + 10), (2, NOW + 5), (3, NOW + 20)] {
        let mut duplicate = admit.clone();
        let id = hex::encode([seed; 32]);
        duplicate["release_id"] = json!(id);
        duplicate["measurements"]["uki"][0]["release_id"] = json!(id);
        assert_eq!(f.call(store(), "tee.admit", &duplicate).status_code, 0);
        retired(&mut f, &duplicate, retires.into());
    }
    for (counter, (now, expected)) in [
        (NOW + 4, [1; 32]),
        (NOW + 5, [1; 32]),
        (NOW + 10, [3; 32]),
        (NOW + 20, RELEASE),
    ]
    .into_iter()
    .enumerate()
    {
        f.now = now;
        let output = verify(&mut f, counter as u64);
        passed(&output);
        let reply = routed(&output, "tee.verified", WALLET);
        assert_eq!(reply["tee"]["release_id"], hex::encode(expected));
    }
}

#[test]
fn v5_old_verifier_state_versions_are_refused() {
    let (mut f, _) = admitted(true);
    for tag in [b"TVS1", b"TVS2", b"TVS4"] {
        let current = f.state.clone();
        f.state[36..40].copy_from_slice(tag);
        refused(&f.call(WALLET, "tee.challenge", &json!({})), 1002);
        f.state = current;
    }
}

#[test]
fn v5_verifies_with_indexed_account_data_near_the_avm_limit() {
    verifies_near_avm_limit();
}

fn verifies_near_avm_limit() {
    const MAX_ACCOUNT_DATA: usize = 4_194_304;
    const MAX_BODY: usize = 65_536;

    #[derive(serde::Serialize)]
    struct Admission {
        measurements: Value,
        csp_ids: Vec<&'static str>,
        module: bool,
        retire_at: u64,
    }

    let (mut f, _) = admitted(true);
    let nonce = f.challenge(WALLET, 0);
    // With the most account data the costliest key manifest too (T 10.5).
    let [most_tools, _] = longest_tools();
    let body = verify_with_tools(nonce, &most_tools);
    assert_eq!(&f.state[36..40], b"TVS3");
    let (records, records_end) = admission_records(&f.state);
    let target: [u8; 32] = f.state[records..records + 32].try_into().unwrap();
    assert_ne!(target, [0; 32]);
    let mut prefix = f.state[..ADMISSION_COUNT_OFFSET].to_vec();
    prefix[36..40].copy_from_slice(b"TVS3");
    let mut admissions = Vec::new();
    let mut offsets = Vec::new();
    let base_size = prefix.len() + 4 + f.state.len() - records;
    let uki_count = ADMISSION_COUNT_OFFSET + 12;
    let saved_uki = &f.state[uki_count..records];
    let index_overhead = 8 + saved_uki.len();
    let mut count = 1u32;
    while let Some(room) = MAX_ACCOUNT_DATA
        .checked_sub(base_size + index_overhead + admissions.len() + offsets.len() * 4)
    {
        let body_bytes = room.min(MAX_BODY - 80);
        if body_bytes < 512 {
            break;
        }
        let mut id = [0; 32];
        id[28..].copy_from_slice(&count.to_be_bytes());
        assert!(id < target);
        let mut measurements = measurements();
        if cfg!(feature = "nitro") {
            measurements["pcr0"] = json!(vec!["55".repeat(48); (body_bytes - 160) / 99]);
        } else if cfg!(feature = "tdx") {
            let image = json!({"kind":"tdx_lite","os_image_hash":"99".repeat(32)});
            measurements["os_images"] = json!(vec![image; (body_bytes - 160) / 110]);
        }
        let csp_ids = if cfg!(feature = "snp") {
            vec![""; (body_bytes - 160) / 3]
        } else {
            Vec::new()
        };
        let bytes = serde_json::to_vec(&Admission {
            measurements,
            csp_ids,
            module: false,
            retire_at: u64::MAX,
        })
        .unwrap();
        if bytes.len() + 40 > room {
            break;
        }
        offsets.push(admissions.len() as u32);
        admissions.extend_from_slice(&id);
        admissions.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        admissions.extend_from_slice(&bytes);
        count += 1;
    }
    prefix.extend_from_slice(&count.to_le_bytes());
    prefix.extend_from_slice(&((admissions.len() + records_end - records) as u32).to_le_bytes());
    for offset in offsets {
        prefix.extend_from_slice(&offset.to_le_bytes());
    }
    let target_offset = (admissions.len() as u32).to_le_bytes();
    prefix.extend_from_slice(&target_offset);
    prefix.extend_from_slice(&saved_uki[..4]);
    for pair in saved_uki[4..].as_chunks::<8>().0 {
        assert_eq!(pair[..4], [0; 4]);
        prefix.extend_from_slice(&target_offset);
        prefix.extend_from_slice(&pair[4..]);
    }
    prefix.extend_from_slice(&admissions);
    prefix.extend_from_slice(&f.state[records..]);
    let len = (prefix.len() - 4) as u32;
    prefix[..4].copy_from_slice(&len.to_le_bytes());
    assert!(prefix.len() > MAX_ACCOUNT_DATA - 1_024);
    assert!(prefix.len() <= MAX_ACCOUNT_DATA);

    let mut input = frame(
        &prefix,
        WALLET,
        "tee.verify",
        &abi(&json_bytes(&body).unwrap()),
        f.now,
        false,
    );
    input[252] = 1;
    let output = invoke(&input, false);
    passed(&output);
    let after = apply_state(&prefix, &output);
    assert_eq!(after.len(), prefix.len());
    assert_eq!(&after[..prefix.len() - 4], &prefix[..prefix.len() - 4]);
    assert_eq!(&after[prefix.len() - 4..], &0u32.to_le_bytes());
}

#[test]
fn v10_retire_takes_exactly_an_admitted_release_id_and_a_u64_date() {
    let (mut f, admit) = admitted(false);
    let before = f.state.clone();
    let good = json!({"release_id":admit["release_id"],"retire_at":u64::from(RETIRE_AT)});
    let mut bodies = malformed_objects(&good);
    for id in [
        json!("AB".repeat(32)),
        json!("ab".repeat(31)),
        json!("g0".repeat(32)),
        json!(null),
        json!("cd".repeat(32)),
    ] {
        let mut bad = good.clone();
        bad["release_id"] = id;
        bodies.push(json_bytes(&bad).unwrap());
    }
    for date in [
        "null",
        "true",
        r#""1""#,
        "[1]",
        "{}",
        "-1",
        "1.0",
        "1e3",
        "01",
        "18446744073709551616",
        r#"{"$serde_json::private::Number":"1"}"#,
    ] {
        bodies.push(replace_nested(&good, &["retire_at"], date.as_bytes()));
    }
    for body in bodies {
        refused(&f.raw(store(), "tee.retire", &abi(&body)), 1002);
        assert_eq!(f.state, before, "{}", String::from_utf8_lossy(&body));
    }
    assert_eq!(f.call(store(), "tee.retire", &good).status_code, 0);
}

/// V2: a repeated `admit` replaces the measurements, the `csp_ids` and the role of a release and
/// keeps its `retire_at`: with other fields too it neither postpones the retirement nor, from the
/// cutoff on, revives the release or opens it to another date.
#[test]
fn v2_a_readmission_with_other_fields_keeps_the_retirement() {
    for patch in [false, true] {
        let mut f = Fixture::new();
        f.patch = patch;
        let (admit, _) = release([0; 32]);
        let mut other = admit.clone();
        other["module"] = json!(true);
        if cfg!(feature = "snp") {
            other["measurements"]["uki"][0]["measurement"] = json!("43".repeat(48));
            other["csp_ids"] = json!(["another-test-csp"]);
        } else if cfg!(feature = "tdx") {
            other["measurements"]["os_images"][0]["os_image_hash"] = json!("43".repeat(32));
        } else {
            other["measurements"]["pcr0"] = json!(["43".repeat(48)]);
        }
        assert_eq!(f.call(store(), "tee.admit", &other).status_code, 0);
        rejected(&verify(&mut f, 0));
        retired(&mut f, &admit, RETIRE_AT.into());

        // The report's own measurement arrives only now, and the earlier date holds for it too.
        assert_eq!(f.call(store(), "tee.admit", &admit).status_code, 0);
        f.now = RETIRE_AT - 1;
        let output = verify(&mut f, 1);
        assert_eq!(passed(&output), u64::from(RETIRE_AT));
        assert_eq!(routed(&output, "tee.verified", WALLET)["evidence"], "none");
        f.now = RETIRE_AT;
        rejected(&verify(&mut f, 2));

        for (counter, call) in [(3, &other), (4, &admit)] {
            assert_eq!(f.call(store(), "tee.admit", call).status_code, 0);
            rejected(&verify(&mut f, counter));
            let before = f.state.clone();
            refused(&retire(&mut f, &admit, u64::from(RETIRE_AT) + 200), 1002);
            assert_eq!(f.state, before);
        }
    }
}

#[test]
fn v2_a_release_retired_at_the_block_time_fails_in_the_same_block() {
    let (mut f, admit) = admitted(false);
    passed(&verify(&mut f, 0));
    retired(&mut f, &admit, NOW.into());
    assert_eq!(f.now, NOW, "the same block");
    rejected(&verify(&mut f, 1));
}

/// The second values take the place of all the first ones, and the date of the retirement stays.
#[test]
fn v2_a_readmission_stores_what_a_first_admission_of_the_same_values_stores() {
    let (first, _) = release([0; 32]);
    let mut second = first.clone();
    second["module"] = json!(true);
    if cfg!(feature = "snp") {
        second["measurements"]["uki"][0]["measurement"] = json!("43".repeat(48));
        second["csp_ids"] = json!(["another-test-csp"]);
    }
    let stored = |calls: &[&Value]| {
        let mut f = Fixture::new();
        for sender in [OWNER, WALLET] {
            refused(&f.call(sender, "tee.admit", calls[0]), 1001);
        }
        assert_eq!(f.call(store(), "tee.admit", calls[0]).status_code, 0);
        retired(&mut f, &first, RETIRE_AT.into());
        for call in &calls[1..] {
            assert_eq!(f.call(store(), "tee.admit", call).status_code, 0);
        }
        f.state
    };
    assert_ne!(stored(&[&first]), stored(&[&second]));
    assert_eq!(stored(&[&first, &second]), stored(&[&second]));
}

#[test]
fn the_next_challenge_and_the_next_registration_take_their_own_lifetime() {
    for patch in [false, true] {
        let (mut f, _) = admitted(patch);
        let first = passed(&verify(&mut f, 0));
        assert_eq!(first, u64::from(NOW) + 86400);
        let nonce = f.challenge(WALLET, 1);
        let (_, body) = release(nonce);
        f.now = NOW + 1;
        let output = f.call(
            OWNER,
            "tee.set_times",
            &json!({"challenge_s":60,"registration_s":100}),
        );
        assert_eq!(output.status_code, 0);
        f.now = NOW + 599;
        let out = f.call(WALLET, "tee.verify", &body);
        assert_eq!(passed(&out), u64::from(NOW) + 699);
        let next = f.call(WALLET, "tee.challenge", &json!({}));
        event(
            &next,
            "tee.challenge",
            vec![
                ("caller", EventValue::Data(address_bytes(WALLET))),
                (
                    "nonce",
                    EventValue::Data(challenge_nonce(WALLET, 2).to_vec()),
                ),
                ("expires_at", EventValue::U64(u64::from(NOW) + 659)),
            ],
        );
        let (_, next) = release(challenge_nonce(WALLET, 2));
        assert_eq!(
            passed(&f.call(WALLET, "tee.verify", &next)),
            u64::from(NOW) + 699
        );
    }
}

#[test]
fn a_new_challenge_at_cutoff_cannot_refresh_an_older_registration() {
    let (mut f, admit) = admitted(false);
    retired(&mut f, &admit, RETIRE_AT.into());
    f.now = RETIRE_AT - 1;
    assert_eq!(passed(&verify(&mut f, 0)), u64::from(RETIRE_AT));
    f.now = RETIRE_AT;
    let refused = verify(&mut f, 1);
    assert!(refused.outbound_intents.is_empty());
    assert_eq!(refused.event_intents.len(), 1);
    rejected(&refused);
    assert_eq!(f.call(store(), "tee.admit", &admit).status_code, 0);
    let later = verify(&mut f, 2);
    assert!(later.outbound_intents.is_empty());
    rejected(&later);
}
