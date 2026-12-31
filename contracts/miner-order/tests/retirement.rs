mod support;

use avm_contract_sdk::{AccountAddress, MessageOutput};
use support::*;

fn body(id: &str) -> String {
    format!(r#"{{"release_id":"{id}"}}"#)
}

fn retire(id: &str, retire_at: u64) -> String {
    format!(r#"{{"release_id":"{id}","retire_at":{retire_at}}}"#)
}

fn release_bytes(index: usize) -> [u8; 32] {
    let mut bytes = [255u8; 32];
    let mut index = index;
    for byte in bytes[24..].iter_mut().rev() {
        *byte = 100 + (index % 156) as u8;
        index /= 156;
    }
    assert_eq!(index, 0);
    bytes
}

fn release(index: usize) -> String {
    hex(&release_bytes(index))
}

fn silent(output: &MessageOutput) {
    assert_eq!(output.status_code, 0);
    assert!(output.event_intents.is_empty());
    assert!(output.outbound_intents.is_empty());
    assert!(output.callback_intents.is_empty());
    assert!(output.callback_result_body.is_empty());
    assert!(output.code_upgrade_intent.is_none());
}

fn full() -> (Fixture, usize) {
    const PATCH_BYTES: usize = 262_144;
    let mut f = Fixture::new();
    let mut state: serde_json::Value = serde_json::from_slice(&f.state[36..]).unwrap();
    // Count room with the widest counter and 410-byte hosting list, including
    // the ABI prefix and the owner key. Every inserted row has the same width.
    state["orders"] = serde_json::json!(u64::MAX);
    let baseline = 36 + serde_json::to_vec(&state).unwrap().len() + (410 - 2);
    let row_bytes = 1 + serde_json::to_vec(&(release_bytes(0), u64::MAX))
        .unwrap()
        .len();
    let count = (PATCH_BYTES - baseline + 1) / row_bytes;
    assert!(count > 513);
    state["orders"] = serde_json::json!(0);
    state["admitted"] = serde_json::json!((0..count)
        .map(|index| (release_bytes(index), u64::MAX))
        .collect::<Vec<_>>());
    f.state = abi(&[&f.state[4..36], &serde_json::to_vec(&state).unwrap()].concat());
    let id = body(&release(count - 1));
    silent(&f.call(STORE, "miner.order.admit", &id, 0)); // Canonicalize field order.
    (f, count)
}

#[test]
fn r6_accepts_the_513th_distinct_id() {
    let mut f = Fixture::new();
    for index in 0..513 {
        silent(&f.call(STORE, "miner.order.admit", &body(&release(index)), 0));
    }
    let state: serde_json::Value = serde_json::from_slice(&f.state[36..]).unwrap();
    assert_eq!(state["admitted"].as_array().unwrap().len(), 513);
}

#[test]
fn r6_refuses_a_distinct_id_only_at_serialized_capacity() {
    let (mut f, count) = full();
    let before = f.state.clone();
    for sender in [STORE, OWNER] {
        refused(
            &f.call(sender, "miner.order.admit", &body(&release(count)), 19),
            1004,
        );
        assert_eq!(f.state, before);
    }
}

#[test]
fn r6_full_admissions_leave_room_for_hosting_and_order_growth() {
    let (mut f, _) = full();
    let entry = |number: u16| {
        format!(
            r#"{{"name":"{0}","number":{number},"price":{1}}}"#,
            "n".repeat(16),
            u128::MAX
        )
    };
    let hosting = format!(
        r#"[{0},{1},{2},{3},{{"name":"nnnnnnnn","number":65531,"price":0}}]"#,
        entry(65535),
        entry(65534),
        entry(65533),
        entry(65532),
    );
    assert_eq!(hosting.len(), 410);
    assert_eq!(f.hosting(&hosting).status_code, 0);
    let order = format!(r#"{{"provider":65531,"release_id":"{}"}}"#, release(0));
    for _ in 0..10 {
        assert_eq!(
            f.call(WALLET, "miner.order.order", &order, 0).status_code,
            0
        );
    }
    assert!(f.state.len() <= 262_144);
}

#[test]
fn r6_duplicate_admission_is_a_noop_even_when_full() {
    let (mut f, count) = full();
    let before = f.state.clone();
    for sender in [STORE, OWNER] {
        for index in [0, count - 1] {
            let output = f.call(sender, "miner.order.admit", &body(&release(index)), 0);
            silent(&output);
            assert_eq!(f.state, before);
        }
    }
}

#[test]
fn r6_multisig_can_restore_the_id_refused_full_after_retiring_another() {
    let (mut f, count) = full();
    refused(
        &f.call(STORE, "miner.order.admit", &body(&release(count)), 0),
        1004,
    );
    let now = u64::from(f.now);
    silent(&f.call(STORE, "miner.order.retire", &retire(&release(0), now), 0));
    silent(&f.call(OWNER, "miner.order.admit", &body(&release(count)), 0));
    // The restored id consumes exactly the one vacancy; the retired id stays absent.
    refused(
        &f.call(STORE, "miner.order.admit", &body(&release(count + 1)), 0),
        1004,
    );
    refused(
        &f.call(STORE, "miner.order.retire", &retire(&release(0), now), 0),
        1802,
    );
    silent(&f.call(
        STORE,
        "miner.order.retire",
        &retire(&release(count), now),
        0,
    ));
}

#[test]
fn r6_retirement_revokes_ordering_but_preserves_other_ids_hosting_and_counter() {
    let mut f = Fixture::ready();
    let other = release(0);
    silent(&f.call(STORE, "miner.order.admit", &body(&other), 0));
    order_event(&f.order(100), 1, 7, b"dummy", 100);
    let now = u64::from(f.now);
    silent(&f.call(STORE, "miner.order.retire", &retire(RELEASE, now), 0));
    let before = f.state.clone();
    refused(&f.order(123), 1802);
    assert_eq!(f.state, before);
    let other_order = format!(r#"{{"provider":7,"release_id":"{other}"}}"#);
    assert_eq!(
        f.call(WALLET, "miner.order.order", &other_order, 100)
            .status_code,
        0
    );
    // Restore through the ordinary store path; previous accepted orders are retained.
    silent(&f.admit());
    order_event(&f.order(100), 3, 7, b"dummy", 100);
}

#[test]
fn r6_a_release_is_admitted_until_retire_at_and_not_from_it() {
    let mut f = Fixture::ready();
    let retire_at = f.now + 100;
    silent(&f.call(
        STORE,
        "miner.order.retire",
        &retire(RELEASE, retire_at.into()),
        0,
    ));
    order_event(&f.order(100), 1, 7, b"dummy", 100);
    f.now = retire_at - 1;
    order_event(&f.order(100), 2, 7, b"dummy", 100);
    for now in [retire_at, u32::MAX] {
        f.now = now;
        let before = f.state.clone();
        refused(&f.order(123), 1802);
        assert_eq!(f.state, before);
    }
}

#[test]
fn r6_a_release_uses_capacity_until_retire_at_and_not_from_it() {
    let (mut f, count) = full();
    let retire_at = f.now + 100;
    silent(&f.call(
        STORE,
        "miner.order.retire",
        &retire(&release(255), retire_at.into()),
        0,
    ));
    f.now = retire_at - 1;
    let before = f.state.clone();
    refused(
        &f.call(STORE, "miner.order.admit", &body(&release(count)), 0),
        1004,
    );
    assert_eq!(f.state, before);
    f.now = retire_at;
    silent(&f.call(STORE, "miner.order.admit", &body(&release(count)), 0));
    refused(
        &f.call(STORE, "miner.order.admit", &body(&release(count + 1)), 0),
        1004,
    );
}

#[test]
fn r6_admission_changes_nothing_until_retire_at_and_admits_again_from_it() {
    let mut f = Fixture::ready();
    let retire_at = f.now + 100;
    let call = retire(RELEASE, retire_at.into());
    silent(&f.call(STORE, "miner.order.retire", &call, 0));
    let dated = f.state.clone();
    for sender in [STORE, OWNER] {
        silent(&f.call(sender, "miner.order.admit", &body(RELEASE), 0));
        assert_eq!(f.state, dated, "an id already there changes nothing");
    }
    f.now = retire_at;
    refused(&f.order(100), 1802);
    silent(&f.admit());
    f.now = u32::MAX;
    order_event(&f.order(100), 1, 7, b"dummy", 100);
}

#[test]
fn r6_a_later_retire_replaces_the_date_until_the_release_is_retired() {
    let mut f = Fixture::ready();
    let now = f.now;
    for retire_at in [now + 100, now + 300, now + 200] {
        let call = retire(RELEASE, retire_at.into());
        silent(&f.call(STORE, "miner.order.retire", &call, 0));
    }
    f.now = now + 199;
    order_event(&f.order(100), 1, 7, b"dummy", 100);
    f.now = now + 200;
    refused(&f.order(100), 1802);
    let later = retire(RELEASE, u64::from(now) + 300);
    refused(&f.call(STORE, "miner.order.retire", &later, 0), 1802);
    refused(&f.order(100), 1802);
}

#[test]
fn r6_the_least_date_retires_at_once_and_the_greatest_never() {
    let mut f = Fixture::ready();
    silent(&f.call(STORE, "miner.order.retire", &retire(RELEASE, u64::MAX), 0));
    f.now = u32::MAX;
    order_event(&f.order(100), 1, 7, b"dummy", 100);
    silent(&f.call(STORE, "miner.order.retire", &retire(RELEASE, 0), 0));
    refused(&f.order(100), 1802);
}

#[test]
fn r6_retiring_an_absent_id_is_not_admitted_without_effects() {
    let mut f = Fixture::ready();
    let before = f.state.clone();
    refused(
        &f.call(STORE, "miner.order.retire", &retire(&release(0), 0), 17),
        1802,
    );
    assert_eq!(f.state, before);
    order_event(&f.order(100), 1, 7, b"dummy", 100);
}

#[test]
fn r6_only_the_complete_code_store_or_operator_address_can_retire() {
    let mut f = Fixture::ready();
    let before = f.state.clone();
    for sender in [
        OPERATOR,
        WALLET,
        AccountAddress {
            dapp_id: [0x99; 32],
            account_id: STORE.account_id,
        },
        AccountAddress {
            dapp_id: STORE.dapp_id,
            account_id: WALLET.account_id,
        },
        AccountAddress {
            dapp_id: [0x99; 32],
            account_id: OWNER.account_id,
        },
        AccountAddress {
            dapp_id: OWNER.dapp_id,
            account_id: [0x99; 32],
        },
    ] {
        refused(
            &f.call(sender, "miner.order.retire", &retire(RELEASE, 0), 0),
            1001,
        );
        assert_eq!(f.state, before);
    }
    order_event(&f.order(100), 1, 7, b"dummy", 100);
    let mut retired = Vec::new();
    for sender in [STORE, OWNER] {
        f.state = before.clone();
        silent(&f.call(sender, "miner.order.retire", &retire(RELEASE, 0), 0));
        retired.push(f.state.clone());
        refused(&f.order(100), 1802);
    }
    assert_eq!(retired[0], retired[1]);
}

#[test]
fn r5_retirement_requires_a_lowercase_hex32_id_and_a_u64_date_in_an_abi_bytes_object() {
    let mut f = Fixture::ready();
    let before = f.state.clone();
    let dated = |date: &str| format!(r#"{{"release_id":"{RELEASE}","retire_at":{date}}}"#);
    let mut invalid = vec![
        "{}".to_owned(),
        "[]".to_owned(),
        "null".to_owned(),
        format!(r#"["{RELEASE}",1]"#),
        body(RELEASE),
        r#"{"retire_at":1}"#.to_owned(),
        format!(r#"{{"release_id":"{RELEASE}","release_id":"{RELEASE}","retire_at":1}}"#),
        format!(r#"{{"release_id":"{RELEASE}","retire_at":1,"retire_at":1}}"#),
        format!(r#"{{"extra":0,"release_id":"{RELEASE}","retire_at":1}}"#),
        retire(&"AB".repeat(32), 1),
        retire(&"ab".repeat(31), 1),
        retire(&"ab".repeat(33), 1),
        retire(&format!("0x{RELEASE}"), 1),
        retire(&"gg".repeat(32), 1),
        r#"{"release_id":null,"retire_at":1}"#.to_owned(),
        r#"{"release_id":42,"retire_at":1}"#.to_owned(),
    ];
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
        invalid.push(dated(date));
    }
    for json in invalid {
        refused(&f.call(STORE, "miner.order.retire", &json, 0), 1002);
        assert_eq!(f.state, before, "{json}");
    }
    let valid = retire(RELEASE, 1);
    for raw in [
        valid.clone().into_bytes(),
        vec![],
        vec![255; 4],
        [abi(valid.as_bytes()), vec![0]].concat(),
    ] {
        refused(&f.call_raw(STORE, "miner.order.retire", &raw, 0), 1002);
        assert_eq!(f.state, before);
    }
    silent(&f.call(STORE, "miner.order.retire", &valid, 0));
}

#[test]
fn r5_retirement_rejects_zero_abi_length_with_valid_admitted_release_json() {
    let mut f = Fixture::ready();
    let before = f.state.clone();
    let mut raw = abi(retire(RELEASE, 1).as_bytes());
    raw[..4].copy_from_slice(&0u32.to_le_bytes());
    refused(&f.call_raw(STORE, "miner.order.retire", &raw, 0), 1002);
    assert_eq!(f.state, before);
}

#[test]
fn r6_retirement_frees_exactly_one_slot_for_the_code_store() {
    let (mut f, count) = full();
    let now = u64::from(f.now);
    silent(&f.call(STORE, "miner.order.retire", &retire(&release(255), now), 0));
    let before = f.state.clone();
    for sender in [
        WALLET,
        AccountAddress {
            dapp_id: [0x99; 32],
            account_id: OWNER.account_id,
        },
    ] {
        refused(
            &f.call(sender, "miner.order.admit", &body(&release(count)), 0),
            1001,
        );
        assert_eq!(f.state, before);
    }
    silent(&f.call(STORE, "miner.order.admit", &body(&release(count)), 0));
    refused(
        &f.call(STORE, "miner.order.admit", &body(&release(count + 1)), 0),
        1004,
    );
    // A middle removal must preserve membership of both ends of the list.
    silent(&f.call(STORE, "miner.order.retire", &retire(&release(0), now), 0));
    silent(&f.call(
        STORE,
        "miner.order.retire",
        &retire(&release(count - 1), now),
        0,
    ));
}

/// Extensions X33: the hosting list is bounded only by the native data of the contract. The list
/// that fills it exactly is stored whole; one byte more is refused and changes nothing.
#[test]
fn x33_a_hosting_list_fills_the_native_state_limit_and_no_more() {
    const NATIVE_BYTES: usize = 262_144;
    let mut f = Fixture::new();
    // Fill the state by already-admitted releases, leaving room for a legal
    // <=65,536-byte hosted-list message rather than constructing an impossible
    // single 262 KiB inbound message.
    let mut state: serde_json::Value = serde_json::from_slice(&f.state[36..]).unwrap();
    let row_bytes = 1 + serde_json::to_vec(&(release_bytes(0), u64::MAX))
        .unwrap()
        .len();
    let admitted_count = (NATIVE_BYTES - f.state.len() - 60_000) / row_bytes;
    state["admitted"] = serde_json::json!((0..admitted_count)
        .map(|i| (release_bytes(i), u64::MAX))
        .collect::<Vec<_>>());
    f.state = abi(&[&f.state[4..36], &serde_json::to_vec(&state).unwrap()].concat());
    silent(&f.call(
        STORE,
        "miner.order.admit",
        &body(&release(admitted_count - 1)),
        0,
    ));
    let digest = "a8".repeat(32);
    let list = |count: usize, last: usize| {
        let entries: Vec<_> = (0..count)
            .map(|i| {
                let name = "n".repeat(if i + 1 == count { last } else { 0 });
                format!(
                    r#"{{"name":"{name}","number":{},"price":0,"profile_sha256":"{digest}"}}"#,
                    10_000 + i
                )
            })
            .collect();
        format!("[{}]", entries.join(","))
    };
    // The state holds the list as compact JSON in place of the empty list.
    let empty = f.state.len() - 2;
    let entry = list(1, 0).len() - 1;
    let count = (NATIVE_BYTES - empty - 1) / entry;
    let mut free = NATIVE_BYTES - empty - list(count, 0).len();
    // Spread what is left over the names, at most 16 bytes each.
    let mut full = list(count, 0);
    while free > 0 {
        let add = free.min(16);
        full = full.replacen(
            r#""name":"""#,
            &format!(r#""name":"{}""#, "n".repeat(add)),
            1,
        );
        free -= add;
    }
    assert!(full.len() + 16 <= 65_536);
    let output = f.hosting(&full);
    assert_eq!(output.status_code, 0);
    let data =
        common::testing::joined_numbered(&output.event_intents, "miner.order.hosting_list", "data");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&data).unwrap(),
        serde_json::from_str::<serde_json::Value>(&full).unwrap()
    );
    assert_eq!(f.state.len(), NATIVE_BYTES);
    let stored = String::from_utf8(f.state[36..].to_vec()).unwrap();
    assert_eq!(
        stored.matches(&digest).count(),
        count,
        "every entry is kept"
    );
    let before = f.state.clone();
    let over = full.replacen(r#""name":"""#, r#""name":"n""#, 1);
    assert_eq!(over.len(), full.len() + 1);
    refused(&f.hosting(&over), 1004);
    assert_eq!(f.state, before);
}

#[test]
fn r6_a_release_refused_for_room_takes_orders_once_it_is_admitted() {
    let (mut f, count) = full();
    let list = r#"[{"name":"dummy","number":7,"price":100}]"#;
    assert_eq!(f.hosting(list).status_code, 0);
    let id = release(count);
    let order = format!(r#"{{"provider":7,"release_id":"{id}"}}"#);
    let at = f.now + 100;
    silent(&f.call(
        OWNER,
        "miner.order.retire",
        &retire(&release(0), at.into()),
        0,
    ));
    refused(&f.call(OWNER, "miner.order.admit", &body(&id), 0), 1004);
    refused(&f.call(WALLET, "miner.order.order", &order, 100), 1802);
    f.now = at;
    silent(&f.call(OWNER, "miner.order.admit", &body(&id), 0));
    let output = f.call(WALLET, "miner.order.order", &order, 100);
    assert_eq!(output.status_code, 0);
    assert_eq!(output.event_intents[0].event_name, "deploy.order");
}

#[test]
fn g9_the_refusals_of_r1_to_r6_have_these_six_codes_and_no_other() {
    let (mut f, count) = full();
    let list = r#"[{"name":"dummy","number":7,"price":100}]"#;
    assert_eq!(f.hosting(list).status_code, 0);
    let order =
        |provider: u16, id: &str| format!(r#"{{"provider":{provider},"release_id":"{id}"}}"#);
    let twice =
        r#"{"hosting":[{"name":"a","number":1,"price":1},{"name":"b","number":1,"price":1}]}"#;
    let known = release(0);
    let new = release(count);
    let before = f.state.clone();
    let mut codes = std::collections::BTreeSet::new();
    for (sender, name, json, value, status) in [
        (
            WALLET,
            "miner.order.set_hosting",
            r#"{"hosting":[]}"#.to_owned(),
            0,
            1001,
        ),
        (OWNER, "miner.order.set_hosting", twice.to_owned(), 0, 1002),
        (WALLET, "miner.order.order", "{}".to_owned(), 100, 1002),
        (WALLET, "miner.order.order", order(8, &known), 100, 1803),
        (WALLET, "miner.order.order", order(7, &new), 100, 1802),
        (WALLET, "miner.order.order", order(7, &known), 99, 1801),
        (
            WALLET,
            "miner.order.transfer",
            r#"{"amount":1}"#.to_owned(),
            0,
            1001,
        ),
        (
            OWNER,
            "miner.order.transfer",
            r#"{"amount":10001}"#.to_owned(),
            0,
            1002,
        ),
        (WALLET, "miner.order.admit", body(&new), 0, 1001),
        (STORE, "miner.order.admit", body("ab"), 0, 1002),
        (STORE, "miner.order.admit", body(&new), 0, 1004),
        (WALLET, "miner.order.retire", retire(&known, 1), 0, 1001),
        (STORE, "miner.order.retire", retire("ab", 1), 0, 1002),
        (STORE, "miner.order.retire", retire(&new, 1), 0, 1802),
        (STORE, "lock_code", "{}".to_owned(), 0, 1001),
        (OWNER, "lock_code", r#"{"x":1}"#.to_owned(), 0, 1002),
        (WALLET, "receive", r#"{"x":1}"#.to_owned(), 0, 1002),
        (OWNER, "miner.order.unknown", "{}".to_owned(), 0, 1002),
    ] {
        let output = f.call(sender, name, &json, value);
        refused(&output, status);
        assert_eq!(f.state, before, "{name}");
        codes.insert(output.status_code);
    }
    assert_eq!(codes, [1001, 1002, 1004, 1801, 1802, 1803].into());
}
