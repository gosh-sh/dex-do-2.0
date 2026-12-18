//! The recorder predicts pinned runtime admission separately from native output.
mod support;

use avm_contract_sdk::{encode_message_output, MessageOutput};
use serde_json::Value;
use std::{fs, path::PathBuf};
use support::stand::{record, Config};

// SDK 0.7.2 / runtime 8fd9a745: avm-config defaults and executor admission. The
// account data of a ProcessMessage frame does not count against max_input_bytes,
// so the frame may add max_account_data_bytes.
const MAX_INPUT_BYTES: usize = 1_048_576;
const PROCESS_INPUT_CAP: usize = MAX_INPUT_BYTES + 4_194_304;
const INIT_INPUT_CAP: usize = 3_276_800;

/// Removes the case scratch directory when the case ends, including on failure.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn recorded_case(name: &str, init: bool, length: usize, admitted: bool) {
    let root = PathBuf::from(std::env::var_os("TMPDIR").expect("persistent test scratch"))
        .join(format!("recorder-admission-{}-{name}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let _scratch = Scratch(root.clone());
    let config = Config {
        wasm: PathBuf::new(),
        output: root.clone(),
        release_wasm: None,
    };
    // Deliberately nonzero native application status: it must never become a VM
    // status. Admission examines encoded length before decoding or guest work.
    let native = MessageOutput::failure(1002);
    let native_bytes = encode_message_output(&native).unwrap();
    let input = vec![0xa5; length];
    record(&config, &input, init, &native, name);
    let mut rows = Vec::new();
    for entry in fs::read_dir(&root).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|suffix| suffix == "jsonl") {
            for line in fs::read_to_string(path).unwrap().lines() {
                rows.push(serde_json::from_str::<Value>(line).unwrap());
            }
        }
    }
    assert_eq!(rows.len(), 1, "every input remains a recorded SDK case");
    let row = &rows[0];
    assert_eq!(row["case"], name);
    assert_eq!(
        row["entrypoint"],
        if init { "init" } else { "process_message" }
    );
    assert_eq!(
        row["input"],
        hex::encode(&input),
        "input is never skipped or shortened"
    );
    let count = root.join(format!("count-{}.json", std::process::id()));
    assert!(
        fs::read_to_string(count)
            .unwrap()
            .trim()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    if admitted {
        assert_eq!(row["vm_status"], 0, "admitted inputs retain guest equality");
        assert_eq!(row["output"], hex::encode(&native_bytes));
    } else {
        assert_eq!(
            row["vm_status"], 42,
            "pinned input refusal precedes the guest"
        );
        assert_eq!(
            row["output"], "",
            "no guest output exists on admission refusal"
        );
        assert_eq!(
            row["native_output"],
            hex::encode(&native_bytes),
            "retain the independent native oracle"
        );
    }
    // This is a recorder regression, not an observation of actual spent fuel.
    assert_eq!(native.status_code, 1002);
    assert_eq!(encode_message_output(&native).unwrap(), native_bytes);
}

#[test]
fn process_below_cap_preserves_native_output() {
    recorded_case("process-below", false, PROCESS_INPUT_CAP - 1, true);
}

#[test]
fn process_at_cap_preserves_native_output() {
    recorded_case("process-at", false, PROCESS_INPUT_CAP, true);
}

#[test]
fn process_above_cap_refuses_and_retains_native_oracle() {
    recorded_case("process-above", false, PROCESS_INPUT_CAP + 1, false);
}

#[test]
fn init_between_normal_and_deploy_caps_remains_admitted() {
    recorded_case("init-between", true, MAX_INPUT_BYTES + 1, true);
}

#[test]
fn init_below_deploy_cap_preserves_native_output() {
    recorded_case("init-below", true, INIT_INPUT_CAP - 1, true);
}

#[test]
fn init_at_deploy_cap_preserves_native_output() {
    recorded_case("init-at", true, INIT_INPUT_CAP, true);
}

#[test]
fn init_above_deploy_cap_refuses_and_retains_native_oracle() {
    recorded_case("init-above", true, INIT_INPUT_CAP + 1, false);
}
