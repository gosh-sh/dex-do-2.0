//! The parent-instance helper fails before networking without its enclave
//! address, and no process binary carries the fake NSM device of the unit
//! tests.

use std::process::{Command, Output};

fn parent(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tee-deploy-parent"))
        .args(arguments)
        .env_clear()
        .output()
        .unwrap()
}

/// T section 16, item 2: the refusal goes to stdout.
fn assert_refused(output: &Output, message: &str) {
    assert!(!output.status.success());
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(message), "{stdout}");
    assert!(!stdout.contains("panicked at"), "{stdout}");
}

#[test]
fn parent_requires_one_valid_enclave_cid() {
    assert_refused(&parent(&[]), "missing --enclave-cid");
    for cid in ["", "x", "-1", "3", "4294967296"] {
        assert_refused(&parent(&["--enclave-cid", cid]), "invalid --enclave-cid");
    }
    assert_refused(
        &parent(&["--enclave-cid", "16", "--enclave-cid", "17"]),
        "duplicate argument",
    );
    assert_refused(
        &parent(&["--enclave-cid", "16", "--proxy", "x"]),
        "unknown argument",
    );
    // The module has no chain client, so the parent takes no chain node.
    assert_refused(
        &parent(&["--enclave-cid", "16", "--chain-node", "chain.example:443"]),
        "unknown argument",
    );
    assert_refused(&parent(&["--enclave-cid"]), "missing argument value");
}

#[test]
fn process_binaries_contain_no_fake_nsm_device() {
    let marker = b"LOCAL FAKE NSM DOCUMENT";
    for binary in [
        env!("CARGO_BIN_EXE_tee-deploy"),
        env!("CARGO_BIN_EXE_tee-deploy-parent"),
    ] {
        let bytes = std::fs::read(binary).unwrap();
        assert!(
            !bytes.windows(marker.len()).any(|window| window == marker),
            "{binary}"
        );
    }
}
