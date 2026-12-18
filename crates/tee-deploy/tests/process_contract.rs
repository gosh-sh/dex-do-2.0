//! The ordinary process must fail before networking without a packaged bundle.

use std::process::Command;

#[test]
fn process_without_packaged_bundle_exits_with_concise_diagnostic() {
    let output = Command::new(env!("CARGO_BIN_EXE_tee-deploy"))
        .env_clear()
        .output()
        .unwrap();
    assert!(!output.status.success());
    // T section 16, item 2: the log line goes to stdout.
    assert!(output.stderr.is_empty());
    let message = String::from_utf8_lossy(&output.stdout);
    assert!(message.contains("missing packaged bundle"), "{message}");
    assert!(!message.contains("panicked at"));
    assert!(!message.contains("Traceback"));
}

#[test]
fn runtime_environment_cannot_supply_bundle_or_provider_credentials() {
    let temporary = tempfile::tempdir().unwrap();
    let fake_bundle = temporary.path().join("runtime-bundle.json");
    std::fs::write(&fake_bundle, b"{}").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tee-deploy"))
        .env_clear()
        .env("TEE_DEPLOY_BUNDLE", fake_bundle)
        .env("VPSBG_TOKEN", "synthetic-runtime-token-must-not-be-read")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stderr.is_empty());
    let message = String::from_utf8_lossy(&output.stdout);
    assert!(message.contains("missing packaged bundle"), "{message}");
    assert!(!message.contains("synthetic-runtime-token-must-not-be-read"));
    assert!(!message.contains("panicked at"));
}

/// T §16 item 2: a panic prints only its status line, to stdout, and not its payload. A child process
/// with the program's panic hook panics with a marker; its whole output is the status line and the
/// test harness's own lines.
#[test]
fn a_panic_prints_no_payload() {
    const CHILD: &str = "TEE_DEPLOY_TEST_PANIC_CHILD";
    let name = "a_panic_prints_no_payload";
    if std::env::var_os(CHILD).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}{stderr}");
        assert_eq!(stderr, "", "{stdout}");
        let status = "tee-deploy: status=500\n";
        assert_eq!(stdout.matches(status).count(), 1, "{stdout}");
        for line in stdout.replacen(status, "", 1).lines() {
            assert!(
                line.is_empty()
                    || line == "running 1 test"
                    || line == format!("test {name} ... ok")
                    || line.starts_with("test result: ok. 1 passed; 0 failed; "),
                "{stdout}"
            );
        }
        return;
    }
    tee_deploy::runtime::hide_panic_payloads();
    let marker = "panic-payload-marker";
    assert!(std::thread::spawn(move || panic!("{marker}"))
        .join()
        .is_err());
}
