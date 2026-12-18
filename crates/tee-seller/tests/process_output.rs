//! T §16 item 2: the seller process writes its log lines to stdout.

use std::process::Command;

#[test]
fn startup_refusal_goes_to_stdout() {
    let output = Command::new(env!("CARGO_BIN_EXE_tee-seller"))
        .env_clear()
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stderr.is_empty());
    let message = String::from_utf8_lossy(&output.stdout);
    assert!(message.contains("seller startup refused"), "{message}");
}

/// T §16 item 2: a panic prints only its status line, to stdout, and not its payload. A child process
/// with the program's panic hook panics with a marker; its whole output is the status line and the
/// test harness's own lines.
#[test]
fn a_panic_prints_no_payload() {
    const CHILD: &str = "TEE_SELLER_TEST_PANIC_CHILD";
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
        let status = "tee-seller: status=500\n";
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
    tee_seller::hide_panic_payloads();
    let marker = "panic-payload-marker";
    assert!(std::thread::spawn(move || panic!("{marker}"))
        .join()
        .is_err());
}
