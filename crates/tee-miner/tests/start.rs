//! The start of the release program itself: its exit code on a startup error (T section 3.4), and
//! what its sources may never do, because no environment, file or shell is an input of it.

use std::{path::Path, process::Command};

#[cfg(feature = "test-certificates")]
#[path = "start/root.rs"]
mod root;

/// What a test build prints at its start, before anything else (T section 8.1, "Test builds").
const MARK: &str = if cfg!(feature = "test-certificates") {
    "tee-miner: TEST BUILD - NOT A RELEASE\n"
} else {
    ""
};

/// The exit code and the whole output of the program with `arguments` and `environment`.
fn start(arguments: &[&str], environment: &[(&str, &str)]) -> (Option<i32>, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_tee-miner"))
        .args(arguments)
        .env_clear()
        .envs(environment.iter().copied())
        .output()
        .unwrap();
    assert!(output.stderr.is_empty());
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
    )
}

/// T §3.4: exit code 1 is a startup error; the environment overrides no argument.
#[test]
fn t3_4_a_startup_error_is_exit_code_1_whatever_the_environment_says() {
    let environment = [
        ("TOOL", "seller"),
        ("TEE_MINER_TOOL", "seller"),
        ("PORT", "23456"),
        ("RUST_LOG", "trace"),
        ("RUST_BACKTRACE", "full"),
    ];
    let cases: [(&[&str], &str); 5] = [
        (&[], "expected --tool <id>"),
        (&["--tool"], "expected tool id"),
        (&["--port", "23456"], "expected --tool <id>"),
        (&["--tool", "seller", "--port", "http"], "invalid port"),
        (
            &["--tool", "seller", "--shell"],
            "expected --tool <id> or one --port <port>",
        ),
    ];
    for (arguments, message) in cases {
        let refused = (Some(1), format!("{MARK}tee-miner: {message}\n"));
        assert_eq!(start(arguments, &[]), refused);
        assert_eq!(start(arguments, &environment), refused);
    }
}

/// T §§1, 3.4: the program reads no environment variable, starts no other program and writes no
/// file: it opens for writing only the state disk and the report device.
#[test]
fn t1_the_program_reads_no_environment_starts_no_program_and_writes_only_its_disk() {
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut writers = Vec::new();
    let mut read = 0;
    for entry in std::fs::read_dir(sources).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        // The stand of the test builds is no part of a release (its feature refuses one).
        if path.is_dir() || name == "test_market.rs" {
            continue;
        }
        read += 1;
        let source = std::fs::read_to_string(&path).unwrap();
        for forbidden in [
            "env::var",
            "process::Command",
            "fs::write",
            "File::create",
            "create_dir",
            "fs::rename",
            "fs::copy",
            ".append(true)",
            ".create(true)",
            ".create_new(true)",
        ] {
            assert!(!source.contains(forbidden), "{name}: {forbidden}");
        }
        writers.extend(source.matches(".write(true)").map(|_| name.clone()));
    }
    assert!(read > 10);
    writers.sort();
    assert_eq!(writers, ["runtime.rs", "seal.rs", "seal.rs"]);
}

/// T §8: the release build unwinds a panic, so the panic of one handler does not end the program.
#[test]
fn t8_1_the_release_build_unwinds_a_panic() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let manifest = std::fs::read_to_string(root).unwrap();
    let release = manifest
        .split("\n[")
        .find(|table| table.starts_with("profile.release]"));
    let unwind = release
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("panic"));
    assert_eq!(unwind.collect::<Vec<_>>(), [r#"panic = "unwind""#]);
}
