//! Security Protocol S6: no seed, capsule, token, Access or customer data persists outside the
//! trusted boundary. The supervisor writes nothing to its logs but the one fatal start error of
//! `main` and the constant line of a test build, and the workload's own output never reaches them
//! (the launcher runs runsc with null standard streams).

/// Every source of the supervisor binary and library.
const SOURCES: [(&str, &str); 12] = [
    ("authority.rs", include_str!("../src/authority.rs")),
    ("chain.rs", include_str!("../src/chain.rs")),
    ("error.rs", include_str!("../src/error.rs")),
    ("gateway.rs", include_str!("../src/gateway.rs")),
    ("image.rs", include_str!("../src/image.rs")),
    ("inference.rs", include_str!("../src/inference.rs")),
    ("launcher.rs", include_str!("../src/launcher.rs")),
    ("lease.rs", include_str!("../src/lease.rs")),
    ("lib.rs", include_str!("../src/lib.rs")),
    ("main.rs", include_str!("../src/main.rs")),
    ("release.rs", include_str!("../src/release.rs")),
    ("serve.rs", include_str!("../src/serve.rs")),
];

#[test]
fn secrets_never_reach_the_supervisor_logs() {
    let writers = [
        "print!",
        "println!",
        "eprint!",
        "eprintln!",
        "dbg!",
        "tracing",
        "log::",
        "stdout()",
        "stderr()",
        "Stdio::inherit",
    ];
    let mut found = Vec::new();
    for (name, text) in SOURCES {
        for writer in writers {
            for (at, _) in text.match_indices(writer) {
                let line = text[..at].lines().count();
                found.push(format!("{name}:{line} {writer}"));
            }
        }
    }
    let main = include_str!("../src/main.rs");
    let line = |text: &str| {
        assert_eq!(main.matches(text).count(), 1);
        main[..main.find(text).unwrap()].lines().count()
    };
    let fatal = line("eprintln!(\"sandbox-supervisor: {error}\");");
    let test_build = line(
        "#[cfg(feature = \"test-certificates\")]\n    println!(\"sandbox-supervisor: TEST BUILD - NOT A RELEASE\");",
    ) + 1;
    // `eprintln!` also contains `println!`.
    let mut expected = vec![
        format!("main.rs:{fatal} println!"),
        format!("main.rs:{fatal} eprintln!"),
        format!("main.rs:{test_build} println!"),
    ];
    found.sort();
    expected.sort();
    assert_eq!(found, expected);
    // The workload's output goes nowhere.
    let launcher = include_str!("../src/launcher.rs");
    assert!(
        launcher.contains(".stdout(Stdio::null())") && launcher.contains(".stderr(Stdio::null())")
    );
}
