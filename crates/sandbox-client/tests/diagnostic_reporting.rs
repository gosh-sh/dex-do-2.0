//! A downstream reporter may expose only the public code and a fixed operation.
use sandbox_client::Error;

fn report(error: &Error) -> String {
    format!(
        "operation=deploy_order diagnostic={}",
        error.diagnostic_code()
    )
}

#[test]
fn downstream_report_distinguishes_submission_outcomes() {
    assert_eq!(
        report(&Error::Unresolved),
        "operation=deploy_order diagnostic=submission_unresolved"
    );
    assert_eq!(
        report(&Error::Refused),
        "operation=deploy_order diagnostic=submission_refused"
    );
}

#[test]
fn downstream_report_excludes_dynamic_context() {
    let cases = [
        (
            Error::Transport("fixture-only transport context".into()),
            "transport",
        ),
        (Error::State("fixture-only order context"), "invalid_state"),
        (Error::Status(503), "http_status"),
    ];
    for (error, code) in cases {
        assert_eq!(
            report(&error),
            format!("operation=deploy_order diagnostic={code}")
        );
    }
}

#[test]
fn downstream_report_drops_all_payload_kinds() {
    let cases = [
        (
            Error::Transport("fixture-token\nfixture-second-line".into()),
            Error::Transport("fixture-url-redacted-label".into()),
            "operation=deploy_order diagnostic=transport",
        ),
        (
            Error::State("fixture-order-a"),
            Error::State("fixture-order-b"),
            "operation=deploy_order diagnostic=invalid_state",
        ),
        (
            Error::Unverified("fixture-evidence-a"),
            Error::Unverified("fixture-evidence-b"),
            "operation=deploy_order diagnostic=unverified",
        ),
        (
            Error::Status(401),
            Error::Status(503),
            "operation=deploy_order diagnostic=http_status",
        ),
        (
            Error::Failed(987_654),
            Error::Failed(u64::MAX),
            "operation=deploy_order diagnostic=recipient_failed",
        ),
    ];
    for (first, second, expected) in cases {
        assert_eq!(report(&first), expected);
        assert_eq!(report(&second), expected);
    }
}

#[test]
fn downstream_report_keeps_refusal_distinct_from_other_failure_signals() {
    // These are already-classified public error values, not network events.
    let cases = [
        (Error::Invalid, "invalid"),
        (Error::Unresolved, "submission_unresolved"),
        (Error::Refused, "submission_refused"),
        (Error::Failed(1), "recipient_failed"),
        (Error::State("fixture-state"), "invalid_state"),
        (Error::Unverified("fixture-evidence"), "unverified"),
        (Error::Status(403), "http_status"),
        (
            Error::Transport("fixture-connection-interrupted".into()),
            "transport",
        ),
    ];
    let mut observed = std::collections::BTreeSet::new();
    for (error, code) in cases {
        let line = report(&error);
        assert_eq!(line, format!("operation=deploy_order diagnostic={code}"));
        assert!(observed.insert(line));
    }
}
