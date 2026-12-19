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
