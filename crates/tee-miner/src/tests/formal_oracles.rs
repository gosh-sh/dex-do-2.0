//! Finite observation predicates for the accepted test specification.

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum ChainIo {
    EventView,
    DealEvents([u8; 64]),
    Balance([u8; 64]),
    Eligibility,
    MessageStatus,
    BookAccount,
    BookFunding,
    DeployBook,
    WalletWrite([u8; 64], String, Option<u64>),
}

/// M09 / Market P9–P10. The fixture supplies both missing facts in one event
/// lookup. Its account-read method is a separate observation point.
pub(super) fn p10_reads(request: &[ChainIo], missing_fact: Option<[u8; 64]>) -> Result<(), String> {
    let allowed: Vec<_> = missing_fact.into_iter().map(ChainIo::DealEvents).collect();
    if request == allowed {
        Ok(())
    } else {
        Err(format!(
            "request chain I/O {request:?}, allowed {allowed:?}"
        ))
    }
}

/// M09 / Market G8 and P14. An own refusal has no certificate or receipt.
pub(super) fn p10_refusal(
    status: u16,
    body: &[u8],
    terminal: bool,
    expected_status: u16,
    code: &str,
) -> Result<(), String> {
    let value = serde_json::from_slice::<serde_json::Value>(body);
    let valid = value.as_ref().is_ok_and(|value| {
        let Some(error) = value["error"].as_object() else {
            return false;
        };
        value.as_object().is_some_and(|outer| outer.len() == 1)
            && error.len() == 2
            && error.get("code").and_then(serde_json::Value::as_str) == Some(code)
            && error
                .get("message")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|message| !message.trim().is_empty() && message != code)
    });
    if status == expected_status && valid && !terminal {
        super::error_body(&value.unwrap(), code);
        Ok(())
    } else {
        Err(format!(
            "expected receipt-free {expected_status} {code}; status={status}, body={:?}, terminal_or_receipt={terminal}",
            String::from_utf8_lossy(body)
        ))
    }
}

pub(super) fn p10_uncovered(status: u16, body: &[u8], terminal: bool) -> Result<(), String> {
    p10_refusal(status, body, terminal, 402, "not_covered")
}

/// T §9.1/§10.9. Compare the public projection with the separately observed
/// admitted member and its authenticated terminal certificate.
pub(super) fn failed_recovery(
    public: &serde_json::Value,
    previous: &str,
    member: &str,
    first_token_ms: u32,
) -> Result<(), String> {
    if member != previous
        && public["request_id"] == member
        && public["ok"] == false
        && public["first_token_ms"] == first_token_ms
        && public.get("tokens_per_s") == Some(&serde_json::Value::Null)
    {
        Ok(())
    } else {
        Err(format!(
            "previous={previous}, independently admitted={member}, first_token_ms={first_token_ms}, public={public}"
        ))
    }
}

#[test]
fn p8_terminal_oracle_rejects_pending_and_stale_representatives() {
    use serde_json::json;
    let report = json!({"request_id":"new","ok":false,"first_token_ms":0,"tokens_per_s":null});
    assert!(failed_recovery(&report, "old", "new", 0).is_ok());
    assert!(failed_recovery(&report, "old", "old", 0).is_err());
    assert!(failed_recovery(&report, "old", "other", 0).is_err());
    assert!(failed_recovery(&report, "old", "new", 1).is_err());
    let mut missing = report;
    missing.as_object_mut().unwrap().remove("tokens_per_s");
    assert!(failed_recovery(&missing, "old", "new", 0).is_err());
}

#[test]
fn p10_oracle_rejects_an_extra_balance_read_with_identical_response() {
    let stream = [0x44; 64];
    let expected = [ChainIo::DealEvents(stream)];
    assert!(p10_reads(&expected, Some(stream)).is_ok());
    let extra = [expected[0].clone(), ChainIo::Balance(stream)];
    assert!(p10_reads(&extra, Some(stream)).is_err());
    assert!(p10_reads(&[], None).is_ok());
    assert!(p10_reads(&[], Some(stream)).is_err());
    let refusal = br#"{"error":{"code":"not_covered","message":"Insufficient confirmed balance"}}"#;
    assert!(p10_uncovered(402, refusal, false).is_ok());
    assert!(p10_uncovered(402, refusal, true).is_err());
    for invalid in [
        br#"{"error":{"code":"not_covered"}}"#.as_slice(),
        br#"{"error":{"code":"not_covered","message":""}}"#,
        br#"{"error":{"code":"not_covered","message":"not_covered"}}"#,
        br#"{"error":{"code":"not_covered","message":"Insufficient balance"},"stray":0}"#,
        br#"{"error":{"code":"not_covered","message":"Insufficient balance","metadata":{"certificate":{}}}}"#,
    ] {
        assert!(p10_uncovered(402, invalid, false).is_err());
    }
    assert!(p10_refusal(
        503,
        br#"{"error":{"code":"not_ready","message":"Clock unavailable"}}"#,
        false,
        503,
        "not_ready",
    )
    .is_ok());
    assert!(p10_refusal(
        503,
        br#"{"error":{"code":"not_ready","message":"Clock unavailable","metadata":{"certificate":{}}}}"#,
        false,
        503,
        "not_ready",
    ).is_err());
}
