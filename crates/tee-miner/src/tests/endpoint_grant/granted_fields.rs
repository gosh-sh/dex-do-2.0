//! Technical section 4: the fields of a profile that a grant does not have.

use super::*;

/// `region`, `data_policy` and `request_overrides` belong to test profiles and to measured adapters of
/// their own. An ordinary granted endpoint has none of them, and a grant that names one is refused.
#[tokio::test]
async fn t4_a_granted_endpoint_has_no_region_data_policy_or_request_overrides() {
    let names = ["region", "data_policy", "request_overrides"];
    let stand = Stand::start().await;
    for name in names {
        let mut grant = json!({"base_url":URL, "api_key":"synthetic-user-key"});
        grant[name] = Value::Null;
        let grant = grant.to_string();
        let status = stand.secret("provider_credential", URL, grant.as_bytes());
        assert_eq!(status.await, 400, "{name}");
    }
    assert_eq!(stand.credentials(), 0);
    stand.granted().await;
    let status = stand.status().await;
    let shown = status["profiles"][URL].as_object().unwrap();
    for name in &names[..2] {
        assert_eq!(shown.get(*name), Some(&Value::Null), "{name}");
    }
    let granted = stand.miner.profile(URL).unwrap();
    assert!(granted.profile.request_overrides.is_none());
    assert!(granted.overrides.is_none());
}
