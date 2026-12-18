//! Deployment orders have no operator mutation endpoint (technical section 22.5).

use super::*;
use serde_json::json;

/// T §22: "`GET /v1/status` reports `order_worker` with `snapshot_error` and `wait_error` as fixed
/// labels or `null`".
#[cfg(not(feature = "test-certificates"))]
#[tokio::test]
async fn normal_build_status_reports_order_worker_labels_without_console_calls() {
    let harness = Harness::start(Scenario::Success).await;
    let status = harness.status().await;
    assert_eq!(
        status["order_worker"],
        json!({"snapshot_error":null,"wait_error":null})
    );
    assert_eq!(harness.console.count(), 0);
    assert_eq!(harness.miner.count(), 0);
}

#[tokio::test]
async fn operator_deploy_is_404_before_and_after_binding_and_never_starts_a_machine() {
    let harness = Harness::start(Scenario::Success).await;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let actual = harness.deployment.clone().operator_router();
    let task = tokio::spawn(async move {
        axum::serve(listener, actual).await.unwrap();
    });
    let endpoint = format!("http://{address}");
    for initialized in [false, true] {
        if initialized {
            harness.activate().await;
        }
        let before = harness.status().await;
        for body in [
            json!({}),
            json!({"provider":"vpsbg","release_id":"00","plan":{}}),
        ] {
            let response = harness
                .client
                .post(format!("{endpoint}/v1/deploy"))
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_error(response, 404, "not_found").await;
            let response = signed_post(&harness.client, &endpoint, "/v1/deploy", &body)
                .await
                .send()
                .await
                .unwrap();
            assert_error(response, 404, "not_found").await;
        }
        assert_eq!(
            harness.status().await["request_nonce"],
            before["request_nonce"]
        );
        assert_eq!(harness.console.count(), 0);
        assert_eq!(harness.miner.count(), 0);
    }
    task.abort();
}
