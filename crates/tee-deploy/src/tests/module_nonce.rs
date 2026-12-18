//! Concurrent operator requests over one request nonce (technical section 22.5).

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_signed_requests_over_one_nonce_admit_exactly_one() {
    let harness = Harness::start(Scenario::Success).await;
    harness.activate().await;
    order_success(harness.deploy().await);
    let before = (harness.console.count(), harness.miner.count());
    // One client per request, each with an open connection, so that the
    // requests reach the module together instead of after connection setup.
    let clients: Vec<_> = (0..32)
        .map(|_| {
            reqwest::Client::builder()
                .no_proxy()
                .retry(reqwest::retry::never())
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap()
        })
        .collect();
    for client in &clients {
        let response = client.get(harness.url("/v1/status")).send().await.unwrap();
        assert_eq!(response_json(response).await.0, 200);
    }
    let nonce = decode::<32>(harness.status().await["request_nonce"].as_str().unwrap());
    let body = serde_json::to_vec(&json!({"provider":"vpsbg","machine_id":MACHINE_ID})).unwrap();
    let signature = request_signature(&owner(), "POST", "/v1/recheck", &body, &nonce);
    let responses = futures_util::future::join_all(clients.iter().map(|client| {
        client
            .post(harness.url("/v1/recheck"))
            .header("content-type", "application/json")
            .header("request-nonce", hex::encode(nonce))
            .header("request-sig", &signature)
            .body(body.clone())
            .send()
    }))
    .await;
    let mut accepted = 0;
    for response in responses {
        let response = response.unwrap();
        if response.status() == 200 {
            let (_, result) = response_json(response).await;
            assert!(result["deploy_cert"].is_object(), "{result}");
            accepted += 1;
        } else {
            assert_error(response, 409, "stale_nonce").await;
        }
    }
    assert_eq!(accepted, 1, "exactly one request may consume the nonce");
    assert_ne!(
        decode::<32>(harness.status().await["request_nonce"].as_str().unwrap()),
        nonce,
        "acceptance retires the nonce"
    );
    assert_eq!(
        harness.console.count(),
        before.0 + 1,
        "refused requests reach no console"
    );
    assert_eq!(
        harness.miner.count(),
        before.1 + 1,
        "refused requests reach no miner"
    );
}
