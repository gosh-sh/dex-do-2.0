use super::*;

/// T §6.2, §10.6 and §10.7: a busy refusal keeps a receipt until its
/// certificate can travel in the seller program's stored state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_handoff_waits_for_the_busy_receipt() {
    let b = instance(&Disk::new(), &TestChip::new(2), true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let disk = Disk::new();
    let a = old_instance(&disk, &owner, b.port).await;
    let miner = a.stand.miner();
    let profile = &miner.profile("bench").unwrap();
    let limit = u32::try_from(profile.limit.load(std::sync::atomic::Ordering::SeqCst)).unwrap();
    let held = tokio::time::timeout(
        Duration::from_secs(10),
        profile.slots.clone().acquire_many_owned(limit),
    )
    .await
    .unwrap()
    .unwrap();

    let path = format!(
        "/v1/infer?profile=bench&model=canonical&context={}",
        "22".repeat(32)
    );
    let request = axum::http::Request::builder()
        .method(Method::POST)
        .uri(path.as_str())
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from("{}"))
        .unwrap();
    let mut router = a.stand.key_mark.clone().tool_router("seller");
    let response = tower_service::Service::call(&mut router, request)
        .await
        .unwrap();
    assert_eq!(response.status(), 429);
    let id = response
        .headers()
        .get("miner-request-id")
        .expect("a busy answer must identify its receipt")
        .to_str()
        .unwrap()
        .to_owned();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["error"]["code"], "busy");
    let certificate = &body["error"]["metadata"]["certificate"];
    let receipt = format!("/v1/receipts/{id}");
    let (status, envelope) = a.stand.call("seller", Method::GET, &receipt, vec![]).await;
    assert_eq!(status, 200);
    let envelope = serde_json::from_slice(&envelope).unwrap();
    let (_, payload) = verify_envelope(envelope, a.stand.sign(), b"tee-miner/v1/receipt\0");
    assert_eq!(payload["certificate"], *certificate);
    assert_eq!(payload["certified"], false);
    assert_eq!(payload["http_status"], Value::Null);

    let peer_sign = b.stand.sign();
    let answer = handoff(&a.stand, &owner, 2, plaintext(peer_sign, &measurements()));
    tokio::pin!(answer);
    tokio::time::timeout(Duration::from_secs(10), async {
        while !frozen(&a.stand) {
            assert!(futures_util::poll!(&mut answer).is_pending());
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    refused(
        a.stand
            .call("seller", Method::POST, &path, b"{}".to_vec())
            .await,
        503,
        "not_ready",
    );
    drop(held);
    assert_eq!(b.stand.sign(), peer_sign);
    assert!(futures_util::poll!(&mut answer).is_pending());
    let state = json_body(json!({"certificate":certificate}));
    assert_eq!(a.stand.put("seller", &state).await.0, 200);
    assert_eq!(
        a.stand
            .call("seller", Method::DELETE, &receipt, vec![])
            .await
            .0,
        200
    );
    let answer = tokio::time::timeout(Duration::from_secs(10), answer).await;
    assert_eq!(answer.unwrap(), (200, json_body(json!({"seq":2}))));
    // TM-24. The qualified request that produced a signed busy receipt before
    // handoff cannot obtain another one after the final erase.
    refused(
        a.stand
            .call("seller", Method::POST, &path, b"{}".to_vec())
            .await,
        503,
        "not_ready",
    );
    assert_eq!(b.stand.state().await, (200, state));
}
