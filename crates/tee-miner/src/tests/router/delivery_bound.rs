//! Technical section 17: the delivery buffer of one request holds 4 MiB, to the byte.

use super::*;

/// What the core queues for a seller that takes nothing: 4 MiB exactly are kept and delivered whole,
/// one byte more is an overrun by the seller, which counts as its disconnect. No socket stands
/// between the core and this seller, so nothing but the buffer holds the bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_delivery_buffer_holds_exactly_4_mib() {
    const BUFFER: usize = 4_194_304;
    assert_eq!(crate::inference::DELIVERY_BUFFER, BUFFER);
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    for (index, size) in [BUFFER, BUFFER + 1].into_iter().enumerate() {
        // A stream of `size` bytes: comments of the provider before its usage and end marker.
        let mut script = success("provider/m1", 3, 2, None);
        let mut left = size - wire(&script).len();
        while left > 0 {
            let length = left.min(64 * 1024);
            // No rest that is too short for a comment of its own.
            let length = if left - length < 4 { left } else { length };
            let mut comment = vec![b'x'; length];
            comment[0] = b':';
            comment[length - 2..].fill(b'\n');
            script.insert(2, Step::Bytes(comment));
            left -= length;
        }
        assert_eq!(wire(&script).len(), size);
        let name = format!("bound{index}");
        provider.script(&name, script.clone());
        let (_open, connection) = tokio::sync::watch::channel(());
        let mut request = http::Request::post(format!(
            "/v1/infer?profile={ROUTER}&model=m1&context={}&stream=true",
            hex::encode([0x60 + index as u8; 32])
        ))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({"messages":[], "script":name}).to_string(),
        ))
        .unwrap();
        request
            .extensions_mut()
            .insert(crate::ToolConnection(connection));
        let mut router = stand.api.miner.clone().tool_router("alpha");
        let before = stand.api.miner.delivery_ends.load(Ordering::SeqCst);
        let response = tower_service::Service::call(&mut router, request)
            .await
            .unwrap();
        let id = response.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(provider.finished(&name).await);
        // A finished provider has written the last byte, but the upstream
        // reader can still be copying it. Keep the seller idle until the
        // miner has decided whether it could queue the whole response.
        bounded(async {
            while stand.api.miner.delivery_ends.load(Ordering::SeqCst) == before {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let delivered = axum::body::to_bytes(response.into_body(), usize::MAX).await;
        let receipt = stand.receipt(0, &id).await;
        assert_eq!(receipt["certified"], true, "{receipt}");
        assert_eq!(receipt["complete"], size == BUFFER, "{size}: {receipt}");
        if size == BUFFER {
            assert!(delivered.unwrap() == wire(&script));
        }
    }
}
