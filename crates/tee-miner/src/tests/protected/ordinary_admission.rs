//! Technical section 10.13: what the withdrawal of the release view leaves as it is.

use super::*;

/// `{"release_view":null}` withdraws the transfer authority and the protected routes that rest on it.
/// The request of an ordinary deal is still admitted and reaches the provider, before and after a
/// refused protected one.
#[tokio::test]
async fn t10_13_a_withdrawn_view_leaves_ordinary_requests_admitted() {
    let stand = stand().await;
    let hash = qualified(&stand).await;
    let ordinary = |context: u8| call(&stand, infer([context; 32], &[]));
    assert_eq!(ordinary(1).await.0, StatusCode::OK);
    let clear = json_request(
        Method::PUT,
        "/v1/tool/admitted",
        &json!({"release_view":null}),
    );
    assert_eq!(call(&stand, clear).await.0, StatusCode::OK);
    let (status, body) = ordinary(2).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 2);
    let private = infer(g1_context(&DEAL, 7), &protected(hash, "7"));
    assert_ne!(call(&stand, private).await.0, StatusCode::OK);
    assert_eq!(ordinary(3).await.0, StatusCode::OK);
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 3);
}
