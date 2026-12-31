//! File transfers through the gateway keep their size (Interfaces §5 "validate actual
//! path/size/role").

use super::*;
use axum::routing::get;

/// An envd that keeps the last whole body written and answers it to a read.
async fn keeping() -> (Router, Arc<Mutex<Vec<u8>>>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("envd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let kept = Arc::new(Mutex::new(Vec::new()));
    let (reads, writes) = (kept.clone(), kept.clone());
    let app = Router::new().route(
        "/files",
        get(move || async move { reads.lock().unwrap().clone() }).post(
            move |request: Request| async move {
                match to_bytes(request.into_body(), usize::MAX).await {
                    Ok(body) => {
                        *writes.lock().unwrap() = body.to_vec();
                        StatusCode::OK
                    }
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
                }
            },
        ),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let access = Arc::new(TestAccess::default());
    let authority = Authority::new(10_000, 100, Instant::now());
    access.tokens.lock().unwrap().insert((1, TOKEN), authority);
    let files = std::array::from_fn(|_| socket.clone());
    (Gateway::new(socket, files, access).router(), kept, dir)
}

async fn write(router: &Router, declared: Option<usize>, body: Body) -> StatusCode {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/files?path=a.bin")
        .header("x-access-token", hex(&TOKEN))
        .header("content-type", "application/octet-stream");
    if let Some(declared) = declared {
        request = request.header("content-length", declared);
    }
    let mut request = request.body(body).unwrap();
    request.extensions_mut().insert(ConnectionId(1));
    router.clone().oneshot(request).await.unwrap().status()
}

/// A write of the declared size is stored and read back whole; one whose customer connection
/// breaks off is no success and stores nothing, with and without a declared size.
#[tokio::test]
async fn a_write_that_breaks_off_is_no_success() {
    let (router, kept, _dir) = keeping().await;
    let whole: Vec<u8> = (0..70_000u32).map(|n| n as u8).collect();
    let status = write(&router, Some(whole.len()), Body::from(whole.clone())).await;
    assert_eq!(status, StatusCode::OK);
    for declared in [Some(whole.len()), None] {
        let part = Bytes::from(vec![0xee; 35_000]);
        let body = futures_util::stream::iter([Ok(part), Err(std::io::Error::other("cut"))]);
        let status = write(&router, declared, Body::from_stream(body)).await;
        assert!(!status.is_success(), "{status}");
        assert_eq!(*kept.lock().unwrap(), whole);
    }
    let response = call(Method::GET, "/files?path=a.bin").send(&router).await;
    assert_eq!(response.headers()["content-length"], "70000");
    let read = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(read, whole);
}
