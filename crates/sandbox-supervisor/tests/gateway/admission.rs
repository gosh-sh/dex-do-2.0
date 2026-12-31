//! A revocation while a request is being admitted, and two runs of one lease
//! (GOSH Sandbox §1 "Serialize revocation ... attribute late results to the originating run").

use super::*;
use futures_util::StreamExt;

/// The request's body still arrives when the authority ends: nothing is dispatched. The same
/// body under a living authority is.
#[tokio::test]
async fn a_revocation_during_an_admission_dispatches_nothing() {
    for revoked in [false, true] {
        let s = setup().await;
        let bytes = frame(0, &start(json!({"cmd":"ls","args":[]})));
        let (first, rest) = bytes.split_at(3);
        let (first, rest) = (Bytes::copy_from_slice(first), Bytes::copy_from_slice(rest));
        // The rest of the body arrives only after the authority's change, which happens once
        // the admitted request asks for it.
        let authority = s.authority.clone();
        let body = futures_util::stream::iter([first, rest])
            .enumerate()
            .map(move |(n, bytes)| {
                if n == 1 && revoked {
                    authority.revoke();
                }
                Ok::<_, std::io::Error>(bytes)
            });
        let mut request = Request::builder()
            .method("POST")
            .uri("/process.Process/Start")
            .header("x-access-token", hex(&TOKEN))
            .header("content-type", "application/connect+json")
            .body(Body::from_stream(body))
            .unwrap();
        request.extensions_mut().insert(ConnectionId(1));
        let response = s.router.clone().oneshot(request).await.unwrap();
        let expected = if revoked {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        };
        assert_eq!(response.status(), expected);
        let seen = s.envd.seen.lock().unwrap().len();
        assert_eq!(seen, usize::from(!revoked));
    }
}

/// An envd whose n-th started process has pid 100 + n and ends when `end[n]` is notified.
async fn two_runs() -> (Router, [Arc<Notify>; 2], tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("envd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let end = [Arc::new(Notify::new()), Arc::new(Notify::new())];
    let (ends, started) = (end.clone(), Arc::new(Mutex::new(0)));
    let app = Router::new().fallback(move |request: Request| {
        let (ends, started) = (ends.clone(), started.clone());
        async move {
            if request.uri().path() != "/process.Process/Start" {
                return Response::new(Body::from("{}"));
            }
            let n = {
                let mut started = started.lock().unwrap();
                *started += 1;
                *started - 1
            };
            let end = ends[n].clone();
            let head = frame(0, &json!({"event":{"start":{"pid":100 + n}}}));
            let tail = futures_util::stream::once(async move {
                end.notified().await;
                let end = json!({"event":{"end":{"exitCode":n,"exited":true,"status":"done"}}});
                Ok(Bytes::from(frame(0, &end)))
            });
            let head =
                futures_util::stream::once(
                    async move { Ok::<_, std::io::Error>(Bytes::from(head)) },
                );
            Response::new(Body::from_stream(head.chain(tail)))
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let access = Arc::new(TestAccess::default());
    let authority = Authority::new(10_000, 100, Instant::now());
    access.tokens.lock().unwrap().insert((1, TOKEN), authority);
    let files = std::array::from_fn(|_| socket.clone());
    (Gateway::new(socket, files, access).router(), end, dir)
}

/// The end of one run goes to its own stream and retires its own pid only: the other run stays
/// the lease's until its own end.
#[tokio::test]
async fn a_late_result_belongs_to_its_own_run() {
    let (router, end, _dir) = two_runs().await;
    let mut runs = Vec::new();
    for n in 0..2 {
        let response = call(Method::POST, "/process.Process/Start")
            .stream(start(json!({"cmd":"sleep","args":[]})))
            .send(&router)
            .await;
        let mut stream = response.into_body();
        let first = read_frames(&mut stream, 1).await;
        let first: Value = serde_json::from_slice(&first[5..]).unwrap();
        assert_eq!(first["event"]["start"]["pid"], 100 + n);
        runs.push(stream);
    }
    let router = &router;
    let signalled = |pid: u32| async move {
        call(Method::POST, "/process.Process/SendSignal")
            .json(json!({"process":{"pid":pid},"signal":"SIGNAL_SIGTERM"}))
            .send(router)
            .await
            .status()
    };
    // The run started last ends first.
    for (n, left) in [(1, StatusCode::OK), (0, StatusCode::NOT_FOUND)] {
        assert_eq!(signalled(100 + n as u32).await, StatusCode::OK);
        end[n].notify_one();
        let last = read_frames(&mut runs[n], 1).await;
        let last: Value = serde_json::from_slice(&last[5..]).unwrap();
        assert_eq!(last["event"]["end"]["exitCode"], n);
        assert_eq!(signalled(100 + n as u32).await, StatusCode::NOT_FOUND);
        assert_eq!(signalled(101 - n as u32).await, left);
    }
}

/// Security Protocol S5 "bounded backpressure ... no unbounded buffering": while the customer
/// does not read, the file's rest stays with envd; once it reads, it gets every byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_customer_that_does_not_read_holds_envd_back() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const CHUNK: usize = 64 * 1024;
    const TOTAL: usize = 1024 * CHUNK;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("envd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let written = Arc::new(AtomicUsize::new(0));
    let count = written.clone();
    let mut envd = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            stream.read_buf(&mut head).await.unwrap();
        }
        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {TOTAL}\r\n\r\n");
        stream.write_all(head.as_bytes()).await.unwrap();
        for _ in 0..TOTAL / CHUNK {
            stream.write_all(&[7; CHUNK]).await.unwrap();
            count.fetch_add(CHUNK, Ordering::SeqCst);
        }
    });
    let access = Arc::new(TestAccess::default());
    let authority = Authority::new(10_000, 100, Instant::now());
    access.tokens.lock().unwrap().insert((1, TOKEN), authority);
    let files = std::array::from_fn(|_| socket.clone());
    let router = Gateway::new(socket, files, access).router();
    let response = call(Method::GET, "/files?path=a").send(&router).await;
    assert_eq!(response.status(), StatusCode::OK);
    let held = std::time::Duration::from_millis(500);
    assert!(tokio::time::timeout(held, &mut envd).await.is_err());
    assert!(written.load(Ordering::SeqCst) < TOTAL / 2);
    let mut body = response.into_body();
    let mut read = 0;
    while let Some(frame) = body.frame().await {
        read += frame.unwrap().into_data().unwrap().len();
    }
    assert_eq!(read, TOTAL);
    envd.await.unwrap();
}

/// GOSH Sandbox §8 "Enclave secret custody", rotation and deletion: envd gets with each command
/// exactly the environment of this command: a replaced secret in its new value alone, and a
/// deleted one no more.
#[tokio::test]
async fn a_command_gets_only_the_secret_of_its_own_request() {
    let s = setup().await;
    for envs in [json!({"KEY":"first"}), json!({"KEY":"second"}), json!({})] {
        let start = start(json!({"cmd":"ls","args":[],"envs":envs}));
        let request = call(Method::POST, "/process.Process/Start").stream(start.clone());
        assert_eq!(request.send(&s.router).await.status(), StatusCode::OK);
        let seen = s.envd.seen.lock().unwrap();
        let last = seen.last().unwrap();
        assert_eq!(last.body[..], frame(0, &start)[..]);
        let head = format!("{} {:?}", last.uri, last.headers);
        assert!(!head.contains("first") && !head.contains("second"));
    }
    assert_eq!(s.envd.seen.lock().unwrap().len(), 3);
}

/// Extensions X5 "strips authority credentials": neither the access token nor any authority
/// header of the caller reaches envd, for each mapped operation.
#[tokio::test]
async fn envd_gets_no_credential_of_any_operation() {
    let s = setup().await;
    let operations = [
        call(Method::POST, "/process.Process/Start").stream(start(json!({"cmd":"ls","args":[]}))),
        call(Method::POST, "/filesystem.Filesystem/ListDir").json(json!({"path":"dir"})),
        call(Method::POST, "/filesystem.Filesystem/Stat").json(json!({"path":"a"})),
        call(Method::GET, "/files?path=a"),
    ];
    let count = operations.len();
    for operation in operations {
        let operation = [
            "x-seller-wallet",
            "x-lease",
            "cookie",
            "proxy-authorization",
        ]
        .into_iter()
        .fold(operation, |call, name| {
            call.header(name, "canary-of-the-caller")
        });
        assert_eq!(operation.send(&s.router).await.status(), StatusCode::OK);
    }
    let seen = s.envd.seen.lock().unwrap();
    assert_eq!(seen.len(), count);
    for request in seen.iter() {
        let all = format!(
            "{} {:?} {}",
            request.uri,
            request.headers,
            String::from_utf8_lossy(&request.body)
        );
        assert!(
            !all.contains(&hex(&TOKEN)) && !all.contains("canary"),
            "{all}"
        );
        // The one user selection is the gateway's own.
        assert_eq!(request.headers["authorization"], "Basic dXNlcjo=");
    }
}
