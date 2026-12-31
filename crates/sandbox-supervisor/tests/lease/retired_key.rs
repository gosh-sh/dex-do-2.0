//! Security Protocol S5: a retired TLS key ends what its connections still have running, and the
//! lease goes on to its paid end.

use super::*;
use bytes::Bytes;
use http_body_util::BodyExt;
use sandbox_supervisor::gateway::Gateway;
use tokio::sync::mpsc::{channel, unbounded_channel, Receiver, Sender, UnboundedReceiver};

const FILE: &str = "/files?path=/home/user/secret.txt";

/// A body of the parts that the test sends.
fn body(parts: Receiver<Bytes>) -> Body {
    Body::from_stream(futures_util::stream::unfold(parts, |mut parts| async {
        let part = parts.recv().await?;
        Some((Ok::<_, std::convert::Infallible>(part), parts))
    }))
}

/// A delivered lease whose connection 5 holds an access token, and the gateway to its envd.
struct Served {
    s: Setup,
    gateway: Router,
    token: [u8; 32],
    /// Every part of a request body that envd got.
    envd: UnboundedReceiver<Bytes>,
    /// The parts of envd's one answer.
    answer: Sender<Bytes>,
    _socket: tempfile::TempDir,
}

async fn served() -> Served {
    let s = setup();
    key_source(&s.lease, [0x15; 32]);
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("envd.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (seen, envd) = unbounded_channel();
    let (answer, parts) = channel(1);
    let parts = Arc::new(Mutex::new(Some(parts)));
    let app = Router::new().fallback(move |request: Request| {
        let (seen, parts) = (seen.clone(), parts.clone());
        async move {
            let mut received = request.into_body();
            while let Some(Ok(frame)) = received.frame().await {
                let _ = seen.send(frame.into_data().unwrap());
            }
            body(parts.lock().unwrap().take().unwrap())
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let files = std::array::from_fn(|_| socket.clone());
    let gateway = Gateway::new(socket, files, s.lease.clone()).router();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    Served {
        s,
        gateway,
        token,
        envd,
        answer,
        _socket: dir,
    }
}

impl Served {
    fn call(
        &self,
        method: &str,
        uri: &str,
        content: &str,
        body: Body,
    ) -> impl std::future::Future<Output = axum::response::Response> {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", content)
            .header("x-access-token", hex(&self.token))
            .body(body)
            .unwrap();
        request.extensions_mut().insert(ConnectionId(5));
        let gateway = self.gateway.clone();
        async move { gateway.oneshot(request).await.unwrap() }
    }
}

/// SSSC-11, SEC-14: a running read gives the old connection no further byte.
#[tokio::test]
async fn a_retired_key_cuts_the_running_read_of_its_connection() {
    let d = served().await;
    let mut read = d.call("GET", FILE, "", Body::empty()).await.into_body();
    d.answer.send("before".into()).await.unwrap();
    let first = read.frame().await.unwrap().unwrap();
    assert_eq!(first.into_data().unwrap(), "before");
    d.s.lease.retire_key().await.unwrap();
    let _ = d.answer.send("after".into()).await;
    let next = read.frame().await;
    assert!(!matches!(next, Some(Ok(_))), "{next:?}");
}

/// SSSC-11, SEC-14: an accepted upload stops where it is, and an accepted command whose body is
/// still on its way never reaches envd.
#[tokio::test]
async fn a_retired_key_ends_the_accepted_upload_and_command_of_its_connection() {
    let command = br#"{"process":{"cmd":"id"}}"#;
    let length = [0, 0, 0, 0, command.len() as u8];
    let mut left = Vec::new();
    for (uri, content, first, rest) in [
        (
            FILE,
            "application/octet-stream",
            &b"first"[..],
            &b"rest"[..],
        ),
        (
            "/process.Process/Start",
            "application/connect+json",
            &length[..],
            &command[..],
        ),
    ] {
        let mut d = served().await;
        let (parts, sent) = channel(1);
        let running = tokio::spawn(d.call("POST", uri, content, body(sent)));
        parts.send(Bytes::copy_from_slice(first)).await.unwrap();
        // The first part is read: the request is accepted.
        drop(parts.reserve().await.unwrap());
        d.s.lease.retire_key().await.unwrap();
        let _ = parts.send(Bytes::copy_from_slice(rest)).await;
        drop((parts, d.answer));
        let status = running.await.unwrap().status().as_u16();
        let mut envd = Vec::new();
        while let Ok(part) = d.envd.try_recv() {
            envd.extend_from_slice(&part);
        }
        left.push((status, envd.ends_with(rest)));
    }
    assert_eq!(left, [(503, false), (503, false)]);
}

/// GOSH Sandbox §5, S3: the replacement of a key neither ends the lease nor moves its known end.
#[tokio::test(start_paused = true)]
async fn the_lease_of_a_retired_key_goes_on_to_its_known_end() {
    let d = served().await;
    d.s.lease.observe(1_000, 1_000 + 60);
    d.s.lease.retire_key().await.unwrap();
    tokio::time::sleep(Duration::from_secs(59)).await;
    assert!(d.s.lease.stopping().now_or_never().is_none());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(d.s.lease.stopping().now_or_never().is_some());
}

/// GOSH Sandbox §5, S3: a command that runs in the workload when the key is retired is not
/// stopped by the suspension; the workload is stopped once, by the end of the lease.
#[tokio::test(start_paused = true)]
async fn a_running_command_outlives_the_suspension_until_the_stop() {
    let mut d = served().await;
    let command = br#"{"process":{"cmd":"id"}}"#;
    let envelope = [&[0, 0, 0, 0, command.len() as u8][..], command].concat();
    let content = "application/connect+json";
    let started = d.call("POST", "/process.Process/Start", content, envelope.into());
    assert_eq!(started.await.status().as_u16(), 200);
    assert!(d.envd.recv().await.unwrap().ends_with(command));
    d.s.lease.observe(1_000, 1_000 + 60);
    d.s.lease.retire_key().await.unwrap();
    tokio::time::sleep(Duration::from_secs(59)).await;
    let workload = &d.s.workload;
    assert_eq!(workload.stopped.load(Ordering::SeqCst), 0);
    assert!(workload.running.load(Ordering::SeqCst));
    tokio::time::sleep(Duration::from_secs(2)).await;
    d.s.lease.terminated().await;
    assert_eq!(workload.stopped.load(Ordering::SeqCst), 1);
    assert!(!workload.running.load(Ordering::SeqCst));
}
