//! Connection intake and detached-send retirement boundaries (T 6.1, market P3/P17).

use super::retirement_fence::{bound, rotation, session, SpendGate, SpendPlugin};
use super::retirement_review::{admitted, response_json};
use super::*;
use axum::{body::HttpBody, response::Response};
use std::{
    convert::Infallible,
    pin::Pin,
    sync::Condvar,
    task::{Context, Poll, Waker},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct Pause {
    entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    released: Mutex<bool>,
    changed: Condvar,
}

impl Pause {
    fn new() -> (Arc<Self>, tokio::sync::oneshot::Receiver<()>) {
        let (send, receive) = tokio::sync::oneshot::channel();
        (
            Arc::new(Self {
                entered: Mutex::new(Some(send)),
                released: Mutex::new(false),
                changed: Condvar::new(),
            }),
            receive,
        )
    }

    fn block(&self) {
        if let Some(entered) = self.entered.lock().unwrap().take() {
            let _ = entered.send(());
        }
        let mut released = self.released.lock().unwrap();
        while !*released {
            released = self.changed.wait(released).unwrap();
        }
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.changed.notify_all();
    }
}

/// Also releases a blocked worker if an assertion unwinds the controlling task.
struct ReleasePause(Arc<Pause>);
impl Drop for ReleasePause {
    fn drop(&mut self) {
        self.0.release();
    }
}

async fn purchase_miner() -> Arc<Miner> {
    let gate = Arc::new(SpendGate {
        started: AtomicUsize::new(0),
        completed: AtomicUsize::new(0),
        release: Semaphore::new(3),
    });
    let miner = Miner::new_for_test(
        &serde_json::to_vec(&json!({"v":1,"profiles":{
            ROUTER:router_profile(1, &["m1"], 4)
        }}))
        .unwrap(),
        vec!["seller".to_owned(), "alpha".to_owned()],
        vec![Box::new(SpendPlugin(gate))],
        Arc::new(MockAttestor::default()),
        reqwest::Client::new(),
    )
    .unwrap();
    bound(&miner).await;
    session(&miner).await;
    miner
}

fn purchase_request() -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .uri("/v1/purchase-report?profile=https://router.provider.test/v1")
        .body(axum::body::Body::empty())
        .unwrap()
}

fn purchase(envelope: Value, sign: [u8; 32]) {
    let payload = verify_envelope(envelope, sign, b"tee-miner/v1/purchase\0").1;
    assert_eq!(payload["signer"], hex::encode(sign));
    assert_eq!(payload["data"]["spent"], 7);
}

fn certificates() -> (
    CertificateDer<'static>,
    Arc<dyn rustls::server::ResolvesServerCert>,
) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate = generated.cert.der().clone();
    let key = rustls::crypto::ring::sign::any_supported_type(
        &PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()).into(),
    )
    .unwrap();
    let key = rustls::sign::CertifiedKey::new(vec![certificate.clone()], key);
    (
        certificate,
        Arc::new(rustls::sign::SingleCertAndKey::from(key)),
    )
}

/// This pauses the real dispatch return after its guarded poll has constructed
/// the signed response. Both connections use their production serving entrypoints.
async fn ready_signed_response(operator: bool) {
    for retire in [false, true] {
        let old = purchase_miner().await;
        let sign = old.keys.sign_public;
        let mark = rotation(old, Arc::new(MockAttestor::default()));
        admitted(&mark, 0).await;
        let (pause, entered) = Pause::new();
        let _release = ReleasePause(pause.clone());
        mark.current().unwrap().set_response_ready_hook({
            let pause = pause.clone();
            move || pause.block()
        });
        let temporary = tempfile::tempdir().unwrap();
        let directory = std::fs::File::open(temporary.path()).unwrap();
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let (server, client, url) = if operator {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let (certificate, resolver) = certificates();
            let server = tokio::spawn(crate::tls::serve(
                listener,
                mark.clone().operator_router(),
                resolver,
                stopped,
            ));
            let client = reqwest::Client::builder()
                .https_only(true)
                .no_proxy()
                .add_root_certificate(reqwest::Certificate::from_der(certificate.as_ref()).unwrap())
                .resolve("localhost", address)
                .build()
                .unwrap();
            (
                server,
                client,
                format!(
                    "https://localhost:{}/v1/purchase-report?profile=https://router.provider.test/v1",
                    address.port()
                ),
            )
        } else {
            let path = format!("/proc/self/fd/{}/handoff.sock", directory.as_raw_fd());
            let listener = UnixListener::bind(&path).unwrap();
            let server = tokio::spawn(crate::runtime::serve_tools(
                listener,
                mark.clone().tool_router("seller"),
            ));
            let client = reqwest::Client::builder()
                .no_proxy()
                .unix_socket(path)
                .build()
                .unwrap();
            (
                server,
                client,
                "http://localhost/v1/purchase-report?profile=https://router.provider.test/v1"
                    .to_owned(),
            )
        };
        let pending = tokio::spawn(async move { client.get(url).send().await.unwrap() });
        bounded(entered).await.unwrap();
        // The hook runs synchronously outside the old poll guard. A second
        // worker performs rotation before the connection adapter receives it.
        admitted(&mark, u64::from(retire)).await;
        pause.release();
        let response = bounded(pending).await.unwrap();
        assert_eq!(response.status(), if retire { 503 } else { 200 });
        let body: Value = bounded(response.json()).await.unwrap();
        if retire {
            error_body(&body, "not_ready");
        } else {
            purchase(body, sign);
        }
        stop.send_replace(true);
        server.abort();
        let _ = server.await;
        mark.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_handoff_rechecks_ready_signed_response_on_unix() {
    ready_signed_response(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_handoff_rechecks_ready_signed_response_on_tcp_tls() {
    ready_signed_response(true).await;
}

/// Hyper keeps a service future until it consumes its Ready response. Retaining
/// that actual adapter future must retain retirement admission until its drop.
#[tokio::test(flavor = "current_thread")]
async fn retirement_handoff_ready_future_owns_the_intake_permit_until_drop() {
    let old = purchase_miner().await;
    let sign = old.keys.sign_public;
    let mark = rotation(old, Arc::new(MockAttestor::default()));
    admitted(&mark, 0).await;
    let response =
        tower_service::Service::call(&mut mark.clone().operator_router(), purchase_request())
            .await
            .unwrap();
    assert_eq!(response.status(), 200);
    let mut handoff = Box::pin(crate::key_mark::Handoff::new(std::future::ready(Ok::<
        _,
        Infallible,
    >(
        response,
    ))));
    let response = match futures_util::poll!(&mut handoff) {
        Poll::Ready(response) => response.unwrap(),
        Poll::Pending => panic!("a current signed response is immediately ready for intake"),
    };
    purchase(response_json(response).await, sign);
    let response_b =
        tower_service::Service::call(&mut mark.clone().operator_router(), purchase_request())
            .await
            .unwrap();
    let mut handoff_b = Box::pin(crate::key_mark::Handoff::new(std::future::ready(Ok::<
        _,
        Infallible,
    >(
        response_b,
    ))));
    let mut rotate = Box::pin(admitted(&mark, 1));
    assert!(
        futures_util::poll!(&mut rotate).is_pending(),
        "retirement must wait while the Ready service future still owns intake"
    );
    assert!(
        futures_util::poll!(&mut handoff_b).is_pending(),
        "a waiting writer queues a second intake instead of rejecting its current keys"
    );
    drop(rotate);
    let response_b = bounded(&mut handoff_b).await.unwrap();
    assert_eq!(response_b.status(), 200);
    purchase(response_json(response_b).await, sign);
    drop(handoff_b);
    let mut rotate = Box::pin(admitted(&mark, 1));
    assert!(futures_util::poll!(&mut rotate).is_pending());
    drop(handoff);
    bounded(rotate).await;
    mark.shutdown();
}

struct WriteGate {
    entered: Notify,
    released: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl WriteGate {
    fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        if let Some(waker) = self.waker.lock().unwrap().take() {
            waker.wake();
        }
    }
}

struct ReleaseWrite(Arc<WriteGate>);
impl Drop for ReleaseWrite {
    fn drop(&mut self) {
        self.0.release();
    }
}

struct BlockWrites<S> {
    inner: S,
    gate: Arc<WriteGate>,
}
impl<S: AsyncRead + Unpin> AsyncRead for BlockWrites<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for BlockWrites<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if !self.gate.released.load(Ordering::SeqCst) {
            *self.gate.waker.lock().unwrap() = Some(cx.waker().clone());
            self.gate.entered.notify_one();
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The intake permit ends before network writes. A slow connection that already
/// owns a valid response must not keep the old generation alive until transmission.
#[tokio::test(flavor = "current_thread")]
async fn retirement_handoff_releases_intake_before_a_blocked_network_write() {
    let old = purchase_miner().await;
    let sign = old.keys.sign_public;
    let mark = rotation(old, Arc::new(MockAttestor::default()));
    admitted(&mark, 0).await;
    let gate = Arc::new(WriteGate {
        entered: Notify::new(),
        released: AtomicBool::new(false),
        waker: Mutex::new(None),
    });
    let _release = ReleaseWrite(gate.clone());
    let (stream, mut client) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(crate::tls::serve_connection(
        BlockWrites {
            inner: stream,
            gate: gate.clone(),
        },
        mark.clone().operator_router(),
    ));
    client.write_all(b"GET /v1/purchase-report?profile=https://router.provider.test/v1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
    bounded(gate.entered.notified()).await;
    let rotate = admitted(&mark, 1);
    tokio::pin!(rotate);
    assert!(
        futures_util::poll!(&mut rotate).is_ready(),
        "a blocked write must not retain the Hyper intake permit"
    );
    gate.release();
    let mut wire = Vec::new();
    bounded(client.read_to_end(&mut wire)).await.unwrap();
    bounded(server).await.unwrap();
    assert!(wire.starts_with(b"HTTP/1.1 200"));
    let offset = wire
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap()
        + 4;
    purchase(serde_json::from_slice(&wire[offset..]).unwrap(), sign);
    mark.shutdown();
}

/// A preemption after the send branch starts can make stop ready before the
/// real HTTP future's first poll, independently of select's random branch order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_handoff_never_first_polls_a_provider_send_after_retirement() {
    for retire in [false, true] {
        let stand = router_stand(4).await;
        stand.providers[0].script("handoff_send", success("provider/m1", 12, 8, None));
        let old = stand.api.miner.clone();
        let mark = rotation(old.clone(), Arc::new(MockAttestor::default()));
        admitted(&mark, 0).await;
        let previous: BTreeSet<_> = old
            .records
            .lock()
            .unwrap()
            .entries
            .keys()
            .cloned()
            .collect();
        let first_polls = Arc::new(AtomicUsize::new(0));
        let (pause, entered) = Pause::new();
        let _release = ReleasePause(pause.clone());
        old.set_send_poll_hooks(
            {
                let pause = pause.clone();
                move || pause.block()
            },
            {
                let first_polls = first_polls.clone();
                move || {
                    first_polls.fetch_add(1, Ordering::SeqCst);
                }
            },
        );
        let mut router = mark.clone().tool_router("alpha");
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(format!(
                "/v1/infer?profile=https://router.provider.test/v1&model=m1&context={}&stream=true",
                hex::encode([0xe8; 32])
            ))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json!({"messages":[],"script":"handoff_send"}).to_string(),
            ))
            .unwrap();
        let pending = tokio::spawn(async move {
            tower_service::Service::call(&mut router, request)
                .await
                .unwrap()
        });
        bounded(entered).await.unwrap();
        let mut result = old
            .records
            .lock()
            .unwrap()
            .entries
            .iter()
            .find(|(id, _)| !previous.contains(*id))
            .unwrap()
            .1
            .result
            .clone();
        assert_eq!(first_polls.load(Ordering::SeqCst), 0);
        admitted(&mark, u64::from(retire)).await;
        pause.release();
        let response = bounded(pending).await.unwrap();
        if retire {
            assert_eq!(response.status(), 503);
            error_body(&response_json(response).await, "not_ready");
            assert!(bounded(result.changed()).await.is_err());
            assert!(result.borrow().is_none());
            assert_eq!(
                first_polls.load(Ordering::SeqCst),
                0,
                "the real HTTP submission future was first-polled after retirement"
            );
        } else {
            assert_eq!(response.status(), 200);
            let body = bounded(axum::body::to_bytes(response.into_body(), 64 * 1024))
                .await
                .unwrap();
            assert_eq!(body.as_ref(), wire(&success("provider/m1", 12, 8, None)));
            bounded(result.changed()).await.unwrap();
            let envelope = serde_json::to_value(result.borrow().as_ref().unwrap()).unwrap();
            let receipt = verify_envelope(envelope, stand.sign, b"tee-miner/v1/receipt\0").1;
            assert_eq!(receipt["certified"], true);
            assert_eq!(first_polls.load(Ordering::SeqCst), 1);
        }
        mark.shutdown();
    }
}

/// Pauses after Axum has polled the real delivery stream and made its frame,
/// but before the connection server receives that frame. No delivery guard
/// from the inner stream remains on this stack at the rendezvous.
struct PauseFrame {
    inner: axum::body::Body,
    pause: Arc<Pause>,
}

impl HttpBody for PauseFrame {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let frame = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &frame {
            if frame.data_ref().is_some_and(|bytes| {
                bytes
                    .windows(b"\"certificate\"".len())
                    .any(|part| part == b"\"certificate\"")
            }) {
                self.pause.block();
            }
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

fn stream_request(script: &str, context: [u8; 32]) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .method("POST")
        .uri(format!(
            "/v1/infer?profile=https://router.provider.test/v1&model=m1&context={}&stream=true",
            hex::encode(context)
        ))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({"messages":[], "script":script}).to_string(),
        ))
        .unwrap()
}

async fn in_flight_stream_frame(http2: bool) {
    for retire in [false, true] {
        let stand = router_stand(4).await;
        stand.providers[0].script(
            "stream_handoff",
            vec![
                Step::Head(200, SSE),
                content("hello"),
                done(),
                Step::Bytes(error_event()),
            ],
        );
        let old = stand.api.miner.clone();
        let mark = rotation(old.clone(), Arc::new(MockAttestor::default()));
        admitted(&mark, 0).await;
        let (pause, entered) = Pause::new();
        let _release = ReleasePause(pause.clone());
        let router = mark
            .clone()
            .tool_router("alpha")
            .layer(axum::middleware::map_response({
                let pause = pause.clone();
                move |response: Response| {
                    let pause = pause.clone();
                    async move {
                        response.map(|inner| axum::body::Body::new(PauseFrame { inner, pause }))
                    }
                }
            }));
        let temporary = tempfile::tempdir().unwrap();
        let directory = std::fs::File::open(temporary.path()).unwrap();
        let path = format!(
            "/proc/self/fd/{}/stream-handoff.sock",
            directory.as_raw_fd()
        );
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(crate::runtime::serve_tools(listener, router));
        let client = reqwest::Client::builder().no_proxy().unix_socket(path);
        let client = if http2 {
            client.http2_prior_knowledge()
        } else {
            client.http1_only()
        }
        .build()
        .unwrap();
        let context = [0xe9; 32];
        let pending = tokio::spawn(async move {
            let response = client
                .post(format!(
                    "http://localhost/v1/infer?profile=https://router.provider.test/v1&model=m1&context={}&stream=true",
                    hex::encode(context)
                ))
                .json(&json!({"messages":[], "script":"stream_handoff"}))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            response.bytes().await.unwrap()
        });
        bounded(entered).await.unwrap();
        // Hyper has taken the head and polled this body. The signed terminal
        // chunk is out of the queue, paused between that poll and Hyper intake.
        let mut rotate = Box::pin(admitted(&mark, u64::from(retire)));
        let completed = futures_util::poll!(&mut rotate).is_ready();
        let retired_before_intake = *old.retired.read().unwrap();
        assert_eq!(retired_before_intake, retire && completed);
        pause.release();
        if !completed {
            bounded(rotate).await;
        }
        let delivered = bounded(pending).await.unwrap();
        let metadata = terminal_error(&delivered, "provider_error");
        let certificate = request_certificate(&metadata["certificate"], stand.sign);
        assert_eq!(certificate.context, context);
        assert_eq!((certificate.status, certificate.code), (5, 502));
        eprintln!("stream handoff http2={http2} retire={retire} retired_before_intake={retired_before_intake} old_signed_certificate_delivered=true");
        assert!(
            !retired_before_intake,
            "an in-flight body poll handed an old signed certificate to Hyper after retirement"
        );
        assert_eq!(*old.retired.read().unwrap(), retire);
        server.abort();
        let _ = server.await;
        mark.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_stream_handoff_orders_in_flight_signed_frame_on_http1() {
    in_flight_stream_frame(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_stream_handoff_orders_in_flight_signed_frame_on_http2() {
    in_flight_stream_frame(true).await;
}

/// Both pinned Hyper drivers query is_end_stream after taking the data frame,
/// before HTTP/1 writes or HTTP/2 flow-control waits. Returning Ready alone
/// must not release the permit in the intervening adapter stack frames.
#[tokio::test(flavor = "current_thread")]
async fn retirement_stream_handoff_keeps_the_ready_frame_permit_until_hyper_intake() {
    let stand = router_stand(4).await;
    stand.providers[0].script("frame_permit", success("provider/m1", 12, 8, None));
    let mark = rotation(stand.api.miner.clone(), Arc::new(MockAttestor::default()));
    admitted(&mark, 0).await;
    let response = tower_service::Service::call(
        &mut mark.clone().tool_router("alpha"),
        stream_request("frame_permit", [0xea; 32]),
    )
    .await
    .unwrap();
    let mut handoff = Box::pin(crate::key_mark::Handoff::new(std::future::ready(Ok::<
        _,
        Infallible,
    >(
        response,
    ))));
    let response = bounded(&mut handoff).await.unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    drop(handoff);
    let frame = bounded(std::future::poll_fn(|cx| {
        Pin::new(&mut body).poll_frame(cx)
    }))
    .await
    .unwrap()
    .unwrap();
    assert!(!frame.data_ref().unwrap().is_empty());
    let mut rotate = Box::pin(admitted(&mark, 1));
    assert!(
        futures_util::poll!(&mut rotate).is_pending(),
        "a Ready frame still in the adapter must retain its generation permit"
    );
    let _ = body.is_end_stream();
    assert!(
        futures_util::poll!(&mut rotate).is_ready(),
        "Hyper intake releases the permit before any peer write or flow-control wait"
    );
    assert!(
        bounded(std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)))
            .await
            .is_none()
    );
    mark.shutdown();
}

/// A pending stream and a blocked transport cannot hold up key retirement.
#[tokio::test(flavor = "current_thread")]
async fn retirement_stream_handoff_does_not_wait_for_a_slow_client_write() {
    let stand = router_stand(4).await;
    stand.providers[0].script(
        "stream_write",
        vec![
            Step::Head(200, SSE),
            content("before"),
            Step::Wait("stream_write_release"),
            content("after"),
            done(),
        ],
    );
    let mark = rotation(stand.api.miner.clone(), Arc::new(MockAttestor::default()));
    admitted(&mark, 0).await;
    let gate = Arc::new(WriteGate {
        entered: Notify::new(),
        released: AtomicBool::new(false),
        waker: Mutex::new(None),
    });
    let _release = ReleaseWrite(gate.clone());
    let (stream, mut client) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(crate::tls::serve_connection(
        BlockWrites {
            inner: stream,
            gate: gate.clone(),
        },
        mark.clone().tool_router("alpha"),
    ));
    let body = json!({"messages":[], "script":"stream_write"}).to_string();
    client.write_all(format!(
        "POST /v1/infer?profile=https://router.provider.test/v1&model=m1&context={}&stream=true HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        hex::encode([0xeb; 32]), body.len()
    ).as_bytes()).await.unwrap();
    bounded(gate.entered.notified()).await;
    let mut rotate = Box::pin(admitted(&mark, 1));
    assert!(
        futures_util::poll!(&mut rotate).is_ready(),
        "a blocked stream write must not hold retirement"
    );
    gate.release();
    stand.providers[0].release("stream_write_release");
    let mut wire = Vec::new();
    bounded(client.read_to_end(&mut wire)).await.unwrap();
    bounded(server).await.unwrap();
    assert!(wire.starts_with(b"HTTP/1.1 200"));
    assert!(!wire.windows(b"after".len()).any(|part| part == b"after"));
    mark.shutdown();
}

/// A client has taken the head, but no provider event is available to it yet.
#[tokio::test]
async fn rotation_after_the_head_delivers_no_more_of_the_retired_stream() {
    use tokio::io::AsyncReadExt;
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    provider.script(
        "after_head",
        vec![
            Step::Head(200, SSE),
            Step::Signal("head"),
            Step::Wait("continue"),
            content("retired"),
            done(),
        ],
    );
    let mark = rotation(stand.api.miner.clone(), Arc::new(MockAttestor::default()));
    admitted(&mark, 0).await;
    let (stream, mut client) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(crate::tls::serve_connection(
        stream,
        mark.clone().tool_router("alpha"),
    ));
    let body = json!({"messages":[], "script":"after_head"}).to_string();
    client.write_all(format!(
        "POST /v1/infer?profile=https://router.provider.test/v1&model=m1&context={}&stream=true HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        hex::encode([0x6a;32]),body.len()
    ).as_bytes()).await.unwrap();
    provider.reached("head").await;
    let mut head = vec![];
    bounded(async {
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await.unwrap());
            assert!(head.len() < 65536);
        }
    })
    .await;
    assert!(head.starts_with(b"HTTP/1.1 200"));
    bounded(admitted(&mark, 1)).await;
    provider.release("continue");
    let mut rest = Vec::new();
    bounded(client.read_to_end(&mut rest)).await.unwrap();
    bounded(server).await.unwrap();
    // Hyper finishes the chunked transport. No retired payload or trailer follows.
    assert_eq!(rest, b"0\r\n\r\n");
    mark.shutdown();
}
