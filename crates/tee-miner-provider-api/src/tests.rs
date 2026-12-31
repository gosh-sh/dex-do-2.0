use super::*;
use http::{
    header::{ACCEPT, ACCEPT_ENCODING},
    StatusCode,
};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    convert::Infallible,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicPtr, Ordering},
        Arc, Mutex,
    },
};
use tokio::{net::TcpListener, sync::Notify, task::JoinHandle};
use tokio_rustls::TlsAcceptor;

const COLLECTOR_SECRET: &[u8] = b"synthetic-secret-prefix";
thread_local! {
    // Only the regression's current thread arms this; parallel HTTPS tests
    // and their identically sized allocations are never observed.
    static WATCH_NEXT_COLLECTOR: Cell<bool> = const { Cell::new(false) };
}
static WATCHED_COLLECTOR: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
static COLLECTOR_WIPED: AtomicBool = AtomicBool::new(false);
static COLLECTOR_FREED: AtomicBool = AtomicBool::new(false);
static COLLECTOR_REALLOCATED: AtomicBool = AtomicBool::new(false);

struct ObservingAllocator;

fn observe_collector_allocation(pointer: *mut u8, layout: Layout) {
    if layout.size() == AUXILIARY_LIMIT
        && WATCH_NEXT_COLLECTOR
            .try_with(|next| next.replace(false))
            .unwrap_or(false)
    {
        WATCHED_COLLECTOR.store(pointer, Ordering::SeqCst);
    }
}

// This allocator is only part of this crate's unit-test binary. The one
// regression initializes COLLECTOR_SECRET before every observed release.
// Inspect that initialized prefix while the allocation is still live, then
// immediately delegate deallocation. Never inspect spare or freed memory.
unsafe impl GlobalAlloc for ObservingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        observe_collector_allocation(pointer, layout);
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc_zeroed(layout) };
        observe_collector_allocation(pointer, layout);
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if WATCHED_COLLECTOR
            .compare_exchange(
                pointer,
                std::ptr::null_mut(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
        {
            // The test drove the collector past its first complete chunk.
            // These bytes are initialized and still allocated until dealloc.
            let prefix = unsafe { std::slice::from_raw_parts(pointer, COLLECTOR_SECRET.len()) };
            COLLECTOR_WIPED.store(prefix.iter().all(|byte| *byte == 0), Ordering::SeqCst);
            COLLECTOR_FREED.store(true, Ordering::SeqCst);
        }
        unsafe { System.dealloc(pointer, layout) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let watched = WATCHED_COLLECTOR.load(Ordering::SeqCst) == pointer;
        if watched {
            COLLECTOR_REALLOCATED.store(true, Ordering::SeqCst);
        }
        let new_pointer = unsafe { System.realloc(pointer, layout, new_size) };
        if watched && !new_pointer.is_null() {
            WATCHED_COLLECTOR.store(new_pointer, Ordering::SeqCst);
        }
        new_pointer
    }
}

#[global_allocator]
static TEST_ALLOCATOR: ObservingAllocator = ObservingAllocator;

struct CollectorWatch;

impl CollectorWatch {
    fn start() -> Self {
        assert!(WATCHED_COLLECTOR.load(Ordering::SeqCst).is_null());
        COLLECTOR_FREED.store(false, Ordering::SeqCst);
        COLLECTOR_WIPED.store(false, Ordering::SeqCst);
        COLLECTOR_REALLOCATED.store(false, Ordering::SeqCst);
        WATCH_NEXT_COLLECTOR.with(|next| next.set(true));
        Self
    }

    fn assert_live(&self, pointer: *const u8) {
        assert_eq!(
            WATCHED_COLLECTOR.load(Ordering::SeqCst).cast_const(),
            pointer
        );
        assert!(!COLLECTOR_FREED.load(Ordering::SeqCst));
    }

    fn assert_wiped(self) {
        assert!(COLLECTOR_FREED.load(Ordering::SeqCst));
        assert!(COLLECTOR_WIPED.load(Ordering::SeqCst));
        assert!(!COLLECTOR_REALLOCATED.load(Ordering::SeqCst));
    }
}

impl Drop for CollectorWatch {
    fn drop(&mut self) {
        WATCH_NEXT_COLLECTOR.with(|next| next.set(false));
        WATCHED_COLLECTOR.store(std::ptr::null_mut(), Ordering::SeqCst);
    }
}

fn pending_secret_body() -> ProviderBody {
    Box::pin(
        futures_util::stream::iter([Ok(Bytes::from_static(COLLECTOR_SECRET))])
            .chain(futures_util::stream::pending()),
    )
}

#[tokio::test]
async fn helper_collector_wipes_partial_and_returned_secret_allocations() {
    // Only this test arms the observer, and each case releases its allocation
    // before the next case starts. Stream data is allocated before arming it.
    // Negative control: the observer must detect an ordinary unwiped release.
    let watch = CollectorWatch::start();
    let mut ordinary = Vec::with_capacity(AUXILIARY_LIMIT);
    ordinary.extend_from_slice(COLLECTOR_SECRET);
    drop(ordinary);
    assert!(COLLECTOR_FREED.load(Ordering::SeqCst));
    assert!(!COLLECTOR_WIPED.load(Ordering::SeqCst));
    drop(watch);

    let body = Box::pin(futures_util::stream::iter([
        Ok(Bytes::from_static(COLLECTOR_SECRET)),
        Ok(Bytes::from_static(b"-second-chunk")),
    ]));
    let watch = CollectorWatch::start();
    let response = collect_helper_body(body).await.unwrap();
    let pointer = response.as_ptr();
    watch.assert_live(pointer);
    let clone = response.clone();
    let slice = response.slice(COLLECTOR_SECRET.len()..);
    drop(response);
    watch.assert_live(clone.as_ptr());
    drop(clone);
    watch.assert_live(pointer);
    assert_eq!(slice.as_ref(), b"-second-chunk");
    drop(slice);
    watch.assert_wiped();

    let body = Box::pin(futures_util::stream::iter([
        Ok(Bytes::from_static(COLLECTOR_SECRET)),
        Err(PluginError::Transport(
            "synthetic stream failure".to_owned(),
        )),
    ]));
    let watch = CollectorWatch::start();
    assert!(matches!(
        collect_helper_body(body).await,
        Err(PluginError::Transport(message)) if message == "synthetic stream failure"
    ));
    watch.assert_wiped();

    let body = Box::pin(futures_util::stream::iter([
        Ok(Bytes::from_static(COLLECTOR_SECRET)),
        Ok(Bytes::from(vec![b'x'; AUXILIARY_LIMIT])),
    ]));
    let watch = CollectorWatch::start();
    assert!(matches!(
        collect_helper_body(body).await,
        Err(PluginError::Transport(message)) if message == "provider response exceeds 4 MiB"
    ));
    watch.assert_wiped();

    let body = pending_secret_body();
    let watch = CollectorWatch::start();
    let mut collecting = Box::pin(collect_helper_body(body));
    assert!(futures_util::poll!(collecting.as_mut()).is_pending());
    drop(collecting);
    watch.assert_wiped();
}

fn profile(origin: &str) -> Profile {
    Profile {
        id: "test".to_owned(),
        origins: BTreeMap::from([("api".to_owned(), origin.to_owned())]),
        params: serde_json::json!({}),
        region: None,
        data_policy: None,
        request_overrides: None,
    }
}

fn request(path: &str) -> Request {
    Request {
        origin: "api".to_owned(),
        subdomain: None,
        method: Method::GET,
        path: path.to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
    }
}

#[test]
fn profile_origins_reject_authority_escapes_and_non_webpki_hosts() {
    for value in [
        "https://api.example.com",
        "https://api.example.com:443",
        "https://api.example.com:8443",
        "https://*.example.com",
        "https://*.openai.azure.com:8443",
    ] {
        assert!(
            Origin::parse(value).is_ok(),
            "valid origin rejected: {value}"
        );
    }
    for value in [
        "http://api.example.com",
        "https://api.example.com/",
        "https://api.example.com?query",
        "https://api.example.com#fragment",
        "https://user@api.example.com",
        "https://api.example.com\\evil.example.com",
        "https://127.0.0.1",
        "https://127.1",
        "https://2130706433",
        "https://[::1]",
        "https://*.com",
        "https://*.*.example.com",
        "https://api.*.example.com",
        "https://api.example.com:65536",
        "https://api%2eexample.com",
    ] {
        assert!(
            Origin::parse(value).is_err(),
            "invalid origin accepted: {value}"
        );
    }
}

#[test]
fn wildcard_selects_exactly_one_dns_label() {
    let origin = Origin::parse("https://*.openai.azure.com:8443").unwrap();
    let mut req = request("/v1/infer?encoded=a%2Fb");
    req.subdomain = Some("resource-123".to_owned());
    assert_eq!(
        origin.url(&req).unwrap().as_str(),
        "https://resource-123.openai.azure.com:8443/v1/infer?encoded=a%2Fb"
    );
    for label in [
        "",
        "-first",
        "last-",
        "UPPER",
        "two.labels",
        "a/b",
        "a:443",
        "a@evil",
        "\u{e9}",
    ] {
        req.subdomain = Some(label.to_owned());
        assert!(origin.url(&req).unwrap_err().is_internal());
    }
    req.subdomain = Some("a".repeat(64));
    assert!(origin.url(&req).unwrap_err().is_internal());
    req.subdomain = None;
    assert!(origin.url(&req).unwrap_err().is_internal());
    req.subdomain = Some("resource".to_owned());
    let fixed = Origin::parse("https://api.example.com").unwrap();
    assert!(fixed.url(&req).unwrap_err().is_internal());
}

#[test]
fn paths_preserve_the_signed_target_or_are_rejected() {
    let origin = Origin::parse("https://api.example.com:443").unwrap();
    for path in ["/", "/?", "/v1/a//b?x=%2F%20&sig=a%2Bb"] {
        let url = origin.url(&request(path)).unwrap();
        let target = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        assert_eq!(target, path);
    }
    for path in [
        "not-a-path",
        "https://evil.example.com/",
        "/path#fragment",
        "/a/../b",
        "/%2e%2e/b",
        "/a\\b",
        "/a b",
        "/a?token=abc\r\n",
    ] {
        assert!(
            origin.url(&request(path)).unwrap_err().is_internal(),
            "{path}"
        );
    }
}

#[test]
fn internal_marker_is_matched_exactly() {
    assert!(rule_violation().is_internal());
    assert!(!PluginError::Transport(format!("{RULE_VIOLATION} suffix")).is_internal());
    assert!(!PluginError::Transport("provider transport failed".to_owned()).is_internal());
    assert!(!PluginError::BadRequest(RULE_VIOLATION.to_owned()).is_internal());
}

struct Captured {
    method: Method,
    target: String,
    headers: HeaderMap,
    body: Bytes,
}

struct TlsServer {
    address: SocketAddr,
    certificate: Bytes,
    captured: Arc<Mutex<Vec<Captured>>>,
    request_seen: Arc<Notify>,
    release_response: Arc<Notify>,
    connections: Arc<Mutex<Vec<JoinHandle<()>>>>,
    accept_task: JoinHandle<()>,
}

impl TlsServer {
    async fn start() -> Self {
        Self::with(CertificateParams::new(vec!["localhost".to_owned()]).unwrap()).await
    }

    async fn with(parameters: CertificateParams) -> Self {
        let key = KeyPair::generate().unwrap();
        let certificate = parameters.self_signed(&key).unwrap().der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_for_accept = Arc::clone(&captured);
        let request_seen = Arc::new(Notify::new());
        let request_seen_for_accept = Arc::clone(&request_seen);
        let release_response = Arc::new(Notify::new());
        let release_for_accept = release_response.clone();
        let connections = Arc::new(Mutex::new(Vec::new()));
        let connections_for_accept = Arc::clone(&connections);
        let accept_task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let captured = Arc::clone(&captured_for_accept);
                let request_seen = Arc::clone(&request_seen_for_accept);
                let release_response = release_for_accept.clone();
                let connection = tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let service = service_fn(move |req: http::Request<Incoming>| {
                        let captured = Arc::clone(&captured);
                        let request_seen = Arc::clone(&request_seen);
                        let release_response = release_response.clone();
                        async move {
                            let (parts, body) = req.into_parts();
                            let body = body.collect().await.unwrap().to_bytes();
                            let target = parts.uri.to_string();
                            captured.lock().unwrap().push(Captured {
                                method: parts.method,
                                target: target.clone(),
                                headers: parts.headers,
                                body,
                            });
                            request_seen.notify_one();
                            if target == "/held" {
                                release_response.notified().await;
                            }
                            if target == "/hang" {
                                std::future::pending::<()>().await;
                            }
                            let (status, body) = match target.as_str() {
                                "/redirect" => (StatusCode::FOUND, Bytes::from_static(b"redirect")),
                                "/large" => {
                                    (StatusCode::OK, Bytes::from(vec![b'x'; AUXILIARY_LIMIT + 1]))
                                }
                                "/at-limit" => {
                                    (StatusCode::OK, Bytes::from(vec![b'x'; AUXILIARY_LIMIT]))
                                }
                                sized if sized.starts_with("/bytes/") => {
                                    let length = sized["/bytes/".len()..].parse().unwrap();
                                    (StatusCode::OK, Bytes::from(vec![b'x'; length]))
                                }
                                "/encoded" => (
                                    StatusCode::OK,
                                    Bytes::from_static(b"\x1f\x8bencoded-provider-bytes"),
                                ),
                                _ => (StatusCode::OK, Bytes::from_static(b"provider\0bytes")),
                            };
                            let mut response = http::Response::builder()
                                .status(status)
                                .header("content-type", "application/octet-stream")
                                .header("x-provider", "preserved");
                            if status == StatusCode::FOUND {
                                response = response.header("location", "/followed");
                            }
                            if target == "/cookie" {
                                response = response.header("set-cookie", "session=1; Path=/");
                            }
                            if target == "/encoded" {
                                response = response.header("content-encoding", "gzip");
                            }
                            Ok::<_, Infallible>(response.body(Full::new(body)).unwrap())
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
                connections_for_accept.lock().unwrap().push(connection);
            }
        });
        Self {
            address,
            certificate: Bytes::copy_from_slice(certificate.as_ref()),
            captured,
            request_seen,
            release_response,
            connections,
            accept_task,
        }
    }

    fn profile(&self) -> Profile {
        profile(&format!("https://localhost:{}", self.address.port()))
    }

    fn origins(&self) -> Origins {
        let write_authority = Arc::new(RwLock::new(true));
        let client = Client::builder()
            .transport_write_gate(write_authority.clone(), |tcp, _| {
                let watch = Watch::start(tcp, "provider_unreachable", || None)?;
                Ok(Box::new(move || watch.reason()))
            })
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_der(&self.certificate).unwrap())
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .http1_only()
            .tls_info(true)
            .resolve("localhost", self.address)
            .build()
            .unwrap();
        let mut origins = Origins::with_client(&self.profile(), [7; 32], client).unwrap();
        origins.write_authority = write_authority;
        origins
    }
}

impl Drop for TlsServer {
    fn drop(&mut self) {
        self.accept_task.abort();
        for task in self.connections.lock().unwrap().iter() {
            task.abort();
        }
    }
}

#[tokio::test]
async fn https_preserves_request_response_and_leaf_certificate() {
    let server = TlsServer::start().await;
    let origins = server.origins();
    assert_eq!(origins.miner_pubkey(), &[7; 32]);
    let mut req = request("/wire/a%2Fb?token=abc%2Fdef&empty=");
    req.method = Method::PATCH;
    req.headers = vec![
        (ACCEPT, HeaderValue::from_static("application/json")),
        (
            HeaderName::from_static("x-repeat"),
            HeaderValue::from_static("first"),
        ),
        (
            HeaderName::from_static("x-repeat"),
            HeaderValue::from_static("second"),
        ),
        (
            HeaderName::from_static("x-signature"),
            HeaderValue::from_static("signed-value"),
        ),
    ];
    req.body = b"one\0two".to_vec();
    let (head, body) = origins.send(req).await.unwrap();
    assert_eq!(head.status, 200);
    assert_eq!(head.peer_certificate, server.certificate);
    assert_eq!(head.headers["x-provider"], "preserved");
    assert_eq!(body.as_ref(), b"provider\0bytes");
    let received = server.captured.lock().unwrap();
    assert_eq!(received.len(), 1);
    let received = &received[0];
    assert_eq!(received.method, Method::PATCH);
    assert_eq!(received.target, "/wire/a%2Fb?token=abc%2Fdef&empty=");
    assert_eq!(received.body.as_ref(), b"one\0two");
    assert_eq!(received.headers[ACCEPT], "application/json");
    assert_eq!(received.headers[USER_AGENT], USER_AGENT_VALUE);
    assert_eq!(received.headers[CONTENT_LENGTH], "7");
    assert_eq!(received.headers["x-signature"], "signed-value");
    assert_eq!(
        received
            .headers
            .get_all("x-repeat")
            .iter()
            .map(HeaderValue::as_bytes)
            .collect::<Vec<_>>(),
        vec![b"first".as_slice(), b"second".as_slice()]
    );
}

#[tokio::test]
async fn only_required_default_headers_are_added_and_empty_body_length_is_zero() {
    let server = TlsServer::start().await;
    let origins = server.origins();
    origins.send(request("/wire")).await.unwrap();
    let received = server.captured.lock().unwrap();
    // The measured dependency patch removes reqwest's unsolicited Accept.
    assert!(!received[0].headers.contains_key(ACCEPT));
    assert_eq!(received[0].headers[CONTENT_LENGTH], "0");
    assert_eq!(received[0].headers[USER_AGENT], USER_AGENT_VALUE);
    // Technical section 11.4: no provider encodes the response.
    assert_eq!(received[0].headers[ACCEPT_ENCODING], "identity");
    assert!(!received[0].headers.contains_key("cookie"));
    assert!(!received[0].headers.contains_key("proxy-authorization"));
    assert_eq!(received[0].headers.len(), 4);
}

#[tokio::test]
async fn rule_violations_send_no_request() {
    let server = TlsServer::start().await;
    let origins = server.origins();
    let mut invalid = Vec::new();
    let mut req = request("/wire");
    req.origin = "unregistered".to_owned();
    invalid.push(req);
    let mut req = request("/wire");
    req.subdomain = Some("unexpected".to_owned());
    invalid.push(req);
    invalid.push(request("/wire#fragment"));
    for name in [HOST, CONTENT_LENGTH, USER_AGENT, ACCEPT_ENCODING] {
        let mut req = request("/wire");
        req.headers
            .push((name, HeaderValue::from_static("forbidden")));
        invalid.push(req);
    }
    for req in invalid {
        let result = origins.send(req).await;
        assert!(matches!(result, Err(error) if error.is_internal()));
    }
    assert!(server.captured.lock().unwrap().is_empty());
}

#[tokio::test]
async fn helper_body_limit_is_exact_and_redirects_are_not_followed() {
    let server = TlsServer::start().await;
    let origins = server.origins();
    let (head, body) = origins.send(request("/redirect")).await.unwrap();
    assert_eq!(head.status, 302);
    assert_eq!(body.as_ref(), b"redirect");
    assert_eq!(server.captured.lock().unwrap().len(), 1);
    let (_, body) = origins.send(request("/at-limit")).await.unwrap();
    assert_eq!(body.len(), AUXILIARY_LIMIT);
    let result = origins.send(request("/large")).await;
    assert!(
        matches!(result, Err(PluginError::Transport(message)) if message == "provider response exceeds 4 MiB")
    );
    assert_eq!(server.connections.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn production_client_rejects_dummy_root() {
    let server = TlsServer::start().await;
    let origins = Origins::new(&server.profile(), [7; 32]).unwrap();
    let result = origins
        .send(request("/wire?credential=not-a-real-secret"))
        .await;
    assert!(
        matches!(result, Err(PluginError::Transport(message)) if message == "provider transport failed")
    );
    assert!(server.captured.lock().unwrap().is_empty());
}

#[tokio::test]
async fn helper_request_waits_for_a_late_answer() {
    let server = TlsServer::start().await;
    let origins = server.origins();
    let seen = server.request_seen.notified();
    let mut task = tokio::spawn(async move { origins.send(request("/held")).await });
    seen.await;
    // The former bound of 30 s passes twice while the provider is silent.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(60)).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(futures_util::poll!(&mut task).is_pending());
    tokio::time::resume();
    server.release_response.notify_one();
    let (head, body) = task.await.unwrap().unwrap();
    assert_eq!(head.status, 200);
    assert_eq!(body.as_ref(), b"provider\0bytes");
}

#[tokio::test]
async fn helper_request_without_an_answer_ends_with_its_connection() {
    let server = TlsServer::start().await;
    let origins = server.origins();
    let seen = server.request_seen.notified();
    let task = tokio::spawn(async move { origins.send(request("/hang")).await });
    seen.await;
    assert!(!task.is_finished());
    // The provider goes without an answer: its connections break.
    for connection in server.connections.lock().unwrap().drain(..) {
        connection.abort();
    }
    assert!(matches!(
        task.await.unwrap(),
        Err(PluginError::Transport(_))
    ));
}

#[tokio::test]
async fn encoded_response_bytes_are_not_decompressed() {
    let server = TlsServer::start().await;
    let origins = server.origins();
    let (head, body) = origins.send(request("/encoded")).await.unwrap();
    assert_eq!(head.headers["content-encoding"], "gzip");
    assert_eq!(body.as_ref(), b"\x1f\x8bencoded-provider-bytes");
}

/// Technical section 11.2, rule 2: a secret that is empty or has a line ending
/// gets no decoder, and the decoder replaces the secret in the `Content-Type`
/// that every plugin with a secret forwards through it.
#[test]
fn secret_redactor_refuses_unusable_secrets_and_replaces_the_content_type() {
    for secret in [&b""[..], b"sk-a\nb", b"sk-a\rb"] {
        assert!(SecretRedactor::new(secret).is_none(), "{secret:?}");
    }
    let redactor = SecretRedactor::new(b"sk-test").unwrap();
    let value = HeaderValue::from_static("text/plain; a=sk-test; b=sk-tes");
    let value = redactor.content_type(value).unwrap();
    assert_eq!(value, "text/plain; a=[REDACTED]; b=sk-tes");
}

/// Technical section 11.4: a release client connects only to public
/// routable addresses, so a name that resolves to loopback is never reached.
#[tokio::test]
async fn release_client_never_connects_to_a_non_public_address() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let profile = Profile {
        id: "public".into(),
        origins: BTreeMap::from([("api".into(), format!("https://localhost:{port}"))]),
        params: serde_json::json!({}),
        region: None,
        data_policy: None,
        request_overrides: None,
    };
    let origins = Origins::new(&profile, [0; 32]).unwrap();
    let result = origins
        .send(Request {
            origin: "api".into(),
            subdomain: None,
            method: http::Method::GET,
            path: "/models".into(),
            headers: Vec::new(),
            body: Vec::new(),
        })
        .await;
    assert!(matches!(result, Err(PluginError::Transport(_))));
    let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
    assert!(
        accepted.is_err(),
        "the client connected to a loopback address"
    );
}

/// Answers the C library's name resolution for the test name `rebinding.test`: a public address at
/// first and a loopback one from then on. Every other name goes to the C library.
#[unsafe(no_mangle)]
unsafe extern "C" fn getaddrinfo(
    node: *const libc::c_char,
    service: *const libc::c_char,
    hints: *const libc::addrinfo,
    result: *mut *mut libc::addrinfo,
) -> libc::c_int {
    static ANSWERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    type Resolve = unsafe extern "C" fn(
        *const libc::c_char,
        *const libc::c_char,
        *const libc::addrinfo,
        *mut *mut libc::addrinfo,
    ) -> libc::c_int;
    // SAFETY: the caller keeps the contract of getaddrinfo(3), which the found function has.
    unsafe {
        let library = libc::dlsym(libc::RTLD_NEXT, c"getaddrinfo".as_ptr());
        let library = std::mem::transmute::<*mut libc::c_void, Resolve>(library);
        let test = !node.is_null() && std::ffi::CStr::from_ptr(node) == c"rebinding.test";
        let node = match test.then(|| ANSWERS.fetch_add(1, Ordering::SeqCst)) {
            None => node,
            Some(0) => c"8.8.8.8".as_ptr(),
            Some(_) => c"127.0.0.1".as_ptr(),
        };
        library(node, service, hints, result)
    }
}

/// Technical section 11.4: a name that gave a public address before is resolved and checked again
/// for a new connection, so that one that now gives a loopback address is never reached.
#[tokio::test]
async fn a_name_that_turns_to_a_loopback_address_is_not_reached() {
    use reqwest::dns::Resolve as _;
    let first = PublicResolver.resolve("rebinding.test".parse().unwrap());
    let first: Vec<_> = first.await.unwrap().map(|address| address.ip()).collect();
    assert_eq!(first, [std::net::Ipv4Addr::new(8, 8, 8, 8)]);
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let profile = Profile {
        id: "rebinding".into(),
        origins: BTreeMap::from([("api".into(), format!("https://rebinding.test:{port}"))]),
        params: serde_json::json!({}),
        region: None,
        data_policy: None,
        request_overrides: None,
    };
    let origins = Origins::new(&profile, [0; 32]).unwrap();
    let request = Request {
        origin: "api".into(),
        subdomain: None,
        method: http::Method::GET,
        path: "/models".into(),
        headers: Vec::new(),
        body: Vec::new(),
    };
    let result = origins.send(request).await;
    assert!(matches!(result, Err(PluginError::Transport(_))));
    let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
    assert!(accepted.is_err());
}

mod attested_tls;
#[path = "tests/public_ip.rs"]
mod public_ip;

/// Exercise actual reqwest TLS I/O, deliberately bypassing Origins::send_stream's
/// early refusal. An already pooled connection and a fresh connection both
/// share the revoked generation's raw write authority.
#[tokio::test]
async fn raw_transport_gate_refuses_pooled_and_new_socket_writes() {
    let server = TlsServer::start().await;
    let origins = server.origins();
    let url = format!("https://localhost:{}/request", server.address.port());
    let first = (origins.client)().unwrap().get(&url).send().await.unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    first.bytes().await.unwrap();
    assert_eq!(server.captured.lock().unwrap().len(), 1);
    origins.revoke_writes();
    // Bypass the application guard; this must fail in the transport.
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        (origins.client)()
            .unwrap()
            .post(&url)
            .body("synthetic-secret")
            .send(),
    )
    .await
    .expect("revoked transport must fail, not wait for a response");
    assert!(result.is_err());
    let second = TlsServer::start().await;
    // A grant revoked before a fresh connection cannot send a TLS handshake.
    let fresh = second.origins();
    fresh.revoke_writes();
    let url = format!("https://localhost:{}/request", second.address.port());
    assert!(tokio::time::timeout(
        Duration::from_secs(5),
        (fresh.client)().unwrap().get(url).send()
    )
    .await
    .unwrap()
    .is_err());
    assert_eq!(server.captured.lock().unwrap().len(), 1);
    assert!(second.captured.lock().unwrap().is_empty());
}

/// X6, technical section 9.4: a live connection hands nothing more to its socket once its grant
/// was replaced or revoked, also when its queue already holds the bytes.
#[tokio::test]
async fn a_live_connection_writes_nothing_after_the_change_of_its_grant() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let (io, mut provider) = tokio::io::duplex(64);
    let grant = Arc::new(RwLock::new(true));
    let mut socket = LiveSocket {
        io,
        gate: WriteGate::default(),
        grant: grant.clone(),
    };
    socket.write_all(b"before").await.unwrap();
    *grant.write().unwrap() = false;
    let refused = socket.write_all(b"after").await.unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::ConnectionAborted);
    drop(socket);
    let mut seen = Vec::new();
    provider.read_to_end(&mut seen).await.unwrap();
    assert_eq!(seen, b"before");
}

/// Technical section 9.4: the client of the production constructor stands under the raw gate of its
/// grant, pooled and live: the peer gets the start of a TLS handshake, and nothing once the grant
/// was replaced or revoked.
#[tokio::test]
async fn the_production_client_writes_nothing_after_the_change_of_its_grant() {
    use tokio::io::AsyncReadExt as _;
    for (live, open) in [(false, true), (false, false), (true, true), (true, false)] {
        let name = format!("provider-gate-{}-{live}-{open}.sock", std::process::id());
        let path = std::env::temp_dir().join(name);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let peer = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            client.read(&mut [0; 4096]).await.unwrap()
        });
        let origins = Origins::through(&profile("https://localhost"), [7; 32], &path).unwrap();
        if !open {
            origins.revoke_writes();
        }
        // The peer answers no handshake, so the request fails in any case.
        if live {
            let answer = origins.connect_live("api", None, b"label").await;
            assert!(answer.is_err());
        } else {
            let request = (origins.client)().unwrap().get("https://localhost/request");
            let answer = connections::REQUEST.scope((), request.send()).await;
            assert!(answer.is_err());
        }
        assert_eq!(peer.await.unwrap() > 0, open);
        std::fs::remove_file(path).unwrap();
    }
}

/// The gate does not undo a write completed before replacement and permits
/// reading its response. No subsequent request may use that generation.
#[tokio::test]
async fn raw_transport_gate_preserves_response_to_completed_write() {
    let server = TlsServer::start().await;
    let origins = server.origins();
    let url = format!("https://localhost:{}/held", server.address.port());
    let client = (origins.client)().unwrap();
    let request = tokio::spawn(async move {
        let reply = client.post(url).body("synthetic-original").send().await?;
        reply.bytes().await
    });
    tokio::time::timeout(Duration::from_secs(5), server.request_seen.notified())
        .await
        .unwrap();
    origins.revoke_writes();
    server.release_response.notify_one();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), request)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        Bytes::from_static(b"provider\0bytes")
    );
    let captured = server.captured.lock().unwrap();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].body.as_ref(), b"synthetic-original");
}

/// Technical section 11.2, rule 2: a decoder does not panic on any bytes. Every byte value and
/// invalid UTF-8 come out of the decoder unchanged, however the response is split.
#[test]
fn secret_redactor_forwards_any_bytes_unchanged() {
    let mut bytes: Vec<u8> = (0..=255).collect();
    bytes.extend_from_slice(b"\xff\xfe\xc3(\xf0\x9f\x00\r\n\xe2\x82sk-tes");
    bytes.extend((0..=255).rev());
    for size in 1..=bytes.len() {
        let mut redactor = SecretRedactor::new(b"sk-test").unwrap();
        let mut out = Vec::new();
        for part in bytes.chunks(size) {
            out.extend_from_slice(&redactor.decode(Bytes::copy_from_slice(part)).unwrap());
        }
        out.extend_from_slice(&redactor.finish().unwrap());
        assert!(out == bytes, "fragments of {size} bytes");
    }
}

/// Technical section 11.4: the roots of the provider client are the webpki-roots alone, with no
/// system store. The live connection's store holds exactly them, and the features of the HTTP
/// client name no other store, no cookies and no compression.
#[test]
fn the_client_has_only_webpki_roots_and_no_system_store_cookies_or_compression() {
    let live = Live::webpki().unwrap();
    let roots = webpki_roots::TLS_SERVER_ROOTS.len();
    let shown = format!("{:?}", live.tls);
    assert!(shown.contains(&format!("({roots} roots)")), "{shown}");
    let workspace = include_str!("../../../Cargo.toml");
    let client = workspace
        .lines()
        .find(|line| line.starts_with("reqwest = {"));
    assert_eq!(
        client.unwrap(),
        "reqwest = { version = \"0.12\", default-features = false, features = [\"rustls-tls-webpki-roots\", \"stream\", \"http2\", \"json\"] }"
    );
    assert!(include_str!("../Cargo.toml").contains("\nreqwest.workspace = true\n"));
    // The settings of the client of the ordinary requests, all of them: no other root and no
    // weaker check of the certificate or the host name.
    let source = include_str!("lib.rs");
    let connect = source.split("    fn connect(\n").nth(1).unwrap();
    let connect = connect.split("Client::builder()").nth(1).unwrap();
    let connect = connect.split("        })?;").next().unwrap();
    let settings: Vec<_> = connect
        .split('.')
        .skip(1)
        .filter_map(|call| call.split_once('(').map(|(name, _)| name))
        .filter(|name| !["clone", "to_owned", "reason"].contains(name))
        .collect();
    assert_eq!(
        settings,
        [
            "transport_write_gate",
            "use_rustls_tls",
            "tls_built_in_root_certs",
            "tls_built_in_webpki_certs",
            "https_only",
            "redirect",
            "retry",
            "no_proxy",
            "min_tls_version",
            "no_gzip",
            "no_brotli",
            "no_deflate",
            "no_zstd",
            "tls_info",
            "user_agent",
            "http1_only",
            "unix_socket",
            "dns_resolver",
        ]
    );
    assert!(connect.contains(".tls_built_in_root_certs(false)"));
}

/// Technical section 11.4: the client keeps no cookies: a request after a `Set-Cookie` has none.
#[tokio::test]
async fn a_cookie_of_the_provider_is_not_sent_back() {
    let server = TlsServer::start().await;
    let origins = server.origins();
    let (head, _) = origins.send(request("/cookie")).await.unwrap();
    assert_eq!(head.headers["set-cookie"], "session=1; Path=/");
    origins.send(request("/cookie")).await.unwrap();
    let captured = server.captured.lock().unwrap();
    assert_eq!(captured.len(), 2);
    assert!(captured
        .iter()
        .all(|request| !request.headers.contains_key("cookie")));
}

/// Technical section 11.4: TLS not below 1.2. The production client, pooled and live, offers
/// exactly TLS 1.3 and 1.2, and ends the connection with an alert, before any request byte, when
/// the server chooses TLS 1.1.
#[tokio::test]
async fn the_production_client_refuses_a_server_below_tls_1_2() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    // The type and the body of one TLS record; `None` at the end of the connection.
    async fn record(stream: &mut tokio::net::UnixStream) -> Option<(u8, Vec<u8>)> {
        let mut head = [0; 5];
        stream.read_exact(&mut head).await.ok()?;
        let mut body = vec![0; usize::from(u16::from_be_bytes([head[3], head[4]]))];
        stream.read_exact(&mut body).await.ok()?;
        Some((head[0], body))
    }
    for live in [false, true] {
        let name = format!("provider-versions-{}-{live}.sock", std::process::id());
        let path = std::env::temp_dir().join(name);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let peer = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let hello = record(&mut client).await.unwrap().1;
            // ServerHello of TLS 1.1 with TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA.
            let mut answer = vec![2, 0, 0, 38, 3, 2];
            answer.extend_from_slice(&[0x5a; 32]);
            answer.extend_from_slice(&[0, 0xc0, 0x13, 0]);
            let mut sent = vec![22, 3, 2, 0, answer.len() as u8];
            sent.append(&mut answer);
            client.write_all(&sent).await.unwrap();
            let mut after = Vec::new();
            while let Some((kind, _)) = record(&mut client).await {
                after.push(kind);
            }
            (hello, after)
        });
        let origins = Origins::through(&profile("https://localhost"), [7; 32], &path).unwrap();
        if live {
            assert!(origins.connect_live("api", None, b"label").await.is_err());
        } else {
            assert!(origins.send(request("/wire")).await.is_err());
        }
        let (hello, after) = peer.await.unwrap();
        // Extension 43, supported_versions: 1.3 and 1.2 in either order.
        let offered = |versions: [u8; 4]| {
            let extension = [&[0, 43, 0, 5, 4][..], &versions].concat();
            hello.windows(extension.len()).any(|part| part == extension)
        };
        assert!(offered([3, 4, 3, 3]) || offered([3, 3, 3, 4]), "{hello:?}");
        assert_eq!(after, [21], "one alert and nothing more");
        std::fs::remove_file(path).unwrap();
    }
}

/// Technical section 11.4: the host name is checked. A server with a trusted root whose
/// certificate names another host gets no request; under its own name it does.
#[tokio::test]
async fn a_trusted_certificate_of_another_host_gets_no_request() {
    let server = TlsServer::start().await;
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates([rustls::pki_types::CertificateDer::from(
        server.certificate.to_vec(),
    )]);
    let tls = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    for (host, reached) in [("localhost", true), ("other.example", false)] {
        let profile = profile(&format!("https://{host}:{}", server.address.port()));
        let origins = Origins::new(&profile, [7; 32])
            .unwrap()
            .with_live_tls(tls.clone(), server.address);
        let connection = origins.connect_live("api", None, b"label").await;
        assert_eq!(connection.is_ok(), reached, "{host}");
        if let Ok(mut connection) = connection {
            let _ = connection.send_qualified(request("/wire")).await.unwrap();
        }
        assert_eq!(server.captured.lock().unwrap().len(), 1, "{host}");
    }
}

/// Technical sections 11.4 and 17, provider catalog: a request of a plugin takes an answer of at
/// most 4 MiB with no deadline of its own.
#[tokio::test]
async fn a_plugin_request_takes_4_mib() {
    let server = TlsServer::start().await;
    let origins = server.origins();
    let (_, body) = origins.send(request("/bytes/4194304")).await.unwrap();
    assert_eq!(body.len(), 4_194_304);
    let over = origins.send(request("/bytes/4194305")).await;
    assert!(matches!(over, Err(PluginError::Transport(_))));
}

/// Technical section 11.4: every request names the program and its version.
#[tokio::test]
async fn the_user_agent_is_tee_miner_and_its_version() {
    let server = TlsServer::start().await;
    server.origins().send(request("/wire")).await.unwrap();
    let received = server.captured.lock().unwrap()[0].headers["user-agent"].clone();
    let version = received.to_str().unwrap().strip_prefix("tee-miner/");
    assert_eq!(version, Some(env!("CARGO_PKG_VERSION")));
}

/// Technical section 11.4: the asterisk is the whole first label, and a subdomain is one label of
/// 1 to 63 characters.
#[test]
fn a_wildcard_is_the_whole_first_label_and_takes_1_to_63_characters() {
    for origin in [
        "https://api*.example.com",
        "https://*api.example.com",
        "https://a*b.example.com",
        "https://**.example.com",
    ] {
        assert!(Origin::parse(origin).is_err(), "{origin}");
    }
    let origin = Origin::parse("https://*.example.com").unwrap();
    let longest = "b".repeat(63);
    for label in ["a", "7", &longest] {
        let mut req = request("/v1");
        req.subdomain = Some(label.to_owned());
        let url = origin.url(&req).unwrap();
        assert_eq!(url.as_str(), format!("https://{label}.example.com/v1"));
    }
    let mut req = request("/v1");
    req.subdomain = Some("b".repeat(64));
    assert!(origin.url(&req).is_err());
}

/// Technical section 11.4: each profile has a client of its own, so a request of one never uses a
/// connection of another, also when both have the same provider host.
#[tokio::test]
async fn t11_4_two_profiles_of_one_host_share_no_client() {
    let mut listeners = Vec::new();
    for name in ["first", "second"] {
        let file = format!("provider-client-{}-{name}.sock", std::process::id());
        let path = std::env::temp_dir().join(file);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let origins = Origins::through(&profile("https://localhost"), [7; 32], &path).unwrap();
        listeners.push((path, listener, origins));
    }
    for (own, other) in [(0, 1), (1, 0)] {
        let request = (listeners[own].2.client)()
            .unwrap()
            .get("https://localhost/request");
        tokio::select! {
            accepted = listeners[own].1.accept() => drop(accepted.unwrap()),
            _ = listeners[other].1.accept() => panic!("the profiles share a client"),
            _ = connections::REQUEST.scope((), request.send()) => panic!("no connection"),
        }
    }
    for (path, ..) in listeners {
        std::fs::remove_file(path).unwrap();
    }
}

/// Technical section 9.4: TLS checks the validity of the provider's certificate too: one of a
/// trusted root and the right host that has expired gets no request.
#[tokio::test]
async fn t9_4_an_expired_certificate_of_a_trusted_root_gets_no_request() {
    for (year, reached) in [(2020, false), (4000, true)] {
        let mut parameters = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        parameters.not_before = rcgen::date_time_ymd(2019, 1, 1);
        parameters.not_after = rcgen::date_time_ymd(year, 1, 1);
        let server = TlsServer::with(parameters).await;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                server.certificate.to_vec(),
            ))
            .unwrap();
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let profile = profile(&format!("https://localhost:{}", server.address.port()));
        let origins = Origins::new(&profile, [7; 32])
            .unwrap()
            .with_live_tls(Arc::new(tls), server.address);
        let connection = origins.connect_live("api", None, b"label").await;
        assert_eq!(connection.is_ok(), reached, "{year}");
        if let Ok(mut connection) = connection {
            let _ = connection.send_qualified(request("/wire")).await.unwrap();
        }
        let captured = server.captured.lock().unwrap().len();
        assert_eq!(captured, usize::from(reached), "{year}");
    }
}

/// Technical section 9.4: a grant removed while an operation waits for its first answer stops the
/// operation there: that answer still arrives and its next request, with the old key, does not go.
#[tokio::test]
async fn t9_4_a_removed_grant_stops_an_operation_before_its_next_request() {
    for removed in [false, true] {
        let server = TlsServer::start().await;
        let origins = Arc::new(server.origins());
        let net = origins.clone();
        let operation = tokio::spawn(async move {
            let first = net.send(request("/held")).await;
            (first, net.send(request("/wire")).await)
        });
        server.request_seen.notified().await;
        if removed {
            origins.revoke_writes();
        }
        server.release_response.notify_one();
        let (first, next) = operation.await.unwrap();
        assert_eq!(first.unwrap().1, "provider\0bytes");
        assert_eq!(next.is_err(), removed);
        let captured = server.captured.lock().unwrap().len();
        assert_eq!(captured, 2 - usize::from(removed));
    }
}

/// Technical section 10.6: at the limit a new connection takes the place of the longest idle one;
/// it waits only while every connection serves a request, until one of them ends in any way.
#[tokio::test]
async fn a_new_connection_waits_only_for_running_requests() {
    use futures_util::FutureExt as _;
    let all = Connections::new(2);
    let profiles: [_; 3] = std::array::from_fn(|_| Arc::new(RwLock::new(true)));
    let made = std::cell::Cell::new(0);
    let acquire = |profile: usize| {
        all.acquire(&profiles[profile], "https://localhost".to_owned(), || {
            made.set(made.get() + 1);
            Ok(Client::new())
        })
    };
    let (first, second) = (
        acquire(0).now_or_never().unwrap().unwrap(),
        acquire(1).now_or_never().unwrap().unwrap(),
    );
    let mut third = Box::pin(acquire(2));
    assert!(futures_util::poll!(&mut third).is_pending());
    first.finish();
    let Poll::Ready(Ok(third)) = futures_util::poll!(third) else {
        panic!("the idle connection holds the request");
    };
    assert_eq!(made.get(), 3);
    // A request that breaks off gives its place back, too.
    let mut again = Box::pin(acquire(0));
    assert!(futures_util::poll!(&mut again).is_pending());
    drop(second);
    let Poll::Ready(Ok(again)) = futures_util::poll!(again) else {
        panic!("the free place holds the request");
    };
    assert_eq!(made.get(), 4);
    // The longest idle one goes first, the other one is used again.
    third.finish();
    again.finish();
    let second = acquire(1).now_or_never().unwrap().unwrap();
    let again = acquire(0).now_or_never().unwrap().unwrap();
    assert_eq!(made.get(), 5);
    // A removed profile keeps no connection, neither an idle one nor one that ends later.
    second.finish();
    for profile in [0, 1] {
        *profiles[profile].write().unwrap() = false;
        all.forget(&profiles[profile]);
    }
    again.finish();
    assert!(profiles[..2]
        .iter()
        .all(|profile| Arc::strong_count(profile) == 1));
    let _both = (
        acquire(2).now_or_never().unwrap().unwrap(),
        acquire(2).now_or_never().unwrap().unwrap(),
    );
    assert_eq!(made.get(), 7);
    assert!(futures_util::poll!(Box::pin(acquire(2))).is_pending());
    // A client that cannot be made takes no place.
    drop(_both);
    let failing = || Client::builder().user_agent("\n").build();
    for _ in 0..3 {
        let slot = all.acquire(&profiles[2], "https://other".to_owned(), failing);
        assert!(slot.await.is_err());
    }
    let _both = (
        acquire(2).now_or_never().unwrap().unwrap(),
        acquire(2).now_or_never().unwrap().unwrap(),
    );
}

/// Technical section 9.4: the change of a grant closes its idle connection as well.
#[tokio::test]
async fn a_removed_grant_keeps_no_idle_connection() {
    let server = TlsServer::start().await;
    let origins = server.origins();
    origins.send(request("/wire")).await.unwrap();
    // The idle connection holds the authority of its grant.
    let before = Arc::strong_count(&origins.write_authority);
    origins.revoke_writes();
    assert_eq!(Arc::strong_count(&origins.write_authority), before - 1);
}

/// Technical section 10.6: a connection that its request no longer waits for is not finished in
/// the background, where nobody would count it.
#[tokio::test]
async fn a_connection_that_no_request_waits_for_is_given_up() {
    let ready = || connections::wanted(std::future::ready(Ok(1)));
    assert_eq!(connections::REQUEST.scope((), ready()).await.unwrap(), 1);
    assert!(ready().await.is_err());
}

/// Technical section 11.2, rule 2: the decoder holds back as many bytes of an unfinished line as the
/// secret has, less one, and a text of the same lengths without the secret comes out in the same parts.
#[test]
fn secret_redactor_gives_the_parts_of_the_canon_for_a_secret_of_nine_bytes() {
    let long = "l".repeat(100);
    let event = format!("{}\n\n", "e".repeat(98));
    let cases: [(&[&str], &[&str]); 5] = [
        (
            &["data: x sk-ab", "cdef y", "\n\n"],
            &["data:", " x [REDACTED]", " y\n\n", ""],
        ),
        (&["sk-abcdefgh"], &["[REDACTED]", "gh"]),
        (&["one\ntwo"], &["one\n", "two"]),
        (&[&event], &[&event, ""]),
        (&[&long], &[&long[..92], &long[92..]]),
    ];
    let parts = |sent: &[&str]| {
        let mut redactor = SecretRedactor::new(b"sk-abcdef").unwrap();
        let mut out: Vec<String> = vec![];
        for part in sent {
            let part = Bytes::copy_from_slice(part.as_bytes());
            out.push(String::from_utf8(redactor.decode(part).unwrap().to_vec()).unwrap());
        }
        out.push(String::from_utf8(redactor.finish().unwrap().to_vec()).unwrap());
        out
    };
    for (sent, expected) in cases {
        assert_eq!(parts(sent), expected, "{sent:?}");
    }
}

#[test]
fn the_selected_origin_preserves_the_port_label_and_query() {
    let insecure = profile("http://api.test:8443");
    assert!(Origins::new(&insecure, [0; 32]).is_err());
    let mut pair = profile("https://api.test:8443");
    pair.origins
        .insert("res".into(), "https://*.cloud.example".into());
    let origins = Origins::new(&pair, [0; 32]).unwrap();
    assert_eq!(
        origins.origins["api"]
            .url(&request("/v1/x?y=1"))
            .unwrap()
            .as_str(),
        "https://api.test:8443/v1/x?y=1"
    );
    let mut call = request("/z");
    call.origin = "res".to_owned();
    for label in ["a-1".to_owned(), "x".repeat(63)] {
        call.subdomain = Some(label.clone());
        assert_eq!(
            origins.origins["res"].url(&call).unwrap().as_str(),
            format!("https://{label}.cloud.example/z")
        );
    }
    pair.origins
        .insert("res".into(), "https://*.example".into());
    assert!(Origins::new(&pair, [0; 32]).is_err());
}

#[tokio::test]
async fn silence_has_no_data_deadline() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let _peer = listener.accept().await.unwrap();
    let _watch = Watch::start(&stream, "provider_unreachable", || None).unwrap();
    tokio::task::yield_now().await;
    let socket = socket2::SockRef::from(&stream);
    // The kernel ends nothing by itself: this is the largest time that it takes.
    let largest = std::time::Duration::from_millis(i32::MAX as u64);
    assert_eq!(socket.tcp_user_timeout().unwrap(), Some(largest));
    assert_eq!(
        socket.tcp_keepalive_time().unwrap(),
        std::time::Duration::from_secs(1)
    );
}
