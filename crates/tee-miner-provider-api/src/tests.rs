use super::*;
use http::{
    header::{ACCEPT, ACCEPT_ENCODING},
    StatusCode,
};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use rcgen::generate_simple_self_signed;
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

#[tokio::test(start_paused = true)]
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
    let mut timed = Box::pin(tokio::time::timeout(
        AUXILIARY_TIMEOUT,
        collect_helper_body(body),
    ));
    assert!(futures_util::poll!(timed.as_mut()).is_pending());
    tokio::time::advance(AUXILIARY_TIMEOUT).await;
    assert!(timed.await.is_err());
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
        let generated = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certificate = generated.cert.der().clone();
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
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
            .transport_write_gate(write_authority.clone())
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
async fn helper_timeout_covers_the_complete_request() {
    let server = TlsServer::start().await;
    let origins = server.origins();
    let seen = server.request_seen.notified();
    let request_task = tokio::spawn(async move { origins.send(request("/hang")).await });
    seen.await;
    // Pause only after the real loopback TLS handshake and request completed.
    tokio::time::pause();
    tokio::time::advance(AUXILIARY_TIMEOUT).await;
    assert!(matches!(
        request_task.await.unwrap(),
        Err(PluginError::Timeout)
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
    let first = origins.client.get(&url).send().await.unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    first.bytes().await.unwrap();
    assert_eq!(server.captured.lock().unwrap().len(), 1);
    origins.revoke_writes();
    // Bypass the application guard; this must fail in the transport.
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        origins.client.post(&url).body("synthetic-secret").send(),
    )
    .await
    .expect("revoked transport must fail, not wait for a response");
    assert!(result.is_err());
    let second = TlsServer::start().await;
    // A grant revoked before a fresh connection cannot send a TLS handshake.
    let fresh = second.origins();
    fresh.revoke_writes();
    let url = format!("https://localhost:{}/request", second.address.port());
    assert!(
        tokio::time::timeout(Duration::from_secs(5), fresh.client.get(url).send())
            .await
            .unwrap()
            .is_err()
    );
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
            let answer = origins.client.get("https://localhost/request").send().await;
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
    let client = origins.client.clone();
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
