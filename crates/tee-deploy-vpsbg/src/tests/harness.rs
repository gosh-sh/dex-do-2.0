use crate::{Console, Vpsbg};
use rcgen::generate_simple_self_signed;
use reqwest::Client;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tee_miner_provider_api::{ConsolePlugin, Origins, PluginError, Profile, Session};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    sync::Notify,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

pub(super) const TOKEN: &str = "synthetic-vpsbg-token-never-print-7d19";
pub(super) const SERVER_ID: &str = "123";
pub(super) const IMAGE_ID: &str = "456";
/// The account that `GET /v1/user` answers for `TOKEN`.
pub(super) const ACCOUNT_ID: u64 = 4711;
pub(super) const IP: &str = "192.0.2.31";
pub(super) const UKI: &[u8] = b"MZ\x00synthetic UKI\xff\r\n--embedded-delimiter\x00\x10";
pub(super) const BASENAME: &str = "release-test.efi";

/// Canon change C5.11, Security Protocol S8.3: the SHA-256 of the account id's exact bytes.
pub(super) fn tenant_sha256() -> [u8; 32] {
    Sha256::digest(b"4711").into()
}

pub(super) fn digest() -> String {
    hex::encode(Sha256::digest(UKI))
}

pub(super) fn plan() -> Value {
    json!({"name":"test-miner", "plan":"vps-test", "billing_cycle":"1", "image_id":1})
}

pub(super) fn profile() -> Profile {
    Profile {
        id: "vpsbg".to_owned(),
        origins: BTreeMap::from([("api".to_owned(), "https://api.vpsbg.eu".to_owned())]),
        params: json!({"plan":plan()}),
        region: None,
        data_policy: None,
        request_overrides: None,
    }
}

pub(super) fn server(image_id: u64) -> Value {
    json!({
        "id":123, "server_image":{"id":122}, "hostname":"dedicated-test-target", "status":"active", "locked":false,
        "ip_addresses":[{"ip_address":IP}],
        "state":{"running":true,"amd_sev_level":3,
                 "measured_boot":{"kernel_image":{"id":image_id}}}
    })
}

pub(super) fn changed(mut value: Value, pointer: &str, field: Value) -> Value {
    *value
        .pointer_mut(pointer)
        .expect("existing test fixture field") = field;
    value
}

pub(super) fn failed<T>(result: Result<T, PluginError>) -> String {
    match result {
        Ok(_) => panic!("operation unexpectedly succeeded"),
        Err(error) => {
            let message = error.to_string();
            assert!(
                !message.trim().is_empty(),
                "failure needs an operator diagnostic"
            );
            assert!(
                !message.contains(TOKEN),
                "credential escaped through Display"
            );
            assert!(
                !format!("{error:?}").contains(TOKEN),
                "credential escaped through Debug"
            );
            message
        }
    }
}

pub(super) fn no_token(value: &Value) {
    assert!(
        !value.to_string().contains(TOKEN),
        "provider credential escaped in success data"
    );
}

#[derive(Clone, Debug)]
pub(super) struct Captured {
    #[cfg(feature = "test-purchase-guard")]
    pub raw: Vec<u8>,
    pub method: String,
    pub target: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

pub(super) enum Reply {
    Http {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    EchoBootstrap {
        status: u16,
        malformed: u8,
    },
    Disconnect,
    /// The connection stays open without an answer.
    Hang,
    /// The connection breaks a minute later without an answer.
    LateDisconnect,
    InvalidHttp(Vec<u8>),
}

impl Reply {
    pub fn json(value: Value) -> Self {
        Self::status(200, value)
    }

    pub fn status(status: u16, value: Value) -> Self {
        Self::Http {
            status,
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: serde_json::to_vec(&value).unwrap(),
        }
    }

    pub fn raw(status: u16, body: &[u8]) -> Self {
        Self::Http {
            status,
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: body.to_vec(),
        }
    }

    pub fn redirect(status: u16, location: &str) -> Self {
        Self::Http {
            status,
            headers: vec![("Location".to_owned(), location.to_owned())],
            body: b"{}".to_vec(),
        }
    }
}

pub(super) fn mutation_failures(redirect: &str) -> Vec<Reply> {
    vec![
        Reply::status(503, json!({"error":TOKEN})),
        Reply::Disconnect,
        Reply::raw(200, b"{"),
        Reply::redirect(307, redirect),
    ]
}

type Handler = Box<dyn FnMut(&Captured) -> Reply + Send>;

pub(super) struct Dummy {
    address: SocketAddr,
    certificate: Vec<u8>,
    captured: Arc<Mutex<Vec<Captured>>>,
    #[cfg(feature = "test-existing-machine")]
    request_seen: Arc<Notify>,
    connections: Arc<AtomicUsize>,
    remaining: Arc<Mutex<VecDeque<Reply>>>,
    /// Answers in place of the scripted replies.
    handler: Arc<Mutex<Option<Handler>>>,
    /// The answer to every `GET /v1/user`, which activation reads, and the status of the two empty
    /// listings that it reads next; these requests and their connections are kept apart from the
    /// scripted ones.
    pub account: Arc<Mutex<(u16, Value)>>,
    /// The answers of the server and of the image listing.
    pub account_listing: Arc<Mutex<[u16; 2]>>,
    pub account_requests: Arc<Mutex<Vec<Captured>>>,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    accept_task: JoinHandle<()>,
}

impl Dummy {
    pub async fn start(replies: Vec<Reply>) -> Self {
        Self::start_with_keepalive(replies, false).await
    }

    pub async fn serving(handler: impl FnMut(&Captured) -> Reply + Send + 'static) -> Self {
        let dummy = Self::start(vec![]).await;
        *dummy.handler.lock().unwrap() = Some(Box::new(handler));
        dummy
    }

    #[cfg(feature = "test-purchase-guard")]
    pub async fn start_keepalive(replies: Vec<Reply>) -> Self {
        Self::start_with_keepalive(replies, true).await
    }

    async fn start_with_keepalive(replies: Vec<Reply>, keepalive: bool) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let generated = generate_simple_self_signed(vec![
            "api.vpsbg.eu".to_owned(),
            "attacker.invalid".to_owned(),
        ])
        .unwrap();
        let certificate = generated.cert.der().clone();
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let request_seen = Arc::new(Notify::new());
        let connections = Arc::new(AtomicUsize::new(0));
        let remaining = Arc::new(Mutex::new(VecDeque::from(replies)));
        let handler = Arc::new(Mutex::new(None::<Handler>));
        let account = Arc::new(Mutex::new((
            200,
            json!({"id":ACCOUNT_ID,"name":"synthetic"}),
        )));
        let account_listing = Arc::new(Mutex::new([200; 2]));
        let account_requests = Arc::new(Mutex::new(Vec::new()));
        let tasks = Arc::new(Mutex::new(Vec::new()));
        let accept_task = {
            let account = Arc::clone(&account);
            let account_listing = Arc::clone(&account_listing);
            let listings_due = Arc::new(AtomicUsize::new(0));
            let account_requests = Arc::clone(&account_requests);
            let captured = Arc::clone(&captured);
            let request_seen = Arc::clone(&request_seen);
            let connections = Arc::clone(&connections);
            let remaining = Arc::clone(&remaining);
            let handler = Arc::clone(&handler);
            let tasks = Arc::clone(&tasks);
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    connections.fetch_add(1, Ordering::SeqCst);
                    let acceptor = acceptor.clone();
                    let captured = Arc::clone(&captured);
                    let request_seen = Arc::clone(&request_seen);
                    let remaining = Arc::clone(&remaining);
                    let handler = Arc::clone(&handler);
                    let account = Arc::clone(&account);
                    let account_listing = Arc::clone(&account_listing);
                    let listings_due = Arc::clone(&listings_due);
                    let account_requests = Arc::clone(&account_requests);
                    let connections = Arc::clone(&connections);
                    let task = tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(socket).await else {
                            return;
                        };
                        // Activation and the calls after it can share one kept connection.
                        let mut uncounted = false;
                        loop {
                            let Some(request) = read_request(&mut tls).await else {
                                return;
                            };
                            let request_password = serde_json::from_slice::<Value>(&request.body)
                                .ok()
                                .and_then(|value| value["password"].as_str().map(str::to_owned));
                            let user = request.target == "/v1/user";
                            let images = usize::from(request.target.starts_with("/v1/measured"));
                            let listing = !user && listings_due.load(Ordering::SeqCst) > 0;
                            if user {
                                listings_due.store(2, Ordering::SeqCst);
                            } else if listing {
                                listings_due.fetch_sub(1, Ordering::SeqCst);
                            }
                            let reply = if user || listing {
                                account_requests.lock().unwrap().push(request);
                                if !std::mem::replace(&mut uncounted, true) {
                                    connections.fetch_sub(1, Ordering::SeqCst);
                                }
                                let (status, body) = if user {
                                    account.lock().unwrap().clone()
                                } else {
                                    (account_listing.lock().unwrap()[images], json!([]))
                                };
                                Reply::status(status, body)
                            } else {
                                if std::mem::take(&mut uncounted) {
                                    connections.fetch_add(1, Ordering::SeqCst);
                                }
                                let answer = handler.lock().unwrap().as_mut().map(|h| h(&request));
                                captured.lock().unwrap().push(request);
                                request_seen.notify_one();
                                answer
                                    .or_else(|| remaining.lock().unwrap().pop_front())
                                    .unwrap_or_else(|| {
                                        Reply::status(400, json!({"error":"unexpected request"}))
                                    })
                            };
                            let reply = match reply {
                                Reply::EchoBootstrap { status, malformed } => {
                                    let password = request_password.as_deref().unwrap_or("missing");
                                    let escaped = password
                                        .chars()
                                        .map(|c| format!("\\u{:04x}", c as u32))
                                        .collect::<String>();
                                    let body = match malformed {
                                            1 => format!("raw {password} {{\"unrelated\":\"{escaped}"),
                                            2 => format!("\"{{\"unrelated\":\"{escaped}\"}}"),
                                            3 => format!("{{\"unrelated\":{escaped}\"}}"),
                                            _ => format!("{{\"data\":[{{\"id\":123}}],\"unrelated\":\"{escaped}\",\"{password}\":\"{TOKEN}\"}}"),
                                        };
                                    Reply::raw(status, body.as_bytes())
                                }
                                ready => ready,
                            };
                            match reply {
                                Reply::Disconnect => {}
                                Reply::Hang => std::future::pending().await,
                                Reply::LateDisconnect => {
                                    tokio::time::sleep(std::time::Duration::from_secs(60)).await
                                }
                                Reply::InvalidHttp(bytes) => {
                                    let _ = tls.write_all(&bytes).await;
                                }
                                Reply::Http {
                                    status,
                                    headers,
                                    body,
                                } => {
                                    let mut head = format!(
                                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: {}\r\n",
                                    body.len(), if keepalive { "keep-alive" } else { "close" }
                                );
                                    for (name, value) in headers {
                                        head.push_str(&format!("{name}: {value}\r\n"));
                                    }
                                    head.push_str("\r\n");
                                    let _ = tls.write_all(head.as_bytes()).await;
                                    let _ = tls.write_all(&body).await;
                                    if keepalive {
                                        let _ = tls.flush().await;
                                    }
                                }
                                Reply::EchoBootstrap { .. } => {
                                    unreachable!("echoes were resolved above")
                                }
                            }
                            if !keepalive {
                                break;
                            }
                        }
                        let _ = tls.shutdown().await;
                    });
                    tasks.lock().unwrap().push(task);
                }
            })
        };
        Self {
            address,
            certificate: certificate.to_vec(),
            captured,
            #[cfg(feature = "test-existing-machine")]
            request_seen,
            connections,
            remaining,
            handler,
            account,
            account_listing,
            account_requests,
            tasks,
            accept_task,
        }
    }

    pub fn origins(&self) -> Origins {
        self.origins_with_trust(true)
    }

    pub fn origins_with_trust(&self, trust: bool) -> Origins {
        let mut builder = Client::builder()
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .http1_only()
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .connect_timeout(Duration::from_secs(1))
            .timeout(Duration::from_secs(3))
            .tls_info(true)
            .resolve("api.vpsbg.eu", self.address)
            .resolve("attacker.invalid", self.address);
        if trust {
            builder = builder
                .add_root_certificate(reqwest::Certificate::from_der(&self.certificate).unwrap());
        }
        Origins::with_client(&profile(), [7; 32], builder.build().unwrap()).unwrap()
    }

    pub async fn activate(&self) -> (Origins, Session) {
        let net = self.origins();
        let (session, tenant) = Vpsbg
            .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
            .await
            .unwrap();
        assert_eq!(tenant, Some(tenant_sha256()));
        assert_eq!(
            self.request_count(),
            0,
            "activation must not issue an unrelated API call"
        );
        (net, session)
    }

    pub fn requests(&self) -> Vec<Captured> {
        let requests = self.captured.lock().unwrap().clone();
        for request in &requests {
            assert_eq!(
                request.headers.get("host").map(String::as_str),
                Some("api.vpsbg.eu")
            );
            assert_eq!(
                request.headers.get("authorization").map(String::as_str),
                Some(format!("Bearer {TOKEN}").as_str())
            );
            assert!(request.target.starts_with("/v1/"));
            assert!(request
                .headers
                .get("user-agent")
                .is_some_and(|value| value.starts_with("tee-miner/")));
            assert_eq!(
                request
                    .headers
                    .get("content-length")
                    .unwrap()
                    .parse::<usize>()
                    .unwrap(),
                request.body.len()
            );
        }
        requests
    }

    pub fn request_count(&self) -> usize {
        self.captured.lock().unwrap().len()
    }

    #[cfg(feature = "test-existing-machine")]
    pub async fn wait_for_requests(&self, count: usize) {
        loop {
            let seen = self.request_seen.notified();
            if self.request_count() >= count {
                return;
            }
            seen.await;
        }
    }

    pub fn authorization_values(&self) -> Vec<String> {
        self.captured
            .lock()
            .unwrap()
            .iter()
            .map(|request| request.headers.get("authorization").unwrap().clone())
            .collect()
    }

    pub fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    pub fn methods(&self) -> Vec<String> {
        self.requests()
            .into_iter()
            .map(|request| request.method)
            .collect()
    }

    pub fn remaining_count(&self) -> usize {
        self.remaining.lock().unwrap().len()
    }
}

impl Drop for Dummy {
    fn drop(&mut self) {
        self.accept_task.abort();
        for task in self.tasks.lock().unwrap().iter() {
            task.abort();
        }
    }
}

async fn read_request<S>(stream: &mut S) -> Option<Captured>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut bytes = Vec::new();
    let head_end = loop {
        if let Some(offset) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break offset + 4;
        }
        if bytes.len() > 64 * 1024 {
            return None;
        }
        let mut chunk = [0; 4096];
        let length = stream.read(&mut chunk).await.ok()?;
        if length == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..length]);
    };
    let head = std::str::from_utf8(&bytes[..head_end]).ok()?;
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next()?.split_whitespace();
    let method = request_line.next()?.to_owned();
    let target = request_line.next()?.to_owned();
    if request_line.next()? != "HTTP/1.1" || request_line.next().is_some() {
        return None;
    }
    let headers: BTreeMap<String, String> = lines
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect::<Option<_>>()?;
    let length = headers.get("content-length")?.parse::<usize>().ok()?;
    if length > 2 * 1024 * 1024 {
        return None;
    }
    let mut body = bytes[head_end..].to_vec();
    if body.len() > length {
        return None;
    }
    while body.len() < length {
        let mut chunk = [0; 4096];
        let size = (length - body.len()).min(chunk.len());
        let read = stream.read(&mut chunk[..size]).await.ok()?;
        if read == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Some(Captured {
        #[cfg(feature = "test-purchase-guard")]
        raw: {
            bytes.truncate(head_end);
            bytes.extend_from_slice(&body);
            bytes
        },
        method,
        target,
        headers,
        body,
    })
}

pub(super) fn assert_multipart(request: &Captured) {
    assert_image_multipart(request, Some(BASENAME));
}

pub(super) fn assert_image_multipart(request: &Captured, expected_basename: Option<&str>) {
    assert_eq!(request.method, "POST");
    assert_eq!(request.target, "/v1/measured-boot-images");
    let content_type = request.headers.get("content-type").unwrap();
    assert!(content_type.starts_with("multipart/form-data;"));
    let boundary = content_type
        .split(';')
        .map(str::trim)
        .find_map(|part| part.strip_prefix("boundary="))
        .expect("multipart boundary")
        .trim_matches('"');
    assert!(!boundary.is_empty());
    let prefix = format!("--{boundary}\r\n");
    let suffix = format!("\r\n--{boundary}--\r\n");
    assert!(request.body.starts_with(prefix.as_bytes()));
    assert!(request.body.ends_with(suffix.as_bytes()));
    let head_end = request
        .body
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap()
        + 4;
    let head = std::str::from_utf8(&request.body[prefix.len()..head_end - 4]).unwrap();
    let headers: BTreeMap<_, _> = head
        .split("\r\n")
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap();
            (name.to_ascii_lowercase(), value.trim())
        })
        .collect();
    assert_eq!(
        headers.get("content-type").copied(),
        Some("application/octet-stream")
    );
    let disposition: Vec<_> = headers
        .get("content-disposition")
        .unwrap()
        .split(';')
        .map(str::trim)
        .collect();
    assert_eq!(disposition[0], "form-data");
    assert!(disposition.contains(&"name=\"file\""));
    let filename = disposition
        .iter()
        .find_map(|field| {
            field
                .strip_prefix("filename=\"")
                .and_then(|field| field.strip_suffix('"'))
        })
        .unwrap();
    assert!(!filename.is_empty());
    assert!(filename
        .bytes()
        .all(|byte| (32..127).contains(&byte) && byte != b'\\' && byte != b'"'));
    if let Some(expected) = expected_basename {
        assert_eq!(filename, expected);
    }
    assert_eq!(
        &request.body[head_end..request.body.len() - suffix.len()],
        UKI
    );
    let delimiter = format!("\r\n--{boundary}");
    assert_eq!(
        request
            .body
            .windows(delimiter.len())
            .filter(|window| *window == delimiter.as_bytes())
            .count(),
        1,
        "exactly one multipart part"
    );
}

pub(super) async fn select(console: &Console<'_>) -> Result<Value, PluginError> {
    console
        .select(SERVER_ID, IMAGE_ID, IP, crate::Inspections::ZERO)
        .await
}
