//! The trusted gateway for the pinned E2B/envd base subset (GOSH Sandbox Interfaces §5).

use axum::{
    body::{to_bytes, Body},
    extract::Request,
    http::{HeaderMap, Method, StatusCode},
    response::Response,
    Router,
};
use bytes::Bytes;
use http_body_util::BodyExt;
use sandbox_supervisor::{
    authority::Authority,
    gateway::{Access, ConnectionId, Gateway},
    lease::MAX_EVIDENCE_BODY,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::{net::UnixListener, sync::Notify, time::Instant};
use tower::ServiceExt;

#[path = "gateway/admission.rs"]
mod admission;
#[path = "gateway/files.rs"]
mod files;

const TOKEN: [u8; 32] = [7; 32];

#[derive(Clone, Debug)]
struct Seen {
    method: Method,
    uri: String,
    headers: HeaderMap,
    body: Bytes,
}

struct Envd {
    seen: Arc<Mutex<Vec<Seen>>>,
    release_end: Arc<Notify>,
    _dir: tempfile::TempDir,
    socket: std::path::PathBuf,
}

fn frame(flags: u8, message: &Value) -> Vec<u8> {
    let body = serde_json::to_vec(message).unwrap();
    let mut out = vec![flags];
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

async fn envd() -> Envd {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("envd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let release_end = Arc::new(Notify::new());
    let (s, r) = (seen.clone(), release_end.clone());
    let app = Router::new().fallback(move |request: Request| {
        let seen = s.clone();
        let release_end = r.clone();
        async move {
            let (parts, body) = request.into_parts();
            let body = to_bytes(body, usize::MAX).await.unwrap();
            seen.lock().unwrap().push(Seen {
                method: parts.method.clone(),
                uri: parts.uri.to_string(),
                headers: parts.headers.clone(),
                body,
            });
            match parts.uri.path() {
                "/files" if parts.method == Method::GET => Response::builder()
                    .header("content-type", "application/octet-stream")
                    .header("set-cookie", "a=b")
                    .header("location", "https://elsewhere.example/")
                    .body(Body::from("content"))
                    .unwrap(),
                "/process.Process/Start" => {
                    let stream = async_stream(release_end);
                    Response::builder()
                        .header("content-type", "application/connect+json")
                        .body(Body::from_stream(stream))
                        .unwrap()
                }
                "/redirect" => Response::builder()
                    .status(StatusCode::FOUND)
                    .header("location", "https://elsewhere.example/")
                    .body(Body::empty())
                    .unwrap(),
                _ => Response::builder()
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            }
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Envd {
        seen,
        release_end,
        _dir: dir,
        socket,
    }
}

fn async_stream(
    release_end: Arc<Notify>,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> {
    futures_util::stream::unfold(0u8, move |step| {
        let release_end = release_end.clone();
        async move {
            let chunk = match step {
                0 => frame(0, &json!({"event":{"start":{"pid":42}}})),
                1 => frame(0, &json!({"event":{"data":{"stdout":"aGk="}}})),
                2 => {
                    release_end.notified().await;
                    frame(
                        0,
                        &json!({"event":{"end":{"exitCode":0,"exited":true,"status":"exit status 0"}}}),
                    )
                }
                3 => frame(2, &json!({})),
                _ => return None,
            };
            Some((Ok(Bytes::from(chunk)), step + 1))
        }
    })
}

/// Admitted (connection, token) pairs and their authority.
type Tokens = HashMap<(u64, [u8; 32]), Arc<Authority>>;

#[derive(Default)]
struct TestAccess {
    tokens: Mutex<Tokens>,
}

impl Access for TestAccess {
    fn admit(&self, connection: ConnectionId, token: &[u8; 32]) -> Option<Arc<Authority>> {
        self.tokens
            .lock()
            .unwrap()
            .get(&(connection.0, *token))
            .cloned()
    }
}

struct Setup {
    router: Router,
    envd: Envd,
    authority: Arc<Authority>,
}

async fn setup() -> Setup {
    let envd = envd().await;
    let authority = Authority::new(10_000, 100, Instant::now());
    let access = Arc::new(TestAccess::default());
    access
        .tokens
        .lock()
        .unwrap()
        .insert((1, TOKEN), authority.clone());
    let files = std::array::from_fn(|_| envd.socket.clone());
    let router = Gateway::new(envd.socket.clone(), files, access).router();
    Setup {
        router,
        envd,
        authority,
    }
}

struct Call<'a> {
    method: Method,
    uri: &'a str,
    connection: Option<u64>,
    headers: Vec<(&'a str, String)>,
    body: Vec<u8>,
}

fn call<'a>(method: Method, uri: &'a str) -> Call<'a> {
    Call {
        method,
        uri,
        connection: Some(1),
        headers: vec![("x-access-token", hex(&TOKEN))],
        body: Vec::new(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl<'a> Call<'a> {
    fn header(mut self, name: &'a str, value: &str) -> Self {
        self.headers.push((name, value.to_owned()));
        self
    }
    fn without_token(mut self) -> Self {
        self.headers.retain(|(n, _)| *n != "x-access-token");
        self
    }
    fn on(mut self, connection: Option<u64>) -> Self {
        self.connection = connection;
        self
    }
    fn json(mut self, value: Value) -> Self {
        self.body = serde_json::to_vec(&value).unwrap();
        self.header("content-type", "application/json")
    }
    fn stream(mut self, value: Value) -> Self {
        self.body = frame(0, &value);
        self.header("content-type", "application/connect+json")
    }
    async fn send(self, router: &Router) -> Response {
        let mut request = Request::builder().method(self.method).uri(self.uri);
        for (name, value) in &self.headers {
            request = request.header(*name, value);
        }
        let mut request = request.body(Body::from(self.body)).unwrap();
        if let Some(connection) = self.connection {
            request.extensions_mut().insert(ConnectionId(connection));
        }
        router.clone().oneshot(request).await.unwrap()
    }
}

async fn error_code(response: Response) -> (StatusCode, String) {
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    (status, value["error"]["code"].as_str().unwrap().to_owned())
}

#[tokio::test]
async fn read_forwards_and_strips_credentials_and_authority_headers() {
    let s = setup().await;
    let response = call(Method::GET, "/files?path=%2Fhome%2Fuser%2Fa.txt")
        .header("authorization", "Basic dXNlcjo=")
        .header("e2b-sandbox-id", "x")
        .header("x-forwarded-for", "1.2.3.4")
        .send(&s.router)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("set-cookie").is_none());
    assert!(response.headers().get("location").is_none());
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&body[..], b"content");
    let seen = s.envd.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].uri,
        "/files?path=%2Fhome%2Fuser%2Fa.txt&username=user"
    );
    // envd always gets exactly one fixed workload user, never root.
    assert_eq!(seen[0].headers["authorization"], "Basic dXNlcjo=");
    assert_eq!(seen[0].headers.get_all("authorization").iter().count(), 1);
    for header in ["x-access-token", "e2b-sandbox-id", "x-forwarded-for"] {
        assert!(seen[0].headers.get(header).is_none(), "{header} forwarded");
    }
}

#[tokio::test]
async fn write_forwards_the_body_to_the_workspace_path() {
    let s = setup().await;
    let mut c = call(Method::POST, "/files?path=notes%2Fb.txt")
        .header("content-type", "application/octet-stream");
    c.body = b"hello".to_vec();
    let response = c.send(&s.router).await;
    assert_eq!(response.status(), StatusCode::OK);
    let seen = s.envd.seen.lock().unwrap().clone();
    assert_eq!(seen[0].method, Method::POST);
    assert_eq!(&seen[0].body[..], b"hello");
    assert_eq!(seen[0].headers["content-type"], "application/octet-stream");
}

#[tokio::test]
async fn missing_wrong_or_foreign_connection_token_is_refused_before_envd() {
    let s = setup().await;
    let uri = "/files?path=a.txt";
    for c in [
        call(Method::GET, uri).without_token(),
        call(Method::GET, uri)
            .without_token()
            .header("x-access-token", &hex(&[8; 32])),
        call(Method::GET, uri)
            .without_token()
            .header("x-access-token", "zz"),
        call(Method::GET, uri).on(Some(2)),
        call(Method::GET, uri).on(None),
    ] {
        assert_eq!(
            error_code(c.send(&s.router).await).await,
            (StatusCode::SERVICE_UNAVAILABLE, "not_ready".to_owned())
        );
    }
    assert!(s.envd.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn expired_authority_refuses_admission() {
    let s = setup().await;
    s.authority.revoke();
    let response = call(Method::GET, "/files?path=a.txt").send(&s.router).await;
    assert_eq!(
        error_code(response).await,
        (StatusCode::SERVICE_UNAVAILABLE, "not_ready".to_owned())
    );
    assert!(s.envd.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn operations_outside_the_subset_are_not_found() {
    let s = setup().await;
    for (method, uri) in [
        (Method::POST, "/init"),
        (Method::GET, "/health"),
        (Method::GET, "/metrics"),
        (Method::GET, "/envs"),
        (Method::POST, "/freeze"),
        (Method::POST, "/files/compose"),
        (Method::POST, "/process.Process/List"),
        (Method::POST, "/process.Process/Update"),
        (Method::POST, "/process.Process/SendInput"),
        (Method::POST, "/process.Process/StreamInput"),
        (Method::POST, "/process.Process/CloseStdin"),
        (Method::POST, "/filesystem.Filesystem/Remove"),
        (Method::POST, "/filesystem.Filesystem/Move"),
        (Method::POST, "/filesystem.Filesystem/MakeDir"),
        (Method::POST, "/filesystem.Filesystem/WatchDir"),
        (Method::POST, "/handover.Handover/Export"),
        (Method::PUT, "/files?path=a"),
        (Method::DELETE, "/files?path=a"),
        (Method::GET, "/process.Process/Start"),
        (Method::GET, "/redirect"),
    ] {
        let response = call(method.clone(), uri).send(&s.router).await;
        assert_eq!(
            error_code(response).await,
            (StatusCode::NOT_FOUND, "not_found".to_owned()),
            "{method} {uri}"
        );
    }
    assert!(s.envd.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn file_options_users_and_paths_outside_the_workspace_are_refused() {
    let s = setup().await;
    for c in [
        call(Method::GET, "/files"),
        call(Method::GET, "/files?path=a&signature=x"),
        call(Method::GET, "/files?path=a&signature_expiration=1"),
        call(Method::GET, "/files?path=a&username=root"),
        call(Method::GET, "/files?path=a&path=b"),
        call(Method::GET, "/files?path=a&other=1"),
        call(Method::GET, "/files?path=%2Fetc%2Fpasswd"),
        call(Method::GET, "/files?path=..%2Fx"),
        call(Method::GET, "/files?path=%2Fhome%2Fuser%2F..%2Fx"),
        call(Method::GET, "/files?path=%2Fhome%2Fusers"),
        call(Method::GET, "/files?path=~%2Fx"),
        call(Method::GET, "/files?path="),
        call(Method::GET, "/files?path=a%00b"),
        call(Method::GET, "/files?path=a").header("authorization", "Basic cm9vdDo="),
        call(Method::GET, "/files?path=a").header("authorization", "Bearer x"),
        call(Method::POST, "/files?path=a").header("content-type", "text/plain"),
    ] {
        assert_eq!(
            error_code(c.send(&s.router).await).await,
            (StatusCode::BAD_REQUEST, "malformed".to_owned())
        );
    }
    assert!(s.envd.seen.lock().unwrap().is_empty());
    for ok in [
        "/files?path=a.txt&username=user",
        "/files?path=%2Fhome%2Fuser",
        "/files?path=%2Fhome%2Fuser%2Fdir%2Fa.txt",
        "/files?path=dir%2F.%2Fa",
    ] {
        let response = call(Method::GET, ok).send(&s.router).await;
        assert_eq!(response.status(), StatusCode::OK, "{ok}");
    }
    // envd resolves `/files` for the query's user (root by default): the forwarded
    // query is exactly the checked path and the workload user.
    let seen = s.envd.seen.lock().unwrap();
    assert_eq!(seen.len(), 4);
    for (seen, path) in seen
        .iter()
        .zip(["a.txt", "/home/user", "/home/user/dir/a.txt", "dir/./a"])
    {
        let query = seen.uri.strip_prefix("/files?").unwrap();
        let pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(
            pairs,
            [
                ("path".to_owned(), path.to_owned()),
                ("username".to_owned(), "user".to_owned())
            ],
            "{}",
            seen.uri
        );
    }
}

/// GOSH Sandbox §1 "Separate users": a request selects one fixed workload user through
/// envd's own per-request user (header or `username`), `user` by default; envd gets
/// exactly that user and the request stays in that user's home.
#[tokio::test]
async fn a_request_selects_one_fixed_workload_user_and_stays_in_its_home() {
    let s = setup().await;
    let ok = [
        call(
            Method::GET,
            "/files?path=%2Fhome%2Fuser1%2Fkey&username=user1",
        ),
        call(Method::GET, "/files?path=key").header("authorization", "Basic dXNlcjE6"),
        call(Method::GET, "/files?path=key&username=user")
            .header("authorization", "Basic dXNlcjo="),
        call(Method::POST, "/filesystem.Filesystem/ListDir")
            .header("authorization", "Basic dXNlcjE6")
            .json(json!({"path":"/home/user1"})),
        call(Method::POST, "/process.Process/Start")
            .header("authorization", "Basic dXNlcjo=")
            .stream(start(
                json!({"cmd":"/bin/bash","args":["-l","-c","codex login"],"cwd":"/home/user"}),
            )),
    ];
    for c in ok {
        let response = c.send(&s.router).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    {
        let seen = s.envd.seen.lock().unwrap();
        let users: Vec<(&str, &str)> = seen
            .iter()
            .map(|r| {
                (
                    r.headers["authorization"].to_str().unwrap(),
                    r.uri.rsplit_once("username=").map_or("", |(_, u)| u),
                )
            })
            .collect();
        assert_eq!(
            users,
            [
                ("Basic dXNlcjE6", "user1"),
                ("Basic dXNlcjE6", "user1"),
                ("Basic dXNlcjo=", "user"),
                ("Basic dXNlcjE6", ""),
                ("Basic dXNlcjo=", ""),
            ]
        );
    }
    let before = s.envd.seen.lock().unwrap().len();
    for c in [
        // Another user's home, by default user or by a selected one.
        call(Method::GET, "/files?path=%2Fhome%2Fuser1%2Fkey"),
        call(
            Method::GET,
            "/files?path=%2Fhome%2Fuser%2Fkey&username=user1",
        ),
        call(Method::GET, "/files?path=%2Fhome%2Fuser%2Fkey")
            .header("authorization", "Basic dXNlcjE6"),
        // Two different users, or users outside the fixed set.
        call(Method::GET, "/files?path=key&username=user")
            .header("authorization", "Basic dXNlcjE6"),
        call(Method::GET, "/files?path=key&username=user2"),
        call(Method::GET, "/files?path=key&username=nobody"),
        call(Method::GET, "/files?path=key&username=user&username=user1"),
        call(Method::GET, "/files?path=key").header("authorization", "Basic dXNlcjI6"),
        call(Method::POST, "/filesystem.Filesystem/ListDir")
            .header("authorization", "Basic dXNlcjE6")
            .json(json!({"path":"/home/user"})),
        call(Method::POST, "/process.Process/Start")
            .header("authorization", "Basic dXNlcjE6")
            .stream(start(json!({"cmd":"ls","cwd":"/home/user"}))),
        call(Method::POST, "/process.Process/Start")
            .header("authorization", "Basic cm9vdDo=")
            .stream(start(json!({"cmd":"ls"}))),
    ] {
        assert_eq!(
            error_code(c.send(&s.router).await).await,
            (StatusCode::BAD_REQUEST, "malformed".to_owned())
        );
    }
    assert_eq!(s.envd.seen.lock().unwrap().len(), before);
}

/// GOSH Sandbox §1 "Separate users": a user's file operations go only to that user's own
/// envd, which runs as that user, never to the root envd, which would follow a link the
/// user planted into another user's home; process operations go to the root envd.
#[tokio::test]
async fn file_operations_go_to_the_selected_users_own_envd() {
    let root = envd().await;
    let users = [envd().await, envd().await];
    let access = Arc::new(TestAccess::default());
    let authority = Authority::new(10_000, 100, Instant::now());
    access.tokens.lock().unwrap().insert((1, TOKEN), authority);
    let files = std::array::from_fn(|i| users[i].socket.clone());
    let router = Gateway::new(root.socket.clone(), files, access).router();
    let user1 = "Basic dXNlcjE6";
    for c in [
        call(Method::GET, "/files?path=link&username=user1"),
        call(Method::POST, "/files?path=link")
            .header("authorization", user1)
            .header("content-type", "application/octet-stream"),
        call(Method::POST, "/filesystem.Filesystem/ListDir")
            .header("authorization", user1)
            .json(json!({"path":"/home/user1"})),
        call(Method::POST, "/filesystem.Filesystem/Stat")
            .header("authorization", user1)
            .json(json!({"path":"link"})),
        call(Method::POST, "/process.Process/Start")
            .header("authorization", user1)
            .stream(start(json!({"cmd":"ls"}))),
    ] {
        assert_eq!(c.send(&router).await.status(), StatusCode::OK);
    }
    let paths = |envd: &Envd| -> Vec<String> {
        let seen = envd.seen.lock().unwrap();
        seen.iter()
            .map(|r| r.uri.split('?').next().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        paths(&users[1]),
        [
            "/files",
            "/files",
            "/filesystem.Filesystem/ListDir",
            "/filesystem.Filesystem/Stat"
        ]
    );
    assert!(users[1]
        .seen
        .lock()
        .unwrap()
        .iter()
        .all(|r| r.headers["authorization"] == user1));
    assert_eq!(paths(&root), ["/process.Process/Start"]);
    assert!(paths(&users[0]).is_empty());
}

/// GOSH Sandbox §1 "No CVM root, launcher/admin socket ... from the workload": if the
/// untrusted envd replaces its socket entry with a link, the gateway never follows it to
/// another socket.
#[tokio::test]
async fn a_link_in_place_of_the_envd_socket_is_never_followed() {
    let other = envd().await;
    let dir = tempfile::tempdir().unwrap();
    let link = dir.path().join("envd.sock");
    std::os::unix::fs::symlink(&other.socket, &link).unwrap();
    let access = Arc::new(TestAccess::default());
    let authority = Authority::new(10_000, 100, Instant::now());
    access.tokens.lock().unwrap().insert((1, TOKEN), authority);
    let router = Gateway::new(link.clone(), std::array::from_fn(|_| link.clone()), access).router();
    let response = call(Method::GET, "/files?path=a.txt").send(&router).await;
    assert_eq!(
        error_code(response).await,
        (StatusCode::BAD_GATEWAY, "provider_error".to_owned())
    );
    assert!(other.seen.lock().unwrap().is_empty());
}

fn start(process: Value) -> Value {
    json!({"process": process})
}

#[tokio::test]
async fn start_options_outside_the_subset_are_refused() {
    let s = setup().await;
    let base = json!({"cmd":"/bin/bash","args":["-l","-c","ls"]});
    for body in [
        json!({"process": base, "pty": {"size": {"cols": 80, "rows": 24}}}),
        json!({"process": base, "tag": "x"}),
        json!({"process": base, "stdin": true}),
        json!({"process": base, "extra": 1}),
        json!({"process": {"cmd":"ls","cwd":"/etc"}}),
        json!({"process": {"cmd":"ls","unknown":1}}),
        json!({}),
    ] {
        let response = call(Method::POST, "/process.Process/Start")
            .stream(body.clone())
            .send(&s.router)
            .await;
        assert_eq!(
            error_code(response).await,
            (StatusCode::BAD_REQUEST, "malformed".to_owned()),
            "{body}"
        );
    }
    // A unary content type on a streaming method is refused.
    let response = call(Method::POST, "/process.Process/Start")
        .json(start(base.clone()))
        .send(&s.router)
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // A user selected through the header is refused.
    let response = call(Method::POST, "/process.Process/Start")
        .stream(start(base))
        .header("authorization", "Basic cm9vdDo=")
        .send(&s.router)
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(s.envd.seen.lock().unwrap().is_empty());
}

async fn read_frames(body: &mut Body, count: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut frames = 0;
    while frames < count {
        let frame = body.frame().await.unwrap().unwrap();
        let data = frame.into_data().unwrap();
        out.extend_from_slice(&data);
        frames = count_frames(&out);
    }
    out
}

fn count_frames(bytes: &[u8]) -> usize {
    let (mut at, mut n) = (0, 0);
    while bytes.len() >= at + 5 {
        let len = u32::from_be_bytes(bytes[at + 1..at + 5].try_into().unwrap()) as usize;
        if bytes.len() < at + 5 + len {
            break;
        }
        at += 5 + len;
        n += 1;
    }
    n
}

#[tokio::test]
async fn command_streams_and_only_its_own_process_can_be_attached_or_signalled() {
    let s = setup().await;
    let body = start(
        json!({"cmd":"/bin/bash","args":["-l","-c","ls"],"envs":{"A":"1"},"cwd":"/home/user"}),
    );
    let response = call(Method::POST, "/process.Process/Start")
        .stream(body.clone())
        .header("keepalive-ping-interval", "50")
        .header("connect-protocol-version", "1")
        .send(&s.router)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "application/connect+json"
    );
    let mut stream = response.into_body();
    let first = read_frames(&mut stream, 2).await;
    assert_eq!(count_frames(&first), 2);
    {
        let seen = s.envd.seen.lock().unwrap();
        assert_eq!(seen[0].body[..], frame(0, &body)[..]);
        assert_eq!(seen[0].headers["keepalive-ping-interval"], "50");
        assert_eq!(seen[0].headers["connect-protocol-version"], "1");
        assert!(seen[0].headers.get("x-access-token").is_none());
    }
    for (path, request) in [
        ("/process.Process/Connect", json!({"process":{"pid":42}})),
        (
            "/process.Process/SendSignal",
            json!({"process":{"pid":42},"signal":"SIGNAL_SIGKILL"}),
        ),
        (
            "/process.Process/SendSignal",
            json!({"process":{"pid":42},"signal":15}),
        ),
    ] {
        let c = if path.ends_with("Connect") {
            call(Method::POST, path).stream(request)
        } else {
            call(Method::POST, path).json(request)
        };
        assert_eq!(c.send(&s.router).await.status(), StatusCode::OK, "{path}");
    }
    // The renter's one token selects any workload user, so the lease's processes are the
    // renter's whatever user it names: no application principal is separated here.
    let response = call(Method::POST, "/process.Process/Connect")
        .header("authorization", "Basic dXNlcjE6")
        .stream(json!({"process":{"pid":42}}))
        .send(&s.router)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    for (path, request, status) in [
        (
            "/process.Process/SendSignal",
            json!({"process":{"pid":1},"signal":"SIGNAL_SIGKILL"}),
            StatusCode::NOT_FOUND,
        ),
        (
            "/process.Process/SendSignal",
            json!({"process":{"tag":"x"},"signal":"SIGNAL_SIGKILL"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/process.Process/SendSignal",
            json!({"process":{"pid":42},"signal":"SIGNAL_UNSPECIFIED"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/process.Process/SendSignal",
            json!({"process":{"pid":42},"signal":"SIGNAL_SIGKILL","x":1}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let response = call(Method::POST, path)
            .json(request.clone())
            .send(&s.router)
            .await;
        assert_eq!(response.status(), status, "{request}");
    }
    let response = call(Method::POST, "/process.Process/Connect")
        .stream(json!({"process":{"pid":43}}))
        .send(&s.router)
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    // The process ends: its pid is no longer the lease's.
    s.envd.release_end.notify_one();
    let mut rest = Vec::new();
    while let Some(frame) = stream.frame().await {
        rest.extend_from_slice(&frame.unwrap().into_data().unwrap());
    }
    assert_eq!(count_frames(&rest), 2);
    let response = call(Method::POST, "/process.Process/SendSignal")
        .json(json!({"process":{"pid":42},"signal":"SIGNAL_SIGKILL"}))
        .send(&s.router)
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn stream_is_cut_when_authority_ends() {
    let s = setup().await;
    let response = call(Method::POST, "/process.Process/Start")
        .stream(start(json!({"cmd":"sleep","args":["100"]})))
        .send(&s.router)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.into_body();
    read_frames(&mut stream, 2).await;
    s.authority.revoke();
    // The end frame that envd would send later never reaches the client.
    s.envd.release_end.notify_one();
    let mut rest = Vec::new();
    while let Some(frame) = stream.frame().await {
        match frame {
            Ok(frame) => rest.extend_from_slice(&frame.into_data().unwrap()),
            Err(_) => break,
        }
    }
    assert_eq!(count_frames(&rest), 0, "{rest:?}");
}

/// GOSH Sandbox S3: a known cutoff reached while a process streams withholds its later
/// private bytes.
#[tokio::test]
async fn stream_is_cut_at_a_known_cutoff_before_the_paid_end() {
    let s = setup().await;
    let response = call(Method::POST, "/process.Process/Start")
        .stream(start(json!({"cmd":"sleep","args":["100"]})))
        .send(&s.router)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.into_body();
    read_frames(&mut stream, 2).await;
    s.authority.limit(100);
    s.envd.release_end.notify_one();
    let mut rest = Vec::new();
    while let Some(frame) = stream.frame().await {
        match frame {
            Ok(frame) => rest.extend_from_slice(&frame.into_data().unwrap()),
            Err(_) => break,
        }
    }
    assert_eq!(count_frames(&rest), 0, "{rest:?}");
}

#[tokio::test]
async fn listing_and_stat_are_scoped_to_the_workspace() {
    let s = setup().await;
    for (path, body, status) in [
        (
            "/filesystem.Filesystem/ListDir",
            json!({"path":"/home/user","depth":1}),
            StatusCode::OK,
        ),
        (
            "/filesystem.Filesystem/ListDir",
            json!({"path":"dir"}),
            StatusCode::OK,
        ),
        (
            "/filesystem.Filesystem/Stat",
            json!({"path":"/home/user/a"}),
            StatusCode::OK,
        ),
        (
            "/filesystem.Filesystem/ListDir",
            json!({"path":"/"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/filesystem.Filesystem/Stat",
            json!({"path":"../../proc/1"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/filesystem.Filesystem/ListDir",
            json!({"path":"dir","depth":1,"x":true}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let response = call(Method::POST, path)
            .json(body.clone())
            .send(&s.router)
            .await;
        assert_eq!(response.status(), status, "{path} {body}");
    }
    // Unary methods need the unary content type.
    let response = call(Method::POST, "/filesystem.Filesystem/Stat")
        .stream(json!({"path":"a"}))
        .send(&s.router)
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(s.envd.seen.lock().unwrap().len(), 3);
}

/// Security Protocol S4: the 2 MiB bound covers evidence-bearing application bodies, never
/// workload RPC, so an RPC body above it still reaches envd.
#[tokio::test]
async fn rpc_bodies_carry_no_evidence_bound() {
    let s = setup().await;
    let mut over = call(Method::POST, "/filesystem.Filesystem/Stat").json(json!({}));
    over.body = serde_json::to_vec(&json!({"path":"/home/user/a"})).unwrap();
    over.body.resize(MAX_EVIDENCE_BODY + 1, b' ');
    assert_eq!(over.send(&s.router).await.status(), StatusCode::OK);
    assert_eq!(s.envd.seen.lock().unwrap().len(), 1);
}

/// GOSH Sandbox §1 "check current authority before ... actual private I/O": envd is untrusted and
/// may answer an upload that it has not read yet. The rest of the upload reaches it only under the
/// current authority.
#[tokio::test]
async fn the_rest_of_an_upload_that_envd_answered_needs_the_authority() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for ended in [false, true] {
        let s = setup().await;
        let socket = s.envd.socket.with_extension("early");
        let listener = UnixListener::bind(&socket).unwrap();
        let envd = tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap().0;
            let mut seen = Vec::new();
            while !seen.ends_with(b"before") {
                assert_ne!(stream.read_buf(&mut seen).await.unwrap(), 0);
            }
            let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
            stream.write_all(answer).await.unwrap();
            let _ = stream.read_to_end(&mut seen).await;
            seen
        });
        let access = TestAccess::default();
        let tokens = [((1, TOKEN), s.authority.clone())];
        access.tokens.lock().unwrap().extend(tokens);
        let files = std::array::from_fn(|_| socket.clone());
        let router = Gateway::new(socket, files, Arc::new(access)).router();
        let (parts, sent) = tokio::sync::mpsc::channel(1);
        let sent = futures_util::stream::unfold(sent, |mut sent| async {
            let part: Bytes = sent.recv().await?;
            Some((Ok::<_, std::io::Error>(part), sent))
        });
        let mut request = Request::builder()
            .method("POST")
            .uri("/files?path=a")
            .header("x-access-token", hex(&TOKEN))
            .header("content-type", "application/octet-stream")
            .header("content-length", "11")
            .body(Body::from_stream(sent))
            .unwrap();
        request.extensions_mut().insert(ConnectionId(1));
        parts.send("before".into()).await.unwrap();
        let answered = router.oneshot(request).await.unwrap();
        assert_eq!(answered.status(), StatusCode::OK);
        if ended {
            s.authority.revoke();
        }
        let _ = parts.send("after".into()).await;
        drop(parts);
        let seen = envd.await.unwrap();
        assert_eq!(seen.ends_with(b"beforeafter"), !ended, "{ended}");
    }
}

#[tokio::test]
async fn envd_unavailable_is_reported_without_retry() {
    let s = setup().await;
    let access = Arc::new(TestAccess::default());
    access
        .tokens
        .lock()
        .unwrap()
        .insert((1, TOKEN), s.authority.clone());
    let missing = s.envd.socket.with_extension("missing");
    let router = Gateway::new(
        missing.clone(),
        std::array::from_fn(|_| missing.clone()),
        access,
    )
    .router();
    let response = call(Method::GET, "/files?path=a").send(&router).await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

/// Interfaces §5 pinned Connect subset: an RPC takes no query and exactly one uncompressed
/// envelope of its message.
#[tokio::test]
async fn rpc_with_a_query_or_another_envelope_is_refused() {
    let s = setup().await;
    let process = start(json!({"cmd":"/bin/bash","args":["-l","-c","ls"]}));
    let mut extra = frame(0, &process);
    extra.push(0);
    let mut compressed = call(Method::POST, "/process.Process/Start").stream(process.clone());
    compressed.body = frame(1, &process);
    let mut longer = call(Method::POST, "/process.Process/Start").stream(process.clone());
    longer.body = extra;
    for c in [
        call(Method::POST, "/filesystem.Filesystem/Stat?x=1").json(json!({"path":"a"})),
        compressed,
        longer,
    ] {
        assert_eq!(
            error_code(c.send(&s.router).await).await,
            (StatusCode::BAD_REQUEST, "malformed".to_owned())
        );
    }
    assert!(s.envd.seen.lock().unwrap().is_empty());
}

#[path = "gateway/rpc_body.rs"]
mod rpc_body;
#[path = "gateway/transitions.rs"]
mod transitions;
