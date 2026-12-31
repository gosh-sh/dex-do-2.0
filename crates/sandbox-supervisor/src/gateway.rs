//! The trusted gateway for the pinned E2B/envd base subset (GOSH Sandbox Interfaces §5).
//!
//! Interfaces §5: the gateway, not envd's own token check, is the security boundary. It
//! validates `X-Access-Token` against the scoped credential of the actual checked
//! connection (Interfaces §4.3), enforces current authority at admission and throughout
//! streaming, strips the credential and untrusted authority headers, never follows a
//! redirect and exposes only: `GET`/`POST /files`, `process.Process/Start`, `Connect`
//! and `SendSignal` of the lease's own processes, and `filesystem.Filesystem/ListDir`
//! and `Stat`, on lease-workspace paths. Everything else is `404 not_found`. A request
//! selects one of the fixed workload users ([`crate::launcher::WORKLOAD_USERS`]) through
//! envd's own per-request user (`Authorization: Basic <user>:`, `/files` `username`),
//! `user` by default, never root; its paths stay in that user's home. The file operations
//! (`/files`, `ListDir`, `Stat`) of a user go to that user's own envd, which runs as that
//! user, so the kernel checks every path it opens, including a link the user planted, with
//! that user's permissions; only process operations go to the root envd, which starts each
//! process as the selected user.
//!
//! The selection is the renter's, not an authorization of separate principals: the one
//! access token is the renter's administrative credential (Interfaces §4.3) and may act as
//! any workload user, including `Connect` and `SendSignal` of any process the lease started.
//! What separates the users is Linux: their processes and files, by uid and private homes,
//! not anything the gateway checks.
//!
//! Wire forms are those of the pinned sources (vendored `vendor/e2b`): envd REST
//! `envd.yaml` and Connect RPC with the JSON codec, which both pinned SDKs use.

use crate::{
    authority::Authority,
    error::Refusal,
    launcher::{WORKLOAD_USERS, WORKSPACE},
};
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{header, HeaderMap, HeaderName, Method},
    response::Response,
    Router,
};
use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    os::{fd::AsRawFd, unix::fs::FileTypeExt},
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::net::UnixStream;

/// The identity of one accepted TLS connection, set by the supervisor's listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConnectionId(pub u64);

/// The mark of a response on a connection that holds an access token, with the authority of the
/// token: until that ends, Security Protocol S5 bounds none of its requests, and no new connection
/// takes its place (`crate::serve`).
#[derive(Clone)]
pub struct TokenIssued(pub Arc<Authority>);

/// The lease's access state (Interfaces §4.3).
pub trait Access: Send + Sync + 'static {
    /// The lease authority if `token` is the current access token issued on `connection`.
    fn admit(&self, connection: ConnectionId, token: &[u8; 32]) -> Option<Arc<Authority>>;
}

pub struct Gateway {
    /// The root envd's Unix socket on the host side: process operations.
    envd: PathBuf,
    /// Each workload user's own envd socket, in the order of
    /// [`crate::launcher::WORKLOAD_USERS`]: that user's file operations.
    files: [PathBuf; WORKLOAD_USERS.len()],
    access: Arc<dyn Access>,
    /// Processes the lease started through the gateway and that have not ended, of every
    /// workload user: the renter may attach to or signal any of them.
    pids: Mutex<BTreeSet<u32>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Read,
    Write,
    Start,
    Connect,
    Signal,
    List,
    Stat,
}

impl Op {
    fn route(method: &Method, path: &str) -> Option<Self> {
        Some(match (method, path) {
            (&Method::GET, "/files") => Self::Read,
            (&Method::POST, "/files") => Self::Write,
            (&Method::POST, "/process.Process/Start") => Self::Start,
            (&Method::POST, "/process.Process/Connect") => Self::Connect,
            (&Method::POST, "/process.Process/SendSignal") => Self::Signal,
            (&Method::POST, "/filesystem.Filesystem/ListDir") => Self::List,
            (&Method::POST, "/filesystem.Filesystem/Stat") => Self::Stat,
            _ => return None,
        })
    }

    fn streaming(self) -> bool {
        matches!(self, Self::Start | Self::Connect)
    }

    fn file(self) -> bool {
        matches!(self, Self::Read | Self::Write | Self::List | Self::Stat)
    }
}

/// Request headers passed to envd; every other header is dropped.
const FORWARDED: [&str; 6] = [
    "content-type",
    "content-length",
    "content-encoding",
    "connect-protocol-version",
    "connect-timeout-ms",
    "keepalive-ping-interval",
];
/// Security Protocol S5: the control-message limit of T §17.
const CONTROL_MESSAGE: usize = 64 * 1024;
/// Response headers passed back; `location`, cookies and the rest are dropped.
const RETURNED: [&str; 4] = [
    "content-type",
    "content-length",
    "content-disposition",
    "content-encoding",
];

impl Gateway {
    pub fn new(
        envd: PathBuf,
        files: [PathBuf; WORKLOAD_USERS.len()],
        access: Arc<dyn Access>,
    ) -> Arc<Self> {
        Arc::new(Self {
            envd,
            files,
            access,
            pids: Mutex::new(BTreeSet::new()),
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new().fallback(handle).with_state(self)
    }

    fn pids(&self) -> std::sync::MutexGuard<'_, BTreeSet<u32>> {
        self.pids.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The envd that serves `op` for `user`: never the root envd for a file operation.
    fn socket(&self, op: Op, user: &str) -> &PathBuf {
        if !op.file() {
            return &self.envd;
        }
        let index = USER_AUTHORIZATION
            .iter()
            .position(|(name, _)| *name == user)
            .unwrap_or(0);
        &self.files[index]
    }
}

async fn handle(State(gateway): State<Arc<Gateway>>, request: Request) -> Response {
    match serve(&gateway, request).await {
        Ok(response) => response,
        Err(refusal) => refusal.response(),
    }
}

async fn serve(gateway: &Arc<Gateway>, request: Request) -> Result<Response, Refusal> {
    let op = Op::route(request.method(), request.uri().path()).ok_or(Refusal::NOT_FOUND)?;
    let authority = admit(gateway, &request)?;
    let header_user = header_user(request.headers())?;
    let (parts, body) = request.into_parts();
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    // The process a Connect stream attaches to.
    let mut attached = None;
    let mut user = header_user.unwrap_or(DEFAULT_USER);
    let (uri, body) = match op {
        Op::Read | Op::Write => {
            let (path, query_user) = file_path(parts.uri.query().unwrap_or_default())?;
            user = match (header_user, query_user) {
                (Some(a), Some(b)) if a != b => return Err(Refusal::MALFORMED),
                (a, b) => a.or(b).unwrap_or(DEFAULT_USER),
            };
            if !workspace_path(&path, user) {
                return Err(Refusal::MALFORMED);
            }
            if op == Op::Write
                && !(content_type.starts_with("application/octet-stream")
                    || content_type.starts_with("multipart/form-data"))
            {
                return Err(Refusal::MALFORMED);
            }
            // envd resolves `/files` paths and ownership for the `username` query user,
            // defaulting to root; it ignores `Authorization` there.
            let query = form_urlencoded::Serializer::new(String::new())
                .append_pair("path", &path)
                .append_pair("username", user)
                .finish();
            (format!("/files?{query}"), upload(body, authority.clone()))
        }
        _ => {
            if parts.uri.query().is_some() {
                return Err(Refusal::MALFORMED);
            }
            let wanted = if op.streaming() {
                "application/connect+json"
            } else {
                "application/json"
            };
            if content_type != wanted {
                return Err(Refusal::MALFORMED);
            }
            let bytes = to_bytes(body, usize::MAX)
                .await
                .map_err(|_| Refusal::MALFORMED)?;
            let message = if op.streaming() {
                single_envelope(&bytes).ok_or(Refusal::MALFORMED)?
            } else {
                &bytes[..]
            };
            attached = check_rpc(gateway, op, message, user)?;
            (parts.uri.path().to_owned(), Body::from(bytes))
        }
    };
    // Authority is checked again immediately before dispatch.
    if !authority.current() {
        return Err(Refusal::NOT_READY);
    }
    let mut upstream = http::Request::builder()
        .method(parts.method)
        .uri(uri)
        .header(header::HOST, "localhost")
        // envd runs every operation as the selected workload user, never its default root.
        .header(header::AUTHORIZATION, authorization(user));
    for name in FORWARDED {
        for value in parts.headers.get_all(name) {
            upstream = upstream.header(name, value);
        }
    }
    let upstream = upstream.body(body).map_err(|_| Refusal::MALFORMED)?;
    // An upload still on its way ends with the authority.
    let response = tokio::select! {
        response = send(gateway.socket(op, user), upstream) => response.ok_or(Refusal::ENVD)?,
        () = authority.expire() => return Err(Refusal::NOT_READY),
    };
    let (head, incoming) = response.into_parts();
    let mut headers = HeaderMap::new();
    for name in RETURNED {
        for value in head.headers.get_all(name) {
            headers.append(HeaderName::from_static(name), value.clone());
        }
    }
    let scan = op.streaming().then(|| (gateway.clone(), attached));
    let mut response = Response::new(guarded(incoming, authority, scan));
    *response.status_mut() = head.status;
    *response.headers_mut() = headers;
    Ok(response)
}

/// Interfaces §4.3/§5: the token of this exact connection and current authority.
fn admit(gateway: &Gateway, request: &Request) -> Result<Arc<Authority>, Refusal> {
    let connection = request
        .extensions()
        .get::<ConnectionId>()
        .ok_or(Refusal::NOT_READY)?;
    let mut tokens = request.headers().get_all("x-access-token").iter();
    let token = match (tokens.next(), tokens.next()) {
        (Some(token), None) => decode_token(token.as_bytes()).ok_or(Refusal::NOT_READY)?,
        _ => return Err(Refusal::NOT_READY),
    };
    let authority = gateway
        .access
        .admit(*connection, &token)
        .ok_or(Refusal::NOT_READY)?;
    if !authority.current() {
        return Err(Refusal::NOT_READY);
    }
    Ok(authority)
}

fn decode_token(hex: &[u8]) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in hex.as_chunks::<2>().0.iter().enumerate() {
        let digit = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

/// The user of a request that selects none: E2B's default `user`.
const DEFAULT_USER: &str = "user";
/// envd's `Authorization` of each workload user: Basic of "<name>:", in the order of
/// [`crate::launcher::WORKLOAD_USERS`].
const USER_AUTHORIZATION: [(&str, &str); WORKLOAD_USERS.len()] =
    [("user", "Basic dXNlcjo="), ("user1", "Basic dXNlcjE6")];

fn authorization(user: &str) -> &'static str {
    USER_AUTHORIZATION
        .iter()
        .find(|(name, _)| *name == user)
        .map_or(USER_AUTHORIZATION[0].1, |(_, value)| value)
}

fn workload_user(name: &str) -> Option<&'static str> {
    USER_AUTHORIZATION
        .iter()
        .map(|(n, _)| *n)
        .find(|n| *n == name)
}

/// envd selects its user from `Authorization: Basic <user>:`; only a fixed workload user
/// is accepted, never root (Interfaces §5 "no privileged user"; envd's own default is
/// root). `None` when the request names no user.
fn header_user(headers: &HeaderMap) -> Result<Option<&'static str>, Refusal> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(value), None) => USER_AUTHORIZATION
            .iter()
            .find(|(_, basic)| value == basic)
            .map(|(name, _)| Some(*name))
            .ok_or(Refusal::MALFORMED),
        _ => Err(Refusal::MALFORMED),
    }
}

/// The `/files` query: exactly one `path` and at most one workload `username`; no
/// signed-URL parameters (Interfaces §5 "no ... signed URL bypass").
fn file_path(query: &str) -> Result<(String, Option<&'static str>), Refusal> {
    let mut path = None;
    let mut user = None;
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "path" if path.is_none() => path = Some(value.into_owned()),
            "username" if user.is_none() => {
                user = Some(workload_user(&value).ok_or(Refusal::MALFORMED)?)
            }
            _ => return Err(Refusal::MALFORMED),
        }
    }
    Ok((path.ok_or(Refusal::MALFORMED)?, user))
}

/// A regular path in `user`'s home: relative to it, or absolute inside it, with no `..`
/// component, `~` expansion or NUL.
fn workspace_path(path: &str, user: &str) -> bool {
    let home = format!("{WORKSPACE}/{user}");
    let inside = if path.starts_with('/') {
        path == home || path.starts_with(&format!("{home}/"))
    } else {
        !path.is_empty() && !path.starts_with('~')
    };
    inside && !path.contains('\0') && !path.split('/').any(|c| c == "..")
}

/// One Connect envelope without compression or end-of-stream flag.
fn single_envelope(bytes: &[u8]) -> Option<&[u8]> {
    let (head, message) = bytes.split_at_checked(5)?;
    let length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    (head[0] == 0 && usize::try_from(length).ok()? == message.len()).then_some(message)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcessConfig {
    #[allow(dead_code)]
    cmd: String,
    #[serde(default)]
    #[allow(dead_code)]
    args: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    envs: BTreeMap<String, String>,
    cwd: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartRequest {
    process: ProcessConfig,
    pty: Option<Value>,
    tag: Option<Value>,
    stdin: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selector {
    pid: Option<u32>,
    tag: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectRequest {
    process: Selector,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignalRequest {
    process: Selector,
    signal: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListRequest {
    path: String,
    #[allow(dead_code)]
    depth: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatRequest {
    path: String,
}

fn parse<T: for<'a> Deserialize<'a>>(message: &[u8]) -> Result<T, Refusal> {
    serde_json::from_slice(message).map_err(|_| Refusal::MALFORMED)
}

/// Interfaces §5 `commands.run`, `files.list`: only the supported options, the lease's
/// own processes by pid (no tags, PTY or stdin), paths in `user`'s home.
/// Answers the pid that a Connect request attaches to.
fn check_rpc(
    gateway: &Gateway,
    op: Op,
    message: &[u8],
    user: &str,
) -> Result<Option<u32>, Refusal> {
    let inside = |path: &str| workspace_path(path, user);
    let own = |selector: Selector| -> Result<Option<u32>, Refusal> {
        match (selector.pid, selector.tag) {
            (Some(pid), None) if gateway.pids().contains(&pid) => Ok(Some(pid)),
            (Some(_), None) => Err(Refusal::NOT_FOUND),
            _ => Err(Refusal::MALFORMED),
        }
    };
    let ok = match op {
        Op::Start => {
            let start: StartRequest = parse(message)?;
            start.pty.is_none()
                && start.tag.is_none()
                && start.stdin != Some(true)
                && start.process.cwd.as_deref().is_none_or(inside)
        }
        Op::Connect => return own(parse::<ConnectRequest>(message)?.process),
        Op::Signal => {
            let request: SignalRequest = parse(message)?;
            let known = matches!(
                &request.signal,
                Value::String(s) if s == "SIGNAL_SIGTERM" || s == "SIGNAL_SIGKILL"
            ) || request.signal == json!(15)
                || request.signal == json!(9);
            if !known {
                return Err(Refusal::MALFORMED);
            }
            return own(request.process).map(|_| None);
        }
        Op::List => inside(&parse::<ListRequest>(message)?.path),
        Op::Stat => inside(&parse::<StatRequest>(message)?.path),
        Op::Read | Op::Write => true,
    };
    if ok {
        Ok(None)
    } else {
        Err(Refusal::MALFORMED)
    }
}

/// One request to envd on a fresh connection; never retried (Interfaces §5 "never
/// auto-retry a write or command").
async fn send(
    envd: &PathBuf,
    request: http::Request<Body>,
) -> Option<http::Response<hyper::body::Incoming>> {
    let entry = envd_socket(envd).ok()?;
    let stream = UnixStream::connect(format!("/proc/self/fd/{}", entry.as_raw_fd()))
        .await
        .ok()?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .ok()?;
    tokio::spawn(connection);
    sender.send_request(request).await.ok()
}

/// envd's socket entry itself, never a link: the supervisor must not reach another socket
/// for it (GOSH Sandbox §1 "No CVM root, launcher/admin socket ... from the workload"),
/// even if the untrusted envd replaced the entry. The caller connects through the opened
/// entry, so the checked inode is the one connected. Not `OpenOptions`: on musl `O_ACCMODE`
/// includes `O_PATH`, which `OpenOptions` clears from custom flags, so a socket opens as ENXIO.
fn envd_socket(envd: &PathBuf) -> std::io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    let entry = File::from(rustix::fs::open(
        envd,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    if entry.metadata()?.file_type().is_socket() {
        Ok(entry)
    } else {
        Err(std::io::ErrorKind::InvalidInput.into())
    }
}

/// GOSH Sandbox §1: each part of an upload needs the current authority, also of one that envd has
/// answered before it read all of it.
fn upload(body: Body, authority: Arc<Authority>) -> Body {
    Body::from_stream(body.into_data_stream().map(move |part| match part {
        Ok(_) if !authority.current() => Err(std::io::Error::other("authority ended")),
        part => part.map_err(std::io::Error::other),
    }))
}

/// The response body, cut as soon as authority ends (GOSH Sandbox §1 "at the actual
/// scheduling and I/O boundaries"); for process streams it records the started pid and
/// forgets it at the process end.
fn guarded(
    body: hyper::body::Incoming,
    authority: Arc<Authority>,
    scan: Option<(Arc<Gateway>, Option<u32>)>,
) -> Body {
    struct Guard {
        body: hyper::body::Incoming,
        authority: Arc<Authority>,
        state: tokio::sync::watch::Receiver<bool>,
        scan: Option<(Arc<Gateway>, BytesMut, Option<u32>)>,
        cut: bool,
    }
    let state = authority.subscribe();
    let guard = Guard {
        body,
        authority,
        state,
        scan: scan.map(|(gateway, pid)| (gateway, BytesMut::new(), pid)),
        cut: false,
    };
    Body::from_stream(futures_util::stream::unfold(guard, |mut g| async move {
        if g.cut {
            return None;
        }
        loop {
            if !g.authority.current() {
                g.cut = true;
                return Some((Err(std::io::Error::other("authority ended")), g));
            }
            let frame = tokio::select! {
                frame = g.body.frame() => frame,
                _ = g.state.changed() => continue,
            };
            match frame {
                None => return None,
                Some(Err(e)) => {
                    g.cut = true;
                    return Some((Err(std::io::Error::other(e)), g));
                }
                Some(Ok(frame)) => {
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    if !g.authority.current() {
                        continue;
                    }
                    if let Some((gateway, buffer, pid)) = g.scan.as_mut() {
                        buffer.extend_from_slice(&data);
                        scan_events(gateway, buffer, pid);
                    }
                    return Some((Ok::<Bytes, std::io::Error>(data), g));
                }
            }
        }
    }))
}

/// Reads complete Connect envelopes of `process.ProcessEvent` messages.
/// `pid` is the stream's process: the started one, or the attached one.
fn scan_events(gateway: &Gateway, buffer: &mut BytesMut, pid: &mut Option<u32>) {
    #[derive(Deserialize)]
    struct Message {
        event: Option<Event>,
    }
    #[derive(Deserialize)]
    struct Event {
        start: Option<Start>,
        end: Option<Value>,
    }
    #[derive(Deserialize)]
    struct Start {
        pid: u32,
    }
    while buffer.len() >= 5 {
        let length = u32::from_be_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]);
        let Some(total) = usize::try_from(length).ok().and_then(|l| l.checked_add(5)) else {
            return;
        };
        // The start and the end are control messages. Of a longer envelope only a header with the
        // unread length and the flags of an ignored one is kept.
        if total > CONTROL_MESSAGE && buffer.len() < total {
            let unread = (total - buffer.len()) as u32;
            buffer.truncate(5);
            buffer[0] = 1;
            buffer[1..].copy_from_slice(&unread.to_be_bytes());
            return;
        }
        if buffer.len() < total {
            return;
        }
        let flags = buffer[0];
        let frame = buffer.split_to(total);
        if flags != 0 {
            continue;
        }
        let Ok(Message { event: Some(event) }) = serde_json::from_slice::<Message>(&frame[5..])
        else {
            continue;
        };
        if let (Some(start), None) = (event.start, *pid) {
            gateway.pids().insert(start.pid);
            *pid = Some(start.pid);
        }
        if let (Some(_), Some(ended)) = (event.end, *pid) {
            gateway.pids().remove(&ended);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Security Protocol S5 "no unbounded buffering": an envelope longer than a control message is
    /// not kept, and the events around it are read.
    #[test]
    fn a_long_envelope_of_a_process_stream_is_not_kept() {
        struct Nobody;
        impl Access for Nobody {
            fn admit(&self, _: ConnectionId, _: &[u8; 32]) -> Option<Arc<Authority>> {
                None
            }
        }
        let files = std::array::from_fn(|_| PathBuf::new());
        let gateway = Gateway::new(PathBuf::new(), files, Arc::new(Nobody));
        let output = "A".repeat(1 << 20);
        let mut stream = Vec::new();
        for event in [
            json!({"start":{"pid":7}}),
            json!({"data":{"stdout":output}}),
            json!({"start":{"pid":8}}),
            json!({"end":{"exitCode":0}}),
        ] {
            let message = json!({ "event": event }).to_string();
            stream.push(0);
            stream.extend_from_slice(&(message.len() as u32).to_be_bytes());
            stream.extend_from_slice(message.as_bytes());
        }
        let (mut buffer, mut pid, mut kept) = (BytesMut::new(), None, 0);
        for part in stream.chunks(1000) {
            buffer.extend_from_slice(part);
            scan_events(&gateway, &mut buffer, &mut pid);
            assert_eq!(pid, Some(7));
            kept = kept.max(buffer.len());
        }
        assert!(kept <= 64 * 1024, "{kept}");
        assert!(buffer.is_empty() && gateway.pids().is_empty());
    }
}
