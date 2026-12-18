//! Test-only client of the daughter's workload API for the QEMU probes: each call goes
//! through the supervisor's own [`Gateway`] to the image's envd, as a renter's call does in
//! production (GOSH Sandbox Interfaces §5), with a test access token on one connection.

#![allow(dead_code)]

use axum::{body::Body, http::Request, Router};
use http_body_util::BodyExt;
use sandbox_supervisor::{
    authority::Authority,
    gateway::{Access, ConnectionId, Gateway},
    launcher::{Launch, WORKLOAD_USERS},
};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

const TOKEN: [u8; 32] = [7; 32];
/// The test lease's authority bound, as the gateway tests use.
const LEASE_S: u64 = 10_000;

struct TestAccess(Arc<Authority>);

impl Access for TestAccess {
    fn admit(&self, connection: ConnectionId, token: &[u8; 32]) -> Option<Arc<Authority>> {
        (connection.0 == 1 && *token == TOKEN).then(|| self.0.clone())
    }
}

/// What a process reported: its pid, its output and whether it exited with status 0.
pub struct Outcome {
    pub ok: bool,
    pub pid: Option<u32>,
    pub output: String,
}

pub struct Client {
    runtime: tokio::runtime::Runtime,
    router: Router,
}

impl Client {
    /// The gateway over the launch's envd sockets, as the supervisor's main makes it.
    pub fn new(launch: &Launch) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let router = runtime.block_on(async {
            let authority = Authority::new(LEASE_S, 0, tokio::time::Instant::now());
            let envd = launch.envd_dir.join("envd.sock");
            let files =
                WORKLOAD_USERS.map(|(name, _)| launch.user_envd_dir(name).join("envd.sock"));
            Gateway::new(envd, files, Arc::new(TestAccess(authority))).router()
        });
        Self { runtime, router }
    }

    fn request(&self, uri: &str, user: &str, content_type: &str, body: Vec<u8>) -> Request<Body> {
        let mut request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("x-access-token", hex(&TOKEN))
            .header("content-type", content_type)
            .body(Body::from(body))
            .unwrap();
        if !user.is_empty() {
            let basic = format!("Basic {}", base64(format!("{user}:").as_bytes()));
            request
                .headers_mut()
                .insert("authorization", basic.parse().unwrap());
        }
        request.extensions_mut().insert(ConnectionId(1));
        request
    }

    /// `process.Process/Start` of `sh -c script` as `user` with the extra environment
    /// `envs`; reads the stream to its end, or only to the first output when `first`.
    pub fn run(&self, user: &str, script: &str, envs: &[(&str, &str)], first: bool) -> Outcome {
        let envs: serde_json::Map<String, Value> = envs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), json!(v)))
            .collect();
        let message = json!({"process": {"cmd": "/bin/sh", "args": ["-c", script], "envs": envs}});
        let message = serde_json::to_vec(&message).unwrap();
        let mut body = vec![0];
        body.extend_from_slice(&(message.len() as u32).to_be_bytes());
        body.extend_from_slice(&message);
        let request = self.request(
            "/process.Process/Start",
            user,
            "application/connect+json",
            body,
        );
        let router = self.router.clone();
        let (outcome, rest) = self.runtime.block_on(async move {
            let mut outcome = Outcome {
                ok: false,
                pid: None,
                output: String::new(),
            };
            let response = match router.oneshot(request).await {
                Ok(response) => response,
                Err(_) => return (outcome, None),
            };
            if !response.status().is_success() {
                outcome.output = format!("status {}", response.status());
                return (outcome, None);
            }
            let mut body = response.into_body();
            let mut buffer = Vec::new();
            let mut ended = false;
            while let Some(Ok(frame)) = body.frame().await {
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                buffer.extend_from_slice(&data);
                while buffer.len() >= 5 {
                    let length =
                        u32::from_be_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]) as usize;
                    if buffer.len() < 5 + length {
                        break;
                    }
                    let flags = buffer[0];
                    let message: Value =
                        serde_json::from_slice(&buffer[5..5 + length]).unwrap_or_default();
                    buffer.drain(..5 + length);
                    if flags & 2 != 0 {
                        if let Some(error) = message.get("error") {
                            outcome.output.push_str(&error.to_string());
                        }
                        continue;
                    }
                    let event = &message["event"];
                    if let Some(pid) = event["start"]["pid"].as_u64() {
                        outcome.pid = u32::try_from(pid).ok();
                    }
                    for stream in ["stdout", "stderr"] {
                        if let Some(text) = event["data"][stream].as_str() {
                            outcome
                                .output
                                .push_str(&String::from_utf8_lossy(&unbase64(text)));
                        }
                    }
                    if let Some(end) = event.get("end") {
                        ended = true;
                        outcome.ok = end["exitCode"].as_i64().unwrap_or(0) == 0
                            && end.get("error").is_none();
                    }
                }
                if first && !outcome.output.is_empty() {
                    return (outcome, Some(body));
                }
            }
            outcome.ok &= ended;
            (outcome, None)
        });
        // A held process keeps its stream open until it ends.
        if let Some(mut body) = rest {
            self.runtime
                .spawn(async move { while let Some(Ok(_)) = body.frame().await {} });
        }
        Outcome {
            output: outcome.output.trim().replace('\n', " | "),
            ..outcome
        }
    }

    /// Repeats `run` until envd answers it; each attempt is one call, no timer. Each new
    /// answer of a failed attempt goes to the console once.
    pub fn ready(&self, user: &str, script: &str) -> Outcome {
        let mut last = String::new();
        loop {
            let outcome = self.run(user, script, &[], false);
            if outcome.ok {
                return outcome;
            }
            if outcome.output != last {
                println!("daughter-probe waiting: {}", outcome.output);
                last = outcome.output;
            }
        }
    }

    /// `POST /files` of `data` to `path` as `user`, through that user's own envd.
    pub fn upload(&self, user: &str, path: &str, data: Vec<u8>) -> bool {
        let uri = format!("/files?path={path}&username={user}");
        let request = self.request(&uri, "", "application/octet-stream", data);
        let router = self.router.clone();
        self.runtime.block_on(async move {
            match router.oneshot(request).await {
                Ok(response) => response.status().is_success(),
                Err(_) => false,
            }
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

fn unbase64(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut n, mut bits) = (0u32, 0);
    for c in text.bytes() {
        let Some(value) = ALPHABET.iter().position(|a| *a == c) else {
            continue;
        };
        n = (n << 6 | value as u32) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
        }
    }
    out
}
