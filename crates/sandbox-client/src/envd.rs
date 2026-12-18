//! Interfaces §5: the base subset of the pinned envd shapes (E2B runtime f32ee8a2,
//! `packages/envd/spec`: `process.proto`, `filesystem.proto`, `envd.yaml`) as Connect JSON and
//! REST over the verified connection, authorized by the scoped `X-Access-Token`. An operation
//! may name one of the lease's fixed workload users through envd's own per-request user
//! (`Authorization: Basic <user>:` for Connect, `username` for `/files`); `None` is E2B's
//! default `user`.

use crate::connection::{call, Exchange};
use crate::{Error, Result};
use base64::Engine;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const TOKEN_HEADER: &str = "X-Access-Token";
const START: &str = "/process.Process/Start";
const CONNECT: &str = "/process.Process/Connect";
const SEND_SIGNAL: &str = "/process.Process/SendSignal";
const LIST_DIR: &str = "/filesystem.Filesystem/ListDir";
const FILES: &str = "/files";

fn headers(
    token: &[u8; 32],
    content_type: &str,
    user: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut headers = vec![
        (TOKEN_HEADER, hex::encode(token)),
        ("content-type", content_type.to_owned()),
        ("connect-protocol-version", "1".to_owned()),
    ];
    if let Some(user) = user {
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("{user}:"));
        headers.push(("authorization", format!("Basic {basic}")));
    }
    headers
}

/// The terminal outcome of a command stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The process's `EndEvent`.
    Finished {
        pid: Option<u32>,
        exit_code: i32,
        exited: bool,
        status: String,
        error: Option<String>,
    },
    /// The stream ended without an `EndEvent`: the effect is unknown and is never redispatched.
    Unknown { pid: Option<u32> },
}

/// The command's output as it streams.
pub struct Output<'a> {
    pub stdout: &'a mut (dyn for<'b> FnMut(&'b [u8]) + Send),
    pub stderr: &'a mut (dyn for<'b> FnMut(&'b [u8]) + Send),
}

/// One Connect envelope: flags, big-endian length, message.
pub fn envelope(message: &[u8]) -> Vec<u8> {
    let mut o = vec![0];
    o.extend_from_slice(&(message.len() as u32).to_be_bytes());
    o.extend_from_slice(message);
    o
}

struct Stream<'a, 'b> {
    buffer: Vec<u8>,
    pid: Option<u32>,
    end: Option<Outcome>,
    broken: bool,
    output: &'a mut Output<'b>,
}

impl Stream<'_, '_> {
    fn push(&mut self, chunk: &[u8]) {
        self.buffer.extend_from_slice(chunk);
        while self.buffer.len() >= 5 {
            let len = u32::from_be_bytes([
                self.buffer[1],
                self.buffer[2],
                self.buffer[3],
                self.buffer[4],
            ]);
            let Some(end) = usize::try_from(len).ok().and_then(|len| len.checked_add(5)) else {
                self.broken = true;
                return;
            };
            let Some(message) = self.buffer.get(5..end) else {
                return;
            };
            let flags = self.buffer[0];
            let message: Option<Value> = serde_json::from_slice(message).ok();
            self.buffer.drain(..end);
            match (flags, message) {
                // The end-of-stream message carries no event.
                (0x02, Some(_)) => {}
                (0x00, Some(m)) => self.event(&m["event"]),
                _ => self.broken = true,
            }
        }
    }

    fn event(&mut self, e: &Value) {
        let bytes = |v: &Value| {
            v.as_str()
                .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
        };
        if self.end.is_some() {
            self.broken = true;
        } else if let Some(start) = e.get("start") {
            self.pid = start["pid"].as_u64().and_then(|p| u32::try_from(p).ok());
        } else if let Some(data) = e.get("data") {
            match (bytes(&data["stdout"]), bytes(&data["stderr"])) {
                (Some(b), None) => (self.output.stdout)(&b),
                (None, Some(b)) => (self.output.stderr)(&b),
                _ => self.broken = true,
            }
        } else if let Some(end) = e.get("end") {
            // proto3 JSON omits default values.
            let exit_code = end.get("exitCode").map_or(Some(0), |c| c.as_i64());
            match exit_code.and_then(|c| i32::try_from(c).ok()) {
                Some(exit_code) => {
                    self.end = Some(Outcome::Finished {
                        pid: self.pid,
                        exit_code,
                        exited: end["exited"].as_bool().unwrap_or(false),
                        status: end["status"].as_str().unwrap_or("").to_owned(),
                        error: end["error"].as_str().map(str::to_owned),
                    })
                }
                None => self.broken = true,
            }
        } else if e.get("keepalive").is_none() {
            self.broken = true;
        }
    }
}

async fn stream(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    path: &str,
    request: Value,
    output: &mut Output<'_>,
) -> Result<Outcome> {
    let mut s = Stream {
        buffer: Vec::new(),
        pid: None,
        end: None,
        broken: false,
        output,
    };
    let result = exchange
        .request(
            http::Method::POST,
            path,
            &headers(token, "application/connect+json", user),
            envelope(request.to_string().as_bytes()),
            &mut |chunk| s.push(chunk),
        )
        .await;
    match result {
        Ok(200) if !s.broken && s.buffer.is_empty() => {
            Ok(s.end.unwrap_or(Outcome::Unknown { pid: s.pid }))
        }
        // A refusal before the stream starts dispatches nothing.
        Ok(status) if status != 200 => Err(Error::Status(status)),
        _ => Ok(Outcome::Unknown { pid: s.pid }),
    }
}

/// `commands.run`: Process.Start of `/bin/bash -l -c cmd` (the E2B 2.63.0 command shape) as
/// `user`, with the stream's output and its known or unknown terminal outcome.
pub async fn run(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    cmd: &str,
    envs: &BTreeMap<String, String>,
    cwd: Option<&str>,
    output: &mut Output<'_>,
) -> Result<Outcome> {
    let mut process = json!({ "cmd": "/bin/bash", "args": ["-l", "-c", cmd], "envs": envs });
    if let Some(cwd) = cwd {
        process["cwd"] = json!(cwd);
    }
    stream(
        exchange,
        token,
        user,
        START,
        json!({ "process": process }),
        output,
    )
    .await
}

/// Process.Connect to the same scoped process by its pid (no tag selector).
pub async fn attach(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    pid: u32,
    output: &mut Output<'_>,
) -> Result<Outcome> {
    let request = json!({ "process": { "pid": pid } });
    stream(exchange, token, None, CONNECT, request, output).await
}

/// Process.SendSignal SIGTERM or SIGKILL to the same scoped process.
pub async fn signal(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    pid: u32,
    kill: bool,
) -> Result<()> {
    let signal = if kill {
        "SIGNAL_SIGKILL"
    } else {
        "SIGNAL_SIGTERM"
    };
    let request = json!({ "process": { "pid": pid }, "signal": signal });
    unary(exchange, token, None, SEND_SIGNAL, request)
        .await
        .map(|_| ())
}

async fn unary(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    path: &str,
    request: Value,
) -> Result<Value> {
    let (status, body) = call(
        exchange,
        http::Method::POST,
        path,
        &headers(token, "application/json", user),
        request.to_string().into_bytes(),
    )
    .await?;
    if status != 200 {
        return Err(Error::Status(status));
    }
    serde_json::from_slice(&body).map_err(|_| Error::Unverified("envd response"))
}

/// One directory entry of ListDir or an upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub path: String,
    /// `file`, `dir` or `symlink`.
    pub kind: String,
    pub size: Option<u64>,
}

/// `files.list`: Filesystem.ListDir of one directory level as `user`.
pub async fn list(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    path: &str,
) -> Result<Vec<Entry>> {
    checked(path)?;
    let request = json!({ "path": path, "depth": 1 });
    let value = unary(exchange, token, user, LIST_DIR, request).await?;
    let entries = match value.get("entries") {
        None => return Ok(Vec::new()),
        Some(Value::Array(entries)) => entries,
        Some(_) => return Err(Error::Unverified("envd response")),
    };
    entries
        .iter()
        .map(|e| {
            let kind = match e["type"].as_str() {
                Some("FILE_TYPE_FILE") => "file",
                Some("FILE_TYPE_DIRECTORY") => "dir",
                Some("FILE_TYPE_SYMLINK") => "symlink",
                _ => return Err(Error::Unverified("envd entry")),
            };
            // proto3 JSON writes int64 as a decimal string.
            let size = match &e["size"] {
                Value::Null => Some(0),
                Value::String(s) => s.parse().ok(),
                v => v.as_u64(),
            };
            Ok(Entry {
                name: text(&e["name"])?,
                path: text(&e["path"])?,
                kind: kind.to_owned(),
                size: Some(size.ok_or(Error::Unverified("envd entry"))?),
            })
        })
        .collect()
}

fn text(v: &Value) -> Result<String> {
    v.as_str()
        .map(str::to_owned)
        .ok_or(Error::Unverified("envd entry"))
}

/// A path the gateway resolves inside the lease workspace: nonempty, no NUL.
fn checked(path: &str) -> Result<()> {
    if path.is_empty() || path.contains('\0') {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn query(path: &str, user: Option<&str>) -> String {
    let mut q = String::from("?path=");
    let encode = |q: &mut String, value: &str| {
        for b in value.bytes() {
            if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
                q.push(b as char);
            } else {
                q.push_str(&format!("%{b:02X}"));
            }
        }
    };
    encode(&mut q, path);
    if let Some(user) = user {
        q.push_str("&username=");
        encode(&mut q, user);
    }
    q
}

/// `files.read`: GET /files of one regular file as `user`.
pub async fn read(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    path: &str,
) -> Result<Vec<u8>> {
    checked(path)?;
    let headers = [(TOKEN_HEADER, hex::encode(token))];
    let target = format!("{FILES}{}", query(path, user));
    let (status, body) = call(exchange, http::Method::GET, &target, &headers, Vec::new()).await?;
    if status != 200 {
        return Err(Error::Status(status));
    }
    Ok(body)
}

/// `files.write`: POST /files with the raw content, owned by `user`. A lost response leaves the
/// write unknown and it is not resent.
pub async fn write(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    path: &str,
    data: Vec<u8>,
) -> Result<Vec<Entry>> {
    checked(path)?;
    let headers = [
        (TOKEN_HEADER, hex::encode(token)),
        ("content-type", "application/octet-stream".to_owned()),
    ];
    let target = format!("{FILES}{}", query(path, user));
    let (status, body) = call(exchange, http::Method::POST, &target, &headers, data)
        .await
        .map_err(|_| Error::Unresolved)?;
    if status != 200 {
        return Err(Error::Status(status));
    }
    let entries: Vec<Value> =
        serde_json::from_slice(&body).map_err(|_| Error::Unverified("envd response"))?;
    entries
        .iter()
        .map(|e| {
            Ok(Entry {
                name: text(&e["name"])?,
                path: text(&e["path"])?,
                kind: text(&e["type"])?,
                size: None,
            })
        })
        .collect()
}
