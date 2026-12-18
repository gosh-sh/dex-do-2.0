//! GOSH Sandbox §5 (Customer BYOP): the customer's own subscription login inside the lease.
//!
//! The module only starts the providers' own official clients in the lease workload over the
//! verified process channel (`commands.run`) and presents their output: the OpenAI Codex CLI
//! device authorization and the official Claude Code browser sign-in with its return code. The
//! customer signs in with the provider on their own device; the clients keep their credentials
//! and refresh them in the lease workspace, which lease teardown destroys. This module never
//! reads the credentials, adds no protocol or proxy and runs the clients with the provider API
//! key variables removed, so subscription mode never falls back to API billing. Each call runs
//! as the workload user it names (`None`: E2B's default `user`), so each user's sign-in and
//! credentials stay in that user's own home, which no other workload user can read.

use crate::connection::Exchange;
use crate::envd::{run as start, write, Outcome, Output};
use crate::{Error, Result};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Component;

/// A provider whose official client signs in with a personal subscription.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    /// OpenAI Codex CLI, `codex login --device-auth`.
    Codex,
    /// Anthropic Claude Code, `claude auth login --claudeai`.
    Claude,
}

/// The sign-in the official client reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    /// Signed in with the customer's subscription.
    Subscription,
    /// Signed in another way, such as an API key.
    Other,
    LoggedOut,
}

/// Every command runs with the provider API key variables removed and finds the clients that
/// the official installers put in `~/.local/bin`.
const PREFIX: &str = "unset OPENAI_API_KEY CODEX_API_KEY ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN \
                      CLAUDE_CODE_OAUTH_TOKEN; PATH=\"$HOME/.local/bin:$PATH\"; ";

/// The lease-private pipe on which the waiting Claude Code sign-in reads the return code.
const CODE_PIPE: &str = "\"$HOME/.gosh-subscription/claude-code\"";
const CODE_ENV: &str = "GOSH_SUBSCRIPTION_CODE";

impl Provider {
    fn client(self) -> &'static str {
        match self {
            Provider::Codex => "codex",
            Provider::Claude => "claude",
        }
    }

    /// Everything the client keeps in the user's home: its executable where the official
    /// installers put it, the tree of its archive, and its own configuration, credentials and
    /// state.
    fn files(self) -> &'static str {
        match self {
            Provider::Codex => {
                "\"$HOME/.local/bin/codex\" \"$HOME/.local/share/codex\" \"$HOME/.codex\""
            }
            Provider::Claude => {
                "\"$HOME/.local/bin/claude\" \"$HOME/.local/share/claude\" \"$HOME/.claude\" \
                 \"$HOME/.claude.json\" \"$HOME/.gosh-subscription\""
            }
        }
    }
}

async fn command(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    cmd: &str,
    envs: &BTreeMap<String, String>,
    output: &mut Output<'_>,
) -> Result<Outcome> {
    start(
        exchange,
        token,
        user,
        &format!("{PREFIX}{cmd}"),
        envs,
        None,
        output,
    )
    .await
}

/// Runs `cmd` and returns its exit code and its whole stdout and stderr.
async fn collect(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    cmd: &str,
    envs: &BTreeMap<String, String>,
) -> Result<(i32, Vec<u8>)> {
    let text = std::sync::Mutex::new(Vec::new());
    let mut stdout = |c: &[u8]| text.lock().unwrap_or_else(|e| e.into_inner()).extend(c);
    let mut stderr = |c: &[u8]| text.lock().unwrap_or_else(|e| e.into_inner()).extend(c);
    let mut output = Output {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let outcome = command(exchange, token, user, cmd, envs, &mut output).await?;
    let text = text.into_inner().unwrap_or_else(|e| e.into_inner());
    match outcome {
        Outcome::Finished { exit_code, .. } => Ok((exit_code, text)),
        Outcome::Unknown { .. } => Err(Error::Unresolved),
    }
}

/// Starts the official sign-in and streams its output, which shows the provider's link and,
/// for Codex, the one-time code. The process ends when the sign-in ends. Claude Code then waits
/// for the return code that [`code`] delivers over another verified connection of the lease.
pub async fn login(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    provider: Provider,
    output: &mut Output<'_>,
) -> Result<Outcome> {
    let cmd = match provider {
        Provider::Codex => "codex login --device-auth".to_owned(),
        Provider::Claude => format!(
            "mkdir -p -m 700 \"$HOME/.gosh-subscription\" && rm -f {CODE_PIPE} && \
             mkfifo -m 600 {CODE_PIPE} && exec 3<>{CODE_PIPE} || exit 1; \
             claude auth login --claudeai <&3 3<&-; s=$?; rm -f {CODE_PIPE}; exit $s"
        ),
    };
    command(exchange, token, user, &cmd, &BTreeMap::new(), output).await
}

/// Delivers the return code that the provider showed after the Claude Code browser sign-in to
/// the waiting [`login`]. The code goes in the process environment, not the command line.
pub async fn code(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    code: &str,
) -> Result<()> {
    if code.is_empty() || code.contains(['\n', '\r', '\0']) {
        return Err(Error::Invalid);
    }
    let cmd = format!(
        "[ -p {CODE_PIPE} ] || exit 1; exec 3<>{CODE_PIPE} && printf '%s\\n' \"${CODE_ENV}\" >&3"
    );
    let envs = BTreeMap::from([(CODE_ENV.to_owned(), code.to_owned())]);
    match collect(exchange, token, user, &cmd, &envs).await?.0 {
        0 => Ok(()),
        _ => Err(Error::State("no login waits for a code")),
    }
}

/// The official client's own status.
pub async fn status(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    provider: Provider,
) -> Result<Auth> {
    let cmd = match provider {
        Provider::Codex => "codex login status",
        Provider::Claude => "claude auth status",
    };
    let (exit, text) = collect(exchange, token, user, cmd, &BTreeMap::new()).await?;
    let unknown = Error::Unverified("client status");
    match provider {
        // codex-cli prints one line: "Logged in using ChatGPT" for the subscription sign-in.
        Provider::Codex => {
            let text = String::from_utf8_lossy(&text);
            match (exit, text.trim()) {
                (0, "Logged in using ChatGPT") => Ok(Auth::Subscription),
                (1, "Not logged in") => Ok(Auth::LoggedOut),
                (0, _) => Ok(Auth::Other),
                _ => Err(unknown),
            }
        }
        // Claude Code prints JSON; its own check of a subscription sign-in is
        // `loggedIn === true && authMethod === "claude.ai"`.
        Provider::Claude => {
            let v: serde_json::Value =
                serde_json::from_slice(&text).map_err(|_| unknown.clone())?;
            match (
                v["loggedIn"].as_bool(),
                v["authMethod"].as_str(),
                v["apiProvider"].as_str(),
            ) {
                (Some(true), Some("claude.ai"), Some("firstParty")) => Ok(Auth::Subscription),
                (Some(true), ..) => Ok(Auth::Other),
                (Some(false), ..) => Ok(Auth::LoggedOut),
                _ => Err(unknown),
            }
        }
    }
}

/// The official client's own logout, which removes its credentials from the lease.
pub async fn logout(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    provider: Provider,
) -> Result<()> {
    let cmd = match provider {
        Provider::Codex => "codex logout",
        Provider::Claude => "claude auth logout",
    };
    match collect(exchange, token, user, cmd, &BTreeMap::new())
        .await?
        .0
    {
        0 => Ok(()),
        _ => Err(Error::State("logout failed")),
    }
}

/// Runs the official client with `args` only while it is signed in with the subscription.
pub async fn run(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    provider: Provider,
    args: &[&str],
    output: &mut Output<'_>,
) -> Result<Outcome> {
    if status(exchange, token, user, provider).await? != Auth::Subscription {
        return Err(Error::State("not signed in with a subscription"));
    }
    let mut cmd = format!("exec {}", provider.client());
    for arg in args {
        cmd.push_str(" '");
        cmd.push_str(&arg.replace('\'', "'\\''"));
        cmd.push('\'');
    }
    command(exchange, token, user, &cmd, &BTreeMap::new(), output).await
}

/// The regular files of a `.tar.gz` archive by their path inside it, and the path of its only
/// executable file, or `None` for an archive that is malformed or has an entry that could leave
/// its tree (an absolute or `..` path, a symbolic or hard link), a device or FIFO, or a
/// set-user or set-group ID. The gzip trailer states the size of the tar stream, so nothing
/// beyond the size the archive itself declares is decompressed, and every entry takes at least
/// one 512-byte header of that stream.
fn unpack(archive: &[u8]) -> Option<(BTreeMap<String, Vec<u8>>, String)> {
    let size = u32::from_le_bytes(
        archive
            .get(archive.len().checked_sub(4)?..)?
            .try_into()
            .ok()?,
    );
    let mut stream = Vec::new();
    GzDecoder::new(archive)
        .take(u64::from(size) + 1)
        .read_to_end(&mut stream)
        .ok()?;
    if stream.len() != size as usize {
        return None;
    }
    let mut files = BTreeMap::new();
    let mut client = None;
    for entry in tar::Archive::new(stream.as_slice()).entries().ok()? {
        let mut entry = entry.ok()?;
        let kind = entry.header().entry_type();
        let mode = entry.header().mode().ok()?;
        if mode & 0o6000 != 0 {
            return None;
        }
        let mut parts = Vec::new();
        for part in entry.path().ok()?.components() {
            match part {
                Component::Normal(name) => parts.push(name.to_str()?.to_owned()),
                Component::CurDir => {}
                _ => return None,
            }
        }
        if kind.is_dir() {
            continue;
        }
        if !kind.is_file() || parts.is_empty() {
            return None;
        }
        let path = parts.join("/");
        let mut data = Vec::new();
        entry.read_to_end(&mut data).ok()?;
        if mode & 0o111 != 0 && client.replace(path.clone()).is_some() {
            return None;
        }
        if files.insert(path, data).is_some() {
            return None;
        }
    }
    Some((files, client?))
}

/// GOSH Sandbox Extensions X5: installs the official client of `provider` for `user` from
/// `artifact`, outside the measured image. The artifact is checked against `sha256`, the
/// commitment that the customer's chosen publisher authenticated, before anything reaches the
/// lease; it is written into the user's own home over the E2B file interface and is executable
/// only by that user. The artifact is the client executable itself or, as Codex ships it, a
/// `.tar.gz` archive whose tree is fully checked before its files are written under
/// `.local/share/<client>`; its only executable file becomes the client.
pub async fn install(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    provider: Provider,
    artifact: Vec<u8>,
    sha256: &[u8; 32],
) -> Result<()> {
    if Sha256::digest(&artifact).as_slice() != sha256 {
        return Err(Error::Unverified("artifact commitment"));
    }
    // A relative path is resolved in the home of `user`.
    let client = provider.client();
    let path = format!(".local/bin/{client}");
    let cmd = if artifact.starts_with(&[0x1f, 0x8b]) {
        let (files, executable) = unpack(&artifact).ok_or(Error::Unverified("artifact archive"))?;
        let tree = format!(".local/share/{client}");
        for (file, data) in files {
            write(exchange, token, user, &format!("{tree}/{file}"), data).await?;
        }
        let executable = format!("\"$HOME/{tree}\"/'{}'", executable.replace('\'', "'\\''"));
        format!(
            "chmod -R go= \"$HOME/{tree}\" && mkdir -p \"$HOME/.local/bin\" && \
             cp -- {executable} \"$HOME/{path}\" && chmod 700 {executable} \"$HOME/{path}\""
        )
    } else {
        write(exchange, token, user, &path, artifact).await?;
        format!("chmod 700 \"$HOME/{path}\"")
    };
    match collect(exchange, token, user, &cmd, &BTreeMap::new())
        .await?
        .0
    {
        0 => Ok(()),
        _ => Err(Error::State("install failed")),
    }
}

/// Removes the client of `provider` and everything it keeps in the home of `user`, including
/// its credentials.
pub async fn remove(
    exchange: &mut dyn Exchange,
    token: &[u8; 32],
    user: Option<&str>,
    provider: Provider,
) -> Result<()> {
    let cmd = format!("rm -rf -- {}", provider.files());
    match collect(exchange, token, user, &cmd, &BTreeMap::new())
        .await?
        .0
    {
        0 => Ok(()),
        _ => Err(Error::State("remove failed")),
    }
}
