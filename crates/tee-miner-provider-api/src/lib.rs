//! Provider interface and the profile-constrained HTTPS transport from spec §11.

use async_trait::async_trait;
use bytes::Bytes;
use futures_core::Stream;
use futures_util::StreamExt;
use http::{
    header::{ACCEPT_ENCODING, CONTENT_LENGTH, HOST, USER_AGENT},
    HeaderMap, HeaderName, HeaderValue, Method,
};
use reqwest::{tls::TlsInfo, Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::{
    any::Any,
    collections::BTreeMap,
    fmt, io,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::Zeroizing;

const AUXILIARY_LIMIT: usize = 4 * 1024 * 1024;
const AUXILIARY_TIMEOUT: Duration = Duration::from_secs(30);
const USER_AGENT_VALUE: &str = concat!("tee-miner/", env!("CARGO_PKG_VERSION"));
// The specified PluginError enum has no internal-error variant. Keep it intact
// and reserve one exact, nonsecret value for the §11.4 rule-violation mapping.
const RULE_VIOLATION: &str = "tee-miner: internal origin rule violation";

pub mod daughter_locator;
pub mod endpoint;
pub mod seller_config;

#[derive(Clone)]
pub struct Profile {
    pub id: String,
    pub origins: BTreeMap<String, String>,
    pub params: serde_json::Value,
    /// The profile `region` (technical section 4), if any.
    pub region: Option<String>,
    /// The `data_policy` of an inference profile (section 4); console
    /// profiles (section 22) have none.
    pub data_policy: Option<String>,
    /// The profile `request_overrides` merge patch (section 4), if any.
    pub request_overrides: Option<serde_json::Value>,
}

#[derive(Clone)]
pub struct ModelEntry {
    pub canonical: String,
    pub provider_model: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyOrigin {
    Miner,
    Operator,
}

pub struct Session {
    pub key_origin: KeyOrigin,
    pub key_id: Option<String>,
    pub state: Box<dyn Any + Send + Sync>,
}

/// Records console-authenticated progress in process memory before a task can fail.
/// Resource identifiers come only from this deployment's authenticated receipts.
pub trait DeployProgress: Send + Sync {
    fn record(&self, step: DeployStep, machine_id: Option<&str>, image_id: Option<&str>);
}

/// The authenticated order's resource label and optional daughter discovery bytes.
pub struct OrderLabel<'a> {
    pub digest: &'a str,
    pub daughter_locator: Option<[u8; 40]>,
}

impl<'a> From<&'a str> for OrderLabel<'a> {
    fn from(digest: &'a str) -> Self {
        Self {
            digest,
            daughter_locator: None,
        }
    }
}

#[async_trait]
pub trait ConsolePlugin: Send + Sync {
    fn name(&self) -> &'static str;
    /// The exact bytes of this plugin's adapter artifact, whose SHA-256 is the
    /// `adapter_release_id` of its daughter hosting profiles (GOSH Sandbox Extensions X14).
    fn adapter(&self) -> &'static [u8];
    fn check_profile(&self, profile: &Profile) -> Result<(), String>;
    /// Activate a console session using the module operator's account credential.
    /// Return a daughter tenant commitment only if the authenticated console proves the
    /// stable tenant identity and authority to see all daughter order resources and
    /// operations in its scope (canon change C5.11).
    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<(Session, Option<[u8; 32]>), PluginError>;
    async fn deploy(
        &self,
        net: &Origins,
        session: &Session,
        image: &[u8],
        plan: &serde_json::Value,
        label: OrderLabel<'_>,
        progress: &dyn DeployProgress,
    ) -> Result<Machine, DeployFailure>;
    async fn inspect(
        &self,
        net: &Origins,
        session: &Session,
        machine_id: &str,
    ) -> Result<Machine, PluginError>;
    async fn stop(
        &self,
        net: &Origins,
        session: &Session,
        machine_id: &str,
    ) -> Result<(), PluginError>;
    /// Check reuse eligibility without mutating the exact machine.
    async fn check_reuse(
        &self,
        net: &Origins,
        session: &Session,
        machine_id: &str,
    ) -> Result<(), PluginError>;
    /// Discover all resources carrying the exact order label in this account.
    async fn find(
        &self,
        net: &Origins,
        session: &Session,
        label: &str,
    ) -> Result<ConsoleResources, PluginError>;
    /// Reconcile every operation for this exact order in the authenticated console session,
    /// including operations submitted before restart. Return `None` if complete coverage
    /// cannot be proved. An empty list requires proof that no operations were submitted.
    /// Daughter adapters also need to account for every resource, including ephemeral disks,
    /// through order discovery and confirmed deletion across restart.
    async fn order_operation_results(
        &self,
        _net: &Origins,
        _session: &Session,
        _label: &str,
    ) -> Option<Vec<ProviderOperationResult>> {
        None
    }
    /// Delete this exact unused machine or an authorized daughter and its ephemeral disks
    /// (section 22.6), succeeding only after console-confirmed absence. Here and in
    /// `delete_image`, `PluginError::Provider` is only the answer to the deletion itself.
    async fn delete_machine(
        &self,
        net: &Origins,
        session: &Session,
        machine_id: &str,
    ) -> Result<(), PluginError>;
    /// Delete the exact image, succeeding only after console-confirmed absence.
    async fn delete_image(
        &self,
        net: &Origins,
        session: &Session,
        image_id: &str,
    ) -> Result<(), PluginError>;
}

/// Provider-authenticated result of an operation matched to its original request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderOperationResult {
    Succeeded,
    FinalRefusal,
    /// The provider proves the request never took effect and cannot do so later.
    NoEffect,
    Unknown,
}

/// Console-confirmed resources carrying one order's label.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsoleResources {
    pub machine_ids: Vec<String>,
    pub image_ids: Vec<String>,
}

pub struct Machine {
    pub machine_id: String,
    pub address: String,
    pub running: bool,
    /// The release image that `deploy` uploaded and started; from `inspect`,
    /// the image the console reports the machine booted from, `None` only when
    /// the console names none.
    pub image_id: Option<String>,
}

/// A failed `ConsolePlugin::deploy`: the step that failed and the console IDs
/// the deployment obtained so far (technical section 22.6).
#[derive(Debug)]
pub struct DeployFailure {
    pub step: DeployStep,
    pub error: PluginError,
    pub machine_id: Option<String>,
    pub image_id: Option<String>,
}

/// The failed step of `ConsolePlugin::deploy` (technical section 22.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeployStep {
    /// Refused before the first console mutation: nothing was created.
    Request,
    /// The machine order was sent; the machine did not become ready.
    Order,
    /// The machine was ready; the image upload was not accepted.
    Upload,
    /// The upload was accepted; the machine did not start from the image.
    Start,
}

/// Technical section 3.5: the kernel names of the candidates for the state
/// disk, in their byte order, from `sys_block` (`/sys/block`) and `dev`
/// (`/dev`): the whole disks that the provider presents, on any bus, that are
/// neither removable nor read-only, begin with `TMSTATE1` or hold no
/// partition, and are not the cloud-init medium, `sr0` (the init reads it). A
/// disk that the provider presents has a `device`; loop and RAM disks have none.
/// A disk has a device number, its `dev`; the kernel lists each path of a
/// multipath NVMe disk hidden, without one and without a node, beside the disk.
/// A partition of a disk is a child entry of its directory with a `partition`
/// file; the disk the VM boots from always holds one, and a sealed slot 0 may
/// parse as one. Only a disk with a partition is read. One whose node the
/// caller may not open is none of its candidates: the init runs as root, and
/// the miner opens only the candidates that the init handed to it.
pub fn state_disk_candidates(
    sys_block: &std::path::Path,
    dev: &std::path::Path,
) -> std::io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(sys_block)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let set = |flag: &str| -> std::io::Result<bool> {
            Ok(std::fs::read_to_string(path.join(flag))?.trim() == "1")
        };
        let partitioned = || -> std::io::Result<bool> {
            for child in std::fs::read_dir(&path)? {
                if child?.path().join("partition").exists() {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        let sealed = || -> std::io::Result<bool> {
            let mut head = [0; 8];
            match std::fs::File::open(dev.join(name)) {
                Ok(mut disk) => std::io::Read::read_exact(&mut disk, &mut head)?,
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Ok(false)
                }
                Err(error) => return Err(error),
            }
            Ok(&head == b"TMSTATE1")
        };
        if name != "sr0"
            && path.join("device").exists()
            && path.join("dev").exists()
            && !set("removable")?
            && !set("ro")?
            && (!partitioned()? || sealed()?)
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// Select a public address using the fixed IANA 2025-10-09 special-purpose
/// registries: IPv4 first, then the numerically lowest address in that family.
/// Eligibility is a candidate classification, not proof of reachability.
pub fn select_public_ip(addresses: impl IntoIterator<Item = IpAddr>) -> Option<IpAddr> {
    const V4_DENY: &[(u32, u32)] = &[
        (0x0000_0000, 8),  // 0.0.0.0/8
        (0x0a00_0000, 8),  // 10.0.0.0/8
        (0x6440_0000, 10), // 100.64.0.0/10
        (0x7f00_0000, 8),  // 127.0.0.0/8
        (0xa9fe_0000, 16), // 169.254.0.0/16
        (0xac10_0000, 12), // 172.16.0.0/12
        (0xc000_0000, 24), // 192.0.0.0/24
        (0xc000_0200, 24), // 192.0.2.0/24
        (0xc058_6300, 24), // 192.88.99.0/24
        (0xc0a8_0000, 16), // 192.168.0.0/16
        (0xc612_0000, 15), // 198.18.0.0/15
        (0xc633_6400, 24), // 198.51.100.0/24
        (0xcb00_7100, 24), // 203.0.113.0/24
        (0xe000_0000, 4),  // Multicast.
        (0xf000_0000, 4),  // Reserved, including limited broadcast.
    ];
    const V6_ALLOW: &[(u128, u32)] = &[
        (0x0064_ff9b_0000_0000_0000_0000_0000_0000, 96),
        (0x2001_0001_0000_0000_0000_0000_0000_0001, 128),
        (0x2001_0001_0000_0000_0000_0000_0000_0002, 128),
        (0x2001_0001_0000_0000_0000_0000_0000_0003, 128),
        (0x2001_0003_0000_0000_0000_0000_0000_0000, 32),
        (0x2001_0004_0112_0000_0000_0000_0000_0000, 48),
        (0x2001_0020_0000_0000_0000_0000_0000_0000, 28),
        (0x2001_0030_0000_0000_0000_0000_0000_0000, 28),
    ];
    const V6_DENY: &[(u128, u32)] = &[
        (0x2001_0000_0000_0000_0000_0000_0000_0000, 23),
        (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32),
        (0x2002_0000_0000_0000_0000_0000_0000_0000, 16),
        (0x3fff_0000_0000_0000_0000_0000_0000_0000, 20),
    ];
    addresses
        .into_iter()
        .filter(|address| match *address {
            IpAddr::V4(address) => {
                let value = u32::from(address);
                // These globally reachable hosts override the /24 assignment.
                matches!(value, 0xc000_0009 | 0xc000_000a)
                    || !V4_DENY
                        .iter()
                        .any(|(prefix, length)| value >> (32 - length) == prefix >> (32 - length))
            }
            IpAddr::V6(address) => {
                let value = u128::from(address);
                // More-specific global entries override 2001::/23; the NAT64
                // global entry is also eligible outside ordinary 2000::/3.
                V6_ALLOW
                    .iter()
                    .any(|(prefix, length)| value >> (128 - length) == prefix >> (128 - length))
                    || (value >> 125 == 1
                        && !V6_DENY.iter().any(|(prefix, length)| {
                            value >> (128 - length) == prefix >> (128 - length)
                        }))
            }
        })
        .min()
}

pub type OperationId = [u8; 32];

/// Public identity of the session that authorized an operation (technical
/// section 11.2).
/// It is not a credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRef {
    pub key_origin: KeyOrigin,
    pub key_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct OperationSnapshot {
    pub operation_id: OperationId,
    pub original_session: SessionRef,
}

/// The operation identity that the core fixes before `prepare` (technical
/// section 10.6, step 4, and section 11.2); it never changes.
#[derive(Clone, Debug)]
pub struct OperationHandle {
    snapshot: OperationSnapshot,
}

impl OperationHandle {
    pub fn new(operation_id: OperationId, original_session: SessionRef) -> Self {
        Self {
            snapshot: OperationSnapshot {
                operation_id,
                original_session,
            },
        }
    }

    pub fn snapshot(&self) -> OperationSnapshot {
        self.snapshot.clone()
    }
}

pub struct Request {
    pub origin: String,
    pub subdomain: Option<String>,
    pub method: Method,
    pub path: String,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Vec<u8>,
}

/// Stream format in which the core forms keep-alives and the terminal error
/// (technical section 10.6, steps 8 and 11).
pub enum StreamFormat {
    /// SSE comment keep-alive; chunk with `error` and `finish_reason: "error"`.
    OpenAiChatCompletions,
}

/// An error reported by the provider.
pub struct ProviderError {
    pub provider_code: Option<u32>,
    /// Provider text; the core truncates it to 1 KiB.
    pub raw: String,
}

/// Response progress events that the parser passes to the core while it reads the body.
pub trait Progress: Send {
    /// A fragment of response content arrived; service events are not content.
    fn content(&mut self);
    /// The provider reported an error in a stream event or a body field.
    fn provider_error(&mut self, error: ProviderError);
    /// The parser has read the end of the response in the provider's protocol
    /// (technical section 11.2, rule 9); the core uses it only to decide how the
    /// stream ended (section 10.6, step 11).
    fn terminated(&mut self);
}

#[derive(Clone)]
pub struct Head {
    pub status: u16,
    pub headers: HeaderMap,
    pub peer_certificate: Bytes,
}

pub struct Prepared {
    pub request: Request,
    pub stream: bool,
    pub decoder: Option<Box<dyn Decoder>>,
    pub parser: Box<dyn Parser>,
}

pub trait Decoder: Send {
    fn decode(&mut self, chunk: Bytes) -> Result<Bytes, PluginError>;
    fn finish(&mut self) -> Result<Bytes, PluginError>;
    /// The provider's `Content-Type` as the tool receives it (technical section
    /// 11.2, rule 2); `None` forwards no `Content-Type`.
    fn content_type(&self, value: HeaderValue) -> Option<HeaderValue> {
        Some(value)
    }
}

/// The decoder of technical section 11.2, rule 2: every whole occurrence of a
/// secret of the session becomes `[REDACTED]` in the response body and its
/// `Content-Type`, so neither the seller program nor the parser gets it. The
/// end of the last unfinished line after the last replacement, at most the
/// secret's length minus one byte, waits for the next fragment, so how many
/// bytes wait does not depend on the secret's bytes. A secret has no line
/// ending, so a secret split between fragments begins in the bytes that wait,
/// and a complete event never waits.
pub struct SecretRedactor {
    secret: Zeroizing<Vec<u8>>,
    held: Vec<u8>,
}

impl SecretRedactor {
    /// `None` for a secret that is empty, which every position would match, or
    /// that has a line ending, which the held end could split.
    pub fn new(secret: &[u8]) -> Option<Self> {
        if secret.is_empty() || secret.iter().any(|&byte| byte == b'\n' || byte == b'\r') {
            return None;
        }
        Some(Self {
            secret: Zeroizing::new(secret.to_vec()),
            held: Vec::new(),
        })
    }
}

/// `bytes` with every whole occurrence of `secret` replaced by `[REDACTED]`,
/// and the bytes after the last occurrence. Comparing the first byte before
/// the whole secret saves a `memcmp` call at every other byte, which makes one
/// event about three times faster.
fn replaced<'a>(bytes: &'a [u8], secret: &[u8]) -> (Vec<u8>, &'a [u8]) {
    let first = secret[0];
    let mut out = Vec::with_capacity(bytes.len());
    let mut from = 0;
    while let Some(at) =
        (from..bytes.len()).find(|&at| bytes[at] == first && bytes[at..].starts_with(secret))
    {
        out.extend_from_slice(&bytes[from..at]);
        out.extend_from_slice(b"[REDACTED]");
        from = at + secret.len();
    }
    out.extend_from_slice(&bytes[from..]);
    (out, &bytes[from..])
}

impl Decoder for SecretRedactor {
    fn decode(&mut self, chunk: Bytes) -> Result<Bytes, PluginError> {
        self.held.extend_from_slice(&chunk);
        let (mut out, rest) = replaced(&self.held, &self.secret);
        let line = rest
            .iter()
            .rposition(|&byte| byte == b'\n' || byte == b'\r')
            .map_or(0, |at| at + 1);
        let keep = (rest.len() - line).min(self.secret.len() - 1);
        out.truncate(out.len() - keep);
        self.held.drain(..self.held.len() - keep);
        Ok(Bytes::from(out))
    }

    fn finish(&mut self) -> Result<Bytes, PluginError> {
        // The held bytes are shorter than the secret, so they are not the secret.
        Ok(Bytes::from(std::mem::take(&mut self.held)))
    }

    fn content_type(&self, value: HeaderValue) -> Option<HeaderValue> {
        HeaderValue::from_bytes(&replaced(value.as_bytes(), &self.secret).0).ok()
    }
}

pub type Body = Pin<Box<dyn Stream<Item = Bytes> + Send>>;

/// The upstream stream exposed to the miner core. Dropping it cancels the
/// upstream response; the core owns its idle and whole-request deadlines.
pub type ProviderBody = Pin<Box<dyn Stream<Item = Result<Bytes, PluginError>> + Send>>;

#[async_trait]
pub trait Parser: Send {
    async fn parse(
        &mut self,
        net: &Origins,
        session: &Session,
        head: &Head,
        body: Body,
        progress: &mut dyn Progress,
    ) -> Outcome;
}

/// The bound of the complete encoded ordinary receipt envelope, its Base64
/// and signature included (technical section 12.2).
pub const RECEIPT_ENVELOPE_BYTES: usize = 64 * 1024;

#[derive(Default)]
pub struct Outcome {
    pub terminated: bool,
    pub error: bool,
    /// A command for the buyer's program in the response does not parse (technical section 10.6, step 13).
    pub malformed: bool,
    pub upstream_id: Option<String>,
    pub model_reported: Option<String>,
    pub usage: Option<Box<RawValue>>,
    pub input_tokens: Option<u64>,
    /// Part of `input_tokens` read from the provider cache; 0 when the provider does not report it.
    pub cached_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub provenance: Option<Box<RawValue>>,
    /// X6: the exact raw provider receipt of a protected outcome, when its
    /// admitted profile requires one; ordinary outcomes have none.
    pub provider_receipt: Option<Vec<u8>>,
    /// Provider metadata over the receipt bound was left out before its
    /// allocation: the outcome is unqualified (technical section 12.2).
    pub oversized: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpendScope {
    Key,
    Account,
}

pub struct Spend {
    pub scope: SpendScope,
    pub data: Box<RawValue>,
}

#[derive(Debug)]
pub enum PluginError {
    BadCredential(String),
    BadRequest(String),
    Provider(u16),
    Transport(String),
    Timeout,
}

impl PluginError {
    /// Whether this is a core-detected plugin rule violation (§11.4), which
    /// must map to 500 internal rather than an upstream transport failure.
    pub fn is_internal(&self) -> bool {
        matches!(self, Self::Transport(message) if message == RULE_VIOLATION)
    }
}

impl fmt::Display for PluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadCredential(message) | Self::BadRequest(message) | Self::Transport(message) => {
                f.write_str(message)
            }
            Self::Provider(status) => write!(f, "provider returned HTTP {status}"),
            Self::Timeout => f.write_str("provider request timed out"),
        }
    }
}

impl std::error::Error for PluginError {}

#[derive(Clone)]
struct Origin {
    host: String,
    port: Option<u16>,
    wildcard: bool,
}

impl Origin {
    fn parse(value: &str) -> Result<Self, String> {
        let authority = value
            .strip_prefix("https://")
            .ok_or_else(|| "origin must use https".to_owned())?;
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (
                host,
                Some(port.parse::<u16>().map_err(|_| "invalid origin port")?),
            ),
            None => (authority, None),
        };
        let (wildcard, host) = match host.strip_prefix("*.") {
            Some(suffix) => (true, suffix),
            None => (false, host),
        };
        if host.len() > 253
            || !host.split('.').all(dns_label)
            || (wildcard && host.split('.').count() < 2)
            || host.parse::<std::net::IpAddr>().is_ok()
        {
            return Err("origin must contain a canonical DNS host".to_owned());
        }
        // Verify the URL parser agrees with the literal authority, including
        // host forms it otherwise normalizes (for example numeric IP aliases).
        let base = match port {
            Some(port) => format!("https://{host}:{port}"),
            None => format!("https://{host}"),
        };
        let url = Url::parse(&base).map_err(|_| "invalid origin URL")?;
        if url.host_str() != Some(host)
            || url.username() != ""
            || url.password().is_some()
            || url.port_or_known_default() != Some(port.unwrap_or(443))
        {
            return Err("origin must contain a canonical DNS host".to_owned());
        }
        Ok(Self {
            host: host.to_owned(),
            port,
            wildcard,
        })
    }

    fn url(&self, request: &Request) -> Result<Url, PluginError> {
        let host = match (self.wildcard, request.subdomain.as_deref()) {
            (false, None) => self.host.clone(),
            (true, Some(label)) if dns_label(label) => format!("{label}.{}", self.host),
            _ => return Err(rule_violation()),
        };
        if host.len() > 253 || !request.path.starts_with('/') {
            return Err(rule_violation());
        }
        let authority = match self.port {
            Some(port) => format!("{host}:{port}"),
            None => host.clone(),
        };
        let url = Url::parse(&format!("https://{authority}{}", request.path))
            .map_err(|_| rule_violation())?;
        if url.scheme() != "https"
            || url.host_str() != Some(host.as_str())
            || url.port_or_known_default() != Some(self.port.unwrap_or(443))
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(rule_violation());
        }
        let mut path_and_query = url.path().to_owned();
        if let Some(query) = url.query() {
            path_and_query.push('?');
            path_and_query.push_str(query);
        }
        // reqwest sends this parsed URL. Refuse a path it would silently
        // rewrite, so a plugin's signed path is never changed on the wire.
        if path_and_query != request.path {
            return Err(rule_violation());
        }
        Ok(url)
    }
}

fn dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn rule_violation() -> PluginError {
    PluginError::Transport(RULE_VIOLATION.to_owned())
}

fn transport_error(error: reqwest::Error) -> PluginError {
    if error.is_timeout() {
        PluginError::Timeout
    } else {
        // reqwest errors may include a URL whose query contains credentials.
        PluginError::Transport("provider transport failed".to_owned())
    }
}

async fn collect_helper_body(mut body: ProviderBody) -> Result<Bytes, PluginError> {
    // Helper responses can contain newly issued keys. Reserve the complete
    // bound once, so growth never frees an earlier unzeroized allocation.
    let mut result = Zeroizing::new(Vec::with_capacity(AUXILIARY_LIMIT));
    while let Some(chunk) = body.next().await {
        let chunk = chunk?;
        if chunk.len() > AUXILIARY_LIMIT - result.len() {
            return Err(PluginError::Transport(
                "provider response exceeds 4 MiB".to_owned(),
            ));
        }
        result.extend_from_slice(&chunk);
    }
    // Keep the same wiping owner through all returned Bytes clones/slices.
    Ok(Bytes::from_owner(result))
}

/// Resolves a host name to its public routable addresses only, with the
/// eligibility of `select_public_ip`: no loopback, private, link-local (cloud
/// metadata included) or otherwise reserved address (technical section 11.4).
struct PublicResolver;

impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addresses: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|address| select_public_ip([address.ip()]).is_some())
                .collect();
            if addresses.is_empty() {
                return Err("the host has no public routable address".into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// One connection pool and the accepted origins of one measured profile.
pub struct Origins {
    client: Client,
    origins: BTreeMap<String, Origin>,
    miner_pubkey: [u8; 32],
    live: Live,
    // Shared by every socket of this exact profile generation.
    write_authority: Arc<RwLock<bool>>,
}

/// X6: how a live qualified connection is opened: the WebPKI roots of the
/// pool, and the byte relay of a Nitro Enclave when there is one.
struct Live {
    tls: std::sync::Arc<rustls::ClientConfig>,
    socket: Option<std::path::PathBuf>,
    /// A trusted test caller's fixed address (`with_live_tls`).
    address: Option<std::net::SocketAddr>,
}

impl Live {
    fn webpki() -> Result<Self, String> {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| "could not initialize provider TLS")?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            tls: std::sync::Arc::new(tls),
            socket: None,
            address: None,
        })
    }
}

/// X6: the one authenticated upstream TLS connection of a qualification.
/// Only `Origins::connect_live` makes one; it has no clone and no
/// serialization, and a closed connection is never opened again.
pub struct LiveConnection {
    sender: hyper::client::conn::http1::SendRequest<http_body_util::Full<Bytes>>,
    driver: tokio::task::JoinHandle<()>,
    origin: String,
    subdomain: Option<String>,
    target: Origin,
    peer_certificate: Bytes,
    exporter: [u8; 32],
    peer_origin: String,
    write_gate: WriteGate,
}

impl LiveConnection {
    /// X6: the connection has closed; it is never reopened.
    pub fn is_closed(&self) -> bool {
        self.sender.is_closed() || self.driver.is_finished()
    }

    /// X6: wait for the existing connection to close without issuing a request.
    pub async fn wait_closed(&mut self) {
        if !self.driver.is_finished() {
            let _ = (&mut self.driver).await;
        }
    }

    /// The leaf certificate that this connection authenticated.
    pub fn peer_certificate(&self) -> &[u8] {
        &self.peer_certificate
    }

    /// The TLS exporter value of this connection under the label given at
    /// `connect_live`; another connection, even with the same SPKI, has
    /// another value.
    pub fn exporter(&self) -> &[u8; 32] {
        &self.exporter
    }

    /// The actual authenticated HTTPS origin, independent of the plugin's evidence.
    pub fn peer_origin(&self) -> &str {
        &self.peer_origin
    }

    /// Install the core's gate before retaining the verified socket for private work.
    pub fn restrict_writes(
        &mut self,
        permitted: impl Fn() -> bool + Send + Sync + 'static,
    ) -> LiveWriteGuard {
        *self.write_gate.write().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(permitted));
        LiveWriteGuard(self.write_gate.clone())
    }

    /// X6 `send_qualified`: writes `request` only on this connection, to its
    /// own origin; no redirect, pooling, reconnect or retry.
    pub async fn send_qualified(
        &mut self,
        request: Request,
    ) -> Result<(Head, ProviderBody), PluginError> {
        self.send_qualified_when(request, || true).await
    }

    /// X6: check current dispatch authority again after the connection is ready.
    pub async fn send_qualified_when(
        &mut self,
        request: Request,
        permitted: impl FnOnce() -> bool,
    ) -> Result<(Head, ProviderBody), PluginError> {
        if request.origin != self.origin || request.subdomain != self.subdomain {
            return Err(rule_violation());
        }
        let url = self.target.url(&request)?;
        let mut headers = request_headers(request.headers, request.body.len())?;
        let authority = match url.port() {
            Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_owned(),
        };
        headers.insert(
            HOST,
            HeaderValue::from_str(&authority).map_err(|_| rule_violation())?,
        );
        let mut outgoing = http::Request::new(http_body_util::Full::new(Bytes::from(request.body)));
        *outgoing.method_mut() = request.method;
        *outgoing.uri_mut() = request.path.parse().map_err(|_| rule_violation())?;
        *outgoing.headers_mut() = headers;
        let closed = || PluginError::Transport("qualified connection closed".to_owned());
        self.sender.ready().await.map_err(|_| closed())?;
        if !permitted() {
            return Err(PluginError::BadRequest("unqualified".to_owned()));
        }
        let response = self
            .sender
            .send_request(outgoing)
            .await
            .map_err(|_| closed())?;
        let head = Head {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            peer_certificate: self.peer_certificate.clone(),
        };
        let body = http_body_util::BodyExt::into_data_stream(response.into_body()).map(|chunk| {
            chunk.map_err(|_| PluginError::Transport("qualified connection closed".to_owned()))
        });
        Ok((head, Box::pin(body)))
    }
}

type WriteGate = Arc<RwLock<Option<Box<dyn Fn() -> bool + Send + Sync>>>>;

/// The core's authority for one live connection. Revocation is serialized with socket writes.
pub struct LiveWriteGuard(WriteGate);

impl LiveWriteGuard {
    pub fn permitted(&self) -> bool {
        self.0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|check| check())
    }

    pub fn revoke(&self) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(|| false));
    }
}

/// Check below TLS, including when Hyper has already queued plaintext in its driver.
struct LiveSocket<IO> {
    io: IO,
    gate: WriteGate,
    grant: Arc<RwLock<bool>>,
}

impl<IO: AsyncRead + Unpin> AsyncRead for LiveSocket<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buffer)
    }
}

impl<IO: AsyncWrite + Unpin> LiveSocket<IO> {
    fn write<T>(
        &mut self,
        poll: impl FnOnce(Pin<&mut IO>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let grant = self.grant.read().unwrap_or_else(|e| e.into_inner());
        let gate = self.gate.read().unwrap_or_else(|e| e.into_inner());
        if !*grant || gate.as_ref().is_some_and(|permitted| !permitted()) {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionAborted)));
        }
        poll(Pin::new(&mut self.io))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for LiveSocket<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write(|io| io.poll_write(cx, bytes))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write(|io| io.poll_flush(cx))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write(|io| io.poll_shutdown(cx))
    }
}

/// The request headers of §11.4 with the core's own values.
fn request_headers(
    request: Vec<(HeaderName, HeaderValue)>,
    length: usize,
) -> Result<HeaderMap, PluginError> {
    let mut headers = HeaderMap::with_capacity(request.len() + 4);
    for (name, value) in request {
        if [HOST, CONTENT_LENGTH, USER_AGENT, ACCEPT_ENCODING].contains(&name) {
            return Err(rule_violation());
        }
        headers.append(name, value);
    }
    headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));
    headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
    // Technical section 11.4: a decoder cannot find a secret in encoded bytes.
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    Ok(headers)
}

/// TLS and HTTP/1.1 on one byte stream: the sender, the leaf certificate and
/// the exporter value under `label`.
async fn handshake<IO>(
    io: IO,
    tls: std::sync::Arc<rustls::ClientConfig>,
    host: &str,
    label: &[u8],
    gate: WriteGate,
    grant: Arc<RwLock<bool>>,
) -> Result<
    (
        hyper::client::conn::http1::SendRequest<http_body_util::Full<Bytes>>,
        tokio::task::JoinHandle<()>,
        Bytes,
        [u8; 32],
    ),
    PluginError,
>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let failed = || PluginError::Transport("provider transport failed".to_owned());
    let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|_| failed())?;
    let stream = tokio_rustls::TlsConnector::from(tls)
        .connect(name, LiveSocket { io, gate, grant })
        .await
        .map_err(|_| failed())?;
    let connection = stream.get_ref().1;
    let certificate = connection
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|leaf| Bytes::copy_from_slice(leaf.as_ref()))
        .ok_or_else(failed)?;
    let exporter = connection
        .export_keying_material([0; 32], label, None)
        .map_err(|_| failed())?;
    let (sender, driver) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(|_| failed())?;
    let driver = tokio::spawn(async move {
        let _ = driver.await;
    });
    Ok((sender, driver, certificate, exporter))
}

impl Origins {
    pub fn new(profile: &Profile, miner_pubkey: [u8; 32]) -> Result<Self, String> {
        Self::connect(profile, miner_pubkey, None)
    }

    /// Like `new`, but every connection goes to the byte relay listening at
    /// `socket`, as inside an AWS Nitro Enclave, which has no network
    /// (technical section 22). TLS still runs end to end, so the relay must
    /// carry each connection to the one host and port of all `profile` origins.
    pub fn through(
        profile: &Profile,
        miner_pubkey: [u8; 32],
        socket: &std::path::Path,
    ) -> Result<Self, String> {
        Self::connect(profile, miner_pubkey, Some(socket))
    }

    fn connect(
        profile: &Profile,
        miner_pubkey: [u8; 32],
        socket: Option<&std::path::Path>,
    ) -> Result<Self, String> {
        let write_authority = Arc::new(RwLock::new(true));
        let mut builder = Client::builder()
            .transport_write_gate(write_authority.clone())
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .tls_built_in_webpki_certs(true)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .tls_info(true)
            .user_agent(USER_AGENT_VALUE);
        // A replaced grant must be able to finish reading an already-written
        // request without HTTP/2 outbound flow-control frames on the old socket.
        // Its new requests are refused by the raw transport gate.
        if endpoint::canonical_endpoint(&profile.id) {
            builder = builder.http1_only();
        }
        match socket {
            Some(socket) => builder = builder.unix_socket(socket),
            // Technical section 11.4: each resolved connection goes only to
            // a public routable address.
            None => builder = builder.dns_resolver(std::sync::Arc::new(PublicResolver)),
        }
        let client = builder
            .build()
            .map_err(|_| "could not initialize provider HTTPS client".to_owned())?;
        let mut origins = Self::with_client(profile, miner_pubkey, client)?;
        origins.live.socket = socket.map(std::path::Path::to_path_buf);
        origins.write_authority = write_authority;
        Ok(origins)
    }

    /// Inject an already-built client from a trusted test caller. The caller
    /// must remain a test or explicitly feature-gated test build; no default
    /// release runtime input may select this constructor.
    /// This crate contains no dummy roots or mock providers outside its tests.
    #[doc(hidden)]
    pub fn with_client(
        profile: &Profile,
        miner_pubkey: [u8; 32],
        client: Client,
    ) -> Result<Self, String> {
        let origins = profile
            .origins
            .iter()
            .map(|(name, value)| Ok((name.clone(), Origin::parse(value)?)))
            .collect::<Result<_, String>>()?;
        Ok(Self {
            client,
            origins,
            miner_pubkey,
            live: Live::webpki()?,
            write_authority: Arc::new(RwLock::new(true)),
        })
    }

    /// Like `with_client`, for the live connections of `connect_live`: a
    /// trusted test caller's TLS roots and fixed address.
    #[doc(hidden)]
    pub fn with_live_tls(
        mut self,
        tls: std::sync::Arc<rustls::ClientConfig>,
        address: std::net::SocketAddr,
    ) -> Self {
        self.live.tls = tls;
        self.live.address = Some(address);
        self
    }

    /// X6: the same identity with no origin, for a protected request's
    /// preparation: every pool request and live connection is refused
    /// before any connection, so no protected byte uses the pool.
    pub fn without_pool(&self) -> Self {
        Self {
            client: self.client.clone(),
            write_authority: self.write_authority.clone(),
            origins: BTreeMap::new(),
            miner_pubkey: self.miner_pubkey,
            live: Live {
                tls: self.live.tls.clone(),
                socket: None,
                address: None,
            },
        }
    }

    /// X6: opens one new authenticated TLS connection to `origin` for a
    /// qualification, with its exporter value under `label`.
    pub async fn connect_live(
        &self,
        origin: &str,
        subdomain: Option<String>,
        label: &[u8],
    ) -> Result<LiveConnection, PluginError> {
        let target = self.origins.get(origin).ok_or_else(rule_violation)?.clone();
        let probe = Request {
            origin: origin.to_owned(),
            subdomain: subdomain.clone(),
            method: Method::GET,
            path: "/".to_owned(),
            headers: vec![],
            body: vec![],
        };
        let url = target.url(&probe)?;
        let host = url.host_str().ok_or_else(rule_violation)?.to_owned();
        let port = url.port_or_known_default().ok_or_else(rule_violation)?;
        let tls = self.live.tls.clone();
        let write_gate = WriteGate::default();
        let failed = || PluginError::Transport("provider transport failed".to_owned());
        let (sender, driver, peer_certificate, exporter) = if let Some(socket) = &self.live.socket {
            let io = tokio::net::UnixStream::connect(socket)
                .await
                .map_err(|_| failed())?;
            handshake(
                io,
                tls,
                &host,
                label,
                write_gate.clone(),
                self.write_authority.clone(),
            )
            .await?
        } else {
            let addresses: Vec<std::net::SocketAddr> = match self.live.address {
                Some(address) => vec![address],
                None => tokio::net::lookup_host((host.as_str(), port))
                    .await
                    .map_err(|_| failed())?
                    .filter(|address| select_public_ip([address.ip()]).is_some())
                    .collect(),
            };
            let mut io = None;
            for address in addresses {
                if let Ok(stream) = tokio::net::TcpStream::connect(address).await {
                    io = Some(stream);
                    break;
                }
            }
            handshake(
                io.ok_or_else(failed)?,
                tls,
                &host,
                label,
                write_gate.clone(),
                self.write_authority.clone(),
            )
            .await?
        };
        Ok(LiveConnection {
            sender,
            driver,
            origin: origin.to_owned(),
            subdomain,
            target,
            peer_certificate,
            exporter,
            peer_origin: url.origin().ascii_serialization(),
            write_gate,
        })
    }

    /// Irreversibly close the exact grant generation at the raw transport boundary.
    /// Existing accepted kernel writes are not retracted; no later raw write is admitted.
    pub fn revoke_writes(&self) {
        *self
            .write_authority
            .write()
            .unwrap_or_else(|e| e.into_inner()) = false;
    }

    /// Public signing identity only; no miner secret key is available here.
    pub fn miner_pubkey(&self) -> &[u8; 32] {
        &self.miner_pubkey
    }

    /// Bounded helper request for activation, preparation, spend or parsing.
    /// The collected body is zeroized when its last Bytes handle is dropped.
    pub async fn send(&self, request: Request) -> Result<(Head, Bytes), PluginError> {
        tokio::time::timeout(AUXILIARY_TIMEOUT, async {
            let (head, body) = self.send_stream(request).await?;
            Ok((head, collect_helper_body(body).await?))
        })
        .await
        .map_err(|_| PluginError::Timeout)?
    }

    /// The miner core forwards this stream and enforces the infer deadlines.
    pub async fn send_stream(&self, request: Request) -> Result<(Head, ProviderBody), PluginError> {
        if !*self
            .write_authority
            .read()
            .unwrap_or_else(|e| e.into_inner())
        {
            return Err(PluginError::Transport("provider grant removed".to_owned()));
        }
        let origin = self
            .origins
            .get(&request.origin)
            .ok_or_else(rule_violation)?;
        let url = origin.url(&request)?;
        let headers = request_headers(request.headers, request.body.len())?;
        let response = self
            .client
            .request(request.method, url)
            .headers(headers)
            .body(request.body)
            .send()
            .await
            .map_err(transport_error)?;
        let certificate = response
            .extensions()
            .get::<TlsInfo>()
            .and_then(TlsInfo::peer_certificate)
            .filter(|certificate| !certificate.is_empty())
            .ok_or_else(|| {
                PluginError::Transport("provider TLS peer certificate unavailable".to_owned())
            })?;
        let head = Head {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            peer_certificate: Bytes::copy_from_slice(certificate),
        };
        let body = response
            .bytes_stream()
            .map(|chunk| chunk.map_err(transport_error));
        Ok((head, Box::pin(body)))
    }
}

#[async_trait]
pub trait ProviderPlugin: Send + Sync {
    fn name(&self) -> &'static str;
    /// The measured release identity for this plugin's protected protocol.
    fn protected_release_id(&self) -> Option<[u8; 32]> {
        None
    }
    /// Stream format of the plugin's responses; the core forms keep-alives and the terminal error in it.
    fn stream_format(&self) -> StreamFormat;
    fn check_profile(&self, profile: &Profile) -> Result<(), String>;
    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError>;
    #[allow(clippy::too_many_arguments)]
    async fn prepare(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        body: serde_json::Value,
        stream: bool,
        operation: OperationHandle,
    ) -> Result<Prepared, PluginError>;
    async fn spend(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
    ) -> Result<Option<Spend>, PluginError>;
    /// Fixed channel-probe body (technical section 10.9) in the provider's native format,
    /// with the section 17 output-token limit in the format's native field.
    fn probe_body(&self) -> serde_json::Value;
    /// X6 `qualify(profile, model, challenge)`: on a new live connection of
    /// `net` and the activated `session`, obtains the exact public evidence of
    /// `model` for `challenge`, with no private bytes. An ordinary provider
    /// supports none.
    async fn qualify(
        &self,
        _net: &Origins,
        _profile: &Profile,
        _session: &Session,
        _model: &ModelEntry,
        _challenge: &[u8; 32],
    ) -> Result<Qualified, PluginError> {
        Err(PluginError::BadRequest(
            "qualification unsupported".to_owned(),
        ))
    }

    /// X6: public evidence and optional private state for the one qualified
    /// connection. The core retains the state only after appraisal.
    async fn qualify_with_state(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        challenge: &[u8; 32],
    ) -> Result<(Qualified, Option<QualifiedState>), PluginError> {
        Ok((
            self.qualify(net, profile, session, model, challenge)
                .await?,
            None,
        ))
    }

    /// X6: prepare for the verified handle while it is reserved for this
    /// request. `net` has no usable origins. Keep any response state for this
    /// invocation in the returned decoder or parser.
    #[allow(clippy::too_many_arguments)]
    async fn prepare_qualified(
        &self,
        _net: &Origins,
        _profile: &Profile,
        _session: &Session,
        _model: &ModelEntry,
        _qualification: QualifiedPreparation<'_>,
        _body: serde_json::Value,
        _stream: bool,
        _operation: OperationHandle,
    ) -> Result<Prepared, PluginError> {
        Err(PluginError::BadRequest(
            "protected preparation unsupported".to_owned(),
        ))
    }
}

/// X6: what `qualify` returns; the core verifies the evidence before it
/// keeps the connection as its qualified handle.
pub struct Qualified {
    pub connection: LiveConnection,
    pub evidence: Vec<u8>,
    pub session_descriptor: Vec<u8>,
}

/// Private per-qualification state owned by the core. A plugin should
/// zeroize secret material when its state is dropped.
pub type QualifiedState = Box<dyn Any + Send>;

/// One borrow of the handle's state and the facts its evidence established.
/// Check the destination represented in the state against these facts before
/// using it. Move any one-use invocation material out of the state once.
pub struct QualifiedPreparation<'a> {
    pub state: Option<&'a mut (dyn Any + Send)>,
    pub session_sha256: &'a [u8; 32],
    pub instance_sha256: &'a [u8; 32],
    pub upstream_key: &'a [u8],
}

#[cfg(test)]
mod tests;
