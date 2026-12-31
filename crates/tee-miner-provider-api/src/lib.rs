//! Provider interface and the profile-constrained HTTPS transport from spec §11.

use async_trait::async_trait;
use bytes::Bytes;
use futures_core::Stream;
use futures_util::{stream::FuturesUnordered, StreamExt};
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

pub use connections::Connections;

const AUXILIARY_LIMIT: usize = 4 * 1024 * 1024;
const USER_AGENT_VALUE: &str = concat!("tee-miner/", env!("CARGO_PKG_VERSION"));
// The specified PluginError enum has no internal-error variant. Keep it intact
// and reserve one exact, nonsecret value for the §11.4 rule-violation mapping.
const RULE_VIOLATION: &str = "tee-miner: internal origin rule violation";
const CONNECTION_CLOSED: &str = "qualified connection closed";
/// The reserved values of a machine that is locked and of one that its guest switched off.
const LOCKED: &str = "the provider machine is locked";
const SWITCHED_OFF: &str = "the guest switched the provider machine off";
const INVALID: &str = "the provider named invalid fields of the request";
const UNREADABLE: &str = "the provider answered with invalid JSON";
const GRANT_REMOVED: &str = "provider grant removed";

pub mod attested_tls;
mod cache_writes;
mod connections;
pub mod daughter_locator;
pub mod endpoint;
pub mod form;
pub mod prices;
pub mod room;
pub mod sale;
pub mod seller_config;
pub mod whole;

pub use cache_writes::CacheWrites;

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
    /// Closed orders of this market, excluding all open orders across profiles.
    /// Without that view the console must leave unclaimed images alone.
    fn reclaimable_order_labels(&self) -> Option<Vec<String>> {
        None
    }

    /// At a console boundary, stop before the next mutation if requested.
    fn finish_requested(&self) -> bool {
        false
    }

    /// Report a requested stop only after all earlier mutations are terminal
    /// and all authenticated receipts have been recorded.
    fn finished(&self) {}

    /// A mutation goes out; it is open until `refused` or `finished`.
    fn changing(&self) {}

    /// The console refused the last mutation: it changed nothing.
    fn refused(&self) {}

    /// The console is asked again for this reason; `None`: it answered and goes on.
    fn waiting(&self, _reason: Option<&'static str>) {}

    fn record(&self, step: DeployStep, machine_id: Option<&str>, image_id: Option<&str>);
}

/// The authenticated order's resource label, and the public launch data of its machine: the
/// locator of the order and the port that the module chose (`daughter_locator`).
#[derive(Clone, Copy)]
pub struct OrderLabel<'a> {
    pub digest: &'a str,
    pub locator: [u8; 40],
    pub port: u16,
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
    /// Stop during an attempt, reporting the same call boundaries as deployment.
    async fn stop_observed(
        &self,
        net: &Origins,
        session: &Session,
        machine_id: &str,
        _observer: &dyn DeployProgress,
    ) -> Result<(), PluginError> {
        self.stop(net, session, machine_id).await
    }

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
    /// From `inspect`: the SHA-256 that the console reports of the machine's launch data, `None`
    /// for a machine without them.
    pub launch_sha256: Option<[u8; 32]>,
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
/// disk, in their byte order, from `sys_block` (`/sys/block`). These are
/// the whole disks that the provider presents, on any bus, that are neither
/// removable nor read-only, excluding the cloud-init medium `sr0`. A
/// disk that the provider presents has a `device`; loop and RAM disks have none.
/// A disk has a device number, its `dev`; the kernel lists each path of a
/// multipath NVMe disk hidden, without one and without a node, beside the disk.
pub fn state_disk_candidates(sys_block: &std::path::Path) -> std::io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(sys_block)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let set = |flag: &str| -> std::io::Result<bool> {
            Ok(std::fs::read_to_string(path.join(flag))?.trim() == "1")
        };
        if name != "sr0"
            && path.join("device").exists()
            && path.join("dev").exists()
            && !set("removable")?
            && !set("ro")?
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

#[derive(Clone)]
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

/// Technical section 11.2: whether the `delta` of a streamed Chat Completions choice has a fragment
/// of the response content. Providers send the reasoning as `reasoning`, `reasoning_content` or
/// `reasoning_details`, or in a list of parts in `content`; `refusal` is the text of a refusal, and
/// `function_call` is the older form of `tool_calls`.
pub fn is_content(delta: &serde_json::Value) -> bool {
    let reasoning = [
        "content",
        "reasoning",
        "reasoning_content",
        "reasoning_details",
    ];
    is_visible(delta) || reasoning.iter().any(|name| filled(&delta[name]))
}

/// Whether that content has more than reasoning: text or a function call.
pub fn is_visible(delta: &serde_json::Value) -> bool {
    let visible = match &delta["content"] {
        serde_json::Value::Array(parts) => parts
            .iter()
            .any(|part| !matches!(part["type"].as_str(), Some("thinking" | "reasoning"))),
        content => filled(content),
    };
    let others = ["refusal", "tool_calls", "function_call"];
    visible || others.iter().any(|name| filled(&delta[name]))
}

fn filled(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(text) => !text.is_empty(),
        serde_json::Value::Array(parts) => !parts.is_empty(),
        serde_json::Value::Object(fields) => fields.values().any(filled),
        _ => false,
    }
}

/// Response progress events that the parser passes to the core while it reads the body.
pub trait Progress: Send {
    /// A fragment of response content arrived; service events are not content.
    fn content(&mut self);
    /// The content of the last `content` had more than reasoning (`is_visible`).
    fn visible(&mut self) {}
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

/// The other spellings of one request that the provider refused before any
/// work (technical sections 10.6, step 6, and 11.3).
pub trait Respell: Send {
    /// The provider refused `body` with `error`.
    fn refused(&mut self, body: &[u8], error: &[u8]) -> Respelled;
    /// The provider answered `body` with `200`.
    fn accepted(&mut self, body: &[u8]);
    /// That answer was certified: its spelling is used from now on.
    fn certified(&mut self);
}

/// What a refusal means for the request.
#[derive(Default)]
pub struct Respelled {
    /// The refusal names another cause than the spelling before it removed.
    pub other_cause: bool,
    /// The same request in a spelling not yet sent; `None` when none is left.
    pub body: Option<Vec<u8>>,
}

/// The parameter that a refusal names, and its code: `error.param` and
/// `error.code` of the OpenAI format, or the last place in `detail[0].loc`.
pub fn refused_parameter(error: &[u8]) -> (Option<String>, Option<String>) {
    let error: serde_json::Value = serde_json::from_slice(error).unwrap_or_default();
    let place = &error["detail"][0]["loc"];
    let error = match error["error"].is_object() {
        true => &error["error"],
        false => &error,
    };
    let place = place.as_array().and_then(|place| place.last());
    let name = error["param"]
        .as_str()
        .or(place.and_then(|place| place.as_str()))
        .and_then(|name| name.split(['.', '[']).next())
        .filter(|name| !name.is_empty())
        .filter(|name| name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
    (
        name.map(str::to_owned),
        error["code"].as_str().map(str::to_owned),
    )
}

pub trait Decoder: Send {
    /// The provider's response head, before any body byte (technical section
    /// 10.6, step 7); an error is a decoder error.
    fn head(&mut self, _headers: &HeaderMap) -> Result<(), PluginError> {
        Ok(())
    }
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
/// upstream response; the core decides when it ends (technical section 10.6, step 11).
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
    /// The output limit ended the answer before any visible text or function
    /// call (technical section 10.9).
    pub unanswered: bool,
    pub upstream_id: Option<String>,
    pub model_reported: Option<String>,
    pub usage: Option<Box<RawValue>>,
    pub input_tokens: Option<u64>,
    /// Part of `input_tokens` read from the provider cache; 0 when the provider does not report it.
    pub cached_tokens: Option<u64>,
    /// Part of `input_tokens` written to the provider cache, except the long ones; 0 without a report.
    pub write_short_tokens: Option<u64>,
    /// Part of `input_tokens` written to it for the `cache_long_s` of the call.
    pub write_long_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    /// The values at the places from which the lines of the sale are counted.
    pub answer: std::collections::BTreeMap<String, serde_json::Value>,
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

    /// The request got no answer: it timed out, its transport failed, the answer is unreadable, or
    /// the status says that the provider could not answer now. What it did is not known.
    pub fn is_unanswered(&self) -> bool {
        match self {
            Self::Timeout | Self::Provider(408 | 429 | 500..=599) => true,
            Self::Transport(message) => {
                message == "provider transport failed"
                    || message == CONNECTION_CLOSED
                    || message == UNREADABLE
                    || matches!(message.as_str(), "connection_lost" | "provider_unreachable")
            }
            _ => false,
        }
    }

    /// The provider names fields of the request that are not valid; the same request fails again.
    pub fn invalid() -> Self {
        Self::BadRequest(INVALID.to_owned())
    }

    pub fn is_invalid(&self) -> bool {
        matches!(self, Self::BadRequest(message) if message == INVALID)
    }

    /// An answer that is no JSON says nothing.
    pub fn unreadable() -> Self {
        Self::Transport(UNREADABLE.to_owned())
    }

    /// The program itself did not send the request.
    pub fn is_local(&self) -> bool {
        matches!(self, Self::Transport(message) if message == GRANT_REMOVED)
    }

    /// A machine that the console keeps locked: ask again, nothing is refused.
    pub fn locked() -> Self {
        Self::Transport(LOCKED.to_owned())
    }

    pub fn is_locked(&self) -> bool {
        matches!(self, Self::Transport(message) if message == LOCKED)
    }

    /// A started machine that is off again: its guest ended.
    pub fn switched_off() -> Self {
        Self::Transport(SWITCHED_OFF.to_owned())
    }

    pub fn is_switched_off(&self) -> bool {
        matches!(self, Self::Transport(message) if message == SWITCHED_OFF)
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
    use std::error::Error;
    let mut source = error.source();
    while let Some(cause) = source {
        if let Some(socket) = cause.downcast_ref::<io::Error>() {
            if socket.kind() == io::ErrorKind::ConnectionAborted
                && matches!(
                    socket.to_string().as_str(),
                    "connection_lost" | "provider_unreachable"
                )
            {
                return PluginError::Transport(socket.to_string());
            }
        }
        source = cause.source();
    }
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

/// The connections and the accepted origins of one measured profile.
pub struct Origins {
    /// Makes the client of one new connection.
    client: Arc<dyn Fn() -> reqwest::Result<Client> + Send + Sync>,
    connections: Arc<Connections>,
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
    watch: Option<Arc<Watch>>,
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
        let watch = self.watch.clone();
        let closed = move || {
            PluginError::Transport(
                watch
                    .as_ref()
                    .and_then(|w| w.reason())
                    .unwrap_or(CONNECTION_CLOSED)
                    .to_owned(),
            )
        };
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
        let body = http_body_util::BodyExt::into_data_stream(response.into_body())
            .map(move |chunk| chunk.map_err(|_| closed()));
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

mod silence;
pub use silence::Watch;

/// Direct HTTPS without an independent address at dial time (§17).
/// The transport keeps the watch through TLS and the entire response.
pub fn watched_client() -> reqwest::ClientBuilder {
    Client::builder().transport_write_gate(Arc::new(RwLock::new(true)), |tcp, _| {
        let watch = Watch::start(tcp, "provider_unreachable", || None)?;
        Ok(Box::new(move || watch.reason()))
    })
}

fn provider_watch(
    stream: &tokio::net::TcpStream,
    host: &str,
    origins: &BTreeMap<String, Origin>,
) -> io::Result<Watch> {
    let control = origins
        .values()
        .find(|other| !other.wildcard && other.host != host)
        .map(|other| format!("{}:{}", other.host, other.port.unwrap_or(443)));
    Watch::start(stream, "provider_unreachable", move || control.clone())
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

/// A connection to the byte relay of `Origins::through`, which only Unix has.
#[cfg(unix)]
async fn relay(socket: &std::path::Path) -> std::io::Result<tokio::net::UnixStream> {
    tokio::net::UnixStream::connect(socket).await
}
#[cfg(not(unix))]
async fn relay(_: &std::path::Path) -> std::io::Result<tokio::net::TcpStream> {
    Err(std::io::ErrorKind::Unsupported.into())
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

    fn parse_origins(profile: &Profile) -> Result<BTreeMap<String, Origin>, String> {
        profile
            .origins
            .iter()
            .map(|(name, value)| Ok((name.clone(), Origin::parse(value)?)))
            .collect()
    }

    fn connect(
        profile: &Profile,
        miner_pubkey: [u8; 32],
        socket: Option<&std::path::Path>,
    ) -> Result<Self, String> {
        #[cfg(not(unix))]
        if socket.is_some() {
            return Err("the relay's socket is only on Unix".to_owned());
        }
        let write_authority = Arc::new(RwLock::new(true));
        let gate = write_authority.clone();
        let http1 = endpoint::canonical_endpoint(&profile.id);
        let relay = socket.map(std::path::Path::to_path_buf);
        let controls = Self::parse_origins(profile)?;
        let mut origins = Self::with_builder(profile, miner_pubkey, move || {
            let controls = controls.clone();
            let mut builder = Client::builder()
                .transport_write_gate(gate.clone(), move |tcp, host| {
                    let watch = provider_watch(tcp, host, &controls)?;
                    Ok(Box::new(move || watch.reason()))
                })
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
            if http1 {
                builder = builder.http1_only();
            }
            #[cfg(unix)]
            if let Some(relay) = &relay {
                return builder.unix_socket(relay.clone());
            }
            // Technical section 11.4: each resolved connection goes only to
            // a public routable address.
            builder.dns_resolver(std::sync::Arc::new(PublicResolver))
        })?;
        (origins.client)().map_err(|_| "could not initialize provider HTTPS client".to_owned())?;
        origins.live.socket = socket.map(std::path::Path::to_path_buf);
        origins.write_authority = write_authority;
        Ok(origins)
    }

    /// Like `with_client`, with a client of its own for each connection, as in
    /// a release.
    #[doc(hidden)]
    pub fn with_builder(
        profile: &Profile,
        miner_pubkey: [u8; 32],
        builder: impl Fn() -> reqwest::ClientBuilder + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let mut origins = Self::with_client(profile, miner_pubkey, Client::new())?;
        origins.client = Arc::new(move || connections::single(builder()));
        Ok(origins)
    }

    /// Counts this profile's connections in `connections`, with those of the
    /// other profiles of the same CVM (technical section 10.6).
    pub fn counted_in(mut self, connections: Arc<Connections>) -> Self {
        self.connections = connections;
        self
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
        let origins = Self::parse_origins(profile)?;
        Self::from_origins(origins, miner_pubkey, client)
    }

    fn from_origins(
        origins: BTreeMap<String, Origin>,
        miner_pubkey: [u8; 32],
        client: Client,
    ) -> Result<Self, String> {
        Ok(Self {
            client: Arc::new(move || Ok(client.clone())),
            connections: Connections::new(usize::MAX),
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
            connections: self.connections.clone(),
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
        let mut watch = None;
        let (sender, driver, peer_certificate, exporter) = if let Some(socket) = &self.live.socket {
            let io = relay(socket).await.map_err(|_| failed())?;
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
                    watch = Some(Arc::new(
                        provider_watch(&stream, &host, &self.origins).map_err(|_| failed())?,
                    ));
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
            .await
            .map_err(|e| match watch.as_ref().and_then(|w| w.reason()) {
                Some(word) => PluginError::Transport(word.to_owned()),
                None => e,
            })?
        };
        Ok(LiveConnection {
            watch,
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
        self.connections.forget(&self.write_authority);
    }

    /// Public signing identity only; no miner secret key is available here.
    pub fn miner_pubkey(&self) -> &[u8; 32] {
        &self.miner_pubkey
    }

    /// Helper request for activation, preparation, spend or parsing, with a
    /// bounded body. It ends with the provider's answer, a broken connection
    /// or its caller.
    /// The collected body is zeroized when its last Bytes handle is dropped.
    pub async fn send(&self, request: Request) -> Result<(Head, Bytes), PluginError> {
        let (head, body) = self.send_stream(request).await?;
        Ok((head, collect_helper_body(body).await?))
    }

    /// Wait for a provider job before reading its state again.
    pub async fn pause(&self, pause: Duration) {
        tokio::time::sleep(pause).await;
    }

    /// `send` of a request that changes nothing at the provider, as `ask_again` repeats it. A
    /// failed answer counts only when no other request is open or the grant was removed.
    pub async fn read(&self, request: Request) -> Result<(Head, Bytes), PluginError> {
        let counts = |answer: &Result<(Head, Bytes), PluginError>| {
            let usable = answer
                .as_ref()
                .is_ok_and(|(head, _)| head.status != 429 && head.status < 500);
            usable
                || !*self
                    .write_authority
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
        };
        ask_again(|| self.send(request.clone()), counts).await
    }

    /// The miner core forwards this stream and decides when it ends.
    pub async fn send_stream(&self, request: Request) -> Result<(Head, ProviderBody), PluginError> {
        let mut request = request;
        let body = Bytes::from(std::mem::take(&mut request.body));
        self.send_body(&request, body).await
    }

    /// Like `send_stream`, with `body` in place of the request's own.
    pub async fn send_body(
        &self,
        request: &Request,
        body: Bytes,
    ) -> Result<(Head, ProviderBody), PluginError> {
        if !*self
            .write_authority
            .read()
            .unwrap_or_else(|e| e.into_inner())
        {
            return Err(PluginError::Transport(GRANT_REMOVED.to_owned()));
        }
        let origin = self
            .origins
            .get(&request.origin)
            .ok_or_else(rule_violation)?;
        let url = origin.url(request)?;
        let headers = request_headers(request.headers.clone(), body.len())?;
        let slot = self
            .connections
            .acquire(
                &self.write_authority,
                url.origin().ascii_serialization(),
                &*self.client,
            )
            .await
            .map_err(transport_error)?;
        let response = slot
            .send(|client| {
                client
                    .request(request.method.clone(), url)
                    .headers(headers)
                    .body(body)
                    .send()
            })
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
        let mut body = Box::pin(response.bytes_stream());
        let mut slot = Some(slot);
        let body = futures_util::stream::poll_fn(move |cx| {
            let chunk = std::task::ready!(body.as_mut().poll_next(cx));
            if chunk.is_none() {
                if let Some(slot) = slot.take() {
                    slot.finish();
                }
            }
            Poll::Ready(chunk.map(|chunk| chunk.map_err(transport_error)))
        });
        Ok((head, Box::pin(body)))
    }
}

/// Starts a further attempt beside the open ones, after a pause of 1 s that doubles each time. The
/// first answer that `counts` is returned; another one only when no other attempt is open.
pub async fn ask_again<F: std::future::Future>(
    attempt: impl Fn() -> F,
    counts: impl Fn(&F::Output) -> bool,
) -> F::Output {
    let mut open = FuturesUnordered::new();
    let mut pause = Duration::from_secs(1);
    loop {
        open.push(attempt());
        let again = tokio::time::Instant::now() + pause;
        while let Ok(Some(answer)) = tokio::time::timeout_at(again, open.next()).await {
            if counts(&answer) || open.is_empty() {
                return answer;
            }
        }
        pause *= 2;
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
    /// The context lengths that the provider's authenticated metadata reports
    /// now, by its model ids (technical section 11.3); `None` when it gives
    /// none or cannot be read.
    async fn context_lengths(
        &self,
        _net: &Origins,
        _profile: &Profile,
        _session: &Session,
    ) -> Option<BTreeMap<String, Option<u32>>> {
        None
    }
    #[allow(clippy::too_many_arguments)]
    async fn prepare(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        body: serde_json::Value,
        stream: bool,
        cache_long_s: u32,
        operation: OperationHandle,
    ) -> Result<Prepared, PluginError>;
    /// Whether the provider names the account or the key of the session as used
    /// up; only asked after a refused probe (technical section 11.3).
    /// Everything else, also a question that still runs, is `false`.
    async fn account_empty(&self, _net: &Origins, _profile: &Profile, _session: &Session) -> bool {
        false
    }
    /// The other spellings of one request of `model` (technical section
    /// 11.3), for a `probe` or a seller's request; `None` when there are none.
    fn respell(
        &self,
        _session: &Session,
        _model: &ModelEntry,
        _probe: bool,
    ) -> Option<Box<dyn Respell>> {
        None
    }
    /// Whether `prepare_call` serves the operations beside chat (technical section 11.3).
    fn operations(&self) -> bool {
        false
    }
    /// The request of an operation beside chat. A plugin without them sells only chat.
    async fn prepare_call(
        &self,
        _net: &Origins,
        _profile: &Profile,
        _session: &Session,
        _model: &ModelEntry,
        _call: form::Call,
    ) -> Result<Prepared, PluginError> {
        Err(PluginError::BadRequest(
            "the provider's plugin serves only chat".to_owned(),
        ))
    }
    async fn spend(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
    ) -> Result<Option<Spend>, PluginError>;
    /// Channel probe in the provider's native format (sections 10.9 and 17).
    fn probe_body(&self, messages: serde_json::Value, limit: u32) -> serde_json::Value {
        serde_json::json!({"messages": messages, "max_tokens": limit})
    }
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
        _cache_long_s: u32,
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
