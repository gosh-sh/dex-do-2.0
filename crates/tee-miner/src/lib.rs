mod accounting;
pub mod core;
mod crypto;
mod handoff;
mod inference;
mod invoice;
mod key_mark;
mod owner_binding;
mod probe_tasks;
mod profiles;
/// X6: the qualified live upstream handle.
pub mod qualified;
pub mod runtime;
mod sandbox;
mod seal;
#[cfg(feature = "test-market")]
pub mod test_market;
pub mod tls;

use accounting::Records;
use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    extract::{rejection::PathRejection, Path, Query, State},
    http::{header, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use crypto::{decode_hex, Keys, SignedCertificate, MAX_INTEGER};
use ed25519_dalek::VerifyingKey;
use owner_binding::{OwnerBindingProof, OwnerBindingRequest};
use profiles::{valid_id, valid_name, Document, RuntimeProfile};
use rand_core::{OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, value::RawValue, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard, RwLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tee_market_api::Decode as _;
use tee_miner_provider_api::room::{collect, Room};
use tee_miner_provider_api::{
    endpoint::{canonical_endpoint, endpoint_host, market_model, model_id},
    seller_config, Connections, KeyOrigin, Origins, PluginError, Profile, ProviderPlugin,
    SpendScope,
};
use tokio::sync::{watch, Mutex as AsyncMutex, OwnedMutexGuard, Semaphore};
use tower_http::catch_panic::CatchPanicLayer;
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

#[async_trait]
pub trait Attestor: Send + Sync {
    async fn attest(&self, report_data: [u8; 64]) -> Result<Vec<u8>, String>;

    /// Attests a fresh `nonce` for the key manifest whose SHA-256 is
    /// `manifest_hash` and whose `kem` key is `_kem`. SNP and TDX bind the
    /// nonce and hash through 64-byte report data; an AWS Nitro Enclave binds
    /// the three values as separate document fields (technical section 22).
    async fn attest_manifest(
        &self,
        nonce: [u8; 32],
        manifest_hash: [u8; 32],
        _kem: [u8; 32],
    ) -> Result<Vec<u8>, String> {
        self.attest(crypto::report_data(&nonce, &manifest_hash))
            .await
    }
}

#[derive(Clone)]
struct ToolData {
    bytes: Zeroizing<Vec<u8>>,
    seq: u64,
}

/// What a miner seals besides its keys (technical section 6.1).
#[derive(Clone)]
struct Identity {
    operator: Option<VerifyingKey>,
    bootstrap_nonce: [u8; 32],
    owner_binding: Option<OwnerBindingProof>,
    last_seq: u64,
    /// The accepted `provider_credential` of each profile.
    credentials: BTreeMap<String, ToolData>,
    tool_keys: BTreeMap<String, BTreeMap<String, String>>,
    tool_data: BTreeMap<String, BTreeMap<String, ToolData>>,
    /// Each seller program's own state (section 10.12).
    tool_state: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

/// What a generation of the key mark starts with (technical section 6.1).
#[derive(Default)]
pub(crate) struct Seed {
    /// The `critical_at` that `sign` is known to postdate.
    pub(crate) sign_mark: u64,
    /// Where the state is sealed; `None` without sealing.
    pub(crate) disk: Option<Arc<seal::Disk>>,
    pub(crate) restored: Option<Box<seal::State>>,
    /// The verification policy of a handoff (section 6.2); `None` without one.
    pub(crate) policy: Option<Arc<handoff::Policy>>,
    /// Notified once the answer of a finished handoff is written (section 6.2).
    pub(crate) exit: Arc<tokio::sync::Notify>,
    /// A test's budgets in place of the guest's.
    #[cfg(test)]
    pub(crate) budgets: Option<Budgets>,
}

/// A CVM shape that the release acceptance qualified with the full miner and
/// measured seller path, and the aggregate budgets measured on it (technical
/// sections 10.6 "Actual CVM capacity" and 18.8).
pub(crate) struct Qualified {
    pub vcpus: usize,
    pub memory_mib: u64,
    pub budgets: Budgets,
}

/// The per-CVM budgets that production applies (technical section 10.6):
/// C_local with the aggregate receipt/pending-effect entry and byte budgets,
/// the buffer byte budget and the simultaneous connection/FD budget.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Budgets {
    /// C_local: the concurrent requests and probes.
    pub capacity: usize,
    /// The kept receipts, finished or pending: entries and envelope bytes.
    pub receipts: usize,
    pub receipt_bytes: usize,
    /// The request bodies, in the seller program and in the core, and the
    /// response delivery buffers of the running requests, in bytes: one
    /// budget for the whole CVM.
    pub buffer_bytes: usize,
    /// The simultaneous connections and descriptors of the whole CVM: every
    /// provider, buyer, operator, chain and background socket.
    pub connections: usize,
    /// The measured simultaneous buyer sockets of the seller program, from
    /// accept to close, within `connections` (sections 9.1 and 10.6).
    pub buyer_connections: usize,
}

impl Budgets {
    /// The concurrent requests these budgets admit: each running request
    /// reserves the seller program's copy of its request body at the buyer
    /// endpoint's bound, the core's reservation for the body, its parse and
    /// its provider request, its delivery buffer and its provider connection.
    pub(crate) fn concurrency(&self) -> usize {
        self.capacity
            .min(
                self.buffer_bytes
                    / (inference::REQUEST_BODY
                        + inference::CORE_REQUEST
                        + inference::DELIVERY_BUFFER),
            )
            .min(self.connections)
    }

    /// Offline preparation can share the working memory left after each
    /// slot reserves its buyer body, serialized request and delivery buffer.
    pub(crate) fn slots<'a>(&self, mut plugins: impl Iterator<Item = &'a str>) -> usize {
        let whole = self.concurrency();
        if !plugins.all(prepares_offline) {
            return whole;
        }
        let shared = self.buffer_bytes.saturating_sub(inference::REQUEST_WORK)
            / (inference::REQUEST_BODY + inference::HELD_REQUEST + inference::DELIVERY_BUFFER);
        whole.max(shared.min(self.capacity).min(self.connections))
    }
}

/// Whether `prepare` of this compiled plugin only computes. Any other plugin
/// may call the provider there (technical section 11.2) and keeps the parsed
/// body meanwhile.
pub(crate) fn prepares_offline(plugin: &str) -> bool {
    [
        tee_miner_provider_openai::ADAPTER,
        "openrouter",
        "tinfoil-router",
    ]
    .contains(&plugin)
}

/// The qualified shapes of this image. None is qualified yet, so a release
/// build has no local capacity (technical section 10.9).
const QUALIFIED: &[Qualified] = &[];

/// The budgets for a guest with `vcpus` available vCPUs, `memory_mib` of RAM
/// and descriptors for `connections` requests: the record of the largest
/// capacity qualified for a shape that the guest's resources cover, its C_local
/// never above 256 per available vCPU and its connection budget never above
/// `connections`; all zero without one (technical sections 4, 10.6 and 10.9).
/// The buyer sockets are the seller program's, which bounds them by its own
/// descriptor limit.
pub(crate) fn qualified_budgets(
    table: &[Qualified],
    vcpus: usize,
    memory_mib: u64,
    connections: usize,
) -> Budgets {
    let mut budgets = table
        .iter()
        .filter(|shape| shape.vcpus <= vcpus && shape.memory_mib <= memory_mib)
        .max_by_key(|shape| shape.budgets.capacity)
        .map_or_else(Budgets::default, |shape| shape.budgets);
    budgets.capacity = budgets.capacity.min(vcpus * 256);
    budgets.connections = budgets.connections.min(connections);
    budgets
}

/// Whether this is a test build, whose test-only stand may exercise a
/// tentative concurrency up to the hard ceiling (technical section 10.9).
fn test_stand() -> bool {
    cfg!(any(test, feature = "test-certificates"))
}

/// The available vCPUs of the guest.
fn guest_vcpus() -> usize {
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
}

/// The value in KiB of one `/proc/meminfo` field; 0 if unknown.
fn meminfo_kib(meminfo: &str, field: &str) -> u64 {
    meminfo
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .and_then(|rest| rest.trim().strip_suffix("kB"))
        .and_then(|kib| kib.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// The guest's RAM in MiB, from `MemTotal` of `/proc/meminfo`; 0 if unknown.
fn guest_memory_mib() -> u64 {
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    meminfo_kib(&meminfo, "MemTotal") / 1024
}

/// The test-only stand's buffer budget in bytes: `MemAvailable` of
/// `/proc/meminfo` when the miner starts, the RAM that the kernel and the
/// co-resident tools leave (section 10.6); 0 if unknown.
fn stand_memory(meminfo: &str) -> usize {
    usize::try_from(meminfo_kib(meminfo, "MemAvailable") << 10).unwrap_or(usize::MAX)
}

/// The soft descriptor limit of this process; 0 if unknown.
fn guest_descriptors() -> usize {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes only the given `rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return 0;
    }
    usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX)
}

/// The descriptors this process holds now; 0 if unknown.
fn open_descriptors() -> usize {
    std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count)
}

/// The requests that this process's descriptors carry (technical sections 10.6
/// and 18.8): each running request holds two of them, the seller program's
/// connection to the tool socket that carries it and its provider connection,
/// so the descriptors that `limit` leaves beside the `open` ones admit half as
/// many requests.
fn descriptor_connections(limit: usize, open: usize) -> usize {
    limit.saturating_sub(open) / 2
}

/// The budgets of this guest (technical section 10.6): those of the record of
/// its qualified shape, checked against the guest's available vCPUs, RAM and
/// descriptors. The test-only stand uses only the guest's hard
/// physical limits (section 10.9): 256 per available vCPU, the RAM available
/// at start for each byte budget and as the bound of the receipt entries, and its
/// descriptor limit, beside the descriptors open at start, for the connections.
pub(crate) fn local_budgets() -> Budgets {
    let connections = descriptor_connections(guest_descriptors(), open_descriptors());
    if test_stand() {
        let memory = stand_memory(&std::fs::read_to_string("/proc/meminfo").unwrap_or_default());
        return Budgets {
            capacity: guest_vcpus() * 256,
            receipts: memory,
            receipt_bytes: memory,
            buffer_bytes: memory,
            connections,
            buyer_connections: guest_descriptors(),
        };
    }
    qualified_budgets(QUALIFIED, guest_vcpus(), guest_memory_mib(), connections)
}

/// The ordinary concurrency of a provider pool within C_local (technical
/// sections 4 and 10.9): an owner-supplied number is not capacity, so a
/// release build admits the one request a passed probe has shown until a
/// probe group raises it; the test-only stand may use `max_concurrent` as its
/// tentative level.
fn provider_limit(max_concurrent: Option<usize>, local: usize) -> usize {
    if test_stand() {
        return max_concurrent.unwrap_or(local);
    }
    starting_limit(local)
}

/// The level at which a release build starts every provider pool (technical
/// section 10.9: "a first unknown pool starts at one").
fn starting_limit(local: usize) -> usize {
    local.min(1)
}

#[derive(Default)]
struct SaleCapacity {
    reasons: Option<(u64, BTreeMap<String, seller_config::SaleBlock>)>,
    applied: Option<u64>,
    observation: Value,
}

/// The tool keys, each checked profile with its configuration, plugin and
/// concurrency limit, and the budgets.
type Checked = (
    BTreeMap<String, BTreeMap<String, String>>,
    Vec<(Profile, profiles::Config, Arc<dyn ProviderPlugin>, usize)>,
    Budgets,
    BTreeMap<String, Arc<dyn ProviderPlugin>>,
);

/// A change of the sealed items and the sender of its answer.
type Pending = (
    Box<dyn FnOnce(&mut Identity) -> Result<(), ApiError> + Send>,
    tokio::sync::oneshot::Sender<Result<(), ApiError>>,
);

/// An Assignment that this launch signed, with its verified co-signature.
type SignedAssignment = (sandbox_records::Assignment, [u8; 64]);

/// Builds the network of a profile (technical section 11.4).
type MakeOrigins = Box<dyn Fn(&Profile, [u8; 32]) -> Result<Origins, String> + Send + Sync>;

pub struct Miner {
    keys: Keys,
    tls_identity: Arc<tls::TlsIdentity>,
    sign_mark: u64,
    disk: Option<Arc<seal::Disk>>,
    /// The changes of sealed items, and those of them that are sealed.
    changes: AtomicU64,
    sealed: AtomicU64,
    started_at: u64,
    identity: RwLock<Identity>,
    /// The test fixture profiles and the endpoints that the operator
    /// granted (technical sections 4 and 9.4), by profile id; a granted
    /// profile's id is its canonical endpoint.
    profiles: RwLock<BTreeMap<String, Arc<RuntimeProfile>>>,
    /// Last revoked claim per pair, retained until the endpoint is granted again.
    /// No probe receipt or previous qualification is retained here.
    revoked_probe_claims: Mutex<BTreeMap<String, profiles::Claims>>,
    /// The compiled plugins by name, and the network of a new profile.
    plugins: BTreeMap<String, Arc<dyn ProviderPlugin>>,
    make_origins: MakeOrigins,
    secret_transaction: Arc<AsyncMutex<()>>,
    activations: core::Activations,
    /// The changes of sealed items that wait for the next write (T §9.4).
    pending: Mutex<Vec<Pending>>,
    attestation_lock: AsyncMutex<()>,
    attestor: Arc<dyn Attestor>,
    slots: Arc<Semaphore>,
    /// The request work bytes (technical section 10.6).
    parse: Arc<inference::Memory>,
    /// The bytes for whole answers (technical section 10.6).
    answers: Arc<inference::Memory>,
    /// The size of `slots`: the concurrency that C_local and the buffer and
    /// connection budgets admit (technical sections 4 and 10.6).
    slot_limit: usize,
    /// The per-CVM budgets (technical section 10.6); the receipt budgets
    /// bound `records`.
    pub(crate) budgets: Budgets,
    records: Mutex<Records>,
    /// The releases GOSH admitted and the latest passed critical change, from
    /// the market seller program (section 10.13); `None` before the first body.
    admitted: Mutex<Option<AdmittedInput>>,
    /// Section 6.2: the policy a handoff verifies its peer with, the nonces
    /// this miner gave by `import/start` with the nonce each answered and
    /// when, the attested TLS key of each instance that may hold its keys,
    /// and the end of its process.
    policy: Option<Arc<handoff::Policy>>,
    imports: Mutex<handoff::Imports>,
    /// Section 10.13: the local public appraisal opening of this miner as a
    /// handoff source, from the market seller; `None` before one.
    local_opening: Mutex<Option<LocalOpening>>,
    keys_left: Mutex<BTreeSet<[u8; 32]>>,
    exit: Arc<tokio::sync::Notify>,
    /// Signals each deleted receipt to a handoff that waits for them.
    receipts_changed: watch::Sender<()>,
    /// The number of the latest accepted body of section 10.13.
    views: watch::Sender<u64>,
    stopping: watch::Sender<bool>,
    /// Section 10.4: signals each new seller-program data item to the reads
    /// that wait for it.
    data_changed: watch::Sender<()>,
    /// Technical section 9.1: the measured seller's last `sale_capacity`
    /// observation (section 10.13), `null` without one; never persisted.
    sale_capacity: Mutex<SaleCapacity>,
    /// T §15, §9.4: the latest `seller/policy` public verifier WASM opening,
    /// kept in memory only, never sealed.
    seller_policy: Mutex<Option<ToolData>>,
    /// A critical key change abandons this generation (section 6.1). Read
    /// guards keep signing, receipt publication, attestation release and
    /// response delivery before retirement.
    retired: Arc<RwLock<bool>>,
    /// The approved NetworkRelease release input (GOSH Sandbox Interfaces §3).
    network_release: std::sync::OnceLock<sandbox_records::NetworkRelease>,
    /// GOSH Sandbox Security Protocol S4: the one Assignment signed for each order address in
    /// this launch, with its verified co-signature.
    assignments: Mutex<BTreeMap<[u8; 64], SignedAssignment>>,
    /// GOSH Sandbox §3: the Wallet keys that the seller tool has declared in this launch. A paid order
    /// keeps the key that signed it.
    wallet_keys: Mutex<BTreeSet<[u8; 32]>>,
    /// X6.1: test appraisers exercise the same gates as measured release profiles.
    #[cfg(test)]
    pub(crate) admitted_profiles:
        Mutex<BTreeMap<(String, String), Arc<qualified::AdmittedProfile>>>,
    /// X6, C7.1: the protected routes by H(Qualification), with their tool.
    pub(crate) protected: Mutex<qualified::ProtectedRoutes>,
    /// Section 10.9: what the channel probes ask, and what gets their answers.
    probe_tasks: probe_tasks::ProbeTasks,
    #[cfg(test)]
    send_poll_hooks: Mutex<Option<inference::SendPollHooks>>,
    /// Completed upstream reads before awaiting the seller's delivery acknowledgment.
    #[cfg(test)]
    delivery_ends: std::sync::atomic::AtomicUsize,
    /// Upstream response heads observed so far (section 10.9 test timing).
    #[cfg(test)]
    heads: std::sync::atomic::AtomicUsize,
}

impl Miner {
    pub fn new(
        profiles_json: &[u8],
        tools: Vec<String>,
        plugins: Vec<Box<dyn ProviderPlugin>>,
        attestor: Arc<dyn Attestor>,
    ) -> Result<Arc<Self>, String> {
        let seed = Seed::default();
        Self::build(profiles_json, tools, plugins, attestor, Origins::new, seed)
    }

    /// A miner that holds a body of section 10.13, so that it attests.
    #[cfg(test)]
    pub(crate) fn new_for_test(
        profiles_json: &[u8],
        tools: Vec<String>,
        plugins: Vec<Box<dyn ProviderPlugin>>,
        attestor: Arc<dyn Attestor>,
        client: reqwest::Client,
    ) -> Result<Arc<Self>, String> {
        let origins = move |profile: &_, sign| Origins::with_client(profile, sign, client.clone());
        let seed = Seed::default();
        let miner = Self::build(profiles_json, tools, plugins, attestor, origins, seed)?;
        miner.admit_for_test();
        Ok(miner)
    }

    /// `new_for_test` with `budgets` in place of the guest's, and with one
    /// client of `builder` for each connection, as in a release.
    #[cfg(test)]
    pub(crate) fn new_for_test_with_budgets(
        profiles_json: &[u8],
        tools: Vec<String>,
        plugins: Vec<Box<dyn ProviderPlugin>>,
        attestor: Arc<dyn Attestor>,
        builder: impl Fn() -> reqwest::ClientBuilder + Clone + Send + Sync + 'static,
        budgets: Option<Budgets>,
    ) -> Result<Arc<Self>, String> {
        let origins =
            move |profile: &_, sign| Origins::with_builder(profile, sign, builder.clone());
        let seed = Seed {
            budgets,
            ..Seed::default()
        };
        let miner = Self::build(profiles_json, tools, plugins, attestor, origins, seed)?;
        miner.admit_for_test();
        Ok(miner)
    }

    /// `new_for_test` whose live connections (X6) use `tls` and go to
    /// `address`.
    #[cfg(test)]
    pub(crate) fn new_for_test_live(
        profiles_json: &[u8],
        tools: Vec<String>,
        plugins: Vec<Box<dyn ProviderPlugin>>,
        attestor: Arc<dyn Attestor>,
        client: reqwest::Client,
        (tls, address): (Arc<rustls::ClientConfig>, std::net::SocketAddr),
        budgets: Option<Budgets>,
    ) -> Result<Arc<Self>, String> {
        let origins = move |profile: &_, sign| {
            Origins::with_client(profile, sign, client.clone())
                .map(|origins| origins.with_live_tls(tls.clone(), address))
        };
        let miner = Self::build(
            profiles_json,
            tools,
            plugins,
            attestor,
            origins,
            Seed {
                budgets,
                ..Seed::default()
            },
        )?;
        miner.admit_for_test();
        Ok(miner)
    }

    #[cfg(test)]
    fn admit_for_test(&self) {
        *self.admitted.lock().unwrap() = Some(AdmittedInput {
            releases: Vec::new(),
            critical_at: 0,
            transfer_critical_at: 0,
            chain_time: 0,
            valid_until: Some(0),
            policy_selection: hex::encode([0; 32]),
            installed: Instant::now(),
            withdrawn: false,
            seq: 0,
        });
    }

    /// Start step 1 of section 6: checks the tools and `profiles.json` and
    /// calls each profile's plugin `check_profile`, without creating keys.
    pub fn check(
        profiles_json: &[u8],
        tools: Vec<String>,
        plugins: Vec<Box<dyn ProviderPlugin>>,
    ) -> Result<(), String> {
        Self::checked(profiles_json, tools, plugins).map(|_| ())
    }

    fn checked(
        profiles_json: &[u8],
        tools: Vec<String>,
        plugins: Vec<Box<dyn ProviderPlugin>>,
    ) -> Result<Checked, String> {
        if tools.is_empty() || tools.iter().any(|id| !valid_id(id)) {
            return Err("invalid tool list".to_owned());
        }
        // T §3.4: the tool id `miner` would name the miner's own service.
        if tools.iter().any(|id| id == "miner") {
            return Err("the tool id miner is reserved".to_owned());
        }
        let mut tool_keys = BTreeMap::new();
        for tool in tools {
            if tool_keys.insert(tool, BTreeMap::new()).is_some() {
                return Err("duplicate tool".to_owned());
            }
        }
        let document: Document =
            serde_json::from_slice(profiles_json).map_err(|_| "invalid profiles JSON")?;
        if document.v != 1 {
            return Err("unsupported profiles version".to_owned());
        }
        let budgets = local_budgets();
        let mut plugins_by_name: BTreeMap<String, Arc<dyn ProviderPlugin>> = BTreeMap::new();
        for plugin in plugins {
            if plugins_by_name
                .insert(plugin.name().to_owned(), Arc::from(plugin))
                .is_some()
            {
                return Err("duplicate plugin".to_owned());
            }
        }
        let global_limit = budgets.slots(plugins_by_name.keys().map(String::as_str));
        let mut checked = Vec::new();
        for (id, config) in document.profiles {
            // Technical section 4: fixture profiles are test-only; a granted
            // endpoint's profile is created by its grant, never from here.
            if !(valid_id(&id) || canonical_endpoint(&id))
                || !config.params.is_object()
                || config
                    .request_overrides
                    .as_ref()
                    .is_some_and(|v| !v.is_object())
                || config.models.keys().any(|m| !m.is_ascii())
                || !matches!(config.data_policy.as_str(), "no_retention" | "unspecified")
            {
                return Err("invalid profile".to_owned());
            }
            let limit = provider_limit(config.max_concurrent, global_limit);
            // A provider pool is independent of C_local, which bounds them all
            // together (technical section 4).
            if test_stand() && limit == 0 {
                return Err("invalid profile concurrency".to_owned());
            }
            let plugin = plugins_by_name
                .get(&config.plugin)
                .ok_or("unknown plugin")?
                .clone();
            let profile = Profile {
                id,
                origins: config.origins.clone(),
                params: config.params.clone(),
                region: config.region.clone(),
                data_policy: Some(config.data_policy.clone()),
                request_overrides: config.request_overrides.clone(),
            };
            plugin.check_profile(&profile)?;
            checked.push((profile, config, plugin, limit));
        }
        Ok((tool_keys, checked, budgets, plugins_by_name))
    }

    fn build<F>(
        profiles_json: &[u8],
        tools: Vec<String>,
        plugins: Vec<Box<dyn ProviderPlugin>>,
        attestor: Arc<dyn Attestor>,
        make_origins: F,
        seed: Seed,
    ) -> Result<Arc<Self>, String>
    where
        F: Fn(&Profile, [u8; 32]) -> Result<Origins, String> + Send + Sync + 'static,
    {
        let (tool_keys, checked, budgets, plugins) = Self::checked(profiles_json, tools, plugins)?;
        #[cfg(test)]
        let budgets = seed.budgets.unwrap_or(budgets);
        let global_limit = budgets.slots(plugins.keys().map(String::as_str));
        // Technical section 10.6: one limit for the open connections of all
        // profiles. An unqualified guest admits no request; its activations
        // stay within its descriptors.
        let connections = Connections::new(match budgets.connections {
            0 => descriptor_connections(guest_descriptors(), open_descriptors()),
            limit => limit,
        });
        let make_origins = move |profile: &Profile, sign| {
            make_origins(profile, sign).map(|net| net.counted_in(connections.clone()))
        };
        let restored = seed.restored.is_some();
        let (keys, tls_identity, identity, keys_left) = match seed.restored {
            // The same measurement has the image's tools and profiles.
            Some(state) => (
                Keys::from_bytes(&state.sign, &state.kem).ok_or("invalid sealed keys")?,
                tls::TlsIdentity::from_secret(&state.tls)?,
                state.identity,
                state.keys_left,
            ),
            None => {
                let mut bootstrap_nonce = [0u8; 32];
                OsRng.fill_bytes(&mut bootstrap_nonce);
                let tool_data = tool_keys
                    .keys()
                    .map(|tool| (tool.clone(), BTreeMap::new()))
                    .collect();
                let identity = Identity {
                    operator: None,
                    bootstrap_nonce,
                    owner_binding: None,
                    last_seq: 0,
                    credentials: BTreeMap::new(),
                    tool_keys,
                    tool_data,
                    tool_state: BTreeMap::new(),
                };
                let tls_identity = tls::TlsIdentity::new()?;
                (Keys::new(), tls_identity, identity, BTreeSet::new())
            }
        };
        let mut profiles = BTreeMap::new();
        for (profile, config, plugin, limit) in checked {
            let net = make_origins(&profile, keys.sign_public)?;
            let credential = identity.credentials.get(&profile.id);
            let credential = credential.map(|data| data.bytes.clone());
            profiles.insert(
                profile.id.clone(),
                Arc::new(RuntimeProfile {
                    credential_key: profile.id.clone(),
                    profile,
                    plugin,
                    net,
                    models: RwLock::new(config.models),
                    overrides: config.request_overrides,
                    session: RwLock::new(None),
                    restored: AsyncMutex::new(credential),
                    spend_lock: AsyncMutex::new(()),
                    slots: Arc::new(Semaphore::new(limit)),
                    probe_lock: Arc::default(),
                    running: Arc::default(),
                    learned: Mutex::default(),
                    limit: AtomicUsize::new(limit).into(),
                    admitted: AtomicU64::new(0).into(),
                    alongside: Arc::default(),
                    probe: Arc::default(),
                    removed: AtomicBool::new(false),
                    send_order: RwLock::new(()),
                    terminated: AtomicBool::new(false),
                    ended: watch::Sender::new(()),
                    granted: false,
                }),
            );
        }
        // Section 6.1: a sealed endpoint grant comes back as its profile,
        // without models until its restored activation discovers them again.
        for (url, credential) in &identity.credentials {
            if profiles.contains_key(url) || !canonical_endpoint(url) {
                continue;
            }
            let (Some(plugin), Ok(profile)) = (
                endpoint_plugin(&plugins, url),
                tee_miner_provider_openai::profile(url),
            ) else {
                continue;
            };
            let net = make_origins(&profile, keys.sign_public)?;
            let granted = granted_profile(
                plugin,
                profile,
                net,
                global_limit,
                Some(credential.bytes.clone()),
                &profiles,
            );
            profiles.insert(url.clone(), granted);
        }
        let (stopping, _) = watch::channel(false);
        let miner = Arc::new(Self {
            keys,
            retired: tls_identity.retired.clone(),
            network_release: std::sync::OnceLock::new(),
            assignments: Mutex::default(),
            wallet_keys: Mutex::default(),
            tls_identity,
            sign_mark: seed.sign_mark,
            disk: seed.disk,
            // New keys are the first change.
            changes: AtomicU64::new(u64::from(!restored)),
            sealed: AtomicU64::new(0),
            started_at: now(),
            identity: RwLock::new(identity),
            profiles: RwLock::new(profiles),
            revoked_probe_claims: Mutex::default(),
            plugins,
            make_origins: Box::new(make_origins),
            secret_transaction: Arc::default(),
            activations: core::Activations::default(),
            pending: Mutex::default(),
            attestation_lock: AsyncMutex::new(()),
            attestor,
            slots: Arc::new(Semaphore::new(global_limit)),
            parse: inference::Memory::requests(budgets.buffer_bytes, global_limit),
            answers: inference::Memory::answers(budgets.buffer_bytes, global_limit),
            slot_limit: global_limit,
            budgets,
            records: Mutex::new(Records {
                frozen: !keys_left.is_empty(),
                ..Records::default()
            }),
            admitted: Mutex::new(None),
            policy: seed.policy,
            imports: Mutex::default(),
            local_opening: Mutex::default(),
            keys_left: Mutex::new(keys_left),
            exit: seed.exit,
            receipts_changed: watch::channel(()).0,
            views: watch::channel(0).0,
            stopping,
            data_changed: watch::channel(()).0,
            sale_capacity: Mutex::default(),
            seller_policy: Mutex::default(),
            #[cfg(test)]
            admitted_profiles: Mutex::default(),
            protected: Mutex::default(),
            probe_tasks: probe_tasks::ProbeTasks::default(),
            #[cfg(test)]
            send_poll_hooks: Mutex::new(None),
            #[cfg(test)]
            delivery_ends: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            heads: std::sync::atomic::AtomicUsize::new(0),
        });
        if restored {
            let miner = miner.clone();
            for profile in miner.profile_list() {
                let restoring = miner.clone();
                miner.while_serving(async move {
                    if restoring.fresh_view(0).await.is_ok() {
                        restoring.restore(&profile).await;
                    }
                });
            }
        }
        Ok(miner)
    }

    /// Runs `work` until it ends, the miner stops or its keys retire.
    fn while_serving(
        self: &Arc<Self>,
        work: impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        let miner = self.clone();
        tokio::spawn(async move {
            let mut stop = miner.stopping.subscribe();
            tokio::select! {
                _ = stop.wait_for(|stopped| *stopped) => {}
                _ = key_mark::until_retired(&miner.retired, work) => {}
            }
        });
    }

    /// `activate_restored` for a request, which does not wait for the provider.
    pub(crate) fn activate_again(self: &Arc<Self>, profile: Arc<RuntimeProfile>) {
        let miner = self.clone();
        self.while_serving(async move {
            let _ = miner.activate_restored(&profile).await;
        });
    }

    /// Section 6.1: activates the sealed credential of `profile`, again after a
    /// growing pause of at most 30 s while the provider gives no answer: the
    /// seller sends no request for a profile that is not ready. A refused
    /// credential is not sent again.
    async fn restore(self: &Arc<Self>, profile: &Arc<RuntimeProfile>) {
        for attempt in 0.. {
            let failed = self.activate_restored(profile).await.err();
            let active = || {
                let session = profile.session.read().unwrap_or_else(|e| e.into_inner());
                session.is_some()
            };
            if matches!(
                failed,
                Some(PluginError::BadCredential(_) | PluginError::BadRequest(_))
            ) || profile.restored.lock().await.is_none()
                || !profile.current()
                || active()
            {
                return;
            }
            let pause = Duration::from_secs((1 << attempt.min(5)).min(30));
            if let Some(error) = failed {
                println!(
                    "tee-miner: provider discovery: {}; again in {} s",
                    ApiError::plugin(error).code(),
                    pause.as_secs()
                );
            }
            tokio::time::sleep(pause).await;
        }
    }

    /// Section 6.1: calls `activate` again for the sealed `provider_credential`
    /// of `profile`, at the restore and, where that failed, at the next request
    /// of the profile; nothing to do while such a call runs.
    async fn activate_restored(
        self: &Arc<Self>,
        profile: &Arc<RuntimeProfile>,
    ) -> Result<(), PluginError> {
        if self.view_seq() == 0 {
            return Ok(());
        }
        let Ok(mut restored) = profile.restored.try_lock() else {
            return Ok(());
        };
        let Some(credential) = restored.clone() else {
            return Ok(());
        };
        let session = profile
            .plugin
            .activate(&profile.net, &profile.profile, credential)
            .await?;
        *restored = None;
        // A credential accepted meanwhile keeps its session.
        let mut active = profile.session.write().unwrap_or_else(|e| e.into_inner());
        if active.is_none() {
            discover(profile, &session);
            *active = Some(Arc::new(session));
        }
        Ok(())
    }

    /// The chain time of the current section 10.13 view; `None` without one.
    /// X6.2: destroys the protected routes of `provider`, or of its pair
    /// with `model`, and cancels their unsent private bytes.
    pub(crate) async fn invalidate_protected(&self, provider: &str, model: Option<&str>) {
        let routes: Vec<_> = {
            let mut protected = self.protected.lock().unwrap_or_else(|e| e.into_inner());
            let affected: Vec<[u8; 32]> = protected
                .iter()
                .filter(|(_, (_, route))| {
                    let qualification = route.qualification();
                    qualification.provider == provider
                        && model.is_none_or(|model| qualification.model == model)
                })
                .map(|(hash, _)| *hash)
                .collect();
            affected
                .iter()
                .filter_map(|hash| protected.remove(hash))
                .collect()
        };
        for (_, route) in routes {
            route.invalidate().await;
        }
    }

    fn protected_time(&self) -> Option<qualified::AppraisalTime> {
        let admitted = self.admitted.lock().unwrap_or_else(|e| e.into_inner());
        let view = admitted.as_ref().filter(|view| view.permits())?;
        let opening = self.local_opening.lock().unwrap_or_else(|e| e.into_inner());
        let opening = opening.as_ref()?;
        let chain_time = view.now();
        let release = view.releases.iter().find(|release| {
            release.release_id == opening.release_id
                && release.measurements_sha256 == opening.measurements_sha256
                && release.retire_at.is_none_or(|end| chain_time < end)
        })?;
        Some(qualified::AppraisalTime {
            chain_time,
            policy_selection: decode_hex::<32>(&view.policy_selection).ok()?,
            policy_effective_at: view.transfer_critical_at,
            release_id: decode_hex::<32>(&release.release_id).ok()?,
            measurements_sha256: decode_hex::<32>(&release.measurements_sha256).ok()?,
        })
    }

    fn protected_authority(
        self: &Arc<Self>,
        profile: &Arc<RuntimeProfile>,
        session: &Arc<tee_miner_provider_api::Session>,
        model: &tee_miner_provider_api::ModelEntry,
    ) -> Option<qualified::Authority> {
        let miner = Arc::downgrade(self);
        let profile = Arc::downgrade(profile);
        let session = Arc::downgrade(session);
        let model = model.clone();
        Some(qualified::Authority {
            time: self.protected_time()?,
            current: Arc::new(move || {
                let miner = miner.upgrade()?;
                let profile = profile.upgrade()?;
                let session = session.upgrade()?;
                if !miner.route_current(&profile, &model)
                    || !profile
                        .session
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .is_some_and(|active| Arc::ptr_eq(active, &session))
                {
                    return None;
                }
                miner.protected_time()
            }),
        })
    }

    fn evidence_profile(
        &self,
        endpoint: &str,
        model: &str,
        digest: &[u8; 32],
    ) -> Option<Arc<qualified::AdmittedProfile>> {
        #[cfg(test)]
        if let Some(profile) = self
            .admitted_profiles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(endpoint.to_owned(), model.to_owned()))
        {
            return profile
                .matches(endpoint, model, digest)
                .then(|| profile.clone());
        }
        runtime::evidence_profile(endpoint, model, digest)
    }

    pub(crate) fn chain_now(&self) -> Option<u64> {
        let admitted = self.admitted.lock().unwrap_or_else(|e| e.into_inner());
        admitted.as_ref().map(AdmittedInput::now)
    }

    /// Section 10.9: the current pair must be selected by the accepted
    /// config that the seller has applied. Only the separate claim starts work.
    pub(crate) fn probe_config(
        &self,
        provider: &str,
        model: &str,
    ) -> Option<(u64, seller_config::PairRates)> {
        let identity = self.identity.read().unwrap_or_else(|e| e.into_inner());
        let config = identity.tool_data.get("seller")?.get("config")?;
        let applied = self
            .sale_capacity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .applied;
        if applied != Some(config.seq) {
            return None;
        }
        let mut selected = seller_config::validate(&config.bytes).ok()?;
        let pair = selected.models.get_mut(model)?.remove(provider)?;
        Some((config.seq, pair.rates))
    }

    /// Market P2: whether the operator gave the pair a context length.
    pub(crate) fn offers_length(&self, provider: &str, model: &str) -> bool {
        let identity = self.identity.read().unwrap_or_else(|e| e.into_inner());
        let config = identity
            .tool_data
            .get("seller")
            .and_then(|data| data.get("config"));
        config
            .and_then(|config| seller_config::validate(&config.bytes).ok())
            .and_then(|config| config.models.get(model)?.get(provider)?.context_length)
            .is_some()
    }

    pub(crate) fn probe_config_current(&self, seq: u64) -> bool {
        let identity = self.identity.read().unwrap_or_else(|e| e.into_inner());
        identity
            .tool_data
            .get("seller")
            .and_then(|data| data.get("config"))
            .is_some_and(|config| config.seq == seq)
            && self
                .sale_capacity
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .applied
                == Some(seq)
    }

    /// T 10.7: a fresh applied P8 observation must show no remaining
    /// demand or reservations before config deselection releases receipts.
    pub(crate) fn probe_retained(&self, provider: &str, model: &str) -> bool {
        let identity = self.identity.read().unwrap_or_else(|e| e.into_inner());
        let Some(config) = identity
            .tool_data
            .get("seller")
            .and_then(|data| data.get("config"))
        else {
            return true;
        };
        let Ok(selected) = seller_config::validate(&config.bytes) else {
            return true;
        };
        if selected
            .models
            .get(model)
            .is_some_and(|pairs| pairs.contains_key(provider))
        {
            return true;
        }
        let capacity = self.sale_capacity.lock().unwrap_or_else(|e| e.into_inner());
        if capacity.applied != Some(config.seq)
            || capacity.observation["config_seq"].as_u64() != Some(config.seq)
        {
            return true;
        }
        let counts = &capacity.observation["models"][model][provider];
        ["requested", "reserved", "offered", "active"]
            .iter()
            .any(|field| counts[*field].as_u64().unwrap_or(0) > 0)
    }

    fn reconcile_probe_selection(&self) {
        for profile in self.profile_list() {
            let mut probe = profile.probe.lock().unwrap_or_else(|e| e.into_inner());
            let removed_running = probe
                .running
                .iter()
                .any(|model| !self.probe_retained(&profile.profile.id, model));
            let released =
                probe.remove_where(|model| !self.probe_retained(&profile.profile.id, model));
            drop(probe);
            if removed_running {
                profile.ended.send_replace(());
            }
            inference::forget_probe_receipts(self, released);
        }
    }

    /// Section 9.1: loss of the sale observation does not unapply the P2
    /// config. Keep its sequence for claim validation under section 10.9.
    /// A number above the accepted one is of the former keys, whose seller
    /// program may still report after the new ones came.
    pub(crate) fn set_sale_capacity(&self, body: Value) {
        let accepted = {
            let identity = self.identity.read().unwrap_or_else(|e| e.into_inner());
            let seller = identity.tool_data.get("seller");
            seller.and_then(|data| Some(data.get("config")?.seq))
        };
        let observation = body["sale_capacity"].clone();
        let reasons = body["sale_seq"].as_u64().and_then(|seq| {
            serde_json::from_value(body["sale_blocked"].clone())
                .ok()
                .map(|map| (seq, map))
        });
        {
            let mut capacity = self.sale_capacity.lock().unwrap_or_else(|e| e.into_inner());
            let reported = observation["config_seq"].as_u64();
            if let Some(seq) = reported.filter(|seq| Some(*seq) <= accepted) {
                capacity.applied = capacity.applied.max(Some(seq));
            }
            capacity.reasons = reasons;
            capacity.observation = observation;
        }
        self.reconcile_probe_selection();
    }

    pub(crate) fn profile(&self, id: &str) -> Option<Arc<RuntimeProfile>> {
        let profiles = self.profiles.read().unwrap_or_else(|e| e.into_inner());
        profiles.get(id).cloned()
    }

    pub(crate) fn profile_list(&self) -> Vec<Arc<RuntimeProfile>> {
        let profiles = self.profiles.read().unwrap_or_else(|e| e.into_inner());
        profiles.values().cloned().collect()
    }

    /// Section 10.13: before a private write, the route pinned at the start
    /// of a request is still the granted profile and its current model.
    pub(crate) fn route_current(
        &self,
        profile: &Arc<RuntimeProfile>,
        model: &tee_miner_provider_api::ModelEntry,
    ) -> bool {
        self.profile(&profile.profile.id)
            .is_some_and(|current| Arc::ptr_eq(&current, profile))
            && profile
                .model_entry(&model.canonical)
                .is_some_and(|(current, _)| current.provider_model == model.provider_model)
    }

    /// Refuses a sealed state above 1 MiB, or one that would bring slot 1 past
    /// the end of the disk (section 6.1).
    fn fits(&self, identity: &Identity) -> Result<(), ApiError> {
        let room = self.disk.as_ref().map_or(seal::MAX_STATE, |disk| disk.room);
        if seal::encoded_len(self, identity) > room {
            return Err(ApiError::too_large());
        }
        Ok(())
    }

    /// Takes a change to the sealed items, before `identity` is unlocked.
    fn take(&self, identity: &Identity) -> Result<(), ApiError> {
        if !self.keys_left().is_empty() {
            return Err(ApiError::not_ready());
        }
        self.fits(identity)?;
        self.changes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// Makes `change` to the sealed items, or changes nothing; `change_sealed`
    /// uses it where nothing is sealed.
    fn change(
        &self,
        change: impl FnOnce(&mut Identity) -> Result<(), ApiError>,
    ) -> Result<(), ApiError> {
        let mut identity = self.identity.write().unwrap_or_else(|e| e.into_inner());
        let mut changed = identity.clone();
        change(&mut changed)?;
        self.take(&changed)?;
        *identity = changed;
        Ok(())
    }

    fn sealing(&self) -> bool {
        self.disk.as_ref().is_some_and(|disk| disk.sealing())
    }

    /// The instances that may hold this miner's keys (section 6.2).
    fn keys_left(&self) -> MutexGuard<'_, BTreeSet<[u8; 32]>> {
        self.keys_left.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Hold the handoff lock through signing so the key cannot move between
    /// the check and the signature (section 6.2, steps 4 and 5).
    fn signing_guard(&self) -> Result<MutexGuard<'_, BTreeSet<[u8; 32]>>, ApiError> {
        let keys_left = self.keys_left();
        if !keys_left.is_empty() {
            return Err(ApiError::not_ready());
        }
        Ok(keys_left)
    }

    fn sign_digest(&self, digest: &[u8]) -> Result<String, ApiError> {
        let _guard = self.signing_guard()?;
        Ok(self.keys.sign_digest(digest))
    }

    /// Seals the new keys of a generation (section 6.1) and returns once they
    /// are flushed, at once without sealing.
    pub(crate) async fn seal(self: &Arc<Self>) -> Result<(), ApiError> {
        let Some(disk) = self.disk.clone().filter(|disk| disk.sealing()) else {
            return Ok(());
        };
        let wanted = self.changes.load(Ordering::SeqCst);
        if self.sealed.load(Ordering::SeqCst) >= wanted {
            return Ok(());
        }
        let mut store = disk.store.clone().lock_owned().await;
        if self.sealed.load(Ordering::SeqCst) >= wanted {
            return Ok(());
        }
        let miner = self.clone();
        // The write owns the disk until it ends, also when its caller is gone.
        tokio::task::spawn_blocking(move || {
            // T §6.1: a machine error of the write waited for stops sealing.
            if !disk.sealing() {
                return Ok(());
            }
            // Retired keys are never written again (key mark), nor keys that
            // may have left by a handoff (section 6.2).
            if *miner.retired.read().unwrap_or_else(|e| e.into_inner())
                || !miner.keys_left().is_empty()
            {
                return Err(ApiError::not_ready());
            }
            let changes = miner.changes.load(Ordering::SeqCst);
            let state = {
                let identity = miner.identity.read().unwrap_or_else(|e| e.into_inner());
                seal::encode(&miner, &identity, &BTreeSet::new())
            };
            match store.write(&state) {
                Ok(true) => miner.sealed.store(changes, Ordering::SeqCst),
                Ok(false) => disk.stop(),
                // T §6.1: a machine error stops sealing.
                Err(_) => {
                    disk.fail();
                    return Err(ApiError::internal());
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| ApiError::internal())?
    }

    /// T §9.4, §6.1: makes `change` to the sealed items once a seal of the
    /// changed items is written, so no reader sees them before; a write that
    /// fails is a machine error: sealing stops and `change` is refused. A
    /// change that fails changes nothing. Changes that arrive while a write
    /// runs go together into the next write.
    async fn change_sealed(
        self: &Arc<Self>,
        change: impl FnOnce(&mut Identity) -> Result<(), ApiError> + Send + 'static,
    ) -> Result<(), ApiError> {
        let Some(disk) = self.disk.clone() else {
            return self.change(change);
        };
        let (sender, mut answer) = tokio::sync::oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((Box::new(change), sender));
        let mut store = disk.store.clone().lock_owned().await;
        if let Ok(result) = answer.try_recv() {
            return result;
        }
        let miner = self.clone();
        // The write owns the disk until it ends, also when its caller is gone.
        tokio::task::spawn_blocking(move || {
            let batch =
                std::mem::take(&mut *miner.pending.lock().unwrap_or_else(|e| e.into_inner()));
            let sealing = disk.sealing();
            if (sealing && *miner.retired.read().unwrap_or_else(|e| e.into_inner()))
                || !miner.keys_left().is_empty()
            {
                for (_, sender) in batch {
                    let _ = sender.send(Err(ApiError::not_ready()));
                }
                return;
            }
            let mut candidate = miner
                .identity
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let mut answers = Vec::with_capacity(batch.len());
            let mut made = 0;
            for (change, sender) in batch {
                let mut next = candidate.clone();
                let result = change(&mut next).and_then(|()| miner.fits(&next));
                if result.is_ok() {
                    candidate = next;
                    made += 1;
                }
                answers.push((sender, result));
            }
            // T §6.1: after a machine error nothing more is written.
            let written = match made {
                0 => Ok(false),
                _ if !sealing => Ok(false),
                _ => store.write(&seal::encode(&miner, &candidate, &BTreeSet::new())),
            };
            match written {
                Ok(written) => {
                    if made > 0 {
                        *miner.identity.write().unwrap_or_else(|e| e.into_inner()) = candidate;
                        let now = miner.changes.fetch_add(made, Ordering::SeqCst) + made;
                        if written {
                            miner.sealed.store(now, Ordering::SeqCst);
                        } else if sealing {
                            disk.stop();
                        }
                    }
                    for (sender, result) in answers {
                        let _ = sender.send(result);
                    }
                }
                // T §6.1: a machine error stops sealing and refuses the changes.
                Err(_) => {
                    disk.fail();
                    for (sender, result) in answers {
                        let _ = sender.send(result.and(Err(ApiError::internal())));
                    }
                }
            }
        })
        .await
        .map_err(|_| ApiError::internal())?;
        answer.await.map_err(|_| ApiError::internal())?
    }

    pub(crate) fn tls_identity(&self) -> Arc<tls::TlsIdentity> {
        self.tls_identity.clone()
    }

    pub fn operator_router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/v1/status", get(operator_status))
            .route("/v1/operator", put(set_operator))
            .route("/v1/attest", post(operator_attest))
            .route("/v1/secrets", post(accept_secret))
            .route("/v1/purchase-report", get(operator_purchase))
            .route("/v1/import/start", post(handoff::import_start))
            .fallback(not_found)
            .method_not_allowed_fallback(not_found)
            .layer(middleware::from_fn(operator_body_limit))
            .layer(CatchPanicLayer::custom(|_| {
                ApiError::internal().into_response()
            }))
            .with_state(self)
    }

    pub fn tool_router(self: Arc<Self>, tool: &str) -> Router {
        if !self
            .identity
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .tool_keys
            .contains_key(tool)
        {
            return Router::new().fallback(not_found);
        }
        Router::new()
            .route("/v1/status", get(tool_status))
            .route("/v1/attest", post(tool_attest))
            .route("/v1/purchase-report", get(tool_purchase))
            .route("/v1/tool/data/{name}", get(tool_data))
            .route("/v1/tool/keys/{purpose}", put(tool_key))
            .route(
                "/v1/infer",
                post(inference::infer).delete(inference::end_infer),
            )
            .route("/v1/sandbox/qualify", post(tool_sandbox_qualify))
            .route("/v1/offer", post(tool_offer))
            .route("/v1/handover", post(tool_handover))
            .route("/v1/invoice", post(invoice::sign))
            .route("/v1/tool/state", get(tool_state_get).put(tool_state_put))
            .route("/v1/tool/admitted", put(tool_admitted))
            .route("/v1/sandbox/sign", post(sandbox::sign))
            .route("/v1/receipts/by-context/{context}", get(receipt_by_context))
            .route(
                "/v1/receipts/{request_id}",
                get(receipt).delete(delete_receipt),
            )
            .fallback(not_found)
            .method_not_allowed_fallback(not_found)
            .layer(CatchPanicLayer::custom(|_| {
                ApiError::internal().into_response()
            }))
            .with_state(ToolState {
                miner: self,
                tool: tool.to_owned(),
            })
    }

    pub fn shutdown(&self) {
        self.stopping.send_replace(true);
        self.slots.close();
    }

    pub(crate) fn retire(&self) {
        let mut retired = self.retired.write().unwrap_or_else(|e| e.into_inner());
        *retired = true;
        self.shutdown();
    }

    fn manifest_snapshot(&self) -> (Value, Vec<u8>, [u8; 32]) {
        core::manifest_snapshot(&self.keys, &self.identity, self.tls_identity.spki_sha256())
    }

    /// The guard before operational paths: the owner binding is set (technical
    /// section 9.2).
    pub(crate) fn require_owner_binding(&self) -> Result<(), ApiError> {
        if self
            .identity
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .owner_binding
            .is_some()
        {
            Ok(())
        } else {
            Err(ApiError::new(StatusCode::CONFLICT, "no_operator"))
        }
    }

    /// Technical section 9.1; a tool sees the same status (section 10.1).
    fn status(&self) -> Value {
        let (mut status, tool_data, selected) = {
            let identity = self.identity.read().unwrap_or_else(|e| e.into_inner());
            let common = core::identity_status(
                &self.keys,
                self.started_at,
                &identity,
                self.tls_identity.spki_sha256(),
            );
            let tool_data: BTreeMap<_, BTreeMap<_, _>> = identity
                .tool_data
                .iter()
                .map(|(tool, data)| {
                    (
                        tool.clone(),
                        data.iter()
                            .map(|(name, entry)| (name.clone(), entry.seq))
                            .collect(),
                    )
                })
                .collect();
            let selected = identity
                .tool_data
                .get("seller")
                .and_then(|data| data.get("config"))
                .and_then(|entry| seller_config::validate(&entry.bytes).ok());
            (common, tool_data, selected)
        };
        let free = self.slots.available_permits();
        let profiles: BTreeMap<_, _> = self.profile_list().into_iter().map(|profile| {
            let session = profile.session.read().unwrap_or_else(|e| e.into_inner());
            let profile_free = profile.slots.available_permits();
            let limit = profile.limit.load(Ordering::SeqCst);
            let context_lengths: BTreeMap<String, Option<u32>> = profile
                .models
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .map(|(model, entry)| {
                    let bound = selected
                        .as_ref()
                        .and_then(|config| config.models.get(model)?.get(&profile.profile.id))
                        .is_some_and(|pair| pair.context_length.is_some());
                    let found = || profile.learned(model).length.filter(|_| !bound);
                    (model.clone(), entry.context_length.or_else(found))
                })
                .collect();
            (profile.profile.id.clone(), json!({"plugin":profile.plugin.name(), "models":profile.model_names(),
                "context_lengths":context_lengths,
                "region":profile.profile.region, "data_policy":profile.profile.data_policy, "ready":session.is_some(),
                "key_origin":session.as_ref().map(|s| key_origin(&s.key_origin)), "key_id":session.as_ref().and_then(|s| s.key_id.as_deref()),
                "slots":{"max":limit, "busy":limit.saturating_sub(profile_free), "free":profile_free.min(free)},
                "requests":profile.requests(),
                "probe":profile.probe.lock().unwrap_or_else(|e| e.into_inner()).latest}))
        }).collect();
        // Section 10.6: status/slots carries the seller program's buyer
        // socket allowance within the CVM's measured connection budget.
        status["slots"] = json!({"max":self.slot_limit, "busy":self.slot_limit.saturating_sub(free), "free":free,
            "connections":self.budgets.buyer_connections});
        status["sealed"] = json!(self.sealing());
        status["profiles"] = json!(profiles);
        status["tool_data"] = json!(tool_data);
        // T §9.1: an observation of another sequence than the accepted
        // seller `config` is stale and shown as unavailable.
        let accepted = tool_data.get("seller").and_then(|data| data.get("config"));
        let report = self.sale_capacity.lock().unwrap_or_else(|e| e.into_inner());
        let observation = &report.observation;
        status["sale_capacity"] = match accepted {
            Some(seq) if observation["config_seq"].as_u64() == Some(*seq) => observation.clone(),
            _ => Value::Null,
        };
        let mut blocked = BTreeMap::new();
        if let (Some(seq), Some(config)) = (accepted, selected) {
            for (model, pairs) in &config.models {
                if pairs.keys().any(|provider| {
                    status["sale_capacity"]["models"][model][provider]["offered"]
                        .as_u64()
                        .is_some_and(|n| n > 0)
                }) {
                    continue;
                }
                let fallback = if report.applied == Some(*seq) {
                    seller_config::SaleBlock::Report
                } else {
                    seller_config::SaleBlock::Config
                };
                let reason = report
                    .reasons
                    .as_ref()
                    .filter(|(id, _)| id == seq)
                    .and_then(|(_, map)| map.get(model))
                    .copied()
                    .unwrap_or(fallback);
                blocked.insert(model.clone(), reason);
            }
        }
        status["sale_blocked"] = json!(blocked);
        status
    }

    async fn evidence(&self, request: Request<Body>) -> Result<Value, ApiError> {
        // Section 9.3: only while the miner holds a body of section 10.13 and
        // has applied the key mark to it.
        let admitted = self
            .admitted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        if !admitted {
            return Err(ApiError::not_ready());
        }
        no_query(&request)?;
        let input: Nonce = read_json(request).await?;
        let nonce = decode_hex::<32>(&input.nonce).map_err(|_| ApiError::malformed())?;
        self.attest_nonce(nonce).await
    }

    /// The evidence of section 7.2 for `nonce`.
    async fn attest_nonce(&self, nonce: [u8; 32]) -> Result<Value, ApiError> {
        let evidence = core::attest(
            &self.keys,
            &self.identity,
            &self.attestation_lock,
            self.attestor.as_ref(),
            nonce,
            self.tls_identity.spki_sha256(),
        )
        .await;
        let retired = self.retired.read().unwrap_or_else(|e| e.into_inner());
        if *retired {
            Err(ApiError::not_ready())
        } else {
            evidence
        }
    }

    async fn purchase(&self, request: Request<Body>) -> Result<Value, ApiError> {
        self.require_owner_binding()?;
        let query: PurchaseQuery = query(&request)?;
        let profile = self
            .profile(&query.profile)
            .ok_or_else(ApiError::not_found)?;
        let _guard = profile.spend_lock.lock().await;
        if self
            .records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .frozen
        {
            return Err(ApiError::not_ready());
        }
        let session = profile
            .session
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(ApiError::not_ready)?;
        let spend = profile
            .plugin
            .spend(&profile.net, &profile.profile, &session)
            .await
            .map_err(ApiError::plugin)?
            .ok_or_else(ApiError::unsupported)?;
        #[derive(Serialize)]
        struct Purchase<'a> {
            v: u8,
            r#type: &'static str,
            signer: String,
            profile: &'a str,
            key_origin: &'static str,
            key_id: &'a Option<String>,
            scope: &'static str,
            observed_at: u64,
            data: Box<RawValue>,
        }
        let payload = Purchase {
            v: 1,
            r#type: "purchase",
            signer: hex::encode(self.keys.sign_public),
            profile: &query.profile,
            key_origin: key_origin(&session.key_origin),
            key_id: &session.key_id,
            scope: match spend.scope {
                SpendScope::Key => "key",
                SpendScope::Account => "account",
            },
            observed_at: now(),
            data: spend.data,
        };
        let envelope = {
            let _guard = self.signing_guard()?;
            self.keys
                .envelope(b"tee-miner/v1/purchase", &payload)
                .map_err(|_| ApiError::internal())?
        };
        serde_json::to_value(envelope).map_err(|_| ApiError::internal())
    }
}

#[derive(Clone)]
pub(crate) struct ToolState {
    miner: Arc<Miner>,
    tool: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nonce {
    nonce: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyInput {
    value: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PurchaseQuery {
    profile: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OfferInput {
    book: String,
    wallet_pubkey: String,
    rates: String,
    provider: String,
    model: String,
    add_slots: u32,
    slot_backing: u128,
    expires_at: u64,
    boost_previous_signed_at: u64,
    boost_through: u64,
    #[serde(default, deserialize_with = "present_profile_digest")]
    tee_profile_sha256: Option<String>,
}

fn present_profile_digest<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HandoverInput {
    stream: String,
    buyer_box_pubkey: String,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdmittedInput {
    pub(crate) releases: Vec<AdmittedRelease>,
    /// The key mark of section 6.1 compares it with `sign_mark`.
    pub(crate) critical_at: u64,
    /// The current effective critical policy that a handoff requires
    /// (section 6.2); `critical_at` is at most this mark.
    pub(crate) transfer_critical_at: u64,
    /// The chain time of the view and its exclusive end, in chain seconds;
    /// `None` for `null`: no known cutoff.
    pub(crate) chain_time: u64,
    #[serde(deserialize_with = "present")]
    pub(crate) valid_until: Option<u64>,
    /// The exact authenticated K4 selection of the view.
    pub(crate) policy_selection: String,
    /// When the core read the view; its chain time advances with it.
    #[serde(skip, default = "Instant::now")]
    pub(crate) installed: Instant,
    /// The view gives no transfer authority any more: a later update from
    /// the seller was refused, or the seller cleared it with
    /// `{"release_view":null}` (section 10.13).
    #[serde(skip)]
    pub(crate) withdrawn: bool,
    /// The number of the accepted install that brought this view; a transfer
    /// phase requires one accepted after it began (section 10.13).
    #[serde(skip)]
    pub(crate) seq: u64,
}

impl AdmittedInput {
    /// The view's chain time now: its `chain_time` plus the elapsed monotonic
    /// time, or the guest clock when that is later (section 10.13).
    pub(crate) fn now(&self) -> u64 {
        let elapsed = self
            .chain_time
            .saturating_add(self.installed.elapsed().as_secs());
        elapsed.max(now() / 1000)
    }

    /// The view still permits a handoff (sections 6.2 and 10.13).
    pub(crate) fn permits(&self) -> bool {
        !self.withdrawn && self.valid_until.is_none_or(|end| self.now() < end)
    }
}
#[derive(Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdmittedRelease {
    pub(crate) release_id: String,
    pub(crate) measurements_sha256: String,
    /// The observed K3 cutoff in chain seconds, or `null`.
    #[serde(deserialize_with = "present")]
    pub(crate) retire_at: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretInput {
    pub kind: String,
    pub target: String,
    pub seq: u64,
    pub enc: String,
    pub ct: String,
    pub sig: String,
}

async fn not_found() -> ApiError {
    ApiError::not_found()
}
/// Section 17: an operator API request body is at most 64 KiB, except the
/// complete encoded `POST /v1/secrets` `kind=handoff` envelope, its
/// `seller/config` envelope when that supplies the raw local handoff
/// appraisal opening (checked after decryption), and
/// `POST /v1/import/start` (section 6.2), at most 2 MiB each, and a
/// `seller/policy` envelope at most `POLICY_BODY` (section 15); each bound is
/// checked before allocation.
const BODY: usize = 64 * 1024;
/// T §15: the selected runtime's actual `max_code_size` (SDK 0.6.8
/// composition baseline), the bound of a decoded `seller/policy` WASM.
const MAX_CODE_SIZE: usize = 3_145_440;
const fn base64_len(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}
/// T §15: the largest `seller/policy` plaintext, one compact object.
const POLICY_PLAINTEXT: usize =
    r#"{"code_hash":"","wasm":""}"#.len() + 64 + base64_len(MAX_CODE_SIZE);
/// T §15, §17: the exact maximum encoded size of one compact `POST
/// /v1/secrets` object carrying a `seller/policy` opening: a 20-digit `seq`
/// and the HPKE ciphertext with its 16-byte tag.
const POLICY_BODY: usize =
    r#"{"kind":"tool_data","target":"seller/policy","seq":,"enc":"","ct":"","sig":""}"#.len()
        + 20
        + 64
        + base64_len(POLICY_PLAINTEXT + 16)
        + 128;
async fn operator_body_limit(request: Request<Body>, next: Next) -> Response {
    #[derive(Deserialize)]
    struct Kind {
        kind: String,
        #[serde(default)]
        target: String,
    }
    let too_large = || ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large").into_response();
    let (parts, body) = request.into_parts();
    let secrets = parts.uri.path() == "/v1/secrets";
    let limit = match (secrets, parts.uri.path() == "/v1/import/start") {
        (true, _) => POLICY_BODY.max(handoff::FINISH_BODY),
        (false, true) => handoff::FINISH_BODY,
        (false, false) => BODY,
    };
    let Ok(bytes) = to_bytes(body, limit).await else {
        return too_large();
    };
    if secrets && bytes.len() > BODY {
        let allowed = serde_json::from_slice::<Kind>(&bytes).map_or(BODY, |input| {
            match (input.kind.as_str(), input.target.as_str()) {
                ("handoff", _) | ("tool_data", "seller/config") => handoff::FINISH_BODY,
                ("tool_data", "seller/policy") => POLICY_BODY,
                _ => BODY,
            }
        });
        if bytes.len() > allowed {
            return too_large();
        }
    }
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}
async fn operator_status(
    State(miner): State<Arc<Miner>>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    no_query(&request)?;
    Ok(Json(miner.status()))
}
async fn tool_status(
    State(state): State<ToolState>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    no_query(&request)?;
    Ok(Json(inference::probe_again(&state.miner)))
}
async fn operator_attest(
    State(miner): State<Arc<Miner>>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    miner.evidence(request).await.map(Json)
}
async fn tool_attest(
    State(state): State<ToolState>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    state.miner.evidence(request).await.map(Json)
}
async fn operator_purchase(
    State(miner): State<Arc<Miner>>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    miner.purchase(request).await.map(Json)
}
async fn tool_purchase(
    State(state): State<ToolState>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    state.miner.purchase(request).await.map(Json)
}

async fn set_operator(
    State(miner): State<Arc<Miner>>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    no_query(&request)?;
    let input: OwnerBindingRequest = read_json(request).await?;
    let (binding, key) = core::owner_binding(&miner.keys, &miner.identity, input, |digest| {
        miner.sign_digest(digest)
    })?;
    // T §9.2: an identical valid retry changes no state, so it writes nothing.
    let same = miner
        .identity
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .owner_binding
        .as_ref()
        .is_some_and(|bound| bound.context().binding_hash == binding.context().binding_hash);
    if !same {
        miner
            .change_sealed(move |identity| core::install_owner(identity, binding, key))
            .await?;
    }
    Ok(Json(core::bound_owner(
        &miner.keys,
        &miner.identity,
        miner.tls_identity.spki_sha256(),
    )))
}

async fn accept_secret(
    State(miner): State<Arc<Miner>>,
    request: Request<Body>,
) -> Result<Response, ApiError> {
    miner.require_owner_binding()?;
    let operator = miner
        .identity
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .operator
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "no_operator"))?;
    no_query(&request)?;
    let bytes = read_json_bytes(request).await?;
    let input: SecretInput = serde_json::from_slice(&bytes).map_err(|_| ApiError::malformed())?;
    core::check_secret_fields(&input)?;
    // One transaction owns sequence validation through commit, except while a provider is asked;
    // infer uses independent locks.
    let transaction = miner.secret_transaction.clone().lock_owned().await;
    if miner.tls_identity.taken() {
        return Err(ApiError::not_ready());
    }
    let target = match input.kind.as_str() {
        // T §9.4 step 2: a test fixture profile, or a canonical endpoint
        // (T §4) that this grant authorizes.
        "provider_credential" => match miner.profile(&input.target) {
            Some(profile) if !profile.granted => Target::Provider(profile),
            _ if canonical_endpoint(&input.target) => Target::Grant,
            _ => return Err(ApiError::not_found()),
        },
        "tool_data" => {
            let (tool, name) = input
                .target
                .split_once('/')
                .ok_or_else(ApiError::malformed)?;
            if !valid_name(name) {
                return Err(ApiError::malformed());
            }
            miner
                .identity
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .tool_data
                .get(tool)
                .ok_or_else(ApiError::not_found)?;
            Target::Data(tool.to_owned(), name.to_owned())
        }
        "handoff" => {
            core::handoff_target(&input)?;
            let plaintext = core::open_secret(&miner.keys, &miner.identity, &operator, &input)?;
            return handoff::export(&miner, &input, &plaintext, transaction).await;
        }
        _ => return Err(ApiError::malformed()),
    };
    // Only the handoff retry above may use the local KEM while frozen.
    if !miner.keys_left().is_empty() {
        return Err(ApiError::not_ready());
    }
    let plaintext = core::open_secret(&miner.keys, &miner.identity, &operator, &input)?;
    // Market P2, T §9.4: the shared validator, before the replacement or its
    // seal; a refusal keeps the accepted `config`.
    let config = if input.kind == "tool_data" && input.target == "seller/config" {
        let config = seller_config::validate(&plaintext).map_err(|_| ApiError::malformed())?;
        if !config.same_name.is_empty() {
            eprintln!(
                "the models {:?} of the seller config have the same market name and are not offered",
                config.same_name
            );
        }
        // Section 17: a config envelope above 64 KiB is accepted only when it
        // supplies the raw local handoff appraisal opening, raw collateral.
        if bytes.len() > BODY
            && !serde_json::from_slice::<Value>(&plaintext)
                .is_ok_and(|config| config["collateral"].is_object())
        {
            return Err(ApiError::too_large());
        }
        Some(config)
    } else {
        None
    };
    let policy = input.kind == "tool_data" && input.target == "seller/policy";
    if policy && !policy_object(&plaintext) {
        return Err(ApiError::malformed());
    }
    // T §9.4, §15: only after the seller program registered its keys (§10.5).
    let registered = || {
        let identity = miner.identity.read().unwrap_or_else(|e| e.into_inner());
        identity.tool_keys.get("seller").is_some_and(|keys| {
            keys.contains_key("wallet_ed25519") && keys.contains_key("tls_spki_sha256")
        })
    };
    if policy && !registered() {
        return Err(ApiError::not_ready());
    }
    if !miner.keys_left().is_empty() {
        return Err(ApiError::not_ready());
    }
    let entry = ToolData {
        bytes: plaintext,
        seq: input.seq,
    };
    // T §9.4: the change and the work that follows it run to the end in one
    // task that holds the transaction, also when the request is dropped, so
    // the next secret sees both; a retired generation polls it no more.
    let done = tokio::spawn(async move {
        key_mark::until_retired(&miner.retired, async {
            secret_change(
                &miner,
                transaction,
                &input,
                target,
                entry,
                config.is_some(),
                policy,
            )
            .await
        })
        .await
    });
    match done.await {
        Ok(Some(result)) => Ok(Json(result?).into_response()),
        Ok(None) => Err(ApiError::not_ready()),
        Err(_) => Err(ApiError::internal()),
    }
}

/// Step 6 of T §9.4 for an ordinary secret, with its `last_seq`.
async fn secret_change(
    miner: &Arc<Miner>,
    transaction: OwnedMutexGuard<()>,
    input: &SecretInput,
    target: Target,
    entry: ToolData,
    config: bool,
    policy: bool,
) -> Result<Value, ApiError> {
    let result = match target {
        Target::Grant => grant(miner, transaction, input, entry.bytes.clone(), entry).await?,
        Target::Provider(profile) => {
            // Refused before `activate` can issue a key for it.
            let mut changed = miner
                .identity
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            changed
                .credentials
                .insert(profile.credential_key.clone(), entry.clone());
            miner.fits(&changed)?;
            let (session, _transaction) = miner
                .activations
                .activate(
                    &miner.secret_transaction,
                    transaction,
                    &input.target,
                    input.seq,
                    profile
                        .plugin
                        .activate(&profile.net, &profile.profile, entry.bytes.clone()),
                )
                .await?;
            let (result, _) = core::install_session(&profile.session, input.seq, session, || {
                let (key, seq) = (profile.credential_key.clone(), input.seq);
                miner.change_sealed(move |identity| {
                    identity.credentials.insert(key, entry);
                    identity.last_seq = identity.last_seq.max(seq);
                    Ok(())
                })
            })
            .await?;
            miner.activations.supersede(&input.target, input.seq);
            miner.release_probes(&profile);
            result
        }
        // T §15: the public opening stays in memory; only `last_seq` is sealed.
        Target::Data(..) if policy => {
            let seq = input.seq;
            miner
                .change_sealed(move |identity| {
                    identity.last_seq = seq;
                    Ok(())
                })
                .await?;
            miner.activations.supersede(&input.target, seq);
            *miner
                .seller_policy
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(entry);
            miner.data_changed.send_replace(());
            json!({"seq":input.seq})
        }
        Target::Data(tool, name) => {
            let seq = input.seq;
            // T §9.4: data is accepted, and readable, only once it is
            // persisted; a failed seal keeps the previous accepted data,
            // unannounced.
            miner
                .change_sealed(move |identity| {
                    let data = identity.tool_data.get_mut(&tool);
                    data.expect("registered tool").insert(name, entry);
                    identity.last_seq = seq;
                    Ok(())
                })
                .await?;
            miner.activations.supersede(&input.target, seq);
            if config {
                miner.reconcile_probe_selection();
            }
            miner.data_changed.send_replace(());
            json!({"seq":input.seq})
        }
    };
    Ok(result)
}

/// The item an ordinary secret changes (T §9.4).
enum Target {
    Provider(Arc<RuntimeProfile>),
    Grant,
    Data(String, String),
}

/// The grant's encrypted plaintext (technical section 11.6).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    base_url: String,
    /// Present: a nonempty key, or `null` to revoke.
    #[serde(deserialize_with = "present")]
    api_key: Option<Zeroizing<String>>,
}

/// A field that must be present even when its value is `null`.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    T::deserialize(d)
}

/// Technical sections 9.4 and 11.6: the operator's grant of the canonical
/// endpoint `input.target`. A key activates a new profile of that exact
/// endpoint, whose activation discovers its models through `GET /models`
/// over the verified TLS connection; it replaces only that endpoint's
/// previous grant, whose unsent work ends. A null key revokes the grant and
/// ends the endpoint's running work. Already executed work keeps its
/// settlement.
async fn grant(
    miner: &Arc<Miner>,
    transaction: OwnedMutexGuard<()>,
    input: &SecretInput,
    plaintext: Zeroizing<Vec<u8>>,
    entry: ToolData,
) -> Result<Value, ApiError> {
    // T §9.4: exactly the object `{"base_url","api_key"}`, never an array.
    if plaintext.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(ApiError::bad_secret());
    }
    let grant: Grant = serde_json::from_slice(&plaintext).map_err(|_| ApiError::bad_secret())?;
    if grant.base_url != input.target {
        return Err(ApiError::bad_secret());
    }
    let url = input.target.clone();
    if grant.api_key.as_ref().is_some_and(|key| key.is_empty()) {
        return Err(ApiError::bad_secret());
    }
    let Some(_key) = grant.api_key else {
        let (key, seq) = (url.clone(), input.seq);
        miner
            .change_sealed(move |identity| {
                identity.credentials.remove(&key);
                identity.last_seq = seq;
                Ok(())
            })
            .await?;
        miner.activations.supersede(&url, input.seq);
        let old = miner.profile(&url);
        if let Some(old) = old {
            old.remove_grant(true);
            // The held claim remains queryable until its members stop; a group
            // of another endpoint of the pool is not waited for.
            let running = !old
                .probe
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .running
                .is_empty();
            let _ended = if running {
                Some(old.probe_lock.lock().await)
            } else {
                None
            };
            let claims = old
                .probe
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .claims
                .iter()
                .map(|(model, (id, _))| (model.clone(), (*id, Some(false))))
                .collect();
            miner
                .revoked_probe_claims
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(url.clone(), claims);
            miner
                .profiles
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&url);
            miner.release_probes(&old);
        }
        miner.invalidate_protected(&url, None).await;
        return Ok(json!({ "seq": input.seq }));
    };
    let plugin = endpoint_plugin(&miner.plugins, &url).ok_or_else(ApiError::internal)?;
    let profile = tee_miner_provider_openai::profile(&url).map_err(|_| ApiError::malformed())?;
    let net =
        (miner.make_origins)(&profile, miner.keys.sign_public).map_err(|_| ApiError::internal())?;
    let mut runtime = {
        let granted = miner.profiles.read().unwrap_or_else(|e| e.into_inner());
        granted_profile(plugin, profile, net, miner.slot_limit, None, &granted)
    };
    let mut changed = miner
        .identity
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    changed.credentials.insert(url.clone(), entry.clone());
    miner.fits(&changed)?;
    let (session, _transaction) = miner
        .activations
        .activate(
            &miner.secret_transaction,
            transaction,
            &url,
            input.seq,
            runtime
                .plugin
                .activate(&runtime.net, &runtime.profile, plaintext),
        )
        .await?;
    let (result, _) = core::install_session(&runtime.session, input.seq, session, || {
        let (key, seq) = (url.clone(), input.seq);
        miner.change_sealed(move |identity| {
            identity.credentials.insert(key, entry);
            identity.last_seq = identity.last_seq.max(seq);
            Ok(())
        })
    })
    .await?;
    miner.activations.supersede(&url, input.seq);
    if let Some(session) = runtime
        .session
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
    {
        discover(&runtime, session);
    }
    let old = miner.profile(&url);
    if let Some(old) = &old {
        // Keep the existing claim and its completion across route generations.
        // Wake the actual old group; an already executed ordinary request
        // still follows its original settlement path.
        old.remove_grant(false);
        miner.release_probes(old);
        {
            let mut probe = old.probe.lock().unwrap_or_else(|e| e.into_inner());
            probe.credential_refused = false;
            for (_, outcome) in probe.claims.values_mut() {
                if outcome.is_some() {
                    *outcome = Some(false);
                }
            }
        }
        let runtime = Arc::get_mut(&mut runtime).expect("unpublished profile");
        runtime.probe = old.probe.clone();
        runtime.probe_lock = old.probe_lock.clone();
        runtime.running = old.running.clone();
    } else if let Some(claims) = miner
        .revoked_probe_claims
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&url)
    {
        runtime
            .probe
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .claims = claims;
    }
    miner
        .profiles
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(url.clone(), runtime);
    if old.is_some() {
        miner.invalidate_protected(&url, None).await;
    }
    Ok(result)
}

/// T §§4/11, X6.1: the adapter of a granted endpoint. The measured adapter
/// that the release admits for this exact endpoint serves it; every other
/// endpoint uses the standard adapter.
fn endpoint_plugin(
    plugins: &BTreeMap<String, Arc<dyn ProviderPlugin>>,
    url: &str,
) -> Option<Arc<dyn ProviderPlugin>> {
    let admitted = tee_confidential_verify::release_plugin(url);
    plugins
        .values()
        .find(|plugin| admitted.is_some() && plugin.protected_release_id() == admitted)
        .or_else(|| plugins.get(tee_miner_provider_openai::ADAPTER))
        .cloned()
}

/// A profile of a granted endpoint, in the provider pool of the other
/// endpoints of its host among `profiles` (technical section 4, M P8), or
/// alone in a new one.
fn granted_profile(
    plugin: Arc<dyn ProviderPlugin>,
    profile: Profile,
    net: Origins,
    slot_limit: usize,
    restored: Option<Zeroizing<Vec<u8>>>,
    profiles: &BTreeMap<String, Arc<RuntimeProfile>>,
) -> Arc<RuntimeProfile> {
    let limit = provider_limit(None, slot_limit);
    let host = endpoint_host(&profile.id);
    let pool = profiles
        .iter()
        .find(|(url, other)| other.granted && **url != profile.id && endpoint_host(url) == host)
        .map(|(_, other)| other.clone());
    let mut runtime = RuntimeProfile {
        credential_key: profile.id.clone(),
        overrides: profile.request_overrides.clone(),
        profile,
        plugin,
        net,
        models: RwLock::new(BTreeMap::new()),
        session: RwLock::new(None),
        restored: AsyncMutex::new(restored),
        spend_lock: AsyncMutex::new(()),
        slots: Arc::new(Semaphore::new(limit)),
        probe_lock: Arc::default(),
        running: Arc::default(),
        learned: Mutex::default(),
        limit: AtomicUsize::new(limit).into(),
        admitted: AtomicU64::new(0).into(),
        alongside: Arc::default(),
        probe: Arc::default(),
        removed: AtomicBool::new(false),
        send_order: RwLock::new(()),
        terminated: AtomicBool::new(false),
        ended: watch::Sender::new(()),
        granted: true,
    };
    if let Some(pool) = pool {
        runtime.slots = pool.slots.clone();
        runtime.probe_lock = pool.probe_lock.clone();
        runtime.limit = pool.limit.clone();
        runtime.admitted = pool.admitted.clone();
        runtime.alongside = pool.alongside.clone();
    }
    Arc::new(runtime)
}

/// Technical sections 4 and 11.3: the models of a granted profile are the
/// exact API model IDs that the activation of `session` discovered; each is
/// its own provider model and reported name, and its market model is `market_model` of it. Models
/// that share a market name are not offered, so that no buyer gets the one for the other.
fn discover(profile: &RuntimeProfile, session: &tee_miner_provider_api::Session) {
    if !profile.granted {
        return;
    }
    let Some(discovered) = tee_miner_provider_openai::discovered(session) else {
        return;
    };
    let mut named: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
    for id in discovered.keys().filter(|id| model_id(market_model(id))) {
        named.entry(market_model(id)).or_default().push(id);
    }
    let models = named
        .into_iter()
        .filter_map(|(name, ids)| {
            let [id] = ids[..] else {
                eprintln!(
                    "{}: the models {ids:?} have the same market name and are not offered",
                    profile.profile.id
                );
                return None;
            };
            let model = profiles::Model {
                provider_model: id.clone(),
                reported: vec![id.clone()],
                context_length: discovered[id],
            };
            Some((name.to_owned(), model))
        })
        .collect();
    *profile.models.write().unwrap_or_else(|e| e.into_inner()) = models;
}

async fn tool_data(
    State(state): State<ToolState>,
    path: Result<Path<String>, PathRejection>,
    request: Request<Body>,
) -> Result<Response, ApiError> {
    let Path(name) = path.map_err(|_| ApiError::malformed())?;
    no_query(&request)?;
    if !valid_name(&name) {
        return Err(ApiError::malformed());
    }
    // Section 10.4: with `Miner-Seq`, the read waits for a greater sequence.
    let after = match request.headers().get("miner-seq") {
        Some(value) => Some(
            value
                .to_str()
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(ApiError::malformed)?,
        ),
        None => None,
    };
    let mut changed = state.miner.data_changed.subscribe();
    loop {
        {
            let (policy, identity);
            // T §15: `seller/policy` is read from memory, by the seller only.
            let data = if state.tool == "seller" && name == "policy" {
                policy = state
                    .miner
                    .seller_policy
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                policy.as_ref()
            } else {
                identity = state
                    .miner
                    .identity
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                identity
                    .tool_data
                    .get(&state.tool)
                    .and_then(|data| data.get(&name))
            };
            match data {
                Some(data) if after.is_none_or(|after| data.seq > after) => {
                    return tool_data_response(data);
                }
                None if after.is_none() => return Err(ApiError::not_found()),
                _ => {}
            }
        }
        changed.changed().await.map_err(|_| ApiError::internal())?;
    }
}

/// T §15: `{"code_hash":"<hex32>","wasm":"<base64>"}` whose decoded WASM is
/// at most `MAX_CODE_SIZE` bytes; the seller checks the code hash.
fn policy_object(plaintext: &[u8]) -> bool {
    use base64::Engine as _;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Opening {
        code_hash: String,
        wasm: String,
    }
    serde_json::from_slice::<Opening>(plaintext).is_ok_and(|opening| {
        decode_hex::<32>(&opening.code_hash).is_ok()
            && base64::engine::general_purpose::STANDARD
                .decode(&opening.wasm)
                .is_ok_and(|wasm| wasm.len() <= MAX_CODE_SIZE)
    })
}

fn tool_data_response(data: &ToolData) -> Result<Response, ApiError> {
    let bytes = bytes::Bytes::from_owner(Zeroizing::new(data.bytes.to_vec()));
    let mut response = Response::new(Body::from(bytes));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/octet-stream"),
    );
    response.headers_mut().insert(
        "miner-seq",
        header::HeaderValue::from_str(&data.seq.to_string()).map_err(|_| ApiError::internal())?,
    );
    Ok(response)
}

async fn tool_key(
    State(state): State<ToolState>,
    path: Result<Path<String>, PathRejection>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    let Path(purpose) = path.map_err(|_| ApiError::malformed())?;
    no_query(&request)?;
    if !valid_name(&purpose) {
        return Err(ApiError::malformed());
    }
    let input: KeyInput = read_json(request).await?;
    let key = decode_hex::<32>(&input.value).map_err(|_| ApiError::malformed())?;
    let tool = state.tool.clone();
    let wallet_key = tool == "seller" && purpose == "wallet_ed25519";
    state
        .miner
        .change_sealed(move |identity| {
            let keys = identity.tool_keys.get_mut(&tool).expect("registered tool");
            keys.insert(purpose, input.value);
            Ok(())
        })
        .await?;
    if wallet_key {
        let keys = &state.miner.wallet_keys;
        keys.lock().unwrap_or_else(|e| e.into_inner()).insert(key);
    }
    Ok(Json(
        json!({"key_manifest_hash":hex::encode(state.miner.manifest_snapshot().2)}),
    ))
}

/// Technical section 10.10, market G10: signs only the exact offer that
/// the measured seller allocated (P8), on its exclusive socket; callers cannot
/// select an arbitrary digest. Typed fields take exact JSON integer lexemes.
/// The offer names a granted canonical endpoint whose verified activation
/// discovered the model and whose latest probe group of it passed; the
/// seller supplies the canonical K1 Book of the model.
async fn tool_offer(
    State(state): State<ToolState>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    if state.tool != "seller" {
        return Err(ApiError::not_found());
    }
    no_query(&request)?;
    let input: OfferInput = read_json(request).await?;
    let book = decode_hex::<64>(&input.book).map_err(|_| ApiError::malformed())?;
    let wallet = decode_hex::<32>(&input.wallet_pubkey).map_err(|_| ApiError::malformed())?;
    // Market G12: the bytes of the rates, in the form of G3.
    let rates = hex::decode(&input.rates)
        .ok()
        .filter(|rates| {
            let read = tee_market_api::Rates::from_bytes(rates);
            hex::encode(rates) == input.rates && read.is_ok_and(|rates| rates.method().is_some())
        })
        .ok_or_else(ApiError::malformed)?;
    // P13: `signed_at` is the chain time of the seller's current view.
    let signed_at = state.miner.chain_now().ok_or_else(ApiError::not_ready)?;
    let seller_wallet = state
        .miner
        .identity
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .tool_keys
        .get(&state.tool)
        .and_then(|keys| keys.get("wallet_id"))
        .map(|key| decode_hex::<32>(key))
        .ok_or_else(ApiError::not_ready)?
        .map_err(|_| ApiError::internal())?;
    let profile = state.miner.profile(&input.provider);
    // T §10.10: the exact granted endpoint and the exact discovered model.
    let discovered = profile
        .as_ref()
        .is_some_and(|profile| profile.model_entry(&input.model).is_some());
    // Its live session and the still-valid qualification of the model (§10.9).
    let qualified = profile.as_ref().is_some_and(|profile| {
        profile
            .session
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
            && profile
                .probe
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .qualified
                .contains(&input.model)
    });
    // Both Boost fields zero: no completed interval; otherwise a prior
    // version and a past interval end (B §2).
    let boost = (input.boost_previous_signed_at, input.boost_through);
    if !canonical_endpoint(&input.provider)
        || !model_id(&input.model)
        || !discovered
        || input.slot_backing == 0
        || input.expires_at <= signed_at
        || boost != (0, 0) && !(0 < boost.0 && boost.0 < boost.1 && boost.1 <= signed_at)
        || wallet != seller_wallet
    {
        return Err(ApiError::malformed());
    }
    if !qualified {
        return Err(ApiError::not_ready());
    }
    use sha2::Digest as _;
    if let Some(selected) = &input.tee_profile_sha256 {
        let profile = profile.ok_or_else(ApiError::not_ready)?;
        let (model, _) = profile
            .model_entry(&input.model)
            .ok_or_else(ApiError::not_ready)?;
        let session = profile
            .session
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(ApiError::not_ready)?;
        let digest = decode_hex::<32>(selected).map_err(|_| ApiError::malformed())?;
        if hex::encode(digest) != *selected {
            return Err(ApiError::malformed());
        }
        let admitted = state
            .miner
            .evidence_profile(&input.provider, &input.model, &digest)
            .ok_or_else(ApiError::not_ready)?;
        // T §11.4: each attempt has its own chain time, challenge, connection, evidence and
        // appraisal. `None`: the provider gave no answer.
        let attempt = || async {
            let signed_at = state.miner.chain_now().ok_or_else(ApiError::not_ready)?;
            if input.expires_at <= signed_at || boost.1 > signed_at {
                return Err(ApiError::malformed());
            }
            let authority = state
                .miner
                .protected_authority(&profile, &session, &model)
                .ok_or_else(ApiError::not_ready)?;
            let mut challenge = [0; 32];
            OsRng.fill_bytes(&mut challenge);
            let qualification = qualified::qualify(
                profile.plugin.as_ref(),
                &profile.net,
                &profile.profile,
                &admitted,
                &session,
                &model,
                &challenge,
                authority.time,
            )
            .await;
            match qualification {
                Ok(handle) if handle.current(&authority) => Ok(Some((signed_at, handle))),
                Err(error) if error.is_unanswered() => Ok(None),
                _ => Err(ApiError::not_ready()),
            }
        };
        let mut ended = profile.ended.subscribe();
        let answer = tokio::select! {
            answer = tee_miner_provider_api::ask_again(attempt, |answer| !matches!(answer, Ok(None))) => answer?,
            _ = ended.wait_for(|()| profile.removed.load(Ordering::SeqCst)) => None,
        };
        let (signed_at, qualification) = answer.ok_or_else(ApiError::not_ready)?;
        if !qualification.lasts_until(input.expires_at) {
            return Err(ApiError::malformed());
        }
        let evidence = qualification.evidence();
        let evidence_hash: [u8; 32] = sha2::Sha256::digest(evidence).into();
        let preimage = offer_preimage(
            &book,
            &wallet,
            &rates,
            &input,
            signed_at,
            Some((digest, evidence_hash)),
        );
        let mut answer = json!({
            "signed_at": signed_at,
            "offer_sig": state.miner.sign_digest(&sha2::Sha256::digest(preimage))?,
            "tee_profile_sha256": selected,
            "offer_evidence_sha256": hex::encode(evidence_hash),
            "evidence": "",
        });
        if serde_json::to_vec(&answer)
            .map_err(|_| ApiError::internal())?
            .len()
            + 2 * evidence.len()
            > admitted.package_bytes.min(qualified::PACKAGE_BOUND)
        {
            return Err(ApiError::too_large());
        }
        answer["evidence"] = json!(hex::encode(evidence));
        return Ok(Json(answer));
    }
    let preimage = offer_preimage(&book, &wallet, &rates, &input, signed_at, None);
    Ok(Json(json!({"signed_at":signed_at,
        "offer_sig":state.miner.sign_digest(&sha2::Sha256::digest(preimage))?})))
}

/// Market G10: the offer preimage over the exact canonical endpoint.
fn offer_preimage(
    book: &[u8; 64],
    wallet: &[u8; 32],
    rates: &[u8],
    input: &OfferInput,
    signed_at: u64,
    protected: Option<([u8; 32], [u8; 32])>,
) -> Vec<u8> {
    let mut preimage = if protected.is_some() {
        b"tee-market/v5/tee-offer\0".to_vec()
    } else {
        b"tee-market/v5/offer\0".to_vec()
    };
    preimage.extend_from_slice(book);
    preimage.extend_from_slice(wallet);
    preimage.extend_from_slice(rates);
    // A canonical endpoint has 1..255 bytes (T §4).
    preimage.push(input.provider.len() as u8);
    preimage.extend_from_slice(input.provider.as_bytes());
    preimage.extend_from_slice(&input.add_slots.to_be_bytes());
    preimage.extend_from_slice(&input.slot_backing.to_be_bytes());
    preimage.extend_from_slice(&input.expires_at.to_be_bytes());
    preimage.extend_from_slice(&input.boost_previous_signed_at.to_be_bytes());
    preimage.extend_from_slice(&input.boost_through.to_be_bytes());
    preimage.extend_from_slice(&signed_at.to_be_bytes());
    if let Some((profile, evidence)) = protected {
        preimage.extend_from_slice(&profile);
        preimage.extend_from_slice(&evidence);
    }
    preimage
}

/// Market P2: the `address` of an accepted seller `config`, by the shared
/// validator that accepted it.
fn config_address(config: &[u8]) -> Result<Zeroizing<String>, ApiError> {
    seller_config::validate(config)
        .map(|config| Zeroizing::new(config.address))
        .map_err(|_| ApiError::malformed())
}

/// Technical section 10.11: the configured endpoint, sealed to the deal's
/// buyer and signed by the miner; the address never comes from the call.
async fn tool_handover(
    State(state): State<ToolState>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    no_query(&request)?;
    let input: HandoverInput = read_json(request).await?;
    let stream = decode_hex::<64>(&input.stream).map_err(|_| ApiError::malformed())?;
    let buyer = decode_hex::<32>(&input.buyer_box_pubkey).map_err(|_| ApiError::malformed())?;
    let address = {
        let identity = state
            .miner
            .identity
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let config = identity
            .tool_data
            .get(&state.tool)
            .and_then(|data| data.get("config"))
            .ok_or_else(ApiError::not_ready)?;
        // T §10.11: only the accepted `config` whose sequence the measured
        // seller reports as applied; an unapplied replacement is not signed.
        let applied = state
            .miner
            .sale_capacity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .observation["config_seq"]
            .as_u64();
        if state.tool == "seller" && applied != Some(config.seq) {
            return Err(ApiError::not_ready());
        }
        config_address(&config.bytes)?
    };
    let mut info = b"tee-market/v1/handover\0".to_vec();
    info.extend_from_slice(&stream);
    let (enc, ciphertext) = crypto::seal_to(&buyer, &info, &[], address.as_bytes())
        // RFC 9180 refuses a zero shared secret: the void handover.
        .unwrap_or_else(|()| (vec![0; 32], vec![0; 16]));
    use sha2::Digest as _;
    let mut digest = sha2::Sha256::new();
    digest.update(&info);
    digest.update(&enc);
    digest.update(&ciphertext);
    Ok(Json(
        json!({"enc":hex::encode(enc),"ciphertext":hex::encode(ciphertext),
        "miner_sig":state.miner.sign_digest(&digest.finalize())?}),
    ))
}

/// Technical section 10.12.
async fn tool_state_put(
    State(state): State<ToolState>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    no_query(&request)?;
    // Section 6.1: a longer state fits no sealed state.
    let bytes = to_bytes(request.into_body(), seal::MAX_STATE)
        .await
        .map_err(|_| ApiError::too_large())?;
    let tool = state.tool.clone();
    state
        .miner
        .change_sealed(move |identity| {
            let bytes = Zeroizing::new(bytes.to_vec());
            identity.tool_state.insert(tool, bytes);
            Ok(())
        })
        .await?;
    Ok(Json(json!({})))
}

async fn tool_state_get(
    State(state): State<ToolState>,
    request: Request<Body>,
) -> Result<Response, ApiError> {
    no_query(&request)?;
    let bytes = state
        .miner
        .identity
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .tool_state
        .get(&state.tool)
        .map(|bytes| bytes::Bytes::from_owner(bytes.clone()))
        .ok_or_else(ApiError::not_found)?;
    let mut response = Response::new(Body::from(bytes));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/octet-stream"),
    );
    Ok(response)
}

/// Technical section 10.13: only the market seller program `seller` (section 15).
async fn tool_admitted(
    State(state): State<ToolState>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    match state.miner.checked_admitted(&state.tool, request).await? {
        Admitted::Releases(input) => state.miner.set_admitted(input),
        Admitted::ClearReleaseView => state.miner.clear_release_view(),
        Admitted::SaleCapacity(observation) => state.miner.set_sale_capacity(observation),
        Admitted::ProbeClaim {
            provider,
            model,
            id,
            total,
            slots,
        } => {
            let outcome = inference::probe_claim(&state.miner, &provider, &model, id, total, slots);
            return Ok(Json(json!({ "probe_claim": outcome })));
        }
        Admitted::LocalOpening(opening) => state.miner.set_local_opening(opening),
    }
    Ok(Json(json!({})))
}

/// The tool connection of a request: the end of its channel is its own end.
#[derive(Clone)]
pub(crate) struct ToolConnection(pub(crate) tokio::sync::watch::Receiver<()>);

/// C7.1, X6: `POST /v1/sandbox/qualify` of the measured seller program.
async fn tool_sandbox_qualify(
    State(state): State<ToolState>,
    request: Request<Body>,
) -> Result<Response, ApiError> {
    let miner = state.miner;
    miner.require_owner_binding()?;
    if state.tool != "seller" {
        return Err(ApiError::not_found());
    }
    let ToolConnection(mut connection) = request
        .extensions()
        .get()
        .cloned()
        .ok_or_else(ApiError::internal)?;
    // GOSH Sandbox Security Protocol S4: 2 MiB on the X6 paths, enforced while reading.
    json_content(&request)?;
    let bytes = to_bytes(request.into_body(), qualified::PACKAGE_BOUND)
        .await
        .map_err(|_| ApiError::malformed())?;
    let input: Value = serde_json::from_slice(&bytes).map_err(|_| ApiError::malformed())?;
    if serde_json::to_vec(&input).map_err(|_| ApiError::malformed())? != bytes {
        return Err(ApiError::malformed());
    }
    let profile_id = input["profile"].as_str().ok_or_else(ApiError::malformed)?;
    let model = input["request"]["model"]
        .as_str()
        .ok_or_else(ApiError::malformed)?;
    let profile = miner.profile(profile_id).ok_or_else(ApiError::not_found)?;
    let (model, _) = profile
        .model_entry(market_model(model))
        .ok_or_else(|| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "model_not_enabled"))?;
    let digest = input["tee_profile_sha256"]
        .as_str()
        .ok_or_else(ApiError::malformed)?;
    let digest = decode_hex::<32>(digest).map_err(|_| ApiError::malformed())?;
    let admitted = miner
        .evidence_profile(profile_id, &model.canonical, &digest)
        .ok_or_else(ApiError::not_ready)?;
    let session = profile
        .session
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(ApiError::not_ready)?;
    let authority = miner
        .protected_authority(&profile, &session, &model)
        .ok_or_else(ApiError::not_ready)?;
    let manifest_spki_sha256 = miner
        .identity
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .tool_keys
        .get(&state.tool)
        .and_then(|keys| keys.get("tls_spki_sha256"))
        .and_then(|value| decode_hex::<32>(value).ok());
    let sign = |digest: &[u8]| miner.sign_digest(digest).ok();
    let qualify = qualified::Qualify {
        plugin: profile.plugin.as_ref(),
        net: &profile.net,
        profile: &profile.profile,
        admitted: &admitted,
        authority,
        session: &session,
        model: &model,
        manifest_spki_sha256,
        sign: &sign,
    };
    let (body, route) =
        qualified::qualify_route(qualify, &input)
            .await
            .map_err(|error| match error {
                qualified::QualifyError::Malformed => ApiError::malformed(),
                qualified::QualifyError::NotReady => ApiError::not_ready(),
            })?;
    let hash = route
        .qualification()
        .sha256()
        .ok_or_else(ApiError::internal)?;
    let mut protected = miner.protected.lock().unwrap_or_else(|e| e.into_inner());
    // X6: a route ends with its handle, on closure or generation change.
    protected.retain(|_, (_, route)| !route.ended());
    protected.insert(hash, (state.tool, route));
    drop(protected);
    // X6.2: the route also ends with the tool connection that made it; a
    // request that already uses it keeps it until its own end.
    let miner = Arc::downgrade(&miner);
    tokio::spawn(async move {
        let _ = connection.changed().await;
        if let Some(miner) = miner.upgrade() {
            let mut protected = miner.protected.lock().unwrap_or_else(|e| e.into_inner());
            protected.remove(&hash);
        }
    });
    let mut response = Response::new(Body::from(body));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    Ok(response)
}

/// A body of section 10.13.
pub(crate) enum Admitted {
    Releases(AdmittedInput),
    /// `{"release_view":null}`: the seller clears transfer authority.
    ClearReleaseView,
    /// T §9.1: the seller's `sale_capacity` observation, or `null`.
    SaleCapacity(Value),
    /// T §10.9: the seller's live P8 claim of `slots` additional probes of a
    /// group of the pair at the proposed `total`, or a repeat of it.
    ProbeClaim {
        provider: String,
        model: String,
        id: u64,
        total: usize,
        slots: usize,
    },
    /// Section 10.13: the local public appraisal opening for a handoff source.
    LocalOpening(LocalOpening),
}

/// T §10.13: this registered miner's existing public K3 measurement opening.
/// The current authenticated view supplies the release and its authority.
pub(crate) struct LocalOpening {
    handoff: handoff::LocalOpening,
    release_id: String,
    measurements_sha256: String,
}

/// Reads a body of section 10.13 from `tool`; another tool than `seller`
/// gets `404 not_found`.
pub(crate) async fn admitted_input(
    tool: &str,
    request: Request<Body>,
) -> Result<Admitted, ApiError> {
    if tool != "seller" {
        return Err(ApiError::not_found());
    }
    no_query(&request)?;
    let body: serde_json::Map<String, Value> = read_json(request).await?;
    let mut keys: Vec<&str> = body.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let text = |name: &str| body[name].as_str().map(str::to_owned);
    match keys.as_slice() {
        ["release_view"] if body["release_view"].is_null() => {
            return Ok(Admitted::ClearReleaseView);
        }
        ["sale_capacity"] | ["sale_blocked", "sale_capacity", "sale_seq"] => {
            if keys.len() > 1
                && (!body["sale_seq"].is_u64()
                    || (!body["sale_capacity"].is_null()
                        && body["sale_capacity"]["config_seq"] != body["sale_seq"])
                    || serde_json::from_value::<BTreeMap<String, seller_config::SaleBlock>>(
                        body["sale_blocked"].clone(),
                    )
                    .is_err())
            {
                return Err(ApiError::malformed());
            }
            let observation = body["sale_capacity"].clone();
            return if observation.is_null() || sale_capacity_shape(&observation) {
                Ok(Admitted::SaleCapacity(Value::Object(body)))
            } else {
                Err(ApiError::malformed())
            };
        }
        ["probe_claim"] => {
            let claim = &body["probe_claim"];
            let mut names: Vec<&str> = claim
                .as_object()
                .map(|claim| claim.keys().map(String::as_str).collect())
                .unwrap_or_default();
            names.sort_unstable();
            let count = |name: &str| {
                claim[name]
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .map(|n| n as usize)
            };
            return match (
                names == ["id", "model", "provider", "slots", "total"],
                claim["provider"].as_str(),
                claim["model"].as_str(),
                claim["id"].as_u64(),
                count("total"),
                count("slots"),
            ) {
                (true, Some(provider), Some(model), Some(id), Some(total), Some(slots))
                    if profile_id(provider) && model_id(model) =>
                {
                    Ok(Admitted::ProbeClaim {
                        provider: provider.to_owned(),
                        model: model.to_owned(),
                        id,
                        total,
                        slots,
                    })
                }
                _ => Err(ApiError::malformed()),
            };
        }
        ["collateral", "local_release", "measurements"] => {
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            use sha2::Digest as _;
            let release_id = text("local_release").ok_or_else(ApiError::malformed)?;
            let measurements = text("measurements").ok_or_else(ApiError::malformed)?;
            let bytes = STANDARD
                .decode(&measurements)
                .map_err(|_| ApiError::malformed())?;
            let handoff = handoff::LocalOpening::new(
                Some(release_id.clone()),
                Some(measurements),
                text("collateral"),
            )
            .ok_or_else(ApiError::malformed)?;
            return Ok(Admitted::LocalOpening(LocalOpening {
                handoff,
                release_id,
                measurements_sha256: hex::encode(sha2::Sha256::digest(bytes)),
            }));
        }
        _ => {}
    }
    let input: AdmittedInput =
        serde_json::from_value(Value::Object(body)).map_err(|_| ApiError::malformed())?;
    if input.releases.iter().any(|release| {
        decode_hex::<32>(&release.release_id).is_err()
            || decode_hex::<32>(&release.measurements_sha256).is_err()
    }) || input.critical_at > input.transfer_critical_at
        || decode_hex::<32>(&input.policy_selection).is_err()
    {
        return Err(ApiError::malformed());
    }
    Ok(Admitted::Releases(input))
}

/// M P3, P8, T §9.1: recovery can precede knowledge of the endpoint.
/// Its compact reference is only a reservation key, never a profile id.
fn removed_reservation(provider: &str, counts: &Value) -> bool {
    counts["requested"] == 0
        && counts["offered"] == 0
        && counts["reserved"].as_u64().is_some_and(|n| n > 0)
        && provider.strip_prefix("sha256 ").is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
}

/// T §9.1: `{config_seq:u64,models:{model:{provider:{requested,reserved,
/// offered,active}}}}`, each count a u32 or `null` when the seller cannot
/// establish it.
fn sale_capacity_shape(observation: &Value) -> bool {
    let count =
        |value: &Value| value.is_null() || value.as_u64().is_some_and(|n| u32::try_from(n).is_ok());
    let Some(object) = observation.as_object() else {
        return false;
    };
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    keys == ["config_seq", "models"]
        && object["config_seq"].is_u64()
        && object["models"].as_object().is_some_and(|models| {
            models.values().all(|pairs| {
                pairs.as_object().is_some_and(|pairs| {
                    pairs.iter().all(|(provider, counts)| {
                        (profile_id(provider) || removed_reservation(provider, counts))
                            && counts.as_object().is_some_and(|counts| {
                                let mut names: Vec<&str> =
                                    counts.keys().map(String::as_str).collect();
                                names.sort_unstable();
                                names == ["active", "offered", "requested", "reserved"]
                                    && counts.values().all(count)
                            })
                    })
                })
            })
        })
}

/// A profile id: a canonical endpoint (technical section 4), or the id of a
/// test fixture profile.
fn profile_id(id: &str) -> bool {
    canonical_endpoint(id) || valid_id(id)
}

impl Miner {
    /// Section 10.7: releases the probe receipts of a replaced or revoked
    /// profile; its running probes release theirs at their end.
    fn release_probes(&self, old: &RuntimeProfile) {
        let kept = old
            .probe
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove_where(|_| true);
        inference::forget_probe_receipts(self, kept);
    }
}

impl Miner {
    /// `admitted_input`; a refused body from the seller stops handoff until
    /// the next accepted view (section 10.13).
    pub(crate) async fn checked_admitted(
        &self,
        tool: &str,
        request: Request<Body>,
    ) -> Result<Admitted, ApiError> {
        let input = admitted_input(tool, request).await;
        if input.is_err() && tool == "seller" {
            self.clear_release_view();
        }
        input
    }

    /// The body replaces the previous one (section 10.13), but neither policy
    /// mark regresses and a known retirement cutoff of a release that the
    /// body still lists is kept. A body with a lower mark or an older chain
    /// time is stale: it changes nothing and renews no permission.
    pub(crate) fn set_admitted(&self, mut input: AdmittedInput) {
        let mut admitted = self.admitted.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = admitted.as_ref() {
            if input.critical_at < old.critical_at
                || input.transfer_critical_at < old.transfer_critical_at
                || input.chain_time < old.chain_time
            {
                return;
            }
            for release in &mut input.releases {
                if release.retire_at.is_none() {
                    release.retire_at = old
                        .releases
                        .iter()
                        .find(|known| known.release_id == release.release_id)
                        .and_then(|known| known.retire_at);
                }
            }
        }
        input.seq = *self.views.borrow() + 1;
        self.views.send_replace(input.seq);
        *admitted = Some(input);
        drop(admitted);
        self.invalidate_inapplicable_protected();
    }

    /// Section 10.13: replaces the local public appraisal opening; it gives
    /// no authority by itself and is checked at each transfer.
    pub(crate) fn set_local_opening(&self, opening: LocalOpening) {
        *self.local_opening.lock().unwrap_or_else(|e| e.into_inner()) = Some(opening);
        self.invalidate_inapplicable_protected();
    }

    pub(crate) fn local_opening(&self) -> Option<handoff::LocalOpening> {
        self.local_opening
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|opening| opening.handoff.clone())
    }

    /// `{"release_view":null}` (section 10.13): the view gives no transfer
    /// authority until the next accepted one; its marks, cutoffs and the
    /// other admission stay.
    pub(crate) fn clear_release_view(&self) {
        let mut admitted = self.admitted.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(view) = admitted.as_mut() {
            view.withdrawn = true;
        }
        drop(admitted);
        self.invalidate_inapplicable_protected();
    }

    fn invalidate_inapplicable_protected(&self) {
        let current = self.protected_time();
        for (_, route) in self
            .protected
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
        {
            if !current.is_some_and(|view| route.admitted_in(view)) {
                route.revoke();
            }
        }
    }

    /// The number of the latest accepted body of section 10.13.
    pub(crate) fn view_seq(&self) -> u64 {
        *self.views.borrow()
    }

    /// Section 10.13: waits for a body accepted after the one numbered
    /// `after`, the next ordinary chain observation of the seller.
    pub(crate) async fn fresh_view(&self, after: u64) -> Result<(), ApiError> {
        let mut views = self.views.subscribe();
        let mut stop = self.stopping.subscribe();
        tokio::select! {
            fresh = views.wait_for(|seq| *seq > after) => {
                fresh.map(|_| ()).map_err(|_| ApiError::not_ready())
            }
            _ = stop.wait_for(|stopped| *stopped) => Err(ApiError::not_ready()),
        }
    }
}

/// T §10.7, M G1: recover the handle even before the inference head.
/// Never choose between ambiguous originals or expose probe handles.
async fn receipt_by_context(
    State(state): State<ToolState>,
    path: Result<Path<String>, PathRejection>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    no_query(&request)?;
    let Path(text) = path.map_err(|_| ApiError::malformed())?;
    let context = decode_hex::<32>(&text).map_err(|_| ApiError::malformed())?;
    let records = state
        .miner
        .records
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut ids = records
        .entries
        .iter()
        .filter(|(_, r)| r.context == context && r.tool.as_deref() == Some(state.tool.as_str()));
    let (id, _) = ids.next().ok_or_else(ApiError::not_found)?;
    if ids.next().is_some() {
        return Err(ApiError::not_ready());
    }
    Ok(Json(json!({"request_id":id})))
}

async fn receipt(
    State(state): State<ToolState>,
    path: Result<Path<String>, PathRejection>,
    request: Request<Body>,
) -> Result<Response, ApiError> {
    let Path(request_id) = path.map_err(|_| ApiError::malformed())?;
    decode_hex::<16>(&request_id).map_err(|_| ApiError::not_found())?;
    // Technical section 8.1: an unknown field in a request gives 400; the
    // method takes no query.
    no_query(&request)?;
    let result = {
        let records = state
            .miner
            .records
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let record = records
            .entries
            .get(&request_id)
            // A probe receipt has no tool and is readable by every tool (section 10.9).
            .filter(|record| record.tool.as_deref().is_none_or(|tool| tool == state.tool))
            .ok_or_else(ApiError::not_found)?;
        (record.result.clone(), record.protected.clone())
    };
    let (mut result, protected) = result;
    // Section 10.7: a running request is waited for until it ends.
    let mut stop = state.miner.stopping.subscribe();
    loop {
        if *state
            .miner
            .retired
            .read()
            .unwrap_or_else(|e| e.into_inner())
        {
            return Err(ApiError::not_found());
        }
        tokio::select! {
            ready = result.wait_for(|value| value.is_some()) => {
                ready.map_err(|_| ApiError::internal())?;
                break;
            }
            // SIGTERM only wakes the loop; a completed parser outcome
            // still produces its receipt (section 12.3).
            _ = stop.changed() => {}
        }
    }
    // Recheck after the wait under the publication guard: an old result may
    // have become ready at the same time as the critical key change.
    let retired = state
        .miner
        .retired
        .read()
        .unwrap_or_else(|e| e.into_inner());
    if *retired {
        return Err(ApiError::not_found());
    }
    // Section 10.7: a repeated read gives the same envelope; the receipt is
    // kept until its seller program deletes it.
    let envelope = result.borrow().clone().ok_or_else(ApiError::internal)?;
    let Some(protected) = protected else {
        return Ok(Json(envelope).into_response());
    };
    // X6 private receipt handoff: the complete package, or the native
    // receipt marked incomplete; never incomplete evidence as a package.
    let package = protected.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let body = match package {
        Some(package) => package,
        None => format!(
            r#"{{"native_receipt":"{}","protected_status":"incomplete"}}"#,
            hex::encode(serde_json::to_vec(&envelope).map_err(|_| ApiError::internal())?)
        )
        .into_bytes(),
    };
    let mut response = Response::new(Body::from(body));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    Ok(response)
}

/// Section 10.7: the seller program ends the keeping of its receipt. A probe
/// receipt, which has no seller program, is not deleted this way.
async fn delete_receipt(
    State(state): State<ToolState>,
    path: Result<Path<String>, PathRejection>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    let Path(request_id) = path.map_err(|_| ApiError::malformed())?;
    decode_hex::<16>(&request_id).map_err(|_| ApiError::not_found())?;
    no_query(&request)?;
    let mut records = state
        .miner
        .records
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if records
        .entries
        .get(&request_id)
        .is_none_or(|record| record.tool.as_deref() != Some(state.tool.as_str()))
    {
        return Err(ApiError::not_found());
    }
    records.remove(&request_id);
    state.miner.receipts_changed.send_replace(());
    Ok(Json(json!({})))
}

fn no_query(request: &Request<Body>) -> Result<(), ApiError> {
    if request.uri().query().is_some_and(|q| !q.is_empty()) {
        Err(ApiError::malformed())
    } else {
        Ok(())
    }
}

fn query<T: DeserializeOwned>(request: &Request<Body>) -> Result<T, ApiError> {
    Query::<T>::try_from_uri(request.uri())
        .map(|Query(value)| value)
        .map_err(|_| ApiError::malformed())
}

async fn read_json<T: DeserializeOwned>(request: Request<Body>) -> Result<T, ApiError> {
    let bytes = read_json_bytes(request).await?;
    serde_json::from_slice(&bytes).map_err(|_| ApiError::malformed())
}

/// Reads a JSON body. The operator API bounds its bodies before the handler
/// (section 17); on the seller-program sockets the free memory covers it.
async fn read_json_bytes(request: Request<Body>) -> Result<bytes::Bytes, ApiError> {
    json_content(&request)?;
    collect(request.into_body().into_data_stream(), Room::default())
        .await
        .ok_or_else(ApiError::not_ready)
}

/// The request declares a JSON body.
fn json_content(request: &Request<Body>) -> Result<(), ApiError> {
    let is_json = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
    match is_json {
        true => Ok(()),
        false => Err(ApiError::malformed()),
    }
}

fn key_origin(origin: &KeyOrigin) -> &'static str {
    match origin {
        KeyOrigin::Miner => "miner",
        KeyOrigin::Operator => "operator",
    }
}
fn now() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(MAX_INTEGER as u128) as u64;
    #[cfg(test)]
    let now = now + tests::CLOCK_AHEAD_MS.load(std::sync::atomic::Ordering::SeqCst);
    now
}

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    /// The failure certificate of a refused request (technical section 10.6).
    certificate: Option<SignedCertificate>,
}
impl ApiError {
    pub fn status(&self) -> StatusCode {
        self.status
    }
    pub fn code(&self) -> &'static str {
        self.code
    }
    fn new(status: StatusCode, code: &'static str) -> Self {
        Self {
            status,
            code,
            certificate: None,
        }
    }
    fn with_certificate(mut self, certificate: SignedCertificate) -> Self {
        self.certificate = Some(certificate);
        self
    }
    fn malformed() -> Self {
        Self::new(StatusCode::BAD_REQUEST, "malformed")
    }
    fn bad_secret() -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_secret")
    }
    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found")
    }
    fn not_ready() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "not_ready")
    }
    fn too_large() -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large")
    }
    fn unsupported() -> Self {
        Self::new(StatusCode::CONFLICT, "unsupported")
    }
    fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal")
    }
    fn attestation() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "attestation_unavailable")
    }
    fn plugin(error: PluginError) -> Self {
        if error.is_internal() {
            return Self::internal();
        }
        match error {
            PluginError::BadCredential(_) => Self::bad_secret(),
            PluginError::BadRequest(_) => {
                Self::new(StatusCode::UNPROCESSABLE_ENTITY, "rejected_by_plugin")
            }
            PluginError::Provider(_) | PluginError::Transport(_) => {
                Self::new(StatusCode::BAD_GATEWAY, "provider_error")
            }
            PluginError::Timeout => Self::new(StatusCode::GATEWAY_TIMEOUT, "provider_timeout"),
        }
    }
    /// What failed, in fixed English, by code; never text from a request, a
    /// provider or a session (technical section 8.2).
    fn message(&self) -> &'static str {
        match self.code {
            "malformed" => "the request has invalid JSON, a bad parameter or an unknown field",
            "bad_secret" => "the secret does not decrypt or its plaintext is not valid",
            "bad_signature" => "the operator's signature does not verify",
            "not_found" => {
                "no such method, profile, receipt, data, tool state, provider or release"
            }
            "no_operator" => "no operator key is set yet",
            "operator_set" => "an operator key is already set",
            "stale_seq" => "the secret's sequence number is not above the last accepted one",
            "not_ready" => {
                "the profile has no provider session or the seller program no configuration"
            }
            "unsupported" => {
                "the profile's plugin does not support this operation, or the miner does not seal"
            }
            "too_large" => "the request body exceeds its size limit",
            "model_not_enabled" => "the model is not enabled in the profile",
            "rejected_by_plugin" => "the profile's plugin rejected the request",
            "busy" => "the limit of concurrent requests is reached",
            "internal" => "the miner failed internally",
            "provider_error" => {
                "the connection to the provider failed or the provider refused the request"
            }
            "attestation_unavailable" => "the attestation source did not answer",
            "forbidden" => "only the market seller may request an invoice signature",
            "peer_rejected" => {
                "the other instance of a handoff or the handoff's policy was refused"
            }
            "peer_error" => "the other instance of a handoff did not answer or answered wrongly",
            "stale_nonce" => "the import nonce is unknown, used or expired",
            "provider_timeout" => "the provider did not answer",
            _ => "the request failed",
        }
    }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut error = json!({"code":self.code,"message":self.message()});
        if let Some(certificate) = &self.certificate {
            error["metadata"] = json!({"certificate":certificate});
        }
        (self.status, Json(json!({"error":error}))).into_response()
    }
}

#[cfg(test)]
#[path = "../../../tests/market_codes.rs"]
mod market_codes;

#[cfg(test)]
#[tokio::test]
async fn every_code_the_miner_answers_is_in_market_3_2_with_its_own_message() {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let codes = market_codes::constructed(&[&source]);
    let canon = market_codes::canon("miner");
    for code in &codes {
        assert!(canon.contains(code), "{code:?} is not in market 3.2");
    }
    async fn message(code: &str) -> Value {
        let code: &'static str = Box::leak(code.to_owned().into_boxed_str());
        let response = ApiError::new(StatusCode::BAD_REQUEST, code).into_response();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice::<Value>(&body).unwrap()["error"]["message"].clone()
    }
    let fallback = message("unknown_code").await;
    for (_, code) in &codes {
        let message = message(code).await;
        assert!(message.is_string(), "{code}");
        assert_ne!(message, code.as_str());
        assert_ne!(message, fallback, "{code}");
    }
}
