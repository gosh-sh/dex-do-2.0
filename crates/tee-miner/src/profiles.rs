use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, RwLock,
    },
};
use tee_miner_provider_api::{ModelEntry, Origins, Profile, ProviderPlugin, Session};
use tokio::sync::{watch, Mutex, Semaphore};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Document {
    pub v: u8,
    pub profiles: BTreeMap<String, Config>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub plugin: String,
    pub origins: BTreeMap<String, String>,
    pub params: Value,
    pub request_overrides: Option<Value>,
    pub max_concurrent: Option<usize>,
    /// Technical section 4: checked by the profile's plugin.
    pub region: Option<String>,
    /// Technical section 4: required, `no_retention` or `unspecified`.
    pub data_policy: String,
    pub models: BTreeMap<String, Model>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Model {
    pub provider_model: String,
    pub reported: Vec<String>,
    /// Technical sections 4 and 9.1: the positive context length that the
    /// provider's authenticated metadata reported, if any.
    #[serde(skip)]
    pub context_length: Option<u32>,
}

pub(crate) struct RuntimeProfile {
    pub profile: Profile,
    pub plugin: Arc<dyn ProviderPlugin>,
    pub net: Origins,
    pub models: RwLock<BTreeMap<String, Model>>,
    pub overrides: Option<Value>,
    pub session: RwLock<Option<Arc<Session>>>,
    /// The restored `provider_credential` until an `activate` of it succeeds
    /// (technical section 6.1), locked during the call.
    pub restored: Mutex<Option<Zeroizing<Vec<u8>>>>,
    pub spend_lock: Mutex<()>,
    pub slots: Arc<Semaphore>,
    /// One claimed group per provider pool, across credential replacement.
    pub probe_lock: Arc<Mutex<()>>,
    /// The ordinary concurrency of the provider pool (technical sections 4
    /// and 10.9), the size of `slots`; a passed probe group raises it.
    pub limit: AtomicUsize,
    /// Ordinary requests ever admitted under `slots`, so a probe group
    /// counts only the ordinary work that overlapped it (section 10.9).
    pub admitted: AtomicU64,
    /// The running probe group's window: ordinary requests admitted before
    /// its claim (`admitted` below the first value), recording the actual
    /// upstream interval of each successful ordinary member (section 10.9).
    pub alongside: std::sync::Mutex<Option<(u64, Vec<Interval>)>>,
    /// The channel probes of the profile (technical section 10.9).
    pub probe: Arc<std::sync::Mutex<Probes>>,
    /// A granted endpoint that a later grant replaced or revoked: it takes
    /// no new work and sends nothing more (technical sections 9.4, 10.13).
    pub removed: AtomicBool,
    /// Orders grant removal with the first poll of the pinned request future.
    pub send_order: RwLock<()>,
    /// Set when a revocation ends the profile's running provider requests;
    /// `ended` wakes them (technical sections 9.4 and 10.13).
    pub terminated: AtomicBool,
    pub ended: watch::Sender<()>,
    /// The key of the profile's sealed `provider_credential`: the exact
    /// granted endpoint, so another endpoint never gets the credential
    /// (technical sections 4 and 11.6).
    pub credential_key: String,
    /// Created by the operator's endpoint grant (technical section 9.4), its
    /// models discovered through `GET /models`; not a test fixture profile.
    pub granted: bool,
}

/// The channel probes of a profile (technical section 10.9).
#[derive(Default)]
pub(crate) struct Probes {
    /// The latest probe of each model (technical section 9.1); `null` before any.
    pub latest: Value,
    /// The models whose probe has started and not ended.
    pub running: BTreeSet<String>,
    /// A running group invalidated by an observed ordinary upstream failure or grant removal.
    /// Its admitted members still finish and retain their original receipts.
    pub invalidated: BTreeSet<String>,
    /// The member receipts of each model's latest ended group, kept until
    /// the next group of the model ends or the pair is removed (section 10.7).
    pub kept: BTreeMap<String, Vec<String>>,
    /// Section 10.9: the measured seller's live P8 claim of each model's
    /// probe group, by its identifier, and the group's outcome once it ended.
    pub claims: Claims,
    /// Section 10.9: the models whose last ordinary probe or promoted group
    /// passed; a pending or failed higher trial keeps this prior
    /// qualification, a failed ordinary probe or a removal ends it.
    pub qualified: BTreeSet<String>,
    /// Market P2: refuse inference until a fresh credential or successful recovery.
    pub credential_refused: bool,
}

impl Probes {
    /// Technical section 9.1: the map is `null` while it holds no group.
    pub fn null_if_empty(&mut self) {
        if self
            .latest
            .as_object()
            .is_some_and(|latest| latest.is_empty())
        {
            self.latest = Value::Null;
        }
    }

    /// Section 10.7: forgets the probes of the removed pair `model`; returns
    /// its kept receipts, and a running probe releases its own at its end.
    pub fn remove(&mut self, model: &str) -> Vec<String> {
        self.qualified.remove(model);
        if self.running.contains(model) {
            self.invalidated.insert(model.to_owned());
        } else {
            if let Some(latest) = self.latest.as_object_mut() {
                latest.remove(model);
            }
        }
        self.kept.remove(model).unwrap_or_default()
    }

    /// Section 10.7: forgets the retired pairs' retained results.
    pub fn remove_where(&mut self, retired: impl Fn(&str) -> bool) -> Vec<String> {
        let models: BTreeSet<String> = self
            .running
            .iter()
            .chain(self.kept.keys())
            .filter(|model| retired(model))
            .cloned()
            .collect();
        models.iter().flat_map(|model| self.remove(model)).collect()
    }
}

/// An actual upstream interval of one request (section 10.9).
pub(crate) type Interval = (tokio::time::Instant, tokio::time::Instant);
/// The live claim of each model: its ID and, once ended, its outcome.
pub(crate) type Claims = BTreeMap<String, (u64, Option<bool>)>;

impl RuntimeProfile {
    /// Whether the profile may take new work: no later grant replaced or
    /// revoked it.
    pub fn current(&self) -> bool {
        !self.removed.load(Ordering::SeqCst)
    }

    /// The current pair of `canonical` and its reported names.
    pub fn model_entry(&self, canonical: &str) -> Option<(ModelEntry, Vec<String>)> {
        if !self.current() {
            return None;
        }
        let models = self.models.read().unwrap_or_else(|e| e.into_inner());
        let model = models.get(canonical)?;
        Some((
            ModelEntry {
                canonical: canonical.to_owned(),
                provider_model: model.provider_model.clone(),
            },
            model.reported.clone(),
        ))
    }

    /// Whether a running provider request of `canonical` ends: its grant was
    /// revoked, or a new discovery no longer lists its model (section 10.13).
    pub fn ended(&self, canonical: &str) -> bool {
        self.terminated.load(Ordering::SeqCst)
            || !self
                .models
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(canonical)
    }

    /// Replacement blocks unsent work; revocation also terminates running work.
    /// The guard is synchronous and never held across an await.
    pub fn remove_grant(&self, revoke: bool) {
        let _order = self.send_order.write().unwrap_or_else(|e| e.into_inner());
        self.net.revoke_writes();
        self.removed.store(true, Ordering::SeqCst);
        if revoke {
            self.terminated.store(true, Ordering::SeqCst);
        }
        self.ended.send_replace(());
    }

    /// The canonical names of the profile's models.
    pub fn model_names(&self) -> Vec<String> {
        let models = self.models.read().unwrap_or_else(|e| e.into_inner());
        models.keys().cloned().collect()
    }
}

pub(crate) fn valid_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub(crate) fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
