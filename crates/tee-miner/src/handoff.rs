//! Technical section 6.2: the old instance A hands its keys to an instance B of
//! a newer admitted release on its platform kind. A freezes, verifies B and
//! sends it the keys; B verifies A and takes them as a restore does (section
//! 6.1). A then erases both slots, answers the secret and exits.

use crate::{
    crypto::{self, decode_hex},
    no_query,
    owner_binding::OwnerBindingProof,
    read_json, read_json_bytes,
    seal::{self, Key, Reader, Sink},
    AdmittedInput, AdmittedRelease, ApiError, Identity, Miner, SecretInput,
};
use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{Request, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::VerifyingKey;
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{atomic::Ordering, Arc},
};
use tee_miner_provider_api::attested_tls::{client_config, spki_sha256};
use tee_miner_provider_api::room::{collect, Room};
use tee_miner_verifier::{
    verify_attestation, Collateral, EvidenceEnvelope, OsImagePolicy, Platform, ReleasePolicy,
    SnpUkiEntry, VerificationContext, VerificationPolicy,
};
use tokio::sync::{Notify, OwnedMutexGuard};
use zeroize::Zeroizing;

/// The policy of this release's platform compiled into its image, without
/// releases, and its `policy_critical_at` (`TEE_Market.md` K4). The image holds
/// none until GOSH sets the release policy values; it then answers a handoff
/// `409 unsupported`.
#[cfg(not(feature = "qualification-policy"))]
const RELEASE_POLICY: Option<(&str, u64)> = None;
/// The SNP live qualification's image (`qualification-policy`, never a
/// release) holds the platform policy of the qualified provider's machines
/// and the initial `policy_critical_at` 0; the admitted releases
/// and their measurements come from the body of section 10.13.
#[cfg(feature = "qualification-policy")]
const RELEASE_POLICY: Option<(&str, u64)> = Some((include_str!("../qualification-policy.json"), 0));

const INFO: &[u8] = b"tee-miner/v1/handoff";
/// Only the latest start on B can finish.
pub(crate) type Imports = Option<Import>;

/// B's nonce of `POST /v1/import/start`, with A's nonce, the number of the
/// latest accepted body of section 10.13 then, B's own public opening from
/// that start with B's fresh evidence for A's nonce.
pub(crate) struct Import {
    nonce: [u8; 32],
    peer_nonce: [u8; 32],
    phase: u64,
    own: Box<Own>,
}

/// One end's own public opening and its fresh evidence (section 6.2).
pub(crate) struct Own {
    release: Release,
    evidence: EvidenceEnvelope,
    nonce: [u8; 32],
}

/// Section 10.13: the local public appraisal opening of a handoff source,
/// as the market seller installs it; it is only an opening, never authority.
#[derive(Clone)]
pub(crate) struct LocalOpening {
    release_id: String,
    measurements: String,
    collateral: String,
}

impl LocalOpening {
    #[cfg(test)]
    pub(crate) fn parts(&self) -> (&str, &str, &str) {
        (&self.release_id, &self.measurements, &self.collateral)
    }

    pub(crate) fn new(
        release_id: Option<String>,
        measurements: Option<String>,
        collateral: Option<String>,
    ) -> Option<Self> {
        let (release_id, measurements, collateral) = (release_id?, measurements?, collateral?);
        decode_hex::<32>(&release_id).ok()?;
        Release::parse(&measurements, &collateral)?;
        Some(Self {
            release_id,
            measurements,
            collateral,
        })
    }
}

/// The body of `POST /v1/import/finish` is at most 2 MiB (section 17).
pub(crate) const FINISH_BODY: usize = 2 << 20;

/// What a handoff verifies its peer with, and the client that reaches B.
pub(crate) struct Policy {
    verification: VerificationPolicy,
    critical_at: u64,
    client: reqwest::Client,
    /// The port that stands for 8700 in a test.
    #[cfg(test)]
    port: u16,
}

impl Policy {
    /// The compiled policy of the release image, if it holds one.
    pub(crate) fn compiled() -> Result<Option<Arc<Self>>, String> {
        let Some((verification, critical_at)) = RELEASE_POLICY else {
            return Ok(None);
        };
        Ok(Some(Arc::new(Self {
            verification: serde_json::from_str(verification)
                .map_err(|_| "invalid compiled policy")?,
            critical_at,
            client: client(None)?,
            #[cfg(test)]
            port: 8700,
        })))
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        verification: VerificationPolicy,
        critical_at: u64,
        port: u16,
    ) -> Arc<Self> {
        Arc::new(Self {
            verification,
            critical_at,
            client: client(None).unwrap(),
            port,
        })
    }
}

/// T section 6.2: only the initial attestation exchange precedes pinning.
pub(crate) fn client(pin: Option<[u8; 32]>) -> Result<reqwest::Client, String> {
    tee_miner_provider_api::watched_client()
        .use_preconfigured_tls(client_config(pin)?)
        .tls_info(true)
        .https_only(true)
        .http1_only()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
        .map_err(|_| "cannot initialize handoff client".to_owned())
}

/// Marks the answer of a finished handoff: the process exits once it is
/// written (step 5).
#[derive(Clone)]
pub(crate) struct Exit(pub(crate) Arc<Notify>);

fn rejected() -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "peer_rejected")
}

fn peer_error() -> ApiError {
    ApiError::new(StatusCode::BAD_GATEWAY, "peer_error")
}

/// A miner without a compiled policy takes no part in a handoff. Each side
/// refuses both roles while it holds no body of section 10.13, while that
/// body has expired, a later update was refused or the seller cleared it,
/// while it is not a body accepted after the one numbered `after` (the
/// transfer phase's start, section 10.13), and while its
/// `transfer_critical_at` is greater than its `policy_critical_at`.
fn with_admitted<T>(
    miner: &Miner,
    after: u64,
    check: impl FnOnce(&Arc<Policy>, &AdmittedInput) -> Result<T, ApiError>,
) -> Result<T, ApiError> {
    let policy = miner.policy.as_ref().ok_or_else(ApiError::unsupported)?;
    let admitted = miner.admitted.lock().unwrap_or_else(|e| e.into_inner());
    let body = admitted
        .as_ref()
        .filter(|input| {
            input.permits() && input.seq > after && input.transfer_critical_at <= policy.critical_at
        })
        .ok_or_else(rejected)?;
    check(policy, body)
}

/// The `measurements` of an SNP `admit` (`TEE_Market.md` V10).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Measurements {
    os_images: Vec<OsImagePolicy>,
    uki: Vec<SnpUkiEntry>,
}

/// One release's exact `measurements` bytes and the collateral of its
/// instance's evidence, the JSON bytes of the core's collateral object.
struct Release {
    bytes: Vec<u8>,
    measurements: Measurements,
    collateral: Collateral,
}

impl Release {
    fn hash(&self) -> String {
        hex::encode(Sha256::digest(&self.bytes))
    }

    fn parse(measurements: &str, collateral: &str) -> Option<Self> {
        let [bytes, collateral] = [measurements, collateral].map(|field| {
            let bytes = STANDARD.decode(field).ok()?;
            (STANDARD.encode(&bytes) == field).then_some(bytes)
        });
        let bytes = bytes?;
        Some(Self {
            measurements: serde_json::from_slice(&bytes).ok()?,
            collateral: serde_json::from_slice(&collateral?).ok()?,
            bytes,
        })
    }
}

/// Step 3 and section 10.13: this miner's fresh `own` evidence passes its
/// own public opening under `admitted`, and attests this miner's `sign`.
fn appraise_own<'a>(
    miner: &Miner,
    policy: &Policy,
    admitted: &'a AdmittedInput,
    own: &Own,
) -> Result<&'a AdmittedRelease, ApiError> {
    let (sign, _, entry) = verify(policy, admitted, &own.release, &own.evidence, own.nonce)?;
    if sign != miner.keys.sign_public {
        return Err(rejected());
    }
    Ok(entry)
}

/// Chain seconds of the guest clock, which the seller program keeps on the
/// chain's time (`TEE_Market.md` P13).
fn chain_seconds() -> u64 {
    crate::now() / 1000
}

/// The admitted entry of the release whose `measurements` hash is `hash`,
/// only while it has not reached its observed retirement cutoff (step 3).
fn current<'a>(admitted: &'a AdmittedInput, hash: &str) -> Result<&'a AdmittedRelease, ApiError> {
    let now = admitted.now();
    admitted
        .releases
        .iter()
        .find(|entry| entry.measurements_sha256 == hash)
        .filter(|entry| entry.retire_at.is_none_or(|cutoff| now < cutoff))
        .ok_or_else(rejected)
}

/// A key whose `sign_mark` predates the effective transfer policy must be
/// retired, so it is never transferred (step 3).
fn transferable(sign_mark: u64, admitted: &AdmittedInput) -> Result<(), ApiError> {
    (sign_mark >= admitted.transfer_critical_at)
        .then_some(())
        .ok_or_else(rejected)
}

/// Step 3: `evidence` passes the verification core for `nonce` with the
/// compiled policy and `release` as the one admitted release, at the guest
/// clock; its `release_id` is in `admitted` with the SHA-256 of the release's
/// `measurements`; it runs on SNP. Returns the attested `sign` and manifest.
fn verify<'a>(
    policy: &Policy,
    admitted: &'a AdmittedInput,
    release: &Release,
    evidence: &EvidenceEnvelope,
    nonce: [u8; 32],
) -> Result<([u8; 32], Value, &'a AdmittedRelease), ApiError> {
    let entry = current(admitted, &release.hash())?;
    let release_id = decode_hex::<32>(&entry.release_id).map_err(|_| rejected())?;
    let mut verification = policy.verification.clone();
    verification.releases.push(ReleasePolicy {
        release_id,
        os_images: release.measurements.os_images.clone(),
    });
    verification
        .snp
        .uki
        .extend(release.measurements.uki.iter().cloned());
    let context = VerificationContext {
        now_seconds: chain_seconds(),
        expected_nonce: nonce,
    };
    let tee = verify_attestation(evidence, &release.collateral, &verification, &context)
        .map_err(|_| rejected())?;
    if tee.platform != Platform::Snp || tee.release_id != release_id {
        return Err(rejected());
    }
    let manifest = serde_json::from_slice(&evidence.key_manifest).map_err(|_| rejected())?;
    Ok((tee.miner_pubkey, manifest, entry))
}

/// A 32-byte key of a verified manifest.
fn manifest_key(manifest: &Value, name: &str) -> Result<[u8; 32], ApiError> {
    let key = manifest[name].as_str().ok_or_else(rejected)?;
    decode_hex::<32>(key).map_err(|_| rejected())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    nonce: String,
    sign: String,
    measurements: String,
    collateral: String,
}

/// `POST /v1/import/start` on B (step 2).
pub(crate) async fn import_start(
    State(miner): State<Arc<Miner>>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    no_query(&request)?;
    let input: Start = read_json(request).await?;
    let nonce = decode_hex::<32>(&input.nonce).map_err(|_| ApiError::malformed())?;
    let sign = decode_hex::<32>(&input.sign).map_err(|_| ApiError::malformed())?;
    // Step 2: B's own public opening; it gives no authority.
    let release =
        Release::parse(&input.measurements, &input.collateral).ok_or_else(ApiError::malformed)?;
    with_admitted(&miner, 0, |_, _| Ok(()))?;
    // B verifies its own fresh report against that opening.
    let attest = |evidence: Value| {
        let own = Own {
            release,
            evidence: serde_json::from_value(evidence).map_err(|_| ApiError::internal())?,
            nonce,
        };
        with_admitted(&miner, 0, |policy, admitted| {
            appraise_own(&miner, policy, admitted, &own).map(|_| ())
        })?;
        Ok::<_, ApiError>(Box::new(own))
    };
    if sign == miner.keys.sign_public {
        let evidence = miner.attest_nonce(nonce).await?;
        attest(evidence.clone())?;
        return Ok(Json(json!({"evidence":evidence,"done":true})));
    }
    if miner
        .identity
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .operator
        .is_some()
    {
        return Err(ApiError::new(StatusCode::CONFLICT, "operator_set"));
    }
    if !miner.sealing() {
        return Err(ApiError::unsupported());
    }
    let evidence = miner.attest_nonce(nonce).await?;
    let appraised = attest(evidence.clone())?;
    let mut own = [0; 32];
    OsRng.fill_bytes(&mut own);
    let phase = miner.view_seq();
    {
        let mut imports = miner.imports.lock().unwrap_or_else(|e| e.into_inner());
        *imports = Some(Import {
            nonce: own,
            peer_nonce: nonce,
            phase,
            own: appraised,
        });
    }
    // Section 10.13: the commit needs a body accepted after the import began.
    miner.fresh_view(phase).await?;
    Ok(Json(json!({"evidence":evidence,"nonce":hex::encode(own)})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finish {
    evidence: EvidenceEnvelope,
    collateral: String,
    measurements: String,
    enc: String,
    ct: String,
}

/// The body of `POST /v1/import/finish`, at most 2 MiB.
pub(crate) async fn finish_body(request: Request<Body>) -> Result<bytes::Bytes, ApiError> {
    no_query(&request)?;
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, FINISH_BODY)
        .await
        .map_err(|_| ApiError::too_large())?;
    read_json_bytes(Request::from_parts(parts, Body::from(body))).await
}

/// Step 4 on B: the checked keys of `body` in the state that takes them, as a
/// restore does (section 6.1). The caller retires B's current keys and seals
/// that state only while B has no operator key.
pub(crate) fn check_finish(miner: &Miner, body: &[u8]) -> Result<Box<seal::State>, ApiError> {
    with_admitted(miner, 0, |_, _| Ok(()))?;
    if !miner.sealing() {
        return Err(ApiError::unsupported());
    }
    let input: Finish = serde_json::from_slice(body).map_err(|_| ApiError::malformed())?;
    let release =
        Release::parse(&input.measurements, &input.collateral).ok_or_else(ApiError::malformed)?;
    let enc = decode_hex::<32>(&input.enc).map_err(|_| ApiError::malformed())?;
    let ct = STANDARD
        .decode(&input.ct)
        .ok()
        .filter(|ct| STANDARD.encode(ct) == input.ct)
        .ok_or_else(ApiError::malformed)?;
    let nonce = input.evidence.nonce;
    let (peer_nonce, phase, own) = {
        let mut imports = miner.imports.lock().unwrap_or_else(|e| e.into_inner());
        let import = imports
            .take_if(|import| import.nonce == nonce)
            .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "stale_nonce"))?;
        (import.peer_nonce, import.phase, import.own)
    };
    let (policy, admitted) = with_admitted(miner, phase, |policy, body| {
        Ok((policy.clone(), body.clone()))
    })?;
    // Step 4: B appraises its own report again at the commit.
    appraise_own(miner, &policy, &admitted, &own)?;
    let (sign, _, _) = verify(&policy, &admitted, &release, &input.evidence, nonce)?;
    let plaintext = miner
        .keys
        .open(INFO, &[peer_nonce, nonce].concat(), &enc, &ct)
        .map_err(|_| ApiError::bad_secret())?;
    let moved = Moved::decode(&plaintext).ok_or_else(ApiError::bad_secret)?;
    let [_, kem, tls] = seal::miner_secrets(miner);
    let keys = crypto::Keys::from_bytes(&moved.sign, &kem).ok_or_else(ApiError::bad_secret)?;
    if keys.sign_public != sign || moved.sign_mark != admitted.critical_at {
        return Err(rejected());
    }
    transferable(moved.sign_mark, &admitted)?;
    let owner = moved.binding.context().identity.owner_pubkey;
    let operator = VerifyingKey::from_bytes(&owner).map_err(|_| ApiError::bad_secret())?;
    let tools = miner
        .identity
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .tool_keys
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    let mut tool_state = moved.tool_state;
    tool_state.retain(|tool, _| tools.contains(tool));
    Ok(Box::new(seal::State {
        sign: moved.sign,
        kem,
        tls,
        sign_mark: moved.sign_mark,
        keys_left: Default::default(),
        identity: Identity {
            operator: Some(operator),
            bootstrap_nonce: moved.binding.nonce(),
            owner_binding: Some(moved.binding),
            last_seq: 0,
            credentials: BTreeMap::new(),
            tool_keys: tools
                .iter()
                .map(|tool| (tool.clone(), BTreeMap::new()))
                .collect(),
            tool_data: tools
                .iter()
                .map(|tool| (tool.clone(), BTreeMap::new()))
                .collect(),
            tool_state,
        },
    }))
}

/// The keys that move: the secret of `sign`, `sign_mark`, the owner binding's
/// proof and each seller program's own state.
struct Moved {
    sign: Key,
    sign_mark: u64,
    binding: OwnerBindingProof,
    tool_state: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

impl Moved {
    fn encode(miner: &Miner) -> Zeroizing<Vec<u8>> {
        let identity = miner.identity.read().unwrap_or_else(|e| e.into_inner());
        let binding = identity.owner_binding.as_ref();
        let binding = binding.map(|binding| serde_json::to_vec(binding).expect("binding JSON"));
        let put = |out: &mut dyn FnMut(&[u8])| {
            let mut out = Sink(out);
            out.field(miner.keys.secrets().0);
            out.number(miner.sign_mark);
            out.field(binding.as_deref().unwrap_or_default());
            out.map(&identity.tool_state, |out, state| out.field(state));
        };
        let mut len = 0;
        put(&mut |bytes| len += bytes.len());
        let mut keys = Zeroizing::new(Vec::with_capacity(len));
        put(&mut |bytes| keys.extend_from_slice(bytes));
        keys
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut input = Reader(bytes);
        let sign = input.secret()?;
        let sign_mark = input.number()?;
        let binding = serde_json::from_slice(input.field()?).ok()?;
        let tool_state = input.map(|input| Some(Zeroizing::new(input.field()?.to_vec())))?;
        input.0.is_empty().then_some(Self {
            sign,
            sign_mark,
            binding,
            tool_state,
        })
    }
}

/// From the start of a handoff: `POST /v1/infer` answers `503 not_ready`. The
/// freeze ends with the handoff, also when its handler is dropped, unless the
/// keys may have left.
struct Freeze {
    miner: Arc<Miner>,
    // The blocking write continues to own the transaction after a disconnect.
    _transaction: OwnedMutexGuard<()>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mark {
    BeforeFinish,
    AlreadyTaken,
    Clear,
}

impl Freeze {
    fn new(miner: Arc<Miner>, transaction: OwnedMutexGuard<()>) -> Arc<Self> {
        miner
            .records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .frozen = true;
        Arc::new(Self {
            miner,
            _transaction: transaction,
        })
    }

    async fn seal(self: &Arc<Self>, tls: [u8; 32], mark: Mark) -> Result<bool, ApiError> {
        let disk = self.miner.disk.clone().ok_or_else(ApiError::internal)?;
        let mut store = disk.store.clone().lock_owned().await;
        let freeze = self.clone();
        tokio::task::spawn_blocking(move || {
            let miner = &freeze.miner;
            let (state, changes, newly_possible) = {
                let retired = miner.retired.read().unwrap_or_else(|e| e.into_inner());
                if *retired {
                    return Err(ApiError::not_ready());
                }
                let identity = miner.identity.read().unwrap_or_else(|e| e.into_inner());
                let mut keys_left = miner.keys_left();
                let newly_possible = mark != Mark::Clear && !keys_left.contains(&tls);
                if mark == Mark::AlreadyTaken {
                    // The keys may have left: the mark stays whatever the write does.
                    keys_left.insert(tls);
                    if !newly_possible {
                        return Ok(false);
                    }
                }
                let mut next = keys_left.clone();
                if mark == Mark::Clear {
                    next.remove(&tls);
                } else {
                    next.insert(tls);
                }
                (
                    seal::encode(miner, &identity, &next),
                    miner.changes.load(Ordering::SeqCst),
                    newly_possible,
                )
            };
            if !disk.sealing() || state.len() > disk.room {
                return Err(ApiError::internal());
            }
            match store.write(&state) {
                Ok(true) => {}
                Ok(false) => return Err(ApiError::internal()),
                // T §6.1: a machine error stops sealing; the mark is not taken.
                Err(_) => {
                    disk.fail();
                    return Err(ApiError::internal());
                }
            }
            miner.sealed.store(changes, Ordering::SeqCst);
            if mark == Mark::Clear {
                miner.keys_left().remove(&tls);
            } else {
                miner.keys_left().insert(tls);
            }
            Ok(newly_possible)
        })
        .await
        .map_err(|_| ApiError::internal())?
    }
}

impl Drop for Freeze {
    fn drop(&mut self) {
        if self.miner.keys_left().is_empty() {
            let mut records = self.miner.records.lock().unwrap_or_else(|e| e.into_inner());
            records.frozen = false;
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Secret {
    sign: String,
    measurements: String,
    collateral: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Started {
    evidence: EvidenceEnvelope,
    nonce: Option<String>,
    done: Option<bool>,
}

/// One request to B, a POST of `body` or else a GET, with the status, the
/// body and the leaf certificate of its connection; `Err` when B does not
/// answer.
async fn send(
    policy: &Policy,
    client: &reqwest::Client,
    target: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(StatusCode, bytes::Bytes, Vec<u8>), ()> {
    #[cfg(not(test))]
    let _ = policy;
    #[cfg(test)]
    let target = &format!(
        "{}:{}",
        target.strip_suffix(":8700").unwrap_or(target),
        policy.port
    );
    let url = format!("https://{target}{path}");
    let request = match body {
        Some(body) => client.post(url).json(body),
        None => client.get(url),
    };
    let response = request.send().await.map_err(|_| ())?;
    let leaf = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(reqwest::tls::TlsInfo::peer_certificate)
        .map(<[u8]>::to_vec)
        .ok_or(())?;
    let status = response.status();
    let body = collect(response.bytes_stream(), Room::default())
        .await
        .ok_or(())?;
    Ok((status, body, leaf))
}

/// The errors that B's import handler returns before trying the disk write.
/// An internal error can follow the write and leaves the outcome uncertain.
fn rejected_before_write(status: StatusCode, body: &[u8]) -> bool {
    let Ok(body) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let error = &body["error"];
    error["message"].is_string()
        && matches!(
            (status, error["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("malformed" | "bad_secret"))
                | (StatusCode::FORBIDDEN, Some("peer_rejected"))
                | (
                    StatusCode::CONFLICT,
                    Some("unsupported" | "stale_nonce" | "operator_set")
                )
                | (StatusCode::PAYLOAD_TOO_LARGE, Some("too_large"))
                | (StatusCode::SERVICE_UNAVAILABLE, Some("not_ready"))
        )
}

/// Steps 2 to 5 on A for the `handoff` secret `input`, which opened to
/// `plaintext`; the answer carries `Exit`.
pub(crate) async fn export(
    miner: &Arc<Miner>,
    input: &SecretInput,
    plaintext: &[u8],
    transaction: OwnedMutexGuard<()>,
) -> Result<Response, ApiError> {
    if miner.policy.is_none() || !miner.sealing() {
        return Err(ApiError::unsupported());
    }
    let policy = with_admitted(miner, 0, |policy, _| Ok(policy.clone()))?;
    // Section 10.13: the export needs a body accepted after it began.
    let phase = miner.view_seq();
    let secret: Secret = serde_json::from_slice(plaintext).map_err(|_| ApiError::bad_secret())?;
    let expected = decode_hex::<32>(&secret.sign).map_err(|_| ApiError::bad_secret())?;
    let peer = Release::parse(&secret.measurements, &secret.collateral)
        .ok_or_else(ApiError::bad_secret)?;
    // Step 3, section 10.13: A appraises its own fresh report with the local
    // opening that the seller installed; without one A refuses.
    let opening = miner.local_opening().ok_or_else(rejected)?;
    let own_release =
        Release::parse(&opening.measurements, &opening.collateral).ok_or_else(rejected)?;
    let freeze = Freeze::new(miner.clone(), transaction);
    let mut changed = miner.receipts_changed.subscribe();
    while miner
        .records
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entries
        .values()
        .any(|record| record.tool.is_some())
    {
        let _ = changed.changed().await;
    }
    // Probe admission closed under the same lock. Wait only for signatures
    // still owed, never for deletion of a retained probe receipt.
    let pending: Vec<_> = miner
        .records
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entries
        .values()
        .filter(|record| record.result.borrow().is_none())
        .map(|record| record.result.clone())
        .collect();
    for mut result in pending {
        let _ = result.wait_for(Option::is_some).await;
    }
    let mut nonce = [0; 32];
    OsRng.fill_bytes(&mut nonce);
    let own = miner.keys.sign_public;
    let start = json!({"nonce":hex::encode(nonce),"sign":hex::encode(own),
        "measurements":secret.measurements,"collateral":secret.collateral});
    let (status, body, leaf) = send(
        &policy,
        &policy.client,
        &input.target,
        "/v1/import/start",
        Some(&start),
    )
    .await
    .map_err(|_| peer_error())?;
    let started = serde_json::from_slice::<Started>(&body)
        .ok()
        .filter(|_| status == StatusCode::OK)
        .ok_or_else(peer_error)?;
    let (expected, peer_nonce) = match (started.nonce, started.done) {
        (Some(peer_nonce), None) => {
            let peer_nonce = decode_hex::<32>(&peer_nonce).map_err(|_| peer_error())?;
            (expected, Some(peer_nonce))
        }
        (None, Some(true)) => (own, None),
        _ => return Err(peer_error()),
    };
    // Prepare A's evidence before verifying B and sealing the mark.
    let own_nonce = peer_nonce.unwrap_or(nonce);
    let own_evidence = miner.attest_nonce(own_nonce).await?;
    let own_envelope: EvidenceEnvelope =
        serde_json::from_value(own_evidence.clone()).map_err(|_| ApiError::internal())?;
    let attested = peer_nonce.map(|peer_nonce| (peer_nonce, own_evidence));
    miner.fresh_view(phase).await?;
    // Order the decision to export against replacements of the admitted body.
    let (tls, release, own_entry, selection, finish) =
        with_admitted(miner, phase, |policy, admitted| {
            let (own_sign, _, own_entry) =
                verify(policy, admitted, &own_release, &own_envelope, own_nonce)?;
            if own_sign != own || own_entry.release_id != opening.release_id {
                return Err(rejected());
            }
            transferable(miner.sign_mark, admitted)?;
            let (sign, manifest, release) =
                verify(policy, admitted, &peer, &started.evidence, nonce)?;
            let tls = manifest_key(&manifest, "tls_spki_sha256")?;
            if sign != expected || manifest["v"] != 2 || spki_sha256(&leaf) != Some(tls) {
                return Err(rejected());
            }
            // An import goes only to an unbound B; `done` only from a B that holds
            // A's owner binding (section 14, step 3).
            let operator = miner
                .identity
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .operator
                .map(|key| hex::encode(key.to_bytes()));
            let bound = match attested {
                Some(_) => Value::Null,
                None => json!(operator),
            };
            if manifest["operator"] != bound {
                return Err(rejected());
            }
            {
                let keys_left = miner.keys_left();
                if !keys_left.is_empty() && !keys_left.contains(&tls) {
                    return Err(rejected());
                }
            }
            let finish = match attested {
                Some((peer_nonce, evidence)) => {
                    let kem = manifest_key(&manifest, "kem")?;
                    let aad = [nonce, peer_nonce].concat();
                    let (enc, ct) = crypto::seal_to(&kem, INFO, &aad, &Moved::encode(miner))
                        .map_err(|_| rejected())?;
                    Some(json!({"evidence":evidence,"collateral":opening.collateral,
                    "measurements":opening.measurements,"enc":hex::encode(enc),
                    "ct":STANDARD.encode(ct)}))
                }
                None => None,
            };
            Ok((
                tls,
                release.clone(),
                own_entry.clone(),
                admitted.policy_selection.clone(),
                finish,
            ))
        })?;
    // T section 6.2: authenticate every new connection before sending the
    // ciphertext or asking for status. Only start discovers the attested key.
    let pinned = client(Some(tls)).map_err(|_| peer_error())?;
    if let Some(finish) = finish {
        let newly_possible = freeze.seal(tls, Mark::BeforeFinish).await?;
        // The admitted view and the chain time may have moved while the disk
        // was flushing: a cutoff or transfer mark known now applies at once.
        if let Err(error) = with_admitted(miner, phase, |_, admitted| {
            transferable(miner.sign_mark, admitted)?;
            // A distinct selection, also at the same chain time, is another policy.
            if admitted.policy_selection != selection {
                return Err(rejected());
            }
            for known in [&own_entry, &release] {
                let entry = current(admitted, &known.measurements_sha256)?;
                if entry.release_id != known.release_id {
                    return Err(rejected());
                }
            }
            Ok(())
        }) {
            if newly_possible {
                freeze.seal(tls, Mark::Clear).await?;
            }
            return Err(error);
        }
        match send(
            &policy,
            &pinned,
            &input.target,
            "/v1/import/finish",
            Some(&finish),
        )
        .await
        {
            Ok((status, body, leaf)) if spki_sha256(&leaf) == Some(tls) => {
                if status != StatusCode::OK {
                    // A pre-write refusal does not resolve an earlier attempt to B.
                    if newly_possible && rejected_before_write(status, &body) {
                        freeze.seal(tls, Mark::Clear).await?;
                    }
                    return Err(peer_error());
                }
            }
            _ => return Err(peer_error()),
        }
    } else {
        // Step 3: B's status, on a connection to the same B, holds A's exact
        // signed owner binding.
        let binding = {
            let identity = miner.identity.read().unwrap_or_else(|e| e.into_inner());
            serde_json::to_value(&identity.owner_binding).map_err(|_| ApiError::internal())?
        };
        let (status, body, leaf) = send(&policy, &pinned, &input.target, "/v1/status", None)
            .await
            .map_err(|_| peer_error())?;
        let held = serde_json::from_slice::<Value>(&body)
            .ok()
            .filter(|_| status == StatusCode::OK && spki_sha256(&leaf) == Some(tls))
            .ok_or_else(peer_error)?;
        if binding.is_null() || held["owner_binding"] != binding {
            return Err(rejected());
        }
        // A slot from before the freeze was persisted may still reach done.
        freeze.seal(tls, Mark::AlreadyTaken).await?;
    }
    // The verified peer has taken over. No new TLS handshake may sign
    // during erase. The existing connection can carry the final answer.
    miner.tls_identity.transferred();
    // Step 5: A seals nothing more, also no new keys of a later view, and
    // answers 200 only with both slots erased.
    if let Some(disk) = &miner.disk {
        disk.stop();
        if !disk.erase().await {
            return Err(ApiError::internal());
        }
    }
    miner
        .identity
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .last_seq = input.seq;
    let mut response = Json(json!({"seq":input.seq})).into_response();
    response.extensions_mut().insert(Exit(miner.exit.clone()));
    Ok(response)
}

#[cfg(test)]
mod release_policy_tests {
    /// Section 6.2: a release image holds no release policy; only the SNP live
    /// qualification's feature compiles one in, with no release of its own.
    #[test]
    fn the_compiled_policy_follows_the_qualification_feature() {
        let policy = super::Policy::compiled().unwrap();
        assert_eq!(policy.is_some(), cfg!(feature = "qualification-policy"));
        if let Some(policy) = policy {
            assert!(policy.verification.releases.is_empty());
            assert!(policy.verification.snp.uki.is_empty());
            assert!(!policy.verification.snp.platforms.is_empty());
            assert_eq!(policy.critical_at, 0);
        }
    }
}
