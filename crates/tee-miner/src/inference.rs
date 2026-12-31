//! `POST /v1/infer` (technical section 10.6) and the channel probe (section 10.9).

use crate::{
    accounting::{operation_id, ProtectedPackage, Receipt, Record, Records},
    crypto::{decode_hex, Envelope, SignedCertificate},
    json_content, now,
    probe_tasks::{self, FinishedProbe, Task},
    profiles::{Alone, Learned, RuntimeProfile},
    qualified::{self, ProtectedRoute},
    query, ApiError, Miner, ToolState,
};
use axum::{
    body::Body,
    extract::State,
    http::{header, Request, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use bytes::Bytes;
use futures_core::Stream;
use futures_util::{FutureExt, StreamExt};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::hash_map::{Entry, VacantEntry},
    future::{poll_fn, Future},
    io,
    panic::AssertUnwindSafe,
    pin::Pin,
    sync::{atomic::Ordering, Arc, Mutex, RwLock},
    task::{Context, Poll},
    time::Duration,
};
use tee_market_api::Tmu5;
use tee_miner_provider_api::prices::Counts;
use tee_miner_provider_api::room::{covered, Room};
use tee_miner_provider_api::{
    form, refused_parameter,
    sale::{Asked, Sale},
    seller_config::SaleBlock,
    Decoder, Head, ModelEntry, OperationHandle, Origins, Outcome, PluginError, Progress,
    ProviderBody, ProviderError, Respell, Session, SessionRef, StreamFormat,
    RECEIPT_ENVELOPE_BYTES,
};
use tokio::{
    sync::{mpsc, oneshot, watch, Notify},
    task::JoinHandle,
    time::{sleep_until, Instant},
};

/// The keep-alive period to the seller (sections 10.6, step 8, and 17).
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// The delivery buffer of one request (section 17).
pub(crate) const DELIVERY_BUFFER: usize = 4 * 1024 * 1024;
/// The request body bound of the buyer endpoint (section 17, `TEE_Market.md` P9).
pub(crate) const REQUEST_BODY: usize = 4 * 1024 * 1024;
/// The core's reservation for one request body (section 10.6, "Actual CVM
/// capacity"): the body as read, its parsed tree with the parser's scratch
/// buffer, and, after the read body is released, the tree with the provider
/// request that the plugin serializes from it.
pub(crate) const CORE_REQUEST: usize = 5 * REQUEST_BODY;
/// The acceptable speed of a probe group, in output tokens per milliseconds:
/// 10 tokens per second (section 10.9).
const PROBE_SPEED: (u64, u64) = (10, 1000);
/// What a request holds of `CORE_REQUEST` outside preparation: its body as
/// read, or the provider request serialized from it. `ParseCost::need` counts
/// either of them three times, so neither is longer in an admitted request.
pub(crate) const HELD_REQUEST: usize = CORE_REQUEST / 3;
/// Keep the release buffer allowance for a full request with the input,
/// output and moving allocation beside it. Divide the actual spare bytes
/// among the bodies in hand (section 10.6, Actual CVM capacity).
pub(crate) const REQUEST_WORK: usize = CORE_REQUEST + 3 * HELD_REQUEST;
/// Section 17. The plugin collects a doubling vector. The whole-answer
/// visitor keeps the selected fields, not a Value tree of every token.
const ANSWER_BODY: usize = 16 << 20;
const ANSWER_BUFFER: usize = 2 * ANSWER_BODY;
/// The doubling input buffer, decoded string scratch with a moving
/// allocation, and the retained text beside its copy in the outcome.
const ANSWER_SCRATCH: usize = 3 * ANSWER_BODY + 2 * ANSWER_BODY;
const LONGEST_ANSWER: usize = ANSWER_BUFFER + ANSWER_SCRATCH;
/// Already covered by the per-slot serialized request reservation.
pub(crate) const SHORT_ANSWER: usize = HELD_REQUEST / (LONGEST_ANSWER / ANSWER_BODY);
pub(crate) fn answer_bytes(length: usize) -> usize {
    LONGEST_ANSWER * length / ANSWER_BODY
}
/// The longest provider text in a terminal error (section 10.6, step 11).
const RAW_LIMIT: usize = 1024;

#[cfg(test)]
pub(crate) struct SendPollHooks {
    before: Box<dyn FnOnce() + Send>,
    polled: Box<dyn FnOnce() + Send>,
}

#[cfg(test)]
impl Miner {
    pub(crate) fn set_send_poll_hooks(
        &self,
        before: impl FnOnce() + Send + 'static,
        polled: impl FnOnce() + Send + 'static,
    ) {
        *self
            .send_poll_hooks
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(SendPollHooks {
            before: Box::new(before),
            polled: Box::new(polled),
        });
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InferQuery {
    profile: String,
    model: String,
    context: String,
    #[serde(default)]
    stream: bool,
    /// The long cache time in the rates of the request's deal (section 11.2, rule 7).
    #[serde(default)]
    cache_long_s: u32,
    /// The path of an operation beside chat (section 11.3).
    #[serde(default)]
    operation: Option<String>,
}

pub(crate) async fn infer(
    State(state): State<ToolState>,
    request: Request<Body>,
) -> Result<Response, ApiError> {
    // Step 1: refusals without a certificate.
    let input: InferQuery = query(&request)?;
    let miner = state.miner;
    miner.require_owner_binding()?;
    let profile = miner
        .profile(&input.profile)
        .ok_or_else(ApiError::not_found)?;
    let session = || {
        let session = profile.session.read().unwrap_or_else(|e| e.into_inner());
        session.clone()
    };
    if session().is_none() {
        if miner
            .records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .frozen
        {
            return Err(ApiError::not_ready());
        }
        // Section 10.6 step 1: the provider may stay silent, so the request does not wait.
        miner.activate_again(profile);
        return Err(ApiError::not_ready());
    }
    let session = session().ok_or_else(ApiError::not_ready)?;
    if profile
        .probe
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .credential_refused
    {
        return Err(ApiError::not_ready());
    }
    let (model, reported) = profile
        .model_entry(&input.model)
        .ok_or_else(|| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "model_not_enabled"))?;
    let context = decode_hex::<32>(&input.context).map_err(|_| ApiError::malformed())?;
    let protected = protected_call(&miner, &state.tool, &request, &input.model, &context)?;
    let job_protected = protected.as_ref().map(|call| ProtectedCall {
        route: call.route.clone(),
        n: call.n,
    });
    // M P14: a receipt-free refusal before admission leaves `n` unused.
    let unclaim = |error: ApiError| {
        if let Some(call) = &job_protected {
            call.route.release(call.n);
        }
        error
    };
    let sale = sold(request.headers()).map_err(unclaim)?;
    let operation = match input.operation {
        None => {
            json_content(&request).map_err(unclaim)?;
            None
        }
        Some(path) => {
            let known = form::TOKENS.op.iter();
            let sold = sale.iter().flat_map(|sale| &sale.text.op);
            let offered = profile.plugin.operations() && known.chain(sold).any(|p| *p == path);
            if !offered || protected.is_some() {
                let refused = ApiError::malformed();
                return Err(unclaim(refused));
            }
            let content_type = request.headers().get(header::CONTENT_TYPE);
            let content_type = content_type.and_then(|value| value.to_str().ok());
            let content_type = content_type
                .ok_or_else(ApiError::malformed)
                .map_err(unclaim)?;
            Some((path, content_type.to_owned()))
        }
    };
    let json = operation
        .as_ref()
        .is_none_or(|(_, content_type)| form::is_json(content_type));
    let raw_body = read_body(request).await.map_err(unclaim)?;
    // Only escaped strings need the deserializer's scratch buffer.
    let scratch = if json && raw_body.contains(&b'\\') {
        raw_body
            .len()
            .saturating_mul(3)
            .saturating_sub(HELD_REQUEST)
    } else {
        0
    };
    let reservation = miner.parse.reserve(scratch).await;
    let cost = match json {
        true => ParseCost::of(&raw_body).map_err(unclaim)?,
        false => ParseCost::default(),
    };
    drop(reservation);
    // A JSON text that begins with `{` is one object.
    if json && raw_body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(unclaim(ApiError::malformed()));
    }
    // Before any provider byte: the list has a price for this request. The
    // buyer pays for what he asked, whatever the seller adds.
    let mut asked = Asked::default();
    if let Some(sale) = &sale {
        let need = cost.need(raw_body.capacity(), ParseCost::default());
        if need > CORE_REQUEST {
            return Err(unclaim(ApiError::not_ready()));
        }
        let _reservation = miner.parse.reserve(need.saturating_sub(HELD_REQUEST)).await;
        let priced = match &operation {
            Some((_, content_type)) => sale.asked(content_type, &raw_body),
            None => serde_json::from_slice(&raw_body)
                .ok()
                .map(|body| sale.asked_of(&body)),
        };
        asked = priced
            .filter(|asked| sale.ordered(asked).is_some())
            .ok_or_else(|| unclaim(ApiError::malformed()))?;
    }
    let job = Job {
        miner,
        profile,
        session,
        model,
        reported,
        context,
        tool: Some(state.tool),
        stream: input.stream,
        cache_long_s: input.cache_long_s,
        sale,
        asked,
        probe_config: None,
        protected,
        operation,
    };
    let start = job
        .start(Input::Read(raw_body, cost), None)
        .map_err(unclaim)?;
    let (request_id, mut response) = match start {
        Start::Busy { request_id, error } => (request_id, error.into_response()),
        Start::Running(started) => {
            if let Some(call) = &job_protected {
                call.route.record(call.n, &started.request_id);
            }
            let response = match started.head.await.map_err(|_| ApiError::internal())? {
                Ok((status, content_type)) => {
                    let mut response = Response::new(Body::from_stream(started.body));
                    response.extensions_mut().insert(crate::key_mark::Streaming);
                    *response.status_mut() = status;
                    if let Some(content_type) = content_type {
                        response
                            .headers_mut()
                            .insert(header::CONTENT_TYPE, content_type);
                    }
                    response
                }
                Err(error) => error.into_response(),
            };
            (started.request_id, response)
        }
    };
    response.headers_mut().insert(
        "miner-request-id",
        header::HeaderValue::from_str(&request_id).map_err(|_| ApiError::internal())?,
    );
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndQuery {
    context: String,
}

/// `DELETE /v1/infer`: ends the seller program's running request of `context`
/// (section 10.6, step 11). Its receipt stays until section 10.7 releases it;
/// a request that has ended, or never ran, is left as it is.
pub(crate) async fn end_infer(
    State(state): State<ToolState>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    let input: EndQuery = query(&request)?;
    let context = decode_hex::<32>(&input.context).map_err(|_| ApiError::malformed())?;
    let records = state
        .miner
        .records
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for record in records.entries.values() {
        if record.context == context && record.tool.as_deref() == Some(state.tool.as_str()) {
            record.end.send_replace(true);
        }
    }
    Ok(Json(json!({})))
}

/// Returns once the request is to end (section 10.6, step 11): its seller
/// program ended it, or its receipt is kept no longer.
async fn ended(end: &watch::Receiver<bool>) {
    let _ = end.clone().wait_for(|ended| *ended).await;
}

/// The price list of the request's deal in hex and its text in Base64 (section 10.6), by which the
/// answer is counted.
fn sold(headers: &header::HeaderMap) -> Result<Option<Arc<Sale>>, ApiError> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let (rates, text) = match (headers.get("tee-rates"), headers.get("tee-offer-text")) {
        (None, None) => return Ok(None),
        (Some(rates), Some(text)) => (rates, text),
        _ => return Err(ApiError::malformed()),
    };
    let rates = hex::decode(rates).map_err(|_| ApiError::malformed())?;
    let text = STANDARD.decode(text).map_err(|_| ApiError::malformed())?;
    let sale = Sale::read(&rates, &text).ok_or_else(ApiError::malformed)?;
    Ok(Some(Arc::new(sale)))
}

/// Section 10.1: the seller uses this snapshot to reserve recovery slots
/// before sending a claim on the same socket.
pub(crate) fn probe_again(miner: &Miner) -> Value {
    miner.status()
}

/// Section 9.1: a group that has not ended is not `ok` and has no end time.
fn pending() -> Value {
    json!({"request_id":null, "ok":false, "paid":false, "first_token_ms":0, "tokens_per_s":null, "at":null})
}

fn failed(request_id: String, paid: bool) -> Value {
    json!({"request_id":request_id, "ok":false, "paid":paid, "first_token_ms":0, "tokens_per_s":null, "at":now()})
}

/// Section 10.9: answer the existing live P8 claim immediately. A repeat
/// observes the same group, including across credential replacement.
pub(crate) fn probe_claim(
    miner: &Arc<Miner>,
    provider: &str,
    model: &str,
    id: u64,
    total: usize,
    slots: usize,
) -> Value {
    let Some(profile) = miner.profile(provider) else {
        return json!({"id":id, "done":true, "ok":false});
    };
    end_silent_group(miner, &profile, model, id);
    claim_step(miner, &profile, model, id, total, slots)
        .unwrap_or_else(|| json!({"id":id, "done":false, "ok":false}))
}

/// Section 10.9: a new claim `id` for the pair ends its running group when no
/// member has an answer yet, so a silent provider does not keep a recovered
/// pair from its next probe.
fn end_silent_group(miner: &Miner, profile: &RuntimeProfile, model: &str, id: u64) {
    let members = {
        let probes = profile.probe.lock().unwrap_or_else(|e| e.into_inner());
        match probes.claims.get(model) {
            Some((claimed, None)) if *claimed != id => probes.members.get(model).cloned(),
            _ => None,
        }
    };
    let records = miner.records.lock().unwrap_or_else(|e| e.into_inner());
    let members: Vec<_> = members
        .iter()
        .flatten()
        .filter_map(|member| records.entries.get(member))
        .collect();
    if members.iter().all(|member| !member.answered) {
        for member in members {
            member.end.send_replace(true);
        }
    }
}

/// Section 10.9: one look at the claim `id`: its answer once done or deferred, `None` while its
/// group runs (it starts the group when the claim is new and the group may run).
fn claim_step(
    miner: &Arc<Miner>,
    profile: &Arc<RuntimeProfile>,
    model: &str,
    id: u64,
    total: usize,
    slots: usize,
) -> Option<Value> {
    let deferred = json!({"id":id, "done":true, "ok":false});
    let session = profile.session.read().unwrap_or_else(|e| e.into_inner());
    let mut probes = profile.probe.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((claimed, outcome)) = probes.claims.get(model) {
        if *claimed == id {
            // M P3: the provider no longer has the model.
            let gone = probes.gone.contains(model);
            return outcome.map(|ok| match gone {
                true => json!({"id":id, "done":true, "ok":ok, "gone":true}),
                false => json!({"id":id, "done":true, "ok":ok}),
            });
        }
        if outcome.is_none() {
            return Some(deferred);
        }
    }
    let Some(session) = session.as_ref().filter(|_| profile.current()).cloned() else {
        return Some(deferred);
    };
    let Some((config, rates)) = miner.probe_config(&profile.profile.id, model) else {
        return Some(deferred);
    };
    if profile.model_entry(model).is_none() {
        return Some(deferred);
    }
    let limit = profile.limit.load(Ordering::SeqCst);
    let ordinary = limit.saturating_sub(profile.slots.available_permits());
    let latest = &probes.latest[model];
    // T 10.9: even a wider claim for an unqualified pair is one ordinary
    // recovery probe. It does not test the provider's concurrency.
    let trial = latest["ok"] == true && total > limit;
    // A trial is judged by the pair's probe that ran alone at its provider;
    // a pair without one runs it first, once the provider is idle.
    let baseline = probes.alone.get(model).filter(|_| trial).cloned();
    let higher = baseline.is_some();
    let (ordinary, total) = if latest["ok"] != true {
        (0, total.min(1))
    } else if trial {
        (ordinary, if higher { total } else { 1 })
    } else {
        let total = total.min(limit.max(1));
        (ordinary.min(total.saturating_sub(1)), total)
    };
    let additional = slots.min(total.saturating_sub(ordinary));
    let admitted = profile.admitted.load(Ordering::SeqCst);
    let Ok(group) = profile.probe_lock.clone().try_lock_owned() else {
        return Some(deferred);
    };
    if additional == 0
        || higher && ordinary + additional <= limit
        || miner.slots.available_permits() < additional
        || !trial && profile.slots.available_permits() < additional
    {
        return Some(deferred);
    }
    // Do not create a public model entry until an actual member is admitted.
    let previous = probes.latest[model].clone();
    probes.running.insert(model.to_owned());
    probes.invalidated.remove(model);
    probes.claims.insert(model.to_owned(), (id, None));
    // The text of a price list names what is sold: the probe asks for it and is counted by the list.
    let listed = rates.text.is_some().then(|| rates.sale(u32::MAX, None));
    let sold = listed.flatten().map(|sale| (Arc::new(sale), rates.probe));
    let first = match &sold {
        Some((sale, _)) if sale.sells(None) => None,
        Some((sale, _)) => sale.text.op.first().cloned(),
        None => probes.operation.get(model).cloned(),
    };
    // A pair that never passed is asked for each operation until its provider takes one.
    let asks = sold.is_none() && profile.plugin.operations();
    let mut others = match asks && !probes.passed.contains(model) {
        true => probe_tasks::OPERATIONS
            .iter()
            .map(|path| Some((*path).to_owned()))
            .chain([None])
            .filter(|other| *other != first)
            .collect(),
        false => Vec::new(),
    }
    .into_iter();
    let (miner, profile, model) = (miner.clone(), profile.clone(), model.to_owned());
    tokio::spawn(async move {
        let mut operation = first;
        let mut gone = true;
        let mut group = Some(group);
        loop {
            let next = others.next();
            let ended = probe_group(
                miner.clone(),
                profile.clone(),
                model.clone(),
                session.clone(),
                (config, limit, ordinary, additional),
                (admitted, trial, baseline.clone(), previous.clone()),
                (operation, next.is_some(), &mut gone),
                sold.as_ref(),
                &mut group,
            )
            .await;
            match next {
                Some(next) if !ended => operation = next,
                _ => return,
            }
        }
    });
    None
}

/// Section 10.9: qualify only after every admitted member and the required
/// overlap succeed. Keep the claim through completion and receipt publication.
/// False when the provider does not take this operation and `more` are to be asked for: the
/// claim goes on.
#[allow(clippy::too_many_arguments)]
async fn probe_group(
    miner: Arc<Miner>,
    profile: Arc<RuntimeProfile>,
    canonical: String,
    session: Arc<Session>,
    (config, limit, ordinary, additional): (u64, usize, usize, usize),
    (admitted, trial, baseline, previous): (u64, bool, Option<Alone>, Value),
    (operation, more, all_gone): (Option<String>, bool, &mut bool),
    sold: Option<&probe_tasks::Sold>,
    group_lock: &mut Option<tokio::sync::OwnedMutexGuard<()>>,
) -> bool {
    let higher = baseline.is_some();
    let mut alone = None;
    let later = !previous.is_null();
    let mut group = Vec::new();
    let learned = profile.learned(&canonical);
    if let Some((model, reported)) = profile
        .model_entry(&canonical)
        .filter(|_| miner.probe_config_current(config))
    {
        let retired = miner.retired.read().unwrap_or_else(|e| e.into_inner());
        let mut records = miner.records.lock().unwrap_or_else(|e| e.into_inner());
        // All members fit before any is admitted. Ordinary admissions take
        // the same lock for slot and receipt reservations.
        if !*retired
            && !records.frozen
            && miner.slots.available_permits() >= additional
            && (higher || profile.slots.available_permits() >= additional)
            && records.room(
                miner.budgets.receipts.saturating_sub(additional - 1),
                miner.budgets.receipt_bytes,
                additional * RECEIPT_ENVELOPE_BYTES,
            )
        {
            *profile.alongside.lock().unwrap_or_else(|e| e.into_inner()) =
                Some((admitted, Vec::new()));
            alone = (additional == 1 && profile.slots.available_permits() == limit)
                .then(|| profile.admitted.load(Ordering::SeqCst));
            for _ in 0..additional {
                // A group that is measured against the pair's probe alone repeats its
                // task: an answer to another one may be shorter or come faster.
                let task = match &baseline {
                    Some((task, _)) => task.clone(),
                    None => miner.probe_tasks.next(operation.as_deref()),
                };
                let (input, called) = match &operation {
                    None => {
                        let limit = learned.limit.max(task.limit);
                        let mut body = profile.plugin.probe_body(task.messages.clone(), limit);
                        if let (Some(body), Some((_, members))) = (body.as_object_mut(), sold) {
                            body.extend(members.clone());
                        }
                        (Input::Probe(body, trial), None)
                    }
                    Some(path) => {
                        let (content_type, body) = task.body(&model.provider_model, sold);
                        let called = Some((path.clone(), content_type.to_owned()));
                        (Input::Task(body, trial), called)
                    }
                };

                let job = Job {
                    miner: miner.clone(),
                    profile: profile.clone(),
                    session: session.clone(),
                    model: model.clone(),
                    reported: reported.clone(),
                    context: [0; 32],
                    tool: None,
                    stream: true,
                    cache_long_s: 0,
                    sale: sold.map(|(sale, _)| sale.clone()),
                    asked: Asked::default(),
                    probe_config: Some(config),
                    protected: None,
                    operation: called,
                };
                match job.start(input, Some(&mut records)) {
                    Ok(Start::Running(Started {
                        request_id,
                        head,
                        body,
                        task: running,
                    })) => {
                        // No seller reads a probe.
                        drop((head, body));
                        group.push((request_id, task, running));
                    }
                    Err(_) | Ok(Start::Busy { .. }) => break,
                }
            }
        }
    }
    // Publish the representative of the admitted group, not the claim ID.
    // Deferral before any admission leaves the previous public value intact.
    if let Some((first_id, ..)) = group.first() {
        let mut probes = profile.probe.lock().unwrap_or_else(|e| e.into_inner());
        let mut entry = pending();
        entry["request_id"] = json!(first_id);
        probes.latest[canonical.as_str()] = entry;
        let members = group.iter().map(|(id, ..)| id.clone()).collect();
        probes.members.insert(canonical.clone(), members);
    }
    let admitted_all = group.len() == additional;
    // An admitted member that ended without a certified answer is a failure
    // of the provider; an unfinished overlap or a partial admission is not.
    let mut failure_class = None;
    let mut member_failed = false;
    let mut unanswered = false;
    // M §2 "failure": of the provider's own refusals, `404` and `410` are about
    // its endpoint and model; `400` and `422` are about the request.
    let mut members = Vec::new();
    let mut intervals = Vec::new();
    let mut first = None;
    let mut parameter = None;
    let mut paid = false;
    let mut gone = admitted_all;
    let mut refused = admitted_all;
    let mut speed = (0, 0);
    let mut asked = None;
    for (request_id, task, running) in group {
        let finished = running.await.ok();
        gone &= finished
            .as_ref()
            .is_some_and(|f| matches!(f.certificate.code, 404 | 410));
        refused &= finished
            .as_ref()
            .is_some_and(|result| matches!(result.certificate.code, 400 | 404 | 405 | 415 | 422));
        if let Some(finished) = &finished {
            paid |= finished.paid;
            speed.0 += finished.usage.1.unwrap_or(0);
            speed.1 += u64::from(finished.certificate.generation_ms);
            report(&miner, &profile, &canonical, &task, finished);
        }
        asked.get_or_insert(task);
        if !finished.as_ref().is_some_and(|finished| finished.certified) {
            member_failed = true;
            failure_class.get_or_insert(failure_class_of(finished.as_ref()));
        }
        unanswered |= finished.as_ref().is_some_and(|f| f.unanswered);
        if let Some(interval) = finished
            .as_ref()
            .and_then(|finished| finished.upstream_interval)
        {
            intervals.push(interval);
        }
        if let Some(named) = finished.as_ref().and_then(|f| f.parameter.clone()) {
            parameter.get_or_insert(named);
        }
        if first.is_none() {
            first = Some((request_id.clone(), finished));
        }
        members.push(request_id);
    }
    if let (Some(task), true) = (asked.clone(), admitted_all) {
        let fit = Fit {
            miner: &miner,
            profile: &profile,
            canonical: &canonical,
            session: &session,
            config,
            task,
        };
        if !member_failed && !higher {
            fit.run(unanswered).await;
        }
    }
    *all_gone &= gone;
    if refused && more {
        // The claim goes on with the next operation; this try leaves nothing behind.
        profile
            .alongside
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        forget_probe_receipts(&miner, members);
        return false;
    }
    let gone = *all_gone;
    let ordinary_intervals = profile
        .alongside
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .map_or_else(Vec::new, |(_, intervals)| intervals);
    let demonstrated = demonstrated_overlap(&intervals, &ordinary_intervals);
    let overlap_ok = additional == 1 && ordinary == 0
        || intervals.len() == additional && demonstrated.is_some_and(|n| n >= ordinary);
    let level = ordinary + additional;
    let current = profile.session.read().unwrap_or_else(|e| e.into_inner());
    let mut probes = profile.probe.lock().unwrap_or_else(|e| e.into_inner());
    let same_route = profile.current()
        && current
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, &session));
    let retained = same_route && miner.probe_retained(&profile.profile.id, &canonical);
    let current = same_route && miner.probe_config_current(config);
    let invalidated = probes.invalidated.remove(&canonical);
    // The speed in tokens is a rule for text that comes as it is written.
    let fast = operation.is_some() || acceptable(speed, baseline.map(|(_, speed)| speed));
    let certified = admitted_all && !member_failed;
    let still_alone = alone == Some(profile.admitted.load(Ordering::SeqCst));
    if let Some(task) = asked.filter(|_| current && certified && still_alone && speed.1 > 0) {
        probes.alone.insert(canonical.clone(), (task, speed));
    }
    let passed = certified && fast;
    let ok = current && !invalidated && passed && overlap_ok && (!higher || level > limit);
    if current && gone && !members.is_empty() {
        probes.gone.insert(canonical.clone());
    } else {
        probes.gone.remove(&canonical);
    }
    if ok {
        if level > limit {
            profile.limit.store(level, Ordering::SeqCst);
            profile.slots.add_permits(level - limit);
        }
        probes.credential_refused = false;
        probes.qualified.insert(canonical.clone());
        probes.passed.insert(canonical.clone());
        match &operation {
            Some(path) => probes.operation.insert(canonical.clone(), path.clone()),
            None => probes.operation.remove(&canonical),
        };
        // The one probe that follows a slow group says nothing of the level.
        if level >= limit {
            probes.step = 0;
        }
    } else if retained && (!current || !higher || invalidated) && !members.is_empty() {
        probes.qualified.remove(&canonical);
    }
    // Section 10.9: a group at the existing level whose provider failed,
    // or whose speed is not acceptable, or whose admitted and certified
    // members never overlapped one another, leaves that level
    // undemonstrated; retain one less, or after a group that is only slow
    // what its speed supports, and retry at the next trigger. A busy
    // or unfinished overlap alone proves no upstream failure. Running work
    // keeps its permits, so only free ones are taken.
    let serial =
        admitted_all && additional > 1 && intervals.len() == additional && demonstrated.is_none();
    if (member_failed || !fast || invalidated || serial)
        && current
        && !higher
        && !members.is_empty()
        && level > 1
        && level <= limit
    {
        let mut left = level - 1;
        if certified && !fast {
            probes.step = probes.step.saturating_mul(2).max(1);
            left = supported(level, speed, probes.step);
        }
        let removed = profile.slots.forget_permits(limit - left);
        profile.limit.store(limit - removed, Ordering::SeqCst);
    }
    probes.running.remove(&canonical);
    probes.members.remove(&canonical);
    let released = if !retained {
        if let Some(latest) = probes.latest.as_object_mut() {
            latest.remove(&canonical);
        }
        members
    } else if let Some((request_id, finished)) = first {
        probes.latest[canonical.as_str()] = match finished {
            Some(finished) => {
                let certificate = &finished.certificate;
                let speed = (finished.certified && certificate.generation_ms > 0).then(|| {
                    1000.0 * finished.usage.1.unwrap_or(0) as f64
                        / f64::from(certificate.generation_ms)
                });
                json!({"request_id":request_id, "ok":ok, "paid":paid, "first_token_ms":certificate.first_token_ms,
                    "tokens_per_s":speed, "at":finished.finished_at})
            }
            None => failed(request_id, paid),
        };
        if profile.learned(&canonical).open {
            probes.latest[canonical.as_str()]["context_open"] = json!(true);
        }
        if let Some(parameter) = parameter {
            probes.latest[canonical.as_str()]["parameter"] = json!(parameter);
        }
        if let Some(class) = failure_class {
            probes.latest[canonical.as_str()]["failure"] = json!(class);
        }
        if let Some(path) = &operation {
            probes.latest[canonical.as_str()]["operation"] = json!(path);
        }
        probes
            .kept
            .insert(canonical.clone(), members)
            .unwrap_or_default()
    } else {
        // A zero-admission deferral is not a new group. In particular it
        // must never republish a prior pass invalidated during preflight.
        if previous.is_null() || invalidated || !current {
            if let Some(latest) = probes.latest.as_object_mut() {
                latest.remove(&canonical);
                if latest.is_empty() {
                    probes.latest = Value::Null;
                }
            }
        } else {
            probes.latest[canonical.as_str()] = previous;
        }
        Vec::new()
    };
    forget_probe_receipts(&miner, released);
    // Section 11.3: these refusals can mean an account without money.
    if retained && failure_class.is_some_and(may_be_the_account) {
        let (profile, session) = (profile.clone(), session.clone());
        let task = tokio::spawn(async move { profile.name_account(&session).await });
        let unanswered = probes.asking.insert(canonical.clone(), task.abort_handle());
        if let Some(unanswered) = unanswered {
            unanswered.abort();
        }
    }
    if later && retained {
        let task = tokio::spawn(read_lengths_again(profile.clone(), session.clone()));
        if let Some(unanswered) = probes.rereading.replace(task.abort_handle()) {
            unanswered.abort();
        }
    }
    // The next claim may come as soon as this one reads as done, so the group ends first.
    group_lock.take();
    probes.claims.get_mut(&canonical).expect("held claim").1 = Some(ok);
    true
}

/// The reason of a probe without a certified answer (section 9.1).
fn failure_class_of(finished: Option<&Finished>) -> SaleBlock {
    match finished.map(|finished| finished.certificate.code) {
        Some(401 | 403) => SaleBlock::ProbeAuth,
        Some(402) => SaleBlock::ProbeQuota,
        Some(429) => SaleBlock::Probe429,
        Some(400..=499) => SaleBlock::Probe4xx,
        Some(500..=599) => SaleBlock::Probe5xx,
        // The provider finished its answer, but it cannot be certified.
        Some(200) if finished.is_some_and(|f| f.usage.0.is_some() && f.usage.1.is_some()) => {
            SaleBlock::ProbeModel
        }
        Some(200) => SaleBlock::ProbeUsage,
        _ => SaleBlock::Failed,
    }
}

/// Whether an account or a key without money can be the cause of `class`.
pub(crate) fn may_be_the_account(class: SaleBlock) -> bool {
    use SaleBlock::{Probe429, ProbeAuth, ProbeQuota};
    matches!(class, ProbeAuth | ProbeQuota | Probe429)
}

/// Section 10.9: the task module gets each ended probe.
fn report(
    miner: &Miner,
    profile: &RuntimeProfile,
    canonical: &str,
    task: &Task,
    finished: &Finished,
) {
    miner.probe_tasks.finished(FinishedProbe {
        task: task.id.clone(),
        provider: profile.profile.id.clone(),
        model: canonical.to_owned(),
        input_tokens: finished.usage.0,
        output_tokens: finished.usage.1,
        first_token_ms: finished.certificate.first_token_ms,
        duration_ms: finished.certificate.generation_ms,
        code: finished.certificate.code,
        certified: finished.certified,
    });
}

/// The receipt of a single probe: dropping it ends the request, if it still
/// runs, and its receipt.
struct Kept<'a>(&'a Miner, String);

impl Drop for Kept<'_> {
    fn drop(&mut self) {
        let mut records = self.0.records.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(record) = records.remove(&self.1) {
            record.end.send_replace(true);
        }
    }
}

/// How the provider took a request with a given output limit.
enum Taken {
    Accepted { unanswered: bool },
    Refused,
}

/// Section 10.9: the single requests after the members of a group, with the
/// task of the first one, in the place that its claim holds.
struct Fit<'a> {
    miner: &'a Arc<Miner>,
    profile: &'a Arc<RuntimeProfile>,
    canonical: &'a str,
    session: &'a Arc<Session>,
    config: u64,
    task: Task,
}

impl Fit<'_> {
    /// An answer that leaves a question open gives no context length: what was
    /// found before stays, and the next group goes on from there.
    async fn run(&self, unanswered: bool) {
        let mut limit = self.learned().limit.max(self.task.limit);
        self.learn(|learned| learned.accepted = learned.accepted.max(limit));
        let grown = self.grow(&mut limit, unanswered).await;
        let named = {
            let models = self
                .profile
                .models
                .read()
                .unwrap_or_else(|e| e.into_inner());
            models
                .get(self.canonical)
                .is_some_and(|model| model.context_length.is_some())
        };
        if named || !self.profile.granted {
            return self.learn(|learned| learned.open = false);
        }
        let bound = self
            .miner
            .offers_length(&self.profile.profile.id, self.canonical);
        let previous = self.learned();
        let found = match grown {
            Some(()) if !bound && (previous.open || previous.length.is_some()) => {
                self.search(limit).await
            }
            _ => None,
        };
        self.learn(|learned| {
            if !learned.unlimited {
                learned.length = match found {
                    Some(()) => Some(learned.accepted),
                    // An earlier length stays unless it is refused now.
                    None => learned
                        .length
                        .filter(|length| learned.refused.is_none_or(|refused| *length < refused)),
                };
            }
            learned.open = learned.length.is_none() && !learned.unlimited;
        });
    }

    /// Doubles the output limit until a visible answer ends by itself or the
    /// provider refuses the limit; `None` when an answer leaves this open.
    async fn grow(&self, limit: &mut u32, mut unanswered: bool) -> Option<()> {
        while unanswered {
            let refused = self.learned().refused;
            let Some(next) = limit
                .checked_mul(2)
                .filter(|next| refused.is_none_or(|refused| *next < refused))
            else {
                break;
            };
            match self.ask(next, false).await? {
                Taken::Accepted { unanswered: still } => {
                    self.learn(|learned| {
                        learned.limit = next;
                        learned.accepted = learned.accepted.max(next);
                    });
                    (*limit, unanswered) = (next, still);
                }
                Taken::Refused => {
                    self.learn(|learned| {
                        (learned.accepted, learned.refused) = (*limit, Some(next))
                    });
                    break;
                }
            }
        }
        Some(())
    }

    /// Finds the largest output limit that the provider accepts, from
    /// `limit`, which it accepted now; `None` when an answer leaves it open.
    async fn search(&self, limit: u32) -> Option<()> {
        let Learned {
            accepted, refused, ..
        } = self.learned();
        if refused.is_some() && refused == accepted.checked_add(1) {
            // Whether the length that an earlier group found still holds.
            let above = accepted + 1;
            match self.ask(accepted, true).await? {
                Taken::Refused => self.learn(|learned| {
                    (learned.accepted, learned.refused) = (limit, Some(accepted));
                }),
                Taken::Accepted { .. } => match self.ask(above, true).await? {
                    Taken::Refused => return Some(()),
                    Taken::Accepted { .. } => self.learn(|learned| {
                        (learned.accepted, learned.refused) = (above, None);
                    }),
                },
            }
        }
        loop {
            let learned = self.learned();
            let next = match learned.refused {
                _ if learned.unlimited => return Some(()),
                Some(refused) if refused <= learned.accepted.saturating_add(1) => return Some(()),
                Some(refused) => learned.accepted + (refused - learned.accepted) / 2,
                None => match learned.accepted.checked_mul(2) {
                    Some(next) => next,
                    None => {
                        self.learn(|learned| learned.unlimited = true);
                        continue;
                    }
                },
            };
            match self.ask(next, true).await? {
                Taken::Accepted { .. } => self.learn(|learned| learned.accepted = next),
                Taken::Refused => self.learn(|learned| learned.refused = Some(next)),
            }
        }
    }

    fn learned(&self) -> Learned {
        self.profile.learned(self.canonical)
    }

    fn learn(&self, change: impl FnOnce(&mut Learned)) {
        let mut learned = self
            .profile
            .learned
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        change(learned.entry(self.canonical.to_owned()).or_default());
    }

    /// Whether the provider takes the output limit `limit`; `None` without a
    /// clear answer.
    async fn ask(&self, limit: u32, head_only: bool) -> Option<Taken> {
        let (_receipt, status, finished) = self.one(limit, head_only).await?;
        match (status, finished) {
            (Some(200), _) if head_only => Some(Taken::Accepted { unanswered: false }),
            (Some(200), Some(finished)) if finished.certified => Some(Taken::Accepted {
                unanswered: finished.unanswered,
            }),
            (Some(400 | 413 | 422), _) => Some(Taken::Refused),
            _ => None,
        }
    }

    /// One probe: its receipt, the provider's status, if it answered, and its
    /// end. With `head_only` an accepted request ends at its response head.
    /// `None` without a free place: the next group goes on.
    async fn one(
        &self,
        limit: u32,
        head_only: bool,
    ) -> Option<(Kept<'_>, Option<u16>, Option<Finished>)> {
        let (model, reported) = self.profile.model_entry(self.canonical)?;
        let job = Job {
            miner: self.miner.clone(),
            profile: self.profile.clone(),
            session: self.session.clone(),
            model,
            reported,
            context: [0; 32],
            tool: None,
            stream: true,
            cache_long_s: 0,
            operation: None,
            sale: None,
            asked: Asked::default(),
            probe_config: Some(self.config),
            protected: None,
        };
        let plugin = &self.profile.plugin;
        let body = plugin.probe_body(self.task.messages.clone(), limit);
        let Ok(Start::Running(started)) = job.start(Input::Probe(body, false), None) else {
            return None;
        };
        let receipt = Kept(self.miner, started.request_id);
        drop(started.body);
        // A new claim ends this request when the provider stays silent.
        self.profile
            .probe
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .members
            .insert(self.canonical.to_owned(), vec![receipt.1.clone()]);
        let status = match started.head.await {
            Ok(Ok((status, _))) => Some(status.as_u16()),
            _ => None,
        };
        if head_only && status == Some(200) {
            let records = self.miner.records.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(record) = records.entries.get(&receipt.1) {
                record.end.send_replace(true);
            }
        }
        let finished = started.task.await.ok();
        if let Some(finished) = &finished {
            report(
                self.miner,
                self.profile,
                self.canonical,
                &self.task,
                finished,
            );
        }
        Some((receipt, status, finished))
    }
}

/// Section 10.9: after a later group of a pair, the provider's metadata is read
/// again, so a changed context length reaches the next offers. A length that
/// the provider no longer names, or an unread answer, changes nothing.
async fn read_lengths_again(profile: Arc<RuntimeProfile>, session: Arc<Session>) {
    let lengths = profile
        .plugin
        .context_lengths(&profile.net, &profile.profile, &session)
        .await;
    let mut models = profile.models.write().unwrap_or_else(|e| e.into_inner());
    for (id, length) in lengths.into_iter().flatten() {
        if let (Some(model), Some(length)) = (models.get_mut(&id), length) {
            model.context_length = Some(length);
        }
    }
}

/// Section 10.9: whether a group's speed, the sums of its members'
/// `output_tokens` and `generation_ms`, is acceptable. `alone` is the pair's
/// probe that ran alone, for a group that raises the level: half of its speed
/// is enough. Without a measured time there is no speed (section 12.3).
fn acceptable(group: (u64, u64), alone: Option<(u64, u64)>) -> bool {
    let reaches = |(tokens, ms): (u64, u64)| {
        u128::from(group.0) * u128::from(ms) >= u128::from(tokens) * u128::from(group.1)
    };
    group.1 > 0
        && reaches(PROBE_SPEED)
        && alone.is_none_or(|(tokens, ms)| reaches((tokens, 2 * ms)))
}

/// Section 10.9: the level to try after a slow group of `level` members: what the same total speed
/// gives at the acceptable speed of each, and at least `step` less. The step is 1, 2, 4 and so on
/// for the slow groups since the latest pass: a provider that is slow at every level gets one probe
/// after few groups, and one that misses by little twice loses little.
fn supported(level: usize, (tokens, ms): (u64, u64), step: usize) -> usize {
    let total = level as u128 * u128::from(tokens) * u128::from(PROBE_SPEED.1);
    let measured = total.checked_div(u128::from(ms) * u128::from(PROBE_SPEED.0));
    let most = level.saturating_sub(step);
    measured.map_or(most, |n| most.min(n as usize)).max(1)
}

#[cfg(test)]
#[test]
fn t13_slow_groups_reach_the_supported_level_or_one_probe_in_few_steps() {
    // 9 and 9.5 tokens per second at the whole level.
    assert_eq!(supported(8192, (9, 1000), 1), 7372);
    assert_eq!(supported(64, (95, 10_000), 1), 60);
    // At least one less, never less than one; without a measured time one less.
    assert_eq!(supported(5, (9999, 1_000_000), 1), 4);
    assert_eq!(supported(2, (1, 1000), 1), 1);
    assert_eq!(supported(8, (200, 0), 1), 7);
    // Half of the speed, then a group that misses by little: two less, not one probe.
    assert_eq!(supported(8192, (5, 1000), 1), 4096);
    assert_eq!(supported(4096, (9999, 1_000_000), 2), 4094);
    // 9.9 tokens per second at every level: 13 groups from 8192, not 8191.
    let (mut level, mut step, mut groups) = (8192, 1, 0);
    while level > 1 {
        level = supported(level, (99, 10_000), step);
        (step, groups) = (2 * step, groups + 1);
    }
    assert_eq!(groups, 13);
}

#[cfg(test)]
#[test]
fn t13_a_probe_speed_is_acceptable_at_exactly_10_and_at_exactly_half() {
    // One probe of 200 tokens in 20 s is exactly 10 tokens per second.
    assert!(acceptable((200, 20_000), None));
    assert!(!acceptable((200, 20_001), None));
    assert!(!acceptable((199, 20_000), None));
    // The probe alone gave 50 tokens per second; two members share 25.
    let alone = Some((200, 4_000));
    assert!(acceptable((400, 16_000), alone));
    assert!(!acceptable((400, 16_001), alone));
    assert!(!acceptable((399, 16_000), alone));
    // Half of a slow probe is never less than the minimum of 10.
    assert!(!acceptable((400, 40_001), Some((200, 20_000))));
    // No time was measured, so there is no speed.
    assert!(!acceptable((200, 0), None));
}

/// Maximum simultaneous successful ordinary intervals within the common
/// nonempty upstream interval of all additional probe members.
/// Touching endpoints do not demonstrate concurrency.
fn demonstrated_overlap(
    probes: &[(Instant, Instant)],
    ordinary: &[(Instant, Instant)],
) -> Option<usize> {
    let start = probes.iter().map(|(start, _)| *start).max()?;
    let end = probes.iter().map(|(_, end)| *end).min()?;
    if start >= end {
        return None;
    }
    std::iter::once(start)
        .chain(ordinary.iter().map(|(start, _)| *start))
        .filter(|at| *at >= start && *at < end)
        .map(|at| ordinary.iter().filter(|(a, b)| *a <= at && at < *b).count())
        .max()
}

#[cfg(test)]
#[test]
fn t10_9_serial_success_is_not_concurrency() {
    let t = Instant::now();
    let at = |n| t + Duration::from_millis(n);
    assert_eq!(
        demonstrated_overlap(&[(at(0), at(1)), (at(1), at(2))], &[]),
        None
    );
    assert_eq!(
        demonstrated_overlap(&[(at(0), at(3)), (at(1), at(4))], &[(at(2), at(3))]),
        Some(1)
    );
    assert_eq!(
        demonstrated_overlap(&[(at(0), at(3)), (at(1), at(4))], &[(at(3), at(4))]),
        Some(0)
    );
}

/// Section 10.7: a probe member receipt is kept until the next group of its
/// (provider, model) ends or the pair is removed.
pub(crate) fn forget_probe_receipts(miner: &Miner, request_ids: Vec<String>) {
    let mut records = miner.records.lock().unwrap_or_else(|e| e.into_inner());
    for request_id in request_ids {
        records.remove(&request_id);
    }
}

/// Section 4: whether `reported` is the version of the model `id` that the
/// provider names by its date, `<id>-YYYY-MM-DD` or `<id>-YYYYMMDD`.
fn dated(id: &str, reported: &str) -> bool {
    let Some(date) = reported
        .strip_prefix(id)
        .and_then(|rest| rest.strip_prefix('-'))
    else {
        return false;
    };
    let digits = |text: &str| text.bytes().all(|byte| byte.is_ascii_digit());
    match *date.split('-').collect::<Vec<_>>() {
        [day] => day.len() == 8 && digits(day),
        [year, month, day] => {
            [year.len(), month.len(), day.len()] == [4, 2, 2]
                && [year, month, day].into_iter().all(digits)
        }
        _ => false,
    }
}

/// Market section 2, "failure", as C1 reads a certificate: status 5, or status 4 with a 5xx `code`
/// or a setup error of the seller's provider access.
fn failure(certificate: &Tmu5) -> bool {
    const SETUP: [u16; 11] = [401, 402, 404, 405, 408, 410, 421, 423, 424, 426, 498];
    let code = certificate.code;
    certificate.status == 5
        || (certificate.status == 4 && (code / 100 == 5 || SETUP.contains(&code)))
}

/// X6: the complete receipt package of a concluded protected request, or
/// `None` for incomplete evidence: no passed request, or a package that the
/// route does not complete.
fn protected_package(
    miner: &Miner,
    call: &ProtectedCall,
    envelope: &Envelope,
    passed: Option<[u8; 32]>,
    response_sha256: Option<String>,
    outcome: Option<&Outcome>,
) -> Option<Vec<u8>> {
    let native_receipt = serde_json::to_vec(envelope).ok()?;
    let response_sha256 = match response_sha256 {
        Some(text) => Some(decode_hex::<32>(&text).ok()?),
        None => None,
    };
    let observed = qualified::Observed {
        n: call.n,
        native_receipt: &native_receipt,
        request_sha256: passed?,
        response_sha256,
        provider_receipt: outcome.and_then(|outcome| outcome.provider_receipt.as_deref()),
    };
    call.route
        .package(&observed, &|digest| miner.keys.sign_digest(digest))
}

/// A request after step 1 of section 10.6, from a seller tool or a probe.
/// X6: the protected request of a `/v1/infer` with the private headers.
struct ProtectedCall {
    route: Arc<ProtectedRoute>,
    n: u64,
}

/// X6: the `Tee-Qualification` and `Tee-Native-Request` headers of the
/// measured seller: both or none; there is no `Tee-Admission` header. The retained
/// qualification of this tool, its model, and the M G1 context of its deal
/// and `n` must match, and `n` is claimed once; otherwise the request is
/// refused before any private byte.
fn protected_call(
    miner: &Miner,
    tool: &str,
    request: &Request<Body>,
    model: &str,
    context: &[u8; 32],
) -> Result<Option<ProtectedCall>, ApiError> {
    let header = |name| {
        let mut values = request.headers().get_all(name).iter();
        let value = values.next().map(|value| value.to_str());
        match (value, values.next()) {
            (None, _) => Ok(None),
            (Some(Ok(text)), None) => Ok(Some(text.to_owned())),
            _ => Err(ApiError::malformed()),
        }
    };
    let (qualification, n) = match (header("tee-qualification")?, header("tee-native-request")?) {
        (None, None) => return Ok(None),
        (Some(qualification), Some(n)) => (qualification, n),
        _ => return Err(ApiError::malformed()),
    };
    if qualification.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(ApiError::malformed());
    }
    let hash = decode_hex::<32>(&qualification).map_err(|_| ApiError::malformed())?;
    let number: u64 = n.parse().map_err(|_| ApiError::malformed())?;
    if number.to_string() != n {
        return Err(ApiError::malformed());
    }
    let mut protected = miner.protected.lock().unwrap_or_else(|e| e.into_inner());
    // X6: a route ends with its handle, on closure or generation change.
    protected.retain(|_, (_, route)| !route.ended());
    let route = protected
        .get(&hash)
        .filter(|(owner, _)| owner == tool)
        .map(|(_, route)| route.clone())
        .ok_or_else(ApiError::not_found)?;
    drop(protected);
    // P13: a protected request needs a current release and policy view.
    miner.chain_now().ok_or_else(ApiError::not_ready)?;
    if route.qualification().model != model || !route.claim(number, context) {
        return Err(ApiError::malformed());
    }
    Ok(Some(ProtectedCall { route, n: number }))
}

struct Job {
    miner: Arc<Miner>,
    profile: Arc<RuntimeProfile>,
    session: Arc<Session>,
    model: ModelEntry,
    /// The pair's reported names when the request started (technical
    /// section 10.13: executed work keeps its terms).
    reported: Vec<String>,
    context: [u8; 32],
    /// The seller tool; `None` for a channel probe (section 10.9).
    tool: Option<String>,
    stream: bool,
    cache_long_s: u32,
    /// What the deal sells, by which the request is counted; none for a probe.
    sale: Option<Arc<Sale>>,
    /// What the request says about the lines of the sale.
    asked: Asked,
    /// A probe of a probe group, which may exceed the provider limit but
    /// not C_local (section 10.9).
    probe_config: Option<u64>,
    /// X6: a protected request goes only through its qualified route.
    protected: Option<ProtectedCall>,
    /// The path and the content type of an operation beside chat.
    operation: Option<(String, String)>,
}

type ResponseHead = Result<(StatusCode, Option<header::HeaderValue>), ApiError>;

/// The body of a request to start.
enum Input {
    /// A probe's body from its plugin.
    Probe(Value, bool),
    /// A probe's body for an operation beside chat.
    Task(Vec<u8>, bool),
    /// A seller's body as read, one JSON object, and what parsing it costs.
    Read(Vec<u8>, ParseCost),
}

/// The body that the plugin prepares.
enum Payload {
    Chat(Value),
    /// Of the job's operation, as it came.
    Raw(Vec<u8>),
}

/// Reads a request body into one buffer of its announced length. Section 17
/// sets no bound on this body; one that would not fit the core's
/// reservation gets the receipt-free `503 not_ready` (section 10.6,
/// "Actual CVM capacity").
async fn read_body(request: Request<Body>) -> Result<Vec<u8>, ApiError> {
    let announced = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    if announced > HELD_REQUEST {
        return Err(ApiError::not_ready());
    }
    let mut bytes = Vec::with_capacity(announced);
    let mut stream = request.into_body().into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| ApiError::malformed())?;
        if bytes.len() + chunk.len() > HELD_REQUEST {
            return Err(ApiError::not_ready());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// The heap bytes that parsing a JSON text into a `Value` and serializing
/// it again can hold, counted from the text without building it
/// (section 10.6, "Actual CVM capacity").
#[derive(Clone, Copy, Default)]
pub(crate) struct ParseCost {
    /// The text's length.
    length: usize,
    /// The tree's strings, arrays and objects.
    tree: usize,
    /// The longest string decoded through the parser's scratch buffer.
    scratch: usize,
    /// The numbers, each written in at most `NUMBER` bytes.
    numbers: usize,
    /// The last string is `RAW_VALUE`.
    raw: bool,
}

/// serde_json reads an object whose first key is this one as the JSON text in
/// that member's string, whose parse the count would not see.
const RAW_VALUE: &str = "$serde_json::private::RawValue";

/// The longest text of a JSON number that serde_json writes.
const NUMBER: usize = 32;
/// The bytes of an object with its first entry and of each further entry: at
/// least the B-tree node of the standard library (11 entries and 12 edges)
/// or the index map entries and table, which serde_json builds.
const OBJECT: usize = 1024;
const ENTRY: usize = 256;

impl ParseCost {
    /// The cost of a JSON text; `malformed` for a text that is not JSON.
    pub(crate) fn of(bytes: &[u8]) -> Result<Self, ApiError> {
        let mut cost = ParseCost {
            length: bytes.len(),
            ..ParseCost::default()
        };
        let mut deserializer = serde_json::Deserializer::from_slice(bytes);
        serde::de::DeserializeSeed::deserialize(Count(&mut cost), &mut deserializer)
            .and_then(|()| deserializer.end())
            .map_err(|_| ApiError::malformed())?;
        Ok(cost)
    }

    /// The most bytes that a body of this cost, read into a buffer of `held`
    /// bytes, holds at once: while parsing, the buffer, the tree and the
    /// scratch buffer; then, the buffer released, the tree with the merged
    /// `overrides` and the provider request serialized from it. A buffer
    /// grown by doubling holds, while it moves, its old and new allocations:
    /// at most three times its length.
    pub(crate) fn need(&self, held: usize, overrides: ParseCost) -> usize {
        let scratch = match self.scratch {
            0 => 0,
            longest => longest.saturating_mul(3).max(8),
        };
        let parse = held.saturating_add(self.tree).saturating_add(scratch);
        let written = self
            .length
            .saturating_add(self.numbers.saturating_mul(NUMBER))
            .saturating_add(overrides.length)
            .saturating_add(overrides.numbers.saturating_mul(NUMBER));
        let send = self
            .tree
            .saturating_add(overrides.tree)
            .saturating_add(written.saturating_mul(3));
        parse.max(send)
    }
}

/// Counts one JSON value into a `ParseCost`.
struct Count<'a>(&'a mut ParseCost);

impl<'de> serde::de::DeserializeSeed<'de> for Count<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for Count<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        self.0.numbers += 1;
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        self.0.numbers += 1;
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        self.0.numbers += 1;
        Ok(())
    }
    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<(), E> {
        self.0.raw = v == RAW_VALUE;
        self.0.tree = self.0.tree.saturating_add(v.len());
        Ok(())
    }
    fn visit_str<E>(self, v: &str) -> Result<(), E> {
        self.0.raw = v == RAW_VALUE;
        self.0.scratch = self.0.scratch.max(v.len());
        self.0.tree = self.0.tree.saturating_add(v.len());
        Ok(())
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut count = 0usize;
        while seq.next_element_seed(Count(&mut *self.0))?.is_some() {
            count += 1;
        }
        // A vector grown by pushes: no buffer when empty, else a power of
        // two of at least four elements, with half of it while it moves.
        let capacity = match count {
            0 => 0,
            count => count.next_power_of_two().max(4) / 2 * 3,
        };
        self.0.tree = self
            .0
            .tree
            .saturating_add(capacity.saturating_mul(std::mem::size_of::<Value>()));
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut count = 0usize;
        while map.next_key_seed(Count(&mut *self.0))?.is_some() {
            if count == 0 && self.0.raw {
                return Err(serde::de::Error::custom("reserved key"));
            }
            map.next_value_seed(Count(&mut *self.0))?;
            count += 1;
        }
        if count > 0 {
            self.0.tree = self
                .0
                .tree
                .saturating_add(OBJECT)
                .saturating_add((count - 1).saturating_mul(ENTRY));
        }
        Ok(())
    }
}

enum Start {
    Busy { request_id: String, error: ApiError },
    Running(Started),
}

/// A running request: its id, the response head and body for the seller, and
/// the task that ends with the request's certificate.
struct Started {
    request_id: String,
    head: oneshot::Receiver<ResponseHead>,
    body: DeliveryStream,
    task: JoinHandle<Finished>,
}

/// The certificate of a finished request; `certified` for an invoice.
struct Finished {
    paid: bool,
    certified: bool,
    certificate: Tmu5,
    /// The input and output tokens that the provider stated.
    usage: (Option<u64>, Option<u64>),
    /// The output limit ended the answer before anything visible.
    unanswered: bool,
    /// The parameter that the provider's refusal named.
    parameter: Option<String>,
    finished_at: u64,
    upstream_interval: Option<(Instant, Instant)>,
}

impl Job {
    /// The certificate fields of this request (section 12.3).
    fn certificate(
        &self,
        status: u8,
        code: u16,
        usage: Counts,
        first_token_ms: u32,
        generation_ms: u32,
    ) -> Tmu5 {
        Tmu5 {
            miner_pubkey: self.miner.keys.sign_public,
            context: self.context,
            model_hash: Sha256::digest(self.model.canonical.as_bytes()).into(),
            first_token_ms,
            generation_ms,
            status,
            code,
            usage,
        }
    }

    fn new_receipt(&self, original: &[u8]) -> ([u8; 16], Receipt) {
        let mut random = [0u8; 16];
        OsRng.fill_bytes(&mut random);
        let receipt = Receipt {
            v: 1,
            r#type: "receipt",
            signer: hex::encode(self.miner.keys.sign_public),
            request_id: hex::encode(random),
            tool: self.tool.clone(),
            context: hex::encode(self.context),
            profile: self.profile.profile.id.clone(),
            model: self.model.canonical.clone(),
            model_reported: None,
            upstream_id: None,
            http_status: None,
            stream: self.stream,
            complete: false,
            ended_by_seller: false,
            certified: false,
            input_tokens: None,
            cached_tokens: None,
            output_tokens: None,
            write_long_tokens: None,
            write_short_tokens: None,
            usage: None,
            provenance: None,
            request_sha256: hex::encode(Sha256::digest(original)),
            response_sha256: hex::encode(Sha256::digest([])),
            started_at: now(),
            first_token_at: None,
            finished_at: 0,
            certificate: None,
        };
        (random, receipt)
    }

    fn receipt_entry<'a>(
        &self,
        records: &'a mut Records,
        request_id: String,
    ) -> Result<VacantEntry<'a, String, Record>, ApiError> {
        // Section 6.2: order each seller receipt, including a busy refusal,
        // against the start of the handoff freeze.
        if records.frozen && self.tool.is_some() {
            return Err(ApiError::not_ready());
        }
        let Entry::Vacant(entry) = records.entries.entry(request_id) else {
            // A random-id collision must not replace an existing operation.
            return Err(ApiError::internal());
        };
        Ok(entry)
    }

    /// Step 2 of section 10.6, under the generation's retirement guard and
    /// the same lock of `records` as its admission decision.
    fn busy(&self, records: &mut Records, original: &[u8]) -> Result<Start, ApiError> {
        let error = ApiError::new(StatusCode::TOO_MANY_REQUESTS, "busy");
        if self.tool.is_none() {
            return Err(error);
        }
        let (_, mut receipt) = self.new_receipt(original);
        // The request id has a fixed length; it is allocated only once the
        // busy receipt has room (section 10.6, step 2).
        let request_id = std::mem::replace(&mut receipt.request_id, hex::encode([0u8; 16]));
        let certificate = self.certificate(3, 429, Vec::new(), 0, 0);
        receipt.finished_at = now();
        // The busy receipt is complete before it is signed: its envelope is
        // the Base64 of its JSON and a 64-byte signature in hex.
        receipt.certificate = Some(SignedCertificate {
            preimage: hex::encode(certificate.preimage()),
            sig: "0".repeat(128),
        });
        let bytes = receipt.envelope_bytes();
        // Section 10.6, step 2: the busy refusal keeps its whole receipt;
        // without room for an entry and its bytes, the receipt-free
        // `503 not_ready`, before it is signed.
        let budgets = &self.miner.budgets;
        if !records.room(budgets.receipts, budgets.receipt_bytes, bytes) {
            return Err(ApiError::not_ready());
        }
        receipt.request_id = request_id;
        let entry = self.receipt_entry(records, receipt.request_id.clone())?;
        let certificate = self.miner.keys.certify(&certificate);
        receipt.certificate = Some(certificate.clone());
        let envelope = self
            .miner
            .keys
            .envelope(b"tee-miner/v1/receipt", &receipt)
            .map_err(|_| ApiError::internal())?;
        let (_, result) = watch::channel(Some(envelope.clone()));
        entry.insert(Record {
            tool: receipt.tool,
            result,
            bytes: 0,
            protected: None,
            context: self.context,
            end: watch::channel(false).0,
            answered: false,
        });
        records.published(&receipt.request_id, &envelope);
        Ok(Start::Busy {
            request_id: receipt.request_id,
            error: error.with_certificate(certificate),
        })
    }

    /// Steps 2-4 of section 10.6; the rest runs in its own task.
    fn start(
        mut self,
        input: Input,
        probe_records: Option<&mut Records>,
    ) -> Result<Start, ApiError> {
        let probing = !matches!(input, Input::Read(..));
        let (probe, mut original, cost, higher) = match input {
            Input::Probe(body, trial) => {
                let original = serde_json::to_vec(&body).unwrap_or_default();
                (Some(body), original, ParseCost::default(), trial)
            }
            Input::Task(body, higher) => (None, body, ParseCost::default(), higher),
            Input::Read(original, cost) => (None, original, cost, false),
        };
        // Section 10.6, step 2: one decision under the lock of the receipts,
        // before any slot or request id: the terminal receipt space of an
        // executable request, else the busy receipt's, else the receipt-free
        // `503 not_ready`. A request refused for its receipt never holds a
        // slot. X6.2: a protected request also reserves its receipt package.
        let reserved = RECEIPT_ENVELOPE_BYTES
            + self
                .protected
                .as_ref()
                .map_or(0, |call| call.route.package_bytes());
        let (result, result_rx) = watch::channel(None);
        let (end, end_rx) = watch::channel(false);
        let package = self.protected.as_ref().map(|_| ProtectedPackage::default());
        let (miner_slot, profile_slot, admission, random, receipt) = {
            let retired;
            let mut locked;
            let records = if let Some(records) = probe_records {
                records
            } else {
                retired = self.miner.retired.read().unwrap_or_else(|e| e.into_inner());
                if *retired {
                    return Err(ApiError::not_ready());
                }
                locked = self.miner.records.lock().unwrap_or_else(|e| e.into_inner());
                &mut *locked
            };
            let budgets = &self.miner.budgets;
            let room = records.room(budgets.receipts, budgets.receipt_bytes, reserved);
            let executable = self.miner.slots.available_permits() > 0
                && (higher || self.profile.slots.available_permits() > 0);
            if !room && executable {
                return Err(ApiError::not_ready());
            }
            let slots = match room {
                true => {
                    let profile_slot = if higher {
                        Ok(None)
                    } else {
                        self.profile.slots.clone().try_acquire_owned().map(Some)
                    };
                    match (self.miner.slots.clone().try_acquire_owned(), profile_slot) {
                        (Ok(miner_slot), Ok(profile_slot)) => Some((miner_slot, profile_slot)),
                        _ => None,
                    }
                }
                false => None,
            };
            let Some((miner_slot, profile_slot)) = slots else {
                return if self.probe_config.is_some() {
                    Err(ApiError::not_ready())
                } else {
                    self.busy(records, &original)
                };
            };
            let admission =
                (!probing).then(|| self.profile.admitted.fetch_add(1, Ordering::SeqCst));
            let (random, receipt) = self.new_receipt(&original);
            self.receipt_entry(records, receipt.request_id.clone())?
                .insert(Record {
                    tool: self.tool.clone(),
                    result: result_rx,
                    bytes: reserved,
                    protected: package.clone(),
                    context: self.context,
                    end,
                    answered: false,
                });
            records.bytes += reserved;
            (miner_slot, profile_slot, admission, random, receipt)
        };
        let request_id = receipt.request_id.clone();
        let release = |error: ApiError| {
            let mut records = self.miner.records.lock().unwrap_or_else(|e| e.into_inner());
            records.remove(&request_id);
            error
        };
        let mut need_extra = 0;
        let mut body = match probe {
            Some(body) => Payload::Chat(body),
            // Section 10.6, "Actual CVM capacity": the body is parsed only
            // within the core's reservation, which its working memory or its
            // slot holds; one that does not fit it gets the receipt-free
            // `503 not_ready` before any provider byte.
            None => {
                let overrides = self
                    .profile
                    .overrides
                    .as_ref()
                    .map_or_else(
                        || Ok(ParseCost::default()),
                        |overrides| {
                            ParseCost::of(&serde_json::to_vec(overrides).unwrap_or_default())
                        },
                    )
                    .map_err(release)?;
                let need = cost.need(original.capacity(), overrides);
                if need > CORE_REQUEST {
                    return Err(release(ApiError::not_ready()));
                }
                need_extra = need;
                Payload::Raw(std::mem::take(&mut original))
            }
        };
        // `infer` has priced the seller's request; a probe is as small as its task.
        if let Some(sale) = self.sale.as_ref().filter(|_| probing) {
            let asked = match (&body, &self.operation) {
                (Payload::Raw(body), Some((_, content_type))) => sale.asked(content_type, body),
                (Payload::Chat(body), _) => Some(sale.asked_of(body)),
                _ => None,
            };
            let priced = asked.filter(|asked| sale.ordered(asked).is_some());
            self.asked = priced.ok_or_else(|| release(ApiError::malformed()))?;
        }
        if let (Payload::Chat(body), Some(overrides)) = (&mut body, &self.profile.overrides) {
            json_patch::merge(body, overrides);
        }
        // Step 5 borrows what the slot does not cover while the body is parsed.
        let extra = match crate::prepares_offline(self.profile.plugin.name()) {
            true => need_extra.saturating_sub(HELD_REQUEST),
            false => 0,
        };
        // The run holds its own body; the original bytes are not kept while
        // the plugin prepares the provider request (section 10.6).
        drop(original);
        let operation = OperationHandle::new(
            operation_id(&self.miner.keys.sign_public, &random),
            SessionRef {
                key_origin: self.session.key_origin,
                key_id: self.session.key_id.clone(),
            },
        );
        let (head, head_rx) = oneshot::channel();
        let (output, output_rx) = mpsc::unbounded_channel();
        let delivery = Arc::new(Mutex::new(DeliveryState::default()));
        let body_stream = DeliveryStream {
            receiver: output_rx,
            delivery: delivery.clone(),
            retired: self.miner.retired.clone(),
            finished: false,
            room: Arc::default(),
        };
        let room = body_stream.room.clone();
        let progress = Arc::new(Observed::new(&self.model.canonical));
        let mut run = Run {
            job: self,
            receipt,
            head: Some(head),
            output,
            delivery,
            end: end_rx,
            progress,
            parameter: None,
            spelling: None,
            tail: Vec::new(),
            held: Vec::new(),
            sent: None,
            upstream_interval: None,
            finished: false,
            acked: false,
            code: StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
            issued: None,
            package,
            passed: None,
            room,
        };
        // There is no await between the record installation and this task.
        // Preparation is part of the accepted request, not the HTTP handler.
        let task = tokio::spawn(async move {
            let _slots = (miner_slot, profile_slot);
            let outcome = match AssertUnwindSafe(run.execute(body, extra, operation))
                .catch_unwind()
                .await
            {
                Ok(outcome) => outcome,
                Err(_) => {
                    run.refuse_before_head(ApiError::internal(), None);
                    let _ = run.output.send(Delivery::Failure(oneshot::channel().0));
                    None
                }
            };
            let profile = run.job.profile.clone();
            let finished = run.conclude(outcome, result);
            // Section 10.9: ordinary work admitted before a group's claim
            // that succeeded while the group ran.
            if let (true, Some(admission), Some(interval)) =
                (finished.certified, admission, finished.upstream_interval)
            {
                let mut window = profile.alongside.lock().unwrap_or_else(|e| e.into_inner());
                if let Some((before, succeeded)) = window.as_mut() {
                    if admission < *before {
                        succeeded.push(interval);
                    }
                }
            }
            finished
        });
        Ok(Start::Running(Started {
            request_id,
            head: head_rx,
            body: body_stream,
            task,
        }))
    }
}

/// The provider's answer, the parameter that a refusal names, and how the
/// request with a `200` was spelled.
type Answered = (Head, ProviderBody, Option<String>, Option<Box<dyn Respell>>);

/// Section 10.6, step 6: sends the request, and again in each other spelling
/// that `respell` knows while the provider refuses it before any work. The
/// answer is the first that is no such refusal; else the newest refusal that
/// names another cause than the spellings removed, else the first one, with
/// the parameter that it names. The spelling of a `200` comes with it.
async fn send_spelled(
    net: &Origins,
    mut request: tee_miner_provider_api::Request,
    mut respell: Option<Box<dyn Respell>>,
    probing: bool,
    (parse, extra): (&Arc<Memory>, usize),
) -> Result<Answered, PluginError> {
    let mut body = Bytes::from(std::mem::take(&mut request.body));
    let mut kept = None;
    loop {
        // A prepared job GET only reads the paid result. Keep the stream
        // intact and follow the same pacing as the state question.
        let (head, mut upstream) = if request.method == http::Method::GET {
            loop {
                let asked = Instant::now();
                let pause = match net.send_body(&request, body.clone()).await {
                    Ok((head, stream)) => {
                        let status = head.status;
                        if (200..300).contains(&status)
                            || (400..500).contains(&status) && !matches!(status, 408 | 425 | 429)
                        {
                            break (head, stream);
                        }
                        head.headers
                            .get(header::RETRY_AFTER)
                            .and_then(|value| value.to_str().ok()?.parse().ok())
                            .map(std::time::Duration::from_secs)
                    }
                    Err(error) if error.is_local() => return Err(error),
                    Err(_) => None,
                };
                net.pause(pause.unwrap_or_else(|| asked.elapsed())).await;
            }
        } else {
            net.send_body(&request, body.clone()).await?
        };
        if head.status == 200 {
            if let Some(respell) = &mut respell {
                respell.accepted(&body);
            }
            return Ok((head, upstream, None, respell));
        }
        if !matches!(head.status, 400 | 422)
            || head.headers.contains_key(header::CONTENT_ENCODING)
            || respell.is_none() && !probing
        {
            return Ok((head, upstream, None, None));
        }
        // The refusal is read whole, unless it is no short text.
        let mut error = Vec::new();
        let mut rest = None;
        while let Some(chunk) = upstream.next().await {
            match chunk {
                Ok(chunk) if error.len() + chunk.len() <= SHORT_ANSWER => {
                    error.extend_from_slice(&chunk)
                }
                chunk => {
                    rest = Some(chunk);
                    break;
                }
            }
        }
        let mut respelled = Default::default();
        if let (Some(respell), None) = (&mut respell, &rest) {
            let _reservation = parse.reserve(extra).await;
            respelled = respell.refused(&body, &error);
        }
        let (parameter, _) = refused_parameter(&error);
        let known = futures_util::stream::iter(std::iter::once(Ok(Bytes::from(error))).chain(rest));
        let refusal = (
            head,
            Box::pin(known.chain(upstream)) as ProviderBody,
            parameter,
            None,
        );
        if respelled.other_cause || kept.is_none() {
            kept = Some(refusal);
        }
        match (respelled.body, kept.take()) {
            (Some(next), refusal) => {
                kept = refusal;
                body = Bytes::from(next);
            }
            (None, Some(refusal)) => return Ok(refusal),
            (None, None) => unreachable!("a refusal was kept"),
        }
    }
}

/// How the provider body ended.
enum End {
    /// The provider finished the body and the decoder its output.
    Finished,
    /// The miner's shutdown.
    Failed,
    /// A break of the provider connection.
    Broken,
    /// Step 11: `ended_by_seller`, `provider_error` or `decode_error`.
    Terminal(&'static str),
}

/// Section 10.6. Requests borrow temporary bytes. Whole responses keep
/// their buffer while waiting for scratch space, so collection must leave
/// enough for the largest parser to finish even if every other reader stops.
pub(crate) struct Memory {
    pub(crate) budget: usize,
    pub(crate) room: usize,
    pub(crate) load: watch::Sender<Load>,
}

#[derive(Default, Clone, Copy)]
pub(crate) struct Load {
    pub(crate) buffers: usize,
    pub(crate) parked: usize,
    pub(crate) working: usize,
    #[cfg(test)]
    pub(crate) waiting: usize,
}

pub(super) struct Reservation {
    memory: Arc<Memory>,
    buffer: usize,
    parked: usize,
    work: usize,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.memory.load.send_modify(|load| {
            load.buffers -= self.buffer;
            load.parked -= self.parked;
            load.working -= self.work;
        });
    }
}

impl Memory {
    pub(crate) fn requests(bytes: usize, slots: usize) -> Arc<Self> {
        let held = slots * (REQUEST_BODY + HELD_REQUEST + DELIVERY_BUFFER);
        Arc::new(Self {
            budget: bytes.saturating_sub(held).max(CORE_REQUEST),
            room: 0,
            load: watch::Sender::default(),
        })
    }

    pub(crate) fn answers(bytes: usize, slots: usize) -> Arc<Self> {
        // The serialized request is gone. Delivery and the next buyer
        // body can coexist with the parser, as can other preparations.
        let held = slots * (REQUEST_BODY + DELIVERY_BUFFER) + REQUEST_WORK;
        // Even a single slot can receive the entire section 17 body.
        // On small shapes borrow its unused slot memory up to that need.
        let budget = bytes.saturating_sub(held).max(LONGEST_ANSWER);
        Arc::new(Self {
            budget,
            room: budget - ANSWER_SCRATCH,
            load: watch::Sender::default(),
        })
    }

    pub(super) async fn reserve(self: &Arc<Self>, bytes: usize) -> Reservation {
        let mut reservation = Reservation {
            memory: self.clone(),
            buffer: 0,
            parked: 0,
            work: 0,
        };
        reservation.change(0, bytes).await;
        reservation
    }
}

impl Reservation {
    /// Charge the growing vector by bytes. A prefix can wait indefinitely
    /// with that charge. If the remaining bytes could no longer grow to
    /// section 17, reserve the rest before delivering this chunk. This leaves
    /// room for an active reader to finish even if all the others stop.
    async fn collect(&mut self, length: usize) {
        let held = length * 2;
        if self.memory.load.send_if_modified(|load| {
            let partial = load.parked - self.parked + held;
            let buffers = load.buffers - self.buffer + held;
            if partial > self.memory.room.saturating_sub(ANSWER_BUFFER)
                || buffers > self.memory.room
                || buffers + load.working > self.memory.budget
            {
                return false;
            }
            load.buffers = buffers;
            load.parked = partial;
            true
        }) {
            self.buffer = held;
            self.parked = held;
        } else {
            self.change(ANSWER_BUFFER, 0).await;
        }
    }

    /// Exchange reservations atomically. No FIFO queue: a smaller allocation
    /// that fits can start even when a larger one is waiting.
    async fn change(&mut self, buffer: usize, work: usize) {
        if (buffer, work) == (self.buffer, self.work) {
            return;
        }
        let memory = &self.memory;
        let fits = |load: &Load| {
            let buffers = load.buffers - self.buffer + buffer;
            buffers <= memory.room && buffers + (load.working - self.work) + work <= memory.budget
        };
        #[cfg(test)]
        struct Waiting<'a>(&'a watch::Sender<Load>);
        #[cfg(test)]
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.send_modify(|load| load.waiting -= 1);
            }
        }
        let mut changes = memory.load.subscribe();
        #[cfg(test)]
        let mut waiting = None;
        loop {
            if memory.load.send_if_modified(|load| {
                if !fits(load) {
                    return false;
                }
                load.parked -= self.parked;
                load.buffers = load.buffers - self.buffer + buffer;
                load.working = load.working - self.work + work;
                true
            }) {
                self.parked = 0;
                self.buffer = buffer;
                self.work = work;
                return;
            }
            #[cfg(test)]
            if waiting.is_none() {
                memory.load.send_modify(|load| load.waiting += 1);
                waiting = Some(Waiting(&memory.load));
            }
            let _ = changes.wait_for(fits).await;
        }
    }
}

/// The state of one request from step 5 to step 14.
struct Run {
    job: Job,
    receipt: Receipt,
    head: Option<oneshot::Sender<ResponseHead>>,
    output: mpsc::UnboundedSender<Delivery>,
    delivery: Arc<Mutex<DeliveryState>>,
    /// Section 10.6, step 11: when the request is to end.
    end: watch::Receiver<bool>,
    progress: Arc<Observed>,
    /// The last bytes queued for the seller, for SSE event boundaries.
    tail: Vec<u8>,
    /// The provider's end-of-stream marker, or a beginning of it, and the
    /// bytes after it: held back so that a terminal error precedes it (step 11).
    held: Vec<u8>,
    /// When the request went to the provider (step 6).
    sent: Option<Instant>,
    /// Observed upstream head-to-body-end interval, not task or preparation time.
    upstream_interval: Option<(Instant, Instant)>,
    /// The provider finished the body itself (steps 10 and 13).
    finished: bool,
    /// Every byte reached the seller's connection (step 10).
    acked: bool,
    /// The HTTP status of the outcome so far, the certificate's `code`
    /// (section 12.3).
    code: u16,
    /// The certificate given out before the end of the request.
    issued: Option<Tmu5>,
    /// X6: a protected request's receipt package and the SHA-256 of the
    /// exact request body bytes passed on its qualified route.
    package: Option<ProtectedPackage>,
    passed: Option<[u8; 32]>,
    /// The parameter that the provider's refusal named.
    parameter: Option<String>,
    /// How the answered request was spelled (section 11.3).
    spelling: Option<Box<dyn Respell>>,
    /// The seller took bytes or went away.
    room: Arc<Notify>,
}

impl Run {
    /// Steps 5-12; returns the parser's outcome, with whether the stop on SIGTERM came before
    /// it, when the response got that far.
    async fn execute(
        &mut self,
        body: Payload,
        extra: usize,
        operation: OperationHandle,
    ) -> Option<(Outcome, bool)> {
        let profile = self.job.profile.clone();
        let mut stop = self.job.miner.stopping.subscribe();
        let mut route = profile.ended.subscribe();
        let end = self.end.clone();
        let probing = self.job.probe_config.is_some();
        let gave_up = || ApiError::new(StatusCode::GATEWAY_TIMEOUT, "provider_timeout");
        let stopped = || ApiError::new(StatusCode::BAD_GATEWAY, "provider_error");
        if *stop.borrow() || !profile.current() || profile.ended(&self.job.model.canonical) {
            self.refuse_before_head(stopped(), None);
            return None;
        }
        // Step 5. X6 prepares on the reserved qualified handle.
        let protected_route = self.job.protected.as_ref().map(|call| call.route.clone());
        let prepare = async {
            // The handle can be busy with another request's provider, so it is
            // awaited before reserving memory.
            let dispatch = match &protected_route {
                Some(route) => Some(route.reserve().await),
                None => None,
            };
            // The slot already covers the serialized request. Online plugins
            // have the full reservation in their slot even during network I/O.
            let memory = self.job.miner.parse.clone();
            let mut reservation = Some(memory.reserve(extra).await);
            let body = match (body, &self.job.operation) {
                (Payload::Chat(body), _) => body,
                (Payload::Raw(body), Some((path, content_type))) => {
                    let call = form::Call {
                        path: path.clone(),
                        content_type: content_type.clone(),
                        body,
                        sale: self.job.sale.clone(),
                    };
                    let mut prepared = std::pin::pin!(profile.plugin.prepare_call(
                        &profile.net,
                        &profile.profile,
                        &self.job.session,
                        &self.job.model,
                        call,
                    ));
                    // The first poll parses the body. A job then waits for its
                    // provider and leaves the working memory to the others.
                    return poll_fn(|cx| {
                        let polled = prepared.as_mut().poll(cx);
                        reservation.take();
                        polled
                    })
                    .await
                    .map(|prepared| (prepared, None));
                }
                (Payload::Raw(body), None) => {
                    let mut body: Value = serde_json::from_slice(&body)
                        .map_err(|_| PluginError::BadRequest("invalid request body".into()))?;
                    if let Some(overrides) = &profile.overrides {
                        json_patch::merge(&mut body, overrides);
                    }
                    body
                }
            };
            let mut prepared = if let (Some(route), Some(dispatch)) = (&protected_route, dispatch) {
                route
                    .prepare(
                        dispatch,
                        profile.plugin.as_ref(),
                        &profile.net,
                        &profile.profile,
                        &self.job.session,
                        &self.job.model,
                        body,
                        self.job.stream,
                        self.job.cache_long_s,
                        operation,
                    )
                    .await
                    .map(|(prepared, dispatch)| (prepared, Some(dispatch)))?
            } else {
                profile
                    .plugin
                    .prepare(
                        &profile.net,
                        &profile.profile,
                        &self.job.session,
                        &self.job.model,
                        body,
                        self.job.stream,
                        self.job.cache_long_s,
                        operation,
                    )
                    .await
                    .map(|prepared| (prepared, None))?
            };
            prepared.0.request.body.shrink_to_fit();
            drop(reservation);
            Ok(prepared)
        };
        // Section 12.3: a refusal of the seller's credentials gives the `code`
        // 401, and a provider's answer its status, whatever the HTTP answer.
        let mut refused = None;
        let prepared = tokio::select! {
            _ = stop.changed() => Err(stopped()),
            _ = async {
                loop {
                    if !profile.current() || profile.ended(&self.job.model.canonical) {
                        break;
                    }
                    if route.changed().await.is_err() || probing {
                        break;
                    }
                }
            } => Err(stopped()),
            () = ended(&end) => {
                self.receipt.ended_by_seller = true;
                Err(gave_up())
            }
            prepared = prepare => prepared.map_err(|error| {
                refused = match error {
                    PluginError::BadCredential(_) => Some(401),
                    PluginError::Provider(status) => Some(status),
                    _ => None,
                };
                ApiError::plugin(error)
            }),
        };
        let (mut prepared, dispatch) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                self.refuse_before_head(error, refused);
                return None;
            }
        };
        self.receipt.stream = prepared.stream;
        // Section 10.13: the route pinned at the start must still be the
        // inended_by_seller one; a removal or a changed route sends nothing, and one
        // after this check ends the running request.
        if !self.job.miner.route_current(&profile, &self.job.model) {
            self.refuse_before_head(stopped(), None);
            return None;
        }
        // Step 6; a silent provider is waited for (step 11).
        let sent = Instant::now();
        self.sent = Some(sent);
        self.progress.arrived();
        if self.job.tool.is_some() {
            let mut running = profile.running.lock().unwrap_or_else(|e| e.into_inner());
            running.push(Arc::downgrade(&self.progress));
        }
        let response = {
            #[cfg(test)]
            let (mut before_send, send_polled) = {
                match self
                    .job
                    .miner
                    .send_poll_hooks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                {
                    Some(hooks) => (Some(hooks.before), Some(hooks.polled)),
                    None => (None, None),
                }
            };
            // X6: a protected request is sent only on its qualified route.
            let canonical = self.job.model.canonical.clone();
            if dispatch.is_some() {
                self.passed = Some(Sha256::digest(&prepared.request.body).into());
            }
            let send = async {
                #[cfg(test)]
                if let Some(polled) = send_polled {
                    polled();
                }
                match dispatch {
                    None => {
                        let plugin = &profile.plugin;
                        let respell = plugin.respell(&self.job.session, &self.job.model, probing);
                        let parse = (&self.job.miner.parse, extra);
                        send_spelled(&profile.net, prepared.request, respell, probing, parse).await
                    }
                    Some(dispatch) => {
                        let current = profile
                            .session
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        dispatch
                            .send(
                                current.as_ref(),
                                &canonical,
                                prepared.request,
                                &mut self.passed,
                            )
                            .await
                            .map(|(head, body)| (head, body, None, None))
                    }
                }
                .map_err(ApiError::plugin)
            };
            tokio::pin!(send);
            let miner = self.job.miner.clone();
            let mut probe_config = self.job.probe_config;
            let mut first_poll = true;
            let send = poll_fn(|cx| {
                #[cfg(test)]
                if let Some(before) = before_send.take() {
                    before();
                }
                // Retirement can become ready after select polls its stop
                // branch. Order the real HTTP future poll with that change.
                let retired = miner.retired.read().unwrap_or_else(|e| e.into_inner());
                if *retired {
                    return Poll::Ready(Err(stopped()));
                }
                // The first real future poll is ordered with removal of the
                // pinned profile. Do not equate this with a socket write:
                // reqwest may still have pending transport work after Poll::Pending.
                let _route_order = if first_poll {
                    first_poll = false;
                    let order = profile.send_order.read().unwrap_or_else(|e| e.into_inner());
                    if !miner.route_current(&profile, &self.job.model) {
                        return Poll::Ready(Err(stopped()));
                    }
                    Some(order)
                } else {
                    if profile.ended(&self.job.model.canonical) {
                        return Poll::Ready(Err(stopped()));
                    }
                    None
                };
                if let Some(config) = probe_config.take() {
                    let session = profile.session.read().unwrap_or_else(|e| e.into_inner());
                    if !profile.current()
                        || !miner.probe_config_current(config)
                        || !session
                            .as_ref()
                            .is_some_and(|current| Arc::ptr_eq(current, &self.job.session))
                    {
                        return Poll::Ready(Err(stopped()));
                    }
                    return send.as_mut().poll(cx);
                }
                send.as_mut().poll(cx)
            });
            tokio::select! {
                biased;
                _ = stop.changed() => Err(stopped()),
                _ = async {
                    loop {
                        // Replacement alone does not end already sent ordinary
                        // work. Revocation and a removed model do.
                        if profile.ended(&self.job.model.canonical)
                            || probing && !profile.current()
                        {
                            break;
                        }
                        if route.changed().await.is_err() || probing {
                            break;
                        }
                    }
                } => Err(stopped()),
                () = ended(&end) => {
                    self.receipt.ended_by_seller = true;
                    Err(gave_up())
                }
                response = send => response,
            }
        };
        let (head, upstream) = match response {
            Ok((head, upstream, parameter, spelling)) => {
                (self.parameter, self.spelling) = (parameter, spelling);
                (head, upstream)
            }
            Err(error) => {
                // X6: a send without a head may have written nothing.
                self.passed = None;
                self.refuse_before_head(error, None);
                return None;
            }
        };
        // Step 7.
        let upstream_head = Instant::now();
        self.progress.arrived();
        if let Some(record) = self
            .job
            .miner
            .records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .get_mut(&self.receipt.request_id)
        {
            record.answered = true;
        }
        #[cfg(test)]
        self.job.miner.heads.fetch_add(1, Ordering::SeqCst);
        let status = head.status;
        self.receipt.http_status = Some(status);
        self.code = status;
        // The client asks for no encoding and removes no transfer coding but
        // `chunked` (section 11.4), and a decoder cannot find a secret in
        // encoded bytes (section 11.2, rule 2): such a response is a provider
        // error, and its bytes are not forwarded. So is a response whose head
        // the decoder refuses.
        let plain = [
            (header::CONTENT_ENCODING, "identity"),
            (header::TRANSFER_ENCODING, "chunked"),
        ];
        let encoded = plain.into_iter().any(|(name, coding)| {
            head.headers
                .get_all(name)
                .iter()
                .any(|value| !value.as_bytes().eq_ignore_ascii_case(coding.as_bytes()))
        });
        if encoded
            || prepared
                .decoder
                .as_mut()
                .is_some_and(|decoder| decoder.head(&head.headers).is_err())
        {
            let code = if status == 200 { 502 } else { status };
            self.refuse_before_head(
                ApiError::new(StatusCode::BAD_GATEWAY, "provider_error"),
                Some(code),
            );
            return None;
        }
        let content_type = head
            .headers
            .get(header::CONTENT_TYPE)
            .cloned()
            .and_then(|value| match &prepared.decoder {
                Some(decoder) => decoder.content_type(value),
                None => Some(value),
            });
        let code = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
        if self
            .head
            .take()
            .is_none_or(|sender| sender.send(Ok((code, content_type))).is_err())
        {
            self.disconnect();
        }
        // The parser reads a 200 response as the seller gets it (section 11.2);
        // the keep-alive concerns the tokens of a 200 stream.
        let streaming = prepared.stream && status == 200;
        let mut parser = None;
        let mut drained = None;
        let mut task = None;
        if status == 200 {
            let (sender, receiver) = mpsc::channel::<Bytes>(1);
            let (drained_tx, drained_rx) = oneshot::channel::<()>();
            let memory = self.job.miner.answers.reserve(0).await;
            let mut progress = Observer(self.progress.clone());
            let session = self.job.session.clone();
            let mut response_parser = prepared.parser;
            let stopping = self.job.miner.stopping.subscribe();
            task = Some(ParserTask(tokio::spawn(async move {
                // Keep the reservation through parse, including cancellation.
                let (hold, reservation) = oneshot::channel();
                // An event or a tool call without an end takes no memory that is not free.
                let chunks = futures_util::stream::unfold(receiver, |mut receiver| async move {
                    receiver.recv().await.map(|chunk| (chunk, receiver))
                });
                let chunks = Box::pin(covered(chunks, Room::default()));
                let body = futures_util::stream::unfold(
                    (chunks, drained_tx, memory, hold, 0usize),
                    move |(mut chunks, drained, mut memory, hold, collected)| async move {
                        let chunk = chunks.next().await;
                        let length = collected + chunk.as_ref().map_or(0, Bytes::len);
                        if !streaming && length > SHORT_ANSWER && length <= ANSWER_BODY {
                            // Reserve growth before handing the next decoded bytes to
                            // the plugin. Only EOF can start the full JSON parse.
                            if chunk.is_some() {
                                memory.collect(length).await;
                            } else {
                                memory.change(0, answer_bytes(length)).await;
                            }
                        }
                        match chunk {
                            Some(chunk) => Some((chunk, (chunks, drained, memory, hold, length))),
                            None => {
                                let _ = hold.send(memory);
                                let _ = drained.send(());
                                None
                            }
                        }
                    },
                );
                let _reservation = reservation;
                let outcome = response_parser
                    .parse(&profile.net, &session, &head, Box::pin(body), &mut progress)
                    .await;
                // Section 12.3: the stop on SIGTERM counts when it came before this outcome.
                (outcome, *stopping.borrow())
            })));
            parser = Some(sender);
            drained = Some(drained_rx);
        }
        let mut cut = false;
        let ending = tokio::select! {
            biased;
            () = ended(&end) => {
                cut = true;
                End::Terminal("ended_by_seller")
            }
            ending = self.read_body(
                upstream,
                prepared.decoder,
                parser.as_ref(),
                streaming,
                &mut stop,
                &mut route,
            ) => ending,
        };
        // Step 12: when the request is ended the core aborts the parser and waits
        // until it has stopped before it closes the parser's input, so no late
        // progress event or `Outcome` changes the decision below.
        let mut outcome = None;
        if cut {
            outcome = ParserTask::stop(task.take()).await;
        }
        if matches!(ending, End::Finished) {
            self.upstream_interval = Some((upstream_head, Instant::now()));
        }
        // The provider request is over or interrupted; the parser takes the rest
        // before the core decides on a terminal error and its status.
        drop(parser);
        if let Some(drained) = drained {
            if task.is_some() {
                let cut = tokio::select! {
                    biased;
                    _ = drained => false,
                    () = ended(&end) => true,
                    _ = stop.wait_for(|stopped| *stopped) => false,
                };
                if cut {
                    outcome = ParserTask::stop(task.take()).await;
                }
            }
        }
        let marks = self.progress.marks();
        let terminal = match ending {
            End::Terminal(reason) => Some(reason),
            _ if !streaming => None,
            End::Finished | End::Failed | End::Broken if marks.error.is_some() => {
                Some("provider_error")
            }
            // A break or an end of the body before the parser has read the end
            // of the provider's protocol (section 11.2, `Progress::terminated`).
            End::Finished | End::Broken if !marks.terminated => Some("provider_error"),
            _ => None,
        };
        self.receipt.ended_by_seller |= terminal == Some("ended_by_seller");
        if status == 200 {
            // Section 12.3: an end by the seller program before the first token gives 504; every
            // other refusal after the head of a 200 answer gives 502.
            match (terminal, &ending) {
                (Some("ended_by_seller"), _) if marks.first.is_none() => self.code = 504,
                (Some(_), _) | (None, End::Broken | End::Failed) => self.code = 502,
                _ => {}
            }
        }
        self.finished = matches!(ending, End::Finished);
        let mut ends = self.finished;
        let mut held = std::mem::take(&mut self.held);
        if let (Some(reason), true) = (terminal, streaming) {
            let miner = self.job.miner.clone();
            let retired = miner.retired.read().unwrap_or_else(|e| e.into_inner());
            if !*retired {
                let certificate = self.refusal();
                let certificate = self.issue(certificate, false);
                self.terminal(reason, &certificate);
                // The core ends the stream with its own marker.
                held = self.end_marker().to_vec();
                ends = true;
            } else {
                self.disconnect();
                held.clear();
                ends = false;
            }
        }
        self.push(Bytes::from(held));
        let acked = self.end(ends, &mut stop).await;
        self.acked = ends && acked;
        // Step 12.
        let Some(mut running) = task else {
            return outcome;
        };
        tokio::select! {
            biased;
            result = &mut running.0 => return result.ok(),
            // Section 6: the stop on SIGTERM ends the wait, also when it came first.
            _ = stop.wait_for(|stopped| *stopped) => {}
            () = ended(&end) => {}
        }
        ParserTask::stop(Some(running)).await
    }

    /// Steps 8 and 11: forwards the provider body until it ends or fails.
    async fn read_body(
        &mut self,
        mut upstream: ProviderBody,
        mut decoder: Option<Box<dyn Decoder>>,
        parser: Option<&mpsc::Sender<Bytes>>,
        streaming: bool,
        stop: &mut watch::Receiver<bool>,
        route: &mut watch::Receiver<()>,
    ) -> End {
        let sent = self.sent.unwrap_or_else(Instant::now);
        let progress = self.progress.clone();
        let room = self.room.clone();
        let keep_alive = sleep_until(sent + KEEP_ALIVE);
        tokio::pin!(keep_alive);
        loop {
            let full = self.full();
            tokio::select! {
                biased;
                _ = stop.changed() => return End::Failed,
                // Section 10.13: a removal or a changed origin aborts the
                // provider request like a break of its connection.
                _ = route.changed() => {
                    if self.job.profile.ended(&self.job.model.canonical)
                        || self.job.probe_config.is_some() && (!self.job.profile.current()
                            || !self.job.miner.probe_retained(&self.job.profile.profile.id, &self.job.model.canonical))
                    {
                        return End::Broken;
                    }
                }
                () = progress.error.notified(), if streaming => return End::Terminal("provider_error"),
                () = &mut keep_alive, if streaming => {
                    keep_alive.as_mut().reset(Instant::now() + KEEP_ALIVE);
                    // Before the first token always, after it only in a silence.
                    let silent = progress.state() == "silent";
                    if (silent || progress.marks().first.is_none())
                        && !self.ended_by_provider()
                        && event_boundary(&self.tail)
                    {
                        let comment: &[u8] = match (self.job.profile.plugin.stream_format(), silent) {
                            (StreamFormat::OpenAiChatCompletions, true) => b": keep-alive silent\n\n",
                            (StreamFormat::OpenAiChatCompletions, false) => b": keep-alive working\n\n",
                        };
                        self.push(Bytes::from_static(comment));
                    }
                }
                () = room.notified(), if full => continue,
                next = upstream.next(), if !full => {
                    let chunk = match next {
                        Some(Ok(chunk)) => {
                            progress.arrived();
                            chunk
                        }
                        Some(Err(_)) => return End::Broken,
                        None => {
                            let rest = match decoder.as_mut().map(|decoder| decoder.finish()) {
                                Some(Ok(rest)) => rest,
                                Some(Err(_)) => return End::Terminal("decode_error"),
                                None => Bytes::new(),
                            };
                            self.forward(rest, parser, streaming).await;
                            return End::Finished;
                        }
                    };
                    let chunk = match decoder.as_mut() {
                        Some(decoder) => match decoder.decode(chunk) {
                            Ok(decoded) => decoded,
                            Err(_) => return End::Terminal("decode_error"),
                        },
                        None => chunk,
                    };
                    self.forward(chunk, parser, streaming).await;
                }
            }
        }
    }

    /// Step 8: a fragment goes to the parser first, then to the delivery buffer;
    /// a stream holds back its end marker (step 11).
    async fn forward(
        &mut self,
        chunk: Bytes,
        parser: Option<&mpsc::Sender<Bytes>>,
        streaming: bool,
    ) {
        if chunk.is_empty() {
            return;
        }
        if let Some(parser) = parser {
            // A parser that stopped reading takes no more bytes.
            let _ = parser.send(chunk.clone()).await;
        }
        if !streaming {
            self.push(chunk);
            return;
        }
        if self.ended_by_provider() {
            // Section 17: the held bytes count toward the delivery buffer, and
            // an overflow is an overrun by the seller.
            let mut delivery = self.delivery.lock().unwrap_or_else(|e| e.into_inner());
            if delivery.buffered + self.held.len() + chunk.len() > DELIVERY_BUFFER {
                delivery.disconnected = true;
                delivery.accepting = false;
            }
            if !delivery.disconnected {
                self.held.extend_from_slice(&chunk);
            }
            return;
        }
        let bytes = match self.held.is_empty() {
            true => chunk,
            false => {
                let mut held = std::mem::take(&mut self.held);
                held.extend_from_slice(&chunk);
                Bytes::from(held)
            }
        };
        let at = self.marker_at(&bytes).unwrap_or(bytes.len());
        self.held = bytes[at..].to_vec();
        self.push(bytes.slice(..at));
    }

    /// The end-of-stream marker that the core writes in the plugin's stream
    /// format (section 10.6, step 11).
    fn end_marker(&self) -> &'static [u8] {
        match self.job.profile.plugin.stream_format() {
            StreamFormat::OpenAiChatCompletions => b"data: [DONE]\n\n",
        }
    }

    /// How `bytes` begin against the end-of-stream marker of the stream
    /// format: `Some(true)` with the complete marker, `Some(false)` with a
    /// beginning of it, `None` otherwise (section 10.6, step 11).
    fn marker(&self, bytes: &[u8]) -> Option<bool> {
        match self.job.profile.plugin.stream_format() {
            StreamFormat::OpenAiChatCompletions => done_event(bytes),
        }
    }

    /// Whether the held bytes begin with the provider's complete end marker.
    fn ended_by_provider(&self) -> bool {
        self.marker(&self.held) == Some(true)
    }

    /// The first event start in `bytes` with the end marker or a beginning of
    /// it; the bytes queued before are in `tail`. The marker and every
    /// beginning of it start with the first byte of the core's own marker.
    fn marker_at(&self, bytes: &[u8]) -> Option<usize> {
        let first = self.end_marker()[0];
        (0..bytes.len()).find(|&at| {
            bytes[at] == first && self.marker(&bytes[at..]).is_some() && {
                let mut before = if at < 4 {
                    self.tail.clone()
                } else {
                    Vec::new()
                };
                before.extend_from_slice(&bytes[at.saturating_sub(4)..at]);
                event_boundary(&before)
            }
        })
    }

    /// Queues bytes for the seller; a full buffer counts as a disconnect (section 17).
    fn push(&mut self, bytes: Bytes) {
        if bytes.is_empty() {
            return;
        }
        self.tail
            .extend_from_slice(&bytes[bytes.len().saturating_sub(4)..]);
        let excess = self.tail.len().saturating_sub(4);
        self.tail.drain(..excess);
        let mut delivery = self.delivery.lock().unwrap_or_else(|e| e.into_inner());
        if delivery.disconnected {
            return;
        }
        delivery.buffered += bytes.len();
        let overrun = delivery.buffered > DELIVERY_BUFFER && self.job.operation.is_none();
        if overrun || self.output.send(Delivery::Chunk(bytes)).is_err() {
            delivery.disconnected = true;
            delivery.accepting = false;
        }
    }

    /// The delivery buffer holds its whole size and the seller still reads.
    fn full(&self) -> bool {
        let delivery = self.delivery.lock().unwrap_or_else(|e| e.into_inner());
        !delivery.disconnected && delivery.buffered >= DELIVERY_BUFFER
    }

    fn disconnect(&self) {
        let mut delivery = self.delivery.lock().unwrap_or_else(|e| e.into_inner());
        delivery.disconnected = true;
        delivery.accepting = false;
    }

    /// Step 10: ends the seller's body, normally or as failed, after every
    /// accepted byte; true when every byte reached its connection.
    async fn end(&mut self, normal: bool, stop: &mut watch::Receiver<bool>) -> bool {
        #[cfg(test)]
        self.job.miner.delivery_ends.fetch_add(1, Ordering::SeqCst);
        let (ack, acked) = oneshot::channel();
        let end = match normal {
            true => Delivery::End(ack),
            false => Delivery::Failure(ack),
        };
        if self
            .delivery
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .disconnected
            || self.output.send(end).is_err()
        {
            return false;
        }
        // Section 6: the stop on SIGTERM ends the wait, also when it came first.
        // An end that came before has its terminal error here, which the seller
        // program still reads; the next one drops what it has not read.
        let mut end = self.end.clone();
        end.mark_unchanged();
        tokio::select! {
            biased;
            result = acked => result.is_ok(),
            _ = stop.wait_for(|stopped| *stopped) => false,
            _ = end.changed() => false,
        }
    }

    /// Step 11: the terminal error in the plugin's stream format.
    fn terminal(&mut self, reason: &'static str, certificate: &SignedCertificate) {
        let error = self.progress.marks().error;
        let message = match (reason, &error) {
            ("ended_by_seller", _) => "the request was ended before the provider finished",
            ("decode_error", _) => "the plugin could not decode the provider response",
            (_, Some(_)) => "the provider reported an error",
            (_, None) => "the provider stream ended without its end marker",
        };
        let (provider_code, raw) = match (reason, error) {
            ("provider_error", Some((provider_code, raw, _))) => (provider_code, raw),
            _ => (None, String::new()),
        };
        let error = json!({"code":reason, "message":message,
            "metadata":{"provider_code":provider_code, "raw":raw, "certificate":certificate}});
        let bytes = match self.job.profile.plugin.stream_format() {
            StreamFormat::OpenAiChatCompletions => {
                let chunk = json!({"error":error,
                    "choices":[{"index":0, "delta":{"content":""}, "finish_reason":"error"}]});
                // A provider event cut by the interruption ends before this one.
                let separator = if event_boundary(&self.tail) {
                    ""
                } else {
                    "\n\n"
                };
                format!("{separator}data: {chunk}\n\n")
            }
        };
        self.push(Bytes::from(bytes));
    }

    /// Milliseconds from sending the request to `at`; 0 when nothing was sent.
    fn since(&self, at: Instant) -> u32 {
        self.sent.map_or(0, |sent| {
            u32::try_from(at.saturating_duration_since(sent).as_millis()).unwrap_or(u32::MAX)
        })
    }

    /// A refusal at this moment (section 12.3): status 4 before the first token,
    /// 5 after it; a provider error counts at the moment it came (section 11.2).
    fn refusal(&self) -> Tmu5 {
        let marks = self.progress.marks();
        let after_token = match &marks.error {
            Some((_, _, after_token)) => *after_token,
            None => marks.first.is_some(),
        };
        let first_token_ms = match (after_token, marks.first) {
            (true, Some((at, _))) => self.since(at),
            _ => 0,
        };
        // Sections 10.9 and 12.2: every admitted probe member signs status 2.
        let status = match (&self.job.tool, after_token) {
            (None, _) => 2,
            (Some(_), true) => 5,
            (Some(_), false) => 4,
        };
        self.job.certificate(
            status,
            self.code,
            Vec::new(),
            first_token_ms,
            self.since(Instant::now()),
        )
    }

    /// Step 13: the invoice of a response that meets every condition; `stopped` when the stop on
    /// SIGTERM came before the parser's outcome (section 12.3).
    fn invoice(&self, outcome: &Outcome, stopped: bool) -> Option<Tmu5> {
        let reported = &self.job.reported;
        if self.receipt.http_status != Some(200)
            || !self.finished
            || self.receipt.ended_by_seller
            || !outcome.terminated
            || outcome.error
            || !outcome
                .model_reported
                .as_ref()
                .map_or(self.job.operation.is_some(), |model| {
                    let versions = self.job.protected.is_none();
                    let named = |id: &String| id == model || versions && dated(id, model);
                    reported.iter().any(named)
                })
            || stopped
        {
            return None;
        }
        // Section 12.3: a request without a list, like a probe, is counted by the usual lines.
        let counts = match &self.job.sale {
            Some(sale) => sale.count(&self.job.asked, outcome)?,
            None => Sale::usual().count(&self.job.asked, outcome)?,
        };
        let marks = self.progress.marks();
        // Section 10.9: a probe signs status 2; section 11.2: `malformed` signs 6.
        let status = match (&self.job.tool, outcome.malformed) {
            (None, _) => 2,
            (Some(_), true) => 6,
            (Some(_), false) => 1,
        };
        Some(self.job.certificate(
            status,
            self.code,
            counts,
            marks.first.map_or(0, |(at, _)| self.since(at)),
            marks.last.map_or(0, |at| self.since(at)),
        ))
    }

    /// Signs a certificate into the receipt. The caller holds the generation's
    /// retirement read guard through publication.
    fn issue(&mut self, certificate: Tmu5, certified: bool) -> SignedCertificate {
        // A provider failure makes the affected qualification due for
        // recovery. The seller's existing status refresh can then claim
        // a group for the selected pair. A 401 invalidates the credential.
        let limited = (certificate.status, certificate.code) == (4, 429);
        // Probe certificates have status 2; an actual provider 401 still
        // invalidates the credential, not just this individual probe.
        if (self.job.tool.is_some() && (failure(&certificate) || limited))
            || certificate.code == 401
        {
            let profile = &self.job.profile;
            let session = profile.session.read().unwrap_or_else(|e| e.into_inner());
            if profile.current()
                && session
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &self.job.session))
            {
                let mut probes = profile.probe.lock().unwrap_or_else(|e| e.into_inner());
                if certificate.code == 401 {
                    probes.credential_refused = true;
                    probes.qualified.clear();
                    let running = probes.running.clone();
                    probes.invalidated.extend(running);
                    if let Some(latest) = probes.latest.as_object_mut() {
                        // A failed group stays published; only passes lose
                        // their meaning with the refused credential.
                        latest.retain(|_, group| group["at"].is_null() || group["ok"] != true);
                    }
                    probes.null_if_empty();
                } else {
                    let canonical = &self.job.model.canonical;
                    probes.qualified.remove(canonical);
                    // The provider quota is shared. A genuine ordinary 429
                    // invalidates any running trial of that provider; another
                    // model's ordinary failure invalidates its own trial.
                    if limited {
                        let running = probes.running.clone();
                        probes.invalidated.extend(running);
                    } else if probes.running.contains(canonical) {
                        probes.invalidated.insert(canonical.clone());
                    }
                    if !probes.running.contains(canonical) {
                        if let Some(latest) = probes.latest.as_object_mut() {
                            latest.remove(canonical);
                        }
                        probes.null_if_empty();
                    }
                }
            }
        }
        let signed = self.job.miner.keys.certify(&certificate);
        self.receipt.certified = certified;
        self.receipt.certificate = Some(signed.clone());
        self.issued = Some(certificate);
        signed
    }

    /// Steps 5 and 6: the error answer before any response head, with a
    /// status 4 certificate whose `code` is `code` or else the answer's status.
    fn refuse_before_head(&mut self, error: ApiError, code: Option<u16>) {
        self.code = code.unwrap_or(error.status().as_u16());
        let miner = self.job.miner.clone();
        let retired = miner.retired.read().unwrap_or_else(|e| e.into_inner());
        let error = if *retired {
            error
        } else {
            let certificate = self.refusal();
            error.with_certificate(self.issue(certificate, false))
        };
        if let Some(head) = self.head.take() {
            let _ = head.send(Err(error));
        }
    }

    /// Steps 13 and 14: the certificate and the receipt; the slots are released
    /// when the task ends.
    fn conclude(
        mut self,
        outcome: Option<(Outcome, bool)>,
        result: watch::Sender<Option<Envelope>>,
    ) -> Finished {
        // Retirement and the final signing/publication have one order. A
        // retired generation loses its pending certificate (market P3/P17).
        let miner = self.job.miner.clone();
        let retired = miner.retired.read().unwrap_or_else(|e| e.into_inner());
        if *retired {
            self.disconnect();
            return Finished {
                paid: false,
                certified: false,
                certificate: self.refusal(),
                usage: (None, None),
                unanswered: false,
                parameter: None,
                finished_at: now(),
                upstream_interval: None,
            };
        }
        // Section 12.3: whether the stop on SIGTERM came before the parser's outcome; without an
        // outcome there is neither an invoice nor a 200.
        let (mut outcome, stopped) =
            outcome.map_or((None, false), |(outcome, stopped)| (Some(outcome), stopped));
        self.receipt.first_token_at = self.progress.marks().first.map(|(_, at)| at);
        if let Some(outcome) = &mut outcome {
            self.receipt.model_reported = outcome.model_reported.clone();
            self.receipt.upstream_id = outcome.upstream_id.take();
            self.receipt.input_tokens = outcome.input_tokens;
            self.receipt.cached_tokens = outcome.cached_tokens;
            self.receipt.write_short_tokens = outcome.write_short_tokens;
            self.receipt.write_long_tokens = outcome.write_long_tokens;
            self.receipt.output_tokens = outcome.output_tokens;
            self.receipt.usage = outcome.usage.clone();
            self.receipt.provenance = outcome.provenance.take();
        }
        // Section 12.2: provider metadata that keeps the complete receipt from
        // fitting its bound makes an unqualified outcome; the parser left out
        // the fields over the bound, and here the largest remaining field is
        // left out until the receipt fits. The other fields stay as given.
        self.receipt.finished_at = now();
        if self.issued.is_none() {
            self.receipt.certificate = Some(SignedCertificate {
                preimage: hex::encode(self.refusal().preimage()),
                sig: "0".repeat(128),
            });
        }
        let mut oversized = outcome.as_ref().is_some_and(|outcome| outcome.oversized);
        while self.receipt.envelope_bytes() > RECEIPT_ENVELOPE_BYTES {
            oversized = true;
            let receipt = &mut self.receipt;
            let sizes = [
                receipt.usage.as_ref().map_or(0, |raw| raw.get().len()),
                receipt.provenance.as_ref().map_or(0, |raw| raw.get().len()),
                receipt.upstream_id.as_ref().map_or(0, String::len),
                receipt.model_reported.as_ref().map_or(0, String::len),
            ];
            let largest = (0..4).max_by_key(|&index| sizes[index]).unwrap_or(0);
            if sizes[largest] == 0 {
                break;
            }
            match largest {
                0 => {
                    receipt.usage = None;
                    receipt.input_tokens = None;
                    receipt.cached_tokens = None;
                    receipt.write_short_tokens = None;
                    receipt.write_long_tokens = None;
                    receipt.output_tokens = None;
                }
                1 => receipt.provenance = None,
                2 => receipt.upstream_id = None,
                _ => receipt.model_reported = None,
            }
        }
        let certificate = match self.issued {
            Some(issued) => issued,
            None => {
                let (certificate, certified) = match outcome
                    .as_ref()
                    .filter(|_| !oversized)
                    .and_then(|outcome| self.invoice(outcome, stopped))
                {
                    Some(invoice) => (invoice, true),
                    None => {
                        // Section 12.3: after a 200 head only a body finished to
                        // the protocol end without a provider error, before the
                        // stop, keeps 200.
                        let finished = outcome.as_ref().is_some_and(|outcome| outcome.terminated)
                            && self.progress.marks().error.is_none()
                            && !stopped;
                        if self.code == 200 && !finished {
                            self.code = 502;
                        }
                        (self.refusal(), false)
                    }
                };
                self.issue(certificate.clone(), certified);
                certificate
            }
        };
        let mut receipt = self.receipt;
        if let (true, Some(spelling)) = (receipt.certified, &mut self.spelling) {
            spelling.certified();
        }
        let delivered;
        {
            let mut delivery = self.delivery.lock().unwrap_or_else(|e| e.into_inner());
            delivery.accepting = false;
            receipt.complete = self.finished
                && self.acked
                && !delivery.disconnected
                && !*self.job.miner.stopping.borrow();
            receipt.response_sha256 = hex::encode(delivery.hash.clone().finalize());
            delivered = delivery.delivered;
        }
        receipt.finished_at = now();
        if let Ok(envelope) = self
            .job
            .miner
            .keys
            .envelope(b"tee-miner/v1/receipt", &receipt)
        {
            if let (Some(call), Some(package)) = (&self.job.protected, &self.package) {
                *package.lock().unwrap_or_else(|e| e.into_inner()) = protected_package(
                    &self.job.miner,
                    call,
                    &envelope,
                    self.passed,
                    delivered.then(|| receipt.response_sha256.clone()),
                    outcome.as_ref(),
                );
            }
            self.job
                .miner
                .records
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .published(&receipt.request_id, &envelope);
            result.send_replace(Some(envelope));
        }
        Finished {
            paid: receipt.first_token_at.is_some() || receipt.output_tokens.is_some(),
            certified: receipt.certified,
            certificate,
            usage: (receipt.input_tokens, receipt.output_tokens),
            unanswered: outcome.is_some_and(|outcome| outcome.unanswered),
            parameter: self.parameter,
            finished_at: receipt.finished_at,
            upstream_interval: self.upstream_interval,
        }
    }
}

/// Parser progress as the core uses it (section 11.2).
pub(crate) struct Observed {
    pub(crate) model: String,
    marks: Mutex<Marks>,
    /// Woken by the first provider error.
    error: Notify,
}

#[derive(Clone, Default)]
struct Marks {
    /// The first content event and the guest clock at it.
    first: Option<(Instant, u64)>,
    last: Option<Instant>,
    /// The last content had more than reasoning.
    visible: bool,
    /// The last byte of the provider, at first the sending of the request.
    arrived: Option<Instant>,
    /// The first provider error: its code, its text cut to 1 KiB, and whether
    /// it followed the first content event.
    error: Option<(Option<u32>, String, bool)>,
    /// The parser has read the end of the provider's protocol (section 11.2).
    terminated: bool,
}

impl Observed {
    fn new(model: &str) -> Self {
        Self {
            model: model.to_owned(),
            marks: Mutex::default(),
            error: Notify::new(),
        }
    }

    /// The provider sent something, or the request went to it.
    fn arrived(&self) {
        let mut marks = self.marks.lock().unwrap_or_else(|e| e.into_inner());
        marks.arrived = Some(Instant::now());
    }

    /// Section 10.6, step 8: what arrived within the last keep-alive interval.
    pub(crate) fn state(&self) -> &'static str {
        let marks = self.marks.lock().unwrap_or_else(|e| e.into_inner());
        let recent = |at: Option<Instant>| at.is_some_and(|at| at.elapsed() < KEEP_ALIVE);
        match (recent(marks.last), recent(marks.arrived)) {
            (true, _) if marks.visible => "writing",
            (true, _) => "thinking",
            (false, true) => "working",
            (false, false) => "silent",
        }
    }

    fn marks(&self) -> Marks {
        self.marks.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

struct Observer(Arc<Observed>);

impl Progress for Observer {
    fn content(&mut self) {
        let at = Instant::now();
        let mut marks = self.0.marks.lock().unwrap_or_else(|e| e.into_inner());
        marks.first.get_or_insert_with(|| (at, now()));
        marks.last = Some(at);
        marks.visible = false;
    }

    fn visible(&mut self) {
        let mut marks = self.0.marks.lock().unwrap_or_else(|e| e.into_inner());
        marks.visible = true;
    }

    fn provider_error(&mut self, error: ProviderError) {
        let mut marks = self.0.marks.lock().unwrap_or_else(|e| e.into_inner());
        if marks.error.is_none() {
            let raw = truncated(&error.raw, RAW_LIMIT).to_owned();
            marks.error = Some((error.provider_code, raw, marks.first.is_some()));
            drop(marks);
            self.0.error.notify_one();
        }
    }

    fn terminated(&mut self) {
        self.0
            .marks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .terminated = true;
    }
}

fn truncated(text: &str, limit: usize) -> &str {
    let mut end = text.len().min(limit);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The `OpenAiChatCompletions` end marker (section 10.6, step 11): the event
/// `data: [DONE]` or `data:[DONE]` followed by an empty line, with `\n`,
/// `\r\n` or `\r` as every line ending. A `\r` ends a line only once the
/// next byte is known, as in the plugin's SSE parser. `Some(true)` when
/// `bytes` begin with the complete marker, `Some(false)` when they are a
/// beginning of it, `None` otherwise.
fn done_event(bytes: &[u8]) -> Option<bool> {
    let eat = |bytes: &'static [u8], rest: &[u8]| -> Result<usize, bool> {
        match rest.starts_with(bytes) {
            true => Ok(bytes.len()),
            false => Err(bytes.starts_with(rest)),
        }
    };
    let mut rest = match eat(b"data:", bytes) {
        Ok(len) => &bytes[len..],
        Err(beginning) => return beginning.then_some(false),
    };
    rest = rest.strip_prefix(b" ").unwrap_or(rest);
    rest = match eat(b"[DONE]", rest) {
        Ok(len) => &rest[len..],
        Err(beginning) => return beginning.then_some(false),
    };
    for _ in 0..2 {
        rest = match rest {
            [] | [b'\r'] => return Some(false),
            [b'\r', b'\n', more @ ..] | [b'\n', more @ ..] | [b'\r', more @ ..] => more,
            _ => return None,
        };
    }
    Some(true)
}

/// Whether the bytes queued for the seller end at an SSE event boundary: with
/// two line endings, each `\n`, `\r\n` or `\r`. Every caller asks before a
/// byte other than `\n`, so a last `\r` ends its line.
fn event_boundary(tail: &[u8]) -> bool {
    fn line_end(bytes: &[u8]) -> Option<&[u8]> {
        bytes
            .strip_suffix(b"\r\n")
            .or_else(|| bytes.strip_suffix(b"\n"))
            .or_else(|| bytes.strip_suffix(b"\r"))
    }
    tail.is_empty()
        || line_end(tail).is_some_and(|rest| rest.is_empty() || line_end(rest).is_some())
}

/// The parser's task; it ends with the `Outcome` and whether the stop on SIGTERM came before it.
struct ParserTask(JoinHandle<(Outcome, bool)>);

impl ParserTask {
    /// Step 12: aborts the parser and waits until it has stopped; only a parser
    /// that finished before the abort gives its `Outcome`.
    async fn stop(task: Option<Self>) -> Option<(Outcome, bool)> {
        let mut task = task?;
        task.0.abort();
        (&mut task.0).await.ok()
    }
}

impl Drop for ParserTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct DeliveryState {
    hash: Sha256,
    /// Bytes queued for the seller and not yet taken by its connection.
    buffered: usize,
    accepting: bool,
    disconnected: bool,
    /// X6: response bytes were delivered.
    delivered: bool,
}

impl Default for DeliveryState {
    fn default() -> Self {
        Self {
            hash: Sha256::new(),
            buffered: 0,
            accepting: true,
            disconnected: false,
            delivered: false,
        }
    }
}

/// What the seller's body gets; the sender of an end learns that every
/// byte before it was taken.
enum Delivery {
    Chunk(Bytes),
    Failure(oneshot::Sender<()>),
    End(oneshot::Sender<()>),
}

struct DeliveryStream {
    receiver: mpsc::UnboundedReceiver<Delivery>,
    delivery: Arc<Mutex<DeliveryState>>,
    retired: Arc<RwLock<bool>>,
    finished: bool,
    room: Arc<Notify>,
}

impl Drop for DeliveryStream {
    fn drop(&mut self) {
        if !self.finished {
            let mut delivery = self.delivery.lock().unwrap_or_else(|e| e.into_inner());
            delivery.disconnected = true;
            delivery.accepting = false;
        }
        self.room.notify_one();
    }
}

impl Stream for DeliveryStream {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.receiver.poll_recv(cx) {
            Poll::Ready(Some(Delivery::Chunk(bytes))) => {
                // Reject queued bytes of retired keys. The outer Handoff body
                // keeps its permit until Hyper takes this frame.
                let retired = self.retired.read().unwrap_or_else(|e| e.into_inner());
                let mut delivery = self.delivery.lock().unwrap_or_else(|e| e.into_inner());
                delivery.buffered = delivery.buffered.saturating_sub(bytes.len());
                self.room.notify_one();
                if *retired || !delivery.accepting {
                    return Poll::Ready(None);
                }
                delivery.hash.update(&bytes);
                delivery.delivered |= !bytes.is_empty();
                Poll::Ready(Some(Ok(bytes)))
            }
            Poll::Ready(Some(Delivery::End(ack))) => {
                self.finished = true;
                self.receiver.close();
                let _ = ack.send(());
                Poll::Ready(None)
            }
            Poll::Ready(Some(Delivery::Failure(ack))) => {
                self.finished = true;
                self.receiver.close();
                let mut delivery = self.delivery.lock().unwrap_or_else(|e| e.into_inner());
                delivery.disconnected = true;
                delivery.accepting = false;
                let _ = ack.send(());
                Poll::Ready(None)
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}
