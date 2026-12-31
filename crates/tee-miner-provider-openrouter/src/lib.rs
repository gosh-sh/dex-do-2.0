//! The OpenRouter provider plugin; its plugin canon is specs/plugins/OpenRouter_Plugin.md.

use async_trait::async_trait;
use bytes::Bytes;
use eventsource_stream::Eventsource;
use futures_util::{FutureExt, StreamExt};
use http::{header, HeaderValue, Method};
use serde::{Deserialize, Deserializer};
use serde_json::{value::RawValue, Map, Number, Value};
use std::{collections::BTreeMap, convert::Infallible, panic::AssertUnwindSafe};
use tee_miner_provider_api::{
    is_content, is_visible, Body, CacheWrites, Head, KeyOrigin, ModelEntry, OperationHandle,
    Origins, Outcome, Parser, PluginError, Prepared, Profile, Progress, ProviderError,
    ProviderPlugin, Request, SecretRedactor, Session, Spend, SpendScope, StreamFormat,
    RECEIPT_ENVELOPE_BYTES,
};
use zeroize::Zeroizing;

const NONSTREAM_LIMIT: usize = 16 * 1024 * 1024;

pub struct OpenRouter;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    management_key: Zeroizing<String>,
    #[serde(default, deserialize_with = "key_limit")]
    key_limit_usd: Option<Number>,
}

fn key_limit<'de, D: Deserializer<'de>>(de: D) -> Result<Option<Number>, D::Error> {
    let limit = Number::deserialize(de)?;
    if !limit
        .as_f64()
        .is_some_and(|limit| limit.is_finite() && limit > 0.0)
    {
        return Err(serde::de::Error::custom("invalid key limit"));
    }
    Ok(Some(limit))
}

#[derive(Deserialize)]
struct CreatedKey {
    data: KeyData,
    key: Zeroizing<String>,
}

#[derive(Deserialize)]
struct KeyData {
    hash: String,
}

fn bearer(key: &str) -> Result<HeaderValue, ()> {
    if key.is_empty() {
        return Err(());
    }
    let mut value = Zeroizing::new(Vec::with_capacity(key.len() + 7));
    value.extend_from_slice(b"Bearer ");
    value.extend_from_slice(key.as_bytes());
    // Header clones retain this owner and wipe it when the last clone drops.
    let mut header = HeaderValue::from_maybe_shared(Bytes::from_owner(value)).map_err(|_| ())?;
    header.set_sensitive(true);
    Ok(header)
}

fn session_key(session: &Session) -> Result<&Zeroizing<String>, PluginError> {
    session
        .state
        .downcast_ref::<Zeroizing<String>>()
        .ok_or_else(|| PluginError::Transport("invalid OpenRouter session".into()))
}

fn request(method: Method, path: &str, authorization: HeaderValue, body: Vec<u8>) -> Request {
    Request {
        origin: "api".into(),
        subdomain: None,
        method,
        path: path.into(),
        headers: vec![(header::AUTHORIZATION, authorization)],
        body,
    }
}

#[async_trait]
impl ProviderPlugin for OpenRouter {
    fn name(&self) -> &'static str {
        "openrouter"
    }

    fn stream_format(&self) -> StreamFormat {
        StreamFormat::OpenAiChatCompletions
    }

    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        if profile.origins.len() != 1
            || profile.origins.get("api").map(String::as_str) != Some("https://openrouter.ai")
            || profile
                .params
                .as_object()
                .is_none_or(|params| !params.is_empty())
        {
            return Err("OpenRouter requires its fixed api origin and empty params".into());
        }
        // OpenRouter plugin canon section 1: a region is enforced by the endpoint slugs
        // `provider/.../<region>` of that region in `provider.only`.
        if let Some(region) = &profile.region {
            let only = profile
                .request_overrides
                .as_ref()
                .and_then(|overrides| overrides.pointer("/provider/only"))
                .and_then(Value::as_array);
            if !only.is_some_and(|only| {
                !only.is_empty()
                    && only.iter().all(|slug| {
                        slug.as_str()
                            .and_then(|slug| slug.rsplit_once('/'))
                            .is_some_and(|(endpoint, last)| !endpoint.is_empty() && last == region)
                    })
            }) {
                return Err(
                    "an OpenRouter region requires provider.only endpoints of that region".into(),
                );
            }
        }
        Ok(())
    }

    async fn activate(
        &self,
        net: &Origins,
        _profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError> {
        let parsed: Credential = serde_json::from_slice(&credential)
            .map_err(|_| PluginError::BadCredential("invalid OpenRouter credential".into()))?;
        drop(credential);
        let credential = parsed;
        let authorization = bearer(&credential.management_key)
            .map_err(|_| PluginError::BadCredential("invalid OpenRouter management key".into()))?;
        let mut body = serde_json::json!({
            "name": format!("tee-miner-{}", hex::encode(&net.miner_pubkey()[..8]))
        });
        if let Some(limit) = &credential.key_limit_usd {
            body["limit"] = Value::Number(limit.clone());
        }
        let mut request = request(
            Method::POST,
            "/api/v1/keys",
            authorization,
            serde_json::to_vec(&body)
                .map_err(|_| PluginError::BadCredential("invalid OpenRouter key limit".into()))?,
        );
        request.headers.push((
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        ));
        // Management credentials are needed only for this request.
        drop(credential);
        let (head, body) = net.send(request).await?;
        // Origins retains a wiping owner for the raw key response. Borrow it
        // directly; converting this owner-backed Bytes into a Vec would copy it.
        if head.status != 201 {
            return Err(PluginError::Provider(head.status));
        }
        let created: CreatedKey =
            serde_json::from_slice(&body).map_err(|_| PluginError::Provider(head.status))?;
        if created.data.hash.is_empty() || bearer(&created.key).is_err() {
            return Err(PluginError::Provider(head.status));
        }
        Ok(Session {
            key_origin: KeyOrigin::Miner,
            key_id: Some(created.data.hash),
            state: Box::new(created.key),
        })
    }

    async fn prepare(
        &self,
        _net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        mut body: Value,
        stream: bool,
        cache_long_s: u32,
        _operation: OperationHandle,
    ) -> Result<Prepared, PluginError> {
        let object = body.as_object_mut().ok_or_else(|| {
            PluginError::BadRequest("OpenRouter body must be a JSON object".into())
        })?;
        object.insert("model".into(), Value::String(model.provider_model.clone()));
        object.insert("stream".into(), Value::Bool(stream));
        if profile.data_policy.as_deref() == Some("no_retention") {
            let provider = object
                .entry("provider")
                .or_insert_with(|| Value::Object(Default::default()));
            if !provider.is_object() {
                *provider = Value::Object(Default::default());
            }
            provider["data_collection"] = Value::String("deny".into());
            provider["zdr"] = Value::Bool(true);
        }
        let key = session_key(session)?;
        let invalid = || PluginError::BadCredential("invalid OpenRouter working key".into());
        let authorization = bearer(key).map_err(|_| invalid())?;
        let decoder = SecretRedactor::new(key.as_bytes()).ok_or_else(invalid)?;
        let mut request = request(
            Method::POST,
            "/api/v1/chat/completions",
            authorization,
            serde_json::to_vec(&body)
                .map_err(|_| PluginError::BadRequest("invalid OpenRouter body".into()))?,
        );
        request.headers.push((
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        ));
        let writes = CacheWrites::new(&body, cache_long_s);
        Ok(Prepared {
            request,
            stream,
            decoder: Some(Box::new(decoder)),
            parser: Box::new(OpenRouterParser { stream, writes }),
        })
    }

    async fn spend(
        &self,
        net: &Origins,
        _profile: &Profile,
        session: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        let key = session_key(session)?;
        let authorization = bearer(key)
            .map_err(|_| PluginError::Transport("invalid OpenRouter working key".into()))?;
        let (head, body) = net
            .read(request(
                Method::GET,
                "/api/v1/key",
                authorization,
                Vec::new(),
            ))
            .await?;
        if head.status != 200 {
            return Err(PluginError::Provider(head.status));
        }
        checked_object(&body)
            .map_err(|_| PluginError::Provider(head.status))?
            .ok_or(PluginError::Provider(head.status))?;
        let object = raw_members(&body);
        let data = object
            .get("data")
            .filter(|data| is_object(data))
            .ok_or(PluginError::Provider(head.status))?;
        // Technical specification section 11.2, rule 2: a report that echoes the
        // working key gets every whole occurrence of it replaced.
        let data = RawValue::from_string(data.get().replace(key.as_str(), "[REDACTED]"))
            .map_err(|_| PluginError::Provider(head.status))?;
        Ok(Some(Spend {
            scope: SpendScope::Key,
            data,
        }))
    }
}

type RawObject<'a> = BTreeMap<String, &'a RawValue>;

/// A JSON object, parsed once with serde_json's recursion limit. serde_json
/// decodes an object whose first member is named
/// `$serde_json::private::RawValue` as the JSON in that member's string, so
/// such an object at the top or in `id`, `model`, `error` or `choices` is read
/// as that JSON; only the provider writes member names.
fn checked_object(bytes: &[u8]) -> Result<Option<Map<String, Value>>, serde_json::Error> {
    match serde_json::from_slice(bytes)? {
        Value::Object(object) => Ok(Some(object)),
        _ => Ok(None),
    }
}

/// The exact members of an object that `checked_object` accepted. RawValue
/// skips nested values without enforcing serde_json's recursion limit, so it
/// borrows only bytes that were already checked.
fn raw_members(bytes: &[u8]) -> RawObject<'_> {
    serde_json::from_slice(bytes).unwrap_or_default()
}

struct OpenRouterParser {
    stream: bool,
    writes: CacheWrites,
}

#[async_trait]
impl Parser for OpenRouterParser {
    async fn parse(
        &mut self,
        _net: &Origins,
        _session: &Session,
        _head: &Head,
        body: Body,
        progress: &mut dyn Progress,
    ) -> Outcome {
        if self.stream {
            parse_sse_body(body, self.writes, progress).await
        } else {
            parse_json_body(body, self.writes, progress).await
        }
    }
}

fn empty_outcome() -> Outcome {
    Outcome {
        terminated: false,
        error: false,
        upstream_id: None,
        model_reported: None,
        usage: None,
        input_tokens: None,
        output_tokens: None,
        provenance: None,
        ..Outcome::default()
    }
}

/// Technical section 12.2: metadata of `len` bytes that cannot fit the
/// receipt bound is not allocated and makes the outcome unqualified.
fn fits(outcome: &mut Outcome, len: usize) -> bool {
    outcome.oversized |= len > RECEIPT_ENVELOPE_BYTES;
    len <= RECEIPT_ENVELOPE_BYTES
}

fn is_object(raw: &RawValue) -> bool {
    raw.get().starts_with('{')
}

fn field<T: serde::de::DeserializeOwned>(object: &RawObject<'_>, name: &str) -> Option<T> {
    object
        .get(name)
        .and_then(|raw| serde_json::from_str(raw.get()).ok())
}

fn record_usage(
    outcome: &mut Outcome,
    writes: CacheWrites,
    object: &Map<String, Value>,
    bytes: &[u8],
) {
    let text = |name| object.get(name).and_then(Value::as_str);
    outcome.upstream_id = text("id")
        .filter(|id| fits(outcome, id.len()))
        .map(str::to_owned);
    outcome.model_reported = text("model")
        .filter(|model| fits(outcome, model.len()))
        .map(str::to_owned);
    // The usage is kept byte for byte (OpenRouter plugin canon section 6).
    // Decided from the raw bytes: serde_json decodes an object whose first
    // member is named `$serde_json::private::RawValue` as another value.
    outcome.usage = object
        .contains_key("usage")
        .then(|| {
            tee_miner_provider_api::whole::metadata(bytes)
                .get("usage")
                .copied()
        })
        .flatten()
        .filter(|usage| is_object(usage) && fits(outcome, usage.get().len()))
        .map(|usage| usage.to_owned());
    let usage = outcome
        .usage
        .as_ref()
        .and_then(|usage| serde_json::from_str::<RawObject<'_>>(usage.get()).ok());
    outcome.input_tokens = usage
        .as_ref()
        .and_then(|usage| field(usage, "prompt_tokens"));
    outcome.output_tokens = usage
        .as_ref()
        .and_then(|usage| field(usage, "completion_tokens"));
    // OpenRouter plugin canon section 6: zero when the provider reports no cache reads.
    let details = usage
        .as_ref()
        .and_then(|usage| usage.get("prompt_tokens_details"))
        .copied();
    let cached = details
        .and_then(|details| serde_json::from_str::<RawObject<'_>>(details.get()).ok())
        .and_then(|details| details.get("cached_tokens").copied());
    outcome.cached_tokens = match cached {
        Some(cached) => serde_json::from_str(cached.get()).ok(),
        None => usage.is_some().then_some(0),
    };
    if usage.is_some() {
        (outcome.write_short_tokens, outcome.write_long_tokens) = writes.split(details);
    }
}

/// An `error` field reported by the provider (OpenRouter plugin canon section 6).
fn provider_error(error: &Value) -> ProviderError {
    ProviderError {
        provider_code: error["code"]
            .as_u64()
            .and_then(|code| u32::try_from(code).ok()),
        raw: error["message"].as_str().unwrap_or_default().to_owned(),
    }
}

/// Whether one function call has a non-empty name and arguments that parse as
/// a JSON object (OpenRouter plugin canon section 6, `malformed`).
fn sound_call(name: &str, arguments: &str) -> bool {
    !name.is_empty()
        && serde_json::from_str::<Value>(arguments).is_ok_and(|value| value.is_object())
}

/// The number of a streamed function call within `choice`. The format numbers each call. Google
/// leaves the number out and sends each call whole, so there a call that names its function is
/// another one; an unnamed part continues the last call.
fn call_index(calls: &BTreeMap<(u64, u64), (String, String)>, choice: u64, call: &Value) -> u64 {
    call["index"].as_u64().unwrap_or_else(|| {
        let last = calls.range((choice, 0)..=(choice, u64::MAX)).next_back();
        let named = call["function"]["name"]
            .as_str()
            .is_some_and(|name| !name.is_empty());
        last.map_or(0, |((_, index), _)| index.saturating_add(named.into()))
    })
}

#[cfg(test)]
struct Ignored;

#[cfg(test)]
impl Progress for Ignored {
    fn content(&mut self) {}
    fn provider_error(&mut self, _: ProviderError) {}
    fn terminated(&mut self) {}
}

#[cfg(test)]
async fn parse_json(body: Body) -> Outcome {
    parse_json_body(body, CacheWrites::default(), &mut Ignored).await
}

async fn parse_json_body(
    mut body: Body,
    writes: CacheWrites,
    progress: &mut dyn Progress,
) -> Outcome {
    let mut outcome = empty_outcome();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.next().await {
        if chunk.len() > NONSTREAM_LIMIT - bytes.len() {
            return outcome;
        }
        bytes.extend_from_slice(&chunk);
    }
    match tee_miner_provider_api::whole::chat_object(&bytes) {
        Ok(object) => {
            outcome.terminated = true;
            progress.terminated();
            match object.as_ref().and_then(|object| object.get("error")) {
                Some(error) => {
                    outcome.error = true;
                    progress.provider_error(provider_error(error));
                }
                // Technical section 11.2: one content event once the body is parsed.
                None => progress.content(),
            }
            if let Some(object) = object {
                record_usage(&mut outcome, writes, &object, &bytes);
                outcome.malformed = object
                    .get("choices")
                    .and_then(Value::as_bool)
                    .unwrap_or_default();
            }
        }
        Err(_) => outcome.error = true,
    }
    outcome
}

#[cfg(test)]
async fn parse_sse(body: Body) -> Outcome {
    parse_sse_body(body, CacheWrites::default(), &mut Ignored).await
}

async fn parse_sse_body(body: Body, writes: CacheWrites, progress: &mut dyn Progress) -> Outcome {
    AssertUnwindSafe(parse_sse_inner(body, writes, progress))
        .catch_unwind()
        .await
        .unwrap_or_else(|_| {
            let mut outcome = empty_outcome();
            outcome.error = true;
            outcome
        })
}

async fn parse_sse_inner(body: Body, writes: CacheWrites, progress: &mut dyn Progress) -> Outcome {
    // The prefix read below may already see the end; the chained rest polls again.
    let mut body = body.fuse();
    let mut outcome = empty_outcome();
    // Streamed function calls by (choice index, call index): name and arguments.
    let mut calls: BTreeMap<(u64, u64), (String, String)> = BTreeMap::new();
    // eventsource-stream 0.2.3 slices a leading UTF-8 BOM at byte 1 and panics.
    // Remove that optional three-byte prefix before its normal SSE parser.
    let mut prefix = Vec::new();
    while prefix.len() < 3 {
        match body.next().await {
            Some(chunk) => prefix.extend_from_slice(&chunk),
            None => break,
        }
    }
    if prefix.starts_with(b"\xef\xbb\xbf") {
        prefix.drain(..3);
    }
    let mut events = futures_util::stream::iter([Ok::<_, Infallible>(Bytes::from(prefix))])
        .chain(body.map(Ok))
        .eventsource();
    while let Some(event) = events.next().await {
        let event = match event {
            Ok(event) => event,
            Err(_) => {
                outcome.error = true;
                continue;
            }
        };
        outcome.error |= event.event == "error";
        if event.data == "[DONE]" {
            outcome.terminated = true;
            progress.terminated();
            continue;
        }
        match checked_object(event.data.as_bytes()) {
            Ok(Some(object)) => {
                if let Some(error) = object.get("error") {
                    outcome.error = true;
                    progress.provider_error(provider_error(error));
                }
                let choices = object.get("choices").unwrap_or(&Value::Null);
                let mut content = false;
                for (position, choice) in choices.as_array().into_iter().flatten().enumerate() {
                    let delta = &choice["delta"];
                    content |= is_content(delta);
                    let Some(deltas) = delta["tool_calls"].as_array() else {
                        continue;
                    };
                    let choice = choice["index"].as_u64().unwrap_or(position as u64);
                    for call in deltas {
                        let index = call_index(&calls, choice, call);
                        let (name, arguments) = calls.entry((choice, index)).or_default();
                        name.push_str(call["function"]["name"].as_str().unwrap_or_default());
                        arguments
                            .push_str(call["function"]["arguments"].as_str().unwrap_or_default());
                    }
                }
                if content {
                    progress.content();
                    if choices
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|choice| is_visible(&choice["delta"]))
                    {
                        progress.visible();
                    }
                }
                if object.contains_key("usage") {
                    record_usage(&mut outcome, writes, &object, event.data.as_bytes());
                }
            }
            Ok(None) => {}
            Err(_) => outcome.error = true,
        }
    }
    outcome.malformed |= calls
        .values()
        .any(|(name, arguments)| !sound_call(name, arguments));
    outcome
}

#[cfg(test)]
mod tests;
