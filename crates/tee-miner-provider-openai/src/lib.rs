//! The shared OpenAI-compatible provider adapter (technical sections 4, 11.3
//! and 11.6). A provider is the operator's granted canonical HTTPS endpoint,
//! not a plugin of its own: `profile` turns that endpoint into the profile of
//! this adapter, and activation discovers its models through `GET /models`.

use async_trait::async_trait;
use bytes::Bytes;
use eventsource_stream::Eventsource;
use futures_util::{FutureExt, StreamExt};
use http::{header, HeaderValue, Method};
use serde::Deserialize;
use serde_json::{value::RawValue, Map, Value};
use std::{collections::BTreeMap, convert::Infallible, panic::AssertUnwindSafe};
use tee_miner_provider_api::{
    endpoint::{canonical_endpoint, model_id},
    Body, Head, KeyOrigin, ModelEntry, OperationHandle, Origins, Outcome, Parser, PluginError,
    Prepared, Profile, Progress, ProviderError, ProviderPlugin, Request, SecretRedactor, Session,
    Spend, StreamFormat, RECEIPT_ENVELOPE_BYTES,
};
use zeroize::Zeroizing;

const NONSTREAM_LIMIT: usize = 16 * 1024 * 1024;

/// The name of the one shared OpenAI-compatible adapter (technical section 11.3).
pub const ADAPTER: &str = "openai-chat-completions";

pub struct OpenAiCompatible;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    /// The signed grant's exact endpoint (technical section 11.6); never a
    /// choice of another endpoint.
    base_url: String,
    api_key: Zeroizing<String>,
}

/// The session state: the user's working key and the model IDs that the
/// provider listed for it at activation, with any positive context length
/// that its authenticated metadata reported (technical sections 4 and 11.3).
struct Working {
    key: Zeroizing<String>,
    models: BTreeMap<String, Option<u32>>,
}

/// Request fields that the adapter itself sets (technical section 11.3); a
/// profile's `request_overrides` may not name them.
const PINNED_FIELDS: [&str; 4] = ["model", "n", "stream", "stream_options"];

/// The profile of the granted canonical endpoint `url` (technical section 4):
/// its id is the endpoint, its one origin `api` the endpoint's scheme, host
/// and port, and its fixed base path the rest. Region and data policy are
/// unknown, never a protected or no-retention claim.
pub fn profile(url: &str) -> Result<Profile, String> {
    let (origin, base_path) = split_base_url(url)?;
    let profile = Profile {
        id: url.to_owned(),
        origins: BTreeMap::from([("api".to_owned(), origin)]),
        params: serde_json::json!({ "base_path": base_path }),
        region: None,
        data_policy: None,
        request_overrides: None,
    };
    OpenAiCompatible.check_profile(&profile)?;
    Ok(profile)
}

/// The models that the activation of `session` discovered, with their
/// reported context lengths; `None` for a session of another adapter.
pub fn discovered(session: &Session) -> Option<&BTreeMap<String, Option<u32>>> {
    session
        .state
        .downcast_ref::<Working>()
        .map(|working| &working.models)
}

/// The origin and base path of a canonical endpoint (technical section 4).
fn split_base_url(url: &str) -> Result<(String, String), String> {
    if !canonical_endpoint(url) {
        return Err("the endpoint is not a canonical HTTPS endpoint".into());
    }
    let rest = &url["https://".len()..];
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    Ok((format!("https://{authority}"), path.to_owned()))
}

fn base_path_of(profile: &Profile) -> &str {
    profile.params["base_path"].as_str().unwrap_or_default()
}

fn bearer(key: &str) -> Result<HeaderValue, ()> {
    if key.is_empty() {
        return Err(());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(key.len() + 7));
    bytes.extend_from_slice(b"Bearer ");
    bytes.extend_from_slice(key.as_bytes());
    // Header clones retain the wiping owner until the last clone drops.
    let mut value = HeaderValue::from_maybe_shared(Bytes::from_owner(bytes)).map_err(|_| ())?;
    value.set_sensitive(true);
    Ok(value)
}

/// The `data[].id` of a `GET /models` answer that are exact API model IDs,
/// each with its `context_length` when that is a positive u32 (technical
/// sections 4 and 11.3); other entries are not models of the market.
fn model_ids(body: &[u8]) -> Option<BTreeMap<String, Option<u32>>> {
    #[derive(Deserialize)]
    struct List {
        data: Vec<Entry>,
    }
    #[derive(Deserialize)]
    struct Entry {
        id: Value,
        #[serde(default)]
        context_length: Value,
    }
    let list: List = serde_json::from_slice(body).ok()?;
    Some(
        list.data
            .into_iter()
            .filter_map(|entry| {
                let id = entry.id.as_str().filter(|id| model_id(id))?.to_owned();
                let length = entry
                    .context_length
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n > 0);
                Some((id, length))
            })
            .collect(),
    )
}

#[async_trait]
impl ProviderPlugin for OpenAiCompatible {
    fn name(&self) -> &'static str {
        ADAPTER
    }
    fn stream_format(&self) -> StreamFormat {
        StreamFormat::OpenAiChatCompletions
    }

    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        let origin = profile.origins.get("api").map(String::as_str);
        let params = profile.params.as_object();
        let base_path = params
            .filter(|params| params.len() == 1)
            .and_then(|params| params.get("base_path"))
            .and_then(Value::as_str);
        let valid = profile.origins.len() == 1
            && origin.zip(base_path).is_some_and(|(origin, path)| {
                split_base_url(origin).is_ok_and(|(_, root)| root.is_empty())
                    && (path.is_empty() || canonical_endpoint(&format!("{origin}{path}")))
            })
            && profile
                .data_policy
                .as_deref()
                .is_none_or(|policy| matches!(policy, "unspecified" | "no_retention"))
            && profile.request_overrides.as_ref().is_none_or(|overrides| {
                overrides
                    .as_object()
                    .is_some_and(|fields| PINNED_FIELDS.iter().all(|f| !fields.contains_key(*f)))
            });
        if !valid {
            return Err("an OpenAI-compatible profile needs one api origin of a public DNS name, its base path, a known data policy if any and request overrides that pin nothing the adapter sets".into());
        }
        Ok(())
    }

    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError> {
        let parsed: Credential = serde_json::from_slice(&credential)
            .map_err(|_| PluginError::BadCredential("invalid provider credential".into()))?;
        // Technical sections 9.4 and 11.6: before any network use, the grant
        // must name the profile's endpoint exactly.
        let granted = format!(
            "{}{}",
            profile
                .origins
                .get("api")
                .map(String::as_str)
                .unwrap_or_default(),
            base_path_of(profile)
        );
        if parsed.base_url != granted {
            return Err(PluginError::BadCredential(
                "the credential names another base URL".into(),
            ));
        }
        let authorization = bearer(&parsed.api_key)
            .map_err(|_| PluginError::BadCredential("invalid provider api key".into()))?;
        // Technical section 10.9: discover the models of the user's key.
        let (head, body) = net
            .send(Request {
                origin: "api".into(),
                subdomain: None,
                method: Method::GET,
                path: format!("{}/models", base_path_of(profile)),
                headers: vec![(header::AUTHORIZATION, authorization)],
                body: Vec::new(),
            })
            .await?;
        match head.status {
            200 => {}
            401 | 403 => {
                return Err(PluginError::BadCredential(
                    "the provider refused the api key".into(),
                ))
            }
            status => return Err(PluginError::Provider(status)),
        }
        let models = model_ids(&body)
            .ok_or_else(|| PluginError::Transport("invalid provider model list".into()))?;
        Ok(Session {
            key_origin: KeyOrigin::Operator,
            key_id: None,
            state: Box::new(Working {
                key: parsed.api_key,
                models,
            }),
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
        _operation: OperationHandle,
    ) -> Result<Prepared, PluginError> {
        let working = session
            .state
            .downcast_ref::<Working>()
            .ok_or_else(|| PluginError::Transport("invalid provider session".into()))?;
        // Technical sections 4 and 11.3: a model is served only when the
        // provider listed it for this key.
        if !working.models.contains_key(&model.provider_model) {
            return Err(PluginError::BadRequest(
                "the provider does not list the model".into(),
            ));
        }
        let object = body
            .as_object_mut()
            .ok_or_else(|| PluginError::BadRequest("the body must be a JSON object".into()))?;
        object.insert("model".into(), Value::String(model.provider_model.clone()));
        object.remove("models");
        object.insert("n".into(), Value::from(1));
        object.insert("stream".into(), Value::Bool(stream));
        if stream {
            object.insert(
                "stream_options".into(),
                serde_json::json!({"include_usage": true}),
            );
        } else {
            object.remove("stream_options");
        }
        // Technical section 11.3: a profile's request_overrides are its route
        // restrictions; a body that extends or changes a member they fix
        // never reaches the provider.
        if let Some(Value::Object(fixed)) = &profile.request_overrides {
            if !fixed
                .iter()
                .all(|(name, patch)| keeps(object.get(name), patch))
            {
                return Err(PluginError::BadRequest(
                    "the body changes a member that the provider profile fixes".into(),
                ));
            }
        }
        let invalid = || PluginError::Transport("invalid provider working key".into());
        let authorization = bearer(&working.key).map_err(|_| invalid())?;
        let decoder = SecretRedactor::new(working.key.as_bytes()).ok_or_else(invalid)?;
        Ok(Prepared {
            request: Request {
                origin: "api".into(),
                subdomain: None,
                method: Method::POST,
                path: format!("{}/chat/completions", base_path_of(profile)),
                headers: vec![
                    (header::AUTHORIZATION, authorization),
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    ),
                ],
                body: serde_json::to_vec(&body)
                    .map_err(|_| PluginError::BadRequest("invalid request body".into()))?,
            },
            stream,
            decoder: Some(Box::new(decoder)),
            parser: Box::new(ChatParser { stream }),
        })
    }

    async fn spend(
        &self,
        _net: &Origins,
        _profile: &Profile,
        _session: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        Ok(None)
    }

    fn probe_body(&self) -> Value {
        serde_json::json!({"messages":[{"role":"user","content":"Reply with the single word OK."}],"max_tokens":64})
    }
}

/// Whether `member` is exactly what the merge patch `patch` makes of an
/// absent member: null removes it, an object fixes all of its members.
fn keeps(member: Option<&Value>, patch: &Value) -> bool {
    match (member, patch) {
        (None, Value::Null) => true,
        (Some(Value::Object(member)), Value::Object(patch)) => {
            member.keys().all(|name| patch.contains_key(name))
                && patch
                    .iter()
                    .all(|(name, patch)| keeps(member.get(name), patch))
        }
        (Some(member), patch) => !patch.is_object() && !patch.is_null() && member == patch,
        (None, _) => false,
    }
}

type RawObject<'a> = BTreeMap<String, &'a RawValue>;

/// Technical section 12.2: the receipt metadata members, whose borrowed
/// extent is measured before any of them is materialized.
const METADATA: [&str; 4] = ["id", "model", "usage", "x_groq"];

/// A JSON object, parsed once with serde_json's recursion limit. serde_json
/// decodes an object whose first member is named
/// `$serde_json::private::RawValue` as the JSON in that member's string, so
/// such an object at the top or in `id`, `model`, `error` or `choices` is read
/// as that JSON; only the provider writes member names.
///
/// Technical section 12.2: a metadata member over the receipt bound is
/// measured on the borrowed bytes and stays null in the object; an `id` or
/// `model` over it sets `oversized`, a usage over it is found by
/// `record_usage`.
fn checked_object(
    bytes: &[u8],
    oversized: &mut bool,
) -> Result<Option<Map<String, Value>>, serde_json::Error> {
    let members = raw_members(bytes);
    let large = |name: &str| {
        METADATA.contains(&name)
            && members
                .get(name)
                .is_some_and(|raw| raw.get().len() > RECEIPT_ENVELOPE_BYTES)
    };
    if !METADATA.iter().any(|name| large(name)) {
        return match serde_json::from_slice(bytes)? {
            Value::Object(object) => Ok(Some(object)),
            _ => Ok(None),
        };
    }
    *oversized |= large("id") || large("model");
    members
        .iter()
        .map(|(name, raw)| {
            let value = match large(name) {
                true => Value::Null,
                false => serde_json::from_str(raw.get())?,
            };
            Ok((name.clone(), value))
        })
        .collect::<Result<_, _>>()
        .map(Some)
}

/// The exact members of an object. RawValue skips nested values iteratively,
/// without serde_json's recursion limit; `checked_object` enforces that
/// limit on every member it materializes.
fn raw_members(bytes: &[u8]) -> RawObject<'_> {
    serde_json::from_slice(bytes).unwrap_or_default()
}

struct ChatParser {
    stream: bool,
}

/// The response parser of this adapter. A plugin that sends the same OpenAI
/// Chat Completions body through its own decoder reads the decoded response
/// with it (technical section 11.2).
pub fn chat_parser(stream: bool) -> Box<dyn Parser> {
    Box::new(ChatParser { stream })
}

#[async_trait]
impl Parser for ChatParser {
    async fn parse(
        &mut self,
        _net: &Origins,
        _session: &Session,
        _head: &Head,
        body: Body,
        progress: &mut dyn Progress,
    ) -> Outcome {
        if self.stream {
            parse_sse_body(body, progress).await
        } else {
            parse_json_body(body, progress).await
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

fn record_usage(outcome: &mut Outcome, object: &Map<String, Value>, bytes: &[u8]) {
    let text = |name| {
        object
            .get(name)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
    };
    if let Some(id) = text("id").filter(|id| fits(outcome, id.len())) {
        outcome.upstream_id = Some(id.to_owned());
    }
    if let Some(model) = text("model").filter(|model| fits(outcome, model.len())) {
        outcome.model_reported = Some(model.to_owned());
    }
    if !object.contains_key("usage") && !object.contains_key("x_groq") {
        return;
    }
    // The usage is kept byte for byte (technical section 11.2). Groq reports
    // the usage of a stream in `x_groq.usage` with the meaning of `usage`; it
    // is the one qualified alternative of technical section 11.3.
    let object = raw_members(bytes);
    let groq = object
        .get("x_groq")
        .and_then(|value| serde_json::from_str::<RawObject<'_>>(value.get()).ok());
    let usage = groq
        .as_ref()
        .and_then(|object| object.get("usage"))
        .or_else(|| object.get("usage"));
    let Some(usage) = usage.filter(|usage| is_object(usage)) else {
        return;
    };
    if !fits(outcome, usage.get().len()) {
        return;
    }
    outcome.usage = Some((*usage).to_owned());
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
    // Technical specification section 11.2: zero when the provider reports no cache reads.
    let cached = usage
        .as_ref()
        .and_then(|usage| usage.get("prompt_tokens_details"))
        .and_then(|details| serde_json::from_str::<RawObject<'_>>(details.get()).ok())
        .and_then(|details| details.get("cached_tokens").copied());
    outcome.cached_tokens = match cached {
        Some(cached) => serde_json::from_str(cached.get()).ok(),
        None => usage.is_some().then_some(0),
    };
}

/// An `error` field reported by the provider (Technical specification section 11.2).
fn provider_error(error: &Value) -> ProviderError {
    ProviderError {
        provider_code: error["code"]
            .as_u64()
            .and_then(|code| u32::try_from(code).ok()),
        raw: error["message"].as_str().unwrap_or_default().to_owned(),
    }
}

/// Whether one function call has a non-empty name and arguments that parse as
/// a JSON object (Technical specification section 11.2, `malformed`).
fn sound_call(name: &str, arguments: &str) -> bool {
    !name.is_empty()
        && serde_json::from_str::<Value>(arguments).is_ok_and(|value| value.is_object())
}

async fn parse_json_body(mut body: Body, progress: &mut dyn Progress) -> Outcome {
    let mut outcome = empty_outcome();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.next().await {
        if chunk.len() > NONSTREAM_LIMIT - bytes.len() {
            return outcome;
        }
        bytes.extend_from_slice(&chunk);
    }
    match checked_object(&bytes, &mut outcome.oversized) {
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
                record_usage(&mut outcome, &object, &bytes);
                let choices = object.get("choices").unwrap_or(&Value::Null);
                outcome.malformed = choices
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|choice| choice["message"]["tool_calls"].as_array())
                    .flatten()
                    .any(|call| {
                        !sound_call(
                            call["function"]["name"].as_str().unwrap_or_default(),
                            call["function"]["arguments"].as_str().unwrap_or_default(),
                        )
                    });
            }
        }
        Err(_) => outcome.error = true,
    }
    outcome
}

async fn parse_sse_body(body: Body, progress: &mut dyn Progress) -> Outcome {
    AssertUnwindSafe(parse_sse_inner(body, progress))
        .catch_unwind()
        .await
        .unwrap_or_else(|_| {
            let mut outcome = empty_outcome();
            outcome.error = true;
            outcome
        })
}

async fn parse_sse_inner(body: Body, progress: &mut dyn Progress) -> Outcome {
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
        if event.event == "error" {
            outcome.error = true;
            // Event errors without a nested error object still reach the core.
            if !checked_object(event.data.as_bytes(), &mut outcome.oversized)
                .ok()
                .flatten()
                .is_some_and(|object| object.contains_key("error"))
            {
                progress.provider_error(ProviderError {
                    provider_code: None,
                    raw: event.data.clone(),
                });
            }
        }
        if event.data == "[DONE]" {
            outcome.terminated = true;
            progress.terminated();
            continue;
        }
        match checked_object(event.data.as_bytes(), &mut outcome.oversized) {
            Ok(Some(object)) => {
                if let Some(error) = object.get("error") {
                    outcome.error = true;
                    progress.provider_error(provider_error(error));
                }
                let choices = object.get("choices").unwrap_or(&Value::Null);
                let mut content = false;
                for (position, choice) in choices.as_array().into_iter().flatten().enumerate() {
                    let delta = &choice["delta"];
                    let text =
                        |name: &str| delta[name].as_str().is_some_and(|text| !text.is_empty());
                    content |= text("content") || text("reasoning");
                    let Some(deltas) = delta["tool_calls"].as_array() else {
                        continue;
                    };
                    content |= !deltas.is_empty();
                    let choice = choice["index"].as_u64().unwrap_or(position as u64);
                    for call in deltas {
                        let Some(index) = call["index"].as_u64() else {
                            outcome.malformed = true;
                            continue;
                        };
                        let (name, arguments) = calls.entry((choice, index)).or_default();
                        name.push_str(call["function"]["name"].as_str().unwrap_or_default());
                        arguments
                            .push_str(call["function"]["arguments"].as_str().unwrap_or_default());
                    }
                }
                if content {
                    progress.content();
                }
                record_usage(&mut outcome, &object, event.data.as_bytes());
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
