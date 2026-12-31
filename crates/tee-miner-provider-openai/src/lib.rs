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
use std::{
    collections::BTreeMap,
    convert::Infallible,
    panic::AssertUnwindSafe,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tee_miner_provider_api::{
    endpoint::{canonical_endpoint, market_model, model_id},
    form, is_content, is_visible, refused_parameter, sale, Body, CacheWrites, Head, KeyOrigin,
    ModelEntry, OperationHandle, Origins, Outcome, Parser, PluginError, Prepared, Profile,
    Progress, ProviderError, ProviderPlugin, Request, Respell, Respelled, SecretRedactor, Session,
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
    /// The learned spelling of each model's requests (technical section 11.3).
    forms: Forms,
    /// The read-only requests of the account state that the provider may have,
    /// and whether the one left is known to be its own.
    accounts: std::sync::Mutex<(Vec<Account>, bool)>,
}

/// A read-only request of the account state (technical section 11.3): its
/// path, at the root of the host or under the base URL, and the reading of its
/// answer: `None` for another form, else whether the account is used up.
#[derive(Clone, Copy)]
struct Account {
    path: &'static str,
    root: bool,
    empty: fn(&Value) -> Option<bool>,
}

/// An amount as a number or a string, and whether it is zero or less.
fn spent(amount: &Value) -> Option<bool> {
    let number = match amount {
        Value::String(text) => text.parse().ok()?,
        amount => amount.as_f64()?,
    };
    Some(number <= 0.0)
}

const ACCOUNTS: [Account; 6] = [
    // DeepSeek.
    Account {
        path: "/user/balance",
        root: true,
        empty: |answer| answer["is_available"].as_bool().map(|available| !available),
    },
    // Moonshot.
    Account {
        path: "/users/me/balance",
        root: false,
        empty: |answer| spent(&answer["data"]["available_balance"]),
    },
    // StepFun; a postpaid account has no rest.
    Account {
        path: "/accounts",
        root: false,
        empty: |answer| {
            let empty = spent(&answer["balance"])? && spent(&answer["total_voucher_balance"])?;
            (answer["object"] == "account").then_some(empty && answer["type"] == "prepaid")
        },
    },
    // SiliconFlow.
    Account {
        path: "/user/info",
        root: false,
        empty: |answer| spent(&answer["data"]["totalBalance"]),
    },
    // OpenRouter: the limit of the key; `null` is no limit.
    Account {
        path: "/key",
        root: false,
        empty: |answer| match answer["data"].get("limit_remaining")? {
            Value::Null => Some(false),
            rest => spent(rest),
        },
    },
    // Vercel AI Gateway.
    Account {
        path: "/credits",
        root: false,
        empty: |answer| {
            answer.get("total_used")?;
            spent(&answer["balance"])
        },
    },
];

type Forms = Arc<Mutex<BTreeMap<String, Form>>>;

/// How the provider takes the requests of one model.
#[derive(Clone, Default)]
struct Form {
    /// The accepted name of the output limit, once the other was refused.
    limit: Option<&'static str>,
    /// The largest output limit of a probe that the provider accepted.
    accepted: u64,
    without_n: bool,
    without_stream_options: bool,
}

const LIMITS: [&str; 2] = ["max_tokens", "max_completion_tokens"];

/// One other spelling of the same request (technical section 11.3).
#[derive(Clone, Copy, PartialEq)]
enum Change {
    /// Without `n`: one result is its default.
    N,
    /// Without the `stream_options` that this adapter sets.
    StreamOptions,
    /// The output limit under the other of its two names.
    Limit(&'static str, &'static str),
}

impl Change {
    fn names(self) -> [&'static str; 2] {
        match self {
            Change::N => ["n"; 2],
            Change::StreamOptions => ["stream_options"; 2],
            Change::Limit(from, to) => [from, to],
        }
    }

    fn make<T>(self, members: &mut BTreeMap<String, T>) {
        let [from, to] = self.names();
        if let (Some(value), true) = (members.remove(from), from != to) {
            members.insert(to.to_owned(), value);
        }
    }
}

/// The spellings of one request: the known ones, one after another.
struct Spelling {
    forms: Forms,
    model: String,
    probe: bool,
    /// The members of the last body that a change may remove.
    removed: BTreeMap<String, Box<RawValue>>,
    made: Vec<Change>,
    tried: Vec<Change>,
    last: Option<Change>,
}

impl Spelling {
    fn form(&self) -> Form {
        let forms = self.forms.lock().unwrap_or_else(|e| e.into_inner());
        forms.get(&self.model).cloned().unwrap_or_default()
    }
}

/// The output limit of a body that has exactly one of its names.
fn limit_of(members: &BTreeMap<String, Box<RawValue>>) -> Option<(Change, Option<u64>)> {
    let [first, second] = LIMITS.map(|name| members.get(name));
    let (change, value) = match (first, second) {
        (Some(value), None) => (Change::Limit(LIMITS[0], LIMITS[1]), value),
        (None, Some(value)) => (Change::Limit(LIMITS[1], LIMITS[0]), value),
        _ => return None,
    };
    Some((change, value.get().parse().ok()))
}

impl Respell for Spelling {
    fn refused(&mut self, body: &[u8], error: &[u8]) -> Respelled {
        let Ok(mut members) = serde_json::from_slice::<BTreeMap<String, Box<RawValue>>>(body)
        else {
            return Respelled::default();
        };
        let (name, code) = refused_parameter(error);
        // Only a refusal without a field for it is searched for the exact
        // name of a member that this adapter may spell in another way.
        let name = name.or_else(|| {
            let text = String::from_utf8_lossy(error);
            ["stream_options", LIMITS[1], LIMITS[0]]
                .into_iter()
                .find(|name| text.contains(name))
                .map(str::to_owned)
        });
        let concerns =
            |change: Change| name.as_deref().is_some_and(|n| change.names().contains(&n));
        let last = self.last.take();
        let other_cause = last.is_some_and(|last| name.is_some() && !concerns(last));
        match last {
            Some(last) if other_cause => self.made.push(last),
            Some(Change::Limit(from, to)) => Change::Limit(to, from).make(&mut members),
            Some(_) => members.append(&mut self.removed),
            None => {}
        }
        self.removed.clear();
        let form = self.form();
        let limit = limit_of(&members);
        // A number that was accepted before is not the cause of the refusal.
        let known = limit.as_ref().is_none_or(|(_, value)| {
            form.accepted == 0 || value.is_some_and(|n| n <= form.accepted)
        });
        let unsupported = matches!(
            code.as_deref(),
            Some("unsupported_parameter" | "unknown_parameter")
        );
        let next = [
            members.contains_key("n").then_some(Change::N),
            members
                .contains_key("stream_options")
                .then_some(Change::StreamOptions),
            limit
                .filter(|_| known || unsupported)
                .map(|(change, _)| change),
        ]
        .into_iter()
        .flatten()
        .find(|change| {
            // Without a named cause only the probe, whose request is known to
            // be sound, tries every spelling.
            !self.tried.contains(change)
                && match &name {
                    Some(_) => concerns(*change),
                    None => self.probe && known,
                }
        });
        let Some(change) = next else {
            return Respelled {
                other_cause,
                body: None,
            };
        };
        if !matches!(change, Change::Limit(..)) {
            let name = change.names()[0];
            self.removed.extend(members.remove_entry(name));
        }
        change.make(&mut members);
        self.tried.push(change);
        self.last = Some(change);
        Respelled {
            other_cause,
            body: serde_json::to_vec(&members).ok(),
        }
    }

    fn accepted(&mut self, body: &[u8]) {
        self.made.extend(self.last.take());
        if self.probe {
            let members = serde_json::from_slice(body).unwrap_or_default();
            let value = limit_of(&members).and_then(|(_, value)| value);
            let mut forms = self.forms.lock().unwrap_or_else(|e| e.into_inner());
            let form = forms.entry(self.model.clone()).or_default();
            form.accepted = form.accepted.max(value.unwrap_or(0));
        }
    }

    fn certified(&mut self) {
        if self.made.is_empty() {
            return;
        }
        let mut forms = self.forms.lock().unwrap_or_else(|e| e.into_inner());
        let form = forms.entry(self.model.clone()).or_default();
        for change in self.made.drain(..) {
            match change {
                Change::N => form.without_n = true,
                Change::StreamOptions => form.without_stream_options = true,
                Change::Limit(_, to) => form.limit = Some(to),
            }
        }
    }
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
/// each with its context length when that is a positive u32 (technical
/// sections 4 and 11.3); other entries are not models of the market.
/// Providers name it `context_length` (OpenRouter, xAI, Moonshot),
/// `context_window` (Groq), `max_model_len` (vLLM) or `max_context_length`
/// (Mistral); `top_provider` is the route that OpenRouter serves. The smallest
/// is the actual limit.
fn model_ids(body: &[u8]) -> Option<BTreeMap<String, Option<u32>>> {
    #[derive(Deserialize)]
    struct List {
        data: Vec<Entry>,
    }
    #[derive(Deserialize)]
    struct Entry {
        id: Value,
        #[serde(flatten)]
        lengths: Lengths,
        #[serde(default)]
        top_provider: Value,
    }
    #[derive(Deserialize)]
    struct Lengths {
        #[serde(default)]
        context_length: Value,
        #[serde(default)]
        context_window: Value,
        #[serde(default)]
        max_model_len: Value,
        #[serde(default)]
        max_context_length: Value,
    }
    // Together answers with the array itself.
    let entries = serde_json::from_slice(body)
        .map(|list: List| list.data)
        .or_else(|_| serde_json::from_slice(body))
        .ok()?;
    Some(
        entries
            .into_iter()
            .filter_map(|entry| {
                let id = entry
                    .id
                    .as_str()
                    .filter(|id| model_id(market_model(id)))?
                    .to_owned();
                let lengths = &entry.lengths;
                let length = [
                    &lengths.context_length,
                    &lengths.context_window,
                    &lengths.max_model_len,
                    &lengths.max_context_length,
                    &entry.top_provider["context_length"],
                ]
                .into_iter()
                .filter_map(|length| u32::try_from(length.as_u64()?).ok())
                .filter(|length| *length > 0)
                .min();
                Some((id, length))
            })
            .collect(),
    )
}

/// `GET <base_url>/models` with the user's key (technical section 11.3).
fn list_request(profile: &Profile, authorization: HeaderValue) -> Request {
    Request {
        origin: "api".into(),
        subdomain: None,
        method: Method::GET,
        path: format!("{}/models", base_path_of(profile)),
        headers: vec![(header::AUTHORIZATION, authorization)],
        body: Vec::new(),
    }
}

/// The error that an answer reports; `"error": null` reports none.
fn reported_error(object: &Map<String, Value>) -> Option<&Value> {
    object.get("error").filter(|error| !error.is_null())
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
        let (head, body) = net.read(list_request(profile, authorization)).await?;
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
                forms: Forms::default(),
                accounts: std::sync::Mutex::new((ACCOUNTS.to_vec(), false)),
            }),
        })
    }

    async fn context_lengths(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
    ) -> Option<BTreeMap<String, Option<u32>>> {
        let working = session.state.downcast_ref::<Working>()?;
        let request = list_request(profile, bearer(&working.key).ok()?);
        let (head, body) = net.read(request).await.ok()?;
        (head.status == 200).then(|| model_ids(&body)).flatten()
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
        // The members with which a provider chooses another model.
        object.remove("models");
        object.remove("effort");
        if let Some(Value::Object(options)) = object.get_mut("providerOptions") {
            options.remove("gateway");
        }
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
        // Technical section 11.3: the spelling that the provider accepts.
        let form = {
            let forms = working.forms.lock().unwrap_or_else(|e| e.into_inner());
            forms.get(&model.provider_model).cloned()
        };
        if let Some(form) = form {
            if form.without_n {
                object.remove("n");
            }
            if form.without_stream_options {
                object.remove("stream_options");
            }
            if let Some(name) = form.limit {
                let other = LIMITS[usize::from(name == LIMITS[0])];
                if !object.contains_key(name) {
                    if let Some(value) = object.remove(other) {
                        object.insert(name.into(), value);
                    }
                }
            }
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
        let invalid = || PluginError::BadCredential("invalid provider working key".into());
        let authorization = bearer(&working.key).map_err(|_| invalid())?;
        let decoder = SecretRedactor::new(working.key.as_bytes()).ok_or_else(invalid)?;
        let writes = CacheWrites::new(&body, cache_long_s);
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
            parser: Box::new(ChatParser { stream, writes }),
        })
    }

    async fn account_empty(&self, net: &Origins, profile: &Profile, session: &Session) -> bool {
        let Some(working) = session.state.downcast_ref::<Working>() else {
            return false;
        };
        let known = || working.accounts.lock().unwrap_or_else(|e| e.into_inner());
        let accounts = known().0.clone();
        for account in accounts {
            let Ok(authorization) = bearer(&working.key) else {
                return false;
            };
            let mut request = list_request(profile, authorization);
            let base = if account.root {
                ""
            } else {
                base_path_of(profile)
            };
            request.path = format!("{base}{}", account.path);
            let Ok((head, body)) = net.read(request).await else {
                continue;
            };
            let answer = (head.status == 200)
                .then(|| serde_json::from_slice(&body).ok())
                .flatten()
                .and_then(|answer| (account.empty)(&answer));
            let mut accounts = known();
            match answer {
                // The provider has this one; the others are asked no more.
                Some(empty) => {
                    *accounts = (vec![account], true);
                    return empty;
                }
                // Once known, a refusal of it is no other form.
                None if !accounts.1 && matches!(head.status, 200 | 400..=405 | 410) => {
                    accounts.0.retain(|other| other.path != account.path);
                }
                None => {}
            }
        }
        false
    }

    fn respell(
        &self,
        session: &Session,
        model: &ModelEntry,
        probe: bool,
    ) -> Option<Box<dyn Respell>> {
        let working = session.state.downcast_ref::<Working>()?;
        Some(Box::new(Spelling {
            forms: working.forms.clone(),
            model: model.provider_model.clone(),
            probe,
            removed: BTreeMap::new(),
            made: Vec::new(),
            tried: Vec::new(),
            last: None,
        }))
    }

    fn operations(&self) -> bool {
        true
    }

    async fn prepare_call(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        call: form::Call,
    ) -> Result<Prepared, PluginError> {
        let working = session
            .state
            .downcast_ref::<Working>()
            .ok_or_else(|| PluginError::Transport("invalid provider session".into()))?;
        if !working.models.contains_key(&model.provider_model) {
            return Err(PluginError::BadRequest(
                "the provider does not list the model".into(),
            ));
        }
        // The route restrictions of a profile are written for chat bodies.
        if profile.request_overrides.is_some() {
            return Err(PluginError::BadRequest(
                "the provider profile serves only chat".into(),
            ));
        }
        let body = operation_body(&model.provider_model, &call)
            .map_err(|reason| PluginError::BadRequest(reason.into()))?;
        let invalid = || PluginError::BadCredential("invalid provider working key".into());
        let authorization = bearer(&working.key).map_err(|_| invalid())?;
        let decoder = SecretRedactor::new(working.key.as_bytes()).ok_or_else(invalid)?;
        let content_type = HeaderValue::from_str(&call.content_type)
            .map_err(|_| PluginError::BadRequest("invalid content type".into()))?;
        let request = Request {
            origin: "api".into(),
            subdomain: None,
            method: Method::POST,
            path: format!("{}{}", base_path_of(profile), call.path),
            headers: vec![
                (header::AUTHORIZATION, authorization.clone()),
                (header::CONTENT_TYPE, content_type),
            ],
            body,
        };
        let form = form::of(call.sale.as_deref());
        let job = call.sale.as_ref().and_then(|sale| sale.text.job.as_ref());
        let (request, known) = match job {
            None => (request, None),
            Some(job) => {
                let get = |path: String| Request {
                    origin: "api".into(),
                    subdomain: None,
                    method: Method::GET,
                    path: format!("{}{path}", base_path_of(profile)),
                    headers: vec![(header::AUTHORIZATION, authorization.clone())],
                    body: Vec::new(),
                };
                let (path, known) = finished_job(net, job, &form, request, get).await?;
                (get(path), Some(known))
            }
        };
        Ok(Prepared {
            request,
            // The provider's own events end its stream; the core adds none.
            stream: false,
            decoder: Some(Box::new(decoder)),
            parser: Box::new(form::FormParser { form, known }),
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
}

/// Starts the job of `first`, asks for its state until it is done, and returns the path of its
/// result with the counts of the last state. A question without a clear answer says nothing
/// about the job and is asked again: only the provider's own word ends the wait.
async fn finished_job(
    net: &Origins,
    job: &sale::Job,
    form: &Arc<form::Form>,
    first: Request,
    get: impl Fn(String) -> Request,
) -> Result<(String, Outcome), PluginError> {
    let refused = || PluginError::Provider(502);
    let (head, body) = net.send(first).await?;
    if !(200..300).contains(&head.status) {
        return Err(PluginError::Provider(head.status));
    }
    let started: Value = serde_json::from_slice(&body).map_err(|_| refused())?;
    let id = match started.pointer(&job.id) {
        Some(Value::String(id)) => id.clone(),
        Some(Value::Number(id)) => id.to_string(),
        _ => return Err(refused()),
    };
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.:=~".contains(&byte);
    if id.is_empty() || id.starts_with('.') || !id.bytes().all(plain) {
        return Err(refused());
    }
    let ask = job.ask.replace("{id}", &id);
    loop {
        let asked = Instant::now();
        let mut pause = None;
        if let Ok((head, body)) = net.send(get(ask.clone())).await {
            let status = head.status;
            if (400..500).contains(&status) && !matches!(status, 408 | 425 | 429) {
                return Err(PluginError::Provider(status));
            }
            pause = head
                .headers
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()?.parse().ok())
                .map(Duration::from_secs);
            let state: Value = serde_json::from_slice(&body).unwrap_or_default();
            let stands = |of: &[String]| {
                let state = state.pointer(&job.state).and_then(Value::as_str);
                (200..300).contains(&status) && state.is_some_and(|s| of.iter().any(|one| one == s))
            };
            if stands(&job.failed) {
                return Err(refused());
            }
            if stands(&job.done) {
                let mut reader = form::Reader::new(form.clone(), None);
                reader.read(&body);
                reader.finish();
                let result = job.result.as_ref().unwrap_or(&job.ask);
                return Ok((result.replace("{id}", &id), reader.outcome()));
            }
        }
        // The provider's own pace: what it asks for, or the time its last answer took.
        net.pause(pause.unwrap_or_else(|| asked.elapsed())).await;
    }
}

/// The body of an operation for the provider (technical section 11.3). It names the sold model.
/// Refused is what the provider would bill without counting it in tokens, what brings no usage,
/// and what reads something that another request left at the provider.
fn operation_body(model: &str, call: &form::Call) -> Result<Vec<u8>, &'static str> {
    let path = call.path.as_str();
    // A list that does not count tokens needs no usage in the answer.
    let tokens = call.sale.as_ref().is_none_or(|sale| sale.is_tokens());
    if !form::is_json(&call.content_type) {
        if tokens && !path.starts_with("/audio/") && path != "/images/edits" {
            return Err("the operation takes a JSON body");
        }
        let fields =
            form::fields(&call.content_type, &call.body).ok_or("invalid multipart body")?;
        let mut named = fields.iter().filter(|(name, ..)| name.starts_with("model"));
        let (Some(("model", false, asked)), None) = (named.next(), named.next()) else {
            return Err("the body names no model or several");
        };
        // The provider's name of the model takes the place of the market's.
        let at = asked.as_ptr() as usize - call.body.as_ptr() as usize;
        let (before, rest) = call.body.split_at(at);
        let body = [before, model.as_bytes(), &rest[asked.len()..]].concat();
        let format = fields.iter().any(|(name, ..)| *name == "response_format");
        if tokens
            && path.starts_with("/audio/")
            && format
            && form::field(&fields, "response_format") != Some("json")
        {
            return Err("only response_format json reports its usage");
        }
        return Ok(body);
    }
    let mut body: Value = serde_json::from_slice(&call.body).map_err(|_| "invalid JSON body")?;
    let object = body.as_object_mut().ok_or("the body must be an object")?;
    object.insert("model".into(), Value::String(model.to_owned()));
    object.remove("models");
    let given = |object: &Map<String, Value>, name: &str| {
        object
            .get(name)
            .is_some_and(|value| !value.is_null() && value != false)
    };
    match path {
        "/responses" => {
            if [
                "background",
                "previous_response_id",
                "conversation",
                "prompt",
            ]
            .iter()
            .any(|name| given(object, name))
            {
                return Err("a request uses nothing that is stored at the provider");
            }
            let own = |tool: &Value| matches!(tool["type"].as_str(), Some("function" | "custom"));
            let tools = object.get("tools").and_then(Value::as_array);
            if !tools.into_iter().flatten().all(own) {
                return Err("tools of the provider have a price of their own");
            }
            object.insert("store".into(), Value::Bool(false));
        }
        "/completions" if given(object, "stream") => {
            object.insert(
                "stream_options".into(),
                serde_json::json!({"include_usage": true}),
            );
        }
        "/audio/speech" if tokens && object.get("stream_format") != Some(&Value::from("sse")) => {
            return Err("only stream_format sse reports its usage");
        }
        "/audio/transcriptions" | "/audio/translations" if tokens => {
            return Err("the file is a form field")
        }
        _ => {}
    }
    serde_json::to_vec(&body).map_err(|_| "invalid request body")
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
    whole: bool,
) -> Result<Option<Map<String, Value>>, serde_json::Error> {
    let members = if whole {
        tee_miner_provider_api::whole::metadata(bytes)
    } else {
        raw_members(bytes)
    };
    let large = |name: &str| {
        METADATA.contains(&name)
            && members
                .get(name)
                .is_some_and(|raw| raw.get().len() > RECEIPT_ENVELOPE_BYTES)
    };
    if !METADATA.iter().any(|name| large(name)) {
        if whole {
            return tee_miner_provider_api::whole::chat_object(bytes);
        }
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
                false if whole => {
                    tee_miner_provider_api::whole::member(name, raw.get().as_bytes())?
                }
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
    writes: CacheWrites,
}

/// The response parser of this adapter. A plugin that sends the same OpenAI
/// Chat Completions body through its own decoder reads the decoded response
/// with it (technical section 11.2).
pub fn chat_parser(stream: bool, writes: CacheWrites) -> Box<dyn Parser> {
    Box::new(ChatParser { stream, writes })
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
    let object = tee_miner_provider_api::whole::metadata(bytes);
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
    match checked_object(&bytes, &mut outcome.oversized, true) {
        Ok(object) => {
            outcome.terminated = true;
            progress.terminated();
            match object.as_ref().and_then(reported_error) {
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
    let (mut visible, mut cut) = (false, false);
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
            if !checked_object(event.data.as_bytes(), &mut outcome.oversized, false)
                .ok()
                .flatten()
                .is_some_and(|object| reported_error(&object).is_some())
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
        match checked_object(event.data.as_bytes(), &mut outcome.oversized, false) {
            Ok(Some(object)) => {
                if let Some(error) = reported_error(&object) {
                    outcome.error = true;
                    progress.provider_error(provider_error(error));
                }
                let choices = object.get("choices").unwrap_or(&Value::Null);
                let mut content = false;
                for (position, choice) in choices.as_array().into_iter().flatten().enumerate() {
                    let delta = &choice["delta"];
                    content |= is_content(delta);
                    visible |= is_visible(delta);
                    cut |= choice["finish_reason"] == "length";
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
                record_usage(&mut outcome, writes, &object, event.data.as_bytes());
            }
            Ok(None) => {}
            Err(_) => outcome.error = true,
        }
    }
    outcome.unanswered = cut && !visible && calls.is_empty();
    outcome.malformed |= calls
        .values()
        .any(|(name, arguments)| !sound_call(name, arguments));
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        alloc::{GlobalAlloc, Layout, System},
        sync::atomic::{AtomicPtr, AtomicU8, Ordering},
    };
    use tee_miner_provider_api::SessionRef;

    const KEY: &str = "synthetic-working-key";
    /// The key whose release `Watch` looks at, and what it saw: 1 wiped, 2 not wiped.
    static WATCHED: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
    static SEEN: AtomicU8 = AtomicU8::new(0);

    struct Watch;
    unsafe impl GlobalAlloc for Watch {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
            if WATCHED.load(Ordering::SeqCst) == pointer {
                WATCHED.store(std::ptr::null_mut(), Ordering::SeqCst);
                // All bytes of the key were written, and the allocation is still live.
                let key = unsafe { std::slice::from_raw_parts(pointer, KEY.len()) };
                let wiped = key.iter().all(|byte| *byte == 0);
                SEEN.store(if wiped { 1 } else { 2 }, Ordering::SeqCst);
            }
            unsafe { System.dealloc(pointer, layout) }
        }
    }
    #[global_allocator]
    static WATCH: Watch = Watch;

    fn session(key: &str) -> Session {
        Session {
            key_origin: KeyOrigin::Operator,
            key_id: None,
            state: Box::new(Working {
                key: Zeroizing::new(key.to_owned()),
                models: BTreeMap::from([("model".to_owned(), None)]),
                forms: Forms::default(),
                accounts: std::sync::Mutex::new((ACCOUNTS.to_vec(), false)),
            }),
        }
    }

    /// Technical section 11.2, rule 2: the key of a session is wiped before its memory is released.
    #[test]
    fn the_working_key_is_wiped_when_its_session_is_dropped() {
        let watch = |pointer: *const u8| WATCHED.store(pointer.cast_mut(), Ordering::SeqCst);
        let plain = KEY.to_owned();
        watch(plain.as_ptr());
        drop(plain);
        assert_eq!(SEEN.load(Ordering::SeqCst), 2, "the watch sees a plain key");
        let session = session(KEY);
        let working = session.state.downcast_ref::<Working>().unwrap();
        watch(working.key.as_ptr());
        drop(session);
        assert_eq!(SEEN.load(Ordering::SeqCst), 1);
    }

    /// Technical sections 11.2, rule 2, and 12.3: a session whose key is empty or has a line ending
    /// gives no request; the plugin rejects the seller's credentials.
    #[test]
    fn a_session_with_an_empty_or_broken_key_prepares_nothing() {
        let profile = profile("https://api.example.com/v1").unwrap();
        let net = Origins::with_client(&profile, [7; 32], Default::default()).unwrap();
        let model = ModelEntry {
            canonical: "model".to_owned(),
            provider_model: "model".to_owned(),
        };
        for (key, valid) in [(KEY, true), ("", false), ("a\nb", false), ("a\rb", false)] {
            let session = session(key);
            let original = SessionRef {
                key_origin: KeyOrigin::Operator,
                key_id: None,
            };
            let operation = OperationHandle::new([1; 32], original);
            let body = serde_json::json!({"messages":[]});
            let prepared = OpenAiCompatible
                .prepare(&net, &profile, &session, &model, body, true, 0, operation);
            let prepared = futures_util::FutureExt::now_or_never(prepared).unwrap();
            match prepared {
                Ok(_) => assert!(valid, "{key:?}"),
                Err(PluginError::BadCredential(text)) => {
                    assert!(!valid, "{key:?}");
                    assert_eq!(text, "invalid provider working key");
                }
                Err(_) => panic!("{key:?}"),
            }
        }
    }
}
