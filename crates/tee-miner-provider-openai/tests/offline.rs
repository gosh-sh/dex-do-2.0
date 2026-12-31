mod support;

use bytes::Bytes;
use http::{header, HeaderMap, Method};
use serde_json::{json, Value};
use support::{activated, answer, serve, BASE_URL};
use tee_miner_provider_api::*;
use tee_miner_provider_openai::{profile, OpenAiCompatible};
use zeroize::Zeroizing;

#[derive(Default)]
struct Events {
    content: usize,
    errors: Vec<ProviderError>,
    ended: usize,
}
impl Progress for Events {
    fn content(&mut self) {
        self.content += 1;
    }
    fn provider_error(&mut self, error: ProviderError) {
        self.errors.push(error);
    }
    fn terminated(&mut self) {
        self.ended += 1;
    }
}

async fn prepared(stream: bool, body: Value) -> (Origins, Session, Prepared) {
    prepared_with_key("synthetic-offline", stream, body).await
}

async fn prepared_with_key(key: &str, stream: bool, body: Value) -> (Origins, Session, Prepared) {
    let (net, profile, session, _) = activated(key, &["provider-model"], Vec::new()).await;
    let prepared = prepare(&net, &profile, &session, "provider-model", body, stream)
        .await
        .unwrap();
    (net, session, prepared)
}

async fn prepare(
    net: &Origins,
    profile: &Profile,
    session: &Session,
    provider_model: &str,
    body: Value,
    stream: bool,
) -> Result<Prepared, PluginError> {
    let operation = OperationHandle::new(
        [1; 32],
        SessionRef {
            key_origin: session.key_origin,
            key_id: session.key_id.clone(),
        },
    );
    OpenAiCompatible
        .prepare(
            net,
            profile,
            session,
            &ModelEntry {
                canonical: "test-model".into(),
                provider_model: provider_model.into(),
            },
            body,
            stream,
            0,
            operation,
        )
        .await
}

thread_local! {
    /// The parser needs no network: one activation serves every parse of a test.
    static ACTIVATED: std::cell::RefCell<Option<std::rc::Rc<(Origins, Profile, Session)>>> =
        const { std::cell::RefCell::new(None) };
}

async fn parse(bytes: &[u8], stream: bool, size: usize) -> (Outcome, Events) {
    let activated = match ACTIVATED.with(|cell| cell.borrow().clone()) {
        Some(activated) => activated,
        None => {
            let (net, profile, session, _) =
                activated("synthetic-offline", &["provider-model"], Vec::new()).await;
            let activated = std::rc::Rc::new((net, profile, session));
            ACTIVATED.with(|cell| *cell.borrow_mut() = Some(activated.clone()));
            activated
        }
    };
    let (net, profile, session) = &*activated;
    let mut prepared = prepare(net, profile, session, "provider-model", json!({}), stream)
        .await
        .unwrap();
    let body: Body = Box::pin(futures_util::stream::iter(
        bytes
            .chunks(size)
            .map(Bytes::copy_from_slice)
            .collect::<Vec<_>>(),
    ));
    let mut events = Events::default();
    let outcome = prepared
        .parser
        .parse(
            net,
            session,
            &Head {
                status: 200,
                headers: HeaderMap::new(),
                peer_certificate: Bytes::new(),
            },
            body,
            &mut events,
        )
        .await;
    (outcome, events)
}

/// Technical sections 4 and 11.4: a granted canonical endpoint becomes one
/// `api` origin and its fixed base path, with unknown region and data
/// policy; every other form is refused.
#[test]
fn a_granted_endpoint_gives_one_public_origin_and_refuses_every_other_form() {
    assert_eq!(OpenAiCompatible.name(), "openai-chat-completions");
    let p = profile(BASE_URL).unwrap();
    assert_eq!(p.id, BASE_URL);
    assert_eq!(p.origins["api"], "https://api.provider.test");
    assert_eq!(p.params, json!({"base_path":"/openai/v1"}));
    assert_eq!(p.data_policy, None);
    assert_eq!(p.region, None);
    assert!(p.request_overrides.is_none());
    assert!(OpenAiCompatible.check_profile(&p).is_ok());
    assert_eq!(
        profile("https://api.provider.test:8443").unwrap().params["base_path"],
        ""
    );
    for url in [
        "http://api.provider.test/v1",
        "https://api.provider.test/v1/",
        "https://api.provider.test/v1?x=1",
        "https://api.provider.test/v1#x",
        "https://user@api.provider.test/v1",
        "https://*.provider.test/v1",
        "https://127.0.0.1/v1",
        "https://localhost/v1",
        "https://API.provider.test/v1",
        "https://api.provider.test/v1/../admin",
        "https://api.provider.test/v1/%2e%2e",
        "https://api.provider.test:0/v1",
        "https://api.provider.test:443/v1",
        "https://api.provider.test:99999/v1",
        "https://api.provider.test//v1",
    ] {
        assert!(profile(url).is_err(), "{url}");
    }
    for overrides in [
        json!({"model":"other"}),
        json!({"stream":false}),
        json!({"stream_options":null}),
        json!({"n":2}),
        json!([]),
    ] {
        let mut p = profile(BASE_URL).unwrap();
        p.request_overrides = Some(overrides.clone());
        assert!(OpenAiCompatible.check_profile(&p).is_err(), "{overrides}");
    }
    let mut p = profile(BASE_URL).unwrap();
    p.data_policy = Some("retains".into());
    assert!(OpenAiCompatible.check_profile(&p).is_err());
    let messages = json!([{"role":"user","content":"Explain the tides."}]);
    assert_eq!(
        OpenAiCompatible.probe_body(messages.clone(), 173),
        json!({"messages":messages,"max_tokens":173})
    );
}

/// Technical sections 9.4 and 11.6: only `{"base_url":...,"api_key":...}` with
/// the installed base URL activates, before any request, and a refused
/// credential never reaches an error text.
#[tokio::test]
async fn activation_takes_only_the_user_key_and_credentials_do_not_escape_errors() {
    let (net, p, _) = serve(Vec::new()).await;
    for bytes in [
        br#"{"base_url":"https://api.provider.test/openai/v1","api_key":"synthetic-secret","extra":true}"#.as_slice(),
        br#"{"base_url":"https://api.provider.test/openai/v1","api_key":"synthetic-secret\r\nInjected:x"}"#,
        br#"{"base_url":"https://api.provider.test/openai/v1","api_key":""}"#,
        br#"{"base_url":"https://api.provider.test/openai/v1","api_key":null}"#,
        br#"{"api_key":"synthetic-secret"}"#,
        br#"{"base_url":"https://api.provider.test/v1","api_key":"synthetic-secret"}"#,
        br#"{"base_url":"https://other.provider.test/openai/v1","api_key":"synthetic-secret"}"#,
        br#"{"management_key":"synthetic-secret"}"#,
        b"synthetic-secret",
    ] {
        let result = OpenAiCompatible
            .activate(&net, &p, Zeroizing::new(bytes.to_vec()))
            .await;
        let Err(PluginError::BadCredential(message)) = result else {
            panic!("invalid credential accepted")
        };
        assert!(!message.contains("synthetic-secret"));
    }
    let (net, p, session, _) =
        activated("synthetic-offline", &["provider-model"], Vec::new()).await;
    assert_eq!(session.key_origin, KeyOrigin::Operator);
    assert!(session.key_id.is_none());
    assert!(OpenAiCompatible
        .spend(&net, &p, &session)
        .await
        .unwrap()
        .is_none());
}

/// Technical sections 4 and 11.3: discovery keeps exactly the listed exact
/// API model IDs with any positive u32 `context_length` of their metadata,
/// and drops entries that are no model ID of the market.
#[tokio::test]
async fn discovery_keeps_exact_model_ids_and_their_reported_context_length() {
    let body = json!({"object":"list","data":[
        {"id":"a","context_length":8192},
        {"id":"b"},
        {"id":"c","context_length":0},
        {"id":"d","context_length":4294967296u64},
        {"id":"e","context_length":"8192"},
        {"id":"with space"},
        {"id":""},
        {"id":"x".repeat(129)},
        {"id":format!(" {}", "x".repeat(129))},
        {"id":7},
    ]});
    let (net, p, _) = serve(vec![answer(
        "200 OK",
        "application/json",
        body.to_string().as_bytes(),
    )])
    .await;
    let session = OpenAiCompatible
        .activate(
            &net,
            &p,
            Zeroizing::new(
                br#"{"base_url":"https://api.provider.test/openai/v1","api_key":"synthetic-key"}"#
                    .to_vec(),
            ),
        )
        .await
        .unwrap();
    let models = tee_miner_provider_openai::discovered(&session).unwrap();
    let expected: std::collections::BTreeMap<String, Option<u32>> = [
        ("x".repeat(129).as_str(), None),
        ("a", Some(8192)),
        ("b", None),
        ("c", None),
        ("d", None),
        ("e", None),
    ]
    .into_iter()
    .map(|(id, length)| (id.to_owned(), length))
    .collect();
    assert_eq!(models, &expected);
}

/// Technical sections 10.9 and 11.3: activation discovers the key's models
/// with `GET <base_url>/models`; a refused key is a bad credential, another
/// status a provider error, and a body without `data[].id` no session.
#[tokio::test]
async fn activation_discovers_the_models_of_the_key() {
    let (_, _, _, _) = activated("synthetic-offline", &["a", "b"], Vec::new()).await;
    let (net, p, mut received) = serve(vec![support::models_answer(&["a"])]).await;
    OpenAiCompatible
        .activate(
            &net,
            &p,
            Zeroizing::new(
                br#"{"base_url":"https://api.provider.test/openai/v1","api_key":"synthetic-key"}"#
                    .to_vec(),
            ),
        )
        .await
        .unwrap();
    let request = received.recv().await.unwrap();
    assert!(request
        .head
        .starts_with("GET /openai/v1/models HTTP/1.1\r\n"));
    assert!(request
        .head
        .lines()
        .any(|line| line.eq_ignore_ascii_case("authorization: Bearer synthetic-key")));
    for (status, body, expected) in [
        ("401 Unauthorized", b"{}".as_slice(), "credential"),
        ("403 Forbidden", b"{}", "credential"),
        ("429 Too Many Requests", b"{}", "provider"),
        ("200 OK", b"{\"data\":[{\"name\":\"a\"}]}", "transport"),
        ("200 OK", b"not json", "transport"),
    ] {
        let (net, p, _) = serve(vec![answer(status, "application/json", body)]).await;
        let result = OpenAiCompatible
            .activate(
                &net,
                &p,
                Zeroizing::new(br#"{"base_url":"https://api.provider.test/openai/v1","api_key":"synthetic-key"}"#.to_vec()),
            )
            .await;
        match (expected, result) {
            ("credential", Err(PluginError::BadCredential(_)))
            | ("provider", Err(PluginError::Provider(429)))
            | ("transport", Err(PluginError::Transport(_))) => {}
            _ => panic!("{status}: unexpected activation result"),
        }
    }
}

/// Market P8 and technical section 4: an admitted pair whose model the
/// provider did not list for the key is never sent.
#[tokio::test]
async fn a_model_the_provider_did_not_list_is_refused() {
    let (net, p, session, _) = activated("synthetic-offline", &["listed"], Vec::new()).await;
    assert!(prepare(&net, &p, &session, "listed", json!({}), true)
        .await
        .is_ok());
    assert!(matches!(
        prepare(&net, &p, &session, "unlisted", json!({}), true).await,
        Err(PluginError::BadRequest(_))
    ));
}

/// Technical section 11.3: the members that a gateway profile's
/// request_overrides fix (its route and answer-cache restrictions) reach the
/// provider exactly; a body that adds a fallback or
/// route selection to them, or re-enables the cache, is refused before any
/// request is sent.
#[tokio::test]
async fn profile_route_and_cache_restrictions_reach_the_provider_unchanged() {
    let (net, mut profile, session, _) =
        activated("synthetic-offline", &["provider-model"], Vec::new()).await;
    profile.request_overrides = Some(json!({
        "provider": {"allow_fallbacks": false, "order": null},
        "route": null,
        "cache": {"enabled": false},
    }));
    // The body as the core merges the overrides into a plain request.
    let merged = json!({"messages": [], "provider": {"allow_fallbacks": false}, "cache": {"enabled": false}});
    let p = prepare(
        &net,
        &profile,
        &session,
        "provider-model",
        merged.clone(),
        true,
    )
    .await
    .unwrap();
    let body: Value = serde_json::from_slice(&p.request.body).unwrap();
    assert_eq!(body["provider"], json!({"allow_fallbacks": false}));
    assert_eq!(body["cache"], json!({"enabled": false}));
    assert!(body.get("route").is_none());
    let mut unapproved = Vec::new();
    for (name, value) in [
        (
            "provider",
            json!({"allow_fallbacks": false, "order": ["other"]}),
        ),
        ("provider", json!({"allow_fallbacks": true})),
        ("provider", json!("other")),
        ("route", json!("fallback")),
        ("cache", json!({"enabled": false, "ttl": 60})),
        ("cache", json!({"enabled": true})),
    ] {
        let mut body = merged.clone();
        body[name] = value;
        unapproved.push(body);
    }
    let mut missing = merged.clone();
    missing.as_object_mut().unwrap().remove("cache");
    unapproved.push(missing);
    for body in unapproved {
        assert!(matches!(
            prepare(&net, &profile, &session, "provider-model", body, true).await,
            Err(PluginError::BadRequest(_))
        ));
    }
}

/// Technical section 11.3: the adapter pins the model, one result, the
/// stream flag and the final usage of a stream.
#[tokio::test]
async fn request_pins_model_result_count_stream_and_sensitive_authorization() {
    let (_, _, p) = prepared(true, json!({"model":"untrusted", "models":["fallback"], "n":3, "stream":false,"messages":[],"max_tokens":16})).await;
    assert_eq!(p.request.method, Method::POST);
    assert_eq!(p.request.origin, "api");
    assert_eq!(p.request.path, "/openai/v1/chat/completions");
    assert!(p.request.subdomain.is_none());
    assert!(p.decoder.is_some());
    assert!(p.stream);
    let body: Value = serde_json::from_slice(&p.request.body).unwrap();
    assert_eq!(body["model"], "provider-model");
    assert_eq!(body["stream"], true);
    assert_eq!(body["n"], 1);
    assert_eq!(body["stream_options"], json!({"include_usage":true}));
    assert!(body.get("models").is_none());
    assert_eq!(body["max_tokens"], 16);
    let (_, _, p) = prepared(false, json!({"stream_options":{"include_usage":false}})).await;
    let body: Value = serde_json::from_slice(&p.request.body).unwrap();
    assert!(body.get("stream_options").is_none());
    assert_eq!(body["stream"], false);
    assert!(p
        .request
        .headers
        .iter()
        .any(|(name, value)| name == header::AUTHORIZATION
            && value == "Bearer synthetic-offline"
            && value.is_sensitive()));
    assert!(p
        .request
        .headers
        .iter()
        .any(|(name, value)| name == header::CONTENT_TYPE && value == "application/json"));
}

/// The Groq answers captured on 2026-11-29 (`tests/fixtures/README.md`).
const RECORDED_SSE: &[u8] = include_bytes!("fixtures/completion.sse");
const RECORDED_JSON: &[u8] = include_bytes!("fixtures/completion.json");
const RECORDED_ERROR: &[u8] = include_bytes!("fixtures/error.json");

/// Technical section 18, item 4: the recorded Groq stream gives its `Outcome`
/// at every fragment size: the id and model of its chunks, the `x_groq.usage`
/// of its last chunk byte for byte, all input tokens with no cached part, all
/// output tokens with the reasoning tokens, and one content event for each
/// chunk with a content or reasoning delta.
#[tokio::test]
async fn recorded_groq_stream_gives_its_outcome_across_all_fragment_sizes() {
    let usage = r#"{"queue_time":0.046819213,"prompt_tokens":74,"prompt_time":0.005064918,"completion_tokens":23,"completion_time":0.023922388,"total_tokens":97,"total_time":0.028987306,"completion_tokens_details":{"reasoning_tokens":12}}"#;
    let groq = format!(r#""x_groq":{{"id":"req_01m8jk6nfbefdsxzyjap9y934e","usage":{usage}}}"#);
    assert!(String::from_utf8_lossy(RECORDED_SSE).contains(&groq));
    for size in 1..=RECORDED_SSE.len() {
        let (o, e) = parse(RECORDED_SSE, true, size).await;
        assert!(o.terminated && !o.error && !o.malformed, "{size}");
        assert_eq!(e.ended, 1);
        assert_eq!(e.content, 13);
        assert!(e.errors.is_empty());
        assert_eq!(o.model_reported.as_deref(), Some("openai/gpt-oss-20b"));
        assert_eq!(
            o.upstream_id.as_deref(),
            Some("chatcmpl-e8710067-47c0-4ac4-916f-b00768618501")
        );
        assert_eq!(o.usage.unwrap().get(), usage);
        assert_eq!(o.input_tokens, Some(74));
        assert_eq!(o.output_tokens, Some(23));
        assert_eq!(o.cached_tokens, Some(0));
        assert!(o.provenance.is_none());
    }
}

/// Technical section 18, item 4: the recorded non-streaming Groq answer gives
/// its `Outcome` from its standard `usage`, since its `x_groq` has none, and the
/// recorded Groq error object gives `error` with its message as `raw` and no
/// provider code, since Groq's `code` is a string.
#[tokio::test]
async fn recorded_groq_body_and_error_give_their_outcomes() {
    let usage = r#"{"queue_time":0.046894056,"prompt_tokens":74,"prompt_time":0.003607228,"completion_tokens":23,"completion_time":0.023907898,"total_tokens":97,"total_time":0.027515126,"completion_tokens_details":{"reasoning_tokens":12}}"#;
    let (o, e) = parse(RECORDED_JSON, false, 17).await;
    assert!(o.terminated && !o.error && !o.malformed);
    assert_eq!((e.ended, e.content, e.errors.len()), (1, 1, 0));
    assert_eq!(o.model_reported.as_deref(), Some("openai/gpt-oss-20b"));
    assert_eq!(
        o.upstream_id.as_deref(),
        Some("chatcmpl-36bf4e99-e5b2-495d-b8e0-4f09d7e7a85f")
    );
    assert_eq!(o.usage.unwrap().get(), usage);
    assert_eq!(
        [o.input_tokens, o.cached_tokens, o.output_tokens],
        [Some(74), Some(0), Some(23)]
    );
    let (o, e) = parse(RECORDED_ERROR, false, 1).await;
    assert!(o.error && o.terminated);
    assert_eq!((e.ended, e.content), (1, 0));
    assert_eq!(e.errors.len(), 1);
    assert_eq!(e.errors[0].provider_code, None);
    assert_eq!(e.errors[0].raw, "Invalid API Key");
    assert!(o.usage.is_none() && o.model_reported.is_none());
}

#[tokio::test]
async fn standard_usage_counts_totals_once_and_missing_model_stays_missing() {
    let (o,e) = parse(br#"{"id":"r","usage":{"prompt_tokens":12,"completion_tokens":7,"completion_tokens_details":{"reasoning_tokens":3},"prompt_tokens_details":{"cached_tokens":4}},"choices":[{"message":{"content":"OK"}}]}"#,false,1).await;
    assert!(o.terminated && !o.error);
    assert_eq!(e.content, 1);
    assert_eq!(e.ended, 1);
    assert!(o.model_reported.is_none());
    assert_eq!(o.input_tokens, Some(12));
    assert_eq!(o.output_tokens, Some(7));
    assert_eq!(o.cached_tokens, Some(4));
}

#[tokio::test]
async fn errors_truncation_and_service_events_have_protocol_semantics() {
    let (o,e) = parse(b"data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\ndata: {\"obfuscation\":\"padding\"}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",true,1).await;
    assert!(!o.terminated);
    assert_eq!(e.content, 0);
    assert_eq!(e.ended, 0);
    for (wire, stream) in [
        (
            b"data: {\"error\":{\"code\":429,\"message\":\"limited\"}}\n\ndata: [DONE]\n\n"
                .as_slice(),
            true,
        ),
        (
            br#"{"error":{"code":429,"message":"limited"}}"#.as_slice(),
            false,
        ),
    ] {
        let (o, e) = parse(wire, stream, 1).await;
        assert!(o.error && o.terminated);
        assert_eq!(e.content, 0);
        assert_eq!(e.errors.len(), 1);
        assert_eq!(e.errors[0].provider_code, Some(429));
        assert_eq!(e.errors[0].raw, "limited");
    }
    let (o, _) = parse(b"{broken", false, 1).await;
    assert!(!o.terminated);
    assert!(o.error);
    let (o, e) = parse(b"event: error\ndata: {\"message\":\"failed\"}\n\n", true, 1).await;
    assert!(o.error);
    assert_eq!(e.errors.len(), 1);
}

/// The decoder's output for each fragment and then for `finish`.
async fn fragments(key: &str, parts: &[&[u8]]) -> Vec<Bytes> {
    let (_, _, p) = prepared_with_key(key, true, json!({})).await;
    let mut decoder = p.decoder.expect("the API key decoder");
    let mut out = Vec::new();
    for part in parts {
        out.push(decoder.decode(Bytes::copy_from_slice(part)).unwrap());
    }
    out.push(decoder.finish().unwrap());
    out
}

async fn decoded(key: &str, parts: &[&[u8]]) -> Vec<u8> {
    fragments(key, parts).await.concat()
}

/// Technical specification section 11.2, rule 2: the decoder of `prepare`
/// replaces every whole occurrence of the API key, also one split between
/// fragments, before the seller program or the parser gets the bytes; only the
/// end of the last unfinished line, at most the key's length minus one byte,
/// waits for the next fragment.
#[tokio::test]
async fn decoder_replaces_the_api_key_however_the_body_is_split() {
    for key in ["synthetic-offline", "gsk_a-gsk_b"] {
        let start = &key[..5];
        let error =
            format!(r#"{{"error":{{"code":401,"message":"key {key} is not {key}{key}"}}}}"#);
        let wire = format!("data: {error}\n\nevent: error\ndata: {key}\n\n{start}{key} {start}");
        let expected = wire.replace(key, "[REDACTED]");
        let wire = wire.as_bytes();
        let mut splits: Vec<Vec<&[u8]>> = (0..=wire.len())
            .map(|at| vec![&wire[..at], &wire[at..]])
            .collect();
        splits.push(wire.chunks(1).collect());
        for parts in splits {
            assert_eq!(decoded(key, &parts).await, expected.as_bytes(), "{key}");
        }
    }
    // The key has 17 bytes, so at most 16 wait.
    let (_, _, p) = prepared(true, json!({})).await;
    let mut decoder = p.decoder.expect("the API key decoder");
    for event in [&b"data: {\"choices\":[]}\n\n"[..], b"data: {}\r\r"] {
        assert_eq!(decoder.decode(Bytes::from_static(event)).unwrap(), event);
    }
    let line = b"data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}]}";
    let (sent, held) = line.split_at(line.len() - 16);
    assert_eq!(decoder.decode(Bytes::from_static(line)).unwrap(), sent);
    assert_eq!(decoder.finish().unwrap(), held);
}

/// Technical specification section 11.2, rule 2: how many bytes wait does not
/// depend on the key's bytes, so the fragment ends do not tell whether a text
/// begins the key: two keys of one length give the same fragments of a
/// streaming and of a non-streaming body that hold beginnings of one of them.
#[tokio::test]
async fn decoder_fragment_ends_do_not_depend_on_the_key() {
    let (key, other) = ("gsk_a-gsk_b", "zzzz-zzzz-z");
    for wire in [
        "data: {\"content\":\"gsk_a-g\"}\n\ndata: {\"content\":\"say gsk_a-gsk_\"}\n\n",
        "{\"choices\":[{\"message\":{\"content\":\"say gsk_a-gsk_ and gsk_a\"}}]}",
    ] {
        let wire = wire.as_bytes();
        for at in 0..=wire.len() {
            let parts = [&wire[..at], &wire[at..]];
            assert_eq!(
                fragments(key, &parts).await,
                fragments(other, &parts).await,
                "{at}"
            );
        }
    }
}

#[tokio::test]
async fn malformed_tools_and_invalid_bytes_do_not_panic_or_certify_oversized_json() {
    for arguments in ["broken", "[]", "null"] {
        let wire = json!({"model":"actual","choices":[{"message":{"tool_calls":[{"function":{"name":"f","arguments":arguments}}]}}]}).to_string();
        let (o, _) = parse(wire.as_bytes(), false, 17).await;
        assert!(o.malformed);
        assert!(!o.error);
    }
    for bytes in [
        b"\xff\x00".as_slice(),
        b"data: \xff\n\n",
        b"\xef\xbb\xbfdata: [DONE]\n\n",
    ] {
        let _ = parse(bytes, true, 1).await;
    }
    let oversized = vec![b' '; 16 * 1024 * 1024 + 1];
    let (o, _) = parse(&oversized, false, 1024 * 1024).await;
    assert!(!o.terminated);
}

/// Technical section 11.2, rule 10, and section 11.3: streamed function calls are assembled
/// by their call index across chunks; arguments that together form a JSON object are sound,
/// while unparsable arguments make the outcome malformed, never an error. Of calls without an
/// index each one with a name is another call. Events ended by CRLF are read as those ended by LF, at every fragment size.
#[tokio::test]
async fn streamed_tool_calls_are_assembled_by_index_and_crlf_ends_events() {
    let chunk = |call: Value| {
        let delta = json!({"tool_calls": [call]});
        let event = json!({"id": "r", "model": "m", "choices": [{"index": 0, "delta": delta}]});
        format!("data: {event}\r\n\r\n")
    };
    let done = "data: [DONE]\r\n\r\n";
    let opened = json!({"index": 0, "function": {"name": "f", "arguments": "{\"a\":"}});
    let closed = json!({"index": 0, "function": {"arguments": "1}"}});
    let unindexed = json!({"function": {"name": "f", "arguments": "{}"}});
    let broken = json!({"function": {"name": "f", "arguments": "{"}});
    let cases = [
        (chunk(opened.clone()) + &chunk(closed) + done, false, 2),
        (chunk(opened) + done, true, 1),
        (
            chunk(unindexed.clone()) + &chunk(unindexed.clone()) + done,
            false,
            2,
        ),
        (chunk(broken) + &chunk(unindexed) + done, true, 2),
    ];
    for (wire, malformed, chunks) in cases {
        for size in 1..=wire.len() {
            let (o, e) = parse(wire.as_bytes(), true, size).await;
            assert!(o.terminated && !o.error, "{size}: {wire}");
            assert_eq!(o.malformed, malformed, "{size}: {wire}");
            assert_eq!(o.model_reported.as_deref(), Some("m"));
            assert_eq!((e.content, e.ended), (chunks, 1), "{size}: {wire}");
        }
    }
}

#[tokio::test]
async fn an_sse_body_that_ends_within_the_prefix_is_polled_no_more() {
    let (net, session, mut prepared) = prepared(true, json!({})).await;
    // `unfold` panics when it is polled again after its end.
    let body: Body = Box::pin(futures_util::stream::unfold(true, |more| async move {
        more.then(|| (Bytes::from_static(b"\n"), false))
    }));
    let outcome = prepared
        .parser
        .parse(
            &net,
            &session,
            &Head {
                status: 200,
                headers: HeaderMap::new(),
                peer_certificate: Bytes::new(),
            },
            body,
            &mut Events::default(),
        )
        .await;
    assert!(!outcome.error);
}

/// Depth-limit cases: an object with `NEST` inside this many containers,
/// and its input tokens.
const NESTED: [(&str, usize, Option<u64>); 3] = [
    (r#"{"model":"m","nested":NEST}"#, 1, None),
    (
        r#"{"model":"m","usage":{"prompt_tokens":1,"completion_tokens":2,"nested":NEST}}"#,
        2,
        Some(1),
    ),
    (
        r#"{"model":"m","x_groq":{"usage":{"prompt_tokens":1,"completion_tokens":2,"nested":NEST}}}"#,
        3,
        Some(1),
    ),
];

/// `template` with arrays at `NEST`, so the whole value nests `depth` levels.
fn nested_object(depth: usize, template: &str, levels: usize) -> String {
    let arrays = depth - levels;
    let nest = format!("{}0{}", "[".repeat(arrays), "]".repeat(arrays));
    template.replace("NEST", &nest)
}

#[tokio::test]
async fn serde_json_recursion_limit_128_accepts_127_levels_only() {
    for (template, levels, tokens) in NESTED {
        let json = nested_object(127, template, levels);
        let (o, _) = parse(json.as_bytes(), false, json.len()).await;
        assert!(o.terminated && !o.error);
        assert_eq!(o.model_reported.as_deref(), Some("m"));
        let sse = format!("data: {json}\n\ndata: [DONE]\n\n");
        let (o, _) = parse(sse.as_bytes(), true, sse.len()).await;
        assert!(o.terminated && !o.error);
        assert_eq!(o.input_tokens, tokens);
        let json = nested_object(128, template, levels);
        let (o, _) = parse(json.as_bytes(), false, json.len()).await;
        assert!(!o.terminated && o.error);
        let sse = format!("data: {json}\n\ndata: [DONE]\n\n");
        let (o, _) = parse(sse.as_bytes(), true, sse.len()).await;
        assert!(o.terminated && o.error);
        assert!(o.usage.is_none() && o.model_reported.is_none());
    }
}

#[tokio::test]
async fn duplicate_keys_keep_the_last_value() {
    let json = r#"{"id":"a","id":"b","model":"m","x_groq":{"usage":{"prompt_tokens":1,"completion_tokens":2},"usage":{ "prompt_tokens":3,"completion_tokens":4 }},"error":{"code":1},"error":{"code":2,"message":"last"}}"#;
    for stream in [false, true] {
        let wire = if stream {
            format!("data: {json}\n\ndata: [DONE]\n\n")
        } else {
            json.to_owned()
        };
        let (o, e) = parse(wire.as_bytes(), stream, wire.len()).await;
        assert!(o.terminated && o.error);
        assert_eq!(o.upstream_id.as_deref(), Some("b"));
        assert_eq!(
            o.usage.as_ref().map(|usage| usage.get()),
            Some(r#"{ "prompt_tokens":3,"completion_tokens":4 }"#)
        );
        assert_eq!(o.input_tokens, Some(3));
        assert_eq!(e.errors.len(), 1);
        assert_eq!(e.errors[0].provider_code, Some(2));
        assert_eq!(e.errors[0].raw, "last");
    }
    let sse = b"data: {\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":2},\"usage\":null}\n\ndata: [DONE]\n\n";
    let (o, _) = parse(sse, true, sse.len()).await;
    assert!(o.terminated && !o.error);
    assert!(o.usage.is_none() && o.input_tokens.is_none());
}

/// Technical section 18, item 4, and section 11.2, rules 6, 7 and 9: one
/// certifiable answer written as a JSON body and as a stream whose last chunk
/// carries `x_groq.usage` (`TEE_Miner_Providers.md`, Groq), with the same id,
/// model, usage and content, gives the same `Outcome`: the named model, the
/// usage bytes, all input tokens with their cached part, all output tokens,
/// `error = false` and `terminated = true`.
#[tokio::test]
async fn one_answer_as_json_and_as_sse_gives_the_same_outcome() {
    let usage = r#"{ "prompt_tokens": 12, "completion_tokens": 7, "prompt_tokens_details": {"cached_tokens": 4} }"#;
    let head = r#""id":"same","model":"actual-model""#;
    let json =
        format!(r#"{{{head},"choices":[{{"message":{{"content":"OK"}}}}],"usage":{usage}}}"#);
    let sse = format!(
        "data: {{{head},\"choices\":[{{\"delta\":{{\"content\":\"OK\"}}}}]}}\n\n\
         data: {{{head},\"choices\":[],\"x_groq\":{{\"usage\":{usage}}}}}\n\ndata: [DONE]\n\n"
    );
    let expected = (
        Some("same".to_owned()),
        Some("actual-model".to_owned()),
        Some(usage.to_owned()),
        [Some(12), Some(4), Some(7)],
        [false, true, false],
        true,
    );
    for (wire, stream) in [(json, false), (sse, true)] {
        let (o, _) = parse(wire.as_bytes(), stream, wire.len()).await;
        let fields = (
            o.upstream_id,
            o.model_reported,
            o.usage.map(|usage| usage.get().to_owned()),
            [o.input_tokens, o.cached_tokens, o.output_tokens],
            [o.error, o.terminated, o.malformed],
            o.provenance.is_none(),
        );
        assert_eq!(fields, expected, "stream {stream}");
    }
}

#[tokio::test]
async fn malformed_events_set_error_and_odd_fields_are_ignored() {
    for bad in ["{\"id\":}", "{\"a\":1,}", "[1", "nul", "{\"a\":\"\\x\"}"] {
        let sse = format!("data: {bad}\n\ndata: [DONE]\n\n");
        let (o, _) = parse(sse.as_bytes(), true, sse.len()).await;
        assert!(o.terminated && o.error, "{bad}");
    }
    let sse = b"data: {\"id\":\"kept\",\"model\":\"kept\"}\n\ndata: []\n\ndata: {\"id\":5,\"model\":\"\",\"choices\":{\"delta\":{\"content\":\"x\"}},\"x_groq\":{\"usage\":[]},\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n";
    let (o, e) = parse(sse, true, sse.len()).await;
    assert!(o.terminated && !o.error && !o.malformed);
    assert_eq!(o.upstream_id.as_deref(), Some("kept"));
    assert_eq!(o.model_reported.as_deref(), Some("kept"));
    // A present `x_groq.usage` that is not an object hides the standard usage.
    assert!(o.usage.is_none() && o.input_tokens.is_none());
    assert_eq!(e.content, 0);
}

/// Technical section 12.2: an `id`, `model` or usage that cannot fit the
/// receipt bound is not kept and makes the outcome unqualified; a usage
/// within it stays byte for byte.
#[tokio::test]
async fn metadata_over_the_receipt_bound_is_left_out_and_unqualified() {
    let large = "x".repeat(RECEIPT_ENVELOPE_BYTES + 1);
    let usage = r#"{"prompt_tokens":1,"completion_tokens":2}"#;
    for (id, model, pad) in [
        (large.as_str(), "m", ""),
        ("r", large.as_str(), ""),
        ("r", "m", large.as_str()),
    ] {
        let usage = if pad.is_empty() {
            usage.to_owned()
        } else {
            format!(r#"{{"prompt_tokens":1,"completion_tokens":2,"pad":"{pad}"}}"#)
        };
        let body = format!(
            r#"{{"id":"{id}","model":"{model}","usage":{usage},"choices":[{{"message":{{"content":"OK"}}}}]}}"#
        );
        let (o, _) = parse(body.as_bytes(), false, 1).await;
        assert!(o.oversized);
        assert!(o.terminated);
        assert_eq!(o.upstream_id.as_deref(), (id.len() < 2).then_some("r"));
        assert_eq!(
            o.model_reported.as_deref(),
            (model.len() < 2).then_some("m")
        );
        assert_eq!(o.usage.is_some(), pad.is_empty());
    }
    let body = format!(
        r#"{{"id":"r","model":"m","usage":{usage},"choices":[{{"message":{{"content":"OK"}}}}]}}"#
    );
    let (o, _) = parse(body.as_bytes(), false, 1).await;
    assert!(!o.oversized);
    assert_eq!(o.usage.unwrap().get(), usage);
}

thread_local! {
    /// A size, and the number of allocations of exactly that size on this test's thread.
    static WATCHED: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

struct Watching;

unsafe impl std::alloc::GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        let (size, hits) = WATCHED.get();
        if layout.size() == size {
            WATCHED.set((size, hits + 1));
        }
        std::alloc::System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        std::alloc::System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOCATOR: Watching = Watching;

/// Technical section 12.2: receipt metadata over the bound is measured on
/// the borrowed body and never materialized, in a JSON body and in an SSE
/// event; the outcome is unqualified.
#[tokio::test]
async fn oversized_metadata_is_not_materialized() {
    let large = "y".repeat(RECEIPT_ENVELOPE_BYTES + 7);
    let json = format!(r#"{{"id":"{large}","choices":[{{"message":{{"content":"OK"}}}}]}}"#);
    let sse = format!(
        "data: {{\"model\":\"{large}\",\"choices\":[{{\"delta\":{{\"content\":\"x\"}}}}]}}\n\ndata: [DONE]\n\n"
    );
    for (body, stream) in [(json.as_str(), false), (sse.as_str(), true)] {
        WATCHED.set((large.len(), 0));
        let (o, _) = parse(body.as_bytes(), stream, body.len()).await;
        let (_, hits) = WATCHED.replace((0, 0));
        assert_eq!(hits, 0, "{stream}");
        assert!(o.oversized && o.terminated && !o.error, "{stream}");
        assert!(o.upstream_id.is_none() && o.model_reported.is_none());
    }
}

/// Technical specification section 11.3 (ordinary endpoint trust) and the
/// provider catalog section 2.6: the standard adapter has only its request-body
/// controls and no header override field. Header-like members of a request body
/// stay body members; the request carries only the adapter's authorization and
/// content type, and a grant with a header field is no credential.
#[tokio::test]
async fn the_standard_adapter_has_no_header_override_field() {
    let headers = json!({"Cache-Control": "no-cache", "X-Cache": "bypass"});
    let (_, _, p) = prepared(
        true,
        json!({"messages": [], "headers": headers, "extra_headers": headers}),
    )
    .await;
    let names: Vec<_> = p
        .request
        .headers
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    assert_eq!(names, [header::AUTHORIZATION, header::CONTENT_TYPE]);
    let body: Value = serde_json::from_slice(&p.request.body).unwrap();
    assert_eq!(
        (&body["headers"], &body["extra_headers"]),
        (&headers, &headers)
    );
    let (net, profile, _) = serve(Vec::new()).await;
    let grant = br#"{"base_url":"https://api.provider.test/openai/v1","api_key":"synthetic-secret","headers":{"Cache-Control":"no-cache"}}"#;
    assert!(matches!(
        OpenAiCompatible
            .activate(&net, &profile, Zeroizing::new(grant.to_vec()))
            .await,
        Err(PluginError::BadCredential(_))
    ));
}

/// Technical section 11.2: text, reasoning under each name that providers give it and a part of a
/// function call are content; a chunk with only a role or with empty fields is not.
#[tokio::test]
async fn every_name_of_the_content_is_progress_and_a_role_is_not() {
    let counted = async |delta: &Value| {
        let wire = format!(
            "data: {}\n\n",
            json!({"choices":[{"index":0,"delta":delta}]})
        );
        let (outcome, events) = parse(wire.as_bytes(), true, 7).await;
        assert!(!outcome.error && events.errors.is_empty(), "{delta}");
        events.content == 1
    };
    for delta in [
        json!({"content":"a"}),
        json!({"content":[{"type":"thinking","thinking":[{"type":"text","text":"a"}]}]}),
        json!({"refusal":"a"}),
        json!({"reasoning":"a"}),
        json!({"content":null,"reasoning_content":"a"}),
        json!({"reasoning_details":[{"type":"reasoning.text","text":"a"}]}),
        json!({"tool_calls":[{"index":0,"function":{"name":"f","arguments":"{}"}}]}),
        json!({"function_call":{"name":"f","arguments":""}}),
    ] {
        assert!(counted(&delta).await, "{delta}");
    }
    for delta in [
        json!({}),
        json!({"role":"assistant","name":"m"}),
        json!({"role":"assistant","content":"","refusal":null,"reasoning":"","reasoning_content":null,
            "reasoning_details":[],"tool_calls":[],"function_call":{"name":"","arguments":""}}),
        json!({"content":[]}),
    ] {
        assert!(!counted(&delta).await, "{delta}");
    }
}

/// Technical section 11.2: text, reasoning under each name that providers give it and a part of a
/// function call are content; a chunk with only a role or with empty fields is not.
#[tokio::test]
async fn every_name_of_the_content_is_progress_and_a_role_is_not_including_thinking() {
    let counted = async |delta: &Value| {
        let wire = format!(
            "data: {}\n\n",
            json!({"choices":[{"index":0,"delta":delta}]})
        );
        let (outcome, events) = parse(wire.as_bytes(), true, 7).await;
        assert!(!outcome.error && events.errors.is_empty(), "{delta}");
        events.content == 1
    };
    for delta in [
        json!({"content":"a"}),
        json!({"content":[{"type":"thinking","thinking":[{"type":"text","text":"a"}]}]}),
        json!({"refusal":"a"}),
        json!({"reasoning":"a"}),
        json!({"content":null,"reasoning_content":"a"}),
        json!({"reasoning_details":[{"type":"reasoning.text","text":"a"}]}),
        json!({"tool_calls":[{"index":0,"function":{"name":"f","arguments":"{}"}}]}),
        json!({"function_call":{"name":"f","arguments":""}}),
    ] {
        assert!(counted(&delta).await, "{delta}");
    }
    for delta in [
        json!({}),
        json!({"role":"assistant","name":"m"}),
        json!({"role":"assistant","content":"","refusal":null,"reasoning":"","reasoning_content":null,
            "reasoning_details":[],"tool_calls":[],"function_call":{"name":"","arguments":""}}),
        json!({"content":[]}),
    ] {
        assert!(!counted(&delta).await, "{delta}");
    }
}

/// A member over the receipt bound hides neither an error nor a malformed call.
#[tokio::test]
async fn a_large_member_hides_no_error_and_no_malformed_call() {
    let pad = "y".repeat(RECEIPT_ENVELOPE_BYTES + 7);
    let call = format!(
        r#"{{"x_groq":{{"pad":"{pad}"}},"usage":{{"prompt_tokens":1,"completion_tokens":1}},"choices":[{{"message":{{"tool_calls":[{{"function":{{"name":"f","arguments":"broken"}}}}]}}}}]}}"#
    );
    let (o, _) = parse(call.as_bytes(), false, call.len()).await;
    let error = format!(r#"{{"x_groq":{{"pad":"{pad}"}},"error":{{"message":"no","code":500}}}}"#);
    let (e, _) = parse(error.as_bytes(), false, error.len()).await;
    assert!(o.malformed && e.error);
}
