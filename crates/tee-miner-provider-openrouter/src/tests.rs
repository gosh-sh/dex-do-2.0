use super::*;
use bytes::Bytes;
use tee_miner_provider_api::{Decoder, OperationHandle, ProviderError, SessionRef};

fn operation() -> OperationHandle {
    OperationHandle::new(
        [0x71; 32],
        SessionRef {
            key_origin: KeyOrigin::Miner,
            key_id: Some("synthetic-hash".into()),
        },
    )
}

const JSON: &[u8] = include_bytes!("../tests/fixtures/completion.json");
const SSE: &[u8] = include_bytes!("../tests/fixtures/completion.sse");
const RAW_USAGE: &str = "{ \"prompt_tokens\": 12, \"completion_tokens\": 7, \"cost\": 0.000042, \"completion_tokens_details\": {\"reasoning_tokens\": 3}, \"prompt_tokens_details\": {\"cached_tokens\": 4} }";

fn body(parts: impl IntoIterator<Item = Bytes>) -> Body {
    Box::pin(futures_util::stream::iter(
        parts.into_iter().collect::<Vec<_>>(),
    ))
}

fn one(bytes: impl Into<Bytes>) -> Body {
    body([bytes.into()])
}

fn profile() -> Profile {
    Profile {
        id: "openrouter".into(),
        origins: BTreeMap::from([("api".into(), "https://openrouter.ai".into())]),
        params: serde_json::json!({}),
        region: None,
        data_policy: Some("unspecified".into()),
        request_overrides: None,
    }
}

fn session() -> Session {
    Session {
        key_origin: KeyOrigin::Miner,
        key_id: Some("synthetic-hash".into()),
        state: Box::new(Zeroizing::new("synthetic-working-key".to_owned())),
    }
}

#[test]
fn header_bytes_retain_the_wiping_owner_until_the_last_clone_drops() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct ObservedSecret {
        value: Zeroizing<Vec<u8>>,
        drops: Arc<AtomicUsize>,
    }
    impl AsRef<[u8]> for ObservedSecret {
        fn as_ref(&self) -> &[u8] {
            &self.value
        }
    }
    impl Drop for ObservedSecret {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    for value in [
        b"Bearer synthetic".as_slice(),
        b"Bearer synthetic\r\nInjected: value",
    ] {
        let drops = Arc::new(AtomicUsize::new(0));
        let secret = ObservedSecret {
            value: Zeroizing::new(value.to_vec()),
            drops: drops.clone(),
        };
        let allocation = secret.value.as_ptr();
        let header = HeaderValue::from_maybe_shared(Bytes::from_owner(secret));
        if value.contains(&b'\n') {
            assert!(header.is_err());
        } else {
            let header = header.unwrap();
            assert_eq!(header.as_bytes().as_ptr(), allocation);
            let clone = header.clone();
            drop(header);
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            assert_eq!(clone.as_bytes().as_ptr(), allocation);
            drop(clone);
        }
        // The owner's Zeroizing field is dropped on both rejection and the
        // final header release; neither path frees an ordinary secret copy.
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn issued_key_is_borrowed_from_a_shared_wiping_response_owner() {
    // Match Origins::send: one fixed-capacity wiping allocation, retained by
    // Bytes even when the caller clones or slices the response.
    let mut collected = Zeroizing::new(Vec::with_capacity(4 * 1024 * 1024));
    collected.extend_from_slice(b"{\"data\":{\"hash\":\"synthetic\"},");
    collected.extend_from_slice(b"\"key\":\"synthetic-working-key\"}");
    let allocation = collected.as_ptr();
    let response = Bytes::from_owner(collected);
    let clone = response.clone();
    let slice = response.slice(..);
    assert_eq!(response.as_ptr(), allocation);
    let created: CreatedKey = serde_json::from_slice(&response).unwrap();
    assert_eq!(created.key.as_str(), "synthetic-working-key");
    drop(response);
    assert_eq!(clone.as_ptr(), allocation);
    drop(clone);
    let created_again: CreatedKey = serde_json::from_slice(&slice).unwrap();
    assert_eq!(created_again.key.as_str(), "synthetic-working-key");
}

fn assert_usage(outcome: &Outcome, id: &str) {
    assert!(outcome.terminated);
    assert!(!outcome.error);
    assert_eq!(outcome.upstream_id.as_deref(), Some(id));
    assert_eq!(
        outcome.model_reported.as_deref(),
        Some("openai/gpt-oss-120b")
    );
    assert_eq!(
        outcome.usage.as_ref().map(|usage| usage.get()),
        Some(RAW_USAGE)
    );
    assert_eq!(outcome.input_tokens, Some(12));
    assert_eq!(outcome.output_tokens, Some(7));
    assert!(outcome.provenance.is_none());
}

#[test]
fn fixed_profile_only() {
    assert_eq!(OpenRouter.name(), "openrouter");
    assert!(OpenRouter.check_profile(&profile()).is_ok());
    for origin in [
        "http://openrouter.ai",
        "https://localhost",
        "https://openrouter.ai/",
        "https://openrouter.ai:443",
        "https://*.openrouter.ai",
        "https://OPENROUTER.AI",
    ] {
        let mut profile = profile();
        profile.origins.insert("api".into(), origin.into());
        assert!(OpenRouter.check_profile(&profile).is_err(), "{origin}");
    }
    let mut missing = profile();
    missing.origins.clear();
    assert!(OpenRouter.check_profile(&missing).is_err());
    let mut extra = profile();
    extra
        .origins
        .insert("other".into(), "https://example.com".into());
    assert!(OpenRouter.check_profile(&extra).is_err());
    for params in [
        Value::Null,
        serde_json::json!([]),
        serde_json::json!({"extra":true}),
    ] {
        let mut profile = profile();
        profile.params = params;
        assert!(OpenRouter.check_profile(&profile).is_err());
    }
}

#[test]
fn credentials_allow_only_management_key_and_optional_positive_number() {
    let parsed: Credential =
        serde_json::from_str(r#"{"management_key":"synthetic-management"}"#).unwrap();
    assert_eq!(parsed.management_key.as_str(), "synthetic-management");
    assert!(parsed.key_limit_usd.is_none());
    for limit in ["0.01", "100", "999999.99", "1000001"] {
        let credential = format!(r#"{{"management_key":"synthetic","key_limit_usd":{limit}}}"#);
        assert!(serde_json::from_str::<Credential>(&credential).is_ok());
    }
    for credential in [
        r#"{}"#,
        r#"{"management_key":null}"#,
        r#"{"management_key":1}"#,
        r#"{"management_key":"synthetic","extra":1}"#,
        r#"{"management_key":"synthetic","key_limit_usd":null}"#,
        r#"{"management_key":"synthetic","key_limit_usd":"100"}"#,
        r#"{"management_key":"synthetic","key_limit_usd":true}"#,
        r#"{"management_key":"synthetic","key_limit_usd":0}"#,
        r#"{"management_key":"synthetic","key_limit_usd":-1}"#,
        r#"{"management_key":"synthetic","key_limit_usd":1e999}"#,
        r#"[]"#,
    ] {
        assert!(
            serde_json::from_str::<Credential>(credential).is_err(),
            "{credential}"
        );
    }
    assert!(bearer("").is_err());
    assert!(bearer("synthetic\r\nInjected: value").is_err());
    assert!(bearer("synthetic").unwrap().is_sensitive());
}

#[tokio::test]
async fn invalid_credentials_fail_before_network_with_no_secret_in_the_error() {
    let profile = profile();
    let net = Origins::new(&profile, [0; 32]).unwrap();
    for credential in [
        r#"{"management_key":"synthetic-private-key","extra":"synthetic-secret"}"#,
        r#"{"management_key":"synthetic-private-key","key_limit_usd":0}"#,
        r#"{"management_key":"synthetic-private-key\r\nInjected: secret"}"#,
    ] {
        let result = OpenRouter
            .activate(
                &net,
                &profile,
                Zeroizing::new(credential.as_bytes().to_vec()),
            )
            .await;
        let Err(PluginError::BadCredential(message)) = result else {
            panic!("invalid credential did not produce BadCredential");
        };
        assert!(!message.contains("synthetic-private-key"));
        assert!(!message.contains("synthetic-secret"));
    }
}

#[tokio::test]
async fn prepare_sets_model_and_query_stream_without_other_protocol_fields() {
    let profile = profile();
    let net = Origins::new(&profile, [0; 32]).unwrap();
    let model = ModelEntry {
        canonical: "gpt-oss-120b".into(),
        provider_model: "openai/gpt-oss-120b".into(),
    };
    let prepared = OpenRouter
        .prepare(
            &net,
            &profile,
            &session(),
            &model,
            serde_json::json!({"model":"ignored","stream":false,"messages":[],"temperature":0.1}),
            true,
            0,
            operation(),
        )
        .await
        .unwrap();
    assert_eq!(prepared.request.origin, "api");
    assert!(prepared.request.subdomain.is_none());
    assert_eq!(prepared.request.method, Method::POST);
    assert_eq!(prepared.request.path, "/api/v1/chat/completions");
    assert!(prepared.stream);
    assert!(prepared.decoder.is_some());
    assert_eq!(prepared.request.headers.len(), 2);
    assert!(prepared
        .request
        .headers
        .iter()
        .any(|(name, value)| { name == header::CONTENT_TYPE && value == "application/json" }));
    assert!(prepared.request.headers.iter().any(|(name, value)| {
        name == header::AUTHORIZATION
            && value == "Bearer synthetic-working-key"
            && value.is_sensitive()
    }));
    assert_eq!(
        serde_json::from_slice::<Value>(&prepared.request.body).unwrap(),
        serde_json::json!({"model":"openai/gpt-oss-120b","stream":true,"messages":[],"temperature":0.1})
    );
    for invalid in [
        Value::Null,
        serde_json::json!([]),
        serde_json::json!("text"),
        serde_json::json!(3),
    ] {
        assert!(matches!(
            OpenRouter
                .prepare(
                    &net,
                    &profile,
                    &session(),
                    &model,
                    invalid,
                    false,
                    0,
                    operation()
                )
                .await,
            Err(PluginError::BadRequest(_))
        ));
    }
}

#[tokio::test]
async fn synthetic_json_preserves_usage_bytes_and_inclusive_token_totals() {
    assert_usage(
        &parse_json(one(Bytes::from_static(JSON))).await,
        "gen-synthetic-json",
    );
}

#[tokio::test]
async fn synthetic_sse_uses_the_last_usage_chunk_for_id_model_and_usage() {
    assert_usage(
        &parse_sse(one(Bytes::from_static(SSE))).await,
        "gen-synthetic-sse",
    );
    // Exercise every possible boundary, including field and event delimiters.
    for split in 0..=SSE.len() {
        let parts = [
            Bytes::copy_from_slice(&SSE[..split]),
            Bytes::copy_from_slice(&SSE[split..]),
        ];
        assert_usage(&parse_sse(body(parts)).await, "gen-synthetic-sse");
    }
}

#[tokio::test]
async fn sse_accepts_crlf_multiline_data_and_split_utf8() {
    let sse = "\u{feff}: synthetic comment\r\n\r\ndata: {\"id\":\"\u{e9}\",\r\ndata: \"model\":\"m\",\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":2}}\r\n\r\ndata: [DONE]\r\n\r\n";
    let parts = sse
        .as_bytes()
        .iter()
        .map(|byte| Bytes::copy_from_slice(&[*byte]))
        .collect::<Vec<_>>();
    let outcome = parse_sse(body(parts)).await;
    assert!(outcome.terminated);
    assert!(!outcome.error);
    assert_eq!(outcome.upstream_id.as_deref(), Some("\u{e9}"));
    assert_eq!(outcome.input_tokens, Some(1));
    assert_eq!(outcome.output_tokens, Some(2));
}

#[tokio::test]
async fn an_event_without_an_end_stops_at_the_free_memory_and_is_no_whole_answer() {
    use tee_miner_provider_api::room::{covered, Room};
    let usage = r#"data: {"model":"m","usage":{"prompt_tokens":1,"completion_tokens":2}}"#;
    let start = futures_util::stream::iter([Bytes::from(format!("{usage}\n\ndata: "))]);
    let endless = start.chain(futures_util::stream::repeat(Bytes::from(vec![b'x'; 4096])));
    let outcome = parse_sse(Box::pin(covered(endless, Room::of(|| 1 << 20)))).await;
    assert!(!outcome.terminated);
}

#[tokio::test]
async fn errors_are_sticky_and_done_is_required() {
    let usage = r#"{"model":"m","usage":{"prompt_tokens":1,"completion_tokens":2}}"#;
    for bad in [
        r#"{"error":null}"#,
        r#"{"error":{"message":"synthetic error"}}"#,
        "{",
        "",
    ] {
        let sse = format!("data: {bad}\n\ndata: {usage}\n\ndata: [DONE]\n\n");
        let outcome = parse_sse(one(sse)).await;
        assert!(outcome.terminated);
        // An empty data event is still an event and is not JSON.
        assert!(outcome.error, "{bad}");
    }
    let outcome = parse_sse(one(format!("data: {usage}\n\n"))).await;
    assert!(!outcome.terminated);
    let outcome = parse_sse(one(
        "event: error\ndata: {\"message\":\"synthetic\"}\n\ndata: [DONE]\n\n",
    ))
    .await;
    assert!(outcome.error);
    let outcome = parse_sse(one("event: error\ndata: [DONE]\n\n")).await;
    assert!(outcome.terminated);
    assert!(outcome.error);
    let outcome = parse_sse(one("data: [DONE]\n\ndata: {\"error\":null}\n\n")).await;
    assert!(outcome.error);
    let outcome = parse_sse(one(Bytes::from_static(b"data: \xff\n\ndata: [DONE]\n\n"))).await;
    assert!(outcome.error);
}

#[tokio::test]
async fn last_usage_chunk_clears_missing_or_invalid_metadata_and_tokens() {
    let initial =
        r#"data: {"id":"old","model":"old","usage":{"prompt_tokens":1,"completion_tokens":2}}"#;
    for last in [r#"{"usage":null}"#, r#"{"usage":[]}"#, r#"{"usage":{}}"#] {
        let sse = format!("{initial}\n\ndata: {last}\n\ndata: [DONE]\n\n");
        let outcome = parse_sse(one(sse)).await;
        assert!(outcome.terminated);
        assert!(!outcome.error);
        assert!(outcome.upstream_id.is_none());
        assert!(outcome.model_reported.is_none());
        assert!(outcome.input_tokens.is_none());
        assert!(outcome.output_tokens.is_none());
    }
    for invalid in ["-1", "1.5", "\"3\"", "18446744073709551616", "null"] {
        let json = format!(r#"{{"usage":{{"prompt_tokens":{invalid},"completion_tokens":2}}}}"#);
        let outcome = parse_json(one(json)).await;
        assert!(outcome.terminated);
        assert!(outcome.input_tokens.is_none());
        assert_eq!(outcome.output_tokens, Some(2));
    }
    let outcome = parse_json(one(
        r#"{"usage":{"prompt_tokens":18446744073709551615,"completion_tokens":0}}"#,
    ))
    .await;
    assert_eq!(outcome.input_tokens, Some(u64::MAX));
    assert_eq!(outcome.output_tokens, Some(0));
}

#[tokio::test]
async fn json_requires_a_whole_json_value_and_reports_present_error_even_null() {
    for invalid in ["", "{", "{}{}"] {
        let outcome = parse_json(one(invalid.to_owned())).await;
        assert!(!outcome.terminated, "{invalid}");
        assert!(outcome.error, "{invalid}");
    }
    for valid in ["[]", "null", "false", "3", "\"synthetic\""] {
        let outcome = parse_json(one(valid.to_owned())).await;
        assert!(outcome.terminated);
        assert!(!outcome.error);
        assert!(outcome.usage.is_none());
        let outcome = parse_sse(one(format!("data: {valid}\n\ndata: [DONE]\n\n"))).await;
        assert!(outcome.terminated);
        assert!(!outcome.error);
        assert!(outcome.usage.is_none());
    }
    for error in ["null", "{}", "false", "\"synthetic\""] {
        let outcome = parse_json(one(format!("{{\"error\":{error}}}"))).await;
        assert!(outcome.terminated);
        assert!(outcome.error);
    }
}

#[tokio::test]
async fn nonstream_limit_is_inclusive_and_overflow_is_not_terminated() {
    let mut exact = vec![b' '; NONSTREAM_LIMIT];
    exact[..2].copy_from_slice(b"{}");
    assert!(parse_json(one(exact.clone())).await.terminated);
    exact.push(b' ');
    assert!(!parse_json(one(exact)).await.terminated);
    let parts = [
        Bytes::from(vec![b' '; NONSTREAM_LIMIT]),
        Bytes::from_static(b"{}"),
    ];
    assert!(!parse_json(body(parts)).await.terminated);
}

#[tokio::test]
async fn arbitrary_bytes_never_panic_and_json_termination_matches_serde() {
    for byte in 0..=255 {
        let bytes = vec![byte; 257];
        let json = parse_json(one(bytes.clone())).await;
        assert_eq!(
            json.terminated,
            serde_json::from_slice::<Value>(&bytes).is_ok()
        );
        let sse = parse_sse(one(bytes)).await;
        assert!(!sse.terminated);
    }
}

#[tokio::test]
async fn raw_usage_does_not_bypass_the_standard_json_depth_limit() {
    let nested = format!("{}0{}", "[".repeat(129), "]".repeat(129));
    let json = format!("{{\"model\":\"m\",\"usage\":{{\"prompt_tokens\":1,\"completion_tokens\":2,\"nested\":{nested}}}}}");
    let outcome = parse_json(one(json.clone())).await;
    assert!(!outcome.terminated);
    assert!(outcome.error);
    let outcome = parse_sse(one(format!("data: {json}\n\ndata: [DONE]\n\n"))).await;
    assert!(outcome.terminated);
    assert!(outcome.error);
}

/// Progress events in the order the parser reports them (technical section 11.2).
#[derive(Default)]
struct Events(Vec<Event>, usize);

#[derive(Debug, PartialEq)]
enum Event {
    Content,
    Error(Option<u32>, String),
}

impl Progress for Events {
    fn content(&mut self) {
        self.0.push(Event::Content);
    }
    fn provider_error(&mut self, error: ProviderError) {
        self.0.push(Event::Error(error.provider_code, error.raw));
    }
    fn terminated(&mut self) {
        self.1 += 1;
    }
}

/// Parses `parts` through the public `prepare` and `Parser` path.
async fn parsed(stream: bool, parts: Vec<&str>) -> (Outcome, Vec<Event>) {
    let (outcome, events) = parsed_events(stream, parts).await;
    (outcome, events.0)
}

/// As `parsed`, with every progress event including `terminated()`.
async fn parsed_events(stream: bool, parts: Vec<&str>) -> (Outcome, Events) {
    let profile = profile();
    let net = Origins::new(&profile, [0; 32]).unwrap();
    let session = session();
    let model = ModelEntry {
        canonical: "gpt-oss-120b".into(),
        provider_model: "openai/gpt-oss-120b".into(),
    };
    let mut prepared = OpenRouter
        .prepare(
            &net,
            &profile,
            &session,
            &model,
            serde_json::json!({"messages":[]}),
            stream,
            0,
            operation(),
        )
        .await
        .unwrap();
    let head = Head {
        status: 200,
        headers: http::HeaderMap::new(),
        peer_certificate: Bytes::from_static(b"test TLS certificate"),
    };
    let mut events = Events::default();
    let parts = parts.into_iter().map(|part| Bytes::from(part.to_owned()));
    let outcome = prepared
        .parser
        .parse(&net, &session, &head, body(parts), &mut events)
        .await;
    (outcome, events)
}

const USAGE_CHUNK: &str = "data: {\"id\":\"gen-p\",\"model\":\"openai/gpt-oss-120b\",\"choices\":[],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":7,\"prompt_tokens_details\":{\"cached_tokens\":4}}}\n\n";

/// OpenRouter plugin canon section 6: content progress for non-empty content, reasoning and
/// tool calls; comments, role-only and usage-only chunks are service events.
#[tokio::test]
async fn sse_progress_marks_content_reasoning_and_tool_calls_only() {
    let (outcome, events) = parsed(
        true,
        vec![
            ": OPENROUTER PROCESSING\n\n",
            "data: {\"id\":\"gen-p\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}]}\n\n",
            "data: {\"id\":\"gen-p\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hel\"}}]}\n\n",
            "data: {\"id\":\"gen-p\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning\":\"think\"}}]}\n\n",
            "data: {\"id\":\"gen-p\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-1\",\"type\":\"function\",\"function\":{\"name\":\"lookup\",\"arguments\":\"{}\"}}]}}]}\n\n",
            USAGE_CHUNK,
            "data: [DONE]\n\n",
        ],
    )
    .await;
    assert_eq!(events, [Event::Content, Event::Content, Event::Content]);
    assert!(outcome.terminated && !outcome.error && !outcome.malformed);
    assert_eq!(
        (
            outcome.input_tokens,
            outcome.cached_tokens,
            outcome.output_tokens
        ),
        (Some(12), Some(4), Some(7))
    );
}

/// Technical section 11.2: a non-stream response is one content event, reported
/// once the body is parsed; plugin canon section 6 reads `prompt_tokens_details`.
#[tokio::test]
async fn json_progress_is_one_content_event_with_cached_tokens() {
    let (outcome, events) = parsed(false, vec![std::str::from_utf8(JSON).unwrap()]).await;
    assert_eq!(events, [Event::Content]);
    assert_usage(&outcome, "gen-synthetic-json");
    assert_eq!(outcome.cached_tokens, Some(4));
    assert!(!outcome.malformed);
}

/// Technical section 11.2 (rule 7) and plugin canon section 6: no cache details mean zero.
#[tokio::test]
async fn cached_tokens_are_zero_when_the_provider_omits_them() {
    let usage = "{\"id\":\"gen-z\",\"model\":\"openai/gpt-oss-120b\",\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}";
    let (outcome, _) = parsed(true, vec![&format!("data: {usage}\n\ndata: [DONE]\n\n")]).await;
    assert_eq!(outcome.cached_tokens, Some(0));
    let (outcome, _) = parsed(false, vec![usage]).await;
    assert_eq!(outcome.cached_tokens, Some(0));
    let empty_details = "{\"id\":\"gen-z\",\"model\":\"openai/gpt-oss-120b\",\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"prompt_tokens_details\":{}}}";
    let (outcome, _) = parsed(false, vec![empty_details]).await;
    assert_eq!(outcome.cached_tokens, Some(0));
}

/// Plugin canon section 6: the usage is kept byte for byte, also when its first
/// member is serde_json's private name, which a decoded `Value` would replace.
#[tokio::test]
async fn usage_with_serde_json_private_member_name_keeps_its_bytes() {
    let usage = r#"{"$serde_json::private::RawValue":"[1]"}"#;
    let json = format!(r#"{{"model":"m","usage":{usage}}}"#);
    for stream in [false, true] {
        let wire = if stream {
            format!("data: {json}\n\ndata: [DONE]\n\n")
        } else {
            json.clone()
        };
        let (outcome, _) = parsed(stream, vec![&wire]).await;
        assert!(outcome.terminated && !outcome.error);
        assert_eq!(outcome.usage.as_ref().map(|usage| usage.get()), Some(usage));
        assert_eq!(outcome.cached_tokens, Some(0));
        assert_eq!(outcome.input_tokens, None);
    }
}

fn tool_delta(call: &str) -> String {
    format!("data: {{\"id\":\"gen-t\",\"choices\":[{{\"index\":0,\"delta\":{{\"tool_calls\":[{call}]}}}}]}}\n\n")
}

/// OpenRouter plugin canon section 6: `tool_calls` arguments are assembled per `index`;
/// each call needs a non-empty name and arguments that parse as a JSON object.
/// A malformed command is not an error of the response.
#[tokio::test]
async fn tool_call_arguments_are_assembled_by_index_and_must_be_json_objects() {
    let call = |index: u32, name: Option<&str>, arguments: &str| {
        let function = match name {
            Some(name) => serde_json::json!({"name": name, "arguments": arguments}),
            None => serde_json::json!({"arguments": arguments}),
        };
        tool_delta(
            &serde_json::json!({"index": index, "type": "function", "function": function})
                .to_string(),
        )
    };
    let cases: Vec<(&str, Vec<String>, bool)> = vec![
        (
            "split valid arguments and a second call",
            vec![
                call(0, Some("lookup"), "{\"city\":"),
                call(1, Some("noop"), "{}"),
                call(0, None, "\"Paris\"}"),
            ],
            false,
        ),
        (
            "unterminated arguments",
            vec![call(0, Some("lookup"), "{\"city\":")],
            true,
        ),
        (
            "array arguments",
            vec![call(0, Some("lookup"), "[1,2]")],
            true,
        ),
        (
            "string arguments",
            vec![call(0, Some("lookup"), "\"Paris\"")],
            true,
        ),
        ("empty arguments", vec![call(0, Some("lookup"), "")], true),
        ("empty name", vec![call(0, Some(""), "{}")], true),
        ("missing name", vec![call(0, None, "{}")], true),
        (
            "second call broken",
            vec![call(0, Some("lookup"), "{}"), call(1, Some("noop"), "{")],
            true,
        ),
    ];
    for (case, calls, malformed) in cases {
        let mut parts: Vec<&str> = calls.iter().map(String::as_str).collect();
        parts.push(USAGE_CHUNK);
        parts.push("data: [DONE]\n\n");
        let (outcome, events) = parsed(true, parts).await;
        assert_eq!(outcome.malformed, malformed, "{case}");
        assert!(outcome.terminated && !outcome.error, "{case}");
        assert_eq!(events.len(), calls.len(), "{case}");
    }
    for (arguments, malformed) in [("{\"a\":1}", false), ("{oops", true)] {
        let json = serde_json::json!({
            "id": "gen-t", "model": "openai/gpt-oss-120b",
            "choices": [{"message": {"role": "assistant", "content": null, "tool_calls": [
                {"id": "call-1", "type": "function", "function": {"name": "lookup", "arguments": arguments}}
            ]}}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2}
        })
        .to_string();
        let (outcome, _) = parsed(false, vec![&json]).await;
        assert_eq!(outcome.malformed, malformed, "{arguments}");
        assert!(outcome.terminated && !outcome.error, "{arguments}");
    }
}

/// OpenRouter plugin canon section 6: a chunk or body with `error` reports
/// `provider_code = error.code` and `raw = error.message`.
#[tokio::test]
async fn provider_error_chunks_report_code_and_message() {
    let error = "data: {\"id\":\"gen-e\",\"error\":{\"code\":502,\"message\":\"Upstream failed\"},\"choices\":[{\"index\":0,\"delta\":{\"content\":\"\"},\"finish_reason\":\"error\"}]}\n\n";
    let (outcome, events) = parsed(
        true,
        vec![
            "data: {\"id\":\"gen-e\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"}}]}\n\n",
            error,
            "data: [DONE]\n\n",
        ],
    )
    .await;
    assert!(outcome.error);
    assert_eq!(
        events,
        [
            Event::Content,
            Event::Error(Some(502), "Upstream failed".into())
        ]
    );
    let (outcome, events) = parsed(true, vec![error, "data: [DONE]\n\n"]).await;
    assert!(outcome.error);
    assert_eq!(events, [Event::Error(Some(502), "Upstream failed".into())]);
    let (outcome, events) = parsed(
        false,
        vec!["{\"error\":{\"code\":503,\"message\":\"No endpoints\"}}"],
    )
    .await;
    assert!(outcome.error);
    assert!(events.contains(&Event::Error(Some(503), "No endpoints".into())));
}

async fn decoder(key: &str) -> Box<dyn Decoder> {
    let profile = profile();
    let net = Origins::new(&profile, [0; 32]).unwrap();
    let model = ModelEntry {
        canonical: "gpt-oss-120b".into(),
        provider_model: "openai/gpt-oss-120b".into(),
    };
    let mut session = session();
    session.state = Box::new(Zeroizing::new(key.to_owned()));
    let body = serde_json::json!({"messages":[]});
    let prepared = OpenRouter
        .prepare(&net, &profile, &session, &model, body, true, 0, operation())
        .await
        .unwrap();
    prepared.decoder.expect("the working key decoder")
}

/// The decoder's output for each fragment and then for `finish`.
async fn fragments(key: &str, parts: &[&[u8]]) -> Vec<Bytes> {
    let mut decoder = decoder(key).await;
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
/// replaces every whole occurrence of the working key, also one split between
/// fragments, before the seller program or the parser gets the bytes; only the
/// end of the last unfinished line, at most the key's length minus one byte,
/// waits for the next fragment.
#[tokio::test]
async fn decoder_replaces_the_working_key_however_the_body_is_split() {
    for key in ["synthetic-working-key", "sk-or-a-sk-or-b"] {
        let start = &key[..5];
        let error =
            format!(r#"{{"error":{{"code":401,"message":"key {key} is not {key}{key}"}}}}"#);
        let wire = format!("data: {error}\n\n{start}{key} {start}");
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
    // The key has 21 bytes, so at most 20 wait.
    let mut decoder = decoder("synthetic-working-key").await;
    for event in [&b"data: {\"choices\":[]}\n\n"[..], b"data: {}\r\r"] {
        assert_eq!(decoder.decode(Bytes::from_static(event)).unwrap(), event);
    }
    let line = b"data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}]}";
    let (sent, held) = line.split_at(line.len() - 20);
    assert_eq!(decoder.decode(Bytes::from_static(line)).unwrap(), sent);
    assert_eq!(decoder.finish().unwrap(), held);
}

/// Technical specification section 11.2, rule 2: how many bytes wait does not
/// depend on the key's bytes, so the fragment ends do not tell whether a text
/// begins the key: two keys of one length give the same fragments of a
/// streaming and of a non-streaming body that hold beginnings of one of them.
#[tokio::test]
async fn decoder_fragment_ends_do_not_depend_on_the_key() {
    let (key, other) = ("sk-or-a-sk-or-b", "zz-zz-z-zz-zz-z");
    for wire in [
        "data: {\"content\":\"sk-or-a-sk\"}\n\ndata: {\"content\":\"say sk-or-a-sk-or-\"}\n\n",
        "{\"choices\":[{\"message\":{\"content\":\"say sk-or-a-sk-or- and sk-or-a\"}}]}",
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

/// Technical section 10.9, plugin canon section 4: a probe asks its task and declares no function.
#[test]
fn probe_body_carries_the_task_without_tools() {
    let messages = serde_json::json!([{"role":"user","content":"Explain the tides."}]);
    assert_eq!(
        OpenRouter.probe_body(messages.clone(), 173),
        serde_json::json!({"messages":messages,"max_tokens":173})
    );
}

/// Technical section 11.2, rule 9 and `Progress::terminated`: the parser reports
/// the end of the response once, as soon as it reads `data: [DONE]` or has
/// parsed a non-stream body, and never without that end.
#[tokio::test]
async fn terminated_is_reported_once_at_the_protocol_end() {
    let (outcome, events) = parsed_events(true, vec![USAGE_CHUNK, "data: [DONE]\n\n"]).await;
    assert!(outcome.terminated);
    assert_eq!(events.1, 1);
    let (outcome, events) = parsed_events(true, vec![USAGE_CHUNK]).await;
    assert!(!outcome.terminated);
    assert_eq!(events.1, 0);
    let (outcome, events) = parsed_events(false, vec![std::str::from_utf8(JSON).unwrap()]).await;
    assert!(outcome.terminated);
    assert_eq!(events.1, 1);
}

#[tokio::test]
async fn an_sse_body_that_ends_within_the_prefix_is_polled_no_more() {
    // `unfold` panics when it is polled again after its end.
    let short: Body = Box::pin(futures_util::stream::unfold(true, |more| async move {
        more.then(|| (Bytes::from_static(b"\n"), false))
    }));
    assert!(!parse_sse(short).await.error);
}

/// Depth-limit cases: an object with `NEST` inside this many containers,
/// and its input tokens.
const NESTED: [(&str, usize, Option<u64>); 2] = [
    (r#"{"model":"m","nested":NEST}"#, 1, None),
    (
        r#"{"model":"m","usage":{"prompt_tokens":1,"completion_tokens":2,"nested":NEST}}"#,
        2,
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
    for &(template, levels, tokens) in &NESTED {
        let json = nested_object(127, template, levels);
        let outcome = parse_json(one(json.clone())).await;
        assert!(outcome.terminated && !outcome.error);
        assert_eq!(outcome.model_reported.as_deref(), Some("m"));
        let outcome = parse_sse(one(format!("data: {json}\n\ndata: [DONE]\n\n"))).await;
        assert!(outcome.terminated && !outcome.error);
        assert_eq!(outcome.input_tokens, tokens);
        let json = nested_object(128, template, levels);
        let outcome = parse_json(one(json.clone())).await;
        assert!(!outcome.terminated && outcome.error);
        let outcome = parse_sse(one(format!("data: {json}\n\ndata: [DONE]\n\n"))).await;
        assert!(outcome.terminated && outcome.error);
        assert!(outcome.usage.is_none());
    }
}

#[tokio::test]
async fn duplicate_keys_keep_the_last_value() {
    let json = r#"{"id":"a","id":"b","model":"m","usage":{"prompt_tokens":1,"completion_tokens":2},"usage":{ "prompt_tokens":3,"completion_tokens":4 },"error":{"code":1},"error":{"code":2,"message":"last"}}"#;
    for stream in [false, true] {
        let wire = if stream {
            format!("data: {json}\n\ndata: [DONE]\n\n")
        } else {
            json.to_owned()
        };
        let (outcome, events) = parsed_events(stream, vec![&wire]).await;
        assert!(outcome.terminated && outcome.error);
        assert_eq!(outcome.upstream_id.as_deref(), Some("b"));
        assert_eq!(
            outcome.usage.as_ref().map(|usage| usage.get()),
            Some(r#"{ "prompt_tokens":3,"completion_tokens":4 }"#)
        );
        assert_eq!(outcome.input_tokens, Some(3));
        assert_eq!(events.0, vec![Event::Error(Some(2), "last".into())]);
    }
    let sse = r#"data: {"usage":{"prompt_tokens":1,"completion_tokens":2},"usage":null}"#;
    let outcome = parse_sse(one(format!("{sse}\n\ndata: [DONE]\n\n"))).await;
    assert!(outcome.terminated && !outcome.error);
    assert!(outcome.usage.is_none() && outcome.input_tokens.is_none());
}

/// Technical section 18, item 4, and section 11.2, rules 6, 7 and 9: one
/// certifiable answer recorded as a JSON body and as an SSE stream, with the
/// same id, model, usage and content, gives the same `Outcome`: the named
/// model, the usage bytes, all input tokens with their cached part, all output
/// tokens, `error = false` and `terminated = true`.
#[tokio::test]
async fn one_answer_as_json_and_as_sse_gives_the_same_outcome() {
    let usage = r#"{ "prompt_tokens": 12, "completion_tokens": 7, "prompt_tokens_details": {"cached_tokens": 4} }"#;
    let head = r#""id":"gen-same","model":"openai/gpt-oss-120b""#;
    let json = format!(
        r#"{{{head},"choices":[{{"message":{{"role":"assistant","content":"same answer"}}}}],"usage":{usage}}}"#
    );
    let sse = format!(
        "data: {{{head},\"choices\":[{{\"delta\":{{\"content\":\"same answer\"}}}}]}}\n\n\
         data: {{{head},\"choices\":[],\"usage\":{usage}}}\n\ndata: [DONE]\n\n"
    );
    let fields = |outcome: Outcome| {
        (
            outcome.upstream_id,
            outcome.model_reported,
            outcome.usage.map(|usage| usage.get().to_owned()),
            [
                outcome.input_tokens,
                outcome.cached_tokens,
                outcome.output_tokens,
            ],
            [outcome.error, outcome.terminated, outcome.malformed],
            outcome.provenance.is_none(),
        )
    };
    let expected = (
        Some("gen-same".to_owned()),
        Some("openai/gpt-oss-120b".to_owned()),
        Some(usage.to_owned()),
        [Some(12), Some(4), Some(7)],
        [false, true, false],
        true,
    );
    assert_eq!(fields(parsed(false, vec![json.as_str()]).await.0), expected);
    assert_eq!(fields(parsed(true, vec![sse.as_str()]).await.0), expected);
}

#[tokio::test]
async fn malformed_chunks_set_error_and_odd_fields_are_ignored() {
    for bad in ["{\"id\":}", "{\"a\":1,}", "[1", "nul", "{\"a\":\"\\x\"}"] {
        let outcome = parse_sse(one(format!("data: {bad}\n\ndata: [DONE]\n\n"))).await;
        assert!(outcome.terminated && outcome.error, "{bad}");
    }
    let odd = r#"{"id":5,"model":[],"choices":{"delta":{"content":"x"}},"usage":{"prompt_tokens":1,"completion_tokens":2}}"#;
    let (outcome, events) =
        parsed_events(true, vec![&format!("data: {odd}\n\ndata: [DONE]\n\n")]).await;
    assert!(outcome.terminated && !outcome.error && !outcome.malformed);
    assert!(outcome.upstream_id.is_none() && outcome.model_reported.is_none());
    assert_eq!(outcome.input_tokens, Some(1));
    assert!(events.0.is_empty());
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
        let body = format!(r#"{{"id":"{id}","model":"{model}","usage":{usage}}}"#);
        let outcome = parse_json(one(body)).await;
        assert!(outcome.oversized);
        assert!(outcome.terminated);
        assert_eq!(
            outcome.upstream_id.as_deref(),
            (id.len() < 2).then_some("r")
        );
        assert_eq!(
            outcome.model_reported.as_deref(),
            (model.len() < 2).then_some("m")
        );
        assert_eq!(outcome.usage.is_some(), pad.is_empty());
    }
    let outcome = parse_json(one(format!(r#"{{"id":"r","model":"m","usage":{usage}}}"#))).await;
    assert!(!outcome.oversized);
    assert_eq!(outcome.usage.unwrap().get(), usage);
}

/// Technical section 11.2: text, reasoning under each name that providers give it and a part of a
/// function call are content; a chunk with only a role or with empty fields is not.
#[tokio::test]
async fn every_name_of_the_content_is_progress_and_a_role_is_not() {
    use serde_json::json;
    let counted = async |delta: &serde_json::Value| {
        let wire = format!(
            "data: {}\n\n",
            json!({"choices":[{"index":0,"delta":delta}]})
        );
        let (outcome, events) = parsed(true, vec![&wire]).await;
        assert!(!outcome.error, "{delta}");
        events == [Event::Content]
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
