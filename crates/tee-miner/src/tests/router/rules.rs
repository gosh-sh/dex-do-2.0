//! Single rules of the miner's interfaces (technical sections 3.4 and 8 to 12), each over a real
//! stand of this directory.

use super::*;

/// The JSON answer of a request that must succeed.
async fn answer(request: reqwest::RequestBuilder) -> Value {
    let response = request.send().await.unwrap();
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

/// The host clock in Unix milliseconds.
fn unix_ms() -> u64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    now.unwrap().as_millis() as u64
}

/// T §8.2: the methods of a seller program are on its socket only, and the import on the operator
/// API only; the same request on the other side is an unknown method and changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t8_2_each_method_is_only_on_its_own_side() {
    let h = Harness::start().await;
    let (_, sign, _) = h.activate().await;
    let tool = |path: &str| format!("http://localhost{path}");
    let state = h.tools[0].put(tool("/v1/tool/state")).body("kept");
    assert_eq!(state.send().await.unwrap().status(), 200);
    let response = h.infer("success", [0x31; 32]).await;
    let receipt = format!("/v1/receipts/{}", request_id(&response));
    response.bytes().await.unwrap();
    let manifest = h.status().await["key_manifest"].clone();
    let sent = h.provider.inference_count.load(Ordering::SeqCst);

    let infer = format!(
        "/v1/infer?profile={DUMMY}&model=canonical&context={}&stream=true",
        "32".repeat(32)
    );
    let key = json!({"value":"22".repeat(32)}).to_string();
    let requests = [
        (Method::PUT, "/v1/tool/keys/wallet_ed25519", key.as_str()),
        (Method::POST, infer.as_str(), r#"{"messages":[]}"#),
        (Method::GET, receipt.as_str(), ""),
        (Method::DELETE, receipt.as_str(), ""),
        (Method::PUT, "/v1/tool/state", "changed"),
        (Method::GET, "/v1/tool/state", ""),
    ];
    for (method, path, body) in requests {
        let request = h.operator.request(method, h.operator_url(path));
        let request = request.header("content-type", "application/json");
        let response = request.body(body.to_owned()).send().await.unwrap();
        assert_error(response, 404, "not_found").await;
    }
    for path in ["/v1/import/start", "/v1/import/finish"] {
        let body = json!({"nonce":"44".repeat(32)});
        let request = h.tools[0].post(tool(path)).json(&body);
        assert_error(request.send().await.unwrap(), 404, "not_found").await;
    }

    assert_eq!(h.provider.inference_count.load(Ordering::SeqCst), sent);
    assert_eq!(h.status().await["key_manifest"], manifest);
    let kept = h.tools[0].get(tool("/v1/tool/state")).send().await.unwrap();
    assert_eq!(kept.bytes().await.unwrap(), "kept");
    let envelope = answer(h.tools[0].get(tool(&receipt))).await;
    verify_envelope(envelope, sign, b"tee-miner/v1/receipt\0");
}

/// T §10.5: `profile`, `model` and `context` are required parameters; `stream` is false when it is
/// absent, whatever the body says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_5_the_query_names_profile_model_and_context_and_stream_is_false_by_default() {
    let stand = router_stand(4).await;
    let answer = json!({"id":"gen-router","model":"provider/m1",
        "choices":[{"message":{"content":"OK"}}],
        "usage":{"prompt_tokens":3,"completion_tokens":1}});
    let steps = vec![
        Step::Head(200, "application/json"),
        Step::Bytes(answer.to_string().into_bytes()),
    ];
    stand.providers[0].script("json", steps);
    let send = |query: String| {
        let request = stand.api.tools[0].post(format!("http://localhost/v1/infer?{query}"));
        request
            .json(&json!({"messages":[], "script":"json", "stream":true}))
            .send()
    };
    let context = "51".repeat(32);
    let query = [
        format!("profile={ROUTER}"),
        "model=m1".to_owned(),
        format!("context={context}"),
    ];
    let before = stand.providers[0].tool_requests().len();
    for missing in 0..query.len() {
        let mut rest = query.to_vec();
        rest.remove(missing);
        let response = send(rest.join("&")).await.unwrap();
        assert!(!response.headers().contains_key("miner-request-id"));
        infer_refusal(response, 400, "malformed").await;
    }
    assert_eq!(stand.providers[0].tool_requests().len(), before);

    let response = send(query.join("&")).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "application/json");
    let id = request_id(&response);
    assert_eq!(response.bytes().await.unwrap(), answer.to_string());
    let requests = stand.providers[0].tool_requests();
    assert_eq!(requests.len(), before + 1);
    assert_eq!(requests[before].body["stream"], false);
    assert_eq!(stand.receipt(0, &id).await["stream"], false);
}

/// T §8.1: a request body is JSON with `Content-Type: application/json`, on both APIs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t8_1_a_body_without_the_json_content_type_is_malformed() {
    let h = Harness::start().await;
    let body = json!({"nonce":"5a".repeat(32)}).to_string();
    for (client, url) in [
        (&h.operator, h.operator_url("/v1/attest")),
        (&h.tools[0], "http://localhost/v1/attest".to_owned()),
    ] {
        let absent = client.post(&url).body(body.clone()).send().await.unwrap();
        assert_error(absent, 400, "malformed").await;
        for (content_type, status) in [
            ("text/plain", 400),
            ("application/json", 200),
            ("application/json; charset=utf-8", 200),
        ] {
            let request = client.post(&url).header("content-type", content_type);
            let response = request.body(body.clone()).send().await.unwrap();
            assert_eq!(response.status(), status, "{content_type}");
        }
    }
}

/// T §§9.4, 10.2, 10.3: the exact answers to a data secret, its reading and a declared key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t9_4_the_answers_to_a_data_secret_its_reading_and_a_tool_key_are_exact() {
    let h = Harness::start().await;
    let (operator, sign, kem) = h.discover().await;
    let mut hash = h.status().await["key_manifest_hash"].clone();
    for (seq, key) in [(2, "22".repeat(32)), (7, "23".repeat(32))] {
        let secret = secret_request(
            &operator,
            sign,
            kem,
            "tool_data",
            "alpha/wallet",
            seq,
            b"\0raw",
        );
        let post = h.operator.post(h.operator_url("/v1/secrets")).json(&secret);
        assert_eq!(answer(post).await, json!({"seq":seq}));
        let read = h.tools[0].get("http://localhost/v1/tool/data/wallet");
        let read = read.send().await.unwrap();
        assert_eq!(read.headers()["content-type"], "application/octet-stream");
        assert_eq!(read.bytes().await.unwrap().as_ref(), b"\0raw");

        let put = h.tools[0].put("http://localhost/v1/tool/keys/wallet_ed25519");
        let declared = answer(put.json(&json!({"value":key}))).await;
        let status = h.status().await;
        assert_eq!(
            status["key_manifest"]["tools"]["alpha"]["wallet_ed25519"],
            json!(key)
        );
        let canonical = serde_json::to_vec(&status["key_manifest"]).unwrap();
        assert_ne!(declared["key_manifest_hash"], hash);
        hash = json!(hex::encode(Sha256::digest(&canonical)));
        assert_eq!(declared, json!({"key_manifest_hash":hash}));
    }
}

fn names(value: &Value) -> Vec<&str> {
    let mut names: Vec<_> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    names.sort();
    names
}

/// T §9.1: the fields of the status, its version and start time, and the key origin of a session:
/// null without one, `operator` for the user's key and `miner` for a key that the miner issued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t9_1_the_status_has_exactly_its_fields_and_names_the_origin_of_each_key() {
    let before = unix_ms();
    let stand = stand(1, |ports| {
        json!({OPENROUTER:openrouter_profile(json!({})),
            ROUTER:router_profile(ports[0], &["m1"], 4)})
    })
    .await;
    let after = unix_ms();
    let fresh = stand.api.status().await;
    let fields = [
        "bootstrap_nonce",
        "key_manifest",
        "key_manifest_hash",
        "last_seq",
        "owner_binding",
        "profiles",
        "sale_blocked",
        "sale_capacity",
        "sealed",
        "slots",
        "started_at",
        "tool_data",
        "v",
        "version",
    ];
    assert_eq!(names(&fresh), fields);
    assert_eq!(fresh.get("sale_capacity"), Some(&Value::Null));
    assert_eq!(fresh["sale_blocked"], json!({}));
    assert_eq!(
        fresh["key_manifest_hash"],
        hex::encode(Sha256::digest(
            serde_json::to_vec(&fresh["key_manifest"]).unwrap()
        ))
    );
    assert_eq!(fresh["v"], 1);
    assert_eq!(fresh["version"], env!("CARGO_PKG_VERSION"));
    let started_at = fresh["started_at"].as_u64().unwrap();
    assert!((before..=after).contains(&started_at));
    assert_eq!(
        names(&fresh["slots"]),
        ["busy", "connections", "free", "max"]
    );
    for profile in [ROUTER, OPENROUTER] {
        let entry = &fresh["profiles"][profile];
        let fields = [
            "context_lengths",
            "data_policy",
            "key_id",
            "key_origin",
            "models",
            "plugin",
            "probe",
            "ready",
            "region",
            "requests",
            "slots",
        ];
        assert_eq!(names(entry), fields);
        assert_eq!(entry["ready"], false);
        for nil in ["region", "probe"] {
            assert_eq!(entry.get(nil), Some(&Value::Null));
        }
        assert_eq!(entry["slots"]["busy"], 0);
        assert_eq!(entry["slots"]["free"], entry["slots"]["max"]);
        assert_eq!(names(&entry["slots"]), ["busy", "free", "max"]);
        assert_eq!(
            (&entry["key_origin"], &entry["key_id"]),
            (&Value::Null, &Value::Null)
        );
    }

    stand.discover(ROUTER, 1, br#"{"token":"own"}"#).await;
    let management = br#"{"management_key":"router-management"}"#;
    stand.discover(OPENROUTER, 2, management).await;
    let ready = stand.api.status().await;
    for (profile, origin, id) in [
        (ROUTER, "operator", "own"),
        (OPENROUTER, "miner", "router-key-id"),
    ] {
        let entry = &ready["profiles"][profile];
        assert_eq!(
            (&entry["key_origin"], &entry["key_id"]),
            (&json!(origin), &json!(id))
        );
    }
    assert_eq!(ready["started_at"], fresh["started_at"]);
}

/// T §10.6 step 2: a request id is 16 random bytes, never a counter.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_6_request_ids_are_random_and_never_repeat() {
    let mut ids = BTreeSet::new();
    for _ in 0..2 {
        let stand = router_stand(4).await;
        let script = success("provider/m1", 3, 1, None);
        stand.providers[0].script("success", script);
        let mut last = vec![0; 16];
        for request in 0..4 {
            let response = stand.stream([request; 32], "success").await;
            let id = hex::decode(request_id(&response)).unwrap();
            response.bytes().await.unwrap();
            assert_ne!(id[..8], last[..8]);
            assert_ne!(id[8..], last[8..]);
            last.clone_from(&id);
            assert!(ids.insert(id));
        }
    }
}

/// T §§12.2, 12.4: the times of a receipt and of a purchase report are the guest clock in Unix
/// milliseconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t12_the_times_of_a_receipt_and_of_a_purchase_report_are_unix_milliseconds() {
    let h = Harness::start().await;
    let (_, sign, _) = h.activate().await;
    let before = unix_ms();
    let response = h.infer("success", [0x35; 32]).await;
    let id = request_id(&response);
    response.bytes().await.unwrap();
    let receipt = h.receipt(&id, sign).await;
    let between = unix_ms();
    let time = |name: &str| receipt[name].as_u64().unwrap();
    // The dummy parser reports no content event, so the first token has no time here.
    assert!(before <= time("started_at"));
    assert!(time("started_at") <= time("finished_at"));
    assert!(time("finished_at") <= between);

    let url = h.operator_url(&format!("/v1/purchase-report?profile={DUMMY}"));
    let envelope = answer(h.operator.get(url)).await;
    let after = unix_ms();
    let report = verify_envelope(envelope, sign, b"tee-miner/v1/purchase\0").1;
    let observed_at = report["observed_at"].as_u64().unwrap();
    assert!((between..=after).contains(&observed_at));
}

/// T §12.3: both intervals start when the request goes to the provider, not when it arrives, and
/// the generation ends at the last token, not at the usage or the end marker. T §12.2: the receipt
/// names the time of the first token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t12_3_the_intervals_run_from_the_sending_to_the_first_and_the_last_token() {
    let stand = router_stand(4).await;
    let steps = vec![
        Step::Head(200, SSE),
        Step::Sleep(Duration::from_millis(50)),
        content("one"),
        Step::Sleep(Duration::from_millis(50)),
        content("two"),
        Step::Sleep(Duration::from_secs(2)),
        usage("provider/m1", 3, 2, None),
        done(),
    ];
    stand.providers[0].script("timed", steps);
    let body = json!({"messages":[], "script":"timed", "prepare":"slow"});
    let response = stand.infer(0, ROUTER, "m1", [0x36; 32], true, body).await;
    let id = request_id(&response);
    response.bytes().await.unwrap();
    let receipt = stand.receipt(0, &id).await;
    let certificate = request_certificate(&receipt["certificate"], stand.sign);
    let (first, generation) = (certificate.first_token_ms, certificate.generation_ms);
    assert!((40..1000).contains(&first), "{certificate:?}");
    assert!((first + 40..1000).contains(&generation), "{certificate:?}");
    let time = |name: &str| receipt[name].as_u64().unwrap();
    assert!(
        time("first_token_at") >= time("started_at") + 40,
        "{receipt}"
    );
    assert!(
        time("finished_at") >= time("first_token_at") + 1900,
        "{receipt}"
    );
}

/// T §12.2: provider metadata that cannot fit the receipt is left out whole: null in the receipt,
/// the rest exact, the request not certified.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t12_2_metadata_over_the_receipt_bound_is_null_and_the_rest_stays_exact() {
    let h = Harness::start().await;
    let (_, sign, _) = h.activate().await;
    for (scenario, field) in [
        ("large_provenance", "provenance"),
        ("large_model", "model_reported"),
        ("large_id", "upstream_id"),
    ] {
        let before = unix_ms();
        let response = h.infer(scenario, [0x37; 32]).await;
        let id = request_id(&response);
        let delivered = response.bytes().await.unwrap();
        let url = format!("http://localhost/v1/receipts/{id}");
        let envelope = h.tools[0].get(url).send().await.unwrap();
        let envelope = envelope.bytes().await.unwrap();
        assert!(envelope.len() <= 65_536, "{scenario}: {}", envelope.len());
        let receipt = h.receipt(&id, sign).await;
        assert_eq!(receipt[field], Value::Null, "{scenario}");
        assert_eq!(receipt["certified"], false, "{scenario}");
        let certificate = request_certificate(&receipt["certificate"], sign);
        assert!(matches!(certificate.status, 4 | 5), "{certificate:?}");
        assert_eq!((certificate.input, certificate.output), (0, 0));
        // T §10.6 step 3: the digest of the body as the seller program sent it.
        let sent = json!({"messages":[], "scenario":scenario}).to_string();
        assert_eq!(
            receipt["request_sha256"],
            hex::encode(Sha256::digest(&sent))
        );
        assert_eq!(
            receipt["response_sha256"],
            hex::encode(Sha256::digest(&delivered))
        );
        let time = |name: &str| receipt[name].as_u64().unwrap();
        assert!(before <= time("started_at") && time("started_at") <= time("finished_at"));
        assert!(time("finished_at") <= unix_ms());
    }
}

/// T §§11.2, 12.3: an answer whose provider names no model is not certified; an answer whose whole
/// input came from the cache is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t11_2_no_reported_model_is_not_certified_and_a_wholly_cached_input_is() {
    let stand = router_stand(4).await;
    let unnamed = event(json!({"id":"gen-router", "choices":[],
        "usage":{"prompt_tokens":4,"completion_tokens":2}}));
    let steps = vec![Step::Head(200, SSE), content("hello"), unnamed, done()];
    stand.providers[0].script("unnamed", steps);
    let cached = success("provider/m1", 7, 2, Some(7));
    stand.providers[0].script("cached", cached);
    for (script, certified, status, tokens) in [
        ("unnamed", false, 5, (0, 0, 0)),
        ("cached", true, 1, (7, 2, 7)),
    ] {
        let response = stand.stream([0x38; 32], script).await;
        let id = request_id(&response);
        response.bytes().await.unwrap();
        let receipt = stand.receipt(0, &id).await;
        assert_eq!(receipt["model_reported"].is_null(), !certified, "{script}");
        assert_eq!(receipt["certified"], certified, "{script}");
        let c = request_certificate(&receipt["certificate"], stand.sign);
        assert_eq!((c.status, c.code), (status, 200), "{script}");
        assert_eq!((c.input, c.output, c.cached), tokens, "{script}");
    }
}

/// T §10.6 step 5, M P8: the limit of a provider profile is one for all its models.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_6_all_models_of_a_profile_share_its_limit() {
    let stand = stand(
        1,
        |ports| json!({ROUTER:router_profile(ports[0], &["m1", "m2"], 1)}),
    )
    .await;
    stand.activate(ROUTER, 1, br#"{"token":"own"}"#).await;
    stand.wait_busy(ROUTER, 0).await;
    let provider = &stand.providers[0];
    let steps = vec![
        Step::Head(200, SSE),
        content("held"),
        Step::Signal("held"),
        Step::Wait("rest"),
        usage("provider/m1", 3, 1, None),
        done(),
    ];
    provider.script("hold", steps);
    provider.script("other", success("provider/m2", 3, 1, None));
    let held = stand.stream([0x39; 32], "hold").await;
    provider.reached("held").await;
    let body = json!({"messages":[], "script":"other"});
    let second = || stand.infer(0, ROUTER, "m2", [0x3a; 32], true, body.clone());

    let before = provider.tool_requests().len();
    let refused = infer_failure(second().await, 429, "busy").await;
    assert_eq!(request_certificate(&refused, stand.sign).status, 3);
    assert_eq!(provider.tool_requests().len(), before);
    assert_eq!(
        stand.slots(ROUTER).await,
        json!({"max":1,"busy":1,"free":0})
    );
    assert!(stand.api.status().await["slots"]["free"].as_u64().unwrap() > 0);

    provider.release("rest");
    held.bytes().await.unwrap();
    stand.wait_busy(ROUTER, 0).await;
    assert_eq!(second().await.status(), 200);
}

/// T §10.6 step 11: a provider event that a failure cut is ended by an empty line before the
/// terminal error, and an end marker with a further line is an ordinary event.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_6_a_cut_event_is_ended_and_a_marker_with_another_line_is_forwarded() {
    let stand = router_stand(4).await;
    let cut = b"data: {\"choices\":[".to_vec();
    let marked = |event: &str| event.as_bytes().to_vec();
    let cases = [
        ("cut", cut, "\n\n"),
        ("id", marked("id: 7\ndata: [DONE]\n\n"), ""),
        ("event", marked("data: [DONE]\nevent: end\n\n"), ""),
        ("retry", marked("retry: 5\ndata: [DONE]\n\n"), ""),
        ("comment", marked("data: [DONE]\n: end\n\n"), ""),
    ];
    for (name, bytes, end) in cases {
        let steps = vec![
            Step::Head(200, SSE),
            content("hello"),
            Step::Bytes(bytes),
            Step::Signal(name),
            Step::Wait("abort"),
            Step::Abort,
        ];
        stand.providers[0].script(name, steps.clone());
        let body = json!({"messages":[], "script":name, "silent":true});
        let response = stand.infer(0, ROUTER, "m1", [0x3b; 32], true, body).await;
        stand.providers[0].reached(name).await;
        stand.providers[0].release("abort");
        let delivered = response.bytes().await.unwrap();
        let mut expected = wire(&steps);
        expected.extend_from_slice(end.as_bytes());
        assert!(delivered.starts_with(&expected), "{name}: {delivered:?}");
        let rest = String::from_utf8(delivered[expected.len()..].to_vec()).unwrap();
        let error = rest.strip_suffix("\n\ndata: [DONE]\n\n");
        let error = error.and_then(|rest| rest.strip_prefix("data: "));
        let error = error.unwrap_or_else(|| panic!("{name}: {rest:?}"));
        let error: Value = serde_json::from_str(error).unwrap();
        error_object(&error["error"], "provider_error");
    }
}

/// T §10.6 step 7: no byte of an encoded provider answer reaches the seller program.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_6_the_refusal_of_an_encoded_answer_holds_none_of_its_bytes() {
    const BYTES: &[u8] = b"encoded-provider-bytes";
    let stand = router_stand(4).await;
    let heads = [
        ("gzip", "application/json\r\ncontent-encoding: gzip"),
        ("br", "text/event-stream\r\ncontent-encoding: br"),
        ("unknown", "text/event-stream\r\ncontent-encoding: x-own"),
        ("transfer", "application/json\r\ntransfer-encoding: gzip"),
    ];
    for (name, head) in heads {
        let steps = vec![Step::Head(200, head), Step::Bytes(BYTES.to_vec())];
        stand.providers[0].script(name, steps);
        let response = stand.stream([0x3c; 32], name).await;
        assert_eq!(response.status(), 502, "{name}");
        let headers = format!("{:?}", response.headers());
        let body = response.bytes().await.unwrap();
        let shown = [headers.as_bytes(), body.as_ref()].concat();
        let base64 = BASE64.encode(BYTES);
        for form in [
            std::str::from_utf8(BYTES).unwrap(),
            &hex::encode(BYTES),
            base64.trim_end_matches('='),
        ] {
            assert!(!contains(&shown, form), "{name}: {form}");
        }
    }
}

/// T §12.2: the receipt's response digest covers exactly the bytes that reached the delivery, a
/// strict prefix of the answer after a disconnect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t12_2_the_response_digest_of_a_cut_delivery_covers_only_the_delivered_prefix() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let mut steps = vec![
        Step::Head(200, SSE),
        content("first"),
        Step::Signal("first"),
        Step::Wait("rest"),
    ];
    for word in 0..20 {
        steps.push(content(&format!("later {word}")));
        steps.push(Step::Sleep(Duration::from_millis(20)));
    }
    steps.extend([usage("provider/m1", 3, 21, None), done()]);
    provider.script("cut", steps.clone());
    let all = wire(&steps);
    let first = wire(&steps[..2]).len();

    let mut response = stand.stream([0x3d; 32], "cut").await;
    let id = request_id(&response);
    provider.reached("first").await;
    let mut read = Vec::new();
    while without_core_comments(&read).len() < first {
        read.extend_from_slice(&response.chunk().await.unwrap().unwrap());
    }
    assert_eq!(read, all[..first]);
    drop(response);
    provider.release("rest");
    assert!(provider.finished("cut").await);
    let receipt = stand.receipt(0, &id).await;
    assert_eq!(receipt["complete"], false);
    let digest = receipt["response_sha256"].as_str().unwrap();
    let is = |end: &usize| hex::encode(Sha256::digest(&all[..*end])) == digest;
    let prefix = (first..all.len()).find(is);
    assert!(prefix.is_some(), "no delivered prefix has this digest");
}

/// T §3.4: a tool id is `[a-z][a-z0-9-]{0,31}`.
#[test]
fn t3_4_the_tool_list_takes_exactly_the_grammar_of_a_tool_id() {
    let check = |tool: &str| {
        let tools = vec!["seller".to_owned(), tool.to_owned()];
        Miner::check(br#"{"v":1,"profiles":{}}"#, tools, vec![])
    };
    for tool in ["a", "a-1", "z9-", &"a".repeat(32)] {
        assert_eq!(check(tool), Ok(()), "{tool}");
    }
    for tool in [
        "",
        &"a".repeat(33),
        "1a",
        "-a",
        "A",
        "aB",
        "a_b",
        "a/b",
        "a.b",
    ] {
        assert_eq!(check(tool), Err("invalid tool list".to_owned()), "{tool}");
    }
}

/// T §10.6 step 1: the overrides of a profile are merged into the body by RFC 7396: they replace a
/// value or a whole array, reach into an object and remove a member with null.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_6_the_overrides_of_a_profile_are_merged_into_the_body() {
    let stand = stand(1, |ports| {
        let mut profile = router_profile(ports[0], &["m1"], 4);
        profile["request_overrides"] = json!({"temperature":0,"stop":["end"],
            "provider":{"order":null,"zdr":true},"models":null,"added":{"none":null,"one":1}});
        json!({ROUTER:profile})
    })
    .await;
    stand.activate(ROUTER, 1, br#"{"token":"own"}"#).await;
    stand.wait_busy(ROUTER, 0).await;
    stand.providers[0].script("merged", success("provider/m1", 3, 1, None));
    let body = json!({"messages":[],"script":"merged","temperature":1,"stop":["a","b"],
        "provider":{"order":["x"],"only":["y"]},"models":["z"],"kept":null});
    let response = stand.infer(0, ROUTER, "m1", [0x3e; 32], true, body).await;
    assert_eq!(response.status(), 200);
    let sent = stand.providers[0].tool_requests().remove(0).body;
    let expected = [
        ("messages", json!([])),
        ("temperature", json!(0)),
        ("stop", json!(["end"])),
        ("provider", json!({"only":["y"],"zdr":true})),
        ("added", json!({"one":1})),
        ("kept", Value::Null),
    ];
    for (name, value) in expected {
        assert_eq!(sent.get(name), Some(&value), "{name}");
    }
    assert!(sent.get("models").is_none());
}

/// T §8.1: neither the message nor the metadata of an error carries bytes of the request body.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t8_1_an_error_carries_no_byte_of_the_request_body() {
    const MARK: &str = "canary-of-the-body";
    let stand = router_stand(1).await;
    let provider = &stand.providers[0];
    let refused = vec![
        Step::Head(500, "application/json"),
        Step::Bytes(br#"{"error":{}}"#.to_vec()),
    ];
    provider.script("refused", refused);
    let broken = vec![Step::Head(200, SSE), content("hello"), Step::Abort];
    provider.script("broken", broken);
    let held = vec![
        Step::Head(200, SSE),
        Step::Signal("held"),
        Step::Wait("rest"),
    ];
    provider.script("held", held);
    let mut answers = Vec::new();
    let body = |script: &str| json!({"messages":[{"role":"user","content":MARK}],"script":script});
    for (model, script, status) in [
        ("m1", "refused", 500),
        ("m1", "broken", 200),
        ("none", "refused", 422),
    ] {
        let sent = stand.infer(0, ROUTER, model, [0x3f; 32], true, body(script));
        let response = sent.await;
        assert_eq!(response.status(), status, "{model} {script}");
        answers.push(response.text().await.unwrap());
        stand.wait_busy(ROUTER, 0).await;
    }
    let running = stand
        .infer(0, ROUTER, "m1", [0x3f; 32], true, body("held"))
        .await;
    provider.reached("held").await;
    let busy = stand
        .infer(0, ROUTER, "m1", [0x3f; 32], true, body("held"))
        .await;
    assert_eq!(busy.status(), 429);
    answers.push(busy.text().await.unwrap());
    provider.release("rest");
    drop(running);

    let api = &stand.api;
    let infer = format!(
        "http://localhost/v1/infer?profile={ROUTER}&model=m1&context={}",
        "3f".repeat(32)
    );
    let tool = "http://localhost/v1/tool/keys/wallet_ed25519".to_owned();
    let further = json!({MARK:MARK}).to_string();
    for (client, method, url, body) in [
        (&api.tools[0], Method::POST, infer, format!("{{\"{MARK}\"")),
        (&api.tools[0], Method::PUT, tool, further.clone()),
        (
            &api.operator,
            Method::PUT,
            api.operator_url("/v1/operator"),
            further.clone(),
        ),
        (
            &api.operator,
            Method::POST,
            api.operator_url("/v1/secrets"),
            further.clone(),
        ),
        (
            &api.operator,
            Method::POST,
            api.operator_url("/v1/attest"),
            further,
        ),
    ] {
        let request = client.request(method, &url).body(body);
        let request = request.header("content-type", "application/json");
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 400, "{url}");
        answers.push(response.text().await.unwrap());
    }
    let request = api.operator.put(api.operator_url("/v1/operator"));
    let response = request.body(MARK.repeat(4096)).send().await.unwrap();
    assert_eq!(response.status(), 413);
    answers.push(response.text().await.unwrap());
    for answer in answers {
        assert!(answer.contains("\"error\""), "{answer}");
        assert!(!contains(answer.as_bytes(), MARK), "{answer}");
    }
}

/// T §10.6 step 11: an end marker and an error event with `\r\n` line endings, alone or mixed with
/// `\n`, are recognized wherever the provider's fragments cut them, also between `\r` and `\n`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_6_an_event_is_recognized_wherever_its_line_ending_is_cut() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    let cut = |event: &[u8], at: usize| {
        [
            Step::Bytes(event[..at].to_vec()),
            Step::Sleep(Duration::from_millis(5)),
            Step::Bytes(event[at..].to_vec()),
        ]
    };
    for end in ["\r\n\r\n", "\r\n\n", "\n\r\n"] {
        let marker = format!("data: [DONE]{end}").into_bytes();
        for (at, broken) in (1..marker.len()).flat_map(|at| [(at, false), (at, true)]) {
            let name = format!("marker {end:?} {at} {broken}");
            let mut steps = vec![Step::Head(200, SSE), content("hello")];
            steps.push(usage("provider/m1", 3, 2, None));
            steps.extend(cut(&marker, at));
            // A break after the whole marker adds nothing to the delivered bytes.
            steps.extend(broken.then_some(Step::Abort));
            provider.script(&name, steps.clone());
            let response = stand.stream([0x41; 32], &name).await;
            let id = request_id(&response);
            assert_eq!(response.bytes().await.unwrap(), wire(&steps), "{name}");
            let receipt = stand.receipt(0, &id).await;
            assert_eq!(receipt["certified"], !broken, "{name}");
        }
        let error = format!("data: {{\"error\":{{\"code\":502}}}}{end}").into_bytes();
        for at in error.len() - 6..error.len() {
            let name = format!("error {end:?} {at}");
            let mut steps = vec![Step::Head(200, SSE), content("hello")];
            steps.extend(cut(&error, at));
            steps.push(done());
            provider.script(&name, steps);
            let response = stand.stream([0x42; 32], &name).await;
            let id = request_id(&response);
            let text = response.text().await.unwrap();
            assert_eq!(text.matches("data: [DONE]").count(), 1, "{name}: {text}");
            assert!(text.ends_with("}\n\ndata: [DONE]\n\n"), "{name}: {text}");
            assert_eq!(text.matches("\"finish_reason\":\"error\"").count(), 1);
            let receipt = stand.receipt(0, &id).await;
            let certificate = request_certificate(&receipt["certificate"], stand.sign);
            assert_eq!(certificate.status, 5, "{name}");
        }
    }
}

/// T §10.6 step 12: at a normal end the core passes on the bytes that a slow seller program has
/// not taken yet: the receipt stays pending, and the answer is complete once they are taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_6_queued_bytes_wait_for_the_seller_program() {
    let stand = router_stand(4).await;
    stand.providers[0].script("queued", large_script(32, 32));
    let read = stand.stream([0x44; 32], "queued").await;
    let id = request_id(&read);
    let receipt = stand.receipt(0, &id);
    tokio::pin!(receipt);
    let early = tokio::time::timeout(Duration::from_secs(2), &mut receipt);
    assert!(early.await.is_err(), "a receipt before the last byte");
    assert_eq!(read.bytes().await.unwrap(), wire(&large_script(32, 32)));
    let receipt = receipt.await;
    assert_eq!(receipt["complete"], true, "{receipt}");
}

/// T §17: the delivery buffer of a request is 4 MiB: an unread answer of 4 MiB stays whole, one of
/// 5 MiB does not, whatever part of the last MiB the socket itself holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t17_an_unread_answer_of_4_mib_stays_whole_and_one_of_5_mib_does_not() {
    let stand = router_stand(4).await;
    for (mib, complete) in [(4, true), (5, false)] {
        // The rest of the last chunk: a comment that makes the whole answer exactly this long.
        let mut script = large_script(mib * 16 - 1, 32);
        let rest = (mib << 20) - wire(&script).len();
        let comment = format!(":{}\n\n", "x".repeat(rest - 3)).into_bytes();
        script.insert(1, Step::Bytes(comment));
        assert_eq!(wire(&script).len(), mib << 20);
        let name = format!("unread {mib}");
        stand.providers[0].script(&name, script.clone());
        let response = stand.stream([0x45; 32], &name).await;
        let id = request_id(&response);
        assert!(stand.providers[0].finished(&name).await);
        // An overflow ends the request while nothing is read; the whole answer waits for its reader,
        // which begins after the core has taken everything from the provider.
        let (receipt, delivered) = if complete {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let delivered = response.bytes().await;
            (stand.receipt(0, &id).await, delivered)
        } else {
            (stand.receipt(0, &id).await, response.bytes().await)
        };
        assert_eq!(receipt["complete"], complete, "{mib}: {receipt}");
        assert_eq!(
            delivered.is_ok_and(|bytes| bytes == wire(&script)),
            complete
        );
    }
}

/// T §12.4, §10.6: a purchase report names the key whose spend it carries, also when the operator
/// replaces the credential while the provider's answer is awaited.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t12_4_a_report_keeps_the_key_of_its_start_when_the_credential_changes() {
    let profiles = |ports: &[u16]| json!({ROUTER:router_profile(ports[0], &["m1"], 1)});
    let stand = stand(1, profiles).await;
    let credential = |token| format!(r#"{{"token":"{token}"}}"#);
    stand
        .activate(ROUTER, 1, credential(HELD_SPEND).as_bytes())
        .await;
    let url = format!("http://localhost/v1/purchase-report?profile={ROUTER}");
    let first = tokio::spawn(stand.api.tools[0].get(&url).send());
    SPEND_STARTED.notified().await;
    stand
        .discover(ROUTER, 3, credential("key-spend-two").as_bytes())
        .await;
    SPEND_RELEASE.add_permits(1);
    let second = stand.api.tools[0].get(&url).send();
    for (response, key) in [
        (first.await.unwrap(), HELD_SPEND),
        (second.await, "key-spend-two"),
    ] {
        let envelope = response.unwrap().json().await.unwrap();
        let report = verify_envelope(envelope, stand.sign, b"tee-miner/v1/purchase\0").1;
        assert_eq!(report["key_id"], key);
        assert_eq!(report["data"], json!({"spent_by":key}));
    }
}

/// T §12.4, §10.7: a program that may read the purchase report gets no other right by it: it
/// deletes no receipt of another program and sets no credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t12_4_a_reader_of_a_report_deletes_no_receipt_and_sets_no_credential() {
    let h = Harness::start().await;
    let (_, sign, _) = h.activate().await;
    let response = h.infer("success", [0x35; 32]).await;
    let id = request_id(&response);
    response.bytes().await.unwrap();
    let receipt = h.receipt(&id, sign).await;
    let report = format!("http://localhost/v1/purchase-report?profile={DUMMY}");
    let url = format!("http://localhost/v1/receipts/{id}");
    let other = &h.tools[1];
    assert_eq!(other.get(report).send().await.unwrap().status(), 200);
    assert_error(other.delete(&url).send().await.unwrap(), 404, "not_found").await;
    let secret = other.post("http://localhost/v1/secrets").json(&json!({}));
    assert_error(secret.send().await.unwrap(), 404, "not_found").await;
    assert_eq!(h.receipt(&id, sign).await, receipt);
}

/// T §9.4: a provider that refuses the key ends the qualification of the pair, not the accepted
/// config: its bytes, its sequence and the seller's data in the status stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t9_4_a_refused_key_leaves_the_accepted_config_unchanged() {
    let stand = router_stand(4).await;
    let config = async || {
        let read = stand.api.seller.get("http://localhost/v1/tool/data/config");
        let read = read.send().await.unwrap();
        assert_eq!(read.status(), 200);
        let seq = read.headers()["miner-seq"].clone();
        (seq, read.bytes().await.unwrap())
    };
    let (accepted, before) = (config().await, stand.api.status().await);
    assert_eq!(before["profiles"][ROUTER]["probe"]["m1"]["ok"], true);
    let refusal = br#"{"error":{"code":401,"message":"no auth"}}"#;
    let steps = [
        Step::Head(401, "application/json"),
        Step::Bytes(refusal.to_vec()),
    ];
    stand.providers[0].script("refused", steps.clone().into());
    let response = stand.stream([0x46; 32], "refused").await;
    assert_eq!(response.status(), 401);
    let id = request_id(&response);
    response.bytes().await.unwrap();
    stand.receipt(0, &id).await;
    let after = stand.api.status().await;
    assert_ne!(after["profiles"][ROUTER]["probe"]["m1"]["ok"], true);
    assert_eq!(after["tool_data"]["seller"], before["tool_data"]["seller"]);
    assert_eq!(config().await, accepted);
    // M P2: even a fresh context reaching the miner directly is stopped.
    let provider = &stand.providers[0];
    let calls = provider.seen.lock().unwrap().len();
    provider.script("after-refusal", steps.into());
    let next = stand.stream([0x47; 32], "after-refusal").await;
    infer_refusal(next, 503, "not_ready").await;
    assert_eq!(provider.seen.lock().unwrap().len(), calls);
}

/// T §9.4, §10.7: the local selection ends one pair alone: the deselected model keeps no probe
/// entry and passes no new claim, the other model of the endpoint keeps its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t9_4_a_deselected_model_leaves_the_other_model_of_its_endpoint_qualified() {
    let profiles = |ports: &[u16]| json!({ROUTER:router_profile(ports[0], &["m1", "m2"], 2)});
    let stand = stand(1, profiles).await;
    stand.activate(ROUTER, 1, br#"{"token":"token-a"}"#).await;
    let probe = async || stand.api.status().await["profiles"][ROUTER]["probe"].clone();
    let before = probe().await;
    assert!(before["m1"]["ok"] == true && before["m2"]["ok"] == true);
    let seq = stand.api.status().await["last_seq"].as_u64().unwrap() + 1;
    let models = json!({"m2":{ROUTER:{"prices":[1,1,1],"deals":1}}});
    let config =
        json!({"address":"seller.example:8701","cache_key":"41".repeat(32),"models":models});
    let config = config.to_string();
    let (kind, target, body) = ("tool_data", "seller/config", config.as_bytes());
    let secret = secret_request(
        &stand.operator,
        stand.sign,
        stand.kem,
        kind,
        target,
        seq,
        body,
    );
    let url = stand.api.operator_url("/v1/secrets");
    let accepted = stand.api.operator.post(url).json(&secret).send().await;
    assert_eq!(accepted.unwrap().status(), 200);
    apply_probe_config(&stand.api.seller, seq, &models).await;
    let after = probe().await;
    assert!(after.get("m1").is_none(), "{after}");
    assert_eq!(after["m2"], before["m2"]);
    let probes = stand.providers[0].probes().len();
    let refused = stand.claim(ROUTER, "m1", 9).await;
    assert_eq!(refused, json!({"id":9,"done":true,"ok":false}));
    assert_eq!(stand.providers[0].probes().len(), probes);
}

/// T §10.7: a read of the receipt that began before the parser's own last request ends with the
/// signed receipt of this request, the same bytes as every later read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_7_a_read_that_waited_gets_the_same_envelope_as_a_later_one() {
    let h = Harness::start().await;
    let (_, sign, _) = h.activate().await;
    let response = h.infer("after_body", [0x47; 32]).await;
    let id = request_id(&response);
    response.bytes().await.unwrap();
    bounded(h.provider.proof_started.notified()).await;
    let url = format!("http://localhost/v1/receipts/{id}");
    let read = || h.tools[0].get(&url).send();
    let mut waiting = tokio::spawn(read());
    let early = tokio::time::timeout(Duration::from_millis(500), &mut waiting).await;
    assert!(early.is_err(), "a receipt before the end of the request");
    h.provider.proof_release.add_permits(1);
    let waited = bounded(waiting).await.unwrap().unwrap();
    assert_eq!(waited.status(), 200);
    let waited = waited.bytes().await.unwrap();
    assert_eq!(read().await.unwrap().bytes().await.unwrap(), waited);
    let envelope = serde_json::from_slice(&waited).unwrap();
    let receipt = verify_envelope(envelope, sign, b"tee-miner/v1/receipt\0").1;
    let certificate = request_certificate(&receipt["certificate"], sign);
    assert_eq!((certificate.context, certificate.status), ([0x47; 32], 1));
}

/// T §§10.6, 10.9: a hundred selected pairs of one provider share its one pool: however many of
/// them ask at once, only its limit of requests reaches the provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_9_a_hundred_pairs_share_one_provider_pool() {
    let models: Vec<String> = (0..100).map(|n| format!("m{n}")).collect();
    let names: Vec<&str> = models.iter().map(String::as_str).collect();
    let stand = stand(
        1,
        |ports| json!({ROUTER:router_profile(ports[0], &names, 3)}),
    )
    .await;
    stand.activate(ROUTER, 1, br#"{"token":"token-a"}"#).await;
    stand.wait_busy(ROUTER, 0).await;
    // The test profile is granted, so its initial pool has one permit. The fixture
    // exercises the sharing of an already promoted three-slot pool.
    let profile = stand.api.miner.profile(ROUTER).unwrap();
    let before = profile.limit.swap(3, std::sync::atomic::Ordering::SeqCst);
    profile.slots.add_permits(3 - before);
    let steps = vec![
        Step::Head(200, SSE),
        content("hello"),
        Step::Wait("pool"),
        usage("provider/m1", 3, 2, None),
        done(),
    ];
    stand.providers[0].script("pool", steps);
    let ask = |model| {
        let body = json!({"messages":[], "script":"pool"});
        stand.infer(0, ROUTER, model, [0x48; 32], true, body)
    };
    let answers = futures_util::future::join_all(names.iter().map(|name| ask(name))).await;
    let count = |status: u16| {
        let of = answers.iter().filter(|answer| answer.status() == status);
        of.count()
    };
    assert_eq!((count(200), count(429)), (3, 97));
    let slots = &stand.api.status().await["profiles"][ROUTER]["slots"];
    assert_eq!(slots, &json!({"max":3, "busy":3, "free":0}));
    // Each admitted stream owns one permit until its provider can finish.
    for _ in 0..count(200) {
        stand.providers[0].release("pool");
    }
    for answer in answers {
        answer.bytes().await.unwrap();
    }
    stand.wait_busy(ROUTER, 0).await;
}

/// T §10.6 step 1: `context` is 64 hex characters, otherwise `400`: a longer one and one that is
/// not hexadecimal are refused before any provider request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_6_a_context_that_is_not_64_hex_characters_is_refused() {
    let h = Harness::start().await;
    h.activate().await;
    let send = |context: String| {
        h.tools[0]
            .post(format!(
                "http://localhost/v1/infer?profile={DUMMY}&model=canonical&context={context}&stream=true"
            ))
            .json(&json!({"messages":[], "scenario":"success"}))
            .send()
    };
    for context in ["31".repeat(33), "3g".repeat(32)] {
        infer_refusal(send(context).await.unwrap(), 400, "malformed").await;
    }
    assert_eq!(h.provider.inference_count.load(Ordering::SeqCst), 0);
    assert_eq!(send("31".repeat(32)).await.unwrap().status(), 200);
    assert_eq!(h.provider.inference_count.load(Ordering::SeqCst), 1);
}

/// T §10.7: the receipt of a `429 busy` names the `stream` of its request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_7_a_busy_receipt_names_the_stream_of_its_request() {
    let h = Harness::with_limit(1).await;
    let (_, sign, _) = h.activate().await;
    let held = h.infer("hold", [0x31; 32]).await;
    assert_eq!(held.status(), 200);
    for stream in [false, true] {
        let response = h.tools[0]
            .post(format!(
                "http://localhost/v1/infer?profile={DUMMY}&model=canonical&context={}&stream={stream}",
                "32".repeat(32)
            ))
            .json(&json!({"messages":[], "scenario":"success"}))
            .send()
            .await
            .unwrap();
        let id = request_id(&response);
        infer_failure(response, 429, "busy").await;
        assert_eq!(h.receipt(&id, sign).await["stream"], stream);
    }
    h.provider.release.add_permits(1);
    held.bytes().await.unwrap();
}

/// T §10.6 step 11: the seller program ends a request also while the provider that accepted the
/// connection does not answer the TLS handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_6_a_request_in_an_unfinished_tls_handshake_ends_with_its_seller() {
    let stand = router_stand(4).await;
    let provider = &stand.providers[0];
    provider.silent.store(true, Ordering::SeqCst);
    let end = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        stand.api.end([0x33; 32]).await;
    };
    let (response, ()) = tokio::join!(stand.stream([0x33; 32], "never"), end);
    let refusal = infer_failure(response, 504, "provider_timeout").await;
    assert_eq!(request_certificate(&refusal, stand.sign).status, 4);
}

/// T §11.2: `Parser::parse` receives the session that sent the request, also when the profile has
/// a newer one by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t11_2_the_parser_gets_the_session_that_sent_the_request() {
    let h = Harness::start().await;
    h.activate().await;
    h.provider.parsed.lock().unwrap().clear();
    let profile = h.miner.profile(DUMMY).unwrap();
    let newer = Arc::new(tee_miner_provider_api::Session {
        key_origin: tee_miner_provider_api::KeyOrigin::Operator,
        key_id: None,
        state: Box::new(zeroize::Zeroizing::new("dummy-key-two".to_owned())),
    });
    h.miner.set_send_poll_hooks(
        move || *profile.session.write().unwrap() = Some(newer),
        || {},
    );
    for context in [[0x31; 32], [0x32; 32]] {
        let response = h.infer("success", context).await;
        assert_eq!(response.status(), 200);
        response.bytes().await.unwrap();
    }
    assert_eq!(
        *h.provider.parsed.lock().unwrap(),
        ["dummy-key-one", "dummy-key-two"]
    );
}

/// T §10.6 step 7: the decoder gets the provider's response head once, after the encoding check and
/// before anything is forwarded; when it refuses the head, the answer has only the core's headers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_6_the_decoder_gets_each_head_once_after_the_encoding_check() {
    const MARKER: &str = "x-provider-marker";
    let h = Harness::start().await;
    let (_, sign, _) = h.activate().await;
    *h.provider.head_lines.lock().unwrap() = "x-provider-marker: raw\r\n";
    let heads = || std::mem::take(&mut *h.provider.decoder_heads.lock().unwrap());
    for (scenario, status) in [("decode", 200), ("decoder_head_error", 502)] {
        let response = h.infer(scenario, [0x31; 32]).await;
        assert_eq!(response.status(), status);
        let headers = response.headers().clone();
        let body = response.bytes().await.unwrap();
        let [head] = &heads()[..] else {
            panic!("{scenario}: not one head");
        };
        assert_eq!(head[MARKER], "raw");
        assert_eq!(head[header::CONTENT_TYPE], "text/event-stream");
        assert!(!headers.contains_key(MARKER));
        if status == 200 {
            assert_eq!(
                headers[header::CONTENT_TYPE],
                "text/event-stream; charset=utf-8"
            );
            assert_eq!(body.as_ref(), SUCCESS_SSE);
        }
        if status == 502 {
            assert_eq!(headers[header::CONTENT_TYPE], "application/json");
            let answer: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(answer["error"]["code"], "provider_error");
            let certificate = answer["error"]["metadata"]["certificate"].clone();
            assert_eq!(request_certificate(&certificate, sign).status, 4);
        }
    }
    for (scenario, proof, status) in [
        ("check_proof", true, 200),
        ("check_proof", false, 502),
        ("plain_decoder", false, 200),
    ] {
        *h.provider.head_lines.lock().unwrap() = if proof {
            "x-proof: yes\r\n"
        } else {
            "x-provider-marker: private\r\n"
        };
        let response = h.infer(scenario, [0x33; 32]).await;
        assert_eq!(response.status(), status, "{scenario} {proof}");
        assert!(!response.headers().contains_key(MARKER));
        assert!(!response.headers().contains_key("x-proof"));
        let seen = heads();
        assert_eq!(seen.len(), usize::from(scenario == "check_proof"));
        if status == 502 {
            let bytes = response.bytes().await.unwrap();
            assert!(!contains(&bytes, "private"));
            assert!(!contains(&bytes, "hello"));
            let refusal: Value = serde_json::from_slice(&bytes).unwrap();
            error_body(&refusal, "provider_error");
            let refusal = refusal["error"]["metadata"]["certificate"].clone();
            assert_eq!(request_certificate(&refusal, sign).status, 4);
        } else {
            assert_eq!(response.bytes().await.unwrap().as_ref(), SUCCESS_SSE);
        }
    }
    *h.provider.head_lines.lock().unwrap() = "content-encoding: gzip\r\n";
    let response = h.infer("decode", [0x32; 32]).await;
    infer_failure(response, 502, "provider_error").await;
    assert!(heads().is_empty(), "an encoded response has no decoder");
}

#[tokio::test]
async fn the_operator_credentials_make_no_account_or_credit_requests() {
    for (number, token) in [(1, "supplied-id"), (2, "key-anonymous")] {
        let stand = super::stand(
            1,
            |ports| json!({ROUTER:router_profile(ports[0],&["m1"],4)}),
        )
        .await;
        let data = json!({"token":token}).to_string();
        stand.activate(ROUTER, 1, data.as_bytes()).await;
        stand.wait_busy(ROUTER, 0).await;
        let status = stand.api.status().await;
        let entry = &status["profiles"][ROUTER];
        assert_eq!(entry["key_origin"], "operator");
        let expected = if number == 1 {
            json!(token)
        } else {
            Value::Null
        };
        assert_eq!(entry["key_id"], expected);
        tokio::time::pause();
        for n in 0..60 {
            tokio::time::advance(Duration::from_secs(60)).await;
            tokio::time::resume();
            let script = if n == 59 {
                vec![
                    Step::Head(402, "application/json"),
                    Step::Bytes(br#"{"error":{"message":"empty balance"}}"#.to_vec()),
                ]
            } else {
                success("provider/m1", 4, 1, None)
            };
            stand.providers[0].script("manual", script);
            let response = stand.stream([n; 32], "manual").await;
            let id = request_id(&response);
            let body = response.bytes().await.unwrap();
            let receipt = stand.receipt(0, &id).await;
            assert_eq!(receipt["http_status"], if n == 59 { 402 } else { 200 });
            assert!(!contains(&body, token));
            assert!(!receipt.to_string().contains(token));
            tokio::time::pause();
        }
        tokio::time::resume();
        let heads = stand.providers[0].request_heads.lock().unwrap();
        assert!(heads.len() >= 61);
        assert!(heads
            .iter()
            .all(|head| head.starts_with("POST /v1/chat HTTP/1.1")));
    }
}
