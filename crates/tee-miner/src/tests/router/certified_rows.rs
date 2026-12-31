//! Lines of the case table on what a certificate and a receipt say of one answer: the five counts,
//! the times, the codes and the exact bytes, through the adapter of the release.
use super::*;
use tee_miner_provider_api::prices::PriceList as _;

const KEY: &str = "the-forty-byte-key-of-a-provider-0123456";
const JSON: &str = "application/json";

/// One answer as the tool got it, with its receipt, the payload bytes and the certificate.
struct Answer {
    status: u16,
    id: String,
    bytes: Vec<u8>,
    receipt: Value,
    payload: String,
    certificate: Tmu5,
}

/// A miner that sells `alpha-model` through the shared adapter.
async fn shared(prepare: impl FnOnce(&Provider)) -> Stand {
    let stand = stand(1, |_| {
        json!({GROQ:{"plugin":"openai-chat-completions", "origins":{"api":"https://api.groq.com"},
            "params":{"base_path":"/openai/v1"},
            "max_concurrent":4, "data_policy":"unspecified",
            "models":{"alpha-model":{"provider_model":"vendor/alpha", "reported":["vendor/alpha"]}}}})
    })
    .await;
    prepare(&stand.providers[0]);
    let credential = json!({"base_url":GROQ, "api_key":KEY}).to_string();
    stand.activate(GROQ, 1, credential.as_bytes()).await;
    stand
}

impl Stand {
    fn query(&self, profile: &str, model: &str, more: &str) -> String {
        format!(
            "http://localhost/v1/infer?profile={profile}&model={model}&context={}{more}",
            hex::encode([0xd1; 32])
        )
    }

    /// Sends exactly these bytes and reads the answer and its receipt.
    async fn exact(&self, url: String, body: String) -> Answer {
        let response = self.api.tools[0]
            .post(url)
            .header("content-type", JSON)
            .body(body)
            .send()
            .await
            .unwrap();
        let (status, id) = (response.status().as_u16(), request_id(&response));
        let bytes = response.bytes().await.unwrap().to_vec();
        let url = format!("http://localhost/v1/receipts/{id}");
        let envelope = self.api.tools[0].get(url).send().await.unwrap();
        let (payload, receipt) = verify_envelope(
            envelope.json().await.unwrap(),
            self.sign,
            b"tee-miner/v1/receipt\0",
        );
        let certificate = request_certificate(&receipt["certificate"], self.sign);
        Answer {
            status,
            id,
            bytes,
            receipt,
            payload: String::from_utf8(payload).unwrap(),
            certificate,
        }
    }

    /// The answer to `body` when the provider runs these steps.
    async fn runs(&self, more: &str, mut body: Value, steps: Vec<Step>) -> Answer {
        self.providers[0].script("row", steps);
        body["script"] = json!("row");
        if body["messages"].is_null() {
            body["messages"] = json!([]);
        }
        self.exact(self.query(GROQ, "alpha-model", more), body.to_string())
            .await
    }
}

/// A whole answer without a stream whose `usage` has exactly these bytes.
fn plain(usage: &str) -> Vec<Step> {
    let body = format!(
        r#"{{"id":"gen-1","model":"vendor/alpha","choices":[{{"index":0,"message":{{"role":"assistant","content":"hi"}},"finish_reason":"stop"}}],"usage":{usage}}}"#
    );
    vec![Step::Head(200, JSON), Step::Bytes(body.into_bytes())]
}

fn counts(certificate: &Tmu5) -> [u32; 5] {
    let c = certificate;
    [c.input, c.cached, c.write_short, c.write_long, c.output]
}

fn reported(receipt: &Value) -> [Value; 5] {
    [
        "input_tokens",
        "cached_tokens",
        "write_short_tokens",
        "write_long_tokens",
        "output_tokens",
    ]
    .map(|name| receipt[name].clone())
}

/// T §11.2, rule 7, and §12.3: the lifetime that the answer names, or else the one lifetime of the
/// request as sent, makes a written token long, and only when it is the long time of the call. The
/// provider's report of a probe has no long time. Market G3: a token that is not long has the short price.
#[tokio::test(flavor = "multi_thread")]
async fn written_tokens_are_certified_by_the_lifetime_of_the_answer_or_of_the_request() {
    let usage = |written: &str| {
        format!(
            r#"{{"prompt_tokens":1000,"completion_tokens":50,"prompt_tokens_details":{{"cached_tokens":40{written}}}}}"#
        )
    };
    let both = usage(
        r#","cache_write_tokens":300,"cache_write_tokens_details":{"ttl_1h_tokens":100,"ttl_5m_tokens":200}"#,
    );
    let other =
        usage(r#","cache_write_tokens":300,"cache_write_tokens_details":{"ttl_3601s_tokens":300}"#);
    let short =
        usage(r#","cache_write_tokens":300,"cache_write_tokens_details":{"ttl_5m_tokens":300}"#);
    let unnamed = usage(r#","cache_write_tokens":300"#);
    let hundred = usage(r#","cache_write_tokens":100"#);
    let stand = shared(|provider| {
        let mut steps = probe_answer("vendor/alpha", 50);
        let report: Value = serde_json::from_str(&both).unwrap();
        steps[5] =
            event(json!({"id":"gen-p", "model":"vendor/alpha", "choices":[], "usage":report}));
        provider.probe_script("vendor/alpha", steps);
    })
    .await;
    let probe = stand.api.status().await["profiles"][GROQ]["probe"].clone();
    let id = probe["alpha-model"]["request_id"].as_str().unwrap();
    let probe = stand.receipt(0, id).await;
    let probe = request_certificate(&probe["certificate"], stand.sign);
    assert_eq!((probe.status, probe.context), (2, [0; 32]));
    assert_eq!(counts(&probe), [1_000, 40, 300, 0, 50]);

    let named = |ttls: &[&str]| {
        let parts = ttls.iter().map(|ttl| {
            json!({"type":"text", "text":"x", "cache_control":{"type":"ephemeral", "ttl":ttl}})
        });
        json!({"messages":[{"role":"user", "content":parts.collect::<Vec<_>>()}]})
    };
    let price = |counts: [u32; 5]| {
        let [input, cached, short, long, output] = counts.map(u64::from);
        let prices = [1_000_000, 1_000_000, 2_000_000, 1_000_000_000, 1_000_000];
        let rates = tee_market_api::Rates::chat([0; 32], &[(10_000, prices)]);
        let counts = [input - cached - short - long, cached, short, long, output];
        let lines = (0u16..).zip(counts.map(|count| count as u32));
        let used = lines.map(|(line, count)| tee_market_api::LineCount { line, count });
        rates.price(&used.collect::<Vec<_>>())
    };
    const HOUR: &str = "&cache_long_s=3600";
    for (row, more, body, usage, short, long) in [
        ("both named", HOUR, named(&[]), &both, 200, 100),
        ("another lifetime", HOUR, named(&[]), &other, 300, 0),
        ("the request alone", HOUR, named(&["1h"]), &unnamed, 0, 300),
        (
            "two in the request",
            HOUR,
            named(&["5m", "1h"]),
            &unnamed,
            300,
            0,
        ),
        ("the answer wins", HOUR, named(&["1h"]), &short, 300, 0),
        ("no long time", "", named(&[]), &both, 300, 0),
        ("no writes", HOUR, named(&["1h"]), &usage(""), 0, 0),
        (
            "one second less",
            "&cache_long_s=3599",
            named(&["1h"]),
            &hundred,
            100,
            0,
        ),
        ("an hour", HOUR, named(&["1h"]), &hundred, 0, 100),
        ("five minutes", HOUR, named(&["5m"]), &hundred, 100, 0),
        (
            "an offer of five minutes",
            "&cache_long_s=0",
            named(&["1h"]),
            &hundred,
            100,
            0,
        ),
    ] {
        let answer = stand.runs(more, body, plain(usage)).await;
        let expected = [1_000, 40, short, long, 50];
        assert_eq!(answer.certificate.status, 1, "{row}");
        assert_eq!(counts(&answer.certificate), expected, "{row}");
        assert_eq!(
            reported(&answer.receipt),
            expected.map(|n| json!(n)),
            "{row}"
        );
        let paid = 1_000 - u128::from(short + long)
            + 50
            + 2 * u128::from(short)
            + 1_000 * u128::from(long);
        assert_eq!(price(counts(&answer.certificate)), Some(paid), "{row}");
    }
}

/// T §10.6: the long cache time of a call is a `u32`; without the parameter the plugin gets 0, which
/// makes no written token long, and another form is refused before the certificate.
#[tokio::test(flavor = "multi_thread")]
async fn the_long_cache_time_of_a_call_reaches_the_plugin_or_is_malformed() {
    let stand = shared(|_| ()).await;
    let usage = r#"{"prompt_tokens":9,"completion_tokens":2,"prompt_tokens_details":{"cache_write_tokens":7,
        "cache_write_tokens_details":{"ttl_1h_tokens":1,"ttl_4294967295s_tokens":2,"ttl_0s_tokens":4}}}"#;
    for (more, long) in [
        ("", 0),
        ("&cache_long_s=0", 0),
        ("&cache_long_s=3600", 1),
        ("&cache_long_s=4294967295", 2),
    ] {
        let answer = stand.runs(more, json!({}), plain(usage)).await;
        assert_eq!(
            counts(&answer.certificate),
            [9, 0, 7 - long, long, 2],
            "{more}"
        );
    }
    let sent = stand.providers[0].tool_requests().len();
    for value in ["4294967296", "-1", "1h"] {
        let url = stand.query(GROQ, "alpha-model", &format!("&cache_long_s={value}"));
        let refused = stand.api.tools[0].post(url).json(&json!({"messages":[]}));
        infer_refusal(refused.send().await.unwrap(), 400, "malformed").await;
    }
    assert_eq!(stand.providers[0].tool_requests().len(), sent);
}

/// T §12.2 and §12.3: the receipt has exactly the members of the canon in their order, the usage byte
/// for byte, the digest of the body as the tool sent it, and the five counts at their places.
#[tokio::test(flavor = "multi_thread")]
async fn a_receipt_has_the_members_in_their_order_and_the_exact_bytes() {
    let stand = shared(|_| ()).await;
    let usage = r#"{ "prompt_tokens" : 1200,"completion_tokens":800 , "cost":0.00042, "own_field":[1,  2],
        "prompt_tokens_details":{"cached_tokens":200,"cache_write_tokens":400,"cache_write_tokens_details":{"ttl_1h_tokens":100}}}"#;
    let body = r#"{ "script" : "row","messages":[ ],  "model":"other", "a":1.50 }"#;
    stand.providers[0].script("row", plain(usage));
    let mut ids = BTreeSet::new();
    for _ in 0..2 {
        let url = stand.query(GROQ, "alpha-model", "&stream=false&cache_long_s=3600");
        let answer = stand.exact(url, body.to_owned()).await;
        assert_eq!(hex::decode(&answer.id).unwrap().len(), 16);
        ids.insert(answer.id.clone());
        let receipt = &answer.receipt;
        let members = [
            "v",
            "type",
            "signer",
            "request_id",
            "tool",
            "context",
            "profile",
            "model",
            "model_reported",
            "upstream_id",
            "http_status",
            "stream",
            "complete",
            "ended_by_seller",
            "certified",
            "input_tokens",
            "cached_tokens",
            "write_short_tokens",
            "write_long_tokens",
            "output_tokens",
            "usage",
            "provenance",
            "request_sha256",
            "response_sha256",
            "started_at",
            "first_token_at",
            "finished_at",
            "certificate",
        ];
        assert_eq!(
            receipt.as_object().unwrap().len(),
            members.len(),
            "{receipt}"
        );
        let places = members.map(|name| answer.payload.find(&format!("\"{name}\":")).unwrap());
        assert!(places.is_sorted(), "{places:?}");
        assert_eq!(
            (&receipt["v"], &receipt["type"]),
            (&json!(1), &json!("receipt"))
        );
        assert_eq!(receipt["request_id"], answer.id);
        assert_eq!(receipt["model"], "alpha-model");
        assert_eq!(receipt["model_reported"], "vendor/alpha");
        assert_eq!(receipt["upstream_id"], "gen-1");
        assert!(answer
            .payload
            .contains(&format!("\"usage\":{usage},\"provenance\":null,")));
        assert_eq!(receipt["request_sha256"], hex::encode(Sha256::digest(body)));
        assert_eq!(
            receipt["response_sha256"],
            hex::encode(Sha256::digest(&answer.bytes))
        );
        assert_eq!(answer.certificate.context, [0xd1; 32]);
        assert_eq!(answer.certificate.model_hash, model_hash("alpha-model"));
        assert_eq!(counts(&answer.certificate), [1_200, 200, 300, 100, 800]);
    }
    assert_eq!(ids.len(), 2);

    // The same counts reported before a break of the stream are in no refusal.
    let report: Value = serde_json::from_str(usage).unwrap();
    let report = event(json!({"id":"g", "model":"vendor/alpha", "choices":[], "usage":report}));
    for (status, mut steps) in [
        (4, vec![Step::Head(200, SSE)]),
        (5, vec![Step::Head(200, SSE), content("x")]),
    ] {
        steps.extend([
            report.clone(),
            Step::Sleep(Duration::from_millis(50)),
            Step::Abort,
        ]);
        let answer = stand.runs("&stream=true", json!({}), steps).await;
        assert_eq!(
            (answer.certificate.status, answer.certificate.code),
            (status, 502)
        );
        assert_eq!(counts(&answer.certificate), [0; 5]);
    }
}

/// T §10.6, step 13, §11.2 and §12.2: which reports of an answer are counted, and which give no invoice.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_whole_and_possible_report_is_certified() {
    let stand = shared(|_| ()).await;
    let details = |cached: u32, short: u32, long: u32| {
        format!(
            r#"{{"prompt_tokens":10,"completion_tokens":5,"prompt_tokens_details":{{"cached_tokens":{cached},"cache_write_tokens":{},"cache_write_tokens_details":{{"ttl_1h_tokens":{long}}}}}}}"#,
            short + long
        )
    };
    let first = r#""prompt_tokens":100,"completion_tokens":50"#;
    let ttl_30m = format!(
        r#"{{{first},"prompt_tokens_details":{{"cached_tokens":40,"cache_write_tokens":30,"cache_write_tokens_details":{{"ttl_30m_tokens":10}}}},"completion_tokens_details":{{"reasoning_tokens":30}}}}"#
    );
    let paid_actions = format!(
        r#"{{{first},"num_search_queries":3,"server_tool_use":{{"web_search_requests":2}}}}"#
    );
    let other_names = format!(
        r#"{{"input_tokens":7,"output_tokens":8,"cached_tokens":9,"cache_creation_input_tokens":6,{first}}}"#
    );
    let missing = r#"{"completion_tokens":50}"#.to_owned();
    // One array more than the reader of the miner takes.
    let deep = format!(r#"{{{first},"x":{}{}}}"#, "[".repeat(126), "]".repeat(126));
    for (row, long_s, usage, certified) in [
        (
            "no parts",
            3_600,
            r#"{"prompt_tokens":10,"completion_tokens":5}"#.to_owned(),
            Some([10, 0, 0, 0, 5]),
        ),
        (
            "parts equal to the input",
            3_600,
            details(4, 3, 3),
            Some([10, 4, 3, 3, 5]),
        ),
        ("parts above the input", 3_600, details(4, 3, 4), None),
        ("cached above the input", 3_600, details(11, 0, 0), None),
        (
            "thirty minutes",
            1_800,
            ttl_30m.clone(),
            Some([100, 40, 20, 10, 50]),
        ),
        (
            "thirty minutes of an hour",
            3_600,
            ttl_30m,
            Some([100, 40, 30, 0, 50]),
        ),
        (
            "no details",
            1_800,
            format!("{{{first}}}"),
            Some([100, 0, 0, 0, 50]),
        ),
        ("other names", 1_800, other_names, Some([100, 0, 0, 0, 50])),
        (
            "paid actions",
            1_800,
            paid_actions,
            Some([100, 0, 0, 0, 50]),
        ),
        ("no input", 1_800, missing, None),
        ("nested 128 deep", 1_800, deep, None),
        ("no usage", 1_800, "null".to_owned(), None),
    ] {
        let answer = stand
            .runs(&format!("&cache_long_s={long_s}"), json!({}), plain(&usage))
            .await;
        assert_eq!(answer.status, 200, "{row}");
        assert_eq!(answer.receipt["certified"], certified.is_some(), "{row}");
        assert_eq!(answer.certificate.status == 1, certified.is_some(), "{row}");
        assert_eq!(
            counts(&answer.certificate),
            certified.unwrap_or_default(),
            "{row}"
        );
        if matches!(row, "no usage" | "nested 128 deep") {
            assert_eq!(answer.receipt["usage"], Value::Null, "{row}");
            assert_eq!(
                reported(&answer.receipt),
                [const { Value::Null }; 5],
                "{row}"
            );
        }
    }
}

/// T §10.6 and §12.2, Providers §2.3: the first token is the first text, not a comment or an empty chunk;
/// the last of several reports counts; a break after the end marker changes nothing; without a stream
/// the first token is the whole answer.
#[tokio::test(flavor = "multi_thread")]
async fn the_first_token_and_the_last_report_of_a_stream_are_certified() {
    let stand = shared(|_| ()).await;
    let chunk = |id: &str, model: &str, choices: Value| {
        event(json!({"id":id, "model":model, "obfuscation":"aZ3", "choices":choices}))
    };
    let text = |text: &str| json!([{"index":0, "delta":{"content":text}}]);
    let report = |output: u64| {
        event(json!({"id":"gen-2", "model":"vendor/alpha", "choices":[],
            "usage":{"prompt_tokens":6, "completion_tokens":output}}))
    };
    let pause = Step::Sleep(Duration::from_millis(400));
    let steps = vec![
        Step::Head(200, SSE),
        Step::Bytes(PROVIDER_COMMENT.to_vec()),
        chunk("", "", json!([])),
        chunk("", "", text("")),
        pause,
        chunk("gen-2", "vendor/alpha", text("hello")),
        report(10),
        report(20),
        report(35),
        done(),
    ];
    let sent = wire(&steps);
    let mut broken = steps.clone();
    let answer = stand.runs("&stream=true", json!({}), steps).await;
    assert_eq!(answer.bytes, sent);
    assert_eq!(answer.receipt["certified"], true, "{}", answer.receipt);
    assert_eq!(answer.receipt["model_reported"], "vendor/alpha");
    assert_eq!(answer.receipt["upstream_id"], "gen-2");
    assert_eq!(answer.receipt["output_tokens"], 35);
    assert_eq!(counts(&answer.certificate), [6, 0, 0, 0, 35]);
    assert!(
        answer.certificate.first_token_ms >= 400,
        "{:?}",
        answer.certificate
    );
    broken.push(Step::Abort);
    let answer = stand.runs("&stream=true", json!({}), broken).await;
    assert_eq!(
        (answer.bytes, &answer.receipt["complete"]),
        (sent, &json!(false))
    );

    let mut steps = plain(r#"{"prompt_tokens":6,"completion_tokens":2}"#);
    steps.insert(0, Step::Sleep(Duration::from_secs(2)));
    let answer = stand.runs("&stream=false", json!({}), steps).await;
    let certificate = answer.certificate;
    assert_eq!(certificate.first_token_ms, certificate.generation_ms);
    assert!(
        (2_000..4_000).contains(&certificate.generation_ms),
        "{certificate:?}"
    );
}

/// T §10.6, steps 6 and 11: without a stream the tool gets no comment while the provider is silent.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_without_a_stream_has_no_comment_after_ten_seconds() {
    let stand = shared(|_| ()).await;
    let mut steps = plain(r#"{"prompt_tokens":6,"completion_tokens":2}"#);
    let sent = wire(&steps);
    steps.insert(1, Step::Sleep(Duration::from_secs(12)));
    let answer = stand.runs("&stream=false", json!({}), steps).await;
    assert_eq!(answer.bytes, sent);
    assert!(answer.certificate.generation_ms >= 12_000);
}

/// T §10.6, step 3, and §12.3: the name of the model and `stream` are those of the call, once each, and
/// every other member goes out as sent; the certificate has the status of the provider's refusal.
#[tokio::test(flavor = "multi_thread")]
async fn the_call_names_the_model_and_the_refusal_has_the_providers_status() {
    let stand = shared(|_| ()).await;
    let stream = || {
        vec![
            Step::Head(200, SSE),
            content("x"),
            usage("vendor/alpha", 3, 2, None),
            done(),
        ]
    };
    for named in [
        json!({"model":"other", "stream":false,"models":["another"],"effort":"other","providerOptions":{"gateway":{"model":"other"}}}),
        json!({}),
    ] {
        let mut body = named;
        body["temperature"] = json!(0.25);
        body["messages"] = json!([{"role":"user", "content":"x"}]);
        let answer = stand.runs("&stream=true", body, stream()).await;
        assert_eq!((answer.status, answer.certificate.status), (200, 1));
        let seen = stand.providers[0].tool_requests().pop().unwrap().body;
        assert_eq!(
            (&seen["model"], &seen["stream"]),
            (&json!("vendor/alpha"), &json!(true))
        );
        assert_eq!(seen["temperature"], 0.25);
        assert!(seen["providerOptions"].get("gateway").is_none());
        for name in ["models", "effort"] {
            assert!(seen.get(name).is_none(), "{name}");
        }
        assert_eq!(seen["messages"], json!([{"role":"user", "content":"x"}]));
    }
    for status in [404, 503, 401] {
        let steps = vec![
            Step::Head(status, JSON),
            Step::Bytes(br#"{"error":{"message":"no"}}"#.to_vec()),
        ];
        let answer = stand.runs("&stream=false", json!({}), steps).await;
        assert_eq!(
            (answer.certificate.status, answer.certificate.code),
            (4, status)
        );
        assert_eq!(answer.receipt["http_status"], status);
        assert_eq!(counts(&answer.certificate), [0; 5]);
    }
}

/// T §8.2 and §9.4: the text of a provider's error is redacted before it is cut to 1,024 bytes.
#[tokio::test(flavor = "multi_thread")]
async fn the_key_is_redacted_before_the_error_text_is_cut() {
    assert_eq!(KEY.len(), 40);
    let stand = shared(|_| ()).await;
    let error = format!("{}{KEY}{}", "e".repeat(1_000), "f".repeat(100));
    let steps = vec![
        Step::Head(200, SSE),
        event(json!({"error":{"code":500, "message":error}})),
        done(),
    ];
    let answer = stand.runs("&stream=true", json!({}), steps).await;
    let raw = terminal_error(&answer.bytes, "provider_error")["raw"].clone();
    assert_eq!(
        raw,
        format!("{}[REDACTED]{}", "e".repeat(1_000), "f".repeat(14))
    );
}

/// T §10.6, step 6, and §12.3: an encoded body is refused with status 4 and none of its bytes; the plain
/// forms pass.
#[tokio::test(flavor = "multi_thread")]
async fn every_encoded_body_is_refused_with_status_four() {
    let stand = router_stand(4).await;
    let body = "k".repeat(100);
    for (head, refused) in [
        ("text/x\r\ncontent-encoding: gzip", true),
        ("text/x\r\ncontent-encoding: br", true),
        ("text/x\r\ncontent-encoding: identity", false),
        ("text/x", false),
    ] {
        stand.providers[0].script(
            "row",
            vec![
                Step::Head(200, head),
                Step::Bytes(body.clone().into_bytes()),
            ],
        );
        let sent = json!({"messages":[], "script":"row"}).to_string();
        let answer = stand
            .exact(stand.query(ROUTER, "m1", "&stream=false"), sent)
            .await;
        if refused {
            assert_eq!(
                (
                    answer.status,
                    answer.certificate.status,
                    answer.certificate.code
                ),
                (502, 4, 502),
                "{head}"
            );
            assert!(!contains(&answer.bytes, "kk"), "{head}");
        } else {
            assert_eq!(
                (answer.status, answer.bytes),
                (200, body.clone().into_bytes()),
                "{head}"
            );
        }
    }
}

/// T §10.6 and §12.2: a provider with a certificate that the miner does not trust gets no request; the
/// refusal is certified with 502 and the receipt has no status of the provider.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_certificate_of_the_provider_is_certified_with_code_502() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let foreign = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let mut accepted = 0;
        while let Ok((stream, _)) = listener.accept().await {
            accepted += u32::from(acceptor.accept(stream).await.is_ok());
            assert_eq!(accepted, 0, "the miner took a foreign certificate");
        }
    });
    let stand = stand(1, |_| json!({ROUTER:router_profile(port, &["m1"], 4)})).await;
    stand.discover(ROUTER, 1, br#"{"token":"own"}"#).await;
    let answer = stand
        .exact(
            stand.query(ROUTER, "m1", "&stream=true"),
            json!({"messages":[]}).to_string(),
        )
        .await;
    assert_eq!(
        (
            answer.status,
            answer.certificate.status,
            answer.certificate.code
        ),
        (502, 4, 502)
    );
    assert_eq!(answer.receipt["http_status"], Value::Null);
    let body: Value = serde_json::from_slice(&answer.bytes).unwrap();
    assert_eq!(body["error"]["code"], "provider_error");
    assert_eq!(
        body["error"]["metadata"]["certificate"],
        answer.receipt["certificate"]
    );
    assert!(!foreign.is_finished());
    foreign.abort();
}

/// T §10.8: the receipt of a busy refusal is deleted like any other.
#[tokio::test(flavor = "multi_thread")]
async fn the_receipt_of_a_busy_refusal_can_be_deleted() {
    let stand = router_stand(1).await;
    stand.wait_busy(ROUTER, 0).await;
    let held = vec![
        Step::Head(200, SSE),
        content("x"),
        Step::Signal("on"),
        Step::Wait("on"),
        usage("provider/m1", 3, 2, None),
        done(),
    ];
    stand.providers[0].script("held", held);
    let first = stand.stream([0xd2; 32], "held").await;
    stand.providers[0].reached("on").await;
    let busy = stand.stream([0xd3; 32], "never").await;
    let busy_id = request_id(&busy);
    infer_failure(busy, 429, "busy").await;
    stand.providers[0].release("on");
    let first_id = request_id(&first);
    first.bytes().await.unwrap();
    for id in [first_id, busy_id] {
        stand.receipt(0, &id).await;
        let url = format!("http://localhost/v1/receipts/{id}");
        let deleted = stand.api.tools[0].delete(&url).send().await.unwrap();
        assert_eq!(deleted.status(), 200);
        assert_eq!(deleted.text().await.unwrap(), "{}");
        assert_error(
            stand.api.tools[0].get(&url).send().await.unwrap(),
            404,
            "not_found",
        )
        .await;
    }
}

/// T §12.2: a receipt that would pass its bound loses the identifier or the usage as a whole, never a part,
/// and the answer is not invoiced: status 5 after the first token, 4 before it, and no good probe.
#[tokio::test(flavor = "multi_thread")]
async fn metadata_above_the_bound_of_a_receipt_is_dropped_whole() {
    let large = "i".repeat(60_000);
    let small = "k".repeat(
        1024 - json!({"prompt_tokens":3,"completion_tokens":2,"own":""})
            .to_string()
            .len(),
    );
    let usage_event = |id: &str, field: &str| {
        event(json!({"id":id, "model":"vendor/alpha", "choices":[],
            "usage":{"prompt_tokens":3, "completion_tokens":2, "own":field}}))
    };
    let stand = shared(|_| ()).await;
    for (id, field, token, status) in [
        (large.as_str(), small.as_str(), true, 5),
        ("g", large.as_str(), true, 5),
        (large.as_str(), small.as_str(), false, 4),
        ("g", large.as_str(), false, 4),
    ] {
        let mut steps = vec![Step::Head(200, SSE), usage_event(id, field), done()];
        if token {
            steps.insert(1, content("x"));
        }
        let answer = stand.runs("&stream=true", json!({}), steps).await;
        let receipt = &answer.receipt;
        let before = receipt["started_at"].as_u64().unwrap();
        let after = receipt["finished_at"].as_u64().unwrap();
        assert!(after >= before);
        if token {
            let first = receipt["first_token_at"].as_u64().unwrap();
            assert!((before..=after).contains(&first));
        } else {
            assert_eq!(receipt["first_token_at"], Value::Null);
        }
        assert_eq!(
            (answer.certificate.status, &receipt["certified"]),
            (status, &json!(false))
        );
        if id == "g" {
            assert_eq!(receipt["usage"], Value::Null);
        } else {
            assert_eq!(receipt["upstream_id"], Value::Null);
            let kept = serde_json::to_string(
                &json!({"prompt_tokens":3,"completion_tokens":2,"own":field}),
            )
            .unwrap();
            assert_eq!(kept.len(), 1024);
            assert!(answer.payload.contains(&kept));
        }
        assert_eq!(
            receipt["response_sha256"],
            hex::encode(Sha256::digest(&answer.bytes))
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn discovery_and_inference_send_only_plain_chunks_without_cookies() {
    let stand = shared(|_| ()).await;
    for (encoding, code) in [
        ("", 200),
        ("\r\ncontent-encoding: gzip", 502),
        ("\r\ntransfer-encoding: gzip", 502),
    ] {
        let head = Box::leak(
            format!("application/json\r\nset-cookie: session=provider; Path=/{encoding}")
                .into_boxed_str(),
        );
        let mut steps = plain(r#"{"prompt_tokens":12,"completion_tokens":8}"#);
        steps[0] = Step::Head(200, head);
        let wire_body = wire(&steps);
        let answer = stand.runs("&stream=false", json!({}), steps).await;
        assert_eq!(answer.status, code);
        if code == 200 {
            assert_eq!(answer.bytes, wire_body);
        } else {
            assert_eq!(answer.certificate.status, 4);
            assert!(!contains(&answer.bytes, "gen-1"));
            assert!(!contains(&answer.bytes, "vendor/alpha"));
        }
    }
    let heads = stand.providers[0].request_heads.lock().unwrap();
    assert!(heads[0].starts_with("GET /openai/v1/models "));
    assert_eq!(heads.iter().filter(|h| h.starts_with("POST ")).count(), 4);
    for head in heads.iter() {
        assert_eq!(
            header_value(head, "user-agent"),
            concat!("tee-miner/", env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(header_value(head, "accept-encoding"), "identity");
        assert!(header_value(head, "cookie").is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reasoning_and_tool_arguments_set_the_two_token_times() {
    let stand = shared(|_| ()).await;
    let reasoning = event(json!({"choices":[{"index":0,"delta":{"reasoning":"why"}}]}));
    let mut steps = vec![Step::Head(200, SSE)];
    for item in [
        Step::Bytes(b": upstream\n\n".to_vec()),
        event(json!({"choices":[{"delta":{"role":"assistant"}}]})),
        reasoning.clone(),
        content("hello"),
        event(
            json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"a","type":"function","function":{"name":"f","arguments":"{}"}}]}}]}),
        ),
        usage("vendor/alpha", 10, 8, None),
        done(),
    ] {
        steps.extend([Step::Sleep(Duration::from_secs(1)), item]);
    }
    let answer = stand.runs("&stream=true", json!({}), steps).await;
    let c = answer.certificate;
    assert_eq!(c.status, 1);
    assert!((2800..3400).contains(&c.first_token_ms), "{c:?}");
    assert!((4800..5400).contains(&c.generation_ms), "{c:?}");
    let mut steps = vec![Step::Head(200, SSE), reasoning];
    for _ in 0..21 {
        steps.extend([
            Step::Sleep(Duration::from_secs(1)),
            Step::Bytes(b": upstream\n\n".to_vec()),
        ]);
    }
    steps.extend([content("late"), usage("vendor/alpha", 10, 8, None), done()]);
    let answer = stand.runs("&stream=true", json!({}), steps).await;
    assert_eq!(answer.certificate.status, 1);
    assert_eq!(answer.receipt["ended_by_seller"], false);
    assert!(answer.certificate.first_token_ms < 2_000);
    assert!(answer.certificate.generation_ms >= 20_000);
    assert!(String::from_utf8_lossy(&answer.bytes).contains("late"));
}

/// T §11.2 rule 7. Replay the 2026-11-29 capture through the local HTTPS
/// double. Its discovery name is synthetic, the reported model is on the wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recorded_groq_stream_binds_usage_to_signed_receipt() {
    const STREAM: &[u8] =
        include_bytes!("../../../../tee-miner-provider-openai/tests/fixtures/completion.sse");
    let stand = stand(1, |_| {
        json!({GROQ:{"plugin":"openai-chat-completions", "origins":{"api":"https://api.groq.com"},
            "params":{"base_path":"/openai/v1"},
            "max_concurrent":4, "data_policy":"unspecified",
            "models":{"alpha-model":{"provider_model":"vendor/alpha", "reported":["vendor/alpha","openai/gpt-oss-20b"]}}}})
    })
    .await;
    let credential = json!({"base_url":GROQ, "api_key":KEY}).to_string();
    stand.activate(GROQ, 1, credential.as_bytes()).await;
    for size in [STREAM.len(), 1] {
        let mut steps = vec![Step::Head(200, SSE)];
        steps.extend(STREAM.chunks(size).map(|part| Step::Bytes(part.to_vec())));
        let answer = stand.runs("&stream=true", json!({}), steps).await;
        assert_eq!(answer.status, 200);
        assert_eq!(answer.bytes, STREAM, "e2b6149e: delivered stream at {size}");
        let receipt = &answer.receipt;
        assert_eq!(receipt["complete"], true);
        assert_eq!(receipt["certified"], true);
        assert_eq!(receipt["stream"], true);
        assert_eq!(receipt["model_reported"], "openai/gpt-oss-20b");
        assert_eq!(
            receipt["upstream_id"],
            "chatcmpl-e8710067-47c0-4ac4-916f-b00768618501"
        );
        assert_eq!(
            receipt["response_sha256"],
            hex::encode(Sha256::digest(STREAM))
        );
        // No cache reads or writes. The twelve reasoning tokens are part of 23.
        assert_eq!(
            reported(receipt),
            [74, 0, 0, 0, 23].map(Value::from),
            "T11.2 rule 7: Groq receipt counts"
        );
        assert_eq!(
            counts(&answer.certificate),
            [74, 0, 0, 0, 23],
            "T11.2 rule 7: Groq certificate counts"
        );
        assert_eq!(
            (answer.certificate.status, answer.certificate.code),
            (1, 200)
        );
        let events: Vec<Value> = std::str::from_utf8(&answer.bytes)
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .filter(|data| *data != "[DONE]")
            .map(|data| serde_json::from_str(data).unwrap())
            .collect();
        let last = events.last().unwrap();
        assert_eq!(last["choices"][0]["finish_reason"], "stop");
        assert_eq!(last["x_groq"]["usage"], last["usage"]);
        assert_eq!(receipt["usage"], last["x_groq"]["usage"]);
    }
}
