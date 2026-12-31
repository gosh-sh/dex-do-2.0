//! Technical sections 10.6, 10.9 and 11.3: a model of any operation whose provider reports
//! tokens is found by its probes, sold and counted. The provider here serves one operation for
//! each key, `operation-<its last words>`, and refuses every other path as real ones do.
use super::*;

const LARGE: usize = 24 << 20;

/// The path that a key of this test opens, its content type and its answer.
fn served(key: &str) -> Option<(&'static str, &'static str, String)> {
    let events = |parts: &[Value]| {
        let parts = parts.iter();
        parts
            .map(|part| {
                format!(
                    "event: {}\ndata: {part}\n\n",
                    part["type"].as_str().unwrap()
                )
            })
            .collect::<String>()
    };
    let json = "application/json";
    let stream = "text/event-stream";
    Some(match key {
        "responses" => (
            "/responses",
            stream,
            events(&[
                json!({"type":"response.created","response":{"id":"r","model":MODEL,"usage":null}}),
                json!({"type":"response.output_text.delta","delta":"Hi"}),
                json!({"type":"response.completed","response":{"id":"r","model":MODEL,"error":null,
                    "usage":{"input_tokens":40,"input_tokens_details":{"cached_tokens":8},"output_tokens":9}}}),
            ]),
        ),
        "completions" => (
            "/completions",
            stream,
            format!(
                "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                json!({"model":MODEL,"choices":[{"text":"Hi"}],"usage":null}),
                json!({"model":MODEL,"choices":[],"usage":{"prompt_tokens":4,"completion_tokens":2}})
            ),
        ),
        "embeddings" => (
            "/embeddings",
            json,
            json!({"object":"list","model":MODEL,"data":[{"index":0,"embedding":[0.5,-0.25]}],
                "usage":{"prompt_tokens":11,"total_tokens":11}})
            .to_string(),
        ),
        "rerank" => (
            "/rerank",
            json,
            json!({"model":MODEL,"usage":{"total_tokens":815},"results":[{"index":1,"relevance_score":0.9}]})
                .to_string(),
        ),
        // No provider names the model in the answer with a picture.
        "generations" => (
            "/images/generations",
            json,
            json!({"created":1,"data":[{"b64_json":"iVBORw0KGgo="}],
                "usage":{"input_tokens":50,"output_tokens":4160,"total_tokens":4210}})
            .to_string(),
        ),
        "large" => (
            "/images/generations",
            json,
            json!({"data":[{"b64_json":"A".repeat(LARGE)}],
                "usage":{"input_tokens":50,"output_tokens":9000}})
            .to_string(),
        ),
        "another" => (
            "/embeddings",
            json,
            json!({"model":"provider/dear","data":[],"usage":{"prompt_tokens":1}}).to_string(),
        ),
        "speech" => (
            "/audio/speech",
            stream,
            events(&[
                json!({"type":"speech.audio.delta","audio":"AAAA"}),
                json!({"type":"speech.audio.done","usage":{"input_tokens":14,"output_tokens":101,"total_tokens":115}}),
            ]),
        ),
        "transcriptions" => (
            "/audio/transcriptions",
            json,
            json!({"text":"Hi","usage":{"type":"tokens","input_tokens":14,"output_tokens":45,"total_tokens":59}})
                .to_string(),
        ),
        // Billed by the time of the file: no count of tokens, so nothing to sell yet.
        "seconds" => (
            "/audio/transcriptions",
            json,
            json!({"text":"Hi","usage":{"type":"duration","seconds":9}}).to_string(),
        ),
        "failed" => (
            "/responses",
            stream,
            events(&[json!({"type":"response.failed","response":{"model":MODEL,"error":{"code":"server_error","message":"no"}}})]),
        ),
        _ => return None,
    })
}

/// The whole HTTP answer of the provider to a request of `key`.
pub(super) fn answer(authorization: &str, line: &str, body: &[u8]) -> Option<Vec<u8>> {
    let key = authorization.strip_prefix("Bearer operation-")?;
    if !line.starts_with("POST ") {
        return None;
    }
    let (path, content_type, answer) = served(key).expect("a key of these tests");
    let named = String::from_utf8_lossy(body).contains(MODEL);
    let (status, content_type, answer) = if !line.starts_with(&format!("POST /v1{path} ")) {
        let error = json!({"error":{"message":"this model does not support the operation"}});
        ("404 Not Found", "application/json", error.to_string())
    } else {
        assert!(named, "the request names the model of the provider");
        ("200 OK", content_type, answer)
    };
    let mut whole = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        answer.len()
    )
    .into_bytes();
    whole.extend(answer.into_bytes());
    Some(whole)
}

async fn stand(key: &str) -> Stand {
    let stand = Stand::start_with(br#"{"v":1,"profiles":{}}"#, |_| {
        vec![Box::new(OpenAiCompatible)]
    })
    .await;
    assert_eq!(stand.config().await, 200);
    stand.apply_config().await;
    let key = format!("operation-{key}");
    assert_eq!(stand.grant(URL, URL, Some(&key)).await, 200);
    stand
}

async fn call(
    stand: &Stand,
    operation: &str,
    content_type: &str,
    body: Vec<u8>,
) -> reqwest::Response {
    let url = format!(
        "http://miner/v1/infer?profile={}&model={}&context={}&operation={}",
        encoded(URL),
        encoded(MODEL),
        hex::encode([7; 32]),
        encoded(operation)
    );
    let request = stand.seller.post(url).header("content-type", content_type);
    request.body(body).send().await.unwrap()
}

fn multipart(model: &str, more: &str) -> (&'static str, Vec<u8>) {
    let body = format!("--XX\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\n{model}\r\n{more}--XX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\nContent-Type: audio/wav\r\n\r\nRIFF\r\n--XX--\r\n");
    ("multipart/form-data; boundary=XX", body.into_bytes())
}

/// Each kind is found without a word of the seller, sold, passed on unchanged and counted.
#[tokio::test]
async fn t10_9_every_operation_that_reports_tokens_is_found_sold_and_counted() {
    let json = |body: Value| ("application/json", body.to_string().into_bytes());
    for (key, request, counts) in [
        (
            "responses",
            json(json!({"model":MODEL,"input":"Hi","stream":true})),
            [40, 9, 8],
        ),
        (
            "completions",
            json(json!({"model":MODEL,"prompt":"Hi","stream":true})),
            [4, 2, 0],
        ),
        (
            "embeddings",
            json(json!({"model":MODEL,"input":["a","b"]})),
            [11, 0, 0],
        ),
        (
            "rerank",
            json(json!({"model":MODEL,"query":"a","documents":["b","c"]})),
            [815, 0, 0],
        ),
        (
            "generations",
            json(json!({"model":MODEL,"prompt":"a boat"})),
            [50, 4160, 0],
        ),
        (
            "speech",
            json(json!({"model":MODEL,"input":"Hi","voice":"alloy","stream_format":"sse"})),
            [14, 101, 0],
        ),
        ("transcriptions", multipart(MODEL, ""), [14, 45, 0]),
    ] {
        let stand = stand(key).await;
        let (path, content_type, answer) = served(key).unwrap();
        let claim = finish_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await;
        assert_eq!(claim["ok"], true, "{key} {claim}");
        assert!(claim.get("gone").is_none(), "{key}");
        let status = stand.status().await;
        assert_eq!(status["profiles"][URL]["probe"][MODEL]["operation"], path);
        // The refused tries of the other operations came one after the other, chat first.
        let probes = stand.chat_requests();
        assert!(
            probes[0].0.starts_with("POST /v1/chat/completions "),
            "{key}"
        );
        assert!(probes
            .last()
            .unwrap()
            .0
            .starts_with(&format!("POST /v1{path} ")));
        let response = call(&stand, path, request.0, request.1).await;
        assert_eq!(response.status(), 200, "{key}");
        assert_eq!(response.headers()["content-type"], content_type);
        let id = response.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(response.text().await.unwrap(), answer, "{key}");
        let (receipt, certificate) = stand.receipt(&id).await;
        assert_eq!(certificate.status, 1, "{key} {receipt}");
        assert_eq!(
            [certificate.input, certificate.output, certificate.cached],
            counts,
            "{key}"
        );
        // The next probe asks for the operation that passed at once.
        let before = stand.chat_requests().len();
        assert_eq!(
            finish_probe_claim(&stand.seller, URL, MODEL, 2, 1, 1).await["ok"],
            true
        );
        assert_eq!(stand.chat_requests().len(), before + 1, "{key}");
    }
}

/// Section 17: an answer much larger than the delivery buffer reaches a seller that reads it
/// slowly, and it is counted.
#[tokio::test]
async fn t17_a_large_answer_waits_for_its_reader() {
    let stand = stand("large").await;
    assert_eq!(
        finish_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await["ok"],
        true
    );
    let body = json!({"model":MODEL,"prompt":"a boat"})
        .to_string()
        .into_bytes();
    let mut response = call(&stand, "/images/generations", "application/json", body).await;
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    // The provider has long sent more than the buffer holds.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut length = 0;
    while let Some(chunk) = response.chunk().await.unwrap() {
        length += chunk.len();
    }
    assert!(length > LARGE);
    let (receipt, certificate) = stand.receipt(&id).await;
    assert_eq!((certificate.status, certificate.output), (1, 9000));
    assert_eq!(receipt["complete"], true);
}

/// The seller's program goes away in the middle: the provider's answer is read to its end and
/// counted, as a chat answer is.
#[tokio::test]
async fn t10_6_a_large_answer_without_a_reader_is_still_counted() {
    let stand = stand("large").await;
    assert_eq!(
        finish_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await["ok"],
        true
    );
    let body = json!({"model":MODEL,"prompt":"a boat"})
        .to_string()
        .into_bytes();
    let response = call(&stand, "/images/generations", "application/json", body).await;
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    drop(response);
    let (receipt, certificate) = stand.receipt(&id).await;
    assert_eq!((certificate.status, certificate.output), (1, 9000));
    assert_eq!(receipt["complete"], false);
}

#[tokio::test]
async fn t11_2_an_answer_without_tokens_of_the_sold_model_is_never_sold() {
    for key in ["another", "seconds", "failed"] {
        let stand = stand(key).await;
        let claim = finish_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await;
        assert_eq!(claim["ok"], false, "{key}");
    }
}

/// What would cost the seller's money without a count, or reach what another buyer left at the
/// provider, is refused before the provider sees it.
#[tokio::test]
async fn t11_3_a_request_that_cannot_be_counted_never_reaches_the_provider() {
    let stand = stand("responses").await;
    assert_eq!(
        finish_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await["ok"],
        true
    );
    let before = stand.chat_requests().len();
    let json = |body: Value| ("application/json", body.to_string().into_bytes());
    for (path, (content_type, body)) in [
        (
            "/responses",
            json(json!({"model":MODEL,"input":"a","background":true})),
        ),
        (
            "/responses",
            json(json!({"model":MODEL,"input":"a","previous_response_id":"r"})),
        ),
        (
            "/responses",
            json(json!({"model":MODEL,"input":"a","conversation":"c"})),
        ),
        (
            "/responses",
            json(json!({"model":MODEL,"input":"a","tools":[{"type":"web_search"}]})),
        ),
        (
            "/audio/speech",
            json(json!({"model":MODEL,"input":"a","voice":"alloy"})),
        ),
        (
            "/audio/transcriptions",
            multipart(
                MODEL,
                "--XX\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nprovider/other\r\n",
            ),
        ),
        (
            "/audio/transcriptions",
            multipart(
                MODEL,
                "--XX\r\nContent-Disposition: form-data; name=\"response_format\"\r\n\r\ntext\r\n",
            ),
        ),
        ("/embeddings", multipart(MODEL, "")),
        ("/files", json(json!({"model":MODEL}))),
        ("/responses", json(json!([]))),
    ] {
        let response = call(&stand, path, content_type, body).await;
        assert!(
            response.status().is_client_error(),
            "{path} {}",
            response.status()
        );
    }
    assert_eq!(stand.chat_requests().len(), before);
}
