//! Lines of the case table that no other test compares whole.
use super::*;

/// T §10.6, step 13, §11.2 and §12.3: a provider that answers 200 and reports an error is never
/// invoiced, also with a complete usage: status 4 before the first token, 5 after it, code 502.
/// The same answers without the error are invoiced.
#[tokio::test(flavor = "multi_thread")]
async fn an_error_under_a_200_is_never_invoiced_with_a_complete_usage() {
    let stand = stand(1, |_| json!({OPENROUTER:openrouter_profile(json!({}))})).await;
    stand
        .activate(OPENROUTER, 1, br#"{"management_key":"router-management"}"#)
        .await;
    let error = json!({"code":502, "message":"upstream failed"});
    let mut index = 0xc0;
    for (kind, status) in [("first", 4), ("later", 5), ("body", 4)] {
        for failed in [false, true] {
            let name = format!("{kind}_{failed}");
            let mut steps = vec![];
            if kind == "body" {
                let mut body = json!({"id":"gen", "model":"vendor/alpha",
                    "choices":[{"message":{"content":"hello"}, "finish_reason":"stop"}],
                    "usage":{"prompt_tokens":4, "completion_tokens":2}});
                if failed {
                    body["error"] = error.clone();
                }
                steps.push(Step::Head(200, "application/json"));
                steps.push(Step::Bytes(body.to_string().into_bytes()));
            } else {
                steps.push(Step::Head(200, SSE));
                if failed && kind == "first" {
                    steps.push(event(json!({"error":error})));
                }
                steps.extend([content("hello"), usage("vendor/alpha", 4, 2, None)]);
                if failed && kind == "later" {
                    steps.push(event(json!({"error":error})));
                }
                steps.push(done());
            }
            stand.providers[0].script(&name, steps);
            index += 1;
            let request = json!({"messages":[], "script":name});
            let response = stand
                .infer(
                    0,
                    OPENROUTER,
                    "alpha-model",
                    [index; 32],
                    kind != "body",
                    request,
                )
                .await;
            assert_eq!(response.status(), 200, "{name}");
            let id = request_id(&response);
            response.bytes().await.unwrap();
            let receipt = stand.receipt(0, &id).await;
            assert_eq!(receipt["certified"], !failed, "{name}: {receipt}");
            if failed {
                let certificate = failure(&receipt, stand.sign);
                let shown = (certificate.context, certificate.status, certificate.code);
                assert_eq!(shown, ([index; 32], status, 502), "{name}: {receipt}");
            }
        }
    }
}

/// T §10.6, step 7: the seller program gets the provider's status and `Content-Type` with the
/// request identifier, and no other header of the provider.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_has_the_providers_type_and_none_of_its_other_headers() {
    let stand = router_stand(4).await;
    const HEAD: &str = "text/x; a=b\r\nx-provider: own\r\nset-cookie: s=1\r\nserver: own";
    for status in [200u16, 404, 429, 500] {
        let name = format!("own_headers_{status}");
        let steps = vec![Step::Head(status, HEAD), Step::Bytes(b"plain".to_vec())];
        stand.providers[0].script(&name, steps);
        let request = json!({"messages":[], "script":name});
        let response = stand
            .infer(0, ROUTER, "m1", [status as u8; 32], false, request)
            .await;
        assert_eq!(response.status(), status);
        request_id(&response);
        assert_eq!(
            response.headers()["content-type"],
            "text/x; a=b",
            "{status}"
        );
        let names: BTreeSet<_> = response
            .headers()
            .keys()
            .map(|name| name.as_str())
            .collect();
        let own = [
            "content-length",
            "content-type",
            "date",
            "miner-request-id",
            "transfer-encoding",
        ];
        assert!(names.iter().all(|name| own.contains(name)), "{names:?}");
    }
}

/// T §10.7 and §10.8: a receipt belongs to the tool of its request; another tool neither reads nor
/// deletes it.
#[tokio::test(flavor = "multi_thread")]
async fn another_tool_neither_reads_nor_deletes_a_receipt() {
    let stand = router_stand(4).await;
    let steps = vec![
        Step::Head(200, SSE),
        content("hello"),
        usage("provider/m1", 4, 2, None),
        done(),
    ];
    stand.providers[0].script("kept", steps);
    let response = stand.stream([0xc7; 32], "kept").await;
    let id = request_id(&response);
    response.bytes().await.unwrap();
    let receipt = stand.receipt(0, &id).await;
    let url = format!("http://localhost/v1/receipts/{id}");
    let other = &stand.api.tools[1];
    assert_error(other.get(&url).send().await.unwrap(), 404, "not_found").await;
    assert_error(other.delete(&url).send().await.unwrap(), 404, "not_found").await;
    assert_eq!(stand.receipt(0, &id).await, receipt);
}

/// T §10.6: the context is the caller's; one of 32 zero bytes is served like any other, and the
/// certificate has its bytes unchanged.
#[tokio::test(flavor = "multi_thread")]
async fn a_context_of_no_deal_is_certified_as_it_came() {
    let stand = router_stand(4).await;
    for context in [[0; 32], std::array::from_fn(|i| 0xf1 ^ (i as u8))] {
        let name = hex::encode(context);
        stand.providers[0].script(&name, success("provider/m1", 3, 2, None));
        let response = stand.stream(context, &name).await;
        assert_eq!(response.status(), 200);
        let id = request_id(&response);
        response.bytes().await.unwrap();
        let receipt = stand.receipt(0, &id).await;
        let certificate = request_certificate(&receipt["certificate"], stand.sign);
        assert_eq!((certificate.context, certificate.status), (context, 1));
    }
}

/// T §12.3: a refused connection to the provider is certified with status 4 and code 502.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_connection_is_certified_with_code_502() {
    let closed = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let stand = stand(1, |_| json!({ROUTER:router_profile(port, &["m1"], 4)})).await;
    stand.discover(ROUTER, 1, br#"{"token":"own"}"#).await;
    let body = json!({"messages":[], "script":"never"});
    for stream in [true, false] {
        let response = stand
            .infer(0, ROUTER, "m1", [0xc9; 32], stream, body.clone())
            .await;
        let id = request_id(&response);
        let refusal = infer_failure(response, 502, "provider_error").await;
        let certificate = request_certificate(&refusal, stand.sign);
        assert_eq!(
            (certificate.context, certificate.status, certificate.code),
            ([0xc9; 32], 4, 502)
        );
        let receipt = stand.receipt(0, &id).await;
        assert_eq!(receipt["stream"], stream);
        assert_eq!(receipt["http_status"], Value::Null);
        assert_eq!(receipt["certificate"], refusal);
    }
}

/// T §9.4 and §11.2: only the whole working key is replaced in the bytes of the provider; the same
/// key with a space inside and every other byte pass as they were sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_working_key_with_a_space_inside_passes_unchanged() {
    const KEY: &str = "sk-or-router-working-key";
    let stand = stand(1, |_| json!({OPENROUTER:openrouter_profile(json!({}))})).await;
    stand
        .activate(OPENROUTER, 1, br#"{"management_key":"router-management"}"#)
        .await;
    let text = format!("{KEY} and {KEY}, sk-or-router -working-key.");
    let shown = "[REDACTED] and [REDACTED], sk-or-router -working-key.";
    let json = |text: &str| {
        json!({"id":"gen-1", "model":"vendor/alpha", "choices":[{"index":0,
            "message":{"role":"assistant","content":text}, "finish_reason":"stop"}],
            "usage":{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3}})
        .to_string()
    };
    let event = |text: &str| {
        let event = json!({"choices":[{"index":0, "delta":{"content":text}}]});
        format!("data: {event}\n\n")
    };
    for (stream, kind, sent, expected) in [
        (false, "application/json", json(&text), json(shown)),
        (true, SSE, event(&text), event(shown)),
    ] {
        let mut steps = vec![Step::Head(200, kind), Step::Bytes(sent.into_bytes())];
        if stream {
            steps.push(done());
        }
        stand.providers[0].script(kind, steps);
        let body = json!({"messages":[], "script":kind});
        let response = stand
            .infer(0, OPENROUTER, "alpha-model", [0xca; 32], stream, body)
            .await;
        assert_eq!(response.status(), 200);
        let bytes = response.bytes().await.unwrap();
        assert!(bytes.starts_with(expected.as_bytes()), "{bytes:?}");
        assert!(stream || bytes.len() == expected.len());
    }
}
