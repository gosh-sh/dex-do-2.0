//! API acceptance contract written before the miner implementation.
//!
//! Technical specification §§7, 9, 10, 12 and 18. All trust here is local dummy
//! trust; this test provides no TDX, SNP or real-provider evidence.

use super::*;

/// Market section 3.2 (44711e1): invalid JSON, parameters and extra fields
/// have the same HTTP code on the operator TCP and tool Unix-socket APIs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn market_http_malformed_inputs_use_400_on_tcp_and_unix() {
    let harness = Harness::start().await;
    let bodies = [
        "{".to_owned(),
        json!({"nonce":"not-hex"}).to_string(),
        json!({"nonce":hex::encode([0x5a; 32]),"extra":true}).to_string(),
    ];
    for (client, url) in [
        (&harness.operator, harness.operator_url("/v1/attest")),
        (&harness.tools[0], "http://localhost/v1/attest".to_owned()),
    ] {
        for body in &bodies {
            let response = client
                .post(&url)
                .header("content-type", "application/json")
                .body(body.clone())
                .send()
                .await
                .unwrap();
            let error = assert_error(response, 400, "malformed").await;
            assert!(error["error"].get("metadata").is_none(), "{error}");
        }
    }
    assert!(harness.attestor.last_report_data().is_empty());
    assert_eq!(harness.status().await["last_seq"], 0);
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 0);
}

/// Market section 3.2 (44711e1): an absent provider session is 503;
/// owner binding remains a separate 409 refusal and creates no certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn market_http_absent_session_uses_503_on_inference_and_purchase_apis() {
    let harness = Harness::start().await;
    let context = [0x5b; 32];
    infer_refusal(harness.infer("success", context).await, 409, "no_operator").await;
    let status = harness.status().await;
    let operator = SigningKey::from_bytes(&[0x17; 32]);
    let response = harness
        .operator
        .put(harness.operator_url("/v1/operator"))
        .json(&owner_binding::signed_operator_request(&operator, &status))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);

    for client in &harness.tools {
        let response = client
            .post(format!(
                "http://localhost/v1/infer?profile=https://dummy.provider.test/v1&model=canonical&context={}&stream=true",
                hex::encode(context)
            ))
            .json(&json!({"messages":[]}))
            .send()
            .await
            .unwrap();
        infer_refusal(response, 503, "not_ready").await;
    }
    for (client, url) in [
        (
            &harness.operator,
            harness.operator_url("/v1/purchase-report?profile=https://dummy.provider.test/v1"),
        ),
        (
            &harness.tools[0],
            "http://localhost/v1/purchase-report?profile=https://dummy.provider.test/v1".to_owned(),
        ),
    ] {
        let response = client.get(url).send().await.unwrap();
        let error = assert_error(response, 503, "not_ready").await;
        assert!(error["error"].get("metadata").is_none(), "{error}");
    }
    assert_eq!(harness.status().await["last_seq"], 0);
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 0);
    assert!(harness.provider.requests.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operator_tcp_to_tool_unix_https_provider_end_to_end() {
    let harness = Harness::start().await;
    let status = harness.status().await;
    assert_eq!(status["last_seq"], 0);
    assert_eq!(status["key_manifest"]["operator"], Value::Null);
    assert_eq!(status["profiles"][DUMMY]["ready"], false);
    let sign = decode32(status["key_manifest"]["sign"].as_str().unwrap());
    let kem = decode32(status["key_manifest"]["kem"].as_str().unwrap());
    let operator = SigningKey::from_bytes(&[0x17; 32]);

    let response = harness
        .operator
        .put(harness.operator_url("/v1/operator"))
        .json(&owner_binding::signed_operator_request(&operator, &status))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let response = harness
        .operator
        .put(harness.operator_url("/v1/operator"))
        .json(&owner_binding::signed_operator_request(
            &SigningKey::from_bytes(&[0x18; 32]),
            &status,
        ))
        .send()
        .await
        .unwrap();
    assert_error(response, 409, "operator_set").await;

    let nonce = [0x23; 32];
    let evidence: Value = harness
        .operator
        .post(harness.operator_url("/v1/attest"))
        .json(&json!({"nonce": hex::encode(nonce)}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let manifest = BASE64
        .decode(evidence["key_manifest"].as_str().unwrap())
        .unwrap();
    let manifest_json: Value = serde_json::from_slice(&manifest).unwrap();
    assert_eq!(manifest, serde_json::to_vec(&manifest_json).unwrap());
    assert_eq!(
        manifest_json["operator"],
        hex::encode(operator.verifying_key().to_bytes())
    );
    let mut report_hasher = Sha512::new();
    report_hasher.update(b"tee-miner/v1/attest\0");
    report_hasher.update(nonce);
    report_hasher.update(Sha256::digest(&manifest));
    assert_eq!(
        harness.attestor.last_report_data(),
        report_hasher.finalize().to_vec()
    );

    let credential = secret_request(
        &operator,
        sign,
        kem,
        "provider_credential",
        DUMMY,
        1,
        br#"{"token":"dummy-key-one"}"#,
    );
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&credential)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let accepted: Value = response.json().await.unwrap();
    assert_eq!(accepted["seq"], 1);
    assert_eq!(accepted["key_origin"], "operator");
    assert_eq!(accepted["key_id"], "dummy-key-one");

    for (seq, tool, plaintext) in [
        (2, "alpha", b"wallet-alpha".as_slice()),
        (3, "beta", b"wallet-beta".as_slice()),
    ] {
        let secret = secret_request(
            &operator,
            sign,
            kem,
            "tool_data",
            &format!("{tool}/wallet"),
            seq,
            plaintext,
        );
        let response = harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }
    for (index, expected) in [b"wallet-alpha".as_slice(), b"wallet-beta".as_slice()]
        .into_iter()
        .enumerate()
    {
        let response = harness.tools[index]
            .get("http://localhost/v1/tool/data/wallet")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["miner-seq"], (index + 2).to_string());
        assert_eq!(response.bytes().await.unwrap().as_ref(), expected);
    }
    let response = harness
        .operator
        .get(harness.operator_url("/v1/tool/data/wallet"))
        .send()
        .await
        .unwrap();
    assert_error(response, 404, "not_found").await;

    for (index, value) in [[0x31; 32], [0x32; 32]].into_iter().enumerate() {
        let response = harness.tools[index]
            .put("http://localhost/v1/tool/keys/wallet_ed25519")
            .json(&json!({"value": hex::encode(value)}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }
    let status = harness.status().await;
    assert_eq!(
        status["key_manifest"]["tools"]["alpha"]["wallet_ed25519"],
        hex::encode([0x31; 32])
    );
    assert_eq!(
        status["key_manifest"]["tools"]["beta"]["wallet_ed25519"],
        hex::encode([0x32; 32])
    );
    assert_eq!(status["last_seq"], 3);

    // Original request bytes, including whitespace, must be the receipt hash.
    let request_body =
        br#"{ "model":"tool-model", "stream":false, "models":["fallback"], "messages":[] }"#;
    let context = [0x45; 32];
    let response = harness.tools[0]
        .post(format!(
            "http://localhost/v1/infer?profile=https://dummy.provider.test/v1&model=canonical&context={}&stream=true",
            hex::encode(context)
        ))
        .header("content-type", "application/json")
        .body(request_body.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let request_id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(hex::decode(&request_id).unwrap().len(), 16);
    let response_body = response.bytes().await.unwrap();
    assert_eq!(response_body.as_ref(), SUCCESS_SSE);

    let response = harness.tools[1]
        .get(format!("http://localhost/v1/receipts/{request_id}"))
        .send()
        .await
        .unwrap();
    assert_error(response, 404, "not_found").await;
    let response = harness.tools[0]
        .get(format!("http://localhost/v1/receipts/{request_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let (payload, receipt) = verify_envelope(
        response.json().await.unwrap(),
        sign,
        b"tee-miner/v1/receipt\0",
    );
    assert_eq!(receipt["v"], 1);
    assert_eq!(receipt["type"], "receipt");
    assert_eq!(receipt["request_id"], request_id);
    assert_eq!(receipt["tool"], "alpha");
    assert_eq!(receipt["context"], hex::encode(context));
    assert_eq!(receipt["profile"], DUMMY);
    assert_eq!(receipt["model"], "canonical");
    assert_eq!(receipt["model_reported"], "provider/model");
    assert_eq!(receipt["upstream_id"], "dummy-generation");
    assert_eq!(receipt["http_status"], 200);
    assert_eq!(receipt["stream"], true);
    assert_eq!(receipt["complete"], true);
    assert_eq!(receipt["certified"], true);
    assert_eq!(receipt["input_tokens"], 12);
    assert_eq!(receipt["output_tokens"], 8);
    assert_eq!(receipt["provenance"], Value::Null);
    assert_eq!(
        receipt["request_sha256"],
        hex::encode(Sha256::digest(request_body))
    );
    assert_eq!(
        receipt["response_sha256"],
        hex::encode(Sha256::digest(&response_body))
    );
    let raw_payload: RawEnvelopeFields = serde_json::from_slice(&payload).unwrap();
    assert_eq!(raw_payload.usage.unwrap().get(), RAW_USAGE);
    assert!(receipt["finished_at"].as_u64().unwrap() >= receipt["started_at"].as_u64().unwrap());
    // Section 10.7: a repeated read gives the same envelope until the seller
    // program deletes the receipt.
    let response = harness.tools[0]
        .get(format!("http://localhost/v1/receipts/{request_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let again = verify_envelope(
        response.json().await.unwrap(),
        sign,
        b"tee-miner/v1/receipt\0",
    );
    assert_eq!(again.0, payload);
    let response = harness.tools[0]
        .delete(format!("http://localhost/v1/receipts/{request_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.json::<Value>().await.unwrap(), json!({}));
    let response = harness.tools[0]
        .get(format!("http://localhost/v1/receipts/{request_id}"))
        .send()
        .await
        .unwrap();
    assert_error(response, 404, "not_found").await;

    // Technical sections 10.8 and 12.3: the receipt carries this request's
    // certificate instead of a cumulative one.
    assert_eq!(receipt["ended_by_seller"], false);
    let certificate = request_certificate(&receipt["certificate"], sign);
    assert_eq!(certificate.context, context);
    assert_eq!(
        certificate.model_hash,
        <[u8; 32]>::from(Sha256::digest(b"canonical"))
    );
    assert_eq!(
        (certificate.status, certificate.input, certificate.output),
        (1, 12, 8)
    );

    let response = harness
        .operator
        .get(harness.operator_url("/v1/purchase-report?profile=https://dummy.provider.test/v1"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let (payload, purchase) = verify_envelope(
        response.json().await.unwrap(),
        sign,
        b"tee-miner/v1/purchase\0",
    );
    assert_eq!(purchase["v"], 1);
    assert_eq!(purchase["type"], "purchase");
    assert_eq!(purchase["profile"], DUMMY);
    assert_eq!(purchase["key_origin"], "operator");
    assert_eq!(purchase["key_id"], "dummy-key-one");
    assert_eq!(purchase["scope"], "key");
    let raw_payload: RawEnvelopeFields = serde_json::from_slice(&payload).unwrap();
    assert_eq!(raw_payload.data.unwrap().get(), RAW_SPEND);
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 1);
    assert!(harness.provider.saw_peer_certificate.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn normative_openrouter_plugin_runs_unchanged_over_test_only_https_dns_and_trust() {
    let harness = Harness::openrouter().await;
    let status = harness.status().await;
    let sign = decode32(status["key_manifest"]["sign"].as_str().unwrap());
    let kem = decode32(status["key_manifest"]["kem"].as_str().unwrap());
    let operator = SigningKey::from_bytes(&[0x17; 32]);
    assert_eq!(
        harness
            .operator
            .put(harness.operator_url("/v1/operator"))
            .json(&owner_binding::signed_operator_request(&operator, &status))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let secret = secret_request(
        &operator,
        sign,
        kem,
        "provider_credential",
        "openrouter",
        1,
        br#"{"management_key":"dummy-management","key_limit_usd":10}"#,
    );
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&secret)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let accepted: Value = response.json().await.unwrap();
    assert_eq!(accepted["key_origin"], "miner");
    assert_eq!(accepted["key_id"], "dummy-issued-key-id");
    let management = harness.provider.management_requests.lock().unwrap().clone();
    assert_eq!(
        management.as_slice(),
        [json!({"name":format!("tee-miner-{}",hex::encode(&sign[..8])),"limit":10})]
    );
    let context = [0xd1; 32];
    let request =
        br#"{ "messages":[], "model":"wrong-model", "models":["fallback"], "stream":false }"#;
    let response = harness.tools[0]
        .post(format!(
            "http://localhost/v1/infer?profile=openrouter&model=canonical&context={}&stream=true",
            hex::encode(context)
        ))
        .header("content-type", "application/json")
        .body(request.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = response.bytes().await.unwrap();
    assert_eq!(bytes.as_ref(), SUCCESS_SSE);
    let receipt = harness.receipt(&id, sign).await;
    assert_eq!(receipt["certified"], true);
    assert_eq!(receipt["profile"], "openrouter");
    assert_eq!(
        receipt["request_sha256"],
        hex::encode(Sha256::digest(request))
    );
    // Technical sections 10.8 and 12.3, OpenRouter plugin canon section 6: absent cache details sign as zero.
    let certificate = request_certificate(&receipt["certificate"], sign);
    assert_eq!(certificate.context, context);
    assert_eq!(
        certificate.model_hash,
        <[u8; 32]>::from(Sha256::digest(b"canonical"))
    );
    assert_eq!(
        (
            certificate.status,
            certificate.input,
            certificate.output,
            certificate.cached
        ),
        (1, 12, 8, 0)
    );
    let report: Value = harness
        .operator
        .get(harness.operator_url("/v1/purchase-report?profile=openrouter"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let (payload, report) = verify_envelope(report, sign, b"tee-miner/v1/purchase\0");
    assert_eq!(report["key_origin"], "miner");
    assert_eq!(report["scope"], "key");
    assert_eq!(report["key_id"], "dummy-issued-key-id");
    assert_eq!(
        serde_json::from_slice::<RawEnvelopeFields>(&payload)
            .unwrap()
            .data
            .unwrap()
            .get(),
        RAW_SPEND
    );
    assert_eq!(
        harness.provider.authorizations.lock().unwrap().as_slice(),
        ["Bearer sk-or-dummy-working-key"]
    );
    let status_text = harness.status().await.to_string();
    assert!(!status_text.contains("dummy-management"));
    assert!(!status_text.contains("sk-or-dummy-working-key"));
}

/// T §16 item 1 and T §10.4: no method returns a secret, and `tool_data` reaches only its own
/// seller program. The headers and the body of every operator and seller program response of a
/// full run, errors included, are searched for the management key, the working key, the miner's
/// private keys and each `tool_data` plaintext: in their bytes, in hex, in each JSON string decoded
/// from hex or base64 and in each JSON array of numbers read as bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_response_of_a_full_run_carries_a_secret() {
    async fn record(
        responses: &mut Vec<(&'static str, Vec<u8>)>,
        label: &'static str,
        status: u16,
        request: reqwest::RequestBuilder,
    ) -> Vec<u8> {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), status, "{label}");
        responses.push((label, head(&response)));
        let body = response.bytes().await.unwrap().to_vec();
        responses.push((label, body.clone()));
        body
    }
    // The response headers, one `name: value` line each.
    fn head(response: &reqwest::Response) -> Vec<u8> {
        let mut head = Vec::new();
        for (name, value) in response.headers() {
            head.extend_from_slice(name.as_str().as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(value.as_bytes());
            head.push(b'\n');
        }
        head
    }
    // The bytes and, when they are JSON, every string in them that decodes from hex or base64 and
    // every array of numbers that is a byte string, down to the last level.
    fn views(bytes: Vec<u8>, out: &mut Vec<Vec<u8>>) {
        if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
            strings(&value, out);
        }
        out.push(bytes);
    }
    fn strings(value: &Value, out: &mut Vec<Vec<u8>>) {
        match value {
            Value::String(text) => {
                for bytes in [hex::decode(text).ok(), BASE64.decode(text).ok()]
                    .into_iter()
                    .flatten()
                {
                    views(bytes, out);
                }
            }
            Value::Array(items) => {
                let bytes = items
                    .iter()
                    .map(|item| item.as_u64().and_then(|n| u8::try_from(n).ok()))
                    .collect::<Option<Vec<u8>>>();
                if let Some(bytes) = bytes {
                    views(bytes, out);
                }
                items.iter().for_each(|item| strings(item, out))
            }
            Value::Object(fields) => fields.values().for_each(|item| strings(item, out)),
            _ => {}
        }
    }
    let harness = Harness::openrouter().await;
    let mut responses = Vec::new();
    let r = &mut responses;
    let (op, alpha, beta) = (&harness.operator, &harness.tools[0], &harness.tools[1]);
    let url = |path: &str| harness.operator_url(path);
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let status: Value =
        serde_json::from_slice(&record(r, "status", 200, op.get(url("/v1/status"))).await).unwrap();
    let sign = decode32(status["key_manifest"]["sign"].as_str().unwrap());
    let kem = decode32(status["key_manifest"]["kem"].as_str().unwrap());
    let binding = owner_binding::signed_operator_request(&owner, &status);
    record(
        r,
        "binding",
        200,
        op.put(url("/v1/operator")).json(&binding),
    )
    .await;
    let other =
        owner_binding::signed_operator_request(&SigningKey::from_bytes(&[0x18; 32]), &status);
    record(
        r,
        "second binding",
        409,
        op.put(url("/v1/operator")).json(&other),
    )
    .await;
    let nonce = json!({"nonce":"21".repeat(32)});
    record(r, "attest", 200, op.post(url("/v1/attest")).json(&nonce)).await;
    let config = serde_json::to_vec(
        &json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
        "models":{"canonical":{"https://openrouter.ai/api/v1":{"prices":[1,1,1],"deals":1}}}}),
    )
    .unwrap();
    let credential = br#"{"management_key":"dummy-management"}"#;
    for (seq, kind, target, plaintext) in [
        (
            1,
            "provider_credential",
            "openrouter",
            credential.as_slice(),
        ),
        (
            2,
            "tool_data",
            "alpha/wallet",
            b"wallet-alpha-plaintext".as_slice(),
        ),
        (
            3,
            "tool_data",
            "beta/wallet",
            b"wallet-beta-plaintext".as_slice(),
        ),
        (4, "tool_data", "alpha/config", config.as_slice()),
    ] {
        let secret = secret_request(&owner, sign, kem, kind, target, seq, plaintext);
        record(r, "secret", 200, op.post(url("/v1/secrets")).json(&secret)).await;
    }
    let forged = secret_request(
        &SigningKey::from_bytes(&[0x18; 32]),
        sign,
        kem,
        "tool_data",
        "alpha/other",
        5,
        b"wallet-alpha-plaintext",
    );
    record(
        r,
        "forged secret",
        401,
        op.post(url("/v1/secrets")).json(&forged),
    )
    .await;
    let tool = |path: &str| format!("http://localhost{path}");
    record(r, "tool status", 200, alpha.get(tool("/v1/status"))).await;
    record(
        r,
        "tool attest",
        200,
        alpha.post(tool("/v1/attest")).json(&nonce),
    )
    .await;
    let report = "/v1/purchase-report?profile=openrouter";
    record(r, "tool purchase report", 200, alpha.get(tool(report))).await;
    let key = json!({"value":"33".repeat(32)});
    record(
        r,
        "tool key",
        200,
        alpha.put(tool("/v1/tool/keys/wallet_ed25519")).json(&key),
    )
    .await;
    record(
        r,
        "state put",
        200,
        alpha.put(tool("/v1/tool/state")).body("state"),
    )
    .await;
    record(r, "state get", 200, alpha.get(tool("/v1/tool/state"))).await;
    let offer = json!({"book":"44".repeat(64),"wallet_pubkey":"55".repeat(32),"prices":[3,1,5],
        "provider":"openrouter","context_length":8192});
    // T §10.10: only the market seller's exclusive socket gets an offer signature.
    record(r, "offer", 404, alpha.post(tool("/v1/offer")).json(&offer)).await;
    // The X25519 base point as the buyer's key.
    let handover =
        json!({"stream":"66".repeat(64),"buyer_box_pubkey":format!("09{}", "00".repeat(31))});
    record(
        r,
        "handover",
        200,
        alpha.post(tool("/v1/handover")).json(&handover),
    )
    .await;
    record(
        r,
        "missing data",
        404,
        alpha.get(tool("/v1/tool/data/missing")),
    )
    .await;
    let own = record(
        r,
        "alpha wallet",
        200,
        alpha.get(tool("/v1/tool/data/wallet")),
    )
    .await;
    assert_eq!(own, b"wallet-alpha-plaintext");
    record(
        r,
        "alpha config",
        200,
        alpha.get(tool("/v1/tool/data/config")),
    )
    .await;
    let own = record(
        r,
        "beta wallet",
        200,
        beta.get(tool("/v1/tool/data/wallet")),
    )
    .await;
    assert_eq!(own, b"wallet-beta-plaintext");
    let infer = format!(
        "/v1/infer?profile=openrouter&model=canonical&context={}&stream=true",
        hex::encode([0xd2; 32])
    );
    let body =
        br#"{ "messages":[], "model":"wrong-model", "models":["fallback"], "stream":false }"#;
    let response = alpha
        .post(tool(&infer))
        .header("content-type", "application/json")
        .body(body.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    r.push(("infer", head(&response)));
    r.push(("infer", response.bytes().await.unwrap().to_vec()));
    record(
        r,
        "receipt",
        200,
        alpha.get(tool(&format!("/v1/receipts/{id}"))),
    )
    .await;
    record(r, "purchase report", 200, op.get(url(report))).await;
    record(r, "status after the run", 200, op.get(url("/v1/status"))).await;

    let [sign_key, kem_key] = harness.miner.keys.private_bytes_for_test();
    let secrets = [
        ("management key", b"dummy-management".to_vec()),
        ("working key", b"sk-or-dummy-working-key".to_vec()),
        ("sign key", sign_key),
        ("kem key", kem_key),
        (
            "TLS key",
            harness.miner.tls_identity.private_bytes_for_test(),
        ),
        ("alpha wallet", b"wallet-alpha-plaintext".to_vec()),
        ("beta wallet", b"wallet-beta-plaintext".to_vec()),
        ("alpha config", b"seller.example:8701".to_vec()),
    ];
    assert_eq!(
        harness.provider.authorizations.lock().unwrap().as_slice(),
        ["Bearer sk-or-dummy-working-key"]
    );
    for (label, body) in &responses {
        let mut all = Vec::new();
        views(body.clone(), &mut all);
        for (name, secret) in &secrets {
            // Each seller program reads its own `tool_data` (T §10.4).
            if label == name {
                continue;
            }
            for view in &all {
                for form in [secret.clone(), hex::encode(secret).into_bytes()] {
                    assert!(
                        !view
                            .windows(form.len())
                            .any(|window| window == form.as_slice()),
                        "the {label} response carries the {name}"
                    );
                }
            }
        }
    }
}
