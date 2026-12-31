//! Negative API and asynchronous behavior required by technical specification §18.
use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secrets_are_instance_bound_strictly_signed_and_monotonic_on_success_only() {
    let harness = Harness::start().await;
    let status = harness.status().await;
    let sign = decode32(status["key_manifest"]["sign"].as_str().unwrap());
    let kem = decode32(status["key_manifest"]["kem"].as_str().unwrap());
    let operator = SigningKey::from_bytes(&[0x17; 32]);
    let secret = secret_request(
        &operator,
        sign,
        kem,
        "provider_credential",
        DUMMY,
        1,
        br#"{"token":"dummy-key-one"}"#,
    );
    assert_error(
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap(),
        409,
        "no_operator",
    )
    .await;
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
    let mut bad_signature = secret.clone();
    bad_signature["sig"] = json!(hex::encode([0u8; 64]));
    assert_error(
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&bad_signature)
            .send()
            .await
            .unwrap(),
        401,
        "bad_signature",
    )
    .await;
    let (_, other_kem) = X25519HkdfSha256::gen_keypair(&mut rand_core::OsRng);
    let wrong_kem = secret_request(
        &operator,
        sign,
        other_kem.to_bytes().as_slice().try_into().unwrap(),
        "provider_credential",
        DUMMY,
        1,
        br#"{"token":"dummy-key-one"}"#,
    );
    assert_error(
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&wrong_kem)
            .send()
            .await
            .unwrap(),
        400,
        "bad_secret",
    )
    .await;
    let other_instance = secret_request(
        &operator,
        [0x99; 32],
        kem,
        "provider_credential",
        DUMMY,
        1,
        br#"{"token":"dummy-key-one"}"#,
    );
    assert_error(
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&other_instance)
            .send()
            .await
            .unwrap(),
        401,
        "bad_signature",
    )
    .await;
    let rejected = secret_request(
        &operator,
        sign,
        kem,
        "provider_credential",
        DUMMY,
        1,
        br#"{"token":"reject"}"#,
    );
    assert_error(
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&rejected)
            .send()
            .await
            .unwrap(),
        400,
        "bad_secret",
    )
    .await;
    assert_eq!(harness.status().await["last_seq"], 0);
    assert_eq!(
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_error(
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap(),
        409,
        "stale_seq",
    )
    .await;
    let tool_data = secret_request(&operator, sign, kem, "tool_data", "alpha/wallet", 2, b"one");
    assert_eq!(
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&tool_data)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(harness.status().await["last_seq"], 2);
    assert_error(
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap(),
        409,
        "stale_seq",
    )
    .await;
    let replaced = secret_request(&operator, sign, kem, "tool_data", "alpha/wallet", 3, b"two");
    assert_eq!(
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&replaced)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let response = harness.tools[0]
        .get("http://localhost/v1/tool/data/wallet")
        .send()
        .await
        .unwrap();
    assert_eq!(response.headers()["miner-seq"], "3");
    assert_eq!(response.bytes().await.unwrap(), "two");
    assert_error(
        harness.tools[1]
            .get("http://localhost/v1/tool/data/wallet")
            .send()
            .await
            .unwrap(),
        404,
        "not_found",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tool_data_read_with_miner_seq_waits_for_a_greater_sequence() {
    // Technical section 10.4: no timer; the read ends on the data change.
    let harness = Harness::start().await;
    let (operator, sign, kem) = harness.discover().await;
    let read = |seen: &str| {
        harness
            .seller
            .get("http://localhost/v1/tool/data/config")
            .header("miner-seq", seen)
            .send()
    };
    assert_error(
        harness
            .seller
            .get("http://localhost/v1/tool/data/config")
            .header("miner-seq", "x")
            .send()
            .await
            .unwrap(),
        400,
        "malformed",
    )
    .await;
    let put = |seq, bytes: &[u8]| {
        let request = secret_request(
            &operator,
            sign,
            kem,
            "tool_data",
            "seller/config",
            seq,
            bytes,
        );
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&request)
            .send()
    };
    let config = |port: u16| {
        serde_json::to_vec(&json!({
            "address":format!("seller.example:{port}"),"cache_key":"41".repeat(32),
            "models":{"canonical":{DUMMY:{"prices":[1,1,1],"deals":1}}}
        }))
        .unwrap()
    };
    let (one, two) = (config(8701), config(8702));
    let get = |client: &reqwest::Client, name: &str| {
        client
            .get(format!("http://localhost/v1/tool/data/{name}"))
            .send()
    };
    assert_error(
        get(&harness.seller, "config").await.unwrap(),
        404,
        "not_found",
    )
    .await;
    // The first data ends the wait of a read that has seen none.
    let tool = harness.seller.clone();
    let first = tokio::spawn(async move {
        tool.get("http://localhost/v1/tool/data/config")
            .header("miner-seq", "0")
            .send()
            .await
            .unwrap()
    });
    // The test's own observation window; the miner has no time of its own.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!first.is_finished());
    assert_eq!(put(3, &one).await.unwrap().status(), 200);
    let first = first.await.unwrap();
    assert_eq!(first.headers()["miner-seq"], "3");
    assert_eq!(first.bytes().await.unwrap().as_ref(), one.as_slice());
    let saved = get(&harness.seller, "config").await.unwrap();
    assert_eq!(saved.status(), 200);
    assert_eq!(saved.headers()["content-type"], "application/octet-stream");
    assert_eq!(saved.headers()["miner-seq"], "3");
    assert_eq!(saved.bytes().await.unwrap().as_ref(), one.as_slice());
    assert_error(
        get(&harness.seller, "none").await.unwrap(),
        404,
        "not_found",
    )
    .await;
    assert_error(
        get(&harness.tools[0], "config").await.unwrap(),
        404,
        "not_found",
    )
    .await;
    // A read that has seen sequence 3 waits for a greater one.
    let tool = harness.seller.clone();
    let second = tokio::spawn(async move {
        tool.get("http://localhost/v1/tool/data/config")
            .header("miner-seq", "3")
            .send()
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!second.is_finished());
    assert_eq!(put(4, &two).await.unwrap().status(), 200);
    let second = second.await.unwrap();
    assert_eq!(second.headers()["miner-seq"], "4");
    assert_eq!(second.bytes().await.unwrap().as_ref(), two.as_slice());
    let at_once = read("2").await.unwrap();
    assert_eq!(at_once.headers()["miner-seq"], "4");
    assert_eq!(at_once.bytes().await.unwrap().as_ref(), two.as_slice());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uncertified_responses_carry_failure_certificates_without_tokens() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    for (index, scenario) in [
        "no_done",
        "error_event",
        "wrong_model",
        "missing_usage",
        "bad_json",
        "non200",
    ]
    .into_iter()
    .enumerate()
    {
        let context = [index as u8 + 1; 32];
        let response = harness.infer(scenario, context).await;
        assert_eq!(
            response.status().as_u16(),
            if scenario == "non200" { 503 } else { 200 }
        );
        let id = response.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = response.bytes().await.unwrap();
        let receipt = harness.receipt(&id, sign).await;
        assert_eq!(receipt["complete"], true, "{scenario}");
        assert_eq!(receipt["certified"], false, "{scenario}");
        assert_eq!(
            receipt["response_sha256"],
            hex::encode(Sha256::digest(&bytes))
        );
        // Technical section 10.6, step 13 and section 12.3: a refusal certificate
        // with zero tokens instead of an invoice.
        let certificate = request_certificate(&receipt["certificate"], sign);
        assert!(matches!(certificate.status, 4 | 5), "{scenario}");
        assert_eq!(certificate.context, context);
        assert_eq!(
            (certificate.input, certificate.output, certificate.cached),
            (0, 0, 0)
        );
    }
    // Each token count must stay below 2^32 (step 13). The same context is
    // certified again by the next valid response: the miner does not
    // deduplicate contexts (section 12.3).
    let context = [0x7a; 32];
    let response = harness.infer("overflow", context).await;
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    response.bytes().await.unwrap();
    let receipt = harness.receipt(&id, sign).await;
    assert_eq!(receipt["certified"], false);
    assert!(matches!(
        request_certificate(&receipt["certificate"], sign).status,
        4 | 5
    ));
    let response = harness.infer("success", context).await;
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    response.bytes().await.unwrap();
    let receipt = harness.receipt(&id, sign).await;
    assert_eq!(receipt["certified"], true);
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
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malicious_plugin_requests_fail_closed_before_network_io() {
    let harness = Harness::start().await;
    harness.activate().await;
    for scenario in [
        "invalid_origin",
        "invalid_subdomain",
        "relative",
        "res",
        "a.b",
        "A",
        "-a",
        "a-",
        "empty_label",
        "long_label",
        "own_host",
        "own_length",
        "own_agent",
        "own_encoding",
        "network_path",
    ] {
        assert_error(harness.infer(scenario, [0x55; 32]).await, 500, "internal").await;
    }
    assert!(harness.provider.signed_wire.lock().unwrap().is_empty());
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_utf8_path_parameters_use_json_error_envelopes() {
    let harness = Harness::start().await;
    for path in ["/v1/tool/data/%FF", "/v1/receipts/%FF"] {
        assert_error(
            harness.tools[0]
                .get(format!("http://localhost{path}"))
                .send()
                .await
                .unwrap(),
            400,
            "malformed",
        )
        .await;
    }
    assert_error(
        harness.tools[0]
            .put("http://localhost/v1/tool/keys/%FF")
            .json(&json!({"value": hex::encode([0x42; 32])}))
            .send()
            .await
            .unwrap(),
        400,
        "malformed",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_rejects_unknown_fields_bad_models_nonobjects_and_oversized_bodies() {
    let harness = Harness::start().await;
    assert_error(
        harness
            .operator
            .get(harness.operator_url("/v1/status"))
            .body(vec![b' '; 64 * 1024 + 1])
            .send()
            .await
            .unwrap(),
        413,
        "too_large",
    )
    .await;
    let operator = SigningKey::from_bytes(&[0x17; 32]);
    let mut unknown_field =
        owner_binding::signed_operator_request(&operator, &harness.status().await);
    unknown_field["unexpected"] = json!(true);
    assert_error(
        harness
            .operator
            .put(harness.operator_url("/v1/operator"))
            .json(&unknown_field)
            .send()
            .await
            .unwrap(),
        400,
        "malformed",
    )
    .await;
    assert_error(
        harness
            .operator
            .post(harness.operator_url("/v1/attest"))
            .header("content-type", "application/json")
            .body(vec![b' '; 65_537])
            .send()
            .await
            .unwrap(),
        413,
        "too_large",
    )
    .await;
    assert_error(
        harness.infer("success", [0x51; 32]).await,
        409,
        "no_operator",
    )
    .await;
    let (_, sign, _) = harness.activate().await;
    let base = format!(
        "http://localhost/v1/infer?profile=https://dummy.provider.test/v1&model=canonical&context={}",
        hex::encode([0x51; 32])
    );
    // Technical section 10.6: refusals of step 1 carry no certificate.
    infer_refusal(
        harness.tools[0]
            .post(&base)
            .json(&json!([]))
            .send()
            .await
            .unwrap(),
        400,
        "malformed",
    )
    .await;
    infer_refusal(
        harness.tools[0]
            .post(base.replace("model=canonical", "model=absent"))
            .json(&json!({}))
            .send()
            .await
            .unwrap(),
        422,
        "model_not_enabled",
    )
    .await;
    for (url, status, code) in [
        (
            base.replace("profile=https://dummy.provider.test/v1", "profile=absent"),
            404,
            "not_found",
        ),
        (
            base.replace(&hex::encode([0x51; 32]), "51"),
            400,
            "malformed",
        ),
    ] {
        let response = harness.tools[0]
            .post(url)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        infer_refusal(response, status, code).await;
    }
    // Technical section 11.2: a prepare refusal carries a status 4 certificate.
    let certificate = infer_failure(
        harness.infer("reject", [0x51; 32]).await,
        422,
        "rejected_by_plugin",
    )
    .await;
    let certificate = request_certificate(&certificate, sign);
    assert_eq!((certificate.status, certificate.context), (4, [0x51; 32]));
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_slots_bound_concurrency_and_release_after_completion() {
    let harness = Harness::with_limit(2).await;
    let (_, sign, _) = harness.activate().await;
    let first = harness.infer("hold", [0x61; 32]).await;
    let second = harness.infer("hold", [0x62; 32]).await;
    assert_eq!(first.status(), 200);
    assert_eq!(second.status(), 200);
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 2);
    let body = br#"{ "scenario":"success", "messages":[] }"#;
    let response = harness.tools[0]
        .post(format!(
            "http://localhost/v1/infer?profile={DUMMY}&model=canonical&context={}&stream=true",
            "63".repeat(32)
        ))
        .header("content-type", "application/json")
        .body(body.as_slice())
        .send()
        .await
        .unwrap();
    let busy_id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let certificate = infer_failure(response, 429, "busy").await;
    let receipt = harness.receipt(&busy_id, sign).await;
    assert_eq!(receipt["request_sha256"], hex::encode(Sha256::digest(body)));
    assert_eq!(receipt["certificate"], certificate);
    let certificate = request_certificate(&certificate, sign);
    assert_eq!((certificate.status, certificate.context), (3, [0x63; 32]));
    harness.provider.release.add_permits(2);
    for response in [first, second] {
        let id = response.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        response.bytes().await.unwrap();
        assert_eq!(harness.receipt(&id, sign).await["certified"], true);
    }
    harness.wait_busy(DUMMY, 0).await;
    let response = harness.infer("success", [0x63; 32]).await;
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tool_cancellation_drains_provider_and_certifies_incomplete_delivery() {
    let harness = Harness::with_limit(1).await;
    let (_, sign, _) = harness.activate().await;
    let mut response = harness.infer("cancel", [0x71; 32]).await;
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(response.chunk().await.unwrap().is_some());
    drop(response);
    // Allow the disconnect to reach the HTTP server, then finish this same
    // request. Technical section 10.6, steps 9 and 13: the provider response is
    // read to its end and invoiced; incomplete delivery is no condition.
    tokio::time::sleep(Duration::from_millis(50)).await;
    harness.provider.release.add_permits(1);
    let receipt = harness.receipt(&id, sign).await;
    assert_eq!(receipt["complete"], false);
    assert_eq!(receipt["certified"], true);
    assert_eq!(request_certificate(&receipt["certificate"], sign).status, 1);
    assert_eq!(harness.provider.cancelled.load(Ordering::SeqCst), 0);
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 1);
    let response = harness.infer("success", [0x72; 32]).await;
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
}

/// Technical section 10.6, steps 9 and 14, and section 18, item 13: a seller that
/// disconnects while `prepare` runs, before any response head, cancels
/// nothing. The request still reaches the provider, is read to its end and
/// frees the only slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tool_disconnect_during_prepare_drains_provider_and_frees_the_only_slot() {
    let harness = Harness::with_limit(1).await;
    let (_, sign, _) = harness.activate().await;
    let request = harness.infer("hold_prepare", [0x73; 32]);
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::select! {
            _ = request => panic!("no response head before prepare returns"),
            () = harness.provider.preparing.notified() => {}
        }
    })
    .await
    .expect("prepare starts");
    // The request is dropped. Allow the disconnect to reach the HTTP server
    // before `prepare` returns.
    tokio::time::sleep(Duration::from_millis(50)).await;
    harness.provider.prepare_release.add_permits(1);
    tokio::time::timeout(Duration::from_secs(30), harness.provider.started.notified())
        .await
        .expect("the request reaches the provider");
    // A core that cancelled on the disconnect would close the provider
    // connection after the response head, before this release.
    tokio::time::sleep(Duration::from_millis(50)).await;
    harness.provider.release.add_permits(1);
    harness.wait_busy(DUMMY, 0).await;
    assert_eq!(harness.provider.cancelled.load(Ordering::SeqCst), 0);
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        harness.status().await["profiles"][DUMMY]["slots"]["busy"],
        0,
        "the only slot is free again"
    );
    let response = harness.infer("success", [0x74; 32]).await;
    assert_eq!(response.status(), 200);
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    response.bytes().await.unwrap();
    let receipt = harness.receipt(&id, sign).await;
    assert_eq!(request_certificate(&receipt["certificate"], sign).status, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn post_body_network_parser_sees_tls_certificate_without_delaying_body() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    let response = harness.infer("after_body", [0x81; 32]).await;
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = tokio::time::timeout(Duration::from_secs(2), response.bytes())
        .await
        .expect("tool body must finish before parser's post-body proof request")
        .unwrap();
    assert_eq!(bytes.as_ref(), SUCCESS_SSE);
    tokio::time::timeout(
        Duration::from_secs(2),
        harness.provider.proof_started.notified(),
    )
    .await
    .unwrap();
    // Section 10.7: the receipt request waits for the end of the request, also past 10 s.
    let receipt = harness.receipt(&id, sign);
    tokio::pin!(receipt);
    tokio::select! {
        _ = &mut receipt => panic!("a receipt before the parser's request ended"),
        _ = tokio::time::sleep(Duration::from_secs(11)) => {}
    }
    harness.provider.proof_release.add_permits(1);
    let receipt = tokio::time::timeout(Duration::from_secs(10), receipt)
        .await
        .unwrap();
    assert_eq!(receipt["complete"], true);
    assert_eq!(receipt["certified"], true);
    assert!(harness.provider.saw_peer_certificate.load(Ordering::SeqCst));
}

/// Section 10.7: a probe receipt, which has no seller program, is kept until the next probe of its
/// model ends and read by every seller program, again and again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_receipt_is_kept() {
    let harness = Harness::start().await;
    harness.activate().await;
    let probe = harness.status().await["profiles"][DUMMY]["probe"]["canonical"]["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for tool in harness.tools.iter().chain(&harness.tools) {
        let response = tool
            .get(format!("http://localhost/v1/receipts/{probe}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }
}

/// Section 10.7: a receipt is kept until its seller program deletes it. A repeated read, also after
/// an answer that the seller program lost or read only in part, gives the same envelope; another
/// seller program deletes nothing, and a probe receipt is not deleted this way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_is_kept_until_its_seller_program_deletes_it() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    let response = harness.infer("success", [0x5c; 32]).await;
    assert_eq!(response.status(), 200);
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    response.bytes().await.unwrap();
    let url = format!("http://localhost/v1/receipts/{id}");
    let (alpha, receipt_url) = (&harness.tools[0], &url);
    let lookup = format!(
        "http://localhost/v1/receipts/by-context/{}",
        hex::encode([0x5c; 32])
    );
    let recovered: Value = alpha
        .get(&lookup)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(recovered, json!({"request_id":id}));
    assert_error(
        harness.tools[1].get(&lookup).send().await.unwrap(),
        404,
        "not_found",
    )
    .await;
    let read = move || async move {
        let response = alpha.get(receipt_url).send().await.unwrap();
        assert_eq!(response.status(), 200);
        verify_envelope(
            response.json().await.unwrap(),
            sign,
            b"tee-miner/v1/receipt\0",
        )
        .0
    };
    // An answer read only in part: the seller program takes the status line and goes away.
    let socket = format!(
        "/proc/self/fd/{}/alpha.sock",
        harness._socket_directory.as_raw_fd()
    );
    let mut partial = tokio::net::UnixStream::connect(&socket).await.unwrap();
    partial
        .write_all(format!("GET /v1/receipts/{id} HTTP/1.1\r\nhost: localhost\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut status_line = [0; 12];
    partial.read_exact(&mut status_line).await.unwrap();
    assert_eq!(&status_line, b"HTTP/1.1 200");
    drop(partial);
    let first = read().await;
    // An answer that arrived and was lost before its body was read.
    let lost = harness.tools[0].get(&url).send().await.unwrap();
    assert_eq!(lost.status(), 200);
    drop(lost);
    assert_eq!(read().await, first);
    let delete = |tool: usize, id: String| {
        harness.tools[tool]
            .delete(format!("http://localhost/v1/receipts/{id}"))
            .send()
    };
    assert_error(delete(1, id.clone()).await.unwrap(), 404, "not_found").await;
    assert_eq!(read().await, first);
    let response = delete(0, id.clone()).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.json::<Value>().await.unwrap(), json!({}));
    assert_error(alpha.get(&lookup).send().await.unwrap(), 404, "not_found").await;
    assert_error(
        harness.tools[0].get(&url).send().await.unwrap(),
        404,
        "not_found",
    )
    .await;
    assert_error(delete(0, id).await.unwrap(), 404, "not_found").await;
    let probe = harness.status().await["profiles"][DUMMY]["probe"]["canonical"]["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_error(delete(0, probe.clone()).await.unwrap(), 404, "not_found").await;
    let response = harness.tools[0]
        .get(format!("http://localhost/v1/receipts/{probe}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
}

/// Section 10.7: any configured tool may GET a retained probe receipt, and every tool DELETE of a
/// probe receipt returns 404; the receipt stays readable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_tool_delete_of_a_probe_receipt_is_404_and_every_tool_reads_it() {
    let harness = Harness::start().await;
    harness.activate().await;
    let response = harness.infer("success", [0x5d; 32]).await;
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
    let probe = harness.status().await["profiles"][DUMMY]["probe"]["canonical"]["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let url = format!("http://localhost/v1/receipts/{probe}");
    for tool in &harness.tools {
        assert_error(tool.delete(&url).send().await.unwrap(), 404, "not_found").await;
    }
    for tool in &harness.tools {
        assert_eq!(tool.get(&url).send().await.unwrap().status(), 200);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaced_session_applies_to_new_requests_and_old_request_finishes() {
    let harness = Harness::with_limit(2).await;
    let (operator, sign, kem) = harness.activate().await;
    let first = harness.infer("hold", [0x91; 32]).await;
    let old_id = first.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let replacement = secret_request(
        &operator,
        sign,
        kem,
        "provider_credential",
        DUMMY,
        3,
        br#"{"token":"dummy-key-two"}"#,
    );
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&replacement)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    harness.qualify_profile(DUMMY, 2).await;
    // The held first request keeps its slot; the probe must release its own.
    harness.wait_busy(DUMMY, 1).await;
    assert_eq!(
        harness.status().await["profiles"][DUMMY]["key_id"],
        "dummy-key-two"
    );
    let second = harness.infer("success", [0x92; 32]).await;
    let new_id = second.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    second.bytes().await.unwrap();
    assert_eq!(harness.receipt(&new_id, sign).await["certified"], true);
    harness.provider.release.add_permits(1);
    first.bytes().await.unwrap();
    assert_eq!(harness.receipt(&old_id, sign).await["certified"], true);
    assert_eq!(
        harness.provider.authorizations.lock().unwrap().as_slice(),
        ["Bearer dummy-key-one", "Bearer dummy-key-two"]
    );
}

/// Technical sections 11.2 and 10.6, step 4: before provider work the core fixes the operation identity
/// `SHA256("tee-miner/v2/operation" || NUL || sign || request_id)` and the
/// profile session of the request time, and `prepare` receives both; a
/// replaced session applies only to later requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prepare_receives_the_operation_identity_fixed_at_request_time() {
    let harness = Harness::start().await;
    let (operator, sign, kem) = harness.activate().await;
    // Isolation from the preceding probe: the next two calls are the same user request.
    harness.provider.operations.lock().unwrap().clear();
    harness.provider.requests.lock().unwrap().clear();
    let repeat = harness.infer("operation_pair", [0x93; 32]).await;
    let repeat_id = repeat.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    repeat.bytes().await.unwrap();
    let first = harness.infer("operation_pair", [0x93; 32]).await;
    assert_eq!(first.status(), 200);
    let first_id = first.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    first.bytes().await.unwrap();
    let replacement = secret_request(
        &operator,
        sign,
        kem,
        "provider_credential",
        DUMMY,
        3,
        br#"{"token":"dummy-key-two"}"#,
    );
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&replacement)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    harness.qualify_profile(DUMMY, 2).await;
    let second = harness.infer("success", [0x94; 32]).await;
    assert_eq!(second.status(), 200);
    let second_id = second.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    second.bytes().await.unwrap();
    let operations = harness.provider.operations.lock().unwrap().clone();
    assert_ne!(repeat_id, first_id);
    for (id, key_id) in [
        (repeat_id, "dummy-key-one"),
        (first_id, "dummy-key-one"),
        (second_id, "dummy-key-two"),
    ] {
        let mut preimage = b"tee-miner/v2/operation\0".to_vec();
        preimage.extend_from_slice(&sign);
        preimage.extend_from_slice(&hex::decode(&id).unwrap());
        let operation_id: [u8; 32] = Sha256::digest(&preimage).into();
        let sessions: Vec<&SessionRef> = operations
            .iter()
            .filter(|(candidate, _)| *candidate == operation_id)
            .map(|(_, session)| session)
            .collect();
        let expected = SessionRef {
            key_origin: KeyOrigin::Operator,
            key_id: Some(key_id.to_owned()),
        };
        assert_eq!(sessions, [&expected], "{id}");
    }
}

/// Technical section 18, item 13: the operation identity is immutable under
/// concurrency and session replacement. Two requests running at the same
/// time keep their own identities and the session of their request time
/// while the session is replaced, and a later request gets the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_keep_their_operation_identity_across_session_replacement() {
    let harness = Harness::with_limit(3).await;
    let (operator, sign, kem) = harness.activate().await;
    let first = harness.infer("hold", [0x95; 32]).await;
    let second = harness.infer("hold", [0x96; 32]).await;
    let id = |response: &reqwest::Response| {
        response.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned()
    };
    let (first_id, second_id) = (id(&first), id(&second));
    assert_ne!(first_id, second_id);
    let replacement = secret_request(
        &operator,
        sign,
        kem,
        "provider_credential",
        DUMMY,
        3,
        br#"{"token":"dummy-key-two"}"#,
    );
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&replacement)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    harness.qualify_profile(DUMMY, 2).await;
    harness.wait_busy(DUMMY, 2).await;
    let third = harness.infer("success", [0x97; 32]).await;
    let third_id = id(&third);
    third.bytes().await.unwrap();
    harness.provider.release.add_permits(2);
    first.bytes().await.unwrap();
    second.bytes().await.unwrap();
    let operations = harness.provider.operations.lock().unwrap().clone();
    for (id, key_id) in [
        (first_id, "dummy-key-one"),
        (second_id, "dummy-key-one"),
        (third_id, "dummy-key-two"),
    ] {
        let mut preimage = b"tee-miner/v2/operation\0".to_vec();
        preimage.extend_from_slice(&sign);
        preimage.extend_from_slice(&hex::decode(&id).unwrap());
        let operation_id: [u8; 32] = Sha256::digest(&preimage).into();
        let sessions: Vec<&SessionRef> = operations
            .iter()
            .filter(|(candidate, _)| *candidate == operation_id)
            .map(|(_, session)| session)
            .collect();
        let expected = SessionRef {
            key_origin: KeyOrigin::Operator,
            key_id: Some(key_id.to_owned()),
        };
        assert_eq!(sessions, [&expected], "{id}");
        assert_eq!(harness.receipt(&id, sign).await["certified"], true, "{id}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decoder_failure_is_incomplete_and_does_not_certify() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    for scenario in ["decoder_error", "decoder_finish_error"] {
        let response = harness.infer(scenario, [0xa1; 32]).await;
        let id = response.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        let _ = response.bytes().await;
        let receipt = harness.receipt(&id, sign).await;
        assert_eq!(receipt["complete"], false);
        assert_eq!(receipt["certified"], false);
    }
}

/// Section 10.6, step 7: a response head that the decoder refuses is a
/// provider error with the refusal certificate, and no provider byte follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_that_the_decoder_refuses_forwards_nothing() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    let response = harness.infer("decoder_head_error", [0xa3; 32]).await;
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let refusal = infer_failure(response, 502, "provider_error").await;
    let certificate = request_certificate(&refusal, sign);
    assert_eq!((certificate.status, certificate.code), (4, 502));
    let receipt = harness.receipt(&id, sign).await;
    assert_eq!(receipt["http_status"], 200);
    assert_eq!(receipt["certified"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decoder_output_is_delivered_hashed_and_parsed_instead_of_wire_bytes() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    let response = harness.infer("decode", [0xa2; 32]).await;
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        response.headers()["content-type"],
        "text/event-stream; charset=utf-8"
    );
    assert_eq!(
        response.headers()["content-type"],
        "text/event-stream; charset=utf-8"
    );
    assert_eq!(harness.provider.decoder_heads.lock().unwrap().len(), 1);
    let decoded = response.bytes().await.unwrap();
    assert_eq!(decoded.as_ref(), SUCCESS_SSE);
    let receipt = harness.receipt(&id, sign).await;
    assert_eq!(receipt["complete"], true);
    assert_eq!(receipt["certified"], true);
    assert_eq!(
        receipt["response_sha256"],
        hex::encode(Sha256::digest(SUCCESS_SSE))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_of_a_request_erases_the_outcome_of_its_unfinished_parser() {
    let harness = Harness::with_limit(1).await;
    let (_, sign, _) = harness.activate().await;
    let response = harness.infer("parser_timeout", [0xb1; 32]).await;
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(response.bytes().await.unwrap().as_ref(), SUCCESS_SSE);
    harness.end([0xb1; 32]).await;
    let receipt = harness.receipt(&id, sign).await;
    assert_eq!(receipt["complete"], true);
    assert_eq!(receipt["certified"], false);
    // Section 12.3: a parser that its seller program ends after a 200 head gives 502.
    let certificate = request_certificate(&receipt["certificate"], sign);
    assert_eq!((certificate.status, certificate.code), (4, 502));
    assert_eq!(receipt["model_reported"], Value::Null);
    assert_eq!(receipt["input_tokens"], Value::Null);
    assert_eq!(receipt["usage"], Value::Null);
    assert_eq!(harness.infer("success", [0xb2; 32]).await.status(), 200);
}

/// Technical section 9.4 sets no count of a seller program's `tool_data` names; only the sealed
/// state is bounded (sections 6.1 and 17).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tool_data_names_have_no_count_bound() {
    let harness = Harness::start().await;
    let (operator, sign, kem) = harness.discover().await;
    for index in 0..9u64 {
        let name = format!("alpha/name{index}");
        let secret = secret_request(&operator, sign, kem, "tool_data", &name, index + 2, b"data");
        let response = harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{name}");
    }
    assert_eq!(harness.status().await["last_seq"], 10);
}

/// Formal case TM-02.N10, technical sections 8.1 and 10.5: a purpose outside
/// `[a-z0-9_]{1,32}` or a value that is not 64 lowercase hex digits is `400 malformed` and
/// changes no entry; a purpose of exactly 32 characters is a destination.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tm02_a_purpose_or_key_outside_its_grammar_changes_nothing() {
    let harness = Harness::start().await;
    let put = |purpose: String, value: String| {
        harness.tools[0]
            .put(format!("http://localhost/v1/tool/keys/{purpose}"))
            .json(&json!({ "value": value }))
            .send()
    };
    let key = hex::encode([0xab; 32]);
    assert_eq!(put("kept".into(), key.clone()).await.unwrap().status(), 200);
    let before = harness.status().await["key_manifest"].clone();
    for purpose in ["Kept", "kept-key", "kept.key", &"a".repeat(33)] {
        let response = put(purpose.to_owned(), key.clone()).await.unwrap();
        assert_eq!(response.status(), 400, "{purpose}");
        assert_error(response, 400, "malformed").await;
    }
    for value in [
        key.to_uppercase(),
        format!("0x{}", &key[2..]),
        format!("{key}0"),
        format!("g{}", &key[1..]),
    ] {
        let response = put("kept".into(), value.clone()).await.unwrap();
        assert_eq!(response.status(), 400, "{value}");
        assert_error(response, 400, "malformed").await;
    }
    assert_eq!(harness.status().await["key_manifest"], before);
    let longest = "a".repeat(32);
    assert_eq!(
        put(longest.clone(), key.clone()).await.unwrap().status(),
        200
    );
    assert_eq!(
        harness.status().await["key_manifest"]["tools"]["alpha"][&longest],
        json!(key)
    );
}

/// Technical section 10.5 sets no count of a seller program's key destinations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tool_key_destinations_have_no_count_bound() {
    let harness = Harness::start().await;
    for index in 0..9u8 {
        let response = harness.tools[0]
            .put(format!("http://localhost/v1/tool/keys/purpose{index}"))
            .json(&json!({"value":hex::encode([index;32])}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "purpose{index}");
    }
    let tools = &harness.status().await["key_manifest"]["tools"]["alpha"];
    assert_eq!(tools.as_object().unwrap().len(), 9);
}

/// Technical section 10.5: the body is exactly `{"value":"<hex32>"}`. A 31-byte value or an
/// extra field is `400 malformed` and stores no destination.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tool_key_body_is_exactly_one_hex32_value() {
    let harness = Harness::start().await;
    for body in [
        json!({"value":hex::encode([0x42; 31])}),
        json!({"value":hex::encode([0x42; 32]),"extra":1}),
    ] {
        let response = harness.tools[0]
            .put("http://localhost/v1/tool/keys/purpose")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_error(response, 400, "malformed").await;
    }
    let tools = &harness.status().await["key_manifest"]["tools"]["alpha"];
    assert!(tools.get("purpose").is_none());
}

/// Technical section 10.4: a seller program reads the bytes the operator passed to this seller
/// program; the socket of another tool does not reach them (404, no data for that tool).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_tool_never_reads_the_tool_data_of_a_seller_program() {
    let harness = Harness::start().await;
    let (operator, sign, kem) = harness.discover().await;
    let secret = secret_request(
        &operator,
        sign,
        kem,
        "tool_data",
        "alpha/wallet",
        2,
        b"alpha only",
    );
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&secret)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let read = |tool: &reqwest::Client| tool.get("http://localhost/v1/tool/data/wallet").send();
    let own = read(&harness.tools[0]).await.unwrap();
    assert_eq!(own.status(), 200);
    assert_eq!(own.bytes().await.unwrap(), b"alpha only".as_slice());
    assert_eq!(read(&harness.tools[1]).await.unwrap().status(), 404);
}

/// Technical sections 7.1, 9.3 and 10.2: a seller program's attestation is over report data
/// the miner derives from a 32-byte nonce and the key manifest; a tool cannot supply raw report
/// data, neither as a 64-byte nonce (the body is `{"nonce":"<hex32>"}`) nor as an extra field
/// (section 8.1: an unknown field gives 400), and the attestation source is not called.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tool_cannot_attest_raw_report_data() {
    let harness = Harness::start().await;
    let raw = hex::encode([0x6d; 64]);
    for body in [
        json!({"nonce":raw}),
        json!({"nonce":hex::encode([0x6d; 32]),"report_data":raw}),
    ] {
        let response = harness.tools[0]
            .post("http://localhost/v1/attest")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_error(response, 400, "malformed").await;
    }
    assert!(harness.attestor.last_report_data().is_empty());
}

/// Technical section 9.4 sets no size of a secret's plaintext; only the operator request body
/// (section 17) and the sealed state (section 6.1) are bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_plaintext_has_no_size_bound_of_its_own() {
    let harness = Harness::start().await;
    let (operator, sign, kem) = harness.discover().await;
    let large = vec![0x42; 16 * 1024 + 1];
    let secret = secret_request(&operator, sign, kem, "tool_data", "alpha/name0", 2, &large);
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&secret)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let response = harness.tools[0]
        .get("http://localhost/v1/tool/data/name0")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap(), large);
}

/// Technical section 17 bounds the request body of the buyer endpoint, not that of
/// `POST /v1/infer` on the seller program's socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn infer_body_above_4_mib_is_accepted() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    let mut body = json!({"messages":[], "scenario":"success"}).to_string();
    body.push_str(&" ".repeat(4 * 1024 * 1024));
    let response = harness.tools[0]
        .post(format!(
            "http://localhost/v1/infer?profile=https://dummy.provider.test/v1&model=canonical&context={}&stream=true",
            hex::encode([0x52; 32])
        ))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    response.bytes().await.unwrap();
    assert_eq!(harness.receipt(&id, sign).await["certified"], true);
}

/// A profile document that `Miner::check` accepts, with one canonical model `model`.
fn bench_profiles(model: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"v":1,"profiles":{"bench":{"plugin":"bench",
        "origins":{"api":"https://provider.invalid"},"params":{},
        "data_policy":"unspecified",
        "models":{model:{"provider_model":"provider/model","reported":["provider/model"]}}}}}))
    .unwrap()
}

/// Technical section 3.4 sets no count of `--tool` ids.
#[test]
fn tool_list_has_no_count_bound() {
    let tools = (0..9).map(|index| format!("tool{index}")).collect();
    let plugins: Vec<Box<dyn ProviderPlugin>> =
        vec![Box::new(super::bench::BenchPlugin::default())];
    Miner::check(&bench_profiles("canonical"), tools, plugins).unwrap();
}

/// Technical section 4 requires only ASCII of a canonical model.
#[test]
fn canonical_model_name_has_no_length_bound() {
    let plugins: Vec<Box<dyn ProviderPlugin>> =
        vec![Box::new(super::bench::BenchPlugin::default())];
    Miner::check(
        &bench_profiles(&"m".repeat(128)),
        vec!["alpha".into()],
        plugins,
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handler_panic_returns_internal_and_process_keeps_serving() {
    let harness = Harness::start().await;
    harness.activate().await;
    let ongoing = harness.infer("hold", [0xc0; 32]).await;
    assert_eq!(ongoing.status(), 200);
    assert_error(harness.infer("panic", [0xc1; 32]).await, 500, "internal").await;
    assert_eq!(harness.status().await["profiles"][DUMMY]["ready"], true);
    harness.provider.release.add_permits(1);
    assert!(!ongoing.bytes().await.unwrap().is_empty());
    let response = harness.infer("success", [0xc2; 32]).await;
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redirects_are_delivered_without_following_and_cannot_certify() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    let response = harness.infer("redirect", [0xe1; 32]).await;
    assert_eq!(response.status(), 307);
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(response.bytes().await.unwrap(), "redirect-not-followed");
    let receipt = harness.receipt(&id, sign).await;
    assert_eq!(receipt["http_status"], 307);
    assert_eq!(receipt["complete"], true);
    assert_eq!(receipt["certified"], false);
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 0);
}

/// Technical sections 6, 9.2 and 9.4: a miner that does not seal starts with new keys and no
/// operator. The old instance's binding names its `sign` and challenge, so it is `400 malformed`,
/// and a secret for the old instance finds no operator key (step 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restarting_replaces_identity_and_all_runtime_operator_state() {
    let first = Harness::start().await;
    let (operator, old_sign, old_kem) = first.activate().await;
    let old = first.status().await;
    let second = Harness::start().await;
    assert_error(
        second
            .operator
            .put(second.operator_url("/v1/operator"))
            .json(&owner_binding::signed_operator_request(&operator, &old))
            .send()
            .await
            .unwrap(),
        400,
        "malformed",
    )
    .await;
    let old_secret = secret_request(
        &operator,
        old_sign,
        old_kem,
        "provider_credential",
        DUMMY,
        1,
        br#"{"token":"dummy-key-one"}"#,
    );
    assert_error(
        second
            .operator
            .post(second.operator_url("/v1/secrets"))
            .json(&old_secret)
            .send()
            .await
            .unwrap(),
        409,
        "no_operator",
    )
    .await;
    let new = second.status().await;
    assert_ne!(new["key_manifest"]["sign"], old["key_manifest"]["sign"]);
    assert_ne!(new["key_manifest"]["kem"], old["key_manifest"]["kem"]);
    assert_eq!(new["key_manifest"]["operator"], Value::Null);
    assert_eq!(new["owner_binding"], Value::Null);
    assert_eq!(new["last_seq"], 0);
    assert_eq!(new["profiles"][DUMMY]["ready"], false);
}

/// Technical sections 8.2, 8.3 and 10.8: the receipt carries the request certificate, and the superseded
/// cumulative `GET /v1/usage-certificate` is an unknown method even for a
/// certified context.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn usage_certificate_method_is_gone_even_for_a_certified_context() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    let context = [0xb1; 32];
    let response = harness.infer("success", context).await;
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    response.bytes().await.unwrap();
    assert_eq!(harness.receipt(&id, sign).await["certified"], true);
    let response = harness.tools[0]
        .get(format!(
            "http://localhost/v1/usage-certificate?context={}&model=canonical",
            hex::encode(context)
        ))
        .send()
        .await
        .unwrap();
    assert_error(response, 404, "not_found").await;
}

/// Technical section 6 lists the methods that require the owner binding; the receipt method of
/// section 10.7 is not one of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipt_method_needs_no_owner_binding() {
    let harness = Harness::start().await;
    let response = harness.tools[0]
        .get(format!("http://localhost/v1/receipts/{}", "00".repeat(16)))
        .send()
        .await
        .unwrap();
    assert_error(response, 404, "not_found").await;
}

/// Technical sections 8.2 and 10.7: the receipt method takes no query, so the superseded
/// `view=accounting` is refused like any other parameter.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipt_method_refuses_any_query_including_view_accounting() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    let response = harness.infer("success", [0xb2; 32]).await;
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    response.bytes().await.unwrap();
    harness.receipt(&id, sign).await;
    for query in [
        "view=accounting",
        "view=unknown",
        "view=accounting&unexpected=true",
        "unexpected=true",
    ] {
        let response = harness.tools[0]
            .get(format!("http://localhost/v1/receipts/{id}?{query}"))
            .send()
            .await
            .unwrap();
        assert_error(response, 400, "malformed").await;
    }
}

/// Technical sections 9.1 and 10.1: neither status carries the superseded accounting counters or
/// records.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_carries_no_accounting_counters_or_records() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    let response = harness.infer("success", [0xb3; 32]).await;
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    response.bytes().await.unwrap();
    harness.receipt(&id, sign).await;
    let tool: Value = harness.tools[0]
        .get("http://localhost/v1/status")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for status in [harness.status().await, tool] {
        assert!(status.get("accounting").is_none(), "{status}");
        assert!(status.get("accounting_records").is_none(), "{status}");
    }
}

/// Technical section 9.4: `kind` is `provider_credential`, `tool_data` or `handoff`, so the superseded restart import
/// `accounting_recovery` is refused in step 2, before decryption, and the
/// state is unchanged (step 7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secrets_refuse_the_accounting_recovery_kind_before_decryption() {
    let harness = Harness::start().await;
    let (operator, sign, kem) = harness.discover().await;
    let command = secret_request(&operator, sign, kem, "accounting_recovery", DUMMY, 2, b"{}");
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&command)
        .send()
        .await
        .unwrap();
    assert_error(response, 400, "malformed").await;
    assert_eq!(harness.status().await["last_seq"], 1);
}

/// Technical section 9.4, `handoff`: "A miner that does not seal (§6.1) and the deployment
/// module answer `409 unsupported`." A target other than `<host>:<port>`, an empty host included, is
/// refused in step 2, a stale `seq` in step 3 and a foreign signature in step 4, each also when a
/// later step would fail too. A signed and decryptable handoff of any size reaches step 6. The
/// state is unchanged (step 7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handoff_secret_is_unsupported_by_a_miner_that_does_not_seal() {
    let harness = Harness::start().await;
    let (operator, sign, kem) = harness.discover().await;
    let foreign = SigningKey::from_bytes(&[0x18; 32]);
    // The §6.2 plaintext, padded with JSON whitespace to `len` bytes.
    let handoff = json!({"sign":"00".repeat(32),"measurements":"","collateral":""}).to_string();
    let plaintext = |len: usize| format!("{handoff:<len$}");
    let (valid, wrong_port) = ("miner.example:23456", "miner.example:1023");
    let over = 40 * 1024 + 1;
    for (target, seq, key, len, status, code) in [
        ("miner.example", 2, &operator, 0, 400, "malformed"),
        (wrong_port, 2, &operator, 0, 400, "malformed"),
        (":23456", 2, &operator, 0, 400, "malformed"),
        (wrong_port, 1, &foreign, over, 400, "malformed"),
        (valid, 1, &foreign, over, 409, "stale_seq"),
        (valid, 2, &foreign, over, 401, "bad_signature"),
        (valid, 2, &operator, over, 409, "unsupported"),
        (valid, 2, &operator, 0, 409, "unsupported"),
        (valid, 2, &operator, 16 * 1024 + 1, 409, "unsupported"),
        (valid, 2, &operator, 40 * 1024, 409, "unsupported"),
    ] {
        let command = secret_request(
            key,
            sign,
            kem,
            "handoff",
            target,
            seq,
            plaintext(len).as_bytes(),
        );
        let response = harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&command)
            .send()
            .await
            .unwrap();
        assert_error(response, status, code).await;
        assert_eq!(harness.status().await["last_seq"], 1);
    }
}

/// Technical section 9.4, signature and steps 4, 5 and 7: the operator signature covers `target`,
/// `seq`, `enc` and `ct` and is verified with `verify_strict` (section 16, item 5). A secret signed
/// by another key, a secret whose `target`, `seq`, `enc` or `ct` changed after signing, the
/// `S` + L form of its signature and a signature of the operator key whose `R` is the identity
/// point, which plain verification accepts, answer `401 bad_signature`; one changed byte of `enc`
/// or `ct` under a new signature answers `400 bad_secret`. None of them takes the `seq`, and the
/// original secret then takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_signature_covers_every_field_and_decryption_follows_it() {
    let harness = Harness::start().await;
    let (operator, sign, kem) = harness.discover().await;
    let original = secret_request(&operator, sign, kem, "tool_data", "alpha/wallet", 2, b"one");
    let foreign = SigningKey::from_bytes(&[0x18; 32]);
    let mut cases = vec![(
        secret_request(&foreign, sign, kem, "tool_data", "alpha/wallet", 2, b"one"),
        401,
        "bad_signature",
    )];
    for (field, value) in [
        ("target", json!("beta/wallet")),
        ("target", json!("alpha/other")),
        ("seq", json!(3)),
    ] {
        let mut changed = original.clone();
        changed[field] = value;
        cases.push((changed, 401, "bad_signature"));
    }
    for field in ["enc", "ct"] {
        let mut changed = original.clone();
        let text = changed[field].as_str().unwrap();
        let mut bytes = if field == "enc" {
            hex::decode(text).unwrap()
        } else {
            BASE64.decode(text).unwrap()
        };
        bytes[0] ^= 1;
        changed[field] = json!(if field == "enc" {
            hex::encode(bytes)
        } else {
            BASE64.encode(bytes)
        });
        cases.push((changed.clone(), 401, "bad_signature"));
        sign_secret(&operator, sign, &mut changed);
        cases.push((changed, 400, "bad_secret"));
    }
    let signature = hex::decode(original["sig"].as_str().unwrap()).unwrap();
    let mut changed = original.clone();
    changed["sig"] = json!(hex::encode(non_canonical(signature.try_into().unwrap())));
    cases.push((changed, 401, "bad_signature"));
    let mut changed = original.clone();
    changed["sig"] = json!(hex::encode(identity_r(
        &operator,
        &secret_digest(sign, &original)
    )));
    cases.push((changed, 401, "bad_signature"));
    for (secret, status, code) in cases {
        let response = harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap();
        assert_error(response, status, code).await;
        assert_eq!(harness.status().await["last_seq"], 1, "{secret}");
    }
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&original)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let response = harness.tools[0]
        .get("http://localhost/v1/tool/data/wallet")
        .send()
        .await
        .unwrap();
    assert_eq!(response.headers()["miner-seq"], "2");
    assert_eq!(response.bytes().await.unwrap(), "one");
    for (tool, name) in [(1, "wallet"), (0, "other")] {
        let response = harness.tools[tool]
            .get(format!("http://localhost/v1/tool/data/{name}"))
            .send()
            .await
            .unwrap();
        assert_error(response, 404, "not_found").await;
    }
}

/// Technical section 9.4, steps 3 and 7: "`seq` cuts off a replay within it"; only a success writes
/// `last_seq`. A secret sent while another one with the same fresh `seq` is still in step 6 (its
/// credential's activation, held by the test) is accepted at once; the held one answers
/// `409 stale_seq`, and its activation, released later, stores nothing. Of secrets with one
/// `seq` that arrive at once exactly one is accepted, and only its value is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_secrets_with_one_seq_accept_exactly_one() {
    let harness = Harness::start().await;
    let (operator, sign, kem) = harness.discover().await;
    let send = |secret: &Value| {
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(secret)
            .send()
    };
    let held = secret_request(
        &operator,
        sign,
        kem,
        "provider_credential",
        DUMMY,
        2,
        br#"{"token":"hold"}"#,
    );
    let first = tokio::spawn(send(&held));
    tokio::time::timeout(
        Duration::from_secs(30),
        harness.provider.activating.notified(),
    )
    .await
    .expect("the first secret reaches its activation");
    let data = secret_request(&operator, sign, kem, "tool_data", "alpha/wallet", 2, b"b");
    // The test's own observation windows; no bound of the miner is involved.
    let second = tokio::time::timeout(Duration::from_secs(30), send(&data))
        .await
        .expect("the second secret does not wait for the first one's activation");
    assert_eq!(second.unwrap().status(), 200);
    let first = tokio::time::timeout(Duration::from_secs(30), first)
        .await
        .expect("the accepted secret ends the first one");
    assert_error(first.unwrap().unwrap(), 409, "stale_seq").await;
    harness.provider.activation_release.add_permits(1);
    let wallet = async || {
        let response = harness.tools[0]
            .get("http://localhost/v1/tool/data/wallet")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let seq = response.headers()["miner-seq"].to_str().unwrap().to_owned();
        (seq, response.text().await.unwrap())
    };
    let status = harness.status().await;
    assert_eq!(status["last_seq"], 2);
    assert_ne!(status["profiles"][DUMMY]["key_id"], "hold");
    let mut stored = (String::from("2"), String::from("b"));
    assert_eq!(wallet().await, stored);
    let mut key = status["profiles"][DUMMY]["key_id"].clone();
    for seq in 3..23u64 {
        let names: Vec<String> = (0..8).map(|n| format!("value-{seq}-{n}")).collect();
        let secrets = names.iter().enumerate().map(|(n, name)| {
            let token = json!({"token":name}).to_string();
            let (kind, target, value) = if n % 2 == 0 {
                ("provider_credential", DUMMY, token.as_bytes())
            } else {
                ("tool_data", "alpha/wallet", name.as_bytes())
            };
            secret_request(&operator, sign, kem, kind, target, seq, value)
        });
        let sent: Vec<_> = secrets.map(|secret| tokio::spawn(send(&secret))).collect();
        let mut accepted = Vec::new();
        for (n, answer) in sent.into_iter().enumerate() {
            let answer = answer.await.unwrap().unwrap();
            if answer.status() == 200 {
                accepted.push(n);
            } else {
                assert_error(answer, 409, "stale_seq").await;
            }
        }
        assert_eq!(accepted.len(), 1, "seq {seq}: {accepted:?}");
        let winner = &names[accepted[0]];
        if accepted[0] % 2 == 0 {
            key = json!(winner);
        } else {
            stored = (seq.to_string(), winner.clone());
        }
        let status = harness.status().await;
        assert_eq!(status["last_seq"], seq);
        assert_eq!(status["profiles"][DUMMY]["key_id"], key);
        assert_eq!(wallet().await, stored);
    }
}

/// Technical section 9.4, processing order: the first failing step answers, and no failing step
/// takes the `seq` (step 7). Without an operator key every fault answers `409 no_operator`
/// (step 1). A profile outside the image, a seller program outside `--tool` or a data name
/// outside `[a-z0-9_]{1,32}` answers at step 2 also with a stale `seq` and a bad signature; a
/// stale `seq` with a bad signature answers `409 stale_seq` (step 3); a foreign signature over a
/// secret sealed to another key answers `401 bad_signature` (step 4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_faults_answer_at_the_first_failing_step() {
    let harness = Harness::start().await;
    let send = |secret: &Value| {
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(secret)
            .send()
    };
    let every_field_wrong =
        json!({"kind":"unknown","target":"","seq":0,"enc":"","ct":"*","sig":"","extra":1});
    assert_error(send(&every_field_wrong).await.unwrap(), 409, "no_operator").await;
    let (operator, sign, kem) = harness.discover().await;
    // A stale `seq` and an all-zero signature, which steps 3 and 4 would refuse.
    let stale = |kind: &str, target: &str| {
        let mut secret = secret_request(&operator, sign, kem, kind, target, 1, b"data");
        secret["sig"] = json!(hex::encode([0u8; 64]));
        secret
    };
    let long = format!("alpha/{}", "a".repeat(33));
    let mut cases = vec![
        (stale("provider_credential", "missing"), 404, "not_found"),
        (stale("tool_data", "gamma/wallet"), 404, "not_found"),
    ];
    for target in [
        "alpha/Config",
        "alpha/a/b",
        "alpha/..",
        long.as_str(),
        "alpha/",
        "alpha",
    ] {
        cases.push((stale("tool_data", target), 400, "malformed"));
    }
    cases.push((stale("tool_data", "alpha/wallet"), 409, "stale_seq"));
    let (_, other_kem) = X25519HkdfSha256::gen_keypair(&mut rand_core::OsRng);
    let foreign = SigningKey::from_bytes(&[0x18; 32]);
    cases.push((
        secret_request(
            &foreign,
            sign,
            other_kem.to_bytes().as_slice().try_into().unwrap(),
            "tool_data",
            "alpha/wallet",
            2,
            b"data",
        ),
        401,
        "bad_signature",
    ));
    for (secret, status, code) in cases {
        assert_error(send(&secret).await.unwrap(), status, code).await;
        assert_eq!(harness.status().await["last_seq"], 1, "{secret}");
    }
}

/// Test specification EP-08 (malformed encoding) and technical sections 8.1 and 9.4: `enc` is a
/// 32-byte value and `sig` a 64-byte signature, both lowercase hex; `ct` is base64 (RFC 4648
/// section 4, with padding). A field in another length or encoding fails the field check of step
/// 2 with `400 malformed`, before the stale `seq` of step 3, and takes no `seq`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_fields_in_another_encoding_are_malformed() {
    let harness = Harness::start().await;
    let (operator, sign, kem) = harness.discover().await;
    let stale = secret_request(
        &operator,
        sign,
        kem,
        "tool_data",
        "alpha/wallet",
        1,
        b"data",
    );
    let enc = stale["enc"].as_str().unwrap().to_owned();
    let sig = stale["sig"].as_str().unwrap().to_owned();
    let ct = stale["ct"].as_str().unwrap().to_owned();
    assert!(ct.ends_with('='), "the 20-byte ciphertext has padding");
    for target in [
        "seller.example",
        "localhost",
        "172.16.0.5",
        "[::1]",
        "seller.example:",
    ] {
        let body = secret_request(&operator, sign, kem, "handoff", target, 2, b"transfer");
        let answer = harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_error(answer, 400, "malformed").await;
        assert_eq!(harness.status().await["last_seq"], 1);
    }
    let cases = [
        ("enc", format!("0x{enc}")),
        ("enc", enc[1..].to_string()),
        ("enc", enc[2..].to_owned()),
        ("enc", format!("{enc}00")),
        ("enc", "zz".repeat(32)),
        ("enc", enc.to_uppercase()),
        ("sig", sig[2..].to_owned()),
        ("sig", sig.to_uppercase()),
        ("ct", "_".repeat(27) + "="),
        ("ct", "*".to_owned()),
        ("ct", ct.trim_end_matches('=').to_owned()),
    ];
    for (field, value) in cases {
        assert_ne!(value, stale[field].as_str().unwrap(), "{field}");
        let mut secret = stale.clone();
        secret[field] = json!(value);
        let response = harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap();
        assert_error(response, 400, "malformed").await;
        assert_eq!(harness.status().await["last_seq"], 1, "{secret}");
    }
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&stale)
        .send()
        .await
        .unwrap();
    assert_error(response, 409, "stale_seq").await;
}

/// Technical section 8.3: `PUT /v1/operator`, `POST /v1/secrets` and `POST /v1/import/start` are
/// not methods of the seller program API, so a seller program socket answers them
/// `404 not_found` (`TEE_Market.md` §3.2), and nothing changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tool_socket_has_no_operator_secret_or_import_method() {
    let harness = Harness::start().await;
    let status = harness.status().await;
    let binding =
        owner_binding::signed_operator_request(&SigningKey::from_bytes(&[0x17; 32]), &status);
    assert_error(
        harness.tools[0]
            .put("http://localhost/v1/operator")
            .json(&binding)
            .send()
            .await
            .unwrap(),
        404,
        "not_found",
    )
    .await;
    assert_eq!(harness.status().await["owner_binding"], Value::Null);
    let (operator, sign, kem) = harness.discover().await;
    let secret = secret_request(&operator, sign, kem, "tool_data", "alpha/wallet", 2, b"one");
    assert_error(
        harness.tools[0]
            .post("http://localhost/v1/secrets")
            .json(&secret)
            .send()
            .await
            .unwrap(),
        404,
        "not_found",
    )
    .await;
    assert_error(
        harness.tools[0]
            .post("http://localhost/v1/import/start")
            .json(&json!({"nonce":hex::encode([0x51; 32]),"sign":hex::encode(sign)}))
            .send()
            .await
            .unwrap(),
        404,
        "not_found",
    )
    .await;
    assert_eq!(harness.status().await["last_seq"], 1);
}

/// Technical section 16, item 3: "Environment variables are not read. The proxy is ignored
/// (`no_proxy`), redirects are not followed." The handoff client, the miner's other outbound client
/// beside the provider client, connects to its origin directly while `HTTPS_PROXY`, `HTTP_PROXY`
/// and `ALL_PROXY` name a local listener; a client with reqwest's default proxy settings connects
/// to that listener, so the variables are in effect. The test sets process environment
/// variables, so it runs in a child process of its own.
#[test]
fn handoff_client_ignores_proxy_variables() {
    const CHILD: &str = "TEE_MINER_TEST_HANDOFF_PROXY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::negative::handoff_client_ignores_proxy_variables",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let proxy = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    // Set before this process starts a runtime and its threads.
    for name in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"] {
        std::env::set_var(name, &proxy_url);
    }
    std::env::set_var("NO_PROXY", "");
    // A port without a listener, so a direct connection is refused at once.
    let closed = std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let url = format!("https://localhost:{closed}/v1/import");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        proxy.set_nonblocking(true).unwrap();
        let proxy = TcpListener::from_std(proxy).unwrap();
        let proxied = Arc::new(AtomicUsize::new(0));
        let counted = proxied.clone();
        tokio::spawn(async move {
            while proxy.accept().await.is_ok() {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        });
        let client = crate::handoff::client(None).unwrap();
        assert!(client.get(&url).send().await.is_err());
        assert_eq!(
            proxied.load(Ordering::SeqCst),
            0,
            "a proxy variable was read"
        );
        let _ = reqwest::Client::new().get(&url).send().await;
        assert_ne!(
            proxied.load(Ordering::SeqCst),
            0,
            "the variables are not in effect"
        );
    });
}

/// OpenRouter plugin canon section 2, T §11.6 and T §9.4: a credential that the plugin refuses is
/// `400 bad_secret` at the miner's API, its `seq` stays free and no working key is created. The
/// plugin's own tests show that it refuses these before any request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_openrouter_credentials_are_bad_secret_and_keep_the_seq() {
    let harness = Harness::openrouter().await;
    let status = harness.status().await;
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
    for plaintext in [
        br#"{"management_key":"dummy-management","unknown":1}"#.as_slice(),
        br#"{"management_key":""}"#,
        br#"{"management_key":"sk-or-v1-x\r\nX-Evil: 1"}"#,
        br#"{"management_key":"dummy-management","key_limit_usd":0}"#,
        br#"{"management_key":"dummy-management","key_limit_usd":"5"}"#,
    ] {
        let secret = secret_request(
            &operator,
            sign,
            kem,
            "provider_credential",
            "openrouter",
            1,
            plaintext,
        );
        let response = harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap();
        assert_error(response, 400, "bad_secret").await;
    }
    assert_eq!(harness.status().await["last_seq"], 0);
    assert!(harness
        .provider
        .management_requests
        .lock()
        .unwrap()
        .is_empty());
}

/// T §§7.1–7.2. The mock returns constant bytes, so check the response and
/// independently reconstruct the input it received for this nonce and manifest.
fn checked_dummy_manifest(h: &Harness, evidence: &Value, nonce: u8) -> Vec<u8> {
    assert_eq!(evidence["v"], 1);
    assert_eq!(evidence["nonce"], hex::encode([nonce; 32]));
    let manifest = BASE64
        .decode(evidence["key_manifest"].as_str().unwrap())
        .unwrap();
    let decoded: Value = serde_json::from_slice(&manifest).unwrap();
    assert_eq!(manifest, serde_json::to_vec(&decoded).unwrap());
    let attestation = hex::decode(evidence["attestation"].as_str().unwrap()).unwrap();
    assert_eq!(attestation, b"LOCAL DUMMY ATTESTATION - NOT TEE EVIDENCE");
    let mut binding = Sha512::new();
    binding.update(b"tee-miner/v1/attest\0");
    binding.update([nonce; 32]);
    binding.update(Sha256::digest(&manifest));
    assert_eq!(h.attestor.last_report_data(), binding.finalize().to_vec());
    manifest
}

/// T §7.2: the manifest and `report_data` are taken from one state snapshot. A seller program key
/// that changes while the attestation waits for the attestation source does not make the returned
/// manifest differ from the one in `report_data`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_update_during_an_attestation_keeps_its_manifest_and_report_data_together() {
    let harness = Harness::start().await;
    let before = harness.status().await;
    let initial = harness.tools[0]
        .post("http://localhost/v1/attest")
        .json(&json!({"nonce":"59".repeat(32)}))
        .send()
        .await
        .unwrap();
    let answer: Value = initial.json().await.unwrap();
    let previous = checked_dummy_manifest(&harness, &answer, 0x59);
    assert_eq!(
        hex::encode(Sha256::digest(&previous)),
        before["key_manifest_hash"]
    );
    // Another attestation holds the source, so this one waits after it has read the state.
    let source = harness.miner.attestation_lock.lock().await;
    let attest = tokio::spawn(
        harness
            .operator
            .post(harness.operator_url("/v1/attest"))
            .json(&json!({"nonce":"6c".repeat(32)}))
            .send(),
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    let response = harness.tools[0]
        .put("http://localhost/v1/tool/keys/wallet_ed25519")
        .json(&json!({"value":"6d".repeat(32)}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    drop(source);
    let evidence: Value = attest.await.unwrap().unwrap().json().await.unwrap();
    let manifest = checked_dummy_manifest(&harness, &evidence, 0x6c);
    let after = harness.status().await;
    let fresh = serde_json::to_vec(&after["key_manifest"]).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&fresh)),
        after["key_manifest_hash"]
    );
    assert_ne!(before["key_manifest_hash"], after["key_manifest_hash"]);
    assert!(manifest == previous || manifest == fresh);
}

/// T §16 items 1, 2 and 10: the miner's output carries no secret, and a panic prints no payload. A
/// child process with the binary's panic hook runs a refused binding, a secret with a bad
/// signature, a credential the plugin refuses, a provider error, a plugin panic and a stream that
/// the stop ends (`Miner::shutdown`, which the runtime runs on SIGTERM). Its standard error is
/// empty and its standard output is the panic hook's status line and the test harness's lines, so
/// neither carries the credential, which the dummy plugin also sends as the working key in
/// `Authorization`, a `tool_data` plaintext, the request and response bodies or the panic payload,
/// in any encoding.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_output_of_a_run_through_the_error_paths_carries_no_secret() {
    const CHILD: &str = "TEE_MINER_TEST_OUTPUT_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::negative::the_output_of_a_run_through_the_error_paths_carries_no_secret",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}{stderr}");
        // The whole output, in any encoding: nothing on stderr, and on stdout the plugin panic's
        // status line from the hook (T section 16, item 2) and the test harness's own lines.
        assert_eq!(stderr, "", "{stdout}");
        let status = "tee-miner: status=500\n";
        assert_eq!(stdout.matches(status).count(), 1, "{stdout}");
        let stdout = stdout.replacen(status, "", 1);
        let name = "tests::negative::the_output_of_a_run_through_the_error_paths_carries_no_secret";
        assert!(
            stdout
                .lines()
                .any(|line| line == format!("test {name} ... ok")),
            "{stdout}"
        );
        for line in stdout.lines() {
            assert!(
                line.is_empty()
                    || line == "running 1 test"
                    || line == format!("test {name} ... ok")
                    || line.starts_with("test result: ok. 1 passed; 0 failed; "),
                "{stdout}"
            );
        }
        return;
    }
    crate::runtime::hide_panic_payloads();
    let harness = Harness::start().await;
    let status = harness.status().await;
    let mut refused =
        owner_binding::signed_operator_request(&SigningKey::from_bytes(&[0x17; 32]), &status);
    refused["owner_sig"] = json!(hex::encode([0u8; 64]));
    let response = harness
        .operator
        .put(harness.operator_url("/v1/operator"))
        .json(&refused)
        .send()
        .await
        .unwrap();
    assert!(response.status().is_client_error());
    let (operator, sign, kem) = harness.discover().await;
    let data = b"output-scan-tool-data";
    let mut forged = secret_request(&operator, sign, kem, "tool_data", "alpha/wallet", 2, data);
    forged["sig"] = json!(hex::encode([0u8; 64]));
    let credential = br#"{"token":"reject"}"#;
    let rejected = secret_request(
        &operator,
        sign,
        kem,
        "provider_credential",
        DUMMY,
        2,
        credential,
    );
    let accepted = secret_request(&operator, sign, kem, "tool_data", "alpha/wallet", 2, data);
    for (secret, code) in [(forged, 401), (rejected, 400), (accepted, 200)] {
        let response = harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), code);
    }
    let infer = |scenario: &str, context: u8| {
        harness.tools[0]
            .post(format!(
                "http://localhost/v1/infer?profile=https://dummy.provider.test/v1&model=canonical&context={}&stream=true",
                hex::encode([context; 32])
            ))
            .json(
                &json!({"messages":[{"role":"user","content":"output-scan-request"}],
                "scenario":scenario}),
            )
            .send()
    };
    let provider_error = infer("non200", 0xd1).await.unwrap();
    assert_eq!(provider_error.status(), 503);
    provider_error.bytes().await.unwrap();
    assert_eq!(infer("panic", 0xd2).await.unwrap().status(), 500);
    let held = tokio::spawn(infer("hold", 0xd3));
    tokio::time::sleep(Duration::from_millis(300)).await;
    harness.miner.shutdown();
    // This test's own bound; the stop ends the stream.
    tokio::time::timeout(Duration::from_secs(30), async {
        let _ = held.await.unwrap().unwrap().bytes().await;
    })
    .await
    .unwrap();
}

/// Technical section 17: the complete encoded `kind=handoff` envelope of
/// `POST /v1/secrets`, its `seller/config` envelope and `POST /v1/import/start`
/// may take up to 2 MiB, any
/// other operator body 64 KiB; both bounds hold before allocation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handoff_envelope_takes_the_evidence_body_bound() {
    let harness = Harness::start().await;
    let padded = |kind: &str, size: usize| {
        let mut body = format!(r#"{{"kind":"{kind}"}}"#).into_bytes();
        body.resize(size, b' ');
        body
    };
    let post = |path: &str, body: Vec<u8>| {
        harness
            .operator
            .post(harness.operator_url(path))
            .header("content-type", "application/json")
            .body(body)
            .send()
    };
    let large = 100 * 1024;
    for path in ["/v1/secrets", "/v1/import/start"] {
        let response = post(path, padded("handoff", large)).await.unwrap();
        assert_ne!(response.status(), 413, "{path}");
        let response = post(path, padded("handoff", (2 << 20) + 1)).await.unwrap();
        assert_error(response, 413, "too_large").await;
    }
    let response = post("/v1/secrets", padded("provider_credential", large))
        .await
        .unwrap();
    assert_error(response, 413, "too_large").await;
    // Section 17: `seller/config` takes 2 MiB only for the raw local handoff
    // opening, checked after decryption; other tool data keeps 64 KiB.
    let tool_data = |target: &str, size: usize| {
        let mut body = format!(r#"{{"kind":"tool_data","target":"{target}"}}"#).into_bytes();
        body.resize(size, b' ');
        body
    };
    let response = post("/v1/secrets", tool_data("seller/config", large))
        .await
        .unwrap();
    assert_ne!(response.status(), 413);
    let response = post("/v1/secrets", tool_data("seller/config", (2 << 20) + 1))
        .await
        .unwrap();
    assert_error(response, 413, "too_large").await;
    let response = post("/v1/secrets", tool_data("seller/other", large))
        .await
        .unwrap();
    assert_error(response, 413, "too_large").await;
}

/// The signed payload of the receipt `id` and the bytes the miner keeps for it.
async fn receipt_payload(harness: &Harness, id: &str, sign: [u8; 32]) -> (Vec<u8>, Value, usize) {
    let response = harness.tools[0]
        .get(format!("http://localhost/v1/receipts/{id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let (payload, receipt) = verify_envelope(
        response.json().await.unwrap(),
        sign,
        b"tee-miner/v1/receipt\0",
    );
    let kept = harness.miner.records.lock().unwrap().entries[id].bytes;
    (payload, receipt, kept)
}

/// Section 12.2: provider metadata that keeps the complete receipt from
/// fitting its 64 KiB bound is an unqualified outcome: the bounded failure
/// receipt with only the offending field null, every other field kept (a
/// valid usage byte for byte), status 4 or 5 and never an invoice. A usage
/// within the bound is kept byte for byte and invoiced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipt_metadata_over_the_bound_is_an_unqualified_outcome() {
    use tee_miner_provider_api::RECEIPT_ENVELOPE_BYTES;
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    let usage = |pad: usize| {
        let pad = if pad == 0 {
            String::new()
        } else {
            format!(",\"pad\":\"{}\"", "x".repeat(pad))
        };
        format!("{{ \"prompt_tokens\":12, \"completion_tokens\":8, \"cost\":0.002{pad} }}")
    };
    for (index, scenario) in ["large_usage", "large_id", "wide_usage"]
        .into_iter()
        .enumerate()
    {
        let response = harness.infer(scenario, [0x90 + index as u8; 32]).await;
        assert_eq!(response.status(), 200, "{scenario}");
        let id = response.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        response.bytes().await.unwrap();
        let (payload, receipt, kept) = receipt_payload(&harness, &id, sign).await;
        assert!(kept <= RECEIPT_ENVELOPE_BYTES, "{scenario}: {kept}");
        let status = request_certificate(&receipt["certificate"], sign).status;
        let has = |text: &str| {
            payload
                .windows(text.len())
                .any(|part| part == text.as_bytes())
        };
        match scenario {
            "wide_usage" => {
                assert_eq!((receipt["certified"].clone(), status), (json!(true), 1));
                assert!(has(&usage(20_000)));
                continue;
            }
            "large_usage" => {
                assert_eq!(receipt["usage"], Value::Null);
                assert_eq!(receipt["input_tokens"], Value::Null);
                assert_eq!(receipt["upstream_id"], "dummy-generation");
            }
            _ => {
                assert_eq!(receipt["upstream_id"], Value::Null);
                assert!(has(&format!("\"usage\":{}", usage(0))), "{receipt}");
                assert_eq!(receipt["input_tokens"], 12);
            }
        }
        assert_eq!(receipt["model_reported"], "provider/model", "{scenario}");
        assert_eq!(receipt["certified"], false, "{scenario}");
        assert!(matches!(status, 4 | 5), "{scenario}: {status}");
    }
}

/// Sections 10.9 and 12.2: every admitted probe member signs status 2,
/// also when it fails, here by a provider error or by a usage that the
/// receipt bound cannot hold; a failed member never qualifies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_probe_signs_status_two_and_does_not_qualify() {
    for scenario in ["error_event", "large_usage", "large_id"] {
        let harness = Harness::start().await;
        *harness.provider.probe_scenario.lock().unwrap() = scenario;
        let (operator, sign, _) = harness.discover().await;
        harness.configure_probes(&operator, 1).await;
        assert_eq!(
            finish_probe_claim(&harness.seller, DUMMY, "canonical", 1, 1, 1).await["ok"],
            false
        );
        harness.wait_busy(DUMMY, 0).await;
        let probe = harness.status().await["profiles"][DUMMY]["probe"]["canonical"].clone();
        assert_eq!(probe["ok"], false, "{scenario}: {probe}");
        let id = probe["request_id"].as_str().unwrap();
        let (_, receipt, _) = receipt_payload(&harness, id, sign).await;
        assert_eq!(receipt["certified"], false, "{scenario}");
        assert_eq!(receipt["tool"], Value::Null, "{scenario}");
        if scenario == "large_usage" {
            assert_eq!(receipt["usage"], Value::Null);
        }
        if scenario == "large_id" {
            assert_eq!(receipt["upstream_id"], Value::Null);
            assert_eq!(receipt["usage"].to_string().len(), 1024);
        }
        let certificate = request_certificate(&receipt["certificate"], sign);
        assert_eq!(certificate.status, 2, "{scenario}");
    }
}

/// The seller socket of `seller_offer` with a P13 chain time, the seller's
/// wallet key and a qualified model: ready to sign an offer (T §10.10).
async fn offer_seller() -> super::seller_endpoints::Endpoints {
    let h = super::seller_endpoints::Endpoints::start().await;
    h.config("seller.example:8701").await;
    for (path, body) in [
        ("admitted", super::seller_endpoints::releases(1)),
        ("keys/wallet_id", json!({"value":hex::encode([0x22; 32])})),
    ] {
        let put = h
            .seller
            .put(format!("http://miner/v1/tool/{path}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(put.status(), 200);
    }
    super::seller_offer::qualify(&h, true);
    h
}

/// The reference offer of `seller_offer` with a backing that a JSON number holds.
fn plain_offer() -> Value {
    let mut body = super::seller_offer::offer();
    body["slot_backing"] = json!(5);
    body
}

async fn post_offer(h: &super::seller_endpoints::Endpoints, body: String) -> reqwest::Response {
    h.seller
        .post("http://miner/v1/offer")
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap()
}

/// Checks the answer's signature over the M G10 preimage of `body`.
async fn assert_offer_signed(h: &super::seller_endpoints::Endpoints, body: &Value) {
    let response = post_offer(h, body.to_string()).await;
    assert_eq!(response.status(), 200);
    let answer: Value = response.json().await.unwrap();
    let endpoint = super::seller_endpoints::ENDPOINT;
    let mut pre = b"tee-market/v5/offer\0".to_vec();
    pre.extend(hex::decode(body["book"].as_str().unwrap()).unwrap());
    pre.extend(hex::decode(body["wallet_pubkey"].as_str().unwrap()).unwrap());
    pre.extend(hex::decode(body["rates"].as_str().unwrap()).unwrap());
    pre.push(endpoint.len() as u8);
    pre.extend(endpoint.as_bytes());
    pre.extend((body["add_slots"].as_u64().unwrap() as u32).to_be_bytes());
    pre.extend(u128::from(body["slot_backing"].as_u64().unwrap()).to_be_bytes());
    for field in ["expires_at", "boost_previous_signed_at", "boost_through"] {
        pre.extend(body[field].as_u64().unwrap().to_be_bytes());
    }
    pre.extend(answer["signed_at"].as_u64().unwrap().to_be_bytes());
    let key = h.status().await["key_manifest"]["sign"]
        .as_str()
        .map(decode32)
        .unwrap();
    let sig = Signature::from_slice(&hex::decode(answer["offer_sig"].as_str().unwrap()).unwrap())
        .unwrap();
    VerifyingKey::from_bytes(&key)
        .unwrap()
        .verify_strict(&Sha256::digest(&pre), &sig)
        .unwrap();
}

/// T §10.10: `book` is `<hex64bytes>`, so 63 or 65 bytes or an odd digit count
/// is `400 malformed` and exactly 64 bytes are signed.
#[tokio::test]
async fn offer_book_is_exactly_64_bytes() {
    let h = offer_seller().await;
    for book in [
        hex::encode([0x11; 63]),
        hex::encode([0x11; 65]),
        "1".repeat(127),
        "1".repeat(129),
    ] {
        let mut body = plain_offer();
        body["book"] = json!(book);
        assert_error(post_offer(&h, body.to_string()).await, 400, "malformed").await;
    }
    assert_offer_signed(&h, &plain_offer()).await;
}

/// M G3: a price above 2^53 - 1, up to 2^64 - 1, is signed exactly.
#[tokio::test]
async fn offer_prices_take_the_exact_u64_range() {
    let h = offer_seller().await;
    for price in [1u64 << 53, u64::MAX] {
        let mut body = plain_offer();
        let mut rates = vec![0u8; 32];
        rates.extend(5u16.to_be_bytes());
        for kind in 0..5 {
            rates.extend([kind, 0, 0]);
            rates.extend(4096u32.to_be_bytes());
            rates.extend(price.to_be_bytes());
        }
        body["rates"] = json!(hex::encode(rates));
        assert_offer_signed(&h, &body).await;
    }
}

/// Formal cases TM-02.P11 and TM-02.N10, technical section 10.5: a tool's
/// `PUT /v1/tool/keys/{purpose}` declares or replaces only its own entry. The
/// other tool's entry of the same purpose and the tool's other purposes stay,
/// and no other method on the route deletes or changes an entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tm02_a_tool_key_replaces_only_its_own_entry() {
    let harness = Harness::start().await;
    for (tool, purpose, byte) in [
        (0, "shared", 1u8),
        (1, "shared", 2),
        (0, "other", 3),
        (0, "shared", 4),
    ] {
        let response = harness.tools[tool]
            .put(format!("http://localhost/v1/tool/keys/{purpose}"))
            .json(&json!({"value":hex::encode([byte; 32])}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{tool} {purpose}");
    }
    let tools = harness.status().await["key_manifest"]["tools"].clone();
    assert_eq!(
        tools["alpha"],
        json!({"shared":hex::encode([4; 32]),"other":hex::encode([3; 32])})
    );
    assert_eq!(tools["beta"], json!({"shared":hex::encode([2; 32])}));
    for method in [reqwest::Method::DELETE, reqwest::Method::POST] {
        let response = harness.tools[0]
            .request(method.clone(), "http://localhost/v1/tool/keys/shared")
            .json(&json!({"value":hex::encode([5; 32])}))
            .send()
            .await
            .unwrap();
        assert!(
            matches!(response.status().as_u16(), 404 | 405),
            "{method}: {}",
            response.status()
        );
    }
    assert_eq!(harness.status().await["key_manifest"]["tools"], tools);
}

/// Formal case TM-02.N02, T §7.3: the hash of the miner's own TLS key in the manifest is the
/// miner's. A seller program that declares a key named as the hash gets an entry of its own, and an
/// attestation request that brings the hash is malformed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tm02_neither_a_tool_nor_a_client_chooses_the_core_hash() {
    let harness = Harness::start().await;
    let core = hex::encode(harness.miner.tls_identity.spki_sha256());
    let foreign = "5a".repeat(32);
    let response = harness.tools[0]
        .put("http://localhost/v1/tool/keys/tls_spki_sha256")
        .json(&json!({ "value": foreign }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let nonce = "6c".repeat(32);
    let attest = |body: Value| {
        harness
            .operator
            .post(harness.operator_url("/v1/attest"))
            .json(&body)
            .send()
    };
    let response = attest(json!({"nonce":nonce,"tls_spki_sha256":foreign})).await;
    assert_error(response.unwrap(), 400, "malformed").await;
    let evidence: Value = attest(json!({ "nonce": nonce }))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let manifest = BASE64
        .decode(evidence["key_manifest"].as_str().unwrap())
        .unwrap();
    let manifest: Value = serde_json::from_slice(&manifest).unwrap();
    assert_eq!(manifest["tls_spki_sha256"], core);
    assert_eq!(
        manifest["tools"],
        json!({"alpha":{"tls_spki_sha256":foreign},"beta":{},"seller":{}})
    );
}

/// Test specification EP-08 (cross-role) and technical sections 9.4 and 12.1: the operator
/// signature of a secret is over `SHA-256("tee-miner/v1/secret" || 0x00 || ...)`. A signature of
/// the operator key over the same fields under the owner binding, receipt, usage statement,
/// market handover or market request domain, or without a domain, is a signature of another
/// role: it answers `401 bad_signature` at step 4 and takes no `seq`, and the secret under its
/// own domain then takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_signed_under_another_domain_is_bad_signature() {
    let harness = Harness::start().await;
    let (operator, sign, kem) = harness.discover().await;
    let secret = secret_request(
        &operator,
        sign,
        kem,
        "tool_data",
        "alpha/wallet",
        2,
        b"data",
    );
    // The section 9.4 preimage after its domain, built from the request fields.
    let mut fields = sign.to_vec();
    for name in ["kind", "target"] {
        let value = secret[name].as_str().unwrap();
        fields.push(value.len().try_into().unwrap());
        fields.extend_from_slice(value.as_bytes());
    }
    fields.extend_from_slice(&2u64.to_be_bytes());
    fields.extend_from_slice(&hex::decode(secret["enc"].as_str().unwrap()).unwrap());
    fields.extend_from_slice(&BASE64.decode(secret["ct"].as_str().unwrap()).unwrap());
    let own: [u8; 32] =
        Sha256::digest([b"tee-miner/v1/secret\0".as_slice(), &fields].concat()).into();
    assert_eq!(own, secret_digest(sign, &secret));
    for domain in [
        b"tee-miner/v1/owner-binding\0".as_slice(),
        b"tee-miner/v1/receipt\0",
        b"tee-miner/v1/purchase\0",
        b"tee-market/v1/handover\0",
        b"tee-market/v1/request\0",
        b"tee-miner/v1/secret",
        b"",
    ] {
        let digest = Sha256::digest([domain, &fields].concat());
        let mut other = secret.clone();
        other["sig"] = json!(hex::encode(operator.sign(&digest).to_bytes()));
        let response = harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&other)
            .send()
            .await
            .unwrap();
        assert_error(response, 401, "bad_signature").await;
        assert_eq!(harness.status().await["last_seq"], 1);
    }
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&secret)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(harness.status().await["last_seq"], 2);
}

/// T §16: the attestation source is called for `attest` only: not by a binding, a secret, a
/// provider activation, a probe, a request, a status or a purchase report.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t16_the_attestation_source_is_called_only_for_attest() {
    let harness = Harness::start().await;
    // Binds the owner, accepts a credential and a `config`, and runs a probe.
    let (_, sign, _) = harness.activate().await;
    let response = harness.infer("success", [0x61; 32]).await;
    assert_eq!(response.status(), 200);
    let id = response.headers()["miner-request-id"].to_str().unwrap();
    let id = id.to_owned();
    response.bytes().await.unwrap();
    harness.receipt(&id, sign).await;
    let report = format!("http://localhost/v1/purchase-report?profile={DUMMY}");
    let report = harness.tools[0].get(report).send().await.unwrap();
    assert!(report.status() == 200, "{}", report.text().await.unwrap());
    assert!(harness.attestor.last_report_data().is_empty());
    let attest = harness.operator.post(harness.operator_url("/v1/attest"));
    let attest = attest.json(&json!({"nonce":"63".repeat(32)})).send();
    assert_eq!(attest.await.unwrap().status(), 200);
    assert_eq!(harness.attestor.last_report_data().len(), 64);
}

/// T §9.1, §10.13: the sale capacity and the probe slots are set only on the seller program's
/// socket. The operator API has no such endpoint: `404`, and nothing changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_13_the_operator_api_takes_no_sale_capacity_and_no_probe_claim() {
    let harness = Harness::start().await;
    harness.activate().await;
    let before = harness.status().await;
    let probes = harness.provider.probes.lock().unwrap().len();
    let capacity = json!({"config_seq":before["tool_data"]["seller"]["config"],"models":{}});
    let claim = json!({"id":9,"provider":DUMMY,"model":"canonical","total":2,"slots":2});
    for body in [
        json!({"sale_capacity":capacity}),
        json!({"probe_claim":claim}),
    ] {
        for path in ["/v1/tool/admitted", "/v1/sale-capacity", "/v1/slots"] {
            for method in [Method::PUT, Method::POST, Method::GET] {
                let request = harness.operator.request(method, harness.operator_url(path));
                let answer = request.json(&body).send().await.unwrap();
                assert_error(answer, 404, "not_found").await;
            }
        }
    }
    assert_eq!(harness.status().await, before);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), probes);
    // The same body is taken on the seller program's socket.
    seller_admitted(&harness.seller, json!({"sale_capacity":capacity})).await;
    assert_eq!(harness.status().await["sale_capacity"], capacity);
}

/// T §12.2: the reference to the provider's TEE evidence that the plugin returns stands in the
/// signed receipt byte for byte; without one the field is `null`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t12_2_the_provenance_of_the_plugin_stands_in_the_signed_receipt() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    for (scenario, context, raw) in [
        ("provenance", [0x64; 32], PROVENANCE),
        ("success", [0x65; 32], "null"),
    ] {
        let response = harness.infer(scenario, context).await;
        assert_eq!(response.status(), 200);
        let id = response.headers()["miner-request-id"].to_str().unwrap();
        let id = id.to_owned();
        response.bytes().await.unwrap();
        let (payload, receipt, _) = receipt_payload(&harness, &id, sign).await;
        assert_eq!(receipt["certified"], true);
        assert_eq!(
            receipt["provenance"],
            serde_json::from_str::<Value>(raw).unwrap()
        );
        let field = format!("\"provenance\":{raw}");
        assert!(
            String::from_utf8(payload).unwrap().contains(&field),
            "{field}"
        );
    }
}

/// T §9.4, §11.1: an activation that the provider refuses gives `502`, one that it does not answer
/// `504`. Neither uses the `seq` nor replaces the session of the accepted credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t9_4_a_failed_activation_is_a_provider_error_and_keeps_the_seq_and_the_session() {
    let harness = Harness::start().await;
    let (operator, sign, kem) = harness.discover().await;
    let before = harness.status().await;
    for (token, status, code) in [
        ("refused", 502, Some("provider_error")),
        ("unanswered", 504, Some("provider_timeout")),
        ("dummy-key-two", 200, None),
    ] {
        let credential = json!({"token":token}).to_string();
        let kind = "provider_credential";
        let secret = secret_request(&operator, sign, kem, kind, DUMMY, 2, credential.as_bytes());
        let answer = harness.operator.post(harness.operator_url("/v1/secrets"));
        let answer = answer.json(&secret).send().await.unwrap();
        let after = match code {
            Some(code) => {
                assert_error(answer, status, code).await;
                &before
            }
            None => {
                assert_eq!(answer.status(), status);
                &json!({"last_seq":2,"profiles":{DUMMY:{"key_id":token}}})
            }
        };
        let now = harness.status().await;
        assert_eq!(now["last_seq"], after["last_seq"], "{token}");
        let key = |status: &Value| status["profiles"][DUMMY]["key_id"].clone();
        assert_eq!(key(&now), key(after), "{token}");
    }
}

/// T §9.3: the source is called for one request at a time, and a request that is cancelled while
/// it waits for the source starts no report.
#[tokio::test]
async fn t9_3_an_attestation_cancelled_in_the_queue_starts_no_report() {
    #[derive(Default)]
    struct Held(AtomicUsize, Notify);
    #[async_trait]
    impl Attestor for Held {
        async fn attest(&self, _: [u8; 64]) -> Result<Vec<u8>, String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            self.1.notified().await;
            Ok(vec![1])
        }
    }
    let source = Arc::new(Held::default());
    let miner = Miner::new_for_test(
        &bench_profiles("canonical"),
        vec!["alpha".to_owned()],
        vec![Box::new(super::bench::BenchPlugin::default())],
        source.clone(),
        reqwest::Client::new(),
    )
    .unwrap();
    let calls = || source.0.load(Ordering::SeqCst);
    let mut first = Box::pin(miner.attest_nonce([1; 32]));
    let mut queued = Box::pin(miner.attest_nonce([2; 32]));
    assert!(futures_util::poll!(first.as_mut()).is_pending());
    assert!(futures_util::poll!(queued.as_mut()).is_pending());
    assert_eq!(calls(), 1, "the second request waits for the source");
    drop(queued);
    let mut next = Box::pin(miner.attest_nonce([0x35; 32]));
    assert!(futures_util::poll!(next.as_mut()).is_pending());
    assert_eq!(calls(), 1);
    source.1.notify_one();
    assert!(first.await.is_ok());
    assert_eq!(calls(), 1);
    assert!(futures_util::poll!(next.as_mut()).is_pending());
    assert_eq!(calls(), 2);
    source.1.notify_one();
    assert!(next.await.is_ok());
    assert_eq!(calls(), 2);
}

/// T §10.6, §12.2, §16: the intervals of a request and the end of a handoff permission follow the
/// monotonic clock. The guest clock is an hour ahead from the middle of the first request and
/// back again in the middle of the second: only the calendar stamps move with it. The clock is
/// one of the process, so a child process moves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_6_a_moved_guest_clock_changes_no_measured_interval() {
    const CHILD: &str = "TEE_MINER_TEST_GUEST_CLOCK_CHILD";
    const HOUR: u64 = 3_600_000;
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::negative::t10_6_a_moved_guest_clock_changes_no_measured_interval",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let shown = String::from_utf8_lossy(&output.stdout);
        let failed = String::from_utf8_lossy(&output.stderr);
        assert!(shown.contains("1 passed"), "{shown}\n{failed}");
        return;
    }
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    for (context, clock) in [([0x71; 32], HOUR), ([0x72; 32], 0)] {
        let started = std::time::Instant::now();
        let response = harness.infer("timed", context).await;
        assert_eq!(response.status(), 200);
        let id = response.headers()["miner-request-id"].to_str().unwrap();
        let id = id.to_owned();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        CLOCK_AHEAD_MS.store(clock, Ordering::SeqCst);
        harness.provider.release.add_permits(1);
        response.bytes().await.unwrap();
        let receipt = harness.receipt(&id, sign).await;
        let elapsed = started.elapsed().as_millis() as u64;
        let certificate = request_certificate(&receipt["certificate"], sign);
        assert_eq!(certificate.status, 1);
        assert!(certificate.first_token_ms <= certificate.generation_ms);
        assert!(u64::from(certificate.generation_ms) <= elapsed);
        let stamp = |name: &str| receipt[name].as_u64().unwrap();
        let (begin, end) = (stamp("started_at"), stamp("finished_at"));
        assert!((950..=elapsed).contains(&u64::from(certificate.first_token_ms)));
        assert!(!receipt["first_token_at"].is_null());
        assert_eq!(end > begin + HOUR - 1, clock > 0, "{begin} {end}");
        assert_eq!(end < begin, clock == 0, "{begin} {end}");
        let first = stamp("first_token_at");
        assert!(first.abs_diff(end) < 300, "{first} {begin} {end} {clock}");
        let true_start = begin - if clock == 0 { HOUR } else { 0 };
        let true_first = first - clock;
        assert!(true_first.abs_diff(true_start + u64::from(certificate.first_token_ms)) < 250);
    }
    let reply = harness.infer("hold", [0x73; 32]).await;
    let id = reply.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_string();
    harness.provider.release.add_permits(1);
    reply.bytes().await.unwrap();
    let receipt = harness.receipt(&id, sign).await;
    assert_eq!(receipt.get("first_token_at"), Some(&Value::Null));
    assert_eq!(
        request_certificate(&receipt["certificate"], sign).first_token_ms,
        0
    );
    // The chain is ahead of the guest clock, which is then set back: the permission still ends
    // with the time that passed since the decision.
    let chain_time = crate::now() / 1000 + 1_000_000;
    let view = json!({"releases":[],"critical_at":0,"transfer_critical_at":0,
        "chain_time":chain_time,"valid_until":chain_time + 50,"policy_selection":"00".repeat(32)});
    let mut view: crate::AdmittedInput = serde_json::from_value(view).unwrap();
    assert!(view.permits());
    view.installed = view.installed.checked_sub(Duration::from_secs(50)).unwrap();
    assert!(!view.permits());
}

/// T §17: the operator API checks a body against its bound while it reads. A body far over the
/// bound is refused with `413` after the bound, not after its end.
#[tokio::test]
async fn t17_an_operator_body_is_refused_at_its_bound_and_not_read_to_its_end() {
    use tower::ServiceExt as _;
    const CHUNK: usize = 16 * 1024;
    let harness = Harness::start().await;
    for (path, bound) in [
        ("/v1/operator", 64 * 1024),
        ("/v1/import/start", 2 << 20),
        ("/v1/secrets", crate::POLICY_BODY.max(2 << 20)),
    ] {
        let pulled = Arc::new(AtomicUsize::new(0));
        let counter = pulled.clone();
        let chunks = std::iter::repeat_with(move || {
            counter.fetch_add(CHUNK, Ordering::SeqCst);
            Ok::<_, std::io::Error>(Bytes::from(vec![b' '; CHUNK]))
        });
        let chunks = futures_util::stream::iter(chunks.take(4 * bound / CHUNK));
        let request = http::Request::post(path)
            .header("content-type", "application/json")
            .body(axum::body::Body::from_stream(chunks))
            .unwrap();
        let router = harness.miner.clone().operator_router();
        let answer = router.oneshot(request).await.unwrap();
        assert_eq!(answer.status(), 413, "{path}");
        let pulled = pulled.load(Ordering::SeqCst);
        assert!(
            pulled > bound - CHUNK && pulled <= bound + CHUNK,
            "{path} {pulled}"
        );
    }
}

/// The first text literal after each `marker` of `source`.
fn literals<'a>(source: &'a str, marker: &str) -> Vec<&'a str> {
    let parts = source.split(marker).skip(1);
    parts.map(|part| part.split('"').nth(1).unwrap()).collect()
}

/// GOSH Sandbox X4: the transitions of the market are chain calls and have no HTTP equivalent.
/// These are all the routes of the miner and of the deployment module: none orders, funds,
/// cancels, closes, pays out, releases or changes a whitelist or a policy.
#[test]
fn x4_the_miner_and_the_module_have_no_route_for_a_market_transition() {
    assert_eq!(
        literals(include_str!("../lib.rs"), ".route("),
        [
            "/v1/status",
            "/v1/operator",
            "/v1/attest",
            "/v1/secrets",
            "/v1/purchase-report",
            "/v1/import/start",
            "/v1/status",
            "/v1/attest",
            "/v1/purchase-report",
            "/v1/tool/data/{name}",
            "/v1/tool/keys/{purpose}",
            "/v1/infer",
            "/v1/sandbox/qualify",
            "/v1/offer",
            "/v1/handover",
            "/v1/invoice",
            "/v1/tool/state",
            "/v1/tool/admitted",
            "/v1/sandbox/sign",
            "/v1/receipts/by-context/{context}",
            "/v1/receipts/{request_id}",
        ]
    );
    assert_eq!(
        literals(include_str!("../key_mark.rs"), "request.uri().path() == "),
        ["/v1/tool/admitted", "/v1/import/finish"]
    );
    assert_eq!(
        literals(include_str!("../../../tee-deploy/src/lib.rs"), ".route("),
        [
            "/v1/status",
            "/v1/operator",
            "/v1/attest",
            "/v1/secrets",
            "/v1/recheck",
        ]
    );
}

/// T §11.1: a plugin opens no connection itself: neither the sources nor the dependencies of the
/// plugin crates have a socket, a TLS or an HTTP client. Nor does it open a file, start a process
/// or leave a task or a thread behind.
#[test]
fn t11_1_the_plugin_crates_have_no_network_client() {
    macro_rules! sources {
        ($($path:literal),*) => { [$(($path, include_str!(concat!("../../../", $path)))),*] };
    }
    for (path, source) in sources!(
        "tee-miner-provider-openai/Cargo.toml",
        "tee-miner-provider-openrouter/Cargo.toml",
        "tee-miner-provider-confidential/Cargo.toml",
        "tee-miner-provider-openai/src/lib.rs",
        "tee-miner-provider-openrouter/src/lib.rs",
        "tee-miner-provider-confidential/src/lib.rs",
        "tee-miner-provider-confidential/src/binding.rs",
        "tee-miner-provider-confidential/src/capture.rs",
        "tee-miner-provider-confidential/src/chutes.rs",
        "tee-miner-provider-confidential/src/chutes_codec.rs",
        "tee-miner-provider-confidential/src/ehbp.rs",
        "tee-miner-provider-confidential/src/ppq.rs",
        "tee-miner-provider-confidential/src/tinfoil.rs"
    ) {
        let source = source.split("[dev-dependencies]").next().unwrap();
        for client in ["reqwest", "hyper", "rustls", "tokio = ", "::net", "libc"] {
            assert!(!source.contains(client), "{path}: {client}");
        }
        let code = source.split("#[cfg(test)]").next().unwrap();
        for other in ["fs::", "File::", "process::", "spawn", "thread::"] {
            assert!(!code.contains(other), "{path}: {other}");
        }
    }
}

/// T §11.2: a plugin gets the miner's public `sign` key and sees none of its secret keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t11_2_a_plugin_is_given_no_secret_key_of_the_miner() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    let answer = harness.infer("success", [0x73; 32]).await;
    assert_eq!(answer.status(), 200);
    let id = answer.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_string();
    answer.bytes().await.unwrap();
    let receipt = harness.receipt(&id, sign).await;
    assert_eq!(receipt["certified"], true);
    let invoice = request_certificate(&receipt["certificate"], sign);
    assert_eq!(invoice.status, 1);
    let before = harness.provider.inputs.lock().unwrap().len();
    let response = harness.tools[0]
        .get(format!(
            "http://localhost/v1/purchase-report?profile={DUMMY}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let envelope: Value = response.json().await.unwrap();
    let (_, statement) = verify_envelope(envelope, sign, b"tee-miner/v1/purchase\0");
    assert_eq!(statement["profile"], DUMMY);
    assert_eq!(
        statement["data"],
        serde_json::from_str::<Value>(RAW_SPEND).unwrap()
    );
    assert_eq!(harness.provider.inputs.lock().unwrap().len(), before + 1);

    let given = harness.provider.inputs.lock().unwrap().clone();
    assert!(given.len() >= 2, "an activation and a request");
    let [sign_key, kem_key] = harness.miner.keys.private_bytes_for_test();
    let tls_key = harness.miner.tls_identity.private_bytes_for_test();
    for given in given {
        assert!(given.contains(&hex::encode(sign)), "{given}");
        for secret in [&sign_key, &kem_key, &tls_key] {
            assert!(!given.contains(&hex::encode(secret)));
            assert!(!given.contains(&format!("{secret:?}")));
        }
    }
}

/// Test specification TM-04, T §§7, 10, 12: `sign` signs typed records only. These are all the
/// places where the core uses it, and no route takes a digest from its caller: the digest of each
/// is made there over the fixed domain and the fields of its record.
#[test]
fn tm04_the_core_signs_only_its_typed_records() {
    macro_rules! places {
        ($($file:literal: $count:literal),*) => { [$(($file, include_str!(concat!("../", $file)), $count)),*] };
    }
    for (file, source, count) in places!(
        "accounting.rs": 0,
        // The signing function of a program with this core (tee-deploy) and the owner binding.
        "core.rs": 2,
        // The invoice, the receipt and the signature function itself.
        "crypto.rs": 2,
        "handoff.rs": 0,
        // The protected package.
        "inference.rs": 1,
        // T 10.8: only the derived G4 digest.
        "invoice.rs": 0,
        "key_mark.rs": 0,
        // The two offer forms, handover, owner binding, purchase report and signing helper.
        "lib.rs": 6,
        "main.rs": 0,
        "owner_binding.rs": 0,
        "profiles.rs": 0,
        "qualified.rs": 0,
        "runtime.rs": 0,
        // The Assignment, the qualification, the start and the change of a key, the delivery.
        "sandbox.rs": 4,
        "seal.rs": 0,
        "tls.rs": 0
    ) {
        let used = source.matches("sign_digest(").count();
        let defined = source.matches("fn sign_digest(").count();
        assert_eq!(used - defined, count, "{file}");
        assert_eq!(
            source.matches("sign_raw(").count(),
            match file {
                "invoice.rs" => 1,
                "crypto.rs" => 2,
                _ => 0,
            },
            "{file}"
        );
        let keys = source.matches("sign_key()").count();
        let allowed = usize::from(file == "core.rs" || file == "crypto.rs");
        assert_eq!(keys, allowed, "{file}");
    }
}

/// T §1: the core verifies no provider's attestation itself. The one verifier of evidence that it
/// has checks its peer of a handoff, and the evidence of a protected model goes to the appraiser of
/// its profile (GOSH Sandbox X6).
#[test]
fn t1_the_core_verifies_no_provider_evidence_itself() {
    macro_rules! sources {
        ($($file:literal),*) => { [$(($file, include_str!(concat!("../", $file)))),*] };
    }
    for (file, source) in sources!(
        "accounting.rs",
        "core.rs",
        "crypto.rs",
        "handoff.rs",
        "inference.rs",
        "key_mark.rs",
        "lib.rs",
        "main.rs",
        "owner_binding.rs",
        "profiles.rs",
        "qualified.rs",
        "runtime.rs",
        "sandbox.rs",
        "seal.rs",
        "tls.rs"
    ) {
        assert_eq!(
            source.contains("tee_miner_verifier"),
            file == "handoff.rs",
            "{file}"
        );
        let appraisals = source.matches("\n        .appraise(").count();
        assert_eq!(appraisals, usize::from(file == "qualified.rs"), "{file}");
    }
}

/// T §10.6 step 11: the release has no independent provider request clock.
#[test]
fn t10_6_the_release_has_no_request_deadline() {
    assert!(!include_str!("../lib.rs").contains("fn request_duration("));
}

/// T §8.1 "Test builds", §18: a test build differs from a release build only in these files: the
/// test profile file, the test keys, the local stand and the diagnostics. The code that makes a
/// certificate or checks one is in none of them, so both builds have the same.
#[test]
fn t8_1_test_code_stands_only_where_a_test_needs_it() {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            if path.is_dir() {
                if name != "tests" {
                    sources(&path, found);
                }
            } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
                found.push(path);
            }
        }
    }
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for package in std::fs::read_dir(crates).unwrap() {
        let source = package.unwrap().path().join("src");
        if source.is_dir() {
            sources(&source, &mut files);
        }
    }
    let read = |path: &PathBuf| std::fs::read_to_string(path).unwrap();
    let named = |path: &PathBuf| {
        let relative = path.strip_prefix(crates).unwrap();
        relative.to_str().unwrap().replace("/src/", "/")
    };
    let of_tests: BTreeSet<String> = files
        .iter()
        .filter(|path| read(path).contains("feature = \"test-"))
        .map(named)
        .collect();
    let expected = [
        "sandbox-supervisor/chain.rs",
        "sandbox-supervisor/main.rs",
        "tee-buyer/sdk.rs",
        "tee-deploy-vpsbg/lib.rs",
        "tee-deploy/daughter_chain.rs",
        "tee-deploy/events.rs",
        "tee-deploy/lib.rs",
        "tee-deploy/network.rs",
        "tee-deploy/nitro.rs",
        "tee-deploy/orders.rs",
        "tee-deploy/runtime.rs",
        "tee-deploy/snp_vcek.rs",
        "tee-miner/core.rs",
        "tee-miner/lib.rs",
        "tee-miner/main.rs",
        "tee-miner/probe_tasks.rs",
        "tee-miner/runtime.rs",
        "tee-seller/daughter_tls.rs",
        "tee-seller/lib.rs",
        "tee-seller/main.rs",
        "tee-seller/sandbox.rs",
        "tee-seller/sandbox_run.rs",
    ];
    assert_eq!(of_tests, BTreeSet::from(expected.map(str::to_owned)));
    let certificates = [
        "tee-buyer/lib.rs",
        "tee-miner-provider-api/attested_tls.rs",
        "tee-miner/key_mark.rs",
        "tee-miner/tls.rs",
        "tee-seller/client_key.rs",
        "tee-seller/transport.rs",
    ];
    for file in certificates {
        let path = files.iter().find(|path| named(path) == file).expect(file);
        let text = read(path);
        let does = [
            "ServerCertVerifier for",
            "ClientCertVerifier for",
            "self_signed(",
        ];
        assert!(does.iter().any(|does| text.contains(does)), "{file}");
        assert!(!of_tests.contains(file), "{file}");
    }
}

/// T §5: the secret keys are wiped in the memory that held them when they are released.
#[test]
fn t5_the_secret_keys_are_wiped_when_they_are_released() {
    /// The bytes of `value` before and after it is dropped in its place.
    fn dropped<T>(value: T) -> [Vec<u8>; 2] {
        let mut place = std::mem::MaybeUninit::new(value);
        let bytes = place.as_ptr().cast::<u8>();
        // The place stays allocated, and neither type has padding, so both reads are of
        // initialized bytes.
        let read = || unsafe { std::slice::from_raw_parts(bytes, size_of::<T>()) }.to_vec();
        let before = read();
        unsafe { place.assume_init_drop() };
        [before, read()]
    }
    let holds = |bytes: &[u8], part: &[u8]| bytes.windows(part.len()).any(|found| found == part);
    let keys = crate::crypto::Keys::from_test_bytes([0x5a; 32], [0x5b; 32]);
    let public = keys.sign_public;
    let [before, after] = dropped(keys);
    assert!(holds(&before, &[0x5a; 32]) && !holds(&after, &[0x5a; 32]));
    assert!(holds(&after, &public), "only the secret part is wiped");
}

/// T §16: the secrets that the miner keeps for a restart, a seller program's data and state and the
/// owner's provider keys, are held only in types that wipe them on release.
#[test]
fn t16_the_kept_secrets_are_wiped_when_they_are_released() {
    fn wiped<'a>(_: impl IntoIterator<Item = &'a (impl zeroize::ZeroizeOnDrop + 'a)>) {}
    let kept = crate::ToolData {
        bytes: Zeroizing::new(vec![1]),
        seq: 1,
    };
    wiped([&kept.bytes]);
    let identity: Option<crate::Identity> = None;
    if let Some(identity) = &identity {
        wiped(identity.credentials.values().map(|kept| &kept.bytes));
        wiped(
            identity
                .tool_data
                .values()
                .flatten()
                .map(|(_, kept)| &kept.bytes),
        );
        wiped(identity.tool_state.values());
    }
}

/// T §11.2: `check_profile` is called at the start for every profile of a plugin, not only for its
/// first one, and one refused profile refuses the start.
#[test]
fn t11_2_every_profile_of_a_plugin_is_checked_at_the_start() {
    let check = |paths: [&str; 3]| {
        let profile = |path: &str| {
            json!({"plugin":"openai-chat-completions", "origins":{"api":"https://api.example.com"},
                "params":{"base_path":path}, "request_overrides":{}, "max_concurrent":1,
                "data_policy":"unspecified",
                "models":{"canonical":{"provider_model":"model", "reported":["model"]}}})
        };
        let [first, second, third] = paths.map(profile);
        let profiles = json!({"v":1,"profiles":{"first":first,"second":second,"third":third}});
        Miner::check(
            profiles.to_string().as_bytes(),
            vec!["seller".to_owned()],
            crate::runtime::plugins(),
        )
    };
    check(["/v1", "/v2", "/v3"]).unwrap();
    for bad in 0..3 {
        let mut paths = ["/v1", "/v2", "/v3"];
        paths[bad] = "/v1/../admin";
        let refused = check(paths).unwrap_err();
        assert!(
            refused.contains("an OpenAI-compatible profile needs"),
            "{refused}"
        );
    }
}

/// T §11.1: a plugin that waits for its provider holds only its own request: another request of
/// the same session, the status and an auxiliary call of the plugin go on meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t11_1_a_waiting_prepare_blocks_no_other_work() {
    let harness = Harness::with_limit(2).await;
    let (operator, sign, kem) = harness.activate().await;
    let held = harness.infer("hold_prepare", [0x75; 32]);
    let others = async {
        harness.provider.preparing.notified().await;
        let other = harness.infer("success", [0x76; 32]).await;
        assert_eq!(other.status(), 200);
        other.bytes().await.unwrap();
        let credential = secret_request(
            &operator,
            sign,
            kem,
            "provider_credential",
            DUMMY,
            3,
            br#"{"token":"dummy-key-two"}"#,
        );
        let activated = harness.operator.post(harness.operator_url("/v1/secrets"));
        let activated = activated.json(&credential).send().await.unwrap();
        assert_eq!(activated.status(), 200);
        assert_eq!(harness.status().await["last_seq"], 3);
        harness.provider.prepare_release.add_permits(1);
        harness.provider.release.add_permits(1);
    };
    let both = async { tokio::join!(held, others) };
    let both = tokio::time::timeout(Duration::from_secs(30), both).await;
    let (held, ()) = both.expect("the other work goes on");
    assert_eq!(held.status(), 200);
}

/// T §10.10: the miner has no chain reader and no market account: nothing that reads the chain or
/// holds a deal is a dependency of the program.
#[test]
fn t10_10_the_miner_has_no_chain_reader() {
    let manifest = include_str!("../../Cargo.toml");
    let program = manifest.split("[dependencies]").nth(1).unwrap();
    let program = program.split("[dev-dependencies]").next().unwrap();
    // T 10.8 shares the G12 codec. Its native dependencies must remain hash functions only.
    let codec = include_str!("../../../tee-market-api/Cargo.toml");
    let native = codec
        .split_once(r#"[target.'cfg(not(target_arch = "wasm32"))'.dependencies]"#)
        .unwrap()
        .1
        .split("[dev-dependencies]")
        .next()
        .unwrap();
    assert_eq!(
        native
            .lines()
            .filter_map(|line| line.split_once(" = ").map(|(name, _)| name))
            .collect::<Vec<_>>(),
        ["blake3", "sha2"]
    );
    let program = program.replace(r#"tee-market-api = { path = "../tee-market-api" }"#, "");
    for part in [
        "avm",
        "seller",
        "buyer",
        "market",
        "sandbox-client",
        "graphql",
    ] {
        assert!(!program.contains(part), "{part}");
    }
}

/// T §§4, 16, 21: the program has the plugins of its release and no other, takes no profile from a
/// file, and of the files that somebody could plant beside it reads only the network release.
#[tokio::test]
async fn t21_the_release_has_its_own_plugins_and_reads_no_planted_profile_or_key() {
    #[cfg(not(feature = "test-certificates"))]
    {
        let plugins = crate::runtime::plugins();
        let names: Vec<_> = plugins.iter().map(|plugin| plugin.name()).collect();
        assert_eq!(names, ["openai-chat-completions", "tinfoil-router"]);
        let profiles = crate::runtime::launch_profiles().await.unwrap();
        assert_eq!(profiles, br#"{"v":1,"profiles":{}}"#);
    }
    let runtime = include_str!("../runtime.rs");
    let test_build =
        "#[cfg(feature = \"test-certificates\")]\npub(crate) async fn launch_profiles()";
    let (_, own) = runtime.split_once(test_build).unwrap();
    assert_eq!(
        literals(own, "fs::read("),
        [
            "/etc/tee-miner/profiles.json",
            "/etc/tee-miner/network-release.json"
        ]
    );
    assert_eq!(literals(runtime, "fs::read").len(), 2);
    assert_eq!(
        literals(include_str!("../lib.rs"), "fs::read"),
        ["/proc/meminfo", "/proc/self/fd", "/proc/meminfo"]
    );
}

/// T §10.6, step 14: a request stores its receipt and then releases its slot. While nothing can be
/// stored the slot stays busy, and whoever gets the slot can read the receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_6_the_slot_is_free_only_after_the_receipt_is_stored() {
    let harness = Harness::with_limit(1).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let response = harness.infer("hold", [0x77; 32]).await;
    let id = response.headers()["miner-request-id"].to_str().unwrap();
    let id = id.to_owned();
    let miner = harness.miner.clone();
    let (held, holding) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _records = miner.records.lock().unwrap();
        held.send(()).unwrap();
        released.recv().unwrap();
    });
    holding.recv().unwrap();
    let slots = harness.miner.profile(DUMMY).unwrap().slots.clone();
    let mut free = Box::pin(slots.acquire());
    harness.provider.release.add_permits(1);
    let early = tokio::time::timeout(Duration::from_millis(500), &mut free).await;
    assert!(
        early.is_err(),
        "the slot is free before the receipt is stored"
    );
    release.send(()).unwrap();
    let _slot = free.await.unwrap();
    let receipt = format!("http://localhost/v1/receipts/{id}");
    let read = harness.tools[0].get(receipt).send().await.unwrap();
    assert_eq!(read.status(), 200);
    holder.join().unwrap();
}

/// T §16 item 3: environment variables are not read: no product source of the miner and its
/// plugins has a call that reads one. The test market double is no part of a release.
#[test]
fn t16_no_product_source_reads_an_environment_variable() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut read = 0;
    for name in [
        "tee-miner",
        "tee-miner-provider-api",
        "tee-miner-provider-confidential",
        "tee-miner-provider-openai",
        "tee-miner-provider-openrouter",
    ] {
        for entry in std::fs::read_dir(crates.join(name).join("src")).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() || path.ends_with("test_market.rs") {
                continue;
            }
            let source = std::fs::read_to_string(&path).unwrap();
            for call in ["env::var", "env::{", "option_env!", "getenv"] {
                assert!(!source.contains(call), "{}: {call}", path.display());
            }
            read += 1;
        }
    }
    assert!(read >= 5);
}

mod case_rows;

#[tokio::test]
async fn rejected_secrets_leave_sequence_five_available() {
    let h = Harness::start().await;
    let (owner, sign, kem) = h.discover().await;
    let send = |value: &Value| {
        h.operator
            .post(h.operator_url("/v1/secrets"))
            .json(value)
            .send()
    };
    let data = secret_request(&owner, sign, kem, "tool_data", "alpha/wallet", 4, b"saved");
    assert_eq!(send(&data).await.unwrap().status(), 200);
    let grant = |key, seq, token: &str| {
        secret_request(
            &owner,
            sign,
            key,
            "provider_credential",
            DUMMY,
            seq,
            &serde_json::to_vec(&json!({"token":token})).unwrap(),
        )
    };
    let mut changed = grant(kem, 5, "valid");
    changed["sig"] = json!(hex::encode([0; 64]));
    let (_, other) = X25519HkdfSha256::gen_keypair(&mut rand_core::OsRng);
    for (input, status, code) in [
        (changed, 401, "bad_signature"),
        (grant(kem, 4, "valid"), 409, "stale_seq"),
        (
            grant(other.to_bytes().as_slice().try_into().unwrap(), 5, "valid"),
            400,
            "bad_secret",
        ),
        (grant(kem, 5, "refused"), 502, "provider_error"),
    ] {
        assert_error(send(&input).await.unwrap(), status, code).await;
        assert_eq!(h.status().await["last_seq"], 4);
    }
    assert_eq!(send(&grant(kem, 5, "valid")).await.unwrap().status(), 200);
    assert_eq!(h.status().await["last_seq"], 5);
}

#[tokio::test]
async fn proof_after_delivery_accepts_a_late_answer() {
    for delay in [5, 29, 30, 31, 60] {
        let harness = Harness::start().await;
        let (_, sign, _) = harness.activate().await;
        {
            let sent = tokio::time::Instant::now();
            let scenario = "after_body";
            let response = harness.infer(scenario, [0x82; 32]).await;
            let id = response.headers()["miner-request-id"]
                .to_str()
                .unwrap()
                .to_owned();
            assert_eq!(response.bytes().await.unwrap().as_ref(), SUCCESS_SSE);
            harness.provider.proof_started.notified().await;
            assert!(sent.elapsed() < Duration::from_secs(5));
            let reading = harness.receipt(&id, sign);
            tokio::pin!(reading);
            {
                tokio::select! {
                    _=&mut reading=>panic!("receipt preceded proof"),
                    _=tokio::time::sleep_until(sent+Duration::from_secs(delay))=>harness.provider.proof_release.add_permits(1)
                }
            }
            let receipt = reading.await;
            let observed = sent.elapsed().as_secs();
            assert!(
                (delay..=delay + 2).contains(&observed),
                "{delay}: {observed}"
            );
            assert_eq!(receipt["certified"], true);
            let certificate = request_certificate(&receipt["certificate"], sign);
            {
                assert_eq!(certificate.status, 1);
                assert!(harness.provider.saw_peer_certificate.load(Ordering::SeqCst));
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn registration_changes_the_manifest_while_use_and_configuration_do_not() {
    let h = Harness::start().await;
    let mut hashes = std::collections::BTreeSet::new();
    let inspect = async |nonce: u8| {
        let value: Value = h
            .operator
            .post(h.operator_url("/v1/attest"))
            .json(&json!({"nonce":hex::encode([nonce;32])}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let data = checked_dummy_manifest(&h, &value, nonce);
        let digest = Sha256::digest(&data);
        let status = h.status().await;
        assert_eq!(status["key_manifest_hash"], hex::encode(digest));
        assert_eq!(
            serde_json::from_slice::<Value>(&data).unwrap(),
            status["key_manifest"]
        );
        hex::encode(digest)
    };
    assert!(hashes.insert(inspect(1).await));
    let (operator, _, _) = h.activate().await;
    let bound = inspect(2).await;
    assert!(hashes.insert(bound.clone()));
    h.configure_probes(&operator, 11).await;
    assert_eq!(inspect(3).await, bound);
    h.infer("success", [0x41; 32]).await.bytes().await.unwrap();
    assert_eq!(inspect(4).await, bound);
    for (i, key) in ["22", "31", "45"].into_iter().enumerate() {
        let result = h.tools[0]
            .put("http://localhost/v1/tool/keys/wallet_ed25519")
            .json(&json!({"value":key.repeat(32)}))
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), 200);
        let hash = inspect(5 + i as u8).await;
        assert!(hashes.insert(hash.clone()));
        let same = h.tools[0]
            .put("http://localhost/v1/tool/keys/wallet_ed25519")
            .json(&json!({"value":key.repeat(32)}))
            .send()
            .await
            .unwrap();
        assert_eq!(same.status(), 200);
        assert_eq!(inspect(8 + i as u8).await, hash);
    }
    for (nonce, name, key) in [(12, "tls_spki_sha256", "5a"), (13, "wallet_ed25519", "45")] {
        let response = h
            .seller
            .put(format!("http://localhost/v1/tool/keys/{name}"))
            .json(&json!({"value":key.repeat(32)}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(hashes.insert(inspect(nonce).await));
    }
    let status = h.status().await;
    assert_eq!(
        status["key_manifest"]["tools"]["seller"],
        json!({"tls_spki_sha256":"5a".repeat(32),"wallet_ed25519":"45".repeat(32)})
    );
}

#[tokio::test]
async fn each_operator_body_has_an_exact_inclusive_size_boundary() {
    use tower::ServiceExt as _;
    let h = Harness::start().await;
    for (verb, path, json, bound) in [
        ("POST", "/v1/attest", json!({}), 65536),
        ("PUT", "/v1/operator", json!({}), 65536),
        (
            "POST",
            "/v1/secrets",
            json!({"kind":"tool_data","target":"seller/name"}),
            65536,
        ),
        ("POST", "/v1/secrets", json!({"kind":"handoff"}), 2 << 20),
        (
            "POST",
            "/v1/secrets",
            json!({"kind":"tool_data","target":"seller/config"}),
            2 << 20,
        ),
        ("POST", "/v1/import/start", json!({}), 2 << 20),
    ] {
        for excess in [0, 1] {
            let mut body = serde_json::to_vec(&json).unwrap();
            body.resize(bound + excess, b' ');
            let request = http::Request::builder()
                .method(verb)
                .uri(path)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body))
                .unwrap();
            let reply = h
                .miner
                .clone()
                .operator_router()
                .oneshot(request)
                .await
                .unwrap();
            if excess == 1 {
                assert_eq!(reply.status(), 413, "{path} {json}");
                let error: Value = serde_json::from_slice(
                    &axum::body::to_bytes(reply.into_body(), 65536)
                        .await
                        .unwrap(),
                )
                .unwrap();
                assert_eq!(error["error"]["code"], "too_large");
            } else {
                assert_ne!(reply.status(), 413, "{path} {json}");
            }
            assert_eq!(h.status().await["last_seq"], 0);
        }
    }
}

#[tokio::test]
async fn discovery_calls_return_the_whole_limit_even_after_thirty_seconds() {
    let h = Harness::start().await;
    let (operator, sign, kem) = h.discover().await;
    for (token, status, elapsed) in [
        ("discovery_max", 200, 0),
        ("discovery_over", 502, 0),
        ("discovery_after_29", 200, 29),
        ("discovery_after_31", 200, 31),
    ] {
        let old = h.status().await["last_seq"].as_u64().unwrap();
        let credential = secret_request(
            &operator,
            sign,
            kem,
            "provider_credential",
            DUMMY,
            old + 1,
            json!({"token":token}).to_string().as_bytes(),
        );
        let send = h
            .operator
            .post(h.operator_url("/v1/secrets"))
            .json(&credential)
            .send();
        let result = if elapsed == 0 {
            send.await.unwrap()
        } else {
            super::router::on_test_clock(async {
                let begin = tokio::time::Instant::now();
                let result = send.await.unwrap();
                assert!(
                    (elapsed..=elapsed + 4).contains(&begin.elapsed().as_secs()),
                    "{token}: {:?}",
                    begin.elapsed()
                );
                result
            })
            .await
        };
        assert_eq!(result.status(), status, "{token}");

        assert_eq!(h.status().await["last_seq"], old + u64::from(status == 200));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn the_signed_scripted_request_matches_the_received_method_target_and_bytes() {
    let harness = Harness::start().await;
    harness.activate().await;
    let response = harness.infer("signed_wire", [0x6a; 32]).await;
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
    let seen = harness.provider.signed_wire.lock().unwrap();
    let [(head, body)] = seen.as_slice() else {
        panic!("one authenticated POST")
    };
    let mut rows = head.lines();
    assert_eq!(rows.next(), Some("POST /infer HTTP/1.1"));
    let parts: Vec<_> = rows
        .filter_map(|row| row.split_once(':'))
        .map(|(k, v)| (k.to_ascii_lowercase(), v.strip_prefix(' ').unwrap_or(v)))
        .collect();
    let fields = parts
        .iter()
        .cloned()
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(fields.len(), parts.len());
    assert_eq!(
        fields.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "accept-encoding",
            "authorization",
            "content-length",
            "content-type",
            "host",
            "user-agent",
            "x-channel",
            "x-mode",
            "x-test-mac"
        ]
    );
    assert_eq!(fields["accept-encoding"], "identity");
    assert_eq!(
        fields["user-agent"],
        concat!("tee-miner/", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(fields["content-type"], "application/json");
    assert_eq!(fields["x-channel"], "blue  green");
    assert!(fields["host"].starts_with("localhost:"));
    assert_eq!(fields["authorization"], "Bearer dummy-key-one");
    assert_eq!(fields["content-length"], body.len().to_string());
    assert_eq!(fields["x-mode"], "MiXeD");
    assert_eq!(
        body.as_slice(),
        br#"{ "z" : 7, "scenario" : "signed_wire", "model" : "provider/model", "stream" : true, "a" : [ 1, 2 ] }"#
    );
    let mut canonical = format!(
        "POST /infer\ncontent-type:{}\nx-channel:{}\nx-mode:{}\n\n",
        fields["content-type"], fields["x-channel"], fields["x-mode"]
    )
    .into_bytes();
    canonical.extend_from_slice(body);
    assert_eq!(
        hex::encode(scripted_request_mac(&canonical)),
        fields["x-test-mac"]
    );
    assert_eq!(
        serde_json::from_slice::<Value>(body).unwrap()["scenario"],
        "signed_wire"
    );
}

#[tokio::test]
async fn the_parser_finishes_at_the_body_limit_even_after_a_late_helper_call() {
    let h = Harness::start().await;
    let (_, sign, _) = h.activate().await;
    for (n, kind) in ["limit", "overflow", "early", "late"]
        .into_iter()
        .enumerate()
    {
        let scenario = format!("response_check_{kind}");
        super::router::on_test_clock(async {
            let response = h.infer(&scenario, [n as u8; 32]).await;
            let id = response.headers()["miner-request-id"]
                .to_str()
                .unwrap()
                .to_string();
            response.bytes().await.unwrap();
            let receipt = h.receipt(&id, sign).await;
            let outcome = h.provider.parser_sizes.lock().unwrap().pop().unwrap();
            let size = match kind {
                "limit" => Some(4 * 1024 * 1024),
                "early" | "late" => Some(1),
                _ => None,
            };
            assert_eq!(outcome.ok(), size);
            assert_eq!(receipt["certified"], size.is_some());
            assert_eq!(
                request_certificate(&receipt["certificate"], sign).status,
                if size.is_some() { 1 } else { 4 }
            );
        })
        .await;
    }
}

#[tokio::test]
async fn a_missing_session_refuses_inference_and_spend_before_provider_work() {
    let harness = Harness::start().await;
    let operator = SigningKey::from_bytes(&[0x17; 32]);
    let binding = owner_binding::signed_operator_request(&operator, &harness.status().await);
    assert_eq!(
        harness
            .operator
            .put(harness.operator_url("/v1/operator"))
            .json(&binding)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let answer = harness.infer("success", [0x21; 32]).await;
    assert!(!answer.headers().contains_key("miner-request-id"));
    assert_error(answer, 503, "not_ready").await;
    assert!(harness.provider.inputs.lock().unwrap().is_empty());

    let harness = Harness::start().await;
    harness.activate().await;
    let profile = harness.miner.profile(DUMMY).unwrap();
    assert!(profile.session.write().unwrap().take().is_some());
    let before = harness.provider.inputs.lock().unwrap().clone();
    let report = harness
        .operator
        .get(harness.operator_url(&format!("/v1/purchase-report?profile={DUMMY}")))
        .send()
        .await
        .unwrap();
    assert!(!report.headers().contains_key("miner-request-id"));
    assert_error(report, 503, "not_ready").await;
    assert_eq!(*harness.provider.inputs.lock().unwrap(), before);
    assert!(harness
        .provider
        .management_requests
        .lock()
        .unwrap()
        .is_empty());
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 0);
}
