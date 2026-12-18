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
        harness.tools[0]
            .get("http://localhost/v1/tool/data/wallet")
            .header("miner-seq", seen)
            .send()
    };
    assert_error(
        harness.tools[0]
            .get("http://localhost/v1/tool/data/wallet")
            .header("miner-seq", "x")
            .send()
            .await
            .unwrap(),
        400,
        "malformed",
    )
    .await;
    let put = |seq, bytes: &'static [u8]| {
        let request = secret_request(
            &operator,
            sign,
            kem,
            "tool_data",
            "alpha/wallet",
            seq,
            bytes,
        );
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&request)
            .send()
    };
    // The first data ends the wait of a read that has seen none.
    let tool = harness.tools[0].clone();
    let first = tokio::spawn(async move {
        tool.get("http://localhost/v1/tool/data/wallet")
            .header("miner-seq", "0")
            .send()
            .await
            .unwrap()
    });
    // The test's own observation window; the miner has no time of its own.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!first.is_finished());
    assert_eq!(put(2, b"one").await.unwrap().status(), 200);
    let first = first.await.unwrap();
    assert_eq!(first.headers()["miner-seq"], "2");
    assert_eq!(first.bytes().await.unwrap(), "one");
    // A read that has seen sequence 2 waits for a greater one.
    let tool = harness.tools[0].clone();
    let second = tokio::spawn(async move {
        tool.get("http://localhost/v1/tool/data/wallet")
            .header("miner-seq", "2")
            .send()
            .await
            .unwrap()
    });
    let at_once = read("1").await.unwrap();
    assert_eq!(at_once.headers()["miner-seq"], "2");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!second.is_finished());
    assert_eq!(put(3, b"two").await.unwrap().status(), 200);
    let second = second.await.unwrap();
    assert_eq!(second.headers()["miner-seq"], "3");
    assert_eq!(second.bytes().await.unwrap(), "two");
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
        "own_host",
        "own_length",
        "own_agent",
        "network_path",
    ] {
        assert_error(harness.infer(scenario, [0x55; 32]).await, 500, "internal").await;
    }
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
    let certificate = infer_failure(harness.infer("success", [0x63; 32]).await, 429, "busy").await;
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
    let first = harness.infer("success", [0x93; 32]).await;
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
    for (id, key_id) in [(first_id, "dummy-key-one"), (second_id, "dummy-key-two")] {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decoder_output_is_delivered_hashed_and_parsed_instead_of_wire_bytes() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    let response = harness.infer("decode", [0xa2; 32]).await;
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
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
async fn total_deadline_includes_post_body_parser_and_erases_unfinished_outcome() {
    let harness = Harness::with_limit(1).await;
    let (_, sign, _) = harness.activate().await;
    *harness.miner.request_timeout.write().unwrap() = Duration::from_secs(1);
    let response = harness.infer("parser_timeout", [0xb1; 32]).await;
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(response.bytes().await.unwrap().as_ref(), SUCCESS_SSE);
    let receipt = harness.receipt(&id, sign).await;
    assert_eq!(receipt["complete"], true);
    assert_eq!(receipt["certified"], false);
    // Section 12.3: a parser that overruns the total time after a 200 head gives 502.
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
    assert_error(harness.infer("panic", [0xc1; 32]).await, 500, "internal").await;
    assert_eq!(harness.status().await["profiles"][DUMMY]["ready"], true);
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
/// module answer `409 unsupported`." A target other than `<host>:8700`, an empty host included, is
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
    let (valid, wrong_port) = ("miner.example:8700", "miner.example:8701");
    let over = 40 * 1024 + 1;
    for (target, seq, key, len, status, code) in [
        (wrong_port, 2, &operator, 0, 400, "malformed"),
        (":8700", 2, &operator, 0, 400, "malformed"),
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

/// Technical section 9.4, steps 3 and 7: "`seq` cuts off a replay within it". A secret sent while
/// another secret with the same fresh `seq` is still in step 6 (its credential's activation,
/// held by the test) gets no answer until that one ends, then answers `409 stale_seq`; the first
/// one is accepted, and only its value is stored.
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
    let mut second = tokio::spawn(send(&data));
    // The test's own observation window; no bound of the miner is involved.
    assert!(
        tokio::time::timeout(Duration::from_secs(1), &mut second)
            .await
            .is_err(),
        "a secret with the same seq was answered while the first was in step 6"
    );
    harness.provider.activation_release.add_permits(1);
    let first = tokio::time::timeout(Duration::from_secs(30), first)
        .await
        .expect("the first secret is answered after its activation");
    assert_eq!(first.unwrap().unwrap().status(), 200);
    let second = tokio::time::timeout(Duration::from_secs(30), second)
        .await
        .expect("the second secret is answered after the first");
    assert_error(second.unwrap().unwrap(), 409, "stale_seq").await;
    let status = harness.status().await;
    assert_eq!(status["last_seq"], 2);
    assert_eq!(status["profiles"][DUMMY]["key_id"], "hold");
    let response = harness.tools[0]
        .get("http://localhost/v1/tool/data/wallet")
        .send()
        .await
        .unwrap();
    assert_error(response, 404, "not_found").await;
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
    let cases = [
        ("enc", enc[2..].to_owned()),
        ("enc", format!("{enc}00")),
        ("enc", "zz".repeat(32)),
        ("enc", enc.to_uppercase()),
        ("sig", sig[2..].to_owned()),
        ("sig", sig.to_uppercase()),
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
/// (`no_proxy`), redirects are not followed." The ACME client, the miner's other outbound client
/// beside the provider client, connects to its origin directly while `HTTPS_PROXY`, `HTTP_PROXY`
/// and `ALL_PROXY` name a local listener; a client with reqwest's default proxy settings connects
/// to that listener, so the variables are in effect. The test sets process environment
/// variables, so it runs in a child process of its own.
#[test]
fn acme_client_ignores_proxy_variables() {
    const CHILD: &str = "TEE_MINER_TEST_ACME_PROXY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::negative::acme_client_ignores_proxy_variables",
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
    let url = format!("https://localhost:{closed}/directory");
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
        let client = crate::acme::AcmeClient::http_client().unwrap();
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
        br#"{"management_key":"dummy-management","key_limit_usd":1000000}"#,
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

/// T §7.2: the manifest and `report_data` are taken from one state snapshot. A seller program key
/// that changes while the attestation waits for the attestation source does not make the returned
/// manifest differ from the one in `report_data`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_update_during_an_attestation_keeps_its_manifest_and_report_data_together() {
    let harness = Harness::start().await;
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
    let manifest = BASE64
        .decode(evidence["key_manifest"].as_str().unwrap())
        .unwrap();
    let mut data = Sha512::new();
    data.update(b"tee-miner/v1/attest\0");
    data.update([0x6c; 32]);
    data.update(Sha256::digest(&manifest));
    assert_eq!(
        harness.attestor.last_report_data(),
        data.finalize().to_vec()
    );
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
    for scenario in ["error_event", "large_usage"] {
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
        (
            "keys/wallet_ed25519",
            json!({"value":hex::encode([0x22; 32])}),
        ),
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

/// Checks the answer's signature over the M G10 v3 preimage of `body`.
async fn assert_offer_signed(h: &super::seller_endpoints::Endpoints, body: &Value) {
    let response = post_offer(h, body.to_string()).await;
    assert_eq!(response.status(), 200);
    let answer: Value = response.json().await.unwrap();
    let endpoint = super::seller_endpoints::ENDPOINT;
    let mut pre = b"tee-market/v3/offer\0".to_vec();
    pre.extend(hex::decode(body["book"].as_str().unwrap()).unwrap());
    pre.extend(hex::decode(body["wallet_pubkey"].as_str().unwrap()).unwrap());
    for price in body["prices"].as_array().unwrap() {
        pre.extend(price.as_u64().unwrap().to_be_bytes());
    }
    pre.push(endpoint.len() as u8);
    pre.extend(endpoint.as_bytes());
    for field in ["context_length", "add_slots"] {
        pre.extend((body[field].as_u64().unwrap() as u32).to_be_bytes());
    }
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

/// T §8.1 excepts the §10.10 native integers from the 2^53 - 1 bound: a price
/// above it, up to 2^64 - 1, is signed exactly, and 2^64 is `400 malformed`.
#[tokio::test]
async fn offer_prices_take_the_exact_u64_range() {
    let h = offer_seller().await;
    for price in [1u64 << 53, u64::MAX] {
        let mut body = plain_offer();
        body["prices"] = json!([price, price, price]);
        assert_offer_signed(&h, &body).await;
    }
    let mut body = plain_offer();
    body["prices"] = json!([7, 7, 7]);
    let text = body
        .to_string()
        .replace("[7,7,7]", "[18446744073709551616,7,7]");
    assert_error(post_offer(&h, text).await, 400, "malformed").await;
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
