//! Literal §18.7 boundary check: a second protocol arrives from a separate crate
//! and uses the existing miner constructor and HTTP APIs without core changes.
use super::*;

const NDJSON: &[u8] = b"{\"event\":\"delta\",\"text\":\"hello\"}\n{\"event\":\"completed\",\"id\":\"fixture-generation\",\"model\":\"provider/model\",\"usage\":{ \"input\":5, \"output\":7 }}\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_provider_crate_uses_existing_core_with_a_different_protocol() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let certificate = cert.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate.clone()], key.into())
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let provider = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let provider_address = provider.local_addr().unwrap();
    let provider_task = tokio::spawn(async move {
        // The channel probe after activation (technical section 10.9) arrives
        // on its own connection and is answered like the tool request.
        loop {
            let (stream, _) = provider.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            let mut incoming = Vec::new();
            let mut chunk = [0u8; 4096];
            let (end, length) = loop {
                if let Some(end) = incoming.windows(4).position(|part| part == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&incoming[..end]);
                    assert!(head.starts_with("POST /fixture/ndjson HTTP/1.1"));
                    assert!(head.lines().any(|line| line
                        .eq_ignore_ascii_case("authorization: Bearer fixture-provider-key")));
                    let length: usize = head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|value| value.trim().parse().ok())
                        })
                        .unwrap();
                    break (end + 4, length);
                }
                let read = stream.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0);
                incoming.extend_from_slice(&chunk[..read]);
            };
            while incoming.len() < end + length {
                let read = stream.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0);
                incoming.extend_from_slice(&chunk[..read]);
            }
            let body: Value = serde_json::from_slice(&incoming[end..end + length]).unwrap();
            let probe = body["prompt"] == "probe";
            if !probe {
                assert_eq!(
                    body,
                    json!({"model":"provider/model", "prompt":"hi", "stream":true})
                );
            }
            stream
            .write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", NDJSON.len()).as_bytes())
            .await
            .unwrap();
            stream.write_all(NDJSON).await.unwrap();
            stream.flush().await.unwrap();
            if !probe {
                return;
            }
        }
    });
    let provider_client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_info(true)
        .add_root_certificate(reqwest::Certificate::from_der(certificate.as_ref()).unwrap())
        .resolve("localhost", provider_address)
        .build()
        .unwrap();
    let profiles = json!({"v":1,"profiles":{"fixture":{
        "plugin":"fixture", "origins":{"api":format!("https://localhost:{}",provider_address.port())},
        "params":{}, "data_policy":"unspecified",
        "models":{"canonical":{"provider_model":"provider/model","reported":["provider/model"]}}
    }}});
    let miner = Miner::new_for_test(
        &serde_json::to_vec(&profiles).unwrap(),
        vec!["tool".into()],
        vec![Box::new(tee_miner_provider_fixture::Fixture)],
        Arc::new(MockAttestor::default()),
        provider_client,
    )
    .unwrap();
    let operator_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let operator_address = operator_listener.local_addr().unwrap();
    let operator_router = miner.clone().operator_router();
    let operator_task = tokio::spawn(async move {
        axum::serve(operator_listener, operator_router)
            .await
            .unwrap();
    });
    let temporary = super::socket_directory();
    let socket = temporary.path().join("fixture.sock");
    let tool_listener = UnixListener::bind(&socket).unwrap();
    let tool_router = miner.tool_router("tool");
    let tool_task = tokio::spawn(async move {
        axum::serve(tool_listener, tool_router).await.unwrap();
    });
    let operator_client = reqwest::Client::builder().no_proxy().build().unwrap();
    let tool_client = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(socket)
        .build()
        .unwrap();
    let url = format!("http://{operator_address}");
    let status: Value = operator_client
        .get(format!("{url}/v1/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sign = decode32(status["key_manifest"]["sign"].as_str().unwrap());
    let kem = decode32(status["key_manifest"]["kem"].as_str().unwrap());
    let operator = SigningKey::from_bytes(&[0x17; 32]);
    assert_eq!(
        operator_client
            .put(format!("{url}/v1/operator"))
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
        "fixture",
        1,
        b"fixture-provider-key",
    );
    assert_eq!(
        operator_client
            .post(format!("{url}/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let context = [0xe8; 32];
    let original_request = br#"{ "prompt":"hi" }"#;
    let response = tool_client
        .post(format!(
            "http://localhost/v1/infer?profile=fixture&model=canonical&context={}&stream=true",
            hex::encode(context)
        ))
        .header("content-type", "application/json")
        .body(original_request.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "application/x-ndjson");
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(response.bytes().await.unwrap().as_ref(), NDJSON);
    provider_task.await.unwrap();
    let response: Value = tool_client
        .get(format!("http://localhost/v1/receipts/{id}"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let (payload, receipt) = verify_envelope(response, sign, b"tee-miner/v1/receipt\0");
    assert_eq!(receipt["certified"], true);
    assert_eq!(receipt["complete"], true);
    assert_eq!(receipt["profile"], "fixture");
    assert_eq!(receipt["upstream_id"], "fixture-generation");
    assert_eq!(receipt["input_tokens"], 5);
    assert_eq!(receipt["output_tokens"], 7);
    assert_eq!(
        receipt["request_sha256"],
        hex::encode(Sha256::digest(original_request))
    );
    assert_eq!(
        receipt["response_sha256"],
        hex::encode(Sha256::digest(NDJSON))
    );
    assert_eq!(
        serde_json::from_slice::<RawEnvelopeFields>(&payload)
            .unwrap()
            .usage
            .unwrap()
            .get(),
        r#"{ "input":5, "output":7 }"#
    );
    // Technical sections 10.8 and 12.3: the second protocol's response carries
    // its own request certificate.
    let certificate = request_certificate(&receipt["certificate"], sign);
    assert_eq!(certificate.context, context);
    assert_eq!(
        certificate.model_hash,
        <[u8; 32]>::from(Sha256::digest(b"canonical"))
    );
    assert_eq!(
        (certificate.status, certificate.input, certificate.output),
        (1, 5, 7)
    );
    for (client, base) in [
        (&operator_client, url.as_str()),
        (&tool_client, "http://localhost"),
    ] {
        let reply = client
            .get(format!("{base}/v1/purchase-report?profile=fixture"))
            .send()
            .await
            .unwrap();
        assert_error(reply, 409, "unsupported").await;
    }
    operator_task.abort();
    tool_task.abort();
}

/// Technical section 11.2, rule 2: the fixture's request carries its key, so
/// its decoder replaces every whole occurrence of the key, also one split
/// between fragments, in the body and the `Content-Type` that it forwards.
#[tokio::test]
async fn fixture_decoder_replaces_its_key() {
    let key = "fixture-provider-key";
    let profile = Profile {
        id: "fixture".into(),
        origins: [("api".to_owned(), "https://localhost".to_owned())].into(),
        params: json!({}),
        region: None,
        data_policy: Some("unspecified".into()),
        request_overrides: None,
    };
    let net = Origins::new(&profile, [0; 32]).unwrap();
    let fixture = tee_miner_provider_fixture::Fixture;
    let credential = Zeroizing::new(key.as_bytes().to_vec());
    let session = fixture.activate(&net, &profile, credential).await.unwrap();
    let model = ModelEntry {
        canonical: "canonical".into(),
        provider_model: "provider/model".into(),
    };
    let operation = tee_miner_provider_api::OperationHandle::new(
        [0; 32],
        SessionRef {
            key_origin: KeyOrigin::Operator,
            key_id: None,
        },
    );
    let body = json!({"prompt":"hi"});
    let prepared = fixture
        .prepare(&net, &profile, &session, &model, body, true, 0, operation)
        .await
        .unwrap();
    let mut decoder = prepared.decoder.expect("the key decoder");
    let wire = format!("{{\"text\":\"{key}\"}}\n{{\"text\":\"{key}\"}}\n");
    // The second fragment begins inside the second key.
    let (first, second) = wire.as_bytes().split_at(wire.len() - 10);
    let mut out = Vec::new();
    for part in [first, second] {
        out.extend_from_slice(&decoder.decode(Bytes::copy_from_slice(part)).unwrap());
    }
    out.extend_from_slice(&decoder.finish().unwrap());
    assert_eq!(out, wire.replace(key, "[REDACTED]").as_bytes());
    let value = header::HeaderValue::from_str(&format!("application/x-ndjson; key={key}")).unwrap();
    assert_eq!(
        decoder.content_type(value).unwrap(),
        "application/x-ndjson; key=[REDACTED]"
    );
}

/// Technical section 11.2, rule 9: every NDJSON record of the fixture ends with a newline, so a
/// fragment left after the terminal `completed` record is an unfinished record: the response is
/// an error and not terminated.
#[tokio::test]
async fn fixture_parser_rejects_an_unfinished_record() {
    struct Ignored;
    impl Progress for Ignored {
        fn content(&mut self) {}
        fn provider_error(&mut self, _: tee_miner_provider_api::ProviderError) {}
        fn terminated(&mut self) {}
    }
    let profile = Profile {
        id: "fixture".into(),
        origins: [("api".to_owned(), "https://localhost".to_owned())].into(),
        params: json!({}),
        region: None,
        data_policy: Some("unspecified".into()),
        request_overrides: None,
    };
    let net = Origins::new(&profile, [0; 32]).unwrap();
    let fixture = tee_miner_provider_fixture::Fixture;
    let credential = Zeroizing::new(b"fixture-provider-key".to_vec());
    let session = fixture.activate(&net, &profile, credential).await.unwrap();
    let model = ModelEntry {
        canonical: "canonical".into(),
        provider_model: "provider/model".into(),
    };
    let head = Head {
        status: 200,
        headers: Default::default(),
        peer_certificate: Bytes::new(),
    };
    for (wire, finished) in [
        (NDJSON.to_vec(), true),
        ([NDJSON, b"{\"event\":"].concat(), false),
    ] {
        let operation = tee_miner_provider_api::OperationHandle::new(
            [0; 32],
            SessionRef {
                key_origin: KeyOrigin::Operator,
                key_id: None,
            },
        );
        let mut prepared = fixture
            .prepare(
                &net,
                &profile,
                &session,
                &model,
                json!({"prompt":"hi"}),
                true,
                0,
                operation,
            )
            .await
            .unwrap();
        let body: Body = Box::pin(futures_util::stream::iter([Bytes::from(wire)]));
        let outcome = prepared
            .parser
            .parse(&net, &session, &head, body, &mut Ignored)
            .await;
        assert_eq!((outcome.terminated, outcome.error), (finished, !finished));
    }
}
