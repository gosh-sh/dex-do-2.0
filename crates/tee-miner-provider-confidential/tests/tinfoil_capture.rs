use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use http::Method;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tee_miner_provider_api::{
    ModelEntry, OperationHandle, Origins, PluginError, ProviderPlugin, QualifiedPreparation,
    Request, SessionRef,
};
use tee_miner_provider_confidential::{TinfoilRouter, TINFOIL_EXPORTER_LABEL};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

const HOST: &str = "api.provider.test";
const ENDPOINT: &str = "https://api.provider.test/v1";
const MODEL: &str = "gpt-oss-120b";
const ATTESTATION: &[u8] = include_bytes!(
    "../../tee-confidential-verify/tests/fixtures/tinfoil-router-v3/attestation.json"
);
const PROXY: &[u8] =
    include_bytes!("../../tee-confidential-verify/tests/fixtures/tinfoil-router-v3/proxy.json");
/// The challenge that the recorded genuine router attestation answers.
const NONCE: &str = "3391921916b7d120235c4e80c9be294eef9acbf0a6c9141be5e815f48194862c";

async fn exchange(
    tls: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    response: &[u8],
) -> String {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let byte = tls.read_u8().await.unwrap();
        request.push(byte);
        assert!(request.len() < 4096);
    }
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        response.len()
    );
    tls.write_all(head.as_bytes()).await.unwrap();
    tls.write_all(response).await.unwrap();
    String::from_utf8(request).unwrap()
}

/// Technical section 17: a provider that accepts the connection or a request of
/// the qualification and stays silent is waited for; its broken connection ends
/// the qualification.
#[tokio::test]
async fn tinfoil_qualification_ends_with_the_connection_of_a_silent_provider() {
    for answered in 0..3 {
        let generated = rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).unwrap();
        let cert = generated.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der());
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into())
            .unwrap();
        let accept = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let live_tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let pool = reqwest::Client::builder()
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_der(cert.as_ref()).unwrap())
            .resolve(HOST, address)
            .https_only(true)
            .no_proxy()
            .tls_info(true)
            .build()
            .unwrap();
        let profile = tee_miner_provider_openai::profile(ENDPOINT).unwrap();
        let origins = Origins::with_client(&profile, [0; 32], pool)
            .unwrap()
            .with_live_tls(live_tls, address);
        let (silent, waiting) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let mut s = accept.accept(s).await.unwrap();
            exchange(&mut s, br#"{"data":[{"id":"exact-model"}]}"#).await;
            s.shutdown().await.unwrap();
            let (s, _) = listener.accept().await.unwrap();
            if answered == 0 {
                silent.send(()).unwrap();
                let _held = s;
                return std::future::pending::<()>().await;
            }
            let mut s = accept.accept(s).await.unwrap();
            if answered == 2 {
                exchange(&mut s, ATTESTATION).await;
            }
            // The next request arrived and gets no answer.
            s.read_u8().await.unwrap();
            silent.send(()).unwrap();
            let _held = s;
            std::future::pending::<()>().await;
        });
        let key = serde_json::to_vec(&json!({"base_url":ENDPOINT,"api_key":"test-key"})).unwrap();
        let session = TinfoilRouter
            .activate(&origins, &profile, Zeroizing::new(key))
            .await
            .unwrap();
        let task = tokio::spawn(async move {
            let model = ModelEntry {
                canonical: "exact-model".to_owned(),
                provider_model: "exact-model".to_owned(),
            };
            let result = TinfoilRouter
                .qualify_with_state(&origins, &profile, &session, &model, &[7; 32])
                .await;
            result.map(|_| ())
        });
        waiting.await.unwrap();
        // The former bound of 30 s passes twice while the provider is silent.
        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_secs(60)).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(!task.is_finished(), "given up after {answered}");
        tokio::time::resume();
        server.abort();
        assert!(matches!(
            task.await.unwrap(),
            Err(PluginError::Transport(_))
        ));
    }
}

#[tokio::test]
async fn tinfoil_qualification_reads_both_answers_on_the_retained_tls_connection() {
    let generated = rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).unwrap();
    let cert = generated.cert.der().clone();
    let server_key =
        rustls::pki_types::PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der());
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], server_key.into())
        .unwrap();
    let accept = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let live_tls = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let pool = reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_der(cert.as_ref()).unwrap())
        .resolve(HOST, address)
        .https_only(true)
        .no_proxy()
        .tls_info(true)
        .build()
        .unwrap();
    let profile = tee_miner_provider_openai::profile(ENDPOINT).unwrap();
    let origins = Origins::with_client(&profile, [0; 32], pool)
        .unwrap()
        .with_live_tls(live_tls, address);
    let server = tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let mut s = accept.accept(s).await.unwrap();
        let request = exchange(&mut s, br#"{"data":[{"id":"gpt-oss-120b"}]}"#).await;
        assert!(request.starts_with("GET /v1/models HTTP/1.1"));
        assert!(request
            .to_ascii_lowercase()
            .contains("authorization: bearer test-key"));
        s.shutdown().await.unwrap();

        let (s, _) = listener.accept().await.unwrap();
        let mut s = accept.accept(s).await.unwrap();
        let request = exchange(&mut s, ATTESTATION).await;
        assert!(request.starts_with(&format!(
            "GET /.well-known/tinfoil-attestation?nonce={NONCE} HTTP/1.1"
        )));
        assert!(!request.to_ascii_lowercase().contains("authorization:"));
        let request = exchange(&mut s, PROXY).await;
        assert!(request.starts_with("GET /.well-known/tinfoil-proxy HTTP/1.1"));
        assert!(!request.to_ascii_lowercase().contains("authorization:"));
        let mut exporter = [0; 32];
        s.get_ref()
            .1
            .export_keying_material(&mut exporter, TINFOIL_EXPORTER_LABEL, None)
            .unwrap();

        // The harmless next request uses the returned live connection.
        let request = exchange(&mut s, b"{}").await;
        assert!(request.starts_with("GET /test-retained HTTP/1.1"));
        exporter
    });

    let plugin = TinfoilRouter;
    let challenge: [u8; 32] = hex::decode(NONCE).unwrap().try_into().unwrap();
    let credential = Zeroizing::new(
        serde_json::to_vec(&json!({"base_url":ENDPOINT,"api_key":"test-key"})).unwrap(),
    );
    let session = plugin
        .activate(&origins, &profile, credential)
        .await
        .unwrap();
    let model = ModelEntry {
        canonical: MODEL.to_owned(),
        provider_model: MODEL.to_owned(),
    };
    let (mut qualified, state) = plugin
        .qualify_with_state(&origins, &profile, &session, &model, &challenge)
        .await
        .unwrap();
    let capture: Value = serde_json::from_slice(&qualified.evidence).unwrap();
    assert_eq!(capture["nonce"], NONCE);
    let (attestation, proxy) =
        tee_confidential_verify::reduce_tinfoil_answers(ATTESTATION, PROXY, MODEL).unwrap();
    for (field, expected) in [("attestation_base64", attestation), ("proxy_base64", proxy)] {
        let raw = STANDARD.decode(capture[field].as_str().unwrap()).unwrap();
        assert_eq!(raw, expected);
    }
    assert_eq!(
        STANDARD
            .decode(
                capture["live_tls_leaf_certificate_der_base64"]
                    .as_str()
                    .unwrap()
            )
            .unwrap(),
        cert.as_ref()
    );
    assert_eq!(
        qualified.session_descriptor,
        tee_confidential_verify::tinfoil_session_descriptor(&qualified.evidence).unwrap()
    );
    assert_eq!(qualified.connection.peer_certificate(), cert.as_ref());
    let retained = qualified
        .connection
        .send_qualified(Request {
            origin: "api".to_owned(),
            subdomain: None,
            method: Method::GET,
            path: "/test-retained".to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(retained.0.status, 200);
    assert_eq!(*qualified.connection.exporter(), server.await.unwrap());

    let operation = || {
        OperationHandle::new(
            [2; 32],
            SessionRef {
                key_origin: session.key_origin,
                key_id: None,
            },
        )
    };
    let body = || {
        json!({"model":MODEL,"messages":[{"role":"user","content":"private"}],
            "user_cache_secret":"the buyer's own"})
    };
    let session_sha256: [u8; 32] = Sha256::digest(&qualified.session_descriptor).into();
    let mut state = state.unwrap();
    let mut secrets = Vec::new();
    for (digest, accepted) in [([9; 32], false), (session_sha256, true)] {
        // Another qualified session's digest never prepares on this handle.
        let preparation = QualifiedPreparation {
            state: Some(state.as_mut()),
            session_sha256: &digest,
            instance_sha256: &[0; 32],
            upstream_key: &[1; 32],
        };
        let prepared = plugin
            .prepare_qualified(
                &origins,
                &profile,
                &session,
                &model,
                preparation,
                body(),
                false,
                0,
                operation(),
            )
            .await;
        assert_eq!(prepared.is_ok(), accepted);
        if let Ok(prepared) = prepared {
            let sent: Value = serde_json::from_slice(&prepared.request.body).unwrap();
            secrets.push(sent["user_cache_secret"].as_str().unwrap().to_owned());
        }
    }
    // The prompt cache of a qualified session is shared with nobody: not with
    // the holder of the account key, who does not know the secret.
    assert_eq!(URL_SAFE_NO_PAD.decode(&secrets[0]).unwrap().len(), 32);
    // Protected plaintext never goes to a stage beside the exact model.
    let mut search = body();
    search["web_search_options"] = json!({});
    let mut file = body();
    file["messages"][0]["content"] =
        json!([{"type":"text","text":"private"},{"type":"file","file":{"file_data":"private"}}]);
    // The converter reads every message, not only the last one.
    let mut earlier = file.clone();
    earlier["messages"]
        .as_array_mut()
        .unwrap()
        .push(json!({"role":"user","content":"private"}));
    let mut image = body();
    image["messages"][0]["content"] =
        json!([{"type":"image_url","image_url":{"url":"data:image/png;base64,AA=="}}]);
    for (body, accepted) in [
        (search, false),
        (file, false),
        (earlier, false),
        (image, true),
    ] {
        let preparation = QualifiedPreparation {
            state: Some(state.as_mut()),
            session_sha256: &session_sha256,
            instance_sha256: &[0; 32],
            upstream_key: &[1; 32],
        };
        let prepared = plugin
            .prepare_qualified(
                &origins,
                &profile,
                &session,
                &model,
                preparation,
                body,
                false,
                0,
                operation(),
            )
            .await;
        assert_eq!(prepared.is_ok(), accepted);
        if let Ok(prepared) = prepared {
            let sent: Value = serde_json::from_slice(&prepared.request.body).unwrap();
            assert_eq!(
                sent["user_cache_secret"], secrets[0],
                "one session, one cache"
            );
        }
    }
    // Ordinary inference stays the standard protocol.
    assert!(plugin
        .prepare(
            &origins,
            &profile,
            &session,
            &model,
            body(),
            false,
            0,
            operation()
        )
        .await
        .is_ok());
}

/// GOSH Sandbox X6: the adapter serves only its exact canonical endpoint, so
/// no other identifier of the same origin and path is a protected provider.
#[test]
fn tinfoil_serves_only_its_exact_endpoint() {
    let mut profile = tee_miner_provider_openai::profile(ENDPOINT).unwrap();
    assert!(TinfoilRouter.check_profile(&profile).is_ok());
    profile.id = "https://api.provider.test/v2".to_owned();
    assert!(TinfoilRouter.check_profile(&profile).is_err());
}
