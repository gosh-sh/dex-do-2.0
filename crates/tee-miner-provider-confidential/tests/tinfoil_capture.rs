use base64::{engine::general_purpose::STANDARD, Engine};
use http::Method;
use serde_json::{json, Value};
use std::sync::Arc;
use tee_miner_provider_api::{
    ModelEntry, OperationHandle, Origins, ProviderPlugin, Request, SessionRef,
};
use tee_miner_provider_confidential::{TinfoilCapturePlugin, TINFOIL_EXPORTER_LABEL};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

const HOST: &str = "api.provider.test";
const ENDPOINT: &str = "https://api.provider.test/v1";
const PUBLIC_ATTESTATION: &[u8] = br#"{"format":"test-only","body":"AA=="}"#;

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

#[tokio::test]
async fn tinfoil_public_capture_uses_the_retained_tls_connection_and_refuses_private_prepare() {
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
        let request = exchange(&mut s, br#"{"data":[{"id":"exact-model"}]}"#).await;
        assert!(request.starts_with("GET /v1/models HTTP/1.1"));
        assert!(request
            .to_ascii_lowercase()
            .contains("authorization: bearer test-key"));
        s.shutdown().await.unwrap();

        let (s, _) = listener.accept().await.unwrap();
        let mut s = accept.accept(s).await.unwrap();
        let request = exchange(&mut s, PUBLIC_ATTESTATION).await;
        assert!(request.starts_with("GET /.well-known/tinfoil-attestation HTTP/1.1"));
        assert!(!request.to_ascii_lowercase().contains("authorization:"));
        let mut exporter = [0; 32];
        s.get_ref()
            .1
            .export_keying_material(&mut exporter, TINFOIL_EXPORTER_LABEL, None)
            .unwrap();

        // The harmless second request uses the returned live connection.
        let request = exchange(&mut s, b"{}").await;
        assert!(request.starts_with("GET /test-retained HTTP/1.1"));
        exporter
    });

    let plugin = TinfoilCapturePlugin {
        route_id: "offline-test",
        policy_digest: "test-policy",
    };
    let credential = Zeroizing::new(
        serde_json::to_vec(&json!({"base_url":ENDPOINT,"api_key":"test-key"})).unwrap(),
    );
    let session = plugin
        .activate(&origins, &profile, credential)
        .await
        .unwrap();
    let model = ModelEntry {
        canonical: "exact-model".to_owned(),
        provider_model: "exact-model".to_owned(),
    };
    let mut qualified = plugin
        .qualify(&origins, &profile, &session, &model, &[0; 32])
        .await
        .unwrap();
    let capture: Value = serde_json::from_slice(&qualified.evidence).unwrap();
    assert_eq!(capture["requested_model"], model.canonical);
    let raw = STANDARD
        .decode(capture["raw_attestation_body_base64"].as_str().unwrap())
        .unwrap();
    assert_eq!(raw, PUBLIC_ATTESTATION);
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

    let operation = OperationHandle::new(
        [2; 32],
        SessionRef {
            key_origin: session.key_origin,
            key_id: None,
        },
    );
    assert!(plugin
        .prepare(
            &origins,
            &profile,
            &session,
            &model,
            json!({"prompt":"private"}),
            false,
            operation
        )
        .await
        .is_err());
}
