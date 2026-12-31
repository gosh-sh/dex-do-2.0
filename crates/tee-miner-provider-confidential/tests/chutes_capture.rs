use base64::{engine::general_purpose::STANDARD, Engine};
use http::Method;
use ml_kem::{kem::KeyExport, ml_kem_768::DecapsulationKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc};
use tee_miner_provider_api::{
    ModelEntry, OperationHandle, Origins, Profile, ProviderPlugin, QualifiedPreparation, Request,
    SessionRef,
};
use tee_miner_provider_confidential::{ChutesCapturePlugin, CHUTES_EXPORTER_LABEL};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

const ENDPOINT: &str = "https://api.provider.test/v1";
const CONTROL: &str = "https://control.provider.test";
const NRAS: &str = "https://nras.attestation.nvidia.com";

async fn reply(
    tls: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    expected: &str,
    response: Value,
) {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(tls.read_u8().await.unwrap());
        assert!(request.len() < 4096);
    }
    let request = String::from_utf8(request).unwrap();
    assert_eq!(request.lines().next(), Some(expected));
    let body_length = request
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(": ")?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.parse::<usize>().unwrap())
        })
        .unwrap_or_default();
    assert!(body_length < 4096);
    tls.read_exact(&mut vec![0; body_length]).await.unwrap();

    let body = serde_json::to_vec(&response).unwrap();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    tls.write_all(head.as_bytes()).await.unwrap();
    tls.write_all(&body).await.unwrap();
}

#[tokio::test]
async fn chutes_qualification_retains_private_state_on_the_invocation_socket() {
    let hosts = [
        "api.provider.test",
        "control.provider.test",
        "nras.attestation.nvidia.com",
    ];
    let generated = rcgen::generate_simple_self_signed(hosts.map(str::to_owned).to_vec()).unwrap();
    let certificate = generated.cert.der().clone();
    let server_key =
        rustls::pki_types::PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der());
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], server_key.into())
        .unwrap();
    let accept = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let live_tls = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let profile = Profile {
        id: ENDPOINT.to_owned(),
        origins: BTreeMap::from([
            ("api".to_owned(), "https://api.provider.test".to_owned()),
            ("control".to_owned(), CONTROL.to_owned()),
            ("nras".to_owned(), NRAS.to_owned()),
        ]),
        params: json!({"base_path":"/v1"}),
        region: None,
        data_policy: None,
        request_overrides: None,
    };
    let origins = Origins::new(&profile, [0; 32])
        .unwrap()
        .with_live_tls(live_tls, address);
    let instance_key = DecapsulationKey::from_seed([0x33; 64].into());
    let key_bytes = instance_key.encapsulation_key().to_bytes();
    let key = STANDARD.encode(key_bytes);
    let challenge = [4; 32];
    let nonce = hex::encode([0x51; 32]);
    let mock_nonce = nonce.clone();
    let server = tokio::spawn(async move {
        let mut api = accept
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        reply(
            &mut api,
            "GET /v1/models HTTP/1.1",
            json!({"data":[{"id":"model","chute_id":"chute"}]}),
        )
        .await;
        let mut control = accept
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        reply(&mut control, "GET /e2e/instances/chute HTTP/1.1", json!({"instances":[{"instance_id":"instance","e2e_pubkey":key,"nonces":[mock_nonce]}]})).await;
        let evidence_request = format!(
            "GET /instances/instance/evidence?nonce={} HTTP/1.1",
            hex::encode(challenge)
        );
        reply(&mut control, &evidence_request, json!({"instance_id":"instance","quote":"AA==","certificate":"AA==","gpu_evidence":[{"evidence":"AA=="}]})).await;
        let mut nras = accept
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        reply(
            &mut nras,
            "POST /v4/attest/gpu HTTP/1.1",
            json!([["JWT","synthetic"],{"gpu":"synthetic"}]),
        )
        .await;
        let mut exporter = [0; 32];
        control
            .get_ref()
            .1
            .export_keying_material(&mut exporter, CHUTES_EXPORTER_LABEL, None)
            .unwrap();
        reply(&mut control, "GET /test-retained HTTP/1.1", json!({})).await;
        exporter
    });

    let plugin = ChutesCapturePlugin {
        api_endpoint: ENDPOINT,
        control_origin: CONTROL,
        route_id: "synthetic",
        policy_digest: "synthetic",
        nras_arch: "HOPPER",
    };
    let credential = Zeroizing::new(
        serde_json::to_vec(&json!({"base_url":ENDPOINT,"api_key":"test-key"})).unwrap(),
    );
    let session = plugin
        .activate(&origins, &profile, credential)
        .await
        .unwrap();
    let model = ModelEntry {
        canonical: "model".to_owned(),
        provider_model: "model".to_owned(),
    };
    let (mut qualified, state) = plugin
        .qualify_with_state(&origins, &profile, &session, &model, &challenge)
        .await
        .unwrap();
    let mut state = state.expect("qualification discarded the private invocation state");
    assert!(!qualified.session_descriptor.is_empty());
    for public in [&qualified.evidence, &qualified.session_descriptor] {
        assert!(!public
            .windows(nonce.len())
            .any(|window| window == nonce.as_bytes()));
    }
    assert_eq!(
        qualified.connection.peer_certificate(),
        certificate.as_ref()
    );
    let (head, _) = qualified
        .connection
        .send_qualified(Request {
            origin: "control".to_owned(),
            subdomain: None,
            method: Method::GET,
            path: "/test-retained".to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(head.status, 200);
    assert_eq!(*qualified.connection.exporter(), server.await.unwrap());

    let public: Value = serde_json::from_slice(&qualified.session_descriptor).unwrap();
    assert_eq!(public["origin"], CONTROL);
    assert_eq!(public["instance"], "instance");
    assert_eq!(public["upstream_key"], STANDARD.encode(key_bytes));
    assert_eq!(
        public["exporter_sha256"],
        hex::encode(Sha256::digest(qualified.connection.exporter()))
    );
    let session_sha256 = Sha256::digest(&qualified.session_descriptor).into();
    let instance_sha256 = Sha256::digest(b"instance").into();
    let operation = OperationHandle::new(
        [2; 32],
        SessionRef {
            key_origin: session.key_origin,
            key_id: session.key_id.clone(),
        },
    );
    let body = json!({"model":"model","messages":[{"role":"user","content":"test prompt"}]});
    let no_egress = origins.without_pool();
    let prepared = plugin
        .prepare_qualified(
            &no_egress,
            &profile,
            &session,
            &model,
            QualifiedPreparation {
                state: Some(state.as_mut()),
                session_sha256: &session_sha256,
                instance_sha256: &instance_sha256,
                upstream_key: key_bytes.as_ref(),
            },
            body.clone(),
            false,
            0,
            operation.clone(),
        )
        .await
        .unwrap();
    assert_eq!(prepared.request.origin, "control");
    assert_eq!(prepared.request.path, "/e2e/invoke");
    assert_eq!(prepared.request.method, Method::POST);
    assert!(prepared.request.subdomain.is_none());
    let header = |name: &str| {
        prepared
            .request
            .headers
            .iter()
            .find(|(key, _)| key.as_str() == name)
            .map(|(_, value)| value)
            .unwrap()
    };
    assert_eq!(header("x-chute-id"), "chute");
    assert_eq!(header("x-instance-id"), "instance");
    assert_eq!(header("x-e2e-nonce"), nonce.as_str());
    assert!(header("x-e2e-nonce").is_sensitive());
    assert!(prepared.decoder.is_some());
    assert!(plugin
        .prepare_qualified(
            &no_egress,
            &profile,
            &session,
            &model,
            QualifiedPreparation {
                state: Some(state.as_mut()),
                session_sha256: &session_sha256,
                instance_sha256: &instance_sha256,
                upstream_key: key_bytes.as_ref()
            },
            body,
            false,
            0,
            operation,
        )
        .await
        .is_err());
}
