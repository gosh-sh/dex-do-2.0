//! A loopback-only HTTPS dummy of an OpenAI-compatible provider, never a provider.
#![allow(dead_code)]
use serde_json::{json, Value};
use std::sync::Arc;
use tee_miner_provider_api::*;
use tee_miner_provider_openai::{profile, OpenAiCompatible};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

pub const HOST: &str = "api.provider.test";
pub const BASE_URL: &str = "https://api.provider.test/openai/v1";

/// One received request: its head and body.
pub struct Received {
    pub head: String,
    pub body: Vec<u8>,
}

/// Serves `answers` in order, one per connection, and sends each request.
pub async fn serve(answers: Vec<Vec<u8>>) -> (Origins, Profile, mpsc::UnboundedReceiver<Received>) {
    // One certificate for every dummy of the test binary.
    static GENERATED: std::sync::LazyLock<(Vec<u8>, Vec<u8>)> = std::sync::LazyLock::new(|| {
        let generated = rcgen::generate_simple_self_signed(vec![HOST.into()]).unwrap();
        (
            generated.cert.der().to_vec(),
            generated.key_pair.serialize_der(),
        )
    });
    let certificate = rustls::pki_types::CertificateDer::from(GENERATED.0.clone());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(GENERATED.1.clone());
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key.into())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, receiver) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        for answer in answers {
            let (socket, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(socket).await.unwrap();
            let mut request = Vec::new();
            let (end, length) = loop {
                let mut bytes = [0; 4096];
                let count = tls.read(&mut bytes).await.unwrap();
                assert!(count > 0);
                request.extend_from_slice(&bytes[..count]);
                if let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                    let head = std::str::from_utf8(&request[..end]).unwrap();
                    let length = head
                        .lines()
                        .find_map(|line| {
                            line.split_once(':')
                                .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                                .map(|(_, v)| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    break (end + 4, length);
                }
            };
            while request.len() < end + length {
                let mut bytes = [0; 4096];
                let count = tls.read(&mut bytes).await.unwrap();
                assert!(count > 0);
                request.extend_from_slice(&bytes[..count]);
            }
            let head = String::from_utf8(request[..end - 4].to_vec()).unwrap();
            let _ = sender.send(Received {
                head,
                body: request[end..end + length].to_vec(),
            });
            for fragment in answer.chunks(7) {
                tls.write_all(fragment).await.unwrap();
            }
            tls.shutdown().await.unwrap();
        }
    });
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_der(certificate.as_ref()).unwrap())
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .resolve(HOST, address)
        .tls_info(true)
        .build()
        .unwrap();
    let profile = profile(BASE_URL).unwrap();
    let net = Origins::with_client(&profile, [0; 32], client).unwrap();
    (net, profile, receiver)
}

pub fn answer(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut answer = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    answer.extend_from_slice(body);
    answer
}

pub fn models_answer(ids: &[&str]) -> Vec<u8> {
    let data: Vec<Value> = ids
        .iter()
        .map(|id| json!({"id":id, "object":"model"}))
        .collect();
    answer(
        "200 OK",
        "application/json",
        json!({"object":"list","data":data}).to_string().as_bytes(),
    )
}

/// A session of `key` whose discovery listed `models`; then `more` answers.
pub async fn activated(
    key: &str,
    models: &[&str],
    more: Vec<Vec<u8>>,
) -> (Origins, Profile, Session, mpsc::UnboundedReceiver<Received>) {
    let mut answers = vec![models_answer(models)];
    answers.extend(more);
    let (net, profile, mut received) = serve(answers).await;
    let credential = json!({ "base_url": BASE_URL, "api_key": key })
        .to_string()
        .into_bytes();
    let session = OpenAiCompatible
        .activate(&net, &profile, Zeroizing::new(credential))
        .await
        .unwrap();
    received.recv().await.unwrap();
    (net, profile, session, received)
}
