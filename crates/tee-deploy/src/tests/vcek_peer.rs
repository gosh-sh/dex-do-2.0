//! Local HTTPS KDS peer; every response is untrusted test collateral.

use super::support::{Observed, OfflineDns, Peer, TOKEN};
use rcgen::generate_simple_self_signed;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::Semaphore,
    task::JoinHandle,
};
use tokio_rustls::{
    rustls::{self, pki_types::PrivatePkcs8KeyDer},
    TlsAcceptor,
};

#[derive(Clone)]
pub(super) enum ReplyMode {
    Der(Vec<u8>),
    Status(u16),
    /// A certificate or list under another status than 200.
    DerStatus(u16, Vec<u8>),
    /// This status for the first request, the certificate for the next ones.
    DerAfter(u16, Vec<u8>),
    Redirect(String),
    HoldHeaders,
    HoldBody,
    /// This many bytes, then a body that does not end.
    Oversized(usize),
}

pub(super) struct KdsPeer {
    pub address: std::net::SocketAddr,
    pub root_der: Vec<u8>,
    pub requests: Arc<Mutex<Vec<Observed>>>,
    pub connections: Arc<AtomicUsize>,
    pub server_names: Arc<Mutex<Vec<String>>>,
    pub body_sent: Arc<AtomicBool>,
    release: Arc<Semaphore>,
    task: JoinHandle<()>,
}

impl Drop for KdsPeer {
    fn drop(&mut self) {
        self.release.close();
        self.task.abort();
    }
}

impl KdsPeer {
    pub async fn sink() -> Self {
        Self::start(ReplyMode::Status(404)).await
    }
    /// `mode` answers every VCEK request, and no list is served.
    pub async fn start(mode: ReplyMode) -> Self {
        Self::start_with_list(mode, ReplyMode::Status(404)).await
    }
    pub async fn start_with_list(vcek: ReplyMode, list: ReplyMode) -> Self {
        let certificate = generate_simple_self_signed(vec!["kdsintf.amd.com".to_owned()]).unwrap();
        let root_der = certificate.cert.der().to_vec();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.cert.der().clone()],
            PrivatePkcs8KeyDer::from(certificate.key_pair.serialize_der()).into(),
        )
        .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let server_names = Arc::new(Mutex::new(Vec::new()));
        let body_sent = Arc::new(AtomicBool::new(false));
        let release = Arc::new(Semaphore::new(0));
        let seen = requests.clone();
        let count = connections.clone();
        let names = server_names.clone();
        let sent = body_sent.clone();
        let gate = release.clone();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let seen = seen.clone();
                let names = names.clone();
                let sent = sent.clone();
                let gate = gate.clone();
                let (vcek, list) = (vcek.clone(), list.clone());
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    names
                        .lock()
                        .unwrap()
                        .push(stream.get_ref().1.server_name().unwrap_or("").to_owned());
                    let mut raw = Vec::new();
                    let mut chunk = [0; 8192];
                    let end = loop {
                        if let Some(end) = raw.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                            break end + 4;
                        }
                        let Ok(length) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if length == 0 {
                            return;
                        }
                        raw.extend_from_slice(&chunk[..length]);
                        assert!(raw.len() <= 65536);
                    };
                    let head = String::from_utf8(raw[..end].to_vec()).unwrap();
                    let mut lines = head.lines();
                    let first: Vec<_> = lines.next().unwrap().split_whitespace().collect();
                    let headers: BTreeMap<String, String> = lines
                        .filter_map(|line| line.split_once(':'))
                        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
                        .collect();
                    let length = headers
                        .get("content-length")
                        .map(|value| value.parse::<usize>().unwrap())
                        .unwrap_or(0);
                    while raw.len() < end + length {
                        let Ok(length) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if length == 0 {
                            return;
                        }
                        raw.extend_from_slice(&chunk[..length]);
                    }
                    seen.lock().unwrap().push(Observed {
                        method: first[0].to_owned(),
                        target: first[1].to_owned(),
                        headers,
                        body: raw[end..end + length].to_vec(),
                    });
                    let mode = if first[1].ends_with("/crl") {
                        list
                    } else {
                        vcek
                    };
                    if matches!(mode, ReplyMode::HoldHeaders) && gate.acquire().await.is_err() {
                        return;
                    }
                    let first = seen.lock().unwrap().len() == 1;
                    let mode = match mode {
                        ReplyMode::DerAfter(status, _) if first => ReplyMode::Status(status),
                        ReplyMode::DerAfter(_, bytes) => ReplyMode::Der(bytes),
                        mode => mode,
                    };
                    let (status, body, extra, held) = match mode {
                        ReplyMode::Der(bytes) => (200, bytes, String::new(), false),
                        ReplyMode::DerAfter(..) => unreachable!(),
                        ReplyMode::Status(status) => {
                            (status, TOKEN.as_bytes().to_vec(), String::new(), false)
                        }
                        ReplyMode::DerStatus(status, bytes) => {
                            (status, bytes, String::new(), false)
                        }
                        ReplyMode::Redirect(location) => {
                            (302, Vec::new(), format!("location: {location}\r\n"), false)
                        }
                        ReplyMode::HoldHeaders => (200, Vec::new(), String::new(), false),
                        ReplyMode::HoldBody => (200, vec![0x30], String::new(), true),
                        ReplyMode::Oversized(length) => {
                            (200, vec![0x30; length], String::new(), true)
                        }
                    };
                    let framing = if held {
                        "transfer-encoding: chunked\r\n".to_owned()
                    } else {
                        format!("content-length: {}\r\n", body.len())
                    };
                    let header=format!("HTTP/1.1 {status} Synthetic\r\nconnection: close\r\ncontent-type: application/pkix-cert\r\n{framing}{extra}\r\n");
                    if stream.write_all(header.as_bytes()).await.is_err() {
                        return;
                    }
                    if held {
                        let prefix = format!("{:x}\r\n", body.len());
                        if stream.write_all(prefix.as_bytes()).await.is_err() {
                            return;
                        }
                        if stream.write_all(&body).await.is_err() {
                            return;
                        }
                        if stream.write_all(b"\r\n").await.is_err() {
                            return;
                        }
                        if stream.flush().await.is_err() {
                            return;
                        }
                        sent.store(true, Ordering::SeqCst);
                        if gate.acquire().await.is_err() {
                            return;
                        }
                        let _ = stream.write_all(b"0\r\n\r\n").await;
                    } else {
                        let _ = stream.write_all(&body).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            address,
            root_der,
            requests,
            connections,
            server_names,
            body_sent,
            release,
            task,
        }
    }

    pub fn client_for_console(&self, console: &Peer) -> reqwest::Client {
        self.client_for_console_with_trust(console, true)
    }
    pub fn client_for_console_with_trust(
        &self,
        console: &Peer,
        trust_kds: bool,
    ) -> reqwest::Client {
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .tls_built_in_root_certs(false)
            .tls_info(true)
            .connect_timeout(Duration::from_secs(10))
            .dns_resolver(Arc::new(OfflineDns))
            .add_root_certificate(
                reqwest::Certificate::from_der(console.root_der.as_ref().unwrap()).unwrap(),
            )
            .resolve("api.vpsbg.eu", console.address)
            .resolve("kdsintf.amd.com", self.address);
        if trust_kds {
            builder = builder
                .add_root_certificate(reqwest::Certificate::from_der(&self.root_der).unwrap());
        }
        builder.build().unwrap()
    }
    pub fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

#[tokio::test]
async fn local_kds_peer_uses_real_origins_tls_and_preserves_the_exact_request() {
    use super::vcek_fixture::{Fixture, Product, Target};
    use tee_miner_provider_api::{Origins, Profile, Request};
    let console = Peer::https(|_| super::support::Reply::json(500, serde_json::json!({}))).await;
    let fixture = Fixture::new(Product::Genoa, Target::NewChip);
    let leaf = fixture.leaf();
    let peer = KdsPeer::start(ReplyMode::Der(leaf.clone())).await;
    let profile = Profile {
        id: "amd-kds".to_owned(),
        origins: [("kds".to_owned(), "https://kdsintf.amd.com".to_owned())].into(),
        params: serde_json::json!({}),
        region: None,
        data_policy: None,
        request_overrides: None,
    };
    let net =
        Origins::with_client(&profile, [0x71; 32], peer.client_for_console(&console)).unwrap();
    let target = fixture.request_target();
    let (head, body) = net
        .send(Request {
            origin: "kds".to_owned(),
            subdomain: None,
            method: http::Method::GET,
            path: target.clone(),
            headers: vec![],
            body: vec![],
        })
        .await
        .unwrap();
    assert_eq!(head.status, 200);
    assert_eq!(&head.peer_certificate[..], peer.root_der);
    assert_eq!(&body[..], leaf);
    assert_eq!(console.count(), 0);
    assert_eq!(peer.count(), 1);
    assert_eq!(
        peer.server_names.lock().unwrap().as_slice(),
        &["kdsintf.amd.com"]
    );
    let requests = peer.requests.lock().unwrap();
    assert_eq!(requests[0].method, "GET");
    assert_eq!(requests[0].target, target);
    assert_eq!(
        requests[0].headers.get("host").map(String::as_str),
        Some("kdsintf.amd.com")
    );
    assert!(requests[0].body.is_empty());
    for header in ["authorization", "proxy-authorization", "cookie"] {
        assert!(!requests[0].headers.contains_key(header));
    }
}
