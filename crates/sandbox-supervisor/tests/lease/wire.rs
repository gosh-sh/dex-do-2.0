//! The bytes on the daughter's real TLS listener: HTTP framing and bodies cut in transit
//! (Security Protocol S5, Extensions X12.1, Interfaces §5).

use super::*;
use sandbox_supervisor::{
    authority::Authority,
    chain::{module_key, Read},
    gateway::Gateway,
    serve::serve,
};
use tee_miner_provider_api::attested_tls;
use tee_seller::daughter_chain::verifier;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::time::Instant;
use tokio_rustls::client::TlsStream;

const TOKEN: [u8; 32] = [7; 32];

/// The served `router` on the daughter's listener.
async fn served(router: Router) -> SocketAddr {
    let parent = parent().verifying_key().to_bytes();
    served_for(router, Known(move |key: &[u8; 32]| *key == parent)).await
}

/// `served` for the clients that `clients` knows.
async fn served_for(router: Router, clients: impl ClientCertVerifier + 'static) -> SocketAddr {
    let pair = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .self_signed(&pair)
        .unwrap();
    let signing = rustls::crypto::ring::sign::any_supported_type(
        &rustls::pki_types::PrivateKeyDer::Pkcs8(pair.serialize_der().into()),
    )
    .unwrap();
    let certified = Arc::new(CertifiedKey::new(vec![leaf.der().clone()], signing));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let transport = Transport::new(Arc::new(Fixed(certified)), Arc::new(clients)).unwrap();
    tokio::spawn(serve(listener, transport, router, |_| {}));
    address
}

/// Sends the exact bytes `request` on a new connection and keeps it open.
async fn sent(at: &SocketAddr, request: &[u8]) -> TlsStream<TcpStream> {
    let config = attested_tls::client(None).unwrap();
    let name = rustls::pki_types::ServerName::IpAddress(boot().endpoint.0.into());
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(proving(config, &parent())))
        .connect(name, TcpStream::connect(at).await.unwrap())
        .await
        .unwrap();
    tls.write_all(request).await.unwrap();
    tls.flush().await.unwrap();
    tls
}

/// The answer's status, its lowercase head and the body bytes that its Content-Length counts.
async fn answered(mut tls: TlsStream<TcpStream>) -> (u16, String, Vec<u8>) {
    let mut bytes = Vec::new();
    loop {
        let end = bytes.windows(4).position(|w| w == b"\r\n\r\n");
        if let Some(end) = end {
            let head = String::from_utf8(bytes[..end].to_vec()).unwrap();
            let head = head.to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .map_or(0, |l| l.parse().unwrap());
            let mut body = bytes.split_off(end + 4);
            let have = body.len();
            assert!(have <= length, "{head}");
            body.resize(length, 0);
            tls.read_exact(&mut body[have..]).await.unwrap();
            return (head[9..12].parse().unwrap(), head, body);
        }
        assert_ne!(tls.read_buf(&mut bytes).await.unwrap(), 0, "no answer");
    }
}

/// The renter's token on every connection.
struct Admitted(Arc<Authority>);

impl GatewayAccess for Admitted {
    fn admit(&self, _: ConnectionId, token: &[u8; 32]) -> Option<Arc<Authority>> {
        (*token == TOKEN).then(|| self.0.clone())
    }
}

/// A gateway before an envd that counts its connections and answers each with `answer`, then
/// closes it.
fn gateway(answer: &'static str) -> (Router, Arc<AtomicUsize>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("envd.sock");
    let envd = UnixListener::bind(&socket).unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = envd.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                stream.read_buf(&mut head).await.unwrap();
            }
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    let access = Arc::new(Admitted(Authority::new(10_000, 100, Instant::now())));
    let files = std::array::from_fn(|_| socket.clone());
    (Gateway::new(socket, files, access).router(), asked, dir)
}

/// Extensions X12.1: a public evidence object is answered with one exact Content-Length and no
/// transfer coding, and one with two lengths is not read.
#[tokio::test]
async fn an_evidence_answer_has_one_exact_length() {
    let s = setup();
    let at = served(s.router.clone()).await;
    let body = String::from_utf8(boot_request([0x21; 32])).unwrap();
    let request = |framing: &str| {
        format!(
            "POST /v1/sandbox/attest HTTP/1.1\r\nhost: d\r\ncontent-type: application/json\r\n{framing}\r\n{body}"
        )
    };
    let length = format!("content-length: {}\r\n", body.len());
    let (status, head, answer) = answered(sent(&at, request(&length).as_bytes()).await).await;
    assert_eq!(status, 200);
    assert_eq!(head.matches("content-length:").count(), 1, "{head}");
    assert!(!head.contains("transfer-encoding"), "{head}");
    assert_eq!(
        opening::<Boot>([0x21; 32], &answer).record,
        boot(),
        "the whole object"
    );
    let two = format!("{length}content-length: {}\r\n", body.len() + 1);
    let (status, _, _) = answered(sent(&at, request(&two).as_bytes()).await).await;
    assert_eq!(status, 400);
}

/// Security Protocol S5 "authenticate before reading a private-operation body": a write without
/// the token is answered while its body is still unsent, and envd is not asked; with the token
/// the same request reaches envd. Two different lengths are refused.
#[tokio::test]
async fn a_refused_private_request_leaves_its_body_unread() {
    let (router, asked, _dir) =
        gateway("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n[]");
    let at = served(router).await;
    let request = |token: &[u8; 32], lengths: &str, body: &str| {
        format!(
            "POST /files?path=a HTTP/1.1\r\nhost: d\r\nx-access-token: {}\r\ncontent-type: application/octet-stream\r\n{lengths}\r\n{body}",
            hex(token)
        )
    };
    let unsent = request(&[8; 32], "content-length: 1000000\r\n", "");
    let (status, _, _) = answered(sent(&at, unsent.as_bytes()).await).await;
    assert_eq!(status, 503);
    let two = "content-length: 4\r\ncontent-length: 5\r\n";
    let two = request(&TOKEN, two, "data5");
    assert_eq!(answered(sent(&at, two.as_bytes()).await).await.0, 400);
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    let good = request(&TOKEN, "content-length: 4\r\n", "data");
    assert_eq!(answered(sent(&at, good.as_bytes()).await).await.0, 200);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// Interfaces §5 "Preserve observed partial/failure status": a file whose transfer is cut, by a
/// length or a chunk that does not complete, is an error for the customer's client, never a
/// short file, and envd's failure status is reported.
#[tokio::test]
async fn a_cut_file_read_is_an_error_and_not_a_short_file() {
    use sandbox_client::{envd, Error};
    for (answer, whole) in [
        ("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello", true),
        ("HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nhello", false),
        (
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            true,
        ),
        (
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n",
            false,
        ),
    ] {
        let (router, asked, _dir) = gateway(answer);
        let address = served(router).await;
        let tls = Tls::new().unwrap();
        let mut client = tls
            .open_at(address, boot().endpoint.0, &parent())
            .await
            .unwrap();
        let read = envd::read(&mut client, &TOKEN, None, "a").await;
        if whole {
            assert_eq!(read, Ok(b"hello".to_vec()), "{answer}");
        } else {
            assert!(
                matches!(read, Err(Error::Transport(_))),
                "{answer} {read:?}"
            );
        }
        assert_eq!(asked.load(Ordering::SeqCst), 1, "{answer}");
    }
    let failed = "HTTP/1.1 507 Insufficient Storage\r\ncontent-length: 4\r\n\r\nfull";
    let (router, _, _dir) = gateway(failed);
    let address = served(router).await;
    let tls = Tls::new().unwrap();
    let mut client = tls
        .open_at(address, boot().endpoint.0, &parent())
        .await
        .unwrap();
    assert_eq!(
        envd::read(&mut client, &TOKEN, None, "a").await,
        Err(Error::Status(507))
    );
}

/// The events of the operator's module registrations.
struct Registrations(Arc<Mutex<Vec<Event>>>);

#[async_trait]
impl Events for Registrations {
    async fn events(
        &self,
        account: &A64,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<Read, String> {
        let mut rows = self.0.lock().unwrap().clone();
        rows.retain(|event| {
            event.topics == [hex(account)] && name.is_none_or(|n| n == event.event_name)
        });
        Ok(events::after(rows, after))
    }

    async fn newest_block_time(&self) -> Result<u64, String> {
        Ok(1_001)
    }
}

/// Interfaces §4: a restarted module has another key. The daughter refuses its first connection,
/// reads its registration in the next pass and answers its next connection, and no longer the key
/// before it.
#[tokio::test]
async fn a_restarted_module_gets_in_once_its_registration_is_read() {
    let release = network_release();
    let (nitro, operator) = (verifier(&release, "nitro").unwrap(), [0x81; 32]);
    let rows = Arc::new(Mutex::new(Vec::new()));
    let register = |module: &SigningKey| {
        let public = module.verifying_key().to_bytes();
        let id = events::module_id(&public);
        let wallet = sbc3::wallet(&release.network, &release.market_package_vector, &id).unwrap();
        let [verified, authority, active] =
            events::module_registered(&nitro, &operator, &wallet, &public, &[0x22; 32]);
        rows.lock().unwrap().extend([verified, authority, active]);
    };
    let (first, restarted) = (key(0x92), key(0x93));
    register(&first);
    let proofs = || Registrations(rows.clone());
    let read = module_key(&proofs(), &release, &operator).await;
    let chain = ProvedChain::new(release, boot().daughter_release, proofs())
        .with_module(read.unwrap().map(|key| (operator, key)));
    let chain = Arc::new(chain);
    let known = chain.clone();
    let clients = Known(move |key: &[u8; 32]| known.knows_module(key));
    let router = Router::new().route("/", axum::routing::post(|| async { "known" }));
    let address = served_for(router, clients).await;
    let tls = Tls::new().unwrap();
    let lease = setup().lease;
    let follower = tokio::spawn(async move {
        chain
            .follow(lease, Duration::from_millis(10), Duration::from_millis(10))
            .await
    });
    let answers = async |module: &SigningKey| {
        let client = tls.open_at(address, boot().endpoint.0, module).await;
        match client {
            Ok(mut client) => client.post("/", Vec::new()).await.is_some(),
            Err(_) => false,
        }
    };
    assert!(answers(&first).await);
    register(&restarted);
    assert!(!answers(&restarted).await);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !answers(&restarted).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the restarted module's key was not read");
    assert!(!answers(&first).await);
    follower.abort();
}
