//! The customer client pays for and exports exactly what it named: the package of its release, the
//! file of its order (GOSH Sandbox §2; Extensions X8; test canon LP-05, SEC-09).

use super::*;
use crate::export::{export, Storage, Upload};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

/// The files of one daughter by the exact request target.
type Files = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

/// The daughter double with `files`, whose answers break off halfway when `cut`; it records every
/// file request.
#[derive(Clone)]
struct Disk {
    opens: Arc<Opens>,
    files: Files,
    cut: bool,
    asked: Arc<Mutex<Vec<(String, String)>>>,
}

#[async_trait]
impl Connector for Disk {
    async fn open(&self, origin: &Origin, key: &SigningKey) -> crate::Result<Box<dyn Exchange>> {
        let inner = self.opens.open(origin, key).await?;
        Ok(Box::new(Reads {
            inner,
            disk: self.clone(),
        }))
    }
}

struct Reads {
    inner: Box<dyn Exchange>,
    disk: Disk,
}

#[async_trait]
impl Exchange for Reads {
    fn spki_sha256(&self) -> [u8; 32] {
        self.inner.spki_sha256()
    }
    async fn request(
        &mut self,
        method: http::Method,
        path: &str,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
        sink: &mut (dyn for<'b> FnMut(&'b [u8]) + Send),
    ) -> crate::Result<u16> {
        if !path.starts_with("/files") {
            return self.inner.request(method, path, headers, body, sink).await;
        }
        let asked = (method.to_string(), path.to_owned());
        self.disk.asked.lock().unwrap().push(asked);
        let content = self.disk.files.lock().unwrap()[path].clone();
        if self.disk.cut {
            sink(&content[..content.len() / 2]);
            return Err(Error::Transport("cut".into()));
        }
        sink(&content);
        Ok(200)
    }
}

/// The delivered world of the order with this `nonce`.
fn world_with(nonce: [u8; 32]) -> (Request, World) {
    let request = Request { nonce, ..request() };
    let mut w = world();
    w.order = prepare(&release(), &request).unwrap();
    let e = &mut w.evidence;
    e.assignment.lease = w.order.address;
    e.assignment.terms_sha256 = w.order.terms_sha256;
    let h = e.assignment.sha256();
    e.parent_signature = key(PARENT).sign(&h).to_bytes();
    e.assignment_signature = key(DIRECT).sign(&h).to_bytes();
    let m = &mut w.delivery.manifest;
    m.lease = w.order.address;
    m.endpoint = sealed(&m.lease, origin());
    m.terms_sha256 = w.order.terms_sha256;
    m.assignment_sha256 = h;
    e.session = opening(m, sbc3::STAGE_SESSION, w.delivery.attestation_challenge);
    w.delivery.evidence_sha256 = e.sha256();
    w.sign();
    (request, w)
}

/// The customer's session with the order of `nonce`, whose daughter has `files`.
async fn rented(
    nonce: [u8; 32],
    files: &[(&str, &[u8])],
    cut: bool,
) -> (crate::sandbox::Sandbox, Disk) {
    let (request, w) = world_with(nonce);
    let (mut client, _, _, opens) = client_of(w, Submission::Accepted, envd_answers());
    let files = files.iter().map(|(path, content)| {
        let target = format!("/files?path={path}");
        (target, content.to_vec())
    });
    let disk = Disk {
        opens,
        files: Arc::new(Mutex::new(files.collect())),
        cut,
        asked: Arc::default(),
    };
    client.connector = Arc::new(disk.clone());
    let sandbox = client.create(&request, &key(ACCESS)).await.unwrap();
    (sandbox, disk)
}

fn account(endpoint: std::net::SocketAddr) -> Storage {
    Storage {
        endpoint: format!("http://{endpoint}"),
        region: "us-east-1".into(),
        bucket: "bucket".into(),
        access_key_id: "id".into(),
        secret_access_key: Zeroizing::new("secret".into()),
        session_token: None,
    }
}

/// The body of the one request that the storage service gets.
async fn stored(listener: tokio::net::TcpListener) -> Vec<u8> {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut bytes = Vec::new();
    loop {
        assert_ne!(stream.read_buf(&mut bytes).await.unwrap(), 0);
        let text = String::from_utf8_lossy(&bytes).to_lowercase();
        let Some(head) = text.find("\r\n\r\n") else {
            continue;
        };
        let at = text.find("content-length: ").unwrap() + 16;
        let length: usize = text[at..].lines().next().unwrap().parse().unwrap();
        if bytes.len() == head + 4 + length {
            let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
            stream.write_all(answer).await.unwrap();
            return bytes.split_off(head + 4);
        }
    }
}

/// Interfaces §3 "Unknown approval or mismatched bytes withhold spending": a release that differs
/// from the approved one in one byte of its service package pays for nothing.
#[tokio::test]
async fn an_order_under_another_service_package_funds_nothing() {
    for (package, refusal) in [
        (release().service_package, None),
        (
            {
                let mut other = release().service_package;
                other[31] ^= 1;
                other
            },
            Some(Error::Unverified("daughter release")),
        ),
    ] {
        let (mut client, chain, _, _) = client(Submission::Accepted, envd_answers());
        client.release.service_package = package;
        let paid = usize::from(refusal.is_none());
        let created = client.create(&request(), &key(ACCESS)).await;
        assert_eq!(created.err(), refusal);
        assert_eq!(chain.state.lock().unwrap().funds.len(), paid);
    }
}

/// SEC-09 "partial write on failure": an export whose read breaks off after the first half of the
/// file, more than one part of it, sends nothing to the storage service.
#[tokio::test]
async fn an_export_read_that_breaks_off_midway_uploads_nothing() {
    let content = b"0123456789abcdef0123456789abcdef";
    for upload in [Upload::Single, Upload::Multipart { part_size: 4 }] {
        let storage = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        storage.set_nonblocking(true).unwrap();
        let account = account(storage.local_addr().unwrap());
        let (mut sandbox, disk) = rented([9; 32], &[("one", content)], true).await;
        let http = reqwest::Client::builder();
        let sent = export(&mut sandbox, None, "one", None, http, &account, "o", upload).await;
        assert_eq!(sent, Err(Error::Transport("cut".into())));
        assert_eq!(disk.asked.lock().unwrap().len(), 1);
        let reached = storage.accept().map(drop).map_err(|e| e.kind());
        assert_eq!(reached, Err(std::io::ErrorKind::WouldBlock));
    }
}

/// LP-05: of two files in each of two orders, the object holds the bytes that the named file of
/// that order has at the export, not those of an earlier read; the export reads that file alone.
#[tokio::test]
async fn an_export_stores_the_named_file_of_its_order_as_it_is_then() {
    let orders = [([9; 32], ["a1", "a2"]), ([8; 32], ["b1", "b2"])];
    let mut sandboxes = Vec::new();
    for (nonce, [one, two]) in orders {
        let files = [("one", one.as_bytes()), ("two", two.as_bytes())];
        sandboxes.push((rented(nonce, &files, false).await, one, two));
    }
    for ((sandbox, disk), one, two) in &mut sandboxes {
        for (path, before) in [("one", &*one), ("two", &*two)] {
            let read = sandbox.read(None, path).await.unwrap();
            assert_eq!(read, before.as_bytes());
            let target = format!("/files?path={path}");
            let now = format!("{before} rewritten").into_bytes();
            disk.files
                .lock()
                .unwrap()
                .insert(target.clone(), now.clone());
            disk.asked.lock().unwrap().clear();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let account = account(listener.local_addr().unwrap());
            let service = tokio::spawn(stored(listener));
            let http = reqwest::Client::builder();
            let single = Upload::Single;
            export(sandbox, None, path, None, http, &account, "o", single)
                .await
                .unwrap();
            assert_eq!(service.await.unwrap(), now);
            assert_eq!(*disk.asked.lock().unwrap(), [("GET".to_owned(), target)]);
        }
    }
}
