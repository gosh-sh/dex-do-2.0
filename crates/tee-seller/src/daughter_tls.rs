//! GOSH Sandbox Interfaces §§2, 4: one actual TLS 1.3 connection to a daughter supervisor's
//! canonical Origin, shared by the seller program's parent exchange and the customer client. The
//! daughter's self-signed certificate proves nothing alone (T §8.1): the actual leaf SPKI digest
//! is reported for the caller's comparison with the attested record, and every request goes over
//! that one connection, with no redirect following and no other endpoint.
#![forbid(unsafe_code)]

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http_body_util::{BodyExt, Full};
use hyper::body::Body as _;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use sandbox_records::canon::Origin;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tee_miner_provider_api::attested_tls::{client, spki_sha256};
use tee_miner_provider_api::Watch;

/// Security Protocol S4, Extensions X12.1: the maximum complete encoded evidence-bearing
/// application body of this compatible release, 2 MiB.
pub const MAX_EVIDENCE_BODY: usize = 2_097_152;

/// The `host:port` of the Block Manager that the program reads now: the independent address of a
/// silent connection (T §17).
pub(crate) type Control = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// TLS 1.3 to a daughter with any key, which the caller compares with the attested one, and the
/// client's own key on each connection (§4).
pub struct Tls {
    manager: Control,
    config: rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>,
}

impl Tls {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            manager: Arc::new(|| None),
            config: client(None)?,
        })
    }

    pub(crate) fn with_manager(mut self, manager: Control) -> Self {
        self.manager = manager;
        self
    }

    /// A new connection to the Origin's IP literal and port, only for an address that the
    /// T §8.1 public-IP eligibility admits (Interfaces §2); no other address is dialled.
    pub async fn open(&self, origin: &Origin, key: &SigningKey) -> Result<TlsExchange, String> {
        if tee_miner_provider_api::select_public_ip([origin.0]).is_none() {
            return Err("the Origin's address is not an eligible public address".to_owned());
        }
        self.connect(SocketAddr::new(origin.0, origin.1), origin.0, key)
            .await
    }

    /// Test builds only: connects to the local `address` in place of the daughter at `ip`
    /// (Interfaces §2: no caller-chosen endpoint in a release).
    #[cfg(any(test, feature = "test-certificates"))]
    pub async fn open_at(
        &self,
        address: SocketAddr,
        ip: IpAddr,
        key: &SigningKey,
    ) -> Result<TlsExchange, String> {
        self.connect(address, ip, key).await
    }

    /// Connects to `address` as the daughter at `ip` and proves `key`. The daughter refuses an
    /// unknown key after this, at the first request.
    async fn connect(
        &self,
        address: SocketAddr,
        ip: IpAddr,
        key: &SigningKey,
    ) -> Result<TlsExchange, String> {
        let mut config = crate::client_key::proving(self.config.clone(), key);
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tcp = tokio::net::TcpStream::connect(address)
            .await
            .map_err(|e| e.to_string())?;
        let manager = self.manager.clone();
        let watch = Watch::start(&tcp, "sandbox_unreachable", move || manager())
            .map_err(|e| e.to_string())?;
        let name = rustls::pki_types::ServerName::IpAddress(ip.into());
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .map_err(|e| watch.error(e))?;
        let leaf = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or_else(|| "no peer certificate".to_owned())?;
        let spki = spki_sha256(leaf).ok_or_else(|| "invalid peer certificate".to_owned())?;
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| watch.error(e))?;
        tokio::spawn(connection);
        let host = match ip {
            IpAddr::V4(a) => format!("{a}:{}", address.port()),
            IpAddr::V6(a) => format!("[{a}]:{}", address.port()),
        };
        Ok(TlsExchange {
            sender,
            spki,
            host,
            watch,
        })
    }
}

/// One live connection.
pub struct TlsExchange {
    watch: Watch,
    sender: SendRequest<Full<Bytes>>,
    spki: [u8; 32],
    host: String,
}

impl TlsExchange {
    /// SHA-256 of the actual peer leaf SubjectPublicKeyInfo (Interfaces §2).
    pub fn spki_sha256(&self) -> [u8; 32] {
        self.spki
    }

    /// One request on this connection; the response body goes to `sink` as it arrives and the
    /// status is returned once the body ends. An error after sending leaves the request's effect
    /// unknown.
    pub async fn request(
        &mut self,
        method: http::Method,
        path: &str,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
        sink: &mut (dyn for<'b> FnMut(&'b [u8]) + Send),
    ) -> Result<u16, String> {
        let mut request = http::Request::builder()
            .method(method)
            .uri(path)
            .header(http::header::HOST, &self.host);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let request = request
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| e.to_string())?;
        self.sender.ready().await.map_err(|e| self.watch.error(e))?;
        let response = self
            .sender
            .send_request(request)
            .await
            .map_err(|e| self.watch.error(e))?;
        let status = response.status().as_u16();
        let mut body = response.into_body();
        // An evidence answer has a known length within its bound before any of it is kept.
        let length = body.size_hint().exact();
        if path.starts_with("/v1/sandbox/") && length.is_none_or(|n| n > MAX_EVIDENCE_BODY as u64) {
            return Err("evidence answer without a length within its bound".to_owned());
        }
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.map_err(|e| self.watch.error(e))?.into_data() {
                sink(&data);
            }
        }
        Ok(status)
    }
}

/// Interfaces §4.2: the parent's exchange with a daughter. A success is status 200 with
/// its exact body; any other answer or a failed connection is no success.
#[async_trait::async_trait]
impl crate::sandbox_run::Connection for TlsExchange {
    fn spki_sha256(&self) -> [u8; 32] {
        self.spki
    }

    async fn post(&mut self, path: &str, body: Vec<u8>) -> Option<Vec<u8>> {
        let json = [("content-type", "application/json".to_owned())];
        let mut out = Vec::new();
        let status = self
            .request(http::Method::POST, path, &json, body, &mut |chunk| {
                out.extend_from_slice(chunk)
            })
            .await
            .ok()?;
        (status == 200).then_some(out)
    }

    fn is_open(&self) -> bool {
        !self.sender.is_closed()
    }
}
