//! GOSH Sandbox Interfaces §§2, 4: one actual TLS 1.3 connection to a daughter supervisor's
//! canonical Origin, shared by the seller program's parent exchange and the customer client. The
//! certificate is validated for the Origin's IP literal under the configured roots (§4.3: no
//! general certificate-verification bypass; §2: the decoded IP is compared to the actual
//! certificate), the actual leaf SPKI digest is reported for the caller's comparison with the
//! attested record, and every request goes over that one connection, with no redirect following
//! and no other endpoint.
#![forbid(unsafe_code)]

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use sandbox_records::canon::Origin;
use sandbox_records::crypto::sha256;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// The first daughter profile's transport port (Interfaces §2).
pub const PORT: u16 = 8700;

/// TLS 1.3 with ordinary certificate validation under the configured roots.
pub struct Tls {
    config: Arc<rustls::ClientConfig>,
}

impl Tls {
    pub fn new(roots: &[Vec<u8>]) -> Result<Self, String> {
        let mut store = rustls::RootCertStore::empty();
        for root in roots {
            store
                .add(root.clone().into())
                .map_err(|_| "invalid trust root".to_owned())?;
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| "tls".to_owned())?
            .with_root_certificates(store)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Tls {
            config: Arc::new(config),
        })
    }

    /// A new connection to the Origin's IP literal on port 8700, only for an address that the
    /// T §8.1 public-IP eligibility admits (Interfaces §2); no other address is dialled.
    pub async fn open(&self, origin: &Origin) -> Result<TlsExchange, String> {
        if tee_miner_provider_api::select_public_ip([origin.0]).is_none() {
            return Err("the Origin's address is not an eligible public address".to_owned());
        }
        self.connect(SocketAddr::new(origin.0, PORT), origin.0)
            .await
    }

    /// Test builds only: connects to the local `address` and validates the certificate for `ip`
    /// (Interfaces §2: no caller-chosen endpoint in a release).
    #[cfg(any(test, feature = "test-certificates"))]
    pub async fn open_at(&self, address: SocketAddr, ip: IpAddr) -> Result<TlsExchange, String> {
        self.connect(address, ip).await
    }

    /// Connects to `address` and validates the certificate for `ip`.
    async fn connect(&self, address: SocketAddr, ip: IpAddr) -> Result<TlsExchange, String> {
        let tcp = tokio::net::TcpStream::connect(address)
            .await
            .map_err(|e| e.to_string())?;
        let name = rustls::pki_types::ServerName::IpAddress(ip.into());
        let tls = tokio_rustls::TlsConnector::from(self.config.clone())
            .connect(name, tcp)
            .await
            .map_err(|e| e.to_string())?;
        let leaf = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or_else(|| "no peer certificate".to_owned())?;
        let spki = match x509_parser::parse_x509_certificate(leaf) {
            Ok(([], cert)) => sha256(cert.public_key().raw),
            _ => return Err("invalid peer certificate".to_owned()),
        };
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(connection);
        let host = match ip {
            IpAddr::V4(a) => format!("{a}:{}", address.port()),
            IpAddr::V6(a) => format!("[{a}]:{}", address.port()),
        };
        Ok(TlsExchange { sender, spki, host })
    }
}

/// One live connection.
pub struct TlsExchange {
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
        self.sender.ready().await.map_err(|e| e.to_string())?;
        let response = self
            .sender
            .send_request(request)
            .await
            .map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let mut body = response.into_body();
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.map_err(|e| e.to_string())?.into_data() {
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
}
