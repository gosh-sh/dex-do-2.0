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
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sandbox_records::canon::Origin;
use sandbox_records::crypto::sha256;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// The first daughter profile's transport port (Interfaces §2).
pub const PORT: u16 = 8700;

fn tls13() -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, String> {
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "tls".to_owned())
}

/// Checks the handshake signature and gives the leaf no other authority.
#[derive(Debug)]
struct AnyLeaf(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for AnyLeaf {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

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
        Ok(Self::of(tls13()?.with_root_certificates(store)))
    }

    /// T §8.1: the public roots, which sign the daughters' IP certificates.
    pub fn webpki() -> Result<Self, String> {
        let store = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Ok(Self::of(tls13()?.with_root_certificates(store)))
    }

    /// The roots of a seller's own daughters: the public ones.
    #[cfg(not(feature = "test-certificates"))]
    pub(crate) fn daughters() -> Result<Self, String> {
        Self::webpki()
    }

    /// T §8.1, "Test builds": the committed test CA alone, which signs the certificates of the
    /// daughters of test builds.
    #[cfg(feature = "test-certificates")]
    pub(crate) fn daughters() -> Result<Self, String> {
        Self::new(&[include_bytes!("../../tee-miner/test-ca/test-ca.der").to_vec()])
    }

    /// T §22.5: any leaf whose key signs the handshake. The caller requires the leaf to be the
    /// attested one before it uses an answer (`module_hosting::AttestedModule`).
    pub(crate) fn attested() -> Result<Self, String> {
        let algorithms = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        Ok(Self::of(
            tls13()?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AnyLeaf(algorithms))),
        ))
    }

    fn of(
        config: rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>,
    ) -> Self {
        let mut config = config.with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Tls {
            config: Arc::new(config),
        }
    }

    /// A new connection to `address` itself.
    pub(crate) async fn dial(&self, address: SocketAddr) -> Result<TlsExchange, String> {
        self.connect(address, address.ip()).await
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

#[cfg(all(test, feature = "test-certificates"))]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// A TLS server on `LOCAL` whose certificate the CA `name` with the key `ca` signs.
    async fn server(name: &str, ca: &rcgen::KeyPair) -> SocketAddr {
        let mut issuer = rcgen::CertificateParams::default();
        issuer.distinguished_name = rcgen::DistinguishedName::new();
        issuer
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let issuer = issuer.self_signed(ca).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec![LOCAL.to_string()])
            .unwrap()
            .signed_by(&key, &issuer, ca)
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind((LOCAL, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let service = hyper::service::service_fn(|_| async {
                Ok::<_, hyper::Error>(http::Response::new(Full::new(Bytes::new())))
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });
        address
    }

    /// T §8.1, "Test builds": the seller reaches a daughter with a certificate of the committed
    /// test CA and no other one, also not one of the same name.
    #[tokio::test]
    async fn a_test_build_trusts_the_daughters_of_the_committed_test_ca_alone() {
        const NAME: &str = "TEE Miner LOCAL TEST CA - NOT TRUSTED";
        let key = &include_bytes!("../../tee-miner/test-ca/test-ca-key.der")[..];
        let ca = rcgen::KeyPair::try_from(key).unwrap();
        let tls = Tls::daughters().unwrap();
        let address = server(NAME, &ca).await;
        assert!(tls.open_at(address, LOCAL).await.is_ok());
        let address = server(NAME, &rcgen::KeyPair::generate().unwrap()).await;
        assert!(tls.open_at(address, LOCAL).await.is_err());
    }
}
