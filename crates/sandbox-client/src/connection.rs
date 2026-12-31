//! Interfaces §§2, 4.3, 5: one actual TLS 1.3 connection to the canonical Origin, whose leaf key
//! the client attests; every exchange of a session goes over that same connection, with no
//! redirect following and no other endpoint.

use crate::{Error, Result};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use sandbox_records::canon::Origin;
pub use tee_seller::daughter_tls::{Tls, TlsExchange};

/// One live connection.
#[async_trait]
pub trait Exchange: Send {
    /// SHA-256 of the actual peer leaf SubjectPublicKeyInfo.
    fn spki_sha256(&self) -> [u8; 32];
    /// One request; the response body goes to `sink` as it arrives. The status is returned once
    /// the body ends. An error after sending leaves the request's effect unknown.
    async fn request(
        &mut self,
        method: http::Method,
        path: &str,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
        sink: &mut (dyn for<'b> FnMut(&'b [u8]) + Send),
    ) -> Result<u16>;
}

/// Opens a new actual connection to an Origin, which proves the access key `key` (Interfaces §4).
#[async_trait]
pub trait Connector: Send + Sync {
    async fn open(&self, origin: &Origin, key: &SigningKey) -> Result<Box<dyn Exchange>>;
}

/// A request whose whole body the caller needs.
pub async fn call(
    exchange: &mut dyn Exchange,
    method: http::Method,
    path: &str,
    headers: &[(&'static str, String)],
    body: Vec<u8>,
) -> Result<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let status = exchange
        .request(method, path, headers, body, &mut |chunk| {
            out.extend_from_slice(chunk)
        })
        .await?;
    Ok((status, out))
}

/// TLS 1.3 to the Origin (Interfaces §4.3); the client compares the reported leaf key with the
/// attested one before any private transfer (T §8.1).
#[async_trait]
impl Connector for Tls {
    async fn open(&self, origin: &Origin, key: &SigningKey) -> Result<Box<dyn Exchange>> {
        let exchange = Tls::open(self, origin, key)
            .await
            .map_err(Error::Transport)?;
        Ok(Box::new(exchange))
    }
}

#[async_trait]
impl Exchange for TlsExchange {
    fn spki_sha256(&self) -> [u8; 32] {
        TlsExchange::spki_sha256(self)
    }

    async fn request(
        &mut self,
        method: http::Method,
        path: &str,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
        sink: &mut (dyn for<'b> FnMut(&'b [u8]) + Send),
    ) -> Result<u16> {
        TlsExchange::request(self, method, path, headers, body, sink)
            .await
            .map_err(Error::Transport)
    }
}
