//! X11.1: open a Book's extended deploy event against native account data.

use crate::state::decode_hex;
use serde_json::Value;
use std::future::Future;
use tee_market_api::{
    book, k1, BookState, Decode, StreamState, StreamTerms, ROLE_BOOK, ROLE_STREAM,
};

/// The adapters attach authenticated S1 bytes after opening the native commitment.
pub const S1_FIELD: &str = "s1";

/// The native commitment to a protected or covered S1.
pub struct ExtendedStream {
    pub stream: [u8; 64],
    pub counter: u64,
    hash: [u8; 32],
    mask: u64,
}

impl ExtendedStream {
    pub fn from_event(book: [u8; 64], data: &Value) -> Option<Self> {
        let stream = decode_hex::<64>(data["stream"].as_str()?).ok()?;
        let counter = data["counter"].as_u64()?;
        let hash = decode_hex::<32>(data["init_data_hash"].as_str()?).ok()?;
        let mask = data["mask"].as_u64()?;
        (stream[..32] == book[..32] && counter > 0 && (1..=3).contains(&mask)).then_some(Self {
            stream,
            counter,
            hash,
            mask,
        })
    }

    pub fn terms(&self, init: &[u8]) -> Option<StreamTerms> {
        if tee_market_api::blake3::hash(init) != self.hash {
            return None;
        }
        let terms = StreamTerms::from_bytes(init).ok()?;
        let mask = u64::from(terms.protected.is_some()) | u64::from(terms.covered.is_some()) << 1;
        (mask == self.mask).then_some(terms)
    }

    pub fn retained_init(&self, account: &[u8]) -> Option<Vec<u8>> {
        let state = BookState::from_bytes(account.strip_prefix(&[ROLE_BOOK])?).ok()?;
        let (stream, init) = book::stream_init(&state.retained, self.counter)?;
        (stream == self.stream[32..]).then_some(init)
    }

    pub fn committed_init(account: &[u8]) -> Option<Vec<u8>> {
        let state = StreamState::from_bytes(account.strip_prefix(&[ROLE_STREAM])?).ok()?;
        Some(k1::stream_init(&state.terms))
    }

    /// The committed S1 in the data of the initialized Stream itself.
    pub fn initialized(&self, stream: &[u8]) -> Option<Vec<u8>> {
        Self::committed_init(stream).filter(|init| self.terms(init).is_some())
    }

    /// The Book retains S1 until the native Init succeeds or the failed deployment is reclaimed.
    pub(crate) async fn load<F>(
        &self,
        book: [u8; 64],
        read: impl Fn([u8; 64]) -> F + Send,
    ) -> Result<Option<Vec<u8>>, String>
    where
        F: Future<Output = Result<Option<Vec<u8>>, String>> + Send,
    {
        let retained = read(book)
            .await?
            .as_deref()
            .and_then(|state| self.retained_init(state));
        if let Some(init) = retained.filter(|init| self.terms(init).is_some()) {
            return Ok(Some(init));
        }
        Ok(read(self.stream)
            .await?
            .as_deref()
            .and_then(|state| self.initialized(state)))
    }
}
