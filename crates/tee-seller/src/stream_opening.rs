//! X11.1: open a Book's extended deploy event against native account data.

use crate::sandbox::Rent;
use crate::state::{decode_hex, EXTERNAL_EXPIRE_S};
use serde_json::Value;
use std::future::Future;
use tee_market_api::{
    book, economics, k1,
    provider_minutes::{MinuteBuckets, MINUTE_BUCKET_BYTES},
    BookState, Decode, StreamState, StreamTerms, ROLE_BOOK, ROLE_STREAM,
};

/// The adapters attach authenticated S1 bytes after opening the native commitment.
pub const S1_FIELD: &str = "s1";

/// K1: the package and the BLAKE3 of the S1 bytes of the Stream that the Book account `owner`
/// deployed with the salt `counter`, from the Stream's `avm.account.init`, which the VM emits.
pub fn stream_package(
    event: &crate::avm_events::Event,
    owner: &[u8; 32],
    counter: u64,
) -> Option<([u8; 32], [u8; 32])> {
    let field = |name: &str| hex::decode(event.field(name, "data")?).ok();
    (event.kind == "EXTERNAL"
        && field("owner")? == owner
        && field("salt")? == counter.to_le_bytes())
    .then_some((
        field("package")?.try_into().ok()?,
        field("init_data_hash")?.try_into().ok()?,
    ))
}

/// S1: the state in the data of a Stream account. B §5: after it the Stream keeps the minutes of
/// its current mining report, which add up to the totals of that report.
pub fn stream_state(account: &[u8]) -> Option<StreamState> {
    let raw = account.strip_prefix(&[ROLE_STREAM])?;
    let parts = raw
        .split_last_chunk::<MINUTE_BUCKET_BYTES>()
        .and_then(|(state, minutes)| Some((state.strip_suffix(b"MINS")?, minutes)));
    if let Some((state, minutes)) = parts {
        if let Ok(state) = StreamState::from_bytes(state) {
            let minutes = MinuteBuckets::from_bytes(minutes).ok()?;
            return minutes.validate(&state.epoch).is_ok().then_some(state);
        }
    }
    StreamState::from_bytes(raw).ok()
}

/// P15, S5: the SHELL that a `close` sent at the chain time `now` brings: what the deal lacks for
/// its last work report and its end after the storage rent that it owes when the message can still
/// run (W1); 0 for an ended deal. `None`: the account state does not show it.
pub fn close_funding(data: &[u8], shell: u128, rent: &Rent, now: u64) -> Option<u128> {
    let state = stream_state(data)?;
    let owed = rent.owed(now + EXTERNAL_EXPIRE_S)?;
    let missing = economics::stream_close_shortfall(&state, shell.saturating_sub(owed), now);
    Some(missing.map_or(0, |missing| match missing {
        0 => 0,
        missing => missing + owed.saturating_sub(shell),
    }))
}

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
        let state = stream_state(account)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use tee_miner_provider_api::prices::PriceList as _;

    /// S1, G12: the data of a Stream account after its Init on the local stand opens to the exact
    /// Init, whose rates have two rows of five prices.
    #[test]
    fn a_native_stream_of_two_rows_opens_to_its_init() {
        let account =
            include_bytes!("../../tee-market-api/tests/fixtures/stream-pricing/two-lengths-v6.bin");
        let init = ExtendedStream::committed_init(account).unwrap();
        assert_eq!(init, account[1..660]);
        let rates = StreamTerms::from_bytes(&init).unwrap().seller.rates;
        assert_eq!(
            rates,
            tee_market_api::Rates::chat(
                rates.text_sha256,
                &[(32_000, [3, 1, 4, 5, 9]), (131_072, [4, 2, 5, 6, 10])]
            )
        );
    }
}
