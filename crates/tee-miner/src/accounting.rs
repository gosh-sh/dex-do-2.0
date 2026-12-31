use crate::crypto::{Envelope, SignedCertificate};
use serde::Serialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use tokio::sync::watch;

/// The receipt of technical section 12.2.
#[derive(Serialize)]
pub(crate) struct Receipt {
    pub v: u8,
    pub r#type: &'static str,
    pub signer: String,
    pub request_id: String,
    /// The seller tool; `None` for a channel probe (section 10.9).
    pub tool: Option<String>,
    pub context: String,
    pub profile: String,
    pub model: String,
    pub model_reported: Option<String>,
    pub upstream_id: Option<String>,
    pub http_status: Option<u16>,
    pub stream: bool,
    pub complete: bool,
    pub ended_by_seller: bool,
    pub certified: bool,
    pub input_tokens: Option<u64>,
    pub cached_tokens: Option<u64>,
    pub write_short_tokens: Option<u64>,
    pub write_long_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub usage: Option<Box<RawValue>>,
    pub provenance: Option<Box<RawValue>>,
    pub request_sha256: String,
    pub response_sha256: String,
    pub started_at: u64,
    pub first_token_at: Option<u64>,
    pub finished_at: u64,
    pub certificate: Option<SignedCertificate>,
}

/// The JSON syntax of the encoded envelope `{"payload":"…","sig":"…"}`
/// around its Base64 payload and hex signature (section 12.1).
const ENVELOPE_SYNTAX: usize = r#"{"payload":"","sig":""}"#.len();

impl Receipt {
    /// The bytes of the complete encoded signed envelope of this receipt,
    /// with its certificate in place: the Base64 of its JSON and a 64-byte
    /// signature in hex inside the envelope's JSON (section 12.2).
    pub fn envelope_bytes(&self) -> usize {
        serde_json::to_vec(self).map_or(usize::MAX, |json| {
            json.len().div_ceil(3) * 4 + 128 + ENVELOPE_SYNTAX
        })
    }
}

pub(crate) struct Record {
    /// The tool that may read the receipt; `None` lets every tool read it.
    pub tool: Option<String>,
    pub result: watch::Receiver<Option<Envelope>>,
    /// The bytes of the published envelope; the reserved bound of section
    /// 12.2 while it is pending.
    pub bytes: usize,
    /// X6, X6.2: a protected request's complete receipt package, set before
    /// its envelope is published; `None` inside is incomplete evidence.
    pub protected: Option<ProtectedPackage>,
    /// The request's `context`, by which its seller program ends it.
    pub context: [u8; 32],
    /// Set to end the running request (section 10.6, step 11); a record that
    /// is removed ends it too.
    pub end: tokio::sync::watch::Sender<bool>,
    /// The provider's response head has come.
    pub answered: bool,
}

/// X6.2: the package kept with its receipt until the seller's DELETE.
pub(crate) type ProtectedPackage = std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>;

/// The receipts by request id (technical section 6): a tool's receipt until
/// that tool deletes it, a probe receipt until the next group of its
/// (provider, model) ends or the pair is removed (section 10.7).
#[derive(Default)]
pub(crate) struct Records {
    pub entries: HashMap<String, Record>,
    /// A handoff froze the miner: no seller program request starts (section 6.2).
    pub frozen: bool,
    /// The bytes of the published and reserved envelopes of `entries`
    /// (sections 10.6 and 12.2).
    pub bytes: usize,
}

impl Records {
    /// Whether the receipt budgets of section 10.6, "Actual CVM capacity",
    /// leave room to reserve one more receipt of `bytes` envelope bytes:
    /// `receipts` entries, finished or pending, and `receipt_bytes` envelope
    /// bytes.
    pub fn room(&self, receipts: usize, receipt_bytes: usize, bytes: usize) -> bool {
        self.entries.len() < receipts && self.bytes + bytes <= receipt_bytes
    }

    /// Counts the published `envelope` of the kept receipt `request_id` and
    /// releases the rest of its reservation (section 12.2).
    pub fn published(&mut self, request_id: &str, envelope: &Envelope) {
        if let Some(record) = self.entries.get_mut(request_id) {
            let package = record.protected.as_ref().map_or(0, |package| {
                package
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .map_or(0, Vec::len)
            });
            let bytes = envelope.payload.len() + envelope.sig.len() + ENVELOPE_SYNTAX + package;
            self.bytes = self.bytes - record.bytes + bytes;
            record.bytes = bytes;
        }
    }

    /// Ends the keeping of the receipt `request_id` and releases its room.
    pub fn remove(&mut self, request_id: &str) -> Option<Record> {
        let record = self.entries.remove(request_id)?;
        self.bytes -= record.bytes;
        Some(record)
    }
}

/// `SHA256("tee-miner/v2/operation" || NUL || sign || request_id)` (technical
/// section 11.2).
pub(crate) fn operation_id(sign: &[u8; 32], request_id: &[u8; 16]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"tee-miner/v2/operation\0");
    hash.update(sign);
    hash.update(request_id);
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keys;

    fn receipt(usage: usize) -> Receipt {
        Receipt {
            v: 1,
            r#type: "receipt",
            signer: hex::encode([1; 32]),
            request_id: hex::encode([2; 16]),
            tool: Some("seller".into()),
            context: hex::encode([3; 32]),
            profile: "p".into(),
            model: "m".into(),
            model_reported: None,
            upstream_id: None,
            http_status: Some(200),
            stream: false,
            complete: true,
            ended_by_seller: false,
            certified: false,
            input_tokens: None,
            cached_tokens: None,
            write_short_tokens: None,
            write_long_tokens: None,
            output_tokens: None,
            usage: Some(
                RawValue::from_string(format!(r#"{{"x":"{}"}}"#, "a".repeat(usage))).unwrap(),
            ),
            provenance: None,
            request_sha256: hex::encode([4; 32]),
            response_sha256: hex::encode([5; 32]),
            started_at: 1,
            first_token_at: None,
            finished_at: 2,
            certificate: None,
        }
    }

    /// Section 12.2: the counted bytes are the complete encoded envelope,
    /// both for the largest envelope within 64 KiB and for the next payload
    /// byte, which is over the bound; publication counts the same bytes.
    #[test]
    fn the_counted_bytes_are_the_complete_encoded_envelope() {
        let keys = Keys::new();
        let fixed = serde_json::to_vec(&receipt(0)).unwrap().len();
        // The largest payload whose envelope fits: 23 + 128 + 4 * ceil(p / 3).
        let largest = (65_536 - 151) / 4 * 3;
        for (payload, expected) in [(largest, 65_535), (largest + 1, 65_539)] {
            let receipt = receipt(payload - fixed);
            let envelope = keys.envelope(b"tee-miner/v1/receipt", &receipt).unwrap();
            let encoded = serde_json::to_vec(&envelope).unwrap().len();
            assert_eq!(encoded, expected);
            assert_eq!(receipt.envelope_bytes(), encoded);
            assert_eq!(
                receipt.envelope_bytes() <= tee_miner_provider_api::RECEIPT_ENVELOPE_BYTES,
                expected == 65_535
            );
            let mut records = Records::default();
            let (_, result) = watch::channel(None);
            records.entries.insert(
                receipt.request_id.clone(),
                Record {
                    tool: None,
                    result,
                    bytes: 0,
                    protected: None,
                    context: [3; 32],
                    end: tokio::sync::watch::channel(false).0,
                    answered: false,
                },
            );
            records.published(&receipt.request_id, &envelope);
            assert_eq!(records.bytes, encoded);
        }
    }
}
