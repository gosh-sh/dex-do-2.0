//! Current v1 dstack and SNP UKI containers. Decoding establishes no authenticity.

use cc_eventlog::{RuntimeEvent, TdxEvent};
use serde::Deserialize;

use crate::{
    bounds::at_most, VerifyError, MAX_ATTESTATION_BYTES, MAX_CERT_BYTES, MAX_CONFIG_BYTES,
    MAX_EVENTS, MAX_EVENT_PAYLOAD_BYTES, MAX_QUOTE_BYTES,
};

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", content = "data", deny_unknown_fields)]
pub(crate) enum DstackPlatform {
    #[serde(rename = "tdx")]
    Tdx {
        quote: Vec<u8>,
        event_log: Vec<TdxEvent>,
    },
    #[serde(rename = "sev-snp")]
    Snp {
        report: Vec<u8>,
        cert_chain: Vec<Vec<u8>>,
        mr_config: String,
    },
}

#[derive(Deserialize)]
#[serde(tag = "kind", content = "data", deny_unknown_fields)]
enum Stack {
    #[serde(rename = "dstack")]
    Dstack {
        report_data: Vec<u8>,
        runtime_events: Vec<RuntimeEvent>,
        config: String,
    },
    #[serde(rename = "uki")]
    Uki { report_data: Vec<u8> },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Kind {
    kind: String,
    #[serde(rename = "data")]
    _data: serde::de::IgnoredAny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u64,
    platform: Kind,
    stack: Kind,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestation {
    version: u64,
    platform: DstackPlatform,
    stack: Stack,
}

pub(crate) struct DstackEvidence {
    pub report_data: [u8; 64],
    #[cfg_attr(not(feature = "snp"), allow(dead_code))]
    pub uki: bool,
    #[cfg_attr(not(feature = "tdx"), allow(dead_code))]
    pub runtime_events: Vec<RuntimeEvent>,
    pub config: String,
    pub platform: DstackPlatform,
}

pub(crate) fn decode_attestation(raw: &[u8]) -> Result<DstackEvidence, VerifyError> {
    at_most(raw.len(), MAX_ATTESTATION_BYTES)?;
    // VersionedAttestation's old SCALE form starts with its enum discriminant;
    // the supported named v1 MessagePack document starts with a map marker.
    match raw.first() {
        None => return Err(VerifyError::MalformedInput),
        Some(0) => return Err(VerifyError::UnsupportedEvidence),
        _ => {}
    }
    // The borrowed first pass validates all lengths and depth before the
    // owned decoder can reserve buffers. Keeping the real MessagePack decoder
    // in both passes also preserves vendor binary-byte deserialization.
    let mut decoder = rmp_serde::Deserializer::from_read_ref(raw);
    decoder.set_max_depth(128);
    let header = Header::deserialize(&mut decoder).map_err(|_| VerifyError::MalformedInput)?;
    if header.version != 1
        || ![
            #[cfg(feature = "tdx")]
            "tdx",
            #[cfg(feature = "snp")]
            "sev-snp",
        ]
        .contains(&header.platform.kind.as_str())
        || !["dstack", "uki"].contains(&header.stack.kind.as_str())
        || (header.stack.kind == "uki" && header.platform.kind != "sev-snp")
    {
        // Even unsupported containers must have one complete, unambiguous
        // envelope rather than valid-looking data followed by a second value.
        let _: Header = decode_complete(raw)?;
        return Err(VerifyError::UnsupportedEvidence);
    }
    let document: Attestation = decode_complete(raw)?;
    if document.version != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    let (report_data, runtime_events, config, uki) = match document.stack {
        Stack::Dstack {
            report_data,
            runtime_events,
            config,
        } => (report_data, runtime_events, config, false),
        Stack::Uki { report_data } => (report_data, Vec::new(), String::new(), true),
    };
    let report_data = report_data
        .try_into()
        .map_err(|_| VerifyError::MalformedInput)?;
    at_most(config.len(), MAX_CONFIG_BYTES)?;
    at_most(runtime_events.len(), MAX_EVENTS)?;
    for event in &runtime_events {
        at_most(event.event.len(), MAX_EVENT_PAYLOAD_BYTES)?;
        at_most(event.payload.len(), MAX_EVENT_PAYLOAD_BYTES)?;
    }
    match &document.platform {
        DstackPlatform::Tdx { quote, event_log } => {
            at_most(quote.len(), MAX_QUOTE_BYTES)?;
            at_most(event_log.len(), MAX_EVENTS)?;
            for event in event_log {
                at_most(event.event.len(), MAX_EVENT_PAYLOAD_BYTES)?;
                at_most(event.event_payload.len(), MAX_EVENT_PAYLOAD_BYTES)?;
                if let Some(preimage) = &event.preimage {
                    at_most(preimage.len(), MAX_ATTESTATION_BYTES)?;
                }
            }
        }
        DstackPlatform::Snp {
            report,
            cert_chain,
            mr_config,
        } => {
            at_most(report.len(), MAX_QUOTE_BYTES)?;
            at_most(mr_config.len(), MAX_CONFIG_BYTES)?;
            // Upstream emits zero or one bundled certificate-table blob.
            // Three blobs is bounded application-profile headroom, not a
            // requirement that each entry contain one DER certificate.
            at_most(cert_chain.len(), 3)?;
            for cert in cert_chain {
                at_most(cert.len(), MAX_CERT_BYTES)?;
            }
        }
    }
    Ok(DstackEvidence {
        report_data,
        uki,
        runtime_events,
        config,
        platform: document.platform,
    })
}

fn decode_complete<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T, VerifyError> {
    let mut cursor = std::io::Cursor::new(raw);
    let mut decoder = rmp_serde::Deserializer::new(&mut cursor);
    decoder.set_max_depth(128);
    let value = T::deserialize(&mut decoder).map_err(|_| VerifyError::MalformedInput)?;
    drop(decoder);
    if cursor.position() != raw.len() as u64 {
        return Err(VerifyError::MalformedInput);
    }
    Ok(value)
}
