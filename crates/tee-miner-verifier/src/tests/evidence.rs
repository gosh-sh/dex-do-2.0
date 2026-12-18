//! Bounded wire decoding only. Synthetic containers do not establish signatures,
//! launch measurements or full miner binding.
use crate::{
    evidence::{decode_attestation, DstackPlatform},
    VerifyError,
};
#[cfg(feature = "tdx")]
use cc_eventlog::EventLogVersion;
use cc_eventlog::{RuntimeEvent, TdxEvent};
use serde::Serialize;

#[derive(Serialize)]
struct Document {
    version: u64,
    platform: Platform,
    stack: Stack,
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "data")]
enum Platform {
    #[serde(rename = "tdx")]
    Tdx {
        quote: Vec<u8>,
        event_log: Vec<TdxEvent>,
    },
    #[cfg(feature = "snp")]
    #[serde(rename = "sev-snp")]
    Snp {
        report: Vec<u8>,
        cert_chain: Vec<Vec<u8>>,
        mr_config: String,
    },
    #[serde(rename = "nitro-enclave")]
    Aws { nsm_quote: Vec<u8> },
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "data")]
enum Stack {
    #[serde(rename = "dstack")]
    Dstack {
        report_data: Vec<u8>,
        runtime_events: Vec<RuntimeEvent>,
        config: String,
    },
    #[serde(rename = "dstack-pod")]
    Pod {
        report_data: Vec<u8>,
        runtime_events: Vec<RuntimeEvent>,
        config: String,
        report_data_payload: String,
    },
}

fn tdx() -> Document {
    Document {
        version: 1,
        platform: Platform::Tdx {
            quote: vec![0; 16],
            event_log: vec![],
        },
        stack: Stack::Dstack {
            report_data: vec![0x42; 64],
            runtime_events: vec![],
            config: "{}".into(),
        },
    }
}

#[cfg(feature = "snp")]
fn snp() -> Document {
    Document {
        platform: Platform::Snp {
            report: super::MILAN_REPORT.to_vec(),
            cert_chain: vec![super::MILAN_VCEK.to_vec()],
            mr_config: "{}".into(),
        },
        ..tdx()
    }
}

fn encoded(document: &Document) -> Vec<u8> {
    rmp_serde::to_vec_named(document).unwrap()
}

fn code<T>(result: Result<T, VerifyError>) -> u16 {
    match result {
        Err(error) => error as u16,
        Ok(_) => panic!("invalid attestation framing was accepted"),
    }
}

#[test]
#[cfg(feature = "tdx")]
fn original_current_capture_decodes_without_authenticity_claims() {
    let original =
        include_bytes!("../../../../tests/tee-verifier/fixtures/dstack/tdx_lite_v1.msgpack");
    let decoded = match decode_attestation(original) {
        Ok(value) => value,
        Err(error) => panic!("current capture rejected:{}", error as u16),
    };
    assert_eq!(decoded.report_data, [0x42; 64]);
    assert!(matches!(decoded.platform, DstackPlatform::Tdx { .. }));
}

#[test]
#[cfg(feature = "snp")]
fn synthetic_snp_container_decodes_without_authenticity_claims() {
    let decoded = match decode_attestation(&encoded(&snp())) {
        Ok(value) => value,
        Err(error) => panic!("SNP container rejected:{}", error as u16),
    };
    match decoded.platform {
        DstackPlatform::Snp {
            report,
            cert_chain,
            mr_config,
        } => {
            assert_eq!(report.as_slice(), super::MILAN_REPORT);
            assert_eq!(cert_chain.len(), 1);
            assert_eq!(cert_chain[0].as_slice(), super::MILAN_VCEK);
            assert_eq!(mr_config, "{}");
        }
        _ => panic!("SNP kind changed"),
    }
}

#[test]
#[cfg(feature = "tdx")]
fn malformed_trailing_duplicate_and_deep_messagepack_are_rejected() {
    let original = encoded(&tdx());
    assert_eq!(code(decode_attestation(&[])), 1);
    assert_eq!(code(decode_attestation(&original[..original.len() - 1])), 1);
    let mut trailing = original.clone();
    trailing.push(0);
    assert_eq!(code(decode_attestation(&trailing)), 1);
    let mut duplicate = original;
    assert_eq!(duplicate[0], 0x83);
    duplicate[0] = 0x84;
    duplicate.extend(rmp_serde::to_vec("version").unwrap());
    duplicate.extend(rmp_serde::to_vec(&1_u64).unwrap());
    assert_eq!(code(decode_attestation(&duplicate)), 1);
    // An unknown deeply nested member cannot consume an unbounded decoder stack.
    let mut deep = encoded(&tdx());
    deep[0] = 0x84;
    deep.extend(rmp_serde::to_vec("nested").unwrap());
    deep.extend(std::iter::repeat_n(0x91, 129));
    deep.push(0xc0);
    assert_eq!(code(decode_attestation(&deep)), 1);
    let mut short_report = tdx();
    if let Stack::Dstack { report_data, .. } = &mut short_report.stack {
        report_data.pop();
    }
    assert_eq!(code(decode_attestation(&encoded(&short_report))), 1);
}

#[test]
fn unsupported_old_platform_stack_and_current_version_variants_fail_closed() {
    let legacy =
        include_bytes!("../../../../tests/tee-verifier/fixtures/dstack/snp_legacy_v0.scale");
    assert_eq!(code(decode_attestation(legacy)), 3);
    let mut newer = tdx();
    newer.version = 2;
    assert_eq!(code(decode_attestation(&encoded(&newer))), 3);
    let unsupported = Document {
        platform: Platform::Aws { nsm_quote: vec![] },
        ..tdx()
    };
    assert_eq!(code(decode_attestation(&encoded(&unsupported))), 3);
    let pod = Document {
        stack: Stack::Pod {
            report_data: vec![0; 64],
            runtime_events: vec![],
            config: "{}".into(),
            report_data_payload: String::new(),
        },
        ..tdx()
    };
    assert_eq!(code(decode_attestation(&encoded(&pod))), 3);
}

#[test]
#[cfg(feature = "tdx")]
fn inner_tdx_quote_and_config_limits_precede_crypto() {
    for limit in [crate::MAX_QUOTE_BYTES, crate::MAX_QUOTE_BYTES + 1] {
        let mut document = tdx();
        if let Platform::Tdx { quote, .. } = &mut document.platform {
            *quote = vec![0; limit];
        }
        let result = decode_attestation(&encoded(&document));
        if limit == crate::MAX_QUOTE_BYTES {
            assert!(result.is_ok());
        } else {
            assert_eq!(code(result), 2);
        }
    }
    for limit in [crate::MAX_CONFIG_BYTES, crate::MAX_CONFIG_BYTES + 1] {
        let mut document = tdx();
        if let Stack::Dstack { config, .. } = &mut document.stack {
            *config = " ".repeat(limit);
        }
        let result = decode_attestation(&encoded(&document));
        if limit == crate::MAX_CONFIG_BYTES {
            assert!(result.is_ok());
        } else {
            assert_eq!(code(result), 2);
        }
    }
}

#[test]
#[cfg(feature = "snp")]
fn inner_snp_config_and_certificate_limits_precede_crypto() {
    for limit in [crate::MAX_CONFIG_BYTES, crate::MAX_CONFIG_BYTES + 1] {
        let mut document = snp();
        if let Platform::Snp { mr_config, .. } = &mut document.platform {
            *mr_config = " ".repeat(limit);
        }
        let result = decode_attestation(&encoded(&document));
        if limit == crate::MAX_CONFIG_BYTES {
            assert!(result.is_ok());
        } else {
            assert_eq!(code(result), 2);
        }
    }
    for limit in [crate::MAX_CERT_BYTES, crate::MAX_CERT_BYTES + 1] {
        let mut document = snp();
        if let Platform::Snp { cert_chain, .. } = &mut document.platform {
            *cert_chain = vec![vec![0; limit]];
        }
        let result = decode_attestation(&encoded(&document));
        if limit == crate::MAX_CERT_BYTES {
            assert!(result.is_ok());
        } else {
            assert_eq!(code(result), 2);
        }
    }
}

#[test]
#[cfg(feature = "tdx")]
fn both_event_collections_and_payloads_have_boundary_and_one_over_cases() {
    for limit in [crate::MAX_EVENTS, crate::MAX_EVENTS + 1] {
        let mut document = tdx();
        if let Stack::Dstack { runtime_events, .. } = &mut document.stack {
            *runtime_events =
                vec![RuntimeEvent::new("a".into(), vec![], EventLogVersion::V1); limit];
        }
        let result = decode_attestation(&encoded(&document));
        if limit == crate::MAX_EVENTS {
            assert!(result.is_ok());
        } else {
            assert_eq!(code(result), 2);
        }
        let mut document = tdx();
        if let Platform::Tdx { event_log, .. } = &mut document.platform {
            let mut event = TdxEvent::new(3, 0x08000001, "a".into(), vec![]);
            event.digest = vec![0; 48];
            *event_log = vec![event; limit];
        }
        let result = decode_attestation(&encoded(&document));
        if limit == crate::MAX_EVENTS {
            assert!(result.is_ok());
        } else {
            assert_eq!(code(result), 2);
        }
    }
    for limit in [
        crate::MAX_EVENT_PAYLOAD_BYTES,
        crate::MAX_EVENT_PAYLOAD_BYTES + 1,
    ] {
        let mut document = tdx();
        if let Stack::Dstack { runtime_events, .. } = &mut document.stack {
            *runtime_events = vec![RuntimeEvent::new(
                "a".into(),
                vec![0; limit],
                EventLogVersion::V1,
            )];
        }
        let result = decode_attestation(&encoded(&document));
        if limit == crate::MAX_EVENT_PAYLOAD_BYTES {
            assert!(result.is_ok());
        } else {
            assert_eq!(code(result), 2);
        }
        let mut document = tdx();
        if let Platform::Tdx { event_log, .. } = &mut document.platform {
            let mut event = TdxEvent::new(3, 0x08000001, "a".into(), vec![0; limit]);
            event.digest = vec![0; 48];
            *event_log = vec![event];
        }
        let result = decode_attestation(&encoded(&document));
        if limit == crate::MAX_EVENT_PAYLOAD_BYTES {
            assert!(result.is_ok());
        } else {
            assert_eq!(code(result), 2);
        }
    }
}

#[test]
#[cfg(feature = "tdx")]
fn event_name_limits_count_utf8_bytes_in_both_event_collections() {
    for name in [
        "a".repeat(crate::MAX_EVENT_PAYLOAD_BYTES),
        "\u{e9}".repeat(crate::MAX_EVENT_PAYLOAD_BYTES / 2),
    ] {
        let mut document = tdx();
        if let Stack::Dstack { runtime_events, .. } = &mut document.stack {
            *runtime_events = vec![RuntimeEvent::new(name.clone(), vec![], EventLogVersion::V1)];
        }
        assert!(decode_attestation(&encoded(&document)).is_ok());
        let mut document = tdx();
        if let Platform::Tdx { event_log, .. } = &mut document.platform {
            let mut event = TdxEvent::new(3, 0x08000001, name, vec![]);
            event.digest = vec![0; 48];
            *event_log = vec![event];
        }
        assert!(decode_attestation(&encoded(&document)).is_ok());
    }
    let mut document = tdx();
    if let Stack::Dstack { runtime_events, .. } = &mut document.stack {
        *runtime_events = vec![RuntimeEvent::new(
            "a".repeat(crate::MAX_EVENT_PAYLOAD_BYTES + 1),
            vec![],
            EventLogVersion::V1,
        )];
    }
    assert_eq!(code(decode_attestation(&encoded(&document))), 2);
    let mut document = tdx();
    if let Platform::Tdx { event_log, .. } = &mut document.platform {
        let mut event = TdxEvent::new(
            3,
            0x08000001,
            "a".repeat(crate::MAX_EVENT_PAYLOAD_BYTES + 1),
            vec![],
        );
        event.digest = vec![0; 48];
        *event_log = vec![event];
    }
    assert_eq!(code(decode_attestation(&encoded(&document))), 2);
}

#[test]
#[cfg(feature = "tdx")]
fn maximum_escaped_v2_name_fits_but_combined_maxima_obey_the_outer_cap() {
    let make = |payload: Vec<u8>| {
        let runtime = RuntimeEvent::new(
            "\0".repeat(crate::MAX_EVENT_PAYLOAD_BYTES),
            payload,
            EventLogVersion::V2,
        );
        let mut event: TdxEvent = runtime.into();
        event.fill_preimage();
        event
    };
    let event = make(vec![]);
    assert!(event.preimage.as_ref().unwrap().len() > crate::MAX_CONFIG_BYTES);
    let mut document = tdx();
    if let Platform::Tdx { event_log, .. } = &mut document.platform {
        *event_log = vec![event];
    }
    let raw = encoded(&document);
    assert!(raw.len() < crate::MAX_ATTESTATION_BYTES);
    assert!(decode_attestation(&raw).is_ok());

    // Individually allowed name/payload values can have an encoded preimage and
    // total envelope above the profile cap; they are not promised simultaneous maxima.
    let event = make(vec![0; crate::MAX_EVENT_PAYLOAD_BYTES]);
    if let Platform::Tdx { event_log, .. } = &mut document.platform {
        *event_log = vec![event];
    }
    let raw = encoded(&document);
    assert!(raw.len() > crate::MAX_ATTESTATION_BYTES);
    assert_eq!(code(decode_attestation(&raw)), 2);
}

#[test]
#[cfg(feature = "snp")]
fn embedded_snp_cert_blobs_have_three_entry_application_headroom() {
    // Producer blobs may be a bundled certificate table; this is count/size
    // framing, never an assertion that each entry is one trusted DER issuer.
    for count in [3, 4] {
        let mut document = snp();
        if let Platform::Snp { cert_chain, .. } = &mut document.platform {
            *cert_chain = vec![vec![0]; count];
        }
        let result = decode_attestation(&encoded(&document));
        if count == 3 {
            assert!(result.is_ok());
        } else {
            assert_eq!(code(result), 2);
        }
    }
}

#[test]
fn tiny_inputs_with_hostile_declared_messagepack_lengths_fail_without_allocation_or_panic() {
    let replace_value = |raw: Vec<u8>, field: &str, prefix: &[u8]| {
        let key = rmp_serde::to_vec(field).unwrap();
        let start = raw
            .windows(key.len())
            .position(|bytes| bytes == key)
            .unwrap()
            + key.len();
        let mut changed = raw[..start].to_vec();
        changed.extend_from_slice(prefix);
        changed
    };
    for (field, prefix) in [
        ("config", [0xdb, 255, 255, 255, 255]),
        ("quote", [0xdd, 255, 255, 255, 255]),
        ("data", [0xdf, 255, 255, 255, 255]),
    ] {
        let raw = replace_value(encoded(&tdx()), field, &prefix);
        assert!(raw.len() < 256);
        assert_eq!(code(decode_attestation(&raw)), 1);
    }
    let mut raw = encoded(&tdx());
    raw[0] = 0x84;
    raw.extend(rmp_serde::to_vec("opaque").unwrap());
    raw.extend([0xc6, 255, 255, 255, 255]);
    assert_eq!(code(decode_attestation(&raw)), 1);
}
