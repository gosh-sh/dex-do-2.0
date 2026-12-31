use super::*;

mod reader {
    use serde_json::Value;

    const RECORD: &[u8] = b"tee.policy.v1\0";
    const DATA: u8 = 11;

    #[derive(Clone, Debug, PartialEq)]
    pub struct PolicyOpening {
        pub scope: String,
        pub effective_at: u64,
        pub critical: bool,
        pub previous: Value,
        pub current: Value,
    }

    pub fn policy_opening(wasm: &[u8], code_hash: &[u8; 32]) -> Option<PolicyOpening> {
        if blake3::hash(wasm).as_bytes() != code_hash {
            return None;
        }
        let mut rest = wasm.strip_prefix(b"\0asm\x01\0\0\0")?;
        let mut found = None;
        while let Some((&id, tail)) = rest.split_first() {
            let (size, tail) = leb_u32(tail)?;
            let size = usize::try_from(size).ok()?;
            if tail.len() < size {
                return None;
            }
            let (payload, tail) = tail.split_at(size);
            rest = tail;
            if id != DATA {
                continue;
            }
            let (count, mut segments) = leb_u32(payload)?;
            for _ in 0..count {
                let (bytes, tail) = segment(segments)?;
                segments = tail;
                let mut at = 0;
                while let Some(offset) = find(&bytes[at..], RECORD) {
                    let record = &bytes[at + offset + RECORD.len()..];
                    let length = u32::from_le_bytes(record.get(..4)?.try_into().ok()?);
                    let json = record.get(4..4 + usize::try_from(length).ok()?)?;
                    if found.replace(json).is_some() {
                        return None;
                    }
                    at += offset + RECORD.len();
                }
            }
            if !segments.is_empty() {
                return None;
            }
        }
        parse(found?)
    }

    fn segment(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
        let (kind, mut rest) = leb_u32(bytes)?;
        match kind {
            0 => rest = constant(rest)?,
            1 => {}
            2 => rest = constant(leb_u32(rest)?.1)?,
            _ => return None,
        }
        let (size, rest) = leb_u32(rest)?;
        let size = usize::try_from(size).ok()?;
        (rest.len() >= size).then(|| rest.split_at(size))
    }

    fn constant(bytes: &[u8]) -> Option<&[u8]> {
        let (&op, rest) = bytes.split_first()?;
        let width = match op {
            0x41 | 0x23 => 5,
            0x42 => 10,
            _ => return None,
        };
        let end = rest.iter().take(width).position(|b| b & 0x80 == 0)?;
        rest[end + 1..].strip_prefix(&[0x0b])
    }

    fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    fn parse(bytes: &[u8]) -> Option<PolicyOpening> {
        let value: Value = serde_json::from_slice(bytes).ok()?;
        if !sorted(&value) || serde_json::to_vec(&value).ok()? != bytes {
            return None;
        }
        let object = value.as_object()?;
        if object.len() != 5 {
            return None;
        }
        let scope = object.get("scope")?.as_str()?;
        let effective_at = object.get("effective_at")?.as_str()?;
        let number: u64 = effective_at.parse().ok()?;
        if !scope.is_ascii() || number.to_string() != effective_at {
            return None;
        }
        let (previous, current) = (object.get("previous")?, object.get("current")?);
        if !previous.is_object() || !current.is_object() {
            return None;
        }
        Some(PolicyOpening {
            scope: scope.into(),
            effective_at: number,
            critical: object.get("critical")?.as_bool()?,
            previous: previous.clone(),
            current: current.clone(),
        })
    }

    fn sorted(value: &Value) -> bool {
        match value {
            Value::Object(map) => {
                let keys: Vec<_> = map.keys().map(String::as_bytes).collect();
                keys.windows(2).all(|w| w[0] < w[1]) && map.values().all(sorted)
            }
            Value::Array(items) => items.iter().all(sorted),
            _ => true,
        }
    }

    fn leb_u32(bytes: &[u8]) -> Option<(u32, &[u8])> {
        let mut value = 0u32;
        for (i, &byte) in bytes.iter().enumerate().take(5) {
            let bits = u32::from(byte & 0x7f);
            if i == 4 && bits > 0x0f {
                return None;
            }
            value |= bits << (7 * i);
            if byte & 0x80 == 0 {
                return Some((value, &bytes[i + 1..]));
            }
        }
        None
    }
}

const PREVIOUS: &[u8] = include_bytes!("../tests/fixtures/synthetic_policy.json");
const CURRENT: &[u8] = include_bytes!("../tests/fixtures/synthetic_policy_b.json");

fn leb(mut value: usize, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        out.push(if value > 0 { byte | 0x80 } else { byte });
        if value == 0 {
            break;
        }
    }
}

fn check_opening(wasm: &[u8]) {
    let hash = *blake3::hash(wasm).as_bytes();
    let opening = reader::policy_opening(wasm, &hash).expect("one canonical K4 record");
    assert_eq!(
        opening.scope,
        if cfg!(feature = "snp") {
            "snp:Genoa:*"
        } else if cfg!(feature = "tdx") {
            "tdx:*:*"
        } else {
            "nitro:*:*"
        }
    );
    assert_eq!(opening.effective_at, 1_850_000_000);
    assert!(opening.critical);
    assert_eq!(
        opening.previous,
        serde_json::from_slice::<serde_json::Value>(PREVIOUS).unwrap()
    );
    assert_eq!(
        opening.current,
        serde_json::from_slice::<serde_json::Value>(CURRENT).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(&opening.previous).unwrap(),
        in_force(opening.effective_at - 1).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(&opening.current).unwrap(),
        in_force(opening.effective_at).unwrap()
    );
}

/// K4: the product in a scope is written as the core reads it from the certificate, a processor name
/// for snp and the FMSPC in 12 lowercase hex digits for tdx, and it is always `*` for nitro.
#[test]
fn k4_every_scope_names_its_product_as_the_core_reads_it() {
    use tee_miner_verifier::{HardwareIdentity, SnpProduct};
    let snp = [SnpProduct::Milan, SnpProduct::Genoa, SnpProduct::Turin].map(|p| format!("{p:?}"));
    assert_eq!(snp, ["Milan", "Genoa", "Turin"]);
    let tdx = HardwareIdentity::Tdx {
        ppid: [0; 16],
        fmspc: [0x00, 0xa0, 0x65, 0x51, 0, 0],
    };
    assert_eq!(serde_json::to_value(tdx).unwrap()["fmspc"], "00a065510000");
    for (scope, _, _) in changes().unwrap() {
        let parts: Vec<_> = scope.split(':').collect();
        let [platform, product, hosting] = parts[..] else {
            panic!("{scope}")
        };
        let named = match platform {
            "snp" => snp.iter().any(|name| name == product),
            "tdx" => {
                let digit = |byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
                product.len() == 12 && product.bytes().all(digit)
            }
            "nitro" => false,
            _ => panic!("{scope}"),
        };
        assert!(named || product == "*", "{scope}");
        assert!(!hosting.is_empty(), "{scope}");
    }
}

#[cfg(feature = "snp")]
use tee_miner_verifier as verifier;
#[cfg(feature = "snp")]
#[allow(dead_code)]
#[path = "../../../tests/tee-verifier/fixtures/synthetic-https-v2/snp.rs"]
mod synthetic;

/// T section 20.1: the SNP contract takes the evidence of dstack as well as the measured UKI. The
/// release is the compose hash of the measured launch, under its admitted image alone. The test policy
/// records no guest POLICY and so admits no dstack report (section 20.2): here it records this one's.
#[cfg(feature = "snp")]
#[test]
fn v5_an_admitted_dstack_snp_report_gives_its_compose_hash() {
    use serde_json::{json, Value};
    let read = |text| serde_json::from_str::<Value>(text).unwrap();
    let launch = read(include_str!(
        "../../../tests/tee-verifier/fixtures/dstack/snp_v3_launch_reference.json"
    ));
    let bindings = read(include_str!(
        "../../../tests/tee-verifier/fixtures/synthetic-https-v2/manifest_v2_vectors.json"
    ));
    let manifest = bindings["cases"][0]["manifest"].as_str().unwrap();
    let dstack = synthetic::ReportCase::DstackReleaseRejected;
    let evidence = synthetic::evidence([7; 32], manifest.into(), dstack);
    let mut policy = crate::fixed_policy(synthetic::NOW).unwrap();
    policy.snp.platforms[0].guest_policy = Some(131_072);
    let release_under = |image: &Value| {
        let admit = json!({"release_id":launch["compose_hash"],"csp_ids":[],"module":false,
            "measurements":{"os_images":[{"kind":"snp","os_image_hash":image}],"uki":[]}});
        let admit = crate::wire::admit(&admit).unwrap();
        let packages = [0x31; tee_market_api::k1::IDS_LEN];
        let mut state = crate::State::new(crate::Address::from_bytes([0x21; 64]), &packages);
        state.admitted.put(admit.release, &admit.entry).unwrap();
        let stored = state.chunks().unwrap().bytes();
        let state = crate::State::decode(&stored).unwrap();
        verifier::verify_attestation_with_release_lookup(
            &evidence,
            &synthetic::collateral(),
            &policy,
            &verifier::VerificationContext {
                now_seconds: synthetic::NOW,
                expected_nonce: [7; 32],
            },
            &mut |key| crate::release_policy(&state, &policy, synthetic::NOW, key),
        )
        .map(|(tee, _)| json!(hex::encode(tee.release_id)))
    };
    assert_eq!(
        release_under(&launch["os_image_hash"]),
        Ok(launch["compose_hash"].clone())
    );
    assert_eq!(
        release_under(&json!("42".repeat(32))),
        Err(verifier::VerifyError::ReleaseRejected)
    );
}

#[test]
fn k4_generated_record_opens_and_supplies_both_applied_policies() {
    let mut segment = vec![1, 0, 0x41, 0, 0x0b];
    leb(POLICY_RECORD.len(), &mut segment);
    segment.extend(POLICY_RECORD);
    let mut wasm = b"\0asm\x01\0\0\0\x0b".to_vec();
    leb(segment.len(), &mut wasm);
    wasm.extend(segment);
    check_opening(&wasm);
}

#[test]
#[ignore = "requires the built verifier WASM in TEE_VERIFIER_WASM"]
fn k4_built_wasm_has_one_applied_policy_record() {
    let path = std::env::var_os("TEE_VERIFIER_WASM").expect("TEE_VERIFIER_WASM");
    let wasm = std::fs::read(path).unwrap();
    let record = wasm
        .windows(POLICY_RECORD.len())
        .filter(|window| *window == POLICY_RECORD)
        .count();
    assert_eq!(record, 1);
    check_opening(&wasm);
}
