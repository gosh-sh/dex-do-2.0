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
    assert_eq!(opening.scope, "snp:Genoa:*");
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
