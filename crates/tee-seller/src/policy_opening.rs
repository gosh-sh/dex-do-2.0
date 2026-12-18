//! K4: the policy opening of a verifier code selection, the one `tee.policy.v1` record in the
//! admitted static data of the selected WASM, whose bytes are authenticated by the selection's
//! `code_hash` (AVM `CodeHash = blake3(wasm_binary)`). AVM admits no custom section.

use serde_json::Value;

/// K4: the record's name and its NUL; a little-endian u32 length and the JSON follow.
const RECORD: &[u8] = b"tee.policy.v1\0";
/// The WASM data section.
const DATA: u8 = 11;

/// K4: the opening of one selection.
#[derive(Clone, Debug, PartialEq)]
pub struct PolicyOpening {
    pub scope: String,
    pub effective_at: u64,
    pub critical: bool,
    pub previous: Value,
    pub current: Value,
}

/// K4: the opening in `wasm`, whose BLAKE3 must be `code_hash`; `None` for bytes of another
/// code, a malformed module, no or more than one `tee.policy.v1` record in its data segments, a
/// record that does not fit in its segment, or one that is not the exact canonical JSON.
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

/// V4: the policy of the executable `wasm` in force at `now`, as the verifier contract selects
/// it: its opening's `previous` before `effective_at`, else its `current`.
pub fn in_force(wasm: &[u8], now: u64) -> Option<Value> {
    let opening = policy_opening(wasm, blake3::hash(wasm).as_bytes())?;
    Some(if now < opening.effective_at {
        opening.previous
    } else {
        opening.current
    })
}

/// One data segment: its bytes and the bytes after it (active with memory 0, passive, or active
/// with a memory index; the offset is one constant instruction).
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

/// A constant offset expression `i32.const`, `i64.const` or `global.get` and its `end`.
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
    // Compact, sorted, without duplicate keys: the exact bytes of its canonical form.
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

/// Object keys in strictly increasing byte order, at every depth.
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

/// An unsigned LEB128 u32 of the WASM binary format and the bytes after it.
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

#[cfg(test)]
mod tests {
    use super::*;

    const OPENING: &[u8] = br#"{"critical":true,"current":{"a":1},"effective_at":"7","previous":{"a":0},"scope":"snp:*"}"#;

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
    fn section(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![id];
        leb(payload.len(), &mut out);
        out.extend(payload);
        out
    }
    /// The bytes of the record of `json`, between other static data.
    fn record(json: &[u8]) -> Vec<u8> {
        let mut out = b"static".to_vec();
        out.extend(RECORD);
        out.extend((json.len() as u32).to_le_bytes());
        out.extend(json);
        out.extend(b"more");
        out
    }
    /// A data section with active segments at offset 11, whose `i32.const` LEB is 0x0b.
    fn data(segments: &[Vec<u8>]) -> Vec<u8> {
        let mut payload = Vec::new();
        leb(segments.len(), &mut payload);
        for bytes in segments {
            payload.extend([0, 0x41, 0x0b, 0x0b]);
            leb(bytes.len(), &mut payload);
            payload.extend(bytes);
        }
        section(DATA, &payload)
    }
    fn custom(name: &[u8], contents: &[u8]) -> Vec<u8> {
        let mut payload = vec![name.len() as u8];
        payload.extend(name);
        payload.extend(contents);
        section(0, &payload)
    }
    fn module(sections: &[Vec<u8>]) -> (Vec<u8>, [u8; 32]) {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        // A type section with no types comes before.
        wasm.extend([1, 1, 0]);
        for s in sections {
            wasm.extend(s);
        }
        let hash = *blake3::hash(&wasm).as_bytes();
        (wasm, hash)
    }

    #[test]
    fn k4_the_opening_is_the_one_canonical_static_data_record_of_the_selected_code() {
        let (wasm, hash) = module(&[data(&[b"x".to_vec(), record(OPENING)])]);
        let opening = policy_opening(&wasm, &hash).unwrap();
        assert_eq!(opening.scope, "snp:*");
        assert_eq!(opening.effective_at, 7);
        assert!(opening.critical);
        assert_eq!(opening.current, serde_json::json!({"a":1}));
        // A passive segment holds it as well.
        let mut payload = vec![1, 1];
        let bytes = record(OPENING);
        leb(bytes.len(), &mut payload);
        payload.extend(&bytes);
        let (wasm, hash) = module(&[section(DATA, &payload)]);
        assert!(policy_opening(&wasm, &hash).is_some(), "passive segment");
    }

    #[test]
    fn k4_a_custom_section_is_never_the_opening() {
        let mut contents = (OPENING.len() as u32).to_le_bytes().to_vec();
        contents.extend(OPENING);
        let (wasm, hash) = module(&[custom(b"tee.policy.v1", OPENING)]);
        assert!(policy_opening(&wasm, &hash).is_none(), "custom section");
        let (wasm, hash) = module(&[custom(RECORD, &contents)]);
        assert!(
            policy_opening(&wasm, &hash).is_none(),
            "record in a custom section"
        );
    }

    #[test]
    fn k4_other_code_or_a_missing_duplicate_cut_or_uncanonical_record_has_no_opening() {
        let (wasm, mut hash) = module(&[data(&[record(OPENING)])]);
        hash[0] ^= 1;
        assert!(policy_opening(&wasm, &hash).is_none(), "another code hash");
        let (wasm, hash) = module(&[data(&[OPENING.to_vec()])]);
        assert!(policy_opening(&wasm, &hash).is_none(), "no record");
        let (wasm, hash) = module(&[data(&[record(OPENING), record(OPENING)])]);
        assert!(policy_opening(&wasm, &hash).is_none(), "two records");
        let twice = [data(&[record(OPENING)]), data(&[record(OPENING)])];
        let (wasm, hash) = module(&twice);
        assert!(policy_opening(&wasm, &hash).is_none(), "two data sections");
        let mut cut = record(OPENING);
        cut.truncate(cut.len() - 5);
        let (wasm, hash) = module(&[data(&[cut])]);
        assert!(
            policy_opening(&wasm, &hash).is_none(),
            "record beyond its segment"
        );
        for bad in [
            &br#"{"critical":true,"current":{"a":1},"effective_at":"07","previous":{"a":0},"scope":"snp:*"}"#[..],
            br#"{"critical":true, "current":{"a":1},"effective_at":"7","previous":{"a":0},"scope":"snp:*"}"#,
            br#"{"current":{"a":1},"critical":true,"effective_at":"7","previous":{"a":0},"scope":"snp:*"}"#,
            br#"{"critical":true,"current":{"b":1,"a":1},"effective_at":"7","previous":{"a":0},"scope":"snp:*"}"#,
            br#"{"critical":true,"current":{"a":1},"effective_at":7,"previous":{"a":0},"scope":"snp:*"}"#,
            br#"{"critical":true,"current":{"a":1},"effective_at":"7","extra":0,"previous":{"a":0},"scope":"snp:*"}"#,
            br#"{"critical":true,"current":{"a":1,"a":1},"effective_at":"7","previous":{"a":0},"scope":"snp:*"}"#,
        ] {
            let (wasm, hash) = module(&[data(&[record(bad)])]);
            assert!(
                policy_opening(&wasm, &hash).is_none(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let (mut wasm, _) = module(&[data(&[record(OPENING)])]);
        wasm.truncate(wasm.len() - 1);
        let hash = *blake3::hash(&wasm).as_bytes();
        assert!(policy_opening(&wasm, &hash).is_none(), "truncated");
    }
}
