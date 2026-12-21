//! X14's single public NoCloud envelope: the original paid R2 locator and the console's
//! number of the server that the seed is installed on.

pub const MARKER: &[u8] = b"gosh-sandbox-r2-locator-";
const HEADER: &[u8] = b"#cloud-config\n# gosh-sandbox-r2-locator-v2\n# ";
const END: &[u8] = b"\n{}";
pub const HEADER_BYTES: usize = HEADER.len();
pub const FRAME_BYTES: usize = HEADER_BYTES + 96 + END.len();

pub fn envelope(locator: &[u8; 40], machine: u64) -> String {
    format!(
        "{}{}{machine:016x}\n{{}}",
        std::str::from_utf8(HEADER).expect("ASCII locator framing"),
        hex::encode(locator)
    )
}

/// The locator and the server number, which is an untrusted observation of the allocation; a zero
/// order or server number is refused.
pub fn parse(data: &[u8]) -> Result<([u8; 40], u64), &'static str> {
    let bad = "invalid daughter R2 locator envelope";
    let hex = data
        .strip_prefix(HEADER)
        .and_then(|body| body.strip_suffix(END))
        .ok_or(bad)?;
    if hex.len() != 96
        || !hex
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(bad);
    }
    let (mut locator, mut machine) = ([0; 40], [0; 8]);
    hex::decode_to_slice(&hex[..80], &mut locator).map_err(|_| bad)?;
    hex::decode_to_slice(&hex[80..], &mut machine).map_err(|_| bad)?;
    let machine = u64::from_be_bytes(machine);
    if machine == 0 || locator[32..] == [0; 8] {
        return Err(bad);
    }
    Ok((locator, machine))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locator(order: u64) -> [u8; 40] {
        let mut bytes = [0; 40];
        for (i, byte) in bytes[..32].iter_mut().enumerate() {
            *byte = (i * 7) as u8;
        }
        bytes[32..].copy_from_slice(&order.to_be_bytes());
        bytes
    }

    #[test]
    fn exact_roundtrip_and_nonzero_boundaries() {
        for order in [1, 255, 256, u64::MAX] {
            for machine in [1, 255, 256, u64::MAX] {
                let locator = locator(order);
                let encoded = envelope(&locator, machine);
                assert_eq!(encoded.len(), FRAME_BYTES);
                assert_eq!(parse(encoded.as_bytes()), Ok((locator, machine)));
            }
        }
        for order in [0, 1, u64::MAX] {
            for machine in [0, 1, u64::MAX] {
                let locator = locator(order);
                assert_eq!(
                    parse(envelope(&locator, machine).as_bytes()).is_ok(),
                    order != 0 && machine != 0
                );
            }
        }
    }

    #[test]
    fn noncanonical_frames_and_every_invalid_payload_byte_refused() {
        let correct = envelope(&locator(1), 2);
        let canonical = correct.as_bytes();
        assert!(parse(canonical).is_ok());
        let mut trailing = canonical.to_vec();
        trailing.push(b'\n');
        assert!(parse(&trailing).is_err());
        let mut duplicated = canonical.to_vec();
        duplicated.extend_from_slice(canonical);
        assert!(parse(&duplicated).is_err());
        for i in [
            0,
            HEADER_BYTES - 1,
            HEADER_BYTES,
            HEADER_BYTES + 95,
            FRAME_BYTES - 1,
        ] {
            let mut shortened = canonical.to_vec();
            shortened.remove(i);
            assert!(parse(&shortened).is_err());
        }
        let v1 = correct.replace("locator-v2", "locator-v1");
        assert!(parse(v1.as_bytes()).is_err());
        // Each non-lowercase-hex byte at each of the 96 character positions.
        for i in HEADER_BYTES..HEADER_BYTES + 96 {
            for invalid in 0..=u8::MAX {
                if invalid.is_ascii_digit() || (b'a'..=b'f').contains(&invalid) {
                    continue;
                }
                let mut malformed = canonical.to_vec();
                malformed[i] = invalid;
                assert!(parse(&malformed).is_err(), "offset {i}, byte {invalid}");
            }
        }
    }
}
