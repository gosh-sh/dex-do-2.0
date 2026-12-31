//! The single NoCloud envelope (X14, Providers VPSBG) of a machine that the module deploys: the
//! original paid R2 locator, the console's number of the server that the seed is installed on and
//! the port of the machine's API.

use sha2::{Digest, Sha256};

pub const MARKER: &[u8] = b"gosh-sandbox-r2-locator-";
const HEADER: &[u8] = b"#cloud-config\n# gosh-sandbox-r2-locator-v3\n# ";
const END: &[u8] = b"\n{}";
pub const HEADER_BYTES: usize = HEADER.len();
pub const FRAME_BYTES: usize = HEADER_BYTES + 100 + END.len();
/// The lowest port: the miner runs without the privilege to open a lower one.
pub const FIRST_PORT: u16 = 1024;
/// The highest port that a program chooses: Linux takes the ports of outgoing connections from
/// 32768 on, and a listener cannot open a port that such a connection holds.
pub const LAST_PORT: u16 = 32767;

pub fn envelope(locator: &[u8; 40], machine: u64, port: u16) -> String {
    format!(
        "{}{}{machine:016x}{port:04x}\n{{}}",
        std::str::from_utf8(HEADER).expect("ASCII locator framing"),
        hex::encode(locator)
    )
}

/// The port of the envelope with this locator and server number that has the digest `sha256`: a
/// console reports only the digest of an installed envelope.
pub fn port(locator: &[u8; 40], machine: u64, sha256: &[u8; 32]) -> Option<u16> {
    (FIRST_PORT..=u16::MAX)
        .find(|port| Sha256::digest(envelope(locator, machine, *port))[..] == sha256[..])
}

/// The locator, the server number and the port, the last two untrusted observations of the
/// allocation; a zero order or server number and a port below `FIRST_PORT` are refused.
pub fn parse(data: &[u8]) -> Result<([u8; 40], u64, u16), &'static str> {
    let bad = "invalid daughter R2 locator envelope";
    let hex = data
        .strip_prefix(HEADER)
        .and_then(|body| body.strip_suffix(END))
        .ok_or(bad)?;
    if hex.len() != 100
        || !hex
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(bad);
    }
    let (mut locator, mut machine, mut port) = ([0; 40], [0; 8], [0; 2]);
    hex::decode_to_slice(&hex[..80], &mut locator).map_err(|_| bad)?;
    hex::decode_to_slice(&hex[80..96], &mut machine).map_err(|_| bad)?;
    hex::decode_to_slice(&hex[96..], &mut port).map_err(|_| bad)?;
    let (machine, port) = (u64::from_be_bytes(machine), u16::from_be_bytes(port));
    if machine == 0 || locator[32..] == [0; 8] || port < FIRST_PORT {
        return Err(bad);
    }
    Ok((locator, machine, port))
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
                for port in [FIRST_PORT, u16::MAX] {
                    let locator = locator(order);
                    let encoded = envelope(&locator, machine, port);
                    assert_eq!(encoded.len(), FRAME_BYTES);
                    assert_eq!(parse(encoded.as_bytes()), Ok((locator, machine, port)));
                }
            }
        }
        for port in [0, FIRST_PORT - 1] {
            assert!(parse(envelope(&locator(1), 1, port).as_bytes()).is_err());
        }
        for order in [0, 1, u64::MAX] {
            for machine in [0, 1, u64::MAX] {
                let locator = locator(order);
                assert_eq!(
                    parse(envelope(&locator, machine, 1024).as_bytes()).is_ok(),
                    order != 0 && machine != 0
                );
            }
        }
    }

    /// Providers, VPSBG: on a recheck the module finds the port with which the envelope has the
    /// digest that the console reports, and none for another server, order or content.
    #[test]
    fn the_port_is_found_again_by_the_digest() {
        for expected in [FIRST_PORT, 23456, u16::MAX] {
            let digest = Sha256::digest(envelope(&locator(1), 2, expected)).into();
            assert_eq!(port(&locator(1), 2, &digest), Some(expected));
            assert_eq!(port(&locator(1), 3, &digest), None);
            assert_eq!(port(&locator(2), 2, &digest), None);
        }
    }

    #[test]
    fn noncanonical_frames_and_every_invalid_payload_byte_refused() {
        let correct = envelope(&locator(1), 2, 23456);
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
            HEADER_BYTES + 99,
            FRAME_BYTES - 1,
        ] {
            let mut shortened = canonical.to_vec();
            shortened.remove(i);
            assert!(parse(&shortened).is_err());
        }
        for earlier in ["locator-v1", "locator-v2"] {
            let earlier = correct.replace("locator-v3", earlier);
            assert!(parse(earlier.as_bytes()).is_err());
        }
        // Each non-lowercase-hex byte at each of the 100 character positions.
        for i in HEADER_BYTES..HEADER_BYTES + 100 {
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
