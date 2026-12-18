//! X14's single public NoCloud envelope for the original paid R2 locator.

pub const MARKER: &[u8] = b"gosh-sandbox-r2-locator-";
const HEADER: &[u8] = b"#cloud-config\n# gosh-sandbox-r2-locator-v1\n# ";
const END: &[u8] = b"\n{}";
pub const HEADER_BYTES: usize = HEADER.len();
pub const FRAME_BYTES: usize = HEADER_BYTES + 80 + END.len();

pub fn envelope(locator: &[u8; 40]) -> String {
    format!(
        "{}{}\n{{}}",
        std::str::from_utf8(HEADER).expect("ASCII locator framing"),
        hex::encode(locator)
    )
}

pub fn parse(data: &[u8]) -> Result<[u8; 40], &'static str> {
    let bad = "invalid daughter R2 locator envelope";
    let hex = data
        .strip_prefix(HEADER)
        .and_then(|body| body.strip_suffix(END))
        .ok_or(bad)?;
    if hex.len() != 80
        || !hex
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(bad);
    }
    let mut locator = [0; 40];
    hex::decode_to_slice(hex, &mut locator).map_err(|_| bad)?;
    Ok(locator)
}
