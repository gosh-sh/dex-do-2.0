use serde::Deserialize;
use serde_json::value::RawValue;

static POLICY_RECORD: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/verification-policy.record"));

#[derive(Deserialize)]
struct Opening<'a> {
    scope: &'a str,
    effective_at: &'a str,
    critical: bool,
    #[serde(borrow)]
    previous: &'a RawValue,
    #[serde(borrow)]
    current: &'a RawValue,
}

fn opening() -> Result<Opening<'static>, u32> {
    let record = core::hint::black_box(POLICY_RECORD);
    let header = 14;
    let length = u32::from_le_bytes(record[header..header + 4].try_into().unwrap()) as usize;
    let json = &record[header + 4..];
    if length != json.len() {
        return Err(crate::MALFORMED);
    }
    serde_json::from_slice(json).map_err(|_| crate::MALFORMED)
}

pub fn in_force(now: u64) -> Result<&'static [u8], u32> {
    let opening = opening()?;
    let effective_at = opening.effective_at.parse().map_err(|_| crate::MALFORMED)?;
    let rule = if now < effective_at {
        opening.previous
    } else {
        opening.current
    };
    Ok(rule.get().as_bytes())
}

const HISTORICAL_CHANGES: &[(&str, u64, bool)] = if cfg!(feature = "test-policy") {
    &[
        ("nitro:*:*", 1_860_000_000, true),
        ("nitro:*:vpsbg", 1_870_000_000, false),
    ]
} else {
    &[]
};

pub fn changes() -> Result<impl Iterator<Item = (&'static str, u64, bool)>, u32> {
    let opening = opening()?;
    let effective_at = opening.effective_at.parse().map_err(|_| crate::MALFORMED)?;
    Ok((effective_at != 0)
        .then_some((opening.scope, effective_at, opening.critical))
        .into_iter()
        .chain(HISTORICAL_CHANGES.iter().copied()))
}

pub fn nitro_epoch(now: u64) -> Result<u64, u32> {
    Ok(changes()?
        .filter(|(scope, at, critical)| *critical && *at <= now && scope.starts_with("nitro:"))
        .map(|(_, at, _)| at)
        .max()
        .unwrap_or(0))
}

#[cfg(all(test, feature = "test-policy"))]
#[path = "policy_tests.rs"]
mod tests;
