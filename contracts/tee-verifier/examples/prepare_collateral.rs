//! Authenticated cache identity for the synthetic market harness's native readback.
#![forbid(unsafe_code)]

#[cfg(any(feature = "snp", feature = "tdx"))]
#[allow(dead_code)]
#[path = "../src/json.rs"]
mod json;
#[cfg(any(feature = "snp", feature = "tdx"))]
#[allow(dead_code)]
#[path = "../../../crates/tee-seller/src/policy_opening.rs"]
mod policy_opening;
#[cfg(any(feature = "snp", feature = "tdx"))]
#[allow(dead_code)]
#[path = "../src/wire.rs"]
mod wire;

#[cfg(any(feature = "snp", feature = "tdx"))]
use serde::Deserialize;
use std::process::ExitCode;
#[cfg(any(feature = "snp", feature = "tdx"))]
use std::{io, path::PathBuf};

#[cfg(any(feature = "snp", feature = "tdx"))]
const MALFORMED: u32 = 1002;

#[cfg(any(feature = "snp", feature = "tdx"))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    wasm: PathBuf,
    code_hash: String,
    body: String,
    now: u64,
}

#[cfg(any(feature = "snp", feature = "tdx"))]
fn prepare() -> Result<serde_json::Value, String> {
    let request: Request = serde_json::from_reader(io::stdin()).map_err(|e| e.to_string())?;
    let wasm = std::fs::read(request.wasm).map_err(|e| e.to_string())?;
    let hash: [u8; 32] = hex::decode(request.code_hash)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "code_hash must contain 32 bytes")?;
    let opening = policy_opening::policy_opening(&wasm, &hash)
        .ok_or("WASM does not authenticate the observed verifier policy")?;
    let policy = serde_json::from_value(if request.now < opening.effective_at {
        opening.previous
    } else {
        opening.current
    })
    .map_err(|e| e.to_string())?;
    let body = hex::decode(request.body).map_err(|e| e.to_string())?;
    let value = wire::decode(&body).map_err(|e| format!("preparation wire: {e}"))?;
    let (evidence, collateral) =
        wire::preparation(&value).map_err(|e| format!("preparation fields: {e}"))?;
    let prepared =
        tee_miner_verifier::prepare_collateral(&evidence, &collateral, &policy, request.now)
            .map_err(|e| format!("collateral preparation: {e:?}"))?;
    Ok(serde_json::json!({
        "cache_hash": hex::encode(prepared.cache_hash),
    }))
}

#[cfg(not(any(feature = "snp", feature = "tdx")))]
fn prepare() -> Result<serde_json::Value, String> {
    Err("Collateral preparation is unavailable on this verifier platform".into())
}

fn main() -> ExitCode {
    match prepare() {
        Ok(value) => {
            println!("{value}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
