//! Synthetic baselines for the runtime measurements; never linked into the library.
use std::{fs, path::Path};

use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tee_miner_verifier as verifier;

#[allow(dead_code)]
#[path = "../../fixtures/synthetic-https-v2/snp.rs"]
mod snp;

fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    anyhow::ensure!(
        args.len() == 3,
        "expected TDX fixture JSON and output directory"
    );
    let output = Path::new(&args[2]);
    fs::create_dir_all(output)?;
    let nonce = [0x77; 32];
    let manifest = serde_json::to_vec(&json!({
        "kem": "55".repeat(32),
        "operator": hex::encode(SigningKey::from_bytes(&[0x22; 32]).verifying_key().to_bytes()),
        "sign": hex::encode(SigningKey::from_bytes(&[0x11; 32]).verifying_key().to_bytes()),
        "tls_spki_sha256": "33".repeat(32), "tools": {}, "v": 2
    }))?;
    let tdx: Value = serde_json::from_slice(&fs::read(&args[1])?)?;
    for (platform, evidence, collateral, policy) in [
        (
            "snp",
            snp::evidence(nonce, manifest, snp::ReportCase::Good),
            snp::collateral(),
            snp::policy([0x44; 32]),
        ),
        (
            "tdx",
            serde_json::from_value(tdx["verify"]["evidence"].clone())?,
            serde_json::from_value(tdx["verify"]["collateral"].clone())?,
            serde_json::from_value(tdx["policy"].clone())?,
        ),
    ] {
        let prepare = verifier::CollateralPreparationCall {
            v: 1,
            submission: verifier::Submission {
                v: 1,
                evidence,
                collateral,
            },
            policy,
        };
        let prepared = verifier::prepare_call(&prepare, snp::NOW)?;
        let cold = verifier::VerificationCall {
            v: 1,
            submission: prepare.submission.clone(),
            policy: prepare.policy.clone(),
            expected_nonce: nonce,
        };
        let cached = verifier::CachedVerificationCall {
            v: 1,
            evidence: prepare.submission.evidence.clone(),
            cache: prepared.cache,
            expected_cache_hash: prepared.cache_hash,
            policy: prepare.policy.clone(),
            expected_nonce: nonce,
        };
        let verified = verifier::verify_call(&cold, snp::NOW)?;
        let renewed = verifier::verify_cached_call(&cached, snp::NOW)?;
        assert_eq!(
            serde_json::to_value(verified)?,
            serde_json::to_value(renewed)?
        );
        for (entry, value) in [
            ("verify", serde_json::to_value(cold)?),
            ("prepare-collateral", serde_json::to_value(prepare)?),
            ("verify-cached", serde_json::to_value(cached)?),
        ] {
            fs::write(
                output.join(format!("{platform}-{entry}.json")),
                serde_json::to_vec(&value)?,
            )?;
        }
        println!("{platform}: synthetic verify, preparation and cached baseline PASS");
    }
    Ok(())
}
