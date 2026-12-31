//! Admission of immutable, hash-pinned V1 policy artifacts.

#[path = "src/json.rs"]
mod json;
// Reuse the core's exact schema without building cryptographic backends as
// host dependencies of their own contract. The schema names one backend type,
// in the TDX collateral variant, which a policy never contains.
#[allow(dead_code)]
mod policy_types {
    mod dcap_qvl {
        #[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
        pub struct QuoteCollateralV3 {}
    }
    include!("../../crates/tee-miner-verifier/src/types.rs");
}
#[allow(dead_code)]
#[path = "../../crates/tee-miner-verifier/src/wire.rs"]
mod wire;

use policy_types::{ProviderPolicy, VerificationPolicy};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    path::{Path, PathBuf},
};

const APPROVED_PRODUCTION_POLICY_SHA256: &str =
    "f1b31f68d3332bf9606535c9d1f78564164f6f3a3c730d4f00222f812e7969e4";

fn main() {
    let platforms: Vec<_> = ["SNP", "TDX", "NITRO"]
        .into_iter()
        .filter(|name| env::var_os(format!("CARGO_FEATURE_{name}")).is_some())
        .collect();
    assert_eq!(platforms.len(), 1, "select exactly one verifier platform");
    let test = env::var_os("CARGO_FEATURE_TEST_POLICY").is_some();
    println!("cargo:rerun-if-changed=src/json.rs");
    println!("cargo:rerun-if-changed=../../crates/tee-miner-verifier/src/types.rs");
    println!("cargo:rerun-if-changed=../../crates/tee-miner-verifier/src/wire.rs");
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo manifest directory"));
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    let (scope, effective_at, critical, previous, current) = if test {
        (
            match platforms[0] {
                "SNP" => "snp:Genoa:*",
                "TDX" => "tdx:*:*",
                _ => "nitro:*:*",
            },
            1_850_000_000u64,
            true,
            checked(&root, "tests/fixtures/synthetic_policy", platforms[0], None),
            checked(
                &root,
                "tests/fixtures/synthetic_policy_b",
                platforms[0],
                None,
            ),
        )
    } else {
        let policy = checked(
            &root,
            "policy/production",
            platforms[0],
            Some(APPROVED_PRODUCTION_POLICY_SHA256),
        );
        let scope = match platforms[0] {
            "SNP" => "snp:*:*",
            "TDX" => "tdx:*:*",
            _ => "nitro:*:*",
        };
        (scope, 0, false, policy.clone(), policy)
    };
    let value = serde_json::json!({
        "scope": scope,
        "effective_at": effective_at.to_string(),
        "critical": critical,
        "previous": previous,
        "current": current,
    });
    let bytes = serde_json::to_vec(&value).expect("canonical policy opening");
    let mut record = b"tee.policy.v1\0".to_vec();
    let len = u32::try_from(bytes.len()).expect("policy opening fits u32");
    record.extend_from_slice(&len.to_le_bytes());
    record.extend_from_slice(&bytes);
    fs::write(output.join("verification-policy.record"), record).expect("write policy record");
}

fn checked(root: &Path, stem: &str, platform: &str, approved: Option<&str>) -> serde_json::Value {
    let artifact = format!("{stem}.json");
    let digest = format!("{stem}.sha256");
    println!("cargo:rerun-if-changed={artifact}");
    println!("cargo:rerun-if-changed={digest}");
    let bytes = fs::read(root.join(&artifact))
        .unwrap_or_else(|_| panic!("{artifact} is required; no default policy is available"));
    let expected =
        fs::read_to_string(root.join(&digest)).unwrap_or_else(|_| panic!("{digest} is required"));
    let expected = expected.strip_suffix('\n').unwrap_or(&expected);
    assert!(
        expected.len() == 64
            && expected
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "policy digest must be exactly 32 lowercase-hex bytes"
    );
    let actual = format!("{:x}", Sha256::digest(&bytes));
    assert_eq!(
        expected, actual,
        "policy SHA-256 does not match its exact bytes"
    );
    if let Some(approved) = approved {
        assert_eq!(
            actual, approved,
            "production policy must match its approved SHA-256"
        );
    }
    let value = json::parse(&bytes).expect("policy must be JSON without duplicate keys");
    let policy: VerificationPolicy = serde_json::from_value(value.clone())
        .expect("policy must have the complete VerificationPolicy type");
    assert!(
        json::object_shapes(&value, &serde_json::to_value(&policy).expect("policy JSON")),
        "policy structs must be JSON objects"
    );
    assert!(
        matches!(policy.provider, ProviderPolicy::A),
        "market verifier requires provider policy A"
    );
    assert!(
        policy.releases.is_empty()
            && policy.snp.uki.is_empty()
            && policy
                .nitro
                .as_ref()
                .is_none_or(|nitro| nitro.pcr0.is_empty()),
        "only tee.admit may authorize release measurements"
    );
    assert!(
        platform != "NITRO" || policy.nitro.is_some(),
        "Nitro builds require a fixed Nitro trust root"
    );
    // Proposed technical section 20.2: beside the rows of a CPU stepping, a row
    // of the same product that names none would also admit that stepping, at
    // its own floor.
    let rows = &policy.snp.platforms;
    let stepped: Vec<_> = rows
        .iter()
        .filter(|row| row.stepping.is_some())
        .map(|row| row.product)
        .collect();
    assert!(
        rows.iter()
            .all(|row| row.stepping.is_some() || !stepped.contains(&row.product)),
        "either every SNP row of a product names a CPU stepping or none does"
    );
    value
}
