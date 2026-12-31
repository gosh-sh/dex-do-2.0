//! Technical §§5, 7.1, 7.3 and 20.2. Replay the recorded challenge at capture time.
#![cfg(feature = "snp")]

#[path = "../../../tests/tee-verifier/fixtures/genuine_v2.rs"]
mod capture;

use capture::{turin, RECORDED};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use tee_miner_verifier::{decode_call, verify_call, Collateral, VerificationCall, VerifyError};

fn admit(call: &VerificationCall) -> Result<tee_miner_verifier::VerifiedTee, VerifyError> {
    let raw = serde_json::to_vec(call).unwrap();
    verify_call(&decode_call(&raw)?, u64::from(RECORDED))
}

#[test]
fn genuine_v2_core() {
    for (row, call) in [turin(), capture::milan()].into_iter().enumerate() {
        let verified = admit(&call).expect("recorded admission");
        assert_eq!(verified.release_id, call.policy.snp.uki[row].release_id);
        assert!(matches!(
            verified.hw_identity,
            tee_miner_verifier::HardwareIdentity::Snp {
                key_type: tee_miner_verifier::SnpKeyType::Vcek,
                ..
            }
        ));
        assert_eq!(verified.tcb_status, "UpToDate");
        assert_eq!(
            verified.key_manifest_hash,
            <[u8; 32]>::from(Sha256::digest(&call.submission.evidence.key_manifest))
        );
    }
}

#[test]
fn genuine_v2_binding() {
    let call = turin();
    let milan = serde_json::from_slice(include_bytes!(
        "../../../tests/tee-verifier/fixtures/snp-v2-2026-12-27/milan.json"
    ))
    .unwrap();
    for (row, evidence, expected_hash) in [
        (
            0,
            &call.submission.evidence,
            "179dabb4fadff526789802009727e418c5cfec907cf8378b065640ea625d0cb1",
        ),
        (
            1,
            &milan,
            "f4ec051c0ec5b01fb47c675c95e4f603cf9dcca84040fa4954f17059a8f39f35",
        ),
    ] {
        assert_eq!(evidence.nonce, call.expected_nonce);

        let manifest: Value = serde_json::from_slice(&evidence.key_manifest).unwrap();
        assert_eq!(manifest["v"], 2);
        let hash = Sha256::digest(&evidence.key_manifest);
        assert_eq!(hex::encode(hash), expected_hash);
        let binding = Sha512::new()
            .chain_update(b"tee-miner/v1/attest\0")
            .chain_update(call.expected_nonce)
            .chain_update(hash)
            .finalize();
        let carrier: Value = rmp_serde::from_slice(&evidence.attestation).unwrap();
        let report: Vec<u8> =
            serde_json::from_value(carrier["platform"]["data"]["report"].clone()).unwrap();
        assert_eq!(report.len(), 1184);
        assert_eq!(&report[80..144], &binding[..], "signed REPORT_DATA");
        assert_eq!(&report[144..192], call.policy.snp.uki[row].measurement);
        assert_eq!(
            carrier["stack"]["data"]["report_data"],
            serde_json::json!(&binding[..])
        );
    }
}

// MessagePack stores the report as a byte array. Walk its unsigned integers so the
// wire mutation changes just one payload byte even for a two-byte encoding.
fn damage_report(call: &mut VerificationCall, offset: usize) {
    let bytes = &mut call.submission.evidence.attestation;
    let mut pos = bytes
        .windows(10)
        .position(|w| w == b"\xa6report\xdc\x04\xa0")
        .unwrap()
        + 10;
    for i in 0..=offset {
        if bytes[pos] == 0xcc {
            pos += 1;
        }
        if i == offset {
            bytes[pos] ^= 1;
        }
        pos += 1;
    }
}

#[test]
fn genuine_v2_refusals() {
    use VerifyError::*;
    for (row, original) in [turin(), capture::milan()].into_iter().enumerate() {
        let check = |label: &str, change: &dyn Fn(&mut VerificationCall), reason| {
            let mut call = original.clone();
            change(&mut call);
            assert_eq!(admit(&call), Err(reason), "{label}");
        };
        check("nonce", &|c| c.expected_nonce[0] ^= 1, InvalidBinding);
        check(
            "manifest",
            &|c| c.submission.evidence.key_manifest[8] ^= 1,
            InvalidBinding,
        );
        check(
            "measurement",
            &|c| damage_report(c, 144),
            InvalidSnpEvidence,
        );
        check("TCB", &|c| damage_report(c, 384), InvalidSnpEvidence);
        check("signature", &|c| damage_report(c, 672), InvalidSnpEvidence);
        check(
            "policy row",
            &|c| c.policy.snp.uki[row].measurement[0] ^= 1,
            MeasurementRejected,
        );
        check(
            "revocation list",
            &|c| {
                let Collateral::Snp(snp) = &mut c.submission.collateral else {
                    unreachable!()
                };
                *snp.crls_der[0].last_mut().unwrap() ^= 1;
            },
            InvalidSnpEvidence,
        );
    }
}
