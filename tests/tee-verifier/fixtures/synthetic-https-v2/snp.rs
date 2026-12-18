//! Synthetic test-authorized SNP signing hierarchy; never hardware evidence.

use super::verifier;
use p384::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use serde_json::json;
use sha2::{Digest, Sha256, Sha384, Sha512};

#[path = "../messagepack.rs"]
mod packed;
pub(crate) use packed::messagepack;

pub(crate) const NOW: u64 = 1_800_000_000;
pub(crate) const MEASUREMENT: [u8; 48] = [0x42; 48];
pub(crate) const CHIP_ID: [u8; 64] = [0x63; 64];

#[derive(Clone, Copy)]
pub(crate) enum ReportCase {
    Good,
    WrongNonce,
    InvalidSignature,
    #[allow(
        dead_code,
        reason = "used by verifier tests; shared with deployment tests"
    )]
    OtherMeasurement,
    DstackReleaseRejected,
    /// The same chip after a firmware update that raises the microcode SVN
    /// of its TCB to 2; its collateral is `collateral_microcode_2`.
    #[allow(dead_code, reason = "used by the market run's critical change")]
    MicrocodeTwo,
}

#[derive(serde::Deserialize)]
pub(crate) struct LaunchSource {
    pub(crate) platform: LaunchPlatform,
    pub(crate) stack: LaunchStack,
}
#[derive(serde::Deserialize)]
pub(crate) struct LaunchPlatform {
    pub(crate) data: LaunchData,
}
#[derive(serde::Deserialize)]
pub(crate) struct LaunchData {
    #[serde(deserialize_with = "byte_storage")]
    pub(crate) report: Vec<u8>,
    pub(crate) mr_config: String,
}
#[derive(serde::Deserialize)]
pub(crate) struct LaunchStack {
    pub(crate) data: LaunchConfig,
}
#[derive(serde::Deserialize)]
pub(crate) struct LaunchConfig {
    pub(crate) config: String,
}

fn byte_storage<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    struct Storage;
    impl<'de> serde::de::Visitor<'de> for Storage {
        type Value = Vec<u8>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("fixture byte storage")
        }
        fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Vec<u8>, E> {
            Ok(bytes.to_vec())
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut sequence: A,
        ) -> Result<Vec<u8>, A::Error> {
            let mut bytes = Vec::new();
            while let Some(byte) = sequence.next_element::<u8>()? {
                bytes.push(byte);
            }
            Ok(bytes)
        }
    }
    deserializer.deserialize_any(Storage)
}

pub(crate) fn collateral() -> verifier::Collateral {
    verifier::Collateral::Snp(verifier::SnpCollateral {
        ark_der: include_bytes!("synthetic-ark.der").to_vec(),
        intermediate_der: include_bytes!("synthetic-ask.der").to_vec(),
        vek_der: include_bytes!("synthetic-vcek.der").to_vec(),
        crls_der: vec![include_bytes!("synthetic-ark-crl.der").to_vec()],
    })
}

/// The collateral of `ReportCase::MicrocodeTwo`: the VCEK of that TCB.
#[allow(dead_code, reason = "used by the market run's critical change")]
pub(crate) fn collateral_microcode_2() -> verifier::Collateral {
    verifier::Collateral::Snp(verifier::SnpCollateral {
        vek_der: include_bytes!("synthetic-vcek-microcode-2.der").to_vec(),
        ..match collateral() {
            verifier::Collateral::Snp(collateral) => collateral,
            _ => unreachable!(),
        }
    })
}

pub(crate) fn policy(release_id: [u8; 32]) -> verifier::VerificationPolicy {
    let verifier::Collateral::Snp(collateral) = collateral() else {
        unreachable!()
    };
    serde_json::from_value(json!({
        "releases":[],
        "tdx":{"root_ca_der":"","modules":[],"xfam":[],"mr_config_ids":[],
            "mr_owners":[],"mr_owner_configs":[]},
        // The platform records the POLICY of every synthetic report (technical section 20.2).
        "snp":{"platforms":[{"product":"genoa","key_type":"vcek",
            "ark_sha256":hex::encode(Sha256::digest(&collateral.ark_der)),
            "allowed_report_versions":[2],"vmpl":0,"guest_policy":131072,
            "min_reported_tcb":{"bootloader":1,"tee":1,"snp":1,"microcode":1,"fmc":null},
            "up_to_date_tcb":{"bootloader":1,"tee":1,"snp":1,"microcode":1,"fmc":null}}],
            "uki":[{"release_id":hex::encode(release_id),"measurement":hex::encode(MEASUREMENT),
                "guest_policy":131072,"firmware_sha256":"81".repeat(32),
                "vcpus":1,"vcpu_type":"EPYC-Genoa","guest_features":0}]},
        "tcb":{"rules":[]},"provider":{"level":"a"}
    }))
    .unwrap()
}

pub(crate) fn evidence(
    nonce: [u8; 32],
    key_manifest: Vec<u8>,
    case: ReportCase,
) -> verifier::EvidenceEnvelope {
    let mut report_nonce = nonce;
    if matches!(case, ReportCase::WrongNonce) {
        report_nonce[0] ^= 1;
    }
    let mut binding = Sha512::new();
    binding.update(b"tee-miner/v1/attest\0");
    binding.update(report_nonce);
    binding.update(Sha256::digest(&key_manifest));
    let report_data: [u8; 64] = binding.finalize().into();
    let report = report(&report_data, case);
    let document = if matches!(case, ReportCase::DstackReleaseRejected) {
        let source = launch_source();
        json!({"version":1,
            "platform":{"kind":"sev-snp","data":{"report":report,"cert_chain":[],"mr_config":source.platform.data.mr_config}},
            "stack":{"kind":"dstack","data":{"report_data":report_data.to_vec(),"runtime_events":[],"config":source.stack.data.config}}})
    } else {
        json!({"version":1,
            "platform":{"kind":"sev-snp","data":{"report":report,"cert_chain":[],"mr_config":"{}"}},
            "stack":{"kind":"uki","data":{"report_data":report_data.to_vec()}}})
    };
    let attestation = messagepack(&document);
    verifier::EvidenceEnvelope {
        v: 1,
        nonce,
        key_manifest,
        attestation,
    }
}

pub(crate) fn launch_source() -> LaunchSource {
    let call: verifier::CollateralPreparationCall =
        serde_json::from_str(include_str!("../cache_preparation_call.json")).unwrap();
    rmp_serde::from_slice(&call.submission.evidence.attestation).unwrap()
}

/// The signed report that binds `report_data`.
pub(crate) fn report(report_data: &[u8; 64], case: ReportCase) -> Vec<u8> {
    // A newly constructed Appendix-B V2 report. No bytes originate in an
    // authentic signed report. All unused and reserved fields remain zero.
    let mut report = vec![0; 1184];
    report[..4].copy_from_slice(&2u32.to_le_bytes());
    report[8..16].copy_from_slice(&131_072u64.to_le_bytes());
    report[0x34..0x38].copy_from_slice(&1u32.to_le_bytes());
    for offset in [0x38, 0x180, 0x1e0, 0x1f0] {
        report[offset..offset + 8].copy_from_slice(&[1, 1, 0, 0, 0, 0, 1, 1]);
        if matches!(case, ReportCase::MicrocodeTwo) {
            report[offset + 7] = 2;
        }
    }
    report[0x50..0x90].copy_from_slice(report_data);
    report[0x90..0xc0].copy_from_slice(&MEASUREMENT);
    if matches!(case, ReportCase::OtherMeasurement) {
        report[0x90..0xc0].fill(0x43);
    }
    report[0x1a0..0x1e0].copy_from_slice(&CHIP_ID);
    if matches!(case, ReportCase::DstackReleaseRejected) {
        // Reuse only the accepted launch/config binding, never its signature.
        report[0x90..0xe0].copy_from_slice(&launch_source().platform.data.report[0x90..0xe0]);
    }
    // Fixed, deliberately public synthetic VCEK scalar, also in provenance.
    let signing = SigningKey::from_slice(&[0x73; 48]).unwrap();
    let signature: Signature = signing
        .sign_prehash(&Sha384::digest(&report[..0x2a0]))
        .unwrap();
    let signature = signature.to_bytes();
    for (offset, scalar) in [(0x2a0, &signature[..48]), (0x2e8, &signature[48..])] {
        for (index, byte) in scalar.iter().rev().enumerate() {
            report[offset + index] = *byte;
        }
    }
    if matches!(case, ReportCase::InvalidSignature) {
        report[0x2a0] ^= 1;
    }
    report
}
