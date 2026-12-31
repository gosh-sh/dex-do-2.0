//! Separate synthetic authority for KDS tests; no AMD or hardware evidence.

use p384::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use serde_json::json;
use sha2::{Digest, Sha256, Sha384, Sha512};
use tee_miner_verifier::{Collateral, EvidenceEnvelope, SnpCollateral, VerificationPolicy};

pub(super) const NOW: u64 = 1_800_000_000;
pub(super) const MEASUREMENT: [u8; 48] = [0x42; 48];

#[derive(Clone, Copy, Debug)]
pub(super) enum Product {
    Milan,
    Genoa,
    Turin,
}

impl Product {
    pub fn name(self) -> &'static str {
        match self {
            Self::Milan => "Milan",
            Self::Genoa => "Genoa",
            Self::Turin => "Turin",
        }
    }
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Milan => "milan",
            Self::Genoa => "genoa",
            Self::Turin => "turin",
        }
    }
    fn tcb(self, microcode: u8) -> [u8; 8] {
        if matches!(self, Self::Turin) {
            [5, 1, 2, 3, 0, 0, 0, microcode]
        } else {
            [1, 2, 0, 0, 0, 0, 3, microcode]
        }
    }
    fn cpuid(self) -> [u8; 3] {
        match self {
            Self::Milan => [0x19, 1, 1],
            Self::Genoa => [0x19, 0x11, 1],
            Self::Turin => [0x1a, 2, 1],
        }
    }
    fn version(self) -> u32 {
        if matches!(self, Self::Turin) {
            5
        } else {
            3
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Target {
    Packaged,
    NewChip,
    NewTcb,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Fault {
    None,
    WrongNonce,
    BadSignature,
    OtherMeasurement,
    MissingTlsHash,
    BadVersion,
    Truncated,
    Dstack,
    Vlek,
    Masked,
    MaskedFlag,
    TurinTail,
    Malformed,
    OversizedInput,
    OuterVersion,
    ZeroFmc,
    LowLaunchTcb,
    /// A report of version 2, which carries no CPUID.
    Version2,
    /// Evidence of a TDX platform instead of an SNP one.
    Tdx,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Fixture {
    pub product: Product,
    pub target: Target,
}

pub(super) fn file(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/tee-verifier/fixtures/synthetic-vcek-resolution")
            .join(name),
    )
    .unwrap()
}

impl Fixture {
    pub fn new(product: Product, target: Target) -> Self {
        Self { product, target }
    }
    pub fn chip(self) -> [u8; 64] {
        let byte = if matches!(self.target, Target::NewChip) {
            0xb2
        } else {
            0xa1
        };
        let mut bytes = [byte; 64];
        if matches!(self.product, Product::Turin) {
            bytes[8..].fill(0);
        }
        bytes
    }
    pub fn microcode(self) -> u8 {
        if matches!(self.target, Target::NewTcb) {
            9
        } else {
            4
        }
    }
    pub fn leaf(self) -> Vec<u8> {
        let suffix = match self.target {
            Target::Packaged => "a",
            Target::NewChip => "b",
            Target::NewTcb => "tcb9",
        };
        file(&format!("{}-vcek-{suffix}.der", self.product.prefix()))
    }
    pub fn collateral(self) -> Collateral {
        let prefix = self.product.prefix();
        Collateral::Snp(SnpCollateral {
            ark_der: file(&format!("{prefix}-ark.der")),
            intermediate_der: file(&format!("{prefix}-ask.der")),
            vek_der: file(&format!("{prefix}-vcek-a.der")),
            crls_der: vec![file(&format!("{prefix}-ark-crl.der"))],
        })
    }
    pub fn policy(self, release_id: [u8; 32]) -> VerificationPolicy {
        let Collateral::Snp(collateral) = self.collateral() else {
            unreachable!()
        };
        serde_json::from_value(json!({"releases":[],
            "tdx":{"root_ca_der":"","modules":[],"xfam":[],"mr_config_ids":[],"mr_owners":[],"mr_owner_configs":[]},
            "snp":{"platforms":[{"product":self.product.prefix(),"key_type":"vcek",
                "ark_sha256":hex::encode(Sha256::digest(&collateral.ark_der)),
                "allowed_report_versions":[self.product.version()],"vmpl":0,
                "min_reported_tcb":{"bootloader":1,"tee":2,"snp":3,"microcode":4,
                    "fmc":if matches!(self.product,Product::Turin){Some(5)}else{None}},
                "up_to_date_tcb":{"bootloader":1,"tee":2,"snp":3,"microcode":4,
                    "fmc":if matches!(self.product,Product::Turin){Some(5)}else{None}}}],
                "uki":[{"release_id":hex::encode(release_id),"measurement":hex::encode(MEASUREMENT),
                    "guest_policy":131072,"firmware_sha256":"81".repeat(32),"vcpus":1,
                    "vcpu_type":format!("EPYC-{}",self.product.name()),"guest_features":0}]},
            "tcb":{"rules":[]},"provider":{"level":"a"}})).unwrap()
    }
    pub fn request_target(self) -> String {
        let chip = self.chip();
        let length = if matches!(self.product, Product::Turin) {
            8
        } else {
            64
        };
        let mut target = format!(
            "/vcek/v1/{}/{}?blSPL=1&teeSPL=2&snpSPL=3&ucodeSPL={}",
            self.product.name(),
            hex::encode(&chip[..length]),
            self.microcode()
        );
        if matches!(self.product, Product::Turin) {
            target.push_str("&fmcSPL=5");
        }
        target
    }
    pub fn evidence(self, nonce: [u8; 32], spki: [u8; 32], fault: Fault) -> EvidenceEnvelope {
        let mut manifest = json!({"kem":"11".repeat(32),"operator":null,
            "sign":"d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
            "tls_spki_sha256":hex::encode(spki),"tools":{},"v":2});
        if matches!(fault, Fault::MissingTlsHash) {
            manifest.as_object_mut().unwrap().remove("tls_spki_sha256");
        }
        manifest.sort_all_objects();
        let mut manifest = serde_json::to_vec(&manifest).unwrap();
        let mut report_nonce = nonce;
        if matches!(fault, Fault::WrongNonce) {
            report_nonce[0] ^= 1;
        }
        let mut binding = Sha512::new();
        binding.update(b"tee-miner/v1/attest\0");
        binding.update(report_nonce);
        binding.update(Sha256::digest(&manifest));
        let data: [u8; 64] = binding.finalize().into();
        let mut report = vec![0; 1184];
        let version = match fault {
            Fault::BadVersion => 6,
            Fault::Version2 => 2,
            _ => self.product.version(),
        };
        report[..4].copy_from_slice(&version.to_le_bytes());
        report[8..16].copy_from_slice(&131072u64.to_le_bytes());
        report[0x34..0x38].copy_from_slice(&1u32.to_le_bytes());
        for offset in [0x38, 0x180, 0x1e0, 0x1f0] {
            report[offset..offset + 8].copy_from_slice(&self.product.tcb(self.microcode()));
            if matches!(fault, Fault::ZeroFmc) {
                report[offset] = 0;
            }
        }
        if matches!(fault, Fault::LowLaunchTcb) {
            report[0x1f7] = 3;
        }
        if !matches!(fault, Fault::Version2) {
            report[0x188..0x18b].copy_from_slice(&self.product.cpuid());
        }
        report[0x50..0x90].copy_from_slice(&data);
        report[0x90..0xc0].copy_from_slice(&MEASUREMENT);
        if matches!(fault, Fault::OtherMeasurement) {
            report[0x90..0xc0].fill(0x43);
        }
        report[0x1a0..0x1e0].copy_from_slice(&self.chip());
        if matches!(fault, Fault::Vlek) {
            report[0x48..0x4c].copy_from_slice(&4u32.to_le_bytes());
        }
        if matches!(fault, Fault::Masked) {
            report[0x1a0..0x1e0].fill(0);
        }
        if matches!(fault, Fault::MaskedFlag) {
            report[0x48..0x4c].copy_from_slice(&2u32.to_le_bytes());
        }
        if matches!(fault, Fault::TurinTail) {
            report[0x1a8] = 1;
        }
        let key = SigningKey::from_slice(&[0x74; 48]).unwrap();
        let signature: Signature = key.sign_prehash(&Sha384::digest(&report[..0x2a0])).unwrap();
        let signature = signature.to_bytes();
        for (offset, scalar) in [(0x2a0, &signature[..48]), (0x2e8, &signature[48..])] {
            for (index, byte) in scalar.iter().rev().enumerate() {
                report[offset + index] = *byte;
            }
        }
        // Zero HWID has legacy verifier compatibility. A bad signature puts
        // this non-concrete identity at the allowed fallback-error boundary;
        // it still must never become a KDS lookup hint.
        if matches!(fault, Fault::BadSignature | Fault::Masked) {
            report[0x2a0] ^= 1;
        }
        if matches!(fault, Fault::Truncated) {
            report.pop();
        }
        let stack = if matches!(fault, Fault::Dstack) {
            json!({"kind":"dstack","data":{"report_data":data.to_vec(),"runtime_events":[],"config":"{}"}})
        } else {
            json!({"kind":"uki","data":{"report_data":data.to_vec()}})
        };
        let mut attestation = crate::tests::tls_fixture::messagepack(&json!({"version":1,
            "platform":{"kind":"sev-snp","data":{"report":report,"cert_chain":[],"mr_config":"{}"}},"stack":stack}));
        if matches!(fault, Fault::Tdx) {
            attestation = crate::tests::tls_fixture::messagepack(&json!({"version":1,
                "platform":{"kind":"tdx","data":{"quote":vec![4; 632],"event_log":[]}},
                "stack":{"kind":"dstack","data":{"report_data":data.to_vec(),"runtime_events":[],"config":"{}"}}}));
        }
        if matches!(fault, Fault::Malformed) {
            attestation = vec![0xc0];
        }
        if matches!(fault, Fault::OversizedInput) {
            manifest = vec![0; tee_miner_verifier::MAX_MANIFEST_BYTES + 1];
        }
        EvidenceEnvelope {
            v: if matches!(fault, Fault::OuterVersion) {
                2
            } else {
                1
            },
            nonce,
            key_manifest: manifest,
            attestation,
        }
    }
}

#[test]
fn separate_fixture_family_authenticates_each_product_and_exposes_chip_tcb_mismatch() {
    use tee_miner_verifier::{verify_attestation, VerificationContext, VerifyError};
    for product in [Product::Milan, Product::Genoa, Product::Turin] {
        for target in [Target::Packaged, Target::NewChip] {
            let fixture = Fixture::new(product, target);
            let evidence = fixture.evidence([0x5a; 32], [0x33; 32], Fault::None);
            let context = VerificationContext {
                now_seconds: NOW,
                expected_nonce: evidence.nonce,
            };
            let supplied = fixture.collateral();
            let initial =
                verify_attestation(&evidence, &supplied, &fixture.policy([0x71; 32]), &context);
            if matches!(target, Target::Packaged) {
                assert!(initial.is_ok(), "{product:?}: {initial:?}");
            } else {
                assert_eq!(initial.unwrap_err(), VerifyError::InvalidSnpEvidence);
            }
            let Collateral::Snp(mut matching) = supplied else {
                unreachable!()
            };
            matching.vek_der = fixture.leaf();
            let verified = verify_attestation(
                &evidence,
                &Collateral::Snp(matching),
                &fixture.policy([0x71; 32]),
                &context,
            )
            .unwrap();
            assert_eq!(
                verified.hw_identity,
                tee_miner_verifier::HardwareIdentity::Snp {
                    chip_id: fixture.chip(),
                    key_type: tee_miner_verifier::SnpKeyType::Vcek
                }
            );
        }
    }
    let fixture = Fixture::new(Product::Genoa, Target::NewTcb);
    let evidence = fixture.evidence([0x5b; 32], [0x33; 32], Fault::None);
    let context = VerificationContext {
        now_seconds: NOW,
        expected_nonce: evidence.nonce,
    };
    assert_eq!(
        verify_attestation(
            &evidence,
            &fixture.collateral(),
            &fixture.policy([0x71; 32]),
            &context
        )
        .unwrap_err(),
        VerifyError::InvalidSnpEvidence
    );
    let Collateral::Snp(mut matching) = fixture.collateral() else {
        unreachable!()
    };
    matching.vek_der = fixture.leaf();
    assert!(verify_attestation(
        &evidence,
        &Collateral::Snp(matching),
        &fixture.policy([0x71; 32]),
        &context
    )
    .is_ok());
}

#[test]
fn exact_maximum_der_fixture_retains_real_chain_and_report_binding() {
    let fixture = Fixture::new(Product::Genoa, Target::NewChip);
    let leaf = file("genoa-vcek-b-16384.der");
    assert_eq!(leaf.len(), 16384);
    let Collateral::Snp(mut collateral) = fixture.collateral() else {
        unreachable!()
    };
    collateral.vek_der = leaf;
    let evidence = fixture.evidence([0x5a; 32], [0x33; 32], Fault::None);
    tee_miner_verifier::verify_attestation(
        &evidence,
        &Collateral::Snp(collateral),
        &fixture.policy([0x71; 32]),
        &tee_miner_verifier::VerificationContext {
            now_seconds: NOW,
            expected_nonce: evidence.nonce,
        },
    )
    .unwrap();
}

#[test]
fn negative_fixture_preconditions_preserve_real_verifier_error_boundaries() {
    use tee_miner_verifier::{verify_attestation, VerificationContext, VerifyError};
    let context = VerificationContext {
        now_seconds: NOW,
        expected_nonce: [0x5a; 32],
    };
    let fixture = Fixture::new(Product::Genoa, Target::Packaged);
    for (fault, expected) in [
        (Fault::WrongNonce, VerifyError::InvalidBinding),
        (Fault::MissingTlsHash, VerifyError::InvalidManifest),
        (Fault::Malformed, VerifyError::MalformedInput),
        (Fault::OversizedInput, VerifyError::InputTooLarge),
        (Fault::OuterVersion, VerifyError::UnsupportedEvidence),
        (Fault::OtherMeasurement, VerifyError::MeasurementRejected),
        (Fault::BadSignature, VerifyError::InvalidSnpEvidence),
    ] {
        assert_eq!(
            verify_attestation(
                &fixture.evidence(context.expected_nonce, [0x33; 32], fault),
                &fixture.collateral(),
                &fixture.policy([0x71; 32]),
                &context
            )
            .unwrap_err(),
            expected,
            "{fault:?}"
        );
    }
    let fixture = Fixture::new(Product::Genoa, Target::NewChip);
    let Collateral::Snp(mut matching) = fixture.collateral() else {
        unreachable!()
    };
    matching.vek_der = fixture.leaf();
    assert_eq!(
        verify_attestation(
            &fixture.evidence(context.expected_nonce, [0x33; 32], Fault::LowLaunchTcb),
            &Collateral::Snp(matching),
            &fixture.policy([0x71; 32]),
            &context
        )
        .unwrap_err(),
        VerifyError::PolicyRejected
    );
    for fault in [
        Fault::BadVersion,
        Fault::Truncated,
        Fault::Dstack,
        Fault::Vlek,
        Fault::Masked,
        Fault::MaskedFlag,
    ] {
        assert_eq!(
            verify_attestation(
                &fixture.evidence(context.expected_nonce, [0x33; 32], fault),
                &fixture.collateral(),
                &fixture.policy([0x71; 32]),
                &context
            )
            .unwrap_err(),
            VerifyError::InvalidSnpEvidence,
            "{fault:?}"
        );
    }
    let fixture = Fixture::new(Product::Turin, Target::NewChip);
    for fault in [Fault::TurinTail, Fault::ZeroFmc] {
        assert_eq!(
            verify_attestation(
                &fixture.evidence(context.expected_nonce, [0x33; 32], fault),
                &fixture.collateral(),
                &fixture.policy([0x71; 32]),
                &context
            )
            .unwrap_err(),
            VerifyError::InvalidSnpEvidence,
            "{fault:?}"
        );
    }
    let fixture = Fixture::new(Product::Genoa, Target::NewChip);
    for (field, name) in [
        ("ask", "genoa-ask-expired.der"),
        ("ark", "genoa-ark-expired.der"),
        ("crl", "genoa-ark-crl-expired.der"),
        ("crl", "genoa-ark-crl-revoked.der"),
    ] {
        let Collateral::Snp(mut matching) = fixture.collateral() else {
            unreachable!()
        };
        matching.vek_der = fixture.leaf();
        let mut policy = fixture.policy([0x71; 32]);
        match field {
            "ask" => matching.intermediate_der = file(name),
            "ark" => {
                matching.ark_der = file(name);
                policy.snp.platforms[0].ark_sha256 = Sha256::digest(&matching.ark_der).into();
            }
            "crl" => matching.crls_der = vec![file(name)],
            _ => unreachable!(),
        }
        assert_eq!(
            verify_attestation(
                &fixture.evidence(context.expected_nonce, [0x33; 32], Fault::None),
                &Collateral::Snp(matching),
                &policy,
                &context
            )
            .unwrap_err(),
            VerifyError::InvalidSnpEvidence,
            "{name}"
        );
    }
}
