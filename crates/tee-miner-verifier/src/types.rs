use crate::wire;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerificationContext {
    pub now_seconds: u64,
    pub expected_nonce: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceEnvelope {
    pub v: u8,
    #[serde(with = "wire::hex32")]
    pub nonce: [u8; 32],
    #[serde(with = "wire::base64_data")]
    pub key_manifest: Vec<u8>,
    #[serde(with = "wire::hex_bytes")]
    pub attestation: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "lowercase",
    deny_unknown_fields
)]
pub enum Collateral {
    Tdx(dcap_qvl::QuoteCollateralV3),
    Snp(SnpCollateral),
    Nitro(NitroCollateral),
}

/// A Nitro attestation document carries its whole certificate chain.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NitroCollateral {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnpCollateral {
    #[serde(with = "wire::base64_data")]
    pub ark_der: Vec<u8>,
    #[serde(with = "wire::base64_data")]
    pub intermediate_der: Vec<u8>,
    #[serde(with = "wire::base64_data")]
    pub vek_der: Vec<u8>,
    #[serde(with = "wire::base64_list")]
    pub crls_der: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationPolicy {
    pub releases: Vec<ReleasePolicy>,
    pub tdx: TdxPolicy,
    pub snp: SnpPolicy,
    pub tcb: TcbPolicy,
    pub provider: ProviderPolicy,
    /// Absent where no Nitro module is admitted; `nitro` evidence is then rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nitro: Option<NitroPolicy>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NitroPolicy {
    /// SHA-256 of the pinned AWS Nitro root certificate DER.
    #[serde(with = "wire::hex32")]
    pub root_sha256: [u8; 32],
    /// Admitted enclave images by their full PCR0.
    #[serde(with = "wire::hex48_vec")]
    pub pcr0: Vec<[u8; 48]>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasePolicy {
    #[serde(with = "wire::hex32")]
    pub release_id: [u8; 32],
    pub os_images: Vec<OsImagePolicy>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OsImagePolicy {
    TdxLegacy {
        #[serde(with = "wire::hex32")]
        os_image_hash: [u8; 32],
        machines: Vec<ApprovedTdxMachine>,
    },
    TdxLite {
        #[serde(with = "wire::hex32")]
        os_image_hash: [u8; 32],
    },
    Snp {
        #[serde(with = "wire::hex32")]
        os_image_hash: [u8; 32],
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedTdxMachine {
    #[serde(with = "wire::hex32")]
    pub vm_config_sha256: [u8; 32],
    #[serde(with = "wire::hex48")]
    pub mrtd: [u8; 48],
    #[serde(with = "wire::hex48")]
    pub rtmr0: [u8; 48],
    #[serde(with = "wire::hex48")]
    pub rtmr1: [u8; 48],
    #[serde(with = "wire::hex48")]
    pub rtmr2: [u8; 48],
    pub acpi: ApprovedAcpiDigests,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedAcpiDigests {
    #[serde(with = "wire::hex48")]
    pub loader: [u8; 48],
    #[serde(with = "wire::hex48")]
    pub rsdp: [u8; 48],
    #[serde(with = "wire::hex48")]
    pub tables: [u8; 48],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxPolicy {
    #[serde(with = "wire::base64_data")]
    pub root_ca_der: Vec<u8>,
    pub modules: Vec<TdxModule>,
    pub xfam: Vec<u64>,
    #[serde(with = "wire::hex48_vec")]
    pub mr_config_ids: Vec<[u8; 48]>,
    #[serde(with = "wire::hex48_vec")]
    pub mr_owners: Vec<[u8; 48]>,
    #[serde(with = "wire::hex48_vec")]
    pub mr_owner_configs: Vec<[u8; 48]>,
    /// The lowest admitted `tcbEvaluationDataNumber` of the signed TCB Info
    /// and QE Identity. It is mandatory for TDX evidence: absent or zero
    /// refuses every TDX quote (`policy_rejected`).
    #[serde(default, skip_serializing_if = "is_default")]
    pub min_tcb_evaluation_data_number: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxModule {
    #[serde(with = "wire::hex48")]
    pub mr_seam: [u8; 48],
    #[serde(with = "wire::hex16")]
    pub tee_tcb_svn: [u8; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SnpProduct {
    Milan,
    Genoa,
    Turin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SnpKeyType {
    Vcek,
    Vlek,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnpTcb {
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
    pub fmc: Option<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnpPlatformPolicy {
    pub product: SnpProduct,
    /// The CPU stepping of the row (technical specification section 20.2): it
    /// applies only to a report of version 3 or later whose `CPUID_STEP`
    /// equals it. A row without it applies to every stepping of its product.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stepping: Option<u8>,
    pub key_type: SnpKeyType,
    #[serde(with = "wire::hex32")]
    pub ark_sha256: [u8; 32],
    pub allowed_report_versions: Vec<u32>,
    pub vmpl: u32,
    /// The floor: a REPORTED_TCB or LAUNCH_TCB below it is refused.
    pub min_reported_tcb: SnpTcb,
    /// The minimum: a REPORTED_TCB meeting it in every component is
    /// `UpToDate`, otherwise `OutOfDate`. Every row of one product that
    /// applies to a report names the same minimum; otherwise no report of that
    /// product and stepping is admitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_to_date_tcb: Option<SnpTcb>,
    /// Bits that must be set in CURRENT_MIT_VECTOR, LAUNCH_MIT_VECTOR and
    /// PLATFORM_INFO; absent or zero requires none.
    #[serde(default, skip_serializing_if = "is_default")]
    pub required_current_mit_vector: u64,
    #[serde(default, skip_serializing_if = "is_default")]
    pub required_launch_mit_vector: u64,
    #[serde(default, skip_serializing_if = "is_default")]
    pub required_platform_info: u64,
    /// The guest `POLICY` recorded for this platform (technical specification
    /// section 20.2): a report is admitted under this row only with exactly
    /// this value. A row without it admits no dstack report; a measured UKI
    /// is also checked against its `snp.uki` entry. The production value is a
    /// security parameter, pending the pre-release security audit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_policy: Option<u64>,
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnpPolicy {
    pub platforms: Vec<SnpPlatformPolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uki: Vec<SnpUkiEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnpUkiEntry {
    #[serde(with = "wire::hex32")]
    pub release_id: [u8; 32],
    #[serde(with = "wire::hex48")]
    pub measurement: [u8; 48],
    pub guest_policy: u64,
    #[serde(with = "wire::hex32")]
    pub firmware_sha256: [u8; 32],
    pub vcpus: u32,
    pub vcpu_type: String,
    pub guest_features: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcbPolicy {
    pub rules: Vec<TcbRule>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcbRule {
    pub status: GovernedTcbStatus,
    pub allowed_advisory_ids: Vec<String>,
    pub valid_until_seconds: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GovernedTcbStatus {
    SWHardeningNeeded,
    ConfigurationNeeded,
    ConfigurationAndSWHardeningNeeded,
    OutOfDate,
    OutOfDateConfigurationNeeded,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "level", deny_unknown_fields)]
pub enum ProviderPolicy {
    #[serde(rename = "a")]
    A,
    #[serde(rename = "b")]
    B {
        #[serde(with = "wire::hex32_vec")]
        tdx_ppid_sha256: Vec<[u8; 32]>,
        #[serde(with = "wire::hex64_vec")]
        snp_chip_ids: Vec<[u8; 64]>,
    },
    #[serde(rename = "c")]
    UnsupportedC,
    #[serde(rename = "dcea")]
    UnsupportedDcea,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Tdx,
    Snp,
    Nitro,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum HardwareIdentity {
    Tdx {
        #[serde(with = "wire::hex16")]
        ppid: [u8; 16],
        #[serde(with = "wire::hex6")]
        fmspc: [u8; 6],
    },
    Snp {
        #[serde(with = "wire::hex64")]
        chip_id: [u8; 64],
        key_type: SnpKeyType,
    },
    /// Nitro evidence names no hardware.
    Nitro,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedTee {
    pub v: u8,
    pub platform: Platform,
    pub hw_identity: HardwareIdentity,
    #[serde(with = "wire::hex32")]
    pub release_id: [u8; 32],
    #[serde(with = "wire::hex32")]
    pub miner_pubkey: [u8; 32],
    #[serde(with = "wire::hex32")]
    pub key_manifest_hash: [u8; 32],
    #[serde(with = "wire::tool_keys")]
    pub tool_keys: BTreeMap<String, BTreeMap<String, [u8; 32]>>,
    pub tcb_status: String,
    pub collateral_expires_at: u64,
    #[serde(with = "wire::hex32")]
    pub attestation_hash: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub v: u8,
    pub evidence: EvidenceEnvelope,
    pub collateral: Collateral,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationCall {
    pub v: u8,
    pub submission: Submission,
    pub policy: VerificationPolicy,
    #[serde(with = "wire::hex32")]
    pub expected_nonce: [u8; 32],
}

/// Authenticated manufacturer collateral, without a miner-attestation verdict.
/// A contract must save this result in its own authenticated active state.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedCollateral {
    pub v: u32,
    #[serde(with = "wire::base64_data")]
    pub cache: Vec<u8>,
    #[serde(with = "wire::hex32")]
    pub cache_hash: [u8; 32],
    pub collateral_expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollateralPreparationCall {
    pub v: u32,
    pub submission: Submission,
    pub policy: VerificationPolicy,
}

/// Internal caller-to-verifier record. The active cache/hash, policy and nonce
/// must be selected from authenticated contract state, not submitted authority.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedVerificationCall {
    pub v: u32,
    pub evidence: EvidenceEnvelope,
    #[serde(with = "wire::base64_data")]
    pub cache: Vec<u8>,
    #[serde(with = "wire::hex32")]
    pub expected_cache_hash: [u8; 32],
    pub policy: VerificationPolicy,
    #[serde(with = "wire::hex32")]
    pub expected_nonce: [u8; 32],
}
