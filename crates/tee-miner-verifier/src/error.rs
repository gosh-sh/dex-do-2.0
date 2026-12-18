use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u16)]
pub enum VerifyError {
    MalformedInput = 1,
    InputTooLarge = 2,
    UnsupportedEvidence = 3,
    InvalidContext = 4,
    InvalidManifest = 5,
    InvalidBinding = 6,
    InvalidTdxEvidence = 7,
    InvalidSnpEvidence = 8,
    PolicyRejected = 9,
    MeasurementRejected = 10,
    ReleaseRejected = 11,
    ProviderRejected = 12,
    InvalidNitroEvidence = 13,
    ExpiredEvidence = 14,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::MalformedInput => "malformed_input",
            Self::InputTooLarge => "input_too_large",
            Self::UnsupportedEvidence => "unsupported_evidence",
            Self::InvalidContext => "invalid_context",
            Self::InvalidManifest => "invalid_manifest",
            Self::InvalidBinding => "invalid_binding",
            Self::InvalidTdxEvidence => "invalid_tdx_evidence",
            Self::InvalidSnpEvidence => "invalid_snp_evidence",
            Self::PolicyRejected => "policy_rejected",
            Self::MeasurementRejected => "measurement_rejected",
            Self::ReleaseRejected => "release_rejected",
            Self::ProviderRejected => "provider_rejected",
            Self::InvalidNitroEvidence => "invalid_nitro_evidence",
            Self::ExpiredEvidence => "expired_evidence",
        };
        formatter.write_str(name)
    }
}

impl std::error::Error for VerifyError {}
