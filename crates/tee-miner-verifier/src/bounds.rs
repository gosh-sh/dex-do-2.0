use crate::{
    Collateral, EvidenceEnvelope, OsImagePolicy, ProviderPolicy, SnpCollateral, TcbPolicy,
    TdxPolicy, VerificationCall, VerificationPolicy, VerifyError,
};

pub const MAX_WIRE_BYTES: usize = 1_048_576;
pub const MAX_CACHE_BYTES: usize = MAX_WIRE_BYTES / 2;
pub const MAX_ATTESTATION_BYTES: usize = 262_144;
pub const MAX_MANIFEST_BYTES: usize = 16_384;
pub const MAX_CONFIG_BYTES: usize = 131_072;
pub const MAX_QUOTE_BYTES: usize = 65_536;
pub const MAX_CERT_BYTES: usize = 16_384;
pub const MAX_CRL_BYTES: usize = 262_144;
pub const MAX_CRLS: usize = 4;
pub const MAX_EVENTS: usize = 1_024;
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 16_384;
pub const MAX_RELEASES: usize = 32;
pub const MAX_OS_IMAGES: usize = 8;
pub const MAX_LEGACY_MACHINES: usize = 32;
pub const MAX_TDX_POLICY_VALUES: usize = 64;
pub const MAX_SNP_PLATFORMS: usize = 6;
pub const MAX_SNP_UKI_ENTRIES: usize = 32;
pub const MAX_REPORT_VERSIONS: usize = 8;
pub const MAX_TCB_RULES: usize = 5;
pub const MAX_ADVISORIES: usize = 64;
pub const MAX_ADVISORY_BYTES: usize = 64;
pub const MAX_PROVIDER_IDS: usize = 1_024;
pub const MAX_NITRO_DOCUMENT_BYTES: usize = 16_384;
pub const MAX_NITRO_CERT_BYTES: usize = 1_024;
/// The leaf and the `cabundle` together.
pub const MAX_NITRO_CERTIFICATES: usize = 8;

pub(crate) fn at_most(length: usize, maximum: usize) -> Result<(), VerifyError> {
    if length > maximum {
        Err(VerifyError::InputTooLarge)
    } else {
        Ok(())
    }
}

pub(crate) fn evidence_bounds(evidence: &EvidenceEnvelope) -> Result<(), VerifyError> {
    at_most(evidence.attestation.len(), MAX_ATTESTATION_BYTES)?;
    at_most(evidence.key_manifest.len(), MAX_MANIFEST_BYTES)
}

pub(crate) fn snp_collateral_bounds(collateral: &SnpCollateral) -> Result<(), VerifyError> {
    for certificate in [
        &collateral.ark_der,
        &collateral.intermediate_der,
        &collateral.vek_der,
    ] {
        at_most(certificate.len(), MAX_CERT_BYTES)?;
    }
    at_most(collateral.crls_der.len(), MAX_CRLS)?;
    for crl in &collateral.crls_der {
        at_most(crl.len(), MAX_CRL_BYTES)?;
    }
    Ok(())
}

pub(crate) fn tdx_collateral_bounds(
    collateral: &dcap_qvl::QuoteCollateralV3,
) -> Result<(), VerifyError> {
    for value in [
        &collateral.pck_crl_issuer_chain,
        &collateral.tcb_info_issuer_chain,
        &collateral.tcb_info,
        &collateral.qe_identity_issuer_chain,
        &collateral.qe_identity,
    ] {
        at_most(value.len(), MAX_CONFIG_BYTES)?;
    }
    if let Some(chain) = &collateral.pck_certificate_chain {
        at_most(chain.len(), MAX_CONFIG_BYTES)?;
    }
    at_most(collateral.root_ca_crl.len(), MAX_CRL_BYTES)?;
    at_most(collateral.pck_crl.len(), MAX_CRL_BYTES)?;
    at_most(collateral.tcb_info_signature.len(), MAX_CERT_BYTES)?;
    at_most(collateral.qe_identity_signature.len(), MAX_CERT_BYTES)
}

pub(crate) fn collateral_bounds(collateral: &Collateral) -> Result<(), VerifyError> {
    match collateral {
        Collateral::Tdx(value) => tdx_collateral_bounds(value),
        Collateral::Snp(value) => snp_collateral_bounds(value),
        Collateral::Nitro(_) => Ok(()),
    }
}

pub(crate) fn tdx_policy_bounds(policy: &TdxPolicy) -> Result<(), VerifyError> {
    at_most(policy.root_ca_der.len(), MAX_CERT_BYTES)?;
    for count in [
        policy.modules.len(),
        policy.xfam.len(),
        policy.mr_config_ids.len(),
        policy.mr_owners.len(),
        policy.mr_owner_configs.len(),
    ] {
        at_most(count, MAX_TDX_POLICY_VALUES)?;
    }
    Ok(())
}

pub(crate) fn advisory_bounds(advisories: &[String]) -> Result<(), VerifyError> {
    at_most(advisories.len(), MAX_ADVISORIES)?;
    for advisory in advisories {
        at_most(advisory.len(), MAX_ADVISORY_BYTES)?;
    }
    Ok(())
}

pub(crate) fn tcb_policy_bounds(policy: &TcbPolicy) -> Result<(), VerifyError> {
    at_most(policy.rules.len(), MAX_TCB_RULES)?;
    for rule in &policy.rules {
        advisory_bounds(&rule.allowed_advisory_ids)?;
    }
    Ok(())
}

pub(crate) fn policy_bounds(policy: &VerificationPolicy) -> Result<(), VerifyError> {
    at_most(policy.releases.len(), MAX_RELEASES)?;
    for release in &policy.releases {
        at_most(release.os_images.len(), MAX_OS_IMAGES)?;
        for os in &release.os_images {
            if let OsImagePolicy::TdxLegacy { machines, .. } = os {
                at_most(machines.len(), MAX_LEGACY_MACHINES)?;
            }
        }
    }
    tdx_policy_bounds(&policy.tdx)?;
    at_most(policy.snp.platforms.len(), MAX_SNP_PLATFORMS)?;
    for platform in &policy.snp.platforms {
        at_most(platform.allowed_report_versions.len(), MAX_REPORT_VERSIONS)?;
    }
    at_most(policy.snp.uki.len(), MAX_SNP_UKI_ENTRIES)?;
    for entry in &policy.snp.uki {
        // DEBUG and MIGRATE_MA remain forbidden even on unused releases.
        if entry.guest_policy & ((1 << 19) | (1 << 18)) != 0 {
            return Err(VerifyError::PolicyRejected);
        }
    }
    tcb_policy_bounds(&policy.tcb)?;
    if let ProviderPolicy::B {
        tdx_ppid_sha256,
        snp_chip_ids,
    } = &policy.provider
    {
        at_most(tdx_ppid_sha256.len(), MAX_PROVIDER_IDS)?;
        at_most(snp_chip_ids.len(), MAX_PROVIDER_IDS)?;
    }
    Ok(())
}

pub(crate) fn call_bounds(call: &VerificationCall) -> Result<(), VerifyError> {
    evidence_bounds(&call.submission.evidence)?;
    collateral_bounds(&call.submission.collateral)?;
    policy_bounds(&call.policy)
}
