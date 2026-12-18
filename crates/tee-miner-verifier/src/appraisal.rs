//! Measurement and release decisions over authenticated backend claims.

#[cfg(feature = "tdx")]
use cc_eventlog::tdx::{
    is_tdx_acpi_data_event, validate_v2_preimages, TDX_ACPI_LOADER_EVENT, TDX_ACPI_RSDP_EVENT,
    TDX_ACPI_TABLES_EVENT,
};
#[cfg(feature = "tdx")]
use dcap_qvl::QuoteClaims;
#[cfg(feature = "tdx")]
use dstack_mr::tdx::{
    expected_rtmr0_acpi_hashes, tdx_measurements_from_measurement_document, TdxRtmr0AcpiHashes,
};
#[cfg(feature = "tdx")]
use dstack_types::{TdxAttestationVariant, VmConfig};
#[cfg(feature = "tdx")]
use sha2::{Digest, Sha256};

use crate::{
    evidence::{DstackEvidence, DstackPlatform},
    lookup_policy, OsImagePolicy, ReleaseLookup, ReleaseResolver, VerificationPolicy, VerifyError,
};

// One bounded authenticated report is retained for each verification call.
// Keep the frozen typed stage contract without an extra heap allocation.
#[allow(clippy::large_enum_variant)]
pub(crate) enum AuthenticatedPlatform {
    #[cfg(feature = "tdx")]
    Tdx(QuoteClaims),
    #[cfg(feature = "snp")]
    Snp(crate::snp::VerifiedSnp),
}

pub(crate) struct ReleaseFacts {
    pub release_id: [u8; 32],
    // Stage qualification inspects the OS binding; the canonical public
    // verdict carries the admitted release ID rather than a separate OS hash.
    #[allow(dead_code)]
    pub os_image_hash: [u8; 32],
}

#[cfg(test)]
pub(crate) fn appraise_release(
    evidence: &DstackEvidence,
    authenticated: &AuthenticatedPlatform,
    policy: &VerificationPolicy,
) -> Result<ReleaseFacts, VerifyError> {
    appraise_release_with_lookup(evidence, authenticated, policy, None)
}

pub(crate) fn appraise_release_with_lookup(
    evidence: &DstackEvidence,
    authenticated: &AuthenticatedPlatform,
    policy: &VerificationPolicy,
    lookup: Option<&mut ReleaseResolver<'_>>,
) -> Result<ReleaseFacts, VerifyError> {
    crate::bounds::policy_bounds(policy)?;
    match authenticated {
        #[cfg(feature = "tdx")]
        AuthenticatedPlatform::Tdx(claims) => appraise_tdx(evidence, claims, policy, lookup),
        #[cfg(feature = "snp")]
        AuthenticatedPlatform::Snp(verified) => appraise_snp(evidence, verified, policy, lookup),
    }
}

#[cfg(feature = "tdx")]
fn appraise_tdx(
    evidence: &DstackEvidence,
    claims: &QuoteClaims,
    policy: &VerificationPolicy,
    lookup: Option<&mut ReleaseResolver<'_>>,
) -> Result<ReleaseFacts, VerifyError> {
    let DstackPlatform::Tdx { event_log, .. } = &evidence.platform else {
        return Err(VerifyError::UnsupportedEvidence);
    };
    let report = claims
        .report
        .as_td10()
        .ok_or(VerifyError::UnsupportedEvidence)?;
    if report.report_data != evidence.report_data
        || cc_eventlog::replay_events::<ez_hash::Sha384>(&evidence.runtime_events, None)
            != report.rt_mr3
    {
        return Err(VerifyError::MeasurementRejected);
    }
    validate_v2_preimages(event_log).map_err(|_| VerifyError::MeasurementRejected)?;
    let release_id: [u8; 32] = evidence
        .runtime_events
        .iter()
        .take_while(|event| event.event != "system-ready")
        .find(|event| event.event == "compose-hash")
        .ok_or(VerifyError::MeasurementRejected)?
        .payload
        .as_slice()
        .try_into()
        .map_err(|_| VerifyError::MeasurementRejected)?;
    let config: VmConfig =
        serde_json::from_str(&evidence.config).map_err(|_| VerifyError::MeasurementRejected)?;
    let os_image_hash: [u8; 32] = config
        .os_image_hash
        .as_slice()
        .try_into()
        .map_err(|_| VerifyError::MeasurementRejected)?;
    let matched = lookup_policy(lookup, ReleaseLookup::Tdx(release_id))?;
    let policy = matched.as_ref().unwrap_or(policy);
    let approved_images = || {
        policy
            .releases
            .iter()
            .filter(|release| release.release_id == release_id)
            .flat_map(|release| &release.os_images)
    };

    match config.tdx_attestation_variant {
        TdxAttestationVariant::Legacy => {
            let legacy_images = || {
                approved_images().filter_map(|image| match image {
                    OsImagePolicy::TdxLegacy {
                        os_image_hash: hash,
                        machines,
                    } if *hash == os_image_hash => Some(machines),
                    _ => None,
                })
            };
            if legacy_images().next().is_none() {
                return Err(VerifyError::ReleaseRejected);
            }
            let config_hash: [u8; 32] = Sha256::digest(evidence.config.as_bytes()).into();
            if !legacy_images()
                .flatten()
                .any(|machine| machine.vm_config_sha256 == config_hash)
            {
                return Err(VerifyError::MeasurementRejected);
            }
            // Use the actual pinned verifier's Legacy OVMF selection. An
            // attached Lite document never changes this image/shape scheme.
            let expected_acpi =
                expected_rtmr0_acpi_hashes(&config, config.ovmf_variant.unwrap_or_default())
                    .map_err(|_| VerifyError::MeasurementRejected)?;
            let reported_acpi = acpi_from_events(event_log)?;
            if !same_acpi(&expected_acpi, &reported_acpi)
                || !legacy_images().flatten().any(|machine| {
                    machine.vm_config_sha256 == config_hash
                        && machine.mrtd == report.mr_td
                        && machine.rtmr0 == report.rt_mr0
                        && machine.rtmr1 == report.rt_mr1
                        && machine.rtmr2 == report.rt_mr2
                        && machine.acpi.loader.as_slice() == expected_acpi.loader
                        && machine.acpi.rsdp.as_slice() == expected_acpi.rsdp
                        && machine.acpi.tables.as_slice() == expected_acpi.tables
                })
            {
                return Err(VerifyError::MeasurementRejected);
            }
        }
        TdxAttestationVariant::Lite => {
            if !approved_images().any(|image| {
                matches!(image,
                OsImagePolicy::TdxLite { os_image_hash: hash } if *hash == os_image_hash)
            }) {
                return Err(VerifyError::ReleaseRejected);
            }
            let document = config
                .tdx_measurement
                .as_ref()
                .ok_or(VerifyError::MeasurementRejected)?;
            document
                .verify(&config.os_image_hash)
                .map_err(|_| VerifyError::MeasurementRejected)?;
            let measurement = document
                .decode_measurement()
                .map_err(|_| VerifyError::MeasurementRejected)?;
            if config
                .ovmf_variant
                .is_some_and(|variant| variant != measurement.tdvf.ovmf_variant)
            {
                return Err(VerifyError::MeasurementRejected);
            }
            let expected_acpi = expected_rtmr0_acpi_hashes(&config, measurement.tdvf.ovmf_variant)
                .map_err(|_| VerifyError::MeasurementRejected)?;
            let reported_acpi = acpi_from_events(event_log)?;
            if !same_acpi(&expected_acpi, &reported_acpi) {
                return Err(VerifyError::MeasurementRejected);
            }
            let expected =
                tdx_measurements_from_measurement_document(document, &config, &expected_acpi)
                    .map_err(|_| VerifyError::MeasurementRejected)?;
            if expected.mrtd != report.mr_td
                || expected.rtmr0 != report.rt_mr0
                || expected.rtmr1 != report.rt_mr1
                || expected.rtmr2 != report.rt_mr2
            {
                return Err(VerifyError::MeasurementRejected);
            }
        }
    }
    Ok(ReleaseFacts {
        release_id,
        os_image_hash,
    })
}

#[cfg(feature = "snp")]
fn appraise_snp(
    evidence: &DstackEvidence,
    verified: &crate::snp::VerifiedSnp,
    policy: &VerificationPolicy,
    lookup: Option<&mut ReleaseResolver<'_>>,
) -> Result<ReleaseFacts, VerifyError> {
    let DstackPlatform::Snp { mr_config, .. } = &evidence.platform else {
        return Err(VerifyError::UnsupportedEvidence);
    };
    let report = &verified.report;
    if report.report_data != evidence.report_data {
        return Err(VerifyError::MeasurementRejected);
    }
    if evidence.uki {
        let matched = lookup_policy(lookup, ReleaseLookup::SnpUki(report.measurement))?;
        let policy = matched.as_ref().unwrap_or(policy);
        let entry = policy
            .snp
            .uki
            .iter()
            .find(|entry| entry.measurement == report.measurement)
            .ok_or(VerifyError::MeasurementRejected)?;
        if entry.guest_policy & ((1 << 19) | (1 << 18)) != 0
            || u64::from(report.policy) != entry.guest_policy
            || report.host_data != [0; 32]
            || report.id_key_digest != [0; 48]
        {
            return Err(VerifyError::PolicyRejected);
        }
        return Ok(ReleaseFacts {
            release_id: entry.release_id,
            // UKI admission binds the complete image, with no dstack OS hash.
            os_image_hash: [0; 32],
        });
    }
    dstack_mr::sev::validate_snp_mr_config_binding(&report.host_data, mr_config)
        .map_err(|_| VerifyError::MeasurementRejected)?;
    let binding =
        dstack_mr::sev::verify_sev_launch(&report.measurement, &report.host_data, &evidence.config)
            .map_err(|_| VerifyError::MeasurementRejected)?;
    // SNP runtime events are display data. HOST_DATA authenticates the
    // MrConfig document that supplies the release's compose hash.
    let release_id: [u8; 32] = binding
        .mr_config
        .compose_hash
        .as_slice()
        .try_into()
        .map_err(|_| VerifyError::MeasurementRejected)?;
    let os_image_hash: [u8; 32] = binding
        .os_image_hash
        .as_slice()
        .try_into()
        .map_err(|_| VerifyError::MeasurementRejected)?;
    let matched = lookup_policy(lookup, ReleaseLookup::SnpDstack(release_id))?;
    let policy = matched.as_ref().unwrap_or(policy);
    if !policy.releases.iter().any(|release| {
        release.release_id == release_id
            && release.os_images.iter().any(|image| {
                matches!(image,
            OsImagePolicy::Snp { os_image_hash: hash } if *hash == os_image_hash)
            })
    }) {
        return Err(VerifyError::ReleaseRejected);
    }
    Ok(ReleaseFacts {
        release_id,
        os_image_hash,
    })
}

#[cfg(feature = "tdx")]
fn acpi_from_events(events: &[cc_eventlog::TdxEvent]) -> Result<TdxRtmr0AcpiHashes, VerifyError> {
    let candidates = events.iter().filter(|event| is_tdx_acpi_data_event(event));
    if candidates.clone().count() != 3 {
        return Err(VerifyError::MeasurementRejected);
    }
    let digest_for = |name: &str| {
        let mut matching = candidates.clone().filter(|event| event.event == name);
        let event = matching.next().ok_or(VerifyError::MeasurementRejected)?;
        if matching.next().is_some() || event.digest.len() != 48 {
            return Err(VerifyError::MeasurementRejected);
        }
        Ok(event.digest.clone())
    };
    Ok(TdxRtmr0AcpiHashes {
        loader: digest_for(TDX_ACPI_LOADER_EVENT)?,
        rsdp: digest_for(TDX_ACPI_RSDP_EVENT)?,
        tables: digest_for(TDX_ACPI_TABLES_EVENT)?,
    })
}

#[cfg(feature = "tdx")]
fn same_acpi(a: &TdxRtmr0AcpiHashes, b: &TdxRtmr0AcpiHashes) -> bool {
    a.loader == b.loader && a.rsdp == b.rsdp && a.tables == b.tables
}
