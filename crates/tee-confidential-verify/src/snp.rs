// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use crate::{sha256, Reject, Result};
use ring::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_FIXED};
use sev::{firmware::guest::AttestationReport, parser::ByteParser, Generation};
use tee_miner_verifier::{
    prepare_collateral, snp_host_refused, snp_row_applies, Collateral, EvidenceEnvelope,
    GovernedTcbStatus, SnpCollateral, SnpKeyType, SnpPlatformPolicy, SnpProduct, SnpTcb,
    VerificationPolicy,
};
use x509_cert::der::Decode;

const REPORT_LEN: usize = 1184;
const SIGNED_LEN: usize = 672;
const CHIP_ID: std::ops::Range<usize> = 416..480;
const REPORTED_TCB: std::ops::Range<usize> = 384..392;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct SnpFacts {
    pub(crate) report_data: [u8; 64],
    pub(crate) measurement: [u8; 48],
    pub(crate) host_data: [u8; 32],
    /// The earliest end of the ARK, ASK, VCEK and CRL that were checked.
    pub(crate) valid_until: u64,
}

/// Authenticate an SNP quote against the caller's Genoa trust and policy.
/// The core's collateral preparation authenticates ARK/ASK/VCEK and the CRLs;
/// this function makes no cache, miner identity or GOSH release assertion.
pub(crate) fn appraise(
    quote: &[u8],
    collateral: &SnpCollateral,
    policy: &VerificationPolicy,
    now_seconds: u64,
) -> Result<SnpFacts> {
    let facts = appraise_report(quote, collateral, policy, now_seconds)?;
    verify_report_policy(quote)?;
    Ok(facts)
}

pub(crate) fn appraise_report(
    quote: &[u8],
    collateral: &SnpCollateral,
    policy: &VerificationPolicy,
    now_seconds: u64,
) -> Result<SnpFacts> {
    let report = signed_report(quote, &collateral.vek_der)?;
    let root = sha256(&collateral.ark_der);
    let admitted_rows = policy.snp.platforms.iter().filter(|row| {
        row.product == SnpProduct::Genoa
            && row.key_type == SnpKeyType::Vcek
            && row.ark_sha256 == root
    });
    if admitted_rows.clone().next().is_none() {
        return Err(Reject::UnknownRoot);
    }
    let mut rows = admitted_rows.filter(|row| {
        snp_row_applies(&report, row)
            && row.guest_policy == Some(report.policy.into())
            && row.vmpl == report.vmpl
    });
    if !rows.any(|row| host_admitted(&report, row, policy, now_seconds)) {
        return Err(Reject::Policy);
    }

    // The existing collateral API expects a v1 carrier. The carrier is
    // transient and losslessly embeds the native report. Collateral
    // preparation does not consume any release or key-manifest binding.
    // Typed rather than `serde_json::Value`: a `Value` number would encode
    // differently when another crate enables serde_json's
    // `arbitrary_precision` feature.
    #[derive(serde::Serialize)]
    struct Carrier<'a> {
        version: u8,
        platform: Kind<PlatformData<'a>>,
        stack: Kind<StackData<'a>>,
    }
    #[derive(serde::Serialize)]
    struct Kind<T> {
        kind: &'static str,
        data: T,
    }
    #[derive(serde::Serialize)]
    struct PlatformData<'a> {
        report: &'a [u8],
        cert_chain: [&'a str; 0],
        mr_config: &'a str,
    }
    #[derive(serde::Serialize)]
    struct StackData<'a> {
        report_data: &'a [u8],
        runtime_events: [&'a str; 0],
        config: &'a str,
    }
    let carrier = Carrier {
        version: 1,
        platform: Kind {
            kind: "sev-snp",
            data: PlatformData {
                report: quote,
                cert_chain: [],
                mr_config: "",
            },
        },
        stack: Kind {
            kind: "dstack",
            data: StackData {
                report_data: report.report_data.as_slice(),
                runtime_events: [],
                config: "",
            },
        },
    };
    let evidence = EvidenceEnvelope {
        v: 1,
        nonce: [0; 32],
        key_manifest: Vec::new(),
        attestation: rmp_serde::to_vec_named(&carrier).map_err(|_| Reject::Malformed)?,
    };
    let prepared = prepare_collateral(
        &evidence,
        &Collateral::Snp(collateral.clone()),
        policy,
        now_seconds,
    )
    .map_err(|_| Reject::Backend)?;
    Ok(SnpFacts {
        report_data: report.report_data,
        measurement: report.measurement,
        host_data: report.host_data,
        valid_until: prepared.collateral_expires_at,
    })
}

/// Whether `row`, which applies to `report`, admits its host. The core's
/// `snp_host_refused` serves a caller that acts on a refusal, so it refuses
/// nothing when the policy decides nothing. Such a policy admits nothing here
/// (technical specification section 20.2): a guest policy with debug or
/// migration, a VMPL that no guest has, an FMC on one side only, no single
/// minimum of the product and stepping, or two `OutOfDate` rules.
fn host_admitted(
    report: &AttestationReport,
    row: &SnpPlatformPolicy,
    policy: &VerificationPolicy,
    now_seconds: u64,
) -> bool {
    let same_fmc = |tcb: &SnpTcb| tcb.fmc.is_some() == report.reported_tcb.fmc.is_some();
    let mut platforms = policy.snp.platforms.iter();
    let rules = policy.tcb.rules.iter();
    !report.policy.debug_allowed()
        && !report.policy.migrate_ma_allowed()
        && row.vmpl <= 3
        && same_fmc(&row.min_reported_tcb)
        && row.up_to_date_tcb.as_ref().is_some_and(same_fmc)
        && platforms.all(|other| {
            !snp_row_applies(report, other) || other.up_to_date_tcb == row.up_to_date_tcb
        })
        && rules
            .filter(|rule| rule.status == GovernedTcbStatus::OutOfDate)
            .count()
            <= 1
        && !snp_host_refused(report, [row], &policy.tcb, now_seconds)
}

pub(crate) fn signed_report(raw: &[u8], vcek_der: &[u8]) -> Result<AttestationReport> {
    if raw.len() != REPORT_LEN {
        return Err(Reject::Malformed);
    }
    let report = AttestationReport::from_bytes_with_generation(raw, Generation::Genoa)
        .map_err(|_| Reject::Malformed)?;
    if report.to_bytes().map_err(|_| Reject::Malformed)? != raw
        || report.sig_algo != 1
        || u32::from(report.key_info) & !1 != 0
    {
        return Err(Reject::Malformed);
    }
    let vcek = x509_cert::Certificate::from_der(vcek_der).map_err(|_| Reject::Certificate)?;
    let public_key = vcek
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .ok_or(Reject::Certificate)?;
    let mut signature = [0; 96];
    for (out, limb) in signature
        .as_chunks_mut::<48>()
        .0
        .iter_mut()
        .zip([&raw[672..720], &raw[744..792]])
    {
        for (byte, offset) in out.iter_mut().zip(limb.iter().rev()) {
            *byte = *offset;
        }
    }
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, public_key)
        .verify(&raw[..SIGNED_LEN], &signature)
        .map_err(|_| Reject::Backend)?;
    verify_amd_vcek_extensions(&vcek, &raw[CHIP_ID], &raw[REPORTED_TCB])?;
    Ok(report)
}

fn verify_report_policy(report: &[u8]) -> Result<()> {
    let policy = u64::from_le_bytes(report[8..16].try_into().unwrap());
    if policy & (1 << 16) == 0
        || policy & (1 << 17) == 0
        || policy & (1 << 18) != 0
        || policy & (1 << 19) != 0
        || policy & (1 << 20) != 0
        || policy >> 26 != 0
    {
        return Err(invalid(
            "SEV-SNP guest policy does not meet Tinfoil requirements",
        ));
    }
    // SMT/TSME are platform-generation facts that vary across a provider's
    // fleet; the expected platform profile is pinned in reference values and
    // matched there (see `snp_platform_info`), not hardcoded here.
    let platform = u64::from_le_bytes(report[64..72].try_into().unwrap());
    if platform & (3 << 6) != 0 || platform >> 8 != 0 {
        return Err(invalid("SEV-SNP platform has reserved or TIO bits set"));
    }
    let reported_tcb = &report[REPORTED_TCB];
    let current_tcb = &report[56..64];
    let committed_tcb = &report[480..488];
    let launch_tcb = &report[496..504];
    for tcb in [reported_tcb, current_tcb, committed_tcb, launch_tcb] {
        if tcb[2..6].iter().any(|byte| *byte != 0) {
            return Err(invalid("SEV-SNP TCB has non-zero reserved SPL bytes"));
        }
    }
    if current_tcb != committed_tcb {
        return Err(invalid(
            "SEV-SNP report CURRENT_TCB differs from COMMITTED_TCB",
        ));
    }
    if !tcb_at_least(current_tcb, reported_tcb) {
        return Err(invalid("SEV-SNP CURRENT_TCB is below the reported TCB"));
    }
    for tcb in [reported_tcb, launch_tcb] {
        if tcb[0] < 7 || tcb[6] < 14 || tcb[7] < 72 {
            return Err(invalid(
                "SEV-SNP reported or launch TCB is below the Tinfoil minimum",
            ));
        }
    }
    verify_amd_bulletin_tcb(report, reported_tcb, current_tcb)?;
    if report[490] < 1 || (report[490] == 1 && report[489] < 55) || report[488] < 21 {
        return Err(invalid("SEV-SNP firmware version is below 1.55 build 21"));
    }
    if report[488..491] != report[492..495] {
        return Err(invalid(
            "SEV-SNP current firmware differs from committed firmware",
        ));
    }
    Ok(())
}

/// AMD-published minimum TCB for one CPU variant on the Genoa trust chain.
struct AmdBulletinTcbMinimum {
    variant: &'static str,
    model: u8,
    stepping: u8,
    snp: u8,
    microcode: u8,
}

const AMD_CPUID_FAMILY_ZEN4: u8 = 0x19;
/// The SNP firmware SPL AMD-SB-3019 requires on every variant below; it is the
/// only bulletin value that does not depend on the CPU variant.
const AMD_SB_3019_SNP_SPL: u8 = 0x17;
/// AMD-SB-3019 (severity High) minimums for the variants the pinned Genoa
/// ARK/ASK chain covers. Microcode patch levels are per variant: a v3+ report
/// selects its entry by CPUID, and a v2 report, which carries no CPUID, is
/// held to the highest SNP and microcode values of any entry. Adding or
/// raising an entry therefore moves the v2 floor too.
const AMD_SB_3019_MINIMUMS: [AmdBulletinTcbMinimum; 3] = [
    AmdBulletinTcbMinimum {
        variant: "Genoa B1",
        model: 0x11,
        stepping: 1,
        snp: AMD_SB_3019_SNP_SPL,
        microcode: 0x54,
    },
    AmdBulletinTcbMinimum {
        variant: "Genoa-X B2",
        model: 0x11,
        stepping: 2,
        snp: AMD_SB_3019_SNP_SPL,
        microcode: 0x4F,
    },
    AmdBulletinTcbMinimum {
        variant: "Bergamo/Siena A2",
        model: 0xA0,
        stepping: 2,
        snp: AMD_SB_3019_SNP_SPL,
        microcode: 0x19,
    },
];

/// Reject a platform whose reported or current TCB is below AMD-SB-3019.
///
/// Report v3+ carries the CPUID family, model and stepping, which select the
/// per-variant minimum; a variant without a published minimum is rejected, not
/// given a guessed one. Report v2 carries no CPUID, so its variant is unknown:
/// it must meet the SNP firmware SPL, which is identical across the variants,
/// and the highest microcode minimum of any variant, the only level that
/// satisfies the bulletin whichever variant produced the report.
pub(crate) fn verify_amd_bulletin_tcb(
    report: &[u8],
    reported_tcb: &[u8],
    current_tcb: &[u8],
) -> Result<()> {
    let version = u32::from_le_bytes(report[..4].try_into().expect("SNP report size checked"));
    let (variant, snp, microcode) = if version >= 3 {
        let (family, model, stepping) = (report[392], report[393], report[394]);
        let minimum = AMD_SB_3019_MINIMUMS
            .iter()
            .find(|minimum| {
                family == AMD_CPUID_FAMILY_ZEN4
                    && minimum.model == model
                    && minimum.stepping == stepping
            })
            .ok_or_else(|| {
                invalid(format!(
                    "SEV-SNP report names CPUID family={family:#04x} model={model:#04x} \
                     stepping={stepping}, which has no AMD-published TCB minimum configured"
                ))
            })?;
        (minimum.variant, minimum.snp, minimum.microcode)
    } else {
        // The highest minimum of any variant, for both fields. A table with
        // no entries has no floor to offer, so nothing passes.
        let highest = |field: fn(&AmdBulletinTcbMinimum) -> u8| {
            AMD_SB_3019_MINIMUMS
                .iter()
                .map(field)
                .max()
                .ok_or_else(|| invalid("no AMD-published TCB minimum is configured"))
        };
        (
            "a CPUID-less report",
            highest(|minimum| minimum.snp)?,
            highest(|minimum| minimum.microcode)?,
        )
    };
    for (label, tcb) in [("reported", reported_tcb), ("current", current_tcb)] {
        if tcb[6] < snp || tcb[7] < microcode {
            return Err(invalid(format!(
                "SEV-SNP {label} TCB is below the AMD-SB-3019 minimum for {variant} \
                 (snp={:#04x} microcode={:#04x})",
                tcb[6], tcb[7]
            )));
        }
    }
    Ok(())
}

fn tcb_at_least(candidate: &[u8], minimum: &[u8]) -> bool {
    [0, 1, 6, 7]
        .into_iter()
        .all(|index| candidate[index] >= minimum[index])
}

fn verify_amd_vcek_extensions(
    cert: &x509_cert::Certificate,
    hwid: &[u8],
    tcb: &[u8],
) -> Result<()> {
    let extensions = cert
        .tbs_certificate()
        .extensions()
        .ok_or(Reject::Certificate)?;
    let mut found_hwid = false;
    let mut found_tcb = [false; 4];
    for ext in extensions {
        let oid = ext.extn_id.to_string();
        let value = ext.extn_value.as_bytes();
        match oid.as_str() {
            "1.3.6.1.4.1.3704.1.4" => {
                let decoded = if value.len() == 64 {
                    value
                } else if value.len() == 66 && value[..2] == [0x04, 0x40] {
                    &value[2..]
                } else {
                    return Err(Reject::Certificate);
                };
                if found_hwid || decoded != hwid {
                    return Err(Reject::Certificate);
                }
                found_hwid = true;
            }
            "1.3.6.1.4.1.3704.1.3.1" => check_tcb_ext(value, tcb, &mut found_tcb[0], 0)?,
            "1.3.6.1.4.1.3704.1.3.2" => check_tcb_ext(value, tcb, &mut found_tcb[1], 1)?,
            "1.3.6.1.4.1.3704.1.3.3" => check_tcb_ext(value, tcb, &mut found_tcb[2], 6)?,
            "1.3.6.1.4.1.3704.1.3.8" => check_tcb_ext(value, tcb, &mut found_tcb[3], 7)?,
            _ => {}
        }
    }
    if !found_hwid || found_tcb.iter().any(|found| !found) {
        return Err(Reject::Certificate);
    }
    Ok(())
}

fn check_tcb_ext(value: &[u8], tcb: &[u8], found: &mut bool, index: usize) -> Result<()> {
    let number = match value {
        [0x02, 0x01, value] => *value,
        [0x02, 0x02, 0, value] => *value,
        _ => return Err(Reject::Certificate),
    };
    if *found || number != tcb[index] {
        return Err(Reject::Certificate);
    }
    *found = true;
    Ok(())
}

fn invalid(_: impl Into<String>) -> Reject {
    Reject::Policy
}
