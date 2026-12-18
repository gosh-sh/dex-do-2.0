//! AMD SNP platform authentication. Miner, OS and release bindings are checked
//! by the common verifier after this private stage returns authenticated facts.

use crate::{
    bounds::tcb_policy_bounds, GovernedTcbStatus, SnpCollateral, SnpKeyType, SnpPlatformPolicy,
    SnpPolicy, SnpProduct, SnpTcb, TcbPolicy, VerifyError,
};
use der::{
    asn1::{AnyRef, Ia5StringRef, ObjectIdentifier, UintRef},
    referenced::OwnedToRef,
    Decode, Encode, Tag, Tagged,
};
use p384::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use rsa::{pkcs1::RsaPssParams, signature::Verifier, traits::PublicKeyParts, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sev::{
    certs::snp::{Certificate, Verifiable},
    firmware::{guest::AttestationReport, host::TcbVersion},
    parser::ByteParser,
    Generation,
};
use sha2::{Digest, Sha256, Sha384};
use std::collections::BTreeSet;
use x509_cert::{
    crl::CertificateList,
    ext::{
        pkix::{AuthorityKeyIdentifier, BasicConstraints, KeyUsage, SubjectKeyIdentifier},
        Extension,
    },
    name::Name,
    spki::{AlgorithmIdentifierOwned, AlgorithmIdentifierRef},
    Certificate as X509Certificate, Version,
};

const INVALID: VerifyError = VerifyError::InvalidSnpEvidence;
const POLICY: VerifyError = VerifyError::PolicyRejected;
const PSS: ObjectIdentifier = oid("1.2.840.113549.1.1.10");
const SHA384: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.2");
const MGF1: ObjectIdentifier = oid("1.2.840.113549.1.1.8");
const BASIC_CONSTRAINTS: ObjectIdentifier = oid("2.5.29.19");
const KEY_USAGE: ObjectIdentifier = oid("2.5.29.15");
const AUTHORITY_KEY_ID: ObjectIdentifier = oid("2.5.29.35");
const CRL_NUMBER: ObjectIdentifier = oid("2.5.29.20");
const HWID: ObjectIdentifier = oid("1.3.6.1.4.1.3704.1.4");
const CSP_ID: ObjectIdentifier = oid("1.3.6.1.4.1.3704.1.5");

const fn oid(value: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(value)
}

pub(crate) struct VerifiedSnp {
    pub(crate) report: AttestationReport,
    #[allow(
        dead_code,
        reason = "authenticated backend fact retained for qualification; normalized result omits generation"
    )]
    pub(crate) product: SnpProduct,
    pub(crate) key_type: SnpKeyType,
    /// The `CSP_ID` of an authenticated VLEK, `None` for a VCEK.
    pub(crate) csp_id: Option<String>,
    /// `UpToDate` or `OutOfDate` under the one minimum of the report's product.
    pub(crate) tcb_status: &'static str,
    pub(crate) collateral_expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnpCollateralSnapshot {
    v: u32,
    product: SnpProduct,
    key_type: SnpKeyType,
    #[serde(with = "crate::wire::hex32")]
    ark_sha256: [u8; 32],
    #[serde(with = "crate::wire::hex32")]
    intermediate_sha256: [u8; 32],
    #[serde(with = "crate::wire::base64_data")]
    vek_der: Vec<u8>,
    verified_at: u64,
    expires_at: u64,
}

/// This object is prepared by real chain/CRL authentication or restored only
/// after the common caller-state/hash guards. It cannot be deserialized itself.
pub(crate) struct PreparedSnpCollateral {
    snapshot: SnpCollateralSnapshot,
    certificate: X509Certificate,
    vek: Certificate,
}

impl PreparedSnpCollateral {
    pub(crate) fn verified_at(&self) -> u64 {
        self.snapshot.verified_at
    }

    pub(crate) fn expires_at(&self) -> u64 {
        self.snapshot.expires_at
    }
}

fn certificate_key_type(certificate: &X509Certificate) -> Result<SnpKeyType, VerifyError> {
    match subject_attribute(&certificate.tbs_certificate.subject, oid("2.5.4.3"))? {
        "SEV-VCEK" => Ok(SnpKeyType::Vcek),
        "SEV-VLEK" => Ok(SnpKeyType::Vlek),
        _ => Err(INVALID),
    }
}

fn snapshot_policy_rows<'a>(
    snapshot: &SnpCollateralSnapshot,
    policy: &'a SnpPolicy,
) -> Result<Vec<&'a SnpPlatformPolicy>, VerifyError> {
    let rows: Vec<_> = policy
        .platforms
        .iter()
        .filter(|row| row.product == snapshot.product && row.key_type == snapshot.key_type)
        .collect();
    if rows.is_empty() {
        return Err(POLICY);
    }
    if !rows.iter().any(|row| row.ark_sha256 == snapshot.ark_sha256) {
        return Err(INVALID);
    }
    Ok(rows)
}

fn snapshot_time(snapshot: &SnpCollateralSnapshot, now_seconds: u64) -> Result<(), VerifyError> {
    if now_seconds < snapshot.verified_at || now_seconds >= snapshot.expires_at {
        Err(INVALID)
    } else {
        Ok(())
    }
}

/// Authenticate manufacturer collateral only. The report is deliberately not
/// an input, so report-policy or miner-binding decisions cannot be cached.
pub(crate) fn prepare_collateral(
    collateral: &SnpCollateral,
    policy: &SnpPolicy,
    now_seconds: u64,
) -> Result<PreparedSnpCollateral, VerifyError> {
    crate::bounds::snp_collateral_bounds(collateral)?;
    let ark = parse_certificate(&collateral.ark_der, now_seconds)?;
    let intermediate = parse_certificate(&collateral.intermediate_der, now_seconds)?;
    let vek = parse_certificate(&collateral.vek_der, now_seconds)?;
    let product = certificate_product(&vek)?;
    let key_type = certificate_key_type(&vek)?;
    let rows: Vec<_> = policy
        .platforms
        .iter()
        .filter(|row| row.product == product && row.key_type == key_type)
        .collect();
    if rows.is_empty() {
        return Err(POLICY);
    }
    let ark_sha256: [u8; 32] = Sha256::digest(&collateral.ark_der).into();
    if !rows.iter().any(|row| row.ark_sha256 == ark_sha256) {
        return Err(INVALID);
    }
    check_ca_profile(&ark, &intermediate, product, key_type)?;
    check_leaf(&vek)?;
    if vek.tbs_certificate.issuer != intermediate.tbs_certificate.subject {
        return Err(INVALID);
    }
    check_authority_key_id(
        vek.tbs_certificate
            .get::<AuthorityKeyIdentifier>()
            .map_err(|_| INVALID)?
            .map(|(_, value)| value),
        &intermediate,
    )?;
    let ark_sev = Certificate::from(ark.clone());
    let intermediate_sev = Certificate::from(intermediate.clone());
    let vek_sev = Certificate::from(vek.clone());
    // The exact root is policy-pinned; authenticate both issuer links.
    (&ark_sev, &intermediate_sev)
        .verify()
        .map_err(|_| INVALID)?;
    (&intermediate_sev, &vek_sev)
        .verify()
        .map_err(|_| INVALID)?;
    let mut expires_at = [&ark, &intermediate, &vek]
        .iter()
        .map(|cert| {
            cert.tbs_certificate
                .validity
                .not_after
                .to_unix_duration()
                .as_secs()
        })
        .min()
        .ok_or(INVALID)?;
    if collateral.crls_der.is_empty() {
        return Err(INVALID);
    }
    for der in &collateral.crls_der {
        expires_at = expires_at.min(verify_ark_crl(der, &ark, &intermediate, now_seconds)?);
    }
    let snapshot = SnpCollateralSnapshot {
        v: 1,
        product,
        key_type,
        ark_sha256,
        intermediate_sha256: Sha256::digest(&collateral.intermediate_der).into(),
        vek_der: collateral.vek_der.clone(),
        verified_at: now_seconds,
        expires_at,
    };
    snapshot_time(&snapshot, now_seconds)?;
    Ok(PreparedSnpCollateral {
        snapshot,
        certificate: vek,
        vek: vek_sev,
    })
}

pub(crate) fn encode_collateral_snapshot(
    prepared: &PreparedSnpCollateral,
) -> Result<Vec<u8>, VerifyError> {
    let bytes = serde_json::to_vec(&prepared.snapshot).map_err(|_| VerifyError::MalformedInput)?;
    crate::bounds::at_most(bytes.len(), crate::MAX_CACHE_BYTES)?;
    Ok(bytes)
}

/// The bytes' authenticity is a caller-state obligation: the caller stores an
/// entry only under the key of its own preparation, and the common cache guard
/// checks the entry's key and policy before this private restoration boundary.
pub(crate) fn restore_collateral_snapshot(
    authenticated_snapshot: &[u8],
    policy: &SnpPolicy,
    now_seconds: u64,
) -> Result<PreparedSnpCollateral, VerifyError> {
    crate::bounds::at_most(authenticated_snapshot.len(), crate::MAX_CACHE_BYTES)?;
    let snapshot: SnpCollateralSnapshot =
        serde_json::from_slice(authenticated_snapshot).map_err(|_| VerifyError::MalformedInput)?;
    if snapshot.v != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    crate::bounds::at_most(snapshot.vek_der.len(), crate::MAX_CERT_BYTES)?;
    snapshot_time(&snapshot, now_seconds)?;
    let certificate = parse_certificate(&snapshot.vek_der, now_seconds)?;
    if certificate_product(&certificate)? != snapshot.product
        || certificate_key_type(&certificate)? != snapshot.key_type
    {
        return Err(INVALID);
    }
    check_leaf(&certificate)?;
    snapshot_policy_rows(&snapshot, policy)?;
    let vek = Certificate::from(certificate.clone());
    Ok(PreparedSnpCollateral {
        snapshot,
        certificate,
        vek,
    })
}

/// As `verify_quote`, from collateral prepared earlier.
pub(crate) fn verify_quote_cached(
    raw_report: &[u8],
    prepared: &PreparedSnpCollateral,
    policy: &SnpPolicy,
    now_seconds: u64,
    dstack: bool,
) -> Result<VerifiedSnp, VerifyError> {
    if raw_report.len() != 1184 {
        return Err(INVALID);
    }
    snapshot_time(&prepared.snapshot, now_seconds)?;
    let rows = snapshot_policy_rows(&prepared.snapshot, policy)?;
    let report = verify_report_signature(raw_report, &prepared.vek)?;
    check_certificate_report_binding(
        &prepared.certificate,
        &report,
        prepared.snapshot.product,
        prepared.snapshot.key_type,
    )?;
    let row = rows
        .iter()
        .find(|row| {
            row.ark_sha256 == prepared.snapshot.ark_sha256
                && (!dstack || row.guest_policy.is_some())
                && check_report_policy(&report, row).is_ok()
        })
        .ok_or(POLICY)?;
    one_minimum(policy, prepared.snapshot.product, &report)?;
    Ok(VerifiedSnp {
        tcb_status: tcb_status(&report, row)?,
        report,
        product: prepared.snapshot.product,
        key_type: prepared.snapshot.key_type,
        csp_id: (prepared.snapshot.key_type == SnpKeyType::Vlek)
            .then(|| certificate_csp_id(&prepared.certificate))
            .transpose()?,
        collateral_expires_at: prepared.snapshot.expires_at,
    })
}

/// Authenticate a fixed ARK -> ASK/ASVK -> VCEK/VLEK path, its issuer-scoped
/// revocation data and exact report, then apply an authorized platform row.
/// A `dstack` report is admitted only under a row that records its guest
/// `POLICY` (technical specification section 20.2); the `POLICY` of a
/// measured UKI is also recorded in its `snp.uki` entry.
pub(crate) fn verify_quote(
    raw_report: &[u8],
    collateral: &SnpCollateral,
    policy: &SnpPolicy,
    now_seconds: u64,
    dstack: bool,
) -> Result<VerifiedSnp, VerifyError> {
    if raw_report.len() != 1184 {
        return Err(INVALID);
    }
    crate::bounds::snp_collateral_bounds(collateral)?;
    let ark = parse_certificate(&collateral.ark_der, now_seconds)?;
    let intermediate = parse_certificate(&collateral.intermediate_der, now_seconds)?;
    let vek = parse_certificate(&collateral.vek_der, now_seconds)?;

    // These untrusted labels select a candidate policy/path; they confer no
    // authority until that pinned path and the signed report are verified.
    let product = certificate_product(&vek)?;
    let key_type = match subject_attribute(&vek.tbs_certificate.subject, oid("2.5.4.3"))? {
        "SEV-VCEK" => SnpKeyType::Vcek,
        "SEV-VLEK" => SnpKeyType::Vlek,
        _ => return Err(INVALID),
    };
    let candidates: Vec<_> = policy
        .platforms
        .iter()
        .filter(|row| row.product == product && row.key_type == key_type)
        .collect();
    if candidates.is_empty() {
        return Err(POLICY);
    }
    let ark_hash: [u8; 32] = Sha256::digest(&collateral.ark_der).into();
    if !candidates.iter().any(|row| row.ark_sha256 == ark_hash) {
        return Err(INVALID);
    }

    check_ca_profile(&ark, &intermediate, product, key_type)?;
    check_leaf(&vek)?;
    if vek.tbs_certificate.issuer != intermediate.tbs_certificate.subject {
        return Err(INVALID);
    }
    check_authority_key_id(
        vek.tbs_certificate
            .get::<AuthorityKeyIdentifier>()
            .map_err(|_| INVALID)?
            .map(|(_, value)| value),
        &intermediate,
    )?;

    let ark_sev = Certificate::from(ark.clone());
    let intermediate_sev = Certificate::from(intermediate.clone());
    let vek_sev = Certificate::from(vek.clone());
    // The exact root is policy-pinned; authenticate both issuer links.
    (&ark_sev, &intermediate_sev)
        .verify()
        .map_err(|_| INVALID)?;
    (&intermediate_sev, &vek_sev)
        .verify()
        .map_err(|_| INVALID)?;
    let mut expiry = [&ark, &intermediate, &vek]
        .iter()
        .map(|cert| {
            cert.tbs_certificate
                .validity
                .not_after
                .to_unix_duration()
                .as_secs()
        })
        .min()
        .ok_or(INVALID)?;
    if collateral.crls_der.is_empty() {
        return Err(INVALID);
    }
    for der in &collateral.crls_der {
        expiry = expiry.min(verify_ark_crl(der, &ark, &intermediate, now_seconds)?);
    }

    let report = verify_report_signature(raw_report, &vek_sev)?;
    check_certificate_report_binding(&vek, &report, product, key_type)?;
    let row = candidates
        .iter()
        .find(|row| {
            row.ark_sha256 == ark_hash
                && (!dstack || row.guest_policy.is_some())
                && check_report_policy(&report, row).is_ok()
        })
        .ok_or(POLICY)?;
    one_minimum(policy, product, &report)?;
    Ok(VerifiedSnp {
        tcb_status: tcb_status(&report, row)?,
        report,
        product,
        key_type,
        csp_id: (key_type == SnpKeyType::Vlek)
            .then(|| certificate_csp_id(&vek))
            .transpose()?,
        collateral_expires_at: expiry,
    })
}

/// Only decoded, authenticated reports enter this helper in production. Unit
/// tests may exercise its pure policy decisions without claiming signatures.
pub(crate) fn check_report_policy(
    report: &AttestationReport,
    policy: &SnpPlatformPolicy,
) -> Result<(), VerifyError> {
    if snp_row_applies(report, policy)
        && launch_admits(report, policy)
        && host_admits(report, policy)?
    {
        Ok(())
    } else {
        Err(POLICY)
    }
}

/// Everything `policy` requires of `report` except the row selection of
/// `snp_row_applies` and the host's own firmware and platform state that
/// `host_admits` checks.
fn launch_admits(report: &AttestationReport, policy: &SnpPlatformPolicy) -> bool {
    let key_type = match report.key_info.signing_key() {
        0 => SnpKeyType::Vcek,
        1 => SnpKeyType::Vlek,
        _ => return false,
    };
    if policy.vmpl > 3
        || report.vmpl != policy.vmpl
        || report.policy.debug_allowed()
        || report.policy.migrate_ma_allowed()
        || policy
            .guest_policy
            .is_some_and(|recorded| u64::from(report.policy) != recorded)
        || report.key_info.mask_chip_key()
        || key_type != policy.key_type
    {
        return false;
    }
    let turin = policy.product == SnpProduct::Turin;
    if [
        report.current_tcb,
        report.reported_tcb,
        report.committed_tcb,
        report.launch_tcb,
    ]
    .iter()
    .any(|tcb| tcb.fmc.is_some() != turin)
    {
        return false;
    }
    true
}

/// The processor product that the report's CPUID family and model name, from
/// report version 3, as the pinned `sev` identifies it; none for an earlier
/// version, which carries no CPUID, or a processor that `sev` cannot identify.
pub fn snp_report_product(report: &AttestationReport) -> Option<SnpProduct> {
    match Generation::identify_cpu(report.cpuid_fam_id?, report.cpuid_mod_id?) {
        Ok(Generation::Milan) => Some(SnpProduct::Milan),
        Ok(Generation::Genoa) => Some(SnpProduct::Genoa),
        Ok(Generation::Turin) => Some(SnpProduct::Turin),
        _ => None,
    }
}

/// Whether `row` applies to `report`: the processor product of the report
/// (`snp_report_product`), from report version 3, and the `CPUID_STEP` of a
/// row that names a stepping; an earlier version carries no CPUID, so only a
/// row without a stepping applies to it. A CPUID that the pinned `sev` cannot
/// identify selects no row.
pub fn snp_row_applies(report: &AttestationReport, row: &SnpPlatformPolicy) -> bool {
    if report.version < 3 {
        return row.stepping.is_none();
    }
    snp_report_product(report) == Some(row.product)
        && row
            .stepping
            .is_none_or(|stepping| report.cpuid_step == Some(stepping))
}

/// The host's own firmware and platform state under `policy`: the report
/// version, REPORTED_TCB and LAUNCH_TCB at least the floor `min_reported_tcb`,
/// and the required CURRENT_MIT_VECTOR, LAUNCH_MIT_VECTOR and PLATFORM_INFO
/// bits. An FMC on one side only refuses the row as a value for another product.
fn host_admits(
    report: &AttestationReport,
    policy: &SnpPlatformPolicy,
) -> Result<bool, VerifyError> {
    // A report version without mitigation vectors has no required bit set.
    let has = |value: u64, required: u64| value & required == required;
    Ok(meets(&report.reported_tcb, &policy.min_reported_tcb)?
        && meets(&report.launch_tcb, &policy.min_reported_tcb)?
        && (2..=5).contains(&report.version)
        && policy.allowed_report_versions.contains(&report.version)
        && has(
            report.current_mit_vector.unwrap_or(0),
            policy.required_current_mit_vector,
        )
        && has(
            report.launch_mit_vector.unwrap_or(0),
            policy.required_launch_mit_vector,
        )
        && has(report.plat_info.into(), policy.required_platform_info))
}

/// Proposed technical section 22.2, wrong host: whether `rows`, the packaged
/// rows of the refused `report`'s collateral root, refuse it for the host's own
/// state. Some row applies (`snp_row_applies`) and admits its launch
/// (`launch_admits`, the key type included), and
/// each row that does refuses the host state of `host_admits`, or admits it
/// with an `OutOfDate` status that `tcb` refuses at `now_seconds`
/// (`out_of_date_refused`). A row that refuses an
/// FMC on one side only, or names no minimum, decides no wrong host.
pub fn snp_host_refused<'a>(
    report: &AttestationReport,
    rows: impl IntoIterator<Item = &'a SnpPlatformPolicy>,
    tcb: &TcbPolicy,
    now_seconds: u64,
) -> bool {
    let mut launched = rows
        .into_iter()
        .filter(|row| snp_row_applies(report, row) && launch_admits(report, row))
        .peekable();
    launched.peek().is_some()
        && launched.all(|row| match host_admits(report, row) {
            Ok(true) => tcb_status(report, row)
                .is_ok_and(|status| status == "OutOfDate" && out_of_date_refused(tcb, now_seconds)),
            Ok(false) => true,
            Err(_) => false,
        })
}

/// Whether a well-formed `tcb` (within its bounds, at most one `OutOfDate`
/// rule) refuses an `OutOfDate` report at `now_seconds`, decided by the
/// verifier's own `check_tcb` (section 20.2). A malformed `tcb` decides no
/// wrong host.
fn out_of_date_refused(tcb: &TcbPolicy, now_seconds: u64) -> bool {
    tcb_policy_bounds(tcb).is_ok()
        && tcb
            .rules
            .iter()
            .filter(|rule| rule.status == GovernedTcbStatus::OutOfDate)
            .count()
            <= 1
        && crate::policy::check_tcb("OutOfDate", &[], tcb, now_seconds).is_err()
}

/// Technical specification section 20.2 names one SNP minimum for each CPU
/// product and stepping ("the policy minimum for that CPU product and
/// stepping"): the rows of `product` that apply to `report` must all name the
/// same minimum, or the policy names none and admits no report of that product
/// and stepping. The status then depends neither on the row that admits a
/// report nor on the order of the rows.
fn one_minimum(
    policy: &SnpPolicy,
    product: SnpProduct,
    report: &AttestationReport,
) -> Result<(), VerifyError> {
    let mut minimums = policy
        .platforms
        .iter()
        .filter(|row| row.product == product && snp_row_applies(report, row))
        .map(|row| row.up_to_date_tcb);
    let first = minimums.next().flatten().ok_or(POLICY)?;
    if minimums.all(|minimum| minimum == Some(first)) {
        Ok(())
    } else {
        Err(POLICY)
    }
}

/// The status of a report that `policy` admits: `UpToDate` when every
/// REPORTED_TCB component meets the row's minimum, otherwise `OutOfDate`.
pub(crate) fn tcb_status(
    report: &AttestationReport,
    policy: &SnpPlatformPolicy,
) -> Result<&'static str, VerifyError> {
    let minimum = policy.up_to_date_tcb.as_ref().ok_or(POLICY)?;
    Ok(if meets(&report.reported_tcb, minimum)? {
        "UpToDate"
    } else {
        "OutOfDate"
    })
}

/// Whether every component of `tcb` meets `minimum`; an FMC on one side only
/// is refused as a value for another product.
fn meets(tcb: &TcbVersion, minimum: &SnpTcb) -> Result<bool, VerifyError> {
    let fmc = match (tcb.fmc, minimum.fmc) {
        (Some(actual), Some(minimum)) => actual >= minimum,
        (None, None) => true,
        _ => return Err(POLICY),
    };
    Ok(fmc
        && tcb.bootloader >= minimum.bootloader
        && tcb.tee >= minimum.tee
        && tcb.snp >= minimum.snp
        && tcb.microcode >= minimum.microcode)
}

/// Check the fixed AMD CA profile. Authority still requires the policy pin and
/// prescribed signature verification performed by `verify_quote`.
pub(crate) fn check_ca_profile(
    ark: &X509Certificate,
    intermediate: &X509Certificate,
    product: SnpProduct,
    key_type: SnpKeyType,
) -> Result<(), VerifyError> {
    let product_name = match product {
        SnpProduct::Milan => "Milan",
        SnpProduct::Genoa => "Genoa",
        SnpProduct::Turin => "Turin",
    };
    check_ca(ark, true)?;
    check_ca(intermediate, false)?;
    if ark.tbs_certificate.subject != ark.tbs_certificate.issuer
        || intermediate.tbs_certificate.issuer != ark.tbs_certificate.subject
        || subject_attribute(&ark.tbs_certificate.subject, oid("2.5.4.3"))?
            != format!("ARK-{product_name}")
        || subject_attribute(&intermediate.tbs_certificate.subject, oid("2.5.4.3"))?
            != match key_type {
                SnpKeyType::Vcek => format!("SEV-{product_name}"),
                SnpKeyType::Vlek => format!("SEV-VLEK-{product_name}"),
            }
    {
        return Err(INVALID);
    }
    check_authority_key_id(
        intermediate
            .tbs_certificate
            .get::<AuthorityKeyIdentifier>()
            .map_err(|_| INVALID)?
            .map(|(_, value)| value),
        ark,
    )
}

fn parse_certificate(raw: &[u8], now: u64) -> Result<X509Certificate, VerifyError> {
    let cert = X509Certificate::from_der(raw).map_err(|_| INVALID)?;
    let tbs = &cert.tbs_certificate;
    if cert.to_der().map_err(|_| INVALID)? != raw
        || tbs.version != Version::V3
        || tbs.issuer_unique_id.is_some()
        || tbs.subject_unique_id.is_some()
        || tbs.signature != cert.signature_algorithm
        || cert.signature.as_bytes().is_none()
        || tbs.validity.not_before.to_unix_duration() > tbs.validity.not_after.to_unix_duration()
        || now < tbs.validity.not_before.to_unix_duration().as_secs()
        || now > tbs.validity.not_after.to_unix_duration().as_secs()
        || subject_attribute(&tbs.subject, oid("2.5.4.10"))? != "Advanced Micro Devices"
    {
        return Err(INVALID);
    }
    check_pss(&cert.signature_algorithm)?;
    let mut seen = BTreeSet::new();
    for extension in tbs.extensions.as_deref().unwrap_or_default() {
        if !seen.insert(extension.extn_id)
            || (extension.critical
                && ![BASIC_CONSTRAINTS, KEY_USAGE].contains(&extension.extn_id))
            // AMD's fixed path has no name/EKU constraints to interpret. Never
            // silently ignore a present restriction, including noncritical ones.
            || [oid("2.5.29.30"), oid("2.5.29.37"), oid("2.5.29.36"), oid("2.5.29.54")]
                .contains(&extension.extn_id)
        {
            return Err(INVALID);
        }
    }
    Ok(cert)
}

fn check_ca(cert: &X509Certificate, root: bool) -> Result<(), VerifyError> {
    let (critical, constraints) = cert
        .tbs_certificate
        .get::<BasicConstraints>()
        .map_err(|_| INVALID)?
        .ok_or(INVALID)?;
    let (_, usage) = cert
        .tbs_certificate
        .get::<KeyUsage>()
        .map_err(|_| INVALID)?
        .ok_or(INVALID)?;
    if !critical
        || !constraints.ca
        || !usage.key_cert_sign()
        || (root && (!usage.crl_sign() || constraints.path_len_constraint == Some(0)))
    {
        return Err(INVALID);
    }
    rsa_key(cert)?;
    Ok(())
}

fn check_leaf(cert: &X509Certificate) -> Result<(), VerifyError> {
    if cert
        .tbs_certificate
        .get::<BasicConstraints>()
        .map_err(|_| INVALID)?
        .is_some_and(|(_, constraints)| constraints.ca || constraints.path_len_constraint.is_some())
        || cert
            .tbs_certificate
            .get::<KeyUsage>()
            .map_err(|_| INVALID)?
            .is_some_and(|(_, usage)| {
                !usage.digital_signature() || usage.key_cert_sign() || usage.crl_sign()
            })
    {
        return Err(INVALID);
    }
    let spki = &cert.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid != oid("1.2.840.10045.2.1")
        || spki
            .algorithm
            .parameters
            .as_ref()
            .ok_or(INVALID)?
            .decode_as::<ObjectIdentifier>()
            .map_err(|_| INVALID)?
            != oid("1.3.132.0.34")
        || spki.subject_public_key.as_bytes().is_none()
        || spki.subject_public_key.raw_bytes().len() != 97
        || spki.subject_public_key.raw_bytes()[0] != 4
    {
        return Err(INVALID);
    }
    Ok(())
}

fn rsa_key(cert: &X509Certificate) -> Result<RsaPublicKey, VerifyError> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid != oid("1.2.840.113549.1.1.1")
        || !null_or_absent(spki.algorithm.parameters.as_ref().map(AnyRef::from))
        || spki.subject_public_key.as_bytes().is_none()
    {
        return Err(INVALID);
    }
    let key = RsaPublicKey::try_from(spki.owned_to_ref()).map_err(|_| INVALID)?;
    if key.n().bits() != 4096 {
        return Err(INVALID);
    }
    Ok(key)
}

fn check_pss(algorithm: &AlgorithmIdentifierOwned) -> Result<(), VerifyError> {
    if algorithm.oid != PSS {
        return Err(INVALID);
    }
    let parameters = algorithm
        .parameters
        .as_ref()
        .ok_or(INVALID)?
        .decode_as::<RsaPssParams<'_>>()
        .map_err(|_| INVALID)?;
    if !sha384_algorithm(&parameters.hash)
        || parameters.mask_gen.oid != MGF1
        || !parameters
            .mask_gen
            .parameters
            .as_ref()
            .is_some_and(sha384_algorithm)
        || parameters.salt_len != 48
    {
        return Err(INVALID);
    }
    // RsaPssParams decodes only the defined trailerFieldBC(1).
    Ok(())
}

fn sha384_algorithm(algorithm: &AlgorithmIdentifierRef<'_>) -> bool {
    algorithm.oid == SHA384 && null_or_absent(algorithm.parameters)
}

fn null_or_absent(value: Option<AnyRef<'_>>) -> bool {
    value.is_none_or(|value| value.tag() == Tag::Null && value.value().is_empty())
}

fn check_authority_key_id(
    authority: Option<AuthorityKeyIdentifier>,
    issuer: &X509Certificate,
) -> Result<(), VerifyError> {
    let Some(authority) = authority else {
        return Ok(());
    };
    if let Some(key_id) = authority.key_identifier {
        let (_, subject_id) = issuer
            .tbs_certificate
            .get::<SubjectKeyIdentifier>()
            .map_err(|_| INVALID)?
            .ok_or(INVALID)?;
        if key_id != subject_id.0 {
            return Err(INVALID);
        }
    }
    match (
        authority.authority_cert_issuer,
        authority.authority_cert_serial_number,
    ) {
        (None, None) => {}
        (Some(names), Some(serial))
            if serial == issuer.tbs_certificate.serial_number
                && names.iter().any(|name| {
                    matches!(name,
                x509_cert::ext::pkix::name::GeneralName::DirectoryName(name)
                    if name == &issuer.tbs_certificate.issuer)
                }) => {}
        _ => return Err(INVALID),
    }
    Ok(())
}

fn verify_ark_crl(
    raw: &[u8],
    ark: &X509Certificate,
    intermediate: &X509Certificate,
    now: u64,
) -> Result<u64, VerifyError> {
    let crl = CertificateList::from_der(raw).map_err(|_| INVALID)?;
    let tbs = &crl.tbs_cert_list;
    let next = tbs.next_update.ok_or(INVALID)?.to_unix_duration().as_secs();
    if crl.to_der().map_err(|_| INVALID)? != raw
        || tbs.version != Version::V2
        || tbs.issuer != ark.tbs_certificate.subject
        || tbs.signature != crl.signature_algorithm
        || now < tbs.this_update.to_unix_duration().as_secs()
        || now >= next
        || tbs.this_update.to_unix_duration().as_secs() >= next
    {
        return Err(INVALID);
    }
    check_pss(&crl.signature_algorithm)?;
    let mut seen = BTreeSet::new();
    for extension in tbs.crl_extensions.as_deref().unwrap_or_default() {
        if extension.critical || !seen.insert(extension.extn_id) {
            return Err(INVALID);
        }
        match extension.extn_id {
            AUTHORITY_KEY_ID => check_authority_key_id(
                Some(
                    AuthorityKeyIdentifier::from_der(extension.extn_value.as_bytes())
                        .map_err(|_| INVALID)?,
                ),
                ark,
            )?,
            CRL_NUMBER => {
                UintRef::from_der(extension.extn_value.as_bytes()).map_err(|_| INVALID)?;
            }
            // Delta/indirect/distribution-point restrictions need different
            // processing. Only a complete, direct ARK-issued CRL is accepted.
            _ => return Err(INVALID),
        }
    }
    let signature = rsa::pss::Signature::try_from(crl.signature.as_bytes().ok_or(INVALID)?)
        .map_err(|_| INVALID)?;
    rsa::pss::VerifyingKey::<Sha384>::new(rsa_key(ark)?)
        .verify(&tbs.to_der().map_err(|_| INVALID)?, &signature)
        .map_err(|_| INVALID)?;
    check_crl_revocations(&crl, intermediate)?;
    Ok(next)
}

/// Check entries only after authenticating a complete direct issuer CRL. This
/// separate decision never makes a modified or unsigned CRL authentic.
pub(crate) fn check_crl_revocations(
    crl: &CertificateList,
    intermediate: &X509Certificate,
) -> Result<(), VerifyError> {
    let tbs = &crl.tbs_cert_list;
    if tbs.issuer != intermediate.tbs_certificate.issuer {
        return Err(INVALID);
    }
    for revoked in tbs.revoked_certificates.as_deref().unwrap_or_default() {
        let mut seen = BTreeSet::new();
        for extension in revoked.crl_entry_extensions.as_deref().unwrap_or_default() {
            if extension.critical
                || !seen.insert(extension.extn_id)
                || extension.extn_id != oid("2.5.29.21")
            {
                return Err(INVALID);
            }
            // A reason cannot change issuer scope or rescue a revoked serial.
            let value = der::asn1::AnyRef::from_der(extension.extn_value.as_bytes())
                .map_err(|_| INVALID)?;
            if value.tag() != Tag::Enumerated
                || value.value().len() != 1
                || !matches!(value.value()[0], 0..=6 | 8..=10)
            {
                return Err(INVALID);
            }
        }
        // ARK revokes the ASK/ASVK that it issued, not a VEK issued by that
        // intermediate. AMD publishes no fictional per-leaf ASK/ASVK CRL here.
        if revoked.serial_number == intermediate.tbs_certificate.serial_number {
            return Err(INVALID);
        }
    }
    Ok(())
}

/// The processor product that the VEK certificate of `collateral` names, read
/// without authenticating the chain: a selection hint, as the report's CPUID is,
/// until the verifier authenticates both (technical section 22.4).
pub fn snp_collateral_product(collateral: &SnpCollateral) -> Option<SnpProduct> {
    certificate_product(&X509Certificate::from_der(&collateral.vek_der).ok()?).ok()
}

pub(crate) fn certificate_product(cert: &X509Certificate) -> Result<SnpProduct, VerifyError> {
    let name = Ia5StringRef::from_der(required_extension(cert, oid("1.3.6.1.4.1.3704.1.2"))?)
        .map_err(|_| INVALID)?;
    let product = match name.as_str().split_once('-') {
        Some((product, stepping))
            if !stepping.is_empty()
                && stepping.bytes().all(|byte| byte.is_ascii_alphanumeric()) =>
        {
            product
        }
        None => name.as_str(),
        _ => return Err(INVALID),
    };
    match product {
        "Milan" => Ok(SnpProduct::Milan),
        "Genoa" => Ok(SnpProduct::Genoa),
        "Turin" => Ok(SnpProduct::Turin),
        _ => Err(INVALID),
    }
}

pub(crate) fn check_certificate_report_binding(
    cert: &X509Certificate,
    report: &AttestationReport,
    product: SnpProduct,
    kind: SnpKeyType,
) -> Result<(), VerifyError> {
    let turin = product == SnpProduct::Turin;
    let struct_version = integer_extension(cert, oid("1.3.6.1.4.1.3704.1.1"))?;
    if struct_version != u8::from(turin)
        || integer_extension(cert, oid("1.3.6.1.4.1.3704.1.3.1"))? != report.reported_tcb.bootloader
        || integer_extension(cert, oid("1.3.6.1.4.1.3704.1.3.2"))? != report.reported_tcb.tee
        || integer_extension(cert, oid("1.3.6.1.4.1.3704.1.3.3"))? != report.reported_tcb.snp
        || integer_extension(cert, oid("1.3.6.1.4.1.3704.1.3.8"))? != report.reported_tcb.microcode
    {
        return Err(INVALID);
    }
    for id in [
        oid("1.3.6.1.4.1.3704.1.3.5"),
        oid("1.3.6.1.4.1.3704.1.3.6"),
        oid("1.3.6.1.4.1.3704.1.3.7"),
    ] {
        if integer_extension(cert, id)? != 0 {
            return Err(INVALID);
        }
    }
    if turin {
        if Some(integer_extension(cert, oid("1.3.6.1.4.1.3704.1.3.9"))?) != report.reported_tcb.fmc
            || extension(cert, oid("1.3.6.1.4.1.3704.1.3.4")).is_some()
        {
            return Err(INVALID);
        }
    } else if report.reported_tcb.fmc.is_some()
        || integer_extension(cert, oid("1.3.6.1.4.1.3704.1.3.4"))? != 0
        || extension(cert, oid("1.3.6.1.4.1.3704.1.3.9")).is_some()
    {
        return Err(INVALID);
    }
    match kind {
        SnpKeyType::Vcek => {
            // AMD 57230 rev1.05 specifies raw HWID octets:64 for Family19h,
            // 8 for Turin. The report retains a64-byte slot with Turin padding.
            let hwid = required_extension(cert, HWID)?;
            let length = if turin { 8 } else { 64 };
            let masked = report.chip_id.iter().all(|&byte| byte == 0);
            if hwid.len() != length
                || (!masked && hwid != &report.chip_id[..length])
                || (turin && report.chip_id[8..].iter().any(|&byte| byte != 0))
                || extension(cert, CSP_ID).is_some()
            {
                return Err(INVALID);
            }
            // MaskChipId hides this repeated identity without disabling the
            // signature. Keep the authenticated zero report field: provider A
            // permits it, while common provider-B policy requires a concrete ID.
        }
        SnpKeyType::Vlek => {
            if certificate_csp_id(cert)?.is_empty() || extension(cert, HWID).is_some() {
                return Err(INVALID);
            }
            // CSP_ID identifies a CSP, not concrete provider-B hardware. The
            // common verifier separately requires an approved nonzero CHIP_ID.
        }
    }
    Ok(())
}

/// The `CSP_ID` extension of a VLEK (AMD 57230), as the IA5String it carries.
fn certificate_csp_id(cert: &X509Certificate) -> Result<String, VerifyError> {
    let csp = Ia5StringRef::from_der(required_extension(cert, CSP_ID)?).map_err(|_| INVALID)?;
    Ok(csp.as_str().to_owned())
}

fn integer_extension(cert: &X509Certificate, id: ObjectIdentifier) -> Result<u8, VerifyError> {
    u8::from_der(required_extension(cert, id)?).map_err(|_| INVALID)
}

fn required_extension(cert: &X509Certificate, id: ObjectIdentifier) -> Result<&[u8], VerifyError> {
    let extension = extension(cert, id).ok_or(INVALID)?;
    if extension.critical {
        return Err(INVALID);
    }
    Ok(extension.extn_value.as_bytes())
}

fn extension(cert: &X509Certificate, id: ObjectIdentifier) -> Option<&Extension> {
    cert.tbs_certificate
        .extensions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find(|ext| ext.extn_id == id)
}

fn subject_attribute(name: &Name, id: ObjectIdentifier) -> Result<&str, VerifyError> {
    let mut values = name
        .0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .filter(|attribute| attribute.oid == id);
    let value = &values.next().ok_or(INVALID)?.value;
    if values.next().is_some() || !matches!(value.tag(), Tag::Utf8String | Tag::PrintableString) {
        return Err(INVALID);
    }
    std::str::from_utf8(value.value()).map_err(|_| INVALID)
}

/// Verify the exact report bytes with an already authenticated endorsement key.
///
/// Full admission must establish the certificate chain and its authority before
/// calling this function, then enforce policy and the miner/launch bindings.
pub(crate) fn verify_report_signature(
    raw: &[u8],
    vek: &Certificate,
) -> Result<AttestationReport, VerifyError> {
    let invalid = VerifyError::InvalidSnpEvidence;
    // The caller supplies the chain-verified VEK. Its signed product extension
    // provides the generation context absent from a masked V2 report.
    let certificate: X509Certificate = vek.clone().into();
    let generation = match certificate_product(&certificate)? {
        SnpProduct::Milan => Generation::Milan,
        SnpProduct::Genoa => Generation::Genoa,
        SnpProduct::Turin => Generation::Turin,
    };
    let report =
        AttestationReport::from_bytes_with_generation(raw, generation).map_err(|_| invalid)?;

    // Appendix B: only ECDSA P-384/SHA-384 is implemented. Reserved policy,
    // key-info and platform bits must not be authenticated as meaningful flags.
    let policy_bits = u64::from(report.policy);
    let key_bits = u32::from(report.key_info);
    let platform_mask = match report.version {
        2 => 0x1f,
        3 | 4 => 0x7f,
        5 => 0xff,
        _ => return Err(invalid),
    };
    if report.sig_algo != 1
        || policy_bits & (1 << 17) == 0
        || policy_bits >> 26 != 0
        || key_bits >> 5 != 0
        || u64::from(report.plat_info) & !platform_mask != 0
    {
        return Err(invalid);
    }

    // sev verifies a re-encoded report. Its TCB decoder ignores internal
    // reserved bytes, so parsing alone does not preserve the signed input.
    // Re-encoding also exposes ignored reserved signature storage.
    let encoded = report.to_bytes().map_err(|_| invalid)?;
    if encoded.as_slice() != raw {
        return Err(invalid);
    }

    // The firmware stores each P-384 scalar in a 72-byte little-endian slot;
    // sev's P-384 conversion reads only the low 48 bytes of each slot.
    if report.signature.r()[48..].iter().any(|&byte| byte != 0)
        || report.signature.s()[48..].iter().any(|&byte| byte != 0)
    {
        return Err(invalid);
    }

    // Match sev 8's Certificate/report Verifiable implementation: SEC1 VEK,
    // SHA-384 of the re-encoded report prefix, and the low 48 bytes of each
    // little-endian scalar. p384 0.14 verifies with a joint multiplication.
    let mut r = [0u8; 48];
    let mut s = [0u8; 48];
    r.copy_from_slice(&report.signature.r()[..48]);
    s.copy_from_slice(&report.signature.s()[..48]);
    r.reverse();
    s.reverse();
    let signature = Signature::from_scalars(r, s).map_err(|_| invalid)?;
    let key = VerifyingKey::from_sec1_bytes(vek.public_key_sec1()).map_err(|_| invalid)?;
    key.verify_prehash(&Sha384::digest(&encoded[..0x2a0]), &signature)
        .map_err(|_| invalid)?;
    Ok(report)
}

#[cfg(test)]
#[path = "tests/snp_signature_equivalence.rs"]
mod signature_equivalence;

#[cfg(test)]
#[path = "tests/snp_ark_pin.rs"]
mod ark_pin;
