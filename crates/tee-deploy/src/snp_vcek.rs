//! Fixed-origin, untrusted VCEK delivery for one SNP certification attempt.

use crate::Error;
use futures_util::StreamExt;
use serde::{de::IgnoredAny, Deserialize};
use sev::{
    certs::snp::Certificate, firmware::guest::AttestationReport, parser::ByteParser, Generation,
};
use sha2::{Digest, Sha256};
use std::io::Cursor;
use tee_miner_provider_api::{Origins, Profile, Request};
use tee_miner_verifier::{
    snp_collateral_product, snp_host_refused, snp_report_product, snp_row_applies, Collateral,
    EvidenceEnvelope, SnpCollateral, SnpKeyType, SnpProduct, VerificationPolicy,
    MAX_ATTESTATION_BYTES, MAX_CERT_BYTES,
};
use tokio::time::Instant;

pub(super) struct SnpVcekResolver {
    net: Origins,
}

/// The unique VCEK product of the packaged SNP policy rows that pin the ARK of
/// `supplied`.
pub(super) fn lookup_product(
    supplied: &SnpCollateral,
    policy: &VerificationPolicy,
) -> Option<SnpProduct> {
    let ark_hash: [u8; 32] = Sha256::digest(&supplied.ark_der).into();
    let mut rows = policy
        .snp
        .platforms
        .iter()
        .filter(|row| row.key_type == SnpKeyType::Vcek && row.ark_sha256 == ark_hash);
    let product = rows.next()?.product;
    rows.all(|row| row.product == product).then_some(product)
}

/// Proposed technical section 22.4: the supplied collateral of a UKI SNP
/// report of version 3 or later is the packaged collateral of the report's
/// product (`snp_report_product`), the first whose VCEK certificate names that
/// product (`snp_collateral_product`); such a report without a product, or
/// whose product has no packaged collateral, has none. A report of version 2,
/// which carries no CPUID, names no product: it has the packaged collateral
/// only when that of a single product is packaged, and otherwise none. Other
/// evidence, the dstack form included, gets the first packaged collateral.
pub(super) fn supplied_collateral<'a>(
    evidence: &EvidenceEnvelope,
    packaged: &'a [Collateral],
) -> Option<&'a Collateral> {
    let Some(raw) = snp_report(evidence) else {
        return packaged.first();
    };
    let report = AttestationReport::from_bytes(&raw).ok()?;
    if report.version < 3 {
        return match packaged {
            [only] => Some(only),
            _ => None,
        };
    }
    let product = snp_report_product(&report)?;
    packaged.iter().find(|collateral| match collateral {
        Collateral::Snp(collateral) => snp_collateral_product(collateral) == Some(product),
        _ => false,
    })
}

pub(super) fn kds_profile() -> Profile {
    Profile {
        id: "amd-kds".to_owned(),
        origins: [("kds".to_owned(), "https://kdsintf.amd.com".to_owned())].into(),
        params: serde_json::json!({}),
        region: None,
        data_policy: None,
        request_overrides: None,
    }
}

impl SnpVcekResolver {
    pub(super) fn new(net: Origins) -> Self {
        Self { net }
    }

    pub(super) async fn resolve(
        &self,
        evidence: &EvidenceEnvelope,
        supplied: &SnpCollateral,
        policy: &VerificationPolicy,
        certification_deadline: Instant,
        #[cfg(any(test, feature = "test-certificates"))] diagnostic: Option<
            crate::diagnostics::Diagnostics,
        >,
        #[cfg(any(test, feature = "test-certificates"))] nonce: [u8; 32],
    ) -> Result<SnpCollateral, Error> {
        let now = Instant::now();
        if now >= certification_deadline {
            return Err(Error::provider());
        }
        // T §22.4: the lookup has no time of its own; the readiness round that
        // issued its challenge bounds it.
        let deadline = certification_deadline;
        let path = Self::lookup_path(evidence, supplied, policy).inspect_err(|_| {
            #[cfg(any(test, feature = "test-certificates"))]
            if let Some(sink) = &diagnostic {
                sink.record("resolver_local_refused", nonce, serde_json::json!({}));
            }
        })?;
        #[cfg(any(test, feature = "test-certificates"))]
        if let Some(sink) = &diagnostic {
            sink.record("resolver_get", nonce, serde_json::json!({"path":path}));
        }
        let vek_der = tokio::time::timeout_at(deadline, async {
            let (head, mut stream) = self
                .net
                .send_stream(Request {
                    origin: "kds".to_owned(),
                    subdomain: None,
                    method: http::Method::GET,
                    path,
                    headers: Vec::new(),
                    body: Vec::new(),
                })
                .await
                .map_err(|_| Error::provider())?;
            #[cfg(any(test, feature = "test-certificates"))]
            if let Some(sink) = &diagnostic {
                sink.record(
                    "resolver_status",
                    nonce,
                    serde_json::json!({"status":head.status}),
                );
            }
            if head.status != 200 {
                return Err(Error::provider());
            }
            let mut body = Vec::new();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|_| Error::provider())?;
                if chunk.len() > MAX_CERT_BYTES - body.len() {
                    return Err(Error::provider());
                }
                body.extend_from_slice(&chunk);
            }
            if body.is_empty() {
                return Err(Error::provider());
            }
            let certificate = Certificate::from_der(&body).map_err(|_| Error::provider())?;
            if certificate.to_der().map_err(|_| Error::provider())? != body {
                return Err(Error::provider());
            }
            Ok(body)
        })
        .await;
        #[cfg(any(test, feature = "test-certificates"))]
        if let Some(sink) = &diagnostic {
            let result = match &vek_der {
                Err(_) => "timeout",
                Ok(Err(_)) => "failed",
                Ok(Ok(_)) => "ok",
            };
            sink.record("resolver_result", nonce, serde_json::json!({"result":result,
                "vcek_der":vek_der.as_ref().ok().and_then(|result| result.as_ref().ok()).map(hex::encode)}));
        }
        let vek_der = vek_der.map_err(|_| Error::provider())??;
        let mut collateral = supplied.clone();
        collateral.vek_der = vek_der;
        Ok(collateral)
    }

    /// Proposed technical section 22.4: the report's product, which the pinned
    /// `sev` identifies from its CPUID, must be the unique VCEK product of the
    /// packaged rows that pin the ARK of its supplied collateral.
    fn lookup_path(
        evidence: &EvidenceEnvelope,
        supplied: &SnpCollateral,
        policy: &VerificationPolicy,
    ) -> Result<String, Error> {
        let report = snp_report(evidence).ok_or_else(Error::provider)?;
        // This decode supplies lookup hints only. The ordinary verifier must
        // authenticate the report and all collateral after the one GET.
        let report = AttestationReport::from_bytes(&report).map_err(|_| Error::provider())?;
        let (product, hwid_length) = match snp_report_product(&report)
            .filter(|&product| lookup_product(supplied, policy) == Some(product))
            .ok_or_else(Error::provider)?
        {
            SnpProduct::Milan => ("Milan", 64),
            SnpProduct::Genoa => ("Genoa", 64),
            SnpProduct::Turin => ("Turin", 8),
        };
        // Only the upper end of the version bound can fail here: a report that
        // names a product has version 3 or later, and the pinned `sev` decodes
        // a version above 5 with the layout of version 5.
        if !(2..=5).contains(&report.version)
            || report.key_info.signing_key() != 0
            || report.key_info.mask_chip_key()
            || report.chip_id.iter().all(|&byte| byte == 0)
            || (hwid_length == 8 && report.chip_id[8..].iter().any(|&byte| byte != 0))
        {
            return Err(Error::provider());
        }
        let tcb = report.reported_tcb;
        let mut path = format!(
            "/vcek/v1/{product}/{}?blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
            hex::encode(&report.chip_id[..hwid_length]),
            tcb.bootloader,
            tcb.tee,
            tcb.snp,
            tcb.microcode,
        );
        if hwid_length == 8 {
            let fmc = tcb.fmc.ok_or_else(Error::provider)?;
            path.push_str(&format!("&fmcSPL={fmc}"));
        }
        Ok(path)
    }
}

/// The raw SNP report of the UKI evidence form, undecoded and unauthenticated.
fn snp_report(evidence: &EvidenceEnvelope) -> Option<Vec<u8>> {
    if evidence.v != 1 || evidence.attestation.len() > MAX_ATTESTATION_BYTES {
        return None;
    }
    let mut cursor = Cursor::new(&evidence.attestation);
    let mut decoder = rmp_serde::Deserializer::new(&mut cursor);
    decoder.set_max_depth(128);
    let document = LookupEvidence::deserialize(&mut decoder).ok()?;
    drop(decoder);
    if document.version != 1 || cursor.position() != evidence.attestation.len() as u64 {
        return None;
    }
    let LookupPlatform::Snp { report, .. } = document.platform;
    Some(report)
}

/// The returned report, decoded but unauthenticated.
fn host_report(evidence: &EvidenceEnvelope) -> Option<AttestationReport> {
    AttestationReport::from_bytes(&snp_report(evidence)?).ok()
}

/// Proposed technical section 22.2, wrong host, before the VCEK lookup: some
/// packaged SNP row has the root of one of `collateral`, the report's supplied
/// collateral or, for a report without one, every packaged collateral (section
/// 22.4), and none of those rows both applies to the returned report
/// (`snp_row_applies`) and, for a report of version 2, allows its version: a
/// report whose CPUID names a product without a row, for example, or a
/// processor that the pinned `sev` cannot identify, which also leaves a report
/// of version 3 or later undecoded. Without a row of such a root the
/// packaging, not the host, is at fault: no wrong host.
pub(super) fn unadmitted_host(
    evidence: &EvidenceEnvelope,
    policy: &VerificationPolicy,
    collateral: &[Collateral],
) -> bool {
    let Some(raw) = snp_report(evidence) else {
        return false;
    };
    let roots: Vec<[u8; 32]> = collateral
        .iter()
        .filter_map(|collateral| match collateral {
            Collateral::Snp(collateral) => Some(Sha256::digest(&collateral.ark_der).into()),
            _ => None,
        })
        .collect();
    let mut rows = policy
        .snp
        .platforms
        .iter()
        .filter(|row| roots.contains(&row.ark_sha256))
        .peekable();
    if rows.peek().is_none() {
        return false;
    }
    match AttestationReport::from_bytes(&raw) {
        // A report of version 2 gets no lookup, so its version, which the host
        // firmware sets, is judged here.
        Ok(report) => !rows.any(|row| {
            snp_row_applies(&report, row)
                && (report.version >= 3 || row.allowed_report_versions.contains(&report.version))
        }),
        Err(_) => {
            raw.len() == 1184
                && u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) >= 3
                && Generation::identify_cpu(raw[0x188], raw[0x189]).is_err()
        }
    }
}

/// Proposed technical section 22.2, wrong host, after the verifier refused the
/// report with `PolicyRejected` at `now_seconds` under `collateral`: the rows
/// with the root of `collateral` (which the VCEK lookup keeps) refuse the host's
/// own state (`snp_host_refused`, which selects the rows that apply).
pub(super) fn refused_host(
    evidence: &EvidenceEnvelope,
    policy: &VerificationPolicy,
    collateral: &Collateral,
    now_seconds: u64,
) -> bool {
    let Collateral::Snp(collateral) = collateral else {
        return false;
    };
    let ark_sha256: [u8; 32] = Sha256::digest(&collateral.ark_der).into();
    host_report(evidence).is_some_and(|report| {
        snp_host_refused(
            &report,
            policy
                .snp
                .platforms
                .iter()
                .filter(|row| row.ark_sha256 == ark_sha256),
            &policy.tcb,
            now_seconds,
        )
    })
}

// The full verifier has already decoded this carrier before returning
// InvalidSnpEvidence. This smaller projection only admits the UKI lookup form.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LookupEvidence {
    version: u64,
    platform: LookupPlatform,
    #[serde(rename = "stack")]
    _stack: LookupStack,
}

#[derive(Deserialize)]
#[serde(tag = "kind", content = "data", deny_unknown_fields)]
enum LookupPlatform {
    #[serde(rename = "sev-snp")]
    Snp {
        report: Vec<u8>,
        #[serde(rename = "cert_chain")]
        _cert_chain: IgnoredAny,
        #[serde(rename = "mr_config")]
        _mr_config: IgnoredAny,
    },
}

#[derive(Deserialize)]
#[serde(tag = "kind", content = "data", deny_unknown_fields)]
enum LookupStack {
    #[serde(rename = "uki")]
    Uki {
        #[serde(rename = "report_data")]
        _report_data: IgnoredAny,
    },
}
