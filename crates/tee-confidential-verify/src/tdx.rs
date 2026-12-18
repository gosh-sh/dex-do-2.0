// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use crate::{check_evidence, Reject};
use dcap_qvl::{quote::Quote, verify::QuoteVerifier, QuoteCollateralV3, QuotePolicy, TcbStatus};
use parity_scale_codec::{Decode, Encode};
use serde::Deserialize;
use std::panic::catch_unwind;

/// Decode the pinned provider wire format into the vendored DCAP backend's
/// typed collateral. Signed JSON strings are passed through byte for byte.
pub fn parse_dcap_collateral(raw: &[u8]) -> Result<QuoteCollateralV3, Reject> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Wire {
        pck_crl_issuer_chain: String,
        root_ca_crl: String,
        pck_crl: String,
        tcb_info_issuer_chain: String,
        tcb_info: String,
        tcb_info_signature: String,
        qe_identity_issuer_chain: String,
        qe_identity: String,
        qe_identity_signature: String,
        pck_certificate_chain: Option<String>,
    }

    fn der_bytes(value: &str) -> Result<Vec<u8>, Reject> {
        if !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Reject::Malformed);
        }
        hex::decode(value).map_err(|_| Reject::Malformed)
    }

    check_evidence(raw)?;
    let wire: Wire = serde_json::from_slice(raw).map_err(|_| Reject::Malformed)?;
    Ok(QuoteCollateralV3 {
        pck_crl_issuer_chain: wire.pck_crl_issuer_chain,
        root_ca_crl: der_bytes(&wire.root_ca_crl)?,
        pck_crl: der_bytes(&wire.pck_crl)?,
        tcb_info_issuer_chain: wire.tcb_info_issuer_chain,
        tcb_info: wire.tcb_info,
        tcb_info_signature: der_bytes(&wire.tcb_info_signature)?,
        qe_identity_issuer_chain: wire.qe_identity_issuer_chain,
        qe_identity: wire.qe_identity,
        qe_identity_signature: der_bytes(&wire.qe_identity_signature)?,
        pck_certificate_chain: wire.pck_certificate_chain,
    })
}

/// PCK certificate features permitted by the measured profile. All are
/// forbidden by default, independently of the signed quote's workload.
#[derive(Clone, Copy, Default)]
pub struct TdxPlatformFeatures {
    pub dynamic_platform: bool,
    pub cached_keys: bool,
    pub smt: bool,
}

/// Exact quote measurements and manufacturer trust selected by the profile.
pub struct TdxPolicy<'a> {
    pub collateral: &'a QuoteCollateralV3,
    pub root_der: &'a [u8],
    pub mr_td: &'a [u8; 48],
    pub mr_config_id: &'a [u8; 48],
    pub rtmrs: &'a [[u8; 48]; 4],
    pub allowed_platform_features: TdxPlatformFeatures,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TdxFacts {
    pub(crate) mr_td: [u8; 48],
    pub(crate) mr_config_id: [u8; 48],
    pub(crate) rtmrs: [[u8; 48]; 4],
    pub(crate) report_data: [u8; 64],
}

impl TdxPolicy<'_> {
    pub(crate) fn appraise(&self, quote: &[u8], now_seconds: u64) -> Result<TdxFacts, Reject> {
        let facts = verify(
            quote,
            self.collateral,
            self.root_der,
            now_seconds,
            self.allowed_platform_features,
        )?;
        if facts.mr_td != *self.mr_td
            || facts.mr_config_id != *self.mr_config_id
            || facts.rtmrs != *self.rtmrs
        {
            return Err(Reject::Measurement);
        }
        Ok(facts)
    }
}

/// DCAP 0.7.0 checks the exact quote, collateral signatures and time.
/// Keep the upstream extra QE, platform and TD-attribute checks.
pub(crate) fn verify(
    quote: &[u8],
    collateral: &QuoteCollateralV3,
    root_der: &[u8],
    now_seconds: u64,
    allowed: TdxPlatformFeatures,
) -> Result<TdxFacts, Reject> {
    if root_der.is_empty() {
        return Err(Reject::UnknownRoot);
    }
    if quote.len() > tee_miner_verifier::MAX_QUOTE_BYTES {
        return Err(Reject::TooLarge);
    }
    let mut frame = quote;
    let parsed = Quote::decode(&mut frame).map_err(|_| Reject::Malformed)?;
    if !frame.is_empty() || parsed.encode() != quote {
        return Err(Reject::Malformed);
    }
    let authenticated = catch_unwind(|| {
        QuoteVerifier::new(root_der.to_vec()).verify_with_policy(
            quote,
            collateral,
            now_seconds,
            &QuotePolicy::strict(now_seconds)
                .allow_dynamic_platform(allowed.dynamic_platform)
                .allow_cached_keys(allowed.cached_keys)
                .allow_smt(allowed.smt),
        )
    })
    .map_err(|_| Reject::Backend)?
    .map_err(|_| Reject::Backend)?;
    if now_seconds >= authenticated.earliest_expiration_date
        || !authenticated.tcb.advisory_ids.is_empty()
        || authenticated.tcb.status != TcbStatus::UpToDate
        || authenticated.platform.tcb_level.tcb_status != TcbStatus::UpToDate
        || authenticated.qe.tcb_level.tcb_status != TcbStatus::UpToDate
        || authenticated
            .platform
            .current_tcb_level
            .is_some_and(|level| level.tcb_status != TcbStatus::UpToDate)
    {
        return Err(Reject::Policy);
    }
    let report = authenticated.report.as_td10().ok_or(Reject::Schema)?;
    verify_td_features(&report.td_attributes, &report.xfam)?;
    Ok(TdxFacts {
        mr_td: report.mr_td,
        mr_config_id: report.mr_config_id,
        rtmrs: [report.rt_mr0, report.rt_mr1, report.rt_mr2, report.rt_mr3],
        report_data: report.report_data,
    })
}

pub(crate) fn verify_td_features(attributes: &[u8; 8], xfam: &[u8; 8]) -> Result<(), Reject> {
    let allowed_attributes = [0, 0, 0, 0x10, 0, 0, 0, 0];
    let allowed_xfam = [0xE7, 0x02, 0x06, 0, 0, 0, 0, 0];
    for (actual, allowed) in [(attributes, allowed_attributes), (xfam, allowed_xfam)] {
        if actual
            .iter()
            .zip(allowed)
            .any(|(actual, mask)| actual & !mask != 0)
        {
            return Err(Reject::Policy);
        }
    }
    Ok(())
}
