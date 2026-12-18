use crate::{
    bounds::{at_most, tcb_policy_bounds, tdx_collateral_bounds, tdx_policy_bounds},
    check_tcb, TcbPolicy, TdxPolicy, VerifyError, MAX_CACHE_BYTES, MAX_CERT_BYTES,
    MAX_CONFIG_BYTES, MAX_QUOTE_BYTES,
};
use dcap_qvl::{
    configs::RustCryptoConfig, verify::QuoteVerifier, Policy, QuoteClaims, QuoteCollateralV3,
    TcbStatus,
};

pub(crate) type PreparedTdxCollateral = dcap_qvl::verify::VerifiedCollateral;

pub(crate) fn prepare_collateral(
    raw_quote: &[u8],
    collateral: &QuoteCollateralV3,
    policy: &TdxPolicy,
    now_seconds: u64,
) -> Result<PreparedTdxCollateral, VerifyError> {
    at_most(raw_quote.len(), MAX_QUOTE_BYTES)?;
    tdx_collateral_bounds(collateral)?;
    tdx_policy_bounds(policy)?;
    QuoteVerifier::<RustCryptoConfig>::new_with_config(policy.root_ca_der.clone())
        .prepare_collateral(raw_quote, collateral, now_seconds)
        .map_err(|_| VerifyError::InvalidTdxEvidence)
}

pub(crate) fn encode_collateral_snapshot(
    prepared: &PreparedTdxCollateral,
) -> Result<Vec<u8>, VerifyError> {
    let snapshot = prepared.snapshot();
    let bytes = serde_json::to_vec(&snapshot).map_err(|_| VerifyError::MalformedInput)?;
    at_most(bytes.len(), MAX_CACHE_BYTES)?;
    snapshot_bounds(&serde_json::to_value(&snapshot).map_err(|_| VerifyError::MalformedInput)?)?;
    Ok(bytes)
}

pub(crate) fn restore_collateral_snapshot(
    authenticated_snapshot: &[u8],
    policy: &TdxPolicy,
    now_seconds: u64,
) -> Result<PreparedTdxCollateral, VerifyError> {
    at_most(authenticated_snapshot.len(), MAX_CACHE_BYTES)?;
    tdx_policy_bounds(policy)?;
    // Deserialize the original bytes so duplicate fields cannot disappear in
    // an intermediate JSON object. Origin is checked by the shared state/hash
    // boundary before this private restoration seam is reached.
    let snapshot: dcap_qvl::verify::CollateralSnapshot =
        serde_json::from_slice(authenticated_snapshot).map_err(|_| VerifyError::MalformedInput)?;
    let bounds =
        serde_json::from_slice(authenticated_snapshot).map_err(|_| VerifyError::MalformedInput)?;
    snapshot_bounds(&bounds)?;
    QuoteVerifier::<RustCryptoConfig>::new_with_config(policy.root_ca_der.clone())
        .restore_collateral_from_trusted_snapshot(snapshot, now_seconds)
        .map_err(|_| VerifyError::InvalidTdxEvidence)
}

fn snapshot_bounds(snapshot: &serde_json::Value) -> Result<(), VerifyError> {
    if snapshot["v"] != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    let leaf = snapshot["pck_leaf_der"]
        .as_str()
        .ok_or(VerifyError::MalformedInput)?;
    at_most(leaf.len() / 2, MAX_CERT_BYTES)?;
    for name in ["ppid", "pce_id"] {
        let bytes = snapshot["pck_identity"][name]
            .as_array()
            .ok_or(VerifyError::MalformedInput)?;
        at_most(bytes.len(), MAX_CERT_BYTES)?;
    }
    for name in ["tcb_info", "qe_identity"] {
        let encoded =
            serde_json::to_vec(&snapshot[name]).map_err(|_| VerifyError::MalformedInput)?;
        at_most(encoded.len(), MAX_CONFIG_BYTES)?;
    }
    Ok(())
}

pub(crate) fn verify_quote_cached(
    raw_quote: &[u8],
    prepared: &PreparedTdxCollateral,
    policy: &TdxPolicy,
    tcb_policy: &TcbPolicy,
    now_seconds: u64,
) -> Result<QuoteClaims, VerifyError> {
    at_most(raw_quote.len(), MAX_QUOTE_BYTES)?;
    tdx_policy_bounds(policy)?;
    tcb_policy_bounds(tcb_policy)?;
    let appraisal = Appraisal {
        policy,
        tcb_policy,
        now_seconds,
    };
    QuoteVerifier::<RustCryptoConfig>::new_with_config(policy.root_ca_der.clone())
        .verify_with_policy_cached(raw_quote, prepared, now_seconds, &appraisal)
        .map_err(|error| {
            error
                .downcast_ref::<VerifyError>()
                .copied()
                .unwrap_or(VerifyError::InvalidTdxEvidence)
        })
}

pub(crate) fn verify_quote(
    raw_quote: &[u8],
    collateral: &QuoteCollateralV3,
    policy: &TdxPolicy,
    tcb_policy: &TcbPolicy,
    now_seconds: u64,
) -> Result<QuoteClaims, VerifyError> {
    at_most(raw_quote.len(), MAX_QUOTE_BYTES)?;
    tdx_collateral_bounds(collateral)?;
    tdx_policy_bounds(policy)?;
    tcb_policy_bounds(tcb_policy)?;
    let appraisal = Appraisal {
        policy,
        tcb_policy,
        now_seconds,
    };
    QuoteVerifier::<RustCryptoConfig>::new_with_config(policy.root_ca_der.clone())
        .verify_with_policy(raw_quote, collateral, now_seconds, &appraisal)
        .map_err(|error| {
            error
                .downcast_ref::<VerifyError>()
                .copied()
                .unwrap_or(VerifyError::InvalidTdxEvidence)
        })
}

struct Appraisal<'a> {
    policy: &'a TdxPolicy,
    tcb_policy: &'a TcbPolicy,
    now_seconds: u64,
}
impl Policy for Appraisal<'_> {
    fn validate(&self, claims: &QuoteClaims) -> anyhow::Result<()> {
        check_claims(claims, self.policy, self.tcb_policy, self.now_seconds)
            .map_err(anyhow::Error::new)
    }
}

fn check_claims(
    claims: &QuoteClaims,
    policy: &TdxPolicy,
    tcb_policy: &TcbPolicy,
    now_seconds: u64,
) -> Result<(), VerifyError> {
    if claims.tee_type != 0x81 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    let report = claims
        .report
        .as_td10()
        .ok_or(VerifyError::UnsupportedEvidence)?;
    if u64::from_le_bytes(report.td_attributes) & 1 != 0
        || !policy.modules.iter().any(|module| {
            module.mr_seam == report.mr_seam && module.tee_tcb_svn == report.tee_tcb_svn
        })
        || !policy.xfam.contains(&u64::from_le_bytes(report.xfam))
        || !policy.mr_config_ids.contains(&report.mr_config_id)
        || !policy.mr_owners.contains(&report.mr_owner)
        || !policy.mr_owner_configs.contains(&report.mr_owner_config)
        // T 20.2 makes the minimum mandatory; the lower of the TCB Info and
        // QE Identity numbers must meet it.
        || policy.min_tcb_evaluation_data_number == 0
        || claims.tcb.eval_data_number < policy.min_tcb_evaluation_data_number
    {
        return Err(VerifyError::PolicyRejected);
    }
    check_tcb(
        status_name(claims.tcb.status),
        &claims.tcb.advisory_ids,
        tcb_policy,
        now_seconds,
    )
}

pub(crate) fn status_name(status: TcbStatus) -> &'static str {
    match status {
        TcbStatus::UpToDate => "UpToDate",
        TcbStatus::SWHardeningNeeded => "SWHardeningNeeded",
        TcbStatus::ConfigurationNeeded => "ConfigurationNeeded",
        TcbStatus::ConfigurationAndSWHardeningNeeded => "ConfigurationAndSWHardeningNeeded",
        TcbStatus::OutOfDate => "OutOfDate",
        TcbStatus::OutOfDateConfigurationNeeded => "OutOfDateConfigurationNeeded",
        TcbStatus::Revoked => "Revoked",
        TcbStatus::TDRelaunchAdvised => "TDRelaunchAdvised",
        TcbStatus::TDRelaunchAdvisedConfigurationNeeded => "TDRelaunchAdvisedConfigurationNeeded",
    }
}

#[cfg(test)]
#[path = "tests/tdx_snapshot_equivalence.rs"]
mod snapshot_equivalence;
