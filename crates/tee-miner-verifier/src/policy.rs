use crate::{
    bounds::{advisory_bounds, tcb_policy_bounds},
    GovernedTcbStatus, TcbPolicy, VerifyError,
};

pub(crate) fn check_tcb(
    status: &str,
    advisory_ids: &[String],
    policy: &TcbPolicy,
    now_seconds: u64,
) -> Result<(), VerifyError> {
    advisory_bounds(advisory_ids)?;
    tcb_policy_bounds(policy)?;
    if status == "UpToDate" {
        return Ok(());
    }
    let status = match status {
        "SWHardeningNeeded" => GovernedTcbStatus::SWHardeningNeeded,
        "ConfigurationNeeded" => GovernedTcbStatus::ConfigurationNeeded,
        "ConfigurationAndSWHardeningNeeded" => GovernedTcbStatus::ConfigurationAndSWHardeningNeeded,
        "OutOfDate" => GovernedTcbStatus::OutOfDate,
        "OutOfDateConfigurationNeeded" => GovernedTcbStatus::OutOfDateConfigurationNeeded,
        _ => return Err(VerifyError::PolicyRejected),
    };
    // Hardening and configuration exceptions, alone or combined, need advisories.
    if advisory_ids.is_empty() && status != GovernedTcbStatus::OutOfDate {
        return Err(VerifyError::PolicyRejected);
    }
    let mut matching = policy.rules.iter().filter(|rule| rule.status == status);
    let rule = matching.next().ok_or(VerifyError::PolicyRejected)?;
    if matching.next().is_some() {
        return Err(VerifyError::PolicyRejected);
    }
    if matches!(
        status,
        GovernedTcbStatus::OutOfDate | GovernedTcbStatus::OutOfDateConfigurationNeeded
    ) && rule.valid_until_seconds.is_none()
    {
        return Err(VerifyError::PolicyRejected);
    }
    if rule
        .valid_until_seconds
        .is_some_and(|deadline| now_seconds >= deadline)
    {
        return Err(VerifyError::PolicyRejected);
    }
    if !advisory_ids
        .iter()
        .all(|advisory| rule.allowed_advisory_ids.contains(advisory))
    {
        return Err(VerifyError::PolicyRejected);
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/policy_checks.rs"]
mod checks;
