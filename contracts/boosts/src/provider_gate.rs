//! Opt-in local integration, not the final authority cutover. Paid work
//! requires complete positive native evidence at the report check. Idle
//! locally applies exact old wall-time clipping to complete original
//! provider witness and code-approval evidence; no Root idle send. No
//! later recovery, or arbitrary Wallet-body boolean, is authoritative.
use avm_contract_sdk::MessageInput;
use tee_market_api::{k1, provider_admission::PROVIDER_ELIGIBILITY_PACKAGE, Address, Hash};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Unknown {
    Missing,
    Invalid,
    Stale,
}

/// Exact current Root-governed code approval, from its native internal
/// snapshot. No code admission from an untrusted Wallet body. The idle
/// formula uses from_time, not the next-epoch paid-work cutoff.
pub(super) fn idle_code_approval(
    input: &MessageInput<'_>,
    root: Address,
    reads: &super::EventReads<'_>,
) -> Result<Option<tee_market_api::provider_code_approval::Approval>, Unknown> {
    use tee_market_api::{
        provider_code_approval::{Snapshot, EVENT_CLASS, EVENT_NAME},
        Decode,
    };
    let (_, events) = reads
        .iter()
        .find(|(read, _)| read.source == common::avm(root) && read.event_class == EVENT_CLASS)
        .ok_or(Unknown::Missing)?;
    let latest = events.last().ok_or(Unknown::Missing)?;
    if latest.event_class != EVENT_CLASS
        || latest.event_name != EVENT_NAME
        || latest.topics != [root.0.as_slice()]
    {
        return Err(Unknown::Invalid);
    }
    let bytes =
        super::single_event_field(latest.fields_binary, b"approvals", 7).ok_or(Unknown::Invalid)?;
    let approvals = Snapshot::from_bytes(bytes).map_err(|_| Unknown::Invalid)?;
    Ok(approvals.approval(&input.selected_code_id))
}

fn admission_error(err: tee_market_api::provider_admission::AdmissionError) -> Unknown {
    use tee_market_api::provider_admission::AdmissionError;
    match err {
        AdmissionError::InsufficientHistory => Unknown::Stale,
        _ => Unknown::Invalid,
    }
}

/// Native provider transition ring, not an expiring historical certificate.
/// Every actual transition is ordered and timestamped by the runtime. Latest
/// valid status remains in effect until a subsequent genuine transition.
pub(super) fn admission_history_from_reads(
    input: &MessageInput<'_>,
    root: Address,
    provider: &Hash,
    reads: &super::EventReads<'_>,
) -> Result<tee_market_api::provider_admission::AdmissionHistory, Unknown> {
    use tee_market_api::provider_admission::{
        Admission, AdmissionHistory, ObservedAdmission, EVENT_CLASS, EVENT_NAME, FIELD_NAME,
    };
    let authority = k1::provider_eligibility(&root, &PROVIDER_ELIGIBILITY_PACKAGE, provider);
    let (_, events) = reads
        .iter()
        .find(|(read, _)| read.source == common::avm(authority) && read.event_class == EVENT_CLASS)
        .ok_or(Unknown::Missing)?;
    if events.is_empty() {
        return Err(Unknown::Missing);
    }
    let mut observed = super::Vec::new();
    for event in events {
        if event.event_class != EVENT_CLASS
            || event.event_name != EVENT_NAME
            || event.topics != [authority.0.as_slice()]
        {
            return Err(Unknown::Invalid);
        }
        let bytes = super::single_event_field(event.fields_binary, FIELD_NAME.as_bytes(), 7)
            .ok_or(Unknown::Invalid)?;
        observed.push(ObservedAdmission {
            admission: <Admission as tee_market_api::Decode>::from_bytes(bytes)
                .map_err(|_| Unknown::Invalid)?,
            time: event.time,
        });
    }
    AdmissionHistory::new(*provider, &observed, u64::from(input.context.block_time))
        .map_err(admission_error)
}

/// Exact first positive interval, then caller applies the original global
/// Boosts watermark. Incomplete historical ring grants no reward; the current
/// status itself never expires merely because no governance change occurs.
pub(super) fn idle_clip(
    input: &MessageInput<'_>,
    root: Address,
    provider: &Hash,
    earned_from: u64,
    earned_to: u64,
    reads: &super::EventReads<'_>,
) -> Result<Option<tee_market_api::IdleCredit>, Unknown> {
    let Some(approval) = idle_code_approval(input, root, reads)? else {
        return Ok(None);
    };
    admission_history_from_reads(input, root, provider, reads)?
        .clip(earned_from, earned_to, approval.from_time)
        .map_err(admission_error)
}
