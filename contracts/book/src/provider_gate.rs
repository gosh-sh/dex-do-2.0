//! Fresh-only targeted provider admission event gate. Default Book retains
//! the legacy Root list protocol. No global-list replica is used here.
use avm_contract_sdk::{decode_event_fields, EventField, EventValue, MessageInput};
use tee_market_api::{k1, Hash, Shared};

/// Current admission status at this authenticated receiver's native event
/// read. A stable status never expires. Any malformed/gapped/missing ring
/// is insufficient, not a commerce error or fallback to the old list.
#[cfg(feature = "provider-eligibility-prototype")]
pub(super) fn latest_admitted(
    input: &MessageInput<'_>,
    shared: &Shared,
    provider: &Hash,
) -> Option<bool> {
    use tee_market_api::{
        provider_admission::PROVIDER_ELIGIBILITY_PACKAGE,
        provider_admission::{
            Admission, AdmissionHistory, ObservedAdmission, EVENT_CLASS, EVENT_NAME, FIELD_NAME,
            MAX_EVENTS,
        },
        Decode,
    };
    let authority = k1::provider_eligibility(
        &k1::mining_root(shared),
        &PROVIDER_ELIGIBILITY_PACKAGE,
        provider,
    );
    let (_, events) = input
        .internal_event_reads()
        .ok()?
        .into_iter()
        .find(|(read, _)| {
            read.source == common::avm(authority) && read.event_class == EVENT_CLASS
        })?;
    if events.is_empty() || events.len() > MAX_EVENTS {
        return None;
    }
    let mut observed = alloc::vec::Vec::with_capacity(events.len());
    for event in events {
        if event.event_class != EVENT_CLASS
            || event.event_name != EVENT_NAME
            || event.topics != [authority.0.as_slice()]
        {
            return None;
        }
        let fields = decode_event_fields(event.fields_binary).ok()?;
        let [EventField {
            name,
            value: EventValue::Data(bytes),
        }] = fields.as_slice()
        else {
            return None;
        };
        if name != FIELD_NAME {
            return None;
        }
        observed.push(ObservedAdmission {
            admission: Admission::from_bytes(bytes).ok()?,
            time: event.time,
        });
    }
    AdmissionHistory::new(*provider, &observed, u64::from(input.context.block_time))
        .ok()
        .map(|history| history.latest_admitted())
}
