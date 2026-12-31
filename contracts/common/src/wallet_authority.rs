//! Read current authority through the runtime-authenticated canonical Wallet event ring.
use crate::{addr, avm, Result};
use alloc::collections::BTreeSet;
use avm_contract_sdk::{
    decode_event_fields, EventField, EventValue, InternalEventReadRequest, MessageInput,
};
use tee_market_api::{
    k1, status,
    wallet_account::{WalletAuthorityProof, OPERATIONAL_KEY_EVENT, OPERATIONAL_KEY_EVENT_CLASS},
    Hash, Shared,
};

pub fn request(shared: &Shared, wallet_id: &Hash) -> InternalEventReadRequest {
    InternalEventReadRequest {
        source: avm(k1::wallet(shared, wallet_id)),
        event_class: OPERATIONAL_KEY_EVENT_CLASS,
    }
}

pub fn current(
    input: &MessageInput<'_>,
    shared: &Shared,
    wallet_id: &Hash,
    generation: u64,
) -> Result<WalletAuthorityProof> {
    let source = k1::wallet(shared, wallet_id);
    let reads = input
        .internal_event_reads()
        .map_err(|_| status::MALFORMED)?;
    let mut matching = reads
        .into_iter()
        .filter(|(r, _)| r.source == avm(source) && r.event_class == OPERATIONAL_KEY_EVENT_CLASS);
    let (_, events) = matching.next().ok_or(status::NOT_READY)?;
    if matching.next().is_some() {
        return Err(status::MALFORMED);
    }
    let mut latest: Option<WalletAuthorityProof> = None;
    let mut seen = BTreeSet::new();
    for e in events {
        if e.event_class != OPERATIONAL_KEY_EVENT_CLASS
            || e.event_name != OPERATIONAL_KEY_EVENT
            || e.topics != [source.0.as_slice()]
            || e.time > input.context.block_time
        {
            return Err(status::MALFORMED);
        }
        let fields = decode_event_fields(e.fields_binary).map_err(|_| status::MALFORMED)?;
        let [EventField {
            name: n,
            value: EventValue::Data(nonce),
        }, EventField {
            name: g,
            value: EventValue::U64(gen),
        }, EventField {
            name: m,
            value: EventValue::U64(migrate),
        }, EventField {
            name: k,
            value: EventValue::Data(key),
        }, EventField {
            name: o,
            value: EventValue::Address(owner),
        }, EventField {
            name: v,
            value: EventValue::U64(version),
        }, EventField {
            name: i,
            value: EventValue::Data(id),
        }] = fields.as_slice()
        else {
            return Err(status::MALFORMED);
        };
        if n != "deployment_nonce"
            || g != "generation"
            || m != "migrate_boosts"
            || k != "operational_key"
            || o != "owner"
            || v != "version"
            || i != "wallet_id"
            || *version != 1
            || *migrate > 1
        {
            return Err(status::MALFORMED);
        }
        let proof = WalletAuthorityProof {
            wallet_id: id.as_slice().try_into().map_err(|_| status::MALFORMED)?,
            owner: addr(*owner),
            deployment_nonce: nonce.as_slice().try_into().map_err(|_| status::MALFORMED)?,
            migrate_boosts: *migrate == 1,
            operational_key: key.as_slice().try_into().map_err(|_| status::MALFORMED)?,
            generation: *gen,
        };
        if proof.wallet_id != *wallet_id
            || proof.canonical_wallet(shared) != Some(source)
            || (*gen == 0 && proof.operational_key != [0; 32])
        {
            return Err(status::MALFORMED);
        }
        // Ring transport may return newest first; select greatest unique generation.
        if !seen.insert(proof.generation) {
            return Err(status::MALFORMED);
        }
        if latest.is_none_or(|p| p.generation < proof.generation) {
            latest = Some(proof);
        }
    }
    latest
        .filter(|p| p.generation == generation && generation != 0 && p.operational_key != [0; 32])
        .ok_or(status::NOT_READY)
}
