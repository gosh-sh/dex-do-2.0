//! V12 for module daughters: the signed daughter delivery and recheck (TDA2), the
//! signed daughter disposal (TDD1) and the historical relay of a refused daughter
//! notification. The contract keeps neither a journal nor per-order lineage.

use crate::{
    answer::{self, AnswerBody},
    nitro::{self, Registration},
    policy,
    state::State,
    wire::{self, Address, Relay},
    Effects, BAD_ANSWER, MALFORMED,
};
use avm_contract_sdk::{
    CallbackIntent, Caller, CanonicalMessage, EventValue, MessageInput, MessageOutput,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// A TDA2 or TDD1 answer, fresh or relayed (`deploy_answer`, V12).
pub fn answer(
    input: &MessageInput<'_>,
    state: &State,
    registration: &Registration,
    call: &wire::DeploymentAnswer,
) -> Result<Effects, u32> {
    let digest = Sha256::digest(&call.answer);
    let order_contract = state.order(registration.operator).bytes();
    let mut effects = Effects::default();
    if call.answer.get(..4) == Some(b"TDA2") {
        let (t, d) = answer::decode_daughter(&call.answer).map_err(|_| MALFORMED)?;
        match call.relay {
            None => {
                crate::authorize(input, state.wallet(t.module_pubkey))?;
                effects = nitro::attempt(input, registration, call, &t, false)?;
                if d.order_contract != order_contract {
                    return Err(BAD_ANSWER);
                }
                if d.mode == 1 {
                    effects.events = vec![crate::event(
                        input,
                        "deploy.daughter.rechecked",
                        vec![("answer_sha256", EventValue::Data(digest.to_vec()))],
                    )?];
                } else if matches!(t.body, AnswerBody::Success { .. }) {
                    let body = delivered(&t, &d, &digest, &registration.release_id, false)?;
                    notify(&mut effects, state.code_store(), DELIVERED, &body)?;
                }
            }
            Some((key, relay @ (Relay::Certify | Relay::Record))) => {
                crate::authorize(input, state.wallet(key))?;
                if d.mode != 0 || !matches!(t.body, AnswerBody::Success { .. }) {
                    return Err(MALFORMED);
                }
                relayed(input, state, registration, call, &t.module_pubkey, &digest)?;
                if d.order_contract != order_contract {
                    return Err(BAD_ANSWER);
                }
                let record = relay == Relay::Record;
                let body = delivered(&t, &d, &digest, &registration.release_id, record)?;
                notify(&mut effects, state.code_store(), DELIVERED, &body)?;
            }
            Some((_, Relay::Dispose)) => return Err(MALFORMED),
        }
        return Ok(effects);
    }
    let t = answer::decode_disposal(&call.answer).map_err(|_| MALFORMED)?;
    match call.relay {
        None => {
            crate::authorize(input, state.wallet(t.module_pubkey))?;
            let current = policy::nitro_epoch(input.context.block_time.into())?;
            if registration.nitro_epoch != current.to_le_bytes()
                || registration.release_id != t.module_release_id
                || t.order_contract != order_contract
                || call.signature == [0; 64]
            {
                return Err(BAD_ANSWER);
            }
            nitro::verify_signature(&t.module_pubkey, &digest, &call.signature)
                .map_err(|_| BAD_ANSWER)?;
            effects.events.push(crate::event(
                input,
                "deploy.delete.result",
                vec![
                    ("answer_sha256", EventValue::Data(digest.to_vec())),
                    ("outcome", EventValue::U64(t.outcome.into())),
                ],
            )?);
        }
        Some((key, Relay::Dispose)) => {
            crate::authorize(input, state.wallet(key))?;
            if t.outcome == 1 {
                return Err(MALFORMED);
            }
            relayed(input, state, registration, call, &t.module_pubkey, &digest)?;
            if t.order_contract != order_contract {
                return Err(BAD_ANSWER);
            }
        }
        Some(_) => return Err(MALFORMED),
    }
    // Outcome 1 leaves cleanup outstanding and notifies nobody.
    if t.outcome != 1 {
        let body = json!({
            "order": t.order,
            "wallet": hex::encode(t.ordering_wallet),
            "provider": t.provider,
            "release_id": hex::encode(t.daughter_release_id),
            "delivery_answer_sha256": hex::encode(t.delivery_answer_sha256),
            "machine_id_sha256": hex::encode(t.machine_id_sha256),
            "image_id_sha256": hex::encode(t.image_id_sha256),
            "answer_sha256": hex::encode(digest),
            "outcome": t.outcome,
            "module_release_id": hex::encode(t.module_release_id),
            "module_generation": t.module_generation,
            "submitting_release_id": hex::encode(registration.release_id),
        });
        let to = Address::from_bytes(t.order_contract);
        notify(
            &mut effects,
            to,
            "miner.order.confirm_daughter_deletion",
            &body,
        )?;
    }
    Ok(effects)
}

const DELIVERED: &str = "miner.order.daughter_delivered";

/// The historical relay: the current W4 epoch, a currently admitted module release
/// and the original signature under the key in the original answer.
fn relayed(
    input: &MessageInput<'_>,
    state: &State,
    registration: &Registration,
    call: &wire::DeploymentAnswer,
    original_key: &[u8; 32],
    digest: &[u8],
) -> Result<(), u32> {
    let now = u64::from(input.context.block_time);
    let admitted = state
        .admitted
        .get(&registration.release_id)?
        .is_some_and(|entry| entry.module && now < entry.retire_at);
    if registration.nitro_epoch != policy::nitro_epoch(now)?.to_le_bytes() || !admitted {
        return Err(BAD_ANSWER);
    }
    nitro::verify_signature(original_key, digest, &call.signature).map_err(|_| BAD_ANSWER)
}

/// `miner.order.daughter_delivered` to the contract with the deployer and miner code
/// (G12 JSON, R7 field encodings).
fn delivered(
    t: &answer::Answer,
    d: &answer::Daughter,
    answer_sha256: &[u8],
    submitting: &[u8; 32],
    record: bool,
) -> Result<Value, u32> {
    let AnswerBody::Success {
        machine_id,
        image_id,
        ..
    } = &t.body
    else {
        return Err(MALFORMED);
    };
    let mut body = json!({
        "order_contract": hex::encode(d.order_contract),
        "order": t.order,
        "wallet": hex::encode(t.wallet),
        "provider": d.provider,
        "release_id": hex::encode(d.release_id),
        "machine_id_sha256": hex::encode(Sha256::digest(machine_id.as_bytes())),
        "image_id_sha256": hex::encode(Sha256::digest(image_id.as_bytes())),
        "delivery_answer_sha256": hex::encode(answer_sha256),
        "module_release_id": hex::encode(t.module_release_id),
        "module_generation": d.generation,
        "submitting_release_id": hex::encode(submitting),
    });
    if record {
        body["relay"] = "record".into();
    }
    Ok(body)
}

/// An internal notification with a G11 callback whose handler is its method.
fn notify(effects: &mut Effects, to: Address, name: &str, body: &Value) -> Result<(), u32> {
    let message = crate::send(to, name, body, crate::NOTIFY_RESERVE)?;
    effects.callbacks.push(CallbackIntent {
        outbound_index: effects.outbound.len() as u32,
        handler_method_id: crate::method_id(name),
    });
    effects.outbound.push(message);
    Ok(())
}

/// G11: a refused daughter notification emits `tee.call.failed{to,method,status,cause_msg_hash}`;
/// status 0 emits nothing. The state is unchanged.
pub fn callback(input: &MessageInput<'_>) -> Result<MessageOutput, u32> {
    let (CanonicalMessage::Internal(m), Caller::Internal(from)) = (input.message, input.caller)
    else {
        return Err(MALFORMED);
    };
    let header = m.callback.ok_or(MALFORMED)?;
    let mut output = crate::unchanged(input);
    if header.status_code != 0 {
        output.event_intents.push(crate::event(
            input,
            "tee.call.failed",
            vec![
                (
                    "cause_msg_hash",
                    EventValue::Data(header.cause_msg_hash.to_vec()),
                ),
                ("method", EventValue::U64(m.method_id)),
                ("status", EventValue::U64(header.status_code.into())),
                ("to", EventValue::Address(from)),
            ],
        )?);
    }
    Ok(output)
}
