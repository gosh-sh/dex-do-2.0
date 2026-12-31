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
    CallbackIntent, Caller, CanonicalMessage, CurrencyAmount, EventValue, MessageInput,
    MessageOutput,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// A TDA2 or TDD1 answer, fresh or relayed (`deploy_answer`, V12).
pub fn answer(
    input: &MessageInput<'_>,
    state: &mut State,
    registration: &Registration,
    call: &wire::DeploymentAnswer,
) -> Result<Effects, u32> {
    let digest: [u8; 32] = Sha256::digest(&call.answer).into();
    let order_contract = state.order(registration.operator).bytes();
    let mut effects = Effects::default();
    if call.answer.get(..4) == Some(b"TDA2") {
        let (t, d) = answer::decode_daughter(&call.answer).map_err(|_| MALFORMED)?;
        match call.relay {
            None => {
                nitro::fresh_authorize(input, state, registration, t.module_pubkey)?;
                effects = nitro::attempt(input, state, registration, call, &t, false)?;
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
                    let mut body = delivered(&t, &d, &digest, &registration.release_id, false)?;
                    if let Some(id) = crate::module_receipt::remember(
                        state,
                        registration,
                        call,
                        &digest,
                        crate::module_receipt::Notification {
                            signing_key: t.module_pubkey,
                            order: t.order,
                            module_generation: d.generation,
                            kind: tee_market_api::module_identity::DELIVERY,
                        },
                    )? {
                        body["receipt_id"] = hex::encode(id).into();
                    }
                    let to = state.code_store();
                    notify(
                        input,
                        state,
                        &mut effects,
                        to,
                        DELIVERED,
                        &body,
                        (&digest, t.order),
                    )?;
                }
            }
            Some((key, relay @ (Relay::Certify | Relay::Record))) => {
                nitro::fresh_authorize(input, state, registration, key)?;
                if d.mode != 0 || !matches!(t.body, AnswerBody::Success { .. }) {
                    return Err(MALFORMED);
                }
                relayed(input, state, registration, call, &t.module_pubkey, &digest)?;
                if d.order_contract != order_contract {
                    return Err(BAD_ANSWER);
                }
                let record = relay == Relay::Record;
                let mut body = delivered(&t, &d, &digest, &registration.release_id, record)?;
                if let Some(id) = crate::module_receipt::remember(
                    state,
                    registration,
                    call,
                    &digest,
                    crate::module_receipt::Notification {
                        signing_key: t.module_pubkey,
                        order: t.order,
                        module_generation: d.generation,
                        kind: tee_market_api::module_identity::DELIVERY,
                    },
                )? {
                    body["receipt_id"] = hex::encode(id).into();
                }
                let to = state.code_store();
                notify(
                    input,
                    state,
                    &mut effects,
                    to,
                    DELIVERED,
                    &body,
                    (&digest, t.order),
                )?;
            }
            Some((_, Relay::Dispose)) => return Err(MALFORMED),
        }
        return Ok(effects);
    }
    let t = answer::decode_disposal(&call.answer).map_err(|_| MALFORMED)?;
    match call.relay {
        None => {
            nitro::fresh_authorize(input, state, registration, t.module_pubkey)?;
            let current = policy::nitro_epoch(input.context.block_time.into())?;
            if registration.nitro_epoch != current.to_le_bytes()
                || registration.release_id != t.module_release_id
                || t.order_contract != order_contract
                || call.signature == [0; 64]
            {
                return Err(BAD_ANSWER);
            }
            nitro::verify_signature(
                &t.module_pubkey,
                &nitro::answer_digest(state, registration, &digest)?,
                &call.signature,
            )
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
            nitro::fresh_authorize(input, state, registration, key)?;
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
        let mut body = json!({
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
        if let Some(id) = crate::module_receipt::remember(
            state,
            registration,
            call,
            &digest,
            crate::module_receipt::Notification {
                signing_key: t.module_pubkey,
                order: t.order,
                module_generation: t.module_generation,
                kind: tee_market_api::module_identity::DISPOSAL,
            },
        )? {
            body["receipt_id"] = hex::encode(id).into();
        }
        let to = Address::from_bytes(t.order_contract);
        notify(
            input,
            state,
            &mut effects,
            to,
            "miner.order.confirm_daughter_deletion",
            &body,
            (&digest, t.order),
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
    if let Some((id, _, _)) = call.v2_relay {
        let receipt = state.module_receipts.get(&id)?.ok_or(BAD_ANSWER)?;
        let digest: [u8; 32] = digest.try_into().map_err(|_| MALFORMED)?;
        let signed = nitro::identity_digest(
            state,
            receipt.module_wallet,
            tee_market_api::module_identity::ANSWER,
            &digest,
        )?;
        if signed != id
            || receipt.signing_key != *original_key
            || receipt.operator != registration.operator
        {
            return Err(BAD_ANSWER);
        }
        nitro::verify_signature(original_key, &signed, &call.signature).map_err(|_| BAD_ANSWER)
    } else {
        nitro::verify_signature(original_key, digest, &call.signature).map_err(|_| BAD_ANSWER)
    }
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

/// An exact notification ticket shared by its native callbacks and send event.
fn notify(
    input: &MessageInput<'_>,
    state: &mut State,
    effects: &mut Effects,
    to: Address,
    name: &str,
    body: &Value,
    identity: (&[u8], u64),
) -> Result<(), u32> {
    let (digest, order) = identity;
    let mut message = crate::send(to, name, body, crate::NOTIFY_RESERVE)?;
    let extra = if name == DELIVERED {
        tee_market_api::CODE_STORE_DAUGHTER_FORWARD_FUNDING
    } else {
        0
    } + if body.get("receipt_id").is_some() {
        tee_market_api::MODULE_TERMINAL_ROUTE
    } else {
        0
    };
    if extra != 0 {
        message.extra.push(CurrencyAmount {
            currency_id: tee_market_api::SHELL_CURRENCY_ID,
            amount: extra,
        });
    }
    let method = message.method_id;
    let ticket = state.next_notification(method)?;
    effects.callbacks.push(CallbackIntent {
        outbound_index: effects.outbound.len() as u32,
        handler_method_id: ticket,
    });
    effects.outbound.push(message);
    effects.events.push(crate::event(
        input,
        "tee.call.sent",
        vec![
            ("answer_sha256", EventValue::Data(digest.to_vec())),
            ("method", EventValue::U64(method)),
            ("order", EventValue::U64(order)),
            ("ticket", EventValue::U64(ticket)),
            ("to", EventValue::Address(to.into())),
        ],
    )?);
    Ok(())
}

/// The runtime authenticates the cause, caller and exact handler. Fixed legacy
/// handlers remain valid, with ticket=0 (no recoverable event-only identity).
pub fn callback(input: &MessageInput<'_>) -> Result<MessageOutput, u32> {
    use common::daughter_ticket::{self, DELETED, DELIVERED};
    let (CanonicalMessage::Internal(m), Caller::Internal(from)) = (input.message, input.caller)
    else {
        return Err(MALFORMED);
    };
    let header = m.callback.ok_or(MALFORMED)?;
    if header.cause_address != input.destination {
        return Err(crate::UNAUTHORIZED);
    }
    let (store, last_sequence) = State::notification_context(input.state)?;
    let (ticket, method) = match daughter_ticket::decode(m.method_id) {
        Some((sequence, method)) if sequence <= last_sequence => (m.method_id, method),
        Some(_) => return Err(crate::UNAUTHORIZED),
        None if matches!(m.method_id, DELIVERED | DELETED) => (0, m.method_id),
        None => return Err(MALFORMED),
    };
    // Deletion destinations are operator-specific but share the fixed GOSH
    // DApp. The exact original destination is authenticated by AVM and the send
    // event; delivery must come from the single CodeStore address.
    let from_wire = Address::from(from);
    if (method == DELIVERED && from_wire != store)
        || (method == DELETED && (from_wire.dapp_id != store.dapp_id || from_wire == store))
    {
        return Err(crate::UNAUTHORIZED);
    }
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
                ("method", EventValue::U64(method)),
                ("status", EventValue::U64(header.status_code.into())),
                ("ticket", EventValue::U64(ticket)),
                ("to", EventValue::Address(from)),
            ],
        )?);
    }
    Ok(output)
}
