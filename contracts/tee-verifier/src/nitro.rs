//! Bounded, strictly signed deployment answers.

use crate::{
    answer::{self, AnswerBody},
    certificate::{self, DEPLOY_CERT_PREIMAGE_LEN},
    policy,
    state::State,
    wire::{self, ModuleWallet, Relay},
    Effects, BAD_ANSWER, MALFORMED,
};
use avm_contract_sdk::{EventValue, MessageInput};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// W4, V12: the registration that the module's wallet writes in front of `deploy_answer`.
pub struct Registration {
    pub operator: [u8; 32],
    pub release_id: [u8; 32],
    pub nitro_epoch: [u8; 8],
    pub module_wallet: Option<ModuleWallet>,
}

pub const MODULE_REGISTRATION_V2_LEN: usize = wire::MODULE_REGISTRATION_LEN + 32 + 8;

/// Registration and answer signatures use distinct domains; neither can be
/// interpreted as the legacy signature over the raw answer digest.
pub fn identity_digest(
    state: &State,
    identity: ModuleWallet,
    domain: &[u8],
    digest: &[u8; 32],
) -> Result<[u8; 32], u32> {
    let shared = tee_market_api::k1::shared_from_init(&state.owner.dapp_id, state.packages)
        .ok_or(MALFORMED)?;
    Ok(Sha256::digest(tee_market_api::module_identity::preimage(
        domain,
        &shared,
        &identity.wallet_id,
        identity.generation,
        digest,
    ))
    .into())
}

// The native event is proof of the current authority, not a JSON claim made
// by either the external submitter or a Wallet carrying a shared signing key.
pub fn current_authority(
    input: &MessageInput<'_>,
    state: &State,
    identity: ModuleWallet,
) -> Result<tee_market_api::wallet_account::WalletAuthorityProof, u32> {
    let shared = tee_market_api::k1::shared_from_init(&state.owner.dapp_id, state.packages)
        .ok_or(MALFORMED)?;
    common::wallet_authority::current(input, &shared, &identity.wallet_id, identity.generation)
}

pub fn current_key(
    input: &MessageInput<'_>,
    state: &State,
    identity: ModuleWallet,
) -> Result<[u8; 32], u32> {
    // V12: classify the actual native sender before examining its current key.
    // An unavailable or stale generation is an invalid registration for an
    // otherwise canonical sender; malformed proof encoding stays malformed.
    crate::authorize(input, state.wallet(identity.wallet_id))?;
    current_authority(input, state, identity)
        .map(|authority| authority.operational_key)
        .map_err(|status| {
            if status == tee_market_api::status::NOT_READY {
                BAD_ANSWER
            } else {
                status
            }
        })
}

pub fn fresh_authorize(
    input: &MessageInput<'_>,
    state: &State,
    registration: &Registration,
    signing_key: [u8; 32],
) -> Result<(), u32> {
    if let Some(identity) = registration.module_wallet {
        if current_key(input, state, identity)? != signing_key {
            return Err(BAD_ANSWER);
        }
        Ok(())
    } else {
        crate::authorize(input, state.wallet(signing_key))
    }
}

pub fn answer_digest(
    state: &State,
    registration: &Registration,
    digest: &[u8; 32],
) -> Result<[u8; 32], u32> {
    registration.module_wallet.map_or(Ok(*digest), |identity| {
        identity_digest(
            state,
            identity,
            tee_market_api::module_identity::ANSWER,
            digest,
        )
    })
}

pub fn deploy_answer(
    input: &MessageInput<'_>,
    state: &mut State,
    value: &serde_json::Value,
) -> Result<Effects, u32> {
    let registration: &[u8; wire::MODULE_REGISTRATION_LEN] =
        input.message.body().first_chunk().ok_or(MALFORMED)?;
    let module_wallet = if input.message.method_id() == crate::method_id("tee.deploy_answer_v2") {
        let body = input.message.body();
        Some(ModuleWallet {
            wallet_id: body
                .get(72..104)
                .ok_or(MALFORMED)?
                .try_into()
                .map_err(|_| MALFORMED)?,
            generation: u64::from_le_bytes(
                body.get(104..112)
                    .ok_or(MALFORMED)?
                    .try_into()
                    .map_err(|_| MALFORMED)?,
            ),
        })
    } else {
        None
    };
    let registration = Registration {
        operator: registration[..32].try_into().map_err(|_| MALFORMED)?,
        release_id: registration[32..64].try_into().map_err(|_| MALFORMED)?,
        nitro_epoch: registration[64..].try_into().map_err(|_| MALFORMED)?,
        module_wallet,
    };
    let mut call = wire::deployment_answer(value)?;
    match (registration.module_wallet, call.relay, call.v2_relay) {
        (None, _, None) | (Some(_), None, None) => {}
        (Some(identity), None, Some((id, relay, signature))) => {
            use tee_market_api::module_identity;
            let key = current_key(input, state, identity)?;
            fresh_authorize(input, state, &registration, key)?;
            let receipt = state.module_receipts.get(&id)?.ok_or(BAD_ANSWER)?;
            if receipt.operator != registration.operator {
                return Err(BAD_ANSWER);
            }
            // Bind the new authorized relay signer to the original accepted
            // receipt and exact requested relay mode.
            let mode = match relay {
                Relay::Certify => 0u8,
                Relay::Record => 1,
                Relay::Dispose => 2,
            };
            let mut context = Sha256::new();
            context.update(id);
            context.update([mode]);
            context.update(Sha256::digest(&call.answer));
            context.update(call.signature);
            let digest = identity_digest(
                state,
                identity,
                module_identity::RELAY,
                &context.finalize().into(),
            )?;
            verify_signature(&key, &digest, &signature).map_err(|_| BAD_ANSWER)?;
            call.relay = Some((key, relay));
        }
        _ => return Err(MALFORMED),
    }
    let mut effects = match (call.answer.get(..4), call.relay) {
        (Some(b"TDA1"), None) => {
            let answer = answer::decode(&call.answer).map_err(|_| MALFORMED)?;
            fresh_authorize(input, state, &registration, answer.module_pubkey)?;
            attempt(input, state, &registration, &call, &answer, true)
        }
        (Some(b"TDA2" | b"TDD1"), _) => crate::daughter::answer(input, state, &registration, &call),
        _ => Err(MALFORMED),
    }?;
    if call.relay.is_none() {
        let mut signed = call.answer.clone();
        signed.extend_from_slice(&call.signature);
        let mut repeated = vec![
            (
                "module_release_id",
                EventValue::Data(registration.release_id.to_vec()),
            ),
            (
                "nitro_epoch",
                EventValue::U64(u64::from_le_bytes(registration.nitro_epoch)),
            ),
            ("operator", EventValue::Data(registration.operator.to_vec())),
        ];
        let name = if let Some(identity) = registration.module_wallet {
            repeated.push((
                "module_wallet_id",
                EventValue::Data(identity.wallet_id.to_vec()),
            ));
            repeated.push(("generation", EventValue::U64(identity.generation)));
            "deploy.answer_v2"
        } else {
            "deploy.answer"
        };
        effects.events.extend(common::numbered_events(
            name,
            crate::method_id(name),
            common::addr(input.destination),
            "data",
            &signed,
            &repeated,
            1,
        ));
        if effects.events.len() > common::MAX_EVENTS_PER_CALL {
            return Err(crate::FULL);
        }
    }
    Ok(effects)
}

/// V12: checks the TDA1 view `answer` of the signed `call.answer` against the current
/// registration and builds its `deploy.result` summary, on success (when `success_event`)
/// `deploy.success`, and the W6 answer to the ordering wallet.
pub fn attempt(
    input: &MessageInput<'_>,
    state: &State,
    registration: &Registration,
    call: &wire::DeploymentAnswer,
    answer: &answer::Answer,
    success_event: bool,
) -> Result<Effects, u32> {
    let operator = &registration.operator;
    let mut hw_identity = Vec::new();
    match &answer.body {
        AnswerBody::Success { certificate, .. } => {
            let preimage =
                certificate::decode_hex::<DEPLOY_CERT_PREIMAGE_LEN>(&certificate.preimage)
                    .map_err(|_| MALFORMED)?;
            if !certificate_provider_is_valid(&preimage) {
                return Err(MALFORMED);
            }
            hw_identity = preimage[116..148].to_vec();
        }
        // A recheck answer (order 0) is always a success answer.
        AnswerBody::Failure { .. } if answer.order == 0 => return Err(MALFORMED),
        AnswerBody::Failure { .. } => {}
    }
    let current = policy::nitro_epoch(input.context.block_time.into())?;
    if registration.nitro_epoch != current.to_le_bytes()
        || registration.release_id != answer.module_release_id
        || call.signature == [0; 64]
    {
        return Err(BAD_ANSWER);
    }
    if hw_identity == Sha256::digest([0; 64]).as_slice() {
        return Err(BAD_ANSWER);
    }
    let digest: [u8; 32] = Sha256::digest(&call.answer).into();
    let signed = answer_digest(state, registration, &digest)?;
    verify_signature(&answer.module_pubkey, &signed, &call.signature).map_err(|_| BAD_ANSWER)?;
    let mut events = Vec::new();
    let (kind, step, code, machine, image, method) = match &answer.body {
        AnswerBody::Success {
            certificate,
            machine_id,
            address,
            image_id,
        } => {
            certificate::decode_hex::<DEPLOY_CERT_PREIMAGE_LEN>(&certificate.preimage)
                .map_err(|_| MALFORMED)?;
            certificate::decode_hex::<64>(&certificate.sig).map_err(|_| MALFORMED)?;
            if success_event {
                events.push(crate::event(
                    input,
                    "deploy.success",
                    vec![
                        ("order", EventValue::U64(answer.order)),
                        ("wallet", EventValue::Data(answer.wallet.to_vec())),
                        ("operator", EventValue::Data(operator.to_vec())),
                        ("address", EventValue::Data(address.clone())),
                    ],
                )?);
            }
            (0, 4, [0; 32], machine_id, image_id, "deploy.order.success")
        }
        AnswerBody::Failure {
            code,
            step,
            machine_id,
            image_id,
        } => {
            let mut padded = [0; 32];
            padded[..code.len()].copy_from_slice(code.as_bytes());
            (
                1,
                *step as u64,
                padded,
                machine_id,
                image_id,
                "deploy.order.failure",
            )
        }
    };
    let summary = crate::event(
        input,
        "deploy.result",
        vec![
            ("order", EventValue::U64(answer.order)),
            ("wallet", EventValue::Data(answer.wallet.to_vec())),
            ("operator", EventValue::Data(operator.to_vec())),
            ("attempt", EventValue::U64(answer.attempt.into())),
            ("kind", EventValue::U64(kind)),
            ("step", EventValue::U64(step)),
            ("code", EventValue::Data(code.to_vec())),
            (
                "machine_id_sha256",
                EventValue::Data(Sha256::digest(machine.as_bytes()).to_vec()),
            ),
            (
                "image_id_sha256",
                EventValue::Data(Sha256::digest(image.as_bytes()).to_vec()),
            ),
            ("answer_sha256", EventValue::Data(digest.to_vec())),
            (
                "failed_ids",
                EventValue::Data(
                    answer
                        .delete_failures
                        .iter()
                        .flat_map(answer::failed_id)
                        .collect(),
                ),
            ),
        ],
    )?;
    events.insert(0, summary);
    let mut forwarded = serde_json::json!({"order":answer.order,"operator":hex::encode(operator),"module_pubkey":hex::encode(answer.module_pubkey),"answer":hex::encode(&call.answer),"answer_sig":hex::encode(call.signature)});
    if let Some(identity) = registration.module_wallet {
        forwarded["module_wallet"] = identity.value();
    }
    if kind == 0 {
        forwarded["hw_identity"] = hex::encode(hw_identity).into();
        forwarded["nitro_epoch"] = current.into();
    }
    let outbound = vec![crate::send(
        crate::wire::Address::from_bytes(answer.wallet),
        method,
        &forwarded,
        crate::DEPLOY_ORDER_RESERVE,
    )?];
    Ok(Effects {
        events,
        outbound,
        callbacks: Vec::new(),
    })
}

fn certificate_provider_is_valid(preimage: &[u8; DEPLOY_CERT_PREIMAGE_LEN]) -> bool {
    let provider = &preimage[68..84];
    let length = provider.iter().position(|byte| *byte == 0).unwrap_or(16);
    length != 0 && provider[..length].is_ascii() && provider[length..].iter().all(|byte| *byte == 0)
}

pub fn verify_signature(key: &[u8; 32], digest: &[u8], signature: &[u8; 64]) -> Result<(), ()> {
    VerifyingKey::from_bytes(key)
        .map_err(|_| ())?
        .verify_strict(digest, &Signature::from_bytes(signature))
        .map_err(|_| ())
}
