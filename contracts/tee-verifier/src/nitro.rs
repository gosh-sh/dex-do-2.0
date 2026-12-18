//! Bounded, strictly signed deployment answers.

use crate::{
    answer::{self, AnswerBody},
    certificate::{self, DEPLOY_CERT_PREIMAGE_LEN},
    policy,
    state::State,
    wire, Effects, BAD_ANSWER, MALFORMED,
};
use avm_contract_sdk::{EventValue, MessageInput};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// W4, V12: the registration that the module's wallet writes in front of `deploy_answer`.
pub struct Registration {
    pub operator: [u8; 32],
    pub release_id: [u8; 32],
    pub nitro_epoch: [u8; 8],
}

pub fn deploy_answer(
    input: &MessageInput<'_>,
    state: &State,
    value: &serde_json::Value,
) -> Result<Effects, u32> {
    let registration: &[u8; wire::MODULE_REGISTRATION_LEN] =
        input.message.body().first_chunk().ok_or(MALFORMED)?;
    let registration = Registration {
        operator: registration[..32].try_into().map_err(|_| MALFORMED)?,
        release_id: registration[32..64].try_into().map_err(|_| MALFORMED)?,
        nitro_epoch: registration[64..].try_into().map_err(|_| MALFORMED)?,
    };
    let call = wire::deployment_answer(value)?;
    match (call.answer.get(..4), call.relay) {
        (Some(b"TDA1"), None) => {
            let answer = answer::decode(&call.answer).map_err(|_| MALFORMED)?;
            crate::authorize(input, state.wallet(answer.module_pubkey))?;
            // The historical five-field input repeats fields of the signed answer.
            if let Some((order, wallet, key)) = call.historical {
                if order != answer.order
                    || wallet.bytes() != answer.wallet
                    || key != answer.module_pubkey
                {
                    return Err(BAD_ANSWER);
                }
            }
            attempt(input, &registration, &call, &answer, true)
        }
        (Some(b"TDA2" | b"TDD1"), _) if call.historical.is_none() => {
            crate::daughter::answer(input, state, &registration, &call)
        }
        _ => Err(MALFORMED),
    }
}

/// V12: checks the TDA1 view `answer` of the signed `call.answer` against the current
/// registration and builds its `deploy.result` summary, on success (when `success_event`)
/// `deploy.success`, and the W6 answer to the ordering wallet.
pub fn attempt(
    input: &MessageInput<'_>,
    registration: &Registration,
    call: &wire::DeploymentAnswer,
    answer: &answer::Answer,
    success_event: bool,
) -> Result<Effects, u32> {
    let operator = &registration.operator;
    let mut hw_identity = Vec::new();
    match &answer.body {
        AnswerBody::Success {
            certificate,
            address,
            ..
        } => {
            let preimage =
                certificate::decode_hex::<DEPLOY_CERT_PREIMAGE_LEN>(&certificate.preimage)
                    .map_err(|_| MALFORMED)?;
            if !certificate_provider_is_valid(&preimage) || !public_literal(address) {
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
    let digest = Sha256::digest(&call.answer);
    verify_signature(&answer.module_pubkey, &digest, &call.signature).map_err(|_| BAD_ANSWER)?;
    let mut events = Vec::new();
    let (kind, step, code, machine, image, method) = match &answer.body {
        AnswerBody::Success {
            certificate,
            machine_id,
            address,
            image_id,
        } => {
            let mut bytes =
                certificate::decode_hex::<DEPLOY_CERT_PREIMAGE_LEN>(&certificate.preimage)
                    .map_err(|_| MALFORMED)?
                    .to_vec();
            bytes.extend_from_slice(
                &certificate::decode_hex::<64>(&certificate.sig).map_err(|_| MALFORMED)?,
            );
            if success_event {
                events.push(crate::event(
                    input,
                    "deploy.success",
                    vec![
                        ("order", EventValue::U64(answer.order)),
                        ("wallet", EventValue::Data(answer.wallet.to_vec())),
                        ("operator", EventValue::Data(operator.to_vec())),
                        ("deploy_cert", EventValue::Data(bytes)),
                        ("address", EventValue::Data(address.as_bytes().to_vec())),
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

/// The fixed section 22.1 IANA 2025-10-09 classification used by tee-deploy's
/// public_miner, applied to the bare certification literal required by V10.
fn public_literal(host: &str) -> bool {
    const SPECIAL_IPV4: &[(u32, u32)] = &[
        (0x0000_0000, 8),
        (0x0a00_0000, 8),
        (0x6440_0000, 10),
        (0x7f00_0000, 8),
        (0xa9fe_0000, 16),
        (0xac10_0000, 12),
        (0xc000_0000, 24),
        (0xc000_0200, 24),
        (0xc058_6300, 24),
        (0xc0a8_0000, 16),
        (0xc612_0000, 15),
        (0xc633_6400, 24),
        (0xcb00_7100, 24),
        (0xe000_0000, 4),
        (0xf000_0000, 4),
        (0xc01f_c400, 24),
        (0xc034_c100, 24),
        (0xc0af_3000, 24),
    ];
    const SPECIAL_IPV6: &[(u128, u32)] = &[
        (0x2001_0000 << 96, 23),
        (0x2001_0db8 << 96, 32),
        (0x2002 << 112, 16),
        (0x2620_004f_8000 << 80, 48),
        (0x3fff << 112, 20),
    ];
    if host.len() > 45 || !host.is_ascii() {
        return false;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) if Ipv4Addr::to_string(&ip) == host => {
            let value = u32::from(ip);
            !SPECIAL_IPV4
                .iter()
                .any(|(prefix, length)| value >> (32 - length) == prefix >> (32 - length))
        }
        Ok(IpAddr::V6(ip)) if Ipv6Addr::to_string(&ip) == host => {
            let value = u128::from(ip);
            value >> 125 == 1
                && !SPECIAL_IPV6
                    .iter()
                    .any(|(prefix, length)| value >> (128 - length) == prefix >> (128 - length))
        }
        _ => false,
    }
}
