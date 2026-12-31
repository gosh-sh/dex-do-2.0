#![forbid(unsafe_code)]
//! Test-only owner contract emitting authenticated internal upgrade requests.

use avm_contract_sdk::{
    AccountAddress, Caller, Contract, CurrencyAmount, MessageInput, MessageOutput, OutboundIntent,
    StateUpdate, CODE_UPGRADE_METHOD_ID,
};
use serde_json::Value;

struct Owner;

/// The SHELL currency (`TEE_Market.md` G1).
const SHELL: u32 = 2;
/// The FUEL of a call that leaves the DApp of the double, 10 SHELL of its balance: only a call
/// within a DApp needs none.
const FUEL: u128 = 10_000_000_000;

fn method(name: &str) -> u64 {
    u64::from_le_bytes(
        blake3::hash(name.as_bytes()).as_bytes()[..8]
            .try_into()
            .unwrap(),
    )
}

fn unhex(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |byte| match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                _ => None,
            };
            Some(digit(pair[0])? * 16 + digit(pair[1])?)
        })
        .collect()
}

fn process(input: MessageInput<'_>) -> Option<MessageOutput> {
    let body = input.message.body();
    let length = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
    if body.len() != length + 4 {
        return None;
    }
    let value: Value = serde_json::from_slice(&body[4..]).ok()?;
    let (dapp, account) = value["destination"].as_str()?.split_once(':')?;
    let destination = AccountAddress {
        dapp_id: unhex(dapp)?.try_into().ok()?,
        account_id: unhex(account)?.try_into().ok()?,
    };
    // A relay may attach SHELL from the double's balance, which a funded call needs, as a
    // JSON number or a decimal string.
    let extra = match value.get("shells") {
        None => vec![],
        Some(Value::String(shells)) => vec![CurrencyAmount {
            currency_id: SHELL,
            amount: shells.parse().ok()?,
        }],
        Some(shells) => vec![CurrencyAmount {
            currency_id: SHELL,
            amount: shells.as_u64()?.into(),
        }],
    };
    let (method_id, body) = if input.message.method_id() == method("stand.upgrade") {
        let target: [u8; 32] = unhex(value["target_selected_code_id"].as_str()?)?
            .try_into()
            .ok()?;
        let hash: [u8; 32] = unhex(value["expected_code_hash"].as_str()?)?
            .try_into()
            .ok()?;
        let payload = match value.get("migration_policy_sha256") {
            None => Vec::new(),
            Some(value) => {
                let payload = unhex(value.as_str()?)?;
                if payload.len() != 32 {
                    return None;
                }
                payload
            }
        };
        (
            CODE_UPGRADE_METHOD_ID,
            [
                b"ACUG".as_slice(),
                &target,
                &hash,
                &(payload.len() as u32).to_le_bytes(),
                &payload,
            ]
            .concat(),
        )
    } else if input.message.method_id() == method("stand.deploy") {
        let body = unhex(value["body"].as_str()?)?;
        if body.get(..4)? != b"ACDP"
            || body.get(272..276)? != [0; 4]
            || body.get(286..288)? != [0; 2]
        {
            return None;
        }
        (0, body)
    } else if input.message.method_id() == method("stand.relay") {
        let bytes = unhex(value["body"].as_str()?)?;
        (
            method(value["method"].as_str()?),
            [(bytes.len() as u32).to_le_bytes().as_slice(), &bytes].concat(),
        )
    } else {
        return None;
    };
    let own = destination.dapp_id == input.destination.dapp_id;
    let mut output = MessageOutput::success(StateUpdate::FullReplace(input.state.to_vec()));
    output.outbound_intents.push(OutboundIntent {
        input_index: 0,
        destination,
        method_id,
        body,
        fuel_fee_shells: if own { 0 } else { FUEL },
        extra,
    });
    Some(output)
}

impl Contract for Owner {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        let Ok(deploy) = input.deploy() else {
            return MessageOutput::failure(1002);
        };
        MessageOutput::success(StateUpdate::FullReplace(deploy.owner_id().to_vec()))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        let Caller::External(key) = input.caller else {
            return MessageOutput::failure(1001);
        };
        if input.state != key {
            return MessageOutput::failure(1001);
        }
        process(input).unwrap_or_else(|| MessageOutput::failure(1002))
    }
}

avm_contract_sdk::export_message_contract!(Owner);
