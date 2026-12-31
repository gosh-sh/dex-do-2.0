#![forbid(unsafe_code)]
//! Stand-only relay and answer receiver. This is neither V12 nor a standard wallet.

use avm_contract_sdk::{
    encode_event_fields, AccountAddress, Caller, Contract, CurrencyAmount, EventField, EventIntent,
    EventKind, EventReadEntry, EventValue, InternalEventReadRequest, MessageInput, MessageOutput,
    OutboundIntent, StateUpdate,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

struct Receiver;

/// Passive receipts keep larger bodies only as their length and SHA-256.
const LARGE_BODY_BYTES: usize = 16_384;
/// The signed bytes in one `deploy.answer`: with its other fields the event stays
/// below `MAX_EVENT_BYTES` of the market contracts.
const ANSWER_PART_BYTES: usize = 256;

fn selector(name: &str) -> u64 {
    u64::from_le_bytes(
        blake3::hash(name.as_bytes()).as_bytes()[..8]
            .try_into()
            .unwrap(),
    )
}

fn unhex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return None;
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |b| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                _ => None,
            };
            Some(digit(pair[0])? * 16 + digit(pair[1])?)
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn data(value: &Value, key: &str) -> Option<Vec<u8>> {
    unhex(value.get(key)?.as_str()?)
}

fn address(value: &str) -> Option<AccountAddress> {
    let (dapp, account) = value.split_once(':')?;
    Some(AccountAddress {
        dapp_id: unhex(dapp)?.try_into().ok()?,
        account_id: unhex(account)?.try_into().ok()?,
    })
}

fn bytes(value: &[u8]) -> Vec<u8> {
    [(value.len() as u32).to_le_bytes().as_slice(), value].concat()
}

/// W3, W4: what a module's wallet writes over the first 112 bytes of its `deploy_answer_v2`: the operator, the
/// release and the `nitro_epoch` of its last `verified` with evidence `module`, which the verifier contract
/// that gets the answer sent for a call of this wallet, then the wallet id and the key generation of that call.
fn registration(state: &[u8], own: &str, verifier: &Value) -> Option<Vec<u8>> {
    let receipts: Vec<Value> = serde_json::from_slice(state.get(32..)?).ok()?;
    let verified = receipts.iter().rfind(|receipt| {
        receipt["evidence"] == "module"
            && receipt["_sender"] == *verifier
            && receipt["submitter"]["account_id"]
                .as_str()
                .is_some_and(|account| own.ends_with(account))
    })?;
    Some(
        [
            data(&verified["binding"]["owner_contract"], "account_id")?,
            data(&verified["tee"], "release_id")?,
            verified["nitro_epoch"].as_u64()?.to_le_bytes().to_vec(),
            data(&verified["module_wallet"], "wallet_id")?,
            verified["module_wallet"]["generation"]
                .as_u64()?
                .to_le_bytes()
                .to_vec(),
        ]
        .concat(),
    )
}

impl Contract for Receiver {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        let Ok(deploy) = input.deploy() else {
            return MessageOutput::failure(1002);
        };
        // Nonempty K1 constructors use the external deployer's test-only
        // ingress key. Empty-init historical fixtures retain their owner key.
        // Contract account ids must not be treated as signing keys.
        let ingress = match (deploy.init_data().len(), input.caller) {
            (length, Caller::External(key)) if length > 0 => key,
            _ => deploy.owner_id(),
        };
        let mut state = vec![0; 32];
        avm_contract_sdk::set_owner_key(&mut state, 0, ingress).unwrap();
        state.extend_from_slice(b"[]");
        MessageOutput::success(StateUpdate::FullReplace(state))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        process(input).unwrap_or_else(|| MessageOutput::failure(1002))
    }
}

fn process(input: MessageInput<'_>) -> Option<MessageOutput> {
    let body = input.message.body();
    let length = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
    if body.len() != length + 4 {
        return None;
    }
    let value: Value = serde_json::from_slice(&body[4..]).ok()?;
    for method in [
        "tee.verified",
        "deploy.order.success",
        "deploy.order.failure",
    ] {
        if input.message.method_id() == selector(method) {
            let Caller::Internal(sender) = input.caller else {
                return None;
            };
            let mut receipt = value.as_object()?.clone();
            let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
            // A large body is kept as its length and SHA-256, so that the
            // FullReplace state stays below the 65,536-byte account image.
            if length > LARGE_BODY_BYTES {
                receipt = serde_json::Map::from_iter([
                    ("_body_bytes".into(), length.into()),
                    (
                        "_body_sha256".into(),
                        hex(&Sha256::digest(&body[4..])).into(),
                    ),
                ]);
            }
            receipt.insert("_method".into(), method.into());
            receipt.insert(
                "_sender".into(),
                format!("{}:{}", hex(&sender.dapp_id), hex(&sender.account_id)).into(),
            );
            let mut receipts: Vec<Value> = serde_json::from_slice(input.state.get(32..)?).ok()?;
            receipts.push(Value::Object(receipt));
            return Some(MessageOutput::success(StateUpdate::FullReplace(
                [input.state.get(..32)?, &serde_json::to_vec(&receipts).ok()?].concat(),
            )));
        }
    }
    if input.message.method_id() == selector("stand.relay") {
        let mut output = MessageOutput::success(StateUpdate::FullReplace(input.state.to_vec()));
        // The body is hex, or a JSON object relayed as its bytes: that keeps a large `verify`
        // body within the stand CLI's argument limit.
        let mut body = match &value["body"] {
            Value::Object(_) => serde_json::to_vec(&value["body"]).ok()?,
            _ => data(&value, "body")?,
        };
        if value["method"] == "tee.deploy_answer_v2" {
            // W4: the body is whole, with the 112 bytes that the caller put in front.
            let own = hex(&input.destination.account_id);
            let Some(registration) = registration(input.state, &own, &value["destination"]) else {
                return Some(MessageOutput::failure(1003));
            };
            body.get_mut(..112)?.copy_from_slice(&registration);
        } else {
            body = bytes(&body);
        }
        // W1: the module's wallet has the verifier contract read the wallet's own key event.
        let registers = value["method"] == "tee.verify"
            && serde_json::from_slice::<Value>(&body[4..]).ok()?["module_wallet"].is_object();
        if registers || value["method"] == "tee.deploy_answer_v2" {
            output.outbound_event_reads.push(EventReadEntry {
                outbound_index: 0,
                reads: vec![InternalEventReadRequest {
                    source: input.destination,
                    event_class: selector("tee.wallet.operational_key"),
                }],
            });
        }
        output.outbound_intents.push(OutboundIntent {
            input_index: 0,
            destination: address(value["destination"].as_str()?)?,
            method_id: selector(value["method"].as_str()?),
            body,
            // A message to another DApp carries its FUEL reserve, paid by this sender (G6).
            fuel_fee_shells: value.get("fuel").map_or(Some(0), Value::as_u64)? as u128,
            extra: vec![CurrencyAmount {
                currency_id: 2,
                amount: value["shells"].as_u64()? as u128,
            }],
        });
        return Some(output);
    }
    // K1, K2: an internal deploy over published code, into this double's DApp.
    if input.message.method_id() == selector("stand.deploy") {
        let body = data(&value, "body")?;
        if body.get(..4)? != b"ACDP" || body.get(272..276)? != [0; 4] {
            return None;
        }
        let mut output = MessageOutput::success(StateUpdate::FullReplace(input.state.to_vec()));
        output.outbound_intents.push(OutboundIntent {
            input_index: 0,
            destination: address(value["destination"].as_str()?)?,
            method_id: 0,
            body,
            fuel_fee_shells: 0,
            extra: vec![],
        });
        return Some(output);
    }
    if input.message.method_id() == selector("stand.event") {
        return stand_event(&input, &value);
    }
    if input.message.method_id() != selector("tee.deploy_answer_v2") {
        return None;
    }
    // V12: the input is exactly the signed answer and its signature; the order, the wallet and
    // the module key come from the signed TDA1 answer (T 22.6).
    if value.as_object()?.len() != 2 || data(&value, "answer_sig")?.len() != 64 {
        return None;
    }
    let answer = data(&value, "answer")?;
    // The host test independently verifies signatures and all bound fields.
    // This receiver deliberately provides no V12 registration or wallet authority.
    if answer.get(..4)? != b"TDA1" {
        return None;
    }
    let module_pubkey = answer.get(4..36)?;
    let wallet = answer.get(68..132)?;
    let order = u64::from_be_bytes(answer.get(132..140)?.try_into().ok()?);
    // The module operator, which orders from itself in the double's scenarios.
    let operator = &wallet[32..];
    let mut cursor = 145;
    let mut failed_ids = Vec::new();
    for _ in 0..*answer.get(144)? {
        let kind: &[u8] = match *answer.get(cursor)? {
            0 => b"machine",
            1 => b"image",
            _ => return None,
        };
        cursor += 1;
        let id = take_string(&answer, &mut cursor)?;
        failed_ids.extend_from_slice(&Sha256::digest([kind, &[0], id].concat())[..4]);
    }
    let kind = *answer.get(cursor)?;
    cursor += 1;
    let mut success = None;
    let (step, code, machine, image) = match kind {
        0 => {
            cursor += 156 + 64;
            let machine = take_string(&answer, &mut cursor)?;
            success = Some(take_string(&answer, &mut cursor)?);
            let image = take_string(&answer, &mut cursor)?;
            (4, vec![0; 32], machine, image)
        }
        1 => {
            let code = answer.get(cursor..cursor + 32)?.to_vec();
            cursor += 32;
            let step = *answer.get(cursor)?;
            cursor += 1;
            let machine = take_string(&answer, &mut cursor)?;
            let image = take_string(&answer, &mut cursor)?;
            (step, code, machine, image)
        }
        _ => return None,
    };
    if cursor != answer.len() {
        return None;
    }
    let mut receipts: Vec<Value> = serde_json::from_slice(input.state.get(32..)?).ok()?;
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut receipt = value.as_object()?.clone();
    receipt.insert("order".into(), order.into());
    receipt.insert(
        "wallet".into(),
        serde_json::json!({"dapp_id": hex(&wallet[..32]), "account_id": hex(operator)}),
    );
    receipt.insert("module_pubkey".into(), hex(module_pubkey).into());
    receipts.push(Value::Object(receipt));
    let state = [input.state.get(..32)?, &serde_json::to_vec(&receipts).ok()?].concat();
    let mut output = MessageOutput::success(StateUpdate::FullReplace(state));
    output.event_intents.push(EventIntent {
        input_index: 0,
        kind: EventKind::External,
        event_class: selector("deploy.result"),
        event_name: "deploy.result".into(),
        topics: vec![[
            input.destination.dapp_id.as_slice(),
            input.destination.account_id.as_slice(),
        ]
        .concat()],
        fields_binary: {
            let mut fields = [
                EventField {
                    name: "answer_sha256".into(),
                    value: EventValue::Data(Sha256::digest(&answer).to_vec()),
                },
                EventField {
                    name: "failed_ids".into(),
                    value: EventValue::Data(failed_ids),
                },
                EventField {
                    name: "attempt".into(),
                    value: EventValue::U64(u32::from_be_bytes(
                        answer.get(140..144)?.try_into().ok()?,
                    ) as u64),
                },
                EventField {
                    name: "kind".into(),
                    value: EventValue::U64(kind as u64),
                },
                EventField {
                    name: "step".into(),
                    value: EventValue::U64(step as u64),
                },
                EventField {
                    name: "code".into(),
                    value: EventValue::Data(code),
                },
                EventField {
                    name: "machine_id_sha256".into(),
                    value: EventValue::Data(Sha256::digest(machine).to_vec()),
                },
                EventField {
                    name: "image_id_sha256".into(),
                    value: EventValue::Data(Sha256::digest(image).to_vec()),
                },
                EventField {
                    name: "operator".into(),
                    value: EventValue::Data(operator.to_vec()),
                },
                EventField {
                    name: "order".into(),
                    value: EventValue::U64(order),
                },
                EventField {
                    name: "wallet".into(),
                    value: EventValue::Data(wallet.to_vec()),
                },
            ];
            fields.sort_by(|left, right| left.name.cmp(&right.name));
            encode_event_fields(&fields).ok()?
        },
    });
    // V12: the signed answer with its signature, in numbered parts within the SDK's event size.
    let signed = [answer.as_slice(), &data(&value, "answer_sig")?].concat();
    let parts = signed.chunks(ANSWER_PART_BYTES);
    let count = parts.len() as u64;
    for (index, part) in parts.enumerate() {
        let fields = [
            ("data", EventValue::Data(part.to_vec())),
            (
                "module_release_id",
                EventValue::Data(answer.get(36..68)?.to_vec()),
            ),
            // The double holds no registration, so it has no epoch.
            ("nitro_epoch", EventValue::U64(0)),
            ("operator", EventValue::Data(operator.to_vec())),
            ("part", EventValue::U64(index as u64 + 1)),
            ("parts", EventValue::U64(count)),
        ]
        .map(|(name, value)| EventField {
            name: name.into(),
            value,
        });
        output.event_intents.push(EventIntent {
            input_index: 0,
            kind: EventKind::External,
            event_class: selector("deploy.answer"),
            event_name: "deploy.answer".into(),
            topics: vec![[input.destination.dapp_id, input.destination.account_id].concat()],
            fields_binary: encode_event_fields(&fields).ok()?,
        });
    }
    if let Some(address) = success {
        output.event_intents.push(EventIntent {
            input_index: 0,
            kind: EventKind::External,
            event_class: selector("deploy.success"),
            event_name: "deploy.success".into(),
            topics: vec![[input.destination.dapp_id, input.destination.account_id].concat()],
            fields_binary: encode_event_fields(&[
                EventField {
                    name: "address".into(),
                    value: EventValue::Data(address.to_vec()),
                },
                EventField {
                    name: "operator".into(),
                    value: EventValue::Data(operator.to_vec()),
                },
                EventField {
                    name: "order".into(),
                    value: EventValue::U64(order),
                },
                EventField {
                    name: "wallet".into(),
                    value: EventValue::Data(wallet.to_vec()),
                },
            ])
            .ok()?,
        });
    }
    Some(output)
}

/// Stand-only stand-in for the two events the market seller program reads
/// for its body of technical section 10.13 (`TEE_Market.md` P17): the
/// release event of the contract with the deployer and miner code and a
/// verifier contract's `tee.policy`; for the two that the deployment
/// module's event view reads (`TEE_Market.md` D1): that contract's
/// `tee.release.added` and the Nitro verifier contract's `tee.verifier.times`;
/// and for the parameters contract's `tee.params.market`; with the fields of
/// `TEE_Market.md` section 3.1. Its byte forms are those of the verifier
/// contract: the 32-byte values and the ASCII texts as bytes, `effective_at`
/// u64, `critical` one byte, 0 or 1, and `challenge_s` and `registration_s`
/// u64 within V11's u32 range and at least 1; `market` is the bytes of its
/// JSON object (N5). `tee.wallet.operational_key` is the key event of a canonical Wallet
/// (`TEE_Market.md` W1), with which this double stands at a Wallet's address: the verifier
/// contract reads its internal copy, and the module its external one.
fn stand_event(input: &MessageInput<'_>, value: &Value) -> Option<MessageOutput> {
    let name = value["name"].as_str()?;
    let hash = |key: &str| {
        Some(EventValue::Data(
            data(value, key).filter(|v| v.len() == 32)?,
        ))
    };
    let ascii = |key: &str| {
        let text = value[key]
            .as_str()
            .filter(|t| t.is_ascii() && t.len() <= 64)?;
        Some(EventValue::Data(text.as_bytes().to_vec()))
    };
    let fields = match name {
        "tee.release.admitted" => vec![
            ("measurements_sha256", hash("measurements_sha256")?),
            ("platform", ascii("platform")?),
            ("release_id", hash("release_id")?),
        ],
        "tee.policy" => vec![
            (
                "critical",
                EventValue::Data(vec![u8::try_from(value["critical"].as_u64()?)
                    .ok()
                    .filter(|c| *c <= 1)?]),
            ),
            (
                "effective_at",
                EventValue::U64(value["effective_at"].as_u64()?),
            ),
            ("scope", ascii("scope")?),
        ],
        "tee.release.added" => vec![
            ("module_release_id", hash("module_release_id")?),
            ("snapshot_hash", hash("snapshot_hash")?),
        ],
        "tee.verifier.times" => {
            let lifetime = |key: &str| {
                let seconds = u32::try_from(value[key].as_u64()?).ok()?;
                (seconds != 0).then_some(EventValue::U64(seconds.into()))
            };
            vec![
                ("challenge_s", lifetime("challenge_s")?),
                ("registration_s", lifetime("registration_s")?),
            ]
        }
        "tee.wallet.operational_key" => vec![
            ("deployment_nonce", hash("deployment_nonce")?),
            ("generation", EventValue::U64(value["generation"].as_u64()?)),
            ("migrate_boosts", EventValue::U64(0)),
            ("operational_key", hash("operational_key")?),
            (
                "owner",
                EventValue::Address(address(value["owner"].as_str()?)?),
            ),
            ("version", EventValue::U64(1)),
            ("wallet_id", hash("wallet_id")?),
        ],
        "tee.params.market" => vec![(
            "market",
            EventValue::Data(serde_json::to_vec(value["market"].as_object()?).ok()?),
        )],
        _ => return None,
    };
    let fields: Vec<EventField> = fields
        .into_iter()
        .map(|(name, value)| EventField {
            name: name.into(),
            value,
        })
        .collect();
    let mut output = MessageOutput::success(StateUpdate::FullReplace(input.state.to_vec()));
    output.event_intents.push(EventIntent {
        input_index: 0,
        kind: EventKind::External,
        event_class: selector(name),
        event_name: name.into(),
        topics: vec![[
            input.destination.dapp_id.as_slice(),
            input.destination.account_id.as_slice(),
        ]
        .concat()],
        fields_binary: encode_event_fields(&fields).ok()?,
    });
    if name == "tee.wallet.operational_key" {
        let mut internal = output.event_intents[0].clone();
        internal.kind = EventKind::Internal;
        output.event_intents.push(internal);
    }
    Some(output)
}

fn take_string<'a>(answer: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    let length = *answer.get(*cursor)? as usize;
    *cursor += 1;
    let value = answer.get(*cursor..*cursor + length)?;
    *cursor += length;
    Some(value)
}

avm_contract_sdk::export_message_contract!(Receiver);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_method_the_double_takes_is_a_method_of_its_acab() {
        // The stand refuses a call whose method its ACAB lacks before the double runs.
        let manifest = include_str!("../avm-contract.toml");
        let taken: Vec<&str> = include_str!("lib.rs")
            .split("input.message.method_id() ")
            .skip(1)
            .filter_map(|rest| {
                rest.get(3..)?
                    .strip_prefix("selector(\"")?
                    .split('"')
                    .next()
            })
            .collect();
        assert_eq!(
            taken,
            [
                "stand.relay",
                "stand.deploy",
                "stand.event",
                "tee.deploy_answer_v2"
            ]
        );
        for method in taken {
            assert!(
                manifest.contains(&format!("[[abi.methods]]\nname = \"{method}\"\n")),
                "{method} is not in avm-contract.toml"
            );
        }
    }

    fn success_input(address: &[u8]) -> Vec<u8> {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let mut answer = vec![0; 144];
        answer[..4].copy_from_slice(b"TDA1");
        answer[4..36].copy_from_slice(&[0x33; 32]);
        answer[68..100].copy_from_slice(&[0x11; 32]);
        answer[100..132].copy_from_slice(&[0x22; 32]);
        answer[132..140].copy_from_slice(&7u64.to_be_bytes());
        answer[140..144].copy_from_slice(&1u32.to_be_bytes());
        answer.extend_from_slice(&[0, 0]);
        answer.extend_from_slice(&[0x55; 220]);
        for value in [&b"provider-resource-id"[..], address, b"image-id"] {
            answer.push(value.len() as u8);
            answer.extend_from_slice(value);
        }
        let value = serde_json::json!({"answer": hex(&answer), "answer_sig": hex(&[0x44; 64])});
        input_frame("tee.deploy_answer_v2", &value)
    }

    fn input_frame(method: &str, value: &Value) -> Vec<u8> {
        let body = bytes(&serde_json::to_vec(value).unwrap());
        let destination = [[0x11; 32], [0x44; 32]].concat();
        let source = [[0x11; 32], [0x33; 32]].concat();
        let mut wire = vec![0; 176];
        wire[4..8].copy_from_slice(&(body.len() as u32).to_le_bytes());
        wire[8..16].copy_from_slice(&selector(method).to_le_bytes());
        wire[48..112].copy_from_slice(&source);
        wire[112..176].copy_from_slice(&destination);
        wire.extend_from_slice(&body);
        let mut frame = b"ACMI".to_vec();
        frame.extend_from_slice(&1u64.to_le_bytes());
        frame.extend_from_slice(&0u32.to_le_bytes());
        frame.extend_from_slice(&1u32.to_le_bytes());
        frame.extend_from_slice(&[0x66; 32]);
        frame.extend_from_slice(&[0; 8]);
        frame.extend_from_slice(&source);
        frame.extend_from_slice(&[0; 32]);
        frame.extend_from_slice(&destination);
        frame.extend_from_slice(&[0x77; 32]);
        frame.extend_from_slice(&[0; 10]);
        frame.extend_from_slice(&bytes(&[[0; 32].as_slice(), b"[]"].concat()));
        frame.extend_from_slice(&bytes(&wire));
        frame.extend_from_slice(&4u32.to_le_bytes());
        frame.extend_from_slice(&[0; 4]);
        frame
    }

    #[test]
    fn success_event_delivers_the_exact_address_without_wallet_state() {
        let frame = success_input(&[0x62; 66]);
        let input = avm_contract_sdk::decode_message_input(&frame).unwrap();
        let output = process(input).unwrap();
        let event = output
            .event_intents
            .iter()
            .find(|event| event.event_name == "deploy.success")
            .expect("the seller obtains its address from the verifier success event");
        let fields = [
            EventField {
                name: "address".into(),
                value: EventValue::Data(vec![0x62; 66]),
            },
            EventField {
                name: "operator".into(),
                value: EventValue::Data(vec![0x22; 32]),
            },
            EventField {
                name: "order".into(),
                value: EventValue::U64(7),
            },
            EventField {
                name: "wallet".into(),
                value: EventValue::Data([[0x11; 32], [0x22; 32]].concat()),
            },
        ];
        assert_eq!(event.fields_binary, encode_event_fields(&fields).unwrap());
        assert_eq!(event.topics, vec![[[0x11; 32], [0x44; 32]].concat()]);
        assert_eq!(event.kind, EventKind::External);
        assert_eq!(event.event_class, selector("deploy.success"));
        let field_bytes: usize = fields
            .iter()
            .map(|field| {
                field.name.len()
                    + match &field.value {
                        EventValue::Data(bytes) => bytes.len(),
                        EventValue::U64(_) => 8,
                        _ => unreachable!(),
                    }
            })
            .sum();
        assert_eq!(
            event.topics[0].len() + event.event_name.len() + field_bytes,
            274
        );
        assert!(
            output.outbound_intents.is_empty(),
            "fixture adds no wallet forwarding mechanism"
        );
    }

    #[test]
    fn every_result_has_the_signed_answer_in_its_parts() {
        let frame = success_input(&[0x62; 66]);
        let input = avm_contract_sdk::decode_message_input(&frame).unwrap();
        let sent: Value = serde_json::from_slice(&input.message.body()[4..]).unwrap();
        let signed = [
            data(&sent, "answer").unwrap(),
            data(&sent, "answer_sig").unwrap(),
        ]
        .concat();
        let output = process(input).unwrap();
        let parts: Vec<_> = output
            .event_intents
            .iter()
            .filter(|event| event.event_name == "deploy.answer")
            .collect();
        assert_eq!(parts.len(), signed.len().div_ceil(ANSWER_PART_BYTES));
        for (index, (part, bytes)) in parts
            .iter()
            .zip(signed.chunks(ANSWER_PART_BYTES))
            .enumerate()
        {
            let fields = [
                ("data", EventValue::Data(bytes.to_vec())),
                (
                    "module_release_id",
                    EventValue::Data(signed[36..68].to_vec()),
                ),
                ("nitro_epoch", EventValue::U64(0)),
                ("operator", EventValue::Data(vec![0x22; 32])),
                ("part", EventValue::U64(index as u64 + 1)),
                ("parts", EventValue::U64(parts.len() as u64)),
            ]
            .map(|(name, value)| EventField {
                name: name.into(),
                value,
            });
            assert_eq!(part.fields_binary, encode_event_fields(&fields).unwrap());
        }
    }

    #[test]
    fn deploy_answer_takes_only_the_signed_answer_and_keeps_its_signed_fields() {
        let frame = success_input(&[0x62; 66]);
        let input = avm_contract_sdk::decode_message_input(&frame).unwrap();
        let sent: Value = serde_json::from_slice(&input.message.body()[4..]).unwrap();
        let Some(StateUpdate::FullReplace(state)) = process(input).unwrap().state_update else {
            panic!("receipt state")
        };
        let receipts: Vec<Value> = serde_json::from_slice(&state[32..]).unwrap();
        let mut expected = sent.clone();
        expected["order"] = 7.into();
        expected["wallet"] = serde_json::json!({"dapp_id": hex_string(&[0x11; 32]),
            "account_id": hex_string(&[0x22; 32])});
        expected["module_pubkey"] = hex_string(&[0x33; 32]).into();
        assert_eq!(receipts, vec![expected.clone()]);
        let mut short_sig = sent.clone();
        short_sig["answer_sig"] = hex_string(&[0x44; 63]).into();
        let mut unsigned = sent.clone();
        unsigned.as_object_mut().unwrap().remove("answer_sig");
        // The historical five-field input repeats the signed fields outside the signature.
        for value in [expected, short_sig, unsigned] {
            let frame = input_frame("tee.deploy_answer_v2", &value);
            assert!(process(avm_contract_sdk::decode_message_input(&frame).unwrap()).is_none());
        }
    }

    #[test]
    fn relay_sends_a_json_object_body_as_its_bytes() {
        let destination = format!("{}:{}", "11".repeat(32), "55".repeat(32));
        let inner = serde_json::json!({"evidence": {"v": 1}, "binding": {"v": 1}});
        for body in [
            inner.clone(),
            Value::String(hex_string(&serde_json::to_vec(&inner).unwrap())),
        ] {
            let value = serde_json::json!({"destination": destination, "method": "tee.verify",
                "body": body, "shells": 0, "fuel": 7});
            let frame = input_frame("stand.relay", &value);
            let output = process(avm_contract_sdk::decode_message_input(&frame).unwrap()).unwrap();
            let [sent] = output.outbound_intents.as_slice() else {
                panic!("one relayed message");
            };
            assert_eq!(sent.body, bytes(&serde_json::to_vec(&inner).unwrap()));
            assert_eq!(sent.method_id, selector("tee.verify"));
            assert_eq!(sent.fuel_fee_shells, 7);
        }
    }

    #[test]
    fn a_module_wallet_writes_its_registration_over_the_first_112_bytes_of_its_answer() {
        let nitro = format!("{}:{}", "11".repeat(32), "55".repeat(32));
        // The double's own address in `input_frame`.
        let own = serde_json::json!({"dapp_id": hex_string(&[0x11; 32]), "account_id": hex_string(&[0x44; 32])});
        let verified = |sender: &str, evidence: &str, operator: u8, epoch: u64| {
            let id = hex_string(&[operator; 32]);
            serde_json::json!({"_sender": sender, "evidence": evidence, "nitro_epoch": epoch,
                "submitter": own, "binding": {"owner_contract": {"dapp_id": id, "account_id": id}},
                "tee": {"release_id": hex_string(&[0x77; 32])},
                "module_wallet": {"wallet_id": hex_string(&[0x88; 32]), "generation": 0x0304}})
        };
        let relayed = |receipts: &[Value], body: &[u8]| {
            let value = serde_json::json!({"destination": nitro, "method": "tee.deploy_answer_v2",
                "body": hex_string(body), "shells": 0});
            let frame = input_frame("stand.relay", &value);
            let state = [[0; 32].as_slice(), &serde_json::to_vec(receipts).unwrap()].concat();
            let mut input = avm_contract_sdk::decode_message_input(&frame).unwrap();
            input.state = &state;
            process(input)
        };
        let answer = [[0xff; 112].as_slice(), b"answer"].concat();
        let mut submitted = verified(&nitro, "module", 1, 2);
        submitted["submitter"]["account_id"] = hex_string(&[9; 32]).into();
        for receipts in [
            vec![],
            vec![verified(&nitro, "none", 1, 2)],
            vec![verified("another verifier contract", "module", 1, 2)],
            vec![submitted],
        ] {
            let output = relayed(&receipts, &answer).unwrap();
            assert_eq!(output.status_code, 1003);
            assert!(output.outbound_intents.is_empty());
        }
        let receipts = [
            verified(&nitro, "module", 1, 2),
            verified(&nitro, "module", 3, 0x0102),
            verified(&nitro, "none", 4, 5),
        ];
        assert!(relayed(&receipts, &answer[..111]).is_none());
        let output = relayed(&receipts, &answer).unwrap();
        assert_eq!(
            output.outbound_intents[0].body,
            [
                [3; 32].as_slice(),
                &[0x77; 32],
                &[2, 1, 0, 0, 0, 0, 0, 0],
                &[0x88; 32],
                &[4, 3, 0, 0, 0, 0, 0, 0],
                b"answer"
            ]
            .concat()
        );
    }

    fn hex_string(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn passive_receipts_preserve_body_and_actual_sender_without_events() {
        for method in [
            "tee.verified",
            "deploy.order.success",
            "deploy.order.failure",
        ] {
            let mut frame = success_input(&[0x62; 66]);
            let original_selector = selector("tee.deploy_answer_v2").to_le_bytes();
            let position = frame
                .windows(8)
                .position(|bytes| bytes == original_selector)
                .unwrap();
            frame[position..position + 8].copy_from_slice(&selector(method).to_le_bytes());
            let input = avm_contract_sdk::decode_message_input(&frame).unwrap();
            let mut expected: Value = serde_json::from_slice(&input.message.body()[4..]).unwrap();
            expected["_method"] = method.into();
            expected["_sender"] = format!("{}:{}", "11".repeat(32), "33".repeat(32)).into();
            let output = process(input).unwrap();
            assert!(output.event_intents.is_empty());
            assert!(output.outbound_intents.is_empty());
            let Some(StateUpdate::FullReplace(state)) = output.state_update else {
                panic!("receipt state")
            };
            let receipts: Vec<Value> = serde_json::from_slice(&state[32..]).unwrap();
            assert_eq!(receipts, vec![expected]);
        }
    }

    #[test]
    fn stand_event_emits_the_event_fields_of_market_3_1() {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let market = serde_json::json!({"offer_lifetime_s":300,
            "book_keep":0,"top_up":0,"commission_bp":50});
        let cases = [
            (
                serde_json::json!({"name":"tee.policy","scope":"snp:*:*","effective_at":5,"critical":1}),
                vec![
                    ("critical", EventValue::Data(vec![1])),
                    ("effective_at", EventValue::U64(5)),
                    ("scope", EventValue::Data(b"snp:*:*".to_vec())),
                ],
            ),
            (
                serde_json::json!({"name":"tee.release.admitted","release_id":hex(&[0x12; 32]),
                    "platform":"snp","measurements_sha256":hex(&[0x34; 32])}),
                vec![
                    ("measurements_sha256", EventValue::Data(vec![0x34; 32])),
                    ("platform", EventValue::Data(b"snp".to_vec())),
                    ("release_id", EventValue::Data(vec![0x12; 32])),
                ],
            ),
            (
                serde_json::json!({"name":"tee.release.added","module_release_id":hex(&[0x56; 32]),
                    "snapshot_hash":hex(&[0x78; 32])}),
                vec![
                    ("module_release_id", EventValue::Data(vec![0x56; 32])),
                    ("snapshot_hash", EventValue::Data(vec![0x78; 32])),
                ],
            ),
            (
                serde_json::json!({"name":"tee.verifier.times","challenge_s":300,"registration_s":86400}),
                vec![
                    ("challenge_s", EventValue::U64(300)),
                    ("registration_s", EventValue::U64(86_400)),
                ],
            ),
            (
                serde_json::json!({"name":"tee.params.market","market":market}),
                vec![(
                    "market",
                    EventValue::Data(serde_json::to_vec(&market).unwrap()),
                )],
            ),
        ];
        for (value, fields) in cases {
            let name = value["name"].as_str().unwrap().to_owned();
            let frame = input_frame("stand.event", &value);
            let output = process(avm_contract_sdk::decode_message_input(&frame).unwrap()).unwrap();
            let [event] = output.event_intents.as_slice() else {
                panic!("one event")
            };
            let fields: Vec<EventField> = fields
                .into_iter()
                .map(|(name, value)| EventField {
                    name: name.into(),
                    value,
                })
                .collect();
            assert_eq!(event.event_name, name);
            assert_eq!(event.event_class, selector(&name));
            assert_eq!(event.kind, EventKind::External);
            assert_eq!(event.topics, vec![[[0x11; 32], [0x44; 32]].concat()]);
            assert_eq!(event.fields_binary, encode_event_fields(&fields).unwrap());
            assert!(output.outbound_intents.is_empty());
        }
        for value in [
            serde_json::json!({"name":"tee.policy","scope":"snp:*:*","effective_at":5,"critical":2}),
            serde_json::json!({"name":"tee.policy","scope":"x".repeat(65),"effective_at":5,"critical":0}),
            serde_json::json!({"name":"tee.release.admitted","release_id":"12","platform":"snp",
                "measurements_sha256":hex(&[0x34; 32])}),
            serde_json::json!({"name":"tee.release.added","module_release_id":"56",
                "snapshot_hash":hex(&[0x78; 32])}),
            serde_json::json!({"name":"tee.release.added","module_release_id":hex(&[0x56; 32])}),
            serde_json::json!({"name":"tee.verifier.times","challenge_s":300,"registration_s":0}),
            serde_json::json!({"name":"tee.verifier.times","challenge_s":4_294_967_296u64,
                "registration_s":86400}),
            serde_json::json!({"name":"tee.verifier.times","challenge_s":300}),
            serde_json::json!({"name":"tee.params.market","market":"{}"}),
            serde_json::json!({"name":"tee.verified"}),
        ] {
            let frame = input_frame("stand.event", &value);
            assert!(process(avm_contract_sdk::decode_message_input(&frame).unwrap()).is_none());
        }
    }
}
