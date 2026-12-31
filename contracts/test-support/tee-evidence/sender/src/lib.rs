//! TEST ONLY: a sender/receiver standing in for GOSH, code_store and the K1 wallet.
//! It implements no market logic. Python checks every recorded callback's source.
#![forbid(unsafe_code)]
use avm_contract_sdk::*;
use serde_json::{json, Value};

type Result<T> = std::result::Result<T, u32>;
pub struct Sender;
fn method(name: &str) -> u64 {
    u64::from_le_bytes(
        blake3::hash(name.as_bytes()).as_bytes()[..8]
            .try_into()
            .unwrap(),
    )
}
fn bytes(raw: &[u8]) -> Result<&[u8]> {
    let length = u32::from_le_bytes(raw.get(..4).ok_or(1002u32)?.try_into().unwrap()) as usize;
    let body = &raw[4..];
    if length != body.len() {
        return Err(1002);
    }
    Ok(body)
}
fn abi(raw: &[u8]) -> Vec<u8> {
    [(raw.len() as u32).to_le_bytes().as_slice(), raw].concat()
}
fn text<'a>(v: &'a Value, field: &str) -> Result<&'a str> {
    v[field].as_str().ok_or(1002)
}
fn address(raw: &str) -> Result<AccountAddress> {
    let (dapp, account) = raw.split_once(':').ok_or(1002u32)?;
    Ok(AccountAddress {
        dapp_id: hex::decode(dapp)
            .map_err(|_| 1002u32)?
            .try_into()
            .map_err(|_| 1002u32)?,
        account_id: hex::decode(account)
            .map_err(|_| 1002u32)?
            .try_into()
            .map_err(|_| 1002u32)?,
    })
}
fn address_bytes(a: AccountAddress) -> Vec<u8> {
    [a.dapp_id.as_slice(), a.account_id.as_slice()].concat()
}
fn raw_send(raw: &[u8]) -> Result<(AccountAddress, u64, u64, u64, Vec<u8>)> {
    // Destination, method, SHELL value, FUEL reserve, then the exact message body.
    let (header, body) = raw.split_at_checked(88).ok_or(1002u32)?;
    let destination = AccountAddress {
        dapp_id: header[..32].try_into().unwrap(),
        account_id: header[32..64].try_into().unwrap(),
    };
    let method_id = u64::from_le_bytes(header[64..72].try_into().unwrap());
    let shells = u64::from_le_bytes(header[72..80].try_into().unwrap());
    let fuel = u64::from_le_bytes(header[80..88].try_into().unwrap());
    Ok((destination, method_id, shells, fuel, body.to_vec()))
}
fn success(input: &MessageInput<'_>, state: Vec<u8>) -> MessageOutput {
    if input.required_state_output_mode == StateOutputMode::DataPatchList {
        MessageOutput::success(StateUpdate::DataPatchList(vec![StatePatch {
            offset: 0,
            old_len: input.state.len() as u32,
            new_bytes: state,
        }]))
    } else {
        MessageOutput::success(StateUpdate::FullReplace(state))
    }
}
impl Contract for Sender {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        initialize(&input).unwrap_or_else(MessageOutput::failure)
    }
    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        process(&input).unwrap_or_else(MessageOutput::failure)
    }
}
fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput> {
    let deploy = input.deploy().map_err(|_| 1002u32)?;
    let raw = deploy.init_data();
    let (key, parent) = match raw.len() {
        // The GOSH double initializes with its external signing key.
        32 => (raw, [0; 64]),
        // The K1 code store and wallet doubles both use the eleven market package IDs.
        352 => {
            let owner = deploy.owner_id();
            let parent = [owner, owner].concat().try_into().map_err(|_| 1002u32)?;
            let key = match deploy.salt() {
                b"code_store" => &[0; 32][..],
                key if key.len() == 32 => key,
                _ => return Err(1002),
            };
            (key, parent)
        }
        _ => return Err(1002),
    };
    Ok(success(input, abi(&[key, &parent, b"{}"].concat())))
}
fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    let state = bytes(input.state)?;
    if state.len() < 98 {
        return Err(1002);
    }
    let id = input.message.method_id();
    if id == method("receive") {
        return Ok(success(input, input.state.to_vec()));
    }
    if id == method("test.operational_key") {
        // The key event of a K1 wallet; Python encodes its fields.
        let Caller::Internal(parent) = input.caller else {
            return Err(1001);
        };
        if state[32..96] != address_bytes(parent) {
            return Err(1001);
        }
        let mut out = success(input, input.state.to_vec());
        out.event_intents.push(EventIntent {
            input_index: 0,
            kind: EventKind::Internal,
            event_class: method("tee.wallet.operational_key"),
            event_name: "tee.wallet.operational_key".into(),
            topics: vec![address_bytes(input.destination)],
            fields_binary: bytes(input.message.body())?.to_vec(),
        });
        return Ok(out);
    }
    // The raw command, after the address of the wallet whose key event the message carries.
    let read = id == method("test.send_read");
    let raw = read || id == method("test.send_raw");
    if raw || id == method("test.send") {
        let authorized = match input.caller {
            Caller::External(key) => state[..32] == key && key != [0; 32],
            Caller::Internal(parent) => state[32..96] == address_bytes(parent),
        };
        if !authorized {
            return Err(1001);
        }
        let mut command = bytes(input.message.body())?;
        let mut reads = vec![];
        if read {
            let (source, rest) = command.split_at_checked(64).ok_or(1002u32)?;
            command = rest;
            reads.push(EventReadEntry {
                outbound_index: 0,
                reads: vec![InternalEventReadRequest {
                    source: AccountAddress {
                        dapp_id: source[..32].try_into().unwrap(),
                        account_id: source[32..].try_into().unwrap(),
                    },
                    event_class: method("tee.wallet.operational_key"),
                }],
            });
        }
        let (destination, method_id, shells, fuel, body) = if raw {
            raw_send(command)?
        } else {
            let v: Value = serde_json::from_slice(command).map_err(|_| 1002u32)?;
            let body = if let Some(value) = v.get("json_body") {
                abi(&serde_json::to_vec(value).map_err(|_| 1002u32)?)
            } else {
                hex::decode(text(&v, "body")?).map_err(|_| 1002u32)?
            };
            (
                address(text(&v, "destination")?)?,
                v["method"].as_u64().ok_or(1002u32)?,
                v["shells"].as_u64().ok_or(1002u32)?,
                v["fuel"].as_u64().ok_or(1002u32)?,
                body,
            )
        };
        let mut out = success(input, input.state.to_vec());
        out.outbound_event_reads = reads;
        out.outbound_intents.push(OutboundIntent {
            input_index: 0,
            destination,
            method_id,
            body,
            fuel_fee_shells: fuel.into(),
            extra: if shells == 0 {
                vec![]
            } else {
                vec![CurrencyAmount {
                    currency_id: 2,
                    amount: shells.into(),
                }]
            },
        });
        return Ok(out);
    }
    if [
        "tee.verified",
        "deploy.order.success",
        "deploy.order.failure",
    ]
    .iter()
    .any(|name| method(name) == id)
    {
        let Caller::Internal(source) = input.caller else {
            return Err(1001);
        };
        let body: Value =
            serde_json::from_slice(bytes(input.message.body())?).map_err(|_| 1002u32)?;
        let value = json!({"source":format!("{}:{}",hex::encode(source.dapp_id),hex::encode(source.account_id)),
                           "method":id,"body":body});
        let payload = serde_json::to_vec(&value).map_err(|_| 1002u32)?;
        return Ok(success(input, abi(&[&state[..96], &payload].concat())));
    }
    Err(1002)
}
#[cfg(target_arch = "wasm32")]
avm_contract_sdk::export_message_contract!(Sender, arena_bytes = 4_194_304);
