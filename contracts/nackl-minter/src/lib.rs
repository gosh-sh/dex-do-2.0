#![forbid(unsafe_code)]

use avm_contract_sdk::{
    owner_key, set_owner_key, Caller, Contract, CurrencyAmount, EventValue, MessageInput,
    MessageOutput, StateOutputMode, StateUpdate,
};
use common::{addr, args, avm, respond, Out, Result};
use tee_market_api::{
    method, status, Address, Decode, DecodeError, Encode, Reader, NACKL_CURRENCY_ID,
};

const MINTER_SET_ROOT: u64 = 0x6520c855bd12db86;
const MINTER_LOCK_ROOT: u64 = 0xd2accf9202fba9ac;
const MINTER_MINT: u64 = 0xc4db2a1a22cdefc6;
/// `mining_root.nackl_minted`: the minted NACKL goes back to the root with `{to, amount}`.
const ROOT_NACKL_MINTED: u64 = 0x37baca97fa3e9ab5;
const OWNER_KEY_OFFSET: u32 = 0;
const ROOT_START: usize = 32;
const LOCK_OFFSET: usize = ROOT_START + 64;
const STATE_LEN: usize = LOCK_OFFSET + 1;
const NO_ROOT: Address = Address([0; 64]);
const SALT: &[u8] = b"nackl.minter";
const MINT_UNAVAILABLE: u32 = 2001;

struct MintRequest {
    to: Address,
    amount: u128,
}

impl Encode for MintRequest {
    fn encode(&self, out: &mut Vec<u8>) {
        self.to.encode(out);
        self.amount.encode(out);
    }
}

impl Decode for MintRequest {
    fn decode(reader: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        Ok(Self {
            to: reader.get()?,
            amount: reader.get()?,
        })
    }
}

pub struct NacklMinter;

impl Contract for NacklMinter {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, initialize(&input))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, process(&input, false).map(|(output, _)| output))
    }
}

#[cfg(feature = "system-mint")]
impl avm_contract_sdk::MintContract for NacklMinter {
    fn process_mint_message(input: MessageInput<'_>) -> (MessageOutput, Vec<CurrencyAmount>) {
        match process(&input, true) {
            Ok((output, mints)) => {
                let output = respond(&input, Ok(output));
                if output.status_code == 0 {
                    (output, mints)
                } else {
                    (output, Vec::new())
                }
            }
            Err(code) => (MessageOutput::failure(code), Vec::new()),
        }
    }
}

fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    let deploy = input.deploy().map_err(|_| status::MALFORMED)?;
    if !input.state.is_empty()
        || !deploy.init_data().is_empty()
        || !deploy.ui_name().is_empty()
        || deploy.salt() != SALT
        || deploy.owner_id() == [0; 32]
        || input.destination.dapp_id != input.destination.account_id
    {
        return Err(status::MALFORMED);
    }
    let mut state = [0; STATE_LEN];
    set_owner_key(&mut state, OWNER_KEY_OFFSET, deploy.owner_id())
        .map_err(|_| status::MALFORMED)?;
    Ok(Out::new().finish_raw(state.to_vec()))
}

fn process(
    input: &MessageInput<'_>,
    mint_supported: bool,
) -> Result<(MessageOutput, Vec<CurrencyAmount>)> {
    if input.message.method_id() == method::CODE_UPGRADE {
        return Err(status::UNAUTHORIZED);
    }
    if input.message.is_deploy() || input.message.is_callback() {
        return Err(status::MALFORMED);
    }

    let mut state: [u8; STATE_LEN] = input.state.try_into().map_err(|_| status::MALFORMED)?;
    let owner = owner_key(&state, OWNER_KEY_OFFSET).ok_or(status::MALFORMED)?;
    let root = Address(
        state[ROOT_START..LOCK_OFFSET]
            .try_into()
            .map_err(|_| status::MALFORMED)?,
    );
    let locked = state[LOCK_OFFSET] == 1;

    let mut out = Out::new();
    let mut mints = Vec::new();
    let me = addr(input.destination);
    let body = input.message.body();

    match input.message.method_id() {
        MINTER_SET_ROOT => {
            if input.caller != Caller::External(owner) || locked {
                return Err(status::UNAUTHORIZED);
            }
            common::shell_only(input.message.extra())?;
            let root: Address = args(body)?;
            if !valid_address(root) {
                return Err(status::MALFORMED);
            }
            state[ROOT_START..LOCK_OFFSET].copy_from_slice(&root.0);
            root_event(&mut out, me, "tee.minter.root_set", root);
        }
        MINTER_LOCK_ROOT => {
            if input.caller != Caller::External(owner) {
                return Err(status::UNAUTHORIZED);
            }
            common::shell_only(input.message.extra())?;
            common::empty_json(body)?;
            if !locked {
                state[LOCK_OFFSET] = 1;
                root_event(&mut out, me, "tee.minter.root_locked", root);
            }
        }
        MINTER_MINT => {
            if root == NO_ROOT || input.caller != Caller::Internal(avm(root)) {
                return Err(status::UNAUTHORIZED);
            }
            common::shell_only(input.message.extra())?;
            let MintRequest { to, amount } = args(body)?;
            if amount == 0 || !valid_address(to) {
                return Err(status::MALFORMED);
            }
            if !mint_supported {
                return Err(MINT_UNAVAILABLE);
            }
            let value = CurrencyAmount {
                currency_id: NACKL_CURRENCY_ID,
                amount,
            };
            mints.push(value);
            out.send(
                root,
                ROOT_NACKL_MINTED,
                vec![value],
                MintRequest { to, amount }.to_body(),
            );
            out.event(
                "tee.minter.minted",
                &[me],
                &[
                    ("amount", EventValue::U128(amount)),
                    ("to", EventValue::Address(avm(to))),
                ],
            );
        }
        method::RECEIVE => {
            common::shell_only(input.message.extra())?;
            common::empty_json(body)?;
        }
        _ => return Err(status::MALFORMED),
    }

    let output = if input.required_state_output_mode == StateOutputMode::DataPatchList
        && state == input.state
    {
        out.finish_update(StateUpdate::DataPatchList(Vec::new()))
    } else {
        out.finish_raw(state.to_vec())
    };
    Ok((output, mints))
}

fn valid_address(address: Address) -> bool {
    address.dapp_id() != [0; 32] && address.account_id() != [0; 32]
}

fn root_event(out: &mut Out, me: Address, name: &str, root: Address) {
    out.event(name, &[me], &[("root", EventValue::Address(avm(root)))]);
}

#[cfg(all(target_arch = "wasm32", not(feature = "system-mint")))]
avm_contract_sdk::export_message_contract!(NacklMinter, arena_bytes = 1_048_576);

#[cfg(all(target_arch = "wasm32", feature = "system-mint"))]
avm_contract_sdk::export_mint_contract!(NacklMinter, arena_bytes = 1_048_576);

#[cfg(test)]
mod tests;
