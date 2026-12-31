#![forbid(unsafe_code)]
//! Test-only stateless core measurement adapter, NOT a deployable verifier.
//! The harness supplies synthetic policy/cache/context. It establishes neither
//! ingress authority nor challenge consumption and embeds no trust roots.
use avm_contract_sdk::{Contract, MessageInput, MessageOutput, StateUpdate};
#[cfg(feature = "collateral")]
use tee_miner_verifier::{
    decode_cached_call, decode_preparation_call, prepare_call, verify_cached_call,
};
use tee_miner_verifier::{decode_call, verify_call, VerifyError};

struct BoundsCaller;

impl Contract for BoundsCaller {
    fn init(_: MessageInput<'_>) -> MessageOutput {
        MessageOutput::failure(1204)
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        let result = call(input);
        match result {
            Ok(bytes) => {
                // The declared state type is ABI bytes, as in the other native callers.
                let mut state = (bytes.len() as u32).to_le_bytes().to_vec();
                state.extend_from_slice(&bytes);
                MessageOutput::success(StateUpdate::FullReplace(state))
            }
            Err(error) => MessageOutput::failure(1200 + error as u32),
        }
    }
}

fn call(input: MessageInput<'_>) -> Result<Vec<u8>, VerifyError> {
    let body = input.message.body();
    let (length, payload) = body
        .split_at_checked(4)
        .ok_or(VerifyError::MalformedInput)?;
    if u32::from_le_bytes(length.try_into().unwrap()) as usize != payload.len() {
        return Err(VerifyError::MalformedInput);
    }
    let now = u64::from(input.context.block_time);
    match input.message.method_id() {
        0x6235_8d14_c7b3_59ea => serde_json::to_vec(&verify_call(&decode_call(payload)?, now)?),
        #[cfg(feature = "collateral")]
        0xcf29_2f92_24e5_d70c => {
            serde_json::to_vec(&prepare_call(&decode_preparation_call(payload)?, now)?)
        }
        #[cfg(feature = "collateral")]
        0xb2b2_81ac_4aab_23c3 => {
            serde_json::to_vec(&verify_cached_call(&decode_cached_call(payload)?, now)?)
        }
        _ => return Err(VerifyError::UnsupportedEvidence),
    }
    .map_err(|_| VerifyError::MalformedInput)
}

avm_contract_sdk::export_message_contract!(BoundsCaller);
