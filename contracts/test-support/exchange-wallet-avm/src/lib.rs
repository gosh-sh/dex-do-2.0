#![forbid(unsafe_code)]

use avm_contract_sdk::*;

pub const SEND: u64 = 0x2fb9bf423720ec7d;
/// Test stand only: advance real accepted-message blocks without CLI polling.
pub const TICK: u64 = 0xae3fb305d79e9f2e;
pub const RECEIVE: u64 = 0x83743a0f684ca989;

const MAGIC: &[u8; 5] = b"EWAL\x01";
pub const KEY_OFFSET: usize = 5;
const STATE_LEN: usize = 45;
const MAX_EXTRA: usize = 16;

type Result<T> = std::result::Result<T, u32>;
const UNAUTHORIZED: u32 = 1100;
const BAD_ARGS: u32 = 1200;
const BAD_STATE: u32 = 1201;
const UNSUPPORTED: u32 = 1202;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub key: [u8; 32],
    pub nonce: u64,
}

impl State {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(STATE_LEN);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&self.key);
        b.extend_from_slice(&self.nonce.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != STATE_LEN || &b[..KEY_OFFSET] != MAGIC {
            return Err(BAD_STATE);
        }
        let key: [u8; 32] = b[KEY_OFFSET..KEY_OFFSET + 32].try_into().unwrap();
        let nonce = u64::from_le_bytes(b[KEY_OFFSET + 32..].try_into().unwrap());
        Ok(State { key, nonce })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Send {
    pub destination: AccountAddress,
    pub fuel: u128,
    pub method: u64,
    pub extra: Vec<CurrencyAmount>,
    pub body: Vec<u8>,
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() < n {
            return Err(BAD_ARGS);
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
}

impl Send {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(110 + self.body.len());
        b.extend_from_slice(&self.destination.dapp_id);
        b.extend_from_slice(&self.destination.account_id);
        b.extend_from_slice(&self.fuel.to_le_bytes());
        b.extend_from_slice(&self.method.to_le_bytes());
        b.push(self.extra.len() as u8);
        for a in &self.extra {
            b.extend_from_slice(&a.currency_id.to_le_bytes());
            b.extend_from_slice(&a.amount.to_le_bytes());
        }
        b.extend_from_slice(&(self.body.len() as u32).to_le_bytes());
        b.extend_from_slice(&self.body);
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader { b };
        let destination = AccountAddress {
            dapp_id: r.array()?,
            account_id: r.array()?,
        };
        let fuel = u128::from_le_bytes(r.array()?);
        let method = u64::from_le_bytes(r.array()?);
        let count = r.array::<1>()?[0] as usize;
        if count > MAX_EXTRA {
            return Err(BAD_ARGS);
        }
        let mut extra = Vec::with_capacity(count);
        for _ in 0..count {
            let currency_id = u32::from_le_bytes(r.array()?);
            let amount = u128::from_le_bytes(r.array()?);
            if amount == 0
                || extra
                    .last()
                    .is_some_and(|p: &CurrencyAmount| p.currency_id >= currency_id)
            {
                return Err(BAD_ARGS);
            }
            extra.push(CurrencyAmount {
                currency_id,
                amount,
            });
        }
        let len = u32::from_le_bytes(r.array()?) as usize;
        let body = r.take(len)?.to_vec();
        if !r.b.is_empty() || destination.account_id == [0; 32] {
            return Err(BAD_ARGS);
        }
        Ok(Send {
            destination,
            fuel,
            method,
            extra,
            body,
        })
    }
}

pub struct ExchangeWallet;

impl Contract for ExchangeWallet {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        respond(initialize(&input))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        respond(process(&input))
    }
}

fn respond(r: Result<MessageOutput>) -> MessageOutput {
    r.unwrap_or_else(MessageOutput::failure)
}

fn success(state: &State) -> MessageOutput {
    MessageOutput::success(StateUpdate::FullReplace(state.encode()))
}

fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput> {
    if !input.state.is_empty() {
        return Err(BAD_STATE);
    }
    let deploy = input.deploy().map_err(|_| BAD_ARGS)?;
    let key: [u8; 32] = deploy.init_data().try_into().map_err(|_| BAD_ARGS)?;
    if key == [0; 32] || deploy.owner_id() != key {
        return Err(BAD_ARGS);
    }
    Ok(success(&State { key, nonce: 0 }))
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    if input.message.is_deploy() || input.message.is_callback() {
        return Err(UNSUPPORTED);
    }
    let mut state = State::decode(input.state)?;
    match input.message.method_id() {
        RECEIVE => Ok(success(&state)),
        TICK => {
            match input.message {
                CanonicalMessage::External(m)
                    if input.caller == Caller::External(state.key) && m.nonce > state.nonce =>
                {
                    state.nonce = m.nonce;
                }
                CanonicalMessage::Internal(m)
                    if m.source == input.destination
                        && input.caller == Caller::Internal(input.destination) => {}
                _ => return Err(UNAUTHORIZED),
            }
            let target = u32::from_le_bytes(input.message.body().try_into().map_err(|_| BAD_ARGS)?);
            if target > input.context.block_seq_no.saturating_add(4000) {
                return Err(BAD_ARGS);
            }
            let mut out = success(&state);
            if input.context.block_seq_no < target {
                out.outbound_intents.push(OutboundIntent {
                    input_index: 0,
                    destination: input.destination,
                    fuel_fee_shells: 0,
                    extra: Vec::new(),
                    method_id: TICK,
                    body: target.to_le_bytes().to_vec(),
                });
            }
            Ok(out)
        }
        SEND => {
            let CanonicalMessage::External(m) = input.message else {
                return Err(UNAUTHORIZED);
            };
            if input.caller != Caller::External(state.key) || m.nonce <= state.nonce {
                return Err(UNAUTHORIZED);
            }
            let s = Send::decode(input.message.body())?;
            state.nonce = m.nonce;
            let mut out = success(&state);
            out.outbound_intents.push(OutboundIntent {
                input_index: 0,
                destination: s.destination,
                fuel_fee_shells: s.fuel,
                extra: s.extra,
                method_id: s.method,
                body: s.body,
            });
            Ok(out)
        }
        _ => Err(UNSUPPORTED),
    }
}

#[cfg(target_arch = "wasm32")]
avm_contract_sdk::export_message_contract!(ExchangeWallet, arena_bytes = 1_048_576);

#[cfg(test)]
mod tests;
