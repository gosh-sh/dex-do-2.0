#![forbid(unsafe_code)]

use avm_contract_sdk::*;

mod ids;
mod wire;
use ids::*;
use wire::{Decode, Encode, Reader};

type Result<T> = std::result::Result<T, u32>;
const BAD_ARGS: u32 = 1200;
const BAD_STATE: u32 = 1201;
const UNAUTHORIZED: u32 = 1100;
const NOT_FOUND: u32 = 1102;
const ALREADY_SIGNED: u32 = 1103;
const QUEUE_FULL: u32 = 1113;
const BAD_NONCE: u32 = 1127;
const BAD_BATCH: u32 = 1128;
const UNSUPPORTED: u32 = 1202;
const INSUFFICIENT: u32 = 1203;
const LIFETIME: u32 = 3601;
const MAX_BODY: usize = 60_000;
const MAX_STATE_BYTES: usize = 250_000;
const MAX_REQUESTS: usize = 160;

type Owner = AccountAddress;
#[derive(Clone, Debug)]
struct Transfer {
    destination: AccountAddress,
    fuel: u128,
    extra: Vec<CurrencyAmount>,
    method: u64,
    body: Vec<u8>,
}
#[derive(Clone, Debug)]
enum Action {
    Transfers {
        nonce: u64,
        items: Vec<Transfer>,
    },
    Owners {
        owners: Vec<Owner>,
        payments: u8,
        administration: u8,
    },
}
#[derive(Clone, Debug)]
struct Request {
    id: u64,
    expires: u32,
    creator: u8,
    mask: u32,
    action: Action,
}
#[derive(Clone, Debug)]
struct Wallet {
    owners: Vec<Owner>,
    payments: u8,
    administration: u8,
    nonce: u64,
    next_id: u64,
    requests: Vec<Request>,
}

pub struct ExchangeMultisig;
impl Contract for ExchangeMultisig {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        match initialize(&input) {
            Ok(wallet) => output(&wallet, 0, 0, Vec::new()),
            Err(code) => MessageOutput::failure(code),
        }
    }
    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        match process(&input).and_then(|out| fit(&input, out)) {
            Ok(out) => out,
            Err(code) => MessageOutput::failure(code),
        }
    }
}

fn fit(input: &MessageInput<'_>, mut out: MessageOutput) -> Result<MessageOutput> {
    if let Some(StateUpdate::FullReplace(state)) = &out.state_update {
        if state.len() > MAX_STATE_BYTES && state.len() > input.state.len() {
            return Err(QUEUE_FULL);
        }
    }
    if input.required_state_output_mode == StateOutputMode::DataPatchList {
        if let Some(StateUpdate::FullReplace(state)) = out.state_update.take() {
            out.state_update = Some(StateUpdate::DataPatchList(patch(input.state, &state)?));
        }
    }
    Ok(out)
}

fn patch(old: &[u8], new: &[u8]) -> Result<Vec<StatePatch>> {
    let prefix = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    let room = old.len().min(new.len()) - prefix;
    let suffix = old
        .iter()
        .rev()
        .zip(new.iter().rev())
        .take(room)
        .take_while(|(a, b)| a == b)
        .count();
    Ok(vec![StatePatch {
        offset: u32::try_from(prefix).map_err(|_| BAD_STATE)?,
        old_len: u32::try_from(old.len() - prefix - suffix).map_err(|_| BAD_STATE)?,
        new_bytes: new[prefix..new.len() - suffix].to_vec(),
    }])
}

fn initialize(input: &MessageInput<'_>) -> Result<Wallet> {
    if !input.state.is_empty() || !input.message.is_deploy() {
        return Err(BAD_ARGS);
    }
    let body = input.message.body();
    if body.len() < 288 || &body[..4] != b"ACDP" {
        return Err(BAD_ARGS);
    }
    let ui = u16::from_le_bytes(body[264..266].try_into().map_err(|_| BAD_ARGS)?) as usize;
    let salt = u16::from_le_bytes(body[266..268].try_into().map_err(|_| BAD_ARGS)?) as usize;
    let len = u32::from_le_bytes(body[268..272].try_into().map_err(|_| BAD_ARGS)?) as usize;
    let start = 288usize
        .checked_add(ui)
        .and_then(|v| v.checked_add(salt))
        .ok_or(BAD_ARGS)?;
    let end = start.checked_add(len).ok_or(BAD_ARGS)?;
    let mut r = Reader::new(body.get(start..end).ok_or(BAD_ARGS)?);
    let owners = wire::owners(&mut r)?;
    let payments = r.u8()?;
    let administration = r.u8()?;
    r.end()?;
    validate_owners(&owners, payments, administration)?;
    Ok(Wallet {
        owners,
        payments,
        administration,
        nonce: 0,
        next_id: 1,
        requests: vec![],
    })
}

fn validate_owners(owners: &[Owner], payments: u8, administration: u8) -> Result<()> {
    if owners.is_empty()
        || owners.len() > 32
        || payments == 0
        || administration == 0
        || usize::from(payments) > owners.len()
        || usize::from(administration) > owners.len()
    {
        return Err(BAD_ARGS);
    }
    for (i, owner) in owners.iter().enumerate() {
        if owners[..i].contains(owner) || owner.account_id == [0; 32] {
            return Err(BAD_ARGS);
        }
    }
    Ok(())
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    if input.message.is_deploy() || input.message.is_callback() {
        return Err(UNSUPPORTED);
    }
    let mut wallet = Wallet::decode(input.state).map_err(|_| BAD_STATE)?;
    let method = input.message.method_id();
    if method == RECEIVE {
        if !matches!(input.caller, Caller::Internal(_)) || !input.message.body().is_empty() {
            return Err(BAD_ARGS);
        }
        return Ok(output(&wallet, 0, 4, vec![]));
    }
    if method == CANONICAL_RECEIVE {
        if !matches!(input.caller, Caller::Internal(_)) {
            return Err(BAD_ARGS);
        }
        return Ok(output(&wallet, 0, 4, vec![]));
    }
    let now = input.context.block_time;
    wallet.cleanup(now);
    let Caller::Internal(caller) = input.caller else {
        return Err(UNAUTHORIZED);
    };
    let owner = wallet
        .owners
        .iter()
        .position(|o| *o == caller)
        .ok_or(UNAUTHORIZED)? as u8;
    if method == SNAPSHOT {
        if !input.message.body().is_empty() {
            return Err(BAD_ARGS);
        }
        return Ok(output(&wallet, 0, 6, vec![]));
    }
    let mut r = Reader::new(input.message.body());
    if method == CONFIRM {
        let id = r.u64()?;
        r.end()?;
        let index = wallet
            .requests
            .iter()
            .position(|q| q.id == id)
            .ok_or(NOT_FOUND)?;
        return vote(input, &mut wallet, index, owner);
    }
    let action = if method == SUBMIT || method == BATCH {
        let nonce = r.u64()?;
        if nonce <= wallet.nonce {
            return Err(BAD_NONCE);
        }
        let count = if method == SUBMIT {
            1
        } else {
            usize::from(r.u8()?)
        };
        if !(1..=5).contains(&count) {
            return Err(BAD_BATCH);
        }
        let mut items = vec![];
        for _ in 0..count {
            items.push(wire::transfer(&mut r)?);
        }
        Action::Transfers { nonce, items }
    } else if method == OWNERS {
        let owners = wire::owners(&mut r)?;
        let payments = r.u8()?;
        let administration = r.u8()?;
        validate_owners(&owners, payments, administration)?;
        Action::Owners {
            owners,
            payments,
            administration,
        }
    } else {
        return Err(UNSUPPORTED);
    };
    r.end()?;
    if wallet
        .requests
        .iter()
        .filter(|q| q.creator == owner)
        .count()
        >= 5
        || wallet.requests.len() >= MAX_REQUESTS
    {
        return Err(QUEUE_FULL);
    }
    let id = wallet.next_id;
    wallet.next_id = id.checked_add(1).ok_or(BAD_STATE)?;
    wallet.requests.push(Request {
        id,
        expires: now.checked_add(LIFETIME).ok_or(BAD_ARGS)?,
        creator: owner,
        mask: 0,
        action,
    });
    let index = wallet.requests.len() - 1;
    vote(input, &mut wallet, index, owner)
}

impl Wallet {
    fn cleanup(&mut self, now: u32) {
        let nonce = self.nonce;
        self.requests.retain(|q| {
            q.expires > now
                && !matches!(q.action,
            Action::Transfers { nonce: n, .. } if n <= nonce)
        });
    }
}

fn vote(
    input: &MessageInput<'_>,
    wallet: &mut Wallet,
    index: usize,
    owner: u8,
) -> Result<MessageOutput> {
    let request = &mut wallet.requests[index];
    let bit = 1u32 << owner;
    if request.mask & bit != 0 {
        return Err(ALREADY_SIGNED);
    }
    request.mask |= bit;
    let threshold = match request.action {
        Action::Transfers { .. } => wallet.payments,
        Action::Owners { .. } => wallet.administration,
    };
    let id = request.id;
    if request.mask.count_ones() < u32::from(threshold) {
        return Ok(output(wallet, id, 1, vec![]));
    }
    let request = wallet.requests.remove(index);
    let mut outbound = vec![];
    match request.action {
        Action::Transfers { nonce, items } => {
            if wallet.nonce.checked_add(1) != Some(nonce) {
                return Err(BAD_NONCE);
            }
            check_balances(input, &items)?;
            wallet.nonce = nonce;
            wallet.cleanup(input.context.block_time);
            for item in items {
                outbound.push(OutboundIntent {
                    input_index: 0,
                    destination: item.destination,
                    fuel_fee_shells: item.fuel,
                    extra: item.extra,
                    method_id: item.method,
                    body: item.body,
                });
            }
        }
        Action::Owners {
            owners,
            payments,
            administration,
        } => {
            wallet.owners = owners;
            wallet.payments = payments;
            wallet.administration = administration;
            wallet.requests.clear();
        }
    }
    Ok(output(wallet, id, 2, outbound))
}

fn check_balances(input: &MessageInput<'_>, items: &[Transfer]) -> Result<()> {
    let mut extra = Vec::<CurrencyAmount>::new();
    for item in items {
        add_amount(&mut extra, 2, item.fuel)?;
        for amount in &item.extra {
            add_amount(&mut extra, amount.currency_id, amount.amount)?;
        }
    }
    for amount in extra {
        if amount.amount
            > input
                .extra
                .iter()
                .find(|a| a.currency_id == amount.currency_id)
                .map_or(0, |a| a.amount)
        {
            return Err(INSUFFICIENT);
        }
    }
    Ok(())
}

fn add_amount(extra: &mut Vec<CurrencyAmount>, currency_id: u32, amount: u128) -> Result<()> {
    if let Some(total) = extra.iter_mut().find(|a| a.currency_id == currency_id) {
        total.amount = total.amount.checked_add(amount).ok_or(INSUFFICIENT)?;
    } else {
        extra.push(CurrencyAmount {
            currency_id,
            amount,
        });
    }
    Ok(())
}

fn output(wallet: &Wallet, id: u64, stage: u64, outbound: Vec<OutboundIntent>) -> MessageOutput {
    let mut out = MessageOutput::success(StateUpdate::FullReplace(wallet.encode()));
    out.outbound_intents = outbound;
    let fields = vec![
        EventField {
            name: "id".into(),
            value: EventValue::U64(id),
        },
        EventField {
            name: "nonce".into(),
            value: EventValue::U64(wallet.nonce),
        },
        EventField {
            name: "stage".into(),
            value: EventValue::U64(stage),
        },
    ];
    out.event_intents.push(EventIntent {
        input_index: 0,
        kind: EventKind::External,
        event_class: 1100,
        event_name: "exchange.operation".into(),
        topics: vec![],
        fields_binary: encode_event_fields(&fields).expect("static bounded event fields"),
    });
    out
}

#[cfg(target_arch = "wasm32")]
avm_contract_sdk::export_message_contract!(ExchangeMultisig, arena_bytes = 8_388_608);

#[cfg(test)]
mod tests;
