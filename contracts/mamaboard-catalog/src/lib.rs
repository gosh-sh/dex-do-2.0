#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use avm_contract_sdk::*;
use common::{addr, respond, Out, Result};
use tee_market_api::codec::body_bytes;
use tee_market_api::mamaboard::{
    decode_series, initial_reset, pack_series, series_class, series_of, Series, CHANCES_PPB,
    MAX_SERIES, PRICES, SERIES_BYTES, SERIES_EVENT, SERIES_LEVELS,
};
use tee_market_api::{event, k1, method, status, Hash, Reader, ROLE_MAMABOARD_CATALOG};

/// SDK event ID of `tee.mamaboard.series` for the external event.
const SERIES_EVENT_ID: u64 = 0xd3fe_592d_6453_2e2f;
/// Role byte, GOSH account ID and code lock, followed by consecutive series.
const HEADER_BYTES: usize = 1 + 32 + 1;
const INITIAL_SERIES: u8 = series_of(PRICES.len() as u8);

pub struct MamaboardCatalog;

impl Contract for MamaboardCatalog {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, initialize(&input))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, process(&input))
    }
}

fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if !input.state.is_empty() {
        return Err(status::MALFORMED);
    }
    let deploy = input.deploy().map_err(|_| status::MALFORMED)?;
    let gosh = deploy.owner_id();
    let shared = common::k1::shared(deploy.init_data(), gosh).ok_or(status::MALFORMED)?;
    // K2 publishes an unused external copy. The usable account is deployed
    // by the GOSH multisig at the full K1 address.
    if matches!(input.caller, Caller::Internal(_)) {
        common::from_dapp_root(input)?;
        if addr(input.destination) != k1::mamaboard_catalog(&shared) {
            return Err(status::UNAUTHORIZED);
        }
    }

    let mut state = vec![ROLE_MAMABOARD_CATALOG];
    state.extend_from_slice(&gosh);
    state.push(0);
    let mut out = Out::new();
    for (index, (prices, chances)) in PRICES
        .as_chunks::<{ SERIES_LEVELS as usize }>()
        .0
        .iter()
        .zip(CHANCES_PPB.as_chunks::<{ SERIES_LEVELS as usize }>().0)
        .enumerate()
    {
        let first = index as u8 * SERIES_LEVELS + 1;
        let levels: Series = core::array::from_fn(|i| {
            (prices[i] as u64, chances[i], initial_reset(first + i as u8))
        });
        let packed = pack_series(&levels);
        state.extend_from_slice(&packed);
        publish(&mut out, index as u8 + 1, &packed);
    }
    Ok(out.finish_raw(state))
}

fn publish(out: &mut Out, series: u8, packed: &[u8]) {
    for (kind, class, fields) in [
        (
            EventKind::Internal,
            series_class(series),
            common::event_fields(&[("levels", EventValue::Data(packed.to_vec()))]),
        ),
        (
            EventKind::External,
            SERIES_EVENT_ID,
            common::event_fields(&[
                ("levels", EventValue::Data(packed.to_vec())),
                ("series", EventValue::U64(u64::from(series))),
            ]),
        ),
    ] {
        out.events.push(EventIntent {
            input_index: 0,
            kind,
            event_class: class,
            event_name: SERIES_EVENT.into(),
            topics: Vec::new(),
            fields_binary: fields,
        });
    }
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if input.message.is_deploy() {
        return Err(status::MALFORMED);
    }
    let mut reader = Reader::new(input.state);
    if reader.get::<u8>() != Ok(ROLE_MAMABOARD_CATALOG) {
        return Err(status::MALFORMED);
    }
    let gosh: Hash = reader.get().map_err(|_| status::MALFORMED)?;
    let locked: bool = reader.get().map_err(|_| status::MALFORMED)?;
    let method = input.message.method_id();
    let body = input.message.body();
    if method == method::RECEIVE && !input.message.is_callback() {
        common::empty_json(body)?;
        return Ok(unchanged(input));
    }
    if input.destination.dapp_id != gosh {
        return Err(status::UNAUTHORIZED);
    }
    common::from_dapp_root(input)?;
    if method == method::CODE_UPGRADE {
        return upgrade(input, locked);
    }

    let len = input.state.len() - HEADER_BYTES;
    let series_count = len / SERIES_BYTES;
    if !(usize::from(INITIAL_SERIES)..=usize::from(MAX_SERIES)).contains(&series_count)
        || !len.is_multiple_of(SERIES_BYTES)
    {
        return Err(status::MALFORMED);
    }
    let mut out = Out::new();
    match method {
        method::MAMABOARD_SET_SERIES => {
            let raw = body_bytes(body).map_err(|_| status::MALFORMED)?;
            let (&series, packed) = raw.split_first().ok_or(status::MALFORMED)?;
            if usize::from(series) > series_count + 1 || decode_series(series, packed).is_none() {
                return Err(status::MALFORMED);
            }
            let offset = HEADER_BYTES + (usize::from(series) - 1) * SERIES_BYTES;
            let end = offset + SERIES_BYTES;
            if input.state.get(offset..end) == Some(packed) {
                return Ok(unchanged(input));
            }
            let mut state = input.state.to_vec();
            if offset == state.len() {
                state.extend_from_slice(packed);
            } else {
                state[offset..end].copy_from_slice(packed);
            }
            publish(&mut out, series, packed);
            Ok(out.finish_raw(state))
        }
        method::LOCK_CODE => {
            common::empty_json(body)?;
            if locked {
                return Ok(unchanged(input));
            }
            let mut state = input.state.to_vec();
            state[HEADER_BYTES - 1] = 1;
            out.event(
                event::CODE_LOCKED,
                &[addr(input.destination)],
                &[(
                    "selected_code_id",
                    EventValue::Data(input.selected_code_id.to_vec()),
                )],
            );
            Ok(out.finish_raw(state))
        }
        _ => Err(status::MALFORMED),
    }
}

fn unchanged(input: &MessageInput<'_>) -> MessageOutput {
    MessageOutput::success(match input.required_state_output_mode {
        StateOutputMode::FullReplace => StateUpdate::FullReplace(input.state.to_vec()),
        StateOutputMode::DataPatchList => StateUpdate::DataPatchList(Vec::new()),
    })
}

fn upgrade(input: &MessageInput<'_>, locked: bool) -> Result<MessageOutput> {
    if locked {
        return Err(status::UNAUTHORIZED);
    }
    let body = input.message.body();
    if body.len() != 72 || &body[..4] != b"ACUG" || body[68..] != [0; 4] {
        return Err(status::MALFORMED);
    }
    let target_selected_code_id = body[4..36].try_into().map_err(|_| status::MALFORMED)?;
    let expected_code_hash = body[36..68].try_into().map_err(|_| status::MALFORMED)?;
    if target_selected_code_id == [0; 32]
        || target_selected_code_id == input.selected_code_id
        || expected_code_hash == [0; 32]
    {
        return Err(status::MALFORMED);
    }
    let mut out = unchanged(input);
    out.code_upgrade_intent = Some(CodeUpgradeIntent {
        target_selected_code_id,
        expected_code_hash,
    });
    Ok(out)
}

avm_contract_sdk::export_message_contract!(MamaboardCatalog, arena_bytes = 1_048_576);

#[cfg(test)]
mod tests;
