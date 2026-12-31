#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "testing")]
extern crate std;

use alloc::vec::Vec;
use avm_contract_sdk::*;
use tee_market_api::{status, Address, Decode, Encode};

#[cfg(feature = "testing")]
pub mod testing;

#[cfg(feature = "crypto")]
pub mod crypto;

pub mod json;

pub mod k1;

#[cfg(feature = "wallet-authority")]
pub mod wallet_authority;
pub mod wire;

pub mod patch;

pub type Result<T> = core::result::Result<T, u32>;

/// Fixed ordinary Wallet receive / deal notification reserve in SHELL base
/// units, measured under AVM 1.2. Larger receiver classes need their own
/// measured reserve and matching funded route (never infer it from DApp ID).
pub const FUEL: u128 = tee_market_api::WALLET_RECEIVER_FUEL;
/// Delivery fee of a chargeable route under the pinned profile, in SHELL base units.
pub const DELIVERY_FEE: u128 = tee_market_api::DELIVERY_FEE;
pub const EVENT_CLASS: u64 = 1300;

pub const MAX_EVENT_BYTES: usize = 500;
pub const MAX_EVENTS_PER_CALL: usize = 256;

/// The capacity of a numbered event part, rounded down to whole records.
pub fn part_capacity(
    name: &str,
    data_name: &str,
    repeated: &[(&str, EventValue)],
    record: usize,
) -> usize {
    let overhead = event_bytes(name, 1, repeated) + data_name.len() + 4 + 8 + 5 + 8;
    (MAX_EVENT_BYTES.saturating_sub(overhead) / record) * record
}

/// Produce numbered events in the same execution. Repeated fields distinguish
/// separate values emitted by one execution (e.g. multiple admitted releases).
pub fn numbered_events(
    name: &str,
    class: u64,
    topic: Address,
    data_name: &str,
    value: &[u8],
    repeated: &[(&str, EventValue)],
    record: usize,
) -> Vec<EventIntent> {
    let capacity = part_capacity(name, data_name, repeated, record);
    assert!(capacity > 0 && value.len().is_multiple_of(record));
    let parts = value.len().div_ceil(capacity).max(1);
    (0..parts)
        .map(|i| {
            let mut fields = repeated.to_vec();
            let start = i * capacity;
            let end = (start + capacity).min(value.len());
            fields.push((data_name, EventValue::Data(value[start..end].to_vec())));
            fields.push(("part", EventValue::U64((i + 1) as u64)));
            fields.push(("parts", EventValue::U64(parts as u64)));
            fields.sort_by_key(|f| f.0);
            EventIntent {
                input_index: 0,
                kind: EventKind::External,
                event_class: class,
                event_name: name.into(),
                topics: alloc::vec![topic.0.to_vec()],
                fields_binary: event_fields(&fields),
            }
        })
        .collect()
}

pub struct Out {
    pub outbound: Vec<OutboundIntent>,
    pub callbacks: Vec<CallbackIntent>,
    pub events: Vec<EventIntent>,
}

pub fn event_bytes(name: &str, topics: usize, fields: &[(&str, EventValue)]) -> usize {
    name.len()
        + 64 * topics
        + fields
            .iter()
            .map(|(n, v)| {
                n.len()
                    + match v {
                        EventValue::U64(_) => 8,
                        EventValue::U128(_) => 16,
                        EventValue::Data(d) => d.len(),
                        EventValue::Address(_) => 64,
                        _ => 0,
                    }
            })
            .sum::<usize>()
}

impl Default for Out {
    fn default() -> Self {
        Self::new()
    }
}

impl Out {
    pub fn new() -> Self {
        Out {
            outbound: Vec::new(),
            callbacks: Vec::new(),
            events: Vec::new(),
        }
    }

    pub fn send(&mut self, to: Address, method_id: u64, extra: Vec<CurrencyAmount>, body: Vec<u8>) {
        self.send_with_fuel(to, method_id, extra, body, FUEL);
    }

    pub fn send_with_fuel(
        &mut self,
        to: Address,
        method_id: u64,
        extra: Vec<CurrencyAmount>,
        body: Vec<u8>,
        fuel: u128,
    ) {
        self.outbound.push(OutboundIntent {
            input_index: 0,
            destination: avm(to),
            fuel_fee_shells: fuel,
            extra,
            method_id,
            body,
        });
    }

    /// A message that asks for a callback, whose handler is the sent method;
    /// Deploy and code-upgrade methods take `wallet.callback`: a handler cannot
    /// be 0, and a successful upgrade-method output requires an upgrade intent.
    pub fn send_with_callback(
        &mut self,
        to: Address,
        method_id: u64,
        extra: Vec<CurrencyAmount>,
        body: Vec<u8>,
        fuel: u128,
    ) {
        let handler_method_id = match method_id {
            0 | CODE_UPGRADE_METHOD_ID => tee_market_api::method::WALLET_CALLBACK,
            m => m,
        };
        self.send_with_handler(to, method_id, extra, body, fuel, handler_method_id);
    }

    /// A message that asks for a callback with the handler `handler_method_id`.
    pub fn send_with_handler(
        &mut self,
        to: Address,
        method_id: u64,
        extra: Vec<CurrencyAmount>,
        body: Vec<u8>,
        fuel: u128,
        handler_method_id: u64,
    ) {
        self.callbacks.push(CallbackIntent {
            outbound_index: self.outbound.len() as u32,
            handler_method_id,
        });
        self.send_with_fuel(to, method_id, extra, body, fuel);
    }

    pub fn receive(&mut self, to: Address, extra: Vec<CurrencyAmount>, fuel: u128) {
        self.send_with_fuel(
            to,
            tee_market_api::method::RECEIVE,
            extra,
            tee_market_api::RECEIVE_BODY.to_vec(),
            fuel,
        );
    }

    pub fn event(&mut self, name: &str, topics: &[Address], fields: &[(&str, EventValue)]) {
        self.events.push(EventIntent {
            input_index: 0,
            kind: EventKind::External,
            event_class: EVENT_CLASS,
            event_name: name.into(),
            topics: topics.iter().map(|a| a.0.to_vec()).collect(),
            fields_binary: event_fields(fields),
        });
    }

    pub fn numbered(
        &mut self,
        name: &str,
        topic: Address,
        data_name: &str,
        value: &[u8],
        repeated: &[(&str, EventValue)],
        record: usize,
    ) -> Result<()> {
        let parts = numbered_events(name, EVENT_CLASS, topic, data_name, value, repeated, record);
        if self.events.len() + parts.len() > MAX_EVENTS_PER_CALL {
            return Err(tee_market_api::status::FULL);
        }
        self.events.extend(parts);
        Ok(())
    }

    pub fn event_parts(&mut self, name: &str, topics: &[Address], fields: &[(&str, EventValue)]) {
        if event_bytes(name, topics.len(), fields) <= MAX_EVENT_BYTES {
            return self.event(name, topics, fields);
        }
        let mut order: Vec<&(&str, EventValue)> = fields.iter().collect();
        order.sort_by_key(|f| event_bytes("", 0, core::slice::from_ref(*f)));
        let mut part: Vec<(&str, EventValue)> = Vec::new();
        for f in order {
            part.push(f.clone());
            if part.len() > 1 && event_bytes(name, topics.len(), &part) > MAX_EVENT_BYTES {
                let last = part.pop();
                part.sort_by_key(|f| f.0);
                self.event(name, topics, &part);
                part = last.into_iter().collect();
            }
        }
        part.sort_by_key(|f| f.0);
        self.event(name, topics, &part);
    }

    pub fn finish<S: Encode>(self, state: &S) -> MessageOutput {
        self.finish_raw(state.to_bytes())
    }

    pub fn finish_raw(self, state: Vec<u8>) -> MessageOutput {
        self.finish_update(StateUpdate::FullReplace(state))
    }

    pub fn finish_update(self, update: StateUpdate) -> MessageOutput {
        let mut out = MessageOutput::success(update);
        out.outbound_intents = self.outbound;
        out.callback_intents = self.callbacks;
        out.event_intents = self.events;
        out
    }
}

pub fn event_fields(fields: &[(&str, EventValue)]) -> Vec<u8> {
    let mut b = Vec::with_capacity(256);
    b.extend_from_slice(&(fields.len() as u16).to_le_bytes());
    b.extend_from_slice(&[0, 0]);
    for (name, value) in fields {
        let mut wide = [0u8; 64];
        let (kind, bytes): (u8, &[u8]) = match value {
            EventValue::U64(v) => {
                wide[..8].copy_from_slice(&v.to_le_bytes());
                (2, &wide[..8])
            }
            EventValue::U128(v) => {
                wide[..16].copy_from_slice(&v.to_le_bytes());
                (4, &wide[..16])
            }
            EventValue::Data(v) => (7, v),
            EventValue::Address(a) => {
                wide[..32].copy_from_slice(&a.dapp_id);
                wide[32..].copy_from_slice(&a.account_id);
                (8, &wide[..])
            }
            _ => (0, &[]),
        };
        b.extend_from_slice(&(name.len() as u16).to_le_bytes());
        b.push(kind);
        b.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        b.extend_from_slice(name.as_bytes());
        b.extend_from_slice(bytes);
    }
    b
}

pub fn avm(a: Address) -> AccountAddress {
    AccountAddress {
        dapp_id: a.dapp_id(),
        account_id: a.account_id(),
    }
}

pub fn addr(a: AccountAddress) -> Address {
    Address::new(a.dapp_id, a.account_id)
}

pub fn args<T: Decode>(body: &[u8]) -> Result<T> {
    T::from_body(body).map_err(|_| status::MALFORMED)
}

/// K4: the native `avm.code_upgrade` body, `ACUG` ++ the target selection ++
/// its expected code hash ++ an empty migration payload, naming a selection
/// other than the running one.
pub fn code_upgrade_intent(input: &MessageInput<'_>) -> Result<CodeUpgradeIntent> {
    let body = input.message.body();
    if body.len() != 72 || &body[..4] != b"ACUG" || body[68..] != [0; 4] {
        return Err(status::MALFORMED);
    }
    let target_selected_code_id: [u8; 32] =
        body[4..36].try_into().map_err(|_| status::MALFORMED)?;
    let expected_code_hash: [u8; 32] = body[36..68].try_into().map_err(|_| status::MALFORMED)?;
    if target_selected_code_id == [0; 32]
        || target_selected_code_id == input.selected_code_id
        || expected_code_hash == [0; 32]
    {
        return Err(status::MALFORMED);
    }
    Ok(CodeUpgradeIntent {
        target_selected_code_id,
        expected_code_hash,
    })
}

/// State and nested values do not have a call's outer ABI bytes argument.
pub fn args_raw<T: Decode>(body: &[u8]) -> Result<T> {
    T::from_bytes(body).map_err(|_| status::MALFORMED)
}

/// Prefix a packed call body with its ABI `bytes` length (G12).
pub fn abi_bytes(raw: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(raw.len() + 4);
    body.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    body.extend_from_slice(raw);
    body
}

pub fn empty_body(body: &[u8]) -> Result<()> {
    if tee_market_api::codec::body_bytes(body).map_or(true, |raw| !raw.is_empty()) {
        Err(status::MALFORMED)
    } else {
        Ok(())
    }
}

pub fn empty_json(body: &[u8]) -> Result<()> {
    match json::abi(body).map(|v| v.kind) {
        Some(json::Kind::Obj(fields)) if fields.is_empty() => Ok(()),
        _ => Err(status::MALFORMED),
    }
}

pub fn dapp(input: &MessageInput<'_>) -> [u8; 32] {
    input.destination.dapp_id
}

pub fn shell(amount: u128) -> Vec<CurrencyAmount> {
    alloc::vec![CurrencyAmount {
        currency_id: tee_market_api::SHELL_CURRENCY_ID,
        amount,
    }]
}

pub fn now(input: &MessageInput<'_>) -> u64 {
    input.context.block_time.into()
}

pub fn amount_of(extra: CurrencyAmounts<'_>, currency_id: u32) -> u128 {
    extra
        .iter()
        .find(|a| a.currency_id == currency_id)
        .map_or(0, |a| a.amount)
}

pub fn shell_only(extra: CurrencyAmounts<'_>) -> Result<()> {
    let mut entries = extra.iter();
    if entries
        .next()
        .is_some_and(|a| a.currency_id != tee_market_api::SHELL_CURRENCY_ID)
        || entries.next().is_some()
    {
        return Err(status::MALFORMED);
    }
    Ok(())
}

/// K1: the first contract of this contract's DApp, `{dapp_id, dapp_id}`: the
/// GOSH multisig in the GOSH DApp, the book in its DApp, the wallet in its.
pub fn dapp_root(input: &MessageInput<'_>) -> Address {
    let d = dapp(input);
    Address::new(d, d)
}

/// Only an ordinary internal message of the first contract of this
/// contract's DApp (K1).
pub fn from_dapp_root(input: &MessageInput<'_>) -> Result<()> {
    match input.caller {
        Caller::Internal(a) if addr(a) == dapp_root(input) && !input.message.is_callback() => {
            Ok(())
        }
        _ => Err(tee_market_api::status::UNAUTHORIZED),
    }
}

/// K1 line 14: a GOSH contract's `init` takes an internal deploy only from the
/// first contract of its DApp; an external deploy is its unused copy (K2),
/// which nobody accepts because it is not at its K1 address.
pub fn deployed_by_dapp_root(input: &MessageInput<'_>) -> Result<()> {
    match input.caller {
        Caller::Internal(a) if addr(a) != dapp_root(input) => {
            Err(tee_market_api::status::UNAUTHORIZED)
        }
        _ => Ok(()),
    }
}

pub fn internal_caller(input: &MessageInput<'_>, code: u32) -> Result<Address> {
    match input.caller {
        Caller::Internal(a) => Ok(addr(a)),
        Caller::External(_) => Err(code),
    }
}

pub const MAX_PATCH_BYTES: usize = 262_144;
pub const MAX_PATCH_RANGES: usize = 512;
/// The AVM account data limit `max_account_data_bytes` of the pinned SDK.
pub const MAX_STATE_BYTES: usize = 4_194_304;

fn patch_bytes(p: &[StatePatch]) -> usize {
    p.iter().map(|x| x.new_bytes.len()).sum()
}

/// The changed ranges of `new` against `old`, as sorted, nonoverlapping patches.
pub fn patches(old: &[u8], new: &[u8]) -> Option<Vec<StatePatch>> {
    let prefix = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    let room = old.len().min(new.len()) - prefix;
    let suffix = old
        .iter()
        .rev()
        .zip(new.iter().rev())
        .take(room)
        .take_while(|(a, b)| a == b)
        .count();
    let whole = alloc::vec![StatePatch {
        offset: u32::try_from(prefix).ok()?,
        old_len: u32::try_from(old.len() - prefix - suffix).ok()?,
        new_bytes: new[prefix..new.len() - suffix].to_vec(),
    }];
    if new.len() < old.len() {
        return Some(whole);
    }
    let mut runs: Vec<StatePatch> = Vec::new();
    let mut i = prefix;
    while i < old.len() {
        if old[i] == new[i] {
            i += 1;
            continue;
        }
        let start = i;
        let mut end = i + 1;
        while end < old.len()
            && (old[end] != new[end]
                || old[end..old.len().min(end + 8)] != new[end..old.len().min(end + 8)])
        {
            end += 1;
        }
        runs.push(StatePatch {
            offset: u32::try_from(start).ok()?,
            old_len: u32::try_from(end - start).ok()?,
            new_bytes: new[start..end].to_vec(),
        });
        i = end;
    }
    if new.len() > old.len() {
        runs.push(StatePatch {
            offset: u32::try_from(old.len()).ok()?,
            old_len: 0,
            new_bytes: new[old.len()..].to_vec(),
        });
    }
    if runs.len() <= MAX_PATCH_RANGES && patch_bytes(&runs) < patch_bytes(&whole) {
        Some(runs)
    } else {
        Some(whole)
    }
}

pub fn respond(input: &MessageInput<'_>, result: Result<MessageOutput>) -> MessageOutput {
    let mut out = result.unwrap_or_else(MessageOutput::failure);
    if let Some(StateUpdate::FullReplace(state)) = &out.state_update {
        if state.len() > MAX_STATE_BYTES && state.len() > input.state.len() {
            return MessageOutput::failure(status::FULL);
        }
    }
    if input.required_state_output_mode == StateOutputMode::DataPatchList
        && matches!(out.state_update, Some(StateUpdate::FullReplace(_)))
    {
        if let Some(StateUpdate::FullReplace(state)) = out.state_update.take() {
            match patches(input.state, &state) {
                Some(p) if patch_bytes(&p) <= MAX_PATCH_BYTES => {
                    out.state_update = Some(StateUpdate::DataPatchList(p));
                }
                _ => return MessageOutput::failure(status::FULL),
            }
        }
    }
    out
}

#[cfg(test)]
mod patch_tests {
    use super::*;
    use crate::testing::apply;
    use alloc::vec;

    fn check(old: &[u8], new: &[u8]) -> Vec<StatePatch> {
        let p = patches(old, new).unwrap();
        assert_eq!(apply(old, &p), new);
        assert!(p
            .windows(2)
            .all(|w| w[0].offset + w[0].old_len < w[1].offset));
        p
    }

    #[test]
    fn appends_and_in_place_changes_give_small_patches() {
        let old = vec![7u8; 300_000];
        let mut new = old.clone();
        new[10] = 1;
        new[200_000] = 2;
        new.extend_from_slice(&[3; 8]);
        let p = check(&old, &new);
        assert_eq!(patch_bytes(&p), 1 + 1 + 8);
        assert_eq!(p.len(), 3);
    }

    #[test]
    fn shifts_and_shrinks_fall_back_to_one_range() {
        let old: Vec<u8> = (0..1_000u32).map(|i| i as u8).collect();
        let mut new = old.clone();
        new.insert(500, 9);
        let p = check(&old, &new);
        assert_eq!(p.len(), 1);
        let mut shorter = old.clone();
        shorter.remove(100);
        check(&old, &shorter);
        check(&old, &old);
        check(&[], &[1, 2, 3]);
        check(&[1, 2, 3], &[]);
    }

    #[test]
    fn many_scattered_changes_stay_under_the_range_limit() {
        let old = vec![0u8; 20_000];
        let mut new = old.clone();
        for i in (0..20_000).step_by(16) {
            new[i] = 1;
        }
        let p = check(&old, &new);
        assert!(p.len() <= MAX_PATCH_RANGES);
    }
}

#[cfg(all(test, feature = "testing"))]
mod currency_tests {
    use super::*;
    use crate::testing::amounts;

    #[test]
    fn shell_value_has_at_most_one_entry_and_no_foreign_currency() {
        for valid in [&[][..], &[(2, 0)][..], &[(2, u128::MAX)][..]] {
            assert_eq!(shell_only(amounts(valid)), Ok(()));
        }
        for invalid in [&[(7, 0)][..], &[(2, 1), (7, 1)][..]] {
            assert_eq!(shell_only(amounts(invalid)), Err(status::MALFORMED));
        }
    }
}

#[cfg(all(test, feature = "testing"))]
mod output_tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn callbacks_name_their_handler_and_outbound_index() {
        let local = Address::new([1; 32], [2; 32]);
        let remote = Address::new([3; 32], [2; 32]);
        let mut out = Out::new();
        out.send_with_callback(local, 0, shell(7), vec![], 10);
        out.send_with_callback(
            remote,
            CODE_UPGRADE_METHOD_ID,
            vec![CurrencyAmount {
                currency_id: 1,
                amount: u128::MAX,
            }],
            vec![],
            20,
        );
        out.send_with_callback(remote, 99, shell(11), vec![], 0);
        assert_eq!(
            out.callbacks
                .iter()
                .map(|c| (c.outbound_index, c.handler_method_id))
                .collect::<Vec<_>>(),
            vec![
                (0, tee_market_api::method::WALLET_CALLBACK),
                (1, tee_market_api::method::WALLET_CALLBACK),
                (2, 99)
            ]
        );
    }

    #[test]
    fn event_parts_preserves_fields_and_splits_just_above_500_bytes() {
        let topic = Address([1; 64]);
        // 1 name + 64 topic + 1 field name + 434 data = 500.
        let mut exact = Out::new();
        exact.event_parts("e", &[topic], &[("a", EventValue::Data(vec![0; 434]))]);
        assert_eq!(exact.events.len(), 1);
        assert_eq!(testing::event_size(&exact.events[0]), MAX_EVENT_BYTES);
        let fields = [
            ("b", EventValue::Data(vec![2; 217])),
            ("a", EventValue::Data(vec![1; 217])),
        ];
        assert_eq!(event_bytes("e", 1, &fields), 501);
        let mut split = Out::new();
        split.event_parts("e", &[topic], &fields);
        assert_eq!(split.events.len(), 2);
        let mut actual = Vec::new();
        for event in &split.events {
            assert!(testing::event_size(event) <= MAX_EVENT_BYTES);
            assert_eq!(event.topics, vec![topic.0.to_vec()]);
            actual.extend(testing::fields(event));
        }
        actual.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            actual,
            vec![("a".into(), vec![1; 217]), ("b".into(), vec![2; 217])]
        );
    }

    #[test]
    fn numbered_events_preserve_all_bytes_with_native_fields_at_exact_limits() {
        let topic = Address([1; 64]);
        for (name, data_name, repeated, record, len, expected_parts) in [
            ("tee.offer.evidence", "data", vec![], 1, 65_536, 169),
            ("tee.request.rows", "rows", vec![], 39, 39 * 1_024, 103),
            ("tee.sandbox.terms", "data", vec![], 1, 65_536, 169),
            ("tee.sandbox.delivery", "data", vec![], 1, 65_536, 170),
            ("tee.sandbox.session", "data", vec![], 1, 65_536, 169),
            (
                "tee.release.body",
                "data",
                vec![
                    ("admission", EventValue::U64(7)),
                    ("release_id", EventValue::Data(vec![3; 32])),
                ],
                1,
                65_536,
                198,
            ),
            ("tee.daughter_release.body", "data", vec![], 1, 65_536, 172),
            ("miner.order.hosting_list", "data", vec![], 1, 65_536, 172),
            (
                "deploy.answer",
                "data",
                vec![
                    ("module_release_id", EventValue::Data(vec![4; 32])),
                    ("nitro_epoch", EventValue::U64(8)),
                    ("operator", EventValue::Data(vec![5; 32])),
                ],
                1,
                5_292,
                19,
            ),
        ] {
            let data: Vec<_> = (0..len).map(|i| (i % 251) as u8).collect();
            let events = numbered_events(
                name,
                EVENT_CLASS,
                topic,
                data_name,
                &data,
                &repeated,
                record,
            );
            assert_eq!(events.len(), expected_parts, "{name}");
            for e in &events {
                assert_eq!(e.topics, [topic.0.to_vec()]);
                assert!(testing::event_size(e) <= MAX_EVENT_BYTES);
                let typed: Vec<_> = testing::fields(e)
                    .into_iter()
                    .map(|(name, raw)| {
                        let value = if name == "part"
                            || name == "parts"
                            || repeated
                                .iter()
                                .any(|(n, v)| *n == name && matches!(v, EventValue::U64(_)))
                        {
                            EventValue::U64(u64::from_le_bytes(raw.try_into().unwrap()))
                        } else {
                            EventValue::Data(raw)
                        };
                        EventField { name, value }
                    })
                    .collect();
                assert_eq!(encode_event_fields(&typed).unwrap(), e.fields_binary);
                for (field, value) in &repeated {
                    assert_eq!(
                        &typed.iter().find(|f| f.name == *field).unwrap().value,
                        value
                    );
                }
            }
            assert_eq!(testing::joined_numbered(&events, name, data_name), data);
        }
        let mut out = Out::new();
        out.events.resize_with(255, || {
            numbered_events("x", EVENT_CLASS, topic, "data", b"x", &[], 1)
                .pop()
                .unwrap()
        });
        assert_eq!(
            out.numbered("tee.offer.evidence", topic, "data", &[0; 400], &[], 1),
            Err(status::FULL)
        );
        assert_eq!(out.events.len(), 255);
    }

    #[test]
    fn network_count_boundaries_preserve_every_output_and_callback_index() {
        // Encoding is native SDK evidence only; runtime rejection of output
        // above the network caps belongs to the runtime qualification gate.
        let mut out = Out::new();
        for i in 0..1024 {
            out.send_with_callback(
                Address([1; 64]),
                1,
                vec![],
                (i as u64).to_le_bytes().to_vec(),
                0,
            );
        }
        for _ in 0..256 {
            out.event("e", &[], &[]);
        }
        let output = out.finish_raw(vec![]);
        assert_eq!(output.outbound_intents.len(), 1024);
        assert_eq!(output.event_intents.len(), 256);
        assert_eq!(output.callback_intents.last().unwrap().outbound_index, 1023);
        assert!(encode_message_output(&output).is_ok());
    }
}

/// V12 native callback handlers. The low 56 bits carry Nitro's unique
/// notification sequence; the high byte identifies the outbound method.
pub mod daughter_ticket {
    pub const MAX_SEQUENCE: u64 = (1 << 56) - 1;
    const DELIVER_TAG: u64 = 0x7d << 56;
    const DELETE_TAG: u64 = 0x7e << 56;
    pub const DELIVERED: u64 = 0xd7e09b9220966409;
    pub const DELETED: u64 = 0x4e06aa1823e30638;

    pub fn handler(sequence: u64, method: u64) -> Option<u64> {
        let tag = match method {
            DELIVERED => DELIVER_TAG,
            DELETED => DELETE_TAG,
            _ => return None,
        };
        (sequence != 0 && sequence <= MAX_SEQUENCE).then_some(tag | sequence)
    }

    pub fn decode(handler: u64) -> Option<(u64, u64)> {
        let sequence = handler & MAX_SEQUENCE;
        let method = match handler & !MAX_SEQUENCE {
            DELIVER_TAG => DELIVERED,
            DELETE_TAG => DELETED,
            _ => return None,
        };
        (sequence != 0).then_some((sequence, method))
    }
}
