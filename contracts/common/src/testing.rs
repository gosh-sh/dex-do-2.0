use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use avm_contract_sdk::*;
use tee_market_api::Address;

use crate::addr;

pub const DAPP: [u8; 32] = [9; 32];

pub fn amounts(list: &[(u32, u128)]) -> CurrencyAmounts<'static> {
    let mut b = vec![0; 260];
    b[..4].copy_from_slice(b"ACMI");
    b[60..124].fill(1);
    b[156..220].fill(2);
    b[220..252].fill(3);
    b.extend((list.len() as u16).to_le_bytes());
    for (id, amount) in list {
        b.extend(id.to_le_bytes());
        b.extend(amount.to_le_bytes());
    }
    b.extend(0u32.to_le_bytes());
    b.extend(176u32.to_le_bytes());
    let mut msg = vec![0; 176];
    msg[8..16].copy_from_slice(&1u64.to_le_bytes());
    msg[48..112].fill(1);
    msg[112..176].fill(2);
    b.extend(msg);
    b.extend(0u32.to_le_bytes());
    decode_message_input(Box::leak(b.into_boxed_slice()))
        .unwrap()
        .extra
}

pub fn at(n: u8) -> AccountAddress {
    AccountAddress {
        dapp_id: DAPP,
        account_id: [n; 32],
    }
}

pub fn a(n: u8) -> Address {
    addr(at(n))
}

#[derive(Clone)]
pub struct Call {
    pub created_lt: u64,
    pub to: AccountAddress,
    pub from: Caller,
    pub method: u64,
    pub body: Vec<u8>,
    pub value: Vec<(u32, u128)>,
    pub balance: Vec<(u32, u128)>,
    pub time: u32,
    pub seq_no: u32,
    pub callback: Option<CallbackHeader>,
    pub nonce: u64,
    pub rand: [u8; 32],
    pub mode: StateOutputMode,
    pub fuel: u128,
}

impl Call {
    pub fn new(to: AccountAddress, from: Caller, method: u64, body: Vec<u8>, time: u32) -> Self {
        Call {
            created_lt: {
                static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            },
            to,
            from,
            method,
            body,
            value: Vec::new(),
            balance: Vec::new(),
            time,
            seq_no: 1,
            callback: None,
            nonce: 1,
            rand: [0; 32],
            mode: StateOutputMode::FullReplace,
            fuel: 0,
        }
    }
}

pub fn envelope(package: [u8; 32], owner: [u8; 32], salt: &[u8], init: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 288];
    b[..4].copy_from_slice(b"ACDP");
    b[40..72].copy_from_slice(&package);
    b[136..168].copy_from_slice(&owner);
    b[266..268].copy_from_slice(&(salt.len() as u16).to_le_bytes());
    b[268..272].copy_from_slice(&(init.len() as u32).to_le_bytes());
    b.extend_from_slice(salt);
    b.extend_from_slice(init);
    b
}

fn input(state: &[u8], c: Call, deploy: bool) -> MessageInput<'_> {
    let body: &'static [u8] = Box::leak(c.body.into_boxed_slice());
    let message = match c.from {
        Caller::Internal(source) => CanonicalMessage::Internal(InternalMessage {
            flags: u8::from(c.callback.is_some()) | if deploy { 2 } else { 0 },
            method_id: c.method,
            fuel_fee_shells: c.fuel,
            created_lt: c.created_lt,
            created_at: c.time,
            source,
            destination: c.to,
            callback: c.callback,
            callback_handler_method_id: None,
            event_reads: None,
            extra: amounts(&c.value),
            body,
            canonical_bytes: &[],
        }),
        Caller::External(key) => CanonicalMessage::External(ExternalMessage {
            flags: if deploy { 2 } else { 0 },
            method_id: c.method,
            fuel_fee_shells: 0,
            nonce: c.nonce,
            created_at: c.time,
            expire_at: c.time + 100,
            destination: c.to,
            pubkey: key,
            extra: amounts(&c.value),
            body,
            signature: &[0; 64],
            canonical_bytes: &[],
        }),
    };
    MessageInput {
        context: ExecutionContext {
            block_lt: 1,
            block_time: c.time,
            block_seq_no: c.seq_no,
            block_rand: c.rand,
        },
        caller: c.from,
        destination: c.to,
        selected_code_id: [8; 32],
        required_state_output_mode: c.mode,
        extra: amounts(&c.balance),
        state,
        message,
        internal_event_results: &[0; 4],
    }
}

fn admitted(out: MessageOutput, init: bool) -> MessageOutput {
    if let Err(e) = avm_contract_sdk::encode_message_output(&out) {
        panic!(
            "the SDK refuses this output: {e:?} {:?}",
            out.event_intents
                .iter()
                .map(|e| &e.event_name)
                .collect::<Vec<_>>()
        );
    }
    assert!(
        !init || out.callback_intents.is_empty(),
        "an init cannot request callbacks"
    );
    out
}

pub fn call<C: Contract>(state: &[u8], c: Call) -> MessageOutput {
    admitted(C::process_message(input(state, c, false)), false)
}

/// Model the real native callback-request flag and original handler. The
/// ordinary Call fixture remains unchanged for all existing call sites.
pub fn call_with_callback_request<C: Contract>(
    state: &[u8],
    c: Call,
    handler: u64,
) -> MessageOutput {
    assert_ne!(handler, 0);
    let mut i = input(state, c, false);
    let CanonicalMessage::Internal(mut m) = i.message else {
        panic!("callback request must be internal");
    };
    m.flags |= 4;
    m.callback_handler_method_id = Some(handler);
    i.message = CanonicalMessage::Internal(m);
    admitted(C::process_message(i), false)
}

pub fn init<C: Contract>(c: Call) -> MessageOutput {
    admitted(C::init(input(&[], c, true)), true)
}

pub fn init_on<C: Contract>(state: &[u8], c: Call) -> MessageOutput {
    admitted(C::init(input(state, c, true)), true)
}

pub fn apply(old: &[u8], patches: &[StatePatch]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0usize;
    for p in patches {
        let offset = p.offset as usize;
        assert!(offset >= at, "unsorted or overlapping patches");
        out.extend_from_slice(&old[at..offset]);
        out.extend_from_slice(&p.new_bytes);
        at = offset + p.old_len as usize;
    }
    out.extend_from_slice(&old[at..]);
    out
}

pub fn applied(old: &[u8], out: &MessageOutput) -> Vec<u8> {
    assert_eq!(out.status_code, 0, "{out:?}");
    match &out.state_update {
        Some(StateUpdate::FullReplace(s)) => s.clone(),
        Some(StateUpdate::DataPatchList(p)) => apply(old, p),
        None => panic!("no state"),
    }
}

pub fn state(out: &MessageOutput) -> Vec<u8> {
    assert_eq!(out.status_code, 0, "{out:?}");
    match &out.state_update {
        Some(StateUpdate::FullReplace(s)) => s.clone(),
        Some(StateUpdate::DataPatchList(p)) if p.len() == 1 && p[0].offset == 0 => {
            p[0].new_bytes.clone()
        }
        _ => panic!("no state"),
    }
}

/// The raw guest ABI input of an internal call `c` on `state`, as the
/// runtime passes it, for replaying with `avm-local-stand check-contract-tests`.
pub fn raw_input(state: &[u8], c: &Call) -> Vec<u8> {
    let (kind, from, key) = match c.from {
        Caller::Internal(from) => (0, from, [0; 32]),
        Caller::External(key) => (
            1,
            AccountAddress {
                dapp_id: [0; 32],
                account_id: [0; 32],
            },
            key,
        ),
    };
    let external = kind == 1;
    let mut msg = vec![0; if external { 192 } else { 176 }];
    msg[0] = kind;
    msg[1] = kind;
    msg[2..4].copy_from_slice(&(c.value.len() as u16).to_le_bytes());
    msg[4..8].copy_from_slice(&(c.body.len() as u32).to_le_bytes());
    msg[8..16].copy_from_slice(&c.method.to_le_bytes());
    msg[16..32].copy_from_slice(&c.fuel.to_le_bytes());
    if external {
        msg[32..40].copy_from_slice(&c.nonce.to_le_bytes());
        msg[40..44].copy_from_slice(&c.time.to_le_bytes());
        msg[44..48].copy_from_slice(&(c.time + 300).to_le_bytes());
        msg[48..80].copy_from_slice(&c.to.dapp_id);
        msg[80..112].copy_from_slice(&c.to.account_id);
        msg[112..144].copy_from_slice(&key);
        msg[144..146].copy_from_slice(&64u16.to_le_bytes());
    } else {
        msg[32..40].copy_from_slice(&c.created_lt.to_le_bytes());
        msg[40..44].copy_from_slice(&c.time.to_le_bytes());
        msg[48..80].copy_from_slice(&from.dapp_id);
        msg[80..112].copy_from_slice(&from.account_id);
        msg[112..144].copy_from_slice(&c.to.dapp_id);
        msg[144..176].copy_from_slice(&c.to.account_id);
    }
    for (id, amount) in &c.value {
        msg.extend_from_slice(&id.to_le_bytes());
        msg.extend_from_slice(&amount.to_le_bytes());
    }
    msg.extend_from_slice(&c.body);
    if external {
        // The network checks the signature before the contract runs.
        msg.extend_from_slice(&[0; 64]);
    }
    let mut raw = b"ACMI".to_vec();
    raw.extend_from_slice(&1u64.to_le_bytes());
    raw.extend_from_slice(&c.time.to_le_bytes());
    raw.extend_from_slice(&c.seq_no.to_le_bytes());
    raw.extend_from_slice(&c.rand);
    raw.push(kind);
    raw.extend_from_slice(&[0; 7]);
    raw.extend_from_slice(&from.dapp_id);
    raw.extend_from_slice(&from.account_id);
    raw.extend_from_slice(&key);
    raw.extend_from_slice(&c.to.dapp_id);
    raw.extend_from_slice(&c.to.account_id);
    raw.extend_from_slice(&[8; 32]);
    raw.push(u8::from(c.mode == StateOutputMode::DataPatchList));
    raw.extend_from_slice(&[0; 7]);
    raw.extend_from_slice(&(c.balance.len() as u16).to_le_bytes());
    for (id, amount) in &c.balance {
        raw.extend_from_slice(&id.to_le_bytes());
        raw.extend_from_slice(&amount.to_le_bytes());
    }
    raw.extend_from_slice(&(state.len() as u32).to_le_bytes());
    raw.extend_from_slice(state);
    raw.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    raw.extend_from_slice(&msg);
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw
}

/// One `check-contract-tests` case: the raw input of `c` on `state` and the
/// native output of contract `C`, which the WASM build must reproduce.
pub fn vector<C: Contract>(name: &str, state: &[u8], c: &Call) -> alloc::string::String {
    let raw = raw_input(state, c);
    let output = C::process_message(decode_message_input(&raw).unwrap());
    let output = encode_message_output(&output).unwrap();
    let hex = |b: &[u8]| {
        b.iter()
            .map(|x| alloc::format!("{x:02x}"))
            .collect::<alloc::string::String>()
    };
    alloc::format!(
        "{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1031871955,\"output_cap\":1048576,\"direct\":true}}\n",
        hex(&raw),
        hex(&output)
    )
}

pub fn admit_json(p: u8, a: &tee_market_api::AdmitArgs) -> Vec<u8> {
    let m = if p == tee_market_api::platform::NITRO {
        let mut o = b"{\"pcr0\":[".to_vec();
        for (i, c) in a.measurements.chunks(48).enumerate() {
            if i > 0 {
                o.push(b',');
            }
            crate::json::write_hex(c, &mut o);
        }
        o.extend_from_slice(b"]}");
        o
    } else {
        a.measurements.clone()
    };
    crate::wire::admit_body(&a.release_id, &m, &a.csp_ids, a.module)
}

pub fn verified_of(out: &OutboundIntent) -> crate::wire::Verified {
    crate::wire::read_verified(&out.body, |b| {
        use sha2::Digest;
        sha2::Sha256::digest(b).into()
    })
    .unwrap()
}

pub fn ids() -> tee_market_api::Ids {
    use tee_market_api::{Ids, Packages};
    Ids {
        packages: Packages {
            book: [26; 32],
            // The wallet's tests set the package of its Boosts literals (K1).
            boosts: [31; 32],
            code_store: [21; 32],
            order: [29; 32],
            mining_root: [30; 32],
            parameters: [28; 32],
            nitro: [24; 32],
            snp: [22; 32],
            tdx: [23; 32],
            wallet: [27; 32],
            mamaboard_catalog: [32; 32],
        },
    }
}

/// A stream code for the tests of contracts other than the book, whose
/// source holds the real literals (K1).
pub fn stream_code() -> tee_market_api::StreamCode {
    tee_market_api::k1::child_code(&[0x51; 32], &[0x52; 32])
}

pub fn shared() -> tee_market_api::Shared {
    tee_market_api::k1::shared(&DAPP, &ids())
}

pub fn values() -> tee_market_api::MarketValues {
    tee_market_api::MarketValues {
        offer_lifetime_s: 300,
        invoice_s: 60,
        book_keep: 1_000_000,
        top_up: 100_000,
        commission_bp: 50,
        referral_bp: 0,
    }
}

/// TEE_Market.md §2: a contract compares whole addresses. The addresses nearest to `right`: its account in
/// another DApp, and another account of its DApp.
pub fn halves(right: Address) -> [Address; 2] {
    let other = [0xee; 32];
    [
        Address::new(other, right.account_id()),
        Address::new(right.dapp_id(), other),
    ]
}

/// The nearest foreign callers of a method that only `right` may call: both `halves`, and an external
/// message signed with its account id.
pub fn foreign_callers(right: AccountAddress) -> [Caller; 3] {
    let [dapp, account] = halves(addr(right)).map(crate::avm);
    [
        Caller::Internal(dapp),
        Caller::Internal(account),
        Caller::External(right.account_id),
    ]
}

pub fn multisig() -> AccountAddress {
    crate::avm(tee_market_api::k1::multisig(&shared()))
}

pub fn code_store() -> AccountAddress {
    crate::avm(tee_market_api::k1::code_store(&shared()))
}

/// K1 line 14: in its DApp only the multisig deploys a GOSH contract; an
/// external deploy is the unused copy that publishes the code.
pub fn only_the_multisig_deploys<C: Contract>(to: AccountAddress, deploy: &[u8]) {
    let ms = multisig();
    let call =
        |from: Caller, body: &[u8]| init::<C>(Call::new(to, from, 0xd3, body.to_vec(), 1_000));
    let [dapp, account] = halves(addr(ms)).map(crate::avm);
    for who in [at(77), dapp, account] {
        let out = call(Caller::Internal(who), deploy);
        assert_eq!(out.status_code, tee_market_api::status::UNAUTHORIZED);
        assert!(out.state_update.is_none() && out.event_intents.is_empty());
    }
    assert_eq!(call(Caller::Internal(ms), deploy).status_code, 0);
    for from in [Caller::External([1; 32]), Caller::External(ms.account_id)] {
        assert_eq!(call(from, deploy).status_code, 0, "{from:?}");
    }
}

/// G6: anyone tops a contract up by an ordinary `receive`, which changes no state and sends nothing.
pub fn anyone_tops_up<C: Contract>(to: AccountAddress, state: &[u8]) {
    for from in [Caller::Internal(at(77)), Caller::External([7; 32])] {
        let body = tee_market_api::RECEIVE_BODY.to_vec();
        let mut top_up = Call::new(to, from, tee_market_api::method::RECEIVE, body, 9_000);
        top_up.value = vec![(tee_market_api::SHELL_CURRENCY_ID, 5)];
        top_up.balance = top_up.value.clone();
        let out = call::<C>(state, top_up);
        assert_eq!(applied(state, &out), state, "{from:?}");
        assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
        assert!(out.callback_intents.is_empty());
    }
}

pub fn status(out: &MessageOutput) -> u32 {
    out.status_code
}

pub fn fields(e: &EventIntent) -> Vec<(alloc::string::String, Vec<u8>)> {
    let b = &e.fields_binary;
    let n = u16::from_le_bytes([b[0], b[1]]);
    let mut i = 4;
    let mut out = Vec::new();
    for _ in 0..n {
        let name = usize::from(u16::from_le_bytes([b[i], b[i + 1]]));
        let len = usize::from(u16::from_le_bytes([b[i + 3], b[i + 4]]));
        i += 5;
        let key = core::str::from_utf8(&b[i..i + name]).unwrap().into();
        out.push((key, b[i + name..i + name + len].to_vec()));
        i += name + len;
    }
    out
}

pub fn field(e: &EventIntent, name: &str) -> Option<u128> {
    fields(e).into_iter().find(|f| f.0 == name).map(|(_, v)| {
        let mut w = [0u8; 16];
        w[..v.len().min(16)].copy_from_slice(&v[..v.len().min(16)]);
        u128::from_le_bytes(w)
    })
}

pub fn event_size(e: &EventIntent) -> usize {
    e.event_name.len()
        + 64 * e.topics.len()
        + fields(e)
            .iter()
            .map(|(n, v)| n.len() + v.len())
            .sum::<usize>()
}

/// Join the exact numbered parts in execution order; assert the protocol bounds.
pub fn joined_numbered(events: &[EventIntent], name: &str, data_name: &str) -> Vec<u8> {
    let parts: Vec<_> = events.iter().filter(|e| e.event_name == name).collect();
    assert!(!parts.is_empty());
    assert!(events.len() <= crate::MAX_EVENTS_PER_CALL);
    let mut data = Vec::new();
    for (i, event) in parts.iter().enumerate() {
        assert!(event_size(event) <= crate::MAX_EVENT_BYTES);
        assert_eq!(field(event, "part"), Some((i + 1) as u128));
        assert_eq!(field(event, "parts"), Some(parts.len() as u128));
        data.extend(
            fields(event)
                .into_iter()
                .find(|(k, _)| k == data_name)
                .unwrap()
                .1,
        );
    }
    data
}

/// Supply real native events retained from prior contract outputs, rather than
/// recreating application state inside the receiving contract.
pub fn call_with_events<C: Contract>(
    state: &[u8],
    c: Call,
    events: &[(tee_market_api::Address, EventIntent)],
) -> MessageOutput {
    use tee_market_api::Encode;
    let mut raw = raw_input(state, &c);
    let mut entries = events.to_vec();
    entries.sort_by_key(|(source, event)| (source.0, event.event_class));
    let mut requests = Vec::new();
    let mut replies = Vec::new();
    (entries.len() as u32).encode(&mut requests);
    (entries.len() as u32).encode(&mut replies);
    for (index, (source, event)) in entries.iter().enumerate() {
        source.encode(&mut requests);
        event.event_class.encode(&mut requests);
        (index as u16).encode(&mut replies);
        1u16.encode(&mut replies);
        replies.extend_from_slice(&[0; 48]);
        event.event_class.encode(&mut replies);
        (event.event_name.len() as u16).encode(&mut replies);
        (event.topics.len() as u16).encode(&mut replies);
        (event.fields_binary.len() as u32).encode(&mut replies);
        replies.extend_from_slice(event.event_name.as_bytes());
        for topic in &event.topics {
            (topic.len() as u16).encode(&mut replies);
            replies.extend_from_slice(topic);
        }
        replies.extend_from_slice(&event.fields_binary);
    }
    let length_at = 260 + 2 + 20 * c.balance.len() + 4 + state.len();
    let message_at = length_at + 4;
    let len = u32::from_le_bytes(raw[length_at..message_at].try_into().unwrap());
    raw[length_at..message_at].copy_from_slice(&(len + requests.len() as u32).to_le_bytes());
    raw[message_at + 1] |= 8;
    raw.splice(message_at + 176..message_at + 176, requests);
    raw.truncate(raw.len() - 4);
    (replies.len() as u32).encode(&mut raw);
    raw.extend_from_slice(&replies);
    admitted(
        C::process_message(avm_contract_sdk::decode_message_input(&raw).unwrap()),
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_fields_match_the_sdk_encoder() {
        let fields = [
            ("a", EventValue::U128(u128::MAX - 5)),
            ("addr", EventValue::Address(at(7))),
            ("b", EventValue::U64(42)),
            ("data", EventValue::Data(vec![1, 2, 3])),
            ("empty", EventValue::Data(vec![])),
        ];
        let sdk: Vec<EventField> = fields
            .iter()
            .map(|(n, v)| EventField {
                name: (*n).into(),
                value: v.clone(),
            })
            .collect();
        assert_eq!(
            crate::event_fields(&fields),
            encode_event_fields(&sdk).unwrap()
        );
    }
}
