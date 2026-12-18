use super::*;

const KEY: [u8; 32] = [7; 32];

fn amounts(list: &[(u32, u128)]) -> CurrencyAmounts<'static> {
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
fn address(n: u8) -> AccountAddress {
    AccountAddress {
        dapp_id: [9; 32],
        account_id: [n; 32],
    }
}
fn context() -> ExecutionContext {
    ExecutionContext {
        block_lt: 1,
        block_time: 100,
        block_seq_no: 1,
        block_rand: [0; 32],
    }
}
fn internal<'a>(
    state: &'a [u8],
    body: &'a [u8],
    method: u64,
    who: u8,
    flags: u8,
    value: &[(u32, u128)],
) -> MessageInput<'a> {
    MessageInput {
        context: context(),
        caller: Caller::Internal(address(who)),
        destination: address(1),
        selected_code_id: [1; 32],
        required_state_output_mode: StateOutputMode::FullReplace,
        extra: amounts(&[(2, 1000)]),
        state,
        message: CanonicalMessage::Internal(InternalMessage {
            flags,
            method_id: method,
            fuel_fee_shells: 0,
            created_lt: 1,
            created_at: 100,
            source: address(who),
            destination: address(1),
            callback: None,
            callback_handler_method_id: None,
            event_reads: None,
            extra: amounts(value),
            body,
            canonical_bytes: &[],
        }),
        internal_event_results: &[0; 4],
    }
}
fn external<'a>(
    state: &'a [u8],
    body: &'a [u8],
    method: u64,
    key: [u8; 32],
    nonce: u64,
) -> MessageInput<'a> {
    MessageInput {
        context: context(),
        caller: Caller::External(key),
        destination: address(1),
        selected_code_id: [1; 32],
        required_state_output_mode: StateOutputMode::FullReplace,
        extra: amounts(&[(2, 1000)]),
        state,
        message: CanonicalMessage::External(ExternalMessage {
            flags: 0,
            method_id: method,
            fuel_fee_shells: 0,
            nonce,
            created_at: 100,
            expire_at: 1000,
            destination: address(1),
            pubkey: key,
            extra: amounts(&[]),
            body,
            signature: &[0; 64],
            canonical_bytes: &[],
        }),
        internal_event_results: &[0; 4],
    }
}
fn envelope(owner: [u8; 32], init: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 288];
    b[..4].copy_from_slice(b"ACDP");
    b[136..168].copy_from_slice(&owner);
    b[268..272].copy_from_slice(&(init.len() as u32).to_le_bytes());
    b.extend_from_slice(init);
    b
}
fn deploy(owner: [u8; 32], init: &[u8]) -> MessageOutput {
    let body = envelope(owner, init);
    ExchangeWallet::init(internal(&[], &body, 0, 3, 2, &[]))
}
fn state(out: &MessageOutput) -> Vec<u8> {
    assert_eq!(out.status_code, 0);
    let Some(StateUpdate::FullReplace(s)) = &out.state_update else {
        panic!("missing state")
    };
    s.clone()
}
fn fresh() -> Vec<u8> {
    State { key: KEY, nonce: 0 }.encode()
}
fn order() -> Send {
    Send {
        destination: address(4),
        fuel: 5000,
        method: 42,
        extra: vec![
            CurrencyAmount {
                currency_id: 1,
                amount: 9,
            },
            CurrencyAmount {
                currency_id: 2,
                amount: 300,
            },
        ],
        body: vec![1, 2, 3],
    }
}
fn send(s: &[u8], body: &[u8], key: [u8; 32], nonce: u64) -> MessageOutput {
    ExchangeWallet::process_message(external(s, body, SEND, key, nonce))
}

#[test]
fn deploy_stores_the_key_at_the_owner_key_slot() {
    let s = state(&deploy(KEY, &KEY));
    assert_eq!(&s[KEY_OFFSET..KEY_OFFSET + 32], &KEY);
    assert_eq!(State::decode(&s).unwrap(), State { key: KEY, nonce: 0 });
    assert_eq!(s.len(), 45);
}

#[test]
fn deploy_needs_the_key_as_owner_id_and_nothing_else() {
    assert_eq!(deploy([8; 32], &KEY).status_code, BAD_ARGS);
    assert_eq!(deploy([0; 32], &[0; 32]).status_code, BAD_ARGS);
    assert_eq!(deploy(KEY, &KEY[..31]).status_code, BAD_ARGS);
    let mut longer = KEY.to_vec();
    longer.push(0);
    assert_eq!(deploy(KEY, &longer).status_code, BAD_ARGS);
    let body = envelope(KEY, &KEY);
    let again = ExchangeWallet::init(internal(&fresh(), &body, 0, 3, 2, &[]));
    assert_eq!(again.status_code, BAD_STATE);
}

#[test]
fn the_key_holder_sends_one_message_as_signed() {
    let o = order();
    let out = send(&fresh(), &o.encode(), KEY, 5);
    let s = state(&out);
    assert_eq!(State::decode(&s).unwrap().nonce, 5);
    assert_eq!(out.outbound_intents.len(), 1);
    let m = &out.outbound_intents[0];
    assert_eq!(m.destination, o.destination);
    assert_eq!(m.fuel_fee_shells, o.fuel);
    assert_eq!(m.method_id, o.method);
    assert_eq!(m.extra, o.extra);
    assert_eq!(m.body, o.body);
}

#[test]
fn each_nonce_once_and_only_upwards() {
    let body = order().encode();
    let s = state(&send(&fresh(), &body, KEY, 5));
    assert_eq!(send(&s, &body, KEY, 5).status_code, UNAUTHORIZED);
    assert_eq!(send(&s, &body, KEY, 4).status_code, UNAUTHORIZED);
    assert_eq!(send(&fresh(), &body, KEY, 0).status_code, UNAUTHORIZED);
    assert_eq!(
        State::decode(&state(&send(&s, &body, KEY, 6)))
            .unwrap()
            .nonce,
        6
    );
}

#[test]
fn another_key_or_an_internal_caller_cannot_send() {
    let body = order().encode();
    assert_eq!(send(&fresh(), &body, [8; 32], 1).status_code, UNAUTHORIZED);
    let out = ExchangeWallet::process_message(internal(&fresh(), &body, SEND, 4, 0, &[]));
    assert_eq!(out.status_code, UNAUTHORIZED);
}

#[test]
fn malformed_send_is_refused_and_burns_no_nonce() {
    let good = order().encode();
    let mut cases = vec![
        good[..good.len() - 1].to_vec(),
        [good.clone(), vec![0]].concat(),
    ];
    let mut zero = order();
    zero.destination.account_id = [0; 32];
    cases.push(zero.encode());
    let mut empty_amount = order();
    empty_amount.extra[0].amount = 0;
    cases.push(empty_amount.encode());
    let mut unsorted = order();
    unsorted.extra.swap(0, 1);
    cases.push(unsorted.encode());
    let mut twice = order();
    twice.extra[1].currency_id = 1;
    cases.push(twice.encode());
    let mut many = order();
    many.extra = (1..=17)
        .map(|currency_id| CurrencyAmount {
            currency_id,
            amount: 1,
        })
        .collect();
    cases.push(many.encode());
    for body in cases {
        assert_eq!(send(&fresh(), &body, KEY, 1).status_code, BAD_ARGS);
    }
    let mut most = order();
    most.extra.clear();
    most.extra
        .extend((1..=16).map(|currency_id| CurrencyAmount {
            currency_id,
            amount: 1,
        }));
    assert_eq!(send(&fresh(), &most.encode(), KEY, 1).status_code, 0);
}

#[test]
fn receive_takes_value_from_anyone_and_changes_nothing() {
    for who in [2, 4, 200] {
        let out = ExchangeWallet::process_message(internal(
            &fresh(),
            &[1, 2],
            RECEIVE,
            who,
            0,
            &[(1, 500), (2, 7)],
        ));
        assert_eq!(state(&out), fresh());
        assert!(out.outbound_intents.is_empty());
    }
}

#[test]
fn upgrades_deploys_callbacks_and_unknown_methods_are_refused() {
    let body = order().encode();
    for m in [CODE_UPGRADE_METHOD_ID, 0, 42] {
        let out = ExchangeWallet::process_message(external(&fresh(), &body, m, KEY, 1));
        assert_eq!(out.status_code, UNSUPPORTED);
        let out = ExchangeWallet::process_message(internal(&fresh(), &body, m, 4, 0, &[]));
        assert_eq!(out.status_code, UNSUPPORTED);
    }
    let out = ExchangeWallet::process_message(internal(&fresh(), &body, SEND, 4, 2, &[]));
    assert_eq!(out.status_code, UNSUPPORTED);
}

#[test]
fn a_foreign_state_is_refused() {
    let body = order().encode();
    let mut bad = fresh();
    bad[0] = b'X';
    assert_eq!(send(&bad, &body, KEY, 1).status_code, BAD_STATE);
    assert_eq!(send(&fresh()[..44], &body, KEY, 1).status_code, BAD_STATE);
}

#[test]
fn test_tick_only_accepts_the_owner_or_itself_and_has_a_bounded_horizon() {
    let state = State { key: KEY, nonce: 0 }.encode();
    let target = 3u32.to_le_bytes();
    let o = ExchangeWallet::process_message(internal(&state, &target, TICK, 1, 0, &[]));
    assert_eq!(o.status_code, 0);
    assert_eq!(o.outbound_intents.len(), 1);
    assert_eq!(o.outbound_intents[0].destination, address(1));
    assert_eq!(o.outbound_intents[0].fuel_fee_shells, 0);
    assert_ne!(
        ExchangeWallet::process_message(internal(&state, &target, TICK, 2, 0, &[])).status_code,
        0
    );
    let done = 1u32.to_le_bytes();
    assert!(
        ExchangeWallet::process_message(internal(&state, &done, TICK, 1, 0, &[]))
            .outbound_intents
            .is_empty()
    );
    let far = 4002u32.to_le_bytes();
    assert_ne!(
        ExchangeWallet::process_message(internal(&state, &far, TICK, 1, 0, &[])).status_code,
        0
    );
}
