use super::*;

fn balance(amounts: &[(u32, u128)]) -> CurrencyAmounts<'static> {
    let mut b = vec![0; 260];
    b[..4].copy_from_slice(b"ACMI");
    b[60..124].fill(1);
    b[156..220].fill(2);
    b[220..252].fill(3);
    b.extend((amounts.len() as u16).to_le_bytes());
    for (id, amount) in amounts {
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
fn empty_extra() -> CurrencyAmounts<'static> {
    balance(&[])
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
fn input<'a>(state: &'a [u8], body: &'a [u8], method: u64, who: u8) -> MessageInput<'a> {
    MessageInput {
        context: context(),
        caller: Caller::Internal(address(who)),
        destination: address(1),
        selected_code_id: [1; 32],
        required_state_output_mode: StateOutputMode::FullReplace,
        extra: balance(&[(2, 1000)]),
        state,
        message: CanonicalMessage::Internal(InternalMessage {
            flags: 0,
            method_id: method,
            fuel_fee_shells: 0,
            created_lt: 1,
            created_at: 100,
            source: address(who),
            destination: address(1),
            callback: None,
            callback_handler_method_id: None,
            event_reads: None,
            extra: empty_extra(),
            body,
            canonical_bytes: &[],
        }),
        internal_event_results: &[0; 4],
    }
}
fn external<'a>(state: &'a [u8], body: &'a [u8], method: u64, flags: u8) -> MessageInput<'a> {
    MessageInput {
        context: context(),
        caller: Caller::External([1; 32]),
        destination: address(1),
        selected_code_id: [1; 32],
        required_state_output_mode: StateOutputMode::FullReplace,
        extra: balance(&[(2, 1000)]),
        state,
        message: CanonicalMessage::External(ExternalMessage {
            flags,
            method_id: method,
            fuel_fee_shells: 0,
            nonce: 1,
            created_at: 100,
            expire_at: 1000,
            destination: address(1),
            pubkey: [1; 32],
            extra: empty_extra(),
            body,
            signature: &[0; 64],
            canonical_bytes: &[],
        }),
        internal_event_results: &[0; 4],
    }
}
fn owners_body(owners: &[AccountAddress], payments: u8, administration: u8) -> Vec<u8> {
    let mut b = vec![owners.len() as u8];
    for o in owners {
        b.extend(o.dapp_id);
        b.extend(o.account_id);
    }
    b.extend([payments, administration]);
    b
}
fn wallet(threshold: u8) -> Vec<u8> {
    Wallet {
        owners: vec![address(1), address(2)],
        payments: threshold,
        administration: 2,
        nonce: 0,
        next_id: 1,
        requests: vec![],
    }
    .encode()
}
fn transfer(nonce: u64) -> Vec<u8> {
    let mut b = nonce.to_le_bytes().to_vec();
    b.extend(address(3).dapp_id);
    b.extend(address(3).account_id);
    b.extend(0u128.to_le_bytes());
    b.extend(42u64.to_le_bytes());
    b.push(1);
    b.extend(2u32.to_le_bytes());
    b.extend(5u128.to_le_bytes());
    b.extend(0u32.to_le_bytes());
    b
}
fn state(out: &MessageOutput) -> Vec<u8> {
    let Some(StateUpdate::FullReplace(s)) = &out.state_update else {
        panic!("missing state")
    };
    s.clone()
}
fn call(s: &[u8], body: &[u8], method: u64, who: u8) -> MessageOutput {
    ExchangeMultisig::process_message(input(s, body, method, who))
}
fn deploy(payload: &[u8]) -> MessageOutput {
    let mut body = vec![0; 288];
    body[..4].copy_from_slice(b"ACDP");
    body[268..272].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    body.extend(payload);
    ExchangeMultisig::init(external(&[], &body, 0, 3))
}

#[test]
fn sequential_nonce_and_replay_rejection() {
    let s = wallet(1);
    assert_eq!(call(&s, &transfer(2), SUBMIT, 1).status_code, BAD_NONCE);
    let out = call(&s, &transfer(1), SUBMIT, 1);
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents.len(), 1);
    assert_eq!(out.outbound_intents[0].destination, address(3));
    assert_eq!(out.outbound_intents[0].method_id, 42);
    assert_eq!(
        out.outbound_intents[0].extra,
        vec![CurrencyAmount {
            currency_id: 2,
            amount: 5
        }]
    );
    let s = state(&out);
    assert_eq!(Wallet::decode(&s).unwrap().nonce, 1);
    assert_eq!(call(&s, &transfer(1), SUBMIT, 1).status_code, BAD_NONCE);
}
#[test]
fn quorum_duplicate_and_unknown_signers() {
    let s = wallet(2);
    assert_eq!(call(&s, &transfer(1), SUBMIT, 3).status_code, UNAUTHORIZED);
    let out = call(&s, &transfer(1), SUBMIT, 1);
    assert!(out.outbound_intents.is_empty());
    let s = state(&out);
    assert_eq!(
        call(&s, &1u64.to_le_bytes(), CONFIRM, 1).status_code,
        ALREADY_SIGNED
    );
    assert_eq!(
        call(&s, &1u64.to_le_bytes(), CONFIRM, 3).status_code,
        UNAUTHORIZED
    );
    let out = call(&s, &1u64.to_le_bytes(), CONFIRM, 2);
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents.len(), 1);
    assert_eq!(
        call(&state(&out), &1u64.to_le_bytes(), CONFIRM, 2).status_code,
        NOT_FOUND
    );
}
#[test]
fn future_nonce_last_vote_rolls_back_and_can_retry() {
    let s = state(&call(&wallet(2), &transfer(2), SUBMIT, 1));
    let failed = call(&s, &1u64.to_le_bytes(), CONFIRM, 2);
    assert_eq!(failed.status_code, BAD_NONCE);
    assert!(failed.state_update.is_none());
    let s = state(&call(&s, &transfer(1), SUBMIT, 1));
    let s = state(&call(&s, &2u64.to_le_bytes(), CONFIRM, 2));
    let out = call(&s, &1u64.to_le_bytes(), CONFIRM, 2);
    assert_eq!(out.status_code, 0);
    assert_eq!(Wallet::decode(&state(&out)).unwrap().nonce, 2);
}
#[test]
fn competing_nonce_is_removed() {
    let s = state(&call(&wallet(2), &transfer(1), SUBMIT, 1));
    let s = state(&call(&s, &transfer(1), SUBMIT, 2));
    let s = state(&call(&s, &1u64.to_le_bytes(), CONFIRM, 2));
    assert!(Wallet::decode(&s).unwrap().requests.is_empty());
    assert_eq!(
        call(&s, &2u64.to_le_bytes(), CONFIRM, 1).status_code,
        NOT_FOUND
    );
}
#[test]
fn batch_bounds_and_insufficient_balance_are_atomic() {
    let s = wallet(1);
    for n in [0, 6] {
        let mut b = 1u64.to_le_bytes().to_vec();
        b.push(n);
        assert_eq!(call(&s, &b, BATCH, 1).status_code, BAD_BATCH);
    }
    let mut b = 1u64.to_le_bytes().to_vec();
    b.push(5);
    for _ in 0..5 {
        b.extend(&transfer(1)[8..]);
    }
    let mut i = input(&s, &b, BATCH, 1);
    i.extra = balance(&[(2, 24)]);
    let out = ExchangeMultisig::process_message(i);
    assert_eq!(out.status_code, INSUFFICIENT);
    assert!(out.state_update.is_none());
    assert!(out.outbound_intents.is_empty());
    assert_eq!(call(&s, &b, BATCH, 3).status_code, UNAUTHORIZED);
    let out = call(&s, &b, BATCH, 1);
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents.len(), 5);
    assert_eq!(Wallet::decode(&state(&out)).unwrap().nonce, 1);
}
#[test]
fn expiry_and_shared_queue_limit() {
    let mut s = wallet(2);
    for _ in 0..5 {
        s = state(&call(&s, &transfer(1), SUBMIT, 1));
    }
    assert_eq!(call(&s, &transfer(1), SUBMIT, 1).status_code, QUEUE_FULL);
    let b = 1u64.to_le_bytes();
    let mut i = input(&s, &b, CONFIRM, 2);
    i.context.block_time = 3701;
    assert_eq!(ExchangeMultisig::process_message(i).status_code, NOT_FOUND);
    let b = transfer(1);
    let mut i = input(&s, &b, SUBMIT, 1);
    i.context.block_time = 3701;
    let out = ExchangeMultisig::process_message(i);
    assert_eq!(out.status_code, 0);
    assert_eq!(Wallet::decode(&state(&out)).unwrap().requests.len(), 1);
}
#[test]
fn owner_change_clears_queues_preserves_nonce_and_rejects_old_owner() {
    let mut w = Wallet::decode(&wallet(2)).unwrap();
    w.nonce = 7;
    let s = state(&call(&w.encode(), &transfer(8), SUBMIT, 1));
    let b = owners_body(&[address(3)], 1, 1);
    assert_eq!(call(&s, &b, OWNERS, 3).status_code, UNAUTHORIZED);
    let out = call(&s, &b, OWNERS, 1);
    assert!(out.outbound_intents.is_empty());
    let s = state(&out);
    assert_eq!(Wallet::decode(&s).unwrap().requests.len(), 2);
    let out = call(&s, &2u64.to_le_bytes(), CONFIRM, 2);
    assert_eq!(out.status_code, 0);
    let s = state(&out);
    let w = Wallet::decode(&s).unwrap();
    assert_eq!((w.nonce, w.owners.clone()), (7, vec![address(3)]));
    assert!(w.requests.is_empty());
    assert_eq!(call(&s, &transfer(8), SUBMIT, 1).status_code, UNAUTHORIZED);
    assert_eq!(call(&s, &transfer(8), SUBMIT, 3).status_code, 0);
}
#[test]
fn owner_lists_are_validated() {
    let s = wallet(1);
    let zero = AccountAddress {
        dapp_id: [9; 32],
        account_id: [0; 32],
    };
    for b in [
        owners_body(&[address(3), address(3)], 1, 1),
        owners_body(&[address(3), zero], 1, 1),
        owners_body(&[address(3)], 2, 1),
        owners_body(&[address(3)], 1, 0),
        owners_body(&[], 1, 1),
    ] {
        assert_eq!(call(&s, &b, OWNERS, 1).status_code, BAD_ARGS);
    }
    let mut b = owners_body(&[address(3)], 1, 1);
    b.push(0);
    assert_eq!(call(&s, &b, OWNERS, 1).status_code, BAD_ARGS);
    let many: Vec<_> = (10..43).map(address).collect();
    assert_eq!(
        call(&s, &owners_body(&many, 1, 1), OWNERS, 1).status_code,
        BAD_ARGS
    );
    assert_eq!(
        call(&s, &owners_body(&many[..32], 1, 1), OWNERS, 1).status_code,
        0
    );
}
#[test]
fn externals_upgrades_and_callbacks_are_refused() {
    let s = wallet(1);
    let b = transfer(1);
    for method in [
        SUBMIT,
        BATCH,
        CONFIRM,
        OWNERS,
        SNAPSHOT,
        CODE_UPGRADE_METHOD_ID,
    ] {
        let out = ExchangeMultisig::process_message(external(&s, &b, method, 0));
        assert_eq!(out.status_code, UNAUTHORIZED);
        assert!(out.state_update.is_none());
    }
    assert_eq!(
        ExchangeMultisig::process_message(external(&s, &[], RECEIVE, 0)).status_code,
        BAD_ARGS
    );
    let mut upgrade = b"ACUG".to_vec();
    upgrade.extend([2; 32]);
    upgrade.extend([3; 32]);
    upgrade.extend([0; 4]);
    assert_eq!(
        call(&s, &upgrade, CODE_UPGRADE_METHOD_ID, 1).status_code,
        UNSUPPORTED
    );
    let mut old_upgrade = vec![2; 32];
    old_upgrade.extend([3; 32]);
    assert_eq!(
        call(&s, &old_upgrade, 0x979072bf0c955007, 1).status_code,
        UNSUPPORTED
    );
    let mut i = input(&s, &b, SUBMIT, 1);
    if let CanonicalMessage::Internal(ref mut msg) = i.message {
        msg.flags = 1;
    }
    assert_eq!(
        ExchangeMultisig::process_message(i).status_code,
        UNSUPPORTED
    );
}
#[test]
fn receive_takes_value_from_anyone_and_snapshot_only_from_a_custodian() {
    let s = wallet(1);
    let out = call(&s, &[], RECEIVE, 7);
    assert_eq!(out.status_code, 0);
    assert_eq!(state(&out), s);
    assert!(out.outbound_intents.is_empty());
    assert_eq!(call(&s, &[1], RECEIVE, 7).status_code, BAD_ARGS);
    let out = call(&s, &[], SNAPSHOT, 2);
    assert_eq!((out.status_code, state(&out)), (0, s.clone()));
    assert_eq!(call(&s, &[], SNAPSHOT, 7).status_code, UNAUTHORIZED);
    assert_eq!(call(&s, &[1], SNAPSHOT, 2).status_code, BAD_ARGS);
    assert_eq!(call(&s, &[], 12345, 2).status_code, UNSUPPORTED);
}
#[test]
fn malformed_args_state_and_nonce_overflow() {
    let s = wallet(1);
    let b = transfer(1);
    for end in 0..b.len() {
        assert_ne!(call(&s, &b[..end], SUBMIT, 1).status_code, 0);
    }
    let mut trailing = b;
    trailing.push(0);
    assert_eq!(call(&s, &trailing, SUBMIT, 1).status_code, BAD_ARGS);
    for end in 0..s.len() {
        assert_eq!(
            call(&s[..end], &transfer(1), SUBMIT, 1).status_code,
            BAD_STATE
        );
    }
    let mut w = Wallet::decode(&s).unwrap();
    w.nonce = u64::MAX;
    assert_eq!(
        call(&w.encode(), &transfer(0), SUBMIT, 1).status_code,
        BAD_NONCE
    );
}
#[test]
fn initialization_validates_owners_and_thresholds() {
    let out = deploy(&owners_body(&[address(1), address(2)], 2, 2));
    assert_eq!(out.status_code, 0);
    let w = Wallet::decode(&state(&out)).unwrap();
    assert_eq!(w.owners, vec![address(1), address(2)]);
    assert_eq!((w.payments, w.administration, w.nonce), (2, 2, 0));
    assert_eq!(
        deploy(&owners_body(&[address(1), address(2)], 2, 3)).status_code,
        BAD_ARGS
    );
    assert_eq!(
        deploy(&owners_body(&[address(1), address(1)], 1, 1)).status_code,
        BAD_ARGS
    );
    let mut old = vec![1; 32];
    old.extend(owners_body(&[address(1)], 1, 1));
    assert_eq!(deploy(&old).status_code, BAD_ARGS);
    let b = owners_body(&[address(1)], 1, 1);
    assert_eq!(
        ExchangeMultisig::init(external(&[], &b, 0, 0)).status_code,
        BAD_ARGS
    );
    let mut redeploy = vec![0; 288];
    redeploy[..4].copy_from_slice(b"ACDP");
    assert_eq!(
        ExchangeMultisig::process_message(external(&wallet(1), &redeploy, 0, 3)).status_code,
        UNSUPPORTED
    );
}
#[test]
fn a_state_of_the_key_layout_is_refused() {
    let mut raw = wallet(1);
    raw[8] = 1;
    assert_eq!(call(&raw, &[], SNAPSHOT, 1).status_code, BAD_STATE);
}
#[test]
fn extra_currency_and_fee_aggregation_overflow_and_sorting() {
    let s = wallet(1);
    let mut b = transfer(1);
    b.truncate(8 + 64 + 16 + 8);
    b.push(1);
    b.extend(7u32.to_le_bytes());
    b.extend(1u128.to_le_bytes());
    b.extend(0u32.to_le_bytes());
    assert_eq!(call(&s, &b, SUBMIT, 1).status_code, INSUFFICIENT);
    let t = Transfer {
        destination: address(3),
        fuel: 0,
        extra: vec![CurrencyAmount {
            currency_id: 2,
            amount: u128::MAX,
        }],
        method: 1,
        body: vec![],
    };
    assert_eq!(
        check_balances(&input(&s, &[], SNAPSHOT, 1), &[t.clone(), t]),
        Err(INSUFFICIENT)
    );
    let mut amounts = vec![];
    add_amount(&mut amounts, 2, u128::MAX).unwrap();
    assert_eq!(add_amount(&mut amounts, 2, 1), Err(INSUFFICIENT));
}

fn transfer_with_body(nonce: u64, len: usize) -> Vec<u8> {
    let mut b = transfer(nonce);
    b.truncate(b.len() - 4);
    b.extend((len as u32).to_le_bytes());
    b.extend(vec![7u8; len]);
    b
}

#[test]
fn the_canonical_receive_takes_value_with_any_body() {
    let s = wallet(2);
    for body in [&[2u8, 0, 0, 0, b'{', b'}'][..], &[]] {
        let out = call(&s, body, CANONICAL_RECEIVE, 9);
        assert_eq!(out.status_code, 0);
        assert_eq!(state(&out), s);
    }
}

#[test]
fn governance_bodies_above_512_bytes_are_queued() {
    let s = wallet(2);
    let out = call(&s, &transfer_with_body(1, 4_096), SUBMIT, 1);
    assert_eq!(out.status_code, 0);
    let w = Wallet::decode(&state(&out)).unwrap();
    assert_eq!(w.requests.len(), 1);
    assert_eq!(
        call(&s, &transfer_with_body(1, MAX_BODY + 1), SUBMIT, 1).status_code,
        BAD_ARGS
    );
}

#[test]
fn a_growing_queue_is_bounded_by_bytes_and_answers_in_patch_mode() {
    let mut s = wallet(2);
    let mut queued = 0;
    loop {
        let body = transfer_with_body(queued + 1, 50_000);
        let out = call(&s, &body, SUBMIT, 1);
        if out.status_code != 0 {
            assert_eq!(out.status_code, QUEUE_FULL);
            break;
        }
        s = state(&out);
        queued += 1;
        assert!(queued < 100);
    }
    assert!(s.len() <= MAX_STATE_BYTES, "{}", s.len());
    let mut i = input(&s, &[], SNAPSHOT, 1);
    i.required_state_output_mode = StateOutputMode::DataPatchList;
    let out = ExchangeMultisig::process_message(i);
    let Some(StateUpdate::DataPatchList(p)) = &out.state_update else {
        panic!("{:?}", out.state_update)
    };
    assert!(p[0].new_bytes.len() < 64, "{}", p[0].new_bytes.len());
    let w = Wallet::decode(&s).unwrap();
    let id = w.requests[0].id.to_le_bytes();
    let mut c = input(&s, &id, CONFIRM, 2);
    c.required_state_output_mode = StateOutputMode::DataPatchList;
    let out = ExchangeMultisig::process_message(c);
    let Some(StateUpdate::DataPatchList(p)) = &out.state_update else {
        panic!("{:?}", out.state_update)
    };
    assert!(p[0].new_bytes.len() <= 262_144);
}
