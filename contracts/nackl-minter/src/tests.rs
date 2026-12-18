use super::*;
use avm_contract_sdk::StateOutputMode;
use common::testing::{self, Call};
use tee_market_api::{Encode, RECEIVE_BODY, SHELL_CURRENCY_ID};

const OWNER: [u8; 32] = [11; 32];
const STRANGER: [u8; 32] = [12; 32];

fn me() -> Address {
    Address::new([10; 32], [10; 32])
}

fn root(n: u8) -> Address {
    Address::new([21; 32], [n; 32])
}

fn request(amount: u128) -> MintRequest {
    MintRequest {
        to: Address::new([14; 32], [15; 32]),
        amount,
    }
}

fn call(caller: Caller, method: u64, body: Vec<u8>) -> Call {
    Call::new(avm(me()), caller, method, body, 1)
}

fn deploy(owner: [u8; 32], salt: &[u8], data: &[u8]) -> Call {
    call(
        Caller::External(owner),
        0,
        testing::envelope([9; 32], owner, salt, data),
    )
}

fn fresh() -> Vec<u8> {
    testing::state(&testing::init::<NacklMinter>(deploy(OWNER, SALT, &[])))
}

fn set_root(caller: Caller, root: Address) -> Call {
    call(caller, MINTER_SET_ROOT, root.to_body())
}

fn lock_root(caller: Caller) -> Call {
    call(caller, MINTER_LOCK_ROOT, RECEIVE_BODY.to_vec())
}

fn mint(caller: Caller, amount: u128) -> Call {
    let mut body = request(amount).to.to_bytes();
    amount.encode(&mut body);
    call(caller, MINTER_MINT, common::abi_bytes(&body))
}

fn assert_failure(output: MessageOutput, expected: u32) {
    assert_eq!(output, MessageOutput::failure(expected));
}

fn assert_root_event(output: &MessageOutput, name: &str, root: Address) {
    assert_eq!(output.event_intents.len(), 1);
    let event = &output.event_intents[0];
    assert_eq!(event.event_name, name);
    assert_eq!(event.topics, vec![me().0.to_vec()]);
    assert_eq!(
        testing::fields(event),
        vec![("root".into(), root.0.to_vec())]
    );
}

#[test]
fn init_installs_the_deploy_owner_with_an_unset_root() {
    let state = fresh();
    assert_eq!(state.len(), STATE_LEN);
    assert_eq!(owner_key(&state, OWNER_KEY_OFFSET), Some(OWNER));
    assert_eq!(&state[ROOT_START..], &[0; 65]);
    for bad in [
        deploy([0; 32], SALT, &[]),
        deploy(OWNER, b"other", &[]),
        deploy(OWNER, SALT, &[1]),
    ] {
        assert_failure(testing::init::<NacklMinter>(bad), status::MALFORMED);
    }
    let mut elsewhere = deploy(OWNER, SALT, &[]);
    elsewhere.to.dapp_id = [9; 32];
    assert_failure(testing::init::<NacklMinter>(elsewhere), status::MALFORMED);
    assert_failure(
        testing::init_on::<NacklMinter>(&state, deploy(OWNER, SALT, &[])),
        status::MALFORMED,
    );
}

#[test]
fn only_the_external_owner_can_set_and_replace_the_root() {
    let state = fresh();
    let first = root(22);
    let second = root(23);
    for stranger in [
        Caller::External(STRANGER),
        Caller::Internal(avm(Address::new(OWNER, OWNER))),
    ] {
        assert_failure(
            testing::call::<NacklMinter>(&state, set_root(stranger, first)),
            status::UNAUTHORIZED,
        );
    }
    for invalid in [NO_ROOT, Address::new([0; 32], first.account_id())] {
        assert_failure(
            testing::call::<NacklMinter>(&state, set_root(Caller::External(OWNER), invalid)),
            status::MALFORMED,
        );
    }

    let original_call = set_root(Caller::External(OWNER), first);
    let output = testing::call::<NacklMinter>(&state, original_call.clone());
    let state = testing::state(&output);
    assert_root_event(&output, "tee.minter.root_set", first);

    let output = testing::call::<NacklMinter>(&state, set_root(Caller::External(OWNER), second));
    let state = testing::state(&output);
    assert_root_event(&output, "tee.minter.root_set", second);
    assert_eq!(owner_key(&state, OWNER_KEY_OFFSET), Some(OWNER));

    // Reuse the original body and nonce under a different external signer.
    let mut replay = original_call;
    replay.from = Caller::External(STRANGER);
    assert_failure(
        testing::call::<NacklMinter>(&state, replay),
        status::UNAUTHORIZED,
    );

    assert_failure(
        testing::call::<NacklMinter>(&state, mint(Caller::Internal(avm(first)), 50)),
        status::UNAUTHORIZED,
    );
    assert_failure(
        testing::call::<NacklMinter>(&state, mint(Caller::Internal(avm(second)), 50)),
        MINT_UNAVAILABLE,
    );
}

#[test]
fn only_the_owner_can_lock_the_root_and_the_first_lock_is_permanent() {
    let state = fresh();
    let owner = Caller::External(OWNER);
    let locked_unset = testing::call::<NacklMinter>(&state, lock_root(owner));
    assert_root_event(&locked_unset, "tee.minter.root_locked", NO_ROOT);
    assert_failure(
        testing::call::<NacklMinter>(&testing::state(&locked_unset), set_root(owner, root(22))),
        status::UNAUTHORIZED,
    );
    let root = root(22);
    let state = testing::state(&testing::call::<NacklMinter>(&state, set_root(owner, root)));
    for stranger in [
        Caller::External(STRANGER),
        Caller::Internal(avm(Address::new(OWNER, OWNER))),
    ] {
        assert_failure(
            testing::call::<NacklMinter>(&state, lock_root(stranger)),
            status::UNAUTHORIZED,
        );
    }
    let output = testing::call::<NacklMinter>(&state, lock_root(owner));
    assert_root_event(&output, "tee.minter.root_locked", root);
    let state = testing::state(&output);
    assert_eq!(state[LOCK_OFFSET], 1);
    assert_eq!(owner_key(&state, OWNER_KEY_OFFSET), Some(OWNER));
    assert_failure(
        testing::call::<NacklMinter>(&state, set_root(owner, Address::new([1; 32], [2; 32]))),
        status::UNAUTHORIZED,
    );

    let mut repeat = lock_root(owner);
    repeat.mode = StateOutputMode::DataPatchList;
    let output = testing::call::<NacklMinter>(&state, repeat);
    assert_eq!(
        output,
        MessageOutput::success(avm_contract_sdk::StateUpdate::DataPatchList(Vec::new()))
    );
}

#[test]
fn mint_requires_the_whole_internal_root_address_and_positive_amount() {
    let state = fresh();
    let root = root(22);
    let caller = Caller::Internal(avm(root));
    assert_failure(
        testing::call::<NacklMinter>(&state, mint(caller, 1)),
        status::UNAUTHORIZED,
    );
    let state = testing::state(&testing::call::<NacklMinter>(
        &state,
        set_root(Caller::External(OWNER), root),
    ));
    for stranger in [
        Caller::External(OWNER),
        Caller::External(root.account_id()),
        Caller::Internal(avm(Address::new(root.dapp_id(), [32; 32]))),
        Caller::Internal(avm(Address::new([32; 32], root.account_id()))),
    ] {
        assert_failure(
            testing::call::<NacklMinter>(&state, mint(stranger, 1)),
            status::UNAUTHORIZED,
        );
    }
    assert_failure(
        testing::call::<NacklMinter>(&state, mint(caller, 0)),
        status::MALFORMED,
    );
    assert_failure(
        testing::call::<NacklMinter>(&state, mint(caller, 1)),
        MINT_UNAVAILABLE,
    );
}

#[test]
fn accepts_shell_topups_and_refuses_upgrades() {
    let state = fresh();
    let mut topup = call(
        Caller::Internal(avm(root(22))),
        method::RECEIVE,
        RECEIVE_BODY.to_vec(),
    );
    topup.value = vec![(SHELL_CURRENCY_ID, 100)];
    let output = testing::call::<NacklMinter>(&state, topup.clone());
    assert_eq!(testing::state(&output), state);
    assert!(output.outbound_intents.is_empty() && output.event_intents.is_empty());

    topup.value = vec![(NACKL_CURRENCY_ID, 100)];
    assert_failure(
        testing::call::<NacklMinter>(&state, topup),
        status::MALFORMED,
    );
    assert_failure(
        testing::call::<NacklMinter>(
            &state,
            call(Caller::External(OWNER), method::CODE_UPGRADE, Vec::new()),
        ),
        status::UNAUTHORIZED,
    );
}

#[cfg(feature = "system-mint")]
#[test]
fn sdk_mint_output_creates_currency_one_and_returns_it_to_the_root_with_the_recipient() {
    use avm_contract_sdk::{
        decode_message_input, encode_message_output, encode_mint_output, MintContract,
    };

    let root = root(22);
    let state = testing::state(&testing::call::<NacklMinter>(
        &fresh(),
        set_root(Caller::External(OWNER), root),
    ));
    let request = request(u128::MAX);
    let raw = testing::raw_input(&state, &mint(Caller::Internal(avm(root)), request.amount));
    let input = decode_message_input(&raw).unwrap();
    let (output, mints) = NacklMinter::process_mint_message(input);
    let value = CurrencyAmount {
        currency_id: NACKL_CURRENCY_ID,
        amount: request.amount,
    };
    assert_eq!(mints, vec![value]);
    assert_eq!(testing::state(&output), state);
    assert_eq!(output.outbound_intents.len(), 1);
    let payment = &output.outbound_intents[0];
    assert_eq!(payment.destination, avm(root));
    assert_eq!(payment.method_id, ROOT_NACKL_MINTED);
    assert_eq!(payment.body, request.to_body());
    assert_eq!(payment.extra, mints);
    assert_eq!(output.event_intents.len(), 1);
    assert_eq!(output.event_intents[0].event_name, "tee.minter.minted");
    assert_eq!(
        testing::fields(&output.event_intents[0]),
        vec![
            ("amount".into(), request.amount.to_le_bytes().to_vec()),
            ("to".into(), request.to.0.to_vec()),
        ]
    );
    let plain = encode_message_output(&output).unwrap();
    let encoded = encode_mint_output(&output, &mints).unwrap();
    assert_eq!(encoded.len(), plain.len() + 22);
    assert_eq!(
        &encoded[plain.len()..],
        &[
            1u16.to_le_bytes().as_slice(),
            NACKL_CURRENCY_ID.to_le_bytes().as_slice(),
            request.amount.to_le_bytes().as_slice(),
        ]
        .concat()
    );

    let raw = testing::raw_input(&state, &mint(Caller::Internal(avm(me())), 1));
    let (output, mints) = NacklMinter::process_mint_message(decode_message_input(&raw).unwrap());
    assert_failure(output, status::UNAUTHORIZED);
    assert!(mints.is_empty());
}
