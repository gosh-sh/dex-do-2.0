//! V7, G6: the limits of the pinned SDK that the contract keeps, each met on its own: the encoded
//! output of 1,048,576 bytes and the account data of 4,194,304 bytes. The calls go straight to the
//! contract, because the runtime never asks for a whole state of this size.
mod support;

use avm_contract_sdk::{
    decode_message_input, encode_message_output, AccountAddress, Contract, MessageOutput,
};
use serde_json::json;
use support::*;
use tee_verifier_contract::TeeVerifier;

const OUTPUT_BYTES: usize = 1_048_576;
const ACCOUNT_DATA_BYTES: usize = 4_194_304;

fn run(f: &Fixture, patch: bool, sender: AccountAddress, name: &str, body: &[u8]) -> MessageOutput {
    let mut input = frame(&f.state, sender, name, body, f.now, false);
    input[252] = u8::from(patch);
    TeeVerifier::process_message(decode_message_input(&input).unwrap())
}

/// The state of `releases` admitted releases beside the first one.
fn holding(releases: usize) -> Fixture {
    let mut f = Fixture::patched();
    assert_eq!(f.admit(RELEASE, measurements(), vec![]).status_code, 0);
    if releases > 0 {
        add_admissions(&mut f, releases);
    }
    f
}

#[test]
fn v7_a_whole_state_stops_at_the_output_limit_and_a_patch_of_it_does_not() {
    // Enough releases that this output fills up before the challenge quota does.
    let mut f = holding(1_500);
    let times = abi(br#"{"challenge_s":600,"registration_s":86400}"#);
    let set = |f: &Fixture, patch| run(f, patch, OWNER, "tee.set_times", &times);
    let length = |f: &Fixture| encode_message_output(&set(f, false)).unwrap().len();
    // Every challenge that one output can carry; one more is still within the quota of V7.
    let count = (OUTPUT_BYTES - length(&f)) / CHALLENGE_BYTES;
    assert!(4 + (count + 1) * CHALLENGE_BYTES <= partition_bytes(&f.state));
    let callers: Vec<_> = (0..count as u64).map(challenge_caller).collect();
    append_challenge_fixture(&mut f, &callers);
    let whole = set(&f, false);
    assert_eq!(apply_state(&f.state, &whole), f.state);
    let left = OUTPUT_BYTES - length(&f);
    assert!(left < CHALLENGE_BYTES);

    let next = challenge_caller(count as u64);
    assert_eq!(f.call(next, "tee.challenge", &json!({})).status_code, 0);
    refused(&set(&f, false), 1004);
    assert_eq!(apply_state(&f.state, &set(&f, true)), f.state);
}

#[test]
fn v7_the_account_data_limit_refuses_only_the_call_that_would_pass_it() {
    let one = holding(1).state.len() - holding(0).state.len();
    let mut f = holding((ACCOUNT_DATA_BYTES - holding(0).state.len()) / one - 1);
    let admit = |id: u8| {
        let body = json!({"release_id":hex::encode([id; 32]),"measurements":measurements(),
            "csp_ids":[],"module":false});
        abi(&json_bytes(&body).unwrap())
    };
    let last = run(&f, true, store(), "tee.admit", &admit(0xfd));
    f.state = apply_state(&f.state, &last);
    assert!(f.state.len() <= ACCOUNT_DATA_BYTES && f.state.len() + one > ACCOUNT_DATA_BYTES);
    refused(&run(&f, true, store(), "tee.admit", &admit(0xfe)), 1004);
    // The full account still takes what adds nothing: the same admission and a retirement.
    let again = run(&f, true, store(), "tee.admit", &admit(0xfd));
    assert_eq!(apply_state(&f.state, &again), f.state);
    let body = json!({"release_id":hex::encode(RELEASE),"retire_at":f.now + 1});
    let retire = run(
        &f,
        true,
        store(),
        "tee.retire",
        &abi(&json_bytes(&body).unwrap()),
    );
    assert!(apply_state(&f.state, &retire).len() < f.state.len());
}
