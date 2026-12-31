//! Ordinary successful synthetic host-input fixtures: no live authority.
use super::*;
use common::{
    avm,
    testing::{self, Call},
};
use tee_market_api::{Packages, FEE_UNIT};

fn fixture_with_old_tuple() -> State {
    let mut old = tests::fixture();
    old.shared.gosh = k1::hex32("8801ad3d18e686f5bfd78799042e5b673c1b4098e4c774c5ce5f799604dafb96");
    old.shared.ids = Ids {
        packages: Packages {
            book: k1::hex32("4359170453df54e7ddd51cc16b95ac49db4ff885457c55f98d3edc9fc3d29dcd"),
            boosts: k1::hex32("4f78bf541aafd916a67bba7c261408fc4ce286d0fe66ce04c794d76627f99d31"),
            code_store: k1::hex32(
                "92495a3f2d58f7622eb8e7af5685974b316eb901451d2ba81467ce22034152ec",
            ),
            order: k1::hex32("535088a16451e7e992769d608950e529bb41f9122defe366612448528e6e9fc8"),
            mining_root: k1::hex32(
                "7c52811530cab5bfab7f9532aa1cbc4b4859902781bbb8b9a89e16914d95a3a4",
            ),
            parameters: k1::hex32(
                "2ea830e1c6e71cc9ca3569fbedb505421de8184ee5d640a5af736d338c783eb8",
            ),
            nitro: k1::hex32("70038b09ef057364facddc190ceba70c166d37f21eb12d2d605850fdbc2bc921"),
            snp: k1::hex32("b1326cf3cd8f03e463cf0c9e81ee0fc36de5e5e8fd6425548c81f5e0cbf48b75"),
            tdx: k1::hex32("ef21f61be57fbb25fe128cd1b2f9744d850145fb3deca7c06fef271a326f589d"),
            wallet: k1::hex32("827f15cb3c6c878e0b0c89e87752e19922af020baa4553fe051bf0d4a7faa9be"),
            mamaboard_catalog: k1::hex32(
                "d03999ca90cacc5050e60736858dd574fa77c8da086bfc5a03cb0fe298715421",
            ),
        },
    };
    assert_eq!(
        common::crypto::sha256(&k1::ids_bytes(&old.shared.ids)),
        BOOTSTRAP_OLD_IDS_SHA256
    );
    old
}

/// The answer of `from` to a message of the Root, with the value that a refusal returns.
fn callback_frame(raw: &[u8], target: Address, from: Address, handler: u64, code: u32) -> Vec<u8> {
    let mut c = Call::new(
        avm(target),
        Caller::Internal(avm(from)),
        handler,
        vec![],
        1_798_500_001,
    );
    c.seq_no = 3_045_461;
    c.mode = StateOutputMode::DataPatchList;
    if code != 0 {
        c.value = vec![(SHELL_CURRENCY_ID, 12 * FEE_UNIT)];
    }
    c.balance = vec![(SHELL_CURRENCY_ID, 2_000 * FEE_UNIT)];
    c.fuel = FEE_UNIT;
    let mut frame = testing::raw_input(raw, &c);
    let mut header = vec![0x31; 32];
    header.extend_from_slice(&target.0);
    header.extend_from_slice(&code.to_le_bytes());
    let msg = insert_header(&mut frame, &c, raw, header);
    frame[msg + 1] = 1;
    frame
}

/// The call with the empty admission history of `provider`, which the caller asked for.
fn unadmitted_frame(raw: &[u8], c: &Call, provider: Address) -> Vec<u8> {
    use tee_market_api::provider_admission::EVENT_CLASS;
    let mut frame = testing::raw_input(raw, c);
    let mut request = vec![1, 0, 0, 0];
    provider.encode(&mut request);
    EVENT_CLASS.encode(&mut request);
    let msg = insert_header(&mut frame, c, raw, request);
    frame[msg + 1] |= 8;
    frame.truncate(frame.len() - 4);
    frame.extend([8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    frame
}

fn insert_header(frame: &mut Vec<u8>, c: &Call, raw: &[u8], header: Vec<u8>) -> usize {
    let at = 260 + 2 + 20 * c.balance.len() + 4 + raw.len();
    let msg = at + 4;
    let n = u32::from_le_bytes(frame[at..msg].try_into().unwrap());
    frame[at..msg].copy_from_slice(&(n + header.len() as u32).to_le_bytes());
    frame.splice(msg + 176..msg + 176, header);
    msg
}

fn run(frame: &[u8]) -> MessageOutput {
    MiningRoot::process_message(decode_message_input(frame).unwrap())
}

fn call_fixture(frame: &[u8], target: Address) -> MessageOutput {
    let input = decode_message_input(frame).unwrap();
    common::respond(&input, process_bound(&input, target))
}

fn hex(b: &[u8]) -> alloc::string::String {
    b.iter().map(|x| alloc::format!("{x:02x}")).collect()
}
fn export(name: &str, frame: &[u8], out: &MessageOutput, budget: u64) {
    if let Some(path) = std::env::var_os("ROOT_BOOTSTRAP_POSITIVE_VECTORS") {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        let data = avm_contract_sdk::encode_message_output(out).unwrap();
        writeln!(f,r#"{{"name":"{name}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":{},"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"{}","route":"paid","remainder":"burn"}}}}"#,hex(frame),hex(&data),budget*1_000_000,budget).unwrap();
    }
}

fn endpoints(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| alloc::format!("https://provider-{i}.example/v1").into_bytes())
        .collect()
}

fn activation(old: &State, list: Vec<Vec<u8>>, mode: StateOutputMode) -> Call {
    let mut c = tests::admin(
        old,
        method::ROOT_ACTIVATE_MARKET,
        Activate {
            expected_level0: 14,
            fresh_ids: tests::new_ids(&old.shared),
            codes: vec![[77; 32]],
            endpoints: list.clone(),
        }
        .to_body(),
        mode,
    );
    c.value = vec![(SHELL_CURRENCY_ID, 15 * FEE_UNIT * list.len() as u128)];
    c.fuel = 32 * FEE_UNIT;
    c
}

fn provider(target: Address, endpoint: &[u8]) -> Address {
    k1::provider_eligibility(
        &target,
        &tee_market_api::provider_admission::PROVIDER_ELIGIBILITY_PACKAGE,
        &common::crypto::sha256(endpoint),
    )
}

#[test]
fn activation_creates_the_whole_first_list_and_the_ordinary_state_at_once() {
    let old = fixture_with_old_tuple();
    let target = k1::mining_root(&old.shared);
    let initial = tests::old_bytes(&old, Some(old.epoch_start));
    for count in [1, 3, 5] {
        for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
            let list = endpoints(count);
            let frame = testing::raw_input(&initial, &activation(&old, list.clone(), mode));
            let out = call_fixture(&frame, target);
            assert_eq!(out.status_code, 0);
            assert_eq!(out.outbound_intents.len(), count);
            assert_eq!(out.callback_intents.len(), count);
            for (init, endpoint) in out.outbound_intents.iter().zip(&list) {
                assert_eq!(addr(init.destination), provider(target, endpoint));
                assert_eq!(init.extra, common::shell(12 * FEE_UNIT));
                assert_eq!(init.fuel_fee_shells, FEE_UNIT);
            }
            export(
                &alloc::format!("activation-{count}-{mode:?}"),
                &frame,
                &out,
                32,
            );
            let raw = testing::applied(&initial, &out);
            assert_eq!(raw[0], ROLE_PROVIDER_ANCHORED);
            let footer = provider_journal::initial_footer_after(7).unwrap();
            let prefix = raw.strip_suffix(footer.as_slice()).unwrap();
            let state = State::from_bytes(prefix).unwrap();
            assert_eq!(state.reward, old.reward);
            assert!(!state.reward_configured && state.votes.listed.is_empty());
            assert_eq!(state.votes.proposals().unwrap().next_id, 7);

            // Every answer, also a refusal with its SHELL, is taken and changes nothing.
            for (callback, init) in out.callback_intents.iter().zip(&out.outbound_intents) {
                for code in [0, status::MALFORMED] {
                    let from = addr(init.destination);
                    let frame =
                        callback_frame(&raw, target, from, callback.handler_method_id, code);
                    let answer = run(&frame);
                    assert_eq!(answer.status_code, 0);
                    assert!(answer.outbound_intents.is_empty() && answer.event_intents.is_empty());
                    assert_eq!(testing::applied(&raw, &answer), raw);
                }
            }
            let again = testing::call::<MiningRoot>(&raw, activation(&old, list, mode));
            assert_eq!(again.status_code, status::MALFORMED);
        }
    }
}

#[test]
fn activation_refuses_another_amount_and_a_list_that_is_not_canonical() {
    let old = fixture_with_old_tuple();
    let target = k1::mining_root(&old.shared);
    let initial = tests::old_bytes(&old, Some(old.epoch_start));
    let mode = StateOutputMode::DataPatchList;
    let answer = |c: Call| {
        let out = call_fixture(&testing::raw_input(&initial, &c), target);
        assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
        out.status_code
    };
    for amount in [45 * FEE_UNIT - 1, 45 * FEE_UNIT + 1] {
        let mut c = activation(&old, endpoints(3), mode);
        c.value = vec![(SHELL_CURRENCY_ID, amount)];
        assert_eq!(answer(c), status::NOT_COVERED);
    }
    let one = endpoints(1).remove(0);
    for list in [
        vec![one.clone(), one],
        vec![b"http://a.example/v1".to_vec()],
    ] {
        assert_eq!(answer(activation(&old, list, mode)), status::MALFORMED);
    }
    assert_eq!(
        answer(activation(&old, Vec::new(), mode)),
        status::UNAUTHORIZED
    );
}

#[test]
fn a_refused_provider_leaves_the_root_working_and_is_admitted_by_a_vote() {
    let old = fixture_with_old_tuple();
    let target = k1::mining_root(&old.shared);
    let initial = tests::old_bytes(&old, Some(old.epoch_start));
    let mode = StateOutputMode::DataPatchList;
    let list = endpoints(3);
    let out = call_fixture(
        &testing::raw_input(&initial, &activation(&old, list.clone(), mode)),
        target,
    );
    let raw = testing::applied(&initial, &out);
    let refused = provider(target, &list[1]);
    let handler = out.callback_intents[1].handler_method_id;
    let raw = testing::applied(
        &raw,
        &run(&callback_frame(&raw, target, refused, handler, 56)),
    );

    // K4: the multisig can still change the code.
    let mut body = b"ACUG".to_vec();
    body.extend([33; 32]);
    body.extend([44; 32]);
    body.extend([0; 4]);
    let upgrade = tests::admin(&old, method::CODE_UPGRADE, body, mode);
    let upgraded = testing::call::<MiningRoot>(&raw, upgrade);
    assert_eq!(upgraded.status_code, 0);
    assert!(upgraded.code_upgrade_intent.is_some());

    // Rewards are configured, and holders with recognized NACKL vote as usual.
    let params = tests::admin(&old, method::ROOT_SET_PARAMS, old.reward.to_body(), mode);
    let configured = testing::call::<MiningRoot>(&raw, params);
    assert_eq!(configured.status_code, 0);
    let raw = testing::applied(&raw, &configured);
    let footer = provider_journal::initial_footer_after(7).unwrap();
    let mut state = State::from_bytes(raw.strip_suffix(footer.as_slice()).unwrap()).unwrap();
    state.total_locked = 100;
    let mut raw = state.to_bytes();
    raw.extend(&footer);
    let key = [29; 32];
    let mut c = tests::admin(
        &old,
        method::ROOT_PROPOSE,
        tee_market_api::Propose {
            amount: 1,
            request_id: 1,
            choice: tee_market_api::CHOICE_YES,
            wallet_key: key,
            endpoint: list[1].clone(),
            action: tee_market_api::ACTION_ADMIT,
        }
        .to_body(),
        mode,
    );
    c.from = Caller::Internal(avm(k1::boosts(
        &state.shared,
        &k1::wallet(&state.shared, &key),
    )));
    c.value = vec![
        (NACKL_CURRENCY_ID, 1),
        (
            SHELL_CURRENCY_ID,
            tee_market_api::PROPOSAL_CREATION_ATTACHMENT,
        ),
    ];
    c.balance = vec![
        (NACKL_CURRENCY_ID, 1),
        (SHELL_CURRENCY_ID, 2_000 * FEE_UNIT),
    ];
    let proposed = run(&unadmitted_frame(&raw, &c, refused));
    assert_eq!(proposed.status_code, 0);
    let raw = testing::applied(&raw, &proposed);
    let child = &proposed.outbound_intents[0];
    let opened = run(&callback_frame(
        &raw,
        target,
        addr(child.destination),
        proposed.callback_intents[0].handler_method_id,
        0,
    ));
    assert_eq!(opened.status_code, 0);
    let raw = testing::applied(&raw, &opened);
    let mut c = tests::admin(
        &old,
        method::ROOT_VOTE_DECIDED,
        tee_market_api::MiningVoteDecision {
            terms: tee_market_api::MiningVoteInit::from_bytes(&child.body[296..]).unwrap(),
            id: 8,
            accepted: true,
            yes: 80,
            no: 1,
            supply: 100,
        }
        .to_body(),
        mode,
    );
    c.from = Caller::Internal(child.destination);
    c.time += tee_market_api::VOTE_PERIOD_S + 1;
    let decided = run(&unadmitted_frame(&raw, &c, refused));
    assert_eq!(decided.status_code, 0);
    assert_eq!(addr(decided.outbound_intents[0].destination), refused);
    assert!(decided.outbound_intents[0].body.starts_with(b"ACDP"));
}
