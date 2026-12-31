use super::*;
use common::avm;
use common::testing::{self, envelope, ids, multisig, shared, Call, DAPP};
use tee_market_api::status;
use tee_market_api::{Address, MinerRelease, Release};

const NOW: u32 = 9_000;

fn funded_call(to: AccountAddress, from: Caller, method: u64, body: Vec<u8>, time: u32) -> Call {
    let mut c = Call::new(to, from, method, body, time);
    c.balance = vec![(tee_market_api::SHELL_CURRENCY_ID, 1_000_000_000_000_000_000)];
    if method == crate::ORDER_DAUGHTER_DELIVERED {
        c.value = vec![(
            tee_market_api::SHELL_CURRENCY_ID,
            tee_market_api::CODE_STORE_DAUGHTER_FORWARD_FUNDING,
        )];
    }
    c
}

fn me() -> Address {
    k1::code_store(&shared())
}

fn deploy_with(package: [u8; 32], owner: [u8; 32], init: &[u8]) -> MessageOutput {
    testing::init::<CodeStore>(funded_call(
        avm(me()),
        Caller::Internal(multisig()),
        0xd3,
        envelope(package, owner, k1::CODE_STORE_SALT, init),
        NOW,
    ))
}

fn fresh() -> Vec<u8> {
    testing::state(&deploy_with(
        ids().packages.code_store,
        DAPP,
        &k1::shared_init(&shared()),
    ))
}

fn releases(s: &[u8]) -> Vec<AddArgs> {
    match Account::from_bytes(s).unwrap() {
        Account::Store(c) => c.releases,
    }
}

fn release(snapshot: u8, platforms: &[u8]) -> AddArgs {
    AddArgs {
        snapshot_hash: [snapshot; 32],
        module: Release {
            release_id: [0xa0 + snapshot; 32],
            measurements: format!(
                "{{\"pcr0\":[\"{}\"]}}",
                format!("{snapshot:02x}").repeat(48)
            )
            .into_bytes(),
        },
        miner_releases: platforms
            .iter()
            .enumerate()
            .map(|(i, &p)| MinerRelease {
                platform: p,
                release: Release {
                    release_id: [i as u8 + 1; 32],
                    measurements: format!("{{\"os\":{i}}}").into_bytes(),
                },
            })
            .collect(),
        csp_ids: br#"["cloud-a"]"#.to_vec(),
        adapter_digests: Vec::new(),
    }
}

fn add(state: &[u8], from: Caller, a: &AddArgs) -> MessageOutput {
    testing::call::<CodeStore>(
        state,
        funded_call(avm(me()), from, method::CODE_STORE_ADD, a.to_body(), NOW),
    )
}

fn assert_malformed_without_effects(out: &MessageOutput) {
    assert_eq!(out.status_code, status::MALFORMED);
    assert!(out.state_update.is_none());
    assert!(out.event_intents.is_empty());
    assert!(out.outbound_intents.is_empty());
    assert!(out.callback_intents.is_empty());
    assert!(out.callback_result_body.is_empty());
    assert!(out.code_upgrade_intent.is_none());
}

fn store_init(s: &[u8]) -> Shared {
    match Account::from_bytes(s).unwrap() {
        Account::Store(c) => c.init,
    }
}

fn code_locked(s: &[u8]) -> bool {
    match Account::from_bytes(s).unwrap() {
        Account::Store(c) => c.code_locked,
    }
}

#[test]
fn deploy_checks_the_k1_identity() {
    let s = fresh();
    assert_eq!(s[0], ROLE_CATALOG_CODE_STORE);
    assert!(releases(&s).is_empty());
    assert_eq!(store_init(&s), shared());
    let init = k1::shared_init(&shared());
    let longer = [init.as_slice(), &[0]].concat();
    for bad in [
        &init[1..],
        &longer[..],
        &[][..],
        &[tee_market_api::ROLE_PUBLICATION][..],
    ] {
        assert_eq!(
            deploy_with(ids().packages.code_store, DAPP, bad).status_code,
            status::MALFORMED
        );
    }
    // `gosh` is the deploy's owner id: another owner is another, unused
    // account, whose state names that owner.
    let other = testing::state(&deploy_with(ids().packages.code_store, [1; 32], &init));
    assert_eq!(store_init(&other).gosh, [1; 32]);
    assert_eq!(store_init(&other).ids, ids());
    let again = funded_call(
        avm(me()),
        Caller::Internal(multisig()),
        0xd3,
        envelope(ids().packages.code_store, DAPP, k1::CODE_STORE_SALT, &init),
        NOW,
    );
    assert_eq!(
        testing::init_on::<CodeStore>(&s, again).status_code,
        status::MALFORMED
    );
}

#[test]
fn old_ten_id_store_states_are_refused() {
    let ids = k1::shared_init(&shared());
    let mut old = vec![6];
    old.extend(DAPP);
    old.extend(&ids[..320]);
    old.extend([0; 17]);
    assert!(Account::from_bytes(&old).is_err());
    let mut call = funded_call(
        avm(me()),
        Caller::Internal(multisig()),
        method::CODE_STORE_ADD,
        release(1, &[platform::TDX]).to_body(),
        NOW,
    );
    call.mode = StateOutputMode::DataPatchList;
    assert_eq!(
        testing::call::<CodeStore>(&old, call).status_code,
        status::MALFORMED
    );
}

#[test]
fn k4_lock_code_is_multisig_only_idempotent_and_blocks_upgrade() {
    let s = fresh();
    assert!(!code_locked(&s));
    let body = tee_market_api::RECEIVE_BODY.to_vec();
    let unauthorized = testing::call::<CodeStore>(
        &s,
        funded_call(
            avm(me()),
            Caller::Internal(testing::at(7)),
            method::LOCK_CODE,
            body.clone(),
            NOW,
        ),
    );
    assert_eq!(unauthorized.status_code, status::UNAUTHORIZED);
    let locked = testing::call::<CodeStore>(
        &s,
        funded_call(
            avm(me()),
            Caller::Internal(multisig()),
            method::LOCK_CODE,
            body.clone(),
            NOW,
        ),
    );
    assert_eq!(locked.status_code, 0);
    assert!(code_locked(&testing::state(&locked)));
    assert_eq!(locked.event_intents.len(), 1);
    assert_eq!(locked.event_intents[0].event_name, "tee.code.locked");
    let fields = testing::fields(&locked.event_intents[0]);
    assert_eq!(fields.len(), 1);
    assert_eq!(fields[0].0, "selected_code_id");
    assert_eq!(fields[0].1, vec![8; 32]);
    let locked_state = testing::state(&locked);
    let repeated = testing::call::<CodeStore>(
        &locked_state,
        funded_call(
            avm(me()),
            Caller::Internal(multisig()),
            method::LOCK_CODE,
            body,
            NOW,
        ),
    );
    assert_eq!(repeated.status_code, 0);
    assert!(repeated.event_intents.is_empty());
    assert_eq!(testing::applied(&locked_state, &repeated), locked_state);
    let mut upgrade = b"ACUG".to_vec();
    upgrade.extend([33; 32]);
    upgrade.extend([44; 32]);
    upgrade.extend([0; 4]);
    let refused = testing::call::<CodeStore>(
        &locked_state,
        funded_call(
            avm(me()),
            Caller::Internal(multisig()),
            method::CODE_UPGRADE,
            upgrade,
            NOW,
        ),
    );
    assert_eq!(refused.status_code, status::UNAUTHORIZED);
}

#[test]
fn only_the_multisig_deploys_the_code_store() {
    let pkg = ids().packages.code_store;
    let deploy = envelope(pkg, DAPP, k1::CODE_STORE_SALT, &k1::shared_init(&shared()));
    testing::only_the_multisig_deploys::<CodeStore>(avm(me()), &deploy);
    // K1 line 14: the deployer is the first contract of the store's own
    // DApp; the GOSH multisig does not deploy into another DApp.
    let foreign = avm(Address::new([5; 32], [6; 32]));
    let by = |from: AccountAddress| {
        testing::init::<CodeStore>(funded_call(
            foreign,
            Caller::Internal(from),
            0xd3,
            deploy.clone(),
            NOW,
        ))
    };
    let out = by(multisig());
    assert_eq!(out.status_code, status::UNAUTHORIZED);
    assert!(out.state_update.is_none() && out.event_intents.is_empty());
    assert_eq!(by(avm(Address::new([5; 32], [5; 32]))).status_code, 0);
    assert_eq!(
        by(avm(Address::new([5; 32], [9; 32]))).status_code,
        status::UNAUTHORIZED
    );
}

#[test]
fn anyone_tops_up_the_code_store() {
    testing::anyone_tops_up::<CodeStore>(avm(me()), &fresh());
}

#[test]
fn an_external_deploy_is_an_unused_copy_with_the_ids_init() {
    let deploy = |init: &[u8]| {
        testing::init::<CodeStore>(funded_call(
            avm(me()),
            Caller::External([3; 32]),
            0xd3,
            envelope(ids().packages.code_store, DAPP, k1::CODE_STORE_SALT, init),
            NOW,
        ))
    };
    let s = testing::state(&deploy(&k1::shared_init(&shared())));
    assert_eq!(s, fresh());
    assert_ne!(s[0], tee_market_api::ROLE_PUBLICATION);
    assert_eq!(
        deploy(&[tee_market_api::ROLE_PUBLICATION]).status_code,
        status::MALFORMED
    );
}

#[test]
fn only_the_multisig_adds_a_release_and_each_verifier_and_the_order_contract_learn_it() {
    let s = fresh();
    let r = release(1, &[platform::SNP, platform::TDX]);
    for from in [Caller::Internal(testing::at(7)), Caller::External(DAPP)] {
        let out = add(&s, from, &r);
        assert_eq!(out.status_code, 1001);
        assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
    }
    let out = add(&s, Caller::Internal(multisig()), &r);
    let s2 = testing::state(&out);
    assert_eq!(releases(&s2), vec![r.clone()]);
    let sh = shared();
    let v = |p| avm(k1::verifier(&sh, p).unwrap());
    let order = avm(k1::order(&sh));
    let got: Vec<_> = out
        .outbound_intents
        .iter()
        .map(|o| (o.destination, o.method_id))
        .collect();
    assert_eq!(
        got,
        vec![
            (v(platform::NITRO), method::TEE_ADMIT),
            (v(platform::SNP), method::TEE_ADMIT),
            (order, method::ORDER_ADMIT),
            (v(platform::TDX), method::TEE_ADMIT),
            (order, method::ORDER_ADMIT),
        ]
    );
    let body = &out.outbound_intents[2].body;
    let json = format!("{{\"release_id\":\"{}\"}}", "01".repeat(32));
    assert_eq!(&body[4..], json.as_bytes());
    assert_eq!(
        u32::from_le_bytes(body[..4].try_into().unwrap()) as usize,
        json.len()
    );
    let admit = |i: usize| String::from_utf8(out.outbound_intents[i].body[4..].to_vec()).unwrap();
    assert_eq!(
        admit(1),
        format!(
            "{{\"csp_ids\":[\"cloud-a\"],\"measurements\":{{\"os\":0}},\"module\":false,\"release_id\":\"{0}\"}}",
            "01".repeat(32)
        )
    );
    assert!(admit(3).starts_with("{\"csp_ids\":[],\"measurements\":"));
    assert!(admit(3).contains(",\"module\":false,\"release_id\":"));
    assert!(admit(0).contains(&format!("\"pcr0\":[\"{}\"]", "01".repeat(48))));
    assert_eq!(out.event_intents[0].event_name, event::RELEASE_ADDED);
    let again = testing::state(&add(&s2, Caller::Internal(multisig()), &r));
    assert_eq!(releases(&again).len(), 2);
}

#[test]
fn malformed_releases_are_refused() {
    let s = fresh();
    assert_eq!(
        add(&s, Caller::Internal(multisig()), &release(1, &[])).status_code,
        0
    );
    assert_eq!(
        add(
            &s,
            Caller::Internal(multisig()),
            &release(1, &[platform::SNP; 9])
        )
        .status_code,
        0
    );
    for bad in [release(1, &[9]), release(1, &[platform::SNP, 9])] {
        assert_eq!(
            add(&s, Caller::Internal(multisig()), &bad).status_code,
            1002
        );
    }
}

#[test]
fn releases_are_bounded_by_state_bytes_not_by_count() {
    let mut s = fresh();
    let mut publication = release(1, &[platform::TDX]);
    publication.module.measurements = format!("{{\"x\":\"{}\"}}", "a".repeat(20_000)).into_bytes();
    let encoded_len = publication.to_bytes().len();
    let available = (MAX_STATE - s.len()) / encoded_len;
    for n in 0..=available {
        publication.snapshot_hash[..4].copy_from_slice(&(n as u32).to_le_bytes());
        let mut c = funded_call(
            avm(me()),
            Caller::Internal(multisig()),
            method::CODE_STORE_ADD,
            publication.to_body(),
            NOW,
        );
        if s.len() > 65_536 {
            c.mode = StateOutputMode::DataPatchList;
        }
        let out = testing::call::<CodeStore>(&s, c);
        if n == available {
            assert_eq!(out.status_code, status::FULL);
            assert!(out.state_update.is_none());
            assert!(out.event_intents.is_empty());
            assert!(out.outbound_intents.is_empty());
        } else {
            s = testing::applied(&s, &out);
        }
    }
    assert!(s.len() <= MAX_STATE && s.len() + encoded_len > MAX_STATE);
    assert_eq!(releases(&s).len(), available);
}

/// Runs the store's own continuation calls until no admission is left,
/// checking every output against the AVM caps; returns the final state and
/// every admission event and message.
fn drain(
    mut s: Vec<u8>,
    first: MessageOutput,
) -> (Vec<u8>, Vec<EventIntent>, Vec<OutboundIntent>, usize) {
    let (mut events, mut messages, mut calls) = (Vec::new(), Vec::new(), 1);
    let mut out = first;
    loop {
        // Every continuation has an empty body.
        for own in out
            .outbound_intents
            .iter()
            .filter(|o| o.method_id == method::CODE_STORE_ADD)
        {
            assert_eq!(
                (own.destination, &own.body),
                (avm(me()), &k1::abi_bytes(&[]))
            );
        }
        assert_eq!(out.status_code, 0, "{out:?}");
        assert!(out.event_intents.len() <= 256);
        assert!(out
            .event_intents
            .iter()
            .all(|e| testing::event_size(e) <= 500));
        for (admitted, message) in out
            .event_intents
            .iter()
            .filter(|e| e.event_name == event::RELEASE_ADMITTED)
            .zip(
                out.outbound_intents
                    .iter()
                    .filter(|m| m.method_id == method::TEE_ADMIT),
            )
        {
            let id = testing::fields(admitted)
                .into_iter()
                .find(|f| f.0 == "release_id")
                .unwrap()
                .1;
            let ordinal = testing::field(admitted, "admission").unwrap();
            let parts: Vec<_> = out
                .event_intents
                .iter()
                .filter(|e| {
                    e.event_name == "tee.release.body"
                        && testing::field(e, "admission") == Some(ordinal)
                        && testing::fields(e)
                            .iter()
                            .any(|f| f.0 == "release_id" && f.1 == id)
                })
                .cloned()
                .collect();
            assert_eq!(
                testing::joined_numbered(&parts, "tee.release.body", "data"),
                &message.body[4..]
            );
        }
        assert!(out.outbound_intents.len() <= 1024);
        assert!(encode_message_output(&out).unwrap().len() <= 1_048_576);
        if let Some(StateUpdate::DataPatchList(p)) = &out.state_update {
            assert!(p.iter().map(|x| x.new_bytes.len()).sum::<usize>() <= 262_144);
        }
        s = testing::applied(&s, &out);
        let again = out
            .outbound_intents
            .iter()
            .any(|o| o.method_id == method::CODE_STORE_ADD);
        events.extend(
            out.event_intents
                .into_iter()
                .filter(|e| e.event_name == event::RELEASE_ADMITTED),
        );
        messages.extend(
            out.outbound_intents
                .into_iter()
                .filter(|o| o.method_id != method::CODE_STORE_ADD),
        );
        if !again {
            return (s, events, messages, calls);
        }
        let mut c = funded_call(
            avm(me()),
            Caller::Internal(avm(me())),
            method::CODE_STORE_ADD,
            k1::abi_bytes(&[]),
            NOW,
        );
        c.mode = StateOutputMode::DataPatchList;
        out = testing::call::<CodeStore>(&s, c);
        calls += 1;
    }
}

/// A publication of `n` miner releases with distinct ids, alternating TDX
/// and SNP.
fn many(snapshot: u8, n: usize) -> AddArgs {
    let mut r = release(snapshot, &[]);
    r.miner_releases = (0..n)
        .map(|i| {
            let mut release_id = [snapshot; 32];
            release_id[..4].copy_from_slice(&(i as u32).to_le_bytes());
            MinerRelease {
                platform: [platform::TDX, platform::SNP][i % 2],
                release: Release {
                    release_id,
                    measurements: format!("{{\"os\":{i}}}").into_bytes(),
                },
            }
        })
        .collect();
    r
}

/// Owner decision of 24.11.2026: no limit on miner releases per add; the
/// store admits what fits and calls itself for the rest.
#[test]
fn a_thousand_miner_releases_are_admitted_by_self_calls() {
    let s = fresh();
    let r = many(1, 1_000);
    let out = add(&s, Caller::Internal(multisig()), &r);
    assert_eq!(out.event_intents[0].event_name, event::RELEASE_ADDED);
    let continued: Vec<_> = out
        .outbound_intents
        .iter()
        .filter(|o| o.method_id == method::CODE_STORE_ADD)
        .collect();
    assert_eq!(
        (
            continued.len(),
            continued[0].destination,
            continued[0].fuel_fee_shells
        ),
        (1, avm(me()), common::FUEL)
    );
    let (s, events, messages, calls) = drain(s, out);
    assert_eq!(calls, 1 + (1_001usize - 127).div_ceil(128));
    assert_eq!(events.len(), 1_001);
    assert_eq!(messages.len(), 1 + 2 * 1_000);
    let ids: Vec<_> = events
        .iter()
        .map(|e| {
            testing::fields(e)
                .into_iter()
                .find(|f| f.0 == "release_id")
                .unwrap()
                .1
        })
        .collect();
    assert_eq!(ids[0], r.module.release_id);
    for (i, m) in r.miner_releases.iter().enumerate() {
        assert_eq!(ids[i + 1], m.release.release_id, "admitted once, in order");
    }
    let Account::Store(st) = Account::from_bytes(&s).unwrap();
    assert_eq!((st.next_release, st.next_item), (1, 0));
    assert_eq!(st.releases, vec![r]);
    // A stray continuation after the end does nothing.
    let mut c = funded_call(
        avm(me()),
        Caller::Internal(avm(me())),
        method::CODE_STORE_ADD,
        k1::abi_bytes(&[]),
        NOW,
    );
    c.mode = StateOutputMode::DataPatchList;
    let out = testing::call::<CodeStore>(&s, c);
    assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
    assert_eq!(testing::applied(&s, &out), s);
}

#[test]
fn only_the_store_or_the_multisig_continues_admissions() {
    let s = fresh();
    let r = many(1, 300);
    let s = testing::applied(&s, &add(&s, Caller::Internal(multisig()), &r));
    let continue_from = |who| {
        testing::call::<CodeStore>(
            &s,
            funded_call(
                avm(me()),
                who,
                method::CODE_STORE_ADD,
                k1::abi_bytes(&[]),
                NOW,
            ),
        )
    };
    for who in [Caller::Internal(testing::at(7)), Caller::External(DAPP)] {
        assert_eq!(continue_from(who).status_code, status::UNAUTHORIZED);
    }
    for who in [Caller::Internal(avm(me())), Caller::Internal(multisig())] {
        let out = continue_from(who);
        assert_eq!(out.status_code, 0);
        assert_eq!(out.event_intents.len(), 256);
        assert_eq!(
            out.event_intents
                .iter()
                .filter(|e| e.event_name == event::RELEASE_ADMITTED)
                .count(),
            128
        );
    }
}

/// A second publication while the first is still being admitted waits for
/// it: admissions follow the publications' order.
#[test]
fn publications_are_admitted_in_order() {
    let s = fresh();
    let first = release(1, &[platform::TDX; 250]);
    let second = release(2, &[platform::SNP; 3]);
    let out = add(&s, Caller::Internal(multisig()), &first);
    let s = testing::applied(&s, &out);
    let out = add(&s, Caller::Internal(multisig()), &second);
    let admitted: Vec<_> = out
        .event_intents
        .iter()
        .filter(|e| e.event_name == event::RELEASE_ADMITTED)
        .map(|e| {
            testing::fields(e)
                .into_iter()
                .find(|f| f.0 == "release_id")
                .unwrap()
                .1
        })
        .collect();
    assert_eq!(admitted.len(), 127);
    assert_eq!(admitted[251 - 127], second.module.release_id);
    let (_, remaining, messages, _) = drain(s, out);
    assert_eq!(remaining.len(), 251 - 127 + 4);
    assert!(messages.len() < 2 * 254);
}

#[test]
fn measurements_are_bounded_only_by_the_message_size() {
    let s = fresh();
    let mut r = release(1, &[platform::TDX]);
    r.miner_releases[0].release.measurements =
        format!("{{\"x\":\"{}\"}}", "a".repeat(5_000)).into_bytes();
    let out = add(&s, Caller::Internal(multisig()), &r);
    assert_eq!(out.status_code, 0);
}

#[test]
fn each_admission_body_fits_the_network_limit() {
    let s = fresh();
    let mut r = release(1, &[platform::TDX]);
    r.module.measurements = b"{}".to_vec();
    r.csp_ids = b"[]".to_vec();
    // Four ABI length bytes plus the literal JSON fields use 137 bytes
    // when the measurement is {"x":""} and csp_ids is [].
    for (body_bytes, expected) in [(65_536, 0), (65_537, status::MALFORMED)] {
        r.miner_releases[0].release.measurements =
            format!("{{\"x\":\"{}\"}}", "a".repeat(body_bytes - 137)).into_bytes();
        assert!(r.to_bytes().len() <= 65_536);
        let out = add(&s, Caller::Internal(multisig()), &r);
        assert_eq!(out.status_code, expected);
        if expected == 0 {
            assert_eq!(out.outbound_intents[1].body.len(), 65_536);
        } else {
            assert_malformed_without_effects(&out);
        }
    }
    // A network-valid incoming body may still expand past that outbound cap.
    let padding = 65_536 - r.to_bytes().len();
    let raw = &mut r.miner_releases[0].release.measurements;
    raw.splice(raw.len() - 2..raw.len() - 2, vec![b'a'; padding]);
    assert_eq!(r.to_bytes().len(), 65_536);
    assert_malformed_without_effects(&add(&s, Caller::Internal(multisig()), &r));
}

#[test]
fn a_large_csp_fanout_is_split_by_bytes_across_calls() {
    let s = fresh();
    let mut r = release(1, &[platform::SNP; 254]);
    r.csp_ids = format!("[\"{}\"]", "a".repeat(5_000)).into_bytes();
    assert!(r.to_bytes().len() < 65_536);
    let out = add(&s, Caller::Internal(multisig()), &r);
    let first = out
        .event_intents
        .iter()
        .filter(|e| e.event_name == event::RELEASE_ADMITTED)
        .count();
    assert!(first < ADMIT_BATCH, "{first}");
    let (_, events, messages, calls) = drain(s, out);
    assert!(calls > 2, "{calls}");
    assert_eq!(events.len(), 255);
    assert_eq!(messages.len(), 1 + 2 * 254);
}

#[test]
fn raw_abi_batches_are_not_limited_by_an_arbitrary_add_body_cap() {
    let s = fresh();
    let mut r = release(1, &[platform::TDX; 40]);
    for m in &mut r.miner_releases {
        m.release.measurements = b"{}".to_vec();
    }
    let padding = 200_000 - r.to_bytes().len();
    for (index, m) in r.miner_releases.iter_mut().enumerate() {
        let bytes = padding / 40 + usize::from(index < padding % 40);
        m.release.measurements = format!("{{\"x\":\"{}\"}}", "a".repeat(bytes - 6)).into_bytes();
    }
    assert_eq!(r.to_bytes().len(), 200_000);
    for _ in 0..2 {
        let out = add(&s, Caller::Internal(multisig()), &r);
        assert_eq!(out.status_code, 0);
        assert!(out.event_intents.len() <= 256);
        assert!(out.outbound_intents.iter().all(|m| m.body.len() <= 65_536));
        let (_, events, messages, calls) = drain(s.clone(), out);
        assert_eq!(events.len(), 41);
        assert_eq!(messages.len(), 81);
        assert!(calls > 1);
        let raw = &mut r.miner_releases[0].release.measurements;
        raw.insert(raw.len() - 2, b'a');
    }
}

#[test]
fn the_code_upgrade_reads_only_the_state_prefix_and_is_multisig_only() {
    assert_eq!(method::CODE_UPGRADE, CODE_UPGRADE_METHOD_ID);
    let s = testing::applied(
        &fresh(),
        &add(
            &fresh(),
            Caller::Internal(multisig()),
            &release(1, &[platform::TDX]),
        ),
    );
    let mut body = b"ACUG".to_vec();
    body.extend([33; 32]);
    body.extend([44; 32]);
    body.extend([0; 4]);
    let upgrade = |state: &[u8], who: Caller, body: Vec<u8>| {
        testing::call::<CodeStore>(
            state,
            funded_call(avm(me()), who, method::CODE_UPGRADE, body, NOW),
        )
    };
    for who in [Caller::Internal(testing::at(7)), Caller::External(DAPP)] {
        assert_eq!(
            upgrade(&s, who, body.clone()).status_code,
            status::UNAUTHORIZED
        );
    }
    let o = upgrade(&s, Caller::Internal(multisig()), body.clone());
    assert_eq!(testing::state(&o), s);
    let intent = o.code_upgrade_intent.unwrap();
    assert_eq!(
        (intent.target_selected_code_id, intent.expected_code_hash),
        ([33; 32], [44; 32])
    );
    // Even a state whose tail no longer decodes can be upgraded away from.
    let mut broken = s.clone();
    broken.truncate(broken.len() - 3);
    let o = upgrade(&broken, Caller::Internal(multisig()), body.clone());
    assert_eq!(o.status_code, 0);
    for b in [
        body[..71].to_vec(),
        [body.as_slice(), &[0]].concat(),
        vec![0; 72],
    ] {
        assert_malformed_without_effects(&upgrade(&s, Caller::Internal(multisig()), b));
    }
}

#[test]
fn admission_events_hash_the_exact_measurements_sent_and_have_no_effects_on_invalid_json() {
    let s = fresh();
    let mut r = release(1, &[platform::TDX; 20]);
    r.module.measurements = br#" { "pcr0" : [] } "#.to_vec();
    r.miner_releases[0].release.measurements = br#" { "a" : 2, "z" : 1 } "#.to_vec();
    let out = add(&s, Caller::Internal(multisig()), &r);
    assert_eq!(out.status_code, 0);
    assert_eq!(out.event_intents.len(), 43);
    let added = testing::fields(&out.event_intents[0]);
    assert_eq!(
        added.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(),
        vec!["module_release_id", "snapshot_hash"]
    );
    for (index, (release, p)) in core::iter::once((&r.module, platform::NITRO))
        .chain(r.miner_releases.iter().map(|r| (&r.release, r.platform)))
        .enumerate()
    {
        let ev = &out.event_intents[1 + 2 * index];
        assert_eq!(ev.event_name, "tee.release.admitted");
        let fields = testing::fields(ev);
        assert_eq!(
            fields.iter().find(|f| f.0 == "release_id").unwrap().1,
            release.release_id.to_vec()
        );
        assert_eq!(
            fields.iter().find(|f| f.0 == "platform").unwrap().1,
            platform::name(p).unwrap().to_vec()
        );
        assert_eq!(
            fields
                .iter()
                .find(|f| f.0 == "measurements_sha256")
                .unwrap()
                .1,
            common::crypto::sha256(&release.measurements).to_vec()
        );
        let admit_index = if index == 0 { 0 } else { 2 * index - 1 };
        let body = &out.outbound_intents[admit_index].body[4..];
        assert!(body
            .windows(release.measurements.len())
            .any(|bytes| bytes == release.measurements));
        assert_eq!(
            testing::joined_numbered(
                &out.event_intents[2 + 2 * index..3 + 2 * index],
                "tee.release.body",
                "data"
            ),
            body
        );
    }
    for bad in [b"[]".as_slice(), b"{bad}", b"null", br#"{"z":1,"a":2}"#] {
        r.miner_releases.last_mut().unwrap().release.measurements = bad.to_vec();
        let out = add(&s, Caller::Internal(multisig()), &r);
        assert_eq!(out.status_code, status::MALFORMED);
        assert!(
            out.state_update.is_none()
                && out.event_intents.is_empty()
                && out.outbound_intents.is_empty()
                && out.callback_intents.is_empty()
        );
    }
}

#[test]
fn all_entry_points_refuse_foreign_value_without_effects() {
    let s = fresh();
    let methods = vec![
        (method::RECEIVE, tee_market_api::RECEIVE_BODY.to_vec()),
        (
            method::CODE_STORE_ADD,
            release(1, &[platform::SNP]).to_body(),
        ),
    ];
    for (method, body) in &methods {
        let mut c = funded_call(
            avm(me()),
            Caller::Internal(multisig()),
            *method,
            body.clone(),
            NOW,
        );
        c.balance = vec![(2, tee_market_api::BOOK_START)];
        assert_eq!(
            testing::call::<CodeStore>(&s, c).status_code,
            if *method == method::RECEIVE {
                0
            } else {
                status::NOT_COVERED
            },
            "method {method}"
        );
    }
    for value in [vec![(2, 1), (7, 1)], vec![(7, 0)]] {
        let mut c = funded_call(
            avm(me()),
            Caller::Internal(multisig()),
            0,
            envelope(
                ids().packages.code_store,
                DAPP,
                k1::CODE_STORE_SALT,
                &k1::shared_init(&shared()),
            ),
            NOW,
        );
        c.value = value.clone();
        let out = testing::init::<CodeStore>(c);
        assert_eq!(out.status_code, status::MALFORMED);
        assert!(
            out.state_update.is_none()
                && out.event_intents.is_empty()
                && out.outbound_intents.is_empty()
        );
        for (method, body) in &methods {
            let mut c = funded_call(
                avm(me()),
                Caller::Internal(multisig()),
                *method,
                body.clone(),
                NOW,
            );
            c.value = value.clone();
            let out = testing::call::<CodeStore>(&s, c);
            assert_eq!(out.status_code, status::MALFORMED, "method {method}");
            assert!(
                out.state_update.is_none()
                    && out.event_intents.is_empty()
                    && out.outbound_intents.is_empty()
            );
        }
    }
}

/// FUEL evidence: MARKET_CODE_STORE_VECTORS=<file> writes the heaviest calls,
/// near the state bound, as check-contract-tests cases for the WASM build.
#[test]
fn resource_vectors_near_the_state_bound() {
    let Some(path) = std::env::var_os("MARKET_CODE_STORE_VECTORS") else {
        return;
    };
    let call = |body: Vec<u8>, from: Caller, mode| {
        let mut c = funded_call(avm(me()), from, method::CODE_STORE_ADD, body, NOW);
        c.mode = mode;
        c
    };
    let patch = StateOutputMode::DataPatchList;
    let thousand = many(2, 1_000).to_body();
    let mut cases = vec![testing::vector::<CodeStore>(
        "add-1000-fresh",
        &fresh(),
        &call(
            thousand.clone(),
            Caller::Internal(multisig()),
            StateOutputMode::FullReplace,
        ),
    )];
    let mut s = fresh();
    for n in 0..40u8 {
        let mut r = release(n, &[platform::TDX]);
        r.module.measurements = format!("{{\"x\":\"{}\"}}", "a".repeat(20_000)).into_bytes();
        let out =
            testing::call::<CodeStore>(&s, call(r.to_body(), Caller::Internal(multisig()), patch));
        s = testing::applied(&s, &out);
    }
    let add = call(thousand, Caller::Internal(multisig()), patch);
    cases.push(testing::vector::<CodeStore>("add-1000-at-bound", &s, &add));
    let out = testing::call::<CodeStore>(&s, add);
    let s = testing::applied(&s, &out);
    assert!(s.len() > 850_000, "{}", s.len());
    cases.push(testing::vector::<CodeStore>(
        "continue-1000-at-bound",
        &s,
        &call(k1::abi_bytes(&[]), Caller::Internal(avm(me())), patch),
    ));
    std::fs::write(path, cases.concat()).unwrap();
}

#[test]
fn publications_are_read_without_decoding_them() {
    let mut s = fresh();
    for (n, platforms) in [(1, &[][..]), (2, &[platform::SNP, platform::TDX][..])] {
        s = testing::applied(
            &s,
            &add(&s, Caller::Internal(multisig()), &release(n, platforms)),
        );
    }
    s = testing::applied(&s, &add(&s, Caller::Internal(multisig()), &many(3, 250)));
    let store = read(&s).unwrap();
    let Account::Store(want) = Account::from_bytes(&s).unwrap();
    let got: Vec<AddArgs> = store
        .releases
        .iter()
        .map(|raw| AddArgs::from_bytes(raw).unwrap())
        .collect();
    assert_eq!(got, want.releases);
    assert_eq!(
        (store.next_release, store.next_item),
        (want.next_release, want.next_item)
    );
    assert_eq!((store.next_release, store.next_item), (2, 127));
    let mut broken = s.clone();
    broken.truncate(s.len() - 1);
    assert!(read(&broken).is_err());
}

fn retire_call(state: &[u8], from: Caller, release_id: [u8; 32], retire_at: u64) -> MessageOutput {
    testing::call::<CodeStore>(
        state,
        funded_call(
            avm(me()),
            from,
            method::CODE_STORE_RETIRE,
            RetireArgs {
                release_id,
                retire_at,
            }
            .to_body(),
            NOW,
        ),
    )
}

fn retired(s: &[u8]) -> Vec<(Hash, u64)> {
    match Account::from_bytes(s).unwrap() {
        Account::Store(c) => c.retired,
    }
}

#[test]
fn k3_only_the_multisig_retires_an_admitted_miner_release_at_its_verifier_and_order_contract() {
    let s = testing::state(&add(
        &fresh(),
        Caller::Internal(multisig()),
        &release(1, &[platform::SNP, platform::TDX]),
    ));
    let tdx = [2; 32];
    for from in [Caller::Internal(testing::at(7)), Caller::External(DAPP)] {
        let out = retire_call(&s, from, tdx, 1_900_000_000);
        assert_eq!(out.status_code, status::UNAUTHORIZED);
        assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
    }
    // Neither a module release nor an unknown id is an admitted miner release.
    for id in [[0xa1; 32], [9; 32]] {
        let out = retire_call(&s, Caller::Internal(multisig()), id, 1_900_000_000);
        assert_malformed_without_effects(&out);
    }
    let out = retire_call(&s, Caller::Internal(multisig()), tdx, 1_900_000_000);
    assert_eq!(out.status_code, 0);
    let s2 = testing::state(&out);
    assert_eq!(retired(&s2), vec![(tdx, 1_900_000_000)]);
    assert_eq!(releases(&s2), releases(&s), "the publications stay");
    let sh = shared();
    let body = k1::abi_bytes(
        format!(
            r#"{{"release_id":"{}","retire_at":1900000000}}"#,
            "02".repeat(32)
        )
        .as_bytes(),
    );
    let sent: Vec<_> = out
        .outbound_intents
        .iter()
        .map(|o| (o.destination, o.method_id, o.body.clone()))
        .collect();
    assert_eq!(
        sent,
        vec![
            (
                avm(k1::verifier(&sh, platform::TDX).unwrap()),
                method::TEE_RETIRE,
                body.clone()
            ),
            (avm(k1::order(&sh)), method::ORDER_RETIRE, body),
        ]
    );
    assert_eq!(out.event_intents.len(), 1);
    assert_eq!(out.event_intents[0].event_name, event::RELEASE_RETIRING);
    assert_eq!(
        testing::field(&out.event_intents[0], "retire_at"),
        Some(1_900_000_000)
    );
    // A second retire can make the retirement immediately due while the
    // original cutoff is still in the future. A later add keeps the date.
    let s3 = testing::state(&retire_call(&s2, Caller::Internal(multisig()), tdx, 5));
    assert_eq!(retired(&s3), vec![(tdx, 5)]);
    let s4 = testing::state(&add(
        &s3,
        Caller::Internal(multisig()),
        &release(2, &[platform::SNP]),
    ));
    assert_eq!(retired(&s4), vec![(tdx, 5)]);
    assert_eq!(releases(&s4).len(), 2);
}

#[test]
fn continuation_authentication_requires_the_full_store_or_multisig_address() {
    let s = fresh();
    let store = me();
    for who in [
        Address::new([0xee; 32], store.account_id()),
        Address::new(store.dapp_id(), [0xee; 32]),
        k1::wallet(&shared(), &[7; 32]),
    ] {
        let out = testing::call::<CodeStore>(
            &s,
            funded_call(
                avm(store),
                Caller::Internal(avm(who)),
                method::CODE_STORE_ADD,
                k1::abi_bytes(&[]),
                NOW,
            ),
        );
        assert_eq!(out.status_code, status::UNAUTHORIZED);
        assert!(
            out.state_update.is_none()
                && out.event_intents.is_empty()
                && out.outbound_intents.is_empty()
                && out.callback_intents.is_empty()
        );
    }
}

#[test]
fn every_governance_method_rejects_multisig_lookalikes_and_external_keys() {
    let s = fresh();
    let owner = multisig();
    for who in [
        Caller::Internal(AccountAddress {
            dapp_id: [0xee; 32],
            account_id: owner.account_id,
        }),
        Caller::Internal(AccountAddress {
            dapp_id: owner.dapp_id,
            account_id: [0xee; 32],
        }),
        Caller::Internal(avm(k1::wallet(&shared(), &[7; 32]))),
        Caller::External(DAPP),
    ] {
        for method in [
            method::CODE_STORE_ADD,
            method::CODE_STORE_RETIRE,
            method::LOCK_CODE,
            method::CODE_UPGRADE,
        ] {
            let out = testing::call::<CodeStore>(
                &s,
                funded_call(avm(me()), who, method, k1::abi_bytes(&[1]), NOW),
            );
            assert_eq!(out.status_code, status::UNAUTHORIZED, "method {method}");
            assert!(
                out.state_update.is_none()
                    && out.outbound_intents.is_empty()
                    && out.event_intents.is_empty()
                    && out.callback_intents.is_empty()
                    && out.code_upgrade_intent.is_none()
            );
        }
    }
}

fn retire_patched(state: &[u8], id: Hash, time: u64) -> MessageOutput {
    let mut c = funded_call(
        avm(me()),
        Caller::Internal(multisig()),
        method::CODE_STORE_RETIRE,
        RetireArgs {
            release_id: id,
            retire_at: time,
        }
        .to_body(),
        NOW,
    );
    c.mode = StateOutputMode::DataPatchList;
    testing::call::<CodeStore>(state, c)
}

fn assert_retirement_only_changes_time(state: &[u8], id: Hash, time: u64, platform: u8) -> Vec<u8> {
    let out = retire_patched(state, id, time);
    let after = testing::applied(state, &out);
    let Some(StateUpdate::DataPatchList(patches)) = &out.state_update else {
        panic!("retirement must return patches");
    };
    let written: usize = patches.iter().map(|patch| patch.new_bytes.len()).sum();
    assert!(written <= if after.len() == state.len() { 8 } else { 44 });
    let Account::Store(mut expected) = Account::from_bytes(state).unwrap();
    match expected.retired.iter_mut().find(|(key, _)| *key == id) {
        Some(entry) => entry.1 = time,
        None => expected.retired.push((id, time)),
    }
    assert_eq!(
        Account::from_bytes(&after).unwrap(),
        Account::Store(expected)
    );
    let body = k1::abi_bytes(
        format!(r#"{{"release_id":"{}","retire_at":{time}}}"#, {
            let mut hex = Vec::new();
            k1::hex(&id, &mut hex);
            String::from_utf8(hex).unwrap()
        })
        .as_bytes(),
    );
    assert_eq!(out.outbound_intents.len(), 2);
    for (intent, destination, method) in [
        (
            &out.outbound_intents[0],
            k1::verifier(&shared(), platform).unwrap(),
            method::TEE_RETIRE,
        ),
        (
            &out.outbound_intents[1],
            k1::order(&shared()),
            method::ORDER_RETIRE,
        ),
    ] {
        assert_eq!(intent.destination, avm(destination));
        assert_eq!(intent.method_id, method);
        assert_eq!(intent.body, body);
        assert!(intent.extra.is_empty());
    }
    assert_eq!(out.event_intents.len(), 1);
    assert_eq!(out.event_intents[0].event_name, event::RELEASE_RETIRING);
    assert_eq!(
        testing::fields(&out.event_intents[0]),
        vec![
            ("release_id".into(), id.to_vec()),
            ("retire_at".into(), time.to_le_bytes().to_vec())
        ]
    );
    assert!(
        out.callback_intents.is_empty()
            && out.callback_result_body.is_empty()
            && out.code_upgrade_intent.is_none()
    );
    after
}

fn assert_full_retirement_without_effects(state: &[u8], id: Hash) {
    let out = retire_patched(state, id, u64::MAX);
    assert_eq!(out.status_code, status::FULL);
    assert!(
        out.state_update.is_none()
            && out.outbound_intents.is_empty()
            && out.event_intents.is_empty()
            && out.callback_intents.is_empty()
            && out.callback_result_body.is_empty()
            && out.code_upgrade_intent.is_none()
    );
}

#[test]
fn retirement_count_is_bounded_only_by_the_state() {
    const MAX_RETIRED: usize = 4_096;
    let Account::Store(mut store) = Account::from_bytes(&fresh()).unwrap();
    // Each publication is below the network message cap. This seeded state
    // represents the end of their normal admission continuations.
    store.releases = (1..=5)
        .map(|snapshot| many(snapshot, if snapshot == 5 { 97 } else { 1000 }))
        .collect();
    store.next_release = store.releases.len() as u32;
    let ids: Vec<_> = store
        .releases
        .iter()
        .flat_map(|r| {
            r.miner_releases
                .iter()
                .map(|m| (m.release.release_id, m.platform))
        })
        .collect();
    assert_eq!(ids.len(), MAX_RETIRED + 1);
    for release in &store.releases {
        assert!(release.to_body().len() < 65_536);
    }
    store.retired = ids[..MAX_RETIRED - 1]
        .iter()
        .map(|(id, _)| (*id, u64::from(NOW) + 1))
        .collect();
    let before = Account::Store(store).to_bytes();
    let (last, p) = ids[MAX_RETIRED - 1];
    let full = assert_retirement_only_changes_time(&before, last, u64::MAX, p);
    assert_eq!(retired(&full).len(), MAX_RETIRED);
    assert!(full.len() + 40 < MAX_STATE);
    let (extra, p) = ids[MAX_RETIRED];
    let more = assert_retirement_only_changes_time(&full, extra, u64::MAX, p);
    assert_eq!(retired(&more).len(), MAX_RETIRED + 1);
    let replaced = assert_retirement_only_changes_time(&full, ids[0].0, 0, ids[0].1);
    assert_eq!(retired(&replaced).len(), MAX_RETIRED);
    assert_eq!(retired(&replaced)[1..], retired(&full)[1..]);

    let publication = release(6, &[platform::TDX]);
    let mut c = funded_call(
        avm(me()),
        Caller::Internal(multisig()),
        method::CODE_STORE_ADD,
        publication.to_body(),
        NOW,
    );
    c.mode = StateOutputMode::DataPatchList;
    let out = testing::call::<CodeStore>(&replaced, c);
    let after = testing::applied(&replaced, &out);
    assert_eq!(releases(&after).last(), Some(&publication));
    assert_eq!(retired(&after), retired(&replaced));
    let Some(StateUpdate::DataPatchList(patches)) = &out.state_update else {
        panic!("publication must return patches");
    };
    let written: usize = patches.iter().map(|patch| patch.new_bytes.len()).sum();
    assert!(written <= publication.to_bytes().len() + 12);
}

#[test]
fn retirement_byte_boundary_is_inclusive_and_replacements_need_no_insertion_room() {
    let Account::Store(mut store) = Account::from_bytes(&fresh()).unwrap();
    store.releases = vec![release(1, &[platform::SNP, platform::TDX, platform::SNP])];
    store.retired = vec![([1; 32], u64::from(NOW) + 1)];
    // Fill with valid, individually bounded publication bodies, leaving exactly
    // 40 bytes for one retirement at the AVM account-data bound.
    for snapshot in 2..=73 {
        let mut filler = release(snapshot, &[]);
        filler.module.measurements =
            format!(r#"{{"padding":"{}"}}"#, "a".repeat(58_000)).into_bytes();
        store.releases.push(filler);
    }
    store.next_release = store.releases.len() as u32;
    let raw = Account::Store(store.clone()).to_bytes();
    let padding = MAX_STATE - 40 - raw.len();
    let mut filler = release(74, &[]);
    let overhead = filler.to_bytes().len() - filler.module.measurements.len();
    filler.module.measurements =
        format!(r#"{{"padding":"{}"}}"#, "b".repeat(padding - overhead - 14)).into_bytes();
    store.releases.push(filler);
    store.next_release = store.releases.len() as u32;
    for release in &store.releases {
        assert!(release.to_body().len() < 65_536);
    }
    let mut before = Account::Store(store.clone()).to_bytes();
    // The JSON wrapper has 14 bytes; adding a publication changes only the
    // count value, not its width.
    assert_eq!(before.len(), MAX_STATE - 40);
    let full = assert_retirement_only_changes_time(&before, [2; 32], u64::MAX, platform::TDX);
    assert_eq!(full.len(), MAX_STATE);
    assert_full_retirement_without_effects(&full, [3; 32]);
    assert_retirement_only_changes_time(&full, [1; 32], 0, platform::SNP);
    // One byte less room refuses before emitting or queuing any effects.
    store
        .releases
        .last_mut()
        .unwrap()
        .module
        .measurements
        .insert(12, b'b');
    before = Account::Store(store).to_bytes();
    assert_eq!(before.len(), MAX_STATE - 39);
    assert_full_retirement_without_effects(&before, [2; 32]);
    assert_retirement_only_changes_time(&before, [1; 32], u64::MAX, platform::SNP);
}

#[test]
fn a_retirement_cannot_be_rescheduled_after_its_cutoff() {
    let s = testing::state(&add(
        &fresh(),
        Caller::Internal(multisig()),
        &release(1, &[platform::TDX]),
    ));
    let id = [1; 32];
    let first = retire_call(&s, Caller::Internal(multisig()), id, u64::from(NOW));
    assert_eq!(first.status_code, 0);
    let retired_state = testing::state(&first);
    for now in [NOW, NOW + 1] {
        let late = testing::call::<CodeStore>(
            &retired_state,
            funded_call(
                avm(me()),
                Caller::Internal(multisig()),
                method::CODE_STORE_RETIRE,
                RetireArgs {
                    release_id: id,
                    retire_at: u64::from(now + 1),
                }
                .to_body(),
                now,
            ),
        );
        assert_malformed_without_effects(&late);
    }
    assert_eq!(retired(&retired_state), vec![(id, u64::from(NOW))]);
}

#[test]
fn upgrade_refuses_zero_self_hash_and_nonempty_migration_fields() {
    let mut good = b"ACUG".to_vec();
    good.extend([33; 32]);
    good.extend([44; 32]);
    good.extend([0; 4]);
    for (range, value) in [(4..36, 0), (4..36, 8), (36..68, 0), (68..72, 1)] {
        let mut body = good.clone();
        body[range].fill(value);
        let out = testing::call::<CodeStore>(
            &fresh(),
            funded_call(
                avm(me()),
                Caller::Internal(multisig()),
                method::CODE_UPGRADE,
                body,
                NOW,
            ),
        );
        assert_malformed_without_effects(&out);
    }
}

/// K3: the adapter digests of an `add` are unique and byte-sorted.
#[test]
fn unsorted_or_repeated_adapter_digests_are_malformed() {
    for digests in [vec![[2; 32], [1; 32]], vec![[1; 32], [1; 32]]] {
        let mut r = release(1, &[platform::SNP]);
        r.adapter_digests = digests;
        assert_malformed_without_effects(&add(&fresh(), Caller::Internal(multisig()), &r));
    }
}

#[test]
fn explicit_root_metadata_is_not_a_current_store_state() {
    let mut bytes = fresh();
    bytes[0] |= 0x40;
    assert!(Account::from_bytes(&bytes).is_err());
}

mod table_cases;
mod top_ups_and_events;

#[test]
fn anchored_store_keeps_exact_market_constructor_in_state() {
    let Account::Store(mut store) = Account::from_bytes(&fresh()).unwrap();
    let legacy = Account::Store(store.clone()).to_bytes();
    store.init.root_account = [0x73; 32];
    let anchored = Account::Store(store.clone()).to_bytes();
    assert_eq!(anchored[0], legacy[0] | 0x40);
    assert_eq!(anchored.len(), legacy.len() + 32);
    assert_eq!(store_init(&anchored), store.init);
    assert_eq!(Account::from_bytes(&anchored).unwrap().to_bytes(), anchored);
    let mut invalid = anchored.clone();
    invalid[1 + 32 + k1::IDS_LEN..1 + 32 + k1::IDS_LEN + 32].fill(0);
    assert!(Account::from_bytes(&invalid).is_err());
}
