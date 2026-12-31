//! The stored order of a publication, the continuation after a full call, and a changed cutoff.
use super::*;

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// K3: releases and adapter digests are stored in the order of the call. Digests out of order,
/// a repeated digest, one of 31 bytes and a count one too high are malformed.
#[test]
fn a_publication_is_stored_in_its_order_and_with_whole_digests() {
    let from = || Caller::Internal(multisig());
    let mut good = release(1, &[platform::TDX, platform::SNP]);
    good.miner_releases[0].release.release_id = [9; 32];
    good.adapter_digests = vec![[3; 32], [4; 32]];
    let stored = releases(&testing::state(&add(&fresh(), from(), &good)));
    let [one] = &stored[..] else {
        panic!("one publication: {stored:?}")
    };
    let ids: Vec<_> = one
        .miner_releases
        .iter()
        .map(|m| (m.platform, m.release.release_id))
        .collect();
    assert_eq!(ids, [(platform::TDX, [9; 32]), (platform::SNP, [2; 32])]);
    assert_eq!(one.adapter_digests, [[3; 32], [4; 32]]);
    for digests in [[[4; 32], [3; 32]], [[3; 32], [3; 32]]] {
        let mut bad = good.clone();
        bad.adapter_digests = digests.to_vec();
        assert_malformed_without_effects(&add(&fresh(), from(), &bad));
    }
    let raw = |body: Vec<u8>| {
        let c = funded_call(avm(me()), from(), method::CODE_STORE_ADD, body, NOW);
        testing::call::<CodeStore>(&fresh(), c)
    };
    // The two digests are the last 64 bytes of the publication, after their count.
    let body = good.to_bytes();
    assert_eq!(raw(k1::abi_bytes(&body)).status_code, 0);
    let short = &body[..body.len() - 1];
    assert_malformed_without_effects(&raw(k1::abi_bytes(short)));
    let mut counted = body.clone();
    let count = body.len() - 68;
    assert_eq!(counted[count..count + 4], [2, 0, 0, 0]);
    counted[count] = 3;
    assert_malformed_without_effects(&raw(k1::abi_bytes(&counted)));
}

/// K1: the deploy needs no other market contract and sends nothing; a second deploy of the
/// GOSH multisig changes nothing.
#[test]
fn the_store_is_deployed_alone_and_once() {
    let init = k1::shared_init(&shared());
    let first = deploy_with(ids().packages.code_store, DAPP, &init);
    assert_eq!(first.status_code, 0);
    assert!(first.event_intents.is_empty() && first.outbound_intents.is_empty());
    let salt = k1::CODE_STORE_SALT;
    let id = k1::account_id(&ids().packages.code_store, &DAPP, salt, &init);
    assert_eq!(me(), Address::new(DAPP, id));
    let state = testing::state(&first);
    let again = funded_call(
        avm(me()),
        Caller::Internal(multisig()),
        0xd3,
        envelope(ids().packages.code_store, DAPP, salt, &init),
        NOW,
    );
    assert_malformed_without_effects(&testing::init_on::<CodeStore>(&state, again));
}

/// C10: the call after a full one begins at the first release left out, for both bounds, adds no
/// publication, and comes only from the store itself or the GOSH multisig.
#[test]
fn the_next_call_begins_at_the_first_release_left_out() {
    for (count, csp) in [(200usize, 1usize), (199, 5_000)] {
        let mut a = release(1, &[]);
        a.csp_ids = format!("[\"{}\"]", "c".repeat(csp)).into_bytes();
        a.miner_releases = (0..count)
            .map(|i| {
                let mut release_id = [0x70; 32];
                release_id[..4].copy_from_slice(&(i as u32).to_le_bytes());
                MinerRelease {
                    platform: platform::SNP,
                    release: Release {
                        release_id,
                        measurements: b"{}".to_vec(),
                    },
                }
            })
            .collect();
        let call = |state: &[u8], from: AccountAddress, body: Vec<u8>| {
            let from = Caller::Internal(from);
            let mut c = funded_call(avm(me()), from, method::CODE_STORE_ADD, body, NOW);
            c.mode = StateOutputMode::DataPatchList;
            testing::call::<CodeStore>(state, c)
        };
        let admitted = |out: &MessageOutput| -> Vec<Vec<u8>> {
            out.event_intents
                .iter()
                .filter(|e| e.event_name == "tee.release.admitted")
                .map(|e| {
                    let fields = testing::fields(e);
                    fields.into_iter().find(|f| f.0 == "release_id").unwrap().1
                })
                .collect()
        };
        let mut wanted = vec![a.module.release_id.to_vec()];
        wanted.extend(
            a.miner_releases
                .iter()
                .map(|m| m.release.release_id.to_vec()),
        );
        let out = call(&fresh(), multisig(), a.to_body());
        let mut got = admitted(&out);
        assert!(got.len() < wanted.len());
        let mut state = testing::applied(&fresh(), &out);
        while got.len() < wanted.len() {
            let stranger = call(&state, testing::at(7), k1::abi_bytes(&[]));
            assert_eq!(stranger.status_code, 1001);
            assert!(stranger.state_update.is_none() && stranger.outbound_intents.is_empty());
            // The GOSH multisig may send the same call; it admits the same releases.
            let out = call(&state, avm(me()), k1::abi_bytes(&[]));
            let again = call(&state, multisig(), k1::abi_bytes(&[]));
            assert_eq!(admitted(&again), admitted(&out));
            assert!(out
                .event_intents
                .iter()
                .all(|e| e.event_name != "tee.release.added"));
            let next = admitted(&out);
            assert_eq!(next[0], wanted[got.len()]);
            got.extend(next);
            state = testing::applied(&state, &out);
        }
        assert_eq!(got, wanted);
        assert_eq!(releases(&state), [a]);
    }
}

/// K3, V10, R6: until the cutoff the GOSH multisig moves it to an earlier or a later time, last
/// one second before it; one event and both messages have the new time. At the cutoff it stays.
#[test]
fn a_cutoff_moves_both_ways_until_the_second_before_it() {
    let from = || Caller::Internal(multisig());
    let mut s = testing::state(&add(&fresh(), from(), &release(1, &[platform::TDX])));
    let retire = |state: &[u8], from: Caller, at: u64, now: u32| {
        let a = RetireArgs {
            release_id: [1; 32],
            retire_at: at,
        };
        let c = funded_call(avm(me()), from, method::CODE_STORE_RETIRE, a.to_body(), now);
        testing::call::<CodeStore>(state, c)
    };
    // Set, earlier, later, and once more one second before the cutoff.
    for (at, now) in [
        (9_500, 9_000),
        (9_100, 9_000),
        (9_300, 9_000),
        (9_400, 9_299),
    ] {
        let stranger = retire(&s, Caller::Internal(testing::at(7)), at, now);
        assert_eq!(stranger.status_code, 1001);
        assert!(stranger.state_update.is_none() && stranger.event_intents.is_empty());
        assert!(stranger.outbound_intents.is_empty());
        let out = retire(&s, from(), at, now);
        s = testing::state(&out);
        assert_eq!(retired(&s), [([1; 32], at)]);
        let [event] = &out.event_intents[..] else {
            panic!("one event: {out:?}")
        };
        assert_eq!(testing::field(event, "retire_at"), Some(at.into()));
        let id = hexs(&[1; 32]);
        let body = k1::abi_bytes(format!(r#"{{"release_id":"{id}","retire_at":{at}}}"#).as_bytes());
        let bodies: Vec<_> = out.outbound_intents.iter().map(|m| &m.body).collect();
        assert_eq!(bodies, [&body, &body]);
    }
    assert_malformed_without_effects(&retire(&s, from(), 9_500, 9_400));
}

#[test]
fn a_refused_publication_does_not_consume_the_next_release() {
    let a = release(1, &[platform::SNP, platform::TDX]);
    let s = fresh();
    for caller in [testing::at(6), testing::at(7)] {
        let out = add(&s, Caller::Internal(caller), &a);
        assert_eq!(out.status_code, 1001);
        assert!(out.state_update.is_none());
        assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
    }
    let out = add(&s, Caller::Internal(multisig()), &a);
    assert_eq!(out.status_code, 0);
    assert_eq!(releases(&testing::state(&out)), [a]);
}
