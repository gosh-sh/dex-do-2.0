//! Serialized storage limits and SDK output modes are independent acceptance gates.
mod support;
use avm_contract_sdk::StateUpdate;
use serde_json::json;
use support::*;

#[test]
fn v3_v11_full_replace_and_patch_modes_replay_identical_transitions() {
    let mut full = Fixture::new();
    let mut patches = Fixture::patched();
    for i in 0..8u64 {
        let caller = if i % 2 == 0 { WALLET } else { OTHER };
        let a = full.call(caller, "tee.challenge", &json!({}));
        let b = patches.call(caller, "tee.challenge", &json!({}));
        assert_eq!(a.event_intents, b.event_intents);
        assert_eq!(full.state, patches.state);
        let times = json!({"challenge_s":i+1,"registration_s":i+2});
        assert_eq!(full.call(OWNER, "tee.set_times", &times).status_code, 0);
        assert_eq!(patches.call(OWNER, "tee.set_times", &times).status_code, 0);
        assert_eq!(full.state, patches.state);
    }
}

#[test]
fn v7_challenge_partition_counts_serialized_keys_and_a_write_cleans_expired_entries() {
    let mut f = Fixture::patched();
    assert_eq!(f.admit(RELEASE, measurements(), vec![]).status_code, 0);
    let baseline = f.state.len();
    let capacity = near_full_challenges(&mut f);
    fill_last_challenges(&mut f, capacity);
    assert_eq!(
        f.state.len() - baseline,
        capacity * CHALLENGE_BYTES,
        "encoded challenge partition including keys and overhead"
    );
    assert!(
        f.state.len() > 262_144,
        "crosses patch-byte budget with bounded actual updates"
    );
    let charged = 4 + capacity * CHALLENGE_BYTES;
    let quota = partition_bytes(&f.state);
    assert!(charged <= quota && charged + CHALLENGE_BYTES > quota);
    // Admission within the reserved release region preserves live challenges.
    assert_eq!(f.admit([0xcc; 32], measurements(), vec![]).status_code, 0);
    assert_eq!(
        f.call(challenge_caller(0), "tee.challenge", &json!({}))
            .status_code,
        0,
        "renewal uses its existing slot"
    );
    assert_eq!(
        f.call(
            OWNER,
            "tee.set_times",
            &json!({"challenge_s":600,"registration_s":86400})
        )
        .status_code,
        0
    );
    f.now += 600;
    assert_eq!(
        f.call(
            OWNER,
            "tee.set_times",
            &json!({"challenge_s":600,"registration_s":86400})
        )
        .status_code,
        0
    );
    assert!(
        f.state.len() <= baseline + 1024,
        "expiry cleanup occurs on an unrelated successful write"
    );
    assert_eq!(f.call(WALLET, "tee.challenge", &json!({})).status_code, 0);
}

#[cfg(feature = "tdx")]
#[test]
fn v7_full_authenticated_cache_still_serves_challenges_and_both_partitions_fit_patched_state() {
    let mut f = Fixture::patched();
    f.now = TDX_NOW;
    let baseline = f.state.len();
    let body = tdx_preparation(0);
    let before = f.state.len();
    assert_eq!(
        f.call(OTHER, "tee.prepare_collateral", &body).status_code,
        0
    );
    let entry = f.state.len() - before;
    let capacity = (partition_bytes(&f.state) - 4) / entry;
    add_cache(&mut f, capacity - 2);
    assert!(f.state.len() - baseline > 524_288);
    assert_eq!(
        f.call(OTHER, "tee.prepare_collateral", &tdx_preparation(1))
            .status_code,
        0,
        "the last cache entry fits above the former quota"
    );
    let cache_bytes = f.state.len() - baseline;
    let quota = partition_bytes(&f.state);
    assert!(cache_bytes + 4 <= quota && cache_bytes + 4 + entry > quota);
    let before_state = f.state.clone();
    let out = f.call(OTHER, "tee.prepare_collateral", &tdx_preparation(2));
    refused(&out, 1004);
    assert_eq!(
        f.state, before_state,
        "cache refusal preserves every state byte"
    );
    let at_full_cache = f.state.clone();
    assert_eq!(
        f.call(WALLET, "tee.prepare_collateral", &tdx_preparation(0))
            .status_code,
        0
    );
    assert_eq!(
        f.state, at_full_cache,
        "duplicate remains reusable at full cache"
    );
    let capacity = near_full_challenges(&mut f);
    fill_last_challenges(&mut f, capacity);
    assert_eq!(
        f.state.len(),
        baseline + cache_bytes + capacity * CHALLENGE_BYTES,
        "both partitions are full and grow far beyond the patch budget"
    );
    assert!(f.state.len() <= 4_194_304);
    assert_eq!(
        f.call(
            OWNER,
            "tee.set_times",
            &json!({"challenge_s":600,"registration_s":86400})
        )
        .status_code,
        0
    );
    assert_eq!(
        f.call(OTHER, "tee.prepare_collateral", &tdx_preparation(0))
            .status_code,
        0,
        "full challenges permit cache reuse"
    );
    f.now = u32::MAX;
    assert_eq!(
        f.call(
            OWNER,
            "tee.set_times",
            &json!({"challenge_s":600,"registration_s":86400})
        )
        .status_code,
        0
    );
    assert!(
        f.state.len() <= baseline + 1024,
        "expired cache and challenges removed together"
    );
}

/// Preserve the established large-state fixture for the G6 reserve cases.
/// The V7 tests above exercise the account's current partition boundaries.
fn fill_partitions(f: &mut Fixture, grows: usize, input: &dyn Fn(&Fixture) -> usize) {
    let mut one = Fixture {
        state: f.state.clone(),
        now: f.now,
        patch: true,
    };
    add_admissions(&mut one, 1);
    let release = one.state.len() - f.state.len();
    // Measure the release region through the last admission, excluding the two
    // counts for the cache and challenges, which must both be empty here.
    assert_eq!(
        &f.state[f.state.len() - 8..],
        &[0; 8],
        "no cache entry or challenge yet"
    );
    let room = 262_144 - grows - (f.state.len() - 8);
    add_admissions(f, room / release);
    assert!(262_144 - grows - (f.state.len() - 8) < release);
    let capacity = (262_144 - 4) / CHALLENGE_BYTES;
    let callers: Vec<_> = (0..capacity as u64).map(challenge_caller).collect();
    append_challenge_fixture(f, &callers);
    if let Some(body) = preparation() {
        let room = (524_288 - 4).min(1_048_576 - input(f));
        let before = f.state.len();
        assert_eq!(
            f.call(OTHER, "tee.prepare_collateral", &body).status_code,
            0
        );
        let entry = f.state.len() - before;
        add_cache(f, room / entry - 1);
        assert!(room - (f.state.len() - before) < entry);
    }
    assert!(input(f) <= 1_048_576);
}

/// G6, V7: `receive` (#19) changes no state, so it deletes no expired entry in
/// either the largest full replacement or the G6 large patch-mode fixture.
/// These transitions are used by `.github/contract-memory/outbound-reserves.json`.
#[test]
fn g6_v7_receive_changes_no_state_at_the_largest_state() {
    for patch in [false, true] {
        let mut f = Fixture::new();
        f.patch = patch;
        assert_eq!(f.admit(RELEASE, measurements(), vec![]).status_code, 0);
        let input =
            |f: &Fixture| frame(&f.state, WALLET, "receive", &abi(b"{}"), f.now, false).len();
        if patch {
            fill_partitions(&mut f, 0, &input);
        } else {
            let count = (65_536 - f.state.len()) / CHALLENGE_BYTES;
            let callers: Vec<_> = (0..count as u64).map(challenge_caller).collect();
            append_challenge_fixture(&mut f, &callers);
            assert!(f.state.len() > 65_536 - CHALLENGE_BYTES && f.state.len() <= 65_536);
        }
        let before = f.state.clone();
        let times = json!({"challenge_s":600,"registration_s":86400});
        assert_eq!(f.call(OWNER, "tee.set_times", &times).status_code, 0);
        assert_eq!(
            f.state, before,
            "the contract's own canonical state within its quotas"
        );
        // Every challenge and cache entry has expired: a write would delete them (V7).
        f.now = u32::MAX;
        let output = f.call(WALLET, "receive", &json!({}));
        assert_eq!(output.status_code, 0);
        match output.state_update.as_ref().unwrap() {
            StateUpdate::FullReplace(bytes) => assert!(!patch && *bytes == before),
            StateUpdate::DataPatchList(patches) => assert!(patch && patches.is_empty()),
        }
        assert_eq!(f.state, before);
    }
}

/// The smallest `admit` body for `release`: no measurement, and `true` is the shorter flag.
fn smallest_admit(release: [u8; 32]) -> Vec<u8> {
    let mut admit = json!({"release_id":hex::encode(release),"measurements":measurements(),
        "csp_ids":[],"module":true});
    if cfg!(feature = "nitro") {
        admit["measurements"]["pcr0"] = json!([]);
    }
    abi(&json_bytes(&admit).unwrap())
}

/// The largest `admit` bodies of `cap` bytes of JSON for `release` (65,532 is the largest body that the
/// runtime admits, 65,536 bytes, `max_body_size`, AVM SDK runtime-limits.md), each filled with the admissible entry (V10, M section 7) that
/// costs the most per byte, and JSON whitespace in the bytes too few for another entry: on SNP
/// `csp_ids` of empty strings, which take the most FUEL and memory; on TDX `tdx_legacy` images without
/// machines, which take the most FUEL, and `tdx_lite` images, which take the most memory; on Nitro
/// `pcr0` values, its only list, plain, which take the most memory, or with their characters as JSON
/// escapes, which take the most FUEL: the record is a sixth of the body, so the quarter holds more releases.
fn largest_admits(release: [u8; 32], cap: usize) -> Vec<Vec<u8>> {
    let id = hex::encode(release);
    let shapes = if cfg!(feature = "snp") {
        vec![("csp_ids", json!(""), false)]
    } else if cfg!(feature = "tdx") {
        vec![
            (
                "os_images",
                json!({"kind":"tdx_legacy","os_image_hash":"99".repeat(32),"machines":[]}),
                false,
            ),
            (
                "os_images",
                json!({"kind":"tdx_lite","os_image_hash":"99".repeat(32)}),
                false,
            ),
        ]
    } else {
        vec![
            ("pcr0", json!("55".repeat(48)), false),
            ("pcr0", json!("55".repeat(48)), true),
        ]
    };
    shapes
        .into_iter()
        .map(|(list, entry, escaped)| {
            let body = |count: usize| {
                let mut admit = json!({"release_id":id,"measurements":measurements(),
                    "csp_ids":[],"module":false});
                let entries = json!(vec![entry.clone(); count]);
                if list == "csp_ids" {
                    admit[list] = entries;
                } else {
                    admit["measurements"][list] = entries;
                }
                let json = json_string(&admit).unwrap();
                if escaped {
                    json.replace("55", "\\u0035\\u0035").into_bytes()
                } else {
                    json.into_bytes()
                }
            };
            // Each further entry adds its bytes and a comma.
            let step = body(2).len() - body(1).len();
            let mut json = body(1 + (cap - body(1).len()) / step);
            assert!(json.len() <= cap && json.len() + step > cap);
            json.resize(cap, b' ');
            abi(&json)
        })
        .collect()
}

/// The releases of the largest state of each mode, as the test below says.
fn fill_releases(f: &mut Fixture, grows: usize, input: &dyn Fn(&Fixture) -> usize) {
    if f.patch {
        if cfg!(feature = "snp") {
            // The record of a release takes less than its body.
            for index in 0xf0.. {
                let room = 262_144 - grows - (f.state.len() - 8);
                if room < 1_024 {
                    break;
                }
                let dense = largest_admits([index; 32], room.min(65_532));
                assert_eq!(f.raw(store(), "tee.admit", &dense[0]).status_code, 0);
            }
        }
        fill_partitions(f, grows, input);
    } else {
        let mut one = Fixture {
            state: f.state.clone(),
            now: f.now,
            patch: false,
        };
        add_admissions(&mut one, 1);
        let release = one.state.len() - f.state.len();
        let count = (65_536 - f.state.len()) / release;
        add_admissions(f, count);
        assert!(f.state.len() > 65_536 - release && f.state.len() <= 65_536);
    }
}

/// G6, V7: `admit` (#2) at the largest state and body of each mode (the corpus of the `admit` reserves,
/// `.github/contract-memory/outbound-reserves.json`). The body is one of the largest that the runtime
/// admits (`largest_admits`) or the smallest. In full-replacement mode the releases fill the
/// 65,536-byte state that keeps that mode. With patches, `fill_partitions` supplies the G6
/// large-state fixture. For a new release the test region keeps room for
/// its admission. A release already held with one of the largest admissions can be replaced. The region holds the smallest
/// releases, which cost the most, except on SNP, where releases admitted with the largest body, the last
/// one cut to the room left, cost more.
#[test]
fn g6_v7_admit_at_the_largest_state_and_body() {
    let id = [0xfe; 32];
    let bodies = largest_admits(id, 65_532);
    let smallest = smallest_admit(id);
    let mut cases = vec![(true, &smallest, None), (true, &smallest, Some(&bodies[0]))];
    for body in &bodies {
        cases.extend([
            (false, body, None),
            (true, body, None),
            (true, body, Some(body)),
        ]);
    }
    for (patch, body, held) in cases {
        let mut f = Fixture::new();
        f.patch = patch;
        let first = smallest_admit(RELEASE);
        assert_eq!(f.raw(store(), "tee.admit", &first).status_code, 0);
        // The bytes that an admission of `body` adds, and of the admission it replaces.
        let size = |body: &[u8]| {
            let mut one = Fixture {
                state: f.state.clone(),
                now: f.now,
                patch,
            };
            assert_eq!(one.raw(store(), "tee.admit", body).status_code, 0);
            one.state.len() - f.state.len()
        };
        let record = size(body);
        let replaced = held.map_or(0, |held| size(held));
        if let Some(held) = held {
            assert_eq!(f.raw(store(), "tee.admit", held).status_code, 0);
        }
        let input = |f: &Fixture| frame(&f.state, store(), "tee.admit", body, f.now, false).len();
        fill_releases(&mut f, record.saturating_sub(replaced), &input);
        let before = f.state.clone();
        let output = f.raw(store(), "tee.admit", body);
        assert_eq!(output.status_code, 0);
        assert_eq!(
            f.state.len() + replaced,
            before.len() + record,
            "the admission is added or replaced and no record expires"
        );
    }
}

/// G6, V2: `retire` (#40) at the largest state and body of each mode, with the widest date. The state is
/// that of `admit` with its test region full, and the release the smallest or, with patches, admitted with
/// one of the largest bodies. The body is the smallest or the largest, filled with JSON whitespace. The
/// state keeps its length, so `retire` is never refused for want of room.
#[test]
fn g6_v2_retire_at_the_largest_state_and_body() {
    let id = [0xfe; 32];
    let retire = json!({"release_id":hex::encode(id),"retire_at":u64::MAX - 1});
    let smallest = json_bytes(&retire).unwrap();
    let mut largest = smallest.clone();
    largest.resize(65_532, b' ');
    let mut cases = vec![(false, smallest_admit(id)), (true, smallest_admit(id))];
    cases.extend(
        largest_admits(id, 65_532)
            .into_iter()
            .map(|admit| (true, admit)),
    );
    for (patch, admit) in cases {
        for body in [&smallest, &largest] {
            let body = abi(body);
            let mut f = Fixture::new();
            f.patch = patch;
            for admit in [&smallest_admit(RELEASE), &admit] {
                assert_eq!(f.raw(store(), "tee.admit", admit).status_code, 0);
            }
            let input =
                |f: &Fixture| frame(&f.state, store(), "tee.retire", &body, f.now, false).len();
            fill_releases(&mut f, 0, &input);
            let before = f.state.clone();
            assert_eq!(f.raw(store(), "tee.retire", &body).status_code, 0);
            assert_eq!(f.state.len(), before.len());
            assert_ne!(f.state, before);
        }
    }
}

/// G6, V12: `deploy_answer` (#32) at the largest state and body of each mode (M section 7, To measure). The
/// state is that of `retire`. The body is one of the largest that the runtime admits: the module's
/// registration and an answer, a success or a failure, with 16 deletion failures and every id of 255 bytes,
/// filled with JSON whitespace, plain or with the answer's characters as JSON escapes. No state changes.
#[cfg(feature = "nitro")]
#[test]
fn g6_v12_deploy_answer_at_the_largest_state_and_body() {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    let key = SigningKey::from_bytes(&[0x11; 32]);
    let pubkey = key.verifying_key().to_bytes();
    let wallet = module_address();
    let sign = |bytes: &[u8]| key.sign(&Sha256::digest(bytes)).to_bytes();
    let id = |byte: u8| [[255; 1].as_slice(), &[byte; 255]].concat();
    let mut head = b"TDA1".to_vec();
    head.extend_from_slice(&pubkey);
    head.extend_from_slice(&RELEASE);
    head.extend_from_slice(&address_bytes(WALLET));
    head.extend_from_slice(&u64::MAX.to_be_bytes());
    head.extend_from_slice(&u32::MAX.to_be_bytes());
    head.push(16);
    for index in 0..16 {
        head.push(index % 2);
        head.extend(id(b'a' + index));
    }
    let mut cert = b"TDC1".to_vec();
    cert.extend_from_slice(&pubkey);
    cert.extend_from_slice(&RELEASE);
    cert.extend_from_slice(b"dummy\0\0\0\0\0\0\0\0\0\0\0");
    cert.extend_from_slice(&[0x57; 64]);
    cert.extend_from_slice(&u64::from(NOW).to_be_bytes());
    let address_text = b"2606:4700:4700:1111:1111:1111:1111:1111";
    let success = [
        head.as_slice(),
        &[0],
        &cert,
        &sign(&cert),
        &id(b'm'),
        &[address_text.len() as u8],
        address_text,
        &id(b'i'),
    ]
    .concat();
    let failure = [
        head.as_slice(),
        &[1],
        &[b'c'; 32],
        &[5],
        &id(b'm'),
        &id(b'i'),
    ]
    .concat();
    for (answer, events) in [(&success, 2), (&failure, 1)] {
        for (patch, escaped) in [(false, false), (false, true), (true, false), (true, true)] {
            let text = hex::encode(answer);
            let call = json!({"answer":text,"answer_sig":hex::encode(key.sign(&owner::digest(answer)).to_bytes())});
            let mut call = json_string(&call).unwrap();
            if escaped {
                let escapes: String = text
                    .chars()
                    .map(|c| format!("\\u{:04x}", c as u32))
                    .collect();
                call = call.replace(&text, &escapes);
            }
            let mut call = call.into_bytes();
            assert!(call.len() <= 65_536 - 112 - 4);
            call.resize(65_536 - 112 - 4, b' ');
            let body = [owner::stamp(OPERATOR, RELEASE, 0), abi(&call)].concat();
            assert_eq!(body.len(), 65_536);
            let mut f = Fixture::new();
            f.patch = patch;
            let first = smallest_admit(RELEASE);
            assert_eq!(f.raw(store(), "tee.admit", &first).status_code, 0);
            let input =
                |f: &Fixture| owner::answer_frame(&f.state, wallet, &body, f.now, PAID).len();
            fill_releases(&mut f, 0, &input);
            let before = f.state.clone();
            let output = f.raw(wallet, "tee.deploy_answer_v2", &body);
            if patch && escaped {
                if let Ok(path) = std::env::var("MARKET_EVENT337_NITRO_VECTORS") {
                    use std::io::Write;
                    let mut raw = owner::answer_frame(&before, wallet, &body, f.now, PAID);
                    raw[252] = 1;
                    let row = serde_json::json!({"name":format!("337-nitro-max-{}", events), "entrypoint":"process_message", "input":hex::encode(raw), "output":hex::encode(avm_contract_sdk::encode_message_output(&output).unwrap()), "vm_status":0, "fuel_budget":1_000_000_000u64, "output_cap":1_048_576, "direct":true, "memory_payment":{"reserve_shells":"1000", "route":"paid", "remainder":"burn"}});
                    writeln!(
                        std::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(path)
                            .unwrap(),
                        "{row}"
                    )
                    .unwrap();
                }
            }
            assert_eq!(output.status_code, 0);
            let json: serde_json::Value = serde_json::from_slice(&body[116..]).unwrap();
            signed_answer_parts(&output, &json, events);
            assert_eq!(output.outbound_intents.len(), 1);
            assert_eq!(f.state, before);
        }
    }
}

/// V2, V7: admission can cross the former release quota and keeps the retired
/// records so a repeated admission cannot erase their cutoff.
#[test]
fn v2_v7_retirements_survive_admission_past_the_former_release_quota() {
    let admit = |index: u8| largest_admits([index; 32], 65_532).remove(0);
    let mut f = Fixture::patched();
    let mut held = 0;
    while f.state.len() <= 262_144 {
        assert_eq!(f.raw(store(), "tee.admit", &admit(held)).status_code, 0);
        held += 1;
    }
    let retire_at = f.now + 100;
    for index in 0..held {
        let call = json!({"release_id":hex::encode([index; 32]),"retire_at":retire_at});
        assert_eq!(f.call(store(), "tee.retire", &call).status_code, 0);
    }
    f.now = retire_at;
    let before = f.state.clone();
    assert_eq!(f.raw(store(), "tee.admit", &admit(0)).status_code, 0);
    assert_eq!(f.state, before);
    assert_eq!(f.raw(store(), "tee.admit", &admit(held)).status_code, 0);
    assert!(f.state.len() > before.len());
}
