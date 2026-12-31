//! V3 to V6, step by step: the collateral brought with the call and the prepared one give one
//! registration, the earliest of its three bounds ends it, each caller's challenge keeps its own
//! record, and a report of another platform is unsupported.
mod support;

use avm_contract_sdk::AccountAddress;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use support::*;

/// 2030-01-01T00:00:00Z: every certificate and revocation list of the synthetic hierarchies ends.
const COLLATERAL_END: u64 = 1_893_456_000;

/// The `admit` call of the platform's miner release, and the `verify` call of its passing report
/// for `nonce`, whose binding names `WALLET`.
fn release(nonce: [u8; 32]) -> (Value, Value) {
    let mut sample = report(platform(), nonce);
    if cfg!(feature = "snp") {
        sample["admit"] = json!({"release_id":hex::encode(RELEASE),
            "measurements":snp_measurements(),"csp_ids":[]});
    }
    sample["admit"]["module"] = json!(false);
    (sample["admit"].take(), sample["verify"].take())
}

/// A valid synthetic report of `platform` for `nonce`.
fn report(platform: &str, nonce: [u8; 32]) -> Value {
    match platform {
        "snp" => json!({"verify":snp_verify(nonce, synthetic::ReportCase::Good)}),
        "tdx" => tdx_fixture(nonce),
        _ => nitro_fixture(nonce, WALLET),
    }
}

fn word(state: &[u8], at: usize) -> usize {
    u32::from_le_bytes(state[at..at + 4].try_into().unwrap()) as usize
}

/// V1: the challenge kept for a caller, read from the account data itself.
#[derive(Debug, PartialEq)]
struct Kept {
    nonce: [u8; 32],
    issued_at: u64,
    expires_at: u64,
    /// `None` until a `verify` uses the challenge.
    code: Option<u32>,
}

/// The number of cache entries, and every kept challenge by its caller.
fn stored(state: &[u8]) -> (usize, BTreeMap<Vec<u8>, Kept>) {
    let (_, mut at) = admission_records(state);
    let cached = word(state, at);
    at += 4;
    for _ in 0..cached {
        at += tee_market_api::VERIFIER_CACHE_HEADER_BYTES + word(state, at + 40);
    }
    let long = |at: usize| u64::from_le_bytes(state[at..at + 8].try_into().unwrap());
    let kept = (0..word(state, at)).map(|index| {
        let record = at + 4 + index * CHALLENGE_BYTES;
        let code = word(state, record + 112) as u32;
        let kept = Kept {
            nonce: state[record + 64..record + 96].try_into().unwrap(),
            issued_at: long(record + 96),
            expires_at: long(record + 104),
            code: (code != u32::MAX).then_some(code),
        };
        (state[record..record + 64].to_vec(), kept)
    });
    (cached, kept.collect())
}

fn kept(state: &[u8]) -> BTreeMap<Vec<u8>, Kept> {
    stored(state).1
}

/// V4: the cache is optional, so the report passes with its collateral in the call and no entry
/// ever stored; V5, V6: with the prepared collateral the same report gives the same events and the
/// same message; the earliest of `now + registration_s`, the collateral's end and the release's
/// retirement ends the registration, whichever of them it is. T 10.5: only its bytes bound a key
/// manifest, so the longest ones pass too, and the message holds every key of every tool.
#[test]
fn v4_v5_v6_direct_and_prepared_collateral_give_one_registration_until_the_earliest_bound() {
    let now = u64::from(NOW);
    let none = json!({});
    let [most_tools, most_keys] = longest_tools();
    for patch in [false, true] {
        for (registration_s, retire_at, expires_at, tools) in [
            (86_400, None, now + 86_400, &none),
            (u32::MAX, None, COLLATERAL_END, &none),
            (86_400, Some(now + 86_399), now + 86_399, &none),
            (
                u32::MAX,
                Some(COLLATERAL_END - 1),
                COLLATERAL_END - 1,
                &none,
            ),
            (u32::MAX, Some(COLLATERAL_END + 1), COLLATERAL_END, &none),
            (86_400, None, now + 86_400, &most_tools),
            (86_400, None, now + 86_400, &most_keys),
        ] {
            let mut direct = Fixture::new();
            direct.patch = patch;
            let nonce = direct.challenge(OTHER, 0);
            let (admit, _) = release(nonce);
            let body = verify_with_tools(nonce, tools);
            let times = json!({"challenge_s":600,"registration_s":registration_s});
            assert_eq!(direct.call(store(), "tee.admit", &admit).status_code, 0);
            assert_eq!(direct.call(OWNER, "tee.set_times", &times).status_code, 0);
            if let Some(retire_at) = retire_at {
                let call = json!({"release_id":admit["release_id"],"retire_at":retire_at});
                assert_eq!(direct.call(store(), "tee.retire", &call).status_code, 0);
            }
            let mut prepared = Fixture {
                state: direct.state.clone(),
                now: direct.now,
                patch,
            };

            let output = direct.call(OTHER, "tee.verify", &body);
            result(&output, OTHER, 0);
            let sent = routed(&output, "tee.verified", WALLET);
            assert_eq!(sent["expires_at"], expires_at);
            assert_eq!(sent["submitter"], address(OTHER));
            assert_eq!(sent["binding"], body["binding"]);
            assert_eq!(sent["tee"]["tool_keys"], *tools);
            assert_eq!(sent["evidence"], "none");
            assert_eq!(stored(&direct.state).0, 0, "nothing was prepared");
            if cfg!(feature = "nitro") {
                continue; // V4: SNP and TDX only
            }

            let call = json!({"evidence":body["evidence"],"collateral":body["collateral"]});
            let preparation = prepared.call(OWNER, "tee.prepare_collateral", &call);
            assert_eq!(preparation.status_code, 0);
            assert!(preparation.outbound_intents.is_empty());
            let key = common::testing::fields(&preparation.event_intents[0])
                .into_iter()
                .find(|field| field.0 == "cache_key")
                .unwrap()
                .1;
            assert_eq!(stored(&prepared.state).0, 1);
            let mut cached = body.clone();
            cached.as_object_mut().unwrap().remove("collateral");
            cached["cache_key"] = json!(hex::encode(key));
            let from_cache = prepared.call(OTHER, "tee.verify", &cached);
            assert_eq!(from_cache.status_code, 0);
            assert_eq!(from_cache.event_intents, output.event_intents);
            assert_eq!(from_cache.outbound_intents, output.outbound_intents);
            assert_eq!(kept(&prepared.state), kept(&direct.state));
        }
    }
}

/// V3, V5: a caller has one challenge, and its number, times and result stay its own while other
/// callers ask, answer with its number, retry or let theirs expire. A caller without an open
/// challenge changes nothing.
#[test]
fn v3_v5_each_caller_keeps_one_challenge_through_replacement_use_retry_and_expiry() {
    let now = u64::from(NOW);
    let key = |caller: AccountAddress| address_bytes(caller);
    let kept_from = |nonce, issued_at, code| Kept {
        nonce,
        issued_at,
        expires_at: issued_at + 600,
        code,
    };
    for patch in [false, true] {
        let mut f = Fixture::new();
        f.patch = patch;
        let (admit, _) = release([0; 32]);
        assert_eq!(f.call(store(), "tee.admit", &admit).status_code, 0);
        let refused_without_effect = |f: &mut Fixture, caller, nonce| {
            let before = f.state.clone();
            refused(&f.call(caller, "tee.verify", &release(nonce).1), 1101);
            assert_eq!(f.state, before);
        };

        refused_without_effect(&mut f, WALLET, [0; 32]);
        let replaced = f.challenge(WALLET, 0);
        f.now += 1;
        let others = f.challenge(OTHER, 1);
        assert_eq!(
            kept(&f.state),
            BTreeMap::from([
                (key(WALLET), kept_from(replaced, now, None)),
                (key(OTHER), kept_from(others, now + 1, None)),
            ])
        );

        // A new number replaces the caller's old one with its times, and only that one.
        f.now += 1;
        let current = f.challenge(WALLET, 2);
        assert_eq!(
            kept(&f.state),
            BTreeMap::from([
                (key(WALLET), kept_from(current, now + 2, None)),
                (key(OTHER), kept_from(others, now + 1, None)),
            ])
        );

        // Another caller's report for this caller's number: the sender's own challenge is used up
        // with the binding error, and this caller's stays open.
        let output = f.call(OTHER, "tee.verify", &release(current).1);
        result(&output, OTHER, 1206);
        assert!(output.outbound_intents.is_empty());
        assert_eq!(
            kept(&f.state),
            BTreeMap::from([
                (key(WALLET), kept_from(current, now + 2, None)),
                (key(OTHER), kept_from(others, now + 1, Some(1206))),
            ])
        );
        // A retry finds the challenge used, also with the right report.
        refused_without_effect(&mut f, OTHER, others);
        refused_without_effect(&mut f, OTHER, current);
        // K1: the caller is its whole address; one half of it has no challenge.
        for lookalike in lookalikes(WALLET) {
            refused_without_effect(&mut f, lookalike, current);
        }

        result(
            &f.call(WALLET, "tee.verify", &release(current).1),
            WALLET,
            0,
        );
        assert_eq!(
            kept(&f.state),
            BTreeMap::from([
                (key(WALLET), kept_from(current, now + 2, Some(0))),
                (key(OTHER), kept_from(others, now + 1, Some(1206))),
            ])
        );
        refused_without_effect(&mut f, WALLET, current);
        refused_without_effect(&mut f, OWNER, current);

        // The number that a replacement removed never passes: it uses the next challenge up.
        let next = f.challenge(WALLET, 3);
        result(
            &f.call(WALLET, "tee.verify", &release(replaced).1),
            WALLET,
            1206,
        );
        assert_eq!(
            kept(&f.state)[&key(WALLET)],
            kept_from(next, now + 2, Some(1206))
        );

        // A challenge answers until the last second before `expires_at`, and then as if it were
        // missing; the next write removes every expired one.
        let last = f.challenge(WALLET, 4);
        let late = f.challenge(OTHER, 5);
        f.now += 599;
        result(&f.call(WALLET, "tee.verify", &release(last).1), WALLET, 0);
        f.now += 1;
        refused_without_effect(&mut f, OTHER, late);
        assert_eq!(kept(&f.state)[&key(OTHER)], kept_from(late, now + 2, None));
        let after = f.challenge(OWNER, 6);
        assert_eq!(
            kept(&f.state),
            BTreeMap::from([(key(OWNER), kept_from(after, now + 602, None))])
        );
    }
}

/// T §20.4, V5: a report that is valid on another platform is `unsupported_evidence` here; the
/// refusal is recorded, uses the challenge up and sends nothing.
#[test]
fn v5_a_valid_report_of_either_other_platform_is_unsupported_evidence() {
    for foreign in ["snp", "tdx", "nitro"] {
        if foreign == platform() {
            continue;
        }
        let mut f = Fixture::new();
        let nonce = f.challenge(WALLET, 0);
        let body = report(foreign, nonce)["verify"].clone();
        let output = f.call(WALLET, "tee.verify", &body);
        result(&output, WALLET, 1203);
        assert_eq!(output.event_intents.len(), 1, "{foreign}");
        assert!(output.outbound_intents.is_empty(), "{foreign}");
        assert_eq!(
            kept(&f.state)[&address_bytes(WALLET)].code,
            Some(1203),
            "{foreign}"
        );
        refused(&f.call(WALLET, "tee.verify", &body), 1101);
    }
}

/// T section 7.1, GOSH Sandbox section 4: a Sandbox daughter's own report for this caller's challenge,
/// signed by the same chip and with the measurement of the admitted release, is no miner's
/// attestation at either of its stages.
#[cfg(feature = "snp")]
#[test]
fn v5_a_genuine_daughter_report_is_no_miner_attestation() {
    use sha2::{Digest, Sha256, Sha512};
    for stage in [None, Some(0), Some(1)] {
        let mut f = Fixture::new();
        let nonce = f.challenge(WALLET, 0);
        let (admit, mut verify) = release(nonce);
        assert_eq!(f.call(store(), "tee.admit", &admit).status_code, 0);
        let record: [u8; 32] = Sha256::digest(manifest()).into();
        let mut data = [0; 64];
        match stage {
            Some(stage) => {
                let domain = b"gosh-sandbox/daughter-attest\0".as_slice();
                let digest = Sha256::digest([domain, &[stage], &nonce, &record].concat());
                data[..32].copy_from_slice(&digest);
            }
            None => {
                let domain = b"tee-miner/v1/attest\0".as_slice();
                data = Sha512::digest([domain, &nonce, &record].concat()).into();
            }
        }
        let report = synthetic::report(&data, synthetic::ReportCase::Good);
        verify["evidence"]["attestation"] = json!(hex::encode(messagepack(&json!({"version":1,
            "platform":{"kind":"sev-snp","data":{"report":report,"cert_chain":[],"mr_config":"{}"}},
            "stack":{"kind":"uki","data":{"report_data":data.to_vec()}}}))));
        let output = f.call(WALLET, "tee.verify", &verify);
        // `invalid_binding`; only the first report is a miner's.
        result(&output, WALLET, if stage.is_none() { 0 } else { 1206 });
        let sent = usize::from(stage.is_none());
        assert_eq!(output.outbound_intents.len(), sent);
        assert_eq!(output.event_intents.len(), 1 + sent);
        refused(&f.call(WALLET, "tee.verify", &verify), 1101);
    }
}
