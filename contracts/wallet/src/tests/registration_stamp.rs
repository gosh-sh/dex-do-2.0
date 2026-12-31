//! W3, W4: what a verifier's passed report puts into the wallet, and what `sell`, `invoice` and
//! the historical module state then carries.
use super::*;

/// The two calls into which the wallet writes its miner registration.
const STAMPED: [u64; 2] = [method::MARKET_SELL, method::STREAM_INVOICE];

/// The registration in the message that the wallet sends for a signed `method`, or its refusal.
/// The owner signs a registration of their own that never ends.
fn stamp(state: &[u8], method: u64, time: u32) -> Result<Registration> {
    let own = Registration {
        miner_pubkey: [0xEE; 32],
        tls_spki_sha256: [0xEE; 32],
        platform: platform::TDX,
        release_id: [0xEE; 32],
        issued_at: 1,
        expires_at: u64::MAX,
    };
    let (at, mut body) = if method == method::MARKET_SELL {
        (32, sell_payload(ENDPOINT))
    } else {
        (0, vec![0xC3; REGISTRATION_LEN + 48])
    };
    body[at..at + REGISTRATION_LEN].copy_from_slice(&own.to_bytes());
    let signed = send_args(a(9), method, common::abi_bytes(&body));
    let out = send(state, Caller::External(key()), 1, &signed, time);
    if out.status_code != 0 {
        return Err(refusal(&out, 1));
    }
    let sent = out.outbound_intents.last().unwrap();
    assert_eq!((sent.destination, sent.method_id), (avm(a(9)), method));
    let written = &sent.body[4 + at..4 + at + REGISTRATION_LEN];
    Ok(Registration::from_bytes(written).unwrap())
}

/// The wallet after a message; a refused one commits nothing.
fn after(state: &[u8], out: &MessageOutput) -> Vec<u8> {
    if status(out) == 0 {
        testing::applied(state, out)
    } else {
        state.to_vec()
    }
}

#[test]
fn a_stamp_joins_the_arrival_time_with_the_verifiers_expiry_until_that_expiry() {
    for p in [platform::SNP, platform::TDX, platform::NITRO] {
        for (arrival, lifetime) in [(NOW, 86_400), (NOW + 1_234, 7_777)] {
            let end = NOW + lifetime;
            let mut report = verified_args(p, evidence::VLEK);
            report.expires_at = end.into();
            let mut call = Call::new(
                avm(me()),
                Caller::Internal(avm(verifier(p))),
                method::TEE_VERIFIED,
                report.to_bytes(),
                arrival,
            );
            // The verifier sent it earlier; only the wallet's own time counts.
            call.created_lt = 1;
            let state = testing::state(&testing::call::<Wallet>(&fresh(), call));
            let expected = Registration {
                miner_pubkey: miner().verifying_key().to_bytes(),
                tls_spki_sha256: [0x71; 32],
                platform: p,
                release_id: [0x52; 32],
                issued_at: arrival.into(),
                expires_at: end.into(),
            };
            assert_eq!(wallet(&state).registration, Some(expected));
            for method in STAMPED {
                assert_eq!(stamp(&state, method, arrival), Ok(expected));
                assert_eq!(stamp(&state, method, end - 1), Ok(expected));
                assert_eq!(stamp(&state, method, end), Err(status::NOT_ACTIVE));
                assert_eq!(stamp(&state, method, end + 1), Err(status::NOT_ACTIVE));
            }
        }
    }
}

#[test]
fn a_passed_report_that_the_wallet_refuses_gives_no_stamp() {
    type Case = (u32, fn(&mut VerifiedArgs));
    let cases: [Case; 6] = [
        (status::BAD_BINDING, |v| v.submitter = a(1)),
        (status::BAD_BINDING, |v| v.binding.miner_sig[5] ^= 1),
        (status::BAD_MANIFEST, |v| {
            v.tee.wallet_ed25519 = Some([4; 32])
        }),
        (status::BAD_MANIFEST, |v| v.tee.tls_spki_sha256 = None),
        (status::NO_PROVIDER_EVIDENCE, |v| {
            v.evidence = evidence::NONE
        }),
        (0, |_| {}),
    ];
    let earlier = registered(evidence::VLEK);
    let kept = wallet(&earlier).registration.unwrap();
    for (code, change) in cases {
        let mut report = verified_args(platform::SNP, evidence::VLEK);
        report.expires_at += 1;
        change(&mut report);
        for (state, registration) in [(&fresh(), None), (&earlier, Some(kept))] {
            let out = verified(state, verifier(platform::SNP), &report);
            assert_eq!(status(&out), code);
            let state = after(state, &out);
            let registration = if code == 0 {
                Some(Registration {
                    expires_at: kept.expires_at + 1,
                    ..kept
                })
            } else {
                registration
            };
            for method in STAMPED {
                assert_eq!(
                    stamp(&state, method, NOW),
                    registration.ok_or(status::NOT_ACTIVE)
                );
            }
        }
    }
}

#[test]
fn a_module_record_and_a_miner_registration_do_not_replace_each_other() {
    let nitro = verifier(platform::NITRO);
    let module = testing::state(&verified(&fresh(), nitro, &module_args()));
    let miner = registered(evidence::VLEK);
    let both = testing::state(&verified(&miner, nitro, &module_args()));
    let registration = wallet(&miner).registration;
    let record = wallet(&module).module;
    assert!(registration.is_some() && record.is_some());
    for (state, registration, record) in [
        (module, None, record),
        (miner, registration, None),
        (both, registration, record),
    ] {
        for method in STAMPED {
            assert_eq!(
                stamp(&state, method, NOW),
                registration.ok_or(status::NOT_ACTIVE)
            );
        }
        // A historical active module remains independent of the miner
        // registration even though V1 outbound forwarding is retired.
        assert_eq!(wallet(&state).module, record);
    }
}

#[test]
fn provider_evidence_none_needs_the_exact_machine_and_epoch() {
    const EPOCH: u64 = 1_860_000_000;
    let (moved, foreign) = ([0x78; 32], [0x79; 32]);
    for p in [platform::SNP, platform::TDX] {
        let report = |hw, nitro_epoch| {
            let mut v = verified_args(p, evidence::NONE);
            v.tee.hw_identity = hw;
            v.nitro_epoch = nitro_epoch;
            v
        };
        // The machine of a deployment answer, then a machine that only an earlier registration
        // proved, because a recheck has named other hardware since.
        let answered = with_machine(&fresh(), proven(HW, p), EPOCH);
        let proved = testing::state(&verified(&answered, verifier(p), &report(HW, EPOCH)));
        let rechecked = with_machine(&proved, proven(moved, p), EPOCH);
        assert_eq!(wallet(&rechecked).machine, Some((proven(moved, p), EPOCH)));
        for state in [&answered, &rechecked] {
            for (hw, epoch, code) in [
                (HW, EPOCH, 0),
                (HW, EPOCH - 1, status::NO_PROVIDER_EVIDENCE),
                (HW, EPOCH + 1, status::NO_PROVIDER_EVIDENCE),
                (foreign, EPOCH, status::NO_PROVIDER_EVIDENCE),
            ] {
                let out = verified(state, verifier(p), &report(hw, epoch));
                assert_eq!(status(&out), code, "platform {p} epoch {epoch}");
            }
        }
    }
}
