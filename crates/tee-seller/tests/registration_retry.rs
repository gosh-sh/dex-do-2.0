//! P4/P5 renewal recovery preserves the verifier's V3 challenge lifetime.
//! Events and attestation reports below are explicit local test fixtures.
mod support;
use serde_json::json;
use support::*;
use tee_seller::{Action, Event, Fees, Identities, Seller};

fn seller() -> Seller {
    let mut seller = Seller::new(
        Identities {
            wallet: WALLET,
            wallet_address: SELLER_WALLET,
            miner: miner_key(),
            tls_spki_sha256: TLS,
            parameters: PARAMETERS,
            verifier: VERIFIER,
            book: books(&[(MODEL, BOOK)]),
            releases: RELEASES,
            platform: "tdx".into(),
        },
        Fees {
            rent_per_day: RENT_PER_DAY,
            payout: 3,
            invoice_report: 0,
            work: 0,
            deploy: DEPLOY_FEE,
        },
    )
    .unwrap();
    // P13: chain reads set the guest clock.
    seller
        .check_clock((NOW - 1) * 1000, (NOW - 1) * 1000)
        .unwrap();
    seller.check_clock(NOW * 1000, NOW * 1000).unwrap();
    seller
        .configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();
    seller.update_status(status(256, 4, true)).unwrap();
    assert!(
        fresh_challenge(&seller.tick()),
        "registration begins through the seller wallet"
    );
    seller
}

fn fresh_challenge(actions: &[Action]) -> bool {
    actions.iter().any(|action| {
        matches!(action,
        Action::Wallet(call) if call.to == VERIFIER && call.method == "challenge")
    })
}

fn challenge(seller: &mut Seller, id: u8, nonce: [u8; 32], issued_at: u64, expires_at: u64) {
    seller.observe(Event {
        chain_order: String::new(),
        id: vec![id], source: VERIFIER, name: "tee.challenge".into(), block_time: issued_at,
        data: json!({"caller":hex::encode(SELLER_WALLET), "nonce":hex::encode(nonce), "expires_at":expires_at}),
    }).unwrap();
}

#[test]
fn a_live_challenge_survives_a_guest_clock_ahead_by_its_lifetime() {
    let mut seller = seller();
    seller.check_clock((NOW + 600) * 1000, NOW * 1000).unwrap();
    challenge(&mut seller, 1, [0x81; 32], NOW, NOW + 600);
    let actions = seller.tick();
    assert!(actions.iter().any(|action| matches!(action,
        Action::Attest { nonce } if *nonce == [0x81; 32])));
    assert!(!fresh_challenge(&actions));
    seller
        .attested(json!({"nonce":hex::encode([0x81;32]),"evidence":"LOCAL DUMMY ATTESTATION"}))
        .unwrap();
    let actions = seller.tick();
    assert!(!fresh_challenge(&actions));
    let verify = actions
        .iter()
        .find_map(|action| match action {
            Action::Wallet(call) if call.method == "verify" => Some(call),
            _ => None,
        })
        .unwrap();
    assert!(seller.call_allowed(verify));
    seller
        .check_clock((NOW + 600) * 1000, (NOW + 600) * 1000)
        .unwrap();
    assert!(!seller.call_allowed(verify));
}

#[test]
fn p4_p5_authentic_expired_challenge_does_not_latch_registration_forever() {
    let mut seller = seller();
    seller
        .check_clock((NOW + 601) * 1000, (NOW + 601) * 1000)
        .unwrap();
    challenge(&mut seller, 1, [0x81; 32], NOW, NOW + 600);
    let actions = seller.tick();
    assert!(
        !actions
            .iter()
            .any(|action| matches!(action, Action::Attest { .. })),
        "the verifier cannot accept evidence for an expired challenge"
    );
    assert!(
        fresh_challenge(&actions),
        "an expired authentic event must release the old registration attempt so P4/P5 can retry"
    );
    challenge(&mut seller, 2, [0x82; 32], NOW + 601, NOW + 1201);
    assert!(
        seller.tick().iter().any(|action| matches!(action,
        Action::Attest { nonce } if *nonce == [0x82; 32])),
        "the replacement challenge remains usable"
    );
}

#[test]
fn p4_p5_queued_attestation_or_verify_cannot_resume_after_its_challenge_expires() {
    for verify_already_queued in [false, true] {
        let mut seller = seller();
        challenge(&mut seller, 1, [0x83; 32], NOW, NOW + 600);
        if verify_already_queued {
            assert!(seller.tick().iter().any(|action| matches!(action,
                Action::Attest { nonce } if *nonce == [0x83; 32])));
            seller
                .attested(
                    json!({"nonce":hex::encode([0x83;32]),"evidence":"LOCAL DUMMY ATTESTATION"}),
                )
                .unwrap();
        }
        // V3: the newest block has reached the expiry even with the guest ahead.
        seller
            .check_clock((NOW + 700) * 1000, (NOW + 600) * 1000)
            .unwrap();
        let actions = seller.tick();
        assert!(
            !actions.iter().any(|action| match action {
                Action::Attest { .. } => true,
                Action::Wallet(call) => call.method == "verify",
                _ => false,
            }),
            "expired attestation/verify work must not be replayed"
        );
        assert!(
            fresh_challenge(&actions),
            "expiry must permit a fresh challenge instead of a permanent latch"
        );
    }
}
