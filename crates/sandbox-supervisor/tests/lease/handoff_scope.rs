//! What a parent's handoff and a closed connection prove (Interfaces §4.2; Extensions X12.2;
//! Security Protocol S5).

use super::*;

/// `d` handed over with this evidence, Decision and certificate scope: the Delivery and the
/// certificate, signed by the right parent key, name the changed evidence.
fn recertified(
    d: &Delivered,
    evidence: &DeliveryEvidence,
    decision: &Decision,
    scope: [u8; 32],
    challenge: [u8; 32],
) -> Vec<u8> {
    let delivery = Delivery {
        attestation_challenge: challenge,
        evidence_sha256: evidence.sha256(),
        ..d.delivery.clone()
    };
    let preimage = sbc3::Preimage {
        kind: sbc3::LEASE_DELIVERED,
        scope,
        issued_at: decision.checkpoint_time,
        digest: delivery.sha256(),
        aux: key(9).verifying_key().to_bytes(),
    };
    let certificate = sbc3::Certificate {
        preimage,
        signature: key(5).sign(&sha256(&preimage.to_bytes())).to_bytes(),
    };
    handoff_body(&certificate.to_bytes(), decision, &delivery, evidence)
}

/// Extensions X12.2: a handoff that is right in itself but names a Session challenge that this
/// daughter never answered, a certificate for another order or seller, or a Decision under another
/// registration of the same miner key is refused; the original one is accepted.
#[tokio::test]
async fn a_handoff_of_another_challenge_scope_or_registration_is_refused() {
    let s = setup();
    let assigned = assign(&s).await;
    let request = session_request([0x25; 32], &LEASE, "delivery");
    let (_, body) = post(&s.router, 1, "/v1/sandbox/attest", request).await;
    let session = opening::<Session>([0x25; 32], &body);
    let d = commit(&s, &assigned, session, 1_000 + 3_600);
    let evidence = evidence_of(&d);
    let v: Value = serde_json::from_slice(&d.handoff).unwrap();
    let decision = Decision::from_canonical(&serde_json::to_vec(&v["decision"]).unwrap()).unwrap();

    let own = sbc3::scope(&NETWORK, &LEASE, &SELLER);
    let mut unanswered = evidence.clone();
    unanswered.session.challenge = [0x26; 32];
    // The registration of the same miner key under another release_id.
    let mut release = decision;
    release.registration[96] ^= 1;
    assert_eq!(
        sbc3::Registration(release.registration).miner_pubkey(),
        key(5).verifying_key().to_bytes()
    );
    let other_order = sbc3::scope(&NETWORK, &[0x54; 64], &SELLER);
    let other_seller = sbc3::scope(&NETWORK, &LEASE, &[0x55; 64]);
    let bad = (400, "malformed");
    let unsigned = (401, "bad_signature");
    let (known, unknown) = ([0x25; 32], [0x26; 32]);
    for (evidence, decision, scope, challenge, expected) in [
        (&unanswered, &decision, own, unknown, bad),
        (&evidence, &decision, own, unknown, bad),
        (&evidence, &release, own, known, bad),
        (&evidence, &decision, other_order, known, unsigned),
        (&evidence, &decision, other_seller, known, unsigned),
    ] {
        let body = recertified(&d, evidence, decision, scope, challenge);
        let (status, body) = post(&s.router, 1, "/v1/sandbox/assign", body).await;
        assert_eq!((status, code(&body).as_str()), expected);
    }
    let original = recertified(&d, &evidence, &decision, own, known);
    assert_eq!(original, d.handoff);
    let (status, _) = post(&s.router, 1, "/v1/sandbox/assign", original).await;
    assert_eq!(status, 200);
}

/// Security Protocol S5 "close discards": the Boot and the live opening of a closed connection are
/// gone, so the same connection number needs its own again.
#[tokio::test]
async fn a_closed_connection_leaves_no_boot_and_no_live_opening() {
    let s = setup();
    let boot = boot_request([0x22; 32]);
    post(&s.router, 1, "/v1/sandbox/attest", boot).await;
    s.lease.connection_closed(ConnectionId(1));
    let (status, body) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    assert_eq!(s.lease.assigned_lease(), None);

    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let scope = || post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery));
    live(&s, 5, [0x31; 32]).await;
    s.lease.connection_closed(ConnectionId(5));
    let (status, body) = scope().await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    assert_eq!(s.workload.started.load(Ordering::SeqCst), 0);
    live(&s, 5, [0x32; 32]).await;
    assert_eq!(scope().await.0, 200);
}

/// X12.2: recompute the evidence digest and the parent's certificate for
/// each different opening. None can start work for the committed Delivery.
#[tokio::test]
async fn each_handoff_member_must_match_the_retained_exchange_before_work_starts() {
    let s = setup();
    let assigned = assign(&s).await;
    let challenge = [0x25; 32];
    let request = session_request(challenge, &LEASE, "delivery");
    let (_, body) = post(&s.router, 1, "/v1/sandbox/attest", request).await;
    let d = commit(&s, &assigned, opening(challenge, &body), 1_000 + 3_600);
    let evidence = evidence_of(&d);
    let decision = exchange::decision_of(&d);
    let own = sbc3::scope(&NETWORK, &LEASE, &SELLER);
    live(&s, 5, [0x31; 32]).await;
    for field in [
        "boot",
        "session",
        "assignment",
        "boot view",
        "session view",
        "parent",
        "co-signer",
    ] {
        let mut changed = evidence.clone();
        let expected = match field {
            "boot" => {
                changed.boot.challenge[0] ^= 1;
                400
            }
            "session" => {
                changed.session.record.tls_spki_sha256[0] ^= 1;
                400
            }
            "assignment" => {
                changed.assignment.challenge[0] ^= 1;
                400
            }
            "boot view" => {
                changed.boot_view.policies.clear();
                400
            }
            "session view" => {
                changed.session_view.policies.clear();
                400
            }
            "parent" => {
                changed.parent_signature[0] ^= 1;
                401
            }
            "co-signer" => {
                changed.assignment_signature[0] ^= 1;
                401
            }
            _ => unreachable!(),
        };
        let request = recertified(&d, &changed, &decision, own, challenge);
        let (status, reply) = post(&s.router, 1, "/v1/sandbox/assign", request).await;
        assert_eq!(status, expected, "{field}: {}", code(&reply));
        if expected == 401 {
            assert_eq!(code(&reply), "bad_signature");
        }
        assert_eq!(
            post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery))
                .await
                .0,
            503
        );
        assert_eq!(s.workload.started.load(Ordering::SeqCst), 0);
    }
    let (status, _) = post(&s.router, 1, "/v1/sandbox/assign", d.handoff.clone()).await;
    assert_eq!(status, 200);
    s.lease.closed().await;
    assert_ne!(
        post(&s.router, 1, "/v1/sandbox/assign", d.handoff).await.0,
        200
    );
    assert_eq!(s.workload.started.load(Ordering::SeqCst), 0);
}
