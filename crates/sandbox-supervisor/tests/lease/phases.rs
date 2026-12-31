//! What one phase of an allocation gives to the next: the original Boot, the purpose of an
//! opening and the exact scope (Interfaces §4.2; Security Protocol S5; Extensions X12.2).

use super::exchange::{decision_of, recertified};
use super::*;

/// `body` without its last byte, with one more byte and with one more member.
pub(super) fn damaged(body: &[u8]) -> [Vec<u8>; 3] {
    let cut = body[..body.len() - 1].to_vec();
    let longer = [body, b" "].concat();
    let wider = [&cut[..], br#","zz":"1"}"#].concat();
    [cut, longer, wider]
}

async fn assigning(s: &Setup, body: Vec<u8>) -> (u16, Vec<u8>) {
    post(&s.router, 1, "/v1/sandbox/assign", body).await
}

async fn session_of(s: &Setup, connection: u64, d: &Delivered) -> (u16, Vec<u8>) {
    let body = scope_body(&d.delivery);
    post(&s.router, connection, "/v1/sandbox/session", body).await
}

/// The Session opening of `purpose` on the assigning connection.
async fn exchanged(s: &Setup, challenge: [u8; 32], purpose: &str) -> AttestationOpening<Session> {
    let request = session_request(challenge, &LEASE, purpose);
    let (status, body) = post(&s.router, 1, "/v1/sandbox/attest", request).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    opening(challenge, &body)
}

/// Security Protocol S5 "Freeze original Boot on first accepted Assignment" and "Inspection/live
/// challenges never replace it": a later Boot opening of the assigning connection is no
/// original, and the retained evidence keeps the first Boot and Session challenges.
#[tokio::test]
async fn later_openings_never_replace_the_original_ones() {
    let s = setup();
    let assigned = assign(&s).await;
    let session = exchanged(&s, [0x25; 32], "delivery").await;
    let d = commit(&s, &assigned, session.clone(), 1_000 + 3_600);
    let request = boot_request([0x2c; 32]);
    let (status, body) = post(&s.router, 1, "/v1/sandbox/attest", request).await;
    assert_eq!(status, 200);
    let mut later = evidence_of(&d);
    later.boot = opening([0x2c; 32], &body);
    assert_eq!(later.boot.record, assigned.boot.record);
    let (status, body) = assigning(&s, recertified(&d, &later, &decision_of(&d))).await;
    assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    let (status, _) = assigning(&s, d.handoff.clone()).await;
    assert_eq!(status, 200);

    open(&s, &d, 5, [0x31; 32]).await;
    live(&s, 6, [0x32; 32]).await;
    post(&s.router, 5, "/v1/sandbox/attest", boot_request([0x2d; 32])).await;
    let (status, body) = read(&s, &d, 5, "delivery", 0).await;
    assert_eq!(status, 200);
    let evidence = DeliveryEvidence::from_canonical(&body).unwrap();
    assert_eq!(evidence.boot, assigned.boot);
    assert_eq!(evidence.boot.challenge, [0x22; 32]);
    assert_eq!(evidence.session, session);
}

/// Interfaces §4.2: the prepare opening has the final Session's record but is no delivery
/// opening, and a delivery exchange is no live one.
#[tokio::test]
async fn an_opening_serves_only_its_own_purpose() {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    let assigned = assign(&s).await;
    let prepared = exchanged(&s, [0x28; 32], "prepare").await;
    s.chain.0.lock().unwrap().buyer_init = Some(Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 3,
    });
    let session = exchanged(&s, [0x25; 32], "delivery").await;
    assert_eq!(prepared.record, session.record);
    let bad = commit(&s, &assigned, prepared, 1_000 + 3_600);
    let (status, body) = assigning(&s, bad.handoff).await;
    assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    let d = commit(&s, &assigned, session, 1_000 + 3_600);
    let (status, _) = assigning(&s, d.handoff.clone()).await;
    assert_eq!(status, 200);

    let (status, body) = session_of(&s, 1, &d).await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    live(&s, 1, [0x31; 32]).await;
    assert_eq!(session_of(&s, 1, &d).await.0, 200);
}

/// Interfaces §4.2 "For Session check exact assigned scope": the assigned order with other
/// Terms or another seller wallet gets no appraisal.
#[tokio::test]
async fn a_session_appraisal_names_the_assigned_terms_and_seller() {
    let s = setup();
    assign(&s).await;
    let terms = terms().sha256();
    for purpose in ["delivery", "live"] {
        for (seller, terms_sha256, expected) in [
            (SELLER, [0x7e; 32], 400),
            ([0x7e; 64], terms, 400),
            (SELLER, terms, 200),
        ] {
            let request = session_for([0x26; 32], &LEASE, &seller, &terms_sha256, purpose);
            let (status, body) = post(&s.router, 1, "/v1/sandbox/attest", request).await;
            assert_eq!(status, expected, "{purpose}");
            if status == 400 {
                assert_eq!(code(&body), "malformed");
            }
        }
    }
}

/// Interfaces §2 Assignment "empty for other Terms": a correctly signed Assignment of Terms
/// without BYOP that names a parent address assigns nothing.
#[tokio::test]
async fn an_assignment_without_byop_names_no_parent_address() {
    let s = setup();
    post(&s.router, 1, "/v1/sandbox/attest", boot_request([0x22; 32])).await;
    let (_, body) = assigning(&s, assign_scope()).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    let good = assignment(unhex(v["challenge"].as_str().unwrap()).try_into().unwrap());
    let named = Assignment {
        parent_addresses_sha256: addresses_sha256(&parent_addresses()),
        ..good.clone()
    };
    let (status, body) = assigning(&s, submit(&named, &key(5), &key(4))).await;
    assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    assert_eq!(s.lease.assigned_lease(), None);
    let (status, _) = assigning(&s, submit(&good, &key(5), &key(4))).await;
    assert_eq!(status, 200);
}

/// Extensions X12.2 "Reject partial/oversized/malformed input before acting": a cut, prolonged
/// or widened handoff retains nothing, and the exact one still succeeds.
#[tokio::test]
async fn a_partial_handoff_retains_nothing() {
    let s = setup();
    let assigned = assign(&s).await;
    let session = exchanged(&s, [0x25; 32], "delivery").await;
    let d = commit(&s, &assigned, session, 1_000 + 3_600);
    live(&s, 5, [0x31; 32]).await;
    for bad in damaged(&d.handoff) {
        let (status, body) = assigning(&s, bad).await;
        assert_eq!((status, code(&body).as_str()), (400, "malformed"));
        let (status, body) = session_of(&s, 5, &d).await;
        assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    }
    let (status, _) = assigning(&s, d.handoff.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(session_of(&s, 5, &d).await.0, 200);
}
