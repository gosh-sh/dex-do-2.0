//! The typed trigger and the authorization of a transport replacement, and the openings a
//! connection reads after it (Interfaces §4.2, §4.4; Extensions X12).

use super::*;

const NEXT: [u8; 32] = [0x14; 32];

/// The authorization of the openings of a candidate connection, with two opened policy views.
fn authorized(
    d: &Delivered,
    previous: [u8; 32],
    generation: u64,
    openings: &(AttestationOpening<Boot>, AttestationOpening<Session>),
) -> RekeyAuthorization {
    RekeyAuthorization {
        boot_view: view([0x90; 32]),
        session_view: view([0x90; 32]),
        ..authorization(d, previous, generation, &openings.0, &openings.1)
    }
}

async fn submitted(s: &Setup, connection: u64, body: Vec<u8>) -> (u16, Vec<u8>) {
    post(&s.router, connection, "/v1/sandbox/assign", body).await
}

/// A delivered daughter with a customer on connection 5, whose connections from 6 on hold a
/// suspended candidate key.
async fn suspended(s: &Setup) -> Delivered {
    let assigned = assign(s).await;
    let d = deliver(s, &assigned, 1_000 + 3_600).await;
    open(s, &d, 5, [0x31; 32]).await;
    s.lease.begin_rekey(NEXT, boot().endpoint, from(6)).unwrap();
    d
}

/// Commits generation `generation` with the openings of the candidate `connection`.
async fn replaced(
    s: &Setup,
    d: &Delivered,
    connection: u64,
    previous: [u8; 32],
    generation: u64,
) -> RekeyOpening {
    let n = generation as u8;
    let openings = candidate(s, connection, ([0x70 + n; 32], [0x80 + n; 32])).await;
    let good = authorized(d, previous, generation, &openings);
    let (status, reply) = submitted(s, connection, rekey_body(&good, &key(5))).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&reply));
    let v: Value = serde_json::from_slice(&reply).unwrap();
    let record = Rekey::from_canonical(&serde_json::to_vec(&v["record"]).unwrap()).unwrap();
    s.chain.0.lock().unwrap().rekey = Some((generation, record.sha256()));
    s.lease.follow_rekey().await;
    RekeyOpening {
        record,
        signature: unhex(v["signature"].as_str().unwrap()).try_into().unwrap(),
        evidence: RekeyEvidence {
            boot: openings.0,
            session: openings.1,
            parent_signature: key(5).sign(&good.sha256()).to_bytes(),
            authorization: good,
        },
    }
}

/// Extensions X12 "Supervisor verifies": an authorization signed by the right parent that
/// names another candidate key, challenge, Boot, Session or Delivery, or one without a paid
/// ACTIVE delivery on chain, is refused and consumes nothing.
#[tokio::test]
async fn a_rekey_authorization_names_exactly_the_retained_candidate() {
    let s = setup();
    let d = suspended(&s).await;
    let openings = candidate(&s, 8, ([0x71; 32], [0x72; 32])).await;
    let good = authorized(&d, d.delivery.sha256(), 1, &openings);
    type Edit = fn(&mut RekeyAuthorization);
    let edits: [(&str, Edit); 6] = [
        ("key", |a| a.candidate_spki_sha256[0] ^= 1),
        ("boot challenge", |a| a.boot_challenge[0] ^= 1),
        ("session challenge", |a| a.session_challenge[0] ^= 1),
        ("boot", |a| a.boot_sha256[0] ^= 1),
        ("session", |a| a.session_sha256[0] ^= 1),
        ("delivery", |a| a.delivery_sha256[0] ^= 1),
    ];
    for (name, edit) in edits {
        let mut other = good.clone();
        edit(&mut other);
        let (status, body) = submitted(&s, 8, rekey_body(&other, &key(5))).await;
        assert_eq!(
            (status, code(&body).as_str()),
            (400, "malformed"),
            "another {name}"
        );
    }
    let mut stale = good.clone();
    stale.previous_binding_sha256[0] ^= 1;
    let (status, body) = submitted(&s, 8, rekey_body(&stale, &key(5))).await;
    assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    let (status, body) = submitted(&s, 8, rekey_body(&good, &key(6))).await;
    assert_eq!((status, code(&body).as_str()), (401, "bad_signature"));
    let committed = s.chain.0.lock().unwrap().committed.take();
    let (status, body) = submitted(&s, 8, rekey_body(&good, &key(5))).await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    s.chain.0.lock().unwrap().committed = committed;
    let body = rekey_body(&good, &key(5));
    let response = submitted(&s, 8, body.clone()).await;
    assert_eq!(response.0, 200);
    assert_eq!(submitted(&s, 8, body).await, response);
    let parsed: Value = serde_json::from_slice(&response.1).unwrap();
    let record = Rekey::from_canonical(&serde_json::to_vec(&parsed["record"]).unwrap()).unwrap();
    let signature: [u8; 64] = unhex(parsed["signature"].as_str().unwrap())
        .try_into()
        .unwrap();
    let expected = RekeyEvidence {
        boot: openings.0,
        session: openings.1,
        parent_signature: key(5).sign(&good.sha256()).to_bytes(),
        authorization: good,
    };
    assert_eq!(record.evidence_sha256, expected.sha256());
    assert!(sandbox_records::crypto::verify_strict(
        &d.delivery.manifest.accounting_pubkey,
        &record.sha256(),
        &signature
    ));
    assert!(s
        .lease
        .begin_rekey([0x16; 32], boot().endpoint, from(10))
        .is_err());
}

/// Interfaces §4.2 "A challenge or response for one purpose cannot satisfy another": the
/// delivery-purpose Session opening, and a rekey opening of another connection, are no
/// rekey-purpose opening of this one.
#[tokio::test]
async fn a_rekey_authorization_needs_this_connections_rekey_opening() {
    let s = setup();
    let d = suspended(&s).await;
    let openings = candidate(&s, 8, ([0x71; 32], [0x72; 32])).await;
    let previous = d.delivery.sha256();
    let delivery = (openings.0.clone(), evidence_of(&d).session);
    let body = rekey_body(&authorized(&d, previous, 1, &delivery), &key(5));
    let (status, body) = submitted(&s, 8, body).await;
    assert_eq!((status, code(&body).as_str()), (400, "malformed"));

    // Connection 9 holds the candidate key and its own Boot opening, but no Session opening.
    let (status, body) = post(&s.router, 9, "/v1/sandbox/attest", boot_request([0x73; 32])).await;
    assert_eq!(status, 200);
    let boot = opening::<Boot>([0x73; 32], &body);
    let own = authorized(&d, previous, 1, &(boot, openings.1.clone()));
    let (status, body) = submitted(&s, 9, rekey_body(&own, &key(5))).await;
    assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    let good = authorized(&d, previous, 1, &openings);
    let (status, _) = submitted(&s, 8, rekey_body(&good, &key(5))).await;
    assert_eq!(status, 200);
}

/// Extensions X12.1, X12.2 and Interfaces §4.2: after a replacement `live` appraises and reads the
/// successor Session, `delivery` has generation 0 only and `rekey` 1..current; a later
/// replacement leaves the first RekeyOpening as it was.
#[tokio::test]
async fn each_opening_is_read_only_under_its_own_generation() {
    let s = setup();
    let d = suspended(&s).await;
    let first = replaced(&s, &d, 8, d.delivery.sha256(), 1).await;
    let request = session_request([0x41; 32], &LEASE, "live");
    let (status, live) = post(&s.router, 8, "/v1/sandbox/attest", request).await;
    assert_eq!(status, 200);
    let current: AttestationOpening<Session> = opening([0x41; 32], &live);
    assert_eq!(current.record, first.evidence.session.record);
    let boot = &first.evidence.boot.record;
    assert_eq!(
        current.record,
        Session {
            boot_sha256: boot.sha256(),
            tls_spki_sha256: NEXT,
            endpoint: current.record.endpoint,
            ..d.delivery.manifest.clone()
        }
    );
    assert_eq!(opened(&current.record), Some(boot.endpoint));
    let refused = [
        ("delivery", 1),
        ("rekey", 0),
        ("rekey", 2),
        ("live", 0),
        ("live", 2),
    ];
    for (name, generation) in refused {
        let (status, body) = read(&s, &d, 8, name, generation).await;
        assert_eq!(
            (status, code(&body).as_str()),
            (404, "not_found"),
            "{name} {generation}"
        );
    }
    assert_eq!(read(&s, &d, 8, "live", 1).await, (200, live));
    let (status, body) = read(&s, &d, 8, "delivery", 0).await;
    assert_eq!((status, body), (200, evidence_of(&d).to_canonical()));
    let (status, body) = read(&s, &d, 8, "rekey", 1).await;
    assert_eq!((status, body), (200, first.to_canonical()));

    s.lease
        .begin_rekey([0x15; 32], first.evidence.boot.record.endpoint, from(11))
        .unwrap();
    let second = replaced(&s, &d, 11, first.record.sha256(), 2).await;
    live_of(&s, 11).await;
    let (status, reply) = post(
        &s.router,
        11,
        "/v1/sandbox/session",
        scope_body(&d.delivery),
    )
    .await;
    assert_eq!(status, 200);
    let response: Value = serde_json::from_slice(&reply).unwrap();
    let mut carrier = registration().to_vec();
    carrier.extend_from_slice(&0u64.to_le_bytes());
    carrier.extend_from_slice(&d.carrier[121..]);
    assert_eq!(carrier.len(), 308);
    assert_eq!(response["certificate"], hex(&carrier));
    assert_eq!(response.as_object().unwrap().len(), 7);
    assert_eq!(response["current_generation"], "2");
    assert_eq!(
        response["current_binding_sha256"],
        hex(&second.record.sha256())
    );
    assert_eq!(
        response["evidence_sha256"],
        hex(&d.delivery.evidence_sha256)
    );
    let (status, body) = read(&s, &d, 11, "delivery", 0).await;
    assert_eq!(status, 200);
    assert_eq!(body, evidence_of(&d).to_canonical());
    let (status, body) = read(&s, &d, 11, "live", 2).await;
    assert_eq!(status, 200);
    let current = AttestationOpening::<Session>::from_canonical(&body).unwrap();
    assert_eq!(current.record, second.evidence.session.record);
    assert_eq!(response["live_sha256"], hex(&current.sha256()));
    for (generation, rekey) in [(1, &first), (2, &second)] {
        let (status, body) = read(&s, &d, 11, "rekey", generation).await;
        assert_eq!((status, body), (200, rekey.to_canonical()));
    }
    for (name, generation) in [
        ("delivery", 1),
        ("live", 1),
        ("rekey", 0),
        ("rekey", 3),
        ("unknown", 2),
    ] {
        let (status, body) = read(&s, &d, 11, name, generation).await;
        assert_eq!((status, code(&body).as_str()), (404, "not_found"));
    }
    let mut foreign = d.delivery.clone();
    foreign.attestation_challenge[0] ^= 1;
    let request = session::read_request(
        &Scope {
            lease: LEASE,
            delivery_sha256: foreign.sha256(),
        },
        "delivery",
        0,
    );
    let (status, body) = post(&s.router, 11, "/v1/sandbox/session", request).await;
    assert_eq!((status, code(&body).as_str()), (404, "not_found"));
}

async fn live_of(s: &Setup, connection: u64) {
    live(s, connection, [0x42; 32]).await;
}

/// The RekeyStart of the current binding of `d` with a fresh challenge of connection 5, signed.
async fn started(s: &Setup, d: &Delivered, signer: &SigningKey) -> (RekeyStart, Vec<u8>) {
    let previous = d.delivery.sha256();
    let (status, challenge) = start_challenge(s, d, 5, previous).await;
    assert_eq!(status, 200);
    let start = RekeyStart {
        network: NETWORK,
        lease: LEASE,
        previous_binding_sha256: previous,
        challenge: challenge.unwrap(),
    };
    let signature = signer.sign(&start.sha256()).to_bytes();
    (start, start_body(&start, signature, ""))
}

/// Interfaces §4.4: a RekeyStart uses its challenge even when its signature is wrong, and one
/// without the committed delivery or without current authority generates no key and ends no
/// token by itself.
#[tokio::test(start_paused = true)]
async fn a_rekey_start_uses_its_challenge_once_under_current_authority_only() {
    let s = setup();
    let keys = key_source(&s.lease, [0x15; 32]);
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 60).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    let untouched = |s: &Setup| {
        assert_eq!(keys.load(Ordering::SeqCst), 0);
        assert!(s.lease.admit(ConnectionId(5), &token).is_some());
    };

    let (start, wrong) = started(&s, &d, &key(6)).await;
    assert_eq!(submitted(&s, 5, wrong).await.0, 401);
    let right = start_body(&start, key(5).sign(&start.sha256()).to_bytes(), "");
    let (status, body) = submitted(&s, 5, right).await;
    assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    untouched(&s);

    let (_, right) = started(&s, &d, &key(5)).await;
    let committed = s.chain.0.lock().unwrap().committed.take();
    let (status, body) = submitted(&s, 5, right).await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    untouched(&s);
    s.chain.0.lock().unwrap().committed = committed;

    let (_, right) = started(&s, &d, &key(5)).await;
    tokio::time::sleep(Duration::from_secs(61)).await;
    let (status, body) = submitted(&s, 5, right).await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    assert_eq!(keys.load(Ordering::SeqCst), 0);
    assert!(s.lease.admit(ConnectionId(5), &token).is_none());
}

/// Extensions X12.2 "Reject partial/oversized/malformed input before acting": a cut, prolonged
/// or widened rekey authorization is refused and retains nothing, so another one succeeds.
#[tokio::test]
async fn a_partial_rekey_authorization_retains_nothing() {
    let s = setup();
    let d = suspended(&s).await;
    let openings = candidate(&s, 8, ([0x71; 32], [0x72; 32])).await;
    let good = authorized(&d, d.delivery.sha256(), 1, &openings);
    let mut other = good.clone();
    other.boot_view = view([0x91; 32]);
    for bad in phases::damaged(&rekey_body(&other, &key(5))) {
        let (status, body) = submitted(&s, 8, bad).await;
        assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    }
    let (status, _) = submitted(&s, 8, rekey_body(&good, &key(5))).await;
    assert_eq!(status, 200);
}
