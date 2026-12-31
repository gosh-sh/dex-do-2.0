//! One challenge, one Assignment, one handoff and one token of the lease routes
//! (Interfaces §4.2, §4.3; Security Protocol S5; Extensions X12.1, X12.2).

use super::*;

/// The Access `v` asks for, with its Scope, signed by the customer's access key.
fn signed_access(v: &Value, d: &Delivered) -> Vec<u8> {
    let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
    let scope = Scope::from_canonical(&scope_body(&d.delivery)).unwrap();
    access_submit(&scope, &access, &key(2))
}

async fn session_of(s: &Setup, connection: u64, body: Vec<u8>) -> (u16, Vec<u8>) {
    post(&s.router, connection, "/v1/sandbox/session", body).await
}

/// The outstanding assign challenge of `connection`, as an Assignment naming it.
pub(super) async fn challenged(s: &Setup, connection: u64) -> Assignment {
    let (status, body) = post(
        &s.router,
        connection,
        "/v1/sandbox/attest",
        boot_request([0x22; 32]),
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let (status, body) = post(&s.router, connection, "/v1/sandbox/assign", assign_scope()).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let v: Value = serde_json::from_slice(&body).unwrap();
    assignment(unhex(v["challenge"].as_str().unwrap()).try_into().unwrap())
}

async fn submitted(s: &Setup, connection: u64, a: &Assignment) -> (u16, Vec<u8>) {
    let body = submit(a, &key(5), &key(4));
    post(&s.router, connection, "/v1/sandbox/assign", body).await
}

/// Interfaces §4.2: after the assignment, stage boot answers the same original Boot on any
/// connection, keeps the assigned opening and gives no new assignment.
#[tokio::test]
async fn a_boot_recheck_after_the_assignment_keeps_the_assigned_boot() {
    let s = setup();
    let assigned = assign(&s).await;
    for connection in [1, 3] {
        let challenge = [0x40 + connection as u8; 32];
        let body = boot_request(challenge);
        let (status, body) = post(&s.router, connection, "/v1/sandbox/attest", body).await;
        assert_eq!(status, 200);
        let again: AttestationOpening<Boot> = opening(challenge, &body);
        assert_eq!(again.record, assigned.boot.record);
        assert_eq!(again.record, boot());
        let (status, body) =
            post(&s.router, connection, "/v1/sandbox/assign", assign_scope()).await;
        assert_eq!((status, code(&body).as_str()), (404, "not_found"));
    }
    // The handoff still opens the Boot of the assignment, not the rechecked one.
    deliver(&s, &assigned, 1_000 + 3_600).await;
}

/// Interfaces §4.2 "Consume once atomically": of two submits of one challenge that are both
/// checked before either is consumed, one assigns and the other is refused, and the daughter
/// keeps one inference wallet key.
#[tokio::test]
async fn two_simultaneous_submits_assign_once() {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    s.chain.0.lock().unwrap().pending = Some(PendingOrder {
        payer: [0x91; 64],
        terms: terms(),
        chain_time_s: 1_000,
    });
    let a = challenged(&s, 1).await;
    s.chain.0.lock().unwrap().meet = Some(Arc::new(tokio::sync::Barrier::new(2)));
    let (first, second) = tokio::join!(submitted(&s, 1, &a), submitted(&s, 1, &a));
    let mut answers = [first, second];
    answers.sort();
    assert_eq!(answers[0], (200, b"{}".to_vec()));
    assert_eq!(
        (answers[1].0, code(&answers[1].1)),
        (404, "not_found".into())
    );
    let mut keys = Vec::new();
    for challenge in [[0x23; 32], [0x24; 32]] {
        let request = session_request(challenge, &LEASE, "prepare");
        let (status, body) = post(&s.router, 1, "/v1/sandbox/attest", request).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let session: AttestationOpening<Session> = opening(challenge, &body);
        keys.push(session.record.inference.unwrap().buyer_wallet.wallet_id());
    }
    assert_eq!(keys[0], keys[1]);
}

/// Security Protocol S5: at most one outstanding challenge per phase and connection; a later
/// Boot, Session or Access challenge replaces the earlier one, which opens nothing.
#[tokio::test]
async fn a_later_challenge_replaces_the_earlier_one_of_its_phase() {
    let s = setup();
    let first: AttestationOpening<Boot> = {
        let body = boot_request([0x21; 32]);
        let (_, body) = post(&s.router, 1, "/v1/sandbox/attest", body).await;
        opening([0x21; 32], &body)
    };
    // `assign` asks for a second Boot challenge on the same connection.
    let mut assigned = assign(&s).await;
    assert_ne!(first, assigned.boot);
    let latest = std::mem::replace(&mut assigned.boot, first);
    let request = session_request([0x25; 32], &LEASE, "delivery");
    let (_, body) = post(&s.router, 1, "/v1/sandbox/attest", request).await;
    let session = opening::<Session>([0x25; 32], &body);
    let old = commit(&s, &assigned, session, 1_000 + 3_600);
    let (status, _) = post(&s.router, 1, "/v1/sandbox/assign", old.handoff).await;
    assert_eq!(status, 400, "the replaced Boot opening");
    assigned.boot = latest;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;

    live(&s, 5, [0x31; 32]).await;
    live(&s, 5, [0x32; 32]).await;
    let (status, body) = session_of(&s, 5, scope_body(&d.delivery)).await;
    assert_eq!(status, 200);
    let earlier: Value = serde_json::from_slice(&body).unwrap();
    let (status, body) = read(&s, &d, 5, "live", 0).await;
    assert_eq!(status, 200);
    let current = AttestationOpening::<Session>::from_canonical(&body).unwrap();
    assert_eq!(current.challenge, [0x32; 32]);
    assert_eq!(earlier["live_sha256"], hex(&current.sha256()));

    live(&s, 5, [0x33; 32]).await;
    let (status, body) = session_of(&s, 5, scope_body(&d.delivery)).await;
    assert_eq!(status, 200);
    let later: Value = serde_json::from_slice(&body).unwrap();
    assert_ne!(earlier["access"], later["access"]);
    let (status, body) = session_of(&s, 5, signed_access(&earlier, &d)).await;
    assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    let (status, _) = session_of(&s, 5, signed_access(&later, &d)).await;
    assert_eq!(status, 200);
}

/// Security Protocol S5 "Consume atomically": of two simultaneous uses of one Access challenge
/// one gets a token, and the token the connection holds is that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_simultaneous_uses_of_one_access_challenge_give_one_token() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let uses: Vec<_> = (0..2)
        .map(|_| {
            let (router, body) = (s.router.clone(), signed_access(&v, &d));
            tokio::spawn(async move { post(&router, 5, "/v1/sandbox/session", body).await })
        })
        .collect();
    let mut answers = Vec::new();
    for one in uses {
        answers.push(one.await.unwrap());
    }
    answers.sort();
    assert_eq!((answers[0].0, answers[1].0), (200, 400));
    let v: Value = serde_json::from_slice(&answers[0].1).unwrap();
    let token = unhex(v["access_token"].as_str().unwrap());
    assert!(s
        .lease
        .admit(ConnectionId(5), &token.try_into().unwrap())
        .is_some());
}

#[tokio::test]
async fn one_assignment_challenge_survives_a_thousand_parent_connections() {
    let s = setup();
    let (_, body) = post(&s.router, 2, "/v1/sandbox/attest", boot_request([0x21; 32])).await;
    let first: AttestationOpening<Boot> = opening([0x21; 32], &body);
    let (_, reply) = post(&s.router, 2, "/v1/sandbox/assign", assign_scope()).await;
    let v: Value = serde_json::from_slice(&reply).unwrap();
    let challenge = unhex(v["challenge"].as_str().unwrap());
    s.lease.connection_closed(ConnectionId(2));
    for id in 3..=1_000 {
        assert_eq!(challenged(&s, id).await.challenge.as_slice(), challenge);
        s.lease.connection_closed(ConnectionId(id));
    }
    // Connection 1 asks last. Only its Boot evidence can complete the handoff.
    let assigned = assign(&s).await;
    assert_ne!(assigned.boot, first);
    assert_eq!(assigned.assignment.challenge.as_slice(), challenge);
    deliver(&s, &assigned, 1_000 + 3_600).await;
}

/// The original Assignment survives a cut before or inside its POST.
#[tokio::test]
async fn assignment_survives_a_closed_or_silent_connection() {
    for (close, partial) in [(true, false), (true, true), (false, false)] {
        let s = setup();
        let a = challenged(&s, 1).await;
        if partial {
            let body = submit(&a, &key(5), &key(4));
            let (status, _) = post(
                &s.router,
                1,
                "/v1/sandbox/assign",
                body[..body.len() / 2].to_vec(),
            )
            .await;
            assert_ne!(status, 200);
        }
        if close {
            s.lease.connection_closed(ConnectionId(1));
        }
        assert_ne!(
            post(
                &s.router,
                2,
                "/v1/sandbox/assign",
                submit(&a, &key(8), &key(4))
            )
            .await
            .0,
            200
        );
        assert_eq!(submitted(&s, 2, &a).await.0, 200);
        assert_eq!(s.lease.assigned_lease(), Some(LEASE));
    }
}

/// Access and RekeyStart remain connection scoped.
#[tokio::test]
async fn a_closed_connection_leaves_no_access_or_rekey_challenge() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let keys = key_source(&s.lease, [0x15; 32]);
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let previous = d.delivery.sha256();
    let (_, challenge) = start_challenge(&s, &d, 5, previous).await;
    s.lease.connection_closed(ConnectionId(5));
    let (status, _) = session_of(&s, 5, signed_access(&v, &d)).await;
    assert_eq!(status, 400);
    let start = RekeyStart {
        network: NETWORK,
        lease: LEASE,
        previous_binding_sha256: previous,
        challenge: challenge.unwrap(),
    };
    let signature = key(5).sign(&start.sha256()).to_bytes();
    let body = start_body(&start, signature, "");
    let (status, _) = post(&s.router, 5, "/v1/sandbox/assign", body).await;
    assert_eq!(status, 400);
    assert_eq!(keys.load(Ordering::SeqCst), 0);
}

/// Interfaces §4.3: the token comes from fresh entropy for each connection of one lease and
/// admits only on its own.
#[tokio::test]
async fn each_connection_of_a_lease_has_its_own_random_token() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let mut tokens = Vec::new();
    for connection in [5, 6] {
        let v = open(&s, &d, connection, [0x31; 32]).await;
        tokens.push(token_of(&s, &v, &d, connection).await);
    }
    assert_ne!(tokens[0], tokens[1]);
    for (at, connection) in [(0, 5), (1, 6)] {
        let other = ConnectionId(11 - connection);
        assert!(s
            .lease
            .admit(ConnectionId(connection), &tokens[at])
            .is_some());
        assert!(s.lease.admit(other, &tokens[at]).is_none());
    }
}

/// The handoff of `d` with `evidence` in place of its own, named by the Delivery and certified
/// again by the parent's key.
pub(super) fn recertified(
    d: &Delivered,
    evidence: &DeliveryEvidence,
    decision: &Decision,
) -> Vec<u8> {
    let delivery = Delivery {
        evidence_sha256: evidence.sha256(),
        ..d.delivery.clone()
    };
    let carrier = &d.carrier[sbc3::REGISTRATION_LEN + 8..];
    let mut preimage = sbc3::Certificate::parse(carrier).unwrap().preimage;
    preimage.digest = delivery.sha256();
    let certificate = sbc3::Certificate {
        preimage,
        signature: key(5).sign(&sha256(&preimage.to_bytes())).to_bytes(),
    };
    handoff_body(&certificate.to_bytes(), decision, &delivery, evidence)
}

pub(super) fn decision_of(d: &Delivered) -> Decision {
    let v: Value = serde_json::from_slice(&d.handoff).unwrap();
    Decision::from_canonical(&serde_json::to_vec(&v["decision"]).unwrap()).unwrap()
}

/// Extensions X12.2: the handoff opens the original Boot, Assignment and both signatures of this
/// daughter; a wholly consistent, certified handoff with another one of them is refused.
#[tokio::test]
async fn a_handoff_of_another_boot_assignment_or_signature_is_refused() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let (good, decision) = (evidence_of(&d), decision_of(&d));
    type Edit = fn(&mut DeliveryEvidence);
    let edits: [Edit; 5] = [
        |e| e.boot.challenge = [0x77; 32],
        |e| e.assignment.challenge = [0x77; 32],
        |e| {
            e.assignment.challenge = [0x77; 32];
            e.parent_signature = key(5).sign(&e.assignment.sha256()).to_bytes();
            e.assignment_signature = key(4).sign(&e.assignment.sha256()).to_bytes();
        },
        |e| e.assignment_signature[0] ^= 1,
        |e| e.parent_signature[0] ^= 1,
    ];
    for (n, edit) in edits.iter().enumerate() {
        let mut evidence = good.clone();
        edit(&mut evidence);
        let body = recertified(&d, &evidence, &decision);
        let (status, body) = post(&s.router, 1, "/v1/sandbox/assign", body).await;
        let expected = if n >= 3 {
            (401, "bad_signature")
        } else {
            (400, "malformed")
        };
        assert_eq!((status, code(&body).as_str()), expected, "{n}");
    }
    let body = recertified(&d, &good, &decision);
    assert_eq!(body, d.handoff);
    let (status, _) = post(&s.router, 1, "/v1/sandbox/assign", body).await;
    assert_eq!(status, 200);
}

/// GOSH Sandbox §3 S3, Security Protocol S2: a time in caller JSON is no chain time. The parent's
/// Decision names a later cutoff than the committed order; the daughter still ends at the
/// order's paid end.
#[tokio::test(start_paused = true)]
async fn a_cutoff_named_by_the_caller_extends_nothing() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 60).await;
    let decision = Decision {
        authority_until: u64::MAX,
        ..decision_of(&d)
    };
    let body = recertified(&d, &evidence_of(&d), &decision);
    let (status, _) = post(&s.router, 1, "/v1/sandbox/assign", body).await;
    assert_eq!(status, 200);
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    let authority = s.lease.admit(ConnectionId(5), &token).unwrap();
    tokio::time::sleep(Duration::from_secs(59)).await;
    assert!(authority.current());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!authority.current());
    tokio::time::timeout(Duration::from_secs(2), s.lease.terminated())
        .await
        .unwrap();
}

/// Evidence of a set size, for the bound of a complete handoff.
struct SizedAttestor(AtomicUsize);

#[async_trait]
impl Attestor for SizedAttestor {
    async fn attest(&self, _: [u8; 64]) -> Result<Vec<u8>, String> {
        Ok(vec![0xab; self.0.load(Ordering::SeqCst)])
    }
}

/// Acceptance "Evidence bundles", Extensions X12.1: a complete handoff of exactly 2,097,152
/// bytes is retained and acknowledged; one more byte, or the same object cut short, is refused
/// and retains nothing.
#[tokio::test]
async fn a_handoff_is_accepted_at_the_exact_evidence_bound_only() {
    const BOUND: usize = 2_097_152;
    let mut s = setup();
    let attestor = Arc::new(SizedAttestor(AtomicUsize::new(1)));
    s.lease = Lease::new(
        boot(),
        profile(),
        artifacts(),
        collateral(),
        attestor.clone(),
        s.chain.clone(),
        s.workload.clone(),
    )
    .unwrap();
    s.router = s.lease.clone().router();
    let assigned = assign(&s).await;
    let mut challenge = [0x50; 32];
    let mut handoff = |size: usize, authority_until: u64| {
        attestor.0.store(size, Ordering::SeqCst);
        challenge[0] += 1;
        let (s, assigned, challenge) = (&s, &assigned, challenge);
        async move {
            let request = session_request(challenge, &LEASE, "delivery");
            let (status, body) = post(&s.router, 1, "/v1/sandbox/attest", request).await;
            assert_eq!(status, 200);
            let d = commit(s, assigned, opening(challenge, &body), 1_000 + 3_600);
            let decision = Decision {
                authority_until,
                ..decision_of(&d)
            };
            let body = recertified(&d, &evidence_of(&d), &decision);
            (d, body)
        }
    };
    // Each evidence byte is two characters; the digits of authority_until give the odd one.
    let base = handoff(1, 2_000).await.1.len();
    let size = 1 + (BOUND - base) / 2;
    let until = if (BOUND - base).is_multiple_of(2) {
        2_000
    } else {
        20_000
    };
    let (over, body) = handoff(size, until * 10).await;
    assert_eq!(body.len(), BOUND + 1);
    let (status, answer) = post(&s.router, 1, "/v1/sandbox/assign", body).await;
    assert_eq!((status, code(&answer).as_str()), (400, "malformed"));
    // Nothing of it is retained: its committed Delivery opens no session.
    live(&s, 5, [0x31; 32]).await;
    assert_eq!(session_of(&s, 5, scope_body(&over.delivery)).await.0, 503);

    let (exact, body) = handoff(size, until).await;
    assert_eq!(body.len(), BOUND);
    let cut = body[..BOUND - 1].to_vec();
    let (status, answer) = post(&s.router, 1, "/v1/sandbox/assign", cut).await;
    assert_eq!((status, code(&answer).as_str()), (400, "malformed"));
    assert_eq!(session_of(&s, 5, scope_body(&exact.delivery)).await.0, 503);
    let (status, answer) = post(&s.router, 1, "/v1/sandbox/assign", body).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    assert_eq!(session_of(&s, 5, scope_body(&exact.delivery)).await.0, 200);
}

/// Interfaces 4.2: an invalid request on either connection leaves the
/// funded order and the original scoped challenge available on the first.
#[tokio::test]
async fn only_the_funded_order_consumes_the_challenge() {
    let s = setup();
    let first = challenged(&s, 1).await;
    let second = challenged(&s, 2).await;
    assert_eq!(first.challenge, second.challenge);
    let mut extra = assign_scope();
    assert_eq!(extra.pop(), Some(b'}'));
    extra.extend_from_slice(br#","extra":0}"#);
    let (status, body) = post(&s.router, 1, "/v1/sandbox/assign", extra).await;
    assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    let other = Assignment {
        lease: [0x19; 64],
        ..first.clone()
    };
    for (connection, request) in [(2, &other), (1, &other)] {
        let (status, body) = submitted(&s, connection, request).await;
        assert_eq!((status, code(&body).as_str()), (400, "malformed"));
        assert_eq!(s.lease.assigned_lease(), None);
    }
    let (status, reply) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
    assert_eq!(status, 200);
    let result: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(
        result,
        serde_json::json!({"challenge":hex(&first.challenge)})
    );
    assert_eq!(submitted(&s, 1, &first).await, (200, b"{}".to_vec()));
    assert_eq!(s.lease.assigned_lease(), Some(LEASE));
}

/// S6: compute H(Scope) from the literal client bytes before interpreting
/// the offer of the live connection. Only the original challenge is usable.
#[tokio::test]
async fn the_access_offer_names_the_exact_scope_and_only_one_live_challenge() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let path = "/v1/sandbox/session";
    let lease = hex(&LEASE);
    let digest = hex(&d.delivery.sha256());
    let scope = format!(r#"{{"delivery_sha256":"{digest}","lease":"{lease}"}}"#).into_bytes();
    let first = open(&s, &d, 5, [0x31; 32]).await;
    let challenge = first["access"]["challenge"].as_str().unwrap();
    assert_eq!(unhex(challenge).len(), 32);
    let expected = serde_json::json!({
        "domain":"gosh-sandbox/access",
        "challenge":challenge,
        "lease":lease,
        "network":hex(&NETWORK),
        "request_sha256":hex(&sandbox_records::crypto::sha256(&scope)),
        "tls_spki_sha256":hex(&boot().tls_spki_sha256),
    });
    assert_eq!(first["access"], expected);
    let (status, reply) = post(&s.router, 5, path, scope.clone()).await;
    assert_eq!((status, code(&reply).as_str()), (503, "not_ready"));
    let (status, reply) = post(&s.router, 6, path, scope.clone()).await;
    assert_eq!((status, code(&reply).as_str()), (503, "not_ready"));
    let mut extra = scope.clone();
    extra.pop();
    extra.extend_from_slice(br#","more":true}"#);
    for (index, body) in [
        Scope {
            lease: [0x77; 64],
            delivery_sha256: d.delivery.sha256(),
        }
        .to_canonical(),
        Scope {
            lease: LEASE,
            delivery_sha256: [0x77; 32],
        }
        .to_canonical(),
        extra,
    ]
    .into_iter()
    .enumerate()
    {
        let (status, reply) = post(&s.router, 5, path, body).await;
        let expected = if index == 2 {
            (400, "malformed")
        } else {
            (404, "not_found")
        };
        assert_eq!((status, code(&reply).as_str()), expected);
    }
    token_of(&s, &first, &d, 5).await;
}
