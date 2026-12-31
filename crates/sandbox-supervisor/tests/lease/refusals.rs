//! What a daughter refuses on its private routes: after the start of its stop, from the seller's
//! side in place of the customer, and with another member set than the canon writes.

use super::*;

/// GOSH Sandbox S3, Security Protocol S3, test canon EP-07: a chain outage adds no age limit. With
/// every chain read failing the workload runs and is admitted up to the paid end, and stops there.
#[tokio::test(start_paused = true)]
async fn a_chain_outage_ends_nothing_before_the_paid_end() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    {
        let mut facts = s.chain.0.lock().unwrap();
        (facts.pending, facts.committed) = (None, None);
    }
    tokio::time::advance(Duration::from_secs(3_599)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let admitted = s.lease.admit(ConnectionId(5), &token).unwrap();
    assert!(admitted.current());
    assert!(s.lease.stopping().now_or_never().is_none());
    assert!(s.workload.running.load(Ordering::SeqCst));
    tokio::time::advance(Duration::from_secs(1)).await;
    s.lease.terminated().await;
    assert!(!admitted.current());
    assert!(!s.workload.running.load(Ordering::SeqCst));
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    None,
    Closed,
    Cutoff,
}

/// Starts the stop of `end` and holds its workload teardown until the returned sender is dropped.
async fn stop_held(s: &Setup, end: End) -> Option<mpsc::Sender<()>> {
    let (release, gate) = mpsc::channel();
    // The double holds the stop with the number 1.
    s.workload.stopped.store(1, Ordering::SeqCst);
    *s.workload.retry_gate.lock().unwrap() = Some(gate);
    let lease = s.lease.clone();
    match end {
        End::None => return None,
        End::Closed => drop(tokio::spawn(async move { lease.closed().await })),
        End::Cutoff => lease.observe(1_000 + 60, 1_000 + 60),
    }
    s.workload.retry_entered.notified().await;
    assert!(s.lease.stopping().now_or_never().is_some());
    assert!(s.lease.terminated().now_or_never().is_none());
    assert!(s.workload.running.load(Ordering::SeqCst));
    Some(release)
}

fn start_of(d: &Delivered, challenge: [u8; 32]) -> Vec<u8> {
    let start = RekeyStart {
        network: NETWORK,
        lease: LEASE,
        previous_binding_sha256: d.delivery.sha256(),
        challenge,
    };
    start_body(&start, key(5).sign(&start.sha256()).to_bytes(), "")
}

/// Security Protocol S6 "Disable public attestation/session/assignment", test canon FR-06: once a
/// verified CLOSED or a reached cutoff started the stop, `/assign` answers every correct body with
/// 503 while the workload still ends, gives no challenge and installs no key.
#[tokio::test]
async fn a_stopping_daughter_answers_no_assignment_route() {
    for end in [End::None, End::Closed, End::Cutoff] {
        let s = setup();
        let keys = key_source(&s.lease, [0x15; 32]);
        let assigned = assign(&s).await;
        let d = deliver(&s, &assigned, 1_000 + 3_600).await;
        open(&s, &d, 5, [0x31; 32]).await;
        let previous = d.delivery.sha256();
        let (_, challenge) = start_challenge(&s, &d, 5, previous).await;
        let start = start_of(&d, challenge.unwrap());
        let held = stop_held(&s, end).await;
        let refused = |answer: (u16, Vec<u8>)| {
            assert_eq!((answer.0, code(&answer.1).as_str()), (503, "not_ready"));
        };
        if end != End::None {
            let signed = submit(&assigned.assignment, &key(5), &key(4));
            for body in [assign_scope(), signed, d.handoff.clone()] {
                refused(post(&s.router, 1, "/v1/sandbox/assign", body).await);
            }
            assert_eq!(start_challenge(&s, &d, 5, previous).await, (503, None));
            refused(post(&s.router, 5, "/v1/sandbox/assign", start).await);
            assert_eq!(keys.load(Ordering::SeqCst), 0);
        } else {
            let (status, _) = post(&s.router, 5, "/v1/sandbox/assign", start).await;
            assert_eq!((status, keys.load(Ordering::SeqCst)), (200, 1));
        }
        drop(held);
    }
}

/// Test canon FR-06: the authorization of a successor begun before the stop signs nothing after it.
#[tokio::test]
async fn a_successor_begun_before_the_stop_is_not_authorized_after_it() {
    for end in [End::None, End::Closed, End::Cutoff] {
        let s = setup();
        key_source(&s.lease, [0x15; 32]);
        let assigned = assign(&s).await;
        let d = deliver(&s, &assigned, 1_000 + 3_600).await;
        open(&s, &d, 5, [0x31; 32]).await;
        let previous = d.delivery.sha256();
        let (_, challenge) = start_challenge(&s, &d, 5, previous).await;
        let start = start_of(&d, challenge.unwrap());
        let (status, _) = post(&s.router, 5, "/v1/sandbox/assign", start).await;
        assert_eq!(status, 200);
        let (boot, session) = candidate(&s, 9, ([0x71; 32], [0x72; 32])).await;
        let good = authorization(&d, previous, 1, &boot, &session);
        let held = stop_held(&s, end).await;
        let body = rekey_body(&good, &key(5));
        let (status, reply) = post(&s.router, 9, "/v1/sandbox/assign", body).await;
        if end == End::None {
            assert_eq!(status, 200);
            assert!(String::from_utf8_lossy(&reply).contains("signature"));
        } else {
            assert_eq!((status, code(&reply).as_str()), (503, "not_ready"));
        }
        drop(held);
    }
}

/// Test canon SEC-12 "seller/parent forged customer close/access": the parent key, the assignment
/// key and the seller's wallet key are no customer. Each correct Access under them is refused
/// without a token or the capsule, and the customer's own still opens.
#[tokio::test]
async fn no_key_of_the_seller_opens_the_customers_access() {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    let assigned = assign(&s).await;
    let prepare = session_request([0x28; 32], &LEASE, "prepare");
    let (status, _) = post(&s.router, 1, "/v1/sandbox/attest", prepare).await;
    assert_eq!(status, 200);
    s.chain.0.lock().unwrap().buyer_init = Some(Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 3,
    });
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
    let scope = Scope {
        lease: LEASE,
        delivery_sha256: d.delivery.sha256(),
    };
    let submitted = async |signer: u8| {
        let body = access_submit(&scope, &access, &key(signer));
        post(&s.router, 5, "/v1/sandbox/session", body).await
    };
    for signer in [5, 4, 9] {
        let (status, body) = submitted(signer).await;
        assert_eq!((status, code(&body).as_str()), (401, "bad_signature"));
        let text = String::from_utf8(body).unwrap();
        assert!(!text.contains("access_token") && !text.contains("recovery_capsule"));
    }
    let (status, body) = submitted(2).await;
    assert_eq!(status, 200);
    let text = String::from_utf8(body).unwrap();
    assert!(text.contains("access_token") && text.contains("recovery_capsule"));
}

/// Extensions X12.2: the evidence handoff is exactly `{certificate,decision,delivery,evidence}`.
/// Without one of the four members, with one more or with a doubled one it retains nothing.
#[tokio::test]
async fn the_evidence_handoff_has_exactly_its_four_members() {
    let s = setup();
    let assigned = assign(&s).await;
    let challenge = [0x25; 32];
    let request = session_request(challenge, &LEASE, "delivery");
    let (_, body) = post(&s.router, 1, "/v1/sandbox/attest", request).await;
    let session = opening::<Session>(challenge, &body);
    let d = commit(&s, &assigned, session, 1_000 + 3_600);
    live(&s, 5, [0x31; 32]).await;
    let v: Value = serde_json::from_slice(&d.handoff).unwrap();
    let names = ["certificate", "decision", "delivery", "evidence"];
    let member = |name: &str| format!("\"{name}\":{}", v[name]);
    let written = |members: &[String]| format!("{{{}}}", members.join(",")).into_bytes();
    let four = names.map(member);
    assert_eq!(written(&four), d.handoff);
    let mut bodies = vec![(written(&[&four[..], &["\"zz\":1".into()]].concat()), 400)];
    for n in 0..4 {
        let mut other = four.to_vec();
        other.insert(n, four[n].clone());
        bodies.push((written(&other), 400));
        other.drain(n..n + 2);
        // The first member names the variant of the body.
        bodies.push((written(&other), if n == 0 { 404 } else { 400 }));
    }
    for (n, (body, expected)) in bodies.into_iter().enumerate() {
        let (status, _) = post(&s.router, 1, "/v1/sandbox/assign", body).await;
        assert_eq!(status, expected, "body {n}");
        let (status, _) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
        assert_eq!(status, 503, "body {n}");
    }
    let (status, _) = post(&s.router, 1, "/v1/sandbox/assign", d.handoff.clone()).await;
    assert_eq!(status, 200);
    let (status, _) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 200);
}

/// GOSH Sandbox §5 "no key or task survives lease authority": the stop leaves no reference to the
/// started buyer, which alone holds the key material of its deals.
#[tokio::test]
async fn the_stop_drops_the_running_test_buyer() {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    let assigned = assign(&s).await;
    let prepare = session_request([0x28; 32], &LEASE, "prepare");
    let (status, _) = post(&s.router, 1, "/v1/sandbox/attest", prepare).await;
    assert_eq!(status, 200);
    let release = Arc::new(Notify::new());
    release.notify_one();
    {
        let mut facts = s.chain.0.lock().unwrap();
        facts.buyer_init = Some(Checkpoint {
            block_id: [0xb1; 32],
            transaction_id: [0xc1; 32],
            event_index: 3,
        });
        facts.real_start = Some(release);
    }
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    open(&s, &d, 5, [0x31; 32]).await;
    let running = loop {
        if let Some(running) = s.lease.test_buyer() {
            break running;
        }
        tokio::task::yield_now().await;
    };
    let buyer = Arc::downgrade(&running.buyer);
    drop(running);
    assert!(buyer.upgrade().is_some());
    s.lease.closed().await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(buyer.upgrade().is_none());
    let (native, _, _disk) = s.chain.0.lock().unwrap().real.take().unwrap();
    assert!(native.sent.lock().unwrap().is_empty());
}

/// Security Protocol S1: the customer's side gets no private key of another party. No answer of
/// the daughter to a customer's connection, on success, refusal or after the stop, holds the
/// accounting key, the TLS key or a key of the seller's side, plain or in hex.
#[tokio::test]
async fn no_answer_to_the_customer_holds_a_private_key_of_another_party() {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    let assigned = assign(&s).await;
    let prepare = session_request([0x28; 32], &LEASE, "prepare");
    let (status, _) = post(&s.router, 1, "/v1/sandbox/attest", prepare).await;
    assert_eq!(status, 200);
    s.chain.0.lock().unwrap().buyer_init = Some(Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 3,
    });
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let scope = Scope {
        lease: LEASE,
        delivery_sha256: d.delivery.sha256(),
    };
    let attest = |challenge| session_request(challenge, &LEASE, "live");
    let ask = async |route: &str, body: Vec<u8>| {
        post(&s.router, 5, &format!("/v1/sandbox/{route}"), body).await
    };
    let mut answers = vec![
        ask("session", scope_body(&d.delivery)).await,
        ask("attest", b"{}".to_vec()).await,
        ask("attest", attest([0x31; 32])).await,
    ];
    let first = ask("session", scope_body(&d.delivery)).await;
    let v: Value = serde_json::from_slice(&first.1).unwrap();
    let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
    answers.push(first);
    for opening in ["delivery", "live"] {
        let read = read(&s, &d, 5, opening, 0).await;
        assert_eq!(read.0, 200);
        answers.push(read);
    }
    for signer in [9, 2] {
        answers.push(ask("session", access_submit(&scope, &access, &key(signer))).await);
    }
    assert!(String::from_utf8_lossy(&answers.last().unwrap().1).contains("recovery_capsule"));
    s.lease.closed().await;
    answers.push(ask("attest", attest([0x32; 32])).await);
    let statuses: Vec<_> = answers.iter().map(|(status, _)| *status).collect();
    assert_eq!(
        statuses.iter().filter(|s| **s == 200).count(),
        5,
        "{statuses:?}"
    );

    let accounting = d.delivery.manifest.accounting_pubkey;
    // The private scalar of the PKCS #8 key of this test's P-256 certificate.
    let tls = &tls_key().0[36..68];
    let foreign = [4, 5, 9].map(|seed| key(seed).to_bytes());
    let private = |w: &[u8]| {
        w == tls
            || foreign.iter().any(|key| w == key)
            || SigningKey::from_bytes(w.try_into().unwrap())
                .verifying_key()
                .to_bytes()
                == accounting
    };
    for (status, body) in &answers {
        assert!(!body.windows(32).any(private), "{status}");
        for text in body.split(|b| !b.is_ascii_hexdigit()) {
            if text.len() % 2 == 0 {
                let value = unhex(std::str::from_utf8(text).unwrap());
                assert!(!value.windows(32).any(private), "{status}");
            }
        }
    }
}
