//! What a copy, a caller or a public answer of a daughter can take from it
//! (GOSH Sandbox §4, §5; Extensions X1, X4, X12.2).

use super::*;

/// GOSH Sandbox §4 "No shared customer plaintext or live-state clone": a second daughter started
/// from the same Boot inputs takes neither the Assignment nor the customer of the first.
#[tokio::test]
async fn a_copy_of_a_daughter_gets_no_assignment_and_no_customer_state() {
    let s = setup();
    let copy = {
        let workload = Arc::new(TestWorkload::default());
        let lease = Lease::new(
            boot(),
            profile(),
            artifacts(),
            collateral(),
            Arc::new(EchoAttestor),
            s.chain.clone(),
            workload.clone(),
        )
        .unwrap();
        Setup {
            router: lease.clone().router(),
            lease,
            chain: s.chain.clone(),
            workload,
        }
    };
    post(
        &copy.router,
        1,
        "/v1/sandbox/attest",
        boot_request([0x23; 32]),
    )
    .await;
    let assigned = assign(&s).await;
    // The first daughter's signed Assignment names a challenge the copy never gave.
    let replay = submit(&assigned.assignment, &key(5), &key(4));
    let (status, body) = post(&copy.router, 1, "/v1/sandbox/assign", replay).await;
    assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    // The order is no longer pending, so the copy is assigned nothing any more.
    s.chain.0.lock().unwrap().pending = None;
    for (path, body) in [
        ("assign", assign_scope()),
        ("assign", d.handoff.clone()),
        ("attest", session_request([0x33; 32], &LEASE, "live")),
        ("session", scope_body(&d.delivery)),
    ] {
        let path = format!("/v1/sandbox/{path}");
        let (status, body) = post(&copy.router, 5, &path, body).await;
        assert!(status >= 400, "{path} {}", String::from_utf8_lossy(&body));
    }
    assert!(copy.lease.admit(ConnectionId(5), &token).is_none());
    assert_eq!(copy.lease.assigned_lease(), None);
    assert_eq!(copy.workload.started.load(Ordering::SeqCst), 0);
    // The first one still serves its customer.
    assert!(s.lease.admit(ConnectionId(5), &token).is_some());
    assert_eq!(s.workload.started.load(Ordering::SeqCst), 1);
}

/// Extensions X1 "do not silently elevate a caller-provided value": a phase, balance or time that
/// the caller adds to its request is refused, whatever the chain says.
#[tokio::test]
async fn a_phase_balance_or_time_of_the_caller_is_refused() {
    let s = setup();
    post(&s.router, 1, "/v1/sandbox/attest", boot_request([0x22; 32])).await;
    let pending = s.chain.0.lock().unwrap().pending.clone();
    let extended = |member: &str| {
        let mut v: Value = serde_json::from_slice(&assign_scope()).unwrap();
        v[member] = Value::from("4000");
        serde_json::to_vec(&v).unwrap()
    };
    for funded in [false, true] {
        s.chain.0.lock().unwrap().pending = pending.clone().filter(|_| funded);
        for member in ["balance", "chain_time_s", "phase", "zz_ends_at"] {
            let request = extended(member);
            let (status, body) = post(&s.router, 1, "/v1/sandbox/assign", request).await;
            assert_eq!((status, code(&body).as_str()), (400, "malformed"));
        }
        let (status, _) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
        assert_eq!(status, if funded { 200 } else { 503 });
    }
}

/// Extensions R7 "Already delivered daughter work remains governed by its own order": when nothing
/// is known of the module's contract any more, the served customer works to the order's paid end.
#[tokio::test(start_paused = true)]
async fn a_delivered_daughter_outlives_its_modules_contract() {
    let module = module_boot();
    let s = setup_with(module.clone(), profile());
    s.chain.0.lock().unwrap().module = Some(module_lineage());
    let (_, body) = post(&s.router, 1, "/v1/sandbox/attest", boot_request([0x22; 32])).await;
    let boot = opening([0x22; 32], &body);
    let (_, body) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    let a = Assignment {
        allocation: module.placement.sha256(),
        boot_sha256: module.sha256(),
        ..assignment(unhex(v["challenge"].as_str().unwrap()).try_into().unwrap())
    };
    let body = submit(&a, &key(5), &key(4));
    assert_eq!(post(&s.router, 1, "/v1/sandbox/assign", body).await.0, 200);
    let assigned = Assigned {
        boot,
        parent_signature: key(5).sign(&a.sha256()).to_bytes(),
        assignment_signature: key(4).sign(&a.sha256()).to_bytes(),
        assignment: a,
    };
    let d = deliver(&s, &assigned, 1_000 + 60).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    s.chain.0.lock().unwrap().module = None;
    let authority = s.lease.admit(ConnectionId(5), &token).unwrap();
    tokio::time::sleep(Duration::from_secs(59)).await;
    assert!(authority.current());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!authority.current());
}

/// Extensions X12.2 "No private material in this upload", GOSH Sandbox §5: the wallet seed and
/// the access token of an inference lease are in no public answer, evidence object or refusal;
/// the answer to the signed Access alone carries the token.
#[tokio::test]
async fn no_public_answer_carries_the_seed_or_the_token() {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    let assigned = assign(&s).await;
    let answers = std::cell::RefCell::new(Vec::new());
    let ask = async |connection, path: &str, body| {
        let path = format!("/v1/sandbox/{path}");
        let (status, body) = post(&s.router, connection, &path, body).await;
        answers.borrow_mut().push(body.clone());
        (status, body)
    };
    ask(1, "attest", session_request([0x28; 32], &LEASE, "prepare")).await;
    s.chain.0.lock().unwrap().buyer_init = Some(Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 3,
    });
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    ask(1, "assign", d.handoff.clone()).await;
    let (status, body) = {
        ask(5, "attest", session_request([0x31; 32], &LEASE, "live")).await;
        ask(5, "session", scope_body(&d.delivery)).await
    };
    assert_eq!(status, 200);
    let v: Value = serde_json::from_slice(&body).unwrap();
    let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
    let scope = Scope::from_canonical(&scope_body(&d.delivery)).unwrap();
    let wrong = access_submit(&scope, &access, &key(3));
    assert_eq!(ask(5, "session", wrong).await.0, 401);
    let signed = access_submit(&scope, &access, &key(2));
    let (_, private) = post(&s.router, 5, "/v1/sandbox/session", signed).await;
    let (token, capsule) = session::token(&private, true).unwrap();
    let capsule = capsule.unwrap();
    let seed = sandbox_client::capsule::open(&RECOVERY_SECRET, &NETWORK, &LEASE, &capsule).unwrap();
    // After the secrets exist: every public read again, and the uploaded evidence.
    for opening in ["delivery", "live"] {
        let (status, body) = read(&s, &d, 5, opening, 0).await;
        assert_eq!(status, 200);
        answers.borrow_mut().push(body);
    }
    ask(5, "attest", session_request([0x32; 32], &LEASE, "live")).await;
    ask(5, "session", scope_body(&d.delivery)).await;
    answers.borrow_mut().push(d.handoff.clone());
    let answers = answers.into_inner();
    let holds = |body: &[u8], secret: &[u8]| {
        let text = String::from_utf8_lossy(body).to_lowercase();
        body.windows(secret.len()).any(|w| w == secret) || text.contains(&hex(secret))
    };
    assert!(holds(&private, &token[..]));
    assert!(!holds(&private, &seed[..]), "only inside its capsule");
    assert_eq!(answers.len(), 10);
    for body in &answers {
        assert!(!body.is_empty());
        for secret in [&seed[..], &token[..]] {
            assert!(!holds(body, secret), "{}", String::from_utf8_lossy(body));
        }
    }
}
