//! T §6.2 and §10.13 (T09): the exact bounds of a handoff: its evidence, its marks, B's own release at the
//! commit and what A waits for.
use super::*;

/// A fresh B and an A with its state, whose handoffs go to B.
async fn both() -> (Instance, Instance, SigningKey) {
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let b = instance(&Disk::new(), &TestChip::new(2), true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let a = old_instance(&Disk::new(), &owner, b.port).await;
    (a, b, owner)
}

/// Step 3: evidence of A over another nonce is not A's evidence for this handoff, although it names B's nonce
/// and everything else in the message is valid. The same message over B's nonce moves the keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_the_new_instance_takes_no_evidence_over_another_nonce() {
    let (a, b, _) = both().await;
    let (sign, b_sign, nonce) = (a.stand.sign(), b.stand.sign(), [0x41; 32]);
    let kem = b.stand.status().await["key_manifest"]["kem"].clone();
    let kem = decode32(kem.as_str().unwrap());
    let mut previous = None;
    for foreign in [true, false] {
        let peer = start(&a.stand, &b.stand, nonce).await;
        let over = if foreign { [0x42; 32] } else { peer };
        let mut evidence = a.stand.miner().attest_nonce(over).await.unwrap();
        assert_eq!(evidence["nonce"], hex::encode(over));
        evidence["nonce"] = json!(hex::encode(peer));
        let moved = keys(&a.stand, &a.miner_seed(), 5);
        let aad = [nonce, peer].concat();
        let (enc, ct) = crypto::seal_to(&kem, b"tee-miner/v1/handoff", &aad, &moved).unwrap();
        let body = json!({"evidence":evidence,"collateral":BASE64.encode(collateral()),
            "measurements":BASE64.encode(measurements()),"enc":hex::encode(enc),
            "ct":BASE64.encode(ct)});
        let path = "/v1/import/finish";
        // Case 150: the consumed challenge from the previous exchange cannot
        // consume the live one. Nonces here are opaque, not sequence numbers.
        if let Some(old) = previous.take() {
            let stale = b.stand.call("operator", Method::POST, path, old).await;
            refused(stale, 409, "stale_nonce");
            assert_eq!(b.stand.sign(), b_sign);
        }
        let answer = b
            .stand
            .call("operator", Method::POST, path, json_body(body.clone()));
        if foreign {
            let wrong = answer.await;
            assert_eq!(wrong.0, 403, "challenge or evidence was mishandled");
            refused(wrong, 403, "peer_rejected");
            previous = Some(json_body(body));
            assert_eq!(b.stand.sign(), b_sign);
        } else {
            let replay = b
                .stand
                .call("operator", Method::POST, path, json_body(body.clone()));
            assert_eq!(answer.await, (200, json_body(json!({}))));
            refused(replay.await, 409, "stale_nonce");
            assert_eq!(b.stand.sign(), sign);
        }
    }
}

/// §10.13: the compiled policy serves a transfer mark up to its own `policy_critical_at`. At that mark both
/// sides take part; one above it A refuses the handoff and B the start of an import.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t10_13_a_transfer_mark_up_to_the_compiled_policy_permits_a_handoff() {
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    for (mark, permitted) in [(POLICY_CRITICAL_AT, true), (POLICY_CRITICAL_AT + 1, false)] {
        let b = instance(&Disk::new(), &TestChip::new(2), true, &["seller"], 0).await;
        admit(&b.stand, mark, &measurements()).await;
        let a = instance(&Disk::new(), &TestChip::new(1), true, &["seller"], b.port).await;
        admit(&a.stand, mark, &measurements()).await;
        assert_eq!(a.stand.bind(&owner).await.0, 200);
        let (sign, b_sign) = (a.stand.sign(), b.stand.sign());
        let body = start_body(&"41".repeat(32), sign);
        let started = b
            .stand
            .call("operator", Method::POST, "/v1/import/start", body);
        let started = started.await;
        let answer = handoff(&a.stand, &owner, 1, plaintext(b_sign, &measurements())).await;
        if permitted {
            assert_eq!(started.0, 200);
            assert_eq!(answer, (200, json_body(json!({"seq":1}))));
            assert_eq!(b.stand.sign(), sign);
        } else {
            refused(started, 403, "peer_rejected");
            refused(answer, 403, "peer_rejected");
            assert_eq!(b.stand.sign(), b_sign);
            assert!(!frozen(&a.stand));
        }
    }
}

/// Step 4: when the keys arrive B appraises its own release and A's again. A cutoff of either one that B
/// read after `import/start` refuses them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_release_that_retires_before_the_finish_takes_no_keys() {
    // B's release has the same image and an ID of its own: a view keeps a cutoff by the ID.
    const OWN: [u8; 32] = [0x0b; 32];
    let mut text: Value = serde_json::from_slice(&measurements()).unwrap();
    for row in text["uki"].as_array_mut().unwrap() {
        row["release_id"] = json!(hex::encode(OWN));
    }
    let own = json_body(text);
    for (own_ends, peer_ends) in [(true, false), (false, true), (false, false)] {
        let (a, b, _) = both().await;
        let (sign, b_sign, nonce) = (a.stand.sign(), b.stand.sign(), [0x41; 32]);
        let releases = |own_ends: bool, peer_ends: bool| {
            let peer = measurements();
            let releases = [(OWN, &own, own_ends), (RELEASE, &peer, peer_ends)];
            let releases = releases.map(|(id, text, ends)| {
                json!({"release_id":hex::encode(id),
                    "measurements_sha256":hex::encode(Sha256::digest(text)),
                    "retire_at":ends.then(|| now() - 1)})
            });
            let body = json!({"releases":releases,"critical_at":5,"transfer_critical_at":5});
            view(&b.stand, body, now(), now() + 3600, SELECTION)
        };
        assert_eq!(releases(false, false).await.0, 200);
        let mut body: Value =
            serde_json::from_slice(&start_body(&hex::encode(nonce), sign)).unwrap();
        body["measurements"] = json!(BASE64.encode(&own));
        let path = "/v1/import/start";
        let started = b
            .stand
            .call("operator", Method::POST, path, json_body(body));
        let (status, started) = started.await;
        assert_eq!(status, 200);
        let started: Value = serde_json::from_slice(&started).unwrap();
        let peer = decode32(started["nonce"].as_str().unwrap());
        assert_eq!(releases(own_ends, peer_ends).await.0, 200);
        let moved = keys(&a.stand, &a.miner_seed(), 5);
        let request = [nonce, peer].concat();
        let answer = finish(&a.stand, &b.stand, peer, &request, moved).await;
        if own_ends || peer_ends {
            refused(answer, 403, "peer_rejected");
            assert_eq!(b.stand.sign(), b_sign);
        } else {
            assert_eq!(answer.0, 200);
            assert_eq!(b.stand.sign(), sign);
        }
    }
}

/// Step 1: A waits for the receipts that its seller programs still have to delete. A completed probe receipt,
/// which none of them can delete, does not hold the handoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_kept_probe_receipt_does_not_hold_the_handoff() {
    let (a, b, owner) = both().await;
    let (sign, b_sign) = (a.stand.sign(), b.stand.sign());
    let miner = a.stand.miner();
    let envelope = miner
        .keys
        .envelope(b"tee-miner/v1/receipt", &json!({"v":1}));
    let record = Record {
        tool: None,
        result: watch::channel(Some(envelope.unwrap())).1,
        bytes: 0,
        protected: None,
        context: [0; 32],
        end: watch::channel(false).0,
        answered: false,
    };
    miner
        .records
        .lock()
        .unwrap()
        .entries
        .insert("11".repeat(16), record);
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    let answer = tokio::time::timeout(Duration::from_secs(10), answer).await;
    assert_eq!(answer.unwrap(), (200, json_body(json!({"seq":2}))));
    assert_eq!(b.stand.sign(), sign);
}

/// Technical section 6.2. A pending probe still needs a signature.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_pending_probe_blocks_export_until_it_has_a_signature() {
    let (a, b, owner) = both().await;
    let (sign, b_sign) = (a.stand.sign(), b.stand.sign());
    let miner = a.stand.miner();
    let envelope = miner
        .keys
        .envelope(b"tee-miner/v1/receipt", &json!({"v":1}));
    let (publish, result) = watch::channel(None);
    let record = Record {
        tool: None,
        result,
        bytes: 0,
        protected: None,
        context: [0; 32],
        end: watch::channel(false).0,
        answered: false,
    };
    miner
        .records
        .lock()
        .unwrap()
        .entries
        .insert("11".repeat(16), record);
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    tokio::pin!(answer);
    tokio::select! {
        biased;
        early = &mut answer => panic!("export before the probe signature: {}", early.0),
        () = async {
            while !frozen(&a.stand) {
                tokio::task::yield_now().await;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        } => {}
    }
    assert_eq!(b.stand.sign(), b_sign, "probe debt");
    publish.send_replace(Some(envelope.unwrap()));
    let answer = tokio::time::timeout(Duration::from_secs(10), answer).await;
    assert_eq!(answer.unwrap(), (200, json_body(json!({"seq":2}))));
    assert_eq!(b.stand.sign(), sign);
}
