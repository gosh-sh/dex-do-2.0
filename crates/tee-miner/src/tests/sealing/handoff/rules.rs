//! Single rules of technical sections 6.2, 9.4, 10.13 and 17 for a handoff, at their exact bounds.
use super::*;
use std::time::Instant;

/// Another release than `RELEASE`, for the end that runs an image of its own.
const OWN: [u8; 32] = [0xcd; 32];

fn measurements_of(release: [u8; 32]) -> Vec<u8> {
    let uki = synthetic_snp::policy(release).snp.uki;
    json_body(json!({"os_images":[],"uki":uki}))
}

/// An entry of §10.13 for `release`, retired one second ago or not.
fn entry(release: [u8; 32], retired: bool) -> Value {
    json!({"release_id":hex::encode(release),
        "measurements_sha256":hex::encode(Sha256::digest(measurements_of(release))),
        "retire_at":retired.then(|| now() - 1)})
}

/// A new view of `stand` with exactly `releases`.
async fn admit_releases(stand: &Stand, releases: &[Value]) {
    let body = json!({"releases":releases,"critical_at":5,"transfer_critical_at":5});
    let answer = view(stand, body, now(), now() + 3600, SELECTION).await;
    assert_eq!(answer.0, 200);
}

/// An A that runs `OWN` and a B that runs `RELEASE`, each admitting both.
async fn two_releases(owner: &SigningKey, disk: &Disk, peer: &Disk) -> (Instance, Instance) {
    let both = [entry(OWN, false), entry(RELEASE, false)];
    let b = instance(peer, &TestChip::new(2), true, &["seller"], 0).await;
    admit_releases(&b.stand, &both).await;
    let a = old_instance(disk, owner, b.port).await;
    admit_releases(&a.stand, &both).await;
    let mut opening = local_opening(&measurements_of(OWN));
    opening["local_release"] = json!(hex::encode(OWN));
    let body = json_body(opening);
    let put = a
        .stand
        .call("seller", Method::PUT, "/v1/tool/admitted", body);
    assert_eq!(put.await.0, 200);
    (a, b)
}

/// T §6.2 step 3, §10.13: A itself refuses a peer whose release only B admits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_the_old_instance_refuses_a_peer_release_missing_from_its_own_view() {
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let b_disk = Disk::new();
    let (a, b) = two_releases(&owner, &a_disk, &b_disk).await;
    let before = b_disk.bytes();
    let (b_sign, slots) = (b.stand.sign(), a_disk.seqs());
    admit_releases(&a.stand, &[entry(OWN, false)]).await;
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    refused(answer.await, 403, "peer_rejected");
    assert!(!frozen(&a.stand));
    assert_eq!(a_disk.seqs(), slots);
    assert_eq!(b.stand.sign(), b_sign);
    assert!(b_disk.bytes() == before);
    assert_eq!(a.stand.state().await, (200, b"own state".to_vec()));
    // The same A gives its keys once its view has the peer's release again.
    admit_releases(&a.stand, &[entry(OWN, false), entry(RELEASE, false)]).await;
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    assert_eq!(answer.await.0, 200);
    assert_eq!(b.stand.sign(), a.stand.sign());
}

/// T §6.2 step 3, M K3: after the drain A checks its own release and the peer's again; either one
/// retired during the drain ends the handoff, and so does a transfer mark that the policy raised
/// meanwhile above the mark of A's key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_release_of_either_end_retired_during_the_drain_ends_the_handoff() {
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    for (own, peer, transfer) in [
        (true, false, 5),
        (false, true, 5),
        (false, false, 6),
        (false, false, 5),
    ] {
        let a_disk = Disk::new();
        let (a, b) = two_releases(&owner, &a_disk, &Disk::new()).await;
        let (b_sign, slots) = (b.stand.sign(), a_disk.seqs());
        let request_id = "11".repeat(16);
        let record = Record {
            tool: Some("seller".to_owned()),
            result: watch::channel(None).1,
            bytes: 0,
            protected: None,
            context: [0; 32],
            end: watch::channel(false).0,
            answered: false,
        };
        let miner = a.stand.miner();
        let insert = |record| {
            let mut records = miner.records.lock().unwrap();
            records.entries.insert(request_id.clone(), record);
        };
        insert(record);
        let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
        tokio::pin!(answer);
        while !frozen(&a.stand) {
            assert!(futures_util::poll!(&mut answer).is_pending());
            tokio::task::yield_now().await;
        }
        let releases = [entry(OWN, own), entry(RELEASE, peer)];
        let body = json!({"releases":releases,"critical_at":5,"transfer_critical_at":transfer});
        let answer_view = view(&a.stand, body, now(), now() + 3600, SELECTION).await;
        assert_eq!(answer_view.0, 200);
        let receipt = format!("/v1/receipts/{request_id}");
        let deleted = a.stand.call("seller", Method::DELETE, &receipt, vec![]);
        assert_eq!(deleted.await.0, 200);
        let answer = answer.await;
        if own || peer || transfer > 5 {
            refused(answer, 403, "peer_rejected");
            assert!(!frozen(&a.stand));
            assert_eq!(a_disk.seqs(), slots);
            assert_eq!(b.stand.sign(), b_sign);
        } else {
            assert_eq!(answer.0, 200);
            assert_eq!(b.stand.sign(), a.stand.sign());
        }
    }
}

/// T §6.2 step 3: a key whose mark is above the transfer mark moves; B takes only a key of its own
/// destruction mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_key_mark_above_the_transfer_mark_moves_and_one_above_the_destruction_mark_does_not()
{
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let b = instance(&Disk::new(), &TestChip::new(2), true, &["seller"], 0).await;
    admit_view(&b.stand, 5, 5, None, &measurements()).await;
    let a_disk = Disk::new();
    let sign = old_instance(&a_disk, &owner, b.port).await.stand.sign();
    let (chip, tools) = (TestChip::new(1), ["seller", "beta"]);
    let a = instance(&a_disk, &chip, true, &tools, b.port).await;
    admit_view(&a.stand, 4, 4, None, &measurements()).await;
    assert_eq!(a.stand.sign(), sign);
    assert_eq!(a.stand.miner().sign_mark, 5);

    let (b_sign, nonce) = (b.stand.sign(), [0x41; 32]);
    let peer = start(&a.stand, &b.stand, nonce).await;
    let above = keys(&a.stand, &a.miner_seed(), 6);
    let answer = finish(&a.stand, &b.stand, peer, &[nonce, peer].concat(), above).await;
    refused(answer, 403, "peer_rejected");
    assert_eq!(b.stand.sign(), b_sign);

    let low = instance(&Disk::new(), &TestChip::new(3), true, &["seller"], 0).await;
    admit_view(&low.stand, 4, 5, None, &measurements()).await;
    let peer = start(&a.stand, &low.stand, nonce).await;
    let same = keys(&a.stand, &a.miner_seed(), 5);
    let answer = finish(&a.stand, &low.stand, peer, &[nonce, peer].concat(), same).await;
    refused(answer, 403, "peer_rejected");

    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    assert_eq!(answer.await.0, 200);
    assert_eq!(b.stand.sign(), sign);
}

/// T §17: `import/start` and `import/finish` take a body of 2 MiB, and one more byte is too large.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t17_an_import_takes_bodies_of_2_mib() {
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let b = instance(&Disk::new(), &TestChip::new(2), true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let a = old_instance(&Disk::new(), &owner, 0).await;
    let (b_sign, nonce) = (b.stand.sign(), [0x41; 32]);
    let keys = || keys(&a.stand, &a.miner_seed(), 5);
    let post = |path: &'static str, mut body: Vec<u8>, size: usize| {
        assert!(body.len() < size);
        body.resize(size, b' ');
        b.stand.call("operator", Method::POST, path, body)
    };
    let body = start_body(&hex::encode(nonce), a.stand.sign());
    // T §8.1: a further field is malformed in both import bodies and spends no nonce.
    let mut extra: Value = serde_json::from_slice(&body).unwrap();
    extra["extra"] = json!(1);
    let answer = post("/v1/import/start", json_body(extra), 2_097_152).await;
    refused(answer, 400, "malformed");
    let over = post("/v1/import/start", body.clone(), 2_097_153).await;
    refused(over, 413, "too_large");
    let (status, answer) = post("/v1/import/start", body, 2_097_152).await;
    assert_eq!(status, 200);
    let answer: Value = serde_json::from_slice(&answer).unwrap();
    let peer = decode32(answer["nonce"].as_str().unwrap());

    let evidence = a.stand.miner().attest_nonce(peer).await.unwrap();
    let kem = b.stand.status().await["key_manifest"]["kem"].clone();
    let kem = decode32(kem.as_str().unwrap());
    let aad = [nonce, peer].concat();
    let (enc, ct) = crypto::seal_to(&kem, b"tee-miner/v1/handoff", &aad, &keys()).unwrap();
    let mut body = json!({"evidence":evidence,"collateral":BASE64.encode(collateral()),
        "measurements":BASE64.encode(measurements()),"enc":hex::encode(enc),
        "ct":BASE64.encode(ct),"extra":1});
    let answer = post("/v1/import/finish", json_body(body.clone()), 2_097_152).await;
    refused(answer, 400, "malformed");
    body.as_object_mut().unwrap().remove("extra");
    let body = json_body(body);
    let over = post("/v1/import/finish", body.clone(), 2_097_153).await;
    refused(over, 413, "too_large");
    assert_eq!(b.stand.sign(), b_sign);
    let answer = post("/v1/import/finish", body, 2_097_152).await;
    assert_eq!(answer.0, 200);
    assert_eq!(b.stand.sign(), a.stand.sign());
}

/// T §17: a handoff secret and a seller config with the raw opening take 2 MiB, an ordinary seller
/// config 64 KiB; one more byte is too large. T §8.1: a secret with a further field is malformed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t17_the_secret_bodies_at_their_exact_bounds() {
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let b = instance(&Disk::new(), &TestChip::new(2), true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let a = old_instance(&Disk::new(), &owner, b.port).await;
    let post = |mut body: Vec<u8>, size: usize| {
        assert!(body.len() <= size);
        body.resize(size, b' ');
        a.stand.call("operator", Method::POST, "/v1/secrets", body)
    };
    let status = a.stand.status().await;
    let [sign, kem] =
        ["sign", "kem"].map(|key| decode32(status["key_manifest"][key].as_str().unwrap()));
    let config = |opening: Option<Value>, seq: u64| {
        let mut config = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
            "models":{"canonical":{"https://bench.example/v1":{"prices":[1,1,1],"deals":1}}}});
        if let Some(collateral) = opening {
            config["collateral"] = collateral;
        }
        let bytes = json_body(config);
        secret_request(&owner, sign, kem, "tool_data", "seller/config", seq, &bytes)
    };
    let stored = || {
        let miner = a.stand.miner();
        let identity = miner.identity.read().unwrap();
        let config = identity.tool_data["seller"].get("config");
        (config.map(|config| config.seq), identity.last_seq)
    };
    let mut extra = config(None, 2);
    extra["extra"] = json!(1);
    refused(post(json_body(extra), 65_536).await, 400, "malformed");
    let ordinary = json_body(config(None, 2));
    refused(post(ordinary.clone(), 65_537).await, 413, "too_large");
    assert_eq!(stored(), (None, 1));
    assert_eq!(post(ordinary, 65_536).await.0, 200);
    assert_eq!(stored(), (Some(2), 2));

    let opening = serde_json::to_value(synthetic_snp::collateral()).unwrap();
    let raw = json_body(config(Some(opening), 3));
    refused(post(raw.clone(), 2_097_153).await, 413, "too_large");
    assert_eq!(stored(), (Some(2), 2));
    assert_eq!(post(raw, 2_097_152).await.0, 200);
    assert_eq!(stored(), (Some(3), 3));

    let b_sign = b.stand.sign();
    let secret = secret(&status, &owner, 4, &plaintext(b_sign, &measurements()));
    let secret = json_body(secret);
    refused(post(secret.clone(), 2_097_153).await, 413, "too_large");
    assert_eq!(b.stand.sign(), b_sign);
    let moved = post(secret, 2_097_152).await;
    assert_eq!(moved, (200, json_body(json!({"seq":4}))));
    assert_eq!(b.stand.sign(), sign);
}

/// T §6.2: an answer of B to `import/finish` that is no defined refusal resolves nothing: A stays
/// frozen, also after a restart, and keeps its slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_malformed_answer_to_import_finish_keeps_the_old_instance_frozen() {
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let unknown = r#"{"error":{"code":"unknown","message":"another refusal"}}"#;
    for (status, body) in [(403, "no error object"), (409, unknown)] {
        let b = instance(&Disk::new(), &TestChip::new(2), true, &["seller"], 0).await;
        admit(&b.stand, 5, &measurements()).await;
        let answers = move |request: axum::extract::Request, next: axum::middleware::Next| async move {
            if request.uri().path() != "/v1/import/finish" {
                return next.run(request).await;
            }
            let mut response = axum::response::Response::new(axum::body::Body::from(body));
            *response.status_mut() = axum::http::StatusCode::from_u16(status).unwrap();
            response
        };
        let router = b.stand.key_mark.clone().operator_router();
        let port = serve_peer_router(&b, router.layer(axum::middleware::from_fn(answers))).await;
        let a_disk = Disk::new();
        let a = old_instance(&a_disk, &owner, port).await;
        let (sign, b_sign) = (a.stand.sign(), b.stand.sign());
        let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
        refused(answer.await, 502, "peer_error");
        assert!(frozen(&a.stand));
        assert_eq!(b.stand.sign(), b_sign);
        drop(a);
        assert!(a_disk.seqs().iter().all(Option::is_some));
        let (chip, tools) = (TestChip::new(1), ["seller", "beta"]);
        let a = instance(&a_disk, &chip, true, &tools, port).await;
        assert_eq!(a.stand.sign(), sign);
        assert!(frozen(&a.stand));
    }
}

/// T §10.13: the chain time of a view moves with the time the core has held it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t10_13_a_view_ends_when_the_core_has_held_it_to_its_end() {
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let b = instance(&Disk::new(), &TestChip::new(2), true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &owner, b.port).await;
    let ahead = now() + 1000;
    let answer = view(&a.stand, release_body(), ahead, ahead + 100, SELECTION);
    assert_eq!(answer.await.0, 200);
    let hold = |seconds: u64| {
        let miner = a.stand.miner();
        let mut admitted = miner.admitted.lock().unwrap();
        let view = admitted.as_mut().unwrap();
        view.installed = Instant::now()
            .checked_sub(Duration::from_secs(seconds))
            .unwrap();
        view.permits()
    };
    assert!(hold(90));
    assert!(!hold(100));
    let (b_sign, slots) = (b.stand.sign(), a_disk.seqs());
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    refused(answer.await, 403, "peer_rejected");
    assert_eq!((b.stand.sign(), a_disk.seqs()), (b_sign, slots));
}

/// T §10.13: a release view without its marks, chain time, selection or releases is malformed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t10_13_a_view_without_one_of_its_fields_is_malformed() {
    let a = instance(&Disk::new(), &TestChip::new(1), true, &["seller"], 0).await;
    let mut whole = release_body();
    whole["chain_time"] = json!(now());
    whole["valid_until"] = json!(now() + 3600);
    whole["policy_selection"] = json!(hex::encode(SELECTION));
    let put = |body: Value| {
        let body = json_body(body);
        a.stand
            .call("seller", Method::PUT, "/v1/tool/admitted", body)
    };
    let release = ["release_id", "measurements_sha256"].map(|field| (true, field));
    let view = [
        "releases",
        "critical_at",
        "transfer_critical_at",
        "chain_time",
        "policy_selection",
    ];
    for (nested, field) in view.map(|field| (false, field)).into_iter().chain(release) {
        let mut body = whole.clone();
        let object = if nested {
            &mut body["releases"][0]
        } else {
            &mut body
        };
        assert!(object.as_object_mut().unwrap().remove(field).is_some());
        let (status, answer) = put(body).await;
        assert_eq!(status, 400, "without {field}");
        refused((status, answer), 400, "malformed");
    }
    assert_eq!(put(whole).await.0, 200);
}

/// T §6.2: the program of the old instance ends by itself, with success, once the handoff is
/// answered and not before; it then takes no new connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_the_program_of_the_old_instance_ends_after_its_answer() {
    let b = instance(&Disk::new(), &TestChip::new(2), true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a = old_instance(&Disk::new(), &owner, b.port).await;
    let record = Record {
        tool: Some("seller".to_owned()),
        result: watch::channel(None).1,
        bytes: 0,
        protected: None,
        context: [0; 32],
        end: watch::channel(false).0,
        answered: false,
    };
    let miner = a.stand.miner();
    let request_id = "11".repeat(16);
    let records = || miner.records.lock().unwrap();
    records().entries.insert(request_id.clone(), record);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (_failed, failed) = tokio::sync::mpsc::unbounded_channel();
    let mut servers = tokio::task::JoinSet::new();
    servers.spawn(std::future::pending());
    let program = tokio::spawn(crate::runtime::serve_until(
        std::future::pending::<()>(),
        a.stand.key_mark.clone(),
        failed,
        listener,
        watch::channel(false).0,
        servers,
    ));
    let client = reqwest::Client::builder().danger_accept_invalid_certs(true);
    let plaintext = plaintext(b.stand.sign(), &measurements());
    let body = secret(&a.stand.status().await, &owner, 2, &plaintext);
    let request = client.build().unwrap();
    let request = request.post(format!("https://{address}/v1/secrets"));
    let answer = tokio::spawn(request.json(&body).send());
    while !frozen(&a.stand) {
        assert!(!answer.is_finished(), "answered without a freeze");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    settle().await;
    assert!(!answer.is_finished() && !program.is_finished());
    let receipt = format!("/v1/receipts/{request_id}");
    let deleted = a.stand.call("seller", Method::DELETE, &receipt, vec![]);
    assert_eq!(deleted.await.0, 200);
    let answer = answer.await.unwrap().unwrap();
    assert_eq!(answer.status(), 200);
    assert_eq!(answer.json::<Value>().await.unwrap(), json!({"seq":2}));
    let ended = tokio::time::timeout(Duration::from_secs(10), program).await;
    assert_eq!(ended.expect("the program ends").unwrap(), Ok(()));
    assert!(tokio::net::TcpStream::connect(address).await.is_err());
}

/// T §6.2: no time ends the freeze after an unanswered `import/finish`: thirty days later the old
/// instance still takes no new work.
#[tokio::test]
async fn t6_2_no_time_ends_the_freeze_of_an_unanswered_handoff() {
    let b = instance(&Disk::new(), &TestChip::new(2), true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a = old_instance(&Disk::new(), &owner, unanswering(&b).await).await;
    let sign = a.stand.sign();
    let plaintext = plaintext(b.stand.sign(), &measurements());
    let mut answer = Box::pin(handoff(&a.stand, &owner, 2, plaintext));
    taken(&b.stand, sign, &mut answer).await;
    drop(answer);
    assert!(frozen(&a.stand));
    tokio::time::pause();
    for _ in 0..30 {
        tokio::time::advance(Duration::from_secs(24 * 3600)).await;
    }
    tokio::time::resume();
    assert!(frozen(&a.stand));
    refused(a.stand.put("seller", b"later").await, 503, "not_ready");
}
