use super::*;
use sandbox_records::Record as _;
use sandbox_records::{
    canon::Origin, sbc3, Assignment, Boot, BootKey, Decision, NetworkRelease, OrderInit, Placement,
    Profile, ReferralPolicy, Terms,
};

const NETWORK: [u8; 32] = [0x41; 32];

/// The seller tool's own TLS key, which its registration names.
const SELLER_TLS: [u8; 32] = [13; 32];

fn ed(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn release(network: [u8; 32]) -> NetworkRelease {
    let mut vector = [0u8; sandbox_records::sbc3::VECTOR_LEN];
    vector[288..].fill(10);
    NetworkRelease {
        network,
        market_package_vector: vector.into(),
        service_package: [3; 32],
        order_package: [4; 32],

        order_selected_code_id: [5; 32],
        order_code_hash: [6; 32],
        order_descriptor_hash: [7; 32],
    }
}

fn seller_wallet() -> [u8; 64] {
    release(NETWORK).seller_wallet(&[9; 32]).unwrap()
}

/// Salt for the empty parent address list.
const SALT: [u8; 32] = [0x5a; 32];

fn addresses_sha256(list: &[&str]) -> [u8; 32] {
    let list: Vec<String> = list.iter().map(|a| a.to_string()).collect();
    sandbox_records::parent_addresses_sha256(&list, &SALT)
}

fn terms(selected: [u8; 64]) -> Terms {
    Terms {
        customer_pubkey: ed(21).verifying_key().to_bytes(),
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 8192,
        },
        seconds: 60,
        price_per_second: 5,
        access_key: ed(22).verifying_key().to_bytes(),
        byop: false,
        seller_wallet: selected,
        inference: None,
        referral_policy: ReferralPolicy { covered: false },
    }
}
// One valid S4 assignment tied to this instance's public registration.
fn assignment(stand: &Stand) -> Vec<u8> {
    let terms = terms(seller_wallet());
    let now = crate::now() / 1000;
    let order = OrderInit {
        network: NETWORK,
        market_package_vector: release(NETWORK).market_package_vector,
        terms,
    };
    let owner = tee_market_api::Address([0x41; 64]);
    let deployment_nonce = [0x52; 32];
    let order_init = sandbox_records::OrderInitV2 {
        order,
        funding_wallet: sandbox_records::LeaseFundingWallet {
            deployment_nonce,
            owner: owner.0,
            migrate_boosts: false,
            wallet_id: tee_market_api::wallet_account::multisig_identity(
                owner,
                &deployment_nonce,
                false,
            ),
        },
    };
    let lease_nonce = [0x23; 32];
    let order_init_hash = sandbox_records::crypto::blake3(&order_init.to_canonical());
    let lease = sbc3::order_address(
        &release(NETWORK).order_package,
        &order_init.order.terms.customer_pubkey,
        &lease_nonce,
        &order_init_hash,
    );
    let mut registration = [0u8; sbc3::REGISTRATION_LEN];
    registration[..32].copy_from_slice(&stand.sign());
    registration[32..64].copy_from_slice(&SELLER_TLS);
    registration[64] = 2;
    registration[65..97].fill(8);
    registration[97..105].copy_from_slice(&(now - 7200).to_le_bytes());
    registration[105..].copy_from_slice(&(now + 7200).to_le_bytes());
    let boot = Boot {
        network: NETWORK,
        placement: Placement::Vlek {
            hosting_profile_sha256: [0x9d; 32],
            csp_id: vec![1, 2],
            allocation_id: b"alloc-1".to_vec(),
        },
        daughter_release: [0x66; 32],
        profile: order_init.order.terms.profile,
        tls_spki_sha256: [13; 32],
        endpoint: Origin::parse("https://203.0.113.7:8700").unwrap(),
        nonce: [0x69; 32],
        key: BootKey::AssignmentPubkey(ed(24).verifying_key().to_bytes()),
    };
    let assignment = Assignment {
        network: NETWORK,
        allocation: boot.placement.sha256(),
        boot_sha256: boot.sha256(),
        lease,
        terms_sha256: order_init.order.terms.sha256(),
        challenge: [0x27; 32],
        seller_wallet: seller_wallet(),
        parent_addresses_sha256: addresses_sha256(&[]),
    };
    let decision = Decision {
        block_id: [0x2a; 32],
        order_init_hash,
        terms_sha256: order_init.order.terms.sha256(),
        checkpoint_time: now - 60,
        authority_until: now + 3600,
        registration,
    };
    let signature = ed(24).sign(&assignment.sha256());
    let text = |record: Vec<u8>| String::from_utf8(record).unwrap();
    let data = format!(
        "{{\"assignment_pubkey\":\"{}\",\"assignment_signature\":\"{}\",\"boot\":{},\"challenge\":\"{}\",\"decision\":{},\"lease_nonce\":\"{}\",\"order_init\":{},\"parent_addresses\":{},\"salt\":\"{}\"}}",
        hex::encode(ed(24).verifying_key().to_bytes()),
        hex::encode(signature.to_bytes()),
        text(boot.to_canonical()),
        hex::encode(assignment.challenge),
        text(decision.to_canonical()),
        hex::encode(lease_nonce),
        text(order_init.to_canonical()),
        serde_json::to_string(&Vec::<String>::new()).unwrap(),
        hex::encode(SALT),
    )
    .into_bytes();
    request("ASSIGNMENT", &lease, &data)
}

fn request(kind: &str, destination: &[u8; 64], data: &[u8]) -> Vec<u8> {
    let mut out = b"{\"data\":".to_vec();
    out.extend_from_slice(data);
    out.extend_from_slice(
        format!(
            ",\"destination\":\"{}\",\"kind\":\"{kind}\",\"subject\":\"0\"}}",
            hex::encode(destination)
        )
        .as_bytes(),
    );
    out
}
fn offer_body(offer: &Value) -> Vec<u8> {
    let backing = offer["slot_backing"].as_str().unwrap();
    offer
        .to_string()
        .replace(
            &format!("\"{backing}\""),
            backing.trim_start_matches("u128:"),
        )
        .into_bytes()
}
pub(super) const PROVIDER: &str = "https://bench.example/v1";
const REPORT: &str = "/v1/purchase-report?profile=https://bench.example/v1";

async fn setup(a: &Stand, owner: &SigningKey) {
    let miner = a.miner();
    assert!(miner.network_release.set(release(NETWORK)).is_ok());
    for (name, value) in [
        ("wallet_id", [9; 32]),
        ("wallet_ed25519", ed(9).verifying_key().to_bytes()),
        ("tls_spki_sha256", SELLER_TLS),
    ] {
        let path = format!("/v1/tool/keys/{name}");
        let body = json_body(json!({"value":hex::encode(value)}));
        assert_eq!(a.call("seller", Method::PUT, &path, body).await.0, 200);
    }
    let config = json_body(
        json!({"address":"old.example:8701","cache_key":"41".repeat(32),
        "models":{"canonical":{PROVIDER:{"prices":[1,1,1],"deals":1}}}}),
    );
    assert_eq!(a.secret(owner, "seller/config", 2, &config).await.0, 200);
    let applied = json_body(json!({"sale_capacity":{"config_seq":2,"models":{}}}));
    assert_eq!(
        a.call("seller", Method::PUT, "/v1/tool/admitted", applied)
            .await
            .0,
        200
    );
    // Supply the same local session and qualification as the seller offer fixture.
    let profile = miner.profile(PROVIDER).unwrap();
    *profile.session.write().unwrap() = Some(Arc::new(Session {
        key_origin: KeyOrigin::Operator,
        key_id: Some("fixture".into()),
        state: Box::new(()),
    }));
    let mut probe = profile.probe.lock().unwrap();
    probe.latest = json!({"canonical":{"ok":true}});
    probe.qualified.insert("canonical".into());
}

async fn attempt(a: &Stand, path: &str, body: Vec<u8>) -> u16 {
    let method = if path == REPORT {
        Method::GET
    } else {
        Method::POST
    };
    let (status, response) = a.call("seller", method, path, body).await;
    if status == 200 && path == REPORT {
        // A 200 alone is insufficient evidence of signing.
        let envelope = serde_json::from_slice(&response).unwrap();
        let _ = verify_envelope(envelope, a.sign(), b"tee-miner/v1/purchase\0");
    }
    if status == 503 {
        let body: Value = serde_json::from_slice(&response).unwrap();
        assert_eq!(body["error"]["code"], "not_ready");
        assert!(body.get("sig").is_none());
    }
    status
}

/// TM-24. Keep A's routers alive through the answer, without starting process shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tm24_signing_across_the_last_flush() {
    let b_disk = Disk::new();
    let b = instance(&b_disk, &TestChip::new(2), true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let disk = Disk::new();
    let found = Store::start(std::slice::from_ref(&disk.path), TestChip::new(1));
    let source = with_reports(found, true, &["seller", "beta"], b.port, true).await;
    let a = &source.stand;
    admit(a, 5, &measurements()).await;
    install_opening(a, &measurements()).await;
    assert_eq!(a.bind(&owner).await.0, 200);
    assert_eq!(a.secret(&owner, "bench", 1, b"key").await.0, 200);
    setup(a, &owner).await;
    let binding = json_body(owner_binding::signed_operator_request(
        &owner,
        &a.status().await,
    ));
    let rebind = || a.call("operator", Method::PUT, "/v1/operator", binding.clone());
    assert_eq!(rebind().await.0, 200);
    let tls = a.miner().tls_identity();
    assert!(tls.self_signed().is_ok());
    let sign = a.sign();
    let mut offer = crate::tests::seller_offer::offer();
    offer["wallet_pubkey"] = json!(hex::encode([9; 32]));
    let handover = json_body(json!({"stream":"11".repeat(64),"buyer_box_pubkey":"09".repeat(32)}));
    let requests = [
        ("/v1/handover", handover),
        ("/v1/offer", offer_body(&offer)),
        ("/v1/sandbox/sign", assignment(a)),
        (REPORT, vec![]),
    ];
    for (path, body) in &requests {
        assert_eq!(attempt(a, path, body.clone()).await, 200, "control {path}");
    }
    // Hold each POST at its body read, before the freeze. Deliver the bytes
    // with the final flush held. The GET instead waits on the provider lock.
    let mut posts = Vec::new();
    for (path, body) in &requests[..3] {
        let (send, receive) = tokio::sync::oneshot::channel::<Vec<u8>>();
        let stream =
            futures_util::stream::once(async move { receive.await.map(axum::body::Bytes::from) });
        let request = axum::http::Request::post(*path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from_stream(stream))
            .unwrap();
        let mut router = a.key_mark.clone().tool_router("seller");
        let mut response = Box::pin(tower_service::Service::call(&mut router, request));
        assert!(
            futures_util::poll!(&mut response).is_pending(),
            "early {path}"
        );
        posts.push((send, body.clone(), response));
    }
    let profile = a.miner().profile(PROVIDER).unwrap();
    let held = profile.spend_lock.lock().await;
    let pending = attempt(a, REPORT, vec![]);
    tokio::pin!(pending);
    assert!(futures_util::poll!(&mut pending).is_pending());
    let store = a.miner().disk.clone().unwrap().store.clone();
    let (permit, gate) = std::sync::mpsc::channel::<()>();
    let (ready, last) = tokio::sync::oneshot::channel();
    let mut ready = Some(ready);
    let mut erases = 0;
    store.lock().await.observe = Some(Box::new(move |step| {
        if matches!(step, Step::Erase(_)) {
            erases += 1;
        }
        if erases == 2 && matches!(step, Step::Flush(_)) {
            if let Some(tx) = ready.take() {
                let _ = tx.send(());
                let _ = gate.recv();
            }
        }
    }));
    let transfer = handoff(a, &owner, 3, plaintext(b.stand.sign(), &measurements()));
    tokio::pin!(transfer);
    tokio::select! {
        answer = &mut transfer => panic!("early handoff answer: {}", answer.0),
        result = last => result.unwrap(),
    }
    let mut during = Vec::new();
    for (send, body, response) in posts {
        assert!(send.send(body).is_ok());
        during.push(response.await.unwrap().status().as_u16());
    }
    // Complete the already admitted report while the last flush still owns the
    // store. Only then let the handoff reply proceed.
    drop(held);
    during.push(pending.await);
    let binding_status = rebind().await.0;
    let tls_refused = tls.self_signed().is_err();
    permit.send(()).unwrap();
    let answer = transfer.await;
    assert_eq!(answer.0, 200);
    assert_eq!(b.stand.sign(), sign);
    let mut after = Vec::new();
    for (path, body) in requests {
        after.push(attempt(a, path, body).await);
    }
    eprintln!(
        "public={} during={during:?} after={after:?}",
        hex::encode(sign)
    );
    assert_eq!(binding_status, 503);
    assert_eq!(rebind().await.0, 503);
    assert!(tls_refused && tls.self_signed().is_err());
    assert_eq!((during, after), (vec![503; 4], vec![503; 4]));
}

/// Technical section 6.2. Release a queued purchase while the old identity
/// still works and B has received nothing. Check the actual signed envelope.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_purchase_is_refused_before_any_key_moves() {
    let b_disk = Disk::new();
    let b = instance(&b_disk, &TestChip::new(2), true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let disk = Disk::new();
    let found = Store::start(std::slice::from_ref(&disk.path), TestChip::new(1));
    let source = with_reports(found, true, &["seller", "beta"], b.port, true).await;
    let a = &source.stand;
    admit(a, 5, &measurements()).await;
    install_opening(a, &measurements()).await;
    assert_eq!(a.bind(&owner).await.0, 200);
    assert_eq!(a.secret(&owner, "bench", 1, b"key").await.0, 200);
    setup(a, &owner).await;
    assert_eq!(attempt(a, REPORT, vec![]).await, 200);
    let miner = a.miner();
    let id = "39".repeat(16);
    miner.records.lock().unwrap().entries.insert(
        id.clone(),
        Record {
            tool: Some("seller".into()),
            result: watch::channel(None).1,
            bytes: 0,
            protected: None,
            context: [0; 32],
            end: watch::channel(false).0,
            answered: false,
        },
    );
    let profile = miner.profile(PROVIDER).unwrap();
    let held = profile.spend_lock.lock().await;
    let pending = attempt(a, REPORT, vec![]);
    tokio::pin!(pending);
    assert!(futures_util::poll!(&mut pending).is_pending());
    let sign = b.stand.sign();
    let moving = handoff(a, &owner, 3, plaintext(sign, &measurements()));
    tokio::pin!(moving);
    tokio::select! {
        early = &mut moving => panic!("early export: {}", early.0),
        () = async {
            while !frozen(a) {
                tokio::task::yield_now().await;
            }
        } => {}
    }
    drop(held);
    assert_eq!(pending.await, 503, "late purchase");
    assert_eq!(b.stand.sign(), sign);
    miner.records.lock().unwrap().entries.remove(&id);
    miner.receipts_changed.send_replace(());
    assert_eq!(moving.await.0, 200);
}
