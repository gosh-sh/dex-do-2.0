//! Independent contract for the signed owner binding (technical section 9.2)
//! and the tests of technical section 18, item 13.
//! All transport/evidence here is local dummy evidence, never hardware trust.

use super::*;

const NETWORK: [u8; 32] = [0x41; 32];
const DAPP: [u8; 32] = [0x42; 32];
const CONTRACT: [u8; 32] = [0x43; 32];

fn preimage(request: &Value) -> Vec<u8> {
    let mut bytes = b"tee-miner/v1/owner-binding\0".to_vec();
    bytes.push(1);
    for value in [
        &request["network"],
        &request["owner_contract"]["dapp_id"],
        &request["owner_contract"]["account_id"],
        &request["owner_pubkey"],
        &request["miner_pubkey"],
        &request["nonce"],
    ] {
        bytes.extend_from_slice(&decode32(value.as_str().unwrap()));
    }
    assert_eq!(bytes.len(), 220);
    bytes
}

pub(super) fn signed_operator_request(owner: &SigningKey, status: &Value) -> Value {
    let mut request = json!({
        "v":1,
        "network":hex::encode(NETWORK),
        "owner_contract":{"dapp_id":hex::encode(DAPP),"account_id":hex::encode(CONTRACT)},
        "owner_pubkey":hex::encode(owner.verifying_key().to_bytes()),
        "miner_pubkey":status["key_manifest"]["sign"],
        "nonce":status["bootstrap_nonce"].as_str().expect("status must expose the per-instance bootstrap challenge"),
    });
    resign(owner, &mut request);
    request
}

pub(super) fn resign(owner: &SigningKey, request: &mut Value) {
    request["owner_sig"] = json!(hex::encode(
        owner.sign(&Sha256::digest(preimage(request))).to_bytes()
    ));
}

fn verify_proof(proof: &Value, request: &Value, expected_miner: [u8; 32]) {
    for field in [
        "v",
        "network",
        "owner_contract",
        "owner_pubkey",
        "miner_pubkey",
        "nonce",
        "owner_sig",
    ] {
        assert_eq!(proof[field], request[field], "binding field {field}");
    }
    assert_eq!(proof["miner_pubkey"], hex::encode(expected_miner));
    let digest = Sha256::digest(preimage(request));
    assert_eq!(proof["binding_hash"], hex::encode(digest));
    for (key, field) in [
        (
            decode32(request["owner_pubkey"].as_str().unwrap()),
            "owner_sig",
        ),
        (expected_miner, "miner_sig"),
    ] {
        let signature =
            Signature::from_slice(&hex::decode(proof[field].as_str().unwrap()).unwrap()).unwrap();
        VerifyingKey::from_bytes(&key)
            .unwrap()
            .verify_strict(&digest, &signature)
            .unwrap();
    }
    // Neither the old receipt domain nor a different typed binding may verify.
    let mut wrong_domain = b"tee-miner/v1/receipt\0".to_vec();
    wrong_domain.extend_from_slice(&preimage(request));
    let signature =
        Signature::from_slice(&hex::decode(proof["miner_sig"].as_str().unwrap()).unwrap()).unwrap();
    assert!(VerifyingKey::from_bytes(&expected_miner)
        .unwrap()
        .verify_strict(&Sha256::digest(wrong_domain), &signature)
        .is_err());
}

async fn put(harness: &Harness, request: &Value) -> reqwest::Response {
    harness
        .operator
        .put(harness.operator_url("/v1/operator"))
        .json(request)
        .send()
        .await
        .unwrap()
}

#[test]
fn binding_bytes_match_independent_python_ed25519_vector() {
    // Frozen with Python cryptography Ed25519, not the product's digest helper.
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let miner = SigningKey::from_bytes(&[0x18; 32]);
    let mut request = json!({"v":1,"network":hex::encode([0x20;32]),
        "owner_contract":{"dapp_id":hex::encode([0x21;32]),"account_id":hex::encode([0x22;32])},
        "owner_pubkey":hex::encode(owner.verifying_key().to_bytes()),
        "miner_pubkey":hex::encode(miner.verifying_key().to_bytes()),"nonce":hex::encode([0x19;32])});
    resign(&owner, &mut request);
    let digest = Sha256::digest(preimage(&request));
    assert_eq!(
        hex::encode(digest),
        "bff3fc6724960e8baa43a21a237577c60519e450f97a1d2bd26a2838ec747419"
    );
    assert_eq!(request["owner_sig"], "2f8390fd69bb4649ae338d167035616b7da6bb03db46e468375353d38f7eae6f7d38b2aed7a567edd715f6595d36007961196c905cb98d9e0626f88ad514f50c");
    assert_eq!(hex::encode(miner.sign(&digest).to_bytes()), "fc8555cbaf313f214e90ecc172a54ffe5717fd5fdc94410cb80fa223d6d8666ccf2d810f23c643b7537e8c49eea99d2fa3508ea4f3f588a8e5f8873629713a09");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binding_unsigned_copied_public_key_cannot_initialize() {
    let harness = Harness::start().await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let response = put(
        &harness,
        &json!({"operator_pubkey":hex::encode(owner.verifying_key().to_bytes())}),
    )
    .await;
    assert_error(response, 400, "malformed").await;
    assert_eq!(
        harness.status().await["key_manifest"]["operator"],
        Value::Null
    );
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binding_unbound_operational_paths_are_guarded_before_provider_work() {
    let harness = Harness::start().await;
    assert_error(
        harness.infer("success", [0x61; 32]).await,
        409,
        "no_operator",
    )
    .await;
    // Technical section 6: the purchase report needs the binding too.
    assert_error(
        harness.tools[0]
            .get("http://localhost/v1/purchase-report?profile=https://dummy.provider.test/v1")
            .send()
            .await
            .unwrap(),
        409,
        "no_operator",
    )
    .await;
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 0);
    assert_eq!(
        harness.status().await["key_manifest"]["operator"],
        Value::Null
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binding_a_preloaded_session_does_not_bypass_the_owner_gate() {
    let harness = Harness::start().await;
    let profile = &harness.miner.profile(DUMMY).unwrap();
    let session = profile
        .plugin
        .activate(
            &profile.net,
            &profile.profile,
            Zeroizing::new(br#"{"token":"dummy-key-one"}"#.to_vec()),
        )
        .await
        .unwrap();
    *profile.session.write().unwrap() = Some(Arc::new(session));
    assert_error(
        harness.infer("success", [0x67; 32]).await,
        409,
        "no_operator",
    )
    .await;
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binding_signed_setup_is_double_signed_attested_and_idempotent() {
    let harness = Harness::start().await;
    let initial = harness.status().await;
    assert_eq!(initial["owner_binding"], Value::Null);
    let miner = decode32(initial["key_manifest"]["sign"].as_str().unwrap());
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let request = signed_operator_request(&owner, &initial);
    let result: Value = put(&harness, &request)
        .await
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    verify_proof(&result["owner_binding"], &request, miner);
    let status = harness.status().await;
    assert_eq!(status["owner_binding"], result["owner_binding"]);
    assert_eq!(status["last_seq"], 0);
    assert_eq!(status["key_manifest"]["operator"], request["owner_pubkey"]);
    assert_eq!(status["bootstrap_nonce"], initial["bootstrap_nonce"]);
    let retried: Value = put(&harness, &request)
        .await
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(result, retried);
    assert_eq!(harness.status().await, status);
    // R is verifier freshness; it deliberately differs from bootstrap C.
    let freshness = [0xe7; 32];
    assert_ne!(request["nonce"], hex::encode(freshness));
    let evidence: Value = harness
        .operator
        .post(harness.operator_url("/v1/attest"))
        .json(&json!({"nonce":hex::encode(freshness)}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let bytes = BASE64
        .decode(evidence["key_manifest"].as_str().unwrap())
        .unwrap();
    let manifest: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(manifest, status["key_manifest"]);
    let mut expected = Sha512::new();
    expected.update(b"tee-miner/v1/attest\0");
    expected.update(freshness);
    expected.update(Sha256::digest(bytes));
    assert_eq!(
        harness.attestor.last_report_data(),
        expected.finalize().to_vec()
    );
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binding_requires_possession_and_signs_every_identity_field() {
    let harness = Harness::start().await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let status = harness.status().await;
    let valid = signed_operator_request(&owner, &status);
    for field in ["network", "owner_pubkey"] {
        let mut changed = valid.clone();
        changed[field] = if field == "owner_pubkey" {
            json!(hex::encode(
                SigningKey::from_bytes(&[0x18; 32])
                    .verifying_key()
                    .to_bytes()
            ))
        } else {
            json!(hex::encode([0x62; 32]))
        };
        assert_error(put(&harness, &changed).await, 401, "bad_signature").await;
    }
    for field in ["dapp_id", "account_id"] {
        let mut changed = valid.clone();
        changed["owner_contract"][field] = json!(hex::encode([0x63; 32]));
        assert_error(put(&harness, &changed).await, 401, "bad_signature").await;
    }
    let mut wrong_sig = valid.clone();
    wrong_sig["owner_sig"] = json!(hex::encode([0; 64]));
    assert_error(put(&harness, &wrong_sig).await, 401, "bad_signature").await;
    let mut absent_sig = valid.clone();
    absent_sig.as_object_mut().unwrap().remove("owner_sig");
    assert_error(put(&harness, &absent_sig).await, 400, "malformed").await;
    for field in ["miner_pubkey", "nonce"] {
        let mut changed = valid.clone();
        changed[field] = json!(hex::encode([0x64; 32]));
        resign(&owner, &mut changed);
        assert_error(put(&harness, &changed).await, 400, "malformed").await;
    }
    assert_eq!(
        harness.status().await["key_manifest"]["operator"],
        Value::Null
    );
    assert_eq!(harness.status().await["owner_binding"], Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binding_rejects_noncanonical_fields_and_arbitrary_signing_routes() {
    let harness = Harness::start().await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let valid = signed_operator_request(&owner, &harness.status().await);
    let mut cases = vec![];
    for (field, value) in [
        ("v", json!(2)),
        ("v", json!(1.0)),
        ("network", json!(hex::encode([0; 32]))),
        ("network", json!("00")),
        ("network", json!(hex::encode([0xab; 32]).to_uppercase())),
        // T §9.2: hex is without a prefix; the signed bytes stay those of the valid request.
        ("network", json!(format!("0x{}", hex::encode(NETWORK)))),
        ("owner_pubkey", json!("ff".repeat(31))),
    ] {
        let mut changed = valid.clone();
        changed[field] = value;
        cases.push(changed);
    }
    for field in ["dapp_id", "account_id"] {
        let mut changed = valid.clone();
        changed["owner_contract"][field] = json!(hex::encode([0; 32]));
        cases.push(changed);
    }
    let mut changed = valid.clone();
    changed["payload"] = json!("arbitrary");
    cases.push(changed);
    let mut changed = valid.clone();
    changed["owner_contract"]["unexpected"] = json!(true);
    cases.push(changed);
    for changed in cases {
        assert_error(put(&harness, &changed).await, 400, "malformed").await;
    }
    for path in ["/v1/sign", "/v1/operator/sign"] {
        assert_error(
            harness
                .operator
                .post(harness.operator_url(path))
                .json(&json!({"bytes":"00"}))
                .send()
                .await
                .unwrap(),
            404,
            "not_found",
        )
        .await;
    }
    assert_eq!(harness.status().await["owner_binding"], Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binding_concurrent_first_setup_pins_one_owner_and_exposes_first_owner_limit() {
    let harness = Harness::start().await;
    let owner_a = SigningKey::from_bytes(&[0x17; 32]);
    let owner_b = SigningKey::from_bytes(&[0x18; 32]);
    let initial = harness.status().await;
    let a = signed_operator_request(&owner_a, &initial);
    let mut b = signed_operator_request(&owner_b, &initial);
    b["owner_contract"]["account_id"] = json!(hex::encode([0x65; 32]));
    resign(&owner_b, &mut b);
    let (ra, rb) = tokio::join!(put(&harness, &a), put(&harness, &b));
    let statuses = [ra.status().as_u16(), rb.status().as_u16()];
    assert!(statuses == [200, 409] || statuses == [409, 200]);
    let pinned = harness.status().await;
    let winner = if statuses[0] == 200 { &a } else { &b };
    let loser = if statuses[0] == 200 { &b } else { &a };
    verify_proof(
        &pinned["owner_binding"],
        winner,
        decode32(initial["key_manifest"]["sign"].as_str().unwrap()),
    );
    assert_error(put(&harness, loser).await, 409, "operator_set").await;
    // An unrelated valid signer may win first setup; the public API cannot
    // infer cloud-account ownership. The unexpected pinned tuple is detectable.
    assert_ne!(winner["owner_pubkey"], loser["owner_pubkey"]);
    assert_ne!(winner["owner_contract"], loser["owner_contract"]);
    let foreign_first = Harness::start().await;
    let before = foreign_first.status().await;
    let foreign = signed_operator_request(&owner_b, &before);
    assert_eq!(put(&foreign_first, &foreign).await.status(), 200);
    let intended = signed_operator_request(&owner_a, &before);
    assert_error(put(&foreign_first, &intended).await, 409, "operator_set").await;
    let detected = foreign_first.status().await;
    assert_eq!(
        detected["owner_binding"]["owner_pubkey"],
        foreign["owner_pubkey"]
    );
    assert_ne!(
        detected["owner_binding"]["owner_pubkey"],
        intended["owner_pubkey"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binding_other_boot_and_changed_contract_cannot_rebind() {
    let first = Harness::start().await;
    let second = Harness::start().await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let first_status = first.status().await;
    let second_status = second.status().await;
    for field in ["sign", "kem"] {
        assert_ne!(
            first_status["key_manifest"][field],
            second_status["key_manifest"][field]
        );
    }
    assert_ne!(
        first_status["bootstrap_nonce"],
        second_status["bootstrap_nonce"]
    );
    let original = signed_operator_request(&owner, &first_status);
    assert_error(put(&second, &original).await, 400, "malformed").await;
    assert_eq!(put(&first, &original).await.status(), 200);
    let mut changed = original.clone();
    changed["owner_contract"]["account_id"] = json!(hex::encode([0x66; 32]));
    resign(&owner, &mut changed);
    assert_error(put(&first, &changed).await, 409, "operator_set").await;
    assert_eq!(
        first.status().await["owner_binding"]["owner_contract"],
        original["owner_contract"]
    );
}

/// Technical sections 9.2 and 16, item 5: the owner signature is verified with `verify_strict`,
/// and the owner key is checked as an Ed25519 point. The `S` + L form of a valid signature, and a
/// small-order owner key with a small-order `R` (the identity point for both, with `S` = 0, which
/// plain verification accepts for every message), answer `401 bad_signature`; an owner key that
/// is not a point of the curve is malformed input, "`400 malformed`" (section 9.2). No owner is
/// bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binding_refuses_signatures_that_verify_strict_refuses() {
    let harness = Harness::start().await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let valid = signed_operator_request(&owner, &harness.status().await);
    let signature = hex::decode(valid["owner_sig"].as_str().unwrap()).unwrap();
    let mut changed = valid.clone();
    changed["owner_sig"] = json!(hex::encode(non_canonical(signature.try_into().unwrap())));
    assert_error(put(&harness, &changed).await, 401, "bad_signature").await;
    let mut identity = [0; 32];
    identity[0] = 1;
    let signature = Signature::from_bytes(&[identity, [0; 32]].concat().try_into().unwrap());
    let mut small_order = valid.clone();
    small_order["owner_pubkey"] = json!(hex::encode(identity));
    small_order["owner_sig"] = json!(hex::encode(signature.to_bytes()));
    let key = VerifyingKey::from_bytes(&identity).unwrap();
    let digest = Sha256::digest(preimage(&small_order));
    assert!(ed25519_dalek::Verifier::verify(&key, digest.as_slice(), &signature).is_ok());
    assert!(key.verify_strict(digest.as_slice(), &signature).is_err());
    assert_error(put(&harness, &small_order).await, 401, "bad_signature").await;
    // No x satisfies the curve equation for y = 2.
    let mut not_a_point = [0; 32];
    not_a_point[0] = 2;
    assert!(VerifyingKey::from_bytes(&not_a_point).is_err());
    let mut changed = valid.clone();
    changed["owner_pubkey"] = json!(hex::encode(not_a_point));
    assert_error(put(&harness, &changed).await, 400, "malformed").await;
    assert_eq!(harness.status().await["owner_binding"], Value::Null);
    assert_eq!(put(&harness, &valid).await.status(), 200);
}
