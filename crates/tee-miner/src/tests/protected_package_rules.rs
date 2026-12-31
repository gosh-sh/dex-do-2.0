//! X6, X6.2: the content of the returned package, and that nothing later
//! replaces or evicts it.
use super::*;

/// The qualification of the deal under `challenge`: the exact binding text of
/// the answer, its signature, its evidence and the binding's hash.
async fn opened(stand: &Stand, challenge: u8) -> (String, String, String, [u8; 32]) {
    let mut input = qualify_input(stand, SPKI);
    input["request"]["challenge"] = json!(hex::encode([challenge; 32]));
    let request = json_request(Method::POST, "/v1/sandbox/qualify", &input);
    let (status, body) = call(stand, request).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    #[derive(serde::Deserialize)]
    struct Answer<'a> {
        #[serde(borrow)]
        binding: &'a RawValue,
        signature: String,
        evidence: String,
    }
    let answer: Answer = serde_json::from_slice(&body).unwrap();
    let binding = answer.binding.get().to_owned();
    let hash = Sha256::digest(binding.as_bytes()).into();
    (binding, answer.signature, answer.evidence, hash)
}

/// The members of a package that name its qualification.
fn origin(body: &[u8]) -> (String, String, String) {
    #[derive(serde::Deserialize)]
    struct Package<'a> {
        #[serde(borrow)]
        qualification: &'a RawValue,
        qualification_signature: String,
        evidence: String,
    }
    let package: Package = serde_json::from_slice(body).unwrap();
    let qualification = package.qualification.get().to_owned();
    (
        qualification,
        package.qualification_signature,
        package.evidence,
    )
}

/// X6: the package is the exact canonical text of its seven members in byte
/// order, with the original signature of the qualify answer and the exact
/// provider receipt, or null when the profile promises none.
#[tokio::test]
async fn x6_the_package_is_the_canonical_text_of_its_seven_original_members() {
    for receipt in [None, Some(b"provider receipt \x00\xff".to_vec())] {
        let stand = stand().await;
        if receipt.is_some() {
            stand.miner.admitted_profiles.lock().unwrap().insert(
                ("dummy".to_owned(), "provider/model".to_owned()),
                Arc::new(fixture_profile(
                    "provider/model",
                    appraise,
                    Some(|receipt, _| receipt == b"provider receipt \x00\xff"),
                )),
            );
        }
        *stand.state.provider_receipt.lock().unwrap() = receipt.clone();
        let (binding, signed, evidence, hash) = opened(&stand, 5).await;
        let request = infer(g1_context(&DEAL, 7), &protected(hash, "7"));
        let (status, id) = request_id(&stand, request).await;
        assert_eq!(status, StatusCode::OK);
        let (_, body) = call(&stand, get(&format!("/v1/receipts/{id}"))).await;
        #[derive(serde::Deserialize)]
        struct Own<'a> {
            native_receipt: String,
            #[serde(borrow)]
            protected: &'a RawValue,
            signature: String,
        }
        let own: Own = serde_json::from_slice(&body).unwrap();
        let provider = receipt.as_ref().map_or("null".to_owned(), |bytes| {
            format!("\"{}\"", hex::encode(bytes))
        });
        let expected = format!(
            r#"{{"evidence":"{evidence}","native_receipt":"{}","protected":{},"provider_receipt":{provider},"qualification":{binding},"qualification_signature":"{signed}","signature":"{}"}}"#,
            own.native_receipt,
            own.protected.get(),
            own.signature
        );
        assert_eq!(std::str::from_utf8(&body).unwrap(), expected);
        let record: Value = serde_json::from_str(own.protected.get()).unwrap();
        let digest = receipt.map(|bytes| hex::encode(Sha256::digest(bytes)));
        assert_eq!(record["provider_receipt_sha256"], json!(digest));
    }
}

/// X6: "never substitute a current qualification for the original one": the
/// deal is qualified again with another challenge after the request ended,
/// and the package keeps the first qualification, signature and evidence.
#[tokio::test]
async fn x6_a_later_qualification_leaves_the_package_its_original_one() {
    let stand = stand().await;
    let (binding, signed, evidence, hash) = opened(&stand, 5).await;
    let request = infer(g1_context(&DEAL, 7), &protected(hash, "7"));
    let (status, first) = request_id(&stand, request).await;
    assert_eq!(status, StatusCode::OK);
    let (_, before) = call(&stand, get(&format!("/v1/receipts/{first}"))).await;
    let original = (binding, signed, evidence);
    assert_eq!(origin(&before), original);
    let (binding, signed, evidence, hash) = opened(&stand, 6).await;
    let current = (binding, signed, evidence);
    assert!(current.0 != original.0 && current.1 != original.1 && current.2 != original.2);
    let request = infer(g1_context(&DEAL, 8), &protected(hash, "8"));
    let (status, second) = request_id(&stand, request).await;
    assert_eq!(status, StatusCode::OK);
    let (_, after) = call(&stand, get(&format!("/v1/receipts/{second}"))).await;
    assert_eq!(origin(&after), current);
    let (_, again) = call(&stand, get(&format!("/v1/receipts/{first}"))).await;
    assert_eq!(again, before);
}

/// X6.2: "Never evict unresolved original custody": once the receipt space is
/// full, further requests are refused with 503 and the unacknowledged package
/// is still read with the same bytes.
#[tokio::test]
async fn x6_2_a_full_receipt_space_keeps_the_unacknowledged_package() {
    let budgets = crate::Budgets {
        receipts: 3,
        ..crate::local_budgets()
    };
    let stand = stand_with("dummy", Some(budgets)).await;
    let (_, _, _, hash) = opened(&stand, 5).await;
    let request = infer(g1_context(&DEAL, 7), &protected(hash, "7"));
    let (status, id) = request_id(&stand, request).await;
    assert_eq!(status, StatusCode::OK);
    let (_, package) = call(&stand, get(&format!("/v1/receipts/{id}"))).await;
    assert!(package.starts_with(br#"{"evidence":""#));
    for expected in [200, 200, 503, 503] {
        let (status, _) = call(&stand, infer([0; 32], &[])).await;
        assert_eq!(status.as_u16(), expected);
    }
    let (status, again) = call(&stand, get(&format!("/v1/receipts/{id}"))).await;
    assert_eq!((status, again), (StatusCode::OK, package));
}
