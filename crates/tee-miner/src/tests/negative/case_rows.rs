//! Lines of the case table that no other test compares whole: the requests of the operator and of
//! a tool, one fault each.
use super::*;

async fn post_secret(harness: &Harness, secret: &Value) -> reqwest::Response {
    harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(secret)
        .send()
        .await
        .unwrap()
}

/// T §9.4: a secret opens only with the info `tee-miner/v1/secret`, no associated data,
/// ChaCha20-Poly1305 and the miner's own `kem`, and the owner's signature is over every part of the
/// preimage in its order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_sealed_or_signed_in_another_form_is_refused() {
    fn sealed<A: hpke::aead::Aead>(to: [u8; 32], info: &[u8], aad: &[u8]) -> (Value, Value) {
        let to = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&to).unwrap();
        let (enc, mut sender) = hpke::setup_sender::<A, HkdfSha256, X25519HkdfSha256, _>(
            &OpModeS::Base,
            &to,
            info,
            &mut rand_core::OsRng,
        )
        .unwrap();
        let ct = sender.seal(b"two", aad).unwrap();
        (json!(hex::encode(enc.to_bytes())), json!(BASE64.encode(ct)))
    }
    let harness = Harness::start().await;
    let (operator, sign, kem) = harness.discover().await;
    let good = secret_request(&operator, sign, kem, "tool_data", "alpha/x", 2, b"one");
    assert_eq!(post_secret(&harness, &good).await.status(), 200);
    let good = secret_request(&operator, sign, kem, "tool_data", "alpha/x", 3, b"two");
    let info = b"tee-miner/v1/secret";
    let other_kem = hex::decode(good["enc"].as_str().unwrap()).unwrap();
    for (case, (enc, ct)) in [
        (
            "info",
            sealed::<ChaCha20Poly1305>(kem, b"tee-miner/v2/secret", b""),
        ),
        (
            "associated data",
            sealed::<ChaCha20Poly1305>(kem, info, b"x"),
        ),
        (
            "AES-128-GCM",
            sealed::<hpke::aead::AesGcm128>(kem, info, b""),
        ),
        (
            "kem",
            sealed::<ChaCha20Poly1305>(other_kem.try_into().unwrap(), info, b""),
        ),
    ] {
        let mut secret = good.clone();
        (secret["enc"], secret["ct"]) = (enc, ct);
        sign_secret(&operator, sign, &mut secret);
        println!("{case}");
        assert_error(post_secret(&harness, &secret).await, 400, "bad_secret").await;
    }
    let enc = hex::decode(good["enc"].as_str().unwrap()).unwrap();
    let ct = BASE64.decode(good["ct"].as_str().unwrap()).unwrap();
    let whole: [&[u8]; 9] = [
        b"tee-miner/v1/secret\0",
        &sign,
        &[9],
        b"tool_data",
        &[7],
        b"alpha/x",
        &3u64.to_be_bytes(),
        &enc,
        &ct,
    ];
    let signed = |parts: &[&[u8]]| {
        let mut secret = good.clone();
        let signature = operator.sign(&Sha256::digest(parts.concat()));
        secret["sig"] = json!(hex::encode(signature.to_bytes()));
        secret
    };
    for left_out in [1, 2, 4, 5, 6, 7] {
        let mut parts = whole.to_vec();
        parts.remove(left_out);
        println!("without part {left_out}");
        let answer = post_secret(&harness, &signed(&parts)).await;
        assert_error(answer, 401, "bad_signature").await;
    }
    let mut parts = whole;
    let little = 3u64.to_le_bytes();
    parts[6] = &little;
    assert_error(
        post_secret(&harness, &signed(&parts)).await,
        401,
        "bad_signature",
    )
    .await;
    assert_eq!(harness.status().await["last_seq"], 2);
    let read = harness.tools[0].get("http://localhost/v1/tool/data/x");
    assert_eq!(read.send().await.unwrap().bytes().await.unwrap(), "one");
    assert_eq!(post_secret(&harness, &signed(&whole)).await.status(), 200);
}

/// T §9.2: an owner binding has exactly its fields in their one encoding; every other body is
/// malformed also with a signature over its own values, and binds nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_binding_with_one_wrong_field_is_malformed() {
    let harness = Harness::start().await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let status = harness.status().await;
    let good = owner_binding::signed_operator_request(&owner, &status);
    let put = |body: &Value| {
        harness
            .operator
            .put(harness.operator_url("/v1/operator"))
            .json(body)
            .send()
    };
    let contract = |field: &str, value: Value| {
        let mut contract = good["owner_contract"].clone();
        contract[field] = value;
        ("owner_contract", contract)
    };
    let zeros = json!("00".repeat(32));
    let mut cases = vec![
        ("extra", json!(1)),
        contract("extra", json!(1)),
        ("v", json!(2)),
        ("network", zeros.clone()),
        contract("dapp_id", zeros.clone()),
        contract("account_id", zeros),
        ("network", json!("AB".repeat(32))),
        ("network", json!(format!("0x{}", "ab".repeat(32)))),
        ("network", json!("a".repeat(63))),
    ];
    let names: Vec<String> = good.as_object().unwrap().keys().cloned().collect();
    assert_eq!(names.len(), 7);
    cases.extend(names.iter().map(|name| (name.as_str(), Value::Null)));
    for (field, value) in cases {
        let mut body = good.clone();
        if value.is_null() {
            body.as_object_mut().unwrap().remove(field);
        } else {
            body[field] = value;
        }
        let text = |value: &Value| value.as_str().map(str::to_owned);
        let hash =
            |value: &Value| text(value).filter(|t| hex::decode(t).is_ok_and(|b| b.len() == 32));
        let parts = [
            &body["network"],
            &body["owner_contract"]["dapp_id"],
            &body["owner_contract"]["account_id"],
        ];
        if field != "owner_sig"
            && names.iter().all(|name| !body[name].is_null())
            && parts.iter().all(|p| hash(p).is_some())
        {
            owner_binding::resign(&owner, &mut body);
        }
        println!("{field}: {body}");
        assert_error(put(&body).await.unwrap(), 400, "malformed").await;
        assert_eq!(harness.status().await["owner_binding"], Value::Null);
    }
    let mut short = good.clone();
    short["owner_sig"] = json!(good["owner_sig"].as_str().unwrap()[..126]);
    assert_error(put(&short).await.unwrap(), 400, "malformed").await;
    assert_eq!(put(&good).await.unwrap().status(), 200);
}

/// T §9.2: the owner signs the SHA-256 of the 220 bytes with the zero byte after the tag and
/// `dapp_id` before `account_id`; a signature over another form binds nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_signature_over_another_form_binds_nobody() {
    let harness = Harness::start().await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let status = harness.status().await;
    let good = owner_binding::signed_operator_request(&owner, &status);
    let field = |value: &Value| hex::decode(value.as_str().unwrap()).unwrap();
    let network = field(&good["network"]);
    let dapp = field(&good["owner_contract"]["dapp_id"]);
    let account = field(&good["owner_contract"]["account_id"]);
    assert!(network != dapp && dapp != account);
    let rest = [&good["owner_pubkey"], &good["miner_pubkey"], &good["nonce"]]
        .map(field)
        .concat();
    let form = |tag: &[u8], first: &[u8], second: &[u8]| {
        [tag, &[1], &network, first, second, &rest].concat()
    };
    let tag = b"tee-miner/v1/owner-binding\0";
    let whole = form(tag, &dapp, &account);
    assert_eq!(whole.len(), 220);
    let swapped = Sha256::digest(form(tag, &account, &dapp));
    let unterminated = Sha256::digest(form(&tag[..26], &dapp, &account));
    let digest = Sha256::digest(&whole);
    for (signed, status) in [
        (&swapped[..], 401),
        (&unterminated, 401),
        (&whole, 401),
        (&digest, 200),
    ] {
        let mut body = good.clone();
        body["owner_sig"] = json!(hex::encode(owner.sign(signed).to_bytes()));
        let request = harness.operator.put(harness.operator_url("/v1/operator"));
        let answer = request.json(&body).send().await.unwrap();
        if status == 401 {
            assert_error(answer, 401, "bad_signature").await;
            assert_eq!(harness.status().await["owner_binding"], Value::Null);
        } else {
            assert_eq!(answer.status(), 200);
        }
    }
}

/// T §10.5: a tool key takes any 32 bytes under a name of the grammar, replaces the former one, and
/// is never deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tool_key_takes_any_32_bytes_under_a_name_of_the_grammar() {
    let harness = Harness::start().await;
    let url = |name: &str| format!("http://localhost/v1/tool/keys/{name}");
    let put = |name: &str, body: Value| harness.tools[0].put(url(name)).json(&body).send();
    for value in ["41".repeat(32), "42".repeat(32), "00".repeat(32)] {
        let answer = put("x_1", json!({"value":value})).await.unwrap();
        assert_eq!(answer.status(), 200);
        let answer: Value = answer.json().await.unwrap();
        let status = harness.status().await;
        assert_eq!(
            status["key_manifest"]["tools"]["alpha"],
            json!({"x_1":value})
        );
        let manifest = serde_json::to_vec(&status["key_manifest"]).unwrap();
        assert_eq!(
            answer["key_manifest_hash"],
            hex::encode(Sha256::digest(manifest))
        );
    }
    let good = json!({"value":"41".repeat(32)});
    for (name, body) in [
        ("X", good.clone()),
        (&*"a".repeat(33), good.clone()),
        ("x_1", json!({"value":"41".repeat(31)})),
        ("x_1", json!({"value":"41".repeat(32), "extra":1})),
    ] {
        assert_error(put(name, body).await.unwrap(), 400, "malformed").await;
    }
    let gone = harness.tools[0].delete(url("x_1")).send().await.unwrap();
    assert_error(gone, 404, "not_found").await;
    let status = harness.status().await;
    assert_eq!(
        status["key_manifest"]["tools"]["alpha"],
        json!({"x_1":"00".repeat(32)})
    );
}

/// T §10.6, step 1: `profile`, `model` and `context` are required, the model and the endpoint are
/// exact, `stream` is `true` or `false`, and the body is one JSON object; no refusal reaches the
/// provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inference_with_one_wrong_part_is_refused_before_the_provider() {
    let harness = Harness::start().await;
    harness.activate().await;
    let context = "31".repeat(32);
    let object = r#"{"messages":[],"scenario":"success"}"#;
    let whole = format!("profile={DUMMY}&model=canonical&context={context}");
    let query = |profile: &str, model: &str, context: &str| {
        format!("profile={profile}&model={model}&context={context}")
    };
    let send = |query: String, body: &'static str| {
        harness.tools[0]
            .post(format!("http://localhost/v1/infer?{query}"))
            .header("content-type", "application/json")
            .body(body)
            .send()
    };
    for (query, body, status, code) in [
        (
            format!("model=canonical&context={context}"),
            object,
            400,
            "malformed",
        ),
        (
            format!("profile={DUMMY}&context={context}"),
            object,
            400,
            "malformed",
        ),
        (
            format!("profile={DUMMY}&model=canonical"),
            object,
            400,
            "malformed",
        ),
        (
            query("https://other.test/v1", "canonical", &context),
            object,
            404,
            "not_found",
        ),
        (
            query(DUMMY, "Canonical", &context),
            object,
            422,
            "model_not_enabled",
        ),
        (
            query(DUMMY, "canonical", &context[..63]),
            object,
            400,
            "malformed",
        ),
        (
            query(DUMMY, "canonical", &format!("{context}3")),
            object,
            400,
            "malformed",
        ),
        (
            query(DUMMY, "canonical", &format!("{}g", &context[..63])),
            object,
            400,
            "malformed",
        ),
        (
            query("https://dummy.test/v1?x=1", "canonical", &context),
            object,
            404,
            "not_found",
        ),
        (format!("{whole}&stream=1"), object, 400, "malformed"),
        (whole.clone(), "[]", 400, "malformed"),
        (whole.clone(), "{", 400, "malformed"),
    ] {
        println!("{query} {body}");
        let response = send(query, body).await.unwrap();
        assert!(!response.headers().contains_key("miner-request-id"));
        infer_refusal(response, status, code).await;
    }
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 0);
    let answer = send(format!("{whole}&stream=true"), object).await.unwrap();
    assert_eq!(answer.status(), 200);
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 1);
}

/// T §8.1 and §9.4: `seq` is a whole JSON number, and the owner's signature has a reduced S. A
/// refused secret leaves `last_seq` as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_with_another_form_of_seq_or_signature_is_refused() {
    let harness = Harness::start().await;
    let (operator, sign, kem) = harness.discover().await;
    let good = secret_request(&operator, sign, kem, "tool_data", "alpha/x", 2, b"one");
    for seq in [json!(2.0), json!("2")] {
        let mut secret = good.clone();
        secret["seq"] = seq;
        assert_error(post_secret(&harness, &secret).await, 400, "malformed").await;
    }
    let signature = hex::decode(good["sig"].as_str().unwrap()).unwrap();
    let mut secret = good.clone();
    secret["sig"] = json!(hex::encode(non_canonical(signature.try_into().unwrap())));
    let answer = post_secret(&harness, &secret).await;
    assert_error(answer, 401, "bad_signature").await;
    assert_eq!(harness.status().await["last_seq"], 1);
    assert_eq!(post_secret(&harness, &good).await.status(), 200);
    assert_eq!(harness.status().await["last_seq"], 2);
}

/// T §8.1: arrays and objects nest at most 127 deep, the outer object counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_nested_128_deep_is_malformed() {
    let harness = Harness::start().await;
    harness.activate().await;
    let send = |arrays: usize| {
        let nested = (1..arrays).fold(json!([]), |inner, _| json!([inner]));
        let context = hex::encode([0x7d; 32]);
        harness.tools[0]
            .post(format!(
                "http://localhost/v1/infer?profile={DUMMY}&model=canonical&context={context}&stream=true"
            ))
            .json(&json!({"messages":[], "scenario":"success", "nested":nested}))
            .send()
    };
    infer_refusal(send(127).await.unwrap(), 400, "malformed").await;
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 0);
    assert_eq!(send(126).await.unwrap().status(), 200);
    assert_eq!(harness.provider.inference_count.load(Ordering::SeqCst), 1);
    let nested = (1..127).fold(json!([]), |inner, _| json!([inner]));
    let answer = post_secret(&harness, &json!({ "seq": nested })).await;
    assert_error(answer, 400, "malformed").await;
    assert_eq!(harness.status().await["last_seq"], 2);
}
