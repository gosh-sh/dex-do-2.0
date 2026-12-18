//! Independent contract for `POST /v1/sandbox/sign` (GOSH Sandbox §4 SBC3,
//! GOSH Sandbox Interfaces §4.1, canon change C4.1), frozen before the route exists.
//! All keys and records here are local test values, never hardware trust.

use super::*;
use axum::{
    body::{to_bytes, Body},
    Router,
};
use sandbox_records::{
    canon::Origin, sbc3, AppraisalView, Artifacts, Assignment, AttestationOpening, Boot, BootKey,
    Decision, Delivery, DeliveryEvidence, LeaseDelivered, NetworkRelease, OrderInit, Placement,
    Profile, Record, ReferralPolicy, RekeyAuthorization, RekeyStart, Session, SessionInference,
    Terms, TermsInference,
};
use tower::ServiceExt;

const NETWORK: [u8; 32] = [0x41; 32];
const LEASE: [u8; 64] = [0x52; 64];

fn ed(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn release(network: [u8; 32]) -> NetworkRelease {
    let mut vector = [0u8; sandbox_records::sbc3::VECTOR_LEN];
    vector[288..].fill(10);
    NetworkRelease {
        network,
        market_package_vector: vector,
        service_package: [3; 32],
        order_package: [4; 32],
        sponsor: [0; 64],
        order_selected_code_id: [5; 32],
        order_code_hash: [6; 32],
        order_descriptor_hash: [7; 32],
    }
}

fn seller_wallet() -> [u8; 64] {
    release(NETWORK)
        .seller_wallet(&ed(9).verifying_key().to_bytes())
        .unwrap()
}

struct Sign {
    miner: Arc<Miner>,
    sandbox: Router,
    seller: Router,
}

async fn call(router: &Router, method: &str, path: &str, body: Vec<u8>) -> (u16, Value) {
    let request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A miner with the sandbox and seller tools; optionally owner-bound, with the seller
/// wallet key and the NetworkRelease release input installed.
async fn setup(bind: bool, wallet: bool, network_release: Option<NetworkRelease>) -> Sign {
    let profiles = json!({"v":1,"profiles":{"dummy":{
        "plugin":"dummy", "origins":{"api":"https://localhost:1"},
        "params":{}, "request_overrides":{"models":null}, "max_concurrent":1,
        "data_policy":"unspecified",
        "models":{"canonical":{"provider_model":"provider/model", "reported":["provider/model"]}}
    }}});
    let miner = Miner::new_for_test(
        &serde_json::to_vec(&profiles).unwrap(),
        vec!["sandbox".to_owned(), "seller".to_owned()],
        vec![Box::new(DummyPlugin(Arc::new(ProviderState::default())))],
        Arc::new(MockAttestor::default()),
        reqwest::Client::new(),
    )
    .unwrap();
    if let Some(network_release) = network_release {
        miner.set_network_release(network_release);
    }
    let operator = miner.clone().operator_router();
    if bind {
        let (_, status) = call(&operator, "GET", "/v1/status", Vec::new()).await;
        let request = super::owner_binding::signed_operator_request(&ed(1), &status);
        let (code, _) = call(
            &operator,
            "PUT",
            "/v1/operator",
            serde_json::to_vec(&request).unwrap(),
        )
        .await;
        assert_eq!(code, 200);
    }
    let seller = miner.clone().tool_router("seller");
    if wallet {
        let body = json!({"value":hex::encode(ed(9).verifying_key().to_bytes())});
        let (code, _) = call(
            &seller,
            "PUT",
            "/v1/tool/keys/wallet_ed25519",
            serde_json::to_vec(&body).unwrap(),
        )
        .await;
        assert_eq!(code, 200);
    }
    Sign {
        sandbox: miner.clone().tool_router("sandbox"),
        seller,
        miner,
    }
}

async fn ready() -> Sign {
    setup(true, true, Some(release(NETWORK))).await
}

/// The canonical request bytes: members in sorted order, no whitespace.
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

struct AssignInput {
    allocation: [u8; 32],
    boot_sha256: [u8; 32],
    terms_sha256: [u8; 32],
    challenge: [u8; 32],
    parent_addresses: Vec<String>,
    co_signer: SigningKey,
}

fn assign_input() -> AssignInput {
    AssignInput {
        allocation: [0x61; 32],
        boot_sha256: [0x62; 32],
        terms_sha256: [0x63; 32],
        challenge: [0x64; 32],
        parent_addresses: vec!["198.51.100.7".into(), "2001:db8::7".into()],
        co_signer: ed(7),
    }
}

fn assignment(input: &AssignInput) -> Assignment {
    Assignment {
        network: NETWORK,
        allocation: input.allocation,
        boot_sha256: input.boot_sha256,
        lease: LEASE,
        terms_sha256: input.terms_sha256,
        challenge: input.challenge,
        seller_wallet: seller_wallet(),
        parent_addresses: input.parent_addresses.clone(),
    }
}

fn assign_data(input: &AssignInput, signature: [u8; 64]) -> Vec<u8> {
    format!(
        "{{\"allocation\":\"{}\",\"assignment_pubkey\":\"{}\",\"assignment_signature\":\"{}\",\"boot_sha256\":\"{}\",\"challenge\":\"{}\",\"parent_addresses\":{},\"terms_sha256\":\"{}\"}}",
        hex::encode(input.allocation),
        hex::encode(input.co_signer.verifying_key().to_bytes()),
        hex::encode(signature),
        hex::encode(input.boot_sha256),
        hex::encode(input.challenge),
        serde_json::to_string(&input.parent_addresses).unwrap(),
        hex::encode(input.terms_sha256),
    )
    .into_bytes()
}

fn co_signature(input: &AssignInput) -> [u8; 64] {
    input.co_signer.sign(&assignment(input).sha256()).to_bytes()
}

fn miner_key(sign: &Sign) -> VerifyingKey {
    VerifyingKey::from_bytes(&sign.miner.keys.sign_public).unwrap()
}

#[tokio::test]
async fn assignment_signs_the_reconstructed_canonical_assignment() {
    let s = ready().await;
    let input = assign_input();
    let body = request(
        "ASSIGNMENT",
        &LEASE,
        &assign_data(&input, co_signature(&input)),
    );
    let (status, answer) = call(&s.sandbox, "POST", "/v1/sandbox/sign", body).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer.as_object().unwrap().len(), 1);
    let signature =
        Signature::from_slice(&hex::decode(answer["signature"].as_str().unwrap()).unwrap())
            .unwrap();
    let digest = assignment(&input).sha256();
    miner_key(&s).verify_strict(&digest, &signature).unwrap();
    // The digest is H(Assignment) with the installed network and seller wallet and
    // the destination as lease, never a caller-chosen digest.
    let mut other = assignment(&input);
    other.seller_wallet = [0; 64];
    assert!(miner_key(&s)
        .verify_strict(&other.sha256(), &signature)
        .is_err());
}

#[tokio::test]
async fn assignment_with_a_wrong_co_signature_is_refused() {
    let s = ready().await;
    let input = assign_input();
    let mut bad = co_signature(&input);
    bad[0] ^= 1;
    for data in [
        assign_data(&input, bad),
        // Signed for another lease.
        assign_data(&input, {
            let mut a = assignment(&input);
            a.lease = [0x53; 64];
            input.co_signer.sign(&a.sha256()).to_bytes()
        }),
        // Interfaces §2: the co-signed parent_addresses altered in the request.
        assign_data(
            &AssignInput {
                parent_addresses: vec!["198.51.100.8".into()],
                ..assign_input()
            },
            co_signature(&input),
        ),
    ] {
        let (status, answer) = call(
            &s.sandbox,
            "POST",
            "/v1/sandbox/sign",
            request("ASSIGNMENT", &LEASE, &data),
        )
        .await;
        assert_eq!(status, 401);
        error_body(&answer, "bad_signature");
    }
}

fn session(seller_wallet: [u8; 64], network: [u8; 32], lease: [u8; 64]) -> Session {
    let profile = Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 8192,
    };
    Session {
        network,
        lease,
        terms_sha256: [0x63; 32],
        seller_wallet,
        parent_identity_sha256: [0x65; 32],
        daughter_release: [0x66; 32],
        boot_sha256: [0x62; 32],
        assignment_sha256: [0x67; 32],
        profile,
        observed_resources: profile,
        artifacts: Artifacts {
            rootfs_sha256: [1; 32],
            runsc_sha256: [2; 32],
            enforcement_sha256: [3; 32],
        },
        accounting_pubkey: ed(11).verifying_key().to_bytes(),
        tls_spki_sha256: [13; 32],
        endpoint: Origin::parse("https://203.0.113.7:8700").unwrap(),
        inference: None,
    }
}

fn delivery(manifest: Session) -> Delivery {
    Delivery {
        manifest,
        attestation_challenge: [0x71; 32],
        evidence_sha256: [0x72; 32],
    }
}

/// The former data-only LEASE_DELIVERED form, which Security Protocol S4 replaces.
fn delivered_data(delivery: &Delivery) -> Vec<u8> {
    let mut out = b"{\"delivery\":".to_vec();
    out.extend_from_slice(&delivery.to_canonical());
    out.push(b'}');
    out
}

/// Security Protocol S4: a consistent LEASE_DELIVERED of the test miner `s` for an order whose
/// decision checkpoint is `checkpoint_time`, and its destination.
fn lease_delivered(s: &Sign, checkpoint_time: u64) -> (LeaseDelivered, [u8; 64]) {
    lease_delivered_for(s, checkpoint_time, seller_wallet())
}

/// The typed LEASE_DELIVERED data of an order whose Terms select `selected`, every hash and the
/// order address consistent with those Terms.
fn lease_delivered_for(
    s: &Sign,
    checkpoint_time: u64,
    selected: [u8; 64],
) -> (LeaseDelivered, [u8; 64]) {
    lease_delivered_with(s, checkpoint_time, selected, None)
}

/// As `lease_delivered_for`, with the Terms' native inference: the Session then names the
/// inference wallet key and H(Terms.inference_policy), and the evidence its wallet Init.
fn lease_delivered_with(
    s: &Sign,
    checkpoint_time: u64,
    selected: [u8; 64],
    inference: Option<TermsInference>,
) -> (LeaseDelivered, [u8; 64]) {
    let now = crate::now() / 1000;
    let order_init = OrderInit {
        network: NETWORK,
        market_package_vector: release(NETWORK).market_package_vector,
        terms: Terms {
            customer_pubkey: ed(21).verifying_key().to_bytes(),
            profile: Profile {
                vcpu: 2,
                ram_mib: 4096,
                disk_mib: 8192,
            },
            minutes: 60,
            price_per_minute: 5,
            access_key: ed(22).verifying_key().to_bytes(),
            byop: false,
            seller_wallet: selected,
            inference,
            referral_policy: ReferralPolicy { covered: false },
        },
    };
    let lease_nonce = [0x23; 32];
    let order_init_hash = sandbox_records::crypto::blake3(&order_init.to_canonical());
    let lease = sbc3::order_address(
        &release(NETWORK).order_package,
        &order_init.terms.customer_pubkey,
        &lease_nonce,
        &order_init_hash,
    );
    let mut registration = [0u8; sbc3::REGISTRATION_LEN];
    registration[..32].copy_from_slice(&s.miner.keys.sign_public);
    registration[32..64].fill(13);
    registration[64] = 2;
    registration[65..97].fill(8);
    registration[97..105].copy_from_slice(&(now - 7200).to_le_bytes());
    registration[105..].copy_from_slice(&(now + 7200).to_le_bytes());
    let mut manifest = session(seller_wallet(), NETWORK, lease);
    manifest.terms_sha256 = order_init.terms.sha256();
    manifest.inference =
        order_init
            .terms
            .inference_policy_sha256()
            .map(|policy| SessionInference {
                buyer_wallet_pubkey: ed(14).verifying_key().to_bytes(),
                recovery_capsule_sha256: [0x15; 32],
                inference_policy_sha256: policy,
            });
    manifest.parent_identity_sha256 = sbc3::Registration(registration).identity_sha256();
    let evidence = DeliveryEvidence {
        boot: AttestationOpening {
            record: Boot {
                network: NETWORK,
                placement: Placement::Vlek {
                    hosting_profile_sha256: [0x9d; 32],
                    csp_id: vec![1, 2],
                    allocation_id: b"alloc-1".to_vec(),
                },
                daughter_release: [0x66; 32],
                profile: manifest.profile,
                tls_spki_sha256: [13; 32],
                endpoint: Origin::parse("https://203.0.113.7:8700").unwrap(),
                key: BootKey::AssignmentPubkey(ed(24).verifying_key().to_bytes()),
            },
            challenge: [0x25; 32],
            evidence: vec![1],
            collateral: vec![vec![2]],
        },
        boot_view: AppraisalView {
            decision_block: [0x2d; 32],
            policies: vec![],
            admissions: vec![],
        },
        assignment: Assignment {
            network: NETWORK,
            allocation: [0x26; 32],
            boot_sha256: [0x62; 32],
            lease,
            terms_sha256: manifest.terms_sha256,
            challenge: [0x27; 32],
            seller_wallet: seller_wallet(),
            parent_addresses: Vec::new(),
        },
        parent_signature: [0x28; 64],
        assignment_signature: [0x29; 64],
        session: AttestationOpening {
            record: manifest.clone(),
            challenge: [0x71; 32],
            evidence: vec![3],
            collateral: vec![vec![4]],
        },
        // Extensions X12: the Session's view is of the decision's block.
        session_view: AppraisalView {
            decision_block: [0x2a; 32],
            policies: vec![],
            admissions: vec![],
        },
        buyer_wallet_init: manifest.inference.map(|_| sandbox_records::Checkpoint {
            block_id: [0x2b; 32],
            transaction_id: [0x2c; 32],
            event_index: 1,
        }),
        module: None,
    };
    let delivery = Delivery {
        manifest,
        attestation_challenge: [0x71; 32],
        evidence_sha256: evidence.sha256(),
    };
    let decision = Decision {
        block_id: [0x2a; 32],
        order_init_hash,
        terms_sha256: order_init.terms.sha256(),
        checkpoint_time,
        authority_until: now + 3600,
        registration,
    };
    let data = LeaseDelivered {
        decision,
        order_init,
        lease_nonce,
        delivery,
        evidence,
    };
    (data, lease)
}

async fn sign_delivered(s: &Sign, data: &LeaseDelivered, lease: &[u8; 64]) -> (u16, Value) {
    let body = request("LEASE_DELIVERED", lease, &data.to_canonical());
    call(&s.sandbox, "POST", "/v1/sandbox/sign", body).await
}

/// S3, S4: the certificate is the exact SBC3 kind 1 over the Delivery; its `issued_at` is the
/// decision checkpoint's block time, also when the miner's clock is an hour ahead of it.
#[tokio::test]
async fn lease_delivered_is_the_exact_sbc3_kind_1_certificate() {
    let s = ready().await;
    let checkpoint = crate::now() / 1000 - 3600;
    let (data, lease) = lease_delivered(&s, checkpoint);
    let (status, answer) = sign_delivered(&s, &data, &lease).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer.as_object().unwrap().len(), 1);
    let bytes = hex::decode(answer["certificate"].as_str().unwrap()).unwrap();
    assert_eq!(bytes.len(), 187);
    let certificate = sbc3::Certificate::parse(&bytes).unwrap();
    let preimage = certificate.preimage;
    assert_eq!(&bytes[..4], b"SBC3");
    assert_eq!(preimage.kind, 1);
    assert_eq!(&bytes[37..45], &[0; 8], "subject zero");
    assert_eq!(
        preimage.scope,
        sbc3::scope(&NETWORK, &lease, &seller_wallet())
    );
    assert_eq!(preimage.digest, data.delivery.sha256());
    assert_eq!(preimage.aux, ed(9).verifying_key().to_bytes());
    assert_eq!(preimage.issued_at, checkpoint);
    assert!(certificate.verify(&s.miner.keys.sign_public));
}

/// S4: a Decision whose block, order, Terms, registration or Session view does not bind the typed data is
/// malformed; a checkpoint time outside registration.issued_at <= checkpoint_time <= now <
/// authority_until <= registration.expires_at is not ready.
#[tokio::test]
async fn a_lease_delivered_decision_that_does_not_hold_is_refused() {
    let s = ready().await;
    let now = crate::now() / 1000;
    let (good, lease) = lease_delivered(&s, now - 60);
    type Edit = fn(&mut LeaseDelivered);
    let edits: [(Edit, u16); 9] = [
        (|d| d.decision.order_init_hash[0] ^= 1, 400),
        // Extensions X12: a Session view of another block than the decision's.
        (
            |d| {
                d.evidence.session_view.decision_block[0] ^= 1;
                d.delivery.evidence_sha256 = d.evidence.sha256();
            },
            400,
        ),
        (|d| d.decision.terms_sha256[0] ^= 1, 400),
        (|d| d.lease_nonce[0] ^= 1, 400),
        (|d| d.decision.registration[0] ^= 1, 400),
        (|d| d.evidence.parent_signature[0] ^= 1, 400),
        (
            |d| d.decision.checkpoint_time = crate::now() / 1000 + 600,
            503,
        ),
        (|d| d.decision.checkpoint_time = 0, 503),
        (|d| d.decision.authority_until = crate::now() / 1000, 503),
    ];
    for (edit, expected) in edits {
        let mut data = good.clone();
        edit(&mut data);
        let (status, _) = sign_delivered(&s, &data, &lease).await;
        assert_eq!(status, expected, "{data:?}");
    }
    let (status, _) = sign_delivered(&s, &good, &lease).await;
    assert_eq!(status, 200);
}

/// S4 replaces the data-only form: a LEASE_DELIVERED of {delivery} alone is malformed.
#[tokio::test]
async fn the_former_data_only_lease_delivered_is_refused() {
    let s = ready().await;
    let (data, lease) = lease_delivered(&s, crate::now() / 1000 - 60);
    let body = request("LEASE_DELIVERED", &lease, &delivered_data(&data.delivery));
    let (status, answer) = call(&s.sandbox, "POST", "/v1/sandbox/sign", body).await;
    assert_eq!(status, 400);
    error_body(&answer, "malformed");
}

#[tokio::test]
async fn lease_delivered_of_an_inference_order_binds_its_policy() {
    let s = ready().await;
    let inference = TermsInference {
        recovery_key: [9; 32],
        inference_policy: sandbox_records::InferencePolicy {
            models: vec!["m".into()],
            providers: vec!["https://api.x.ai/v1".into()],
            max_input_price: 1,
            max_cached_price: 1,
            max_output_price: 1,
            max_total_spend: 1,
            max_tokens_per_request: 1,
            secure_required: false,
            receipt_required: false,
        },
    };
    let checkpoint = crate::now() / 1000 - 60;
    let (good, lease) = lease_delivered_with(&s, checkpoint, seller_wallet(), Some(inference));
    let (status, answer) = sign_delivered(&s, &good, &lease).await;
    assert_eq!(status, 200, "{answer}");
    // Another policy digest in the Session is refused.
    let mut other = good.clone();
    let i = other.delivery.manifest.inference.as_mut().unwrap();
    i.inference_policy_sha256 = [0x16; 32];
    let (status, answer) = sign_delivered(&s, &other, &lease).await;
    assert_eq!(status, 400);
    error_body(&answer, "malformed");
}

#[tokio::test]
async fn lease_delivered_for_another_order_network_or_seller_is_refused() {
    let s = ready().await;
    let (good, lease) = lease_delivered(&s, crate::now() / 1000 - 60);
    // Session.inference must be exactly the Terms' inference (Security Protocol S4).
    let edits: [fn(&mut Session); 4] = [
        |m| m.lease = [0x53; 64],
        |m| m.network = [0x42; 32],
        |m| m.seller_wallet = [0x54; 64],
        |m| {
            m.inference = Some(SessionInference {
                buyer_wallet_pubkey: ed(14).verifying_key().to_bytes(),
                recovery_capsule_sha256: [0x15; 32],
                inference_policy_sha256: [0x16; 32],
            })
        },
    ];
    for edit in edits {
        let mut data = good.clone();
        edit(&mut data.delivery.manifest);
        let (status, answer) = sign_delivered(&s, &data, &lease).await;
        assert_eq!(status, 400);
        error_body(&answer, "malformed");
    }
    // An order whose Terms select another seller is never signed for this one.
    let (other, lease) = lease_delivered_for(&s, crate::now() / 1000 - 60, [0x56; 64]);
    let (status, answer) = sign_delivered(&s, &other, &lease).await;
    assert_eq!(status, 400);
    error_body(&answer, "malformed");
}

#[tokio::test]
async fn account_final_is_unavailable_in_the_base() {
    let s = ready().await;
    let statement = br#"{"beneficiary":"05050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505","buyer_wallet":"06060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606","cap":"4","checkpoint":{"block_id":"0707070707070707070707070707070707070707070707070707070707070707","event_index":"0","transaction_id":"0808080808080808080808080808080808080808080808080808080808080808"},"delivery_sha256":"0404040404040404040404040404040404040404040404040404040404040404","domain":"gosh-sandbox/referral/final","eligible_paid":"2","evidence_sha256":"0909090909090909090909090909090909090909090909090909090909090909","lease":"52525252525252525252525252525252525252525252525252525252525252525252525252525252525252525252525252525252525252525252525252525252","network":"4141414141414141414141414141414141414141414141414141414141414141","policy_version":"1","rate_bps":"5000","terms_sha256":"0303030303030303030303030303030303030303030303030303030303030303"}"#;
    let mut data = b"{\"statement\":".to_vec();
    data.extend_from_slice(statement);
    data.push(b'}');
    let (status, answer) = call(
        &s.sandbox,
        "POST",
        "/v1/sandbox/sign",
        request("ACCOUNT_FINAL", &LEASE, &data),
    )
    .await;
    assert_eq!(status, 503);
    error_body(&answer, "not_ready");
}

#[tokio::test]
async fn malformed_or_noncanonical_requests_are_refused_without_signing() {
    let s = ready().await;
    let input = assign_input();
    let data = assign_data(&input, co_signature(&input));
    let good = request("ASSIGNMENT", &LEASE, &data);
    let text = String::from_utf8(good.clone()).unwrap();
    let mut bad: Vec<Vec<u8>> = vec![
        request("OFFER_READY", &LEASE, &data),
        request("DIGEST", &LEASE, b"{\"digest\":\"00\"}"),
        text.replace("\"subject\":\"0\"", "\"subject\":\"1\"")
            .into_bytes(),
        text.replace("\"subject\":\"0\"", "\"subject\":0")
            .into_bytes(),
        text.replace("\"subject\":\"0\"", "\"subject\":\"00\"")
            .into_bytes(),
        text.replace("{\"data\"", "{ \"data\"").into_bytes(),
        text.replacen('}', ",\"x\":1}", 1).into_bytes(),
        text.replace(",\"subject\":\"0\"", "").into_bytes(),
        text.replace(&hex::encode(LEASE), &hex::encode([0x52u8; 32]))
            .into_bytes(),
        text.to_uppercase().into_bytes(),
        // Interfaces §2: parent_addresses unsorted, or not canonical literals.
        text.replace(
            "\"198.51.100.7\",\"2001:db8::7\"",
            "\"2001:db8::7\",\"198.51.100.7\"",
        )
        .into_bytes(),
        text.replace("2001:db8::7", "2001:db8:0::7").into_bytes(),
        text.replace("198.51.100.7", "198.51.100.07").into_bytes(),
        // Members out of canonical order.
        format!(
            "{{\"kind\":\"ASSIGNMENT\",\"data\":{},\"destination\":\"{}\",\"subject\":\"0\"}}",
            String::from_utf8(data.clone()).unwrap(),
            hex::encode(LEASE)
        )
        .into_bytes(),
        // A Delivery under ASSIGNMENT.
        request(
            "ASSIGNMENT",
            &LEASE,
            &delivered_data(&delivery(session(seller_wallet(), NETWORK, LEASE))),
        ),
        b"[]".to_vec(),
    ];
    // An invalid co-signer key is malformed, not a bad signature.
    let mut zero_key = String::from_utf8(data.clone()).unwrap();
    zero_key = zero_key.replace(
        &hex::encode(input.co_signer.verifying_key().to_bytes()),
        &hex::encode([0u8; 32]),
    );
    bad.push(request("ASSIGNMENT", &LEASE, zero_key.as_bytes()));
    // An unknown member of the request itself, before and after the known ones.
    bad.push(
        text.replacen("{\"data\"", "{\"a\":1,\"data\"", 1)
            .into_bytes(),
    );
    bad.push(format!("{}{}", &text[..text.len() - 1], ",\"z\":1}").into_bytes());
    // LEASE_DELIVERED and ACCOUNT_FINAL data outside their exact canonical forms.
    let delivered = delivered_data(&delivery(session(seller_wallet(), NETWORK, LEASE)));
    let delivered = String::from_utf8(delivered).unwrap();
    for data in [
        delivered.replacen("{\"delivery\":{", "{\"delivery\": {", 1),
        format!("{},\"x\":1}}", &delivered[..delivered.len() - 1]),
        delivered.replacen("\"inference\":false", "\"inference\":0", 1),
    ] {
        bad.push(request("LEASE_DELIVERED", &LEASE, data.as_bytes()));
    }
    bad.push(request("ACCOUNT_FINAL", &LEASE, b"{\"statement\":{}}"));
    for body in bad {
        let (status, answer) = call(&s.sandbox, "POST", "/v1/sandbox/sign", body.clone()).await;
        assert_eq!(status, 400, "{}", String::from_utf8_lossy(&body));
        error_body(&answer, "malformed");
    }
    let (status, _) = call(&s.sandbox, "POST", "/v1/sandbox/sign?x=1", good).await;
    assert_eq!(status, 400);
}

/// GOSH Sandbox Security Protocol S4: a body up to the import-finish bound (section 17)
/// is read; a longer one is refused without being read to its end.
#[tokio::test]
async fn request_body_is_bounded_while_reading() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const CHUNK: usize = 64 * 1024;
    let s = ready().await;
    let bound = crate::handoff::FINISH_BODY;
    for (total, read_all) in [(bound, true), (2 * bound, false)] {
        let pulled = Arc::new(AtomicUsize::new(0));
        let counter = pulled.clone();
        let chunks = (0..total / CHUNK).map(move |_| {
            counter.fetch_add(CHUNK, Ordering::SeqCst);
            Ok::<_, std::io::Error>(bytes::Bytes::from(vec![b' '; CHUNK]))
        });
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/sandbox/sign")
            .header("content-type", "application/json")
            .body(Body::from_stream(futures_util::stream::iter(chunks)))
            .unwrap();
        let response = s.sandbox.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status().as_u16(), 400);
        let pulled = pulled.load(Ordering::SeqCst);
        if read_all {
            assert_eq!(pulled, bound);
        } else {
            assert!(pulled <= bound + CHUNK, "pulled {pulled}");
        }
    }
}

#[tokio::test]
async fn the_route_exists_only_on_the_sandbox_service_socket() {
    let s = ready().await;
    let input = assign_input();
    let body = request(
        "ASSIGNMENT",
        &LEASE,
        &assign_data(&input, co_signature(&input)),
    );
    let (status, answer) = call(&s.seller, "POST", "/v1/sandbox/sign", body.clone()).await;
    assert_eq!(status, 404);
    error_body(&answer, "not_found");
    let operator = s.miner.clone().operator_router();
    let (status, _) = call(&operator, "POST", "/v1/sandbox/sign", body.clone()).await;
    assert_eq!(status, 404);
    let (status, _) = call(&s.sandbox, "GET", "/v1/sandbox/sign", Vec::new()).await;
    assert_eq!(status, 404);
    // Qualification is a seller tool route (X6, C7.1), never on the Sandbox service socket.
    let (status, _) = call(&s.sandbox, "POST", "/v1/sandbox/qualify", b"{}".to_vec()).await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn missing_binding_wallet_or_network_release_is_not_ready() {
    let input = assign_input();
    let body = request(
        "ASSIGNMENT",
        &LEASE,
        &assign_data(&input, co_signature(&input)),
    );
    for s in [
        setup(false, true, Some(release(NETWORK))).await,
        setup(true, false, Some(release(NETWORK))).await,
        setup(true, true, None).await,
        // A release input for another network than the owner binding.
        setup(true, true, Some(release([0x42; 32]))).await,
    ] {
        let (status, answer) = call(&s.sandbox, "POST", "/v1/sandbox/sign", body.clone()).await;
        assert_eq!(status, 503);
        error_body(&answer, "not_ready");
    }
}

/// Extensions X12: the REKEY_AUTHORIZE data of the first successor of a delivery that the test
/// miner `s` certified: the original stamped carrier, the Delivery, fresh openings of the
/// candidate key `spki` and the authorization naming them.
#[derive(Clone)]
struct RekeyParts {
    authorization: RekeyAuthorization,
    boot: AttestationOpening<Boot>,
    carrier: Vec<u8>,
    delivery: Delivery,
    session: AttestationOpening<Session>,
}

impl RekeyParts {
    /// The canonical data object, members in sorted order.
    fn encode(&self) -> Vec<u8> {
        let mut o = b"{\"authorization\":".to_vec();
        o.extend_from_slice(&self.authorization.to_canonical());
        o.extend_from_slice(b",\"boot\":");
        o.extend_from_slice(&self.boot.to_canonical());
        o.extend_from_slice(
            format!(",\"certificate\":\"{}\"", hex::encode(&self.carrier)).as_bytes(),
        );
        o.extend_from_slice(b",\"delivery\":");
        o.extend_from_slice(&self.delivery.to_canonical());
        o.extend_from_slice(b",\"session\":");
        o.extend_from_slice(&self.session.to_canonical());
        o.push(b'}');
        o
    }
}

async fn rekey_data(s: &Sign, spki: [u8; 32]) -> (RekeyParts, [u8; 64]) {
    let (data, lease) = lease_delivered(s, crate::now() / 1000 - 60);
    let (status, answer) = sign_delivered(s, &data, &lease).await;
    assert_eq!(status, 200, "{answer}");
    let mut carrier = data.decision.registration.to_vec();
    carrier.extend_from_slice(&[0; 8]);
    carrier.extend_from_slice(&hex::decode(answer["certificate"].as_str().unwrap()).unwrap());
    let endpoint = Origin::parse("https://203.0.113.9:8700").unwrap();
    let boot = AttestationOpening {
        record: Boot {
            tls_spki_sha256: spki,
            endpoint,
            ..data.evidence.boot.record.clone()
        },
        challenge: [0x81; 32],
        evidence: vec![5],
        collateral: vec![vec![6]],
    };
    let session = AttestationOpening {
        record: Session {
            boot_sha256: boot.record.sha256(),
            tls_spki_sha256: spki,
            endpoint,
            ..data.delivery.manifest.clone()
        },
        challenge: [0x82; 32],
        evidence: vec![7],
        collateral: vec![vec![8]],
    };
    let view = AppraisalView {
        decision_block: [0x83; 32],
        policies: vec![],
        admissions: vec![],
    };
    let authorization = RekeyAuthorization {
        network: NETWORK,
        lease,
        delivery_sha256: data.delivery.sha256(),
        previous_binding_sha256: data.delivery.sha256(),
        generation: 1,
        candidate_spki_sha256: spki,
        boot_challenge: boot.challenge,
        session_challenge: session.challenge,
        boot_sha256: boot.record.sha256(),
        session_sha256: session.record.sha256(),
        boot_view: view.clone(),
        session_view: view,
        recheck: None,
    };
    let parts = RekeyParts {
        authorization,
        boot,
        carrier,
        delivery: data.delivery,
        session,
    };
    (parts, lease)
}

async fn sign_rekey(s: &Sign, data: &RekeyParts, lease: &[u8; 64]) -> (u16, Value) {
    let body = request("REKEY_AUTHORIZE", lease, &data.encode());
    call(&s.sandbox, "POST", "/v1/sandbox/sign", body).await
}

/// Security Protocol S4 REKEY_AUTHORIZE: the miner signs exactly H(RekeyAuthorization) of the
/// first successor of its own certified delivery, and nothing whose local bindings do not hold.
#[tokio::test]
async fn rekey_authorize_signs_the_typed_authorization_only() {
    let s = ready().await;
    let (data, lease) = rekey_data(&s, [0x31; 32]).await;
    let (status, answer) = sign_rekey(&s, &data, &lease).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer.as_object().unwrap().len(), 1);
    let signature = hex::decode(answer["signature"].as_str().unwrap()).unwrap();
    let signature = ed25519_dalek::Signature::from_slice(&signature).unwrap();
    miner_key(&s)
        .verify_strict(&data.authorization.sha256(), &signature)
        .unwrap();
    // Another destination than the certified order.
    assert_eq!(sign_rekey(&s, &data, &[0x99; 64]).await.0, 400);
    let edits: [fn(&mut RekeyParts); 9] = [
        // A nonzero subject in the stamped carrier.
        |p| p.carrier[sbc3::REGISTRATION_LEN] = 1,
        // The first successor names another predecessor.
        |p| p.authorization.previous_binding_sha256 = [1; 32],
        // Generation zero is the original binding.
        |p| p.authorization.generation = 0,
        // Another challenge than the opening's.
        |p| p.authorization.boot_challenge = [2; 32],
        // Another candidate key than the openings attest.
        |p| p.authorization.candidate_spki_sha256 = [3; 32],
        // Another delivery or lease.
        |p| p.authorization.delivery_sha256 = [4; 32],
        |p| p.authorization.lease = [0x52; 64],
        // Another Boot than the Session commits.
        |p| p.authorization.boot_sha256 = [5; 32],
        // An immutable Session member changed.
        |p| {
            p.session.record.accounting_pubkey = ed(12).verifying_key().to_bytes();
            p.authorization.session_sha256 = p.session.record.sha256();
        },
    ];
    for (n, edit) in edits.iter().enumerate() {
        let mut bad = data.clone();
        edit(&mut bad);
        assert_eq!(sign_rekey(&s, &bad, &lease).await.0, 400, "edit {n}");
    }
    // The candidate keeps the original key.
    let (same, lease_same) = rekey_data(&s, [13; 32]).await;
    assert_eq!(sign_rekey(&s, &same, &lease_same).await.0, 400);
}

/// S4: a carrier stamped by another miner key gives no authorization.
#[tokio::test]
async fn rekey_authorize_needs_the_installed_original_key() {
    let s = ready().await;
    let other = ready().await;
    let (data, lease) = rekey_data(&other, [0x31; 32]).await;
    assert_eq!(sign_rekey(&s, &data, &lease).await.0, 400);
}

/// Interfaces §4.4, Security Protocol S4 REKEY_START: the data {certificate,delivery,start} of
/// a RekeyStart of the order the parts certify.
fn start_data(p: &RekeyParts, start: &RekeyStart) -> Vec<u8> {
    let mut o = format!("{{\"certificate\":\"{}\"", hex::encode(&p.carrier)).into_bytes();
    o.extend_from_slice(b",\"delivery\":");
    o.extend_from_slice(&p.delivery.to_canonical());
    o.extend_from_slice(b",\"start\":");
    o.extend_from_slice(&start.to_canonical());
    o.push(b'}');
    o
}

/// Security Protocol S4 REKEY_START: the miner signs exactly H(RekeyStart) of its own certified
/// delivery's network and order, and nothing for another order, network or miner key.
#[tokio::test]
async fn rekey_start_signs_the_typed_start_only() {
    let s = ready().await;
    let (parts, lease) = rekey_data(&s, [0x31; 32]).await;
    let start = RekeyStart {
        network: NETWORK,
        lease,
        previous_binding_sha256: parts.delivery.sha256(),
        challenge: [0x84; 32],
    };
    let sign = |data: Vec<u8>, lease: [u8; 64]| {
        let body = request("REKEY_START", &lease, &data);
        let sandbox = s.sandbox.clone();
        async move { call(&sandbox, "POST", "/v1/sandbox/sign", body).await }
    };
    let (status, answer) = sign(start_data(&parts, &start), lease).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer.as_object().unwrap().len(), 1);
    let signature = hex::decode(answer["signature"].as_str().unwrap()).unwrap();
    let signature = ed25519_dalek::Signature::from_slice(&signature).unwrap();
    miner_key(&s)
        .verify_strict(&start.sha256(), &signature)
        .unwrap();
    // Another kind name than the data selects.
    let body = request("REKEY_AUTHORIZE", &lease, &start_data(&parts, &start));
    assert_eq!(
        call(&s.sandbox, "POST", "/v1/sandbox/sign", body).await.0,
        400
    );
    // Another destination, lease or network than the certified order.
    assert_eq!(sign(start_data(&parts, &start), [0x99; 64]).await.0, 400);
    let foreign = RekeyStart {
        lease: [0x52; 64],
        ..start
    };
    assert_eq!(sign(start_data(&parts, &foreign), lease).await.0, 400);
    let network = RekeyStart {
        network: [0x53; 32],
        ..start
    };
    assert_eq!(sign(start_data(&parts, &network), lease).await.0, 400);
    // A nonzero subject in the stamped carrier.
    let mut bad = parts.clone();
    bad.carrier[sbc3::REGISTRATION_LEN] = 1;
    assert_eq!(sign(start_data(&bad, &start), lease).await.0, 400);
    // A carrier stamped by another miner key.
    let other = ready().await;
    let (theirs, their_lease) = rekey_data(&other, [0x31; 32]).await;
    let theirs_start = RekeyStart {
        lease: their_lease,
        ..start
    };
    assert_eq!(
        sign(start_data(&theirs, &theirs_start), their_lease)
            .await
            .0,
        400
    );
}
