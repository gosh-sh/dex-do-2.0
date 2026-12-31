//! Independent contract for `POST /v1/sandbox/sign` (GOSH Sandbox §4 SBC3,
//! GOSH Sandbox Interfaces §4.1, Security Protocol S4), frozen before the route exists.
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

mod bindings;

const NETWORK: [u8; 32] = [0x41; 32];
const LEASE: [u8; 64] = [0x52; 64];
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
    release(NETWORK).seller_wallet(&[0x72; 32]).unwrap()
}

struct Sign {
    miner: Arc<Miner>,
    seller: Router,
    /// Another measured tool of the same miner.
    other: Router,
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

/// A miner with the seller tool and another one; optionally owner-bound, with the seller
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
        vec!["other".to_owned(), "seller".to_owned()],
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
    let wallet_key = ("wallet_ed25519", ed(9).verifying_key().to_bytes());
    for (name, key) in [
        ("tls_spki_sha256", SELLER_TLS),
        wallet_key,
        ("wallet_id", [0x72; 32]),
    ] {
        if name != "tls_spki_sha256" && !wallet {
            continue;
        }
        let body = serde_json::to_vec(&json!({"value":hex::encode(key)})).unwrap();
        let path = format!("/v1/tool/keys/{name}");
        assert_eq!(call(&seller, "PUT", &path, body).await.0, 200);
    }
    Sign {
        seller,
        other: miner.clone().tool_router("other"),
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

/// Security Protocol S4: the ASSIGNMENT data {decision,order_init,lease_nonce,boot,challenge,
/// assignment_pubkey,assignment_signature,parent_addresses,salt} of the order and Boot of `data`,
/// with the co-signature of its evidence, and the parent's addresses `list`.
fn assign_data_with(data: &LeaseDelivered, list: &[&str]) -> Vec<u8> {
    let evidence = &data.evidence;
    let text = |record: Vec<u8>| String::from_utf8(record).unwrap();
    format!(
        "{{\"assignment_pubkey\":\"{}\",\"assignment_signature\":\"{}\",\"boot\":{},\"challenge\":\"{}\",\"decision\":{},\"lease_nonce\":\"{}\",\"order_init\":{},\"parent_addresses\":{},\"salt\":\"{}\"}}",
        hex::encode(match evidence.boot.record.placement { Placement::Module{..}=>ed(9), _=>ed(24) }.verifying_key().to_bytes()),
        hex::encode(evidence.assignment_signature),
        text(evidence.boot.record.to_canonical()),
        hex::encode(evidence.assignment.challenge),
        text(data.decision.to_canonical()),
        hex::encode(data.lease_nonce),
        text(data.order_init.to_canonical()),
        serde_json::to_string(list).unwrap(),
        hex::encode(SALT),
    )
    .into_bytes()
}

/// The parent's two addresses of a BYOP order (Interfaces §2).
const ADDRESSES: [&str; 2] = ["192.0.0.9", "2001:1::1"];
/// The salt of their hash.
const SALT: [u8; 32] = [0x5a; 32];

fn addresses_sha256(list: &[&str]) -> [u8; 32] {
    let list: Vec<String> = list.iter().map(|a| a.to_string()).collect();
    sandbox_records::parent_addresses_sha256(&list, &SALT)
}

/// The addresses that the Terms of `data` require (Interfaces §2).
fn listed(data: &LeaseDelivered) -> &'static [&'static str] {
    if data.order_init.order.terms.byop {
        &ADDRESSES
    } else {
        &[]
    }
}

fn assign_data(data: &LeaseDelivered) -> Vec<u8> {
    assign_data_with(data, listed(data))
}

async fn sign_assignment(s: &Sign, data: &LeaseDelivered, lease: &[u8; 64]) -> (u16, Value) {
    sign_listed(s, data, lease, listed(data)).await
}

async fn sign_listed(
    s: &Sign,
    data: &LeaseDelivered,
    lease: &[u8; 64],
    list: &[&str],
) -> (u16, Value) {
    let body = request("ASSIGNMENT", lease, &assign_data_with(data, list));
    call(&s.seller, "POST", "/v1/sandbox/sign", body).await
}

/// Commits the Boot, order and challenge of `data` anew: the Assignment signed by the allocation
/// key and by the test miner `s`, the Session that names both and the evidence digest.
fn bind(s: &Sign, data: &mut LeaseDelivered) {
    let evidence = &mut data.evidence;
    let boot = &evidence.boot.record;
    evidence.assignment.allocation = boot.placement.sha256();
    evidence.assignment.boot_sha256 = boot.sha256();
    let digest = evidence.assignment.sha256();
    evidence.assignment_signature = match evidence.boot.record.placement {
        Placement::Module { .. } => ed(9),
        _ => ed(24),
    }
    .sign(&digest)
    .to_bytes();
    let own = hex::decode(s.miner.keys.sign_digest(&digest)).unwrap();
    evidence.parent_signature = own.try_into().unwrap();
    data.delivery.manifest.boot_sha256 = evidence.assignment.boot_sha256;
    data.delivery.manifest.assignment_sha256 = digest;
    evidence.session.record = data.delivery.manifest.clone();
    data.delivery.evidence_sha256 = evidence.sha256();
}

/// A BYOP order of the test miner `s` with the parent's two signed addresses (Interfaces §2).
fn byop(s: &Sign) -> (LeaseDelivered, [u8; 64]) {
    let terms = Terms {
        byop: true,
        ..terms(seller_wallet(), None)
    };
    let (mut data, lease) = lease_delivered_with(s, crate::now() / 1000 - 60, terms);
    data.evidence.assignment.parent_addresses_sha256 = addresses_sha256(&ADDRESSES);
    bind(s, &mut data);
    (data, lease)
}

fn miner_key(sign: &Sign) -> VerifyingKey {
    VerifyingKey::from_bytes(&sign.miner.keys.sign_public).unwrap()
}

#[tokio::test]
async fn assignment_signs_the_reconstructed_canonical_assignment() {
    let s = ready().await;
    let (data, lease) = byop(&s);
    let (status, answer) = sign_assignment(&s, &data, &lease).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer.as_object().unwrap().len(), 1);
    let signature =
        Signature::from_slice(&hex::decode(answer["signature"].as_str().unwrap()).unwrap())
            .unwrap();
    let assignment = data.evidence.assignment;
    assert!(miner_key(&s)
        .verify_strict(&assignment.sha256(), &signature)
        .is_ok());
    // The digest is H(Assignment) with the installed network and seller wallet and
    // the destination as lease, never a caller-chosen digest.
    let other = Assignment {
        seller_wallet: [0; 64],
        ..assignment
    };
    assert!(miner_key(&s)
        .verify_strict(&other.sha256(), &signature)
        .is_err());
}

#[tokio::test]
async fn assignment_with_a_wrong_co_signature_is_refused() {
    let s = ready().await;
    let (good, lease) = byop(&s);
    let edits: [fn(&mut DeliveryEvidence); 2] = [
        |e| e.assignment_signature[0] ^= 1,
        // Signed for another lease.
        |e| {
            let lease = [0x53; 64];
            let other = Assignment {
                lease,
                ..e.assignment.clone()
            };
            e.assignment_signature = ed(24).sign(&other.sha256()).to_bytes();
        },
    ];
    for edit in edits {
        let mut data = good.clone();
        edit(&mut data.evidence);
        let (status, answer) = sign_assignment(&s, &data, &lease).await;
        assert_eq!(status, 401);
        error_body(&answer, "bad_signature");
    }
    // Interfaces §2: the co-signed hash is that of other addresses than the request's.
    let (status, answer) = sign_listed(&s, &good, &lease, &["192.0.0.10"]).await;
    assert_eq!(status, 401);
    error_body(&answer, "bad_signature");
    // Then that of another salt.
    let data = String::from_utf8(assign_data(&good)).unwrap();
    let data = data.replace(&hex::encode(SALT), &hex::encode([0x5b; 32]));
    let body = request("ASSIGNMENT", &lease, data.as_bytes());
    let (status, answer) = call(&s.seller, "POST", "/v1/sandbox/sign", body).await;
    assert_eq!(status, 401);
    error_body(&answer, "bad_signature");
}

/// Security Protocol S4: the core signs an ASSIGNMENT only when the order, its Decision, the
/// registration and the Boot bind it: each other value is malformed, and an authority that does
/// not hold now is not ready.
#[tokio::test]
async fn an_assignment_whose_order_decision_or_boot_does_not_bind_it_is_refused() {
    let s = ready().await;
    let (good, lease) = byop(&s);
    type Edit = fn(&mut LeaseDelivered);
    let edits: [(Edit, u16); 13] = [
        (|d| d.decision.order_init_hash[0] ^= 1, 400),
        (|d| d.decision.terms_sha256[0] ^= 1, 400),
        (|d| d.lease_nonce[0] ^= 1, 400),
        (|d| d.order_init.order.terms.seconds += 1, 400),
        // Another miner key, then another TLS key of the seller, in the registration.
        (|d| d.decision.registration[0] ^= 1, 400),
        (|d| d.decision.registration[32] ^= 1, 400),
        // A Boot of another network, of another profile and of another allocation key.
        (|d| d.evidence.boot.record.network = [0x42; 32], 400),
        (|d| d.evidence.boot.record.profile.vcpu += 1, 400),
        (
            |d| {
                let other = ed(25).verifying_key().to_bytes();
                d.evidence.boot.record.key = BootKey::AssignmentPubkey(other);
            },
            400,
        ),
        (
            |d| d.decision.checkpoint_time = crate::now() / 1000 + 600,
            503,
        ),
        (|d| d.decision.checkpoint_time = 0, 503),
        (|d| d.decision.authority_until = crate::now() / 1000, 503),
        (|d| d.decision.authority_until = u64::MAX, 503),
    ];
    for (n, (edit, expected)) in edits.into_iter().enumerate() {
        let mut data = good.clone();
        edit(&mut data);
        bind(&s, &mut data);
        let (status, _) = sign_assignment(&s, &data, &lease).await;
        assert_eq!(status, expected, "edit {n}");
    }
    // Interfaces §2 "public IP literal": BYOP without the parent's addresses and with a private
    // one among them, and the parent's addresses in an order that is not BYOP.
    let own = terms(seller_wallet(), None);
    let own = lease_delivered_with(&s, crate::now() / 1000 - 60, own);
    for ((mut data, lease), list) in [
        ((good.clone(), lease), &[][..]),
        ((good.clone(), lease), &["10.0.0.1", "192.0.0.9"]),
        (own, &["192.0.0.9"]),
    ] {
        data.evidence.assignment.parent_addresses_sha256 = addresses_sha256(list);
        bind(&s, &mut data);
        let (status, _) = sign_listed(&s, &data, &lease, list).await;
        assert_eq!(status, 400, "{list:?}");
    }
    // "The W3/G12 TLS field is NOT the core's top-level HTTPS TLS digest".
    let mut own_tls = good.clone();
    let digest = s.miner.tls_identity().spki_sha256();
    own_tls.decision.registration[32..64].copy_from_slice(&digest);
    assert_eq!(sign_assignment(&s, &own_tls, &lease).await.0, 400);
    assert_eq!(sign_assignment(&s, &good, &lease).await.0, 200);
}

/// Security Protocol S4: a module Boot names no assignment key; its co-signer is the key of the
/// ordering wallet of its placement.
#[tokio::test]
async fn a_module_assignment_is_co_signed_by_its_ordering_wallet_key() {
    let s = ready().await;
    let (good, lease) = byop(&s);
    let wallet = |seed| {
        let key = [seed; 32];
        release(NETWORK).seller_wallet(&key).unwrap()
    };
    for (ordering_wallet, expected) in [(wallet(25), 400), (seller_wallet(), 200)] {
        let mut data = good.clone();
        let boot = &mut data.evidence.boot.record;
        boot.key = BootKey::MachineIdSha256([0x31; 32]);
        boot.placement = Placement::Module {
            module_operator: [0x32; 32],
            order: 7,
            ordering_wallet,
            provider: 1,
            hosting_profile_sha256: [0x9d; 32],
        };
        bind(&s, &mut data);
        assert_eq!(sign_assignment(&s, &data, &lease).await.0, expected);
    }
}

/// GOSH Sandbox §3: the co-signer is the original key of the paid order. The core takes it also after
/// the seller tool has declared the next key of its Wallet, and never a key that the tool has not
/// declared.
#[tokio::test]
async fn a_module_assignment_keeps_the_key_of_its_order_after_a_key_change() {
    for (first, expected) in [(9, 200), (11, 400)] {
        let s = ready().await;
        for seed in [first, 10] {
            let key = hex::encode(ed(seed).verifying_key().to_bytes());
            let body = serde_json::to_vec(&json!({"value":key})).unwrap();
            let path = "/v1/tool/keys/wallet_ed25519";
            // Another tool's key of the same name is not the seller's.
            assert_eq!(call(&s.other, "PUT", path, body.clone()).await.0, 200);
            if seed != 11 {
                assert_eq!(call(&s.seller, "PUT", path, body).await.0, 200);
            }
        }
        let (mut data, lease) = byop(&s);
        let boot = &mut data.evidence.boot.record;
        boot.key = BootKey::MachineIdSha256([0x31; 32]);
        boot.placement = Placement::Module {
            module_operator: [0x32; 32],
            order: 7,
            ordering_wallet: seller_wallet(),
            provider: 1,
            hosting_profile_sha256: [0x9d; 32],
        };
        bind(&s, &mut data);
        let mut body = assign_data(&data);
        if first != 9 {
            let digest = data.evidence.assignment.sha256();
            let text = String::from_utf8(body).unwrap();
            let public = |seed| hex::encode(ed(seed).verifying_key().to_bytes());
            let signed = |seed| hex::encode(ed(seed).sign(&digest).to_bytes());
            let text = text.replace(&public(9), &public(first));
            body = text.replace(&signed(9), &signed(first)).into_bytes();
        }
        let body = request("ASSIGNMENT", &lease, &body);
        let (status, answer) = call(&s.seller, "POST", "/v1/sandbox/sign", body).await;
        assert_eq!(status, expected, "{answer}");
    }
}

/// Security Protocol S4 "A repeat with identical input may return the same signature; conflicting
/// assignment for that order refuses": also under a later Decision the identical Assignment gets
/// the same signature, and one of another challenge or Boot gets none.
#[tokio::test]
async fn the_core_signs_one_assignment_of_an_order() {
    let s = ready().await;
    let (good, lease) = byop(&s);
    let (status, first) = sign_assignment(&s, &good, &lease).await;
    assert_eq!(status, 200, "{first}");
    let edits: [fn(&mut DeliveryEvidence); 2] = [
        |e| e.assignment.challenge = [0x65; 32],
        |e| e.boot.record.tls_spki_sha256 = [0x66; 32],
    ];
    for edit in edits {
        let mut other = good.clone();
        edit(&mut other.evidence);
        bind(&s, &mut other);
        let (status, answer) = sign_assignment(&s, &other, &lease).await;
        assert_eq!(status, 400);
        error_body(&answer, "malformed");
    }
    let mut later = good.clone();
    later.decision.block_id = [0x2e; 32];
    later.decision.checkpoint_time += 1;
    for data in [&good, &later] {
        assert_eq!(
            sign_assignment(&s, data, &lease).await,
            (200, first.clone())
        );
    }
}

/// Security Protocol S4 "Reject missing local record": no certificate for an order whose
/// Assignment this core did not sign, nor for a consistent delivery of another Assignment of it.
#[tokio::test]
async fn a_delivery_needs_the_assignment_that_the_core_signed() {
    let s = ready().await;
    let own = terms(seller_wallet(), None);
    let (good, lease) = lease_delivered_with(&s, crate::now() / 1000 - 60, own);
    let (status, answer) = sign_delivered(&s, &good, &lease).await;
    assert_eq!(status, 503);
    error_body(&answer, "not_ready");
    assert_eq!(sign_assignment(&s, &good, &lease).await.0, 200);
    type Edit = fn(&Sign, &mut LeaseDelivered);
    let edits: [Edit; 5] = [
        |s, d| {
            d.evidence.assignment.challenge = [0x65; 32];
            bind(s, d);
        },
        |s, d| {
            d.evidence.boot.record.tls_spki_sha256 = [0x66; 32];
            bind(s, d);
        },
        // The retained Assignment under other signatures than its own two.
        |_, d| {
            d.evidence.assignment_signature = [0x28; 64];
            d.delivery.evidence_sha256 = d.evidence.sha256();
        },
        |_, d| {
            d.evidence.parent_signature = [0x28; 64];
            d.delivery.evidence_sha256 = d.evidence.sha256();
        },
        // A Session opening that is not the Delivery's.
        |_, d| {
            d.evidence.session.record.accounting_pubkey = ed(12).verifying_key().to_bytes();
            d.delivery.evidence_sha256 = d.evidence.sha256();
        },
    ];
    for (n, edit) in edits.iter().enumerate() {
        let mut data = good.clone();
        edit(&s, &mut data);
        let (status, answer) = sign_delivered(&s, &data, &lease).await;
        // S4: `bad_signature` is the code of an invalid co-signature alone.
        let (code, name) = match n {
            2 => (401, "bad_signature"),
            _ => (400, "malformed"),
        };
        assert_eq!(status, code, "edit {n}");
        error_body(&answer, name);
    }
    // A repeated request after a lost answer gets the same certificate.
    let (status, first) = sign_delivered(&s, &good, &lease).await;
    assert_eq!(status, 200, "{first}");
    assert_eq!(sign_delivered(&s, &good, &lease).await, (200, first));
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
        endpoint: [0x68; 66],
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

/// The former data-only ASSIGNMENT form, which Security Protocol S4 replaces.
fn former_assign_data(data: &LeaseDelivered) -> Vec<u8> {
    let a = &data.evidence.assignment;
    format!(
        "{{\"allocation\":\"{}\",\"assignment_pubkey\":\"{}\",\"assignment_signature\":\"{}\",\"boot_sha256\":\"{}\",\"challenge\":\"{}\",\"parent_addresses\":{},\"terms_sha256\":\"{}\"}}",
        hex::encode(a.allocation),
        hex::encode(ed(24).verifying_key().to_bytes()),
        hex::encode(data.evidence.assignment_signature),
        hex::encode(a.boot_sha256),
        hex::encode(a.challenge),
        serde_json::to_string(listed(data)).unwrap(),
        hex::encode(a.terms_sha256),
    )
    .into_bytes()
}

/// The former data-only LEASE_DELIVERED form, which Security Protocol S4 replaces.
fn delivered_data(delivery: &Delivery) -> Vec<u8> {
    let mut out = b"{\"delivery\":".to_vec();
    out.extend_from_slice(&delivery.to_canonical());
    out.push(b'}');
    out
}

/// Security Protocol S4: a consistent LEASE_DELIVERED of the test miner `s` for an order whose
/// decision checkpoint is `checkpoint_time` and whose Assignment `s` signed, and its destination.
async fn lease_delivered(s: &Sign, checkpoint_time: u64) -> (LeaseDelivered, [u8; 64]) {
    let own = terms(seller_wallet(), None);
    let (data, lease) = lease_delivered_with(s, checkpoint_time, own);
    let (status, answer) = sign_assignment(s, &data, &lease).await;
    assert_eq!(status, 200, "{answer}");
    (data, lease)
}

/// Terms that select the seller wallet `selected`.
fn terms(selected: [u8; 64], inference: Option<TermsInference>) -> Terms {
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
        inference,
        referral_policy: ReferralPolicy { covered: false },
    }
}

/// The typed LEASE_DELIVERED data of an order with `terms`, every hash and the order address
/// consistent with them; with native inference the Session names the inference wallet key and
/// H(Terms.inference_policy), and the evidence its wallet Init.
fn lease_delivered_with(
    s: &Sign,
    checkpoint_time: u64,
    terms: Terms,
) -> (LeaseDelivered, [u8; 64]) {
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
    registration[..32].copy_from_slice(&s.miner.keys.sign_public);
    registration[32..64].copy_from_slice(&SELLER_TLS);
    registration[64] = 2;
    registration[65..97].fill(8);
    registration[97..105].copy_from_slice(&(now - 7200).to_le_bytes());
    registration[105..].copy_from_slice(&(now + 7200).to_le_bytes());
    let mut manifest = session(seller_wallet(), NETWORK, lease);
    manifest.terms_sha256 = order_init.order.terms.sha256();
    manifest.inference = order_init
        .order
        .terms
        .inference_policy_sha256()
        .map(|policy| SessionInference {
            buyer_wallet: sandbox_records::BuyerWalletIdentity::Stable {
                operational_key: ed(14).verifying_key().to_bytes(),
                generation: 1,
                wallet_id: tee_seller::daughter_chain::session_wallet_id(
                    &order_init
                        .funding_wallet
                        .address(&order_init.order)
                        .unwrap(),
                    &lease,
                ),
            },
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
                nonce: [0x69; 32],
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
            allocation: [0; 32],
            boot_sha256: [0; 32],
            lease,
            terms_sha256: manifest.terms_sha256,
            challenge: [0x27; 32],
            seller_wallet: seller_wallet(),
            parent_addresses_sha256: addresses_sha256(&[]),
        },
        parent_signature: [0; 64],
        assignment_signature: [0; 64],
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
        evidence_sha256: [0; 32],
    };
    let decision = Decision {
        block_id: [0x2a; 32],
        order_init_hash,
        terms_sha256: order_init.order.terms.sha256(),
        checkpoint_time,
        authority_until: now + 3600,
        registration,
    };
    let mut data = LeaseDelivered {
        decision,
        order_init,
        lease_nonce,
        delivery,
        evidence,
    };
    bind(s, &mut data);
    (data, lease)
}

async fn sign_delivered(s: &Sign, data: &LeaseDelivered, lease: &[u8; 64]) -> (u16, Value) {
    let body = request("LEASE_DELIVERED", lease, &data.to_canonical());
    call(&s.seller, "POST", "/v1/sandbox/sign", body).await
}

/// S3, S4: the certificate is the exact SBC3 kind 1 over the Delivery; its `issued_at` is the
/// decision checkpoint's block time, also when the miner's clock is an hour ahead of it.
#[tokio::test]
async fn lease_delivered_is_the_exact_sbc3_kind_1_certificate() {
    let s = ready().await;
    let checkpoint = crate::now() / 1000 - 3600;
    let (data, lease) = lease_delivered(&s, checkpoint).await;
    let (status, answer) = sign_delivered(&s, &data, &lease).await;
    assert_eq!(status, 200, "{answer}");
    check_delivery_certificate(&s, &answer, &data.delivery, &lease, checkpoint);
}

fn check_delivery_certificate(
    s: &Sign,
    answer: &Value,
    delivery: &Delivery,
    lease: &[u8; 64],
    checkpoint: u64,
) -> Vec<u8> {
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
        sbc3::scope(&NETWORK, lease, &seller_wallet())
    );
    assert_eq!(preimage.digest, delivery.sha256());
    assert_eq!(preimage.aux, [0x72; 32]);
    assert_eq!(preimage.issued_at, checkpoint);
    assert!(certificate.verify(&s.miner.keys.sign_public));
    bytes
}

/// GOSH Sandbox §4: the core makes no chain calls. Both signatures of a delivery are made on a
/// runtime whose sockets do not work, where an attempt to connect fails.
#[test]
fn the_core_signs_a_delivery_without_a_connection() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let connect = async {
            tokio::net::TcpStream::connect(("127.0.0.1", 1))
                .await
                .is_ok()
        };
        assert!(tokio::spawn(connect).await.unwrap_err().is_panic());
        let s = ready().await;
        let (data, lease) = lease_delivered(&s, crate::now() / 1000).await;
        let (status, answer) = sign_delivered(&s, &data, &lease).await;
        assert_eq!(status, 200, "{answer}");
    });
}

/// T §6.2: once a handoff may have moved the miner's key, the core signs no Assignment, no Delivery
/// and no start or authorization of a rekey with it.
#[tokio::test]
async fn nothing_is_signed_once_a_handoff_may_have_moved_the_key() {
    let s = ready().await;
    let (data, lease) = lease_delivered(&s, crate::now() / 1000).await;
    assert_eq!(sign_assignment(&s, &data, &lease).await.0, 200);
    assert_eq!(sign_delivered(&s, &data, &lease).await.0, 200);
    let (parts, rekeyed) = rekey_data(&s, [0x31; 32]).await;
    let start = RekeyStart {
        network: NETWORK,
        lease: rekeyed,
        previous_binding_sha256: parts.delivery.sha256(),
        challenge: [0x84; 32],
    };
    let start = request("REKEY_START", &rekeyed, &start_data(&parts, &start));
    let sign_start = || call(&s.seller, "POST", "/v1/sandbox/sign", start.clone());
    assert_eq!(sign_start().await.0, 200);
    assert_eq!(sign_rekey(&s, &parts, &rekeyed).await.0, 200);
    s.miner.keys_left().insert([0x5b; 32]);
    for (status, answer) in [
        sign_assignment(&s, &data, &lease).await,
        sign_delivered(&s, &data, &lease).await,
        sign_start().await,
        sign_rekey(&s, &parts, &rekeyed).await,
    ] {
        assert_eq!(status, 503);
        error_body(&answer, "not_ready");
    }
}

/// S4: a Decision whose block, order, Terms, registration or Session view does not bind the typed data is
/// malformed; a checkpoint time outside registration.issued_at <= checkpoint_time <= now <
/// authority_until <= registration.expires_at is not ready.
#[tokio::test]
async fn a_lease_delivered_decision_that_does_not_hold_is_refused() {
    let s = ready().await;
    let now = crate::now() / 1000;
    let (good, lease) = lease_delivered(&s, now - 60).await;
    type Edit = fn(&mut LeaseDelivered);
    let edits: [(Edit, u16); 10] = [
        (
            |d| {
                d.decision.authority_until =
                    sbc3::Registration(d.decision.registration).expires_at() + 1
            },
            503,
        ),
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
    let (data, lease) = lease_delivered(&s, crate::now() / 1000 - 60).await;
    let body = request("LEASE_DELIVERED", &lease, &delivered_data(&data.delivery));
    let (status, answer) = call(&s.seller, "POST", "/v1/sandbox/sign", body).await;
    assert_eq!(status, 400);
    error_body(&answer, "malformed");
}

#[tokio::test]
async fn lease_delivered_of_an_inference_order_binds_its_policy() {
    let s = ready().await;
    let checkpoint = crate::now() / 1000 - 60;
    let own = inference_terms();
    let (good, lease) = lease_delivered_with(&s, checkpoint, own);
    assert_eq!(sign_assignment(&s, &good, &lease).await.0, 200);
    let (status, answer) = sign_delivered(&s, &good, &lease).await;
    assert_eq!(status, 200, "{answer}");
    // Another policy digest in the Session is refused.
    let mut other = good.clone();
    let i = other.delivery.manifest.inference.as_mut().unwrap();
    i.inference_policy_sha256 = [0x16; 32];
    bind(&s, &mut other);
    let (status, answer) = sign_delivered(&s, &other, &lease).await;
    assert_eq!(status, 400);
    error_body(&answer, "malformed");
}

fn inference_terms() -> Terms {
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
    terms(seller_wallet(), Some(inference))
}

/// Security Protocol S4: the delivered Session is of the assigned Boot, its release, endpoint and
/// TLS key, with exactly the profile of the Terms and observed resources that cover it; more of
/// them than requested is delivered.
#[tokio::test]
async fn a_delivery_of_another_boot_or_profile_is_refused() {
    let s = ready().await;
    let (good, lease) = lease_delivered(&s, crate::now() / 1000 - 60).await;
    let edits: [fn(&mut Session); 7] = [
        |m| m.observed_resources.ram_mib += 1,
        |m| m.daughter_release = [0x67; 32],
        |m| m.tls_spki_sha256 = [0x67; 32],
        |m| m.profile.vcpu = 1,
        |m| m.observed_resources.ram_mib -= 1,
        |m| m.parent_identity_sha256[0] ^= 1,
        |m| m.assignment_sha256[0] ^= 1,
    ];
    for (n, edit) in edits.into_iter().enumerate() {
        let mut data = good.clone();
        edit(&mut data.delivery.manifest);
        bind(&s, &mut data);
        if n == 6 {
            data.delivery.manifest.assignment_sha256[0] ^= 1;
            data.evidence.session.record = data.delivery.manifest.clone();
            data.delivery.evidence_sha256 = data.evidence.sha256();
        }
        let (status, _) = sign_delivered(&s, &data, &lease).await;
        // Only the first edit, more resources than requested, is delivered.
        assert_eq!(status, if n == 0 { 200 } else { 400 }, "edit {n}");
    }
}

#[tokio::test]
async fn lease_delivered_for_another_order_network_or_seller_is_refused() {
    let s = ready().await;
    let (good, lease) = lease_delivered(&s, crate::now() / 1000 - 60).await;
    // Session.inference must be exactly the Terms' inference (Security Protocol S4).
    let edits: [fn(&mut Session); 4] = [
        |m| m.lease = [0x53; 64],
        |m| m.network = [0x42; 32],
        |m| m.seller_wallet = [0x54; 64],
        |m| {
            m.inference = Some(SessionInference {
                buyer_wallet: sandbox_records::BuyerWalletIdentity::Stable {
                    operational_key: ed(14).verifying_key().to_bytes(),
                    generation: 1,
                    wallet_id: [0x51; 32],
                },
                recovery_capsule_sha256: [0x15; 32],
                inference_policy_sha256: [0x16; 32],
            })
        },
    ];
    for edit in edits {
        let mut data = good.clone();
        edit(&mut data.delivery.manifest);
        bind(&s, &mut data);
        let (status, answer) = sign_delivered(&s, &data, &lease).await;
        assert_eq!(status, 400);
        error_body(&answer, "malformed");
    }
    // An order whose Terms select another seller is never signed for this one.
    let foreign = terms([0x56; 64], None);
    let (other, lease) = lease_delivered_with(&s, crate::now() / 1000 - 60, foreign);
    for (status, answer) in [
        sign_assignment(&s, &other, &lease).await,
        sign_delivered(&s, &other, &lease).await,
    ] {
        assert_eq!(status, 400);
        error_body(&answer, "malformed");
    }
}

#[tokio::test]
async fn account_final_is_malformed() {
    let s = ready().await;
    let statement = br#"{"beneficiary":"05050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505","buyer_wallet":"06060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606","cap":"4","checkpoint":{"block_id":"0707070707070707070707070707070707070707070707070707070707070707","event_index":"0","transaction_id":"0808080808080808080808080808080808080808080808080808080808080808"},"delivery_sha256":"0404040404040404040404040404040404040404040404040404040404040404","domain":"gosh-sandbox/referral/final","eligible_paid":"2","evidence_sha256":"0909090909090909090909090909090909090909090909090909090909090909","lease":"52525252525252525252525252525252525252525252525252525252525252525252525252525252525252525252525252525252525252525252525252525252","network":"4141414141414141414141414141414141414141414141414141414141414141","policy_version":"1","rate_bps":"5000","terms_sha256":"0303030303030303030303030303030303030303030303030303030303030303"}"#;
    let mut data = b"{\"statement\":".to_vec();
    data.extend_from_slice(statement);
    data.push(b'}');
    let (status, answer) = call(
        &s.seller,
        "POST",
        "/v1/sandbox/sign",
        request("ACCOUNT_FINAL", &LEASE, &data),
    )
    .await;
    // Rule case a694377c rejects even a canonical statement.
    assert_eq!(status, 400);
    error_body(&answer, "malformed");
    assert!(answer.get("certificate").is_none());
}

#[tokio::test]
async fn malformed_or_noncanonical_requests_are_refused_without_signing() {
    let s = ready().await;
    let (order, lease) = byop(&s);
    let data = assign_data(&order);
    let good = request("ASSIGNMENT", &lease, &data);
    let text = String::from_utf8(good.clone()).unwrap();
    let mut bad: Vec<Vec<u8>> = vec![
        request("OFFER_READY", &lease, &data),
        request("ACCOUNT_FINAL", &lease, &data),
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
        text.replace(&hex::encode(lease), &hex::encode([0x52u8; 32]))
            .into_bytes(),
        text.to_uppercase().into_bytes(),
        // Interfaces §2: parent_addresses unsorted, or not canonical literals.
        text.replace("\"192.0.0.9\",\"2001:1::1\"", "\"2001:1::1\",\"192.0.0.9\"")
            .into_bytes(),
        text.replace("2001:1::1", "2001:1:0::1").into_bytes(),
        text.replace("192.0.0.9", "192.0.0.09").into_bytes(),
        // Interfaces §2: no salt.
        text.replace(&format!(",\"salt\":\"{}\"", hex::encode(SALT)), "")
            .into_bytes(),
        // Members out of canonical order.
        format!(
            "{{\"kind\":\"ASSIGNMENT\",\"data\":{},\"destination\":\"{}\",\"subject\":\"0\"}}",
            String::from_utf8(data.clone()).unwrap(),
            hex::encode(lease)
        )
        .into_bytes(),
        // A Delivery under ASSIGNMENT.
        request(
            "ASSIGNMENT",
            &lease,
            &delivered_data(&delivery(session(seller_wallet(), NETWORK, LEASE))),
        ),
        // The former data-only ASSIGNMENT form, which Security Protocol S4 replaces.
        request("ASSIGNMENT", &lease, &former_assign_data(&order)),
        b"[]".to_vec(),
    ];
    // An invalid co-signer key is malformed, not a bad signature.
    let mut zero_key = String::from_utf8(data.clone()).unwrap();
    zero_key = zero_key.replacen(
        &hex::encode(ed(24).verifying_key().to_bytes()),
        &hex::encode([0u8; 32]),
        1,
    );
    bad.push(request("ASSIGNMENT", &lease, zero_key.as_bytes()));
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
        let (status, answer) = call(&s.seller, "POST", "/v1/sandbox/sign", body.clone()).await;
        assert_eq!(status, 400, "{}", String::from_utf8_lossy(&body));
        error_body(&answer, "malformed");
    }
    let (status, _) = call(&s.seller, "POST", "/v1/sandbox/sign?x=1", good).await;
    assert_eq!(status, 400);
}

/// GOSH Sandbox Security Protocol S4: a body up to the import-finish bound (section 17)
/// is read by the typed signer and the X6 path; a longer one is refused without being read to
/// its end.
#[tokio::test]
async fn request_body_is_bounded_while_reading() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const CHUNK: usize = 64 * 1024;
    let s = ready().await;
    let bound = crate::handoff::FINISH_BODY;
    // S5: the literal bound of this release, 2 MiB.
    assert_eq!(bound, 2_097_152);
    for (path, total, read_all) in ["/v1/sandbox/sign", "/v1/sandbox/qualify"]
        .into_iter()
        .flat_map(|path| [(path, bound, true), (path, 2 * bound, false)])
    {
        let pulled = Arc::new(AtomicUsize::new(0));
        let counter = pulled.clone();
        let chunks = (0..total / CHUNK).map(move |_| {
            counter.fetch_add(CHUNK, Ordering::SeqCst);
            Ok::<_, std::io::Error>(bytes::Bytes::from(vec![b' '; CHUNK]))
        });
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .extension(crate::ToolConnection(tokio::sync::watch::channel(()).1))
            .body(Body::from_stream(futures_util::stream::iter(chunks)))
            .unwrap();
        let response = s.seller.clone().oneshot(request).await.unwrap();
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
async fn the_route_exists_only_on_the_seller_tool_socket() {
    let s = ready().await;
    let (data, lease) = byop(&s);
    let body = request("ASSIGNMENT", &lease, &assign_data(&data));
    let (status, answer) = sign_assignment(&s, &data, &lease).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer.as_object().unwrap().len(), 1);
    let signature =
        Signature::from_slice(&hex::decode(answer["signature"].as_str().unwrap()).unwrap())
            .unwrap();
    let assignment = &data.evidence.assignment;
    assert!(miner_key(&s)
        .verify_strict(&assignment.sha256(), &signature)
        .is_ok());
    let (status, answer) = call(&s.other, "POST", "/v1/sandbox/sign", body.clone()).await;
    assert_eq!(status, 404);
    error_body(&answer, "not_found");
    let operator = s.miner.clone().operator_router();
    let (status, error) = call(&operator, "POST", "/v1/sandbox/sign", body.clone()).await;
    error_body(&error, "not_found");
    assert_eq!(status, 404);
    let (status, _) = call(&s.seller, "GET", "/v1/sandbox/sign", Vec::new()).await;
    assert_eq!(status, 404);
    // Qualification is a seller tool route too (X6, C7.1).
    let (status, _) = call(&s.other, "POST", "/v1/sandbox/qualify", b"{}".to_vec()).await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn missing_binding_wallet_or_network_release_is_not_ready() {
    let prepared = ready().await;
    let (data, lease) = byop(&prepared);
    let body = request("ASSIGNMENT", &lease, &assign_data(&data));
    let (ok, signed) = sign_assignment(&prepared, &data, &lease).await;
    assert_eq!(ok, 200);
    assert_eq!(signed.as_object().unwrap().len(), 1);
    let mut stale = data.clone();
    stale.decision.checkpoint_time = 0;
    let (status, result) = sign_assignment(&prepared, &stale, &lease).await;
    assert_eq!(status, 503);
    error_body(&result, "not_ready");
    for s in [
        setup(false, true, Some(release(NETWORK))).await,
        setup(true, false, Some(release(NETWORK))).await,
        setup(true, true, None).await,
        // A release input for another network than the owner binding.
        setup(true, true, Some(release([0x42; 32]))).await,
    ] {
        let (status, answer) = call(&s.seller, "POST", "/v1/sandbox/sign", body.clone()).await;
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
    let (data, lease) = lease_delivered(s, crate::now() / 1000 - 60).await;
    let (status, answer) = sign_delivered(s, &data, &lease).await;
    assert_eq!(status, 200, "{answer}");
    let certificate = hex::decode(answer["certificate"].as_str().unwrap()).unwrap();
    (rekey_parts(data, lease, spki, &certificate), lease)
}

fn rekey_parts(
    data: LeaseDelivered,
    lease: [u8; 64],
    spki: [u8; 32],
    certificate: &[u8],
) -> RekeyParts {
    let mut carrier = data.decision.registration.to_vec();
    carrier.extend_from_slice(&[0; 8]);
    carrier.extend_from_slice(certificate);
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
            endpoint: [0x6a; 66],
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
    RekeyParts {
        authorization,
        boot,
        carrier,
        delivery: data.delivery,
        session,
    }
}

async fn sign_rekey(s: &Sign, data: &RekeyParts, lease: &[u8; 64]) -> (u16, Value) {
    let body = request("REKEY_AUTHORIZE", lease, &data.encode());
    call(&s.seller, "POST", "/v1/sandbox/sign", body).await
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
        let seller = s.seller.clone();
        async move { call(&seller, "POST", "/v1/sandbox/sign", body).await }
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
        call(&s.seller, "POST", "/v1/sandbox/sign", body).await.0,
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

/// S4: the authority of the decision ends no later than the registration, and the Session names the
/// identity of that registration; each alone refuses the certificate.
#[tokio::test]
async fn lease_delivered_is_bounded_by_its_registration_and_names_its_identity() {
    let s = ready().await;
    let (mut data, lease) = lease_delivered(&s, crate::now() / 1000 - 60).await;
    let expires_at = sbc3::Registration(data.decision.registration).expires_at();
    data.decision.authority_until = expires_at + 1;
    let (status, answer) = sign_delivered(&s, &data, &lease).await;
    assert_eq!(status, 503);
    error_body(&answer, "not_ready");
    data.decision.authority_until = expires_at;
    assert_eq!(sign_delivered(&s, &data, &lease).await.0, 200);
    data.delivery.manifest.parent_identity_sha256[0] ^= 1;
    let (status, answer) = sign_delivered(&s, &data, &lease).await;
    assert_eq!(status, 400);
    error_body(&answer, "malformed");
}

/// S4 REKEY_START and REKEY_AUTHORIZE: the original registration must be valid at the current
/// chain time; from its expiry on, or before its issue, nothing is signed.
#[tokio::test]
async fn a_rekey_under_an_original_registration_out_of_its_time_is_not_signed() {
    let s = ready().await;
    let (good, lease) = rekey_data(&s, [0x31; 32]).await;
    let start = RekeyStart {
        network: NETWORK,
        lease,
        previous_binding_sha256: good.delivery.sha256(),
        challenge: [0x84; 32],
    };
    let now = crate::now() / 1000;
    // The issue and expiry times of the registration at bytes 97 and 105.
    for (issued_at, expires_at, expected) in [
        (now - 7200, now, 503),
        (now + 600, now + 7200, 503),
        (now - 7200, now + 600, 200),
    ] {
        let mut parts = good.clone();
        parts.carrier[97..105].copy_from_slice(&issued_at.to_le_bytes());
        parts.carrier[105..113].copy_from_slice(&expires_at.to_le_bytes());
        let body = request("REKEY_START", &lease, &start_data(&parts, &start));
        let started = call(&s.seller, "POST", "/v1/sandbox/sign", body).await;
        for (status, answer) in [started, sign_rekey(&s, &parts, &lease).await] {
            assert_eq!(status, expected, "{answer}");
            assert_eq!(answer.get("signature").is_some(), expected == 200);
        }
    }
}

/// S4 REKEY_AUTHORIZE: the carrier certifies exactly this Delivery in this scope, and the
/// authorization names the challenge of the fresh Session opening. A certificate that the miner
/// itself signed over another digest or for another scope gives no authorization.
#[tokio::test]
async fn rekey_authorize_refuses_another_certified_digest_scope_or_session_challenge() {
    let s = ready().await;
    let (good, lease) = rekey_data(&s, [0x31; 32]).await;
    let recertified = |digest: [u8; 32], scope: [u8; 32]| {
        let at = sbc3::REGISTRATION_LEN + 8;
        let mut parts = good.clone();
        let mut preimage = sbc3::Certificate::parse(&parts.carrier[at..])
            .unwrap()
            .preimage;
        (preimage.digest, preimage.scope) = (digest, scope);
        let preimage = preimage.to_bytes();
        let signature = s.miner.keys.sign_digest(&Sha256::digest(preimage));
        parts.carrier.truncate(at);
        parts.carrier.extend_from_slice(&preimage);
        parts.carrier.extend(hex::decode(signature).unwrap());
        parts
    };
    let digest = good.delivery.sha256();
    let scope = sbc3::scope(&NETWORK, &lease, &seller_wallet());
    let foreign = sbc3::scope(&NETWORK, &[0x53; 64], &seller_wallet());
    let mut challenge = good.clone();
    challenge.authorization.session_challenge = [2; 32];
    for (name, parts, expected) in [
        ("same", recertified(digest, scope), 200),
        ("digest", recertified([1; 32], scope), 400),
        ("scope", recertified(digest, foreign), 400),
        ("challenge", challenge, 400),
    ] {
        let (status, answer) = sign_rekey(&s, &parts, &lease).await;
        assert_eq!(status, expected, "{name} {answer}");
        assert_eq!(answer.get("signature").is_some(), expected == 200, "{name}");
    }
}

/// S1: a request creates no qualified fact by saying so. A flag beside the typed members, in the
/// data or in the request, refuses the signature, and another tool of the miner gets none at all.
#[tokio::test]
async fn a_flag_that_claims_a_qualified_fact_is_refused() {
    let s = ready().await;
    let (data, lease) = lease_delivered(&s, crate::now() / 1000 - 60).await;
    let plain = request("LEASE_DELIVERED", &lease, &data.to_canonical());
    let text = String::from_utf8(plain.clone()).unwrap();
    for flag in ["qualified", "verified"] {
        for (before, after) in [
            (",\"destination\":", "}"),
            (",\"subject\":\"0\"", ",\"subject\":\"0\""),
        ] {
            let claimed = if after == "}" {
                let at = text.rfind(before).unwrap() - 1;
                format!("{},\"{flag}\":true{}", &text[..at], &text[at..])
            } else {
                text.replace(before, &format!(",\"{flag}\":true{after}"))
            };
            let body = claimed.into_bytes();
            let (status, answer) = call(&s.seller, "POST", "/v1/sandbox/sign", body).await;
            assert_eq!(status, 400, "{flag} {answer}");
            error_body(&answer, "malformed");
        }
    }
    let other = call(&s.other, "POST", "/v1/sandbox/sign", plain.clone()).await;
    assert_eq!(other.0, 404);
    let seller = call(&s.seller, "POST", "/v1/sandbox/sign", plain).await;
    assert_eq!(seller.0, 200);
}

/// Security Protocol S4: the REKEY_START data has exactly the members certificate, delivery and
/// start; with one missing, one more or one doubled the core signs nothing.
#[tokio::test]
async fn s4_rekey_start_takes_exactly_its_three_members() {
    let s = ready().await;
    let (parts, lease) = rekey_data(&s, [0x31; 32]).await;
    let start = RekeyStart {
        network: NETWORK,
        lease,
        previous_binding_sha256: parts.delivery.sha256(),
        challenge: [0x84; 32],
    };
    let hex = format!("\"{}\"", hex::encode(&parts.carrier)).into_bytes();
    let member = |name: &str, value: &[u8]| [format!("\"{name}\":").as_bytes(), value].concat();
    let certificate = member("certificate", &hex);
    let delivery = member("delivery", &parts.delivery.to_canonical());
    let begin = member("start", &start.to_canonical());
    let further = member("z", b"1");
    let [c, d, b, z] = [&certificate, &delivery, &begin, &further];
    for (name, members, expected) in [
        ("exact", vec![c, d, b], 200),
        ("no certificate", vec![d, b], 400),
        ("no delivery", vec![c, b], 400),
        ("no start", vec![c, d], 400),
        ("further", vec![c, d, b, z], 400),
        ("doubled certificate", vec![c, c, d, b], 400),
        ("doubled delivery", vec![c, d, d, b], 400),
        ("doubled start", vec![c, d, b, b], 400),
    ] {
        let members: Vec<&[u8]> = members.into_iter().map(Vec::as_slice).collect();
        let data = [b"{", members.join(&b","[..]).as_slice(), b"}"].concat();
        let body = request("REKEY_START", &lease, &data);
        let (status, answer) = call(&s.seller, "POST", "/v1/sandbox/sign", body).await;
        assert_eq!(status, expected, "{name}: {answer}");
        assert_eq!(answer.get("signature").is_some(), expected == 200, "{name}");
    }
}

/// Security Protocol S4: "For LEASE_DELIVERED data =
/// {decision,order_init,lease_nonce,delivery,evidence}": the core signs exactly these five members
/// and refuses the same data with one of them missing or another one added.
#[tokio::test]
async fn lease_delivered_data_has_exactly_its_five_members() {
    let s = ready().await;
    let (data, lease) = lease_delivered(&s, crate::now() / 1000 - 60).await;
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    let members = [
        format!(r#""decision":{}"#, text(data.decision.to_canonical())),
        format!(r#""delivery":{}"#, text(data.delivery.to_canonical())),
        format!(r#""evidence":{}"#, text(data.evidence.to_canonical())),
        format!(r#""lease_nonce":"{}""#, hex::encode(data.lease_nonce)),
        format!(r#""order_init":{}"#, text(data.order_init.to_canonical())),
    ];
    let mut cases = vec![(200, members.to_vec())];
    for at in 0..members.len() {
        let mut missing = members.to_vec();
        missing.remove(at);
        cases.push((400, missing));
    }
    let mut added = members.to_vec();
    added.push(r#""zone":"x""#.into());
    cases.push((400, added));
    for (expected, members) in cases {
        let data = format!("{{{}}}", members.join(","));
        let body = request("LEASE_DELIVERED", &lease, data.as_bytes());
        let (status, answer) = call(&s.seller, "POST", "/v1/sandbox/sign", body).await;
        assert_eq!(status, expected, "{answer}");
    }
}

#[tokio::test]
async fn seller_evidence_contains_the_exact_registered_keys_in_wire_order() {
    let s = ready().await;
    let (_, status) = call(&s.seller, "GET", "/v1/status", Vec::new()).await;
    let k = &status["key_manifest"];
    let key = |field: &str| {
        let text = k[field].as_str().unwrap();
        let data = hex::decode(text).unwrap();
        assert_eq!(data.len(), 32);
        assert_eq!(text, hex::encode(data));
        text.to_owned()
    };
    let expected = format!(
        r#"{{"kem":"{}","operator":"{}","sign":"{}","tls_spki_sha256":"{}","tools":{{"other":{{}},"seller":{{"tls_spki_sha256":"{}","wallet_ed25519":"{}","wallet_id":"{}"}}}},"v":2}}"#,
        key("kem"),
        hex::encode(ed(1).verifying_key().to_bytes()),
        key("sign"),
        key("tls_spki_sha256"),
        hex::encode(SELLER_TLS),
        hex::encode(ed(9).verifying_key().to_bytes()),
        hex::encode([0x72; 32])
    );
    let (code, evidence) = call(
        &s.seller,
        "POST",
        "/v1/attest",
        serde_json::to_vec(&json!({"nonce":"71".repeat(32)})).unwrap(),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(evidence["key_manifest"], BASE64.encode(expected.as_bytes()));
    assert_eq!(
        status["key_manifest_hash"],
        hex::encode(Sha256::digest(expected.as_bytes()))
    );
}

#[tokio::test]
async fn only_the_retained_order_can_receive_a_delivery_certificate() {
    let s = ready().await;
    let (good, lease) = lease_delivered(&s, crate::now() / 1000 - 60).await;
    let (code, assignment) = sign_assignment(&s, &good, &lease).await;
    assert_eq!(code, 200);
    let seller = s.miner.clone().tool_router("seller");
    let cold = ready().await;
    let (unprepared, other_lease) = lease_delivered_with(
        &cold,
        crate::now() / 1000 - 60,
        terms(seller_wallet(), None),
    );
    let (code, answer) = sign_delivered(&cold, &unprepared, &other_lease).await;
    assert_eq!(code, 503);
    error_body(&answer, "not_ready");
    let body = request("LEASE_DELIVERED", &lease, &good.to_canonical());
    let (code, answer) = call(&seller, "POST", "/v1/sandbox/sign", body).await;
    assert_eq!(code, 200, "{answer}");
    let cert = hex::decode(answer["certificate"].as_str().unwrap()).unwrap();
    assert_eq!(cert.len(), 187);
    let (code, repeated) = sign_assignment(&s, &good, &lease).await;
    assert_eq!((code, repeated), (200, assignment));
}

#[tokio::test]
async fn assignment_refuses_different_parent_material_and_identity() {
    let s = ready().await;
    let (order, lease) = byop(&s);
    let good = assign_data(&order);
    let other_tls = hex::decode(
        call(&s.seller, "GET", "/v1/status", Vec::new()).await.1["key_manifest"]["tls_spki_sha256"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let mut wrong_tls = order.clone();
    wrong_tls.decision.registration[32..64].copy_from_slice(&other_tls);
    for body in [assign_data(&wrong_tls)] {
        assert_ne!(body, good);
        let (status, answer) = call(
            &s.seller,
            "POST",
            "/v1/sandbox/sign",
            request("ASSIGNMENT", &lease, &body),
        )
        .await;
        assert_eq!(status, 400);
        error_body(&answer, "malformed");
    }
    assert_eq!(sign_assignment(&s, &order, &lease).await.0, 200);
}

#[tokio::test]
async fn delivery_under_account_final_and_an_extra_kind_field_are_malformed() {
    let s = ready().await;
    let (data, lease) = lease_delivered(&s, crate::now() / 1000 - 60).await;
    let canonical = data.to_canonical();
    let kind = String::from_utf8(canonical.clone())
        .unwrap()
        .replacen('{', r#"{"kind":2,"#, 1);
    for body in [
        request("ACCOUNT_FINAL", &lease, &canonical),
        request("LEASE_DELIVERED", &lease, kind.as_bytes()),
    ] {
        let (status, answer) = call(&s.seller, "POST", "/v1/sandbox/sign", body).await;
        assert_eq!(status, 400);
        error_body(&answer, "malformed");
        assert!(answer.get("certificate").is_none());
    }
    assert_eq!(sign_delivered(&s, &data, &lease).await.0, 200);
}
