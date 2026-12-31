//! GOSH Sandbox Acceptance §2 "Delivery and custody" cases for the order.

use super::*;
use common::testing::{self as t, Call};
use ed25519_dalek::{Signer, SigningKey};
use sandbox_records::sbc3::{Preimage, Registration};
use sandbox_records::{
    Artifacts, CoveredOrder, InferencePolicy, Profile, ReferralPolicy, Rekey, Session,
    SessionInference, Terms, TermsInference,
};
use tee_market_api::k1;

mod custody;
mod seller_side;
mod table_cases;
const PACKAGE: [u8; 32] = [0x44; 32];
const NETWORK: [u8; 32] = [0x11; 32];
const NONCE: [u8; 32] = [0x55; 32];
const T0: u32 = 1_000_000;
const R: u128 = 3_600 * 5;
// Native test operating balance; the tiny lease principal remains unchanged.
const FEES: u128 = 10 * tee_market_api::FEE_UNIT;
/// The wallet key of the one seller the order's Terms select.
const SELLER: u8 = 40;

fn sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn pk(seed: u8) -> [u8; 32] {
    sk(seed).verifying_key().to_bytes()
}

fn vector() -> sbc3::Vector {
    k1::ids_bytes(&t::ids()).try_into().unwrap()
}

fn profile() -> Profile {
    Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 8192,
    }
}

fn terms() -> Terms {
    Terms {
        customer_pubkey: pk(1),
        profile: profile(),
        seconds: 3_600,
        price_per_second: 5,
        access_key: pk(2),
        byop: false,
        seller_wallet: wallet(SELLER),
        inference: None,
        referral_policy: ReferralPolicy { covered: false },
    }
}

/// Terms with native inference and a covered referral (Interfaces §2 Terms).
fn inference_terms() -> Terms {
    Terms {
        inference: Some(TermsInference {
            recovery_key: [9; 32],
            inference_policy: InferencePolicy {
                models: vec!["m".into()],
                providers: vec!["https://api.x.ai/v1".into()],
                max_input_price: 1,
                max_cached_price: 1,
                max_output_price: 1,
                max_total_spend: 1_000,
                max_tokens_per_request: 100,
                secure_required: false,
                receipt_required: false,
            },
        }),
        referral_policy: ReferralPolicy { covered: true },
        ..terms()
    }
}

fn init_bytes(terms: &Terms) -> Vec<u8> {
    OrderInit {
        network: NETWORK,
        market_package_vector: vector(),
        terms: terms.clone(),
    }
    .to_canonical()
}

fn order_of(init: &[u8]) -> AccountAddress {
    let a = sbc3::order_address(&PACKAGE, &pk(1), &NONCE, &blake3(init));
    avm(Address(a))
}

// Historical, already-funded state fixtures only. Production V2 Init below
// deliberately exercises the real contract (including the fresh gate).
struct HistoricalOrderFixture;
impl Contract for HistoricalOrderFixture {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, initialize_mode(&input, true))
    }
    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        SandboxOrder::process_message(input)
    }
}

fn deployment_call(
    init: &[u8],
    signer: [u8; 32],
    owner: [u8; 32],
    salt: &[u8],
    balance: u128,
) -> Call {
    let mut c = Call::new(
        order_of(init),
        Caller::External(signer),
        0,
        t::envelope(PACKAGE, owner, salt, init),
        T0,
    );
    c.balance = vec![(SHELL_CURRENCY_ID, balance)];
    c
}

fn deploy(
    init: &[u8],
    signer: [u8; 32],
    owner: [u8; 32],
    salt: &[u8],
    balance: u128,
) -> MessageOutput {
    let c = deployment_call(init, signer, owner, salt, balance);
    if init.starts_with(b"{\"domain\":") || init.is_empty() {
        t::init::<SandboxOrder>(c)
    } else {
        t::init::<HistoricalOrderFixture>(c)
    }
}

fn created() -> (AccountAddress, Vec<u8>) {
    let init = init_bytes(&terms());
    let out = deploy(&init, pk(1), pk(1), &sbc3::order_salt(&NONCE), R + FEES);
    (order_of(&init), t::state(&out))
}

fn wallet(seed: u8) -> [u8; 64] {
    sbc3::wallet(&NETWORK, &vector(), &pk(seed)).unwrap()
}

/// A seller with wallet key `seller` and parent (miner) key `parent`.
struct Seller {
    seller: u8,
    parent: u8,
    expires_at: u64,
    issued_at: u64,
    /// The W4 stamp's registration issued_at.
    stamped_at: u64,
}

impl Seller {
    fn new(seller: u8) -> Self {
        Seller {
            seller,
            parent: seller + 1,
            expires_at: u64::from(T0) + 1_000,
            issued_at: u64::from(T0) + 5,
            stamped_at: u64::from(T0),
        }
    }

    fn registration(&self) -> Registration {
        let mut r = [0u8; 113];
        r[..32].copy_from_slice(&pk(self.parent));
        r[32..64].fill(7);
        r[64] = 2;
        r[65..97].fill(8);
        r[97..105].copy_from_slice(&self.stamped_at.to_le_bytes());
        r[105..].copy_from_slice(&self.expires_at.to_le_bytes());
        Registration(r)
    }

    fn session(&self, order: AccountAddress) -> Session {
        Session {
            network: NETWORK,
            lease: Address::new(order.dapp_id, order.account_id).0,
            terms_sha256: terms().sha256(),
            seller_wallet: wallet(self.seller),
            parent_identity_sha256: self.registration().identity_sha256(),
            daughter_release: [3; 32],
            boot_sha256: [4; 32],
            assignment_sha256: [5; 32],
            profile: profile(),
            observed_resources: profile(),
            artifacts: Artifacts {
                rootfs_sha256: [6; 32],
                runsc_sha256: [7; 32],
                enforcement_sha256: [8; 32],
            },
            accounting_pubkey: pk(30),
            tls_spki_sha256: [10; 32],
            endpoint: [0xa7; 66],
            inference: None,
        }
    }

    fn opening(&self, order: AccountAddress) -> Vec<u8> {
        Delivery {
            manifest: self.session(order),
            attestation_challenge: [1; 32],
            evidence_sha256: [2; 32],
        }
        .to_canonical()
    }

    fn certificate(&self, order: AccountAddress, opening: &[u8]) -> [u8; 187] {
        let order = Address::new(order.dapp_id, order.account_id).0;
        let pre = Preimage {
            kind: sbc3::LEASE_DELIVERED,
            scope: sbc3::scope(&NETWORK, &order, &wallet(self.seller)),
            issued_at: self.issued_at,
            digest: sha256(opening),
            aux: pk(self.seller),
        };
        let sig = sk(self.parent).sign(&sha256(&pre.to_bytes())).to_bytes();
        Certificate {
            preimage: pre,
            signature: sig,
        }
        .to_bytes()
    }

    fn body(&self, order: AccountAddress, opening: &[u8]) -> Vec<u8> {
        let c = Carrier {
            registration: self.registration(),
            certificate: self.certificate(order, opening),
            delivery: Some(opening),
        };
        common::abi_bytes(&c.encode())
    }
}

fn invoke(
    order: AccountAddress,
    state: &[u8],
    from: [u8; 64],
    method: u64,
    body: Vec<u8>,
    time: u32,
    balance: u128,
) -> MessageOutput {
    let mut c = Call::new(
        order,
        Caller::Internal(avm(Address(from))),
        method,
        body,
        time,
    );
    c.balance = vec![(SHELL_CURRENCY_ID, balance)];
    t::call::<SandboxOrder>(state, c)
}

fn deliver_as(c: &Seller, order: AccountAddress, state: &[u8], body: Vec<u8>) -> MessageOutput {
    invoke(
        order,
        state,
        wallet(c.seller),
        method::STREAM_INVOICE,
        body,
        T0 + 10,
        R + FEES,
    )
}

fn delivered() -> (AccountAddress, Vec<u8>, Seller) {
    let (order, s) = created();
    let c = Seller::new(40);
    let body = c.body(order, &c.opening(order));
    let out = deliver_as(&c, order, &s, body);
    (order, t::applied(&s, &out), c)
}

#[test]
fn funded_operational_init_emits_created_once() {
    let init = init_bytes(&terms());
    let out = deploy(&init, pk(1), pk(1), &sbc3::order_salt(&NONCE), R + FEES);
    assert_eq!(out.status_code, 0);
    let s = State::from_bytes(&t::state(&out)).unwrap();
    assert_eq!(s.phase, PENDING);
    assert_eq!(s.rent, R);
    assert_eq!(s.customer_wallet, wallet(1));
    assert_eq!(s.init_time, u64::from(T0));
    assert!(out.outbound_intents.is_empty());
    let e = &out.event_intents[0];
    assert_eq!(
        t::joined_numbered(&out.event_intents, "tee.sandbox.terms", "data"),
        terms().to_canonical()
    );
    // Security Protocol S7: the one Sandbox event whose class is the BLAKE3 id of its name.
    assert_eq!(e.event_name, "tee.sandbox.order_created");
    assert_eq!(e.event_class, id("tee.sandbox.order_created"));
    let me = order_of(&init);
    assert_eq!(
        e.topics,
        vec![
            Address::new(me.dapp_id, me.account_id).0.to_vec(),
            PACKAGE.to_vec()
        ]
    );
    assert_eq!(me.dapp_id, me.account_id);
    assert_eq!(t::field(e, "rent"), Some(R));
    assert_eq!(
        t::fields(e)[1],
        ("terms_sha256".into(), terms().sha256().to_vec())
    );
    assert!(t::event_size(e) <= 500);
    assert_eq!(
        State::from_bytes(&t::state(&out)).unwrap().seller_wallet,
        wallet(SELLER)
    );
}

/// Interfaces §2 Terms and Session, GOSH Sandbox §4: an order with `inference = true` (and a
/// covered referral) holds R and keeps H(Terms.inference_policy); the delivered Session must
/// carry the inference members with exactly that policy digest.
#[test]
fn inference_terms_bind_the_delivered_policy() {
    let x = inference_terms();
    let init = init_bytes(&x);
    let salt = sbc3::order_salt(&NONCE);
    assert_eq!(
        deploy(&init, pk(1), pk(1), &salt, R - 1).status_code,
        status::NOT_COVERED
    );
    let s = t::state(&deploy(&init, pk(1), pk(1), &salt, R));
    let policy = x.inference_policy_sha256();
    assert!(policy.is_some());
    assert_eq!(
        State::from_bytes(&s).unwrap().inference_policy_sha256,
        policy
    );
    let order = order_of(&init);
    let c = Seller::new(40);
    let deliver = |inference: Option<SessionInference>| {
        let mut m = c.session(order);
        m.terms_sha256 = x.sha256();
        m.inference = inference;
        let o = Delivery {
            manifest: m,
            attestation_challenge: [1; 32],
            evidence_sha256: [2; 32],
        }
        .to_canonical();
        deliver_as(&c, order, &s, c.body(order, &o))
    };
    let inference = |p: [u8; 32]| SessionInference {
        buyer_wallet: sandbox_records::BuyerWalletIdentity::LegacyPublicKey(pk(60)),
        recovery_capsule_sha256: [1; 32],
        inference_policy_sha256: p,
    };
    for wrong in [None, Some(inference([2; 32]))] {
        assert_eq!(deliver(wrong).status_code, status::TERMS_CHANGED);
    }
    let out = deliver(Some(inference(policy.unwrap())));
    assert_eq!(out.status_code, 0);
    let active = State::from_bytes(&t::applied(&s, &out)).unwrap();
    assert_eq!(active.phase, ACTIVE);
    assert_eq!(active.inference_policy_sha256, policy);
}

#[test]
fn init_refusals() {
    let init = init_bytes(&terms());
    let salt = sbc3::order_salt(&NONCE);
    assert_eq!(
        deploy(&init, pk(9), pk(1), &salt, R + FEES).status_code,
        status::UNAUTHORIZED
    );
    assert_eq!(
        deploy(&init, pk(1), pk(9), &salt, R + FEES).status_code,
        status::UNAUTHORIZED
    );
    assert_eq!(
        deploy(&init, pk(1), pk(1), &salt, R - 1).status_code,
        status::NOT_COVERED
    );
    assert_eq!(
        deploy(&init, pk(1), pk(1), b"sandbox.order", R + FEES).status_code,
        status::MALFORMED
    );
    let mut other = salt;
    other[44] ^= 1;
    // Another nonce derives another address than the destination.
    assert_eq!(
        deploy(&init, pk(1), pk(1), &other, R + FEES).status_code,
        status::UNAUTHORIZED
    );
    let mut spaced = init.clone();
    spaced.insert(1, b' ');
    assert_eq!(
        deploy(&spaced, pk(1), pk(1), &salt, R + FEES).status_code,
        status::MALFORMED
    );
    // A covered referral only with native inference.
    let mut covered = terms();
    covered.referral_policy = ReferralPolicy { covered: true };
    assert_eq!(
        deploy(&init_bytes(&covered), pk(1), pk(1), &salt, u128::MAX).status_code,
        status::MALFORMED
    );
    let inference = String::from_utf8(init.clone())
        .unwrap()
        .replace(r#""inference":false"#, r#""inference":true"#);
    assert_eq!(
        deploy(inference.as_bytes(), pk(1), pk(1), &salt, u128::MAX).status_code,
        status::MALFORMED
    );
    let mut long = terms();
    long.seconds = u64::MAX - u64::from(T0) + 1;
    long.price_per_second = 1;
    assert_eq!(
        deploy(&init_bytes(&long), pk(1), pk(1), &salt, u128::MAX).status_code,
        status::MALFORMED
    );
    // Only an external deploy.
    let mut c = Call::new(
        order_of(&init),
        Caller::Internal(t::at(1)),
        0,
        t::envelope(PACKAGE, pk(1), &salt, &init),
        T0,
    );
    c.balance = vec![(SHELL_CURRENCY_ID, R + FEES)];
    assert_eq!(t::init::<SandboxOrder>(c).status_code, status::UNAUTHORIZED);
    // A UI name, or a deploy onto existing state.
    let mut named = t::envelope(PACKAGE, pk(1), &salt, &init);
    named[264..266].copy_from_slice(&1u16.to_le_bytes());
    named.insert(288, b'x');
    let mut c = Call::new(order_of(&init), Caller::External(pk(1)), 0, named, T0);
    c.balance = vec![(SHELL_CURRENCY_ID, R + FEES)];
    assert_eq!(t::init::<SandboxOrder>(c).status_code, status::MALFORMED);
    let (_, existing) = created();
    let mut c = Call::new(
        order_of(&init),
        Caller::External(pk(1)),
        0,
        t::envelope(PACKAGE, pk(1), &salt, &init),
        T0,
    );
    c.balance = vec![(SHELL_CURRENCY_ID, R + FEES)];
    assert_eq!(
        t::init_on::<SandboxOrder>(&existing, c).status_code,
        status::MALFORMED
    );
    for out in [
        deploy(&init, pk(9), pk(1), &salt, R + FEES),
        deploy(&init, pk(1), pk(1), &salt, 1),
    ] {
        assert!(out.event_intents.is_empty() && out.state_update.is_none());
    }
}

#[test]
fn publication_is_inert() {
    let out = deploy(&[], pk(9), pk(9), b"", 0);
    assert_eq!(out.status_code, 0);
    assert!(out.event_intents.is_empty());
    let s = t::state(&out);
    assert_eq!(s, vec![PUBLICATION]);
    let (order, _) = created();
    for m in [method::RECEIVE, method::STREAM_INVOICE, id(SANDBOX_CLOSE)] {
        assert_eq!(
            invoke(order, &s, wallet(1), m, common::abi_bytes(b"{}"), T0, 0).status_code,
            status::UNAUTHORIZED
        );
    }
}

#[test]
fn the_selected_sellers_delivery_fixes_time_and_rent() {
    let (order, s) = created();
    let c = Seller::new(40);
    let opening = c.opening(order);
    let out = deliver_as(&c, order, &s, c.body(order, &opening));
    assert_eq!(out.status_code, 0, "{out:?}");
    let st = State::from_bytes(&t::applied(&s, &out)).unwrap();
    assert_eq!(st.phase, ACTIVE);
    assert_eq!(st.seller_wallet, wallet(40));
    assert_eq!(st.delivery_sha256, sha256(&opening));
    assert_eq!(st.starts_at, u64::from(T0) + 10);
    assert_eq!(st.ends_at, u64::from(T0) + 10 + 3_600);
    assert!(
        out.outbound_intents.is_empty(),
        "delivery keeps the rent in escrow"
    );
    assert!(out.callback_intents.is_empty());
    let e = &out.event_intents[0];
    assert_eq!(
        t::joined_numbered(&out.event_intents, "tee.sandbox.delivery", "data"),
        opening
    );
    let delivery_carrier = &out.event_intents[1];
    assert_eq!(delivery_carrier.event_name, "tee.sandbox.delivery_carrier");
    assert_eq!(
        t::fields(delivery_carrier)[0].1,
        Carrier::parse(&c.body(order, &opening)[4..])
            .unwrap()
            .stamped()
    );
    assert_eq!(e.event_name, DELIVERED);
    assert_eq!(t::field(e, "rent"), Some(R));
    assert!(t::fields(e).contains(&("data_sha256".into(), sha256(&opening).to_vec())));
    assert!(t::event_size(e) <= 500);
    // Even an all-zero address box is opaque to the Order; only the buyer decrypts it.
    let mut v6 = c.session(order);
    v6.endpoint = [0; 66];
    let o6 = Delivery {
        manifest: v6,
        attestation_challenge: [1; 32],
        evidence_sha256: [2; 32],
    }
    .to_canonical();
    assert_eq!(deliver_as(&c, order, &s, c.body(order, &o6)).status_code, 0);
}

/// Only the seller the Terms select may deliver: a complete, correctly signed delivery of another
/// registered seller from its own wallet is refused and changes nothing.
#[test]
fn another_sellers_delivery_refuses() {
    let (order, s) = created();
    let other = Seller::new(50);
    let body = other.body(order, &other.opening(order));
    let out = deliver_as(&other, order, &s, body);
    assert_eq!(out.status_code, status::UNAUTHORIZED);
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
    assert_eq!(State::from_bytes(&s).unwrap().phase, PENDING);
}

#[test]
fn a_second_delivery_or_replay_refuses() {
    let (order, s, c) = delivered();
    let body = c.body(order, &c.opening(order));
    assert_eq!(deliver_as(&c, order, &s, body).status_code, status::CLOSED);
    let other = Seller::new(50);
    let body = other.body(order, &other.opening(order));
    assert_eq!(
        deliver_as(&other, order, &s, body).status_code,
        status::CLOSED
    );
}

#[test]
fn delivery_refusals() {
    let (order, s) = created();
    let c = Seller::new(40);
    let opening = c.opening(order);
    let body = c.body(order, &opening);
    let code = |from: [u8; 64], body: Vec<u8>| {
        let out = invoke(
            order,
            &s,
            from,
            method::STREAM_INVOICE,
            body,
            T0 + 10,
            R + FEES,
        );
        assert!(out.outbound_intents.is_empty());
        if out.status_code != 0 {
            assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
        }
        out.status_code
    };
    // A sender other than the wallet of the certificate's aux.
    assert_eq!(code(wallet(41), body.clone()), status::UNAUTHORIZED);
    // Registration expired at chain time.
    let mut late = Seller::new(40);
    late.expires_at = u64::from(T0) + 10;
    assert_eq!(
        code(wallet(40), late.body(order, &opening)),
        status::NOT_ACTIVE
    );
    // Signature by another parent key than the stamped one.
    let mut forged = Seller::new(40);
    forged.parent = 77;
    let cert = forged.certificate(order, &opening);
    let carrier = Carrier {
        registration: c.registration(),
        certificate: cert,
        delivery: Some(&opening),
    };
    assert_eq!(
        code(wallet(40), common::abi_bytes(&carrier.encode())),
        status::BAD_CERT
    );
    // issued_at before init or after chain time.
    for at in [u64::from(T0) - 1, u64::from(T0) + 11] {
        let mut x = Seller::new(40);
        x.issued_at = at;
        assert_eq!(
            code(wallet(40), x.body(order, &opening)),
            status::BAD_CERT,
            "{at}"
        );
    }
    // A pending certificate predating the actual W4 stamp's issued_at
    // (Sandbox §5: max(init_time, stamp.issued_at) <= issued_at).
    let mut stale = Seller::new(40);
    stale.stamped_at = stale.issued_at + 1;
    assert_eq!(
        code(wallet(40), stale.body(order, &stale.opening(order))),
        status::BAD_CERT
    );
    // The bound is inclusive: issued_at equal to the stamp's is accepted.
    let mut same = Seller::new(40);
    same.stamped_at = same.issued_at;
    assert_eq!(code(wallet(40), same.body(order, &same.opening(order))), 0);
    // Scope for another order.
    let elsewhere = t::at(3);
    let carrier = Carrier {
        registration: c.registration(),
        certificate: c.certificate(elsewhere, &opening),
        delivery: Some(&opening),
    };
    assert_eq!(
        code(wallet(40), common::abi_bytes(&carrier.encode())),
        status::BAD_CERT
    );
    // Missing, truncated, extended and altered openings.
    let raw = tee_market_api::codec::body_bytes(&body).unwrap().to_vec();
    assert_eq!(
        code(wallet(40), common::abi_bytes(&raw[..308])),
        status::MALFORMED
    );
    assert_eq!(
        code(wallet(40), common::abi_bytes(&raw[..raw.len() - 1])),
        status::MALFORMED
    );
    let mut longer = raw.clone();
    longer.push(b' ');
    assert_eq!(
        code(wallet(40), common::abi_bytes(&longer)),
        status::MALFORMED
    );
    let mut bad_len = body.clone();
    bad_len[0] ^= 1;
    assert_eq!(code(wallet(40), bad_len), status::MALFORMED);
    let mut n = raw.clone();
    n[113] = 1;
    assert_eq!(code(wallet(40), common::abi_bytes(&n)), status::MALFORMED);
    // A different canonical opening than the certified digest.
    let other = Delivery {
        manifest: c.session(order),
        attestation_challenge: [9; 32],
        evidence_sha256: [2; 32],
    }
    .to_canonical();
    let swapped = Carrier {
        registration: c.registration(),
        certificate: c.certificate(order, &opening),
        delivery: Some(&other),
    };
    assert_eq!(
        code(wallet(40), common::abi_bytes(&swapped.encode())),
        status::BAD_CERT
    );
    // The Order checks the canonical address-box encoding, never its contents.
    let endpoint = format!("\"endpoint\":\"{}\"", hex(&[0xa7; 66]));
    for invalid in [
        hex(&[0xa7; 65]),
        hex(&[0xa7; 67]),
        hex(&[0xa7; 66]).to_uppercase(),
    ] {
        let text = String::from_utf8(opening.clone())
            .unwrap()
            .replace(&endpoint, &format!("\"endpoint\":\"{invalid}\""));
        assert_ne!(text.as_bytes(), opening.as_slice());
        assert_eq!(
            code(wallet(40), c.body(order, text.as_bytes())),
            status::MALFORMED
        );
    }
    // Session facts that do not match the order.
    let mut cases: Vec<(Session, u32)> = Vec::new();
    let base = c.session(order);
    let mut x = base.clone();
    x.network = [0x12; 32];
    cases.push((x, status::BAD_CERT));
    let mut x = base.clone();
    x.lease = [1; 64];
    cases.push((x, status::BAD_CERT));
    let mut x = base.clone();
    x.seller_wallet = wallet(41);
    cases.push((x, status::BAD_CERT));
    let mut x = base.clone();
    x.parent_identity_sha256 = [0; 32];
    cases.push((x, status::BAD_CERT));
    let mut x = base.clone();
    x.terms_sha256 = [0; 32];
    cases.push((x, status::TERMS_CHANGED));
    let mut x = base.clone();
    x.profile.vcpu = 3;
    cases.push((x, status::TERMS_CHANGED));
    let mut x = base.clone();
    x.observed_resources.ram_mib = 4095;
    cases.push((x, status::TERMS_CHANGED));
    let mut x = base.clone();
    x.inference = Some(sandbox_records::SessionInference {
        buyer_wallet: sandbox_records::BuyerWalletIdentity::LegacyPublicKey(pk(60)),
        recovery_capsule_sha256: [1; 32],
        inference_policy_sha256: [2; 32],
    });
    cases.push((x, status::TERMS_CHANGED));
    for (session, want) in cases {
        let o = Delivery {
            manifest: session,
            attestation_challenge: [1; 32],
            evidence_sha256: [2; 32],
        }
        .to_canonical();
        assert_eq!(code(wallet(40), c.body(order, &o)), want);
    }
    // ACCOUNT_FINAL is inapplicable to a compute-only lease.
    let mut cert = c.certificate(order, &opening);
    cert[4] = sbc3::ACCOUNT_FINAL;
    let k2 = Carrier {
        registration: c.registration(),
        certificate: cert,
        delivery: None,
    };
    assert_eq!(
        code(wallet(40), common::abi_bytes(&k2.encode())),
        status::CLOSED
    );
    // An external caller.
    let mut ext = Call::new(
        order,
        Caller::External(pk(40)),
        method::STREAM_INVOICE,
        body,
        T0 + 10,
    );
    ext.balance = vec![(SHELL_CURRENCY_ID, R + FEES)];
    assert_eq!(
        t::call::<SandboxOrder>(&s, ext).status_code,
        status::UNAUTHORIZED
    );
}

fn close(order: AccountAddress, s: &[u8], from: [u8; 64], time: u32) -> MessageOutput {
    invoke(
        order,
        s,
        from,
        id(SANDBOX_CLOSE),
        common::abi_bytes(b"{}"),
        time,
        R + FEES,
    )
}

#[test]
fn an_unknown_method_refuses() {
    let (order, s) = created();
    let out = invoke(
        order,
        &s,
        wallet(1),
        id("sandbox.unknown"),
        common::abi_bytes(b"{}"),
        T0 + 1,
        R + FEES,
    );
    assert_eq!(out.status_code, status::MALFORMED);
}

#[test]
fn close_rules() {
    let (order, s) = created();
    assert_eq!(
        close(order, &s, wallet(9), T0).status_code,
        status::UNAUTHORIZED
    );
    assert_eq!(
        invoke(
            order,
            &s,
            wallet(1),
            id(SANDBOX_CLOSE),
            common::abi_bytes(b"{ }"),
            T0,
            R + FEES
        )
        .status_code,
        status::MALFORMED
    );
    // The balance must cover the refund R and its routing.
    assert_eq!(
        invoke(
            order,
            &s,
            wallet(1),
            id(SANDBOX_CLOSE),
            common::abi_bytes(b"{}"),
            T0 + 1,
            R
        )
        .status_code,
        status::NOT_COVERED
    );
    let out = close(order, &s, wallet(1), T0 + 1);
    assert_eq!(out.status_code, 0);
    let [pay] = &out.outbound_intents[..] else {
        panic!()
    };
    assert_eq!(addr(pay.destination).0, wallet(1));
    assert_eq!(pay.extra[0].amount, R + FEES - SWEEP_COST);
    assert_eq!(
        t::field(&out.event_intents[0], "refund"),
        Some(R + FEES - SWEEP_COST)
    );
    assert_eq!(t::field(&out.event_intents[0], "delivered"), Some(0));
    let closed = t::applied(&s, &out);
    assert_eq!(
        close(order, &closed, wallet(1), T0 + 2).status_code,
        status::CLOSED
    );
    // Cancellation then a late delivery: no rent.
    let c = Seller::new(40);
    assert_eq!(
        deliver_as(&c, order, &closed, c.body(order, &c.opening(order))).status_code,
        status::CLOSED
    );
    // Delivered: the customer ends early, others only after the paid end.
    let (order, s, _) = delivered();
    let end = T0 + 10 + 3_600;
    assert_eq!(
        close(order, &s, wallet(9), end - 1).status_code,
        status::UNAUTHORIZED
    );
    let out = close(order, &s, wallet(9), end);
    assert_eq!(out.status_code, 0);
    assert_eq!(addr(out.outbound_intents[0].destination).0, wallet(SELLER));
    assert_eq!(out.outbound_intents[0].extra[0].amount, R);
    assert_eq!(addr(out.outbound_intents[1].destination).0, wallet(1));
    assert_eq!(
        out.outbound_intents[1].extra[0].amount,
        FEES - 2 * SWEEP_COST
    );
    assert_eq!(t::field(&out.event_intents[0], "delivered"), Some(1));
    assert_eq!(t::field(&out.event_intents[0], "paid"), Some(R));
    assert_eq!(t::field(&out.event_intents[0], "rent_refund"), Some(0));
    let out = close(order, &s, wallet(1), T0 + 11);
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents[0].extra[0].amount, 5);
    assert_eq!(
        out.outbound_intents[1].extra[0].amount,
        R + FEES - 5 - 2 * SWEEP_COST
    );
}

fn release(order: AccountAddress, s: &[u8], body: &[u8], value: u128) -> MessageOutput {
    let mut c = Call::new(
        order,
        Caller::Internal(t::at(5)),
        id(SANDBOX_RELEASE_DAUGHTER),
        common::abi_bytes(body),
        T0 + 20,
    );
    c.value = vec![(SHELL_CURRENCY_ID, value)];
    c.balance = vec![(SHELL_CURRENCY_ID, FEES + value)];
    t::call::<SandboxOrder>(s, c)
}

#[test]
fn release_daughter_follows_the_phase() {
    let req = SandboxReleaseDaughter {
        operator: [0x66; 32],
        order: 7,
    }
    .to_canonical();
    let cost = SANDBOX_RELEASE_DAUGHTER_FUNDING;
    let (order, s) = created();
    assert_eq!(
        release(order, &s, &req, cost).status_code,
        status::NOT_READY
    );
    // ACTIVE refuses: the daughter serves the paid interval until the order closes.
    let (order, s, _) = delivered();
    assert_eq!(
        release(order, &s, &req, cost).status_code,
        status::NOT_READY
    );
    let closed = t::applied(&s, &close(order, &s, wallet(1), T0 + 11));
    let request = |funding| {
        let mut c = Call::new(
            order,
            Caller::Internal(t::at(5)),
            id(SANDBOX_RELEASE_DAUGHTER),
            common::abi_bytes(&req),
            T0 + 20,
        );
        c.value = vec![(SHELL_CURRENCY_ID, funding)];
        c.balance = c.value.clone();
        t::call::<SandboxOrder>(&closed, c)
    };
    let short = request(cost - 1);
    assert_eq!(short.status_code, status::NOT_COVERED);
    assert!(short.state_update.is_none() && short.outbound_intents.is_empty());
    let out = request(cost);
    assert_eq!(out.status_code, 0, "{out:?}");
    let [m] = &out.outbound_intents[..] else {
        panic!()
    };
    let operator_order = k1::order_of(&k1::shared(&NETWORK, &t::ids()), &[0x66; 32]);
    assert_eq!(addr(m.destination), operator_order);
    assert_eq!(m.method_id, id(ORDER_RELEASE_DAUGHTER));
    assert_eq!(m.fuel_fee_shells, SANDBOX_RELEASE_DAUGHTER_FUEL);
    assert!(m.extra.is_empty());
    assert_eq!(
        tee_market_api::codec::body_bytes(&m.body).unwrap(),
        br#"{"order":7}"#
    );
    assert_eq!(
        out.callback_intents[0].handler_method_id,
        id(ORDER_RELEASE_DAUGHTER)
    );
    assert_eq!(t::field(&out.event_intents[0], "order"), Some(7));
    // An A64 operator is not the body of Interfaces §2.
    let a64 = String::from_utf8(req.clone())
        .unwrap()
        .replace(&"66".repeat(32), &"66".repeat(64));
    assert_eq!(
        release(order, &closed, a64.as_bytes(), cost).status_code,
        status::MALFORMED
    );
    assert_eq!(
        release(order, &closed, br#"{"operator":"66"}"#, cost).status_code,
        status::MALFORMED
    );
}

#[test]
fn refused_outbound_messages_emit_call_failed() {
    let (order, active, _) = delivered();
    let s = t::applied(&active, &close(order, &active, wallet(1), T0 + 11));
    let req = SandboxReleaseDaughter {
        operator: [0x66; 32],
        order: 7,
    }
    .to_canonical();
    let cost = SANDBOX_RELEASE_DAUGHTER_FUNDING;
    let sent = release(order, &s, &req, cost);
    assert_eq!(sent.status_code, 0);
    let notification = &sent.outbound_intents[0];
    let handler = sent.callback_intents[0].handler_method_id;
    assert_eq!(notification.method_id, id(ORDER_RELEASE_DAUGHTER));
    let mut c = Call::new(
        order,
        Caller::Internal(notification.destination),
        handler,
        Vec::new(),
        T0 + 30,
    );
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [0xcc; 32],
        cause_address: order,
        status_code: 1001,
    });
    let out = t::call::<SandboxOrder>(&s, c.clone());
    assert_eq!(out.status_code, 0);
    assert_eq!(t::applied(&s, &out), s);
    let [e] = &out.event_intents[..] else {
        panic!()
    };
    assert_eq!(e.event_name, CALL_FAILED);
    assert_eq!(t::field(e, "status"), Some(1001));
    assert_eq!(
        t::field(e, "method"),
        Some(id(ORDER_RELEASE_DAUGHTER).into())
    );
    assert!(t::fields(e).contains(&("cause_msg_hash".into(), vec![0xcc; 32])));
    assert!(t::event_size(e) <= 500);
    c.callback.as_mut().unwrap().status_code = 0;
    assert!(t::call::<SandboxOrder>(&s, c.clone())
        .event_intents
        .is_empty());
    // Ordinary payments request no callback; a retired payment handler has
    // no error event, recovery state or repeated payment.
    c.method = method::RECEIVE;
    c.callback.as_mut().unwrap().status_code = 1001;
    let retired = t::call::<SandboxOrder>(&s, c);
    assert_eq!(t::applied(&s, &retired), s);
    assert!(retired.event_intents.is_empty() && retired.outbound_intents.is_empty());
}

#[test]
fn receive_tops_up_in_every_operational_phase() {
    let (order, s) = created();
    let out = invoke(
        order,
        &s,
        wallet(9),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        T0,
        1,
    );
    assert_eq!(out.status_code, 0);
    assert_eq!(t::applied(&s, &out), s);
}

#[test]
fn state_round_trips() {
    let (_, s, _) = delivered();
    assert_eq!(s.len(), STATE_LEN);
    assert_eq!(State::from_bytes(&s).unwrap().to_bytes(), s);
    assert!(State::from_bytes(&s[1..]).is_none());
    // The inference presence byte is 0 with a zero digest or 1 with the digest.
    let at = 1 + 32 + sbc3::VECTOR_LEN + 3 * 32 + 64 + 32;
    assert_eq!(s[at..at + 33], [0; 33]);
    let mut bad = s.clone();
    bad[at] = 2;
    assert!(State::from_bytes(&bad).is_none());
    let mut bad = s.clone();
    bad[at + 1] = 1;
    assert!(State::from_bytes(&bad).is_none());
    // The covered byte is 0 or 1.
    let mut bad = s.clone();
    bad[at + 33] = 2;
    assert!(State::from_bytes(&bad).is_none());
    // Authorization entries follow the fixed part: a digest and a refused byte 0 or 1.
    let mut longer = s.clone();
    longer.extend_from_slice(&[7; 32]);
    longer.push(1);
    assert_eq!(
        State::from_bytes(&longer).unwrap().authorizations,
        vec![([7; 32], true)]
    );
    assert_eq!(State::from_bytes(&longer).unwrap().to_bytes(), longer);
    assert!(State::from_bytes(&longer[..longer.len() - 1]).is_none());
    *longer.last_mut().unwrap() = 2;
    assert!(State::from_bytes(&longer).is_none());
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The Block Manager row of an emitted event (`avm_events`): name, class, kind, source, topics
/// and each field with the type name and text of its AVM value kind, in the emitted order.
fn row(e: &EventIntent, src: AccountAddress) -> String {
    let b = &e.fields_binary;
    let mut i = 4;
    let mut fields = Vec::new();
    for _ in 0..u16::from_le_bytes([b[0], b[1]]) {
        let name = usize::from(u16::from_le_bytes([b[i], b[i + 1]]));
        let kind = b[i + 2];
        let len = usize::from(u16::from_le_bytes([b[i + 3], b[i + 4]]));
        i += 5;
        let key = core::str::from_utf8(&b[i..i + name]).unwrap();
        let v = &b[i + name..i + name + len];
        let mut wide = [0u8; 16];
        wide[..v.len().min(16)].copy_from_slice(&v[..v.len().min(16)]);
        let (kind, text) = match kind {
            1 => ("bool", (v == [1]).to_string()),
            2 => ("u64", u128::from_le_bytes(wide).to_string()),
            4 => ("u128", u128::from_le_bytes(wide).to_string()),
            7 => ("data", hex(v)),
            8 => ("address", format!("{}:{}", hex(&v[..32]), hex(&v[32..]))),
            other => panic!("value kind {other}"),
        };
        fields.push(format!(
            "{{\"name\": \"{key}\", \"type\": \"{kind}\", \"value\": \"{text}\"}}"
        ));
        i += name + len;
    }
    let topics: Vec<String> = e.topics.iter().map(|t| format!("\"{}\"", hex(t))).collect();
    format!(
        "  {{\"event_name\": \"{}\", \"event_class\": \"{}\", \"kind\": \"EXTERNAL\", \
         \"src_dapp_id\": \"{}\", \"src_account\": \"{}\",\n   \"topics\": [{}],\n   \
         \"fields\": [{}]}}",
        e.event_name,
        e.event_class,
        hex(&src.dapp_id),
        hex(&src.account_id),
        topics.join(", "),
        fields.join(", ")
    )
}

/// The order's created, delivered, both closed and release events as the contract emits them are exactly
/// the rows of `tests/sandbox/order_events.json`, which the seller's and the customer client's
/// parsers read (`tee-seller` `sandbox_tests.rs`).
#[test]
fn emitted_order_events_are_the_client_fixture() {
    let init = init_bytes(&terms());
    let created_out = deploy(&init, pk(1), pk(1), &sbc3::order_salt(&NONCE), R + FEES);
    let (order, s) = created();
    let c = Seller::new(40);
    let delivered_out = deliver_as(&c, order, &s, c.body(order, &c.opening(order)));
    assert_eq!(
        t::joined_numbered(&created_out.event_intents, "tee.sandbox.terms", "data"),
        terms().to_canonical()
    );
    assert_eq!(
        t::joined_numbered(&delivered_out.event_intents, "tee.sandbox.delivery", "data"),
        c.opening(order)
    );
    let active = t::applied(&s, &delivered_out);
    let cancelled = close(order, &s, wallet(1), T0 + 1);
    let ended = close(order, &active, wallet(1), T0 + 11);
    let request = SandboxReleaseDaughter {
        operator: [0x66; 32],
        order: 7,
    };
    let cost = SANDBOX_RELEASE_DAUGHTER_FUNDING;
    let released = release(
        order,
        &t::applied(&active, &ended),
        &request.to_canonical(),
        cost,
    );
    let rows: Vec<String> = [&created_out, &delivered_out, &cancelled, &ended, &released]
        .iter()
        .map(|out| {
            // The original client fixture contains only the main lifecycle events.
            // Companion openings are checked independently against the exact records below.
            row(&out.event_intents[0], order)
        })
        .collect();
    let text = format!("[\n{}\n]\n", rows.join(",\n"));
    assert_eq!(
        text,
        include_str!("../../../tests/sandbox/order_events.json"),
        "emitted:\n{text}"
    );
}

/// Extensions X12: the delivered Session moved to a new transport key and endpoint, the next
/// Rekey of `previous` signed by the original accounting key `pk(30)`, and its call body.
fn successor(
    c: &Seller,
    order: AccountAddress,
    generation: u64,
    previous: [u8; 32],
    spki: u8,
) -> (Rekey, Session, Vec<u8>) {
    let opening = c.opening(order);
    let delivery = Delivery::from_canonical(&opening).unwrap();
    let mut session = delivery.manifest.clone();
    session.boot_sha256 = [spki; 32];
    session.tls_spki_sha256 = [spki; 32];
    session.endpoint = [spki; 66];
    let record = Rekey {
        network: NETWORK,
        lease: Address::new(order.dapp_id, order.account_id).0,
        delivery_sha256: sha256(&opening),
        previous_binding_sha256: previous,
        generation,
        boot_sha256: session.boot_sha256,
        session_sha256: session.sha256(),
        evidence_sha256: [0x42; 32],
    };
    let body = rekey_body(&delivery, &record, &session, &sk(30));
    (record, session, body)
}

fn rekey_body(d: &Delivery, record: &Rekey, session: &Session, signer: &SigningKey) -> Vec<u8> {
    common::abi_bytes(
        &SandboxRekey {
            delivery: d.clone(),
            record: *record,
            signature: signer.sign(&record.sha256()).to_bytes(),
            session: session.clone(),
        }
        .to_canonical(),
    )
}

fn rekey_call(
    order: AccountAddress,
    s: &[u8],
    from: [u8; 64],
    body: Vec<u8>,
    time: u32,
) -> MessageOutput {
    invoke(order, s, from, id(SANDBOX_REKEY), body, time, FEES)
}

/// Extensions X12: only the selected seller's wallet commits the next generation of the same
/// delivery while ACTIVE before the paid end; it is signed by the original accounting key and
/// changes only the Session's Boot, SPKI and endpoint to a new SPKI. The original binding is
/// generation 0; an identical repeat has no second effect; another generation refuses.
#[test]
fn rekey_commits_the_next_binding_once() {
    let (order, s, c) = delivered();
    let opening = c.opening(order);
    let original = Delivery::from_canonical(&opening).unwrap();
    let active = State::from_bytes(&s).unwrap();
    assert_eq!(active.current_generation, 0);
    assert_eq!(active.current_binding_sha256, sha256(&opening));
    assert_eq!(active.current_session_sha256, original.manifest.sha256());
    assert_eq!(active.current_spki_sha256, [10; 32]);
    let seller = wallet(c.seller);
    let (record, session, body) = successor(&c, order, 1, sha256(&opening), 0x51);
    assert_eq!(session.endpoint, [0x51; 66]);
    assert_ne!(session.endpoint, original.manifest.endpoint);
    assert_eq!(record.session_sha256, session.sha256());
    // Not from the customer, nor while PENDING, nor after the paid end.
    assert_eq!(
        rekey_call(order, &s, wallet(1), body.clone(), T0 + 20).status_code,
        status::UNAUTHORIZED
    );
    let (pending_order, pending) = created();
    assert_eq!(
        rekey_call(pending_order, &pending, seller, body.clone(), T0 + 20).status_code,
        status::CLOSED
    );
    let end = u32::try_from(active.ends_at).unwrap();
    assert_eq!(
        rekey_call(order, &s, seller, body.clone(), end).status_code,
        status::CLOSED
    );
    // Another signer than the original accounting key.
    let forged = rekey_body(&original, &record, &session, &sk(31));
    assert_eq!(
        rekey_call(order, &s, seller, forged, T0 + 20).status_code,
        status::BAD_CERT
    );
    // An immutable Session member changed, or the SPKI kept.
    let mut changed = session.clone();
    changed.accounting_pubkey = pk(31);
    let changed_record = Rekey {
        session_sha256: changed.sha256(),
        ..record
    };
    let body_changed = rekey_body(&original, &changed_record, &changed, &sk(30));
    assert_eq!(
        rekey_call(order, &s, seller, body_changed, T0 + 20).status_code,
        status::MALFORMED
    );
    let (kept, kept_session, _) = successor(&c, order, 1, sha256(&opening), 0x51);
    let mut same_key = kept_session.clone();
    same_key.tls_spki_sha256 = [10; 32];
    let same_record = Rekey {
        session_sha256: same_key.sha256(),
        ..kept
    };
    assert_eq!(
        rekey_call(
            order,
            &s,
            seller,
            rekey_body(&original, &same_record, &same_key, &sk(30)),
            T0 + 20
        )
        .status_code,
        status::MALFORMED
    );
    // A skipped generation or a foreign predecessor.
    let (_, _, skipped) = successor(&c, order, 2, sha256(&opening), 0x51);
    assert_eq!(
        rekey_call(order, &s, seller, skipped, T0 + 20).status_code,
        status::CLOSED
    );
    let (_, _, foreign) = successor(&c, order, 1, [0x77; 32], 0x51);
    assert_eq!(
        rekey_call(order, &s, seller, foreign, T0 + 20).status_code,
        status::CLOSED
    );
    let out = rekey_call(order, &s, seller, body.clone(), T0 + 20);
    assert_eq!(out.status_code, 0, "{out:?}");
    assert!(out.outbound_intents.is_empty());
    let e = &out.event_intents[0];
    assert_eq!(
        t::joined_numbered(&out.event_intents, "tee.sandbox.session", "data"),
        session.to_canonical()
    );
    assert_eq!(e.event_name, REKEY);
    assert_eq!(
        t::fields(e),
        vec![
            ("binding_sha256".into(), record.sha256().to_vec()),
            ("boot_sha256".into(), record.boot_sha256.to_vec()),
            ("evidence_sha256".into(), record.evidence_sha256.to_vec()),
            ("generation".into(), 1u64.to_le_bytes().to_vec()),
            ("session_sha256".into(), session.sha256().to_vec()),
            (
                "signature".into(),
                sk(30).sign(&record.sha256()).to_bytes().to_vec()
            ),
        ]
    );
    let s1 = t::applied(&s, &out);
    let rekeyed = State::from_bytes(&s1).unwrap();
    assert_eq!(rekeyed.current_generation, 1);
    assert_eq!(rekeyed.current_binding_sha256, record.sha256());
    assert_eq!(rekeyed.current_session_sha256, session.sha256());
    assert_eq!(rekeyed.current_spki_sha256, [0x51; 32]);
    assert_eq!(rekeyed.delivery_sha256, active.delivery_sha256);
    // The identical committed successor again: no second effect.
    let again = rekey_call(order, &s1, seller, body, T0 + 21);
    assert_eq!(again.status_code, 0);
    assert!(again.event_intents.is_empty());
    assert_eq!(t::applied(&s1, &again), s1);
    // X12: the SPKI is new against the stored one, not only against that of the original Delivery.
    let (kept, mut same_key, _) = successor(&c, order, 2, record.sha256(), 0x52);
    same_key.tls_spki_sha256 = [0x51; 32];
    let kept = Rekey {
        session_sha256: same_key.sha256(),
        ..kept
    };
    let body = rekey_body(&original, &kept, &same_key, &sk(30));
    let out = rekey_call(order, &s1, seller, body, T0 + 22);
    assert_eq!(out.status_code, status::MALFORMED);
    assert!(out.state_update.is_none() && out.event_intents.is_empty());
    // The next generation follows the committed one.
    let (_, _, next) = successor(&c, order, 2, record.sha256(), 0x52);
    let out = rekey_call(order, &s1, seller, next, T0 + 22);
    assert_eq!(out.status_code, 0, "{out:?}");
    assert_eq!(
        State::from_bytes(&t::applied(&s1, &out))
            .unwrap()
            .current_generation,
        2
    );
}

/// Extensions X12: a module-route generation commits under the same checks as a direct one.
/// The Order sees the RekeyEvidence, which on the module route carries the proved recheck,
/// only through the signed `evidence_sha256`; it validates local commitments, not hardware.
#[test]
fn a_module_route_rekey_commits_under_the_direct_route_checks() {
    let (order, s, c) = delivered();
    let opening = c.opening(order);
    let original = Delivery::from_canonical(&opening).unwrap();
    let seller = wallet(c.seller);
    let (direct, session, _) = successor(&c, order, 1, sha256(&opening), 0x51);
    let record = Rekey {
        evidence_sha256: [0x43; 32],
        ..direct
    };
    assert_ne!(record.sha256(), direct.sha256());
    let body = rekey_body(&original, &record, &session, &sk(30));
    assert_eq!(
        rekey_call(order, &s, wallet(1), body.clone(), T0 + 20).status_code,
        status::UNAUTHORIZED
    );
    let forged = rekey_body(&original, &record, &session, &sk(31));
    assert_eq!(
        rekey_call(order, &s, seller, forged, T0 + 20).status_code,
        status::BAD_CERT
    );
    let skipped = Rekey {
        generation: 2,
        ..record
    };
    assert_eq!(
        rekey_call(
            order,
            &s,
            seller,
            rekey_body(&original, &skipped, &session, &sk(30)),
            T0 + 20
        )
        .status_code,
        status::CLOSED
    );
    let out = rekey_call(order, &s, seller, body, T0 + 20);
    assert_eq!(out.status_code, 0, "{out:?}");
    let rekeyed = State::from_bytes(&t::applied(&s, &out)).unwrap();
    assert_eq!(rekeyed.current_generation, 1);
    assert_eq!(rekeyed.current_binding_sha256, record.sha256());
    // The direct successor of the same generation now conflicts.
    let direct_body = rekey_body(&original, &direct, &session, &sk(30));
    assert_eq!(
        rekey_call(order, &t::applied(&s, &out), seller, direct_body, T0 + 21).status_code,
        status::CLOSED
    );
}

const BUYER: u8 = 60;
const BOOK: [u8; 64] = [0x5b; 64];

/// A delivered covered inference order whose Session holds the inference wallet key `pk(BUYER)`.
fn covered_delivery() -> (AccountAddress, Vec<u8>, Delivery) {
    covered_delivery_for(sandbox_records::BuyerWalletIdentity::LegacyPublicKey(pk(
        BUYER,
    )))
}
fn covered_delivery_for(
    buyer_wallet: sandbox_records::BuyerWalletIdentity,
) -> (AccountAddress, Vec<u8>, Delivery) {
    let x = inference_terms();
    let init = init_bytes(&x);
    let s = t::state(&deploy(&init, pk(1), pk(1), &sbc3::order_salt(&NONCE), R));
    let order = order_of(&init);
    let c = Seller::new(SELLER);
    let mut m = c.session(order);
    m.terms_sha256 = x.sha256();
    m.inference = Some(SessionInference {
        buyer_wallet,
        recovery_capsule_sha256: [1; 32],
        inference_policy_sha256: x.inference_policy_sha256().unwrap(),
    });
    let d = Delivery {
        manifest: m,
        attestation_challenge: [1; 32],
        evidence_sha256: [2; 32],
    };
    let out = deliver_as(&c, order, &s, c.body(order, &d.to_canonical()));
    assert_eq!(out.status_code, 0, "{out:?}");
    (order, t::applied(&s, &out), d)
}

fn covered_order(order: AccountAddress, d: &Delivery) -> CoveredOrder {
    CoveredOrder {
        network: NETWORK,
        lease: Address::new(order.dapp_id, order.account_id).0,
        terms_sha256: inference_terms().sha256(),
        delivery_sha256: d.sha256(),
        buyer_wallet: wallet(BUYER),
        nonce: 7,
        book: BOOK,
        method: method::MARKET_ORDER,
        value: vec![1, 2, 0, 0, 0, 5],
        fuel_fee_shells: 99,
        body_sha256: [0x0b; 32],
        authorization_id: [0x1d; 32],
    }
}

fn authorization(
    order: AccountAddress,
    from: [u8; 64],
    d: &Delivery,
    o: &CoveredOrder,
    signer: &SigningKey,
    value: u128,
) -> Call {
    let body = AuthorizeOrder {
        delivery: d.clone(),
        order: o.clone(),
        signature: signer.sign(&o.sha256()).to_bytes(),
    }
    .to_canonical();
    let mut c = Call::new(
        order,
        Caller::Internal(avm(Address(from))),
        id(SANDBOX_AUTHORIZE_ORDER),
        common::abi_bytes(&body),
        T0 + 20,
    );
    c.value = vec![(SHELL_CURRENCY_ID, value)];
    c.balance = vec![(SHELL_CURRENCY_ID, R + 2 * PAYOUT_FEE + value)];
    c
}

fn authorize_call(
    order: AccountAddress,
    s: &[u8],
    from: [u8; 64],
    d: &Delivery,
    o: &CoveredOrder,
    signer: &SigningKey,
    value: u128,
) -> MessageOutput {
    t::call::<SandboxOrder>(s, authorization(order, from, d, o, signer, value))
}

#[test]
fn covered_delivery_v2_uses_the_stable_buyer_wallet_and_original_accounting_key() {
    use tee_market_api::wallet_account::multisig_identity;
    let owner = Address::new([0x82; 32], [0x82; 32]);
    let wallet_id = multisig_identity(owner, &[0xA2; 32], false);
    let identity = sandbox_records::BuyerWalletIdentity::Stable {
        wallet_id,
        operational_key: pk(BUYER),
        generation: 1,
    };
    let (order, state, delivery) = covered_delivery_for(identity);
    // The exact committed Delivery retains its initial finalized authority;
    // it does not change when the canonical Wallet later rotates its key.
    let canonical = delivery.to_canonical();
    assert_eq!(Delivery::from_canonical(&canonical).unwrap(), delivery);
    let buyer = sbc3::wallet(&NETWORK, &vector(), &wallet_id).unwrap();
    assert_ne!(buyer, wallet(BUYER));
    let mut purchase = covered_order(order, &delivery);
    purchase.buyer_wallet = buyer;
    let result = authorize_call(order, &state, buyer, &delivery, &purchase, &sk(30), FEES);
    assert_eq!(result.status_code, 0);
    let after = State::from_bytes(&t::applied(&state, &result)).unwrap();
    assert_eq!(after.authorizations.len(), 1);
    assert_eq!(after.authorizations[0].0, purchase.sha256());
    assert_eq!(after.delivery_sha256, delivery.sha256());
    assert_eq!(result.outbound_intents.len(), 1);
    let body = tee_market_api::codec::body_bytes(&result.outbound_intents[0].body).unwrap();
    let referral = SandboxReferral::from_canonical(body).unwrap();
    assert_eq!(referral.buyer_wallet, buyer);
    assert_eq!(referral.beneficiary, wallet(SELLER));
}

#[test]
fn fresh_v2_customer_can_cancel_before_principal_is_funded() {
    use sandbox_records::{LeaseFundingWallet, OrderInitV2};
    use tee_market_api::wallet_account::multisig_identity;
    let owner = Address::new([0x83; 32], [0x83; 32]);
    let deployment_nonce = [0xA4; 32];
    let v2 = OrderInitV2 {
        funding_wallet: LeaseFundingWallet {
            owner: owner.0,
            deployment_nonce,
            migrate_boosts: false,
            wallet_id: multisig_identity(owner, &deployment_nonce, false),
        },
        order: OrderInit {
            network: NETWORK,
            market_package_vector: vector(),
            terms: terms(),
        },
    };
    let payer = v2.funding_wallet.address(&v2.order).unwrap();
    let init = v2.to_canonical();
    let order = order_of(&init);
    // The deploy's actual usable native reserve is separate from the quote.
    let reserve = PAYOUT_FEE + tee_market_api::FEE_UNIT;
    let created = t::init::<SandboxOrder>(deployment_call(
        &init,
        pk(1),
        pk(1),
        &sbc3::order_salt(&NONCE),
        reserve,
    ));
    assert_eq!(created.status_code, 0);
    let awaiting = t::state(&created);
    assert_eq!(
        State::from_bytes(&awaiting).unwrap().phase,
        AWAITING_FUNDING
    );
    let mut call = Call::new(
        order,
        Caller::Internal(avm(Address(payer))),
        id(SANDBOX_CLOSE),
        common::abi_bytes(b"{}"),
        T0 + 1,
    );
    call.balance = vec![(SHELL_CURRENCY_ID, reserve)];
    call.fuel = 2 * tee_market_api::FEE_UNIT;
    let closed = t::call::<SandboxOrder>(&awaiting, call.clone());
    assert_eq!(closed.status_code, 0);
    let after = t::applied(&awaiting, &closed);
    assert_eq!(State::from_bytes(&after).unwrap().phase, CLOSED_PHASE);
    let [pay] = closed.outbound_intents.as_slice() else {
        panic!("one native refund")
    };
    assert_eq!(pay.destination, avm(Address(payer)));
    assert_eq!(pay.extra, shell(reserve - PAYOUT_FEE));
    let [closed_event] = closed.event_intents.as_slice() else {
        panic!("one close event")
    };
    assert_eq!(closed_event.event_name, CLOSED);
    assert_eq!(t::field(closed_event, "paid"), Some(0));
    assert_eq!(t::field(closed_event, "rent_refund"), Some(0));
    assert_eq!(t::field(closed_event, "refund"), Some(reserve - PAYOUT_FEE));
    // Native funds that remain or arrive after close still use ordinary sweep.
    let extra = PAYOUT_FEE + R;
    let swept = sweep_call(order, &after, payer, extra);
    assert_eq!(swept.status_code, 0);
    assert_eq!(swept.outbound_intents[0].destination, avm(Address(payer)));
    assert_eq!(swept.outbound_intents[0].extra, shell(R));
    assert_eq!(
        State::from_bytes(&t::applied(&after, &swept))
            .unwrap()
            .phase,
        CLOSED_PHASE
    );
    // A routine cancellation with no useful remainder is still terminal.
    call.balance = vec![(SHELL_CURRENCY_ID, 1)];
    let closed_empty = t::call::<SandboxOrder>(&awaiting, call);
    assert_eq!(closed_empty.status_code, 0);
    assert!(closed_empty.outbound_intents.is_empty());
    assert_eq!(
        State::from_bytes(&t::applied(&awaiting, &closed_empty))
            .unwrap()
            .phase,
        CLOSED_PHASE
    );
}

#[test]
fn fresh_operational_init_requires_v2() {
    // Policy regression: old bytes are valid historical records, not an Init
    // selector for creating a new lease on the fresh market.
    let legacy = init_bytes(&terms());
    let denied = t::init::<SandboxOrder>(deployment_call(
        &legacy,
        pk(1),
        pk(1),
        &sbc3::order_salt(&NONCE),
        R + FEES,
    ));
    assert_eq!(denied.status_code, status::MALFORMED);
    assert!(denied.state_update.is_none());
}

#[test]
fn v2_lease_refunds_the_actual_stable_principal_payer_and_preserves_original_price() {
    use sandbox_records::{BuyerWalletIdentity, LeaseFundingWallet, OrderInitV2};
    use tee_market_api::wallet_account::multisig_identity;
    let seller_id = multisig_identity(Address::new([0x84; 32], [0x84; 32]), &[0xA5; 32], false);
    let stable_seller = sbc3::wallet(&NETWORK, &vector(), &seller_id).unwrap();
    let x = Terms {
        seller_wallet: stable_seller,
        ..inference_terms()
    };
    let owner = Address::new([0x82; 32], [0x82; 32]);
    let deployment_nonce = [0xA2; 32];
    let wallet_id = multisig_identity(owner, &deployment_nonce, false);
    let v2 = OrderInitV2 {
        funding_wallet: LeaseFundingWallet {
            owner: owner.0,
            deployment_nonce,
            migrate_boosts: false,
            wallet_id,
        },
        order: OrderInit {
            network: NETWORK,
            market_package_vector: vector(),
            terms: x.clone(),
        },
    };
    let payer = v2.funding_wallet.address(&v2.order).unwrap();
    assert_ne!(payer, wallet(1));
    let init = v2.to_canonical();
    assert_eq!(OrderInitV2::from_canonical(&init).unwrap(), v2);
    let order = order_of(&init);
    // Native deployment reserve is not principal, even if larger than rent.
    let out = deploy(&init, pk(1), pk(1), &sbc3::order_salt(&NONCE), FEES);
    assert_eq!(out.status_code, 0);
    let reconstructed = t::joined_numbered(&out.event_intents, "tee.sandbox.order_init", "data");
    assert_eq!(reconstructed, init);
    assert_eq!(OrderInitV2::from_canonical(&reconstructed).unwrap(), v2);
    assert!(out.event_intents.len() <= 256);
    assert!(out
        .event_intents
        .iter()
        .all(|e| e.fields_binary.len() <= 500));
    assert!(!out
        .event_intents
        .iter()
        .any(|e| e.event_name == "tee.sandbox.terms"));
    let awaiting = t::state(&out);
    let s = State::from_bytes(&awaiting).unwrap();
    assert_eq!(
        (s.phase, s.rent, s.customer_wallet),
        (AWAITING_FUNDING, R, payer)
    );
    let mut fund = Call::new(
        order,
        Caller::Internal(avm(Address(payer))),
        id(SANDBOX_FUND),
        common::abi_bytes(b"{}"),
        T0 + 1,
    );
    fund.value = vec![(SHELL_CURRENCY_ID, R)];
    fund.balance = vec![(SHELL_CURRENCY_ID, FEES + R)];
    fund.fuel = tee_market_api::FEE_UNIT;
    let funded_out = t::call::<SandboxOrder>(&awaiting, fund.clone());
    assert_eq!(funded_out.status_code, 0);
    assert!(funded_out.outbound_intents.is_empty());
    let funded = t::state(&funded_out);
    let s = State::from_bytes(&funded).unwrap();
    assert_eq!((s.phase, s.rent, s.customer_wallet), (PENDING, R, payer));
    let e = &funded_out.event_intents[0];
    assert_eq!(e.event_name, FUNDED);
    assert_eq!(t::field(e, "rent"), Some(R));
    assert_eq!(t::fields(e)[0], ("payer".into(), payer.to_vec()));
    // An ordinary network sponsor tops up the native budget, without becoming
    // a principal payer or changing the immutable refund destination.
    let top = tee_market_api::FEE_UNIT;
    let mut network = Call::new(
        order,
        Caller::Internal(avm(Address(wallet(9)))),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        T0 + 2,
    );
    network.value = vec![(SHELL_CURRENCY_ID, top)];
    network.balance = vec![(SHELL_CURRENCY_ID, FEES + R + top)];
    network.fuel = 2 * tee_market_api::FEE_UNIT;
    let topped_out = t::call::<SandboxOrder>(&funded, network.clone());
    assert_eq!(topped_out.status_code, 0);
    let topped = t::applied(&funded, &topped_out);
    assert_eq!(State::from_bytes(&topped).unwrap(), s);
    // The dedicated inference Wallet and its accepted Session accounting
    // key are independent of the actual lease principal payer.
    let inference_wallet_id = multisig_identity(owner, &[0xA3; 32], false);
    let inference_buyer = sbc3::wallet(&NETWORK, &vector(), &inference_wallet_id).unwrap();
    assert_ne!(inference_buyer, payer);
    let seller = Seller::new(SELLER);
    let mut manifest = seller.session(order);
    manifest.terms_sha256 = x.sha256();
    manifest.seller_wallet = stable_seller;
    manifest.inference = Some(SessionInference {
        buyer_wallet: BuyerWalletIdentity::Stable {
            wallet_id: inference_wallet_id,
            operational_key: pk(BUYER),
            generation: 1,
        },
        recovery_capsule_sha256: [1; 32],
        inference_policy_sha256: x.inference_policy_sha256().unwrap(),
    });
    let delivery = Delivery {
        manifest,
        attestation_challenge: [1; 32],
        evidence_sha256: [2; 32],
    };
    let opening = delivery.to_canonical();
    let pre = Preimage {
        kind: sbc3::LEASE_DELIVERED,
        scope: sbc3::scope(&NETWORK, &addr(order).0, &stable_seller),
        issued_at: seller.issued_at,
        digest: sha256(&opening),
        aux: seller_id,
    };
    let cert = Certificate {
        signature: sk(seller.parent).sign(&sha256(&pre.to_bytes())).to_bytes(),
        preimage: pre,
    }
    .to_bytes();
    let carrier = Carrier {
        registration: seller.registration(),
        certificate: cert,
        delivery: Some(&opening),
    };
    let mut delivered_call = Call::new(
        order,
        Caller::Internal(avm(Address(stable_seller))),
        method::STREAM_INVOICE,
        common::abi_bytes(&carrier.encode()),
        T0 + 10,
    );
    delivered_call.balance = vec![(SHELL_CURRENCY_ID, FEES + R + top)];
    delivered_call.fuel = 12 * tee_market_api::FEE_UNIT;
    let delivered_out = t::call::<SandboxOrder>(&topped, delivered_call.clone());
    assert_eq!(delivered_out.status_code, 0);
    let active = t::state(&delivered_out);
    let s = State::from_bytes(&active).unwrap();
    assert_eq!(
        (s.phase, s.customer_wallet, s.delivery_sha256),
        (ACTIVE, payer, delivery.sha256())
    );
    let mut purchase = covered_order(order, &delivery);
    purchase.buyer_wallet = inference_buyer;
    purchase.terms_sha256 = x.sha256();
    let mut authorize = authorization(
        order,
        inference_buyer,
        &delivery,
        &purchase,
        &sk(30),
        SANDBOX_REFERRAL_FUNDING,
    );
    authorize.balance = vec![(SHELL_CURRENCY_ID, FEES + R + top + SANDBOX_REFERRAL_FUNDING)];
    authorize.fuel = 12 * tee_market_api::FEE_UNIT;
    let authorized_out = t::call::<SandboxOrder>(&active, authorize.clone());
    assert_eq!(authorized_out.status_code, 0);
    let authorized = t::state(&authorized_out);
    let a = State::from_bytes(&authorized).unwrap();
    assert_eq!(a.customer_wallet, payer);
    assert_eq!(a.authorizations[0].0, purchase.sha256());
    let body = tee_market_api::codec::body_bytes(&authorized_out.outbound_intents[0].body).unwrap();
    assert_eq!(
        SandboxReferral::from_canonical(body).unwrap().buyer_wallet,
        inference_buyer
    );
    let mut close_call = Call::new(
        order,
        Caller::Internal(avm(Address(payer))),
        id(SANDBOX_CLOSE),
        common::abi_bytes(b"{}"),
        T0 + 20,
    );
    close_call.balance = vec![(SHELL_CURRENCY_ID, FEES + R + top)];
    close_call.fuel = 2 * tee_market_api::FEE_UNIT;
    let closed = t::call::<SandboxOrder>(&authorized, close_call.clone());
    assert_eq!(closed.status_code, 0);
    assert_eq!(
        State::from_bytes(&t::state(&closed)).unwrap().phase,
        CLOSED_PHASE
    );
    let paid = 10 * 5;
    let refund = FEES + R + top - paid - 2 * PAYOUT_FEE;
    assert_eq!(closed.outbound_intents.len(), 2);
    for (out, address, amount) in [
        (&closed.outbound_intents[0], stable_seller, paid),
        (&closed.outbound_intents[1], payer, refund),
    ] {
        assert_eq!(out.destination, avm(Address(address)));
        assert_eq!(out.extra, shell(amount));
    }
    assert_eq!(
        t::field(&closed.event_intents[0], "rent_refund"),
        Some(R - paid)
    );
    if let Some(path) = std::env::var_os("SANDBOX_V2_LEASE_FUNDING_VECTORS") {
        let vectors = t::vector::<SandboxOrder>("v2-initial-principal", &awaiting, &fund)
            + &t::vector::<SandboxOrder>("v2-network-topup", &funded, &network)
            + &t::vector::<SandboxOrder>("v2-delivery", &topped, &delivered_call)
            + &t::vector::<SandboxOrder>(
                "v2-independent-inference-authorization",
                &active,
                &authorize,
            )
            + &t::vector::<SandboxOrder>("v2-close-actual-payer", &authorized, &close_call);
        std::fs::write(path, vectors).unwrap();
    }
}

/// Opt-in SDK vectors of `tests/storage_footprint.py` on an order that already holds each given
/// number of authorizations: its next authorization, and the daughter release once it is CLOSED.
#[test]
fn storage_vectors() {
    let Ok(path) = std::env::var("SANDBOX_ORDER_VECTORS") else {
        return;
    };
    let held: usize = std::env::var("SANDBOX_ORDER_AUTHORIZATIONS")
        .unwrap()
        .parse()
        .unwrap();
    let (order, s, d) = covered_delivery();
    let mut s = State::from_bytes(&s).unwrap();
    s.authorizations = (0..held as u64)
        .map(|n| (sha256(&n.to_le_bytes()), false))
        .collect();
    let mode = |s: &[u8]| match 39 + 20 + s.len() {
        0..=65_536 => StateOutputMode::FullReplace,
        _ => StateOutputMode::DataPatchList,
    };
    let state = s.to_bytes();
    let o = covered_order(order, &d);
    let mut c = authorization(order, wallet(BUYER), &d, &o, &sk(30), FEES);
    c.mode = mode(&state);
    let out = t::call::<SandboxOrder>(&state, c.clone());
    assert_eq!(out.status_code, 0);
    let mut vectors = t::vector::<SandboxOrder>("authorize", &state, &c);
    s = State::from_bytes(&t::applied(&state, &out)).unwrap();
    assert_eq!(s.authorizations.len(), held + 1);
    s.phase = CLOSED_PHASE;
    let state = s.to_bytes();
    let body = SandboxReleaseDaughter {
        operator: [0x0a; 32],
        order: u64::MAX,
    }
    .to_canonical();
    let release = common::abi_bytes(&body);
    let from = Caller::Internal(avm(Address(wallet(SELLER))));
    let mut c = Call::new(order, from, id(SANDBOX_RELEASE_DAUGHTER), release, T0 + 20);
    c.value = vec![(SHELL_CURRENCY_ID, FEES)];
    c.balance = c.value.clone();
    c.mode = mode(&state);
    assert_eq!(t::call::<SandboxOrder>(&state, c.clone()).status_code, 0);
    vectors += &t::vector::<SandboxOrder>("release", &state, &c);
    std::fs::write(path, vectors).unwrap();
}

/// Extensions X7.1: the committed inference wallet of a covered ACTIVE order authorizes one
/// exact CoveredOrder signed by the original accounting key; the Order commits it once, emits
/// `order_authorized` and sends `market.sandbox_referral` with its K1 opening, market context,
/// purchase commitment, the selected seller as beneficiary and the paid end to the exact Book,
/// at the caller's reserve.
#[test]
fn covered_authorization_is_committed_once_and_notifies_the_book() {
    let (order, s, d) = covered_delivery();
    assert_eq!(d.manifest.endpoint, [0xa7; 66]);
    assert_eq!(
        State::from_bytes(&s).unwrap().current_session_sha256,
        d.manifest.sha256()
    );
    let o = covered_order(order, &d);
    let cost = SANDBOX_REFERRAL_FUNDING;
    let buyer = wallet(BUYER);
    let signer = sk(30);
    // Another caller, another signer, a foreign field, a short reserve.
    assert_eq!(
        authorize_call(order, &s, wallet(1), &d, &o, &signer, cost).status_code,
        status::UNAUTHORIZED
    );
    assert_eq!(
        authorize_call(order, &s, buyer, &d, &o, &sk(31), cost).status_code,
        status::BAD_CERT
    );
    for wrong in [
        CoveredOrder {
            lease: [0; 64],
            ..o.clone()
        },
        CoveredOrder {
            terms_sha256: [0; 32],
            ..o.clone()
        },
        CoveredOrder {
            buyer_wallet: wallet(1),
            ..o.clone()
        },
        CoveredOrder {
            method: method::MARKET_SELL,
            ..o.clone()
        },
    ] {
        assert_eq!(
            authorize_call(order, &s, buyer, &d, &wrong, &signer, cost).status_code,
            status::MALFORMED
        );
    }
    let mut short = authorization(order, buyer, &d, &o, &signer, cost);
    short.balance = vec![(SHELL_CURRENCY_ID, R + 2 * PAYOUT_FEE + cost - 1)];
    let rejected = t::call::<SandboxOrder>(&s, short);
    assert_eq!(rejected.status_code, status::NOT_COVERED);
    assert!(rejected.outbound_intents.is_empty());
    let out = authorize_call(order, &s, buyer, &d, &o, &signer, cost);
    assert_eq!(out.status_code, 0, "{out:?}");
    let [m] = &out.outbound_intents[..] else {
        panic!()
    };
    assert_eq!(addr(m.destination).0, BOOK);
    assert_eq!(m.method_id, id(MARKET_SANDBOX_REFERRAL));
    assert_eq!(m.fuel_fee_shells, SANDBOX_REFERRAL_FUEL);
    assert!(m.extra.is_empty());
    let referral =
        SandboxReferral::from_canonical(tee_market_api::codec::body_bytes(&m.body).unwrap())
            .unwrap();
    let init = init_bytes(&inference_terms());
    let mut context = NETWORK.to_vec();
    context.extend_from_slice(&vector());
    let active = State::from_bytes(&s).unwrap();
    assert_eq!(
        referral,
        SandboxReferral {
            lease_owner: pk(1),
            lease_nonce: NONCE,
            lease_init_hash: blake3(&init),
            market_context_sha256: sha256(&context),
            buyer_wallet: buyer,
            authorization_id: o.authorization_id,
            purchase_sha256: o.purchase().sha256(),
            beneficiary: wallet(SELLER),
            ends_at: active.ends_at,
        }
    );
    // The opening derives the Order's own address.
    assert_eq!(
        sbc3::order_address(
            &PACKAGE,
            &referral.lease_owner,
            &referral.lease_nonce,
            &referral.lease_init_hash
        ),
        Address::new(order.dapp_id, order.account_id).0
    );
    let [e] = &out.event_intents[..] else {
        panic!()
    };
    assert_eq!(e.event_name, ORDER_AUTHORIZED);
    assert_eq!(
        t::fields(e),
        vec![("order_sha256".into(), o.sha256().to_vec())]
    );
    let s1 = t::applied(&s, &out);
    assert_eq!(
        State::from_bytes(&s1).unwrap().authorizations,
        vec![(o.sha256(), false)]
    );
    let [c] = &out.callback_intents[..] else {
        panic!()
    };
    assert_eq!(c.handler_method_id, referral_handler(0));
    // The identical authorization again: no second notification.
    let again = authorize_call(order, &s1, buyer, &d, &o, &signer, cost);
    assert_eq!(again.status_code, 0);
    assert!(again.outbound_intents.is_empty() && again.event_intents.is_empty());
    // Another purchase is its own authorization.
    let next = CoveredOrder {
        nonce: 8,
        authorization_id: [0x1e; 32],
        ..o.clone()
    };
    let out = authorize_call(order, &s1, buyer, &d, &next, &signer, cost);
    assert_eq!(out.status_code, 0);
    assert_eq!(
        State::from_bytes(&t::applied(&s1, &out))
            .unwrap()
            .authorizations,
        vec![(o.sha256(), false), (next.sha256(), false)]
    );
    // Closing prevents any new authorization.
    let closed = t::applied(&s1, &close(order, &s1, wallet(1), T0 + 21));
    assert_eq!(
        authorize_call(order, &closed, buyer, &d, &next, &signer, cost).status_code,
        status::CLOSED
    );
}

/// The AVM callback of the Order's message with handler `handler`, refused by `from` with
/// `status`.
fn refused(
    order: AccountAddress,
    s: &[u8],
    from: [u8; 64],
    handler: u64,
    status: u32,
    reported: bool,
) -> Vec<u8> {
    let mut c = Call::new(
        order,
        Caller::Internal(avm(Address(from))),
        handler,
        Vec::new(),
        T0 + 20,
    );
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [0xcc; 32],
        cause_address: avm(Address(from)),
        status_code: status,
    });
    let out = t::call::<SandboxOrder>(s, c);
    assert_eq!(out.status_code, 0, "{out:?}");
    assert_eq!(out.event_intents.len(), usize::from(reported));
    t::applied(s, &out)
}

/// Extensions X7.1, G11: an identical retry resends only a proved-refused original referral
/// notification, also after close before the paid end; an unknown or accepted outcome and
/// another message's refusal send nothing again, and the authorization stays committed once.
#[test]
fn a_proved_refused_referral_is_resent_by_the_identical_authorization() {
    let (order, s, d) = covered_delivery();
    let o = covered_order(order, &d);
    let cost = SANDBOX_REFERRAL_FUNDING;
    let buyer = wallet(BUYER);
    let signer = sk(30);
    let out = authorize_call(order, &s, buyer, &d, &o, &signer, cost);
    assert_eq!(out.status_code, 0, "{out:?}");
    let first = out.outbound_intents[0].body.clone();
    let s1 = t::applied(&s, &out);
    // Unknown outcome, an accepted notification or another message's refusal: no resend.
    for (handler, status) in [
        (referral_handler(0), 0),
        (method::WALLET_CALLBACK, 1001),
        (referral_handler(1), 1001),
    ] {
        let after = refused(order, &s1, BOOK, handler, status, false);
        assert_eq!(after, s1);
        let again = authorize_call(order, &after, buyer, &d, &o, &signer, cost);
        assert_eq!(again.status_code, 0);
        assert!(again.outbound_intents.is_empty() && again.event_intents.is_empty());
    }
    // The Book refused the original notification.
    let s2 = refused(order, &s1, BOOK, referral_handler(0), 1001, true);
    assert_eq!(
        State::from_bytes(&s2).unwrap().authorizations,
        vec![(o.sha256(), true)]
    );
    // A different authorization does not resend it; the identical one does, once, after close.
    let closed = t::applied(&s2, &close(order, &s2, wallet(1), T0 + 20));
    let other = CoveredOrder {
        nonce: 8,
        ..o.clone()
    };
    assert_eq!(
        authorize_call(order, &closed, buyer, &d, &other, &signer, cost).status_code,
        status::CLOSED
    );
    let retry = authorize_call(order, &closed, buyer, &d, &o, &signer, cost);
    assert_eq!(retry.status_code, 0, "{retry:?}");
    let [m] = &retry.outbound_intents[..] else {
        panic!()
    };
    assert_eq!(addr(m.destination).0, BOOK);
    assert_eq!(m.method_id, id(MARKET_SANDBOX_REFERRAL));
    assert_eq!(m.body, first);
    assert_eq!(
        retry.callback_intents[0].handler_method_id,
        referral_handler(0)
    );
    assert!(retry.event_intents.is_empty());
    let s3 = t::applied(&closed, &retry);
    assert_eq!(
        State::from_bytes(&s3).unwrap().authorizations,
        vec![(o.sha256(), false)]
    );
    // Its outcome is unknown again: no second resend.
    let again = authorize_call(order, &s3, buyer, &d, &o, &signer, cost);
    assert!(again.status_code == 0 && again.outbound_intents.is_empty());
}

/// Extensions X7.1: an uncovered order, or an order without native inference, authorizes nothing.
#[test]
fn uncovered_orders_authorize_nothing() {
    let (order, s, c) = delivered();
    let d = Delivery::from_canonical(&c.opening(order)).unwrap();
    let o = CoveredOrder {
        terms_sha256: terms().sha256(),
        ..covered_order(order, &d)
    };
    assert_eq!(
        authorize_call(order, &s, wallet(BUYER), &d, &o, &sk(30), u128::MAX >> 8).status_code,
        status::UNAUTHORIZED
    );
}

/// The AVM callback of this order's own message with handler `handler`, from `from` with
/// `status`, for `cause` as the cause address.
fn outcome(
    order: AccountAddress,
    s: &[u8],
    from: [u8; 64],
    handler: u64,
    cause: AccountAddress,
    status: u32,
) -> Vec<u8> {
    let mut c = Call::new(
        order,
        Caller::Internal(avm(Address(from))),
        handler,
        Vec::new(),
        T0 + 20,
    );
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [0xcd; 32],
        cause_address: cause,
        status_code: status,
    });
    let out = t::call::<SandboxOrder>(s, c);
    assert_eq!(out.status_code, 0, "{out:?}");
    assert!(out.outbound_intents.is_empty());
    t::applied(s, &out)
}

/// The seller's identical delivery with `value` attached on top of a balance of `balance`.
fn redeliver(
    c: &Seller,
    order: AccountAddress,
    s: &[u8],
    value: u128,
    balance: u128,
) -> MessageOutput {
    let mut call = Call::new(
        order,
        Caller::Internal(avm(Address(wallet(c.seller)))),
        method::STREAM_INVOICE,
        c.body(order, &c.opening(order)),
        T0 + 30,
    );
    call.value = vec![(SHELL_CURRENCY_ID, value)];
    call.balance = vec![(SHELL_CURRENCY_ID, balance)];
    t::call::<SandboxOrder>(s, call)
}

/// A committed delivery is one ordinary rent payment and cannot be paid twice.
#[test]
fn delivered_rent_is_sent_once_without_a_receipt_protocol() {
    let (order, s, c) = delivered();
    let cost = R + FUEL + common::DELIVERY_FEE;
    assert_eq!(
        redeliver(&c, order, &s, cost, cost).status_code,
        status::CLOSED
    );
    let after = outcome(order, &s, wallet(SELLER), method::RECEIVE, order, 1001);
    assert_eq!(after, s);
    assert_eq!(
        redeliver(&c, order, &after, cost, cost).status_code,
        status::CLOSED
    );
}

/// PENDING cancellation commits the ordinary refund with CLOSED exactly once.
#[test]
fn cancelled_principal_is_sent_once_without_a_receipt_protocol() {
    let (order, s) = created();
    let out = close(order, &s, wallet(1), T0 + 1);
    assert_eq!(out.status_code, 0, "{out:?}");
    assert!(out.callback_intents.is_empty());
    let closed = t::applied(&s, &out);
    assert_eq!(
        close(order, &closed, wallet(1), T0 + 2).status_code,
        status::CLOSED
    );
    let after = outcome(order, &closed, wallet(1), method::RECEIVE, order, 1001);
    assert_eq!(after, closed);
    assert_eq!(
        close(order, &after, wallet(1), T0 + 3).status_code,
        status::CLOSED
    );
}

/// A refused `miner.order.release_daughter` is a notification, not a payment: it changes no
/// state and the idempotent release may be sent again by any fee-paying caller.
#[test]
fn a_refused_release_changes_nothing_and_may_be_sent_again() {
    let (order, s, _) = delivered();
    let closed = t::applied(&s, &close(order, &s, wallet(1), T0 + 11));
    let operator_order = k1::order_of(&k1::shared(&NETWORK, &t::ids()), &[0x66; 32]);
    let after = outcome(
        order,
        &closed,
        operator_order.0,
        id(ORDER_RELEASE_DAUGHTER),
        order,
        1001,
    );
    assert_eq!(after, closed);
    let req = SandboxReleaseDaughter {
        operator: [0x66; 32],
        order: 7,
    }
    .to_canonical();
    let cost = SANDBOX_RELEASE_DAUGHTER_FUNDING;
    assert_eq!(release(order, &after, &req, cost).status_code, 0);
}

/// The customer-side `sandbox.sweep{}` from `from` with the order holding `balance`.
fn sweep_call(order: AccountAddress, s: &[u8], from: [u8; 64], balance: u128) -> MessageOutput {
    invoke(
        order,
        s,
        from,
        id("sandbox.sweep"),
        common::abi_bytes(b"{}"),
        T0 + 40,
        balance,
    )
}

/// The native debit of one sweep payment to the customer wallet in the GOSH DApp.
const SWEEP_COST: u128 = FUEL + common::DELIVERY_FEE;

/// One ordinary W2 payment of exactly `amount` to the customer, with no receipt state.
fn assert_swept(out: &MessageOutput, s: &[u8], amount: u128) {
    assert_eq!(out.status_code, 0, "{out:?}");
    let [pay] = &out.outbound_intents[..] else {
        panic!("{out:?}")
    };
    assert_eq!(addr(pay.destination).0, wallet(1));
    assert_eq!(pay.method_id, method::RECEIVE);
    assert_eq!(pay.extra.len(), 1);
    assert_eq!(pay.extra[0].amount, amount);
    assert!(out.callback_intents.is_empty());
    let [e] = &out.event_intents[..] else {
        panic!()
    };
    assert_eq!(e.event_name, REFUND_SENT);
    assert_eq!(t::field(e, "amount"), Some(amount));
    assert!(t::event_size(e) <= 500);
    assert_eq!(t::applied(s, out), s);
}

/// GOSH Sandbox §5, Extensions X2, X13: only the fixed customer wallet sweeps, only on CLOSED, and
/// it receives the whole balance less this payment's native debit; nothing to sweep refuses.
#[test]
fn sweep_rules() {
    let customer = wallet(1);
    let balance = R + FEES;
    let (order, pending) = created();
    let (_, active, _) = delivered();
    for s in [&pending, &active] {
        assert_eq!(
            sweep_call(order, s, customer, balance).status_code,
            status::NOT_READY
        );
        assert_eq!(
            sweep_call(order, s, wallet(9), balance).status_code,
            status::UNAUTHORIZED
        );
    }
    let closed = t::applied(&active, &close(order, &active, customer, T0 + 11));
    for from in [wallet(9), wallet(SELLER), BOOK] {
        let out = sweep_call(order, &closed, from, balance);
        assert_eq!(out.status_code, status::UNAUTHORIZED);
        assert!(out.outbound_intents.is_empty());
    }
    let malformed = invoke(
        order,
        &closed,
        customer,
        id("sandbox.sweep"),
        common::abi_bytes(b"{\"amount\":\"1\"}"),
        T0 + 40,
        balance,
    );
    assert_eq!(malformed.status_code, status::MALFORMED);
    assert_swept(
        &sweep_call(order, &closed, customer, balance),
        &closed,
        balance - SWEEP_COST,
    );
    assert_swept(
        &sweep_call(order, &closed, customer, SWEEP_COST + 1),
        &closed,
        1,
    );
    for b in [0, SWEEP_COST] {
        let out = sweep_call(order, &closed, customer, b);
        assert_eq!(out.status_code, status::NOT_COVERED);
        assert!(out.outbound_intents.is_empty());
    }
    // An undelivered close sweeps what is left after its own refund.
    let cancelled = t::applied(&pending, &close(order, &pending, customer, T0 + 1));
    assert_swept(
        &sweep_call(order, &cancelled, customer, FEES),
        &cancelled,
        FEES - SWEEP_COST,
    );
}

/// Close settles the prepaid principal exactly, returns the full remaining
/// customer-owned balance after actual outgoing funding, and does not close
/// when the principal or its mandatory route funding is absent.
#[test]
fn close_returns_the_whole_customer_remainder() {
    let customer = wallet(1);
    let (order, pending) = created();
    let (_, active, _) = delivered();
    let end = T0 + 10 + 3_600;
    let submit = |state: &[u8], from, at, balance| {
        invoke(
            order,
            state,
            from,
            id(SANDBOX_CLOSE),
            common::abi_bytes(b"{}"),
            at,
            balance,
        )
    };
    for (state, from, at, earned, routes) in [
        (&pending, customer, T0 + 1, 0, 1),
        (&active, customer, T0 + 10, 0, 1),
        (&active, customer, T0 + 11, 5, 2),
        (&active, customer, T0 + 310, 1500, 2),
        (&active, wallet(SELLER), end, R, 1),
        (&active, wallet(9), end + 123, R, 1),
    ] {
        let need = R + routes * SWEEP_COST;
        let short = submit(state, from, at, need - 1);
        assert_eq!(short.status_code, status::NOT_COVERED);
        assert!(
            short.state_update.is_none()
                && short.outbound_intents.is_empty()
                && short.event_intents.is_empty()
        );
        let out = submit(state, from, at, need);
        assert_eq!(out.status_code, 0, "{out:?}");
        let principal_refund = R - earned;
        let payments: Vec<_> = out
            .outbound_intents
            .iter()
            .map(|m| {
                assert_eq!(m.method_id, method::RECEIVE);
                assert_eq!(m.fuel_fee_shells, FUEL);
                (addr(m.destination).0, m.extra[0].amount)
            })
            .collect();
        let expected: Vec<_> = [(wallet(SELLER), earned), (customer, principal_refund)]
            .into_iter()
            .filter(|(_, a)| *a != 0)
            .collect();
        assert_eq!(payments, expected);
        assert!(out.callback_intents.is_empty());
        let [e] = &out.event_intents[..] else {
            panic!("one closure")
        };
        assert_eq!(e.event_name, CLOSED);
        assert_eq!(t::field(e, "paid"), Some(earned));
        assert_eq!(t::field(e, "rent_refund"), Some(principal_refund));
        assert_eq!(t::field(e, "refund"), Some(principal_refund));
        assert!(t::event_size(e) <= 500);
        let closed = t::applied(state, &out);
        assert_eq!(State::from_bytes(&closed).unwrap().phase, CLOSED_PHASE);
        assert_eq!(
            submit(&closed, customer, at + 1, u128::MAX).status_code,
            status::CLOSED
        );
    }
    let balance = R + FEES;
    let out = submit(&active, customer, T0 + 11, balance);
    assert_eq!(
        out.outbound_intents[1].extra[0].amount,
        balance - 5 - 2 * SWEEP_COST
    );
    // At full expiry a surplus at or below its routing cost remains sweepable;
    // principal is still paid in full and not reduced to fund another route.
    let out = submit(&active, wallet(9), end, R + 2 * SWEEP_COST);
    assert_eq!(out.outbound_intents.len(), 1);
    assert_eq!(out.outbound_intents[0].extra[0].amount, R);
    let out = submit(&active, wallet(9), end, R + 2 * SWEEP_COST + 1);
    assert_eq!(out.outbound_intents[1].extra[0].amount, 1);
}

/// The retired receipt byte is not accepted by the current state layout.
#[test]
fn the_retired_payment_byte_is_refused() {
    let (_, mut s) = created();
    assert!(State::from_bytes(&s).is_some());
    for value in [0, 1, 2] {
        s.push(value);
        assert!(State::from_bytes(&s).is_none());
        s.pop();
    }
}

mod authority;
mod foreign_records;
mod literal_records;
mod order_bounds;

/// Export the existing SDK check-contract-tests format for the opaque-address
/// lifecycle. No output is written unless the caller requests a capture path.
#[test]
fn opaque_address_lifecycle_sdk_vectors() {
    let Some(path) = std::env::var_os("SANDBOX_ORDER_OPAQUE_VECTORS") else {
        return;
    };
    let init = init_bytes(&terms());
    let order = order_of(&init);
    let body = t::envelope(PACKAGE, pk(1), &sbc3::order_salt(&NONCE), &init);
    // Use the canonical external frame layout already exercised by the
    // verifier's SDK fixtures; Init is customer-signed, unlike the next steps.
    let mut base = Call::new(order, Caller::Internal(order), 0, Vec::new(), T0);
    base.balance = vec![(SHELL_CURRENCY_ID, R + FEES)];
    let mut raw = t::raw_input(&[], &base);
    let length_at = 260 + 2 + 20 * base.balance.len() + 4;
    let mut wire = vec![0; 192];
    wire[0] = 1; // external
    wire[1] = 3; // signed external + deploy (both flags are mandatory here)
    wire[4..8].copy_from_slice(&(body.len() as u32).to_le_bytes());
    wire[40..44].copy_from_slice(&T0.to_le_bytes());
    wire[44..48].copy_from_slice(&(T0 + 100).to_le_bytes());
    wire[48..80].copy_from_slice(&order.dapp_id);
    wire[80..112].copy_from_slice(&order.account_id);
    wire[112..144].copy_from_slice(&pk(1));
    wire[144..146].copy_from_slice(&64u16.to_le_bytes());
    wire.extend_from_slice(&body);
    wire.extend_from_slice(&[0; 64]);
    raw[52] = 1; // external caller
    raw[60..124].fill(0);
    raw[124..156].copy_from_slice(&pk(1));
    raw.truncate(length_at);
    raw.extend_from_slice(&(wire.len() as u32).to_le_bytes());
    raw.extend_from_slice(&wire);
    raw.extend_from_slice(&0u32.to_le_bytes());
    let out = SandboxOrder::init(decode_message_input(&raw).unwrap());
    assert_eq!(out.status_code, 0, "{out:?}");
    let mut vectors = format!(
        "{{\"name\":\"opaque-order-init\",\"entrypoint\":\"init\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1031871955,\"output_cap\":1048576,\"direct\":true}}\n",
        hex(&raw), hex(&encode_message_output(&out).unwrap()),
    );
    let state = t::state(&out);
    let seller = Seller::new(SELLER);
    let opening = seller.opening(order);
    let mut call = Call::new(
        order,
        Caller::Internal(avm(Address(wallet(SELLER)))),
        method::STREAM_INVOICE,
        seller.body(order, &opening),
        T0 + 10,
    );
    call.balance = vec![(SHELL_CURRENCY_ID, R + FEES)];
    let delivered = t::call::<SandboxOrder>(&state, call.clone());
    assert_eq!(delivered.status_code, 0, "{delivered:?}");
    vectors.push_str(&t::vector::<SandboxOrder>(
        "opaque-order-delivery",
        &state,
        &call,
    ));
    let state = t::applied(&state, &delivered);
    let (_, _, rekey) = successor(&seller, order, 1, sha256(&opening), 0x51);
    call.method = id(SANDBOX_REKEY);
    call.body = rekey;
    call.time = T0 + 20;
    let rekeyed = t::call::<SandboxOrder>(&state, call.clone());
    assert_eq!(rekeyed.status_code, 0, "{rekeyed:?}");
    vectors.push_str(&t::vector::<SandboxOrder>(
        "opaque-order-rekey",
        &state,
        &call,
    ));
    let (covered, state, delivery) = covered_delivery();
    let authorization = covered_order(covered, &delivery);
    let signature = sk(30).sign(&authorization.sha256()).to_bytes();
    let body = AuthorizeOrder {
        delivery,
        order: authorization,
        signature,
    }
    .to_canonical();
    let cost = SANDBOX_REFERRAL_FUNDING;
    let mut call = Call::new(
        covered,
        Caller::Internal(avm(Address(wallet(BUYER)))),
        id(SANDBOX_AUTHORIZE_ORDER),
        common::abi_bytes(&body),
        T0 + 20,
    );
    call.value = vec![(SHELL_CURRENCY_ID, cost)];
    call.balance = vec![(SHELL_CURRENCY_ID, R + 2 * PAYOUT_FEE + cost)];
    let authorized = t::call::<SandboxOrder>(&state, call.clone());
    assert_eq!(authorized.status_code, 0, "{authorized:?}");
    vectors.push_str(&t::vector::<SandboxOrder>(
        "opaque-order-authorize",
        &state,
        &call,
    ));
    std::fs::write(path, vectors).unwrap();
}

/// Opt-in SDK replay for per-second escrow funding and closure, using only synthetic fixtures.
#[test]
fn seconds_settlement_vectors() {
    let Ok(path) = std::env::var("SANDBOX_SECONDS_VECTORS") else {
        return;
    };
    let (order, pending) = created();
    let (_, active, seller) = delivered();
    let mut vectors = String::new();
    let mut add = |name: &str, state: &[u8], from, at, method, body: Vec<u8>, balance| {
        let mut c = Call::new(
            order,
            Caller::Internal(avm(Address(from))),
            method,
            body,
            at,
        );
        c.balance = vec![(SHELL_CURRENCY_ID, balance)];
        vectors += &t::vector::<SandboxOrder>(name, state, &c);
    };
    for (name, balance) in [
        ("delivery-short", R + 2 * PAYOUT_FEE - 1),
        ("delivery-funded", R + 2 * PAYOUT_FEE),
    ] {
        add(
            name,
            &pending,
            wallet(SELLER),
            T0 + 10,
            method::STREAM_INVOICE,
            seller.body(order, &seller.opening(order)),
            balance,
        );
    }
    let end = T0 + 10 + 3600;
    for (name, state, from, time, amount) in [
        ("pending", &pending, wallet(1), T0 + 1, R + PAYOUT_FEE),
        ("same-second", &active, wallet(1), T0 + 10, R + PAYOUT_FEE),
        (
            "early-short",
            &active,
            wallet(1),
            T0 + 11,
            R + 2 * PAYOUT_FEE - 1,
        ),
        ("early", &active, wallet(1), T0 + 11, R + 2 * PAYOUT_FEE),
        (
            "early-300",
            &active,
            wallet(1),
            T0 + 310,
            R + 2 * PAYOUT_FEE,
        ),
        (
            "outside-early",
            &active,
            wallet(9),
            end - 1,
            R + 2 * PAYOUT_FEE,
        ),
        ("end", &active, wallet(9), end, R + PAYOUT_FEE),
        ("delayed", &active, wallet(9), end + 123, R + PAYOUT_FEE),
    ] {
        add(
            name,
            state,
            from,
            time,
            id(SANDBOX_CLOSE),
            common::abi_bytes(b"{}"),
            amount,
        );
    }
    let closed = t::applied(&active, &close(order, &active, wallet(1), T0 + 11));
    add(
        "repeated-close",
        &closed,
        wallet(1),
        end,
        id(SANDBOX_CLOSE),
        common::abi_bytes(b"{}"),
        R + 2 * PAYOUT_FEE,
    );
    let (order, s, d) = covered_delivery();
    let o = covered_order(order, &d);
    let cost = SANDBOX_REFERRAL_FUNDING;
    let c = authorization(order, wallet(BUYER), &d, &o, &sk(30), cost);
    let mut short = c.clone();
    short.balance = vec![(SHELL_CURRENCY_ID, R + 2 * PAYOUT_FEE + cost - 1)];
    vectors += &t::vector::<SandboxOrder>("authorization-short", &s, &short);
    vectors += &t::vector::<SandboxOrder>("authorization-funded", &s, &c);
    std::fs::write(path, vectors).unwrap();
}

#[test]
fn measured_referral_retry_and_daughter_routes_preserve_the_other_lease_obligations() {
    use tee_market_api::{CALLBACK_FEE, DELIVERY_FEE, FEE_UNIT};
    let (order, active, delivery) = covered_delivery();
    let a = covered_order(order, &delivery);
    let b = CoveredOrder {
        nonce: a.nonce + 1,
        authorization_id: [0x91; 32],
        ..a.clone()
    };
    let buyer = wallet(BUYER);
    let signer = sk(30);
    let referral = SANDBOX_REFERRAL_FUNDING;
    let release = SANDBOX_RELEASE_DAUGHTER_FUNDING;
    assert_eq!(
        (SANDBOX_REFERRAL_FUEL, SANDBOX_RELEASE_DAUGHTER_FUEL),
        (2_200_000_000, 3 * FEE_UNIT)
    );
    assert_eq!((referral, release), (4_200_000_000, 5 * FEE_UNIT));
    assert_eq!(
        referral,
        SANDBOX_REFERRAL_FUEL + CALLBACK_FEE + DELIVERY_FEE
    );
    assert_eq!(
        release,
        SANDBOX_RELEASE_DAUGHTER_FUEL + CALLBACK_FEE + DELIVERY_FEE
    );
    let first = authorize_call(order, &active, buyer, &delivery, &a, &signer, referral);
    let one = t::applied(&active, &first);
    let second = authorize_call(order, &one, buyer, &delivery, &b, &signer, referral);
    let two = t::applied(&one, &second);
    let rejected = outcome(order, &two, BOOK, referral_handler(0), order, 1001);
    let mut vectors = String::new();
    let try_referral = |state: &[u8], balance: u128| {
        let mut c = authorization(order, buyer, &delivery, &a, &signer, referral);
        c.balance = if balance == 0 {
            Vec::new()
        } else {
            vec![(SHELL_CURRENCY_ID, balance)]
        };
        c.value = if balance == 0 {
            Vec::new()
        } else {
            vec![(SHELL_CURRENCY_ID, referral.min(balance))]
        };
        let o = t::call::<SandboxOrder>(state, c.clone());
        (c, o)
    };
    let state = State::from_bytes(&rejected).unwrap();
    assert_eq!(state.rent, R);
    assert_eq!(
        state.authorizations,
        vec![(a.sha256(), true), (b.sha256(), false)]
    );
    let need = R + 2 * PAYOUT_FEE + referral;
    let (c, o) = try_referral(&rejected, need - 1);
    assert_eq!(o.status_code, status::NOT_COVERED);
    assert!(
        o.state_update.is_none()
            && o.event_intents.is_empty()
            && o.outbound_intents.is_empty()
            && o.callback_intents.is_empty()
    );
    vectors += &t::vector::<SandboxOrder>("active-referral-retry-one-short", &rejected, &c);
    let (c, o) = try_referral(&rejected, need);
    assert_eq!(o.status_code, 0);
    assert!(o.event_intents.is_empty());
    assert_eq!(o.outbound_intents, first.outbound_intents);
    assert_eq!(o.callback_intents, first.callback_intents);
    let restored = t::applied(&rejected, &o);
    assert_eq!(restored, two, "only the original failed bit changes");
    vectors += &t::vector::<SandboxOrder>("active-referral-retry-exact", &rejected, &c);
    // Identical committed authorization needs no second funds and emits no
    // effects. Even a zero native balance must not consume rent or retry.
    let (c, o) = try_referral(&restored, 0);
    assert_eq!(t::applied(&restored, &o), restored);
    assert!(
        o.outbound_intents.is_empty()
            && o.callback_intents.is_empty()
            && o.event_intents.is_empty()
    );
    vectors += &t::vector::<SandboxOrder>("active-referral-replay-zero-balance", &restored, &c);
    // Independent branch from the proved refusal: close pays exactly the
    // same lease obligations irrespective of referral retry state.
    let closing = close(order, &rejected, wallet(1), T0 + 20);
    let same = close(order, &active, wallet(1), T0 + 20);
    assert_eq!(closing.outbound_intents, same.outbound_intents);
    let closed = t::applied(&rejected, &closing);
    let (c, o) = try_referral(&closed, referral - 1);
    assert_eq!(o.status_code, status::NOT_COVERED);
    assert!(o.state_update.is_none() && o.outbound_intents.is_empty());
    vectors += &t::vector::<SandboxOrder>("closed-referral-retry-one-short", &closed, &c);
    let (c, o) = try_referral(&closed, referral);
    assert_eq!(o.status_code, 0);
    assert_eq!(o.outbound_intents, first.outbound_intents);
    assert!(o.event_intents.is_empty());
    vectors += &t::vector::<SandboxOrder>("closed-referral-retry-exact", &closed, &c);
    let settled = t::applied(&closed, &o);
    let req = SandboxReleaseDaughter {
        operator: [0x66; 32],
        order: 7,
    }
    .to_canonical();
    for (name, funding) in [
        ("closed-daughter-one-short", release - 1),
        ("closed-daughter-exact", release),
    ] {
        let mut c = Call::new(
            order,
            Caller::Internal(t::at(5)),
            id(SANDBOX_RELEASE_DAUGHTER),
            common::abi_bytes(&req),
            T0 + 21,
        );
        c.value = vec![(SHELL_CURRENCY_ID, funding)];
        c.balance = c.value.clone();
        let o = t::call::<SandboxOrder>(&settled, c.clone());
        if funding < release {
            assert_eq!(o.status_code, status::NOT_COVERED);
            assert!(
                o.state_update.is_none()
                    && o.outbound_intents.is_empty()
                    && o.callback_intents.is_empty()
            );
        } else {
            assert_eq!(t::applied(&settled, &o), settled);
            let [m] = o.outbound_intents.as_slice() else {
                panic!("single release")
            };
            assert_eq!(m.fuel_fee_shells, SANDBOX_RELEASE_DAUGHTER_FUEL);
            assert!(m.extra.is_empty());
            assert_eq!(o.callback_intents.len(), 1);
        }
        vectors += &t::vector::<SandboxOrder>(name, &settled, &c);
    }
    if let Some(path) = std::env::var_os("SANDBOX_FUNDING_REGRESSION_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

#[test]
fn configured_root_order_retains_full_vector_and_authorization_layout() {
    let mut raw = vector().to_vec();
    raw.extend_from_slice(b"ROOT");
    raw.extend_from_slice(&[0x91; 32]);
    let anchored = sbc3::Vector::parse(&raw).unwrap();
    let mut terms = terms();
    terms.seller_wallet = sbc3::wallet(&NETWORK, &anchored, &pk(5)).unwrap();
    let init = OrderInit {
        network: NETWORK,
        market_package_vector: anchored,
        terms,
    };
    let bytes = init.to_canonical();
    let out = deploy(&bytes, pk(1), pk(1), &sbc3::order_salt(&NONCE), R + FEES);
    assert_eq!(out.status_code, 0);
    let data = t::state(&out);
    assert_eq!(data.len(), CONFIGURED_STATE_LEN);
    let mut state = State::from_bytes(&data).unwrap();
    assert_eq!(state.vector, anchored);
    assert_eq!(
        state.customer_wallet,
        sbc3::wallet(&NETWORK, &anchored, &pk(1)).unwrap()
    );
    assert_ne!(state.customer_wallet, wallet(1));
    state.authorizations.push(([0x31; 32], false));
    state.authorizations.push(([0x32; 32], true));
    let encoded = state.to_bytes();
    assert_eq!(encoded.len(), CONFIGURED_STATE_LEN + 2 * AUTHORIZATION_LEN);
    assert_eq!(State::from_bytes(&encoded).unwrap(), state);
    let mut malformed = encoded.clone();
    malformed[1 + 32 + 352] ^= 1;
    assert!(State::from_bytes(&malformed).is_none());
    malformed = encoded;
    malformed[1 + 32 + 356..1 + 32 + 388].fill(0);
    assert!(State::from_bytes(&malformed).is_none());
}

#[test]
fn ordinary_funded_referral_callback_exact_output_modes() {
    let (order, mut state, delivery) = covered_delivery();
    let buyer = wallet(BUYER);
    let signer = sk(30);
    let mut requests = Vec::new();
    let first = covered_order(order, &delivery);
    for i in 0..3u8 {
        let purchase = CoveredOrder {
            nonce: first.nonce + u64::from(i),
            authorization_id: [0x1d + i; 32],
            ..first.clone()
        };
        let sent = authorize_call(
            order,
            &state,
            buyer,
            &delivery,
            &purchase,
            &signer,
            SANDBOX_REFERRAL_FUNDING,
        );
        assert_eq!(sent.status_code, 0);
        assert_eq!(sent.outbound_intents.len(), 1);
        let handler = sent.callback_intents[0].handler_method_id;
        requests.push((sent.outbound_intents[0].destination, handler));
        state = t::applied(&state, &sent);
    }
    let mut vectors = String::new();
    for (i, outcome) in [(0usize, 0u32), (1, status::CLOSED)] {
        let (from, handler) = requests[i];
        for (mode, shape) in [
            (StateOutputMode::FullReplace, "full"),
            (StateOutputMode::DataPatchList, "patch"),
        ] {
            let mut c = Call::new(order, Caller::Internal(from), handler, Vec::new(), T0 + 20);
            c.callback = Some(CallbackHeader {
                cause_msg_hash: [0xcc + i as u8; 32],
                cause_address: order,
                status_code: outcome,
            });
            c.mode = mode;
            c.fuel = tee_market_api::CALLBACK_FEE;
            let direct = t::call::<SandboxOrder>(&state, c.clone());
            assert_eq!(direct.status_code, 0);
            assert!(direct.outbound_intents.is_empty());
            if outcome == 0 {
                assert!(direct.event_intents.is_empty());
            } else {
                assert_eq!(direct.event_intents.len(), 1);
            }
            let actual = t::applied(&state, &direct);
            let before = State::from_bytes(&state).unwrap();
            let after = State::from_bytes(&actual).unwrap();
            let mut expected = before;
            if outcome != 0 {
                expected.authorizations[i].1 = true;
            }
            assert_eq!(after, expected);
            let mut raw = t::raw_input(&state, &c);
            let ordinary_len = 176 + c.value.len() * 20 + c.body.len();
            let at = raw.len() - 4 - ordinary_len;
            raw[at + 1] = 1;
            let h = c.callback.unwrap();
            let mut hdr = Vec::new();
            hdr.extend_from_slice(&h.cause_msg_hash);
            hdr.extend_from_slice(&h.cause_address.dapp_id);
            hdr.extend_from_slice(&h.cause_address.account_id);
            hdr.extend_from_slice(&h.status_code.to_le_bytes());
            raw[at - 4..at].copy_from_slice(&((ordinary_len + hdr.len()) as u32).to_le_bytes());
            raw.splice(at + 176..at + 176, hdr);
            let decoded = decode_message_input(&raw).unwrap();
            assert!(decoded.message.is_callback());
            let output = SandboxOrder::process_message(decoded);
            assert_eq!(
                encode_message_output(&output).unwrap(),
                encode_message_output(&direct).unwrap()
            );
            let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
            vectors.push_str(&format!("{{\"name\":\"ordinary-callback-{i}-{shape}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1000000,\"output_cap\":1048576,\"direct\":true}}\n", hex(&raw),hex(&encode_message_output(&output).unwrap())));
        }
    }
    if let Ok(path) = std::env::var("SANDBOX_CALLBACK_ORACLE") {
        std::fs::write(path, vectors).unwrap();
    }
}
