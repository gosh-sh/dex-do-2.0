//! The canonical GOSH Sandbox bodies that the market stand sends with real
//! wallets, encoded by the contracts' own record crate. Reads one JSON
//! request on stdin and writes one JSON object of lowercase hex on stdout.
//! Test support only: every key it signs with is a stand test key.
#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use sandbox_records::crypto::{blake3, sha256};
use sandbox_records::sbc3::{
    self, Carrier, Certificate, Preimage, Registration, ServiceInit, StableServiceInit,
};
use sandbox_records::{
    Artifacts, AuthorizeOrder, BuyerWalletIdentity, CoveredOrder, DaughterManifest, DaughterOrder,
    DaughterOrderV2, Delivery, HostingProfile, InferencePolicy, Launch, LeaseFundingWallet,
    NetworkRelease, OrderInit, OrderInitV2, Profile, ProfileEntry, Record, ReferralPolicy, Route,
    SandboxConfigure, SandboxReleaseDaughter, ServiceBinding, Session, SessionInference, Source,
    Terms, TermsInference,
};
use serde_json::{json, Value};
use std::io::Read;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn bytes<const N: usize>(v: &Value, name: &str) -> [u8; N] {
    let s = v[name]
        .as_str()
        .unwrap_or_else(|| panic!("{name}: hex string"));
    assert_eq!(s.len(), 2 * N, "{name}: {N} bytes");
    let mut o = [0u8; N];
    for (i, b) in o.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
    }
    o
}

fn int(v: &Value, name: &str) -> u64 {
    v[name]
        .as_u64()
        .unwrap_or_else(|| panic!("{name}: integer"))
}

fn profile(v: &Value) -> Profile {
    let p = &v["profile"];
    Profile {
        vcpu: int(p, "vcpu"),
        ram_mib: int(p, "ram_mib"),
        disk_mib: int(p, "disk_mib"),
    }
}

fn market_vector(v: &Value) -> sbc3::Vector {
    let raw = text(v, "vector");
    let data: Vec<u8> = raw
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).expect("vector hex"))
        .collect();
    assert_eq!(raw.len(), data.len() * 2, "vector hex length");
    sbc3::Vector::parse(&data).expect("canonical market vector")
}
fn text(v: &Value, name: &str) -> String {
    v[name]
        .as_str()
        .unwrap_or_else(|| panic!("{name}: string"))
        .into()
}

/// Terms that select the seller of wallet key `selected_seller` (Interfaces §2). With a
/// `recovery_key` they ask for native inference of `model` at `provider` and a covered referral.
fn terms(v: &Value) -> Terms {
    let seller_wallet = sbc3::wallet(
        &bytes(v, "network"),
        &market_vector(v),
        &bytes(v, "selected_seller"),
    )
    .expect("selected seller wallet");
    let covered = v["recovery_key"].is_string();
    Terms {
        customer_pubkey: bytes(v, "customer"),
        profile: profile(v),
        seconds: int(v, "seconds"),
        price_per_second: int(v, "price_per_second").into(),
        access_key: bytes(v, "access_key"),
        byop: false,
        seller_wallet,
        inference: covered.then(|| TermsInference {
            recovery_key: bytes(v, "recovery_key"),
            inference_policy: InferencePolicy {
                models: vec![text(v, "model")],
                providers: vec![text(v, "provider")],
                max_input_price: u64::MAX,
                max_cached_price: u64::MAX,
                max_output_price: u64::MAX,
                max_total_spend: u128::MAX,
                max_tokens_per_request: u64::MAX,
                secure_required: true,
                receipt_required: false,
            },
        }),
        referral_policy: ReferralPolicy { covered },
    }
}

fn order_init(v: &Value) -> Value {
    let order = OrderInit {
        network: bytes(v, "network"),
        market_package_vector: market_vector(v),
        terms: terms(v),
    };
    let init = if v["funding_wallet"].is_object() {
        let f = &v["funding_wallet"];
        let funding_wallet = LeaseFundingWallet {
            deployment_nonce: bytes(f, "deployment_nonce"),
            migrate_boosts: f["migrate_boosts"].as_bool().expect("migrate_boosts"),
            owner: bytes(f, "owner"),
            wallet_id: bytes(f, "wallet_id"),
        };
        funding_wallet
            .address(&order)
            .expect("canonical stable payer");
        OrderInitV2 {
            funding_wallet,
            order,
        }
        .to_canonical()
    } else {
        order.to_canonical()
    };
    let t = terms(v);
    let address = sbc3::order_address(
        &bytes(v, "package"),
        &t.customer_pubkey,
        &bytes(v, "nonce"),
        &blake3(&init),
    );
    json!({"init": hex(&init), "init_hash": hex(&blake3(&init)), "address": hex(&address),
           "salt": hex(&sbc3::order_salt(&bytes(v, "nonce")))})
}

/// The Delivery of lease `order` by the seller of wallet key `seller`.
fn opening(v: &Value) -> Delivery {
    let network = bytes(v, "network");
    let terms = terms(v);
    Delivery {
        manifest: Session {
            network,
            lease: bytes(v, "order"),
            terms_sha256: terms.sha256(),
            seller_wallet: sbc3::wallet(&network, &market_vector(v), &bytes(v, "seller"))
                .expect("seller wallet"),
            parent_identity_sha256: Registration(bytes(v, "registration")).identity_sha256(),
            daughter_release: bytes(v, "daughter_release"),
            boot_sha256: [4; 32],
            assignment_sha256: [5; 32],
            profile: profile(v),
            observed_resources: profile(v),
            artifacts: Artifacts {
                rootfs_sha256: [6; 32],
                runsc_sha256: [7; 32],
                enforcement_sha256: [8; 32],
            },
            accounting_pubkey: bytes(v, "access_key"),
            tls_spki_sha256: [10; 32],
            endpoint: [0xa7; 66],
            inference: terms
                .inference_policy_sha256()
                .map(|inference_policy_sha256| SessionInference {
                    buyer_wallet: if v["buyer_wallet_id"].is_string() {
                        BuyerWalletIdentity::Stable {
                            wallet_id: bytes(v, "buyer_wallet_id"),
                            operational_key: bytes(v, "buyer_operational_key"),
                            generation: int(v, "buyer_generation"),
                        }
                    } else {
                        BuyerWalletIdentity::LegacyPublicKey(terms.customer_pubkey)
                    },
                    recovery_capsule_sha256: [11; 32],
                    inference_policy_sha256,
                }),
        },
        attestation_challenge: [1; 32],
        evidence_sha256: [2; 32],
    }
}

/// The W4 carrier of a LEASE_DELIVERED certificate with its Delivery
/// opening, signed by the registered miner (the parent) key.
fn delivery(v: &Value) -> Value {
    let opening = opening(v);
    let session = &opening.manifest;
    let (network, order, wallet) = (session.network, session.lease, session.seller_wallet);
    let opening = opening.to_canonical();
    let preimage = Preimage {
        kind: sbc3::LEASE_DELIVERED,
        scope: sbc3::scope(&network, &order, &wallet),
        issued_at: int(v, "issued_at"),
        digest: sha256(&opening),
        aux: bytes(v, "seller"),
    };
    let parent = SigningKey::from_bytes(&bytes(v, "parent_seed"));
    let certificate = Certificate {
        preimage,
        signature: parent.sign(&sha256(&preimage.to_bytes())).to_bytes(),
    }
    .to_bytes();
    let carrier = Carrier {
        registration: Registration(bytes(v, "registration")),
        certificate,
        delivery: Some(&opening),
    }
    .encode();
    json!({"carrier": hex(&carrier), "delivery_sha256": hex(&sha256(&opening))})
}

/// `sandbox.authorize_order` of the same Delivery for one `market.order` of the customer's wallet,
/// signed by the lease's accounting key, of which `access_seed` is the seed (Extensions X7.1).
fn authorize(v: &Value) -> Value {
    let delivery = opening(v);
    let session = &delivery.manifest;
    let value = v["value"].as_str().expect("value");
    let order = CoveredOrder {
        network: session.network,
        lease: session.lease,
        terms_sha256: session.terms_sha256,
        delivery_sha256: delivery.sha256(),
        buyer_wallet: sbc3::wallet(
            &session.network,
            &market_vector(v),
            &session
                .inference
                .as_ref()
                .expect("covered inference")
                .buyer_wallet
                .wallet_id(),
        )
        .expect("buyer wallet"),
        nonce: int(v, "w1_nonce"),
        book: bytes(v, "book"),
        method: int(v, "method"),
        value: (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).expect("hex"))
            .collect(),
        fuel_fee_shells: int(v, "fuel").into(),
        body_sha256: bytes(v, "body_sha256"),
        authorization_id: bytes(v, "authorization_id"),
    };
    let accounting = SigningKey::from_bytes(&bytes(v, "access_seed"));
    let signature = accounting.sign(&order.sha256()).to_bytes();
    json!({"body": hex(&AuthorizeOrder { delivery, order, signature }.to_canonical())})
}

fn service_init(v: &Value) -> Value {
    let network = bytes(v, "network");
    let vector = market_vector(v);
    let order_package = bytes(v, "order_package");
    let service_package = bytes(v, "service_package");
    let binding = ServiceBinding {
        service_package,
        order_package,
    }
    .to_canonical();
    if v["version"].as_u64() == Some(2) {
        let init = StableServiceInit {
            network,
            vector,
            seller_wallet_id: bytes(v, "seller"),
            order_package,
        };
        let owner = init.seller_wallet().expect("seller Wallet");
        json!({"init": hex(&init.to_bytes()), "address": hex(&init.address(&service_package).expect("service address")),
            "binding_sha256": hex(&sha256(&binding)), "owner_id":hex(&owner[32..]), "salt":hex(sbc3::STABLE_SERVICE_SALT)})
    } else {
        let init = ServiceInit {
            network,
            vector,
            seller_key: bytes(v, "seller"),
            order_package,
        };
        json!({"init": hex(&init.to_bytes()), "address": hex(&init.address(&service_package).expect("service address")),
            "binding_sha256": hex(&sha256(&binding))})
    }
}

/// The K3 `add_daughter` opening of daughter release `release_id` (Extensions X3): its canonical
/// NetworkRelease of the stand network, a DaughterManifest with one module-route hosting profile
/// of provider `provider_id`, and their digests.
fn daughter_opening(v: &Value) -> Value {
    let release_id = bytes(v, "release_id");
    let network_release = NetworkRelease {
        network: bytes(v, "network"),
        market_package_vector: market_vector(v),
        service_package: bytes(v, "service_package"),
        order_package: bytes(v, "order_package"),
        order_selected_code_id: if v["order_selected_code_id"].is_string() {
            bytes(v, "order_selected_code_id")
        } else {
            [0x5c; 32]
        },
        order_code_hash: if v["order_code_hash"].is_string() {
            bytes(v, "order_code_hash")
        } else {
            [0x5d; 32]
        },
        order_descriptor_hash: if v["order_descriptor_hash"].is_string() {
            bytes(v, "order_descriptor_hash")
        } else {
            [0x5f; 32]
        },
    };
    let hosting = HostingProfile {
        provider_id: v["provider_id"].as_str().expect("provider_id").into(),
        route: Route::Module,
        platform: "snp".into(),
        launch: "uki".into(),
        adapter_release_id: [0xad; 32],
        artifact_release_ids: vec![release_id],
        api_manifest_sha256: [0xa1; 32],
    };
    let manifest = DaughterManifest {
        network_release_sha256: network_release.sha256(),
        release_id,
        launch: Launch::Uki {
            image_sha256: release_id,
            measurements: vec![1],
            vlek_miner_release: None,
        },
        service_binding: network_release.service_binding(),
        source: Source {
            snapshot_hash: [0x51; 32],
            build_inputs_sha256: [0x52; 32],
        },
        build_evidence_sha256: [0x53; 32],
        profiles: vec![ProfileEntry {
            profile: profile(v),
            artifacts: Artifacts {
                rootfs_sha256: [1; 32],
                runsc_sha256: [2; 32],
                enforcement_sha256: [3; 32],
            },
        }],
        hosting_profiles: vec![hosting.clone()],
    };
    json!({"manifest": hex(&manifest.to_canonical()),
           "manifest_sha256": hex(&manifest.sha256()),
           "network_release": hex(&network_release.to_canonical()),
           "hosting_profile_sha256": hex(&hosting.sha256())})
}

fn configure(v: &Value) -> Value {
    let body = SandboxConfigure {
        enabled: true,
        profile: profile(v),
        min_price_per_second: int(v, "min_price_per_second").into(),
        slots: int(v, "slots"),
    }
    .to_canonical();
    json!({"body": hex(&body)})
}

fn release(v: &Value) -> Value {
    let body = SandboxReleaseDaughter {
        operator: bytes(v, "operator"),
        order: int(v, "order"),
    }
    .to_canonical();
    json!({"body": hex(&body)})
}

/// The R7 DaughterOrder the seller signs over SHA-256 of its canonical bytes.
fn daughter_order(v: &Value) -> Value {
    let record = DaughterOrder {
        network: bytes(v, "network"),
        order_contract: bytes(v, "order_contract"),
        order: int(v, "order"),
        service: bytes(v, "service"),
        lease: bytes(v, "lease"),
        lease_owner: bytes(v, "lease_owner"),
        lease_nonce: bytes(v, "lease_nonce"),
        lease_init_hash: bytes(v, "lease_init_hash"),
        ordering_wallet: bytes(v, "ordering_wallet"),
        provider: int(v, "provider") as u16,
        provider_name: v["provider_name"].as_str().expect("provider_name").into(),
        hosting_profile_sha256: bytes(v, "hosting_profile_sha256"),
        tenant_sha256: bytes(v, "tenant_sha256"),
        release_id: bytes(v, "release_id"),
        module_release_id: bytes(v, "module_release_id"),
        module_generation: int(v, "module_generation"),
        price: int(v, "price").into(),
    };
    if v["seller_wallet_id"].is_string() {
        let v2 = DaughterOrderV2 {
            order: record,
            ordering_wallet_id: bytes(v, "ordering_wallet_id"),
            seller_generation: int(v, "seller_generation"),
            seller_wallet_id: bytes(v, "seller_wallet_id"),
        };
        json!({"canonical":hex(&v2.to_canonical())})
    } else {
        json!({"canonical": hex(&record.to_canonical())})
    }
}

fn main() {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).expect("stdin");
    let v: Value = serde_json::from_str(&text).expect("one JSON request");
    let out = match v["cmd"].as_str().expect("cmd") {
        "order_init" => order_init(&v),
        "delivery" => delivery(&v),
        "authorize" => authorize(&v),
        "service_init" => service_init(&v),
        "configure" => configure(&v),
        "daughter_opening" => daughter_opening(&v),
        "release" => release(&v),
        "daughter_order" => daughter_order(&v),
        other => panic!("unknown command {other}"),
    };
    println!("{out}");
}
