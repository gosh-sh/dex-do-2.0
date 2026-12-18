//! The canonical GOSH Sandbox bodies that the market stand sends with real
//! wallets, encoded by the contracts' own record crate. Reads one JSON
//! request on stdin and writes one JSON object of lowercase hex on stdout.
//! Test support only: every key it signs with is a stand test key.
#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use sandbox_records::canon::Origin;
use sandbox_records::crypto::{blake3, sha256};
use sandbox_records::sbc3::{self, Carrier, Certificate, Preimage, Registration, ServiceInit};
use sandbox_records::{
    Artifacts, DaughterManifest, DaughterOrder, Delivery, HostingProfile, Launch, NetworkRelease,
    OrderInit, Profile, ProfileEntry, Record, ReferralPolicy, Route, SandboxConfigure,
    SandboxReleaseDaughter, ServiceBinding, Session, Source, Terms,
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

/// Terms without native inference that select the seller of wallet key `selected_seller`
/// (Interfaces §2).
fn terms(v: &Value) -> Terms {
    let seller_wallet = sbc3::wallet(
        &bytes(v, "network"),
        &bytes(v, "vector"),
        &bytes(v, "selected_seller"),
    )
    .expect("selected seller wallet");
    Terms {
        customer_pubkey: bytes(v, "customer"),
        profile: profile(v),
        minutes: int(v, "minutes"),
        price_per_minute: int(v, "price_per_minute").into(),
        access_key: bytes(v, "access_key"),
        byop: false,
        seller_wallet,
        inference: None,
        referral_policy: ReferralPolicy { covered: false },
    }
}

fn order_init(v: &Value) -> Value {
    let init = OrderInit {
        network: bytes(v, "network"),
        market_package_vector: bytes(v, "vector"),
        terms: terms(v),
    }
    .to_canonical();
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

/// The W4 carrier of a LEASE_DELIVERED certificate with its Delivery
/// opening, signed by the registered miner (the parent) key.
fn delivery(v: &Value) -> Value {
    let network = bytes(v, "network");
    let vector = bytes(v, "vector");
    let order: [u8; 64] = bytes(v, "order");
    let seller: [u8; 32] = bytes(v, "seller");
    let wallet = sbc3::wallet(&network, &vector, &seller).expect("seller wallet");
    let registration = Registration(bytes(v, "registration"));
    let opening = Delivery {
        manifest: Session {
            network,
            lease: order,
            terms_sha256: terms(v).sha256(),
            seller_wallet: wallet,
            parent_identity_sha256: registration.identity_sha256(),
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
            endpoint: Origin::parse("https://203.0.113.7:8700").expect("origin"),
            inference: None,
        },
        attestation_challenge: [1; 32],
        evidence_sha256: [2; 32],
    }
    .to_canonical();
    let preimage = Preimage {
        kind: sbc3::LEASE_DELIVERED,
        scope: sbc3::scope(&network, &order, &wallet),
        issued_at: int(v, "issued_at"),
        digest: sha256(&opening),
        aux: seller,
    };
    let parent = SigningKey::from_bytes(&bytes(v, "parent_seed"));
    let certificate = Certificate {
        preimage,
        signature: parent.sign(&sha256(&preimage.to_bytes())).to_bytes(),
    }
    .to_bytes();
    let carrier = Carrier {
        registration,
        certificate,
        delivery: Some(&opening),
    }
    .encode();
    json!({"carrier": hex(&carrier), "delivery_sha256": hex(&sha256(&opening))})
}

fn service_init(v: &Value) -> Value {
    let init = ServiceInit {
        network: bytes(v, "network"),
        vector: bytes(v, "vector"),
        seller_key: bytes(v, "seller"),
        order_package: bytes(v, "order_package"),
        sponsor: bytes(v, "sponsor"),
    };
    let binding = ServiceBinding {
        service_package: bytes(v, "service_package"),
        order_package: init.order_package,
        sponsor: init.sponsor,
    }
    .to_canonical();
    json!({"init": hex(&init.to_bytes()),
           "address": hex(&init.address(&bytes(v, "service_package")).expect("service address")),
           "binding_sha256": hex(&sha256(&binding))})
}

/// The K3 `add_daughter` opening of daughter release `release_id` (Extensions X3): its canonical
/// NetworkRelease of the stand network, a DaughterManifest with one module-route hosting profile
/// of provider `provider_id`, and their digests.
fn daughter_opening(v: &Value) -> Value {
    let release_id = bytes(v, "release_id");
    let network_release = NetworkRelease {
        network: bytes(v, "network"),
        market_package_vector: bytes(v, "vector"),
        service_package: bytes(v, "service_package"),
        order_package: bytes(v, "order_package"),
        sponsor: [0; 64],
        order_selected_code_id: [0x5c; 32],
        order_code_hash: [0x5d; 32],
        order_descriptor_hash: [0x5f; 32],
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
        min_price_per_minute: int(v, "min_price_per_minute").into(),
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
    json!({"canonical": hex(&record.to_canonical())})
}

fn main() {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).expect("stdin");
    let v: Value = serde_json::from_str(&text).expect("one JSON request");
    let out = match v["cmd"].as_str().expect("cmd") {
        "order_init" => order_init(&v),
        "delivery" => delivery(&v),
        "service_init" => service_init(&v),
        "configure" => configure(&v),
        "daughter_opening" => daughter_opening(&v),
        "release" => release(&v),
        "daughter_order" => daughter_order(&v),
        other => panic!("unknown command {other}"),
    };
    println!("{out}");
}
