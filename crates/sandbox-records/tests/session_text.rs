//! Interfaces §2 Session of an order with native inference, against a text written by hand, never
//! by the encoder.

use ed25519_dalek::SigningKey;
use sandbox_records::{
    crypto::sha256, Artifacts, Error, Profile, Record, Session, SessionInference,
};

fn key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `n` equal bytes in hex.
fn h(byte: u8, n: usize) -> String {
    format!("{byte:02x}").repeat(n)
}

/// The members of the Session in their canonical order.
fn members() -> Vec<(&'static str, String)> {
    let string = |value: String| format!("\"{value}\"");
    let profile = r#"{"disk_mib":"20480","ram_mib":"4096","vcpu":"2"}"#;
    let artifacts = format!(
        r#"{{"enforcement_sha256":"{}","rootfs_sha256":"{}","runsc_sha256":"{}"}}"#,
        h(11, 32),
        h(9, 32),
        h(10, 32)
    );
    vec![
        ("accounting_pubkey", string(hex(&key(3)))),
        ("artifacts", artifacts),
        ("assignment_sha256", string(h(8, 32))),
        ("boot_sha256", string(h(7, 32))),
        ("buyer_wallet_pubkey", string(hex(&key(14)))),
        ("daughter_release", string(h(6, 32))),
        ("endpoint", string(h(12, 66))),
        ("inference", "true".into()),
        ("inference_policy_sha256", string(h(16, 32))),
        ("lease", string(h(2, 64))),
        ("network", string(h(1, 32))),
        ("observed_resources", profile.into()),
        ("parent_identity_sha256", string(h(5, 32))),
        ("profile", profile.into()),
        ("recovery_capsule_sha256", string(h(15, 32))),
        ("seller_wallet", string(h(4, 64))),
        ("terms_sha256", string(h(3, 32))),
        ("tls_spki_sha256", string(h(13, 32))),
    ]
}

fn object(members: &[(&str, String)]) -> String {
    let members: Vec<String> = members
        .iter()
        .map(|(name, value)| format!("\"{name}\":{value}"))
        .collect();
    format!("{{{}}}", members.join(","))
}

fn session() -> Session {
    let profile = Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 20480,
    };
    Session {
        network: [1; 32],
        lease: [2; 64],
        terms_sha256: [3; 32],
        seller_wallet: [4; 64],
        parent_identity_sha256: [5; 32],
        daughter_release: [6; 32],
        boot_sha256: [7; 32],
        assignment_sha256: [8; 32],
        profile,
        observed_resources: profile,
        artifacts: Artifacts {
            rootfs_sha256: [9; 32],
            runsc_sha256: [10; 32],
            enforcement_sha256: [11; 32],
        },
        accounting_pubkey: key(3),
        tls_spki_sha256: [13; 32],
        endpoint: [12; 66],
        inference: Some(SessionInference {
            buyer_wallet: sandbox_records::BuyerWalletIdentity::LegacyPublicKey(key(14)),
            recovery_capsule_sha256: [15; 32],
            inference_policy_sha256: [16; 32],
        }),
    }
}

/// Acceptance A41: the canonical bytes of the Session with its three inference members are exactly
/// this text; a missing, repeated or unknown member is refused.
#[test]
fn an_inference_session_is_exactly_its_text() {
    let members = members();
    let text = object(&members);
    assert_eq!(String::from_utf8(session().to_canonical()).unwrap(), text);
    assert_eq!(session().sha256(), sha256(text.as_bytes()));
    assert_eq!(Session::from_canonical(text.as_bytes()), Ok(session()));
    let refused = |members: &[(&str, String)]| {
        let text = object(members);
        let read = Session::from_canonical(text.as_bytes());
        assert_eq!(read, Err(Error::Malformed), "{text}");
    };
    for at in 0..members.len() {
        let mut missing = members.clone();
        missing.remove(at);
        refused(&missing);
        let mut twice = members.clone();
        twice.insert(at, members[at].clone());
        refused(&twice);
    }
    for (at, name) in [(0, "a"), (members.len(), "zz")] {
        let mut more = members.clone();
        more.insert(at, (name, "\"1\"".into()));
        refused(&more);
    }
    // The inference members belong to no Session without inference.
    let mut without = members;
    without[7].1 = "false".into();
    refused(&without);
}
