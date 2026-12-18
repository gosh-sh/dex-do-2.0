//! Frozen DeployCert v1 library and CLI acceptance.
//!
//! The signing seed is a public test vector. These tests exercise autonomous
//! policy verification and do not establish a live registry or TEE admission.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, process::Command};
use tee_deploy::certificate::{
    hardware_identity_hash, preimage, sign, verify, DeployCert, DeployCertFields, DeployCertPolicy,
    RegisteredModule, DEPLOY_CERT_PREIMAGE_LEN,
};
use tee_miner_verifier::{HardwareIdentity, SnpKeyType};

const NOW: u64 = 1_793_463_366;

fn vector() -> Value {
    serde_json::from_str(include_str!("fixtures/deploy_cert_v1.json")).unwrap()
}

fn bytes<const N: usize>(value: &str) -> [u8; N] {
    hex::decode(value).unwrap().try_into().unwrap()
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&bytes(vector()["sign_seed"].as_str().unwrap()))
}

fn fields() -> DeployCertFields {
    let value = vector();
    DeployCertFields {
        module_pubkey: bytes(value["module_pubkey"].as_str().unwrap()),
        module_release_id: bytes(value["module_release_id"].as_str().unwrap()),
        provider: value["provider"].as_str().unwrap().to_owned(),
        machine_id: value["machine_id"].as_str().unwrap().to_owned(),
        hw_identity: bytes(value["hw_identity"].as_str().unwrap()),
        deployed_at: value["deployed_at"].as_u64().unwrap(),
    }
}

fn certificate() -> DeployCert {
    let value = vector();
    DeployCert {
        preimage: value["preimage"].as_str().unwrap().to_owned(),
        sig: value["sig"].as_str().unwrap().to_owned(),
    }
}

fn policy() -> DeployCertPolicy {
    let value = vector();
    DeployCertPolicy {
        registrations: vec![RegisteredModule {
            module_pubkey: value["module_pubkey"].as_str().unwrap().to_owned(),
            module_release_id: value["module_release_id"].as_str().unwrap().to_owned(),
        }],
        allowed_module_releases: vec![value["module_release_id"].as_str().unwrap().to_owned()],
    }
}

fn assert_rejected(certificate: &DeployCert, policy: &DeployCertPolicy) {
    assert!(verify(certificate, policy, &fields().hw_identity).is_err());
}

fn resign(raw: &[u8]) -> DeployCert {
    DeployCert {
        preimage: hex::encode(raw),
        sig: hex::encode(key().sign(&Sha256::digest(raw)).to_bytes()),
    }
}

#[test]
fn fixed_preimage_has_exact_156_byte_layout_and_independent_digest() {
    let value = vector();
    let fields = fields();
    let raw = preimage(&fields).unwrap();
    assert_eq!(DEPLOY_CERT_PREIMAGE_LEN, 156);
    assert_eq!(raw.len(), 156);
    assert_eq!(hex::encode(raw), value["preimage"]);
    assert_eq!(&raw[..4], b"TDC1");
    assert_eq!(&raw[4..36], &fields.module_pubkey);
    assert_eq!(&raw[36..68], &fields.module_release_id);
    assert_eq!(&raw[68..84], b"vpsbg\0\0\0\0\0\0\0\0\0\0\0");
    assert_eq!(&raw[84..116], Sha256::digest(b"123").as_slice());
    assert_eq!(&raw[116..148], &fields.hw_identity);
    assert_eq!(&raw[148..156], &NOW.to_be_bytes());
    assert_eq!(hex::encode(Sha256::digest(raw)), value["digest"]);
}

#[test]
fn fixed_signature_matches_independent_ed25519_vector_and_signs_digest() {
    let value = vector();
    let actual = sign(&fields(), &key()).unwrap();
    assert_eq!(actual, certificate());
    let public = VerifyingKey::from_bytes(&fields().module_pubkey).unwrap();
    let signature = Signature::from_bytes(&bytes(value["sig"].as_str().unwrap()));
    let raw = hex::decode(&actual.preimage).unwrap();
    public
        .verify_strict(&Sha256::digest(&raw), &signature)
        .unwrap();
    assert!(public.verify_strict(&raw, &signature).is_err());
    assert!(public
        .verify_strict(actual.preimage.as_bytes(), &signature)
        .is_err());
}

#[test]
fn valid_certificate_returns_authenticated_fields() {
    let expected = fields();
    let verified = verify(&certificate(), &policy(), &expected.hw_identity).unwrap();
    assert_eq!(verified.module_pubkey, expected.module_pubkey);
    assert_eq!(verified.module_release_id, expected.module_release_id);
    assert_eq!(verified.provider, expected.provider);
    assert_eq!(
        verified.machine_id_hash,
        <[u8; 32]>::from(Sha256::digest(b"123"))
    );
    assert_eq!(verified.hw_identity, expected.hw_identity);
    assert_eq!(verified.deployed_at, NOW);
}

/// The `hw_identity` forms in `fixtures/hardware_identity_hashes.json` are
/// the core's compact JSON with their `hardware_identity_hash`; the seller
/// program's tests read the same file (Market P4).
#[test]
fn hardware_identity_fixture_is_the_core_form_and_hash() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/hardware_identity_hashes.json")).unwrap();
    let chip_id = std::array::from_fn(|index| index as u8);
    let identities = [
        HardwareIdentity::Snp {
            chip_id,
            key_type: SnpKeyType::Vcek,
        },
        HardwareIdentity::Snp {
            chip_id,
            key_type: SnpKeyType::Vlek,
        },
        HardwareIdentity::Tdx {
            ppid: [0x31; 16],
            fmspc: [0x00, 0x80, 0x6f, 0x05, 0x00, 0x00],
        },
    ];
    let forms = fixture["forms"].as_array().unwrap();
    assert_eq!(forms.len(), identities.len());
    for (form, identity) in forms.iter().zip(&identities) {
        assert_eq!(
            form["hw_identity"],
            serde_json::to_string(identity).unwrap()
        );
        assert_eq!(form["hash"], hex::encode(hardware_identity_hash(identity)));
    }
    assert_eq!(forms[0]["hash"], vector()["hw_identity"]);
}

#[test]
fn hardware_hash_uses_only_chip_id_for_snp_and_only_ppid_for_tdx() {
    let chip_id = std::array::from_fn(|index| index as u8);
    for key_type in [SnpKeyType::Vcek, SnpKeyType::Vlek] {
        assert_eq!(
            hardware_identity_hash(&HardwareIdentity::Snp { chip_id, key_type }),
            fields().hw_identity
        );
    }
    let ppid = [0x31; 16];
    for fmspc in [[0x11; 6], [0x99; 6]] {
        assert_eq!(
            hardware_identity_hash(&HardwareIdentity::Tdx { ppid, fmspc }),
            <[u8; 32]>::from(Sha256::digest(ppid))
        );
    }
}

#[test]
fn wrong_hardware_digest_is_rejected() {
    let mut other = fields().hw_identity;
    other[0] ^= 1;
    assert!(verify(&certificate(), &policy(), &other).is_err());
}

#[test]
fn unregistered_key_and_key_registered_for_another_release_are_rejected() {
    let mut absent = policy();
    absent.registrations.clear();
    assert_rejected(&certificate(), &absent);
    let mut other_key = policy();
    other_key.registrations[0].module_pubkey = hex::encode([0x44; 32]);
    assert_rejected(&certificate(), &other_key);
    let mut other_release = policy();
    other_release.registrations[0].module_release_id = hex::encode([0x45; 32]);
    assert_rejected(&certificate(), &other_release);
}

#[test]
fn valid_signature_by_an_unregistered_module_is_not_authority() {
    let attacker = SigningKey::from_bytes(&[0x77; 32]);
    let mut unregistered = fields();
    unregistered.module_pubkey = attacker.verifying_key().to_bytes();
    let certificate = sign(&unregistered, &attacker).unwrap();
    let raw = hex::decode(&certificate.preimage).unwrap();
    let signature = Signature::from_bytes(&bytes(&certificate.sig));
    attacker
        .verifying_key()
        .verify_strict(&Sha256::digest(raw), &signature)
        .unwrap();
    assert_rejected(&certificate, &policy());
}

#[test]
fn unknown_module_release_is_rejected() {
    let mut unknown = policy();
    unknown.allowed_module_releases.clear();
    assert_rejected(&certificate(), &unknown);
}

/// T §22, Versions: "the Nitro verifier contract accepts the certificate if the module key that
/// signed it has an active registration of that version (`TEE_Market.md` V8); no version or
/// certificate can be revoked." The trusted policy has no list that could name a revoked version
/// or certificate digest.
#[test]
fn an_actively_registered_admitted_version_and_its_certificate_cannot_be_revoked() {
    let trusted = serde_json::to_value(policy()).unwrap();
    for (list, revoked) in [
        (
            "revoked_module_releases",
            &trusted["allowed_module_releases"],
        ),
        ("revoked_certificates", &json!([vector()["digest"]])),
    ] {
        let mut listed = trusted.clone();
        listed[list] = revoked.clone();
        assert!(
            serde_json::from_value::<DeployCertPolicy>(listed).is_err(),
            "{list}"
        );
    }
    assert!(verify(&certificate(), &policy(), &fields().hw_identity).is_ok());
}

#[test]
fn prior_still_admitted_module_version_remains_valid() {
    let mut prior = fields();
    prior.module_release_id = [0x19; 32];
    let certificate = sign(&prior, &key()).unwrap();
    let mut trusted = policy();
    trusted
        .allowed_module_releases
        .push(hex::encode(prior.module_release_id));
    let mut registration = trusted.registrations[0].clone();
    registration.module_release_id = hex::encode(prior.module_release_id);
    trusted.registrations.push(registration);
    assert!(verify(&certificate, &trusted, &prior.hw_identity).is_ok());
}

#[test]
fn multiple_registered_instances_of_one_version_are_equivalent() {
    let mut second = fields();
    let second_key = SigningKey::from_bytes(&[0x25; 32]);
    second.module_pubkey = second_key.verifying_key().to_bytes();
    let second_certificate = sign(&second, &second_key).unwrap();
    let mut trusted = policy();
    let mut registration = trusted.registrations[0].clone();
    registration.module_pubkey = hex::encode(second.module_pubkey);
    trusted.registrations.push(registration);
    assert!(verify(&certificate(), &trusted, &second.hw_identity).is_ok());
    assert!(verify(&second_certificate, &trusted, &second.hw_identity).is_ok());
}

#[test]
fn changed_signed_byte_or_signature_never_verifies() {
    for offset in [0, 4, 36, 68, 84, 116, 148, 155] {
        let mut changed = certificate();
        let mut raw = hex::decode(&changed.preimage).unwrap();
        raw[offset] ^= 1;
        changed.preimage = hex::encode(raw);
        assert_rejected(&changed, &policy());
    }
    let mut changed = certificate();
    let mut signature = hex::decode(&changed.sig).unwrap();
    signature[0] ^= 1;
    changed.sig = hex::encode(signature);
    assert_rejected(&changed, &policy());
}

#[test]
fn signature_over_raw_preimage_is_rejected() {
    let mut changed = certificate();
    changed.sig = hex::encode(
        key()
            .sign(&hex::decode(&changed.preimage).unwrap())
            .to_bytes(),
    );
    assert_rejected(&changed, &policy());
}

#[test]
fn noncanonical_hex_and_wrong_lengths_are_rejected() {
    let valid = certificate();
    for malformed in [
        valid.preimage.to_uppercase(),
        format!("0x{}", valid.preimage),
        format!("{}00", valid.preimage),
        valid.preimage[2..].to_owned(),
        format!("{}\n", valid.preimage),
    ] {
        assert_rejected(
            &DeployCert {
                preimage: malformed,
                sig: valid.sig.clone(),
            },
            &policy(),
        );
    }
    for malformed in [
        valid.sig.to_uppercase(),
        format!("0x{}", valid.sig),
        format!("{}00", valid.sig),
        valid.sig[2..].to_owned(),
        format!("{}\n", valid.sig),
    ] {
        assert_rejected(
            &DeployCert {
                preimage: valid.preimage.clone(),
                sig: malformed,
            },
            &policy(),
        );
    }
}

#[test]
fn signed_wrong_magic_and_ambiguous_provider_padding_are_rejected() {
    let original = hex::decode(certificate().preimage).unwrap();
    let mut magic = original.clone();
    magic[3] = b'2';
    assert_rejected(&resign(&magic), &policy());
    let mut padding = original.clone();
    padding[75] = b'x';
    assert_rejected(&resign(&padding), &policy());
    let mut empty = original.clone();
    empty[68..84].fill(0);
    assert_rejected(&resign(&empty), &policy());
    let mut non_ascii = original;
    non_ascii[68] = 0xff;
    assert_rejected(&resign(&non_ascii), &policy());
}

#[test]
fn field_encoder_rejects_empty_non_ascii_nul_and_oversized_providers() {
    for provider in ["", "vpsbg\0other", "\u{00e9}", "seventeen-chars-id"] {
        let mut invalid = fields();
        invalid.provider = provider.to_owned();
        assert!(preimage(&invalid).is_err());
        assert!(sign(&invalid, &key()).is_err());
    }
    let mut exact = fields();
    exact.provider = "sixteen-chars-id".to_owned();
    assert_eq!(exact.provider.len(), 16);
    let encoded = preimage(&exact).unwrap();
    assert_eq!(&encoded[68..84], exact.provider.as_bytes());
    assert!(verify(
        &sign(&exact, &key()).unwrap(),
        &policy(),
        &exact.hw_identity
    )
    .is_ok());
}

#[test]
fn signing_key_must_match_declared_module_key() {
    assert!(sign(&fields(), &SigningKey::from_bytes(&[0x11; 32])).is_err());
}

#[test]
fn machine_id_is_hashed_as_exact_utf8_and_time_is_full_big_endian_u64() {
    let mut fields = fields();
    fields.machine_id = "vm-\u{00e9}".to_owned();
    fields.deployed_at = u64::MAX;
    let raw = preimage(&fields).unwrap();
    assert_eq!(
        &raw[84..116],
        Sha256::digest(fields.machine_id.as_bytes()).as_slice()
    );
    assert_eq!(&raw[148..156], &[0xff; 8]);
}

#[test]
fn certificate_and_policy_json_reject_unknown_authority_fields() {
    let mut cert = serde_json::to_value(certificate()).unwrap();
    cert["signature_valid"] = json!(true);
    assert!(serde_json::from_value::<DeployCert>(cert).is_err());
    let mut trusted = serde_json::to_value(policy()).unwrap();
    trusted["allow_unregistered"] = json!(true);
    assert!(serde_json::from_value::<DeployCertPolicy>(trusted).is_err());
}

fn cli(certificate: &Value, policy: &Value, hardware: &str) -> std::process::Output {
    let temporary = tempfile::tempdir().unwrap();
    let certificate_path = temporary.path().join("certificate.json");
    let policy_path = temporary.path().join("policy.json");
    fs::write(&certificate_path, serde_json::to_vec(certificate).unwrap()).unwrap();
    fs::write(&policy_path, serde_json::to_vec(policy).unwrap()).unwrap();
    Command::new(env!("CARGO_BIN_EXE_tee-deploy-verify"))
        .args([
            "--certificate",
            certificate_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--hardware",
            hardware,
        ])
        .env_clear()
        .output()
        .unwrap()
}

fn assert_cli_rejected(certificate: &Value, policy: &Value, hardware: &str) {
    let output = cli(certificate, policy, hardware);
    assert!(!output.status.success());
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(!diagnostic.trim().is_empty());
    assert!(!diagnostic.contains("panicked at"));
    assert!(!diagnostic.contains("Traceback"));
}

#[test]
fn cli_accepts_fixed_certificate_and_emits_verified_projection() {
    let output = cli(
        &serde_json::to_value(certificate()).unwrap(),
        &serde_json::to_value(policy()).unwrap(),
        vector()["hw_identity"].as_str().unwrap(),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let verified: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(verified["module_pubkey"], vector()["module_pubkey"]);
    assert_eq!(verified["module_release_id"], vector()["module_release_id"]);
    assert_eq!(verified["provider"], "vpsbg");
    assert_eq!(
        verified["machine_id_hash"],
        hex::encode(Sha256::digest(b"123"))
    );
    assert_eq!(verified["hw_identity"], vector()["hw_identity"]);
    assert_eq!(verified["deployed_at"], NOW);
}

#[test]
fn cli_rejects_wrong_key_hardware_changed_byte_and_unknown_version() {
    let cert = serde_json::to_value(certificate()).unwrap();
    let trusted = serde_json::to_value(policy()).unwrap();
    let hardware = vector()["hw_identity"].as_str().unwrap().to_owned();
    let mut other_key = trusted.clone();
    other_key["registrations"][0]["module_pubkey"] = json!(hex::encode([0x33; 32]));
    assert_cli_rejected(&cert, &other_key, &hardware);
    assert_cli_rejected(&cert, &trusted, &hex::encode([0x77; 32]));
    let mut changed = cert.clone();
    let mut raw = hex::decode(certificate().preimage).unwrap();
    raw[84] ^= 1;
    changed["preimage"] = json!(hex::encode(raw));
    assert_cli_rejected(&changed, &trusted, &hardware);
    let mut unknown = trusted.clone();
    unknown["allowed_module_releases"] = json!([]);
    assert_cli_rejected(&cert, &unknown, &hardware);
}

#[test]
fn cli_rejects_malformed_input_without_panicking() {
    let cert = serde_json::to_value(certificate()).unwrap();
    let trusted = serde_json::to_value(policy()).unwrap();
    let hardware = vector()["hw_identity"].as_str().unwrap().to_owned();
    assert_cli_rejected(&cert, &trusted, "not-hex");
    assert_cli_rejected(&json!({"preimage":"00","sig":"00"}), &trusted, &hardware);
    let mut untrusted_boolean = cert;
    untrusted_boolean["verified"] = json!(true);
    assert_cli_rejected(&untrusted_boolean, &trusted, &hardware);
}

/// `TEE_Market.md` V8 and T §20.3: a module registration "has no lifetime and is not renewed".
/// The trusted policy names only the module key and release; the check takes no time.
#[test]
fn cli_accepts_a_registration_without_lifetime_fields_or_time_input() {
    let temporary = tempfile::tempdir().unwrap();
    let certificate_path = temporary.path().join("certificate.json");
    let policy_path = temporary.path().join("policy.json");
    let value = vector();
    let policy = json!({
        "registrations": [{"module_pubkey": value["module_pubkey"],
            "module_release_id": value["module_release_id"]}],
        "allowed_module_releases": [value["module_release_id"]],
    });
    fs::write(
        &certificate_path,
        serde_json::to_vec(&certificate()).unwrap(),
    )
    .unwrap();
    fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tee-deploy-verify"))
        .args([
            "--certificate",
            certificate_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--hardware",
            value["hw_identity"].as_str().unwrap(),
        ])
        .env_clear()
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let verified: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(verified["module_pubkey"], value["module_pubkey"]);
}
