//! Independent fixed TDA1 vectors for technical section 22.6.

use crate::answer::{self, Answer, AnswerBody, DeleteFailure, Resource, Step};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    serde_json::from_str(include_str!("answer_vectors.json")).unwrap()
}

#[test]
fn tda1_exact_success_and_every_failure_step_bytes_and_signatures() {
    let vectors = vectors();
    let key = SigningKey::from_bytes(&[0x31; 32]);
    for (index, vector) in vectors.as_array().unwrap().iter().enumerate() {
        let raw = hex::decode(vector["answer"].as_str().unwrap()).unwrap();
        let signature: [u8; 64] = hex::decode(vector["signature"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let decoded = answer::decode(&raw).unwrap();
        assert_eq!(decoded.module_pubkey, key.verifying_key().to_bytes());
        assert_eq!(decoded.module_release_id, [0x72; 32]);
        assert_eq!(decoded.wallet, [0x43; 64]);
        assert_eq!(decoded.order, 0x0102030405060708);
        assert_eq!(decoded.attempt, 0x01020304);
        assert_eq!(
            decoded.delete_failures,
            if index >= 7 {
                vec![
                    DeleteFailure {
                        resource: Resource::Machine,
                        resource_id: "122".into(),
                    },
                    DeleteFailure {
                        resource: Resource::Image,
                        resource_id: "455".into(),
                    },
                ]
            } else {
                vec![]
            }
        );
        assert_eq!(answer::encode(&decoded).unwrap(), raw);
        assert_eq!(key.sign(&Sha256::digest(&raw)).to_bytes(), signature);
        VerifyingKey::from_bytes(&decoded.module_pubkey)
            .unwrap()
            .verify_strict(&Sha256::digest(&raw), &Signature::from_bytes(&signature))
            .unwrap();
        let expected_step = vector["step"].as_u64();
        match decoded.body {
            AnswerBody::Success {
                machine_id,
                address,
                ..
            } => {
                assert!(expected_step.is_none());
                assert_eq!(machine_id, "123");
                assert_eq!(address, b"8.8.8.8");
            }
            AnswerBody::Failure {
                code,
                step,
                machine_id,
                image_id,
            } => {
                assert_eq!(Some(step as u64), expected_step);
                assert_eq!(code, vector["code"].as_str().unwrap());
                assert_eq!(machine_id, if step as u8 == 0 { "" } else { "123" });
                assert_eq!(image_id, if (step as u8) < 3 { "" } else { "456" });
            }
        }
    }
}

fn failure() -> Answer {
    Answer {
        module_pubkey: SigningKey::from_bytes(&[0x31; 32])
            .verifying_key()
            .to_bytes(),
        module_release_id: [0x72; 32],
        wallet: [0x43; 64],
        order: 1,
        attempt: 1,
        delete_failures: vec![],
        body: AnswerBody::Failure {
            code: "provider_error".into(),
            step: Step::Request,
            machine_id: String::new(),
            image_id: String::new(),
        },
    }
}

/// Market section 3.2 (44711e1): deployment answer codes remain names,
/// including `not_ready` and `provider_timeout`; steps remain 0 through 5.
#[test]
fn market_deployment_answer_code_names_and_step_numbers_are_unchanged() {
    for code in [
        "not_found",
        "not_ready",
        "bad_secret",
        "rejected_by_plugin",
        "provider_error",
        "provider_timeout",
        "measurement_mismatch",
        "internal",
        "restarted",
    ] {
        for (step, number) in [
            (Step::Request, 0),
            (Step::Order, 1),
            (Step::Upload, 2),
            (Step::Start, 3),
            (Step::Certify, 4),
            (Step::Stop, 5),
        ] {
            let mut input = failure();
            input.body = AnswerBody::Failure {
                code: code.into(),
                step,
                machine_id: String::new(),
                image_id: String::new(),
            };
            let bytes = answer::encode(&input).unwrap();
            assert_eq!(bytes.len(), 181);
            assert_eq!(bytes[144], 0, "no deletion entries");
            assert_eq!(bytes[145], 1, "failure answer");
            let mut expected_code = [0; 32];
            expected_code[..code.len()].copy_from_slice(code.as_bytes());
            assert_eq!(&bytes[146..178], &expected_code, "{code}");
            assert_eq!(bytes[178], number, "{step:?}");
            assert_eq!(&bytes[179..], &[0, 0], "empty console identifiers");
            assert_eq!(answer::decode(&bytes).unwrap(), input);
        }
    }
}

#[test]
fn deletion_count_is_one_byte_bounded_and_entries_are_signed() {
    let mut input = failure();
    for i in 0..16 {
        input.delete_failures.push(DeleteFailure {
            resource: Resource::Image,
            resource_id: format!("image-{i}"),
        });
    }
    let bytes = answer::encode(&input).unwrap();
    assert_eq!(bytes[144], 16);
    assert_eq!(answer::decode(&bytes).unwrap(), input);
    let key = SigningKey::from_bytes(&[0x31; 32]);
    let sig = key.sign(&Sha256::digest(&bytes));
    let mut altered = bytes.clone();
    altered[147] ^= 1;
    assert!(key
        .verifying_key()
        .verify_strict(&Sha256::digest(&altered), &sig)
        .is_err());
    input.delete_failures.push(DeleteFailure {
        resource: Resource::Machine,
        resource_id: "17".into(),
    });
    assert!(answer::encode(&input).is_err());
    let mut malformed = bytes;
    malformed[144] = 17;
    assert!(answer::decode(&malformed).is_err());
}

#[test]
fn deletion_entries_are_nonempty_unique_and_length_bounded() {
    for entries in [
        vec![DeleteFailure {
            resource: Resource::Machine,
            resource_id: String::new(),
        }],
        vec![DeleteFailure {
            resource: Resource::Image,
            resource_id: "x".repeat(256),
        }],
        vec![
            DeleteFailure {
                resource: Resource::Image,
                resource_id: "456".into()
            };
            2
        ],
    ] {
        let mut input = failure();
        input.delete_failures = entries;
        assert!(answer::encode(&input).is_err());
    }
    let mut input = failure();
    input.delete_failures = vec![
        DeleteFailure {
            resource: Resource::Machine,
            resource_id: "123".into(),
        },
        DeleteFailure {
            resource: Resource::Image,
            resource_id: "123".into(),
        },
    ];
    assert!(
        answer::encode(&input).is_ok(),
        "resource kind distinguishes equal provider IDs"
    );
    assert_eq!(answer::encode(&failure()).unwrap()[144], 0);
    for entries in [
        vec![0, 0],
        vec![1, 3, b'4', b'5', b'6', 1, 3, b'4', b'5', b'6'],
    ] {
        let mut malformed = answer::encode(&failure()).unwrap();
        malformed[144] = if entries.len() == 2 { 1 } else { 2 };
        malformed.splice(145..145, entries);
        assert!(answer::decode(&malformed).is_err());
    }
}

/// Section 22.6: a success names the machine and the image, each on its own.
#[test]
fn a_success_without_its_machine_or_without_its_image_is_refused() {
    let raw = hex::decode(vectors()[0]["answer"].as_str().unwrap()).unwrap();
    assert!(raw.ends_with(b"\x03123\x078.8.8.8\x03456"));
    for (at, machine) in [(raw.len() - 16, true), (raw.len() - 4, false)] {
        let mut bytes = raw.clone();
        bytes.splice(at..at + 4, [0]);
        assert!(answer::decode(&bytes).is_err());
        let mut input = answer::decode(&raw).unwrap();
        match &mut input.body {
            AnswerBody::Success { machine_id, .. } if machine => machine_id.clear(),
            AnswerBody::Success { image_id, .. } => image_id.clear(),
            AnswerBody::Failure { .. } => panic!("the first vector is a success"),
        }
        assert!(answer::encode(&input).is_err());
    }
}

#[test]
fn order_labels_include_the_order_contract_and_big_endian_order_number() {
    assert_eq!(
        crate::orders::order_label(&[0x11; 64], 0x0102030405060708),
        "5f24dc16f4ec86815b202e9a4e01263aeeb340cae21650fd42243045e35991d1"
    );
    assert_eq!(
        crate::orders::order_label(&[0x12; 64], 0x0102030405060708),
        "070e514bed938070799f5ce00c3146cb46b630d8c89b27058835b4b8a6b82f6e"
    );
}

/// T §22.6: `address` is an opaque field of at most 255 bytes, empty for an ordering wallet
/// without a key; its layout is that of the identifiers beside it.
#[test]
fn success_address_is_a_bounded_field_of_any_bytes() {
    let vector = &vectors()[0];
    let raw = hex::decode(vector["answer"].as_str().unwrap()).unwrap();
    let head = raw.strip_suffix(b"\x078.8.8.8\x03456").unwrap();
    let at = |address: &[u8]| {
        let length = [address.len() as u8];
        [head, &length, address, b"\x03456"].concat()
    };
    for box_ in [vec![0xff; 66], vec![0; 255], vec![]] {
        let encoded = at(&box_);
        let decoded = answer::decode(&encoded).unwrap();
        assert!(matches!(&decoded.body, AnswerBody::Success { address, .. } if *address == box_));
        assert_eq!(answer::encode(&decoded).unwrap(), encoded);
    }
    let mut long = answer::decode(&raw).unwrap();
    let AnswerBody::Success { address, .. } = &mut long.body else {
        panic!("expected success")
    };
    *address = vec![0; 256];
    assert!(answer::encode(&long).is_err());
}

#[test]
fn success_image_is_an_exact_signed_bounded_utf8_field_after_address() {
    let vector = &vectors()[0];
    let raw = hex::decode(vector["answer"].as_str().unwrap()).unwrap();
    assert!(raw.ends_with(b"\x078.8.8.8\x03456"));
    let signature: [u8; 64] = hex::decode(vector["signature"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let key = SigningKey::from_bytes(&[0x31; 32]).verifying_key();
    let mut changed = raw.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(
        answer::decode(&changed).is_ok(),
        "a different valid image is syntactically valid"
    );
    assert!(key
        .verify_strict(
            &Sha256::digest(&changed),
            &Signature::from_bytes(&signature)
        )
        .is_err());
    let image_offset = raw.len() - 4;
    for image in [vec![b'x'; 255], "\u{e9}".repeat(127).into_bytes()] {
        let mut encoded = raw[..image_offset].to_vec();
        encoded.push(image.len() as u8);
        encoded.extend_from_slice(&image);
        let decoded = answer::decode(&encoded).unwrap();
        assert_eq!(answer::encode(&decoded).unwrap(), encoded);
    }
    for suffix in [
        vec![],
        vec![0],
        vec![3, b'4', b'5'],
        vec![1, 0xff],
        vec![0, 0],
    ] {
        let mut malformed = raw[..image_offset].to_vec();
        malformed.extend_from_slice(&suffix);
        assert!(answer::decode(&malformed).is_err());
    }
}

/// Section 22.6: an id is a byte string of 1 to 255 bytes that is UTF-8.
#[test]
fn a_deletion_id_of_255_bytes_is_kept_and_one_that_is_no_utf8_is_refused() {
    let mut input = failure();
    input.delete_failures = vec![DeleteFailure {
        resource: Resource::Machine,
        resource_id: "x".repeat(255),
    }];
    let mut bytes = answer::encode(&input).unwrap();
    assert_eq!(bytes[144..147], [1, 0, 255]);
    let decoded = answer::decode(&bytes).unwrap();
    assert_eq!(decoded.delete_failures[0].resource_id, "x".repeat(255));
    bytes[147..402].fill(0xff);
    assert!(answer::decode(&bytes).is_err());
}
