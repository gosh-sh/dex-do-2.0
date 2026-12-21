//! TDA2, the signed daughter delivery and recheck answer (canon change C6.1): the TDA1
//! layout with magic `TDA2` and, after `attempt`, the order contract (64), provider
//! (u16be), daughter release id (32), R2 module generation (u64be), mode (u8), original
//! delivery answer SHA-256 (32) and Boot SHA-256 (32).

use crate::answer::{self, Answer, AnswerBody, Daughter, Step};
use crate::certificate::DeployCert;

pub(super) fn daughter(mode: u8) -> Daughter {
    Daughter {
        order_contract: [0x61; 64],
        provider: 0x0102,
        release_id: [0x62; 32],
        generation: 0x0304_0506_0708_090a,
        mode,
        original_answer_sha256: if mode == 0 { [0; 32] } else { [0x63; 32] },
        boot_sha256: [0x64; 32],
    }
}

pub(super) fn success() -> Answer {
    Answer {
        module_pubkey: [0x31; 32],
        module_release_id: [0x72; 32],
        wallet: [0x43; 64],
        order: 7,
        attempt: 1,
        delete_failures: vec![],
        body: AnswerBody::Success {
            certificate: DeployCert {
                preimage: format!("{}{}", hex::encode(b"TDC1"), "00".repeat(152)),
                sig: "11".repeat(64),
            },
            machine_id: "m".into(),
            address: "203.0.113.7".into(),
            image_id: "i".into(),
        },
    }
}

fn failure() -> Answer {
    Answer {
        body: AnswerBody::Failure {
            code: "provider_error".into(),
            step: Step::Order,
            machine_id: String::new(),
            image_id: String::new(),
        },
        ..success()
    }
}

#[test]
fn tda2_is_tda1_with_the_daughter_fields_after_attempt() {
    for (input, d) in [
        (success(), daughter(0)),
        (success(), daughter(1)),
        (
            failure(),
            Daughter {
                boot_sha256: [0; 32],
                ..daughter(0)
            },
        ),
    ] {
        let tda1 = answer::encode(&input).unwrap();
        let tda2 = answer::encode_daughter(&input, &d).unwrap();
        assert_eq!(&tda2[..4], b"TDA2");
        assert_eq!(tda2[4..144], tda1[4..144]);
        let mut fields = Vec::new();
        fields.extend_from_slice(&[0x61; 64]);
        fields.extend_from_slice(&[0x01, 0x02]);
        fields.extend_from_slice(&[0x62; 32]);
        fields.extend_from_slice(&[3, 4, 5, 6, 7, 8, 9, 10]);
        fields.push(d.mode);
        fields.extend_from_slice(&d.original_answer_sha256);
        fields.extend_from_slice(&d.boot_sha256);
        assert_eq!(fields.len(), 171);
        assert_eq!(tda2[144..315], fields[..]);
        assert_eq!(tda2[315..], tda1[144..]);
        assert_eq!(answer::decode_daughter(&tda2).unwrap(), (input, d));
    }
}

#[test]
fn tda2_mode_rules_are_enforced_both_ways() {
    let bad = [
        // Mode 0 carries no original answer hash.
        (
            success(),
            Daughter {
                original_answer_sha256: [1; 32],
                ..daughter(0)
            },
        ),
        // A successful delivery names its Boot.
        (
            success(),
            Daughter {
                boot_sha256: [0; 32],
                ..daughter(0)
            },
        ),
        // A failed delivery carries no checked Boot (the V12 parser's reading).
        (failure(), daughter(0)),
        // Mode 1 is success only, attempt 1, with the original answer hash.
        (failure(), daughter(1)),
        (
            Answer {
                attempt: 2,
                ..success()
            },
            daughter(1),
        ),
        (
            success(),
            Daughter {
                original_answer_sha256: [0; 32],
                ..daughter(1)
            },
        ),
        (
            success(),
            Daughter {
                boot_sha256: [0; 32],
                ..daughter(1)
            },
        ),
        // Both modes use the actual paid order number.
        (
            Answer {
                order: 0,
                ..success()
            },
            daughter(0),
        ),
        (
            Answer {
                order: 0,
                ..success()
            },
            daughter(1),
        ),
        (success(), daughter(2)),
    ];
    for (input, d) in bad {
        assert!(answer::encode_daughter(&input, &d).is_err(), "{d:?}");
        // The same bytes built by hand are refused on decoding.
        let mut raw = answer::encode(&input).unwrap();
        let mut fields = Vec::new();
        fields.extend_from_slice(&d.order_contract);
        fields.extend_from_slice(&d.provider.to_be_bytes());
        fields.extend_from_slice(&d.release_id);
        fields.extend_from_slice(&d.generation.to_be_bytes());
        fields.push(d.mode);
        fields.extend_from_slice(&d.original_answer_sha256);
        fields.extend_from_slice(&d.boot_sha256);
        raw.splice(144..144, fields);
        raw[..4].copy_from_slice(b"TDA2");
        assert!(answer::decode_daughter(&raw).is_err(), "{d:?}");
    }
    // A TDA1 answer is not a TDA2 answer, nor the other way round.
    assert!(answer::decode_daughter(&answer::encode(&success()).unwrap()).is_err());
    let tda2 = answer::encode_daughter(&success(), &daughter(0)).unwrap();
    assert!(answer::decode(&tda2).is_err());
    assert!(answer::decode_daughter(&tda2[..300]).is_err());
}

/// TDD1, the signed daughter disposal statement (canon change C6.1).
fn disposal(outcome: u8, delivered: bool) -> answer::Disposal {
    let hash = |b: u8| if delivered { [b; 32] } else { [0; 32] };
    answer::Disposal {
        module_pubkey: [1; 32],
        module_release_id: [2; 32],
        module_generation: 3,
        order_contract: [4; 64],
        ordering_wallet: [5; 64],
        order: 6,
        provider: 7,
        daughter_release_id: [8; 32],
        delivery_answer_sha256: hash(9),
        machine_id_sha256: hash(10),
        image_id_sha256: hash(11),
        outcome,
    }
}

#[test]
fn tdd1_has_the_exact_fixed_layout() {
    let bytes = answer::encode_disposal(&disposal(1, true)).unwrap();
    let mut expected = b"TDD1".to_vec();
    expected.extend_from_slice(&[1; 32]);
    expected.extend_from_slice(&[2; 32]);
    expected.extend_from_slice(&3u64.to_be_bytes());
    expected.extend_from_slice(&[4; 64]);
    expected.extend_from_slice(&[5; 64]);
    expected.extend_from_slice(&6u64.to_be_bytes());
    expected.extend_from_slice(&7u16.to_be_bytes());
    expected.extend_from_slice(&[8; 32]);
    expected.extend_from_slice(&[9; 32]);
    expected.extend_from_slice(&[10; 32]);
    expected.extend_from_slice(&[11; 32]);
    expected.push(1);
    assert_eq!(bytes, expected);
    assert_eq!(bytes.len(), 343);
    assert_eq!(answer::decode_disposal(&bytes).unwrap(), disposal(1, true));
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(answer::decode_disposal(&longer).is_err());
    let mut magic = bytes;
    magic[3] = b'2';
    assert!(answer::decode_disposal(&magic).is_err());
}

#[test]
fn tdd1_outcome_rules_are_enforced_both_ways() {
    for (outcome, delivered) in [(0, true), (1, true), (0, false), (1, false), (2, false)] {
        let bytes = answer::encode_disposal(&disposal(outcome, delivered)).unwrap();
        assert_eq!(
            answer::decode_disposal(&bytes).unwrap(),
            disposal(outcome, delivered)
        );
    }
    // Outcome 2 only for an undelivered order; no other outcome; nonzero order.
    let mut invalid = vec![disposal(2, true), disposal(3, false)];
    let mut zero_order = disposal(0, false);
    zero_order.order = 0;
    invalid.push(zero_order);
    // Undelivered: the three hashes after the release id are all zero.
    let mut partial = disposal(0, false);
    partial.machine_id_sha256 = [1; 32];
    invalid.push(partial);
    // Recorded delivery: the original answer hash is never zero.
    let mut no_answer = disposal(0, true);
    no_answer.delivery_answer_sha256 = [0; 32];
    invalid.push(no_answer);
    // Recorded delivery: the resource hashes are never zero either (V12 refuses them).
    let mut no_machine = disposal(0, true);
    no_machine.machine_id_sha256 = [0; 32];
    invalid.push(no_machine);
    let mut no_image = disposal(1, true);
    no_image.image_id_sha256 = [0; 32];
    invalid.push(no_image);
    for d in invalid {
        assert!(answer::encode_disposal(&d).is_err(), "{d:?}");
        let mut bytes = answer::encode_disposal(&disposal(0, true)).unwrap();
        bytes[4..].copy_from_slice(&raw(&d)[4..]);
        assert!(answer::decode_disposal(&bytes).is_err(), "{d:?}");
    }
}

/// The layout without the rules, to feed the decoder invalid statements.
fn raw(d: &answer::Disposal) -> Vec<u8> {
    let mut b = b"TDD1".to_vec();
    b.extend_from_slice(&d.module_pubkey);
    b.extend_from_slice(&d.module_release_id);
    b.extend_from_slice(&d.module_generation.to_be_bytes());
    b.extend_from_slice(&d.order_contract);
    b.extend_from_slice(&d.ordering_wallet);
    b.extend_from_slice(&d.order.to_be_bytes());
    b.extend_from_slice(&d.provider.to_be_bytes());
    b.extend_from_slice(&d.daughter_release_id);
    b.extend_from_slice(&d.delivery_answer_sha256);
    b.extend_from_slice(&d.machine_id_sha256);
    b.extend_from_slice(&d.image_id_sha256);
    b.push(d.outcome);
    b
}

/// The V12 parser's own vectors (`contracts/tee-verifier/tests/nitro_daughter.rs` encodes and
/// sends the same records): the module's encoder reproduces every byte of each.
#[test]
fn the_module_encoder_reproduces_the_v12_parser_vectors() {
    let vectors = include_str!("daughter_vectors.txt");
    let mut names = Vec::new();
    for line in vectors.lines() {
        let (name, bytes) = line.split_once(' ').unwrap();
        let bytes = hex::decode(bytes).unwrap();
        names.push(name);
        if name.starts_with("tda2") {
            let (answer, d) = answer::decode_daughter(&bytes).unwrap();
            assert_eq!(
                answer::encode_daughter(&answer, &d).unwrap(),
                bytes,
                "{name}"
            );
            assert_eq!(
                (answer.order, d.provider, d.release_id, d.generation),
                (7, 3, [0xd1; 32], 2)
            );
            assert_eq!(d.mode, u8::from(name.contains("mode1")));
            assert_eq!(
                d.boot_sha256 == [0; 32],
                name.ends_with("failure"),
                "{name}"
            );
        } else {
            let d = answer::decode_disposal(&bytes).unwrap();
            assert_eq!(answer::encode_disposal(&d).unwrap(), bytes, "{name}");
            assert_eq!((d.order, d.provider, d.module_generation), (7, 3, 2));
            assert_eq!(d.outcome, if name.ends_with('2') { 2 } else { 0 });
        }
    }
    assert_eq!(
        names,
        [
            "tda2-mode0-success",
            "tda2-mode0-failure",
            "tda2-mode1-success",
            "tdd1-delivered-0",
            "tdd1-undelivered-2"
        ]
    );
}
