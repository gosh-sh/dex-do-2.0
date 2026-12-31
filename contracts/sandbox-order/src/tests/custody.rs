//! GOSH Sandbox §2 (Order identity) and Acceptance §2: nobody has an administrative call, and the
//! delivery names either address form in its opening.
use super::*;

/// The package publishes these calls and no other, exposes no external owner key, and refuses the
/// calls with which other market contracts move money or change code, whoever sends them.
#[test]
fn no_administrative_money_or_code_upgrade_call_exists() {
    let manifest = include_str!("../../avm-contract.toml");
    let methods: Vec<_> = manifest
        .split("[[abi.methods]]")
        .skip(1)
        .map(|rest| rest.split('"').nth(1).unwrap())
        .collect();
    assert_eq!(
        methods,
        [
            "stream.invoice",
            "sandbox.fund",
            "sandbox.close",
            "sandbox.sweep",
            "sandbox.release_daughter",
            "sandbox.rekey",
            "sandbox.authorize_order",
        ]
    );
    assert!(!manifest.contains("owner_key_offset"));

    let upgrade = [&b"ACUG"[..], &[0x31; 32], &[0x32; 32], &0u32.to_le_bytes()].concat();
    let json = |text: &str| common::abi_bytes(text.as_bytes());
    let (order, pending) = created();
    let (_, active, _) = delivered();
    let closed = t::applied(&active, &close(order, &active, wallet(1), T0 + 11));
    let multisig = Address::new(NETWORK, NETWORK).0;
    let package_owner = Address::new([0; 32], [0; 32]).0;
    for state in [&pending, &active, &closed] {
        for from in [multisig, wallet(1), wallet(SELLER), package_owner] {
            for (method, body) in [
                (CODE_UPGRADE_METHOD_ID, upgrade.clone()),
                (method::LOCK_CODE, json("{}")),
                (id("miner.order.transfer"), json(r#"{"amount":1}"#)),
                (id("sandbox.transfer"), json(r#"{"amount":1}"#)),
                (id("sandbox.withdraw"), json(r#"{"amount":1}"#)),
            ] {
                let out = invoke(order, state, from, method, body, T0 + 12, R + FEES);
                assert_eq!(out.status_code, status::MALFORMED);
                assert!(
                    out.state_update.is_none()
                        && out.outbound_intents.is_empty()
                        && out.event_intents.is_empty()
                        && out.code_upgrade_intent.is_none()
                );
            }
        }
    }
}

/// The opening holds the 66 bytes of the address box in lowercase hex, whatever they are, and the event of the delivery
/// has one size: it carries only the digest of the opening.
#[test]
fn a_delivery_publishes_the_original_opaque_address_box_without_opening_it() {
    let (order, s) = created();
    let c = Seller::new(SELLER);
    for endpoint in [[0; 66], [0xff; 66]] {
        let mut session = c.session(order);
        session.endpoint = endpoint;
        let endpoint = hex(&endpoint);
        let opening = Delivery {
            manifest: session,
            attestation_challenge: [1; 32],
            evidence_sha256: [2; 32],
        }
        .to_canonical();
        let text = core::str::from_utf8(&opening).unwrap();
        assert_eq!(
            text.matches(&format!(r#""endpoint":"{endpoint}""#)).count(),
            1
        );
        let out = deliver_as(&c, order, &s, c.body(order, &opening));
        assert_eq!(out.status_code, 0, "{endpoint}");
        let e = &out.event_intents[0];
        let data = t::joined_numbered(&out.event_intents, "tee.sandbox.delivery", "data");
        assert_eq!(data, opening);
        assert_eq!(
            Delivery::from_canonical(&data).unwrap().manifest.endpoint,
            Delivery::from_canonical(&opening)
                .unwrap()
                .manifest
                .endpoint
        );
        assert_eq!(e.event_name, "tee.sandbox.lease_delivered");
        assert!(t::fields(e).contains(&("data_sha256".into(), sha256(&opening).to_vec())));
        // The name, the topic and the five fields with their names.
        assert_eq!(
            t::event_size(e),
            27 + 64 + (11 + 32) + (7 + 8) + (4 + 16) + (13 + 64) + (9 + 8)
        );
    }
}
