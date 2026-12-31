//! M §3.1 and the Sandbox names (Security Protocol S7): what this contract publishes, by its literal
//! names and with the values of the call.
use super::*;

fn assert_event(e: &EventIntent, name: &str, fields: &[(&str, Vec<u8>)]) {
    assert_eq!(e.event_name, name);
    assert_eq!(e.kind, EventKind::External);
    assert_eq!(e.event_class, 1300);
    assert_eq!(e.topics, [me().0.to_vec()]);
    let expected: Vec<_> = fields
        .iter()
        .map(|(name, value)| (String::from(*name), value.clone()))
        .collect();
    assert_eq!(testing::fields(e), expected);
}

#[test]
fn a_publication_and_a_retirement_publish_the_values_of_their_calls() {
    let mut a = publication(0x40, &[(platform::SNP, 0x51)]);
    a.snapshot_hash = [0x31; 32];
    let added = run(
        &fresh(),
        multisig(),
        method::CODE_STORE_ADD,
        a.to_body(),
        NOW,
    );
    assert_eq!(added.status_code, 0);
    assert_event(
        &added.event_intents[0],
        "tee.release.added",
        &[
            ("module_release_id", vec![0x40; 32]),
            ("snapshot_hash", vec![0x31; 32]),
        ],
    );
    let body = tee_market_api::RetireArgs {
        release_id: [0x51; 32],
        retire_at: 9_500,
    }
    .to_body();
    let retired = run(
        &testing::state(&added),
        multisig(),
        method::CODE_STORE_RETIRE,
        body,
        NOW,
    );
    assert_eq!(retired.event_intents.len(), 1);
    assert_event(
        &retired.event_intents[0],
        "tee.release.retiring",
        &[
            ("release_id", vec![0x51; 32]),
            ("retire_at", 9_500u64.to_le_bytes().to_vec()),
        ],
    );
}

#[test]
fn the_daughter_events_have_the_names_of_the_security_protocol() {
    let added = run(
        &fresh(),
        multisig(),
        crate::CODE_STORE_ADD_DAUGHTER,
        add_daughter_body(&DAUGHTER, "snp", None),
        NOW,
    );
    assert_eq!(
        added.event_intents[0].event_name,
        "tee.daughter_release.admitted"
    );
    assert!(
        !testing::joined_numbered(&added.event_intents, "tee.daughter_release.body", "data")
            .is_empty()
    );
    let s = add(&testing::state(&added), &publication(0x40, &[]));
    let allowed = run(
        &s,
        multisig(),
        crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
        allow_body(&DAUGHTER, &OPERATOR, &binding()),
        NOW,
    );
    assert_eq!(names(&allowed), ["tee.daughter_order.allowed"]);
    let retired = run(
        &testing::state(&allowed),
        multisig(),
        crate::CODE_STORE_RETIRE_DAUGHTER,
        retire_body(&DAUGHTER, u64::from(NOW) + 50),
        NOW,
    );
    assert_event(
        &retired.event_intents[0],
        "tee.daughter_release.retiring",
        &[
            ("release_id", DAUGHTER.to_vec()),
            ("retire_at", 9_050u64.to_le_bytes().to_vec()),
        ],
    );
}
