//! V10 numeric fields accept JSON integers and reject JSON objects.
mod support;
use avm_contract_sdk::EventValue;
use serde_json::json;
use support::*;

#[test]
fn v10_lifetime_integer_fields_do_not_accept_number_shaped_objects() {
    let mut f = Fixture::new();
    let valid = f.call(
        OWNER,
        "tee.set_times",
        &json!({"challenge_s":600,"registration_s":86400}),
    );
    event(
        &valid,
        "tee.verifier.times",
        vec![
            ("challenge_s", EventValue::U64(600)),
            ("registration_s", EventValue::U64(86400)),
        ],
    );
    let saved = f.state.clone();
    for raw in [
        br#"{"challenge_s":{"$serde_json::private::Number":"600"},"registration_s":86400}"#
            .as_slice(),
        br#"{"challenge_s":600,"registration_s":{"$serde_json::private::Number":"86400"}}"#,
    ] {
        refused(&f.raw(OWNER, "tee.set_times", &abi(raw)), 1002);
        assert_eq!(f.state, saved, "wrong numeric encoding has no state effect");
    }
}
