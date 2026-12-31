//! R3 and R7: the held price of one order goes back once, by either route, and a refund that the
//! balance does not cover changes nothing.
use super::*;
use serde_json::Value;

const TURNOVER: &str = r#"{"module_generation":1,"order":1}"#;

fn row(c: &Chain, order: u64) -> Option<Value> {
    let state: Value =
        serde_json::from_slice(&miner_order_contract::inspect_saved_json(&c.state).unwrap())
            .unwrap();
    let rows = state["daughters"].as_array().unwrap();
    rows.iter().find(|d| d["order"] == order).cloned()
}

/// Whether the state still holds the price of order 1.
fn held(c: &Chain) -> bool {
    row(c, 1).is_some_and(|d| d["held"] == true)
}

fn dispose(c: &mut Chain) {
    let asked = c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0);
    assert_eq!(asked.status_code, 0, "{asked:?}");
    let body = deletion_body(1, [0; 32], 2, MODULE, 1);
    let done = c.call(nitro(), "miner.order.confirm_daughter_deletion", &body, 0);
    assert_eq!(done.status_code, 0, "{done:?}");
}

fn refund(c: &mut Chain, from: AccountAddress, body: &str) -> MessageOutput {
    c.call(
        from,
        "miner.order.transfer",
        body,
        tee_market_api::MINER_ORDER_REFUND_FUNDING,
    )
}

#[test]
fn a_held_price_goes_back_once_by_either_route_and_another_orders_price_stays() {
    for turnover in [false, true] {
        let mut c = Chain::admitted();
        for order in [1, 2] {
            assert_eq!(
                Purchase::new(order)
                    .buy(
                        &mut c,
                        PRICE + tee_market_api::MINER_ORDER_REFUND_FUNDING + 48
                    )
                    .status_code,
                0
            );
        }
        let other = row(&c, 2).unwrap();
        assert_eq!(
            (&other["held"], &other["price"]),
            (&true.into(), &(PRICE as u64).into())
        );
        let own = r#"{"order":1}"#;
        refused(&refund(&mut c, wallet(6), own), 1005);
        let (from, body) = if turnover {
            c.admit(DAUGHTER, binding_sha256(), [0xe2; 32], 2);
            (store(), TURNOVER)
        } else {
            dispose(&mut c);
            (wallet(6), own)
        };
        refused(&refund(&mut c, wallet(9), own), 1001);
        assert!(held(&c));
        let sent = refund(&mut c, from, body);
        let [message] = &sent.outbound_intents[..] else {
            panic!("one message: {sent:?}")
        };
        assert_eq!(message.destination, wallet(6));
        assert_eq!(message.method_id, method("receive"));
        assert_eq!(message.extra.len(), 1);
        assert_eq!(message.extra[0].amount, PRICE);
        assert!(!held(&c));
        refused(&refund(&mut c, wallet(6), own), 1006);
        assert_eq!(row(&c, 2), Some(other));
    }
}

#[test]
fn a_refund_one_unit_short_changes_nothing_and_an_ordinary_receive_completes_it() {
    let mut c = ordered();
    dispose(&mut c);
    let own = r#"{"order":1}"#;
    let before = c.state.clone();
    c.balance = PRICE + tee_market_api::MINER_ORDER_REFUND_FUNDING - 1;
    refused(&refund(&mut c, wallet(6), own), 1007);
    assert_eq!(c.state, before);
    c.balance += 1;
    let topped = c.call(wallet(9), "receive", "{}", 1);
    assert_eq!(topped.status_code, 0, "{topped:?}");
    assert!(held(&c));
    let sent = refund(&mut c, wallet(6), own);
    assert_eq!(sent.outbound_intents.len(), 1, "{sent:?}");
    assert_eq!(sent.outbound_intents[0].destination, wallet(6));
    assert_eq!(sent.outbound_intents[0].extra[0].amount, PRICE);
    refused(&refund(&mut c, wallet(6), own), 1006);
}

fn saved(c: &Chain) -> Value {
    serde_json::from_slice(&miner_order_contract::inspect_saved_json(&c.state).unwrap()).unwrap()
}

#[test]
fn a_paid_refund_removes_its_order_and_leaves_no_other_mark() {
    let mut c = Chain::admitted();
    for order in [1, 2] {
        assert_eq!(Purchase::new(order).buy(&mut c, PRICE).status_code, 0);
    }
    dispose(&mut c);
    let mut expected = saved(&c);
    let paid = refund(&mut c, wallet(6), r#"{"order":1}"#);
    assert_eq!(paid.outbound_intents.len(), 1);
    let sent = &paid.outbound_intents[0];
    assert_eq!((sent.destination, sent.extra[0].amount), (wallet(6), PRICE));
    let rows = expected["daughters"].as_array_mut().unwrap();
    rows.retain(|d| d["order"] != 1);
    assert_eq!(rows.len(), 1);
    assert_eq!(saved(&c), expected);
    let after = c.state.clone();
    refused(&refund(&mut c, wallet(6), r#"{"order":1}"#), 1006);
    assert!(refund(&mut c, store(), TURNOVER)
        .outbound_intents
        .is_empty());
    assert_eq!(c.state, after);
}

#[test]
fn a_retired_release_is_refunded_and_an_order_given_up_leaves_its_price() {
    let mut c = Chain::admitted();
    c.balance = 2 * PRICE + 2 * tee_market_api::MINER_ORDER_REFUND_FUNDING;
    for order in [1, 2] {
        assert_eq!(Purchase::new(order).buy(&mut c, PRICE).status_code, 0);
    }
    let body = format!(r#"{{"release_id":"{}","retire_at":{NOW}}}"#, hex(&DAUGHTER));
    let retired = c.call(store(), "miner.order.retire_daughter", &body, 0);
    assert_eq!(retired.status_code, 0);
    dispose(&mut c);
    let paid = refund(&mut c, wallet(6), r#"{"order":1}"#);
    assert_eq!(paid.outbound_intents[0].destination, wallet(6));
    assert_eq!(paid.outbound_intents[0].extra[0].amount, PRICE);
    c.balance -= PRICE + tee_market_api::MINER_ORDER_REFUND_FUNDING;

    let all = format!(r#"{{"amount":{PRICE}}}"#);
    let asked = c.call(wallet(6), "miner.order.delete_machine", r#"{"order":2}"#, 0);
    assert_eq!(asked.status_code, 0);
    refused(&c.call(OWNER, "miner.order.transfer", &all, 0), 1002);
    let absent = deletion_body(2, [0; 32], 0, MODULE, 1);
    let done = c.call(nitro(), "miner.order.confirm_daughter_deletion", &absent, 0);
    assert_eq!(names(&done), ["deploy.delete.completed"]);
    assert!(done.outbound_intents.is_empty());
    refused(&refund(&mut c, wallet(6), r#"{"order":2}"#), 1006);
    let proceeds = c.call(OWNER, "miner.order.transfer", &all, 0);
    assert_eq!(proceeds.outbound_intents[0].destination, OWNER);
    assert_eq!(proceeds.outbound_intents[0].extra[0].amount, PRICE);
}

#[test]
fn a_repeated_an_older_and_a_late_association_leave_the_paid_orders_as_they_are() {
    let mut c = Chain::admitted();
    for order in [1, 2] {
        assert_eq!(Purchase::new(order).buy(&mut c, PRICE).status_code, 0);
    }
    let before = c.state.clone();
    let digest = binding_sha256();
    let again = c.admit(DAUGHTER, digest, MODULE, 1);
    assert_eq!((again.status_code, again.event_intents.len()), (0, 0));
    refused(
        &c.admit_profile(DAUGHTER, PROFILE, "other", digest, MODULE, 1),
        1002,
    );
    let older = c.admit_profile(DAUGHTER, [0xa9; 32], "dummy", digest, [0xe0; 32], 0);
    assert_eq!((older.status_code, older.event_intents.len()), (0, 0));
    assert_eq!(c.state, before);

    let mut expected = saved(&c);
    let body = format!(r#"{{"release_id":"{}","retire_at":{NOW}}}"#, hex(&DAUGHTER));
    let retired = c.call(store(), "miner.order.retire_daughter", &body, 0);
    assert_eq!(retired.status_code, 0);
    refused(
        &c.admit_profile(DAUGHTER, [0xa9; 32], "dummy", digest, MODULE, 1),
        1006,
    );
    expected["daughter_releases"][0]["retire_at"] = NOW.into();
    assert_eq!(saved(&c), expected);
}

#[test]
fn an_order_is_paid_only_for_the_profile_of_its_entry_name_and_release() {
    let digits = hex(&PROFILE);
    let entry = |name: &str, profile: &str| {
        format!(
            r#"{{"hosting":[{{"name":"{name}","number":6,"price":5}},{{"name":"{name}","number":7,"price":100,"profile_sha256":"{profile}"}}]}}"#
        )
    };
    let mut c = Chain::admitted();
    let set = |c: &mut Chain, body: &str| c.call(OWNER, "miner.order.set_hosting", body, 0);
    let output = set(&mut c, &entry("dummy", &digits));
    let list = format!(
        r#"[{{"number":6,"name":"dummy","price":5}},{{"number":7,"name":"dummy","price":100,"profile_sha256":"{digits}"}}]"#
    );
    let digest = EventValue::Data(sha256(list.as_bytes()).to_vec());
    event(
        &output,
        "miner.order.hosting_v2",
        vec![field("hosting_sha256", digest)],
    );
    refused(&set(&mut c, &entry("dummy", &digits.to_uppercase())), 1002);

    // A digest and a name that no association installed.
    assert_eq!(
        set(&mut c, &entry("dummy", &"a9".repeat(32))).status_code,
        0
    );
    let mut other = Purchase::new(1);
    other.profile = [0xa9; 32];
    refused(&other.buy(&mut c, PRICE), 1005);
    assert_eq!(set(&mut c, &entry("other", &digits)).status_code, 0);
    let mut other = Purchase::new(1);
    other.provider_name = "other".into();
    refused(&other.buy(&mut c, PRICE), 1005);

    assert_eq!(set(&mut c, &entry("dummy", &digits)).status_code, 0);
    let good = Purchase::new(1).body();
    let mut signed_other = Purchase::new(1);
    signed_other.profile = [0xa9; 32];
    let signed_other = signed_other.body().replace(&"a9".repeat(32), &digits);
    for (body, status) in [
        (good.replace(&hex(&DAUGHTER), &"d2".repeat(32)), 1802),
        (good.replace(&digits, &"a9".repeat(32)), 1005),
        (good.replace(r#""provider":7"#, r#""provider":6"#), 1001),
        // The authorization is over the DaughterOrder with the profile.
        (signed_other, 1001),
    ] {
        assert_ne!(body, good);
        refused(
            &c.call(wallet(6), "miner.order.order", &body, PRICE),
            status,
        );
    }
    assert_eq!(c.orders(), 0);
    assert_eq!(Purchase::new(1).signed().hosting_profile_sha256, PROFILE);
    let output = c.call(wallet(6), "miner.order.order", &good, PRICE);
    assert_eq!(output.status_code, 0);
    assert_eq!(row(&c, 1).unwrap()["profile"], serde_json::json!(PROFILE));
}

#[test]
fn the_two_hosting_prices_are_bound_to_the_single_compact_list_of_the_event() {
    let mut c = Chain::new();
    let digest = hex(&PROFILE);
    let list = |price: u64| {
        format!(
            r#"[{{"number":1,"name":"vpsbg","price":5}},{{"number":2,"name":"vpsbg","price":{price},"profile_sha256":"{digest}"}}]"#
        )
    };
    let compact = list(7);
    let body =
        serde_json::json!({"hosting":serde_json::from_str::<Value>(&compact).unwrap()}).to_string();
    let result = c.call(OWNER, "miner.order.set_hosting", &body, 0);
    assert_eq!(
        names(&result),
        ["miner.order.hosting_v2", "miner.order.hosting_list"]
    );
    assert_eq!(
        testing::joined_numbered(&result.event_intents, "miner.order.hosting_list", "data"),
        compact.as_bytes()
    );
    event(
        &result,
        "miner.order.hosting_v2",
        vec![field(
            "hosting_sha256",
            EventValue::Data(sha256(compact.as_bytes()).to_vec()),
        )],
    );
    let fields = testing::fields(&result.event_intents[0]);
    let snapshot = saved(&c);
    for candidate in [compact.clone(), list(8)] {
        let committed = sha256(candidate.as_bytes()).as_slice() == fields[0].1;
        let entries: Value = serde_json::from_str(&candidate).unwrap();
        assert_eq!(committed, candidate == compact);
        assert_eq!(snapshot["hosting"] == entries, committed);
    }
}

#[test]
fn no_other_wallet_can_ask_to_dispose_of_the_undelivered_order() {
    let mut c = ordered();
    let before = c.state.clone();
    refused(
        &c.call(wallet(7), "miner.order.delete_machine", r#"{"order":1}"#, 0),
        1001,
    );
    assert_eq!(c.state, before);
    let deletion = c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0);
    assert_eq!(deletion.status_code, 0);
    assert_eq!(deletion.event_intents.len(), 1);
    assert!(deletion.outbound_intents.is_empty());
}

#[test]
fn the_daughter_list_preserves_every_entry_of_the_maximum_network_body() {
    let mut c = Chain::new();
    let profile = hex(&PROFILE);
    let list = |count: usize| {
        let entries = (1..=count)
            .map(|id| {
                serde_json::json!({
                    "name":"vpsbg","number":id,"price":7,"profile_sha256":profile
                })
            })
            .collect::<Vec<_>>();
        serde_json::json!({"hosting":entries}).to_string()
    };
    let mut accepted = 0;
    let mut refused_count = 4096;
    while accepted + 1 < refused_count {
        let middle = (accepted + refused_count) / 2;
        // SDK max_body_size includes the 4-byte ABI length prefix. Native direct
        // calls do not enforce it, so do not pass an impossible >64 KiB message.
        if list(middle).len() + 4 <= 65_536 {
            accepted = middle;
        } else {
            refused_count = middle;
        }
    }
    assert!(accepted > 0);
    let last = c.call(OWNER, "miner.order.set_hosting", &list(accepted), 0);
    assert_eq!(names(&last)[0], "miner.order.hosting_v2");
    let reconstructed =
        testing::joined_numbered(&last.event_intents, "miner.order.hosting_list", "data");
    assert_eq!(
        serde_json::from_slice::<Value>(&reconstructed).unwrap(),
        saved(&c)["hosting"]
    );
    let snapshot = saved(&c);
    assert_eq!(snapshot["hosting"].as_array().unwrap().len(), accepted);
    assert!(list(accepted).len() + 4 <= 65_536);
    assert!(list(accepted + 1).len() + 4 > 65_536);
    assert!(last.event_intents.len() <= common::MAX_EVENTS_PER_CALL);
    // Exact 65,536-byte, valid JSON body (whitespace padding).
    let mut exact = list(accepted);
    exact.push_str(&" ".repeat(65_536 - 4 - exact.len()));
    let output = c.call(OWNER, "miner.order.set_hosting", &exact, 0);
    assert_eq!(output.status_code, 0);
    assert_eq!(
        testing::joined_numbered(&output.event_intents, "miner.order.hosting_list", "data"),
        reconstructed
    );
    assert_eq!(saved(&c), snapshot);
}
