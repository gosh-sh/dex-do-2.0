use super::harness::*;
use crate::{Console, Vpsbg};
use serde_json::{json, Value};
use tee_miner_provider_api::ConsolePlugin;
use zeroize::Zeroizing;

fn plans() -> Value {
    json!({"data":[{"id":9,"key":"vps-test","name":"Synthetic SNP plan","vcpus":4,"stock":5}]})
}

fn created() -> Value {
    json!({"data":[{"id":123,"status":"processing"}]})
}

fn processing() -> Value {
    changed(
        changed(
            changed(server(111), "/status", json!("processing")),
            "/locked",
            json!(true),
        ),
        "/state/running",
        json!(false),
    )
}

fn active() -> Value {
    changed(server(111), "/state/running", json!(false))
}

fn public_address(value: Value, address: &str) -> Value {
    changed(value, "/ip_addresses/0/ip_address", json!(address))
}

#[tokio::test]
async fn plans_get_uses_exact_documented_endpoint_and_shape() {
    let dummy = Dummy::start(vec![Reply::json(plans())]).await;
    let (net, session) = dummy.activate().await;
    let values = Console::new(&net, &session).unwrap().plans().await.unwrap();
    assert_eq!(values, plans()["data"].as_array().unwrap().clone());
    assert_eq!(dummy.methods(), ["GET"]);
    assert_eq!(dummy.requests()[0].target, "/v1/servers/plans");
}

// The owner brief specifies 202. Retained official documentation specifies 201
// with a data array. Both are explicitly accepted; this is not generic 2xx.
#[tokio::test]
async fn create_accepts_brief_202_and_documented_201_then_waits_processing_to_active() {
    for status in [202, 201] {
        let dummy = Dummy::start(vec![
            Reply::json(plans()),
            Reply::status(status, created()),
            Reply::json(processing()),
            Reply::json(active()),
        ])
        .await;
        let (net, session) = dummy.activate().await;
        assert_eq!(
            Console::new(&net, &session)
                .unwrap()
                .create(&plan(), crate::Inspections::ZERO)
                .await
                .unwrap(),
            active()
        );
        assert_eq!(dummy.methods(), ["GET", "POST", "GET", "GET"]);
        let requests = dummy.requests();
        assert_eq!(requests[0].target, "/v1/servers/plans");
        assert_eq!(requests[1].target, "/v1/servers");
        assert_eq!(
            create_metadata(&requests[1].body),
            json!({"name":"test-miner","plan":"vps-test","billing_cycle":"1","image_id":1,"amd_sev_level":3})
        );
        assert_eq!(
            requests[1].headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(requests[2].target, "/v1/servers/123");
        assert_eq!(requests[3].target, "/v1/servers/123");
    }
}

#[tokio::test]
async fn create_allows_incomplete_processing_get_before_first_complete_state() {
    let dummy = Dummy::start(vec![
        Reply::json(plans()),
        Reply::status(202, created()),
        Reply::json(json!({"id":123,"status":"processing"})),
        Reply::json(processing()),
        Reply::json(active()),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    assert_eq!(
        Console::new(&net, &session)
            .unwrap()
            .create(&plan(), crate::Inspections::ZERO)
            .await
            .unwrap(),
        active()
    );
    assert_eq!(dummy.methods(), ["GET", "POST", "GET", "GET", "GET"]);
    assert!(dummy.requests()[2..]
        .iter()
        .all(|request| request.target == "/v1/servers/123"));
    assert_eq!(dummy.remaining_count(), 0);
}

#[tokio::test]
async fn create_rejects_other_success_statuses_after_one_mutation() {
    for status in [200, 204, 206] {
        let dummy =
            Dummy::start(vec![Reply::json(plans()), Reply::status(status, created())]).await;
        let (net, session) = dummy.activate().await;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .create(&plan(), crate::Inspections::ZERO)
                .await,
        );
        assert_eq!(dummy.methods(), ["GET", "POST"]);
    }
}

#[tokio::test]
async fn create_failure_or_redirect_is_never_replayed() {
    let mut failures = mutation_failures("https://attacker.invalid/order");
    failures.push(Reply::raw(202, b"{"));
    for reply in failures {
        let dummy = Dummy::start(vec![Reply::json(plans()), reply]).await;
        let (net, session) = dummy.activate().await;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .create(&plan(), crate::Inspections::ZERO)
                .await,
        );
        assert_eq!(dummy.methods(), ["GET", "POST"]);
        assert_eq!(dummy.connection_count(), 2);
    }
}

#[tokio::test]
async fn create_receipt_requires_exactly_one_positive_integer_server_id() {
    for receipt in [
        json!({}),
        json!({"id":123}),
        json!({"data":[]}),
        json!({"data":[{"id":123},{"id":124}]}),
        json!({"data":[{"id":0}]}),
        json!({"data":[{"id":-1}]}),
        json!({"data":[{"id":true}]}),
        json!({"data":[{"id":"123"}]}),
        json!({"data":[{"id":123.0}]}),
        json!({"data":[{}]}),
    ] {
        let dummy = Dummy::start(vec![Reply::json(plans()), Reply::status(202, receipt)]).await;
        let (net, session) = dummy.activate().await;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .create(&plan(), crate::Inspections::ZERO)
                .await,
        );
        assert_eq!(dummy.methods(), ["GET", "POST"]);
    }
}

// Technical section 22: the order completes only when the machine is active and
// unlocked; until then it is inspected again, never reissued.
#[tokio::test]
async fn create_waits_through_processing_and_lock_without_reissuing_post() {
    let dummy = Dummy::start(vec![
        Reply::json(plans()),
        Reply::status(202, created()),
        Reply::json(processing()),
        Reply::json(processing()),
        Reply::json(changed(active(), "/locked", json!(true))),
        Reply::json(active()),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    assert_eq!(
        Console::new(&net, &session)
            .unwrap()
            .create(&plan(), crate::Inspections::ZERO)
            .await
            .unwrap(),
        active()
    );
    assert_eq!(dummy.methods(), ["GET", "POST", "GET", "GET", "GET", "GET"]);
    assert_eq!(dummy.remaining_count(), 0);
}

// Technical section 22: an inspection that gets no answer is repeated, while a
// refusal or a failed order ends the order at once.
#[tokio::test]
async fn create_repeats_an_unanswered_inspection_and_stops_on_refusal_or_failure() {
    let dummy = Dummy::start(vec![
        Reply::json(plans()),
        Reply::status(202, created()),
        Reply::Disconnect,
        Reply::json(processing()),
        Reply::Disconnect,
        Reply::json(active()),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    assert_eq!(
        Console::new(&net, &session)
            .unwrap()
            .create(&plan(), crate::Inspections::ZERO)
            .await
            .unwrap(),
        active()
    );
    assert_eq!(dummy.remaining_count(), 0);
    for ending in [
        Reply::status(403, json!({"error":"refused"})),
        Reply::json(changed(processing(), "/status", json!("failed"))),
    ] {
        let dummy = Dummy::start(vec![
            Reply::json(plans()),
            Reply::status(202, created()),
            Reply::Disconnect,
            ending,
            Reply::json(active()),
        ])
        .await;
        let (net, session) = dummy.activate().await;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .create(&plan(), crate::Inspections::ZERO)
                .await,
        );
        assert_eq!(dummy.methods(), ["GET", "POST", "GET", "GET"]);
        assert_eq!(dummy.remaining_count(), 1);
    }
}

#[tokio::test]
async fn create_rechecks_id_ip_and_snp_during_provisioning() {
    for value in [
        changed(active(), "/id", json!(124)),
        changed(active(), "/ip_addresses/0/ip_address", json!("192.0.2.99")),
        changed(active(), "/state/amd_sev_level", json!(2)),
        changed(active(), "/state/amd_sev_level", Value::Null),
    ] {
        let dummy = Dummy::start(vec![
            Reply::json(plans()),
            Reply::status(202, created()),
            Reply::json(processing()),
            Reply::json(value),
        ])
        .await;
        let (net, session) = dummy.activate().await;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .create(&plan(), crate::Inspections::ZERO)
                .await,
        );
        assert_eq!(dummy.methods(), ["GET", "POST", "GET", "GET"]);
    }
}

#[tokio::test]
async fn create_cannot_return_a_locked_or_malformed_active_server() {
    for value in [
        changed(active(), "/locked", json!(0)),
        changed(active(), "/ip_addresses", json!({})),
        changed(active(), "/ip_addresses/0/ip_address", json!("not-an-ip")),
        changed(active(), "/state/amd_sev_level", json!("3")),
        changed(active(), "/status", json!("terminated")),
    ] {
        let dummy = Dummy::start(vec![
            Reply::json(plans()),
            Reply::status(202, created()),
            Reply::json(value),
        ])
        .await;
        let (net, session) = dummy.activate().await;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .create(&plan(), crate::Inspections::ZERO)
                .await,
        );
        assert_eq!(dummy.methods(), ["GET", "POST", "GET"]);
    }
}

#[tokio::test]
async fn create_validates_plan_before_network() {
    let dummy = Dummy::start(vec![]).await;
    let (net, session) = dummy.activate().await;
    let console = Console::new(&net, &session).unwrap();
    for value in [
        Value::Null,
        json!([]),
        json!({}),
        json!({"name":["test-miner","second"],"plan":"vps-test","billing_cycle":"1","image_id":1}),
        changed(plan(), "/image_id", json!(0)),
        changed(plan(), "/image_id", json!(true)),
        changed(plan(), "/plan", json!("")),
        changed(plan(), "/billing_cycle", json!("invalid")),
    ] {
        failed(console.create(&value, crate::Inspections::ZERO).await);
    }
    for (key, field) in [
        ("origin", json!("https://attacker.invalid")),
        ("credential", json!(TOKEN)),
        ("release_id", json!("00".repeat(32))),
        ("image", json!("arbitrary image bytes")),
        ("path", json!("/path/selected/by/caller.efi")),
        ("attestation_verified", json!(true)),
        ("amd_sev_level", json!(2)),
    ] {
        let mut value = plan();
        value.as_object_mut().unwrap().insert(key.to_owned(), field);
        failed(console.create(&value, crate::Inspections::ZERO).await);
    }
    assert_eq!(dummy.connection_count(), 0);
}

#[tokio::test]
async fn unavailable_or_malformed_plans_never_order_a_server() {
    for listing in [
        json!({}),
        json!({"data":[]}),
        json!({"data":[{"key":"foreign-plan"}]}),
        json!({"data":[{"key":true}]}),
        json!({"data":[{"key":"vps-test"},{"key":"vps-test"}]}),
    ] {
        let dummy = Dummy::start(vec![Reply::json(listing)]).await;
        let (net, session) = dummy.activate().await;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .create(&plan(), crate::Inspections::ZERO)
                .await,
        );
        assert_eq!(dummy.methods(), ["GET"]);
    }
}

#[tokio::test]
async fn console_plugin_deploy_drives_create_upload_and_selection_in_order() {
    let initial = public_address(active(), "8.8.8.8");
    let dummy = Dummy::start(vec![
        Reply::json(plans()),
        Reply::status(202, created()),
        Reply::json(initial.clone()),
        Reply::status(201, json!({"id":456,"size":UKI.len(),"in_use":false})),
        Reply::json(initial),
        Reply::json(public_address(
            changed(server(111), "/locked", json!(true)),
            "8.8.8.8",
        )),
        Reply::json(public_address(server(456), "8.8.8.8")),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let machine = Vpsbg
        .deploy_for_test(&net, &session, UKI, &json!({}))
        .await
        .unwrap();
    assert_eq!(machine.machine_id, SERVER_ID);
    assert_eq!(machine.address, "8.8.8.8");
    assert!(machine.running);
    assert_eq!(
        dummy.methods(),
        ["GET", "POST", "GET", "POST", "GET", "POST", "GET"]
    );
    let requests = dummy.requests();
    assert_eq!(
        create_metadata(&requests[1].body),
        json!({"name":"test-miner","plan":"vps-test","billing_cycle":"1","image_id":1,"amd_sev_level":3})
    );
    // The public deploy trait does not carry an operator filename. Its safe
    // in-image basename may differ; check the original one-part bytes directly.
    assert_image_multipart(&requests[3], None);
}

#[tokio::test]
async fn public_deploy_rejects_empty_image_before_even_listing_plans() {
    let dummy = Dummy::start(vec![]).await;
    let (net, session) = dummy.activate().await;
    failed(
        Vpsbg
            .deploy_for_test(&net, &session, b"", &json!({}))
            .await
            .map_err(|failure| failure.error),
    );
    assert_eq!(dummy.connection_count(), 0);
}

#[tokio::test]
async fn public_inspect_maps_exact_server_and_rejects_wrong_identity() {
    let dummy = Dummy::start(vec![
        Reply::json(public_address(server(456), "8.8.8.8")),
        Reply::json(public_address(
            changed(server(456), "/id", json!(124)),
            "8.8.8.8",
        )),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let machine = Vpsbg.inspect(&net, &session, SERVER_ID).await.unwrap();
    assert_eq!(machine.machine_id, SERVER_ID);
    assert_eq!(machine.address, "8.8.8.8");
    assert!(machine.running);
    failed(Vpsbg.inspect(&net, &session, SERVER_ID).await);
    assert_eq!(dummy.methods(), ["GET", "GET"]);
    assert!(dummy
        .requests()
        .iter()
        .all(|request| request.target == "/v1/servers/123"));
}

#[tokio::test]
async fn independent_sessions_do_not_cross_console_credentials() {
    let first = Dummy::start(vec![Reply::json(public_address(server(456), "8.8.8.8"))]).await;
    let second = Dummy::start(vec![Reply::json(public_address(
        changed(server(456), "/id", json!(124)),
        "1.1.1.1",
    ))])
    .await;
    let (net_one, session_one) = first.activate().await;
    let net_two = second.origins();
    let other_token = "synthetic-independent-console-token";
    let session_two = Vpsbg
        .activate(
            &net_two,
            &profile(),
            Zeroizing::new(other_token.as_bytes().to_vec()),
        )
        .await
        .unwrap()
        .0;
    let (one, two) = tokio::join!(
        Vpsbg.inspect(&net_one, &session_one, "123"),
        Vpsbg.inspect(&net_two, &session_two, "124")
    );
    let one = one.unwrap();
    let two = two.unwrap();
    assert_eq!(one.machine_id, "123");
    assert_eq!(two.machine_id, "124");
    assert_eq!(one.address, "8.8.8.8");
    assert_eq!(two.address, "1.1.1.1");
    assert_eq!(
        first.requests()[0].headers.get("authorization").unwrap(),
        &format!("Bearer {TOKEN}")
    );
    // This test has a different expected credential, so inspect the capture
    // directly rather than the single-token convenience assertion.
    assert_eq!(second.request_count(), 1);
    assert_eq!(
        second.authorization_values(),
        vec![format!("Bearer {other_token}")]
    );
}

// Strip the secret before diagnostics: failed assertions must never print it.
pub(super) fn create_metadata(body: &[u8]) -> Value {
    let mut value: Value = serde_json::from_slice(body).expect("create JSON");
    let password = value.as_object_mut().unwrap().remove("password");
    let valid = password
        .as_ref()
        .and_then(Value::as_str)
        .is_some_and(|password| {
            password.len() == 32
                && password.bytes().all(|b| b.is_ascii_alphanumeric())
                && password.bytes().any(|b| b.is_ascii_uppercase())
                && password.bytes().any(|b| b.is_ascii_lowercase())
                && password.bytes().any(|b| b.is_ascii_digit())
        });
    assert!(valid, "create requires a fresh valid bootstrap credential");
    value
}

#[tokio::test]
async fn create_generates_a_distinct_bootstrap_password_per_order() {
    let dummy = Dummy::start(vec![
        Reply::json(plans()),
        Reply::status(202, created()),
        Reply::json(active()),
        Reply::json(plans()),
        Reply::status(202, created()),
        Reply::json(active()),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let console = Console::new(&net, &session).unwrap();
    for _ in 0..2 {
        assert!(console
            .create(&plan(), crate::Inspections::ZERO)
            .await
            .is_ok());
    }
    let requests = dummy.requests();
    create_metadata(&requests[1].body);
    create_metadata(&requests[4].body);
    let first: Value = serde_json::from_slice(&requests[1].body).unwrap();
    let second: Value = serde_json::from_slice(&requests[4].body).unwrap();
    assert!(
        first["password"] != second["password"],
        "bootstrap credential was reused"
    );
}

#[tokio::test]
async fn bootstrap_response_echoes_do_not_escape_deployment_failures() {
    for malformed in [false, true] {
        let dummy = Dummy::start(vec![
            Reply::json(plans()),
            Reply::EchoBootstrap {
                status: 422,
                malformed: u8::from(malformed),
            },
        ])
        .await;
        let (net, session) = dummy.activate().await;
        let failure = Vpsbg
            .deploy_for_test(&net, &session, UKI, &plan())
            .await
            .err()
            .expect("order refused");
        let requests = dummy.requests();
        let body: Value = serde_json::from_slice(&requests[1].body).unwrap();
        let password = body["password"]
            .as_str()
            .expect("bootstrap credential exists");
        assert!(
            !format!("{failure:?}").contains(password),
            "DeployFailure leaked bootstrap credential"
        );
        assert!(
            !failure.error.to_string().contains(password),
            "error leaked bootstrap credential"
        );
    }
}

/// T §22 "Deployment order": the order completes when the console reports the machine "active and
/// unlocked with its address; until then the plugin inspects the order every 5 s"; only a refused
/// or failed order fails it. The bought machine is ordered once.
#[tokio::test]
async fn an_active_server_without_an_address_yet_is_inspected_again() {
    let mut absent = active();
    absent.as_object_mut().unwrap().remove("ip_addresses");
    let dummy = Dummy::start(vec![
        Reply::json(plans()),
        Reply::status(202, created()),
        Reply::json(absent),
        Reply::json(changed(active(), "/ip_addresses", Value::Null)),
        Reply::json(changed(active(), "/ip_addresses", json!([]))),
        Reply::json(active()),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let console = Console::new(&net, &session).unwrap();
    let server = console.create(&plan(), std::time::Duration::ZERO).await;
    assert_eq!(server.unwrap(), active());
    assert_eq!(dummy.methods(), ["GET", "POST", "GET", "GET", "GET", "GET"]);
}

#[tokio::test]
async fn create_reports_acceptance_before_the_first_inspection() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tee_miner_provider_api::{DeployProgress, DeployStep};
    struct Cancel(AtomicBool);
    impl DeployProgress for Cancel {
        fn record(&self, _: DeployStep, _: Option<&str>, _: Option<&str>) {}
        fn changing(&self) {
            self.0.store(true, Ordering::Relaxed);
        }
        fn finish_requested(&self) -> bool {
            self.0.load(Ordering::Relaxed)
        }
    }
    let dummy = Dummy::start(vec![
        Reply::json(plans()),
        Reply::json(json!([])),
        Reply::status(202, created()),
        Reply::json(active()),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let cancelled = Cancel(AtomicBool::new(false));
    let mut console = Console::new(&net, &session).unwrap();
    console.observer = Some(&cancelled);
    assert!(console
        .create(&plan(), crate::Inspections::ZERO)
        .await
        .is_err());
    assert!(cancelled.finish_requested());
    assert_eq!(dummy.methods(), ["GET", "GET", "POST"]);
}

#[tokio::test]
async fn active_without_address_and_locked_with_address_are_both_pending() {
    let ready = active();
    let dummy = Dummy::start(vec![
        Reply::json(plans()),
        Reply::status(202, created()),
        Reply::json(changed(ready.clone(), "/ip_addresses", json!([]))),
        Reply::json(changed(ready.clone(), "/locked", json!(true))),
        Reply::json(ready.clone()),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let seen = Console::new(&net, &session)
        .unwrap()
        .create(&plan(), std::time::Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(
        (seen, dummy.methods()),
        (
            ready,
            ["GET", "POST", "GET", "GET", "GET"]
                .map(String::from)
                .to_vec()
        ),
        "credit only the addressed unlocked server after a single order"
    );
}
