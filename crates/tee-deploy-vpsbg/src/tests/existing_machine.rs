//! Deployment onto an existing machine named by `plan.server_id` (technical
//! section 22.3 item 7); local HTTPS only.

use super::harness::*;
use crate::Vpsbg;
use serde_json::{json, Value};
use tee_miner_provider_api::PluginError;

/// A console record of server 123 with one eligible public address.
fn existing(value: Value) -> Value {
    changed(value, "/ip_addresses/0/ip_address", json!("8.8.8.8"))
}

#[tokio::test]
async fn existing_machine_reinstalls_before_upload_and_selection_without_ordering() {
    let dummy = Dummy::start(vec![
        Reply::json(existing(server(111))),
        Reply::json(existing(server(111))),
        Reply::json(json!({"id":123})),
        Reply::json(existing(changed(server(111), "/locked", json!(true)))),
        Reply::json(existing(changed(
            server(111),
            "/state/running",
            json!(false),
        ))),
        Reply::status(201, json!({"id":456,"size":UKI.len(),"in_use":false})),
        Reply::json(existing(server(111))),
        Reply::json(existing(changed(server(111), "/locked", json!(true)))),
        Reply::json(existing(server(456))),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let machine = Vpsbg
        .deploy_for_test(&net, &session, UKI, &json!({"server_id":123}))
        .await
        .unwrap();
    assert_eq!(machine.machine_id, SERVER_ID);
    assert_eq!(machine.address, "8.8.8.8");
    assert!(machine.running);
    let requests = dummy.requests();
    assert_eq!(
        requests
            .iter()
            .map(|request| (request.method.as_str(), request.target.as_str()))
            .collect::<Vec<_>>(),
        [
            ("GET", "/v1/servers/123"),
            ("GET", "/v1/servers/123"),
            ("POST", "/v1/servers/123/reinstall"),
            ("GET", "/v1/servers/123"),
            ("GET", "/v1/servers/123"),
            ("POST", "/v1/measured-boot-images"),
            ("GET", "/v1/servers/123"),
            ("POST", "/v1/servers/123/measured-boot"),
            ("GET", "/v1/servers/123"),
        ],
        "the existing machine was not inspected, or a plan was listed or ordered"
    );
    let request: Value = serde_json::from_slice(&requests[2].body).unwrap();
    assert_eq!(request["image_id"], 122);
    assert!(request["password"].as_str().is_some_and(|p| !p.is_empty()));
    assert!(request.get("user_data").is_none());
    assert_image_multipart(&requests[5], None);
    assert_eq!(
        serde_json::from_slice::<Value>(&requests[7].body).unwrap(),
        json!({"kernel_image_id":456})
    );
    assert_eq!(dummy.remaining_count(), 0);
}

#[tokio::test]
async fn existing_machine_plan_must_be_exactly_one_positive_integer_server_id() {
    let dummy = Dummy::start(vec![]).await;
    let (net, session) = dummy.activate().await;
    let mut ordering_plan = plan();
    ordering_plan["server_id"] = json!(123);
    for value in [
        json!({"server_id":0}),
        json!({"server_id":-1}),
        json!({"server_id":"123"}),
        json!({"server_id":123.0}),
        json!({"server_id":null}),
        serde_json::from_str(r#"{"server_id":18446744073709551616}"#).unwrap(),
        json!({"server_id":123,"plan":"x"}),
        json!({"server_id":123,"name":"test-miner"}),
        ordering_plan,
    ] {
        let result = Vpsbg
            .deploy_for_test(&net, &session, UKI, &value)
            .await
            .map_err(|failure| failure.error);
        assert!(
            matches!(&result, Err(PluginError::BadRequest(_))),
            "plan {value} was not refused as a bad request"
        );
        failed(result);
    }
    assert_eq!(dummy.connection_count(), 0);
}

#[tokio::test]
async fn existing_machine_refusals_send_only_the_inspecting_get() {
    for reply in [
        Reply::status(404, json!({"error":"no such server"})),
        Reply::status(403, json!({"error":"server of another account"})),
        Reply::json(existing(changed(server(111), "/id", json!(124)))),
        Reply::json(existing(changed(
            server(111),
            "/state/amd_sev_level",
            json!(2),
        ))),
        Reply::json(existing(changed(
            server(111),
            "/state/amd_sev_level",
            Value::Null,
        ))),
        Reply::json(server(111)),
        Reply::json(changed(server(111), "/ip_addresses", json!([]))),
        Reply::json(existing(changed(server(111), "/locked", json!(0)))),
        Reply::json(existing(changed(server(111), "/locked", Value::Null))),
    ] {
        let dummy = Dummy::start(vec![reply]).await;
        let (net, session) = dummy.activate().await;
        let result = Vpsbg
            .deploy_for_test(&net, &session, UKI, &json!({"server_id":123}))
            .await
            .map_err(|failure| failure.error);
        assert!(
            matches!(
                &result,
                Err(PluginError::Provider(_) | PluginError::Transport(_))
            ),
            "a refused existing machine needs a provider or transport error"
        );
        failed(result);
        assert_eq!(dummy.methods(), ["GET"], "a mutation followed the refusal");
        assert_eq!(dummy.requests()[0].target, "/v1/servers/123");
    }
}

#[tokio::test]
async fn existing_locked_machine_is_refused_before_the_upload_without_waiting() {
    let dummy = Dummy::start(vec![
        Reply::json(existing(changed(server(111), "/locked", json!(true)))),
        Reply::json(existing(server(111))),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let result = Vpsbg
        .deploy_for_test(&net, &session, UKI, &json!({"server_id":123}))
        .await
        .map_err(|failure| failure.error);
    assert!(
        matches!(
            &result,
            Err(PluginError::Provider(_) | PluginError::Transport(_))
        ),
        "a locked existing machine needs a provider or transport error"
    );
    failed(result);
    assert_eq!(
        dummy.methods(),
        ["GET"],
        "the image was uploaded to a locked machine"
    );
    assert_eq!(dummy.requests()[0].target, "/v1/servers/123");
    assert_eq!(
        dummy.remaining_count(),
        1,
        "the plugin waited for the lock to clear"
    );
}

/// The confirmed selection stays due for inspection. No poll follows cancellation.
#[tokio::test]
async fn cancelled_selection_returns_before_the_first_locked_poll() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tee_miner_provider_api::{DeployProgress, DeployStep};

    struct Cancel(AtomicBool, AtomicBool);
    impl DeployProgress for Cancel {
        fn record(&self, _: DeployStep, _: Option<&str>, _: Option<&str>) {}
        fn finish_requested(&self) -> bool {
            self.1.load(Ordering::Relaxed)
        }
        fn accepted(&self) {
            self.1.store(true, Ordering::Relaxed);
        }
        fn finished(&self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    let dummy = Dummy::start(vec![
        Reply::json(server(111)),
        Reply::json(changed(server(111), "/locked", json!(true))),
        Reply::json(changed(server(456), "/state/running", json!(false))),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let mut console = crate::Console::new(&net, &session).unwrap();
    let cancelled = Cancel(AtomicBool::new(false), AtomicBool::new(false));
    console.observer = Some(&cancelled);
    // Cancellation after the selection was issued, before the first inspection.
    assert!(select(&console).await.is_err());
    assert_eq!(dummy.methods(), ["GET", "POST"]);
    assert!(cancelled.1.load(Ordering::Relaxed));
    assert!(!cancelled.0.load(Ordering::Relaxed));
    assert_eq!(dummy.remaining_count(), 1);
}

#[tokio::test]
async fn refused_reinstall_prevents_upload_and_selection() {
    let dummy = Dummy::start(vec![
        Reply::json(existing(server(111))),
        Reply::json(existing(server(111))),
        Reply::status(423, json!({})),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let failure = Vpsbg
        .deploy_for_test(&net, &session, UKI, &json!({"server_id":123}))
        .await
        .err()
        .unwrap();
    assert!(matches!(failure.error, PluginError::Provider(423)));
    assert_eq!(dummy.methods(), ["GET", "GET", "POST"]);
    assert_eq!(dummy.requests()[2].target, "/v1/servers/123/reinstall");
}

/// Reopening a console session to inspect a delivered miner must only read the server.
#[tokio::test]
async fn inspection_after_delivery_and_module_restart_keeps_the_disk() {
    use tee_miner_provider_api::ConsolePlugin;
    for _ in 0..2 {
        let dummy = Dummy::start(vec![Reply::json(existing(server(456)))]).await;
        let (net, session) = dummy.activate().await;
        let machine = Vpsbg.inspect(&net, &session, SERVER_ID).await.unwrap();
        assert_eq!(machine.image_id.as_deref(), Some(IMAGE_ID));
        assert_eq!(dummy.methods(), ["GET"]);
    }
}
