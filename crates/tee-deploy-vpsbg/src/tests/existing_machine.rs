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
async fn existing_machine_plan_inspects_uploads_and_selects_without_ordering() {
    let dummy = Dummy::start(vec![
        Reply::json(existing(server(111))),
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
            ("POST", "/v1/measured-boot-images"),
            ("GET", "/v1/servers/123"),
            ("POST", "/v1/servers/123/measured-boot"),
            ("GET", "/v1/servers/123"),
        ],
        "the existing machine was not inspected, or a plan was listed or ordered"
    );
    assert_image_multipart(&requests[1], None);
    assert_eq!(
        serde_json::from_slice::<Value>(&requests[3].body).unwrap(),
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
