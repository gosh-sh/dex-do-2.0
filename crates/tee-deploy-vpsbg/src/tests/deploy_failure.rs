//! What a failed `deploy` reports to the module: the step it reached and the
//! console IDs it obtained (technical section 22.6); local HTTPS only.

use super::harness::*;
use crate::Vpsbg;
use serde_json::{json, Value};
use tee_miner_provider_api::{ConsolePlugin, DeployFailure, DeployStep};

/// Server 123 with the given image and an eligible public address.
fn public(image_id: u64) -> Value {
    changed(
        server(image_id),
        "/ip_addresses/0/ip_address",
        json!("8.8.8.8"),
    )
}

/// The plan listing and the accepted order of server 123 from the default plan.
fn order() -> Vec<Reply> {
    vec![
        Reply::json(json!({"data":[{"id":9,"key":"vps-test"}]})),
        Reply::status(202, json!({"data":[{"id":123,"status":"processing"}]})),
    ]
}

fn upload(size: usize) -> Reply {
    Reply::status(201, json!({"id":456,"size":size,"in_use":false}))
}

fn unavailable() -> Reply {
    Reply::status(503, json!({"error":"unavailable"}))
}

/// Deploys `image` with `plan` against `replies`; returns the failure and the
/// console calls it sent.
async fn deploy_failing(
    plan: Value,
    image: &[u8],
    replies: Vec<Reply>,
) -> (DeployFailure, Vec<(String, String)>) {
    let dummy = Dummy::start(replies).await;
    let (net, session) = dummy.activate().await;
    let Err(failure) = Vpsbg.deploy_for_test(&net, &session, image, &plan).await else {
        panic!("the deployment unexpectedly succeeded");
    };
    let calls = dummy
        .requests()
        .into_iter()
        .map(|request| (request.method, request.target))
        .collect();
    (failure, calls)
}

fn assert_reported(
    failure: &DeployFailure,
    step: DeployStep,
    machine_id: Option<&str>,
    image_id: Option<&str>,
) {
    assert_eq!(
        (
            failure.step,
            failure.machine_id.as_deref(),
            failure.image_id.as_deref()
        ),
        (step, machine_id, image_id),
        "{}",
        failure.error
    );
}

#[tokio::test]
async fn refusals_before_the_first_mutation_report_the_request_step_without_ids() {
    for (plan, image, replies) in [
        (json!({}), &b""[..], vec![]),
        (json!({"server_id":0}), UKI, vec![]),
        (
            json!({"server_id":123}),
            UKI,
            vec![Reply::status(404, json!({"error":"no such server"}))],
        ),
        (
            json!({"server_id":123}),
            UKI,
            vec![Reply::json(changed(public(111), "/locked", json!(true)))],
        ),
        // No eligible public address.
        (
            json!({"server_id":123}),
            UKI,
            vec![Reply::json(server(111))],
        ),
        (
            json!({}),
            UKI,
            vec![Reply::json(json!({"data":[{"id":9,"key":"other-plan"}]}))],
        ),
        (json!({}), UKI, vec![unavailable()]),
    ] {
        let (failure, calls) = deploy_failing(plan, image, replies).await;
        assert_reported(&failure, DeployStep::Request, None, None);
        assert!(
            calls.iter().all(|(method, _)| method == "GET"),
            "a refusal followed a mutation: {calls:?}"
        );
    }
}

#[tokio::test]
async fn an_order_names_the_ordered_machine_once_its_receipt_did() {
    let (failure, calls) = deploy_failing(
        json!({}),
        UKI,
        vec![
            Reply::json(json!({"data":[{"id":9,"key":"vps-test"}]})),
            unavailable(),
        ],
    )
    .await;
    assert_reported(&failure, DeployStep::Order, None, None);
    assert_eq!(calls.last().unwrap().1, "/v1/servers");
    let mut replies = order();
    replies.push(Reply::json(changed(
        public(111),
        "/status",
        json!("failed"),
    )));
    let (failure, calls) = deploy_failing(json!({}), UKI, replies).await;
    assert_reported(&failure, DeployStep::Order, Some(SERVER_ID), None);
    assert_eq!(calls.len(), 3);
    // T §22.6: the step lasts until the machine is provisioned "with SEV-SNP and an eligible public IP".
    for provisioned in [
        changed(public(111), "/state/amd_sev_level", json!(2)),
        server(111),
    ] {
        let mut replies = order();
        replies.push(Reply::json(provisioned));
        let (failure, calls) = deploy_failing(json!({}), UKI, replies).await;
        assert_reported(&failure, DeployStep::Order, Some(SERVER_ID), None);
        assert_eq!(calls.len(), 3, "nothing is uploaded");
    }
}

#[tokio::test]
async fn an_upload_names_the_machine_and_the_image_once_its_receipt_did() {
    let existing = json!({"server_id":123});
    let (failure, _) = deploy_failing(
        existing.clone(),
        UKI,
        vec![
            Reply::json(public(111)),
            Reply::json(public(111)),
            Reply::json(json!({"id":123})),
            Reply::json(public(111)),
            unavailable(),
        ],
    )
    .await;
    assert_reported(&failure, DeployStep::Upload, Some(SERVER_ID), None);
    let (failure, _) = deploy_failing(
        existing,
        UKI,
        vec![
            Reply::json(public(111)),
            Reply::json(public(111)),
            Reply::json(json!({"id":123})),
            Reply::json(public(111)),
            upload(UKI.len() + 1),
        ],
    )
    .await;
    assert_reported(
        &failure,
        DeployStep::Upload,
        Some(SERVER_ID),
        Some(IMAGE_ID),
    );
    let mut replies = order();
    replies.extend([Reply::json(public(111)), upload(UKI.len() + 1)]);
    let (failure, calls) = deploy_failing(json!({}), UKI, replies).await;
    assert_reported(
        &failure,
        DeployStep::Upload,
        Some(SERVER_ID),
        Some(IMAGE_ID),
    );
    assert_eq!(calls.last().unwrap().1, "/v1/measured-boot-images");
}

#[tokio::test]
async fn a_start_names_the_machine_and_the_uploaded_image() {
    let (failure, calls) = deploy_failing(
        json!({"server_id":123}),
        UKI,
        vec![
            Reply::json(public(111)),
            Reply::json(public(111)),
            Reply::json(json!({"id":123})),
            Reply::json(public(111)),
            upload(UKI.len()),
            Reply::json(public(111)),
            unavailable(),
        ],
    )
    .await;
    assert_reported(&failure, DeployStep::Start, Some(SERVER_ID), Some(IMAGE_ID));
    assert_eq!(calls.last().unwrap().1, "/v1/servers/123/measured-boot");
    // T §22.6: the step lasts until the console reports the machine "unlocked, running and booted from
    // that image".
    for (waiting, looks) in [
        (changed(public(456), "/locked", json!(true)), 2),
        // Unlocked and off: the guest switched it off (T §22.7), the first look ends the attempt.
        (changed(public(456), "/state/running", json!(false)), 1),
        (public(111), 2),
    ] {
        let (failure, calls) = deploy_failing(
            json!({"server_id":123}),
            UKI,
            vec![
                Reply::json(public(111)),
                Reply::json(public(111)),
                Reply::json(json!({"id":123})),
                Reply::json(public(111)),
                upload(UKI.len()),
                Reply::json(public(111)),
                Reply::json(public(111)),
                Reply::json(waiting),
                Reply::status(404, json!({"error":"no such server"})),
            ],
        )
        .await;
        assert_reported(&failure, DeployStep::Start, Some(SERVER_ID), Some(IMAGE_ID));
        assert_eq!(calls.len(), 7 + looks);
    }
}

#[tokio::test]
async fn a_started_and_an_inspected_machine_name_the_image_the_console_reports_booted() {
    let dummy = Dummy::start(vec![
        Reply::json(public(111)),
        Reply::json(public(111)),
        Reply::json(json!({"id":123})),
        Reply::json(public(111)),
        upload(UKI.len()),
        Reply::json(public(111)),
        Reply::json(changed(public(111), "/locked", json!(true))),
        Reply::json(public(456)),
        Reply::json(public(457)),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let machine = Vpsbg
        .deploy_for_test(&net, &session, UKI, &json!({"server_id":123}))
        .await
        .unwrap();
    assert_eq!(machine.image_id.as_deref(), Some(IMAGE_ID));
    let machine = Vpsbg.inspect(&net, &session, SERVER_ID).await.unwrap();
    assert_eq!(machine.image_id.as_deref(), Some("457"));
    assert_eq!(dummy.remaining_count(), 0);
}

#[tokio::test]
async fn an_inspected_machine_without_a_console_named_boot_image_names_none() {
    let mut no_kernel = public(456);
    no_kernel["state"]["measured_boot"] = json!({"kernel_image":null});
    let mut no_measured_boot = public(456);
    no_measured_boot["state"]
        .as_object_mut()
        .unwrap()
        .remove("measured_boot");
    let dummy = Dummy::start(vec![Reply::json(no_kernel), Reply::json(no_measured_boot)]).await;
    let (net, session) = dummy.activate().await;
    for _ in 0..2 {
        let machine = Vpsbg.inspect(&net, &session, SERVER_ID).await.unwrap();
        assert_eq!(machine.image_id, None);
        assert_eq!(machine.address, "8.8.8.8");
    }
    assert_eq!(dummy.remaining_count(), 0);
}

#[tokio::test]
async fn an_inspected_machine_with_an_invalid_boot_image_id_is_an_invalid_response() {
    let dummy = Dummy::start(vec![Reply::json(public(0))]).await;
    let (net, session) = dummy.activate().await;
    assert!(failed(Vpsbg.inspect(&net, &session, SERVER_ID).await).contains("boot image"));
    assert_eq!(dummy.remaining_count(), 0);
}
