//! Measured Boot selection without a bound of its own (technical section 22 and
//! section 22.3 item 8) on the public deploy path of an ordered and of an
//! existing machine; a local HTTPS console.

use super::*;
use tee_miner_provider_api::{Machine, PluginError};

/// Inspections after the one selection POST, more than the earlier bound of 150.
const SELECTION_POLLS: usize = 160;

/// Server 123 with an eligible public address, the given image and lock.
fn record(image_id: u64, locked: bool) -> Value {
    let value = changed(server(image_id), "/locked", json!(locked));
    changed(value, "/ip_addresses/0/ip_address", json!("8.8.8.8"))
}

/// Console replies up to the selection POST: the order or the inspection of
/// the existing machine, then the upload, the selection precheck and the POST.
fn before_selection(plan: &Value) -> Vec<Reply> {
    let mut replies = if plan.get("server_id").is_some() {
        vec![
            Reply::json(record(111, false)),
            Reply::json(record(111, false)),
            Reply::json(json!({"id":123})),
            Reply::json(record(111, false)),
        ]
    } else {
        vec![
            Reply::json(json!({"data":[{"id":9,"key":"vps-test"}]})),
            Reply::status(202, json!({"data":[{"id":123,"status":"processing"}]})),
            Reply::json(record(111, false)),
        ]
    };
    replies.extend([
        Reply::status(201, json!({"id":456,"size":UKI.len(),"in_use":false})),
        Reply::json(record(111, false)),
        Reply::json(record(111, true)),
    ]);
    replies
}

/// Deploys with `plan` while the console reports the selected, running image
/// under the restart lock for `locked` inspections and unlocked afterwards.
async fn deploy_through_restart_lock(
    plan: Value,
    locked: usize,
) -> (Result<Machine, PluginError>, Dummy) {
    let mut replies = before_selection(&plan);
    replies.extend((0..locked).map(|_| Reply::json(record(456, true))));
    replies.push(Reply::json(record(456, false)));
    let dummy = Dummy::start(replies).await;
    let (net, session) = dummy.activate().await;
    let result = Vpsbg
        .deploy_on_schedule_for_test(&net, &session, UKI, &plan, crate::Inspections::ZERO)
        .await
        .map_err(|failure| failure.error);
    assert_eq!(
        dummy
            .requests()
            .iter()
            .filter(|request| request.method == "POST"
                && request.target == "/v1/servers/123/measured-boot")
            .count(),
        1,
        "the selection was not sent exactly once"
    );
    (result, dummy)
}

async fn completes_when_the_lock_clears_on_the_last_inspection(plan: Value) {
    let (result, dummy) = deploy_through_restart_lock(plan, SELECTION_POLLS - 1).await;
    let machine = result.unwrap();
    assert_eq!(machine.machine_id, SERVER_ID);
    assert_eq!(machine.address, "8.8.8.8");
    assert!(machine.running);
    assert_eq!(dummy.remaining_count(), 0);
}

#[tokio::test]
async fn ordered_machine_selection_completes_when_a_lock_outlasting_150_inspections_clears() {
    completes_when_the_lock_clears_on_the_last_inspection(json!({})).await;
}

#[tokio::test]
async fn existing_machine_selection_completes_when_a_lock_outlasting_150_inspections_clears() {
    completes_when_the_lock_clears_on_the_last_inspection(json!({"server_id":123})).await;
}
