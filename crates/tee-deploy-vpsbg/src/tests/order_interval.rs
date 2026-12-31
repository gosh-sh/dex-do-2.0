//! The order of a machine (technical sections 22 and 22.7): inspected, with no bound of its own,
//! until the console reports it up; never reissued. A local HTTPS console.

use super::*;
use tee_miner_provider_api::DeployStep;

/// More inspections than any earlier order bound.
const PROCESSING: usize = 60;

#[tokio::test]
async fn an_order_is_inspected_until_it_is_up_and_never_reissued() {
    let active = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    let processing = changed(
        changed(active.clone(), "/status", json!("processing")),
        "/locked",
        json!(true),
    );
    let mut replies = vec![
        Reply::json(json!({"data":[{"id":9,"key":"vps-test"}]})),
        Reply::status(202, json!({"data":[{"id":123,"status":"processing"}]})),
    ];
    replies.extend((0..PROCESSING).map(|inspection| match inspection {
        1 => Reply::Disconnect,
        2 => Reply::status(429, json!({"error":"busy"})),
        3 => Reply::status(502, json!({"error":"unavailable"})),
        _ => Reply::json(processing.clone()),
    }));
    replies.push(Reply::json(active));
    replies.push(Reply::status(403, json!({})));
    let dummy = Dummy::start(replies).await;
    let (net, session) = dummy.activate().await;
    let wait = crate::Inspections::ZERO;
    let deployed = Vpsbg
        .deploy_on_schedule_for_test(&net, &session, UKI, &json!({}), wait)
        .await;
    // The refused upload ends the deployment: the order itself succeeded.
    assert_eq!(deployed.err().unwrap().step, DeployStep::Upload);
    let orders = dummy.requests().into_iter();
    let orders = orders.filter(|r| r.method == "POST" && r.target == "/v1/servers");
    assert_eq!(orders.count(), 1, "the order was reissued");
    assert_eq!(dummy.remaining_count(), 0);
}
