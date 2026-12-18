//! The order of a machine (technical section 22): inspected 90 s after it and
//! then every five minutes, with no bound of its own, until the console reports
//! it up; never reissued.
//! Local HTTPS on the controlled virtual clock of the shutdown tests, which
//! declare this module.

use super::*;
use tee_miner_provider_api::DeployStep;

/// More inspections than any earlier order bound.
const PROCESSING: usize = 60;

#[tokio::test(start_paused = true)]
async fn order_is_inspected_after_90_seconds_then_every_five_minutes_until_up() {
    with_controlled_stop_clock(async move {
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
        let prefix = replies.len();
        replies.extend((0..PROCESSING).map(|_| Reply::json(processing.clone())));
        replies.push(Reply::json(active));
        let dummy = Dummy::start(replies).await;
        let (net, session) = dummy.activate().await;
        let started = tokio::time::Instant::now();
        let mut deployed = tokio::spawn(async move {
            Vpsbg
                .deploy_on_schedule_for_test(
                    &net,
                    &session,
                    UKI,
                    &json!({}),
                    crate::Inspections::CANON,
                )
                .await
        });
        dummy.wait_for_requests(prefix).await;
        settle_https_io().await;
        for inspection in 1..=PROCESSING + 1 {
            let wait = if inspection == 1 { 90_000 } else { 300_000 };
            tokio::time::advance(Duration::from_millis(wait - 1)).await;
            settle_https_io().await;
            assert_eq!(
                dummy.request_count(),
                prefix + inspection - 1,
                "the order was inspected early"
            );
            tokio::time::advance(Duration::from_millis(1)).await;
            tokio::select! {
                biased;
                () = dummy.wait_for_requests(prefix + inspection) => {}
                _ = &mut deployed => panic!("the order ended after {} inspections", inspection - 1),
            }
            settle_https_io().await;
        }
        assert_eq!(
            started.elapsed(),
            Duration::from_secs(90 + 300 * PROCESSING as u64)
        );
        // The console has nothing more to answer, so the upload after the
        // completed order fails: the order step itself succeeded.
        let Err(failure) = deployed.await.unwrap() else {
            panic!("the deploy succeeded without an upload answer");
        };
        assert_eq!(failure.step, DeployStep::Upload);
        assert_eq!(
            dummy
                .requests()
                .iter()
                .filter(|request| request.method == "POST" && request.target == "/v1/servers")
                .count(),
            1,
            "the order was reissued"
        );
    })
    .await;
}
