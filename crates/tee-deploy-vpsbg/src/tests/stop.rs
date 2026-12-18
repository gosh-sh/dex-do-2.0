//! Shutdown acceptance for technical specification sections 22.2 and 22.3.

use super::harness::*;
use crate::{Console, Vpsbg};
use serde_json::{json, Value};
use std::time::Duration;
use tee_miner_provider_api::{ConsolePlugin, KeyOrigin, Origins, Session};

/// Real-time guard against a hung scenario only: the scenarios assert their
/// timing on the paused virtual clock, so a slow or loaded host must not trip
/// it.
const HANG_GUARD: Duration = Duration::from_secs(120);

fn state(running: bool) -> Value {
    json!({"id":123,"state":{"running":running}})
}

fn assert_exact_stop_wire(dummy: &Dummy) {
    for request in dummy.requests() {
        match request.method.as_str() {
            "GET" => assert_eq!(request.target, "/v1/servers/123"),
            "POST" => {
                assert_eq!(request.target, "/v1/servers/123/stop");
                assert!(request.body.is_empty());
            }
            _ => panic!("shutdown used an unauthorized method or destructive fallback"),
        }
    }
}

// The public stop's waits are asserted on the virtual clock below.
#[tokio::test]
async fn stop_confirms_exact_machine_after_one_post() {
    let dummy = Dummy::start(vec![
        Reply::json(state(true)),
        Reply::json(state(true)),
        Reply::json(state(false)),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    Console::new(&net, &session)
        .unwrap()
        .stop(SERVER_ID, crate::Inspections::NOW)
        .await
        .unwrap();
    assert_eq!(dummy.methods(), ["GET", "POST", "GET"]);
    assert_exact_stop_wire(&dummy);
}

#[tokio::test]
async fn stop_waits_for_a_false_get_and_never_uses_post_as_confirmation() {
    let dummy = Dummy::start(vec![
        Reply::json(state(true)),
        Reply::json(state(false)),
        Reply::json(state(true)),
        Reply::json(state(false)),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    Console::new(&net, &session)
        .unwrap()
        .stop(SERVER_ID, crate::Inspections::NOW)
        .await
        .unwrap();
    assert_eq!(dummy.methods(), ["GET", "POST", "GET", "GET"]);
    assert_exact_stop_wire(&dummy);
}

#[tokio::test]
async fn stop_already_confirmed_false_issues_no_post() {
    let dummy = Dummy::start(vec![Reply::json(state(false))]).await;
    let (net, session) = dummy.activate().await;
    Vpsbg.stop(&net, &session, SERVER_ID).await.unwrap();
    assert_eq!(dummy.methods(), ["GET"]);
    assert_exact_stop_wire(&dummy);
}

#[tokio::test]
async fn stop_invalid_identifiers_and_missing_session_fail_before_egress() {
    let dummy = Dummy::start(vec![]).await;
    let (net, session) = dummy.activate().await;
    for id in ["", "0", "-1", "../123", "123/stop", "123?target=124"] {
        failed(Vpsbg.stop(&net, &session, id).await);
    }
    let missing = Session {
        key_origin: KeyOrigin::Operator,
        key_id: None,
        state: Box::new(()),
    };
    failed(Vpsbg.stop(&net, &missing, SERVER_ID).await);
    assert_eq!(dummy.connection_count(), 0);
}

#[tokio::test]
async fn stop_cannot_send_through_an_unregistered_origin() {
    let dummy = Dummy::start(vec![]).await;
    let (_, session) = dummy.activate().await;
    let mut denied = profile();
    denied.origins.clear();
    let net = Origins::new(&denied, [7; 32]).unwrap();
    failed(Vpsbg.stop(&net, &session, SERVER_ID).await);
    assert_eq!(dummy.connection_count(), 0);
}

#[tokio::test]
async fn stop_preinspection_rejects_wrong_identity_and_malformed_running_state() {
    for value in [
        json!({"id":124,"state":{"running":true}}),
        json!({"id":true,"state":{"running":true}}),
        json!({"id":"123","state":{"running":true}}),
        json!({"id":123.0,"state":{"running":true}}),
        json!({"id":123}),
        json!({"id":123,"state":null}),
        json!({"id":123,"state":[]}),
        json!({"id":123,"state":{"running":null}}),
        json!({"id":123,"state":{"running":0}}),
        json!({"id":123,"state":{"running":"false"}}),
    ] {
        let dummy = Dummy::start(vec![Reply::json(value)]).await;
        let (net, session) = dummy.activate().await;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .stop(SERVER_ID, crate::Inspections::NOW)
                .await,
        );
        assert_eq!(dummy.methods(), ["GET"]);
        assert_exact_stop_wire(&dummy);
    }
}

#[tokio::test]
async fn stop_failed_or_ambiguous_post_is_never_replayed_or_replaced() {
    let mut failures = mutation_failures("https://attacker.invalid/force-off");
    failures.extend([
        Reply::status(201, state(false)),
        Reply::raw(204, b""),
        Reply::json(json!({"id":124})),
        Reply::json(json!({"id":true})),
        Reply::json(json!({})),
    ]);
    for reply in failures {
        let dummy = Dummy::start(vec![Reply::json(state(true)), reply]).await;
        let (net, session) = dummy.activate().await;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .stop(SERVER_ID, crate::Inspections::NOW)
                .await,
        );
        assert_eq!(dummy.methods(), ["GET", "POST"]);
        assert_exact_stop_wire(&dummy);
    }
}

#[tokio::test]
async fn stop_failed_poll_or_changed_identity_cannot_confirm_shutdown() {
    // An unanswered poll is repeated instead (technical section 22.2).
    let mut failures: Vec<Reply> = mutation_failures("/v1/servers/123")
        .into_iter()
        .filter(|reply| !matches!(reply, Reply::Disconnect))
        .collect();
    failures.extend([
        Reply::json(json!({"id":124,"state":{"running":false}})),
        Reply::json(json!({"id":123,"state":{"running":0}})),
        Reply::json(json!({"id":123,"state":{"running":"false"}})),
        Reply::json(json!({"id":123,"state":null})),
    ]);
    for reply in failures {
        let dummy = Dummy::start(vec![
            Reply::json(state(true)),
            Reply::json(state(true)),
            reply,
        ])
        .await;
        let (net, session) = dummy.activate().await;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .stop(SERVER_ID, crate::Inspections::NOW)
                .await,
        );
        assert_eq!(dummy.methods(), ["GET", "POST", "GET"]);
        assert_exact_stop_wire(&dummy);
    }
}

#[tokio::test]
async fn stop_poll_intervals_separate_inspections_without_repeating_mutation() {
    let dummy = Dummy::start(vec![
        Reply::json(state(true)),
        Reply::json(state(true)),
        Reply::json(state(true)),
        Reply::json(state(false)),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let started = tokio::time::Instant::now();
    Console::new(&net, &session)
        .unwrap()
        .stop(
            SERVER_ID,
            crate::Inspections {
                first: Duration::from_millis(20),
                every: Duration::from_millis(20),
            },
        )
        .await
        .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(20));
    assert_eq!(dummy.methods(), ["GET", "POST", "GET", "GET"]);
    assert_exact_stop_wire(&dummy);
}

struct KeepVirtualClockStill(tokio::task::JoinHandle<()>);

impl KeepVirtualClockStill {
    fn start() -> Self {
        Self(tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        }))
    }
}

impl Drop for KeepVirtualClockStill {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn settle_https_io() {
    // The virtual clock remains fixed while the OS delivers local TLS bytes.
    // This avoids advancing reqwest timeouts before its completed response is
    // consumed. The blocking pool yields the runtime rather than sleeping it.
    for _ in 0..3 {
        tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(1)))
            .await
            .unwrap();
        tokio::task::yield_now().await;
    }
}

async fn with_controlled_stop_clock(scenario: impl std::future::Future<Output = ()>) {
    // Callers start paused at runtime construction, on Tokio's timer tick.
    // Pausing a running clock can retain a fractional-millisecond offset.
    let clock = KeepVirtualClockStill::start();
    let (cancel_watchdog, watchdog_cancelled) = std::sync::mpsc::channel::<()>();
    let watchdog = tokio::task::spawn_blocking(move || watchdog_cancelled.recv_timeout(HANG_GUARD));
    tokio::select! {
        () = scenario => { let _ = cancel_watchdog.send(()); }
        _ = watchdog => panic!("controlled stop clock exceeded its real-time test bound"),
    }
    drop(clock);
}

/// Inspections after the stop request, more than any earlier stop bound.
const STOP_INSPECTIONS: usize = 60;

/// Technical section 22.2: the stop inspects 90 s after the stop request and
/// then every five minutes until the machine is stopped, with no bound of its
/// own; an inspection that gets no answer is repeated at the next one, and the
/// stop is sent once.
#[tokio::test(start_paused = true)]
async fn stop_inspects_after_90_seconds_then_every_five_minutes_until_stopped() {
    with_controlled_stop_clock(async {
        let mut replies = vec![Reply::json(state(true)), Reply::json(state(true))];
        replies.extend((1..STOP_INSPECTIONS).map(|poll| {
            if poll == 2 {
                Reply::Disconnect
            } else {
                Reply::json(state(true))
            }
        }));
        replies.push(Reply::json(state(false)));
        let dummy = Dummy::start(replies).await;
        let (net, session) = dummy.activate().await;
        let started = tokio::time::Instant::now();
        let mut stopped = tokio::spawn(async move {
            Console::new(&net, &session)
                .unwrap()
                .stop(SERVER_ID, crate::Inspections::CANON)
                .await
        });
        dummy.wait_for_requests(2).await;
        settle_https_io().await;
        for poll in 1..=STOP_INSPECTIONS {
            let wait = if poll == 1 { 90_000 } else { 300_000 };
            tokio::time::advance(Duration::from_millis(wait - 1)).await;
            settle_https_io().await;
            assert_eq!(dummy.request_count(), poll + 1, "stop inspected early");
            tokio::time::advance(Duration::from_millis(1)).await;
            tokio::select! {
                biased;
                () = dummy.wait_for_requests(poll + 2) => {}
                _ = &mut stopped => panic!("the stop ended after {} inspections", poll - 1),
            }
            settle_https_io().await;
        }
        stopped.await.unwrap().unwrap();
        assert_eq!(
            started.elapsed(),
            Duration::from_secs(90 + 300 * (STOP_INSPECTIONS as u64 - 1))
        );
        assert_eq!(dummy.remaining_count(), 0);
        assert_exact_stop_wire(&dummy);
    })
    .await;
}

/// Every console wait follows the canon schedule unless the deployment
/// module's tests shorten it (feature `test-fast-inspection`).
#[cfg(not(feature = "test-fast-inspection"))]
#[test]
fn default_inspection_schedule_is_the_canon() {
    assert_eq!(crate::INSPECTIONS, crate::Inspections::CANON);
}

#[path = "select_bound.rs"]
mod select_bound;

#[path = "order_interval.rs"]
mod order_interval;
