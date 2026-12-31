//! Shutdown acceptance for technical specification sections 22.2 and 22.3.

use super::harness::*;
use crate::{Console, Vpsbg};
use serde_json::{json, Value};
#[cfg(not(feature = "test-fast-inspection"))]
use std::time::Duration;
use tee_miner_provider_api::{ConsolePlugin, KeyOrigin, Origins, Session};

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
        .stop(SERVER_ID, crate::Inspections::ZERO)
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
        .stop(SERVER_ID, crate::Inspections::ZERO)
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
                .stop(SERVER_ID, crate::Inspections::ZERO)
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
                .stop(SERVER_ID, crate::Inspections::ZERO)
                .await,
        );
        assert_eq!(dummy.methods(), ["GET", "POST"]);
        assert_exact_stop_wire(&dummy);
    }
}

#[tokio::test]
async fn stop_failed_poll_or_changed_identity_cannot_confirm_shutdown() {
    // A poll without a usable answer is repeated instead (technical section 22.2).
    let mut failures = vec![
        Reply::status(403, json!({"error":TOKEN})),
        Reply::status(404, json!({"error":TOKEN})),
        Reply::redirect(307, "/v1/servers/123"),
    ];
    failures.extend([
        Reply::status(403, json!({"error":TOKEN})),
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
                .stop(SERVER_ID, crate::Inspections::ZERO)
                .await,
        );
        assert_eq!(dummy.methods(), ["GET", "POST", "GET"]);
        assert_exact_stop_wire(&dummy);
    }
}

/// T §22.2: an id that is no number reaches no console; one that the account has not is an error.
#[tokio::test]
async fn stop_of_an_id_that_is_no_number_or_not_in_the_account_is_an_error() {
    let dummy = Dummy::start(vec![Reply::status(404, json!({"message":"Not Found"}))]).await;
    let (net, session) = dummy.activate().await;
    failed(Vpsbg.stop(&net, &session, "abc").await);
    assert_eq!(dummy.connection_count(), 0);
    failed(Vpsbg.stop(&net, &session, SERVER_ID).await);
    assert_eq!(dummy.methods(), ["GET"]);
}

struct Watching;

impl tee_miner_provider_api::DeployProgress for Watching {
    fn record(&self, _: tee_miner_provider_api::DeployStep, _: Option<&str>, _: Option<&str>) {}
}

/// Technical section 22.7: an accepted stop is followed until the machine is off, however many
/// inspections that takes and whatever they miss, and it is sent once.
#[tokio::test]
async fn an_accepted_stop_is_followed_until_the_machine_is_off() {
    let mut replies = vec![Reply::json(state(true)), Reply::json(state(true))];
    replies.extend((1..60).map(|poll| match poll {
        2 => Reply::Disconnect,
        3 => Reply::status(429, json!({"error":"busy"})),
        4 => Reply::status(502, json!({"error":"unavailable"})),
        _ => Reply::json(state(true)),
    }));
    replies.push(Reply::json(state(false)));
    let dummy = Dummy::start(replies).await;
    let (net, session) = dummy.activate().await;
    let mut console = Console::new(&net, &session).unwrap();
    console.observer = Some(&Watching);
    let stopped = console.stop(SERVER_ID, crate::Inspections::ZERO).await;
    stopped.unwrap();
    assert_eq!(dummy.remaining_count(), 0);
    assert_exact_stop_wire(&dummy);
    assert_eq!(dummy.methods().iter().filter(|m| *m == "POST").count(), 1);
}

/// The pause between two questions unless a test shortens it (feature `test-fast-inspection`).
#[cfg(not(feature = "test-fast-inspection"))]
#[tokio::test]
async fn the_console_is_asked_after_a_growing_pause() {
    assert_eq!(crate::INSPECTIONS, Duration::from_secs(1));
    let step = crate::INSPECTIONS;
    let (net, session) = Dummy::start(vec![]).await.activate().await;
    let console = Console::new(&net, &session).unwrap();
    tokio::time::pause();
    console.spacing().retry_after = step * 6;
    for (index, expected) in [6, 2, 3].into_iter().enumerate() {
        let start = tokio::time::Instant::now();
        console.delay(step).await;
        assert!(start.elapsed() >= step * expected);
        assert_eq!(console.spacing().elapsed, step * (index as u32 + 1));
        assert_eq!(console.spacing().retry_after, Duration::ZERO);
    }
}

#[path = "select_bound.rs"]
mod select_bound;

#[path = "order_interval.rs"]
mod order_interval;
