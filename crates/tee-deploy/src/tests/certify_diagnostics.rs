//! Frozen offline diagnostic contract; synthetic evidence proves no hardware claim.
use super::*;
use crate::diagnostics::Diagnostics;
use tee_miner_verifier::{verify_attestation, VerificationContext, VerifyError};

pub(super) async fn collector() -> (String, Arc<Mutex<Vec<Value>>>, JoinHandle<()>) {
    use axum::{routing::post, Json, Router};
    let records = Arc::new(Mutex::new(Vec::new()));
    let received = records.clone();
    let app = Router::new().route(
        "/certify-diagnostics",
        post(move |Json(value): Json<Value>| {
            let received = received.clone();
            async move {
                received.lock().unwrap().push(value);
                Json(json!({"ok":true}))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (endpoint, records, task)
}

fn machine() -> Machine {
    Machine {
        machine_id: MACHINE_ID.into(),
        address: MACHINE_ADDRESS.into(),
        running: true,
        image_id: None,
        launch_sha256: None,
    }
}

#[tokio::test]
async fn diagnostics_off_flag_emits_nothing_and_default_has_no_sink() {
    let (endpoint, records, task) = collector().await;
    assert!(Diagnostics::manual(reqwest::Client::new(), endpoint, false).is_none());
    let harness = Harness::start(Scenario::WrongNonce).await;
    assert!(harness.deployment.diagnostics.read().unwrap().is_none());
    assert_eq!(
        harness
            .deployment
            .certify(
                "vpsbg",
                &crate::tests::support::unused_session(),
                machine(),
                8700,
                None
            )
            .await
            .unwrap_err()
            .code,
        "provider_error"
    );
    assert!(records.lock().unwrap().is_empty());
    assert!(harness._kds.requests.lock().unwrap().is_empty());
    task.abort();
}

#[tokio::test]
async fn diagnostics_exact_refusal_and_public_inputs_replay_same_verifier_error() {
    for scenario in [Scenario::WrongNonce, Scenario::Success] {
        let (endpoint, records, task) = collector().await;
        let harness = Harness::start(scenario).await;
        let mut input = inputs();
        if scenario == Scenario::Success {
            input.policy.provider = tee_miner_verifier::ProviderPolicy::B {
                tdx_ppid_sha256: vec![],
                snp_chip_ids: vec![],
            };
        }
        let module = Deployment::new_for_test(
            input,
            vec![Box::new(tee_deploy_vpsbg::Vpsbg)],
            harness.attestor.clone(),
            harness.transport.clone(),
            Origins::new,
            ready_options(harness.client.clone()),
        )
        .unwrap();
        *module.diagnostics.write().unwrap() =
            Diagnostics::manual(reqwest::Client::new(), endpoint, true);
        let expected = if scenario == Scenario::WrongNonce {
            VerifyError::InvalidBinding
        } else {
            VerifyError::ProviderRejected
        };
        assert_eq!(
            module
                .certify(
                    "vpsbg",
                    &crate::tests::support::unused_session(),
                    machine(),
                    8700,
                    None
                )
                .await
                .unwrap_err()
                .code,
            "provider_error"
        );
        let records = records.lock().unwrap();
        let record = records
            .iter()
            .find(|v| v["stage"] == "verify_initial")
            .unwrap();
        assert_eq!(record["result"], expected.to_string());
        let evidence = serde_json::from_value(record["evidence"].clone()).unwrap();
        let nonce = decode(record["nonce"].as_str().unwrap());
        let context = VerificationContext {
            now_seconds: record["now_seconds"].as_u64().unwrap(),
            expected_nonce: nonce,
        };
        assert_eq!(
            verify_attestation(&evidence, &module.collateral[0], &module.policy, &context)
                .unwrap_err(),
            expected
        );
        assert!(!hex::decode(record["peer_certificate"].as_str().unwrap())
            .unwrap()
            .is_empty());
        assert!(harness._kds.requests.lock().unwrap().is_empty());
        task.abort();
    }
}

#[tokio::test]
async fn diagnostics_unavailable_sink_preserves_certification_result() {
    let harness = Harness::start(Scenario::WrongNonce).await;
    *harness.deployment.diagnostics.write().unwrap() =
        Diagnostics::manual(reqwest::Client::new(), "http://127.0.0.1:1".into(), true);
    assert_eq!(
        harness
            .deployment
            .certify(
                "vpsbg",
                &crate::tests::support::unused_session(),
                machine(),
                8700,
                None
            )
            .await
            .unwrap_err()
            .code,
        "provider_error"
    );
    assert!(harness._kds.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn diagnostics_connected_json_and_body_limit_remain_hard_refusals() {
    // Technical section 22.1: a body above 64 KiB is refused unread; one of
    // exactly 64 KiB is read and fails only as JSON.
    for (length, expected) in [
        (None, "transport_json"),
        (Some(64 << 10), "transport_json"),
        (Some((64 << 10) + 1), "transport_body_limit"),
    ] {
        let (endpoint, records, task) = collector().await;
        let fixture = target_fixture();
        let peer =
            Peer::https_with_config(fixture.server_config(), &fixture.root_der, move |_| Reply {
                status: 200,
                headers: vec![],
                body: length.map_or_else(
                    || b"invalid json known-token".to_vec(),
                    |length| vec![b'x'; length],
                ),
            })
            .await;
        let mut transport = crate::HttpsMinerTransport::new(None, None).unwrap();
        let sink = Diagnostics::manual(reqwest::Client::new(), endpoint, true).unwrap();
        transport.diagnostics = Some(sink.clone());
        assert_eq!(
            transport
                .attest(peer.address, [0x5a; 32])
                .await
                .err()
                .unwrap(),
            crate::INVALID_CONNECTED_RESPONSE
        );
        sink.flush().await;
        let received = records.lock().unwrap();
        let record = received.iter().find(|v| v["stage"] == expected).unwrap();
        assert_eq!(record["status"], 200);
        assert_eq!(record["nonce"], "5a".repeat(32));
        assert!(record.get("body").is_none());
        assert!(!serde_json::to_string(&*received)
            .unwrap()
            .contains("known-token"));
        task.abort();
    }
}

#[tokio::test]
async fn diagnostics_terminal_replay_survives_more_than_256_transient_readiness_events() {
    let (endpoint, records, task) = collector().await;
    let sink = Diagnostics::manual(reqwest::Client::new(), endpoint, true).unwrap();
    // Drain each healthy receipt so this isolates the lifetime cap from queue pressure.
    for index in 0..300_u64 {
        sink.record(
            "transport_status",
            [0x5a; 32],
            || json!({"status":503,"body_length":index}),
        );
        sink.flush().await;
    }
    let fixture = target_fixture();
    let response = fixture.response([0x5a; 32], ManifestVersion::V2, ReportCase::WrongNonce);
    sink.record("verify_initial", [0x5a;32], || json!({"result":"invalid_binding",
        "now_seconds":TARGET_NOW,"evidence":response.evidence,"peer_certificate":hex::encode(response.peer_certificate)}));
    sink.flush().await;
    let received = records.lock().unwrap();
    let terminal = received
        .iter()
        .find(|v| v["stage"] == "verify_initial")
        .expect("readiness noise must not consume terminal replay capacity");
    assert_eq!(terminal["result"], "invalid_binding");
    let summary = received
        .iter()
        .rev()
        .find(|v| v["stage"] == "diagnostic_summary")
        .expect("receipt must report coalescing, drops and caps");
    assert_eq!(summary["transient_events"], 300);
    assert_eq!(summary["dropped_records"], 0);
    assert_eq!(summary["sink_failures"], 0);
    assert_eq!(summary["record_cap_bytes"], 4 << 20);
    assert_eq!(summary["queue_capacity"], 8);
    let evidence = serde_json::from_value(terminal["evidence"].clone()).unwrap();
    assert_eq!(
        verify_attestation(
            &evidence,
            &fixture.collateral(),
            &fixture.policy(Sha256::digest(IMAGE).into()),
            &VerificationContext {
                now_seconds: TARGET_NOW,
                expected_nonce: [0x5a; 32]
            }
        )
        .unwrap_err(),
        VerifyError::InvalidBinding
    );
    task.abort();
}

#[tokio::test]
async fn a_record_without_a_place_in_the_queue_is_not_made() {
    let (endpoint, _records, task) = collector().await;
    let sink = Diagnostics::manual(reqwest::Client::new(), endpoint, true).unwrap();
    let made = std::cell::Cell::new(0);
    // No await: the worker cannot drain the queue of 8.
    for _ in 0..10 {
        sink.record("release_rejected", [0x5a; 32], || {
            made.set(made.get() + 1);
            json!({})
        });
    }
    assert_eq!(made.get(), 8);
    task.abort();
}

#[tokio::test]
async fn diagnostics_reports_actual_queue_and_size_drops() {
    let (endpoint, records, task) = collector().await;
    let sink = Diagnostics::manual(reqwest::Client::new(), endpoint, true).unwrap();
    // No await: the current-thread worker cannot drain this deliberately full queue.
    for _ in 0..10 {
        sink.record("release_rejected", [0x5a; 32], || json!({}));
    }
    sink.record(
        "verify_initial",
        [0x5a; 32],
        || json!({"body":"x".repeat(4 << 20)}),
    );
    sink.flush().await;
    let received = records.lock().unwrap();
    assert_eq!(
        received
            .iter()
            .filter(|v| v["stage"] == "release_rejected")
            .count(),
        8
    );
    let summary = received.last().unwrap();
    assert_eq!(summary["stage"], "diagnostic_summary");
    assert_eq!(summary["dropped_records"], 3);
    assert_eq!(summary["sink_failures"], 0);
    task.abort();
}

#[tokio::test]
async fn diagnostics_summary_counts_failed_sink_rpc_after_processing() {
    use axum::{routing::post, Json, Router};
    let records = Arc::new(Mutex::new(Vec::new()));
    let received = records.clone();
    let app = Router::new().route(
        "/certify-diagnostics",
        post(move |Json(value): Json<Value>| {
            let received = received.clone();
            async move {
                let status = if value["stage"] == "diagnostic_summary" {
                    200
                } else {
                    500
                };
                received.lock().unwrap().push(value);
                (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    Json(json!({"ok":status == 200})),
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let sink = Diagnostics::manual(reqwest::Client::new(), endpoint, true).unwrap();
    sink.record("release_rejected", [0x5a; 32], || json!({}));
    sink.flush().await;
    let received = records.lock().unwrap();
    let summary = received.last().unwrap();
    assert_eq!(summary["stage"], "diagnostic_summary");
    assert_eq!(summary["sink_failures"], 1);
    task.abort();
}

/// Technical section 22.1: an answer that breaks off is a transport failure, which the next
/// readiness round repeats, and not the refusal of a connected machine.
#[tokio::test]
async fn an_answer_that_breaks_off_is_no_refusal() {
    let fixture = target_fixture();
    let peer = crate::tests::tls::TlsPeer::start(fixture.server_config(), |_| Reply {
        status: 200,
        headers: vec![("transfer-encoding".to_owned(), "chunked".to_owned())],
        body: b"40\r\n{\"evidence\":".to_vec(),
    })
    .await;
    let transport = crate::HttpsMinerTransport::new(None, None).unwrap();
    let attested = transport.attest(peer.address, [0x5a; 32]).await;
    assert_ne!(attested.err().unwrap(), crate::INVALID_CONNECTED_RESPONSE);
    assert_eq!(peer.requests.lock().unwrap().len(), 1);
}
