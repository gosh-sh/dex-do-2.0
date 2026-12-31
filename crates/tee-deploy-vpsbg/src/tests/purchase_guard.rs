use super::harness::*;
use crate::{Console, GuardedVpsbg};
use http::Method;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tee_miner_provider_api::{ConsolePlugin, DeployProgress, DeployStep, PluginError};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use zeroize::Zeroizing;

async fn guard(replies: Vec<Value>) -> (String, Arc<Mutex<Vec<Value>>>) {
    guard_raw(replies.into_iter().map(|reply| reply.to_string()).collect()).await
}

async fn guard_raw(replies: Vec<String>) -> (String, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let captured = seen.clone();
    tokio::spawn(async move {
        for reply in replies {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let end = loop {
                let mut chunk = [0; 1024];
                let n = socket.read(&mut chunk).await.unwrap();
                assert_ne!(n, 0);
                bytes.extend_from_slice(&chunk[..n]);
                if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                    break end + 4;
                }
            };
            let headers = String::from_utf8_lossy(&bytes[..end]);
            assert!(headers.starts_with("POST /purchase-guard HTTP/1.1"));
            assert!(!headers.to_lowercase().contains("authorization:"));
            let len: usize = headers
                .lines()
                .find_map(|line| {
                    line.to_lowercase()
                        .strip_prefix("content-length:")
                        .map(|s| s.trim().parse().unwrap())
                })
                .unwrap();
            while bytes.len() < end + len {
                let mut chunk = [0; 1024];
                let n = socket.read(&mut chunk).await.unwrap();
                assert_ne!(n, 0);
                bytes.extend_from_slice(&chunk[..n]);
            }
            captured
                .lock()
                .unwrap()
                .push(serde_json::from_slice(&bytes[end..end + len]).unwrap());
            let body = reply;
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        }
    });
    (endpoint, seen)
}

#[tokio::test]
async fn purchase_guard_refusal_and_malformed_ack_prevent_provider_dispatch() {
    for reply in [json!({"ok":false}), json!({}), json!({"ok":"true"})] {
        let dummy = Dummy::start(vec![]).await;
        let net = dummy.origins();
        let (endpoint, seen) = guard(vec![reply]).await;
        let plugin = GuardedVpsbg::new(reqwest::Client::new(), endpoint);
        let session = plugin
            .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
            .await
            .unwrap()
            .0;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .request(
                    Method::POST,
                    "/v1/servers".into(),
                    serde_json::to_vec(&plan()).unwrap(),
                    Some("application/json"),
                    &[201],
                )
                .await,
        );
        assert_eq!(dummy.request_count(), 0);
        assert_eq!(seen.lock().unwrap()[0]["body"], plan());
    }
}

#[tokio::test]
async fn purchase_guard_saves_create_id_before_poll_and_refuses_second_create() {
    let dummy = Dummy::start(vec![Reply::status(201, json!({"data":[{"id":123}]}))]).await;
    let net = dummy.origins();
    let (endpoint, seen) = guard(vec![
        json!({"ok":true}),
        json!({"ok":false}),
        json!({"ok":false}),
    ])
    .await;
    let plugin = GuardedVpsbg::new(reqwest::Client::new(), endpoint);
    let session = plugin
        .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
        .await
        .unwrap()
        .0;
    let console = Console::new(&net, &session).unwrap();
    for _ in 0..2 {
        failed(
            console
                .request(
                    Method::POST,
                    "/v1/servers".into(),
                    serde_json::to_vec(&plan()).unwrap(),
                    Some("application/json"),
                    &[201],
                )
                .await,
        );
    }
    assert_eq!(dummy.methods(), ["POST"]);
    let seen = seen.lock().unwrap();
    assert_eq!(
        seen[1],
        json!({"phase":"after","method":"POST","path":"/v1/servers","status":201,"id":123,"response_body":"{\"data\":[{\"id\":123}]}"})
    );
    assert_eq!(seen[2]["phase"], "before");
}

#[tokio::test]
async fn purchase_guard_unavailable_prevents_dispatch() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let dummy = Dummy::start(vec![]).await;
    let net = dummy.origins();
    let plugin = GuardedVpsbg::new(reqwest::Client::new(), endpoint);
    let session = plugin
        .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
        .await
        .unwrap()
        .0;
    failed(
        Console::new(&net, &session)
            .unwrap()
            .request(
                Method::DELETE,
                "/v1/servers/123".into(),
                Vec::new(),
                None,
                &[204],
            )
            .await,
    );
    assert_eq!(dummy.request_count(), 0);
}

#[tokio::test]
async fn purchase_guard_reports_failed_mutation_outcomes() {
    for (reply, status) in [
        (Reply::Disconnect, Value::Null),
        (Reply::raw(201, b"{"), json!(201)),
        (
            Reply::status(503, json!({"error":"unavailable"})),
            json!(503),
        ),
    ] {
        let dummy = Dummy::start(vec![reply]).await;
        let net = dummy.origins();
        let (endpoint, seen) = guard(vec![json!({"ok":true}), json!({"ok":true})]).await;
        let plugin = GuardedVpsbg::new(reqwest::Client::new(), endpoint);
        let session = plugin
            .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
            .await
            .unwrap()
            .0;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .request(
                    Method::POST,
                    "/v1/servers".into(),
                    serde_json::to_vec(&plan()).unwrap(),
                    Some("application/json"),
                    &[201],
                )
                .await,
        );
        let seen = seen.lock().unwrap();
        assert_eq!(seen[1]["status"], status);
        assert!(seen[1]["id"].is_null());
        assert!(seen[1].get("response_body").is_some());
        assert_eq!(dummy.request_count(), 1);
    }
}

#[tokio::test]
async fn purchase_guard_upload_records_id_without_sending_image_bytes() {
    let dummy = Dummy::start(vec![Reply::status(201, json!({"id":456,"size":0}))]).await;
    let net = dummy.origins();
    let (endpoint, seen) = guard(vec![json!({"ok":true}), json!({"ok":false})]).await;
    let plugin = GuardedVpsbg::new(reqwest::Client::new(), endpoint);
    let session = plugin
        .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
        .await
        .unwrap()
        .0;
    failed(
        Console::new(&net, &session)
            .unwrap()
            .upload_bytes(UKI, BASENAME, &digest())
            .await,
    );
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0]["body"], json!({"filename":BASENAME}));
    assert_eq!(
        seen[1],
        json!({"phase":"after","method":"POST","path":"/v1/measured-boot-images","status":201,"id":456})
    );
    assert!(!seen
        .iter()
        .any(|payload| payload.to_string().contains(TOKEN)));
    assert_eq!(dummy.methods(), ["POST"]);
}

#[tokio::test]
async fn purchase_guard_rejects_duplicate_malformed_and_oversize_ack() {
    for reply in [
        "{".to_owned(),
        "{\"ok\":false,\"ok\":true}".to_owned(),
        " ".repeat(1024) + "{\"ok\":true}",
    ] {
        let dummy = Dummy::start(vec![]).await;
        let net = dummy.origins();
        let (endpoint, _) = guard_raw(vec![reply]).await;
        let plugin = GuardedVpsbg::new(reqwest::Client::new(), endpoint);
        let session = plugin
            .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
            .await
            .unwrap()
            .0;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .request(
                    Method::DELETE,
                    "/v1/measured-boot-images/456".into(),
                    Vec::new(),
                    None,
                    &[204],
                )
                .await,
        );
        assert_eq!(dummy.request_count(), 0);
    }
}

#[tokio::test]
async fn purchase_guard_create_hook_failure_prevents_polling_and_ack_allows_it() {
    for accepted in [false, true] {
        let mut replies = vec![
            Reply::json(json!({"data":[{"key":"vps-test"}]})),
            Reply::status(201, json!({"data":[{"id":123,"status":"processing"}]})),
        ];
        if accepted {
            replies.push(Reply::json(server(111)));
        }
        let dummy = Dummy::start(replies).await;
        let net = dummy.origins();
        let (endpoint, seen) = guard(vec![json!({"ok":true}), json!({"ok":accepted})]).await;
        let plugin = GuardedVpsbg::new(reqwest::Client::new(), endpoint);
        let session = plugin
            .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
            .await
            .unwrap()
            .0;
        let result = Console::new(&net, &session)
            .unwrap()
            .create(&plan(), crate::Inspections::ZERO)
            .await;
        assert_eq!(result.is_ok(), accepted);
        assert_eq!(
            dummy.methods(),
            if accepted {
                vec!["GET", "POST", "GET"]
            } else {
                vec!["GET", "POST"]
            }
        );
        assert_eq!(seen.lock().unwrap()[1]["id"], 123);
    }
}

#[tokio::test]
async fn purchase_guard_upload_hook_failure_prevents_workflow_selection() {
    let dummy = Dummy::start(vec![
        Reply::json(changed(
            server(111),
            "/ip_addresses/0/ip_address",
            json!("8.8.8.8"),
        )),
        Reply::json(changed(
            server(111),
            "/ip_addresses/0/ip_address",
            json!("8.8.8.8"),
        )),
        Reply::json(json!({"id":123})),
        Reply::json(changed(
            server(111),
            "/ip_addresses/0/ip_address",
            json!("8.8.8.8"),
        )),
        Reply::status(201, json!({"id":456,"size":UKI.len()})),
    ])
    .await;
    let net = dummy.origins();
    let (endpoint, seen) = guard(vec![
        json!({"ok":true}),
        json!({"ok":true}),
        json!({"ok":true}),
        json!({"ok":false}),
    ])
    .await;
    let plugin = GuardedVpsbg::new(reqwest::Client::new(), endpoint);
    let session = plugin
        .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
        .await
        .unwrap()
        .0;
    let result = crate::Vpsbg
        .deploy_for_test(&net, &session, UKI, &json!({"server_id":123}))
        .await;
    assert!(result.is_err());
    assert_eq!(dummy.methods(), ["GET", "GET", "POST", "GET", "POST"]);
    assert_eq!(seen.lock().unwrap()[3]["id"], 456);
}

fn purchase_plan() -> Value {
    json!({"name":"gdigad5jec1p316ny6p7j6w2216ntin8znkzaurjqkm3lbthid",
        "plan":"cloud-vps-1gb","billing_cycle":"1","image_id":122})
}

/// Exercise the real create request, TLS transport and response processing.
#[tokio::test]
async fn purchase_guard_create_https_reproduction() {
    for guarded in [false, true] {
        for status in [201, 400, 422] {
            let response = if status == 201 {
                json!({"data":[{"id":123,"status":"processing"}]})
            } else {
                json!({"message":"validation failed","errors":{"plan":["synthetic rejection"]}})
            };
            let mut replies = vec![
                Reply::json(json!({"data":[{"key":"cloud-vps-1gb","available":true}]})),
                Reply::status(status, response.clone()),
            ];
            if status == 201 {
                replies.push(Reply::json(server(122)));
            }
            let reuse_connection = !guarded && status == 400;
            let dummy = if reuse_connection {
                Dummy::start_keepalive(replies).await
            } else {
                Dummy::start(replies).await
            };
            let net = dummy.origins();
            let (endpoint, seen) = guard(if guarded {
                vec![json!({"ok":true}), json!({"ok":true})]
            } else {
                vec![]
            })
            .await;
            let session = if guarded {
                GuardedVpsbg::new(reqwest::Client::new(), endpoint)
                    .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
                    .await
                    .unwrap()
                    .0
            } else {
                crate::Vpsbg
                    .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
                    .await
                    .unwrap()
                    .0
            };
            let console = Console::new(&net, &session).unwrap();
            let result = console
                .create(&purchase_plan(), crate::Inspections::ZERO)
                .await;
            if status == 201 {
                assert!(result.is_ok());
            } else {
                let error = result.unwrap_err();
                match status {
                    422 => assert!(error.is_invalid()),
                    _ => assert!(matches!(error, PluginError::Provider(s) if s == status)),
                }
                assert_eq!(console.progress().step, DeployStep::Order);
                assert!(console.progress().server_id.is_none());
            }
            let requests = dummy.requests();
            if reuse_connection {
                assert_eq!(
                    dummy.connection_count(),
                    1,
                    "GET and POST share one TLS connection"
                );
            }
            assert_eq!(
                requests
                    .iter()
                    .filter(|request| request.method == "POST")
                    .count(),
                1
            );
            assert_eq!(requests[0].target, "/v1/servers/plans");
            assert_eq!(requests[1].target, "/v1/servers");
            let mut expected = purchase_plan();
            expected["amd_sev_level"] = json!(3);
            let mut posted: Value = serde_json::from_slice(&requests[1].body).unwrap();
            let password = posted.as_object_mut().unwrap().remove("password").unwrap();
            assert_eq!(posted, expected);
            if guarded {
                let seen = seen.lock().unwrap();
                assert_eq!(seen[0]["body"], expected);
                assert_eq!(seen[1]["status"], status);
                assert_eq!(seen[1]["response_body"], response.to_string());
            }
            // The target is supplied by the offline qualification launcher.
            if let Some(target) = std::env::var_os("CARGO_TARGET_DIR") {
                let directory = std::path::Path::new(&target)
                    .parent()
                    .unwrap()
                    .join("plugin");
                std::fs::create_dir_all(&directory).unwrap();
                let stem = format!("create-{status}-guarded-{guarded}");
                std::fs::write(
                    directory.join(format!("{stem}.request")),
                    String::from_utf8_lossy(&requests[1].raw)
                        .replace(password.as_str().unwrap(), "[REDACTED]"),
                )
                .unwrap();
                std::fs::write(
                    directory.join(format!("{stem}.response")),
                    response.to_string(),
                )
                .unwrap();
                std::fs::write(
                    directory.join(format!("{stem}.guard.json")),
                    serde_json::to_vec_pretty(&*seen.lock().unwrap()).unwrap(),
                )
                .unwrap();
            }
        }
    }
}

#[tokio::test]
async fn purchase_guard_create_refusal_allows_plans_but_no_post() {
    let dummy = Dummy::start(vec![Reply::json(json!({"data":[{"key":"cloud-vps-1gb"}]}))]).await;
    let net = dummy.origins();
    let (endpoint, _) = guard(vec![json!({"ok":false})]).await;
    let session = GuardedVpsbg::new(reqwest::Client::new(), endpoint)
        .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
        .await
        .unwrap()
        .0;
    let failure = crate::Vpsbg
        .deploy_for_test(&net, &session, UKI, &purchase_plan())
        .await
        .err()
        .unwrap();
    assert_eq!(failure.step, DeployStep::Order);
    assert!(failure.machine_id.is_none());
    assert_eq!(dummy.methods(), ["GET"]);
}

#[tokio::test]
async fn purchase_guard_rejected_create_preserves_deployment_order_step() {
    struct Progress;
    impl DeployProgress for Progress {
        fn record(&self, _: DeployStep, _: Option<&str>, _: Option<&str>) {}
    }
    for guarded in [false, true] {
        for status in [400, 422] {
            let dummy = Dummy::start(vec![
                Reply::json(json!({"data":[{"key":"cloud-vps-1gb"}]})),
                Reply::json(json!([])),
                Reply::status(status, json!({"message":"synthetic rejection"})),
            ])
            .await;
            let net = dummy.origins();
            let (endpoint, seen) = guard(if guarded {
                vec![json!({"ok":true}), json!({"ok":false})]
            } else {
                vec![]
            })
            .await;
            let plugin: Box<dyn ConsolePlugin> = if guarded {
                Box::new(GuardedVpsbg::new(reqwest::Client::new(), endpoint))
            } else {
                Box::new(crate::Vpsbg)
            };
            let session = plugin
                .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
                .await
                .unwrap()
                .0;
            let mut input = purchase_plan();
            input["name"] = json!("overridden-by-order-label");
            let failure = plugin
                .deploy(
                    &net,
                    &session,
                    UKI,
                    &input,
                    tee_miner_provider_api::OrderLabel {
                        digest: "ffcad8b23638b8c9b89d01f72aec338448a6ed2a44eb60c286408a246ae10ce5",
                        locator: [0x4d; 40],
                        port: 23456,
                    },
                    &Progress,
                )
                .await
                .err()
                .unwrap();
            assert_eq!(failure.step, DeployStep::Order);
            assert!(failure.machine_id.is_none());
            assert!(failure.image_id.is_none());
            if guarded {
                assert!(matches!(failure.error, PluginError::Transport(_)));
                let seen = seen.lock().unwrap();
                assert_eq!(seen[1]["status"], status);
                assert_eq!(
                    seen[1]["response_body"],
                    "{\"message\":\"synthetic rejection\"}"
                );
            } else {
                assert!(matches!(failure.error, PluginError::Provider(actual) if actual == status));
            }
            assert_eq!(dummy.methods(), ["GET", "GET", "POST"]);
            let mut expected = purchase_plan();
            expected["amd_sev_level"] = json!(3);
            let mut body: Value = serde_json::from_slice(&dummy.requests()[2].body).unwrap();
            assert!(body.as_object_mut().unwrap().remove("password").is_some());
            assert_eq!(body, expected);
        }
    }
}

#[tokio::test]
async fn purchase_guard_create_response_redacts_json_and_non_json() {
    let escaped = TOKEN
        .chars()
        .map(|character| format!("\\u{:04x}", character as u32))
        .collect::<String>();
    let cases = vec![
        (201, format!("{{\"data\":[{{\"id\":123}}],\"token\":\"other-secret\",\"nested\":{{\"password\":\"hidden-password\"}},\"{escaped}\":\"{escaped}\"}}")),
        (400, format!("invalid request: {TOKEN}")),
        (422, format!("{{\"message\":\"{escaped}\",\"api_key\":\"hidden-api-key\"}}")),
        (400, format!("{{\"message\":\"{TOKEN}\"")),
        (422, format!("{{\"message\":\"{escaped}\"")),
        (422, "invalid UTF-8: \u{fffd}".to_owned()),
    ];
    for (status, body) in cases {
        let bytes = if body.contains("invalid UTF-8:") {
            b"invalid UTF-8: \xff".to_vec()
        } else {
            body.as_bytes().to_vec()
        };
        let dummy = Dummy::start(vec![Reply::raw(status, &bytes)]).await;
        let net = dummy.origins();
        let (endpoint, seen) = guard(vec![json!({"ok":true}), json!({"ok":true})]).await;
        let session = GuardedVpsbg::new(reqwest::Client::new(), endpoint)
            .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
            .await
            .unwrap()
            .0;
        let _ = Console::new(&net, &session)
            .unwrap()
            .request(
                Method::POST,
                "/v1/servers".into(),
                serde_json::to_vec(&purchase_plan()).unwrap(),
                Some("application/json"),
                &[201],
            )
            .await;
        let seen = seen.lock().unwrap();
        assert_eq!(seen[1]["status"], status);
        let recorded = seen[1]["response_body"]
            .as_str()
            .expect("create response evidence");
        for secret in [
            TOKEN,
            escaped.as_str(),
            "other-secret",
            "hidden-password",
            "hidden-api-key",
        ] {
            assert!(
                !recorded.contains(secret),
                "response evidence leaked a secret"
            );
        }
        if body.contains("invalid request:") {
            assert_eq!(recorded, "invalid request: [REDACTED]");
        }
        if body.contains("invalid UTF-8:") {
            assert_eq!(recorded, body);
        }
    }
}

#[tokio::test]
async fn purchase_guard_create_response_preserves_transport_bound_without_truncation() {
    // A control character expands to six bytes in the callback JSON envelope.
    let body = vec![0; 4 * 1024 * 1024];
    let dummy = Dummy::start(vec![Reply::raw(422, &body)]).await;
    let net = dummy.origins();
    let (endpoint, seen) = guard(vec![json!({"ok":true}), json!({"ok":true})]).await;
    let session = GuardedVpsbg::new(reqwest::Client::new(), endpoint)
        .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
        .await
        .unwrap()
        .0;
    let result = Console::new(&net, &session)
        .unwrap()
        .request(
            Method::POST,
            "/v1/servers".into(),
            serde_json::to_vec(&purchase_plan()).unwrap(),
            Some("application/json"),
            &[201],
        )
        .await;
    assert!(matches!(result, Err(PluginError::Provider(422))));
    let seen = seen.lock().unwrap();
    assert_eq!(seen[1]["response_body"].as_str().unwrap().as_bytes(), body);
}

#[tokio::test]
async fn purchase_guard_short_credentials_use_bounded_noncredential_markers() {
    for token in [
        "a",
        "*",
        "#",
        "[REDACTED]",
        r"\u0061",
        ":",
        "a*a",
        "]aaaaaaaaa",
        "*#?",
    ] {
        let body = if token == "a" {
            token.repeat(4 * 1024 * 1024)
        } else if token == r"\u0061" {
            r#"{"message":"\u0061"}"#.to_owned()
        } else if token == ":" {
            r#"{"message":"ok"}"#.to_owned()
        } else if token == "a*a" {
            "aa*aa".to_owned()
        } else if token == "]aaaaaaaaa" {
            "]aaaaaaaaaaaaaaaaaa".to_owned()
        } else {
            token.repeat(3)
        };
        let dummy = Dummy::start(vec![Reply::raw(400, body.as_bytes())]).await;
        let net = dummy.origins();
        let (endpoint, seen) = guard(vec![json!({"ok":true}), json!({"ok":true})]).await;
        let session = GuardedVpsbg::new(reqwest::Client::new(), endpoint)
            .activate(&net, &profile(), Zeroizing::new(token.as_bytes().to_vec()))
            .await
            .unwrap()
            .0;
        let result = Console::new(&net, &session)
            .unwrap()
            .request(
                Method::POST,
                "/v1/servers".into(),
                serde_json::to_vec(&purchase_plan()).unwrap(),
                Some("application/json"),
                &[201],
            )
            .await;
        assert!(matches!(result, Err(PluginError::Provider(400))));
        let seen = seen.lock().unwrap();
        let recorded = seen[1]["response_body"].as_str().unwrap();
        assert!(!recorded.contains(token));
        assert!(recorded.len() <= body.len());
    }
}

#[tokio::test]
async fn bootstrap_password_never_enters_guard_evidence_or_results() {
    for malformed in 0..=3 {
        let dummy = Dummy::start(vec![
            Reply::json(json!({"data":[{"key":"cloud-vps-1gb"}]})),
            Reply::EchoBootstrap {
                status: if malformed != 0 { 422 } else { 201 },
                malformed,
            },
            Reply::json(server(111)),
        ])
        .await;
        let net = dummy.origins();
        let (endpoint, seen) = guard(vec![json!({"ok":true}), json!({"ok":true})]).await;
        let session = GuardedVpsbg::new(reqwest::Client::new(), endpoint)
            .activate(&net, &profile(), Zeroizing::new(TOKEN.as_bytes().to_vec()))
            .await
            .unwrap()
            .0;
        let result = Console::new(&net, &session)
            .unwrap()
            .create(&purchase_plan(), crate::Inspections::ZERO)
            .await;
        let requests = dummy.requests();
        let body: Value = serde_json::from_slice(&requests[1].body).unwrap();
        let password = body["password"]
            .as_str()
            .expect("bootstrap credential exists");
        let evidence = seen.lock().unwrap();
        assert!(evidence[0]["body"].as_object().unwrap().len() == 5);
        assert!(evidence[0]["body"].get("password").is_none());
        assert!(
            !serde_json::to_string(&*evidence)
                .unwrap()
                .contains(password),
            "guard evidence leaked bootstrap credential"
        );
        assert!(
            !format!("{result:?}").contains(password),
            "result leaked bootstrap credential"
        );
        let recorded = evidence[1]["response_body"].as_str().unwrap();
        let escaped = password
            .chars()
            .map(|c| format!("\\u{:04x}", c as u32))
            .collect::<String>();
        assert!(
            !recorded.contains(&escaped),
            "encoded bootstrap credential survived response masking"
        );
        assert!(!recorded.contains(TOKEN));
        assert!(recorded.contains("[REDACTED]"));
        if malformed != 0 {
            assert!(
                recorded == "[REDACTED]",
                "malformed bootstrap response must be withheld"
            );
            assert!(evidence[1]["status"] == 422 && evidence[1]["id"].is_null());
        }
    }
}
