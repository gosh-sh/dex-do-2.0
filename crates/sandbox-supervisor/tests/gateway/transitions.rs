//! GOSH Sandbox §4: envd's upgrade, templates, snapshots, forks, pause and resume, extension and
//! port forwarding are never exposed: with a valid token each is an unknown operation and envd
//! sees nothing of it.
use super::*;

#[tokio::test]
async fn no_upgrade_snapshot_pause_extension_template_or_port_call_reaches_envd() {
    let s = setup().await;
    for path in [
        "/upgrade",
        "/snapshot",
        "/snapshots",
        "/fork",
        "/pause",
        "/resume",
        "/extend",
        "/timeout",
        "/template",
        "/templates",
        "/template/build",
        "/ports",
        "/ports/3000",
        "/port-forward",
        "/sandboxes/a/snapshots",
        "/sandboxes/a/fork",
        "/sandboxes/a/pause",
        "/sandboxes/a/resume",
        "/sandboxes/a/timeout",
    ] {
        for method in [Method::POST, Method::GET] {
            let response = call(method.clone(), path)
                .json(json!({}))
                .send(&s.router)
                .await;
            assert_eq!(
                error_code(response).await,
                (StatusCode::NOT_FOUND, "not_found".to_owned()),
                "{method} {path}"
            );
        }
    }
    // The name of a port of the workload as the host selects no forwarding either.
    let response = call(Method::GET, "/")
        .header("host", "3000-a.localhost")
        .send(&s.router)
        .await;
    assert_eq!(error_code(response).await.0, StatusCode::NOT_FOUND);
    assert!(s.envd.seen.lock().unwrap().is_empty());
    // The same token reaches envd with an operation of the subset.
    let response = call(Method::GET, "/files?path=a").send(&s.router).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(s.envd.seen.lock().unwrap().len(), 1);
}
