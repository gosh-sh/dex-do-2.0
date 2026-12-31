//! Two workload users at the same time behind the real gateway, each envd double doing the file
//! operation as its own user, and the authority revoked while both run.

use super::*;
use axum::{
    body::{to_bytes, Body},
    extract::Request,
    http::StatusCode,
    response::Response,
    Router,
};
use sandbox_supervisor::{
    authority::Authority,
    gateway::{Access, ConnectionId, Gateway},
};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
use tower::ServiceExt;

const TOKEN: [u8; 32] = [7; 32];

struct Held(Arc<Authority>);

impl Access for Held {
    fn admit(&self, _: ConnectionId, token: &[u8; 32]) -> Option<Arc<Authority>> {
        (*token == TOKEN).then(|| self.0.clone())
    }
}

type Pushed = Arc<Mutex<Vec<UnboundedReceiver<&'static str>>>>;

/// An envd that runs as `uid`: `/files` reads the path below `root` as that user, a started
/// process answers what the test pushes. Every request is recorded in `seen`.
fn envd(socket: &Path, uid: u32, root: &Path, seen: Arc<Mutex<Vec<String>>>, pushed: Pushed) {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    let root = root.to_owned();
    let app = Router::new().fallback(move |request: Request| {
        let (root, seen, pushed) = (root.clone(), seen.clone(), pushed.clone());
        async move {
            seen.lock().unwrap().push(request.uri().to_string());
            if request.uri().path() != "/files" {
                let pushed = pushed.lock().unwrap().pop().unwrap();
                let stream = futures_util::stream::unfold(pushed, |mut pushed| async move {
                    let chunk = pushed.recv().await?;
                    Some((Ok::<_, std::io::Error>(chunk), pushed))
                });
                return Response::new(Body::from_stream(stream));
            }
            let query = request.uri().query().unwrap();
            let (_, path) = form_urlencoded::parse(query.as_bytes()).next().unwrap();
            let path = format!("{}{path}", root.display());
            let read = as_user(uid, &["/bin/cat", &path]);
            let mut response = Response::new(Body::from(read.stdout));
            if !read.status.success() {
                *response.status_mut() = StatusCode::FORBIDDEN;
            }
            response
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
}

async fn send(router: &Router, user: &str, uri: &str, body: &[u8]) -> Response {
    let basic = if user == "user" {
        "Basic dXNlcjo="
    } else {
        "Basic dXNlcjE6"
    };
    let mut request = Request::builder()
        .method(if body.is_empty() { "GET" } else { "POST" })
        .uri(uri)
        .header("content-type", "application/connect+json")
        .header("authorization", basic)
        .header("x-access-token", "07".repeat(32))
        .body(Body::from(body.to_vec()))
        .unwrap();
    request.extensions_mut().insert(ConnectionId(1));
    router.clone().oneshot(request).await.unwrap()
}

async fn text(response: Response) -> (u16, String) {
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

/// A14, FR-11, GOSH Sandbox §1 "Separate users": while two workload users run, neither reads the
/// other's file, directly or through a planted link, and once the authority is revoked neither
/// running stream nor any new request gives a further byte.
#[tokio::test]
#[ignore = "needs root: run as root with --ignored"]
async fn concurrent_users_stay_apart_and_get_nothing_after_the_revocation() {
    let root = searchable();
    let homes = root.path().join("home");
    std::fs::create_dir(&homes).unwrap();
    std::fs::set_permissions(&homes, Permissions::from_mode(0o755)).unwrap();
    for (name, uid) in launcher::WORKLOAD_USERS {
        let home = homes.join(name);
        std::fs::create_dir(&home).unwrap();
        std::fs::write(home.join("own.txt"), format!("secret of {name}")).unwrap();
        for path in [home.join("own.txt"), home.clone()] {
            chown(&path, Some(uid), Some(uid)).unwrap();
        }
        std::fs::set_permissions(home.join("own.txt"), Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&home, Permissions::from_mode(0o700)).unwrap();
    }
    let others = ["user1", "user"];
    for ((name, uid), other) in launcher::WORKLOAD_USERS.into_iter().zip(others) {
        let (target, link) = (
            homes.join(other).join("own.txt"),
            homes.join(name).join("link"),
        );
        let (target, link) = (target.display().to_string(), link.display().to_string());
        assert!(as_user(uid, &["/bin/ln", "-s", &target, &link])
            .status
            .success());
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let (a, from_a) = unbounded_channel();
    let (b, from_b) = unbounded_channel();
    let pushed: Pushed = Arc::new(Mutex::new(vec![from_b, from_a]));
    let sockets = tempfile::tempdir().unwrap();
    let socket = |name: &str| sockets.path().join(name);
    envd(
        &socket("root"),
        0,
        root.path(),
        seen.clone(),
        pushed.clone(),
    );
    for (name, uid) in launcher::WORKLOAD_USERS {
        envd(
            &socket(name),
            uid,
            root.path(),
            seen.clone(),
            pushed.clone(),
        );
    }
    let authority = Authority::new(10_000, 100, tokio::time::Instant::now());
    let files = launcher::WORKLOAD_USERS.map(|(name, _)| socket(name));
    let gateway = Gateway::new(socket("root"), files, Arc::new(Held(authority.clone())));
    let router = gateway.router();

    let message = br#"{"process":{"cmd":"sleep"}}"#;
    let mut start = vec![0, 0, 0, 0, message.len() as u8];
    start.extend_from_slice(message);
    let mut running = Vec::new();
    for ((name, _), push) in launcher::WORKLOAD_USERS.into_iter().zip([&a, &b]) {
        let response = send(&router, name, "/process.Process/Start", &start).await;
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        push.send("running").unwrap();
        let first = http_body_util::BodyExt::frame(&mut body).await.unwrap();
        assert_eq!(first.unwrap().into_data().unwrap(), "running");
        running.push(body);
    }
    for ((name, _), other) in launcher::WORKLOAD_USERS.into_iter().zip(others) {
        let read = |home: &str, file: &str| format!("/files?path=/home/{home}/{file}");
        let own = text(send(&router, name, &read(name, "own.txt"), b"").await).await;
        assert_eq!(own, (200, format!("secret of {name}")));
        let linked = text(send(&router, name, &read(name, "link"), b"").await).await;
        assert_eq!(linked, (403, String::new()), "{name} read through its link");
        let direct = text(send(&router, name, &read(other, "own.txt"), b"").await).await;
        assert_eq!(direct.0, 400);
        assert!(!direct.1.contains("secret"));
    }

    let before = seen.lock().unwrap().len();
    authority.revoke();
    // Each guest answer ends after its last chunk, so only a cut leaves an unfinished body.
    for (push, body) in [a, b].into_iter().zip(running) {
        let _ = push.send("after the revocation");
        drop(push);
        assert!(to_bytes(body, usize::MAX).await.is_err(), "not cut");
    }
    for (name, _) in launcher::WORKLOAD_USERS {
        let uri = format!("/files?path=/home/{name}/own.txt");
        let (status, body) = text(send(&router, name, &uri, b"").await).await;
        assert_eq!(status, 503);
        assert!(!body.contains("secret"));
        let started = send(&router, name, "/process.Process/Start", &start).await;
        assert_eq!(started.status(), 503);
    }
    assert_eq!(seen.lock().unwrap().len(), before);
}
