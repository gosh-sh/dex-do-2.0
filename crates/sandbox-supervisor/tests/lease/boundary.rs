//! The daughter's private boundary with its gateway in front of an envd double: what the first
//! transfer releases and to whom, what a cutoff, a crash or a replacement leaves behind.

use super::*;
use futures_util::StreamExt;
use sandbox_supervisor::gateway::Gateway;
use std::path::{Path, PathBuf};
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};

/// envd behind the gateway: it records every request, and the first streamed answer (a read of
/// `/files` or a started process) sends what the test pushes into `answer`.
struct Envd {
    seen: Arc<Mutex<Vec<String>>>,
    answer: UnboundedSender<bytes::Bytes>,
}

fn envd(socket: &Path) -> Envd {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (answer, pushed) = unbounded_channel::<bytes::Bytes>();
    let (log, pushed) = (seen.clone(), Arc::new(Mutex::new(Some(pushed))));
    let app = Router::new().fallback(move |request: Request| {
        let (log, pushed) = (log.clone(), pushed.clone());
        async move {
            let (parts, body) = request.into_parts();
            let body = to_bytes(body, usize::MAX).await.unwrap();
            log.lock().unwrap().push(format!(
                "{} {} {}",
                parts.method,
                parts.uri,
                String::from_utf8_lossy(&body)
            ));
            let pushed = pushed.lock().unwrap().take();
            match pushed {
                Some(pushed) => Body::from_stream(futures_util::stream::unfold(
                    pushed,
                    |mut pushed| async move {
                        let chunk = pushed.recv().await?;
                        Some((Ok::<_, std::io::Error>(chunk), pushed))
                    },
                )),
                None => Body::from("private bytes"),
            }
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Envd { seen, answer }
}

/// The routes of the measured daughter: `/v1/sandbox/*`, everything else through the gateway.
fn with_gateway(s: &Setup, socket: &Path) -> Router {
    let files = std::array::from_fn(|_| PathBuf::from(socket));
    let gateway = Gateway::new(socket.into(), files, s.lease.clone());
    s.router.clone().fallback_service(gateway.router())
}

async fn private(
    router: &Router,
    connection: u64,
    token: &[u8; 32],
    method: &str,
    uri: &str,
    body: Body,
) -> axum::response::Response {
    let content = match uri {
        START => "application/connect+json",
        SIGNAL => "application/json",
        _ => "application/octet-stream",
    };
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", content)
        .header("x-access-token", hex(token))
        .body(body)
        .unwrap();
    request.extensions_mut().insert(ConnectionId(connection));
    router.clone().oneshot(request).await.unwrap()
}

const FILE: &str = "/files?path=/home/user/secret.txt";
const START: &str = "/process.Process/Start";
const SIGNAL: &str = "/process.Process/SendSignal";

/// The next data of a streamed answer; `None` once it is cut or ended.
async fn next(body: &mut Body) -> Option<Vec<u8>> {
    use http_body_util::BodyExt;
    let frame = body.frame().await?.ok()?;
    Some(frame.into_data().unwrap().to_vec())
}

fn frame(message: &Value) -> Vec<u8> {
    let message = message.to_string().into_bytes();
    let mut out = vec![0];
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(&message);
    out
}

/// An inference lease with its wallet Init proved and its delivery committed until `ends_at`.
async fn delivered_inference(s: &Setup, ends_at: u64) -> Delivered {
    let assigned = assign(s).await;
    s.chain.0.lock().unwrap().buyer_init = Some(Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 3,
    });
    deliver(s, &assigned, ends_at).await
}

/// The signed Access submission for the offer `v`.
fn submission(d: &Delivered, v: &Value, signer: &SigningKey) -> Vec<u8> {
    let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
    let scope = Scope {
        lease: LEASE,
        delivery_sha256: d.delivery.sha256(),
    };
    access_submit(&scope, &access, signer)
}

/// The refused answer released neither a token nor any of the capsule.
fn nothing((status, body): (u16, Vec<u8>)) {
    let body = String::from_utf8_lossy(&body);
    assert_ne!(status, 200, "{body}");
    assert!(!body.contains("access_token") && !body.contains("recovery_capsule"));
}

/// FR-06, Security Protocol S6: an idle daughter is TERMINAL at its cutoff with no teardown
/// attempt; the same cutoff over a running workload makes exactly one.
#[tokio::test(start_paused = true)]
async fn an_idle_daughter_is_terminal_at_the_cutoff_without_a_teardown_attempt() {
    for running in [false, true] {
        let s = setup();
        let assigned = assign(&s).await;
        let d = deliver(&s, &assigned, 1_000 + 3_600).await;
        if running {
            open(&s, &d, 5, [0x31; 32]).await;
        }
        s.lease.observe(1_000, 1_000 + 60);
        tokio::time::sleep(Duration::from_secs(59)).await;
        assert!(s.lease.terminated().now_or_never().is_none());
        tokio::time::sleep(Duration::from_secs(2)).await;
        s.lease.stopping().now_or_never().unwrap();
        if running {
            s.lease.terminated().await;
        }
        assert!(s.lease.terminated().now_or_never().is_some());
        assert_eq!(
            s.workload.started.load(Ordering::SeqCst),
            usize::from(running)
        );
        assert_eq!(
            s.workload.stopped.load(Ordering::SeqCst),
            usize::from(running)
        );
    }
}

/// A workload whose start waits for its result, and which counts the teardown attempts.
struct PendingStart {
    entered: Notify,
    result: Mutex<mpsc::Receiver<Result<(), String>>>,
    stopped: AtomicUsize,
}

impl Workload for PendingStart {
    fn start(&self, _requested: &Profile, _byop: Option<&Byop>) -> Result<(), String> {
        self.entered.notify_one();
        self.result.lock().unwrap().recv().unwrap()
    }
    fn deny(&self, _parent: std::net::Ipv4Addr) -> Result<(), String> {
        Ok(())
    }
    fn stop(&self) -> Result<(), String> {
        self.stopped.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// FR-06, Security Protocol S6: a start that failed leaves nothing to tear down, whether the
/// close comes after it or while it is unresolved; an unresolved start is not TERMINAL, and one
/// that succeeds late is torn down once.
#[tokio::test]
async fn a_failed_start_ends_terminal_without_a_teardown_attempt() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    live(&s, 5, [0x31; 32]).await;
    s.workload.failing_starts.store(1, Ordering::SeqCst);
    let (status, _) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 503);
    assert!(s.lease.terminated().now_or_never().is_none());
    s.lease.closed().await;
    assert!(s.lease.terminated().now_or_never().is_some());
    assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 0);

    for (result, attempts) in [(Err("cannot start runsc".to_owned()), 0), (Ok(()), 1)] {
        let base = setup();
        let (finish, waiting) = mpsc::channel();
        let pending = Arc::new(PendingStart {
            entered: Notify::new(),
            result: Mutex::new(waiting),
            stopped: AtomicUsize::new(0),
        });
        let lease = Lease::new(
            boot(),
            profile(),
            artifacts(),
            collateral(),
            Arc::new(EchoAttestor),
            base.chain.clone(),
            pending.clone(),
        )
        .unwrap();
        let s = Setup {
            router: lease.clone().router(),
            lease,
            ..base
        };
        let assigned = assign(&s).await;
        let d = deliver(&s, &assigned, 1_000 + 3_600).await;
        live(&s, 5, [0x31; 32]).await;
        let (router, body) = (s.router.clone(), scope_body(&d.delivery));
        let session =
            tokio::spawn(async move { post(&router, 5, "/v1/sandbox/session", body).await });
        pending.entered.notified().await;
        s.lease.closed().await;
        s.lease.stopping().now_or_never().unwrap();
        assert!(s.lease.terminated().now_or_never().is_none());
        assert_eq!(pending.stopped.load(Ordering::SeqCst), 0);
        finish.send(result).unwrap();
        assert_eq!(session.await.unwrap().0, 503);
        assert!(s.lease.terminated().now_or_never().is_some());
        assert_eq!(pending.stopped.load(Ordering::SeqCst), attempts);
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Broken {
    ReplyLost,
    Refused,
    Rekey,
}

/// SSSC-11, SEC-14, Interfaces §4.3, Security Protocol S5: the first private transfer (the token
/// and the recovery capsule) that was lost with its connection, refused, or overtaken by a rekey
/// is not repeated to anyone by the old submission or token; only a fresh exchange under the
/// current binding gets the whole capsule.
#[tokio::test]
async fn a_broken_first_transfer_releases_nothing_without_a_fresh_exact_access() {
    INFERENCE.with(|i| i.set(true));
    for case in [Broken::ReplyLost, Broken::Refused, Broken::Rekey] {
        let s = setup();
        let dir = tempfile::tempdir().unwrap();
        let envd = envd(&dir.path().join("envd.sock"));
        let router = with_gateway(&s, &dir.path().join("envd.sock"));
        let d = delivered_inference(&s, 1_000 + 3_600).await;
        let v = open(&s, &d, 5, [0x31; 32]).await;
        let submitted = submission(&d, &v, &key(2));
        let session = "/v1/sandbox/session";
        let mut old_token = [0; 32];
        match case {
            Broken::ReplyLost => {
                let (status, body) = post(&router, 5, session, submitted.clone()).await;
                assert_eq!(status, 200);
                old_token = session::token(&body, true).unwrap().0;
                nothing(post(&router, 5, session, submitted.clone()).await);
                s.lease.connection_closed(ConnectionId(5));
            }
            Broken::Refused => {
                nothing(post(&router, 5, session, submission(&d, &v, &key(3))).await);
                s.lease.connection_closed(ConnectionId(5));
            }
            Broken::Rekey => {
                // One connection already has its token, another has only its challenge.
                open(&s, &d, 4, [0x30; 32]).await;
                let v = open(&s, &d, 4, [0x32; 32]).await;
                old_token = token_of(&s, &v, &d, 4).await;
                s.lease
                    .begin_rekey([0x14; 32], boot().endpoint, from(6))
                    .unwrap();
                for connection in [5, 6] {
                    nothing(post(&router, connection, session, submitted.clone()).await);
                }
                let (b, sess) = candidate(&s, 6, ([0x71; 32], [0x72; 32])).await;
                let good = authorization(&d, d.delivery.sha256(), 1, &b, &sess);
                let body = rekey_body(&good, &key(5));
                let (status, reply) = post(&router, 6, "/v1/sandbox/assign", body).await;
                assert_eq!(status, 200);
                nothing(post(&router, 6, session, submitted.clone()).await);
                let v: Value = serde_json::from_slice(&reply).unwrap();
                let record =
                    Rekey::from_canonical(&serde_json::to_vec(&v["record"]).unwrap()).unwrap();
                s.lease.rekey_committed(&record.sha256());
            }
        }
        for connection in [4, 5, 6] {
            nothing(post(&router, connection, session, submitted.clone()).await);
            let response =
                private(&router, connection, &old_token, "GET", FILE, Body::empty()).await;
            assert_eq!(response.status(), 503, "{case:?} on {connection}");
        }
        assert!(envd.seen.lock().unwrap().is_empty(), "{case:?}");
        // The exact authority on a fresh connection: the whole capsule of the Session.
        let v = open(&s, &d, 7, [0x33; 32]).await;
        let (status, body) = post(&router, 7, session, submission(&d, &v, &key(2))).await;
        assert_eq!(status, 200, "{case:?}");
        let capsule = session::token(&body, true).unwrap().1.unwrap();
        let expected = d.delivery.manifest.inference.unwrap();
        assert_eq!(sha256(&capsule), expected.recovery_capsule_sha256);
    }
}

/// SSSC-11, GOSH Sandbox §3: the daughter whose seller lost the delivery releases no private
/// byte, starts neither a workload nor its test buyer, and leaves its access closed; the same
/// daughter as the winner does all of it.
#[tokio::test]
async fn the_daughter_of_the_losing_seller_releases_nothing() {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    let d = delivered_inference(&s, 1_000 + 3_600).await;
    live(&s, 5, [0x31; 32]).await;
    let own = s.chain.0.lock().unwrap().committed.clone().unwrap();
    let mut winner = own.clone();
    winner.delivery.manifest.seller_wallet = [0x55; 64];
    winner.delivery.manifest.accounting_pubkey = [0x56; 32];
    s.chain.0.lock().unwrap().committed = Some(winner.clone());
    for delivery in [&winner.delivery, &own.delivery] {
        let body = scope_body(delivery);
        let (status, body) = post(&s.router, 5, "/v1/sandbox/session", body).await;
        assert_eq!(status, 404);
        nothing((status, body));
    }
    nothing(read(&s, &d, 5, "delivery", 0).await);
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(s.workload.started.load(Ordering::SeqCst), 0);
    assert!(s.chain.0.lock().unwrap().buyers_started.is_empty());
    // The same requests once this daughter's own delivery is the committed one.
    s.chain.0.lock().unwrap().committed = Some(own);
    let v = open(&s, &d, 5, [0x32; 32]).await;
    let body = submission(&d, &v, &key(2));
    let (status, body) = post(&s.router, 5, "/v1/sandbox/session", body).await;
    assert_eq!(status, 200);
    assert!(session::token(&body, true).unwrap().1.is_some());
    assert_eq!(s.workload.started.load(Ordering::SeqCst), 1);
}

/// SEC-17, FR-06, EP-07, Security Protocol S3: a guest paused past the known cutoff stops first
/// when it resumes, whether its own clock or only the next chain reading shows the lost time. A
/// request admitted before the pause is not dispatched, a running answer ends, nothing new is
/// admitted, and an older reading restores nothing.
#[tokio::test]
async fn a_guest_paused_past_the_cutoff_stops_before_any_private_operation() {
    for clock_ran in [true, false] {
        let s = setup();
        let dir = tempfile::tempdir().unwrap();
        let envd = envd(&dir.path().join("envd.sock"));
        let router = with_gateway(&s, &dir.path().join("envd.sock"));
        let assigned = assign(&s).await;
        let d = deliver(&s, &assigned, 1_000 + 3_600).await;
        let v = open(&s, &d, 5, [0x31; 32]).await;
        let token = token_of(&s, &v, &d, 5).await;
        s.lease.observe(1_000, 1_000 + 600);
        let mut stream = private(&router, 5, &token, "GET", FILE, Body::empty())
            .await
            .into_body();
        envd.answer.send("before".into()).unwrap();
        assert_eq!(next(&mut stream).await.as_deref(), Some(&b"before"[..]));
        // A command admitted now whose body is complete only after the pause.
        let (held, rest) = tokio::sync::oneshot::channel::<Vec<u8>>();
        let (reading, admitted) = tokio::sync::oneshot::channel();
        let body = Body::from_stream(futures_util::stream::once(async move {
            reading.send(()).unwrap();
            Ok::<_, std::io::Error>(bytes::Bytes::from(rest.await.unwrap()))
        }));
        let (r, t) = (router.clone(), token);
        let queued = tokio::spawn(async move { private(&r, 5, &t, "POST", START, body).await });
        admitted.await.unwrap();

        if clock_ran {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(601)).await;
        } else {
            s.lease.observe(1_000 + 601, 1_000 + 600);
        }
        let _ = envd.answer.send("after the cutoff".into());
        held.send(frame(&serde_json::json!({"process": {"cmd": "id"}})))
            .unwrap();
        assert_eq!(next(&mut stream).await, None, "clock ran: {clock_ran}");
        assert_eq!(queued.await.unwrap().status(), 503);
        s.lease.observe(1_000, 1_000 + 3_600);
        let response = private(&router, 5, &token, "GET", FILE, Body::empty()).await;
        assert_eq!(response.status(), 503);
        for (path, body) in [
            (
                "/v1/sandbox/attest",
                session_request([0x32; 32], &LEASE, "live"),
            ),
            ("/v1/sandbox/session", scope_body(&d.delivery)),
        ] {
            assert_eq!(post(&router, 6, path, body).await.0, 503, "{path}");
        }
        assert_eq!(
            envd.seen.lock().unwrap().len(),
            1,
            "only the read before the pause"
        );
        s.lease.terminated().await;
        assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 1);
        assert_eq!(s.workload.started.load(Ordering::SeqCst), 1);
    }
}

/// base64 of a process frame that starts pid 7, then `{"proof":"00","verified":true}`.
const CLAIM: &str =
    "AAAAACB7ImV2ZW50IjogeyJzdGFydCI6IHsicGlkIjogN319fXsicHJvb2YiOiIwMCIsInZlcmlmaWVkIjp0cnVlfQ==";

/// I10, FR-11, SEC-19, EP-11: a customer command that is killed gives its real end, and what it
/// printed, a claimed proof or a forged process frame, passes as data only: it opens no other
/// process, changes no evidence, and the lease goes on to its own stop.
#[tokio::test]
async fn a_killed_command_and_its_claims_are_returned_as_they_are_and_the_lease_goes_on() {
    let s = setup();
    let dir = tempfile::tempdir().unwrap();
    let envd = envd(&dir.path().join("envd.sock"));
    let router = with_gateway(&s, &dir.path().join("envd.sock"));
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    let evidence = read(&s, &d, 5, "delivery", 0).await;
    let command = frame(&serde_json::json!({"process": {"cmd": "prove"}}));
    let response = private(&router, 5, &token, "POST", START, command.into()).await;
    assert_eq!(response.status(), 200);
    let mut stream = response.into_body();
    let events = [
        serde_json::json!({"event": {"start": {"pid": 42}}}),
        serde_json::json!({"event": {"data": {"stdout": CLAIM}}}),
        serde_json::json!({"event": {"end": {"exitCode": -1, "status": "signal: killed", "error": "signal: killed"}}}),
    ];
    let signal = |pid: u32| {
        serde_json::json!({"process": {"pid": pid}, "signal": "SIGNAL_SIGKILL"}).to_string()
    };
    for (n, event) in events.iter().enumerate() {
        envd.answer.send(frame(event).into()).unwrap();
        assert_eq!(next(&mut stream).await, Some(frame(event)));
        let own = private(&router, 5, &token, "POST", SIGNAL, signal(42).into()).await;
        assert_eq!(own.status(), if n < 2 { 200 } else { 404 });
        let claimed = private(&router, 5, &token, "POST", SIGNAL, signal(7).into()).await;
        assert_eq!(claimed.status(), 404, "a printed frame named a process");
    }
    drop(envd.answer);
    assert_eq!(next(&mut stream).await, None);
    assert_eq!(read(&s, &d, 5, "delivery", 0).await, evidence);
    let response = private(&router, 5, &token, "GET", FILE, Body::empty()).await;
    assert_eq!(response.status(), 200);
    live(&s, 6, [0x33; 32]).await;
    assert!(s.lease.stopping().now_or_never().is_none());
    assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 0);
    s.lease.closed().await;
    assert!(s.lease.terminated().now_or_never().is_some());
    assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 1);
}

/// A lease over the production `Runsc` whose runsc is the shell script `cases` in `dir`, which
/// also records its arguments in `calls`.
fn runsc_setup(dir: &Path, cases: &str) -> Setup {
    use sandbox_supervisor::launcher::{Egress, Launch, Runsc};
    use std::os::unix::fs::PermissionsExt;
    let binary = dir.join("runsc");
    let script = format!(
        "#!/bin/sh\necho \"$*\" >> {}\ncase \"$*\" in {cases} esac\n",
        dir.join("calls").display()
    );
    std::fs::write(&binary, script).unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    for name in ["bundle", "envd"] {
        std::fs::create_dir(dir.join(name)).unwrap();
    }
    let launch = Launch {
        root: dir.join("state"),
        bundle: dir.join("bundle"),
        id: "lease".to_owned(),
        envd_dir: dir.join("envd"),
    };
    let egress = Egress {
        ip: dir.join("no-ip"),
        nft: dir.join("no-nft"),
        ip_forward: dir.join("no-ip-forward"),
    };
    let base = setup();
    let lease = Lease::new(
        boot(),
        profile(),
        artifacts(),
        collateral(),
        Arc::new(EchoAttestor),
        base.chain.clone(),
        Arc::new(Runsc::new(binary, launch, egress)),
    )
    .unwrap();
    Setup {
        router: lease.clone().router(),
        lease,
        ..base
    }
}

/// EP-11, Security Protocol S6: a sandbox that died by itself answers no private operation as a
/// success and ends no lease; the attestation goes on, and the stop still deletes the sandbox
/// before the lease is TERMINAL.
#[tokio::test]
async fn a_sandbox_that_died_is_no_success_and_is_still_torn_down() {
    let dir = tempfile::tempdir().unwrap();
    let s = runsc_setup(dir.path(), "*\" run \"*) exit 137;; *\" kill \"*) exit 1;;");
    let router = with_gateway(&s, &dir.path().join("envd/envd.sock"));
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    let response = private(&router, 5, &token, "GET", FILE, Body::empty()).await;
    assert_eq!(response.status(), 502);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(code(&body), "provider_error");
    live(&s, 6, [0x33; 32]).await;
    assert!(s.lease.stopping().now_or_never().is_none());
    s.lease.closed().await;
    assert!(s.lease.terminated().now_or_never().is_some());
    let calls = std::fs::read_to_string(dir.path().join("calls")).unwrap();
    assert_eq!(calls.matches(" delete ").count(), 1, "{calls}");
}

/// Every file name and content under `dir`.
fn stored(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        match std::fs::symlink_metadata(&path).unwrap().file_type() {
            kind if kind.is_dir() => stored(&path, out),
            kind if kind.is_file() => out.push((path.clone(), std::fs::read(&path).unwrap())),
            _ => {}
        }
    }
}

/// SEC-09, Security Protocol S6: after a run that ends in a machine error, no file the supervisor
/// or its test buyer wrote and no error text it gave holds the customer's command, environment or
/// file, the access token, the wallet seed or its capsule.
#[tokio::test]
async fn no_file_or_error_of_a_run_holds_a_customer_secret() {
    const CANARY: &str = "canary-7d1f0c";
    INFERENCE.with(|i| i.set(true));
    let dir = tempfile::tempdir().unwrap();
    let s = runsc_setup(dir.path(), "*\" delete \"*) exit 1;;");
    let envd = envd(&dir.path().join("envd/envd.sock"));
    let router = with_gateway(&s, &dir.path().join("envd/envd.sock"));
    let release = Arc::new(Notify::new());
    s.chain.0.lock().unwrap().real_start = Some(release.clone());
    release.notify_one();
    let d = delivered_inference(&s, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let body = submission(&d, &v, &key(2));
    let (_, body) = post(&router, 5, "/v1/sandbox/session", body).await;
    let (token, capsule) = session::token(&body, true).unwrap();
    let capsule = capsule.unwrap();
    let seed = sandbox_client::capsule::open(&RECOVERY_SECRET, &NETWORK, &LEASE, &capsule).unwrap();

    let mut errors = Vec::new();
    drop(envd.answer);
    let secret_command = frame(&serde_json::json!({"process": {
        "cmd": CANARY,
        "envs": {"PROMPT": "synthetic-prompt-marker", "S3_TOKEN":"synthetic-storage-marker"}
    }}));
    let refused = frame(
        &serde_json::json!({"process": {"cmd": CANARY, "envs": {"K": CANARY}}, "tag": CANARY}),
    );
    let outside = format!("/files?path=/root/{CANARY}");
    for (method, uri, body, status) in [
        ("POST", START, secret_command, 200),
        ("POST", FILE, CANARY.into(), 200),
        ("POST", START, refused, 400),
        ("GET", outside.as_str(), Vec::new(), 400),
    ] {
        let response = private(&router, 5, &token, method, uri, body.into()).await;
        assert_eq!(response.status(), status, "{method} {uri}");
        if status != 200 {
            errors.push(
                to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            );
        }
    }
    assert_eq!(envd.seen.lock().unwrap().len(), 2, "the canary was used");

    // X12.1: customer inputs and the subsequently recovered seed never
    // become part of the evidence committed before the first session.
    let (status, evidence) = read(&s, &d, 5, "delivery", 0).await;
    assert_eq!(status, 200);
    let upload: Value = serde_json::from_slice(&d.handoff).unwrap();
    assert_eq!(evidence, serde_json::to_vec(&upload["evidence"]).unwrap());
    assert_eq!(
        sandbox_records::crypto::sha256(&evidence),
        d.delivery.evidence_sha256
    );
    for marker in [
        CANARY.as_bytes(),
        b"synthetic-prompt-marker",
        b"synthetic-storage-marker",
        &seed[..],
        &RECOVERY_SECRET[..],
        &token[..],
        &capsule[..],
    ] {
        for bytes in [&d.handoff, &evidence] {
            for needle in [marker.to_vec(), hex(marker).into_bytes()] {
                assert!(!bytes.windows(needle.len()).any(|window| window == needle));
            }
        }
    }

    let (_, server) = listen_task(&s, &tls_key().0).await;
    s.lease.closed().await;
    errors.push(server.await.unwrap().unwrap_err().into_bytes());

    let mut files = Vec::new();
    stored(dir.path(), &mut files);
    let written = |name: &str| files.iter().any(|(path, _)| path.ends_with(name));
    assert!(written("bundle/config.json") && written("calls"));
    let buyer = s.chain.0.lock().unwrap().real.take().unwrap();
    stored(buyer.2.path(), &mut files);
    let mut needles = vec![CANARY.as_bytes().to_vec(), hex(CANARY.as_bytes()).into()];
    for secret in [&token[..], &capsule[..], &seed[..]] {
        needles.push(secret.to_vec());
        needles.push(hex(secret).into_bytes());
    }
    let named = files
        .iter()
        .map(|(path, _)| path.display().to_string().into_bytes());
    let texts: Vec<Vec<u8>> = named
        .chain(files.iter().map(|(_, content)| content.clone()))
        .chain(errors)
        .collect();
    for text in &texts {
        for needle in &needles {
            assert!(
                !text.windows(needle.len()).any(|w| w == needle),
                "{}",
                String::from_utf8_lossy(text)
            );
        }
    }
}

/// `body` without each of its members in turn, and with one more member before and after them.
fn other_members(body: &[u8]) -> Vec<Vec<u8>> {
    let whole: serde_json::Map<String, Value> = serde_json::from_slice(body).unwrap();
    let mut bodies = Vec::new();
    for member in whole.keys() {
        let mut other = whole.clone();
        other.remove(member);
        bodies.push(other);
    }
    for member in ["a_qualified", "z_qualified"] {
        let mut other = whole.clone();
        other.insert(member.to_owned(), true.into());
        bodies.push(other);
    }
    let bytes = |body| serde_json::to_vec(&Value::Object(body)).unwrap();
    bodies.into_iter().map(bytes).collect()
}

/// Interfaces §4.2 and §4.3 "exactly {...}", Security Protocol S4: the challenge, submit, Scope
/// and access requests with a missing or an extra member, also one that claims a checked fact,
/// are malformed and change nothing: the exact request then still succeeds.
#[tokio::test]
async fn a_request_with_other_members_is_malformed_and_consumes_nothing() {
    async fn exact(s: &Setup, connection: u64, path: &str, body: Vec<u8>) -> Vec<u8> {
        for other in other_members(&body) {
            let (status, answer) = post(&s.router, connection, path, other.clone()).await;
            let refused = (status, code(&answer));
            let other = String::from_utf8_lossy(&other);
            assert_eq!(refused, (400, "malformed".to_owned()), "{path} {other}");
        }
        let (status, answer) = post(&s.router, connection, path, body).await;
        assert_eq!(status, 200, "{path} {}", String::from_utf8_lossy(&answer));
        answer
    }
    let (assign, session) = ("/v1/sandbox/assign", "/v1/sandbox/session");
    let s = setup();
    let mut a = assignment([0; 32]);
    let challenge = [0x22; 32];
    let (_, body) = post(&s.router, 1, "/v1/sandbox/attest", boot_request(challenge)).await;
    let boot = opening(challenge, &body);
    let answer = exact(&s, 1, assign, assignment_scope(&a)).await;
    let v: Value = serde_json::from_slice(&answer).unwrap();
    a.challenge = unhex(v["challenge"].as_str().unwrap()).try_into().unwrap();
    exact(&s, 1, assign, submit(&a, &key(5), &key(4))).await;
    let assigned = Assigned {
        boot,
        parent_signature: key(5).sign(&a.sha256()).to_bytes(),
        assignment_signature: key(4).sign(&a.sha256()).to_bytes(),
        assignment: a,
    };
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    live(&s, 5, [0x31; 32]).await;
    let answer = exact(&s, 5, session, scope_body(&d.delivery)).await;
    let v: Value = serde_json::from_slice(&answer).unwrap();
    let answer = exact(&s, 5, session, submission(&d, &v, &key(2))).await;
    session::token(&answer, false).unwrap();
}

/// Extensions "Native calls only", GOSH Sandbox §4: the daughter's public HTTPS has only its
/// three `/v1/sandbox` routes and the data plane; no transition of an order, its money, a
/// release or a policy exists there, also for the customer with a live token.
#[tokio::test]
async fn no_native_transition_has_a_route_on_the_daughter() {
    let s = setup();
    let dir = tempfile::tempdir().unwrap();
    let envd = envd(&dir.path().join("envd.sock"));
    drop(envd.answer);
    let router = with_gateway(&s, &dir.path().join("envd.sock"));
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    let transitions = [
        "order",
        "fund",
        "cancel",
        "close",
        "configure",
        "deploy",
        "release",
        "payout",
        "refund",
        "whitelist",
        "policy",
        "admin",
        "withdraw",
        "retire",
        "rekey",
        "kill",
        "timeout",
    ];
    for name in transitions {
        for prefix in [
            "/",
            "/v1/",
            "/v1/sandbox/",
            "/v1/sandbox/order/",
            "/sandboxes/1/",
        ] {
            for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                let uri = format!("{prefix}{name}");
                let answer = private(&router, 5, &token, method, &uri, "{}".into()).await;
                assert_eq!(answer.status(), 404, "{method} {uri}");
            }
        }
    }
    for route in ["attest", "assign", "session"] {
        for method in ["GET", "PUT", "PATCH", "DELETE"] {
            let uri = format!("/v1/sandbox/{route}");
            let answer = private(&router, 5, &token, method, &uri, "{}".into()).await;
            assert_eq!(answer.status(), 405, "{method} {uri}");
        }
    }
    assert!(envd.seen.lock().unwrap().is_empty());
    assert!(s.lease.stopping().now_or_never().is_none());
    let answer = private(&router, 5, &token, "GET", FILE, Body::empty()).await;
    assert_eq!(answer.status(), 200);
}

/// Waits until `count` stands still while every other task may run.
async fn settled(count: &AtomicUsize) -> usize {
    loop {
        let before = count.load(Ordering::SeqCst);
        for _ in 0..1_000 {
            tokio::task::yield_now().await;
        }
        if count.load(Ordering::SeqCst) == before {
            return before;
        }
    }
}

const CHUNK: usize = 64 * 1024;
const CHUNKS: usize = 512;

/// `CHUNKS` chunks of `CHUNK` bytes, counted in `taken` as they are taken.
fn counted_chunks(taken: Arc<AtomicUsize>) -> Body {
    Body::from_stream(futures_util::stream::iter(0..CHUNKS).map(move |_| {
        taken.fetch_add(1, Ordering::SeqCst);
        Ok::<_, std::io::Error>(bytes::Bytes::from(vec![7; CHUNK]))
    }))
}

/// Security Protocol S5 "bounded backpressure ... no unbounded buffering": a file whose reader
/// does not read on, and an upload the guest does not take, stop at their source; once the other
/// side goes on, every byte arrives.
#[tokio::test]
async fn a_slow_reader_or_guest_holds_the_transfer_at_its_source() {
    let s = setup();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("envd.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let made = Arc::new(AtomicUsize::new(0));
    let (arrived, resume) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (of_guest, at, go) = (made.clone(), arrived.clone(), resume.clone());
    let guest = Router::new().fallback(move |request: Request| {
        let (made, arrived, resume) = (of_guest.clone(), at.clone(), go.clone());
        async move {
            if request.method() == "GET" {
                return counted_chunks(made);
            }
            arrived.notify_one();
            resume.notified().await;
            let body = to_bytes(request.into_body(), usize::MAX).await.unwrap();
            Body::from(body.len().to_string())
        }
    });
    tokio::spawn(async move { axum::serve(listener, guest).await.unwrap() });
    let router = with_gateway(&s, &socket);
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;

    let response = private(&router, 5, &token, "GET", FILE, Body::empty()).await;
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let first = next(&mut body).await.unwrap().len();
    let held = settled(&made).await;
    assert!(held < CHUNKS / 4, "{held} chunks for a reader that waits");
    let rest = to_bytes(body, usize::MAX).await.unwrap().len();
    assert_eq!(first + rest, CHUNK * CHUNKS);

    let sent = Arc::new(AtomicUsize::new(0));
    let upload = counted_chunks(sent.clone());
    let to = router.clone();
    let running = tokio::spawn(async move { private(&to, 5, &token, "POST", FILE, upload).await });
    arrived.notified().await;
    let held = settled(&sent).await;
    assert!(held < CHUNKS / 4, "{held} chunks for a guest that waits");
    resume.notify_one();
    let response = running.await.unwrap();
    assert_eq!(response.status(), 200);
    let taken = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(taken, (CHUNK * CHUNKS).to_string());
}

/// A public listener with the next connection always ready; it counts those taken before and
/// after the lease began to stop.
struct Flood {
    lease: Arc<Lease>,
    before: Arc<AtomicUsize>,
    after: Arc<AtomicUsize>,
}

impl axum::serve::Listener for Flood {
    type Io = tokio::io::DuplexStream;
    type Addr = SocketAddr;
    async fn accept(&mut self) -> (Self::Io, SocketAddr) {
        // As a socket does: a task that never waits is made to yield.
        tokio::task::consume_budget().await;
        if self.lease.stopping().now_or_never().is_none() {
            self.before.fetch_add(1, Ordering::SeqCst);
        } else if self.after.fetch_add(1, Ordering::SeqCst) >= 1_000 {
            // A flood that starved the stop: end it, the count shows it.
            std::future::pending::<()>().await;
        }
        (tokio::io::duplex(1).0, peer(1))
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(peer(1))
    }
}

#[derive(Debug)]
struct NoCertificate;

impl ResolvesServerCert for NoCertificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        None
    }
}

/// Security Protocol S5: public traffic that never pauses does not hold back a cutoff or a
/// verified close: access ends, no further connection is taken and the workload is stopped.
#[tokio::test(start_paused = true)]
async fn a_flood_of_connections_does_not_delay_the_cutoff_or_the_stop() {
    for cutoff in [true, false] {
        let s = setup();
        let assigned = assign(&s).await;
        let d = deliver(&s, &assigned, 1_000 + 3_600).await;
        // Not a number that the listener gives to one of the connections.
        let own = u64::MAX;
        let v = open(&s, &d, own, [0x31; 32]).await;
        let token = token_of(&s, &v, &d, own).await;
        s.lease.observe(1_000, 1_000 + 60);
        let counts = [(); 2].map(|()| Arc::new(AtomicUsize::new(0)));
        let flood = Flood {
            lease: s.lease.clone(),
            before: counts[0].clone(),
            after: counts[1].clone(),
        };
        let server = tokio::spawn(serve_lease(
            flood,
            Transport::new(Arc::new(NoCertificate), clients(&s.lease)).unwrap(),
            s.router.clone(),
            s.lease.clone(),
        ));
        while counts[0].load(Ordering::SeqCst) < 10_000 {
            tokio::task::yield_now().await;
        }
        assert!(s.lease.admit(ConnectionId(own), &token).is_some());
        if cutoff {
            tokio::time::advance(Duration::from_secs(60)).await;
        } else {
            s.lease.closed().await;
        }
        // The cutoff is a task of its own. It has its turn while the flood goes on, not after it.
        let taken = counts[0].load(Ordering::SeqCst);
        while s.lease.stopping().now_or_never().is_none() {
            let more = counts[0].load(Ordering::SeqCst) - taken;
            assert!(more < 1_000, "{more} connections taken after the cutoff");
            tokio::task::yield_now().await;
        }
        assert!(s.lease.admit(ConnectionId(own), &token).is_none());
        server.await.unwrap().unwrap();
        assert_eq!(counts[1].load(Ordering::SeqCst), 0, "taken after the stop");
        assert!(s.lease.terminated().now_or_never().is_some());
        assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 1);
    }
}

/// Extensions X7.1: the lease itself builds and signs the CoveredOrder of a purchase the buyer
/// has not sent yet, over exactly its values, with the original Session accounting key; before
/// the delivered session and after the stop there is no signature.
#[tokio::test]
async fn a_purchase_is_covered_by_the_signature_of_the_delivered_session() {
    INFERENCE.with(|i| i.set(true));
    COVERED.with(|c| c.set(true));
    let s = setup();
    let release = Arc::new(Notify::new());
    s.chain.0.lock().unwrap().real_start = Some(release.clone());
    release.notify_one();
    let d = delivered_inference(&s, 1_000 + 3_600).await;
    let purchase = sandbox_records::Purchase {
        buyer_wallet: BUYER_WALLET,
        nonce: 8,
        book: [0xb0; 64],
        method: tee_market_api::method::MARKET_ORDER,
        value: vec![1, 2, 3],
        fuel_fee_shells: 9,
        body_sha256: [0xb2; 32],
        authorization_id: [0xb3; 32],
    };
    assert!(s.lease.cover(&purchase).is_none());
    open(&s, &d, 5, [0x31; 32]).await;
    s.lease.refresh_buyer().await;
    while s.lease.test_buyer().is_none() {
        tokio::task::yield_now().await;
    }
    let (to, body) = s.lease.cover(&purchase).unwrap();
    let signed = AuthorizeOrder::from_canonical(&body).unwrap();
    let order = CoveredOrder {
        network: NETWORK,
        lease: LEASE,
        terms_sha256: terms().sha256(),
        delivery_sha256: d.delivery.sha256(),
        buyer_wallet: purchase.buyer_wallet,
        nonce: purchase.nonce,
        book: purchase.book,
        method: purchase.method,
        value: purchase.value.clone(),
        fuel_fee_shells: purchase.fuel_fee_shells,
        body_sha256: purchase.body_sha256,
        authorization_id: purchase.authorization_id,
    };
    assert_eq!((to, &signed.order), (LEASE, &order));
    assert!(sandbox_records::crypto::verify_strict(
        &d.delivery.manifest.accounting_pubkey,
        &order.sha256(),
        &signed.signature
    ));
    s.lease.closed().await;
    assert!(s.lease.cover(&purchase).is_none());
    let facts = s.chain.0.lock().unwrap();
    let native = &facts.real.as_ref().unwrap().0;
    assert!(native.sent.lock().unwrap().is_empty());
}

/// S6: inference changes only the successful response. A refused Access
/// never discloses a token or a recovery capsule.
#[tokio::test(start_paused = true)]
async fn access_is_consumed_once_on_its_own_connection_with_and_without_inference() {
    for inference in [false, true] {
        INFERENCE.with(|i| i.set(inference));
        let s = setup();
        let d = if inference {
            delivered_inference(&s, 1_000 + 60).await
        } else {
            let assigned = assign(&s).await;
            deliver(&s, &assigned, 1_000 + 60).await
        };
        let v = open(&s, &d, 5, [0x31; 32]).await;
        let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
        let scope = Scope {
            lease: LEASE,
            delivery_sha256: d.delivery.sha256(),
        };
        let path = "/v1/sandbox/session";
        let good = submission(&d, &v, &key(2));
        let with_signature = |signature: [u8; 64]| {
            let mut input: Value = serde_json::from_slice(&good).unwrap();
            input["signature"] = Value::String(hex(&signature));
            serde_json::to_vec(&input).unwrap()
        };
        let mut noncanonical = key(2).sign(&access.sha256()).to_bytes();
        noncanonical[32..].fill(0xff);
        let mut another = access;
        another.challenge[0] ^= 1;
        let mut foreign = scope;
        foreign.lease[0] ^= 1;
        for (request, expected) in [
            (submission(&d, &v, &key(3)), (401, "bad_signature")),
            (with_signature(noncanonical), (401, "bad_signature")),
            (
                with_signature(key(2).sign(&access.to_canonical()).to_bytes()),
                (401, "bad_signature"),
            ),
            (access_submit(&scope, &another, &key(2)), (400, "malformed")),
            (
                access_submit(&foreign, &access, &key(2)),
                (400, "malformed"),
            ),
        ] {
            let result = post(&s.router, 5, path, request).await;
            assert_eq!((result.0, code(&result.1).as_str()), expected);
            nothing(result);
        }
        nothing(post(&s.router, 6, path, good.clone()).await);
        let (status, reply) = post(&s.router, 5, path, good.clone()).await;
        assert_eq!(status, 200);
        let value: Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(unhex(value["access_token"].as_str().unwrap()).len(), 32);
        assert_eq!(
            value
                .get("recovery_capsule")
                .map(|v| unhex(v.as_str().unwrap()).len()),
            inference.then_some(80)
        );
        nothing(post(&s.router, 5, path, good).await);
        let v = open(&s, &d, 7, [0x32; 32]).await;
        let pending = submission(&d, &v, &key(2));
        if inference {
            s.lease.closed().await;
        } else {
            tokio::time::sleep(std::time::Duration::from_secs(61)).await;
        }
        let refused = post(&s.router, 7, path, pending).await;
        assert_eq!((refused.0, code(&refused.1).as_str()), (503, "not_ready"));
        nothing(refused);
    }
}
