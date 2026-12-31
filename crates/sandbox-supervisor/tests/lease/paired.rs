//! Two daughters or two runs side by side: what one gives nobody can use at the other, and what
//! an observer sees does not depend on the customer's private data (GOSH Sandbox §1;
//! Security Protocol S5; test canon SEC-09, SEC-12, SSSC-12).

use super::private::{operation, LAST_CHUNK};
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A delivered daughter of `order` sold by `seller`, with a customer's token on connection 5.
struct Rented {
    s: Setup,
    d: Delivered,
    access: Vec<u8>,
    token: [u8; 32],
}

async fn rented(order: A64, seller: A64) -> Rented {
    let s = setup();
    {
        let mut facts = s.chain.0.lock().unwrap();
        facts.order_address = Some(order);
        facts.seller_wallet = Some(seller);
        facts.pending.as_mut().unwrap().terms.seller_wallet = seller;
    }
    let mut a = assignment([0; 32]);
    a.lease = order;
    a.seller_wallet = seller;
    a.terms_sha256 = Terms {
        seller_wallet: seller,
        ..terms()
    }
    .sha256();
    let assigned = assign_order(&s, a.clone()).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let request = session_for([0x31; 32], &order, &seller, &a.terms_sha256, "live");
    let (status, _) = post(&s.router, 5, "/v1/sandbox/attest", request).await;
    assert_eq!(status, 200);
    let body = scope_body(&d.delivery);
    let (status, body) = post(&s.router, 5, "/v1/sandbox/session", body).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let v: Value = serde_json::from_slice(&body).unwrap();
    let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
    let scope = Scope::from_canonical(&scope_body(&d.delivery)).unwrap();
    let access = access_submit(&scope, &access, &key(2));
    let (status, body) = post(&s.router, 5, "/v1/sandbox/session", access.clone()).await;
    assert_eq!(status, 200);
    let v: Value = serde_json::from_slice(&body).unwrap();
    let token = unhex(v["access_token"].as_str().unwrap());
    Rented {
        s,
        d,
        access,
        token: token.try_into().unwrap(),
    }
}

/// Everything a holder of `from` has opens nothing at `to`, which goes on.
async fn opens_nothing(from: &Rented, to: &Rented) {
    assert!(to.s.lease.admit(ConnectionId(5), &from.token).is_none());
    for (connection, route, body) in [
        (5, "session", from.access.clone()),
        (5, "session", scope_body(&from.d.delivery)),
        (1, "assign", from.d.handoff.clone()),
    ] {
        let path = format!("/v1/sandbox/{route}");
        let (status, body) = post(&to.s.router, connection, &path, body).await;
        assert!(matches!(status, 400 | 404), "{route} {status}");
        assert!(!code(&body).is_empty());
    }
    assert!(to.s.lease.admit(ConnectionId(5), &to.token).is_some());
}

/// SEC-12: two owners' daughters that run at the same time have separate keys and tokens; the
/// whole of one's credentials, signed Access and evidence opens nothing at the other, and the end
/// of one leaves the other running.
#[tokio::test]
async fn two_daughters_share_no_key_token_or_end() {
    let (one, two) = tokio::join!(rented(LEASE, SELLER), rented([0x62; 64], [0x63; 64]));
    assert_ne!(one.token, two.token);
    let key_of = |r: &Rented| r.d.delivery.manifest.accounting_pubkey;
    assert_ne!(key_of(&one), key_of(&two));
    opens_nothing(&one, &two).await;
    opens_nothing(&two, &one).await;
    one.s.lease.closed().await;
    assert!(one.s.lease.admit(ConnectionId(5), &one.token).is_none());
    assert!(two.s.lease.admit(ConnectionId(5), &two.token).is_some());
    assert_eq!(two.s.workload.stopped.load(Ordering::SeqCst), 0);
}

/// One thing an observer other than the customer sees: status, the answer and how long it took.
type Seen = (u16, Vec<u8>, Duration);

/// The requests of the observer, frozen before either run: the connection, the endpoint and the
/// body's stage or handoff.
type Plan = [(u64, &'static str, &'static str)];

const PLAN: [(u64, &str, &str); 5] = [
    (1, "attest", "boot"),
    (1, "attest", "delivery"),
    (1, "assign", "handoff"),
    (7, "attest", "live"),
    (7, "session", "scope"),
];

/// The customer's private history of a run: its value, how often it worked and failed, and whether
/// the first cleanup of its workload failed.
struct History {
    private: &'static str,
    times: usize,
    failures: usize,
    failing_stops: usize,
}

/// What the parent, another connection and a refused request see of a run of `plan` in which the
/// customer stores and reads its private value, before and after the stop. The clock is paused, so
/// the time of an answer is exactly what the daughter waited.
async fn observed(plan: &Plan, history: History) -> Vec<Seen> {
    let private = history.private;
    let r = rented(LEASE, SELLER).await;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("envd.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            while !request.ends_with(LAST_CHUNK) {
                stream.read_buf(&mut request).await.unwrap();
            }
            let length = private.len();
            let answer = format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n{private}");
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    let files = std::array::from_fn(|_| socket.clone());
    let gateway = sandbox_supervisor::gateway::Gateway::new(socket, files, r.s.lease.clone());
    let router = r.s.router.clone().fallback_service(gateway.router());
    let file = "/files?path=a";
    for _ in 0..history.times {
        let own = operation(&router, 5, &r.token, file, private).await;
        assert_eq!(own, (200, private.as_bytes().to_vec()));
    }
    for _ in 0..history.failures {
        let own = operation(&router, 5, &r.token, "/unknown", private).await;
        assert_eq!(own.0, 404);
    }
    let stops = &r.s.workload.failing_stops;
    stops.store(history.failing_stops, Ordering::SeqCst);
    let mut seen = Vec::new();
    for stopped in [false, true] {
        if stopped {
            r.s.lease.closed().await;
        }
        let stat = "/filesystem.Filesystem/Stat";
        let refused = format!("{{\"path\":\"/{private}\"}}");
        for (connection, path, body) in [(6, file, private), (5, stat, &refused)] {
            let start = tokio::time::Instant::now();
            let (status, answer) = operation(&router, connection, &r.token, path, body).await;
            seen.push((status, answer, start.elapsed()));
        }
        for &(connection, route, what) in plan {
            let body = match what {
                "boot" => boot_request([0x62; 32]),
                "handoff" => r.d.handoff.clone(),
                "scope" => scope_body(&r.d.delivery),
                purpose => session_request([0x61 + connection as u8; 32], &LEASE, purpose),
            };
            let path = format!("/v1/sandbox/{route}");
            let start = tokio::time::Instant::now();
            let (status, answer) = post(&r.s.router, connection, &path, body).await;
            seen.push((status, answer, start.elapsed()));
        }
    }
    seen
}

/// `answer` with every string of 32 or more random bytes in hex replaced by its length: the keys,
/// challenges and digests of a run are fresh.
fn shape(answer: &[u8]) -> Value {
    fn masked(v: Value) -> Value {
        match v {
            Value::String(s) if s.len() >= 64 => Value::from(s.len()),
            Value::Array(a) => a.into_iter().map(masked).collect(),
            Value::Object(o) => o.into_iter().map(|(k, v)| (k, masked(v))).collect(),
            v => v,
        }
    }
    masked(serde_json::from_slice(answer).unwrap())
}

/// Whether two runs with the private values `private` look the same: equal counts, statuses,
/// lengths, times and shapes, and no answer holds a private value or its unsalted digest.
fn indistinguishable(runs: [&[Seen]; 2], private: [&str; 2]) -> bool {
    let view = |run: &[Seen]| -> Vec<(u16, usize, Duration, Value)> {
        let of = |(status, body, time): &Seen| (*status, body.len(), *time, shape(body));
        run.iter().map(of).collect()
    };
    let holds = |body: &[u8], secret: &str| {
        let text = String::from_utf8_lossy(body);
        let digests = [
            sha256(secret.as_bytes()),
            sandbox_records::crypto::blake3(secret.as_bytes()),
        ];
        text.contains(secret) || digests.iter().any(|d| text.contains(&hex(d)))
    };
    let clean = |(run, secret): (&&[Seen], &&str)| !run.iter().any(|(_, b, _)| holds(b, secret));
    view(runs[0]) == view(runs[1]) && runs.iter().zip(&private).all(clean)
}

/// The verdict over two runs under the plans that were frozen for them.
#[derive(Debug, PartialEq)]
enum Verdict {
    Same,
    Different,
    /// The plans differ: the runs say nothing about each other.
    Incomparable,
}

fn compare(plans: [&Plan; 2], runs: [&[Seen]; 2], private: [&str; 2]) -> Verdict {
    match (plans[0] == plans[1], indistinguishable(runs, private)) {
        (false, _) => Verdict::Incomparable,
        (true, true) => Verdict::Same,
        (true, false) => Verdict::Different,
    }
}

const ONE: History = History {
    private: "vote=yes",
    times: 1,
    failures: 0,
    failing_stops: 0,
};

/// The same work with another value, more of it, failed calls and a cleanup that fails once.
const TWO: History = History {
    private: "vote=no!",
    times: 3,
    failures: 2,
    failing_stops: 1,
};

/// SEC-09: the public plan is frozen before either run. Equal plans with different private work,
/// failures and cleanup compare as the same; another plan is incomparable even over equal answers,
/// and one more diagnostic or a longer answer time in one run is a difference.
#[tokio::test(start_paused = true)]
async fn two_runs_are_compared_only_under_one_frozen_plan() {
    let private = [ONE.private, TWO.private];
    let one = observed(&PLAN, ONE).await;
    let two = observed(&PLAN, TWO).await;
    let same = [&PLAN[..], &PLAN[..]];
    assert_eq!(compare(same, [&one, &two], private), Verdict::Same);
    let fewer = &PLAN[..4];
    let other = observed(fewer, TWO).await;
    for run in [&one, &other] {
        let verdict = compare([&PLAN, fewer], [&one, run], private);
        assert_eq!(verdict, Verdict::Incomparable);
    }
    let mut diagnostic = two.clone();
    diagnostic.push((200, br#"{"log":"step"}"#.to_vec(), Duration::ZERO));
    let mut slower = two.clone();
    slower[0].2 += Duration::from_millis(1);
    for changed in [&diagnostic, &slower] {
        let verdict = compare(same, [&one, changed], private);
        assert_eq!(verdict, Verdict::Different);
    }
}

/// SEC-09, SSSC-12, FR-08: two runs that differ only in the customer's private value and in how
/// often it worked look the same to the parent, to another connection and in refusals. The
/// comparison fails on a planted digest, length, extra diagnostic or copy of the private output.
#[tokio::test(start_paused = true)]
async fn an_observer_cannot_tell_two_private_values_apart() {
    let private = [ONE.private, TWO.private];
    let one = observed(&PLAN, ONE).await;
    let two = observed(&PLAN, TWO).await;
    assert_eq!(one.len(), 14);
    assert!(one.iter().any(|(status, ..)| *status == 200));
    assert!(indistinguishable([&one, &two], private));
    // The refused path itself reached its check.
    assert_eq!(code(&one[1].1), "malformed");

    let digest = format!("{{\"error\":\"{}\"}}", hex(&sha256(private[0].as_bytes())));
    let neutral = format!("{{\"error\":\"{}\"}}", "0".repeat(64));
    let with = |run: &[Seen], extra: &str| [run, &[(400, extra.into(), Duration::ZERO)]].concat();
    assert!(indistinguishable(
        [&with(&one, &neutral), &with(&two, &neutral)],
        private
    ));
    assert!(!indistinguishable(
        [&with(&one, &digest), &with(&two, &neutral)],
        private
    ));
    assert!(!indistinguishable(
        [&with(&one, r#"{"size":10}"#), &with(&two, r#"{"size":9}"#)],
        private
    ));
    assert!(!indistinguishable([&with(&one, "{}"), &two], private));
    // Acceptance A49: the output of the private work itself copied to a diagnostic, equally long.
    let [yes, no] = private.map(|output| format!("{{\"log\":\"{output}\"}}"));
    assert_eq!(yes.len(), no.len());
    let copied = [with(&one, &yes), with(&two, &no)];
    assert!(!indistinguishable([&copied[0], &copied[1]], private));
    // Also a copy that both runs make alike.
    let copied = [with(&one, &yes), with(&two, &yes)];
    assert!(!indistinguishable([&copied[0], &copied[1]], private));
}

/// EP-07, Security Protocol S3: a guest clock that the host slows ends nothing late once the
/// daughter reads the chain again, and an older reading gives no time back.
#[tokio::test(start_paused = true)]
async fn a_slowed_guest_clock_is_corrected_by_the_next_chain_reading() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 60).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    let authority = s.lease.admit(ConnectionId(5), &token).unwrap();
    let at = |chain_time_s| {
        let mut facts = s.chain.0.lock().unwrap();
        facts.committed.as_mut().unwrap().chain_time_s = chain_time_s;
    };
    // 55 s passed on chain and none in the guest.
    at(1_055);
    open(&s, &d, 6, [0x32; 32]).await;
    at(1_001);
    open(&s, &d, 7, [0x33; 32]).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(authority.current());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!authority.current());
    assert!(s.lease.admit(ConnectionId(5), &token).is_none());
}
